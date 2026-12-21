//! Phase 4：字节级高水位配额与端到端 3 级 QoS（Control / Interactive / Bulk）防饿死队列。
//!
//! - `Control (0)`：独立预留字节配额（默认 128 KiB），始终优先出队（单次突发上限
//!   `CONTROL_BURST_CAP`，防止异常控制洪泛永久饿死数据面）；
//! - `Interactive (1)`：与 `Bulk` 共享数据字节上限，按加权 DRR（默认 4 KiB quantum）出队，
//!   并在 `Bulk` 接近上限时预留交互缓冲余量，避免大文件流挤掉 Agent RPC / SSH / ICMP / ACK；
//! - `Bulk (2)`：受字节高水位配额严格限制（默认 1.5 MiB，叠加包数上限 1024），按 DRR
//!   （默认 2 KiB quantum）公平出队。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use mobihop_proto::{
    decode_frame_exact, frame_qos_class, QOS_CLASS_BULK, QOS_CLASS_CONTROL, QOS_CLASS_INTERACTIVE,
};
use tokio::sync::Notify;

/// 默认控制面独立预留字节配额（128 KiB）。
pub const DEFAULT_CONTROL_RESERVE_BYTES: usize = 128 * 1024;
/// 默认单对端数据面（Interactive + Bulk）字节高水位配额（~1.5 MiB）。
pub const DEFAULT_PEER_DATA_BYTES: usize = 1_536 * 1024;
/// 默认单对端队列中为 Interactive 预留的软余量（从 Bulk 上限中扣除，128 KiB）。
pub const DEFAULT_INTERACTIVE_HEADROOM_BYTES: usize = 128 * 1024;
/// 默认单对端每类最大包数（与历史 `PEER_CHANNEL_CAP = 1024` 兼容）。
pub const DEFAULT_PEER_PACKET_CAP: usize = 1024;
/// 控制面单次连续出队上限，防止异常控制洪泛永久饿死数据面。
const CONTROL_BURST_CAP: u8 = 16;
/// DRR 默认每轮信用额度（Interactive 2:1 Bulk）。
const QUANTUM_INTERACTIVE: isize = 4096;
const QUANTUM_BULK: isize = 2048;

/// 全局按 QoS 类别累计丢帧计数器（诊断/观测只读）。
static QOS_DROPS_CONTROL: AtomicU64 = AtomicU64::new(0);
static QOS_DROPS_INTERACTIVE: AtomicU64 = AtomicU64::new(0);
static QOS_DROPS_BULK: AtomicU64 = AtomicU64::new(0);

/// 返回 `(control_drops, interactive_drops, bulk_drops)` 全局累计值。
pub fn qos_drops_snapshot() -> (u64, u64, u64) {
    (
        QOS_DROPS_CONTROL.load(Ordering::Relaxed),
        QOS_DROPS_INTERACTIVE.load(Ordering::Relaxed),
        QOS_DROPS_BULK.load(Ordering::Relaxed),
    )
}

#[derive(Clone, Copy, Debug)]
pub struct QosQueueConfig {
    pub control_reserve_bytes: usize,
    pub data_byte_quota: usize,
    pub interactive_headroom_bytes: usize,
    pub data_packet_cap: usize,
    pub interactive_quantum: isize,
    pub bulk_quantum: isize,
}

impl Default for QosQueueConfig {
    fn default() -> Self {
        Self {
            control_reserve_bytes: DEFAULT_CONTROL_RESERVE_BYTES,
            data_byte_quota: DEFAULT_PEER_DATA_BYTES,
            interactive_headroom_bytes: DEFAULT_INTERACTIVE_HEADROOM_BYTES,
            data_packet_cap: DEFAULT_PEER_PACKET_CAP,
            interactive_quantum: QUANTUM_INTERACTIVE,
            bulk_quantum: QUANTUM_BULK,
        }
    }
}

/// 纯逻辑 3 级优先级 + 加权 DRR 队列（可确定性单测）。
pub struct QosQueue {
    cfg: QosQueueConfig,
    control: VecDeque<Bytes>,
    interactive: VecDeque<Bytes>,
    bulk: VecDeque<Bytes>,
    control_bytes: usize,
    interactive_bytes: usize,
    bulk_bytes: usize,
    deficit_interactive: isize,
    deficit_bulk: isize,
    next_interactive: bool,
    control_burst: u8,
    high_water_bytes: usize,
    drops: [u64; 3],
}

impl QosQueue {
    pub fn new(cfg: QosQueueConfig) -> Self {
        Self {
            cfg,
            control: VecDeque::new(),
            interactive: VecDeque::new(),
            bulk: VecDeque::new(),
            control_bytes: 0,
            interactive_bytes: 0,
            bulk_bytes: 0,
            deficit_interactive: 0,
            deficit_bulk: 0,
            next_interactive: true,
            control_burst: 0,
            high_water_bytes: 0,
            drops: [0; 3],
        }
    }

    pub fn queued_bytes(&self) -> usize {
        self.control_bytes + self.interactive_bytes + self.bulk_bytes
    }

    pub fn queued_packets(&self) -> usize {
        self.control.len() + self.interactive.len() + self.bulk.len()
    }

    pub fn high_water_bytes(&self) -> usize {
        self.high_water_bytes
    }

    pub fn drops(&self) -> [u64; 3] {
        self.drops
    }

    pub fn is_empty(&self) -> bool {
        self.control.is_empty() && self.interactive.is_empty() && self.bulk.is_empty()
    }

    /// 按 QoS 类别尝试入队；超字节/包数配额时丢弃并计数（返回 `false`）。
    pub fn push(&mut self, class: u8, frame: Bytes) -> bool {
        let len = frame.len();
        match class {
            QOS_CLASS_CONTROL => {
                if self.control_bytes + len > self.cfg.control_reserve_bytes
                    && !self.control.is_empty()
                {
                    self.drops[0] += 1;
                    QOS_DROPS_CONTROL.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                self.control_bytes += len;
                self.control.push_back(frame);
            }
            QOS_CLASS_INTERACTIVE => {
                let data_bytes = self.interactive_bytes + self.bulk_bytes;
                let data_pkts = self.interactive.len() + self.bulk.len();
                if data_pkts >= self.cfg.data_packet_cap
                    || (data_bytes + len > self.cfg.data_byte_quota && !self.interactive.is_empty())
                {
                    self.drops[1] += 1;
                    QOS_DROPS_INTERACTIVE.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                self.interactive_bytes += len;
                self.interactive.push_back(frame);
            }
            _ => {
                let bulk_cap = self
                    .cfg
                    .data_byte_quota
                    .saturating_sub(self.cfg.interactive_headroom_bytes);
                let data_bytes = self.interactive_bytes + self.bulk_bytes;
                let data_pkts = self.interactive.len() + self.bulk.len();
                let bulk_pkt_cap = self.cfg.data_packet_cap.saturating_sub(64).max(1);
                if data_pkts >= bulk_pkt_cap
                    || (data_bytes + len > bulk_cap && !self.bulk.is_empty())
                {
                    self.drops[2] += 1;
                    QOS_DROPS_BULK.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                self.bulk_bytes += len;
                self.bulk.push_back(frame);
            }
        }
        let total = self.queued_bytes();
        if total > self.high_water_bytes {
            self.high_water_bytes = total;
        }
        true
    }

    /// 按 Control 优先（带突发防饿死上限）+ Interactive/Bulk 加权 DRR 弹出下一帧。
    pub fn pop(&mut self) -> Option<Bytes> {
        let has_data = !self.interactive.is_empty() || !self.bulk.is_empty();
        if !self.control.is_empty() && (self.control_burst < CONTROL_BURST_CAP || !has_data) {
            self.control_burst = self.control_burst.saturating_add(1);
            let frame = self.control.pop_front()?;
            self.control_bytes = self.control_bytes.saturating_sub(frame.len());
            return Some(frame);
        }
        self.control_burst = 0;

        if !has_data {
            return None;
        }
        // 只剩单一数据队列时直接出队，避免无谓 DRR 轮转。
        if self.bulk.is_empty() {
            self.deficit_bulk = 0;
            let frame = self.interactive.pop_front()?;
            self.interactive_bytes = self.interactive_bytes.saturating_sub(frame.len());
            return Some(frame);
        }
        if self.interactive.is_empty() {
            self.deficit_interactive = 0;
            let frame = self.bulk.pop_front()?;
            self.bulk_bytes = self.bulk_bytes.saturating_sub(frame.len());
            return Some(frame);
        }

        // 加权 DRR（2:1）：防止大包 Bulk 完全饿死交互流，也防止交互流长期饿死 Bulk。
        for _ in 0..8 {
            if self.next_interactive {
                self.deficit_interactive += self.cfg.interactive_quantum;
                if let Some(front) = self.interactive.front() {
                    let flen = front.len() as isize;
                    if self.deficit_interactive >= flen {
                        self.deficit_interactive -= flen;
                        let frame = self.interactive.pop_front()?;
                        self.interactive_bytes = self.interactive_bytes.saturating_sub(frame.len());
                        self.next_interactive = false;
                        return Some(frame);
                    }
                }
                self.next_interactive = false;
            } else {
                self.deficit_bulk += self.cfg.bulk_quantum;
                if let Some(front) = self.bulk.front() {
                    let flen = front.len() as isize;
                    if self.deficit_bulk >= flen {
                        self.deficit_bulk -= flen;
                        let frame = self.bulk.pop_front()?;
                        self.bulk_bytes = self.bulk_bytes.saturating_sub(frame.len());
                        self.next_interactive = true;
                        return Some(frame);
                    }
                }
                self.next_interactive = true;
            }
        }
        // 极端超大帧兜底：直接弹出交互头帧。
        let frame = self.interactive.pop_front()?;
        self.interactive_bytes = self.interactive_bytes.saturating_sub(frame.len());
        Some(frame)
    }
}

/// 快速从原始线速帧头提取 QoS 类别（无法解码时安全归 `QOS_CLASS_BULK`）。
#[inline]
pub fn classify_wire_frame(frame: &[u8]) -> u8 {
    decode_frame_exact(frame)
        .map(|(h, _)| frame_qos_class(&h))
        .unwrap_or(QOS_CLASS_BULK)
}

struct InboxInner {
    queue: StdMutex<QosQueue>,
    notify: Notify,
    closed: AtomicBool,
    queued_bytes: AtomicUsize,
}

/// 每对端异步 QoS 入队端（可克隆，无锁读字节水位）。
#[derive(Clone)]
pub struct PeerInboxTx {
    inner: Arc<InboxInner>,
}

/// 每对端异步 QoS 出队端。
pub struct PeerInboxRx {
    inner: Arc<InboxInner>,
}

/// 创建一个带默认字节配额与 3 级 DRR 调度的每对端收包通道。
pub fn peer_inbox() -> (PeerInboxTx, PeerInboxRx) {
    peer_inbox_with_config(QosQueueConfig::default())
}

/// 以自定义配额创建每对端收包通道。
pub fn peer_inbox_with_config(cfg: QosQueueConfig) -> (PeerInboxTx, PeerInboxRx) {
    let inner = Arc::new(InboxInner {
        queue: StdMutex::new(QosQueue::new(cfg)),
        notify: Notify::new(),
        closed: AtomicBool::new(false),
        queued_bytes: AtomicUsize::new(0),
    });
    (
        PeerInboxTx {
            inner: inner.clone(),
        },
        PeerInboxRx { inner },
    )
}

impl PeerInboxTx {
    /// 非阻塞入队（自动解析 32B 头 QoS 类别）；队列满或已关闭返回 `Err(frame)`。
    pub fn try_send(&self, frame: Bytes) -> Result<(), Bytes> {
        let class = classify_wire_frame(&frame);
        self.try_send_class(class, frame)
    }

    /// 非阻塞按显式 QoS 类别入队。
    pub fn try_send_class(&self, class: u8, frame: Bytes) -> Result<(), Bytes> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(frame);
        }
        let len = frame.len();
        let ok = {
            let mut q = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
            if q.push(class, frame.clone()) {
                self.inner
                    .queued_bytes
                    .store(q.queued_bytes(), Ordering::Relaxed);
                let _ = len;
                true
            } else {
                false
            }
        };
        if ok {
            self.inner.notify.notify_one();
            Ok(())
        } else {
            Err(frame)
        }
    }

    /// 当前待消费字节数（无锁读取）。
    pub fn queued_bytes(&self) -> usize {
        self.inner.queued_bytes.load(Ordering::Relaxed)
    }

    /// 历史最大字节水位。
    pub fn high_water_bytes(&self) -> usize {
        self.inner
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .high_water_bytes()
    }
}

impl PeerInboxRx {
    /// 异步弹出下一帧（Control 优先 + Interactive/Bulk 加权 DRR）。
    pub async fn recv(&mut self) -> Option<Bytes> {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(frame) = self.pop_inner() {
                return Some(frame);
            }
            if self.inner.closed.load(Ordering::Acquire) {
                return None;
            }
            notified.await;
        }
    }

    /// 非阻塞弹出下一帧。
    pub fn try_recv(&mut self) -> Option<Bytes> {
        self.pop_inner()
    }

    fn pop_inner(&self) -> Option<Bytes> {
        let mut q = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
        let frame = q.pop()?;
        self.inner
            .queued_bytes
            .store(q.queued_bytes(), Ordering::Relaxed);
        Some(frame)
    }
}

impl Drop for PeerInboxRx {
    fn drop(&mut self) {
        self.inner.closed.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_bytes(tag: u8, len: usize) -> Bytes {
        Bytes::from(vec![tag; len])
    }

    #[test]
    fn control_is_never_starved_when_bulk_hits_quota() {
        let cfg = QosQueueConfig {
            control_reserve_bytes: 4096,
            data_byte_quota: 8192,
            interactive_headroom_bytes: 2048,
            data_packet_cap: 16,
            interactive_quantum: 2048,
            bulk_quantum: 1024,
        };
        let mut q = QosQueue::new(cfg);
        let mut bulk_dropped = 0usize;
        for _ in 0..20 {
            if !q.push(QOS_CLASS_BULK, mk_bytes(b'B', 1024)) {
                bulk_dropped += 1;
            }
        }
        assert!(bulk_dropped > 0, "Bulk 超过字节配额必须丢弃并限流");
        assert!(
            q.push(QOS_CLASS_INTERACTIVE, mk_bytes(b'I', 512)),
            "Bulk 满配额后 Interactive 仍应有预留空间"
        );
        assert!(
            q.push(QOS_CLASS_CONTROL, mk_bytes(b'C', 128)),
            "Bulk 满配额后 Control 必须能入队"
        );
        assert_eq!(q.pop().unwrap()[0], b'C', "Control 必须最先出队");
    }

    #[test]
    fn drr_balances_interactive_and_bulk_without_starvation() {
        let mut q = QosQueue::new(QosQueueConfig::default());
        for _ in 0..8 {
            assert!(q.push(QOS_CLASS_INTERACTIVE, mk_bytes(b'I', 1000)));
            assert!(q.push(QOS_CLASS_BULK, mk_bytes(b'B', 1000)));
        }
        let mut order = Vec::new();
        while let Some(f) = q.pop() {
            order.push(f[0]);
        }
        let i_cnt = order.iter().filter(|&&b| b == b'I').count();
        let b_cnt = order.iter().filter(|&&b| b == b'B').count();
        assert_eq!(i_cnt, 8);
        assert_eq!(b_cnt, 8);
        // 两者均在前半段获得服务，无饿死。
        assert!(order[..6].contains(&b'I'));
        assert!(order[..6].contains(&b'B'));
    }

    #[test]
    fn control_burst_cap_prevents_total_data_starvation() {
        let mut q = QosQueue::new(QosQueueConfig::default());
        for _ in 0..25 {
            assert!(q.push(QOS_CLASS_CONTROL, mk_bytes(b'C', 64)));
        }
        assert!(q.push(QOS_CLASS_INTERACTIVE, mk_bytes(b'I', 64)));
        let mut popped = Vec::new();
        for _ in 0..18 {
            popped.push(q.pop().unwrap()[0]);
        }
        assert!(
            popped.contains(&b'I'),
            "控制帧突发超过上限后必须让出一次数据帧机会"
        );
    }
}
