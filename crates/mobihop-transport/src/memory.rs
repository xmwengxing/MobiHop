//! 内存模拟网络（M2 核心测试资产）。
//!
//! `MemoryNetwork` 以共享 hub 连接多个节点，每条有向链路可配丢包/延迟/抖动/重复，
//! 损伤判定用**种子化 RNG**（给定种子可复现丢包/重复序列）；乱序由随机抖动延迟自然产生。
//! 支持运行时链路故障开关（`set_failed`）以测试重路由。零损伤零延迟链路同步投递保序。

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::NodeId;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::sync::{mpsc, Mutex};

use crate::error::TransportError;
use crate::link::{BoxFuture, PeerLink};

/// 单向链路损伤配置。
#[derive(Clone, Debug)]
pub struct LinkConfig {
    /// 丢包率 [0,1]。
    pub loss_rate: f64,
    /// 基础延迟（毫秒）。
    pub delay_ms: u64,
    /// 随机抖动上限（毫秒），制造乱序。
    pub jitter_ms: u64,
    /// 重复率 [0,1]。
    pub duplicate_rate: f64,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            loss_rate: 0.0,
            delay_ms: 0,
            jitter_ms: 0,
            duplicate_rate: 0.0,
        }
    }
}

struct LinkState {
    config: LinkConfig,
    failed: bool,
    /// 该有向链路独立的损伤 RNG。
    ///
    /// **为何不用全局共享 RNG**（M7 修复）：共享 RNG 的推进顺序取决于**任务调度
    /// 顺序**，同一 seed 在不同平台/调度下会产生不同的丢包序列，使「10 节点 20%
    /// 丢包 5s 收敛」这类确定性测试变成概率性 flaky（Linux 稳定失败、Windows 通过）。
    /// 改为**按有向链路独立派生** RNG 后，丢包序列只取决于该链路自己的帧序，
    /// 与全局调度无关 → 跨平台确定性。
    rng: StdMutex<StdRng>,
}

impl LinkState {
    fn new(config: LinkConfig, seed: u64) -> Self {
        Self {
            config,
            failed: false,
            rng: StdMutex::new(StdRng::seed_from_u64(seed)),
        }
    }
}

struct Inner {
    /// 全局种子（用于派生各链路独立 RNG）。
    seed: u64,
    /// 有向链路状态，键 `(src, dst)`。
    links: StdMutex<HashMap<(NodeId, NodeId), LinkState>>,
    /// 投递通道，键 `(dst, src)` → 喂给 dst 来自 src 的 inbox。
    inboxes: StdMutex<HashMap<(NodeId, NodeId), mpsc::UnboundedSender<Bytes>>>,
}

/// 内存模拟网络 hub。
#[derive(Clone)]
pub struct MemoryNetwork {
    inner: Arc<Inner>,
}

impl MemoryNetwork {
    /// 以种子构造（确定性损伤序列）。
    pub fn new(seed: u64) -> Self {
        Self {
            inner: Arc::new(Inner {
                seed,
                links: StdMutex::new(HashMap::new()),
                inboxes: StdMutex::new(HashMap::new()),
            }),
        }
    }

    /// 在 a、b 间建立双向链路，返回两端 `MemoryLink`（a 端、b 端）。
    pub fn add_link(&self, a: NodeId, b: NodeId, config: LinkConfig) -> (MemoryLink, MemoryLink) {
        let (tx_a, rx_a) = mpsc::unbounded_channel();
        let (tx_b, rx_b) = mpsc::unbounded_channel();
        {
            let mut inboxes = self.inner.inboxes.lock().unwrap();
            inboxes.insert((a, b), tx_a); // 投递到 a（来自 b）
            inboxes.insert((b, a), tx_b); // 投递到 b（来自 a）
        }
        {
            let mut links = self.inner.links.lock().unwrap();
            // 每条有向链路用 (全局 seed, src, dst) 派生独立 RNG：
            // 丢包序列只取决于该链路自己的帧序，与全局任务调度无关（跨平台确定性）。
            links.insert(
                (a, b),
                LinkState::new(config.clone(), derive_seed(self.inner.seed, a, b)),
            );
            links.insert(
                (b, a),
                LinkState::new(config, derive_seed(self.inner.seed, b, a)),
            );
        }
        let link_a = MemoryLink {
            inner: self.inner.clone(),
            local: a,
            peer: b,
            inbox: Mutex::new(rx_a),
        };
        let link_b = MemoryLink {
            inner: self.inner.clone(),
            local: b,
            peer: a,
            inbox: Mutex::new(rx_b),
        };
        (link_a, link_b)
    }

    /// 设置 a↔b 双向链路故障（true=断开）。
    pub fn set_failed(&self, a: NodeId, b: NodeId, failed: bool) {
        let mut links = self.inner.links.lock().unwrap();
        for key in [(a, b), (b, a)] {
            if let Some(st) = links.get_mut(&key) {
                st.failed = failed;
            }
        }
    }

    /// 更新 a↔b 双向链路损伤配置。
    pub fn set_config(&self, a: NodeId, b: NodeId, config: LinkConfig) {
        let mut links = self.inner.links.lock().unwrap();
        for key in [(a, b), (b, a)] {
            if let Some(st) = links.get_mut(&key) {
                st.config = config.clone();
            }
        }
    }
}

/// 由全局 seed 与有向链路端点派生独立 RNG 种子。
fn derive_seed(seed: u64, src: NodeId, dst: NodeId) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    use std::hash::{Hash, Hasher};
    seed.hash(&mut h);
    src.hash(&mut h);
    dst.hash(&mut h);
    h.finish()
}

fn deliver(inner: &Inner, src: NodeId, dst: NodeId, frame: Bytes) {
    // 一次加锁完成「链路存在 / 故障 / 损伤判定」：旧实现同一帧连抢两次 links 锁。
    let (drop, duplicate, delay) = {
        let links = inner.links.lock().unwrap();
        let Some(st) = links.get(&(src, dst)) else {
            return;
        };
        if st.failed {
            return;
        }
        let config = st.config.clone();
        let mut rng = st.rng.lock().unwrap();
        let drop = config.loss_rate > 0.0 && rng.gen::<f64>() < config.loss_rate;
        let duplicate = config.duplicate_rate > 0.0 && rng.gen::<f64>() < config.duplicate_rate;
        let jitter = if config.jitter_ms > 0 {
            rng.gen_range(0..=config.jitter_ms)
        } else {
            0
        };
        (drop, duplicate, config.delay_ms + jitter)
    };
    if drop {
        return;
    }
    let sender = inner.inboxes.lock().unwrap().get(&(dst, src)).cloned();
    let Some(sender) = sender else { return };
    let count = if duplicate { 2 } else { 1 };
    if delay == 0 {
        for _ in 0..count {
            let _ = sender.send(frame.clone());
        }
    } else {
        for _ in 0..count {
            let sender = sender.clone();
            let frame = frame.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let _ = sender.send(frame);
            });
        }
    }
}

/// 内存链路端点（实现 [`PeerLink`]），绑定本端 `local` 与对端 `peer`。
pub struct MemoryLink {
    inner: Arc<Inner>,
    local: NodeId,
    peer: NodeId,
    inbox: Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

impl MemoryLink {
    /// 本端节点标识。
    pub fn local_id(&self) -> NodeId {
        self.local
    }

    /// 对端节点标识。
    pub fn peer_id(&self) -> NodeId {
        self.peer
    }
}

impl PeerLink for MemoryLink {
    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            deliver(&self.inner, self.local, self.peer, frame);
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            let mut rx = self.inbox.lock().await;
            rx.recv().await.ok_or(TransportError::Closed)
        })
    }
}
