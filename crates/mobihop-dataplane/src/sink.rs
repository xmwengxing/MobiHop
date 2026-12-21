//! 数据面**投递端**抽象：有界 / 无界二选一，满则丢并计数（ISS-P2-08）。
//!
//! # 为什么需要
//!
//! 节点控制帧（`0x06 RelayMgmt`）与跨网智能体通道（`0x07 AgentRpcStream`）
//! 过去直接用 `mpsc::UnboundedSender`：消费端卡住（或停摆）时，
//! 队列长度**没有上界**，入站洪泛会让进程内存无限增长。
//!
//! # 纪律
//!
//! - **绝不阻塞数据面**：有界通道满时**丢帧 + 计数**，不 `await` 等待空位
//!   （等待等于把消费端的慢传导成数据面停顿）。
//! - **不每帧 spawn 任务**：投递是同步的（`try_send` / `send`）。
//! - 既有无界装配入口保留兼容（[`crate::engine::spawn`] 等），
//!   新装配入口用有界通道（[`crate::engine::spawn_bounded`]）。

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc;

/// 投递端类别（用于分桶计数丢弃数）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkKind {
    /// 节点控制帧（`0x06 RelayMgmt`）。
    Control,
    /// Agent 请求帧（`0x07`，本机作为被调用方）。
    AgentRequest,
    ///智能体响应帧（`0x07`，本机作为调用方）。
    AgentResponse,
}

const KINDS: [SinkKind; 3] = [
    SinkKind::Control,
    SinkKind::AgentRequest,
    SinkKind::AgentResponse,
];

/// 进程级丢弃计数（按 [`SinkKind`] 分桶）。
static SINK_DROPS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

fn index(kind: SinkKind) -> usize {
    KINDS.iter().position(|k| *k == kind).unwrap_or(0)
}

/// 记录一次投递丢弃（通道满或已关闭）。
pub fn record_sink_drop(kind: SinkKind) {
    let n = SINK_DROPS[index(kind)].fetch_add(1, Ordering::Relaxed) + 1;
    if n % 1000 == 1 {
        tracing::warn!(kind = ?kind, drops = n, "数据面投递通道满/已关闭，丢弃帧");
    }
}

/// 读取丢弃计数快照（顺序与 [`KINDS`] 一致：Control / AgentRequest / AgentResponse）。
pub fn sink_drop_counters() -> [u64; 3] {
    [
        SINK_DROPS[0].load(Ordering::Relaxed),
        SINK_DROPS[1].load(Ordering::Relaxed),
        SINK_DROPS[2].load(Ordering::Relaxed),
    ]
}

/// 数据面投递端：可以是有界（推荐）也可以是无界（兼容既有装配）。
#[derive(Clone)]
pub struct FrameSink<T> {
    tx: SinkTx<T>,
    kind: SinkKind,
}

#[derive(Clone)]
enum SinkTx<T> {
    Unbounded(mpsc::UnboundedSender<T>),
    Bounded(mpsc::Sender<T>),
}

impl<T> FrameSink<T> {
    /// 无界投递端（兼容既有装配入口）。
    pub fn unbounded(tx: mpsc::UnboundedSender<T>, kind: SinkKind) -> Self {
        Self {
            tx: SinkTx::Unbounded(tx),
            kind,
        }
    }

    /// 有界投递端（推荐）：满则丢帧并计数。
    pub fn bounded(tx: mpsc::Sender<T>, kind: SinkKind) -> Self {
        Self {
            tx: SinkTx::Bounded(tx),
            kind,
        }
    }

    /// 本投递端的类别。
    pub fn kind(&self) -> SinkKind {
        self.kind
    }

    /// 是否已关闭（消费端已消失）。
    pub fn is_closed(&self) -> bool {
        match &self.tx {
            SinkTx::Unbounded(tx) => tx.is_closed(),
            SinkTx::Bounded(tx) => tx.is_closed(),
        }
    }

    /// 投递一帧。
    ///
    /// 返回 `true` 表示已交给通道；`false` 表示**被丢弃**（通道满或已关闭），
    /// 此时已计入 [`sink_drop_counters`]。
    ///
    /// 有界通道满时**不等待**：等待等于把消费端的慢传导成数据面停顿。
    pub fn try_deliver(&self, item: T) -> bool {
        match &self.tx {
            SinkTx::Unbounded(tx) => match tx.send(item) {
                Ok(()) => true,
                Err(_) => {
                    record_sink_drop(self.kind);
                    false
                }
            },
            SinkTx::Bounded(tx) => match tx.try_send(item) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    record_sink_drop(self.kind);
                    false
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    record_sink_drop(self.kind);
                    false
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_sink_drops_instead_of_blocking_when_full() {
        let (tx, mut rx) = mpsc::channel::<u32>(1);
        let sink = FrameSink::bounded(tx, SinkKind::Control);
        let before = sink_drop_counters()[0];
        assert!(sink.try_deliver(1));
        // 队列已满：必须**丢**而不是等待。
        assert!(!sink.try_deliver(2));
        assert_eq!(sink_drop_counters()[0], before + 1, "丢弃必须计数");
        assert_eq!(rx.recv().await, Some(1), "先到的帧必须保住");
    }

    #[tokio::test]
    async fn unbounded_sink_keeps_working_and_counts_closed_drops() {
        let (tx, mut rx) = mpsc::unbounded_channel::<u32>();
        let sink = FrameSink::unbounded(tx, SinkKind::AgentRequest);
        assert!(sink.try_deliver(7));
        assert_eq!(rx.recv().await, Some(7));
        drop(rx);
        let before = sink_drop_counters()[1];
        assert!(!sink.try_deliver(8), "消费端已关闭时必须报告失败");
        assert_eq!(sink_drop_counters()[1], before + 1);
    }
}
