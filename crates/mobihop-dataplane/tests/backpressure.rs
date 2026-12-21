//! H0-3：会话事件队列（TUN → Session / Router 本地投递）有界 + 背压计数。
//!
//! 语义分工：
//! - `outbound`（TUN 读循环调用）：满时**阻塞**（`queue_blocked`），不丢包；
//! - `inbound` / `agent_outbound`（非热路径或已有一层背压）：满时丢弃并计
//!   `queue_dropped`。两条路径都不再有「静默丢」。
//!
//! 测试手法：全程不 `await`（current-thread runtime 里 actor 拿不到执行权），
//! 于是队列状态是确定性的。

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::session::EVENT_QUEUE_CAP;
use mobihop_dataplane::SessionManager;
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use tokio::sync::mpsc;

fn session() -> SessionManager {
    let (router, _data_rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let (tun_tx, _tun_rx) = mpsc::channel(8);
    SessionManager::spawn(router, TunnelKey::generate(), [7u8; 32], [9u8; 32], tun_tx)
}

#[test]
fn event_queue_capacity_matches_the_plan() {
    assert_eq!(EVENT_QUEUE_CAP, 1024);
}

#[tokio::test]
async fn inbound_beyond_capacity_is_dropped_and_counted() {
    let s = session();
    let before = s.traffic().queue_dropped;
    let extra = 64;
    for _ in 0..(EVENT_QUEUE_CAP + extra) {
        s.inbound(Bytes::from_static(b"opaque-frame"));
    }
    let dropped = s.traffic().queue_dropped - before;
    assert_eq!(
        dropped, extra as u64,
        "入站超出容量的帧必须被丢弃并计数（实际 {dropped}）"
    );
    assert_eq!(
        s.queue_len(),
        EVENT_QUEUE_CAP,
        "事件队列长度必须封顶在容量（{EVENT_QUEUE_CAP}）"
    );
}

#[tokio::test]
async fn outbound_applies_backpressure_and_counts_blocking() {
    let s = session();
    // 先用同步入站把队列填满（actor 没机会运行）。
    for _ in 0..EVENT_QUEUE_CAP {
        s.inbound(Bytes::from_static(b"fill"));
    }
    assert_eq!(
        s.traffic().queue_blocked,
        0,
        "尚未满时不应记阻塞（fill 走的是 try_send 丢弃路径）"
    );

    // 满队列上的出站必须**阻塞等待**而不是丢弃：`queue_blocked` 增 1。
    s.outbound(NodeId([1; 8]), Bytes::from_static(b"blocked"))
        .await;
    let snap = s.traffic();
    assert!(
        snap.queue_blocked >= 1,
        "满队列出站必须记阻塞（实际 {}）",
        snap.queue_blocked
    );
    assert!(
        s.queue_len() <= EVENT_QUEUE_CAP,
        "阻塞后队列不得超容量（实际 {}）",
        s.queue_len()
    );
    assert_eq!(
        snap.queue_dropped, 0,
        "出站路径只阻塞、不丢弃（丢弃只来自入站/智能体）"
    );
}

#[tokio::test]
async fn try_outbound_reports_rejection_instead_of_panicking() {
    let s = session();
    for _ in 0..EVENT_QUEUE_CAP {
        s.inbound(Bytes::from_static(b"fill"));
    }
    let before = s.traffic().queue_dropped;
    assert!(
        !s.try_outbound(NodeId([2; 8]), Bytes::from_static(b"x")),
        "满队列上 try_outbound 必须返回 false"
    );
    assert!(s.traffic().queue_dropped > before);
}
