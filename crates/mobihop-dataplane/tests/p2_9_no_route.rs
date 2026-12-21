//! P2.9 故障注入：对端已知但暂时无路由时，握手必须可观测且不空耗额度。
//!
//! 真机背景：NAT/路由抖动期间 `Router::send_frame` 返回 `NoRoute`。旧实现
//! 把这次“没发出去”也算作一次握手尝试，4 次抖动后额度耗尽，即使路由恢复
//! 也必然超时。本测试用内存链路做确定性注入：
//! 1. 先建链让 A 学到 B 的签名描述符；
//! 2. 用一条“立即关闭”的链路替换，触发 `remove_peer` → 路由消失、描述符保留；
//! 3. A 发包 → NoRoute（计数增长、pending 保留、tx 不增长）；
//! 4. 恢复链路 → 下一次 tick 重试成功，原队列数据被交付。

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::SessionManager;
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use mobihop_transport::{BoxFuture, LinkConfig, MemoryNetwork, PeerLink, TransportError};
use tokio::sync::mpsc;

const NET: [u8; 32] = [7u8; 32];
const PSK: [u8; 32] = [9u8; 32];

/// 一条入站立即关闭的链路：驱动 Router 的 `remove_peer`，但保留已学到的描述符。
struct ClosedLink;

impl PeerLink for ClosedLink {
    fn send(&self, _frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async { Err(TransportError::Closed) })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async { Err(TransportError::Closed) })
    }
}

struct TestNode {
    router: Router,
    sessions: SessionManager,
    tun_rx: mpsc::Receiver<Bytes>,
}

impl TestNode {
    fn new() -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, mut data_rx) =
            Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
        let (tun_tx, tun_rx) = mpsc::channel(256);
        let sessions = SessionManager::spawn(
            router.clone(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
            NET,
            PSK,
            tun_tx,
        );
        let s = sessions.clone();
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                s.inbound(frame);
            }
        });
        Self {
            router,
            sessions,
            tun_rx,
        }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

async fn connect(net: &MemoryNetwork, a: &TestNode, b: &TestNode) {
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();
}

async fn wait_route(router: &Router, dst: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if router.tables().next_hop(dst).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("路由 {dst} 未在 5s 内收敛");
}

async fn wait_no_route(router: &Router, dst: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if router.tables().next_hop(dst).is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("路由 {dst} 未在 5s 内消失");
}

#[tokio::test]
async fn no_route_handshake_is_observable_and_recovers_without_burning_budget() {
    let net = MemoryNetwork::new(1);
    let a = TestNode::new();
    let mut b = TestNode::new();

    // 先建链，让 A 从 B 的 Gossip 描述符里学到对方（有 NodeId / 公钥）。
    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    // 注入：用“入站立即关闭”的链路替换，Router 摘链后仍保留已学到的描述符。
    a.router
        .add_link(b.id(), Arc::new(ClosedLink))
        .await
        .unwrap();
    wait_no_route(&a.router, b.id()).await;

    let payload = Bytes::from_static(b"queued-during-no-route");
    a.sessions.outbound(b.id(), payload.clone()).await;

    // 等一个 tick（500ms）：pending 计数由 actor 在 tick 内写入快照。
    tokio::time::sleep(Duration::from_millis(800)).await;
    let during = a.sessions.traffic();
    assert!(
        during.handshake_send_no_route >= 1,
        "NoRoute 必须被计入 handshake_send_no_route，实际={during:?}"
    );
    assert_eq!(during.tx_packets, 0, "NoRoute 时不应有业务帧发出");
    assert_eq!(
        during.pending_handshakes, 1,
        "NoRoute 不应丢弃 pending，否则路由恢复后无法继续"
    );
    assert_eq!(
        during.handshake_timeouts, 0,
        "无路由的无效尝试不得消耗重试额度并提前放弃"
    );
    assert!(
        a.router.send_error_counters().0 >= 1,
        "Router 的无下一跳发送失败必须可观测"
    );
    assert!(b.tun_rx.try_recv().is_err(), "无链路时不应交付");

    // 路由恢复：装上双向内存链路，等待下一次握手重试（HANDSHAKE_TIMEOUT=5s）。
    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    let got = tokio::time::timeout(Duration::from_secs(10), b.tun_rx.recv())
        .await
        .expect("路由恢复后握手/队列交付超时")
        .expect("TUN 通道关闭");
    assert_eq!(&got[..], &payload[..], "队列中的原数据必须被交付");

    let after = a.sessions.traffic();
    assert!(
        after.handshake_ok >= 1,
        "路由恢复后握手应成功，实际={after:?}"
    );
    assert_eq!(after.handshake_timeouts, 0, "恢复路径不应出现握手放弃");
}
