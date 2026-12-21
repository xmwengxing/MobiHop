//! D-P2-06 回归测试：智能体通道（`0x07 AgentRpcStream`）实际承载路径遥测。
//!
//! 验证：
//! 1. 即使 `next_hop == dst`（边缘房间 `RoomLink` / 盲中继单腿），只要底层链路
//!    `is_relayed() == true`，`0x07` 帧必须记入 `via_relay` 而非 `via_direct`，
//!    绝不借用控制面直连结论；
//! 2. 真实直连链路（`is_relayed() == false` 且 `last_ingress_direct() == true`）才记
//!    `via_direct`；无样本前 `last_observed_tier` 为 `None`；
//! 3. 断链发送失败 / 超时立即计入 `send_failures` / `timeouts` / `degraded_events` 并
//!    置 `degraded = true`，调用成功后解除 `degraded` 同时保留历史累计计数；
//! 4. 多跳经普通对端转发的 `0x07` 帧记入 `via_peer_relay` + `via_relay`，档位为 `peer-relay`。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::encode_frame;
use mobihop_proto::header::{Header, MessageType, NodeId};
use mobihop_routing::router::Router;
use mobihop_transport::{BoxFuture, LinkConfig, MemoryNetwork, PeerLink, TransportError};

/// 包装 `PeerLink` 并将其标记为中继腿（模拟 CF Edge Room `RoomLink` 或盲中继单腿）。
struct RelayedWrapper<L> {
    inner: L,
}

impl<L: PeerLink + 'static> PeerLink for RelayedWrapper<L> {
    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        self.inner.send(frame)
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        self.inner.recv()
    }

    fn is_relayed(&self) -> bool {
        true
    }

    fn last_ingress_direct(&self) -> bool {
        false
    }
}

fn make_agent_frame(src: NodeId, dst: NodeId, counter: u64) -> Bytes {
    let payload = br#"{"type":"request","id":"req-1","method":"tools/call"}"#;
    let header = Header::new(
        MessageType::AgentRpcStream,
        src,
        dst,
        counter,
        payload.len() as u16,
    );
    let mut buf = Vec::with_capacity(mobihop_proto::HEADER_LEN + payload.len());
    encode_frame(&header, payload, &mut buf).expect("encode 0x07 frame");
    Bytes::from(buf)
}

async fn wait_route(router: &Router, dst: NodeId) {
    for _ in 0..80 {
        if router.tables().next_hop(dst).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("路由表未在超时内收敛到 {dst}");
}

#[tokio::test]
async fn relayed_link_agent_frames_never_report_direct() {
    let id_a = IdentityKey::generate();
    let id_b = IdentityKey::generate();
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let (router_a, _rx_a) = Router::new(id_a, TunnelKey::generate()).unwrap();
    let (router_b, mut rx_b) = Router::new(id_b, TunnelKey::generate()).unwrap();

    // 尚未发送任何 0x07 帧前：不借用控制面结论。
    let init_snap = router_a.agent_path_snapshot();
    assert_eq!(init_snap.via_direct, 0);
    assert_eq!(init_snap.via_relay, 0);
    assert_eq!(init_snap.last_observed_tier, None);

    let net = MemoryNetwork::new(42);
    let (link_ab, link_ba) = net.add_link(node_a, node_b, LinkConfig::default());
    router_a
        .add_link(node_b, Arc::new(RelayedWrapper { inner: link_ab }))
        .await
        .unwrap();
    router_b
        .add_link(node_a, Arc::new(RelayedWrapper { inner: link_ba }))
        .await
        .unwrap();

    wait_route(&router_a, node_b).await;
    wait_route(&router_b, node_a).await;

    // 尽管 next_hop == node_b，链路本身 is_relayed() == true。
    assert_eq!(router_a.tables().next_hop(node_b), Some(node_b));
    assert!(router_a.is_relayed_link(node_b).await);

    router_a
        .send_frame(make_agent_frame(node_a, node_b, 1))
        .await
        .expect("send 0x07 over relayed link");

    let received = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("b recv timeout")
        .expect("b channel open");
    assert!(!received.is_empty());

    let snap_a = router_a.agent_path_snapshot();
    assert_eq!(
        snap_a.via_direct, 0,
        "中继腿发出的 0x07 帧不得计入 via_direct"
    );
    assert_eq!(snap_a.via_relay, 1);
    assert_eq!(snap_a.via_peer_relay, 0);
    assert_eq!(snap_a.last_observed_tier.as_deref(), Some("relay"));
    assert_eq!(
        router_a.peer_agent_path_tier(node_b).as_deref(),
        Some("relay")
    );
    assert!(!snap_a.degraded);

    let (sent_direct, sent_via_relay) = router_a.link_selection_counters();
    assert_eq!(sent_direct, 0, "中继腿发送不得计入 sent_direct");
    assert_eq!(sent_via_relay, 1);

    let snap_b = router_b.agent_path_snapshot();
    assert_eq!(
        snap_b.via_direct, 0,
        "中继腿收到的 0x07 帧不得计入 via_direct"
    );
    assert_eq!(snap_b.via_relay, 1);
    assert_eq!(snap_b.last_observed_tier.as_deref(), Some("relay"));
    assert_eq!(
        router_b.peer_agent_path_tier(node_a).as_deref(),
        Some("relay")
    );
}

#[tokio::test]
async fn direct_link_reports_direct_and_degrades_on_failure_and_timeout() {
    let id_a = IdentityKey::generate();
    let id_b = IdentityKey::generate();
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let (router_a, _rx_a) = Router::new(id_a, TunnelKey::generate()).unwrap();
    let (router_b, mut rx_b) = Router::new(id_b, TunnelKey::generate()).unwrap();

    let net = MemoryNetwork::new(42);
    let (link_ab, link_ba) = net.add_link(node_a, node_b, LinkConfig::default());
    router_a.add_link(node_b, Arc::new(link_ab)).await.unwrap();
    router_b.add_link(node_a, Arc::new(link_ba)).await.unwrap();

    wait_route(&router_a, node_b).await;
    wait_route(&router_b, node_a).await;

    router_a
        .send_frame(make_agent_frame(node_a, node_b, 1))
        .await
        .expect("send 0x07 over direct link");
    tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("b recv timeout")
        .expect("b channel open");

    let snap_a = router_a.agent_path_snapshot();
    assert_eq!(snap_a.via_direct, 1);
    assert_eq!(snap_a.via_relay, 0);
    assert_eq!(snap_a.last_observed_tier.as_deref(), Some("direct"));
    assert!(!snap_a.degraded);

    // 模拟超时退化与恢复
    router_a.record_agent_timeout(node_b, "rpc_timeout");
    let degraded = router_a.agent_path_snapshot();
    assert!(degraded.degraded);
    assert_eq!(degraded.timeouts, 1);
    assert_eq!(degraded.degraded_events, 1);
    assert_eq!(degraded.degraded_reason.as_deref(), Some("rpc_timeout"));
    assert_eq!(
        router_a.peer_agent_path_tier(node_b).as_deref(),
        Some("degraded")
    );

    router_a.record_agent_success(node_b);
    let recovered = router_a.agent_path_snapshot();
    assert!(!recovered.degraded);
    assert_eq!(recovered.degraded_reason, None);
    assert_eq!(recovered.timeouts, 1, "历史超时计数必须保留");
    assert_eq!(recovered.degraded_events, 1, "历史退化计数必须保留");
    assert_eq!(
        router_a.peer_agent_path_tier(node_b).as_deref(),
        Some("direct")
    );

    // 停机/断链后发 0x07 到未知目标（无路由）必须记录发送失败并再次进入退化态
    let ghost = IdentityKey::generate().node_id();
    let err = router_a
        .send_frame(make_agent_frame(node_a, ghost, 2))
        .await;
    assert!(err.is_err());
    let after_fail = router_a.agent_path_snapshot();
    assert!(after_fail.degraded);
    assert_eq!(after_fail.send_failures, 1);
    assert_eq!(after_fail.degraded_events, 2);
    assert_eq!(
        router_a.peer_agent_path_tier(ghost).as_deref(),
        Some("degraded")
    );
}

#[tokio::test]
async fn multihop_agent_frame_classified_as_peer_relay() {
    let id_a = IdentityKey::generate();
    let id_m = IdentityKey::generate();
    let id_b = IdentityKey::generate();
    let node_a = id_a.node_id();
    let node_m = id_m.node_id();
    let node_b = id_b.node_id();

    let (router_a, _rx_a) = Router::new(id_a, TunnelKey::generate()).unwrap();
    let (router_m, _rx_m) = Router::new(id_m, TunnelKey::generate()).unwrap();
    let (router_b, mut rx_b) = Router::new(id_b, TunnelKey::generate()).unwrap();

    let net = MemoryNetwork::new(42);
    let (l_am, l_ma) = net.add_link(node_a, node_m, LinkConfig::default());
    let (l_mb, l_bm) = net.add_link(node_m, node_b, LinkConfig::default());

    router_a.add_link(node_m, Arc::new(l_am)).await.unwrap();
    router_m.add_link(node_a, Arc::new(l_ma)).await.unwrap();
    router_m.add_link(node_b, Arc::new(l_mb)).await.unwrap();
    router_b.add_link(node_m, Arc::new(l_bm)).await.unwrap();

    wait_route(&router_a, node_b).await;
    wait_route(&router_b, node_a).await;

    router_a
        .send_frame(make_agent_frame(node_a, node_b, 1))
        .await
        .expect("send 0x07 multihop");
    tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("b recv timeout")
        .expect("b channel open");

    let snap_a = router_a.agent_path_snapshot();
    assert_eq!(snap_a.via_direct, 0);
    assert_eq!(snap_a.via_relay, 1);
    assert_eq!(snap_a.via_peer_relay, 1);
    assert_eq!(snap_a.last_observed_tier.as_deref(), Some("peer-relay"));

    let snap_b = router_b.agent_path_snapshot();
    assert_eq!(snap_b.via_direct, 0);
    assert_eq!(snap_b.via_relay, 1);
    assert_eq!(snap_b.via_peer_relay, 1);
    assert_eq!(snap_b.last_observed_tier.as_deref(), Some("peer-relay"));
}
