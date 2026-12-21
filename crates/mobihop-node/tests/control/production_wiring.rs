//! M6 生产接线集成测试：Path Manager 选路映射 + 数据面 RelayMgmt 控制帧分流。
//!
//! 用内存 MockTun 驱动 `spawn_engine_with_control`，验证本地交付的 `0x06` 帧
//! 确实被分流到节点侧控制通道，而非误送入会话解密流水线。

use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::{spawn_engine_with_control, DataPlaneError, TunDevice};
use mobihop_node::path::{PathConfig, PathId, PathManager};
use mobihop_proto::{encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage};
use mobihop_routing::Router;
use mobihop_transport::BoxFuture;
use tokio::sync::mpsc;
use tokio::time::timeout;

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

/// 永不产包的 TUN；`send` 把入站包投递到通道以便断言。
struct MockTun {
    sent: mpsc::UnboundedSender<Bytes>,
}

impl TunDevice for MockTun {
    fn name(&self) -> &str {
        "mock0"
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async { std::future::pending::<Result<Bytes, DataPlaneError>>().await })
    }

    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            let _ = self.sent.send(packet);
            Ok(())
        })
    }
}

fn relay_frame(src: NodeId, dst: NodeId, msg: &RelayMessage) -> Bytes {
    let payload = encode_msg(msg).unwrap();
    let header = Header::new(MessageType::RelayMgmt, src, dst, 0, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).unwrap();
    Bytes::from(buf)
}

fn data_frame(src: NodeId, dst: NodeId) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, 4);
    let mut buf = Vec::new();
    encode_frame(&header, b"ping", &mut buf).unwrap();
    Bytes::from(buf)
}

/// H0-2b（审计 §4.1 D-1）：**展示用**映射与**路由覆盖**是两个面。
///
/// 旧版把 `active_paths_map()`（含 `Direct(dst) → dst`）直接喂给
/// `Router::set_path_overrides`，等于给每个直连邻居下发一条恒等覆盖；
/// `Router::next_hop` 先查覆盖再查 Dijkstra，于是 H0-2 把真实丢包写进 LSDB 后，
/// 「30% 丢包的直连边不如 2 跳中继」这个结论会被覆盖按回去，收益归零。
/// 现在路由只下发 `routing_overrides()`：直连路径不产生条目，中继路径保留。
#[test]
fn active_paths_map_is_display_only_and_routing_overrides_skips_direct() {
    let mut pm = PathManager::new(PathConfig::default());
    let a = nid(1);
    let b = nid(2);
    let relay = nid(9);

    pm.on_probe(a, PathId::Direct(a), 10, 0.0);
    pm.mark_validated(a, PathId::Direct(a));
    pm.reevaluate(a);
    pm.on_probe(b, PathId::Relay(relay), 30, 0.0);
    pm.mark_validated(b, PathId::Relay(relay));
    pm.reevaluate(b);

    // 展示面：全量（状态面板 / 档位推导需要看到直连也是「激活路径」）。
    let map = pm.active_paths_map();
    assert_eq!(map.get(&a), Some(&a), "直连路径下一跳为目的节点自身");
    assert_eq!(
        map.get(&b),
        Some(&b),
        "中继路径的物理中继由 HubLink 决定，路由下一跳仍是目的节点"
    );
    assert_eq!(map.len(), 2);

    // 路由面：只含中继路径——直连边本来就在转发表里，覆盖只会遮蔽 Dijkstra。
    let overrides = pm.routing_overrides();
    assert!(
        !overrides.contains_key(&a),
        "直连激活路径不得产生路由覆盖（否则真实丢包无法改道）"
    );
    assert_eq!(
        overrides.get(&b),
        Some(&b),
        "中继路径仍需覆盖（把出口锁在已探测过的中继上）"
    );
    assert_eq!(overrides.len(), 1);

    // §4.1 D-2：对端已无链路时必须剔除，否则流量被钉在不存在的路径上。
    assert!(pm.routing_overrides_with(|dst| dst != b).is_empty());
}

#[tokio::test]
async fn relay_mgmt_frames_are_diverted_to_control_channel() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, data_rx) =
        Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
    let self_id = router.self_id();

    let (tun_sent_tx, _tun_sent_rx) = mpsc::unbounded_channel::<Bytes>();
    let tun = std::sync::Arc::new(MockTun { sent: tun_sent_tx });
    let (control_tx, mut control_rx) = mpsc::unbounded_channel::<Bytes>();

    let _sessions = spawn_engine_with_control(
        tun,
        router.clone(),
        data_rx,
        tunnel,
        [7u8; 32],
        [9u8; 32],
        Some(control_tx),
    );

    let msg = RelayMessage::Heartbeat {
        node_id: self_id,
        seq: 42,
        sent_at_ms: 1234,
    };
    // dst == self 触发 Router 本地交付，进入数据面 data_rx。
    router
        .send_frame(relay_frame(self_id, self_id, &msg))
        .await
        .unwrap();

    let frame = timeout(Duration::from_secs(2), control_rx.recv())
        .await
        .expect("RelayMgmt 帧必须被分流到控制通道")
        .expect("控制通道不应关闭");
    let (header, payload) = mobihop_proto::decode_frame(&frame).unwrap();
    assert_eq!(header.msg_type, MessageType::RelayMgmt);
    let decoded: RelayMessage = mobihop_proto::decode_msg(payload).unwrap();
    assert_eq!(decoded, msg);

    // Data 帧不得被误分流到控制通道（应留在会话流水线）。
    router
        .send_frame(data_frame(self_id, self_id))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(200), control_rx.recv())
            .await
            .is_err(),
        "Data 帧不得进入 RelayMgmt 控制通道"
    );
}

/// 未提供控制通道时保持 M3–M5 行为：所有本地帧仍送会话流水线，不 panic。
#[tokio::test]
async fn no_control_channel_preserves_legacy_behavior() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, data_rx) =
        Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
    let self_id = router.self_id();

    let (tun_sent_tx, _tun_sent_rx) = mpsc::unbounded_channel::<Bytes>();
    let tun = std::sync::Arc::new(MockTun { sent: tun_sent_tx });

    let _sessions = spawn_engine_with_control(
        tun,
        router.clone(),
        data_rx,
        tunnel,
        [1u8; 32],
        [2u8; 32],
        None,
    );
    let msg = RelayMessage::Heartbeat {
        node_id: self_id,
        seq: 1,
        sent_at_ms: 0,
    };
    router
        .send_frame(relay_frame(self_id, self_id, &msg))
        .await
        .unwrap();
    // 只要不 panic、不阻塞即视为保持原语义。
    tokio::time::sleep(Duration::from_millis(50)).await;
}
