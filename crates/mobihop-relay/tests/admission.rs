//! M6 生产接线：`RelayAdmission`（`IngressFilter`）策略单测。
//!
//! 核心不变量：控制帧放行只为解除注册死锁 / 保证 mesh 收敛，**绝不给业务帧开口子**。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{
    encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage, HEADER_LEN,
};
use mobihop_relay::{token_fingerprint, RelayAdmission, RelayConfig, RelaySessionManager};
use mobihop_routing::{IngressFilter, Router};
use mobihop_transport::{LinkConfig, MemoryNetwork, PeerLink};

const TOKEN: &str = "relay-supersecret-token-2026";

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn frame_between(src: NodeId, dst: NodeId, msg_type: MessageType, payload_len: usize) -> Vec<u8> {
    let header = Header::new(msg_type, src, dst, 1, payload_len as u16);
    let mut out = Vec::with_capacity(HEADER_LEN + payload_len);
    out.resize(HEADER_LEN, 0u8);
    header.encode(&mut out).unwrap();
    out.resize(HEADER_LEN + payload_len, 0xA5);
    out
}

fn frame(msg_type: MessageType, payload_len: usize) -> Vec<u8> {
    frame_between(nid(0x11), nid(0x22), msg_type, payload_len)
}

fn register_msg(node_id: NodeId) -> RelayMessage {
    RelayMessage::Register {
        node_id,
        token_hash: token_fingerprint(TOKEN).to_vec(),
        requested_kbps: 0,
        room_tag: None,
    }
}

fn mgmt_frame(msg: &RelayMessage) -> Vec<u8> {
    let payload = encode_msg(msg).unwrap();
    let header = Header::new(
        MessageType::RelayMgmt,
        nid(0x11),
        nid(0x22),
        1,
        payload.len() as u16,
    );
    let mut out = Vec::new();
    encode_frame(&header, &payload, &mut out).unwrap();
    out
}

fn permissive() -> RelayConfig {
    RelayConfig::new(TOKEN)
        .with_window_ms(100_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(1_000)
        .with_heartbeat_timeout_ms(1_000_000)
}

type Shared = Arc<std::sync::Mutex<RelaySessionManager>>;

fn admission(config: RelayConfig) -> (RelayAdmission, Shared) {
    let manager = RelaySessionManager::with_now_ms(config, 0).unwrap();
    RelayAdmission::shared(manager)
}

fn bind(manager: &Shared, id: NodeId) {
    manager
        .lock()
        .unwrap()
        .authenticate_and_bind(id, &token_fingerprint(TOKEN))
        .unwrap();
}

#[test]
fn unauthenticated_business_frames_are_all_dropped() {
    let (filter, _) = admission(RelayConfig::new(TOKEN));
    for msg_type in [
        MessageType::Data,
        MessageType::Handshake,
        MessageType::HolePunch,
    ] {
        assert!(
            !filter.admit(nid(1), &frame(msg_type, 8)),
            "{msg_type:?} 不得豁免"
        );
    }
    let snap = filter.snapshot();
    assert_eq!(snap.rejected_packets, 3);
    assert_eq!(snap.control_rx_packets, 0);
    assert_eq!(snap.rx_packets, 0);
}

#[test]
fn register_relay_mgmt_is_allowed_before_auth() {
    let (filter, manager) = admission(RelayConfig::new(TOKEN));
    assert!(filter.admit(nid(1), &mgmt_frame(&register_msg(nid(1)))));
    // 过滤器只放行并记数，会话由状态机建立：否则任何人发 Register 就自动认证了。
    assert_eq!(manager.lock().unwrap().session_count(), 0);
    let snap = filter.snapshot();
    assert_eq!(snap.control_rx_packets, 1);
    assert_eq!(snap.rx_packets, 1);
    assert_eq!(snap.rejected_packets, 0);
}

#[test]
fn gossip_and_ping_are_allowed_for_mesh_convergence() {
    let (filter, _) = admission(RelayConfig::new(TOKEN));
    assert!(filter.admit(nid(1), &frame(MessageType::Gossip, 12)));
    assert!(filter.admit(nid(1), &frame(MessageType::Ping, 4)));
    let snap = filter.snapshot();
    assert_eq!(snap.control_rx_packets, 2);
    assert_eq!(snap.rejected_packets, 0);
    assert_eq!(snap.rx_packets, 2);
}

#[test]
fn authenticated_business_frame_is_allowed_and_accounted() {
    let (filter, manager) = admission(permissive());
    bind(&manager, nid(1));
    assert!(filter.admit(nid(1), &frame(MessageType::Data, 8)));
    let snap = filter.snapshot();
    assert_eq!(snap.rx_packets, 1);
    assert_eq!(snap.tx_packets, 1, "forward 必须同时记 tx");
    assert_eq!(snap.rejected_packets, 0);
}

#[test]
fn malformed_frames_are_rejected_before_reaching_manager() {
    let (filter, _) = admission(RelayConfig::new(TOKEN));
    assert!(!filter.admit(nid(1), &[0u8; 31]));
    let mut bad_magic = frame(MessageType::Data, 8);
    bad_magic[0] = 0x00;
    assert!(!filter.admit(nid(1), &bad_magic));
    let mut truncated = frame(MessageType::Data, 8);
    truncated.pop();
    assert!(!filter.admit(nid(1), &truncated));
    let mut extra = frame(MessageType::Data, 8);
    extra.push(0xFF);
    assert!(!filter.admit(nid(1), &extra));
    // 头部校验在过滤器内完成，故不进入 manager 的拒绝计数。
    let snap = filter.snapshot();
    assert_eq!(snap.rejected_packets, 0);
    assert_eq!(snap.rx_packets, 0);
}

#[test]
fn quota_limits_only_business_frames_not_control_frames() {
    let config = RelayConfig::new(TOKEN)
        .with_window_ms(1_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(1)
        .with_heartbeat_timeout_ms(10_000);
    let (filter, manager) = admission(config);
    bind(&manager, nid(1));

    assert!(filter.admit(nid(1), &frame(MessageType::Data, 8)));
    assert!(
        !filter.admit(nid(1), &frame(MessageType::Data, 8)),
        "业务帧超过包数配额必须拒绝"
    );
    // 控制帧仍放行，且不消耗业务配额。
    assert!(filter.admit(nid(1), &frame(MessageType::Gossip, 8)));
    assert!(filter.admit(nid(1), &mgmt_frame(&register_msg(nid(1)))));
    assert!(filter.admit(nid(1), &frame(MessageType::Ping, 4)));
    let snap = filter.snapshot();
    assert_eq!(snap.control_rx_packets, 3);
    assert_eq!(snap.rejected_packets, 1);
}

#[test]
fn allowing_control_frames_never_bypasses_business_rejection() {
    let (filter, _) = admission(RelayConfig::new(TOKEN));
    for _ in 0..10 {
        assert!(filter.admit(nid(1), &frame(MessageType::Gossip, 4)));
        assert!(filter.admit(nid(1), &mgmt_frame(&register_msg(nid(1)))));
        assert!(filter.admit(nid(1), &frame(MessageType::Ping, 4)));
    }
    assert_eq!(filter.session_count(), 0, "控制帧不得隐式建立会话");
    assert!(!filter.admit(nid(1), &frame(MessageType::Data, 8)));
    assert_eq!(filter.snapshot().rejected_packets, 1);
}

#[tokio::test]
async fn installed_filter_blocks_unauthenticated_data_in_real_router() {
    let net = MemoryNetwork::new(2);
    let (identity, tunnel) = (IdentityKey::generate(), TunnelKey::generate());
    let (router, _data_rx) = Router::new(identity, tunnel).unwrap();
    let relay_id = router.self_id();
    let (filter, _) = admission(RelayConfig::new(TOKEN));
    router.set_ingress_filter(Arc::new(filter));

    let peer = nid(9);
    let (la, lb) = net.add_link(peer, relay_id, LinkConfig::default());
    router.add_link(peer, Arc::new(lb)).await.unwrap();

    let data = frame_between(peer, relay_id, MessageType::Data, 4);
    la.send(Bytes::from(data)).await.unwrap();

    for _ in 0..50 {
        if router.ingress_dropped() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        router.ingress_dropped() >= 1,
        "生产 Router 必须在处理前调用准入钩子并丢弃未认证业务帧"
    );

    router.clear_ingress_filter();
}
