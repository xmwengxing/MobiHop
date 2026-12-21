//! ADR-0009：零知识公共盲中继（`--relay-only`）房间隔离 / 限速 / 去重 / 防放大单测。
//!
//! 覆盖验收表：缺 room_tag 拒绝、跨房间不可见、广播只在房间内、单播只在房间内、
//! 房间/节点双维限速、去重不二次转发、TTL=0 丢弃、换房间、房间容量、中继不可解密。

use std::sync::Arc;

use mobihop_crypto::aead::{KEY_LEN, TAG_LEN};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::session::{establish_session, Role, Session};
use mobihop_crypto::CryptoError;
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Flags, Header, MessageType, NodeId,
    RelayMessage, RelayReason, HEADER_LEN,
};
use mobihop_relay::{
    handle_relay_message_blind, token_fingerprint, BlindDisposition, RateLimitDimension,
    RelayConfig, RelayError, RelayMode, RelaySessionManager, RoomTag,
};
use mobihop_routing::IngressFilter;

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn tag(v: u8) -> RoomTag {
    [v; 8]
}

fn manager(config: RelayConfig) -> RelaySessionManager {
    RelaySessionManager::with_now_ms(config, 0).unwrap()
}

fn room_frame(
    src: NodeId,
    dst: NodeId,
    msg_type: MessageType,
    counter: u64,
    payload_len: usize,
) -> Vec<u8> {
    let header = Header::new(msg_type, src, dst, counter, payload_len as u16);
    let mut out = Vec::with_capacity(HEADER_LEN + payload_len);
    out.resize(HEADER_LEN, 0u8);
    header.encode(&mut out).unwrap();
    out.resize(HEADER_LEN + payload_len, 0xA5);
    out
}

fn blind_register(node: NodeId, room: Option<RoomTag>) -> RelayMessage {
    RelayMessage::Register {
        node_id: node,
        token_hash: Vec::new(),
        requested_kbps: 0,
        room_tag: room,
    }
}

fn manager_with_room(config: RelayConfig, now_ms: u64) -> (RelaySessionManager, NodeId, NodeId) {
    let mut m = RelaySessionManager::with_now_ms(config, now_ms).unwrap();
    let a = nid(0xA1);
    let b = nid(0xB2);
    m.authenticate_and_bind_blind(a, tag(0x11)).unwrap();
    m.authenticate_and_bind_blind(b, tag(0x11)).unwrap();
    (m, a, b)
}

// ---------------------------------------------------------------------------
// 1. 房间准入与隔离
// ---------------------------------------------------------------------------

#[test]
fn register_without_room_tag_is_rejected_as_room_required() {
    let mut m = manager(RelayConfig::blind());
    // 缺失标签
    let reply =
        handle_relay_message_blind(&mut m, &blind_register(nid(1), None), tag(0x11)).unwrap();
    assert_eq!(
        reply,
        RelayMessage::AuthReject {
            node_id: nid(1),
            reason: RelayReason::RoomRequired,
        }
    );
    assert_eq!(m.session_count(), 0, "缺 room_tag 不得创建会话");
    assert!(!format!("{reply:?}").contains("11111111"));

    // 全零标签（非法哨兵）同样拒绝
    let reply =
        handle_relay_message_blind(&mut m, &blind_register(nid(2), Some([0u8; 8])), tag(0x11))
            .unwrap();
    assert!(matches!(
        reply,
        RelayMessage::AuthReject {
            reason: RelayReason::RoomRequired,
            ..
        }
    ));
    assert_eq!(m.session_count(), 0);
    assert_eq!(m.snapshot().rejected_auth, 2);
}

#[test]
fn register_with_room_tag_is_accepted_without_any_token() {
    let mut m = manager(RelayConfig::blind());
    let reply =
        handle_relay_message_blind(&mut m, &blind_register(nid(1), Some(tag(0x11))), tag(0x11))
            .unwrap();
    match reply {
        RelayMessage::AuthAccept {
            node_id,
            session_id,
            heartbeat_interval_ms,
            room_limit,
            ..
        } => {
            assert_eq!(node_id, nid(1));
            assert_eq!(session_id, 1);
            assert!(heartbeat_interval_ms > 0);
            // U-26 方案 A：盲中继必须把房间容量回给客户端（默认 1 MiB/s / 2000 pkt/s）。
            let limit = room_limit.expect("盲中继 AuthAccept 必须携带 room_limit");
            assert_eq!(limit.max_bytes_per_window, 1 << 20);
            assert_eq!(limit.max_packets_per_window, 2_000);
            assert_eq!(limit.window_ms, 1_000);
            assert_eq!(limit.rejected_packets, 0);
        }
        other => panic!("期望 AuthAccept，收到 {other:?}"),
    }
    assert_eq!(m.session_count(), 1);
    assert_eq!(m.room_of(nid(1)), Some(tag(0x11)));
    assert!(format!("{:?}", m.session(nid(1)).unwrap()).contains("<redacted>"));
    // 会话 Debug 只允许出现 room_tag 前 4 字节，不允许完整标签。
    let session_debug = format!("{:?}", m.session(nid(1)).unwrap());
    assert!(session_debug.contains("11111111"));
    assert!(!session_debug.contains("1111111111111111"));
}

#[test]
fn rooms_are_isolated_and_cross_room_unicast_is_rejected() {
    let mut m = manager(RelayConfig::blind());
    let a = nid(0xA1);
    let b = nid(0xB2);
    let c = nid(0xC3);
    m.authenticate_and_bind_blind(a, tag(0x11)).unwrap();
    m.authenticate_and_bind_blind(b, tag(0x11)).unwrap();
    m.authenticate_and_bind_blind(c, tag(0x22)).unwrap();

    assert_eq!(m.room_of(a), Some(tag(0x11)));
    assert_eq!(m.room_of(c), Some(tag(0x22)));
    let x_members = m.room_members(tag(0x11));
    assert_eq!(x_members.len(), 2);
    assert!(x_members.contains(&a) && x_members.contains(&b));
    assert_eq!(m.room_members(tag(0x22)), vec![c]);
    assert!(!m.is_room_member(tag(0x22), a));
    assert!(!m.is_room_member(tag(0x11), c));

    // 跨房间单播必须拒绝（绝不泄露目标是否存在）。
    let f = room_frame(a, c, MessageType::Data, 1, 8);
    assert_eq!(m.admit_blind(a, &f, nid(0xEE)), Err(RelayError::NotMember));
    assert_eq!(m.snapshot().rejected_packets, 1);
}

#[test]
fn broadcast_only_reaches_members_of_the_same_room() {
    let (mut m, a, b) = manager_with_room(RelayConfig::blind(), 0);
    let c = nid(0xC3);
    m.authenticate_and_bind_blind(c, tag(0x22)).unwrap();

    let f = room_frame(a, NodeId::BROADCAST, MessageType::Data, 1, 8);
    let (_, disposition) = m.admit_blind(a, &f, nid(0xEE)).unwrap();
    assert_eq!(disposition, BlindDisposition::Broadcast);
    // 扇出目标是本房间除发送方外的成员：只有 b；绝不包含另一房间的 c。
    let mut members = m.room_members(tag(0x11));
    members.retain(|member| *member != a);
    assert_eq!(members, vec![b]);
    assert!(!members.contains(&c));
}

#[test]
fn unicast_within_room_is_forwarded() {
    let (mut m, a, b) = manager_with_room(RelayConfig::blind(), 0);
    let f = room_frame(a, b, MessageType::Data, 7, 8);
    let (header, disposition) = m.admit_blind(a, &f, nid(0xEE)).unwrap();
    assert_eq!(disposition, BlindDisposition::Forward);
    assert_eq!(header.dst, b);
    assert_eq!(m.stats(a).unwrap().rx_packets, 1);
    assert_eq!(m.stats(a).unwrap().tx_packets, 1, "单播准入即记一次转发");
    assert_eq!(m.room_snapshots()[0].tx_packets, 1);
}

#[test]
fn room_switch_moves_node_and_clears_old_membership() {
    let mut m = manager(RelayConfig::blind());
    let a = nid(0xA1);
    let b = nid(0xB2);
    let first = m.authenticate_and_bind_blind(a, tag(0x11)).unwrap();
    let moved = m.authenticate_and_bind_blind(a, tag(0x22)).unwrap();
    assert_ne!(first, moved, "换房间必须分配新会话号（旧会话摘除）");
    assert_eq!(m.room_of(a), Some(tag(0x22)));
    assert!(!m.is_room_member(tag(0x11), a));
    assert!(m.is_room_member(tag(0x22), a));
    assert!(m.room_is_empty(tag(0x11)));

    // 换房后旧房间的单播不得再被放行。
    let f = room_frame(a, b, MessageType::Data, 3, 8);
    m.authenticate_and_bind_blind(b, tag(0x11)).unwrap();
    assert_eq!(
        m.admit_blind(a, &f, nid(0xEE)),
        Err(RelayError::NotMember),
        "a 已在 0x22 房间，不能向 0x11 房间转发"
    );
}

#[test]
fn per_room_session_cap_is_enforced() {
    let config = RelayConfig::blind().with_max_sessions_per_room(1);
    let mut m = manager(config);
    m.authenticate_and_bind_blind(nid(1), tag(0x11)).unwrap();
    assert_eq!(
        m.register_blind(nid(2), tag(0x11)),
        Err(RelayError::TooManySessions)
    );
    assert_eq!(m.room_members(tag(0x11)), vec![nid(1)]);
}

/// P10-01：失败的换房不得把旧房间成员关系先摘掉（半迁移状态）。
#[test]
fn failed_room_switch_keeps_original_membership() {
    let config = RelayConfig::blind().with_max_sessions_per_room(1);
    let mut m = manager(config);
    let a = nid(0xA1);
    // a 在 0x11；另一个满员房间（0x22）由 c 占据。
    m.authenticate_and_bind_blind(a, tag(0x11)).unwrap();
    m.authenticate_and_bind_blind(nid(0xC3), tag(0x22)).unwrap();

    // a 从 0x11 换到已满的 0x22 → 拒绝，且必须仍在 0x11 房间里。
    assert_eq!(
        m.register_blind(a, tag(0x22)),
        Err(RelayError::TooManySessions)
    );
    assert_eq!(m.room_of(a), Some(tag(0x11)));
    assert!(m.is_room_member(tag(0x11), a));
    assert_eq!(m.room_members(tag(0x22)), vec![nid(0xC3)]);

    // 同房间内已在线成员重新注册（刷新 / 重连）不占新名额，满员房间也应成功。
    let refreshed = m.register_blind(a, tag(0x11)).unwrap();
    assert_eq!(m.room_of(a), Some(tag(0x11)));
    assert!(m.is_room_member(tag(0x11), a));
    assert_eq!(m.room_members(tag(0x11)), vec![a]);
    assert!(m.bind(a, refreshed).is_ok());
}

/// P10-01：房间数已满时换房失败同样不得摘掉旧成员关系。
#[test]
fn failed_room_capacity_switch_keeps_original_membership() {
    let config = RelayConfig::blind().with_max_rooms(1);
    let (mut m, a, b) = manager_with_room(config, 0);
    assert_eq!(
        m.register_blind(a, tag(0x22)),
        Err(RelayError::RoomCapacity)
    );
    assert_eq!(m.room_of(a), Some(tag(0x11)));
    assert!(m.is_room_member(tag(0x11), a));
    // 换房失败后 a→b 仍可正常准入（旧房间链路与成员表一致）。
    let f = room_frame(a, b, MessageType::Data, 1, 8);
    assert!(matches!(
        m.admit_blind(a, &f, nid(0xEE)),
        Ok((_, BlindDisposition::Forward))
    ));
}

#[test]
fn room_capacity_limit_returns_room_capacity() {
    let config = RelayConfig::blind().with_max_rooms(1);
    let mut m = manager(config);
    m.authenticate_and_bind_blind(nid(1), tag(0x11)).unwrap();
    assert_eq!(
        m.register_blind(nid(2), tag(0x22)),
        Err(RelayError::RoomCapacity)
    );
    assert_eq!(m.room_count(), 1);

    let reply =
        handle_relay_message_blind(&mut m, &blind_register(nid(2), Some(tag(0x22))), tag(0x22))
            .unwrap();
    assert_eq!(
        reply,
        RelayMessage::AuthReject {
            node_id: nid(2),
            reason: RelayReason::RoomCapacity,
        }
    );
}

#[test]
fn room_tag_mismatch_is_rejected() {
    let mut m = manager(RelayConfig::blind());
    m.authenticate_and_bind_blind(nid(1), tag(0x11)).unwrap();
    let reply =
        handle_relay_message_blind(&mut m, &blind_register(nid(1), Some(tag(0x22))), tag(0x11))
            .unwrap();
    assert!(matches!(
        reply,
        RelayMessage::AuthReject {
            reason: RelayReason::RoomRequired,
            ..
        }
    ));
    assert_eq!(m.room_of(nid(1)), Some(tag(0x11)), "不得跨房间迁移");
}

// ---------------------------------------------------------------------------
// 2. 限速 / 去重 / TTL
// ---------------------------------------------------------------------------

#[test]
fn per_node_rate_limit_rejects_and_counts() {
    let config = RelayConfig::blind()
        .with_window_ms(1_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(2);
    let (mut m, a, b) = manager_with_room(config, 0);
    let f = room_frame(a, b, MessageType::Data, 1, 8);
    m.admit_blind(a, &f, nid(0xEE)).unwrap();
    m.admit_blind(a, &f, nid(0xEE)).ok();
    let mut n = 2u64;
    loop {
        n += 1;
        let f = room_frame(a, b, MessageType::Data, n, 8);
        match m.admit_blind(a, &f, nid(0xEE)) {
            Err(RelayError::RateLimited {
                dimension: RateLimitDimension::Packets,
                ..
            }) => break,
            Ok(_) => continue,
            other => panic!("应命中节点包数限速，实际 {other:?}"),
        }
    }
    assert!(m.snapshot().rejected_packets >= 1);
    assert_eq!(m.room_snapshots()[0].rejected_packets, 1);
}

#[test]
fn per_room_rate_limit_rejects_room_aggregate() {
    let config = RelayConfig::blind()
        .with_window_ms(1_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(10_000)
        .with_room_max_bytes(u64::MAX)
        .with_room_max_packets(1);
    let (mut m, a, b) = manager_with_room(config, 0);
    m.admit_blind(a, &room_frame(a, b, MessageType::Data, 1, 8), nid(0xEE))
        .unwrap();
    let f = room_frame(b, a, MessageType::Data, 1, 8);
    assert!(matches!(
        m.admit_blind(b, &f, nid(0xEE)),
        Err(RelayError::RateLimited {
            dimension: RateLimitDimension::Packets,
            ..
        })
    ));
    assert_eq!(m.room_snapshots()[0].rejected_packets, 1);
}

#[test]
fn dedup_window_suppresses_identical_frame_only() {
    let (mut m, a, b) = manager_with_room(RelayConfig::blind(), 0);
    let f = room_frame(a, b, MessageType::Data, 9, 8);
    m.admit_blind(a, &f, nid(0xEE)).unwrap();
    assert_eq!(
        m.admit_blind(a, &f, nid(0xEE)),
        Err(RelayError::DuplicateFrame),
        "同一 (src,counter,payload) 必须去重"
    );

    // 相同 counter、不同载荷（hole-punch 的 nonce 变更）不得误杀。
    let mut other_payload = f.clone();
    let last = other_payload.len() - 1;
    other_payload[last] ^= 0x01;
    assert!(m.admit_blind(a, &other_payload, nid(0xEE)).is_ok());

    // 窗口之外的同一帧允许再次转发。
    m.advance_ms(2_001);
    assert!(m.admit_blind(a, &f, nid(0xEE)).is_ok());
}

/// P10-06：被限速拒绝的帧不得写入去重窗口（否则配额恢复后同一帧被误判为重复）。
#[test]
fn rate_limited_frame_does_not_poison_dedup_window() {
    let config = RelayConfig::blind()
        .with_window_ms(1_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(1)
        .with_dedup_window_ms(10_000);
    let (mut m, a, b) = manager_with_room(config, 0);
    let f1 = room_frame(a, b, MessageType::Data, 1, 8);
    let f2 = room_frame(a, b, MessageType::Data, 2, 8);
    m.admit_blind(a, &f1, nid(0xEE)).unwrap();
    // 配额已满：f2 被限速拒绝。
    assert!(matches!(
        m.admit_blind(a, &f2, nid(0xEE)),
        Err(RelayError::RateLimited { .. })
    ));
    // 配额窗口滑出后，同一帧 f2 必须能正常转发（不得报 DuplicateFrame）。
    m.advance_ms(1_001);
    assert_eq!(
        m.admit_blind(a, &f2, nid(0xEE)).unwrap().1,
        BlindDisposition::Forward
    );
    // 真正被转发过的 f2 再重放才算重复。
    assert_eq!(
        m.admit_blind(a, &f2, nid(0xEE)),
        Err(RelayError::DuplicateFrame)
    );
}

/// P10-06：`admit_blind` 权威入口拒绝帧头 src 与会话节点不符的冒名帧。
#[test]
fn admit_blind_rejects_spoofed_source_node() {
    let (mut m, a, b) = manager_with_room(RelayConfig::blind(), 0);
    // b 的会话试图发送 src=a 的帧。
    let spoofed = room_frame(a, b, MessageType::Data, 1, 8);
    assert_eq!(
        m.admit_blind(b, &spoofed, nid(0xEE)),
        Err(RelayError::NotAuthenticated)
    );
    assert_eq!(m.snapshot().rejected_packets, 1);
    assert_eq!(m.snapshot().reject_not_authed, 1);
}

/// P10-08：房间类型直方图覆盖 ADR-0022 的 DeviceCredential(0x09) / Revocation(0x0A)。
#[test]
fn room_type_hist_covers_credential_and_revocation() {
    let (mut m, a, b) = manager_with_room(RelayConfig::blind(), 0);
    for (counter, msg_type) in [
        (1u64, MessageType::DeviceCredential),
        (2, MessageType::Revocation),
    ] {
        let f = room_frame(a, b, msg_type, counter, 8);
        assert!(m.admit_blind(a, &f, nid(0xEE)).is_ok(), "{msg_type:?}");
    }
    let hist = m.room_snapshots()[0].type_hist;
    assert_eq!(hist.len(), 11);
    assert_eq!(hist[MessageType::DeviceCredential as usize], 1);
    assert_eq!(hist[MessageType::Revocation as usize], 1);
}

#[test]
fn ttl_exhausted_frames_are_dropped_before_forwarding() {
    let (mut m, a, b) = manager_with_room(RelayConfig::blind(), 0);
    let mut wire = room_frame(a, b, MessageType::Data, 1, 8);
    let mut header = Header::decode(&wire[..HEADER_LEN]).unwrap();
    header.ttl = 1;
    header.encode(&mut wire[..HEADER_LEN]).unwrap();
    assert_eq!(
        m.admit_blind(a, &wire, nid(0xEE)),
        Err(RelayError::TtlExpired)
    );

    let mut broadcast = room_frame(a, NodeId::BROADCAST, MessageType::Data, 2, 8);
    let mut header = Header::decode(&broadcast[..HEADER_LEN]).unwrap();
    header.ttl = 1;
    header.encode(&mut broadcast[..HEADER_LEN]).unwrap();
    assert_eq!(
        m.admit_blind(a, &broadcast, nid(0xEE)),
        Err(RelayError::TtlExpired)
    );
}

#[test]
fn gossip_and_ping_are_local_not_broadcast_across_rooms() {
    let (mut m, a, _b) = manager_with_room(RelayConfig::blind(), 0);
    let c = nid(0xC3);
    m.authenticate_and_bind_blind(c, tag(0x22)).unwrap();

    let gossip = room_frame(a, NodeId::BROADCAST, MessageType::Gossip, 5, 8);
    let (_, disposition) = m.admit_blind(a, &gossip, nid(0xEE)).unwrap();
    assert_eq!(
        disposition,
        BlindDisposition::Local,
        "Gossip 交由本房间 Router 分发（不跨房间扇出）"
    );
    let ping = room_frame(a, nid(0xEE), MessageType::Ping, 6, 8);
    assert_eq!(
        m.admit_blind(a, &ping, nid(0xEE)).unwrap().1,
        BlindDisposition::Local
    );
}

// ---------------------------------------------------------------------------
// 3. 零知识：中继不可解密 / 只读头
// ---------------------------------------------------------------------------

#[test]
fn relay_only_reads_header_and_can_never_decrypt() {
    let init_identity = IdentityKey::generate();
    let resp_identity = IdentityKey::generate();
    let init_tunnel = TunnelKey::generate();
    let resp_tunnel = TunnelKey::generate();
    let psk = [9u8; 32];
    let (mut initiator, mut responder) = establish_session(
        b"mobihop-blind-relay-test",
        &psk,
        &psk,
        &init_tunnel,
        &resp_tunnel,
    )
    .unwrap();

    let src = init_identity.node_id();
    let dst = resp_identity.node_id();
    let plaintext: &[u8] = b"secret ip packet payload";
    let payload_len = plaintext.len() + TAG_LEN;
    let counter = initiator.send_counter();
    let header = Header::new(MessageType::Data, src, dst, counter, payload_len as u16)
        .with_flags(Flags::empty().with_encrypted(true));
    let aad = header.aad_bytes().unwrap();
    let (_, ciphertext) = initiator.encrypt(&aad, plaintext).unwrap();
    let mut wire = Vec::new();
    encode_frame(&header, &ciphertext, &mut wire).unwrap();

    let mut m = manager(RelayConfig::blind());
    m.authenticate_and_bind_blind(src, tag(0x11)).unwrap();
    m.authenticate_and_bind_blind(dst, tag(0x11)).unwrap();

    let (parsed, disposition) = m.admit_blind(src, &wire, nid(0xEE)).unwrap();
    assert_eq!(disposition, BlindDisposition::Forward);
    assert!(parsed.flags.encrypted());
    // 中继从不改写载荷字节（转发由 Router 零拷贝完成，只动 32B 头）。
    assert_eq!(&wire[HEADER_LEN..], ciphertext.as_slice());

    // 中继侧没有任何会话密钥：用它自己的「会话」解密必然失败。
    let mut relay_side = Session::from_data_key(&[0u8; KEY_LEN], 1, Role::Responder);
    let (rx_header, rx_payload) = decode_frame(&wire).unwrap();
    let rx_aad = rx_header.aad_bytes().unwrap();
    assert!(matches!(
        relay_side.decrypt(rx_header.counter, &rx_aad, rx_payload),
        Err(CryptoError::Decrypt)
    ));
    // 端节点仍能正常解密（证明这确实是端到端密文）。
    assert_eq!(
        responder
            .decrypt(rx_header.counter, &rx_aad, rx_payload)
            .unwrap()
            .as_slice(),
        plaintext
    );
}

// ---------------------------------------------------------------------------
// 5. 真实 UDP 起服：盲中继房间转发 / 隔离 / 拒绝
// ---------------------------------------------------------------------------

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mobihop_proto::MAX_FRAME;
use mobihop_relay::{RelayServer, RelayServerConfig};
use tokio::net::UdpSocket;

fn tmp_dir(tag_name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/mh-relay-blind-tests")
        .join(format!("{tag_name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn blind_server_config(dir: PathBuf, admission: RelayConfig) -> RelayServerConfig {
    RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        seeds: Vec::new(),
        admission,
        tcp_listen: None,
        ws_listen: Vec::new(),
    }
}

fn mgmt_wire(src: NodeId, dst: NodeId, msg: &RelayMessage) -> Vec<u8> {
    let payload = encode_msg(msg).unwrap();
    let header = Header::new(MessageType::RelayMgmt, src, dst, 1, payload.len() as u16);
    let mut out = Vec::new();
    encode_frame(&header, &payload, &mut out).unwrap();
    out
}

async fn recv_mgmt(sock: &UdpSocket) -> RelayMessage {
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = sock.recv_from(&mut buf).await.expect("recv_from");
            let Ok((header, payload)) = decode_frame(&buf[..n]) else {
                continue;
            };
            if header.msg_type != MessageType::RelayMgmt {
                continue;
            }
            if let Ok(msg) = decode_msg::<RelayMessage>(payload) {
                return msg;
            }
        }
    })
    .await
    .expect("5s 内未收到 RelayMgmt 回帧")
}

async fn register_blind_client(
    sock: &UdpSocket,
    server: SocketAddr,
    node: NodeId,
    room: Option<RoomTag>,
) -> SocketAddr {
    sock.send_to(
        &mgmt_wire(node, NodeId([0xEE; 8]), &blind_register(node, room)),
        server,
    )
    .await
    .unwrap();
    let reply = recv_mgmt(sock).await;
    match reply {
        RelayMessage::AuthAccept {
            node_id,
            observed_addr,
            ..
        } => {
            assert_eq!(node_id, node);
            let local = sock.local_addr().unwrap();
            assert_eq!(
                observed_addr.map(SocketAddr::from),
                Some(local),
                "盲中继 AuthAccept 必须回传观察到的真实 UDP 源地址"
            );
            local
        }
        other => panic!("期望 AuthAccept，收到 {other:?}"),
    }
}

/// 裸 UDP 客户端不会回应中继的活性 Ping；发一条空 Gossip 刷新 `last_seen`，
/// 避免测试期间的 2s 活性超时把成员链路摘掉（真实节点由 Router 维护 Ping/Pong）。
async fn refresh_link(sock: &UdpSocket, node: NodeId, relay: NodeId, relay_addr: SocketAddr) {
    let payload = encode_msg(&mobihop_routing::GossipMessage {
        descriptors: Vec::new(),
        fragment: None,
        digest: None,
        need_sync: None,
    })
    .unwrap();
    let header = Header::new(MessageType::Gossip, node, relay, 0, payload.len() as u16);
    let mut out = Vec::new();
    encode_frame(&header, &payload, &mut out).unwrap();
    sock.send_to(&out, relay_addr).await.unwrap();
}

/// 等一条来自 `src`、发往 `dst` 的 `Data` 帧；忽略中继自身的 Gossip / Ping。
async fn recv_data(sock: &UdpSocket, src: NodeId, dst: NodeId) -> Header {
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (n, _) = sock.recv_from(&mut buf).await.expect("recv_from");
            let Ok((header, _payload)) = decode_frame(&buf[..n]) else {
                continue;
            };
            if header.msg_type == MessageType::Data && header.src == src && header.dst == dst {
                return header;
            }
        }
    })
    .await
    .expect("3s 内未收到期望的 Data 帧")
}

/// 断言在 `window` 内**没有**来自 `src` 的 Data 帧（用于房间隔离）。
async fn expect_no_data(sock: &UdpSocket, src: NodeId, window: Duration) {
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Err(_) => return,
            Ok(Ok((n, _))) => {
                if let Ok((header, _)) = decode_frame(&buf[..n]) {
                    assert!(
                        !(header.msg_type == MessageType::Data && header.src == src),
                        "另一房间的节点不得看到该房间的数据帧"
                    );
                }
            }
            Ok(Err(_)) => return,
        }
    }
}

#[tokio::test]
async fn real_udp_blind_room_forwarding_and_isolation() {
    let dir = tmp_dir("blind-udp");
    let server = RelayServer::start(blind_server_config(dir.clone(), RelayConfig::blind()))
        .await
        .unwrap();
    assert!(server.is_blind());
    let listen = server.local_addr();
    let relay_id = server.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = nid(0xA1);
    let b = nid(0xB2);
    let c = nid(0xC3);

    // A/B 同房间，C 在另一房间。
    register_blind_client(&sock_a, listen, a, Some(tag(0x11))).await;
    register_blind_client(&sock_b, listen, b, Some(tag(0x11))).await;
    register_blind_client(&sock_c, listen, c, Some(tag(0x22))).await;
    // 缺 room_tag：必须回 RoomRequired，且不建会话。
    let sock_d = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock_d
        .send_to(
            &mgmt_wire(nid(0xD4), relay_id, &blind_register(nid(0xD4), None)),
            listen,
        )
        .await
        .unwrap();
    assert_eq!(
        recv_mgmt(&sock_d).await,
        RelayMessage::AuthReject {
            node_id: nid(0xD4),
            reason: RelayReason::RoomRequired,
        }
    );

    assert_eq!(server.room_count(), 2);
    assert!(server.room_has_member(tag(0x11), a).await);
    assert!(server.room_has_member(tag(0x22), c).await);
    assert!(!server.room_has_member(tag(0x11), c).await);

    // 裸 UDP 客户端不回应活性 Ping：每次转发前刷新成员链路。
    refresh_link(&sock_a, a, relay_id, listen).await;
    refresh_link(&sock_b, b, relay_id, listen).await;

    // 1) 房间内单播：B 收到，C 收不到。
    let unicast = room_frame(a, b, MessageType::Data, 1, 16);
    sock_a.send_to(&unicast, listen).await.unwrap();
    let got = recv_data(&sock_b, a, b).await;
    assert!(got.flags.relayed(), "单播转发必须置 Relayed");
    expect_no_data(&sock_c, a, Duration::from_millis(300)).await;

    // 2) 房间广播：B 收到（TTL 递减），C 绝不可见。
    refresh_link(&sock_b, b, relay_id, listen).await;
    let broadcast = room_frame(a, NodeId::BROADCAST, MessageType::Data, 2, 16);
    sock_a.send_to(&broadcast, listen).await.unwrap();
    let got = recv_data(&sock_b, a, NodeId::BROADCAST).await;
    assert!(got.dst.is_broadcast());
    assert_eq!(got.ttl, 16 - 1, "房间广播扇出必须递减 TTL");
    assert!(got.flags.relayed());
    expect_no_data(&sock_c, a, Duration::from_millis(300)).await;

    // 3) 跨房间单播：不得转发给 C。
    refresh_link(&sock_b, b, relay_id, listen).await;
    let cross = room_frame(a, c, MessageType::Data, 3, 16);
    sock_a.send_to(&cross, listen).await.unwrap();
    expect_no_data(&sock_c, a, Duration::from_millis(300)).await;

    // 4) 统计按房间聚合且互不串台。
    let snaps = server.room_snapshots();
    assert_eq!(snaps.len(), 2);
    let x = snaps.iter().find(|s| s.tag == tag(0x11)).unwrap();
    let y = snaps.iter().find(|s| s.tag == tag(0x22)).unwrap();
    assert_eq!(x.active_members, 2);
    assert_eq!(y.active_members, 1);
    assert!(x.rx_packets >= 2);
    assert_eq!(y.rx_packets, 0, "另一房间不得见到任何跨房间流量");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn real_udp_empty_room_is_recycled_after_disconnect() {
    let dir = tmp_dir("blind-recycle");
    let server = RelayServer::start(blind_server_config(dir.clone(), RelayConfig::blind()))
        .await
        .unwrap();
    let listen = server.local_addr();
    let relay_id = server.node_id();
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = nid(0xA1);
    register_blind_client(&sock_a, listen, a, Some(tag(0x11))).await;
    assert_eq!(server.room_count(), 1);
    assert!(server.room_has_member(tag(0x11), a).await);

    // 主动断开 → 会话立即摘除；空房由 1s 对账任务回收（含链路 / 准入钩子）。
    let disconnect = RelayMessage::Disconnect {
        node_id: a,
        reason: RelayReason::PeerGone,
    };
    sock_a
        .send_to(&mgmt_wire(a, relay_id, &disconnect), listen)
        .await
        .unwrap();

    let mut recycled = false;
    for _ in 0..20 {
        if server.room_count() == 0 {
            recycled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(recycled, "空房必须在 1s 对账内被回收");
    assert_eq!(server.snapshot().active_sessions, 0);
    assert!(server.manager().lock().unwrap().room_is_empty(tag(0x11)));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn real_udp_same_node_switches_room() {
    let dir = tmp_dir("blind-switch");
    let server = RelayServer::start(blind_server_config(dir.clone(), RelayConfig::blind()))
        .await
        .unwrap();
    let listen = server.local_addr();
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = nid(0xA1);
    register_blind_client(&sock_a, listen, a, Some(tag(0x11))).await;
    assert!(server.room_has_member(tag(0x11), a).await);

    // 同一 node 从同一地址重新 Register 到另一房间：先摘旧链路，再进新房间。
    sock_a
        .send_to(
            &mgmt_wire(a, server.node_id(), &blind_register(a, Some(tag(0x22)))),
            listen,
        )
        .await
        .unwrap();
    match recv_mgmt(&sock_a).await {
        RelayMessage::AuthAccept { node_id, .. } => assert_eq!(node_id, a),
        other => panic!("换房应回 AuthAccept，收到 {other:?}"),
    }
    assert!(server.room_has_member(tag(0x22), a).await);
    assert!(!server.room_has_member(tag(0x11), a).await);
    // 旧房间在 1s 对账内被回收。
    for _ in 0..20 {
        if server.room_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(server.room_count(), 1, "旧房间无成员后被回收");
    // 空房分片同时从 manager 删除（释放 max_rooms 容量），只留新房间。
    let rooms = server.room_snapshots();
    assert_eq!(rooms.len(), 1);
    assert_eq!(rooms[0].tag, tag(0x22));
    assert_eq!(rooms[0].active_members, 1);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn real_udp_blind_room_rate_limit_drops_and_counts() {
    let dir = tmp_dir("blind-rate");
    let admission = RelayConfig::blind()
        .with_window_ms(1_000)
        .with_room_max_bytes(MAX_FRAME as u64)
        .with_room_max_packets(3);
    let server = RelayServer::start(blind_server_config(dir.clone(), admission))
        .await
        .unwrap();
    let listen = server.local_addr();
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = nid(0xA1);
    let b = nid(0xB2);
    register_blind_client(&sock_a, listen, a, Some(tag(0x11))).await;
    register_blind_client(&sock_b, listen, b, Some(tag(0x11))).await;

    // 裸 UDP 客户端不回应活性 Ping：发一帧 Gossip 刷新 B 的成员链路。
    refresh_link(&sock_b, b, server.node_id(), listen).await;

    // 房间包数上限 3（含 B 的刷新 Gossip）：窗口内第 4 帧必须被丢弃并计数。
    for counter in 1..=4u64 {
        let f = room_frame(a, b, MessageType::Data, counter, 8);
        sock_a.send_to(&f, listen).await.unwrap();
    }
    // B 的 Gossip 占 1 个配额，随后两帧可转发，第四帧被限速。
    let _ = recv_data(&sock_b, a, b).await;
    let _ = recv_data(&sock_b, a, b).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let snap = server.snapshot();
    assert!(
        snap.rejected_packets >= 1,
        "房间限速必须计入 rejected_packets"
    );
    let rooms = server.room_snapshots();
    assert!(rooms[0].rejected_packets >= 1);
    assert_eq!(
        rooms[0].rx_packets, 3,
        "B 的刷新 Gossip + 两帧业务 = 3 个准入，第四帧被房间限速"
    );

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blind_admission_scope_rejects_cross_room_and_mgmt() {
    let manager = Arc::new(std::sync::Mutex::new(
        RelaySessionManager::with_now_ms(RelayConfig::blind(), 0).unwrap(),
    ));
    let room = tag(0x11);
    let self_id = nid(0xEE);
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let filter = mobihop_relay::BlindAdmission::new(Arc::clone(&manager), room, self_id, tx);
    let a = nid(0xA1);
    let b = nid(0xB2);
    let c = nid(0xC3);
    {
        let mut m = manager.lock().unwrap();
        m.authenticate_and_bind_blind(a, room).unwrap();
        m.authenticate_and_bind_blind(b, room).unwrap();
        m.authenticate_and_bind_blind(c, tag(0x22)).unwrap();
    }

    // 同房间单播放行（交给 Router 零拷贝转发）。
    assert!(filter.admit(a, &room_frame(a, b, MessageType::Data, 1, 8)));
    // 跨房间单播拒绝。
    assert!(!filter.admit(a, &room_frame(a, c, MessageType::Data, 2, 8)));
    // 0x06 一律不进入 Router（盲中继管理面在 Router 之外）。
    let register = encode_msg(&blind_register(a, Some(room))).unwrap();
    let mut mgmt = Vec::new();
    let header = Header::new(MessageType::RelayMgmt, a, self_id, 3, register.len() as u16);
    encode_frame(&header, &register, &mut mgmt).unwrap();
    assert!(!filter.admit(a, &mgmt));

    // 广播进入扇出通道，且不再进入 Router。
    let broadcast = room_frame(a, NodeId::BROADCAST, MessageType::Data, 4, 8);
    assert!(!filter.admit(a, &broadcast));
    let req = rx.try_recv().expect("广播必须进入扇出通道");
    assert_eq!(req.room, room);
    assert_eq!(req.except, a);
    let (fwd_header, _) = decode_frame(&req.frame).unwrap();
    assert!(fwd_header.dst.is_broadcast());
    assert!(fwd_header.ttl < 16, "广播扇出必须递减 TTL");
    assert!(fwd_header.flags.relayed());
}

#[test]
fn room_broadcast_queue_is_bounded_and_counts_drops() {
    // H0-3：房间广播队列有界（4096）。这里用容量 1 + 永不消费的假消费者，
    // 断言满时丢广播并计数，而不是无界增长。
    let manager = Arc::new(std::sync::Mutex::new(
        RelaySessionManager::with_now_ms(RelayConfig::blind(), 0).unwrap(),
    ));
    let room = tag(0x11);
    let self_id = nid(0xEE);
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let filter = mobihop_relay::BlindAdmission::new(Arc::clone(&manager), room, self_id, tx);
    let a = nid(0xA1);
    let b = nid(0xB2);
    {
        let mut m = manager.lock().unwrap();
        m.authenticate_and_bind_blind(a, room).unwrap();
        m.authenticate_and_bind_blind(b, room).unwrap();
    }

    let before = mobihop_relay::room::room_broadcast_drops();
    for nonce in 1..=3 {
        assert!(
            !filter.admit(
                a,
                &room_frame(a, NodeId::BROADCAST, MessageType::Data, nonce, 8)
            ),
            "广播不进入 Router（由扇出任务发出）"
        );
    }
    assert_eq!(
        mobihop_relay::room::room_broadcast_drops() - before,
        2,
        "容量 1 时第 2/3 帧应被丢弃并计数"
    );
}

#[test]
fn blind_manager_rejects_token_register_and_token_mode_rejects_blind_register() {
    let mut blind = manager(RelayConfig::blind());
    assert_eq!(
        blind.register(nid(1), token_fingerprint("token-abcdefgh").as_ref()),
        Err(RelayError::RoomRequired)
    );
    let mut token = manager(RelayConfig::new("token-abcdefgh"));
    assert_eq!(
        token.register_blind(nid(2), tag(0x11)),
        Err(RelayError::RoomRequired)
    );
    assert_eq!(token.config().mode(), RelayMode::Token);
}

#[test]
fn blind_config_defaults_match_adr_limits() {
    let config = RelayConfig::blind();
    assert!(config.is_blind());
    assert_eq!(config.mode(), RelayMode::Blind);
    assert_eq!(config.token_len(), 0);
    assert_eq!(config.room_max_bytes_per_window, 1 << 20);
    assert_eq!(config.room_max_packets_per_window, 2_000);
    assert_eq!(config.max_sessions_per_room, 256);
    assert_eq!(config.max_rooms, 256);
    config.validate().unwrap();
    assert!(!format!("{config:?}").contains("relay-supersecret"));
}

#[test]
fn expire_removes_room_membership() {
    let config = RelayConfig::blind().with_heartbeat_timeout_ms(100);
    let (mut m, a, b) = manager_with_room(config, 0);
    m.advance_ms(150);
    assert_eq!(m.expire_detailed().len(), 2, "两个成员都应因心跳超时被摘除");
    assert!(m.room_is_empty(tag(0x11)));
    assert_eq!(m.room_of(a), None);
    assert_eq!(m.room_of(b), None);
    assert!(m.room_snapshots()[0].active_members == 0);
}

#[test]
fn room_snapshot_counts_are_per_room() {
    let mut m = manager(RelayConfig::blind());
    m.authenticate_and_bind_blind(nid(1), tag(0x11)).unwrap();
    m.authenticate_and_bind_blind(nid(2), tag(0x22)).unwrap();
    m.admit_blind(
        nid(1),
        &room_frame(nid(1), NodeId::BROADCAST, MessageType::Data, 1, 8),
        nid(0xEE),
    )
    .unwrap();

    let snaps = m.room_snapshots();
    assert_eq!(snaps.len(), 2);
    // 房间 0x11 有一条广播准入，0x22 没有任何流量。
    assert_eq!(snaps[0].tag, tag(0x11));
    assert_eq!(snaps[0].active_members, 1);
    assert_eq!(snaps[0].rx_packets, 1);
    assert_eq!(snaps[1].tag, tag(0x22));
    assert_eq!(snaps[1].rx_packets, 0);
    assert_eq!(snaps[0].tag_prefix.len(), 8);
}

/// N2：盲中继应答 `Discover`，不建会话、不建房间；应答必须不大于请求（防反射放大）。
#[tokio::test]
async fn real_udp_discover_returns_relay_id_without_session() {
    let dir = tmp_dir("blind-discover");
    let server = RelayServer::start(blind_server_config(dir.clone(), RelayConfig::blind()))
        .await
        .unwrap();
    let listen = server.local_addr();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let me = nid(0xD1);
    let request = mgmt_wire(
        me,
        // 客户端此时还不知道中继 NodeId：dst 全零，靠 pump 不看 dst 才能应答。
        NodeId([0u8; 8]),
        &RelayMessage::Discover {
            node_id: me,
            version: 1,
            room_tag: Some(tag(0x11)),
        },
    );
    sock.send_to(&request, listen).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("5s 内未收到发现应答")
        .unwrap();
    assert_eq!(from, listen);
    assert!(
        n <= request.len(),
        "发现应答 {n}B 大于请求 {}B，存在放大风险",
        request.len()
    );
    let (header, payload) = decode_frame(&buf[..n]).unwrap();
    assert_eq!(header.msg_type, MessageType::RelayMgmt);
    assert_eq!(header.src, server.node_id());
    assert_eq!(header.dst, me);
    match decode_msg::<RelayMessage>(payload).unwrap() {
        RelayMessage::DiscoverReply {
            node_id,
            version,
            room_tag,
        } => {
            assert_eq!(node_id, server.node_id());
            assert_eq!(version, 1);
            assert_eq!(room_tag, None, "发现应答不得泄露房间标签");
        }
        other => panic!("应回 DiscoverReply，收到 {other:?}"),
    }
    // 发现不建会话、不建房间。
    assert_eq!(server.room_count(), 0);
    // 每源 5 秒 1 次：同源立即重发必须被静默丢弃。
    sock.send_to(&request, listen).await.unwrap();
    let second = tokio::time::timeout(Duration::from_millis(800), sock.recv_from(&mut buf)).await;
    assert!(second.is_err(), "5 秒窗口内的第二次发现必须被限速");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// P10-05：Disconnect 必须来自成员登记地址；伪造源的 Disconnect 不得踢掉在线成员。
#[tokio::test]
async fn spoofed_disconnect_from_other_source_is_ignored() {
    let dir = tmp_dir("blind-disconnect-bind");
    let server = RelayServer::start(blind_server_config(dir.clone(), RelayConfig::blind()))
        .await
        .unwrap();
    let listen = server.local_addr();
    let relay_id = server.node_id();
    let node = nid(0xD2);
    let room = tag(0x55);
    let honest = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    register_blind_client(&honest, listen, node, Some(room)).await;
    assert_eq!(server.room_snapshots()[0].active_members, 1);

    // 另一个源地址伪造同 NodeId 的 Disconnect → 必须被忽略。
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let spoof = mgmt_wire(
        node,
        relay_id,
        &RelayMessage::Disconnect {
            node_id: node,
            reason: RelayReason::PeerGone,
        },
    );
    attacker.send_to(&spoof, listen).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        server.room_snapshots()[0].active_members,
        1,
        "非登记地址的 Disconnect 不得踢掉在线成员"
    );

    // 成员本人从登记地址断开 → 生效。
    honest.send_to(&spoof, listen).await.unwrap();
    let mut removed = false;
    for _ in 0..50 {
        if server
            .room_snapshots()
            .first()
            .is_none_or(|r| r.active_members == 0)
        {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(removed, "登记地址的 Disconnect 必须移除成员");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
