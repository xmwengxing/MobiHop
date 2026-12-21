//! M6 专用中继服务器集成测试：准入 / 认证 / 限速 / 统计 / 健康检查 / 不可解密。
//!
//! 时钟全部通过 `with_now_ms` / `advance_ms` 注入，保证确定性（不依赖真实墙钟）。

use mobihop_crypto::aead::{KEY_LEN, TAG_LEN};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::session::{establish_session, Role, Session};
use mobihop_crypto::CryptoError;
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Flags, Header, MessageType, NodeId,
    RelayMessage, RelayReason, RelayStats, HEADER_LEN, MAX_FRAME,
};
use mobihop_relay::{
    constant_time_eq, token_fingerprint, verify_token, QuotaWindow, RateLimitDimension,
    RelayAuthState, RelayConfig, RelayError, RelayProfile, RelaySessionManager, RelaySnapshot,
    MIN_TOKEN_LEN, RELAY_PROFILE,
};
use mobihop_routing::CAP_RELAY;

const TOKEN: &str = "relay-supersecret-token-2026";

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn fingerprint(token: &str) -> Vec<u8> {
    token_fingerprint(token).to_vec()
}

/// 构造合法线速帧：32B 头 + `payload_len` 字节任意载荷。
/// 中继只会读头部，载荷内容对准入结果无影响。
fn frame(msg_type: MessageType, payload_len: usize) -> Vec<u8> {
    let header = Header::new(msg_type, nid(0x11), nid(0x22), 1, payload_len as u16);
    let mut out = Vec::with_capacity(HEADER_LEN + payload_len);
    out.resize(HEADER_LEN, 0u8);
    header.encode(&mut out).unwrap();
    out.resize(HEADER_LEN + payload_len, 0xA5);
    out
}

fn manager() -> RelaySessionManager {
    RelaySessionManager::with_now_ms(RelayConfig::new(TOKEN), 0).unwrap()
}

fn manager_with(config: RelayConfig, now_ms: u64) -> RelaySessionManager {
    RelaySessionManager::with_now_ms(config, now_ms).unwrap()
}

/// 宽松配额（只测准入，不测限速）。
fn permissive() -> RelayConfig {
    RelayConfig::new(TOKEN)
        .with_window_ms(100_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(1_000)
        .with_heartbeat_timeout_ms(1_000_000)
}

// ---------------------------------------------------------------------------
// 1. 令牌认证
// ---------------------------------------------------------------------------

#[test]
fn correct_token_registers_binds_and_admits() {
    let mut m = manager();
    let id = nid(1);
    let sid = m.register(id, &fingerprint(TOKEN)).unwrap();
    assert_eq!(m.session(id).unwrap().auth_state(), RelayAuthState::Pending);
    // 未绑定前仍不准入。
    assert_eq!(
        m.admit(id, &frame(MessageType::Data, 8)),
        Err(RelayError::NotAuthenticated)
    );

    m.bind(id, sid).unwrap();
    assert_eq!(
        m.session(id).unwrap().auth_state(),
        RelayAuthState::Authenticated
    );
    let header = m.forward(id, &frame(MessageType::Data, 8)).unwrap();
    assert_eq!(header.msg_type, MessageType::Data);
    assert_eq!(m.session(id).unwrap().session_id(), sid);
    assert_eq!(m.session(id).unwrap().bound_at_ms(), 0);
    assert_eq!(m.session(id).unwrap().fingerprint_len(), 32);
}

#[test]
fn wrong_token_is_rejected_and_never_leaks() {
    let mut m = manager();
    let err = m
        .register(nid(1), &fingerprint("wrong-token-abcdefgh"))
        .unwrap_err();
    assert_eq!(err, RelayError::InvalidToken);
    assert!(!err.to_string().contains(TOKEN));
    assert_eq!(m.session_count(), 0);
    assert_eq!(m.snapshot().rejected_auth, 1);

    // 长度错误 / 空摘要一律拒绝，且不创建会话。
    assert_eq!(m.register(nid(2), &[0u8; 3]), Err(RelayError::InvalidToken));
    assert_eq!(m.register(nid(3), &[]), Err(RelayError::InvalidToken));

    // 令牌原文既不出现在配置 Debug、会话 Debug，也不出现在错误里。
    let config = RelayConfig::new(TOKEN);
    let config_debug = format!("{config:?}");
    assert!(!config_debug.contains(TOKEN));
    assert!(config_debug.contains("<redacted>"));

    m.authenticate_and_bind(nid(9), &fingerprint(TOKEN))
        .unwrap();
    let session_debug = format!("{:?}", m.session(nid(9)).unwrap());
    assert!(!session_debug.contains(TOKEN));
    assert!(session_debug.contains("<redacted>"));
}

#[test]
fn constant_time_compare_is_total_and_exact() {
    let a = [0x5Au8; 32];
    assert!(constant_time_eq(&a, &a));
    assert!(constant_time_eq(&[], &[]));

    let mut first_bit = a;
    first_bit[0] ^= 0x01;
    assert!(!constant_time_eq(&a, &first_bit), "首字节差异必须被检出");

    let mut last_bit = a;
    last_bit[31] ^= 0x80;
    assert!(
        !constant_time_eq(&a, &last_bit),
        "末字节差异也必须被检出：逐字节 fold 不得短路"
    );
    assert!(!constant_time_eq(&a, &a[..31]), "长度不同必须拒绝");

    // 存在性证明：比较的是 BLAKE3 摘要而非明文字符串。
    // 取一个恰好 32B 的令牌，若实现误用 `token.as_bytes() == presented` 就会误判通过。
    let token32 = "0123456789abcdef0123456789abcdef";
    assert!(!verify_token(token32, token32.as_bytes()));
    assert!(verify_token(token32, &token_fingerprint(token32)));
    assert!(verify_token(TOKEN, &token_fingerprint(TOKEN)));
    assert!(!verify_token(
        TOKEN,
        &token_fingerprint("other-token-12345678")
    ));
    assert!(!verify_token(TOKEN, &[]));
}

// ---------------------------------------------------------------------------
// 2. 配额 / 限速 / 窗口恢复
// ---------------------------------------------------------------------------

#[test]
fn byte_quota_rate_limits() {
    let f = frame(MessageType::Data, 120);
    let config = RelayConfig::new(TOKEN)
        .with_window_ms(1_000)
        .with_max_bytes(f.len() as u64) // 恰好容纳一帧
        .with_max_packets(1_000)
        .with_heartbeat_timeout_ms(10_000);
    let mut m = manager_with(config, 0);
    let id = nid(1);
    m.authenticate_and_bind(id, &fingerprint(TOKEN)).unwrap();

    m.admit(id, &f).unwrap();
    match m.admit(id, &f) {
        Err(RelayError::RateLimited {
            dimension: RateLimitDimension::Bytes,
            retry_after_ms,
        }) => assert_eq!(retry_after_ms, 1_000),
        other => panic!("应命中字节限速，实际为 {other:?}"),
    }
    // 被限速的帧不得计入统计。
    assert_eq!(m.snapshot().rx_packets, 1);
    assert_eq!(m.snapshot().rejected_packets, 1);
}

#[test]
fn packet_quota_rate_limits() {
    let config = RelayConfig::new(TOKEN)
        .with_window_ms(1_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(2)
        .with_heartbeat_timeout_ms(10_000);
    let mut m = manager_with(config, 0);
    let id = nid(1);
    m.authenticate_and_bind(id, &fingerprint(TOKEN)).unwrap();
    let f = frame(MessageType::Data, 1);

    m.admit(id, &f).unwrap();
    m.admit(id, &f).unwrap();
    assert!(matches!(
        m.admit(id, &f),
        Err(RelayError::RateLimited {
            dimension: RateLimitDimension::Packets,
            ..
        })
    ));
}

#[test]
fn sliding_window_recovers_after_advance() {
    let config = RelayConfig::new(TOKEN)
        .with_window_ms(1_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(1)
        .with_heartbeat_timeout_ms(10_000);
    let mut m = manager_with(config, 0);
    let id = nid(1);
    m.authenticate_and_bind(id, &fingerprint(TOKEN)).unwrap();
    let f = frame(MessageType::Data, 1);

    m.admit(id, &f).unwrap();
    assert!(m.admit(id, &f).is_err(), "窗口内必须限速");

    m.advance_ms(999);
    match m.admit(id, &f) {
        Err(RelayError::RateLimited { retry_after_ms, .. }) => assert_eq!(retry_after_ms, 1),
        other => panic!("未满一个窗口仍应限速，实际为 {other:?}"),
    }

    m.advance_ms(1); // now = 1000，最旧帧滑出窗口
    assert!(m.admit(id, &f).is_ok(), "最旧帧滑出窗口后应恢复");
    assert_eq!(m.session(id).unwrap().window_packets(), 1);
}

#[test]
fn quota_window_prunes_exactly() {
    let mut w = QuotaWindow::default();
    w.push(0, 100);
    w.push(500, 200);
    w.push(1_000, 300);
    w.prune(1_000, 1_000);
    assert_eq!(w.packets(), 2);
    assert_eq!(w.bytes(), 500);
    assert_eq!(w.oldest_ts(), Some(500));
    w.prune(1_500, 1_000);
    assert_eq!(w.packets(), 1);
    assert_eq!(w.oldest_ts(), Some(1_000));
    w.prune(3_000, 1_000);
    assert_eq!(w.packets(), 0);
    assert_eq!(w.oldest_ts(), None);
}

// ---------------------------------------------------------------------------
// 3. 流量统计 / 健康检查
// ---------------------------------------------------------------------------

#[test]
fn traffic_stats_are_exact() {
    let mut m = manager_with(permissive(), 0);
    let a = nid(1);
    let b = nid(2);
    m.authenticate_and_bind(a, &fingerprint(TOKEN)).unwrap();
    m.authenticate_and_bind(b, &fingerprint(TOKEN)).unwrap();

    let f1 = frame(MessageType::Data, 10);
    let f2 = frame(MessageType::Data, 20);
    m.forward(a, &f1).unwrap();
    m.forward(a, &f2).unwrap();
    m.forward(b, &f1).unwrap();

    let sa = m.stats(a).unwrap();
    assert_eq!(sa.rx_bytes, (f1.len() + f2.len()) as u64);
    assert_eq!(sa.rx_packets, 2);
    assert_eq!(sa.tx_bytes, (f1.len() + f2.len()) as u64);
    assert_eq!(sa.tx_packets, 2);
    assert_eq!(sa, m.session(a).unwrap().stats());

    let sb = m.stats(b).unwrap();
    assert_eq!(sb.rx_packets, 1);
    assert_eq!(sb.tx_packets, 1);
    assert_eq!(sb.rx_bytes, f1.len() as u64);

    let snap: RelaySnapshot = m.snapshot();
    assert_eq!(snap.active_sessions, 2);
    assert_eq!(snap.total_sessions, 2);
    assert_eq!(snap.rx_packets, 3);
    assert_eq!(snap.tx_packets, 3);
    assert_eq!(snap.rx_bytes, (f1.len() * 2 + f2.len()) as u64);
    assert_eq!(snap.tx_bytes, snap.rx_bytes);
    assert_eq!(snap.expired_sessions, 0);

    // 会话统计可直接装入 0x06 Stats 消息并线上回环。
    let msg = RelayMessage::Stats {
        node_id: a,
        stats: sa,
        observed_addr: None,
    };
    let wire = encode_msg(&msg).unwrap();
    assert!(wire.len() <= MAX_FRAME);
    assert_eq!(decode_msg::<RelayMessage>(&wire).unwrap(), msg);
}

#[test]
fn heartbeat_timeout_rejects_admit_and_can_recover() {
    let config = RelayConfig::new(TOKEN)
        .with_window_ms(100_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(1_000)
        .with_heartbeat_timeout_ms(500);
    let mut m = manager_with(config, 0);
    let id = nid(1);
    m.authenticate_and_bind(id, &fingerprint(TOKEN)).unwrap();
    let f = frame(MessageType::Data, 4);

    m.advance_ms(400);
    assert!(m.admit(id, &f).is_ok(), "已准入业务帧会刷新活性");
    m.advance_ms(400);
    assert!(m.admit(id, &f).is_ok());
    m.advance_ms(501);
    assert_eq!(
        m.admit(id, &f),
        Err(RelayError::HeartbeatTimeout),
        "超过心跳超时必须拒绝"
    );
    assert!(m.heartbeat(id).is_ok(), "显式心跳可恢复");
    assert!(m.admit(id, &f).is_ok());
    assert_eq!(m.heartbeat(nid(0xEE)), Err(RelayError::NotAuthenticated));
}

#[test]
fn expire_removes_only_stale_sessions() {
    let config = RelayConfig::new(TOKEN)
        .with_window_ms(100_000)
        .with_max_bytes(u64::MAX)
        .with_max_packets(1_000)
        .with_heartbeat_timeout_ms(100);
    let mut m = manager_with(config, 0);
    m.authenticate_and_bind(nid(1), &fingerprint(TOKEN))
        .unwrap();
    m.authenticate_and_bind(nid(2), &fingerprint(TOKEN))
        .unwrap();

    m.advance_ms(50);
    m.heartbeat(nid(2)).unwrap(); // 仅 node2 保活
    m.advance_ms(60); // now = 110：node1 已 110ms 无活性，node2 仅 60ms
    assert_eq!(m.expire(), 1);
    assert_eq!(m.session_count(), 1);
    assert!(m.session(nid(2)).is_some());
    assert!(m.session(nid(1)).is_none());
    assert_eq!(m.snapshot().expired_sessions, 1);
    assert_eq!(m.expire(), 0);
    // 被摘除节点不再享有一切准入（开放代理防护）。
    assert_eq!(
        m.admit(nid(1), &frame(MessageType::Data, 4)),
        Err(RelayError::NotAuthenticated)
    );
}

// ---------------------------------------------------------------------------
// 4. 禁止开放代理 / 畸形帧
// ---------------------------------------------------------------------------

#[test]
fn unauthenticated_node_frames_are_rejected() {
    let mut m = manager();
    let f = frame(MessageType::Data, 16);

    // 从未注册的节点
    assert_eq!(m.admit(nid(0xAA), &f), Err(RelayError::NotAuthenticated));
    // 注册但尚未绑定
    let sid = m.register(nid(0xBB), &fingerprint(TOKEN)).unwrap();
    assert_eq!(m.admit(nid(0xBB), &f), Err(RelayError::NotAuthenticated));
    // 用错误 session_id 绑定不得放行
    assert_eq!(
        m.bind(nid(0xBB), sid + 1),
        Err(RelayError::SessionIdMismatch)
    );
    assert_eq!(m.admit(nid(0xBB), &f), Err(RelayError::NotAuthenticated));
    // 错误令牌不创建会话
    assert_eq!(
        m.register(nid(0xCC), &[0u8; 32]),
        Err(RelayError::InvalidToken)
    );
    assert_eq!(m.admit(nid(0xCC), &f), Err(RelayError::NotAuthenticated));
    // 0x06 管理帧同样要求认证，不构成旁路
    assert_eq!(
        m.admit(nid(0xDD), &frame(MessageType::RelayMgmt, 8)),
        Err(RelayError::NotAuthenticated)
    );

    let snap = m.snapshot();
    assert_eq!(snap.rx_packets, 0);
    assert_eq!(snap.tx_packets, 0);
    assert_eq!(snap.rejected_packets, 5);
}

#[test]
fn malformed_frames_are_rejected_by_admit() {
    let mut m = manager();
    let id = nid(1);
    m.authenticate_and_bind(id, &fingerprint(TOKEN)).unwrap();

    assert!(matches!(
        m.admit(id, &[0u8; 31]),
        Err(RelayError::FrameTooShort { got: 31 })
    ));
    let mut bad_magic = frame(MessageType::Data, 8);
    bad_magic[0] = 0x00;
    assert!(matches!(
        m.admit(id, &bad_magic),
        Err(RelayError::MalformedFrame(_))
    ));
    let mut truncated = frame(MessageType::Data, 8);
    truncated.pop();
    assert!(matches!(
        m.admit(id, &truncated),
        Err(RelayError::MalformedFrame(_))
    ));
    let mut extra = frame(MessageType::Data, 8);
    extra.push(0xFF);
    assert!(matches!(
        m.admit(id, &extra),
        Err(RelayError::MalformedFrame(_))
    ));
    assert_eq!(m.snapshot().rx_packets, 0, "被拒帧不得计入统计");
}

#[test]
fn too_many_sessions_are_rejected() {
    let config = RelayConfig::new(TOKEN).with_max_sessions(1);
    let mut m = manager_with(config, 0);
    m.authenticate_and_bind(nid(1), &fingerprint(TOKEN))
        .unwrap();
    assert_eq!(
        m.register(nid(2), &fingerprint(TOKEN)),
        Err(RelayError::TooManySessions)
    );
    assert_eq!(m.session_count(), 1);

    // P10-01：已在线节点在会话满员时重新注册（重连）替换自己的会话，不占新名额。
    let refreshed = m.register(nid(1), &fingerprint(TOKEN)).unwrap();
    assert_eq!(m.session_count(), 1);
    assert!(m.bind(nid(1), refreshed).is_ok());
    assert!(m.admit(nid(1), &frame(MessageType::Data, 8)).is_ok());
}

// ---------------------------------------------------------------------------
// 5. 关键安全属性：中继不可解密
// ---------------------------------------------------------------------------

#[test]
fn relay_cannot_decrypt_end_to_end_data() {
    let init_identity = IdentityKey::generate();
    let resp_identity = IdentityKey::generate();
    let init_tunnel = TunnelKey::generate();
    let resp_tunnel = TunnelKey::generate();
    let network_id = b"mobihop-relay-e2e-test";
    let psk = [9u8; 32];
    let (mut initiator, mut responder) =
        establish_session(network_id, &psk, &psk, &init_tunnel, &resp_tunnel).unwrap();

    let src = init_identity.node_id();
    let dst = resp_identity.node_id();
    let plaintext: &[u8] = b"secret ip packet payload";
    let ciphertext_len = plaintext.len() + TAG_LEN;

    let counter = initiator.send_counter();
    let header = Header::new(MessageType::Data, src, dst, counter, ciphertext_len as u16)
        .with_flags(Flags::empty().with_encrypted(true));
    let aad = header.aad_bytes().unwrap();
    let (used_counter, ciphertext) = initiator.encrypt(&aad, plaintext).unwrap();
    assert_eq!(used_counter, counter);
    assert_eq!(ciphertext.len(), ciphertext_len);

    let mut wire = Vec::new();
    encode_frame(&header, &ciphertext, &mut wire).unwrap();

    // 端节点能正常解密，证明这确实是一帧端到端加密数据。
    let (rx_header, rx_payload) = decode_frame(&wire).unwrap();
    let rx_aad = rx_header.aad_bytes().unwrap();
    let recovered = responder
        .decrypt(rx_header.counter, &rx_aad, rx_payload)
        .unwrap();
    assert_eq!(recovered.as_slice(), plaintext);

    // 中继侧：只有令牌与准入状态，没有任何会话密钥。
    let mut m = manager_with(permissive(), 0);
    m.authenticate_and_bind(src, &fingerprint(TOKEN)).unwrap();
    let parsed = m.admit(src, &wire).unwrap();
    assert_eq!(parsed.msg_type, MessageType::Data);
    assert!(parsed.flags.encrypted());
    assert_eq!(&wire[HEADER_LEN..], ciphertext.as_slice());
    assert_eq!(m.session(src).unwrap().fingerprint_len(), 32);

    // 中继不持有会话密钥 → 用「中继视角」的会话尝试解密必然失败。
    let mut relay_side = Session::from_data_key(&[0u8; KEY_LEN], 1, Role::Responder);
    assert!(matches!(
        relay_side.decrypt(rx_header.counter, &rx_aad, rx_payload),
        Err(CryptoError::Decrypt)
    ));

    // 中继甚至不会认证载荷：篡改密文后 admit 仍只按头部放行（E2E 完整性由端节点兜底）。
    let mut tampered = wire.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;
    assert!(m.admit(src, &tampered).is_ok(), "中继绝不解密 / 认证载荷");
    let (th, tp) = decode_frame(&tampered).unwrap();
    let taad = th.aad_bytes().unwrap();
    assert!(matches!(
        relay_side.decrypt(th.counter, &taad, tp),
        Err(CryptoError::Decrypt)
    ));
    assert!(responder.decrypt(th.counter, &taad, tp).is_err());
}

// ---------------------------------------------------------------------------
// 6. profile / 能力位 / 线上消息 / 配置
// ---------------------------------------------------------------------------

#[test]
fn cap_relay_descriptor_is_signed_and_publishable() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let profile =
        RelayProfile::with_now_ms(RelayConfig::new(TOKEN), &identity, &tunnel, 0).unwrap();

    let descriptor = profile.descriptor();
    assert_ne!(descriptor.capabilities & CAP_RELAY, 0);
    // 能力位还带操作系统位（设备列表系统信息来源；直接赋值发布时经
    // with_os_capability_bits 补齐），故不再断言与 CAP_RELAY 严格相等。
    assert_ne!(descriptor.capabilities & mobihop_routing::CAP_OS_MASK, 0);
    assert_eq!(
        descriptor.capabilities & !mobihop_routing::CAP_OS_MASK,
        CAP_RELAY
    );
    assert_eq!(descriptor.node_id, identity.node_id());
    descriptor.verify().unwrap();

    assert_eq!(profile.node_id(), identity.node_id());
    assert_ne!(profile.capabilities() & CAP_RELAY, 0);
    assert_eq!(profile.profile_kind(), RELAY_PROFILE);
    assert!(RELAY_PROFILE.contains("no-tun"));

    let snapshot = profile.publishable_snapshot().unwrap();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].capabilities & CAP_RELAY, CAP_RELAY);
    snapshot[0].verify().unwrap();

    // 签名覆盖全字段：篡改能力位后验签失败。
    let mut forged = snapshot[0].clone();
    forged.capabilities = 0;
    assert!(forged.verify().is_err());
    assert_eq!(profile.manager().snapshot().active_sessions, 0);
}

#[tokio::test]
async fn relay_profile_attaches_zero_copy_router() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let profile = RelayProfile::new(RelayConfig::new(TOKEN), &identity, &tunnel).unwrap();

    // Router::new 需要按值取密钥；此处用同一私钥字节复原，保证 node_id 与描述符一致。
    let (router, _local_rx) = profile
        .attach_router(
            IdentityKey::from_bytes(&identity.to_bytes()),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .await
        .unwrap();
    assert_eq!(router.self_id(), identity.node_id());
    assert_eq!(router.self_id(), profile.node_id());
    // 第二轮：attach_router 必须让 Router 本地描述符也发布 CAP_RELAY。
    let descriptor = router.descriptor(router.self_id()).await.unwrap();
    assert_ne!(descriptor.capabilities & CAP_RELAY, 0);
    descriptor.verify().unwrap();
    assert_eq!(
        router.link_count().await,
        0,
        "profile 装配原语本身不绑定 socket"
    );
}

#[test]
fn relay_message_wire_roundtrip_via_manager() {
    let messages = [
        RelayMessage::Register {
            node_id: nid(1),
            token_hash: fingerprint(TOKEN),
            requested_kbps: 0,
            room_tag: None,
        },
        RelayMessage::AuthAccept {
            node_id: nid(1),
            session_id: 7,
            heartbeat_interval_ms: 5_000,
            room_limit: None,
            observed_addr: None,
        },
        RelayMessage::AuthReject {
            node_id: nid(1),
            reason: RelayReason::AuthFailed,
        },
        RelayMessage::SessionBind {
            node_id: nid(1),
            session_id: 7,
        },
        RelayMessage::Heartbeat {
            node_id: nid(1),
            seq: 3,
            sent_at_ms: 42,
        },
        RelayMessage::Stats {
            node_id: nid(1),
            stats: RelayStats {
                tx_bytes: 1,
                tx_packets: 2,
                rx_bytes: 3,
                rx_packets: 4,
            },
            observed_addr: None,
        },
        RelayMessage::Disconnect {
            node_id: nid(1),
            reason: RelayReason::PeerGone,
        },
        RelayMessage::ErrorReport {
            node_id: nid(1),
            reason: RelayReason::Internal,
            detail: "boom".to_string(),
        },
    ];
    let mut m = manager_with(permissive(), 0);
    m.authenticate_and_bind(nid(1), &fingerprint(TOKEN))
        .unwrap();

    for msg in &messages {
        let payload = encode_msg(msg).unwrap();
        assert!(payload.len() <= MAX_FRAME);
        let header = Header::new(
            MessageType::RelayMgmt,
            nid(1),
            nid(2),
            0,
            payload.len() as u16,
        );
        let mut wire = Vec::new();
        encode_frame(&header, &payload, &mut wire).unwrap();

        // 0x06 帧同样必须来自已认证节点，且中继只读头部。
        let parsed = m.admit(nid(1), &wire).unwrap();
        assert_eq!(parsed.msg_type, MessageType::RelayMgmt);
        assert_eq!(m.admit(nid(9), &wire), Err(RelayError::NotAuthenticated));

        let (_, back_payload) = decode_frame(&wire).unwrap();
        let back: RelayMessage = decode_msg(back_payload).unwrap();
        assert_eq!(&back, msg);
    }
}

#[test]
fn config_validation_rejects_invalid_values() {
    assert!(RelayConfig::new("a".repeat(MIN_TOKEN_LEN))
        .validate()
        .is_ok());
    assert!(RelayConfig::new("a".repeat(MIN_TOKEN_LEN - 1))
        .validate()
        .is_err());
    assert!(RelayConfig::new(TOKEN)
        .with_window_ms(0)
        .validate()
        .is_err());
    assert!(RelayConfig::new(TOKEN)
        .with_max_bytes(0)
        .validate()
        .is_err());
    assert!(RelayConfig::new(TOKEN)
        .with_max_packets(0)
        .validate()
        .is_err());
    assert!(RelayConfig::new(TOKEN)
        .with_heartbeat_timeout_ms(0)
        .validate()
        .is_err());
    assert!(RelayConfig::new(TOKEN)
        .with_max_sessions(0)
        .validate()
        .is_err());
    assert!(RelayConfig::new(TOKEN).validate().is_ok());
    assert!(matches!(
        RelaySessionManager::new(RelayConfig::new("short")),
        Err(RelayError::InvalidConfig(_))
    ));
}
