//! P5.1：豁免类控制帧（`RelayMgmt` / `Gossip` / `Ping`）按源地址限速单测。
//!
//! 分三组：
//! 1. [`ControlRateLimiter`] 纯数据结构（精确滑动窗口 / WARN 节流 / 双维度）；
//! 2. **令牌中继** [`RelayAdmission`]：超限丢弃+计数、未超限放行、按源隔离、窗口恢复；
//! 3. **盲中继**：[`BlindAdmission`]（房间 Router 侧 Ping/Gossip）同四组断言，
//!    外加 [`RelayServer`] 真实 UDP 洪泛验证 `room::run_pump` 的管理帧限速与计数。
//!
//! 关键纪律：限速阈值在**测试内显式配置**（`with_control_max_packets` 等），
//! 绝不为了「让测试过」把生产默认值调成无效值（默认仍是 100 pkt/s + 64 KiB/s）。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mobihop_proto::{encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage};
use mobihop_relay::admission::{ControlLimitConfig, ControlRateLimiter, ControlVerdict};
use mobihop_relay::{
    token_fingerprint, BlindAdmission, RelayAdmission, RelayConfig, RelayServer, RelayServerConfig,
    RelaySessionManager, RoomTag,
};
use mobihop_routing::IngressFilter;
use tokio::net::UdpSocket;

const TOKEN: &str = "p51-control-limit-secret-token";

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn tag(v: u8) -> RoomTag {
    [v; 8]
}

/// 构造一个合法的 `MessageType` 控制帧。
fn control_frame(msg_type: MessageType, src: NodeId, dst: NodeId, payload_len: usize) -> Vec<u8> {
    let header = Header::new(msg_type, src, dst, 1, payload_len as u16);
    let mut out = Vec::new();
    encode_frame(&header, &vec![0xA5u8; payload_len], &mut out).unwrap();
    out
}

fn strict_limits(max_packets: u64) -> ControlLimitConfig {
    ControlLimitConfig::default()
        .with_window_ms(1_000)
        .with_max_packets(max_packets)
        .with_max_bytes(u64::MAX)
}

// ---------------------------------------------------------------------------
// 1. ControlRateLimiter 纯数据结构
// ---------------------------------------------------------------------------

#[test]
fn limiter_is_a_precise_sliding_window_and_recovers_at_boundary() {
    let mut limiter = ControlRateLimiter::new(ControlLimitConfig {
        window_ms: 1_000,
        max_packets: 2,
        max_bytes: u64::MAX,
    });
    assert_eq!(limiter.check(1u8, 10, 0), ControlVerdict::Allowed);
    assert_eq!(limiter.check(1u8, 10, 500), ControlVerdict::Allowed);
    assert_eq!(
        limiter.check(1u8, 10, 999),
        ControlVerdict::Dropped { warn: true }
    );
    // 精确滑动：t=1000 时 t=0 的记录滑出，但 t=500 的仍在窗内 ⇒ 仅恢复 1 个名额。
    assert_eq!(limiter.check(1u8, 10, 1_000), ControlVerdict::Allowed);
    assert_eq!(
        limiter.check(1u8, 10, 1_000),
        ControlVerdict::Dropped { warn: false }
    );
    // 整窗过期（t=2001 时 t=500/t=1000 两条都已滑出）⇒ 完全恢复。
    assert_eq!(limiter.check(1u8, 10, 2_001), ControlVerdict::Allowed);
    assert_eq!(limiter.check(1u8, 10, 2_001), ControlVerdict::Allowed);
}

#[test]
fn limiter_warn_is_throttled_per_source_for_30s() {
    let mut limiter = ControlRateLimiter::new(ControlLimitConfig {
        window_ms: 1_000,
        max_packets: 1,
        max_bytes: u64::MAX,
    });
    assert_eq!(limiter.check(7u8, 10, 0), ControlVerdict::Allowed);
    assert_eq!(
        limiter.check(7u8, 10, 10),
        ControlVerdict::Dropped { warn: true }
    );
    assert_eq!(
        limiter.check(7u8, 10, 20),
        ControlVerdict::Dropped { warn: false },
        "同源 30s 内不得重复 WARN"
    );
    // 不同源有独立配额与独立 WARN 节流：先放行 1 帧，再超限告警。
    assert_eq!(limiter.check(8u8, 10, 20), ControlVerdict::Allowed);
    assert_eq!(
        limiter.check(8u8, 10, 20),
        ControlVerdict::Dropped { warn: true }
    );
    // t=30_010：整窗早已滑出，先放行 1 帧把配额占满；
    // 第二帧再次超限，且距上次 WARN(10ms) 已过 30s ⇒ 允许再告警。
    assert_eq!(
        limiter.check(7u8, 10, 30_010),
        ControlVerdict::Allowed,
        "窗口滑出后先放行"
    );
    assert_eq!(
        limiter.check(7u8, 10, 30_010),
        ControlVerdict::Dropped { warn: true },
        "超过 30s 后允许再告警"
    );
}

#[test]
fn limiter_enforces_packet_and_byte_dimensions_per_source() {
    let mut limiter = ControlRateLimiter::new(ControlLimitConfig {
        window_ms: 1_000,
        max_packets: 100,
        max_bytes: 64,
    });
    // 40B 帧：第一帧 40 ≤ 64 放行，第二帧 80 > 64 被字节维度拒绝。
    assert_eq!(limiter.check(1u8, 40, 0), ControlVerdict::Allowed);
    assert_eq!(
        limiter.check(1u8, 40, 1),
        ControlVerdict::Dropped { warn: true }
    );
    // 不同源互不影响。
    assert_eq!(limiter.check(2u8, 40, 1), ControlVerdict::Allowed);
    assert_eq!(
        limiter.check(2u8, 40, 2),
        ControlVerdict::Dropped { warn: true }
    );
}

// ---------------------------------------------------------------------------
// 2. 令牌中继 RelayAdmission
// ---------------------------------------------------------------------------

fn token_shared(
    config: RelayConfig,
    limits: ControlLimitConfig,
) -> (RelayAdmission, Arc<Mutex<RelaySessionManager>>) {
    let (filter, arc) =
        RelayAdmission::shared(RelaySessionManager::with_now_ms(config, 0).unwrap());
    (filter.with_control_limits(limits), arc)
}

#[test]
fn token_over_limit_is_dropped_and_control_dropped_grows() {
    let (filter, _manager) = token_shared(RelayConfig::new(TOKEN), strict_limits(3));
    let frame = control_frame(MessageType::RelayMgmt, nid(1), nid(0x22), 8);
    for _ in 0..3 {
        assert!(filter.admit(nid(1), &frame), "未超限应放行");
    }
    assert!(!filter.admit(nid(1), &frame), "第 4 帧必须被限速丢弃");
    let snap = filter.snapshot();
    assert_eq!(snap.control_rx_packets, 3);
    assert_eq!(snap.control_dropped, 1);
    // 不污染既有配额拒绝统计。
    assert_eq!(snap.rejected_packets, 0);
}

#[test]
fn token_under_limit_passes_all_three_control_types() {
    let (filter, _manager) = token_shared(RelayConfig::new(TOKEN), ControlLimitConfig::default());
    for msg_type in [
        MessageType::RelayMgmt,
        MessageType::Gossip,
        MessageType::Ping,
    ] {
        let frame = control_frame(msg_type, nid(1), nid(0x22), 8);
        assert!(filter.admit(nid(1), &frame), "{msg_type:?} 正常量必须放行");
    }
    let snap = filter.snapshot();
    assert_eq!(snap.control_rx_packets, 3);
    assert_eq!(snap.control_dropped, 0);
}

#[test]
fn token_limit_is_per_source() {
    let (filter, _manager) = token_shared(RelayConfig::new(TOKEN), strict_limits(2));
    let frame = control_frame(MessageType::Ping, nid(1), nid(0x22), 8);
    assert!(filter.admit(nid(1), &frame));
    assert!(filter.admit(nid(1), &frame));
    assert!(!filter.admit(nid(1), &frame), "源 1 超限");
    // 源 2 有独立配额，不受源 1 影响。
    assert!(filter.admit(nid(2), &frame));
    assert!(filter.admit(nid(2), &frame));
    assert!(!filter.admit(nid(2), &frame));
    assert_eq!(filter.snapshot().control_dropped, 2);
    assert_eq!(filter.snapshot().control_rx_packets, 4);
}

#[test]
fn token_limit_recovers_after_window_expires() {
    let (filter, manager) = token_shared(RelayConfig::new(TOKEN), strict_limits(2));
    let frame = control_frame(MessageType::Gossip, nid(1), nid(0x22), 8);
    assert!(filter.admit(nid(1), &frame));
    assert!(filter.admit(nid(1), &frame));
    assert!(!filter.admit(nid(1), &frame));
    manager.lock().unwrap().advance_ms(1_001);
    assert!(
        filter.admit(nid(1), &frame),
        "窗口滑出后必须恢复放行（收敛不被永久阻断）"
    );
    assert_eq!(filter.snapshot().control_dropped, 1);
}

#[test]
fn token_control_budget_does_not_limit_business_frames() {
    let (filter, manager) = token_shared(
        RelayConfig::new(TOKEN).with_heartbeat_timeout_ms(10_000),
        strict_limits(1),
    );
    // 先把控制帧预算打满。
    let ctl = control_frame(MessageType::Ping, nid(1), nid(0x22), 4);
    assert!(filter.admit(nid(1), &ctl));
    assert!(!filter.admit(nid(1), &ctl));
    // 已认证节点的业务帧仍走自己的配额，不受控制帧限速影响。
    manager
        .lock()
        .unwrap()
        .authenticate_and_bind(nid(1), &token_fingerprint(TOKEN))
        .unwrap();
    let data = control_frame(MessageType::Data, nid(1), nid(0x22), 8);
    assert!(filter.admit(nid(1), &data));
    assert_eq!(filter.snapshot().control_dropped, 1);
}

// ---------------------------------------------------------------------------
// 3. 盲中继 BlindAdmission（房间 Router 侧 Ping / Gossip）
// ---------------------------------------------------------------------------

fn blind_shared(
    config: RelayConfig,
    limits: ControlLimitConfig,
) -> (
    BlindAdmission,
    Arc<Mutex<RelaySessionManager>>,
    NodeId,
    NodeId,
) {
    let mut m = RelaySessionManager::with_now_ms(config, 0).unwrap();
    let a = nid(0xA1);
    let b = nid(0xB2);
    m.authenticate_and_bind_blind(a, tag(0x11)).unwrap();
    m.authenticate_and_bind_blind(b, tag(0x11)).unwrap();
    let arc = Arc::new(Mutex::new(m));
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let filter =
        BlindAdmission::new(Arc::clone(&arc), tag(0x11), nid(0xEE), tx).with_control_limits(limits);
    (filter, arc, a, b)
}

#[test]
fn blind_room_over_limit_is_dropped_and_counted() {
    let (filter, manager, a, _b) = blind_shared(RelayConfig::blind(), strict_limits(2));
    for _ in 0..2 {
        assert!(filter.admit(a, &control_frame(MessageType::Ping, a, nid(0xEE), 4)));
    }
    assert!(
        !filter.admit(a, &control_frame(MessageType::Gossip, a, nid(0xEE), 4)),
        "第 3 帧必须被限速丢弃"
    );
    let snap = manager.lock().unwrap().snapshot();
    assert_eq!(snap.control_dropped, 1);
    // 按房间也有单独计数。
    let rooms = manager.lock().unwrap().room_snapshots();
    assert!(rooms.iter().any(|r| r.control_dropped == 1));
}

#[test]
fn blind_room_under_limit_passes_ping_and_gossip() {
    let (filter, manager, a, _b) =
        blind_shared(RelayConfig::blind(), ControlLimitConfig::default());
    assert!(filter.admit(a, &control_frame(MessageType::Ping, a, nid(0xEE), 4)));
    assert!(filter.admit(a, &control_frame(MessageType::Gossip, a, nid(0xEE), 8)));
    assert_eq!(manager.lock().unwrap().snapshot().control_dropped, 0);
}

#[test]
fn blind_room_limit_is_per_source() {
    let (filter, manager, a, b) = blind_shared(RelayConfig::blind(), strict_limits(1));
    assert!(filter.admit(a, &control_frame(MessageType::Ping, a, nid(0xEE), 4)));
    assert!(!filter.admit(a, &control_frame(MessageType::Ping, a, nid(0xEE), 4)));
    // 同房间的另一个成员不受影响。
    assert!(filter.admit(b, &control_frame(MessageType::Ping, b, nid(0xEE), 4)));
    assert_eq!(manager.lock().unwrap().snapshot().control_dropped, 1);
}

#[test]
fn blind_room_limit_recovers_after_window_expires() {
    let (filter, manager, a, _b) = blind_shared(
        RelayConfig::blind().with_control_max_packets(1),
        strict_limits(1),
    );
    assert!(filter.admit(a, &control_frame(MessageType::Ping, a, nid(0xEE), 4)));
    assert!(!filter.admit(a, &control_frame(MessageType::Ping, a, nid(0xEE), 4)));
    manager.lock().unwrap().advance_ms(1_001);
    assert!(filter.admit(a, &control_frame(MessageType::Ping, a, nid(0xEE), 4)));
    assert_eq!(manager.lock().unwrap().snapshot().control_dropped, 1);
}

// ---------------------------------------------------------------------------
// 4. 盲中继 room::run_pump：真实 UDP 洪泛（RelayMgmt 管理面）
// ---------------------------------------------------------------------------

fn tmp_dir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/mh-relay-p51-tests")
        .join(format!("{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn blind_register(node: NodeId, room: Option<RoomTag>) -> RelayMessage {
    RelayMessage::Register {
        node_id: node,
        token_hash: Vec::new(),
        requested_kbps: 0,
        room_tag: room,
    }
}

fn mgmt_wire(src: NodeId, dst: NodeId, msg: &RelayMessage) -> Vec<u8> {
    let payload = encode_msg(msg).unwrap();
    let header = Header::new(MessageType::RelayMgmt, src, dst, 1, payload.len() as u16);
    let mut out = Vec::new();
    encode_frame(&header, &payload, &mut out).unwrap();
    out
}

#[tokio::test]
async fn blind_pump_default_limits_do_not_break_registration() {
    // 不收紧：默认 100 pkt/s + 64 KiB/s 必须让正常注册 / 心跳照常工作。
    let server = RelayServer::start(RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: tmp_dir("pump-default"),
        seeds: Vec::new(),
        admission: RelayConfig::blind(),
        tcp_listen: None,
        ws_listen: Vec::new(),
    })
    .await
    .unwrap();
    let listen = server.local_addr();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let node = nid(0xC3);
    sock.send_to(
        &mgmt_wire(node, nid(0xEE), &blind_register(node, Some(tag(0x31)))),
        listen,
    )
    .await
    .unwrap();
    let mut buf = [0u8; 4096];
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = sock.recv_from(&mut buf).await.unwrap();
            let Ok((header, payload)) = mobihop_proto::decode_frame(&buf[..n]) else {
                continue;
            };
            if header.msg_type != MessageType::RelayMgmt {
                continue;
            }
            if let Ok(msg) = mobihop_proto::decode_msg::<RelayMessage>(payload) {
                return msg;
            }
        }
    })
    .await
    .expect("默认限额下 5s 内应收到注册回帧");
    assert!(matches!(reply, RelayMessage::AuthAccept { .. }));
    assert_eq!(server.snapshot().control_dropped, 0);
    server.shutdown().await;
}

// NOTE（P5.1，2026-11-13）：盲中继的 `Register` 洪泛由 `run_pump` 内的
// `allow_register`（40 次 / 10s / 源地址）单独限速，**不经过房间 Router 的准入过滤器**，
// 因此 `control_dropped`（IngressFilter 侧计数）不会增长 —— 两个限速器面向不同层：
// - 泵层 `allow_register`：限制注册尝试（防止 Register 洪泛建房）；
// - 过滤器层 `ControlRateLimiter`：限制已入房成员的 Ping/Gossip 风暴（见上方过滤器级单测）。
// 端到端“控制帧洪泛 → control_dropped 增长”的验证需要**已建链的成员**（真实 UDP 双向），
// 见下一节 `real_udp_member_ping_flood_is_limited_counted_and_recovers`。

// ---------------------------------------------------------------------------
// 5. 已建链成员的控制帧洪泛（P5.1 端到端：真实 UDP + 房间 Router）
// ---------------------------------------------------------------------------

/// 裸 UDP 客户端不会回应中继的活性 Ping；发一条空 Gossip 刷新 `last_seen`，
/// 避免测试期间的 2s 活性超时把成员链路摘掉（真实节点由 Router 维护 Ping/Pong）。
async fn refresh_link(
    sock: &UdpSocket,
    node: NodeId,
    relay: NodeId,
    relay_addr: std::net::SocketAddr,
) {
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

async fn register_member(
    sock: &UdpSocket,
    server: std::net::SocketAddr,
    node: NodeId,
    room: RoomTag,
) {
    sock.send_to(
        &mgmt_wire(node, NodeId([0xEE; 8]), &blind_register(node, Some(room))),
        server,
    )
    .await
    .unwrap();
    let mut buf = [0u8; 4096];
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = sock.recv_from(&mut buf).await.expect("recv_from");
            let Ok((header, payload)) = mobihop_proto::decode_frame(&buf[..n]) else {
                continue;
            };
            if header.msg_type != MessageType::RelayMgmt {
                continue;
            }
            if let Ok(msg) = mobihop_proto::decode_msg::<RelayMessage>(payload) {
                return msg;
            }
        }
    })
    .await
    .expect("5s 内未收到注册回帧");
    assert!(
        matches!(reply, RelayMessage::AuthAccept { node_id, .. } if node_id == node),
        "注册必须被接受：{reply:?}"
    );
}

/// P5.1 端到端：**已建链成员**在真实 UDP 上洪泛 Ping，房间 Router 的
/// `BlindAdmission` 必须按源限速、计入 `control_dropped`，并在窗口过后恢复转发。
#[tokio::test]
async fn real_udp_member_ping_flood_is_limited_counted_and_recovers() {
    let server = RelayServer::start(RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: tmp_dir("ping-flood"),
        seeds: Vec::new(),
        admission: RelayConfig::blind(),
        tcp_listen: None,
        ws_listen: Vec::new(),
    })
    .await
    .unwrap();
    let listen = server.local_addr();
    let relay = server.node_id();
    let room = tag(0x41);
    let a = nid(0x51);
    let b = nid(0x52);
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    register_member(&sock_a, listen, a, room).await;
    register_member(&sock_b, listen, b, room).await;

    // 一个 1s 窗口内 300 帧 Ping；默认限额 100 pkt/s/源 ⇒ 大部分必须被丢弃。
    for _ in 0..300 {
        sock_a
            .send_to(&control_frame(MessageType::Ping, a, b, 8), listen)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    refresh_link(&sock_b, b, relay, listen).await; // 保 B 的成员链路不过期

    let dropped_after_flood = server.room_snapshots()[0].control_dropped;
    assert!(
        dropped_after_flood >= 50,
        "洪泛必须触发按源限速并计数（control_dropped={dropped_after_flood}）"
    );

    // 跨过一个完整窗口后恢复：再发一帧必须放行（不再计入 control_dropped），
    // 且房间 tx_packets 增 1（Ping 由房间 Router 转发给 B）。
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    refresh_link(&sock_a, a, relay, listen).await; // 保 A 的成员链路不过期
    refresh_link(&sock_b, b, relay, listen).await;
    // 等刷新帧被房间处理完再取基线，避免把刷新帧算进恢复后的增量。
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (before_dropped, before_local) = {
        let rooms = server.room_snapshots();
        (rooms[0].control_dropped, rooms[0].local_packets)
    };
    sock_a
        .send_to(&control_frame(MessageType::Ping, a, b, 8), listen)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (after_dropped, after_local) = {
        let rooms = server.room_snapshots();
        (rooms[0].control_dropped, rooms[0].local_packets)
    };
    assert_eq!(after_dropped, before_dropped, "窗口过后必须恢复放行");
    assert_eq!(
        after_local,
        before_local + 1,
        "恢复后的 Ping 必须被房间 Router 准入（local_packets +1）"
    );
    server.shutdown().await;
}
