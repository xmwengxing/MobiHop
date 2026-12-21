//! M6 生产接线：RelayMgmt（0x06）状态机与回帧编码单测。
//!
//! 状态机是纯函数，脱离 socket / tokio 独立验证：Register / SessionBind /
//! Heartbeat / Disconnect / 未知节点 / 回帧线上格式。

use mobihop_proto::{
    decode_frame, decode_msg, MessageType, NodeId, RelayMessage, RelayReason, RelayStats, MAX_FRAME,
};
use mobihop_relay::{
    encode_relay_reply, handle_relay_message, relay_message_node, token_fingerprint, RelayConfig,
    RelaySessionManager,
};

const TOKEN: &str = "relay-supersecret-token-2026";

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn manager() -> RelaySessionManager {
    RelaySessionManager::with_now_ms(RelayConfig::new(TOKEN), 0).unwrap()
}

fn register(node_id: NodeId) -> RelayMessage {
    RelayMessage::Register {
        node_id,
        token_hash: token_fingerprint(TOKEN).to_vec(),
        requested_kbps: 0,
        room_tag: None,
    }
}

#[test]
fn register_with_correct_token_returns_auth_accept() {
    let mut m = manager();
    let reply = handle_relay_message(&mut m, &register(nid(1))).expect("应回 AuthAccept");
    match &reply {
        RelayMessage::AuthAccept {
            node_id,
            session_id,
            heartbeat_interval_ms,
            room_limit: None,
            observed_addr: None,
        } => {
            assert_eq!(*node_id, nid(1));
            assert_eq!(*session_id, 1);
            assert!(*heartbeat_interval_ms > 0);
        }
        other => panic!("期望 AuthAccept，收到 {other:?}"),
    }
    assert_eq!(m.session_count(), 1);
    assert!(m.session(nid(1)).unwrap().is_authenticated());
    assert!(!format!("{reply:?}").contains(TOKEN), "回帧绝不回显令牌");
}

#[test]
fn register_with_wrong_token_returns_opaque_auth_reject() {
    let mut m = manager();
    let bad = RelayMessage::Register {
        node_id: nid(1),
        token_hash: token_fingerprint("wrong-token-12345678").to_vec(),
        requested_kbps: 0,
        room_tag: None,
    };
    let reply = handle_relay_message(&mut m, &bad).expect("应回 AuthReject");
    assert_eq!(
        reply,
        RelayMessage::AuthReject {
            node_id: nid(1),
            reason: RelayReason::AuthFailed,
        }
    );
    assert_eq!(m.session_count(), 0, "失败不得创建会话");
    assert_eq!(m.snapshot().rejected_auth, 1);
    assert!(!format!("{reply:?}").contains(TOKEN));
}

#[test]
fn session_bind_confirms_existing_session_and_rejects_wrong_id() {
    let mut m = manager();
    let sid = match handle_relay_message(&mut m, &register(nid(1))).unwrap() {
        RelayMessage::AuthAccept { session_id, .. } => session_id,
        other => panic!("期望 AuthAccept，收到 {other:?}"),
    };
    assert!(handle_relay_message(
        &mut m,
        &RelayMessage::SessionBind {
            node_id: nid(1),
            session_id: sid,
        },
    )
    .is_none());
    assert!(m.session(nid(1)).unwrap().is_authenticated());

    let bad = handle_relay_message(
        &mut m,
        &RelayMessage::SessionBind {
            node_id: nid(1),
            session_id: sid + 999,
        },
    )
    .expect("错误 session_id 应回 ErrorReport");
    assert!(matches!(
        bad,
        RelayMessage::ErrorReport {
            reason: RelayReason::SessionExpired,
            ..
        }
    ));
}

#[test]
fn heartbeat_returns_stats_and_refreshes_liveness() {
    let mut m = manager();
    handle_relay_message(&mut m, &register(nid(1))).unwrap();
    m.advance_ms(100);
    let reply = handle_relay_message(
        &mut m,
        &RelayMessage::Heartbeat {
            node_id: nid(1),
            seq: 1,
            sent_at_ms: 100,
        },
    )
    .expect("心跳应回 Stats");
    assert!(matches!(
        reply,
        RelayMessage::Stats { node_id, .. } if node_id == nid(1)
    ));
    assert_eq!(m.session(nid(1)).unwrap().last_heartbeat_ms(), 100);
}

#[test]
fn heartbeat_from_unknown_node_returns_auth_reject() {
    let mut m = manager();
    let reply = handle_relay_message(
        &mut m,
        &RelayMessage::Heartbeat {
            node_id: nid(9),
            seq: 1,
            sent_at_ms: 0,
        },
    )
    .expect("未知节点应回 AuthReject");
    assert_eq!(
        reply,
        RelayMessage::AuthReject {
            node_id: nid(9),
            reason: RelayReason::AuthFailed,
        }
    );
    assert_eq!(m.session_count(), 0);
}

#[test]
fn disconnect_removes_session_without_reply() {
    let mut m = manager();
    handle_relay_message(&mut m, &register(nid(1))).unwrap();
    assert_eq!(m.session_count(), 1);
    let reply = handle_relay_message(
        &mut m,
        &RelayMessage::Disconnect {
            node_id: nid(1),
            reason: RelayReason::PeerGone,
        },
    );
    assert!(reply.is_none());
    assert_eq!(m.session_count(), 0);
    assert_eq!(m.snapshot().disconnected_sessions, 1);
}

#[test]
fn reporting_and_server_originated_messages_produce_no_reply() {
    let mut m = manager();
    let variants = [
        RelayMessage::ErrorReport {
            node_id: nid(1),
            reason: RelayReason::Internal,
            detail: "diagnostic".to_string(),
        },
        RelayMessage::Stats {
            node_id: nid(1),
            stats: RelayStats::default(),
            observed_addr: None,
        },
        RelayMessage::AuthAccept {
            node_id: nid(1),
            session_id: 1,
            heartbeat_interval_ms: 1_000,
            room_limit: None,
            observed_addr: None,
        },
        RelayMessage::AuthReject {
            node_id: nid(1),
            reason: RelayReason::AuthFailed,
        },
    ];
    for msg in &variants {
        assert!(handle_relay_message(&mut m, msg).is_none());
    }
    assert_eq!(m.session_count(), 0);
}

#[test]
fn relay_message_node_binds_all_variants() {
    let id = nid(7);
    let variants = [
        register(id),
        RelayMessage::AuthAccept {
            node_id: id,
            session_id: 1,
            heartbeat_interval_ms: 1,
            room_limit: None,
            observed_addr: None,
        },
        RelayMessage::AuthReject {
            node_id: id,
            reason: RelayReason::AuthFailed,
        },
        RelayMessage::SessionBind {
            node_id: id,
            session_id: 1,
        },
        RelayMessage::Heartbeat {
            node_id: id,
            seq: 1,
            sent_at_ms: 1,
        },
        RelayMessage::Stats {
            node_id: id,
            stats: RelayStats::default(),
            observed_addr: None,
        },
        RelayMessage::Disconnect {
            node_id: id,
            reason: RelayReason::PeerGone,
        },
        RelayMessage::ErrorReport {
            node_id: id,
            reason: RelayReason::Internal,
            detail: "x".to_string(),
        },
    ];
    for msg in &variants {
        assert_eq!(relay_message_node(msg), id);
    }
}

#[test]
fn encode_relay_reply_roundtrips_over_the_wire() {
    let msg = RelayMessage::AuthAccept {
        node_id: nid(2),
        session_id: 7,
        heartbeat_interval_ms: 5_000,
        room_limit: None,
        observed_addr: None,
    };
    let wire = encode_relay_reply(nid(1), nid(2), 42, &msg).unwrap();
    let (header, payload) = decode_frame(&wire).unwrap();
    assert_eq!(header.msg_type, MessageType::RelayMgmt);
    assert_eq!(header.src, nid(1));
    assert_eq!(header.dst, nid(2));
    assert_eq!(header.counter, 42);
    assert_eq!(decode_msg::<RelayMessage>(payload).unwrap(), msg);
}

#[test]
fn oversized_relay_reply_is_rejected_not_truncated() {
    let huge = RelayMessage::ErrorReport {
        node_id: nid(1),
        reason: RelayReason::Internal,
        detail: "x".repeat(MAX_FRAME + 1),
    };
    assert!(encode_relay_reply(nid(1), nid(2), 1, &huge).is_err());
}
