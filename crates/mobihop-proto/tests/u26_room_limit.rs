// 临时验证：AuthAccept.room_limit 是否能原样过线（encode_msg → decode_msg）。
use mobihop_proto::{decode_msg, encode_msg, NodeId, RelayMessage, RelayRoomLimit};

#[test]
fn auth_accept_room_limit_survives_wire_roundtrip() {
    let limit = RelayRoomLimit {
        max_bytes_per_window: 1 << 20,
        max_packets_per_window: 2_000,
        window_ms: 1_000,
        rejected_packets: 42,
    };
    let msg = RelayMessage::AuthAccept {
        node_id: NodeId([7; 8]),
        session_id: 3,
        heartbeat_interval_ms: 5_000,
        room_limit: Some(limit),
        observed_addr: None,
    };
    let bytes = encode_msg(&msg).expect("encode");
    let back = decode_msg(&bytes).expect("decode");
    match back {
        RelayMessage::AuthAccept {
            room_limit,
            session_id,
            heartbeat_interval_ms,
            ..
        } => {
            assert_eq!(session_id, 3);
            assert_eq!(heartbeat_interval_ms, 5_000);
            assert_eq!(room_limit, Some(limit), "room_limit 未过线");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn auth_accept_without_room_limit_still_decodes() {
    let msg = RelayMessage::AuthAccept {
        node_id: NodeId([8; 8]),
        session_id: 1,
        heartbeat_interval_ms: 10_000,
        room_limit: None,
        observed_addr: None,
    };
    let bytes = encode_msg(&msg).expect("encode");
    let back = decode_msg(&bytes).expect("decode");
    assert!(matches!(
        back,
        RelayMessage::AuthAccept {
            room_limit: None,
            ..
        }
    ));
}
