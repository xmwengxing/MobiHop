//! M6：RelayMgmt（0x06）控制消息序列化验收。
//!
//! 覆盖：全变体 MessagePack 回环、线上帧回环、MAX_FRAME 约束、畸形输入拒绝。

use std::collections::BTreeMap;

use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Header, MessageType, NodeId, Ping,
    ProtoError, RelayMessage, RelayReason, RelayStats, HEADER_LEN, MAX_FRAME,
};

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

/// 构造覆盖全部 8 个变体的样本集。
fn all_variants() -> Vec<RelayMessage> {
    let stats = RelayStats {
        tx_bytes: 1_234_567,
        tx_packets: 8_765,
        rx_bytes: 9_876_543,
        rx_packets: 12_345,
    };
    vec![
        RelayMessage::Register {
            node_id: nid(1),
            token_hash: vec![0xAB; 32],
            requested_kbps: 0,
            // 旧格式（令牌中继）：`room_tag = None` 时编码与 M6 逐字节一致，
            // 见 `register_without_room_tag_is_byte_identical_to_legacy`。
            room_tag: None,
        },
        RelayMessage::AuthAccept {
            node_id: nid(2),
            session_id: 0x0102_0304_0506_0708,
            heartbeat_interval_ms: 5_000,
            room_limit: None,
            observed_addr: None,
        },
        RelayMessage::AuthReject {
            node_id: nid(3),
            reason: RelayReason::AuthFailed,
        },
        RelayMessage::SessionBind {
            node_id: nid(4),
            session_id: 42,
        },
        RelayMessage::Heartbeat {
            node_id: nid(5),
            seq: 999,
            sent_at_ms: 1_700_000_000_000,
        },
        RelayMessage::Stats {
            node_id: nid(6),
            stats,
            observed_addr: None,
        },
        RelayMessage::Disconnect {
            node_id: nid(7),
            reason: RelayReason::OperatorShutdown,
        },
        RelayMessage::ErrorReport {
            node_id: nid(8),
            reason: RelayReason::QuotaExceeded,
            detail: "byte quota exceeded for window".to_string(),
        },
    ]
}

#[test]
fn relay_message_roundtrip_all_variants() {
    for msg in all_variants() {
        let bytes = encode_msg(&msg).unwrap();
        let back: RelayMessage = decode_msg(&bytes).unwrap();
        assert_eq!(back, msg);
    }
}

#[test]
fn relay_mgmt_wire_roundtrip_in_frame() {
    assert_eq!(MessageType::RelayMgmt.as_u8(), 0x06);
    for msg in all_variants() {
        let payload = encode_msg(&msg).unwrap();
        assert!(payload.len() <= MAX_FRAME, "管理帧载荷须受 MAX_FRAME 约束");
        let header = Header::new(
            MessageType::RelayMgmt,
            nid(0x11),
            nid(0x22),
            7,
            payload.len() as u16,
        );
        let mut frame = Vec::new();
        encode_frame(&header, &payload, &mut frame).unwrap();
        assert_eq!(frame.len(), HEADER_LEN + payload.len());

        let (back_header, back_payload) = decode_frame(&frame).unwrap();
        assert_eq!(back_header.msg_type, MessageType::RelayMgmt);
        assert_eq!(back_header.src, nid(0x11));
        assert_eq!(back_header.dst, nid(0x22));
        let back: RelayMessage = decode_msg(back_payload).unwrap();
        assert_eq!(back, msg);
    }
}

/// 旧版（M6，无 `room_tag` 字段）的 Register 形状：用于证明 `room_tag = None`
/// 时新代码的 MessagePack 编码与旧格式**逐字节一致**（混合版本互通的硬证据）。
#[derive(Debug, serde::Serialize, serde::Deserialize)]
enum LegacyRelayMessage {
    Register {
        node_id: NodeId,
        token_hash: Vec<u8>,
        requested_kbps: u32,
    },
}

#[test]
fn register_without_room_tag_is_byte_identical_to_legacy() {
    let new = RelayMessage::Register {
        node_id: nid(1),
        token_hash: vec![0xAB; 32],
        requested_kbps: 0,
        room_tag: None,
    };
    let legacy = LegacyRelayMessage::Register {
        node_id: nid(1),
        token_hash: vec![0xAB; 32],
        requested_kbps: 0,
    };
    let new_bytes = encode_msg(&new).unwrap();
    let legacy_bytes = encode_msg(&legacy).unwrap();
    assert_eq!(
        new_bytes, legacy_bytes,
        "room_tag=None 时必须与旧格式逐字节一致（skip_serializing_if 生效）"
    );

    // 反向兼容：旧解码器读新编码（带 room_tag）必须成功且忽略未知字段。
    let tagged = RelayMessage::Register {
        node_id: nid(2),
        token_hash: vec![0xCD; 32],
        requested_kbps: 7,
        room_tag: Some([0x11; 8]),
    };
    let tagged_bytes = encode_msg(&tagged).unwrap();
    assert_ne!(tagged_bytes, new_bytes);
    match decode_msg::<LegacyRelayMessage>(&tagged_bytes) {
        Ok(LegacyRelayMessage::Register {
            node_id,
            token_hash,
            requested_kbps,
        }) => {
            assert_eq!(node_id, nid(2));
            assert_eq!(token_hash, vec![0xCD; 32]);
            assert_eq!(requested_kbps, 7);
        }
        other => panic!("旧解码器应忽略未知 room_tag 字段，实际: {other:?}"),
    }
}

#[test]
fn relay_reason_room_variants_roundtrip() {
    for reason in [RelayReason::RoomRequired, RelayReason::RoomCapacity] {
        let back: RelayReason = decode_msg(&encode_msg(&reason).unwrap()).unwrap();
        assert_eq!(back, reason);
    }
}

#[test]
fn relay_message_payload_respects_max_frame() {
    // 常规变体编码后远小于 1400B；膨胀的 detail 必须在 encode_frame 处被拒绝，
    // 而不是静默截断后发出畸形帧。
    for msg in all_variants() {
        assert!(encode_msg(&msg).unwrap().len() <= MAX_FRAME);
    }
    let oversized = RelayMessage::ErrorReport {
        node_id: nid(1),
        reason: RelayReason::Internal,
        detail: "x".repeat(MAX_FRAME + 1),
    };
    let payload = encode_msg(&oversized).unwrap();
    assert!(payload.len() > MAX_FRAME);
    let header = Header::new(MessageType::RelayMgmt, nid(1), nid(2), 0, 0);
    let mut out = Vec::new();
    assert!(matches!(
        encode_frame(&header, &payload, &mut out),
        Err(ProtoError::Oversized { .. })
    ));
    assert!(out.is_empty(), "被拒绝的帧不得写出任何字节");
}

#[test]
fn relay_message_rejects_malformed_input() {
    // 1) 空输入
    assert!(decode_msg::<RelayMessage>(&[]).is_err());
    // 2) 单字节 MessagePack 保留码（0xC1 从未被定义）
    assert!(decode_msg::<RelayMessage>(&[0xC1]).is_err());
    // 3) 随机垃圾字节
    assert!(decode_msg::<RelayMessage>(&[0xFF, 0x00, 0x01, 0x7F]).is_err());
    // 4) 合法 MessagePack 但类型不符（Ping 不是 RelayMessage 变体）
    let ping = encode_msg(&Ping {
        timestamp_ms: 1,
        nonce: 2,
    })
    .unwrap();
    assert!(decode_msg::<RelayMessage>(&ping).is_err());
    // 5) 合法 MessagePack 但结构不符（统计快照不是枚举变体）
    let stats = encode_msg(&RelayStats::default()).unwrap();
    assert!(decode_msg::<RelayMessage>(&stats).is_err());
    // 6) 未知变体名
    let mut unknown: BTreeMap<String, u8> = BTreeMap::new();
    unknown.insert("NoSuchVariant".to_string(), 0);
    let unknown = encode_msg(&unknown).unwrap();
    assert!(decode_msg::<RelayMessage>(&unknown).is_err());
    // 7) 合法消息被截断
    let valid = encode_msg(&all_variants()[0]).unwrap();
    assert!(decode_msg::<RelayMessage>(&valid[..valid.len() - 1]).is_err());
}

#[test]
fn relay_reason_and_stats_roundtrip() {
    let reasons = [
        RelayReason::AuthFailed,
        RelayReason::QuotaExceeded,
        RelayReason::RateLimited,
        RelayReason::HeartbeatTimeout,
        RelayReason::SessionExpired,
        RelayReason::MalformedFrame,
        RelayReason::PeerGone,
        RelayReason::OperatorShutdown,
        RelayReason::Internal,
    ];
    for reason in reasons {
        let bytes = encode_msg(&reason).unwrap();
        let back: RelayReason = decode_msg(&bytes).unwrap();
        assert_eq!(back, reason);
    }
    let stats = RelayStats {
        tx_bytes: u64::MAX,
        tx_packets: 3,
        rx_bytes: 7,
        rx_packets: 11,
    };
    let back: RelayStats = decode_msg(&encode_msg(&stats).unwrap()).unwrap();
    assert_eq!(back, stats);
    let zero = RelayStats::default();
    assert_eq!(
        (
            zero.tx_bytes,
            zero.tx_packets,
            zero.rx_bytes,
            zero.rx_packets
        ),
        (0, 0, 0, 0)
    );
}
