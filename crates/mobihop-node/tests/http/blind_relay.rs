//! ADR-0009：节点侧盲中继接线的确定性测试。
//!
//! 覆盖：
//! - `Register` 构造：盲中继带 `room_tag` 且不带令牌摘要；令牌中继反之（混合配置）；
//! - 该构造器是启动注册 / 未认证重注册 / **D1 自愈重建后重注册** 三处共用的
//!   唯一实现，因此「自愈路径不会漏 room_tag」由类型与调用点共同保证；
//! - `room_tag` 由派生 PSK 单向计算，与 ADR 定义逐字节一致。

use mobihop_node::config::relay_room_tag;
use mobihop_node::node::{
    after_relink, decide_link_heal, relay_register_message, LinkHealReason, RelaySessionState,
    RELAY_STALE_HEARTBEAT_MISSES,
};
use mobihop_proto::{NodeId, RelayMessage};

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

#[test]
fn blind_register_carries_room_tag_and_no_token_hash() {
    let tag = relay_room_tag(&[7u8; 32]);
    let msg = relay_register_message(nid(0xA1), None, Some(tag));
    match msg {
        RelayMessage::Register {
            node_id,
            token_hash,
            requested_kbps,
            room_tag,
        } => {
            assert_eq!(node_id, nid(0xA1));
            assert!(token_hash.is_empty(), "盲中继不得提交任何令牌摘要");
            assert_eq!(requested_kbps, 0);
            assert_eq!(room_tag, Some(tag));
        }
        other => panic!("期望 Register，收到 {other:?}"),
    }
}

#[test]
fn token_register_carries_hash_and_no_room_tag() {
    let hash = vec![0xABu8; 32];
    let msg = relay_register_message(nid(0xB2), Some(&hash), None);
    // 序列化后仍然逐字节是旧格式（room_tag 字段不出现）。
    let bytes = mobihop_proto::encode_msg(&msg).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("room_tag"));
    match &msg {
        RelayMessage::Register {
            node_id,
            token_hash,
            requested_kbps,
            room_tag,
        } => {
            assert_eq!(*node_id, nid(0xB2));
            assert_eq!(token_hash, &hash);
            assert_eq!(*requested_kbps, 0);
            assert_eq!(*room_tag, None, "令牌中继保持 M6 旧格式（逐字节兼容）");
        }
        other => panic!("期望 Register，收到 {other:?}"),
    }
}

#[test]
fn mixed_config_paths_select_the_right_register_shape() {
    // 模拟混合配置：同一节点同时接入一台令牌中继与一台盲中继。
    let token = Some(blake3::hash(b"relay-token").as_bytes().to_vec());
    let blind_tag = relay_room_tag(&[9u8; 32]);

    let token_relay = relay_register_message(nid(0x01), token.as_deref(), None);
    let blind_relay = relay_register_message(nid(0x02), None, Some(blind_tag));

    assert!(matches!(
        token_relay,
        RelayMessage::Register { room_tag: None, .. }
    ));
    assert!(matches!(
        blind_relay,
        RelayMessage::Register {
            room_tag: Some(tag),
            ..
        } if tag == blind_tag
    ));
}

#[test]
fn d1_heal_path_uses_the_same_blind_register_shape() {
    // D1：链路在但会话已坏 → 重建，重建后必须立刻用**同一**构造器重注册。
    let mut state = RelaySessionState {
        registered: true,
        misses: RELAY_STALE_HEARTBEAT_MISSES,
        answered: false,
    };
    assert_eq!(
        decide_link_heal(true, true, state),
        Some(LinkHealReason::StaleSession)
    );
    after_relink(&mut state);
    assert!(!state.registered);
    assert_eq!(state.misses, 0);

    let tag = relay_room_tag(&[3u8; 32]);
    let msg = relay_register_message(nid(0xC3), None, Some(tag));
    assert!(
        matches!(
            msg,
            RelayMessage::Register {
                room_tag: Some(t) , ..
            } if t == tag
        ),
        "自愈路径的重注册必须携带 room_tag"
    );

    // 缺失链路同样走重建 + 重注册。
    assert_eq!(
        decide_link_heal(true, false, RelaySessionState::default()),
        Some(LinkHealReason::MissingLink)
    );
}

#[test]
fn room_tag_derivation_matches_adr_formula() {
    let psk = [0x42u8; 32];
    let tag = relay_room_tag(&psk);
    let expected = blake3::keyed_hash(&psk, b"mobihop/relay-room/v1");
    assert_eq!(tag, expected.as_bytes()[..8]);
    assert_ne!(tag, [0u8; 8]);
    // 不同 PSK → 不同房间（不可用「猜网络名」的方式枚举：派生只依赖 PSK）。
    let mut other = psk;
    other[31] ^= 0x80;
    assert_ne!(tag, relay_room_tag(&other));
}
