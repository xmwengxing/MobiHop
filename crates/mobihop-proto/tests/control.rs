//! 控制面消息序列化测试（MessagePack 回环 + 拒绝畸形输入）。

use mobihop_proto::{decode_msg, encode_msg, Ping, Pong};

#[test]
fn control_msg_roundtrip() {
    let ping = Ping {
        timestamp_ms: 123_456,
        nonce: 789,
    };
    let bytes = encode_msg(&ping).unwrap();
    let back: Ping = decode_msg(&bytes).unwrap();
    assert_eq!(ping, back);

    let pong = Pong {
        timestamp_ms: 654_321,
        nonce: 789,
    };
    let bytes = encode_msg(&pong).unwrap();
    let back: Pong = decode_msg(&bytes).unwrap();
    assert_eq!(pong, back);
}

/// 心跳扩展字段的线兼容：旧版载荷（无 `supported_actions`）必须能解码为
/// `None`，且与「显式空集」可区分；旧应答（无 `accepts_action_report`）
/// 默认为 `false`，新节点不会向旧验签实现发送扩展字段。
#[test]
fn heartbeat_extension_fields_compat_old_and_explicit_empty() {
    use mobihop_proto::{HeartbeatRequest, HeartbeatResponse, NodeId};

    // 旧节点：字段缺失 → None / false（serde default）。
    let old_req = r#"{"node_id":[1,2,3,4,5,6,7,8],"acl_version":3,"nonce":9}"#;
    let req: HeartbeatRequest = serde_json::from_str(old_req).unwrap();
    assert!(
        req.supported_actions.is_none(),
        "旧节点缺失字段必须解码为 None"
    );

    // 显式空集与缺失可区分（云端语义：显式空 = 不支持任何动作）。
    let empty_req =
        r#"{"node_id":[1,2,3,4,5,6,7,8],"acl_version":3,"nonce":9,"supported_actions":[]}"#;
    let req: HeartbeatRequest = serde_json::from_str(empty_req).unwrap();
    assert_eq!(req.supported_actions, Some(Vec::new()));

    // MessagePack 回环：None 与 Some(空) 保持可区分。
    let none = HeartbeatRequest {
        node_id: NodeId([1; 8]),
        acl_version: 3,
        nonce: 9,
        version: None,
        command_seq: None,
        supported_actions: None,
        at_ms: None,
        signature: Vec::new(),
    };
    let bytes = mobihop_proto::encode_msg(&none).unwrap();
    let back: HeartbeatRequest = mobihop_proto::decode_msg(&bytes).unwrap();
    assert_eq!(back.supported_actions, None);
    let mut empty = none.clone();
    empty.supported_actions = Some(Vec::new());
    let bytes = mobihop_proto::encode_msg(&empty).unwrap();
    let back: HeartbeatRequest = mobihop_proto::decode_msg(&bytes).unwrap();
    assert_eq!(back.supported_actions, Some(Vec::new()));

    // 旧应答：无 `accepts_action_report` → false（节点侧不上报能力）。
    let old_resp = r#"{"acl":null,"revoked":false,"heartbeat_interval_ms":5000,"commands":[]}"#;
    let resp: HeartbeatResponse = serde_json::from_str(old_resp).unwrap();
    assert!(!resp.accepts_action_report);
    let bytes = mobihop_proto::encode_msg(&HeartbeatResponse {
        acl: None,
        revoked: false,
        heartbeat_interval_ms: 5000,
        commands: Vec::new(),
        accepts_action_report: true,
    })
    .unwrap();
    let back: HeartbeatResponse = mobihop_proto::decode_msg(&bytes).unwrap();
    assert!(back.accepts_action_report);
}

#[test]
fn decode_garbage_fails() {
    assert!(decode_msg::<Ping>(&[0xFF, 0x00, 0x01]).is_err());
    assert!(decode_msg::<Ping>(&[]).is_err());
}
