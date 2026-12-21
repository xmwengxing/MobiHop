// P2.10：分类拒绝计数（把「收到却不转发」拆开）
//
// 目的：真机出现过 `rx 3598 / tx 26 / rejected 2`，只有一个总数无法定位；
// 这里断言分类计数互不串味。

use mobihop_proto::NodeId;
use mobihop_relay::error::RelayError;
use mobihop_relay::manager::{RelayConfig, RelaySessionManager};

fn nid(b: u8) -> NodeId {
    NodeId([b; 8])
}

#[test]
fn rejected_frames_are_classified_by_reason() {
    let mut m =
        RelaySessionManager::new(RelayConfig::new("nat4b-relay-token-0123456789")).expect("config");
    // 1) 未认证来源的业务帧 ⇒ reject_not_authed
    let frame = wire_frame(0x11, 0xEE);
    let err = m.admit(nid(0x11), &frame).expect_err("未认证必须拒绝");
    assert!(matches!(err, RelayError::NotAuthenticated), "{err:?}");
    let snap = m.snapshot();
    assert_eq!(snap.rejected_packets, 1);
    assert_eq!(snap.reject_not_authed, 1, "应计入未认证分类：{snap:?}");

    // 2) 头都解析不了（帧太短）⇒ reject_parse
    let err = m.admit(nid(0x22), &[0u8; 8]).expect_err("短帧必须拒绝");
    assert!(matches!(err, RelayError::FrameTooShort { .. }), "{err:?}");
    let snap = m.snapshot();
    assert_eq!(snap.rejected_packets, 2);
    assert_eq!(snap.reject_parse, 1, "应计入解析失败分类：{snap:?}");
    assert_eq!(snap.reject_not_authed, 1, "分类之间不得串味：{snap:?}");
}

/// 构造一个最小 32B 头 + 载荷的线速帧（仅用于准入测试，不含真实密文）。
fn wire_frame(src: u8, dst: u8) -> Vec<u8> {
    let mut f = vec![0u8; 32 + 4];
    f[0] = 0x4D;
    f[1] = 0x01;
    f[2] = 0x02; // Gossip
    f[4] = 16;
    f[6] = 0;
    f[7] = 4;
    f[8..16].copy_from_slice(&[src; 8]);
    f[16..24].copy_from_slice(&[dst; 8]);
    f[24..32].copy_from_slice(&1u64.to_be_bytes());
    f
}
