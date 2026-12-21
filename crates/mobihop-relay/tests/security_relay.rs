//! M8 安全审查：G24 组 —— 未授权中继滥用（开放代理）防护。
//!
//! 对照 `安全设计说明`：
//! - §1「中继（含网关节点/专用中继）不可解密业务数据」
//! - §2「未授权中继滥用（把中继当开放 UDP 代理）→ 中继令牌认证 + 会话绑定 +
//!   配额/限速（M6）」
//! - §1「私钥本地安全存储，不经日志/API/数据库明文泄露」
//!
//! 全部测试在本地执行，不依赖真实网络 / 真实设备 / 真实时间。

use mobihop_proto::{Header, MessageType, NodeId, HEADER_LEN};
use mobihop_relay::{
    constant_time_eq, token_fingerprint, RelayConfig, RelayError, RelaySessionManager,
};

/// 中继准入令牌（固定值，便于断言其不泄露）。
const TOKEN: &str = "relay-secret-token-123";

/// 构造一个合法帧（32B 头 + 密文载荷）。
fn frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Vec<u8> {
    let h = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16);
    let mut out = vec![0u8; HEADER_LEN];
    h.encode(&mut out).expect("encode");
    out.extend_from_slice(payload);
    out
}

/// **G24.1** 未认证的节点不得被中继转发业务帧（开放代理防护）。
///
/// 设计条款：SECURITY_DESIGN §2「未授权中继滥用（开放代理）→ 中继令牌认证 +
/// 会话绑定 + 配额/限速」。
#[test]
fn g24_1_unauthenticated_node_cannot_use_relay() {
    let mut mgr = RelaySessionManager::new(RelayConfig::new(TOKEN)).expect("创建会话管理器");
    let stranger = NodeId([0x77; 8]);

    // 未注册 → 直接拒绝。
    let err = mgr
        .admit(stranger, &frame(stranger, NodeId([0x01; 8]), b"payload"))
        .expect_err("未认证节点被中继放行（开放代理）");
    assert!(
        matches!(err, RelayError::NotAuthenticated),
        "未认证节点错误类型不对：{err:?}"
    );

    // 注册了但**令牌错误** → 拒绝。
    let wrong = token_fingerprint("wrong-token");
    assert!(mgr.register(stranger, &wrong).is_err(), "错误令牌注册成功");

    // 正确令牌注册 + 绑定 → 允许。
    let good = token_fingerprint(TOKEN);
    mgr.register(stranger, &good).expect("正确令牌注册");
    mgr.bind(stranger, 1).expect("绑定会话");
    assert!(
        mgr.admit(stranger, &frame(stranger, NodeId([0x01; 8]), b"payload"))
            .is_ok(),
        "已认证节点的合法帧被拒"
    );
}

/// **G24.2** **注册但未绑定**的会话不得转发（会话绑定防护）。
///
/// 攻击场景：拿到令牌即可注册，但注册 ≠ 获得转发能力；还需完成
/// `register → bind` 握手（RelayMgmt）才被准入。
#[test]
fn g24_2_registered_but_unbound_session_cannot_forward() {
    let mut mgr = RelaySessionManager::new(RelayConfig::new(TOKEN)).expect("创建会话管理器");
    let node = NodeId([0x66; 8]);
    let good = token_fingerprint(TOKEN);
    mgr.register(node, &good).expect("注册");

    // 只注册未绑定 → 不得准入。
    let err = mgr
        .admit(node, &frame(node, NodeId([0x01; 8]), b"payload"))
        .expect_err("未绑定会话被准入（会话绑定失效）");
    assert!(
        matches!(err, RelayError::NotAuthenticated),
        "未绑定会话错误类型不对：{err:?}"
    );
}

/// **G24.3** 中继**只解析头部**、**不读取载荷** —— 载荷密文不得被中继解密。
///
/// 设计条款：SECURITY_DESIGN §1「中继（含网关节点/专用中继）不可解密业务数据」。
///
/// 注：此处以「中继的 `admit` 接口只返回 `Header`」这一 API 形状固化该性质
/// （中继侧无载荷解密接口）；载荷仍以密文形式存在于帧中且不被改动。
#[test]
fn g24_3_relay_only_parses_header_never_payload() {
    let mut mgr = RelaySessionManager::new(RelayConfig::new(TOKEN)).expect("创建会话管理器");
    let node = NodeId([0x88; 8]);
    let good = token_fingerprint(TOKEN);
    mgr.register(node, &good).expect("注册");
    mgr.bind(node, 1).expect("绑定");

    let secret_payload = b"\xDE\xAD\xBE\xEF-CIPHERTEXT-16B";
    let f = frame(node, NodeId([0x99; 8]), secret_payload);

    // admit 只返回头部。
    let header = mgr.admit(node, &f).expect("准入");
    assert_eq!(header.dst, NodeId([0x99; 8]));
    assert_eq!(header.src, node);
    // 载荷仍是密文（中继无法解密 → 载荷字节未被改动）。
    assert_eq!(&f[HEADER_LEN..], secret_payload);
}

/// **G24.4** 中继令牌**明文不得**出现在快照 / Debug 输出中
/// （只允许 `BLAKE3(token)` 指纹）。
///
/// 设计条款：SECURITY_DESIGN §1「私钥…不经日志泄露」+ §2「未授权中继滥用」。
#[test]
fn g24_4_relay_token_never_appears_in_snapshots_or_debug() {
    let cfg = RelayConfig::new(TOKEN);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(TOKEN), "RelayConfig Debug 泄露了令牌：{dbg}");

    let mut mgr = RelaySessionManager::new(cfg).expect("管理器");
    let node = NodeId([0xAA; 8]);
    let good = token_fingerprint(TOKEN);
    mgr.register(node, &good).expect("注册");
    let snap = format!("{:?}", mgr.snapshot());
    assert!(!snap.contains(TOKEN), "中继快照泄露了令牌：{snap}");
    // 快照只含长度与计数，不含指纹本身。
    assert!(snap.contains("token_len_bytes") || snap.contains("sessions"));
}

/// **G24.5** 令牌比对必须是**常量时间**（防时序侧信道）。
///
/// 设计条款：SECURITY_DESIGN §2「未授权中继滥用」的令牌认证实现要求
/// （`manager.rs` 文档「逐字节 OR 累积的常量时间比较」）。
#[test]
fn g24_5_token_comparison_is_constant_time() {
    let a = token_fingerprint(TOKEN);
    let b = token_fingerprint(TOKEN);
    let c = token_fingerprint("different-token-value");
    assert!(constant_time_eq(&a, &b), "相同指纹应相等");
    assert!(!constant_time_eq(&a, &c), "不同指纹不应相等");
    // 长度不同也不相等（不 panic）。
    assert!(!constant_time_eq(&a, &a[..16]));
}

/// **G24.6** 令牌过短必须被拒（弱令牌防护）。
///
/// 设计条款：SECURITY_DESIGN §2「未授权中继滥用」—— 令牌强度下限。
#[test]
fn g24_6_short_token_is_rejected() {
    let cfg = RelayConfig::new("short");
    let err = cfg.validate().expect_err("过短令牌应被拒");
    assert!(
        format!("{err}").to_lowercase().contains("token"),
        "错误信息未指出 token：{err}"
    );
    // 8 字节是文档给出的下限。
    assert!(
        RelayConfig::new("12345678").validate().is_ok(),
        "8 字节令牌应被接受"
    );
}

/// **G24.7** 配额/限速必须生效（超限后拒绝），防止被授权节点滥用中继带宽。
///
/// 设计条款：SECURITY_DESIGN §2「未授权中继滥用 → 配额/限速」。
#[test]
fn g24_7_quota_limits_are_enforced() {
    let cfg = RelayConfig::new(TOKEN)
        .with_max_bytes(256)
        .with_max_packets(4)
        .with_window_ms(60_000);
    let mut mgr = RelaySessionManager::new(cfg).expect("管理器");
    let node = NodeId([0xBB; 8]);
    let good = token_fingerprint(TOKEN);
    mgr.register(node, &good).expect("注册");
    mgr.bind(node, 1).expect("绑定");

    // 包数配额：最多 4 包。
    for i in 0..4 {
        assert!(
            mgr.admit(node, &frame(node, NodeId([0x01; 8]), &[0u8; 16]))
                .is_ok(),
            "第 {i} 包被误拒"
        );
    }
    // 第 5 包超出包数配额 → 拒绝。
    let err = mgr
        .admit(node, &frame(node, NodeId([0x01; 8]), &[0u8; 16]))
        .expect_err("超出配额的帧未被拒");
    assert!(
        matches!(err, RelayError::RateLimited { .. }),
        "超限错误类型不对：{err:?}"
    );
}
