//! M7：控制面签名 ACL 与注册请求的签发 / 验签。
//!
//! 纪律（综合计划 §3.4 / §9）：
//! - 控制面用**独立** Ed25519 签名密钥签发 ACL，与设备身份密钥、隧道密钥、
//!   会话密钥、控制面 TLS 凭据严格分离；
//! - 节点侧只执行「验签通过 + version 更高 + network_id 匹配」的策略；
//! - 注册请求由设备身份密钥自签名，控制面验签 + node_id 绑定校验防冒充。

use mobihop_proto::{ControlCommand, HeartbeatRequest, RegisterRequest, SignedAcl};

use crate::error::CryptoError;
use crate::identity::{IdentityKey, IdentityPublicKey, Signature};

/// 用控制面签名密钥签发一份 ACL（写入 issuer_pubkey 与 signature）。
pub fn sign_acl(issuer: &IdentityKey, acl: &mut SignedAcl) -> Result<(), CryptoError> {
    acl.issuer_pubkey = issuer.public().to_bytes();
    acl.signature.clear();
    // v2：先丢弃可能来自上一次签发 / `from_bytes` 的旧基线，确保签名覆盖的是**当前**内容。
    acl.raw_signed_bytes = None;
    let bytes = acl.signing_bytes().map_err(|_| CryptoError::Signature)?;
    if acl.sig_version.unwrap_or(1) >= 2 {
        acl.raw_signed_bytes = Some(bytes.clone());
    }
    acl.signature = issuer.sign(&bytes).to_bytes().to_vec();
    Ok(())
}

/// 常量时间比较两份 32 字节公钥（避免比较耗时泄露前缀匹配长度）。
fn ct_eq_pubkey(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_signature_bytes(
    pubkey: &IdentityPublicKey,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    if sig.len() != 64 {
        return Err(CryptoError::Signature);
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(sig);
    pubkey.verify(msg, &Signature::from_bytes(sig_bytes))
}

/// 验证一份 ACL 的签名（不检查 version / network_id，那属于策略层）。
///
/// **P0-1 钉扎**：`expected_issuer` 必须是节点本地信任锚（配置或 TOFU 持久化）里的
/// 控制面签发公钥；先常量时间比对 `acl.issuer_pubkey` 与锚点，再用锚点验签。
/// 任何自报 `issuer_pubkey` 自签的伪造 ACL 都会被拒绝。
pub fn verify_acl(acl: &SignedAcl, expected_issuer: &IdentityPublicKey) -> Result<(), CryptoError> {
    if !ct_eq_pubkey(&acl.issuer_pubkey, &expected_issuer.to_bytes()) {
        return Err(CryptoError::PeerMismatch);
    }
    let bytes = acl.signing_bytes().map_err(|_| CryptoError::Signature)?;
    verify_signature_bytes(expected_issuer, &bytes, &acl.signature)
}

/// **仅用于首次信任（TOFU）建立信任锚与单测**：按消息内自报的 `issuer_pubkey` 验证
/// 签名自洽。它**不**证明签发者可信——生产验签必须用 [`verify_acl`] 传入钉扎锚点。
pub fn verify_acl_self_issued(acl: &SignedAcl) -> Result<(), CryptoError> {
    let pubkey = IdentityPublicKey::from_bytes(&acl.issuer_pubkey)?;
    let bytes = acl.signing_bytes().map_err(|_| CryptoError::Signature)?;
    verify_signature_bytes(&pubkey, &bytes, &acl.signature)
}

/// 迭代 5：控制面签发一条白名单远程动作。
///
/// 与 ACL 同一把**控制面权威密钥**：节点侧已持有该公钥的信任锚，无需新增分发通道。
/// 签名覆盖 `id / node_id / action / payload / issued_at_ms / expires_at_ms`，
/// 因此「改动作、改目标节点、延长有效期」都会被验签拒绝（anti-tamper）；
/// `id` 由节点侧做幂等去重（anti-replay）。
pub fn sign_command(issuer: &IdentityKey, cmd: &mut ControlCommand) -> Result<(), CryptoError> {
    cmd.issuer_pubkey = issuer.public().to_bytes();
    cmd.signature.clear();
    // v2：清掉旧基线后再算，避免改过动作/参数后仍签在上一份 raw 字节上。
    cmd.raw_signed_bytes = None;
    let bytes = cmd.signing_bytes().map_err(|_| CryptoError::Signature)?;
    if cmd.sig_version.unwrap_or(1) >= 2 {
        cmd.raw_signed_bytes = Some(bytes.clone());
    }
    cmd.signature = issuer.sign(&bytes).to_bytes().to_vec();
    Ok(())
}

/// 验收一条远程动作：签名有效 + 动作在白名单内 + 未过期 + 目标就是本机。
///
/// **任一条件不满足都必须拒绝执行**（节点侧调用；控制面侧测试同样走这里，
/// 保证两侧对「有效指令」的判据完全一致）。
///
/// **P0-1 钉扎**：签名必须由 `expected_issuer`（节点本地控制面信任锚）签发；
/// 消息自报的 `cmd.issuer_pubkey` 只用于与锚点做常量时间比对。
pub fn verify_command(
    cmd: &ControlCommand,
    expected_issuer: &IdentityPublicKey,
    expected_node: mobihop_proto::NodeId,
    now_ms: u64,
) -> Result<(), CryptoError> {
    verify_command_inner(cmd, Some(expected_issuer), expected_node, now_ms)
}

/// **仅用于首次信任（TOFU）建立信任锚与单测**：按消息自报 `issuer_pubkey` 验证签名自洽。
/// 生产验签必须用 [`verify_command`] 传入钉扎锚点。
pub fn verify_command_self_issued(
    cmd: &ControlCommand,
    expected_node: mobihop_proto::NodeId,
    now_ms: u64,
) -> Result<(), CryptoError> {
    verify_command_inner(cmd, None, expected_node, now_ms)
}

fn verify_command_inner(
    cmd: &ControlCommand,
    expected_issuer: Option<&IdentityPublicKey>,
    expected_node: mobihop_proto::NodeId,
    now_ms: u64,
) -> Result<(), CryptoError> {
    if cmd.signature.len() != 64 {
        return Err(CryptoError::Signature);
    }
    if !ControlCommand::is_known_action(&cmd.action) {
        return Err(CryptoError::Signature);
    }
    if cmd.node_id != expected_node {
        return Err(CryptoError::PeerMismatch);
    }
    if now_ms >= cmd.expires_at_ms {
        return Err(CryptoError::Signature);
    }
    let pubkey = match expected_issuer {
        Some(expected) => {
            if !ct_eq_pubkey(&cmd.issuer_pubkey, &expected.to_bytes()) {
                return Err(CryptoError::PeerMismatch);
            }
            *expected
        }
        None => IdentityPublicKey::from_bytes(&cmd.issuer_pubkey)?,
    };
    let bytes = cmd.signing_bytes().map_err(|_| CryptoError::Signature)?;
    verify_signature_bytes(&pubkey, &bytes, &cmd.signature)
}

/// 设备签名「远程动作执行结果」。
pub fn sign_command_result(
    identity: &IdentityKey,
    report: &mut mobihop_proto::CommandResultReport,
) -> Result<(), CryptoError> {
    report.node_id = identity.node_id();
    report.signature.clear();
    let bytes = report.signing_bytes().map_err(|_| CryptoError::Signature)?;
    report.signature = identity.sign(&bytes).to_bytes().to_vec();
    Ok(())
}

/// 控制面用注册时保存的身份公钥验证结果回报（签名有效 + node_id 绑定一致）。
pub fn verify_command_result(
    identity_pubkey: &[u8; 32],
    report: &mobihop_proto::CommandResultReport,
) -> Result<(), CryptoError> {
    if report.signature.len() != 64 {
        return Err(CryptoError::Signature);
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&report.signature);
    let pubkey = IdentityPublicKey::from_bytes(identity_pubkey)?;
    if pubkey.node_id() != report.node_id {
        return Err(CryptoError::PeerMismatch);
    }
    let bytes = report.signing_bytes().map_err(|_| CryptoError::Signature)?;
    pubkey.verify(&bytes, &Signature::from_bytes(sig_bytes))
}

/// 设备用身份密钥自签名注册请求。
pub fn sign_register(identity: &IdentityKey, req: &mut RegisterRequest) -> Result<(), CryptoError> {
    req.identity_pubkey = identity.public().to_bytes();
    req.node_id = identity.node_id();
    req.signature.clear();
    // v2：清掉旧基线后再算（同上）。
    req.raw_signed_bytes = None;
    let bytes = req.signing_bytes().map_err(|_| CryptoError::Signature)?;
    if req.sig_version.unwrap_or(1) >= 2 {
        req.raw_signed_bytes = Some(bytes.clone());
    }
    req.signature = identity.sign(&bytes).to_bytes().to_vec();
    Ok(())
}

/// 控制面验证注册请求：签名有效 + node_id 与身份公钥派生一致。
pub fn verify_register(req: &RegisterRequest) -> Result<(), CryptoError> {
    if req.signature.len() != 64 {
        return Err(CryptoError::Signature);
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&req.signature);
    let pubkey = IdentityPublicKey::from_bytes(&req.identity_pubkey)?;
    if pubkey.node_id() != req.node_id {
        return Err(CryptoError::PeerMismatch);
    }
    let bytes = req.signing_bytes().map_err(|_| CryptoError::Signature)?;
    pubkey.verify(&bytes, &Signature::from_bytes(sig_bytes))
}

/// 心跳时间戳允许的最大时钟偏差（±5 分钟）。
pub const HEARTBEAT_MAX_SKEW_MS: u64 = 5 * 60_000;

/// 设备用身份密钥签名心跳请求（若 `at_ms` 为空则自动填入当前 UTC 毫秒时间戳）。
pub fn sign_heartbeat(
    identity: &IdentityKey,
    req: &mut HeartbeatRequest,
) -> Result<(), CryptoError> {
    req.node_id = identity.node_id();
    if req.at_ms.is_none() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        req.at_ms = Some(now);
    }
    req.signature.clear();
    let bytes = req.signing_bytes().map_err(|_| CryptoError::Signature)?;
    req.signature = identity.sign(&bytes).to_bytes().to_vec();
    Ok(())
}

/// 控制面用注册时保存的身份公钥验证心跳请求（签名有效 + node_id 绑定 + 时间戳防重放）。
pub fn verify_heartbeat(
    identity_pubkey: &[u8; 32],
    req: &HeartbeatRequest,
    now_ms: u64,
) -> Result<(), CryptoError> {
    if req.signature.len() != 64 {
        return Err(CryptoError::Signature);
    }
    let Some(at_ms) = req.at_ms else {
        return Err(CryptoError::Signature);
    };
    if now_ms.abs_diff(at_ms) > HEARTBEAT_MAX_SKEW_MS {
        return Err(CryptoError::Signature);
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&req.signature);
    let pubkey = IdentityPublicKey::from_bytes(identity_pubkey)?;
    if pubkey.node_id() != req.node_id {
        return Err(CryptoError::PeerMismatch);
    }
    let bytes = req.signing_bytes().map_err(|_| CryptoError::Signature)?;
    pubkey.verify(&bytes, &Signature::from_bytes(sig_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, DeviceStatus};
    fn sample_acl() -> SignedAcl {
        SignedAcl {
            version: 1,
            network_id: [7u8; 32],
            issued_at_ms: 1_000,
            default_action: AclAction::Deny,
            rules: vec![AclRule {
                priority: 10,
                action: AclAction::Allow,
                src: AclEndpoint::Any,
                dst: AclEndpoint::Any,
                protocol: AclProtocol::Tcp,
                dst_port: Some(443),
                src_tags: Vec::new(),
            }],
            peer_tags: Vec::new(),
            issuer_pubkey: [0u8; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
        }
    }

    #[test]
    fn acl_sign_verify_roundtrip() {
        let issuer = IdentityKey::generate();
        let mut acl = sample_acl();
        sign_acl(&issuer, &mut acl).unwrap();
        assert_eq!(acl.signature.len(), 64);
        verify_acl(&acl, &issuer.public()).unwrap();
    }

    #[test]
    fn tampered_acl_is_rejected() {
        let issuer = IdentityKey::generate();
        let mut acl = sample_acl();
        sign_acl(&issuer, &mut acl).unwrap();
        acl.rules[0].dst_port = Some(22);
        assert!(
            verify_acl(&acl, &issuer.public()).is_err(),
            "篡改规则须验签失败"
        );
    }

    #[test]
    fn wrong_issuer_is_rejected() {
        let issuer = IdentityKey::generate();
        let other = IdentityKey::generate();
        let mut acl = sample_acl();
        sign_acl(&issuer, &mut acl).unwrap();
        acl.issuer_pubkey = other.public().to_bytes();
        assert!(verify_acl(&acl, &issuer.public()).is_err());
    }

    #[test]
    fn register_sign_verify_and_node_id_binding() {
        let identity = IdentityKey::generate();
        let mut req = RegisterRequest {
            node_id: identity.node_id(),
            identity_pubkey: [0u8; 32],
            hostname: "win11".into(),
            os_arch: "windows-x86_64".into(),
            requested_ipv4: None,
            requested_ipv6: None,
            nonce: 42,
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
            version: Some("0.1.0".into()),
        };
        sign_register(&identity, &mut req).unwrap();
        verify_register(&req).unwrap();

        // node_id 与公钥不一致 → 冒充拒绝。
        let mut forged = req.clone();
        forged.node_id = mobihop_proto::NodeId([9u8; 8]);
        assert!(verify_register(&forged).is_err());
        // 篡改 hostname 但签名不变 → 拒绝。
        let mut tampered = req.clone();
        tampered.hostname = "evil".into();
        assert!(verify_register(&tampered).is_err());
        // 状态字段不参与本测试，仅确认类型可构造。
        let _ = DeviceStatus::Approved;
    }

    fn sample_command(node: mobihop_proto::NodeId) -> ControlCommand {
        ControlCommand {
            id: "c0ffee".into(),
            node_id: node,
            action: "collect_diagnostics".into(),
            payload: "{}".into(),
            issued_at_ms: 1_000,
            expires_at_ms: 61_000,
            issuer_pubkey: [0u8; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
        }
    }

    #[test]
    fn command_sign_verify_roundtrip() {
        let issuer = IdentityKey::generate();
        let node = mobihop_proto::NodeId([3u8; 8]);
        let mut cmd = sample_command(node);
        sign_command(&issuer, &mut cmd).unwrap();
        assert_eq!(cmd.signature.len(), 64);
        verify_command(&cmd, &issuer.public(), node, 30_000).unwrap();
    }

    #[test]
    fn command_rejects_tampered_and_expired_and_wrong_target() {
        let issuer = IdentityKey::generate();
        let node = mobihop_proto::NodeId([3u8; 8]);
        let mut cmd = sample_command(node);
        sign_command(&issuer, &mut cmd).unwrap();

        // 改动作 → 拒绝。
        let mut tampered = cmd.clone();
        tampered.action = "restart_service".into();
        assert!(verify_command(&tampered, &issuer.public(), node, 30_000).is_err());
        // 改参数 → 拒绝。
        let mut tampered = cmd.clone();
        tampered.payload = "{\"force\":true}".into();
        assert!(verify_command(&tampered, &issuer.public(), node, 30_000).is_err());
        // 延长有效期 → 拒绝。
        let mut tampered = cmd.clone();
        tampered.expires_at_ms = 99_999_999;
        assert!(verify_command(&tampered, &issuer.public(), node, 30_000).is_err());
        // 目标不是本机 → 拒绝。
        assert!(verify_command(
            &cmd,
            &issuer.public(),
            mobihop_proto::NodeId([4u8; 8]),
            30_000
        )
        .is_err());
        // 过期 → 拒绝。
        assert!(verify_command(&cmd, &issuer.public(), node, 61_000).is_err());
    }

    /// H1-4 v2：改内容后重新签发必须覆盖新内容（不得沿用上一次签发留下的 `raw_signed_bytes`），
    /// 且经线上往返（`raw_signed_bytes` 不落线）后对端仍能验签通过。
    #[test]
    fn v2_resign_after_mutation_covers_new_content() {
        let issuer = IdentityKey::generate();
        let mut acl = sample_acl();
        acl.sig_version = Some(2);
        sign_acl(&issuer, &mut acl).unwrap();
        verify_acl(&acl, &issuer.public()).unwrap();

        acl.rules[0].dst_port = Some(8443);
        sign_acl(&issuer, &mut acl).unwrap();
        verify_acl(&acl, &issuer.public()).expect("v2 重签后同对象验签必须通过");

        let wire = mobihop_proto::encode_msg(&acl).unwrap();
        let received = SignedAcl::from_bytes(&wire).unwrap();
        assert!(
            received.raw_signed_bytes.is_some(),
            "接收侧应从线上重建基线"
        );
        verify_acl(&received, &issuer.public()).expect("重签后的新内容必须能被对端验证");

        // 签完再改内容（不重签）：对端按线上内容重算基线，必须验签失败。
        let mut tampered = received;
        tampered.rules[0].dst_port = Some(22);
        let wire = mobihop_proto::encode_msg(&tampered).unwrap();
        let received = SignedAcl::from_bytes(&wire).unwrap();
        assert!(
            verify_acl(&received, &issuer.public()).is_err(),
            "篡改规则须验签失败"
        );
    }

    #[test]
    fn v2_resign_command_and_register_use_fresh_bytes() {
        let issuer = IdentityKey::generate();
        let node = mobihop_proto::NodeId([3u8; 8]);
        let mut cmd = sample_command(node);
        cmd.sig_version = Some(2);
        sign_command(&issuer, &mut cmd).unwrap();
        cmd.payload = "{\"collect\":true}".into();
        sign_command(&issuer, &mut cmd).unwrap();
        let wire = mobihop_proto::encode_msg(&cmd).unwrap();
        let received = ControlCommand::from_bytes(&wire).unwrap();
        verify_command(&received, &issuer.public(), node, 30_000)
            .expect("v2 重签后的指令必须能被对端验证");

        let identity = IdentityKey::generate();
        let mut req = RegisterRequest {
            node_id: identity.node_id(),
            identity_pubkey: [0u8; 32],
            hostname: "win11".into(),
            os_arch: "windows-x86_64".into(),
            requested_ipv4: None,
            requested_ipv6: None,
            nonce: 42,
            signature: Vec::new(),
            sig_version: Some(2),
            raw_signed_bytes: None,
            version: Some("0.1.0".into()),
        };
        sign_register(&identity, &mut req).unwrap();
        req.hostname = "win12".into();
        sign_register(&identity, &mut req).unwrap();
        let wire = mobihop_proto::encode_msg(&req).unwrap();
        let received = RegisterRequest::from_bytes(&wire).unwrap();
        verify_register(&received).expect("v2 重签后的注册请求必须能被对端验证");
    }

    /// P0-1：自签伪造 ACL / 控制指令必须被钉扎公钥拒绝（不能仅凭消息自报 issuer 通过）。
    #[test]
    fn forged_self_issued_acl_and_command_are_rejected_by_pinned_issuer() {
        let trusted = IdentityKey::generate();
        let attacker = IdentityKey::generate();
        let mut forged_acl = sample_acl();
        sign_acl(&attacker, &mut forged_acl).unwrap();
        assert!(
            verify_acl_self_issued(&forged_acl).is_ok(),
            "攻击者自签在自洽性检查下是有效的（这正是必须钉扎的原因）"
        );
        assert!(
            verify_acl(&forged_acl, &trusted.public()).is_err(),
            "自签伪造 ACL 必须被钉扎锚点拒绝"
        );
        // 把 issuer_pubkey 改成受信任公钥（签名不变）也必须失败。
        let mut swapped = forged_acl.clone();
        swapped.issuer_pubkey = trusted.public().to_bytes();
        assert!(verify_acl(&swapped, &trusted.public()).is_err());

        let node = mobihop_proto::NodeId([3u8; 8]);
        let mut forged_cmd = sample_command(node);
        sign_command(&attacker, &mut forged_cmd).unwrap();
        assert!(verify_command_self_issued(&forged_cmd, node, 30_000).is_ok());
        assert!(
            verify_command(&forged_cmd, &trusted.public(), node, 30_000).is_err(),
            "自签伪造控制指令必须被钉扎锚点拒绝"
        );
    }

    #[test]
    fn command_rejects_unknown_action_even_if_signed() {
        let issuer = IdentityKey::generate();
        let node = mobihop_proto::NodeId([3u8; 8]);
        let mut cmd = sample_command(node);
        cmd.action = "shell".into();
        sign_command(&issuer, &mut cmd).unwrap();
        assert!(
            verify_command(&cmd, &issuer.public(), node, 30_000).is_err(),
            "白名单之外的动作用同一密钥签名也必须拒绝"
        );
    }
}
