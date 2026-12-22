//! P5.1：**ACL 本地授权上限**（`AclCeiling`）测试。
//!
//! 背景：控制面是策略权威，
//! 一旦被攻陷即可签发**任意签名合法**的 ACL。`AclCeiling` 给节点一条**本地底线**：
//! 签名有效 ≠ 本机必须接受；超限策略被拒绝安装，节点**保留上一版**，不会变成全放行。
//!
//! 这里只测纯逻辑（验签 + 上限 + 版本），不涉及会话/网络。

use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::sign_acl;
use mobihop_dataplane::acl::{AclCeiling, AclEngine, AclError};
use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, SignedAcl};

const NET: [u8; 32] = [7u8; 32];

fn rule(action: AclAction, protocol: AclProtocol) -> AclRule {
    AclRule {
        priority: 10,
        action,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol,
        dst_port: None,
        src_tags: Vec::new(),
    }
}

fn signed(
    issuer: &IdentityKey,
    version: u64,
    default_action: AclAction,
    rules: Vec<AclRule>,
) -> SignedAcl {
    let mut a = SignedAcl {
        version,
        network_id: NET,
        issued_at_ms: 1_000,
        default_action,
        rules,
        issuer_pubkey: [0u8; 32],
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        peer_tags: Vec::new(),
    };
    sign_acl(issuer, &mut a).unwrap();
    a
}

/// `forbid_any_allow`（**默认开启**）拒绝「protocol=Any + Allow」——这正是
/// 被攻陷控制面最可能下发、也最危险的一类规则（等价于放行全部已知协议）。
#[test]
fn ceiling_rejects_any_allow_by_default() {
    let issuer = IdentityKey::generate();
    let dangerous = signed(
        &issuer,
        1,
        AclAction::Deny,
        vec![rule(AclAction::Allow, AclProtocol::Any)],
    );
    // 推荐默认（RECOMMENDED / Default）
    let err = AclEngine::install_with_ceiling(
        dangerous.clone(),
        &issuer.public(),
        &NET,
        None,
        AclCeiling::default(),
    )
    .err()
    .expect("Any-Allow 必须被本地上限拒绝");
    assert!(
        matches!(err, AclError::ExceedsLocalCeiling(_)),
        "错误类型必须是 ExceedsLocalCeiling，实际 {err:?}"
    );

    // 显式关闭检查 ⇒ 允许安装（保留旧行为的逃生门）。
    assert!(AclEngine::install_with_ceiling(
        dangerous,
        &issuer.public(),
        &NET,
        None,
        AclCeiling {
            forbid_any_allow: false,
            ..AclCeiling::default()
        }
    )
    .is_ok());

    // 收紧后的 `Other` 语义仍然成立：显式 Other-Allow 不是 `Any`-Allow，不被上限拒绝。
    let other_allow = signed(
        &issuer,
        2,
        AclAction::Deny,
        vec![rule(AclAction::Allow, AclProtocol::Other)],
    );
    assert!(
        AclEngine::install_with_ceiling(
            other_allow,
            &issuer.public(),
            &NET,
            None,
            AclCeiling::default()
        )
        .is_ok(),
        "显式 Other-Allow 不应被 forbid_any_allow 拒绝"
    );
}

/// `require_default_deny`：要求默认拒绝（默认关闭，避免破坏既有部署）。
#[test]
fn ceiling_can_require_default_deny() {
    let issuer = IdentityKey::generate();
    let permissive_default = signed(
        &issuer,
        1,
        AclAction::Allow,
        vec![rule(AclAction::Allow, AclProtocol::Tcp)],
    );
    let ceiling = AclCeiling {
        require_default_deny: true,
        ..AclCeiling::default()
    };
    let err =
        AclEngine::install_with_ceiling(permissive_default, &issuer.public(), &NET, None, ceiling)
            .err()
            .expect("default_action=Allow 必须被拒");
    assert!(matches!(err, AclError::ExceedsLocalCeiling(_)));

    let deny_default = signed(
        &issuer,
        2,
        AclAction::Deny,
        vec![rule(AclAction::Allow, AclProtocol::Tcp)],
    );
    assert!(
        AclEngine::install_with_ceiling(deny_default, &issuer.public(), &NET, None, ceiling)
            .is_ok()
    );
}

/// `max_allow_rules`：Allow 规则条数上限。
#[test]
fn ceiling_limits_allow_rule_count() {
    let issuer = IdentityKey::generate();
    let two_allow = signed(
        &issuer,
        1,
        AclAction::Deny,
        vec![
            rule(AclAction::Allow, AclProtocol::Tcp),
            rule(AclAction::Allow, AclProtocol::Udp),
        ],
    );
    let ceiling = AclCeiling {
        max_allow_rules: Some(1),
        ..AclCeiling::default()
    };
    let err = AclEngine::install_with_ceiling(two_allow, &issuer.public(), &NET, None, ceiling)
        .err()
        .expect("2 条 Allow > 上限 1，应被拒");
    assert!(matches!(err, AclError::ExceedsLocalCeiling(_)));

    // Deny 规则不计入 Allow 上限。
    let deny_only = signed(
        &issuer,
        2,
        AclAction::Deny,
        vec![
            rule(AclAction::Deny, AclProtocol::Tcp),
            rule(AclAction::Deny, AclProtocol::Udp),
        ],
    );
    assert!(
        AclEngine::install_with_ceiling(deny_only, &issuer.public(), &NET, None, ceiling).is_ok()
    );
}

/// 校验顺序：**验签/网络绑定在前，本地底线在后** ⇒ 篡改包报 `BadSignature` 而非上限错误，
/// 且 `PERMISSIVE` 不改变既有 `install` 语义（兼容性）。
#[test]
fn ceiling_order_and_permissive_compat() {
    let issuer = IdentityKey::generate();
    let mut tampered = signed(
        &issuer,
        1,
        AclAction::Deny,
        vec![rule(AclAction::Allow, AclProtocol::Any)],
    );
    tampered.version = 9; // 破坏签名
    let err = AclEngine::install_with_ceiling(
        tampered,
        &issuer.public(),
        &NET,
        None,
        AclCeiling::default(),
    )
    .err()
    .expect("篡改包必须失败");
    assert!(
        matches!(err, AclError::BadSignature),
        "应先验签再看本地底线，实际 {err:?}"
    );

    // PERMISSIVE = 不做上限检查（`install()` 的既有语义保持不变）。
    let dangerous = signed(
        &issuer,
        2,
        AclAction::Allow,
        vec![rule(AclAction::Allow, AclProtocol::Any)],
    );
    assert!(AclEngine::install(dangerous.clone(), &issuer.public(), &NET, None).is_ok());
    assert!(AclEngine::install_with_ceiling(
        dangerous,
        &issuer.public(),
        &NET,
        None,
        AclCeiling::PERMISSIVE
    )
    .is_ok());

    // 权威安装同样受本机底线约束（版本回退不是绕过上限的理由）。
    let any_allow = signed(
        &issuer,
        3,
        AclAction::Deny,
        vec![rule(AclAction::Allow, AclProtocol::Any)],
    );
    assert!(AclEngine::install_authoritative_with_ceiling(
        any_allow,
        &issuer.public(),
        &NET,
        AclCeiling::default()
    )
    .is_err());
}
