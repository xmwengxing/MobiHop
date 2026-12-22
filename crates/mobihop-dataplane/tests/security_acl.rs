//! M8 安全审查：D 组 —— ACL 绕过与策略语义。
//!
//! 对照 `安全设计说明`：
//! - §6「M7：控制面管理零信任策略（…默认拒绝未授权跨设备访问），版本化 +
//!   完整性校验后下发，**在数据面真实执行**（不允许仅界面展示）」
//! - §1「访问控制在真实数据面执行」
//!
//! 与既有 `crates/mobihop-dataplane/tests/acl.rs`（M7 功能测试）不同，本文件
//! 专门检验**绕过路径**：未签名 / 签名无效 / network_id 不匹配 / 版本回退 /
//! 非 TCP-UDP-ICMP 协议号 / IPv6 语义差异 / 默认拒绝 / 优先级语义。

use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::sign_acl;
use mobihop_dataplane::acl::{parse_packet, AclDecision, AclEngine};
use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, NodeId, SignedAcl};

/// 固定 network_id。
const NET: [u8; 32] = [7u8; 32];

use mobihop_crypto::identity::IdentityPublicKey;
use std::sync::OnceLock;

/// P0-1：所有用例共享同一把钉扎信任锚（模拟节点本地持久化的控制面签发公钥）。
fn shared_issuer() -> IdentityKey {
    static SEED: OnceLock<[u8; 32]> = OnceLock::new();
    let seed = *SEED.get_or_init(|| IdentityKey::generate().to_bytes());
    IdentityKey::from_bytes(&seed)
}

fn trusted() -> IdentityPublicKey {
    shared_issuer().public()
}

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

/// 构造 IPv4 包（proto 可为任意协议号）。
fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, sport: u16, dport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[9] = proto;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p
}

/// 构造 IPv6 包。
fn ipv6(src: [u8; 16], dst: [u8; 16], proto: u8, sport: u16, dport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 60];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(60u16).to_be_bytes());
    p[6] = proto;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p[40..42].copy_from_slice(&sport.to_be_bytes());
    p[42..44].copy_from_slice(&dport.to_be_bytes());
    p
}

/// 构造一份已签名 ACL。
fn acl(
    issuer: &IdentityKey,
    network_id: [u8; 32],
    version: u64,
    default_action: AclAction,
    rules: Vec<AclRule>,
) -> SignedAcl {
    let mut a = SignedAcl {
        version,
        network_id,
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

fn allow_tcp(port: u16) -> AclRule {
    AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(port),
        src_tags: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// D12. ACL 绕过
// ---------------------------------------------------------------------------

/// **D12.1** 未签名的 ACL 必须被拒（签名长度为 0）。
///
/// 设计条款：SECURITY_DESIGN §6「版本化 + 完整性校验后下发」。
#[test]
fn d12_1_unsigned_acl_is_rejected() {
    let unsigned = SignedAcl {
        version: 1,
        network_id: NET,
        issued_at_ms: 1_000,
        default_action: AclAction::Allow,
        rules: vec![allow_tcp(443)],
        issuer_pubkey: [0u8; 32],
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        peer_tags: Vec::new(),
    };
    assert!(
        AclEngine::install(unsigned, &trusted(), &NET, None).is_err(),
        "未签名 ACL 被安装（可被任意伪造）"
    );
}

/// **D12.2** 签名无效（篡改规则后保留旧签名）必须被拒。
#[test]
fn d12_2_tampered_acl_is_rejected() {
    let issuer = shared_issuer();
    let mut a = acl(&issuer, NET, 1, AclAction::Deny, vec![allow_tcp(443)]);
    // 攻击者把放行端口从 443 改成 22，但保留原签名。
    a.rules[0].dst_port = Some(22);
    assert!(
        AclEngine::install(a, &trusted(), &NET, None).is_err(),
        "篡改后的 ACL 被安装（策略可被中间人篡改）"
    );
}

/// **D12.3** network_id 不匹配的 ACL 必须被拒（防止跨网策略注入）。
///
/// 设计条款：SECURITY_DESIGN §2「跨网重放」+ §6「完整性校验」。
#[test]
fn d12_3_network_id_mismatch_is_rejected() {
    let issuer = shared_issuer();
    let other_net = [0xEEu8; 32];
    let a = acl(
        &issuer,
        other_net,
        1,
        AclAction::Allow,
        vec![allow_tcp(443)],
    );
    assert!(
        AclEngine::install(a, &trusted(), &NET, None).is_err(),
        "network_id 不匹配的 ACL 被安装（跨网策略注入）"
    );
}

/// **D12.4** version 回退（<= 当前版本）必须被拒 —— 防止攻击者回放旧策略。
///
/// 设计条款：SECURITY_DESIGN §6「版本化」。
#[test]
fn d12_4_version_rollback_is_rejected() {
    let issuer = shared_issuer();
    let v5 = acl(&issuer, NET, 5, AclAction::Deny, vec![allow_tcp(443)]);
    let engine = AclEngine::install(v5, &trusted(), &NET, None).unwrap();
    assert_eq!(engine.version(), 5);

    // 回退到 v4 → 拒绝。
    let v4 = acl(&issuer, NET, 4, AclAction::Allow, vec![]);
    assert!(
        AclEngine::install(v4, &trusted(), &NET, Some(5)).is_err(),
        "版本回退的 ACL 被安装（旧策略回放）"
    );
    // 相同版本 → 也拒绝（幂等且不允许覆盖）。
    let v5_again = acl(&issuer, NET, 5, AclAction::Allow, vec![]);
    assert!(AclEngine::install(v5_again, &trusted(), &NET, Some(5)).is_err());
    // 升级到 v6 → 允许。
    let v6 = acl(&issuer, NET, 6, AclAction::Allow, vec![]);
    assert!(AclEngine::install(v6, &trusted(), &NET, Some(5)).is_ok());
}

/// **D12.5** 非 TCP/UDP/ICMP 协议号（如 47=GRE、50=ESP、89=OSPF）必须有
/// **明确裁决**，不得意外 Allow。
///
/// **P5.1 收紧后的语义（安全审查发现 #7 的真实修复）**：
/// - 未知协议号解析为 `AclProtocol::Other`（不再是 `Any`）；
/// - `Any` 规则**只匹配已知协议** ⇒ 即使策略里有 `Any`-Allow，GRE/ESP/OSPF 也**不会**被放行；
/// - 要放行未知协议必须**显式**写 `protocol: Other`（本测试的第三个场景）。
///
/// 设计条款：SECURITY_DESIGN §6「默认拒绝未授权跨设备访问」。
#[test]
fn d12_5_non_tcp_udp_icmp_protocols_have_explicit_verdict() {
    let issuer = shared_issuer();

    // 场景 1：默认 Deny + 仅允许 TCP 443 → GRE/ESP/OSPF 必须 Deny。
    let strict = acl(&issuer, NET, 1, AclAction::Deny, vec![allow_tcp(443)]);
    let engine = AclEngine::install(strict, &trusted(), &NET, None).unwrap();
    for (name, proto) in [("GRE", 47u8), ("ESP", 50), ("OSPF", 89), ("SCTP", 132)] {
        let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], proto, 0, 0);
        assert_eq!(
            engine.check(&pkt, nid(1), nid(2)),
            AclDecision::Deny,
            "{name}（协议号 {proto}）在默认拒绝策略下被放行（绕过）"
        );
    }
    // TCP 443 仍应放行（对照组）。
    let tcp443 = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    assert_eq!(engine.check(&tcp443, nid(1), nid(2)), AclDecision::Allow);

    // 场景 2（**P5.1 已收紧**）：策略里有 `protocol: Any` 的 Allow 规则时，
    // 未知协议**仍然被拒** —— 这正是旧的「配置陷阱」被消除的证据。
    let any_allow = AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    };
    let any_allow_acl = acl(&issuer, NET, 1, AclAction::Deny, vec![any_allow]);
    let engine2 = AclEngine::install(any_allow_acl, &trusted(), &NET, None).unwrap();
    let gre = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 47, 0, 0);
    assert_eq!(
        engine2.check(&gre, nid(1), nid(2)),
        AclDecision::Deny,
        "P5.1 收紧后 Any-Allow 不应再放行未知协议（GRE 已被绕过）"
    );
    // 已知协议仍被 Any-Allow 放行（对照组，证明 Any 语义未被误伤）。
    assert_eq!(engine2.check(&tcp443, nid(1), nid(2)), AclDecision::Allow);

    // 场景 3：**显式** `protocol: Other` 的 Allow 规则才能放行未知协议。
    let other_allow = AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Other,
        dst_port: None,
        src_tags: Vec::new(),
    };
    let other_acl = acl(&issuer, NET, 1, AclAction::Deny, vec![other_allow]);
    let engine3 = AclEngine::install(other_acl, &trusted(), &NET, None).unwrap();
    assert_eq!(
        engine3.check(&gre, nid(1), nid(2)),
        AclDecision::Allow,
        "显式 Other-Allow 应放行 GRE"
    );
    // 但 `Other` 规则不应放行已知协议（TCP 必须显式允许）。
    assert_eq!(engine3.check(&tcp443, nid(1), nid(2)), AclDecision::Deny);
}

/// **D12.6** 畸形 / 截断 / 非法 IP 包必须一律 Deny（不得因解析失败而放行）。
#[test]
fn d12_6_malformed_packets_are_denied() {
    let issuer = shared_issuer();
    let strict = acl(&issuer, NET, 1, AclAction::Deny, vec![allow_tcp(443)]);
    let engine = AclEngine::install(strict, &trusted(), &NET, None).unwrap();

    let cases: Vec<Vec<u8>> = vec![
        vec![],                                  // 空包
        vec![0x45],                              // 只有版本字
        vec![0x45, 0, 0, 40, 0, 0, 0, 0, 0, 47], // 声明 40 字节但只有 10 字节
        {
            // ihl=0（非法，< 5）
            let mut p = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1, 443);
            p[0] = 0x40;
            p
        },
        {
            // total length 小于 ihl
            let mut p = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1, 443);
            p[2..4].copy_from_slice(&10u16.to_be_bytes());
            p
        },
        {
            // 非 IPv4 / 非 IPv6 版本号
            let mut p = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1, 443);
            p[0] = 0x75;
            p
        },
    ];
    for (i, pkt) in cases.iter().enumerate() {
        assert_eq!(
            engine.check(pkt, nid(1), nid(2)),
            AclDecision::Deny,
            "畸形包 #{i} 被放行（解析失败应一律拒绝）"
        );
    }
    // 畸形包也应计入 denied 计数。
    let (_, denied) = engine.stats();
    assert!(denied >= cases.len() as u64, "畸形包未计入拒绝计数");
}

/// **D12.7** IPv6 路径的 ACL 裁决语义必须与 IPv4 **无差异**
/// （同样的规则集、同样的判定结果）。
///
/// 设计条款：SECURITY_DESIGN §6「默认拒绝未授权跨设备访问」——
/// 双栈语义差异是常见的策略绕过（IPv4 被拒但 IPv6 被放行）。
#[test]
fn d12_7_ipv6_verdict_matches_ipv4_semantics() {
    let issuer = shared_issuer();
    // 规则：允许 TCP 443（Any→Any），默认 Deny。
    let strict = acl(&issuer, NET, 1, AclAction::Deny, vec![allow_tcp(443)]);
    let engine = AclEngine::install(strict, &trusted(), &NET, None).unwrap();

    let v4_src = [10, 0, 0, 1];
    let v4_dst = [10, 0, 0, 2];
    let v6_src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_dst = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    // TCP 443：双栈都 Allow。
    assert_eq!(
        engine.check(&ipv4(v4_src, v4_dst, 6, 1234, 443), nid(1), nid(2)),
        AclDecision::Allow
    );
    assert_eq!(
        engine.check(&ipv6(v6_src, v6_dst, 6, 1234, 443), nid(1), nid(2)),
        AclDecision::Allow,
        "IPv6 的 TCP 443 裁决与 IPv4 不一致（双栈语义差异）"
    );
    // TCP 22：双栈都 Deny。
    assert_eq!(
        engine.check(&ipv4(v4_src, v4_dst, 6, 1234, 22), nid(1), nid(2)),
        AclDecision::Deny
    );
    assert_eq!(
        engine.check(&ipv6(v6_src, v6_dst, 6, 1234, 22), nid(1), nid(2)),
        AclDecision::Deny,
        "IPv6 的 TCP 22 裁决与 IPv4 不一致（双栈语义差异）"
    );
    // UDP / ICMP / GRE：双栈都 Deny。
    for proto in [17u8, 1, 47] {
        assert_eq!(
            engine.check(&ipv4(v4_src, v4_dst, proto, 1, 1), nid(1), nid(2)),
            AclDecision::Deny
        );
        assert_eq!(
            engine.check(&ipv6(v6_src, v6_dst, proto, 1, 1), nid(1), nid(2)),
            AclDecision::Deny,
            "IPv6 协议 {proto} 的裁决与 IPv4 不一致"
        );
    }
}

/// **D12.8** IPv6 的 CIDR 规则必须只匹配 IPv6 地址（不得误匹配 IPv4，
/// 反之亦然）。
#[test]
fn d12_8_cidr_rules_do_not_cross_address_families() {
    let issuer = shared_issuer();
    let rule_v6 = AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::CidrV6 {
            network: "fd00::".parse::<std::net::Ipv6Addr>().unwrap(),
            prefix_len: 64,
        },
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(443),
        src_tags: Vec::new(),
    };
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Deny, vec![rule_v6]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();

    let v6_src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_dst = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    assert_eq!(
        engine.check(&ipv6(v6_src, v6_dst, 6, 1, 443), nid(1), nid(2)),
        AclDecision::Allow,
        "IPv6 CIDR 规则未匹配 IPv6 地址"
    );
    // 同前缀长度的 IPv4 地址不应被 IPv6 CIDR 规则放行。
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny,
        "IPv6 CIDR 规则误匹配了 IPv4 地址（跨地址族匹配）"
    );
}

// ---------------------------------------------------------------------------
// D13. 默认拒绝
// ---------------------------------------------------------------------------

/// **D13.1** 无任何规则时，非白名单流量必须被拒（默认拒绝语义）。
///
/// 设计条款：SECURITY_DESIGN §6「默认拒绝未授权跨设备访问」。
#[test]
fn d13_1_empty_rule_set_denies_everything() {
    let issuer = shared_issuer();
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Deny, vec![]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny
    );
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, 53, 53),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny
    );
    assert_eq!(
        engine.check(&ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1, 0, 0), nid(1), nid(2)),
        AclDecision::Deny
    );
}

/// **D13.2** 默认动作是 Allow 时，只有**显式** Deny 规则能拦截 ——
/// 验证「显式拒绝优先于默认」这一语义存在且可表达。
///
/// 注意：当前引擎是**首命中**语义（priority 升序），因此 Allow 规则排在前面
/// 时会「赢」于 Deny 规则 —— 这正是 D14 要检验的风险点。
#[test]
fn d13_2_explicit_deny_rule_blocks_traffic() {
    let issuer = shared_issuer();
    let deny_rule = AclRule {
        priority: 10,
        action: AclAction::Deny,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(22),
        src_tags: Vec::new(),
    };
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Allow, vec![deny_rule]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 22),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny,
        "显式 Deny 规则未生效"
    );
    // 未被显式 Deny 的端口走默认 Allow。
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Allow
    );
}

// ---------------------------------------------------------------------------
// D14. 优先级语义
// ---------------------------------------------------------------------------

/// **D14.1** 多规则命中时必须按 **priority 升序首命中**。
///
/// 设计条款：SECURITY_DESIGN §6「优先级」。
#[test]
fn d14_1_first_match_by_ascending_priority_wins() {
    let issuer = shared_issuer();
    // 两条规则都匹配 TCP 443：priority 5 = Deny，priority 20 = Allow。
    let deny_first = AclRule {
        priority: 5,
        action: AclAction::Deny,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(443),
        src_tags: Vec::new(),
    };
    let allow_second = AclRule {
        priority: 20,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(443),
        src_tags: Vec::new(),
    };
    let engine = AclEngine::install(
        acl(
            &issuer,
            NET,
            1,
            AclAction::Allow,
            vec![allow_second.clone(), deny_first.clone()],
        ),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    // 输入顺序被打乱（Allow 在前），但 priority 5 的 Deny 必须先命中。
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny,
        "priority 更高的严格规则未优先命中（宽松规则压过严格规则）"
    );
}

/// **D14.2** **风险行为如实记录**：若「宽松规则」的 priority **更小**
/// （即排在前），它会**赢过**严格规则 —— 这是首命中语义的直接后果。
///
/// 这**不是缺陷**（priority 就是给管理员表达顺序的），但它是一条**运维陷阱**：
/// 若控制台把「Allow」默认排在「Deny」之前，策略会出现反直觉的放行。
/// 本测试固化该语义并在报告中列为**低危发现 / 运维风险**。
#[test]
fn d14_2_looser_rule_with_lower_priority_wins_documented_semantics() {
    let issuer = shared_issuer();
    let allow = AclRule {
        priority: 1,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    };
    let deny = AclRule {
        priority: 2,
        action: AclAction::Deny,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    };
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Deny, vec![deny, allow]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Allow,
        "首命中语义变化：priority 更小的宽松规则应胜出"
    );
}

/// **D14.3** 相同 priority 的规则必须有一个**确定**的结果（不得随
/// `HashMap` 迭代顺序漂移）。
///
/// 注：当前 `rules` 是 `Vec`，排序用 `sort_by_key`（稳定排序）→ 输入顺序决定
/// 同优先级内的先后。引擎本身是确定性的（同样输入 → 同样输出），
/// 但**策略文件里同 priority 规则的书写顺序会影响结果**。测试固化「确定性」。
#[test]
fn d14_3_same_priority_rules_have_deterministic_outcome() {
    let issuer = shared_issuer();
    let deny = AclRule {
        priority: 10,
        action: AclAction::Deny,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    };
    let allow = AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    };
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);

    // 相同输入 → 相同输出（确定性）。
    let e1 = AclEngine::install(
        acl(
            &issuer,
            NET,
            1,
            AclAction::Deny,
            vec![deny.clone(), allow.clone()],
        ),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    let e2 = AclEngine::install(
        acl(
            &issuer,
            NET,
            1,
            AclAction::Deny,
            vec![deny.clone(), allow.clone()],
        ),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    assert_eq!(
        e1.check(&pkt, nid(1), nid(2)),
        e2.check(&pkt, nid(1), nid(2))
    );
}

/// **D14.4** 端口匹配必须精确（不得把 443 端口的流量匹配到 80 规则）。
#[test]
fn d14_4_port_matching_is_exact() {
    let issuer = shared_issuer();
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Deny, vec![allow_tcp(443)]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Allow
    );
    // 端口不同 → 不命中该规则 → 默认 Deny。
    for port in [80u16, 22, 8080, 4430] {
        assert_eq!(
            engine.check(
                &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, port),
                nid(1),
                nid(2)
            ),
            AclDecision::Deny,
            "端口 {port} 被错误匹配到 443 规则"
        );
    }
}

/// **D14.5** 协议匹配必须精确：`protocol: Tcp` 的规则不得匹配 UDP 包
/// （否则「只放行 TCP 443」会顺带放行 UDP 443）。
#[test]
fn d14_5_protocol_matching_is_exact() {
    let issuer = shared_issuer();
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Deny, vec![allow_tcp(443)]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny,
        "UDP 443 被 TCP 规则放行（协议匹配不精确）"
    );
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1, 0, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny,
        "ICMP 被 TCP 规则放行（协议匹配不精确）"
    );
}

/// **D14.6** 端点匹配必须精确：`AclEndpoint::Node` 只匹配该节点。
#[test]
fn d14_6_node_endpoint_matching_is_exact() {
    let issuer = shared_issuer();
    let rule = AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Node(nid(1)),
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(443),
        src_tags: Vec::new(),
    };
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Deny, vec![rule]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    // peer = nid(1) → 命中。
    assert_eq!(engine.check(&pkt, nid(1), nid(2)), AclDecision::Allow);
    // peer = nid(3) → 不命中 → 默认 Deny。
    assert_eq!(engine.check(&pkt, nid(3), nid(2)), AclDecision::Deny);
}

/// **D14.7** 裁决计数必须准确区分 Allow / Deny（供审计与告警使用）。
#[test]
fn d14_7_verdict_counters_are_accurate() {
    let issuer = shared_issuer();
    let engine = AclEngine::install(
        acl(&issuer, NET, 1, AclAction::Deny, vec![allow_tcp(443)]),
        &trusted(),
        &NET,
        None,
    )
    .unwrap();
    engine.check(
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443),
        nid(1),
        nid(2),
    );
    engine.check(
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 22),
        nid(1),
        nid(2),
    );
    engine.check(
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 80),
        nid(1),
        nid(2),
    );
    let (allowed, denied) = engine.stats();
    assert_eq!(allowed, 1, "Allow 计数错误");
    assert_eq!(denied, 2, "Deny 计数错误");
}

/// **D14.8** `parse_packet` 对未知协议必须解析为 [`AclProtocol::Other`]（**P5.1 收紧后**），
/// 且**不**携带端口（避免把 GRE 的字节误当端口）。
///
/// 这决定了 D12.5 的行为：未知协议在「只允许 TCP」策略下落入默认 Deny，
/// 且 `Any`-Allow 规则也不会匹配它（必须显式 `protocol: Other`）。
#[test]
fn d14_8_unknown_protocol_parses_to_other_without_ports() {
    let gre = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 47, 0x1234, 0x5678);
    let meta = parse_packet(&gre).expect("GRE 包应可解析");
    assert_eq!(
        meta.protocol,
        AclProtocol::Other,
        "P5.1 收紧后未知协议应为 Other（不再是 Any）"
    );
    assert_eq!(meta.src_port, None, "未知协议不应暴露端口");
    assert_eq!(meta.dst_port, None, "未知协议不应暴露端口");

    // 已测已知协议仍正确分类且带端口。
    let tcp = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    let tcp_meta = parse_packet(&tcp).expect("TCP 包应可解析");
    assert_eq!(tcp_meta.protocol, AclProtocol::Tcp);
    assert_eq!(tcp_meta.src_port, Some(1234));
    assert_eq!(tcp_meta.dst_port, Some(443));
}
