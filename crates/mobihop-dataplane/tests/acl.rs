//! M7 数据面 ACL 真实执行测试：验签 / 版本 / 包解析 / 规则裁决 / 计数。

use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::sign_acl;
use mobihop_dataplane::acl::{parse_packet, AclDecision, AclEngine};
use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, NodeId, SignedAcl};

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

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

#[test]
fn parses_ipv4_tcp_udp_icmp_and_ports() {
    let tcp = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    let m = parse_packet(&tcp).unwrap();
    assert_eq!(m.protocol, AclProtocol::Tcp);
    assert_eq!(m.src_port, Some(1234));
    assert_eq!(m.dst_port, Some(443));
    assert_eq!(m.src.to_string(), "10.0.0.1");
    assert_eq!(m.dst.to_string(), "10.0.0.2");

    let udp = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, 53, 53);
    assert_eq!(parse_packet(&udp).unwrap().protocol, AclProtocol::Udp);
    let icmp = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1, 0, 0);
    assert_eq!(parse_packet(&icmp).unwrap().protocol, AclProtocol::Icmp);
}

#[test]
fn parses_ipv6_and_rejects_garbage() {
    let mut p = vec![0u8; 48];
    p[0] = 0x60;
    p[6] = 6; // TCP
    p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    p[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    p[40..42].copy_from_slice(&1234u16.to_be_bytes());
    p[42..44].copy_from_slice(&443u16.to_be_bytes());
    let m = parse_packet(&p).unwrap();
    assert_eq!(m.protocol, AclProtocol::Tcp);
    assert_eq!(m.dst_port, Some(443));
    assert_eq!(m.dst.to_string(), "2001:db8::2");

    assert!(parse_packet(&[]).is_none());
    assert!(parse_packet(&[0x45; 10]).is_none()); // 截断
    let mut bad = ipv4([1, 1, 1, 1], [2, 2, 2, 2], 6, 1, 2);
    bad[2..4].copy_from_slice(&999u16.to_be_bytes()); // total > 实际长度
    assert!(parse_packet(&bad).is_none());
}

#[test]
fn install_requires_valid_signature() {
    let issuer = IdentityKey::generate();
    let mut a = acl(&issuer, [7u8; 32], 1, AclAction::Deny, vec![]);
    // 篡改规则但保留签名
    a.rules.push(allow_tcp(443));
    assert!(AclEngine::install(a, &issuer.public(), &[7u8; 32], None).is_err());

    let good = acl(&issuer, [7u8; 32], 1, AclAction::Deny, vec![]);
    assert!(AclEngine::install(good, &issuer.public(), &[7u8; 32], None).is_ok());
}

#[test]
fn install_rejects_network_mismatch_and_stale_version() {
    let issuer = IdentityKey::generate();
    let a = acl(&issuer, [7u8; 32], 3, AclAction::Deny, vec![]);
    assert!(
        AclEngine::install(a.clone(), &issuer.public(), &[9u8; 32], None).is_err(),
        "跨网重放必须拒绝"
    );
    assert!(
        AclEngine::install(a.clone(), &issuer.public(), &[7u8; 32], Some(3)).is_err(),
        "同版本不得重复安装"
    );
    assert!(
        AclEngine::install(a.clone(), &issuer.public(), &[7u8; 32], Some(4)).is_err(),
        "旧版本不得回滚"
    );
    assert!(
        AclEngine::install(a, &issuer.public(), &[7u8; 32], Some(2)).is_ok(),
        "更高版本可安装"
    );
}

#[test]
fn default_deny_blocks_everything() {
    let issuer = IdentityKey::generate();
    let a = acl(&issuer, [7u8; 32], 1, AclAction::Deny, vec![]);
    let engine = AclEngine::install(a, &issuer.public(), &[7u8; 32], None).unwrap();
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    assert_eq!(engine.check(&pkt, nid(1), nid(2)), AclDecision::Deny);
    assert_eq!(engine.stats(), (0, 1));
}

#[test]
fn allow_rule_permit_matching_port_only() {
    let issuer = IdentityKey::generate();
    let a = acl(&issuer, [7u8; 32], 1, AclAction::Deny, vec![allow_tcp(443)]);
    let engine = AclEngine::install(a, &issuer.public(), &[7u8; 32], None).unwrap();
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Allow
    );
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 22),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny
    );
    // UDP 不匹配 TCP 规则
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, 1234, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny
    );
    assert_eq!(engine.stats(), (1, 2));
}

#[test]
fn priority_first_match_wins() {
    let issuer = IdentityKey::generate();
    let rules = vec![
        AclRule {
            priority: 1,
            action: AclAction::Deny,
            src: AclEndpoint::Any,
            dst: AclEndpoint::Any,
            protocol: AclProtocol::Tcp,
            dst_port: Some(22),
            src_tags: Vec::new(),
        },
        AclRule {
            priority: 10,
            action: AclAction::Allow,
            src: AclEndpoint::Any,
            dst: AclEndpoint::Any,
            protocol: AclProtocol::Any,
            dst_port: None,
            src_tags: Vec::new(),
        },
    ];
    let a = acl(&issuer, [7u8; 32], 1, AclAction::Deny, rules);
    let engine = AclEngine::install(a, &issuer.public(), &[7u8; 32], None).unwrap();
    // 22 端口命中 priority=1 的 Deny（即使后面有 Allow-all）
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1, 22),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny
    );
    // 其它端口命中 Allow-all
    assert_eq!(
        engine.check(
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Allow
    );
}

#[test]
fn cidr_and_node_endpoints_match() {
    let issuer = IdentityKey::generate();
    let rules = vec![
        AclRule {
            priority: 1,
            action: AclAction::Allow,
            src: AclEndpoint::CidrV4 {
                network: "10.77.0.0".parse().unwrap(),
                prefix_len: 16,
            },
            dst: AclEndpoint::Node(nid(2)),
            protocol: AclProtocol::Any,
            dst_port: None,
            src_tags: Vec::new(),
        },
        AclRule {
            priority: 2,
            action: AclAction::Deny,
            src: AclEndpoint::Node(nid(9)),
            dst: AclEndpoint::Any,
            protocol: AclProtocol::Any,
            dst_port: None,
            src_tags: Vec::new(),
        },
    ];
    let a = acl(&issuer, [7u8; 32], 1, AclAction::Deny, rules);
    let engine = AclEngine::install(a, &issuer.public(), &[7u8; 32], None).unwrap();
    assert_eq!(
        engine.check(
            &ipv4([10, 77, 1, 5], [10, 77, 0, 2], 6, 1, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Allow
    );
    // 源不在 10.77/16 且不是 nid(9) → 默认 Deny
    assert_eq!(
        engine.check(
            &ipv4([192, 168, 1, 5], [10, 77, 0, 2], 6, 1, 443),
            nid(1),
            nid(2)
        ),
        AclDecision::Deny
    );
    // nid(9) 显式 Deny：源 IP 必须不在 CIDR 内，否则 priority=1 的 CIDR Allow 会先命中，
    // 这正好验证了「首条命中即裁决」的语义。
    assert_eq!(
        engine.check(
            &ipv4([192, 168, 1, 5], [10, 77, 0, 2], 6, 1, 443),
            nid(9),
            nid(2)
        ),
        AclDecision::Deny
    );
}

#[test]
fn malformed_packet_is_denied_even_with_allow_all() {
    let issuer = IdentityKey::generate();
    let rules = vec![AclRule {
        priority: 1,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    }];
    let a = acl(&issuer, [7u8; 32], 1, AclAction::Allow, rules);
    let engine = AclEngine::install(a, &issuer.public(), &[7u8; 32], None).unwrap();
    assert_eq!(engine.check(&[0x45; 8], nid(1), nid(2)), AclDecision::Deny);
    assert_eq!(engine.stats().1, 1);
}

#[test]
fn authoritative_install_accepts_control_plane_version_rollback() {
    // 真机实测发现：控制面数据目录重建后版本号变小，客户端缓存仍是旧高版本 →
    // 「严格递增」安装会失败 → 策略被永久冻结。
    // `install_authoritative` 以控制面为权威（仍强制验签 + network_id 绑定）。
    let issuer = IdentityKey::generate();
    let network_id = [7u8; 32];

    let v5 = acl(
        &issuer,
        network_id,
        5,
        AclAction::Deny,
        vec![allow_tcp(443)],
    );
    let engine = AclEngine::install(v5.clone(), &issuer.public(), &network_id, None).unwrap();
    assert_eq!(engine.version(), 5);

    // 控制面回退到 v1（比本地 v5 小）。
    let v1 = acl(
        &issuer,
        network_id,
        1,
        AclAction::Allow,
        vec![allow_tcp(443)],
    );
    // 严格递增安装被拒（防策略回退到更旧版本）。
    assert!(AclEngine::install(v1.clone(), &issuer.public(), &network_id, Some(5)).is_err());
    // 权威安装成功（控制面为权威）。
    let authoritative =
        AclEngine::install_authoritative(v1.clone(), &issuer.public(), &network_id).unwrap();
    assert_eq!(authoritative.version(), 1);
    assert_eq!(authoritative.default_action(), AclAction::Allow);

    // 权威安装仍强制验签与 network_id 绑定。
    let mut tampered = v1.clone();
    tampered.rules[0].dst_port = Some(22);
    assert!(AclEngine::install_authoritative(tampered, &issuer.public(), &network_id).is_err());
    assert!(AclEngine::install_authoritative(v1, &issuer.public(), &[9u8; 32]).is_err());
}

#[test]
fn version_and_default_action_exposed() {
    let issuer = IdentityKey::generate();
    let a = acl(&issuer, [7u8; 32], 42, AclAction::Allow, vec![]);
    let engine = AclEngine::install(a, &issuer.public(), &[7u8; 32], None).unwrap();
    assert_eq!(engine.version(), 42);
    assert_eq!(engine.default_action(), AclAction::Allow);
}

fn ipv6_with_payload(next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = next_header;
    p[7] = 64;
    p[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    p[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    p[40..].copy_from_slice(payload);
    p
}

#[test]
fn ipv4_non_first_fragment_never_exposes_ports() {
    // 非首分片：fragment offset != 0，载荷前 4 字节伪造为 443 端口也不能被当作端口。
    let mut p = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 443, 443);
    let frag = 0x0010u16; // offset = 2 (16 字节)
    p[6..8].copy_from_slice(&frag.to_be_bytes());
    let m = parse_packet(&p).unwrap();
    assert_eq!(m.protocol, AclProtocol::Tcp);
    assert_eq!(m.src_port, None);
    assert_eq!(m.dst_port, None);

    // 首分片：offset == 0，端口仍可正常解析。
    let mut first = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    first[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF 位
    let m = parse_packet(&first).unwrap();
    assert_eq!(m.dst_port, Some(443));
}

#[test]
fn ipv6_extension_headers_and_icmpv6_are_parsed() {
    // Hop-by-Hop(0) → Fragment(44, offset 0) → TCP(6)，端口位于扩展头之后。
    let mut payload = Vec::new();
    payload.push(44u8); // 下一个头：Fragment
    payload.push(0); // hdr ext len -> (0 + 1) * 8 = 8 字节
    payload.extend_from_slice(&[0u8; 6]);
    payload.push(6u8); // Fragment 后下一个头：TCP
    payload.push(0);
    payload.extend_from_slice(&0u16.to_be_bytes()); // offset=0 + M=0
    payload.extend_from_slice(&[0, 0, 0, 1]); // identification
    payload.extend_from_slice(&1234u16.to_be_bytes());
    payload.extend_from_slice(&443u16.to_be_bytes());
    let pkt = ipv6_with_payload(0, &payload);
    let m = parse_packet(&pkt).unwrap();
    assert_eq!(m.protocol, AclProtocol::Tcp);
    assert_eq!(m.src_port, Some(1234));
    assert_eq!(m.dst_port, Some(443));

    // 非首分片：offset != 0，不得读取端口。
    let mut non_first = Vec::new();
    non_first.push(6u8);
    non_first.push(0);
    non_first.extend_from_slice(&(2u16 << 3).to_be_bytes());
    non_first.extend_from_slice(&[0, 0, 0, 1]);
    non_first.extend_from_slice(&443u16.to_be_bytes());
    non_first.extend_from_slice(&443u16.to_be_bytes());
    let pkt = ipv6_with_payload(44, &non_first);
    let m = parse_packet(&pkt).unwrap();
    assert_eq!(m.protocol, AclProtocol::Tcp);
    assert_eq!(m.dst_port, None);

    // ICMPv6(58) 映射为 Icmp，可被 ICMP 规则命中。
    let icmpv6 = ipv6_with_payload(58, &[128, 0, 0, 0, 0, 0, 0, 1]);
    let m = parse_packet(&icmpv6).unwrap();
    assert_eq!(m.protocol, AclProtocol::Icmp);
    assert_eq!(m.src_port, None);
}

#[test]
fn ipv4_proto_58_is_other_not_icmp() {
    let p58 = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 58, 0, 0);
    let m = parse_packet(&p58).unwrap();
    assert_eq!(m.protocol, AclProtocol::Other, "IPv4 协议号 58 不是 ICMPv6");
    assert!(!m.is_non_first_fragment);

    let p1 = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1, 0, 0);
    assert_eq!(parse_packet(&p1).unwrap().protocol, AclProtocol::Icmp);
}

#[test]
fn non_first_fragments_fail_closed_even_with_allow_defaults() {
    let issuer = IdentityKey::generate();
    let mut allow_all = allow_tcp(443);
    allow_all.protocol = AclProtocol::Any;
    allow_all.dst_port = None;
    let mut allow_other = allow_tcp(443);
    allow_other.protocol = AclProtocol::Other;
    allow_other.dst_port = None;
    let policy = acl(
        &issuer,
        [7u8; 32],
        1,
        AclAction::Allow,
        vec![allow_all, allow_other],
    );
    let engine = AclEngine::install(policy, &issuer.public(), &[7u8; 32], None).unwrap();

    // IPv4 非首片（offset=2）即使策略全放行也必须 Deny。
    let mut v4_frag = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    v4_frag[6..8].copy_from_slice(&0x0002u16.to_be_bytes());
    let m = parse_packet(&v4_frag).unwrap();
    assert!(m.is_non_first_fragment);
    assert_eq!(m.dst_port, None);
    assert_eq!(engine.check(&v4_frag, nid(1), nid(2)), AclDecision::Deny);

    // 对照：IPv4 首片（MF=1, offset=0）端口正常解析，命中 Any-Allow 已知协议放行。
    let mut v4_first = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 443);
    v4_first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let mf = parse_packet(&v4_first).unwrap();
    assert!(!mf.is_non_first_fragment);
    assert_eq!(mf.dst_port, Some(443));
    assert_eq!(engine.check(&v4_first, nid(1), nid(2)), AclDecision::Allow);

    // IPv6 非首片：载荷开头伪装成 Hop-by-Hop(0) + 超大扩展头长度，旧遍历会判 None（畸形）。
    // 正确实现应在 Fragment 头处停止遍历并标记非首片，由 ACL fail-closed 拒绝。
    let mut v6_frag_payload = Vec::new();
    v6_frag_payload.push(6u8); // Fragment 后上层协议：TCP
    v6_frag_payload.push(0u8);
    v6_frag_payload.extend_from_slice(&(2u16 << 3).to_be_bytes()); // offset = 2
    v6_frag_payload.extend_from_slice(&[0, 0, 0, 1]);
    v6_frag_payload.extend_from_slice(&[0, 255]); // 若被误当扩展头：next=0, hdr_ext_len=255
    v6_frag_payload.extend_from_slice(&[0u8; 32]);
    let v6_frag = ipv6_with_payload(44, &v6_frag_payload);
    let mv = parse_packet(&v6_frag).expect("非首片不得按扩展头链误解析为畸形");
    assert!(mv.is_non_first_fragment);
    assert_eq!(mv.protocol, AclProtocol::Tcp);
    assert_eq!(mv.dst_port, None);
    assert_eq!(engine.check(&v6_frag, nid(1), nid(2)), AclDecision::Deny);

    // IPv6 非首片且 Fragment 声明 next=60（Destination Options），后续载荷不足 8B：
    // 不得继续解析后续“扩展头”导致返回 None。
    let mut short_payload = Vec::new();
    short_payload.push(60u8);
    short_payload.push(0u8);
    short_payload.extend_from_slice(&0x0010u16.to_be_bytes()); // offset != 0
    short_payload.extend_from_slice(&[0, 0, 0, 9]);
    short_payload.extend_from_slice(&[0, 0, 0, 0]);
    let pkt = ipv6_with_payload(44, &short_payload);
    let ms = parse_packet(&pkt).expect("非首片后续字节是分片数据而非扩展头");
    assert!(ms.is_non_first_fragment);
    assert_eq!(ms.protocol, AclProtocol::Other);
}

#[test]
fn any_deny_blocks_other_protocols_and_node_any_deny_gates_agent_rpc() {
    let issuer = IdentityKey::generate();
    let mut other_allow = allow_tcp(443);
    other_allow.protocol = AclProtocol::Other;
    other_allow.dst_port = None;
    let any_deny = AclRule {
        priority: 0,
        action: AclAction::Deny,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    };
    let policy = acl(
        &issuer,
        [7u8; 32],
        1,
        AclAction::Allow,
        vec![other_allow, any_deny.clone()],
    );
    let engine = AclEngine::install(policy, &issuer.public(), &[7u8; 32], None).unwrap();
    let gre = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 47, 0, 0);
    assert_eq!(engine.check(&gre, nid(1), nid(2)), AclDecision::Deny);

    // 0x07 节点级门控：吊销双向 Deny 拦截 peer 的 0x07，但不影响其他 peer。
    let mut src_deny = any_deny.clone();
    src_deny.src = AclEndpoint::Node(nid(1));
    src_deny.dst = AclEndpoint::Any;
    let mut dst_deny = any_deny;
    dst_deny.src = AclEndpoint::Any;
    dst_deny.dst = AclEndpoint::Node(nid(1));
    let policy2 = acl(
        &issuer,
        [7u8; 32],
        2,
        AclAction::Allow,
        vec![src_deny, dst_deny],
    );
    let engine2 = AclEngine::install(policy2, &issuer.public(), &[7u8; 32], None).unwrap();
    // src=Node(nid(1)) 拦截来自 nid(1) 的 0x07（无论本机是谁）。
    assert!(!engine2.allows_agent_rpc(nid(1), nid(1)));
    assert!(!engine2.allows_agent_rpc(nid(1), nid(2)));
    // dst=Node(nid(1)) 拦截发往 nid(1) 的 0x07：本机是 nid(1) 时来自 nid(3) 也被拦。
    assert!(!engine2.allows_agent_rpc(nid(3), nid(1)));
    // 与两条规则都不相干的节点间 0x07 不受影响。
    assert!(engine2.allows_agent_rpc(nid(3), nid(2)));
}
