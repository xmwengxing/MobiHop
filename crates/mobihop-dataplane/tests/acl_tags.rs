//! P5.1：**ACL 标签维度**（`AclRule::src_tags`）测试。
//!
//! 语义：规则要求的标签必须**全部**出现在对端的**签名描述符**里才命中；
//! 标签不随数据包传递，所以对端无法在包里自称 `admin`。
//! 取不到对端描述符（空标签）⇒ 带 `src_tags` 的规则一律不命中（fail-closed）。

use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::sign_acl;
use mobihop_dataplane::acl::{AclDecision, AclEngine};
use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, NodeId, SignedAcl};

const NET: [u8; 32] = [3u8; 32];
const ME: NodeId = NodeId([0x01; 8]);
const PEER: NodeId = NodeId([0x02; 8]);

/// 最小 TCP 包（20B IPv4 + 20B TCP），足够 `parse_packet` 提取协议/端口。
fn tcp_packet(dport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2] = 0;
    p[3] = 40;
    p[8] = 64;
    p[9] = 6; // TCP
    p[12..16].copy_from_slice(&[10, 77, 0, 2]);
    p[16..20].copy_from_slice(&[10, 77, 0, 3]);
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[32] = 0x50; // data offset = 5
    p
}

fn tagged_rule(tags: &[&str], port: u16) -> AclRule {
    AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(port),
        src_tags: tags.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn engine(rules: Vec<AclRule>) -> AclEngine {
    let issuer = IdentityKey::generate();
    let mut acl = SignedAcl {
        version: 1,
        network_id: NET,
        issued_at_ms: 1_000,
        default_action: AclAction::Deny,
        rules,
        issuer_pubkey: [0u8; 32],
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        peer_tags: Vec::new(),
    };
    sign_acl(&issuer, &mut acl).unwrap();
    AclEngine::install(acl, &issuer.public(), &NET, None).expect("install acl")
}

/// 对端带 `admin` 标签 ⇒ 命中规则放行。
#[test]
fn tag_rule_allows_peer_carrying_tag() {
    let e = engine(vec![tagged_rule(&["admin"], 22)]);
    let pkt = tcp_packet(22);
    assert_eq!(
        e.check_with_tags(&pkt, PEER, ME, &["admin".to_string()]),
        AclDecision::Allow
    );
}

/// 对端无该标签 ⇒ 规则不命中，落到默认拒绝（**不是**「无标签即放行」）。
#[test]
fn tag_rule_defaults_to_deny_for_untagged_peer() {
    let e = engine(vec![tagged_rule(&["admin"], 22)]);
    let pkt = tcp_packet(22);
    assert_eq!(
        e.check_with_tags(&pkt, PEER, ME, &["guest".to_string()]),
        AclDecision::Deny
    );
    // 完全取不到描述符（空标签）同样是拒绝。
    assert_eq!(e.check_with_tags(&pkt, PEER, ME, &[]), AclDecision::Deny);
}

/// 多条标签规则 = 必须**全部**带齐；只带其中一个不命中。
#[test]
fn all_required_tags_must_be_present() {
    let e = engine(vec![tagged_rule(&["admin", "prod"], 22)]);
    let pkt = tcp_packet(22);
    assert_eq!(
        e.check_with_tags(&pkt, PEER, ME, &["prod".to_string(), "admin".to_string()]),
        AclDecision::Allow
    );
    assert_eq!(
        e.check_with_tags(&pkt, PEER, ME, &["admin".to_string()]),
        AclDecision::Deny
    );
}

/// 标签比较大小写不敏感（`Admin` 与 `admin` 视为同一标签）。
#[test]
fn tag_matching_is_case_insensitive() {
    let e = engine(vec![tagged_rule(&["Admin"], 22)]);
    assert_eq!(
        e.check_with_tags(&tcp_packet(22), PEER, ME, &["ADMIN".to_string()]),
        AclDecision::Allow
    );
}

/// P0-5：标签信任根来自控制面签名的 `SignedAcl.peer_tags`（管理员分配、控制面背书），
/// 数据面 `check()` 直接使用背书标签，`src_tags` 规则不再信任对端自报标签。
#[test]
fn p05_endorsed_peer_tags_drive_src_tags_rules() {
    let issuer = IdentityKey::generate();
    let mut acl = SignedAcl {
        version: 1,
        network_id: NET,
        issued_at_ms: 1_000,
        default_action: AclAction::Deny,
        rules: vec![tagged_rule(&["admin"], 22)],
        peer_tags: vec![mobihop_proto::PeerTags {
            node_id: PEER,
            tags: vec!["Admin".into()],
        }],
        issuer_pubkey: [0u8; 32],
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
    };
    sign_acl(&issuer, &mut acl).unwrap();
    let e = AclEngine::install(acl, &issuer.public(), &NET, None).expect("install acl");
    assert_eq!(e.endorsed_tags(PEER), &["admin".to_string()]);
    assert_eq!(e.check(&tcp_packet(22), PEER, ME), AclDecision::Allow);
    // 未被背书的对端即使“自称”有 admin（旧自报路径）也不能命中，默认拒绝。
    assert_eq!(
        e.check(&tcp_packet(22), NodeId([0x09; 8]), ME),
        AclDecision::Deny
    );
    assert!(e.endorsed_tags(NodeId([0x09; 8])).is_empty());
}

/// 不带 `src_tags` 的旧规则行为完全不变：`check()`（无标签）照常裁决。
#[test]
fn untagged_rule_is_unaffected() {
    let mut rule = tagged_rule(&[], 22);
    rule.src_tags.clear();
    let e = engine(vec![rule]);
    assert_eq!(e.check(&tcp_packet(22), PEER, ME), AclDecision::Allow);
    assert_eq!(e.check(&tcp_packet(23), PEER, ME), AclDecision::Deny);
}
