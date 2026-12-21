//! P3.2：设备名（`NodeDescriptor::alias`）的签名基线与兼容性测试。
//!
//! 照抄 H1 `h1_agent_capabilities.rs` 的字节等价范式：
//! 1. `alias = None` 时 MessagePack 编码与「未加该字段的旧结构」**逐字节一致**；
//! 2. 旧版签出的描述符（无 `alias` 键）能被新代码解析并验签；
//! 3. `alias` 纳入签名基线，篡改 → 验签失败；
//! 4. `validate_alias` 字符集 / 长度 / 首尾 `-` 校验；
//! 5. `alias_conflict_winner` 按 node_id 字典序决胜（与到达顺序无关）。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{AgentCapabilityDescriptor, NodeId};
use mobihop_routing::descriptor::{
    alias_conflict_winner, validate_alias, NodeDescriptor, ALIAS_MAX_LEN,
};
use mobihop_routing::NeighborEntry;
use serde::{Deserialize, Serialize};

fn keys() -> (IdentityKey, TunnelKey) {
    (IdentityKey::generate(), TunnelKey::generate())
}

/// **P3.2 之前**的描述符结构（含 H1 能力宣告，但**没有 `alias`**）。
/// 字段顺序必须与 `NodeDescriptor` 声明顺序一致（MessagePack named 按声明顺序输出）。
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreAliasDescriptor {
    node_id: NodeId,
    identity_pubkey: [u8; 32],
    tunnel_pubkey: [u8; 32],
    virtual_ipv4: Option<std::net::Ipv4Addr>,
    virtual_ipv6: Option<std::net::Ipv6Addr>,
    subnet_cidrs: Vec<ipnet::IpNet>,
    neighbors: Vec<NeighborEntry>,
    capabilities: u32,
    seq: u64,
    lease_secs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_capabilities: Option<AgentCapabilityDescriptor>,
    signature: Vec<u8>,
}

impl PreAliasDescriptor {
    fn from_new(d: &NodeDescriptor) -> Self {
        Self {
            node_id: d.node_id,
            identity_pubkey: d.identity_pubkey,
            tunnel_pubkey: d.tunnel_pubkey,
            virtual_ipv4: d.virtual_ipv4,
            virtual_ipv6: d.virtual_ipv6,
            subnet_cidrs: d.subnet_cidrs.clone(),
            neighbors: d.neighbors.clone(),
            capabilities: d.capabilities,
            seq: d.seq,
            lease_secs: d.lease_secs,
            agent_capabilities: d.agent_capabilities.clone(),
            signature: d.signature.clone(),
        }
    }
}

fn rich_descriptor(identity: &IdentityKey, tunnel: &TunnelKey) -> NodeDescriptor {
    let mut d = NodeDescriptor::new(identity, tunnel);
    // 显式置 None：其它用例可能并行安装进程级设备名，本用例必须与之隔离。
    d.alias = None;
    d.seq = 42;
    d.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    d.neighbors = vec![NeighborEntry {
        node_id: NodeId([1, 2, 3, 4, 5, 6, 7, 8]),
        rtt_ms: 12,
        loss_rate: 0.0,
        ..Default::default()
    }];
    d
}

// 1. 字节等价性 -------------------------------------------------------------

#[test]
fn none_alias_encodes_identically_to_pre_alias() {
    let (identity, tunnel) = keys();
    let mut d = rich_descriptor(&identity, &tunnel);
    d.sign(&identity).unwrap();
    assert!(d.alias.is_none());
    assert!(d.agent_capabilities.is_none());

    let new_bytes = rmp_serde::to_vec_named(&d).unwrap();
    let old_bytes = rmp_serde::to_vec_named(&PreAliasDescriptor::from_new(&d)).unwrap();
    assert_eq!(
        new_bytes, old_bytes,
        "alias=None 时编码必须与 P3.2 之前逐字节一致（否则旧节点验签失败）"
    );
}

#[test]
fn some_alias_changes_bytes_as_documented() {
    let (identity, tunnel) = keys();
    let mut d = rich_descriptor(&identity, &tunnel);
    d.alias = Some("node-a".into());
    d.sign(&identity).unwrap();

    let new_bytes = rmp_serde::to_vec_named(&d).unwrap();
    let old_bytes = rmp_serde::to_vec_named(&PreAliasDescriptor::from_new(&d)).unwrap();
    assert_ne!(
        new_bytes, old_bytes,
        "宣告设备名时编码必然不同 —— 旧节点会丢弃该描述符（与 H1 能力宣告同边界）"
    );
}

// 2. 向后兼容 ---------------------------------------------------------------

#[test]
fn pre_alias_signed_descriptor_decodes_and_verifies() {
    let (identity, tunnel) = keys();
    let mut legacy = PreAliasDescriptor::from_new(&rich_descriptor(&identity, &tunnel));
    // 用旧结构自己的签名基线（signature 置零）签名。
    legacy.signature = vec![0u8; 64];
    let baseline = rmp_serde::to_vec_named(&legacy).unwrap();
    legacy.signature = identity.sign(&baseline).to_bytes().to_vec();
    let bytes = rmp_serde::to_vec_named(&legacy).unwrap();

    let decoded: NodeDescriptor = rmp_serde::from_slice(&bytes).expect("旧描述符应可解析");
    assert!(decoded.alias.is_none(), "旧描述符无 alias 键 → None");
    assert!(decoded.agent_capabilities.is_none());
    decoded.verify().expect("新代码应能验签旧描述符");
}

// 3. alias 纳入签名基线 -----------------------------------------------------

#[test]
fn tampering_alias_fails_signature_verification() {
    let (identity, tunnel) = keys();
    let mut d = rich_descriptor(&identity, &tunnel);
    d.alias = Some("node-a".into());
    d.sign(&identity).unwrap();
    d.verify().expect("签名后应通过");

    d.alias = Some("node-b".into());
    assert!(d.verify().is_err(), "篡改设备名必须验签失败");
}

#[test]
fn per_instance_alias_is_embedded_and_signed() {
    let (identity, tunnel) = keys();
    let mut d = NodeDescriptor::new_with_alias(&identity, &tunnel, Some("home-box".into()));
    assert_eq!(d.alias.as_deref(), Some("home-box"));
    d.sign(&identity).unwrap();
    d.verify().unwrap();

    // 同一身份构造不带 alias 的描述符不会继承上一次的值。
    let d2 = NodeDescriptor::new(&identity, &tunnel);
    assert!(d2.alias.is_none());
}

// 4. 校验规则 ---------------------------------------------------------------

#[test]
fn validate_alias_accepts_dns_safe_names() {
    for good in ["a", "node-a", "pc-01", "abc123", &"x".repeat(ALIAS_MAX_LEN)] {
        assert!(validate_alias(good).is_ok(), "应接受 {good:?}");
    }
}

#[test]
fn validate_alias_rejects_illegal_names() {
    let bad: Vec<String> = vec![
        "".into(),
        "Node-A".into(), // 大写
        "node_a".into(), // 下划线
        "node.a".into(), // 点
        "node a".into(), // 空格
        "-node".into(),  // 首 -
        "node-".into(),  // 尾 -
        "-".into(),      // 仅 -
        "x".repeat(ALIAS_MAX_LEN + 1),
        "节点".into(), // 非 ASCII
    ];
    for b in bad {
        assert!(validate_alias(&b).is_err(), "应拒绝 {b:?}");
    }
}

// 5. 冲突决胜 ---------------------------------------------------------------

#[test]
fn conflict_winner_is_lexicographically_smallest_node_id() {
    let small = NodeId([0x01; 8]);
    let large = NodeId([0xFE; 8]);
    assert_eq!(alias_conflict_winner(small, large), small);
    assert_eq!(alias_conflict_winner(large, small), small, "与参数顺序无关");
    assert_eq!(alias_conflict_winner(small, small), small);
}
