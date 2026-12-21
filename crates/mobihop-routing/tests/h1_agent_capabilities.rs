//! Harmony H1：智能体能力宣告的签名基线与 Gossip 同步测试。
//!
//! 覆盖 ADR-0008 裁决 #6 的全部语义：
//! 1. **字节等价性**：`agent_capabilities = None` 的描述符，其 MessagePack 编码与
//!    「未加该字段的旧版结构」**逐字节相同** ⇒ 旧节点（M1–M8）仍能验签；
//! 2. **向后兼容**：旧版签出的描述符（无该键）能被新代码解析并验签通过；
//! 3. **签名基线覆盖**：`Some(...)` 时篡改其中任一字段 → 验签失败；
//! 4. **陈旧 seq 仍被拒**：`insert_at` 的 seq 检查**先于**验签（M8 性能修复不得回退）；
//! 5. **Gossip 同步**：带能力宣告的描述符经反熵后，对端能读到。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{AgentCapabilityDescriptor, ExposedTool, ToolPermission};
use mobihop_routing::{Gossip, Lsdb, NeighborEntry, NodeDescriptor, RoutingError};

use serde::{Deserialize, Serialize};

fn keys() -> (IdentityKey, TunnelKey) {
    (IdentityKey::generate(), TunnelKey::generate())
}

/// **M1–M8 时代的描述符结构**（无 `agent_capabilities` 字段）。
///
/// 用于**逐字节对比**：新结构在 `agent_capabilities = None` 时必须编码出
/// **完全相同的字节**，否则旧节点会验签失败（混合版本网格断裂）。
///
/// 字段顺序必须与 `NodeDescriptor` 的声明顺序一致 —— MessagePack named 编码
/// 按**字段声明顺序**输出 map 项。
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LegacyDescriptor {
    node_id: mobihop_proto::NodeId,
    identity_pubkey: [u8; 32],
    tunnel_pubkey: [u8; 32],
    virtual_ipv4: Option<std::net::Ipv4Addr>,
    virtual_ipv6: Option<std::net::Ipv6Addr>,
    subnet_cidrs: Vec<ipnet::IpNet>,
    neighbors: Vec<NeighborEntry>,
    capabilities: u32,
    seq: u64,
    lease_secs: u32,
    signature: Vec<u8>,
}

impl LegacyDescriptor {
    /// 由当前 `NodeDescriptor` 构造等价旧结构（丢弃 `agent_capabilities`）。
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
            signature: d.signature.clone(),
        }
    }
}

fn caps(alias: &str) -> AgentCapabilityDescriptor {
    AgentCapabilityDescriptor::new(alias, "linux-x86_64")
        .with_tool(ExposedTool::new(
            "fs_read",
            "读取文件",
            ToolPermission::Read,
        ))
        .with_tool(ExposedTool::new(
            "shell_exec",
            "执行命令",
            ToolPermission::Execute,
        ))
}

// ---------------------------------------------------------------------------
// 1. 字节等价性 —— 混合版本网格不因本字段而断裂
// ---------------------------------------------------------------------------

#[test]
fn none_capabilities_encodes_identically_to_legacy() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.seq = 42;
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    desc.neighbors = vec![NeighborEntry {
        node_id: mobihop_proto::NodeId([1, 2, 3, 4, 5, 6, 7, 8]),
        rtt_ms: 12,
        loss_rate: 0.0,
        ..Default::default()
    }];
    desc.sign(&identity).unwrap();

    // 未宣告能力（None）⇒ 新旧编码必须逐字节相同。
    assert!(desc.agent_capabilities.is_none());
    let new_bytes = rmp_serde::to_vec_named(&desc).expect("编码");
    let legacy_bytes = rmp_serde::to_vec_named(&LegacyDescriptor::from_new(&desc)).expect("编码");
    assert_eq!(
        new_bytes, legacy_bytes,
        "agent_capabilities=None 时编码必须与旧版逐字节一致（否则旧节点验签失败）"
    );
}

#[test]
fn some_capabilities_changes_bytes_as_documented() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.seq = 1;
    desc.agent_capabilities = Some(caps("n1"));
    desc.sign(&identity).unwrap();

    let new_bytes = rmp_serde::to_vec_named(&desc).expect("编码");
    let legacy_bytes = rmp_serde::to_vec_named(&LegacyDescriptor::from_new(&desc)).expect("编码");
    assert_ne!(
        new_bytes, legacy_bytes,
        "已宣告能力时编码必然不同 —— 旧节点会丢弃该描述符（ADR-0008 已定边界）"
    );
}

// ---------------------------------------------------------------------------
// 2. 向后兼容 —— 旧描述符可被新代码解析并验签
// ---------------------------------------------------------------------------

#[test]
fn legacy_signed_descriptor_verifies_with_new_code() {
    let (identity, tunnel) = keys();

    // 构造一个「旧版」描述符：字段集与旧结构一致，用**旧基线**签名。
    let mut legacy = LegacyDescriptor {
        node_id: identity.node_id(),
        identity_pubkey: identity.public().to_bytes(),
        tunnel_pubkey: tunnel.public().to_bytes(),
        virtual_ipv4: Some("10.88.0.1".parse().unwrap()),
        virtual_ipv6: None,
        subnet_cidrs: Vec::new(),
        neighbors: Vec::new(),
        capabilities: 0,
        seq: 7,
        lease_secs: 90,
        signature: vec![0u8; 64],
    };
    legacy.signature = vec![0u8; 64];
    let baseline = rmp_serde::to_vec_named(&legacy).expect("编码");
    legacy.signature = identity.sign(&baseline).to_bytes().to_vec();
    // 重新编码出**已签名**的字节（旧节点在线上收到的就是这个）。
    let signed_bytes = rmp_serde::to_vec_named(&legacy).expect("编码");

    // 新代码解析旧描述符（无 `agent_capabilities` 键）⇒ 应成功且该字段为 None。
    let decoded: NodeDescriptor = rmp_serde::from_slice(&signed_bytes).expect("旧描述符应可解析");
    assert!(decoded.agent_capabilities.is_none());
    assert_eq!(decoded.seq, 7);
    // 新代码的验签（基线字节与旧版一致）⇒ 通过。
    decoded.verify().expect("旧描述符应可验签通过");
}

// ---------------------------------------------------------------------------
// 3. 签名基线覆盖 —— 篡改即失败
// ---------------------------------------------------------------------------

#[test]
fn tampering_with_node_alias_breaks_signature() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.agent_capabilities = Some(caps("node-a"));
    desc.sign(&identity).unwrap();
    desc.verify().expect("签后应通过");

    // 篡改 node_alias ⇒ 验签失败。
    if let Some(c) = desc.agent_capabilities.as_mut() {
        c.node_alias = "node-b".into();
    }
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

#[test]
fn tampering_with_exposed_tools_breaks_signature() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.agent_capabilities = Some(caps("node-a"));
    desc.sign(&identity).unwrap();
    desc.verify().expect("签后应通过");

    // 篡改工具名（把只读工具提升为高危）⇒ 验签失败。
    if let Some(c) = desc.agent_capabilities.as_mut() {
        c.exposed_tools[0].name = "shell_exec".into();
    }
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

#[test]
fn tampering_with_tool_permission_breaks_signature() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.agent_capabilities = Some(caps("node-a"));
    desc.sign(&identity).unwrap();

    // 篡改权限级别（Read → Dangerous）⇒ 验签失败。
    if let Some(c) = desc.agent_capabilities.as_mut() {
        c.exposed_tools[0].permission = ToolPermission::Dangerous;
    }
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

#[test]
fn tampering_with_os_arch_breaks_signature() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.agent_capabilities = Some(caps("node-a"));
    desc.sign(&identity).unwrap();

    if let Some(c) = desc.agent_capabilities.as_mut() {
        c.os_arch = "windows-x86_64".into();
    }
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

#[test]
fn tampering_with_a2a_endpoint_breaks_signature() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.agent_capabilities = Some(caps("node-a"));
    desc.sign(&identity).unwrap();

    if let Some(c) = desc.agent_capabilities.as_mut() {
        c.a2a_endpoint = Some("http://10.0.0.1:9000".into());
    }
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

#[test]
fn injecting_capabilities_into_signed_descriptor_breaks_signature() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sign(&identity).unwrap();
    desc.verify().expect("签后应通过");

    // **注入**能力宣告（原本没有）⇒ 验签失败（防止凭空伪造工具）。
    desc.agent_capabilities = Some(caps("attacker"));
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

#[test]
fn removing_capabilities_from_signed_descriptor_breaks_signature() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.agent_capabilities = Some(caps("node-a"));
    desc.sign(&identity).unwrap();

    // **移除**能力宣告 ⇒ 验签失败。
    desc.agent_capabilities = None;
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

// ---------------------------------------------------------------------------
// 4. Gossip 同步 —— 能力宣告随反熵全网同步
// ---------------------------------------------------------------------------

#[test]
fn capabilities_sync_through_gossip() {
    let (identity, tunnel) = keys();
    // 远端节点（声明了能力）。
    let (remote_identity, remote_tunnel) = keys();
    let mut remote = NodeDescriptor::new(&remote_identity, &remote_tunnel);
    remote.seq = 1;
    remote.agent_capabilities = Some(caps("home-win11"));
    remote.sign(&remote_identity).unwrap();
    let node_id = remote.node_id;

    // 本机节点（未声明能力）。
    let mut local = NodeDescriptor::new(&identity, &tunnel);
    local.sign(&identity).unwrap();
    let mut gossip = Gossip::new(local).expect("本机描述符应被接受");

    // 摄入远端描述符（验签 + seq 检查）。
    assert!(
        gossip.on_descriptor(remote).expect("远端描述符应被接受"),
        "远端描述符应被接受"
    );

    // 对端能读到能力宣告。
    let read = gossip
        .lsdb()
        .agent_capabilities(node_id)
        .expect("应读到能力宣告");
    assert_eq!(read.node_alias, "home-win11");
    assert_eq!(read.os_arch, "linux-x86_64");
    assert_eq!(read.exposed_tools.len(), 2);
    assert_eq!(read.exposed_tools[0].name, "fs_read");
    assert_eq!(read.exposed_tools[1].permission, ToolPermission::Execute);

    // 聚合视图里也能看到。
    let all = gossip.lsdb().all_agent_capabilities();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].0, node_id);
}

#[test]
fn nodes_without_capabilities_are_absent_from_aggregation() {
    let (identity, tunnel) = keys();
    let mut local = NodeDescriptor::new(&identity, &tunnel);
    local.sign(&identity).unwrap();
    let mut gossip = Gossip::new(local).expect("应被接受");

    // 远端节点也未声明能力。
    let (remote_identity, remote_tunnel) = keys();
    let mut remote = NodeDescriptor::new(&remote_identity, &remote_tunnel);
    remote.seq = 1;
    remote.sign(&remote_identity).unwrap();
    let node_id = remote.node_id;
    gossip.on_descriptor(remote).expect("应被接受");

    // 未宣告 ⇒ 不出现在聚合结果中（§6.4）。
    assert!(gossip.lsdb().agent_capabilities(node_id).is_none());
    assert!(gossip.lsdb().all_agent_capabilities().is_empty());
}

#[test]
fn capability_update_bumps_seq_and_resigns() {
    let (identity, tunnel) = keys();
    let mut local = NodeDescriptor::new(&identity, &tunnel);
    local.sign(&identity).unwrap();
    let mut gossip = Gossip::new(local).unwrap();
    let seq_before = gossip.local_descriptor().seq;

    // 声明能力 → bump seq + 重签。
    gossip
        .set_agent_capabilities(Some(caps("n1")), &identity)
        .expect("应成功");
    let seq_after = gossip.local_descriptor().seq;
    assert!(seq_after > seq_before, "能力变更必须 bump seq");
    assert!(
        gossip.local_descriptor().agent_capabilities.is_some(),
        "本地描述符应带能力宣告"
    );
    // 重签后仍可验签。
    gossip.local_descriptor().verify().expect("重签后应可验签");

    // 撤销能力 → 同样 bump seq + 重签。
    gossip
        .set_agent_capabilities(None, &identity)
        .expect("应成功");
    assert!(gossip.local_descriptor().seq > seq_after);
    assert!(gossip.local_descriptor().agent_capabilities.is_none());
    gossip.local_descriptor().verify().expect("重签后应可验签");
}

// ---------------------------------------------------------------------------
// 5. seq 新鲜度检查**先于**验签（M8 性能修复不得回退）
// ---------------------------------------------------------------------------

#[test]
fn stale_seq_is_rejected_before_signature_check() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.seq = 10;
    desc.sign(&identity).unwrap();
    let node_id = desc.node_id;

    let mut lsdb = Lsdb::new();
    lsdb.insert(desc.clone()).expect("首次应被接受");

    // **陈旧 seq + 篡改过的签名** ⇒ 应返回 Ok(false)（被 seq 检查廉价丢弃），
    // 而**不是** Err(BadSignature) —— 这证明 seq 检查确实**前于**验签。
    let mut stale = desc.clone();
    stale.seq = 5;
    stale.signature = vec![0u8; 64]; // 签名无效
    let result = lsdb.insert(stale);
    assert!(
        matches!(result, Ok(false)),
        "陈旧 seq 应先被 seq 检查丢弃（返回 Ok(false)），而非付验签代价；实际: {result:?}"
    );

    // 对照：**新鲜 seq + 无效签名** ⇒ 必须验签失败。
    let mut fresh = desc.clone();
    fresh.seq = 20;
    fresh.signature = vec![0u8; 64];
    assert!(
        matches!(lsdb.insert(fresh), Err(RoutingError::BadSignature)),
        "新鲜 seq 必须走完整验签"
    );
    let _ = node_id;
}
