//! Gossip 拓扑同步状态机（PROTOCOL_DESIGN §4.2，同步核心）。
//!
//! 拥有本地描述符与 LSDB，负责：摄入远端描述符（验签优先、seq 去重）、
//! 邻居变更重签、自身租约续租、由双向边重算双转发表、反熵快照与摘要。
//! 异步收发驱动见 [`crate::router::Router`]；本结构不含 I/O，便于确定性单测。
//!
//! 安全纪律：私钥仅由调用方临时传入用于重签，Gossip 自身不持有身份私钥。

use std::time::Instant;

use mobihop_crypto::identity::IdentityKey;
use mobihop_proto::{AgentCapabilityDescriptor, NodeId};
use serde::{Deserialize, Serialize};

use crate::descriptor::{NeighborEntry, NodeDescriptor};
use crate::error::RoutingError;
use crate::fragment::GossipFragment;
use crate::lsdb::Lsdb;
use crate::route::compute_routes;
use crate::table::{ForwardingTables, VirtualIpTable};

/// Gossip 线速消息体（MessagePack）：一批描述符（反熵全量 / 触发增量）。
///
/// 单帧载荷受 `MAX_FRAME` 约束，发送方按需拆分为每帧少量描述符。
///
/// `fragment` 是**可选**的分片载荷（见 [`crate::fragment`]）：
/// - `None` 时该键**完全不出现** ⇒ 编码与旧版**逐字节一致**；
/// - 旧节点解码时忽略未知键 ⇒ 收到分片帧安全忽略、不会崩。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GossipMessage {
    /// 描述符批次。
    pub descriptors: Vec<NodeDescriptor>,
    /// 超大描述符的**跨帧分片**（与 `descriptors` 二选一；同时出现时两者都处理）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<GossipFragment>,
    /// Phase 5A：LSDB 摘要（32B BLAKE3，Digest-First 反熵；`None` 时不编码，与旧版逐字节一致）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<[u8; 32]>,
    /// Phase 5A：摘要不一致时请求对端回送快照（`None`/`false` 时不编码）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub need_sync: Option<bool>,
}

impl GossipMessage {
    /// 构造仅含描述符批次的消息（保持与旧版编码逐字节一致）。
    pub fn descriptors(descriptors: Vec<NodeDescriptor>) -> Self {
        Self {
            descriptors,
            fragment: None,
            digest: None,
            need_sync: None,
        }
    }

    /// 构造 Digest-First 周期反熵探针帧。
    pub fn digest_only(digest: [u8; 32]) -> Self {
        Self {
            descriptors: Vec::new(),
            fragment: None,
            digest: Some(digest),
            need_sync: None,
        }
    }

    /// 构造摘要不一致时的增量快照请求帧。
    pub fn sync_request(digest: [u8; 32]) -> Self {
        Self {
            descriptors: Vec::new(),
            fragment: None,
            digest: Some(digest),
            need_sync: Some(true),
        }
    }
}

/// Gossip 同步状态机。
pub struct Gossip {
    self_id: NodeId,
    local_desc: NodeDescriptor,
    lsdb: Lsdb,
    /// 与本机有**新鲜链路**的邻居（裁剪本机描述符时必须保留）。
    ///
    /// 双向边确认要求双方互相声明 ⇒ 砍掉「与本机直连那条边」的邻居声明，
    /// 等于自己把这条边作废（对端还声明着我们，但我们不声明它）⇒ 断链。
    /// 所以裁剪时这些邻居**只能丢可选测量字段，不能整条删除**；
    /// 真装不下时走**跨帧分片**，而不是删掉它。
    protected_neighbors: Vec<NodeId>,
}

impl Gossip {
    /// 由**已签名**的本地描述符构造（自身描述符入 LSDB，验签失败返回 Err）。
    pub fn new(local_desc: NodeDescriptor) -> Result<Self, RoutingError> {
        let self_id = local_desc.node_id;
        let mut lsdb = Lsdb::new();
        lsdb.insert(local_desc.clone())?;
        Ok(Self {
            self_id,
            local_desc,
            lsdb,
            protected_neighbors: Vec::new(),
        })
    }

    /// 声明「与本机有新鲜链路」的邻居集合（裁剪本机描述符时优先保留）。
    ///
    /// 由 Router 在重建邻居声明时同步（见 `Router::sync_neighbors`）。
    pub fn set_protected_neighbors(&mut self, ids: Vec<NodeId>) {
        self.protected_neighbors = ids;
    }

    /// 本节点标识。
    pub fn self_id(&self) -> NodeId {
        self.self_id
    }

    /// 本地描述符（含最新 seq 与签名）。
    pub fn local_descriptor(&self) -> &NodeDescriptor {
        &self.local_desc
    }

    /// 链路状态数据库只读引用。
    pub fn lsdb(&self) -> &Lsdb {
        &self.lsdb
    }

    /// 摄入远端描述符：验签 + node_id 绑定 + seq 新鲜度。
    ///
    /// 伪造/篡改返回 Err（先于任何状态变更）；陈旧 seq 返回 `false`；有效更新返回 `true`。
    pub fn on_descriptor(&mut self, descriptor: NodeDescriptor) -> Result<bool, RoutingError> {
        self.lsdb.insert(descriptor)
    }

    /// 续租：bump seq、用身份私钥重签、回写 LSDB（刷新自身租约接收时间）。
    pub fn refresh(&mut self, identity: &IdentityKey) -> Result<(), RoutingError> {
        self.local_desc.seq += 1;
        // **构造期总体积预算**：签名前裁剪，保证裁剪后的描述符仍能被对端验签
        // （签名覆盖全部字段，签完再裁 ⇒ 验签失败）。
        // 超大描述符会被边缘房间 Gossip 整条跳过 ⇒ 对端永远收不到本机的最新
        // 描述符/地址（表现为「反复重启才能连通」）。
        // 与本机有新鲜链路的邻居**受保护**：只丢其可选测量字段，不整条删除
        // （双向边确认靠成员关系，删了就断链；实在装不下走跨帧分片）。
        let report = self.local_desc.trim_to_budget_protected(
            crate::descriptor::DESCRIPTOR_MAX_BYTES,
            &self.protected_neighbors,
        );
        if report.trimmed {
            tracing::warn!(
                node_id = %self.local_desc.node_id,
                before = report.before,
                after = report.after,
                budget = crate::descriptor::DESCRIPTOR_MAX_BYTES,
                stripped_optional_neighbors = report.stripped_optional_neighbors,
                dropped_neighbors = report.dropped_neighbors,
                dropped_tags = report.dropped_tags,
                dropped_subnets = report.dropped_subnets,
                dropped_relays = report.dropped_relays,
                dropped_endpoints = report.dropped_endpoints,
                over_budget = report.over_budget,
                "本机描述符超过单帧预算，已在签名前裁剪"
            );
        }
        self.local_desc.sign(identity)?;
        self.lsdb.insert(self.local_desc.clone())?;
        Ok(())
    }

    /// 本机描述符当前 `seq`（Lamport 计数）。
    pub fn local_seq(&self) -> u64 {
        self.local_desc.seq
    }

    /// P5.1 修复：把本机 `seq` 抬到**不低于** `floor` 后重签续租。
    ///
    /// 用于进程重启：`seq` 原本从 0 重新开始，而邻居 LSDB 里已有更高 `seq` 的旧描述符 ⇒
    /// 新描述符被当作陈旧条目丢弃，**重启后修改的标签/别名/能力宣告永远不生效**。
    /// 启动时以持久化的旧值为下限重新起跳即可让对端接受。
    pub fn seed_seq_floor(
        &mut self,
        floor: u64,
        identity: &IdentityKey,
    ) -> Result<u64, RoutingError> {
        if self.local_desc.seq < floor {
            self.local_desc.seq = floor;
        }
        self.refresh(identity)?;
        Ok(self.local_desc.seq)
    }

    /// 更新本地邻居声明并续租重签（邻居变更触发拓扑扩散）。
    pub fn set_neighbors(
        &mut self,
        neighbors: Vec<NeighborEntry>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        self.local_desc.neighbors = neighbors;
        self.refresh(identity)
    }

    /// 声明「不可作为第三方转发跳板」的本地邻居（边缘房间 RoomLink 等）。
    pub fn set_non_transit_neighbors(&mut self, mut ids: Vec<NodeId>) {
        ids.sort_by_key(|id| id.0);
        ids.dedup();
        self.local_desc.non_transit_neighbors = ids;
    }

    /// 设置本地虚拟 IP 并续租重签（M3 节点配置下发）。
    pub fn set_virtual_ips(
        &mut self,
        ipv4: Option<std::net::Ipv4Addr>,
        ipv6: Option<std::net::Ipv6Addr>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        self.local_desc.virtual_ipv4 = ipv4;
        self.local_desc.virtual_ipv6 = ipv6;
        self.refresh(identity)
    }

    /// 声明本机代理的子网 CIDR 并续租重签（M5 子网代理）。
    ///
    /// 子网随签名描述符经 Gossip 全网同步，其他节点据此把目的 IP 落在
    /// 该 CIDR 的流量按 LPM 路由到本网关节点（[`VirtualIpTable`]）。
    pub fn set_subnet_cidrs(
        &mut self,
        cidrs: Vec<ipnet::IpNet>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        self.local_desc.subnet_cidrs = cidrs;
        self.local_desc.capabilities |= crate::descriptor::CAP_SUBNET_GATEWAY;
        self.refresh(identity)
    }

    /// 追加本地能力位并续租重签（M6 专用中继发布 `CAP_RELAY` / Exit Node 等）。
    ///
    /// 用按位或累加，避免覆盖其他模块（子网网关等）已宣告的能力位。
    pub fn set_capabilities(
        &mut self,
        capabilities: u32,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        // OS 位恒随宣告（描述符新建时已带，这里再或一次保证直接赋值路径也不丢）。
        self.local_desc.capabilities |= capabilities | crate::descriptor::os_capability_bits();
        self.refresh(identity)
    }

    /// 声明本机激活档案的图标与配色（编码进能力位，保持与旧节点完全兼容）。
    pub fn set_profile_appearance(
        &mut self,
        icon: Option<&str>,
        color: Option<&str>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        let next =
            crate::descriptor::with_profile_appearance(self.local_desc.capabilities, icon, color);
        if next == self.local_desc.capabilities {
            return Ok(());
        }
        self.local_desc.capabilities = next;
        self.refresh(identity)
    }

    /// 声明本机的智能体能力宣告并续租重签（Harmony H1）。
    ///
    /// 能力宣告**纳入签名基线**（`NodeDescriptor::signing_bytes` 覆盖该字段），
    /// 因此本方法会 bump `seq` 并**重签**，让全网 Gossip 都能同步到最新宣告。
    ///
    /// 传 `None` 表示撤销宣告（同样需要重签）。
    pub fn set_agent_capabilities(
        &mut self,
        capabilities: Option<AgentCapabilityDescriptor>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        self.local_desc.agent_capabilities = capabilities;
        self.refresh(identity)
    }

    /// P5.1：设置本机标签并续租重签（标签纳入签名基线，对端无法冒充）。
    pub fn set_tags(
        &mut self,
        tags: Vec<String>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        self.local_desc.tags = tags;
        self.refresh(identity)
    }

    /// P1：设置本机 NAT 画像并续租重签（纳入签名基线，对端无法冒充）。
    pub fn set_nat_profile(
        &mut self,
        profile: Option<crate::descriptor::NatProfile>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        self.local_desc.nat_profile = profile;
        self.refresh(identity)
    }

    /// R8-P1：设置本机同网共享的脱敏中继实例摘要并续租重签（零凭据，上限 `MAX_ANNOUNCED_RELAYS`）。
    pub fn set_announced_relays(
        &mut self,
        mut relays: Vec<crate::descriptor::SharedRelaySummary>,
        identity: &IdentityKey,
    ) -> Result<(), RoutingError> {
        relays.truncate(crate::descriptor::MAX_ANNOUNCED_RELAYS);
        self.local_desc.announced_relays = relays;
        self.refresh(identity)
    }

    /// 全量描述符快照（反熵同步用）。
    pub fn snapshot(&self) -> Vec<NodeDescriptor> {
        self.lsdb.snapshot()
    }

    /// 摘要（排序 `(node_id, seq)` 的 BLAKE3，反熵比对用）。
    pub fn digest(&self) -> [u8; 32] {
        self.lsdb.digest()
    }

    /// 以当前时间摘除过期租约节点，返回是否有摘除。
    pub fn expire(&mut self) -> bool {
        !self.lsdb.expire().is_empty()
    }

    /// N3：摘除某节点的描述符（本机拒绝该对端时使用）；返回是否确实存在。
    ///
    /// 调用方随后必须 [`Self::recompute`]，否则转发表仍指向已摘除的节点。
    pub fn remove(&mut self, id: NodeId) -> bool {
        self.lsdb.remove(id)
    }

    /// 以指定时间摘除过期租约节点（测试可控时钟），返回是否有摘除。
    pub fn expire_at(&mut self, now: Instant) -> bool {
        !self.lsdb.expire_at(now).is_empty()
    }

    /// 由当前 LSDB 双向边重算 Dijkstra 转发表与虚拟 IP 表，原子替换。
    pub fn recompute(&self, tables: &ForwardingTables) {
        let edges = self.lsdb.bidirectional_edges();
        let forward = compute_routes(&edges, self.self_id);
        // 第三方转发专用表：任何「不可中转」边（边缘房间 RoomLink）都不可作为
        // 过境跳板，因此把所有 non_transit 边从图中彻底摘除；本机直发仍用上面的
        // source-aware 表（源节点位于该边一端时允许使用该单跳边）。
        let transit_edges: Vec<_> = edges.iter().filter(|e| !e.non_transit).cloned().collect();
        let transit_forward = compute_routes(&transit_edges, self.self_id);
        let snapshot = self.lsdb.snapshot();
        let virtual_ip = VirtualIpTable::from_descriptors(&snapshot);
        if virtual_ip.conflicts() > 0 {
            // 地址冲突必须可见：不同节点若选出不同胜者，同一目的流量会被发往
            // 不同节点（“时通时不通”）。决胜规则：node_id 字典序小者胜出。
            tracing::warn!(
                conflicts = virtual_ip.conflicts(),
                nodes = self.lsdb.len(),
                "虚拟地址/子网前缀冲突（已按 node_id 字典序决胜）"
            );
        }
        tables.update_routes_with_transit(forward, transit_forward, virtual_ip);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    use crate::descriptor::{NeighborEntry, DESCRIPTOR_MAX_BYTES};
    use mobihop_crypto::identity::TunnelKey;

    /// 构造期裁剪：邻居声明撑爆单帧时，本机描述符必须在**签名前**被裁到预算内，
    /// 且裁剪后的描述符**仍能被对端验签**。
    #[test]
    fn refresh_trims_local_descriptor_before_signing() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        desc.sign(&id).unwrap();
        let mut gossip = Gossip::new(desc).unwrap();

        let neighbors: Vec<NeighborEntry> = (1..=48u8)
            .map(|i| NeighborEntry {
                node_id: NodeId([i; 8]),
                rtt_ms: 10 + u32::from(i),
                loss_rate: 0.01 * f64::from(i),
                rtt_min_ms: Some(5),
                jitter_ms: Some(1),
            })
            .collect();
        gossip.set_neighbors(neighbors, &id).unwrap();

        let local = gossip.local_descriptor();
        assert!(
            local.encoded_size() <= DESCRIPTOR_MAX_BYTES,
            "本机描述符体积 {} 必须 ≤ 预算 {}",
            local.encoded_size(),
            DESCRIPTOR_MAX_BYTES
        );
        assert!(local.neighbors.len() < 48, "邻居声明应被裁剪");
        local.verify().expect("裁剪后的本机描述符必须仍能验签");
    }

    /// 与本机有**新鲜链路**的邻居在裁剪中必须保留（双向边确认靠成员关系）。
    #[test]
    fn refresh_keeps_protected_neighbors() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        desc.sign(&id).unwrap();
        let mut gossip = Gossip::new(desc).unwrap();

        let neighbors: Vec<NeighborEntry> = (1..=48u8)
            .map(|i| NeighborEntry {
                node_id: NodeId([i; 8]),
                rtt_ms: 50,
                loss_rate: 0.5,
                rtt_min_ms: Some(40),
                jitter_ms: Some(9),
            })
            .collect();
        let protected: Vec<NodeId> = neighbors.iter().take(4).map(|n| n.node_id).collect();
        gossip.set_protected_neighbors(protected.clone());
        gossip.set_neighbors(neighbors, &id).unwrap();

        let local = gossip.local_descriptor();
        for node in &protected {
            assert!(
                local.has_neighbor(*node),
                "与本机有新鲜链路的邻居不得被裁掉"
            );
        }
        local.verify().expect("裁剪后的本机描述符必须仍能验签");
    }

    /// 裁剪结果的**尺寸余量**必须稳定：签名随机字节会让线上体积抖动（最多 64B），
    /// 裁剪必须按最坏情况留量，否则会出现「这次装得下、下次重签就装不下」。
    #[test]
    fn trim_always_lands_under_budget_with_margin() {
        for round in 0..64u32 {
            let id = IdentityKey::generate();
            let tun = TunnelKey::generate();
            let mut desc = NodeDescriptor::new(&id, &tun);
            desc.sign(&id).unwrap();
            let mut gossip = Gossip::new(desc).unwrap();
            let neighbors: Vec<NeighborEntry> = (1..=48u8)
                .map(|i| NeighborEntry {
                    node_id: NodeId([i; 8]),
                    rtt_ms: 10 + u32::from(i),
                    loss_rate: 0.01 * f64::from(i),
                    rtt_min_ms: Some(5),
                    jitter_ms: Some(1),
                })
                .collect();
            gossip.set_neighbors(neighbors, &id).unwrap();
            let local = gossip.local_descriptor();
            let size = local.encoded_size();
            assert!(
                size <= DESCRIPTOR_MAX_BYTES,
                "第 {round} 轮：裁剪后体积 {size} > 预算 {DESCRIPTOR_MAX_BYTES}"
            );
            // 最坏情况（重新签名后）也必须装得下。
            assert!(
                local.encoded_size_worst_case() <= DESCRIPTOR_MAX_BYTES,
                "第 {round} 轮：最坏情况体积 {} > 预算 {DESCRIPTOR_MAX_BYTES}",
                local.encoded_size_worst_case()
            );
            local.verify().expect("裁剪后必须能验签");
        }
    }
}
