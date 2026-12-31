//! ArcSwap 无锁双转发表（PROTOCOL_DESIGN §4.3）。
//!
//! - `PeerForwardTable`：`DstNodeId → 最优下一跳 NodeId`。
//! - `VirtualIpTable`：虚拟 IP / 子网 CIDR → `DstNodeId`（最长前缀匹配 LPM）。
//!
//! 路由重算后整体原子替换（`ArcSwap::store`），数据面读取无锁。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mobihop_proto::NodeId;

use crate::descriptor::NodeDescriptor;
use crate::route::RouteDecision;

/// 虚拟 IP / 子网 → 节点 的 LPM 表。
///
/// **性能**：数据面**每包**都要做一次 LPM 解析。原实现是 `Vec` 线性扫描
/// （O(n)，1000 条时 4.07 µs/包，**开销超过 AEAD 加解密本身**）。
/// 现按**前缀长度分桶**（IPv4 33 桶 / IPv6 129 桶），每桶内用 `HashMap` 精确匹配；
/// 查找时只访问**非空前缀长度**（位图 `v4_nonempty` / `v6_nonempty`，按长度从高到低），
/// 复杂度 O(实际使用的前缀长度数)，与表规模及未用前缀长度无关（空表时零次 HashMap 探测）。
#[derive(Clone)]
pub struct VirtualIpTable {
    entries: Vec<(IpNet, NodeId)>,
    /// IPv4：按前缀长度分桶（索引 = 前缀长度）。
    v4_buckets: Vec<HashMap<u32, NodeId>>,
    /// IPv6：按前缀长度分桶。
    v6_buckets: Vec<HashMap<u128, NodeId>>,
    /// 非空 IPv4 前缀长度位图（bit `len` 置位表示 `v4_buckets[len]` 有条目）。
    v4_nonempty: u64,
    /// 非空 IPv6 前缀长度位图（bit `len` 置位表示 `v6_buckets[len]` 有条目；覆盖 0..=127）。
    v6_nonempty: u128,
    /// `/128` 桶是否非空（第 129 个长度放不进 `u128` 位图，单独标记，查找时最先探测）。
    v6_full: bool,
    /// 本次构建中遇到的**地址冲突**次数（同一前缀被多个节点宣告）。
    ///
    /// 冲突本身不阻止路由（必须有胜者），但必须**可见**：不同节点若各自选出
    /// 不同胜者，同一目的地址会被发往不同节点，表现为“时通时不通”。
    conflicts: u64,
}

impl Default for VirtualIpTable {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            v4_buckets: vec![HashMap::new(); 33],
            v6_buckets: vec![HashMap::new(); 129],
            v4_nonempty: 0,
            v6_nonempty: 0,
            v6_full: false,
            conflicts: 0,
        }
    }
}

impl VirtualIpTable {
    /// 空表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 由描述符集合构建（虚拟 IP 视为主机路由 /32、/128；子网按宣告 CIDR）。
    ///
    /// **冲突决胜**：同一前缀被多个节点宣告时，**node_id 字典序小者胜出**
    /// （与 [`crate::descriptor::alias_conflict_winner`] 同一规则）。
    ///
    /// 为什么必须决胜：描述符快照来自 `Lsdb`（`HashMap`）遍历，顺序不确定；
    /// 若“谁覆盖谁”取决于遍历顺序，不同节点会对同一目的地址选出不同胜者，
    /// 同一目的流量被发往不同节点（表现为“时通时不通”）。
    pub fn from_descriptors(descriptors: &[NodeDescriptor]) -> Self {
        let mut table = Self::new();
        // 先按 node_id 升序排序 ⇒ 字典序小者先入表，后续冲突者不再覆盖。
        let mut sorted: Vec<&NodeDescriptor> = descriptors.iter().collect();
        sorted.sort_by_key(|d| d.node_id);
        for d in sorted {
            if let Some(v4) = d.virtual_ipv4 {
                table.insert_if_absent(IpNet::V4(Ipv4Net::from(v4)), d.node_id);
            }
            if let Some(v6) = d.virtual_ipv6 {
                table.insert_if_absent(IpNet::V6(Ipv6Net::from(v6)), d.node_id);
            }
            for cidr in &d.subnet_cidrs {
                table.insert_if_absent(*cidr, d.node_id);
            }
        }
        table
    }

    /// 本次构建中遇到的地址冲突次数（0 = 无冲突）。
    pub fn conflicts(&self) -> u64 {
        self.conflicts
    }

    /// 插入一条前缀路由（**覆盖**同前缀已有条目）。
    pub fn insert(&mut self, net: IpNet, node: NodeId) {
        // 桶按前缀长度索引；插入时同步维护分桶索引。
        match net {
            IpNet::V4(n) => {
                let len = n.prefix_len() as usize;
                let key = u32::from(n.network());
                if let Some(bucket) = self.v4_buckets.get_mut(len) {
                    bucket.insert(key, node);
                    self.v4_nonempty |= 1u64 << len;
                }
            }
            IpNet::V6(n) => {
                let len = n.prefix_len() as usize;
                let key = u128::from(n.network());
                if let Some(bucket) = self.v6_buckets.get_mut(len) {
                    bucket.insert(key, node);
                    if len == 128 {
                        self.v6_full = true;
                    } else {
                        self.v6_nonempty |= 1u128 << len;
                    }
                }
            }
        }
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(existing, _)| *existing == net)
        {
            if self.entries[pos].1 != node {
                self.entries[pos] = (net, node);
            }
        } else {
            self.entries.push((net, node));
        }
    }

    /// 插入一条前缀路由，**不覆盖**已有条目（冲突决胜用）。
    ///
    /// 返回 `false` 表示该前缀已被另一个节点占用（计一次冲突）；
    /// 同一个节点重复宣告同一前缀不算冲突。
    pub fn insert_if_absent(&mut self, net: IpNet, node: NodeId) -> bool {
        let occupied = match net {
            IpNet::V4(n) => {
                let len = n.prefix_len() as usize;
                let key = u32::from(n.network());
                self.v4_buckets
                    .get(len)
                    .and_then(|bucket| bucket.get(&key))
                    .copied()
            }
            IpNet::V6(n) => {
                let len = n.prefix_len() as usize;
                let key = u128::from(n.network());
                self.v6_buckets
                    .get(len)
                    .and_then(|bucket| bucket.get(&key))
                    .copied()
            }
        };
        match occupied {
            Some(owner) if owner != node => {
                self.conflicts += 1;
                tracing::warn!(
                    %owner,
                    %node,
                    prefix = %net,
                    "虚拟地址冲突：同一前缀被多个节点宣告（node_id 字典序小者胜出）"
                );
                false
            }
            Some(_) => false,
            None => {
                self.insert(net, node);
                true
            }
        }
    }

    /// 最长前缀匹配解析目的 IP 到目标节点。
    ///
    /// 复杂度：只遍历**非空**前缀长度（位图从高到低取置位），每级一次 HashMap 精确匹配
    /// —— 与表规模、未使用的前缀长度都无关；空表零次探测直接返回 `None`。
    pub fn lookup(&self, addr: IpAddr) -> Option<NodeId> {
        match addr {
            IpAddr::V4(a) => {
                let v = u32::from(a);
                let mut nonempty = self.v4_nonempty;
                while nonempty != 0 {
                    // 最高置位 = 当前最长（最具体）前缀长度。
                    let len = 63 - nonempty.leading_zeros() as usize;
                    nonempty &= !(1u64 << len);
                    let key = mask_v4(v, len as u8);
                    if let Some(node) = self.v4_buckets[len].get(&key) {
                        return Some(*node);
                    }
                }
                None
            }
            IpAddr::V6(a) => {
                let v = u128::from(a);
                if self.v6_full {
                    if let Some(node) = self.v6_buckets[128].get(&v) {
                        return Some(*node);
                    }
                }
                let mut nonempty = self.v6_nonempty;
                while nonempty != 0 {
                    let len = 127 - nonempty.leading_zeros() as usize;
                    nonempty &= !(1u128 << len);
                    let key = mask_v6(v, len as u8);
                    if let Some(node) = self.v6_buckets[len].get(&key) {
                        return Some(*node);
                    }
                }
                None
            }
        }
    }

    /// 条目数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 全部前缀路由条目（M5 `mobihop routes` 观测用）。
    pub fn entries(&self) -> &[(IpNet, NodeId)] {
        &self.entries
    }

    /// 按前缀长度降序返回条目（展示用，长前缀优先）。
    pub fn sorted_entries(&self) -> Vec<(IpNet, NodeId)> {
        let mut out = self.entries.clone();
        out.sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()).then(a.1.cmp(&b.1)));
        out
    }
}

/// 按前缀长度掩码 IPv4 地址（/0 保留全部位，/32 保留全部）。
fn mask_v4(addr: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else if len >= 32 {
        addr
    } else {
        addr & (!0u32 << (32 - len))
    }
}

/// 按前缀长度掩码 IPv6 地址。
fn mask_v6(addr: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= 128 {
        addr
    } else {
        addr & (!0u128 << (128 - len))
    }
}

/// 数据面读取的双转发表（ArcSwap 原子替换）。
pub struct ForwardingTables {
    /// H3-1：每个目的地一条 `RouteDecision`（主用 + 备用首跳）。
    peer_forward: ArcSwap<HashMap<NodeId, RouteDecision>>,
    /// 第三方转发专用表：剔除所有不可中转边后的路由决策。
    transit_peer_forward: ArcSwap<HashMap<NodeId, RouteDecision>>,
    virtual_ip: ArcSwap<VirtualIpTable>,
    // 串行化两种写者；包处理仍只读上面的无锁快照。
    ip_sources: Mutex<IpSources>,
}

#[derive(Default)]
struct IpSources {
    learned: Arc<VirtualIpTable>,
    local: Vec<(IpNet, NodeId)>,
}

impl IpSources {
    fn publish(&self, slot: &ArcSwap<VirtualIpTable>) {
        if self.local.is_empty() {
            slot.store(self.learned.clone());
            return;
        }
        let mut merged = (*self.learned).clone();
        let learned: std::collections::HashSet<_> = merged
            .entries()
            .iter()
            .map(|(net, _)| net.trunc())
            .collect();
        for &(net, owner) in &self.local {
            if !learned.contains(&net.trunc()) {
                merged.insert(net, owner);
            }
        }
        slot.store(Arc::new(merged));
    }
}

impl Default for ForwardingTables {
    fn default() -> Self {
        Self::new()
    }
}

impl ForwardingTables {
    /// 空表。
    pub fn new() -> Self {
        Self {
            peer_forward: ArcSwap::from_pointee(HashMap::new()),
            transit_peer_forward: ArcSwap::from_pointee(HashMap::new()),
            virtual_ip: ArcSwap::from_pointee(VirtualIpTable::new()),
            ip_sources: Mutex::new(IpSources::default()),
        }
    }

    /// 原子替换两张表（路由重算后调用，带备用首跳）。
    pub fn update_routes(
        &self,
        forward: HashMap<NodeId, RouteDecision>,
        virtual_ip: VirtualIpTable,
    ) {
        self.update_routes_with_transit(forward.clone(), forward, virtual_ip);
    }

    /// 原子替换路由表：`forward` 用于本机直发（允许本机为端点的不可中转边），
    /// `transit_forward` 用于第三方转发（剔除全部不可中转边）。
    pub fn update_routes_with_transit(
        &self,
        forward: HashMap<NodeId, RouteDecision>,
        transit_forward: HashMap<NodeId, RouteDecision>,
        virtual_ip: VirtualIpTable,
    ) {
        self.peer_forward.store(Arc::new(forward));
        self.transit_peer_forward.store(Arc::new(transit_forward));
        let mut sources = self.ip_sources.lock().unwrap_or_else(|e| e.into_inner());
        sources.learned = Arc::new(virtual_ip);
        sources.publish(&self.virtual_ip);
    }

    /// 本机手工 CIDR，只作用于本机 Mesh LPM，不发布 Gossip，不安装系统路由。
    /// 重算保留手工项；相同前缀以签名描述符为准。
    pub fn set_local_routes(&self, routes: Vec<(IpNet, NodeId)>) {
        let mut sources = self.ip_sources.lock().unwrap_or_else(|e| e.into_inner());
        sources.local = routes;
        sources.publish(&self.virtual_ip);
    }

    /// 单列学习到的路由，供控制台区别于可编辑的本机条目。
    pub fn learned_ip_table(&self) -> Arc<VirtualIpTable> {
        self.ip_sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .learned
            .clone()
    }

    /// 只有主用下一跳时的替换（兼容旧接口：`RouteDecision → RouteDecision::primary_only`）。
    pub fn update(&self, forward: HashMap<NodeId, NodeId>, virtual_ip: VirtualIpTable) {
        let routed = forward
            .into_iter()
            .map(|(dst, next)| (dst, RouteDecision::primary_only(next)))
            .collect();
        self.update_routes(routed, virtual_ip);
    }

    /// 到目的节点的下一跳（主用）。
    pub fn next_hop(&self, dst: NodeId) -> Option<NodeId> {
        self.peer_forward.load().get(&dst).map(|d| d.primary)
    }

    /// H3-1：到目的节点的完整路由决策（主用 + 备用首跳）。
    pub fn route(&self, dst: NodeId) -> Option<RouteDecision> {
        self.peer_forward.load().get(&dst).copied()
    }

    /// 第三方转发用路由决策（不含任何不可中转边）。
    pub fn transit_route(&self, dst: NodeId) -> Option<RouteDecision> {
        self.transit_peer_forward.load().get(&dst).copied()
    }

    /// 解析虚拟 IP 到目的节点（LPM）。
    pub fn resolve_ip(&self, addr: IpAddr) -> Option<NodeId> {
        self.virtual_ip.load().lookup(addr)
    }

    /// 当前虚拟 IP / 子网转发表快照（M5 `mobihop routes` 观测用）。
    pub fn virtual_ip_table(&self) -> Arc<VirtualIpTable> {
        self.virtual_ip.load_full()
    }

    /// 当前 peer 转发表条目数。
    pub fn peer_forward_len(&self) -> usize {
        self.peer_forward.load().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(addr: [u8; 4], len: u8) -> IpNet {
        IpNet::V4(Ipv4Net::new(Ipv4Addr::from(addr), len).unwrap())
    }

    fn v6(addr: u16, len: u8) -> IpNet {
        IpNet::V6(Ipv6Net::new(Ipv6Addr::new(addr, 0, 0, 0, 0, 0, 0, 0), len).unwrap())
    }

    /// P4：前缀位图优化后的 LPM 结果保持不变（最长前缀优先、空表零探测）。
    #[test]
    fn lookup_longest_prefix_match_with_prefix_bitmap() {
        let n1 = NodeId([1; 8]);
        let n2 = NodeId([2; 8]);
        let n3 = NodeId([3; 8]);
        let n4 = NodeId([4; 8]);
        let mut table = VirtualIpTable::new();
        assert_eq!(table.lookup(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))), None);
        assert_eq!(table.lookup(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);

        table.insert(v4([10, 0, 0, 0], 8), n1);
        table.insert(v4([10, 1, 0, 0], 16), n2);
        table.insert(v4([10, 1, 2, 0], 24), n3);
        table.insert(v4([192, 168, 1, 1], 32), n4);
        table.insert(v6(0x2001, 16), n1);

        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            Some(n3)
        );
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 1, 9, 9))),
            Some(n2)
        );
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))),
            Some(n1)
        );
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            Some(n4)
        );
        assert_eq!(table.lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), None);
        assert_eq!(
            table.lookup(IpAddr::V6("2001:db8::1".parse().unwrap())),
            Some(n1)
        );
        assert_eq!(table.lookup(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);

        // /128 主机路由（单独标记位）优先于较短前缀。
        let host6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let n5 = NodeId([5; 8]);
        table.insert(IpNet::V6(Ipv6Net::new(host6, 128).unwrap()), n5);
        assert_eq!(table.lookup(IpAddr::V6(host6)), Some(n5));
        assert_eq!(
            table.lookup(IpAddr::V6("2001:db8::2".parse().unwrap())),
            Some(n1)
        );

        // 同前缀覆盖：查找立即返回新节点。
        table.insert(v4([10, 1, 2, 0], 24), n4);
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            Some(n4)
        );
    }

    /// /0 默认路由（位图 bit 0）与克隆后位图保持一致。
    #[test]
    fn lookup_default_route_and_clone_keep_bitmap() {
        let n1 = NodeId([1; 8]);
        let mut table = VirtualIpTable::new();
        table.insert(v4([0, 0, 0, 0], 0), n1);
        table.insert(v6(0, 0), n1);
        let cloned = table.clone();
        assert_eq!(
            cloned.lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            Some(n1)
        );
        assert_eq!(
            cloned.lookup(IpAddr::V6("fe80::1".parse().unwrap())),
            Some(n1)
        );
    }
}
