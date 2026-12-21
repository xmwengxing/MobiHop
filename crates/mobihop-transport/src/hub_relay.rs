//! 中继腿路由表（纯逻辑，不触碰 socket、不使用 async）。
//!
//! [`UdpHub`](crate::hub::UdpHub) 按**源地址**分接收通道，一个地址只有一份 `rx`。
//! 「经中继 R 到对端 B 的帧」与「发给中继 R 自己的帧」来自同一个源地址，
//! 两条链路无法同时做读者（每帧只有一个 `recv_loop` 能拿到），直连失效后便无法回退中继。
//!
//! 本表登记 `NodeId -> 该 peer 的帧所经由的中继地址`。demux 时先用
//! [`RelayRoutes::route`] 判定一帧是否属于某条已注册的中继腿：**只要**
//! `header.src == peer` 已登记即命中，**不校验入站来源地址**。
//!
//! 为什么不校验来源：真机实测中继在 ECS 内网/容器里转发，出口源地址既非监听端口、
//! 也未必是公网 IP（NAT 后），任何地址约束都会把全部回退帧判给「中继自身」→
//! 对端被判死 → 拆链抖动 → 切断即断流。安全性不靠来源地址：中继腿只为已通过
//! Gossip/打洞发现的对端建立，且隧道载荷是端到端认证的；伪造 32B 头只能制造无效包，
//! 无法冒充已认证对端。注册的 `via` 地址只用于 [`RelayRoutes::route_via_matches`]
//! 这类只读诊断（同 IP，端口不限）。

use std::collections::HashMap;
use std::net::SocketAddr;

use mobihop_proto::NodeId;

/// 已注册的中继腿：`peer -> 该 peer 的帧所经由的中继地址`。
///
/// 纯数据结构：不持有 socket、不做任何 I/O、不含异步状态。
/// 同一个中继地址可以同时服务多个 `peer`（一个 R 盲转发多个对端），
/// 因此键取 `NodeId` 而不是地址；`route` 由 `src` 直接索引，地址仅用于校验。
#[derive(Clone, Debug, Default)]
pub struct RelayRoutes {
    routes: HashMap<NodeId, SocketAddr>,
}

impl RelayRoutes {
    /// 创建空表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册（或重新注册）`peer` 的中继腿：`peer` 的帧应经由 `via` 到达。
    ///
    /// 覆盖已有注册并返回**旧地址**；首次注册返回 `None`。
    /// 重新注册到新地址后，旧地址立即失效（[`Self::route`] 不再认它）。
    pub fn insert(&mut self, peer: NodeId, via: SocketAddr) -> Option<SocketAddr> {
        self.routes.insert(peer, via)
    }

    /// 注销 `peer` 的中继腿，返回被移除的地址（未注册则返回 `None`）。
    pub fn remove(&mut self, peer: NodeId) -> Option<SocketAddr> {
        self.routes.remove(&peer)
    }

    /// 判定一帧是否属于某条已注册的中继腿。
    ///
    /// 命中条件：`src` 已登记中继腿。
    ///
    /// 不再要求来源地址匹配：真机实测中继在 ECS 内网/容器里转发，出口源地址既非
    /// 监听端口、也未必是公网 IP（NAT 后），任何地址约束都会把**全部**回退帧判给
    /// 「中继自身」→ 对端被判死→ 拆链抖动 → 切断即断流。
    /// 安全性不靠来源地址：中继腿只为「已经由 Gossip/打洞发现的对端」建立，且隧道
    /// 载荷是端到端认证的；伪造 32B 头只能制造无效包，无法冒充已认证对端。
    /// [`Self::route_via_matches`] 保留来源是否与注册 via 一致的只读诊断。
    pub fn route(&self, src: NodeId, _from: SocketAddr) -> Option<NodeId> {
        self.routes.get(&src).map(|_| src)
    }

    /// 诊断：该帧来源是否与注册的中继地址一致（同一 IP，端口不限）。
    pub fn route_via_matches(&self, src: NodeId, from: SocketAddr) -> bool {
        self.routes
            .get(&src)
            .is_some_and(|via| *via == from || via.ip() == from.ip())
    }

    /// 已注册中继腿的数量（同一 `peer` 只计一次）。
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// 是否没有任何已注册的中继腿。
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// `peer` 是否已注册中继腿（只查键，不校验地址）。
    pub fn contains(&self, peer: NodeId) -> bool {
        self.routes.contains_key(&peer)
    }

    /// `peer` 注册的中继地址（不校验帧；供调用方按对端反查注册的 `via`）。
    pub fn route_via(&self, peer: NodeId) -> Option<SocketAddr> {
        self.routes.get(&peer).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nid(v: u8) -> NodeId {
        NodeId([v; 8])
    }

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{}", port).parse().unwrap()
    }

    fn other_addr(port: u16) -> SocketAddr {
        format!("10.0.0.1:{}", port).parse().unwrap()
    }

    /// 空表：从不命中，len/is_empty/contains 一致。
    #[test]
    fn empty_table_never_routes() {
        let r = RelayRoutes::new();
        assert!(r.is_empty());
        assert_eq!(r.len(), 0);
        assert!(!r.contains(nid(1)));
        assert_eq!(r.route(nid(1), addr(9000)), None);
    }

    /// 命中：src 与来源地址都匹配 → 返回该 peer；insert 首次返回 None。
    #[test]
    fn route_hits_when_src_and_from_match() {
        let mut r = RelayRoutes::new();
        let (peer, via) = (nid(1), addr(9000));
        assert_eq!(r.insert(peer, via), None);
        assert!(r.contains(peer));
        assert_eq!(r.len(), 1);
        assert!(!r.is_empty());
        assert_eq!(r.route(peer, via), Some(peer));
    }

    /// src 不匹配：即使来源地址是某个已注册的 via 也不命中（防伪造头部）。
    #[test]
    fn route_misses_when_src_differs() {
        let mut r = RelayRoutes::new();
        let (peer, via) = (nid(1), addr(9000));
        r.insert(peer, via);
        assert_eq!(r.route(nid(2), via), None);
        assert_eq!(r.route(NodeId::BROADCAST, via), None);
    }

    /// 已登记对端的帧一律按 `src` 命中（真机：中继转发源地址不可依赖）；
    /// `route_via_matches` 只做诊断，不影响命中。
    #[test]
    fn route_hits_registered_src_regardless_of_source() {
        let mut r = RelayRoutes::new();
        let (peer, via) = (nid(1), addr(9000));
        r.insert(peer, via);
        assert_eq!(r.route(peer, other_addr(9000)), Some(peer));
        assert_eq!(r.route(peer, addr(9001)), Some(peer));
        assert_eq!(r.route(peer, via), Some(peer));
        assert!(!r.route_via_matches(peer, other_addr(9000)));
        assert!(r.route_via_matches(peer, addr(9001)));
        // 未登记的 src 仍不命中。
        assert_eq!(r.route(nid(2), via), None);
    }

    /// 重注册到新 IP：insert 返回旧地址，旧地址立即失效，只认新地址。
    #[test]
    fn reregister_invalidates_old_via() {
        let mut r = RelayRoutes::new();
        let peer = nid(1);
        let old = addr(9000);
        assert_eq!(r.insert(peer, old), None);
        assert_eq!(r.route(peer, old), Some(peer));

        assert_eq!(r.insert(peer, other_addr(9100)), Some(old));
        assert_eq!(r.len(), 1);
        assert!(
            !r.route_via_matches(peer, addr(9001)),
            "旧地址（含任意端口）必须失效"
        );
        assert!(r.route_via_matches(peer, other_addr(9100)), "只认新地址");
        // 路由命中只看 src：重注册后该对端仍命中（地址只作诊断）。
        assert_eq!(r.route(peer, addr(9001)), Some(peer));
        assert_eq!(r.route(peer, addr(9200)), Some(peer));
    }

    /// remove 后 contains=false、route 不命中、表回到空；重复 remove 返回 None。
    #[test]
    fn remove_drops_contains_and_route() {
        let mut r = RelayRoutes::new();
        let (peer, via) = (nid(1), addr(9000));
        r.insert(peer, via);
        assert_eq!(r.remove(peer), Some(via));
        assert!(!r.contains(peer));
        assert_eq!(r.route(peer, via), None);
        assert_eq!(r.len(), 0);
        assert!(r.is_empty());
        assert_eq!(r.remove(peer), None);
        assert_eq!(r.remove(nid(9)), None);
    }

    /// 同 peer 反复覆盖不泄漏：条目数恒为 1，只有最后一次注册的地址有效。
    #[test]
    fn repeated_insert_same_peer_does_not_leak() {
        let mut r = RelayRoutes::new();
        let peer = nid(7);
        for port in 9000..9010u16 {
            let old = r.insert(peer, addr(port));
            if port == 9000 {
                assert_eq!(old, None);
            } else {
                assert_eq!(old, Some(addr(port - 1)));
            }
            assert_eq!(r.len(), 1, "覆盖不能累积条目");
        }
        assert_eq!(r.route(peer, addr(9009)), Some(peer));
        for port in 9000..9010u16 {
            assert!(
                !r.route_via_matches(peer, other_addr(port)),
                "其它 IP 不得被视为注册地址"
            );
        }
        assert_eq!(r.remove(peer), Some(addr(9009)));
        assert!(r.is_empty());
    }

    /// 一个中继地址可服务多个 peer：由 src 区分，别的 peer 的 via 不会串味。
    #[test]
    fn shared_via_distinguished_by_src() {
        let mut r = RelayRoutes::new();
        let (a, b) = (nid(1), nid(2));
        // 两个不同的中继（不同 IP）：由 src 区分，不得串味。
        let (via_a, via_b) = (addr(9000), other_addr(9100));
        r.insert(a, via_a);
        r.insert(b, via_b);
        assert_eq!(r.len(), 2);
        assert_eq!(r.route(a, via_a), Some(a));
        assert_eq!(r.route(b, via_b), Some(b));
        // 命中只看 src，来源地址不参与判定；诊断接口反映是否同 IP。
        assert!(!r.route_via_matches(a, via_b));
        assert!(!r.route_via_matches(b, via_a));

        // 两个 peer 都经同一个 R 到达：仍各自命中自己的 src（端口不同也命中）。
        r.insert(a, via_b);
        assert_eq!(r.route(a, via_b), Some(a));
        assert_eq!(r.route(b, other_addr(9101)), Some(b));
        assert_eq!(r.len(), 2);
    }
}
