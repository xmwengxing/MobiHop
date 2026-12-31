//! K1：虚拟 IP 网段一致性检查（「配了但 ping 不通」的静默陷阱）。
//!
//! MobiHop 的虚拟地址模型是「一个网络一个虚拟 /24」：TUN 上只配了本机 CIDR，
//! 内核因此只把该 /24 的流量送进 TUN。若某台设备把 `virtual_ipv4` 写成另一个 /24
//! （例如 A=10.95.0.1/24、B=10.96.0.2/24），对端描述符照样能经 gossip 收到、
//! 状态页也会显示对端在线且直连，但 **`ping 10.96.0.2` 的包根本进不了隧道**
//! （宿主把它交给默认网关），表现为「隧道看着通、数据 0 字节」。
//!
//! K0 真机踩过这个坑：win(10.95.0.1/24) ↔ ubuntu(10.96.0.2/24) 三轮测量
//! RTT/TCP 全 0，两端 `egress_direct` 只有探活量级。
//!
//! 本模块只做**只读检查**：把「不同 /24 的对端」找出来，交给节点周期告警。
//! 不改路由表 —— 是否支持跨网段虚拟 IP 是产品取舍，不该由一次测量顺手决定。

use ipnet::IpNet;
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use std::net::Ipv4Addr;

/// 找出虚拟 IPv4 不在本机 TUN 网段内的对端。
///
/// 返回 `(NodeId, 对端虚拟 IP)`，按 NodeId 排序以便稳定输出（便于日志去重与测试）。
pub fn peers_outside_subnet(
    primary: &IpNet,
    descriptors: &[NodeDescriptor],
) -> Vec<(NodeId, Ipv4Addr)> {
    let IpNet::V4(local) = primary else {
        return Vec::new();
    };
    let mut out: Vec<(NodeId, Ipv4Addr)> = descriptors
        .iter()
        .filter_map(|d| d.virtual_ipv4.map(|ip| (d.node_id, ip)))
        .filter(|(_, ip)| !local.contains(ip))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::peers_outside_subnet;
    use ipnet::IpNet;
    use mobihop_proto::NodeId;
    use mobihop_routing::descriptor::NodeDescriptor;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn desc(id: u8, v4: Option<&str>) -> NodeDescriptor {
        NodeDescriptor {
            node_id: NodeId([id; 8]),
            identity_pubkey: [0u8; 32],
            tunnel_pubkey: [0u8; 32],
            virtual_ipv4: v4.map(|s| s.parse::<Ipv4Addr>().unwrap()),
            virtual_ipv6: None::<Ipv6Addr>,
            subnet_cidrs: Vec::new(),
            neighbors: Vec::new(),
            capabilities: 0,
            seq: 1,
            lease_secs: 60,
            agent_capabilities: None,
            alias: None,
            tags: Vec::new(),
            nat_profile: None,
            announced_relays: Vec::new(),
            sig_version: None,
            non_transit_neighbors: Vec::new(),
            raw_signed_bytes: None,
            signature: Vec::new(),
        }
    }

    /// 同网段不报警（这是正常形态，也是所有文档/自动分配产出的形态）。
    #[test]
    fn same_subnet_peers_are_not_reported() {
        let primary: IpNet = "10.95.0.1/24".parse().unwrap();
        let d = vec![desc(1, Some("10.95.0.2")), desc(2, Some("10.95.0.9"))];
        assert!(peers_outside_subnet(&primary, &d).is_empty());
    }

    /// 跨网段必须被点名 —— 这正是 K0 真机「隧道通但 0 字节」的根因。
    #[test]
    fn cross_subnet_peer_is_reported() {
        let primary: IpNet = "10.95.0.1/24".parse().unwrap();
        let d = vec![desc(1, Some("10.95.0.2")), desc(2, Some("10.96.0.2"))];
        let out = peers_outside_subnet(&primary, &d);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, NodeId([2; 8]));
        assert_eq!(out[0].1, "10.96.0.2".parse::<Ipv4Addr>().unwrap());
    }

    /// 没有虚拟 IPv4 的对端（纯中继/网关）不算异常；本机是 IPv6 虚拟网段时直接跳过。
    #[test]
    fn peers_without_v4_and_v6_only_local_are_ignored() {
        let primary: IpNet = "10.95.0.1/24".parse().unwrap();
        assert!(peers_outside_subnet(&primary, &[desc(1, None)]).is_empty());

        let v6: IpNet = "fd00::1/64".parse().unwrap();
        assert!(peers_outside_subnet(&v6, &[desc(1, Some("10.96.0.2"))]).is_empty());
    }
}
