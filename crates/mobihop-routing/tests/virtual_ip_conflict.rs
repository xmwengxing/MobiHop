//! IPv4 / IPv6 虚拟地址冲突的**确定性决胜**（TASK_BOOK Phase 2 §3 “IPv4/IPv6 地址冲突”）。
//!
//! 背景：描述符快照来自 `Lsdb`（`HashMap`）遍历，顺序不确定；若“谁覆盖谁”取决于
//! 遍历顺序，不同节点会对同一目的地址选出**不同胜者**，同一目的的流量被发往
//! 不同节点（表现为“时通时不通”）。
//!
//! 现在：虚拟 IP 表按 `node_id` 字典序决胜（与 `alias_conflict_winner` 同一规则），
//! 且与描述符到达顺序无关；冲突次数可见。

use std::net::{Ipv4Addr, Ipv6Addr};

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use mobihop_routing::VirtualIpTable;

fn descriptor(node: NodeId, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> NodeDescriptor {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut d = NodeDescriptor::new(&identity, &tunnel);
    d.node_id = node;
    d.virtual_ipv4 = v4;
    d.virtual_ipv6 = v6;
    d
}

#[test]
fn conflicting_virtual_ipv4_resolves_to_the_same_node_regardless_of_order() {
    let low = NodeId([0x01; 8]);
    let high = NodeId([0xFE; 8]);
    let addr = Ipv4Addr::new(10, 7, 0, 9);

    let d_low = descriptor(low, Some(addr), None);
    let d_high = descriptor(high, Some(addr), None);

    let a = VirtualIpTable::from_descriptors(&[d_low.clone(), d_high.clone()]);
    let b = VirtualIpTable::from_descriptors(&[d_high, d_low.clone()]);

    assert_eq!(
        a.lookup(std::net::IpAddr::V4(addr)),
        Some(low),
        "冲突时 node_id 字典序小者胜出"
    );
    assert_eq!(
        b.lookup(std::net::IpAddr::V4(addr)),
        Some(low),
        "决胜结果不得依赖描述符顺序"
    );
    assert_eq!(a.conflicts(), 1, "冲突必须被计数（可见）");
    assert_eq!(b.conflicts(), 1);
}

#[test]
fn conflicting_virtual_ipv6_resolves_to_the_same_node_regardless_of_order() {
    let low = NodeId([0x01; 8]);
    let high = NodeId([0xFE; 8]);
    let addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9);

    let d_low = descriptor(low, None, Some(addr));
    let d_high = descriptor(high, None, Some(addr));

    let a = VirtualIpTable::from_descriptors(&[d_low.clone(), d_high.clone()]);
    let b = VirtualIpTable::from_descriptors(&[d_high, d_low]);

    assert_eq!(a.lookup(std::net::IpAddr::V6(addr)), Some(low));
    assert_eq!(b.lookup(std::net::IpAddr::V6(addr)), Some(low));
    assert_eq!(a.conflicts(), 1);
}

/// 同一节点重复宣告同一前缀不算冲突（自愈重签场景）。
#[test]
fn same_owner_repeating_a_prefix_is_not_a_conflict() {
    let node = NodeId([0x11; 8]);
    let addr = Ipv4Addr::new(10, 7, 0, 10);
    let d = descriptor(node, Some(addr), None);
    let table = VirtualIpTable::from_descriptors(&[d.clone(), d]);
    assert_eq!(table.conflicts(), 0);
    assert_eq!(table.lookup(std::net::IpAddr::V4(addr)), Some(node));
}
