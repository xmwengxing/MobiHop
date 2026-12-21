//! 转发表测试：虚拟 IP 主机路由、LPM 最长前缀、子网 CIDR、IPv6、ArcSwap 原子替换。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::{ForwardingTables, NodeDescriptor, VirtualIpTable};

fn id(n: u8) -> NodeId {
    NodeId([0, 0, 0, 0, 0, 0, 0, n])
}

fn descriptor_with_v4(v4: Ipv4Addr) -> NodeDescriptor {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut d = NodeDescriptor::new(&identity, &tunnel);
    d.virtual_ipv4 = Some(v4);
    d
}

#[test]
fn virtual_ip_host_lookup() {
    let d = descriptor_with_v4("10.0.0.1".parse().unwrap());
    let table = VirtualIpTable::from_descriptors(std::slice::from_ref(&d));
    assert_eq!(
        table.lookup(IpAddr::V4("10.0.0.1".parse().unwrap())),
        Some(d.node_id)
    );
    assert_eq!(table.lookup(IpAddr::V4("10.0.0.2".parse().unwrap())), None);
}

#[test]
fn lpm_longest_prefix_wins() {
    let mut table = VirtualIpTable::new();
    table.insert("10.0.0.0/24".parse::<IpNet>().unwrap(), id(1));
    table.insert("10.0.0.0/26".parse::<IpNet>().unwrap(), id(2));
    // .1 落在 /26（.0–.63）→ 更长前缀 id(2)。
    assert_eq!(
        table.lookup(IpAddr::V4("10.0.0.1".parse().unwrap())),
        Some(id(2))
    );
    // .100 仅在 /24 → id(1)。
    assert_eq!(
        table.lookup(IpAddr::V4("10.0.0.100".parse().unwrap())),
        Some(id(1))
    );
    // .200 超出 /24 无匹配。
    assert_eq!(table.lookup(IpAddr::V4("10.0.1.1".parse().unwrap())), None);
}

#[test]
fn subnet_cidr_lookup() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut d = NodeDescriptor::new(&identity, &tunnel);
    d.subnet_cidrs.push("192.168.1.0/24".parse().unwrap());
    let table = VirtualIpTable::from_descriptors(std::slice::from_ref(&d));
    assert_eq!(
        table.lookup(IpAddr::V4("192.168.1.50".parse().unwrap())),
        Some(d.node_id)
    );
    assert_eq!(
        table.lookup(IpAddr::V4("192.168.2.50".parse().unwrap())),
        None
    );
}

#[test]
fn ipv6_lookup() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut d = NodeDescriptor::new(&identity, &tunnel);
    d.virtual_ipv6 = Some("fd00::1".parse::<Ipv6Addr>().unwrap());
    let table = VirtualIpTable::from_descriptors(std::slice::from_ref(&d));
    assert_eq!(
        table.lookup(IpAddr::V6("fd00::1".parse().unwrap())),
        Some(d.node_id)
    );
    assert_eq!(table.lookup(IpAddr::V6("fd00::2".parse().unwrap())), None);
}

#[test]
fn forwarding_tables_next_hop_and_resolve() {
    let tables = ForwardingTables::new();
    let mut forward = HashMap::new();
    forward.insert(id(3), id(2));
    let mut vip = VirtualIpTable::new();
    vip.insert("10.0.0.3/32".parse().unwrap(), id(3));
    tables.update(forward, vip);
    assert_eq!(tables.next_hop(id(3)), Some(id(2)));
    assert_eq!(tables.next_hop(id(99)), None);
    assert_eq!(
        tables.resolve_ip(IpAddr::V4("10.0.0.3".parse().unwrap())),
        Some(id(3))
    );
    assert_eq!(tables.peer_forward_len(), 1);
}

#[test]
fn arcswap_atomic_replace() {
    let tables = ForwardingTables::new();
    let mut f1 = HashMap::new();
    f1.insert(id(2), id(2));
    tables.update(f1, VirtualIpTable::new());
    assert_eq!(tables.next_hop(id(2)), Some(id(2)));
    // 重算后整体替换：旧目的消失，新目的出现。
    let mut f2 = HashMap::new();
    f2.insert(id(3), id(4));
    tables.update(f2, VirtualIpTable::new());
    assert_eq!(tables.next_hop(id(2)), None);
    assert_eq!(tables.next_hop(id(3)), Some(id(4)));
}

#[test]
fn local_lpm_survives_gossip_rebuild_without_shadowing_equal_learned_prefixes() {
    let t = ForwardingTables::new();
    let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
    let host: IpNet = "192.0.2.9/32".parse().unwrap();
    let v6: IpNet = "2001:db8:1::/64".parse().unwrap();
    t.set_local_routes(vec![(prefix, id(1)), (v6, id(2))]);
    let dst = "192.0.2.3".parse().unwrap();
    assert_eq!(t.resolve_ip(dst), Some(id(1)));
    let mut learned = VirtualIpTable::new();
    learned.insert(prefix, id(3));
    learned.insert(host, id(4));
    t.update(HashMap::new(), learned);
    assert_eq!(t.resolve_ip(dst), Some(id(3)));
    assert_eq!(t.resolve_ip(host.addr()), Some(id(4)));
    assert_eq!(t.resolve_ip(v6.addr()), Some(id(2)));
    t.update(HashMap::new(), VirtualIpTable::new());
    assert_eq!(t.resolve_ip(dst), Some(id(1)));
    t.set_local_routes(Vec::new());
    assert_eq!(t.resolve_ip(dst), None);
}
