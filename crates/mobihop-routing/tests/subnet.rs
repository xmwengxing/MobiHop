//! M5 子网宣告 / LPM 子网路由测试。
//!
//! 覆盖：宣告进入签名描述符与能力位、经 Gossip 同步后全网 LPM 命中、
//! 最长前缀优先、伪造描述符被拒绝、Router::advertise_subnets 与 routes() 观测。

use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_routing::{
    ForwardingTables, Gossip, NodeDescriptor, Router, VirtualIpTable, CAP_SUBNET_GATEWAY,
};

fn cidr(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn signed_desc(cidrs: Vec<IpNet>) -> (IdentityKey, NodeDescriptor) {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.subnet_cidrs = cidrs;
    desc.capabilities |= CAP_SUBNET_GATEWAY;
    desc.sign(&identity).unwrap();
    (identity, desc)
}

#[test]
fn advertised_subnet_is_signed_and_sets_capability() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sign(&identity).unwrap();
    let mut gossip = Gossip::new(desc).unwrap();

    gossip
        .set_subnet_cidrs(vec![cidr("10.20.0.0/16"), cidr("10.21.0.0/24")], &identity)
        .unwrap();

    let local = gossip.local_descriptor();
    assert_eq!(local.subnet_cidrs.len(), 2);
    assert_ne!(local.capabilities & CAP_SUBNET_GATEWAY, 0);
    local.verify().unwrap(); // 子网字段纳入签名基线
}

#[test]
fn tampered_subnet_descriptor_is_rejected() {
    let (_identity, mut desc) = signed_desc(vec![cidr("10.20.0.0/16")]);
    desc.subnet_cidrs = vec![cidr("0.0.0.0/0")]; // 篡改宣告（黑洞路由注入）
    assert!(desc.verify().is_err(), "篡改宣告须验签失败");
}

#[test]
fn subnet_lpm_matches_and_longest_prefix_wins() {
    let (_ia, a) = signed_desc(vec![cidr("10.0.0.0/8")]);
    let (_ib, b) = signed_desc(vec![cidr("10.20.30.0/24")]);
    let table = VirtualIpTable::from_descriptors(&[a.clone(), b.clone()]);

    // 落在 /24 的地址 → 更具体的 B，而非 /8 的 A（最长前缀匹配）。
    assert_eq!(
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 7))),
        Some(b.node_id)
    );
    // 仅落在 /8 的地址 → A。
    assert_eq!(
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 99, 1, 1))),
        Some(a.node_id)
    );
    // 不在任何宣告内 → 无路由。
    assert_eq!(
        table.lookup(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        None
    );
    assert_eq!(table.len(), 2);
}

#[test]
fn subnet_route_survives_gossip_sync() {
    let (identity, desc) = signed_desc(vec![cidr("172.16.0.0/12")]);
    let mut a = Gossip::new(desc).unwrap();
    let self_id = a.self_id();
    a.set_subnet_cidrs(vec![cidr("172.16.5.0/24")], &identity)
        .unwrap();

    // 对端摄入后按 LSDB 快照重建转发表，LPM 应命中宣告节点。
    let other_identity = IdentityKey::generate();
    let other_tunnel = TunnelKey::generate();
    let mut other_desc = NodeDescriptor::new(&other_identity, &other_tunnel);
    other_desc.sign(&other_identity).unwrap();
    let mut b = Gossip::new(other_desc).unwrap();
    for d in a.snapshot() {
        b.on_descriptor(d).unwrap();
    }
    let tables = ForwardingTables::new();
    b.recompute(&tables);
    assert_eq!(
        tables.resolve_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 42))),
        Some(self_id)
    );
    assert_eq!(
        tables.resolve_ip(IpAddr::V4(Ipv4Addr::new(172, 31, 1, 1))),
        None
    );
}

#[tokio::test]
async fn router_advertise_subnets_updates_routes_view() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, _rx) = Router::new(identity, tunnel).unwrap();
    let self_id = router.self_id();

    router
        .advertise_subnets(vec![cidr("10.44.0.0/16"), cidr("10.44.8.0/24")])
        .await
        .unwrap();

    // routes() 按前缀长度降序（/24 在 /16 之前）。
    let routes = router.routes();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].0, cidr("10.44.8.0/24"));
    assert_eq!(routes[1].0, cidr("10.44.0.0/16"));
    assert!(routes.iter().all(|(_, n)| *n == self_id));
    assert_eq!(
        router
            .tables()
            .resolve_ip(IpAddr::V4(Ipv4Addr::new(10, 44, 8, 9))),
        Some(self_id)
    );

    // 能力位随签名描述符进入 LSDB。
    let desc = router.descriptor(self_id).await.unwrap();
    assert_ne!(desc.capabilities & CAP_SUBNET_GATEWAY, 0);
    desc.verify().unwrap();
}

#[test]
fn host_routes_are_slash32_and_lose_to_subnet_specificity() {
    // 虚拟 IPv4 视为主机路由 /32；与宣告子网同时存在时按 LPM 判定。
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some(Ipv4Addr::new(10, 50, 0, 1));
    desc.subnet_cidrs = vec![IpNet::V4(
        Ipv4Net::new(Ipv4Addr::new(10, 50, 0, 0), 24).unwrap(),
    )];
    desc.sign(&identity).unwrap();
    let table = VirtualIpTable::from_descriptors(&[desc.clone()]);
    assert_eq!(
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1))),
        Some(desc.node_id)
    );
    assert_eq!(
        table
            .entries()
            .iter()
            .filter(|(net, _)| net.prefix_len() == 32)
            .count(),
        1
    );
    assert_eq!(table.entries().len(), 2);
}
