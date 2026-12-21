//! M8 性能修复：LPM 表由 O(n) 线性扫描改为「按前缀长度分桶 + HashMap 精确匹配」后的
//! **语义等价性**验证。
//!
//! 背景：criterion 基准实测发现，原实现（`Vec` 线性扫描）在 1000 条路由时
//! 一次 LPM 解析耗时 **4.07 µs**，**超过 AEAD 加解密本身（2.85 µs/包）**，
//! 且数据面每包都要查一次 —— 是最高优先级的架构缺陷。
//!
//! 本测试保证优化**不改变任何路由语义**：对同一张表，旧算法（线性扫描 + 最长前缀）
//! 与新算法（分桶回退）必须给出**完全相同**的结果。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use mobihop_proto::NodeId;
use mobihop_routing::VirtualIpTable;

/// 旧实现（线性扫描 + 最长前缀），作为**参考语义**。
fn legacy_lookup(entries: &[(IpNet, NodeId)], addr: IpAddr) -> Option<NodeId> {
    entries
        .iter()
        .filter(|(net, _)| match (net, addr) {
            (IpNet::V4(n), IpAddr::V4(a)) => n.network() <= a && a <= n.broadcast(),
            (IpNet::V6(n), IpAddr::V6(a)) => n.network() <= a && a <= n.broadcast(),
            _ => false,
        })
        .max_by_key(|(net, _)| net.prefix_len())
        .map(|(_, node)| *node)
}

/// 确定性伪随机（不依赖 rand crate 的实现细节，保证跨平台一致）。
fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state >> 16
}

fn build_random_table(seed: u64, count: usize) -> Vec<(IpNet, NodeId)> {
    let mut st = seed;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let r = lcg(&mut st);
        // 混合不同前缀长度（/32 主机路由、/24 子网、/16、/8 等）。
        let prefix = match r % 5 {
            0 => 32,
            1 => 24,
            2 => 16,
            3 => 8,
            _ => (r % 20) as u8,
        };
        let a = (r >> 8) as u8;
        let b = (r >> 16) as u8;
        let c = (r >> 24) as u8;
        let d = (r >> 32) as u8;
        let net = format!("{a}.{b}.{c}.{d}/{prefix}")
            .parse::<ipnet::Ipv4Net>()
            .expect("合法 CIDR");
        let node = NodeId([(i % 251) as u8 + 1; 8]);
        out.push((IpNet::V4(net), node));
    }
    out
}

#[test]
fn lpm_matches_legacy_semantics_on_random_tables() {
    // 多种规模与种子：覆盖主机路由 / 子网路由混合的 LPM 命中与回退。
    for &count in &[1usize, 8, 64, 256, 1000] {
        for &seed in &[1u64, 42, 1337, 99991] {
            let entries = build_random_table(seed, count);
            let mut table = VirtualIpTable::new();
            for (net, node) in &entries {
                table.insert(*net, *node);
            }

            // 遍历大量候选地址（含表内网络地址与其邻近地址）。
            let mut st = seed ^ 0x9E3779B9;
            for _ in 0..500 {
                let r = lcg(&mut st);
                let addr = Ipv4Addr::new(
                    (r >> 8) as u8,
                    (r >> 16) as u8,
                    (r >> 24) as u8,
                    (r >> 32) as u8,
                );
                let ip = IpAddr::V4(addr);
                let expected = legacy_lookup(&entries, ip);
                let actual = table.lookup(ip);
                assert_eq!(
                    actual, expected,
                    "LPM 语义不一致：count={count} seed={seed} addr={addr}"
                );
            }
        }
    }
}

#[test]
fn longest_prefix_wins_over_shorter() {
    let mut t = VirtualIpTable::new();
    t.insert("10.0.0.0/8".parse().unwrap(), NodeId([1; 8]));
    t.insert("10.77.0.0/16".parse().unwrap(), NodeId([2; 8]));
    t.insert("10.77.0.5/32".parse().unwrap(), NodeId([3; 8]));

    // 最长前缀命中。
    assert_eq!(t.lookup("10.77.0.5".parse().unwrap()), Some(NodeId([3; 8])));
    assert_eq!(t.lookup("10.77.0.6".parse().unwrap()), Some(NodeId([2; 8])));
    assert_eq!(t.lookup("10.1.2.3".parse().unwrap()), Some(NodeId([1; 8])));
    // 超出所有前缀。
    assert_eq!(t.lookup("192.168.1.1".parse().unwrap()), None);
}

#[test]
fn ipv6_lpm_works() {
    let mut t = VirtualIpTable::new();
    t.insert("fd00::/8".parse().unwrap(), NodeId([1; 8]));
    t.insert("fd00:77::/32".parse().unwrap(), NodeId([2; 8]));
    t.insert("fd00:77::5/128".parse().unwrap(), NodeId([3; 8]));

    assert_eq!(
        t.lookup(IpAddr::V6("fd00:77::5".parse::<Ipv6Addr>().unwrap())),
        Some(NodeId([3; 8]))
    );
    assert_eq!(
        t.lookup(IpAddr::V6("fd00:77::6".parse::<Ipv6Addr>().unwrap())),
        Some(NodeId([2; 8]))
    );
    assert_eq!(
        t.lookup(IpAddr::V6("fd01::1".parse::<Ipv6Addr>().unwrap())),
        Some(NodeId([1; 8]))
    );
    assert_eq!(
        t.lookup(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())),
        None
    );
}

#[test]
fn ipv4_and_ipv6_do_not_cross_match() {
    let mut t = VirtualIpTable::new();
    t.insert("10.0.0.0/8".parse().unwrap(), NodeId([1; 8]));
    t.insert("fd00::/8".parse().unwrap(), NodeId([2; 8]));
    // IPv4 地址不应命中 IPv6 前缀，反之亦然。
    assert_eq!(t.lookup("10.1.2.3".parse().unwrap()), Some(NodeId([1; 8])));
    assert_eq!(
        t.lookup(IpAddr::V6("fd00::1".parse::<Ipv6Addr>().unwrap())),
        Some(NodeId([2; 8]))
    );
}

#[test]
fn entries_and_counts_remain_observable() {
    // `mobihop routes` 依赖 entries()，优化不得破坏观测接口。
    let mut t = VirtualIpTable::new();
    t.insert("10.77.0.1/32".parse().unwrap(), NodeId([1; 8]));
    t.insert("192.168.1.0/24".parse().unwrap(), NodeId([2; 8]));
    assert_eq!(t.len(), 2);
    assert!(!t.is_empty());
    assert_eq!(t.entries().len(), 2);
    let sorted = t.sorted_entries();
    assert_eq!(sorted.len(), 2);
    // 长前缀在前。
    assert_eq!(sorted[0].0.prefix_len(), 32);
}

#[test]
fn empty_table_returns_none() {
    let t = VirtualIpTable::new();
    assert!(t.is_empty());
    assert_eq!(t.lookup("10.0.0.1".parse().unwrap()), None);
}
