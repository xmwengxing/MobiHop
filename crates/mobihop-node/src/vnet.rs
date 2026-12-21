//! N1：虚拟地址自动派生（网络身份 → 地址）。
//!
//! 目标：同一网络的设备在**零输入、零邀请**的情况下算出同一个 /24 与本机主机号，
//! 于是「网络名 + 网络口令 + 一个到达点」就足以入网（外部归档：
//! `架构与安全文档` §5.2 方案 A）。
//!
//! 派生规则（key 一律是**派生后的 PSK**，不是口令原文；keyed hash 单向，无法反推口令）：
//!
//! ```text
//! subnet = 10.77.<s>.0/24,  s = 1 + BLAKE3_keyed(psk, "mobihop/vnet/subnet/v1")[0] % 254
//! host   = 1 + u16_le(BLAKE3_keyed(psk, "mobihop/vnet/host/v1" || node_id)) % 254
//! ```
//!
//! 设计约束：
//! - **子网只由口令决定**：所有设备离线也能算出同一段，不需要谁先上线；口令轮换才会换段
//!   （与「网络名改了地址也变」相比，改名不该牵动地址）。
//! - 主机号按 NodeId 散列，两台设备撞同一地址的概率 1/254；冲突由节点在 gossip 后按
//!   「NodeId 大者让位」修一次（[`next_free_host`]），不来回震荡。
//! - 已知限制：若用户物理局域网恰好是 `10.77.s.0/24`，自动值会与本机路由冲突。调用方
//!   （档案创建 / 配置保存）必须检测并提示手填，**不静默改子网**——子网一改两端就对不上。
//!
//! 该模块只做纯函数派生，不读写磁盘、不接触运行态。

use ipnet::Ipv4Net;
use mobihop_proto::NodeId;
use std::net::Ipv4Addr;

/// 自动网段池：`10.77.<s>.0/24` 中 `s` 的取值范围上限。
pub const AUTO_SECOND_MAX: u8 = 254;

/// 自动网段的固定前缀长度。
pub const AUTO_PREFIX: u8 = 24;

/// 派生网段第二段（`1..=254`）。
pub fn derive_subnet_second(psk: &[u8; 32]) -> u8 {
    let digest = blake3::keyed_hash(psk, b"mobihop/vnet/subnet/v1");
    1 + digest.as_bytes()[0] % AUTO_SECOND_MAX
}

/// 派生本机主机号（`1..=254`）。
pub fn derive_host(psk: &[u8; 32], node_id: &NodeId) -> u8 {
    let mut input = Vec::with_capacity(28);
    input.extend_from_slice(b"mobihop/vnet/host/v1");
    input.extend_from_slice(&node_id.0);
    let digest = blake3::keyed_hash(psk, &input);
    let n = u16::from_le_bytes([digest.as_bytes()[0], digest.as_bytes()[1]]);
    1 + (n % u16::from(AUTO_SECOND_MAX)) as u8
}

/// 派生本机虚拟 IPv4（`10.77.<s>.<host>/24`）。
pub fn derive_virtual_ipv4(psk: &[u8; 32], node_id: &NodeId) -> Ipv4Net {
    let second = derive_subnet_second(psk);
    let host = derive_host(psk, node_id);
    Ipv4Net::new(Ipv4Addr::new(10, 77, second, host), AUTO_PREFIX)
        .expect("10.77.x.y/24 永远是合法网段")
}

/// 在 `net` 内找一个未被占用的主机地址。
///
/// 从 `start + 1` 开始环形扫描（`.1` 起、跳过网络地址 / 广播地址 / `used` / 自己），
/// 用于地址冲突时「NodeId 较大者让位」的一次性修复：结果确定，不会与对端来回抢。
/// 整段只剩 `start` 空闲时退回 `start`，保证函数总能给出一个合法主机地址。
pub fn next_free_host(net: &Ipv4Net, start: Ipv4Addr, used: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let base = net.addr().octets();
    let begin = start.octets()[3].max(1);
    for step in 1..=254u16 {
        let mut last = begin as u16 + step;
        while last > 254 {
            last -= 254;
        }
        let candidate = Ipv4Addr::new(base[0], base[1], base[2], last as u8);
        if candidate == start || used.contains(&candidate) {
            continue;
        }
        return Some(candidate);
    }
    let own = start.octets()[3];
    (1..=254).contains(&own).then_some(start)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn psk(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn derivation_is_deterministic_and_in_range() {
        let id = NodeId([7u8; 8]);
        let a = derive_virtual_ipv4(&psk(1), &id);
        let b = derive_virtual_ipv4(&psk(1), &id);
        assert_eq!(a, b);
        assert_eq!(a.prefix_len(), AUTO_PREFIX);
        let octets = a.addr().octets();
        assert_eq!(&octets[..2], &[10, 77]);
        assert!((1..=254).contains(&octets[2]), "第二段越界: {a}");
        assert!((1..=254).contains(&octets[3]), "主机号越界: {a}");
    }

    #[test]
    fn different_keys_spread_across_subnets() {
        let id = NodeId([1u8; 8]);
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..64u8 {
            seen.insert(derive_virtual_ipv4(&psk(seed), &id).addr().octets()[2]);
        }
        assert!(seen.len() > 20, "64 个口令只落到 {} 个网段", seen.len());
    }

    #[test]
    fn different_nodes_get_different_hosts_for_same_network() {
        let key = psk(3);
        let hosts: std::collections::BTreeSet<u8> = (0..8u8)
            .map(|i| derive_virtual_ipv4(&key, &NodeId([i; 8])).addr().octets()[3])
            .collect();
        assert!(
            hosts.len() >= 6,
            "8 个 NodeId 只有 {} 个不同主机号",
            hosts.len()
        );
    }

    #[test]
    fn same_network_same_subnet_and_different_nodes_share_prefix() {
        let key = psk(9);
        let a = derive_virtual_ipv4(&key, &NodeId([1u8; 8]));
        let b = derive_virtual_ipv4(&key, &NodeId([2u8; 8]));
        assert_eq!(
            a.addr().octets()[2],
            b.addr().octets()[2],
            "同网络必须同子网"
        );
    }

    #[test]
    fn next_free_host_skips_used_and_wraps_within_subnet() {
        let net: Ipv4Net = "10.77.42.0/24".parse().unwrap();
        let used = vec![
            "10.77.42.10".parse().unwrap(),
            "10.77.42.11".parse().unwrap(),
        ];
        let next = next_free_host(&net, "10.77.42.10".parse().unwrap(), &used).unwrap();
        assert_eq!(next, "10.77.42.12".parse::<Ipv4Addr>().unwrap());

        // 从 .254 起环形回到 .1。
        let next = next_free_host(&net, "10.77.42.254".parse().unwrap(), &[]).unwrap();
        assert_eq!(next, "10.77.42.1".parse::<Ipv4Addr>().unwrap());

        // 1..=253 都被占用时退回起点（.254 仍是合法主机号，广播是 .255）。
        let all: Vec<Ipv4Addr> = (1..=254)
            .map(|i| Ipv4Addr::new(10, 77, 42, i))
            .filter(|ip| *ip != Ipv4Addr::new(10, 77, 42, 254))
            .collect();
        let next = next_free_host(&net, "10.77.42.254".parse().unwrap(), &all).unwrap();
        assert_eq!(next, "10.77.42.254".parse::<Ipv4Addr>().unwrap());
    }
}
