//! M7 IPAM：虚拟地址分配（防重复 / 回收 / 网段冲突检查）。
//!
//! 规则：
//! - **防重复**：同一 IP 不能分配给两台设备；请求的固定 IP 若已被占用则拒绝。
//! - **回收**：撤销设备时释放其地址，归还池。
//! - **网段冲突检查**：请求地址必须落在配置池内，且不得是网络号 / 广播地址
//!   （IPv4）或全零 / 全一地址（IPv6）。
//! - **最小空闲优先**：未指定请求地址时，从池里取最小的空闲地址。

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use mobihop_proto::NodeId;

use crate::store::{owner_of, ControlState, StoreError};

/// IPv4 虚拟地址池。
#[derive(Clone, Debug)]
pub struct Ipv4Pool {
    network: Ipv4Addr,
    prefix_len: u8,
    /// 是否包含网络号与广播地址（排除）。
    usable: Vec<Ipv4Addr>,
}

impl Ipv4Pool {
    /// 由 CIDR 构造可用地址列表（排除网络号与广播地址；/31、/32 特殊处理）。
    pub fn new(cidr: IpNet) -> Result<Self, StoreError> {
        let IpNet::V4(net) = cidr else {
            return Err(StoreError::InvalidIp(format!(
                "IPv4 池必须是 IPv4 CIDR: {cidr}"
            )));
        };
        let prefix = net.prefix_len();
        let base = net.network();
        // /32 只有一个地址；/31 两个地址均可用（RFC 3021）。旧实现把 /32 当成 2 个地址，
        // 会把「网络号 +1」的池外地址也计入 usable 并被 first_free 分配出去。
        let size = if prefix >= 32 {
            1
        } else {
            1u64 << (32 - prefix as u32)
        };
        let mut usable = Vec::new();
        let count = size.min(1 << 20); // 防御：超大池不预先展开
        for i in 0..count {
            let offset = u32::try_from(i).unwrap_or(0);
            let ip = Ipv4Addr::from(u32::from(base).wrapping_add(offset));
            if prefix >= 31 || (i != 0 && i != size - 1) {
                usable.push(ip);
            }
        }
        Ok(Self {
            network: base,
            prefix_len: prefix,
            usable,
        })
    }

    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn len(&self) -> usize {
        self.usable.len()
    }

    pub fn is_empty(&self) -> bool {
        self.usable.is_empty()
    }

    /// 地址是否落在池内（按网络 + 前缀判断）。
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let p = self.prefix_len.min(32);
        let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }

    /// 是否是可分配地址（排除网络号/广播）。
    ///
    /// `usable` 按地址递增构造，用二分查找避免超大池（最多 2^20 项）的线性扫描。
    pub fn is_usable(&self, ip: Ipv4Addr) -> bool {
        self.contains(ip) && self.usable.binary_search(&ip).is_ok()
    }

    /// 池内最小空闲地址。
    pub fn first_free(&self, state: &ControlState) -> Option<Ipv4Addr> {
        self.usable
            .iter()
            .find(|ip| owner_of(state, **ip).is_none())
            .copied()
    }
}

/// IPv6 虚拟地址池（同样排除全零/全一）。
#[derive(Clone, Debug)]
pub struct Ipv6Pool {
    network: Ipv6Addr,
    prefix_len: u8,
    usable: Vec<Ipv6Addr>,
}

impl Ipv6Pool {
    pub fn new(cidr: IpNet) -> Result<Self, StoreError> {
        let IpNet::V6(net) = cidr else {
            return Err(StoreError::InvalidIp(format!(
                "IPv6 池必须是 IPv6 CIDR: {cidr}"
            )));
        };
        let prefix = net.prefix_len();
        let base = net.network();
        let mut usable = Vec::new();
        // IPv6 池可能很大（/64 → 2^64 个地址），不能直接位移求数量：
        // 按「前缀后 16 位」展开，最多 65536 个候选，足够覆盖实际分配需求。
        // /128 只有一个地址（旧实现取 2，会把池外地址分配出去）。
        let count = if prefix >= 128 {
            1
        } else {
            let bits = 128 - prefix as u32;
            if bits >= 16 {
                1u64 << 16
            } else {
                1u64 << bits
            }
        };
        let count = count.min(1 << 16);
        // 只有候选窗口覆盖整个池（bits ≤ 16，即 /112 及更长前缀）时，窗口末地址才是
        // 池的「全一」地址；/64 这类大池只展开前 65536 个候选，不能把 ::ffff 当广播跳过。
        let window_covers_pool = prefix < 128 && (128 - prefix as u32) <= 16;
        for i in 0..count {
            let offset = u128::from(i);
            let ip = Ipv6Addr::from(u128::from(base).wrapping_add(offset));
            if prefix >= 127 || (i != 0 && (!window_covers_pool || i != count - 1)) {
                usable.push(ip);
            }
        }
        Ok(Self {
            network: base,
            prefix_len: prefix,
            usable,
        })
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        let p = self.prefix_len.min(128);
        let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
        (u128::from(ip) & mask) == (u128::from(self.network) & mask)
    }

    pub fn is_usable(&self, ip: Ipv6Addr) -> bool {
        self.contains(ip) && self.usable.binary_search(&ip).is_ok()
    }

    pub fn first_free(&self, state: &ControlState) -> Option<Ipv6Addr> {
        self.usable
            .iter()
            .find(|ip| {
                !state
                    .ipv6_allocations
                    .values()
                    .any(|v| v == &ip.to_string())
            })
            .copied()
    }

    pub fn len(&self) -> usize {
        self.usable.len()
    }

    pub fn is_empty(&self) -> bool {
        self.usable.is_empty()
    }
}

/// IPAM 引擎（IPv4 + IPv6 池）。
#[derive(Clone, Debug)]
pub struct Ipam {
    pub v4: Ipv4Pool,
    pub v6: Option<Ipv6Pool>,
}

impl Ipam {
    pub fn new(v4: Ipv4Pool, v6: Option<Ipv6Pool>) -> Self {
        Self { v4, v6 }
    }

    /// 分配地址：优先满足固定请求（须在池内、未被占用），否则取最小空闲。
    pub fn allocate(
        &self,
        state: &mut ControlState,
        id: NodeId,
        requested_v4: Option<Ipv4Addr>,
        requested_v6: Option<Ipv6Addr>,
    ) -> Result<(Option<Ipv4Addr>, Option<Ipv6Addr>), StoreError> {
        let v4 = match requested_v4 {
            Some(ip) => {
                if !self.v4.is_usable(ip) {
                    return Err(StoreError::InvalidIp(format!(
                        "{ip} 不在可分配池内或为网络号/广播地址"
                    )));
                }
                if owner_of(state, ip).is_some() {
                    return Err(StoreError::IpConflict(ip));
                }
                ip
            }
            None => self.v4.first_free(state).ok_or(StoreError::PoolExhausted)?,
        };

        let v6 = match (requested_v6, &self.v6) {
            (Some(ip), Some(pool)) => {
                if !pool.is_usable(ip) {
                    return Err(StoreError::InvalidIp(format!("{ip} 不在可分配 IPv6 池内")));
                }
                if state
                    .ipv6_allocations
                    .values()
                    .any(|v| v == &ip.to_string())
                {
                    return Err(StoreError::InvalidIp(format!("{ip} 已被占用")));
                }
                Some(ip)
            }
            (None, Some(pool)) => pool.first_free(state),
            (Some(ip), None) => {
                return Err(StoreError::InvalidIp(format!(
                    "未配置 IPv6 池，无法分配 {ip}"
                )));
            }
            (None, None) => None,
        };

        state
            .ipv4_allocations
            .insert(id.to_string(), v4.to_string());
        if let Some(v6) = v6 {
            state
                .ipv6_allocations
                .insert(id.to_string(), v6.to_string());
        }
        Ok((Some(v4), v6))
    }

    /// 回收某设备的地址（撤销时调用）。
    pub fn release(&self, state: &mut ControlState, id: NodeId) {
        state.ipv4_allocations.remove(&id.to_string());
        state.ipv6_allocations.remove(&id.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_crypto::identity::IdentityKey;
    use mobihop_crypto::sign_register;
    use mobihop_proto::{NodeId, RegisterRequest};
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    fn svc_pool(cidr: &str) -> Ipam {
        Ipam::new(Ipv4Pool::new(cidr.parse().unwrap()).unwrap(), None)
    }

    fn register_req(identity: &IdentityKey, hostname: &str) -> RegisterRequest {
        let mut req = RegisterRequest {
            node_id: identity.node_id(),
            identity_pubkey: [0u8; 32],
            hostname: hostname.into(),
            os_arch: "test".into(),
            requested_ipv4: None,
            requested_ipv6: None,
            nonce: 1,
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
            version: Some("0.1.0".into()),
        };
        sign_register(identity, &mut req).unwrap();
        req
    }

    /// /32 池只能分配池内唯一地址（旧实现会把「网络号+1」的池外地址分配出去）。
    #[test]
    fn ipv4_slash32_pool_stays_inside_network() {
        let ipam = svc_pool("10.77.0.7/32");
        let mut state = crate::store::ControlState::default();
        let (first, _) = ipam
            .allocate(&mut state, NodeId([1u8; 8]), None, None)
            .unwrap();
        assert_eq!(first, Some(Ipv4Addr::new(10, 77, 0, 7)));
        // 池已耗尽：不允许再分配出 10.77.0.8 这种池外地址。
        assert!(matches!(
            ipam.allocate(&mut state, NodeId([2u8; 8]), None, None),
            Err(StoreError::PoolExhausted)
        ));
    }

    /// /31 池两个地址均可用（RFC 3021 点对点链路）。
    #[test]
    fn ipv4_slash31_pool_allows_both_addresses() {
        let ipam = svc_pool("10.77.0.4/31");
        let mut state = crate::store::ControlState::default();
        let (a, _) = ipam
            .allocate(&mut state, NodeId([1u8; 8]), None, None)
            .unwrap();
        let (b, _) = ipam
            .allocate(&mut state, NodeId([2u8; 8]), None, None)
            .unwrap();
        assert_ne!(a, b);
        for ip in [a.unwrap(), b.unwrap()] {
            assert!(
                ip == Ipv4Addr::new(10, 77, 0, 4) || ip == Ipv4Addr::new(10, 77, 0, 5),
                "/31 两个地址均应可用: {ip}"
            );
        }
    }

    /// /24 池排除网络号与广播地址；首分配从最小可用地址开始。
    #[test]
    fn ipv4_slash24_excludes_network_and_broadcast() {
        let ipam = svc_pool("10.77.0.0/24");
        let mut state = crate::store::ControlState::default();
        let (first, _) = ipam
            .allocate(&mut state, NodeId([1u8; 8]), None, None)
            .unwrap();
        assert_eq!(first, Some(Ipv4Addr::new(10, 77, 0, 1)));
        assert!(!ipam.v4.is_usable(Ipv4Addr::new(10, 77, 0, 0)));
        assert!(!ipam.v4.is_usable(Ipv4Addr::new(10, 77, 0, 255)));
    }

    /// IPv6 /128 池只能分配池内唯一地址。
    #[test]
    fn ipv6_slash128_pool_stays_inside_network() {
        let ipam = Ipam::new(
            Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap(),
            Some(Ipv6Pool::new("fd00:77::7/128".parse().unwrap()).unwrap()),
        );
        let mut state = crate::store::ControlState::default();
        let (_, v6a) = ipam
            .allocate(&mut state, NodeId([1u8; 8]), None, None)
            .unwrap();
        assert_eq!(
            v6a,
            Some(Ipv6Addr::from(
                0xfd00_0077_0000_0000_0000_0000_0000_0007u128
            ))
        );
        // v6 池耗尽后不再分配出池外地址（v4 池 /24 仍有余量，v6 应为 None）。
        let (_, v6b) = ipam
            .allocate(&mut state, NodeId([2u8; 8]), None, None)
            .unwrap();
        assert_eq!(v6b, None, "/128 池耗尽后不得分配出 fd00:77::8 等池外地址");
    }

    /// IPv6 /64 大池：不能把展开窗口的末地址（::ffff）误当「全一地址」排除。
    #[test]
    fn ipv6_slash64_pool_does_not_skip_window_tail() {
        let pool = Ipv6Pool::new("fd00:77::/64".parse().unwrap()).unwrap();
        let base = Ipv6Addr::from(0xfd00_0077_0000_0000_0000_0000_0000_0000u128);
        assert_eq!(pool.len(), 65535, "只排除全零地址");
        assert!(!pool.is_usable(base), "全零地址不可分配");
        assert!(
            pool.is_usable(Ipv6Addr::from(u128::from(base) + 0xffff)),
            "fd00:77::ffff 在 /64 内且不是「全一」广播地址，必须可分配"
        );
        let state = crate::store::ControlState::default();
        assert_eq!(
            pool.first_free(&state),
            Some(Ipv6Addr::from(u128::from(base) + 1))
        );
    }

    /// 并发授权下 IP 分配仍然唯一（`with_state` 全程持锁串行化读改写，防重复/防超发）。
    #[test]
    fn concurrent_approvals_allocate_unique_ips() {
        let store = crate::db::memory_sqlite().unwrap();
        let svc = Arc::new(crate::ControlService::new(
            store,
            svc_pool("10.77.0.0/24"),
            IdentityKey::generate(),
            [7u8; 32],
            std::time::Duration::from_secs(10),
        ));
        let n = 8;
        let mut ids = Vec::new();
        for i in 0..n {
            let id = IdentityKey::generate();
            svc.register(register_req(&id, &format!("host-{i}")))
                .unwrap();
            ids.push(id);
        }
        let mut handles = Vec::new();
        for id in ids {
            let svc = svc.clone();
            handles.push(std::thread::spawn(move || {
                svc.approve(id.node_id(), "admin", None, None).unwrap()
            }));
        }
        let mut ips = Vec::new();
        for h in handles {
            ips.push(h.join().unwrap().virtual_ipv4.unwrap());
        }
        assert_eq!(ips.len(), n);
        assert_eq!(
            ips.iter().collect::<std::collections::HashSet<_>>().len(),
            n,
            "并发授权不得出现重复 IP"
        );
    }
}
