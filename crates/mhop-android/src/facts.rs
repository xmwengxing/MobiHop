//! Android 平台事实快照（由 Kotlin `ConnectivityManager` 经 JNI 推送）。
//!
//! 代替桌面端的 `ip` / `netsh` / `Get-NetIPAddress` 命令，向 `mobihop-node`
//! 提供物理网卡地址快照（候选收集、网络切换重探测）与物理 IPv4 网段（档案冲突检查）。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use ipnet::IpNet;
use mobihop_node::network::NetworkSnapshot;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct PlatformFactsInput {
    #[serde(default)]
    interfaces: Vec<InterfaceFact>,
}

#[derive(Debug, Deserialize)]
struct InterfaceFact {
    name: String,
    #[serde(default)]
    up: bool,
    #[serde(default)]
    addresses: Vec<String>,
}

#[derive(Clone, Default)]
pub struct PlatformFacts {
    inner: Arc<RwLock<(NetworkSnapshot, Vec<IpNet>)>>,
}

impl PlatformFacts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> NetworkSnapshot {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .clone()
    }

    pub fn host_subnets(&self) -> Vec<IpNet> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .clone()
    }

    /// 解析 Kotlin 传入的平台事实 JSON 并原子更新快照，返回 `(接口数, 物理网段数)`。
    pub fn update_from_json(&self, raw: &str) -> Result<(usize, usize), String> {
        let parsed: PlatformFactsInput =
            serde_json::from_str(raw).map_err(|e| format!("平台事实 JSON 解析失败: {e}"))?;

        let mut addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut up: BTreeSet<String> = BTreeSet::new();
        let mut subnets: Vec<IpNet> = Vec::new();

        for iface in &parsed.interfaces {
            let name = iface.name.trim();
            if name.is_empty() {
                continue;
            }
            if iface.up {
                up.insert(name.to_string());
            }
            let is_ignored_for_subnets = is_virtual_or_loopback(name);
            let mut iface_addrs = Vec::new();
            for raw_addr in &iface.addresses {
                let trimmed = raw_addr.trim();
                let Ok(net) = trimmed.parse::<IpNet>() else {
                    continue;
                };
                iface_addrs.push(net.to_string());
                if !is_ignored_for_subnets && iface.up {
                    if let IpNet::V4(v4) = net {
                        if !v4.addr().is_loopback() && !v4.addr().is_link_local() {
                            let network = IpNet::V4(v4.trunc());
                            if !subnets.contains(&network) {
                                subnets.push(network);
                            }
                        }
                    }
                }
            }
            if !iface_addrs.is_empty() {
                addresses.insert(name.to_string(), iface_addrs);
            }
        }

        let iface_count = parsed.interfaces.len();
        let subnet_count = subnets.len();
        let snapshot = NetworkSnapshot { addresses, up };
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = (snapshot, subnets);
        Ok((iface_count, subnet_count))
    }
}

fn is_virtual_or_loopback(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "lo"
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("mobihop")
        || lower.starts_with("rmnet_tun")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_interfaces_and_filters_tun_from_host_subnets() {
        let facts = PlatformFacts::new();
        let raw = r#"{
            "interfaces": [
                {"name": "wlan0", "up": true, "addresses": ["192.168.77.180/24", "fe80::1/64"]},
                {"name": "tun0", "up": true, "addresses": ["10.77.1.1/24"]},
                {"name": "lo", "up": true, "addresses": ["127.0.0.1/8"]},
                {"name": "rmnet_data0", "up": false, "addresses": ["10.20.30.40/24"]}
            ]
        }"#;
        let (ifaces, subnets) = facts.update_from_json(raw).unwrap();
        assert_eq!(ifaces, 4);
        assert_eq!(subnets, 1);
        assert_eq!(
            facts.host_subnets(),
            vec!["192.168.77.0/24".parse::<IpNet>().unwrap()]
        );
        let snap = facts.snapshot();
        assert!(snap.up.contains("wlan0"));
        assert_eq!(
            snap.addresses["wlan0"],
            vec!["192.168.77.180/24".to_string(), "fe80::1/64".to_string()]
        );
    }

    #[test]
    fn rejects_malformed_json() {
        let facts = PlatformFacts::new();
        assert!(facts.update_from_json("{bad").is_err());
    }
}
