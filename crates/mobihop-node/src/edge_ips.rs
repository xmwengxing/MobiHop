//! 边缘优选 IP 引擎（Phase 4 瘦身后）。
//!
//! Phase 2/3 的完整「88 源采集 → TCP 初筛 → TLS(SNI)+/health 验活 → 多流压测 →
//! 优选清单 CRUD」引擎已迁移到官方内置插件
//! `plugins/relay-deploy/companion`（`com.mobihop.relay-deploy`）。
//!
//! Core 只保留：
//! 1. [`is_public_ip`]：官方优选清单验签时拒绝非公网 IP（`official_edge.rs` 复用）；
//! 2. 轻量只读快照读取（在 `relay_deploy.rs` 的 `LocalRelayStore` 中），供
//!    「网络管理 → 固定连接 IP」下拉与 Gossip 摘要复用。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 判断一个 IP 是否为可安全探测 / 可接受的公网单播地址（拒绝私网 / 回环 / 保留 / 组播）。
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false; // CGNAT 100.64.0.0/10
    }
    if a == 169 && b == 254 {
        return false; // link-local
    }
    if a == 172 && (16..=31).contains(&b) {
        return false; // RFC1918
    }
    if a == 192 && (b == 168 || b == 0) {
        return false; // RFC1918 & 192.0.0.0/16
    }
    if a == 198 && (b == 18 || b == 19) {
        return false; // benchmarking
    }
    if (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) {
        return false; // TEST-NET
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let seg0 = v6.segments()[0];
    // fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10 (deprecated site-local)
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xffc0) == 0xfec0 {
        return false;
    }
    // 2001:db8::/32 documentation
    if seg0 == 0x2001 && v6.segments()[1] == 0x0db8 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_loopback_and_reserved_ips() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip} 应判为非公网");
        }
    }

    #[test]
    fn accepts_cloudflare_public_ips() {
        for ip in ["104.16.1.1", "2606:4700::6810:101", "1.1.1.1"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip} 应判为公网");
        }
    }
}
