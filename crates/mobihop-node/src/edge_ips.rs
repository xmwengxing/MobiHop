//! 边缘优选 IP 核心侧只读支撑模块。
//!
//! 完整「多源采集 → TCP 初筛 → TLS(SNI)+/health 验活与身份核验 → 可选多流压测 →
//! 优选清单 CRUD」引擎已迁移到官方内置插件
//! `plugins/relay-deploy/companion`（`com.mobihop.relay-deploy`）。
//!
//! Core 只保留：
//! 1. [`is_public_ip`]：官方优选清单验签时拒绝非公网 IP（`official_edge.rs` 复用）；
//! 2. 轻量只读快照读取（在 `relay_deploy.rs` 的 `LocalRelayStore` 中），供
//!    「网络管理 → 固定连接 IP」下拉与 Gossip 摘要复用。

/// 全项目唯一共享实现：`mhop-relay-contract::validate::is_public_ip`（经已依赖的 `mhop-rpc` 契约重导出复用，零新增依赖边）。
pub use mhop_rpc::relay_deploy::validate::is_public_ip;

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
