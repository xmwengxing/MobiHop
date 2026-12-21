//! K8（U-20）：入站地址自检。
//!
//! 动机（K4 真机踩到的坑）：Windows 上同一条以太网与 WLAN 各有一个 `240e:` 前缀，
//! WLAN 那个是 **Deprecated**（对外不可达），而节点/工具把它当成了对外地址写进对端的
//! seed，对端于是往黑洞里打——现场没有任何提示，表现为「握手一直失败」。
//!
//! 这里给出一个**只用本机信息**就能下的判断：把「本机宣告给对端的地址」与
//! 「内核为到公网对端选出的源地址」对比。后者由路由表 + 源地址选择算出
//! （UDP `connect` 只做路由查找，**不发包**），所以不需要对端配合、也不产生流量。
//!
//! 判定不引入任何新的配置项，也不改数据面行为：只**告警**（日志 + `/api/v1/status`
//! 的 `inboundSelfcheck` + `mobihop doctor`）。改不改地址由用户决定。

use std::net::{IpAddr, SocketAddr};

use mhop_rpc::InboundSelfCheck;

/// 自检状态：已判定且无问题。
pub const STATE_OK: &str = "ok";
/// 自检状态：发现问题。
pub const STATE_WARN: &str = "warn";
/// 自检状态：缺少数据（没有对端路由 / 没有宣告地址之外的输入），无法判定。
pub const STATE_UNKNOWN: &str = "unknown";

/// 前缀是否相同（IPv6 按 /64、IPv4 按 /24）。
///
/// 判据取「同前缀」而不是「完全相等」：一台机器常常在同一二段上有多地址
/// （临时地址、DHCP、手工），它们都是合法源地址；K4 那种跨前缀（ether 与 WLAN
/// 分属不同 /64）才是问题。IPv4 上 CPE 通常给 /24，跨 /24 基本是不同出口。
pub fn same_prefix(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
        (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..8] == b.octets()[..8],
        _ => false,
    }
}

/// 出站源地址，按地址族分开。
///
/// **必须分族**：一台机器同时有 IPv4（如 `192.168.1.6`）和 IPv6（`240e:…`）时，
/// 拿 IPv6 的源地址去判 IPv4 宣告地址必然「不同前缀」——第一次实现就是这么误报的，
/// 而误报比不报更糟（用户会去改本来没问题的地址）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboundSources {
    pub v4: Option<std::net::Ipv4Addr>,
    pub v6: Option<std::net::Ipv6Addr>,
}

impl OutboundSources {
    /// 取与 `addr` 同族的出站源地址。
    pub fn for_family(&self, addr: IpAddr) -> Option<IpAddr> {
        match addr {
            IpAddr::V4(_) => self.v4.map(IpAddr::V4),
            IpAddr::V6(_) => self.v6.map(IpAddr::V6),
        }
    }

    fn any(&self) -> Option<IpAddr> {
        self.v6.map(IpAddr::V6).or_else(|| self.v4.map(IpAddr::V4))
    }

    fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }
}

/// 纯函数：根据宣告地址、按族的出站源地址、STUN 反射地址给出自检结论。
///
/// 不读文件、不发包，便于单测覆盖所有分支。
pub fn assess(
    advertised: &[IpAddr],
    outbound: OutboundSources,
    stun_mapped: Option<SocketAddr>,
) -> InboundSelfCheck {
    // 过滤未指定监听占位地址（`0.0.0.0` / `::`）：它们表示通配绑定而非真实公网/局域网候选，
    // 不能参与前缀匹配，否则会误报「宣告地址 :: 与出站源地址不在同一前缀」。
    let mut uniq: Vec<IpAddr> = advertised
        .iter()
        .copied()
        .filter(|a| !a.is_unspecified())
        .collect();
    uniq.sort();
    uniq.dedup();
    let mut warnings: Vec<String> = Vec::new();

    if uniq.is_empty() {
        warnings.push(
            "没有可宣告的入站地址：接口未就绪，或所有地址都被判为不可用（Deprecated/DAD 未完成）"
                .to_string(),
        );
    }

    for family_v6 in [false, true] {
        let family: Vec<IpAddr> = uniq
            .iter()
            .copied()
            .filter(|a| a.is_ipv6() == family_v6)
            .collect();
        if family.is_empty() {
            continue;
        }
        let Some(src) = outbound.for_family(family[0]) else {
            // 该族没有出站路由 ⇒ 无法判定，不告警（IPv4-only / 纯内网实验很常见）。
            continue;
        };
        let matched = family.iter().any(|a| same_prefix(*a, src));
        for addr in &family {
            if !same_prefix(*addr, src) {
                warnings.push(format!(
                    "宣告地址 {addr} 与内核出站源地址 {src} 不在同一前缀：对端按它连过来很可能连不上"
                ));
            }
        }
        if !matched {
            warnings.push(format!(
                "没有任何宣告地址与出站源地址 {src} 同前缀：本机对外只有 {src} 这条路，宣告的地址对公网对端不可用"
            ));
        }
    }

    if outbound.is_empty() {
        warnings
            .push("拿不到出站源地址（没有到公网的可用路由），无法判定宣告地址是否可达".to_string());
    }

    // STUN 只用来补充「反射地址所属族压根没有宣告地址」这一种情况（对端无法据此连入）。
    if let Some(mapped) = stun_mapped {
        let mapped_v6 = mapped.is_ipv6();
        if !uniq.is_empty()
            && !uniq.iter().any(|a| a.is_ipv6() == mapped_v6)
            && outbound.for_family(mapped.ip()).is_some()
        {
            warnings.push(format!(
                "STUN 反射地址 {mapped} 所属地址族（{}）没有任何宣告地址：对端无法据此连入",
                if mapped_v6 { "IPv6" } else { "IPv4" }
            ));
        }
    }

    let state = if outbound.is_empty() {
        STATE_UNKNOWN
    } else if warnings.is_empty() {
        STATE_OK
    } else {
        STATE_WARN
    };

    InboundSelfCheck {
        state: state.to_string(),
        ok: state == STATE_OK,
        advertised: uniq.iter().map(ToString::to_string).collect(),
        outbound_source: outbound.any().map(|a| a.to_string()),
        stun_mapped: stun_mapped.map(|a| a.to_string()),
        warnings,
    }
}

/// 选一个「代表性公网目标」来问内核：到它出站会用哪个源地址。
///
/// 顺序是「配置的对端/中继 → 公共 STUN 服务器 → 公共 DNS」，`UdpSocket::connect`
/// 只做路由查找与源地址选择，**不发一个字节**（对端离线也有答案）。
pub fn route_probe_targets(
    peers: impl IntoIterator<Item = SocketAddr>,
) -> impl Iterator<Item = SocketAddr> {
    const DEFAULTS: [&str; 4] = [
        // 公共 STUN / DNS（v6 优先，因为多前缀问题主要出在 v6）。
        "[2606:4700:4700::1111]:53",
        "1.1.1.1:53",
        "[2001:4860:4860::8888]:53",
        "8.8.8.8:53",
    ];
    peers
        .into_iter()
        .chain(DEFAULTS.iter().filter_map(|s| s.parse().ok()))
}

/// 问内核：按地址族分别取「到 `targets` 里第一个可达目标出站时用的源地址」。
///
/// 每个目标只做一次 `UdpSocket::connect` 路由查找，**不发包**。
pub fn outbound_sources(targets: impl IntoIterator<Item = SocketAddr>) -> OutboundSources {
    let all: Vec<SocketAddr> = targets.into_iter().collect();
    let mut sources = OutboundSources::default();
    for want_v6 in [true, false] {
        let found = all
            .iter()
            .copied()
            .filter(|t| t.is_ipv6() == want_v6)
            .find_map(super::network::route_source_ip);
        match found {
            Some(IpAddr::V6(v6)) => sources.v6 = Some(v6),
            Some(IpAddr::V4(v4)) => sources.v4 = Some(v4),
            None => {}
        }
    }
    sources
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn same_prefix_compares_first_64_bits_for_v6_and_24_for_v4() {
        assert!(same_prefix(
            ip("2001:db8:1:2::1"),
            ip("2001:db8:1:2:7224:58cd:92be:aa13")
        ));
        assert!(!same_prefix(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::e8c")));
        assert!(same_prefix(ip("192.168.1.5"), ip("192.168.1.9")));
        assert!(!same_prefix(ip("192.168.1.5"), ip("192.168.2.9")));
        // 跨族永远不同前缀。
        assert!(!same_prefix(ip("192.168.1.5"), ip("240e::1")));
    }

    fn v6(s: &str) -> OutboundSources {
        OutboundSources {
            v4: None,
            v6: Some(s.parse().unwrap()),
        }
    }

    fn both(v4: &str, v6: &str) -> OutboundSources {
        OutboundSources {
            v4: Some(v4.parse().unwrap()),
            v6: Some(v6.parse().unwrap()),
        }
    }

    #[test]
    fn matching_prefix_is_ok() {
        let report = assess(
            &[ip("2001:db8::a014")],
            v6("2001:db8::a014"),
            Some("[2001:db8::a014]:51820".parse().unwrap()),
        );
        assert_eq!(report.state, STATE_OK);
        assert!(report.ok);
        assert!(report.warnings.is_empty());
        assert_eq!(report.advertised, vec!["2001:db8::a014"]);
    }

    #[test]
    fn cross_prefix_advertise_warns_with_both_addresses() {
        // K4 的真实形态：宣告的是 WLAN 的 /64，出站用的是以太网的 /64。
        let report = assess(&[ip("2001:db8:1:3::e8c")], v6("2001:db8::a014"), None);
        assert_eq!(report.state, STATE_WARN);
        assert!(!report.ok);
        assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("2001:db8:1:3::e8c"));
        assert!(report.warnings[0].contains("2001:db8::a014"));
        assert!(report.warnings[1].contains("没有任何宣告地址"));
    }

    #[test]
    fn one_of_two_prefixes_matching_still_warns_for_the_other() {
        let report = assess(
            &[ip("2001:db8::a014"), ip("2001:db8:1:3::e8c")],
            v6("2001:db8::a014"),
            None,
        );
        assert_eq!(report.state, STATE_WARN);
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("2001:db8:1:3::e8c"));
    }

    #[test]
    fn no_outbound_route_is_unknown_not_warn() {
        let report = assess(&[ip("192.168.1.5")], OutboundSources::default(), None);
        assert_eq!(report.state, STATE_UNKNOWN);
        assert!(!report.ok);
        assert!(report.warnings[0].contains("拿不到出站源地址"));
    }

    #[test]
    fn empty_advertised_warns_even_with_route() {
        let report = assess(&[], v6("240e::1"), None);
        assert_eq!(report.state, STATE_WARN);
        assert!(report.warnings[0].contains("没有可宣告的入站地址"));
    }

    #[test]
    fn mixed_families_do_not_cross_compare() {
        // 真机回归（2026-11-25，win）：IPv4 宣告地址不能拿去和 IPv6 出站源比。
        let report = assess(
            &[ip("192.168.1.6"), ip("2001:db8::a014")],
            both("192.168.1.6", "2001:db8::a014"),
            Some("8.8.4.4:1931".parse().unwrap()),
        );
        assert_eq!(report.state, STATE_OK, "{:?}", report.warnings);
        assert!(report.ok);
    }

    #[test]
    fn family_without_route_is_not_judged() {
        // 只有 v6 有出站路由：IPv4 宣告地址保持沉默，不产生告警。
        let report = assess(&[ip("192.168.1.6")], v6("2001:db8::a014"), None);
        assert_eq!(report.state, STATE_OK, "{:?}", report.warnings);
    }

    #[test]
    fn stun_family_without_advertised_address_warns() {
        let report = assess(
            &[ip("2001:db8::a014")],
            both("192.168.1.6", "2001:db8::a014"),
            Some("8.8.4.4:1931".parse().unwrap()),
        );
        assert_eq!(report.state, STATE_WARN);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("没有任何宣告地址")));
    }

    #[test]
    fn outbound_sources_separates_families() {
        // 真实探测需要路由；这里只验证结构按族取值，不做网络假设。
        let sources = both("192.168.1.6", "2001:db8::a014");
        assert_eq!(sources.for_family(ip("10.0.0.1")), Some(ip("192.168.1.6")));
        assert_eq!(
            sources.for_family(ip("240e::1")),
            Some(ip("2001:db8::a014"))
        );
        assert_eq!(OutboundSources::default().for_family(ip("10.0.0.1")), None);
    }

    #[test]
    fn route_probe_targets_puts_peers_first_then_public_defaults() {
        let peer: SocketAddr = "[2001:db8::a014]:51820".parse().unwrap();
        let targets: Vec<_> = route_probe_targets([peer]).collect();
        assert_eq!(targets[0], peer);
        assert!(targets.len() >= 5);
        assert!(targets.iter().any(|t| t.ip().is_ipv6()));
        assert!(targets.iter().any(|t| t.ip().is_ipv4()));
    }

    #[test]
    fn unspecified_bind_addresses_are_ignored_not_prefix_mismatched() {
        let report = assess(
            &[
                ip("::"),
                ip("0.0.0.0"),
                ip("2001:db8::a014"),
                ip("192.168.77.139"),
            ],
            both("192.168.77.139", "2001:db8::a014"),
            None,
        );
        assert_eq!(report.state, STATE_OK, "{:?}", report.warnings);
        assert!(report.ok);
        assert!(!report
            .advertised
            .iter()
            .any(|a| a == "::" || a == "0.0.0.0"));

        // 仅剩通配地址时应报「没有可宣告的入站地址」，而不是误报「:: 不在同一前缀」。
        let only_unspec = assess(&[ip("::")], v6("2001:db8::a014"), None);
        assert_eq!(only_unspec.state, STATE_WARN);
        assert!(only_unspec
            .warnings
            .iter()
            .any(|w| w.contains("没有可宣告的入站地址")));
        assert!(!only_unspec
            .warnings
            .iter()
            .any(|w| w.contains("不在同一前缀")));
    }
}
