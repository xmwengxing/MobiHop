//! 中继部署输入的严格校验与规范化（纯函数，零网络 I/O）。
//!
//! 这些函数是防御 shell 命令注入、`.env` 换行注入、URL 路径穿越和错误配置的边界。
//! 不依赖“调用方前端已校验”：Companion、Core、CLI 共用同一套规则。

use std::net::{Ipv4Addr, Ipv6Addr};

/// 把任意边缘基址输入（可带 `https://` / `wss://` 前缀与路径）归一化为裸主机键（小写、去 `:443`）。
/// 仅用于**匹配/比较**，不要把结果直接当 Cloudflare Custom Domain 绑定参数（绑定请用 [`validate_custom_domain`]）。
pub fn domain_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_scheme = trimmed
        .strip_prefix("wss://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("ws://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = no_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let host = authority
        .strip_suffix(":443")
        .unwrap_or(&authority)
        .trim_end_matches('.');
    host.to_string()
}

fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && label
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// 校验并返回规范化的小写主机名（不含端口/协议/通配符/凭据）。
pub fn validate_hostname(raw: &str) -> Result<String, String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("域名长度非法（需 1–253 字符）".into());
    }
    if host.contains("://") || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("域名不能包含协议、空白或控制字符".into());
    }
    if host.contains(['*', ':', '/', '@', '?', '#', '\\']) {
        return Err("域名不能包含通配符、端口、路径、凭据或特殊字符".into());
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err("域名需包含至少两级标签（例如 relay.example.com）".into());
    }
    for label in &labels {
        if !valid_dns_label(label) {
            return Err(format!(
                "域名标签 {label:?} 非法（需字母数字开头结尾，可含短横线）"
            ));
        }
    }
    Ok(host)
}

/// 校验用于绑定到 Worker 的自定义域（裸域名，不允许带协议/端口/路径）。
pub fn validate_custom_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.contains("://") || trimmed.contains('/') {
        return Err("请填写自定义域名（例如 relay.example.com），不要带协议或路径".into());
    }
    validate_hostname(trimmed)
}

/// 判断 IP 是否为可安全探测/可作为固定连接 IP 的公网单播地址（全项目唯一共享实现）。
///
/// 拒绝：IPv4 0/8、10/8、127/8、CGNAT 100.64/10、169.254/16、172.16/12、192.168/16、
/// IETF 保留 192.0.0.0/24（不误伤整个 192.0.0.0/16）、TEST-NET 192.0.2/24、198.51.100/24、
/// 203.0.113/24、benchmarking 198.18/15、6to4 废弃 relay 192.88.99/24、组播 224/4 与保留 240/4；
/// 拒绝 IPv6 未指定/回环/组播/ULA fc00::7/link-local fe80::10/site-local fec0::10、文档 2001:db8::/32、
/// IPv4-compatible `::/96`（含 `::127.0.0.1` 等非标准映射）、discard `100::/64`、benchmarking `2001:2::/48`、
/// ORCHID `2001:10::/28`；IPv4-mapped `::ffff:a.b.c.d` 按内嵌 IPv4 公网规则判定。
pub fn is_public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    fn v4_public(v4: Ipv4Addr) -> bool {
        let [a, b, c, _] = v4.octets();
        if a == 0 || a == 10 || a == 127 || a >= 224 {
            return false;
        }
        if a == 100 && (64..=127).contains(&b) {
            return false;
        }
        if a == 169 && b == 254 {
            return false;
        }
        if a == 172 && (16..=31).contains(&b) {
            return false;
        }
        if a == 192 && b == 168 {
            return false;
        }
        // 192.0.0.0/24（只拒绝这一个小段，不误杀 192.0.1.x 等其它公网段）与 TEST-NET-1 192.0.2.0/24、6to4 192.88.99.0/24。
        if a == 192 && (b == 0 && (c == 0 || c == 2) || (b == 88 && c == 99)) {
            return false;
        }
        if a == 198 && (b == 18 || b == 19) {
            return false;
        }
        if (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) {
            return false;
        }
        true
    }
    fn v6_public(v6: Ipv6Addr) -> bool {
        let s = v6.segments();
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return v4_public(mapped);
        }
        if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
            return false;
        }
        // IPv4-compatible ::/96 非标准映射段（::10.0.0.1、::127.0.0.1 等）：整段拒绝。
        if s[..6].iter().all(|&seg| seg == 0) {
            return false;
        }
        if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
            return false;
        }
        if s[0] == 0x2001 && s[1] == 0x0db8 {
            return false;
        }
        // 100::/64 discard-only、2001:2::/48 benchmarking、2001:10::/28 ORCHID。
        if (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
            || (s[0] == 0x2001 && s[1] == 0x0002)
            || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010)
        {
            return false;
        }
        true
    }
    match ip {
        IpAddr::V4(v4) => v4_public(v4),
        IpAddr::V6(v6) => v6_public(v6),
    }
}

#[cfg(test)]
mod public_ip_tests {
    use super::is_public_ip;

    #[test]
    fn special_purpose_ranges_rejected_and_public_not_overblocked() {
        for bad in [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.1",
            "198.51.100.1",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::10.0.0.1",
            "::127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "2001:2::1",
            "2001:10::1",
        ] {
            let ip = bad.parse().expect(bad);
            assert!(!is_public_ip(ip), "{bad} 必须判为非公网");
        }
        for good in [
            "1.1.1.1",
            "104.16.1.1",
            "192.0.1.5",
            "192.1.1.1",
            "203.0.114.1",
            "198.52.0.1",
            "8.8.8.8",
            "2606:4700::6810:101",
            "::ffff:104.16.1.1",
            "2001:4860:4860::8888",
        ] {
            let ip = good.parse().expect(good);
            assert!(is_public_ip(ip), "{good} 应判为公网");
        }
    }
}

/// 校验 Cloudflare Worker 脚本名称（小写字母/数字/短横线，首尾字母数字，≤63 字符）。
/// 规范化返回小写字符串；任何 `/`、`?`、换行、URL 保留字符一律拒绝，防止拼进 API 路径或秘密行时被注入。
pub fn validate_worker_name(raw: &str) -> Result<String, String> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 63 {
        return Err("Worker 名称长度需为 1–63 个字符（小写字母、数字、短横线）".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(
            "Worker 名称只能包含小写字母、数字和短横线（`-`），不能包含路径、空白或特殊符号".into(),
        );
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("Worker 名称必须以字母或数字开头和结尾".into());
    }
    Ok(name)
}

/// 校验 32 位十六进制 Cloudflare Account ID。
pub fn validate_account_id_hex(raw: &str) -> Result<String, String> {
    let id = raw.trim().to_ascii_lowercase();
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Cloudflare Account ID 必须是 32 位十六进制字符串".into());
    }
    Ok(id)
}

/// 16 位十六进制 NodeId 校验。
pub fn is_valid_node_id(raw: &str) -> bool {
    let v = raw.trim();
    v.len() == 16 && v.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 规范化中继地址为 `host:port` 或 `[ipv6]:port`。
///
/// 严格白名单字符（ASCII 字母数字与 `. - : [ ]`）直接拒绝一切 shell 元字符、引号、换行和空白；
/// 输入可不带端口（使用 `default_port`），也可为 `[v6]` / 裸 IPv6（自动补括号与端口）。
pub fn normalize_relay_addr(raw: &str, default_port: u16) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("中继地址不能为空".into());
    }
    if default_port == 0 {
        return Err("默认端口不能为 0".into());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return Err(
            "中继地址只能包含字母、数字、`.`、`-`、`:` 和 IPv6 方括号，不能含协议、空白或特殊字符"
                .into(),
        );
    }

    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or("IPv6 地址缺少闭合 `]`")?;
        let inner = &rest[..end];
        let ip: Ipv6Addr = inner
            .parse()
            .map_err(|_| "方括号内不是合法 IPv6 地址".to_string())?;
        let suffix = &rest[end + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            let p = suffix
                .strip_prefix(':')
                .ok_or("IPv6 地址括号后只能跟 `:端口`")?;
            parse_port(p)?
        };
        return Ok(format!("[{ip}]:{port}"));
    }

    if s.matches(':').count() > 1 {
        let ip: Ipv6Addr = s
            .parse()
            .map_err(|_| "裸 IPv6 地址格式非法（带端口请写成 `[addr]:port`）".to_string())?;
        return Ok(format!("[{ip}]:{default_port}"));
    }

    let (host_part, port) = match s.split_once(':') {
        Some((h, p)) => {
            if h.is_empty() {
                return Err("主机名不能为空".into());
            }
            (h, parse_port(p)?)
        }
        None => (s, default_port),
    };

    if let Ok(ip) = host_part.parse::<Ipv4Addr>() {
        return Ok(format!("{ip}:{port}"));
    }
    let host = host_part.to_ascii_lowercase();
    if host.len() > 253 || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("主机名格式非法".into());
    }
    for label in host.split('.') {
        if !valid_dns_label(label) {
            return Err(format!("主机名标签 {label:?} 非法"));
        }
    }
    Ok(format!("{host}:{port}"))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("端口必须是 1–65535 的数字".into());
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| "端口超出范围（1–65535）".to_string())?;
    if port == 0 {
        return Err("端口不能为 0".into());
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_name_strict_rules() {
        assert_eq!(validate_worker_name(" Relay-A-01 ").unwrap(), "relay-a-01");
        assert_eq!(
            validate_worker_name("Mobihop-Edge-1").unwrap(),
            "mobihop-edge-1"
        );
        for bad in [
            "",
            "-bad",
            "bad-",
            "../x",
            "a/b",
            "a?force=true",
            "name\nMONITOR_TOKEN=injected",
            "name with space",
            "under_score",
            "name#x",
        ] {
            assert!(validate_worker_name(bad).is_err(), "应拒绝 {bad:?}");
        }
        assert!(validate_worker_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn custom_domain_strict_rules() {
        assert_eq!(
            validate_custom_domain(" Relay.Example.COM. ").unwrap(),
            "relay.example.com"
        );
        assert_eq!(
            validate_custom_domain("Relay.Example.COM").unwrap(),
            "relay.example.com"
        );
        for bad in [
            "https://relay.example.com",
            "relay.example.com/path",
            "*.example.com",
            "relay.example.com:443",
            "relay.example.com\ninjected=1",
            "re\nlay.example.com",
            "user@relay.example.com",
            "relay.example.com?x=1",
            "localhost",
            "-bad.example.com",
            "a..example.com",
        ] {
            assert!(validate_custom_domain(bad).is_err(), "应拒绝 {bad:?}");
        }
    }

    #[test]
    fn relay_addr_normalization_and_shell_safety() {
        assert_eq!(
            normalize_relay_addr("203.0.113.10", 52018).unwrap(),
            "203.0.113.10:52018"
        );
        assert_eq!(
            normalize_relay_addr("203.0.113.10:443", 52018).unwrap(),
            "203.0.113.10:443"
        );
        assert_eq!(
            normalize_relay_addr("Relay.Example.com:8443", 52018).unwrap(),
            "relay.example.com:8443"
        );
        assert_eq!(
            normalize_relay_addr("2001:db8::5", 52018).unwrap(),
            "[2001:db8::5]:52018"
        );
        assert_eq!(
            normalize_relay_addr("[2001:db8::5]:443", 52018).unwrap(),
            "[2001:db8::5]:443"
        );
        assert_eq!(
            normalize_relay_addr("2001:db8::5", 443).unwrap(),
            "[2001:db8::5]:443"
        );
        for bad in [
            "1.2.3.4;touch /tmp/x",
            "1.2.3.4$(id)",
            "1.2.3.4`whoami`",
            "1.2.3.4:1 | id",
            "1.2.3.4\n--token x",
            "http://1.2.3.4:52018",
            "1.2.3.4:0",
            "1.2.3.4:99999",
            "::1:52018:bad",
        ] {
            assert!(normalize_relay_addr(bad, 52018).is_err(), "应拒绝 {bad:?}");
        }
    }

    #[test]
    fn domain_key_strips_scheme_path_and_default_port() {
        assert_eq!(
            domain_key("wss://Relay.Example.com:443/mesh/abc?peer_id=x"),
            "relay.example.com"
        );
        assert_eq!(
            domain_key("https://relay.example.com:8443/"),
            "relay.example.com:8443"
        );
        assert_eq!(domain_key("relay.example.com"), "relay.example.com");
    }
}
