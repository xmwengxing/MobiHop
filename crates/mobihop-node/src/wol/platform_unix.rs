//! Linux / macOS 平台：本机网络接口枚举（WoL 辅助设备 / 控制器需要）。
//!
//! 第一版被控端只支持 Windows，因此非 Windows 上 `probe` 一律返回 `unknown`（不得当作通过）。
//! 接口枚举只读取本机状态（`/sys/class/net`、`ip`、`ifconfig`），不修改任何系统配置。

#[cfg(any(not(target_os = "macos"), test))]
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::process::Command;

#[cfg(any(not(target_os = "macos"), test))]
use ipnet::Ipv4Net;
use mhop_rpc::wol::{WolCheck, WolOverall};

use super::{LocalInterface, RawProbe, WolPlatform};

/// Linux / macOS 系统平台实现。
pub struct UnixPlatform;

impl WolPlatform for UnixPlatform {
    fn platform_name(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        }
    }

    fn can_probe(&self) -> bool {
        false
    }

    fn interfaces(&self) -> Result<Vec<LocalInterface>, String> {
        #[cfg(target_os = "macos")]
        {
            enumerate_macos_interfaces()
        }
        #[cfg(not(target_os = "macos"))]
        {
            enumerate_linux_interfaces()
        }
    }

    fn probe(&self, _interface: &LocalInterface) -> RawProbe {
        RawProbe {
            magic_packet: WolCheck::unknown("第一版仅支持 Windows 被控端检测"),
            wake_armed: WolCheck::unknown("第一版仅支持 Windows 被控端检测"),
            fast_startup_disabled: WolCheck::unknown("第一版仅支持 Windows 被控端检测"),
            overall: WolOverall::Unknown,
            sleep_states: Vec::new(),
            notes: vec![
                "第一版仅支持 Windows 作为被控端（检测 + 引导）；本机可作为辅助设备或控制器".into(),
            ],
        }
    }
}

fn should_skip_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "lo"
        || n.starts_with("lo:")
        || n.starts_with("docker")
        || n.starts_with("veth")
        || n.starts_with("br-")
        || n.starts_with("virbr")
        || n.starts_with("tun")
        || n.starts_with("tap")
        || n.starts_with("wg")
        || n.starts_with("tailscale")
        || n.starts_with("zt")
        || n.starts_with("utun")
        || n.starts_with("mobihop")
        || n.starts_with("awdl")
        || n.starts_with("llw")
}

#[cfg(not(target_os = "macos"))]
fn enumerate_linux_interfaces() -> Result<Vec<LocalInterface>, String> {
    let addr_text = Command::new("ip")
        .args(["-o", "-4", "addr", "show"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let route_text = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let addrs = parse_linux_ip_addr(&addr_text);
    let gateways = parse_linux_default_routes(&route_text);

    let entries = std::fs::read_dir("/sys/class/net")
        .map_err(|e| format!("读取 /sys/class/net 失败：{e}"))?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if should_skip_name(&name) {
            continue;
        }
        let base = entry.path();
        let mac = std::fs::read_to_string(base.join("address"))
            .ok()
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default();
        let Ok(mac) = super::normalize_mac(&mac) else {
            continue;
        };
        let operstate = std::fs::read_to_string(base.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let up = operstate == "up" || operstate == "unknown";
        let wired = !base.join("wireless").exists()
            && std::fs::read_to_string(base.join("type"))
                .map(|s| s.trim() == "1")
                .unwrap_or(false);
        let (ipv4, prefix) = addrs
            .get(&name)
            .map(|(ip, p)| (Some(*ip), *p))
            .unwrap_or((None, 0));
        let id = format!(
            "{}-{}",
            if wired { "ethernet" } else { "wifi" },
            mac.replace(':', "").to_ascii_lowercase()
        );
        out.push(LocalInterface {
            id,
            name: name.clone(),
            mac,
            ipv4,
            prefix,
            up,
            wired,
            gateway: gateways.contains(&name),
        });
    }
    sort_interfaces(&mut out);
    Ok(out)
}

#[cfg(target_os = "macos")]
fn enumerate_macos_interfaces() -> Result<Vec<LocalInterface>, String> {
    let output = Command::new("ifconfig")
        .arg("-a")
        .output()
        .map_err(|e| format!("无法执行 ifconfig：{e}"))?;
    if !output.status.success() {
        return Err("ifconfig 执行失败".into());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = parse_macos_ifconfig(&text);
    sort_interfaces(&mut out);
    Ok(out)
}

fn sort_interfaces(out: &mut [LocalInterface]) {
    out.sort_by(|a, b| {
        (!a.wired)
            .cmp(&(!b.wired))
            .then((!a.up).cmp(&!b.up))
            .then((!a.gateway).cmp(&!b.gateway))
            .then(a.name.cmp(&b.name))
    });
}

/// 解析 `ip -o -4 addr show` 输出：接口名 → (IPv4, 前缀长度)。
#[cfg(any(not(target_os = "macos"), test))]
pub fn parse_linux_ip_addr(text: &str) -> HashMap<String, (Ipv4Addr, u8)> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        // 形如 `2: eth0    inet 192.168.1.10/24 ...`
        let name = tokens[1]
            .trim_end_matches(':')
            .split('@')
            .next()
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let Some(idx) = tokens.iter().position(|t| *t == "inet") else {
            continue;
        };
        let Some(cidr) = tokens.get(idx + 1) else {
            continue;
        };
        if let Ok(net) = cidr.parse::<Ipv4Net>() {
            out.entry(name).or_insert((net.addr(), net.prefix_len()));
        }
    }
    out
}

/// 解析 `ip route show default` 输出：默认路由所在接口名集合。
#[cfg(any(not(target_os = "macos"), test))]
pub fn parse_linux_default_routes(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first().copied() != Some("default") {
            continue;
        }
        if let Some(idx) = tokens.iter().position(|t| *t == "dev") {
            if let Some(name) = tokens.get(idx + 1) {
                out.insert((*name).to_string());
            }
        }
    }
    out
}

/// 解析 macOS `ifconfig -a` 输出（只取 ether / inet / status）。
#[cfg(any(target_os = "macos", test))]
pub fn parse_macos_ifconfig(text: &str) -> Vec<LocalInterface> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut mac = String::new();
    let mut ipv4: Option<Ipv4Addr> = None;
    let mut prefix: u8 = 0;
    let mut up = false;
    let mut flush = |name: &str, mac: &str, ipv4: Option<Ipv4Addr>, prefix: u8, up: bool| {
        if name.is_empty() || should_skip_name(name) {
            return;
        }
        let Ok(mac) = super::normalize_mac(mac) else {
            return;
        };
        let wired = name.starts_with("en");
        let id = format!(
            "{}-{}",
            if wired { "ethernet" } else { "wifi" },
            mac.replace(':', "").to_ascii_lowercase()
        );
        out.push(LocalInterface {
            id,
            name: name.to_string(),
            mac,
            ipv4,
            prefix,
            up,
            wired,
            gateway: false,
        });
    };
    for line in text.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') {
            flush(&name, &mac, ipv4, prefix, up);
            name = line.split(':').next().unwrap_or("").trim().to_string();
            mac = String::new();
            ipv4 = None;
            prefix = 0;
            up = line.contains("status: active") || line.contains("UP,");
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ether ") {
            mac = rest.split_whitespace().next().unwrap_or("").to_string();
        } else if let Some(rest) = trimmed.strip_prefix("inet ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if let Some(addr) = tokens.first() {
                if let Ok(ip) = addr.parse::<Ipv4Addr>() {
                    ipv4 = Some(ip);
                    prefix = tokens
                        .windows(2)
                        .find(|w| w[0] == "netmask")
                        .and_then(|w| u32::from_str_radix(w[1].trim_start_matches("0x"), 16).ok())
                        .map(|mask| mask.count_ones() as u8)
                        .unwrap_or(24);
                }
            }
        } else if trimmed == "status: active" {
            up = true;
        }
    }
    flush(&name, &mac, ipv4, prefix, up);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_addr_lines() {
        let text = "2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global dynamic eth0\\       valid_lft 86000sec\n3: wlan0    inet 10.0.0.5/16 brd 10.0.255.255 scope global wlan0\n";
        let map = parse_linux_ip_addr(text);
        assert_eq!(map.get("eth0"), Some(&(Ipv4Addr::new(192, 168, 1, 10), 24)));
        assert_eq!(map.get("wlan0"), Some(&(Ipv4Addr::new(10, 0, 0, 5), 16)));
    }

    #[test]
    fn parses_linux_default_route() {
        let text = "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.10 metric 100\n";
        let set = parse_linux_default_routes(text);
        assert!(set.contains("eth0"));
    }

    #[test]
    fn parses_macos_ifconfig() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether a8:bb:cc:dd:ee:ff\n\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n\tstatus: active\n";
        let out = parse_macos_ifconfig(text);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "en0");
        assert_eq!(out[0].mac, "A8:BB:CC:DD:EE:FF");
        assert_eq!(out[0].ipv4, Some(Ipv4Addr::new(192, 168, 1, 20)));
        assert_eq!(out[0].prefix, 24);
        assert!(out[0].up);
    }
}
