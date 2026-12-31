//! M6 / P2.7 生产接线：真实 OS 网络状态采样与变化事件。
//!
//! 综合计划 §7 M6 要求「网络变化监听（netlink / Windows 地址变更通知）触发重探测」。
//!
//! P2.7：**Linux 改为事件订阅优先** —— 启动 `ip -o monitor address link` 子进程
//! （`tokio::process`，零新增依赖），逐行解析触发 [`NetworkEvent`]；订阅失败或
//! 子进程退出时**自动回退**到既有 2s 轮询式采样（Linux 异常环境 / Windows 均可用）。
//! Windows 使用既有 2s 轮询。同步 `NotifyAddrChange` 不可取消，放进
//! `spawn_blocking` 会让实例 runtime 的 `drop` 永久等待，热重启卡在 `stopping`；
//! 因此 Windows 不启动该订阅。Windows 的快照与 `host_network_snapshot()`
//! 同源（`GetAdaptersAddresses`，见 `doctor::windows_network_snapshot`）；`netsh
//! interface show interface` 仅作为 `GetAdaptersAddresses` 取不到任何接口时的兜底
//! （只能看链路上下线）。
//!
//! 相比纯轮询，事件订阅在变化的**瞬间**捕获内核事件，消除「两次采样之间漏检」
//! 与每次 poll 启动两个 `ip` 子进程的开销；解析函数保持纯函数可离线确定性单测。
//! 节点侧消费循环（`node.rs`）仍是既有的 2s `poll()` 节奏，故事件到达到重探测
//! 的端到端延迟仍受该消费周期约束（如实记录，不冒充亚秒级）。
//!
//! `netsh` 输出格式随系统语言变化，Windows 解析为尽力而为；解析失败只导致
//! 少报事件，不会产生虚假事件（快照保持为空）。

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::io::AsyncBufReadExt;

use crate::path::{NetworkEvent, NetworkMonitor};

/// 一次 OS 网络状态快照。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkSnapshot {
    /// 接口名 → 地址列表（形如 `192.168.1.5/24`）。
    pub addresses: BTreeMap<String, Vec<String>>,
    /// 处于 UP 状态的接口名。
    pub up: BTreeSet<String>,
}

impl NetworkSnapshot {
    /// 非私有 / 非回环地址集合（用于判断公网 IP 变化）。
    fn public_addresses(&self) -> BTreeSet<&str> {
        self.addresses
            .values()
            .flatten()
            .filter(|a| is_public(a))
            .map(String::as_str)
            .collect()
    }
}

type HostSnapshotProvider = Arc<dyn Fn() -> NetworkSnapshot + Send + Sync>;

static HOST_SNAPSHOT_PROVIDER: OnceLock<HostSnapshotProvider> = OnceLock::new();

/// 宿主注入物理网卡快照来源（Android 由 `ConnectivityManager` 提供）。
///
/// 只能安装一次；提供器通常持有可更新的共享快照，因此进程内节点重启后仍然有效。
pub fn install_host_snapshot_provider(provider: HostSnapshotProvider) -> bool {
    HOST_SNAPSHOT_PROVIDER.set(provider).is_ok()
}

pub(crate) fn host_network_snapshot() -> NetworkSnapshot {
    host_network_snapshot_with_provider(None)
}

fn host_network_snapshot_with_provider(provider: Option<&HostSnapshotProvider>) -> NetworkSnapshot {
    if let Some(provider) = provider.or_else(|| HOST_SNAPSHOT_PROVIDER.get()) {
        let snapshot = provider();
        if !snapshot.addresses.is_empty() || !snapshot.up.is_empty() {
            return snapshot;
        }
    }
    host_network_snapshot_native()
}

fn host_network_snapshot_native() -> NetworkSnapshot {
    #[cfg(windows)]
    {
        crate::doctor::windows_network_snapshot()
    }
    #[cfg(not(windows))]
    {
        OsNetworkMonitor::sample()
    }
}

pub(crate) fn route_source_ip(peer: SocketAddr) -> Option<IpAddr> {
    let bind = if peer.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(peer).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

pub(crate) fn reachable_interface_ips(
    snapshot: &NetworkSnapshot,
    tun_name: &str,
    preferred: impl IntoIterator<Item = IpAddr>,
) -> Vec<IpAddr> {
    let up: BTreeSet<_> = snapshot
        .up
        .iter()
        .map(|name| host_interface_name(name))
        .collect();
    let mut reachable: BTreeSet<_> = snapshot
        .addresses
        .iter()
        .filter(|(name, _)| {
            let name = host_interface_name(name);
            let lower = name.to_ascii_lowercase();
            up.contains(name)
                && !name.eq_ignore_ascii_case(tun_name)
                && ![
                    "cfpilot",
                    "mobihop",
                    "mhop",
                    "et_",
                    "easytier",
                    "tailscale",
                    "tap",
                    "tun",
                    "wintun",
                    "wsl",
                    "veth",
                    "vmnet",
                    "virtualbox",
                    "vmware",
                    "hyper-v",
                    "vswitch",
                    "docker",
                    "utun",
                ]
                .iter()
                .any(|prefix| lower.starts_with(*prefix))
        })
        .flat_map(|(_, addresses)| addresses)
        .filter_map(|addr| addr.split('/').next()?.parse::<IpAddr>().ok())
        .filter(|addr| match addr {
            IpAddr::V4(ip) => {
                (1..224).contains(&ip.octets()[0])
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && !crate::portmap::is_cgnat(IpAddr::V4(*ip))
            }
            IpAddr::V6(ip) => (ip.octets()[0] & 0xe0) == 0x20,
        })
        .collect();
    let mut result: Vec<_> = preferred
        .into_iter()
        .filter(|ip| reachable.remove(ip))
        .collect();
    result.extend(reachable);
    result
}

fn host_interface_name(name: &str) -> &str {
    #[cfg(target_os = "linux")]
    if let Some((base, _)) = name.split_once('@') {
        return base;
    }
    name
}

#[cfg(test)]
mod reachable_interface_tests {
    use super::*;

    #[test]
    fn host_snapshot_uses_injected_provider_when_non_empty() {
        let expected = NetworkSnapshot {
            addresses: BTreeMap::from([(
                "wlan0".to_string(),
                vec!["192.168.55.20/24".to_string()],
            )]),
            up: BTreeSet::from(["wlan0".to_string()]),
        };
        let clone = expected.clone();
        let provider: HostSnapshotProvider = Arc::new(move || clone.clone());
        assert_eq!(
            host_network_snapshot_with_provider(Some(&provider)),
            expected
        );
    }

    #[test]
    fn automatic_addresses_ignore_overlays_and_prefer_the_valid_route_source() {
        let mut snapshot = NetworkSnapshot::default();
        for (name, active, addresses) in [
            (
                "Ethernet",
                true,
                &[
                    "192.168.107.128/24",
                    "192.168.1.9/24",
                    "100.64.12.34/32",
                    "100.127.255.254/32",
                    "2001:db8::1/64",
                    "fd84::b/64",
                    "fe80::2/64",
                    "169.254.1.1/16",
                ][..],
            ),
            ("Tailscale", true, &["100.90.1.2/32", "2001:db8::9/64"]),
            ("et_lab0", true, &["10.99.200.3/24"]),
            ("ET_5_ZZZZ", true, &["2001:db8::3/64"]),
            ("EasyTier", true, &["10.99.200.20/24"]),
            ("mesh-lab", true, &["10.97.0.2/24"]),
            ("Wi-Fi", false, &["192.168.200.10/24"]),
        ] {
            if active {
                snapshot.up.insert(name.into());
            }
            snapshot.addresses.insert(
                name.into(),
                addresses.iter().map(|addr| (*addr).into()).collect(),
            );
        }
        let preferred = [
            "10.99.200.3",
            "100.64.12.34",
            "192.168.107.128",
            "192.168.107.128",
        ]
        .map(|addr| addr.parse::<IpAddr>().unwrap());
        let expected = ["192.168.107.128", "192.168.1.9", "2001:db8::1"]
            .map(|addr| addr.parse::<IpAddr>().unwrap());
        assert_eq!(
            reachable_interface_ips(&snapshot, "Mesh-Lab", preferred),
            expected
        );
    }

    #[test]
    fn is_public_excludes_rfc6598_cgnat() {
        assert!(!is_public("100.64.0.1/32"));
        assert!(!is_public("100.100.100.100"));
        assert!(!is_public("100.127.255.254"));
        assert!(is_public("100.63.255.254"));
        assert!(is_public("100.128.0.1"));
    }
}

/// 判定一个地址是否为「公网地址」（非回环 / 非 RFC1918 / 非 RFC6598 CGNAT / 非链路本地）。
pub fn is_public(addr: &str) -> bool {
    let ip = addr.split('/').next().unwrap_or(addr);
    if ip.starts_with("127.") || ip == "::1" || ip.starts_with("fe80:") {
        return false;
    }
    let octets: Vec<u8> = ip
        .split('.')
        .take(4)
        .filter_map(|p| p.parse::<u8>().ok())
        .collect();
    if octets.len() == 4 {
        if octets[0] == 10 || octets[0] == 192 && octets[1] == 168 {
            return false;
        }
        if octets[0] == 172 && (16..=31).contains(&octets[1]) {
            return false;
        }
        if octets[0] == 100 && (64..=127).contains(&octets[1]) {
            return false;
        }
        if octets[0] == 169 && octets[1] == 254 {
            return false;
        }
        return true;
    }
    // IPv6：非回环/链路本地的全球地址视为公网。
    ip.contains(':') && !ip.starts_with("fc") && !ip.starts_with("fd")
}

/// 解析 Linux `ip -o addr show` 输出为「接口 → 地址」映射。
pub fn parse_linux_addrs(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // 形如: "2: eth0    inet 10.0.0.5/24 brd ... scope global eth0"
        if parts.len() < 4 || !parts[0].ends_with(':') {
            continue;
        }
        if parts[2] != "inet" && parts[2] != "inet6" {
            continue;
        }
        // K8（U-20）：跳过**不可用**的地址。`ip -o addr` 把状态放在后面的 token 里，
        // 形如 `... scope global deprecated dynamic`。这类地址仍会出现在接口上，
        // 但内核不会拿它当源地址，宣告给对端就是把对端送进黑洞（K4 真机形态）。
        if parts
            .iter()
            .any(|t| matches!(*t, "deprecated" | "tentative" | "dadfailed"))
        {
            continue;
        }
        let iface = parts[1].to_string();
        let addr = parts[3].to_string();
        let entry = out.entry(iface).or_default();
        if !entry.contains(&addr) {
            entry.push(addr);
        }
    }
    for addrs in out.values_mut() {
        addrs.sort();
    }
    out
}

/// 解析 Linux `ip -o link show` 输出，提取 UP 接口。
pub fn parse_linux_links(text: &str) -> BTreeSet<String> {
    let mut up = BTreeSet::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 || !parts[0].ends_with(':') {
            continue;
        }
        let iface = parts[1].trim_end_matches(':').to_string();
        // 优先看 "<...UP...>" 标志，其次看 "state UP"。
        let flags_up = parts.get(2).is_some_and(|f| {
            f.contains("<")
                && f.split(',')
                    .any(|flag| flag.trim_matches(|c| c == '<' || c == '>') == "UP")
        });
        let state_up = parts
            .windows(2)
            .any(|w| w[0] == "state" && w[1].eq_ignore_ascii_case("UP"));
        if flags_up || state_up {
            up.insert(iface);
        }
    }
    up
}

/// 解析 macOS / BSD `ifconfig` 输出，提取活跃接口及其 IPv4/IPv6 地址快照。
///
/// - 跳过 `deprecated` / `tentative` / `duplicated` / `detached` 状态的 IPv6 地址；
/// - 自动去除 IPv6 链路本地后缀 `%scope`；
/// - 接口标志含 `UP` 记入 `up`，若后续出现 `status: inactive` 则移出 `up`。
pub fn parse_macos_ifconfig(text: &str) -> NetworkSnapshot {
    let mut addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut up = BTreeSet::new();
    let mut current_iface: Option<String> = None;

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            let Some((iface, rest)) = line.split_once(':') else {
                current_iface = None;
                continue;
            };
            let iface = iface.trim().to_string();
            if iface.is_empty() {
                current_iface = None;
                continue;
            }
            let flags_up = rest
                .split_once('<')
                .and_then(|(_, after)| after.split_once('>'))
                .is_some_and(|(flags, _)| flags.split(',').any(|f| f == "UP"));
            if flags_up {
                up.insert(iface.clone());
            }
            current_iface = Some(iface);
            continue;
        }

        let Some(iface) = current_iface.as_deref() else {
            continue;
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        if parts[0] == "status:" && parts.get(1).is_some_and(|s| *s == "inactive") {
            up.remove(iface);
            continue;
        }
        if parts[0] == "inet" && parts.len() >= 2 {
            let Ok(ip) = parts[1].parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            let prefix = parts
                .windows(2)
                .find(|w| w[0] == "netmask")
                .and_then(|w| w[1].strip_prefix("0x"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .map(|mask| mask.count_ones());
            let formatted = match prefix {
                Some(p) => format!("{ip}/{p}"),
                None => ip.to_string(),
            };
            let entry = addresses.entry(iface.to_string()).or_default();
            if !entry.contains(&formatted) {
                entry.push(formatted);
            }
        } else if parts[0] == "inet6" && parts.len() >= 2 {
            if parts[2..]
                .iter()
                .any(|t| matches!(*t, "deprecated" | "tentative" | "duplicated" | "detached"))
            {
                continue;
            }
            let raw_ip = parts[1].split('%').next().unwrap_or(parts[1]);
            let Ok(ip) = raw_ip.parse::<std::net::Ipv6Addr>() else {
                continue;
            };
            let prefix = parts
                .windows(2)
                .find(|w| w[0] == "prefixlen")
                .and_then(|w| w[1].parse::<u8>().ok());
            let formatted = match prefix {
                Some(p) => format!("{ip}/{p}"),
                None => ip.to_string(),
            };
            let entry = addresses.entry(iface.to_string()).or_default();
            if !entry.contains(&formatted) {
                entry.push(formatted);
            }
        }
    }

    for addrs in addresses.values_mut() {
        addrs.sort();
    }
    NetworkSnapshot { addresses, up }
}

/// 解析 Windows `netsh interface show interface` 输出，提取 Connected 接口。
///
/// 兼容英文 / 中文状态词；名称取 Type 列之后的全部 token（可能含空格）。
pub fn parse_windows_links(text: &str) -> BTreeSet<String> {
    let mut up = BTreeSet::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let connected = parts[1].eq_ignore_ascii_case("Connected") || parts[1].contains("已连接");
        if !connected {
            continue;
        }
        let name = parts[3..].join(" ");
        if !name.is_empty() {
            up.insert(name);
        }
    }
    up
}

/// 由两个快照推导网络变化事件（纯函数，可确定性单测）。
pub fn diff(old: &NetworkSnapshot, new: &NetworkSnapshot) -> Vec<NetworkEvent> {
    let mut events = Vec::new();
    for iface in old.up.difference(&new.up) {
        events.push(NetworkEvent::InterfaceDown {
            interface: iface.clone(),
        });
    }
    for iface in new.up.difference(&old.up) {
        events.push(NetworkEvent::InterfaceUp {
            interface: iface.clone(),
        });
    }
    let mut ifaces = BTreeSet::new();
    ifaces.extend(old.addresses.keys().cloned());
    ifaces.extend(new.addresses.keys().cloned());
    for iface in ifaces {
        let a = old.addresses.get(&iface).cloned().unwrap_or_default();
        let b = new.addresses.get(&iface).cloned().unwrap_or_default();
        if a != b {
            events.push(NetworkEvent::AddressChanged { interface: iface });
        }
    }
    if old.public_addresses() != new.public_addresses() {
        events.push(NetworkEvent::PublicIpChanged);
    }
    events
}

/// `ip monitor` 单行解析出的**原始主张**（尚未与已知状态比对）。
///
/// P2.9：为什么需要「主张」而不是直接产出事件 —— `ip -o monitor` 在**启动时会先打印
/// 当前全部接口的状态快照**，且链路 carrier 抖动（veth 的 `LOWER_UP` 变化）会反复输出
/// `state UP` 行。若把每行都当事件，就会在接口**本来就在 UP** 时反复产生
/// `InterfaceUp`（真机实测：NAT 拓扑下每 16–36 s 一次），进而触发 PathManager 反复
/// 重探测/重选路 → 路由表抖动 → 握手帧 `NoRoute`。因此必须**只对状态跃迁**产生事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MonitorClaim {
    LinkUp(String),
    LinkDown(String),
    AddrChanged(String),
}

/// 解析 `ip -o monitor` 单行 → [`MonitorClaim`]（纯函数；解析失败返回 `None`，不误报）。
pub fn parse_linux_monitor_claim(line: &str) -> Option<MonitorClaim> {
    let raw = line.trim();
    if raw.is_empty() {
        return None;
    }
    // `ip monitor` 用 "Deleted " 前缀标记删除；删除与新增都算地址变化。
    let body = raw.strip_prefix("Deleted ").unwrap_or(raw);
    let parts: Vec<&str> = body.split_whitespace().collect();
    if parts.len() < 3 || !parts[0].ends_with(':') {
        return None;
    }
    // addr 行接口名是 "wlan0"，link 行是 "wlan0:"，统一去掉尾部冒号。
    let interface = parts[1].trim_end_matches(':').to_string();

    // 地址行：第三个 token 为 inet / inet6。
    if parts[2] == "inet" || parts[2] == "inet6" {
        return Some(MonitorClaim::AddrChanged(interface));
    }

    // 链路行：**显式 `state` 优先于 flags**。
    // 真机 `ip -o monitor` 在链路 up 的过渡帧里会输出
    // `<NO-CARRIER,BROADCAST,MULTICAST,UP,LOWER_UP> ... state DOWN —— flags 仍含 UP
    // 但内核明确报 state DOWN。若让 flags 先判会得到虚假的 InterfaceUp（真机实测发现）。
    let state_up = parts
        .windows(2)
        .any(|w| w[0] == "state" && w[1].eq_ignore_ascii_case("UP"));
    let state_down = parts
        .windows(2)
        .any(|w| w[0] == "state" && w[1].eq_ignore_ascii_case("DOWN"));
    if state_down {
        return Some(MonitorClaim::LinkDown(interface));
    }
    if state_up {
        return Some(MonitorClaim::LinkUp(interface));
    }
    // 无显式 state 时，才用 flags 里的 <...UP...> 兜底。
    let flags = parts.get(2).copied().unwrap_or("");
    let flag_up = flags.contains('<')
        && flags
            .split(',')
            .any(|f| f.trim_matches(|c| c == '<' || c == '>') == "UP");
    if flag_up {
        return Some(MonitorClaim::LinkUp(interface));
    }
    None
}

/// **只对跃迁产生事件**：用已跟踪的 UP 接口集合判定。
///
/// - `LinkUp` 且接口**原本不在**集合 ⇒ 产生 `InterfaceUp`（真·上线）；
/// - `LinkUp` 且接口已在集合 ⇒ **不产生事件**（carrier 抖动 / 启动快照重复）；
/// - `LinkDown` 且原本在集合 ⇒ 产生 `InterfaceDown`；否则不产生；
/// - `AddrChanged` ⇒ 总是产生（地址增删本身就是变化）。
pub fn apply_monitor_claim(
    known_up: &mut BTreeSet<String>,
    claim: MonitorClaim,
) -> Option<NetworkEvent> {
    match claim {
        MonitorClaim::LinkUp(interface) => {
            if known_up.insert(interface.clone()) {
                Some(NetworkEvent::InterfaceUp { interface })
            } else {
                None
            }
        }
        MonitorClaim::LinkDown(interface) => {
            if known_up.remove(&interface) {
                Some(NetworkEvent::InterfaceDown { interface })
            } else {
                None
            }
        }
        MonitorClaim::AddrChanged(interface) => Some(NetworkEvent::AddressChanged { interface }),
    }
}

/// 解析 `ip -o monitor address link` 的**单行**输出为网络变化事件（纯函数）。
///
/// 支持的行形态（`-o` oneline）：
/// - 地址新增：`3: wlan0    inet 192.168.1.7/24 brd ... scope global wlan0 ...`
/// - 地址删除：`Deleted 3: wlan0    inet 192.168.1.7/24 ...`
/// - 链路 UP：`3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> ... state UP ...`
/// - 链路 DOWN：`3: wlan0: <BROADCAST,MULTICAST> ... state DOWN ...`
///
/// 地址增删统一归一为 `AddressChanged`（对 PathManager 而言都是「需重探测」）；
/// 无法识别的行返回 `None`（不产生虚假事件）。解析失败只少报、不误报。
///
/// **注意**：本函数是**无状态**的逐行解析（保留给单测/诊断）。生产订阅循环必须用
/// [`parse_linux_monitor_claim`] + [`apply_monitor_claim`]（带跃迁去重），否则
/// `ip monitor` 的启动快照与 carrier 抖动会产生虚假 `InterfaceUp`（P2.9 实测）。
pub fn parse_linux_monitor_line(line: &str) -> Option<NetworkEvent> {
    match parse_linux_monitor_claim(line)? {
        MonitorClaim::LinkUp(interface) => Some(NetworkEvent::InterfaceUp { interface }),
        MonitorClaim::LinkDown(interface) => Some(NetworkEvent::InterfaceDown { interface }),
        MonitorClaim::AddrChanged(interface) => Some(NetworkEvent::AddressChanged { interface }),
    }
}

/// 事件去重键：同一 (类型, 接口/节点) 在一个 poll 周期内只触发一次重探测。
fn event_key(event: &NetworkEvent) -> (u8, String) {
    match event {
        NetworkEvent::AddressChanged { interface } => (0, interface.clone()),
        NetworkEvent::InterfaceDown { interface } => (1, interface.clone()),
        NetworkEvent::InterfaceUp { interface } => (2, interface.clone()),
        NetworkEvent::PublicIpChanged => (3, String::new()),
        NetworkEvent::RelayLost(id) => (4, id.to_string()),
        NetworkEvent::PeerOnline(id) => (5, id.to_string()),
    }
}

/// 待投递事件队列 + 本周期去重集合（一把 `std::sync::Mutex`，不跨 await）。
#[derive(Default)]
struct EventQueue {
    pending: VecDeque<NetworkEvent>,
    seen: HashSet<(u8, String)>,
}

impl EventQueue {
    /// 投递一个事件；同一周期内相同 key 只保留一次（事件去重）。
    fn push(&mut self, event: NetworkEvent) {
        if self.seen.insert(event_key(&event)) {
            self.pending.push_back(event);
        }
    }

    /// 取出全部待投递事件并重置去重窗口（每个 poll 周期一次）。
    fn drain(&mut self) -> Vec<NetworkEvent> {
        self.seen.clear();
        self.pending.drain(..).collect()
    }
}

/// `OsNetworkMonitor` 的共享内部状态（Arc 化，便于后台订阅任务持有）。
#[derive(Default)]
struct MonitorInner {
    /// 轮询回退路径用的上一次快照。
    last: Mutex<Option<NetworkSnapshot>>,
    /// 事件订阅路径的待投递队列。
    events: Mutex<EventQueue>,
    /// P2.9：已跟踪的「当前 UP 接口集合」。订阅启动时用一次 `ip -o link show` 播种，
    /// 之后只对跃迁产生事件 —— 吸收 `ip monitor` 的启动快照与 carrier 抖动。
    known_up: Mutex<BTreeSet<String>>,
    /// 是否处于事件订阅模式；`false` = 轮询回退（默认，保证异常环境可用）。
    subscribed: AtomicBool,
}

impl MonitorInner {
    fn push_event(&self, event: NetworkEvent) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }

    fn drain_events(&self) -> Vec<NetworkEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
    }

    /// 把一行 monitor 输出按**跃迁语义**转成事件（无跃迁则不产出）。
    fn claim_line(&self, line: &str) {
        let Some(claim) = parse_linux_monitor_claim(line) else {
            return;
        };
        let event = {
            let mut known = self.known_up.lock().unwrap_or_else(|e| e.into_inner());
            apply_monitor_claim(&mut known, claim)
        };
        if let Some(event) = event {
            self.push_event(event);
        }
    }

    /// 用当前链路快照播种「已知 UP 集合」（订阅启动时调用，吸收启动快照）。
    fn seed_known_up(&self, up: BTreeSet<String>) {
        *self.known_up.lock().unwrap_or_else(|e| e.into_inner()) = up;
    }
}

/// 通用订阅循环（**可注入命令**，便于确定性单测「启动失败 / 进程退出 → 回退」）。
///
/// 生产在 Linux 用 `ip -o monitor address link`；Windows 不调用本函数（保留
/// `netsh` 轮询）。子进程退出、stdout EOF 或读错误时把 `subscribed` 置回
/// `false`，`poll()` 随即自动回退到 `poll_with(Self::sample())`。
async fn run_subscription_command(inner: &Arc<MonitorInner>, program: &str, args: &[&str]) {
    let spawned = tokio::process::Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            tracing::warn!(error = %e, program, "网络事件订阅启动失败，回退 2s 轮询");
            inner.subscribed.store(false, Ordering::Relaxed);
            return;
        }
    };
    let Some(stdout) = child.stdout.take() else {
        inner.subscribed.store(false, Ordering::Relaxed);
        return;
    };
    // P2.9：订阅前先播种「已知 UP 集合」——`ip monitor` 启动时会先打印当前全部接口
    // 快照；不播种就会把「本来就在 UP」的接口误报成刚上线（真机实测每 16–36 s 一次）。
    if program == "ip" {
        let link_out = Command::new("ip").args(["-o", "link", "show"]).output();
        let link_text = link_out
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        inner.seed_known_up(parse_linux_links(&link_text));
    }
    inner.subscribed.store(true, Ordering::Relaxed);
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                // 只对状态**跃迁**产出事件（吸收启动快照与 carrier 抖动）。
                inner.claim_line(&line);
            }
            Ok(None) => break, // stdout EOF：子进程退出
            Err(e) => {
                tracing::warn!(error = %e, "网络事件订阅读取失败，回退 2s 轮询");
                break;
            }
        }
    }
    // 进程退出 / 读取异常 → 回退轮询。
    inner.subscribed.store(false, Ordering::Relaxed);
}

// Windows：不使用同步 `NotifyAddrChange`。
//
// 它只提供「有地址变更」通知、不带接口/地址明细，且 `overlapped=NULL` 时同步阻塞；
// 放进 `spawn_blocking` 后没有取消入口，实例 runtime 的 drop 会永久等待这个线程，
// 表现为热重启卡在 `stopping`。Windows 的 `poll()` 已有原生快照采样，直接走轮询回退。
#[cfg(target_os = "windows")]
async fn run_windows_subscription(_inner: Arc<MonitorInner>) {}

/// 生产订阅入口：Linux 启动 `ip -o monitor`；Windows 走 2 s 轮询
/// （不用阻塞且不可取消的 `NotifyAddrChange`）；其它平台直接保持轮询。
async fn run_subscription(inner: Arc<MonitorInner>) {
    #[cfg(target_os = "linux")]
    {
        run_subscription_command(&inner, "ip", &["-o", "monitor", "address", "link"]).await;
        // 子进程若中途退出，此处再兜底一次回退标记（幂等）。
        inner.subscribed.store(false, Ordering::Relaxed);
    }
    #[cfg(target_os = "windows")]
    {
        run_windows_subscription(inner.clone()).await;
        inner.subscribed.store(false, Ordering::Relaxed);
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        // 其它平台：不做内核事件订阅，保留空轮询。
        inner.subscribed.store(false, Ordering::Relaxed);
    }
}

/// OS 网络变化监听器（P2.7：**事件订阅优先 + 轮询回退**）。
///
/// - Linux：构造时若有 tokio 运行时，自动起 `ip -o monitor address link` 订阅；
///   订阅失败 / 进程退出自动回退 2s 轮询采样。
/// - Windows / 无运行时（确定性单测）：保持既有 `netsh` 轮询回退。
#[derive(Clone, Default)]
pub struct OsNetworkMonitor {
    inner: Arc<MonitorInner>,
}

impl OsNetworkMonitor {
    pub fn new() -> Self {
        let monitor = Self::default();
        // 仅当运行在 tokio 运行时内才启动订阅：确定性 `#[test]`（无运行时）
        // 保持轮询回退，避免 "there is no reactor running" panic。
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let inner = monitor.inner.clone();
            handle.spawn(async move { run_subscription(inner).await });
        }
        monitor
    }

    /// 以注入快照构造（测试 / 预置基线用；**不启动订阅**，保证确定性）。
    pub fn with_snapshot(snapshot: NetworkSnapshot) -> Self {
        Self {
            inner: Arc::new(MonitorInner {
                last: Mutex::new(Some(snapshot)),
                ..Default::default()
            }),
        }
    }

    /// 当前是否处于事件订阅模式（`false` = 轮询回退）。
    pub fn is_subscribed(&self) -> bool {
        self.inner.subscribed.load(Ordering::Relaxed)
    }

    /// 切换订阅模式（生产由订阅任务内部设置；单测用于注入事件模式 / 回退路径）。
    pub fn set_subscription_mode(&self, active: bool) {
        self.inner.subscribed.store(active, Ordering::Relaxed);
    }

    /// 投递一个订阅事件（带去重）；供订阅任务与确定性单测使用。
    pub fn push_event(&self, event: NetworkEvent) {
        self.inner.push_event(event);
    }

    /// 取出自上次 poll 以来累积的事件（并重置去重窗口）。
    pub fn drain_events(&self) -> Vec<NetworkEvent> {
        self.inner.drain_events()
    }

    /// P2.9：喂入一行 `ip -o monitor` 输出（**按跃迁语义**产出事件）。
    ///
    /// 供订阅任务与确定性单测使用：第一次 `state UP` 产生 `InterfaceUp`，
    /// 之后同接口的重复 `state UP`（carrier 抖动 / 启动快照）**不产生事件**。
    pub fn feed_monitor_line(&self, line: &str) {
        self.inner.claim_line(line);
    }

    /// P2.9：播种「已知 UP 接口集合」（订阅启动时吸收启动快照；单测用于复现该场景）。
    pub fn seed_known_up(&self, up: BTreeSet<String>) {
        self.inner.seed_known_up(up);
    }

    /// 标记订阅失败 / 进程退出，切回轮询模式（异常路径与单测共用）。
    pub fn fallback_to_polling(&self) {
        self.inner.subscribed.store(false, Ordering::Relaxed);
    }

    /// 可注入的订阅入口：以指定命令启动订阅，用于确定性验证
    /// 「启动失败 / 进程退出 → 自动回退轮询」。生产走 `new()` 的 Linux 分支。
    pub async fn subscribe_with(&self, program: &str, args: &[&str]) {
        run_subscription_command(&self.inner, program, args).await;
    }

    /// 从文本采样结果构造快照（Linux）。抽离出来便于离线解析单测。
    pub fn snapshot_from_linux(addr_text: &str, link_text: &str) -> NetworkSnapshot {
        NetworkSnapshot {
            addresses: parse_linux_addrs(addr_text),
            up: parse_linux_links(link_text),
        }
    }

    /// 采样当前 OS 网络状态。
    ///
    /// Windows 走 `GetAdaptersAddresses`（与 `host_network_snapshot()` 同源），因此
    /// 快照里带地址；只有该调用一个接口都取不到时才退回 `netsh` 链路表。
    pub fn sample() -> NetworkSnapshot {
        #[cfg(target_os = "linux")]
        {
            let addr_out = Command::new("ip").args(["-o", "addr", "show"]).output();
            let link_out = Command::new("ip").args(["-o", "link", "show"]).output();
            let addr_text = addr_out
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            let link_text = link_out
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            Self::snapshot_from_linux(&addr_text, &link_text)
        }

        #[cfg(target_os = "windows")]
        {
            // P2.7：必须带地址。只采链路上下线时，地址变更的通知虽然到了，
            // `diff()` 却只能看到空的 addresses，事件永远推导不出来（真机复现：
            // 加/删一个地址后节点日志无任何「检测到网络变化」）。
            let snapshot = crate::doctor::windows_network_snapshot();
            if !snapshot.addresses.is_empty() || !snapshot.up.is_empty() {
                return snapshot;
            }
            // 极端兜底：`GetAdaptersAddresses` 一个接口都没给出时退回 `netsh`，
            // 至少还能看链路上下线（地址集为空，地址变更仍无法判定）。
            let out = Command::new("netsh")
                .args(["interface", "show", "interface"])
                .output();
            let text = out
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            NetworkSnapshot {
                addresses: BTreeMap::new(),
                up: parse_windows_links(&text),
            }
        }

        #[cfg(target_os = "macos")]
        {
            let out = Command::new("/sbin/ifconfig")
                .output()
                .or_else(|_| Command::new("ifconfig").output());
            let text = out
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            parse_macos_ifconfig(&text)
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            NetworkSnapshot::default()
        }
    }

    /// 用指定快照推进并产出事件（可注入，`poll()` 的真实采样入口）。
    ///
    /// 首次 poll 只建立基线、不产生事件，避免启动时把所有接口误报为「刚上线」。
    pub fn poll_with(&self, current: NetworkSnapshot) -> Vec<NetworkEvent> {
        let mut last = self.inner.last.lock().unwrap_or_else(|e| e.into_inner());
        match last.as_ref() {
            None => {
                *last = Some(current);
                Vec::new()
            }
            Some(previous) => {
                let events = diff(previous, &current);
                *last = Some(current);
                events
            }
        }
    }
}

#[cfg(all(test, windows))]
mod windows_sample_tests {
    use super::*;

    /// P2.7 真机缺口：快照只有链路上下线时，地址变更也推导不出事件。
    #[test]
    fn sample_reports_addresses_so_addr_changes_can_be_diffed() {
        let snap = OsNetworkMonitor::sample();
        assert!(
            !snap.addresses.is_empty(),
            "Windows 快照没有任何地址：地址变更永远 diff 不出来（P2.7）"
        );
        assert!(
            snap.addresses
                .values()
                .flatten()
                .any(|a| a.starts_with("127.")),
            "回环地址缺失，地址枚举可疑：{:?}",
            snap.addresses
        );
    }
}

impl NetworkMonitor for OsNetworkMonitor {
    fn poll(&self) -> Vec<NetworkEvent> {
        if self.is_subscribed() {
            // 事件订阅模式：直接取出内核事件（零快照 diff、零子进程采样）。
            self.drain_events()
        } else {
            // 回退：既有 2s 轮询式 OS 状态采样（Windows / 订阅失败 / 进程退出）。
            self.poll_with(Self::sample())
        }
    }
}

#[cfg(test)]
mod macos_ifconfig_tests {
    use super::*;

    #[test]
    fn parses_macos_ifconfig_active_v4_v6_and_skips_deprecated_and_inactive() {
        let sample = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::18a0:4512:a2a9:5649%en0 prefixlen 64 secured scopeid 0x4
\tinet 192.168.77.139 netmask 0xffffff00 broadcast 192.168.77.255
\tinet6 240e:390:369d:31c0:89c:293f:79e9:743d prefixlen 64 autoconf secured
\tinet6 240e:390:369d:31c0::old prefixlen 64 deprecated autoconf
\tinet6 240e:390:369d:31c0::dad prefixlen 64 tentative
\tstatus: active
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.50.10 netmask 0xffffff00
\tstatus: inactive
utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 10.66.0.3 --> 10.66.0.3 netmask 0xffff0000
";
        let snap = parse_macos_ifconfig(sample);
        assert!(snap.up.contains("en0"));
        assert!(snap.up.contains("lo0"));
        assert!(snap.up.contains("utun5"));
        assert!(
            !snap.up.contains("en1"),
            "status: inactive 的接口应从 up 中剔除"
        );

        let en0 = snap.addresses.get("en0").expect("en0 addresses");
        assert!(en0.contains(&"192.168.77.139/24".to_string()));
        assert!(en0.contains(&"240e:390:369d:31c0:89c:293f:79e9:743d/64".to_string()));
        assert!(en0.contains(&"fe80::18a0:4512:a2a9:5649/64".to_string()));
        assert!(
            !en0.iter()
                .any(|a| a.contains("::old") || a.contains("::dad")),
            "deprecated/tentative 地址不得收入：{en0:?}"
        );

        // 与 reachable_interface_ips 联测：只选出 en0 的有效公网 IPv6 与私网 IPv4，过滤 utun5 / lo0 / fe80 / en1。
        let reachable = reachable_interface_ips(&snap, "utun5", []);
        assert_eq!(
            reachable,
            vec![
                "192.168.77.139".parse::<IpAddr>().unwrap(),
                "240e:390:369d:31c0:89c:293f:79e9:743d"
                    .parse::<IpAddr>()
                    .unwrap(),
            ]
        );
    }
}
