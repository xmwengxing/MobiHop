//! Windows 平台：物理网卡枚举（MAC / IPv4 / 前缀 / 网关）与 WoL 能力只读探测。
//!
//! 安全纪律：
//! - 只读命令（`Get-NetAdapter*` / `powercfg` / 注册表读取），**不自动修改**任何网卡或电源设置；
//! - PowerShell 使用固定脚本，网卡名通过环境变量 `MOBIHOP_WOL_ADAPTER` 传入，不拼接用户输入；
//! - `CREATE_NO_WINDOW`，超时 10 秒并结束子进程。

use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mhop_rpc::wol::{WolCheck, WolCheckState, WolOverall};

use super::{LocalInterface, RawProbe, WolPlatform};

#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// 固定探测脚本（只读；网卡名经环境变量传入）。
const PROBE_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$name = $env:MOBIHOP_WOL_ADAPTER
$pm = Get-NetAdapterPowerManagement -Name $name | Select-Object -First 1
$adv = @(Get-NetAdapterAdvancedProperty -Name $name | Where-Object { $_.DisplayName -match 'Wake|唤醒|Magic|PME|Shutdown' -or $_.RegistryKeyword -match 'Wake|PME|Magic' } | Select-Object DisplayName, DisplayValue, RegistryKeyword)
$armed = @(powercfg /devicequery wake_armed)
$prog = @(powercfg /devicequery wake_programmable)
$sleep = @(powercfg /a)
$hib = $null
try { $hib = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -ErrorAction Stop).HiberbootEnabled } catch { $hib = $null }
$phys = @(Get-NetAdapter -Physical | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MacAddress)
[pscustomobject]@{
  adapter = $name
  powerManagement = $pm
  advanced = $adv
  wakeArmed = $armed
  wakeProgrammable = $prog
  sleepStates = $sleep
  hibernateBoot = $hib
  physical = $phys
} | ConvertTo-Json -Depth 6 -Compress
"#;

/// 系统平台实现（Windows）。
pub struct WindowsPlatform;

impl WolPlatform for WindowsPlatform {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn can_probe(&self) -> bool {
        true
    }

    fn interfaces(&self) -> Result<Vec<LocalInterface>, String> {
        enumerate_windows_interfaces()
    }

    fn probe(&self, interface: &LocalInterface) -> RawProbe {
        probe_windows_interface(&interface.name)
    }
}

/// 枚举物理网卡（跳过 loopback / TUN / 虚拟网卡）。
pub fn enumerate_windows_interfaces() -> Result<Vec<LocalInterface>, String> {
    let raw = adapters()?;
    let mut out = Vec::new();
    for item in raw {
        if !item.usable() {
            continue;
        }
        let wired = item.if_type == 6;
        let kind = if wired { "ethernet" } else { "wifi" };
        let id = format!("{kind}-{}", item.mac.replace(':', "").to_ascii_lowercase());
        out.push(LocalInterface {
            id,
            name: item.name,
            mac: item.mac,
            ipv4: item.ipv4,
            prefix: item.prefix,
            up: item.up,
            wired,
            gateway: item.gateway,
        });
    }
    // 稳定排序：有线优先、UP 优先、有网关优先、名称字典序。
    out.sort_by(|a, b| {
        (!a.wired)
            .cmp(&(!b.wired))
            .then((!a.up).cmp(&!b.up))
            .then((!a.gateway).cmp(&!b.gateway))
            .then(a.name.cmp(&b.name))
    });
    Ok(out)
}

#[derive(Debug, Clone, Default)]
struct RawAdapter {
    name: String,
    description: String,
    mac: String,
    ipv4: Option<Ipv4Addr>,
    prefix: u8,
    up: bool,
    if_type: u32,
    gateway: bool,
}

impl RawAdapter {
    fn usable(&self) -> bool {
        if self.mac.is_empty() || self.name.is_empty() {
            return false;
        }
        if self.if_type != 6 && self.if_type != 71 {
            return false;
        }
        let hay = format!("{} {}", self.name, self.description).to_ascii_lowercase();
        const VIRTUAL_KEYWORDS: &[&str] = &[
            "wintun",
            "mobihop",
            "tap-",
            "vether",
            "hyper-v",
            "vmware",
            "virtual",
            "loopback",
            "bluetooth",
            "tailscale",
            "zerotier",
            "npcap",
            "pseudo",
            "teredo",
            "isatap",
            "wan miniport",
            "docker",
            "wsl",
            "vpn",
            "tunnel",
        ];
        if VIRTUAL_KEYWORDS.iter().any(|k| hay.contains(k)) {
            return false;
        }
        // 组播位 / 全零 MAC 一律不当作可唤醒网卡。
        super::normalize_mac(&self.mac).is_ok()
    }
}

fn adapters() -> Result<Vec<RawAdapter>, String> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_UNSPEC};

    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<MaybeUninit<IP_ADAPTER_ADDRESSES_LH>> = Vec::new();
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    loop {
        buffer.resize_with(
            (size as usize).div_ceil(std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>()),
            MaybeUninit::zeroed,
        );
        // SAFETY: buffer 按 size 分配，长度足够；GetAdaptersAddresses 写出实际需要的 size。
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if rc == NO_ERROR {
            break;
        }
        if rc == 111 {
            continue;
        }
        return Err(format!("GetAdaptersAddresses 失败（错误码 {rc}）"));
    }

    let mut out = Vec::new();
    let mut cursor = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cursor.is_null() {
        // SAFETY: cursor 指向内核填充的有效链表节点。
        let adapter = unsafe { &*cursor };
        let name = unsafe { wide_to_string(adapter.FriendlyName) };
        let description = unsafe { wide_to_string(adapter.Description) };
        let mut mac_bytes = Vec::new();
        {
            // windows-sys 0.59：PhysicalAddress 为定长 8 字节数组，长度由 PhysicalAddressLength 给出。
            let len = (adapter.PhysicalAddressLength as usize).min(adapter.PhysicalAddress.len());
            mac_bytes.extend_from_slice(&adapter.PhysicalAddress[..len]);
        }
        let mac = if mac_bytes.len() == 6 {
            mac_bytes
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":")
        } else {
            String::new()
        };

        let mut ipv4: Option<Ipv4Addr> = None;
        let mut prefix: u8 = 0;
        let mut unicast = adapter.FirstUnicastAddress;
        while !unicast.is_null() {
            // SAFETY: 内核填充的单链表节点。
            let item = unsafe { &*unicast };
            if item.DadState == IpDadStatePreferred && ipv4.is_none() {
                if let Some(IpAddr::V4(ip)) = unsafe { sockaddr_ip(item.Address) } {
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                        ipv4 = Some(ip);
                        prefix = item.OnLinkPrefixLength.min(32);
                    }
                }
            }
            unicast = item.Next;
        }

        let mut gateway = false;
        let mut gw = adapter.FirstGatewayAddress;
        while !gw.is_null() {
            // SAFETY: 内核填充的单链表节点。
            let item = unsafe { &*gw };
            if let Some(IpAddr::V4(ip)) = unsafe { sockaddr_ip(item.Address) } {
                if !ip.is_unspecified() {
                    gateway = true;
                }
            }
            gw = item.Next;
        }

        out.push(RawAdapter {
            name,
            description,
            mac,
            ipv4,
            prefix,
            // IF_OPER_STATUS: 1 = IfOperStatusUp
            up: adapter.OperStatus == 1,
            if_type: adapter.IfType,
            gateway,
        });
        cursor = adapter.Next;
    }
    Ok(out)
}

unsafe fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: NUL 结尾 UTF-16 串。
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

unsafe fn sockaddr_ip(address: SOCKET_ADDRESS) -> Option<IpAddr> {
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if address.lpSockaddr.is_null() || len < std::mem::size_of::<u16>() {
        return None;
    }
    // SAFETY: 已检查最小长度与地址族。
    let family = unsafe { (*address.lpSockaddr).sa_family };
    match family {
        AF_INET if len >= std::mem::size_of::<SOCKADDR_IN>() => {
            let sin = unsafe { &*(address.lpSockaddr.cast::<SOCKADDR_IN>()) };
            let raw = unsafe { sin.sin_addr.S_un.S_addr };
            Some(Ipv4Addr::from(u32::from_be(raw)).into())
        }
        _ => None,
    }
}

/// 通过只读 PowerShell / powercfg / 注册表探测指定网卡的 WoL 能力。
pub fn probe_windows_interface(adapter_name: &str) -> RawProbe {
    match run_probe_script(adapter_name) {
        Ok(output) => parse_probe_json(&output, adapter_name),
        Err(err) => RawProbe {
            magic_packet: WolCheck::unknown(format!("探测命令执行失败：{err}")),
            wake_armed: WolCheck::unknown("探测命令执行失败，无法确认是否允许唤醒"),
            fast_startup_disabled: WolCheck::unknown("探测命令执行失败，无法确认快速启动状态"),
            overall: WolOverall::Unknown,
            sleep_states: Vec::new(),
            notes: vec![format!("探测命令执行失败（{err}）；未确认项不得当作通过")],
        },
    }
}

fn run_probe_script(adapter_name: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", PROBE_SCRIPT])
        .env("MOBIHOP_WOL_ADAPTER", adapter_name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动 powershell.exe：{e}"))?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() > PROBE_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("探测超时（10 秒）".into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("等待探测进程失败：{e}"));
            }
        }
    };
    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        use std::io::Read;
        let _ = pipe.read_to_string(&mut stdout);
    }
    if !status.success() && stdout.trim().is_empty() {
        return Err(format!("PowerShell 退出码 {status}"));
    }
    if stdout.trim().is_empty() {
        return Err("探测输出为空".into());
    }
    Ok(stdout)
}

fn value_as_list(value: Option<&serde_json::Value>) -> Vec<String> {
    match value {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .collect(),
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_string()]
            }
        }
        _ => Vec::new(),
    }
}

fn contains_name(list: &[String], name: &str) -> bool {
    list.iter()
        .any(|item| item.trim().eq_ignore_ascii_case(name.trim()))
}

fn parse_enabled_word(raw: &str) -> Option<WolCheckState> {
    let v = raw.trim().to_ascii_lowercase();
    if matches!(
        v.as_str(),
        "enabled" | "enable" | "启用" | "已启用" | "1" | "true"
    ) {
        Some(WolCheckState::Enabled)
    } else if matches!(
        v.as_str(),
        "disabled" | "disable" | "禁用" | "已禁用" | "0" | "false"
    ) {
        Some(WolCheckState::Disabled)
    } else {
        None
    }
}

/// 解析探测脚本输出的 JSON（纯函数，供 fixture 单测覆盖中英文 / 缺字段 / 命令失败）。
pub fn parse_probe_json(output: &str, adapter_name: &str) -> RawProbe {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(output.trim()) else {
        return RawProbe {
            magic_packet: WolCheck::unknown("探测输出不是合法 JSON，无法确认"),
            wake_armed: WolCheck::unknown("探测输出无法解析"),
            fast_startup_disabled: WolCheck::unknown("探测输出无法解析"),
            overall: WolOverall::Unknown,
            sleep_states: Vec::new(),
            notes: vec!["探测输出无法解析；未确认项不得当作通过".into()],
        };
    };
    if !root.is_object() {
        return RawProbe {
            magic_packet: WolCheck::unknown("探测输出格式不符合预期"),
            wake_armed: WolCheck::unknown("探测输出格式不符合预期"),
            fast_startup_disabled: WolCheck::unknown("探测输出格式不符合预期"),
            overall: WolOverall::Unknown,
            sleep_states: Vec::new(),
            notes: vec!["探测输出格式不符合预期；未确认项不得当作通过".into()],
        };
    }
    let mut notes = Vec::new();

    // 1) 魔术包唤醒：优先高级属性，其次电源管理对象。
    let mut magic: Option<(WolCheckState, String)> = None;
    if let Some(items) = root.get("advanced").and_then(|v| v.as_array()) {
        for item in items {
            let keyword = item
                .get("RegistryKeyword")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let display = item
                .get("DisplayName")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let value = item
                .get("DisplayValue")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let kw = keyword.to_ascii_lowercase();
            let is_magic = kw.contains("wakeonmagicpacket")
                || kw == "wakeonmagic"
                || display.to_ascii_lowercase().contains("magic packet")
                || display.contains("魔术包");
            if !is_magic {
                continue;
            }
            if let Some(state) = parse_enabled_word(value) {
                magic = Some((state, format!("高级属性「{display}」= {value}")));
                break;
            }
        }
    }
    if magic.is_none() {
        if let Some(pm) = root.get("powerManagement") {
            if let Some(raw) = pm.get("WakeOnMagicPacket").and_then(|v| v.as_str()) {
                if let Some(state) = parse_enabled_word(raw) {
                    magic = Some((state, format!("电源管理 WakeOnMagicPacket = {raw}")));
                }
            }
        }
    }
    let magic_packet = match magic {
        Some((state, detail)) => WolCheck::new(state, detail),
        None => WolCheck::unknown("未找到「魔术包唤醒」属性（驱动可能不支持或属性名不同）"),
    };

    // 2) 是否允许唤醒（powercfg /devicequery wake_armed）。
    let armed = value_as_list(root.get("wakeArmed"));
    let programmable = value_as_list(root.get("wakeProgrammable"));
    let wake_armed = if contains_name(&armed, adapter_name) {
        WolCheck::new(WolCheckState::Enabled, "已列入 powercfg wake_armed")
    } else if contains_name(&programmable, adapter_name) {
        WolCheck::new(
            WolCheckState::Disabled,
            "网卡支持唤醒但未启用（未列入 wake_armed）",
        )
    } else {
        WolCheck::new(
            WolCheckState::Disabled,
            "未列入 powercfg wake_armed（可能不支持或未允许此设备唤醒计算机）",
        )
    };

    // 3) 快速启动（HiberbootEnabled：0 = 已关闭）。
    let fast_startup_disabled = match root.get("hibernateBoot") {
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(0) => WolCheck::new(
                WolCheckState::Enabled,
                "HiberbootEnabled = 0（快速启动已关闭）",
            ),
            Some(1) => WolCheck::new(
                WolCheckState::Disabled,
                "HiberbootEnabled = 1（快速启动已开启）",
            ),
            _ => WolCheck::unknown("HiberbootEnabled 取值无法识别"),
        },
        Some(serde_json::Value::Bool(false)) => WolCheck::new(
            WolCheckState::Enabled,
            "HiberbootEnabled = 0（快速启动已关闭）",
        ),
        Some(serde_json::Value::Bool(true)) => WolCheck::new(
            WolCheckState::Disabled,
            "HiberbootEnabled = 1（快速启动已开启）",
        ),
        Some(serde_json::Value::String(s)) => match s.trim() {
            "0" => WolCheck::new(
                WolCheckState::Enabled,
                "HiberbootEnabled = 0（快速启动已关闭）",
            ),
            "1" => WolCheck::new(
                WolCheckState::Disabled,
                "HiberbootEnabled = 1（快速启动已开启）",
            ),
            _ => WolCheck::unknown("HiberbootEnabled 取值无法识别"),
        },
        _ => WolCheck::unknown("未读取到 HiberbootEnabled（权限不足或注册表项缺失）"),
    };

    // 物理网卡列表校验（若脚本返回了 physical 且不包含该网卡，则标记不支持）。
    let physical_names: Vec<String> = root
        .get("physical")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("Name")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let adapter_missing =
        !physical_names.is_empty() && !contains_name(&physical_names, adapter_name);
    if adapter_missing {
        notes.push(format!(
            "Get-NetAdapter -Physical 未列出网卡「{adapter_name}」（可能是虚拟网卡或名称不一致）"
        ));
    }

    let sleep_states = value_as_list(root.get("sleepStates"));

    let states = [
        magic_packet.state,
        wake_armed.state,
        fast_startup_disabled.state,
    ];
    let overall = if adapter_missing || states.contains(&WolCheckState::Unsupported) {
        WolOverall::Unsupported
    } else if states.iter().all(|s| *s == WolCheckState::Enabled) {
        WolOverall::Ready
    } else if states.contains(&WolCheckState::Disabled) {
        WolOverall::NeedsAttention
    } else {
        WolOverall::Unknown
    };

    RawProbe {
        magic_packet,
        wake_armed,
        fast_startup_disabled,
        overall,
        sleep_states,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_english_ready_fixture() {
        let json = r#"{
          "adapter": "Ethernet",
          "powerManagement": {"WakeOnMagicPacket": "Enabled"},
          "advanced": [
            {"DisplayName": "Wake on Magic Packet", "DisplayValue": "Enabled", "RegistryKeyword": "*WakeOnMagicPacket"}
          ],
          "wakeArmed": ["Ethernet", "HID Keyboard Device"],
          "wakeProgrammable": ["Ethernet", "Wake on LAN"],
          "sleepStates": ["The following sleep states are available on this system:", "Standby (S3)"],
          "hibernateBoot": 0,
          "physical": [{"Name": "Ethernet", "InterfaceDescription": "Intel(R) Ethernet", "Status": "Up"}]
        }"#;
        let probe = parse_probe_json(json, "Ethernet");
        assert_eq!(probe.magic_packet.state, WolCheckState::Enabled);
        assert_eq!(probe.wake_armed.state, WolCheckState::Enabled);
        assert_eq!(probe.fast_startup_disabled.state, WolCheckState::Enabled);
        assert_eq!(probe.overall, WolOverall::Ready);
        assert!(probe.sleep_states.iter().any(|s| s.contains("S3")));
    }

    #[test]
    fn parse_chinese_fixture_with_disabled_items() {
        let json = r#"{
          "adapter": "以太网",
          "powerManagement": {"WakeOnMagicPacket": "Disabled"},
          "advanced": [
            {"DisplayName": "关机 网络唤醒", "DisplayValue": "已禁用", "RegistryKeyword": "*WakeOnMagicPacket"}
          ],
          "wakeArmed": "HID Keyboard Device",
          "wakeProgrammable": ["以太网"],
          "sleepStates": "待机 (S3)",
          "hibernateBoot": 1,
          "physical": [{"Name": "以太网", "InterfaceDescription": "Realtek PCIe GbE", "Status": "Up"}]
        }"#;
        let probe = parse_probe_json(json, "以太网");
        assert_eq!(probe.magic_packet.state, WolCheckState::Disabled);
        assert_eq!(probe.wake_armed.state, WolCheckState::Disabled);
        assert_eq!(probe.fast_startup_disabled.state, WolCheckState::Disabled);
        assert_eq!(probe.overall, WolOverall::NeedsAttention);
    }

    #[test]
    fn parse_missing_fields_is_unknown_not_pass() {
        let probe = parse_probe_json(r#"{"adapter":"以太网"}"#, "以太网");
        assert_eq!(probe.magic_packet.state, WolCheckState::Unknown);
        assert_eq!(probe.fast_startup_disabled.state, WolCheckState::Unknown);
        // wake_armed 为空列表视为未列入 -> disabled；但只要存在 unknown 就绝不能是 ready。
        assert_ne!(probe.overall, WolOverall::Ready);
        assert_eq!(probe.overall, WolOverall::NeedsAttention);
    }

    #[test]
    fn parse_only_unknown_stays_unknown() {
        let json = r#"{"adapter":"以太网","wakeArmed":["以太网"],"hibernateBoot":null,"advanced":[],"physical":[]}"#;
        let probe = parse_probe_json(json, "以太网");
        assert_eq!(probe.magic_packet.state, WolCheckState::Unknown);
        assert_eq!(probe.fast_startup_disabled.state, WolCheckState::Unknown);
        assert_eq!(probe.wake_armed.state, WolCheckState::Enabled);
        assert_eq!(probe.overall, WolOverall::Unknown, "unknown 不得算通过");
    }

    #[test]
    fn parse_invalid_output_is_unknown() {
        let probe = parse_probe_json("not-json", "以太网");
        assert_eq!(probe.overall, WolOverall::Unknown);
        assert_eq!(probe.magic_packet.state, WolCheckState::Unknown);
    }

    #[test]
    fn parse_missing_adapter_marks_unsupported() {
        let json = r#"{
          "adapter": "Ghost",
          "advanced": [{"DisplayName":"Wake on Magic Packet","DisplayValue":"Enabled","RegistryKeyword":"*WakeOnMagicPacket"}],
          "wakeArmed": ["Ghost"], "hibernateBoot": 0,
          "physical": [{"Name": "Ethernet"}]
        }"#;
        let probe = parse_probe_json(json, "Ghost");
        assert_eq!(probe.overall, WolOverall::Unsupported);
    }
}
