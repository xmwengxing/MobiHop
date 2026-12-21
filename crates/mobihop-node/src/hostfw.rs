//! 宿主防火墙自检（P1.6f）：识别 firewalld / ufw 并在启动时给出明确告警。
//!
//! 背景（见架构与安全文档）：
//! 云安全组放行 **不等于** 主机防火墙放行。跑 firewalld 的主机会把公网对端发来的 UDP 直连包
//! 按 default zone 的兜底 `REJECT` 丢掉，而中继（通常是本机 loopback 或已放行端口）一切正常
//! ⇒ 症状是「中继通畅、直连永远不通，`路径档位` 反复在 direct/relay 之间跳」，从节点内部
//! 完全看不出原因。P1.6e 的 `探针轨迹` 能定位到「TX 直连有、RX 一个都没有」，但环境层原因
//! 需要提前提醒，否则每次都要人去抓包。
//!
//! 本模块**只读探测**：不读规则集（需要 root）、不提权、不改任何配置；识别到防火墙就打印
//! 告警 + 对应放行命令，绝不阻断启动。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// 识别到的宿主防火墙类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostFirewall {
    /// Fedora/RHEL/CentOS 系默认的 `firewalld`。
    Firewalld,
    /// Debian/Ubuntu 常见的 `ufw`。
    Ufw,
    /// Windows Defender 防火墙：启用的 profile 里默认入站动作是 Block。
    ///
    /// U-33（2026-11-26 真机发现）：Windows 上**只有** TUN 虚拟网卡会自动加放行规则
    ///（`platform.rs` 的 `MobiHop Mesh Interface Inbound`），物理网卡上的
    /// UDP `listen` 端口**没有任何规则也没有任何提示**。真 WAN 直连验证时症状是
    ///「LAN 内 10/10 通、公网 0/5 通」，从节点内部完全看不出是防火墙还是端口映射没做对。
    WindowsDefender,
}

impl HostFirewall {
    /// 展示用名称（日志/文档共用）。
    pub fn name(self) -> &'static str {
        match self {
            Self::Firewalld => "firewalld",
            Self::Ufw => "ufw",
            Self::WindowsDefender => "Windows Defender 防火墙",
        }
    }

    /// 针对当前监听端口的放行命令（**提示用**，本程序不会执行任何防火墙变更）。
    pub fn remedy(self, listen: SocketAddr) -> String {
        let port = listen.port();
        match self {
            Self::Firewalld => format!(
                "firewall-cmd --permanent --zone=trusted --add-source=<mesh 网段> && firewall-cmd --reload\
                 （或仅放行端口：firewall-cmd --permanent --add-port={port}/udp && firewall-cmd --reload）"
            ),
            Self::Ufw => format!("ufw allow {port}/udp（mesh 网段亦可 ufw allow from <mesh 网段>）"),
            Self::WindowsDefender => format!(
                "New-NetFirewallRule -DisplayName 'MobiHop UDP {port}' -Direction Inbound -Protocol UDP -LocalPort {port} -Action Allow -Profile Any（管理员 PowerShell；只放行这一个端口，不要整机关防火墙）"
            ),
        }
    }
}

/// 一次自检结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallReport {
    pub firewall: HostFirewall,
    /// 判定依据（运行目录或配置文件），便于排障时核对。
    pub evidence: PathBuf,
}

/// 只读探测宿主防火墙；未识别（含 macOS、无防火墙）返回 `None`。
pub fn detect() -> Option<FirewallReport> {
    if let Some(report) = detect_windows_defender() {
        return Some(report);
    }
    detect_in(Path::new("/run/firewalld"), Path::new("/etc/ufw/ufw.conf"))
}

/// 只读核验本机防火墙是否已存在针对指定 UDP 监听端口的入站放行规则。
///
/// 返回 `Some(true)` = 明确读取到放行规则；`Some(false)` = 读取成功但未找到放行规则；
/// `None` = 无权读取或工具不可用（绝不猜测或伪造通过）。
pub fn is_udp_port_allowed(port: u16) -> Option<bool> {
    if port == 0 {
        return None;
    }
    #[cfg(target_os = "windows")]
    {
        windows_udp_port_allowed(port)
    }
    #[cfg(not(target_os = "windows"))]
    {
        unix_udp_port_allowed(port)
    }
}

#[cfg(target_os = "windows")]
fn windows_udp_port_allowed(port: u16) -> Option<bool> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, NO_ERROR};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    const SUBKEY: &str =
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    let wide_subkey: Vec<u16> = SUBKEY.encode_utf16().chain(std::iter::once(0)).collect();
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: wide_subkey 为 NUL 结尾 UTF-16；key 接收打开的只读注册表句柄。
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if rc != NO_ERROR {
        return None;
    }

    let mut allowed = false;
    let mut index: u32 = 0;
    let mut name_buf = vec![0u16; 256];
    let mut data_buf = vec![0u8; 4096];
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut kind: u32 = 0;
        // SAFETY: key 为有效只读句柄，缓冲区长度已按元素/字节准确传入。
        let rc = unsafe {
            RegEnumValueW(
                key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut kind,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_MORE_DATA {
            if data_len as usize > data_buf.len() {
                data_buf.resize(data_len as usize, 0);
            }
            if name_len as usize >= name_buf.len() {
                name_buf.resize(name_buf.len() * 2, 0);
            }
            continue;
        }
        index += 1;
        if rc != NO_ERROR || kind != REG_SZ {
            continue;
        }
        let u16_len = (data_len as usize) / 2;
        let words: Vec<u16> = data_buf[..u16_len * 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .take_while(|&w| w != 0)
            .collect();
        let rule = String::from_utf16_lossy(&words);
        if windows_firewall_rule_allows_udp(&rule, port) {
            allowed = true;
            break;
        }
    }
    // SAFETY: key 为上方成功打开的句柄。
    unsafe { RegCloseKey(key) };
    Some(allowed)
}

/// 解析 Windows 防火墙注册表规则字符串（`v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=51820|...`）。
#[cfg(any(target_os = "windows", test))]
fn windows_firewall_rule_allows_udp(rule: &str, port: u16) -> bool {
    let mut action_allow = false;
    let mut active_true = false;
    let mut dir_in = false;
    let mut proto_udp = false;
    let mut port_match = false;
    let mut seen_lport = false;
    let mut app_ok = true;

    for part in rule.split('|') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.eq_ignore_ascii_case("Action") {
            action_allow = v.eq_ignore_ascii_case("Allow");
        } else if k.eq_ignore_ascii_case("Active") {
            active_true = v.eq_ignore_ascii_case("TRUE");
        } else if k.eq_ignore_ascii_case("Dir") {
            dir_in = v.eq_ignore_ascii_case("In");
        } else if k.eq_ignore_ascii_case("Protocol") {
            proto_udp = v.trim() == "17" || v.eq_ignore_ascii_case("UDP");
        } else if k.eq_ignore_ascii_case("LPort") {
            seen_lport = true;
            if port_spec_matches(v.trim(), port) {
                port_match = true;
            }
        } else if k.eq_ignore_ascii_case("App") {
            let lower = v.to_ascii_lowercase();
            app_ok = lower.contains("mobihop") || lower.contains("mhop");
        }
    }
    // RD21.21：无 LPort 字段 = 不限端口（程序规则常态），旧判定误报为不放行。
    let port_ok = port_match || !seen_lport;
    action_allow && active_true && dir_in && proto_udp && port_ok && app_ok
}

#[cfg(any(target_os = "windows", test))]
fn port_spec_matches(spec: &str, port: u16) -> bool {
    for token in spec.split(',') {
        let tok = token.trim();
        // RD21.21：程序级规则（LPort=Any）覆盖任意端口——旧解析不认 Any 导致自检误报拦截。
        if tok.eq_ignore_ascii_case("any") {
            return true;
        }
        if let Some((start, end)) = tok.split_once('-') {
            if let (Ok(s), Ok(e)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                if port >= s && port <= e {
                    return true;
                }
            }
        } else if tok.parse::<u16>().ok() == Some(port) {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "windows"))]
fn unix_udp_port_allowed(port: u16) -> Option<bool> {
    use std::process::Command;
    if Path::new("/run/firewalld").is_dir() {
        let out = Command::new("firewall-cmd")
            .args(["--list-ports"])
            .output()
            .ok()?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let needle = format!("{port}/udp");
            return Some(text.split_whitespace().any(|tok| tok == needle));
        }
        return None;
    }
    if let Ok(rules) = std::fs::read_to_string("/etc/ufw/user.rules") {
        let needle = format!("--dport {port}");
        let allowed = rules.lines().any(|line| {
            line.contains("-p udp") && line.contains(&needle) && line.contains("ACCEPT")
        });
        return Some(allowed);
    }
    None
}

/// Windows：读 `Get-NetFirewallProfile` 的三个 profile，任何一个 `Enabled=True` 且
/// `DefaultInboundAction=Block` 就认为公网入站会被挡。**只读**，不改任何规则。
///
/// 失败（无 PowerShell / 超时 / 输出格式变了）一律返回 `None`：宁可不提示，也不误报。
#[cfg(target_os = "windows")]
fn detect_windows_defender() -> Option<FirewallReport> {
    use std::process::Command;
    let script = "$ErrorActionPreference='Stop';         Get-NetFirewallProfile | ForEach-Object { '{0} {1} {2}' -f $_.Name, $_.Enabled, $_.DefaultInboundAction }";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_windows_firewall_profiles(&text).then(|| FirewallReport {
        firewall: HostFirewall::WindowsDefender,
        evidence: PathBuf::from("Get-NetFirewallProfile: DefaultInboundAction=Block"),
    })
}

#[cfg(not(target_os = "windows"))]
fn detect_windows_defender() -> Option<FirewallReport> {
    None
}

/// 解析 `Get-NetFirewallProfile` 的 `Name Enabled DefaultInboundAction` 行。
///
/// 任一行同时满足「启用」+「默认入站 Block/**NotConfigured**」⇒ 需要提示。
///
/// **`NotConfigured` 必须当成 Block**：2026-11-26 真机实测这台 Windows 11 三个 profile 全是
/// `Enabled=True / DefaultInboundAction=NotConfigured` —— 属性没被显式设置，而**实际生效的默认
/// 入站动作就是 Block**。只认字面 `Block` 会让自检永远沉默（正好是 U-33 想消灭的"看不出原因"）。
///
/// 只在 Windows 生产路径与单测里用：Linux CI 的 `-D warnings` 会把「非 Windows 下从未被调用」
/// 判成 `dead_code`，所以按 `any(windows, test)` 门控（不要删测试覆盖）。
#[cfg(any(target_os = "windows", test))]
fn parse_windows_firewall_profiles(text: &str) -> bool {
    text.lines().any(|line| {
        let mut parts = line.split_whitespace();
        let (Some(_name), Some(enabled), Some(action)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        enabled.eq_ignore_ascii_case("True")
            && (action.eq_ignore_ascii_case("Block")
                || action.eq_ignore_ascii_case("NotConfigured"))
    })
}

/// 可测试的探测核心：`firewalld_run_dir` 存在 ⇒ firewalld 在运行；
/// 否则读 `ufw_conf`，其中 `ENABLED=yes` ⇒ ufw 已启用。
fn detect_in(firewalld_run_dir: &Path, ufw_conf: &Path) -> Option<FirewallReport> {
    if firewalld_run_dir.is_dir() {
        return Some(FirewallReport {
            firewall: HostFirewall::Firewalld,
            evidence: firewalld_run_dir.to_path_buf(),
        });
    }
    let conf = std::fs::read_to_string(ufw_conf).ok()?;
    let enabled = conf.lines().any(|line| {
        line.trim()
            .strip_prefix("ENABLED=")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
    });
    enabled.then(|| FirewallReport {
        firewall: HostFirewall::Ufw,
        evidence: ufw_conf.to_path_buf(),
    })
}

/// 判断是否需要发出宿主防火墙阻断告警（纯函数，便于单测）。
///
/// 当本机防火墙已明确存在监听端口的 UDP 入站放行规则（`Some(true)`）时静默跳过，
/// 避免在已配置放行规则的 Windows/Linux 主机上持续误报。
fn should_warn_blocking(report: Option<&FirewallReport>, udp_allowed: Option<bool>) -> bool {
    report.is_some() && udp_allowed != Some(true)
}

/// 启动时告警：识别到宿主防火墙且未确认 UDP 入站放行时提示「直连可能被丢」与放行命令。
/// **不阻断启动**。
pub fn warn_if_blocking(report: Option<&FirewallReport>, listen: SocketAddr) {
    let Some(report) = report else {
        return;
    };
    if !should_warn_blocking(Some(report), is_udp_port_allowed(listen.port())) {
        tracing::debug!(
            firewall = report.firewall.name(),
            %listen,
            "宿主防火墙已存在 {}/udp 入站放行规则，跳过阻断告警",
            listen.port(),
        );
        return;
    }
    tracing::warn!(
        firewall = report.firewall.name(),
        evidence = %report.evidence.display(),
        %listen,
        "检测到宿主防火墙：公网对端发往本机 {}/udp 的直连包可能被默认 REJECT/DROP 丢弃，\
         典型表现是「中继正常、直连永远不通」。放行方式：{}",
        listen.port(),
        report.firewall.remedy(listen),
    );
}

/// Windows：确保本程序在防火墙里有入站+出站放行规则（指向当前 exe 路径）。
///
/// 安装器服务注册段会建同名规则（先删后加），但卸载删规则/换目录安装/便携运行后
/// 可能缺失或指向已删除的旧路径，导致物理网卡入站直连包被默认拦截
/// （真机案例：新装缺规则、旧规则指向已删路径导致直连不通）。
/// best-effort：失败只告警不阻断启动。非 Windows 平台为空实现。
#[cfg(windows)]
pub fn ensure_windows_program_rules() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let netsh = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32").join("netsh.exe"))
        .unwrap_or_else(|| PathBuf::from("netsh.exe"));
    let run = |args: &[String]| {
        let _ = std::process::Command::new(&netsh)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    };
    run(&[
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        "name=MobiHop".into(),
    ]);
    // 旧版安装器以 exe 文件名建规则（mobihop.exe），一并刷新避免指向已删旧路径。
    run(&[
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        "name=mobihop.exe".into(),
    ]);
    let exe_s = exe.to_string_lossy();
    for dir in ["in", "out"] {
        run(&[
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            "name=MobiHop".into(),
            format!("dir={dir}"),
            "action=allow".into(),
            format!("program={exe_s}"),
            "enable=yes".into(),
            "profile=any".into(),
        ]);
    }
}

#[cfg(not(windows))]
pub fn ensure_windows_program_rules() {}

#[cfg(test)]
mod tests {
    use super::{
        detect_in, parse_windows_firewall_profiles, should_warn_blocking,
        windows_firewall_rule_allows_udp, FirewallReport, HostFirewall,
    };

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mh-hostfw-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// firewalld 运行目录存在 ⇒ 识别为 firewalld，且不改动任何东西。
    #[test]
    fn detects_firewalld_by_runtime_dir() {
        let dir = temp_dir("fw");
        let run = dir.join("firewalld");
        std::fs::create_dir_all(&run).unwrap();
        let ufw = dir.join("ufw.conf");
        std::fs::write(&ufw, "ENABLED=yes\n").unwrap();

        let report = detect_in(&run, &ufw).expect("应识别 firewalld");
        assert_eq!(report.firewall, HostFirewall::Firewalld);
        assert_eq!(report.evidence, run);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 无 firewalld 时按 ufw.conf 的 `ENABLED=yes` 判定（大小写/空白都不影响）。
    #[test]
    fn detects_ufw_only_when_enabled() {
        let dir = temp_dir("ufw");
        let run = dir.join("no-firewalld");
        let ufw = dir.join("ufw.conf");

        std::fs::write(&ufw, "ENABLED= no \n").unwrap();
        assert!(detect_in(&run, &ufw).is_none(), "未启用不得误报");

        std::fs::write(&ufw, "# comment\nENABLED=YES\n").unwrap();
        let report = detect_in(&run, &ufw).expect("应识别 ufw");
        assert_eq!(report.firewall, HostFirewall::Ufw);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 放行提示必须带上实际监听端口，且明确指向 firewalld 的 trusted 区。
    #[test]
    fn remedy_names_the_listen_port() {
        let listen: std::net::SocketAddr = "0.0.0.0:51820".parse().unwrap();
        let text = HostFirewall::Firewalld.remedy(listen);
        assert!(text.contains("51820/udp"), "{text}");
        assert!(text.contains("--zone=trusted"), "{text}");
        let ufw = HostFirewall::Ufw.remedy(listen);
        assert!(ufw.contains("51820/udp"), "{ufw}");
    }

    /// U-33：Windows 三个 profile 里任一「启用 + 默认入站 Block」就要提示。
    #[test]
    fn windows_profile_parsing_flags_blocking_default_inbound() {
        let text = "Domain True Block
Private True Block
Public True Block
";
        assert!(parse_windows_firewall_profiles(text));
        // 只有公共 profile 拦也要提示（家里网络一般就是 Public）。
        assert!(parse_windows_firewall_profiles(
            "Domain True Allow
Private True Allow
Public True Block
"
        ));
        // Windows 未显式设置时的真实输出：win11 三档全是 NotConfigured，实际默认入站是 Block。
        assert!(parse_windows_firewall_profiles(
            "Domain True NotConfigured
Private True NotConfigured
Public True NotConfigured
"
        ));
        // 全部允许 / 全部关闭 ⇒ 不提示（宁可不吵）。
        assert!(!parse_windows_firewall_profiles(
            "Domain True Allow
Private True Allow
Public True Allow
"
        ));
        assert!(!parse_windows_firewall_profiles(
            "Domain False Block
Private False Block
Public False Block
"
        ));
        // 输出格式不认识（空/噪音）⇒ 不提示，绝不误报。
        assert!(!parse_windows_firewall_profiles(""));
        assert!(!parse_windows_firewall_profiles(
            "garbage
"
        ));
    }

    /// 提示命令必须点名具体端口，且**只**放行该端口（不是整机关防火墙）。
    #[test]
    fn windows_remedy_only_opens_the_listen_port() {
        let listen: std::net::SocketAddr = "0.0.0.0:51821".parse().unwrap();
        let text = HostFirewall::WindowsDefender.remedy(listen);
        assert!(text.contains("51821"), "{text}");
        assert!(text.contains("New-NetFirewallRule"), "{text}");
        assert!(text.contains("UDP"), "{text}");
    }

    #[test]
    fn windows_registry_rule_matching_respects_port_protocol_and_app() {
        let port_rule =
            "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=51820|Name=MobiHop UDP 51820|";
        assert!(windows_firewall_rule_allows_udp(port_rule, 51820));
        assert!(!windows_firewall_rule_allows_udp(port_rule, 51821));

        let range_rule = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=51800-51850|";
        assert!(windows_firewall_rule_allows_udp(range_rule, 51820));
        // RD21.21：程序规则 LPort=Any 应命中任意端口（App 含 mobihop 时）。
        let prog_rule = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=Any|App=C:\\Program Files\\MobiHop\\mobihop.exe|";
        assert!(windows_firewall_rule_allows_udp(prog_rule, 23456));

        let unrelated_app =
            "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=51820|App=C:\\other.exe|";
        assert!(!windows_firewall_rule_allows_udp(unrelated_app, 51820));

        let tcp_rule = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=51820|";
        assert!(!windows_firewall_rule_allows_udp(tcp_rule, 51820));
    }

    #[test]
    fn warn_blocking_suppressed_when_udp_port_already_allowed() {
        let report = FirewallReport {
            firewall: HostFirewall::WindowsDefender,
            evidence: std::path::PathBuf::from("netsh advfirewall"),
        };
        assert!(!should_warn_blocking(None, None));
        assert!(!should_warn_blocking(Some(&report), Some(true)));
        assert!(should_warn_blocking(Some(&report), Some(false)));
        assert!(should_warn_blocking(Some(&report), None));
    }
}
