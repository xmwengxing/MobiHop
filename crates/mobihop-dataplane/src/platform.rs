//! 平台 IP 配置：经 OS 工具下发地址/路由/MTU（核心层不直接触平台 API）。
//!
//! - Linux：`ip`（iproute2），需 root / `CAP_NET_ADMIN`。
//! - Windows：`netsh`，需管理员。wintun 的 IP 赋值由 OS 工具完成（tappers 非 Windows 才提供 add_addr）。
//!
//! 这些是阻塞命令，调用方应在 `spawn_blocking` 中执行。

use std::net::Ipv4Addr;
use std::process::Command;

use ipnet::{IpNet, Ipv4Net};

use crate::error::DataPlaneError;

/// user-nat 物理 LAN 出口专用的策略路由表 id。
///
/// 固定值（而非随机）使 `kill -9` 后 reconcile 能按「表 id + 固定优先级」精确撤销
/// ip rule——**无需依赖已被销毁的 TUN 设备仍存在**。
pub const USER_NAT_ROUTE_TABLE: u32 = 51820;
/// user-nat 的 ip rule 优先级（与表 id 一起构成可精确删除的标识）。
pub const USER_NAT_RULE_PRIORITY: u32 = 1000;

/// Windows 虚拟网卡入站放行规则的**名称前缀**。
///
/// 新建的 TUN 默认落在 Public 网络，Windows 防火墙会拦掉第三方服务经隧道 IP
/// 的入站连接（ping 通但 TCP 超时）。这里按接口放行所有入站端口，只作用于
/// MobiHop 虚拟网卡，不影响物理网卡，也不需要为每个端口另建规则。
///
/// 实际规则名见 [`windows_firewall_rule_name`]：必须按接口区分，否则同一进程内
/// 第二个 TUN 创建规则时会删掉第一个 TUN 的规则（见该函数文档）。
#[cfg(any(target_os = "windows", test))]
pub const WINDOWS_TUN_FIREWALL_RULE: &str = "MobiHop Mesh Interface Inbound";

/// 每个 TUN 接口的独立防火墙规则名。
///
/// 配置脚本的语义是「先删除同名规则，再按当前接口新建」。多网络实例共用同一个
/// 显示名时，后启动实例会把先启动实例的规则删掉，前一个 TUN 静默失去入站放行。
/// 规则名带上**接口别名**后，每个实例只管理自己那一条。别名已由
/// [`exact_windows_interface_alias`] 限定为安全字符并作为环境变量传给脚本，
/// 不会产生 PowerShell 注入。
#[cfg(any(target_os = "windows", test))]
pub fn windows_firewall_rule_name(interface: &str) -> String {
    format!("{WINDOWS_TUN_FIREWALL_RULE} - {interface}")
}

#[cfg(any(target_os = "windows", test))]
const WINDOWS_TUN_FIREWALL_SCRIPT: &str = concat!(
    "$ErrorActionPreference='Stop'; $alias=$env:MOBIHOP_TUN_ALIAS; $rule=$env:MOBIHOP_TUN_RULE; ",
    "$rules=@(Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue); ",
    "if($rules.Count -eq 1){ $filter=$rules[0] | Get-NetFirewallInterfaceFilter; ",
    "$aliases=@($filter.InterfaceAlias); ",
    "if($aliases.Count -eq 1 -and $aliases[0] -eq $alias -and ",
    "$rules[0].Enabled -eq 'True' -and $rules[0].Action -eq 'Allow' -and ",
    "$rules[0].Direction -eq 'Inbound' -and $rules[0].Profile -eq 'Any'){ return } }; ",
    "if($rules.Count -gt 0){ $rules | Remove-NetFirewallRule }; ",
    "New-NetFirewallRule -DisplayName $rule ",
    "-Description 'Allow inbound traffic arriving through the MobiHop virtual mesh adapter' ",
    "-Direction Inbound -Action Allow -Enabled True -Profile Any -InterfaceAlias $alias | Out-Null"
);

/// Windows MTU 下发脚本（K5：仅 `Set-NetIPInterface -NlMtuBytes` 真正生效）。
///
/// 接口名是**数据**：经环境变量 `MOBIHOP_TUN_ALIAS` 注入，绝不内嵌进脚本文本；
/// MTU 是纯数字，同样走环境变量 —— 脚本本身为常量，无任何拼接点。
#[cfg(any(target_os = "windows", test))]
const WINDOWS_TUN_MTU_SCRIPT: &str = "Set-NetIPInterface -InterfaceAlias $env:MOBIHOP_TUN_ALIAS \
-AddressFamily IPv4 -NlMtuBytes $env:MOBIHOP_TUN_MTU -ErrorAction Stop";

/// MTU 读回结果（netsh `show subinterface` 输出解析）。
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, PartialEq, Eq)]
enum MtuReadback {
    /// 读回值与目标一致。
    Confirmed,
    /// 找到接口行但值不符。
    Mismatch { got: u32 },
    /// 找不到接口行或首列无法解析为 MTU —— 不可确认（必须明确告警，不许静默）。
    Unconfirmed,
}

/// 从 `netsh interface ipv4 show subinterface` 输出解析指定接口的 MTU 读回结果。
#[cfg(any(target_os = "windows", test))]
fn mtu_readback_status(text: &str, interface: &str, mtu: u16) -> MtuReadback {
    let line = match text.lines().find(|l| l.contains(interface)) {
        Some(line) => line,
        None => return MtuReadback::Unconfirmed,
    };
    match line
        .split_whitespace()
        .next()
        .and_then(|t| t.parse::<u32>().ok())
    {
        Some(got) if got == u32::from(mtu) => MtuReadback::Confirmed,
        Some(got) => MtuReadback::Mismatch { got },
        None => MtuReadback::Unconfirmed,
    }
}

/// 经 PowerShell + 环境变量下发 MTU（接口名是数据，不内嵌脚本）。
#[cfg(target_os = "windows")]
fn set_mtu_via_powershell(interface: &str, mtu: u16) -> bool {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_TUN_MTU_SCRIPT,
        ])
        .env("MOBIHOP_TUN_ALIAS", interface)
        .env("MOBIHOP_TUN_MTU", mtu.to_string())
        .output();
    matches!(output, Ok(out) if out.status.success())
}

fn run(program: &str, args: &[String]) -> Result<(), DataPlaneError> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| DataPlaneError::Platform(format!("{program} spawn: {e}")))?;
    if !output.status.success() {
        return Err(DataPlaneError::Platform(format!(
            "{program} {args:?} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// 配置接口：主 CIDR 地址、额外路由（入 TUN）、MTU，并拉起接口。
pub fn configure(
    interface: &str,
    primary: &IpNet,
    extra_routes: &[IpNet],
    mtu: u16,
) -> Result<(), DataPlaneError> {
    #[cfg(target_os = "linux")]
    {
        let _ = run("ip", &args(&["addr", "flush", "dev", interface]));
        run(
            "ip",
            &args(&["addr", "add", &primary.to_string(), "dev", interface]),
        )?;
        run(
            "ip",
            &args(&["link", "set", "dev", interface, "mtu", &mtu.to_string()]),
        )?;
        run("ip", &args(&["link", "set", "dev", interface, "up"]))?;
        for route in extra_routes {
            run(
                "ip",
                &args(&["route", "replace", &route.to_string(), "dev", interface]),
            )?;
        }
    }

    #[cfg(target_os = "windows")]
    {
        // 接口名是发给 netsh/PowerShell 的数据：非精确别名（空白 / 通配元字符）
        // 会扩大命令作用范围，直接拒绝。
        if !exact_windows_interface_alias(interface) {
            return Err(DataPlaneError::Platform(format!(
                "Windows 接口配置要求精确接口别名（拒绝空白/通配名称）: {interface:?}"
            )));
        }
        let quoted = format!("name=\"{interface}\"");
        // wintun 适配器创建后 NDIS 接口别名注册有短暂延迟，netsh 按名查找可能暂失败；
        // 轮询重试启用接口，直至网络栈完成注册（阻塞上下文，调用方置于 spawn_blocking）。
        let enable = args(&["interface", "set", "interface", &quoted, "admin=enable"]);
        let mut enabled = run("netsh", &enable);
        for _ in 0..50 {
            if enabled.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            enabled = run("netsh", &enable);
        }
        enabled?;
        match primary {
            IpNet::V4(v4) => {
                run(
                    "netsh",
                    &args(&[
                        "interface",
                        "ipv4",
                        "set",
                        "address",
                        &quoted,
                        "source=static",
                        &format!("address={}", v4.addr()),
                        &format!("mask={}", v4.netmask()),
                    ]),
                )?;
                // K5：MTU 必须真的落下去，否则内层 TCP 会走 PMTUD 黑洞。
                //
                // 实测（2026-11-25，Windows 11 + Wintun）：
                //   - `netsh interface ipv4 set subinterface ... mtu=` 返回成功但**什么都不做**
                //     （适配器 MTU 一直是 Wintun 默认的 65535）；
                //   - `netsh interface ipv4 set interface ... mtu=` 同样无效；
                //   - 只有 `Set-NetIPInterface -NlMtuBytes` 真正生效。
                // MTU 65535 会让内层 TCP 用巨帧发，公网路径装不下 ⇒ PMTUD 黑洞 ⇒
                // Windows 把 MSS 塌到 536，单流吞吐被砍掉约一半（K5 抓包实测 MSS=536）。
                // 接口名是数据：经环境变量注入（MOBIHOP_TUN_ALIAS），脚本为常量、
                // 无任何拼接点（ISS-P2-10 后续收紧，不再依赖字面量转义）。
                let ok = set_mtu_via_powershell(interface, mtu);
                if !ok {
                    let mtu_arg = format!("mtu={mtu}");
                    let _ = try_run(
                        "netsh",
                        &args(&[
                            "interface",
                            "ipv4",
                            "set",
                            "interface",
                            &quoted,
                            &mtu_arg,
                            "store=active",
                        ]),
                    );
                }
                // 读回确认：拿不到目标值就告警（静默的 MTU 失败会表现成"吞吐莫名减半"）。
                // 找不到接口行（本地化输出等）或首列解析不了也必须明确告警，不许静默跳过
                // （AUD-PLT-01）。
                match Command::new("netsh")
                    .args(["interface", "ipv4", "show", "subinterface"])
                    .output()
                {
                    Ok(out) => {
                        let text = String::from_utf8_lossy(&out.stdout).replace('\u{feff}', "");
                        match mtu_readback_status(&text, interface, mtu) {
                            MtuReadback::Confirmed => {}
                            MtuReadback::Mismatch { got } => {
                                tracing::warn!(%interface, want = mtu, got, "TUN MTU 未按配置生效");
                            }
                            MtuReadback::Unconfirmed => tracing::warn!(
                                %interface,
                                want = mtu,
                                "TUN MTU 读回不可确认（netsh 输出中未找到接口行或无法解析），MTU 可能未生效"
                            ),
                        }
                    }
                    Err(error) => tracing::warn!(
                        %interface,
                        want = mtu,
                        %error,
                        "TUN MTU 读回命令失败，无法确认 MTU 是否生效"
                    ),
                }
            }
            IpNet::V6(v6) => {
                run(
                    "netsh",
                    &args(&[
                        "interface",
                        "ipv6",
                        "set",
                        "address",
                        &format!("interface=\"{interface}\""),
                        &format!("address={}", v6.addr()),
                        &format!("prefixlength={}", v6.prefix_len()),
                        "store=active",
                    ]),
                )?;
            }
        }
        for route in extra_routes {
            match route {
                IpNet::V4(v4) => run(
                    "netsh",
                    &args(&[
                        "interface",
                        "ipv4",
                        "add",
                        "route",
                        &format!("prefix={}/{}", v4.network(), v4.prefix_len()),
                        &quoted,
                        "nexthop=0.0.0.0",
                        "store=active",
                    ]),
                )?,
                IpNet::V6(v6) => run(
                    "netsh",
                    &args(&[
                        "interface",
                        "ipv6",
                        "add",
                        "route",
                        &format!("prefix={}/{}", v6.network(), v6.prefix_len()),
                        &format!("interface=\"{interface}\""),
                        "nexthop=::",
                        "store=active",
                    ]),
                )?,
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        #[cfg(target_os = "macos")]
        {
            configure_macos(interface, primary, extra_routes, mtu)?;
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (interface, primary, extra_routes, mtu);
            Err(DataPlaneError::Platform(
                "unsupported platform (supports Windows + Linux + macOS)".into(),
            ))
        }
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn exact_windows_interface_alias(interface: &str) -> bool {
    !interface.trim().is_empty() && !interface.contains(['*', '?', '[', ']', '`'])
}

/// macOS 接口配置：`ifconfig` 下发地址/MTU/UP，`route` 下发额外路由。
///
/// utun 是**点对点**接口（`POINTOPOINT`），与 Linux 的 `/dev/net/tun`（可配多地址、
/// 可 flush）不同：地址用 `ifconfig <if> inet <addr> <peer> netmask <mask>` 下发，
/// 且**没有**「flush 地址」这一步（接口随 fd 关闭自动消失）。
///
/// **MTU 必须读回校验**（K5 教训）：Windows 上曾出现「命令返回成功但什么都没做」，
/// MTU 留在 65535 导致内层 TCP 走 PMTUD 黑洞、MSS 塌到 536、吞吐减半。
/// 这里用 `ifconfig <if>` 读回 `mtu` 行并与目标值比对，不一致就明确告警。
#[cfg(target_os = "macos")]
fn configure_macos(
    interface: &str,
    primary: &IpNet,
    extra_routes: &[IpNet],
    mtu: u16,
) -> Result<(), DataPlaneError> {
    match primary {
        IpNet::V4(v4) => {
            // 点对点：本机地址 + 对端地址（同地址即可，mesh 内对端是虚拟网段）。
            run(
                "ifconfig",
                &args(&[
                    interface,
                    "inet",
                    &v4.addr().to_string(),
                    &v4.addr().to_string(),
                    "netmask",
                    &v4.netmask().to_string(),
                    "mtu",
                    &mtu.to_string(),
                    "up",
                ]),
            )?;
        }
        IpNet::V6(v6) => {
            run(
                "ifconfig",
                &args(&[
                    interface,
                    "inet6",
                    &v6.addr().to_string(),
                    "prefixlen",
                    &v6.prefix_len().to_string(),
                    "mtu",
                    &mtu.to_string(),
                    "up",
                ]),
            )?;
        }
    }

    // 虚拟网段本身**必须**显式加路由：`ifconfig` 对点对点接口只会生成
    // `<本机地址> UH` 的主机路由（同机地址即对端地址），不会产生
    // `10.99.0.0/24 -> utunN` 的网段路由。缺了这一步，同网段的对端虚拟 IP
    // 根本不会进 TUN（真机实测：链路已直连、peers 正常、但 ping 100% 丢包）。
    match primary {
        IpNet::V4(v4) => add_macos_route(interface, v4, false)?,
        IpNet::V6(v6) => add_macos_route(interface, v6, true)?,
    }

    for route in extra_routes {
        match route {
            IpNet::V4(v4) => add_macos_route(interface, v4, false)?,
            IpNet::V6(v6) => add_macos_route(interface, v6, true)?,
        }
    }

    // K5 纪律：读回确认 MTU 真的生效（不许只调 API 不验证）。
    match Command::new("ifconfig").arg(interface).output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            match macos_mtu_readback(&text) {
                Some(got) if got == u32::from(mtu) => {}
                Some(got) => tracing::warn!(
                    %interface,
                    want = mtu,
                    got,
                    "utun MTU 未按配置生效（内层 TCP 可能走 PMTUD 黑洞）"
                ),
                None => tracing::warn!(
                    %interface,
                    want = mtu,
                    "utun MTU 读回不可确认（ifconfig 输出中未找到 mtu），MTU 可能未生效"
                ),
            }
        }
        Err(error) => tracing::warn!(
            %interface,
            want = mtu,
            %error,
            "utun MTU 读回命令失败，无法确认 MTU 是否生效"
        ),
    }
    Ok(())
}

/// 给 macOS 加一条走指定接口的网段路由（`-interface`，不指定网关）。
///
/// 先 best-effort 删除同 CIDR 旧路由再新增：热重启切换 `utunN -> utunM` 时，若旧接口尚未
/// 彻底退出，直接 `route add` 可能因旧路由存在而失败或仍挂在将死的旧接口上，随后旧接口
/// 销毁会把网段路由一并删空。
#[cfg(target_os = "macos")]
fn add_macos_route(
    interface: &str,
    net: &impl MacosRouteNet,
    v6: bool,
) -> Result<(), DataPlaneError> {
    let cidr = net.cidr();
    let family = if v6 { "-inet6" } else { "-net" };
    let _ = try_run("route", &args(&["-q", "-n", "delete", family, &cidr]));
    run(
        "route",
        &args(&["-q", "-n", "add", family, &cidr, "-interface", interface]),
    )
}

/// `add_macos_route` 需要的最小网段信息（IPv4/IPv6 共用）。
#[cfg(target_os = "macos")]
trait MacosRouteNet {
    /// `<网络地址>/<前缀长度>`。
    fn cidr(&self) -> String;
}

#[cfg(target_os = "macos")]
impl MacosRouteNet for ipnet::Ipv4Net {
    fn cidr(&self) -> String {
        format!("{}/{}", self.network(), self.prefix_len())
    }
}

#[cfg(target_os = "macos")]
impl MacosRouteNet for ipnet::Ipv6Net {
    fn cidr(&self) -> String {
        format!("{}/{}", self.network(), self.prefix_len())
    }
}

/// 从 `ifconfig <if>` 输出解析 `mtu <n>`。
///
/// 输出形如 `utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1384`。
/// 抽成纯函数便于确定性单测（`test` cfg 让 Windows/Linux 也能测到解析逻辑）。
#[cfg(any(target_os = "macos", test))]
fn macos_mtu_readback(text: &str) -> Option<u32> {
    let idx = text.find("mtu ")?;
    let rest = &text[idx + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// 配置实际创建的 Mesh 接口，不阻断节点启动。
#[cfg(target_os = "windows")]
pub async fn configure_windows_tun_firewall(interface: &str) {
    use std::os::windows::process::CommandExt;
    use std::time::Duration;

    if !exact_windows_interface_alias(interface) {
        tracing::warn!(%interface, "Windows TUN firewall rule requires an exact interface alias");
        return;
    }
    let mut command = Command::new("powershell");
    command
        .creation_flags(0x08000000)
        .env("MOBIHOP_TUN_ALIAS", interface)
        .env("MOBIHOP_TUN_RULE", windows_firewall_rule_name(interface))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_TUN_FIREWALL_SCRIPT,
        ]);
    let mut command = tokio::process::Command::from(command);
    command.kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(10), command.output()).await {
        Ok(Ok(output)) if output.status.success() => {}
        Ok(Ok(output)) => tracing::warn!(
            interface = interface,
            stderr = %String::from_utf8_lossy(&output.stderr).trim(),
            "configure Windows TUN firewall rule failed"
        ),
        Ok(Err(error)) => tracing::warn!(
            interface = interface,
            error = %error,
            "configure Windows TUN firewall rule failed"
        ),
        Err(_) => tracing::warn!(%interface, "configure Windows TUN firewall rule timed out"),
    }
}

/// 尽力执行一条命令并忽略失败（清理路径用：残留对象本就可能不存在）。
#[cfg_attr(target_os = "android", allow(dead_code))]
fn try_run(program: &str, args: &[String]) -> bool {
    match Command::new(program).args(args).output() {
        Ok(output) => output.status.success(),
        Err(_) => false,
    }
}

/// 撤下接口配置：删除额外路由、flush 地址、down 接口（M5 reconcile）。
///
/// 启动前与停机后均调用，保证 `kill -9` 后重启不残留路由/网卡配置。
/// 全部为 best-effort：清理动作失败只记录，不阻断节点生命周期。
pub fn unconfigure(interface: &str, extra_routes: &[IpNet]) -> Result<(), DataPlaneError> {
    #[cfg(target_os = "linux")]
    {
        for route in extra_routes {
            try_run(
                "ip",
                &args(&["route", "del", &route.to_string(), "dev", interface]),
            );
        }
        try_run("ip", &args(&["addr", "flush", "dev", interface]));
        try_run("ip", &args(&["link", "set", "dev", interface, "down"]));
        // TUN 是进程创建的临时接口；停机后可能仍有已派生的数据面任务短暂持有 fd，
        // 仅靠 close 不能保证接口立即消失。显式删除，既避免热移除后残留，
        // 也避免同名接口在下一实例启动时被误当成旧设备。best-effort：接口已不存在时忽略。
        try_run("ip", &args(&["link", "del", "dev", interface]));
    }

    #[cfg(target_os = "windows")]
    {
        let quoted = format!("name=\"{interface}\"");
        for route in extra_routes {
            match route {
                IpNet::V4(v4) => {
                    try_run(
                        "netsh",
                        &args(&[
                            "interface",
                            "ipv4",
                            "delete",
                            "route",
                            &format!("prefix={}/{}", v4.network(), v4.prefix_len()),
                            &quoted,
                        ]),
                    );
                }
                IpNet::V6(v6) => {
                    try_run(
                        "netsh",
                        &args(&[
                            "interface",
                            "ipv6",
                            "delete",
                            "route",
                            &format!("prefix={}/{}", v6.network(), v6.prefix_len()),
                            &format!("interface=\"{interface}\""),
                        ]),
                    );
                }
            }
        }
        try_run(
            "netsh",
            &args(&["interface", "set", "interface", &quoted, "admin=disable"]),
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        #[cfg(target_os = "macos")]
        {
            for route in extra_routes {
                // macOS 的 `route delete` 对不存在路由返回非 0；best-effort 即可。
                match route {
                    IpNet::V4(v4) => try_run(
                        "route",
                        &args(&[
                            "-q",
                            "-n",
                            "delete",
                            "-net",
                            &format!("{}/{}", v4.network(), v4.prefix_len()),
                        ]),
                    ),
                    IpNet::V6(v6) => try_run(
                        "route",
                        &args(&[
                            "-q",
                            "-n",
                            "delete",
                            "-inet6",
                            &format!("{}/{}", v6.network(), v6.prefix_len()),
                        ]),
                    ),
                };
            }
            // utun 是**点对点**接口，没有「地址」可 flush；接口随 fd 关闭自动消失，
            // 这里只把路由撤掉即可（接口本身由 UtunDevice 的 fd 生命周期管理）。
            let _ = interface;
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (interface, extra_routes);
        }
    }

    Ok(())
}

/// 读取 `net.ipv4.ip_forward` 原值（供停机恢复，非 Linux 返回 None）。
pub fn read_ip_forward() -> Option<String> {
    let output = Command::new("sysctl")
        .args(["-n", "net.ipv4.ip_forward"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// 设置 `net.ipv4.ip_forward`（内核 NAT 快路径）；非 Linux 为空操作。
pub fn set_ip_forward(enabled: bool) -> Result<(), DataPlaneError> {
    #[cfg(target_os = "linux")]
    {
        let value = if enabled { "1" } else { "0" };
        run(
            "sysctl",
            &args(&["-w", &format!("net.ipv4.ip_forward={value}")]),
        )?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = enabled;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 内核 NAT / 出口重定向（Linux）：nftables 优先，iptables legacy 回退
// ---------------------------------------------------------------------------
//
// 群晖 DSM 等嵌入式 Linux 只有 iptables（没有 `nft`），所以这里把「规则集」抽象成
// 两种后端，语义完全一致：
//   - `nft`：一张表 = 一组规则，增删都是原子的；
//   - `iptables`：把整套规则收进自建链 `MH-<table>`，内置链只挂一条跳转；清理 = 摘
//     跳转 + 清空 + 删链，达到与 nft 表相同的幂等语义（不依赖 `-m comment` 模块）。
// 探测只做一次（进程内缓存）：`nft --version` 成功即用 nft，否则一律走 iptables。

/// 内核 NAT / 出口重定向的执行后端。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatBackend {
    /// nftables（默认；Linux 桌面/服务器）。
    Nft,
    /// iptables legacy（群晖 DSM 等没有 `nft` 的系统）。
    Iptables,
}

/// 探测可用的 NAT 后端（进程内缓存，探测失败按 iptables 处理）。
pub fn nat_backend() -> NatBackend {
    #[cfg(target_os = "linux")]
    {
        static BACKEND: std::sync::OnceLock<NatBackend> = std::sync::OnceLock::new();
        *BACKEND.get_or_init(|| {
            // 显式覆盖（`MOBIHOP_NAT_BACKEND=iptables|nft`）：用于在同时装了两套工具的
            // 机器上验证目标系统（DSM 只有 legacy iptables）的真实行为。
            if let Ok(forced) = std::env::var("MOBIHOP_NAT_BACKEND") {
                match forced.trim().to_ascii_lowercase().as_str() {
                    "iptables" | "legacy" => return NatBackend::Iptables,
                    "nft" | "nftables" => return NatBackend::Nft,
                    _ => {}
                }
            }
            let nft_ok = Command::new("nft")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if nft_ok {
                NatBackend::Nft
            } else {
                NatBackend::Iptables
            }
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        NatBackend::Iptables
    }
}

/// 规则标签：用**自建链** `MH-<table>`，不用 `-m comment`。
///
/// 为什么换掉 comment（P1 的做法）：群晖 DSM 的内核没有 `xt_comment` 模块、用户态也没有
/// `libxt_comment.so`，`iptables -m comment` 直接报 `Couldn't load match 'comment'`
/// （armv7 DSM device / DSM 7.2.2 / iptables 1.8.3 legacy 真机实测），整条 NAT 下发因此失败。
/// 自建链不依赖任何 xtables 扩展模块，且链名本身就是标签：清理 = 摘掉所有 `-j MH-<table>`
/// 的跳转 + 清空 + 删链。DSM 会把内置链在 `-S` 里显示成 `DEFAULT_POSTROUTING`
/// （Synology 自己的包装链），按 `-S` 里出现的链名删除同样有效，故清理逻辑只认「跳转目标」。
// 下面这组 iptables 计划构造/下发代码只在 Linux 上被 `enable_kernel_nat` /
// `enable_exit_redirect` 调用；单元测试在各平台都会用它们。Windows 的 lib 目标因此
// 看不到调用方（`cargo clippy -- -D warnings` 在 Windows 上会报 dead_code），
// 这里按平台放行，不影响任何运行时行为。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn ipt_chain(table: &str) -> String {
    format!("MH-{table}")
}

/// 一条 nat 表规则（`args` 不含 `-A <chain>` 前缀）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct IptRule {
    chain: String,
    args: Vec<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl IptRule {
    fn new(chain: &str, args: Vec<String>) -> Self {
        Self {
            chain: chain.to_string(),
            args,
        }
    }

    fn spec(&self, op: &str) -> Vec<String> {
        let mut v = args(&["-t", "nat", op, &self.chain]);
        v.extend(self.args.iter().cloned());
        v
    }

    /// `-I <chain> 1 …`（插到最前，用于 PREROUTING 先于系统已有规则生效）。
    fn insert_spec(&self) -> Vec<String> {
        let mut v = args(&["-t", "nat", "-I", &self.chain, "1"]);
        v.extend(self.args.iter().cloned());
        v
    }
}

/// 一次下发计划：自建链 + 跳转规则 + 链内规则。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct IptPlan {
    chain: String,
    jumps: Vec<IptRule>,
    inner: Vec<IptRule>,
    /// 跳转是否插到内置链最前（PREROUTING 需要，否则系统自带的 redirect 先命中）。
    insert_jump: bool,
}

/// 内核 NAT 的 iptables 计划：`POSTROUTING -o <iface> -j MH-<table>` +
/// 链内 `MASQUERADE`（等价于 `postrouting oifname <iface> masquerade`）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_kernel_nat_plan(table: &str, iface: &str) -> IptPlan {
    let chain = ipt_chain(table);
    IptPlan {
        jumps: vec![IptRule::new(
            "POSTROUTING",
            vec!["-o".into(), iface.into(), "-j".into(), chain.clone()],
        )],
        inner: vec![IptRule::new(&chain, vec!["-j".into(), "MASQUERADE".into()])],
        chain,
        insert_jump: false,
    }
}

/// 出口重定向的 iptables 计划：`PREROUTING -j MH-<table>`（插到最前）+ 链内先放行
/// 虚拟段/授权子网（RETURN），再把 TCP/UDP 重定向到代理内核。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_exit_redirect_plan(
    table: &str,
    mesh_tun: &str,
    proxy_port: u16,
    skip_cidrs: &[IpNet],
) -> IptPlan {
    let chain = ipt_chain(table);
    let mut inner = Vec::new();
    for net in skip_cidrs {
        if let IpNet::V4(v4) = net {
            inner.push(IptRule::new(
                &chain,
                vec![
                    "-i".into(),
                    mesh_tun.into(),
                    "-d".into(),
                    v4.to_string(),
                    "-j".into(),
                    "RETURN".into(),
                ],
            ));
        }
    }
    for proto in ["tcp", "udp"] {
        inner.push(IptRule::new(
            &chain,
            vec![
                "-i".into(),
                mesh_tun.into(),
                "-p".into(),
                proto.into(),
                "-j".into(),
                "REDIRECT".into(),
                "--to-ports".into(),
                proxy_port.to_string(),
            ],
        ));
    }
    IptPlan {
        jumps: vec![IptRule::new("PREROUTING", vec!["-j".into(), chain.clone()])],
        inner,
        chain,
        insert_jump: true,
    }
}

/// iptables 可执行文件（`MOBIHOP_IPTABLES_BIN` 可覆盖，默认 `iptables`）。
///
/// 服务上下文（systemd / rc.d）的 PATH 未必含 `/usr/sbin`，部分系统也只装了
/// `iptables-legacy` 或 `iptables-nft` 之一，故允许显式指定；不设则用默认名。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_bin() -> String {
    std::env::var("MOBIHOP_IPTABLES_BIN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "iptables".to_string())
}

/// 规则是否已存在（`iptables -C`）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_rule_present(rule: &IptRule) -> bool {
    Command::new(iptables_bin())
        .args(rule.spec("-C"))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// 幂等下发一个计划：确保自建链存在 → 跳转 → 链内规则（已存在则跳过）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_apply_plan(plan: &IptPlan) -> Result<(), DataPlaneError> {
    // 链可能已存在：新建失败不算错。
    let _ = run(&iptables_bin(), &args(&["-t", "nat", "-N", &plan.chain]));
    for (idx, rule) in plan.jumps.iter().chain(plan.inner.iter()).enumerate() {
        if iptables_rule_present(rule) {
            continue;
        }
        let spec = if idx < plan.jumps.len() && plan.insert_jump {
            rule.insert_spec()
        } else {
            rule.spec("-A")
        };
        run(&iptables_bin(), &spec)?;
    }
    Ok(())
}

/// 按自建链清理（幂等，best-effort）：先摘掉所有跳进 `MH-<table>` 的规则，再清空并删链。
///
/// 跳转只按「目标链名」识别，不依赖接口名/端口/注释模块 —— 接口已被删除、或系统把
/// 内置链显示成 `DEFAULT_POSTROUTING`（DSM）都能清干净。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_flush_plan(table: &str) -> Result<(), DataPlaneError> {
    let chain = ipt_chain(table);
    for _ in 0..32 {
        let output = Command::new(iptables_bin())
            .args(args(&["-t", "nat", "-S"]))
            .output()
            .map_err(|e| DataPlaneError::Platform(format!("iptables spawn: {e}")))?;
        if !output.status.success() {
            // 没有 iptables / 没有权限：清理不阻断生命周期。
            return Ok(());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut removed = false;
        for line in text.lines() {
            let tokens = shell_split(line);
            if tokens.first().map(String::as_str) != Some("-A") {
                continue;
            }
            let target = tokens
                .windows(2)
                .find(|w| w[0] == "-j")
                .map(|w| w[1].clone());
            if target.as_deref() != Some(chain.as_str()) {
                continue;
            }
            let mut del = args(&["-t", "nat", "-D"]);
            del.extend(tokens.into_iter().skip(1));
            let _ = run(&iptables_bin(), &del);
            removed = true;
            break; // 规则行号会变，删一条就重新枚举
        }
        if !removed {
            break;
        }
    }
    // 清空并删除自建链（不存在时失败即可忽略）。
    let _ = run(&iptables_bin(), &args(&["-t", "nat", "-F", &chain]));
    let _ = run(&iptables_bin(), &args(&["-t", "nat", "-X", &chain]));
    Ok(())
}

/// 把 `iptables -S` 的一行切成 argv（支持双引号与反斜杠转义）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn shell_split(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut has = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            has = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                has = true;
            }
            '"' => {
                quoted = !quoted;
                has = true;
            }
            c if c.is_whitespace() && !quoted => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// 启用 Linux 内核 NAT：ip_forward=1 + `postrouting masquerade`（nft 或 iptables）。
///
/// 幂等：nft 先删表再建；iptables 先按标签清理再下发。规则只对指定物理 LAN 出接口生效。
/// 出口重定向用的规则集名（`reconcile` 据此清理）。
pub const EXIT_REDIRECT_TABLE: &str = "mobihop-exit";

/// 把出口流量重定向到本机代理内核（Linux）。
///
/// 规则：从 mesh TUN 进来、目的地**不在**虚拟段（与已授权子网）的 TCP/UDP 包，在
/// `prerouting` 阶段 redirect 到 `127.0.0.1:<proxy_port>`（代理内核用 `SO_ORIGINAL_DST`
/// 取回原始目的）。这样出口节点**不需要**用户态 TCP 栈，也不会因为代理内核关了 TUN
/// 就偷偷把流量直连出去 —— 代理不可用时连接直接失败（配合 `fail-closed` 断流）。
///
/// 非 Linux 返回错误（Windows 上出口代理模式不可用，调用方保持 fail-closed）。
#[cfg(target_os = "linux")]
pub fn enable_exit_redirect(
    mesh_tun: &str,
    proxy_port: u16,
    skip_cidrs: &[IpNet],
) -> Result<(), DataPlaneError> {
    match nat_backend() {
        NatBackend::Nft => {
            try_run(
                "nft",
                &args(&["delete", "table", "ip", EXIT_REDIRECT_TABLE]),
            );
            run("nft", &args(&["add", "table", "ip", EXIT_REDIRECT_TABLE]))?;
            run(
                "nft",
                &args(&[
                    "add",
                    "chain",
                    "ip",
                    EXIT_REDIRECT_TABLE,
                    "prerouting",
                    "{ type nat hook prerouting priority -150 ; }",
                ]),
            )?;
            for net in skip_cidrs {
                if let IpNet::V4(v4) = net {
                    run(
                        "nft",
                        &args(&[
                            "add",
                            "rule",
                            "ip",
                            EXIT_REDIRECT_TABLE,
                            "prerouting",
                            "iifname",
                            mesh_tun,
                            "ip",
                            "daddr",
                            &v4.to_string(),
                            "return",
                        ]),
                    )?;
                }
            }
            run(
                "nft",
                &args(&[
                    "add",
                    "rule",
                    "ip",
                    EXIT_REDIRECT_TABLE,
                    "prerouting",
                    "iifname",
                    mesh_tun,
                    "meta",
                    "l4proto",
                    "{",
                    "tcp,",
                    "udp",
                    "}",
                    "redirect",
                    "to",
                    &format!(":{proxy_port}"),
                ]),
            )
        }
        NatBackend::Iptables => {
            iptables_flush_plan(EXIT_REDIRECT_TABLE)?;
            iptables_apply_plan(&iptables_exit_redirect_plan(
                EXIT_REDIRECT_TABLE,
                mesh_tun,
                proxy_port,
                skip_cidrs,
            ))
        }
    }
}

/// 非 Linux：出口代理模式无实现。
#[cfg(not(target_os = "linux"))]
pub fn enable_exit_redirect(
    _mesh_tun: &str,
    _proxy_port: u16,
    _skip_cidrs: &[IpNet],
) -> Result<(), DataPlaneError> {
    Err(DataPlaneError::Platform(
        "出口代理模式（nft redirect / iptables REDIRECT）仅支持 Linux".into(),
    ))
}

/// 清理出口重定向规则（幂等）。
#[cfg(target_os = "linux")]
pub fn disable_exit_redirect() -> Result<(), DataPlaneError> {
    match nat_backend() {
        NatBackend::Nft => {
            try_run(
                "nft",
                &args(&["delete", "table", "ip", EXIT_REDIRECT_TABLE]),
            );
            Ok(())
        }
        NatBackend::Iptables => iptables_flush_plan(EXIT_REDIRECT_TABLE),
    }
}

/// 非 Linux：无规则可清。
#[cfg(not(target_os = "linux"))]
pub fn disable_exit_redirect() -> Result<(), DataPlaneError> {
    Ok(())
}

pub fn enable_kernel_nat(table: &str, lan_interface: Option<&str>) -> Result<(), DataPlaneError> {
    #[cfg(target_os = "linux")]
    {
        let iface = lan_interface
            .ok_or_else(|| DataPlaneError::Platform("kernel-nat 缺少物理 LAN 出接口配置".into()))?;
        set_ip_forward(true)?;
        match nat_backend() {
            NatBackend::Nft => {
                try_run("nft", &args(&["delete", "table", "ip", table]));
                run("nft", &args(&["add", "table", "ip", table]))?;
                run(
                    "nft",
                    &args(&[
                        "add",
                        "chain",
                        "ip",
                        table,
                        "postrouting",
                        "{ type nat hook postrouting priority 100 ; }",
                    ]),
                )?;
                run(
                    "nft",
                    &args(&[
                        "add",
                        "rule",
                        "ip",
                        table,
                        "postrouting",
                        "oifname",
                        iface,
                        "masquerade",
                    ]),
                )
            }
            NatBackend::Iptables => {
                iptables_flush_plan(table)?;
                iptables_apply_plan(&iptables_kernel_nat_plan(table, iface))
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (table, lan_interface);
        Err(DataPlaneError::Platform(
            "kernel-nat 仅支持 Linux；Windows 默认 user-nat".into(),
        ))
    }
}

/// 停用内核 NAT（nft 删表 / iptables 按标签删规则，幂等 best-effort）。
pub fn disable_kernel_nat(table: &str) -> Result<(), DataPlaneError> {
    #[cfg(target_os = "linux")]
    {
        match nat_backend() {
            NatBackend::Nft => {
                try_run("nft", &args(&["delete", "table", "ip", table]));
                Ok(())
            }
            NatBackend::Iptables => iptables_flush_plan(table),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = table;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// user-nat 物理 LAN 出口（Linux）：LAN 侧 TUN + 策略路由 + proxy_arp
// ---------------------------------------------------------------------------
//
// 不用 AF_PACKET / SOCK_RAW（避免 CAP_NET_RAW 面与自实现 ARP），而是把内核当成
// 二层出口，采用**源侧 NAT**（与内核 conntrack 语义一致）：
//   1) `ip rule add iif <lan_iface> table 51820` + `table 51820: <对端 LAN CIDR> dev <lan_tun>`：
//      物理 LAN 收到、发往对端子网的包被内核改路由到 LAN TUN，由本进程做 SNAT；
//   2) SNAT 后的包写回 LAN TUN，内核按 **main 表**（对端子网 dev mesh TUN）送进 mesh；
//   3) 对端主机发往 `nat_ip`（非本机地址）的回程包按 `nat_ip/32 dev lan_tun` 路由进
//      LAN TUN；`proxy_arp` 代答该地址的 ARP；DNAT 后写回 LAN TUN 由内核转给内网主机；
//   4) 目的是「对端网关 nat_ip」的包不再翻译（直接写回 mesh TUN），避免二次 NAT。
// 因此需要 `net.ipv4.ip_forward=1` 与物理 LAN 接口 `proxy_arp=1`（均在本文件下发）。

/// 读取 sysctl 值（Linux；失败/不存在返回 None）。
pub fn read_sysctl(key: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("sysctl").args(["-n", key]).output().ok()?;
        if !output.status.success() {
            return None;
        }
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (!value.is_empty()).then_some(value)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = key;
        None
    }
}

/// 解析持有指定 IPv4 的网卡名（`ip -o -4 addr show`；user-nat 未显式配置
/// `gateway_lan_interface` 时据此定位物理 LAN 出接口）。
pub fn lan_interface_for_ip(ip: Ipv4Addr) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["-o", "-4", "addr", "show"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let needle = format!("inet {ip}/");
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if !line.contains(&needle) {
                continue;
            }
            // 形如 "3: eth0    inet 192.168.60.1/24 brd ..." ⇒ 取第一个冒号后的设备名。
            return line
                .split(':')
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .map(str::to_string);
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ip;
        None
    }
}

/// 启用 user-nat 的物理 LAN 出口（Linux）。返回 `proxy_arp` 原值（供停用/崩溃后恢复）。
///
/// `peer_subnets` 是「对端 LAN CIDR」（节点配置 `routes`）；LAN 收到发往这些前缀的包时
/// 被改路由到 LAN TUN，由用户态做源侧 NAT。`nat_ips` 是本网关自己的 NAT 源地址。
pub fn enable_user_nat_lan(
    mesh_tun: &str,
    lan_tun: &str,
    lan_iface: &str,
    peer_subnets: &[Ipv4Net],
    nat_ips: &[Ipv4Addr],
) -> Result<Option<String>, DataPlaneError> {
    #[cfg(target_os = "linux")]
    {
        let table = USER_NAT_ROUTE_TABLE.to_string();
        let priority = USER_NAT_RULE_PRIORITY.to_string();
        let proxy_key = format!("net.ipv4.conf.{lan_iface}.proxy_arp");
        let original = read_sysctl(&proxy_key);

        set_ip_forward(true)?;
        // LAN TUN 的入向包是本进程注入的「已 NAT 报文」，关闭该接口的反向路径过滤。
        try_run(
            "sysctl",
            &args(&["-w", &format!("net.ipv4.conf.{lan_tun}.rp_filter=0")]),
        );
        // mesh TUN 会收到「DNAT 后源地址属于 LAN」的包（如 G2 回程），严格 rp_filter
        // 会因源地址经 LAN 网卡可达而误丢；网关模式下关闭该 TUN 的严格反查。
        try_run(
            "sysctl",
            &args(&["-w", &format!("net.ipv4.conf.{mesh_tun}.rp_filter=0")]),
        );
        run("sysctl", &args(&["-w", &format!("{proxy_key}=1")]))?;

        // 先撤旧规则/路由表再建：幂等，兼容上一次 kill -9 的残留。
        try_run(
            "ip",
            &args(&["rule", "del", "priority", &priority, "table", &table]),
        );
        try_run("ip", &args(&["route", "flush", "table", &table]));
        for subnet in peer_subnets {
            run(
                "ip",
                &args(&[
                    "route",
                    "replace",
                    &subnet.to_string(),
                    "dev",
                    lan_tun,
                    "table",
                    &table,
                ]),
            )?;
        }
        for nat_ip in nat_ips {
            run(
                "ip",
                &args(&["route", "replace", &format!("{nat_ip}/32"), "dev", lan_tun]),
            )?;
        }
        run(
            "ip",
            &args(&[
                "rule", "add", "iif", lan_iface, "table", &table, "priority", &priority,
            ]),
        )?;
        Ok(original)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mesh_tun, lan_tun, lan_iface, peer_subnets, nat_ips);
        Err(DataPlaneError::Platform(
            "user-nat 的物理 LAN 出口仅支持 Linux（Windows 无对应内核转发/proxy_arp 面）".into(),
        ))
    }
}

/// 拆除 user-nat 的物理 LAN 出口（幂等 best-effort；reconcile 在 `kill -9` 后同样调用）。
///
/// ip rule 按「固定 priority + table id」删除：TUN 设备已随进程销毁也能清掉。
pub fn disable_user_nat_lan(
    nat_ips: &[Ipv4Addr],
    proxy_arp_iface: Option<&str>,
    proxy_arp_original: Option<&str>,
) -> Result<(), DataPlaneError> {
    #[cfg(target_os = "linux")]
    {
        let table = USER_NAT_ROUTE_TABLE.to_string();
        let priority = USER_NAT_RULE_PRIORITY.to_string();
        try_run(
            "ip",
            &args(&["rule", "del", "priority", &priority, "table", &table]),
        );
        try_run("ip", &args(&["route", "flush", "table", &table]));
        for nat_ip in nat_ips {
            try_run("ip", &args(&["route", "del", &format!("{nat_ip}/32")]));
        }
        if let (Some(iface), Some(original)) = (proxy_arp_iface, proxy_arp_original) {
            try_run(
                "sysctl",
                &args(&["-w", &format!("net.ipv4.conf.{iface}.proxy_arp={original}")]),
            );
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (nat_ips, proxy_arp_iface, proxy_arp_original);
        Ok(())
    }
}

#[cfg(test)]
mod firewall_tests {
    use super::{
        args, exact_windows_interface_alias, ipt_chain, iptables_exit_redirect_plan,
        iptables_kernel_nat_plan, mtu_readback_status, shell_split, windows_firewall_rule_name,
        MtuReadback, EXIT_REDIRECT_TABLE, WINDOWS_TUN_FIREWALL_SCRIPT, WINDOWS_TUN_MTU_SCRIPT,
    };
    // macOS 上 `macos_mtu_readback` 是 `#[cfg(target_os = "macos")]` 的真实函数，
    // 其它平台只在 `test` 下存在 —— 两者都要能被这组解析单测引用。
    use super::macos_mtu_readback;

    #[test]
    fn only_an_exact_interface_alias_can_be_used() {
        for alias in ["", " ", "*", "mobi?", "mobi[0]", "mobi`1"] {
            assert!(!exact_windows_interface_alias(alias));
        }
        assert!(exact_windows_interface_alias("mesh'01"));
        assert!(WINDOWS_TUN_FIREWALL_SCRIPT.contains("-Profile Any -InterfaceAlias $alias"));
        assert!(!WINDOWS_TUN_FIREWALL_SCRIPT.contains("{{"));
    }

    /// D8-P3：两个 TUN 必须各有自己的防火墙规则名。
    ///
    /// 脚本按显示名「先删后建」；共用同一个名字会让后启动的实例删掉先启动实例的
    /// 规则，先启动的 TUN 静默失去入站放行。规则名必须包含接口别名且互不相同。
    #[test]
    fn firewall_rule_name_is_unique_per_interface() {
        let a = windows_firewall_rule_name("mesh-a");
        let b = windows_firewall_rule_name("mesh-b");
        assert_eq!(a, "MobiHop Mesh Interface Inbound - mesh-a");
        assert_ne!(a, b);
        assert!(a.contains("mesh-a"));
        assert!(b.contains("mesh-b"));
    }

    /// 接口名是数据：MTU 脚本必须经环境变量取接口名，脚本自身为常量、
    /// 不含任何字符串字面量拼接点（ISS-P2-10 后续收紧，取代单引号转义）。
    #[test]
    fn mtu_script_takes_interface_name_as_data() {
        assert!(WINDOWS_TUN_MTU_SCRIPT.contains("-InterfaceAlias $env:MOBIHOP_TUN_ALIAS"));
        assert!(WINDOWS_TUN_MTU_SCRIPT.contains("-NlMtuBytes $env:MOBIHOP_TUN_MTU"));
        // 不内嵌任何名字/字符串字面量：脚本里不允许出现引号。
        assert!(
            !WINDOWS_TUN_MTU_SCRIPT.contains('\'') && !WINDOWS_TUN_MTU_SCRIPT.contains('"'),
            "脚本不得含字符串字面量: {WINDOWS_TUN_MTU_SCRIPT}"
        );
    }

    /// MTU 读回解析：确认 / 不符 / 不可确认（找不到行、解析失败）三态都要区分，
    /// 不可确认必须触发明确告警而非静默跳过（AUD-PLT-01）。
    #[test]
    fn mtu_readback_status_reports_each_outcome() {
        let confirmed = "      MTU      Network   Interface\r\n     1420   Connected   MobiHop\r\n";
        assert_eq!(
            mtu_readback_status(confirmed, "MobiHop", 1420),
            MtuReadback::Confirmed
        );
        let mismatch = "     65535   Connected   MobiHop\r\n";
        assert_eq!(
            mtu_readback_status(mismatch, "MobiHop", 1420),
            MtuReadback::Mismatch { got: 65535 }
        );
        // 找不到接口行 ⇒ 不可确认（不得静默）。
        assert_eq!(
            mtu_readback_status("no matching line", "MobiHop", 1420),
            MtuReadback::Unconfirmed
        );
        // 行首列解析不出 MTU（本地化输出）⇒ 不可确认。
        assert_eq!(
            mtu_readback_status("Connected   MobiHop", "MobiHop", 1420),
            MtuReadback::Unconfirmed
        );
    }

    // ---- 内核 NAT：nft / iptables 双后端（群晖 DSM 只有 iptables） ----

    #[test]
    fn ipt_chain_is_tagged_with_table_name() {
        assert_eq!(ipt_chain("mobihop"), "MH-mobihop");
        assert_eq!(ipt_chain(EXIT_REDIRECT_TABLE), "MH-mobihop-exit");
    }

    #[test]
    fn iptables_kernel_nat_plan_matches_nft_semantics() {
        let plan = iptables_kernel_nat_plan("mobihop", "eth0");
        assert_eq!(plan.chain, "MH-mobihop");
        assert_eq!(plan.jumps.len(), 1);
        assert!(!plan.insert_jump);
        assert_eq!(
            plan.jumps[0].spec("-A"),
            args(&[
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-o",
                "eth0",
                "-j",
                "MH-mobihop"
            ])
        );
        assert_eq!(plan.inner.len(), 1);
        assert_eq!(
            plan.inner[0].spec("-A"),
            args(&["-t", "nat", "-A", "MH-mobihop", "-j", "MASQUERADE"])
        );
    }

    #[test]
    fn iptables_exit_redirect_plan_returns_before_redirect() {
        let skip: Vec<ipnet::IpNet> = vec![
            "10.91.0.0/24".parse().unwrap(),
            "fd00::/64".parse().unwrap(),
        ];
        let plan = iptables_exit_redirect_plan(EXIT_REDIRECT_TABLE, "mh0", 7890, &skip);
        // 跳转插到 PREROUTING 最前（先于系统自带 redirect 生效）。
        assert!(plan.insert_jump);
        assert_eq!(
            plan.jumps[0].insert_spec(),
            args(&[
                "-t",
                "nat",
                "-I",
                "PREROUTING",
                "1",
                "-j",
                "MH-mobihop-exit"
            ])
        );
        // 只对 IPv4 子网生成 RETURN；随后 tcp/udp 各一条 REDIRECT。
        assert_eq!(plan.inner.len(), 3);
        let first = plan.inner[0].spec("-A");
        assert_eq!(first[3], "MH-mobihop-exit");
        assert!(first.contains(&"-i".to_string()));
        assert!(first.contains(&"mh0".to_string()));
        assert!(first.contains(&"10.91.0.0/24".to_string()));
        assert_eq!(first.last().unwrap(), "RETURN");
        for (rule, proto) in plan.inner[1..].iter().zip(["tcp", "udp"]) {
            let spec = rule.spec("-A");
            assert!(spec.contains(&proto.to_string()));
            assert_eq!(spec.last().unwrap(), "7890");
            assert!(spec.contains(&"REDIRECT".to_string()));
        }
    }

    /// 回归护栏：DSM 的 iptables 没有 `xt_comment` 模块，任何规则都不能带 `-m comment`。
    #[test]
    fn iptables_rules_never_use_comment_match() {
        let skip: Vec<ipnet::IpNet> = vec!["10.91.0.0/24".parse().unwrap()];
        let plans = [
            iptables_kernel_nat_plan("mobihop", "eth0"),
            iptables_exit_redirect_plan(EXIT_REDIRECT_TABLE, "mh0", 7890, &skip),
        ];
        for plan in &plans {
            assert!(plan.chain.starts_with("MH-"));
            for rule in plan.jumps.iter().chain(plan.inner.iter()) {
                let spec = rule.spec("-A");
                assert!(!spec.iter().any(|a| a == "comment" || a == "-m"));
            }
        }
    }

    #[test]
    fn shell_split_handles_quoted_tokens() {
        let line = "-A DEFAULT_POSTROUTING -o eth0 -j MH-mobihop";
        assert_eq!(
            shell_split(line),
            vec![
                "-A",
                "DEFAULT_POSTROUTING",
                "-o",
                "eth0",
                "-j",
                "MH-mobihop"
            ]
        );
        // 空字符串、连续空格、行尾空白都不产生空 token。
        assert_eq!(shell_split("  -A   X  \"a b\"  "), vec!["-A", "X", "a b"]);
    }

    #[test]
    fn macos_mtu_readback_parses_ifconfig_output() {
        let text = "utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1384\n\tinet 10.77.0.1 --> 10.77.0.1 netmask 0xffffff00\n";
        assert_eq!(macos_mtu_readback(text), Some(1384));
    }

    #[test]
    fn macos_mtu_readback_is_none_when_absent() {
        assert_eq!(macos_mtu_readback("utun5: flags=8051<UP>\n"), None);
    }

    #[test]
    fn macos_mtu_readback_handles_trailing_newline_only() {
        assert_eq!(macos_mtu_readback("mtu 1500\n"), Some(1500));
        // `mtu` 后没有数字 ⇒ 不可确认（不许猜成 0）。
        assert_eq!(macos_mtu_readback("mtu \n"), None);
    }
}
