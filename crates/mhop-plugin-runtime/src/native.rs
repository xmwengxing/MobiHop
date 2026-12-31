//! Native Companion 运行时（Phase 5）。
//!
//! Companion 是**独立进程**，通过 stdin/stdout 上的逐行 JSON-RPC 通信：
//! - 不加载动态库、不共享 Core 地址空间；
//! - 不继承 Core 的环境变量（只注入插件 ID 与协议版本）；
//! - 每次请求有墙钟超时，单行响应有 1 MiB 上限；
//! - 进程退出或协议损坏后不自动重启，由上层显式重新加载。
//!
//! 这是本地 RPC，不是网络服务：没有监听端口，也不需要暴露认证令牌。

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mhop_plugin::Runtime;
use mobihop_agent::sandbox::ToolPermission;
use mobihop_agent::{LocalToolHandler, McpBridge, ToolResult};
use serde_json::{json, Value};

use crate::error::RuntimeError;
use crate::loaded::LoadedPlugin;
use crate::tool::RuntimeTool;

const MAX_LINE_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// 一次请求内允许的最大不匹配响应行数：Companion 持续输出无关行时快速失败，
/// 而不是靠逐行重置的超时被无限拖住（见 `request` 的绝对截止）。
const MAX_UNMATCHED_LINES: u32 = 128;

/// macOS：当前进程是否以 root 运行（LaunchDaemon）。结果进程内缓存。
#[cfg(target_os = "macos")]
fn macos_is_root() -> bool {
    static IS_ROOT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IS_ROOT.get_or_init(|| {
        Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            })
            .is_some_and(|uid| uid == 0)
    })
}

/// macOS：解析当前登录到图形控制台（Aqua 会话）的用户 `(uid, 用户名, HOME)`。
/// 没有图形登录用户（纯 SSH / `loginwindow` 登录界面）时返回 `None`。
#[cfg(target_os = "macos")]
fn macos_console_session() -> Option<(String, String, String)> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/dev/console").ok()?.uid();
    if uid == 0 {
        return None;
    }
    let uid_s = uid.to_string();
    let out = Command::new("/usr/bin/id")
        .args(["-nu", &uid_s])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let user = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if user.is_empty() || user == "root" {
        return None;
    }
    let home_out = Command::new("/usr/bin/dscl")
        .args([".", "-read", &format!("/Users/{user}"), "NFSHomeDirectory"])
        .output()
        .ok()?;
    let home = String::from_utf8_lossy(&home_out.stdout)
        .split_whitespace()
        .nth(1)
        .map(str::to_string)
        .unwrap_or_else(|| format!("/Users/{user}"));
    Some((uid_s, user, home))
}

/// Linux：一个已登录图形会话（X11/XWayland）或 X11 登录界面 greeter。
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinuxGraphicalSession {
    user: String,
    home: String,
    env: Vec<(String, String)>,
    is_greeter: bool,
    session_key: String,
}

/// 系统显示管理器 greeter 账号黑名单：优先匹配真实登录用户，绝不被 greeter 抢占。
#[cfg(any(target_os = "linux", test))]
const LINUX_GREETER_USERS: &[&str] = &[
    "lightdm",
    "gdm",
    "gdm3",
    "debian-gdm",
    "sddm",
    "mdm",
    "lxdm",
    "xdm",
    "greetd",
];

#[cfg(any(target_os = "linux", test))]
fn is_greeter_user(user: &str) -> bool {
    let lower = user.to_ascii_lowercase();
    LINUX_GREETER_USERS.iter().any(|&g| g == lower)
}

#[cfg(any(target_os = "linux", test))]
fn linux_session_key(is_greeter: bool, user: &str, env: &[(String, String)]) -> String {
    let get = |k: &str| {
        env.iter()
            .find(|(ek, _)| ek == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let disp = get("DISPLAY");
    let xauth = get("XAUTHORITY");
    if is_greeter {
        format!("greeter:{disp}:{xauth}")
    } else {
        format!("user:{user}:{disp}:{xauth}")
    }
}

/// 解析 `/proc/<pid>/cmdline`（NUL 分隔）识别活跃 Xorg/X 进程的 `(DISPLAY, XAUTHORITY)`。
#[cfg(any(target_os = "linux", test))]
fn parse_xorg_cmdline(raw: &[u8]) -> Option<(String, String)> {
    let args: Vec<&str> = raw
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .collect();
    let exe = args.first()?;
    let base = exe.rsplit('/').next().unwrap_or(exe);
    if !matches!(base, "Xorg" | "Xorg.bin" | "X") {
        return None;
    }
    let mut display: Option<String> = None;
    let mut xauth: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == "-auth" {
            if let Some(&val) = args.get(i + 1) {
                if !val.is_empty() {
                    xauth = Some(val.to_string());
                }
            }
            i += 2;
            continue;
        }
        if display.is_none()
            && a.starts_with(':')
            && a.len() >= 2
            && a[1..].chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            display = Some(a.to_string());
        }
        i += 1;
    }
    Some((display?, xauth?))
}

/// 从会话进程环境里保留的变量（其余变量一律不继承）。
#[cfg(target_os = "linux")]
const LINUX_SESSION_ENV_KEYS: &[&str] = &[
    "HOME",
    "DISPLAY",
    "XAUTHORITY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
];

/// 解析 `/proc/<pid>/environ`（NUL 分隔）：只保留会话必需变量，且必须有非空的
/// `DISPLAY` 或 `WAYLAND_DISPLAY`，否则视为非图形进程。
#[cfg(target_os = "linux")]
fn parse_session_environ(raw: &[u8]) -> Option<Vec<(String, String)>> {
    let mut env: Vec<(String, String)> = Vec::new();
    let mut has_display = false;
    for item in raw.split(|byte| *byte == 0) {
        let Ok(text) = std::str::from_utf8(item) else {
            continue;
        };
        let Some((key, value)) = text.split_once('=') else {
            continue;
        };
        if value.is_empty() || !LINUX_SESSION_ENV_KEYS.contains(&key) {
            continue;
        }
        if key == "DISPLAY" || key == "WAYLAND_DISPLAY" {
            has_display = true;
        }
        env.push((key.to_string(), value.to_string()));
    }
    has_display.then_some(env)
}

/// `/etc/passwd` 的一行 → `(用户名, HOME)`。
#[cfg(target_os = "linux")]
fn parse_passwd_line(line: &str, uid: u32) -> Option<(String, String)> {
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() < 7 {
        return None;
    }
    if fields[2].parse::<u32>().ok()? != uid {
        return None;
    }
    let name = fields[0];
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), fields[5].to_string()))
}

#[cfg(target_os = "linux")]
fn passwd_entry(uid: u32) -> Option<(String, String)> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|line| parse_passwd_line(line, uid))
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u32>().ok())
        })
        .map(|uid| uid == 0)
        .unwrap_or(false)
}

/// 解析 `/proc` 扫描结果：忽略系统 greeter 账号，优先选 `XDG_SESSION_TYPE=x11` 的普通用户，
/// 否则退回第一个带 DISPLAY/WAYLAND_DISPLAY 的普通登录用户会话。
#[cfg(any(target_os = "linux", test))]
fn pick_linux_session_with<F>(
    candidates: Vec<(u32, Vec<(String, String)>)>,
    lookup_user: F,
) -> Option<LinuxGraphicalSession>
where
    F: Fn(u32) -> Option<(String, String)>,
{
    let mut fallback: Option<LinuxGraphicalSession> = None;
    for (uid, env) in candidates {
        let Some((user, passwd_home)) = lookup_user(uid) else {
            continue;
        };
        if is_greeter_user(&user) {
            continue;
        }
        let env_value = |key: &str| env.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        let home = env_value("HOME").unwrap_or(passwd_home);
        let session_type = env_value("XDG_SESSION_TYPE");
        let session_key = linux_session_key(false, &user, &env);
        let session = LinuxGraphicalSession {
            user,
            home,
            env,
            is_greeter: false,
            session_key,
        };
        if session_type.as_deref() == Some("x11") {
            return Some(session);
        }
        if fallback.is_none() {
            fallback = Some(session);
        }
    }
    fallback
}

#[cfg(target_os = "linux")]
fn pick_linux_session(
    candidates: Vec<(u32, Vec<(String, String)>)>,
) -> Option<LinuxGraphicalSession> {
    pick_linux_session_with(candidates, passwd_entry)
}

/// Linux 登录期（LightDM / SDDM / GDM X11）兜底：扫描活跃 Xorg 进程，
/// 取出显示号与 `-auth` 文件路径，以便在未登录用户时仍可于登录界面采集与输入密码。
#[cfg(target_os = "linux")]
fn linux_greeter_xorg_session() -> Option<LinuxGraphicalSession> {
    for entry in std::fs::read_dir("/proc").ok()? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(raw) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let Some((display, xauth)) = parse_xorg_cmdline(&raw) else {
            continue;
        };
        if !std::path::Path::new(&xauth).exists() {
            continue;
        }
        let env = vec![
            ("DISPLAY".to_string(), display),
            ("XAUTHORITY".to_string(), xauth),
            ("HOME".to_string(), "/root".to_string()),
        ];
        let session_key = linux_session_key(true, "root", &env);
        return Some(LinuxGraphicalSession {
            user: "root".to_string(),
            home: "/root".to_string(),
            env,
            is_greeter: true,
            session_key,
        });
    }
    None
}

/// Linux：查找当前已登录的图形会话（普通用户优先，无普通用户时回退 X11 greeter 登录界面）。
///
/// 扫描 `/proc/<pid>/environ`：服务以 root 运行时能读到桌面会话进程的环境
/// （`DISPLAY` / `XAUTHORITY` / `DBUS_SESSION_BUS_ADDRESS` / `XDG_RUNTIME_DIR`）。
#[cfg(target_os = "linux")]
fn linux_graphical_session() -> Option<LinuxGraphicalSession> {
    use std::os::unix::fs::MetadataExt;
    let mut candidates: Vec<(u32, Vec<(String, String)>)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.bytes().all(|byte| byte.is_ascii_digit()) {
                continue;
            }
            let pid_dir = entry.path();
            let Ok(meta) = std::fs::metadata(&pid_dir) else {
                continue;
            };
            let uid = meta.uid();
            if uid == 0 {
                continue;
            }
            let Ok(raw) = std::fs::read(pid_dir.join("environ")) else {
                continue;
            };
            if let Some(env) = parse_session_environ(&raw) {
                candidates.push((uid, env));
            }
        }
    }
    pick_linux_session(candidates).or_else(linux_greeter_xorg_session)
}

/// 计算当前 `com.mobihop.remote-desktop` 应附着的图形会话标识，用于检测登录/切换用户漂移。
fn current_desktop_session_key() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if is_root() && std::env::var_os("DISPLAY").is_none() {
            return linux_graphical_session().map(|s| s.session_key);
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        if macos_is_root() {
            return macos_console_session().map(|(uid, _, _)| format!("macos:uid={uid}"));
        }
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Companion stderr 的保留上限（只留尾部）。
///
/// Companion 把「跳进交互会话失败」「二进制加载失败」这类**只有它自己知道**的原因
/// 写到 stderr；宿主以前直接 `Stdio::null()` 丢掉，等于把失败原因吞了。
/// 这里保留尾部若干字节，启动失败时一并报给调用方。
const STDERR_TAIL_BYTES: usize = 8 * 1024;

/// RD21.21：终止子进程进程树（Windows: `taskkill /T /F`；其余平台回退直接 kill）。
///
/// RD companion 会在 Windows 上把自己重拉起进交互会话（父进程只是 session0 代理）：
/// 只 kill 父进程会留下持有监听端口的孤儿子进程，插件启停/超时回收全部失效
/// （真机实证：停被控端口一直被占、主控端永久连不上）。
fn kill_tree(child: &mut Child) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGKILL: i32 = 9;
        // Linux/macOS 下 companion 在独立进程组里（`process_group(0)`），直接用
        // POSIX `kill(-pgid, SIGKILL)` 终止整棵进程树；避免调用外部 `/usr/bin/kill -KILL -<pid>`
        // 时因缺少 `--` 被 procps-ng 当成选项解析而静默返回 0 却未杀掉任何进程。
        // 随后始终回落到 `child.kill()` 兜底。
        if let Ok(pid) = i32::try_from(child.id()) {
            if pid > 0 {
                unsafe {
                    let _ = kill(-pid, SIGKILL);
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let pid = child.id().to_string();
        let taskkill = std::env::var_os("SystemRoot")
            .map(|r| {
                std::path::PathBuf::from(r)
                    .join("System32")
                    .join("taskkill.exe")
            })
            .unwrap_or_else(|| std::path::PathBuf::from("taskkill.exe"));
        let killed = std::process::Command::new(&taskkill)
            .args(["/PID", &pid, "/T", "/F"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if killed {
            return;
        }
    }
    let _ = child.kill();
}

/// 直接以当前进程身份拉起 companion（Windows / 普通用户 dev 模式 / 非图形插件）。
fn direct_companion_command(plugin: &LoadedPlugin, executable: &std::path::Path) -> Command {
    let mut cmd = Command::new(executable);
    cmd.current_dir(&plugin.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("MHOP_PLUGIN_ID", &plugin.manifest().id)
        .env("MHOP_COMPANION", "1")
        .env("MHOP_RPC_VERSION", "1");
    // Phase 3：仅当插件显式声明并获批 `native.data_dir` 时才注入宿主数据目录，
    // 用于兼容既有 `<data_dir>/relay-secrets/` 等本机数据；其它插件保持 env_clear。
    if plugin.manifest().permissions.native_data_dir
        && plugin.plugin.granted.allows("native.data_dir")
    {
        cmd.env("MHOP_DATA_DIR", plugin.data_dir());
    }
    #[cfg(windows)]
    // P1-17：除系统根与临时目录外，补齐用户 profile、公共目录与 Program Files/PATH，
    // 否则下载/收件箱等默认目录退化为 TEMP，且 Edge/Chrome `--app` 无法定位。
    for key in [
        "SystemRoot",
        "WINDIR",
        "SystemDrive",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "PUBLIC",
        "ProgramData",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "CommonProgramFiles",
        "LOCALAPPDATA",
        "APPDATA",
        "PATH",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    // H-2：非 Windows 平台保留最小会话环境，否则 `$HOME` 缺失导致默认下载目录
    // 退化、xdg-open 找不到 DISPLAY/DBUS/WAYLAND_DISPLAY 而无法打开浏览器。
    #[cfg(not(windows))]
    for key in [
        "HOME",
        "USER",
        "LOGNAME",
        "PATH",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XAUTHORITY",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Companion stderr 的尾部缓冲（跨线程共享）。
#[derive(Clone, Default)]
struct StderrTail {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl StderrTail {
    fn push(&self, chunk: &[u8]) {
        let mut buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        buf.extend_from_slice(chunk);
        if buf.len() > STDERR_TAIL_BYTES {
            let excess = buf.len() - STDERR_TAIL_BYTES;
            buf.drain(..excess);
        }
    }

    fn text(&self) -> String {
        let buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&buf)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

/// 一个已启动并完成 initialize 握手的 Companion。
pub struct NativeCompanion {
    child: Child,
    stdin: ChildStdin,
    responses: Receiver<String>,
    reader: Option<std::thread::JoinHandle<()>>,
    stderr_reader: Option<std::thread::JoinHandle<()>>,
    stderr_tail: StderrTail,
    next_id: u64,
    timeout: Duration,
    alive: bool,
    /// 启动时绑定的图形会话标识（Linux greeter/user 或 macOS Aqua uid），用于检测登录后平滑切换。
    session_key: Option<String>,
    /// 授权快照；每次请求前复核，撤销后立即停用。
    plugin: LoadedPlugin,
}

impl NativeCompanion {
    /// 启动 Manifest 指定的本地可执行文件，并完成 `initialize` 握手。
    ///
    /// **失败即失败**：二进制缺失 / 不可执行 / 权限不足 / 握手失败 / 子进程启动后
    /// 立刻退出，一律返回错误，并把子进程的退出码与 stderr 尾部带出去。
    /// 绝不允许「进程没起来」被上层当成「已启动」。
    pub fn start(plugin: &LoadedPlugin) -> Result<Self, RuntimeError> {
        plugin.revalidate()?;
        plugin.require_runtime(Runtime::NativeCompanion)?;
        plugin.require("native.rpc")?;
        let executable = plugin.entrypoint()?;
        // macOS 的远程桌面采集/输入注入必须运行在登录用户的 Aqua 会话里：
        // 由 root LaunchDaemon 直接拉起时 CGDisplayCreateImage 会反复超时（0 帧），
        // 即使 TCC 已对 MobiHop.app 放行。这里通过 launchctl asuser 把 Companion
        // 托管给 `/Applications/MobiHop.app/Contents/MacOS/mobihop __spawn-companion`，
        // 由它作为父进程再拉起 Companion：既进入用户 GUI 会话，又让 TCC 负责进程
        // 仍是 MobiHop.app（沿用用户已授予的屏幕录制/辅助功能权限）。
        #[cfg(target_os = "macos")]
        let mac_console = if plugin.manifest().id == "com.mobihop.remote-desktop" {
            match macos_console_session() {
                Some(sess) => Some(sess),
                None if macos_is_root() => {
                    // root LaunchDaemon 在 loginwindow 未登录态无法进入 Aqua 采集，
                    // 返回可恢复错误，等待上层快速巡检在用户登录后自动切入 Aqua 会话。
                    return Err(RuntimeError::Backend(
                        "console_loginwindow: waiting for macOS console user login".into(),
                    ));
                }
                None => None,
            }
        } else {
            None
        };
        #[cfg(not(target_os = "macos"))]
        let mac_console: Option<(String, String, String)> = None;
        #[cfg(target_os = "macos")]
        let launched_session_key: Option<String> = mac_console
            .as_ref()
            .map(|(uid, _, _)| format!("macos:uid={uid}"));
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let launched_session_key: Option<String> = None;
        // Linux：remote-desktop 采集/注入必须运行在已登录用户的图形会话或 X11 greeter 登录界面。
        #[cfg(target_os = "linux")]
        let linux_session = if plugin.manifest().id == "com.mobihop.remote-desktop"
            && is_root()
            && std::env::var_os("DISPLAY").is_none()
        {
            match linux_graphical_session() {
                Some(session) => Some(session),
                None => {
                    return Err(RuntimeError::Backend(
                        "remote-desktop 需要已登录的图形会话或活跃 X11 登录界面（未找到 DISPLAY）"
                            .into(),
                    ));
                }
            }
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let launched_session_key: Option<String> =
            linux_session.as_ref().map(|s| s.session_key.clone());

        let mut command = if let Some((uid, user, home)) = mac_console {
            let self_exe = std::env::current_exe().map_err(|e| {
                RuntimeError::Backend(format!("cannot resolve current mobihop executable: {e}"))
            })?;
            let mut cmd = Command::new("/bin/launchctl");
            cmd.current_dir(&plugin.root)
                .arg("asuser")
                .arg(&uid)
                .arg("/usr/bin/sudo")
                .arg("-n")
                .arg("-u")
                .arg(&user)
                .arg("--")
                .arg("/usr/bin/env")
                .arg(format!("HOME={home}"))
                .arg(format!("USER={user}"))
                .arg(format!("LOGNAME={user}"))
                .arg("PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin")
                .arg(format!("MHOP_PLUGIN_ID={}", plugin.manifest().id))
                .arg("MHOP_COMPANION=1")
                .arg("MHOP_RPC_VERSION=1");
            if plugin.manifest().permissions.native_data_dir
                && plugin.plugin.granted.allows("native.data_dir")
            {
                cmd.arg(format!("MHOP_DATA_DIR={}", plugin.data_dir().display()));
            }
            cmd.arg(&self_exe).arg("__spawn-companion").arg(&executable);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .env_clear();
            cmd
        } else {
            #[cfg(target_os = "linux")]
            {
                match linux_session {
                    Some(session) if session.is_greeter => {
                        // X11 greeter 登录界面（LightDM/SDDM/GDM X11）：以 root + DISPLAY + XAUTHORITY 拉起。
                        let mut cmd = direct_companion_command(plugin, &executable);
                        cmd.env("HOME", &session.home);
                        for (key, value) in &session.env {
                            cmd.env(key, value);
                        }
                        cmd
                    }
                    Some(session) => {
                        let mut cmd = Command::new("/usr/sbin/runuser");
                        cmd.current_dir(&plugin.root)
                            .arg("-u")
                            .arg(&session.user)
                            .arg("--")
                            .arg("/usr/bin/env")
                            .arg("-i")
                            .arg(format!("HOME={}", session.home))
                            .arg(format!("USER={}", session.user))
                            .arg(format!("LOGNAME={}", session.user))
                            .arg(
                                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                            );
                        for (key, value) in &session.env {
                            if matches!(key.as_str(), "HOME" | "USER" | "LOGNAME") {
                                continue;
                            }
                            cmd.arg(format!("{key}={value}"));
                        }
                        cmd.arg(format!("MHOP_PLUGIN_ID={}", plugin.manifest().id))
                            .arg("MHOP_COMPANION=1")
                            .arg("MHOP_RPC_VERSION=1");
                        if plugin.manifest().permissions.native_data_dir
                            && plugin.plugin.granted.allows("native.data_dir")
                        {
                            cmd.arg(format!("MHOP_DATA_DIR={}", plugin.data_dir().display()));
                        }
                        cmd.arg(&executable);
                        cmd.stdin(Stdio::piped())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped())
                            .env_clear();
                        cmd
                    }
                    None => direct_companion_command(plugin, &executable),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                direct_companion_command(plugin, &executable)
            }
        };

        // Linux/macOS：companion 放进独立进程组（pgid = pid），kill_tree 可整组回收
        // （runuser / launchctl asuser + sudo 父进程被杀时不至于留下孤儿持有管道或端口）。
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }

        let mut child = command.spawn().map_err(|e| {
            RuntimeError::Backend(format!(
                "cannot start native companion {}: {e} \
                 (check that the plugin package is complete, the entrypoint exists and is executable, \
                 and that this account may run it)",
                executable.display()
            ))
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RuntimeError::Protocol("companion stdin unavailable".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RuntimeError::Protocol("companion stdout unavailable".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| RuntimeError::Protocol("companion stderr unavailable".into()))?;
        let (tx, responses) = mpsc::channel();
        let plugin_id_for_reader = plugin.manifest().id.clone();
        let reader = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_line_capped(&mut reader, MAX_LINE_BYTES) {
                    Ok(Some(line)) => {
                        if tx.send(line).is_err() {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(error) => {
                        tracing::warn!(
                            plugin_id = %plugin_id_for_reader,
                            error = %error,
                            "native companion stdout reader stopped on error"
                        );
                        return;
                    }
                }
            }
        });
        // stderr 不再丢弃：它是「为什么没起来」的唯一来源（session 0 跳转失败、
        // DLL 加载失败、依赖缺失……）。
        let stderr_tail = StderrTail::default();
        let stderr_reader = {
            let tail = stderr_tail.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => tail.push(&buf[..n]),
                    }
                }
            })
        };

        let mut companion = Self {
            child,
            stdin,
            responses,
            reader: Some(reader),
            stderr_reader: Some(stderr_reader),
            stderr_tail,
            next_id: 1,
            timeout: DEFAULT_TIMEOUT,
            alive: true,
            session_key: launched_session_key,
            plugin: plugin.clone(),
        };
        // 握手失败必须失败即失败：补上子进程退出码与 stderr，再把进程收干净。
        if let Err(error) = companion.request(
            "initialize",
            json!({
                "protocolVersion": 1,
                "pluginId": plugin.manifest().id,
                "pluginVersion": plugin.manifest().version
            }),
        ) {
            let detail = companion.failure_detail();
            companion.stop();
            return Err(RuntimeError::Backend(format!(
                "native companion failed to start: {error}{detail}"
            )));
        }
        Ok(companion)
    }

    /// 启动失败时的可行动细节：子进程状态 + stderr 尾部。
    ///
    /// 退出码必须**确定性地**拿到：状态还没落定时先把子进程收掉再取退出码
    /// （我们已经在失败路径上，绝不留下「起不来但还在跑」的孤儿进程），
    /// 也不靠「等一会儿说不定就退出了」这种会抖动的轮询。
    fn failure_detail(&mut self) -> String {
        let mut detail = String::new();
        let status = match self.child.try_wait() {
            Ok(Some(status)) => Some(status),
            Ok(None) => {
                kill_tree(&mut self.child);
                self.child.wait().ok()
            }
            Err(_) => None,
        };
        match status {
            Some(status) => {
                detail.push_str(&format!("; companion exited with {status}"));
            }
            None => {
                detail.push_str("; cannot read the companion exit state");
            }
        }
        if let Some(reader) = self.stderr_reader.take() {
            let _ = reader.join();
        }
        let stderr = self.stderr_tail.text();
        if !stderr.is_empty() {
            detail.push_str(&format!("; companion stderr: {stderr}"));
        }
        detail
    }

    pub fn list_tools(&mut self) -> Result<Vec<RuntimeTool>, RuntimeError> {
        let result = self.request("tools/list", json!({}))?;
        let tools = result
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| RuntimeError::Protocol("tools/list result has no tools array".into()))?;
        Ok(tools.iter().filter_map(parse_companion_tool).collect())
    }

    pub fn call_tool(&mut self, name: &str, args: &Value) -> Result<Value, RuntimeError> {
        self.request("tools/call", json!({ "name": name, "arguments": args }))
    }

    /// 调整后续请求的超时；握手仍使用默认值。
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// 非阻塞读取子进程当前退出状态与 stderr 尾部摘要（供上层日志排查无声退出/重启）。
    pub(crate) fn last_exit_summary(&mut self) -> String {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => status.to_string(),
            Ok(None) => "still_running".to_string(),
            Err(e) => format!("wait_err:{e}"),
        };
        let stderr = self.stderr_tail.text();
        let stderr_trimmed = if stderr.len() > 512 {
            let start = stderr.len() - 512;
            let mut idx = start;
            while idx < stderr.len() && !stderr.is_char_boundary(idx) {
                idx += 1;
            }
            &stderr[idx..]
        } else {
            stderr.as_str()
        };
        let pid = self.child.id();
        if stderr_trimmed.is_empty() {
            format!("pid={pid} status={status}")
        } else {
            format!("pid={pid} status={status} stderr={stderr_trimmed}")
        }
    }

    /// 标记进程不可用并立即终止回收。
    ///
    /// 协议损坏（非法 JSON / 过多不匹配响应）、请求写入失败或超时之后，对端
    /// 已无法继续按行 JSON-RPC 协作：只把 `alive` 置 false 而不杀进程，子进程
    /// 会以孤儿身份一直驻留到插件被重载/卸载。这里统一终止并 `wait` 回收，
    /// 并在 kill 前记录原因与 stderr 尾部，避免无声杀进程难以归因。
    fn terminate(&mut self, reason: &str) {
        let stderr = self.stderr_tail.text();
        tracing::warn!(
            plugin_id = %self.plugin.manifest().id,
            pid = self.child.id(),
            reason,
            stderr_tail = %stderr,
            "terminating native companion process tree"
        );
        self.alive = false;
        kill_tree(&mut self.child);
        let _ = self.child.wait();
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, RuntimeError> {
        if !self.alive {
            return Err(RuntimeError::ProcessExited);
        }
        let tool_name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        // 撤销/停用后 Companion 不得继续代执行：先复核授权，再终止进程。
        if let Err(error) = self.plugin.revalidate() {
            self.terminate(&format!("revalidate_failed: {error}"));
            return Err(error);
        }
        let started = Instant::now();
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let mut line = serde_json::to_vec(&request)
            .map_err(|e| RuntimeError::Protocol(format!("serialize request: {e}")))?;
        line.push(b'\n');
        if let Err(error) = self.stdin.write_all(&line).and_then(|_| self.stdin.flush()) {
            self.terminate(&format!(
                "stdin_write_failed method={method} tool={tool_name} elapsed_ms={} err={error}",
                started.elapsed().as_millis()
            ));
            return Err(error.into());
        }

        // 绝对截止：旧实现每收到一行不匹配响应就用完整 timeout 重新等待，
        // 对端只要持续输出无关行（日志误入 stdout、洪泛通知）就能把请求无限拖住，
        // 上层槽位锁被一直占着，控制面状态查询跟着卡死。现在整次请求共用一个截止点。
        let deadline = started + self.timeout;
        let mut unmatched: u32 = 0;
        loop {
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) if !remaining.is_zero() => remaining,
                _ => {
                    self.terminate(&format!(
                        "timeout method={method} tool={tool_name} timeout_ms={} elapsed_ms={}",
                        self.timeout.as_millis(),
                        started.elapsed().as_millis()
                    ));
                    return Err(RuntimeError::Timeout);
                }
            };
            let line = match self.responses.recv_timeout(remaining) {
                Ok(line) => line,
                Err(RecvTimeoutError::Timeout) => {
                    // 超时后不能把进程留在后台：后续响应无法与请求匹配，
                    // 进程会一直驻留。直接终止并回收（停止子进程泄漏）。
                    self.terminate(&format!(
                        "timeout method={method} tool={tool_name} timeout_ms={} elapsed_ms={}",
                        self.timeout.as_millis(),
                        started.elapsed().as_millis()
                    ));
                    return Err(RuntimeError::Timeout);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.alive = false;
                    let summary = self.last_exit_summary();
                    tracing::warn!(
                        plugin_id = %self.plugin.manifest().id,
                        method,
                        tool = %tool_name,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        exit = %summary,
                        "native companion stdout disconnected during request"
                    );
                    return Err(RuntimeError::ProcessExited);
                }
            };
            let value: Value = match serde_json::from_str(&line) {
                Ok(value) => value,
                Err(e) => {
                    // 协议已损坏：立即终止回收，不能留一个还在跑但对所有请求
                    // 都只会报 ProcessExited 的子进程。
                    self.terminate(&format!(
                        "invalid_json method={method} tool={tool_name} err={e}"
                    ));
                    return Err(RuntimeError::Protocol(format!(
                        "companion sent invalid JSON: {e}"
                    )));
                }
            };
            if value.get("id").and_then(Value::as_u64) != Some(id) {
                // 过期响应或对端主动通知；继续等待匹配 id（有上限，见 MAX_UNMATCHED_LINES）。
                unmatched = unmatched.saturating_add(1);
                if unmatched > MAX_UNMATCHED_LINES {
                    self.terminate(&format!(
                        "too_many_unmatched method={method} tool={tool_name} count={unmatched}"
                    ));
                    return Err(RuntimeError::Protocol(format!(
                        "companion sent too many ({unmatched}) unmatched responses"
                    )));
                }
                continue;
            }
            if let Some(error) = value.get("error") {
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("companion JSON-RPC error");
                return Err(RuntimeError::Protocol(message.to_string()));
            }
            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// 子进程是否已正常退出（退出码 0，例如会话切换主动退出交回宿主重拉）。
    pub(crate) fn exited_cleanly(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(status)) if status.success())
    }

    /// 检查当前实时图形会话是否与启动时不同（仅对远程桌面生效，用于登录后平滑切换）。
    pub(crate) fn session_drifted(&self) -> bool {
        if self.plugin.manifest().id != "com.mobihop.remote-desktop" {
            return false;
        }
        let Some(ref launched) = self.session_key else {
            return false;
        };
        matches!(current_desktop_session_key(), Some(ref now) if now != launched)
    }

    /// 子进程是否仍在运行（诊断 / 测试用）。
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// 终止进程并回收资源；幂等且带超时保护，避免子进程异常驻留时永久阻塞。
    pub fn stop(&mut self) {
        self.alive = false;
        kill_tree(&mut self.child);
        let started = Instant::now();
        let deadline = Duration::from_secs(2);
        let mut retried_kill = false;
        let exited = loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break true,
                Ok(None) => {
                    let elapsed = started.elapsed();
                    if elapsed >= deadline {
                        break false;
                    }
                    if !retried_kill && elapsed >= Duration::from_millis(200) {
                        kill_tree(&mut self.child);
                        retried_kill = true;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break true,
            }
        };
        if exited {
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
            if let Some(reader) = self.stderr_reader.take() {
                let _ = reader.join();
            }
        } else {
            tracing::warn!(
                plugin_id = %self.plugin.manifest().id,
                pid = self.child.id(),
                "native companion did not exit within 2s after kill_tree; detaching pipe readers"
            );
            let _ = self.reader.take();
            let _ = self.stderr_reader.take();
        }
    }
}

impl Drop for NativeCompanion {
    fn drop(&mut self) {
        self.stop();
    }
}

fn parse_companion_tool(value: &Value) -> Option<RuntimeTool> {
    let name = value.get("name")?.as_str()?;
    if name.is_empty()
        || name.len() > 128
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(RuntimeTool {
        name: name.to_string(),
        description: value
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("Native companion tool")
            .to_string(),
        input_schema: value
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
    })
}

/// 读取一行，超过 `max` 字节立即报错，避免恶意 Companion 用超长行耗尽内存。
fn read_line_capped<R: BufRead>(reader: &mut R, max: usize) -> std::io::Result<Option<String>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = buf.iter().position(|byte| *byte == b'\n') {
            if out.len() + pos > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "companion response line exceeds limit",
                ));
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            break;
        }
        if out.len() + buf.len() > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "companion response line exceeds limit",
            ));
        }
        let len = buf.len();
        out.extend_from_slice(buf);
        reader.consume(len);
    }
    if out.last() == Some(&b'\r') {
        out.pop();
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// 把 Companion 的工具注册进 MCP 桥接器。
///
/// 返回**真正注册成功**的工具（重名工具不注册，也不能在卸载时误删别人的工具）。
///
/// H-8 路径守卫：companion 是**独立本机进程、没有 OS 沙箱**，所以任何带 `path`
/// 参数的 companion 工具在转发前都要先过 **智能体沙箱的授权目录**（只读）。
/// 这一条不是审批关卡（运行时零关卡），而是防止插件工具被当成任意文件读取器。
pub fn register_native_tools(
    bridge: &McpBridge,
    companion: Arc<Mutex<NativeCompanion>>,
) -> Result<Vec<RuntimeTool>, RuntimeError> {
    let tools = companion
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .list_tools()?;
    let mut registered = Vec::with_capacity(tools.len());
    for tool in tools {
        let proxy = Arc::new(NativeToolProxy {
            companion: companion.clone(),
            tool: tool.name.clone(),
            guard: PathGuard {
                sandbox: bridge.sandbox(),
            },
        });
        if bridge.register_tool_handler(
            &tool.name,
            tool.description.clone(),
            ToolPermission::Execute,
            tool.input_schema.clone(),
            proxy,
        ) {
            registered.push(tool);
        } else {
            tracing::warn!(tool = %tool.name, "native tool name already taken; skipped");
        }
    }
    Ok(registered)
}

struct NativeToolProxy {
    companion: Arc<Mutex<NativeCompanion>>,
    tool: String,
    /// H-8：路径守卫（实时沙箱策略）。
    guard: PathGuard,
}

/// H-8：companion 工具的路径守卫。
///
/// companion 是**独立本机进程、没有 OS 沙箱**，所以带 `path` 参数的工具在转发前
/// 必须先过智能体沙箱的授权目录（只读）。这不是审批关卡（运行时零关卡），
/// 而是防止插件工具被当成任意文件读取器。
struct PathGuard {
    sandbox: mobihop_agent::remote::LiveSandbox,
}

impl PathGuard {
    fn check(&self, args: &Value) -> Result<(), String> {
        // H-4：除 `path` 外也检查 `downloadDir` 等路径类参数，
        // 防止 Agent 借 open_ui 的下载目录绕过智能体授权目录写入文件。
        for (field, reject_empty) in [("path", true), ("downloadDir", false)] {
            let Some(raw) = args.get(field).and_then(Value::as_str) else {
                continue;
            };
            if raw.trim().is_empty() {
                if reject_empty {
                    return Err(format!("{field} 不能为空"));
                }
                continue;
            }
            self.sandbox
                .current()
                .policy()
                .check_path(std::path::Path::new(raw), false)
                .map_err(|error| format!("{field} 不在智能体授权目录内：{error}"))?;
        }
        Ok(())
    }
}

impl LocalToolHandler for NativeToolProxy {
    fn call<'a>(&'a self, args: &'a Value) -> mobihop_agent::mcp::BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(error) = self.guard.check(args) {
                return ToolResult::err(error);
            }
            let mut companion = self.companion.lock().unwrap_or_else(|e| e.into_inner());
            match companion.call_tool(&self.tool, args) {
                Ok(value) => ToolResult::ok(
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string()),
                ),
                Err(error) => ToolResult::err(error.to_string()),
            }
        })
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use mobihop_agent::sandbox::{AllowedDir, DirMode, SandboxPolicy};

    fn guard_with_dirs(dirs: Vec<std::path::PathBuf>) -> PathGuard {
        PathGuard {
            sandbox: mobihop_agent::remote::LiveSandbox::new(SandboxPolicy {
                allowed_dirs: dirs
                    .into_iter()
                    .map(|path| AllowedDir {
                        path,
                        mode: DirMode::ReadWrite,
                    })
                    .collect(),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn path_outside_authorized_dirs_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let inside = dir.path().join("ok.txt");
        std::fs::write(&inside, "x").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let blocked = outside.path().join("secret.txt");
        std::fs::write(&blocked, "s").unwrap();

        let guard = guard_with_dirs(vec![dir.path().to_path_buf()]);
        // 授权目录内 ⇒ 放行。
        assert!(guard
            .check(&json!({ "path": inside.display().to_string() }))
            .is_ok());
        // 授权目录外 ⇒ 拒绝（插件工具不得被当成任意文件读取器）。
        let error = guard
            .check(&json!({ "path": blocked.display().to_string() }))
            .unwrap_err();
        assert!(error.contains("不在智能体授权目录内"), "{error}");
        // 空 path ⇒ 拒绝。
        assert!(guard.check(&json!({ "path": "  " })).is_err());
        // H-4：downloadDir 同样必须落在授权目录内。
        assert!(guard
            .check(&json!({ "downloadDir": dir.path().display().to_string() }))
            .is_ok());
        assert!(guard
            .check(&json!({ "downloadDir": outside.path().display().to_string() }))
            .is_err());
        // 空 downloadDir / 省略不拦截。
        assert!(guard.check(&json!({ "downloadDir": "" })).is_ok());
    }

    #[test]
    fn tools_without_path_argument_are_unaffected() {
        let dir = tempfile::tempdir().unwrap();
        let guard = guard_with_dirs(vec![dir.path().to_path_buf()]);
        assert!(guard.check(&json!({ "selfIp": "10.0.0.1" })).is_ok());
        assert!(guard.check(&json!({})).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_session_environ_keeps_only_gui_keys() {
        let raw = b"HOME=/home/u\0DISPLAY=:0\0XAUTHORITY=/home/u/.Xauthority\0\
            DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\0\
            XDG_RUNTIME_DIR=/run/user/1000\0XDG_SESSION_TYPE=x11\0SECRET=drop\0";
        let env = parse_session_environ(raw).expect("应识别为图形会话");
        let map: std::collections::HashMap<_, _> = env.into_iter().collect();
        assert_eq!(map.get("DISPLAY").map(String::as_str), Some(":0"));
        assert_eq!(
            map.get("XAUTHORITY").map(String::as_str),
            Some("/home/u/.Xauthority")
        );
        assert_eq!(map.get("XDG_SESSION_TYPE").map(String::as_str), Some("x11"));
        assert!(!map.contains_key("SECRET"), "无关变量不得带入 companion");
        // 没有 DISPLAY / WAYLAND_DISPLAY 的进程（SSH、系统守护）不是图形会话。
        assert!(parse_session_environ(b"HOME=/root\0PATH=/usr/bin\0").is_none());
        // 空值不算 DISPLAY。
        assert!(parse_session_environ(b"DISPLAY=\0HOME=/home/u\0").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_passwd_line_matches_uid_only() {
        let line = "alice:x:1000:1000:,,,:/home/alice:/bin/bash";
        assert_eq!(
            parse_passwd_line(line, 1000),
            Some(("alice".into(), "/home/alice".into()))
        );
        assert_eq!(parse_passwd_line(line, 0), None);
        assert_eq!(parse_passwd_line("broken", 1000), None);
    }

    #[test]
    fn linux_xorg_cmdline_parses_display_and_auth() {
        let raw = b"/usr/lib/xorg/Xorg\0-core\0:0\0-seat\0seat0\0-auth\0/var/run/lightdm/root/:0\0-nolisten\0tcp\0";
        assert_eq!(
            parse_xorg_cmdline(raw),
            Some((":0".into(), "/var/run/lightdm/root/:0".into()))
        );
        assert_eq!(
            parse_xorg_cmdline(b"/usr/bin/bash\0:0\0-auth\0/tmp/x\0"),
            None
        );
        assert_eq!(parse_xorg_cmdline(b"/usr/lib/xorg/Xorg\0:0\0"), None);
    }

    #[test]
    fn pick_linux_session_skips_greeter_and_prefers_x11_user() {
        let candidates = vec![
            (
                110u32,
                vec![
                    ("DISPLAY".into(), ":0".into()),
                    ("XDG_SESSION_TYPE".into(), "x11".into()),
                ],
            ),
            (
                1000u32,
                vec![
                    ("DISPLAY".into(), ":0".into()),
                    ("XAUTHORITY".into(), "/home/alice/.Xauthority".into()),
                    ("XDG_SESSION_TYPE".into(), "x11".into()),
                ],
            ),
        ];
        let picked = pick_linux_session_with(candidates, |uid| match uid {
            110 => Some(("lightdm".into(), "/var/lib/lightdm".into())),
            1000 => Some(("alice".into(), "/home/alice".into())),
            _ => None,
        })
        .expect("should pick alice over lightdm");
        assert_eq!(picked.user, "alice");
        assert!(!picked.is_greeter);
        assert_eq!(picked.session_key, "user:alice::0:/home/alice/.Xauthority");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn kill_tree_terminates_process_group_including_grandchild() {
        use std::os::unix::process::CommandExt;
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let mut child = Command::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .process_group(0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn process group");
        let pgid = i32::try_from(child.id()).expect("valid pgid");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            unsafe { kill(-pgid, 0) },
            0,
            "process group should exist before kill_tree"
        );
        kill_tree(&mut child);
        let start = Instant::now();
        let exited = loop {
            match child.try_wait() {
                Ok(Some(_)) => break true,
                Ok(None) if start.elapsed() < Duration::from_secs(1) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => break false,
            }
        };
        assert!(exited, "child did not exit within 1s after kill_tree");
        let group_gone = (0..50).any(|_| {
            if unsafe { kill(-pgid, 0) } != 0 {
                true
            } else {
                std::thread::sleep(Duration::from_millis(10));
                false
            }
        });
        assert!(group_gone, "grandchild process group still alive");
    }
}
