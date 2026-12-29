//! 后端运行方式与系统服务生命周期。
//!
//! 桌面端只承认两种后端所有者：
//!
//! - `Service`：系统服务（Windows SCM / systemd）托管，桌面端只是客户端；
//! - `Foreground`：系统服务未安装，桌面端通过 UAC 拉起一个独立的
//!   高权限 `mobihop up` 进程；托盘退出时停止它。
//!
//! 退出行为由所有权决定，而不是再让用户选「常规/服务模式」：
//! 服务所有者在退出时保持运行，前台所有者在退出时停止。
//!
//! 安全边界：桌面端主进程保持普通权限；只有启动前台节点、安装/卸载系统
//! 服务才通过 `crate::elevate` 启动独立提权进程。

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Windows 服务名（与 `mobihop-node::service` 常量一致）。
pub const SERVICE_NAME: &str = "MobiHop";

/// 当前后端由谁托管。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendOwner {
    /// 系统服务托管：退出桌面端不停止。
    Service,
    /// 桌面端拉起的独立前台节点：退出桌面端时停止。
    Foreground,
    /// 启动尚未完成或没有可用后端。
    None,
}

impl BackendOwner {
    pub fn is_service(self) -> bool {
        matches!(self, Self::Service)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Service => "系统服务",
            Self::Foreground => "前台节点",
            Self::None => "未启动",
        }
    }
}

/// 服务当前状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    /// 没有安装（便携版 / 未安装服务）。
    NotInstalled,
    Stopped,
    Running,
    /// 查询失败（权限/SCM 不可用），不能据此判断。
    Unknown,
}

impl ServiceState {
    pub fn is_running(self) -> bool {
        matches!(self, Self::Running)
    }

    pub fn is_installed(self) -> bool {
        matches!(self, Self::Stopped | Self::Running)
    }
}

/// 调用系统命令时隐藏控制台窗口（桌面端是 GUI 子系统，默认会弹出黑窗）。
fn command(program: &str) -> std::process::Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// 解析 `sc query` 输出（`STATE : 4 RUNNING`）。
pub fn parse_sc_state(output: &str) -> ServiceState {
    for line in output.lines() {
        let Some((key, value)) = line.split_once(":") else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("STATE") {
            continue;
        }
        let value = value.trim();
        if value.contains("RUNNING") || value.starts_with("4") {
            return ServiceState::Running;
        }
        if value.contains("STOPPED") || value.starts_with("1") {
            return ServiceState::Stopped;
        }
    }
    ServiceState::Unknown
}

/// 查询服务状态。
pub fn query() -> ServiceState {
    #[cfg(windows)]
    {
        let out = command("sc.exe").args(["query", SERVICE_NAME]).output();
        match out {
            Ok(o) if o.status.success() => parse_sc_state(&String::from_utf8_lossy(&o.stdout)),
            // 1060 = 服务不存在（不是错误，是便携/未安装场景）。
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout).to_string()
                    + &String::from_utf8_lossy(&o.stderr);
                if text.contains("1060") {
                    ServiceState::NotInstalled
                } else {
                    ServiceState::Unknown
                }
            }
            Err(_) => ServiceState::Unknown,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let plist_installed = Path::new(mhop_rpc::paths::MACOS_LAUNCHD_PLIST).is_file();
        if !plist_installed && !launchd_loaded() {
            return ServiceState::NotInstalled;
        }
        match parse_launchd_state(&launchctl_print()) {
            // plist 在但 launchd 里没有加载（`service stop` 就是 bootout）：已安装、已停止。
            ServiceState::Unknown if plist_installed => ServiceState::Stopped,
            state => state,
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if !systemd_unit_installed() {
            return ServiceState::NotInstalled;
        }
        let active = command("systemctl")
            .args(["is-active", "mobihop.service"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        parse_systemd_state(&active, true)
    }
}

/// `launchctl print system/<label>` 的合并输出（失败时也会带出可读原因）。
#[cfg(target_os = "macos")]
fn launchctl_print() -> String {
    let label = format!("system/{}", mhop_rpc::paths::MACOS_LAUNCHD_LABEL);
    match command("launchctl").args(["print", &label]).output() {
        Ok(out) => {
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        }
        Err(error) => format!("launchctl 执行失败: {error}"),
    }
}

/// 解析 `launchctl print` 输出：`state = running` → 运行中；已加载但非 running → 已停止；
/// 「Could not find service」等 → 未知（保留给调用方按失败处理）。
#[cfg(target_os = "macos")]
pub fn parse_launchd_state(output: &str) -> ServiceState {
    let trimmed = output.trim();
    if trimmed.is_empty()
        || trimmed.contains("Could not find service")
        || trimmed.contains("service not found")
        || trimmed.contains("launchctl 执行失败")
        || trimmed.contains("Bad request")
    {
        return ServiceState::Unknown;
    }
    for line in trimmed.lines() {
        if let Some(rest) = line.trim().strip_prefix("state = ") {
            return if rest.trim() == "running" {
                ServiceState::Running
            } else {
                ServiceState::Stopped
            };
        }
    }
    ServiceState::Unknown
}

#[cfg(all(unix, not(target_os = "macos")))]
fn parse_systemd_state(active: &str, installed: bool) -> ServiceState {
    if !installed {
        return ServiceState::NotInstalled;
    }
    match active {
        "active" => ServiceState::Running,
        "inactive" | "failed" => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    }
}

/// systemd 单元是否真实存在。
///
/// 不能只看 `is-active`：单元不存在时它同样输出 `inactive`，会被误判为
/// 「已安装但停止」，随后 `systemctl start` 失败，前台节点永远不会被拉起。
#[cfg(all(unix, not(target_os = "macos")))]
fn systemd_unit_installed() -> bool {
    if let Ok(out) = command("systemctl")
        .args(["show", "-p", "LoadState", "--value", "mobihop.service"])
        .output()
    {
        let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !state.is_empty() {
            return state != "not-found";
        }
    }
    [
        "/etc/systemd/system/mobihop.service",
        "/lib/systemd/system/mobihop.service",
        "/usr/lib/systemd/system/mobihop.service",
    ]
    .iter()
    .any(|path| Path::new(path).is_file())
}

/// 默认节点配置路径。安装包写入 `%ProgramData%\MobiHop\node.toml`；
/// 开发/便携运行时回退到可执行文件旁的 `node.toml`。
pub fn default_config_path() -> PathBuf {
    if let Some(path) = std::env::var_os("MHOP_CONFIG") {
        return PathBuf::from(path);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
        let installed = base.join("MobiHop").join("node.toml");
        if installed.exists() {
            return installed;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let installed = PathBuf::from(mhop_rpc::paths::MACOS_CONFIG_PATH);
        if installed.exists() {
            return installed;
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let installed = PathBuf::from(mhop_rpc::paths::LINUX_CONFIG_PATH);
        if installed.exists() {
            return installed;
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("node.toml")))
        .unwrap_or_else(|| PathBuf::from("mobihop.toml"))
}

/// 节点可执行文件：与桌面端同目录优先，其次 PATH。
pub fn node_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("MHOP_NODE_BIN") {
        return PathBuf::from(path);
    }
    let name = if cfg!(windows) {
        "mobihop.exe"
    } else {
        "mobihop"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(name);
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from(name)
}

/// 确保后端可用，并返回它的所有者。
///
/// 服务已安装：启动服务（若尚未运行）并等待 API；
/// 服务未安装：若 API 已在线则接管为前台节点，否则通过 UAC 拉起一个
/// 独立的 `mobihop up` 进程。
pub fn ensure_backend(api_base: &str, config_path: &Path) -> Result<BackendOwner, String> {
    match query() {
        ServiceState::Running => {
            if wait_api(api_base, Duration::from_secs(90)) {
                Ok(BackendOwner::Service)
            } else {
                Err("系统服务显示运行中，但本地控制 API 未就绪".into())
            }
        }
        ServiceState::Stopped => {
            start()?;
            if wait_api(api_base, Duration::from_secs(120)) {
                // 服务可能因端口被上一次遗留的前台节点占用而启动失败；
                // 此时 API 虽在线，但所有者是前台节点，退出时必须停止它。
                // START_PENDING / 查询失败保持服务所有者，避免误停服务。
                match query() {
                    ServiceState::Stopped => Ok(BackendOwner::Foreground),
                    _ => Ok(BackendOwner::Service),
                }
            } else {
                Err("系统服务已启动，但本地控制 API 未就绪".into())
            }
        }
        ServiceState::NotInstalled => {
            // 可能上次桌面端异常退出，前台节点还在。先接管，避免重复 UAC。
            if wait_api(api_base, Duration::from_millis(600)) {
                return Ok(BackendOwner::Foreground);
            }
            start_foreground(config_path)?;
            if wait_api(api_base, Duration::from_secs(120)) {
                Ok(BackendOwner::Foreground)
            } else {
                Err("前台节点已请求启动，但本地控制 API 未就绪".into())
            }
        }
        ServiceState::Unknown => {
            // 查询失败时不直接放弃：尝试启动服务，最终以 API 是否就绪判定。
            let _ = start();
            if wait_api(api_base, Duration::from_secs(120)) {
                Ok(BackendOwner::Service)
            } else {
                Err("无法查询系统服务状态，且本地控制 API 不可用".into())
            }
        }
    }
}

/// 启动独立前台节点（Windows 走 UAC，Linux 走 pkexec/root）。
pub fn start_foreground(config_path: &Path) -> Result<(), String> {
    let exe = node_binary();
    let args = vec![
        "up".to_string(),
        "--config".to_string(),
        config_path.to_string_lossy().to_string(),
    ];
    crate::elevate::run_as_admin(&exe, &args, false).map(|_| ())
}

/// 停止前台节点。优先用控制 API 的 shutdown 端点，失败再退回 CLI `down`。
///
/// 系统服务所有者不调用此函数；退出桌面端时服务必须继续运行。
pub fn shutdown_foreground(
    api_base: &str,
    token: Option<&str>,
    data_dir: Option<&Path>,
    timeout: Duration,
) -> Result<(), String> {
    let mut first_error: Option<String> = None;
    if let Some(token) = token {
        if let Err(error) = post_shutdown(api_base, token) {
            first_error = Some(error);
        }
    }

    if wait_api_closed(api_base, Duration::from_secs(3)) {
        return Ok(());
    }

    // 控制 API 不可用（或没有 Token）时，退回节点自己的 RPC 停机命令。
    let mut command = self::command(&node_binary().to_string_lossy());
    command.arg("down");
    if let Some(dir) = data_dir {
        command.arg("--data-dir").arg(dir);
    }
    let fallback = command
        .output()
        .map_err(|e| format!("无法执行 mobihop down：{e}"))
        .and_then(|out| {
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "mobihop down 失败：{}{}",
                    String::from_utf8_lossy(&out.stdout).trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        });

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if wait_api_closed(api_base, Duration::from_millis(200)) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    match (fallback, first_error) {
        (Err(error), _) => Err(error),
        (Ok(()), Some(error)) => Err(format!("节点未在超时内停止：{error}")),
        (Ok(()), None) => Err("节点未在超时内停止".into()),
    }
}

fn post_shutdown(api_base: &str, token: &str) -> Result<(), String> {
    let addr = api_addr(api_base).ok_or_else(|| "控制 API 地址无效".to_string())?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("连接控制 API 失败：{e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let request = format!(
        "POST /api/v1/system/shutdown HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("发送 shutdown 请求失败：{e}"))?;
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    if response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200") {
        return Ok(());
    }
    let status = response.lines().next().unwrap_or("无响应").trim();
    Err(format!("shutdown 请求被拒绝：{status}"))
}

fn wait_api_closed(base: &str, timeout: Duration) -> bool {
    let Some(addr) = api_addr(base) else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// 等待旧实例释放数据目录锁（`node.lock`）。
///
/// SCM 已报 Stopped / API 已关闭，都不代表节点进程已经走完停机 reconcile；
/// 锁还握着时立刻拉起前台节点会得到「数据目录已有运行中的实例」。
fn wait_data_lock_released(data_dir: Option<&Path>, timeout: Duration) -> bool {
    let Some(dir) = data_dir else {
        return true;
    };
    let path = dir.join("node.lock");
    let deadline = Instant::now() + timeout;
    loop {
        if !path.exists() || data_lock_free(&path) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `node.lock` 当前是否**没有**被别的实例持有。
///
/// Windows 用「无共享模式打开」探测：运行中的节点（`mobihop-node::instance_lock`）
/// 一直持有 `node.lock` 的文件句柄且默认共享读/写/删除；本探测请求写权限且
/// 不共享任何访问权限，只要有句柄开着就会拿到 `ERROR_SHARING_VIOLATION`（32）。
/// **共享冲突 = 仍被占用**，只有打开成功（或文件已不存在）才算释放。
/// 不依赖 `File::try_lock`（该 API 要求 Rust 1.89，高于本 crate 的 1.82 MSRV）。
#[cfg(windows)]
fn data_lock_free(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;

    match std::fs::OpenOptions::new()
        .write(true)
        .share_mode(0)
        .open(path)
    {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

#[cfg(not(windows))]
fn data_lock_free(path: &Path) -> bool {
    // 非 Windows 沿用真实文件锁（节点持 `flock`）。只读打开即可做 `flock` 探测；
    // 服务账号创建的 `node.lock` 普通用户未必可写，读写打开会 EACCES 而被误判成
    // 「锁未释放」。MSRV 提示只影响声明版本，构建用的工具链已满足。
    #[allow(clippy::incompatible_msrv)]
    match std::fs::OpenOptions::new().read(true).open(path) {
        Ok(file) => match file.try_lock() {
            Ok(()) => true,
            Err(std::fs::TryLockError::WouldBlock) => false,
            Err(std::fs::TryLockError::Error(_)) => false,
        },
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

/// `sc start` 的输出是否代表「SCM 已接受启动」。
///
/// 1056 = 已在运行；1053 = SCM 等待 30s 后返回「启动超时」，但服务仍可能在
/// StartPending 里完成 TUN 初始化（TUN 换名重试可能超过 30s），不能当成失败；
/// 真正的结果由调用方继续探测本地 API 判断。1060 = 未安装。
#[cfg(windows)]
fn sc_start_succeeded(success: bool, text: &str) -> bool {
    success
        || text.contains("1056")
        || text.contains("1053")
        || text.contains("RUNNING")
        || text.contains("START_PENDING")
}

/// 启动服务（已运行视为成功）。
pub fn start() -> Result<(), String> {
    #[cfg(windows)]
    {
        let out = command("sc.exe")
            .args(["start", SERVICE_NAME])
            .output()
            .map_err(|e| format!("无法执行 sc.exe: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if sc_start_succeeded(out.status.success(), &text) {
            return Ok(());
        }
        Err(text.trim().to_string())
    }
    #[cfg(target_os = "macos")]
    {
        // LaunchDaemon 在 system domain：普通用户无法 bootstrap/kickstart，统一经
        // osascript 提权调用节点 CLI 的 `service start`（与 CLI 共用同一实现）。
        if launchd_loaded() {
            return Ok(());
        }
        let exe = node_binary();
        let args = vec!["service".to_string(), "start".to_string()];
        crate::elevate::run_as_admin(&exe, &args, true).map(|_| ())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        match systemctl_action("start") {
            Ok(()) => Ok(()),
            Err(direct_error) => {
                // 非 root 用户直接 systemctl 走 polkit：桌面会话里通常弹认证框，
                // 无 polkit agent 或拒绝时直接失败。失败则退回 pkexec + 节点 CLI 的
                // `service start`（与 macOS 的 osascript 提权同形）。
                let exe = node_binary();
                let args = vec!["service".to_string(), "start".to_string()];
                crate::elevate::run_as_admin(&exe, &args, true)
                    .map(|_| ())
                    .map_err(|e| format!("{direct_error}；提权启动失败：{e}"))
            }
        }
    }
}

/// 直接调用 `systemctl <action> mobihop.service`（不经提权）。
#[cfg(all(unix, not(target_os = "macos")))]
fn systemctl_action(action: &str) -> Result<(), String> {
    let out = command("systemctl")
        .args([action, mhop_rpc::paths::LINUX_SERVICE_UNIT])
        .output()
        .map_err(|e| format!("无法执行 systemctl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// `launchctl print system/<label>` 是否成功（服务已加载，运行或等待中）。
#[cfg(target_os = "macos")]
fn launchd_loaded() -> bool {
    let label = format!("system/{}", mhop_rpc::paths::MACOS_LAUNCHD_LABEL);
    command("launchctl")
        .args(["print", &label])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// 停止服务（未安装/已停止视为成功）。
pub fn stop() -> Result<(), String> {
    #[cfg(windows)]
    {
        let out = command("sc.exe")
            .args(["stop", SERVICE_NAME])
            .output()
            .map_err(|e| format!("无法执行 sc.exe: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() || text.contains("1060") || text.contains("1062") {
            return Ok(());
        }
        Err(text.trim().to_string())
    }
    #[cfg(target_os = "macos")]
    {
        if !launchd_loaded() {
            return Ok(());
        }
        let exe = node_binary();
        let args = vec!["service".to_string(), "stop".to_string()];
        crate::elevate::run_as_admin(&exe, &args, true).map(|_| ())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        match systemctl_action("stop") {
            Ok(()) => Ok(()),
            Err(direct_error) => {
                let exe = node_binary();
                let args = vec!["service".to_string(), "stop".to_string()];
                crate::elevate::run_as_admin(&exe, &args, true)
                    .map(|_| ())
                    .map_err(|e| format!("{direct_error}；提权停止失败：{e}"))
            }
        }
    }
}

/// 安装系统服务（提权独立进程；安装后为 AutoStart）。
pub fn install_service(config_path: &Path) -> Result<(), String> {
    let exe = node_binary();
    let args = vec![
        "service".to_string(),
        "install".to_string(),
        "--config".to_string(),
        config_path.to_string_lossy().to_string(),
    ];
    crate::elevate::run_as_admin(&exe, &args, true).map(|_| ())
}

/// 卸载系统服务（提权独立进程）。
pub fn uninstall_service() -> Result<(), String> {
    let exe = node_binary();
    let args = vec!["service".to_string(), "uninstall".to_string()];
    crate::elevate::run_as_admin(&exe, &args, true).map(|_| ())
}

/// 桌面端托盘的「后台服务」开关：安装并启动，或卸载并切回前台节点。
pub fn switch_service(
    api_base: &str,
    token: Option<&str>,
    data_dir: Option<&Path>,
    config_path: &Path,
) -> Result<BackendOwner, String> {
    let state = query();
    match state {
        ServiceState::NotInstalled => {
            let foreground_online = wait_api(api_base, Duration::from_millis(600));
            // 先只注册服务（不会启动），再停前台节点：UAC 被取消时原网络
            // 仍在运行，不会因为一次失败的安装把用户断网。
            install_service(config_path)?;
            if foreground_online {
                shutdown_foreground(api_base, token, data_dir, Duration::from_secs(8))
                    .map_err(|e| format!("后台服务已安装，但停止前台节点失败：{e}"))?;
                // 停机 reconcile 还要一小段时间；先等数据目录锁释放，服务才能接管。
                if !wait_data_lock_released(data_dir, Duration::from_secs(15)) {
                    return Err("后台服务已安装，但前台节点的数据目录锁未释放；请稍后重试".into());
                }
            }
            if let Err(error) = start() {
                // 服务未能启动时尽量恢复原前台节点；服务已注册，下次启动仍可重试。
                let restore = start_foreground(config_path)
                    .map_err(|e| format!("{error}；恢复前台节点失败：{e}"));
                return match restore {
                    Ok(()) if wait_api(api_base, Duration::from_secs(120)) => {
                        Err(format!("后台服务启动失败（{error}），已恢复前台节点"))
                    }
                    Ok(()) => Err(format!(
                        "后台服务启动失败（{error}），前台节点恢复后 API 仍未就绪"
                    )),
                    Err(error) => Err(error),
                };
            }
            if wait_api(api_base, Duration::from_secs(120)) {
                Ok(BackendOwner::Service)
            } else {
                Err("系统服务已安装，但本地控制 API 未就绪".into())
            }
        }
        ServiceState::Running | ServiceState::Stopped | ServiceState::Unknown => {
            // 服务已停止时，端口可能由上一轮桌面端留下的前台节点占着；
            // 先让它优雅退出，避免卸载后新前台节点因端口冲突起不来。
            if state == ServiceState::Stopped && wait_api(api_base, Duration::from_millis(600)) {
                shutdown_foreground(api_base, token, data_dir, Duration::from_secs(8))
                    .map_err(|e| format!("切换前停止前台节点失败：{e}"))?;
            }
            uninstall_service()?;
            let _ = wait_api_closed(api_base, Duration::from_secs(10));
            if !wait_data_lock_released(data_dir, Duration::from_secs(15)) {
                return Err("系统服务已卸载，但数据目录锁仍被旧实例占用；请稍后重试".into());
            }
            start_foreground(config_path)?;
            if wait_api(api_base, Duration::from_secs(120)) {
                Ok(BackendOwner::Foreground)
            } else {
                // 启动进程失败/退出时不要把用户留在「服务没了、前台也没起来」：
                // 服务已经卸载，尽力把前台节点再拉起一次并给出可操作错误。
                let _ = start_foreground(config_path);
                Err("系统服务已卸载，但前台节点未就绪（已重新尝试启动，请查看日志）".into())
            }
        }
    }
}

/// 轮询本地控制 API，直到可连接或超时。
pub fn wait_api(base: &str, timeout: Duration) -> bool {
    let Some(addr) = api_addr(base) else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(400)).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// 从 `http://127.0.0.1:19900`（或 `http://localhost:19900`）提取 socket 地址
/// （非回环 / 非法输入 / 端口 0 返回 None）。
///
/// 与 `tray::loopback_addr` 接受同一组 `MHOP_API_BASE` 写法：`localhost` 归一化为
/// `127.0.0.1`，否则 `--api-base=http://localhost:19900` 会通过启动校验，却在
/// 后端就绪探测与停机时解析失败。
pub fn api_addr(base: &str) -> Option<std::net::SocketAddr> {
    let rest = base.trim().trim_end_matches('/');
    let rest = rest
        .strip_prefix("http://")
        .or_else(|| rest.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    let authority = authority.rsplit('@').next()?;
    if let Some(port) = authority.strip_prefix("localhost:") {
        let port: u16 = port.parse().ok()?;
        return (port != 0).then(|| std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    }
    let addr: std::net::SocketAddr = authority.parse().ok()?;
    // 控制 API 只应绑定回环；桌面端绝不能把 Token 发往任意主机。
    (addr.ip().is_loopback() && addr.port() != 0).then_some(addr)
}

/// 日志目录（失败提示里展示 `service.log` 位置用）。
///
/// - Windows：`%PROGRAMDATA%\MobiHop`（服务端把 `service.log` 与 `service-error.log`
///   都写在此，不是 `logs` 子目录）；
/// - Linux：`/var/log/mobihop`（systemd 收集的 stdout/stderr）；`service-error.log`
///   由服务包装器写在配置文件同目录 `/etc/mobihop`；
/// - macOS：`/Library/Logs/MobiHop`（launchd 日志）；`service-error.log` 在配置同目录。
pub fn log_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
        base.join("MobiHop")
    }
    #[cfg(target_os = "macos")]
    {
        // LaunchDaemon：`mobihop up` 的 stdout/stderr 重定向到 /Library/Logs/MobiHop。
        PathBuf::from(mhop_rpc::paths::MACOS_LOG_DIR)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // systemd 单元把 `mobihop up` 的 stdout/stderr 追加到 /var/log/mobihop。
        PathBuf::from(mhop_rpc::paths::LINUX_LOG_DIR)
    }
}

/// 桌面端日志文件的首选路径（`<log_dir>/desktop.log`）。
pub fn desktop_log_path() -> PathBuf {
    log_dir().join("desktop.log")
}

/// 首选日志不可写时的回退路径（普通用户可写）：
/// - macOS：`~/Library/Logs/MobiHop/desktop.log`；
/// - Linux：`$XDG_STATE_HOME/mobihop/desktop.log`，缺省 `~/.local/state/mobihop/desktop.log`。
pub fn desktop_log_fallback() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|home| home.join("Library/Logs/MobiHop/desktop.log"))
    }
    #[cfg(target_os = "linux")]
    {
        linux_state_log_path(
            std::env::var_os("XDG_STATE_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }
    #[cfg(target_os = "windows")]
    {
        // Windows：%PROGRAMDATA%\MobiHop 由服务/提权安装器创建，其中 desktop.log
        // 可能是管理员属主、普通用户只读；回退到用户自己的 LocalAppData。
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .map(|home| home.join("AppData").join("Local"))
            });
        local.map(|base| base.join("MobiHop").join("logs").join("desktop.log"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

/// Linux 桌面端普通用户可写的状态目录（`$XDG_STATE_HOME/mobihop`，缺省
/// `~/.local/state/mobihop`）。窗口几何等非关键桌面状态写这里，避免写 `/var/lib/mobihop` 权限不足。
#[cfg(target_os = "linux")]
pub fn desktop_state_dir() -> Option<PathBuf> {
    desktop_log_fallback().and_then(|path| path.parent().map(PathBuf::from))
}

/// macOS 桌面端普通用户可写的状态目录（`~/Library/Application Support/MobiHop`）。
/// 数据目录 `/Library/Application Support/MobiHop/data` 属主为 root 服务，普通用户不可写。
#[cfg(target_os = "macos")]
pub fn desktop_state_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|home| home.join("Library/Application Support/MobiHop"))
}

/// Linux 回退日志路径的纯函数（便于单测）：`XDG_STATE_HOME` 必须是绝对路径才采用
/// （XDG Base Directory 规范），否则退回 `$HOME/.local/state`。
pub fn linux_state_log_path(
    xdg_state_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let base = xdg_state_home
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            home.map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(".local/state"))
        })?;
    Some(base.join("mobihop").join("desktop.log"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn sc_start_timeout_is_pending_not_failure() {
        assert!(sc_start_succeeded(
            false,
            "错误 1053: 服务没有及时响应启动请求"
        ));
        assert!(sc_start_succeeded(
            false,
            "SERVICE_NAME: MobiHop STATE: 2 START_PENDING"
        ));
        assert!(sc_start_succeeded(true, ""));
        assert!(!sc_start_succeeded(false, "错误 1060: 指定的服务未安装"));
    }

    #[test]
    fn parses_running_and_stopped() {
        let running = "SERVICE_NAME: MobiHop\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : 4  RUNNING\n";
        assert_eq!(parse_sc_state(running), ServiceState::Running);
        let stopped = "        STATE              : 1  STOPPED\n";
        assert_eq!(parse_sc_state(stopped), ServiceState::Stopped);
        assert_eq!(parse_sc_state("garbage"), ServiceState::Unknown);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_state_parsing() {
        let running = "system/dev.mobihop.node = {\n\tactive count = 3\n\tstate = running\n}";
        assert_eq!(parse_launchd_state(running), ServiceState::Running);
        assert_eq!(
            parse_launchd_state("system/dev.mobihop.node = {\n\tstate = waiting\n}"),
            ServiceState::Stopped
        );
        assert_eq!(
            parse_launchd_state("Could not find service \"dev.mobihop.node\" in domain for system"),
            ServiceState::Unknown
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn systemd_missing_unit_is_not_a_stopped_service() {
        assert_eq!(
            parse_systemd_state("inactive", false),
            ServiceState::NotInstalled
        );
        assert_eq!(parse_systemd_state("inactive", true), ServiceState::Stopped);
        assert_eq!(parse_systemd_state("active", true), ServiceState::Running);
        assert_eq!(
            parse_systemd_state("activating", true),
            ServiceState::Unknown
        );
    }

    #[test]
    fn owner_decides_exit_behavior() {
        assert!(BackendOwner::Service.is_service());
        assert!(!BackendOwner::Foreground.is_service());
        assert_eq!(BackendOwner::Service.label(), "系统服务");
        assert_eq!(BackendOwner::Foreground.label(), "前台节点");
    }

    #[test]
    fn api_addr_requires_explicit_loopback_port() {
        assert_eq!(
            api_addr("http://127.0.0.1:19900"),
            Some("127.0.0.1:19900".parse().unwrap())
        );
        // `localhost` 与 `tray::loopback_addr` 同义，归一化到 127.0.0.1（否则
        // 启动校验通过后 wait_api 永远失败）。
        assert_eq!(
            api_addr("http://localhost:19900/"),
            Some("127.0.0.1:19900".parse().unwrap())
        );
        assert_eq!(
            api_addr("http://[::1]:19900"),
            Some("[::1]:19900".parse().unwrap())
        );
        assert!(api_addr("http://127.0.0.1:0").is_none(), "端口 0 不可探测");
        assert!(api_addr("http://localhost:0").is_none(), "端口 0 不可探测");
        assert!(api_addr("https://example.com").is_none(), "缺少端口");
        assert!(
            api_addr("http://192.0.2.1:19900").is_none(),
            "非回环地址必须拒绝"
        );
        assert!(api_addr("").is_none());
    }

    /// 运行中的节点会一直持有 `node.lock` 文件句柄（并发 flock）。探测函数必须把
    /// 「仍被占用」判成 false，「句柄释放后」判成 true——此前 Windows 分支把共享冲突
    /// 当成空闲，导致卸载服务/停前台节点后立刻启动新实例撞上「已有运行中的实例」。
    #[test]
    fn data_lock_free_detects_held_lock_file() {
        let dir = std::env::temp_dir().join(format!(
            "mhop-desktop-lock-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.lock");
        assert!(data_lock_free(&path), "文件不存在时应视为空闲");
        {
            let held = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&path)
                .unwrap();
            #[allow(clippy::incompatible_msrv)]
            held.try_lock().expect("测试需持有与节点相同的文件锁");
            assert!(!data_lock_free(&path), "句柄仍被占用时不得判定为已释放");
        }
        assert!(data_lock_free(&path), "句柄释放后应判定为空闲");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_fallback_log_uses_xdg_state_then_home() {
        use std::ffi::OsStr;
        // XDG_STATE_HOME 为绝对路径时优先采用。
        assert_eq!(
            linux_state_log_path(
                Some(OsStr::new("/run/user/1000/state")),
                Some(OsStr::new("/home/u"))
            ),
            Some(PathBuf::from("/run/user/1000/state/mobihop/desktop.log"))
        );
        // 相对路径不符合 XDG 规范，退回 $HOME/.local/state。
        assert_eq!(
            linux_state_log_path(Some(OsStr::new("relative")), Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/home/u/.local/state/mobihop/desktop.log"))
        );
        // 未设置时退回 $HOME/.local/state。
        assert_eq!(
            linux_state_log_path(None, Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/home/u/.local/state/mobihop/desktop.log"))
        );
        // 两者都没有时无回退路径。
        assert_eq!(linux_state_log_path(None, None), None);
    }
}
