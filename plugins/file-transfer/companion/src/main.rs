use mobihop_transfer::{
    daemon_log_tail, log_event, send_file_relative, spawn_sync_worker, start_http, start_http_port,
    start_listener, stop_listener, AppState, PeerInfo, Settings, DEFAULT_PORT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// 单次 `read_file` 允许取回的最大原始字节数（A-03）。
///
/// 宿主 NativeCompanion 单行响应的硬上限是 1 MiB（`native.rs` 的 `MAX_LINE_BYTES`）。
/// 原始字节经 base64 后约放大 4/3，384 KiB → 512 KiB + JSON 包装仍远低于 1 MiB，
/// 不会撑爆宿主的读行线程；更大的文件由调用方按 `nextOffset` 分页续读。
const READ_FILE_MAX_BYTES: u64 = 384 * 1024;
/// `read_file` 缺省长度（256 KiB 原始数据 → base64 约 341 KiB）。
const READ_FILE_DEFAULT_BYTES: u64 = 256 * 1024;
/// `open_ui` 等待后台 daemon 就绪的最长时间：必须显著小于宿主 5 秒工具超时。
const OPEN_UI_WAIT_MS: u64 = 1200;

fn default_download_dir() -> PathBuf {
    // D4 推荐默认值：Windows `%LOCALAPPDATA%\MobiHop\transfers`；
    // Linux `$HOME/Downloads/MobiHop`（依赖宿主保留 HOME），退化到 `MHOP_DATA_DIR/transfers`。
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("MobiHop").join("transfers");
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join("Downloads").join("MobiHop");
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join("Downloads").join("MobiHop");
            }
        }
    }
    if let Ok(data) = std::env::var("MHOP_DATA_DIR") {
        if !data.trim().is_empty() {
            return PathBuf::from(data).join("transfers");
        }
    }
    std::env::temp_dir().join("MobiHop").join("transfers")
}

fn parse_addr(value: &str) -> Result<(String, u16), String> {
    if let Some(rest) = value.strip_prefix('[') {
        let (ip, port) = rest
            .split_once("]:")
            .ok_or_else(|| "地址格式应为 [ip]:port".to_string())?;
        let port = port.parse::<u16>().map_err(|_| "端口非法".to_string())?;
        return Ok((ip.to_string(), port));
    }
    let (ip, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "地址格式应为 ip:port".to_string())?;
    let port = port.parse::<u16>().map_err(|_| "端口非法".to_string())?;
    Ok((ip.to_string(), port))
}

fn format_addr(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn parse_flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .map(|value| value.as_str())
}

/// 在系统默认浏览器打开 URL（S-10：不经过 shell 解释，避免命令注入）。
fn open_browser(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                operation: *const u16,
                file: *const u16,
                parameters: *const u16,
                directory: *const u16,
                show_cmd: i32,
            ) -> *mut core::ffi::c_void;
        }
        fn wide(value: &str) -> Vec<u16> {
            std::ffi::OsStr::new(value)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        }
        let operation = wide("open");
        let target = wide(url);
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                operation.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if result as isize > 32 {
            return Ok(());
        }
        // ShellExecuteW 在系统没有 http 协议关联时返回 31 (SE_ERR_NOASSOC)。
        // 直接尝试常见 Chromium/Firefox 可执行文件，避免用户被迫手工复制地址。
        let mut candidates: Vec<PathBuf> = Vec::new();
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                let base = PathBuf::from(base);
                candidates.extend([
                    base.join("Google")
                        .join("Chrome")
                        .join("Application")
                        .join("chrome.exe"),
                    base.join("Microsoft")
                        .join("Edge")
                        .join("Application")
                        .join("msedge.exe"),
                    base.join("Mozilla Firefox").join("firefox.exe"),
                    base.join("BraveSoftware")
                        .join("Brave-Browser")
                        .join("Application")
                        .join("brave.exe"),
                    base.join("Chromium").join("Application").join("chrome.exe"),
                ]);
            }
        }
        let mut last_error = format!(
            "无法通过系统默认浏览器打开地址（ShellExecuteW 返回 {}）",
            result as isize
        );
        for executable in candidates {
            if !executable.is_file() {
                continue;
            }
            let mut command = std::process::Command::new(&executable);
            if executable
                .file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.to_ascii_lowercase().contains("firefox"))
                .unwrap_or(false)
            {
                command.arg("-new-window").arg(url);
            } else {
                command.arg("--new-window").arg(url);
            }
            match command
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(_) => return Ok(()),
                Err(error) => {
                    last_error = format!("启动 {} 失败: {error}", executable.display());
                }
            }
        }
        Err(last_error)
    }
    #[cfg(target_os = "linux")]
    {
        // 以 root 服务运行时通常没有图形会话环境：直接 spawn xdg-open 会“成功返回但什么也没打开”。
        // 明确报错并把 URL 交回调用方展示/复制（open_ui 会写入 openError 字段）。
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return Err(
                "当前服务没有图形显示环境（DISPLAY/WAYLAND_DISPLAY 未设置）；请在浏览器打开返回的地址"
                    .into(),
            );
        }
        let candidates = [("xdg-open", vec![url]), ("gio", vec!["open", url])];
        // 先按 PATH 查找（宿主 H-2 已保留 PATH），再回退常见绝对路径。
        let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        let fallback_dirs: Vec<PathBuf> = ["/usr/bin", "/usr/local/bin", "/bin", "/snap/bin"]
            .iter()
            .map(PathBuf::from)
            .collect();
        for (program, args) in candidates {
            let mut found: Option<PathBuf> = None;
            for dir in path_dirs.iter().chain(fallback_dirs.iter()) {
                let candidate = dir.join(program);
                if candidate.is_file() {
                    found = Some(candidate);
                    break;
                }
            }
            if let Some(executable) = found {
                match std::process::Command::new(&executable)
                    .args(&args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    Ok(_) => return Ok(()),
                    Err(error) => {
                        return Err(format!("启动 {} 失败: {error}", executable.display()));
                    }
                }
            }
        }
        Err("未找到 xdg-open 或 gio；请在浏览器手动打开返回的地址".into())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("打开浏览器失败: {e}"))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = url;
        Err("当前平台不支持自动打开浏览器".into())
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

fn daemon_file(dir: &Path) -> PathBuf {
    dir.join("daemon.json")
}

/// 稳健删除普通文件：若系统返回成功但路径仍可见（异常文件系统过滤驱动），
/// 先重试，再改名挪走，确保调用方看到原路径已不存在。
fn remove_file_robust(path: &Path) -> bool {
    if !path.exists() {
        return true;
    }
    for _ in 0..10 {
        let _ = std::fs::remove_file(path);
        if !path.exists() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let aside = path.with_file_name(format!(
        ".mhft-stale-{}-{}.tmp",
        std::process::id(),
        mobihop_transfer::now_ms()
    ));
    if std::fs::rename(path, &aside).is_ok() {
        let _ = std::fs::remove_file(&aside);
    }
    !path.exists()
}

fn daemon_lock_file(dir: &Path) -> PathBuf {
    dir.join("daemon.lock")
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaemonRecord {
    pid: u32,
    #[serde(default)]
    instance_id: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    bind: Option<String>,
    #[serde(default)]
    started_at_ms: u64,
}

fn parse_daemon_record(raw: &str) -> Option<DaemonRecord> {
    let value: Value = serde_json::from_str(raw).ok()?;
    Some(DaemonRecord {
        pid: value.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
        instance_id: value
            .get("instanceId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        url: value.get("url").and_then(Value::as_str).map(str::to_string),
        bind: value
            .get("bind")
            .and_then(Value::as_str)
            .map(str::to_string),
        started_at_ms: value
            .get("startedAtMs")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    })
}

fn read_record_file(path: &Path) -> Option<DaemonRecord> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_daemon_record(&raw)
}

/// 读取数据目录里所有可能的 daemon 记录（daemon.json 优先，daemon.lock 兜底）。
fn daemon_records(dir: &Path) -> Vec<DaemonRecord> {
    let mut records = Vec::new();
    if let Some(record) = read_record_file(&daemon_file(dir)) {
        records.push(record);
    }
    if let Some(record) = read_record_file(&daemon_lock_file(dir)) {
        let duplicate = records.iter().any(|existing| {
            existing.pid == record.pid && existing.instance_id == record.instance_id
        });
        if !duplicate {
            records.push(record);
        }
    }
    records.retain(|record| record.pid != 0 || record.url.is_some());
    records
}

#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let result = unsafe { kill(pid as i32, 0) };
    result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(1)
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(handle: *mut core::ffi::c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[cfg(not(any(unix, windows)))]
fn pid_alive(_pid: u32) -> bool {
    true
}

/// A-02：数据目录单实例锁（OS 文件锁，进程退出后自动释放；文件本身留作记录）。
struct InstanceLock {
    file: std::fs::File,
}

impl InstanceLock {
    fn acquire(path: &Path, record: &DaemonRecord) -> Result<Self, std::fs::TryLockError> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(std::fs::TryLockError::Error)?;
        file.try_lock()?;
        let mut lock = Self { file };
        lock.write_record(record)
            .map_err(std::fs::TryLockError::Error)?;
        Ok(lock)
    }

    fn write_record(&mut self, record: &DaemonRecord) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?;
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&bytes)?;
        self.file.flush()
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct ProbeInfo {
    url: String,
    bind: Option<String>,
    pid: u32,
    instance_id: String,
    health: Value,
}

fn panel_url_parts(url: &str) -> Option<(u16, String)> {
    let rest = url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| url.strip_prefix("http://localhost:"))?;
    let (port, tail) = rest.split_once('/')?;
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    let query = tail.split_once('?').map(|(_, query)| query).unwrap_or("");
    let token = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("token="))?
        .to_string();
    if token.is_empty() {
        return None;
    }
    Some((port, token))
}

/// 极简本机 HTTP 客户端（仅 127.0.0.1，短超时；用于健康探测 / 运行时更新 / 停止 daemon）。
async fn http_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Value, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        Duration::from_millis(900),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| "连接本机面板超时".to_string())?
    .map_err(|e| format!("连接本机面板失败: {e}"))?;
    let payload = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    tokio::time::timeout(
        Duration::from_millis(900),
        stream.write_all(request.as_bytes()),
    )
    .await
    .map_err(|_| "发送本机请求超时".to_string())?
    .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    let mut buf = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => bytes.extend_from_slice(&buf[..n]),
            Ok(Err(_)) => break,
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let (head, raw_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "本机面板响应格式非法".to_string())?;
    let status = head.lines().next().unwrap_or_default();
    if !status.contains(" 200") {
        return Err(format!("本机面板返回 {status}"));
    }
    serde_json::from_str(raw_body.trim()).map_err(|e| format!("本机面板响应 JSON 非法: {e}"))
}

async fn probe_record(record: &DaemonRecord) -> Option<ProbeInfo> {
    let url = record.url.as_ref()?;
    let (port, token) = panel_url_parts(url)?;
    let health = http_request(port, "GET", &format!("/api/health?token={token}"), None)
        .await
        .ok()?;
    if health.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let instance = health
        .get("instanceId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !record.instance_id.is_empty() && instance != record.instance_id {
        return None;
    }
    Some(ProbeInfo {
        url: url.clone(),
        bind: record.bind.clone(),
        pid: health
            .get("pid")
            .and_then(Value::as_u64)
            .map(|pid| pid as u32)
            .unwrap_or(record.pid),
        instance_id: instance.to_string(),
        health,
    })
}

/// 探测数据目录里存活且**实例匹配**的后台 daemon（A-02：必须通过 /api/health 校验）。
async fn probe_daemon(dir: &Path) -> Option<ProbeInfo> {
    for record in daemon_records(dir) {
        if let Some(probe) = probe_record(&record).await {
            return Some(probe);
        }
    }
    None
}

async fn update_daemon_runtime(
    probe: &ProbeInfo,
    self_ip: &str,
    peers: &[PeerInfo],
    dir: &Path,
) -> Result<(), String> {
    let (port, token) = panel_url_parts(&probe.url).ok_or_else(|| "面板地址非法".to_string())?;
    let body = json!({
        "selfIp": self_ip,
        "peers": peers,
        "downloadDir": dir.to_string_lossy(),
    })
    .to_string();
    http_request(
        port,
        "POST",
        &format!("/api/runtime?token={token}"),
        Some(&body),
    )
    .await
    .map(|_| ())
}

async fn request_daemon_shutdown(dir: &Path) -> bool {
    let Some(probe) = probe_daemon(dir).await else {
        return false;
    };
    let Some((port, token)) = panel_url_parts(&probe.url) else {
        return false;
    };
    let requested = http_request(
        port,
        "POST",
        &format!("/api/daemon/stop?token={token}"),
        Some("{}"),
    )
    .await
    .is_ok();
    if !requested {
        return false;
    }
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if probe_daemon(dir).await.is_none() {
            return true;
        }
    }
    false
}

fn start_detached(bind: &str, self_ip: &str, dir: &Path) -> Result<std::process::Child, String> {
    let exe = std::env::current_exe().map_err(|e| format!("定位 companion 失败: {e}"))?;
    let mut command = {
        #[cfg(unix)]
        {
            let setsid = Path::new("/usr/bin/setsid");
            if setsid.exists() {
                let mut command = std::process::Command::new(setsid);
                command.arg(&exe);
                command
            } else {
                std::process::Command::new(&exe)
            }
        }
        #[cfg(windows)]
        {
            let mut command = std::process::Command::new(&exe);
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0000_0008 | 0x0000_0200);
            command
        }
        #[cfg(not(any(unix, windows)))]
        {
            std::process::Command::new(&exe)
        }
    };
    command
        .args(["daemon", "--bind", bind, "--dir"])
        .arg(dir)
        .args(["--self-ip", self_ip])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    command
        .spawn()
        .map_err(|e| format!("启动后台 companion 失败: {e}"))
}

enum WaitOutcome {
    Ready(ProbeInfo),
    Exited(String),
    Starting,
}

/// A-01：最多等待 `budget_ms`，快速返回就绪或“正在启动”，绝不跨过宿主 5 秒超时。
async fn wait_for_daemon(
    dir: &Path,
    mut child: std::process::Child,
    budget_ms: u64,
) -> (WaitOutcome, std::process::Child) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(budget_ms);
    loop {
        if let Some(probe) = probe_daemon(dir).await {
            return (WaitOutcome::Ready(probe), child);
        }
        match child.try_wait() {
            Ok(Some(status)) => return (WaitOutcome::Exited(status.to_string()), child),
            Ok(None) => {}
            Err(error) => return (WaitOutcome::Exited(error.to_string()), child),
        }
        if tokio::time::Instant::now() >= deadline {
            return (WaitOutcome::Starting, child);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn spawn_reaper(child: std::process::Child) {
    std::thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
    });
}

fn classify_start_failure(log_tail: &str, fallback: String) -> (&'static str, String) {
    let lower = log_tail.to_lowercase();
    if log_tail.contains("拒绝访问")
        || lower.contains("permission denied")
        || lower.contains("access is denied")
    {
        (
            "permission_denied",
            "数据目录不可写或权限不足，请检查目录权限".to_string(),
        )
    } else if log_tail.contains("已有后台实例") || lower.contains("would block") {
        (
            "already_running",
            "已有后台实例正在运行，请稍候刷新状态".to_string(),
        )
    } else if log_tail.contains("监听")
        && (lower.contains("address already in use")
            || lower.contains("os error 10048")
            || lower.contains("addrinuse"))
    {
        (
            "port_in_use",
            "数据监听端口被占用，请在面板中更换端口或关闭占用程序".to_string(),
        )
    } else if log_tail.contains("端口") && lower.contains("in use") {
        (
            "port_in_use",
            "端口被占用，请关闭占用程序后重试".to_string(),
        )
    } else {
        ("daemon_start_failed", fallback)
    }
}

#[cfg(unix)]
async fn wait_termination(state: &AppState) {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
                _ = state.shutdown_wait() => {}
            }
        }
        Err(_) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = state.shutdown_wait() => {}
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_termination(state: &AppState) {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = state.shutdown_wait() => {}
    }
}

async fn run_daemon(args: &[String]) -> Result<(), String> {
    let bind = parse_flag(args, "--bind").ok_or("daemon 需要 --bind ip:port")?;
    let (ip, port) = parse_addr(bind)?;
    let dir = parse_flag(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_download_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
    log_event(&dir, &format!("daemon starting: bind={bind}"));
    let start_record = DaemonRecord {
        pid: std::process::id(),
        instance_id: String::new(),
        url: None,
        bind: Some(bind.to_string()),
        started_at_ms: mobihop_transfer::now_ms(),
    };
    let mut lock = match InstanceLock::acquire(&daemon_lock_file(&dir), &start_record) {
        Ok(lock) => lock,
        Err(std::fs::TryLockError::WouldBlock) => {
            log_event(&dir, "已有后台实例在运行，拒绝重复启动");
            return Err("已有后台实例在运行".into());
        }
        Err(std::fs::TryLockError::Error(error)) => {
            log_event(&dir, &format!("获取实例锁失败: {error}"));
            return Err(format!("写入 daemon.lock 失败: {error}"));
        }
    };
    let mut settings = Settings::load(&dir);
    settings.download_dir = dir.to_string_lossy().to_string();
    settings.self_ip = parse_flag(args, "--self-ip")
        .map(str::to_string)
        .unwrap_or_else(|| ip.clone());
    settings.listen_ip = ip.clone();
    if port > 0 {
        settings.port = port;
    }
    if let Some(panel) = parse_flag(args, "--panel-port") {
        settings.panel_port = panel.parse().map_err(|_| "热面板端口非法".to_string())?;
    }
    let state = AppState::with_settings(dir.clone(), settings);
    let actual_bind = match start_listener(state.clone(), &ip, port).await {
        Ok(bind) => bind,
        Err(error) => {
            log_event(&dir, &format!("启动监听失败: {error}"));
            return Err(error);
        }
    };
    let actual_port = actual_bind
        .parse::<std::net::SocketAddr>()
        .map(|addr| addr.port())
        .unwrap_or(port);
    state.record_listen_config(&ip, actual_port);
    let settings = state.settings_snapshot();
    let url = match start_http_port(state.clone(), settings.panel_port).await {
        Ok(url) => url,
        Err(error) => {
            log_event(&dir, &format!("启动本地面板失败: {error}"));
            stop_listener(&state);
            return Err(error);
        }
    };
    let record = DaemonRecord {
        pid: std::process::id(),
        instance_id: state.instance_id().to_string(),
        url: Some(url.clone()),
        bind: Some(actual_bind),
        started_at_ms: mobihop_transfer::now_ms(),
    };
    if let Err(error) = lock.write_record(&record) {
        log_event(&dir, &format!("更新 daemon.lock 失败: {error}"));
    }
    if let Err(error) = write_private(
        &daemon_file(&dir),
        serde_json::to_string_pretty(&record)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    ) {
        log_event(&dir, &format!("写入 daemon.json 失败: {error}"));
        stop_listener(&state);
        return Err(format!("写入 daemon.json 失败: {error}"));
    }
    spawn_sync_worker(state.clone());
    log_event(&dir, &format!("daemon ready (pid {})", record.pid));
    // S-12：不要向 stdout/日志输出带面板令牌的 URL；父进程通过 0600 的 daemon.json 读取。
    let _ = std::io::stdout().flush();
    wait_termination(&state).await;
    state.flush_history();
    log_event(&dir, "daemon shutting down");
    stop_listener(&state);
    if let Some(existing) = read_record_file(&daemon_file(&dir)) {
        if existing.instance_id == record.instance_id || existing.instance_id.is_empty() {
            remove_file_robust(&daemon_file(&dir));
        }
    }
    log_event(&dir, "daemon stopped");
    drop(lock);
    Ok(())
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn windows_task_user() -> Option<String> {
    let user = std::env::var("USERNAME").ok().filter(|v| !v.is_empty())?;
    match std::env::var("USERDOMAIN").ok().filter(|v| !v.is_empty()) {
        Some(domain) => Some(format!("{domain}\\{user}")),
        None => Some(user),
    }
}

/// 生成 Windows 登录计划任务的 XML（A-07：避免 `schtasks /TR` 多层引号坑）。
#[cfg_attr(not(windows), allow(dead_code))]
fn build_windows_task_xml(exe: &Path, bind: &str, dir: &Path, user: Option<&str>) -> String {
    let arguments = format!(
        "daemon --bind {bind} --dir \"{}\" --panel-port 0",
        dir.display()
    );
    let user_xml = match user {
        Some(user) => {
            let escaped = xml_escape(user);
            format!("<UserId>{escaped}</UserId>")
        }
        None => String::new(),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>MobiHop 文件传输后台接收（登录后运行，非系统服务）</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      {user_xml}
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      {user_xml}
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{}</Command>
      <Arguments>{}</Arguments>
      <WorkingDirectory>{}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        xml_escape(&exe.display().to_string()),
        xml_escape(&arguments),
        xml_escape(&dir.display().to_string()),
    )
}

fn run_autostart(args: &[String]) -> Result<(), String> {
    let action = args.first().map(String::as_str).unwrap_or("status");
    let bind = parse_flag(args, "--bind").unwrap_or_default();
    let dir = parse_flag(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_download_dir);
    let exe = std::env::current_exe().map_err(|e| format!("定位 companion 失败: {e}"))?;
    #[cfg(windows)]
    {
        const TASK: &str = "MobiHopTransfer";
        let schtasks = std::env::var("SystemRoot")
            .map(|root| format!("{root}\\System32\\schtasks.exe"))
            .unwrap_or_else(|_| "schtasks.exe".to_string());
        if action == "remove" {
            let output = std::process::Command::new(&schtasks)
                .args(["/Delete", "/TN", TASK, "/F"])
                .output()
                .map_err(|e| format!("调用 {schtasks} 失败: {e}"))?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            if !output.status.success() {
                return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
            }
            return Ok(());
        }
        if action == "status" {
            let output = std::process::Command::new(&schtasks)
                .args(["/Query", "/TN", TASK, "/V", "/FO", "LIST"])
                .output()
                .map_err(|e| format!("调用 {schtasks} 失败: {e}"))?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            if !output.status.success() {
                return Err(format!(
                    "计划任务 {TASK} 不存在或不可读：{}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            return Ok(());
        }
        if bind.is_empty() {
            return Err("autostart install 需要 --bind ip:port".into());
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
        let xml = build_windows_task_xml(&exe, bind, &dir, windows_task_user().as_deref());
        let xml_path = dir.join(".autostart-task.xml");
        // 任务计划程序要求 XML 为 UTF-16 LE（带 BOM）；UTF-8 会被判为
        // “task XML is malformed / 无法切换编码”。
        let mut bytes = Vec::with_capacity(xml.len() * 2 + 2);
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in xml.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&xml_path, bytes).map_err(|e| format!("写入任务 XML 失败: {e}"))?;
        let output = std::process::Command::new(&schtasks)
            .args([
                "/Create",
                "/F",
                "/TN",
                TASK,
                "/XML",
                &xml_path.to_string_lossy(),
            ])
            .output()
            .map_err(|e| format!("调用 {schtasks} 失败: {e}"))?;
        remove_file_robust(&xml_path);
        println!("{}", String::from_utf8_lossy(&output.stdout));
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        println!("已创建登录计划任务 {TASK}；注销/登录后生效（可在任务计划程序中查看/删除）。");
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
            .iter()
            .find(|path| Path::new(path).is_file())
            .map(|path| path.to_string())
            .unwrap_or_else(|| "systemctl".to_string());
        let home = std::env::var("HOME").map_err(|_| "HOME 未设置".to_string())?;
        let unit = Path::new(&home).join(".config/systemd/user/mobihop-transfer.service");
        if action == "remove" {
            let _ = std::process::Command::new(&systemctl)
                .args(["--user", "disable", "--now", "mobihop-transfer.service"])
                .output();
            remove_file_robust(&unit);
            let _ = std::process::Command::new(&systemctl)
                .args(["--user", "daemon-reload"])
                .output();
            println!("已移除 systemd user unit：{}", unit.display());
            return Ok(());
        }
        if action == "status" {
            let output = std::process::Command::new(&systemctl)
                .args(["--user", "status", "mobihop-transfer.service", "--no-pager"])
                .output()
                .map_err(|e| format!("调用 {systemctl} 失败: {e}"))?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            if !output.status.success() {
                return Err(format!(
                    "systemd user unit 未运行或未安装：{}. \
                     若提示无法连接用户总线，请在已登录的图形/用户会话中执行，或先运行 `systemctl --user daemon-reload`。",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            return Ok(());
        }
        if bind.is_empty() {
            return Err("autostart install 需要 --bind ip:port".into());
        }
        if let Some(parent) = unit.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let content = format!(
            "[Unit]\nDescription=MobiHop file transfer background service\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=\"{}\" daemon --bind {} --dir \"{}\" --panel-port 0\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n",
            exe.display(),
            bind,
            dir.display()
        );
        std::fs::write(&unit, content).map_err(|e| e.to_string())?;
        for arguments in [
            vec!["--user", "daemon-reload"],
            vec!["--user", "enable", "mobihop-transfer.service"],
            vec!["--user", "restart", "mobihop-transfer.service"],
        ] {
            let output = std::process::Command::new(&systemctl)
                .args(arguments)
                .output()
                .map_err(|e| format!("调用 {systemctl} 失败: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "systemctl --user 失败（unit 已写入 {}）: {}",
                    unit.display(),
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        }
        println!("已启用并重启 systemd user unit：{}", unit.display());
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        // 用户级 LaunchAgent：`~/Library/LaunchAgents/com.mobihop.transfer.plist`
        // （登录后随会话启动；安装/卸载不需要 root）。
        let label = "com.mobihop.transfer";
        let home = std::env::var("HOME").map_err(|_| "HOME 未设置".to_string())?;
        let plist = Path::new(&home)
            .join("Library/LaunchAgents")
            .join(format!("{label}.plist"));
        let uid = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .map(|text| text.trim().to_string())
            .unwrap_or_else(|| "501".into());
        let domain = format!("gui/{uid}");
        let target = format!("{domain}/{label}");
        if action == "remove" {
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", &target])
                .output();
            let _ = std::process::Command::new("launchctl")
                .args(["unload", "-w", &plist.to_string_lossy()])
                .output();
            remove_file_robust(&plist);
            println!("已移除 LaunchAgent：{}", plist.display());
            return Ok(());
        }
        if action == "status" {
            let output = std::process::Command::new("launchctl")
                .args(["print", &target])
                .output()
                .map_err(|e| format!("调用 launchctl 失败: {e}"))?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            if !output.status.success() {
                return Err(format!(
                    "LaunchAgent {label} 未运行或未安装：{}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            return Ok(());
        }
        if bind.is_empty() {
            return Err("autostart install 需要 --bind ip:port".into());
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
        if let Some(parent) = plist.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let log_path = dir.join("autostart.log");
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>daemon</string>
        <string>--bind</string>
        <string>{bind}</string>
        <string>--dir</string>
        <string>{dir}</string>
        <string>--panel-port</string>
        <string>0</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
            label = label,
            exe = xml_escape(&exe.display().to_string()),
            bind = xml_escape(&bind),
            dir = xml_escape(&dir.display().to_string()),
            log = xml_escape(&log_path.display().to_string()),
        );
        std::fs::write(&plist, content).map_err(|e| e.to_string())?;
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", &target])
            .output();
        let output = std::process::Command::new("launchctl")
            .args(["bootstrap", &domain, &plist.to_string_lossy()])
            .output()
            .map_err(|e| format!("调用 launchctl 失败: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "launchctl bootstrap 失败（plist 已写入 {}）: {}",
                plist.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        println!("已启用并启动 LaunchAgent：{}", plist.display());
        return Ok(());
    }
    #[allow(unreachable_code)]
    Err("当前平台不支持 autostart".into())
}

fn respond(id: &Value, result: Result<Value, String>) -> Value {
    match result {
        Ok(value) => json!({ "jsonrpc": "2.0", "id": id, "result": value }),
        Err(error) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": error }
        }),
    }
}

/// 读取文件的一段字节（Agent 取大文件用；支持按 `offset` 分页续读）。
fn read_file_window(
    path: &Path,
    offset: u64,
    length: u64,
) -> Result<(Vec<u8>, u64, u64, bool), String> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = std::fs::metadata(path).map_err(|e| format!("读取文件信息失败: {e}"))?;
    if !meta.is_file() {
        return Err("path 不是普通文件".into());
    }
    let total = meta.len();
    if offset > total {
        return Err(format!("offset {offset} 超出文件长度 {total}"));
    }
    let want = length.clamp(1, READ_FILE_MAX_BYTES).min(total - offset);
    let mut file = std::fs::File::open(path).map_err(|e| format!("打开文件失败: {e}"))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("定位失败: {e}"))?;
    let mut buf = vec![0u8; want as usize];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file
            .read(&mut buf[filled..])
            .map_err(|e| format!("读取失败: {e}"))?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    let next_offset = offset + filled as u64;
    Ok((buf, total, next_offset, next_offset < total))
}

struct ReadFileArgs {
    path: String,
    offset: u64,
    length: u64,
}

fn parse_read_file_args(args: &Value) -> Result<ReadFileArgs, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "path 不能为空".to_string())?
        .to_string();
    let offset = match args.get("offset") {
        None => 0,
        Some(value) => value
            .as_u64()
            .ok_or_else(|| "offset 必须是非负整数".to_string())?,
    };
    let length = match args.get("length") {
        None => READ_FILE_DEFAULT_BYTES,
        Some(value) => value
            .as_u64()
            .ok_or_else(|| "length 必须是正整数".to_string())?,
    };
    if length == 0 {
        return Err("length 必须 ≥ 1".into());
    }
    Ok(ReadFileArgs {
        path,
        offset,
        length: length.min(READ_FILE_MAX_BYTES),
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn read_file_result(args: &Value) -> Result<Value, String> {
    let parsed = parse_read_file_args(args)?;
    let (bytes, total, next_offset, truncated) =
        read_file_window(Path::new(&parsed.path), parsed.offset, parsed.length)?;
    use base64::Engine as _;
    Ok(json!({
        "path": parsed.path,
        "offset": parsed.offset,
        "delivered": bytes.len(),
        "total": total,
        "nextOffset": next_offset,
        "truncated": truncated,
        "sha256": sha256_hex(&bytes),
        "encoding": "base64",
        "dataBase64": base64::engine::general_purpose::STANDARD.encode(&bytes),
    }))
}

fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "open_ui",
                "description": "启动本机文件传输面板并返回面板地址（快速返回：未就绪时返回 starting 状态，由调用方轮询 status；默认不在系统浏览器弹出）",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "selfIp": {"type": "string"},
                        "peers": {"type": "array", "items": {"type": "object"}},
                        "downloadDir": {"type": "string"},
                        "background": {"type": "boolean", "default": true},
                        "openBrowser": {"type": "boolean", "default": false}
                    },
                    "required": ["selfIp"]
                }
            },
            {
                "name": "open_panel",
                "description": "用系统浏览器打开统一文件传输面板（发送、接收、双栏文件浏览、同步与历史均在同一页面）",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "view": {"type": "string", "enum": ["panel", "browser"], "default": "panel"}
                    }
                }
            },
            {
                "name": "status",
                "description": "返回 companion 与后台服务状态（供插件 UI 轮询启动进度与错误）",
                "inputSchema": {"type": "object", "properties": {}}
            },
            {
                "name": "read_file",
                "description": "读取本机文件的一段字节（供 Agent 取大文件；按 offset 分页续读，单次上限 384 KiB 原始字节）",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "文件路径（核心侧已按 Agent 沙箱授权目录把关）"},
                        "offset": {"type": "integer", "minimum": 0, "description": "起始偏移（字节，缺省 0）"},
                        "length": {"type": "integer", "minimum": 1, "description": "本次读取字节数（缺省 256 KiB，上限 384 KiB）"}
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "shutdown",
                "description": "停止本进程启动的本地面板，并请求后台 daemon 优雅退出（插件停用/卸载清理）",
                "inputSchema": {"type": "object", "properties": {}}
            }
        ]
    })
}

struct NativeCtx {
    ui_url: std::sync::Mutex<Option<String>>,
    ui_state: std::sync::Mutex<Option<Arc<AppState>>>,
    daemon_dir: std::sync::Mutex<PathBuf>,
    out: tokio::sync::Mutex<tokio::io::Stdout>,
    exit_tx: tokio::sync::mpsc::UnboundedSender<()>,
}

impl NativeCtx {
    fn new(exit_tx: tokio::sync::mpsc::UnboundedSender<()>) -> Self {
        Self {
            ui_url: std::sync::Mutex::new(None),
            ui_state: std::sync::Mutex::new(None),
            daemon_dir: std::sync::Mutex::new(default_download_dir()),
            out: tokio::sync::Mutex::new(tokio::io::stdout()),
            exit_tx,
        }
    }

    fn daemon_dir(&self) -> PathBuf {
        self.daemon_dir
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| default_download_dir())
    }

    fn set_daemon_dir(&self, dir: PathBuf) {
        if let Ok(mut guard) = self.daemon_dir.lock() {
            *guard = dir;
        }
    }

    fn ui_url(&self) -> Option<String> {
        self.ui_url.lock().ok().and_then(|guard| guard.clone())
    }

    fn ui_listening(&self) -> bool {
        self.ui_state
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|state| state.listening()))
            .unwrap_or(false)
    }

    async fn send_json(&self, value: &Value) {
        use tokio::io::AsyncWriteExt;
        let mut out = self.out.lock().await;
        let line = format!("{value}\n");
        let _ = out.write_all(line.as_bytes()).await;
        let _ = out.flush().await;
    }
}

async fn tool_open_ui(ctx: &Arc<NativeCtx>, args: &Value) -> Result<Value, String> {
    if let Some(url) = ctx.ui_url() {
        return Ok(json!({ "ok": true, "url": url, "reused": true }));
    }
    // 即使节点暂未分配虚拟 IP 也允许打开面板：此时只绑定回环，面板里会显示
    // “本机虚拟 IP 未配置”，不再把用户挡在入口页外。
    let self_ip = args
        .get("selfIp")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    let peers: Vec<PeerInfo> = args
        .get("peers")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    let dir = args
        .get("downloadDir")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_download_dir);
    ctx.set_daemon_dir(dir.clone());
    let background = args
        .get("background")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let open_browser_flag = args
        .get("openBrowser")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if background {
        // 1) 已有存活 daemon：复用并刷新运行时信息（A-08）。
        if let Some(probe) = probe_daemon(&dir).await {
            if !self_ip.is_empty() {
                let _ = update_daemon_runtime(&probe, &self_ip, &peers, &dir).await;
            }
            if open_browser_flag {
                if let Err(error) = open_browser(&probe.url) {
                    return Ok(json!({
                        "ok": true, "url": probe.url, "background": true, "reused": true,
                        "openError": error
                    }));
                }
            }
            return Ok(json!({
                "ok": true, "url": probe.url, "background": true, "reused": true
            }));
        }
        let settings = Settings::load(&dir);
        let listen_ip = {
            if self_ip.is_empty() {
                "127.0.0.1".to_string()
            } else {
                let saved = settings.listen_ip.trim();
                if saved.is_empty() || saved == self_ip || saved == "127.0.0.1" || saved == "::1" {
                    if saved.is_empty() {
                        self_ip.clone()
                    } else {
                        saved.to_string()
                    }
                } else {
                    self_ip.clone()
                }
            }
        };
        let port = if settings.port == 0 {
            DEFAULT_PORT
        } else {
            settings.port
        };
        let bind = format_addr(&listen_ip, port);
        let child = match start_detached(&bind, &self_ip, &dir) {
            Ok(child) => child,
            Err(error) => {
                return Ok(json!({
                    "ok": false, "code": "daemon_spawn_failed", "message": error
                }));
            }
        };
        let (outcome, child) = wait_for_daemon(&dir, child, OPEN_UI_WAIT_MS).await;
        match outcome {
            WaitOutcome::Ready(probe) => {
                spawn_reaper(child);
                if !self_ip.is_empty() {
                    let _ = update_daemon_runtime(&probe, &self_ip, &peers, &dir).await;
                }
                if open_browser_flag {
                    if let Err(error) = open_browser(&probe.url) {
                        return Ok(json!({
                            "ok": true, "url": probe.url, "background": true,
                            "openError": error
                        }));
                    }
                }
                Ok(json!({
                    "ok": true, "url": probe.url, "background": true, "reused": false
                }))
            }
            WaitOutcome::Exited(status) => {
                let log_tail = daemon_log_tail(&dir, 20, 1500);
                let (code, message) = classify_start_failure(
                    &log_tail,
                    format!("后台服务启动后立即退出（{status}）"),
                );
                Ok(json!({
                    "ok": false,
                    "code": code,
                    "message": message,
                    "logTail": log_tail
                }))
            }
            WaitOutcome::Starting => {
                spawn_reaper(child);
                Ok(json!({
                    "ok": false,
                    "starting": true,
                    "code": "daemon_starting",
                    "message": "后台服务正在启动，请稍候…"
                }))
            }
        }
    } else {
        let state = AppState::new(dir, peers, false);
        state.set_self_ip(&self_ip);
        match start_http(state.clone()).await {
            Ok(url) => {
                if open_browser_flag {
                    let _ = open_browser(&url);
                }
                if let Ok(mut guard) = ctx.ui_url.lock() {
                    *guard = Some(url.clone());
                }
                if let Ok(mut guard) = ctx.ui_state.lock() {
                    *guard = Some(state);
                }
                Ok(json!({ "ok": true, "url": url }))
            }
            Err(error) => Ok(json!({
                "ok": false, "code": "panel_bind_failed", "message": error
            })),
        }
    }
}

async fn tool_open_panel(ctx: &Arc<NativeCtx>, _args: &Value) -> Result<Value, String> {
    let dir = ctx.daemon_dir();
    let resolved = match probe_daemon(&dir).await {
        Some(probe) => Some(probe.url),
        None => ctx.ui_url(),
    };
    let Some(target) = resolved else {
        return Ok(json!({
            "ok": false,
            "code": "daemon_not_running",
            "message": "后台服务尚未启动，请从插件入口重新打开"
        }));
    };
    match open_browser(&target) {
        Ok(()) => Ok(json!({
            "ok": true, "opened": true, "view": "panel", "url": target
        })),
        Err(error) => Ok(json!({
            "ok": false,
            "code": "open_browser_failed",
            "message": format!("{error}；可在浏览器手动打开返回的地址"),
            "url": target
        })),
    }
}

async fn tool_status(ctx: &Arc<NativeCtx>) -> Value {
    let dir = ctx.daemon_dir();
    let mut url = ctx.ui_url();
    let mut listening = ctx.ui_listening();
    let mut daemon_running = false;
    let mut starting = false;
    let mut state_view: Option<Value> = None;
    if let Some(probe) = probe_daemon(&dir).await {
        url = Some(probe.url.clone());
        daemon_running = true;
        listening = probe
            .health
            .get("listening")
            .and_then(Value::as_bool)
            .unwrap_or(listening);
        if let Some((port, token)) = panel_url_parts(&probe.url) {
            if let Ok(state) =
                http_request(port, "GET", &format!("/api/state?token={token}"), None).await
            {
                state_view = Some(json!({
                    "selfIp": state.get("selfIp"),
                    "downloadDir": state.get("downloadDir"),
                    "listening": state.get("listening"),
                    "bind": state.get("bind"),
                    "peers": state.get("peers"),
                    "incoming": state.get("incoming"),
                    "syncStatus": state.get("syncStatus"),
                }));
            }
            let _ = http_request(port, "GET", &format!("/api/settings?token={token}"), None).await;
        }
    } else if let Some(record) = read_record_file(&daemon_lock_file(&dir)) {
        if record.url.is_none() && pid_alive(record.pid) {
            starting = true;
        }
    }
    let log_tail = if url.is_none() && !starting {
        Some(daemon_log_tail(&dir, 10, 1200))
    } else {
        None
    };
    let status_code = if daemon_running || url.is_some() {
        "running"
    } else if starting {
        "starting"
    } else {
        "stopped"
    };
    json!({
        "running": true,
        "daemonRunning": daemon_running,
        "starting": starting,
        "listening": listening,
        "url": url,
        "statusCode": status_code,
        "logTail": log_tail,
        "state": state_view,
        "dataDir": dir.to_string_lossy(),
    })
}

async fn handle_request(ctx: Arc<NativeCtx>, request: Value) {
    let Some(id) = request.get("id").cloned() else {
        // 无 id 的通知：忽略（不产生响应）。
        return;
    };
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let response = match method {
        "initialize" => {
            let requested = request
                .get("params")
                .and_then(|params| params.get("protocolVersion"))
                .and_then(Value::as_u64)
                .unwrap_or(1);
            if requested != 1 {
                respond(
                    &id,
                    Err(format!(
                        "unsupported protocolVersion {requested}; host expects 1"
                    )),
                )
            } else {
                respond(
                    &id,
                    Ok(json!({
                        "protocolVersion": 1,
                        "serverInfo": { "name": "mobihop-transfer", "version": env!("CARGO_PKG_VERSION") },
                        "capabilities": { "tools": true, "fileTransfer": true, "resume": true, "sha256": true }
                    })),
                )
            }
        }
        "ping" => respond(&id, Ok(json!({ "ok": true }))),
        "tools/list" => respond(&id, Ok(tools_list())),
        "tools/call" => {
            let params = request.get("params").cloned().unwrap_or(Value::Null);
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match name {
                "shutdown" => {
                    if let Ok(mut guard) = ctx.ui_state.lock() {
                        if let Some(state) = guard.take() {
                            stop_listener(&state);
                        }
                    }
                    if let Ok(mut guard) = ctx.ui_url.lock() {
                        *guard = None;
                    }
                    let dir = ctx.daemon_dir();
                    let daemon_stopped = request_daemon_shutdown(&dir).await;
                    let response = respond(
                        &id,
                        Ok(json!({ "ok": true, "daemonStopped": daemon_stopped })),
                    );
                    ctx.send_json(&response).await;
                    let _ = ctx.exit_tx.send(());
                    return;
                }
                "open_ui" => respond(&id, tool_open_ui(&ctx, &args).await),
                "open_panel" => respond(&id, tool_open_panel(&ctx, &args).await),
                "status" => respond(&id, Ok(tool_status(&ctx).await)),
                "read_file" => respond(&id, read_file_result(&args)),
                other => respond(&id, Err(format!("unknown tool: {other}"))),
            }
        }
        _ => respond(&id, Err(format!("unknown method: {method}"))),
    };
    ctx.send_json(&response).await;
}

async fn run_native() -> Result<(), String> {
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let ctx = Arc::new(NativeCtx::new(exit_tx));
    std::thread::spawn(move || {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(line) => {
                    if line.len() > 1024 * 1024 {
                        continue;
                    }
                    if line_tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = exit_rx.recv() => break,
            line = line_rx.recv() => {
                match line {
                    Some(line) => {
                        if let Ok(request) = serde_json::from_str::<Value>(&line) {
                            let ctx = ctx.clone();
                            tasks.spawn(async move { handle_request(ctx, request).await; });
                        }
                    }
                    None => break,
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(300), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    Ok(())
}

async fn run_serve(args: &[String]) -> Result<(), String> {
    let bind = parse_flag(args, "--bind").ok_or_else(|| "serve 需要 --bind ip:port".to_string())?;
    let (ip, port) = parse_addr(bind)?;
    let dir = parse_flag(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_download_dir);
    let state = AppState::new(
        dir,
        Vec::new(),
        args.iter().any(|arg| arg == "--auto-accept"),
    );
    state.set_self_ip(&ip);
    let actual = start_listener(state, &ip, port).await?;
    println!("{actual}");
    std::io::stdout().flush().ok();
    tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn run_send(args: &[String]) -> Result<(), String> {
    let to = parse_flag(args, "--to").ok_or_else(|| "send 需要 --to ip:port".to_string())?;
    let file = parse_flag(args, "--file").ok_or_else(|| "send 需要 --file 路径".to_string())?;
    let (ip, port) = parse_addr(to)?;
    let dir = parse_flag(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_download_dir);
    let state = AppState::new(dir, Vec::new(), false);
    let _ = parse_flag(args, "--token"); // 兼容旧脚本参数，忽略。
    let path = Path::new(file);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "文件名非法".to_string())?;
    let entry = send_file_relative(&state, &ip, port, path, name, None).await?;
    println!(
        "{}",
        serde_json::to_string(&entry).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let result = if args.first().map(String::as_str) == Some("serve") {
        runtime.block_on(run_serve(&args[1..]))
    } else if args.first().map(String::as_str) == Some("daemon") {
        runtime.block_on(run_daemon(&args[1..]))
    } else if args.first().map(String::as_str) == Some("autostart") {
        run_autostart(&args[1..])
    } else if args.first().map(String::as_str) == Some("send") {
        runtime.block_on(run_send(&args[1..]))
    } else {
        runtime.block_on(run_native())
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_file_args_are_validated() {
        assert!(parse_read_file_args(&json!({})).is_err(), "path 必填");
        assert!(parse_read_file_args(&json!({ "path": "  " })).is_err());
        assert!(parse_read_file_args(&json!({ "path": "a", "offset": -1 })).is_err());
        assert!(parse_read_file_args(&json!({ "path": "a", "length": 0 })).is_err());
        let parsed = parse_read_file_args(&json!({ "path": "a.txt" })).unwrap();
        assert_eq!(parsed.offset, 0);
        assert_eq!(parsed.length, READ_FILE_DEFAULT_BYTES);
        // 超长请求被夹到上限（不一次把内存撑爆）。
        let parsed = parse_read_file_args(&json!({ "path": "a", "length": 999_999_999 })).unwrap();
        assert_eq!(parsed.length, READ_FILE_MAX_BYTES);
        assert_eq!(READ_FILE_MAX_BYTES, 384 * 1024);
    }

    fn test_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from("target")
            .join("mhft-unit-tests")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn read_file_window_pages_and_hashes() {
        let dir = test_dir("read");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("big.bin");
        let content: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        std::fs::write(&file, &content).unwrap();

        let (bytes, total, next, truncated) = read_file_window(&file, 0, 400).unwrap();
        assert_eq!(bytes.len(), 400);
        assert_eq!(total, 1000);
        assert_eq!(next, 400);
        assert!(truncated);
        assert_eq!(&bytes[..], &content[..400]);
        assert_eq!(sha256_hex(&bytes).len(), 64);

        let (rest, _, next2, truncated2) = read_file_window(&file, next, 400).unwrap();
        assert_eq!(rest.len(), 400);
        assert_eq!(next2, 800);
        assert!(truncated2);
        let (tail, _, next3, truncated3) = read_file_window(&file, next2, 400).unwrap();
        assert_eq!(tail.len(), 200);
        assert_eq!(next3, 1000);
        assert!(!truncated3, "读到底不再标记 truncated");

        assert!(read_file_window(&file, 5000, 10).is_err());
        assert!(read_file_window(&dir, 0, 10).is_err());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn read_file_max_response_json_stays_below_host_line_limit() {
        let dir = test_dir("line");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("medium.bin");
        let content = vec![0xab_u8; (READ_FILE_MAX_BYTES + 1024) as usize];
        std::fs::write(&file, &content).unwrap();
        let result = read_file_result(&json!({
            "path": file.to_string_lossy(),
            "length": 999_999_999u64
        }))
        .unwrap();
        assert_eq!(
            result.get("delivered").and_then(Value::as_u64),
            Some(READ_FILE_MAX_BYTES)
        );
        assert_eq!(result.get("truncated").and_then(Value::as_bool), Some(true));
        assert_eq!(
            result.get("nextOffset").and_then(Value::as_u64),
            Some(READ_FILE_MAX_BYTES)
        );
        let line = respond(&json!(1), Ok(result)).to_string();
        // 宿主 native.rs 的单行上限是 1 MiB（硬编码 1024*1024）。
        assert!(
            line.len() < 1024 * 1024,
            "read_file 响应行 {} 字节，超过宿主 1 MiB 上限",
            line.len()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tools_list_exposes_open_panel_and_shutdown() {
        let tools = tools_list();
        let names: Vec<&str> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        for expected in ["open_ui", "open_panel", "status", "read_file", "shutdown"] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
    }

    #[test]
    fn panel_url_parses() {
        let panel = "http://127.0.0.1:41234/?token=abcdef0123";
        assert_eq!(
            panel_url_parts(panel),
            Some((41234, "abcdef0123".to_string()))
        );
        for bad in [
            "https://127.0.0.1:1/?token=x",
            "http://10.0.0.1:1/?token=x",
            "http://127.0.0.1:0/?token=x",
            "http://127.0.0.1:1/",
        ] {
            assert!(panel_url_parts(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn windows_task_xml_escapes_paths_and_separates_arguments() {
        let exe = Path::new(r"C:\Program Files\MobiHop & Co\mobihop-transfer.exe");
        let dir = Path::new(r"C:\Users\张三\MobiHop 文件");
        let xml = build_windows_task_xml(exe, "10.0.0.1:47821", dir, Some("PC\\user"));
        assert!(xml.contains(
            "<Command>C:\\Program Files\\MobiHop &amp; Co\\mobihop-transfer.exe</Command>"
        ));
        assert!(xml.contains("<Arguments>daemon --bind 10.0.0.1:47821 --dir &quot;C:\\Users\\张三\\MobiHop 文件&quot; --panel-port 0</Arguments>"));
        assert!(xml.contains("<WorkingDirectory>C:\\Users\\张三\\MobiHop 文件</WorkingDirectory>"));
        assert!(xml.contains("<UserId>PC\\user</UserId>"));
        assert!(!xml.contains("&amp;amp;"));
    }

    #[test]
    fn daemon_record_parsing_accepts_old_and_new_markers() {
        let old = r#"{"pid": 12, "url": "http://127.0.0.1:1/?token=t", "bind": "10.0.0.1:47821", "startedAtMs": 5}"#;
        let parsed = parse_daemon_record(old).unwrap();
        assert_eq!(parsed.pid, 12);
        assert!(parsed.instance_id.is_empty());

        let new = serde_json::to_string(&DaemonRecord {
            pid: 99,
            instance_id: "abcd".into(),
            url: Some("http://127.0.0.1:2/?token=t".into()),
            bind: Some("127.0.0.1:47821".into()),
            started_at_ms: 7,
        })
        .unwrap();
        let parsed = parse_daemon_record(&new).unwrap();
        assert_eq!(parsed.instance_id, "abcd");
        assert_eq!(parsed.pid, 99);
    }

    #[test]
    fn classify_start_failure_maps_common_errors() {
        let (code, _) =
            classify_start_failure("写入 daemon.json 失败: 拒绝访问 (os error 5)", "x".into());
        assert_eq!(code, "permission_denied");
        let (code, _) = classify_start_failure(
            "监听 10.0.0.1:47821 失败: Os { code: 10048, kind: AddrInUse }",
            "x".into(),
        );
        assert_eq!(code, "port_in_use");
        let (code, _) = classify_start_failure("已有后台实例在运行", "x".into());
        assert_eq!(code, "already_running");
        let (code, _) = classify_start_failure("", "generic".into());
        assert_eq!(code, "daemon_start_failed");
    }
}
