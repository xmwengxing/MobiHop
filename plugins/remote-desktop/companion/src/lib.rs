//! MobiHop Remote Desktop Native Companion —— RD2（采集、编码、QUIC/TCP 传输、浏览器查看器与输入注入）。
//!
//! 约束（与 `mhop-plugin-runtime::native` 对齐）：
//! - stdout 只输出一行一个 JSON-RPC 响应，绝不打印日志；
//! - 单行上限 1 MiB；
//! - 每次请求默认 5 秒墙钟超时，所以 `tools/call` 必须快速返回；
//! - 绝不把邀请串 / token 回显到错误消息或日志里。

#![recursion_limit = "512"]
pub mod abr;
pub mod annexb;
pub mod audio;
pub mod audit;
pub mod clipboard;
pub mod clipboard_offer;
pub mod consent;
pub mod device_account;
pub mod display_follow;
pub mod dsu;
pub mod fec;
pub mod file_transfer;
pub mod frag;
pub mod gamepad;
pub mod hdr_meta;
pub mod host;
pub mod input;
pub mod interop;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod native_viewer_shared;
pub mod peripherals;
pub mod pipeline;
pub mod power;
pub mod privacy;
pub mod privacy_image;
pub mod session;
pub mod shared_dirs;
pub mod transport;
pub mod video;
pub mod viewer;
#[cfg(windows)]
pub mod win;

use std::net::SocketAddr;
use std::time::Instant;

use serde_json::{json, Value};

use crate::host::HostHandle;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use crate::host::HostOptions;
use crate::transport::TransportMode;
use crate::viewer::{ViewerHandle, WindowLaunchMode};

/// Companion 线协议版本。与宿主 `MHOP_RPC_VERSION=1` 对齐。
pub const PROTOCOL_VERSION: u32 = 1;
/// 单行 JSON 上限（与宿主 `native.rs` 的 1 MiB 上限一致）。
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// 当前交付阶段。
pub const PHASE: &str = "RD21";
/// 同时允许的 Viewer 会话上限。Stage A 解耦 Host/Viewer 互斥后，本机可被控同时控多台；
/// Stage C 的桌面墙直接复用这个上限。
pub const MAX_VIEWER_SESSIONS: usize = 16;

/// 当前进程全局活跃远程会话计数（入站被控流 + 出站主控查看器）。
/// 用于锁屏切入的 `SYSTEM` Winlogon 代理在解锁且完全空闲后平滑交回用户态进程。
static ACTIVE_SESSION_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub struct ActiveSessionGuard;

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        ACTIVE_SESSION_COUNT.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

pub fn enter_active_session() -> ActiveSessionGuard {
    ACTIVE_SESSION_COUNT.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    ActiveSessionGuard
}

pub fn active_session_count() -> usize {
    ACTIVE_SESSION_COUNT.load(std::sync::atomic::Ordering::Acquire)
}

/// 统一伴生数据目录（优先环境变量 `MRD_DATA_DIR`，次选 `%LOCALAPPDATA%\MobiHop\remote-desktop`）。
/// 锁屏切到 `SYSTEM` Winlogon 代理时由 Session 0 父进程注入原登录用户的 `MRD_DATA_DIR`，
/// 确保 TLS 指纹、自启参数、审计与诊断日志始终读写同一目录。
pub fn companion_data_dir() -> Option<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os("MRD_DATA_DIR").filter(|v| !v.is_empty()) {
        return Some(std::path::PathBuf::from(dir));
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("TEMP").map(std::path::PathBuf::from))?;
    Some(base.join("MobiHop").join("remote-desktop"))
}

/// 可靠的诊断日志文件路径（优先 `MRD_DATA_DIR/rd-companion.log` 或 `%LOCALAPPDATA%\MobiHop\remote-desktop\rd-companion.log`，
/// 服务/无用户目录时回退 `%ProgramData%\MobiHop\logs\rd-companion.log` 或 `%TEMP%\rd-companion.log`）。
pub fn companion_log_path() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let candidates = [
            companion_data_dir().map(|d| d.join("rd-companion.log")),
            std::env::var_os("ProgramData")
                .map(std::path::PathBuf::from)
                .map(|p| p.join("MobiHop").join("logs").join("rd-companion.log")),
            Some(std::path::PathBuf::from(
                r"C:\ProgramData\MobiHop\logs\rd-companion.log",
            )),
            std::env::var_os("TEMP")
                .map(std::path::PathBuf::from)
                .map(|p| p.join("rd-companion.log")),
        ];
        for cand in candidates.into_iter().flatten() {
            if let Some(parent) = cand.parent() {
                if std::fs::create_dir_all(parent).is_ok()
                    && std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&cand)
                        .is_ok()
                {
                    return Some(cand);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let dir = std::env::temp_dir().join("mobihop-rd");
        let _ = std::fs::create_dir_all(&dir);
        Some(dir.join("rd-companion.log"))
    }
}

fn diag_ring() -> &'static std::sync::Mutex<std::collections::VecDeque<String>> {
    static RING: std::sync::OnceLock<std::sync::Mutex<std::collections::VecDeque<String>>> =
        std::sync::OnceLock::new();
    RING.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::with_capacity(64)))
}

/// 直接追加一行带时间戳的诊断日志到磁盘（不依赖 SetStdHandle）并留存最近 64 条供 status 查询。
pub fn log_diag(msg: &str) {
    use std::io::Write as _;
    let ts_ms = crate::session::now_epoch_ms();
    let pid = std::process::id();
    let line = format!("[{ts_ms} pid={pid}] {msg}");
    {
        let mut ring = diag_ring().lock().unwrap_or_else(|e| e.into_inner());
        if ring.len() >= 64 {
            ring.pop_front();
        }
        ring.push_back(line.clone());
    }
    static LOG_PATH: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    let mut wrote_to_file = false;
    if let Some(path) = LOG_PATH.get_or_init(companion_log_path).as_ref() {
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.len() > 4 * 1024 * 1024 {
                let backup = path.with_extension("log.1");
                let _ = std::fs::remove_file(&backup);
                let _ = std::fs::rename(path, &backup);
            }
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            if writeln!(f, "{line}").is_ok() {
                wrote_to_file = true;
            }
        }
    }
    // Windows 下 stderr 已重定向到同一份 rd-companion.log；写盘成功时不再重复 eprintln!。
    if !wrote_to_file {
        eprintln!("{line}");
    }
}

pub fn recent_diag_logs() -> Vec<String> {
    diag_ring()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

/// 会话状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Hosting,
    Viewing,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionState::Idle => "idle",
            SessionState::Hosting => "hosting",
            SessionState::Viewing => "viewing",
        }
    }
}

/// Companion 的有状态入口，托管异步网络会话与本地查看器服务。
pub struct Companion {
    rt: tokio::runtime::Runtime,
    host: Option<HostHandle>,
    /// 多路 Viewer 会话，按建立顺序保存。
    ///
    /// 顺序即用户可见顺序：desktop_status 的顶层 viewer 字段（旧 UI 兼容）取第一条，
    /// 新 UI 读 viewers 数组。用 Vec 而不是 HashMap 是为了保留这个稳定顺序。
    viewers: Vec<ViewerHandle>,
    started_at: Instant,
    /// 用户是否在本进程内手动停止过被控（宿主后台巡检据此不再自动拉起，显式启动后复位）。
    host_manual_stop: bool,
}

impl Default for Companion {
    fn default() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");
        Self {
            rt,
            host: None,
            viewers: Vec::new(),
            started_at: Instant::now(),
            host_manual_stop: false,
        }
    }
}

/// RD21.21：被控自启持久化路径（上次成功启动的参数，剔除一切口令）。
fn autostart_path_with(base: &std::path::Path) -> std::path::PathBuf {
    base.join("host-autostart.json")
}

fn autostart_path() -> Option<std::path::PathBuf> {
    Some(autostart_path_with(&companion_data_dir()?))
}

fn persist_host_autostart_to(path: &std::path::Path, args: &serde_json::Map<String, Value>) {
    let mut sanitized = args.clone();
    sanitized.remove("accessPassword");
    sanitized.remove("password");
    // RD21.21：mesh_trusted 且未显式声明 allowControl 时补 true——组网互信的语义本就是
    // 免密直控，落盘缺省 false 会让自启后的会话永远只有观看权、开关动不了（真机症状）。
    let mesh_mode = sanitized
        .get("allowMeshTrust")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || sanitized
            .get("authMode")
            .and_then(Value::as_str)
            .is_some_and(|m| m == "mesh_trusted");
    if mesh_mode && !sanitized.contains_key("allowControl") {
        sanitized.insert("allowControl".into(), Value::Bool(true));
    }
    let payload = json!({ "args": Value::Object(sanitized) });
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(text) = serde_json::to_string(&payload) {
        let _ = std::fs::write(path, text);
    }
}

fn load_host_autostart_from(path: &std::path::Path) -> Option<serde_json::Map<String, Value>> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    value.get("args")?.as_object().cloned()
}

fn persist_host_autostart(args: &serde_json::Map<String, Value>) {
    if let Some(path) = autostart_path() {
        persist_host_autostart_to(&path, args);
    }
}

/// 热更新被控设置时同步改写自启参数文件（只改指定键，保留其它启动参数；口令字段由
/// `persist_host_autostart_to` 统一剔除）。这样被控运行中改「防止休眠」后，插件重启
/// 自启仍沿用新值，而不是回到首次启动时的旧参数。
fn update_host_autostart_args(update: impl FnOnce(&mut serde_json::Map<String, Value>)) {
    let Some(path) = autostart_path() else {
        return;
    };
    let mut args = load_host_autostart_from(&path).unwrap_or_default();
    update(&mut args);
    persist_host_autostart_to(&path, &args);
}

fn clear_host_autostart() {
    if let Some(path) = autostart_path() {
        let _ = std::fs::remove_file(path);
    }
}

impl Companion {
    pub fn new() -> Self {
        Self::default()
    }

    /// 清掉后台任务已经结束的僵尸 Host 句柄（否则状态永远「运行中」且无法重新启动）。
    fn prune_dead_host(&mut self) {
        if self.host.as_ref().is_some_and(|h| !h.is_alive()) {
            eprintln!("[rd] host task 已结束，回收僵尸 HostHandle");
            if let Some(mut dead) = self.host.take() {
                // Drop 会释放按键与面板；此时任务已退出，stop 只是幂等收尾。
                dead.stop();
            }
        }
    }

    /// RD21.21：进程启动时按上次成功参数自动拉起被控。
    ///
    /// 背景：此前被控只随被控端界面打开而启动，主控端点击「控制」时无人监听、
    /// 永远卡在连接中，必须先去被控端开一次界面。用户手动停止（session_stop）会清除标记。
    pub fn maybe_autostart_host(&mut self) {
        self.prune_dead_host();
        if self.host.is_some() {
            return;
        }
        let Some(path) = autostart_path() else {
            return;
        };
        let Some(args) = load_host_autostart_from(&path) else {
            return;
        };
        let resp = self.start_host_tool(&args);
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            eprintln!("[rd] 被控自启失败（等待界面打开时手动启动）：{resp}");
        }
    }

    /// 被控端启动前置条件的当前状态：`None` = 当前允许开启被控；
    /// `Some((code, message))` = 必须失败，且**必须**把这个错误如实报给调用方。
    ///
    /// 典型触发场景：Companion 跑在 Windows 服务会话（session 0），
    /// DXGI 桌面采集不可用；或从 session 0 跳进交互会话失败。
    fn host_start_blocker() -> Option<(String, String)> {
        crate::session::host_start_precondition(
            crate::session::in_service_session(),
            crate::session::relaunch_failure().as_deref(),
        )
        .err()
    }

    pub fn state(&self) -> SessionState {
        if self.host.as_ref().is_some_and(|h| h.is_alive()) {
            SessionState::Hosting
        } else if !self.viewers.is_empty() {
            SessionState::Viewing
        } else {
            SessionState::Idle
        }
    }

    /// 当前活跃 Viewer 会话数。
    pub fn viewer_count(&self) -> usize {
        self.viewers.len()
    }

    /// 按 sessionId 查 Viewer 下标。
    fn viewer_index_by_id(&self, session_id: &str) -> Option<usize> {
        self.viewers.iter().position(|v| v.session_id == session_id)
    }

    /// RD21.21：同 IP 旧会话无浏览器连接（窗口已关）时直接停掉替换，免得用户
    /// 关窗后重连被 duplicate_viewer 挡住（真机症状：关窗再点控制永远连不上）。
    fn replace_stale_viewer_for_ip(&mut self, remote_addr: &str) -> bool {
        if let Some(idx) = self.viewer_index_by_addr(remote_addr) {
            if self.viewers[idx].browser_count() == 0 {
                let mut old = self.viewers.remove(idx);
                old.stop();
                return true;
            }
        }
        false
    }

    /// 按远端地址查重复连接（同一台设备只允许一条会话，避免自己和自己打架）。
    /// RD21.13：按 IP 比较（忽略临时源端口）——同一设备重连时源端口必变，
    /// 按完整地址比对永远查不到重复，僵尸会话会挡住新连接。
    fn viewer_index_by_addr(&self, remote_addr: &str) -> Option<usize> {
        fn ip_key(addr: &str) -> &str {
            if let Some(rest) = addr.strip_prefix('[') {
                // IPv6: [ip]:port → ip 部分
                rest.split(']').next().unwrap_or(rest)
            } else {
                addr.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(addr)
            }
        }
        let want = ip_key(remote_addr);
        self.viewers
            .iter()
            .position(|v| ip_key(&v.remote_addr.to_string()) == want)
    }

    /// 建链之前做容量与重复检查，返回统一的 JSON-RPC 错误（测试辅助快捷入口）。
    #[cfg(test)]
    fn admit_viewer(&self, remote_addr: &str) -> Result<(), (i64, String)> {
        self.admit_viewer_with_role(remote_addr, true)
    }

    /// Phase B：按前台交互 / 后台桌面墙预览区分资源准入（前台优先，各会话权限与画面严格隔离）。
    fn admit_viewer_with_role(
        &self,
        remote_addr: &str,
        is_foreground: bool,
    ) -> Result<(), (i64, String)> {
        if self.viewer_index_by_addr(remote_addr).is_some() {
            return Err((
                -32602,
                format!("duplicate_viewer: {remote_addr} is already connected"),
            ));
        }
        let mut active_fg = 0usize;
        let mut active_wall = 0usize;
        let mut used_px_per_sec = 0u64;
        let mut used_bps = 0u64;
        for v in &self.viewers {
            let fg = v.permissions.iter().any(|p| p == "control");
            if fg {
                active_fg += 1;
                used_bps = used_bps.saturating_add(10_000_000);
            } else {
                active_wall += 1;
                used_bps = used_bps.saturating_add(800_000);
            }
            used_px_per_sec = used_px_per_sec
                .saturating_add((v.width as u64) * (v.height as u64) * (v.fps.max(1) as u64));
        }
        let budget = crate::abr::SessionAdmissionBudget {
            max_sessions: MAX_VIEWER_SESSIONS,
            ..Default::default()
        };
        match budget.evaluate(
            is_foreground,
            active_fg,
            active_wall,
            used_bps,
            used_px_per_sec,
        ) {
            crate::abr::AdmissionDecision::Allow { .. } => Ok(()),
            crate::abr::AdmissionDecision::Reject("too_many_viewers") => Err((
                -32602,
                format!("too_many_viewers: at most {MAX_VIEWER_SESSIONS} concurrent viewers"),
            )),
            crate::abr::AdmissionDecision::Reject(reason) => Err((
                -32602,
                format!("{reason}: foreground sessions take priority over background previews"),
            )),
        }
    }

    /// 处理一行输入；返回 `None` 表示这是通知（无 `id`）或空行。
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        if line.len() > MAX_LINE_BYTES {
            return Some(encode(error_response(
                Value::Null,
                -32700,
                "request line exceeds 1 MiB",
            )));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let request: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(_) => {
                return Some(encode(error_response(Value::Null, -32700, "parse error")));
            }
        };
        if !request.is_object() {
            return Some(encode(error_response(
                Value::Null,
                -32600,
                "invalid request: expected a JSON object",
            )));
        }
        let has_id = request.get("id").is_some();
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = match request.get("method").and_then(Value::as_str) {
            Some(method) if !method.is_empty() => method,
            _ => {
                return if has_id {
                    Some(encode(error_response(
                        id,
                        -32600,
                        "invalid request: method is required",
                    )))
                } else {
                    None
                };
            }
        };
        let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
        let result = self.dispatch(method, &params);
        if !has_id {
            return None;
        }
        Some(encode(match result {
            Ok(value) => json!({"jsonrpc": "2.0", "id": id, "result": value}),
            Err((code, message)) => error_response(id, code, &message),
        }))
    }

    fn dispatch(&mut self, method: &str, params: &Value) -> Result<Value, (i64, String)> {
        match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_u64)
                    .unwrap_or(PROTOCOL_VERSION as u64);
                if requested != PROTOCOL_VERSION as u64 {
                    return Err((
                        -32602,
                        format!(
                            "unsupported protocolVersion {requested}; host expects {PROTOCOL_VERSION}"
                        ),
                    ));
                }
                Ok(json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "phase": PHASE,
                    "serverInfo": {
                        "name": "mobihop-rd-host",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "capabilities": {
                        "tools": true,
                        "capture": cfg!(any(windows, target_os = "linux", target_os = "macos")),
                        "encode": cfg!(any(windows, target_os = "linux", target_os = "macos")),
                        "transport": true,
                        "input": cfg!(any(windows, target_os = "linux", target_os = "macos")),
                        "consent": true,
                        "audit": true,
                    },
                }))
            }
            "ping" => Ok(json!({"ok": true, "phase": PHASE})),
            "tools/list" => Ok(tool_definitions()),
            "tools/call" => self.call_tool(params),
            other => Err((-32601, format!("method not found: {other}"))),
        }
    }

    fn call_tool(&mut self, params: &Value) -> Result<Value, (i64, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or((-32602, "tools/call requires params.name".to_string()))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let args = args.as_object().ok_or((
            -32602,
            "tools/call params.arguments must be an object".to_string(),
        ))?;
        self.prune_dead_host();
        let value = match name {
            "desktop_status" | "desktop_session_info" => self.status(),
            // P1-19：危险的令牌修改 / 子进程诊断探针仅允许在调试构建中调用；
            // 发布版直接拒绝，避免生产 RPC 永久篡改进程令牌或拉起 PowerShell。
            "desktop_input_selftest" | "desktop_token_probe" if !cfg!(debug_assertions) => {
                tool_error(
                    "diagnostic_disabled",
                    "diagnostic probes that mutate process state are disabled in release builds",
                )
            }
            "desktop_input_selftest" => self.input_selftest_tool(),
            "desktop_token_probe" => {
                // 诊断工具绝不能杀 companion：裸指针探针出意外只返回错误文本。
                let probed =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(Self::token_probe));
                match probed {
                    Ok((groups, retry_ok)) => {
                        json!({"ok": true, "tokenGroups": groups, "afterEnableSetCursorPosOk": retry_ok})
                    }
                    Err(_) => {
                        tool_error("token_probe_panicked", "token probe panicked (recovered)")
                    }
                }
            }
            "desktop_displays_list" => displays_list(),
            "desktop_host_start" => self.start_host_tool(args),
            "desktop_host_invite" => self.host_invite_tool(args),
            "desktop_viewer_open" => self.open_viewer_tool(args),
            "desktop_viewer_connect" => self.connect_viewer_tool(args),
            "desktop_control_set" => self.control_set_tool(args),
            "desktop_disconnect_inbound" => self.disconnect_inbound_tool(args),
            "desktop_host_settings_update" => self.host_settings_update_tool(args),
            "desktop_power_action" => self.power_action_tool(args),
            "desktop_session_stop" => self.stop_session_tool(args),
            other => tool_error("unknown_tool", &format!("unknown tool: {other}")),
        };
        Ok(value)
    }

    fn start_host_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        let StreamArgs {
            width,
            height,
            fps,
            bitrate_bps,
        } = match parse_stream_args(args) {
            Ok(stream) => stream,
            Err(message) => return tool_error("invalid_arguments", &message),
        };
        let display = match args.get("display") {
            None => 0u32,
            Some(v) => match v.as_u64() {
                Some(n) if n <= u32::MAX as u64 => n as u32,
                _ => {
                    return tool_error(
                        "invalid_arguments",
                        "display must be a non-negative integer",
                    )
                }
            },
        };
        let window_title = match args.get("windowTitle") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() || trimmed.len() > 256 {
                    return tool_error("invalid_arguments", "windowTitle must be 1-256 characters");
                }
                Some(trimmed.to_string())
            }
            Some(_) => return tool_error("invalid_arguments", "windowTitle must be a string"),
        };
        // 协助码有效期：缺省 10 分钟，可配 5/10/30/60 分钟或「不过期」。
        let invite_ttl_ms = match parse_invite_ttl_args(args) {
            Ok(ttl) => ttl,
            Err(message) => return tool_error("invalid_arguments", &message),
        };
        let allow_control = match args.get("allowControl") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return tool_error("invalid_arguments", "allowControl must be a boolean"),
            },
        };
        let allow_power_actions = match args.get("allowPowerActions") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => {
                    return tool_error("invalid_arguments", "allowPowerActions must be a boolean")
                }
            },
        };
        // RD20：是否允许被控端操作系统账号/密码入网（默认 false = 关闭）。
        let allow_device_account_auth = match args.get("allowDeviceAccountAuth") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => {
                    return tool_error(
                        "invalid_arguments",
                        "allowDeviceAccountAuth must be a boolean",
                    )
                }
            },
        };
        // RD21：组网互信直控开关（默认关；开启时监听必须绑组网虚拟 IP，信任集决定谁能免密入网）。
        let allow_mesh_trust = match args.get("allowMeshTrust") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return tool_error("invalid_arguments", "allowMeshTrust must be a boolean"),
            },
        };
        let trusted_peer_vips: Vec<String> = match args.get("trustedPeerVips") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => {
                let Some(arr) = v.as_array() else {
                    return tool_error(
                        "invalid_arguments",
                        "trustedPeerVips must be an array of IP addresses",
                    );
                };
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return tool_error(
                            "invalid_arguments",
                            "trustedPeerVips entries must be IP address strings",
                        );
                    };
                    match s.trim().parse::<std::net::IpAddr>() {
                        Ok(ip) => out.push(ip.to_string()),
                        Err(_) => {
                            return tool_error(
                                "invalid_arguments",
                                "trustedPeerVips entries must be IP addresses",
                            )
                        }
                    }
                }
                out
            }
        };
        // RD21：协助码入网开关（默认开，与历史行为一致）。
        let allow_assist = match args.get("allowAssist") {
            None => true,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return tool_error("invalid_arguments", "allowAssist must be a boolean"),
            },
        };
        // 防止休眠（默认开）：被控运行期间阻止本机进入睡眠 / 息屏 / 空闲锁屏。
        let prevent_sleep = match args.get("preventSleep") {
            None | Some(Value::Null) => true,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return tool_error("invalid_arguments", "preventSleep must be a boolean"),
            },
        };
        let transport = match args.get("transport").and_then(Value::as_str) {
            None => TransportMode::Quic,
            Some(s) => match TransportMode::parse(s) {
                Some(m) => m,
                None => {
                    return tool_error("invalid_arguments", "transport must be 'quic' or 'tcp'")
                }
            },
        };
        let auto_generate_password = match args.get("autoGeneratePassword") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => {
                    return tool_error(
                        "invalid_arguments",
                        "autoGeneratePassword must be a boolean",
                    )
                }
            },
        };
        let access_password = match args.get("accessPassword") {
            None | Some(Value::Null) => {
                if auto_generate_password {
                    Some(crate::session::generate_readable_password())
                } else {
                    None
                }
            }
            Some(v) => match v.as_str() {
                Some(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        if auto_generate_password {
                            Some(crate::session::generate_readable_password())
                        } else {
                            None
                        }
                    } else if trimmed.len() < 4 || trimmed.len() > 64 {
                        return tool_error(
                            "invalid_arguments",
                            "accessPassword must be between 4 and 64 characters",
                        );
                    } else {
                        Some(trimmed.to_string())
                    }
                }
                None => return tool_error("invalid_arguments", "accessPassword must be a string"),
            },
        };
        // Phase 3：受控只读共享目录（`name=path@device[,device]` 列表）。
        let shared_dirs = match args.get("shareDirs") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => {
                let Some(arr) = v.as_array() else {
                    return tool_error(
                        "invalid_arguments",
                        "shareDirs must be an array of strings",
                    );
                };
                let mut out = Vec::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    let Some(s) = item.as_str() else {
                        return tool_error(
                            "invalid_arguments",
                            "shareDirs entries must be strings",
                        );
                    };
                    match crate::shared_dirs::parse_share_dir_spec(idx, s) {
                        Ok(g) => out.push(g),
                        Err(e) => return tool_error("invalid_arguments", &e),
                    }
                }
                out
            }
        };
        let parse_bool_arg = |name: &str, default: bool| -> Result<bool, String> {
            match args.get(name) {
                None | Some(Value::Null) => Ok(default),
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| format!("{name} must be a boolean")),
            }
        };
        let allow_multi_view = match parse_bool_arg("allowMultiView", false) {
            Ok(b) => b,
            Err(e) => return tool_error("invalid_arguments", &e),
        };
        let away_mode = match parse_bool_arg("awayMode", false) {
            Ok(b) => b,
            Err(e) => return tool_error("invalid_arguments", &e),
        };
        let privacy_image = args
            .get("privacyImage")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from);
        let follow_viewer_resolution = match parse_bool_arg("followViewerResolution", false) {
            Ok(b) => b,
            Err(e) => return tool_error("invalid_arguments", &e),
        };
        let dsu_enabled = match parse_bool_arg("dsuEnabled", false) {
            Ok(b) => b,
            Err(e) => return tool_error("invalid_arguments", &e),
        };
        let dsu_port = match args.get("dsuPort") {
            None | Some(Value::Null) => crate::dsu::DSU_DEFAULT_PORT,
            Some(v) => match v.as_u64() {
                Some(p) if (1024..=65535).contains(&p) => p as u16,
                _ => {
                    return tool_error(
                        "invalid_arguments",
                        "dsuPort must be an integer between 1024 and 65535",
                    )
                }
            },
        };
        let zako_display_mode = match args.get("zakoDisplayMode") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => {
                    if let Err(e) = crate::interop::parse_zako_display_mode(s) {
                        return tool_error("invalid_arguments", &e);
                    }
                    Some(s.to_string())
                }
                None => {
                    return tool_error(
                        "invalid_arguments",
                        "zakoDisplayMode must be a WIDTHxHEIGHT@HZ string",
                    )
                }
            },
        };
        let persistent = match args.get("persistent") {
            // RD21.21：缺省常驻——监听器在查看器断开后继续存在（一次性语义由邀请 TTL 到期停机负责），
            // 旧缺省「无口令即非持久」让 mesh_trusted 被控在首个会话结束就整体停机、后续永远连不上。
            None => true,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return tool_error("invalid_arguments", "persistent must be a boolean"),
            },
        };
        let default_port = if access_password.is_some() || persistent {
            crate::session::DEFAULT_DIRECT_PORT
        } else {
            0
        };
        let mut bind_addr = match parse_host_bind_addr(args, default_port) {
            Ok(a) => a,
            Err(msg) => return tool_error("invalid_arguments", msg),
        };
        let advertise_ip = args
            .get("advertiseIp")
            .and_then(Value::as_str)
            .map(str::to_string);

        // RD21：组网互信的信任根是「只有 mesh 数据面能投递到虚拟 IP」——监听必须绑在本机
        // 虚拟 IP 上，绑 0.0.0.0 等于把免密入口开给同网段任意主机。调用方未显式指定
        // bindAddr/bindIp 时自动绑到虚拟 IP（UI 不传 bindAddr 是常态，不能因此起不来）；
        // 显式指定了别的地址才拒绝。
        if allow_mesh_trust {
            let explicit_bind = matches!(
                args.get("bindAddr").or_else(|| args.get("bindIp")),
                Some(v) if !v.is_null()
            );
            bind_addr =
                match resolve_mesh_trust_bind(bind_addr, explicit_bind, advertise_ip.as_deref()) {
                    Ok(addr) => addr,
                    Err(message) => return tool_error("invalid_arguments", &message),
                };
        }

        // Stage A：Host 与 Viewer 解耦——正在控别人时也可以被控。只有一个 host 会话，
        // 但可以同时有多个 viewer 会话。
        if self.host.is_some() {
            return tool_error(
                "session_active",
                "stop the current host session before starting a new host",
            );
        }

        // RD18-fix：**必须放在参数校验之后**（参数错误优先报 `invalid_arguments`），
        // 但**必须在真正起 Host 之前**：服务会话（session 0）里桌面采集不可用，
        // 此时必须带稳定错误码 `not_interactive_session` 明确失败，
        // 绝不允许「进程起来了但功能不可用」被面板当成「已开启本机被控」。
        if let Some((code, message)) = Self::host_start_blocker() {
            return tool_error(&code, &message);
        }

        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            #[cfg(windows)]
            let backends_res = host::windows_backends_with_window(display, window_title.clone());
            #[cfg(target_os = "linux")]
            let backends_res = host::linux_backends(display);
            #[cfg(target_os = "macos")]
            let backends_res = host::macos_backends(display);
            let (_info, backends) = match backends_res {
                Ok(b) => b,
                Err(e) => return tool_error("host_start_failed", &e),
            };
            let opts = HostOptions {
                bind_addr,
                advertise_ip,
                display,
                window_title,
                width,
                height,
                fps,
                bitrate_bps,
                // RD21.20：GOP 拉长到约 30s（Sunshine 式长 GOP）——周期关键帧的
                // 质量脉冲是静止屏闪真源；恢复靠对端请求关键帧（限频 500ms）。
                gop: fps.saturating_mul(30).max(1),
                allow_control,
                allow_power_actions,
                allow_device_account_auth,
                allow_mesh_trust,
                trusted_peer_vips,
                allow_assist,
                prevent_sleep,
                transport,
                ttl_ms: invite_ttl_ms,
                access_password: access_password.clone(),
                shared_dirs,
                allow_multi_view,
                away_mode,
                privacy_image,
                follow_viewer_resolution,
                dsu_enabled,
                dsu_port,
                zako_display_mode,
                persistent,
                ..Default::default()
            };
            match self.rt.block_on(host::start_host(opts, backends)) {
                Ok(handle) => {
                    let mut resp = json!({
                        "ok": true,
                        "phase": PHASE,
                        "sessionId": handle.session_id,
                        "listenAddr": handle.listen_addr.to_string(),
                        "port": handle.listen_addr.port(),
                        "dsuEnabled": handle.dsu_addr().is_some(),
                        "dsuPort": handle.dsu_addr().map(|a| a.port()),
                        "dsuAddr": handle.dsu_addr().map(|a| a.to_string()),
                        "panelUrl": handle.panel_url,
                        "transport": handle.transport.as_str(),
                        "display": handle.display,
                        "width": width,
                        "height": height,
                        "fps": fps,
                        "bitrateBps": bitrate_bps,
                        "levelIdc": abr::required_level_idc(width, height, fps, bitrate_bps),
                        "allowControl": handle.allow_control,
                        "allowDeviceAccountAuth": handle.allow_device_account_auth,
                        "allowMeshTrust": allow_mesh_trust,
                        "trustedPeerCount": handle.snapshot().trusted_peer_count,
                        "allowAssist": handle.snapshot().allow_assist,
                        "preventSleep": handle.snapshot().prevent_sleep,
                        "directMode": handle.direct_mode,
                        "spkiFp": handle.spki_fp,
                        "expiresAtMs": handle.expires_at_ms(),
                        "inviteTtlSeconds": invite_ttl_ms.unwrap_or(0) / 1000,
                        "invite": handle.invite_string,
                    });
                    if let Some(pw) = access_password {
                        resp["accessPassword"] = Value::String(pw);
                    }
                    self.host = Some(handle);
                    self.host_manual_stop = false;
                    // RD21.21：记住这次启动参数（剔除口令后落盘），插件重启后自启被控。
                    persist_host_autostart(args);
                    resp
                }
                Err(e) => tool_error("host_start_failed", &e),
            }
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (
                width,
                height,
                fps,
                bitrate_bps,
                display,
                allow_control,
                allow_power_actions,
                allow_device_account_auth,
                allow_mesh_trust,
                trusted_peer_vips,
                allow_assist,
                prevent_sleep,
                transport,
                bind_addr,
                advertise_ip,
                access_password,
                persistent,
                invite_ttl_ms,
            );
            tool_error(
                "unsupported_platform",
                "desktop host capture is supported on Windows, Linux X11 and macOS",
            )
        }
    }

    /// 重新生成一次性协助码（Host 已在运行时）：轮换 token，旧码立即失效。
    ///
    /// 未开启被控时返回明确的 `host_not_running`，绝不静默失败。
    fn host_invite_tool(&mut self, _args: &serde_json::Map<String, Value>) -> Value {
        let Some(handle) = self.host.as_ref() else {
            return tool_error(
                "host_not_running",
                "no host session is running; enable hosting first, then generate the invite",
            );
        };
        if !handle.snapshot().allow_assist {
            return tool_error(
                "assist_disabled",
                "assist invites are disabled by this host's settings",
            );
        }
        match handle.rotate_invite() {
            Ok(invite) => json!({
                "ok": true,
                "phase": PHASE,
                "sessionId": handle.session_id,
                "invite": invite,
                "inviteTtlSeconds": handle.invite_ttl_ms() / 1000,
                "expiresAtMs": handle.expires_at_ms(),
            }),
            Err(e) => tool_error("invite_generate_failed", &e),
        }
    }

    fn open_viewer_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        // RD21.13：准入前先剪僵尸会话（突然断开的旧会话任务可能还挂着），避免误判重复/超额。
        self.prune_viewers();
        let invite = match args.get("invite").and_then(Value::as_str) {
            Some(invite) if !invite.trim().is_empty() => invite.trim(),
            _ => {
                return tool_error(
                    "invalid_arguments",
                    "invite is required and must be a non-empty string",
                );
            }
        };
        let transport_override = match args.get("transport").and_then(Value::as_str) {
            None => None,
            Some(s) => match TransportMode::parse(s) {
                Some(m) => Some(m),
                None => {
                    return tool_error("invalid_arguments", "transport must be 'quic' or 'tcp'")
                }
            },
        };
        let window_mode = match args.get("windowMode").and_then(Value::as_str) {
            None => WindowLaunchMode::None,
            Some(s) => match WindowLaunchMode::parse(s) {
                Some(m) => m,
                None => {
                    return tool_error(
                        "invalid_arguments",
                        "windowMode must be 'native', 'app', 'browser' or 'none'",
                    )
                }
            },
        };
        let initial_preset = match parse_optional_preset_arg(args) {
            Ok(v) => v,
            Err(msg) => return tool_error("invalid_arguments", &msg),
        };
        if self.viewers.len() >= MAX_VIEWER_SESSIONS {
            return tool_error(
                "too_many_viewers",
                format!("at most {MAX_VIEWER_SESSIONS} concurrent viewers").as_str(),
            );
        }
        // 绝不回显 invite/token。
        match self.rt.block_on(viewer::open_viewer_with_mode(
            invite,
            transport_override,
            window_mode,
            initial_preset,
        )) {
            Ok(mut handle) => {
                // 邀请串里的 vip/port 只有在解析后才拿得到，所以重复检查放在建链之后；
                // 命中重复就立刻停掉这条新会话，绝不留下两条指向同一设备的流。
                if self
                    .viewer_index_by_addr(&handle.remote_addr.to_string())
                    .is_some()
                {
                    // RD21.21：旧会话无浏览器（窗口已关）直接替换；仍有浏览器才报错。
                    let addr = handle.remote_addr.to_string();
                    if !self.replace_stale_viewer_for_ip(&addr) {
                        handle.stop();
                        return tool_error(
                            "duplicate_viewer",
                            format!("duplicate_viewer: {addr} is already connected").as_str(),
                        );
                    }
                }
                let resp = json!({
                    "ok": true,
                    "phase": PHASE,
                    "sessionId": handle.session_id,
                    "viewerUrl": handle.viewer_url,
                    "remoteAddr": handle.remote_addr.to_string(),
                    "transport": handle.transport.as_str(),
                    "peerFp": handle.peer_fp,
                    "launchedMode": handle.launched_mode,
                    "watchOnly": handle.watch_only,
                    "preview": handle.preview,
                    "fallbackReason": handle.fallback_reason,
                    "width": handle.width,
                    "height": handle.height,
                    "fps": handle.fps,
                    "permissions": handle.permissions,
                });
                self.viewers.push(handle);
                resp
            }
            Err(e) => {
                let (code, msg) = e.split_once(": ").unwrap_or(("viewer_open_failed", &e));
                tool_error(code, msg)
            }
        }
    }

    fn connect_viewer_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        // RD21.13：准入前先剪僵尸会话（突然断开的旧会话任务可能还挂着），避免误判重复/超额。
        self.prune_viewers();
        let host = match args.get("host").and_then(Value::as_str) {
            Some(h) if !h.trim().is_empty() => h.trim(),
            _ => {
                return tool_error(
                    "invalid_arguments",
                    "host is required and must be a non-empty IP address",
                );
            }
        };
        let port = match args.get("port") {
            None => crate::session::DEFAULT_DIRECT_PORT,
            Some(v) => match v.as_u64() {
                Some(p) if (1..=65535).contains(&p) => p as u16,
                _ => return tool_error("invalid_arguments", "port must be between 1 and 65535"),
            },
        };
        // RD20/RD21：认证模式 —— `access_password`（设备访问密码，默认）/ `device_account`
        // （被控端操作系统账号）/ `mesh_trusted`（组网互信直控，不带凭据）。
        let auth_mode = match args.get("authMode") {
            None | Some(Value::Null) => crate::session::AuthMode::Legacy,
            Some(v) => match v.as_str() {
                Some(s) => match crate::session::AuthMode::parse(s) {
                    Some(m) => m,
                    None => return tool_error(
                        "invalid_arguments",
                        "authMode must be one of: access_password, device_account, mesh_trusted",
                    ),
                },
                None => return tool_error("invalid_arguments", "authMode must be a string"),
            },
        };
        // RD21：mesh_trusted 不需要（也不允许）密码；其余模式凭据必填，密码绝不回显。
        let password = match args.get("password").and_then(Value::as_str) {
            Some(p) if !p.trim().is_empty() => {
                if auth_mode == crate::session::AuthMode::MeshTrusted {
                    return tool_error(
                        "invalid_arguments",
                        "password must be omitted when authMode is mesh_trusted",
                    );
                }
                p.trim()
            }
            _ => {
                if auth_mode == crate::session::AuthMode::MeshTrusted {
                    ""
                } else {
                    return tool_error(
                        "invalid_arguments",
                        "password is required and must be a non-empty string",
                    );
                }
            }
        };
        // RD20：设备账号模式必须给账号名；其它模式给账号名没有意义（直接拒绝，避免误用）。
        let username = match args.get("username") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_str() {
                Some(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                _ => return tool_error("invalid_arguments", "username must be a non-empty string"),
            },
        };
        if auth_mode == crate::session::AuthMode::DeviceAccount && username.is_none() {
            return tool_error(
                "invalid_arguments",
                "username is required when authMode is device_account",
            );
        }
        if auth_mode != crate::session::AuthMode::DeviceAccount && username.is_some() {
            return tool_error(
                "invalid_arguments",
                "username is only allowed when authMode is device_account",
            );
        }
        let transport = match args.get("transport").and_then(Value::as_str) {
            None => TransportMode::Quic,
            Some(s) => match TransportMode::parse(s) {
                Some(m) => m,
                None => {
                    return tool_error("invalid_arguments", "transport must be 'quic' or 'tcp'")
                }
            },
        };
        let window_mode = match args.get("windowMode").and_then(Value::as_str) {
            None => WindowLaunchMode::App,
            Some(s) => match WindowLaunchMode::parse(s) {
                Some(m) => m,
                None => {
                    return tool_error(
                        "invalid_arguments",
                        "windowMode must be 'native', 'app', 'browser' or 'none'",
                    )
                }
            },
        };
        // RD21：仅观看会话（桌面墙单击进入）；类型非法直接拒绝，不静默当 false。
        let initial_preset = match parse_optional_preset_arg(args) {
            Ok(v) => v,
            Err(msg) => return tool_error("invalid_arguments", &msg),
        };
        let watch_only = match args.get("watchOnly") {
            None | Some(Value::Null) => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return tool_error("invalid_arguments", "watchOnly must be a boolean"),
            },
        };
        let trust_new_host_key = match args.get("trustNewHostKey") {
            None | Some(Value::Null) => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => {
                    return tool_error("invalid_arguments", "trustNewHostKey must be a boolean")
                }
            },
        };
        if let Err((_, msg)) = self.admit_viewer_with_role(&format!("{host}:{port}"), !watch_only) {
            // RD21.21：同 IP 旧会话无浏览器（窗口已关）直接替换，不再挡重连。
            let replaced =
                msg.starts_with("duplicate_viewer") && self.replace_stale_viewer_for_ip(host);
            if !replaced {
                let code = if msg.starts_with("duplicate_viewer") {
                    "duplicate_viewer"
                } else if msg.starts_with("resource_budget_exhausted_for_preview") {
                    "resource_budget_exhausted_for_preview"
                } else {
                    "too_many_viewers"
                };
                return tool_error(code, &msg);
            }
        }
        // 绝不回显 password。
        let direct_auth = crate::viewer::DirectAuth {
            password: password.to_string(),
            username,
            mode: auth_mode,
            watch_only,
            trust_new_host_key,
        };
        match self.rt.block_on(viewer::open_viewer_direct(
            host,
            port,
            &direct_auth,
            transport,
            window_mode,
            initial_preset,
        )) {
            Ok(mut handle) => {
                if self
                    .viewer_index_by_addr(&handle.remote_addr.to_string())
                    .is_some()
                {
                    // RD21.21：旧会话无浏览器（窗口已关）直接替换；仍有浏览器才报错。
                    let addr = handle.remote_addr.to_string();
                    if !self.replace_stale_viewer_for_ip(&addr) {
                        handle.stop();
                        return tool_error(
                            "duplicate_viewer",
                            format!("duplicate_viewer: {addr} is already connected").as_str(),
                        );
                    }
                }
                let resp = json!({
                    "ok": true,
                    "phase": PHASE,
                    "sessionId": handle.session_id,
                    "viewerUrl": handle.viewer_url,
                    "remoteAddr": handle.remote_addr.to_string(),
                    "transport": handle.transport.as_str(),
                    "peerFp": handle.peer_fp,
                    "launchedMode": handle.launched_mode,
                    "watchOnly": handle.watch_only,
                    "preview": handle.preview,
                    "fallbackReason": handle.fallback_reason,
                    "width": handle.width,
                    "height": handle.height,
                    "fps": handle.fps,
                    "permissions": handle.permissions,
                });
                self.viewers.push(handle);
                resp
            }
            Err(e) => {
                let (code, msg) = e.split_once(": ").unwrap_or(("viewer_connect_failed", &e));
                tool_error(code, msg)
            }
        }
    }

    fn control_set_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        let Some(allow) = args.get("allowControl").and_then(Value::as_bool) else {
            return tool_error(
                "invalid_arguments",
                "allowControl is required and must be a boolean",
            );
        };
        let Some(host) = &self.host else {
            return tool_error("no_active_host", "no active host session");
        };
        // RD21：带 sessionId 时只调整该入站会话的生效控制权（面板「谁在看/控我」卡片）；
        // 不带则维持历史全局语义（同步到全部非仅观看会话）。
        if let Some(session_id) = args.get("sessionId").and_then(Value::as_str) {
            let session_id = session_id.trim();
            if session_id.is_empty() {
                return tool_error("invalid_arguments", "sessionId must be a non-empty string");
            }
            return match host.set_session_control(session_id, allow) {
                Ok(()) => json!({
                    "ok": true,
                    "allowControl": allow,
                    "sessionId": session_id,
                    "state": host.snapshot().state,
                }),
                Err(code) => tool_error(
                    &code,
                    &format!("cannot set control for session {session_id}: {code}"),
                ),
            };
        }
        host.set_control_enabled(allow);
        json!({
            "ok": true,
            "allowControl": allow,
            "state": host.snapshot().state,
        })
    }

    /// RD21：断开指定入站会话（面板「谁在看/控我」→断开）。幂等：不存在即如实回报。
    fn disconnect_inbound_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        let Some(session_id) = args.get("sessionId").and_then(Value::as_str) else {
            return tool_error("invalid_arguments", "sessionId is required");
        };
        let session_id = session_id.trim();
        if session_id.is_empty() {
            return tool_error("invalid_arguments", "sessionId must be a non-empty string");
        }
        let Some(host) = &self.host else {
            return tool_error("no_active_host", "no active host session");
        };
        if host.disconnect_inbound(session_id) {
            json!({"ok": true, "disconnected": true, "sessionId": session_id})
        } else {
            json!({"ok": true, "disconnected": false, "sessionId": session_id})
        }
    }

    /// RD21：热更新被控设置（协助开关/电源开关/信任集）。
    /// 守卫：有活跃入站会话时拒绝鉴权与电源类变更（`active_session_conflict`），
    /// 避免会话中途翻转门槛导致两端都踩坑；空字段表示不改。
    fn host_settings_update_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        let parse_bool = |key: &str| -> Result<Option<bool>, Value> {
            match args.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(v) => match v.as_bool() {
                    Some(b) => Ok(Some(b)),
                    None => Err(tool_error(
                        "invalid_arguments",
                        &format!("{key} must be a boolean"),
                    )),
                },
            }
        };
        let allow_assist = match parse_bool("allowAssist") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let allow_power = match parse_bool("allowPowerActions") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let prevent_sleep = match parse_bool("preventSleep") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let allow_mesh_trust = match parse_bool("allowMeshTrust") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let allow_device_account_auth = match parse_bool("allowDeviceAccountAuth") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let auth_password = match parse_bool("authPassword") {
            Ok(v) => v,
            Err(e) => return e,
        };
        // 初始画质预设（被控默认流参数）：保存后立即热更新，同时写入自启参数文件。
        let preset = match args.get("preset") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => None,
            Some(Value::String(s)) => match crate::abr::parse_preset(s) {
                Some(p) => Some(p),
                None => {
                    return tool_error(
                        "invalid_arguments",
                        &format!(
                            "preset must be one of: {}",
                            crate::abr::preset_names().join(", ")
                        ),
                    )
                }
            },
            Some(_) => return tool_error("invalid_arguments", "preset must be a string"),
        };
        let trusted: Option<Vec<String>> = match args.get("trustedPeerVips") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let Some(arr) = v.as_array() else {
                    return tool_error(
                        "invalid_arguments",
                        "trustedPeerVips must be an array of IP addresses",
                    );
                };
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return tool_error(
                            "invalid_arguments",
                            "trustedPeerVips entries must be IP address strings",
                        );
                    };
                    match s.trim().parse::<std::net::IpAddr>() {
                        Ok(ip) => out.push(ip.to_string()),
                        Err(_) => {
                            return tool_error(
                                "invalid_arguments",
                                "trustedPeerVips entries must be IP addresses",
                            )
                        }
                    }
                }
                Some(out)
            }
        };
        let Some(host) = &self.host else {
            return tool_error("no_active_host", "no active host session");
        };
        let guarded = allow_assist.is_some()
            || allow_power.is_some()
            || trusted.is_some()
            || allow_mesh_trust.is_some()
            || allow_device_account_auth.is_some()
            || auth_password.is_some();
        if guarded && host.has_active_inbound() {
            return tool_error(
                "active_session_conflict",
                "an inbound remote session is active; end it before changing authentication or power settings",
            );
        }
        // 热开启访问密码且当前未设置时生成一个可读密码，随响应回显给本页面板。
        let generated_password = if auth_password == Some(true) && !host.has_access_password() {
            Some(crate::session::generate_readable_password())
        } else {
            None
        };
        let password_change: Option<Option<String>> = match auth_password {
            Some(false) => Some(None),
            Some(true) => generated_password.clone().map(Some),
            None => None,
        };
        if let Err(msg) =
            host.update_auth_settings(allow_mesh_trust, allow_device_account_auth, password_change)
        {
            return tool_error("internal_error", &msg);
        }
        let trusted_for_persist = trusted.clone();
        let (assist_now, power_now, trusted_count, prevent_sleep_now) =
            host.update_settings(allow_assist, allow_power, trusted, prevent_sleep);
        // 热更新后同步自启参数，插件重启自启不回到旧值。
        if allow_assist.is_some()
            || allow_power.is_some()
            || allow_mesh_trust.is_some()
            || allow_device_account_auth.is_some()
            || auth_password.is_some()
            || trusted_for_persist.is_some()
            || prevent_sleep.is_some()
        {
            update_host_autostart_args(|args| {
                if let Some(v) = allow_assist {
                    args.insert("allowAssist".into(), Value::Bool(v));
                }
                if let Some(v) = allow_power {
                    args.insert("allowPowerActions".into(), Value::Bool(v));
                }
                if let Some(v) = allow_mesh_trust {
                    args.insert("allowMeshTrust".into(), Value::Bool(v));
                }
                if let Some(v) = allow_device_account_auth {
                    args.insert("allowDeviceAccountAuth".into(), Value::Bool(v));
                }
                if let Some(v) = auth_password {
                    args.insert("autoGeneratePassword".into(), Value::Bool(v));
                    args.remove("accessPassword");
                }
                if let Some(vips) = &trusted_for_persist {
                    args.insert("trustedPeerVips".into(), json!(vips));
                }
                if let Some(enabled) = prevent_sleep {
                    args.insert("preventSleep".into(), Value::Bool(enabled));
                }
            });
        }
        // 初始画质预设热更新 + 同步自启参数（清掉旧的分项覆盖，避免重启后回到旧档位）。
        if let Some(p) = preset {
            host.update_default_stream(p.width, p.height, p.fps, p.bitrate_bps);
            update_host_autostart_args(|args| {
                args.insert("preset".into(), Value::String(p.name.to_string()));
                for key in ["maxWidth", "maxHeight", "maxFps", "bitrateBps"] {
                    args.remove(key);
                }
            });
        }
        let snap = host.snapshot();
        let mut resp = json!({
            "ok": true,
            "allowAssist": assist_now,
            "allowPowerActions": power_now,
            "trustedPeerCount": trusted_count,
            "preventSleep": prevent_sleep_now,
            "allowMeshTrust": snap.allow_mesh_trust,
            "allowDeviceAccountAuth": snap.allow_device_account_auth,
            "requireAccessPassword": snap.direct_mode,
            "preset": preset.map(|p| p.name),
            "stream": snap.stream,
        });
        if let Some(pw) = generated_password {
            resp["accessPassword"] = Value::String(pw);
        }
        resp
    }

    /// RD21：请求对端执行重启/关机。内部建一条短命直连会话发 SystemAction 后立刻断开；
    /// 是否放行由被控端裁决（控制权 + allowPowerActions），失败如实透传错误码。
    /// 不经 viewers 会话池登记：与已有查看器并存时由被控端单会话互斥给出 session_busy。
    fn power_action_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        let host = match args.get("host").and_then(Value::as_str) {
            Some(h) if !h.trim().is_empty() => h.trim(),
            _ => {
                return tool_error(
                    "invalid_arguments",
                    "host is required and must be a non-empty IP address",
                )
            }
        };
        let port = match args.get("port") {
            None => crate::session::DEFAULT_DIRECT_PORT,
            Some(v) => match v.as_u64() {
                Some(p) if (1..=65535).contains(&p) => p as u16,
                _ => return tool_error("invalid_arguments", "port must be between 1 and 65535"),
            },
        };
        let action_raw = match args.get("action").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => s.trim(),
            _ => {
                return tool_error(
                    "invalid_arguments",
                    "action is required and must be restart or shutdown",
                )
            }
        };
        let Some(action) = crate::session::SystemActionKind::parse(action_raw) else {
            return tool_error(
                "invalid_arguments",
                "action is required and must be restart or shutdown",
            );
        };
        if !matches!(
            action,
            crate::session::SystemActionKind::Restart | crate::session::SystemActionKind::Shutdown
        ) {
            return tool_error("invalid_arguments", "action must be restart or shutdown");
        }
        let auth_mode = match args.get("authMode") {
            None | Some(Value::Null) => crate::session::AuthMode::Legacy,
            Some(v) => match v.as_str() {
                Some(s) => match crate::session::AuthMode::parse(s) {
                    Some(m) => m,
                    None => return tool_error(
                        "invalid_arguments",
                        "authMode must be one of: access_password, device_account, mesh_trusted",
                    ),
                },
                None => return tool_error("invalid_arguments", "authMode must be a string"),
            },
        };
        let password = match args.get("password").and_then(Value::as_str) {
            Some(p) if !p.trim().is_empty() => {
                if auth_mode == crate::session::AuthMode::MeshTrusted {
                    return tool_error(
                        "invalid_arguments",
                        "password must be omitted when authMode is mesh_trusted",
                    );
                }
                p.trim().to_string()
            }
            _ => {
                if auth_mode == crate::session::AuthMode::MeshTrusted {
                    String::new()
                } else {
                    return tool_error(
                        "invalid_arguments",
                        "password is required and must be a non-empty string",
                    );
                }
            }
        };
        let username = match args.get("username") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_str() {
                Some(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                _ => return tool_error("invalid_arguments", "username must be a non-empty string"),
            },
        };
        if auth_mode == crate::session::AuthMode::DeviceAccount && username.is_none() {
            return tool_error(
                "invalid_arguments",
                "username is required when authMode is device_account",
            );
        }
        if auth_mode != crate::session::AuthMode::DeviceAccount && username.is_some() {
            return tool_error(
                "invalid_arguments",
                "username is only allowed when authMode is device_account",
            );
        }
        let transport = match args.get("transport").and_then(Value::as_str) {
            None => TransportMode::Quic,
            Some(s) => match TransportMode::parse(s) {
                Some(m) => m,
                None => {
                    return tool_error("invalid_arguments", "transport must be 'quic' or 'tcp'")
                }
            },
        };
        let direct_auth = crate::viewer::DirectAuth {
            password,
            username,
            mode: auth_mode,
            watch_only: false,
            trust_new_host_key: false,
        };
        match self.rt.block_on(viewer::open_viewer_direct(
            host,
            port,
            &direct_auth,
            transport,
            WindowLaunchMode::None,
            None,
        )) {
            Ok(mut handle) => {
                let remote = handle.remote_addr.to_string();
                match handle.send_system_action(action) {
                    Ok(()) => {
                        // 给对端执行命令留一点时间（shutdown.exe /r /s 本身带延迟提交）。
                        std::thread::sleep(std::time::Duration::from_millis(400));
                        handle.stop();
                        json!({
                            "ok": true,
                            "action": action.as_str(),
                            "remoteAddr": remote,
                            "note": "system action request delivered; the controlled machine decides whether to execute it",
                        })
                    }
                    Err(e) => {
                        handle.stop();
                        tool_error("power_action_failed", &e)
                    }
                }
            }
            Err(e) => {
                let (code, msg) = e.split_once(": ").unwrap_or(("power_connect_failed", &e));
                tool_error(code, msg)
            }
        }
    }

    /// 停止会话：缺省（无参数）停全部，保持旧行为；新增 sessionId / role 精确停止。
    fn stop_session_tool(&mut self, args: &serde_json::Map<String, Value>) -> Value {
        let role = match args.get("role").and_then(Value::as_str) {
            None => "all",
            Some("all") => "all",
            Some("host") => "host",
            Some("viewer") => "viewer",
            Some(_) => {
                return tool_error(
                    "invalid_arguments",
                    "role must be one of: all, host, viewer",
                )
            }
        };
        let session_id = match args.get("sessionId").and_then(Value::as_str) {
            None => None,
            Some(id) if id.trim().is_empty() => {
                return tool_error("invalid_arguments", "sessionId must not be empty")
            }
            Some(id) => Some(id.trim().to_string()),
        };
        if session_id.is_some() && role == "host" {
            return tool_error(
                "invalid_arguments",
                "sessionId only applies to viewer sessions",
            );
        }
        if let Some(id) = session_id.as_deref() {
            if self.viewer_index_by_id(id).is_none() {
                return tool_error("unknown_session", &format!("no viewer session {id}"));
            }
        }

        let mut stopped_host = false;
        if role != "viewer" && session_id.is_none() {
            if let Some(mut host) = self.host.take() {
                host.stop();
                stopped_host = true;
                self.host_manual_stop = true;
                // RD21.21：手动停止即取消自启（被控端界面点「停止」同样走本工具）。
                clear_host_autostart();
            }
        }

        let mut stopped_viewers: Vec<String> = Vec::new();
        match session_id {
            Some(id) => {
                if let Some(index) = self.viewer_index_by_id(&id) {
                    let mut viewer = self.viewers.remove(index);
                    viewer.stop();
                    stopped_viewers.push(viewer.session_id.clone());
                }
            }
            None => {
                for mut viewer in self.viewers.drain(..) {
                    viewer.stop();
                    stopped_viewers.push(viewer.session_id.clone());
                }
            }
        }
        let stopped = stopped_host || !stopped_viewers.is_empty();
        json!({
            "ok": true,
            "state": self.state().as_str(),
            "stopped": stopped,
            "stoppedHost": stopped_host,
            "stoppedViewers": stopped_viewers,
            "activeViewers": self.viewers.len(),
            "message": if stopped { "session stopped" } else { "no active session" },
        })
    }

    /// 清掉后台任务已经结束的 Viewer 会话（原生窗口关闭 / 页面 beacon / 对端断开）。
    /// 返回被回收的 sessionId，便于审计与测试断言。
    fn prune_viewers(&mut self) -> Vec<String> {
        let mut removed = Vec::new();
        let mut index = 0;
        while index < self.viewers.len() {
            if self.viewers[index].is_finished() {
                let mut viewer = self.viewers.remove(index);
                viewer.stop();
                removed.push(viewer.session_id.clone());
            } else {
                index += 1;
            }
        }
        removed
    }

    /// RD21.10 诊断工具：用真实输入后端移动光标并回读位置，区分「SendInput 被接受
    /// 却不达桌面」与「注入链路正常」。只移动鼠标（不点击），返回前后坐标。
    /// 令牌组探测（自检共用）：统计组启用/拒绝/禁用数，并尝试全启用后重试 SetCursorPos。
    #[cfg(windows)]
    fn token_probe() -> (String, bool) {
        unsafe {
            use windows::Win32::Security::{GetTokenInformation, TokenGroups, TOKEN_QUERY};
            use windows::Win32::System::Threading::GetCurrentProcess;
            use windows::Win32::System::Threading::OpenProcessToken;
            let mut probe = String::new();
            let mut head = windows::Win32::Foundation::HANDLE::default();
            let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut head).is_ok();
            let retry_ok = false;
            if opened {
                let mut needed = 0u32;
                let _ = GetTokenInformation(head, TokenGroups, None, 0, &mut needed);
                // 用 8 字节对齐缓冲承载 TOKEN_GROUPS，避免 Vec<u8> 1 字节对齐强转 UB。
                let mut words = vec![0u64; (needed.max(64) as usize).div_ceil(8)];
                let cap = (words.len() * 8) as u32;
                if GetTokenInformation(
                    head,
                    TokenGroups,
                    Some(words.as_mut_ptr() as *mut _),
                    cap,
                    &mut needed,
                )
                .is_ok()
                {
                    let count = u32::from_ne_bytes([
                        words[0] as u8,
                        (words[0] >> 8) as u8,
                        (words[0] >> 16) as u8,
                        (words[0] >> 24) as u8,
                    ]) as usize;
                    let groups_off =
                        std::mem::offset_of!(windows::Win32::Security::TOKEN_GROUPS, Groups);
                    let entry_size =
                        std::mem::size_of::<windows::Win32::Security::SID_AND_ATTRIBUTES>();
                    let bytes_len = words.len() * 8;
                    if groups_off + count.saturating_mul(entry_size) <= bytes_len {
                        let groups = std::slice::from_raw_parts(
                            (words.as_ptr() as *const u8).add(groups_off)
                                as *const windows::Win32::Security::SID_AND_ATTRIBUTES,
                            count,
                        );
                        let (mut en, mut deny, mut dis) = (0u32, 0u32, 0u32);
                        let mut deny_sids: Vec<String> = Vec::new();
                        for g in groups {
                            let attr = g.Attributes;
                            if attr & 0x10 != 0 {
                                deny += 1;
                                let mut sid_str = windows::core::PWSTR::null();
                                if windows::Win32::Security::Authorization::ConvertSidToStringSidW(
                                    g.Sid,
                                    &mut sid_str,
                                )
                                .is_ok()
                                    && !sid_str.is_null()
                                {
                                    if let Ok(s) = sid_str.to_string() {
                                        deny_sids.push(s);
                                    }
                                    // ConvertSidToStringSidW 返回 LocalAlloc 内存，必须 LocalFree。
                                    let _ = windows::Win32::Foundation::LocalFree(Some(
                                        windows::Win32::Foundation::HLOCAL(
                                            sid_str.0 as *mut core::ffi::c_void,
                                        ),
                                    ));
                                }
                            }
                            // SE_GROUP_USE_FOR_DENY_ONLY
                            else if attr & 0x4 != 0 {
                                en += 1;
                            }
                            // SE_GROUP_ENABLED
                            else {
                                dis += 1;
                            }
                        }
                        probe = format!(
                            "total={count} enabled={en} denyOnly={deny} disabled={dis} denySids=[{}]",
                            deny_sids.join(",")
                        );
                    } else {
                        probe =
                            format!("invalid token groups buffer: count={count} cap={bytes_len}");
                    }
                }
                // 只读探测：不再调用 AdjustTokenGroups 永久篡改进程令牌，也不移动鼠标。
                let _ = windows::Win32::Foundation::CloseHandle(head);
            }
            (probe, retry_ok)
        }
    }

    #[cfg(not(windows))]
    fn token_probe() -> (String, bool) {
        ("n/a".into(), false)
    }

    fn input_selftest_tool(&mut self) -> Value {
        // 发布构建禁止巡检自测移动本机鼠标、写 ProgramData 或拉起 PowerShell 子进程，
        // 仅保留只读环境信息，避免生产 RPC 产生副作用。
        #[cfg(all(windows, not(debug_assertions)))]
        {
            let (tok_groups, _) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(Self::token_probe))
                    .unwrap_or_else(|_| ("panicked(recovered)".to_string(), false));
            return json!({
                "ok": true,
                "readOnly": true,
                "note": "release build: side-effect free diagnostics only",
                "session": crate::win::dxgi::current_session_id(),
                "station": crate::win::dxgi::process_station_name(),
                "threadDesktop": crate::win::dxgi::thread_desktop_name(),
                "inputDesktop": crate::win::dxgi::input_desktop_name(),
                "tokenGroups": tok_groups,
            });
        }
        #[cfg(windows)]
        {
            use crate::input::{InputBackend, InputEvent};
            use crate::win::{dxgi, input::WinInputBackend};
            let displays = match dxgi::list_displays() {
                Ok(d) => d,
                Err(e) => return tool_error("capture_failed", &e.to_string()),
            };
            let Some(info) = displays.first() else {
                return tool_error("no_display", "no displays enumerated");
            };
            let mut backend = match WinInputBackend::for_display(info) {
                Ok(b) => b,
                Err(e) => return tool_error("input_backend_failed", &e),
            };
            fn cursor_pos() -> (i32, i32) {
                let mut p = windows::Win32::Foundation::POINT::default();
                let _ = unsafe { windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut p) };
                (p.x, p.y)
            }
            let (x0, y0) = cursor_pos();
            let r1 = backend.apply(&InputEvent::MouseMove { x: 0.25, y: 0.25 });
            std::thread::sleep(std::time::Duration::from_millis(150));
            let (x1, y1) = cursor_pos();
            let r2 = backend.apply(&InputEvent::MouseMove { x: 0.75, y: 0.75 });
            std::thread::sleep(std::time::Duration::from_millis(150));
            let (x2, y2) = cursor_pos();
            // 对照实验：SetCursorPos（另一条系统路径）到 (222,222)，看读数是否跟随；
            // 再试附着前台线程输入队列后 SetCursorPos(333,333) 与显式 SetThreadDesktop 后 (444,444)。
            let set_ok =
                unsafe { windows::Win32::UI::WindowsAndMessaging::SetCursorPos(222, 222) }.is_ok();
            let set_err = unsafe { windows::Win32::Foundation::GetLastError() }.0;
            std::thread::sleep(std::time::Duration::from_millis(150));
            let (x3, y3) = cursor_pos();
            let attach_ok = unsafe {
                use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
                let fg = windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow();
                let mut fg_pid = 0u32;
                let fg_tid = windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
                    fg,
                    Some(&mut fg_pid),
                );
                let attached = if fg_tid != 0 && fg_tid != GetCurrentThreadId() {
                    let _ = AttachThreadInput(GetCurrentThreadId(), fg_tid, true);
                    true
                } else {
                    false
                };
                let r = windows::Win32::UI::WindowsAndMessaging::SetCursorPos(333, 333).is_ok();
                if attached {
                    let _ = AttachThreadInput(GetCurrentThreadId(), fg_tid, false);
                }
                r
            };
            let attach_err = unsafe { windows::Win32::Foundation::GetLastError() }.0;
            std::thread::sleep(std::time::Duration::from_millis(150));
            let (x4, y4) = cursor_pos();
            // 对照：拉起同会话子进程 PowerShell 设光标（签名进程 + 新进程上下文），回读。
            let ps_path = format!(
                "{}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())
            );
            let child_probe = match std::process::Command::new(&ps_path)
                .args([
                    "-NoProfile",
                    "-Command",
                    "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point(111,111); [System.Windows.Forms.Cursor]::Position.ToString()",
                ])
                .output()
            {
                Ok(out) => String::from_utf8_lossy(&out.stdout).trim().to_string(),
                Err(e) => format!("spawn_failed:{e}"),
            };
            std::thread::sleep(std::time::Duration::from_millis(150));
            let (x6, y6) = cursor_pos();
            // 对照：用 CreateProcessAsUserW + 显式 lpDesktop 拉起 PowerShell 子进程设光标，
            // 结果写文件回读（区分「进程桌面绑定错误」与「令牌问题」）。
            let child2_probe = unsafe {
                use windows::core::{PCWSTR, PWSTR};
                use windows::Win32::Security::{
                    DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS,
                };
                use windows::Win32::System::Threading::{
                    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken,
                    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
                    STARTUPINFOW,
                };
                let result_file = r"C:\ProgramData\MobiHop\data\rd-child-probe.txt";
                let _ = std::fs::remove_file(result_file);
                let mut self_token = windows::Win32::Foundation::HANDLE::default();
                let mut dup_token = windows::Win32::Foundation::HANDLE::default();
                let msg: String;
                if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut self_token).is_err()
                {
                    msg = "open_self_token_failed".into();
                } else if DuplicateTokenEx(
                    self_token,
                    TOKEN_ALL_ACCESS,
                    None,
                    SecurityImpersonation,
                    TokenPrimary,
                    &mut dup_token,
                )
                .is_err()
                {
                    msg = "duplicate_failed".into();
                } else {
                    let cmdline_str = format!(
                        "\"{}\" -NoProfile -Command \"Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point(111,111); [System.Windows.Forms.Cursor]::Position.ToString() | Out-File -Encoding ascii '{}'\"",
                        ps_path, result_file
                    );
                    let mut cmdline: Vec<u16> = cmdline_str
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    let desktop: Vec<u16> = "WinSta0\\Default"
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    let si = STARTUPINFOW {
                        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                        lpDesktop: PWSTR(desktop.as_ptr() as *mut _),
                        dwFlags: STARTF_USESTDHANDLES,
                        hStdInput: windows::Win32::Foundation::HANDLE::default(),
                        hStdOutput: windows::Win32::Foundation::HANDLE::default(),
                        hStdError: windows::Win32::Foundation::HANDLE::default(),
                        ..Default::default()
                    };
                    let mut pi = PROCESS_INFORMATION::default();
                    let created = CreateProcessAsUserW(
                        Some(dup_token),
                        PCWSTR::null(),
                        Some(PWSTR(cmdline.as_mut_ptr())),
                        None,
                        None,
                        false,
                        CREATE_UNICODE_ENVIRONMENT,
                        None,
                        PCWSTR::null(),
                        &si,
                        &mut pi,
                    );
                    match created {
                        Ok(()) => {
                            let _ = windows::Win32::System::Threading::WaitForSingleObject(
                                pi.hProcess,
                                8000,
                            );
                            let _ = windows::Win32::Foundation::CloseHandle(pi.hThread);
                            let _ = windows::Win32::Foundation::CloseHandle(pi.hProcess);
                            msg = std::fs::read_to_string(result_file)
                                .unwrap_or_else(|_| "result_file_missing".into())
                                .trim()
                                .to_string();
                        }
                        Err(e) => {
                            msg = format!("create_failed:{e}");
                        }
                    }
                }
                let _ = windows::Win32::Foundation::CloseHandle(self_token);
                let _ = windows::Win32::Foundation::CloseHandle(dup_token);
                msg
            };
            std::thread::sleep(std::time::Duration::from_millis(150));
            let (x7, y7) = cursor_pos();
            // 光标裁剪矩形探针：若恒在中心，先读 ClipCursor 矩形，再释放后重试设光标。
            let (clip_rect, clip_release_ok, after_release_pos) = unsafe {
                use windows::Win32::Foundation::RECT;
                use windows::Win32::UI::WindowsAndMessaging::{ClipCursor, GetClipCursor};
                let mut rect = RECT::default();
                let has_clip = GetClipCursor(&mut rect).is_ok();
                let rect_str = if has_clip {
                    format!(
                        "l={} t={} r={} b={}",
                        rect.left, rect.top, rect.right, rect.bottom
                    )
                } else {
                    "none".to_string()
                };
                let released = ClipCursor(None).is_ok();
                let moved = windows::Win32::UI::WindowsAndMessaging::SetCursorPos(222, 222).is_ok();
                std::thread::sleep(std::time::Duration::from_millis(150));
                let pos = cursor_pos();
                (rect_str, released && moved, pos)
            };
            let (tok_groups, tok_enabled_retry) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(Self::token_probe))
                    .unwrap_or_else(|_| ("panicked(recovered)".to_string(), false));
            std::thread::sleep(std::time::Duration::from_millis(150));
            let (x5, y5) = cursor_pos();
            let fg = unsafe {
                let hwnd = windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow();
                if hwnd.0.is_null() {
                    "none".to_string()
                } else {
                    let mut pid = 0u32;
                    let _ = windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
                        hwnd,
                        Some(&mut pid),
                    );
                    let mut title = [0u16; 128];
                    let n =
                        windows::Win32::UI::WindowsAndMessaging::GetWindowTextW(hwnd, &mut title);
                    let t = if n > 0 {
                        String::from_utf16_lossy(&title[..n as usize])
                    } else {
                        String::new()
                    };
                    format!("pid={pid} title={t}")
                }
            };
            json!({
                "ok": true,
                "before": [x0, y0],
                "after_move1": [x1, y1],
                "after_move2": [x2, y2],
                "moved1": (x1, y1) != (x0, y0),
                "moved2": (x2, y2) != (x1, y1),
                "move1_ok": r1.is_ok(),
                "move2_ok": r2.is_ok(),
                "err": r1.err().or(r2.err()),
                "session": crate::win::dxgi::current_session_id(),
                "station": crate::win::dxgi::process_station_name(),
                "threadDesktop": crate::win::dxgi::thread_desktop_name(),
                "inputDesktop": crate::win::dxgi::input_desktop_name(),
                "setCursorPosOk": set_ok,
                "setCursorPosErr": set_err,
                "after_setcursorpos": [x3, y3],
                "attachSetCursorPosOk": attach_ok,
                "attachErr": attach_err,
                "after_attach_setcursorpos": [x4, y4],
                "tokenGroups": tok_groups,
                "afterTokenProbeSetOk": tok_enabled_retry,
                "after_token_probe": [x5, y5],
                "childPowerShellCursor": child_probe,
                "after_child_setcursorpos": [x6, y6],
                "explicitDesktopChildCursor": child2_probe,
                "after_explicit_child": [x7, y7],
                "clipCursorRect": clip_rect,
                "clipReleaseMovedOk": clip_release_ok,
                "after_clip_release": after_release_pos,
                "foreground": fg,
            })
        }
        #[cfg(not(windows))]
        {
            tool_error(
                "unsupported_platform",
                "desktop_input_selftest is Windows-only",
            )
        }
    }

    fn status(&mut self) -> Value {
        // 先回收已结束的会话，再快照：状态里不允许出现「已断开但还挂着」的僵尸会话。
        self.prune_viewers();
        self.prune_dead_host();
        // RD18-fix：把「当前能不能开启被控」如实带给面板。
        // 服务会话（session 0）里采集不可用，面板必须显示真实原因，
        // 不能显示成「已开启本机被控」。
        let host_start_blocker = Self::host_start_blocker();
        #[cfg(windows)]
        let session_info = crate::win::session::session_status_snapshot();
        #[cfg(not(windows))]
        let session_info = Value::Null;
        json!({
            "ok": true,
            "phase": PHASE,
            "protocolVersion": PROTOCOL_VERSION,
            "state": self.state().as_str(),
            "uptimeMs": self.started_at.elapsed().as_millis() as u64,
            "capabilities": {
                "tools": true,
                "capture": cfg!(any(windows, target_os = "linux", target_os = "macos")),
                "encode": cfg!(any(windows, target_os = "linux", target_os = "macos")),
                "transport": true,
                "input": cfg!(any(windows, target_os = "linux", target_os = "macos")),
                "consent": true,
                "audit": true,
                // RD17：系统级虚拟手柄注入（ViGEmBus / uinput）按真实探测结果上报；
                // 探测不到后端时 Viewer 据此禁用开关，不做「勾选后后端直接丢弃」的假开关。
                "gamepad_injection_supported": crate::gamepad::injection_supported(),
                "max_viewer_sessions": MAX_VIEWER_SESSIONS,
            },
            "host": self.host.as_ref().map(|h| h.snapshot()),
            // 用户在当前 companion 进程内手动停止过被控：宿主 15s 巡检据此尊重手动停止。
            "hostStoppedManually": self.host_manual_stop && self.host.is_none(),
            // 被控端启动前置条件（`null` = 当前允许开启被控）。
            "hostStartBlocker": host_start_blocker
                .map(|(code, message)| json!({"code": code, "message": message}))
                .unwrap_or(Value::Null),
            // 当前会话与桌面状态（供 UI 识别断开会话 Disc / Winlogon 登录代理态）。
            "sessionInfo": session_info,
            // 旧 UI 只认单个 viewer：保留顶层 viewer 指向第一条活跃会话。
            "viewer": self.viewers.first().map(|v| v.snapshot()),
            "viewers": self.viewers.iter().map(|v| v.snapshot()).collect::<Vec<_>>(),
            "maxViewerSessions": MAX_VIEWER_SESSIONS,
            "logPath": companion_log_path().map(|p| p.display().to_string()),
            "recentLogs": recent_diag_logs(),
            "recentAudit": self.host.as_ref().map(|h| h.audit().recent()),
            "notes": "RD17：真 YUV 4:4:4 清晰文字编码（High 4:4:4 Predictive，不支持时如实回落 4:2:0）+ 系统级虚拟手柄注入（Windows ViGEmBus / Linux uinput）+ 4:2:0 桌面墙缩略巡检 + 原生远程桌面窗口 + 多路 Viewer + 一次性协助码与脱敏审计。",
        })
    }
}

/// 显示器列表：Windows (DXGI) 与 Linux (X11/XRandR) 返回真实枚举；其它平台明确报告不支持。
fn displays_list() -> Value {
    #[cfg(windows)]
    {
        crate::win::dxgi::enable_dpi_awareness();
        match crate::win::dxgi::list_displays() {
            Ok(displays) => json!({
                "ok": true,
                "implemented": true,
                "displays": displays.iter().map(|d| json!({
                    "index": d.index, "name": d.name, "adapter": d.adapter_name,
                    "width": d.width, "height": d.height, "x": d.x, "y": d.y,
                    "rotation": d.rotation, "dpiScalePercent": d.dpi_scale_percent,
                    "primary": d.primary,
                })).collect::<Vec<_>>(),
                "sessionZero": crate::win::dxgi::is_session_zero(),
            }),
            Err(e) => tool_error(e.code(), &e.to_string()),
        }
    }
    #[cfg(target_os = "linux")]
    {
        match crate::linux::x11::list_displays() {
            Ok(displays) => json!({
                "ok": true,
                "implemented": true,
                "displays": displays.iter().map(|d| json!({
                    "index": d.index, "name": d.name, "adapter": d.adapter_name,
                    "width": d.width, "height": d.height, "x": d.x, "y": d.y,
                    "rotation": d.rotation, "dpiScalePercent": d.dpi_scale_percent,
                    "primary": d.primary,
                })).collect::<Vec<_>>(),
                "displayServer": "x11",
            }),
            Err(e) => tool_error(e.code(), &e.to_string()),
        }
    }
    #[cfg(target_os = "macos")]
    {
        match crate::macos::screen::list_displays() {
            Ok(displays) => json!({
                "ok": true,
                "implemented": true,
                "displays": displays.iter().map(|d| json!({
                    "index": d.index, "name": d.name, "adapter": d.adapter_name,
                    "width": d.width, "height": d.height, "x": d.x, "y": d.y,
                    "rotation": d.rotation, "dpiScalePercent": d.dpi_scale_percent,
                    "primary": d.primary,
                })).collect::<Vec<_>>(),
                "displayServer": "coregraphics",
                "screenCaptureAllowed": crate::macos::screen::screen_capture_allowed(),
                "accessibilityAllowed": crate::macos::input::accessibility_allowed(),
            }),
            Err(e) => tool_error(e.code(), &e.to_string()),
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        tool_error(
            "unsupported_platform",
            "display capture is supported on Windows, Linux X11 and macOS",
        )
    }
}

/// RD21：组网互信模式的监听地址裁决。信任根是「包能到虚拟 IP」——监听必须落在
/// 本机虚拟 IP 上。未显式指定绑定地址时自动绑虚拟 IP（端口沿用已解析的 bind_addr）；
/// 显式指定了非虚拟 IP 则拒绝（防止调用方误把免密入口开到局域网）。
fn resolve_mesh_trust_bind(
    bind_addr: SocketAddr,
    explicit_bind: bool,
    advertise_ip: Option<&str>,
) -> Result<SocketAddr, String> {
    let Some(adv) = advertise_ip else {
        return Err("allowMeshTrust requires advertiseIp (this node's virtual IP)".into());
    };
    let adv_ip: std::net::IpAddr = adv
        .trim()
        .parse()
        .map_err(|_| "allowMeshTrust requires a valid advertiseIp".to_string())?;
    if bind_addr.ip() == adv_ip {
        return Ok(bind_addr);
    }
    if explicit_bind {
        return Err("allowMeshTrust requires bindAddr on the virtual IP (advertiseIp)".into());
    }
    Ok(SocketAddr::new(adv_ip, bind_addr.port()))
}

/// 解析 `desktop_host_start` 的绑定地址：
/// - 兼容 `bindAddr`（如 `"0.0.0.0:19991"` / `"[::]:19991"` 或纯 IP）；
/// - 兼容 `bindIp` 仅填 IP（含裸 IPv6 `"::"`）或内嵌端口（如 `"10.66.0.2:19991"`）；
/// - 若显式传入 `port`，优先以 `port` 覆盖端口，否则沿用内嵌端口或 `default_port`。
fn parse_host_bind_addr(
    args: &serde_json::Map<String, Value>,
    default_port: u16,
) -> Result<SocketAddr, &'static str> {
    let explicit_port = match args.get("port") {
        Some(v) => match v.as_u64() {
            Some(p) if p <= 65535 => Some(p as u16),
            _ => return Err("port must be between 0 and 65535"),
        },
        None => None,
    };
    let raw = match args.get("bindAddr").or_else(|| args.get("bindIp")) {
        None => {
            let port = explicit_port.unwrap_or(default_port);
            return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
        }
        Some(v) => match v.as_str() {
            Some(s) if !s.trim().is_empty() => s.trim(),
            _ => return Err("invalid bindAddr/bindIp"),
        },
    };
    if let Ok(mut sa) = raw.parse::<SocketAddr>() {
        if let Some(port) = explicit_port {
            sa.set_port(port);
        }
        return Ok(sa);
    }
    let ip_str = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let ip: std::net::IpAddr = ip_str.parse().map_err(|_| "invalid bindIp/port")?;
    Ok(SocketAddr::new(ip, explicit_port.unwrap_or(default_port)))
}

fn tool_error(code: &str, message: &str) -> Value {
    json!({"ok": false, "code": code, "message": message})
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn encode(value: Value) -> String {
    serde_json::to_string(&value).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"serialize error\"}}"
            .to_string()
    })
}

/// RD18：启动参数里的推流档位（预设 + 可覆盖的分辨率 / 帧率 / 码率上限）。
///
/// 抽成纯函数是为了能在**不真正起 Host**（不需要交互会话 / 采集设备）的前提下单测边界。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamArgs {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

/// 启动通道的帧率上限（与 `UpdateStreamConfig` 运行时通道、编码器 `EncoderConfig::validate` 对齐；≤2K 最高 144 fps）。
pub const MAX_FPS: u32 = 144;
/// 码率上下限：下限与 ABR 下限一致，上限对齐 `EncoderConfig::validate` 的 100 Mbps。
pub const MIN_BITRATE_BPS: u32 = 500_000;
pub const MAX_BITRATE_BPS: u32 = 100_000_000;

/// 解析 `desktop_host_start` 的推流档位参数；非法值返回可直接回给调用方的错误文案。
pub fn parse_stream_args(args: &serde_json::Map<String, Value>) -> Result<StreamArgs, String> {
    let preset = match args.get("preset").and_then(Value::as_str) {
        None => None,
        Some(name) => Some(abr::parse_preset(name).ok_or_else(|| {
            format!(
                "preset must be one of: {} (legacy aliases: smooth, hd, high_fps, qhd, original)",
                abr::preset_names().join(", ")
            )
        })?),
    };
    let mut width = preset.map(|p| p.width).unwrap_or(1280);
    let mut height = preset.map(|p| p.height).unwrap_or(720);
    let mut fps = preset.map(|p| p.fps).unwrap_or(30);
    let mut bitrate_bps = preset.map(|p| p.bitrate_bps).unwrap_or(3_000_000);

    if let Some(v) = args.get("maxWidth") {
        match v.as_u64() {
            Some(n) if (320..=3840).contains(&n) => width = (n as u32) & !1,
            _ => return Err("maxWidth must be between 320 and 3840".into()),
        }
    }
    if let Some(v) = args.get("maxHeight") {
        match v.as_u64() {
            Some(n) if (240..=2160).contains(&n) => height = (n as u32) & !1,
            _ => return Err("maxHeight must be between 240 and 2160".into()),
        }
    }
    if let Some(v) = args.get("maxFps") {
        match v.as_i64() {
            Some(n) if (1..=MAX_FPS as i64).contains(&n) => fps = n as u32,
            _ => return Err(format!("maxFps must be between 1 and {MAX_FPS}")),
        }
    }
    if let Some(v) = args.get("bitrateBps") {
        match v.as_u64() {
            Some(n) if (MIN_BITRATE_BPS as u64..=MAX_BITRATE_BPS as u64).contains(&n) => {
                bitrate_bps = n as u32
            }
            _ => {
                return Err(format!(
                    "bitrateBps must be between {MIN_BITRATE_BPS} and {MAX_BITRATE_BPS}"
                ))
            }
        }
    }
    Ok(StreamArgs {
        width,
        height,
        fps,
        bitrate_bps,
    })
}

/// 解析查看器连接参数里的可选初始画质预设 `preset`（返回规范档位名）。
fn parse_optional_preset_arg(
    args: &serde_json::Map<String, Value>,
) -> Result<Option<&'static str>, String> {
    match args.get("preset") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => crate::abr::parse_preset(s)
            .map(|p| Some(p.name))
            .ok_or_else(|| {
                format!(
                "preset must be one of: {} (legacy aliases: smooth, hd, high_fps, qhd, original)",
                crate::abr::preset_names().join(", ")
            )
            }),
        Some(_) => Err("preset must be a string".into()),
    }
}

/// 解析 `desktop_host_start` 的协助码有效期参数 `inviteTtlSeconds`。
///
/// - 缺省 = 10 分钟（与历史行为一致）；
/// - `0` = 不过期；
/// - 其它取值只接受 5 / 10 / 30 / 60 分钟四档，非法值返回 `invalid_arguments`。
pub fn parse_invite_ttl_args(args: &serde_json::Map<String, Value>) -> Result<Option<u64>, String> {
    match args.get("inviteTtlSeconds") {
        None | Some(Value::Null) => Ok(Some(crate::session::DEFAULT_TTL_MS)),
        Some(v) => {
            let seconds = match v.as_u64() {
                Some(n) => n,
                None => {
                    return Err("inviteTtlSeconds must be an integer number of seconds".to_string())
                }
            };
            crate::session::parse_invite_ttl_ms(seconds)
        }
    }
}

fn tool_definitions() -> Value {
    let mut defs = json!({
        "tools": [
            {
                "name": "desktop_status",
                "description": "Return the Remote Desktop companion phase, capability flags, session snapshot and uptime. Read-only.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
            },
            {
                "name": "desktop_displays_list",
                "description": "List capturable displays (DXGI on Windows). Read-only.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
            },
            {
                "name": "desktop_host_start",
                "description": "Start hosting one display over QUIC/TCP with per-session TLS SPKI pin, optional device access password (direct mode) and one-time invite token. The invite stays valid until it is first used; its lifetime then counts from that first successful connection (inviteTtlSeconds, default 600 = 10 minutes, 0 = never expire). allowDeviceAccountAuth (default false) additionally enables a third way in: the controlled machine's own operating-system account and password (Windows/macOS/Linux), verified by the OS itself - whoever knows such an account gets control directly, so keep it off unless it is really needed. preventSleep (default true) keeps this machine awake (no sleep / display-off / idle lock) while hosting, so an idle or minimized viewer can still control it. Hosting no longer blocks viewer sessions: this machine can be controlled while controlling others.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "display": {"type": "integer", "minimum": 0},
                        "windowTitle": {"type": "string", "minLength": 1, "maxLength": 256, "description": "Windows only: capture and share a single application window matching this title (WGC) instead of the whole display."},
                        "preset": {"type": "string", "enum": []},
                        "maxWidth": {"type": "integer", "minimum": 320, "maximum": 3840},
                        "maxHeight": {"type": "integer", "minimum": 240, "maximum": 2160},
                        "maxFps": {"type": "integer", "minimum": 1, "maximum": 144},
                        "bitrateBps": {"type": "integer", "minimum": 500000, "maximum": 100000000},
                        "inviteTtlSeconds": {"type": "integer", "enum": [0, 300, 600, 1800, 3600], "description": "One-time invite lifetime in seconds, counted from the first successful connection: 0 = never expire, otherwise 300/600/1800/3600 (5/10/30/60 minutes). Default 600."},
                        "allowControl": {"type": "boolean"},
                        "allowPowerActions": {"type": "boolean"},
                        "allowDeviceAccountAuth": {"type": "boolean", "description": "Accept the controlled machine's operating-system account and password as a way in (third mode, beside the one-time invite and the device access password). Default false. High privilege: whoever knows an OS account of this machine gets control directly."},
                        "allowMeshTrust": {"type": "boolean", "description": "RD21: accept credential-less mesh_trusted handshakes from trusted peer virtual IPs. Requires advertiseIp (this node's virtual IP) and binding on that IP. Default false."},
                        "trustedPeerVips": {"type": "array", "items": {"type": "string"}, "description": "RD21: virtual IPs allowed to use mesh_trusted direct control. Hot-updatable via desktop_host_settings_update."},
                        "allowAssist": {"type": "boolean", "description": "RD21: whether one-time assist invites may connect. Default true."},
                        "preventSleep": {"type": "boolean", "description": "Prevent system sleep / display-off / idle lock while hosting (default true). Keeps remote control working after the viewer has been idle or minimized for a while."},
                        "bindIp": {"type": "string"},
                        "bindAddr": {"type": "string"},
                        "advertiseIp": {"type": "string"},
                        "port": {"type": "integer", "minimum": 0, "maximum": 65535},
                        "transport": {"type": "string", "enum": ["quic", "tcp"]},
                        "accessPassword": {"type": "string", "minLength": 4, "maxLength": 64},
                        "autoGeneratePassword": {"type": "boolean"},
                        "dsuEnabled": {"type": "boolean"},
                        "dsuPort": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "shareDirs": {"type": "array", "items": {"type": "string"}},
                        "allowMultiView": {"type": "boolean"},
                        "awayMode": {"type": "boolean"},
                        "privacyImage": {"type": "string"},
                        "followViewerResolution": {"type": "boolean"},
                        "zakoDisplayMode": {"type": "string"},
                        "persistent": {"type": "boolean"}
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_host_invite",
                "description": "Generate a fresh one-time assist invite for the running host session. Rotates the token so the previous invite stops working immediately; the new invite stays valid until it is first used. Fails with host_not_running when no host session is running.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
            },
            {
                "name": "desktop_viewer_open",
                "description": "Connect to a host one-time assist invite and start a local 127.0.0.1 WebCodecs viewer server. The invite is never echoed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "invite": {"type": "string", "minLength": 1},
                        "transport": {"type": "string", "enum": ["quic", "tcp"]},
                        "windowMode": {"type": "string", "enum": ["native", "app", "browser", "none"]},
                        "preset": {"type": "string", "description": "Initial quality preset requested by the viewer (e.g. 1080p60); sent to the host right after Welcome."}
                    },
                    "required": ["invite"],
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_viewer_connect",
                "description": "Connect directly to a MobiHop Mesh peer by virtual IP + port + credential, launching a standalone app window by default. Credential is never echoed. authMode=access_password (default) uses the device access password; authMode=device_account uses the controlled machine's operating-system account and requires username (DOMAIN\\user, user@domain or a local account).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "minLength": 1},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "password": {"type": "string", "minLength": 1, "description": "Required unless authMode=mesh_trusted."},
                        "authMode": {"type": "string", "enum": ["access_password", "device_account", "mesh_trusted"], "description": "Which credential to use. Default access_password (device access password). device_account = the controlled machine's operating-system account and password. mesh_trusted = credential-less mesh-trust direct control (password must be omitted)."},
                        "watchOnly": {"type": "boolean", "description": "RD21: view-only session; the host never grants input control to this session. Default false."},
                        "trustNewHostKey": {"type": "boolean", "description": "Explicitly accept and overwrite a changed peer TLS SPKI fingerprint in known-hosts.json after user confirmation. Default false."},
                        "username": {"type": "string", "minLength": 1, "description": "Operating-system account of the controlled machine. Required when authMode=device_account, rejected otherwise."},
                        "transport": {"type": "string", "enum": ["quic", "tcp"]},
                        "windowMode": {"type": "string", "enum": ["native", "app", "browser", "none"]},
                        "preset": {"type": "string", "description": "Initial quality preset requested by the viewer (e.g. 1080p60); sent to the host right after Welcome."}
                    },
                    "required": ["host"],
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_control_set",
                "description": "Grant or revoke remote input control. Without sessionId: global for the active host session (syncs to every non-watch-only inbound session). With sessionId (an inbound-registry id from desktop_status host.inbound): adjust only that session; watch-only sessions stay locked. Revoking triggers release_all.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "allowControl": {"type": "boolean"},
                        "sessionId": {"type": "string", "minLength": 1, "description": "Inbound session id from desktop_status host.inbound[].session_id."}
                    },
                    "required": ["allowControl"],
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_disconnect_inbound",
                "description": "RD21: disconnect one inbound session (someone viewing/controlling this machine) by its inbound id from desktop_status host.inbound[]. Idempotent: reports disconnected=false when already gone.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sessionId": {"type": "string", "minLength": 1}
                    },
                    "required": ["sessionId"],
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_host_settings_update",
                "description": "RD21: hot-update running host settings: allowAssist, allowPowerActions, preventSleep, trustedPeerVips, allowMeshTrust, allowDeviceAccountAuth, authPassword, preset (omit a field to keep it). Auth/power/trustedPeerVips changes are refused with active_session_conflict while an inbound session is active; preventSleep and preset can be changed at any time. Enabling authPassword when no password is set generates one and returns it as accessPassword.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "allowAssist": {"type": "boolean"},
                        "allowPowerActions": {"type": "boolean"},
                        "preventSleep": {"type": "boolean", "description": "Prevent system sleep / display-off / idle lock while hosting."},
                        "trustedPeerVips": {"type": "array", "items": {"type": "string"}},
                        "allowMeshTrust": {"type": "boolean", "description": "Allow mesh_trusted direct control from trustedPeerVips."},
                        "allowDeviceAccountAuth": {"type": "boolean", "description": "Allow OS account/password authentication for direct connections."},
                        "authPassword": {"type": "boolean", "description": "Require an access password for direct connections; true generates one when missing (returned as accessPassword)."},
                        "preset": {"type": "string", "description": "Default initial quality preset for new viewer connections (hot-applied and persisted to autostart args)."}
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_power_action",
                "description": "RD21: ask a controlled machine to restart or shut down. Opens a short-lived direct session (same credential rules as desktop_viewer_connect; mesh_trusted needs no password), delivers the action, then disconnects. The controlled machine only executes when this session holds control and its allowPowerActions is on.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "minLength": 1},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "action": {"type": "string", "enum": ["restart", "shutdown"]},
                        "password": {"type": "string", "minLength": 1},
                        "authMode": {"type": "string", "enum": ["access_password", "device_account", "mesh_trusted"]},
                        "username": {"type": "string", "minLength": 1},
                        "transport": {"type": "string", "enum": ["quic", "tcp"]}
                    },
                    "required": ["host", "action"],
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_session_stop",
                "description": "Stop sessions and release held input. Omit arguments to stop everything (legacy behaviour). Pass role=host/viewer or sessionId to stop one session only. Idempotent.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "role": {"type": "string", "enum": ["all", "host", "viewer"]},
                        "sessionId": {"type": "string", "minLength": 1}
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "desktop_session_info",
                "description": "Return current session state, stats and capability flags. Read-only.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
            },
            {
                "name": "desktop_input_selftest",
                "description": "RD21.10 diagnostic: move the host cursor with the real input backend (no clicks) and report cursor positions before/after, distinguishing SendInput-accepted-but-not-delivered from a working injection path.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
            },
            {
                "name": "desktop_token_probe",
                "description": "RD21.13 diagnostic: report process token group states (enabled/deny-only/disabled) and whether enabling all groups makes SetCursorPos succeed.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
            }
        ]
    });
    // 档位枚举从 `abr::PRESETS` 动态注入，避免 schema 与实现漂移。
    let names: Vec<Value> = abr::preset_names().into_iter().map(Value::from).collect();
    if let Some(tools) = defs["tools"].as_array_mut() {
        for tool in tools.iter_mut() {
            if tool["name"] == "desktop_host_start" {
                tool["inputSchema"]["properties"]["preset"]["enum"] = Value::Array(names.clone());
            }
        }
    }
    defs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc(companion: &mut Companion, value: Value) -> Value {
        let line = serde_json::to_string(&value).unwrap();
        let out = companion.handle_line(&line).expect("request must have id");
        serde_json::from_str(&out).unwrap()
    }

    /// 开启被控的合法参数（避免测试依赖具体档位解析）。
    fn valid_host_start_args() -> Value {
        json!({
            "display": 0,
            "preset": "smooth",
            "port": 47911,
            "persistent": true,
            "autoGeneratePassword": true,
            "inviteTtlSeconds": 600,
        })
    }

    /// RD18-fix：跳转交互会话失败 ⇒ `desktop_host_start` **必须**失败，
    /// 且错误码是 `not_interactive_session`（绝不能出现「看起来启动了」）。
    #[test]
    fn host_start_fails_when_interactive_session_relaunch_failed() {
        let _guard = crate::session::override_service_session(
            true,
            Some("CreateProcessAsUserW 失败：拒绝访问（常见原因：插件包目录 ACL 不允许交互用户读取/执行）"),
        );
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":70,"method":"tools/call",
                "params":{"name":"desktop_host_start","arguments": valid_host_start_args()}
            }),
        );
        assert_eq!(out["result"]["ok"], false, "{out}");
        assert_eq!(out["result"]["code"], "not_interactive_session", "{out}");
        let message = out["result"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("CreateProcessAsUserW"),
            "跳转失败原因必须原样报给调用方：{message}"
        );
        // 失败后不得留下「已开启被控」的宿主会话。
        let status = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":71,"method":"tools/call","params":{"name":"desktop_status","arguments":{}}}),
        );
        assert_eq!(status["result"]["host"], Value::Null, "{status}");
        assert_eq!(status["result"]["state"], "idle", "{status}");
    }

    /// RD18-fix：即使没有记录跳转失败原因，只要在服务会话里就必须失败。
    #[test]
    fn host_start_fails_in_service_session_without_relaunch_record() {
        let _guard = crate::session::override_service_session(true, None);
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":72,"method":"tools/call",
                "params":{"name":"desktop_host_start","arguments": valid_host_start_args()}
            }),
        );
        assert_eq!(out["result"]["ok"], false, "{out}");
        assert_eq!(out["result"]["code"], "not_interactive_session", "{out}");
    }

    /// RD18-fix：`desktop_status` 必须如实报告「当前不能开启被控」及原因，
    /// 面板据此显示，不得显示成「已开启本机被控」。
    #[test]
    fn status_exposes_host_start_blocker() {
        let _guard =
            crate::session::override_service_session(true, Some("没有找到已登录的交互会话"));
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":73,"method":"tools/call","params":{"name":"desktop_status","arguments":{}}}),
        );
        assert_eq!(
            out["result"]["hostStartBlocker"]["code"], "not_interactive_session",
            "{out}"
        );
        assert!(
            out["result"]["hostStartBlocker"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("没有找到已登录的交互会话"),
            "{out}"
        );
    }

    /// 参数错误优先于会话前置条件（保持 `invalid_arguments` 的既有语义）。
    #[test]
    fn host_start_keeps_invalid_arguments_precedence() {
        let _guard = crate::session::override_service_session(true, Some("会话问题"));
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":74,"method":"tools/call",
                "params":{"name":"desktop_host_start","arguments":{"maxFps":145}}
            }),
        );
        assert_eq!(out["result"]["ok"], false, "{out}");
        assert_eq!(out["result"]["code"], "invalid_arguments", "{out}");
    }

    #[test]
    fn initialize_reports_protocol_and_phase() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}),
        );
        assert_eq!(out["result"]["protocolVersion"], 1);
        assert_eq!(out["result"]["phase"], "RD21");
        assert_eq!(
            out["result"]["capabilities"]["capture"],
            cfg!(any(windows, target_os = "linux", target_os = "macos"))
        );
        assert_eq!(out["result"]["capabilities"]["transport"], true);
    }

    #[test]
    fn initialize_rejects_unknown_protocol() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":2}}),
        );
        assert_eq!(out["error"]["code"], -32602);
    }

    #[test]
    fn tools_list_names_are_supported_by_host_parser() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        );
        let tools = out["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 14);
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            assert!(!name.is_empty());
            assert!(name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'));
        }
        // 显式生成一次性协助码的工具必须被声明出来。
        assert!(tools
            .iter()
            .any(|tool| tool["name"] == "desktop_host_invite"));
        // RD21：入站断开 / 设置热更新 / 电源动作三件必须被声明出来。
        for name in [
            "desktop_disconnect_inbound",
            "desktop_host_settings_update",
            "desktop_power_action",
        ] {
            assert!(
                tools.iter().any(|tool| tool["name"] == name),
                "missing tool {name}"
            );
        }
    }

    #[test]
    fn invite_ttl_argument_accepts_tiers_and_rejects_invalid_values() {
        let map = |v: Value| v.as_object().unwrap().clone();

        // 缺省 = 10 分钟（保持历史行为）。
        assert_eq!(
            parse_invite_ttl_args(&map(json!({}))).unwrap(),
            Some(crate::session::DEFAULT_TTL_MS)
        );
        assert_eq!(
            parse_invite_ttl_args(&map(json!({"inviteTtlSeconds": null}))).unwrap(),
            Some(crate::session::DEFAULT_TTL_MS)
        );

        // 5 / 10 / 30 / 60 分钟四档。
        for (secs, ms) in [
            (300u64, 300_000u64),
            (600, 600_000),
            (1800, 1_800_000),
            (3600, 3_600_000),
        ] {
            assert_eq!(
                parse_invite_ttl_args(&map(json!({"inviteTtlSeconds": secs}))).unwrap(),
                Some(ms),
                "{secs} 秒必须是合法档位"
            );
        }

        // 0 = 不过期。
        assert_eq!(
            parse_invite_ttl_args(&map(json!({"inviteTtlSeconds": 0}))).unwrap(),
            None
        );

        // 其余一律非法（调用方必须拿到 invalid_arguments）。
        for bad in [
            json!(1),
            json!(60),
            json!(299),
            json!(301),
            json!(900),
            json!(3601),
            json!(7200),
            json!(-1),
            json!("600"),
            json!(true),
            json!({"minutes": 10}),
        ] {
            assert!(
                parse_invite_ttl_args(&map(json!({"inviteTtlSeconds": bad.clone()}))).is_err(),
                "{bad} 必须是非法档位"
            );
        }
    }

    #[test]
    fn host_start_rejects_invalid_invite_ttl() {
        let mut c = Companion::new();
        for bad in [
            json!(1),
            json!(60),
            json!(900),
            json!(3601),
            json!(-5),
            json!("600"),
        ] {
            let out = rpc(
                &mut c,
                json!({
                    "jsonrpc":"2.0","id":40,"method":"tools/call",
                    "params":{"name":"desktop_host_start","arguments":{"inviteTtlSeconds": bad}}
                }),
            );
            assert_eq!(out["result"]["ok"], false);
            assert_eq!(out["result"]["code"], "invalid_arguments");
        }
    }

    #[test]
    fn host_invite_without_running_host_reports_host_not_running() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":41,"method":"tools/call",
                "params":{"name":"desktop_host_invite","arguments":{}}
            }),
        );
        assert_eq!(out["result"]["ok"], false);
        assert_eq!(out["result"]["code"], "host_not_running");
        assert!(out["result"]["message"]
            .as_str()
            .unwrap()
            .contains("host session"));
    }

    #[test]
    fn host_start_validates_arguments() {
        let mut c = Companion::new();
        for bad in [
            json!({"maxFps": 145}),
            json!({"maxFps": 0}),
            json!({"preset": "8k120"}),
            json!({"maxWidth": 9999}),
            json!({"bitrateBps": 100}),
        ] {
            let out = rpc(
                &mut c,
                json!({
                    "jsonrpc":"2.0","id":3,"method":"tools/call",
                    "params":{"name":"desktop_host_start","arguments": bad}
                }),
            );
            assert_eq!(out["result"]["ok"], false);
            assert_eq!(out["result"]["code"], "invalid_arguments");
        }
    }

    #[test]
    fn stream_args_accept_the_new_high_fps_tiers() {
        let map = |v: Value| v.as_object().unwrap().clone();

        // 144fps 与 100 Mbps 现在必须被接受。
        let hi = parse_stream_args(&map(json!({"maxFps": 144}))).unwrap();
        assert_eq!(hi.fps, 144);
        let br = parse_stream_args(&map(json!({"bitrateBps": 65_000_000}))).unwrap();
        assert_eq!(br.bitrate_bps, 65_000_000);

        // 全部新档位都能作为预设直接启动。
        for name in abr::preset_names() {
            let s = parse_stream_args(&map(json!({ "preset": name })))
                .unwrap_or_else(|e| panic!("preset {name} rejected: {e}"));
            assert!(s.fps >= 24 && s.fps <= 144, "{name} fps={}", s.fps);
            assert!(s.width >= 960 && s.width <= 3840, "{name} width");
        }

        // 旧别名仍然可用，且解析到同一档位。
        let legacy = parse_stream_args(&map(json!({"preset": "high_fps"}))).unwrap();
        let modern = parse_stream_args(&map(json!({"preset": "1080p60"}))).unwrap();
        assert_eq!(legacy, modern);

        // 边界仍然严格。
        assert!(parse_stream_args(&map(json!({"maxFps": 145}))).is_err());
        assert!(parse_stream_args(&map(json!({"maxFps": 0}))).is_err());
        assert!(parse_stream_args(&map(json!({"bitrateBps": 499_999}))).is_err());
        assert!(parse_stream_args(&map(json!({"bitrateBps": 100_000_001}))).is_err());
        assert!(parse_stream_args(&map(json!({"preset": "4k120"}))).is_err());
        assert!(parse_stream_args(&map(json!({"preset": "4k144"}))).is_err());
        assert!(parse_stream_args(&map(json!({"maxHeight": 2200}))).is_err());
    }

    #[test]
    fn tool_schema_lists_every_preset_and_the_new_limits() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":9,"method":"tools/list"}),
        );
        let tools = out["result"]["tools"].as_array().unwrap();
        let host = tools
            .iter()
            .find(|t| t["name"] == "desktop_host_start")
            .expect("desktop_host_start must be advertised");
        let props = &host["inputSchema"]["properties"];
        let enum_names: Vec<&str> = props["preset"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(enum_names.len(), abr::PRESETS.len());
        assert!(enum_names.contains(&"2k60"), "2K60 必须在 schema 里");
        assert!(enum_names.contains(&"1080p120"));
        assert!(enum_names.contains(&"2k144"), "2K144 必须在 schema 里");
        assert_eq!(props["maxFps"]["maximum"], 144);
        assert_eq!(props["bitrateBps"]["maximum"], 100_000_000);
        // 协助码有效期档位必须在 schema 里声明（0 = 不过期）。
        let ttl_enum: Vec<i64> = props["inviteTtlSeconds"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_i64)
            .collect();
        assert_eq!(ttl_enum, vec![0, 300, 600, 1800, 3600]);
    }

    #[test]
    fn viewer_open_requires_invite() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"desktop_viewer_open","arguments":{}}
            }),
        );
        assert_eq!(out["result"]["code"], "invalid_arguments");
    }

    #[test]
    fn viewer_open_never_echoes_invite() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params":{"name":"desktop_viewer_open","arguments":{"invite":"mrd1.super-secret-invite"}}
            }),
        );
        assert_eq!(out["result"]["code"], "invalid_invite");
        assert!(!out.to_string().contains("super-secret-invite"));
    }

    #[test]
    fn viewer_connect_validates_arguments_and_never_echoes_password() {
        let mut c = Companion::new();
        let missing = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":10,"method":"tools/call",
                "params":{"name":"desktop_viewer_connect","arguments":{"host":"10.10.0.2"}}
            }),
        );
        assert_eq!(missing["result"]["code"], "invalid_arguments");

        let bad_host = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":11,"method":"tools/call",
                "params":{
                    "name":"desktop_viewer_connect",
                    "arguments":{
                        "host":"not-an-ip",
                        "password":"UltraSecretPassword99",
                        "windowMode":"none"
                    }
                }
            }),
        );
        assert_eq!(bad_host["result"]["code"], "invalid_arguments");
        assert!(!bad_host.to_string().contains("UltraSecretPassword99"));
    }

    #[test]
    fn host_start_validates_access_password_without_echo() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":12,"method":"tools/call",
                "params":{"name":"desktop_host_start","arguments":{"accessPassword":"123"}}
            }),
        );
        assert_eq!(out["result"]["code"], "invalid_arguments");
        assert!(!out.to_string().contains("123"));
    }

    /// RD20：`desktop_viewer_connect` 的设备账号参数校验（空账号 / 缺账号 / 非法模式 / 误用账号）。
    #[test]
    fn viewer_connect_validates_device_account_arguments() {
        let mut c = Companion::new();
        let call = |c: &mut Companion, id: u64, args: Value| -> Value {
            rpc(
                c,
                json!({
                    "jsonrpc":"2.0","id":id,"method":"tools/call",
                    "params":{"name":"desktop_viewer_connect","arguments":args}
                }),
            )
        };

        // 1) 设备账号模式缺账号名 → invalid_arguments。
        let missing_user = call(
            &mut c,
            20,
            json!({
                "host":"10.10.0.2","password":"pw-secret","authMode":"device_account"
            }),
        );
        assert_eq!(missing_user["result"]["code"], "invalid_arguments");

        // 2) 设备账号模式给空账号名 → invalid_arguments。
        let empty_user = call(
            &mut c,
            21,
            json!({
                "host":"10.10.0.2","password":"pw-secret","authMode":"device_account","username":"   "
            }),
        );
        assert_eq!(empty_user["result"]["code"], "invalid_arguments");

        // 3) 非法认证模式 → invalid_arguments。
        let bad_mode = call(
            &mut c,
            22,
            json!({
                "host":"10.10.0.2","password":"pw-secret","authMode":"no-such-mode"
            }),
        );
        assert_eq!(bad_mode["result"]["code"], "invalid_arguments");

        // 4) 非设备账号模式却给了账号名 → invalid_arguments（避免误用）。
        let stray_user = call(
            &mut c,
            23,
            json!({
                "host":"10.10.0.2","password":"pw-secret","username":"alice"
            }),
        );
        assert_eq!(stray_user["result"]["code"], "invalid_arguments");

        // 5) 口令为空 → invalid_arguments（两种模式都必须有口令）。
        let empty_pw = call(
            &mut c,
            24,
            json!({
                "host":"10.10.0.2","password":"","authMode":"device_account","username":"alice"
            }),
        );
        assert_eq!(empty_pw["result"]["code"], "invalid_arguments");

        // 6) 参数齐全时不得因为参数问题被拒（这里会走到建链并失败）。
        let ready = call(
            &mut c,
            25,
            json!({
                "host":"127.0.0.1","port":1,"password":"pw-secret",
                "authMode":"device_account","username":"alice","windowMode":"none"
            }),
        );
        assert_ne!(ready["result"]["code"], "invalid_arguments");
        // 任何情况下都不得回显口令或账号名。
        let rendered = ready.to_string();
        assert!(!rendered.contains("pw-secret"));
        assert!(!rendered.contains("alice"));
    }

    /// RD20：设备账号开关默认关闭，且必须是布尔。
    #[test]
    fn host_start_device_account_flag_defaults_to_off_and_requires_boolean() {
        let mut c = Companion::new();
        // 非法类型 → invalid_arguments。
        let bad = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":26,"method":"tools/call",
                "params":{"name":"desktop_host_start","arguments":{"allowDeviceAccountAuth":"yes"}}
            }),
        );
        assert_eq!(bad["result"]["code"], "invalid_arguments");

        // schema 必须声明该开关（默认关闭由 Host 侧保证）。
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":27,"method":"tools/list"}),
        );
        let tools = out["result"]["tools"].as_array().unwrap();
        let host = tools
            .iter()
            .find(|t| t["name"] == "desktop_host_start")
            .expect("desktop_host_start must be advertised");
        assert_eq!(
            host["inputSchema"]["properties"]["allowDeviceAccountAuth"]["type"],
            "boolean"
        );
        let viewer = tools
            .iter()
            .find(|t| t["name"] == "desktop_viewer_connect")
            .expect("desktop_viewer_connect must be advertised");
        let modes: Vec<&str> = viewer["inputSchema"]["properties"]["authMode"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            modes,
            vec!["access_password", "device_account", "mesh_trusted"]
        );
        assert_eq!(
            viewer["inputSchema"]["properties"]["username"]["type"],
            "string"
        );
    }

    #[test]
    fn stop_is_idempotent() {
        let mut c = Companion::new();
        for id in 5..7 {
            let out = rpc(
                &mut c,
                json!({
                    "jsonrpc":"2.0","id":id,"method":"tools/call",
                    "params":{"name":"desktop_session_stop","arguments":{}}
                }),
            );
            assert_eq!(out["result"]["ok"], true);
            assert_eq!(out["result"]["state"], "idle");
        }
    }

    #[test]
    fn viewer_pool_enforces_capacity_and_rejects_duplicates() {
        let mut c = Companion::new();
        for i in 0..MAX_VIEWER_SESSIONS {
            let addr = format!("10.0.{}.{}:47900", i / 250, i % 250 + 1);
            assert!(c.admit_viewer(&addr).is_ok());
            c.viewers
                .push(ViewerHandle::fake(&format!("sess-{i}"), &addr));
        }
        assert_eq!(c.viewer_count(), MAX_VIEWER_SESSIONS);
        assert_eq!(c.state(), SessionState::Viewing);

        let full = c.admit_viewer("10.9.9.9:47900").unwrap_err();
        assert!(full.1.starts_with("too_many_viewers"), "{:?}", full.1);
        let dup = c.admit_viewer("10.0.0.1:47900").unwrap_err();
        assert!(dup.1.starts_with("duplicate_viewer"), "{:?}", dup.1);
    }

    #[test]
    fn stop_can_target_one_viewer_or_all_viewers() {
        let mut c = Companion::new();
        for (id, addr) in [("a", "10.1.1.1:47900"), ("b", "10.1.1.2:47900")] {
            c.viewers.push(ViewerHandle::fake(id, addr));
        }
        let one = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":20,"method":"tools/call",
                "params":{"name":"desktop_session_stop","arguments":{"sessionId":"a"}}
            }),
        );
        assert_eq!(one["result"]["stoppedViewers"], json!(["a"]));
        assert_eq!(one["result"]["stoppedHost"], false);
        assert_eq!(one["result"]["activeViewers"], 1);
        assert_eq!(c.state(), SessionState::Viewing);

        let rest = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":21,"method":"tools/call",
                "params":{"name":"desktop_session_stop","arguments":{"role":"viewer"}}
            }),
        );
        assert_eq!(rest["result"]["activeViewers"], 0);
        assert_eq!(rest["result"]["state"], "idle");
    }

    /// RD21.14 回归：宿主通道断开（屏保/睡眠/网络中断）后，查看器僵尸会话必须能被剪掉，
    /// 否则同一设备永远被判 duplicate_viewer、重连无门（真机症状：屏保回来后永久正在连接）。
    #[test]
    fn prune_removes_host_dead_viewer_and_unblocks_same_ip() {
        let mut c = Companion::new();
        let zombie = ViewerHandle::fake("zombie", "10.0.0.9:51000");
        zombie.simulate_host_loss();
        c.viewers.push(zombie);
        // 未剪枝前按 IP 判重会误杀同 IP 新连接（源端口已变）。
        assert!(c.admit_viewer("10.0.0.9:62000").is_err());
        let removed = c.prune_viewers();
        assert_eq!(removed, vec!["zombie".to_string()]);
        assert!(c.admit_viewer("10.0.0.9:62000").is_ok());
        assert_eq!(c.viewer_count(), 0);
    }

    /// RD21.21：自启参数落盘必须剔除一切口令字段（绝不把凭据写盘）。
    #[test]
    fn autostart_persist_strips_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "mh-autostart-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = autostart_path_with(&dir);
        let mut args = serde_json::Map::new();
        args.insert("preset".into(), Value::String("1080p60".into()));
        args.insert("accessPassword".into(), Value::String("secret-pw".into()));
        args.insert("password".into(), Value::String("secret-pw2".into()));
        args.insert("authMode".into(), Value::String("mesh_trusted".into()));
        args.insert("preventSleep".into(), Value::Bool(false));
        persist_host_autostart_to(&path, &args);
        let loaded = load_host_autostart_from(&path).expect("autostart args roundtrip");
        assert_eq!(
            loaded.get("preset").and_then(Value::as_str),
            Some("1080p60")
        );
        assert_eq!(
            loaded.get("allowControl").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            loaded.get("preventSleep").and_then(Value::as_bool),
            Some(false)
        );
        assert!(!loaded.contains_key("accessPassword"));
        assert!(!loaded.contains_key("password"));
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("secret-pw"), "口令绝不落盘: {raw}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_rejects_unknown_or_inconsistent_targets() {
        let mut c = Companion::new();
        c.viewers.push(ViewerHandle::fake("keep", "10.2.2.2:47900"));
        let unknown = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":22,"method":"tools/call",
                "params":{"name":"desktop_session_stop","arguments":{"sessionId":"nope"}}
            }),
        );
        assert_eq!(unknown["result"]["code"], "unknown_session");
        let bad_role = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":23,"method":"tools/call",
                "params":{"name":"desktop_session_stop","arguments":{"role":"everything"}}
            }),
        );
        assert_eq!(bad_role["result"]["code"], "invalid_arguments");
        let host_with_id = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":24,"method":"tools/call",
                "params":{"name":"desktop_session_stop","arguments":{"role":"host","sessionId":"keep"}}
            }),
        );
        assert_eq!(host_with_id["result"]["code"], "invalid_arguments");
        // 非法/未知参数绝不能顺手把还活着的会话停掉。
        assert_eq!(c.viewer_count(), 1);
    }

    #[test]
    fn status_lists_every_viewer_and_exposes_capability_flags() {
        let mut c = Companion::new();
        c.viewers.push(ViewerHandle::fake("x", "10.3.3.3:47900"));
        c.viewers.push(ViewerHandle::fake("y", "10.3.3.4:47900"));
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":30,"method":"tools/call",
                "params":{"name":"desktop_status","arguments":{}}
            }),
        );
        let res = &out["result"];
        assert_eq!(res["viewers"].as_array().map(Vec::len), Some(2));
        assert_eq!(res["viewer"]["session_id"], "x");
        assert_eq!(res["maxViewerSessions"], MAX_VIEWER_SESSIONS);
        assert_eq!(
            res["capabilities"]["gamepad_injection_supported"],
            crate::gamepad::injection_supported()
        );
        assert_eq!(res["state"], "viewing");
    }

    #[test]
    fn status_marks_preview_sessions_separately_from_foreground_viewers() {
        let mut c = Companion::new();
        let mut preview = ViewerHandle::fake("preview", "10.5.5.5:47900");
        preview.watch_only = true;
        preview.preview = true;
        c.viewers.push(preview);
        c.viewers
            .push(ViewerHandle::fake("watch", "10.5.5.6:47900"));
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":32,"method":"tools/call",
                "params":{"name":"desktop_status","arguments":{}}
            }),
        );
        let viewers = out["result"]["viewers"].as_array().expect("viewers array");
        assert_eq!(viewers.len(), 2);
        assert_eq!(viewers[0]["preview"], true);
        assert_eq!(viewers[0]["watch_only"], true);
        assert_eq!(viewers[1]["preview"], false);
        assert_eq!(viewers[1]["watch_only"], false);
    }

    #[test]
    fn status_prunes_finished_viewers() {
        let mut c = Companion::new();
        let mut done = ViewerHandle::fake("done", "10.4.4.4:47900");
        done.stop();
        c.viewers.push(done);
        c.viewers.push(ViewerHandle::fake("live", "10.4.4.5:47900"));
        let out = rpc(
            &mut c,
            json!({
                "jsonrpc":"2.0","id":31,"method":"tools/call",
                "params":{"name":"desktop_status","arguments":{}}
            }),
        );
        assert_eq!(out["result"]["viewers"].as_array().map(Vec::len), Some(1));
        assert_eq!(out["result"]["viewer"]["session_id"], "live");
        assert_eq!(c.viewer_count(), 1);
    }

    #[test]
    fn unknown_method_is_json_rpc_error() {
        let mut c = Companion::new();
        let out = rpc(&mut c, json!({"jsonrpc":"2.0","id":8,"method":"nope"}));
        assert_eq!(out["error"]["code"], -32601);
    }

    #[test]
    fn notification_has_no_response() {
        let mut c = Companion::new();
        assert!(c
            .handle_line("{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}")
            .is_none());
    }

    #[test]
    fn invalid_json_returns_parse_error_with_null_id() {
        let mut c = Companion::new();
        let out: Value = serde_json::from_str(&c.handle_line("{").unwrap()).unwrap();
        assert_eq!(out["error"]["code"], -32700);
        assert!(out["id"].is_null());
    }

    #[test]
    fn blank_line_is_ignored() {
        let mut c = Companion::new();
        assert!(c.handle_line("   ").is_none());
    }

    #[test]
    fn parse_host_bind_addr_supports_embedded_port_and_ipv6() {
        let map = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(
            parse_host_bind_addr(&map(json!({"bindAddr": "0.0.0.0:19991"})), 0).unwrap(),
            "0.0.0.0:19991".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_bind_addr(&map(json!({"bindAddr": "[::]:19991"})), 0).unwrap(),
            "[::]:19991".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_bind_addr(&map(json!({"bindIp": "10.66.0.2:19992"})), 0).unwrap(),
            "10.66.0.2:19992".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_bind_addr(&map(json!({"bindIp": "::", "port": 19993})), 0).unwrap(),
            "[::]:19993".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_bind_addr(
                &map(json!({"bindAddr": "10.66.0.2:19991", "port": 20000})),
                0
            )
            .unwrap(),
            "10.66.0.2:20000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_bind_addr(&map(json!({})), 19920).unwrap(),
            "0.0.0.0:19920".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_host_bind_addr(&map(json!({"bindAddr": "not-an-addr"})), 0).is_err());
        assert!(parse_host_bind_addr(&map(json!({"port": 70000})), 0).is_err());
    }

    /// RD21.1 回归：未显式 bind 时自动绑虚拟 IP；显式绑到非虚拟 IP 拒绝；缺 advertise 拒绝。
    #[test]
    fn resolve_mesh_trust_bind_auto_binds_virtual_ip() {
        let wildcard: SocketAddr = "0.0.0.0:47900".parse().unwrap();
        let lan: SocketAddr = "192.168.1.20:47900".parse().unwrap();
        let vip: SocketAddr = "10.77.0.2:47900".parse().unwrap();

        // UI 常态：不传 bindAddr → 自动绑虚拟 IP（曾导致每次自动启被控必失败的 bug）。
        assert_eq!(
            resolve_mesh_trust_bind(wildcard, false, Some("10.77.0.2")).unwrap(),
            vip
        );
        assert_eq!(
            resolve_mesh_trust_bind(lan, false, Some("10.77.0.2")).unwrap(),
            vip
        );
        // 显式绑到虚拟 IP 本身：放行原样。
        assert_eq!(
            resolve_mesh_trust_bind(vip, true, Some("10.77.0.2")).unwrap(),
            vip
        );
        // 显式绑到局域网地址：拒绝（免密入口不能开给同网段任意主机）。
        assert!(resolve_mesh_trust_bind(lan, true, Some("10.77.0.2")).is_err());
        assert!(resolve_mesh_trust_bind(wildcard, true, Some("10.77.0.2")).is_err());
        // 缺 advertise / 非法 advertise：拒绝。
        assert!(resolve_mesh_trust_bind(vip, false, None).is_err());
        assert!(resolve_mesh_trust_bind(vip, false, Some("not-an-ip")).is_err());
    }

    /// RD21：电源工具只接受 restart/shutdown；lock/logoff 与缺参一律在联网前拒绝。
    #[test]
    fn power_action_validates_arguments_before_connecting() {
        let call = |args: Value| {
            let mut c = Companion::new();
            rpc(
                &mut c,
                json!({"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":"desktop_power_action","arguments":args}}),
            )
        };
        for args in [
            json!({"host": "127.0.0.1", "action": "lock"}),
            json!({"host": "127.0.0.1", "action": "logoff"}),
            json!({"host": "127.0.0.1"}),
            json!({"action": "shutdown"}),
            json!({"host": "127.0.0.1", "action": "shutdown", "authMode": "mesh_trusted", "password": "should-not-be-here"}),
            json!({"host": "127.0.0.1", "action": "shutdown", "authMode": "bogus"}),
        ] {
            let out = call(args);
            assert_eq!(
                out["result"]["code"], "invalid_arguments",
                "args must be rejected before connecting: {out}"
            );
        }
    }

    /// RD21：设置热更新/断开入站在无 Host 时如实报错，参数类型错误优先于状态错误。
    #[test]
    fn host_settings_and_disconnect_validate_before_state() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":92,"method":"tools/call","params":{"name":"desktop_host_settings_update","arguments":{"allowAssist": "yes"}}}),
        );
        assert_eq!(out["result"]["code"], "invalid_arguments", "{out}");

        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":93,"method":"tools/call","params":{"name":"desktop_host_settings_update","arguments":{"allowAssist": false}}}),
        );
        assert_eq!(out["result"]["code"], "no_active_host", "{out}");

        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":94,"method":"tools/call","params":{"name":"desktop_disconnect_inbound","arguments":{}}}),
        );
        assert_eq!(out["result"]["code"], "invalid_arguments", "{out}");

        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":95,"method":"tools/call","params":{"name":"desktop_disconnect_inbound","arguments":{"sessionId": "in-nope"}}}),
        );
        assert_eq!(out["result"]["code"], "no_active_host", "{out}");
    }

    /// 防止休眠开关：参数校验优先于状态、状态快照与工具 schema 均暴露该字段。
    #[test]
    fn prevent_sleep_setting_is_validated_and_exposed_in_schema() {
        let mut c = Companion::new();
        let bad_start = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"desktop_host_start","arguments":{"preventSleep":"yes"}}}),
        );
        assert_eq!(
            bad_start["result"]["code"], "invalid_arguments",
            "{bad_start}"
        );

        let bad_update = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"desktop_host_settings_update","arguments":{"preventSleep":1}}}),
        );
        assert_eq!(
            bad_update["result"]["code"], "invalid_arguments",
            "{bad_update}"
        );

        let no_host = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":103,"method":"tools/call","params":{"name":"desktop_host_settings_update","arguments":{"preventSleep":false}}}),
        );
        assert_eq!(no_host["result"]["code"], "no_active_host", "{no_host}");

        let defs = tool_definitions();
        let tools = defs["tools"].as_array().unwrap();
        let start = tools
            .iter()
            .find(|t| t["name"] == "desktop_host_start")
            .unwrap();
        assert_eq!(
            start["inputSchema"]["properties"]["preventSleep"]["type"],
            "boolean"
        );
        let update = tools
            .iter()
            .find(|t| t["name"] == "desktop_host_settings_update")
            .unwrap();
        assert_eq!(
            update["inputSchema"]["properties"]["preventSleep"]["type"],
            "boolean"
        );
    }

    /// RD21：mesh_trusted 直连免密参数被接受到联网层（无对端时只会在连接层失败，
    /// 绝不能在参数层要密码）；带密码明确拒绝。
    #[test]
    fn viewer_connect_mesh_trusted_needs_no_password_argument() {
        let mut c = Companion::new();
        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":96,"method":"tools/call","params":{"name":"desktop_viewer_connect","arguments":{"host": "127.0.0.1", "port": 1, "authMode": "mesh_trusted", "windowMode": "none"}}}),
        );
        let code = out["result"]["code"].as_str().unwrap_or("");
        assert_ne!(
            code, "invalid_arguments",
            "mesh_trusted must pass arg validation: {out}"
        );

        let out = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":97,"method":"tools/call","params":{"name":"desktop_viewer_connect","arguments":{"host": "127.0.0.1", "authMode": "mesh_trusted", "password": "nope-nope"}}}),
        );
        assert_eq!(out["result"]["code"], "invalid_arguments", "{out}");
    }

    /// 初始画质预设：查看器参数 / 被控设置热更新都校验 preset，并在工具 schema 中暴露。
    #[test]
    fn preset_argument_is_validated_and_exposed_in_schema() {
        let mut c = Companion::new();
        let bad_connect = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":111,"method":"tools/call","params":{"name":"desktop_viewer_connect","arguments":{"host":"127.0.0.1","port":1,"authMode":"mesh_trusted","windowMode":"none","preset":"bogus"}}}),
        );
        assert_eq!(
            bad_connect["result"]["code"], "invalid_arguments",
            "{bad_connect}"
        );
        let bad_open = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":112,"method":"tools/call","params":{"name":"desktop_viewer_open","arguments":{"invite":"x","preset":"bogus"}}}),
        );
        assert_eq!(
            bad_open["result"]["code"], "invalid_arguments",
            "{bad_open}"
        );
        let bad_update = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":113,"method":"tools/call","params":{"name":"desktop_host_settings_update","arguments":{"preset":"bogus"}}}),
        );
        assert_eq!(
            bad_update["result"]["code"], "invalid_arguments",
            "{bad_update}"
        );
        // 合法预设但本地无主机：参数校验通过，返回 no_active_host 而不是 invalid_arguments。
        let no_host = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":114,"method":"tools/call","params":{"name":"desktop_host_settings_update","arguments":{"preset":"1080p60"}}}),
        );
        assert_eq!(no_host["result"]["code"], "no_active_host", "{no_host}");

        let defs = tool_definitions();
        let tools = defs["tools"].as_array().unwrap();
        for name in ["desktop_viewer_connect", "desktop_viewer_open"] {
            let t = tools.iter().find(|t| t["name"] == name).unwrap();
            assert_eq!(t["inputSchema"]["properties"]["preset"]["type"], "string");
        }
        let upd = tools
            .iter()
            .find(|t| t["name"] == "desktop_host_settings_update")
            .unwrap();
        assert_eq!(upd["inputSchema"]["properties"]["preset"]["type"], "string");
    }

    #[test]
    fn trust_new_host_key_is_validated_and_exposed_in_schema() {
        let mut c = Companion::new();
        let bad = rpc(
            &mut c,
            json!({"jsonrpc":"2.0","id":114,"method":"tools/call","params":{"name":"desktop_viewer_connect","arguments":{"host":"127.0.0.1","port":1,"authMode":"mesh_trusted","windowMode":"none","trustNewHostKey":"yes"}}}),
        );
        assert_eq!(bad["result"]["code"], "invalid_arguments", "{bad}");
        let defs = tool_definitions();
        let t = defs["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "desktop_viewer_connect")
            .unwrap();
        assert_eq!(
            t["inputSchema"]["properties"]["trustNewHostKey"]["type"],
            "boolean"
        );
    }
}
