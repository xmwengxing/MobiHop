//! RD2 Viewer Companion：连接 Host + 本地 `127.0.0.1` HTTP/WebSocket 查看器服务。
//!
//! 安全边界（`安全边界说明` §4 T5/T6）：
//! - 仅监听 `127.0.0.1:0`（随机端口）；
//! - `GET /` 强 CSP（`connect-src 'self'; frame-ancestors 'none'`），一次性 `local_token` 注入内存 HTML，不进 URL；
//! - `GET /ws` 严格校验 `Origin == http://127.0.0.1:<port>` + 首帧一次性 `local_token`（常量时间比较）；
//! - 使用内置极简 RFC 6455 实现 + `ring::digest::SHA1_FOR_LEGACY_USE_ONLY`，无重型 WS 依赖。

use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroize;

use crate::input::InputEvent;
use crate::session::{
    ct_eq_str, now_epoch_ms, parse_spki_pin, random_token_128, AuthMode, ControlMsg, Invite,
};
use crate::transport::{connect, connect_direct, PeerChannel, TransportMode, WireVideoFrame};

const VIEWER_HTML: &str = include_str!("../assets/viewer.html");
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RD14 / C2 查看器窗口打开模式：
/// - `Native`：Windows 原生 D3D11/DXGI + Media Foundation 硬解窗口（直连 PeerChannel，不经本地 WS）；不可用时显式回退浏览器查看器并记录 `fallback_reason`。
/// - `App`（默认）：拉起本机 Edge/Chrome 独立应用窗口（`--app=...`，无地址栏/标签页，体验像原生独立工具）；不可用时回退默认浏览器。
/// - `Browser`：用系统默认浏览器标签页打开。
/// - `None`：仅启动本地回环服务并返回 URL（极客前后端分离 / 桌面墙 / 自动化测试使用，不弹窗）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowLaunchMode {
    Native,
    App,
    Browser,
    None,
}

impl WindowLaunchMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "native" => Some(Self::Native),
            "app" | "window" | "standalone" => Some(Self::App),
            "browser" | "tab" => Some(Self::Browser),
            "none" | "url" | "headless" => Some(Self::None),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::App => "app",
            Self::Browser => "browser",
            Self::None => "none",
        }
    }
}

/// 桌面墙缩略预览会话判定：仅观看 + 无窗口（`windowMode=none`）。
/// 正式「观看」会话即使同样 watch_only，也会弹出原生/浏览器窗口，不在此列。
pub fn is_preview_role(watch_only: bool, window_mode: WindowLaunchMode) -> bool {
    watch_only && window_mode == WindowLaunchMode::None
}

/// 按指定模式拉起独立应用窗口或浏览器标签页；返回实际采用的模式名。
pub fn launch_viewer_window(url: &str, mode: WindowLaunchMode) -> &'static str {
    match mode {
        WindowLaunchMode::Native => "fallback_browser",
        WindowLaunchMode::None => "none",
        WindowLaunchMode::App => {
            if spawn_app_window(url) {
                "app"
            } else if spawn_default_browser(url) {
                "browser"
            } else {
                "none"
            }
        }
        WindowLaunchMode::Browser => {
            if spawn_default_browser(url) {
                "browser"
            } else {
                "none"
            }
        }
    }
}

fn spawn_app_window(url: &str) -> bool {
    let app_arg = format!("--app={url}");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::path::PathBuf;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let mut candidates: Vec<PathBuf> = Vec::new();
        for env_key in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                candidates
                    .push(PathBuf::from(&base).join(r"Microsoft\Edge\Application\msedge.exe"));
            }
        }
        for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                candidates.push(PathBuf::from(&base).join(r"Google\Chrome\Application\chrome.exe"));
            }
        }
        for exe in candidates {
            if exe.is_file()
                && Command::new(&exe)
                    .args([app_arg.as_str(), "--window-size=1360,820", "--new-window"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .is_ok()
            {
                return true;
            }
        }
        for bin in ["msedge.exe", "chrome.exe"] {
            if Command::new(bin)
                .args([app_arg.as_str(), "--window-size=1360,820", "--new-window"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .is_ok()
            {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        for bin in [
            "microsoft-edge",
            "google-chrome",
            "chromium",
            "chromium-browser",
        ] {
            if Command::new(bin)
                .args([app_arg.as_str(), "--window-size=1360,820", "--new-window"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
            {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        for exe in macos_app_browser_candidates(std::env::var("HOME").ok().as_deref()) {
            if exe.is_file()
                && Command::new(&exe)
                    .args([app_arg.as_str(), "--window-size=1360,820", "--new-window"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .is_ok()
            {
                return true;
            }
        }
        false
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = app_arg;
        false
    }
}

#[cfg(any(target_os = "macos", test))]
fn macos_app_browser_candidates(home: Option<&str>) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    const RELATIVE_BUNDLES: [&str; 4] = [
        "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "Google Chrome.app/Contents/MacOS/Google Chrome",
        "Chromium.app/Contents/MacOS/Chromium",
        "Brave Browser.app/Contents/MacOS/Brave Browser",
    ];
    let mut out = Vec::with_capacity(RELATIVE_BUNDLES.len() * 2);
    for rel in RELATIVE_BUNDLES {
        out.push(PathBuf::from("/Applications").join(rel));
    }
    if let Some(h) = home.filter(|s| !s.is_empty()) {
        let user_apps = PathBuf::from(h).join("Applications");
        for rel in RELATIVE_BUNDLES {
            out.push(user_apps.join(rel));
        }
    }
    out
}

fn spawn_default_browser(url: &str) -> bool {
    #[cfg(windows)]
    {
        Command::new("explorer.exe")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = url;
        false
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ViewerStatusSnapshot {
    pub session_id: String,
    pub viewer_url: String,
    pub remote_addr: String,
    pub transport: String,
    pub peer_fp: String,
    pub launched_mode: String,
    /// RD21：仅观看会话（被控端不授予控制权）。
    pub watch_only: bool,
    /// 桌面墙缩略预览会话：仅观看且 `windowMode=none`（后台低码率巡检，不弹窗）。
    /// 面板据此把它与「我正在控制/观看」的正式会话区分开，避免预览会话被误判为已有会话。
    pub preview: bool,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub permissions: Vec<String>,
    pub frames_received: u64,
    pub bytes_received: u64,
    pub rtt_ms: Option<u64>,
    /// RD18：浏览器实际渲染帧率（每秒上报一次）。
    pub rendered_fps: Option<u32>,
    pub connected: bool,
    /// RD21.15：重组层累计丢弃帧数（分片不全整帧作废）——与 frames_received 一起定位丢失段。
    pub dropped_reassembly: u64,
    /// RD21.15：通道收到的数据报总数（与宿主发送数对账定位网络丢失）。
    pub datagrams_received: u64,
    /// C2：原生查看器不可用时的显式回退原因（浏览器模式或原生成功时为 None）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    /// C2：原生硬解 P95 耗时（毫秒）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_p95_ms: Option<f64>,
    /// C2：原生 DXGI Present 等待 P95 耗时（毫秒）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub present_wait_p95_ms: Option<f64>,
}

pub struct ViewerHandle {
    /// RD21.15：通道数据报接收计数（快照上报用）。
    datagrams_received: Arc<AtomicU64>,
    pub session_id: String,
    pub viewer_url: String,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub transport: TransportMode,
    pub peer_fp: String,
    pub launched_mode: String,
    pub watch_only: bool,
    pub preview: bool,
    pub fallback_reason: Option<String>,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub permissions: Vec<String>,
    /// RD21：控制流发送端克隆（电源工具经既有会话通道发 SystemAction 用）；测试桩为 None。
    ctrl_tx: Option<tokio::sync::mpsc::Sender<ControlMsg>>,
    stop: Arc<AtomicBool>,
    stats: Arc<ViewerStats>,
    task: Option<tokio::task::JoinHandle<()>>,
    #[cfg(windows)]
    native: Option<Arc<crate::win::viewer::NativeViewerHandle>>,
    #[cfg(target_os = "macos")]
    native: Option<Arc<crate::macos::viewer::NativeViewerHandle>>,
    #[cfg(target_os = "linux")]
    native: Option<Arc<crate::linux::viewer::NativeViewerHandle>>,
}

/// 浏览器连接计数守卫：进入会话作用域 +1，析构 -1。
struct BrowserGuard(Arc<ViewerStats>);

impl BrowserGuard {
    fn enter(stats: &Arc<ViewerStats>) -> Self {
        stats.browsers.fetch_add(1, Ordering::SeqCst);
        Self(stats.clone())
    }
}

impl Drop for BrowserGuard {
    fn drop(&mut self) {
        self.0.browsers.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ViewerStats {
    frames_received: AtomicU64,
    bytes_received: AtomicU64,
    rtt_ms: Mutex<Option<u64>>,
    /// RD18：浏览器回报的解码队列长度（`viewer_stats` 消息）。
    decode_queue: Mutex<Option<u32>>,
    /// RD18：浏览器回报的实际渲染帧率。
    rendered_fps: Mutex<Option<u32>>,
    /// RD18：浏览器因背压丢弃的帧数。
    dropped_by_backpressure: AtomicU64,
    /// RD21.15：重组层累计丢弃帧数（transport 回报的累计值镜像）。
    dropped_reassembly: AtomicU64,
    /// RD21.21：当前连接的浏览器数（窗口关掉即归零；重复连接时允许替换无浏览器会话）。
    browsers: AtomicU32,
    connected: AtomicBool,
    /// RD21.14：宿主侧通道已断（泵退出时置位）。查看器会话以此判死：
    /// 浏览器关窗后本地服务任务本身不会结束（它在等下一个连接），若只看任务是否
    /// 结束，僵尸会话会永远挡住重连（真机症状：屏保回来后会话已关闭、永久正在连接）。
    host_dead: AtomicBool,
    decode_p95_ms: Mutex<Option<f64>>,
    present_wait_p95_ms: Mutex<Option<f64>>,
}

impl ViewerHandle {
    pub fn snapshot(&self) -> ViewerStatusSnapshot {
        ViewerStatusSnapshot {
            session_id: self.session_id.clone(),
            viewer_url: self.viewer_url.clone(),
            remote_addr: self.remote_addr.to_string(),
            transport: self.transport.as_str().to_string(),
            peer_fp: self.peer_fp.clone(),
            launched_mode: self.launched_mode.clone(),
            watch_only: self.watch_only,
            preview: self.preview,
            width: self.width,
            height: self.height,
            fps: self.fps,
            permissions: self.permissions.clone(),
            frames_received: self.stats.frames_received.load(Ordering::Relaxed),
            bytes_received: self.stats.bytes_received.load(Ordering::Relaxed),
            rtt_ms: *self.stats.rtt_ms.lock().unwrap(),
            rendered_fps: *self.stats.rendered_fps.lock().unwrap(),
            connected: self.stats.connected.load(Ordering::Relaxed),
            dropped_reassembly: self.stats.dropped_reassembly.load(Ordering::Relaxed),
            datagrams_received: self.datagrams_received.load(Ordering::Relaxed),
            fallback_reason: self.fallback_reason.clone(),
            decode_p95_ms: *self.stats.decode_p95_ms.lock().unwrap(),
            present_wait_p95_ms: *self.stats.present_wait_p95_ms.lock().unwrap(),
        }
    }

    /// 会话是否已经死透（原生窗口关闭、页面 sendBeacon /stop、对端断开都会走到这里）。
    /// RD21.14：本地服务任务是常驻接收循环，浏览器断开后它不会结束、只是回去等下一个
    /// 连接——只看 task.is_finished() 会让僵尸会话永远挡住重连。宿主通道断开标记
    /// (host_dead) 才是会话死亡的可靠信号（泵退出时置位）；stop 标志为人工停止。
    pub fn is_finished(&self) -> bool {
        if self.stop.load(Ordering::SeqCst) || self.stats.host_dead.load(Ordering::SeqCst) {
            return true;
        }
        match &self.task {
            Some(task) => task.is_finished(),
            // 没有任务句柄（测试桩）时以 stop/host_dead 标志为准（已在上方判定）。
            None => false,
        }
    }

    /// 当前连接的浏览器数（窗口关闭后归零；重复连接替换判定用，见 lib.rs）。
    pub fn browser_count(&self) -> u32 {
        self.stats.browsers.load(Ordering::Relaxed)
    }

    /// 仅测试用：模拟宿主通道断开（泵退出）。
    #[cfg(test)]
    pub fn simulate_host_loss(&self) {
        self.stats.host_dead.store(true, Ordering::SeqCst);
        self.stats.connected.store(false, Ordering::SeqCst);
    }

    /// RD21：经本会话控制通道请求被控端执行系统动作（重启/关机等）。
    /// 是否放行由被控端裁决（控制权 + 电源开关），本工具只负责把请求送达并如实回执。
    pub fn send_system_action(
        &self,
        action: crate::session::SystemActionKind,
    ) -> Result<(), String> {
        let tx = self
            .ctrl_tx
            .as_ref()
            .ok_or_else(|| "viewer channel unavailable".to_string())?;
        tx.try_send(ControlMsg::SystemAction { action })
            .map_err(|e| format!("send system action failed: {e}"))
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.stats.connected.store(false, Ordering::SeqCst);
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        if let Some(native) = self.native.take() {
            native.notify_stop();
        }
        // P1-9：先经控制通道请求远端释放全部按键并结束会话，再给任务短暂时间走正常收尾
        // （释放按键、写统计、发 Stop），超时才 abort，避免直接 abort 跳过清理。
        if let Some(tx) = &self.ctrl_tx {
            let _ = tx.try_send(ControlMsg::ReleaseAll);
            let _ = tx.try_send(ControlMsg::Stop {
                reason: "viewer_stopped".into(),
            });
        }
        if let Some(task) = self.task.take() {
            for _ in 0..100 {
                if task.is_finished() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if !task.is_finished() {
                task.abort();
            }
        }
    }
}

#[cfg(test)]
impl ViewerHandle {
    /// 仅测试用：构造一个不连网、无后台任务的句柄，用于验证多会话池的准入规则。
    pub fn fake(session_id: &str, remote_addr: &str) -> Self {
        Self {
            datagrams_received: Arc::new(AtomicU64::new(0)),
            session_id: session_id.to_string(),
            viewer_url: "http://127.0.0.1:0/".to_string(),
            local_addr: "127.0.0.1:0".parse().expect("local addr"),
            remote_addr: remote_addr.parse().expect("remote addr"),
            transport: TransportMode::Quic,
            peer_fp: "test-fp".to_string(),
            launched_mode: "none".to_string(),
            watch_only: false,
            preview: false,
            fallback_reason: None,
            width: 1280,
            height: 720,
            fps: 30,
            permissions: vec!["view".to_string()],
            ctrl_tx: None,
            stop: Arc::new(AtomicBool::new(false)),
            stats: Arc::new(ViewerStats {
                frames_received: AtomicU64::new(0),
                bytes_received: AtomicU64::new(0),
                rtt_ms: Mutex::new(None),
                decode_queue: Mutex::new(None),
                rendered_fps: Mutex::new(None),
                dropped_by_backpressure: AtomicU64::new(0),
                dropped_reassembly: AtomicU64::new(0),
                browsers: AtomicU32::new(0),
                connected: AtomicBool::new(true),
                host_dead: AtomicBool::new(false),
                decode_p95_ms: Mutex::new(None),
                present_wait_p95_ms: Mutex::new(None),
            }),
            task: None,
            #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
            native: None,
        }
    }
}

impl Drop for ViewerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 解析邀请串、连接 Host、完成 SPKI Pin + Token 认证，并启动本地 `127.0.0.1` 查看器服务（默认无头，供测试兼容）。
fn build_viewer_caps(window_mode: WindowLaunchMode) -> crate::session::NegotiationCaps {
    let mut caps = crate::session::NegotiationCaps::h264_baseline(3840, 2160, 120, 1);
    // 浏览器查看器仅实现 IMA-ADPCM 实时音频解码；只有原生查看器支持 Opus 实时播放，
    // 未启用原生查看器时不要提前协商 Opus（避免回退后误发 Opus 帧）。
    if cfg!(any(windows, target_os = "macos", target_os = "linux"))
        && window_mode == WindowLaunchMode::Native
    {
        caps = caps.with_opus_audio();
    }
    if let Some(nits) = std::env::var("MRD_TARGET_PEAK_NITS")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
    {
        caps = caps.with_peak_brightness(nits);
    }
    #[cfg(windows)]
    if window_mode == WindowLaunchMode::Native {
        let mut p010_codecs: Vec<&'static str> = Vec::new();
        if crate::win::mf_dec::probe_av1_decode_verified(false) {
            caps = caps.with_verified_av1(3840, 2160, 120);
            if crate::win::dxgi::any_display_hdr_supported()
                && crate::win::mf_dec::probe_av1_decode_verified(true)
            {
                p010_codecs.push("av1");
            }
        }
        if crate::win::mf_dec::probe_hevc_hardware_decode_verified() {
            caps = caps.with_verified_hevc(3840, 2160, 120);
            // 4:4:4 只在已具备 HEVC 解码能力时声明，且只挂在 HEVC 能力上：
            // Windows H.264 解码器不提供 I444/AYUV 输出。
            if crate::win::mf_dec::supports_yuv444_decode() {
                for c in &mut caps.codecs {
                    if c.codec == "hevc" && !c.pixel_formats.iter().any(|f| f == "yuv444") {
                        c.pixel_formats.push("yuv444".into());
                    }
                }
            }
            if crate::win::dxgi::any_display_hdr_supported()
                && crate::win::mf_dec::probe_hevc_p010_decode_verified()
            {
                p010_codecs.push("hevc");
            }
        }
        for codec in p010_codecs {
            caps = caps.with_p010_codec(codec);
        }
        if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
            let hevc = caps
                .codecs
                .iter()
                .find(|c| c.codec == "hevc")
                .map(|c| c.pixel_formats.clone())
                .unwrap_or_default();
            crate::log_diag(&format!(
                "[rd-viewer] caps hevc_fmts={:?} yuv444={}",
                hevc,
                crate::win::mf_dec::supports_yuv444_decode()
            ));
        }
    }
    #[cfg(target_os = "macos")]
    if window_mode == WindowLaunchMode::Native {
        let mut p010_codecs: Vec<&'static str> = Vec::new();
        if crate::macos::vt_dec::probe_av1_decode_verified(false) {
            caps = caps.with_verified_av1(3840, 2160, 120);
            if crate::macos::vt_dec::any_display_hdr_supported()
                && crate::macos::vt_dec::probe_av1_decode_verified(true)
            {
                p010_codecs.push("av1");
            }
        }
        if crate::macos::vt_dec::probe_hevc_hardware_decode_verified() {
            caps = caps.with_verified_hevc(3840, 2160, 120);
            if crate::macos::vt_dec::supports_yuv444_decode() {
                for c in &mut caps.codecs {
                    if c.codec == "hevc" && !c.pixel_formats.iter().any(|f| f == "yuv444") {
                        c.pixel_formats.push("yuv444".into());
                    }
                }
            }
            if crate::macos::vt_dec::any_display_hdr_supported()
                && crate::macos::vt_dec::probe_hevc_p010_decode_verified()
            {
                p010_codecs.push("hevc");
            }
        }
        for codec in p010_codecs {
            caps = caps.with_p010_codec(codec);
        }
    }
    #[cfg(target_os = "linux")]
    if window_mode == WindowLaunchMode::Native
        && crate::linux::dec::probe_hevc_hardware_decode_verified()
    {
        caps = caps.with_verified_hevc(3840, 2160, 120);
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    let _ = window_mode;
    caps
}

pub async fn open_viewer(
    invite_raw: &str,
    transport_override: Option<TransportMode>,
) -> Result<ViewerHandle, String> {
    open_viewer_with_mode(invite_raw, transport_override, WindowLaunchMode::None, None).await
}

/// 解析邀请串并按指定窗口模式打开本地查看器。
///
/// `initial_preset`：主控端连接时选定的初始画质预设（规范档位名，如 `1080p60`）。
/// 握手收到 Welcome 后立即向 Host 发 `UpdateStreamConfig`，不再沿用 Host 启动时的默认档位。
pub async fn open_viewer_with_mode(
    invite_raw: &str,
    transport_override: Option<TransportMode>,
    window_mode: WindowLaunchMode,
    initial_preset: Option<&'static str>,
) -> Result<ViewerHandle, String> {
    #[cfg(windows)]
    let status =
        open_connect_status_window(window_mode, "远程协助", "正在解析协助码并连接对方远程桌面");
    let mut host_label = "远程协助".to_string();
    let result: Result<ViewerHandle, String> = async {
        let invite = Invite::decode(invite_raw).map_err(|e| format!("invalid_invite: {e}"))?;
        if invite.is_expired(now_epoch_ms()) {
            return Err("token_expired: invite has expired".into());
        }
        let pin = parse_spki_pin(&invite.fp).ok_or_else(|| "invalid_invite: bad fp".to_string())?;
        let mode = transport_override
            .or_else(|| TransportMode::parse(&invite.transport))
            .unwrap_or(TransportMode::Quic);
        let remote_addr: SocketAddr = format!("{}:{}", invite.vip, invite.port)
            .parse()
            .map_err(|_| "invalid_invite: bad vip/port".to_string())?;
        host_label = invite.vip.clone();

        let channel = connect(mode, remote_addr, pin)
            .await
            .map_err(|e| format!("connect_failed: {e}"))?;

        finish_viewer_handshake(
            channel,
            remote_addr,
            mode,
            invite.fp.clone(),
            ControlMsg::Hello {
                protocol: 1,
                token: invite.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "mobihop-viewer".into(),
                capabilities: Some(build_viewer_caps(window_mode)),
            },
            window_mode,
            initial_preset,
        )
        .await
    }
    .await;
    #[cfg(windows)]
    finish_connect_status_window(status, &host_label, &result);
    result
}

fn known_hosts_path() -> std::path::PathBuf {
    if let Some(p) = std::env::var_os("MHOP_RD_KNOWN_HOSTS") {
        return std::path::PathBuf::from(p);
    }
    crate::session::default_identity_path().with_file_name("known-hosts.json")
}

/// P1-2：直连 known-hosts TOFU 固定。首次连接记录对端 SPKI 指纹；之后指纹突变直接拒绝
/// （在发送任何访问密码 / 系统账号口令之前中止），阻止非组网路径上的主动 MITM。
/// 仅在用户显式确认（`trust_new_host_key == true`）时覆盖旧指纹并原子落盘。
fn verify_or_pin_host_key(
    addr: &std::net::SocketAddr,
    peer_fp: &str,
    trust_new_host_key: bool,
) -> Result<(), String> {
    let path = known_hosts_path();
    verify_or_pin_host_key_at(&path, addr, peer_fp, trust_new_host_key)
}

fn verify_or_pin_host_key_at(
    path: &std::path::Path,
    addr: &std::net::SocketAddr,
    peer_fp: &str,
    trust_new_host_key: bool,
) -> Result<(), String> {
    if peer_fp.is_empty() {
        return Err("host_key_missing: peer certificate fingerprint unavailable".into());
    }
    static TOFU_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _inproc = TOFU_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("host_key_store: cannot create dir: {e}"))?;
    }
    // 跨进程锁：首次写入与读取都在锁内重新进行，避免并发首连各自写入覆盖。
    let lock_path = path.with_extension("json.lock");
    let mut lock_file = None;
    for _ in 0..100 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(f) => {
                lock_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = std::fs::metadata(&lock_path) {
                    if meta
                        .modified()
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|d| d > std::time::Duration::from_secs(10))
                    {
                        let _ = std::fs::remove_file(&lock_path);
                        continue;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => {
                return Err(format!(
                    "host_key_store: cannot create known-hosts lock ({}): {e}",
                    lock_path.display()
                ));
            }
        }
    }
    if lock_file.is_none() {
        return Err("host_key_store: timed out acquiring known-hosts lock".into());
    }
    let result = (|| {
        let key = addr.to_string();
        let mut map: serde_json::Map<String, Value> = std::fs::read_to_string(path)
            .map_err(|e| format!("host_key_store: cannot read known-hosts: {e}"))
            .and_then(|t| {
                serde_json::from_str::<Value>(&t).map_err(|e| {
                    format!("host_key_store: known-hosts file is corrupt/refusing fail-open: {e}")
                })
            })
            .and_then(|v| {
                v.as_object()
                    .cloned()
                    .ok_or_else(|| "host_key_store: known-hosts root must be an object".to_string())
            })
            .or_else(|e| {
                if !path.exists() {
                    Ok(serde_json::Map::new())
                } else {
                    Err(e)
                }
            })?;
        if let Some(existing) = map.get(&key).and_then(Value::as_str) {
            if existing.eq_ignore_ascii_case(peer_fp) {
                return Ok(());
            }
            let short = |s: &str| s.chars().take(24).collect::<String>();
            if !trust_new_host_key {
                return Err(format!(
                    "host_key_changed: peer identity fingerprint changed (pinned {}, got {})",
                    short(existing),
                    short(peer_fp)
                ));
            }
            crate::log_diag(&format!(
                "[rd-viewer] host key updated by explicit user confirmation for {key} ({} -> {})",
                short(existing),
                short(peer_fp)
            ));
        }
        map.insert(key, Value::String(peer_fp.to_string()));
        let body = serde_json::to_string(&map)
            .map_err(|e| format!("host_key_store: serialize failed: {e}"))?;
        let tmp = path.with_extension(format!(
            "json.tmp-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        std::fs::write(&tmp, body).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("host_key_store: write temp failed: {e}")
        })?;
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("host_key_store: persist failed (refusing fail-open): {e}")
        })
    })();
    drop(lock_file.take());
    let _ = std::fs::remove_file(&lock_path);
    result
}

/// RD14：按 MobiHop 虚拟 IP + 端口 + 设备访问密码直连同网设备（TLS 1.3 TOFU + 密码鉴权，绝不回显密码）。
///
/// RD20：直连也支持**被控端操作系统账号/密码**：`auth.mode = DeviceAccount` 时
/// `username` 为被控端操作系统账号，口令仍走 `password` 字段（握手层只有一条凭据通道）。
#[derive(Clone)]
pub struct DirectAuth {
    /// 凭据（设备访问密码，或被控端操作系统账号口令）。绝不回显、绝不落盘。
    pub password: String,
    /// RD20：被控端操作系统账号（仅 `DeviceAccount` 模式有意义）。
    pub username: Option<String>,
    /// 认证模式；`Legacy` = 不声明模式（与旧 Viewer 完全一致）。
    pub mode: AuthMode,
    /// RD21：仅观看会话（桌面墙单击进入）。`MeshTrusted` 模式下 `password` 可为空。
    pub watch_only: bool,
    /// 用户显式确认后，允许覆盖 `known-hosts.json` 中已变更的对端 TLS SPKI 指纹。
    pub trust_new_host_key: bool,
}

impl std::fmt::Debug for DirectAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectAuth")
            .field("password", &"<redacted>")
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("mode", &self.mode)
            .field("watch_only", &self.watch_only)
            .field("trust_new_host_key", &self.trust_new_host_key)
            .finish()
    }
}

impl Drop for DirectAuth {
    /// 凭据只驻留内存：结构体销毁时立刻清零，绝不留在堆上等被复用。
    fn drop(&mut self) {
        self.password.zeroize();
        if let Some(mut u) = self.username.take() {
            u.zeroize();
        }
    }
}

pub async fn open_viewer_direct(
    host: &str,
    port: u16,
    auth: &DirectAuth,
    transport: TransportMode,
    window_mode: WindowLaunchMode,
    initial_preset: Option<&'static str>,
) -> Result<ViewerHandle, String> {
    let host_trimmed = host.trim();
    if host_trimmed.is_empty() {
        return Err("invalid_arguments: host is required".into());
    }
    let pw_trimmed = auth.password.trim();
    // RD21：组网互信模式不带凭据（信任由被控端按源地址裁决），其余模式凭据必填。
    if pw_trimmed.is_empty() && auth.mode != AuthMode::MeshTrusted {
        return Err("invalid_arguments: password is required".into());
    }
    // RD20：设备账号模式必须带账号名（空账号一律拒绝，不去系统里试）。
    let username = match auth.mode {
        AuthMode::DeviceAccount => {
            let u = auth.username.as_deref().unwrap_or("").trim();
            if u.is_empty() {
                return Err("invalid_arguments: username is required".into());
            }
            Some(u.to_string())
        }
        _ => None,
    };
    let addr_str = if host_trimmed.starts_with('[') {
        format!("{host_trimmed}:{port}")
    } else if host_trimmed.contains(':') {
        format!("[{host_trimmed}]:{port}")
    } else {
        format!("{host_trimmed}:{port}")
    };
    let remote_addr: SocketAddr = addr_str
        .parse()
        .map_err(|_| "invalid_arguments: host must be a valid IPv4 or IPv6 address".to_string())?;

    #[cfg(windows)]
    let status = open_connect_status_window(
        window_mode,
        host_trimmed,
        &format!("{}:{}", remote_addr.ip(), remote_addr.port()),
    );
    let result: Result<ViewerHandle, String> = async {
        let (channel, peer_fp) = connect_direct(transport, remote_addr, None)
            .await
            .map_err(|e| format!("connect_failed: {e}"))?;
        // 先校验已知主机指纹，再发送任何凭据（密码/账号口令）。
        let remote_addr_copy = remote_addr;
        let peer_fp_copy = peer_fp.clone();
        let trust_new = auth.trust_new_host_key;
        tokio::task::spawn_blocking(move || {
            verify_or_pin_host_key(&remote_addr_copy, &peer_fp_copy, trust_new)
        })
        .await
        .map_err(|e| format!("host_key_store: task failed: {e}"))??;

        // 认证模式只在**非 Legacy** 时显式声明；Legacy 与旧 Viewer 完全一致（不带新字段）。
        let auth_mode = match auth.mode {
            AuthMode::Legacy => None,
            AuthMode::AccessPassword => Some(AuthMode::AccessPassword.as_str().to_string()),
            AuthMode::DeviceAccount => Some(AuthMode::DeviceAccount.as_str().to_string()),
            AuthMode::MeshTrusted => Some(AuthMode::MeshTrusted.as_str().to_string()),
        };
        finish_viewer_handshake(
            channel,
            remote_addr,
            transport,
            peer_fp,
            ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: if pw_trimmed.is_empty() {
                    None
                } else {
                    Some(pw_trimmed.to_string())
                },
                username,
                auth_mode,
                watch_only: auth.watch_only,
                viewer_name: "mobihop-viewer".into(),
                capabilities: Some(build_viewer_caps(window_mode)),
            },
            window_mode,
            initial_preset,
        )
        .await
    }
    .await;
    #[cfg(windows)]
    finish_connect_status_window(status, host_trimmed, &result);
    result
}

/// 点击「控制 / 观看 / 浏览器打开」后立即弹出的原生状态窗：先显示连接进度，失败或超时
/// 时原地切换成错误提示（`windowMode=none` 的桌面墙预览不弹窗，由格子自身显示错误）。
#[cfg(windows)]
fn open_connect_status_window(
    window_mode: WindowLaunchMode,
    host_label: &str,
    target: &str,
) -> Option<crate::win::viewer_status::ViewerStatusWindow> {
    if window_mode == WindowLaunchMode::None {
        return None;
    }
    let title = format!("MobiHop 远程桌面 · {host_label}");
    let heading = "正在连接远程桌面…";
    let detail = format!(
        "目标：{target}\n正在等待对方远程桌面握手并准备画面（通常 1–3 秒，最长约 15 秒）…\n如果对方未启动远程桌面插件或未开启本机被控，超时后这里会给出具体原因。"
    );
    crate::win::viewer_status::ViewerStatusWindow::open(&title, heading, &detail).ok()
}

#[cfg(windows)]
fn finish_connect_status_window(
    status: Option<crate::win::viewer_status::ViewerStatusWindow>,
    host_label: &str,
    result: &Result<ViewerHandle, String>,
) {
    let Some(status) = status else { return };
    match result {
        Ok(_) => status.close(),
        Err(err) => {
            let (heading, detail) = describe_viewer_connect_error(host_label, err);
            status.show_error(&heading, &detail);
        }
    }
}

/// 把建连 / 握手错误翻译成「标题 + 排查建议 + 技术信息」，供原生状态窗显示。
pub fn describe_viewer_connect_error(host: &str, raw: &str) -> (String, String) {
    let text = raw.trim();
    let (reason, hint) = if text.contains("timed out") || text.contains("timed_out") {
        (
            "连接超时",
            "对方远程桌面插件可能未启动或异常、未开启「本机被控」，也可能是端口不一致或不在同一组网内。请确认对方设备在线、已打开远程桌面插件并开启本机被控后重试。",
        )
    } else if text.contains("handshake_timeout") {
        (
            "对方无响应",
            "已连上对方端口，但没有收到远程桌面握手响应：对方插件进程可能异常或版本不兼容。请重启对方远程桌面插件后重试。",
        )
    } else if text.contains("host_key_changed") {
        (
            "主机指纹已变更",
            "对端 TLS 身份证书指纹与上次记录不一致（常见于对方重装、升级或切换系统登录态）。若确认仍是同一台设备，请回到远程桌面「设备」页点击「信任新指纹并重连」。",
        )
    } else if text.contains("mesh_trust_rejected") {
        (
            "对方限制了直控",
            "对方未开启组网互信直连，或本机不在其信任集内。请回到远程桌面面板，在「设备」页填写访问密码或系统账号后连接。",
        )
    } else if text.contains("invalid_token") || text.contains("auth_locked_out") {
        (
            "认证失败",
            "访问密码或系统账号不正确（连续失败会临时锁定 60 秒）。请核对凭据后重试。",
        )
    } else if text.contains("device_account_disabled") {
        (
            "对方未开启系统账号认证",
            "请改用对方设备访问密码，或让对方在远程桌面插件设置中开启「系统账号认证」并重启被控。",
        )
    } else if text.contains("device_account_unavailable") {
        (
            "系统账号校验不可用",
            "对方无法校验系统账号（权限不足或域不可达），请改用设备访问密码。",
        )
    } else if text.contains("session_busy") {
        (
            "对方正忙",
            "对方正被另一个远程会话占用（单会话互斥），请等对方结束后重试。",
        )
    } else if text.contains("duplicate_viewer") {
        (
            "已有会话占用",
            "该设备已有一个远程桌面会话（可能上次连接未正常释放），请稍候或在面板断开旧会话后重试。",
        )
    } else if text.contains("too_many_viewers") || text.contains("resource_budget") {
        (
            "会话数已达上限",
            "本机同时打开的远程桌面会话过多，请先关闭不用的远程窗口后重试。",
        )
    } else if text.contains("token_expired") {
        (
            "协助码已失效",
            "该一次性协助码已过期或已被使用，请让对方重新生成协助码。",
        )
    } else if text.contains("invalid_invite") {
        (
            "协助码无效",
            "协助码格式不正确或不完整，请重新复制对方的协助码。",
        )
    } else if text.contains("connect_failed") {
        (
            "连接失败",
            "无法与对方远程桌面建立连接：对方插件可能未启动、网络不可达或端口不一致。请确认对方已开启本机被控后重试。",
        )
    } else {
        (
            "连接失败",
            "未能打开远程桌面会话，请确认对方设备在线且远程桌面插件已开启本机被控。",
        )
    };
    (
        format!("{reason} · {host}"),
        format!("{hint}\n\n技术信息：{text}"),
    )
}

async fn finish_viewer_handshake(
    mut channel: PeerChannel,
    remote_addr: SocketAddr,
    mode: TransportMode,
    peer_fp: String,
    hello: ControlMsg,
    window_mode: WindowLaunchMode,
    initial_preset: Option<&'static str>,
) -> Result<ViewerHandle, String> {
    let watch_only = matches!(
        &hello,
        ControlMsg::Hello {
            watch_only: true,
            ..
        }
    );
    let preview = is_preview_role(watch_only, window_mode);
    channel
        .ctrl_tx
        .send(hello)
        .await
        .map_err(|_| "connect_failed: control stream closed".to_string())?;

    let reply = tokio::time::timeout(Duration::from_secs(5), channel.ctrl_rx.recv())
        .await
        .map_err(|_| "handshake_timeout: host did not respond".to_string())?
        .ok_or_else(|| "connect_failed: host closed before welcome".to_string())?;

    let (
        session_id,
        codec,
        width,
        height,
        fps,
        permissions,
        welcome_fmt,
        welcome_color,
        welcome_hdr,
        host_opus_audio,
    ) = match reply {
        ControlMsg::Welcome {
            session_id,
            codec,
            width,
            height,
            fps,
            permissions,
            pixel_format,
            color_space,
            hdr_active,
            capabilities,
            ..
        } => {
            // Wave 4：按 Welcome 声明的能力决定原生查看器麦克风上行编码（Opus 或兼容 IMA）。
            let host_opus_audio = capabilities
                .as_ref()
                .map(|c| {
                    c.audio_codecs
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case("opus"))
                })
                .unwrap_or(false);
            (
                session_id,
                codec,
                width,
                height,
                fps,
                permissions,
                pixel_format,
                color_space,
                hdr_active,
                host_opus_audio,
            )
        }
        ControlMsg::Reject { code, message } => return Err(format!("{code}: {message}")),
        _ => return Err("protocol_error: unexpected handshake message".into()),
    };
    let mut negotiated_codec =
        crate::video::VideoCodec::parse(&codec).unwrap_or(crate::video::VideoCodec::H264);

    // 主控端「初始画质预设」：收到 Welcome 后立刻请求 Host 切到该档位（分辨率/帧率/码率），
    // 而不是沿用 Host 启动默认值。Host 应用后会回 StreamConfigApplied 更新菜单勾选状态。
    if let Some(name) = initial_preset {
        if channel
            .ctrl_tx
            .send(ControlMsg::UpdateStreamConfig {
                preset: Some(name.to_string()),
                max_width: None,
                max_height: None,
                max_fps: None,
                bitrate_bps: None,
                abr_enabled: None,
                encoder_preference: None,
                pixel_format: None,
            })
            .await
            .is_err()
        {
            crate::log_diag(&format!(
                "[rd-viewer] failed to send initial preset {name}: control stream closed"
            ));
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(ViewerStats {
        frames_received: AtomicU64::new(0),
        bytes_received: AtomicU64::new(0),
        rtt_ms: Mutex::new(None),
        decode_queue: Mutex::new(None),
        rendered_fps: Mutex::new(None),
        dropped_by_backpressure: AtomicU64::new(0),
        dropped_reassembly: AtomicU64::new(0),
        browsers: AtomicU32::new(0),
        connected: AtomicBool::new(true),
        host_dead: AtomicBool::new(false),
        decode_p95_ms: Mutex::new(None),
        present_wait_p95_ms: Mutex::new(None),
    });

    // C2：请求原生窗口模式时优先走 Windows D3D11/DXGI + MF 硬解直通路径，不启动本地 WS（禁止双重控制）。
    // 不可用时记录明确回退原因，再降级到本地 HTTP/WS WebCodecs 查看器。
    let mut fallback_reason: Option<String> = None;
    let mut browser_downgrade_pending = false;
    if window_mode == WindowLaunchMode::Native {
        match try_start_native_viewer(
            remote_addr,
            negotiated_codec,
            width,
            height,
            &permissions,
            &channel,
            stop.clone(),
            stats.clone(),
            initial_preset,
            &welcome_fmt,
            &welcome_color,
            welcome_hdr,
            host_opus_audio,
        ) {
            Ok(started) => {
                let handle_ctrl_tx = channel.ctrl_tx.clone();
                let datagrams_received = channel.datagrams_received.clone();
                #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
                let (native_handle, task) = {
                    let (native_handle, metrics) = started;
                    let native_for_task = native_handle.clone();
                    let stop_t = stop.clone();
                    let stats_t = stats.clone();
                    let task = tokio::spawn(async move {
                        run_native_session(channel, native_for_task, metrics, stop_t, stats_t)
                            .await;
                    });
                    (Some(native_handle), Some(task))
                };
                #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
                let task: Option<tokio::task::JoinHandle<()>> = {
                    #[allow(clippy::let_unit_value)]
                    let _ = started;
                    None
                };
                return Ok(ViewerHandle {
                    datagrams_received,
                    session_id,
                    viewer_url: String::new(),
                    local_addr: "127.0.0.1:0".parse().expect("zero addr"),
                    remote_addr,
                    transport: mode,
                    peer_fp,
                    launched_mode: "native".to_string(),
                    watch_only,
                    preview,
                    fallback_reason: None,
                    width,
                    height,
                    fps,
                    permissions,
                    ctrl_tx: Some(handle_ctrl_tx),
                    stop,
                    stats,
                    task,
                    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
                    native: native_handle,
                });
            }
            Err(reason) => {
                fallback_reason = Some(reason);
                // Wave 3：Native→浏览器回退后必须按浏览器能力重新降级协商，禁止把
                // P010 / HEVC 4:4:4 / AV1 继续推给只能解 H.264 NV12 的浏览器。
                let browser_caps = build_viewer_caps(WindowLaunchMode::None);
                if channel
                    .ctrl_tx
                    .send(ControlMsg::ViewerCapsDowngrade {
                        capabilities: browser_caps,
                    })
                    .await
                    .is_ok()
                {
                    browser_downgrade_pending = true;
                }
                negotiated_codec = crate::video::VideoCodec::H264;
            }
        }
    }

    // 启动仅回环的本地 HTTP/WS 查看器服务
    let http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind_viewer_http: {e}"))?;
    let local_addr = http_listener
        .local_addr()
        .map_err(|e| format!("viewer local_addr: {e}"))?;
    let viewer_url = format!("http://127.0.0.1:{}/", local_addr.port());
    let expected_origin = format!("http://127.0.0.1:{}", local_addr.port());
    let expected_host = format!("127.0.0.1:{}", local_addr.port());
    let local_token = random_token_128();
    let stop_token = random_token_128();

    let welcome_json = json!({
        "type": "welcome",
        "session_id": session_id,
        "codec": negotiated_codec.as_str(),
        "width": width,
        "height": height,
        "fps": fps,
        "permissions": permissions,
        "transport": mode.as_str(),
        "preset": initial_preset,
    })
    .to_string();

    let handle_ctrl_tx = channel.ctrl_tx.clone();
    let datagrams_received = channel.datagrams_received.clone();
    let task = {
        let stop = stop.clone();
        let stats = stats.clone();
        tokio::spawn(async move {
            run_local_server(
                http_listener,
                expected_origin,
                expected_host,
                local_token,
                stop_token,
                welcome_json,
                channel,
                stop,
                stats,
                preview,
                watch_only,
                browser_downgrade_pending,
            )
            .await;
        })
    };

    let launched_mode = launch_viewer_window(&viewer_url, window_mode).to_string();

    Ok(ViewerHandle {
        datagrams_received,
        session_id,
        viewer_url,
        local_addr,
        remote_addr,
        transport: mode,
        peer_fp,
        launched_mode,
        watch_only,
        preview,
        fallback_reason,
        width,
        height,
        fps,
        permissions,
        ctrl_tx: Some(handle_ctrl_tx),
        stop,
        stats,
        task: Some(task),
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        native: None,
    })
}

#[cfg(windows)]
type PlatformNativeHandle = crate::win::viewer::NativeViewerHandle;
#[cfg(target_os = "macos")]
type PlatformNativeHandle = crate::macos::viewer::NativeViewerHandle;
#[cfg(target_os = "linux")]
type PlatformNativeHandle = crate::linux::viewer::NativeViewerHandle;

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn try_start_native_viewer(
    remote_addr: SocketAddr,
    codec: crate::video::VideoCodec,
    width: u32,
    height: u32,
    permissions: &[String],
    channel: &PeerChannel,
    stop: Arc<AtomicBool>,
    stats: Arc<ViewerStats>,
    initial_preset: Option<&'static str>,
    welcome_fmt: &str,
    welcome_color: &str,
    welcome_hdr: bool,
    host_opus_audio: bool,
) -> Result<
    (
        Arc<crate::win::viewer::NativeViewerHandle>,
        Arc<crate::win::viewer::NativeViewerMetrics>,
    ),
    String,
> {
    if std::env::var_os("MRD_DISABLE_NATIVE_VIEWER").is_some() {
        return Err("disabled_by_env".into());
    }
    let allow_control = permissions.iter().any(|p| p == "control");
    let metrics = Arc::new(crate::native_viewer_shared::NativeViewerMetrics {
        rendered_fps: Mutex::new(None),
        decode_queue: Mutex::new(None),
        dropped_by_backpressure: AtomicU64::new(0),
        decode_p95_ms: Mutex::new(None),
        present_wait_p95_ms: Mutex::new(None),
        rtt_ms: Mutex::new(None),
        allow_control: AtomicBool::new(allow_control),
        audio_control: Arc::new(crate::audio::PlayerControl::new()),
        active_windows: AtomicU32::new(0),
        displays: Mutex::new(Vec::new()),
        active_display: Mutex::new(None),
        preset: Mutex::new(initial_preset.map(str::to_string)),
        resolution_mode: Mutex::new(None),
        pixel_format: Mutex::new(if welcome_fmt.is_empty() {
            None
        } else {
            Some(welcome_fmt.to_string())
        }),
        stream_hdr_active: AtomicBool::new(welcome_hdr),
        remote_display_hdr: AtomicBool::new(welcome_hdr),
        stream_color_space: Mutex::new(if welcome_color.is_empty() {
            None
        } else {
            Some(welcome_color.to_string())
        }),
        hdr_presenting: AtomicBool::new(false),
        target_fps: Mutex::new(None),
        bitrate_bps: Mutex::new(None),
        transport: Mutex::new(None),
        clipboard: Mutex::new((String::new(), 0)),
        file_list: Mutex::new((String::new(), Vec::new(), 0)),
        upload_ack: Mutex::new(std::collections::HashMap::new()),
        action_hint: Mutex::new(String::new()),
        audio_state_text: Mutex::new(String::new()),
        mic_state_text: Mutex::new(String::new()),
        download_requests: Mutex::new(Vec::new()),
        shared_dir_download_requests: Mutex::new(Vec::new()),
        remote_clipboard_offer: Mutex::new(None),
        shared_dirs: Mutex::new(Vec::new()),
        local_clipboard_offer: Mutex::new(None),
        local_clipboard_ready: AtomicBool::new(false),
        clipboard_paste_seq: AtomicU64::new(0),
        clipboard_paste_meta: AtomicBool::new(false),
        clipboard_pull_seq: AtomicU64::new(0),
        clipboard_rescan_seq: AtomicU64::new(0),
        clipboard_push_seq: AtomicU64::new(0),
        last_seen_clip_seq: AtomicU32::new(
            crate::clipboard::clipboard_sequence_number().unwrap_or(0),
        ),
        yuv444_decode_supported: AtomicBool::new(false),
        p010_decode_supported: AtomicBool::new(false),
    });
    let host_dead = Arc::new(AtomicBool::new(false));
    let yuv444_decode_supported = crate::win::mf_dec::supports_yuv444_decode();
    let p010_decode_supported = crate::win::mf_dec::probe_hevc_p010_decode_verified();
    metrics
        .yuv444_decode_supported
        .store(yuv444_decode_supported, Ordering::Release);
    metrics
        .p010_decode_supported
        .store(p010_decode_supported, Ordering::Release);
    let handle =
        crate::win::viewer::launch_native_viewer(crate::win::viewer::NativeViewerLaunch {
            title: format!("MobiHop 远程桌面 · {}", remote_addr.ip()),
            codec,
            width,
            height,
            ctrl_tx: channel.ctrl_tx.clone(),
            stop,
            host_dead,
            metrics: metrics.clone(),
            pixel_format: welcome_fmt.to_string(),
            color_space: welcome_color.to_string(),
            hdr_active: welcome_hdr,
            host_opus_audio,
            yuv444_decode_supported,
            p010_decode_supported,
        })?;
    let _ = stats;
    Ok((Arc::new(handle), metrics))
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn try_start_native_viewer(
    remote_addr: SocketAddr,
    codec: crate::video::VideoCodec,
    width: u32,
    height: u32,
    permissions: &[String],
    channel: &PeerChannel,
    stop: Arc<AtomicBool>,
    stats: Arc<ViewerStats>,
    initial_preset: Option<&'static str>,
    welcome_fmt: &str,
    welcome_color: &str,
    welcome_hdr: bool,
    host_opus_audio: bool,
) -> Result<
    (
        Arc<crate::macos::viewer::NativeViewerHandle>,
        Arc<crate::native_viewer_shared::NativeViewerMetrics>,
    ),
    String,
> {
    if std::env::var_os("MRD_DISABLE_NATIVE_VIEWER").is_some() {
        return Err("disabled_by_env".into());
    }
    let allow_control = permissions.iter().any(|p| p == "control");
    let yuv444_decode_supported = crate::macos::vt_dec::supports_yuv444_decode();
    let p010_decode_supported = crate::macos::vt_dec::probe_hevc_p010_decode_verified();
    let metrics = Arc::new(crate::native_viewer_shared::NativeViewerMetrics {
        rendered_fps: Mutex::new(None),
        decode_queue: Mutex::new(None),
        dropped_by_backpressure: AtomicU64::new(0),
        decode_p95_ms: Mutex::new(None),
        present_wait_p95_ms: Mutex::new(None),
        rtt_ms: Mutex::new(None),
        allow_control: AtomicBool::new(allow_control),
        audio_control: Arc::new(crate::audio::PlayerControl::new()),
        active_windows: AtomicU32::new(0),
        displays: Mutex::new(Vec::new()),
        active_display: Mutex::new(None),
        preset: Mutex::new(initial_preset.map(str::to_string)),
        resolution_mode: Mutex::new(None),
        pixel_format: Mutex::new(if welcome_fmt.is_empty() {
            None
        } else {
            Some(welcome_fmt.to_string())
        }),
        stream_hdr_active: AtomicBool::new(welcome_hdr),
        remote_display_hdr: AtomicBool::new(welcome_hdr),
        stream_color_space: Mutex::new(if welcome_color.is_empty() {
            None
        } else {
            Some(welcome_color.to_string())
        }),
        hdr_presenting: AtomicBool::new(false),
        target_fps: Mutex::new(None),
        bitrate_bps: Mutex::new(None),
        transport: Mutex::new(None),
        clipboard: Mutex::new((String::new(), 0)),
        file_list: Mutex::new((String::new(), Vec::new(), 0)),
        upload_ack: Mutex::new(std::collections::HashMap::new()),
        action_hint: Mutex::new(String::new()),
        audio_state_text: Mutex::new(String::new()),
        mic_state_text: Mutex::new(String::new()),
        download_requests: Mutex::new(Vec::new()),
        shared_dir_download_requests: Mutex::new(Vec::new()),
        remote_clipboard_offer: Mutex::new(None),
        shared_dirs: Mutex::new(Vec::new()),
        local_clipboard_offer: Mutex::new(None),
        local_clipboard_ready: AtomicBool::new(false),
        clipboard_paste_seq: AtomicU64::new(0),
        clipboard_paste_meta: AtomicBool::new(false),
        clipboard_pull_seq: AtomicU64::new(0),
        clipboard_rescan_seq: AtomicU64::new(0),
        clipboard_push_seq: AtomicU64::new(0),
        last_seen_clip_seq: AtomicU32::new(
            crate::clipboard::clipboard_sequence_number().unwrap_or(0),
        ),
        yuv444_decode_supported: AtomicBool::new(yuv444_decode_supported),
        p010_decode_supported: AtomicBool::new(p010_decode_supported),
    });
    let host_dead = Arc::new(AtomicBool::new(false));
    let handle =
        crate::macos::viewer::launch_native_viewer(crate::macos::viewer::MacNativeViewerLaunch {
            title: format!("MobiHop 远程桌面 · {}", remote_addr.ip()),
            codec,
            width,
            height,
            ctrl_tx: channel.ctrl_tx.clone(),
            stop,
            host_dead,
            metrics: metrics.clone(),
            pixel_format: welcome_fmt.to_string(),
            color_space: welcome_color.to_string(),
            hdr_active: welcome_hdr,
            host_opus_audio,
            yuv444_decode_supported,
            p010_decode_supported,
        })?;
    let _ = stats;
    Ok((Arc::new(handle), metrics))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn try_start_native_viewer(
    remote_addr: SocketAddr,
    codec: crate::video::VideoCodec,
    width: u32,
    height: u32,
    permissions: &[String],
    channel: &PeerChannel,
    stop: Arc<AtomicBool>,
    stats: Arc<ViewerStats>,
    initial_preset: Option<&'static str>,
    welcome_fmt: &str,
    welcome_color: &str,
    welcome_hdr: bool,
    host_opus_audio: bool,
) -> Result<
    (
        Arc<crate::linux::viewer::NativeViewerHandle>,
        Arc<crate::native_viewer_shared::NativeViewerMetrics>,
    ),
    String,
> {
    if std::env::var_os("MRD_DISABLE_NATIVE_VIEWER").is_some() {
        return Err("disabled_by_env".into());
    }
    let allow_control = permissions.iter().any(|p| p == "control");
    let yuv444_decode_supported = crate::linux::dec::supports_yuv444_decode();
    let p010_decode_supported = crate::linux::dec::probe_hevc_p010_decode_verified();
    let metrics = Arc::new(crate::native_viewer_shared::NativeViewerMetrics {
        rendered_fps: Mutex::new(None),
        decode_queue: Mutex::new(None),
        dropped_by_backpressure: AtomicU64::new(0),
        decode_p95_ms: Mutex::new(None),
        present_wait_p95_ms: Mutex::new(None),
        rtt_ms: Mutex::new(None),
        allow_control: AtomicBool::new(allow_control),
        audio_control: Arc::new(crate::audio::PlayerControl::new()),
        active_windows: AtomicU32::new(0),
        displays: Mutex::new(Vec::new()),
        active_display: Mutex::new(None),
        preset: Mutex::new(initial_preset.map(str::to_string)),
        resolution_mode: Mutex::new(None),
        pixel_format: Mutex::new(if welcome_fmt.is_empty() {
            None
        } else {
            Some(welcome_fmt.to_string())
        }),
        stream_hdr_active: AtomicBool::new(welcome_hdr),
        remote_display_hdr: AtomicBool::new(welcome_hdr),
        stream_color_space: Mutex::new(if welcome_color.is_empty() {
            None
        } else {
            Some(welcome_color.to_string())
        }),
        hdr_presenting: AtomicBool::new(false),
        target_fps: Mutex::new(None),
        bitrate_bps: Mutex::new(None),
        transport: Mutex::new(None),
        clipboard: Mutex::new((String::new(), 0)),
        file_list: Mutex::new((String::new(), Vec::new(), 0)),
        upload_ack: Mutex::new(std::collections::HashMap::new()),
        action_hint: Mutex::new(String::new()),
        audio_state_text: Mutex::new(String::new()),
        mic_state_text: Mutex::new(String::new()),
        download_requests: Mutex::new(Vec::new()),
        shared_dir_download_requests: Mutex::new(Vec::new()),
        remote_clipboard_offer: Mutex::new(None),
        shared_dirs: Mutex::new(Vec::new()),
        local_clipboard_offer: Mutex::new(None),
        local_clipboard_ready: AtomicBool::new(false),
        clipboard_paste_seq: AtomicU64::new(0),
        clipboard_paste_meta: AtomicBool::new(false),
        clipboard_pull_seq: AtomicU64::new(0),
        clipboard_rescan_seq: AtomicU64::new(0),
        clipboard_push_seq: AtomicU64::new(0),
        last_seen_clip_seq: AtomicU32::new(
            crate::clipboard::clipboard_sequence_number().unwrap_or(0),
        ),
        yuv444_decode_supported: AtomicBool::new(yuv444_decode_supported),
        p010_decode_supported: AtomicBool::new(p010_decode_supported),
    });
    let host_dead = Arc::new(AtomicBool::new(false));
    let handle = crate::linux::viewer::launch_native_viewer(
        crate::linux::viewer::LinuxNativeViewerLaunch {
            title: format!("MobiHop 远程桌面 · {}", remote_addr.ip()),
            codec,
            width,
            height,
            ctrl_tx: channel.ctrl_tx.clone(),
            stop,
            host_dead,
            metrics: metrics.clone(),
            pixel_format: welcome_fmt.to_string(),
            color_space: welcome_color.to_string(),
            hdr_active: welcome_hdr,
            host_opus_audio,
            yuv444_decode_supported,
            p010_decode_supported,
        },
    )?;
    let _ = stats;
    Ok((Arc::new(handle), metrics))
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
#[allow(clippy::too_many_arguments)]
fn try_start_native_viewer(
    _remote_addr: SocketAddr,
    _codec: crate::video::VideoCodec,
    _width: u32,
    _height: u32,
    _permissions: &[String],
    _channel: &PeerChannel,
    _stop: Arc<AtomicBool>,
    _stats: Arc<ViewerStats>,
    _initial_preset: Option<&'static str>,
    _welcome_fmt: &str,
    _welcome_color: &str,
    _welcome_hdr: bool,
    _host_opus_audio: bool,
) -> Result<(), String> {
    Err("unsupported_platform_non_windows".into())
}

/// 原生面板下载/截图与远端文件剪贴板的本地落盘目录：
/// Windows 优先 `%USERPROFILE%\Downloads\MobiHop`，macOS/Linux 优先 `$HOME/Downloads/MobiHop`。
#[cfg_attr(
    not(any(windows, target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) fn download_dir() -> Option<std::path::PathBuf> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return Some(
                std::path::PathBuf::from(home)
                    .join("Downloads")
                    .join("MobiHop"),
            );
        }
        Some(std::env::temp_dir().join("MobiHop").join("Downloads"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let lower = profile.to_string_lossy().to_ascii_lowercase();
            if !lower.contains("systemprofile") {
                return Some(
                    std::path::PathBuf::from(profile)
                        .join("Downloads")
                        .join("MobiHop"),
                );
            }
        }
        // 服务账户 / 无用户环境时不再回退全体用户可写的 Public\Downloads（本地低权用户可预置
        // Junction/Reparse Point 诱发 High Integrity 任意文件写入），改落当前用户私有临时目录。
        let base = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        Some(base.join("MobiHop").join("Downloads"))
    }
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
struct NativeDownload {
    name: String,
    next_offset: u64,
    total_bytes: u64,
}

/// P0-A1：原生查看器本地发起的共享目录下载状态（仅接受菜单已请求的 transfer_id）。
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
struct NativeSharedDownload {
    rel_path: String,
    name: String,
    expected_total: u64,
    next_offset: u64,
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
struct NativeClipPullFile {
    rel_path: String,
    file: std::fs::File,
    expected: u64,
    next_offset: u64,
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
struct NativeClipPullImage {
    width: u32,
    height: u32,
    mime: String,
    total: u64,
    data: Vec<u8>,
    done: bool,
}

/// Phase 3：原生查看器按需拉取远端剪贴板文件/图片的会话内状态。
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
struct NativeClipPull {
    offer: crate::clipboard_offer::ClipboardOffer,
    want_files: bool,
    want_image: bool,
    root: std::path::PathBuf,
    files: std::collections::HashMap<String, NativeClipPullFile>,
    completed: std::collections::HashSet<String>,
    image: Option<NativeClipPullImage>,
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
impl NativeClipPull {
    fn new(
        offer: crate::clipboard_offer::ClipboardOffer,
        want_files: bool,
        want_image: bool,
    ) -> Result<Self, String> {
        let tag = crate::clipboard_offer::sha256_hex(offer.offer_id.as_bytes());
        let root = std::env::temp_dir()
            .join("MobiHop")
            .join("RemoteClipboard")
            .join(format!(
                "{}-{}-{}",
                &tag[..12],
                std::process::id(),
                crate::session::now_epoch_ms()
            ));
        std::fs::create_dir_all(&root).map_err(|e| format!("create clipboard pull dir: {e}"))?;
        for e in offer.files.iter().filter(|e| e.is_dir) {
            let p = root.join(e.rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
            std::fs::create_dir_all(&p).map_err(|e| format!("create clipboard dir: {e}"))?;
        }
        Ok(Self {
            offer,
            want_files,
            want_image,
            root,
            files: std::collections::HashMap::new(),
            completed: std::collections::HashSet::new(),
            image: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_file_chunk(
        &mut self,
        offer_id: &str,
        entry_id: &str,
        rel_path: &str,
        offset: u64,
        total_bytes: u64,
        bytes: &[u8],
        eof: bool,
        sha256: Option<&str>,
    ) -> Result<(), String> {
        if offer_id != self.offer.offer_id {
            return Err("clipboard chunk offer_id mismatch".into());
        }
        let entry = self
            .offer
            .files
            .iter()
            .find(|e| e.entry_id == entry_id && !e.is_dir && e.rel_path == rel_path)
            .ok_or_else(|| "clipboard chunk does not match offer entry".to_string())?;
        if total_bytes != entry.size {
            return Err("clipboard chunk total size mismatch".into());
        }
        use sha2::Digest;
        use std::io::{Seek, SeekFrom, Write};
        let file = match self.files.get_mut(entry_id) {
            Some(f) => {
                if f.next_offset != offset {
                    return Err("out-of-order clipboard file chunk".into());
                }
                f
            }
            None => {
                if offset != 0 {
                    return Err("first clipboard file chunk must start at zero".into());
                }
                let dest = self
                    .root
                    .join(entry.rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("create clipboard parent dir: {e}"))?;
                }
                let mut f = std::fs::File::create(&dest)
                    .map_err(|e| format!("create clipboard file: {e}"))?;
                let _ = f.seek(SeekFrom::Start(0));
                self.files.insert(
                    entry_id.to_string(),
                    NativeClipPullFile {
                        rel_path: rel_path.to_string(),
                        file: f,
                        expected: entry.size,
                        next_offset: 0,
                    },
                );
                self.files.get_mut(entry_id).unwrap()
            }
        };
        let next = file
            .next_offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| "clipboard offset overflow".to_string())?;
        if next > file.expected {
            return Err("clipboard chunk exceeds declared size".into());
        }
        file.file
            .write_all(bytes)
            .map_err(|e| format!("write clipboard file: {e}"))?;
        file.next_offset = next;
        if eof {
            if next != file.expected {
                return Err("clipboard file incomplete at eof".into());
            }
            file.file
                .flush()
                .map_err(|e| format!("flush clipboard file: {e}"))?;
            let dest = self
                .root
                .join(file.rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
            {
                let mut f = std::fs::File::open(&dest)
                    .map_err(|e| format!("open clipboard file for hash: {e}"))?;
                let mut hasher = sha2::Sha256::new();
                let mut hbuf = [0u8; 48 * 1024];
                loop {
                    let n = std::io::Read::read(&mut f, &mut hbuf)
                        .map_err(|e| format!("hash clipboard file: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    use sha2::Digest;
                    hasher.update(&hbuf[..n]);
                }
                let expected = sha256
                    .ok_or_else(|| "clipboard file missing sha256 at eof".to_string())
                    .and_then(crate::clipboard_offer::parse_sha256_hex)?;
                let got: String = hasher
                    .finalize()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                if got != expected {
                    return Err("clipboard file checksum mismatch".into());
                }
            }
            self.completed.insert(entry_id.to_string());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_image_chunk(
        &mut self,
        offer_id: &str,
        offset: u64,
        total_bytes: u64,
        width: u32,
        height: u32,
        mime: &str,
        bytes: &[u8],
        eof: bool,
        sha256: Option<&str>,
    ) -> Result<(), String> {
        if offer_id != self.offer.offer_id {
            return Err("clipboard image offer_id mismatch".into());
        }
        let meta = self
            .offer
            .image
            .as_ref()
            .ok_or_else(|| "clipboard offer has no image".to_string())?;
        if !self.want_image
            || meta.width != width
            || meta.height != height
            || meta.size != total_bytes
            || meta.mime != mime
        {
            return Err("clipboard image metadata mismatch".into());
        }
        let img = self.image.get_or_insert_with(|| NativeClipPullImage {
            width,
            height,
            mime: mime.to_string(),
            total: total_bytes,
            data: Vec::new(),
            done: false,
        });
        if offset != img.data.len() as u64 {
            return Err("out-of-order clipboard image chunk".into());
        }
        if img.data.len() + bytes.len() > img.total as usize
            || img.data.len() + bytes.len() > meta.size as usize
            || img.data.len() + bytes.len() > crate::clipboard_offer::MAX_CLIPBOARD_IMAGE_BYTES
        {
            return Err("clipboard image exceeds declared size".into());
        }
        img.data.extend_from_slice(bytes);
        if eof {
            if img.data.len() as u64 != meta.size {
                return Err("clipboard image incomplete at eof".into());
            }
            let expected = sha256
                .ok_or_else(|| "clipboard image missing sha256 at eof".to_string())
                .and_then(crate::clipboard_offer::parse_sha256_hex)?;
            if crate::clipboard_offer::sha256_hex(&img.data) != expected {
                return Err("clipboard image checksum mismatch".into());
            }
            img.done = true;
        }
        Ok(())
    }

    fn is_complete(&self, want_files: bool, want_image: bool) -> bool {
        let files_ok = !want_files
            || self
                .offer
                .files
                .iter()
                .filter(|e| !e.is_dir)
                .all(|e| self.completed.contains(&e.entry_id));
        let image_ok = !want_image || self.image.as_ref().is_some_and(|i| i.done);
        (want_files || want_image) && files_ok && image_ok
    }

    fn finalize_to_clipboard(&self, want_files: bool, want_image: bool) -> Result<(), String> {
        if want_files && !self.offer.files.is_empty() {
            let mut roots: Vec<std::path::PathBuf> = Vec::new();
            for e in &self.offer.files {
                let top = e.rel_path.split('/').next().unwrap_or_default();
                if top.is_empty() {
                    continue;
                }
                let p = self.root.join(top);
                if !roots.contains(&p) {
                    roots.push(p);
                }
            }
            roots.truncate(crate::clipboard::MAX_CLIPBOARD_FILES);
            if roots.is_empty() {
                return Err("no clipboard files downloaded".into());
            }
            return crate::clipboard::write_system_files(&roots);
        }
        if want_image {
            if let Some(img) = self.image.as_ref().filter(|i| i.done) {
                let data = crate::clipboard_offer::ClipboardImageData {
                    mime: img.mime.clone(),
                    width: img.width,
                    height: img.height,
                    data: img.data.clone(),
                };
                return crate::clipboard::write_system_image(&data);
            }
        }
        Ok(())
    }
}

/// Phase 3：自动热预传上限（默认 2 MiB，与 `EAGER_CLIPBOARD_MAX_BYTES` 一致）。
/// >2 MiB 文件在 Windows + BLK2 下走延迟渲染虚拟文件剪贴板，零预传、按需拉取。
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn clipboard_auto_pull_limit_bytes() -> u64 {
    std::env::var("MRD_CLIP_AUTO_PULL_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|mb| mb.clamp(0, 2048) * 1024 * 1024)
        .unwrap_or(crate::clipboard_offer::EAGER_CLIPBOARD_MAX_BYTES)
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
type ClipOfferAckSlot = Arc<Mutex<Option<(String, tokio::sync::oneshot::Sender<bool>)>>>;

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
type ClipUploadAckSlot = Arc<
    Mutex<
        Option<(
            String,
            String,
            tokio::sync::oneshot::Sender<Result<(), String>>,
        )>,
    >,
>;

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
#[derive(Default)]
struct ClipUploadTracker {
    gen: u64,
    in_flight_offer_id: Option<String>,
    uploaded_offer_id: Option<String>,
    waiters: Vec<tokio::sync::oneshot::Sender<Result<(), String>>>,
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn invalidate_clip_upload_tracker(
    tracker: &Arc<Mutex<ClipUploadTracker>>,
    active_gen: &Arc<AtomicU64>,
    metrics: &crate::native_viewer_shared::NativeViewerMetrics,
    reason: &str,
) {
    metrics
        .local_clipboard_ready
        .store(false, Ordering::Release);
    let waiters = {
        let mut guard = tracker.lock().unwrap();
        guard.gen = guard.gen.wrapping_add(1);
        active_gen.store(guard.gen, Ordering::Release);
        guard.in_flight_offer_id = None;
        guard.uploaded_offer_id = None;
        std::mem::take(&mut guard.waiters)
    };
    for tx in waiters {
        let _ = tx.send(Err(reason.to_string()));
    }
}

/// 判断路径是否位于本进程拉取远端剪贴板时生成的暂存目录（`<temp>/MobiHop/RemoteClipboard`），
/// 防止窗口重新获焦（`WM_ACTIVATE`）时把刚从 Host 拉回的文件又反向回传覆盖 Host 剪贴板。
#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn is_remote_clipboard_staging_path(path: &std::path::Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    {
        norm.to_ascii_lowercase()
            .contains("/mobihop/remoteclipboard/")
            || norm
                .to_ascii_lowercase()
                .ends_with("/mobihop/remoteclipboard")
    }
    #[cfg(not(windows))]
    {
        norm.contains("/MobiHop/RemoteClipboard/") || norm.ends_with("/MobiHop/RemoteClipboard")
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn is_all_remote_staging(paths: &[std::path::PathBuf]) -> bool {
    !paths.is_empty() && paths.iter().all(|p| is_remote_clipboard_staging_path(p))
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn start_or_join_clip_upload(
    bulk_tx: tokio::sync::mpsc::Sender<crate::transport::BulkMsg>,
    stop: Arc<AtomicBool>,
    metrics: Arc<crate::native_viewer_shared::NativeViewerMetrics>,
    local: Arc<crate::clipboard_offer::LocalClipboardOffer>,
    ack_slot: ClipUploadAckSlot,
    tracker: Arc<Mutex<ClipUploadTracker>>,
    active_gen: Arc<AtomicU64>,
    waiter: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    auto_sync: bool,
) {
    let oid = local.offer.offer_id.clone();
    let my_gen = {
        let mut guard = tracker.lock().unwrap();
        if guard.uploaded_offer_id.as_deref() == Some(oid.as_str()) {
            metrics.local_clipboard_ready.store(true, Ordering::Release);
            if let Some(tx) = waiter {
                let _ = tx.send(Ok(()));
            }
            return;
        }
        if guard.in_flight_offer_id.as_deref() == Some(oid.as_str()) {
            if let Some(tx) = waiter {
                guard.waiters.push(tx);
            }
            return;
        }
        guard.gen = guard.gen.wrapping_add(1);
        let gen = guard.gen;
        active_gen.store(gen, Ordering::Release);
        guard.in_flight_offer_id = Some(oid.clone());
        guard.uploaded_offer_id = None;
        let stale = std::mem::take(&mut guard.waiters);
        for tx in stale {
            let _ = tx.send(Err("superseded by newer clipboard offer".into()));
        }
        if let Some(tx) = waiter {
            guard.waiters.push(tx);
        }
        metrics
            .local_clipboard_ready
            .store(false, Ordering::Release);
        gen
    };

    *metrics.action_hint.lock().unwrap() = if auto_sync {
        "正在自动同步剪贴板到远端…".into()
    } else {
        "正在上传剪贴板内容到远端…".into()
    };

    tokio::spawn(async move {
        let res = upload_local_clipboard_offer(
            bulk_tx,
            stop,
            metrics.clone(),
            local,
            ack_slot,
            active_gen.clone(),
            my_gen,
            auto_sync,
        )
        .await;
        let waiters = {
            let mut guard = tracker.lock().unwrap();
            if guard.gen != my_gen {
                return;
            }
            guard.in_flight_offer_id = None;
            if res.is_ok() {
                guard.uploaded_offer_id = Some(oid);
                metrics.local_clipboard_ready.store(true, Ordering::Release);
            } else {
                metrics
                    .local_clipboard_ready
                    .store(false, Ordering::Release);
            }
            std::mem::take(&mut guard.waiters)
        };
        match &res {
            Ok(()) => {
                *metrics.action_hint.lock().unwrap() = if auto_sync {
                    "已同步剪贴板到远端（可直接 Ctrl+V 或右键粘贴）".into()
                } else {
                    "已上传剪贴板内容到远端（可直接 Ctrl+V 或右键粘贴）".into()
                };
            }
            Err(e) => {
                crate::log_diag(&format!("[rd-clip-upload] error: {e}"));
                if e != "superseded" && e != "stopped" {
                    *metrics.action_hint.lock().unwrap() = format!("剪贴板同步到远端失败：{e}");
                }
            }
        }
        for tx in waiters {
            let _ = tx.send(res.clone());
        }
    });
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
async fn upload_local_clipboard_offer(
    bulk_tx: tokio::sync::mpsc::Sender<crate::transport::BulkMsg>,
    stop: Arc<AtomicBool>,
    metrics: Arc<crate::native_viewer_shared::NativeViewerMetrics>,
    local: Arc<crate::clipboard_offer::LocalClipboardOffer>,
    ack_slot: ClipUploadAckSlot,
    active_gen: Arc<AtomicU64>,
    my_gen: u64,
    auto_sync: bool,
) -> Result<(), String> {
    use sha2::Digest;
    use std::io::Read as _;
    let check_cancelled = || -> Result<(), String> {
        if stop.load(Ordering::Relaxed) {
            return Err("stopped".into());
        }
        if active_gen.load(Ordering::Acquire) != my_gen {
            return Err("superseded".into());
        }
        Ok(())
    };
    let offer = &local.offer;
    check_cancelled()?;
    crate::log_diag(&format!(
        "[rd-clip-upload] start id={} auto={} files={} image={} total={}",
        offer.offer_id,
        auto_sync,
        offer.file_count(),
        offer.image.is_some(),
        offer.total_bytes
    ));
    // 经由专用低优先级 bulk_tx 顺序发送 ClipboardOffer + 64 KiB 裸二进制分块，
    // 确保严格 FIFO 且绝不堵塞交互控制流。
    bulk_tx
        .send(crate::transport::BulkMsg::Control(
            ControlMsg::ClipboardOffer {
                offer: offer.clone(),
            },
        ))
        .await
        .map_err(|_| "bulk channel closed".to_string())?;

    let files: Vec<&crate::clipboard_offer::ClipboardFileEntry> =
        offer.files.iter().filter(|e| !e.is_dir).collect();
    if files.is_empty() {
        if offer.files.iter().any(|e| e.is_dir) {
            let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
            let tid = format!("dirs-{}", offer.offer_id);
            *ack_slot.lock().unwrap() = Some((offer.offer_id.clone(), tid, ack_tx));
            if let Err(e) = bulk_tx
                .send(crate::transport::BulkMsg::Control(
                    ControlMsg::ClipboardStageDirs {
                        offer_id: offer.offer_id.clone(),
                    },
                ))
                .await
            {
                *ack_slot.lock().unwrap() = None;
                return Err(format!("bulk channel closed: {e}"));
            }
            match tokio::time::timeout(Duration::from_secs(60), ack_rx).await {
                Ok(Ok(Ok(()))) => {
                    crate::log_diag(&format!("[rd-clip-upload] done dirs id={}", offer.offer_id));
                    return Ok(());
                }
                Ok(Ok(Err(e))) => return Err(e),
                Ok(Err(_)) => return Err("clipboard ack dropped".into()),
                Err(_) => {
                    *ack_slot.lock().unwrap() = None;
                    return Err("wait host clipboard stage timeout".into());
                }
            }
        }
        if let Some(image) = local.image_bytes() {
            let total = image.data.len() as u64;
            let sha = crate::clipboard_offer::sha256_hex(&image.data);
            let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
            *ack_slot.lock().unwrap() =
                Some((offer.offer_id.clone(), "clipboard-image".into(), ack_tx));
            let mut offset = 0usize;
            loop {
                if let Err(e) = check_cancelled() {
                    *ack_slot.lock().unwrap() = None;
                    return Err(e);
                }
                let end = (offset + crate::clipboard_offer::CLIPBOARD_BINARY_CHUNK_BYTES)
                    .min(image.data.len());
                let eof = end >= image.data.len();
                if bulk_tx
                    .send(crate::transport::BulkMsg::ImageChunk {
                        offer_id: offer.offer_id.clone(),
                        offset: offset as u64,
                        total_bytes: total,
                        width: image.width,
                        height: image.height,
                        mime: image.mime.clone(),
                        data: image.data[offset..end].to_vec(),
                        eof,
                        sha256: eof.then_some(sha.clone()),
                    })
                    .await
                    .is_err()
                {
                    *ack_slot.lock().unwrap() = None;
                    return Err("bulk channel closed".into());
                }
                offset = end;
                if eof {
                    break;
                }
            }
            match tokio::time::timeout(Duration::from_secs(60), ack_rx).await {
                Ok(Ok(Ok(()))) => {
                    crate::log_diag(&format!(
                        "[rd-clip-upload] done image id={}",
                        offer.offer_id
                    ));
                    return Ok(());
                }
                Ok(Ok(Err(e))) => return Err(e),
                Ok(Err(_)) => return Err("clipboard image ack dropped".into()),
                Err(_) => {
                    *ack_slot.lock().unwrap() = None;
                    return Err("wait host clipboard image ack timeout".into());
                }
            }
        }
        return Err("empty clipboard offer".into());
    }
    let last_idx = files.len().saturating_sub(1);
    let mut sent_total = 0u64;
    let total_all = offer.total_bytes.max(1);
    let mut last_progress_at = std::time::Instant::now();
    for (idx, entry) in files.iter().enumerate() {
        check_cancelled()?;
        let Some(path) = local.path_for(&entry.entry_id) else {
            continue;
        };
        let path_owned = path.to_path_buf();
        let total = entry.size;
        let tid = format!(
            "clipup-{}-{idx}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        if !auto_sync {
            *metrics.action_hint.lock().unwrap() =
                format!("正在上传剪贴板文件：{} …", entry.rel_path);
        }
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        *ack_slot.lock().unwrap() = Some((offer.offer_id.clone(), tid.clone(), ack_tx));
        if let Err(e) = bulk_tx
            .send(crate::transport::BulkMsg::Control(
                ControlMsg::ClipboardUploadBegin {
                    transfer_id: tid.clone(),
                    offer_id: offer.offer_id.clone(),
                    rel_path: entry.rel_path.clone(),
                    total_bytes: total,
                },
            ))
            .await
        {
            *ack_slot.lock().unwrap() = None;
            return Err(format!("bulk channel closed: {e}"));
        }
        let (rd_tx, mut rd_rx) = tokio::sync::mpsc::channel::<Result<(u64, Vec<u8>), String>>(16);
        let (sha_tx, sha_rx) = tokio::sync::oneshot::channel::<String>();
        let stop_rd = stop.clone();
        let gen_rd = active_gen.clone();
        let reader_handle = tokio::task::spawn_blocking(move || {
            let mut file = match std::fs::File::open(&path_owned) {
                Ok(f) => f,
                Err(e) => {
                    let _ = rd_tx.blocking_send(Err(format!("open clipboard source: {e}")));
                    return;
                }
            };
            let mut hasher = sha2::Sha256::new();
            let mut pos = 0u64;
            let mut buf = vec![0u8; crate::clipboard_offer::CLIPBOARD_BINARY_CHUNK_BYTES];
            loop {
                if stop_rd.load(Ordering::Relaxed) || gen_rd.load(Ordering::Acquire) != my_gen {
                    return;
                }
                let n = match file.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = rd_tx.blocking_send(Err(format!("read clipboard source: {e}")));
                        return;
                    }
                };
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                if rd_tx.blocking_send(Ok((pos, buf[..n].to_vec()))).is_err() {
                    return;
                }
                pos += n as u64;
            }
            let sha: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let _ = sha_tx.send(sha);
        });
        let mut pos = 0u64;
        while let Some(item) = rd_rx.recv().await {
            if let Err(e) = check_cancelled() {
                *ack_slot.lock().unwrap() = None;
                drop(rd_rx);
                let _ = reader_handle.await;
                return Err(e);
            }
            let (off, data) = match item {
                Ok(v) => v,
                Err(e) => {
                    *ack_slot.lock().unwrap() = None;
                    return Err(e);
                }
            };
            let n = data.len() as u64;
            if bulk_tx
                .send(crate::transport::BulkMsg::UploadChunk {
                    transfer_id: tid.clone(),
                    offset: off,
                    data,
                })
                .await
                .is_err()
            {
                *ack_slot.lock().unwrap() = None;
                drop(rd_rx);
                let _ = reader_handle.await;
                return Err("bulk channel closed".into());
            }
            pos = off + n;
            sent_total = sent_total.saturating_add(n);
            if last_progress_at.elapsed() >= Duration::from_millis(500) {
                last_progress_at = std::time::Instant::now();
                *metrics.action_hint.lock().unwrap() = format!(
                    "正在发送剪贴板到远端：{:.1} / {:.1} MB…",
                    sent_total as f64 / (1024.0 * 1024.0),
                    total_all as f64 / (1024.0 * 1024.0)
                );
            }
        }
        let _ = reader_handle.await;
        if pos != total {
            let _ = bulk_tx
                .send(crate::transport::BulkMsg::Control(
                    ControlMsg::ClipboardUploadFinish {
                        transfer_id: tid,
                        sha256: None,
                        clipboard_last: false,
                    },
                ))
                .await;
            *ack_slot.lock().unwrap() = None;
            return Err("clipboard source changed during upload".into());
        }
        let sha = sha_rx.await.ok();
        if let Err(e) = bulk_tx
            .send(crate::transport::BulkMsg::Control(
                ControlMsg::ClipboardUploadFinish {
                    transfer_id: tid,
                    sha256: sha,
                    clipboard_last: idx == last_idx,
                },
            ))
            .await
        {
            *ack_slot.lock().unwrap() = None;
            return Err(format!("bulk channel closed: {e}"));
        }
        match tokio::time::timeout(Duration::from_secs(60), ack_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Err(_)) => return Err("clipboard ack dropped".into()),
            Err(_) => {
                *ack_slot.lock().unwrap() = None;
                return Err("wait host clipboard ack timeout".into());
            }
        }
    }
    crate::log_diag(&format!(
        "[rd-clip-upload] done id={} files={}",
        offer.offer_id,
        files.len()
    ));
    Ok(())
}

/// 判断路径是否符号链接 / Windows Reparse Point（含目录联接）。
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn path_is_link(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// 以阻塞方式把一块下载数据写入 `<name>.part`，EOF 时校验总长度与 SHA-256 后原子重命名。
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn native_download_chunk(
    dir: std::path::PathBuf,
    name: &str,
    offset: u64,
    bytes: Vec<u8>,
    eof: bool,
    total_bytes: u64,
    expected_sha: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    use sha2::Digest as _;
    use std::io::{Read, Seek, SeekFrom, Write};
    std::fs::create_dir_all(&dir).map_err(|e| format!("create download dir failed: {e}"))?;
    // 在 canonicalize 之前逐级检查符号链接/重解析点，防止链接绕过根目录校验。
    let mut probe = dir.clone();
    loop {
        if path_is_link(&probe) {
            return Err("download dir is a symlink/reparse point".into());
        }
        match probe.parent() {
            Some(p) if p != probe => probe = p.to_path_buf(),
            _ => break,
        }
    }
    let root = std::fs::canonicalize(&dir).map_err(|e| format!("canonicalize dir failed: {e}"))?;
    let safe_name = crate::file_transfer::sanitize_filename(name)?;
    let final_path = root.join(&safe_name);
    if final_path.parent() != Some(root.as_path()) {
        return Err("resolved path escapes download dir".into());
    }
    if path_is_link(&final_path) {
        return Err("target file is a symlink/reparse point".into());
    }
    let part_path = root.join(format!("{safe_name}.part"));
    if path_is_link(&part_path) {
        return Err("part file is a symlink/reparse point".into());
    }
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(offset == 0)
            .open(&part_path)
            .map_err(|e| format!("open part file failed: {e}"))?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek part failed: {e}"))?;
        f.write_all(&bytes)
            .map_err(|e| format!("write part failed: {e}"))?;
        f.flush().map_err(|e| format!("flush part failed: {e}"))?;
    }
    let on_disk = std::fs::metadata(&part_path)
        .map_err(|e| format!("stat part failed: {e}"))?
        .len();
    if !eof {
        if on_disk > total_bytes {
            let _ = std::fs::remove_file(&part_path);
            return Err("download exceeds declared total size".into());
        }
        return Ok(None);
    }
    if on_disk != total_bytes {
        let _ = std::fs::remove_file(&part_path);
        return Err(format!(
            "incomplete download: got {on_disk} of {total_bytes} bytes"
        ));
    }
    let mut f = crate::file_transfer::open_read_nofollow(&part_path).map_err(|e| e.to_string())?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    drop(f);
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expected_sha = crate::clipboard_offer::parse_sha256_hex(expected_sha).map_err(|_| {
        let _ = std::fs::remove_file(&part_path);
        "sha256 missing or malformed".to_string()
    })?;
    if !expected_sha.eq_ignore_ascii_case(&actual) {
        let _ = std::fs::remove_file(&part_path);
        return Err("sha256 mismatch".into());
    }
    std::fs::rename(&part_path, &final_path).map_err(|e| format!("finalize failed: {e}"))?;
    Ok(Some(final_path))
}

/// 共享目录下载专用的 .part 文件名（按 transfer_id 隔离，避免并发下载同名文件互覆盖）。
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn native_shared_part_path(
    root: &std::path::Path,
    tid: &str,
    safe_name: &str,
) -> std::path::PathBuf {
    let tag: String = tid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    root.join(format!("{safe_name}.{tag}.part"))
}

/// 目标文件重名时追加 ` (n)` 序号，绝不覆盖用户已有文件。
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn unique_final_download_path(root: &std::path::Path, safe_name: &str) -> std::path::PathBuf {
    let candidate = root.join(safe_name);
    if !candidate.exists() && !path_is_link(&candidate) {
        return candidate;
    }
    let p = std::path::Path::new(safe_name);
    let stem = p
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("shared-file");
    let ext = p.extension().and_then(|s| s.to_str());
    for i in 1..10_000u32 {
        let name = match ext {
            Some(ext) => format!("{stem} ({i}).{ext}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = root.join(&name);
        if !candidate.exists() && !path_is_link(&candidate) {
            return candidate;
        }
    }
    root.join(format!("{stem}-{}.bin", std::process::id()))
}

/// P0-A1：共享目录分块真实落盘。每块按 offset 写入独立 `.part`，EOF 时强制校验总长度与
/// SHA-256（缺失/格式错误/不匹配一律 fail-closed 并删除 `.part`），成功后原子重命名。
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn native_shared_download_chunk(
    dir: std::path::PathBuf,
    tid: &str,
    name: &str,
    offset: u64,
    bytes: Vec<u8>,
    eof: bool,
    total_bytes: u64,
    expected_sha: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    use sha2::Digest as _;
    use std::io::{Read, Write};

    if total_bytes > crate::shared_dirs::MAX_SHARED_FILE_BYTES {
        return Err("shared file exceeds size limit".into());
    }
    if offset
        .checked_add(bytes.len() as u64)
        .is_none_or(|end| end > total_bytes)
    {
        return Err("shared chunk exceeds declared total size".into());
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("create download dir failed: {e}"))?;
    let mut probe = dir.clone();
    loop {
        if path_is_link(&probe) {
            return Err("download dir is a symlink/reparse point".into());
        }
        match probe.parent() {
            Some(p) if p != probe => probe = p.to_path_buf(),
            _ => break,
        }
    }
    let root = std::fs::canonicalize(&dir).map_err(|e| format!("canonicalize dir failed: {e}"))?;
    let safe_name = crate::file_transfer::sanitize_filename(name)?;
    let part_path = native_shared_part_path(&root, tid, &safe_name);
    if part_path.parent() != Some(root.as_path()) {
        return Err("resolved path escapes download dir".into());
    }
    if path_is_link(&part_path) {
        return Err("part file is a symlink/reparse point".into());
    }
    let result = (|| -> Result<Option<std::path::PathBuf>, String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true);
        if offset == 0 {
            opts.create(true).truncate(true);
        } else {
            opts.create(false);
        }
        let mut f = opts
            .open(&part_path)
            .map_err(|e| format!("open part file failed: {e}"))?;
        use std::io::{Seek, SeekFrom};
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek part failed: {e}"))?;
        f.write_all(&bytes)
            .map_err(|e| format!("write part failed: {e}"))?;
        f.flush().map_err(|e| format!("flush part failed: {e}"))?;
        drop(f);
        let on_disk = std::fs::metadata(&part_path)
            .map_err(|e| format!("stat part failed: {e}"))?
            .len();
        if !eof {
            if on_disk > total_bytes {
                return Err("shared download exceeds declared total size".into());
            }
            return Ok(None);
        }
        if on_disk != total_bytes {
            return Err(format!(
                "incomplete shared download: got {on_disk} of {total_bytes} bytes"
            ));
        }
        let expected_sha = crate::clipboard_offer::parse_sha256_hex(expected_sha)
            .map_err(|_| "sha256 missing or malformed".to_string())?;
        let mut f =
            crate::file_transfer::open_read_nofollow(&part_path).map_err(|e| e.to_string())?;
        let mut hasher = sha2::Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        drop(f);
        let actual: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if !expected_sha.eq_ignore_ascii_case(&actual) {
            return Err("sha256 mismatch".into());
        }
        let final_path = unique_final_download_path(&root, &safe_name);
        if final_path.parent() != Some(root.as_path()) {
            return Err("resolved final path escapes download dir".into());
        }
        std::fs::rename(&part_path, &final_path)
            .map_err(|e| format!("finalize shared download failed: {e}"))?;
        Ok(Some(final_path))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part_path);
    }
    result
}

/// Wave 5：把同步 Win32 剪贴板读取、路径指纹与文件元数据扫描统一放到 blocking 线程池。
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
async fn read_local_clipboard_snapshot() -> (
    Option<String>,
    Vec<std::path::PathBuf>,
    Option<crate::clipboard_offer::ClipboardImageData>,
    String,
) {
    tokio::task::spawn_blocking(|| {
        let text = crate::clipboard::read_system_text().ok();
        let paths = crate::clipboard::read_system_clipboard_paths().unwrap_or_default();
        let image = crate::clipboard::read_system_image().ok().flatten();
        let files = crate::clipboard::files_fingerprint(&paths);
        let img = image
            .as_ref()
            .map(|i| crate::clipboard_offer::sha256_hex(&i.data))
            .unwrap_or_default();
        (text, paths, image, format!("{files}|{img}"))
    })
    .await
    .unwrap_or_else(|e| {
        crate::log_diag(&format!("[rd-viewer] clipboard snapshot task failed: {e}"));
        (None, Vec::new(), None, String::new())
    })
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
async fn finalize_native_clip_pull(pull: NativeClipPull) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let want_files = pull.want_files;
        let want_image = pull.want_image;
        pull.finalize_to_clipboard(want_files, want_image)
    })
    .await
    .unwrap_or_else(|e| Err(format!("clipboard finalize task failed: {e}")))
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
async fn run_native_session(
    channel: PeerChannel,
    native: Arc<PlatformNativeHandle>,
    metrics: Arc<crate::native_viewer_shared::NativeViewerMetrics>,
    stop: Arc<AtomicBool>,
    stats: Arc<ViewerStats>,
) {
    let _active_session_guard = crate::enter_active_session();
    let _window_guard = BrowserGuard::enter(&stats);
    let ctrl_tx = channel.ctrl_tx;
    let bulk_tx = channel.bulk_tx;
    let mut ctrl_rx = channel.ctrl_rx;
    let mut bulk_rx = channel.bulk_rx;
    let bulk_proto_v2 = channel.bulk_proto_v2;
    let mut video_rx = channel.video_rx;
    let mut lost_rx = channel.lost_rx;
    #[cfg(windows)]
    let viewer_vclip = crate::win::virtual_clipboard::VirtualClipboardHost::start().ok();
    #[cfg(windows)]
    let (vclip_pull_tx, mut vclip_pull_rx) =
        tokio::sync::mpsc::unbounded_channel::<crate::win::virtual_clipboard::VirtualPullRequest>();
    #[cfg(windows)]
    let (vclip_cancel_tx, mut vclip_cancel_rx) = tokio::sync::mpsc::unbounded_channel::<
        crate::win::virtual_clipboard::VirtualCancelRequest,
    >();
    #[cfg(windows)]
    let mut virtual_streams: std::collections::HashMap<
        (String, String),
        (
            tokio::sync::mpsc::Sender<crate::win::virtual_clipboard::VirtualChunk>,
            Arc<AtomicBool>,
        ),
    > = std::collections::HashMap::new();
    let mut local_pull_cancels: std::collections::HashMap<(String, String), Arc<AtomicBool>> =
        std::collections::HashMap::new();
    let offer_ack_slot: ClipOfferAckSlot = Arc::new(Mutex::new(None));

    let mut audio_tx: Option<std::sync::mpsc::SyncSender<crate::audio::AudioPacket>> = None;
    let mut ping_seq = 1u64;
    let mut ping_tick = tokio::time::interval(Duration::from_secs(2));
    let mut stop_poll = tokio::time::interval(Duration::from_millis(100));
    let mut clip_poll = tokio::time::interval(Duration::from_millis(600));
    clip_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut clip_deduper = crate::clipboard::ClipboardDeduper::new();
    let mut image_clip_deduper = crate::clipboard::ImageClipboardDeduper::new();
    let mut last_paste_seq = 0u64;
    let mut last_rescan_seq = 0u64;
    let mut last_push_seq = 0u64;
    let mut last_remote_pulled_fp: Option<String> = None;
    let mut pull_bytes_received = 0u64;
    let mut pull_total_bytes = 0u64;
    let mut last_pull_progress_at = std::time::Instant::now();
    let clip_upload_tracker: Arc<Mutex<ClipUploadTracker>> =
        Arc::new(Mutex::new(ClipUploadTracker::default()));
    let clip_upload_gen: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let pending_clip_upload_ack: ClipUploadAckSlot = Arc::new(Mutex::new(None));
    let (initial_text, initial_paths, initial_image, initial_fp) =
        read_local_clipboard_snapshot().await;
    if let Some(initial) = initial_text {
        if !initial.is_empty() {
            let _ = clip_deduper.check_and_mark(&initial);
        }
    }
    if let Some(img) = &initial_image {
        let _ = image_clip_deduper.check_and_mark(&img.data);
    }
    let mut last_clip_fp: Option<String> = Some(initial_fp);
    // 建连前已复制好的文件/文件夹/图片：若非远端暂存路径，构建清单留待 Ctrl+V / 主动推送时上传，
    // 避免初始指纹基线将其永久吞掉（也不在建连瞬间覆盖远端旧剪贴板）。
    if metrics.allow_control.load(Ordering::Relaxed)
        && !is_all_remote_staging(&initial_paths)
        && (!initial_paths.is_empty() || initial_image.is_some())
    {
        let offer_id = format!(
            "viewer-clip-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        if let Ok(Ok(local)) = tokio::task::spawn_blocking(move || {
            crate::clipboard_offer::build_local_offer(offer_id, &initial_paths, initial_image)
        })
        .await
        {
            metrics
                .local_clipboard_ready
                .store(false, Ordering::Release);
            *metrics.local_clipboard_offer.lock().unwrap() = Some(Arc::new(local));
        }
    }
    // 原生查看器建连后默认自动开启远端音频下行（与浏览器查看器一致，修复原生无声）。
    let _ = ctrl_tx.try_send(ControlMsg::AudioControl {
        enabled: true,
        mute_host: false,
    });
    let mut last_delivered_id: Option<u32> = None;
    let mut awaiting_keyframe = true;
    let started = tokio::time::Instant::now();
    let mut last_pong = started;
    // P0-1：仅接收本地原生查看器主动发起的下载任务，逐块校验 offset/total/sha256 后原子落盘。
    let mut active_downloads: std::collections::HashMap<String, NativeDownload> =
        std::collections::HashMap::new();
    // P0-A1：共享目录下载同样仅接受原生 D2D 菜单已发起的请求，按 transfer_id 归属校验。
    let mut active_shared_downloads: std::collections::HashMap<String, NativeSharedDownload> =
        std::collections::HashMap::new();
    let mut clip_pull: Option<NativeClipPull> = None;
    let mut last_pull_seq = 0u64;
    let mut suppress_local_clip_offer_once = false;
    let mut logged_first_cursor = false;
    let session_exit_reason;

    loop {
        if stop.load(Ordering::Relaxed) {
            session_exit_reason = "stop_flag";
            break;
        }
        {
            let mut reqs = metrics.download_requests.lock().unwrap();
            for (tid, name) in reqs.drain(..) {
                if active_downloads.len() >= 4 || active_downloads.contains_key(&tid) {
                    continue;
                }
                if let Ok(safe_name) = crate::file_transfer::sanitize_filename(&name) {
                    active_downloads.insert(
                        tid,
                        NativeDownload {
                            name: safe_name,
                            next_offset: 0,
                            total_bytes: 0,
                        },
                    );
                }
            }
        }
        {
            let mut reqs = metrics.shared_dir_download_requests.lock().unwrap();
            for (tid, rel_path) in reqs.drain(..) {
                if active_shared_downloads.len() >= 4 || active_shared_downloads.contains_key(&tid)
                {
                    continue;
                }
                // 只允许列表里真实存在、当前仍是文件的条目，并记录其声明大小用于逐块校验。
                let expected_total = {
                    let dirs = metrics.shared_dirs.lock().unwrap();
                    dirs.iter()
                        .flat_map(|d| d.entries.iter())
                        .find(|e| !e.is_dir && e.rel_path == rel_path)
                        .map(|e| e.size)
                };
                let Some(expected_total) = expected_total else {
                    continue;
                };
                if expected_total > crate::shared_dirs::MAX_SHARED_FILE_BYTES {
                    continue;
                }
                let base = rel_path.rsplit('/').next().unwrap_or(&rel_path);
                if let Ok(safe_name) = crate::file_transfer::sanitize_filename(base) {
                    active_shared_downloads.insert(
                        tid,
                        NativeSharedDownload {
                            rel_path,
                            name: safe_name,
                            expected_total,
                            next_offset: 0,
                        },
                    );
                }
            }
        }
        tokio::select! {
            _ = stop_poll.tick() => {
                if stop.load(Ordering::Relaxed) {
                    session_exit_reason = "stop_flag_poll";
                    break;
                }
                // 如果远端内容刚刚写入本机剪贴板，下一次轮询刷新基线（含 seq 与远端来源指纹），绝不回推清单。
                if suppress_local_clip_offer_once {
                    suppress_local_clip_offer_once = false;
                    if let Some(cur_s) = crate::clipboard::clipboard_sequence_number() {
                        metrics.last_seen_clip_seq.store(cur_s, Ordering::Release);
                    }
                    let (_, _paths, _image, fp) = read_local_clipboard_snapshot().await;
                    last_remote_pulled_fp = Some(fp.clone());
                    last_clip_fp = Some(fp);
                }
                let pull_seq = metrics.clipboard_pull_seq.load(Ordering::Acquire);
                if pull_seq != last_pull_seq {
                    last_pull_seq = pull_seq;
                    let offer = metrics.remote_clipboard_offer.lock().unwrap().clone();
                    if let Some(offer) = offer {
                        let want_files = !offer.files.is_empty();
                        let want_image = offer.image.is_some();
                        let has_only_dirs =
                            want_files && offer.files.iter().all(|e| e.is_dir) && !want_image;
                        let new_pull_offer = offer.clone();
                        let created = tokio::task::spawn_blocking(move || {
                            NativeClipPull::new(new_pull_offer, want_files, want_image)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("clipboard pull task failed: {e}")));
                        match created {
                            Ok(pull) if has_only_dirs => {
                                match finalize_native_clip_pull(pull).await {
                                    Ok(()) => {
                                        suppress_local_clip_offer_once = true;
                                        if let Some(cur_s) =
                                            crate::clipboard::clipboard_sequence_number()
                                        {
                                            metrics
                                                .last_seen_clip_seq
                                                .store(cur_s, Ordering::Release);
                                        }
                                        crate::log_diag(&format!(
                                            "[rd-clip-pull] done empty dirs id={}",
                                            offer.offer_id
                                        ));
                                        *metrics.action_hint.lock().unwrap() =
                                            "已同步远端空文件夹（可直接 Ctrl+V）".into();
                                    }
                                    Err(e) => {
                                        crate::log_diag(&format!(
                                            "[rd-clip-pull] write empty dirs failed: {e}"
                                        ));
                                        *metrics.action_hint.lock().unwrap() =
                                            format!("写入本机剪贴板失败：{e}");
                                    }
                                }
                            }
                            Ok(pull) => {
                                pull_bytes_received = 0;
                                pull_total_bytes = offer.total_bytes;
                                last_pull_progress_at = std::time::Instant::now();
                                crate::log_diag(&format!(
                                    "[rd-clip-pull] start id={} files={} image={} total={}",
                                    offer.offer_id,
                                    offer.file_count(),
                                    offer.image.is_some(),
                                    offer.total_bytes
                                ));
                                clip_pull = Some(pull);
                                let _ = ctrl_tx.try_send(ControlMsg::ClipboardPull {
                                    offer_id: offer.offer_id.clone(),
                                    want_files,
                                    want_image,
                                    entry_id: None,
                                });
                                *metrics.action_hint.lock().unwrap() =
                                    format!("正在拉取远端剪贴板（{} 项）…", offer.files.len());
                            }
                            Err(e) => {
                                *metrics.action_hint.lock().unwrap() =
                                    format!("拉取远端剪贴板失败：{e}");
                            }
                        }
                    }
                }
                let rescan_seq = metrics.clipboard_rescan_seq.load(Ordering::Acquire);
                let need_rescan = rescan_seq != last_rescan_seq;
                if need_rescan {
                    last_rescan_seq = rescan_seq;
                }
                let push_seq = metrics.clipboard_push_seq.load(Ordering::Acquire);
                let need_push = push_seq != last_push_seq;
                if need_push {
                    last_push_seq = push_seq;
                }
                let seq = metrics.clipboard_paste_seq.load(Ordering::Acquire);
                let need_paste = seq != last_paste_seq;
                if need_paste {
                    last_paste_seq = seq;
                }
                if (need_rescan || need_push || need_paste)
                    && metrics.allow_control.load(Ordering::Relaxed)
                {
                    if let Some(cur_s) = crate::clipboard::clipboard_sequence_number() {
                        metrics.last_seen_clip_seq.store(cur_s, Ordering::Release);
                    }
                    let (text, clip_paths, clip_image, fp) =
                        read_local_clipboard_snapshot().await;
                    let is_remote_echo = is_all_remote_staging(&clip_paths)
                        || (last_remote_pulled_fp.as_deref() == Some(fp.as_str())
                            && (!clip_paths.is_empty() || clip_image.is_some()));
                    if !is_remote_echo {
                        if let Some(text) = text {
                            if !text.is_empty() {
                                if let Ok(Some(sha256)) = clip_deduper.check_and_mark(&text) {
                                    let _ =
                                        ctrl_tx.try_send(ControlMsg::ClipboardSync { text, sha256 });
                                }
                            }
                        }
                    }
                    if is_remote_echo {
                        last_clip_fp = Some(fp);
                        *metrics.local_clipboard_offer.lock().unwrap() = None;
                        if need_push {
                            *metrics.action_hint.lock().unwrap() =
                                "当前剪贴板来自远端，未重复回传".into();
                        }
                    } else if last_clip_fp.as_deref() != Some(fp.as_str())
                        || (need_push && (!clip_paths.is_empty() || clip_image.is_some()))
                    {
                        last_clip_fp = Some(fp);
                        last_remote_pulled_fp = None;
                        if clip_paths.is_empty() && clip_image.is_none() {
                            *metrics.local_clipboard_offer.lock().unwrap() = None;
                            invalidate_clip_upload_tracker(
                                &clip_upload_tracker,
                                &clip_upload_gen,
                                &metrics,
                                "superseded",
                            );
                        } else {
                            if let Some(img) = &clip_image {
                                let _ = image_clip_deduper.check_and_mark(&img.data);
                            }
                            let offer_id = format!(
                                "viewer-clip-{}",
                                std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis())
                                    .unwrap_or(0)
                            );
                            let built = tokio::task::spawn_blocking(move || {
                                crate::clipboard_offer::build_local_offer(
                                    offer_id, &clip_paths, clip_image,
                                )
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("clipboard offer task failed: {e}")));
                            match built {
                                Ok(local) => {
                                    let offer = local.offer.clone();
                                    let local_arc = Arc::new(local);
                                    metrics.local_clipboard_ready.store(false, Ordering::Release);
                                    *metrics.local_clipboard_offer.lock().unwrap() =
                                        Some(local_arc.clone());
                                    let auto_limit = clipboard_auto_pull_limit_bytes();
                                    if need_push && !need_paste {
                                        start_or_join_clip_upload(
                                            bulk_tx.clone(),
                                            stop.clone(),
                                            metrics.clone(),
                                            local_arc,
                                            pending_clip_upload_ack.clone(),
                                            clip_upload_tracker.clone(),
                                            clip_upload_gen.clone(),
                                            None,
                                            false,
                                        );
                                    } else if !need_paste
                                        && auto_limit > 0
                                        && offer.total_bytes <= auto_limit
                                    {
                                        start_or_join_clip_upload(
                                            bulk_tx.clone(),
                                            stop.clone(),
                                            metrics.clone(),
                                            local_arc,
                                            pending_clip_upload_ack.clone(),
                                            clip_upload_tracker.clone(),
                                            clip_upload_gen.clone(),
                                            None,
                                            true,
                                        );
                                    } else if !need_paste {
                                        let tx_offer = ctrl_tx.clone();
                                        let is_v2 = bulk_proto_v2.load(Ordering::Acquire);
                                        if is_v2 {
                                            *metrics.action_hint.lock().unwrap() = format!(
                                                "正在准备远端文件清单（{:.1} MB）…",
                                                offer.total_bytes as f64 / (1024.0 * 1024.0)
                                            );
                                        }
                                        let _ = tx_offer
                                            .try_send(ControlMsg::ClipboardOffer { offer });
                                    }
                                }
                                Err(e) => {
                                    *metrics.action_hint.lock().unwrap() =
                                        format!("本机剪贴板清单构建失败：{e}");
                                }
                            }
                        }
                    }
                }
                if need_paste {
                    let local = metrics.local_clipboard_offer.lock().unwrap().clone();
                    let use_meta = metrics.clipboard_paste_meta.load(Ordering::Acquire);
                    let paste_mod = if use_meta { "MetaLeft" } else { "ControlLeft" };
                    let send_ctrl_v = move |tx: tokio::sync::mpsc::Sender<ControlMsg>| async move {
                        let _ = tx
                            .send(ControlMsg::Input {
                                events: vec![
                                    crate::input::InputEvent::Key {
                                        code: paste_mod.into(),
                                        down: true,
                                    },
                                    crate::input::InputEvent::Key {
                                        code: "KeyV".into(),
                                        down: true,
                                    },
                                    crate::input::InputEvent::Key {
                                        code: "KeyV".into(),
                                        down: false,
                                    },
                                    crate::input::InputEvent::Key {
                                        code: paste_mod.into(),
                                        down: false,
                                    },
                                ],
                            })
                            .await;
                    };
                    if let Some(local) = local {
                        let already_uploaded = clip_upload_tracker
                            .lock()
                            .unwrap()
                            .uploaded_offer_id
                            .as_deref()
                            == Some(local.offer.offer_id.as_str());
                        if already_uploaded {
                            let tx = ctrl_tx.clone();
                            tokio::spawn(async move {
                                send_ctrl_v(tx).await;
                            });
                        } else if bulk_proto_v2.load(Ordering::Acquire)
                            && !local.offer.files.is_empty()
                            && local.offer.total_bytes
                                > crate::clipboard_offer::EAGER_CLIPBOARD_MAX_BYTES
                        {
                            // 大文件走延迟渲染：先发清单并等 Host 注册虚拟剪贴板（~15ms），再补发 Ctrl+V。
                            let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
                            *offer_ack_slot.lock().unwrap() =
                                Some((local.offer.offer_id.clone(), ack_tx));
                            let _ = ctrl_tx.try_send(ControlMsg::ClipboardOffer {
                                offer: local.offer.clone(),
                            });
                            let tx = ctrl_tx.clone();
                            let tx_bulk = bulk_tx.clone();
                            let stop_up = stop.clone();
                            let m_up = metrics.clone();
                            let ack_up = pending_clip_upload_ack.clone();
                            let trk_up = clip_upload_tracker.clone();
                            let gen_up = clip_upload_gen.clone();
                            tokio::spawn(async move {
                                let vready = matches!(
                                    tokio::time::timeout(Duration::from_secs(2), ack_rx).await,
                                    Ok(Ok(true))
                                );
                                if vready {
                                    m_up.local_clipboard_ready.store(true, Ordering::Release);
                                    tokio::time::sleep(Duration::from_millis(30)).await;
                                    send_ctrl_v(tx).await;
                                } else {
                                    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                                    start_or_join_clip_upload(
                                        tx_bulk,
                                        stop_up,
                                        m_up,
                                        local,
                                        ack_up,
                                        trk_up,
                                        gen_up,
                                        Some(done_tx),
                                        false,
                                    );
                                    if let Ok(Ok(())) = done_rx.await {
                                        tokio::time::sleep(Duration::from_millis(30)).await;
                                        send_ctrl_v(tx).await;
                                    }
                                }
                            });
                        } else {
                            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                            start_or_join_clip_upload(
                                bulk_tx.clone(),
                                stop.clone(),
                                metrics.clone(),
                                local,
                                pending_clip_upload_ack.clone(),
                                clip_upload_tracker.clone(),
                                clip_upload_gen.clone(),
                                Some(done_tx),
                                false,
                            );
                            let tx = ctrl_tx.clone();
                            tokio::spawn(async move {
                                if let Ok(Ok(())) = done_rx.await {
                                    // 留出 30ms 给被控端文件管理器感知剪贴板更新。
                                    tokio::time::sleep(Duration::from_millis(30)).await;
                                    send_ctrl_v(tx).await;
                                }
                            });
                        }
                    } else {
                        let tx = ctrl_tx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            send_ctrl_v(tx).await;
                        });
                    }
                }
            }
            _ = clip_poll.tick() => {
                // P0-2 / P1-13：仅观看会话绝不自动外泄本机剪贴板文本与文件；具备控制权才同步。
                if metrics.allow_control.load(Ordering::Relaxed) {
                    let cur_s = crate::clipboard::clipboard_sequence_number();
                    if let Some(s) = cur_s {
                        let prev = metrics.last_seen_clip_seq.swap(s, Ordering::AcqRel);
                        if prev == s {
                            continue;
                        }
                    }
                    let (text, clip_paths, clip_image, fp) =
                        read_local_clipboard_snapshot().await;
                    let is_remote_echo = is_all_remote_staging(&clip_paths)
                        || (last_remote_pulled_fp.as_deref() == Some(fp.as_str())
                            && (!clip_paths.is_empty() || clip_image.is_some()));
                    if is_remote_echo {
                        last_clip_fp = Some(fp);
                        *metrics.local_clipboard_offer.lock().unwrap() = None;
                        continue;
                    }
                    if let Some(text) = text {
                        if !text.is_empty() {
                            if let Ok(Some(sha256)) = clip_deduper.check_and_mark(&text) {
                                let _ = ctrl_tx.try_send(ControlMsg::ClipboardSync { text, sha256 });
                            }
                        }
                    }
                    if last_clip_fp.as_deref() != Some(fp.as_str()) {
                        last_clip_fp = Some(fp);
                        last_remote_pulled_fp = None;
                        if clip_paths.is_empty() && clip_image.is_none() {
                            // 本机剪贴板不再包含文件/图片（如改为复制纯文本）：立即清空旧清单防误劫持 Ctrl+V。
                            *metrics.local_clipboard_offer.lock().unwrap() = None;
                            invalidate_clip_upload_tracker(
                                &clip_upload_tracker,
                                &clip_upload_gen,
                                &metrics,
                                "superseded",
                            );
                        } else {
                            if let Some(img) = &clip_image {
                                let _ = image_clip_deduper.check_and_mark(&img.data);
                            }
                            let offer_id = format!(
                                "viewer-clip-{}",
                                std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis())
                                    .unwrap_or(0)
                            );
                            let built = tokio::task::spawn_blocking(move || {
                                crate::clipboard_offer::build_local_offer(
                                    offer_id, &clip_paths, clip_image,
                                )
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("clipboard offer task failed: {e}")));
                            match built {
                                Ok(local) => {
                                    let offer = local.offer.clone();
                                    let local_arc = Arc::new(local);
                                    metrics.local_clipboard_ready.store(false, Ordering::Release);
                                    *metrics.local_clipboard_offer.lock().unwrap() =
                                        Some(local_arc.clone());
                                    let auto_limit = clipboard_auto_pull_limit_bytes();
                                    if auto_limit > 0 && offer.total_bytes <= auto_limit {
                                        // 与 Host→Viewer 对称：≤阈值时自动上传并写入被控端系统剪贴板，
                                        // 使右键粘贴与 Ctrl+V/Cmd+V 在 Windows/Linux/macOS 三端全部即刻可用。
                                        start_or_join_clip_upload(
                                            bulk_tx.clone(),
                                            stop.clone(),
                                            metrics.clone(),
                                            local_arc,
                                            pending_clip_upload_ack.clone(),
                                            clip_upload_tracker.clone(),
                                            clip_upload_gen.clone(),
                                            None,
                                            true,
                                        );
                                    } else {
                                        let is_v2 = bulk_proto_v2.load(Ordering::Acquire);
                                        let _ = ctrl_tx
                                            .try_send(ControlMsg::ClipboardOffer { offer });
                                        *metrics.action_hint.lock().unwrap() = if is_v2 {
                                            "本机文件清单已同步：在远端按 Ctrl+V 或右键粘贴".into()
                                        } else {
                                            "本机剪贴板已就绪（超过自动阈值）：在远端按 Ctrl+V 或点推送时上传"
                                                .into()
                                        };
                                    }
                                }
                                Err(e) => {
                                    *metrics.action_hint.lock().unwrap() =
                                        format!("本机剪贴板清单构建失败：{e}");
                                }
                            }
                        }
                    }
                }
            }
            v = video_rx.recv() => {
                let Some(frame) = v else {
                    session_exit_reason = "video_rx_closed";
                    break;
                };
                let stale = !frame.keyframe
                    && last_delivered_id.is_some_and(|last| {
                        let d = last.wrapping_sub(frame.frame_id);
                        d != 0 && d < 0x8000_0000
                    });
                if stale {
                    continue;
                }
                let mut gap_detected = false;
                if let Some(last) = last_delivered_id {
                    let d = frame.frame_id.wrapping_sub(last);
                    if d > 1 && d < 0x8000_0000 {
                        stats
                            .dropped_reassembly
                            .fetch_add(d as u64 - 1, Ordering::Relaxed);
                        gap_detected = true;
                    }
                }
                if last_delivered_id.is_none_or(|last| {
                    let d = frame.frame_id.wrapping_sub(last);
                    d != 0 && d < 0x8000_0000
                }) {
                    last_delivered_id = Some(frame.frame_id);
                }
                if gap_detected && !frame.keyframe {
                    // 参考链已断：阻断后续孤立 P 帧，避免 DXVA 静默错误隐藏造成残影。
                    awaiting_keyframe = true;
                    let _ = ctrl_tx.try_send(ControlMsg::RequestKeyframe);
                    continue;
                }
                if awaiting_keyframe {
                    if !frame.keyframe {
                        continue;
                    }
                    awaiting_keyframe = false;
                }
                stats.frames_received.fetch_add(1, Ordering::Relaxed);
                stats.bytes_received.fetch_add(frame.data.len() as u64, Ordering::Relaxed);
                native.push_frame(frame);
            }
            Some(req) = async {
                #[cfg(windows)]
                { vclip_pull_rx.recv().await }
                #[cfg(not(windows))]
                { std::future::pending::<Option<std::convert::Infallible>>().await }
            } => {
                #[cfg(windows)]
                {
                    let (bridge_tx, mut bridge_rx) =
                        tokio::sync::mpsc::channel::<crate::win::virtual_clipboard::VirtualChunk>(32);
                    let std_tx = req.chunk_tx;
                    let cancel_bridge = req.cancel.clone();
                    let _ = std::thread::Builder::new()
                        .name("mrd-vclip-bridge".into())
                        .spawn(move || {
                            while let Some(chunk) = bridge_rx.blocking_recv() {
                                if cancel_bridge.load(Ordering::Acquire) {
                                    break;
                                }
                                if std_tx.send(chunk).is_err() {
                                    break;
                                }
                            }
                        });
                    virtual_streams.insert(
                        (req.offer_id.clone(), req.entry_id.clone()),
                        (bridge_tx, req.cancel),
                    );
                    let _ = ctrl_tx.try_send(ControlMsg::ClipboardPull {
                        offer_id: req.offer_id,
                        want_files: true,
                        want_image: false,
                        entry_id: Some(req.entry_id),
                    });
                }
                #[cfg(not(windows))]
                {
                    match req {}
                }
            }
            Some(creq) = async {
                #[cfg(windows)]
                { vclip_cancel_rx.recv().await }
                #[cfg(not(windows))]
                { std::future::pending::<Option<std::convert::Infallible>>().await }
            } => {
                #[cfg(windows)]
                {
                    if let Some((_, c)) = virtual_streams.remove(&(creq.offer_id.clone(), creq.entry_id.clone())) {
                        c.store(true, Ordering::Release);
                    }
                    let _ = ctrl_tx.try_send(ControlMsg::ClipboardPullCancel {
                        offer_id: creq.offer_id,
                        entry_id: Some(creq.entry_id),
                    });
                }
                #[cfg(not(windows))]
                {
                    match creq {}
                }
            }
            b = bulk_rx.recv() => {
                if let Some(bmsg) = b {
                    match bmsg {
                        crate::transport::BulkMsg::FileChunk {
                            offer_id,
                            entry_id,
                            rel_path,
                            offset,
                            total_bytes,
                            data,
                            eof,
                            sha256,
                        } => {
                            #[cfg_attr(not(windows), allow(unused_mut))]
                            let mut handled_virtual = false;
                            #[cfg(windows)]
                            {
                                let key = (offer_id.clone(), entry_id.clone());
                                if let Some((tx, cancel)) = virtual_streams.get(&key).cloned() {
                                    handled_virtual = true;
                                    let send_res = if cancel.load(Ordering::Acquire) {
                                        Err(())
                                    } else {
                                        tx.send(crate::win::virtual_clipboard::VirtualChunk::Data {
                                            offset,
                                            bytes: data.clone(),
                                            eof,
                                            sha256: sha256.clone(),
                                        })
                                        .await
                                        .map_err(|_| ())
                                    };
                                    if send_res.is_err() {
                                        virtual_streams.remove(&key);
                                        let _ = ctrl_tx.try_send(ControlMsg::ClipboardPullCancel {
                                            offer_id: offer_id.clone(),
                                            entry_id: Some(entry_id.clone()),
                                        });
                                    } else if eof {
                                        virtual_streams.remove(&key);
                                    }
                                }
                            }
                            if !handled_virtual {
                                if clip_pull
                                    .as_ref()
                                    .is_some_and(|p| p.offer.offer_id != offer_id)
                                    || clip_pull.is_none()
                                {
                                    continue;
                                }
                                let chunk_len = data.len() as u64;
                                let pull_opt = clip_pull.take();
                                let step = tokio::task::spawn_blocking(move || {
                                    let Some(mut pull) = pull_opt else {
                                        return (
                                            None,
                                            Err("unexpected clipboard file chunk".to_string()),
                                        );
                                    };
                                    match pull.accept_file_chunk(
                                        &offer_id,
                                        &entry_id,
                                        &rel_path,
                                        offset,
                                        total_bytes,
                                        &data,
                                        eof,
                                        sha256.as_deref(),
                                    ) {
                                        Ok(()) => {
                                            let done =
                                                pull.is_complete(pull.want_files, pull.want_image);
                                            (Some(pull), Ok(done))
                                        }
                                        Err(e) => (None, Err(e)),
                                    }
                                })
                                .await
                                .unwrap_or_else(|e| {
                                    (
                                        None,
                                        Err(format!("clipboard file chunk task failed: {e}")),
                                    )
                                });
                                match step {
                                    (Some(pull), Ok(false)) => {
                                        pull_bytes_received =
                                            pull_bytes_received.saturating_add(chunk_len);
                                        if last_pull_progress_at.elapsed()
                                            >= Duration::from_millis(500)
                                        {
                                            last_pull_progress_at = std::time::Instant::now();
                                            let total_mb =
                                                pull_total_bytes.max(1) as f64 / (1024.0 * 1024.0);
                                            let got_mb =
                                                pull_bytes_received as f64 / (1024.0 * 1024.0);
                                            *metrics.action_hint.lock().unwrap() = format!(
                                                "正在接收远端剪贴板：{got_mb:.1} / {total_mb:.1} MB…"
                                            );
                                            crate::log_diag(&format!(
                                                "[rd-clip-pull] progress id={} {pull_bytes_received}/{pull_total_bytes}",
                                                pull.offer.offer_id
                                            ));
                                        }
                                        clip_pull = Some(pull);
                                    }
                                    (Some(pull), Ok(true)) => {
                                        let done_id = pull.offer.offer_id.clone();
                                        let done_bytes =
                                            pull_bytes_received.saturating_add(chunk_len);
                                        match finalize_native_clip_pull(pull).await {
                                            Ok(()) => {
                                                if let Some(cur_s) =
                                                    crate::clipboard::clipboard_sequence_number()
                                                {
                                                    metrics
                                                        .last_seen_clip_seq
                                                        .store(cur_s, Ordering::Release);
                                                }
                                                let (_, _paths, _image, fp) =
                                                    read_local_clipboard_snapshot().await;
                                                last_remote_pulled_fp = Some(fp.clone());
                                                last_clip_fp = Some(fp);
                                                suppress_local_clip_offer_once = true;
                                                crate::log_diag(&format!(
                                                    "[rd-clip-pull] done id={done_id} bytes={done_bytes}"
                                                ));
                                                *metrics.action_hint.lock().unwrap() =
                                                    "已拉取远端剪贴板内容（可直接 Ctrl+V 或右键粘贴）"
                                                        .into();
                                            }
                                            Err(e) => {
                                                *metrics.action_hint.lock().unwrap() =
                                                    format!("写入本机剪贴板失败：{e}");
                                            }
                                        }
                                    }
                                    (None, Ok(_)) => clip_pull = None,
                                    (_, Err(e)) => {
                                        clip_pull = None;
                                        *metrics.action_hint.lock().unwrap() =
                                            format!("拉取远端剪贴板失败：{e}");
                                    }
                                }
                            }
                        }
                        crate::transport::BulkMsg::ImageChunk {
                            offer_id,
                            offset,
                            total_bytes,
                            width,
                            height,
                            mime,
                            data,
                            eof,
                            sha256,
                        } => {
                            if clip_pull
                                .as_ref()
                                .is_some_and(|p| p.offer.offer_id != offer_id)
                                || clip_pull.is_none()
                            {
                                continue;
                            }
                            let pull_opt = clip_pull.take();
                            let step = tokio::task::spawn_blocking(move || {
                                let Some(mut pull) = pull_opt else {
                                    return (
                                        None,
                                        Err("unexpected clipboard image chunk".to_string()),
                                    );
                                };
                                match pull.accept_image_chunk(
                                    &offer_id,
                                    offset,
                                    total_bytes,
                                    width,
                                    height,
                                    &mime,
                                    &data,
                                    eof,
                                    sha256.as_deref(),
                                ) {
                                    Ok(()) => {
                                        let done =
                                            pull.is_complete(pull.want_files, pull.want_image);
                                        (Some(pull), Ok(done))
                                    }
                                    Err(e) => (None, Err(e)),
                                }
                            })
                            .await
                            .unwrap_or_else(|e| {
                                (
                                    None,
                                    Err(format!("clipboard image chunk task failed: {e}")),
                                )
                            });
                            match step {
                                (Some(pull), Ok(false)) => clip_pull = Some(pull),
                                (Some(pull), Ok(true)) => {
                                    match finalize_native_clip_pull(pull).await {
                                        Ok(()) => {
                                            if let Some(cur_s) =
                                                crate::clipboard::clipboard_sequence_number()
                                            {
                                                metrics
                                                    .last_seen_clip_seq
                                                    .store(cur_s, Ordering::Release);
                                            }
                                            let (_, _paths, _image, fp) =
                                                read_local_clipboard_snapshot().await;
                                            last_remote_pulled_fp = Some(fp.clone());
                                            last_clip_fp = Some(fp);
                                            suppress_local_clip_offer_once = true;
                                            *metrics.action_hint.lock().unwrap() =
                                                "已拉取远端剪贴板图片（可直接 Ctrl+V）".into();
                                        }
                                        Err(e) => {
                                            *metrics.action_hint.lock().unwrap() =
                                                format!("写入本机剪贴板失败：{e}");
                                        }
                                    }
                                }
                                (None, Ok(_)) => clip_pull = None,
                                (_, Err(e)) => {
                                    clip_pull = None;
                                    *metrics.action_hint.lock().unwrap() =
                                        format!("拉取远端剪贴板图片失败：{e}");
                                }
                            }
                        }
                        crate::transport::BulkMsg::UploadChunk { .. }
                        | crate::transport::BulkMsg::Control(_) => {}
                    }
                }
            }
            c = ctrl_rx.recv() => {
                let Some(msg) = c else {
                    session_exit_reason = "ctrl_rx_closed";
                    break;
                };
                match msg {
                    ControlMsg::Pong { sent_ms, .. } => {
                        last_pong = tokio::time::Instant::now();
                        let rtt = now_epoch_ms().saturating_sub(sent_ms);
                        *stats.rtt_ms.lock().unwrap() = Some(rtt);
                        *metrics.rtt_ms.lock().unwrap() = Some(rtt);
                    }
                    ControlMsg::PermissionsUpdated { permissions } => {
                        let allow = permissions.iter().any(|p| p == "control");
                        metrics.allow_control.store(allow, Ordering::SeqCst);
                    }
                    ControlMsg::DisplaysList {
                        displays,
                        active_display,
                    } => {
                        // 供原生窗口自定义标题栏「控制中心」菜单渲染切屏项与 HDR 能力提示。
                        let active_hdr = displays
                            .iter()
                            .find(|d| d.index == active_display)
                            .map(|d| d.hdr)
                            .unwrap_or(false);
                        *metrics.displays.lock().unwrap() = displays
                            .iter()
                            .map(|d| (d.index, d.width, d.height))
                            .collect();
                        *metrics.active_display.lock().unwrap() = Some(active_display);
                        metrics
                            .remote_display_hdr
                            .store(active_hdr, Ordering::Release);
                    }
                    ControlMsg::StreamConfigApplied {
                        display: _,
                        abr_enabled: _,
                        encoder_preference: _,
                        max_width,
                        max_height,
                        fps,
                        bitrate_bps,
                        pixel_format,
                        transport,
                        codec: _,
                        color_space,
                        hdr_active,
                        fallback_reason: _,
                    } => {
                        // 供控制中心勾选当前预设、HUD 显示格式/码率/通道；
                        // 预设名由生效分辨率+帧率反推（与网页版 syncPresetButtons 同口径）。
                        let res = if max_height > 1440 {
                            "4k"
                        } else if max_height > 1080 {
                            "2k"
                        } else if max_height > 720 {
                            "1080p"
                        } else {
                            "720p"
                        };
                        let _ = (max_width,);
                        *metrics.preset.lock().unwrap() =
                            Some(format!("{res}{fps}"));
                        *metrics.pixel_format.lock().unwrap() =
                            if pixel_format.is_empty() {
                                None
                            } else {
                                Some(pixel_format)
                            };
                        *metrics.target_fps.lock().unwrap() = Some(fps);
                        *metrics.bitrate_bps.lock().unwrap() = Some(bitrate_bps);
                        *metrics.transport.lock().unwrap() =
                            if transport.is_empty() { None } else { Some(transport) };
                        metrics
                            .stream_hdr_active
                            .store(hdr_active, Ordering::Release);
                        if hdr_active {
                            metrics.remote_display_hdr.store(true, Ordering::Release);
                        }
                        *metrics.stream_color_space.lock().unwrap() = if color_space.is_empty() {
                            None
                        } else {
                            Some(color_space)
                        };
                    }
                    ControlMsg::ActionResult {
                        action,
                        ok,
                        message,
                        ..
                    } => {
                        *metrics.action_hint.lock().unwrap() = if ok {
                            format!("{action} 成功：{message}")
                        } else {
                            format!("{action} 失败：{message}")
                        };
                    }
                    ControlMsg::PrivacyState {
                        privacy_screen,
                        privacy_mode,
                        ..
                    } => {
                        *metrics.action_hint.lock().unwrap() = format!(
                            "隐私状态：屏幕{} · 模式 {}",
                            if privacy_screen { "开启" } else { "关闭" },
                            privacy_mode.as_str()
                        );
                    }
                    ControlMsg::ClipboardSync { text, sha256 } => {
                        // 远端新复制文本：清空旧的本机文件清单避免 Ctrl+V 误上传旧文件。
                        *metrics.local_clipboard_offer.lock().unwrap() = None;
                        invalidate_clip_upload_tracker(
                            &clip_upload_tracker,
                            &clip_upload_gen,
                            &metrics,
                            "superseded",
                        );
                        // 远端剪贴板变化时直接写入本机系统剪贴板并记录哈希防回环，
                        // 同时更新面板编辑框。
                        if !text.is_empty() {
                            let h = if sha256.is_empty() {
                                crate::clipboard::text_sha256(&text)
                            } else {
                                sha256
                            };
                            clip_deduper.mark_remote(h);
                            let text_for_clipboard = text.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                crate::clipboard::write_system_text(&text_for_clipboard)
                            })
                            .await;
                        }
                        let mut slot = metrics.clipboard.lock().unwrap();
                        slot.0 = text;
                        slot.1 = slot.1.wrapping_add(1);
                    }
                    ControlMsg::ClipboardOffer { offer } => {
                        if crate::clipboard_offer::validate_offer(&offer).is_ok() {
                            // 远端新复制文件/图片：清空旧的本机文件清单避免 Ctrl+V 误劫持。
                            *metrics.local_clipboard_offer.lock().unwrap() = None;
                            invalidate_clip_upload_tracker(
                                &clip_upload_tracker,
                                &clip_upload_gen,
                                &metrics,
                                "superseded",
                            );
                            let auto_limit = clipboard_auto_pull_limit_bytes();
                            let eager_ok = metrics.allow_control.load(Ordering::Relaxed)
                                && auto_limit > 0
                                && offer.total_bytes <= auto_limit;
                            #[cfg_attr(not(windows), allow(unused_mut))]
                            let mut virtual_ready = false;
                            #[cfg(windows)]
                            {
                                if !eager_ok
                                    && metrics.allow_control.load(Ordering::Relaxed)
                                    && bulk_proto_v2.load(Ordering::Acquire)
                                    && !offer.files.is_empty()
                                    && crate::win::virtual_clipboard::can_publish_virtual_offer(
                                        &offer,
                                    )
                                {
                                    if let Some(vc) = viewer_vclip.as_ref() {
                                        match vc.publish(
                                            offer.clone(),
                                            vclip_pull_tx.clone(),
                                            Some(vclip_cancel_tx.clone()),
                                        ) {
                                            Ok(()) => {
                                                virtual_ready = true;
                                                if let Some(cur_s) =
                                                    crate::clipboard::clipboard_sequence_number()
                                                {
                                                    metrics
                                                        .last_seen_clip_seq
                                                        .store(cur_s, Ordering::Release);
                                                }
                                                let (_, _p, _img, fp) =
                                                    read_local_clipboard_snapshot().await;
                                                last_remote_pulled_fp = Some(fp.clone());
                                                last_clip_fp = Some(fp);
                                                suppress_local_clip_offer_once = true;
                                                crate::log_diag(&format!(
                                                    "[rd-clip-offer] viewer published virtual clipboard id={} files={} total={}",
                                                    offer.offer_id,
                                                    offer.file_count(),
                                                    offer.total_bytes
                                                ));
                                            }
                                            Err(e) => {
                                                crate::log_diag(&format!(
                                                    "[rd-clip-offer] viewer virtual clipboard publish failed: {e}"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            let first_name = offer
                                .files
                                .first()
                                .map(|f| f.rel_path.rsplit('/').next().unwrap_or(&f.rel_path))
                                .unwrap_or("文件");
                            let summary = if eager_ok {
                                "正在自动同步远端剪贴板内容…".to_string()
                            } else if virtual_ready {
                                format!(
                                    "远端文件已就绪：{}（{:.1} MB），可直接 Ctrl+V 或右键粘贴",
                                    first_name,
                                    offer.total_bytes as f64 / (1024.0 * 1024.0)
                                )
                            } else if offer.file_count() > 0 {
                                format!("远端剪贴板有 {} 个文件（{:.1} MB），点击“拉取远端剪贴板”按需传输", offer.file_count(), offer.total_bytes as f64 / (1024.0 * 1024.0))
                            } else if !offer.files.is_empty() {
                                "远端剪贴板有文件夹，点击“拉取远端剪贴板”按需传输".to_string()
                            } else {
                                "远端剪贴板有图片，点击“拉取远端剪贴板”按需传输".to_string()
                            };
                            *metrics.remote_clipboard_offer.lock().unwrap() = Some(offer.clone());
                            *metrics.action_hint.lock().unwrap() = summary;
                            let _ = ctrl_tx.try_send(ControlMsg::ClipboardOfferAck {
                                offer_id: offer.offer_id,
                                virtual_ready,
                            });
                            if eager_ok {
                                metrics.clipboard_pull_seq.fetch_add(1, Ordering::Release);
                            }
                        }
                    }
                    ControlMsg::ClipboardOfferAck {
                        offer_id,
                        virtual_ready,
                    } => {
                        let waiter = {
                            let mut slot = offer_ack_slot.lock().unwrap();
                            if slot.as_ref().is_some_and(|(oid, _)| oid == &offer_id) {
                                slot.take().map(|(_, tx)| tx)
                            } else {
                                None
                            }
                        };
                        if let Some(tx) = waiter {
                            let _ = tx.send(virtual_ready);
                        }
                        if virtual_ready {
                            let cur_local = metrics.local_clipboard_offer.lock().unwrap().clone();
                            if let Some(local) = cur_local {
                                if local.offer.offer_id == offer_id {
                                    metrics
                                        .local_clipboard_ready
                                        .store(true, Ordering::Release);
                                    *metrics.action_hint.lock().unwrap() = format!(
                                        "已就绪（{:.1} MB）：在远端按 Ctrl+V 或右键粘贴",
                                        local.offer.total_bytes as f64 / (1024.0 * 1024.0)
                                    );
                                }
                            }
                        }
                    }
                    ControlMsg::ClipboardPullCancel { offer_id, entry_id } => {
                        if let Some(eid) = entry_id {
                            if let Some(c) = local_pull_cancels.remove(&(offer_id, eid)) {
                                c.store(true, Ordering::Release);
                            }
                        } else {
                            local_pull_cancels.retain(|(oid, _), c| {
                                if oid == &offer_id {
                                    c.store(true, Ordering::Release);
                                    false
                                } else {
                                    true
                                }
                            });
                        }
                    }
                    ControlMsg::ClipboardPull {
                        offer_id,
                        want_files,
                        entry_id,
                        ..
                    } => {
                        if metrics.allow_control.load(Ordering::Relaxed) && want_files {
                            let local = metrics.local_clipboard_offer.lock().unwrap().clone();
                            if let Some(local) = local.filter(|l| l.offer.offer_id == offer_id) {
                                let jobs: Vec<(String, String, std::path::PathBuf, u64)> = local
                                    .offer
                                    .files
                                    .iter()
                                    .filter(|e| {
                                        !e.is_dir
                                            && entry_id
                                                .as_deref()
                                                .is_none_or(|want| want == e.entry_id)
                                    })
                                    .filter_map(|e| {
                                        local.path_for(&e.entry_id).map(|p| {
                                            (
                                                e.entry_id.clone(),
                                                e.rel_path.clone(),
                                                p.to_path_buf(),
                                                e.size,
                                            )
                                        })
                                    })
                                    .collect();
                                for (eid, rel_path, path, total) in jobs {
                                    let key = (offer_id.clone(), eid.clone());
                                    if let Some(prev) = local_pull_cancels.remove(&key) {
                                        prev.store(true, Ordering::Release);
                                    }
                                    let cancel = Arc::new(AtomicBool::new(false));
                                    local_pull_cancels.insert(key, cancel.clone());
                                    let btx = bulk_tx.clone();
                                    let ctx = ctrl_tx.clone();
                                    let stop_s = stop.clone();
                                    let gstop_s = Arc::new(AtomicBool::new(false));
                                    let allow_s = Arc::new(AtomicBool::new(true));
                                    let oid = offer_id.clone();
                                    let m_s = metrics.clone();
                                    tokio::spawn(async move {
                                        *m_s.action_hint.lock().unwrap() =
                                            format!("远端正在按需读取：{rel_path} …");
                                        crate::host::stream_clipboard_file(
                                            btx, ctx, cancel, stop_s, gstop_s, allow_s, oid, eid,
                                            rel_path, path, total,
                                        )
                                        .await;
                                    });
                                }
                            }
                        }
                    }
                    ControlMsg::ClipboardFileChunk {
                        offer_id,
                        entry_id,
                        rel_path,
                        offset,
                        total_bytes,
                        data_b64,
                        eof,
                        sha256,
                    } => {
                        // 忽略旧清单迟到分块，绝不误杀正在进行的新拉取。
                        if clip_pull
                            .as_ref()
                            .is_some_and(|p| p.offer.offer_id != offer_id)
                        {
                            continue;
                        }
                        if clip_pull.is_none() {
                            continue;
                        }
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(data_b64.as_bytes())
                            .unwrap_or_default();
                        let chunk_len = bytes.len() as u64;
                        let pull_opt = clip_pull.take();
                        let step = tokio::task::spawn_blocking(move || {
                            let Some(mut pull) = pull_opt else {
                                return (
                                    None,
                                    Err("unexpected clipboard file chunk".to_string()),
                                );
                            };
                            match pull.accept_file_chunk(
                                &offer_id,
                                &entry_id,
                                &rel_path,
                                offset,
                                total_bytes,
                                &bytes,
                                eof,
                                sha256.as_deref(),
                            ) {
                                Ok(()) => {
                                    let done =
                                        pull.is_complete(pull.want_files, pull.want_image);
                                    (Some(pull), Ok(done))
                                }
                                Err(e) => (None, Err(e)),
                            }
                        })
                        .await
                        .unwrap_or_else(|e| {
                            (
                                None,
                                Err(format!("clipboard file chunk task failed: {e}")),
                            )
                        });
                        match step {
                            (Some(pull), Ok(false)) => {
                                pull_bytes_received = pull_bytes_received.saturating_add(chunk_len);
                                if last_pull_progress_at.elapsed() >= Duration::from_millis(500) {
                                    last_pull_progress_at = std::time::Instant::now();
                                    let total_mb = pull_total_bytes.max(1) as f64 / (1024.0 * 1024.0);
                                    let got_mb = pull_bytes_received as f64 / (1024.0 * 1024.0);
                                    *metrics.action_hint.lock().unwrap() = format!(
                                        "正在接收远端剪贴板：{got_mb:.1} / {total_mb:.1} MB…"
                                    );
                                    crate::log_diag(&format!(
                                        "[rd-clip-pull] progress id={} {pull_bytes_received}/{pull_total_bytes}",
                                        pull.offer.offer_id
                                    ));
                                }
                                clip_pull = Some(pull);
                            }
                            (Some(pull), Ok(true)) => {
                                let done_id = pull.offer.offer_id.clone();
                                let done_bytes = pull_bytes_received.saturating_add(chunk_len);
                                match finalize_native_clip_pull(pull).await {
                                    Ok(()) => {
                                        if let Some(cur_s) =
                                            crate::clipboard::clipboard_sequence_number()
                                        {
                                            metrics
                                                .last_seen_clip_seq
                                                .store(cur_s, Ordering::Release);
                                        }
                                        let (_, _paths, _image, fp) =
                                            read_local_clipboard_snapshot().await;
                                        last_remote_pulled_fp = Some(fp.clone());
                                        last_clip_fp = Some(fp);
                                        suppress_local_clip_offer_once = true;
                                        crate::log_diag(&format!(
                                            "[rd-clip-pull] done id={done_id} bytes={done_bytes}"
                                        ));
                                        *metrics.action_hint.lock().unwrap() =
                                            "已拉取远端剪贴板内容（可直接 Ctrl+V 或右键粘贴）"
                                                .into();
                                    }
                                    Err(e) => {
                                        crate::log_diag(&format!(
                                            "[rd-clip-pull] write clipboard failed id={done_id}: {e}"
                                        ));
                                        *metrics.action_hint.lock().unwrap() =
                                            format!("写入本机剪贴板失败：{e}");
                                    }
                                }
                            }
                            (None, Ok(_)) => {
                                clip_pull = None;
                            }
                            (_, Err(e)) => {
                                crate::log_diag(&format!("[rd-clip-pull] failed: {e}"));
                                clip_pull = None;
                                *metrics.action_hint.lock().unwrap() =
                                    format!("拉取远端剪贴板失败：{e}");
                            }
                        }
                    }
                    ControlMsg::ClipboardImageChunk {
                        offer_id,
                        offset,
                        total_bytes,
                        width,
                        height,
                        mime,
                        data_b64,
                        eof,
                        sha256,
                    } => {
                        if clip_pull
                            .as_ref()
                            .is_some_and(|p| p.offer.offer_id != offer_id)
                        {
                            continue;
                        }
                        if clip_pull.is_none() {
                            continue;
                        }
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(data_b64.as_bytes())
                            .unwrap_or_default();
                        let pull_opt = clip_pull.take();
                        let step = tokio::task::spawn_blocking(move || {
                            let Some(mut pull) = pull_opt else {
                                return (
                                    None,
                                    Err("unexpected clipboard image chunk".to_string()),
                                );
                            };
                            match pull.accept_image_chunk(
                                &offer_id,
                                offset,
                                total_bytes,
                                width,
                                height,
                                &mime,
                                &bytes,
                                eof,
                                sha256.as_deref(),
                            ) {
                                Ok(()) => {
                                    let done =
                                        pull.is_complete(pull.want_files, pull.want_image);
                                    (Some(pull), Ok(done))
                                }
                                Err(e) => (None, Err(e)),
                            }
                        })
                        .await
                        .unwrap_or_else(|e| {
                            (
                                None,
                                Err(format!("clipboard image chunk task failed: {e}")),
                            )
                        });
                        match step {
                            (Some(pull), Ok(false)) => {
                                clip_pull = Some(pull);
                            }
                            (Some(pull), Ok(true)) => {
                                match finalize_native_clip_pull(pull).await {
                                    Ok(()) => {
                                        if let Some(cur_s) =
                                            crate::clipboard::clipboard_sequence_number()
                                        {
                                            metrics
                                                .last_seen_clip_seq
                                                .store(cur_s, Ordering::Release);
                                        }
                                        let (_, _paths, _image, fp) =
                                            read_local_clipboard_snapshot().await;
                                        last_remote_pulled_fp = Some(fp.clone());
                                        last_clip_fp = Some(fp);
                                        suppress_local_clip_offer_once = true;
                                        *metrics.action_hint.lock().unwrap() =
                                            "已拉取远端剪贴板图片（可直接 Ctrl+V）".into();
                                    }
                                    Err(e) => {
                                        *metrics.action_hint.lock().unwrap() =
                                            format!("写入本机剪贴板失败：{e}");
                                    }
                                }
                            }
                            (None, Ok(_)) => {
                                clip_pull = None;
                            }
                            (_, Err(e)) => {
                                clip_pull = None;
                                *metrics.action_hint.lock().unwrap() =
                                    format!("拉取远端剪贴板图片失败：{e}");
                            }
                        }
                    }
                    ControlMsg::ClipboardTransferDone {
                        transfer_id,
                        offer_id,
                        ok,
                        saved_path,
                        message,
                    } => {
                        let resolved = {
                            let mut slot = pending_clip_upload_ack.lock().unwrap();
                            if slot.as_ref().is_some_and(|(want_offer, want_tid, _)| {
                                want_offer == &offer_id && (!ok || want_tid == &transfer_id)
                            }) {
                                slot.take().map(|(_, _, tx)| tx)
                            } else {
                                None
                            }
                        };
                        if let Some(tx) = resolved {
                            let _ = tx.send(if ok { Ok(()) } else { Err(message.clone()) });
                        }
                        if !ok {
                            crate::log_diag(&format!(
                                "[rd-clip-upload] host rejected id={offer_id} tid={transfer_id}: {message}"
                            ));
                            *metrics.action_hint.lock().unwrap() =
                                format!("远端剪贴板写入失败：{message}");
                        } else if let Some(path) = saved_path {
                            crate::log_diag(&format!("[rd-clip-upload] saved {path}"));
                        }
                    }
                    ControlMsg::SharedDirList { dirs } => {
                        let count: usize = dirs.iter().map(|d| d.entries.len()).sum();
                        *metrics.shared_dirs.lock().unwrap() = dirs;
                        *metrics.action_hint.lock().unwrap() =
                            format!("已加载受控共享目录（{count} 项）");
                    }
                    ControlMsg::SharedDirChunk {
                        transfer_id,
                        rel_path,
                        offset,
                        total_bytes,
                        data_b64,
                        eof,
                        sha256,
                    } => {
                        let reject = match active_shared_downloads.get(&transfer_id) {
                            Some(dl) => {
                                dl.rel_path != rel_path
                                    || total_bytes != dl.expected_total
                                    || total_bytes > crate::shared_dirs::MAX_SHARED_FILE_BYTES
                                    || offset != dl.next_offset
                                    || offset
                                        .checked_add(
                                            base64::engine::general_purpose::STANDARD
                                                .decode(data_b64.as_bytes())
                                                .map(|b| b.len() as u64)
                                                .unwrap_or(u64::MAX),
                                        )
                                        .is_none_or(|end| end > total_bytes)
                            }
                            None => true,
                        };
                        if reject {
                            if let Some(dl) = active_shared_downloads.remove(&transfer_id) {
                                if let Some(dir) = download_dir() {
                                    let tid_for_cleanup = transfer_id.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Ok(root) = std::fs::canonicalize(&dir) {
                                            let _ = std::fs::remove_file(
                                                native_shared_part_path(
                                                    &root,
                                                    &tid_for_cleanup,
                                                    &dl.name,
                                                ),
                                            );
                                        }
                                    })
                                    .await;
                                }
                            }
                            crate::log_diag(&format!(
                                "[rd-shared] rejected unexpected chunk transfer_id={transfer_id}"
                            ));
                            *metrics.action_hint.lock().unwrap() = format!(
                                "下载共享目录文件失败：{rel_path}（分块状态无效，已丢弃）"
                            );
                            continue;
                        }
                        let bytes = match base64::engine::general_purpose::STANDARD
                            .decode(data_b64.as_bytes())
                        {
                            Ok(b) => b,
                            Err(_) => {
                                active_shared_downloads.remove(&transfer_id);
                                *metrics.action_hint.lock().unwrap() = format!(
                                    "下载共享目录文件失败：{rel_path}（数据解码失败）"
                                );
                                continue;
                            }
                        };
                        let Some(dir) = download_dir() else {
                            active_shared_downloads.remove(&transfer_id);
                            *metrics.action_hint.lock().unwrap() = format!(
                                "下载共享目录文件失败：{rel_path}（无法定位本地下载目录）"
                            );
                            continue;
                        };
                        let safe_name = active_shared_downloads
                            .get(&transfer_id)
                            .map(|dl| dl.name.clone())
                            .unwrap_or_default();
                        let chunk_len = bytes.len() as u64;
                        let tid = transfer_id.clone();
                        let expected_sha = sha256.clone().unwrap_or_default();
                        let write_res = tokio::task::spawn_blocking(move || {
                            native_shared_download_chunk(
                                dir,
                                &tid,
                                &safe_name,
                                offset,
                                bytes,
                                eof,
                                total_bytes,
                                &expected_sha,
                            )
                        })
                        .await
                        .unwrap_or_else(|_| Err("download task join failed".to_string()));
                        match write_res {
                            Ok(finalized) => {
                                if let Some(dl) = active_shared_downloads.get_mut(&transfer_id) {
                                    dl.next_offset = offset.saturating_add(chunk_len);
                                }
                                if eof {
                                    active_shared_downloads.remove(&transfer_id);
                                    match finalized {
                                        Some(path) => {
                                            suppress_local_clip_offer_once = true;
                                            let path_for_clipboard = path.clone();
                                            let write_res = tokio::task::spawn_blocking(move || {
                                                crate::clipboard::write_system_files(
                                                    std::slice::from_ref(&path_for_clipboard),
                                                )
                                            })
                                            .await
                                            .unwrap_or_else(|e| {
                                                Err(format!("clipboard task failed: {e}"))
                                            });
                                            if let Err(e) = write_res {
                                                crate::log_diag(&format!(
                                                    "[rd-shared] viewer write_system_files failed: {e}"
                                                ));
                                            }
                                            *metrics.action_hint.lock().unwrap() = format!(
                                                "共享目录文件已保存至 {}：{rel_path}",
                                                path.display()
                                            );
                                        }
                                        None => {
                                            *metrics.action_hint.lock().unwrap() = format!(
                                                "下载共享目录文件未完成：{rel_path}"
                                            );
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                active_shared_downloads.remove(&transfer_id);
                                *metrics.action_hint.lock().unwrap() = format!(
                                    "下载共享目录文件失败：{rel_path}（{e}）"
                                );
                            }
                        }
                    }
                    ControlMsg::FileListResponse { dir, entries } => {
                        let mut slot = metrics.file_list.lock().unwrap();
                        slot.0 = dir;
                        slot.1 = entries.into_iter().map(|e| (e.name, e.size)).collect();
                        slot.2 = slot.2.wrapping_add(1);
                    }
                    ControlMsg::FileTransferAck {
                        transfer_id,
                        accepted_offset,
                    } => {
                        metrics
                            .upload_ack
                            .lock()
                            .unwrap()
                            .insert(transfer_id, accepted_offset);
                    }
                    ControlMsg::FileTransferDone {
                        ok,
                        saved_name,
                        message,
                        ..
                    } => {
                        *metrics.action_hint.lock().unwrap() = if ok {
                            format!("上传完成：{}", saved_name.unwrap_or_default())
                        } else {
                            format!("上传失败：{message}")
                        };
                    }
                    ControlMsg::FileDownloadChunk {
                        transfer_id,
                        name,
                        offset,
                        total_bytes,
                        data_b64,
                        eof,
                        sha256,
                    } => {
                        // 仅接受本地已发起且名称一致的下载任务；任何未请求推送一律拒收。
                        let reject = match active_downloads.get(&transfer_id) {
                            Some(dl) if dl.name == name => {
                                total_bytes > crate::file_transfer::MAX_FILE_BYTES
                                    || (dl.total_bytes != 0 && dl.total_bytes != total_bytes)
                                    || offset != dl.next_offset
                            }
                            _ => true,
                        };
                        if reject {
                            active_downloads.remove(&transfer_id);
                            let _ = ctrl_tx.try_send(ControlMsg::FileTransferCancel {
                                transfer_id: transfer_id.clone(),
                            });
                            crate::log_diag(&format!(
                                "[rd-download] rejected unexpected chunk transfer_id={transfer_id}"
                            ));
                            continue;
                        }
                        let bytes = if data_b64.is_empty() {
                            Vec::new()
                        } else {
                            match base64::engine::general_purpose::STANDARD.decode(data_b64.as_bytes())
                            {
                                Ok(b) => b,
                                Err(_) => {
                                    active_downloads.remove(&transfer_id);
                                    let _ = ctrl_tx.try_send(ControlMsg::FileTransferCancel {
                                        transfer_id: transfer_id.clone(),
                                    });
                                    continue;
                                }
                            }
                        };
                        let Some(dir) = download_dir() else {
                            active_downloads.remove(&transfer_id);
                            continue;
                        };
                        let chunk_len = bytes.len() as u64;
                        let safe_name = name.clone();
                        let expected_sha = sha256.clone().unwrap_or_default();
                        let write_res = tokio::task::spawn_blocking(move || {
                            native_download_chunk(
                                dir,
                                &safe_name,
                                offset,
                                bytes,
                                eof,
                                total_bytes,
                                &expected_sha,
                            )
                        })
                        .await
                        .unwrap_or_else(|_| Err("download task join failed".to_string()));
                        match write_res {
                            Ok(finalized) => {
                                if let Some(dl) = active_downloads.get_mut(&transfer_id) {
                                    dl.next_offset = offset.saturating_add(chunk_len);
                                    if dl.total_bytes == 0 {
                                        dl.total_bytes = total_bytes;
                                    }
                                }
                                if eof {
                                    active_downloads.remove(&transfer_id);
                                    if let Some(path) = finalized {
                                        suppress_local_clip_offer_once = true;
                                        let write_res = tokio::task::spawn_blocking(move || {
                                            crate::clipboard::write_system_files(
                                                std::slice::from_ref(&path),
                                            )
                                        })
                                        .await
                                        .unwrap_or_else(|e| {
                                            Err(format!("clipboard task failed: {e}"))
                                        });
                                        if let Err(e) = write_res {
                                            crate::log_diag(&format!(
                                                "[rd-clip-file] viewer write_system_files failed: {e}"
                                            ));
                                        } else {
                                            crate::log_diag(&format!(
                                                "[rd-clip-file] viewer staged to clipboard: {name}"
                                            ));
                                        }
                                        *metrics.action_hint.lock().unwrap() = format!(
                                            "已同步远端文件：{name}（可直接 Ctrl+V 粘贴）"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                active_downloads.remove(&transfer_id);
                                let _ = ctrl_tx.try_send(ControlMsg::FileTransferCancel {
                                    transfer_id: transfer_id.clone(),
                                });
                                *metrics.action_hint.lock().unwrap() =
                                    format!("下载校验失败：{e}");
                            }
                        }
                    }
                    ControlMsg::AudioState {
                        enabled,
                        mute_host,
                        sample_rate,
                        message,
                        ..
                    } => {
                        *metrics.audio_state_text.lock().unwrap() = format!(
                            "{} · {} Hz · 被控端{} · {}",
                            if enabled { "运行中" } else { "已停止" },
                            sample_rate,
                            if mute_host { "静音" } else { "未静音" },
                            message
                        );
                    }
                    ControlMsg::MicState {
                        enabled, message, ..
                    } => {
                        *metrics.mic_state_text.lock().unwrap() = format!(
                            "{} · {}",
                            if enabled { "上行中" } else { "未开启" },
                            message
                        );
                    }
                    ControlMsg::AudioFrame { data_b64, codec, .. } => {
                        if let Ok(bytes) = base64::engine::general_purpose::STANDARD
                            .decode(data_b64.as_bytes())
                        {
                            // Wave 4：强类型音频包（去掉自描述前缀嗅探），播放线程按 codec 分派解码。
                            let packet = crate::audio::AudioPacket::from_wire(&codec, bytes);
                            if audio_tx.is_none() {
                                let (tx, rx) =
                                    std::sync::mpsc::sync_channel::<crate::audio::AudioPacket>(16);
                                #[cfg(windows)]
                                let start_res = crate::win::audio::spawn_audio_player_with_control(
                                    stop.clone(),
                                    rx,
                                    Some(metrics.audio_control.clone()),
                                );
                                #[cfg(target_os = "macos")]
                                let start_res =
                                    crate::macos::audio::spawn_audio_player_with_control(
                                        stop.clone(),
                                        rx,
                                        Some(metrics.audio_control.clone()),
                                    );
                                #[cfg(target_os = "linux")]
                                let start_res =
                                    crate::linux::audio::spawn_audio_player_with_control(
                                        stop.clone(),
                                        rx,
                                        metrics.audio_control.clone(),
                                    );
                                match start_res {
                                    Ok(_) => {
                                        crate::log_diag(&format!(
                                            "[rd-viewer] audio player started codec={codec}"
                                        ));
                                        audio_tx = Some(tx);
                                    }
                                    Err(e) => {
                                        crate::log_diag(&format!(
                                            "[rd-viewer] audio player start failed: {e}"
                                        ));
                                    }
                                }
                            }
                            if let Some(tx) = &audio_tx {
                                let _ = tx.try_send(packet);
                            }
                        }
                    }
                    ControlMsg::CursorShape {
                        visible,
                        shape_hash,
                        width,
                        height,
                        hotspot_x,
                        hotspot_y,
                        rgba_b64,
                    } => {
                        let rgba = rgba_b64.and_then(|b64| {
                            base64::engine::general_purpose::STANDARD
                                .decode(b64.as_bytes())
                                .ok()
                        });
                        if !logged_first_cursor {
                            logged_first_cursor = true;
                            crate::log_diag(&format!(
                                "[rd-viewer] first cursor shape visible={visible} size={width}x{height} has_rgba={}",
                                rgba.is_some()
                            ));
                        }
                        native.push_cursor_shape(crate::video::CursorShapeUpdate {
                            visible,
                            shape_hash,
                            width,
                            height,
                            hotspot_x,
                            hotspot_y,
                            rgba,
                        });
                    }
                    ControlMsg::Stop { .. } => {
                        session_exit_reason = "remote_control_stop";
                        break;
                    }
                    _ => {}
                }
            }
            Some(n) = lost_rx.recv() => {
                stats.dropped_reassembly.store(n, Ordering::SeqCst);
                let _ = ctrl_tx.try_send(ControlMsg::RequestKeyframe);
            }
            _ = ping_tick.tick() => {
                // 把原生渲染线程的实时统计同步回 ViewerStats，并回报给 Host ABR
                *stats.rendered_fps.lock().unwrap() = *metrics.rendered_fps.lock().unwrap();
                *stats.decode_queue.lock().unwrap() = *metrics.decode_queue.lock().unwrap();
                *stats.decode_p95_ms.lock().unwrap() = *metrics.decode_p95_ms.lock().unwrap();
                *stats.present_wait_p95_ms.lock().unwrap() = *metrics.present_wait_p95_ms.lock().unwrap();
                stats.dropped_by_backpressure.store(
                    metrics.dropped_by_backpressure.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                if last_pong.elapsed() >= Duration::from_secs(30) {
                    session_exit_reason = "pong_timeout_30s";
                    break;
                }
                if last_delivered_id.is_none() && started.elapsed() >= Duration::from_secs(2) {
                    let _ = ctrl_tx.try_send(ControlMsg::RequestKeyframe);
                }
                let _ = ctrl_tx.try_send(ControlMsg::Ping {
                    seq: ping_seq,
                    sent_ms: now_epoch_ms(),
                });
                ping_seq += 1;
                let _ = ctrl_tx.try_send(ControlMsg::ViewerStats {
                    rtt_ms: *stats.rtt_ms.lock().unwrap(),
                    decode_queue: *stats.decode_queue.lock().unwrap(),
                    dropped_frames: Some(stats.dropped_reassembly.load(Ordering::Relaxed)),
                });
            }
        }
    }

    // 会话结束/中断：清理尚未完成的共享目录下载临时分块文件，避免 .part 残留。
    if !active_shared_downloads.is_empty() {
        if let Some(dir) = download_dir() {
            let pending: Vec<(String, NativeSharedDownload)> =
                active_shared_downloads.drain().collect();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(root) = std::fs::canonicalize(&dir) {
                    for (tid, dl) in pending {
                        let _ =
                            std::fs::remove_file(native_shared_part_path(&root, &tid, &dl.name));
                    }
                }
            })
            .await;
        }
    }
    for (_, c) in local_pull_cancels.drain() {
        c.store(true, Ordering::Release);
    }
    #[cfg(windows)]
    {
        if let Some(vc) = viewer_vclip.as_ref() {
            vc.clear();
        }
        for (_, (_, c)) in virtual_streams.drain() {
            c.store(true, Ordering::Release);
        }
    }
    crate::log_diag(&format!(
        "[rd-viewer] native session ended reason={session_exit_reason} frames={} bytes={}",
        stats.frames_received.load(Ordering::Relaxed),
        stats.bytes_received.load(Ordering::Relaxed)
    ));
    let _ = release_inputs(&ctrl_tx).await;
    stop.store(true, Ordering::SeqCst);
    stats.connected.store(false, Ordering::SeqCst);
    stats.host_dead.store(true, Ordering::SeqCst);
    native.notify_stop();
}

const LOCAL_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const LOCAL_HTTP_MAX_LINE: usize = 8 * 1024;
const LOCAL_HTTP_MAX_HEADERS: usize = 32 * 1024;
const LOCAL_HTTP_MAX_BODY: usize = 4 * 1024;

struct LocalServerShared {
    expected_origin: String,
    expected_host: String,
    local_token: String,
    stop_token: String,
    welcome_json: String,
    preview: bool,
    watch_only: bool,
    ctrl_tx: tokio::sync::mpsc::Sender<ControlMsg>,
    stop: Arc<AtomicBool>,
    stats: Arc<ViewerStats>,
    ws_video_rx: tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<WireVideoFrame>>>,
    ws_stat_rx: tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<String>>>,
}

#[allow(clippy::too_many_arguments)]
async fn run_local_server(
    listener: TcpListener,
    expected_origin: String,
    expected_host: String,
    local_token: String,
    stop_token: String,
    welcome_json: String,
    channel: crate::transport::PeerChannel,
    stop: Arc<AtomicBool>,
    stats: Arc<ViewerStats>,
    preview: bool,
    watch_only: bool,
    browser_downgrade_pending: bool,
) {
    let mut local_token = local_token;
    // 后台保持消耗 video_rx 直到浏览器连上，同时定期 Ping 测 RTT。
    let (ws_video_tx, ws_video_rx) = tokio::sync::mpsc::channel::<WireVideoFrame>(32);
    let (ws_stat_tx, ws_stat_rx) = tokio::sync::mpsc::channel::<String>(8);
    let shared = Arc::new(LocalServerShared {
        expected_origin,
        expected_host,
        local_token: local_token.clone(),
        stop_token,
        welcome_json,
        preview,
        watch_only,
        ctrl_tx: channel.ctrl_tx.clone(),
        stop: stop.clone(),
        stats: stats.clone(),
        ws_video_rx: tokio::sync::Mutex::new(Some(ws_video_rx)),
        ws_stat_rx: tokio::sync::Mutex::new(Some(ws_stat_rx)),
    });

    let ctrl_tx_bg = channel.ctrl_tx.clone();
    let stop_bg = stop.clone();
    let stats_bg = stats.clone();
    let mut ctrl_rx = channel.ctrl_rx;
    let mut video_rx = channel.video_rx;
    let mut lost_rx = channel.lost_rx;

    let pump = tokio::spawn(async move {
        let mut ping_seq = 1u64;
        let mut ping_tick = tokio::time::interval(Duration::from_secs(2));
        let mut last_delivered_id: Option<u32> = None;
        let mut awaiting_browser_downgrade = browser_downgrade_pending;
        let started = tokio::time::Instant::now();
        let mut last_pong = started;
        loop {
            if stop_bg.load(Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                v = video_rx.recv() => {
                    let Some(frame) = v else { break; };
                    // 回退浏览器后，先丢弃旧编码（HEVC/AV1/P010）的在途帧，直到收到 Host
                    // 降级后的 H.264/NV12 StreamConfigApplied，避免浏览器解码器吃错码流。
                    if awaiting_browser_downgrade {
                        let _ = ctrl_tx_bg.try_send(ControlMsg::RequestKeyframe);
                        continue;
                    }
                    // RD21.15：重组宽限窗后帧可乱序到达；过期 P 帧（序号不新于已交付）
                    // 直接丢弃，避免打乱解码器参考链。关键帧例外（解码器靠它复位）。
                    let stale = !frame.keyframe
                        && last_delivered_id.is_some_and(|last| {
                            let d = last.wrapping_sub(frame.frame_id);
                            d != 0 && d < 0x8000_0000
                        });
                    if stale {
                        continue;
                    }
                    // RD21.16：可靠流模式下帧序缺口 = 发送端丢帧（写超时弃帧），
                    // 计入丢弃计数喂 ABR 并请求关键帧恢复参考链。
                    if let Some(last) = last_delivered_id {
                        let d = frame.frame_id.wrapping_sub(last);
                        if d > 1 && d < 0x8000_0000 {
                            stats_bg
                                .dropped_reassembly
                                .fetch_add(d as u64 - 1, Ordering::Relaxed);
                            let _ = ctrl_tx_bg.try_send(ControlMsg::RequestKeyframe);
                        }
                    }
                    if last_delivered_id.is_none_or(|last| {
                        let d = frame.frame_id.wrapping_sub(last);
                        d != 0 && d < 0x8000_0000
                    }) {
                        last_delivered_id = Some(frame.frame_id);
                    }
                    stats_bg.frames_received.fetch_add(1, Ordering::Relaxed);
                    stats_bg.bytes_received.fetch_add(frame.data.len() as u64, Ordering::Relaxed);
                    if ws_video_tx.try_send(frame).is_err() {
                        // RD18：本地 WebSocket 这一跳丢帧会断掉浏览器的 H.264 参考链，
                        // 以前是**完全静默**的；现在立刻向 Host 请求关键帧。
                        let _ = ctrl_tx_bg.try_send(ControlMsg::RequestKeyframe);
                    }
                }
            c = ctrl_rx.recv() => {
                    let Some(msg) = c else { break; };
                    match msg {
                        ControlMsg::Pong { sent_ms, .. } => {
                            last_pong = tokio::time::Instant::now();
                            let rtt = now_epoch_ms().saturating_sub(sent_ms);
                            *stats_bg.rtt_ms.lock().unwrap() = Some(rtt);
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "stats",
                                    "rtt_ms": rtt,
                                    "frames_received": stats_bg.frames_received.load(Ordering::Relaxed),
                                    "bytes_received": stats_bg.bytes_received.load(Ordering::Relaxed),
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::PermissionsUpdated { permissions } => {
                            let _ = ws_stat_tx.try_send(
                                json!({"type":"permissions","permissions":permissions}).to_string(),
                            );
                        }
                        ControlMsg::DisplaysList {
                            displays,
                            active_display,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "displays",
                                    "displays": displays,
                                    "active_display": active_display,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::StreamConfigApplied {
                            display,
                            max_width,
                            max_height,
                            fps,
                            bitrate_bps,
                            abr_enabled,
                            encoder_preference,
                            pixel_format,
                            transport,
                            codec,
                            color_space,
                            hdr_active,
                            fallback_reason,
                        } => {
                            if awaiting_browser_downgrade {
                                if codec != "h264" {
                                    // 仍是旧编码配置：暂不转发，等 Host 完成降级重建。
                                    last_delivered_id = None;
                                    let _ = ctrl_tx_bg.try_send(ControlMsg::RequestKeyframe);
                                    continue;
                                }
                                awaiting_browser_downgrade = false;
                            }
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "stream_config",
                                    "display": display,
                                    "max_width": max_width,
                                    "max_height": max_height,
                                    "fps": fps,
                                    "bitrate_bps": bitrate_bps,
                                    "abr_enabled": abr_enabled,
                                    "encoder_preference": encoder_preference,
                                    "pixel_format": pixel_format,
                                    "transport": transport,
                                    "codec": codec,
                                    "color_space": color_space,
                                    "hdr_active": hdr_active,
                                    "fallback_reason": fallback_reason,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::ActionResult {
                            action,
                            ok,
                            message,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "action_result",
                                    "action": action,
                                    "ok": ok,
                                    "message": message,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::ClipboardSync { text, sha256 } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "clipboard_sync",
                                    "text": text,
                                    "sha256": sha256,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::ClipboardOffer { offer } => {
                            let _ = ws_stat_tx.try_send(
                                json!({"type": "clipboard_offer", "offer": offer}).to_string(),
                            );
                        }
                        ControlMsg::ClipboardFileChunk {
                            offer_id,
                            entry_id,
                            rel_path,
                            offset,
                            total_bytes,
                            data_b64,
                            eof,
                            sha256,
                        } => {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                ws_stat_tx.send(
                                    json!({
                                        "type": "clipboard_file_chunk",
                                        "offer_id": offer_id,
                                        "entry_id": entry_id,
                                        "rel_path": rel_path,
                                        "offset": offset,
                                        "total_bytes": total_bytes,
                                        "data_b64": data_b64,
                                        "eof": eof,
                                        "sha256": sha256,
                                    })
                                    .to_string(),
                                ),
                            )
                            .await;
                        }
                        ControlMsg::ClipboardImageChunk {
                            offer_id,
                            offset,
                            total_bytes,
                            width,
                            height,
                            mime,
                            data_b64,
                            eof,
                            sha256,
                        } => {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                ws_stat_tx.send(
                                    json!({
                                        "type": "clipboard_image_chunk",
                                        "offer_id": offer_id,
                                        "offset": offset,
                                        "total_bytes": total_bytes,
                                        "width": width,
                                        "height": height,
                                        "mime": mime,
                                        "data_b64": data_b64,
                                        "eof": eof,
                                        "sha256": sha256,
                                    })
                                    .to_string(),
                                ),
                            )
                            .await;
                        }
                        ControlMsg::ClipboardTransferDone {
                            transfer_id,
                            offer_id,
                            ok,
                            saved_path,
                            message,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "clipboard_transfer_done",
                                    "transfer_id": transfer_id,
                                    "offer_id": offer_id,
                                    "ok": ok,
                                    "saved_path": saved_path,
                                    "message": message,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::SharedDirList { dirs } => {
                            let _ = ws_stat_tx.try_send(
                                json!({"type": "shared_dir_list", "dirs": dirs}).to_string(),
                            );
                        }
                        ControlMsg::SharedDirChunk {
                            transfer_id,
                            rel_path,
                            offset,
                            total_bytes,
                            data_b64,
                            eof,
                            sha256,
                        } => {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                ws_stat_tx.send(
                                    json!({
                                        "type": "shared_dir_chunk",
                                        "transfer_id": transfer_id,
                                        "rel_path": rel_path,
                                        "offset": offset,
                                        "total_bytes": total_bytes,
                                        "data_b64": data_b64,
                                        "eof": eof,
                                        "sha256": sha256,
                                    })
                                    .to_string(),
                                ),
                            )
                            .await;
                        }
                        ControlMsg::FileListResponse { dir, entries } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "file_list",
                                    "dir": dir,
                                    "entries": entries,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::FileTransferAck {
                            transfer_id,
                            accepted_offset,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "file_ack",
                                    "transfer_id": transfer_id,
                                    "accepted_offset": accepted_offset,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::FileTransferDone {
                            transfer_id,
                            ok,
                            saved_name,
                            sha256,
                            message,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "file_done",
                                    "transfer_id": transfer_id,
                                    "ok": ok,
                                    "saved_name": saved_name,
                                    "sha256": sha256,
                                    "message": message,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::FileDownloadChunk {
                            transfer_id,
                            name,
                            offset,
                            total_bytes,
                            data_b64,
                            eof,
                            sha256,
                        } => {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                ws_stat_tx.send(
                                    json!({
                                        "type": "file_download_chunk",
                                        "transfer_id": transfer_id,
                                        "name": name,
                                        "offset": offset,
                                        "total_bytes": total_bytes,
                                        "data_b64": data_b64,
                                        "eof": eof,
                                        "sha256": sha256,
                                    })
                                    .to_string(),
                                ),
                            )
                            .await;
                        }
                        ControlMsg::CursorShape {
                            visible,
                            shape_hash,
                            width,
                            height,
                            hotspot_x,
                            hotspot_y,
                            rgba_b64,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "cursor_shape",
                                    "visible": visible,
                                    "shape_hash": shape_hash.to_string(),
                                    "width": width,
                                    "height": height,
                                    "hotspot_x": hotspot_x,
                                    "hotspot_y": hotspot_y,
                                    "rgba_b64": rgba_b64,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::AudioState {
                            enabled,
                            mute_host,
                            sample_rate,
                            channels,
                            available,
                            message,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "audio_state",
                                    "enabled": enabled,
                                    "mute_host": mute_host,
                                    "sample_rate": sample_rate,
                                    "channels": channels,
                                    "available": available,
                                    "message": message,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::AudioFrame {
                            seq,
                            sample_rate,
                            channels,
                            codec,
                            data_b64,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "audio_frame",
                                    "seq": seq,
                                    "sample_rate": sample_rate,
                                    "channels": channels,
                                    "codec": codec,
                                    "data_b64": data_b64,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::MicState {
                            enabled,
                            available,
                            sample_rate,
                            channels,
                            output_device,
                            message,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "mic_state",
                                    "enabled": enabled,
                                    "available": available,
                                    "sample_rate": sample_rate,
                                    "channels": channels,
                                    "output_device": output_device,
                                    "message": message,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::PrivacyState {
                            privacy_screen,
                            privacy_mode,
                            lock_local_input,
                            supported,
                            message,
                        } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "privacy_state",
                                    "privacy_screen": privacy_screen,
                                    "privacy_mode": privacy_mode.as_str(),
                                    "lock_local_input": lock_local_input,
                                    "supported": supported,
                                    "message": message,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::HostCapabilities { capabilities } => {
                            let _ = ws_stat_tx.try_send(
                                json!({
                                    "type": "host_capabilities",
                                    "capabilities": capabilities,
                                })
                                .to_string(),
                            );
                        }
                        ControlMsg::Stop { .. } => break,
                        _ => {}
                    }
                }
                Some(n) = lost_rx.recv() => {
                    stats_bg.dropped_reassembly.store(n, Ordering::SeqCst);
                    let _ = ctrl_tx_bg.try_send(ControlMsg::RequestKeyframe);
                }
                _ = ping_tick.tick() => {
                    if last_pong.elapsed() >= Duration::from_secs(30) { break; }
                    if last_delivered_id.is_none() && started.elapsed() >= Duration::from_secs(2) {
                        let _ = ctrl_tx_bg.try_send(ControlMsg::RequestKeyframe);
                    }
                    let _ = ctrl_tx_bg.try_send(ControlMsg::Ping { seq: ping_seq, sent_ms: now_epoch_ms() });
                    ping_seq += 1;
                    // RD18：把 RTT 与浏览器解码状态回报给 Host，自适应控制器据此降档。
                    // 旧 Host 不认识这条消息也无所谓（serde 忽略未知 tag 的行为由对端决定）。
                    let _ = ctrl_tx_bg.try_send(ControlMsg::ViewerStats {
                        rtt_ms: *stats_bg.rtt_ms.lock().unwrap(),
                        decode_queue: *stats_bg.decode_queue.lock().unwrap(),
                        // RD21.15：回报重组层累计丢弃（链路丢包的真实信号，ABR 据此降档）；
                        // 旧实现报浏览器背压数，宿主 ABR 对真实丢包全盲。
                        dropped_frames: Some(
                            stats_bg.dropped_reassembly.load(Ordering::Relaxed),
                        ),
                    });
                }
            }
        }
        stats_bg.connected.store(false, Ordering::SeqCst);
        // RD21.14：泵退出 = 宿主通道已断，会话判死（见 ViewerHandle::is_finished）。
        stats_bg.host_dead.store(true, Ordering::SeqCst);
    });

    while !stop.load(Ordering::Relaxed) && !stats.host_dead.load(Ordering::Relaxed) {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
        };
        let Ok((stream, _)) = accepted else { continue };
        let _ = stream.set_nodelay(true);
        let shared_conn = shared.clone();
        tokio::spawn(async move {
            handle_local_conn(shared_conn, stream).await;
        });
    }

    async fn handle_local_conn(shared: Arc<LocalServerShared>, stream: TcpStream) {
        let req = match read_http_request(stream).await {
            Ok(r) => r,
            Err(_) => return,
        };
        // DNS Rebinding 防御：本地查看器所有路由必须严格匹配本机 Host。
        if !shared
            .expected_host
            .eq_ignore_ascii_case(req.header("host").unwrap_or(""))
        {
            let mut s = req.stream;
            let _ = s
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
        match req.path.as_str() {
            "/" => {
                // 版本/阶段由构建时注入，避免 viewer.html 再出现硬编码的过期角标。
                let csp = page_csp(req.query.as_deref(), shared.preview);
                let html = VIEWER_HTML
                    .replace("__MRD_LOCAL_TOKEN__", &shared.local_token)
                    .replace("__MRD_STOP_TOKEN__", &shared.stop_token)
                    .replace("__MRD_VERSION__", env!("CARGO_PKG_VERSION"))
                    .replace("__MRD_PHASE__", crate::PHASE);
                let frame_header = if shared.preview {
                    String::new()
                } else {
                    "X-Frame-Options: DENY\r\n".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html; charset=utf-8\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store\r\n\
                 Content-Security-Policy: {}\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 {}\
                 Referrer-Policy: no-referrer\r\n\
                 Connection: close\r\n\r\n{}",
                    html.len(),
                    csp,
                    frame_header,
                    html
                );
                let mut s = req.stream;
                let _ = s.write_all(resp.as_bytes()).await;
            }
            "/ws" => {
                // 严格 Origin 校验，防御同机恶意网页（T6）；桌面墙 sandbox 缩略页
                // （opaque origin）仅当服务端权威标志 preview=true 时放行 Origin: null。
                let origin_ok = ws_origin_allowed(
                    req.header("origin"),
                    &shared.expected_origin,
                    shared.preview,
                    req.query.as_deref(),
                );
                let Some(ws_key) = req.header("sec-websocket-key").map(str::to_string) else {
                    let mut s = req.stream;
                    let _ = s
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                };
                if !origin_ok {
                    let mut s = req.stream;
                    let _ = s
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }
                let mut stream = req.stream;
                if ws_handshake(&mut stream, &ws_key).await.is_err() {
                    return;
                }
                // 首条消息必须是携带一次性 local_token 的 auth 帧
                let authed =
                    match tokio::time::timeout(Duration::from_secs(5), ws_read_frame(&mut stream))
                        .await
                    {
                        Ok(Ok(WsFrame::Text(txt))) => serde_json::from_str::<Value>(&txt)
                            .ok()
                            .and_then(|v| {
                                if v.get("type")?.as_str()? == "auth" {
                                    Some(ct_eq_str(v.get("token")?.as_str()?, &shared.local_token))
                                } else {
                                    Some(false)
                                }
                            })
                            .unwrap_or(false),
                        _ => false,
                    };
                if !authed {
                    let _ = ws_write_frame(&mut stream, 0x8, b"").await;
                    return;
                }
                // 首帧认证通过后 local_token 才消费；stop_token 独立于 local_token，供 /stop 并发使用。
                let (Some(mut ws_video_rx), Some(mut ws_stat_rx)) = (
                    shared.ws_video_rx.lock().await.take(),
                    shared.ws_stat_rx.lock().await.take(),
                ) else {
                    let _ = ws_write_frame(&mut stream, 0x8, b"").await;
                    return;
                };
                // RD21.21：浏览器计数守卫（窗口关闭归零后重复连接可替换本会话而非报错）。
                let _browser_guard = BrowserGuard::enter(&shared.stats);
                let _ = ws_write_frame(&mut stream, 0x1, shared.welcome_json.as_bytes()).await;
                let (mut r, mut w) = stream.into_split();
                let ctrl_tx_ws = shared.ctrl_tx.clone();
                let stop_ws = shared.stop.clone();
                let stats_ws = shared.stats.clone();
                let can_control = !shared.preview && !shared.watch_only;
                if shared.preview {
                    // 桌面墙预览强制降档为低分辨率 1fps，避免缩略图占满编码资源。
                    let _ = shared.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                        preset: None,
                        max_width: Some(480),
                        max_height: Some(270),
                        max_fps: Some(1),
                        bitrate_bps: Some(300_000),
                        abr_enabled: Some(false),
                        encoder_preference: None,
                        pixel_format: None,
                    });
                }

                // 浏览器 -> Host（输入 / 关键帧请求 / 停止）
                let read_task = tokio::spawn(async move {
                    while let Ok(frame) = ws_read_frame(&mut r).await {
                        match frame {
                            WsFrame::Text(txt) => {
                                let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                                    continue;
                                };
                                let msg_type = v.get("type").and_then(Value::as_str);
                                // 服务端权威只读约束：预览会话与仅观看会话硬拒一切输入 / 远端写操作。
                                if !can_control
                                    && matches!(
                                        msg_type,
                                        Some(
                                            "input"
                                                | "system_action"
                                                | "clipboard_request"
                                                | "clipboard_pull"
                                                | "clipboard_sync"
                                                | "file_list_request"
                                                | "file_upload_begin"
                                                | "file_upload_chunk"
                                                | "file_upload_finish"
                                                | "file_transfer_cancel"
                                                | "file_download_request"
                                                | "audio_control"
                                                | "mic_control"
                                                | "mic_frame"
                                                | "privacy_control"
                                                | "gamepad_input"
                                                | "motion_input"
                                                | "switch_display"
                                                | "update_stream_config"
                                        )
                                    )
                                {
                                    continue;
                                }
                                match msg_type {
                                    Some("request_keyframe") => {
                                        let _ = ctrl_tx_ws.try_send(ControlMsg::RequestKeyframe);
                                    }
                                    Some("viewer_stats") => {
                                        // RD18：浏览器回报解码队列与背压丢帧（见 viewer.html 背压逻辑）。
                                        if let Some(q) =
                                            v.get("decode_queue").and_then(Value::as_u64)
                                        {
                                            *stats_ws.decode_queue.lock().unwrap() =
                                                Some(q.min(u32::MAX as u64) as u32);
                                        }
                                        if let Some(d) = v.get("dropped").and_then(Value::as_u64) {
                                            stats_ws
                                                .dropped_by_backpressure
                                                .store(d, Ordering::Relaxed);
                                        }
                                        if let Some(f) = v.get("rendered_fps") {
                                            *stats_ws.rendered_fps.lock().unwrap() =
                                                f.as_u64().map(|n| n.min(u32::MAX as u64) as u32);
                                        }
                                    }
                                    Some("release_all") => {
                                        if !release_inputs(&ctrl_tx_ws).await {
                                            stop_ws.store(true, Ordering::SeqCst);
                                            break;
                                        }
                                    }
                                    Some("stop") => {
                                        stop_ws.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                    Some("switch_display") => {
                                        if let Some(index) = v.get("index").and_then(Value::as_u64)
                                        {
                                            let _ =
                                                ctrl_tx_ws.try_send(ControlMsg::SwitchDisplay {
                                                    index: index as u32,
                                                });
                                        }
                                    }
                                    Some("update_stream_config") => {
                                        let _ =
                                            ctrl_tx_ws.try_send(ControlMsg::UpdateStreamConfig {
                                                preset: v
                                                    .get("preset")
                                                    .and_then(Value::as_str)
                                                    .map(str::to_string),
                                                max_width: v
                                                    .get("max_width")
                                                    .and_then(Value::as_u64)
                                                    .map(|n| n as u32),
                                                max_height: v
                                                    .get("max_height")
                                                    .and_then(Value::as_u64)
                                                    .map(|n| n as u32),
                                                max_fps: v
                                                    .get("max_fps")
                                                    .and_then(Value::as_u64)
                                                    .map(|n| n as u32),
                                                bitrate_bps: v
                                                    .get("bitrate_bps")
                                                    .and_then(Value::as_u64)
                                                    .map(|n| n as u32),
                                                abr_enabled: v
                                                    .get("abr_enabled")
                                                    .and_then(Value::as_bool),
                                                encoder_preference: v
                                                    .get("encoder_preference")
                                                    .and_then(Value::as_str)
                                                    .map(str::to_string),
                                                pixel_format: v
                                                    .get("pixel_format")
                                                    .and_then(Value::as_str)
                                                    .map(str::to_string),
                                            });
                                    }
                                    Some("system_action") => {
                                        if let Some(action) = v
                                            .get("action")
                                            .and_then(Value::as_str)
                                            .and_then(crate::session::SystemActionKind::parse)
                                        {
                                            let _ = ctrl_tx_ws
                                                .try_send(ControlMsg::SystemAction { action });
                                        }
                                    }
                                    Some("clipboard_request") => {
                                        let _ = ctrl_tx_ws.try_send(ControlMsg::ClipboardRequest);
                                    }
                                    Some("clipboard_pull") => {
                                        if let Some(offer_id) =
                                            v.get("offer_id").and_then(Value::as_str)
                                        {
                                            let _ =
                                                ctrl_tx_ws.try_send(ControlMsg::ClipboardPull {
                                                    offer_id: offer_id.to_string(),
                                                    want_files: v
                                                        .get("want_files")
                                                        .and_then(Value::as_bool)
                                                        .unwrap_or(true),
                                                    want_image: v
                                                        .get("want_image")
                                                        .and_then(Value::as_bool)
                                                        .unwrap_or(false),
                                                    entry_id: v
                                                        .get("entry_id")
                                                        .and_then(Value::as_str)
                                                        .map(ToString::to_string),
                                                });
                                        }
                                    }
                                    Some("shared_dir_list") => {
                                        let _ =
                                            ctrl_tx_ws.try_send(ControlMsg::SharedDirListRequest);
                                    }
                                    Some("shared_dir_download") => {
                                        if let (Some(tid), Some(dir_id), Some(rel_path)) = (
                                            v.get("transfer_id").and_then(Value::as_str),
                                            v.get("dir_id").and_then(Value::as_str),
                                            v.get("rel_path").and_then(Value::as_str),
                                        ) {
                                            let _ = ctrl_tx_ws.try_send(
                                                ControlMsg::SharedDirDownloadRequest {
                                                    transfer_id: tid.to_string(),
                                                    dir_id: dir_id.to_string(),
                                                    rel_path: rel_path.to_string(),
                                                },
                                            );
                                        }
                                    }
                                    Some("clipboard_sync") => {
                                        if let Some(text) = v.get("text").and_then(Value::as_str) {
                                            let sha256 = v
                                                .get("sha256")
                                                .and_then(Value::as_str)
                                                .unwrap_or("")
                                                .to_string();
                                            let _ =
                                                ctrl_tx_ws.try_send(ControlMsg::ClipboardSync {
                                                    text: text.to_string(),
                                                    sha256,
                                                });
                                        }
                                    }
                                    Some("file_list_request") => {
                                        let _ = ctrl_tx_ws.try_send(ControlMsg::FileListRequest);
                                    }
                                    Some("file_upload_begin") => {
                                        if let (Some(tid), Some(name), Some(total)) = (
                                            v.get("transfer_id").and_then(Value::as_str),
                                            v.get("name").and_then(Value::as_str),
                                            v.get("total_bytes").and_then(Value::as_u64),
                                        ) {
                                            let resume = v
                                                .get("resume")
                                                .and_then(Value::as_bool)
                                                .unwrap_or(false);
                                            let _ = ctrl_tx_ws
                                                .send(ControlMsg::FileUploadBegin {
                                                    transfer_id: tid.to_string(),
                                                    name: name.to_string(),
                                                    total_bytes: total,
                                                    resume,
                                                })
                                                .await;
                                        }
                                    }
                                    Some("file_upload_chunk") => {
                                        if let (Some(tid), Some(offset), Some(data_b64)) = (
                                            v.get("transfer_id").and_then(Value::as_str),
                                            v.get("offset").and_then(Value::as_u64),
                                            v.get("data_b64").and_then(Value::as_str),
                                        ) {
                                            let _ = ctrl_tx_ws
                                                .send(ControlMsg::FileUploadChunk {
                                                    transfer_id: tid.to_string(),
                                                    offset,
                                                    data_b64: data_b64.to_string(),
                                                })
                                                .await;
                                        }
                                    }
                                    Some("file_upload_finish") => {
                                        if let Some(tid) =
                                            v.get("transfer_id").and_then(Value::as_str)
                                        {
                                            let sha256 = v
                                                .get("sha256")
                                                .and_then(Value::as_str)
                                                .map(str::to_string);
                                            let _ = ctrl_tx_ws
                                                .send(ControlMsg::FileUploadFinish {
                                                    transfer_id: tid.to_string(),
                                                    sha256,
                                                })
                                                .await;
                                        }
                                    }
                                    Some("file_transfer_cancel") => {
                                        if let Some(tid) =
                                            v.get("transfer_id").and_then(Value::as_str)
                                        {
                                            let _ = ctrl_tx_ws.try_send(
                                                ControlMsg::FileTransferCancel {
                                                    transfer_id: tid.to_string(),
                                                },
                                            );
                                        }
                                    }
                                    Some("file_download_request") => {
                                        if let (Some(tid), Some(name)) = (
                                            v.get("transfer_id").and_then(Value::as_str),
                                            v.get("name").and_then(Value::as_str),
                                        ) {
                                            let _ = ctrl_tx_ws
                                                .send(ControlMsg::FileDownloadRequest {
                                                    transfer_id: tid.to_string(),
                                                    name: name.to_string(),
                                                })
                                                .await;
                                        }
                                    }
                                    Some("audio_control") => {
                                        let enabled = v
                                            .get("enabled")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false);
                                        let mute_host = v
                                            .get("mute_host")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false);
                                        let _ = ctrl_tx_ws.try_send(ControlMsg::AudioControl {
                                            enabled,
                                            mute_host,
                                        });
                                    }
                                    Some("mic_control") => {
                                        let enabled = v
                                            .get("enabled")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false);
                                        let output_device = v
                                            .get("output_device")
                                            .and_then(Value::as_str)
                                            .map(|s| s.to_string());
                                        let _ = ctrl_tx_ws.try_send(ControlMsg::MicControl {
                                            enabled,
                                            output_device,
                                        });
                                    }
                                    Some("mic_frame") => {
                                        let seq = v.get("seq").and_then(Value::as_u64).unwrap_or(0)
                                            as u32;
                                        let sample_rate = v
                                            .get("sample_rate")
                                            .and_then(Value::as_u64)
                                            .unwrap_or(crate::audio::AUDIO_SAMPLE_RATE as u64)
                                            as u32;
                                        let channels = v
                                            .get("channels")
                                            .and_then(Value::as_u64)
                                            .unwrap_or(crate::audio::AUDIO_CHANNELS as u64)
                                            as u8;
                                        if let Some(data_b64) =
                                            v.get("data_b64").and_then(Value::as_str)
                                        {
                                            if data_b64.len() <= 8192 {
                                                let codec = v
                                                    .get("codec")
                                                    .and_then(Value::as_str)
                                                    .unwrap_or("ima_adpcm")
                                                    .to_string();
                                                let _ = ctrl_tx_ws.try_send(ControlMsg::MicFrame {
                                                    seq,
                                                    sample_rate,
                                                    channels,
                                                    codec,
                                                    data_b64: data_b64.to_string(),
                                                });
                                            }
                                        }
                                    }
                                    Some("privacy_control") => {
                                        let privacy_screen = v
                                            .get("privacy_screen")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false);
                                        let privacy_mode = v
                                            .get("privacy_mode")
                                            .and_then(Value::as_str)
                                            .and_then(crate::privacy::PrivacyScreenMode::parse_str);
                                        let lock_local_input = v
                                            .get("lock_local_input")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false);
                                        let _ = ctrl_tx_ws.try_send(ControlMsg::PrivacyControl {
                                            privacy_screen,
                                            privacy_mode,
                                            lock_local_input,
                                        });
                                    }
                                    Some("probe_capabilities") => {
                                        let _ = ctrl_tx_ws.try_send(ControlMsg::ProbeCapabilities);
                                    }
                                    Some("gamepad_input") => {
                                        if let Some(raw_st) = v.get("state") {
                                            if let Ok(state) = serde_json::from_value::<
                                                crate::peripherals::GamepadState,
                                            >(
                                                raw_st.clone()
                                            ) {
                                                let _ = ctrl_tx_ws
                                                    .try_send(ControlMsg::GamepadInput {
                                                    state:
                                                        crate::peripherals::sanitize_gamepad_state(
                                                            state,
                                                        ),
                                                });
                                            }
                                        }
                                    }
                                    Some("motion_input") => {
                                        if let Some(raw_sample) = v.get("sample") {
                                            if let Ok(sample) = serde_json::from_value::<
                                                crate::peripherals::MotionSample,
                                            >(
                                                raw_sample.clone()
                                            ) {
                                                let _ = ctrl_tx_ws
                                                    .try_send(ControlMsg::MotionInput {
                                                    sample:
                                                        crate::peripherals::sanitize_motion_sample(
                                                            sample,
                                                        ),
                                                });
                                            }
                                        }
                                    }
                                    Some("input") => {
                                        if let Some(raw_ev) = v.get("events") {
                                            if let Ok(events) =
                                                serde_json::from_value::<Vec<InputEvent>>(
                                                    raw_ev.clone(),
                                                )
                                            {
                                                send_input_with_backpressure(
                                                    &ctrl_tx_ws,
                                                    ControlMsg::Input { events },
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            WsFrame::Close => break,
                            _ => {}
                        }
                    }
                    stop_ws.store(true, Ordering::SeqCst);
                });

                // Host -> 浏览器（视频二进制帧 + 统计文本帧）
                loop {
                    if shared.stop.load(Ordering::Relaxed)
                        || !shared.stats.connected.load(Ordering::Relaxed)
                    {
                        break;
                    }
                    tokio::select! {
                        Some(frame) = ws_video_rx.recv() => {
                            let mut buf = Vec::with_capacity(13 + frame.data.len());
                            buf.push(u8::from(frame.keyframe));
                            buf.extend_from_slice(&frame.frame_id.to_be_bytes());
                            buf.extend_from_slice(&frame.pts_us.to_be_bytes());
                            buf.extend_from_slice(&frame.data);
                            if ws_write_frame(&mut w, 0x2, &buf).await.is_err() {
                                break;
                            }
                        }
                        Some(stat) = ws_stat_rx.recv() => {
                            if ws_write_frame(&mut w, 0x1, stat.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                }
                read_task.abort();
                let _ = read_task.await;
                shared.stop.store(true, Ordering::SeqCst);
            }
            // 页面关闭（原生窗口 / 浏览器标签页都一样）时用 sendBeacon 通知本机停止会话。
            // 独立 stop_token 经 POST Body 传递 + Origin/Host 校验，且与 WS 会话并发响应。
            "/stop" => {
                let origin_ok = match req.header("origin") {
                    Some(o) => {
                        o.eq_ignore_ascii_case(&shared.expected_origin)
                            || (shared.preview && o.eq_ignore_ascii_case("null"))
                    }
                    None => true,
                };
                let body_tok = {
                    let body = String::from_utf8_lossy(&req.body);
                    body.trim().strip_prefix("token=").unwrap_or("").to_string()
                };
                let token_ok = req.method.eq_ignore_ascii_case("POST")
                    && origin_ok
                    && !body_tok.is_empty()
                    && ct_eq_str(&body_tok, &shared.stop_token);
                let mut s = req.stream;
                let resp: &[u8] = if token_ok {
                    shared.stop.store(true, Ordering::SeqCst);
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                };
                let _ = s.write_all(resp).await;
            }
            _ => {
                let mut s = req.stream;
                let _ = s
                    .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
    }

    local_token.zeroize();
    pump.abort();
    let _ = pump.await;
    let _ = release_inputs(&channel.ctrl_tx).await;
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        channel.ctrl_tx.send(ControlMsg::Stop {
            reason: "viewer_stopped".into(),
        }),
    )
    .await;
    stats.connected.store(false, Ordering::SeqCst);
}

async fn release_inputs(tx: &tokio::sync::mpsc::Sender<ControlMsg>) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_millis(250), tx.send(ControlMsg::ReleaseAll)).await,
        Ok(Ok(()))
    )
}

/// 浏览器输入消息入队：控制通道被高频鼠标移动占满时不能静默丢弃点击/按键。
/// 纯绝对移动在通道满时直接丢弃（下一帧会覆盖位置；若排队，过期坐标稍后被回放会让远端光标
/// 在多个旧位置之间乱跳），其余输入事件最多等 1s 确保送达。
async fn send_input_with_backpressure(tx: &tokio::sync::mpsc::Sender<ControlMsg>, msg: ControlMsg) {
    let is_abs_move = matches!(
        &msg,
        ControlMsg::Input { events }
            if events.len() == 1 && matches!(events[0], InputEvent::MouseMove { .. })
    );
    match tx.try_send(msg) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(msg)) if !is_abs_move => {
            let _ = tokio::time::timeout(Duration::from_millis(1000), tx.send(msg)).await;
        }
        Err(_) => {}
    }
}

struct HttpReq {
    method: String,
    /// 请求目标里 `?` 之后的原始查询串。
    query: Option<String>,
    path: String,
    headers: Vec<(String, String)>,
    /// 有界请求体（仅 `/stop` 的 `token=...` 使用，上限 4 KiB）。
    body: Vec<u8>,
    stream: TcpStream,
}

impl HttpReq {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_http_request(stream: TcpStream) -> Result<HttpReq, String> {
    tokio::time::timeout(LOCAL_HTTP_HEADER_TIMEOUT, read_http_request_inner(stream))
        .await
        .map_err(|_| "http timeout")?
}

async fn read_http_request_inner(stream: TcpStream) -> Result<HttpReq, String> {
    let mut reader = BufReader::new(stream.take(LOCAL_HTTP_MAX_HEADERS as u64));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("eof".into());
    }
    if line.len() > LOCAL_HTTP_MAX_LINE || !line.ends_with('\n') {
        return Err("request line too long".into());
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/");
    let (raw_path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (target, None),
    };
    let path = raw_path.to_string();
    let mut headers = Vec::new();
    let mut total = n;
    let mut content_length = 0usize;
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| e.to_string())?;
        total += n;
        if total > LOCAL_HTTP_MAX_HEADERS || line.len() > LOCAL_HTTP_MAX_LINE {
            return Err("header too large".into());
        }
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v
                    .parse::<usize>()
                    .map_err(|_| "bad content-length".to_string())?
                    .min(LOCAL_HTTP_MAX_BODY);
            }
            headers.push((k.to_string(), v.to_string()));
        }
        if headers.len() > 64 {
            return Err("too many headers".into());
        }
    }
    let mut body = Vec::new();
    if content_length > 0 {
        let mut limited = (&mut reader).take(content_length as u64);
        limited
            .read_to_end(&mut body)
            .await
            .map_err(|e| e.to_string())?;
    }
    let stream = reader.into_inner().into_inner();
    Ok(HttpReq {
        method,
        query,
        path,
        headers,
        body,
        stream,
    })
}

async fn ws_handshake(stream: &mut TcpStream, key: &str) -> Result<(), String> {
    let mut input = String::with_capacity(key.len() + WS_GUID.len());
    input.push_str(key.trim());
    input.push_str(WS_GUID);
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    let accept = BASE64_STD.encode(hash.as_ref());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())
}

enum WsFrame {
    Text(String),
    #[allow(dead_code)]
    Binary(Vec<u8>),
    Close,
    Other,
}

async fn ws_read_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<WsFrame, String> {
    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    let opcode = hdr[0] & 0x0f;
    let masked = hdr[1] & 0x80 != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        r.read_exact(&mut ext).await.map_err(|e| e.to_string())?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        r.read_exact(&mut ext).await.map_err(|e| e.to_string())?;
        len = u64::from_be_bytes(ext) as usize;
    }
    if len > 256 * 1024 {
        return Err("ws frame too large".into());
    }
    let mut mask = [0u8; 4];
    if masked {
        r.read_exact(&mut mask).await.map_err(|e| e.to_string())?;
    }
    let mut data = vec![0u8; len];
    r.read_exact(&mut data).await.map_err(|e| e.to_string())?;
    if masked {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    match opcode {
        0x1 => Ok(WsFrame::Text(String::from_utf8_lossy(&data).into_owned())),
        0x2 => Ok(WsFrame::Binary(data)),
        0x8 => Ok(WsFrame::Close),
        _ => Ok(WsFrame::Other),
    }
}

async fn ws_write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    tokio::time::timeout(Duration::from_secs(3), async {
        w.write_all(&frame).await?;
        w.flush().await
    })
    .await
    .map_err(|_| "viewer write timeout".to_string())?
    .map_err(|e| e.to_string())
}

/// 查看器页面 CSP。
///
/// - 普通打开（原生窗口 / `--app=` / 标签页）：`frame-ancestors 'none'`，不允许被任何页面内嵌。
/// - 桌面墙缩略格子（`?embed=1`）：不设 `frame-ancestors`。插件面板本身跑在宿主
///   `sandbox="allow-scripts"` 的 iframe 里（opaque origin），任何来源白名单都会把
///   中间那层祖先判成「不匹配」而整块拦掉。这里用三道边界替代：页面只监听回环地址、
///   令牌只存在于本会话 URL 且在首次 WS 认证后即被消费、缩略页不发送输入也不显示 HUD。
///   `connect-src` 必须显式放行 `ws://127.0.0.1:*`：沙箱 iframe 是 opaque origin，
///   单写 `'self'` 在 opaque origin 下匹配不到自身，会把缩略页的 WebSocket 连接拦掉。
const EMBED_FRAME: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' http://127.0.0.1:* ws://127.0.0.1:* ws://localhost:*; img-src 'self' data: blob:; media-src 'self' blob:";

/// `/ws` 的 Origin 校验：普通查看器必须同源；桌面墙缩略页跑在 sandbox iframe 里
/// （opaque origin），浏览器发送 `Origin: null`，仅在 WS 目标带 `preview=1` 时放行。
/// 预览会话是只读（watchOnly），且仍须通过一次性 `local_token` 认证，不会接收输入。
fn ws_origin_allowed(
    origin: Option<&str>,
    expected_origin: &str,
    preview: bool,
    _query: Option<&str>,
) -> bool {
    let origin = origin.unwrap_or("");
    if origin.eq_ignore_ascii_case(expected_origin) {
        return true;
    }
    // 只有服务端权威标志 preview=true（桌面墙缩略预览）才允许 opaque Origin: null，
    // 且该会话已由服务端硬拒所有控制类消息，不能通过 URL Query 自行“升级”为预览。
    preview && origin.eq_ignore_ascii_case("null")
}

fn page_csp(query: Option<&str>, preview: bool) -> &'static str {
    const DENY_FRAME: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors 'none'";
    let embed = query
        .map(|q| q.split('&').any(|kv| kv == "embed=1"))
        .unwrap_or(false);
    if embed && preview {
        EMBED_FRAME
    } else {
        DENY_FRAME
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn release_waits_for_capacity_but_not_forever() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(ControlMsg::RequestKeyframe).unwrap();
        assert!(!release_inputs(&tx).await);
        let (ok, _) = tokio::join!(release_inputs(&tx), rx.recv());
        assert!(ok);
        assert!(matches!(rx.recv().await, Some(ControlMsg::ReleaseAll)));
    }
    use crate::host::{start_host, HostBackends, HostOptions};
    use crate::input::{InputBackend, InputEvent};
    use crate::video::{
        BgraFrame, CaptureError, EncodeError, EncodedFrame, Encoder, EncoderKind, FrameSource,
        FrameStatus,
    };

    struct Src(BgraFrame, bool);
    impl FrameSource for Src {
        fn next_frame(&mut self, ms: u32) -> Result<FrameStatus, CaptureError> {
            std::thread::sleep(Duration::from_millis(ms.min(10) as u64));
            if !self.1 {
                self.1 = true;
                Ok(FrameStatus::Fresh)
            } else {
                Ok(FrameStatus::Unchanged)
            }
        }
        fn frame(&self) -> &BgraFrame {
            &self.0
        }
        fn has_frame(&self) -> bool {
            self.1
        }
    }
    struct Enc(u32);
    impl Encoder for Enc {
        fn kind(&self) -> EncoderKind {
            EncoderKind::Software
        }
        fn name(&self) -> &str {
            "test"
        }
        fn encode(&mut self, _: &[u8], pts: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
            let k = self.0 == 0;
            self.0 += 1;
            Ok(vec![EncodedFrame {
                data: vec![0, 0, 0, 1, if k { 0x65 } else { 0x41 }, 9, 8, 7],
                keyframe: k,
                pts_100ns: pts,
            }])
        }
        fn request_keyframe(&mut self) -> Result<(), EncodeError> {
            self.0 = 0;
            Ok(())
        }
        fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
            Ok(vec![])
        }
    }
    struct NoopInput;
    impl InputBackend for NoopInput {
        fn apply(&mut self, _: &InputEvent) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn viewer_rejects_cross_origin_ws_and_streams_over_valid_ws() {
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: false,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ..Default::default()
        };
        let mut host = start_host(
            opts,
            HostBackends {
                make_source: Box::new(|| Ok(Box::new(Src(BgraFrame::new(320, 180), false)))),
                make_encoder: Box::new(|_| Ok(Box::new(Enc(0)))),
                input_backend: Box::new(NoopInput),
                displays: vec![],
                switch_display: None,
                active_hdr: None,
                live_displays: false,
            },
        )
        .await
        .unwrap();

        let mut viewer = open_viewer(&host.invite_string, None).await.unwrap();
        let port = viewer.local_addr.port();

        // 1) 跨源 Origin 连接 /ws 必须返回 403 Forbidden
        let mut evil = TcpStream::connect(viewer.local_addr).await.unwrap();
        let evil_req = format!(
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        evil.write_all(evil_req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = evil.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("403 Forbidden"));

        // 2) GET / 获取 HTML 并提取一次性 local_token（检查强 CSP）
        let mut http = TcpStream::connect(viewer.local_addr).await.unwrap();
        let get_req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        http.write_all(get_req.as_bytes()).await.unwrap();
        let mut html_resp = Vec::new();
        http.read_to_end(&mut html_resp).await.unwrap();
        let html_str = String::from_utf8_lossy(&html_resp);
        assert!(html_str.contains("frame-ancestors 'none'"));
        // 版本角标由构建时注入，页面上不允许残留占位符或过期版本号。
        assert!(html_str.contains(concat!("v", env!("CARGO_PKG_VERSION"))));
        assert!(!html_str.contains("__MRD_VERSION__"));
        assert!(!html_str.contains("v0.5.0"));
        let marker = "const LOCAL_TOKEN = \"";
        let start = html_str.find(marker).unwrap() + marker.len();
        let end = html_str[start..].find('"').unwrap() + start;
        let local_token = &html_str[start..end];

        // 2b) 非预览会话即使 URL 带 embed=1 也不得撤掉 frame-ancestors（服务端权威 preview 标志）。
        let mut embed_http = TcpStream::connect(viewer.local_addr).await.unwrap();
        let embed_req =
            format!("GET /?preview=1&embed=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        embed_http.write_all(embed_req.as_bytes()).await.unwrap();
        let mut embed_resp = Vec::new();
        embed_http.read_to_end(&mut embed_resp).await.unwrap();
        let embed_str = String::from_utf8_lossy(&embed_resp);
        assert!(embed_str.contains("Content-Security-Policy:"));
        assert!(embed_str.contains("frame-ancestors 'none'"));
        assert!(embed_str.contains("PREVIEW_MODE"));
        assert!(embed_str.contains("max_fps: 1"));

        // 2c) 非本机 Host（DNS Rebinding）必须被拒绝
        let mut bad_host = TcpStream::connect(viewer.local_addr).await.unwrap();
        bad_host
            .write_all(b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            .await
            .unwrap();
        let mut bad_resp = Vec::new();
        bad_host.read_to_end(&mut bad_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&bad_resp).contains("403 Forbidden"));

        // 3) 合法 Origin + 合法 local_token 建立 WS 并收到 welcome 与视频帧
        let mut ws = TcpStream::connect(viewer.local_addr).await.unwrap();
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = vec![0u8; 256];
        let n = ws.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).contains("101 Switching Protocols"));

        // 发送客户端掩码 auth 帧
        let auth = json!({"type":"auth","token":local_token}).to_string();
        ws_write_client_text(&mut ws, &auth).await;

        let first = tokio::time::timeout(Duration::from_secs(3), ws_read_frame(&mut ws))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(first, WsFrame::Text(t) if t.contains("\"type\":\"welcome\"")));

        // 收到至少一帧二进制 H.264 视频
        let mut got_video = false;
        for _ in 0..8 {
            if let Ok(Ok(WsFrame::Binary(b))) =
                tokio::time::timeout(Duration::from_secs(2), ws_read_frame(&mut ws)).await
            {
                if b.len() > 13 {
                    got_video = true;
                    break;
                }
            }
        }
        assert!(got_video, "viewer WS must deliver H.264 video frames");

        viewer.stop();
        host.stop();
    }

    #[tokio::test]
    async fn viewer_direct_connects_with_password_and_rejects_wrong_password() {
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("DirectPass#9".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(
            opts,
            HostBackends {
                make_source: Box::new(|| Ok(Box::new(Src(BgraFrame::new(320, 180), false)))),
                make_encoder: Box::new(|_| Ok(Box::new(Enc(0)))),
                input_backend: Box::new(NoopInput),
                displays: vec![],
                switch_display: None,
                active_hdr: None,
                live_displays: false,
            },
        )
        .await
        .unwrap();
        let port = host.listen_addr.port();

        // 错误密码被拒且错误信息不回显密码
        let err = match open_viewer_direct(
            "127.0.0.1",
            port,
            &DirectAuth {
                password: "WrongSecret#1".into(),
                username: None,
                mode: AuthMode::Legacy,
                watch_only: false,
                trust_new_host_key: false,
            },
            TransportMode::Quic,
            WindowLaunchMode::None,
            None,
        )
        .await
        {
            Ok(_) => panic!("expected wrong password to fail"),
            Err(e) => e,
        };
        assert!(err.starts_with("invalid_token:"));
        assert!(!err.contains("WrongSecret#1"));

        // 正确密码直连成功并返回对端证书指纹与本地 URL
        let mut viewer = open_viewer_direct(
            "127.0.0.1",
            port,
            &DirectAuth {
                password: "DirectPass#9".into(),
                username: None,
                mode: AuthMode::Legacy,
                watch_only: false,
                trust_new_host_key: false,
            },
            TransportMode::Quic,
            WindowLaunchMode::None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(viewer.peer_fp, host.spki_fp);
        assert_eq!(viewer.launched_mode, "none");
        assert!(!viewer.watch_only && !viewer.preview);
        assert!(viewer.viewer_url.starts_with("http://127.0.0.1:"));
        let snap = viewer.snapshot();
        assert!(!snap.watch_only && !snap.preview);

        viewer.stop();
        host.stop();
    }

    /// 被控默认流参数可热更新（新连接 Welcome 读取最新值），且查看器握手后立即发送
    /// 初始画质预设，Host 收到后切换 StreamSnapshot 到该档位。
    #[tokio::test]
    async fn viewer_initial_preset_and_host_default_stream_hot_update() {
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("PresetPass#9".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(
            opts,
            HostBackends {
                make_source: Box::new(|| Ok(Box::new(Src(BgraFrame::new(320, 180), false)))),
                make_encoder: Box::new(|_| Ok(Box::new(Enc(0)))),
                input_backend: Box::new(NoopInput),
                displays: vec![],
                switch_display: None,
                active_hdr: None,
                live_displays: false,
            },
        )
        .await
        .unwrap();
        let port = host.listen_addr.port();

        // 热更新默认流参数：此后新连接的 Welcome 应按 1920x1080 协商。
        host.update_default_stream(1920, 1080, 60, 20_000_000);

        let mut viewer = open_viewer_direct(
            "127.0.0.1",
            port,
            &DirectAuth {
                password: "PresetPass#9".into(),
                username: None,
                mode: AuthMode::Legacy,
                watch_only: false,
                trust_new_host_key: false,
            },
            TransportMode::Quic,
            WindowLaunchMode::None,
            Some("720p30"),
        )
        .await
        .unwrap();
        assert_eq!((viewer.width, viewer.height, viewer.fps), (1920, 1080, 60));

        // 握手后应立即发出初始画质预设 UpdateStreamConfig(preset=720p30)：
        // Host 将其应用为 1280x720@30 并更新 StreamSnapshot。
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(s) = host.snapshot().stream {
                if (s.max_width, s.max_height, s.fps) == (1280, 720, 30) {
                    break;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "host did not apply viewer initial preset: {:?}",
                host.snapshot().stream
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        viewer.stop();
        host.stop();
    }

    #[test]
    fn page_csp_denies_framing_except_for_embed_wall_tiles() {
        assert!(page_csp(None, false).contains("frame-ancestors 'none'"));
        assert!(page_csp(Some("preview=1"), false).contains("frame-ancestors 'none'"));
        // 非预览会话即使带 embed=1 也不能撤掉 frame-ancestors（防 URL 自行“升级”）。
        assert!(page_csp(Some("embed=1"), false).contains("frame-ancestors 'none'"));
        // 只有服务端权威 preview=true 的桌面墙 iframe 才去掉 frame-ancestors。
        let embed = page_csp(Some("embed=1"), true);
        assert!(!embed.contains("frame-ancestors"));
        assert!(embed.contains("connect-src 'self'"));
        // opaque origin 下 'self' 匹配不到自身，必须显式放行回环 WebSocket。
        assert!(embed.contains("ws://127.0.0.1:*"));
        assert!(embed.contains("ws://localhost:*"));
    }

    #[test]
    fn ws_origin_allows_null_only_for_preview_sessions() {
        let expected = "http://127.0.0.1:5000";
        assert!(ws_origin_allowed(Some(expected), expected, false, None));
        assert!(ws_origin_allowed(
            Some(expected),
            expected,
            true,
            Some("preview=1")
        ));
        assert!(!ws_origin_allowed(Some("null"), expected, false, None));
        assert!(!ws_origin_allowed(
            Some("null"),
            expected,
            false,
            Some("preview=1&embed=1")
        ));
        assert!(ws_origin_allowed(
            Some("null"),
            expected,
            true,
            Some("embed=1")
        ));
        assert!(!ws_origin_allowed(
            Some("http://evil.example"),
            expected,
            true,
            Some("preview=1")
        ));
    }

    #[test]
    fn connect_errors_are_translated_to_actionable_hints() {
        let (h, d) = describe_viewer_connect_error(
            "10.0.0.2",
            "connect_failed: timed out after 8s (peer unreachable or RD host not running)",
        );
        assert!(h.contains("连接超时") && h.contains("10.0.0.2"), "{h}");
        assert!(d.contains("插件") && d.contains("timed out"), "{d}");

        let (h, d) =
            describe_viewer_connect_error("10.0.0.2", "handshake_timeout: host did not respond");
        assert!(h.contains("对方无响应"), "{h}");
        assert!(d.contains("握手"), "{d}");

        let (h, d) = describe_viewer_connect_error("10.0.0.2", "mesh_trust_rejected: not trusted");
        assert!(h.contains("限制"), "{h}");
        assert!(d.contains("访问密码"), "{d}");

        let (h, d) = describe_viewer_connect_error(
            "10.0.0.2",
            "host_key_changed: peer identity fingerprint changed (pinned sha256:aaa, got sha256:bbb)",
        );
        assert!(h.contains("主机指纹已变更"), "{h}");
        assert!(d.contains("信任新指纹并重连"), "{d}");
    }

    #[test]
    fn verify_or_pin_host_key_requires_explicit_confirm_to_replace() {
        let dir = std::env::temp_dir().join(format!(
            "mrd-known-hosts-test-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        let path = dir.join("known-hosts.json");
        let addr: SocketAddr = "10.0.0.3:47900".parse().unwrap();

        verify_or_pin_host_key_at(&path, &addr, "sha256:aaa", false).unwrap();
        verify_or_pin_host_key_at(&path, &addr, "sha256:aaa", false).unwrap();

        let err = verify_or_pin_host_key_at(&path, &addr, "sha256:bbb", false).unwrap_err();
        assert!(err.starts_with("host_key_changed:"), "{err}");

        verify_or_pin_host_key_at(&path, &addr, "sha256:bbb", true).unwrap();
        verify_or_pin_host_key_at(&path, &addr, "sha256:bbb", false).unwrap();
        let err2 = verify_or_pin_host_key_at(&path, &addr, "sha256:aaa", false).unwrap_err();
        assert!(err2.starts_with("host_key_changed:"), "{err2}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn window_launch_mode_parses_variants() {
        assert_eq!(
            WindowLaunchMode::parse("native"),
            Some(WindowLaunchMode::Native)
        );
        assert_eq!(WindowLaunchMode::Native.as_str(), "native");
        assert_eq!(WindowLaunchMode::parse("app"), Some(WindowLaunchMode::App));
        assert_eq!(
            WindowLaunchMode::parse("browser"),
            Some(WindowLaunchMode::Browser)
        );
        assert_eq!(
            WindowLaunchMode::parse("none"),
            Some(WindowLaunchMode::None)
        );
        assert_eq!(WindowLaunchMode::parse("invalid"), None);
    }

    #[test]
    fn preview_role_requires_watch_only_and_headless_mode() {
        // 桌面墙缩略图：仅观看 + windowMode=none。
        assert!(is_preview_role(true, WindowLaunchMode::None));
        // 正式「观看」会弹窗（native/app/browser），不是后台预览。
        assert!(!is_preview_role(true, WindowLaunchMode::Native));
        assert!(!is_preview_role(true, WindowLaunchMode::App));
        assert!(!is_preview_role(true, WindowLaunchMode::Browser));
        // 可控制会话即使无窗口也不是预览。
        assert!(!is_preview_role(false, WindowLaunchMode::None));
    }

    #[tokio::test]
    async fn native_mode_falls_back_explicitly_when_disabled_by_env() {
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: false,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("Fallback#9".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(
            opts,
            HostBackends {
                make_source: Box::new(|| Ok(Box::new(Src(BgraFrame::new(320, 180), false)))),
                make_encoder: Box::new(|_| Ok(Box::new(Enc(0)))),
                input_backend: Box::new(NoopInput),
                displays: vec![],
                switch_display: None,
                active_hdr: None,
                live_displays: false,
            },
        )
        .await
        .unwrap();
        let port = host.listen_addr.port();

        std::env::set_var("MRD_DISABLE_NATIVE_VIEWER", "1");
        let res = open_viewer_direct(
            "127.0.0.1",
            port,
            &DirectAuth {
                password: "Fallback#9".into(),
                username: None,
                mode: AuthMode::Legacy,
                watch_only: true,
                trust_new_host_key: false,
            },
            TransportMode::Quic,
            WindowLaunchMode::Native,
            None,
        )
        .await;
        std::env::remove_var("MRD_DISABLE_NATIVE_VIEWER");

        let mut viewer = res.unwrap();
        assert_eq!(viewer.launched_mode, "fallback_browser");
        assert!(viewer.viewer_url.starts_with("http://127.0.0.1:"));
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        assert_eq!(viewer.fallback_reason.as_deref(), Some("disabled_by_env"));
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        assert_eq!(
            viewer.fallback_reason.as_deref(),
            Some("unsupported_platform_non_windows")
        );
        let snap = viewer.snapshot();
        assert_eq!(snap.launched_mode, "fallback_browser");
        assert!(snap.watch_only);
        // 正式观看回退到浏览器窗口，不是桌面墙后台预览。
        assert!(!snap.preview);
        assert!(snap.fallback_reason.is_some());

        // Wave 3：回退后必须完成浏览器能力降级协商，本地 WS 收到 H.264 stream_config
        // 之前不得放行旧 HEVC/AV1 或 P010/YUV444 流。
        let port = viewer.local_addr.port();
        let mut http = TcpStream::connect(viewer.local_addr).await.unwrap();
        let get_req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        http.write_all(get_req.as_bytes()).await.unwrap();
        let mut html_resp = Vec::new();
        http.read_to_end(&mut html_resp).await.unwrap();
        let html_str = String::from_utf8_lossy(&html_resp);
        let marker = "const LOCAL_TOKEN = \"";
        let start = html_str.find(marker).unwrap() + marker.len();
        let end = html_str[start..].find('"').unwrap() + start;
        let local_token = html_str[start..end].to_string();

        let mut ws = TcpStream::connect(viewer.local_addr).await.unwrap();
        let ws_req = format!(
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(ws_req.as_bytes()).await.unwrap();
        let mut hdr = vec![0u8; 256];
        let n = ws.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).contains("101 Switching Protocols"));
        let auth = json!({"type":"auth","token":local_token}).to_string();
        ws_write_client_text(&mut ws, &auth).await;
        let mut stream_config: Option<Value> = None;
        for _ in 0..16 {
            let Ok(Ok(frame)) =
                tokio::time::timeout(Duration::from_secs(3), ws_read_frame(&mut ws)).await
            else {
                break;
            };
            if let WsFrame::Text(text) = frame {
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if v.get("type").and_then(Value::as_str) == Some("stream_config") {
                        stream_config = Some(v);
                        break;
                    }
                }
            }
        }
        let config = stream_config.expect("fallback browser must receive stream_config");
        assert_eq!(config["codec"], "h264", "config={config}");
        assert_eq!(config["pixel_format"], "nv12", "config={config}");
        assert_eq!(config["hdr_active"], false, "config={config}");

        viewer.stop();
        host.stop();
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires a Windows desktop session with D3D11 GPU + MF H.264 HW codec"]
    async fn native_viewer_session_consumes_peer_channel_without_local_ws_and_cleans_up() {
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 640,
            height: 360,
            fps: 30,
            allow_control: false,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("NativePass#9".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(
            opts,
            HostBackends {
                make_source: Box::new(|| Ok(Box::new(Src(BgraFrame::new(640, 360), false)))),
                make_encoder: Box::new(crate::win::mf::open_encoder),
                input_backend: Box::new(NoopInput),
                displays: vec![],
                switch_display: None,
                active_hdr: None,
                live_displays: false,
            },
        )
        .await
        .unwrap();
        let port = host.listen_addr.port();

        let mut viewer = open_viewer_direct(
            "127.0.0.1",
            port,
            &DirectAuth {
                password: "NativePass#9".into(),
                username: None,
                mode: AuthMode::Legacy,
                watch_only: true,
                trust_new_host_key: false,
            },
            TransportMode::Quic,
            WindowLaunchMode::Native,
            None,
        )
        .await
        .unwrap();

        assert_eq!(viewer.launched_mode, "native");
        assert!(
            viewer.viewer_url.is_empty(),
            "native viewer must not open a duplicate local WS server"
        );
        assert!(viewer.fallback_reason.is_none());

        // 等宿主通过 QUIC 推几帧并由原生查看器直接接收
        tokio::time::sleep(Duration::from_millis(600)).await;
        let snap = viewer.snapshot();
        assert!(snap.connected);
        assert!(
            snap.frames_received > 0,
            "native viewer must receive frames directly from PeerChannel"
        );
        assert_eq!(viewer.browser_count(), 1);

        viewer.stop();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(viewer.is_finished());
        host.stop();
    }

    #[test]
    fn macos_app_browser_candidates_include_system_and_user_paths() {
        let paths = macos_app_browser_candidates(Some("/Users/alice"));
        assert!(paths
            .iter()
            .any(|p| p.ends_with("Microsoft Edge.app/Contents/MacOS/Microsoft Edge")));
        assert!(paths
            .iter()
            .any(|p| p.ends_with("Google Chrome.app/Contents/MacOS/Google Chrome")));
        assert!(paths.iter().any(|p| p.starts_with("/Users/alice")));
        assert_eq!(macos_app_browser_candidates(None).len(), 4);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn shared_dir_chunk_writes_verifies_and_cleans_up_part_files() {
        let dir = std::env::temp_dir().join(format!(
            "mrd-shared-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data = b"hello shared directory";
        let sha = crate::clipboard_offer::sha256_hex(data);

        // 分块不足 EOF 时只写 .part，不返回路径。
        let p = native_shared_download_chunk(
            dir.clone(),
            "sd-1",
            "a.txt",
            0,
            data[..5].to_vec(),
            false,
            data.len() as u64,
            "",
        )
        .unwrap();
        assert!(p.is_none());

        // SHA-256 不匹配：fail-closed 且清理 .part。
        let err = native_shared_download_chunk(
            dir.clone(),
            "sd-1",
            "a.txt",
            5,
            data[5..].to_vec(),
            true,
            data.len() as u64,
            &"0".repeat(64),
        )
        .unwrap_err();
        assert!(err.contains("sha256 mismatch"), "{err}");
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(leftovers.is_empty(), "part file leaked: {leftovers:?}");

        // 缺失 SHA-256：同样拒绝并清理。
        let err = native_shared_download_chunk(
            dir.clone(),
            "sd-2",
            "a.txt",
            0,
            data.to_vec(),
            true,
            data.len() as u64,
            "",
        )
        .unwrap_err();
        assert!(err.contains("sha256"), "{err}");

        // 正常两分块：EOF 校验通过并原子落盘，不残留 .part。
        native_shared_download_chunk(
            dir.clone(),
            "sd-3",
            "a.txt",
            0,
            data[..5].to_vec(),
            false,
            data.len() as u64,
            "",
        )
        .unwrap();
        let final_path = native_shared_download_chunk(
            dir.clone(),
            "sd-3",
            "a.txt",
            5,
            data[5..].to_vec(),
            true,
            data.len() as u64,
            &sha,
        )
        .unwrap()
        .unwrap();
        assert_eq!(std::fs::read(&final_path).unwrap(), data);
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.txt".to_string()]);

        // 重名不覆盖已有文件，自动生成带序号的最终文件名。
        let final_path2 = native_shared_download_chunk(
            dir.clone(),
            "sd-4",
            "a.txt",
            0,
            data.to_vec(),
            true,
            data.len() as u64,
            &sha,
        )
        .unwrap()
        .unwrap();
        assert_ne!(final_path, final_path2);
        assert!(final_path2
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains("(1)"));

        // 越界分块/总长超限直接拒绝。
        assert!(native_shared_download_chunk(
            dir.clone(),
            "sd-5",
            "b.bin",
            0,
            vec![1, 2, 3],
            false,
            2,
            "",
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn ws_write_client_text(s: &mut TcpStream, text: &str) {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        out.push(0x81);
        assert!(bytes.len() < 126);
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&mask);
        for (i, b) in bytes.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
        s.write_all(&out).await.unwrap();
    }

    #[test]
    fn remote_clipboard_staging_path_is_filtered_from_reupload() {
        let win_path = std::path::Path::new(
            r"C:\Users\demo\AppData\Local\Temp\MobiHop\RemoteClipboard\abc123-100-1\file.txt",
        );
        let unix_path = std::path::Path::new("/tmp/MobiHop/RemoteClipboard/abc123-100-1/file.txt");
        let normal_path = std::path::Path::new(r"C:\Users\demo\Desktop\report.pdf");
        assert!(is_remote_clipboard_staging_path(win_path));
        assert!(is_remote_clipboard_staging_path(unix_path));
        assert!(!is_remote_clipboard_staging_path(normal_path));
        assert!(is_all_remote_staging(&[
            win_path.to_path_buf(),
            unix_path.to_path_buf()
        ]));
        assert!(!is_all_remote_staging(&[
            win_path.to_path_buf(),
            normal_path.to_path_buf()
        ]));
        assert!(!is_all_remote_staging(&[]));
    }
}
