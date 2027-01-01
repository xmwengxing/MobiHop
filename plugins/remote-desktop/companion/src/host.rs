//! RD3 Host 会话引擎：监听、认证、速率限制、单会话保护、动态 View/Control 同意面板、审计 JSONL 与断线释放。
//!
//! 状态机（`插件架构说明` §5）：
//! `Waiting(10min TTL)` → `StreamingView` ⇄ `StreamingControl` → `Stopped`

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::Notify;
use zeroize::Zeroize;

use crate::audit::{AuditLog, AuditRecord};
use crate::consent::{ConsentHooks, ConsentPanel};
use crate::device_account::{DeviceAccountGate, DeviceAccountOutcome, DeviceAccountVerifier};
use crate::input::{InputBackend, InputTracker};
use crate::pipeline::{self, DynamicStreamControls, EncoderFactory, PipelineConfig, SourceFactory};
use crate::session::{
    now_epoch_ms, random_token_128, AuthDecision, AuthMode, ControlMsg, DisplayDescriptor,
    EphemeralCert, Invite, PasswordGate, TokenGate, DEFAULT_TTL_MS, INVITE_EXP_NEVER,
};
use crate::transport::{Listener, PeerChannel, TransportMode, WireVideoFrame};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    Waiting,
    StreamingView,
    StreamingControl,
    Stopped,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostStatusSnapshot {
    pub session_id: String,
    pub state: HostState,
    pub listen_addr: String,
    pub panel_url: Option<String>,
    pub transport: String,
    pub display: u32,
    pub allow_control: bool,
    /// RD20：是否允许被控端操作系统账号/密码入网（默认 false）。
    pub allow_device_account_auth: bool,
    /// RD21：组网互信直控是否开启，以及当前信任集大小与规范化有序名单（供本地面板精确对账）。
    pub allow_mesh_trust: bool,
    pub trusted_peer_count: usize,
    /// Wave 3：当前真实生效的受信节点虚拟 IP 列表（已排序，与两个本地面板的期望集合同口径比对）。
    pub trusted_peer_vips: Vec<String>,
    /// RD21：协助码入网是否允许、电源动作（关机/重启）是否允许（均为热更新后的现行值）。
    pub allow_assist: bool,
    pub allow_power_actions: bool,
    /// 被控运行期间是否阻止本机进入睡眠 / 息屏 / 空闲锁屏（默认 true）。
    pub prevent_sleep: bool,
    /// Phase 4：当前运行的被控是否开启了 DSU 服务与监听端口（供设置页判断是否需要重启）。
    pub dsu_enabled: bool,
    pub dsu_port: u16,
    /// Phase 3：启动时生效的多端观摩/跟随查看器分辨率/Away Mode/隐私背景/共享目录名称。
    /// 不暴露共享目录与隐私图片的本机绝对路径。
    pub allow_multi_view: bool,
    pub follow_viewer_resolution: bool,
    pub away_mode: bool,
    pub privacy_image_configured: bool,
    pub shared_dir_names: Vec<String>,
    /// Phase 4：启动时生效的 ZakoDisplay 模式（`WIDTHxHEIGHT@HZ`）。
    pub zako_display_mode: Option<String>,
    /// RD21：当前正在看/控本机的入站会话（单会话互斥下至多 1 条，按列表结构下发）。
    pub inbound: Vec<InboundSnapshot>,
    /// RD21.6：输入注入可观测性（累计收到/失败数与最近一次失败原因；定位 SendInput 被拒）。
    pub input_received: u64,
    pub input_failed: u64,
    pub last_input_error: Option<String>,
    /// RD21.7：首次注入时采集的执行环境诊断（会话/线程桌面/完整性级别）。
    pub input_diag: Option<String>,
    pub direct_mode: bool,
    /// 会话截止时刻（epoch ms）；`0` = 尚未起算（首次成功连接之前）或不过期。
    pub expires_at_ms: u64,
    /// 协助码有效期（毫秒），从**首次成功连接**起算；`0` = 不过期。
    pub invite_ttl_ms: u64,
    pub frames_sent: u64,
    pub bytes_sent: u64,
    pub rejected_connections: u64,
    /// RD21.15：通道成功发出的数据报数（与查看器侧接收数对账定位丢失段）。
    pub datagrams_sent: u64,
    pub last_error: Option<String>,
    /// RD18：当前实际生效的推流档位（自适应降档后与启动参数不同）。
    pub stream: Option<StreamSnapshot>,
}

/// RD21：一条活跃入站会话的只读快照（面板「谁在看/控我」卡片用；不含任何凭据）。
#[derive(Debug, Clone, Serialize)]
pub struct InboundSnapshot {
    /// 入站登记 id（断开/调权用，与 Welcome 里的宿主 session_id 不是一回事）。
    pub session_id: String,
    pub peer_addr: String,
    pub connected_at_ms: u64,
    /// 仅观看会话（桌面墙单击进入）：无 control 且不可被本地授予控制权。
    pub watch_only: bool,
    /// 当前生效权限：观看=`["view"]`，控制=`["view","control"]`。
    pub permissions: Vec<String>,
}

/// 当前生效的推流参数（供 `desktop_status` / 插件面板展示，也用于真机验收取证）。
#[derive(Debug, Clone, Copy, Serialize)]
pub struct StreamSnapshot {
    pub max_width: u32,
    pub max_height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
    pub abr_enabled: bool,
    /// 源显示器的物理分辨率（自适应阶梯按它钳制；4K 档位在 1440p 源上永远达不到）。
    pub source_width: u32,
    pub source_height: u32,
}

/// Phase 3：显示布局恢复守卫（Windows 下调用 ChangeDisplaySettingsExW + pending 快照；
/// 其它平台编译为空操作，避免为 Linux/macOS 引入额外显示服务依赖）。
mod layout_guard {
    #[cfg(windows)]
    pub use crate::win::display_layout::DisplayLayoutGuard;

    #[cfg(not(windows))]
    pub struct DisplayLayoutGuard;

    #[cfg(not(windows))]
    impl DisplayLayoutGuard {
        pub fn capture() -> Self {
            Self
        }
        pub fn apply_resolution(&mut self, _width: u32, _height: u32) -> bool {
            false
        }
        pub fn restore(&mut self) {}
    }
}

/// Phase 3：启动时的共享目录名称（只保留名称，不把本机绝对路径暴露到状态快照）。
fn shared_dir_names(grants: &[crate::shared_dirs::SharedDirGrant]) -> Vec<String> {
    grants.iter().map(|g| g.name.clone()).collect()
}

pub struct HostOptions {
    pub bind_addr: SocketAddr,
    /// 写入邀请串的对外虚拟 IP（未指定时回落到监听地址 IP）。
    pub advertise_ip: Option<String>,
    pub node_id: String,
    pub display: u32,
    /// Phase 2：按标题共享单个应用窗口（Windows 走 WGC 捕获后端；`None` = 整屏 DXGI）。
    pub window_title: Option<String>,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
    pub gop: u32,
    /// 初始是否授予远程控制（默认 false = 仅查看，可在本地同意面板或 RPC 中随时授予/收回）。
    pub allow_control: bool,
    /// RD8：是否允许远端在具备控制权时执行锁屏/注销/重启/关机指令（默认 false，显式开启）。
    pub allow_power_actions: bool,
    pub transport: TransportMode,
    /// 协助码有效期（毫秒），从**首次成功连接**起算；`None` = 不过期。
    pub ttl_ms: Option<u64>,
    /// 本地审计 JSONL 路径（`None` 时用默认用户目录；测试可显式关闭或指定临时路径）。
    pub audit_path: Option<PathBuf>,
    /// RD9：文件互传安全收件箱目录（`None` 时使用默认 `MobiHop-Inbox`）。
    pub transfer_dir: Option<PathBuf>,
    /// 是否启动本机回环同意控制面板（默认 true）。
    pub enable_consent_panel: bool,
    /// RD14：设备独立访问密码（4–64 位，启用后允许组网同网设备通过虚拟 IP + 端口 + 密码直连，不免密）。
    pub access_password: Option<String>,
    /// RD20：是否允许**被控端操作系统账号/密码**入网（默认 false = 关闭）。
    ///
    /// 这是三种入网方式里权限最高的一种：开启后，任何知道本机某个操作系统账号口令的人
    /// 都能直接取得控制权（不再经过本机同意面板）。因此默认关闭、必须显式开启。
    pub allow_device_account_auth: bool,
    /// RD21：是否允许组网互信直控（`mesh_trusted` 握手，源 IP 在信任集内免密放行）。
    /// 开启时监听必须绑在组网虚拟 IP 上（由 lib 层校验），信任集经热更新可调整。
    pub allow_mesh_trust: bool,
    /// RD21：组网互信信任集（允许直控的组网设备虚拟 IP 文本，启动时注入）。
    pub trusted_peer_vips: Vec<String>,
    /// RD21：是否允许一次性协助码入网（默认 true；关闭后 TokenGate 路径全拒且拒绝签发新码）。
    pub allow_assist: bool,
    /// 被控运行期间是否阻止本机进入睡眠 / 息屏 / 空闲锁屏（默认 true）。
    ///
    /// 查看器闲置或最小化一段时间后，被控端会按系统电源计划息屏/锁屏；桌面采集切到
    /// 安全桌面后停帧（查看器保留最后一帧所以看着「正常」），`SendInput` 也被拒绝，
    /// 表现为画面正常但无法操作。开启时由 `SleepInhibitor` 保持本机唤醒。
    pub prevent_sleep: bool,
    /// RD20：设备账号校验后端（`None` = 用当前平台的默认后端）。
    ///
    /// 正常路径不需要设置；单测用它注入假后端，以便在**任何平台**上确定性地验证
    /// 失败计数 / 锁定 / 审计脱敏等与平台无关的语义。
    pub device_account_verifier: Option<Arc<dyn DeviceAccountVerifier>>,
    /// RD14：是否持续等待下一次连接（开启后单次 Viewer 断开回到 Waiting，而不是直接退出 Host；仍严格单活跃会话）。
    pub persistent: bool,
    /// Phase 3：按设备授权的只读共享目录（默认空 = 不共享任何目录）。
    pub shared_dirs: Vec<crate::shared_dirs::SharedDirGrant>,
    /// Phase 3：允许 1 个主控 + 多个只读观摩端共享同一路编码流（默认关闭，保持单会话行为）。
    pub allow_multi_view: bool,
    /// Phase 3：Away Mode（熄屏待命、会话期间保持系统运行）。
    pub away_mode: bool,
    /// Phase 3：隐私屏保自定义背景图片（BMP/PNG；None = 默认深色卡片）。
    pub privacy_image: Option<PathBuf>,
    /// Phase 3：允许主控端通过推流配置请求临时切换被控端显示器分辨率（会话结束/崩溃恢复原布局）。
    pub follow_viewer_resolution: bool,
    /// Phase 4：启用 DSU/Cemuhook UDP 服务（默认关闭，仅回环地址 127.0.0.1）。
    pub dsu_enabled: bool,
    /// Phase 4：DSU UDP 端口（默认 26760；0 仅用于测试分配临时端口）。
    pub dsu_port: u16,
    /// Phase 4：ZakoDisplay 高级显示模式（`WIDTHxHEIGHT@HZ`，竖屏 height > width）。
    pub zako_display_mode: Option<String>,
}

impl Default for HostOptions {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:0".parse().unwrap(),
            advertise_ip: None,
            node_id: "local".into(),
            display: 0,
            window_title: None,
            width: 1280,
            height: 720,
            fps: 30,
            bitrate_bps: 3_000_000,
            gop: 60,
            allow_control: false,
            allow_power_actions: false,
            transport: TransportMode::Quic,
            ttl_ms: Some(DEFAULT_TTL_MS),
            audit_path: AuditLog::default_path(),
            transfer_dir: None,
            enable_consent_panel: true,
            access_password: None,
            allow_device_account_auth: false,
            allow_mesh_trust: false,
            trusted_peer_vips: Vec::new(),
            allow_assist: true,
            prevent_sleep: true,
            device_account_verifier: None,
            persistent: false,
            shared_dirs: Vec::new(),
            allow_multi_view: false,
            away_mode: false,
            privacy_image: None,
            follow_viewer_resolution: false,
            dsu_enabled: false,
            dsu_port: crate::dsu::DSU_DEFAULT_PORT,
            zako_display_mode: None,
        }
    }
}

pub struct HostBackends {
    pub make_source: SourceFactory,
    pub make_encoder: EncoderFactory,
    pub input_backend: Box<dyn InputBackend>,
    /// RD7：可用显示器清单（用于推送给 Viewer「显示」菜单）。
    pub displays: Vec<DisplayDescriptor>,
    /// RD7：若提供，写入新索引并递增 `display_switch_seq` 即可运行时热切换采集源。
    pub switch_display: Option<Arc<AtomicU32>>,
    /// Phase 4：当前生效显示器是否为 HDR（与 `switch_display` 同步写入的序号对应的
    /// HDR 探测结果）。`None` 恒为 SDR。Host 协商时据此决定是否声明 p010。
    pub active_hdr: Option<Arc<AtomicBool>>,
    /// 真实 Windows 后端为 true：每个新会话开始时重新实时枚举显示器，避免
    /// 面板/菜单沿用 Host 启动时的旧快照（分辨率或缩放变化后尺寸不准）。
    pub live_displays: bool,
}

/// RD21：一条活跃入站会话的登记项。`control` 是该会话生效的控制权（per-session，
/// 与全局 `control_enabled` 独立：全局变更会把非 watch_only 会话同步过来，
/// watch_only 会话永远为 false）；`control_notify` 唤醒其推流循环下发 PermissionsUpdated。
#[derive(Clone)]
struct InboundEntry {
    peer_addr: String,
    connected_at_ms: u64,
    watch_only: bool,
    control: Arc<AtomicBool>,
    control_notify: Arc<Notify>,
    /// 会话级停止标志：面板断开时置 true，推流循环下一轮迭代即收尾（不依赖对端配合）。
    stop: Arc<AtomicBool>,
    ctrl_tx: tokio::sync::mpsc::Sender<ControlMsg>,
}

/// RD21.7：首次注入时采集执行环境诊断（进程会话 / 输入桌面名 / 完整性 SID）。
/// 用于区分「注入被系统接受但落到别的桌面」与「注入被完整性拦截」——真机症状是
/// 计数成功、失败为 0，但远程桌面纹丝不动（物理鼠标却正常产帧）。
#[cfg(windows)]
fn capture_input_diag() -> String {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        GetTokenInformation, TokenIntegrityLevel, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let session = crate::win::dxgi::current_session_id();
    let desktop = crate::win::dxgi::input_desktop_name().unwrap_or_else(|| "?".into());
    let integrity = unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            "?".to_string()
        } else {
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed);
            let mut buf = vec![0u8; needed.max(64) as usize];
            let ok_s = GetTokenInformation(
                token,
                TokenIntegrityLevel,
                Some(buf.as_mut_ptr() as *mut _),
                needed,
                &mut needed,
            )
            .is_ok();
            let _ = windows::Win32::Foundation::CloseHandle(token);
            if !ok_s {
                "?".to_string()
            } else {
                let label: TOKEN_MANDATORY_LABEL =
                    std::ptr::read_unaligned(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
                let mut sid_str = windows::core::PWSTR::null();
                if windows::Win32::Security::Authorization::ConvertSidToStringSidW(
                    label.Label.Sid,
                    &mut sid_str,
                )
                .is_ok()
                    && !sid_str.is_null()
                {
                    let text = sid_str.to_string().unwrap_or_else(|_| "?".into());
                    let _ = windows::Win32::Foundation::LocalFree(Some(
                        windows::Win32::Foundation::HLOCAL(sid_str.0 as *mut core::ffi::c_void),
                    ));
                    text
                } else {
                    "?".to_string()
                }
            }
        }
    };
    // 注入线程实际所属桌面与进程窗口站（与输入桌面可能不同；SendInput 只投递到线程桌面）。
    let thread_desktop = crate::win::dxgi::thread_desktop_name().unwrap_or_else(|| "?".to_string());
    let station = crate::win::dxgi::process_station_name().unwrap_or_else(|| "?".to_string());
    format!(
        "session={session} station={station} desktop={desktop} threadDesktop={thread_desktop} integrity={integrity}"
    )
}

#[cfg(not(windows))]
fn capture_input_diag() -> String {
    "n/a".into()
}

fn session_permissions(control: bool) -> Vec<String> {
    if control {
        vec!["view".to_string(), "control".to_string()]
    } else {
        vec!["view".to_string()]
    }
}

/// Phase 3：多客户端共享（1 控 + N 只读观摩）帧/控制消息广播中枢。
/// 主会话独占采集与编码，编码帧与控制响应经此分发给观摩端；观摩端的请求经 `request_tx`
/// 回到主会话统一处理，确保控制权与剪贴板/共享目录逻辑只有单一实现。
struct ViewHub {
    frames: tokio::sync::broadcast::Sender<Arc<WireVideoFrame>>,
    ctrl: tokio::sync::broadcast::Sender<ControlMsg>,
    request_tx: tokio::sync::mpsc::Sender<ControlMsg>,
    request_rx: tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<ControlMsg>>>,
}

/// 主会话实际协商出的码流档案。观摩端 Welcome 必须复用它，而不是按观摩端自身能力
/// 重新协商出另一套编解码/像素格式（否则广播码流与 Welcome 不一致会黑屏）。
#[derive(Clone)]
struct MainStreamProfile {
    codec: String,
    pixel_format: String,
    color_space: String,
    hdr_active: bool,
    fallback_reason: Option<String>,
    width: u32,
    height: u32,
    fps: u32,
    host_caps: crate::session::NegotiationCaps,
}

struct SharedState {
    session_id: String,
    listen_addr: String,
    panel_url: Mutex<Option<String>>,
    transport: String,
    display: AtomicU32,
    direct_mode: AtomicBool,
    /// RD20：是否允许被控端操作系统账号/密码入网（默认 false）。
    allow_device_account_auth: AtomicBool,
    /// RD21：组网互信开关与信任集（源虚拟 IP 文本规范形）；热更新整表替换。
    allow_mesh_trust: AtomicBool,
    /// 访问密码闸门（热更新：可增删单个闸门；活跃会话期间的翻转由 lib 层守卫拒绝）。
    password_gate: Mutex<Option<Arc<Mutex<PasswordGate>>>>,
    /// RD20：设备账号校验后端与闸门（可懒创建，支持热开启设备账号认证）。
    device_account_verifier: Option<Arc<dyn DeviceAccountVerifier>>,
    device_account_gate: Mutex<Option<Arc<Mutex<DeviceAccountGate>>>>,
    trusted_vips: Mutex<HashSet<String>>,
    /// RD21：协助码入网开关、电源动作开关（可热更新；活跃会话期间的鉴权类变更由 lib 层守卫拒绝）。
    allow_assist: AtomicBool,
    allow_power_actions: AtomicBool,
    /// 被控运行期间是否阻止本机睡眠 / 息屏 / 空闲锁屏（热更新即时生效）。
    prevent_sleep: AtomicBool,
    /// Phase 3/4 启动时冻结的选项（部分只能重启生效，状态快照供设置页提示重启）。
    allow_multi_view: bool,
    follow_viewer_resolution: bool,
    away_mode: bool,
    privacy_image_configured: bool,
    shared_dir_names: Vec<String>,
    zako_display_mode: Option<String>,
    /// RD21：活跃入站会话登记（key = 入站登记 id）。
    inbound: Mutex<HashMap<String, InboundEntry>>,
    /// RD21.6：输入注入计数与最近错误（SendInput 被系统拒绝时留痕，不再静默吞）。
    input_received: AtomicU64,
    input_failed: AtomicU64,
    last_input_error: Mutex<Option<String>>,
    /// RD21.7：首次注入诊断（进程会话/线程桌面/完整性），只采集一次。
    input_diag: Mutex<Option<String>>,
    /// 会话截止时刻（epoch ms）；`0` = 尚未起算（首次成功连接之前）或不过期。
    ///
    /// 协助码在第一次被成功用于建链之前不过期，所以这个截止时刻是**连接之后**才写入的。
    deadline_ms: AtomicU64,
    /// 协助码有效期（毫秒），从**首次成功连接**起算；`0` = 不过期。
    invite_ttl_ms: u64,
    state: Mutex<HostState>,
    last_error: Mutex<Option<String>>,
    frames_sent: AtomicU64,
    bytes_sent: AtomicU64,
    rejected_connections: AtomicU64,
    /// RD21.15：当前会话通道的数据报发送计数（会话开始时由通道 Arc 注入）。
    datagrams_sent: Mutex<Arc<AtomicU64>>,
    active_viewer: AtomicBool,
    control_enabled: AtomicBool,
    control_notify: Notify,
    /// RD18：当前生效的推流档位（自适应控制器每次变更都会写回）。
    stream: Mutex<Option<StreamSnapshot>>,
    /// 被控默认流参数（初始画质预设）：可在设置里热更新，新连接协商 Welcome 与
    /// 推流初始 PipelineConfig 都读这里，而不是启动时固定死的 opts。
    default_stream: Mutex<StreamSnapshot>,
    /// Phase 3：多客户端共享中枢（仅主会话存在期间为 Some）。
    view_hub: Mutex<Option<ViewHub>>,
    /// 观摩端因广播滞后丢帧时置位，由主会话流水线 sink 转成关键帧请求。
    observer_keyframe_req: AtomicBool,
    /// 当前主会话协商档案（供新接入观摩端 Welcome 复用）。
    main_stream_profile: Mutex<Option<MainStreamProfile>>,
    /// Phase 4：DSU/Cemuhook 共享状态与监听端口（未开启时为 None）。
    dsu_state: Option<Arc<crate::dsu::DsuState>>,
    /// 已绑定的 DSU 端口（开启时实际端口）；关闭时为 None。
    dsu_port: Option<u16>,
    /// 启动参数里的 DSU 端口（即使服务未开启也保留，供设置页对比重启）。
    dsu_configured_port: u16,
}

impl SharedState {
    fn snapshot(&self) -> HostStatusSnapshot {
        let mut trusted_sort: Vec<String> =
            self.trusted_vips.lock().unwrap().iter().cloned().collect();
        trusted_sort.sort();
        HostStatusSnapshot {
            session_id: self.session_id.clone(),
            state: *self.state.lock().unwrap(),
            listen_addr: self.listen_addr.clone(),
            panel_url: self.panel_url.lock().unwrap().clone(),
            transport: self.transport.clone(),
            display: self.display.load(Ordering::Relaxed),
            allow_control: self.control_enabled.load(Ordering::Acquire),
            allow_device_account_auth: self.allow_device_account_auth.load(Ordering::Acquire),
            allow_mesh_trust: self.allow_mesh_trust.load(Ordering::Acquire),
            trusted_peer_count: trusted_sort.len(),
            trusted_peer_vips: trusted_sort,
            allow_assist: self.allow_assist.load(Ordering::Acquire),
            allow_power_actions: self.allow_power_actions.load(Ordering::Acquire),
            prevent_sleep: self.prevent_sleep.load(Ordering::Acquire),
            dsu_enabled: self.dsu_state.is_some(),
            dsu_port: self.dsu_port.unwrap_or(self.dsu_configured_port),
            allow_multi_view: self.allow_multi_view,
            follow_viewer_resolution: self.follow_viewer_resolution,
            away_mode: self.away_mode,
            privacy_image_configured: self.privacy_image_configured,
            shared_dir_names: self.shared_dir_names.clone(),
            zako_display_mode: self.zako_display_mode.clone(),
            inbound: self
                .inbound
                .lock()
                .unwrap()
                .iter()
                .map(|(id, entry)| InboundSnapshot {
                    session_id: id.clone(),
                    peer_addr: entry.peer_addr.clone(),
                    connected_at_ms: entry.connected_at_ms,
                    watch_only: entry.watch_only,
                    permissions: session_permissions(entry.control.load(Ordering::Acquire)),
                })
                .collect(),
            input_received: self.input_received.load(Ordering::Relaxed),
            input_failed: self.input_failed.load(Ordering::Relaxed),
            last_input_error: self.last_input_error.lock().unwrap().clone(),
            input_diag: self.input_diag.lock().unwrap().clone(),
            direct_mode: self.direct_mode.load(Ordering::Acquire),
            expires_at_ms: self.deadline_ms.load(Ordering::Relaxed),
            invite_ttl_ms: self.invite_ttl_ms,
            frames_sent: self.frames_sent.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            datagrams_sent: self.datagrams_sent.lock().unwrap().load(Ordering::Relaxed),
            last_error: self.last_error.lock().unwrap().clone(),
            stream: *self.stream.lock().unwrap(),
        }
    }

    fn current_permissions(&self) -> Vec<String> {
        if self.control_enabled.load(Ordering::Acquire) {
            vec!["view".into(), "control".into()]
        } else {
            vec!["view".into()]
        }
    }
}

/// 协助码模板（不含 token）：重新生成协助码时复用同一台 Host 的连接信息。
#[derive(Clone)]
struct InviteTemplate {
    node: String,
    vip: String,
    port: u16,
    fp: String,
    perm: Vec<String>,
    transport: String,
    ttl_secs: u64,
}

/// 正在运行的 Host 会话句柄；`stop()` 或 `Drop` 会中止监听/推流、写审计并释放全部按键。
pub struct HostHandle {
    pub session_id: String,
    pub listen_addr: SocketAddr,
    pub panel_url: Option<String>,
    pub transport: TransportMode,
    pub display: u32,
    pub allow_control: bool,
    /// RD20：是否允许被控端操作系统账号/密码入网（默认 false）。
    pub allow_device_account_auth: bool,
    pub direct_mode: bool,
    pub spki_fp: String,
    /// 一次性邀请串（仅在启动时返回给调用方，不写日志）。
    pub invite_string: String,
    stop: Arc<AtomicBool>,
    shared: Arc<SharedState>,
    audit: Arc<AuditLog>,
    invite_slot: Arc<Mutex<Option<String>>>,
    /// 一次性 Token 闸门；重新生成协助码时整体轮换。
    gate: Arc<Mutex<TokenGate>>,
    /// 协助码有效期（毫秒），从**首次成功连接**起算；`None` = 不过期。
    ttl_ms: Option<u64>,
    /// 协助码模板（不含 token）。
    invite_template: Arc<Mutex<InviteTemplate>>,
    panel: Option<ConsentPanel>,
    task: Option<tokio::task::JoinHandle<()>>,
    /// 被控运行期间阻止本机睡眠 / 息屏 / 空闲锁屏的守护（受 `prevent_sleep` 开关控制）。
    sleep_inhibitor: crate::power::SleepInhibitor,
    /// Phase 4：DSU/Cemuhook UDP 服务句柄（仅在显式开启时存在）。
    dsu: Option<crate::dsu::DsuServerHandle>,
    /// Phase 4：ZakoDisplay 模式下临时切换显示模式的恢复守卫。
    zako_display_guard: Option<crate::interop::ZakoDisplayModeGuard>,
}

impl HostHandle {
    /// Host 监听任务是否仍然存活。
    ///
    /// 此前只判断 `Option<HostHandle>` 是否为 `Some`：一旦后台监听任务退出（异常结束/
    /// 被运行时回收），句柄仍留在 Companion 里，状态一直报「运行中」，再次启动被控则
    /// 命中 `session_active` 永远拉不起来。现在按 stop 标志 + 任务完成状态判定。
    pub fn is_alive(&self) -> bool {
        !self.stop.load(Ordering::Acquire) && self.task.as_ref().is_some_and(|t| !t.is_finished())
    }

    pub fn snapshot(&self) -> HostStatusSnapshot {
        self.shared.snapshot()
    }

    pub fn audit(&self) -> &Arc<AuditLog> {
        &self.audit
    }

    /// Phase 4：DSU/Cemuhook 实际监听地址（未开启时为 None）。
    pub fn dsu_addr(&self) -> Option<SocketAddr> {
        self.dsu.as_ref().map(|s| s.addr)
    }

    /// 会话截止时刻（epoch ms）；`0` = 尚未起算（首次成功连接之前）或不过期。
    pub fn expires_at_ms(&self) -> u64 {
        self.shared.deadline_ms.load(Ordering::Relaxed)
    }

    /// 协助码有效期（毫秒），从**首次成功连接**起算；`0` = 不过期。
    pub fn invite_ttl_ms(&self) -> u64 {
        self.ttl_ms.unwrap_or(0)
    }

    /// 重新生成一次性协助码：轮换 token（旧码立即失效），有效期从**新码首次成功连接**起算。
    ///
    /// 返回新的 `mrd1.…` 邀请串；失败只可能是编码失败（不会把 token 写进错误消息）。
    pub fn rotate_invite(&self) -> Result<String, String> {
        let template = self.invite_template.lock().unwrap().clone();
        let token = random_token_128();
        let invite = Invite {
            v: 1,
            node: template.node,
            vip: template.vip,
            port: template.port,
            token: token.clone(),
            fp: template.fp,
            perm: template.perm,
            exp: INVITE_EXP_NEVER,
            ttl_secs: template.ttl_secs,
            transport: template.transport,
        };
        let encoded = invite.encode().map_err(|e| e.to_string())?;
        // 换掉闸门里的 token：旧码立刻失效，失败次数计数一并重置。
        {
            let mut gate = self.gate.lock().unwrap();
            *gate = TokenGate::new(token, self.ttl_ms);
        }
        // 新码还没被用过：有效期重新从首次成功连接起算（已有活跃会话时保留原截止时刻）。
        if !self.shared.active_viewer.load(Ordering::Acquire) {
            self.shared.deadline_ms.store(0, Ordering::Relaxed);
        }
        // 同意面板同步展示新码。
        {
            let mut slot = self.invite_slot.lock().unwrap();
            if let Some(mut old) = slot.replace(encoded.clone()) {
                old.zeroize();
            }
        }
        Ok(encoded)
    }

    /// 运行时动态授予或收回远程控制权；收回时立刻通知流线程执行 `release_all()`。
    pub fn set_control_enabled(&self, enabled: bool) {
        apply_control_change(&self.shared, &self.audit, enabled);
    }

    /// RD21：是否还有活跃入站会话（设置守卫判定用）。
    pub fn has_active_inbound(&self) -> bool {
        !self.shared.inbound.lock().unwrap().is_empty()
    }

    /// RD21：按入站登记 id 调整单个会话的控制权（仅观看会话不可解锁）。
    pub fn set_session_control(&self, inbound_id: &str, enabled: bool) -> Result<(), String> {
        let entry = {
            let inbound = self.shared.inbound.lock().unwrap();
            inbound.get(inbound_id).cloned()
        };
        let Some(entry) = entry else {
            return Err("unknown_session".into());
        };
        if entry.watch_only {
            return Err("watch_only_locked".into());
        }
        entry.control.store(enabled, Ordering::Release);
        entry.control_notify.notify_one();
        self.audit.record(AuditRecord {
            ts_ms: 0,
            event: if enabled {
                "control_granted".into()
            } else {
                "control_revoked".into()
            },
            session_id: self.shared.session_id.clone(),
            peer_addr: Some(entry.peer_addr.clone()),
            display: Some(self.shared.display.load(Ordering::Relaxed)),
            permissions: Some(session_permissions(enabled)),
            frames_sent: None,
            bytes_sent: None,
            reason: Some(format!("inbound={inbound_id}")),
        });
        Ok(())
    }

    /// RD21：断开指定入站会话（向其控制通道发 Stop，推流循环收到后走正常收尾）。
    pub fn disconnect_inbound(&self, inbound_id: &str) -> bool {
        let entry = {
            let inbound = self.shared.inbound.lock().unwrap();
            inbound.get(inbound_id).cloned()
        };
        let Some(entry) = entry else {
            return false;
        };
        entry.stop.store(true, Ordering::SeqCst);
        let _ = entry.ctrl_tx.try_send(ControlMsg::Stop {
            reason: "disconnected_by_host".into(),
        });
        true
    }

    /// RD21：热更新协助/电源/防休眠开关与信任集（活跃会话期间的鉴权守卫由调用方 lib 层先行拒绝）。
    /// 返回 (allow_assist, allow_power_actions, trusted_peer_count, prevent_sleep)。
    pub fn update_settings(
        &self,
        allow_assist: Option<bool>,
        allow_power_actions: Option<bool>,
        trusted_peer_vips: Option<Vec<String>>,
        prevent_sleep: Option<bool>,
    ) -> (bool, bool, usize, bool) {
        if let Some(v) = allow_assist {
            self.shared.allow_assist.store(v, Ordering::Release);
        }
        if let Some(v) = allow_power_actions {
            self.shared.allow_power_actions.store(v, Ordering::Release);
        }
        if let Some(vips) = trusted_peer_vips {
            let normalized: HashSet<String> = vips
                .iter()
                .filter_map(|v| v.trim().parse::<std::net::IpAddr>().ok())
                .map(|ip| ip.to_string())
                .collect();
            *self.shared.trusted_vips.lock().unwrap() = normalized;
        }
        if let Some(v) = prevent_sleep {
            self.shared.prevent_sleep.store(v, Ordering::Release);
            self.sleep_inhibitor.set_enabled(v);
        }
        (
            self.shared.allow_assist.load(Ordering::Acquire),
            self.shared.allow_power_actions.load(Ordering::Acquire),
            self.shared.trusted_vips.lock().unwrap().len(),
            self.shared.prevent_sleep.load(Ordering::Acquire),
        )
    }

    /// 当前是否配置了访问密码（热更新判定用）。
    pub fn has_access_password(&self) -> bool {
        self.shared.password_gate.lock().unwrap().is_some()
    }

    /// 热更新鉴权设置：组网互信开关、设备账号认证开关、访问密码（`Some(None)` 表示
    /// 移除密码闸门，`Some(Some(pw))` 表示设置/轮换密码）。下一次建链握手立即按新值裁决。
    pub fn update_auth_settings(
        &self,
        allow_mesh_trust: Option<bool>,
        allow_device_account_auth: Option<bool>,
        access_password: Option<Option<String>>,
    ) -> Result<(), String> {
        if let Some(v) = allow_mesh_trust {
            self.shared.allow_mesh_trust.store(v, Ordering::Release);
        }
        if let Some(v) = allow_device_account_auth {
            let mut slot = self.shared.device_account_gate.lock().unwrap();
            if v && slot.is_none() {
                *slot = self
                    .shared
                    .device_account_verifier
                    .clone()
                    .map(|verifier| Arc::new(Mutex::new(DeviceAccountGate::new(verifier))));
            }
            self.shared
                .allow_device_account_auth
                .store(v, Ordering::Release);
        }
        if let Some(pw_opt) = access_password {
            let new_gate = match pw_opt {
                Some(pw) => Some(Arc::new(Mutex::new(PasswordGate::new(&pw)?))),
                None => None,
            };
            let enabled = new_gate.is_some();
            *self.shared.password_gate.lock().unwrap() = new_gate;
            self.shared.direct_mode.store(enabled, Ordering::Release);
        }
        let can_control = self.shared.password_gate.lock().unwrap().is_some()
            || self.shared.allow_mesh_trust.load(Ordering::Acquire)
            || self
                .shared
                .allow_device_account_auth
                .load(Ordering::Acquire);
        self.shared
            .control_enabled
            .store(can_control, Ordering::Release);
        Ok(())
    }

    /// 热更新被控默认流参数（插件面板「初始画质预设」保存后立即生效，新连接即按此协商）。
    pub fn update_default_stream(
        &self,
        max_width: u32,
        max_height: u32,
        fps: u32,
        bitrate_bps: u32,
    ) {
        let mut def = self.shared.default_stream.lock().unwrap();
        def.max_width = max_width;
        def.max_height = max_height;
        def.fps = fps;
        def.bitrate_bps = bitrate_bps;
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // 被控停止后立即释放防休眠，不把整机一直钉在唤醒状态。
        self.sleep_inhibitor.set_enabled(false);
        // Phase 4：停止 DSU UDP 服务并恢复 ZakoDisplay 显示模式。
        if let Some(mut dsu) = self.dsu.take() {
            dsu.stop();
        }
        self.zako_display_guard.take();
        wipe_invite_slot(&self.invite_slot);
        if let Some(mut panel) = self.panel.take() {
            panel.stop();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let mut st = self.shared.state.lock().unwrap();
        if *st != HostState::Stopped {
            *st = HostState::Stopped;
            drop(st);
            self.audit.record(AuditRecord {
                ts_ms: 0,
                event: "session_ended".into(),
                session_id: self.session_id.clone(),
                peer_addr: None,
                display: Some(self.display),
                permissions: Some(self.shared.current_permissions()),
                frames_sent: Some(self.shared.frames_sent.load(Ordering::Relaxed)),
                bytes_sent: Some(self.shared.bytes_sent.load(Ordering::Relaxed)),
                reason: Some("host_stopped".into()),
            });
        }
    }
}

impl Drop for HostHandle {
    fn drop(&mut self) {
        self.invite_string.zeroize();
        self.stop();
    }
}

fn wipe_invite_slot(slot: &Mutex<Option<String>>) {
    if let Some(mut s) = slot.lock().unwrap().take() {
        s.zeroize();
    }
}

fn apply_control_change(shared: &SharedState, audit: &AuditLog, enabled: bool) {
    let prev = shared.control_enabled.swap(enabled, Ordering::AcqRel);
    if prev == enabled {
        return;
    }
    // RD21：全局授予/收回同步到活跃入站会话（per-session 生效值）；仅观看会话被锁定，
    // 全局开关不得解锁它。各会话循环被各自的 Notify 唤醒后下发 PermissionsUpdated。
    {
        let inbound = shared.inbound.lock().unwrap();
        for entry in inbound.values() {
            if !entry.watch_only {
                entry.control.store(enabled, Ordering::Release);
                entry.control_notify.notify_one();
            }
        }
    }
    let mut st = shared.state.lock().unwrap();
    if *st == HostState::StreamingView && enabled {
        *st = HostState::StreamingControl;
    } else if *st == HostState::StreamingControl && !enabled {
        *st = HostState::StreamingView;
    }
    drop(st);
    shared.control_notify.notify_one();
    audit.record(AuditRecord {
        ts_ms: 0,
        event: if enabled {
            "control_granted".into()
        } else {
            "control_revoked".into()
        },
        session_id: shared.session_id.clone(),
        peer_addr: None,
        display: Some(shared.display.load(Ordering::Relaxed)),
        permissions: Some(shared.current_permissions()),
        frames_sent: None,
        bytes_sent: None,
        reason: None,
    });
}

struct SharedInputBackend(Arc<Mutex<Box<dyn InputBackend>>>);
impl InputBackend for SharedInputBackend {
    fn apply(&mut self, event: &crate::input::InputEvent) -> Result<(), String> {
        self.0.lock().unwrap().apply(event)
    }
}

/// 一次握手认证的裁决结果。
struct AuthVerdict {
    /// 裁决结论（沿用既有 `AuthDecision` 语义）。
    decision: AuthDecision,
    /// 回给对端的拒绝码覆盖（设备账号专用：开关关闭 / 后端不可用）。
    code_override: Option<&'static str>,
    /// 是否把这次认证结果写进审计 JSONL（设备账号认证一律不写）。
    audit: bool,
    /// 系统级故障的原始错误码（仅本机诊断用：进 `last_error`，不进网络消息、不进审计）。
    os_code: Option<i32>,
}

/// RD20：设备账号认证裁决。
///
/// - 开关未开 → `device_account_disabled`：**策略拒绝**，不计入凭据失败次数；
/// - 开关开了但平台无后端 → `device_account_unavailable`（不放行）；
/// - 账号 / 口令为空 → 按凭据无效处理（不给「参数缺失」这类可枚举信号）；
/// - 凭据无效 → `invalid_token`（与 `PasswordGate` 同一拒绝码）；
/// - 锁定中 → `auth_locked_out`（连续 5 次错误锁 60 秒，与 `PasswordGate` 同一语义）；
/// - 系统级故障 → `device_account_unavailable`：**不是**「密码错」，不计入失败次数，
///   原始系统错误码只留在本机 `last_error` 里。
fn verify_device_account(
    gate: &Option<Arc<Mutex<DeviceAccountGate>>>,
    allow_device_account_auth: bool,
    peer_key: &str,
    username: Option<&str>,
    password: Option<&str>,
    now_ms: u64,
) -> AuthVerdict {
    if !allow_device_account_auth {
        // 开关未开启：策略拒绝，不计入凭据失败次数。
        return AuthVerdict {
            decision: AuthDecision::InvalidToken,
            code_override: Some("device_account_disabled"),
            audit: false,
            os_code: None,
        };
    }
    let Some(gate) = gate else {
        // 开关开了但当前平台没有可用后端：如实上报「不可用」，绝不放行。
        return AuthVerdict {
            decision: AuthDecision::InvalidToken,
            code_override: Some("device_account_unavailable"),
            audit: false,
            os_code: None,
        };
    };
    let user = username.unwrap_or("").trim();
    let pw = password.unwrap_or("");
    if user.is_empty() || pw.is_empty() {
        return AuthVerdict {
            decision: AuthDecision::InvalidToken,
            code_override: None,
            audit: false,
            os_code: None,
        };
    }
    let outcome = gate.lock().unwrap().verify_for(peer_key, user, pw, now_ms);
    match outcome {
        DeviceAccountOutcome::Accepted => AuthVerdict {
            decision: AuthDecision::Accepted,
            code_override: None,
            audit: false,
            os_code: None,
        },
        DeviceAccountOutcome::InvalidCredentials => AuthVerdict {
            decision: AuthDecision::InvalidToken,
            code_override: None,
            audit: false,
            os_code: None,
        },
        DeviceAccountOutcome::LockedOut => AuthVerdict {
            decision: AuthDecision::LockedOut,
            code_override: None,
            audit: false,
            os_code: None,
        },
        DeviceAccountOutcome::Unavailable { code, os_code } => {
            // 系统级故障如实上报：拒绝码稳定、不含账号信息；原始错误码只留在本机状态里。
            let _ = code;
            AuthVerdict {
                decision: AuthDecision::InvalidToken,
                code_override: Some("device_account_unavailable"),
                audit: false,
                os_code,
            }
        }
    }
}

/// 启动 Host 监听并生成每会话自签证书、SPKI Pin、一次性邀请串、可选访问密码闸门与本机同意面板。
pub async fn start_host(opts: HostOptions, backends: HostBackends) -> Result<HostHandle, String> {
    // Phase 3：若上次临时修改过被控端分辨率但进程异常退出，启动时先恢复原始显示模式并清理快照。
    #[cfg(windows)]
    if let Some(saved) =
        tokio::task::spawn_blocking(crate::win::display_layout::DisplayLayoutGuard::recover_pending)
            .await
            .unwrap_or(None)
    {
        crate::log_diag(&format!(
            "[rd-display] recovered pending display layout ({}x{}@{})",
            saved.width, saved.height, saved.display_frequency
        ));
    }
    // Wave 4：ZakoDisplay 模式切换也持久化 pending 快照，异常退出后启动时恢复。
    if let Some(saved) = tokio::task::spawn_blocking(crate::interop::recover_zako_display_pending)
        .await
        .unwrap_or(None)
    {
        crate::log_diag(&format!(
            "[rd-zako] recovered pending display mode for {} ({}x{}@{})",
            saved.device_name, saved.width, saved.height, saved.display_frequency
        ));
    }
    let password_gate = match opts.access_password.as_deref() {
        Some(pw) => Some(Arc::new(Mutex::new(PasswordGate::new(pw)?))),
        None => None,
    };
    let device_account_verifier = opts
        .device_account_verifier
        .clone()
        .or_else(crate::device_account::platform_verifier);
    // RD20：设备账号闸门只在**显式开启**时才创建；平台不支持时也不创建（该模式直接被拒）。
    let device_account_gate = if opts.allow_device_account_auth {
        device_account_verifier
            .clone()
            .map(|v| Arc::new(Mutex::new(DeviceAccountGate::new(v))))
    } else {
        None
    };
    let direct_mode = password_gate.is_some();
    let persistent = opts.persistent || direct_mode;
    let allow_multi_view = opts.allow_multi_view;
    let follow_viewer_resolution = opts.follow_viewer_resolution;
    let shared_dir_names = shared_dir_names(&opts.shared_dirs);
    let privacy_image_configured = opts.privacy_image.is_some();
    // Phase 4：仅在显式请求且检测到 ZakoDisplay 时切换其显示模式；失败直接阻止启动并回滚。
    let zako_spec = opts.zako_display_mode.clone();
    let zako_display_guard = tokio::task::spawn_blocking(move || {
        crate::interop::prepare_zako_mode_if_requested(zako_spec.as_deref())
    })
    .await
    .map_err(|e| format!("zako display mode task failed: {e}"))??;

    // P1-2：常驻直连 Host 使用持久化身份证书（SPKI 指纹跨重启稳定），
    // Viewer 端据此做 known-hosts TOFU 固定，防止主动 MITM 窃取访问密码/系统口令。
    let identity_path = crate::session::default_identity_path();
    let cert = tokio::task::spawn_blocking(move || EphemeralCert::load_or_generate(&identity_path))
        .await
        .map_err(|e| format!("identity load task failed: {e}"))??;
    let spki_fp = cert.fp.clone();
    let listener = Listener::bind(opts.transport, opts.bind_addr, &cert).await?;
    let listen_addr = listener.local_addr();
    // Phase 4：DSU/Cemuhook 默认关闭；显式开启时只绑定回环地址，失败则整个 Host 启动失败。
    let (dsu, dsu_state, dsu_port) = if opts.dsu_enabled {
        let state = crate::dsu::DsuState::new();
        let bind = SocketAddr::from(([127, 0, 0, 1], opts.dsu_port));
        let server = crate::dsu::start_dsu_server(bind, state.clone())
            .await
            .map_err(|e| format!("start DSU server failed: {e}"))?;
        let port = server.addr.port();
        (Some(server), Some(Arc::new(state)), Some(port))
    } else {
        (None, None, None)
    };
    let token = random_token_128();
    let session_id = format!("mrd-{}", &random_token_128()[..10]);
    let ttl_ms = opts.ttl_ms;
    let ttl_secs = ttl_ms.map(|ms| ms / 1000).unwrap_or(0);

    let vip = opts
        .advertise_ip
        .clone()
        .unwrap_or_else(|| listen_addr.ip().to_string());
    let perm = if opts.allow_control {
        vec!["view".to_string(), "control".to_string()]
    } else {
        vec!["view".to_string()]
    };
    let invite = Invite {
        v: 1,
        node: opts.node_id.clone(),
        vip,
        port: listen_addr.port(),
        token: token.clone(),
        fp: cert.fp.clone(),
        perm,
        // 协助码在首次成功连接之前不过期：邀请串里不再带生成时刻的绝对截止时间。
        exp: INVITE_EXP_NEVER,
        ttl_secs,
        transport: opts.transport.as_str().to_string(),
    };
    let invite_string = invite.encode().map_err(|e| e.to_string())?;
    let invite_template = Arc::new(Mutex::new(InviteTemplate {
        node: opts.node_id.clone(),
        vip: invite.vip.clone(),
        port: invite.port,
        fp: invite.fp.clone(),
        perm: invite.perm.clone(),
        transport: invite.transport.clone(),
        ttl_secs,
    }));

    let audit = Arc::new(AuditLog::open(opts.audit_path.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(SharedState {
        session_id: session_id.clone(),
        listen_addr: listen_addr.to_string(),
        panel_url: Mutex::new(None),
        transport: opts.transport.as_str().to_string(),
        display: AtomicU32::new(opts.display),
        direct_mode: AtomicBool::new(direct_mode),
        allow_device_account_auth: AtomicBool::new(opts.allow_device_account_auth),
        allow_mesh_trust: AtomicBool::new(opts.allow_mesh_trust),
        password_gate: Mutex::new(password_gate),
        device_account_verifier,
        device_account_gate: Mutex::new(device_account_gate),
        trusted_vips: Mutex::new(
            opts.trusted_peer_vips
                .iter()
                .filter_map(|v| v.trim().parse::<std::net::IpAddr>().ok())
                .map(|ip| ip.to_string())
                .collect(),
        ),
        allow_assist: AtomicBool::new(opts.allow_assist),
        allow_power_actions: AtomicBool::new(opts.allow_power_actions),
        prevent_sleep: AtomicBool::new(opts.prevent_sleep),
        allow_multi_view,
        follow_viewer_resolution,
        away_mode: opts.away_mode,
        privacy_image_configured,
        shared_dir_names,
        zako_display_mode: opts.zako_display_mode.clone(),
        inbound: Mutex::new(HashMap::new()),
        input_received: AtomicU64::new(0),
        input_failed: AtomicU64::new(0),
        last_input_error: Mutex::new(None),
        input_diag: Mutex::new(None),
        // 截止时刻在**首次成功连接**时才起算（协助码在连接前不过期）。
        deadline_ms: AtomicU64::new(0),
        invite_ttl_ms: ttl_ms.unwrap_or(0),
        state: Mutex::new(HostState::Waiting),
        last_error: Mutex::new(None),
        frames_sent: AtomicU64::new(0),
        bytes_sent: AtomicU64::new(0),
        rejected_connections: AtomicU64::new(0),
        datagrams_sent: Mutex::new(Arc::new(AtomicU64::new(0))),
        active_viewer: AtomicBool::new(false),
        control_enabled: AtomicBool::new(opts.allow_control),
        control_notify: Notify::new(),
        stream: Mutex::new(Some(StreamSnapshot {
            max_width: opts.width,
            max_height: opts.height,
            fps: opts.fps,
            bitrate_bps: opts.bitrate_bps,
            abr_enabled: true,
            source_width: 0,
            source_height: 0,
        })),
        default_stream: Mutex::new(StreamSnapshot {
            max_width: opts.width,
            max_height: opts.height,
            fps: opts.fps,
            bitrate_bps: opts.bitrate_bps,
            abr_enabled: true,
            source_width: 0,
            source_height: 0,
        }),
        view_hub: Mutex::new(None),
        observer_keyframe_req: AtomicBool::new(false),
        main_stream_profile: Mutex::new(None),
        dsu_state,
        dsu_port,
        dsu_configured_port: opts.dsu_port,
    });
    let invite_slot = Arc::new(Mutex::new(Some(invite_string.clone())));

    let panel = if opts.enable_consent_panel {
        let s_snap = shared.clone();
        let s_ctrl = shared.clone();
        let a_ctrl = audit.clone();
        let stop_cb = stop.clone();
        let inv_cb = invite_slot.clone();
        let p = ConsentPanel::start(ConsentHooks {
            snapshot: Arc::new(move || s_snap.snapshot()),
            set_control: Arc::new(move |en| apply_control_change(&s_ctrl, &a_ctrl, en)),
            stop_session: Arc::new(move || {
                stop_cb.store(true, Ordering::SeqCst);
                wipe_invite_slot(&inv_cb);
            }),
            audit: audit.clone(),
            invite_slot: invite_slot.clone(),
        })
        .await?;
        *shared.panel_url.lock().unwrap() = Some(p.url.clone());
        Some(p)
    } else {
        None
    };
    let panel_url = panel.as_ref().map(|p| p.url.clone());

    audit.record(AuditRecord {
        ts_ms: 0,
        event: "host_started".into(),
        session_id: session_id.clone(),
        peer_addr: None,
        display: Some(opts.display),
        permissions: Some(shared.current_permissions()),
        frames_sent: None,
        bytes_sent: None,
        reason: Some(format!("transport={}", opts.transport.as_str())),
    });

    let gate = Arc::new(Mutex::new(TokenGate::new(token, ttl_ms)));
    let make_source_arc = Arc::new(Mutex::new(backends.make_source));
    let make_encoder_arc = Arc::new(Mutex::new(backends.make_encoder));
    let input_backend_arc = Arc::new(Mutex::new(backends.input_backend));
    let displays_shared = backends.displays;
    let switch_display_shared = backends.switch_display;
    let active_hdr_shared = backends.active_hdr;
    let live_displays = backends.live_displays;

    let task = {
        let stop = stop.clone();
        let shared = shared.clone();
        let audit = audit.clone();
        let invite_slot = invite_slot.clone();
        let session_id = session_id.clone();
        // 闸门要与 HostHandle 共享：重新生成协助码时要整体轮换它。
        let gate = gate.clone();
        tokio::spawn(async move {
            let listener = Arc::new(listener);
            let mut fail_streak = 0u32;
            // Hello 读取放入有界并发任务（16 路），避免慢连接串行阻塞 accept 循环 5 秒。
            let hello_slots = Arc::new(tokio::sync::Semaphore::new(16));
            let (hello_tx, mut hello_rx) =
                tokio::sync::mpsc::channel::<(PeerChannel, ControlMsg)>(16);
            let mut pending_conn: Option<(PeerChannel, ControlMsg)> = None;
            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                // 协助码在首次成功连接之前不过期，所以这里只看**已起算**的截止时刻
                // （`deadline_ms == 0` 表示尚未连接过，或配置为「不过期」）。
                let deadline_ms = shared.deadline_ms.load(Ordering::Relaxed);
                if deadline_ms != 0
                    && !shared.active_viewer.load(Ordering::Relaxed)
                    && now_epoch_ms() >= deadline_ms
                {
                    if persistent {
                        wipe_invite_slot(&invite_slot);
                    } else {
                        *shared.last_error.lock().unwrap() = Some("invite_expired".into());
                        wipe_invite_slot(&invite_slot);
                        audit.record(AuditRecord {
                            ts_ms: 0,
                            event: "session_ended".into(),
                            session_id: session_id.clone(),
                            peer_addr: None,
                            display: Some(opts.display),
                            permissions: None,
                            frames_sent: Some(0),
                            bytes_sent: Some(0),
                            reason: Some("invite_expired".into()),
                        });
                        break;
                    }
                }
                if pending_conn.is_none() {
                    let mut channel = match tokio::select! {
                        res = listener.accept() => res,
                        Some(pair) = hello_rx.recv() => {
                            pending_conn = Some(pair);
                            continue;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                    } {
                        Ok(ch) => ch,
                        Err(_) => {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            continue;
                        }
                    };
                    let Ok(permit) = hello_slots.clone().try_acquire_owned() else {
                        tokio::spawn(async move {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::Reject {
                                    code: "busy".into(),
                                    message: "too many pending handshakes".into(),
                                })
                                .await;
                        });
                        continue;
                    };
                    let tx = hello_tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let hello =
                            tokio::time::timeout(Duration::from_secs(5), channel.ctrl_rx.recv())
                                .await
                                .ok()
                                .flatten();
                        match hello {
                            Some(msg @ ControlMsg::Hello { .. }) => {
                                let _ = tx.send((channel, msg)).await;
                            }
                            _ => {
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::Reject {
                                        code: "bad_hello".into(),
                                        message: "expected hello message".into(),
                                    })
                                    .await;
                            }
                        }
                    });
                    continue;
                }
                let (channel, hello) = pending_conn.take().unwrap();
                let peer = channel.peer_addr.to_string();

                // P1-3：有活跃会话时，仅放行「同源 IP 的常驻重连」进入认证阶段
                // （认证通过后才会优雅抢占旧会话）；其余来源直接拒绝，未认证连接无法踢人。
                if shared.active_viewer.load(Ordering::Acquire) {
                    let incoming_ip = channel.peer_addr.ip().to_string();
                    let same_ip = shared.inbound.lock().unwrap().values().any(|entry| {
                        entry
                            .peer_addr
                            .parse::<SocketAddr>()
                            .map(|sa| sa.ip().to_string())
                            .unwrap_or_else(|_| entry.peer_addr.clone())
                            == incoming_ip
                    });
                    let allow_same_ip_auth =
                        persistent && !channel.peer_addr.ip().is_loopback() && same_ip;
                    if !allow_same_ip_auth && !allow_multi_view {
                        shared.rejected_connections.fetch_add(1, Ordering::Relaxed);
                        audit.record(AuditRecord {
                            ts_ms: 0,
                            event: "session_busy_rejected".into(),
                            session_id: session_id.clone(),
                            peer_addr: Some(peer),
                            display: Some(opts.display),
                            permissions: None,
                            frames_sent: None,
                            bytes_sent: None,
                            reason: Some("session_busy".into()),
                        });
                        tokio::spawn(async move {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::Reject {
                                    code: "session_busy".into(),
                                    message: "host already has an active viewer session".into(),
                                })
                                .await;
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        });
                        continue;
                    }
                }
                let Some(ControlMsg::Hello {
                    protocol,
                    token: candidate,
                    password,
                    username,
                    auth_mode,
                    watch_only: requested_watch_only,
                    viewer_name,
                    capabilities: viewer_caps,
                    ..
                }) = Some(hello)
                else {
                    shared.rejected_connections.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if protocol != 1 {
                    shared.rejected_connections.fetch_add(1, Ordering::Relaxed);
                    let _ = channel
                        .ctrl_tx
                        .send(ControlMsg::Reject {
                            code: "unsupported_protocol".into(),
                            message: format!("unsupported protocol {protocol}"),
                        })
                        .await;
                    continue;
                }

                let now_ms = now_epoch_ms();
                // RD20：认证模式。握手未声明模式 = 旧逻辑（有 password 走设备访问密码，
                // 否则走一次性 token）；旧 Viewer 不带新字段时行为逐字节不变。
                let mode = match auth_mode.as_deref() {
                    None => AuthMode::Legacy,
                    Some(raw) => match AuthMode::parse(raw) {
                        Some(m) => m,
                        // 非法模式单独拒绝（与凭据错误区分，便于对端定位自己的配置问题）。
                        None => {
                            shared.rejected_connections.fetch_add(1, Ordering::Relaxed);
                            fail_streak = fail_streak.saturating_add(1);
                            // 协议级错误不涉及任何凭据：不进审计。
                            tokio::time::sleep(Duration::from_millis(
                                300 * fail_streak.min(5) as u64,
                            ))
                            .await;
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::Reject {
                                    code: "unsupported_auth_mode".into(),
                                    message: "unsupported authentication mode".into(),
                                })
                                .await;
                            continue;
                        }
                    },
                };
                let gate_now = shared.device_account_gate.lock().unwrap().clone();
                let password_gate_now = shared.password_gate.lock().unwrap().clone();
                let mut verdict = match mode {
                    AuthMode::DeviceAccount => {
                        let allow_now = shared.allow_device_account_auth.load(Ordering::Acquire);
                        let peer_key = channel.peer_addr.ip().to_string();
                        let gate_for_auth = gate_now.clone();
                        let mut user_for_auth = username.clone();
                        let mut pw_for_auth = password.clone();
                        match tokio::task::spawn_blocking(move || {
                            let verdict = verify_device_account(
                                &gate_for_auth,
                                allow_now,
                                &peer_key,
                                user_for_auth.as_deref(),
                                pw_for_auth.as_deref(),
                                now_ms,
                            );
                            if let Some(u) = user_for_auth.as_mut() {
                                u.zeroize();
                            }
                            if let Some(p) = pw_for_auth.as_mut() {
                                p.zeroize();
                            }
                            verdict
                        })
                        .await
                        {
                            Ok(v) => v,
                            Err(_) => AuthVerdict {
                                decision: AuthDecision::InvalidToken,
                                code_override: Some("device_account_unavailable"),
                                audit: false,
                                os_code: None,
                            },
                        }
                    }
                    AuthMode::MeshTrusted => {
                        // RD21 组网互信：不验任何凭据，只认「监听绑组网 VIP + 源地址在信任集」。
                        // 信任集为空/开关关闭一律拒绝；拒绝原因用稳定码便于面板定位配置问题。
                        let src_ip = channel.peer_addr.ip().to_string();
                        let trusted = shared.allow_mesh_trust.load(Ordering::Acquire)
                            && shared.trusted_vips.lock().unwrap().contains(&src_ip);
                        AuthVerdict {
                            decision: if trusted {
                                AuthDecision::Accepted
                            } else {
                                AuthDecision::InvalidToken
                            },
                            code_override: if trusted {
                                None
                            } else {
                                Some("mesh_trust_rejected")
                            },
                            audit: true,
                            os_code: None,
                        }
                    }
                    AuthMode::AccessPassword => {
                        let pw = password.as_deref().filter(|s| !s.is_empty());
                        match (pw, &password_gate_now) {
                            (Some(pw), Some(pg)) => AuthVerdict {
                                decision: pg.lock().unwrap().verify(pw, now_ms),
                                code_override: None,
                                audit: true,
                                os_code: None,
                            },
                            _ => AuthVerdict {
                                decision: AuthDecision::InvalidToken,
                                code_override: None,
                                audit: true,
                                os_code: None,
                            },
                        }
                    }
                    AuthMode::Legacy => {
                        if let Some(pw) = password.as_deref().filter(|s| !s.is_empty()) {
                            match &password_gate_now {
                                Some(pg) => AuthVerdict {
                                    decision: pg.lock().unwrap().verify(pw, now_ms),
                                    code_override: None,
                                    audit: true,
                                    os_code: None,
                                },
                                None => AuthVerdict {
                                    decision: AuthDecision::InvalidToken,
                                    code_override: None,
                                    audit: true,
                                    os_code: None,
                                },
                            }
                        } else if !candidate.is_empty() {
                            // RD21：协助码入网可被被控端设置关闭，关闭时 token 路径全拒。
                            if !shared.allow_assist.load(Ordering::Acquire) {
                                AuthVerdict {
                                    decision: AuthDecision::InvalidToken,
                                    code_override: Some("assist_disabled"),
                                    audit: true,
                                    os_code: None,
                                }
                            } else {
                                AuthVerdict {
                                    decision: gate.lock().unwrap().verify(&candidate, now_ms),
                                    code_override: None,
                                    audit: true,
                                    os_code: None,
                                }
                            }
                        } else {
                            // 禁止免密连接
                            AuthVerdict {
                                decision: AuthDecision::InvalidToken,
                                code_override: None,
                                audit: true,
                                os_code: None,
                            }
                        }
                    }
                };
                // 旧逻辑里「走了一次性 token」这一事实只影响有效期的起算点。
                let used_token = mode == AuthMode::Legacy
                    && password.as_deref().filter(|s| !s.is_empty()).is_none()
                    && !candidate.is_empty();

                // 凭据只驻留内存：裁决完成后立即清零，绝不进入日志 / 审计 / 错误消息。
                let mut candidate = candidate;
                let mut password = password;
                let mut username = username;
                candidate.zeroize();
                if let Some(mut p) = password.take() {
                    p.zeroize();
                }
                if let Some(mut u) = username.take() {
                    u.zeroize();
                }

                // Phase 3：开启多客户端共享且主会话仍活跃时，允许只读观摩端复用同一邀请链接。
                // TokenGate 已校验候选令牌摘要与主会话一致（错误候选仍返回 invalid_token），
                // 这里把「正确令牌的重放」放行；随后 observer_role 分支强制只读、不可抢占控制权。
                if allow_multi_view
                    && mode == AuthMode::Legacy
                    && used_token
                    && verdict.decision == AuthDecision::AlreadyUsed
                    && shared.active_viewer.load(Ordering::Acquire)
                {
                    verdict.decision = AuthDecision::Accepted;
                    verdict.audit = true;
                }

                if verdict.decision != AuthDecision::Accepted {
                    let code = verdict
                        .code_override
                        .unwrap_or_else(|| verdict.decision.code())
                        .to_string();
                    shared.rejected_connections.fetch_add(1, Ordering::Relaxed);
                    fail_streak = fail_streak.saturating_add(1);
                    // RD20：设备账号认证的**成功与失败都不写审计 JSONL**
                    // （账号名与凭据结果都不得落盘），只有会话生命周期事件照旧记录。
                    if verdict.audit {
                        audit.record(AuditRecord {
                            ts_ms: 0,
                            event: "auth_rejected".into(),
                            session_id: session_id.clone(),
                            peer_addr: Some(peer),
                            display: Some(opts.display),
                            permissions: None,
                            frames_sent: None,
                            bytes_sent: None,
                            reason: Some(code.clone()),
                        });
                    }
                    // 失败退避限速（防快速暴力探测）：延迟 Reject 放到独立任务里，
                    // 不阻塞主接受循环（否则连续错误尝试会堵死所有新连接）。
                    let reject_tx = channel.ctrl_tx.clone();
                    let cod_for_reject = code.clone();
                    let delay_ms = 300 * fail_streak.min(5) as u64;
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        let _ = reject_tx
                            .send(ControlMsg::Reject {
                                code: cod_for_reject.clone(),
                                message: format!("authentication rejected: {cod_for_reject}"),
                            })
                            .await;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    });
                    // RD20：系统级故障（如权限不足 / 域不可达）在本机状态里如实留痕，
                    // 但**只**留稳定错误码 + 原始系统码，绝不含账号名或凭据。
                    if let Some(os_code) = verdict.os_code {
                        *shared.last_error.lock().unwrap() =
                            Some(format!("device_account_unavailable:os_{os_code}"));
                    }
                    if !persistent
                        && verdict.audit
                        && (verdict.decision == AuthDecision::LockedOut
                            || verdict.decision == AuthDecision::Expired)
                    {
                        *shared.last_error.lock().unwrap() = Some(code);
                        wipe_invite_slot(&invite_slot);
                        break;
                    }
                    continue;
                }

                // 首次成功连接：会话有效期从这一刻起算（协助码在连接前不过期）。
                // 一次性协助码用掉之后 deadline 由闸门给出；密码直连则按同一 TTL 从此刻计时。
                if shared.deadline_ms.load(Ordering::Relaxed) == 0 {
                    let deadline = if used_token {
                        gate.lock().unwrap().deadline_ms()
                    } else {
                        ttl_ms.map(|ttl| now_ms.saturating_add(ttl))
                    };
                    if let Some(deadline) = deadline {
                        shared.deadline_ms.store(deadline, Ordering::Relaxed);
                    }
                }

                // Phase 3：显式开启多客户端共享时，已存在主会话期间的新连接作为只读观摩端接入，
                // 不得抢占/踢掉主会话，也不改变主会话的控制权。
                let observer_role =
                    allow_multi_view && shared.active_viewer.load(Ordering::Acquire);
                let watch_only = requested_watch_only || observer_role;
                // P1-3 认证通过后的单会话保护：同源 IP 重连先优雅通知旧会话退出并短等释放；
                // 其它来源在已有活跃会话时明确拒绝 session_busy。
                if shared.active_viewer.load(Ordering::Acquire)
                    && !observer_role
                    && persistent
                    && !channel.peer_addr.ip().is_loopback()
                {
                    let incoming_ip = channel.peer_addr.ip().to_string();
                    let preempted = {
                        let map = shared.inbound.lock().unwrap();
                        let mut matched = false;
                        for entry in map.values() {
                            let existing_ip = entry
                                .peer_addr
                                .parse::<SocketAddr>()
                                .map(|sa| sa.ip().to_string())
                                .unwrap_or_else(|_| entry.peer_addr.clone());
                            if existing_ip == incoming_ip {
                                entry.stop.store(true, Ordering::SeqCst);
                                let _ = entry.ctrl_tx.try_send(ControlMsg::Stop {
                                    reason: "reconnected_by_same_peer".into(),
                                });
                                matched = true;
                            }
                        }
                        matched
                    };
                    if preempted {
                        crate::log_diag(&format!(
                            "[rd-host] same-IP reconnect from {incoming_ip}, waiting for stale session teardown"
                        ));
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(3000);
                        while shared.active_viewer.load(Ordering::Acquire)
                            && tokio::time::Instant::now() < deadline
                        {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
                if !observer_role
                    && shared
                        .active_viewer
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                {
                    shared.rejected_connections.fetch_add(1, Ordering::Relaxed);
                    audit.record(AuditRecord {
                        ts_ms: 0,
                        event: "session_busy_rejected".into(),
                        session_id: session_id.clone(),
                        peer_addr: Some(peer),
                        display: Some(opts.display),
                        permissions: None,
                        frames_sent: None,
                        bytes_sent: None,
                        reason: Some("session_busy".into()),
                    });
                    let _ = channel
                        .ctrl_tx
                        .send(ControlMsg::Reject {
                            code: "session_busy".into(),
                            message: "host already has an active viewer session".into(),
                        })
                        .await;
                    continue;
                }
                fail_streak = 0;
                if !observer_role && allow_multi_view {
                    let (frames, _) = tokio::sync::broadcast::channel(256);
                    let (ctrl, _) = tokio::sync::broadcast::channel(256);
                    let (request_tx, request_rx) = tokio::sync::mpsc::channel(64);
                    *shared.view_hub.lock().unwrap() = Some(ViewHub {
                        frames,
                        ctrl,
                        request_tx,
                        request_rx: tokio::sync::Mutex::new(Some(request_rx)),
                    });
                }
                if (used_token || !persistent) && !allow_multi_view {
                    wipe_invite_slot(&invite_slot);
                }

                // RD21：入站登记。本会话生效控制权独立于全局开关：watch_only 恒 false，
                // 其余初始值 = 全局 control_enabled，随后全局变更或面板按会话调整都会改它。
                let inbound_id = format!("in-{}", &random_token_128()[..10]);
                let session_control = Arc::new(AtomicBool::new(
                    !watch_only && shared.control_enabled.load(Ordering::Acquire),
                ));
                let session_notify = Arc::new(Notify::new());
                let session_stop = Arc::new(AtomicBool::new(false));
                shared.inbound.lock().unwrap().insert(
                    inbound_id.clone(),
                    InboundEntry {
                        peer_addr: peer.clone(),
                        connected_at_ms: now_ms,
                        watch_only,
                        control: session_control.clone(),
                        control_notify: session_notify.clone(),
                        stop: session_stop.clone(),
                        ctrl_tx: channel.ctrl_tx.clone(),
                    },
                );

                let src_clone = make_source_arc.clone();
                let enc_clone = make_encoder_arc.clone();
                let session_backends = HostBackends {
                    make_source: Box::new(move || (src_clone.lock().unwrap())()),
                    make_encoder: Box::new(move |cfg| (enc_clone.lock().unwrap())(cfg)),
                    input_backend: Box::new(SharedInputBackend(input_backend_arc.clone())),
                    displays: displays_shared.clone(),
                    switch_display: switch_display_shared.clone(),
                    active_hdr: active_hdr_shared.clone(),
                    live_displays,
                };

                let perms_now = session_permissions(session_control.load(Ordering::Acquire));
                // 连接建立时读取最新的「初始画质预设」：运行中保存的设置对新连接立即生效。
                let def = *shared.default_stream.lock().unwrap();
                #[allow(unused_mut)]
                let mut host_caps = crate::session::NegotiationCaps::h264_baseline(
                    def.max_width,
                    def.max_height,
                    def.fps,
                    1,
                );
                // Wave 4：Host 原生支持 Opus 音频（采集为 PCM16 后直编 Opus），必须在 Welcome
                // 能力里声明，否则原生查看器无法得知可启用 Opus 上行/下行。
                host_caps = host_caps.with_opus_audio();
                // Phase 5：仅在实测本机 Media Foundation HEVC 硬件编码可用时声明 HEVC 能力；
                // 对端不支持或任一门禁不通过时，negotiate_profile 自动回退 H.264。
                #[cfg(windows)]
                if crate::win::mf::probe_hevc_hardware_encode_verified() {
                    host_caps =
                        host_caps.with_verified_hevc(def.max_width, def.max_height, def.fps);
                }
                #[cfg(windows)]
                if crate::win::native_enc::av1_hardware_supported() {
                    host_caps = host_caps.with_verified_av1(def.max_width, def.max_height, def.fps);
                }
                // Phase 4：当前显示器为 HDR 时在能力里声明 p010（双端都声明才透传）。
                let display_is_hdr = active_hdr_shared
                    .as_ref()
                    .map(|h| h.load(Ordering::Acquire))
                    .unwrap_or(false);
                if display_is_hdr {
                    // 只有硬件 HEVC 编码器实测支持 P010/Main10 才声明 HDR 输出，
                    // 否则协商直接落到 NV12 SDR，避免握完手才发现只能输出 8 位。
                    #[cfg(windows)]
                    if crate::win::mf::probe_hevc_hardware_encode_p010_verified() {
                        host_caps = host_caps.with_p010_codec("hevc");
                    }
                    #[cfg(windows)]
                    if crate::win::native_enc::av1_hardware_supported() {
                        host_caps = host_caps.with_p010_codec("av1");
                    }
                }
                let negotiated =
                    crate::session::negotiate_profile(&host_caps, viewer_caps.as_ref());
                // Phase 2：从 Viewer 扩展能力读取 Opus 音频与目标峰值亮度。
                let viewer_audio_opus = viewer_caps
                    .as_ref()
                    .map(|c| {
                        c.audio_codecs
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case("opus"))
                    })
                    .unwrap_or(false);
                let viewer_peak_nits = viewer_caps
                    .as_ref()
                    .map(|c| c.preferred_peak_nits)
                    .unwrap_or(0);
                let negotiated_codec = crate::video::VideoCodec::parse(&negotiated.codec)
                    .unwrap_or(crate::video::VideoCodec::H264);
                // Windows 4:4:4 呈现依赖 HEVC RExt/AYUV 解码链路；若本次会话没协商到 HEVC，
                // 即便 Viewer 声明了能力也不能接收 4:4:4，避免 H.264 444 黑屏。
                let viewer_supports_yuv444 =
                    session_supports_yuv444(negotiated_codec, viewer_caps.as_ref());
                if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                    let viewer_hevc = viewer_caps
                        .as_ref()
                        .and_then(|c| c.codecs.iter().find(|c| c.codec == "hevc"))
                        .map(|c| c.pixel_formats.clone())
                        .unwrap_or_default();
                    crate::log_diag(&format!(
                        "[rd-host] negotiate codec={} viewer_hevc_fmts={:?} yuv444={}",
                        negotiated_codec.as_str(),
                        viewer_hevc,
                        viewer_supports_yuv444
                    ));
                }
                let hdr_negotiated = negotiated.hdr_passthrough && display_is_hdr;
                let main_color_space = if hdr_negotiated {
                    "bt2020-pq".to_string()
                } else {
                    "bt709-sdr".to_string()
                };
                if !observer_role {
                    *shared.main_stream_profile.lock().unwrap() = Some(MainStreamProfile {
                        codec: negotiated_codec.as_str().to_string(),
                        pixel_format: negotiated.pixel_format.clone(),
                        color_space: main_color_space.clone(),
                        hdr_active: hdr_negotiated,
                        fallback_reason: negotiated.fallback_reason.clone(),
                        width: def.max_width,
                        height: def.max_height,
                        fps: def.fps,
                        host_caps: host_caps.clone(),
                    });
                }
                let main_profile = if observer_role {
                    shared.main_stream_profile.lock().unwrap().clone()
                } else {
                    None
                };
                let welcome_caps = main_profile
                    .as_ref()
                    .map(|p| p.host_caps.clone())
                    .unwrap_or_else(|| host_caps.clone());
                let welcome = ControlMsg::Welcome {
                    session_id: session_id.clone(),
                    display: opts.display,
                    codec: main_profile
                        .as_ref()
                        .map(|p| p.codec.clone())
                        .unwrap_or_else(|| negotiated_codec.as_str().to_string()),
                    width: main_profile
                        .as_ref()
                        .map(|p| p.width)
                        .unwrap_or(def.max_width),
                    height: main_profile
                        .as_ref()
                        .map(|p| p.height)
                        .unwrap_or(def.max_height),
                    fps: main_profile.as_ref().map(|p| p.fps).unwrap_or(def.fps),
                    permissions: perms_now.clone(),
                    // 仅对携带扩展能力的新端回传 capabilities，对旧端保持原样零破坏。
                    capabilities: viewer_caps.map(|_| welcome_caps),
                    pixel_format: main_profile
                        .as_ref()
                        .map(|p| p.pixel_format.clone())
                        .unwrap_or_else(|| negotiated.pixel_format.clone()),
                    color_space: main_profile
                        .as_ref()
                        .map(|p| p.color_space.clone())
                        .unwrap_or_else(|| main_color_space.clone()),
                    hdr_active: main_profile
                        .as_ref()
                        .map(|p| p.hdr_active)
                        .unwrap_or(hdr_negotiated),
                    fallback_reason: main_profile
                        .as_ref()
                        .and_then(|p| p.fallback_reason.clone())
                        .or_else(|| negotiated.fallback_reason.clone()),
                };
                if channel.ctrl_tx.send(welcome).await.is_err() {
                    shared.inbound.lock().unwrap().remove(&inbound_id);
                    if !observer_role {
                        shared.active_viewer.store(false, Ordering::Release);
                        if !persistent {
                            break;
                        }
                    }
                    continue;
                }

                if !observer_role {
                    *shared.state.lock().unwrap() = if session_control.load(Ordering::Acquire) {
                        HostState::StreamingControl
                    } else {
                        HostState::StreamingView
                    };
                }
                audit.record(AuditRecord {
                    ts_ms: 0,
                    event: "viewer_connected".into(),
                    session_id: session_id.clone(),
                    peer_addr: Some(peer.clone()),
                    display: Some(opts.display),
                    permissions: Some(perms_now),
                    frames_sent: None,
                    bytes_sent: None,
                    // RD20：设备账号认证**不写**「用了哪种凭据」的痕迹（账号名 / 凭据结果都不落盘）。
                    reason: match mode {
                        AuthMode::DeviceAccount => None,
                        AuthMode::MeshTrusted => Some("mesh_trusted".into()),
                        _ => Some(if used_token { "invite" } else { "password" }.into()),
                    },
                });

                // Phase 3：观摩端只接收主会话广播的帧与控制消息，不采集、不编码、不注入输入。
                // 共享目录按观摩端自身设备名/来源地址单独鉴权，不回退到主会话身份，避免越权。
                let shared_dirs_session = Arc::new(crate::shared_dirs::SharedDirSet::new(
                    opts.shared_dirs.clone(),
                ));
                if observer_role {
                    let shared_o = shared.clone();
                    let stop_o = session_stop.clone();
                    let inbound_o = inbound_id.clone();
                    let viewer_o = viewer_name.clone();
                    let peer_o = peer.clone();
                    let shared_dirs_o = shared_dirs_session.clone();
                    tokio::spawn(async move {
                        run_observer_session(
                            channel,
                            shared_o,
                            inbound_o,
                            stop_o,
                            viewer_o,
                            peer_o,
                            shared_dirs_o,
                        )
                        .await;
                    });
                    continue;
                }

                // 在后台运行本次推流 + 输入循环，同时主循环继续拒绝第 2 个连接。
                let shared_s = shared.clone();
                let stop_s = stop.clone();
                let audit_s = audit.clone();
                let pcfg = PipelineConfig {
                    fps: def.fps,
                    max_width: def.max_width,
                    max_height: def.max_height,
                    bitrate_bps: def.bitrate_bps,
                    gop: def.fps.saturating_mul(30).max(1),
                    preference: crate::video::EncoderPreference::Auto,
                    // 默认 4:2:0；Viewer 打开「清晰文字」时经 UpdateStreamConfig 切 4:4:4。
                    // Phase 4：双端协商透传且显示器为 HDR 时，初始格式为 P010。
                    pixel_format: if negotiated.hdr_passthrough && display_is_hdr {
                        crate::video::PixelFormat::P010
                    } else {
                        crate::video::PixelFormat::Nv12
                    },
                    codec: negotiated_codec,
                };
                let transfer_dir = opts
                    .transfer_dir
                    .clone()
                    .unwrap_or_else(crate::file_transfer::default_inbox_dir);
                let client_cursor = negotiated.client_cursor;
                let hdr_passthrough = negotiated.hdr_passthrough;
                let shared_dirs_for_session = shared_dirs_session.clone();
                let privacy_image_session = opts.privacy_image.clone();
                tokio::spawn(async move {
                    run_streaming_session(
                        channel,
                        peer,
                        session_backends,
                        pcfg,
                        client_cursor,
                        hdr_passthrough,
                        viewer_supports_yuv444,
                        viewer_audio_opus,
                        viewer_peak_nits,
                        session_control,
                        session_notify,
                        session_stop,
                        inbound_id,
                        viewer_name,
                        shared_dirs_for_session,
                        transfer_dir,
                        persistent,
                        shared_s,
                        stop_s,
                        audit_s,
                        privacy_image_session,
                        follow_viewer_resolution,
                    )
                    .await;
                });
            }
            *shared.state.lock().unwrap() = HostState::Stopped;
        })
    };

    // 被控运行期间保持本机唤醒（防止闲置/最小化查看器期间被控端息屏、锁屏导致
    // 采集停帧且 SendInput 被安全桌面拒绝）；宿主停止或 Drop 时由守护自动释放。
    let sleep_inhibitor =
        crate::power::SleepInhibitor::new_with_away(opts.prevent_sleep, opts.away_mode);

    Ok(HostHandle {
        session_id,
        listen_addr,
        panel_url,
        transport: opts.transport,
        display: opts.display,
        allow_control: opts.allow_control,
        allow_device_account_auth: opts.allow_device_account_auth,
        direct_mode,
        spki_fp,
        invite_string,
        stop,
        shared,
        audit,
        invite_slot,
        gate,
        ttl_ms,
        invite_template,
        panel,
        task: Some(task),
        sleep_inhibitor,
        dsu,
        zako_display_guard,
    })
}

/// Phase 1：等待编码线程产生新的「真实生效」配置回报，返回
/// `(codec, color_space, hdr_active, fallback_reason)`。
/// 超时未回报时不得谎报 HDR：回落到 SDR 标签并附带 `encoder_not_ready`。
async fn wait_stream_applied(
    controls: &DynamicStreamControls,
    prev_seq: u64,
    timeout: Duration,
) -> (String, String, bool, Option<String>) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if controls.applied_seq.load(Ordering::Acquire) != prev_seq {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return (
                String::new(),
                "bt709-sdr".into(),
                false,
                Some("encoder_not_ready".into()),
            );
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let (codec, _fmt, transfer, reason, _seq) = controls.applied_snapshot();
    (
        codec.as_str().to_string(),
        transfer.color_space_label().to_string(),
        transfer != crate::video::HdrTransfer::Sdr,
        reason,
    )
}

fn viewer_caps_support_yuv444(caps: Option<&crate::session::NegotiationCaps>) -> bool {
    caps.is_some_and(|caps| {
        caps.codecs
            .iter()
            .filter(|codec| codec.codec == "hevc")
            .any(|codec| codec.pixel_formats.iter().any(|f| f == "yuv444"))
    })
}

fn session_supports_yuv444(
    codec: crate::video::VideoCodec,
    caps: Option<&crate::session::NegotiationCaps>,
) -> bool {
    codec == crate::video::VideoCodec::Hevc && viewer_caps_support_yuv444(caps)
}

struct HostClipUpload {
    rel_path: String,
    file: std::fs::File,
    total_bytes: u64,
    written: u64,
}

fn clipboard_fingerprint(
    paths: &[PathBuf],
    image: Option<&crate::clipboard_offer::ClipboardImageData>,
) -> String {
    let files = crate::clipboard::files_fingerprint(paths);
    let img = image
        .map(|i| crate::clipboard_offer::sha256_hex(&i.data))
        .unwrap_or_default();
    format!("{files}|{img}")
}

/// 以 48 KiB 分块异步流式发送共享目录文件，发送进程内实时计算 SHA-256 并在 EOF 附带。
#[allow(clippy::too_many_arguments)]
fn spawn_shared_dir_stream(
    mut file: std::fs::File,
    total: u64,
    _permit: tokio::sync::OwnedSemaphorePermit,
    ctrl_tx: tokio::sync::mpsc::Sender<ControlMsg>,
    qdelay: Arc<AtomicU32>,
    congested: Option<Arc<AtomicBool>>,
    stop: Arc<AtomicBool>,
    gstop: Arc<AtomicBool>,
    control: Arc<AtomicBool>,
    transfer_id: String,
    rel_path: String,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _permit = _permit;
        use base64::Engine;
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        let mut offset = 0u64;
        loop {
            if stop.load(Ordering::Relaxed)
                || gstop.load(Ordering::Relaxed)
                || !control.load(Ordering::Relaxed)
            {
                break;
            }
            if let Some(c) = &congested {
                while (c.load(Ordering::Relaxed)
                    || (qdelay.load(Ordering::Relaxed) != u32::MAX
                        && qdelay.load(Ordering::Relaxed) >= 80)
                    || ctrl_tx.capacity() < 16)
                    && !stop.load(Ordering::Relaxed)
                    && !gstop.load(Ordering::Relaxed)
                    && control.load(Ordering::Relaxed)
                {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            } else {
                while qdelay.load(Ordering::Relaxed) != u32::MAX
                    && qdelay.load(Ordering::Relaxed) >= 80
                    && !stop.load(Ordering::Relaxed)
                {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }
            let read_res = tokio::task::spawn_blocking(move || {
                use std::io::Read;
                let mut buf = vec![0u8; crate::file_transfer::FILE_CHUNK_BYTES];
                let r = file.read(&mut buf);
                (file, buf, r)
            })
            .await;
            let Ok((returned, buf, r)) = read_res else {
                break;
            };
            file = returned;
            let Ok(n) = r else { break };
            hasher.update(&buf[..n]);
            let eof = n == 0 || offset + n as u64 >= total;
            let sha = if eof {
                Some(
                    hasher
                        .clone()
                        .finalize()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect(),
                )
            } else {
                None
            };
            if ctrl_tx
                .send(ControlMsg::SharedDirChunk {
                    transfer_id: transfer_id.clone(),
                    rel_path: rel_path.clone(),
                    offset,
                    total_bytes: total,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(&buf[..n]),
                    eof,
                    sha256: sha,
                })
                .await
                .is_err()
            {
                break;
            }
            offset += n as u64;
            if eof {
                break;
            }
        }
    })
}

/// 仅允许只读观摩端接收的非敏感状态消息白名单。
fn is_hub_broadcast_msg(msg: &ControlMsg) -> bool {
    matches!(
        msg,
        ControlMsg::DisplaysList { .. }
            | ControlMsg::StreamConfigApplied { .. }
            | ControlMsg::HostCapabilities { .. }
            | ControlMsg::PrivacyState { .. }
            | ControlMsg::CursorShape { .. }
            | ControlMsg::CodecSwitchAck { .. }
    )
}

/// 使用单个 `spawn_blocking` 顺序读盘线程 + 64 KiB 原始二进制分块向低优先级 `bulk_tx` 流式推送。
/// 消除旧版每块一次 `spawn_blocking` 线程切换与 +38% Base64 膨胀；Host 与 Viewer 对称共用。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_clipboard_file(
    bulk_tx: tokio::sync::mpsc::Sender<crate::transport::BulkMsg>,
    ctrl_tx: tokio::sync::mpsc::Sender<ControlMsg>,
    cancel: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    control: Arc<AtomicBool>,
    offer_id: String,
    entry_id: String,
    rel_path: String,
    path: PathBuf,
    total_bytes: u64,
) {
    use sha2::Digest;
    use std::io::Read;
    let started = std::time::Instant::now();
    crate::log_diag(&format!(
        "[rd-clip-pull] stream start id={offer_id} entry={entry_id} total={total_bytes}"
    ));
    let (read_tx, mut read_rx) =
        tokio::sync::mpsc::channel::<Result<(u64, Vec<u8>, bool, Option<String>), String>>(16);
    let cancel_rd = cancel.clone();
    let stop_rd = stop.clone();
    let gstop_rd = global_stop.clone();
    let control_rd = control.clone();
    let path_rd = path.clone();
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut file = match std::fs::File::open(&path_rd) {
            Ok(f) => f,
            Err(e) => {
                let _ = read_tx.blocking_send(Err(format!("open failed: {e}")));
                return;
            }
        };
        let mut hasher = sha2::Sha256::new();
        let mut offset = 0u64;
        let chunk_size = crate::clipboard_offer::CLIPBOARD_BINARY_CHUNK_BYTES;
        let mut buf = vec![0u8; chunk_size];
        loop {
            if cancel_rd.load(Ordering::Acquire)
                || stop_rd.load(Ordering::Relaxed)
                || gstop_rd.load(Ordering::Relaxed)
                || !control_rd.load(Ordering::Relaxed)
            {
                return;
            }
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    let _ = read_tx.blocking_send(Err(format!("read failed: {e}")));
                    return;
                }
            };
            if n > 0 {
                hasher.update(&buf[..n]);
            }
            let eof = n == 0 || offset + n as u64 >= total_bytes;
            let sha = if eof {
                Some(
                    hasher
                        .clone()
                        .finalize()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect(),
                )
            } else {
                None
            };
            let data = if n == 0 {
                Vec::new()
            } else {
                buf[..n].to_vec()
            };
            if read_tx.blocking_send(Ok((offset, data, eof, sha))).is_err() {
                return;
            }
            offset += n as u64;
            if eof {
                return;
            }
        }
    });

    let mut sent = 0u64;
    while let Some(item) = read_rx.recv().await {
        if cancel.load(Ordering::Acquire)
            || stop.load(Ordering::Relaxed)
            || global_stop.load(Ordering::Relaxed)
            || !control.load(Ordering::Relaxed)
        {
            crate::log_diag(&format!(
                "[rd-clip-pull] stream aborted id={offer_id} entry={entry_id} sent={sent}/{total_bytes} elapsed_ms={}",
                started.elapsed().as_millis()
            ));
            cancel.store(true, Ordering::Release);
            drop(read_rx);
            let _ = reader_task.await;
            return;
        }
        let (offset, data, eof, sha256) = match item {
            Ok(v) => v,
            Err(e) => {
                crate::log_diag(&format!(
                    "[rd-clip-pull] stream read error id={offer_id} entry={entry_id}: {e}"
                ));
                let _ = ctrl_tx
                    .send(ControlMsg::ClipboardTransferDone {
                        transfer_id: entry_id,
                        offer_id,
                        ok: false,
                        saved_path: None,
                        message: e,
                    })
                    .await;
                return;
            }
        };
        let n = data.len() as u64;
        if bulk_tx
            .send(crate::transport::BulkMsg::FileChunk {
                offer_id: offer_id.clone(),
                entry_id: entry_id.clone(),
                rel_path: rel_path.clone(),
                offset,
                total_bytes,
                data,
                eof,
                sha256,
            })
            .await
            .is_err()
        {
            crate::log_diag(&format!(
                "[rd-clip-pull] stream closed id={offer_id} entry={entry_id} sent={sent}/{total_bytes}"
            ));
            cancel.store(true, Ordering::Release);
            drop(read_rx);
            let _ = reader_task.await;
            return;
        }
        sent = sent.saturating_add(n);
        if eof {
            let elapsed_ms = started.elapsed().as_millis().max(1);
            let mbps = (sent as f64 * 8.0) / (elapsed_ms as f64 * 1000.0);
            crate::log_diag(&format!(
                "[rd-clip-pull] stream done id={offer_id} entry={entry_id} bytes={sent} elapsed_ms={elapsed_ms} mbps={mbps:.2}"
            ));
            let _ = reader_task.await;
            return;
        }
    }
    let _ = reader_task.await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_clipboard_image(
    bulk_tx: tokio::sync::mpsc::Sender<crate::transport::BulkMsg>,
    cancel: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    control: Arc<AtomicBool>,
    offer_id: String,
    image: crate::clipboard_offer::ClipboardImageData,
) {
    let total_bytes = image.data.len() as u64;
    let sha = crate::clipboard_offer::sha256_hex(&image.data);
    let mut offset = 0usize;
    loop {
        if cancel.load(Ordering::Acquire)
            || stop.load(Ordering::Relaxed)
            || global_stop.load(Ordering::Relaxed)
            || !control.load(Ordering::Relaxed)
        {
            break;
        }
        let end =
            (offset + crate::clipboard_offer::CLIPBOARD_BINARY_CHUNK_BYTES).min(image.data.len());
        let eof = end >= image.data.len();
        let data = image.data[offset..end].to_vec();
        if bulk_tx
            .send(crate::transport::BulkMsg::ImageChunk {
                offer_id: offer_id.clone(),
                offset: offset as u64,
                total_bytes,
                width: image.width,
                height: image.height,
                mime: image.mime.clone(),
                data,
                eof,
                sha256: if eof { Some(sha.clone()) } else { None },
            })
            .await
            .is_err()
        {
            break;
        }
        offset = end;
        if eof {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
/// Phase 3：只读观摩会话循环。
///
/// 观摩端不运行采集/编码，只订阅主会话的广播帧与控制消息；自身允许的只读请求
/// （文本/文件/图片剪贴板、共享目录、关键帧）转发给主会话统一处理。
async fn run_observer_session(
    mut channel: PeerChannel,
    shared: Arc<SharedState>,
    inbound_id: String,
    session_stop: Arc<AtomicBool>,
    viewer_name: String,
    peer_addr: String,
    shared_dirs: Arc<crate::shared_dirs::SharedDirSet>,
) {
    let shared_dir_downloads = Arc::new(tokio::sync::Semaphore::new(2));
    let observer_control = Arc::new(AtomicBool::new(true));
    let hub_subs = {
        let hub = shared.view_hub.lock().unwrap();
        hub.as_ref()
            .map(|h| (h.frames.subscribe(), h.ctrl.subscribe()))
    };
    let Some((mut frame_rx, mut ctrl_sub)) = hub_subs else {
        let _ = channel
            .ctrl_tx
            .send(ControlMsg::Stop {
                reason: "shared_session_ended".into(),
            })
            .await;
        shared.inbound.lock().unwrap().remove(&inbound_id);
        return;
    };
    loop {
        let request_tx = {
            shared
                .view_hub
                .lock()
                .unwrap()
                .as_ref()
                .map(|h| h.request_tx.clone())
        };
        tokio::select! {
            biased;
            frame = frame_rx.recv() => match frame {
                Ok(frame) => {
                    if channel.video_tx.try_send((*frame).clone()).is_err() {
                        // 观摩端队列满：通知主会话尽快补关键帧，避免断参考链花屏。
                        shared.observer_keyframe_req.store(true, Ordering::Relaxed);
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    shared.observer_keyframe_req.store(true, Ordering::Relaxed);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            msg = ctrl_sub.recv() => match msg {
                Ok(m) => {
                    if channel.ctrl_tx.try_send(m).is_err() {
                        // 控制面队列满时丢弃非关键消息（下次状态同步会补齐）。
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            incoming = channel.ctrl_rx.recv() => match incoming {
                Some(ControlMsg::Ping { seq, sent_ms }) => {
                    if channel
                        .ctrl_tx
                        .send(ControlMsg::Pong { seq, sent_ms })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Some(ControlMsg::Stop { .. }) => break,
                // 共享目录按观摩端自身身份鉴权并在本会话直接应答，不转发到主会话；
                // 否则主会话会用主控的设备名/地址判定，导致未授权观摩端越权看到/下载共享目录。
                Some(ControlMsg::SharedDirListRequest) => {
                    let sd = shared_dirs.clone();
                    let vn = viewer_name.clone();
                    let pa = peer_addr.clone();
                    let dirs = tokio::task::spawn_blocking(move || sd.list_for(&vn, &pa))
                        .await
                        .unwrap_or_default();
                    if channel.ctrl_tx.send(ControlMsg::SharedDirList { dirs }).await.is_err() {
                        break;
                    }
                }
                Some(ControlMsg::SharedDirDownloadRequest {
                    transfer_id,
                    dir_id,
                    rel_path,
                }) => {
                    let Some(grant) = shared_dirs
                        .find_authorized(&dir_id, &viewer_name, &peer_addr)
                        .cloned()
                    else {
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::ActionResult {
                                action: "shared_dir_download".into(),
                                ok: false,
                                message: "shared directory not authorized for this viewer".into(),
                            })
                            .await;
                        continue;
                    };
                    let rel_for_task = rel_path.clone();
                    let Some(permit) = shared_dir_downloads.clone().try_acquire_owned().ok() else {
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::ActionResult {
                                action: "shared_dir_download".into(),
                                ok: false,
                                message: "too many concurrent shared dir downloads".into(),
                            })
                            .await;
                        continue;
                    };
                    let open_res = tokio::task::spawn_blocking(move || {
                        crate::shared_dirs::open_shared_file(&grant, &rel_for_task)
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("shared dir open task failed: {e}")));
                    match open_res {
                        Ok((mut file, total)) => {
                            let ctrl_tx = channel.ctrl_tx.clone();
                            let stop = session_stop.clone();
                            let control = observer_control.clone();
                            let qdelay = channel.queue_delay_ms.clone();
                            tokio::spawn(async move {
                                use base64::Engine;
                                use sha2::Digest;
                                let _permit = permit;
                                let mut hasher = sha2::Sha256::new();
                                let mut offset = 0u64;
                                loop {
                                    if stop.load(Ordering::Relaxed)
                                        || !control.load(Ordering::Relaxed)
                                    {
                                        break;
                                    }
                                    while qdelay.load(Ordering::Relaxed) != u32::MAX
                                        && qdelay.load(Ordering::Relaxed) >= 80
                                        && !stop.load(Ordering::Relaxed)
                                    {
                                        tokio::time::sleep(Duration::from_millis(40)).await;
                                    }
                                    let read_res = tokio::task::spawn_blocking(move || {
                                        use std::io::Read;
                                        let mut buf = vec![
                                            0u8;
                                            crate::file_transfer::FILE_CHUNK_BYTES
                                        ];
                                        let r = file.read(&mut buf);
                                        (file, buf, r)
                                    })
                                    .await;
                                    let Ok((returned, buf, r)) = read_res else {
                                        break;
                                    };
                                    file = returned;
                                    let Ok(n) = r else { break };
                                    hasher.update(&buf[..n]);
                                    let eof = n == 0 || offset + n as u64 >= total;
                                    let sha = if eof {
                                        Some(
                                            hasher
                                                .clone()
                                                .finalize()
                                                .iter()
                                                .map(|b| format!("{b:02x}"))
                                                .collect(),
                                        )
                                    } else {
                                        None
                                    };
                                    if ctrl_tx
                                        .send(ControlMsg::SharedDirChunk {
                                            transfer_id: transfer_id.clone(),
                                            rel_path: rel_path.clone(),
                                            offset,
                                            total_bytes: total,
                                            data_b64:
                                                base64::engine::general_purpose::STANDARD
                                                    .encode(&buf[..n]),
                                            eof,
                                            sha256: sha,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    offset += n as u64;
                                    if eof {
                                        break;
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "shared_dir_download".into(),
                                    ok: false,
                                    message: e,
                                })
                                .await;
                        }
                    }
                }
                // 只读观摩端严格白名单转发：剪贴板按需拉取、关键帧与能力探测。
                Some(
                    msg @ (ControlMsg::RequestKeyframe | ControlMsg::ProbeCapabilities),
                ) => {
                    if let Some(tx) = &request_tx {
                        if tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                }
                // 观摩端回退浏览器不能改写主会话编码；明确结束该观摩会话，避免浏览器黑屏。
                Some(ControlMsg::ViewerCapsDowngrade { .. }) => {
                    let _ = channel
                        .ctrl_tx
                        .send(ControlMsg::Stop {
                            reason: "observer_browser_fallback_requires_reconnect".into(),
                        })
                        .await;
                    break;
                }
                // 其余消息（输入/配置/隐私/电源/上传/音频控制等）一律丢弃：控制权严格单写者。
                Some(_) => {}
                None => break,
            },
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if session_stop.load(Ordering::Acquire)
                    || shared.view_hub.lock().unwrap().is_none()
                {
                    break;
                }
            }
        }
    }
    shared.inbound.lock().unwrap().remove(&inbound_id);
    session_stop.store(true, Ordering::Release);
}

#[allow(clippy::too_many_arguments)]
async fn run_streaming_session(
    mut channel: PeerChannel,
    peer_addr: String,
    backends: HostBackends,
    pcfg: PipelineConfig,
    client_cursor: bool,
    mut hdr_passthrough: bool,
    mut viewer_supports_yuv444: bool,
    mut viewer_audio_opus: bool,
    viewer_peak_nits: u32,
    session_control: Arc<AtomicBool>,
    session_notify: Arc<Notify>,
    session_stop: Arc<AtomicBool>,
    inbound_id: String,
    viewer_name: String,
    shared_dirs: Arc<crate::shared_dirs::SharedDirSet>,
    transfer_dir: PathBuf,
    persistent: bool,
    shared: Arc<SharedState>,
    global_stop: Arc<AtomicBool>,
    audit: Arc<AuditLog>,
    #[cfg_attr(not(windows), allow(unused_variables))] privacy_image: Option<PathBuf>,
    follow_viewer_resolution: bool,
) {
    let _active_session_guard = crate::enter_active_session();
    let keyframe_req = Arc::new(AtomicBool::new(true));
    let shared_dir_downloads = Arc::new(tokio::sync::Semaphore::new(2));
    let mut display_guard = layout_guard::DisplayLayoutGuard::capture();
    let frame_id = Arc::new(AtomicU32::new(1));
    // Phase 3：多客户端共享开启时，主会话的编码帧与控制响应通过中枢广播给观摩端，
    // 观摩端的只读请求经合并通道回到本会话处理（单一控制权/单一编码器）。
    let mut observer_req_rx: Option<tokio::sync::mpsc::Receiver<ControlMsg>> = None;
    let hub_pair = {
        let hub = shared.view_hub.lock().unwrap();
        hub.as_ref().map(|h| {
            let req_rx = h
                .request_rx
                .try_lock()
                .ok()
                .and_then(|mut guard| guard.take());
            (h.ctrl.clone(), h.frames.clone(), req_rx)
        })
    };
    if let Some((hub_ctrl, hub_frames, req_rx)) = hub_pair {
        if let Some(rx) = req_rx {
            observer_req_rx = Some(rx);
        }
        let (tap_tx, mut tap_rx) = tokio::sync::mpsc::channel::<ControlMsg>(256);
        let real_ctrl = std::mem::replace(&mut channel.ctrl_tx, tap_tx);
        tokio::spawn(async move {
            while let Some(msg) = tap_rx.recv().await {
                // 观摩端只接收非敏感的共享状态消息，剪贴板/文件/共享目录/权限等严禁广播。
                if is_hub_broadcast_msg(&msg) {
                    let _ = hub_ctrl.send(msg.clone());
                }
                if real_ctrl.send(msg).await.is_err() {
                    break;
                }
            }
        });
        let (tap_vtx, mut tap_vrx) = tokio::sync::mpsc::channel::<WireVideoFrame>(4);
        let real_video = std::mem::replace(&mut channel.video_tx, tap_vtx);
        tokio::spawn(async move {
            while let Some(frame) = tap_vrx.recv().await {
                let arc = Arc::new(frame);
                let _ = hub_frames.send(arc.clone());
                if real_video.send((*arc).clone()).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(mut orx) = observer_req_rx {
        let (merged_tx, merged_rx) = tokio::sync::mpsc::channel::<ControlMsg>(64);
        let mut original = std::mem::replace(&mut channel.ctrl_rx, merged_rx);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    m = original.recv() => match m {
                        Some(msg) => if merged_tx.send(msg).await.is_err() { break },
                        None => break,
                    },
                    m = orx.recv() => match m {
                        Some(msg) => if merged_tx.send(msg).await.is_err() { break },
                        None => break,
                    },
                }
            }
        });
    }
    // RD21.13：码率 Arc 与通道发送整形共享，ABR 改码率即时反映到 pacing 速率。
    // Wave 4：controls.target_bitrate/video_bitrate_bps 表示扣除 FEC 后的「编码器净媒体码率」；
    // transport_bitrate_bps 表示含 FEC 冗余的「总预算码率」，两者分离避免二次扣减。
    let mut controls = DynamicStreamControls::from_config(&pcfg);
    controls.target_bitrate = channel.video_bitrate_bps.clone();
    controls
        .target_bitrate
        .store(pcfg.bitrate_bps, Ordering::Relaxed);
    channel
        .transport_bitrate_bps
        .store(pcfg.bitrate_bps, Ordering::Relaxed);
    controls.hide_video_cursor.store(
        client_cursor && session_control.load(Ordering::Acquire),
        Ordering::Relaxed,
    );
    controls
        .allow_hdr_passthrough
        .store(hdr_passthrough, Ordering::Release);
    controls
        .hdr_target_peak_nits
        .store(viewer_peak_nits, Ordering::Relaxed);
    let (cursor_tx, mut cursor_rx) =
        tokio::sync::mpsc::channel::<crate::video::CursorShapeUpdate>(16);
    if client_cursor {
        *controls.cursor_tx.lock().unwrap() = Some(cursor_tx);
    }
    let controls = Arc::new(controls);
    *shared.datagrams_sent.lock().unwrap() = channel.datagrams_sent.clone();
    let dropped_frames = Arc::new(AtomicU64::new(0));
    // 每次新会话都尝试实时枚举显示器：Host 启动时的快照可能已过时（分辨率/缩放变化、
    // RDP 重连）。这样 Viewer 的「分辨率跟随被控端」拿到的是当前真实尺寸。
    let displays = if backends.live_displays {
        live_display_descriptors().unwrap_or(backends.displays)
    } else {
        backends.displays
    };
    let switch_display = backends.switch_display;
    let active_hdr = backends.active_hdr;
    // 仅在真实后端支持实时枚举时轮询；测试用假后端不探测本机显示器。
    let live_displays_poll = backends.live_displays;
    // Phase 3：动态分辨率跟随。DXGI 枚举放到 blocking 线程池，避免同步 COM 枚举
    // 阻塞主会话心跳/音频 select（沿用 Phase 1 的后台刷新约束）。
    let (resolution_tx, mut resolution_rx) =
        tokio::sync::mpsc::channel::<Option<Vec<DisplayDescriptor>>>(2);
    if live_displays_poll {
        let stop_poll = session_stop.clone();
        let gstop_poll = global_stop.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(2000));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                if stop_poll.load(Ordering::Relaxed) || gstop_poll.load(Ordering::Relaxed) {
                    break;
                }
                let descs = tokio::task::spawn_blocking(live_display_descriptors)
                    .await
                    .unwrap_or(None);
                if resolution_tx.send(descs).await.is_err() {
                    break;
                }
            }
        });
    }
    // RD18：阶梯必须钳制到**源显示器**分辨率：源只有 1440p 时，4K 档位达不到，
    // 降档落到 4K30 只会白丢帧率（真机实测）。
    let source_dims = |idx: u32| -> (u32, u32) {
        displays
            .iter()
            .find(|d| d.index == idx)
            .map(|d| (d.width, d.height))
            .unwrap_or((u32::MAX, u32::MAX))
    };
    let mut source_size = source_dims(shared.display.load(Ordering::Relaxed));
    // 显示器 HDR 开关（Win+Alt+B）热切换：由分辨率轮询事件同步当前状态并触发编码重配。
    let mut last_display_hdr: Option<bool> = None;
    let (src_w, src_h) = source_size;
    *shared.stream.lock().unwrap() = Some(StreamSnapshot {
        max_width: pcfg.max_width,
        max_height: pcfg.max_height,
        fps: pcfg.fps,
        bitrate_bps: pcfg.bitrate_bps,
        abr_enabled: true,
        source_width: src_w,
        source_height: src_h,
    });

    // 连接建立后立即推送可用显示器清单与当前流参数，供 Viewer 悬浮控制中心初始化。
    let _ = channel
        .ctrl_tx
        .send(ControlMsg::DisplaysList {
            displays: displays.clone(),
            active_display: shared.display.load(Ordering::Relaxed),
        })
        .await;
    let init_pref = controls
        .encoder_preference
        .lock()
        .unwrap()
        .as_str()
        .to_string();

    let pipe_handle = {
        let stop = session_stop.clone();
        let gstop = global_stop.clone();
        let kf = keyframe_req.clone();
        let vtx = channel.video_tx.clone();
        let fid = frame_id.clone();
        let shared = shared.clone();
        let ctrls = controls.clone();
        let drops = dropped_frames.clone();
        let drops_sink = drops.clone();
        // RD21.14：sink 丢帧触发关键帧的共享限频时间戳（ms），与会话循环的限频各自独立兜底。
        let kf_last_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let kf_last_sink = kf_last_ms.clone();
        let audit_pipe = audit.clone();
        std::thread::Builder::new()
            .name("mrd-host-pipe".into())
            .spawn(move || {
                let combined_stop = Arc::new(AtomicBool::new(false));
                let cs_watch = combined_stop.clone();
                let _watcher = std::thread::spawn(move || {
                    while !cs_watch.load(Ordering::Relaxed) {
                        if stop.load(Ordering::Relaxed) || gstop.load(Ordering::Relaxed) {
                            cs_watch.store(true, Ordering::SeqCst);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                });
                let shared_sink = shared.clone();
                let kf_sink = kf.clone();
                let mut sink_awaiting_kf = false;
                // 采集源恢复后（例如被控端解锁 / 远程会话重连、显示器回来）第一帧真正发出时
                // 清掉上次采集失败留下的 last_error，避免 desktop_status 一直显示过期错误。
                let mut cleared_error = false;
                let res = pipeline::run_dynamic(
                    pcfg,
                    backends.make_source,
                    backends.make_encoder,
                    Box::new(move |enc_frame| {
                        if shared_sink.observer_keyframe_req.swap(false, Ordering::AcqRel) {
                            kf_sink.store(true, Ordering::Release);
                        }
                        if sink_awaiting_kf {
                            if !enc_frame.keyframe {
                                drops_sink.fetch_add(1, Ordering::Relaxed);
                                return Ok(());
                            }
                            sink_awaiting_kf = false;
                        }
                        if !cleared_error {
                            if let Ok(mut slot) = shared_sink.last_error.lock() {
                                *slot = None;
                            }
                            cleared_error = true;
                        }
                        let id = fid.fetch_add(1, Ordering::Relaxed);
                        let wire = WireVideoFrame {
                            frame_id: id,
                            keyframe: enc_frame.keyframe,
                            pts_us: (enc_frame.pts_100ns.max(0) / 10) as u64,
                            enqueued_ms: crate::transport::now_epoch_ms(),
                            data: enc_frame.data.clone(),
                        };
                        let bytes = wire.data.len() as u64;
                        if vtx.try_send(wire).is_ok() {
                            shared_sink.frames_sent.fetch_add(1, Ordering::Relaxed);
                            shared_sink.bytes_sent.fetch_add(bytes, Ordering::Relaxed);
                        } else {
                            drops_sink.fetch_add(1, Ordering::Relaxed);
                            // 丢帧即断参考链：阻断同 GOP 后续孤立 P 帧并补关键帧（限频 1000ms，防自激关键帧风暴）。
                            sink_awaiting_kf = true;
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64)
                                .unwrap_or(0);
                            let last = kf_last_sink.load(Ordering::Relaxed);
                            if now_ms.saturating_sub(last) >= 1000
                                && kf_last_sink
                                    .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                                    .is_ok()
                            {
                                kf_sink.store(true, Ordering::Release);
                            }
                        }
                        Ok(())
                    }),
                    Duration::from_secs(24 * 3600),
                    combined_stop.clone(),
                    kf,
                    ctrls,
                );
                combined_stop.store(true, Ordering::SeqCst);
                match res {
                    Ok(stats) => {
                        // RD21.14：流水线真机统计落审计（编码器名/均值参与帧率问题定位）。
                        audit_pipe.record(AuditRecord {
                            ts_ms: 0,
                            event: "pipeline_stats".into(),
                            session_id: shared.session_id.clone(),
                            peer_addr: None,
                            display: Some(shared.display.load(Ordering::Relaxed)),
                            permissions: None,
                            frames_sent: Some(stats.encoded_frames),
                            bytes_sent: Some(stats.encoded_bytes),
                            reason: Some(format!(
                                "enc={} kind={} fresh={} repeated={} skipped={} qdrop={} sink_drop={} avg_ms={:.2} p95_ms={:.2} lat_avg_ms={:.2}",
                                stats.encoder_name,
                                stats.encoder_kind,
                                stats.captured_fresh,
                                stats.captured_repeated,
                                stats.skipped_idle,
                                stats.queue_dropped,
                                drops.load(Ordering::Relaxed),
                                stats.encode_call_avg_ms,
                                stats.encode_call_p95_ms,
                                stats.pipeline_latency_avg_ms
                            )),
                        });
                    }
                    Err(e) => {
                        let message = format!("{}: {e}", e.code());
                        *shared.last_error.lock().unwrap() = Some(message.clone());
                        // 采集/编码管线退出（会话级失败）必须落审计：否则 0 帧会话在
                        // audit.jsonl 里只有 viewer_connected / session_ended frames_sent=0，
                        // 看不出是锁屏 / 无显示器的 `no_such_display` 还是编码器错误。
                        audit_pipe.record(AuditRecord {
                            ts_ms: 0,
                            event: "pipeline_error".into(),
                            session_id: shared.session_id.clone(),
                            peer_addr: None,
                            display: Some(shared.display.load(Ordering::Relaxed)),
                            permissions: None,
                            frames_sent: Some(shared.frames_sent.load(Ordering::Relaxed)),
                            bytes_sent: None,
                            reason: Some(message),
                        });
                    }
                }
            })
            .ok()
    };
    // Phase 1：初始 StreamConfigApplied 立即发送当前已知的生效配置（不阻塞会话启动）；
    // 编码线程完成真实协商后，后续配置变更/ABR 回报会携带真实 pixel_format、
    // color_space、hdr_active 与 fallback_reason。
    let (init_codec, init_color, init_hdr, init_reason) =
        wait_stream_applied(&controls, u64::MAX, Duration::ZERO).await;
    let init_fmt =
        crate::video::PixelFormat::from_code(controls.applied_pixel_format.load(Ordering::Acquire))
            .as_str()
            .to_string();
    let _ = channel
        .ctrl_tx
        .send(ControlMsg::StreamConfigApplied {
            display: shared.display.load(Ordering::Relaxed),
            max_width: controls.target_max_width.load(Ordering::Relaxed),
            max_height: controls.target_max_height.load(Ordering::Relaxed),
            fps: controls.target_fps.load(Ordering::Relaxed),
            bitrate_bps: controls.target_bitrate.load(Ordering::Relaxed),
            abr_enabled: true,
            encoder_preference: init_pref,
            pixel_format: init_fmt,
            transport: shared.transport.clone(),
            codec: init_codec,
            color_space: init_color,
            hdr_active: init_hdr,
            fallback_reason: init_reason,
        })
        .await;
    // 首帧编码器可能晚于 1s 才打开时，回报的 fallback_reason 已如实标记 encoder_not_ready；
    // 后续配置变更/关键帧请求会再次走真实 applied 路径。
    // Phase 1：记录已回报给 Viewer 的真实生效配置；ABR tick 检测到编码线程异步应用/回落
    // （例如 P010 编码器在目标分辨率打开失败回落 NV12）时主动补发 StreamConfigApplied。
    let (last_codec, last_fmt, last_transfer, last_reason, _) = controls.applied_snapshot();
    let mut last_reported_applied = (
        last_codec.as_str(),
        last_fmt.as_str(),
        last_transfer.color_space_label(),
        last_transfer != crate::video::HdrTransfer::Sdr,
        last_reason,
    );

    let mut abr_enabled = true;
    let mut base_total_bitrate_bps = pcfg.bitrate_bps;
    // Phase 2：动态 RS FEC 控制器（仅 QUIC Datagram 模式生效），与编码净码率共享总预算。
    let fec_transport_enabled = channel.mode == crate::transport::TransportMode::Quic
        && crate::transport::QuicVideoMode::from_env() == crate::transport::QuicVideoMode::Datagram;
    let mut fec_ctrl =
        crate::fec::DynamicFecController::new(pcfg.bitrate_bps, fec_transport_enabled);
    channel
        .fec_parity
        .store(fec_ctrl.parity() as u32, Ordering::Relaxed);
    // Phase B：默认瓶颈分类驱动 ABR，可通过 `MRD_ABR_LEGACY=1` 一键回退 Phase A 策略。
    // 冷启动温和爬坡：初始码率 > 6 Mbps 时从 6 Mbps 起步（健康时每秒 +25%），避免首开瞬发冲垮公网隧道。
    let mut adaptive = crate::abr::AdaptiveController::for_target_with_source(
        pcfg.max_width,
        pcfg.max_height,
        pcfg.fps,
        src_w,
        src_h,
        crate::abr::AdaptiveConfig::from_env(),
    );
    if pcfg.bitrate_bps > 6_000_000 {
        adaptive.with_initial_bitrate_hint(6_000_000);
        let start_bps = adaptive.current().bitrate_bps;
        base_total_bitrate_bps = start_bps;
        fec_ctrl.set_base_bitrate(start_bps);
        channel
            .transport_bitrate_bps
            .store(start_bps, Ordering::Relaxed);
        let merged = fec_ctrl.decision();
        let start_media = merged.media_bitrate_bps.min(start_bps);
        controls
            .target_bitrate
            .store(start_media, Ordering::Relaxed);
        channel
            .video_bitrate_bps
            .store(start_media, Ordering::Relaxed);
    }
    let net_congested = Arc::new(AtomicBool::new(false));
    let mut last_drops = 0u64;
    let mut last_qd_sample_seq = channel.queue_delay_sample_seq.load(Ordering::Acquire);
    let mut last_transport_cong_events =
        channel.transport_congestion_events.load(Ordering::Relaxed);
    // RD18：datagram 发送失败（TooLarge 等触发回落单向流）也要能被 Host 看见。
    let video_send_errors = channel.video_send_errors.clone();
    let mut last_send_errors = 0u64;
    // 本窗口内是否收到过 Viewer 的关键帧请求（等价于「对端发现丢包」）。
    let mut keyframe_requested = false;
    // RD21.14：关键帧请求限频（500ms 一次）：丢包期 Viewer 高频请求会逼编码器
    // 每帧关键帧，反噬码率并引发闪烁。
    let mut last_keyframe_at = std::time::Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(std::time::Instant::now);
    // Viewer 回报的 RTT / 解码队列（`ControlMsg::ViewerStats`）。
    let mut viewer_rtt_sample: Option<(u64, std::time::Instant)> = None;
    let mut viewer_decode_queue: Option<(u32, std::time::Instant)> = None;
    // RD21.15：查看器重组丢弃累计值与增量待处理标记（ABR 丢包信号）。
    let mut last_viewer_dropped: u64 = 0;
    let mut viewer_dropped_pending = false;
    // RD21.18：新 ViewerStats 到达标记——解码队列只在新上报的那拍传给 ABR
    // （按上报次数累计连窗，旧实现对持有值逐 tick 累加会误判）。
    let mut viewer_stats_new = false;
    // RD21.6：本会话首个注入失败只审计一次（防洪水），计数始终累计在快照里。
    let mut input_failure_audited = false;
    let mut clip_deduper = crate::clipboard::ClipboardDeduper::new();
    let mut image_clip_deduper = crate::clipboard::ImageClipboardDeduper::new();
    let mut last_clip_fp: Option<String> = None;
    let mut last_clip_seq: Option<u32> = crate::clipboard::clipboard_sequence_number();
    let mut last_abr_diag_ms = 0u64;
    let mut capture_blocked_since: Option<std::time::Instant> = None;
    let mut last_capture_status_at: Option<std::time::Instant> = None;
    // Phase 3：延迟拉取式剪贴板——复制只发清单，拉取时再按块传输。
    let mut outgoing_clip_offer: Option<Arc<crate::clipboard_offer::LocalClipboardOffer>> = None;
    let mut clip_pull_cancels: std::collections::HashMap<(String, String), Arc<AtomicBool>> =
        std::collections::HashMap::new();
    let mut viewer_clip_offer: Option<crate::clipboard_offer::ClipboardOffer> = None;
    #[cfg(windows)]
    let host_vclip = crate::win::virtual_clipboard::VirtualClipboardHost::start().ok();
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
    let mut clipboard_uploads: std::collections::HashMap<String, HostClipUpload> =
        std::collections::HashMap::new();
    let mut clipboard_batch_dir: Option<PathBuf> = None;
    let mut clipboard_batch_offer_id: Option<String> = None;
    let mut clipboard_batch_paths: Vec<PathBuf> = Vec::new();
    let mut clipboard_upload_image: Option<(String, u64, Vec<u8>)> = None; // (offer_id, total, bytes)
    let mut suppress_clipboard_offer_once = false;
    // 会话启动时以当前本机剪贴板做初始基线，避免一连上就把旧剪贴板覆盖到查看器。
    // Wave 5：Win32 剪贴板读取与共享路径元数据扫描全部放到 blocking 线程池。
    let (initial_text, initial_paths, initial_image, initial_fp) =
        tokio::task::spawn_blocking(|| {
            let text = crate::clipboard::read_system_text().ok();
            let mut paths = None;
            let mut image = None;
            let mut fp = None;
            if let Ok(p) = crate::clipboard::read_system_clipboard_paths() {
                image = crate::clipboard::read_system_image().ok().flatten();
                fp = Some(clipboard_fingerprint(&p, image.as_ref()));
                paths = Some(p);
            }
            (text, paths, image, fp)
        })
        .await
        .unwrap_or((None, None, None, None));
    if let Some(initial) = initial_text {
        if !initial.is_empty() {
            let _ = clip_deduper.check_and_mark(&initial);
        }
    }
    if initial_paths.is_some() {
        if let Some(img) = &initial_image {
            let _ = image_clip_deduper.check_and_mark(&img.data);
        }
        last_clip_fp = initial_fp;
    }
    let file_mgr = std::sync::Arc::new(std::sync::Mutex::new(
        crate::file_transfer::FileTransferManager::new(transfer_dir.clone()),
    ));
    let mut audio_stop: Option<Arc<AtomicBool>> = None;
    let mut audio_rx: Option<tokio::sync::mpsc::Receiver<crate::audio::AudioPacket>> = None;
    let mut audio_capture_mode: &'static str = "";
    let mut audio_seq = 0u32;
    // Wave 4：采集端统一产出 PCM16，Host 侧按对端能力直编 Opus（不再 PCM→IMA→PCM→Opus 双重有损）；
    // 对端不支持 Opus 时在发送点直接编 IMA-ADPCM 兼容旧端。
    let mut opus_encoder: Option<crate::audio::OpusStreamEncoder> = None;
    let mut silence_keepalive = crate::audio::SilenceKeepalive::default();
    let mut keepalive_tick =
        tokio::time::interval(Duration::from_millis(crate::audio::SILENCE_KEEPALIVE_MS));
    keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    keepalive_tick.tick().await;
    let mut mic_stop: Option<Arc<AtomicBool>> = None;
    let mut mic_tx: Option<std::sync::mpsc::SyncSender<crate::audio::AudioPacket>> = None;
    let mut mic_output_device: Option<String> = None;
    #[cfg(windows)]
    let mut host_mute_guard: Option<
        crate::audio::HostMuteGuard<crate::win::audio::WinEndpointMute>,
    > = None;
    #[cfg(windows)]
    let mut privacy_curtain: Option<crate::win::privacy::WinPrivacyCurtain> = None;
    #[cfg(windows)]
    let mut local_input_lock: Option<
        crate::privacy::LocalInputLockGuard<crate::win::privacy::WinInputLockBackend>,
    > = None;
    let mut banner = crate::privacy::SmartYieldBanner::new(now_epoch_ms());
    // RD17 / P1-12：虚拟手柄改为首次收到 GamepadInput 且有控制权时按需惰性创建，
    // 仅观看会话不再系统级插入 ViGEm/uinput 设备；会话结束即销毁。
    let mut gamepad: Option<crate::gamepad::SystemGamepadInjector> = None;
    let mut gamepad_probed = false;
    let mut tracker = InputTracker::new(SharedInputBackend(Arc::new(Mutex::new(
        backends.input_backend,
    ))));
    let mut end_reason = "viewer_disconnected".to_string();
    let mut last_control = tokio::time::Instant::now();
    // 持久化 250ms 定时器：放在 loop 外避免被 20ms 音频/鼠标 select 分支持续重置饿死。
    let mut abr_tick = tokio::time::interval(Duration::from_millis(250));
    abr_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // 双向剪贴板自动同步：每 600ms 轮询被控端系统剪贴板文本变化，变化时自动推送给查看器。
    let mut clip_poll = tokio::time::interval(Duration::from_millis(600));
    let mut privacy_poll = tokio::time::interval(Duration::from_millis(500));
    #[cfg(windows)]
    let mut privacy_exit_reported = false;
    clip_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if session_stop.load(Ordering::Relaxed)
            || global_stop.load(Ordering::Relaxed)
            || last_control.elapsed() >= Duration::from_secs(45)
        {
            end_reason = if session_stop.load(Ordering::Relaxed) {
                "disconnected_by_host"
            } else if global_stop.load(Ordering::Relaxed) {
                "host_stopped"
            } else {
                "heartbeat_timeout"
            }
            .into();
            let _ = channel.ctrl_tx.try_send(ControlMsg::Stop {
                reason: end_reason.clone(),
            });
            break;
        }
        tokio::select! {
            _ = privacy_poll.tick() => {
                // P0-6：本地用户按 Ctrl+Alt+Shift+P 退出隐私屏后，及时清理失效句柄并同步 PrivacyState。
                #[cfg(windows)]
                {
                    let exited = privacy_curtain.as_ref().is_some_and(|c| !c.is_active());
                    if exited {
                        drop(privacy_curtain.take());
                        privacy_exit_reported = true;
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::PrivacyState {
                                privacy_screen: false,
                                privacy_mode: crate::privacy::PrivacyScreenMode::Off,
                                lock_local_input: local_input_lock.is_some(),
                                supported: true,
                                message: "隐私屏已由本机热键 Ctrl+Alt+Shift+P 退出".into(),
                            })
                            .await;
                    } else if privacy_exit_reported && privacy_curtain.is_none() {
                        privacy_exit_reported = false;
                    }
                }
            }
            _ = clip_poll.tick() => {
                // P0-2：仅观看（无控制权）会话绝不自动推送宿主机剪贴板文本或收件箱文件。
                if session_control.load(Ordering::Acquire) {
                // 先查无锁 GetClipboardSequenceNumber()：未变化时直接跳过 3 次 blocking 剪贴板读取，
                // 避免每 600ms 锁定剪贴板或因大图/网络路径拖住 ctrl_rx 输入循环。
                let clip_seq = crate::clipboard::clipboard_sequence_number();
                if clip_seq.is_some() && clip_seq == last_clip_seq {
                    continue;
                }
                last_clip_seq = clip_seq;
                let clip_started = std::time::Instant::now();
                if let Ok(text) = tokio::task::spawn_blocking(crate::clipboard::read_system_text)
                    .await
                    .unwrap_or_else(|e| Err(format!("clipboard read task failed: {e}")))
                {
                    if !text.is_empty() {
                        if let Ok(Some(sha256)) = clip_deduper.check_and_mark(&text) {
                            let _ = channel.ctrl_tx.try_send(ControlMsg::ClipboardSync {
                                text,
                                sha256,
                            });
                        }
                    }
                }
                let offer_task = tokio::task::spawn_blocking(|| {
                    let paths = crate::clipboard::read_system_clipboard_paths().unwrap_or_default();
                    let image = crate::clipboard::read_system_image().ok().flatten();
                    let fp = clipboard_fingerprint(&paths, image.as_ref());
                    (paths, image, fp)
                })
                .await
                .unwrap_or_else(|_| (Vec::new(), None, String::new()));
                let (clip_paths, clip_image, clip_fp) = offer_task;
                if last_clip_fp.as_deref() == Some(clip_fp.as_str()) {
                    // 内容未变化：不重复推送清单。
                } else if suppress_clipboard_offer_once {
                    last_clip_fp = Some(clip_fp);
                    suppress_clipboard_offer_once = false;
                } else {
                    last_clip_fp = Some(clip_fp);
                    if let Some(img) = &clip_image {
                        let _ = image_clip_deduper.check_and_mark(&img.data);
                    }
                    if !clip_paths.is_empty() || clip_image.is_some() {
                        let seq = now_epoch_ms();
                        let offer_id = format!("host-clip-{seq}");
                        let paths_for_offer = clip_paths.clone();
                        let image_for_offer = clip_image.clone();
                        let built = tokio::task::spawn_blocking(move || {
                            crate::clipboard_offer::build_local_offer(
                                offer_id,
                                &paths_for_offer,
                                image_for_offer,
                            )
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("clipboard offer task failed: {e}")));
                        match built {
                            Ok(local) => {
                                for prev in clip_pull_cancels.drain() {
                                    prev.1.store(true, Ordering::Release);
                                }
                                let offer = local.offer.clone();
                                outgoing_clip_offer = Some(Arc::new(local));
                                crate::log_diag(&format!(
                                    "[rd-clip-offer] host sent offer files={} image={} total={}",
                                    offer.file_count(),
                                    offer.image.is_some(),
                                    offer.total_bytes
                                ));
                                let _ = channel
                                    .ctrl_tx
                                    .try_send(ControlMsg::ClipboardOffer { offer });
                            }
                            Err(e) => {
                                crate::log_diag(&format!(
                                    "[rd-clip-offer] host build clipboard offer failed: {e}"
                                ));
                            }
                        }
                    }
                }
                let clip_elapsed_ms = clip_started.elapsed().as_millis();
                if clip_elapsed_ms >= 50 {
                    crate::log_diag(&format!(
                        "[rd-clip] slow clipboard poll elapsed_ms={clip_elapsed_ms}"
                    ));
                }
                }
            }
            _ = session_notify.notified() => {
                let enabled = session_control.load(Ordering::Acquire);
                controls
                    .hide_video_cursor
                    .store(client_cursor && enabled, Ordering::Relaxed);
                if !enabled {
                    // 收回控制权限时立刻释放所有按住的键鼠、恢复静音、关闭隐私屏并解除本地键鼠锁定！
                    tracker.release_all();
                    // 取消所有进行中的上传并清理 .part（撤权后不得继续落盘或改写剪贴板）。
                    let fm = file_mgr.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        fm.lock().unwrap_or_else(|e| e.into_inner()).cancel_all_uploads();
                    })
                    .await;
                    clipboard_uploads.clear();
                    clipboard_batch_paths.clear();
                    clipboard_upload_image = None;
                    clipboard_batch_offer_id = None;
                    for prev in clip_pull_cancels.drain() {
                        prev.1.store(true, Ordering::Release);
                    }
                    #[cfg(windows)]
                    {
                        if let Some(vc) = host_vclip.as_ref() {
                            vc.clear();
                        }
                        for (_, (_, c)) in virtual_streams.drain() {
                            c.store(true, Ordering::Release);
                        }
                    }
                    outgoing_clip_offer = None;
                    if let Some(dir) = clipboard_batch_dir.take() {
                        let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(dir))
                            .await;
                    }
                    // 虚拟手柄同样复位到「全部松开」，否则远端游戏会卡在一个按住的方向上。
                    if let Some(pad) = gamepad.as_mut() {
                        let _ = pad.release();
                    }
                    // Wave 4：撤权后 DSU 快照也复位，避免模拟器继续读到旧的按住/体感数据。
                    if let Some(dsu) = shared.dsu_state.as_ref() {
                        dsu.reset();
                    }
                    if let Some(st) = mic_stop.take() {
                        st.store(true, Ordering::SeqCst);
                    }
                    mic_tx = None;
                    #[cfg(windows)]
                    {
                        drop(host_mute_guard.take());
                        drop(privacy_curtain.take());
                        drop(local_input_lock.take());
                    }
                }
                let _ = channel
                    .ctrl_tx
                    .send(ControlMsg::PermissionsUpdated {
                        permissions: session_permissions(enabled),
                    })
                    .await;
            }
            Some(cur) = cursor_rx.recv() => {
                use base64::Engine as _;
                let rgba_b64 = cur
                    .rgba
                    .map(|raw| base64::engine::general_purpose::STANDARD.encode(raw));
                let _ = channel.ctrl_tx.try_send(ControlMsg::CursorShape {
                    visible: cur.visible,
                    shape_hash: cur.shape_hash,
                    width: cur.width,
                    height: cur.height,
                    hotspot_x: cur.hotspot_x,
                    hotspot_y: cur.hotspot_y,
                    rgba_b64,
                });
            }
            Some(pkt) = async {
                match audio_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                use base64::Engine;
                silence_keepalive.mark(now_epoch_ms());
                let (payload, codec): (Vec<u8>, &'static str) = match pkt {
                    crate::audio::AudioPacket::Pcm16(pcm) => match opus_encoder.as_mut() {
                        Some(enc) => match enc.encode_pcm16(&pcm) {
                            Ok(opus) => (opus, "opus"),
                            Err(_) => (crate::audio::encode_stereo_ima_adpcm(&pcm), "ima_adpcm"),
                        },
                        None => (crate::audio::encode_stereo_ima_adpcm(&pcm), "ima_adpcm"),
                    },
                    crate::audio::AudioPacket::Opus(data) => (data, "opus"),
                    crate::audio::AudioPacket::ImaAdpcm(data) => (data, "ima_adpcm"),
                };
                // 保证音频不会在弱网控制通道拥塞时挤占键鼠输入容量（保留至少 64 槽位给输入/心跳）。
                if channel.ctrl_tx.capacity() >= 64 {
                    audio_seq = audio_seq.wrapping_add(1);
                    let _ = channel.ctrl_tx.try_send(ControlMsg::AudioFrame {
                        seq: audio_seq,
                        sample_rate: crate::audio::AUDIO_SAMPLE_RATE,
                        channels: crate::audio::AUDIO_CHANNELS,
                        codec: codec.to_string(),
                        data_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
                    });
                }
            }
            _ = keepalive_tick.tick(), if opus_encoder.is_some() => {
                if silence_keepalive.due(now_epoch_ms()) && channel.ctrl_tx.capacity() >= 64 {
                    if let Some(enc) = opus_encoder.as_mut() {
                        use base64::Engine;
                        if let Ok(opus) = enc.encode_silence(crate::audio::AUDIO_FRAME_SAMPLES) {
                            audio_seq = audio_seq.wrapping_add(1);
                            let _ = channel.ctrl_tx.try_send(ControlMsg::AudioFrame {
                                seq: audio_seq,
                                sample_rate: crate::audio::AUDIO_SAMPLE_RATE,
                                channels: crate::audio::AUDIO_CHANNELS,
                                codec: "opus".to_string(),
                                data_b64: base64::engine::general_purpose::STANDARD
                                    .encode(&opus),
                            });
                        }
                    }
                }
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
                    let _ = channel.ctrl_tx.try_send(ControlMsg::ClipboardPull {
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
                    let _ = channel.ctrl_tx.try_send(ControlMsg::ClipboardPullCancel {
                        offer_id: creq.offer_id,
                        entry_id: Some(creq.entry_id),
                    });
                }
                #[cfg(not(windows))]
                {
                    match creq {}
                }
            }
            b = channel.bulk_rx.recv() => {
                if let Some(bmsg) = b {
                    match bmsg {
                        crate::transport::BulkMsg::FileChunk {
                            offer_id,
                            entry_id,
                            offset,
                            data,
                            eof,
                            sha256,
                            ..
                        } => {
                            #[cfg(windows)]
                            {
                                let key = (offer_id.clone(), entry_id.clone());
                                if let Some((tx, cancel)) = virtual_streams.get(&key).cloned() {
                                    let send_res = if cancel.load(Ordering::Acquire) {
                                        Err(())
                                    } else {
                                        tx.send(crate::win::virtual_clipboard::VirtualChunk::Data {
                                            offset,
                                            bytes: data,
                                            eof,
                                            sha256,
                                        })
                                        .await
                                        .map_err(|_| ())
                                    };
                                    if send_res.is_err() {
                                        virtual_streams.remove(&key);
                                        let _ = channel.ctrl_tx.try_send(
                                            ControlMsg::ClipboardPullCancel {
                                                offer_id,
                                                entry_id: Some(entry_id),
                                            },
                                        );
                                    } else if eof {
                                        virtual_streams.remove(&key);
                                    }
                                }
                            }
                            #[cfg(not(windows))]
                            {
                                let _ = (offer_id, entry_id, offset, data, eof, sha256);
                            }
                        }
                        crate::transport::BulkMsg::UploadChunk {
                            transfer_id,
                            offset,
                            data,
                        } => {
                            if session_control.load(Ordering::Acquire) {
                                if let Some(mut up) = clipboard_uploads.remove(&transfer_id) {
                                    if offset == up.written
                                        && up.written.saturating_add(data.len() as u64)
                                            <= up.total_bytes
                                    {
                                        let chunk_len = data.len() as u64;
                                        let written = tokio::task::spawn_blocking(move || {
                                            use std::io::Write as _;
                                            let res = up.file.write_all(&data);
                                            if res.is_ok() {
                                                up.written += chunk_len;
                                            }
                                            (up, res)
                                        })
                                        .await;
                                        if let Ok((up, Ok(()))) = written {
                                            clipboard_uploads.insert(transfer_id, up);
                                        }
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
                            if session_control.load(Ordering::Acquire) {
                                let meta_match = viewer_clip_offer.as_ref().and_then(|o| {
                                    o.image.as_ref().filter(|m| {
                                        o.offer_id == offer_id
                                            && m.width == width
                                            && m.height == height
                                            && m.mime == mime
                                            && m.size == total_bytes
                                    })
                                });
                                let mut fail: Option<String> = None;
                                if meta_match.is_none() {
                                    fail = Some("clipboard image does not match a known offer".into());
                                } else {
                                    let entry = clipboard_upload_image.get_or_insert_with(|| {
                                        (offer_id.clone(), total_bytes, Vec::new())
                                    });
                                    if entry.0 != offer_id || entry.1 != total_bytes {
                                        fail = Some("clipboard image transfer mismatch".into());
                                    } else if offset != entry.2.len() as u64 {
                                        fail = Some("out-of-order clipboard image chunk".into());
                                    } else if entry.2.len() + data.len() > total_bytes as usize
                                        || entry.2.len() + data.len()
                                            > crate::clipboard_offer::MAX_CLIPBOARD_IMAGE_BYTES
                                    {
                                        fail = Some("clipboard image exceeds declared size".into());
                                    } else {
                                        entry.2.extend_from_slice(&data);
                                        if eof {
                                            if entry.2.len() as u64 != total_bytes {
                                                fail = Some("clipboard image incomplete at eof".into());
                                            } else if let Some(expected) = sha256.as_deref() {
                                                match crate::clipboard_offer::parse_sha256_hex(expected) {
                                                    Ok(expected)
                                                        if crate::clipboard_offer::sha256_hex(&entry.2)
                                                            == expected => {}
                                                    _ => {
                                                        fail = Some("clipboard image checksum mismatch".into());
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if let Some(err) = fail {
                                    clipboard_upload_image = None;
                                    let _ = channel
                                        .ctrl_tx
                                        .send(ControlMsg::ClipboardTransferDone {
                                            transfer_id: "clipboard-image".into(),
                                            offer_id,
                                            ok: false,
                                            saved_path: None,
                                            message: err,
                                        })
                                        .await;
                                } else if eof {
                                    if let Some((offer_id_done, _, data)) = clipboard_upload_image.take() {
                                        let img = crate::clipboard_offer::ClipboardImageData {
                                            mime,
                                            width,
                                            height,
                                            data,
                                        };
                                        let write_res = tokio::task::spawn_blocking(move || {
                                            crate::clipboard::write_system_image(&img)
                                        })
                                        .await
                                        .unwrap_or_else(|e| Err(format!("write image task failed: {e}")));
                                        let (ok, message) = match write_res {
                                            Ok(()) => {
                                                let cur_img = tokio::task::spawn_blocking(|| {
                                                    let paths = crate::clipboard::read_system_clipboard_paths()
                                                        .unwrap_or_default();
                                                    let image = crate::clipboard::read_system_image()
                                                        .ok()
                                                        .flatten();
                                                    clipboard_fingerprint(&paths, image.as_ref())
                                                })
                                                .await
                                                .unwrap_or_default();
                                                last_clip_seq = crate::clipboard::clipboard_sequence_number();
                                                last_clip_fp = Some(cur_img);
                                                suppress_clipboard_offer_once = false;
                                                (true, "host clipboard image updated".to_string())
                                            }
                                            Err(e) => (false, e),
                                        };
                                        let _ = channel
                                            .ctrl_tx
                                            .send(ControlMsg::ClipboardTransferDone {
                                                transfer_id: "clipboard-image".into(),
                                                offer_id: offer_id_done,
                                                ok,
                                                saved_path: None,
                                                message,
                                            })
                                            .await;
                                    }
                                }
                            }
                        }
                        crate::transport::BulkMsg::Control(_) => {}
                    }
                }
            }
            m = channel.ctrl_rx.recv() => {
                let Some(msg) = m else {
                    break;
                };
                last_control = tokio::time::Instant::now();
                match msg {
                    ControlMsg::RequestKeyframe => {
                        if last_keyframe_at.elapsed() >= Duration::from_millis(120) {
                            keyframe_req.store(true, Ordering::Release);
                            last_keyframe_at = std::time::Instant::now();
                        }
                        // RD18：Viewer 请求关键帧 = 对端发现丢包/参考链断裂，等价于拥塞信号；
                        // 真正的降档统一在 250ms 的自适应 tick 里做（带冷却，避免每帧抖动）。
                        keyframe_requested = true;
                    }
                    ControlMsg::SwitchDisplay { index } => {
                        let allowed = displays.is_empty() || displays.iter().any(|d| d.index == index);
                        if allowed {
                            let prev_applied = controls.applied_seq.load(Ordering::Acquire);
                            let mut reset_sdr = false;
                            if let Some(sw) = &switch_display {
                                sw.store(index, Ordering::Release);
                                shared.display.store(index, Ordering::Relaxed);
                                // Phase 1：切到 SDR 显示器必须主动复位 P010→NV12 并重建编码器，
                                // 不得继续透传 10 位（Host GPU 输出 SDR 色调映射）。
                                let is_hdr = displays
                                    .iter()
                                    .find(|d| d.index == index)
                                    .map(|d| d.hdr)
                                    .unwrap_or(false);
                                if let Some(h) = &active_hdr {
                                    h.store(is_hdr, Ordering::Release);
                                }
                                if !is_hdr
                                    && crate::video::PixelFormat::from_code(
                                        controls.pixel_format.load(Ordering::Acquire),
                                    ) == crate::video::PixelFormat::P010
                                {
                                    controls.pixel_format.store(
                                        crate::video::PixelFormat::Nv12.code(),
                                        Ordering::Release,
                                    );
                                    controls
                                        .encoder_reconfigure_seq
                                        .fetch_add(1, Ordering::AcqRel);
                                    reset_sdr = true;
                                }
                                controls.display_switch_seq.fetch_add(1, Ordering::AcqRel);
                                keyframe_req.store(true, Ordering::Release);
                                audit.record(AuditRecord {
                                    ts_ms: 0,
                                    event: "display_switched".into(),
                                    session_id: shared.session_id.clone(),
                                    peer_addr: Some(peer_addr.clone()),
                                    display: Some(index),
                                    permissions: Some(shared.current_permissions()),
                                    frames_sent: None,
                                    bytes_sent: None,
                                    reason: None,
                                });
                            }
                            let cur_display = shared.display.load(Ordering::Relaxed);
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::DisplaysList {
                                    displays: displays.clone(),
                                    active_display: cur_display,
                                })
                                .await;
                            let cur_pref = controls
                                .encoder_preference
                                .lock()
                                .unwrap()
                                .as_str()
                                .to_string();
                            let (codec, color_space, hdr_active, fallback_reason) = if reset_sdr {
                                wait_stream_applied(
                                    &controls,
                                    prev_applied,
                                    Duration::from_millis(1500),
                                )
                                .await
                            } else {
                                wait_stream_applied(&controls, u64::MAX, Duration::ZERO).await
                            };
                            let fmt = crate::video::PixelFormat::from_code(
                                controls.applied_pixel_format.load(Ordering::Acquire),
                            )
                            .as_str()
                            .to_string();
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::StreamConfigApplied {
                                    display: cur_display,
                                    max_width: controls.target_max_width.load(Ordering::Relaxed),
                                    max_height: controls.target_max_height.load(Ordering::Relaxed),
                                    fps: controls.target_fps.load(Ordering::Relaxed),
                                    bitrate_bps: controls.target_bitrate.load(Ordering::Relaxed),
                                    abr_enabled,
                                    encoder_preference: cur_pref,
                                    pixel_format: fmt,
                                    transport: shared.transport.clone(),
                                    codec,
                                    color_space,
                                    hdr_active,
                                    fallback_reason,
                                })
                                .await;
                        }
                    }
                    ControlMsg::ViewerCapsDowngrade { capabilities } => {
                        // Wave 3：Native→浏览器回退后的安全降级；只降不升，拒绝把
                        // HEVC/AV1/P010/YUV444 继续推给只能解码 H.264 NV12 的浏览器。
                        let prev_applied = controls.applied_seq.load(Ordering::Acquire);
                        let prev_codec = crate::video::VideoCodec::from_code(
                            controls.codec.load(Ordering::Acquire),
                        );
                        let supports_codec = |name: &str| {
                            capabilities
                                .codecs
                                .iter()
                                .any(|c| c.codec.eq_ignore_ascii_case(name))
                        };
                        let new_codec = match prev_codec {
                            crate::video::VideoCodec::Hevc if !supports_codec("hevc") => {
                                crate::video::VideoCodec::H264
                            }
                            crate::video::VideoCodec::Av1 if !supports_codec("av1") => {
                                crate::video::VideoCodec::H264
                            }
                            other => other,
                        };
                        let hdr_supported = capabilities.hdr_output
                            && capabilities.codecs.iter().any(|c| {
                                c.codec.eq_ignore_ascii_case(new_codec.as_str())
                                    && c.pixel_formats
                                        .iter()
                                        .any(|f| f.eq_ignore_ascii_case("p010"))
                            });
                        hdr_passthrough = hdr_passthrough && hdr_supported;
                        viewer_supports_yuv444 = viewer_supports_yuv444
                            && session_supports_yuv444(new_codec, Some(&capabilities));
                        let viewer_supports_opus = capabilities
                            .audio_codecs
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case("opus"));
                        if viewer_audio_opus && !viewer_supports_opus {
                            viewer_audio_opus = false;
                            opus_encoder = None;
                        }
                        controls
                            .allow_hdr_passthrough
                            .store(hdr_passthrough, Ordering::Release);

                        let mut need_enc_reconfig = false;
                        if new_codec != prev_codec {
                            controls
                                .codec
                                .store(new_codec.code(), Ordering::Release);
                            need_enc_reconfig = true;
                        }
                        let cur_fmt = crate::video::PixelFormat::from_code(
                            controls.pixel_format.load(Ordering::Acquire),
                        );
                        let safe_fmt = (cur_fmt == crate::video::PixelFormat::P010 && !hdr_passthrough)
                            || (cur_fmt == crate::video::PixelFormat::Yuv444
                                && !viewer_supports_yuv444);
                        if safe_fmt {
                            controls
                                .pixel_format
                                .store(crate::video::PixelFormat::Nv12.code(), Ordering::Release);
                            need_enc_reconfig = true;
                        }
                        if need_enc_reconfig {
                            controls.encoder_reconfigure_seq.fetch_add(1, Ordering::AcqRel);
                        }
                        keyframe_req.store(true, Ordering::Release);
                        {
                            let mut profile = shared.main_stream_profile.lock().unwrap();
                            if let Some(profile) = profile.as_mut() {
                                profile.codec = new_codec.as_str().to_string();
                                profile.hdr_active = hdr_passthrough;
                                if !hdr_passthrough {
                                    profile.color_space = "bt709-sdr".into();
                                }
                                profile.pixel_format = crate::video::PixelFormat::from_code(
                                    controls.pixel_format.load(Ordering::Acquire),
                                )
                                .as_str()
                                .to_string();
                            }
                        }
                        audit.record(AuditRecord {
                            ts_ms: 0,
                            event: "viewer_caps_downgraded".into(),
                            session_id: shared.session_id.clone(),
                            peer_addr: Some(peer_addr.clone()),
                            display: Some(shared.display.load(Ordering::Relaxed)),
                            permissions: Some(shared.current_permissions()),
                            frames_sent: None,
                            bytes_sent: None,
                            reason: Some(format!(
                                "codec={} hdr={} yuv444={}",
                                new_codec.as_str(),
                                hdr_passthrough,
                                viewer_supports_yuv444
                            )),
                        });
                        let (codec, color_space, hdr_active, fallback_reason) =
                            if need_enc_reconfig {
                                let (c, cs, hdr, reason) = wait_stream_applied(
                                    &controls,
                                    prev_applied,
                                    Duration::from_millis(3000),
                                )
                                .await;
                                if c.is_empty() {
                                    (
                                        new_codec.as_str().to_string(),
                                        "bt709-sdr".to_string(),
                                        false,
                                        reason.or_else(|| Some("encoder_not_ready".into())),
                                    )
                                } else {
                                    (c, cs, hdr, reason)
                                }
                            } else {
                                wait_stream_applied(&controls, u64::MAX, Duration::ZERO).await
                            };
                        let applied_fmt = if need_enc_reconfig && codec == "h264" {
                            let fmt = crate::video::PixelFormat::from_code(
                                controls.applied_pixel_format.load(Ordering::Acquire),
                            );
                            if fmt == crate::video::PixelFormat::Yuv444
                                || fmt == crate::video::PixelFormat::P010
                            {
                                "nv12".to_string()
                            } else {
                                fmt.as_str().to_string()
                            }
                        } else {
                            crate::video::PixelFormat::from_code(
                                controls.applied_pixel_format.load(Ordering::Acquire),
                            )
                            .as_str()
                            .to_string()
                        };
                        let pref_label = controls
                            .encoder_preference
                            .lock()
                            .unwrap()
                            .as_str()
                            .to_string();
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::StreamConfigApplied {
                                display: shared.display.load(Ordering::Relaxed),
                                max_width: controls.target_max_width.load(Ordering::Relaxed),
                                max_height: controls.target_max_height.load(Ordering::Relaxed),
                                fps: controls.target_fps.load(Ordering::Relaxed),
                                bitrate_bps: controls.target_bitrate.load(Ordering::Relaxed),
                                abr_enabled,
                                encoder_preference: pref_label,
                                pixel_format: applied_fmt,
                                transport: shared.transport.clone(),
                                codec,
                                color_space,
                                hdr_active,
                                fallback_reason,
                            })
                            .await;
                    }
                    ControlMsg::UpdateStreamConfig {
                        preset,
                        max_width,
                        max_height,
                        max_fps,
                        bitrate_bps,
                        abr_enabled: req_abr,
                        encoder_preference,
                        pixel_format,
                    } => {
                        let prev_applied = controls.applied_seq.load(Ordering::Acquire);
                        let mut cur_w = controls.target_max_width.load(Ordering::Relaxed);
                        let mut cur_h = controls.target_max_height.load(Ordering::Relaxed);
                        let mut cur_fps = controls.target_fps.load(Ordering::Relaxed);
                        // Wave 4：以「总预算码率」为基准，绝不能拿已扣 FEC 的媒体码率再扣一次。
                        let mut cur_br = base_total_bitrate_bps;
                        let mut need_enc_reconfig = false;

                        let prev_fps = cur_fps;
                        if let Some(p) = preset.as_deref().and_then(crate::abr::parse_preset) {
                            cur_w = p.width;
                            cur_h = p.height;
                            cur_fps = p.fps;
                            cur_br = p.bitrate_bps;
                            if cur_fps != prev_fps {
                                need_enc_reconfig = true;
                            }
                        }
                        if let Some(w) = max_width {
                            cur_w = (w.clamp(320, 3840)) & !1;
                        }
                        if let Some(h) = max_height {
                            cur_h = (h.clamp(240, 2160)) & !1;
                        }
                        if let Some(f) = max_fps {
                            let clamped = f.clamp(1, 144);
                            if clamped != cur_fps {
                                cur_fps = clamped;
                                need_enc_reconfig = true;
                            }
                        }
                        if let Some(b) = bitrate_bps {
                            // RD18：上限与启动通道 / 编码器校验对齐到 100 Mbps。
                            cur_br = b.clamp(500_000, 100_000_000);
                        }
                        if let Some(en) = req_abr {
                            abr_enabled = en;
                        }
                        if let Some(pref_str) = encoder_preference.as_deref() {
                            if let Some(pref) = crate::video::EncoderPreference::parse(pref_str) {
                                let mut slot = controls.encoder_preference.lock().unwrap();
                                if *slot != pref {
                                    *slot = pref;
                                    need_enc_reconfig = true;
                                }
                            }
                        }
                        // RD17：清晰文字模式请求真 4:4:4；编码器不支持时流水线会回落并把实际格式
                        // 写回 `controls.pixel_format`，随后的 StreamConfigApplied 报告真实生效值。
                        if let Some(fmt_str) = pixel_format.as_deref() {
                            // Phase 4：复用全局解析（p010/10bit/hdr10），未知值仍为 None 不误触发。
                            let want = crate::video::PixelFormat::parse(fmt_str);
                            if let Some(want) = want.filter(|&want| {
                                (want != crate::video::PixelFormat::Yuv444
                                    || viewer_supports_yuv444)
                                    && (want != crate::video::PixelFormat::P010 || hdr_passthrough)
                            }) {
                                if controls.pixel_format.load(Ordering::Acquire) != want.code() {
                                    controls.pixel_format.store(want.code(), Ordering::Release);
                                    // 先按请求值重建编码器；真不支持时流水线回落并再次自愈。
                                    need_enc_reconfig = true;
                                }
                            }
                        }

                        // Phase 3：仅在显式开启 follow_viewer_resolution 且仍持有控制权时，
                        // 才临时把被控端显示器切到主控端请求的分辨率（Drop/pending 快照负责恢复）。
                        if follow_viewer_resolution
                            && session_control.load(Ordering::Acquire)
                            && display_guard.apply_resolution(cur_w, cur_h)
                        {
                            source_size = (cur_w, cur_h);
                            crate::log_diag(&format!(
                                "[rd-display] switched display resolution to {cur_w}x{cur_h}"
                            ));
                        }
                        controls.target_max_width.store(cur_w, Ordering::Relaxed);
                        controls.target_max_height.store(cur_h, Ordering::Relaxed);
                        controls.target_fps.store(cur_fps, Ordering::Relaxed);
                        base_total_bitrate_bps = cur_br;
                        fec_ctrl.set_base_bitrate(cur_br);
                        channel
                            .transport_bitrate_bps
                            .store(cur_br, Ordering::Relaxed);
                        let merged = fec_ctrl.decision();
                        channel
                            .fec_parity
                            .store(merged.parity_per_block as u32, Ordering::Relaxed);
                        let merged_media = merged.media_bitrate_bps.min(cur_br);
                        controls
                            .target_bitrate
                            .store(merged_media, Ordering::Relaxed);
                        channel
                            .video_bitrate_bps
                            .store(merged_media, Ordering::Relaxed);
                        // RD18：手动改档后保留已学安全带宽，避免切到 2K/4K 瞬间盲打满预设码率冲垮隧道。
                        let learned_bps = adaptive.current().bitrate_bps;
                        let (sw, sh) = source_size;
                        adaptive = crate::abr::AdaptiveController::for_target_with_source(
                            cur_w,
                            cur_h,
                            cur_fps,
                            sw,
                            sh,
                            crate::abr::AdaptiveConfig::from_env(),
                        );
                        if cur_br > learned_bps {
                            adaptive.with_initial_bitrate_hint(learned_bps);
                            let hint_bps = adaptive.current().bitrate_bps;
                            base_total_bitrate_bps = hint_bps;
                            fec_ctrl.set_base_bitrate(hint_bps);
                            channel
                                .transport_bitrate_bps
                                .store(hint_bps, Ordering::Relaxed);
                            let merged = fec_ctrl.decision();
                            let hint_media = merged.media_bitrate_bps.min(hint_bps);
                            controls
                                .target_bitrate
                                .store(hint_media, Ordering::Relaxed);
                            channel
                                .video_bitrate_bps
                                .store(hint_media, Ordering::Relaxed);
                        }
                        *shared.stream.lock().unwrap() = Some(StreamSnapshot {
                            max_width: cur_w,
                            max_height: cur_h,
                            fps: cur_fps,
                            bitrate_bps: cur_br,
                            abr_enabled,
                            source_width: sw,
                            source_height: sh,
                        });
                        if need_enc_reconfig {
                            controls.encoder_reconfigure_seq.fetch_add(1, Ordering::AcqRel);
                        }
                        keyframe_req.store(true, Ordering::Release);

                        let pref_label = controls
                            .encoder_preference
                            .lock()
                            .unwrap()
                            .as_str()
                            .to_string();
                        audit.record(AuditRecord {
                            ts_ms: 0,
                            event: "stream_config_updated".into(),
                            session_id: shared.session_id.clone(),
                            peer_addr: Some(peer_addr.clone()),
                            display: Some(shared.display.load(Ordering::Relaxed)),
                            permissions: Some(shared.current_permissions()),
                            frames_sent: None,
                            bytes_sent: None,
                            reason: Some(format!(
                                "{cur_w}x{cur_h}@{cur_fps}fps {}kbps abr={abr_enabled} enc={pref_label}",
                                cur_br / 1000
                            )),
                        });
                        let (codec, color_space, hdr_active, fallback_reason) = if need_enc_reconfig {
                            wait_stream_applied(
                                &controls,
                                prev_applied,
                                Duration::from_millis(1500),
                            )
                            .await
                        } else {
                            wait_stream_applied(&controls, u64::MAX, Duration::ZERO).await
                        };
                        let applied_fmt = crate::video::PixelFormat::from_code(
                            controls.applied_pixel_format.load(Ordering::Acquire),
                        )
                        .as_str()
                        .to_string();
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::StreamConfigApplied {
                                display: shared.display.load(Ordering::Relaxed),
                                max_width: cur_w,
                                max_height: cur_h,
                                fps: cur_fps,
                                bitrate_bps: cur_br,
                                abr_enabled,
                                encoder_preference: pref_label,
                                pixel_format: applied_fmt,
                                transport: shared.transport.clone(),
                                codec,
                                color_space,
                                hdr_active,
                                fallback_reason,
                            })
                            .await;
                    }
                    ControlMsg::PrivacyControl {
                        privacy_screen,
                        privacy_mode,
                        lock_local_input,
                    } => {
                        let requested_mode =
                            crate::privacy::PrivacyScreenMode::resolve(privacy_screen, privacy_mode);
                        #[allow(unused_mut)]
                        let mut active_mode = crate::privacy::PrivacyScreenMode::Off;
                        #[allow(unused_mut)]
                        let mut lock_on = false;
                        let mut supported = cfg!(windows);
                        let mut messages: Vec<String> = Vec::new();
                        if !session_control.load(Ordering::Acquire) {
                            messages.push("control permission required for privacy controls".into());
                        } else {
                            #[cfg(windows)]
                            {
                                // 若本地用户此前已通过紧急热键退出隐私屏，先清理失效句柄。
                                if let Some(c) = privacy_curtain.as_ref() {
                                    if !c.is_active() {
                                        drop(privacy_curtain.take());
                                    }
                                }
                                if requested_mode.is_active() {
                                    if let Some(c) = privacy_curtain.as_ref() {
                                        c.set_mode(requested_mode);
                                        active_mode = requested_mode;
                                        messages.push(privacy_curtain_active_msg(requested_mode));
                                    } else {
                                        match crate::win::privacy::WinPrivacyCurtain::start_with_options(
                                            requested_mode,
                                            privacy_image.as_deref(),
                                        ) {
                                            Ok(c) => {
                                                privacy_curtain = Some(c);
                                                active_mode = requested_mode;
                                                messages.push(privacy_curtain_active_msg(requested_mode));
                                            }
                                            Err(e) => {
                                                supported = false;
                                                messages.push(e);
                                            }
                                        }
                                    }
                                    // P0-6：隐私屏激活期间禁止叠加 BlockInput —— 系统级输入阻断会拦截
                                    // 本地紧急热键 Ctrl+Alt+Shift+P 导致无法从机主侧解除锁定。
                                    if local_input_lock.is_some() {
                                        drop(local_input_lock.take());
                                        messages.push("local input lock released: BlockInput would block the emergency hotkey while privacy screen is active".into());
                                    }
                                } else {
                                    drop(privacy_curtain.take());
                                }

                                if lock_local_input && !active_mode.is_active() {
                                    if local_input_lock.is_none() {
                                        match crate::win::privacy::engage_local_input_lock() {
                                            Ok(g) => {
                                                local_input_lock = Some(g);
                                                lock_on = true;
                                                messages.push("local input locked (local user cannot use keyboard/mouse until control is released)".into());
                                            }
                                            Err(e) => messages.push(e),
                                        }
                                    } else {
                                        lock_on = true;
                                    }
                                } else if lock_local_input && active_mode.is_active() {
                                    lock_on = false;
                                    messages.push("local input lock skipped while privacy screen is active (would block Ctrl+Alt+Shift+P)".into());
                                } else {
                                    drop(local_input_lock.take());
                                }
                            }
                            #[cfg(not(windows))]
                            {
                                let _ = (requested_mode, lock_local_input);
                                supported = false;
                                messages.push("privacy curtain & BlockInput are Windows-only".into());
                            }
                        }
                        let priv_on = active_mode.is_active();
                        let msg_str = if messages.is_empty() {
                            "privacy controls updated".into()
                        } else {
                            messages.join("; ")
                        };
                        audit.record(AuditRecord {
                            ts_ms: 0,
                            event: "privacy_updated".into(),
                            session_id: shared.session_id.clone(),
                            peer_addr: Some(peer_addr.clone()),
                            display: Some(shared.display.load(Ordering::Relaxed)),
                            permissions: Some(shared.current_permissions()),
                            frames_sent: None,
                            bytes_sent: None,
                            reason: Some(format!(
                                "privacy={} lock={lock_on}",
                                active_mode.as_str()
                            )),
                        });
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::PrivacyState {
                                privacy_screen: priv_on,
                                privacy_mode: active_mode,
                                lock_local_input: lock_on,
                                supported,
                                message: msg_str,
                            })
                            .await;
                    }
                    ControlMsg::Input { events } => {
                        if session_control.load(Ordering::Acquire) {
                            if !events.is_empty() {
                                controls.note_input();
                            }
                            // RD21.7：首次注入留环境诊断（会话/桌面/完整性）到快照与审计。
                            {
                                let mut slot = shared.input_diag.lock().unwrap();
                                if slot.is_none() {
                                    let diag = capture_input_diag();
                                    *slot = Some(diag.clone());
                                    drop(slot);
                                    audit.record(AuditRecord {
                                        ts_ms: 0,
                                        event: "input_diag".into(),
                                        session_id: shared.session_id.clone(),
                                        peer_addr: Some(peer_addr.clone()),
                                        display: Some(shared.display.load(Ordering::Relaxed)),
                                        permissions: Some(session_permissions(
                                            session_control.load(Ordering::Acquire),
                                        )),
                                        frames_sent: None,
                                        bytes_sent: None,
                                        reason: Some(diag),
                                    });
                                }
                            }
                            let w = controls.target_max_width.load(Ordering::Relaxed);
                            let h = controls.target_max_height.load(Ordering::Relaxed);
                            for ev in &events {
                                if let crate::input::InputEvent::MouseMove { x, y } = ev {
                                    let _ = banner.on_remote_cursor(*x, *y, w, h);
                                }
                                shared.input_received.fetch_add(1, Ordering::Relaxed);
                                if let Err(e) = tracker.inject(ev) {
                                    shared.input_failed.fetch_add(1, Ordering::Relaxed);
                                    *shared.last_input_error.lock().unwrap() = Some(e.clone());
                                    if !input_failure_audited {
                                        input_failure_audited = true;
                                        audit.record(AuditRecord {
                                            ts_ms: 0,
                                            event: "input_inject_failed".into(),
                                            session_id: shared.session_id.clone(),
                                            peer_addr: Some(peer_addr.clone()),
                                            display: Some(shared.display.load(Ordering::Relaxed)),
                                            permissions: Some(session_permissions(
                                                session_control.load(Ordering::Acquire),
                                            )),
                                            frames_sent: None,
                                            bytes_sent: None,
                                            reason: Some(e),
                                        });
                                    }
                                }
                            }
                        }
                    }
                    ControlMsg::SystemAction { action } => {
                        let name = action.as_str().to_string();
                        let (ok, message, event_name) = if !session_control.load(Ordering::Acquire) {
                            (
                                false,
                                "control permission required for system action".to_string(),
                                "system_action_denied",
                            )
                        } else if !shared.allow_power_actions.load(Ordering::Acquire) {
                            (
                                false,
                                "power actions disabled by host policy".to_string(),
                                "system_action_denied",
                            )
                        } else {
                            tracker.release_all();
                            match run_platform_system_action(action) {
                                Ok(msg) => (true, msg, "system_action_executed"),
                                Err(err) => (false, err, "system_action_failed"),
                            }
                        };
                        audit.record(AuditRecord {
                            ts_ms: 0,
                            event: event_name.into(),
                            session_id: shared.session_id.clone(),
                            peer_addr: Some(peer_addr.clone()),
                            display: Some(shared.display.load(Ordering::Relaxed)),
                            permissions: Some(shared.current_permissions()),
                            frames_sent: None,
                            bytes_sent: None,
                            reason: Some(format!("{name}: {message}")),
                        });
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::ActionResult {
                                action: name,
                                ok,
                                message,
                            })
                            .await;
                    }
                    ControlMsg::ClipboardRequest => {
                        if !session_control.load(Ordering::Acquire) {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "clipboard_pull".into(),
                                    ok: false,
                                    message: "control permission required to read host clipboard"
                                        .into(),
                                })
                                .await;
                        } else {
                        match tokio::task::spawn_blocking(crate::clipboard::read_system_text)
                            .await
                            .unwrap_or_else(|e| Err(format!("clipboard read task failed: {e}")))
                        {
                            Ok(text) => {
                                let sha256 = crate::clipboard::text_sha256(&text);
                                clip_deduper.mark_remote(sha256.clone());
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::ClipboardSync { text, sha256 })
                                    .await;
                            }
                            Err(e) => {
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::ActionResult {
                                        action: "clipboard_pull".into(),
                                        ok: false,
                                        message: e,
                                    })
                                    .await;
                            }
                        }
                        // Phase 3：同步感知被控端剪贴板文件（Windows CF_HDROP），持有控制权时自动暂存到收件箱供下载。
                        if session_control.load(Ordering::Acquire) {
                            if let Ok(clip_files) = tokio::task::spawn_blocking(crate::clipboard::read_system_files)
                                .await
                                .unwrap_or_else(|e| Err(format!("clipboard files task failed: {e}")))
                            {
                                if !clip_files.is_empty() {
                                    let fm_stage = file_mgr.clone();
                                    let clip_files_for_stage = clip_files.clone();
                                    let staged_res = tokio::task::spawn_blocking(move || {
                                        fm_stage
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .stage_clipboard_files(&clip_files_for_stage)
                                    })
                                    .await
                                    .unwrap_or_else(|e| Err(format!("stage clipboard task failed: {e}")));
                                    if let Ok(staged) = staged_res {
                                        if !staged.is_empty() {
                                            let fm_list = file_mgr.clone();
                                            let entries = tokio::task::spawn_blocking(move || {
                                                let guard = fm_list.lock().unwrap_or_else(|e| e.into_inner());
                                                (guard.list_files().unwrap_or_default(), guard.root().to_string_lossy().into_owned())
                                            })
                                            .await
                                            .unwrap_or_else(|_| (Vec::new(), String::new()));
                                            let (entries, root_dir) = entries;
                                            let _ = channel
                                                .ctrl_tx
                                                .send(ControlMsg::FileListResponse {
                                                    dir: root_dir,
                                                    entries,
                                                })
                                                .await;
                                            let _ = channel
                                                .ctrl_tx
                                                .send(ControlMsg::ActionResult {
                                                    action: "clipboard_files".into(),
                                                    ok: true,
                                                    message: format!(
                                                        "staged {} host clipboard file(s) to inbox: {}",
                                                        staged.len(),
                                                        staged.join(", ")
                                                    ),
                                                })
                                                .await;
                                        }
                                    }
                                }
                            }
                        }
                        }
                    }
                    ControlMsg::ClipboardOffer { offer } => {
                        if session_control.load(Ordering::Acquire) {
                            if let Err(e) = crate::clipboard_offer::validate_offer(&offer) {
                                crate::log_diag(&format!(
                                    "[rd-clip-offer] host rejected viewer offer id={}: {e}",
                                    offer.offer_id
                                ));
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::ActionResult {
                                        action: "clipboard_offer".into(),
                                        ok: false,
                                        message: e,
                                    })
                                    .await;
                            } else {
                                // 若新的清单与残留上传批次不同，先丢弃旧的未完成上传与临时目录。
                                if clipboard_batch_offer_id
                                    .as_deref()
                                    .is_some_and(|prev| prev != offer.offer_id.as_str())
                                {
                                    clipboard_uploads.clear();
                                    clipboard_batch_paths.clear();
                                    clipboard_upload_image = None;
                                    clipboard_batch_offer_id = None;
                                    if let Some(dir) = clipboard_batch_dir.take() {
                                        let _ = tokio::task::spawn_blocking(move || {
                                            std::fs::remove_dir_all(dir)
                                        })
                                        .await;
                                    }
                                }
                                let offer_id_ack = offer.offer_id.clone();
                                #[cfg_attr(not(windows), allow(unused_mut))]
                                let mut virtual_ready = false;
                                #[cfg(windows)]
                                {
                                    if channel.bulk_proto_v2.load(Ordering::Acquire)
                                        && !offer.files.is_empty()
                                        && offer.total_bytes
                                            > crate::clipboard_offer::EAGER_CLIPBOARD_MAX_BYTES
                                        && crate::win::virtual_clipboard::can_publish_virtual_offer(
                                            &offer,
                                        )
                                    {
                                        if let Some(vc) = host_vclip.as_ref() {
                                            match vc.publish(
                                                offer.clone(),
                                                vclip_pull_tx.clone(),
                                                Some(vclip_cancel_tx.clone()),
                                            ) {
                                                Ok(()) => {
                                                    virtual_ready = true;
                                                    last_clip_seq =
                                                        crate::clipboard::clipboard_sequence_number(
                                                        );
                                                    let cur_fp = tokio::task::spawn_blocking(|| {
                                                        let p = crate::clipboard::read_system_clipboard_paths()
                                                            .unwrap_or_default();
                                                        let img = crate::clipboard::read_system_image()
                                                            .ok()
                                                            .flatten();
                                                        clipboard_fingerprint(&p, img.as_ref())
                                                    })
                                                    .await
                                                    .unwrap_or_default();
                                                    last_clip_fp = Some(cur_fp);
                                                    suppress_clipboard_offer_once = false;
                                                    crate::log_diag(&format!(
                                                        "[rd-clip-offer] host published virtual clipboard id={} files={} total={}",
                                                        offer.offer_id,
                                                        offer.file_count(),
                                                        offer.total_bytes
                                                    ));
                                                }
                                                Err(e) => {
                                                    crate::log_diag(&format!(
                                                        "[rd-clip-offer] host virtual clipboard publish failed: {e}"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                                crate::log_diag(&format!(
                                    "[rd-clip-offer] host accepted viewer offer id={} files={} image={} total={} virtual={}",
                                    offer.offer_id,
                                    offer.file_count(),
                                    offer.image.is_some(),
                                    offer.total_bytes,
                                    virtual_ready
                                ));
                                viewer_clip_offer = Some(offer);
                                let _ = channel.ctrl_tx.try_send(ControlMsg::ClipboardOfferAck {
                                    offer_id: offer_id_ack,
                                    virtual_ready,
                                });
                            }
                        }
                    }
                    ControlMsg::ClipboardPullCancel { offer_id, entry_id } => {
                        if let Some(eid) = entry_id {
                            if let Some(c) = clip_pull_cancels.remove(&(offer_id, eid)) {
                                c.store(true, Ordering::Release);
                            }
                        } else {
                            clip_pull_cancels.retain(|(oid, _), c| {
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
                        want_image,
                        entry_id,
                    } => {
                        if !session_control.load(Ordering::Acquire) {
                            continue;
                        }
                        let Some(local) = outgoing_clip_offer.as_ref().cloned() else {
                            continue;
                        };
                        if local.offer.offer_id != offer_id {
                            continue;
                        }
                        if want_files {
                            let target_entry = entry_id.clone();
                            let file_jobs: Vec<(String, String, PathBuf, u64)> = local
                                .offer
                                .files
                                .iter()
                                .filter(|e| {
                                    !e.is_dir
                                        && target_entry
                                            .as_deref()
                                            .is_none_or(|want| want == e.entry_id)
                                })
                                .filter_map(|entry| {
                                    local.path_for(&entry.entry_id).map(|p| {
                                        (
                                            entry.entry_id.clone(),
                                            entry.rel_path.clone(),
                                            p.to_path_buf(),
                                            entry.size,
                                        )
                                    })
                                })
                                .collect();
                            if target_entry.is_none() {
                                for prev in clip_pull_cancels.drain() {
                                    prev.1.store(true, Ordering::Release);
                                }
                            }
                            if !file_jobs.is_empty() {
                                if let Some(ref eid) = target_entry {
                                    let key = (offer_id.clone(), eid.clone());
                                    if let Some(prev) = clip_pull_cancels.remove(&key) {
                                        prev.store(true, Ordering::Release);
                                    }
                                    let pull_cancel = Arc::new(AtomicBool::new(false));
                                    clip_pull_cancels.insert(key, pull_cancel.clone());
                                    let bulk_tx = channel.bulk_tx.clone();
                                    let ctrl_tx = channel.ctrl_tx.clone();
                                    let stop = session_stop.clone();
                                    let gstop = global_stop.clone();
                                    let control = session_control.clone();
                                    let offer_id = offer_id.clone();
                                    tokio::spawn(async move {
                                        for (eid, rel_path, path, total) in file_jobs {
                                            if pull_cancel.load(Ordering::Acquire) {
                                                break;
                                            }
                                            stream_clipboard_file(
                                                bulk_tx.clone(),
                                                ctrl_tx.clone(),
                                                pull_cancel.clone(),
                                                stop.clone(),
                                                gstop.clone(),
                                                control.clone(),
                                                offer_id.clone(),
                                                eid,
                                                rel_path,
                                                path,
                                                total,
                                            )
                                            .await;
                                        }
                                    });
                                } else {
                                    let pull_cancel = Arc::new(AtomicBool::new(false));
                                    clip_pull_cancels
                                        .insert((offer_id.clone(), "*".into()), pull_cancel.clone());
                                    let bulk_tx = channel.bulk_tx.clone();
                                    let ctrl_tx = channel.ctrl_tx.clone();
                                    let stop = session_stop.clone();
                                    let gstop = global_stop.clone();
                                    let control = session_control.clone();
                                    let offer_id = offer_id.clone();
                                    tokio::spawn(async move {
                                        for (eid, rel_path, path, total) in file_jobs {
                                            if pull_cancel.load(Ordering::Acquire)
                                                || stop.load(Ordering::Relaxed)
                                                || gstop.load(Ordering::Relaxed)
                                                || !control.load(Ordering::Relaxed)
                                            {
                                                break;
                                            }
                                            stream_clipboard_file(
                                                bulk_tx.clone(),
                                                ctrl_tx.clone(),
                                                pull_cancel.clone(),
                                                stop.clone(),
                                                gstop.clone(),
                                                control.clone(),
                                                offer_id.clone(),
                                                eid,
                                                rel_path,
                                                path,
                                                total,
                                            )
                                            .await;
                                        }
                                    });
                                }
                            }
                        }
                        if want_image {
                            if let Some(image) = local.image().cloned() {
                                let pull_cancel = Arc::new(AtomicBool::new(false));
                                clip_pull_cancels
                                    .insert((offer_id.clone(), "image".into()), pull_cancel.clone());
                                let bulk_tx = channel.bulk_tx.clone();
                                let stop = session_stop.clone();
                                let gstop = global_stop.clone();
                                let control = session_control.clone();
                                let offer_id = offer_id.clone();
                                tokio::spawn(async move {
                                    stream_clipboard_image(
                                        bulk_tx,
                                        pull_cancel,
                                        stop,
                                        gstop,
                                        control,
                                        offer_id,
                                        image,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                    ControlMsg::ClipboardStageDirs { offer_id } => {
                        let mut ok = false;
                        let mut saved_path: Option<String> = None;
                        let message;
                        if !session_control.load(Ordering::Acquire) {
                            message = "control permission required to write host clipboard".into();
                        } else if let Some(offer) =
                            viewer_clip_offer.as_ref().filter(|o| o.offer_id == offer_id)
                        {
                            let batch = transfer_dir.join("clipboard").join(format!(
                                "batch-{}-{}",
                                now_epoch_ms(),
                                &random_token_128()[..6]
                            ));
                            let mut dirs_to_create = Vec::new();
                            let mut roots = Vec::new();
                            for e in offer.files.iter().filter(|e| e.is_dir) {
                                let p = batch.join(e.rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
                                dirs_to_create.push(p);
                                if let Some(top) = e.rel_path.split('/').next() {
                                    let root = batch.join(top);
                                    if !roots.contains(&root) {
                                        roots.push(root);
                                    }
                                }
                            }
                            if roots.is_empty() {
                                message = "clipboard offer contains no directories".into();
                            } else {
                                let roots_w = roots.clone();
                                let batch_io = batch.clone();
                                let staged = tokio::task::spawn_blocking(move || {
                                    std::fs::create_dir_all(&batch_io).map_err(|e| {
                                        format!("create clipboard batch dir failed: {e}")
                                    })?;
                                    for p in dirs_to_create {
                                        std::fs::create_dir_all(&p).map_err(|e| {
                                            format!("create clipboard dir failed: {e}")
                                        })?;
                                    }
                                    crate::clipboard::write_system_files(&roots_w)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("stage dirs task failed: {e}")));
                                match staged {
                                    Ok(()) => {
                                        let fp = clipboard_fingerprint(&roots, None);
                                        let cur_text = tokio::task::spawn_blocking(
                                            crate::clipboard::read_system_text,
                                        )
                                        .await
                                        .ok()
                                        .and_then(Result::ok);
                                        if let Some(t) = cur_text {
                                            if !t.is_empty() {
                                                clip_deduper.mark_remote(
                                                    crate::clipboard::text_sha256(&t),
                                                );
                                            }
                                        }
                                        last_clip_seq = crate::clipboard::clipboard_sequence_number();
                                        last_clip_fp = Some(fp);
                                        suppress_clipboard_offer_once = false;
                                        ok = true;
                                        saved_path = Some(batch.to_string_lossy().into_owned());
                                        message = "clipboard directories staged".into();
                                        crate::log_diag(&format!(
                                            "[rd-clip-upload] host wrote {} dir root(s) to system clipboard",
                                            roots.len()
                                        ));
                                    }
                                    Err(e) => {
                                        crate::log_diag(&format!(
                                            "[rd-clip-upload] host stage dirs failed: {e}"
                                        ));
                                        message = e;
                                    }
                                }
                            }
                        } else {
                            message = "clipboard stage dirs does not match a known offer".into();
                        }
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::ClipboardTransferDone {
                                transfer_id: format!("dirs-{offer_id}"),
                                offer_id,
                                ok,
                                saved_path,
                                message,
                            })
                            .await;
                    }
                    ControlMsg::ClipboardUploadBegin {
                        transfer_id,
                        offer_id,
                        rel_path,
                        total_bytes,
                    } => {
                        let mut fail: Option<String> = None;
                        if !session_control.load(Ordering::Acquire) {
                            // 撤权后立即丢弃未完成的剪贴板批次，避免残留半成品或继续占盘。
                            clipboard_uploads.clear();
                            clipboard_batch_paths.clear();
                            clipboard_upload_image = None;
                            clipboard_batch_offer_id = None;
                            if let Some(dir) = clipboard_batch_dir.take() {
                                let _ = tokio::task::spawn_blocking(move || {
                                    std::fs::remove_dir_all(dir)
                                })
                                .await;
                            }
                            fail = Some("control permission required to write host clipboard".into());
                        } else if total_bytes > crate::file_transfer::MAX_FILE_BYTES {
                            fail = Some("clipboard upload exceeds per-file limit".into());
                        }
                        let norm_rel = match crate::clipboard_offer::sanitize_rel_path(&rel_path) {
                            Ok(p) => p,
                            Err(e) => {
                                fail = Some(e);
                                String::new()
                            }
                        };
                        if fail.is_none() {
                            let known = viewer_clip_offer.as_ref().is_some_and(|o| {
                                o.offer_id == offer_id
                                    && o.files.iter().any(|e| {
                                        !e.is_dir && e.rel_path == norm_rel && e.size == total_bytes
                                    })
                            });
                            if !known {
                                fail = Some("clipboard upload does not match a known offer".into());
                            }
                        }
                        if fail.is_none()
                            && clipboard_batch_offer_id
                                .as_deref()
                                .is_some_and(|prev| prev != offer_id.as_str())
                        {
                            clipboard_uploads.clear();
                            clipboard_batch_paths.clear();
                            clipboard_upload_image = None;
                            clipboard_batch_offer_id = None;
                            if let Some(dir) = clipboard_batch_dir.take() {
                                let _ = tokio::task::spawn_blocking(move || {
                                    std::fs::remove_dir_all(dir)
                                })
                                .await;
                            }
                        }
                        let mut new_batch: Option<PathBuf> = None;
                        if fail.is_none() && clipboard_batch_dir.is_none() {
                            let batch = transfer_dir.join("clipboard").join(format!(
                                "batch-{}-{}",
                                now_epoch_ms(),
                                &random_token_128()[..6]
                            ));
                            new_batch = Some(batch);
                        }
                        if fail.is_none() {
                            let batch = clipboard_batch_dir
                                .clone()
                                .or_else(|| new_batch.clone())
                                .unwrap();
                            let dest = batch.join(norm_rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                            let create_batch = clipboard_batch_dir.is_none();
                            let batch_io = batch.clone();
                            let dest_io = dest.clone();
                            let created = tokio::task::spawn_blocking(move || {
                                if create_batch {
                                    std::fs::create_dir_all(&batch_io).map_err(|e| {
                                        format!("create clipboard batch dir failed: {e}")
                                    })?;
                                }
                                if let Some(parent) = dest_io.parent() {
                                    std::fs::create_dir_all(parent)
                                        .map_err(|e| format!("create clipboard dir failed: {e}"))?;
                                }
                                std::fs::File::create(&dest_io)
                                    .map_err(|e| format!("create clipboard file failed: {e}"))
                            })
                            .await;
                            match created {
                                Ok(Ok(file)) => {
                                    if create_batch {
                                        clipboard_batch_dir = Some(batch);
                                        clipboard_batch_offer_id = Some(offer_id.clone());
                                    }
                                    clipboard_uploads.insert(
                                        transfer_id.clone(),
                                        HostClipUpload {
                                            rel_path: norm_rel,
                                            file,
                                            total_bytes,
                                            written: 0,
                                        },
                                    );
                                }
                                Ok(Err(e)) => fail = Some(e),
                                Err(e) => fail = Some(format!("clipboard upload task failed: {e}")),
                            }
                        }
                        if let Some(message) = fail {
                            crate::log_diag(&format!(
                                "[rd-clip-upload] begin rejected id={offer_id} tid={transfer_id}: {message}"
                            ));
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ClipboardTransferDone {
                                    transfer_id,
                                    offer_id,
                                    ok: false,
                                    saved_path: None,
                                    message,
                                })
                                .await;
                        }
                    }
                    ControlMsg::ClipboardUploadChunk {
                        transfer_id,
                        offset,
                        data_b64,
                    } => {
                        use base64::Engine;
                        if !session_control.load(Ordering::Acquire) {
                            let had = clipboard_uploads.remove(&transfer_id).is_some();
                            if had {
                                let offer_id = viewer_clip_offer
                                    .as_ref()
                                    .map(|o| o.offer_id.clone())
                                    .unwrap_or_default();
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::ClipboardTransferDone {
                                        transfer_id,
                                        offer_id,
                                        ok: false,
                                        saved_path: None,
                                        message: "control permission revoked during clipboard upload"
                                            .into(),
                                    })
                                    .await;
                            }
                            continue;
                        }
                        let data = base64::engine::general_purpose::STANDARD
                            .decode(data_b64.as_bytes())
                            .unwrap_or_default();
                        if let Some(mut up) = clipboard_uploads.remove(&transfer_id) {
                            // 乱序/超限块直接丢弃该上传（up 在此离开作用域并关闭文件）。
                            if offset == up.written
                                && up.written.saturating_add(data.len() as u64) <= up.total_bytes
                            {
                                let chunk_len = data.len() as u64;
                                let written = tokio::task::spawn_blocking(move || {
                                    use std::io::Write as _;
                                    let res = up.file.write_all(&data);
                                    if res.is_ok() {
                                        up.written += chunk_len;
                                    }
                                    (up, res)
                                })
                                .await;
                                if let Ok((up, Ok(()))) = written {
                                    clipboard_uploads.insert(transfer_id.clone(), up);
                                }
                            }
                        }
                    }
                    ControlMsg::ClipboardUploadFinish {
                        transfer_id,
                        sha256,
                        clipboard_last,
                    } => {
                        let fallback_offer_id = viewer_clip_offer
                            .as_ref()
                            .map(|o| o.offer_id.clone())
                            .or_else(|| clipboard_batch_offer_id.clone())
                            .unwrap_or_default();
                        if !session_control.load(Ordering::Acquire) {
                            clipboard_uploads.clear();
                            clipboard_batch_paths.clear();
                            clipboard_upload_image = None;
                            clipboard_batch_offer_id = None;
                            if let Some(dir) = clipboard_batch_dir.take() {
                                let _ = tokio::task::spawn_blocking(move || {
                                    std::fs::remove_dir_all(dir)
                                })
                                .await;
                            }
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ClipboardTransferDone {
                                    transfer_id,
                                    offer_id: fallback_offer_id,
                                    ok: false,
                                    saved_path: None,
                                    message: "control permission required to write host clipboard".into(),
                                })
                                .await;
                            continue;
                        }
                        let Some(up) = clipboard_uploads.remove(&transfer_id) else {
                            crate::log_diag(&format!(
                                "[rd-clip-upload] finish unknown tid={transfer_id} id={fallback_offer_id}"
                            ));
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ClipboardTransferDone {
                                    transfer_id,
                                    offer_id: fallback_offer_id,
                                    ok: false,
                                    saved_path: None,
                                    message: "unknown clipboard upload transfer".into(),
                                })
                                .await;
                            continue;
                        };
                        let HostClipUpload {
                            rel_path,
                            mut file,
                            total_bytes,
                            written,
                        } = up;
                        let batch = clipboard_batch_dir
                            .clone()
                            .unwrap_or_else(|| transfer_dir.clone());
                        let saved = batch.join(rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
                        let written_ok = written == total_bytes;
                        let saved_for_check = saved.clone();
                        let expected = sha256.clone();
                        let file_check = tokio::task::spawn_blocking(move || {
                            use std::io::Write as _;
                            let _ = file.flush();
                            drop(file);
                            if !written_ok {
                                return Ok(false);
                            }
                            if let Some(expected) = expected.as_deref() {
                                use sha2::Digest;
                                use std::io::Read as _;
                                let expected = crate::clipboard_offer::parse_sha256_hex(expected)
                                    .map_err(|_| {
                                        "clipboard file checksum mismatch".to_string()
                                    })?;
                                let mut reader = std::fs::File::open(&saved_for_check)
                                    .map_err(|_| "clipboard file checksum mismatch".to_string())?;
                                let mut hasher = sha2::Sha256::new();
                                let mut buf = [0u8; 64 * 1024];
                                loop {
                                    let n = reader.read(&mut buf).map_err(|_| {
                                        "clipboard file checksum mismatch".to_string()
                                    })?;
                                    if n == 0 {
                                        break;
                                    }
                                    hasher.update(&buf[..n]);
                                }
                                let actual: String = hasher
                                    .finalize()
                                    .iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect();
                                if actual != expected {
                                    return Err("clipboard file checksum mismatch".into());
                                }
                            }
                            Ok(true)
                        })
                        .await;
                        let mut ok = written_ok;
                        let mut message = if ok {
                            "clipboard file received".to_string()
                        } else {
                            "clipboard upload incomplete".to_string()
                        };
                        match file_check {
                            Ok(Ok(true)) => {}
                            Ok(Ok(false)) => {
                                ok = false;
                                message = "clipboard upload incomplete".into();
                            }
                            Ok(Err(e)) => {
                                ok = false;
                                message = e;
                            }
                            Err(e) => {
                                ok = false;
                                message = format!("clipboard file task failed: {e}");
                            }
                        }
                        if ok {
                            clipboard_batch_paths.push(saved.clone());
                        }
                        let offer_id = viewer_clip_offer
                            .as_ref()
                            .map(|o| o.offer_id.clone())
                            .unwrap_or_default();
                        if ok && clipboard_last {
                            let mut roots: Vec<PathBuf> = Vec::new();
                            let mut dirs_to_create: Vec<PathBuf> = Vec::new();
                            if let (Some(batch), Some(offer)) =
                                (clipboard_batch_dir.as_ref(), viewer_clip_offer.as_ref())
                            {
                                for e in &offer.files {
                                    let p = batch
                                        .join(e.rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
                                    if e.is_dir {
                                        dirs_to_create.push(p);
                                        if let Some(top) = e.rel_path.split('/').next() {
                                            let root = batch.join(top);
                                            if !roots.contains(&root) {
                                                roots.push(root);
                                            }
                                        }
                                    }
                                }
                            }
                            for p in &clipboard_batch_paths {
                                if let Ok(rel) = p.strip_prefix(&batch) {
                                    if let Some(top) = rel.components().next() {
                                        let root = batch.join(top.as_os_str());
                                        if !roots.contains(&root) {
                                            roots.push(root);
                                        }
                                    }
                                }
                            }
                            if roots.is_empty() {
                                roots.extend(clipboard_batch_paths.iter().cloned());
                            }
                            if !roots.is_empty() {
                                let roots_w = roots.clone();
                                let write_res = tokio::task::spawn_blocking(move || {
                                    for p in dirs_to_create {
                                        let _ = std::fs::create_dir_all(p);
                                    }
                                    crate::clipboard::write_system_files(&roots_w)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("write clipboard task failed: {e}")));
                                if let Err(e) = write_res {
                                    crate::log_diag(&format!(
                                        "[rd-clip-upload] host write_system_files failed: {e}"
                                    ));
                                    ok = false;
                                    message = e;
                                } else {
                                    let fp = clipboard_fingerprint(&roots, None);
                                    let cur_text = tokio::task::spawn_blocking(
                                        crate::clipboard::read_system_text,
                                    )
                                    .await
                                    .ok()
                                    .and_then(Result::ok);
                                    if let Some(t) = cur_text {
                                        if !t.is_empty() {
                                            clip_deduper.mark_remote(
                                                crate::clipboard::text_sha256(&t),
                                            );
                                        }
                                    }
                                    last_clip_seq = crate::clipboard::clipboard_sequence_number();
                                    last_clip_fp = Some(fp);
                                    suppress_clipboard_offer_once = false;
                                    crate::log_diag(&format!(
                                        "[rd-clip-upload] host wrote {} root(s) to system clipboard",
                                        roots.len()
                                    ));
                                }
                            }
                            clipboard_batch_paths.clear();
                            clipboard_batch_offer_id = None;
                            let _ = clipboard_batch_dir.take();
                        }
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::ClipboardTransferDone {
                                transfer_id,
                                offer_id,
                                ok,
                                saved_path: ok.then(|| saved.to_string_lossy().into_owned()),
                                message,
                            })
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
                        use base64::Engine;
                        let mut fail: Option<String> = None;
                        if !session_control.load(Ordering::Acquire) {
                            fail = Some("control permission required to write host clipboard".into());
                        }
                        let meta_match = viewer_clip_offer.as_ref().and_then(|o| {
                            o.image.as_ref().filter(|m| {
                                o.offer_id == offer_id
                                    && m.width == width
                                    && m.height == height
                                    && m.mime == mime
                                    && m.size == total_bytes
                            })
                        });
                        if fail.is_none() && meta_match.is_none() {
                            fail = Some("clipboard image does not match a known offer".into());
                        }
                        if fail.is_none() {
                            let bytes = match base64::engine::general_purpose::STANDARD
                                .decode(data_b64.as_bytes())
                            {
                                Ok(b) => b,
                                Err(_) => {
                                    fail = Some("invalid clipboard image chunk encoding".into());
                                    Vec::new()
                                }
                            };
                            if fail.is_none() {
                                let entry = clipboard_upload_image.get_or_insert_with(|| {
                                    (offer_id.clone(), total_bytes, Vec::new())
                                });
                                if entry.0 != offer_id || entry.1 != total_bytes {
                                    fail = Some("clipboard image transfer mismatch".into());
                                } else if offset != entry.2.len() as u64 {
                                    fail = Some("out-of-order clipboard image chunk".into());
                                } else if entry.2.len() + bytes.len() > total_bytes as usize
                                    || entry.2.len() + bytes.len()
                                        > crate::clipboard_offer::MAX_CLIPBOARD_IMAGE_BYTES
                                {
                                    fail = Some("clipboard image exceeds declared size".into());
                                } else {
                                    entry.2.extend_from_slice(&bytes);
                                    if eof {
                                        if entry.2.len() as u64 != total_bytes {
                                            fail = Some("clipboard image incomplete at eof".into());
                                        } else if let Some(expected) = sha256.as_deref() {
                                            match crate::clipboard_offer::parse_sha256_hex(expected) {
                                                Ok(expected)
                                                    if crate::clipboard_offer::sha256_hex(&entry.2)
                                                        == expected => {}
                                                _ => {
                                                    fail = Some(
                                                        "clipboard image checksum mismatch".into(),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(err) = fail {
                            clipboard_upload_image = None;
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ClipboardTransferDone {
                                    transfer_id: "clipboard-image".into(),
                                    offer_id,
                                    ok: false,
                                    saved_path: None,
                                    message: err,
                                })
                                .await;
                        } else if eof {
                            if let Some((offer_id_done, _, data)) = clipboard_upload_image.take() {
                                let img = crate::clipboard_offer::ClipboardImageData {
                                    mime: mime.clone(),
                                    width,
                                    height,
                                    data,
                                };
                                let write_res = tokio::task::spawn_blocking(move || {
                                    crate::clipboard::write_system_image(&img)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("write image task failed: {e}")));
                                let (ok, message) = match write_res {
                                    Ok(()) => {
                                        let cur_img = tokio::task::spawn_blocking(|| {
                                            let paths = crate::clipboard::read_system_clipboard_paths()
                                                .unwrap_or_default();
                                            let image = crate::clipboard::read_system_image()
                                                .ok()
                                                .flatten();
                                            clipboard_fingerprint(&paths, image.as_ref())
                                        })
                                        .await
                                        .unwrap_or_default();
                                        last_clip_seq = crate::clipboard::clipboard_sequence_number();
                                        last_clip_fp = Some(cur_img);
                                        suppress_clipboard_offer_once = false;
                                        crate::log_diag(
                                            "[rd-clip-upload] host wrote image to system clipboard",
                                        );
                                        (true, "host clipboard image updated".to_string())
                                    }
                                    Err(e) => {
                                        crate::log_diag(&format!(
                                            "[rd-clip-upload] host write_system_image failed: {e}"
                                        ));
                                        (false, e)
                                    }
                                };
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::ClipboardTransferDone {
                                        transfer_id: "clipboard-image".into(),
                                        offer_id: offer_id_done,
                                        ok,
                                        saved_path: None,
                                        message,
                                    })
                                    .await;
                            }
                        }
                    }
                    ControlMsg::SharedDirListRequest => {
                        let sd = shared_dirs.clone();
                        let vn = viewer_name.clone();
                        let pa = peer_addr.clone();
                        let dirs = tokio::task::spawn_blocking(move || sd.list_for(&vn, &pa))
                            .await
                            .unwrap_or_default();
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::SharedDirList { dirs })
                            .await;
                    }
                    ControlMsg::SharedDirDownloadRequest {
                        transfer_id,
                        dir_id,
                        rel_path,
                    } => {
                        let Some(grant) = shared_dirs
                            .find_authorized(&dir_id, &viewer_name, &peer_addr)
                            .cloned()
                        else {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "shared_dir_download".into(),
                                    ok: false,
                                    message: "shared directory not authorized for this viewer".into(),
                                })
                                .await;
                            continue;
                        };
                        let Some(permit) = shared_dir_downloads.clone().try_acquire_owned().ok()
                        else {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "shared_dir_download".into(),
                                    ok: false,
                                    message: "too many concurrent shared dir downloads".into(),
                                })
                                .await;
                            continue;
                        };
                        let rel_for_task = rel_path.clone();
                        let open_res = tokio::task::spawn_blocking(move || {
                            crate::shared_dirs::open_shared_file(&grant, &rel_for_task)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("shared dir open task failed: {e}")));
                        match open_res {
                            Ok((file, total)) => {
                                let ctrl_tx = channel.ctrl_tx.clone();
                                let qdelay = channel.queue_delay_ms.clone();
                                let congested = net_congested.clone();
                                let stop = session_stop.clone();
                                let gstop = global_stop.clone();
                                let control = session_control.clone();
                                let task = spawn_shared_dir_stream(
                                    file,
                                    total,
                                    permit,
                                    ctrl_tx,
                                    qdelay,
                                    Some(congested),
                                    stop,
                                    gstop,
                                    control,
                                    transfer_id,
                                    rel_path,
                                );
                                task.await.ok();
                            }
                            Err(e) => {
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::ActionResult {
                                        action: "shared_dir_download".into(),
                                        ok: false,
                                        message: e,
                                    })
                                    .await;
                            }
                        }
                    }
                    ControlMsg::ClipboardSync { text, sha256 } => {
                        if !session_control.load(Ordering::Acquire) {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "clipboard_push".into(),
                                    ok: false,
                                    message: "control permission required to write host clipboard"
                                        .into(),
                                })
                                .await;
                        } else {
                            let text_for_write = text.clone();
                            let (ok, message) = match tokio::task::spawn_blocking(move || {
                                crate::clipboard::write_system_text(&text_for_write)
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("clipboard write task failed: {e}")))
                            {
                                Ok(()) => {
                                    let h = if sha256.is_empty() {
                                        crate::clipboard::text_sha256(&text)
                                    } else {
                                        sha256
                                    };
                                    clip_deduper.mark_remote(h);
                                    (true, "host clipboard updated".into())
                                }
                                Err(e) => (false, e),
                            };
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "clipboard_push".into(),
                                    ok,
                                    message,
                                })
                                .await;
                        }
                    }
                    ControlMsg::FileListRequest => {
                        if !session_control.load(Ordering::Acquire) {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "file_list".into(),
                                    ok: false,
                                    message: "control permission required to list host inbox".into(),
                                })
                                .await;
                        } else {
                        let fm_list = file_mgr.clone();
                        let (entries, root_dir) = tokio::task::spawn_blocking(move || {
                            let guard = fm_list.lock().unwrap_or_else(|e| e.into_inner());
                            (guard.list_files().unwrap_or_default(), guard.root().to_string_lossy().into_owned())
                        })
                        .await
                        .unwrap_or_else(|_| (Vec::new(), String::new()));
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::FileListResponse {
                                dir: root_dir,
                                entries,
                            })
                            .await;
                        }
                    }
                    ControlMsg::FileUploadBegin {
                        transfer_id,
                        name,
                        total_bytes,
                        resume,
                    } => {
                        if !session_control.load(Ordering::Acquire) {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::FileTransferDone {
                                    transfer_id,
                                    ok: false,
                                    saved_name: None,
                                    sha256: None,
                                    message: "control permission required for file upload".into(),
                                })
                                .await;
                        } else {
                            let fm_begin = file_mgr.clone();
                            let tid_begin = transfer_id.clone();
                            let name_begin = name.clone();
                            let begun = tokio::task::spawn_blocking(move || {
                                fm_begin
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .begin_upload(tid_begin, &name_begin, total_bytes, resume)
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("begin upload task failed: {e}")));
                            match begun {
                                Ok(accepted_offset) => {
                                    let _ = channel
                                        .ctrl_tx
                                        .send(ControlMsg::FileTransferAck {
                                            transfer_id,
                                            accepted_offset,
                                        })
                                        .await;
                                }
                                Err(e) => {
                                    let _ = channel
                                        .ctrl_tx
                                        .send(ControlMsg::FileTransferDone {
                                            transfer_id,
                                            ok: false,
                                            saved_name: None,
                                            sha256: None,
                                            message: e,
                                        })
                                        .await;
                                }
                            }
                        }
                    }
                    ControlMsg::FileUploadChunk {
                        transfer_id,
                        offset,
                        data_b64,
                    } => {
                        if !session_control.load(Ordering::Acquire) {
                            file_mgr.lock().unwrap_or_else(|e| e.into_inner()).cancel_upload(&transfer_id);
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::FileTransferDone {
                                    transfer_id,
                                    ok: false,
                                    saved_name: None,
                                    sha256: None,
                                    message: "control permission revoked during upload".into(),
                                })
                                .await;
                            continue;
                        }
                        use base64::Engine;
                        match base64::engine::general_purpose::STANDARD.decode(data_b64.as_bytes()) {
                            Ok(bytes) => {
                                let fm_write = file_mgr.clone();
                                let tid_write = transfer_id.clone();
                                let write_res = tokio::task::spawn_blocking(move || {
                                    fm_write
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .write_chunk(&tid_write, offset, &bytes)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("write chunk task failed: {e}")));
                                if let Err(e) = write_res {
                                    file_mgr.lock().unwrap_or_else(|e| e.into_inner()).cancel_upload(&transfer_id);
                                    let _ = channel
                                        .ctrl_tx
                                        .send(ControlMsg::FileTransferDone {
                                            transfer_id,
                                            ok: false,
                                            saved_name: None,
                                            sha256: None,
                                            message: e,
                                        })
                                        .await;
                                }
                            }
                            Err(_) => {
                                file_mgr.lock().unwrap_or_else(|e| e.into_inner()).cancel_upload(&transfer_id);
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::FileTransferDone {
                                        transfer_id,
                                        ok: false,
                                        saved_name: None,
                                        sha256: None,
                                        message: "invalid base64 chunk".into(),
                                    })
                                    .await;
                            }
                        }
                    }
                    ControlMsg::FileUploadFinish {
                        transfer_id,
                        sha256,
                    } => {
                        if !session_control.load(Ordering::Acquire) {
                            file_mgr.lock().unwrap_or_else(|e| e.into_inner()).cancel_upload(&transfer_id);
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::FileTransferDone {
                                    transfer_id,
                                    ok: false,
                                    saved_name: None,
                                    sha256: None,
                                    message: "control permission revoked during upload".into(),
                                })
                                .await;
                            continue;
                        }
                        let fm_finish = file_mgr.clone();
                        let tid_finish = transfer_id.clone();
                        let sha_finish = sha256.clone();
                        let finished = tokio::task::spawn_blocking(move || {
                            fm_finish
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .finish_upload(&tid_finish, sha_finish.as_deref())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("finish upload task failed: {e}")));
                        match finished {
                            Ok((saved_name, size, actual_sha)) => {
                                // Phase 3：上传完成后顺便将文件写入被控端 CF_HDROP 剪贴板（尽力而为），
                                // 用户在远端桌面可直接 Ctrl+V 粘贴刚传入的文件，并标记去重防回环。
                                let saved_path = file_mgr
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .root()
                                    .join(&saved_name);
                                let saved_for_clip = saved_path.clone();
                                let clip_write = tokio::task::spawn_blocking(move || {
                                    crate::clipboard::write_system_files(&[saved_for_clip])
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("clipboard files write failed: {e}")));
                                if let Err(e) = clip_write
                                {
                                    crate::log_diag(&format!(
                                        "[rd-clip-file] host write_system_files failed: {e}"
                                    ));
                                } else {
                                    suppress_clipboard_offer_once = true;
                                    crate::log_diag(&format!(
                                        "[rd-clip-file] host staged to clipboard: {saved_name} ({size} bytes)"
                                    ));
                                }
                                audit.record(AuditRecord {
                                    ts_ms: 0,
                                    event: "file_uploaded".into(),
                                    session_id: shared.session_id.clone(),
                                    peer_addr: Some(peer_addr.clone()),
                                    display: Some(shared.display.load(Ordering::Relaxed)),
                                    permissions: Some(shared.current_permissions()),
                                    frames_sent: None,
                                    bytes_sent: Some(size),
                                    reason: Some(format!("saved={saved_name}")),
                                });
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::FileTransferDone {
                                        transfer_id,
                                        ok: true,
                                        saved_name: Some(saved_name),
                                        sha256: Some(actual_sha),
                                        message: "upload complete".into(),
                                    })
                                    .await;
                            }
                            Err(e) => {
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::FileTransferDone {
                                        transfer_id,
                                        ok: false,
                                        saved_name: None,
                                        sha256: None,
                                        message: e,
                                    })
                                    .await;
                            }
                        }
                    }
                    ControlMsg::FileTransferCancel { transfer_id } => {
                        file_mgr.lock().unwrap_or_else(|e| e.into_inner()).cancel_upload(&transfer_id);
                    }
                    ControlMsg::FileDownloadRequest { transfer_id, name } => {
                        if !session_control.load(Ordering::Acquire) {
                            let _ = channel
                                .ctrl_tx
                                .send(ControlMsg::ActionResult {
                                    action: "file_download".into(),
                                    ok: false,
                                    message: "control permission required to download host files"
                                        .into(),
                                })
                                .await;
                            continue;
                        }
                        use base64::Engine;
                        use tokio::io::AsyncReadExt;
                        let fm_open = file_mgr.clone();
                        let name_for_open = name.clone();
                        match tokio::task::spawn_blocking(move || {
                            fm_open
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .open_download(&name_for_open)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("open download task failed: {e}"))) {
                            Ok((file, total_bytes, sha)) => {
                                let mut file = tokio::fs::File::from_std(file);
                                // Phase B：文件下载在独立后台任务按块让路发送，拥塞/排队时主动退让，
                                // 绝不阻塞主控制循环或饿死输入/音频/心跳。
                                let ctrl_dl = channel.ctrl_tx.clone();
                                let qdelay_dl = channel.queue_delay_ms.clone();
                                let congested_dl = net_congested.clone();
                                let stop_dl = session_stop.clone();
                                let gstop_dl = global_stop.clone();
                                let audit_dl = audit.clone();
                                let sid_dl = shared.session_id.clone();
                                let peer_dl = peer_addr.clone();
                                let disp_dl = shared.display.load(Ordering::Relaxed);
                                let perms_dl = shared.current_permissions();
                                tokio::spawn(async move {
                                    let mut offset = 0u64;
                                    let mut buf = vec![0u8; crate::file_transfer::FILE_CHUNK_BYTES];
                                    loop {
                                        if stop_dl.load(Ordering::Relaxed)
                                            || gstop_dl.load(Ordering::Relaxed)
                                        {
                                            break;
                                        }
                                        // 拥塞或控制队列偏满时让路给输入、心跳与音频
                                        while (congested_dl.load(Ordering::Relaxed)
                                            || (qdelay_dl.load(Ordering::Relaxed) != u32::MAX
                                                && qdelay_dl.load(Ordering::Relaxed) >= 80)
                                            || ctrl_dl.capacity() < 16)
                                            && !stop_dl.load(Ordering::Relaxed)
                                            && !gstop_dl.load(Ordering::Relaxed)
                                        {
                                            tokio::time::sleep(Duration::from_millis(40)).await;
                                        }
                                        let n = file.read(&mut buf).await.unwrap_or(0);
                                        let eof = n == 0 || offset + n as u64 >= total_bytes;
                                        let b64 = base64::engine::general_purpose::STANDARD
                                            .encode(&buf[..n]);
                                        if ctrl_dl
                                            .send(ControlMsg::FileDownloadChunk {
                                                transfer_id: transfer_id.clone(),
                                                name: name.clone(),
                                                offset,
                                                total_bytes,
                                                data_b64: b64,
                                                eof,
                                                sha256: if eof { Some(sha.clone()) } else { None },
                                            })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                        offset += n as u64;
                                        if eof {
                                            audit_dl.record(AuditRecord {
                                                ts_ms: 0,
                                                event: "file_downloaded".into(),
                                                session_id: sid_dl,
                                                peer_addr: Some(peer_dl),
                                                display: Some(disp_dl),
                                                permissions: Some(perms_dl),
                                                frames_sent: None,
                                                bytes_sent: Some(total_bytes),
                                                reason: Some(format!("file={name}")),
                                            });
                                            break;
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                let _ = channel
                                    .ctrl_tx
                                    .send(ControlMsg::ActionResult {
                                        action: "file_download".into(),
                                        ok: false,
                                        message: e,
                                    })
                                    .await;
                            }
                        }
                    }
                    ControlMsg::AudioControl { enabled, mute_host } => {
                        let mut active = false;
                        #[allow(unused_mut)]
                        let mut muted = false;
                        let mut available = true;
                        let mut message: String;
                        if enabled {
                            if audio_stop.is_none() {
                                let st = Arc::new(AtomicBool::new(false));
                                let (atx, arx) = tokio::sync::mpsc::channel(16);
                                match start_platform_audio(st.clone(), atx) {
                                    Ok(mode_label) => {
                                        audio_stop = Some(st);
                                        audio_rx = Some(arx);
                                        audio_capture_mode = mode_label;
                                        opus_encoder = if viewer_audio_opus {
                                            crate::audio::OpusStreamEncoder::new(
                                                crate::audio::AUDIO_SAMPLE_RATE,
                                                2,
                                                None,
                                            )
                                            .ok()
                                        } else {
                                            None
                                        };
                                        silence_keepalive = crate::audio::SilenceKeepalive::default();
                                        active = true;
                                        message = format!("audio streaming active ({mode_label})");
                                    }
                                    Err(e) => {
                                        opus_encoder = None;
                                        available = false;
                                        message = e;
                                    }
                                }
                            } else {
                                active = true;
                                message = if audio_capture_mode.is_empty() {
                                    "audio streaming active".into()
                                } else {
                                    format!("audio streaming active ({audio_capture_mode})")
                                };
                            }
                        } else {
                            if let Some(st) = audio_stop.take() {
                                st.store(true, Ordering::SeqCst);
                            }
                            audio_rx = None;
                            opus_encoder = None;
                            audio_capture_mode = "";
                            message = "audio stopped".into();
                        }

                        if mute_host {
                            if !session_control.load(Ordering::Acquire) {
                                message = "control permission required to mute host speaker".into();
                            } else {
                                #[cfg(windows)]
                                {
                                    if host_mute_guard.is_none() {
                                        match crate::win::audio::engage_host_mute() {
                                            Ok(g) => {
                                                host_mute_guard = Some(g);
                                                muted = true;
                                            }
                                            Err(e) => message = e,
                                        }
                                    } else {
                                        muted = true;
                                    }
                                    if muted && active {
                                        if audio_capture_mode == "process_loopback" {
                                            message = "audio streaming active (process_loopback · host muted, viewer audio unaffected)".into();
                                        } else {
                                            message = "audio streaming active (endpoint_loopback fallback · host muted)".into();
                                        }
                                    } else if muted {
                                        message = "host speaker muted".into();
                                    }
                                }
                                #[cfg(not(windows))]
                                {
                                    message = "host speaker mute is currently Windows-only".into();
                                }
                            }
                        } else {
                            #[cfg(windows)]
                            {
                                host_mute_guard = None;
                            }
                        }

                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::AudioState {
                                enabled: active,
                                mute_host: muted,
                                sample_rate: crate::audio::AUDIO_SAMPLE_RATE,
                                channels: crate::audio::AUDIO_CHANNELS,
                                available,
                                message,
                            })
                            .await;
                    }
                    ControlMsg::MicControl { enabled, output_device } => {
                        let mut active = false;
                        let mut available = cfg!(any(windows, target_os = "linux", target_os = "macos"));
                        let message: String;
                        if enabled {
                            if !session_control.load(Ordering::Acquire) {
                                message = "control permission required for remote microphone input".into();
                            } else {
                                let requested_device = output_device.clone();
                                // Wave 4：运行中切换输出设备必须重启麦克风播放线程（原实现只赋值
                                // mic_output_device，声音仍留在旧设备）。
                                let device_changed = requested_device.is_some()
                                    && requested_device != mic_output_device;
                                if mic_stop.is_some() && device_changed {
                                    if let Some(st) = mic_stop.take() {
                                        st.store(true, Ordering::SeqCst);
                                    }
                                    mic_tx = None;
                                }
                                if mic_stop.is_some() {
                                    active = true;
                                    if requested_device.is_some() {
                                        mic_output_device = requested_device;
                                    }
                                    message = "remote microphone active".into();
                                } else {
                                    mic_output_device = requested_device;
                                    #[allow(unused_mut)]
                                    let mut mic_hint_override: Option<String> = None;
                                    // 跨平台统一桥接：SyncSender(16) -> std::sync::mpsc::channel -> 平台播放器
                                    let st = Arc::new(AtomicBool::new(false));
                                    let (mtx, mrx) =
                                        std::sync::mpsc::sync_channel::<crate::audio::AudioPacket>(16);
                                    let (ptx, prx) =
                                        std::sync::mpsc::channel::<crate::audio::AudioPacket>();
                                    let st_bridge = st.clone();
                                    let _ = std::thread::Builder::new()
                                        .name("mrd-mic-bridge".into())
                                        .spawn(move || {
                                            while !st_bridge.load(Ordering::Relaxed) {
                                                match mrx.recv_timeout(Duration::from_millis(50)) {
                                                    Ok(pkt) => {
                                                        if ptx.send(pkt).is_err() {
                                                            break;
                                                        }
                                                    }
                                                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                                                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                                                }
                                            }
                                        });
                                    #[cfg(windows)]
                                    let spawn_result = {
                                        // Phase 4：未显式指定输出设备时优先选择 usbip-win2 系统级虚拟麦克风；
                                        // 未安装/未找到端点时 device_id 保持 None，回退系统默认（VB-Cable 等）路径。
                                        let choice = crate::interop::select_remote_mic_output_auto(
                                            mic_output_device.as_deref(),
                                        );
                                        if choice.backend == "usbip-win2" {
                                            mic_output_device = choice.device_id.clone();
                                            mic_hint_override = Some(choice.hint.clone());
                                        }
                                        crate::win::audio::spawn_mic_player_on_device(
                                            st.clone(),
                                            prx,
                                            choice.device_id,
                                        )
                                    };
                                    #[cfg(target_os = "linux")]
                                    let spawn_result = crate::linux::audio::spawn_mic_player(st.clone(), prx);
                                    #[cfg(target_os = "macos")]
                                    let spawn_result = crate::macos::audio::spawn_mic_player(st.clone(), prx);
                                    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                                    let spawn_result: Result<(std::thread::JoinHandle<()>, &'static str), String> =
                                        Err("remote microphone playback is not supported on this platform".into());
                                    match spawn_result {
                                        Ok((_, mode_label)) => {
                                            mic_stop = Some(st);
                                            mic_tx = Some(mtx);
                                            active = true;
                                            let hint = mic_hint_override
                                                .unwrap_or_else(|| match mode_label {
                                                    "wasapi_render" => {
                                                        "set VB-Cable as default render to feed virtual mic".to_string()
                                                    }
                                                    "pw-cat" | "pacat" | "aplay" => {
                                                        "route via PipeWire/PulseAudio null-sink loopback to feed virtual mic".to_string()
                                                    }
                                                    "audioqueue_render" => {
                                                        "set BlackHole as default output to feed virtual mic".to_string()
                                                    }
                                                    _ => "set virtual audio device as default output to feed virtual mic".to_string(),
                                                });
                                            message = format!(
                                                "remote microphone active ({mode_label}; {hint})"
                                            );
                                        }
                                        Err(e) => {
                                            st.store(true, Ordering::SeqCst);
                                            available = false;
                                            message = e;
                                        }
                                    }
                                }
                            }
                        } else {
                            if let Some(st) = mic_stop.take() {
                                st.store(true, Ordering::SeqCst);
                            }
                            mic_tx = None;
                            mic_output_device = None;
                            message = "remote microphone stopped".into();
                        }
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::MicState {
                                enabled: active,
                                available,
                                sample_rate: crate::audio::AUDIO_SAMPLE_RATE,
                                channels: crate::audio::AUDIO_CHANNELS,
                                output_device: mic_output_device.clone(),
                                message,
                            })
                            .await;
                    }
                    ControlMsg::MicFrame { codec, data_b64, .. } => {
                        if session_control.load(Ordering::Acquire) && data_b64.len() <= 8192 {
                            if let Some(tx) = mic_tx.as_ref() {
                                use base64::Engine;
                                if let Ok(bytes) =
                                    base64::engine::general_purpose::STANDARD.decode(data_b64.as_bytes())
                                {
                                    let _ = tx.try_send(crate::audio::AudioPacket::from_wire(
                                        &codec, bytes,
                                    ));
                                }
                            }
                        }
                    }
                    ControlMsg::ProbeCapabilities => {
                        let capabilities = crate::peripherals::probe_host_capabilities(&displays)
                            .with_dsu(shared.dsu_state.is_some(), shared.dsu_port);
                        let _ = channel
                            .ctrl_tx
                            .send(ControlMsg::HostCapabilities { capabilities })
                            .await;
                    }
                    ControlMsg::GamepadInput { state } => {
                        // 只在真正持有控制权限时注入；没有虚拟手柄后端时后端返回 not_supported，
                        // 这里吞掉错误即可——Viewer 的开关本来就按 capabilities 位灰掉。
                        if session_control.load(Ordering::Acquire) {
                            controls.note_input();
                            let state = crate::peripherals::sanitize_gamepad_state(state);
                            if let Some(dsu) = shared.dsu_state.as_ref() {
                                dsu.set_gamepad(state);
                            }
                            if gamepad.is_none() && !gamepad_probed {
                                gamepad_probed = true;
                                gamepad = crate::gamepad::SystemGamepadInjector::probe();
                            }
                            if let Some(pad) = gamepad.as_mut() {
                                let _ = pad.report(&state);
                            }
                        }
                    }
                    ControlMsg::MotionInput { sample } => {
                        // Phase 4：体感帧仅在有控制权时写入 DSU 状态，无 DSU 时直接丢弃。
                        if session_control.load(Ordering::Acquire) {
                            controls.note_input();
                            if let Some(dsu) = shared.dsu_state.as_ref() {
                                dsu.set_motion(sample);
                            }
                        }
                    }
                    ControlMsg::ReleaseAll => {
                        tracker.release_all();
                        if let Some(pad) = gamepad.as_mut() {
                            let _ = pad.release();
                        }
                        if let Some(dsu) = shared.dsu_state.as_ref() {
                            dsu.reset();
                        }
                    }
                    ControlMsg::Ping { seq, sent_ms } => {
                        let _ = channel.ctrl_tx.send(ControlMsg::Pong { seq, sent_ms }).await;
                    }
                    ControlMsg::ViewerStats {
                        rtt_ms,
                        decode_queue,
                        dropped_frames,
                    } => {
                        // P1-10：ViewerStats 每 ~2s 上报一次，ABR tick 每 250ms 采样——必须记录样本时间戳，
        // 只在有效期内消费一次，避免同一抖动样本被重复喂入 8 次导致连降多档且永不过期。
                        if let Some(r) = rtt_ms {
                            viewer_rtt_sample = Some((r, std::time::Instant::now()));
                        }
                        if decode_queue.is_some() {
                            viewer_decode_queue = decode_queue.map(|q| (q, std::time::Instant::now()));
                            viewer_stats_new = true;
                        }
                        // RD21.15：重组丢弃增量 = 真实链路丢包证据，计入 ABR 拥塞。
                        if let Some(n) = dropped_frames {
                            if n > last_viewer_dropped {
                                viewer_dropped_pending = true;
                            }
                            last_viewer_dropped = n;
                        }
                    }
                    ControlMsg::FecSummary {
                        seq,
                        data_shards,
                        missing_shards,
                        recovered_shards,
                    } => {
                        let now_ms = now_epoch_ms();
                        let decision = fec_ctrl.on_summary(
                            crate::fec::FecSummary {
                                seq,
                                data_shards,
                                missing_shards,
                                recovered_shards,
                            },
                            now_ms,
                        );
                        channel
                            .fec_parity
                            .store(decision.parity_per_block as u32, Ordering::Relaxed);
                        let effective = decision.media_bitrate_bps.min(base_total_bitrate_bps);
                        controls.target_bitrate.store(effective, Ordering::Relaxed);
                        channel
                            .video_bitrate_bps
                            .store(effective, Ordering::Relaxed);
                        channel
                            .transport_bitrate_bps
                            .store(base_total_bitrate_bps, Ordering::Relaxed);
                    }
                    ControlMsg::Stop { reason } => {
                        end_reason = reason;
                        break;
                    }
                    _ => {}
                }
            }
            Some(descs) = resolution_rx.recv() => {
                // Phase 3：动态分辨率跟随 —— 被控端源显示器尺寸变化（旋转/手动改分辨率/
                // 主控端请求切换）时，更新目标尺寸、自适应阶梯上限与源尺寸快照并通知 Viewer。
                if let Some(descs) = descs {
                    let idx = shared.display.load(Ordering::Relaxed);
                    if let Some(d) = descs.iter().find(|d| d.index == idx) {
                        let display_hdr_now = d.hdr;
                        if last_display_hdr.is_some_and(|prev| prev != display_hdr_now) && hdr_passthrough
                        {
                            let codec = controls.applied_snapshot().0;
                            if matches!(codec, crate::video::VideoCodec::Hevc | crate::video::VideoCodec::Av1)
                            {
                                let want = if display_hdr_now {
                                    crate::video::PixelFormat::P010
                                } else {
                                    crate::video::PixelFormat::Nv12
                                };
                                if controls.pixel_format.load(Ordering::Acquire) != want.code() {
                                    controls.pixel_format.store(want.code(), Ordering::Release);
                                    controls.encoder_reconfigure_seq.fetch_add(1, Ordering::AcqRel);
                                    keyframe_req.store(true, Ordering::Release);
                                    crate::log_diag(&format!(
                                        "[rd-display] HDR switch detected -> {}",
                                        want.as_str()
                                    ));
                                }
                            }
                        }
                        last_display_hdr = Some(display_hdr_now);
                        let new_size = (d.width, d.height);
                        if new_size != source_size && new_size.0 >= 320 && new_size.1 >= 240 {
                            let old_source = source_size;
                            source_size = new_size;
                            let cur_w = controls.target_max_width.load(Ordering::Relaxed);
                            let cur_h = controls.target_max_height.load(Ordering::Relaxed);
                            let cur_fps = controls.target_fps.load(Ordering::Relaxed);
                            let cur_br = controls.target_bitrate.load(Ordering::Relaxed);
                            let (fw, fh) = crate::display_follow::follow_target_on_source_change(
                                (cur_w, cur_h),
                                old_source,
                                new_size,
                            )
                            .unwrap_or((cur_w, cur_h));
                            if (fw, fh) != (cur_w, cur_h) {
                                controls.target_max_width.store(fw, Ordering::Relaxed);
                                controls.target_max_height.store(fh, Ordering::Relaxed);
                                keyframe_req.store(true, Ordering::Release);
                            }
                            adaptive = crate::abr::AdaptiveController::for_target_with_source(
                                fw,
                                fh,
                                cur_fps,
                                new_size.0,
                                new_size.1,
                                crate::abr::AdaptiveConfig::from_env(),
                            );
                            *shared.stream.lock().unwrap() = Some(StreamSnapshot {
                                max_width: fw,
                                max_height: fh,
                                fps: cur_fps,
                                bitrate_bps: cur_br,
                                abr_enabled,
                                source_width: new_size.0,
                                source_height: new_size.1,
                            });
                            let (applied_codec, _, applied_transfer, fallback_reason, _) =
                                controls.applied_snapshot();
                            let _ = channel.ctrl_tx.try_send(ControlMsg::StreamConfigApplied {
                                display: idx,
                                max_width: fw,
                                max_height: fh,
                                fps: cur_fps,
                                bitrate_bps: cur_br,
                                abr_enabled,
                                encoder_preference: controls
                                    .encoder_preference
                                    .lock()
                                    .unwrap()
                                    .as_str()
                                    .to_string(),
                                pixel_format: crate::video::PixelFormat::from_code(
                                    controls.applied_pixel_format.load(Ordering::Acquire),
                                )
                                .as_str()
                                .to_string(),
                                transport: shared.transport.clone(),
                                codec: applied_codec.as_str().to_string(),
                                color_space: applied_transfer.color_space_label().to_string(),
                                hdr_active: applied_transfer != crate::video::HdrTransfer::Sdr,
                                fallback_reason,
                            });
                            crate::log_diag(&format!(
                                "[rd-display] source {}x{} -> {}x{}, target {}x{}",
                                old_source.0,
                                old_source.1,
                                new_size.0,
                                new_size.1,
                                fw,
                                fh
                            ));
                        }
                    }
                }
            }
            _ = abr_tick.tick() => {
                if controls.capture_blocked.load(Ordering::Acquire) {
                    let since = *capture_blocked_since.get_or_insert_with(std::time::Instant::now);
                    if since.elapsed() >= Duration::from_secs(2)
                        && last_capture_status_at
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                    {
                        last_capture_status_at = Some(std::time::Instant::now());
                        let _ = channel.ctrl_tx.try_send(ControlMsg::ActionResult {
                            action: "capture_status".into(),
                            ok: false,
                            message: "被控端处于锁屏/安全桌面或显示切换中，正在自动恢复…".into(),
                        });
                    }
                } else {
                    capture_blocked_since = None;
                    last_capture_status_at = None;
                }
                let errs_now = video_send_errors.load(Ordering::Relaxed);
                let send_failed = errs_now > last_send_errors;
                last_send_errors = errs_now;
                if send_failed && last_keyframe_at.elapsed() >= Duration::from_millis(1000) {
                    // 发送失败/丢帧 = 参考链可能断裂：补关键帧并限频 1000ms，防自激关键帧风暴。
                    keyframe_req.store(true, Ordering::Release);
                    last_keyframe_at = std::time::Instant::now();
                }
                // Phase 2 + Wave 4：FEC 推进移出 `if abr_enabled`，关闭 ABR 时也要按 250ms tick
                // 推进退避释放/FEC 摘要驱动的 parity 变更；总预算码率始终同步到传输整形 atomic。
                let fec_decision = fec_ctrl.tick(now_epoch_ms());
                channel
                    .fec_parity
                    .store(fec_decision.parity_per_block as u32, Ordering::Relaxed);
                channel
                    .transport_bitrate_bps
                    .store(base_total_bitrate_bps, Ordering::Relaxed);
                let fec_media = fec_decision
                    .media_bitrate_bps
                    .min(base_total_bitrate_bps);
                if controls.target_bitrate.load(Ordering::Relaxed) != fec_media {
                    controls.target_bitrate.store(fec_media, Ordering::Relaxed);
                    channel
                        .video_bitrate_bps
                        .store(fec_media, Ordering::Relaxed);
                }
                // Phase 1：编码线程异步应用真实格式或回落时，主动通知 Viewer 更新
                // 解码输出格式/HDR 标签（只在真实生效配置变化时发送，不制造额外消息）。
                let (cur_c, cur_f, cur_t, cur_r, _) = controls.applied_snapshot();
                let cur_key = (
                    cur_c.as_str(),
                    cur_f.as_str(),
                    cur_t.color_space_label(),
                    cur_t != crate::video::HdrTransfer::Sdr,
                    cur_r.clone(),
                );
                if cur_key != last_reported_applied {
                    if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                        eprintln!("[rd-host] applied config changed -> {cur_key:?}");
                    }
                    last_reported_applied = cur_key;
                    let _ = channel.ctrl_tx.try_send(ControlMsg::StreamConfigApplied {
                        display: shared.display.load(Ordering::Relaxed),
                        max_width: controls.target_max_width.load(Ordering::Relaxed),
                        max_height: controls.target_max_height.load(Ordering::Relaxed),
                        fps: controls.target_fps.load(Ordering::Relaxed),
                        bitrate_bps: controls.target_bitrate.load(Ordering::Relaxed),
                        abr_enabled,
                        encoder_preference: controls
                            .encoder_preference
                            .lock()
                            .unwrap()
                            .as_str()
                            .to_string(),
                        pixel_format: cur_f.as_str().to_string(),
                        transport: shared.transport.clone(),
                        codec: cur_c.as_str().to_string(),
                        color_space: cur_t.color_space_label().to_string(),
                        hdr_active: cur_t != crate::video::HdrTransfer::Sdr,
                        fallback_reason: cur_r,
                    });
                }
                if abr_enabled {
                    let now = std::time::Instant::now();
                    let drops_now = dropped_frames.load(Ordering::Relaxed);
                    // 编码前 DropOldestQueue 丢帧归属于编码吞吐，不再混入网络拥塞导致误砍码率。
                    let _queue_drops = controls.live_queue_dropped.swap(0, Ordering::Relaxed);
                    let encode_us_sum = controls.live_encode_us_sum.swap(0, Ordering::Relaxed);
                    let encode_cnt = controls.live_encode_count.swap(0, Ordering::Relaxed);
                    let encode_ms_mean = (encode_cnt > 0)
                        .then_some(encode_us_sum as f64 / 1000.0 / encode_cnt as f64);
                    // RD21.13：关键帧请求是恢复动作而非拥塞证据（Viewer 解码跟不上时会
                    // 高频请求，把它计入拥塞会让 ABR 无条件一路降到底）；只清标志不计拥塞。
                    let _ = std::mem::take(&mut keyframe_requested);
                    // 解码队列只在新上报到达的那拍传给 ABR（按上报次数判连窗）；
                    // 其余拍传 None（不清零也不累加，见 abr.rs streak 语义）。
                    let fresh_decode_queue = if viewer_stats_new {
                        viewer_stats_new = false;
                        viewer_decode_queue
                            .filter(|(_, at)| at.elapsed() < Duration::from_millis(2500))
                            .map(|(q, _)| q)
                    } else {
                        None
                    };
                    let is_yuv444 = crate::video::PixelFormat::from_code(
                        controls.pixel_format.load(Ordering::Relaxed),
                    ) == crate::video::PixelFormat::Yuv444;
                    let qd_seq = channel.queue_delay_sample_seq.load(Ordering::Acquire);
                    let qd_raw = channel.queue_delay_ms.load(Ordering::Relaxed);
                    // 仅在有新写样本到达时才传递 queue_delay_ms，防止陈旧 EMA 跨多个 tick 重复触发降码。
                    let qd_sample = if qd_seq != last_qd_sample_seq
                        && qd_raw != crate::transport::QUEUE_DELAY_UNSET
                    {
                        last_qd_sample_seq = qd_seq;
                        Some(qd_raw)
                    } else {
                        None
                    };
                    let tr_rtt_raw = channel.transport_rtt_ms.load(Ordering::Relaxed);
                    let tr_rtt = (tr_rtt_raw != crate::transport::QUEUE_DELAY_UNSET)
                        .then_some(tr_rtt_raw as u64);
                    let rtt_ms = tr_rtt.or_else(|| {
                        viewer_rtt_sample
                            .filter(|(_, at)| {
                                now.saturating_duration_since(*at) < Duration::from_secs(3)
                            })
                            .map(|(r, _)| r)
                    });
                    let bulk_active = now_epoch_ms()
                        <= channel.bulk_active_until_ms.load(Ordering::Relaxed);
                    let bulk_shield = bulk_active && qd_sample.unwrap_or(0) < 35;
                    let cong_now = channel
                        .transport_congestion_events
                        .load(Ordering::Relaxed);
                    let raw_loss_events = cong_now.saturating_sub(last_transport_cong_events);
                    last_transport_cong_events = cong_now;
                    let transport_loss_events = if bulk_shield { 0 } else { raw_loss_events };
                    let acked_bps_raw = channel.transport_acked_bps.load(Ordering::Relaxed);
                    let delivered_bps = if bulk_shield {
                        None
                    } else {
                        (acked_bps_raw > 0).then_some(acked_bps_raw)
                    };
                    let signals = crate::abr::Signals {
                        congestion: drops_now > last_drops
                            || send_failed
                            || std::mem::take(&mut viewer_dropped_pending),
                        rtt_ms,
                        // 字段名沿用 max 历史命名，实际喂窗口均值（见 abr.rs 阈值相对帧预算）。
                        encode_ms_max: encode_ms_mean,
                        decode_queue: fresh_decode_queue,
                        queue_delay_ms: qd_sample,
                        is_yuv444,
                        path_changed: false,
                        transport_loss_events,
                        delivered_bps,
                    };
                    last_drops = drops_now;
                    // RD21.19：静止画面（本窗口零新鲜帧）冻结 ABR——空闲信号抖动反复
                    // 升降档造成周期性糊↔清泵振（真机静止屏闪循环）。基线计数照常推进。
                    let fresh_now = controls.live_fresh_count.swap(0, Ordering::Relaxed);
                    let next_opt = if fresh_now > 0 {
                        adaptive.on_signals(&signals, now)
                    } else {
                        None
                    };
                    let bn = adaptive.last_bottleneck();
                    if next_opt.is_some() || qd_sample.is_some_and(|qd| qd >= 150) {
                        let now_log = now_epoch_ms();
                        if next_opt.is_some() || now_log.saturating_sub(last_abr_diag_ms) >= 2000 {
                            last_abr_diag_ms = now_log;
                            let cur = next_opt.unwrap_or_else(|| adaptive.current());
                            crate::log_diag(&format!(
                                "[rd-host-abr] change={} bn={bn:?} {}x{}@{}fps {}kbps rtt_ms={:?} qd_ms={:?} enc_ms={:?} dec_q={:?} cong={}",
                                next_opt.is_some(),
                                cur.width,
                                cur.height,
                                cur.fps,
                                cur.bitrate_bps / 1000,
                                signals.rtt_ms,
                                signals.queue_delay_ms,
                                signals.encode_ms_max.map(|v| (v * 10.0).round() / 10.0),
                                signals.decode_queue,
                                signals.congestion
                            ));
                        }
                    }
                    net_congested.store(
                        matches!(
                            bn,
                            crate::abr::BottleneckKind::Network | crate::abr::BottleneckKind::Both
                        ) || qd_sample.is_some_and(|qd| qd >= 80),
                        Ordering::Relaxed,
                    );
                    if adaptive.take_disable_444() {
                        // Phase B：解码过载时优先关闭 4:4:4 回退 4:2:0，并通知对端真实格式
                        controls.pixel_format.store(
                            crate::video::PixelFormat::Nv12.code(),
                            Ordering::Release,
                        );
                        controls
                            .encoder_reconfigure_seq
                            .fetch_add(1, Ordering::AcqRel);
                        keyframe_req.store(true, Ordering::Release);
                        let cur = adaptive.current();
                        let (codec_auto, color_auto, hdr_auto, reason_auto) =
                            wait_stream_applied(&controls, u64::MAX, Duration::ZERO).await;
                        let _ = channel
                            .ctrl_tx
                            .try_send(ControlMsg::StreamConfigApplied {
                                display: shared.display.load(Ordering::Relaxed),
                                max_width: cur.width,
                                max_height: cur.height,
                                fps: cur.fps,
                                bitrate_bps: cur.bitrate_bps,
                                abr_enabled: true,
                                encoder_preference: controls
                                    .encoder_preference
                                    .lock()
                                    .unwrap()
                                    .as_str()
                                    .to_string(),
                                pixel_format: crate::video::PixelFormat::from_code(
                                    controls.applied_pixel_format.load(Ordering::Acquire),
                                )
                                .as_str()
                                .to_string(),
                                transport: shared.transport.clone(),
                                codec: codec_auto,
                                color_space: color_auto,
                                hdr_active: hdr_auto,
                                fallback_reason: reason_auto,
                            });
                    }
                    // Phase 2：即使没有新的 FecSummary，也按 250ms tick 推进 FEC 退避释放。
                    // （Wave 4 已移至 abr_tick 顶部，ABR 关闭时同样推进。）
                    if let Some(next) = next_opt {
                        let prev_w = controls.target_max_width.load(Ordering::Relaxed);
                        let prev_h = controls.target_max_height.load(Ordering::Relaxed);
                        let prev_fps = controls.target_fps.load(Ordering::Relaxed);
                        let res_changed = next.width != prev_w || next.height != prev_h;
                        let fps_shift_large =
                            prev_fps > 0 && next.fps.abs_diff(prev_fps) * 4 > prev_fps;
                        base_total_bitrate_bps = next.bitrate_bps;
                        fec_ctrl.set_base_bitrate(next.bitrate_bps);
                        channel
                            .transport_bitrate_bps
                            .store(next.bitrate_bps, Ordering::Relaxed);
                        let merged = fec_ctrl.decision();
                        channel
                            .fec_parity
                            .store(merged.parity_per_block as u32, Ordering::Relaxed);
                        let next_media = merged.media_bitrate_bps.min(next.bitrate_bps);
                        controls.target_bitrate.store(next_media, Ordering::Relaxed);
                        controls.target_fps.store(next.fps, Ordering::Relaxed);
                        controls
                            .target_max_width
                            .store(next.width, Ordering::Relaxed);
                        controls
                            .target_max_height
                            .store(next.height, Ordering::Relaxed);
                        channel
                            .video_bitrate_bps
                            .store(next_media, Ordering::Relaxed);
                        // 仅在分辨率变化或帧率变动超过 25% 时才重建编码器并请求关键帧；
                        // 纯码率升降严禁强插 IDR，彻底消除「调码 → 巨型 IDR → 拥塞 → 再调码」的关键帧风暴。
                        if res_changed || fps_shift_large {
                            controls
                                .encoder_reconfigure_seq
                                .fetch_add(1, Ordering::AcqRel);
                            keyframe_req.store(true, Ordering::Release);
                        }
                        *shared.stream.lock().unwrap() = Some(StreamSnapshot {
                            max_width: next.width,
                            max_height: next.height,
                            fps: next.fps,
                            bitrate_bps: next.bitrate_bps,
                            abr_enabled: true,
                            // Wave 4 / P1-D1：源尺寸必须反映当前实时 source_size，而不是会话开始时的旧值。
                            source_width: source_size.0,
                            source_height: source_size.1,
                        });
                        // ABR 变动后同步通知 Viewer，确保 HUD 与控制面板显示真实生效参数。
                        let (codec_abr, color_abr, hdr_abr, reason_abr) =
                            wait_stream_applied(&controls, u64::MAX, Duration::ZERO).await;
                        let _ = channel
                            .ctrl_tx
                            .try_send(ControlMsg::StreamConfigApplied {
                                display: shared.display.load(Ordering::Relaxed),
                                max_width: next.width,
                                max_height: next.height,
                                fps: next.fps,
                                bitrate_bps: next.bitrate_bps,
                                abr_enabled: true,
                                encoder_preference: controls
                                    .encoder_preference
                                    .lock()
                                    .unwrap()
                                    .as_str()
                                    .to_string(),
                                pixel_format: crate::video::PixelFormat::from_code(
                                    controls.applied_pixel_format.load(Ordering::Acquire),
                                )
                                .as_str()
                                .to_string(),
                                transport: shared.transport.clone(),
                                codec: codec_abr,
                                color_space: color_abr,
                                hdr_active: hdr_abr,
                                fallback_reason: reason_abr,
                            });
                    }
                } else {
                    keyframe_requested = false;
                }
            }
        }
    }

    // 关键安全不变量：任何退出/断线路径必须释放所有按住的键鼠、停止音频并恢复静音！
    tracker.release_all();
    for (_, c) in clip_pull_cancels.drain() {
        c.store(true, Ordering::Release);
    }
    #[cfg(windows)]
    {
        if let Some(vc) = host_vclip.as_ref() {
            vc.clear();
        }
        for (_, (_, c)) in virtual_streams.drain() {
            c.store(true, Ordering::Release);
        }
    }
    if let Some(dsu) = shared.dsu_state.as_ref() {
        dsu.reset();
    }
    if let Some(st) = audio_stop.take() {
        st.store(true, Ordering::SeqCst);
    }
    if let Some(st) = mic_stop.take() {
        st.store(true, Ordering::SeqCst);
    }
    drop(mic_tx.take());
    #[cfg(windows)]
    {
        drop(host_mute_guard.take());
        drop(privacy_curtain.take());
        drop(local_input_lock.take());
    }
    session_stop.store(true, Ordering::SeqCst);
    // Phase 3：会话结束恢复正常显示布局（Drop 另有兜底）。
    display_guard.restore();
    if !persistent {
        global_stop.store(true, Ordering::SeqCst);
    }
    if let Some(h) = pipe_handle {
        // RD21.21：join 必须限时——采集/编码线程楔死时无限等会让会话状态永不释放
        // （active_viewer 恒真、后续连接全被拒且界面显示幽灵入站）。超时放弃 join，
        // 线程泄漏有界（进程随插件端口复用退出），清理流程继续走完。
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || h.join()),
        )
        .await;
    }
    shared.inbound.lock().unwrap().remove(&inbound_id);
    *shared.view_hub.lock().unwrap() = None;
    *shared.main_stream_profile.lock().unwrap() = None;
    shared.active_viewer.store(false, Ordering::Release);
    *shared.state.lock().unwrap() = if persistent && !global_stop.load(Ordering::Relaxed) {
        HostState::Waiting
    } else {
        HostState::Stopped
    };
    audit.record(AuditRecord {
        ts_ms: 0,
        event: "session_ended".into(),
        session_id: shared.session_id.clone(),
        peer_addr: Some(peer_addr),
        display: Some(shared.display.load(Ordering::Relaxed)),
        permissions: Some(shared.current_permissions()),
        frames_sent: Some(shared.frames_sent.load(Ordering::Relaxed)),
        bytes_sent: Some(shared.bytes_sent.load(Ordering::Relaxed)),
        reason: Some(end_reason),
    });
}

/// 构造隐私屏激活提示文案：仅当紧急热键确实注册成功时才宣称可按热键退出。
#[cfg(windows)]
fn privacy_curtain_active_msg(mode: crate::privacy::PrivacyScreenMode) -> String {
    let base = match mode {
        crate::privacy::PrivacyScreenMode::Screensaver => "privacy screensaver active",
        _ => "display-off privacy curtain active",
    };
    if crate::win::privacy::emergency_hotkey_registered() {
        format!("{base} (Ctrl+Alt+Shift+P to exit)")
    } else {
        format!("{base} (emergency hotkey registration failed; exit from the viewer)")
    }
}

/// 启动平台系统音频 Loopback 采集（Windows Process/Endpoint Loopback / Linux `parec`）。
fn start_platform_audio(
    stop: Arc<AtomicBool>,
    tx: tokio::sync::mpsc::Sender<crate::audio::AudioPacket>,
) -> Result<&'static str, String> {
    #[cfg(windows)]
    {
        crate::win::audio::spawn_loopback_capture(stop, tx).map(|(_, mode)| mode.as_str())
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::audio::spawn_loopback_capture(stop, tx).map(|_| "pulse_loopback")
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (stop, tx);
        Err("system audio loopback is supported on Windows and Linux".into())
    }
}

/// 按平台执行系统电源/锁屏动作；不支持的平台返回明确错误。
fn run_platform_system_action(action: crate::session::SystemActionKind) -> Result<String, String> {
    #[cfg(windows)]
    {
        crate::win::input::execute_system_action(action)
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::input::execute_system_action(action)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = action;
        Err("system actions are only supported on Windows and Linux".into())
    }
}

/// 构造 Windows 真实 Host 后端（DXGI + Media Foundation + SendInput）。
/// 实时枚举当前显示器描述（仅 Windows）；枚举失败/为空（锁屏/RDP 断开）返回 None，
/// 调用方回退到 Host 启动时的快照。
#[cfg(windows)]
fn live_display_descriptors() -> Option<Vec<DisplayDescriptor>> {
    let list = crate::win::dxgi::list_displays().ok()?;
    if list.is_empty() {
        return None;
    }
    Some(
        list.into_iter()
            .map(|d| DisplayDescriptor {
                index: d.index,
                name: d.name,
                width: d.width,
                height: d.height,
                primary: d.primary,
                hdr: d.hdr.is_hdr,
            })
            .collect(),
    )
}

#[cfg(not(windows))]
fn live_display_descriptors() -> Option<Vec<DisplayDescriptor>> {
    None
}

#[cfg(windows)]
pub fn windows_backends(display: u32) -> Result<(crate::video::DisplayInfo, HostBackends), String> {
    windows_backends_with_window(display, None)
}

/// Phase 2：支持按窗口标题走 Windows Graphics Capture 的单窗口共享后端。
#[cfg(windows)]
pub fn windows_backends_with_window(
    display: u32,
    window_title: Option<String>,
) -> Result<(crate::video::DisplayInfo, HostBackends), String> {
    use crate::video::{EncoderConfig, FrameSource};
    use crate::win::{dxgi, input::WinInputBackend, mf, wgc};

    dxgi::enable_dpi_awareness();
    // DXGI 输出在 RDP/虚拟显示会话断开或锁屏期间会整体消失（AttachedToDesktop=false）。
    // 此时用 Win32 实时显示器几何兜底，让被控服务仍能启动/保持监听，由采集流水线
    // 的瞬态重试等待真实输出回来；否则 host_start 直接失败，表现为「服务崩溃后永远拉不起」。
    let displays = match dxgi::list_displays() {
        Ok(list) if !list.is_empty() => list,
        Ok(_) | Err(_) => dxgi::fallback_displays_from_win32(),
    };
    if displays.is_empty() {
        return Err("no_such_display: no active display is available".into());
    }
    let display_descs: Vec<DisplayDescriptor> = displays
        .iter()
        .map(|d| DisplayDescriptor {
            index: d.index,
            name: d.name.clone(),
            width: d.width,
            height: d.height,
            primary: d.primary,
            hdr: d.hdr.is_hdr,
        })
        .collect();
    // 输入几何必须覆盖全部显示器并跟随热切换：旧实现把几何钉死在启动屏上，
    // 切到另一块屏后绝对坐标整体错位。虚拟桌面并集在 win/input 内按 DXGI
    // 物理坐标系计算，不与 GetSystemMetrics 的 DPI 虚拟化尺寸混算。
    let all_displays = displays.clone();
    let mut info = displays
        .clone()
        .into_iter()
        .find(|d| d.index == display)
        .ok_or_else(|| format!("no_such_display: display {display} does not exist"))?;
    let requested_window = window_title.clone();
    if let Some(title) = requested_window.as_deref() {
        let hwnd = wgc::find_window_by_title(title)
            .ok_or_else(|| format!("window_not_found: no visible window matching {title:?}"))?;
        let (w, h) = wgc::validate_window(hwnd).map_err(|e| format!("invalid_window: {e}"))?;
        info.width = w.max(2) as u32;
        info.height = h.max(2) as u32;
        info.name = format!("window:{title}");
        info.hdr = crate::video::HdrDisplayInfo::sdr();
    }
    let active_display = Arc::new(AtomicU32::new(display));
    let input_backend = WinInputBackend::for_displays(all_displays, active_display.clone())?;
    let active_hdr = Arc::new(AtomicBool::new(info.hdr.is_hdr));
    let ad_src = active_display.clone();
    let window_for_source = requested_window.clone();
    Ok((
        info,
        HostBackends {
            make_source: Box::new(move || {
                if let Some(title) = window_for_source.as_deref() {
                    let s: Box<dyn FrameSource> = Box::new(
                        wgc::WgcSource::new(title).map_err(crate::video::CaptureError::Os)?,
                    );
                    return Ok(s);
                }
                let idx = ad_src.load(Ordering::Acquire);
                match dxgi::Capturer::new(idx) {
                    Ok(cap) => {
                        let s: Box<dyn FrameSource> = Box::new(cap);
                        Ok(s)
                    }
                    Err(primary_err) => {
                        // 仅平台不支持 DXGI 时回退 WGC；锁屏/UAC/瞬态 Busy/AccessLost 必须保留原错误，
                        // 由会话恢复循环重试 DXGI，避免被前台单窗口捕获永久劫持或误报致命错误。
                        if matches!(primary_err, crate::video::CaptureError::Unsupported(_)) {
                            match wgc::WgcSource::new_for_foreground() {
                                Ok(src) => {
                                    let s: Box<dyn FrameSource> = Box::new(src);
                                    Ok(s)
                                }
                                Err(wgc_err) => Err(crate::video::CaptureError::Os(format!(
                                    "DXGI capture failed ({primary_err}); WGC fallback failed ({wgc_err})"
                                ))),
                            }
                        } else {
                            Err(primary_err)
                        }
                    }
                }
            }),
            make_encoder: Box::new(|cfg: &EncoderConfig| mf::open_encoder(cfg)),
            input_backend: Box::new(input_backend),
            displays: display_descs,
            switch_display: Some(active_display),
            active_hdr: Some(active_hdr),
            live_displays: true,
        },
    ))
}

/// 构造 Linux X11 真实 Host 后端（X11 XGetImage + GStreamer H.264 + XTest）。
#[cfg(target_os = "linux")]
pub fn linux_backends(display: u32) -> Result<(crate::video::DisplayInfo, HostBackends), String> {
    use crate::linux::{encode, input::X11InputBackend, x11};
    use crate::video::{EncoderConfig, FrameSource};

    let displays = x11::list_displays().map_err(|e| format!("{}: {e}", e.code()))?;
    let display_descs: Vec<DisplayDescriptor> = displays
        .iter()
        .map(|d| DisplayDescriptor {
            index: d.index,
            name: d.name.clone(),
            width: d.width,
            height: d.height,
            primary: d.primary,
            // Linux X11 采集不声明 HDR 透传（与旧端默认一致）。
            hdr: false,
        })
        .collect();
    let all_displays = displays.clone();
    let info = displays
        .into_iter()
        .find(|d| d.index == display)
        .ok_or_else(|| format!("no_such_display: display {display} does not exist"))?;
    let active_display = Arc::new(AtomicU32::new(display));
    let input_backend = X11InputBackend::for_displays(all_displays, active_display.clone())?;
    let ad_src = active_display.clone();
    Ok((
        info,
        HostBackends {
            make_source: Box::new(move || {
                let idx = ad_src.load(Ordering::Acquire);
                let s: Box<dyn FrameSource> = Box::new(x11::X11Capturer::new(idx)?);
                Ok(s)
            }),
            make_encoder: Box::new(|cfg: &EncoderConfig| encode::open_encoder(cfg)),
            input_backend: Box::new(input_backend),
            displays: display_descs,
            switch_display: Some(active_display),
            active_hdr: None,
            live_displays: false,
        },
    ))
}

/// 构造 macOS 真实 Host 后端（CoreGraphics 采集 + VideoToolbox H.264 + CGEvent）。
///
/// 与 Linux 版同样的诚实策略：采集权限（TCC 屏幕录制）或注入权限（辅助功能）缺失时，
/// `host_start` 直接返回明确错误，而不是启动一个只能看到黑屏的会话。
#[cfg(target_os = "macos")]
pub fn macos_backends(display: u32) -> Result<(crate::video::DisplayInfo, HostBackends), String> {
    use crate::macos::{
        encode,
        input::CGEventInputBackend,
        screen::{self, ScreenCapturer},
    };
    use crate::video::{EncoderConfig, FrameSource};

    let displays = screen::list_displays().map_err(|e| format!("{}: {e}", e.code()))?;
    let all = displays.clone();
    let display_descs: Vec<DisplayDescriptor> = displays
        .iter()
        .map(|d| DisplayDescriptor {
            index: d.index,
            name: d.name.clone(),
            width: d.width,
            height: d.height,
            primary: d.primary,
            hdr: d.hdr.is_hdr,
        })
        .collect();
    let info = displays
        .into_iter()
        .find(|d| d.index == display)
        .ok_or_else(|| format!("no_such_display: display {display} does not exist"))?;
    // 缺屏幕录制权限时不要假装能开播：构造采集源时就会报 secure_desktop。
    ScreenCapturer::new(&info).map_err(|e| format!("{}: {e}", e.code()))?;
    let active_display = Arc::new(AtomicU32::new(display));
    let input_backend = CGEventInputBackend::for_displays(all.clone(), active_display.clone())?;
    let ad_src = active_display.clone();
    Ok((
        info,
        HostBackends {
            make_source: Box::new(move || {
                let idx = ad_src.load(Ordering::Acquire);
                let d = all
                    .iter()
                    .find(|d| d.index == idx)
                    .ok_or(crate::video::CaptureError::NoSuchDisplay(idx))?;
                let s: Box<dyn FrameSource> = Box::new(ScreenCapturer::new(d)?);
                Ok(s)
            }),
            make_encoder: Box::new(|cfg: &EncoderConfig| encode::open_encoder(cfg)),
            input_backend: Box::new(input_backend),
            displays: display_descs,
            switch_display: Some(active_display),
            active_hdr: None,
            live_displays: false,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{InputEvent, MouseButton};
    use crate::session::parse_spki_pin;
    use crate::transport::connect;
    use crate::video::{
        BgraFrame, CaptureError, EncodeError, EncodedFrame, Encoder, EncoderKind, FrameSource,
        FrameStatus,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct DummySource {
        frame: BgraFrame,
        sent: bool,
    }
    impl FrameSource for DummySource {
        fn next_frame(&mut self, timeout_ms: u32) -> Result<FrameStatus, CaptureError> {
            std::thread::sleep(Duration::from_millis(timeout_ms.min(10) as u64));
            if !self.sent {
                self.sent = true;
                Ok(FrameStatus::Fresh)
            } else {
                Ok(FrameStatus::Unchanged)
            }
        }
        fn frame(&self) -> &BgraFrame {
            &self.frame
        }
        fn has_frame(&self) -> bool {
            self.sent
        }
    }

    struct DummyEncoder(u32);
    impl Encoder for DummyEncoder {
        fn kind(&self) -> EncoderKind {
            EncoderKind::Software
        }
        fn name(&self) -> &str {
            "dummy"
        }
        fn encode(&mut self, _nv12: &[u8], pts: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
            let key = self.0 == 0;
            self.0 += 1;
            Ok(vec![EncodedFrame {
                data: vec![0, 0, 0, 1, if key { 0x65 } else { 0x41 }, 1, 2, 3],
                keyframe: key,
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

    struct RecordingInput(Arc<Mutex<Vec<InputEvent>>>);
    impl InputBackend for RecordingInput {
        fn apply(&mut self, event: &InputEvent) -> Result<(), String> {
            self.0.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    fn dummy_backends(log: Arc<Mutex<Vec<InputEvent>>>) -> HostBackends {
        HostBackends {
            make_source: Box::new(|| {
                Ok(Box::new(DummySource {
                    frame: BgraFrame::new(320, 180),
                    sent: false,
                }))
            }),
            make_encoder: Box::new(|_| Ok(Box::new(DummyEncoder(0)))),
            input_backend: Box::new(RecordingInput(log)),
            displays: vec![],
            switch_display: None,
            active_hdr: None,
            live_displays: false,
        }
    }

    #[tokio::test]
    async fn host_enforces_single_session_and_releases_keys_on_disconnect() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log.clone())).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();

        // 1) 错误 token 应被拒，且不影响后续正确 token
        let mut bad = connect(TransportMode::Quic, addr, pin).await.unwrap();
        bad.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: "wrong-token-value".into(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "bad".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = bad.ctrl_rx.recv().await.unwrap();
        assert!(matches!(rej, ControlMsg::Reject { ref code, .. } if code == "invalid_token"));
        drop(bad);

        // 2) 合法 Viewer 连接成功，收到 Welcome 与视频帧
        let mut v1 = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v1.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "v1".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let welcome = v1.ctrl_rx.recv().await.unwrap();
        assert!(matches!(welcome, ControlMsg::Welcome { .. }));
        // RD21.15：关键帧走独立可靠流任务、P 帧走数据报，两者竞速——首帧不保证是
        // 关键帧，但前若干帧内必有关键帧到达（解码器据此复位）。
        let mut saw_keyframe = false;
        for _ in 0..10 {
            let frame = tokio::time::timeout(Duration::from_secs(3), v1.video_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if frame.keyframe {
                saw_keyframe = true;
                break;
            }
        }
        assert!(saw_keyframe, "前 10 帧内应出现关键帧");

        // 3) 第二个 Viewer 尝试连接必须被拒（session_busy），不影响 v1
        let mut v2 = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v2.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "v2".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let busy = tokio::time::timeout(Duration::from_secs(2), v2.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(busy, ControlMsg::Reject { ref code, .. } if code == "session_busy"));
        drop(v2);

        // 4) v1 按下键与鼠标后直接断开，Host 必须自动 release_all
        v1.ctrl_tx
            .send(ControlMsg::Input {
                events: vec![
                    InputEvent::Key {
                        code: "ShiftLeft".into(),
                        down: true,
                    },
                    InputEvent::MouseButton {
                        button: MouseButton::Left,
                        down: true,
                    },
                ],
            })
            .await
            .unwrap();
        let input_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if log
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, InputEvent::Key { code, down: true } if code == "ShiftLeft"))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < input_deadline,
                "host did not process key down before disconnect"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(v1);
        tokio::time::sleep(Duration::from_millis(200)).await;

        let events = log.lock().unwrap().clone();
        assert!(events.contains(&InputEvent::Key {
            code: "ShiftLeft".into(),
            down: false
        }));
        assert!(events.contains(&InputEvent::MouseButton {
            button: MouseButton::Left,
            down: false
        }));

        // 审计日志必须完整且不含任何 token。断开后的清理是异步任务，给慢速/高负载机器留等待窗口。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let audit_json = loop {
            let snapshot = serde_json::to_string(&host.audit().recent()).unwrap();
            if snapshot.contains("session_ended") || tokio::time::Instant::now() >= deadline {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(!audit_json.contains(&inv.token));
        assert!(audit_json.contains("auth_rejected"));
        assert!(audit_json.contains("session_busy_rejected"));
        assert!(audit_json.contains("viewer_connected"));
        assert!(audit_json.contains("session_ended"));
        host.stop();
    }

    #[tokio::test]
    async fn consent_panel_separates_view_and_control_and_revokes_with_release_all() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: false, // 默认仅查看
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log.clone())).await.unwrap();
        let panel_url = host.panel_url.clone().unwrap();
        let port: u16 = panel_url
            .trim_start_matches("http://127.0.0.1:")
            .trim_end_matches('/')
            .parse()
            .unwrap();

        // 1) 无 token 访问 /api/state 必须 403
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(
            format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("403 Forbidden"));

        // 2) GET / 取面板 token
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut html = Vec::new();
        s.read_to_end(&mut html).await.unwrap();
        let html = String::from_utf8_lossy(&html);
        let marker = "const TOKEN = \"";
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let panel_token = html[start..end].to_string();

        // 3) 跨源 POST /api/grant-control 必须 403
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "POST /api/grant-control HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nX-Mrd-Token: {panel_token}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("403 Forbidden"));

        // 4) Viewer 以仅查看模式连接，发送输入应被忽略
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();
        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "v".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let _ = v.ctrl_rx.recv().await.unwrap(); // Welcome
        let _ = v.ctrl_rx.recv().await.unwrap(); // DisplaysList
        let _ = v.ctrl_rx.recv().await.unwrap(); // StreamConfigApplied
        v.ctrl_tx
            .send(ControlMsg::Input {
                events: vec![InputEvent::Key {
                    code: "KeyA".into(),
                    down: true,
                }],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(log.lock().unwrap().is_empty(), "view-only must drop input");

        // 5) 合法 Origin + token 授予控制，Viewer 收到 PermissionsUpdated 且输入生效
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "POST /api/grant-control HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-Mrd-Token: {panel_token}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200 OK"));
        let msg = loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(msg, ControlMsg::FecSummary { .. }) {
                break msg;
            }
        };
        assert!(
            matches!(msg, ControlMsg::PermissionsUpdated { ref permissions } if permissions.contains(&"control".to_string()))
        );

        v.ctrl_tx
            .send(ControlMsg::Input {
                events: vec![InputEvent::Key {
                    code: "ControlLeft".into(),
                    down: true,
                }],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        // 6) 收回控制：必须立刻 release_all 并推送仅查看权限
        host.set_control_enabled(false);
        let msg = loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(msg, ControlMsg::FecSummary { .. }) {
                break msg;
            }
        };
        assert!(
            matches!(msg, ControlMsg::PermissionsUpdated { ref permissions } if permissions == &vec!["view".to_string()])
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(log.lock().unwrap().contains(&InputEvent::Key {
            code: "ControlLeft".into(),
            down: false
        }));
        host.stop();
    }

    #[tokio::test]
    async fn host_routes_gamepad_frames_without_injecting_when_view_only() {
        use crate::peripherals::GamepadState;

        let log = Arc::new(Mutex::new(Vec::new()));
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
        let mut host = start_host(opts, dummy_backends(log.clone())).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();
        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "pad".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        for _ in 0..3 {
            let _ = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv())
                .await
                .expect("handshake messages");
        }

        // 1) 手柄帧是一类新增协议消息：仅查看模式下必须被丢弃，不得触碰系统注入器。
        let frame = GamepadState {
            index: 0,
            buttons: 0b1,
            lx: 10,
            ly: -10,
            rx: 0,
            ry: 0,
            lt: 0,
            rt: 0,
        };
        v.ctrl_tx
            .send(ControlMsg::GamepadInput { state: frame })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            log.lock().unwrap().is_empty(),
            "view-only must drop gamepad input"
        );

        // 2) 授予控制后帧进入注入路径；本机没有 ViGEmBus/uinput 时后端为空，仍不得 panic。
        host.set_control_enabled(true);
        let msg = loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(msg, ControlMsg::FecSummary { .. }) {
                break msg;
            }
        };
        assert!(
            matches!(msg, ControlMsg::PermissionsUpdated { ref permissions } if permissions.contains(&"control".to_string()))
        );
        v.ctrl_tx
            .send(ControlMsg::GamepadInput { state: frame })
            .await
            .unwrap();
        v.ctrl_tx.send(ControlMsg::ReleaseAll).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        // 3) 收回控制后再次发送必须仍然被丢弃（不留后门）。
        host.set_control_enabled(false);
        let _ = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv()).await;
        v.ctrl_tx
            .send(ControlMsg::GamepadInput { state: frame })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(log.lock().unwrap().is_empty());
        host.stop();
    }
    #[test]
    fn yuv444_stream_request_requires_viewer_decode_capability() {
        assert!(!viewer_caps_support_yuv444(None));
        let mut caps = crate::session::NegotiationCaps::h264_baseline(1920, 1080, 60, 1);
        assert!(!viewer_caps_support_yuv444(Some(&caps)));
        // 仅声明在 H.264 上不足以接收 4:4:4：Windows AYUV 解码链路只属于 HEVC。
        caps.codecs[0].pixel_formats.push("yuv444".into());
        assert!(!viewer_caps_support_yuv444(Some(&caps)));
        assert!(!session_supports_yuv444(
            crate::video::VideoCodec::H264,
            Some(&caps)
        ));
        caps = caps.with_verified_hevc(1920, 1080, 60);
        let hevc = caps.codecs.iter_mut().find(|c| c.codec == "hevc").unwrap();
        hevc.pixel_formats.push("yuv444".into());
        assert!(viewer_caps_support_yuv444(Some(&caps)));
        assert!(session_supports_yuv444(
            crate::video::VideoCodec::Hevc,
            Some(&caps)
        ));
        assert!(!session_supports_yuv444(
            crate::video::VideoCodec::Av1,
            Some(&caps)
        ));
    }

    #[tokio::test]
    async fn host_supports_runtime_display_and_stream_config_hot_switch() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let active_display = Arc::new(AtomicU32::new(0));
        let ad_src = active_display.clone();
        let backends = HostBackends {
            make_source: Box::new(move || {
                let d = ad_src.load(Ordering::Acquire);
                let (w, h) = if d == 1 { (640, 360) } else { (320, 180) };
                Ok(Box::new(DummySource {
                    frame: BgraFrame::new(w, h),
                    sent: false,
                }))
            }),
            make_encoder: Box::new(|_| Ok(Box::new(DummyEncoder(0)))),
            input_backend: Box::new(RecordingInput(log)),
            displays: vec![
                DisplayDescriptor {
                    index: 0,
                    name: "DISPLAY1".into(),
                    width: 1920,
                    height: 1080,
                    primary: true,
                    hdr: false,
                },
                DisplayDescriptor {
                    index: 1,
                    name: "DISPLAY2".into(),
                    width: 2560,
                    height: 1440,
                    primary: false,
                    hdr: false,
                },
            ],
            switch_display: Some(active_display.clone()),
            active_hdr: None,
            live_displays: false,
        };

        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 1280,
            height: 720,
            fps: 30,
            allow_control: false,
            allow_power_actions: false,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ..Default::default()
        };
        let mut host = start_host(opts, backends).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();

        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "rd7-viewer".into(),
                capabilities: None,
            })
            .await
            .unwrap();

        let welcome = v.ctrl_rx.recv().await.unwrap();
        assert!(matches!(welcome, ControlMsg::Welcome { .. }));
        let dlist = v.ctrl_rx.recv().await.unwrap();
        assert!(matches!(
            dlist,
            ControlMsg::DisplaysList {
                ref displays,
                active_display: 0
            } if displays.len() == 2
        ));
        let applied = v.ctrl_rx.recv().await.unwrap();
        assert!(matches!(
            applied,
            ControlMsg::StreamConfigApplied {
                display: 0,
                max_width: 1280,
                max_height: 720,
                fps: 30,
                abr_enabled: true,
                ..
            }
        ));

        // 1) 运行时热切换显示器 0 -> 1
        v.ctrl_tx
            .send(ControlMsg::SwitchDisplay { index: 1 })
            .await
            .unwrap();
        let dlist2 = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            dlist2,
            ControlMsg::DisplaysList {
                active_display: 1,
                ..
            }
        ));
        let applied2 = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            applied2,
            ControlMsg::StreamConfigApplied { display: 1, .. }
        ));
        assert_eq!(active_display.load(Ordering::Acquire), 1);

        // 2) 运行时热切换画质预设 + 关闭 ABR + 切换软件编码偏好
        v.ctrl_tx
            .send(ControlMsg::UpdateStreamConfig {
                preset: Some("high_fps".into()),
                max_width: None,
                max_height: None,
                max_fps: None,
                bitrate_bps: Some(12_000_000),
                abr_enabled: Some(false),
                encoder_preference: Some("software".into()),
                // 清晰文字模式：请求 4:4:4，编码器不支持时 Host 回落并回报 nv12。
                pixel_format: Some("yuv444".into()),
            })
            .await
            .unwrap();
        let applied3 = tokio::time::timeout(Duration::from_secs(2), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            applied3,
            ControlMsg::StreamConfigApplied {
                display: 1,
                max_width: 1920,
                max_height: 1080,
                fps: 60,
                bitrate_bps: 12_000_000,
                abr_enabled: false,
                ref encoder_preference,
                ref pixel_format,
                ..
            } if encoder_preference == "software"
                // 旧 Viewer 未声明 4:4:4 解码能力，Host 必须直接忽略请求并回报实际 nv12。
                && pixel_format == "nv12"
        ));

        host.stop();
    }

    #[tokio::test]
    async fn host_denies_system_action_without_control_or_policy() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: false,
            allow_power_actions: false,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();

        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "rd8-viewer".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let _ = v.ctrl_rx.recv().await.unwrap(); // Welcome
        let _ = v.ctrl_rx.recv().await.unwrap(); // DisplaysList
        let _ = v.ctrl_rx.recv().await.unwrap(); // StreamConfigApplied

        // 1) 仅查看模式下请求锁屏：必须拒绝
        v.ctrl_tx
            .send(ControlMsg::SystemAction {
                action: crate::session::SystemActionKind::Lock,
            })
            .await
            .unwrap();
        async fn recv_action_result(
            rx: &mut tokio::sync::mpsc::Receiver<ControlMsg>,
        ) -> ControlMsg {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let msg = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .expect("timed out waiting for ActionResult")
                    .expect("control channel closed");
                if matches!(msg, ControlMsg::ActionResult { .. }) {
                    return msg;
                }
            }
        }
        let r1 = recv_action_result(&mut v.ctrl_rx).await;
        assert!(matches!(
            r1,
            ControlMsg::ActionResult {
                ok: false,
                ref message,
                ..
            } if message.contains("control permission")
        ));

        // 2) 授予控制权但未开启 allow_power_actions：仍必须拒绝
        host.set_control_enabled(true);
        v.ctrl_tx
            .send(ControlMsg::SystemAction {
                action: crate::session::SystemActionKind::Restart,
            })
            .await
            .unwrap();
        let r2 = recv_action_result(&mut v.ctrl_rx).await;
        assert!(matches!(
            r2,
            ControlMsg::ActionResult {
                ok: false,
                ref message,
                ..
            } if message.contains("disabled by host policy")
        ));

        host.stop();
    }

    #[tokio::test]
    async fn host_handles_file_upload_download_and_permission_gate() {
        use base64::Engine;
        let inbox = std::env::temp_dir().join(format!(
            "mrd-rd9-host-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let _ = std::fs::remove_dir_all(&inbox);
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: false,
            allow_power_actions: false,
            transfer_dir: Some(inbox.clone()),
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();

        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "rd9-viewer".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let _ = v.ctrl_rx.recv().await.unwrap(); // Welcome
        let _ = v.ctrl_rx.recv().await.unwrap(); // DisplaysList
        let _ = v.ctrl_rx.recv().await.unwrap(); // StreamConfigApplied

        // 1) 仅查看模式下上传文件必须被拒绝
        v.ctrl_tx
            .send(ControlMsg::FileUploadBegin {
                transfer_id: "u0".into(),
                name: "hello.txt".into(),
                total_bytes: 5,
                resume: false,
            })
            .await
            .unwrap();
        let denied = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            denied,
            ControlMsg::FileTransferDone { ok: false, .. }
        ));

        // 2) 授予控制权后上传、列表、下载全链路通过
        host.set_control_enabled(true);
        let _ = v.ctrl_rx.recv().await.unwrap(); // PermissionsUpdated
        let data = b"MobiHop-RD9-QUIC-File!";
        v.ctrl_tx
            .send(ControlMsg::FileUploadBegin {
                transfer_id: "u1".into(),
                name: "hello.txt".into(),
                total_bytes: data.len() as u64,
                resume: false,
            })
            .await
            .unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack,
            ControlMsg::FileTransferAck {
                accepted_offset: 0,
                ..
            }
        ));
        v.ctrl_tx
            .send(ControlMsg::FileUploadChunk {
                transfer_id: "u1".into(),
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(data),
            })
            .await
            .unwrap();
        v.ctrl_tx
            .send(ControlMsg::FileUploadFinish {
                transfer_id: "u1".into(),
                sha256: None,
            })
            .await
            .unwrap();
        let done = loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(msg, ControlMsg::FecSummary { .. }) {
                break msg;
            }
        };
        assert!(matches!(
            done,
            ControlMsg::FileTransferDone {
                ok: true,
                saved_name: Some(ref n),
                ..
            } if n == "hello.txt"
        ));

        // 3) 列表与下载校验
        v.ctrl_tx.send(ControlMsg::FileListRequest).await.unwrap();
        let list = loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(msg, ControlMsg::FecSummary { .. }) {
                break msg;
            }
        };
        assert!(matches!(
            list,
            ControlMsg::FileListResponse { ref entries, .. } if entries.len() == 1 && entries[0].name == "hello.txt"
        ));

        v.ctrl_tx
            .send(ControlMsg::FileDownloadRequest {
                transfer_id: "d1".into(),
                name: "hello.txt".into(),
            })
            .await
            .unwrap();
        let dl = loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(msg, ControlMsg::FecSummary { .. }) {
                break msg;
            }
        };
        if let ControlMsg::FileDownloadChunk { data_b64, eof, .. } = dl {
            assert!(eof);
            let raw = base64::engine::general_purpose::STANDARD
                .decode(data_b64.as_bytes())
                .unwrap();
            assert_eq!(raw, data);
        } else {
            panic!("expected FileDownloadChunk, got {dl:?}");
        }

        host.stop();
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[tokio::test]
    async fn host_direct_password_allows_reconnect_and_rejects_bad_password() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("MobiHop2026!".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        assert!(host.direct_mode);
        let addr = host.listen_addr;

        // 1) 空凭据（免密尝试）必须被拒绝
        let (mut empty_v, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        empty_v
            .ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "empty".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej0 = empty_v.ctrl_rx.recv().await.unwrap();
        assert!(matches!(rej0, ControlMsg::Reject { ref code, .. } if code == "invalid_token"));
        drop(empty_v);

        // 2) 错误密码必须被拒绝
        let (mut bad_v, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        bad_v
            .ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("wrong-pw".into()),
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "bad".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej1 = bad_v.ctrl_rx.recv().await.unwrap();
        assert!(matches!(rej1, ControlMsg::Reject { ref code, .. } if code == "invalid_token"));
        drop(bad_v);

        // 3) 首次用正确访问密码连接并收到视频帧
        let (mut v1, fp1) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        assert_eq!(fp1, host.spki_fp);
        v1.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("MobiHop2026!".into()),
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "v1".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        assert!(matches!(
            v1.ctrl_rx.recv().await.unwrap(),
            ControlMsg::Welcome { .. }
        ));
        let frame1 = tokio::time::timeout(Duration::from_secs(3), v1.video_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(frame1.keyframe);
        drop(v1);

        // 等待 Host 清理本次会话并回到 Waiting 状态
        for _ in 0..30 {
            if host.snapshot().state == HostState::Waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(host.snapshot().state, HostState::Waiting);

        // 4) 第二次用同一个访问密码重连仍成功并出帧
        let (mut v2, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        v2.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("MobiHop2026!".into()),
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "v2".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        assert!(matches!(
            v2.ctrl_rx.recv().await.unwrap(),
            ControlMsg::Welcome { .. }
        ));
        let frame2 = tokio::time::timeout(Duration::from_secs(3), v2.video_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(frame2.keyframe);

        // 审计记录绝不能含明文密码
        let audit_json = serde_json::to_string(&host.audit().recent()).unwrap();
        assert!(!audit_json.contains("MobiHop2026!"));
        host.stop();
    }

    /// RD21：组网互信——信任集内源地址免密连入并授予控制、登记到 inbound；
    /// 面板按登记 id 断开后会话回落且登记清除。
    #[tokio::test]
    async fn mesh_trusted_accepts_trusted_source_and_disconnects_inbound() {
        exercise_inbound_cycles(1).await;
    }

    #[tokio::test]
    #[ignore = "100 local QUIC sessions; run during streaming acceptance"]
    async fn hundred_inbound_cycles() {
        exercise_inbound_cycles(100).await;
    }

    async fn exercise_inbound_cycles(cycles: usize) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            allow_mesh_trust: true,
            trusted_peer_vips: vec!["127.0.0.1".into()],
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let addr = host.listen_addr;

        for _ in 0..cycles {
            let (mut v, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
                .await
                .unwrap();
            v.ctrl_tx
                .send(ControlMsg::Hello {
                    protocol: 1,
                    token: String::new(),
                    password: None,
                    username: None,
                    auth_mode: Some("mesh_trusted".into()),
                    watch_only: false,
                    viewer_name: "mesh-peer".into(),
                    capabilities: None,
                })
                .await
                .unwrap();
            match v.ctrl_rx.recv().await.unwrap() {
                ControlMsg::Welcome { permissions, .. } => {
                    assert!(
                        permissions.contains(&"control".to_string()),
                        "{permissions:?}"
                    );
                }
                other => panic!("expected Welcome, got {other:?}"),
            }

            let snap = host.snapshot();
            assert!(snap.allow_mesh_trust);
            assert_eq!(snap.trusted_peer_count, 1);
            assert_eq!(snap.inbound.len(), 1);
            assert!(!snap.inbound[0].watch_only);
            assert!(snap.inbound[0].permissions.contains(&"control".to_string()));
            let inbound_id = snap.inbound[0].session_id.clone();

            assert!(host.disconnect_inbound(&inbound_id));
            for _ in 0..60 {
                if host.snapshot().inbound.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                host.snapshot().inbound.is_empty(),
                "disconnect must clear registry"
            );
            assert!(!host.disconnect_inbound(&inbound_id));
            drop(v);
        }
        host.stop();
    }

    /// RD21：组网互信——源地址不在信任集时拒绝，错误码稳定为 mesh_trust_rejected。
    #[tokio::test]
    async fn mesh_trusted_rejects_untrusted_source() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            allow_mesh_trust: true,
            trusted_peer_vips: vec!["10.77.0.9".into()],
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let addr = host.listen_addr;
        let (mut v, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: None,
                username: None,
                auth_mode: Some("mesh_trusted".into()),
                watch_only: false,
                viewer_name: "stranger".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = v.ctrl_rx.recv().await.unwrap();
        assert!(
            matches!(rej, ControlMsg::Reject { ref code, .. } if code == "mesh_trust_rejected")
        );
        drop(v);
        host.stop();
    }

    /// RD21：协助入网开关关闭后，一次性 token 握手被 assist_disabled 拒绝。
    #[tokio::test]
    async fn assist_disabled_rejects_token_hello() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            allow_assist: false,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();
        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "assist-peer".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = v.ctrl_rx.recv().await.unwrap();
        assert!(matches!(rej, ControlMsg::Reject { ref code, .. } if code == "assist_disabled"));
        drop(v);
        host.stop();
    }

    /// RD21：仅观看会话——Welcome 只有 view、输入被丢弃、全局授予控制也不能解锁、
    /// 按会话调权被 watch_only_locked 拒绝。
    #[tokio::test]
    async fn watch_only_session_never_gets_control() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("WatchOnly!42".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log.clone())).await.unwrap();
        let addr = host.listen_addr;
        let (mut v, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("WatchOnly!42".into()),
                username: None,
                auth_mode: Some("access_password".into()),
                watch_only: true,
                viewer_name: "wall-tile".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        match v.ctrl_rx.recv().await.unwrap() {
            ControlMsg::Welcome { permissions, .. } => {
                assert_eq!(permissions, vec!["view".to_string()]);
            }
            other => panic!("expected Welcome, got {other:?}"),
        }
        let snap = host.snapshot();
        assert_eq!(snap.inbound.len(), 1);
        assert!(snap.inbound[0].watch_only);
        let inbound_id = snap.inbound[0].session_id.clone();

        // 全局开关来回翻动都不能解锁仅观看会话；按会话调权被明确拒绝。
        host.set_control_enabled(false);
        host.set_control_enabled(true);
        assert_eq!(
            host.snapshot().inbound[0].permissions,
            vec!["view".to_string()]
        );
        let err = host.set_session_control(&inbound_id, true).unwrap_err();
        assert!(err.contains("watch_only_locked"), "{err}");

        // 输入被丢弃。
        v.ctrl_tx
            .send(ControlMsg::Input {
                events: vec![InputEvent::Key {
                    code: "KeyA".into(),
                    down: true,
                }],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(log.lock().unwrap().is_empty(), "watch-only must drop input");
        drop(v);
        host.stop();
    }

    /// RD21.6：注入后端拒绝（模拟 SendInput 被系统拒绝）时，失败必须出现在快照计数里，
    /// 不能像以前那样被 `let _ = inject` 静默吞掉（真机症状：键鼠完全没反应且无从定位）。
    #[tokio::test]
    async fn input_inject_failures_are_counted_and_surfaced() {
        struct FailInput;
        impl InputBackend for FailInput {
            fn apply(&mut self, _event: &InputEvent) -> Result<(), String> {
                Err("SendInput rejected (UIPI / secure desktop)".into())
            }
        }
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("InjectFail!7".into()),
            persistent: true,
            ..Default::default()
        };
        let mut backends = dummy_backends(Arc::new(Mutex::new(Vec::new())));
        backends.input_backend = Box::new(FailInput);
        let mut host = start_host(opts, backends).await.unwrap();
        let addr = host.listen_addr;
        let (mut v, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("InjectFail!7".into()),
                username: None,
                auth_mode: Some("access_password".into()),
                watch_only: false,
                viewer_name: "inject-fail".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let _ = v.ctrl_rx.recv().await.unwrap(); // Welcome
        v.ctrl_tx
            .send(ControlMsg::Input {
                events: vec![InputEvent::Key {
                    code: "KeyA".into(),
                    down: true,
                }],
            })
            .await
            .unwrap();
        let mut snap = host.snapshot();
        for _ in 0..40 {
            snap = host.snapshot();
            if snap.input_failed >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(snap.input_received, 1);
        assert_eq!(snap.input_failed, 1);
        let err = snap.last_input_error.expect("failure must be surfaced");
        assert!(err.contains("SendInput rejected"), "{err}");
        drop(v);
        host.stop();
    }

    /// RD21：电源动作默认被被控端策略拒绝（allowPowerActions 未开），绝不真执行关机。
    #[tokio::test]
    async fn mesh_trusted_power_action_denied_when_host_disallows() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            allow_mesh_trust: true,
            trusted_peer_vips: vec!["127.0.0.1".into()],
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let addr = host.listen_addr;
        let (mut v, _) = crate::transport::connect_direct(TransportMode::Quic, addr, None)
            .await
            .unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: None,
                username: None,
                auth_mode: Some("mesh_trusted".into()),
                watch_only: false,
                viewer_name: "power-peer".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let _ = v.ctrl_rx.recv().await.unwrap(); // Welcome
        let _ = v.ctrl_rx.recv().await.unwrap(); // DisplaysList
        let _ = v.ctrl_rx.recv().await.unwrap(); // StreamConfigApplied
        v.ctrl_tx
            .send(ControlMsg::SystemAction {
                action: crate::session::SystemActionKind::Restart,
            })
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut denied = false;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(1), v.ctrl_rx.recv()).await {
                Ok(Some(ControlMsg::ActionResult { ok, message, .. })) => {
                    assert!(!ok);
                    assert!(message.contains("disabled by host policy"), "{message}");
                    denied = true;
                    break;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        assert!(denied, "expected a denied ActionResult");
        drop(v);
        host.stop();
    }

    /// RD21：设置热更新真实落到快照（assist/power 开关 + 信任集计数）。
    #[tokio::test]
    async fn host_settings_update_changes_snapshot() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let snap = host.snapshot();
        assert!(snap.allow_assist);
        assert!(!snap.allow_power_actions);
        assert!(!snap.allow_mesh_trust);
        assert!(snap.prevent_sleep, "防休眠默认开启");

        let (assist, power, count, prevent_sleep) = host.update_settings(
            Some(false),
            Some(true),
            Some(vec!["127.0.0.1".into(), "10.77.0.9".into()]),
            Some(false),
        );
        assert!(!assist && power && count == 2 && !prevent_sleep);
        let snap = host.snapshot();
        assert!(!snap.allow_assist);
        assert!(snap.allow_power_actions);
        assert!(!snap.prevent_sleep);
        assert_eq!(snap.trusted_peer_count, 2);
        let (_, _, _, prevent_sleep) = host.update_settings(None, None, None, Some(true));
        assert!(prevent_sleep);
        assert!(host.snapshot().prevent_sleep);
        host.stop();
    }

    #[tokio::test]
    async fn invite_ttl_counts_from_first_connection_not_from_host_start() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            // TTL 只有 1 秒：远小于「等待对方连上」的耗时。
            ttl_ms: Some(1000),
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();

        // 协助码携带配置的有效期，但**没有**生成时刻的绝对截止时间。
        assert_eq!(inv.ttl_secs, 1);
        assert_eq!(inv.exp, INVITE_EXP_NEVER);
        // 连接之前没有起算任何截止时刻。
        assert_eq!(host.expires_at_ms(), 0);

        // 等到远超 TTL 之后才连接：协助码必须仍然可用（TTL 从首次连接起算）。
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(host.snapshot().state, HostState::Waiting);

        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();
        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "late".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let welcome = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(welcome, ControlMsg::Welcome { .. }),
            "迟到（远超 TTL）的连接必须被接受：有效期从首次成功连接起算"
        );

        // 首次成功连接之后截止时刻才起算。
        assert!(host.expires_at_ms() > 0);
        host.stop();
    }

    #[tokio::test]
    async fn rotate_invite_invalidates_previous_code_and_keeps_host_settings() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ttl_ms: Some(600_000),
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let first = Invite::decode(&host.invite_string).unwrap();

        // 重新生成：新 token、旧码立刻失效，连接信息保持不变。
        let second = host.rotate_invite().unwrap();
        let second_inv = Invite::decode(&second).unwrap();
        assert_ne!(first.token, second_inv.token);
        assert_eq!(second_inv.port, first.port);
        assert_eq!(second_inv.fp, first.fp);
        assert_eq!(second_inv.vip, first.vip);
        assert_eq!(second_inv.exp, INVITE_EXP_NEVER);
        assert_eq!(second_inv.ttl_secs, 600);
        // 新码还没被用过：截止时刻重新回到「未起算」。
        assert_eq!(host.expires_at_ms(), 0);

        let pin = parse_spki_pin(&first.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", first.vip, first.port).parse().unwrap();

        // 旧码必须被拒。
        let mut old = connect(TransportMode::Quic, addr, pin).await.unwrap();
        old.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: first.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "old".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = tokio::time::timeout(Duration::from_secs(5), old.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(rej, ControlMsg::Reject { ref code, .. } if code == "invalid_token"),
            "重新生成后旧码必须失效"
        );
        drop(old);

        // 新码可用。
        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: second_inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "new".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let welcome = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(welcome, ControlMsg::Welcome { .. }));
        host.stop();
    }

    #[tokio::test]
    async fn invite_carries_configured_ttl_seconds() {
        let log = Arc::new(Mutex::new(Vec::new()));
        for (ttl_ms, ttl_secs) in [
            (Some(300_000u64), 300u64),
            (Some(600_000), 600),
            (Some(1_800_000), 1800),
            (Some(3_600_000), 3600),
            (None, 0),
        ] {
            let opts = HostOptions {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                width: 320,
                height: 180,
                fps: 30,
                transport: TransportMode::Quic,
                audit_path: None,
                enable_consent_panel: false,
                ttl_ms,
                ..Default::default()
            };
            let mut host = start_host(opts, dummy_backends(log.clone())).await.unwrap();
            let inv = Invite::decode(&host.invite_string).unwrap();
            assert_eq!(inv.ttl_secs, ttl_secs);
            assert_eq!(inv.ttl_ms(), ttl_secs * 1000);
            assert_eq!(inv.exp, INVITE_EXP_NEVER);
            assert_eq!(host.invite_ttl_ms(), ttl_ms.unwrap_or(0));
            host.stop();
        }
    }

    // ── RD20：被控端操作系统账号/密码（第三种入网方式） ────────────────────

    /// 可编程的假设备账号后端：只放行 `alice / s3cret`，其余按凭据无效处理。
    struct FakeDeviceAccount {
        correct_user: &'static str,
        correct_pass: &'static str,
    }

    impl DeviceAccountVerifier for FakeDeviceAccount {
        fn verify(
            &self,
            username: &str,
            password: &str,
        ) -> Result<(), crate::device_account::DeviceAccountError> {
            if username == self.correct_user && password == self.correct_pass {
                Ok(())
            } else {
                Err(crate::device_account::DeviceAccountError::InvalidCredentials)
            }
        }
    }

    fn fake_device_account() -> Arc<dyn DeviceAccountVerifier> {
        Arc::new(FakeDeviceAccount {
            correct_user: "alice",
            correct_pass: "s3cret",
        })
    }

    async fn device_account_host(
        log: Arc<Mutex<Vec<InputEvent>>>,
        allow: bool,
        audit_path: Option<PathBuf>,
    ) -> (HostHandle, SocketAddr, [u8; 32]) {
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path,
            enable_consent_panel: false,
            allow_device_account_auth: allow,
            device_account_verifier: if allow {
                Some(fake_device_account())
            } else {
                None
            },
            ..Default::default()
        };
        let host = start_host(opts, dummy_backends(log)).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();
        (host, addr, pin)
    }

    /// RD20 ①：**默认关闭**时 `device_account` 必须被拒，且拒绝信息不含账号 / 口令。
    #[tokio::test]
    async fn device_account_mode_is_rejected_when_disabled() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (mut host, addr, pin) = device_account_host(log, false, None).await;

        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("mrd-secret-pw".into()),
                username: Some("mrd-secret-user".into()),
                auth_mode: Some("device_account".into()),
                watch_only: false,
                viewer_name: "da".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = tokio::time::timeout(Duration::from_secs(3), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ControlMsg::Reject { code, message } = rej else {
            panic!("设备账号模式在未开启时必须被拒");
        };
        assert_eq!(code, "device_account_disabled");
        assert!(!message.contains("mrd-secret-user"), "拒绝信息不得含账号名");
        assert!(!message.contains("mrd-secret-pw"), "拒绝信息不得含口令");
        drop(v);

        // 设备账号认证的失败**不写审计**（账号名 / 凭据结果都不落盘）。
        let audit_json = serde_json::to_string(&host.audit().recent()).unwrap();
        assert!(!audit_json.contains("mrd-secret-user"));
        assert!(!audit_json.contains("mrd-secret-pw"));
        assert!(!audit_json.contains("auth_rejected"));
        host.stop();
    }

    /// RD20 ④：**凭据零落盘** —— 账号名与口令既不进审计文件，也不进错误信息。
    #[tokio::test]
    async fn device_account_credentials_never_reach_audit_file_or_errors() {
        let dir = std::env::temp_dir().join(format!("mrd-da-audit-{}", now_epoch_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_file = dir.join("audit.jsonl");
        let log = Arc::new(Mutex::new(Vec::new()));
        let (mut host, addr, pin) = device_account_host(log, false, Some(audit_file.clone())).await;

        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("mrd-secret-pw".into()),
                username: Some("mrd-secret-user".into()),
                auth_mode: Some("device_account".into()),
                watch_only: false,
                viewer_name: "da".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = tokio::time::timeout(Duration::from_secs(3), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ControlMsg::Reject { code, message } = rej else {
            panic!("必须拒绝");
        };
        assert_eq!(code, "device_account_disabled");
        assert!(!message.contains("mrd-secret-user"));
        assert!(!message.contains("mrd-secret-pw"));
        drop(v);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let content = std::fs::read_to_string(&audit_file).unwrap();
        assert!(!content.contains("mrd-secret-user"), "审计文件不得含账号名");
        assert!(!content.contains("mrd-secret-pw"), "审计文件不得含口令");
        assert!(
            !content.contains("device_account"),
            "审计文件不得含设备账号痕迹"
        );
        host.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RD20 ②：开启后凭据正确即放行（直接给控制权，不再走同意面板）。
    #[tokio::test]
    async fn device_account_mode_accepts_valid_os_account_credentials() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (mut host, addr, pin) = device_account_host(log, true, None).await;

        let mut ok = connect(TransportMode::Quic, addr, pin).await.unwrap();
        ok.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("s3cret".into()),
                username: Some("alice".into()),
                auth_mode: Some("device_account".into()),
                watch_only: false,
                viewer_name: "da-ok".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let welcome = tokio::time::timeout(Duration::from_secs(5), ok.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(welcome, ControlMsg::Welcome { .. }));
        drop(ok);
        host.stop();
    }

    /// RD20 ③：失败计数与锁定语义（连续 5 次错误锁 60 秒，与 `PasswordGate` 一致）。
    #[tokio::test]
    async fn device_account_mode_locks_out_after_five_failures() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (mut host, addr, pin) = device_account_host(log, true, None).await;

        // 错误凭据：前 4 次是 invalid_token，第 5 次触发锁定。
        for i in 0..4 {
            let mut bad = connect(TransportMode::Quic, addr, pin).await.unwrap();
            bad.ctrl_tx
                .send(ControlMsg::Hello {
                    protocol: 1,
                    token: String::new(),
                    password: Some("wrong-pw".into()),
                    username: Some("alice".into()),
                    auth_mode: Some("device_account".into()),
                    watch_only: false,
                    viewer_name: "da-bad".into(),
                    capabilities: None,
                })
                .await
                .unwrap();
            let rej = tokio::time::timeout(Duration::from_secs(3), bad.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ControlMsg::Reject { code, .. } = rej else {
                panic!("错误凭据必须被拒");
            };
            assert_eq!(
                code,
                "invalid_token",
                "第 {} 次错误应是 invalid_token",
                i + 1
            );
            drop(bad);
        }
        let mut fifth = connect(TransportMode::Quic, addr, pin).await.unwrap();
        fifth
            .ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("wrong-pw".into()),
                username: Some("alice".into()),
                auth_mode: Some("device_account".into()),
                watch_only: false,
                viewer_name: "da-bad5".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = tokio::time::timeout(Duration::from_secs(3), fifth.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ControlMsg::Reject { code, .. } = rej else {
            panic!("第 5 次错误必须被拒");
        };
        assert_eq!(code, "auth_locked_out", "连续 5 次错误必须锁定");
        drop(fifth);

        // 锁定期间即使凭据正确也一律拒绝（与 PasswordGate 同一语义）。
        let mut during = connect(TransportMode::Quic, addr, pin).await.unwrap();
        during
            .ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("s3cret".into()),
                username: Some("alice".into()),
                auth_mode: Some("device_account".into()),
                watch_only: false,
                viewer_name: "da-lock".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = tokio::time::timeout(Duration::from_secs(3), during.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ControlMsg::Reject { code, .. } = rej else {
            panic!("锁定期间必须拒绝");
        };
        assert_eq!(code, "auth_locked_out");
        drop(during);

        // 设备账号的失败同样不写审计。
        let audit_json = serde_json::to_string(&host.audit().recent()).unwrap();
        assert!(!audit_json.contains("auth_rejected"));
        assert!(!audit_json.contains("alice"));
        assert!(!audit_json.contains("wrong-pw"));
        host.stop();
    }

    /// RD20 ⑤：旧握手（不带 `username` / `auth_mode`）行为**完全不变**。
    #[tokio::test]
    async fn legacy_hello_without_new_fields_keeps_old_behaviour() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("LegacyPass#9".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log.clone())).await.unwrap();
        let addr = host.listen_addr;
        let pin = {
            let inv = Invite::decode(&host.invite_string).unwrap();
            parse_spki_pin(&inv.fp).unwrap()
        };

        // 旧 Viewer 形态：只有 password，没有 username / auth_mode → 走访问密码通道。
        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("LegacyPass#9".into()),
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "legacy".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let welcome = tokio::time::timeout(Duration::from_secs(5), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(welcome, ControlMsg::Welcome { .. }));
        drop(v);
        host.stop();
    }

    /// RD20：非法 `auth_mode` 必须被单独拒绝（协议错误，不是凭据错误）。
    #[tokio::test]
    async fn unknown_auth_mode_is_rejected() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (mut host, addr, pin) = device_account_host(log, false, None).await;
        let mut v = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("whatever".into()),
                username: None,
                auth_mode: Some("no-such-mode".into()),
                watch_only: false,
                viewer_name: "bad-mode".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let rej = tokio::time::timeout(Duration::from_secs(3), v.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ControlMsg::Reject { code, .. } = rej else {
            panic!("非法认证模式必须被拒");
        };
        assert_eq!(code, "unsupported_auth_mode");
        drop(v);
        host.stop();
    }

    /// Phase D：新旧双向混接——旧 Viewer（无 capabilities）连新 Host 收到无 capabilities 的 Welcome，
    /// 新 Viewer（带 v2 capabilities）连新 Host 收到协商后的 Welcome 且保持 H.264 底线。
    #[tokio::test]
    async fn phase_d_host_interop_with_legacy_and_v2_viewers() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            access_password: Some("Interop#9".into()),
            persistent: true,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let addr = host.listen_addr;
        let pin = {
            let inv = Invite::decode(&host.invite_string).unwrap();
            parse_spki_pin(&inv.fp).unwrap()
        };

        // 1) 旧 Viewer（capabilities: None）
        let mut legacy = connect(TransportMode::Quic, addr, pin).await.unwrap();
        legacy
            .ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("Interop#9".into()),
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "legacy-v1".into(),
                capabilities: None,
            })
            .await
            .unwrap();
        let w1 = tokio::time::timeout(Duration::from_secs(5), legacy.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match w1 {
            ControlMsg::Welcome {
                codec,
                capabilities,
                ..
            } => {
                assert_eq!(codec, "h264");
                assert_eq!(capabilities, None, "旧端不得收到扩展 capabilities 字段");
            }
            other => panic!("expected Welcome for legacy viewer: {other:?}"),
        }
        drop(legacy);
        tokio::time::sleep(Duration::from_millis(250)).await;

        // 2) 新 Viewer（携带 v2 capabilities）
        let mut v2 = connect(TransportMode::Quic, addr, pin).await.unwrap();
        v2.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: String::new(),
                password: Some("Interop#9".into()),
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "modern-v2".into(),
                capabilities: Some(crate::session::NegotiationCaps::h264_baseline(
                    1920, 1080, 60, 2,
                )),
            })
            .await
            .unwrap();
        let w2 = tokio::time::timeout(Duration::from_secs(5), v2.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match w2 {
            ControlMsg::Welcome {
                codec,
                capabilities,
                ..
            } => {
                assert_eq!(codec, "h264");
                assert!(
                    capabilities.is_some(),
                    "新端应收到协商后的 v2 capabilities 摘要"
                );
            }
            other => panic!("expected Welcome for v2 viewer: {other:?}"),
        }
        drop(v2);
        host.stop();
    }

    #[tokio::test]
    async fn host_multi_view_broadcasts_frames_and_blocks_observer_input() {
        use crate::session::Invite;
        let log = Arc::new(Mutex::new(Vec::new()));
        let share_root = std::env::temp_dir().join(format!(
            "mrd-multiview-share-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&share_root).unwrap();
        std::fs::write(share_root.join("only-main.txt"), b"ok").unwrap();
        let share_root_canon = std::fs::canonicalize(&share_root).unwrap();
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            allow_multi_view: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            shared_dirs: vec![crate::shared_dirs::SharedDirGrant {
                id: "sd1".into(),
                name: "main-only".into(),
                root: share_root_canon.clone(),
                allowed_devices: vec!["127.0.0.1".into()],
            }],
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log.clone())).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();

        let make_hello = |name: &str| ControlMsg::Hello {
            protocol: 1,
            token: inv.token.clone(),
            password: None,
            username: None,
            auth_mode: None,
            watch_only: false,
            viewer_name: name.into(),
            capabilities: Some(crate::session::NegotiationCaps::h264_baseline(
                1920, 1080, 60, 2,
            )),
        };

        // 主会话：拥有控制权
        let mut main = connect(TransportMode::Quic, addr, pin).await.unwrap();
        main.ctrl_tx.send(make_hello("main")).await.unwrap();
        let main_welcome = tokio::time::timeout(Duration::from_secs(5), main.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let (main_codec, main_width, main_height) = match main_welcome {
            ControlMsg::Welcome {
                codec,
                width,
                height,
                permissions,
                ..
            } => {
                assert!(permissions.contains(&"control".to_string()));
                (codec, width, height)
            }
            other => panic!("expected main Welcome, got {other:?}"),
        };

        // 观摩端：即使 Hello 声明可控制，也只读、收主会话广播帧且复用主会话 Welcome 档案
        let mut observer = connect(TransportMode::Quic, addr, pin).await.unwrap();
        observer.ctrl_tx.send(make_hello("observer")).await.unwrap();
        let obs_welcome = tokio::time::timeout(Duration::from_secs(5), observer.ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match obs_welcome {
            ControlMsg::Welcome {
                codec,
                width,
                height,
                permissions,
                ..
            } => {
                assert_eq!(codec, main_codec);
                assert_eq!((width, height), (main_width, main_height));
                assert!(
                    !permissions.contains(&"control".to_string()),
                    "observer must stay read-only"
                );
            }
            other => panic!("expected observer Welcome, got {other:?}"),
        }
        let obs_frame = tokio::time::timeout(Duration::from_secs(5), observer.video_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!obs_frame.data.is_empty());

        // 共享目录按真实请求者鉴权：主控可见授权目录，观摩端不得借用主控身份越权看到。
        observer
            .ctrl_tx
            .send(ControlMsg::SharedDirListRequest)
            .await
            .unwrap();
        let obs_dirs = loop {
            let msg = tokio::time::timeout(Duration::from_secs(3), observer.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let ControlMsg::SharedDirList { dirs } = msg {
                break dirs;
            }
        };
        assert_eq!(
            obs_dirs.len(),
            1,
            "shared dir authorization follows authenticated peer IP, not viewer_name"
        );
        main.ctrl_tx
            .send(ControlMsg::SharedDirListRequest)
            .await
            .unwrap();
        let main_dirs = loop {
            let msg = tokio::time::timeout(Duration::from_secs(3), main.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let ControlMsg::SharedDirList { dirs } = msg {
                break dirs;
            }
        };
        assert_eq!(
            main_dirs.len(),
            1,
            "main should see its authorized shared dir"
        );

        // 观摩端注入输入必须被丢弃，不触达输入后端
        observer
            .ctrl_tx
            .send(ControlMsg::Input {
                events: vec![InputEvent::MouseMove { x: 0.25, y: 0.25 }],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            log.lock().unwrap().is_empty(),
            "observer input must not be injected"
        );

        // 主会话输入仍然正常生效
        main.ctrl_tx
            .send(ControlMsg::Input {
                events: vec![InputEvent::MouseMove { x: 0.5, y: 0.5 }],
            })
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while log.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, InputEvent::MouseMove { x, y } if *x > 0.4 && *y > 0.4)),
            "main session input should still be injected"
        );

        drop(observer);
        drop(main);
        host.stop();
        let _ = std::fs::remove_dir_all(&share_root_canon);
    }

    fn dsu_client_packet(client_id: u32, event_type: u32, payload_len: usize) -> Vec<u8> {
        let mut p = vec![0u8; 20 + payload_len];
        p[..4].copy_from_slice(b"DSUC");
        p[4..6].copy_from_slice(&crate::dsu::DSU_PROTOCOL_VERSION.to_le_bytes());
        p[6..8].copy_from_slice(&((4 + payload_len) as u16).to_le_bytes());
        p[12..16].copy_from_slice(&client_id.to_le_bytes());
        p[16..20].copy_from_slice(&event_type.to_le_bytes());
        p
    }

    /// Wave 4：填充负载后密封 CRC32（CRC 字段置 0 参与计算）。
    fn dsu_seal(mut p: Vec<u8>) -> Vec<u8> {
        p[8..12].fill(0);
        let crc = crate::dsu::crc32(&p);
        p[8..12].copy_from_slice(&crc.to_le_bytes());
        p
    }

    #[tokio::test]
    async fn host_dsu_is_off_by_default() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        assert!(
            host.dsu_addr().is_none(),
            "DSU must stay off unless enabled"
        );
        host.stop();
    }

    #[tokio::test]
    async fn host_dsu_streams_remote_motion_and_gamepad_over_udp() {
        use crate::session::Invite;
        let log = Arc::new(Mutex::new(Vec::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            width: 320,
            height: 180,
            fps: 30,
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            dsu_enabled: true,
            dsu_port: 0,
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let dsu_addr = host.dsu_addr().expect("DSU should be enabled");
        assert!(dsu_addr.ip().is_loopback());
        assert_ne!(dsu_addr.port(), 0);

        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();
        let mut main = connect(TransportMode::Quic, addr, pin).await.unwrap();
        main.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "main".into(),
                capabilities: Some(crate::session::NegotiationCaps::h264_baseline(
                    1920, 1080, 60, 2,
                )),
            })
            .await
            .unwrap();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), main.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if matches!(msg, ControlMsg::Welcome { .. }) {
                break;
            }
        }

        // 能力探测回报 DSU 已开启及实际端口
        main.ctrl_tx
            .send(ControlMsg::ProbeCapabilities)
            .await
            .unwrap();
        let caps = loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), main.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let ControlMsg::HostCapabilities { capabilities } = msg {
                break capabilities;
            }
        };
        assert!(caps.dsu_enabled);
        assert_eq!(caps.dsu_port, Some(dsu_addr.port()));

        // 主控上报体感与手柄 -> Host 写入 DSU 状态
        main.ctrl_tx
            .send(ControlMsg::MotionInput {
                sample: crate::peripherals::MotionSample {
                    gyro: [1.5, -2.0, 0.25],
                    accel: [0.0, 9.8, 0.0],
                },
            })
            .await
            .unwrap();
        main.ctrl_tx
            .send(ControlMsg::GamepadInput {
                state: crate::peripherals::GamepadState {
                    index: 0,
                    buttons: 1 << 0, // cross/A
                    lx: -32768,
                    ly: 32767,
                    rx: 0,
                    ry: 0,
                    lt: 0,
                    rt: 128,
                },
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        // DSU 客户端走真实 UDP：版本 -> 端口 -> 数据订阅
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(dsu_addr).await.unwrap();
        let mut buf = [0u8; 512];
        sock.send(&dsu_seal(dsu_client_packet(
            0x1234_5678,
            crate::dsu::DSU_EVENT_VERSION,
            0,
        )))
        .await
        .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
            .await
            .expect("DSU version response timeout")
            .unwrap();
        assert!(crate::dsu::packet_crc_valid(&buf[..n]));
        assert_eq!(u16::from_le_bytes([buf[20], buf[21]]), 1001);

        let mut ports_req = dsu_client_packet(7, crate::dsu::DSU_EVENT_PORTS, 8);
        ports_req[20..24].copy_from_slice(&4i32.to_le_bytes());
        ports_req[24..28].copy_from_slice(&[0, 1, 2, 3]);
        let ports_req = dsu_seal(ports_req);
        sock.send(&ports_req).await.unwrap();
        for _ in 0..4 {
            let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
                .await
                .expect("DSU ports response timeout")
                .unwrap();
            assert!(crate::dsu::packet_crc_valid(&buf[..n]));
            assert_eq!(
                u32::from_le_bytes(buf[16..20].try_into().unwrap()),
                crate::dsu::DSU_EVENT_PORTS
            );
        }

        let mut data_req = dsu_client_packet(0x5566_7788, crate::dsu::DSU_EVENT_DATA, 8);
        data_req[20] = 0; // all pads
        let data_req = dsu_seal(data_req);
        sock.send(&data_req).await.unwrap();
        let mut got_data = false;
        for _ in 0..12 {
            let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
                .await
                .expect("DSU data timeout")
                .unwrap();
            if u32::from_le_bytes(buf[16..20].try_into().unwrap()) != crate::dsu::DSU_EVENT_DATA {
                continue;
            }
            assert_eq!(n, crate::dsu::DSU_DATA_PACKET_LEN);
            assert!(crate::dsu::packet_crc_valid(&buf[..n]));
            let f = |off: usize| f32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            let gyro_deg = 1.5f32.to_degrees();
            if (f(88) - gyro_deg).abs() < 1e-3 && (f(76)).abs() < 1e-5 {
                assert!((f(92) + 2.0f32.to_degrees()).abs() < 1e-3);
                assert!((f(96) - 0.25f32.to_degrees()).abs() < 1e-3);
                assert!((f(80) - 9.8 / 9.80665).abs() < 1e-4);
                // Wave 4：A/Cross 位于 Buttons2 bit5，摇杆 Y 轴按协议取反。
                assert_eq!(buf[37] & 0x20, 0x20, "cross/A button bit");
                assert_eq!(buf[40], 0, "left stick X min");
                assert_eq!(buf[41], 0, "left stick Y max inverted");
                assert_eq!(buf[54], 128, "R2 trigger");
                assert_eq!(&buf[24..30], &[0x02, 0x4D, 0x48, 0x00, 0x00, 0x01]);
                got_data = true;
                break;
            }
        }
        assert!(
            got_data,
            "DSU UDP data should carry remote motion + gamepad state"
        );

        // Wave 4：ReleaseAll 后必须重置 DSU 快照，模拟器不能继续读到旧按键/体感。
        main.ctrl_tx.send(ControlMsg::ReleaseAll).await.unwrap();
        let mut got_reset = false;
        for _ in 0..16 {
            let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
                .await
                .expect("DSU reset timeout")
                .unwrap();
            if u32::from_le_bytes(buf[16..20].try_into().unwrap()) != crate::dsu::DSU_EVENT_DATA {
                continue;
            }
            let f = |off: usize| f32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            if n == crate::dsu::DSU_DATA_PACKET_LEN
                && buf[36] == 0
                && buf[37] == 0
                && buf[54] == 0
                && f(88).abs() < 1e-6
                && f(80).abs() < 1e-6
            {
                assert_eq!(buf[40], 128, "reset left stick X centered");
                got_reset = true;
                break;
            }
        }
        assert!(got_reset, "DSU snapshot was not reset after ReleaseAll");

        drop(main);
        host.stop();
    }

    #[tokio::test]
    async fn viewer_to_host_clipboard_upload_stages_files_cleans_stale_batch_and_preserves_offer_id(
    ) {
        use base64::Engine as _;

        let transfer_dir = std::env::temp_dir().join(format!(
            "mrd-clip-up-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let _ = std::fs::remove_dir_all(&transfer_dir);
        std::fs::create_dir_all(&transfer_dir).unwrap();

        let log = Arc::new(Mutex::new(Vec::<InputEvent>::new()));
        let opts = HostOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            advertise_ip: Some("127.0.0.1".into()),
            allow_control: true,
            transport: TransportMode::Quic,
            audit_path: None,
            enable_consent_panel: false,
            transfer_dir: Some(transfer_dir.clone()),
            ..Default::default()
        };
        let mut host = start_host(opts, dummy_backends(log)).await.unwrap();
        let inv = Invite::decode(&host.invite_string).unwrap();
        let pin = parse_spki_pin(&inv.fp).unwrap();
        let addr: SocketAddr = format!("{}:{}", inv.vip, inv.port).parse().unwrap();
        let mut ch = connect(TransportMode::Quic, addr, pin).await.unwrap();
        ch.ctrl_tx
            .send(ControlMsg::Hello {
                protocol: 1,
                token: inv.token.clone(),
                password: None,
                username: None,
                auth_mode: None,
                watch_only: false,
                viewer_name: "clip-test-viewer".into(),
                capabilities: Some(crate::session::NegotiationCaps::h264_baseline(
                    1920, 1080, 60, 2,
                )),
            })
            .await
            .unwrap();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), ch.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if matches!(msg, ControlMsg::Welcome { .. }) {
                break;
            }
        }

        // 1) 发送清单并上传带子目录的文件（clipboard_last=false 避免污染测试机真实剪贴板）
        let payload = b"hello viewer-to-host clipboard!";
        let payload_sha = crate::clipboard_offer::sha256_hex(payload);
        let offer1 = crate::clipboard_offer::ClipboardOffer {
            offer_id: "viewer-clip-1".into(),
            files: vec![
                crate::clipboard_offer::ClipboardFileEntry {
                    entry_id: "e0".into(),
                    rel_path: "sub".into(),
                    size: 0,
                    is_dir: true,
                },
                crate::clipboard_offer::ClipboardFileEntry {
                    entry_id: "e1".into(),
                    rel_path: "sub/doc.txt".into(),
                    size: payload.len() as u64,
                    is_dir: false,
                },
            ],
            image: None,
            total_bytes: payload.len() as u64,
        };
        ch.ctrl_tx
            .send(ControlMsg::ClipboardOffer {
                offer: offer1.clone(),
            })
            .await
            .unwrap();
        ch.ctrl_tx
            .send(ControlMsg::ClipboardUploadBegin {
                transfer_id: "tid-1".into(),
                offer_id: "viewer-clip-1".into(),
                rel_path: "sub/doc.txt".into(),
                total_bytes: payload.len() as u64,
            })
            .await
            .unwrap();
        ch.ctrl_tx
            .send(ControlMsg::ClipboardUploadChunk {
                transfer_id: "tid-1".into(),
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(payload),
            })
            .await
            .unwrap();
        ch.ctrl_tx
            .send(ControlMsg::ClipboardUploadFinish {
                transfer_id: "tid-1".into(),
                sha256: Some(payload_sha),
                clipboard_last: false,
            })
            .await
            .unwrap();

        let (done_offer_id, saved_path) = loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), ch.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let ControlMsg::ClipboardTransferDone {
                transfer_id,
                offer_id,
                ok,
                saved_path,
                message,
            } = msg
            {
                assert_eq!(transfer_id, "tid-1");
                assert!(ok, "expected ok, got: {message}");
                break (offer_id, saved_path.expect("saved_path"));
            }
        };
        assert_eq!(done_offer_id, "viewer-clip-1");
        let saved = PathBuf::from(&saved_path);
        assert_eq!(std::fs::read(&saved).unwrap(), payload);
        let batch1_dir = saved.parent().unwrap().parent().unwrap().to_path_buf();
        assert!(batch1_dir.exists());

        // 2) 未知 transfer_id 的 Finish 必须带回当前 offer_id，防止查看器苦等 30s 超时
        ch.ctrl_tx
            .send(ControlMsg::ClipboardUploadFinish {
                transfer_id: "tid-missing".into(),
                sha256: None,
                clipboard_last: true,
            })
            .await
            .unwrap();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), ch.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let ControlMsg::ClipboardTransferDone {
                transfer_id,
                offer_id,
                ok,
                ..
            } = msg
            {
                assert_eq!(transfer_id, "tid-missing");
                assert!(!ok);
                assert_eq!(offer_id, "viewer-clip-1");
                break;
            }
        }

        // 3) 到达新 offer_id 时应立即清理上一批残留临时目录
        let payload2 = b"next-batch";
        let offer2 = crate::clipboard_offer::ClipboardOffer {
            offer_id: "viewer-clip-2".into(),
            files: vec![crate::clipboard_offer::ClipboardFileEntry {
                entry_id: "e0".into(),
                rel_path: "second.txt".into(),
                size: payload2.len() as u64,
                is_dir: false,
            }],
            image: None,
            total_bytes: payload2.len() as u64,
        };
        ch.ctrl_tx
            .send(ControlMsg::ClipboardOffer { offer: offer2 })
            .await
            .unwrap();
        ch.ctrl_tx
            .send(ControlMsg::ClipboardUploadBegin {
                transfer_id: "tid-2".into(),
                offer_id: "viewer-clip-2".into(),
                rel_path: "second.txt".into(),
                total_bytes: payload2.len() as u64,
            })
            .await
            .unwrap();
        ch.ctrl_tx
            .send(ControlMsg::ClipboardUploadChunk {
                transfer_id: "tid-2".into(),
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(payload2),
            })
            .await
            .unwrap();
        ch.ctrl_tx
            .send(ControlMsg::ClipboardUploadFinish {
                transfer_id: "tid-2".into(),
                sha256: Some(crate::clipboard_offer::sha256_hex(payload2)),
                clipboard_last: false,
            })
            .await
            .unwrap();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), ch.ctrl_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let ControlMsg::ClipboardTransferDone {
                transfer_id,
                offer_id,
                ok,
                ..
            } = msg
            {
                assert_eq!(transfer_id, "tid-2");
                assert_eq!(offer_id, "viewer-clip-2");
                assert!(ok);
                break;
            }
        }
        assert!(
            !batch1_dir.exists(),
            "stale clipboard batch dir should be removed when a new offer arrives"
        );

        drop(ch);
        host.stop();
        let _ = std::fs::remove_dir_all(&transfer_dir);
    }

    #[tokio::test]
    async fn host_clipboard_pull_streams_multi_chunk_over_bulk_channel() {
        let dir = std::env::temp_dir().join(format!(
            "mrd-clip-pull-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("multi.bin");
        let payload: Vec<u8> = (0..(120 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_sha = crate::clipboard_offer::sha256_hex(&payload);
        std::fs::write(&src, &payload).unwrap();

        let local_offer = crate::clipboard_offer::build_local_offer(
            "host-clip-pull-test".into(),
            std::slice::from_ref(&src),
            None,
        )
        .unwrap();
        let cert = crate::session::EphemeralCert::generate().unwrap();
        let spki = cert.spki_sha256;
        let listener = crate::transport::Listener::bind(
            TransportMode::Quic,
            "127.0.0.1:0".parse().unwrap(),
            &cert,
        )
        .await
        .unwrap();
        let addr = listener.local_addr();

        let server_task = tokio::spawn(async move {
            let ch = listener.accept().await.unwrap();
            let entry = local_offer.offer.files.first().unwrap().clone();
            let cancel = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let gstop = Arc::new(AtomicBool::new(false));
            let control = Arc::new(AtomicBool::new(true));
            stream_clipboard_file(
                ch.bulk_tx.clone(),
                ch.ctrl_tx.clone(),
                cancel,
                stop,
                gstop,
                control,
                local_offer.offer.offer_id.clone(),
                entry.entry_id,
                entry.rel_path,
                src,
                entry.size,
            )
            .await;
            // Keep bulk stream alive briefly until client finishes reading.
            tokio::time::sleep(Duration::from_millis(300)).await;
        });

        let mut client = connect(TransportMode::Quic, addr, spki).await.unwrap();
        // Prime stream 0 so accept_bi returns the control stream.
        client
            .ctrl_tx
            .send(ControlMsg::Ping { seq: 1, sent_ms: 0 })
            .await
            .unwrap();

        let mut received = Vec::with_capacity(payload.len());
        let mut chunks = 0usize;
        let got_sha;
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(10), client.bulk_rx.recv())
                .await
                .expect("pull chunk timeout")
                .expect("bulk_rx closed");
            if let crate::transport::BulkMsg::FileChunk {
                offset,
                total_bytes,
                data,
                eof,
                sha256,
                ..
            } = msg
            {
                assert_eq!(offset, received.len() as u64);
                assert_eq!(total_bytes, payload.len() as u64);
                received.extend_from_slice(&data);
                chunks += 1;
                if eof {
                    got_sha = sha256;
                    break;
                }
            }
        }
        assert!(
            chunks >= 2,
            "120 KiB / 64 KiB binary BLK2 should yield >=2 chunks, got {chunks}"
        );
        assert_eq!(received, payload);
        assert_eq!(got_sha.as_deref(), Some(expected_sha.as_str()));
        server_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
