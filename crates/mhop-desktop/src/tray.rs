//! MobiHop 桌面端：原生系统托盘 + 按需销毁的 WebView 窗口。
//!
//! 1. **常驻原生系统托盘**：右键菜单共 8 个一级项（简化后）：
//!    - `状态信息` 子菜单：当前网络 / 连接状态 / 在线设备 / 本机网络 /
//!      虚拟 IP（点击复制）/ 待审批事项；
//!    - 启动或暂停本机网络（真实回读确认，不是本地假切换）；
//!    - `打开快速面板` / `打开完整控制台` / `创建网络`；
//!    - `远程智能体权限` 子菜单（读写 / 只读 / 熔断任务并转为只读）；
//!    - `卸载后台服务`（未安装时禁用；托盘不提供安装入口，避免误点反向安装）；
//!    - `退出`（唯一退出项）。
//!    - 托盘提示（tooltip）随 `mhopd` WebSocket 事件动态更新（正常连通 / AI 智能体跨机
//!      调用中 / 待审批）；网络开关与安全级菜单的当前值一律来自控制 API 的**真实回读**，
//!      不允许只改本地状态（`ISS-P1-13` 的假闭环修复点）。
//! 2. **按需创建与销毁 WebView（Destroy-on-Close）**：
//!    - 启动可**静默进入托盘**（`--silent`，不初始化 WebView 进程，保持极低内存）；
//!    - 仅当点击「打开快速面板」/ 托盘左键才创建主窗口；
//!    - 关闭主窗口时只保存几何并**放行系统原生关闭**（Tauri 销毁 WebView 窗口实例），
//!      应用继续在托盘运行；退出由 `RunEvent::ExitRequested` 拦截到「退出」菜单。

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mhop_rpc::model::{SandboxConfig, SandboxDir};
use mhop_rpc::system::{NodeRuntimeRequest, NodeRuntimeStatus, RuntimeAction};
use tauri::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::backend::{self, BackendOwner};
use crate::daemon::{DaemonLink, LinkSnapshot, LinkState};
use crate::token::TokenSource;

/// 托盘菜单项 ID（当前菜单里实际挂出的项；菜单点击分发按它匹配）。
pub mod menu_ids {
    pub const OPEN_CONSOLE: &str = "open-console";
    /// 完整 WebUI 控制台（`/`，专业版）。
    pub const OPEN_FULL_CONSOLE: &str = "open-full-console";
    pub const QUIT: &str = "quit";
    pub const TOGGLE_NETWORK: &str = "toggle-network";
    pub const CREATE_NETWORK: &str = "create-network";
    pub const OPEN_APPROVALS: &str = "open-approvals";
    pub const COPY_VIRTUAL_IP: &str = "copy-virtual-ip";
    pub const SECURITY_FULL: &str = "security-full";
    pub const SECURITY_READONLY: &str = "security-readonly";
    pub const SECURITY_PAUSED: &str = "security-paused";
    /// 后台服务卸载项：停止并卸载系统服务，切回当前用户会话的前台节点。
    pub const TOGGLE_SERVICE: &str = "toggle-service";
}

/// 远程智能体 的持久权限。熔断是一次性动作，不是第三种持久权限。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    /// 允许读写已授权目录。
    Full,
    /// 仅允许读取已授权目录。
    ReadOnly,
    /// 熔断任务并转为只读。
    Paused,
}

/// 托盘界面语言（与前端 `mhop.locale` 的 `zh-CN` / `en-US` 对齐）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayLocale {
    ZhCn,
    EnUs,
}

impl TrayLocale {
    pub fn from_tag(raw: &str) -> Option<Self> {
        let tag = raw.trim().to_ascii_lowercase();
        if tag == "zh-cn" || tag == "zh" || tag.starts_with("zh-") || tag.starts_with("zh_") {
            Some(Self::ZhCn)
        } else if tag == "en-us" || tag == "en" || tag.starts_with("en-") || tag.starts_with("en_")
        {
            Some(Self::EnUs)
        } else {
            None
        }
    }

    pub fn as_tag(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::EnUs => "en-US",
        }
    }

    pub fn is_en(self) -> bool {
        matches!(self, Self::EnUs)
    }

    pub fn detect() -> Self {
        for var in ["MHOP_LOCALE", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                if let Some(locale) = Self::from_tag(&val) {
                    return locale;
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(locale) = detect_windows_locale() {
                return locale;
            }
        }
        Self::EnUs
    }
}

#[cfg(target_os = "windows")]
fn detect_windows_locale() -> Option<TrayLocale> {
    // 复用环境变量或回退到 en-US，避免新增 windows-sys Globalization 特性引入重编。
    for var in ["LC_ALL", "LANG", "USERUI_LANG"] {
        if let Ok(val) = std::env::var(var) {
            if let Some(locale) = TrayLocale::from_tag(&val) {
                return Some(locale);
            }
        }
    }
    None
}

fn locale_state_path() -> PathBuf {
    window_geometry_path().with_file_name("desktop-locale.txt")
}

pub fn load_saved_locale() -> TrayLocale {
    if let Ok(text) = std::fs::read_to_string(locale_state_path()) {
        if let Some(locale) = TrayLocale::from_tag(&text) {
            return locale;
        }
    }
    TrayLocale::detect()
}

fn save_locale(locale: TrayLocale) {
    let path = locale_state_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, locale.as_tag());
}

impl SecurityLevel {
    pub fn label(self) -> &'static str {
        self.label_for(TrayLocale::ZhCn)
    }

    pub fn label_for(self, locale: TrayLocale) -> &'static str {
        match (self, locale) {
            (SecurityLevel::Full, TrayLocale::ZhCn) => "允许读写已授权目录",
            (SecurityLevel::ReadOnly, TrayLocale::ZhCn) => "仅允许读取已授权目录",
            (SecurityLevel::Paused, TrayLocale::ZhCn) => "熔断任务并转为只读",
            (SecurityLevel::Full, TrayLocale::EnUs) => "Read & write allowed folders",
            (SecurityLevel::ReadOnly, TrayLocale::EnUs) => "Read-only allowed folders",
            (SecurityLevel::Paused, TrayLocale::EnUs) => "Fuse tasks & switch to read-only",
        }
    }

    /// 安全级子菜单的标题：把**当前生效级别**直接写进菜单，
    /// 而不是只改本地 Mutex（用户能从托盘看到后端真值）。
    pub fn menu_title(self) -> String {
        self.menu_title_for(TrayLocale::ZhCn)
    }

    pub fn menu_title_for(self, locale: TrayLocale) -> String {
        match locale {
            TrayLocale::ZhCn => format!("远程智能体权限（当前：{}）", self.label_for(locale)),
            TrayLocale::EnUs => format!("Agent permissions ({})", self.label_for(locale)),
        }
    }
}

fn unknown_label(locale: TrayLocale) -> &'static str {
    if locale.is_en() {
        "N/A"
    } else {
        "未读取"
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrayIdentity {
    pub network_name: Option<String>,
    pub virtual_ip: Option<String>,
}

fn clean_label(value: Option<&str>, unknown: &str) -> String {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(unknown)
        .chars()
        .take(72)
        .collect()
}

fn network_state_label_for(state: NetworkMenuState, locale: TrayLocale) -> &'static str {
    match (state, locale) {
        (NetworkMenuState::Checking, TrayLocale::ZhCn) => "正在读取",
        (NetworkMenuState::Running, TrayLocale::ZhCn) => "运行中",
        (NetworkMenuState::Paused, TrayLocale::ZhCn) => "已暂停",
        (NetworkMenuState::Applying, TrayLocale::ZhCn) => "正在应用",
        (NetworkMenuState::Restarting, TrayLocale::ZhCn) => "正在重启",
        (NetworkMenuState::Unavailable, TrayLocale::ZhCn) => "无法读取",
        (NetworkMenuState::Checking, TrayLocale::EnUs) => "Checking",
        (NetworkMenuState::Running, TrayLocale::EnUs) => "Running",
        (NetworkMenuState::Paused, TrayLocale::EnUs) => "Paused",
        (NetworkMenuState::Applying, TrayLocale::EnUs) => "Applying",
        (NetworkMenuState::Restarting, TrayLocale::EnUs) => "Restarting",
        (NetworkMenuState::Unavailable, TrayLocale::EnUs) => "Unavailable",
    }
}

fn link_status_label_for(snapshot: &LinkSnapshot, locale: TrayLocale) -> String {
    match (snapshot.state.clone(), locale) {
        (LinkState::Disconnected, TrayLocale::ZhCn) => "未连接".into(),
        (LinkState::Connected, TrayLocale::ZhCn) => "已连接".into(),
        (LinkState::AgentCalling, TrayLocale::ZhCn) => "智能体调用中".into(),
        (LinkState::PendingApproval, TrayLocale::ZhCn) => "有待审批事项".into(),
        (LinkState::Disconnected, TrayLocale::EnUs) => "Disconnected".into(),
        (LinkState::Connected, TrayLocale::EnUs) => "Connected".into(),
        (LinkState::AgentCalling, TrayLocale::EnUs) => "Agent calling".into(),
        (LinkState::PendingApproval, TrayLocale::EnUs) => "Approval pending".into(),
    }
}

fn network_item_label_for(state: NetworkMenuState, locale: TrayLocale) -> String {
    match (state, locale) {
        (NetworkMenuState::Running, TrayLocale::ZhCn) => "暂停本机网络".into(),
        (NetworkMenuState::Paused, TrayLocale::ZhCn) => "恢复本机网络".into(),
        (NetworkMenuState::Running, TrayLocale::EnUs) => "Pause local network".into(),
        (NetworkMenuState::Paused, TrayLocale::EnUs) => "Resume local network".into(),
        (_, TrayLocale::ZhCn) => format!("本机网络：{}", network_state_label_for(state, locale)),
        (_, TrayLocale::EnUs) => {
            format!("Local network: {}", network_state_label_for(state, locale))
        }
    }
}

/// 托盘只保留一个「退出」：具体停不停后端由当前所有者决定。
fn quit_item_label_for(locale: TrayLocale) -> &'static str {
    if locale.is_en() {
        "Quit"
    } else {
        "退出"
    }
}

fn service_item_label_for(locale: TrayLocale) -> &'static str {
    if locale.is_en() {
        "Uninstall background service"
    } else {
        "卸载后台服务"
    }
}

fn peers_item_label_for(snapshot: &LinkSnapshot, locale: TrayLocale) -> String {
    match (snapshot.stats_received, locale) {
        (true, TrayLocale::ZhCn) => format!("在线设备：{} 台", snapshot.peers_up),
        (false, TrayLocale::ZhCn) => format!("在线设备：{}", unknown_label(locale)),
        (true, TrayLocale::EnUs) => format!("Online peers: {}", snapshot.peers_up),
        (false, TrayLocale::EnUs) => format!("Online peers: {}", unknown_label(locale)),
    }
}

fn network_state_item_label(state: NetworkMenuState, locale: TrayLocale) -> String {
    if locale.is_en() {
        format!("Local network: {}", network_state_label_for(state, locale))
    } else {
        format!("本机网络：{}", network_state_label_for(state, locale))
    }
}

fn identity_item_label(name: Option<&str>, locale: TrayLocale) -> String {
    let val = clean_label(name, unknown_label(locale));
    if locale.is_en() {
        format!("Network: {val}")
    } else {
        format!("当前网络：{val}")
    }
}

fn virtual_ip_item_label(ip: Option<&str>, locale: TrayLocale) -> String {
    let val = clean_label(ip, unknown_label(locale));
    if locale.is_en() {
        format!("Virtual IP: {val} · Click to copy")
    } else {
        format!("虚拟 IP：{val} · 点击复制")
    }
}

fn link_item_label(snapshot: &LinkSnapshot, locale: TrayLocale) -> String {
    if locale.is_en() {
        format!("Link status: {}", link_status_label_for(snapshot, locale))
    } else {
        format!("连接状态：{}", link_status_label_for(snapshot, locale))
    }
}

fn approval_item_label(approvals: Option<usize>, locale: TrayLocale) -> String {
    match (approvals, locale) {
        (Some(count), TrayLocale::ZhCn) if count > 0 => format!("待审批事项（{count}）"),
        (Some(0), TrayLocale::ZhCn) => "待审批事项：无".into(),
        (_, TrayLocale::ZhCn) => "待审批事项：未读取".into(),
        (Some(count), TrayLocale::EnUs) if count > 0 => format!("Pending approvals ({count})"),
        (Some(0), TrayLocale::EnUs) => "Pending approvals: None".into(),
        (_, TrayLocale::EnUs) => "Pending approvals: N/A".into(),
    }
}

fn security_menu_title(security: Option<SecurityLevel>, locale: TrayLocale) -> String {
    security
        .map(|level| level.menu_title_for(locale))
        .unwrap_or_else(|| {
            if locale.is_en() {
                "Agent permissions (not synced)".into()
            } else {
                "远程智能体权限（未同步）".into()
            }
        })
}

/// 从后端沙箱配置推导托盘安全级：全部白名单目录只读 ⇒ `ReadOnly`，
/// 否则 ⇒ `Full`。`Paused` 不是持久后端态（熔断 + 只读），回读后统一归为
/// `ReadOnly`，不伪造「后端记得我暂停过」的假状态。
pub fn derive_security_level(cfg: &SandboxConfig) -> SecurityLevel {
    if cfg.allowed_dirs.iter().any(|dir| dir.mode == "read-write") {
        SecurityLevel::Full
    } else {
        SecurityLevel::ReadOnly
    }
}

/// 两份沙箱配置是否等价（后端类型没 `PartialEq`，按语义字段比较）。
pub fn same_sandbox(a: &SandboxConfig, b: &SandboxConfig) -> bool {
    let dirs_same = a.allowed_dirs.len() == b.allowed_dirs.len()
        && a.allowed_dirs
            .iter()
            .zip(&b.allowed_dirs)
            .all(|(x, y)| x.path == y.path && x.mode == y.mode);
    dirs_same && a.blocked_commands == b.blocked_commands
}

fn read_only_config(cfg: &SandboxConfig) -> SandboxConfig {
    SandboxConfig {
        allowed_dirs: cfg
            .allowed_dirs
            .iter()
            .map(|dir| SandboxDir {
                path: dir.path.clone(),
                mode: "read-only".into(),
            })
            .collect(),
        blocked_commands: cfg.blocked_commands.clone(),
        // B-5/B-6/B-7 的只读回显字段：托盘只切目录模式，不改命令策略 / 白名单 / 宣告。
        command_read_only: cfg.command_read_only,
        command_allow_list: cfg.command_allow_list.clone(),
        allowed_callers: cfg.allowed_callers.clone(),
        self_alias: cfg.self_alias.clone(),
        advertised_tools: cfg.advertised_tools.clone(),
        capabilities_explicit: cfg.capabilities_explicit,
        advertise_builtin_tools: cfg.advertise_builtin_tools,
    }
}

/// 只允许撤销本托盘已确认的只读切换；专业控制台更新过策略后，不覆盖它。
fn security_target(
    current: &SandboxConfig,
    previous: Option<&SandboxConfig>,
    level: SecurityLevel,
) -> Result<Option<SandboxConfig>, &'static str> {
    let target = match level {
        SecurityLevel::Full => {
            let Some(previous) = previous else {
                return if derive_security_level(current) == SecurityLevel::Full {
                    Ok(None)
                } else {
                    Err("没有本托盘可恢复的写权限；请在完整控制台确认授权")
                };
            };
            if same_sandbox(current, previous) {
                return Ok(None);
            }
            if !same_sandbox(current, &read_only_config(previous)) {
                return Err("沙箱配置已变化，不恢复旧授权；请在完整控制台确认");
            }
            previous.clone()
        }
        SecurityLevel::ReadOnly | SecurityLevel::Paused => read_only_config(current),
    };
    Ok((!same_sandbox(&target, current)).then_some(target))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetworkMenuState {
    Checking,
    Running,
    Paused,
    Applying,
    Restarting,
    Unavailable,
}

impl NetworkMenuState {
    fn from_status(status: Option<&NodeRuntimeStatus>) -> Self {
        match status.map(|status| (status.state.as_str(), status.enabled)) {
            Some(("running", true)) => Self::Running,
            Some(("paused", false)) => Self::Paused,
            Some(("restarting", _)) => Self::Restarting,
            _ => Self::Unavailable,
        }
    }

    fn action(self) -> Option<RuntimeAction> {
        match self {
            Self::Running => Some(RuntimeAction::Stop),
            Self::Paused => Some(RuntimeAction::Start),
            _ => None,
        }
    }

    fn label_for(self, locale: TrayLocale) -> &'static str {
        match (self, locale) {
            (Self::Checking, TrayLocale::ZhCn) => "网络：正在读取状态…",
            (Self::Running, TrayLocale::ZhCn) => "暂停组网流量",
            (Self::Paused, TrayLocale::ZhCn) => "启动组网流量",
            (Self::Applying, TrayLocale::ZhCn) => "网络：正在应用…",
            (Self::Restarting, TrayLocale::ZhCn) => "网络：正在重启…",
            (Self::Unavailable, TrayLocale::ZhCn) => "网络：无法读取服务状态",
            (Self::Checking, TrayLocale::EnUs) => "Network: checking…",
            (Self::Running, TrayLocale::EnUs) => "Pause mesh traffic",
            (Self::Paused, TrayLocale::EnUs) => "Start mesh traffic",
            (Self::Applying, TrayLocale::EnUs) => "Network: applying…",
            (Self::Restarting, TrayLocale::EnUs) => "Network: restarting…",
            (Self::Unavailable, TrayLocale::EnUs) => "Network: service unavailable",
        }
    }
}

/// 桌面端共享状态。
pub struct DesktopState {
    pub link: Arc<DaemonLink>,
    pub(crate) network_menu: Mutex<NetworkMenuState>,
    pub(crate) network_actions: mpsc::Sender<RuntimeAction>,
    /// 远程智能体权限（最后一次从后端回读确认的值；`None` = 尚未同步）。
    pub security: Mutex<Option<SecurityLevel>>,
    pub(crate) identity: Mutex<TrayIdentity>,
    /// 后端所有者（系统服务 / 桌面端拉起的前台节点）。
    pub owner: Mutex<BackendOwner>,
    /// 节点启动配置（安装服务与前台节点共用）。
    pub config_path: PathBuf,
    /// 仅保存本托盘确认改为只读前的配置；同时串行化用户发起的切换。
    pub(crate) security_baseline: tokio::sync::Mutex<Option<SandboxConfig>>,
    /// 正在后台探测/开窗的窗口标签，避免连续点击托盘时重复弹失败对话框。
    pub(crate) open_pending: Mutex<Vec<String>>,
    /// 主窗口标签（用于按需创建/销毁）。
    pub window_label: String,
    /// 快速面板 URL（默认指向本机 mhopd 的 `/gui`）。
    pub console_url: String,
    /// 本地控制 API 基址（托盘「复制」类操作调用）。
    pub api_base: String,
    /// 控制 API Token 来源（显式值 → `<data_dir>/mhop-rpc.token`）。
    pub tokens: TokenSource,
    /// 是否由托盘「退出」主动结束（否则关闭窗口只销毁 WebView）。
    pub quitting: std::sync::atomic::AtomicBool,
    /// 后台服务切换进行中：防止连点同时安装/卸载。
    pub(crate) service_busy: std::sync::atomic::AtomicBool,
    /// 当前托盘语言（与前端 `mhop.locale` 同步并持久化到 `desktop-locale.txt`）。
    pub locale: Mutex<TrayLocale>,
}

impl DesktopState {
    /// 主窗口是否已存在。
    pub fn console_open<R: Runtime>(&self, app: &AppHandle<R>) -> bool {
        app.get_webview_window(&self.window_label).is_some()
    }
}

/// 托盘菜单里需要**后续更新文案**的项（一次性创建，后台循环按后端回读刷新）。
pub struct TrayMenuParts<R: Runtime> {
    pub menu: Menu<R>,
    pub status_menu: Submenu<R>,
    pub network_item: MenuItem<R>,
    pub network_state_item: MenuItem<R>,
    pub identity_item: MenuItem<R>,
    pub link_item: MenuItem<R>,
    pub peers_item: MenuItem<R>,
    pub virtual_ip_item: MenuItem<R>,
    pub open_console_item: MenuItem<R>,
    pub open_full_item: MenuItem<R>,
    pub create_network_item: MenuItem<R>,
    pub security_full_item: MenuItem<R>,
    pub security_readonly_item: MenuItem<R>,
    pub security_paused_item: MenuItem<R>,
    pub security_menu: Submenu<R>,
    pub service_item: MenuItem<R>,
    pub approval_item: MenuItem<R>,
    pub quit_item: MenuItem<R>,
}

impl<R: Runtime> Clone for TrayMenuParts<R> {
    fn clone(&self) -> Self {
        Self {
            menu: self.menu.clone(),
            status_menu: self.status_menu.clone(),
            network_item: self.network_item.clone(),
            network_state_item: self.network_state_item.clone(),
            identity_item: self.identity_item.clone(),
            link_item: self.link_item.clone(),
            peers_item: self.peers_item.clone(),
            virtual_ip_item: self.virtual_ip_item.clone(),
            open_console_item: self.open_console_item.clone(),
            open_full_item: self.open_full_item.clone(),
            create_network_item: self.create_network_item.clone(),
            security_full_item: self.security_full_item.clone(),
            security_readonly_item: self.security_readonly_item.clone(),
            security_paused_item: self.security_paused_item.clone(),
            security_menu: self.security_menu.clone(),
            service_item: self.service_item.clone(),
            approval_item: self.approval_item.clone(),
            quit_item: self.quit_item.clone(),
        }
    }
}

/// 创建托盘菜单。
pub fn build_menu<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<TrayMenuParts<R>> {
    let state = app.state::<Arc<DesktopState>>();
    let locale = *state.locale.lock().unwrap_or_else(|e| e.into_inner());
    let identity = state
        .identity
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let link = state.link.snapshot();
    let ip_label = MenuItem::with_id(
        app,
        menu_ids::COPY_VIRTUAL_IP,
        virtual_ip_item_label(identity.virtual_ip.as_deref(), locale),
        identity.virtual_ip.is_some(),
        None::<&str>,
    )?;
    let identity_item = MenuItem::with_id(
        app,
        "tray-current-network",
        identity_item_label(identity.network_name.as_deref(), locale),
        false,
        None::<&str>,
    )?;
    let link_item = MenuItem::with_id(
        app,
        "tray-link-state",
        link_item_label(&link, locale),
        false,
        None::<&str>,
    )?;
    let peers_item = MenuItem::with_id(
        app,
        "tray-peer-count",
        peers_item_label_for(&link, locale),
        false,
        None::<&str>,
    )?;
    let network_state_item = MenuItem::with_id(
        app,
        "tray-network-state",
        network_state_item_label(NetworkMenuState::Checking, locale),
        false,
        None::<&str>,
    )?;
    let toggle = MenuItem::with_id(
        app,
        menu_ids::TOGGLE_NETWORK,
        NetworkMenuState::Checking.label_for(locale),
        false,
        None::<&str>,
    )?;
    let security_full = MenuItem::with_id(
        app,
        menu_ids::SECURITY_FULL,
        SecurityLevel::Full.label_for(locale),
        true,
        None::<&str>,
    )?;
    let security_readonly = MenuItem::with_id(
        app,
        menu_ids::SECURITY_READONLY,
        SecurityLevel::ReadOnly.label_for(locale),
        true,
        None::<&str>,
    )?;
    let security_paused = MenuItem::with_id(
        app,
        menu_ids::SECURITY_PAUSED,
        SecurityLevel::Paused.label_for(locale),
        true,
        None::<&str>,
    )?;
    let security_menu = Submenu::with_id_and_items(
        app,
        "security",
        security_menu_title(None, locale),
        true,
        &[&security_full, &security_readonly, &security_paused],
    )?;
    let open = MenuItem::with_id(
        app,
        menu_ids::OPEN_CONSOLE,
        if locale.is_en() {
            "Open Quick Panel"
        } else {
            "打开快速面板"
        },
        true,
        None::<&str>,
    )?;
    let open_full = MenuItem::with_id(
        app,
        menu_ids::OPEN_FULL_CONSOLE,
        if locale.is_en() {
            "Open Full Console"
        } else {
            "打开完整控制台"
        },
        true,
        None::<&str>,
    )?;
    let create_network = MenuItem::with_id(
        app,
        menu_ids::CREATE_NETWORK,
        if locale.is_en() {
            "Create network"
        } else {
            "创建网络"
        },
        true,
        None::<&str>,
    )?;
    let approval_item = MenuItem::with_id(
        app,
        menu_ids::OPEN_APPROVALS,
        approval_item_label(Some(0), locale),
        false,
        None::<&str>,
    )?;
    let status_menu = Submenu::with_id_and_items(
        app,
        "status",
        if locale.is_en() {
            "Status"
        } else {
            "状态信息"
        },
        true,
        &[
            &identity_item,
            &link_item,
            &peers_item,
            &network_state_item,
            &ip_label,
            &approval_item,
        ],
    )?;

    // 后台服务只保留「卸载后台服务」；未安装时禁用，避免点击后反向安装。
    let service_installed = backend::query().is_installed();
    let service_item = MenuItem::with_id(
        app,
        menu_ids::TOGGLE_SERVICE,
        service_item_label_for(locale),
        service_installed,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(
        app,
        menu_ids::QUIT,
        quit_item_label_for(locale),
        true,
        None::<&str>,
    )?;

    let separator = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(
        app,
        &[
            &status_menu,
            &separator,
            &toggle,
            &separator,
            &open,
            &open_full,
            &create_network,
            &security_menu,
            &service_item,
            &separator,
            &quit,
        ],
    )?;
    Ok(TrayMenuParts {
        menu,
        status_menu,
        network_item: toggle,
        network_state_item,
        identity_item,
        link_item,
        peers_item,
        virtual_ip_item: ip_label,
        open_console_item: open,
        open_full_item: open_full,
        create_network_item: create_network,
        security_full_item: security_full,
        security_readonly_item: security_readonly,
        security_paused_item: security_paused,
        security_menu,
        service_item,
        approval_item,
        quit_item: quit,
    })
}

/// 按当前语言即时刷新托盘全部静态与动态菜单文案（必须在主线程调用）。
pub fn apply_menu_locale<R: Runtime>(app: &AppHandle<R>, locale: TrayLocale) {
    let state = app.state::<Arc<DesktopState>>();
    let parts = app.state::<TrayMenuParts<R>>();
    let net_state = *state.network_menu.lock().unwrap_or_else(|e| e.into_inner());
    let identity = state
        .identity
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let security = *state.security.lock().unwrap_or_else(|e| e.into_inner());
    let link = state.link.snapshot();

    let _ = parts.status_menu.set_text(if locale.is_en() {
        "Status"
    } else {
        "状态信息"
    });
    let _ = parts.open_console_item.set_text(if locale.is_en() {
        "Open Quick Panel"
    } else {
        "打开快速面板"
    });
    let _ = parts.open_full_item.set_text(if locale.is_en() {
        "Open Full Console"
    } else {
        "打开完整控制台"
    });
    let _ = parts.create_network_item.set_text(if locale.is_en() {
        "Create network"
    } else {
        "创建网络"
    });
    let _ = parts
        .security_full_item
        .set_text(SecurityLevel::Full.label_for(locale));
    let _ = parts
        .security_readonly_item
        .set_text(SecurityLevel::ReadOnly.label_for(locale));
    let _ = parts
        .security_paused_item
        .set_text(SecurityLevel::Paused.label_for(locale));
    let _ = parts
        .security_menu
        .set_text(security_menu_title(security, locale));
    let _ = parts.service_item.set_text(service_item_label_for(locale));
    let _ = parts.quit_item.set_text(quit_item_label_for(locale));
    let _ = parts
        .network_item
        .set_text(network_item_label_for(net_state, locale));
    let _ = parts
        .network_state_item
        .set_text(network_state_item_label(net_state, locale));
    let _ = parts.identity_item.set_text(identity_item_label(
        identity.network_name.as_deref(),
        locale,
    ));
    let _ = parts.virtual_ip_item.set_text(virtual_ip_item_label(
        identity.virtual_ip.as_deref(),
        locale,
    ));
    let _ = parts.link_item.set_text(link_item_label(&link, locale));
    let _ = parts
        .peers_item
        .set_text(peers_item_label_for(&link, locale));
    if let Some(tray) = app.tray_by_id("main") {
        apply_link_state_for(&tray, link.state, locale);
    }
}

/// 托盘图标事件（左键点击打开控制台，右键弹菜单）。
pub fn on_tray_event<R: Runtime>(app: &AppHandle<R>, event: &TrayIconEvent) {
    if let TrayIconEvent::Click {
        button: MouseButton::Left,
        button_state: MouseButtonState::Up,
        ..
    } = event
    {
        open_console(app);
    }
}

/// 菜单点击分发。`security_menu` 用于把切换结果写回菜单文案。
pub fn on_menu_event<R: Runtime>(
    app: &AppHandle<R>,
    event: &MenuEvent,
    network_item: &MenuItem<R>,
    security_menu: &Submenu<R>,
    service_item: &MenuItem<R>,
) {
    let state = app.state::<Arc<DesktopState>>();
    let id = event.id().as_ref();
    match id {
        menu_ids::OPEN_CONSOLE => open_console(app),
        menu_ids::OPEN_FULL_CONSOLE => open_full_console(app),
        menu_ids::CREATE_NETWORK => open_console_at(app, Some("network-create")),
        menu_ids::OPEN_APPROVALS => open_full_console_at(app, Some("security-approvals")),
        menu_ids::QUIT => {
            if state
                .quitting
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return;
            }
            let owner = *state.owner.lock().unwrap_or_else(|e| e.into_inner());
            let api_base = state.api_base.clone();
            let token = state.tokens.token();
            let data_dir = state.tokens.path().parent().map(PathBuf::from);
            let app_handle = app.clone();
            // 严禁在主线程（Win32 托盘消息泵）同步停进程或销毁窗口：
            // 阻塞超过 5s 会触发 Windows AppHangB1。
            // 后台线程按所有权停前台节点；系统服务所有者绝不在这里停止服务。
            std::thread::spawn(move || {
                let stop_foreground = match owner {
                    BackendOwner::Service => false,
                    BackendOwner::Foreground => true,
                    BackendOwner::None => !backend::query().is_installed(),
                };
                if stop_foreground {
                    if let Err(err) = backend::shutdown_foreground(
                        &api_base,
                        token.as_deref(),
                        data_dir.as_deref(),
                        Duration::from_secs(8),
                    ) {
                        tracing::warn!(error = %err, "退出时停止前台节点失败");
                    }
                }
                let exit_handle = app_handle.clone();
                let _ = app_handle.run_on_main_thread(move || {
                    for (_, window) in exit_handle.webview_windows() {
                        let _ = window.close();
                    }
                    exit_handle.exit(0);
                });
                std::thread::sleep(std::time::Duration::from_secs(2));
                std::process::exit(0);
            });
        }
        menu_ids::TOGGLE_NETWORK => {
            let next = {
                let mut current = state.network_menu.lock().unwrap_or_else(|e| e.into_inner());
                let Some(action) = current.action() else {
                    return;
                };
                let next = if state.network_actions.try_send(action).is_ok() {
                    NetworkMenuState::Applying
                } else {
                    NetworkMenuState::Unavailable
                };
                *current = next;
                next
            };
            let locale = *state.locale.lock().unwrap_or_else(|e| e.into_inner());
            render_network_item(network_item, next, locale);
        }
        menu_ids::COPY_VIRTUAL_IP => {
            // 虚拟 IP 由 `mhopd` 控制 API 提供；异步取回后写入剪贴板。
            let api = state.api_base.clone();
            let token = state.tokens.token();
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                match fetch_virtual_ip(&api, token.as_deref()).await {
                    Some(ip) => {
                        match handle.clipboard().write_text(&ip) {
                            Ok(()) => tracing::info!(%ip, "虚拟 IP 已复制到剪贴板"),
                            Err(error) => {
                                tracing::warn!(%error, "复制虚拟 IP 失败");
                                show_native_message(
                                    "MobiHop 复制失败",
                                    &format!("虚拟 IP 未能写入剪贴板：{error}\n\n请手动复制菜单中的地址。"),
                                );
                            }
                        }
                    }
                    None => {
                        tracing::warn!("未能从守护进程获取虚拟 IP");
                        show_native_message(
                            "MobiHop 复制失败",
                            "未能从后台服务读取虚拟 IP，未修改剪贴板。\n\n请先确认节点已入网并运行，然后重试。",
                        );
                    }
                }
            });
        }
        menu_ids::SECURITY_FULL => request_security(app, security_menu, SecurityLevel::Full),
        menu_ids::SECURITY_READONLY => {
            request_security(app, security_menu, SecurityLevel::ReadOnly)
        }
        menu_ids::SECURITY_PAUSED => request_security(app, security_menu, SecurityLevel::Paused),
        menu_ids::TOGGLE_SERVICE => {
            // 安装/卸载都要 UAC 且会短暂断开 API，连点必须只允许一个在飞。
            if state
                .service_busy
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return;
            }
            let installed = backend::query().is_installed();
            if !installed {
                // 菜单项在未安装时已禁用；这里再兜底，避免误把「卸载」变成「安装」。
                let item = service_item.clone();
                let _ = app.run_on_main_thread(move || {
                    let _ = item.set_enabled(false);
                });
                state
                    .service_busy
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                return;
            }
            if !crate::elevate::confirm(
                "卸载 MobiHop 后台服务？",
                "卸载后系统服务会停止，MobiHop 改为在当前用户会话里以前台节点运行；\n控制台会短暂断开，随后自动恢复，并再请求一次管理员授权。\n\n配置与数据保留。",
            ) {
                state
                    .service_busy
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                return;
            }
            let state = state.inner().clone();
            let service_item = service_item.clone();
            let app_for_task = app.clone();
            std::thread::spawn(move || {
                let config = state.config_path.clone();
                let api = state.api_base.clone();
                let token = state.tokens.token();
                let data_dir = state.tokens.path().parent().map(PathBuf::from);
                match backend::switch_service(&api, token.as_deref(), data_dir.as_deref(), &config)
                {
                    Ok(owner) => {
                        *state.owner.lock().unwrap_or_else(|e| e.into_inner()) = owner;
                        let installed = backend::query().is_installed();
                        let locale = *state.locale.lock().unwrap_or_else(|e| e.into_inner());
                        let app = app_for_task.clone();
                        let _ = app_for_task.run_on_main_thread(move || {
                            let _ = service_item.set_text(service_item_label_for(locale));
                            let _ = service_item.set_enabled(installed);
                            open_console(&app);
                        });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "切换后台服务失败");
                        // 安装可能已注册、只是启动失败；菜单必须回读真实安装状态，
                        // 否则下一次点击会按旧标签做错动作。
                        let installed = backend::query().is_installed();
                        let locale = *state.locale.lock().unwrap_or_else(|e| e.into_inner());
                        let item = service_item.clone();
                        let _ = app_for_task.run_on_main_thread(move || {
                            let _ = item.set_text(service_item_label_for(locale));
                            let _ = item.set_enabled(installed);
                        });
                        show_native_message(
                            "MobiHop 后台服务切换失败",
                            &format!(
                                "{err}\n\n日志文件：{}（service.log）与 {}（service-error.log）；当前已有的后台进程未被删除。",
                                backend::log_dir().join("service.log").display(),
                                service_error_log_path()
                                    .map(|path| path.display().to_string())
                                    .unwrap_or_else(|| "service-error.log".into()),
                            ),
                        );
                    }
                }
                state
                    .service_busy
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            });
        }
        _ => {}
    }
}

/// 切换 AI 智能体 协同安全级：**先调后端、后用后端回读结果刷菜单**。
///
/// 旧实现只改本地 `Mutex`（假闭环，ISS-P1-13①）；现在菜单上显示的永远是
/// `GET /api/v1/agent/sandbox` 回读推导出的级别；失败不改任何状态，
/// 并弹原生对话框告知。`Paused` 额外调 `POST /api/v1/agent/fuse` 熔断进行中的
/// 远程任务（与快速面板 Agent 页同一个后端入口，不双写）。
pub fn request_security<R: Runtime>(
    app: &AppHandle<R>,
    menu_item: &Submenu<R>,
    level: SecurityLevel,
) {
    let state = app.state::<Arc<DesktopState>>().inner().clone();
    let menu_item = menu_item.clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let token = state.tokens.token();
        let outcome = {
            let mut previous = state.security_baseline.lock().await;
            apply_security(&state.api_base, token.as_deref(), level, &mut previous).await
        };
        match outcome {
            Ok(applied) => {
                let mut current = state.security.lock().unwrap_or_else(|e| e.into_inner());
                *current = Some(applied);
                drop(current);
                let locale = *state.locale.lock().unwrap_or_else(|e| e.into_inner());
                let _ = app.run_on_main_thread(move || {
                    let _ = menu_item.set_text(applied.menu_title_for(locale));
                });
                tracing::info!(level = applied.label(), "安全级别已由守护进程确认");
            }
            Err(reason) => {
                tracing::warn!(%reason, "安全级别切换未被守护进程确认");
                show_native_message(
                    "MobiHop 安全级别切换失败",
                    &format!("{reason}\n\n未能确认最终状态，请以守护进程的下次回读为准。"),
                );
            }
        }
    });
}

/// 对后端执行一次安全级切换，返回**回读确认**后的级别。
pub(crate) async fn apply_security(
    api: &str,
    token: Option<&str>,
    level: SecurityLevel,
    previous: &mut Option<SandboxConfig>,
) -> Result<SecurityLevel, String> {
    let token = token
        .filter(|t| !t.is_empty())
        .ok_or("控制 API Token 不可用")?;
    let current = get_sandbox(api, token)
        .await
        .ok_or("无法读取智能体沙箱配置（本机服务未启动？）")?;
    if level == SecurityLevel::Paused {
        // 熔断进行中的远程任务（真实后端调用；失败即中断，不伪报成功）。
        let fuse = http_request(api, "/api/v1/agent/fuse", Some(token), Some("{}"))
            .await
            .ok_or("熔断请求未被守护进程接受")?;
        let parsed: serde_json::Value =
            serde_json::from_str(&fuse).map_err(|_| "熔断响应不是合法 JSON".to_string())?;
        if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err("守护进程拒绝熔断（ok != true）".into());
        }
    }
    let effective = match security_target(&current, previous.as_ref(), level)? {
        None => current,
        Some(target) => {
            let body = serde_json::to_string(&target).map_err(|e| e.to_string())?;
            http_request_with(
                api,
                "/api/v1/agent/sandbox",
                Some(token),
                Some(&body),
                "PUT",
            )
            .await
            .ok_or("沙箱配置写入失败（PUT /api/v1/agent/sandbox）")?;
            let readback = get_sandbox(api, token)
                .await
                .ok_or("写入后无法回读沙箱配置")?;
            if !same_sandbox(&readback, &target) {
                return Err("守护进程回读与目标配置不一致，级别未生效".into());
            }
            if level != SecurityLevel::Full {
                *previous = Some(current);
            }
            readback
        }
    };
    // `Paused` 不是后端持久态：熔断已执行 + 只读已生效，回读推导统一归为
    // `ReadOnly`，不把「暂停」写成一个只有托盘自己知道的伪状态。
    if level == SecurityLevel::Full {
        *previous = None;
    }
    Ok(derive_security_level(&effective))
}

/// `GET /api/v1/agent/sandbox`。
async fn get_sandbox(api: &str, token: &str) -> Option<SandboxConfig> {
    let body = http_request(api, "/api/v1/agent/sandbox", Some(token), None).await?;
    serde_json::from_str(&body).ok()
}

fn render_network_item<R: Runtime>(
    item: &MenuItem<R>,
    state: NetworkMenuState,
    locale: TrayLocale,
) {
    if let Err(error) = item
        .set_text(network_item_label_for(state, locale))
        .and_then(|()| item.set_enabled(state.action().is_some()))
    {
        tracing::debug!(%error, "无法更新网络托盘菜单");
    }
}

pub(crate) async fn run_network_menu<R: Runtime>(
    item: MenuItem<R>,
    security_menu: Submenu<R>,
    parts: TrayMenuParts<R>,
    state: Arc<DesktopState>,
    mut actions: mpsc::Receiver<RuntimeAction>,
) {
    let mut poll = tokio::time::interval(Duration::from_secs(2));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let action = tokio::select! {
            biased;
            action = actions.recv() => {
                let Some(action) = action else { break };
                Some(action)
            }
            _ = poll.tick() => None,
        };
        let token = state.tokens.token();
        let next = query_network(&state.api_base, token.as_deref(), action).await;
        if action.is_some() {
            poll.reset();
            if next == NetworkMenuState::Unavailable {
                tracing::warn!(?action, "守护进程未确认组网流量操作");
            }
        }
        // 轮询只负责展示，不颁发将来恢复写权限的依据。各读取互不阻塞。
        let (identity, security, approvals) = tokio::join!(
            fetch_identity(&state.api_base, token.as_deref()),
            async {
                match token.as_deref() {
                    Some(token) => get_sandbox(&state.api_base, token)
                        .await
                        .as_ref()
                        .map(derive_security_level),
                    None => None,
                }
            },
            fetch_pending_approvals(&state.api_base, token.as_deref()),
        );
        if approvals == Some(0) {
            state.link.clear_pending_approval();
        }
        let link = state.link.snapshot();
        let app = item.app_handle().clone();
        let item = item.clone();
        let security_menu = security_menu.clone();
        let parts = parts.clone();
        let state = state.clone();
        if app
            .run_on_main_thread(move || {
                let changed = {
                    let mut current = state.network_menu.lock().unwrap_or_else(|e| e.into_inner());
                    if *current == next
                        || (action.is_none() && *current == NetworkMenuState::Applying)
                    {
                        false
                    } else {
                        *current = next;
                        true
                    }
                };
                let locale = *state.locale.lock().unwrap_or_else(|e| e.into_inner());
                if changed {
                    render_network_item(&item, next, locale);
                }
                let _ = parts
                    .network_state_item
                    .set_text(network_state_item_label(next, locale));
                let _ = parts.identity_item.set_text(identity_item_label(
                    identity.network_name.as_deref(),
                    locale,
                ));
                let _ = parts.virtual_ip_item.set_text(virtual_ip_item_label(
                    identity.virtual_ip.as_deref(),
                    locale,
                ));
                let _ = parts
                    .virtual_ip_item
                    .set_enabled(identity.virtual_ip.is_some());
                let _ = parts.link_item.set_text(link_item_label(&link, locale));
                let _ = parts
                    .peers_item
                    .set_text(peers_item_label_for(&link, locale));
                let _ = parts
                    .approval_item
                    .set_text(approval_item_label(approvals, locale));
                let _ = parts
                    .approval_item
                    .set_enabled(matches!(approvals, Some(count) if count > 0));
                let mut current = state.security.lock().unwrap_or_else(|e| e.into_inner());
                if *current != security {
                    *current = security;
                    drop(current);
                    let title = security_menu_title(security, locale);
                    if let Err(e) = security_menu.set_text(title) {
                        tracing::debug!(%e, "无法更新安全级菜单标题");
                    }
                }
            })
            .is_err()
        {
            break;
        }
    }
}

const NODE_RUNTIME_PATH: &str = "/api/v1/node/runtime";

async fn query_network(
    api: &str,
    token: Option<&str>,
    action: Option<RuntimeAction>,
) -> NetworkMenuState {
    let readback = http_request(api, NODE_RUNTIME_PATH, token, None).await;
    let observed = parse_network_status(readback.as_deref());
    let Some(action) = action.filter(|action| Some(*action) == observed.action()) else {
        return observed;
    };
    let Ok(body) = serde_json::to_string(&NodeRuntimeRequest {
        action,
        confirm: true,
    }) else {
        return NetworkMenuState::Unavailable;
    };
    let readback = http_request(api, NODE_RUNTIME_PATH, token, Some(&body)).await;
    parse_network_status(readback.as_deref())
}

fn parse_network_status(body: Option<&str>) -> NetworkMenuState {
    let status: Option<NodeRuntimeStatus> = body.and_then(|body| serde_json::from_str(body).ok());
    NetworkMenuState::from_status(status.as_ref())
}

/// 后台探测完成后要打开的窗口（字段全接管，便于交给工作线程）。
struct PendingWindow {
    label: String,
    url: String,
    title: String,
    inner: (f64, f64),
    min_inner: (f64, f64),
    remember_geometry: bool,
    quick_panel: bool,
    /// 内置插件窗口的任务栏身份（独立分组 + 专用图标）；主程序窗口为 `None`。
    identity: Option<&'static crate::taskbar_identity::AppIdentity>,
    /// API 不可达时是否重新拉起后端再等一轮。
    ///
    /// 托盘点击为 `true`（一次失败后必须能重试）；启动线程已经等过一整轮
    /// `ensure_backend`（最长约 2 分钟），它用 `false`，避免再等 40s 才弹失败原因
    /// （用户会以为程序卡死）。
    retry_backend: bool,
}

/// **不阻塞主线程**地打开一个控制台窗口（ISS-P3-04）。
///
/// 旧实现在托盘菜单回调（主线程）里直接跑最长 3s 的 TCP 探测，服务未启动时
/// 整个托盘/事件循环会被卡住。现在：窗口已存在 → 直接聚焦；否则探测放到
/// 工作线程，成功回到主线程建窗，失败在工作线程弹原生对话框。
/// 同一标签同时只保留一个探测线程（连续点击不叠加）。
fn open_window_nonblocking<R: Runtime>(app: &AppHandle<R>, pending: PendingWindow) {
    let state = app.state::<Arc<DesktopState>>();
    if let Some(window) = app.get_webview_window(&pending.label) {
        if let Some(identity) = pending.identity {
            crate::taskbar_identity::apply(&window, identity);
        }
        // 窗口已存在：只**导航**到目标锚点，不重建窗口。
        //
        // R8 缺口 3：GUI 的「去部署中继」点第二次时，完整控制台窗口已经开着，
        // 这时必须把它切到「中继部署」页；只 `show + focus` 会让人以为没反应。
        //
        // 用 `location.hash` 而不是整页重载：不丢页面状态，也不重新拉前端资源。
        if let Some(fragment) = pending.url.split_once('#').map(|(_, h)| h) {
            if !fragment.is_empty() {
                let script = format!(
                    "window.location.hash = {}; true",
                    serde_json::to_string(fragment).unwrap_or_else(|_| "\"\"".to_string())
                );
                let _ = window.eval(&script);
            }
        }
        let _ = window.show();
        let _ = window.set_focus();
        return;
    }
    let label = pending.label.clone();
    {
        let mut queue = state.open_pending.lock().unwrap_or_else(|e| e.into_inner());
        if queue.iter().any(|l| l == &label) {
            return;
        }
        queue.push(label.clone());
    }
    let api = state.api_base.clone();
    let owner = state.inner().clone();
    let app = app.clone();
    std::thread::spawn(move || {
        let mut up = control_api_is_up(&api);
        if !up && pending.retry_backend {
            // 服务启动失败（TUN 暂时被旧实例占住、驱动还没就绪、SCM 刚拉起）后，
            // 托盘不应只弹一次「打不开」就结束：每次用户点开控制台都再尝试拉起后端，
            // 否则一次失败后只能靠重启系统/手工启动恢复。
            match crate::backend::ensure_backend(&api, &owner.config_path) {
                Ok(backend_owner) => {
                    *owner.owner.lock().unwrap_or_else(|e| e.into_inner()) = backend_owner;
                    tracing::info!(
                        owner = backend_owner.label(),
                        "控制台未就绪，已重新请求启动后端"
                    );
                }
                Err(e) => tracing::warn!(error = %e, "重新启动后端失败"),
            }
            up = crate::backend::wait_api(&api, std::time::Duration::from_secs(40));
        }
        if !up {
            explain_startup_failure();
        }
        let app_inner = app.clone();
        let cleanup_state = owner.clone();
        let cleanup_label = label.clone();
        let scheduled = app.run_on_main_thread(move || {
            app_inner
                .state::<Arc<DesktopState>>()
                .open_pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|l| l != &label);
            if !up {
                return;
            }
            let state = app_inner.state::<Arc<DesktopState>>();
            let shell = if pending.quick_panel {
                crate::shell::ShellInfo::panel(&pending.label)
            } else {
                crate::shell::ShellInfo::full(&pending.label)
            };
            open_url_window(
                &app_inner,
                WindowSpec {
                    label: &pending.label,
                    url: &pending.url,
                    title: &pending.title,
                    // 开窗时才取 Token：服务可能晚于托盘启动，或已轮换过。
                    token: state.tokens.token().as_deref(),
                    inner: pending.inner,
                    min_inner: pending.min_inner,
                    remember_geometry: pending.remember_geometry,
                    shell: Some(shell),
                    identity: pending.identity,
                },
            );
        });
        if scheduled.is_err() {
            // 应用正在退出（主线程已停）：必须摘掉占位标签，否则退出前再点会被
            // `open_pending` 误判成「已在探测中」而永远打不开。
            cleanup_state
                .open_pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|l| l != &cleanup_label);
        }
    });
}

/// 打开快速面板窗口（**按需创建** WebView；已存在则聚焦）。
pub fn open_console<R: Runtime>(app: &AppHandle<R>) {
    open_console_inner(app, true, None);
}

/// 启动线程已经等过一轮后端（成功或失败）后打开面板：不再自动重启后端等第二轮，
/// 直接探测；失败时弹出真实原因。用户之后再点托盘仍会重试。
pub fn open_console_after_startup_wait<R: Runtime>(app: &AppHandle<R>) {
    open_console_inner(app, false, None);
}

pub fn open_console_at<R: Runtime>(app: &AppHandle<R>, fragment: Option<&str>) {
    open_console_inner(app, true, fragment);
}

fn open_console_inner<R: Runtime>(app: &AppHandle<R>, retry_backend: bool, fragment: Option<&str>) {
    let state = app.state::<Arc<DesktopState>>();
    let label = state.window_label.clone();
    let url = with_fragment(&state.console_url, fragment);
    open_window_nonblocking(
        app,
        PendingWindow {
            label,
            url,
            title: "MobiHop · 快速面板".into(),
            // 快速面板默认 600:760（拖任一边另一边跟随），最小 460 宽；
            // `FRAMELESS_WINDOWS` 决定是否自绘标题栏（默认系统标题栏）。
            inner: (600.0, 760.0),
            min_inner: crate::shell::panel_min_size(),
            remember_geometry: true,
            quick_panel: true,
            identity: None,
            retry_backend,
        },
    );
}

fn with_fragment(base: &str, fragment: Option<&str>) -> String {
    let Some(fragment) = fragment.map(str::trim).filter(|value| !value.is_empty()) else {
        return base.to_string();
    };
    format!("{}#{fragment}", base.split('#').next().unwrap_or(base))
}

/// 打开**完整 WebUI 控制台**（`/`；专业面板：网络/路由/安全/Agent/插件/设置）。
///
/// 与快速面板使用**独立窗口标签**（`console-full`），两者可同时打开且互不替换；
/// 同时最多一个完整控制台窗口。
pub fn open_full_console<R: Runtime>(app: &AppHandle<R>) {
    open_full_console_at(app, None);
}

/// 清洗完整控制台的 hash 片段：拒绝协议/路径字符，只保留页面锚点与深链参数；
/// 连续的点最多保留两个，避免路径穿越形态残留在锚点里。
pub(crate) fn sanitize_console_fragment(fragment: &str) -> String {
    let mut out = String::new();
    let mut dot_run = 0usize;
    for c in fragment.trim_start_matches('#').chars() {
        if c == '.' {
            dot_run += 1;
            if dot_run <= 2 {
                out.push('.');
            }
            continue;
        }
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '&' | '=' | '%') {
            dot_run = 0;
            out.push(c);
        }
    }
    out
}

/// 打开完整 WebUI 控制台并定位到指定锚点。
///
/// `hash`：可选的页内锚点（如 `#relay` → 「中继部署」页），或
/// `#remote-workspace&peer=...&session=...` 这样的深链。
/// R8 缺口 3：GUI 的「去部署中继」要能直接落到完整控制台的指定页，
/// 否则只能开一个停在概览的窗口，用户还要自己找菜单。
pub fn open_full_console_at<R: Runtime>(app: &AppHandle<R>, hash: Option<&str>) {
    let state = app.state::<Arc<DesktopState>>();
    let mut url = format!("{}/", state.api_base.trim_end_matches('/'));
    if let Some(fragment) = hash.map(str::trim).filter(|v| !v.is_empty()) {
        // 只接受锚点字符，拒绝任何可能带协议 / 路径的内容，
        // 免得把外部 URL 塞进窗口地址。
        let safe = sanitize_console_fragment(fragment);
        if !safe.is_empty() {
            url.push('#');
            url.push_str(&safe);
        }
    }
    open_window_nonblocking(
        app,
        PendingWindow {
            label: "console-full".into(),
            url,
            title: "MobiHop · 控制台".into(),
            inner: (1280.0, 800.0),
            min_inner: (1000.0, 640.0),
            remember_geometry: false,
            quick_panel: false,
            identity: None,
            retry_backend: true,
        },
    );
}

/// 同步前端语言到桌面端原生托盘（IPC）。
#[tauri::command]
pub fn mh_set_locale(app: AppHandle, locale: String) -> Result<(), String> {
    let parsed =
        TrayLocale::from_tag(&locale).ok_or_else(|| format!("unsupported locale: {locale}"))?;
    let state = app.state::<Arc<DesktopState>>();
    {
        let mut current = state.locale.lock().unwrap_or_else(|e| e.into_inner());
        if *current == parsed {
            return Ok(());
        }
        *current = parsed;
    }
    save_locale(parsed);
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        apply_menu_locale(&handle, parsed);
    });
    Ok(())
}

/// 完整控制台「安装 / 卸载后台服务」返回值（避免把中文文案耦合到前端语言）。
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTransitionResult {
    /// `service` / `foreground` / `none`
    pub owner: String,
    pub installed: bool,
}

/// 完整控制台直接安装或卸载后台服务：
/// 与托盘菜单共用同一套 `switch_service` 状态机（UAC、停旧起新、所有权与托盘菜单同步），
/// 不再让运行在服务进程内的 HTTP API 自己卸载自身。
#[tauri::command]
pub async fn mh_service_transition(
    app: AppHandle,
    action: String,
) -> Result<ServiceTransitionResult, String> {
    if action != "install" && action != "uninstall" {
        return Err(format!("不支持的后台服务动作：{action}"));
    }
    let state = app.state::<Arc<DesktopState>>().inner().clone();
    if state
        .service_busy
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return Err("另一项后台服务操作正在进行，请稍后重试".into());
    }
    let state_for_task = state.clone();
    let action_for_task = action.clone();
    let outcome = tauri::async_runtime::spawn_blocking(move || -> Result<BackendOwner, String> {
        let installed = backend::query().is_installed();
        if action_for_task == "install" && installed {
            let mut owner = state_for_task
                .owner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *owner == BackendOwner::None {
                *owner = BackendOwner::Service;
            }
            return Ok(*owner);
        }
        if action_for_task == "uninstall" && !installed {
            return Ok(*state_for_task
                .owner
                .lock()
                .unwrap_or_else(|e| e.into_inner()));
        }
        let config = state_for_task.config_path.clone();
        let api = state_for_task.api_base.clone();
        let token = state_for_task.tokens.token();
        let data_dir = state_for_task.tokens.path().parent().map(PathBuf::from);
        let owner = backend::switch_service(&api, token.as_deref(), data_dir.as_deref(), &config)?;
        *state_for_task
            .owner
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = owner;
        Ok(owner)
    })
    .await;
    state
        .service_busy
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (owner_result, error_result) = match outcome {
        Ok(Ok(owner)) => (Some(owner), None),
        Ok(Err(error)) => (None, Some(error)),
        Err(error) => (None, Some(format!("后台服务操作任务异常：{error}"))),
    };
    let installed = backend::query().is_installed();
    let owner = if let Some(owner) = owner_result {
        owner
    } else if installed
        && matches!(backend::query(), backend::ServiceState::Running)
        && backend::wait_api(&state.api_base, std::time::Duration::from_millis(600))
    {
        BackendOwner::Service
    } else if backend::wait_api(&state.api_base, std::time::Duration::from_millis(600)) {
        BackendOwner::Foreground
    } else {
        BackendOwner::None
    };
    *state.owner.lock().unwrap_or_else(|e| e.into_inner()) = owner;
    let parts = app.state::<TrayMenuParts<tauri::Wry>>();
    let service_item = parts.service_item.clone();
    let locale = *state.locale.lock().unwrap_or_else(|e| e.into_inner());
    let _ = app.run_on_main_thread(move || {
        let _ = service_item.set_text(service_item_label_for(locale));
        let _ = service_item.set_enabled(installed);
    });
    if let Some(error) = error_result {
        return Err(error);
    }
    Ok(ServiceTransitionResult {
        owner: match owner {
            BackendOwner::Service => "service",
            BackendOwner::Foreground => "foreground",
            BackendOwner::None => "none",
        }
        .into(),
        installed,
    })
}

/// 打开快速面板（IPC）：前端「打开快速面板」按钮用。
///
/// 两个界面各有自己的窗口，互相切换时**不替换**当前窗口。
#[tauri::command]
pub fn mh_open_quick_panel(app: AppHandle) {
    open_console(&app);
}

/// 打开完整 WebUI 窗口（IPC）。
#[tauri::command]
pub fn mh_open_full_console(app: AppHandle) {
    open_full_console(&app);
}

/// 打开完整 WebUI 窗口并定位到指定锚点（IPC）。
///
/// R8 缺口 3：GUI 的「去部署中继」要能直接落到完整控制台的「中继部署」页，
/// 否则只能开一个停在概览的窗口，用户还要自己在菜单里找。
#[tauri::command]
pub fn mh_open_full_console_at(app: AppHandle, hash: Option<String>) {
    open_full_console_at(&app, hash.as_deref());
}

/// 插件独立窗 label：`plugin-<id 中 '.'→'-'>`，字符清洗后与清单能力里的
/// `plugin-*` glob 对齐；同一插件重复打开只聚焦既有窗（open_window_nonblocking）。
pub fn plugin_window_label(plugin_id: &str) -> Result<String, String> {
    let id = plugin_id.trim();
    if id.is_empty() {
        return Err("pluginId 不能为空".into());
    }
    if id.len() > 96
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("pluginId 格式非法".into());
    }
    let label = format!("plugin-{}", id.replace('.', "-"));
    if label.len() > 80 {
        return Err("pluginId 过长，无法生成窗口标签".into());
    }
    Ok(label)
}

/// 打开插件独立宿主窗（IPC）：前端「打开界面」（Manifest `[ui] window=standalone|both`）用。
/// 窗内是 MobiHop 自己的 `plugin-window.html` 宿主页（自建 UI 会话、全高 PluginFrame），
/// 不是把插件静态页直开到顶层。已开着则聚焦，不重建。
#[tauri::command]
pub fn mh_open_plugin_window(app: AppHandle, plugin_id: String) -> Result<String, String> {
    let label = plugin_window_label(&plugin_id)?;
    tracing::info!(%label, plugin_id = %plugin_id.trim(), "mh_open_plugin_window: opening plugin window");
    let state = app.state::<Arc<DesktopState>>();
    let url = format!(
        "{}/plugin-window.html?plugin={}",
        state.api_base.trim_end_matches('/'),
        plugin_id.trim()
    );
    let identity = crate::taskbar_identity::identity_for_plugin(&plugin_id);
    open_window_nonblocking(
        &app,
        PendingWindow {
            label: label.clone(),
            url,
            title: crate::taskbar_identity::plugin_window_title(&plugin_id),
            inner: (1360.0, 820.0),
            min_inner: (1000.0, 640.0),
            remember_geometry: false,
            quick_panel: false,
            identity,
            retry_backend: true,
        },
    );
    Ok(label)
}

/// 快速面板窗口几何（记住用户调整后的尺寸与位置）。
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
struct WindowGeometry {
    width: f64,
    height: f64,
    x: i32,
    y: i32,
}

/// 几何文件放在用户可写位置（不写注册表、不写服务数据目录）：
/// - Linux：`~/.local/state/mobihop/desktop-window.json`（`/var/lib/mobihop` 属服务账号）；
/// - macOS：`~/Library/Application Support/MobiHop/desktop-window.json`（`/Library/...` 属 root 服务）；
/// - Windows：`%PROGRAMDATA%\MobiHop\data\desktop-window.json`。
fn window_geometry_path() -> std::path::PathBuf {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(dir) = crate::backend::desktop_state_dir() {
        return dir.join("desktop-window.json");
    }
    crate::token::default_data_dir().join("desktop-window.json")
}

/// 解析并校验几何文件内容。
///
/// 单独拆出来是为了能测：真正读写的是用户数据目录，测试不该污染它。
/// 明显异常的尺寸（窗口被拖到 0 宽 / 超屏）直接丢弃，启动回落到默认值。
fn parse_window_geometry(text: &str) -> Option<WindowGeometry> {
    let geometry: WindowGeometry = serde_json::from_str(text).ok()?;
    if !(200.0..=10000.0).contains(&geometry.width) || !(200.0..=10000.0).contains(&geometry.height)
    {
        return None;
    }
    Some(geometry)
}

fn load_window_geometry() -> Option<WindowGeometry> {
    parse_window_geometry(&std::fs::read_to_string(window_geometry_path()).ok()?)
}

fn save_window_geometry<R: Runtime>(window: &tauri::WebviewWindow<R>) {
    let scale = window.scale_factor().unwrap_or(1.0);
    let size = match window.inner_size() {
        Ok(size) => size,
        Err(_) => return,
    };
    let position = window.outer_position().ok();
    let geometry = WindowGeometry {
        width: f64::from(size.width) / scale,
        height: f64::from(size.height) / scale,
        x: position
            .map(|p| (f64::from(p.x) / scale).round() as i32)
            .unwrap_or(0),
        y: position
            .map(|p| (f64::from(p.y) / scale).round() as i32)
            .unwrap_or(0),
    };
    let path = window_geometry_path();
    let result = (|| -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, serde_json::to_vec_pretty(&geometry)?)
    })();
    if let Err(e) = result {
        // 记不住尺寸不影响使用，只留日志。
        tracing::warn!(error = %e, path = %path.display(), "保存窗口尺寸失败");
    }
}

/// 打开一个控制台/插件窗口所需的全部信息（9 个位置参数换成命名结构体）。
struct WindowSpec<'a> {
    label: &'a str,
    url: &'a str,
    title: &'a str,
    token: Option<&'a str>,
    /// 默认窗口内容尺寸（逻辑像素）。
    inner: (f64, f64),
    /// 最小内容尺寸（逻辑像素）。
    min_inner: (f64, f64),
    /// 是否记住用户调整后的尺寸与位置（快速面板记，完整控制台不记）。
    remember_geometry: bool,
    /// 是否按桌面壳渲染（自绘标题栏 + 比例锁定）；`None` 表示普通带装饰窗口。
    shell: Option<crate::shell::ShellInfo<'a>>,
    /// 内置插件窗口的任务栏身份；主程序窗口为 `None`。
    identity: Option<&'static crate::taskbar_identity::AppIdentity>,
}

/// 显示器工作区（逻辑像素，已扣掉任务栏）。Tauri 的 work_area 是物理像素。
fn monitor_logical_work_area(monitor: &tauri::Monitor) -> (f64, f64) {
    let scale = monitor.scale_factor();
    let area = monitor.work_area();
    (
        f64::from(area.size.width) / scale,
        f64::from(area.size.height) / scale,
    )
}

/// 当前窗口所在显示器允许的快速面板最大内容尺寸（逻辑像素）。
///
/// 边框用 `outer_size - inner_size` 实测，避免把标题栏算进内容区；额外留 8px
/// 余量，防止窗口底边和任务栏贴死。工作区随显示器/缩放变化，所以每次缩放都重算。
fn panel_max_for_window<R: Runtime>(window: &WebviewWindow<R>) -> (f64, f64) {
    let monitor = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| window.primary_monitor().ok().flatten());
    let work = monitor
        .as_ref()
        .map(monitor_logical_work_area)
        .unwrap_or((1280.0, 720.0));
    let scale = window.scale_factor().unwrap_or(1.0);
    let frame = match (window.outer_size(), window.inner_size()) {
        (Ok(outer), Ok(inner)) => (
            (f64::from(outer.width.saturating_sub(inner.width))) / scale,
            (f64::from(outer.height.saturating_sub(inner.height))) / scale,
        ),
        _ => crate::shell::PANEL_FRAME_ALLOWANCE,
    };
    crate::shell::panel_max_size(work, (frame.0 + 8.0, frame.1 + 8.0))
}

/// 把快速面板收回当前显示器工作区：先限最大尺寸，再纠正越界位置。
fn clamp_panel_to_work_area<R: Runtime>(window: &WebviewWindow<R>) {
    let Some(monitor) = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| window.primary_monitor().ok().flatten())
    else {
        return;
    };
    let max = panel_max_for_window(window);
    // 让系统也参与拦截，避免拖动过程中先把窗口拉出屏幕再回弹。
    let _ = window.set_max_size(Some(tauri::LogicalSize::new(max.0, max.1)));

    let scale = window.scale_factor().unwrap_or(1.0);
    if let Ok(inner) = window.inner_size() {
        let current = (
            f64::from(inner.width) / scale,
            f64::from(inner.height) / scale,
        );
        let target = crate::shell::fit_panel_size(current, max);
        if (target.0 - current.0).abs() > 1.0 || (target.1 - current.1).abs() > 1.0 {
            let _ = window.set_size(tauri::LogicalSize::new(target.0, target.1));
        }
    }

    let area = monitor.work_area();
    let work_x = f64::from(area.position.x) / scale;
    let work_y = f64::from(area.position.y) / scale;
    let work_w = f64::from(area.size.width) / scale;
    let work_h = f64::from(area.size.height) / scale;
    if let (Ok(pos), Ok(outer)) = (window.outer_position(), window.outer_size()) {
        let x = f64::from(pos.x) / scale;
        let y = f64::from(pos.y) / scale;
        let w = f64::from(outer.width) / scale;
        let h = f64::from(outer.height) / scale;
        let max_x = (work_x + work_w - w).max(work_x);
        let max_y = (work_y + work_h - h).max(work_y);
        let nx = x.clamp(work_x, max_x);
        let ny = y.clamp(work_y, max_y);
        if (nx - x).abs() > 1.0 || (ny - y).abs() > 1.0 {
            let _ = window.set_position(tauri::LogicalPosition::new(nx, ny));
        }
    }
}

/// 创建控制台/插件窗口。
///
/// `token` 非空且窗口页面与控制台 API 同源时，通过 `initialization_script` 在
/// **页面脚本之前**写入 `localStorage['mhop.token']`，使 `/`、`/gui` 与插件宿主页
/// 开箱即用、不再 401；Token 不进 URL、不写日志。文件不存在（服务未启动）时照常
/// 打开页面，由页面自身的错误提示说明「本机服务不可达」。
fn open_url_window<R: Runtime>(app: &AppHandle<R>, spec: WindowSpec<'_>) {
    let WindowSpec {
        label,
        url,
        title,
        token,
        inner,
        min_inner,
        remember_geometry,
        shell,
        identity,
    } = spec;
    let Ok(page) = tauri::Url::parse(url) else {
        show_native_message(
            "MobiHop 控制台打不开",
            "控制台 URL 无效，请检查桌面端配置。",
        );
        return;
    };
    if !matches!(page.scheme(), "http" | "https")
        || !page.username().is_empty()
        || page.password().is_some()
    {
        show_native_message(
            "MobiHop 控制台打不开",
            "控制台需要不含登录凭据的 HTTP 或 HTTPS 地址。",
        );
        return;
    }
    if let Some(window) = app.get_webview_window(label) {
        if let Some(identity) = identity {
            crate::taskbar_identity::apply(&window, identity);
        }
        if window.url().ok().as_ref() != Some(&page) {
            if let Err(error) = window.navigate(page.clone()) {
                show_native_message(
                    "MobiHop 控制台打不开",
                    &format!("无法切换到目标页面：{error}"),
                );
                return;
            }
        }
        let _ = window.show();
        let _ = window.set_focus();
        return;
    }
    // 记住用户调整后的尺寸（只对快速面板生效；完整控制台保持稳定的默认尺寸）。
    let saved = if remember_geometry {
        load_window_geometry()
    } else {
        None
    };
    let mut size = saved.as_ref().map(|g| (g.width, g.height)).unwrap_or(inner);
    let frameless = shell.map(|info| info.frameless).unwrap_or(false);
    let quick_panel = shell.map(|info| info.quick_panel).unwrap_or(false);
    // 快速面板必须同时受「比例」和「显示器工作区」约束：历史保存过 1026×1300
    // 的尺寸，直接套用会盖住任务栏，底部缩放手柄在屏幕外，用户只能关窗重开。
    let panel_max = if quick_panel {
        let work = app
            .primary_monitor()
            .ok()
            .flatten()
            .map(|m| monitor_logical_work_area(&m))
            .unwrap_or((1280.0, 720.0));
        let max = crate::shell::panel_max_size(work, crate::shell::PANEL_FRAME_ALLOWANCE);
        size = crate::shell::fit_panel_size(size, max);
        Some(max)
    } else {
        None
    };
    let mut builder = WebviewWindowBuilder::new(app, label, WebviewUrl::External(page.clone()))
        .title(title)
        // 默认用**系统标题栏**：最小化 / 最大化 / 关闭 / 拖动 / 贴边缩放全由
        // Windows 处理，不依赖任何 IPC 权限（自绘标题栏在无边框模式下没有系统
        // 按钮可退，权限一旦没配好就是「点了没反应」）。深色主题让系统标题条和
        // 深色面板同色，视觉上不至于像两个软件。
        .decorations(!frameless)
        .theme(Some(tauri::Theme::Dark))
        .inner_size(size.0, size.1)
        .min_inner_size(min_inner.0, min_inner.1)
        .resizable(true)
        // 插件窗口先隐藏，等应用任务栏身份后再显示。
        .visible(identity.is_none())
        // 快速面板是竖版：系统最大化会拉成「横条 + 两侧空白」，直接禁用最大化
        // （按钮变灰是系统给的明确禁用态，比点了没反应好）。要看大图请开完整控制台。
        .maximizable(!quick_panel)
        .shadow(true);
    if let Some(max) = panel_max {
        builder = builder.max_inner_size(max.0, max.1);
    }
    if let Some(g) = &saved {
        // 位置只在显示器仍然可用时才有意义；越界由系统自行纠正。
        builder = builder.position(f64::from(g.x), f64::from(g.y));
    }
    let mut init_script = String::new();
    if let Some(info) = shell {
        init_script.push_str(&crate::shell::initialization_script(info));
    }
    if let Some(token) = token {
        if let Ok(api) = tauri::Url::parse(&app.state::<Arc<DesktopState>>().api_base) {
            if api.origin() == page.origin() {
                init_script.push_str(&crate::token::initialization_script(
                    token,
                    &api.origin().ascii_serialization(),
                ));
            }
        }
    } else {
        tracing::warn!(%url, "控制 API Token 尚不可用：控制台将显示认证错误（服务未启动？）");
    }
    if !init_script.is_empty() {
        builder = builder.initialization_script(&init_script);
    }
    let window = builder.build();
    match window {
        Ok(window) => {
            crate::webview_memory::attach(&window);
            // 插件窗口：先隐藏建窗 → 写入 AppUserModelID 与大小图标 → 再显示，
            // 避免任务栏先落入主程序分组/主图标后再跳变。
            if let Some(identity) = identity {
                crate::taskbar_identity::apply(&window, identity);
                let _ = window.show();
            }
            // 关闭窗口只保存几何并放行系统原生关闭：Tauri 会销毁 WebView 实例释放内存，
            // 托盘常驻由 `lib.rs` 的 `RunEvent::ExitRequested { api.prevent_exit() }` 保证。
            let app_handle = app.clone();
            let window_label = label.to_string();
            let remember = remember_geometry;
            let lock_ratio = shell.map(|info| info.quick_panel).unwrap_or(false);
            // 最近一次认可的尺寸。**必须用建窗后的真实尺寸初始化**：
            // 旧实现留 `None`，第一次 Resized 会把 prev 当成 next（变化量 0），
            // 用户一次拖到超大时根本不会触发比例纠正 —— 这正是「宽度能无限拉大」
            // 的直接原因。
            let initial_size = window
                .inner_size()
                .map(|s| {
                    let scale = window.scale_factor().unwrap_or(1.0);
                    (f64::from(s.width) / scale, f64::from(s.height) / scale)
                })
                .unwrap_or(size);
            let last_size = Arc::new(Mutex::new(initial_size));
            // 重入保护：防止 `set_size` / `clamp_panel_to_work_area` 触发嵌套 `Resized` 事件风暴卡死主线程。
            let adjusting = Arc::new(std::sync::atomic::AtomicBool::new(false));
            window.on_window_event(move |event| match event {
                tauri::WindowEvent::CloseRequested { .. } => {
                    // **关键修复（AppHangB1 / WebView2 COM 死锁）**：
                    // 不要在 `CloseRequested`（处于 Win32 `WM_CLOSE` 消息栈）内调用 `prevent_close()`
                    // 后同步 `w.destroy()` —— Windows WebView2 会在 COM/STA 销毁路径上与当前消息栈死锁。
                    // 这里只保存几何信息，放行 Tauri 原生关闭流程自然销毁 WebView 释放内存；
                    // 托盘常驻由 `lib.rs` 的 `RunEvent::ExitRequested { api.prevent_exit() }` 保证。
                    if remember {
                        if let Some(w) = app_handle.get_webview_window(&window_label) {
                            save_window_geometry(&w);
                        }
                    }
                }
                // 快速面板锁定 600:760：拖任意一边，另一边按比例跟随，
                // 且始终受当前显示器工作区约束。只对快速面板生效。
                tauri::WindowEvent::Resized(size) if lock_ratio => {
                    if size.width == 0 || size.height == 0 {
                        return;
                    }
                    if adjusting
                        .compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::SeqCst,
                            std::sync::atomic::Ordering::SeqCst,
                        )
                        .is_err()
                    {
                        return;
                    }
                    let Some(w) = app_handle.get_webview_window(&window_label) else {
                        adjusting.store(false, std::sync::atomic::Ordering::SeqCst);
                        return;
                    };
                    let scale = w.scale_factor().unwrap_or(1.0);
                    let next = (
                        f64::from(size.width) / scale,
                        f64::from(size.height) / scale,
                    );
                    let max = panel_max_for_window(&w);
                    let prev = {
                        let mut guard = last_size.lock().unwrap_or_else(|e| e.into_inner());
                        let prev = *guard;
                        *guard = next;
                        prev
                    };
                    if let Some((width, height)) = crate::shell::ratio_locked_size(prev, next, max)
                    {
                        *last_size.lock().unwrap_or_else(|e| e.into_inner()) = (width, height);
                        if let Err(e) = w.set_size(tauri::LogicalSize::new(width, height)) {
                            *last_size.lock().unwrap_or_else(|e| e.into_inner()) = next;
                            tracing::debug!(error = %e, "比例锁定写回尺寸失败");
                        }
                    }
                    adjusting.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                // 仅在 DPI / 显示器缩放变化时重算上限并拉回工作区：
                // 不在每次 `Moved` 像素事件中同步 `set_max_size/set_size/set_position`，
                // 避免与 Windows 拖动模态循环（WM_ENTERSIZEMOVE）互锁导致窗口无响应。
                tauri::WindowEvent::ScaleFactorChanged { .. }
                    if lock_ratio
                        && adjusting
                            .compare_exchange(
                                false,
                                true,
                                std::sync::atomic::Ordering::SeqCst,
                                std::sync::atomic::Ordering::SeqCst,
                            )
                            .is_ok() =>
                {
                    if let Some(w) = app_handle.get_webview_window(&window_label) {
                        clamp_panel_to_work_area(&w);
                    }
                    adjusting.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                _ => {}
            });
            if lock_ratio {
                clamp_panel_to_work_area(&window);
            }
        }
        Err(e) => {
            // 只写日志等于「点托盘没反应」：用户看不到任何反馈。窗口创建失败最常见
            // 的原因是 WebView2 运行时异常（profile 被占用 / 运行时损坏），重装
            // WebView2 运行时或重启后基本都能恢复，所以给出可执行的下一步。
            tracing::error!(error = %e, "创建控制台窗口失败");
            show_native_message(
                "MobiHop 控制台打不开",
                &format!(
                    "控制台窗口没能创建出来。\n\n错误：{e}\n\n下一步：\n1. 关闭所有 MobiHop 窗口后重试；\n2. 仍然失败就{WEBVIEW_RUNTIME_HINT}；\n3. 托盘图标仍然可用，右击可重试或退出。"
                ),
            );
        }
    }
}

/// 窗口创建失败提示里「重装渲染运行时」的平台措辞。
#[cfg(windows)]
const WEBVIEW_RUNTIME_HINT: &str = "重装 Microsoft Edge WebView2 运行时";
#[cfg(target_os = "macos")]
const WEBVIEW_RUNTIME_HINT: &str = "重启系统后重装 MobiHop（macOS 使用系统自带的 WKWebView）";
#[cfg(all(unix, not(target_os = "macos")))]
const WEBVIEW_RUNTIME_HINT: &str = "安装/重装 WebKitGTK 运行库（webkit2gtk-4.1）";

/// 读取文件末尾至多 `max_bytes` 字节（UTF-8 有损解码）。文件不存在/读失败返回空串。
///
/// `service.log` 是随服务长期追加的运行日志，不能整份读进内存只为取最后几行。
fn read_file_tail(path: &std::path::Path, max_bytes: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buffer = Vec::new();
    if file.take(max_bytes).read_to_end(&mut buffer).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

/// 启动失败诊断最多读取的日志尾巴（每份日志 64 KiB）。
const LOG_TAIL_BYTES: u64 = 64 * 1024;

/// 服务不可达时，用**真实日志**解释「为什么打不开控制台」并给出下一步。
///
/// 典型场景：缺 `wintun.dll` / 虚拟网卡创建失败。这类失败发生在 TUN 初始化阶段，
/// 也就是控制 API 启动之前——进程已退出，WebUI 根本没有机会显示错误。
/// 因此在**开窗探测失败后**由工作线程调用，弹原生对话框说明原因，而不是让用户
/// 面对一块白屏或「connection refused」。
fn explain_startup_failure() {
    // `service-error.log` 是服务包装器写的启动失败摘要；`service.log` 只是节点自身
    // 的长期运行日志（可能包含正常网络/插件日志），仅取最近的 WARN/ERROR 行参与
    // 分类，避免把整份日志里的普通单词（如 identity）误判成身份文件损坏。
    let error_path = service_error_log_path();
    let error_log = error_path
        .as_deref()
        .map(|path| read_file_tail(path, LOG_TAIL_BYTES))
        .unwrap_or_default();
    let service_log_path = backend::log_dir().join("service.log");
    let service_log = read_file_tail(&service_log_path, LOG_TAIL_BYTES);
    let mut classify_log = recent_error_lines(&error_log, 8000);
    for line in service_log
        .lines()
        .filter(|line| line.contains("ERROR") || line.contains("WARN"))
        .rev()
        .take(40)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        classify_log.push('\n');
        classify_log.push_str(line);
    }
    let (title, next) = classify_startup_failure(&classify_log);
    let error_path_display = error_path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "service-error.log".into());
    let (tail_label, tail_source) = if service_log.trim().is_empty() {
        (error_path_display.clone(), &error_log)
    } else {
        (service_log_path.display().to_string(), &service_log)
    };
    let tail = last_lines(tail_source, 6);
    let text = format!(
        "MobiHop 的本机服务暂时不可用，控制台打不开。\n\n{title}\n\n下一步：\n{next}\n\n最近的启动日志（{tail_label}）：\n{tail}\n\n完整日志：{}（service.log）、{error_path_display}（service-error.log）。",
        service_log_path.display(),
    );
    tracing::warn!(reason = %title, "控制台未打开：本机服务不可达");
    show_native_message("MobiHop 无法启动", &text);
}

/// 只取日志末尾若干字符（旧日志不应污染本次启动的失败分类）。
fn recent_error_lines(log: &str, max_chars: usize) -> String {
    let count = log.chars().count();
    if count <= max_chars {
        return log.to_string();
    }
    log.chars().skip(count - max_chars).collect()
}

/// 端口是否已监听（最多等约 3 秒，给刚启动的服务留出监听时间）。
///
/// 地址解析复用 `backend::api_addr`（与启动校验一致：支持 `localhost` 与 `[::1]`）；
/// 解析不了时返回 `true`，不拦着用户（宁可看到页面自己的错误）。
fn control_api_is_up(api_base: &str) -> bool {
    if backend::api_addr(api_base).is_none() {
        return true;
    }
    backend::wait_api(api_base, Duration::from_secs(3))
}

/// `service-error.log` 的固定位置（服务包装器把启动失败摘要写在配置文件同目录）：
/// Windows `%PROGRAMDATA%\MobiHop`、Linux `/etc/mobihop`、macOS
/// `/Library/Application Support/MobiHop`。
fn service_error_log_path() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("PROGRAMDATA")?;
        Some(
            std::path::PathBuf::from(base)
                .join("MobiHop")
                .join("service-error.log"),
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Some(std::path::Path::new(mhop_rpc::paths::LINUX_CONFIG_DIR).join("service-error.log"))
    }
    #[cfg(target_os = "macos")]
    {
        Some(std::path::Path::new(mhop_rpc::paths::MACOS_CONFIG_DIR).join("service-error.log"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// 默认配置文件位置（失败提示里的可操作下一步）。
fn config_path_hint() -> &'static str {
    #[cfg(windows)]
    {
        r"C:\ProgramData\MobiHop\node.toml"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        mhop_rpc::paths::LINUX_CONFIG_PATH
    }
    #[cfg(target_os = "macos")]
    {
        mhop_rpc::paths::MACOS_CONFIG_PATH
    }
    #[cfg(not(any(windows, unix)))]
    {
        "node.toml"
    }
}

/// 默认数据目录位置（失败提示里的可操作下一步）。
fn data_dir_hint() -> &'static str {
    #[cfg(windows)]
    {
        r"C:\ProgramData\MobiHop\data"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        mhop_rpc::paths::LINUX_DATA_DIR
    }
    #[cfg(target_os = "macos")]
    {
        mhop_rpc::paths::MACOS_DATA_DIR
    }
    #[cfg(not(any(windows, unix)))]
    {
        "data"
    }
}

/// 重启服务命令（不同平台的系统服务管理入口不同）。
fn restart_service_hint() -> String {
    #[cfg(windows)]
    {
        "sc start MobiHop".into()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        format!(
            "sudo systemctl restart {}",
            mhop_rpc::paths::LINUX_SERVICE_UNIT
        )
    }
    #[cfg(target_os = "macos")]
    {
        format!(
            "sudo launchctl kickstart -k system/{}",
            mhop_rpc::paths::MACOS_LAUNCHD_LABEL
        )
    }
    #[cfg(not(any(windows, unix)))]
    {
        "重启 MobiHop 后台服务".into()
    }
}

/// 检查端口占用的命令（按平台给出）。
fn port_check_hint(port: u16) -> String {
    #[cfg(windows)]
    {
        format!("netstat -ano | findstr :{port}")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        format!("ss -ltnp 'sport = :{port}'")
    }
    #[cfg(target_os = "macos")]
    {
        format!("lsof -nP -iTCP:{port} -sTCP:LISTEN")
    }
    #[cfg(not(any(windows, unix)))]
    {
        format!("检查本机 {port} 端口")
    }
}

/// 按真实日志内容归类失败原因 —— 每类都给出**具体下一步**（路径与命令按平台给出）。
fn classify_startup_failure(log: &str) -> (String, String) {
    let lower = log.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| lower.contains(n));
    // TUN 创建超时不同于 wintun.dll 缺失：文件在，但旧实例/驱动仍占着适配器。
    // 0.1.2 起节点会自动换名重建；这里不要误导用户反复重装。
    if has(&["tun 创建超时"]) {
        return (
            "原因：虚拟网卡创建超时 —— 上一次节点可能仍未释放适配器，或虚拟网卡/网络驱动暂时未就绪。".into(),
            format!(
                "先点托盘「打开快速面板」重试（会重新拉起服务并自动换名重建）；\n仍失败可在托盘菜单点「卸载后台服务」后重新安装后台服务，或重启系统；\n反复出现可在 {} 把 interface_name 改成另一个名字（例如 mobihop1）。",
                config_path_hint()
            ),
        );
    }
    if cfg!(windows)
        && has(&[
            "无法创建 tun",
            "tun adapter",
            "create adapter",
            "wintun bootstrap:",
            "wintun 初始化",
            "wintun.dll 缺失",
            "找不到 wintun",
        ])
    {
        return (
            "原因：虚拟网卡驱动（wintun.dll）缺失或无法加载，节点无法创建 TUN 网卡。".into(),
            "重新运行 MobiHop 离线安装程序，它会从包内恢复并校验与 mobihop.exe 同级的 wintun.dll。\n便携版请按部署指南准备对应的官方 DLL，再启动节点。".into(),
        );
    }
    if has(&[
        "10048",
        "address already in use",
        "only one usage of each socket",
    ]) {
        return (
            "原因：节点端口已被其它程序占用（日志显示 address already in use）。".into(),
            format!(
                "在「节点与网络」里把 listen 改成另一个端口（如 0.0.0.0:40001），保存后重启服务；\n或结束占用该端口的程序（{}）。",
                port_check_hint(40000)
            ),
        );
    }
    if has(&[
        "os error 5",
        "access is denied",
        "permission denied",
        "拒绝访问",
    ]) {
        #[cfg(windows)]
        let (title, next) = (
            "原因：权限不足（日志显示拒绝访问）。MobiHop 服务必须以 LocalSystem 身份运行才能创建虚拟网卡。".to_string(),
            "以管理员身份执行 sc config MobiHop obj= LocalSystem 后再 sc start MobiHop。".to_string(),
        );
        #[cfg(all(unix, not(target_os = "macos")))]
        let (title, next) = (
            "原因：权限不足（日志显示拒绝访问）。MobiHop 服务需要 root 权限才能创建 TUN 虚拟网卡并写数据目录。".to_string(),
            format!(
                "重新以 root 安装服务（sudo mobihop service install），再执行 sudo systemctl restart {}。",
                mhop_rpc::paths::LINUX_SERVICE_UNIT
            ),
        );
        #[cfg(target_os = "macos")]
        let (title, next) = (
            "原因：权限不足（日志显示拒绝访问）。MobiHop 服务需要 root 权限才能创建 TUN 虚拟网卡并写数据目录。".to_string(),
            format!(
                "重新安装系统服务，再执行 sudo launchctl kickstart -k system/{}。",
                mhop_rpc::paths::MACOS_LAUNCHD_LABEL
            ),
        );
        #[cfg(not(any(windows, unix)))]
        let (title, next) = (
            "原因：权限不足（日志显示拒绝访问）。".to_string(),
            "以管理员/root 身份重新安装并启动后台服务。".to_string(),
        );
        return (title, next);
    }
    if has(&[
        "read key ",
        "identity.key",
        "身份文件",
        "身份密钥",
        "keystore",
        "key 长度非法",
    ]) {
        return (
            "原因：数据目录里的节点身份文件不可读或损坏。".into(),
            format!(
                "确认服务账号对 {} 有读写权限；如确认无重要数据，可删除该目录后重启服务重新生成身份（网络中其它设备需要重新入网）。",
                data_dir_hint()
            ),
        );
    }
    (
        "原因：节点进程在等待时间内尚未就绪（仍在初始化虚拟网卡，或启动阶段失败）；具体错误见下面的日志。".into(),
        format!(
            "稍等 10–30 秒后再从托盘打开控制台（服务可能仍在启动）；\n若仍失败，按日志最后一行把配置改正后执行 {}，或查看 service-error.log。",
            restart_service_hint()
        ),
    )
}

/// 取日志末尾若干行（对话框不适合展示全文）。
fn last_lines(log: &str, n: usize) -> String {
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(n);
    let text = lines[start..].join("\n");
    if text.chars().count() > 800 {
        text.chars().take(800).collect::<String>() + "…"
    } else if text.is_empty() {
        "（没有日志）".into()
    } else {
        text
    }
}

/// 原生消息框（Windows：直接调用系统 `MessageBoxW`，不经过 PowerShell）。
///
/// - 旧实现把文本塞进 PowerShell 单引号字符串并把换行替换成 `` `n ``——单引号里
///   `` `n `` 不会被解释，对话框里会原样显示「\`n」；还依赖 PATH 里的 powershell。
/// - 在独立线程显示：调用方既有工作线程、主线程也有异步运行时线程，模态框不该阻塞它们。
#[cfg(windows)]
fn show_native_message(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK};
    let title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    std::thread::spawn(move || {
        // SAFETY: 两个 UTF-16 缓冲都以 NUL 结尾并在本调用期间存活；MessageBoxW 不保留指针。
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONWARNING,
            );
        }
    });
}

/// macOS：osascript 系统警告框（与 Windows MessageBox 等价，不新增依赖）。
#[cfg(target_os = "macos")]
fn show_native_message(title: &str, text: &str) {
    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "display alert \"{}\" message \"{}\" as warning",
        escape(title),
        escape(text)
    );
    let _ = std::process::Command::new("osascript")
        .args(["-e", &script])
        .spawn();
}

/// Linux：优先 zenity / kdialog 系统警告框（与 Windows MessageBox / macOS osascript
/// 等价，不新增依赖）；两者都没有时退回日志。
#[cfg(target_os = "linux")]
fn show_native_message(title: &str, text: &str) {
    use std::process::Stdio;
    let attempts: [(&str, Vec<&str>); 2] = [
        (
            "zenity",
            vec!["--warning", "--title", title, "--text", text],
        ),
        ("kdialog", vec!["--title", title, "--sorry", text]),
    ];
    for (program, args) in attempts {
        if std::process::Command::new(program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
        {
            return;
        }
    }
    tracing::error!(title, text, "本机服务不可达（未找到 zenity/kdialog）");
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
fn show_native_message(title: &str, text: &str) {
    tracing::error!(title, text, "本机服务不可达");
}

/// 托盘图标状态（用文字标签近似表示不同状态；真实项目可换 PNG 图标）。
pub fn icon_for_state(state: LinkState) -> &'static str {
    match state {
        LinkState::Disconnected => "●",
        LinkState::Connected => "◆",
        LinkState::AgentCalling => "◈",
        LinkState::PendingApproval => "▲",
    }
}

/// 把 WebSocket 回读到的链路状态写进托盘（必须在主线程调用）。
///
/// ISS-P1-13③：旧实现 `on_change` 只 `tracing::debug!` 并丢弃 `app_for_link`，
/// 声称的「托盘随事件动态切换」实际从未发生。tooltip 是跨平台可靠可见的
/// 真实反馈；`set_title`（Windows 通知区文本）在不支持的平台报错即忽略。
/// 失败只记 debug 日志（托盘不可用不应中断链路循环）。
pub fn apply_link_state<R: Runtime>(tray: &tauri::tray::TrayIcon<R>, state: LinkState) {
    apply_link_state_for(tray, state, TrayLocale::ZhCn);
}

pub fn apply_link_state_for<R: Runtime>(
    tray: &tauri::tray::TrayIcon<R>,
    state: LinkState,
    locale: TrayLocale,
) {
    if let Err(e) = tray.set_tooltip(Some(state.tooltip_for(locale.is_en()))) {
        tracing::debug!(%e, "无法更新托盘提示");
    }
    let _ = tray.set_title(Some(icon_for_state(state)));
}

/// 从控制 API 取本机虚拟 IP（供「点击复制」用）。
///
/// ISS-P1-13②：旧实现取 `GET /api/v1/peers` 的**第一个对端**的 IP 当作本机 IP，
/// 那是拓扑里其它机器的地址。本机地址的唯一真源是节点自身配置
/// `GET /api/v1/node/config` 的 `virtualIpv4`（与 WebUI「网络管理」显示同源）。
async fn fetch_virtual_ip(api_base: &str, token: Option<&str>) -> Option<String> {
    let body = http_get(api_base, "/api/v1/node/config", token).await?;
    parse_virtual_ip(&body)
}

async fn fetch_identity(api_base: &str, token: Option<&str>) -> TrayIdentity {
    let Some(body) = http_get(api_base, "/api/v1/node/config", token).await else {
        return TrayIdentity::default();
    };
    parse_identity(&body).unwrap_or_default()
}

fn parse_identity(body: &str) -> Option<TrayIdentity> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    Some(TrayIdentity {
        network_name: value
            .get("networkName")
            .and_then(|value| value.as_str())
            .map(str::to_string),
        virtual_ip: value
            .get("virtualIpv4")
            .and_then(|value| value.as_str())
            .and_then(|value| value.split('/').next())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
    })
}

async fn fetch_pending_approvals(api_base: &str, token: Option<&str>) -> Option<usize> {
    let body = http_get(api_base, "/api/v1/agent/approvals?limit=1", token).await?;
    parse_pending_approvals(&body)
}

fn parse_pending_approvals(body: &str) -> Option<usize> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value
        .get("pending")?
        .as_u64()
        .and_then(|count| usize::try_from(count).ok())
}

/// 解析 `GET /api/v1/node/config` 响应里的本机虚拟 IPv4（容忍 CIDR 后缀）。
fn parse_virtual_ip(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let raw = v.get("virtualIpv4")?.as_str()?.trim();
    let addr = raw.split('/').next().filter(|s| !s.is_empty())?;
    addr.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
}

/// 极简 HTTP GET（控制 API 走 Bearer Token；Token 由调用方从 `TokenSource` 取）。
async fn http_get(api_base: &str, path: &str, token: Option<&str>) -> Option<String> {
    http_request(api_base, path, token, None).await
}

/// 控制 API 回环地址（只接受 `http://` 的明确端口；支持 `localhost` 与 `[::1]`）。
pub(crate) fn loopback_addr(api_base: &str) -> Option<SocketAddr> {
    let base = api_base.trim().strip_prefix("http://")?;
    let address = if let Some(port) = base
        .trim_end_matches('/')
        .strip_prefix("localhost:")
        .and_then(|port| port.parse::<u16>().ok())
    {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    } else {
        base.trim_end_matches('/').parse::<SocketAddr>().ok()?
    };
    (address.ip().is_loopback() && address.port() != 0).then_some(address)
}

/// 极简 HTTP 请求（控制 API 走 Bearer Token；Token 由调用方从 `TokenSource` 取）。
async fn http_request(
    api_base: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Option<String> {
    let method = if body.is_some() { "POST" } else { "GET" };
    http_request_with(api_base, path, token, body, method).await
}

async fn http_request_with(
    api_base: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    method: &str,
) -> Option<String> {
    let address = loopback_addr(api_base)?;
    let token = token
        .filter(|token| !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()))?;
    let content = match body {
        Some(body) => format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
        None => "\r\n".into(),
    };
    let request = format!(
        "{method} {path} HTTP/1.0\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n{content}"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        const RESPONSE_LIMIT: u64 = 256 * 1024;
        let mut stream = tokio::net::TcpStream::connect(address).await.ok()?;
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut buffer = Vec::new();
        stream
            .take(RESPONSE_LIMIT + 1)
            .read_to_end(&mut buffer)
            .await
            .ok()?;
        if buffer.len() as u64 > RESPONSE_LIMIT {
            return None;
        }
        let text = String::from_utf8(buffer).ok()?;
        let (head, body) = text.split_once("\r\n\r\n")?;
        let mut status = head.lines().next()?.split_whitespace();
        match (status.next()?, status.next()?.parse::<u16>().ok()?) {
            ("HTTP/1.0" | "HTTP/1.1", 200..=299) => Some(body.to_string()),
            _ => None,
        }
    })
    .await
    .ok()?
}

#[cfg(test)]
mod plugin_window_tests {
    use super::*;

    #[test]
    fn console_fragment_keeps_deep_link_query_but_strips_paths() {
        assert_eq!(
            sanitize_console_fragment("#remote-workspace&peer=ubuntu-lab&session=default%3Ases-7"),
            "remote-workspace&peer=ubuntu-lab&session=default%3Ases-7"
        );
        assert_eq!(
            sanitize_console_fragment("security-approvals"),
            "security-approvals"
        );
        assert_eq!(
            sanitize_console_fragment("#x/../../evil?http://bad"),
            "x..evilhttpbad"
        );
    }

    #[test]
    fn plugin_window_label_sanitizes_plugin_id() {
        assert_eq!(
            plugin_window_label("com.mobihop.remote-desktop").unwrap(),
            "plugin-com-mobihop-remote-desktop"
        );
        assert_eq!(
            plugin_window_label(" com.example.x ").unwrap(),
            "plugin-com-example-x"
        );
    }

    #[test]
    fn plugin_window_label_rejects_injection_and_empty() {
        for bad in [
            "",
            "  ",
            "a/b",
            "a?plugin=x",
            "a b",
            "a#b",
            "a%2fb",
            "../etc",
        ] {
            assert!(plugin_window_label(bad).is_err(), "{bad:?} 应被拒绝");
        }
        let long = "a".repeat(97);
        assert!(plugin_window_label(&long).is_err());
    }
}

#[cfg(test)]
mod network_menu_tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn new_menu_labels_describe_actions_and_unknown_data() {
        assert_eq!(
            network_item_label_for(NetworkMenuState::Running, TrayLocale::ZhCn),
            "暂停本机网络"
        );
        assert_eq!(
            network_item_label_for(NetworkMenuState::Paused, TrayLocale::ZhCn),
            "恢复本机网络"
        );
        assert_eq!(
            network_item_label_for(NetworkMenuState::Running, TrayLocale::EnUs),
            "Pause local network"
        );
        assert_eq!(
            network_item_label_for(NetworkMenuState::Paused, TrayLocale::EnUs),
            "Resume local network"
        );
        assert_eq!(
            peers_item_label_for(&LinkSnapshot::default(), TrayLocale::ZhCn),
            "在线设备：未读取"
        );
        assert_eq!(
            peers_item_label_for(&LinkSnapshot::default(), TrayLocale::EnUs),
            "Online peers: N/A"
        );
        assert_eq!(
            peers_item_label_for(
                &LinkSnapshot {
                    stats_received: true,
                    peers_up: 0,
                    ..LinkSnapshot::default()
                },
                TrayLocale::ZhCn
            ),
            "在线设备：0 台"
        );
        assert_eq!(
            peers_item_label_for(
                &LinkSnapshot {
                    stats_received: true,
                    peers_up: 2,
                    ..LinkSnapshot::default()
                },
                TrayLocale::EnUs
            ),
            "Online peers: 2"
        );
        // 托盘只保留一个「退出」；停不停后端由当前所有者决定。
        assert_eq!(quit_item_label_for(TrayLocale::ZhCn), "退出");
        assert_eq!(quit_item_label_for(TrayLocale::EnUs), "Quit");
        assert_eq!(service_item_label_for(TrayLocale::ZhCn), "卸载后台服务");
        assert_eq!(
            service_item_label_for(TrayLocale::EnUs),
            "Uninstall background service"
        );
    }

    #[test]
    fn identity_and_approval_parsers_keep_real_values() {
        let identity =
            parse_identity(r#"{"networkName":"家庭网络","virtualIpv4":"100.64.0.12/24"}"#).unwrap();
        assert_eq!(identity.network_name.as_deref(), Some("家庭网络"));
        assert_eq!(identity.virtual_ip.as_deref(), Some("100.64.0.12"));
        assert_eq!(parse_identity("{}").unwrap(), TrayIdentity::default());
        assert_eq!(parse_pending_approvals(r#"{"pending":3}"#), Some(3));
        assert_eq!(parse_pending_approvals(r#"{"pending":0}"#), Some(0));
        assert_eq!(parse_pending_approvals("{}"), None);
        assert_eq!(parse_pending_approvals("not-json"), None);
    }

    #[test]
    fn identity_parser_marks_empty_or_invalid_ip_as_unavailable() {
        for (body, expected) in [
            (r#"{"networkName":" ","virtualIpv4":"/24"}"#, None),
            (r#"{"networkName":"n","virtualIpv4":"   "}"#, None),
            (
                r#"{"networkName":"n","virtualIpv4":"100.64.0.2/24"}"#,
                Some("100.64.0.2"),
            ),
            (r#"{"networkName":"n","virtualIpv4":42}"#, None),
        ] {
            assert_eq!(
                parse_identity(body).unwrap().virtual_ip.as_deref(),
                expected,
                "{body}"
            );
        }
    }

    #[test]
    fn paused_security_uses_the_same_readonly_target() {
        let dirs = |modes: &[(&str, &str)]| {
            modes
                .iter()
                .map(|(path, mode)| SandboxDir {
                    path: (*path).to_string(),
                    mode: (*mode).to_string(),
                })
                .collect::<Vec<_>>()
        };
        let baseline = SandboxConfig {
            allowed_dirs: dirs(&[("/a", "read-write"), ("/b", "read-only")]),
            blocked_commands: vec!["format".into()],
            ..Default::default()
        };
        let current = SandboxConfig {
            allowed_dirs: dirs(&[("/a", "read-only"), ("/b", "read-only")]),
            blocked_commands: baseline.blocked_commands.clone(),
            ..Default::default()
        };
        for level in [SecurityLevel::ReadOnly, SecurityLevel::Paused] {
            assert!(security_target(&current, Some(&baseline), level)
                .unwrap()
                .is_none());
        }
        assert_eq!(
            derive_security_level(&read_only_config(&baseline)),
            SecurityLevel::ReadOnly
        );
    }

    #[test]
    fn console_fragments_replace_old_anchor_without_duplication() {
        assert_eq!(
            with_fragment("http://127.0.0.1:19900/gui#logs", Some("network-join")),
            "http://127.0.0.1:19900/gui#network-join"
        );
        assert_eq!(
            with_fragment("http://127.0.0.1:19900/gui", None),
            "http://127.0.0.1:19900/gui"
        );
    }

    #[tokio::test]
    async fn identity_and_approval_reads_use_authenticated_api() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (path, body) in [
                (
                    "/api/v1/node/config",
                    r#"{"networkName":"n","virtualIpv4":"100.64.0.2/24"}"#,
                ),
                ("/api/v1/agent/approvals?limit=1", r#"{"pending":2}"#),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).await.unwrap();
                    request.push(byte[0]);
                }
                let head = String::from_utf8(request).unwrap();
                assert!(head.starts_with(&format!("GET {path} HTTP/1.0\r\n")));
                assert!(head.contains("\r\nAuthorization: Bearer test-token\r\n"));
                stream
                    .write_all(
                        format!(
                            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        assert_eq!(
            fetch_identity(&api, Some("test-token"))
                .await
                .virtual_ip
                .as_deref(),
            Some("100.64.0.2")
        );
        assert_eq!(
            fetch_pending_approvals(&api, Some("test-token")).await,
            Some(2)
        );
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }

    async fn mock_response(
        listener: &TcpListener,
        expected: Option<RuntimeAction>,
        code: u16,
        status: NodeRuntimeStatus,
    ) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        let head = String::from_utf8(request).unwrap();
        let method = if expected.is_some() { "POST" } else { "GET" };
        assert!(head.starts_with(&format!("{method} {NODE_RUNTIME_PATH} HTTP/1.0\r\n")));
        assert!(head.contains("\r\nAuthorization: Bearer test-token\r\n"));
        if let Some(action) = expected {
            assert!(head.contains("\r\nContent-Type: application/json\r\n"));
            let length: usize = head
                .lines()
                .find_map(|header| header.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            let request: NodeRuntimeRequest = serde_json::from_slice(&body).unwrap();
            assert_eq!(request.action, action);
            assert!(request.confirm);
        }
        let body = serde_json::to_string(&status).unwrap();
        let response = format!(
            "HTTP/1.0 {code} Mock\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn network_menu_stop_and_start_follow_daemon_confirmation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (action, initial, result) in [
                (
                    RuntimeAction::Stop,
                    NodeRuntimeStatus::running(true),
                    NodeRuntimeStatus::paused(true),
                ),
                (
                    RuntimeAction::Start,
                    NodeRuntimeStatus::paused(true),
                    NodeRuntimeStatus::running(true),
                ),
                (
                    RuntimeAction::Stop,
                    NodeRuntimeStatus::running(true),
                    NodeRuntimeStatus::running(true),
                ),
            ] {
                mock_response(&listener, None, 200, initial).await;
                mock_response(&listener, Some(action), 200, result).await;
            }
        });
        assert_eq!(
            query_network(&api, Some("test-token"), Some(RuntimeAction::Stop)).await,
            NetworkMenuState::Paused
        );
        assert_eq!(
            query_network(&api, Some("test-token"), Some(RuntimeAction::Start)).await,
            NetworkMenuState::Running
        );
        assert_eq!(
            query_network(&api, Some("test-token"), Some(RuntimeAction::Stop)).await,
            NetworkMenuState::Running
        );
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn network_menu_skips_stale_actions_and_rejects_http_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            mock_response(&listener, None, 200, NodeRuntimeStatus::restarting()).await;
            mock_response(&listener, None, 200, NodeRuntimeStatus::paused(true)).await;
            mock_response(&listener, None, 200, NodeRuntimeStatus::running(true)).await;
            mock_response(
                &listener,
                Some(RuntimeAction::Stop),
                503,
                NodeRuntimeStatus::paused(true),
            )
            .await;
        });
        for expected in [
            NetworkMenuState::Restarting,
            NetworkMenuState::Paused,
            NetworkMenuState::Unavailable,
        ] {
            assert_eq!(
                query_network(&api, Some("test-token"), Some(RuntimeAction::Stop)).await,
                expected
            );
        }
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            query_network(&api, Some("test-token"), None).await,
            NetworkMenuState::Unavailable
        );
    }

    #[test]
    fn network_menu_only_enables_actions_for_known_states() {
        assert_eq!(
            NetworkMenuState::Running.action(),
            Some(RuntimeAction::Stop)
        );
        assert_eq!(
            NetworkMenuState::Paused.action(),
            Some(RuntimeAction::Start)
        );
        for state in [
            NetworkMenuState::Checking,
            NetworkMenuState::Applying,
            NetworkMenuState::Restarting,
            NetworkMenuState::Unavailable,
        ] {
            assert_eq!(state.action(), None);
        }
        assert_ne!(
            NetworkMenuState::Restarting.label_for(TrayLocale::ZhCn),
            NetworkMenuState::Unavailable.label_for(TrayLocale::ZhCn)
        );
        assert_ne!(
            NetworkMenuState::Restarting.label_for(TrayLocale::EnUs),
            NetworkMenuState::Unavailable.label_for(TrayLocale::EnUs)
        );
        assert!(loopback_addr("http://localhost:19900/").is_some());
        assert!(loopback_addr("http://[::1]:19900").is_some());
        assert!(loopback_addr("https://127.0.0.1:19900").is_none());
        assert!(loopback_addr("http://192.0.2.1:19900").is_none());
        assert!(loopback_addr("http://127.0.0.1:0").is_none(), "端口 0 无效");
        assert!(loopback_addr("http://127.0.0.1:19900/extra").is_none());
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use tokio::net::TcpListener;

    fn dirs(modes: &[(&str, &str)]) -> Vec<SandboxDir> {
        modes
            .iter()
            .map(|(p, m)| SandboxDir {
                path: (*p).to_string(),
                mode: (*m).to_string(),
            })
            .collect()
    }

    #[test]
    fn derive_reads_backend_truth() {
        // 无可写目录（包括空清单）都不应显示为 Full。
        assert_eq!(
            derive_security_level(&SandboxConfig {
                allowed_dirs: dirs(&[("/a", "read-only"), ("/b", "read-only")]),
                blocked_commands: vec!["del".into()],
                ..Default::default()
            }),
            SecurityLevel::ReadOnly
        );
        assert_eq!(
            derive_security_level(&SandboxConfig {
                allowed_dirs: dirs(&[("/a", "read-only"), ("/b", "read-write")]),
                blocked_commands: vec![],
                ..Default::default()
            }),
            SecurityLevel::Full
        );
        assert_eq!(
            derive_security_level(&SandboxConfig::default()),
            SecurityLevel::ReadOnly
        );
    }

    #[test]
    fn menu_title_carries_confirmed_level() {
        // 菜单标题必须把**当前生效级别**写给用户看，而不是只改本地 Mutex。
        assert!(SecurityLevel::ReadOnly
            .menu_title()
            .contains("仅允许读取已授权目录"));
        assert!(SecurityLevel::Full
            .menu_title()
            .contains("允许读写已授权目录"));
        assert!(SecurityLevel::Paused
            .menu_title()
            .contains("熔断任务并转为只读"));
        assert_ne!(
            SecurityLevel::Full.menu_title(),
            SecurityLevel::ReadOnly.menu_title()
        );
        assert!(SecurityLevel::ReadOnly
            .menu_title_for(TrayLocale::EnUs)
            .contains("Read-only"));
        assert_eq!(TrayLocale::from_tag("zh-CN"), Some(TrayLocale::ZhCn));
        assert_eq!(TrayLocale::from_tag("zh_SG.UTF-8"), Some(TrayLocale::ZhCn));
        assert_eq!(TrayLocale::from_tag("en-US"), Some(TrayLocale::EnUs));
        assert_eq!(TrayLocale::from_tag("en_GB"), Some(TrayLocale::EnUs));
        assert_eq!(TrayLocale::from_tag("fr-FR"), None);
    }

    #[test]
    fn readonly_target_keeps_paths_and_blacklist() {
        let current = SandboxConfig {
            allowed_dirs: dirs(&[("/a", "read-write"), ("/b", "read-only")]),
            blocked_commands: vec!["format".into(), "del".into()],
            ..Default::default()
        };
        let baseline = current.clone();
        let target = security_target(&current, Some(&baseline), SecurityLevel::ReadOnly)
            .unwrap()
            .expect("存在可写目录时必须给出只读目标");
        assert_eq!(target.allowed_dirs.len(), 2);
        assert!(target.allowed_dirs.iter().all(|d| d.mode == "read-only"));
        assert_eq!(target.allowed_dirs[0].path, "/a");
        assert_eq!(target.blocked_commands, current.blocked_commands);
        // 已经是全只读 ⇒ 无需再写（幂等，不对后端发多余 PUT）。
        assert!(
            security_target(&target, Some(&baseline), SecurityLevel::ReadOnly)
                .unwrap()
                .is_none(),
            "已全只读时不应再产生写入目标"
        );
    }

    #[test]
    fn full_restores_baseline_instead_of_granting_everything() {
        // 回归（ISS-P1-13① 的越权分支）：「允许读写已授权目录」必须还原基线，
        // 而不是把所有目录改成 read-write 扩大攻击面。
        let baseline = SandboxConfig {
            allowed_dirs: dirs(&[("/a", "read-write"), ("/b", "read-only")]),
            blocked_commands: vec![],
            ..Default::default()
        };
        let current = SandboxConfig {
            allowed_dirs: dirs(&[("/a", "read-only"), ("/b", "read-only")]),
            blocked_commands: vec![],
            ..Default::default()
        };
        let target = security_target(&current, Some(&baseline), SecurityLevel::Full)
            .unwrap()
            .expect("基线与当前不同时应还原基线");
        assert!(same_sandbox(&target, &baseline));
        assert!(!target.allowed_dirs.iter().all(|d| d.mode == "read-write"));
        // 基线已是当前 ⇒ 无需写入。
        assert!(
            security_target(&baseline, Some(&baseline), SecurityLevel::Full)
                .unwrap()
                .is_none()
        );
        assert!(security_target(&current, None, SecurityLevel::Full).is_err());
        let mut edited = current;
        edited.allowed_dirs.remove(0);
        edited.blocked_commands.push("another rule".into());
        assert!(security_target(&edited, Some(&baseline), SecurityLevel::Full).is_err());
    }

    /// 模拟 mhopd 控制 API：按脚本逐项断言方法+路径+体，并回应对应 JSON。
    async fn serve_api(listener: &TcpListener, script: &[(&str, &str, u16, &str)]) -> Vec<String> {
        let mut seen = Vec::new();
        for (method, path, code, body) in script {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let head_text = String::from_utf8(head).unwrap();
            seen.push(head_text.clone());
            assert!(
                head_text.starts_with(&format!("{method} {path} HTTP/1.0\r\n")),
                "期望 {method} {path}，实际头部：{head_text}"
            );
            assert!(head_text.contains("\r\nAuthorization: Bearer test-token\r\n"));
            let request_body = if *method == "PUT" || *method == "POST" {
                let length: usize = head_text
                    .lines()
                    .find_map(|h| h.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut buf = vec![0; length];
                stream.read_exact(&mut buf).await.unwrap();
                String::from_utf8(buf).unwrap()
            } else {
                String::new()
            };
            if *method == "PUT" {
                seen.push(format!("PUT_BODY:{request_body}"));
            }
            let response = format!(
                "HTTP/1.0 {code} Mock\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
        seen
    }

    #[tokio::test]
    async fn security_switch_requires_real_write_and_readback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let cur =
            r#"{"allowedDirs":[{"path":"/a","mode":"read-write"}],"blockedCommands":["del"]}"#;
        let applied =
            r#"{"allowedDirs":[{"path":"/a","mode":"read-only"}],"blockedCommands":["del"]}"#;
        let server = tokio::spawn(async move {
            serve_api(
                &listener,
                &[
                    ("GET", "/api/v1/agent/sandbox", 200, cur),
                    ("PUT", "/api/v1/agent/sandbox", 200, applied),
                    ("GET", "/api/v1/agent/sandbox", 200, applied),
                ],
            )
            .await
        });
        let mut previous = None;
        let level = apply_security(
            &api,
            Some("test-token"),
            SecurityLevel::ReadOnly,
            &mut previous,
        )
        .await
        .expect("写入+回读一致时必须确认成功");
        assert_eq!(level, SecurityLevel::ReadOnly);
        assert_eq!(previous.unwrap().allowed_dirs[0].mode, "read-write");
        let seen = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        // 必须真的发了 PUT，且体里只有 read-only、黑名单保留。
        let put_body = seen
            .iter()
            .find_map(|s| s.strip_prefix("PUT_BODY:"))
            .expect("必须向后端发 PUT（不得只改本地 Mutex）");
        assert!(put_body.contains("read-only") && !put_body.contains("read-write"));
        assert!(put_body.contains("del"));
    }

    #[tokio::test]
    async fn paused_calls_fuse_before_sandbox_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let cur = r#"{"allowedDirs":[{"path":"/a","mode":"read-write"}],"blockedCommands":[]}"#;
        let applied = r#"{"allowedDirs":[{"path":"/a","mode":"read-only"}],"blockedCommands":[]}"#;
        let server = tokio::spawn(async move {
            serve_api(
                &listener,
                &[
                    ("GET", "/api/v1/agent/sandbox", 200, cur),
                    (
                        "POST",
                        "/api/v1/agent/fuse",
                        200,
                        r#"{"ok":true,"aborted":2}"#,
                    ),
                    ("PUT", "/api/v1/agent/sandbox", 200, applied),
                    ("GET", "/api/v1/agent/sandbox", 200, applied),
                ],
            )
            .await
        });
        let level = apply_security(&api, Some("test-token"), SecurityLevel::Paused, &mut None)
            .await
            .expect("熔断 + 只读均被后端接受");
        // 回读推导：Paused 不是后端持久态，确认后显示 ReadOnly（不伪造状态）。
        assert_eq!(level, SecurityLevel::ReadOnly);
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn security_switch_fails_closed() {
        // 1) 无 Token：不发任何请求，直接失败。
        assert!(apply_security(
            "http://127.0.0.1:1",
            None,
            SecurityLevel::ReadOnly,
            &mut None
        )
        .await
        .unwrap_err()
        .contains("Token"));
        // 2) 后端拒绝熔断：必须报错且不继续假装成功。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let cur = r#"{"allowedDirs":[{"path":"/a","mode":"read-write"}],"blockedCommands":[]}"#;
        let server = tokio::spawn(async move {
            serve_api(
                &listener,
                &[
                    ("GET", "/api/v1/agent/sandbox", 200, cur),
                    (
                        "POST",
                        "/api/v1/agent/fuse",
                        200,
                        r#"{"ok":false,"aborted":0}"#,
                    ),
                ],
            )
            .await
        });
        let err = apply_security(&api, Some("test-token"), SecurityLevel::Paused, &mut None)
            .await
            .expect_err("ok=false 的熔断必须视为失败");
        assert!(err.contains("熔断"), "{err}");
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        // 3) 回读不一致：同样失败，不把未生效的级别写进菜单。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            serve_api(
                &listener,
                &[
                    ("GET", "/api/v1/agent/sandbox", 200, cur),
                    (
                        "PUT",
                        "/api/v1/agent/sandbox",
                        200,
                        r#"{"allowedDirs":[{"path":"/a","mode":"read-only"}],"blockedCommands":[]}"#,
                    ),
                    (
                        "GET",
                        "/api/v1/agent/sandbox",
                        200,
                        r#"{"allowedDirs":[{"path":"/a","mode":"read-write"}],"blockedCommands":[]}"#,
                    ),
                ],
            )
            .await
        });
        let err = apply_security(&api, Some("test-token"), SecurityLevel::ReadOnly, &mut None)
            .await
            .expect_err("回读不一致必须失败");
        assert!(err.contains("回读"), "{err}");
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn full_switch_is_noop_when_backend_already_matches() {
        // 幂等：目标已满足时不得发 PUT（避免把托盘变成第二个写入入口干扰 WebUI）。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let cur = r#"{"allowedDirs":[{"path":"/a","mode":"read-write"}],"blockedCommands":[]}"#;
        let baseline = SandboxConfig {
            allowed_dirs: dirs(&[("/a", "read-write")]),
            blocked_commands: vec![],
            ..Default::default()
        };
        let server = tokio::spawn(async move {
            serve_api(&listener, &[("GET", "/api/v1/agent/sandbox", 200, cur)]).await
        });
        let level = apply_security(
            &api,
            Some("test-token"),
            SecurityLevel::Full,
            &mut Some(baseline),
        )
        .await
        .expect("基线==当前时无需写入，直接确认后返回 Full");
        assert_eq!(level, SecurityLevel::Full);
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[cfg(test)]
mod virtual_ip_tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_own_address_from_node_config_with_or_without_cidr() {
        // 节点配置里 virtual_ipv4 形如 "10.99.0.1/24"（CIDR），复制给用户的是裸地址。
        assert_eq!(
            parse_virtual_ip(r#"{"virtualIpv4":"10.99.0.1/24","networkName":"home"}"#).as_deref(),
            Some("10.99.0.1")
        );
        assert_eq!(
            parse_virtual_ip(r#"{"virtualIpv4":"10.99.0.7"}"#).as_deref(),
            Some("10.99.0.7")
        );
        assert_eq!(parse_virtual_ip(r#"{"virtualIpv4":null}"#), None);
        assert_eq!(parse_virtual_ip(r#"{"virtualIpv4":""}"#), None);
        assert_eq!(
            parse_virtual_ip(r#"{"virtualIpv4":"not-an-ip"}"#),
            None,
            "非法地址不得写进剪贴板"
        );
        assert_eq!(
            parse_virtual_ip(r#"{"virtualIpv4":"fd66::1/64"}"#),
            None,
            "v6 不冒充 v4"
        );
        assert_eq!(parse_virtual_ip("garbage"), None);
        assert_eq!(parse_virtual_ip("{}"), None);
    }

    #[tokio::test]
    async fn fetch_virtual_ip_hits_node_config_not_peers() {
        // 回归 ISS-P1-13②：旧实现读 `/api/v1/peers` 第一个对端的 IP（那是别人的地址）。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            assert!(
                head.starts_with("GET /api/v1/node/config HTTP/1.0\r\n"),
                "必须读本机配置，实际：{head}"
            );
            let body = r#"{"virtualIpv4":"10.99.0.9/24"}"#;
            let response = format!(
                "HTTP/1.0 200 Mock\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        assert_eq!(
            fetch_virtual_ip(&api, Some("test-token")).await.as_deref(),
            Some("10.99.0.9")
        );
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[cfg(test)]
mod startup_diagnosis_tests {
    use super::*;

    /// 缺少或损坏 Wintun 时，给出离线修复路径（仅 Windows 存在 wintun.dll 这一层）。
    #[cfg(windows)]
    #[test]
    fn wintun_failure_names_the_driver_and_next_step() {
        for log in [
            "Error: 无法创建 TUN 网卡: wintun.dll not found",
            "Error: wintun bootstrap: 未找到 wintun.dll",
            "Error: wintun bootstrap: wintun.dll SHA256 校验失败",
        ] {
            let (title, next) = classify_startup_failure(log);
            assert!(title.contains("wintun.dll"), "{title}");
            assert!(
                next.contains("离线安装程序") && next.contains("wintun.dll"),
                "{next}"
            );
        }
    }

    /// 端口占用：给出改端口或查占用进程的具体命令（按平台选命令）。
    #[test]
    fn port_in_use_points_at_the_port_and_netstat() {
        let (title, next) = classify_startup_failure("bind 0.0.0.0:40000: Os { code: 10048 }");
        assert!(title.contains("占用"), "{title}");
        let expected_hint = if cfg!(windows) {
            "netstat"
        } else if cfg!(target_os = "macos") {
            "lsof"
        } else {
            "ss -ltnp"
        };
        assert!(
            next.contains("40001") && next.contains(expected_hint),
            "{next}"
        );
    }

    /// 启动诊断只读日志尾部：大文件不能整份读进内存，且末尾内容要保留。
    #[test]
    fn read_file_tail_keeps_only_the_end_of_large_logs() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "mhop-desktop-tail-test-{}-{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut content = String::from("first-line-marker\n");
        content.push_str(&"filler old line\n".repeat(20_000));
        content.push_str("tail-marker: boom\n");
        std::fs::write(&path, content).unwrap();
        let tail = read_file_tail(&path, 1024);
        let _ = std::fs::remove_file(&path);
        assert!(tail.len() <= 1024, "尾部读取不得超过上限: {}", tail.len());
        assert!(tail.contains("tail-marker: boom"), "{tail}");
        assert!(!tail.contains("first-line-marker"), "不应把整份日志读进来");
        assert!(
            read_file_tail(std::path::Path::new("/definitely/missing/mhop.log"), 1024).is_empty()
        );
    }

    /// 未知错误：引用日志尾部，而不是只说“连接失败”。
    #[test]
    fn unknown_failure_falls_back_to_the_log_tail() {
        let log = "line-1\nline-2\nboom: something odd\n";
        let (title, _) = classify_startup_failure(log);
        assert!(title.contains("日志"), "{title}");
        let tail = last_lines(log, 2);
        assert!(tail.contains("line-2") && tail.contains("boom"), "{tail}");
        assert_eq!(last_lines("", 3), "（没有日志）");
    }

    /// 正常运行日志里出现 identity 字样时，不能误报成身份文件损坏。
    #[test]
    fn ordinary_log_words_do_not_claim_identity_corruption() {
        let normal = "2026-12-17 INFO mobihop_node::node: peer identity verified peer=abc\n2026-12-17 INFO 直连探测已验证";
        let (title, _) = classify_startup_failure(normal);
        assert!(!title.contains("身份文件"), "{title}");
    }

    #[test]
    fn recent_error_lines_keeps_only_tail() {
        let log = "old\nnew";
        assert_eq!(recent_error_lines(log, 3), "new");
        assert_eq!(recent_error_lines(log, 100), log);
    }
}

#[cfg(test)]
mod window_geometry_tests {
    use super::*;

    #[test]
    fn geometry_roundtrips_through_the_saved_json() {
        let saved = WindowGeometry {
            width: 520.0,
            height: 812.5,
            x: -1250,
            y: 40,
        };
        let text = serde_json::to_string(&saved).unwrap();
        let parsed = parse_window_geometry(&text).expect("正常尺寸必须能加载");
        assert_eq!(parsed.width, 520.0);
        assert_eq!(parsed.height, 812.5);
        assert_eq!(parsed.x, -1250);
        assert_eq!(parsed.y, 40);
    }

    #[test]
    fn degenerate_or_broken_geometry_falls_back_to_defaults() {
        // 0 宽 / 超高 / 非 JSON / 缺字段：都不该把窗口开成一条线或开到屏幕外。
        for text in [
            r#"{"width":0,"height":800,"x":0,"y":0}"#,
            r#"{"width":800,"height":0,"x":0,"y":0}"#,
            r#"{"width":20000,"height":800,"x":0,"y":0}"#,
            r#"{"width":520,"height":812}"#,
            "not json",
            "",
        ] {
            assert!(
                parse_window_geometry(text).is_none(),
                "应拒绝非法几何：{text}"
            );
        }
    }
}
