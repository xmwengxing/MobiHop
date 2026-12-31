//! Phase 6：插件中心与沙箱 UI 扩展。
//!
//! 安全边界：
//! - 插件 UI 以 `sandbox="allow-scripts"` iframe 渲染，**没有** `allow-same-origin`，
//!   因此不能读控制台的 cookie/localStorage/DOM，也不能拿控制面的 Bearer Token；
//! - iframe 的 HTML/静态资源使用 **短期、插件绑定、不可猜测的 session capability**
//!   从 `/api/v1/plugins/{id}/ui/{session}/...` 读取，不携带控制面 Token；
//! - 插件只能用 `postMessage` 发 JSON-RPC `host.call`，由控制台校验 `event.source`
//!   后转交本模块；服务端按插件 Registry 的 `granted` 权限逐 API 放行；
//! - 无权调用返回 JSON-RPC `-32003`，不返回任何节点/工具数据。
//!
//! 资源治理（已补齐）：浏览器保证不了 iframe 的 CPU/内存硬配额，也不保证
//! 独立渲染进程；这里把平台**能**强制的那部分做成硬上限：每个 session 的 Host API
//! 令牌桶（20 次/秒、突发 40）、请求体 64 KiB、结果 256 KiB、session 绝对寿命 4 小时、
//! 控制台侧消息节流与 `plugin.ping`/`plugin.pong` 无响应看门狗（连续 3 次不应答即拆掉
//! iframe）。文档 `插件 Host API 说明` §4.1 写明浏览器侧不可强制的边界。

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use mhop_plugin::{
    InstalledPlugin, Permissions, PluginError, PluginLifecycle, PluginState, PluginStore,
    RevokedPackage, Runtime, TrustedKey,
};

use crate::auth::generate_token;
use crate::server::{authorize, mime_of, ApiError, ApiState};

/// UI session 生命周期。短于控制面 Token，且只绑定一个插件。
pub const UI_SESSION_TTL: Duration = Duration::from_secs(10 * 60);

/// 单个控制面最多保留的 UI session 数（防止长期运行无限增长）。
const MAX_UI_SESSIONS: usize = 64;

/// 单个 UI session 的**绝对**寿命：续期只能延长到 `created + 本值`，到点必须重开。
///
/// 10 分钟的 TTL + 续期是为了长开的面板不白屏；绝对上限防止一个面板无限占用
/// 渲染进程与服务端会话槽。
pub const UI_SESSION_MAX_LIFETIME: Duration = Duration::from_secs(4 * 60 * 60);

/// Host API 令牌桶：每秒补充的令牌数与桶容量。
///
/// 只约束 `host.call` 的**次数**，不限制单次耗时（真正的 CPU 占用由下面的无响应
/// 看门狗处理）。20/s 对正常面板（刷新连接状态、读列表）足够，洪水请求会被拒。
const UI_RPC_RATE_PER_SEC: f64 = 20.0;
const UI_RPC_BURST: f64 = 40.0;

/// 单次 Host API 结果的序列化上限；超过返回 `-32005`，不把大对象塞进内存。
const MAX_UI_RPC_RESULT_BYTES: usize = 256 * 1024;

/// `network.node_discovery.list_peers` 单次最多返回的对端数。
const MAX_PEER_PAGE: usize = 200;

/// 单个 UI 静态资源上限。包总大小另有限制；这里避免异常文件占满内存。
const MAX_UI_ASSET_BYTES: u64 = 8 * 1024 * 1024;

/// UI RPC 请求体上限。
const MAX_UI_RPC_BYTES: usize = 64 * 1024;

/// 撤销收敛周期（安全边界，最长半分钟生效）。
const REVOCATION_SWEEP: Duration = Duration::from_secs(30);

/// 立即收敛一次撤销列表；失败只告警（下轮重试），不阻断控制面。
fn enforce_once(lifecycle: &PluginLifecycle) {
    match lifecycle.enforce_revocations() {
        Ok(report) if !report.revoked.is_empty() => {
            tracing::warn!(
                revoked = ?report.revoked,
                "已按撤销列表停用插件（可信公钥或包哈希被撤销）"
            );
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "插件撤销收敛失败（下次对账重试）"),
    }
}

/// 周期收敛撤销列表。
async fn revocation_sweep(lifecycle: PluginLifecycle) {
    let mut tick = tokio::time::interval(REVOCATION_SWEEP);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // 启动时已经同步收敛过一次
    loop {
        tick.tick().await;
        match lifecycle.enforce_revocations() {
            Ok(report) if !report.revoked.is_empty() => {
                tracing::warn!(revoked = ?report.revoked, "已按撤销列表停用插件");
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "插件撤销收敛失败（下轮重试）"),
        }
    }
}

/// 插件 UI 的 session（内存态、不可持久化）。
#[derive(Debug, Clone)]
pub struct UiSession {
    pub plugin_id: String,
    /// 最近一次续期后的到期时刻（滚动 TTL）。
    pub expires: Instant,
    /// 签发时刻；续期不能突破 [`UI_SESSION_MAX_LIFETIME`]。
    pub created: Instant,
    /// 该 session 的 Host API 调用预算。
    budget: CallBudget,
}

/// 令牌桶：限制单个插件 UI 每秒能发多少条 `host.call`。
///
/// 放在 session 上而不是全局：一个插件刷爆自己的预算不影响其他插件；过期或被
/// 关闭的 session 连桶一起消失。
#[derive(Debug, Clone)]
struct CallBudget {
    tokens: f64,
    refilled: Instant,
}

impl CallBudget {
    fn new(now: Instant) -> Self {
        Self {
            tokens: UI_RPC_BURST,
            refilled: now,
        }
    }

    /// 按经过的时间补充令牌（上限 = 桶容量）。
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.refilled);
        if elapsed.is_zero() {
            return;
        }
        self.tokens = (self.tokens + elapsed.as_secs_f64() * UI_RPC_RATE_PER_SEC).min(UI_RPC_BURST);
        self.refilled = now;
    }

    /// 尝试消耗一枚令牌；不改变 `refilled` 之外的状态时返回 `false` 表示超限。
    fn try_take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// `native.call` 执行错误（只含结构化错误码与可行动说明，不泄露内部路径或凭据）。
#[derive(Debug, Clone)]
pub struct NativeCallError {
    pub code: String,
    pub message: String,
}

impl NativeCallError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Native Companion 调用适配器：`mhop-rpc` 不直接依赖 `mhop-plugin-runtime`，
/// 由节点/桌面端注入真实实现，单测可替换为内存假实现。
pub trait NativeCallHandler: Send + Sync {
    /// 调用指定插件自己的 Native Companion 工具（按需启动，单实例串行）。
    fn call_native(
        &self,
        plugin_id: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<Value, NativeCallError>;

    /// 停用/卸载插件时立即停止其 Companion，避免孤儿进程。
    fn stop_plugin(&self, plugin_id: &str);

    /// 进程退出时停止全部 Companion。
    fn stop_all(&self);

    /// Companion 运行状态：`0=stopped`、`1=running`、`2=failed`（默认 stopped）。
    ///
    /// 只读查询，不启动进程；节点侧映射 `NativeCompanionManager::status`。
    fn companion_status(&self, _plugin_id: &str) -> u8 {
        0
    }

    /// 预启动 Companion 进程（开机加载通用插件用）：完成进程启动与工具握手，不调用业务工具。
    fn prestart_plugin(&self, _plugin_id: &str) -> Result<(), NativeCallError> {
        Err(NativeCallError::new(
            "unsupported",
            "prestart is not supported by this native handler",
        ))
    }
}

/// 插件运行时健康快照（Phase 2）。
///
/// `state` 取值：`running` / `stopped` / `failed` / `unsupported`。
/// `attached=false` 表示当前进程不承载该运行时类别（例如默认构建无 Wasm 宿主，
/// 或 declarative/external 由 `mcp-bridge` 承载）。
#[derive(Debug, Clone)]
pub struct RuntimeHealth {
    pub attached: bool,
    pub state: String,
    pub detail: Option<String>,
}

impl RuntimeHealth {
    pub fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            attached: false,
            state: "unsupported".into(),
            detail: Some(detail.into()),
        }
    }
}

/// 运行时健康提供者：`mhop-rpc` 不依赖 `mhop-plugin-runtime` / `mhop-plugin-host`，
/// 由节点注入真实实现（Native Companion 状态 + Wasm 宿主已加载实例）。
/// 未注入时列表按"未承载"如实标注，不伪造运行中。
pub trait PluginRuntimeHealth: Send + Sync {
    fn health(&self, plugin: &InstalledPlugin) -> RuntimeHealth;
}

/// 控制面的插件中心状态。
#[derive(Default)]
pub struct PluginUiState {
    lifecycle: OnceLock<PluginLifecycle>,
    sessions: Mutex<HashMap<String, UiSession>>,
    native_handler: OnceLock<Arc<dyn NativeCallHandler>>,
    /// Phase 1：安装包携带的内置插件目录（未携带时为空）。
    bundled: OnceLock<Arc<crate::plugin_catalog::BundledCatalog>>,
    /// Phase 2：运行时健康提供者（未注入时按"未承载"标注）。
    runtime_health: OnceLock<Arc<dyn PluginRuntimeHealth>>,
}

impl PluginUiState {
    /// 注入 Native Companion 调用后端（幂等）。
    pub fn attach_native_handler(&self, handler: Arc<dyn NativeCallHandler>) {
        let _ = self.native_handler.set(handler);
    }

    pub fn native_handler(&self) -> Option<Arc<dyn NativeCallHandler>> {
        self.native_handler.get().cloned()
    }

    /// 注入运行时健康提供者（幂等）。
    pub fn attach_runtime_health(&self, health: Arc<dyn PluginRuntimeHealth>) {
        let _ = self.runtime_health.set(health);
    }

    pub fn runtime_health(&self) -> Option<Arc<dyn PluginRuntimeHealth>> {
        self.runtime_health.get().cloned()
    }

    /// 注入内置插件目录（幂等；重复注入只保留第一次）。
    pub fn attach_bundled_catalog(&self, catalog: Arc<crate::plugin_catalog::BundledCatalog>) {
        let _ = self.bundled.set(catalog);
    }

    /// 已注入的内置插件目录；没有时返回 `None`。
    pub fn bundled_catalog(&self) -> Option<&Arc<crate::plugin_catalog::BundledCatalog>> {
        self.bundled.get()
    }

    /// 停用或卸载插件时停止其 Native Companion。
    pub fn stop_native(&self, plugin_id: &str) {
        if let Some(handler) = self.native_handler.get() {
            handler.stop_plugin(plugin_id);
        }
    }

    /// 异步路径停止 Native Companion，避免子进程回收阻塞 Tokio 工作线程。
    pub async fn stop_native_async(&self, plugin_id: &str) {
        if let Some(handler) = self.native_handler.get().cloned() {
            let id = plugin_id.to_string();
            let _ = tokio::task::spawn_blocking(move || {
                handler.stop_plugin(&id);
            })
            .await;
        }
    }

    /// 停止全部已启动的 Native Companion。
    pub fn stop_all_native(&self) {
        if let Some(handler) = self.native_handler.get() {
            handler.stop_all();
        }
    }
    /// 接入节点的 data_dir（实际读写 `<data_dir>/plugins`）。幂等。
    ///
    /// 启用/停用/装卸必须走 [`PluginLifecycle`]：它与 CLI 共用同一套注册表、
    /// 信任判定与审计，避免两条写路径产生分叉。
    ///
    /// 接入时顺带做一次**撤销收敛**（Phase B-3）：节点启动即可让被撤销可信公钥
    /// 或包哈希签名的插件转为 `revoked`，不必等下一次手动操作。收敛是幂等的，
    /// 无撤销记录时不写注册表；失败只告警，不影响控制面启动。
    pub fn attach(&self, data_dir: impl AsRef<Path>) {
        let dir = data_dir.as_ref().to_path_buf();
        let lifecycle = PluginLifecycle::new(&dir);
        enforce_once(&lifecycle);
        if self.lifecycle.set(lifecycle).is_err() {
            return;
        }
        // 撤销是安全边界：控制面存活期间每 [`REVOCATION_SWEEP`] 收敛一次，
        // 让「CLI 撤销可信公钥」在节点不重启的情况下也生效。没有 tokio 运行时
        // （纯同步测试 / 单次命令）时只保留启动时那一次收敛。
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let lifecycle = PluginLifecycle::new(dir);
            handle.spawn(async move { revocation_sweep(lifecycle).await });
        }
    }

    /// 生命周期层（写操作入口）；未接入 data_dir 时为 `None`。
    pub fn lifecycle(&self) -> Option<&PluginLifecycle> {
        self.lifecycle.get()
    }

    pub(crate) fn store(&self) -> Option<&PluginStore> {
        self.lifecycle.get().map(PluginLifecycle::store)
    }

    /// 消耗一次 UI session 的 Host API 预算。
    ///
    /// session 不存在或已过期时返回 `false`（此时 `session_plugin` 已先拒绝，
    /// 不会走到这里）；令牌不足同样返回 `false`，由调用方回 `-32005`。
    pub(crate) fn consume_call(&self, session: &str) -> bool {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        match sessions.get_mut(session) {
            Some(entry) if entry.expires > now => entry.budget.try_take(now),
            _ => false,
        }
    }
}

/// 插件中心列表项（不包含包路径、包哈希或任何控制面 Token）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub plugin_type: String,
    pub runtime: String,
    pub state: String,
    pub trust: String,
    /// `official` / `third-party` / `local`（来源，不是信任级别）。
    pub origin: String,
    pub has_config: bool,
    pub has_ui: bool,
    pub ui_title: Option<String>,
    /// Manifest `[ui] window`：`embedded`（缺省）/ `standalone` / `both`，决定「打开界面」是页内面板还是独立窗。
    pub window_mode: String,
    /// Manifest 是否声明支持「开机加载」（`boot_load = true`）；false 时卡片不显示该开关。
    pub boot_load_supported: bool,
    /// 用户级「开机加载」开关当前是否生效（缺省跟随 Manifest 声明：支持则默认开启）。
    pub boot_load_enabled: bool,
    pub requested_permissions: Vec<String>,
    pub granted_permissions: Vec<String>,
    /// 签名公钥指纹（minisign key id，16 位十六进制）；未签名时为 null。
    pub signature_key_id: Option<String>,
    /// Manifest `supported_os` 是否覆盖当前平台（空声明视为全平台）。
    pub platform_supported: bool,
    /// 包内入口文件是否存在（native/wasm 校验文件；declarative/external 恒 true）。
    pub entrypoint_present: bool,
    /// 当前进程是否承载该运行时类别。
    pub runtime_attached: bool,
    /// `running` / `stopped` / `failed` / `unsupported` / `unknown`。
    pub runtime_state: String,
    /// 运行状态的可行动说明（未承载原因、首次启动提示等）。
    pub runtime_detail: Option<String>,
    /// 安装时间（毫秒）。
    pub installed_at_ms: u64,
}

/// `GET /api/v1/plugins` 响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginListResponse {
    pub store_available: bool,
    pub plugins: Vec<PluginSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `POST /api/v1/plugins/{id}/ui-session` 响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginUiSessionResponse {
    pub session: String,
    pub url: String,
    pub expires_at_ms: u64,
}

/// UI RPC 外层：session capability + 原始 JSON-RPC 请求。
#[derive(Debug, Deserialize)]
pub struct PluginUiRpcEnvelope {
    pub session: String,
    pub request: Value,
}

impl PluginSummary {
    pub fn from_installed(plugin: &InstalledPlugin) -> Self {
        let manifest = &plugin.manifest;
        let ui = manifest.ui.as_ref();
        Self {
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            description: manifest.description.clone(),
            author: manifest.author.clone(),
            plugin_type: manifest.plugin_type.as_str().to_string(),
            runtime: manifest.runtime.as_str().to_string(),
            state: plugin.state.as_str().to_string(),
            trust: plugin.trust.as_str().to_string(),
            origin: plugin.origin.as_str().to_string(),
            has_config: manifest.config.is_some(),
            has_ui: ui.and_then(|u| u.index.as_deref()).is_some(),
            ui_title: ui.map(|u| {
                u.title
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| manifest.name.clone())
            }),
            window_mode: ui
                .map(|u| u.window.as_str().to_string())
                .unwrap_or_else(|| "embedded".to_string()),
            boot_load_supported: manifest.boot_load,
            boot_load_enabled: plugin.boot_load_enabled(),
            requested_permissions: manifest
                .permissions
                .requested_keys()
                .into_iter()
                .map(str::to_string)
                .collect(),
            granted_permissions: plugin
                .granted
                .requested_keys()
                .into_iter()
                .map(str::to_string)
                .collect(),
            signature_key_id: manifest
                .signature
                .as_ref()
                .and_then(|signature| signature.public_key.as_deref())
                .and_then(|encoded| mhop_plugin::parse_public_key(encoded).ok())
                .map(|record| mhop_plugin::key_id_hex(&record.key_id)),
            platform_supported: manifest.supported_os.is_empty()
                || manifest
                    .supported_os
                    .iter()
                    .any(|os| os == std::env::consts::OS),
            // 入口存在性与运行健康由 list_plugins 结合仓库/运行时提供者补全。
            entrypoint_present: true,
            runtime_attached: false,
            runtime_state: "unknown".into(),
            runtime_detail: None,
            installed_at_ms: plugin.installed_at_ms,
        }
    }
}

/// 插件中心列表。没有接入 PluginStore 时返回空列表 + 明确说明，而不是 500。
pub async fn list_plugins(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<PluginListResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let Some(store) = state.plugins.store() else {
        return Ok(Json(PluginListResponse {
            store_available: false,
            plugins: Vec::new(),
            note: Some("控制面未接入插件仓库（data_dir/plugins）".into()),
        }));
    };
    // 注册表读取、入口存在性检查与运行时健康查询都是同步 IO/锁操作，
    // 不能直接跑在异步执行线程上：插件列表被两个界面高频刷新，一旦在
    // 执行线程上等锁/等盘，就会把健康探测等其它请求一起拖慢甚至卡死。
    let store = store.clone();
    let plugins = tokio::task::spawn_blocking(move || {
        let installed = store.list().map_err(store_error)?;
        Ok::<Vec<PluginSummary>, ApiError>(
            installed
                .iter()
                .map(|(_, plugin)| enriched_summary(&state, &store, plugin))
                .collect(),
        )
    })
    .await
    .map_err(|_| ApiError::Internal("plugin list task panicked".into()))??;
    Ok(Json(PluginListResponse {
        store_available: true,
        plugins,
        note: None,
    }))
}

/// 列表项 + 运行健康补全（列表与详情共用，保证两处口径一致）。
pub(crate) fn enriched_summary(
    state: &ApiState,
    store: &PluginStore,
    plugin: &InstalledPlugin,
) -> PluginSummary {
    let mut summary = PluginSummary::from_installed(plugin);
    summary.entrypoint_present = entrypoint_present(store, plugin);
    let mut health = match state.plugins.runtime_health() {
        Some(provider) => provider.health(plugin),
        None => fallback_health(state, plugin),
    };
    // 平台不支持优先于运行时判定：装错平台时无论宿主是否承载都不能运行。
    if !summary.platform_supported {
        health = RuntimeHealth::unsupported(format!(
            "当前平台（{}）不在 supported_os={:?} 内",
            std::env::consts::OS,
            plugin.manifest.supported_os
        ));
    }
    summary.runtime_attached = health.attached;
    summary.runtime_state = health.state;
    summary.runtime_detail = health.detail;
    summary
}

/// 包内入口文件是否存在（native/wasm 校验文件；declarative/external 视为服务入口，恒 true）。
fn entrypoint_present(store: &PluginStore, plugin: &InstalledPlugin) -> bool {
    use mhop_plugin::Runtime;
    match plugin.manifest.runtime {
        Runtime::NativeCompanion | Runtime::WasmComponent => {
            let Some(entry) = plugin.manifest.entrypoint.as_deref() else {
                return false;
            };
            match store.installed_root(&plugin.manifest.id) {
                Ok(root) => root.join(entry).is_file(),
                Err(_) => false,
            }
        }
        _ => true,
    }
}

/// 未注入健康提供者时的兜底：native 用已挂载的调用后端查询状态；
/// wasm 在默认构建（无 plugin-wasm）下如实标"未承载"；declarative 由节点控制面直接提供；
/// external 由 mcp-bridge 承载。
fn fallback_health(state: &ApiState, plugin: &InstalledPlugin) -> RuntimeHealth {
    use mhop_plugin::{PluginState, Runtime};
    let enabled = plugin.state == PluginState::Enabled;
    match plugin.manifest.runtime {
        Runtime::NativeCompanion => match state.plugins.native_handler() {
            Some(handler) => {
                let (state_str, detail) = if !enabled {
                    ("stopped", None)
                } else {
                    match handler.companion_status(&plugin.manifest.id) {
                        1 => ("running", None),
                        2 => ("failed", Some("Companion 启动失败或已崩溃".to_string())),
                        _ => (
                            "stopped",
                            Some("已启用；首次打开界面会启动 Companion".to_string()),
                        ),
                    }
                };
                RuntimeHealth {
                    attached: true,
                    state: state_str.into(),
                    detail,
                }
            }
            None => RuntimeHealth::unsupported("当前进程未挂载 Native Companion 运行时"),
        },
        Runtime::WasmComponent => {
            RuntimeHealth::unsupported("当前构建未包含 Wasm 运行时（plugin-wasm）")
        }
        Runtime::Declarative => RuntimeHealth {
            attached: true,
            state: if enabled { "running" } else { "stopped" }.into(),
            detail: None,
        },
        Runtime::ExternalService => {
            RuntimeHealth::unsupported("由 mobihop mcp-bridge 承载，节点控制面不运行该运行时")
        }
    }
}

/// 信任链中的单把可信公钥（只读视图；不含信任库路径）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginTrustKeyView {
    pub key_id: String,
    pub public_key: String,
    pub name: String,
    pub added_at_ms: u64,
    pub revoked: bool,
    pub revoked_at_ms: u64,
}

impl From<&TrustedKey> for PluginTrustKeyView {
    fn from(key: &TrustedKey) -> Self {
        Self {
            key_id: key.key_id.clone(),
            public_key: key.public_key.clone(),
            name: key.name.clone(),
            added_at_ms: key.added_at_ms,
            revoked: key.revoked,
            revoked_at_ms: key.revoked_at_ms,
        }
    }
}

/// 信任链中的被点名坏包（只读视图）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRevokedPackageView {
    pub package_hash: String,
    pub reason: String,
    pub revoked_at_ms: u64,
}

impl From<&RevokedPackage> for PluginRevokedPackageView {
    fn from(entry: &RevokedPackage) -> Self {
        Self {
            package_hash: entry.package_hash.clone(),
            reason: entry.reason.clone(),
            revoked_at_ms: entry.revoked_at_ms,
        }
    }
}

/// `GET /api/v1/plugins/trust` 响应：本地信任链只读视图（P2-3）。
///
/// 三种状态语义严格区分，绝不互相伪装：
/// - 未接入 data_dir：`storeAvailable=false` + 空数组 + `note`；
/// - 空信任库：`storeAvailable=true` + 空数组；
/// - 信任库损坏 / 不可读：**503**，不返回本结构（伪装成空库会让界面误显示
///   “没有信任任何 key”，掩盖本机实际存在的信任锚）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginTrustResponse {
    pub store_available: bool,
    pub keys: Vec<PluginTrustKeyView>,
    pub revoked_packages: Vec<PluginRevokedPackageView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 信任链只读展示（P2-3）。
///
/// 安全边界：信任链的**写入口只在 CLI**（`mobihop plugin trust add|revoke|revoke-package`），
/// 控制 API 只提供这一个只读 GET，绝不新增信任写路由 —— 否则被 XSS 的前端可以自己
/// 给自己加可信公钥。响应不含本地路径与任何 Token；状态说明只给可行动文案。
pub async fn list_trust(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<PluginTrustResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let Some(lifecycle) = state.plugins.lifecycle() else {
        return Ok(Json(PluginTrustResponse {
            store_available: false,
            keys: Vec::new(),
            revoked_packages: Vec::new(),
            note: Some(
                "控制面未接入插件仓库（data_dir/plugins），信任链由 CLI 管理：mobihop plugin trust …"
                    .into(),
            ),
        }));
    };
    let registry = lifecycle.trust_store().load().map_err(|error| {
        // 信任库损坏或不可读必须显式失败（503），绝不伪装成空库。错误文本可能带
        // 本地路径（PluginError::Io），不透出到响应，只记日志。
        tracing::warn!(%error, "插件信任库读取失败，GET /api/v1/plugins/trust 返回 503");
        ApiError::Unavailable("插件信任库不可读或已损坏（trust store unavailable）".into())
    })?;
    Ok(Json(PluginTrustResponse {
        store_available: true,
        keys: registry
            .keys()
            .iter()
            .map(PluginTrustKeyView::from)
            .collect(),
        revoked_packages: registry
            .revoked_packages()
            .iter()
            .map(PluginRevokedPackageView::from)
            .collect(),
        note: None,
    }))
}

/// 为已启用且包含 UI 的插件签发短期 UI session。
///
/// UI session 不是控制面 Token：它只能读取该插件自己的静态资源，并作为 UI RPC
/// 的 capability 交给控制台转发；服务端仍会重新检查插件状态与授权。
pub async fn create_ui_session(
    State(state): State<std::sync::Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<PluginUiSessionResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let store = require_store(&state)?;
    let plugin = store
        .get(&id)
        .map_err(store_error)?
        .ok_or_else(|| ApiError::NotFound(format!("plugin {id} is not installed")))?;
    if plugin.state != PluginState::Enabled {
        return Err(ApiError::Forbidden(format!("plugin {id} is not enabled")));
    }
    let index = plugin
        .manifest
        .ui
        .as_ref()
        .and_then(|ui| ui.index.as_deref())
        .ok_or_else(|| ApiError::BadRequest(format!("plugin {id} has no UI extension")))?;
    let root = store.installed_root(&id).map_err(store_error)?;
    verify_installed_package(&plugin, &root)?;

    let token = generate_token();
    let now = Instant::now();
    let expires = now + UI_SESSION_TTL;
    let mut sessions = state
        .plugins
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    sessions.retain(|_, session| session.expires > now);
    if sessions.len() >= MAX_UI_SESSIONS {
        if let Some(oldest) = sessions
            .iter()
            .min_by_key(|(_, session)| session.expires)
            .map(|(token, _)| token.clone())
        {
            sessions.remove(&oldest);
        }
    }
    sessions.insert(
        token.clone(),
        UiSession {
            plugin_id: id.clone(),
            expires,
            created: now,
            budget: CallBudget::new(now),
        },
    );
    drop(sessions);

    let index = index.trim_start_matches("./");
    Ok(Json(PluginUiSessionResponse {
        session: token.clone(),
        url: format!("/api/v1/plugins/{id}/ui/{token}/{index}"),
        expires_at_ms: now_ms() + UI_SESSION_TTL.as_millis() as u64,
    }))
}

/// `POST /api/v1/plugins/{id}/ui-session/{session}/renew`：续期。
///
/// 插件 UI 的 session 只有 10 分钟；控制台在剩余寿命不足时调用本接口续期，
/// 避免长时间开着的插件面板突然白屏。续期同样要求插件仍处于启用状态且包未被替换。
pub async fn renew_ui_session(
    State(state): State<std::sync::Arc<ApiState>>,
    AxumPath((id, session)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Result<Json<PluginUiSessionResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let plugin = session_plugin(&state, &id, &session)?;
    let store = require_store(&state)?;
    let root = store.installed_root(&id).map_err(store_error)?;
    verify_installed_package(&plugin, &root)?;

    let now = Instant::now();
    let ttl_expires = now + UI_SESSION_TTL;
    let expired = ApiError::NotFound("UI session is invalid or expired".into());
    // 实际生效的过期时刻：接近绝对寿命上限时会早于 now+TTL，响应必须如实返回。
    let renewed_expires = {
        let mut sessions = state
            .plugins
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match sessions.get_mut(&session) {
            Some(entry) if entry.created + UI_SESSION_MAX_LIFETIME <= now => {
                // 绝对寿命到点：不允许再续期，必须重新打开面板（会重新校验插件状态）。
                sessions.remove(&session);
                return Err(ApiError::Forbidden(
                    "UI session has reached the maximum lifetime; reopen the panel".into(),
                ));
            }
            Some(entry) if entry.expires > now => {
                let next = next_ui_session_expiry(entry.created, ttl_expires);
                entry.expires = next;
                next
            }
            Some(_) => {
                sessions.remove(&session);
                return Err(expired);
            }
            None => return Err(expired),
        }
    };

    let index = plugin
        .manifest
        .ui
        .as_ref()
        .and_then(|ui| ui.index.as_deref())
        .unwrap_or("index.html")
        .trim_start_matches("./");
    Ok(Json(PluginUiSessionResponse {
        session: session.clone(),
        url: format!("/api/v1/plugins/{id}/ui/{session}/{index}"),
        expires_at_ms: now_ms()
            + renewed_expires
                .saturating_duration_since(Instant::now())
                .as_millis() as u64,
    }))
}

/// 续期后的过期时刻：`now + TTL` 但不超过 `created + UI_SESSION_MAX_LIFETIME`。
fn next_ui_session_expiry(created: Instant, ttl_expires: Instant) -> Instant {
    created
        .checked_add(UI_SESSION_MAX_LIFETIME)
        .map(|cap| cap.min(ttl_expires))
        .unwrap_or(ttl_expires)
}

/// `POST /api/v1/plugins/{id}/ui-session/{session}/close`：立即作废 UI session。
///
/// 控制台关闭面板时调用（best-effort），避免一个已经不需要的 iframe 继续占用
/// 服务端会话槽；也给了「强制结束」一个服务端入口（即使 iframe 已经无响应，
/// 只要控制台还在就能吊销它）。*不*修改插件状态，只清 capability。
pub async fn close_ui_session(
    State(state): State<std::sync::Arc<ApiState>>,
    AxumPath((id, session)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let closed = {
        let mut sessions = state
            .plugins
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match sessions.get(&session) {
            Some(entry) if entry.plugin_id == id => sessions.remove(&session).is_some(),
            _ => false,
        }
    };
    if !closed {
        return Err(ApiError::NotFound(
            "UI session is invalid or expired".into(),
        ));
    }
    Ok(Json(json!({ "closed": true, "pluginId": id })))
}
/// `GET /api/v1/plugins/{id}/ui/{session}`：入口 HTML。
pub async fn plugin_ui_index(
    State(state): State<std::sync::Arc<ApiState>>,
    AxumPath((id, session)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Response {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    serve_plugin_asset(&state, &id, &session, None, host)
}

/// `GET /api/v1/plugins/{id}/ui/{session}/{*path}`：插件 UI 静态资源。
///
/// 该路由**不读取 Bearer Token**；session capability 就是访问凭据，且只能读取
/// 该插件自己的包目录。路径会做组件白名单 + canonicalize 双重检查。
pub async fn plugin_ui_asset(
    State(state): State<std::sync::Arc<ApiState>>,
    AxumPath((id, session, path)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
) -> Response {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    serve_plugin_asset(&state, &id, &session, Some(&path), host)
}

/// UI 的 JSON-RPC 代理：控制台先鉴权，再携带 session 调用。
pub async fn plugin_ui_rpc(
    State(state): State<std::sync::Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Result<Json<Value>, ApiError> {
    authorize(&state, &headers, None)?;
    if body.len() > MAX_UI_RPC_BYTES {
        return Err(ApiError::BadRequest("UI RPC body is too large".into()));
    }
    let envelope: PluginUiRpcEnvelope = serde_json::from_str(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid UI RPC envelope: {e}")))?;
    let plugin = session_plugin(&state, &id, &envelope.session)?;

    let request = &envelope.request;
    // 每个 session 独立令牌桶：洪水请求在触达任何后端之前就被拒（-32005）。
    if !state.plugins.consume_call(&envelope.session) {
        let id_value = request.get("id").cloned().unwrap_or(Value::Null);
        return Ok(Json(rpc_error(
            id_value,
            -32005,
            "rate limit exceeded: 20 host calls per second (burst 40)",
        )));
    }
    let id_value = request.get("id").cloned().unwrap_or(Value::Null);
    if !valid_request_id(&id_value) {
        return Ok(Json(rpc_error(id_value, -32600, "invalid request id")));
    }
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Ok(Json(rpc_error(id_value, -32600, "jsonrpc must be 2.0")));
    }
    if request.get("method").and_then(Value::as_str) != Some("host.call") {
        return Ok(Json(rpc_error(
            id_value,
            -32601,
            "only host.call is supported",
        )));
    }
    let Some(params) = request.get("params").and_then(Value::as_object) else {
        return Ok(Json(rpc_error(
            id_value,
            -32602,
            "params must be an object",
        )));
    };
    let Some(api) = params.get("api").and_then(Value::as_str) else {
        return Ok(Json(rpc_error(id_value, -32602, "params.api is required")));
    };

    let Some(required) = required_permission(api) else {
        return Ok(Json(rpc_error(id_value, -32601, "unknown host API")));
    };
    if let Some(permission) = required {
        if !plugin.granted.allows(permission) {
            // 只返回权限名，不泄露任何节点 / 工具数据。
            return Ok(Json(rpc_error(
                id_value,
                -32003,
                &format!("permission denied: {permission}"),
            )));
        }
    }

    let result = match api {
        "plugin.self.get" => json!({
            "id": plugin.manifest.id,
            "name": plugin.manifest.name,
            "version": plugin.manifest.version,
            "state": plugin.state.as_str(),
            "requestedPermissions": plugin.manifest.permissions.requested_keys(),
            "grantedPermissions": plugin.granted.requested_keys(),
        }),
        "network.connection_status.get" => {
            let view = state.view.as_ref();
            // 控制 API 在「暂停」时仍在线；只有运行态为 running 才代表业务数据面
            // 已启用。未注入系统控制（测试 / 嵌入装配）时不能假定节点在运行。
            let runtime = state.runtime_status_snapshot();
            let node_running = runtime
                .as_ref()
                .is_some_and(|status| status.enabled && status.state == "running");
            let node_state = runtime
                .map(|status| status.state)
                .unwrap_or_else(|| "unknown".into());
            json!({
                "nodeId": view.node_id().to_string(),
                "networkName": view.network_name(),
                "nodeRunning": node_running,
                "nodeState": node_state,
                "natTypeDetected": view.nat_type_detected(),
                "natTypeDeclared": view.nat_type_declared(),
                "pathTier": view.path_tier(),
                "rttMs": view.avg_rtt_ms().await,
                "lossRate": view.avg_loss_rate().await,
            })
        }
        "plugin.manifest.get" => serde_json::to_value(&plugin.manifest).unwrap_or(Value::Null),
        "plugin.config.get" => {
            let Some(store) = state.plugins.store() else {
                return Ok(Json(rpc_error(
                    id_value,
                    -32603,
                    "plugin store is not attached",
                )));
            };
            match store.read_config(&plugin.manifest.id) {
                Ok(snapshot) => serde_json::to_value(snapshot).unwrap_or(Value::Null),
                Err(error) => {
                    return Ok(Json(rpc_error(id_value, -32603, &error.to_string())));
                }
            }
        }
        "plugin.config.set" => {
            // 插件只能写**自己**的配置（非敏感声明项）；store 按 Manifest schema
            // 整体校验（未知键/类型/范围错误整体拒绝），撤销状态在 store 层拒绝。
            let Some(store) = state.plugins.store() else {
                return Ok(Json(rpc_error(
                    id_value,
                    -32603,
                    "plugin store is not attached",
                )));
            };
            let Some(values) = params
                .get("args")
                .and_then(|args| args.get("values"))
                .and_then(Value::as_object)
            else {
                return Ok(Json(rpc_error(
                    id_value,
                    -32602,
                    "args.values is required and must be an object",
                )));
            };
            let values: std::collections::BTreeMap<String, Value> =
                values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            match store.write_config(&plugin.manifest.id, &values) {
                Ok(snapshot) => serde_json::to_value(snapshot).unwrap_or(Value::Null),
                Err(error) => {
                    return Ok(Json(rpc_error(id_value, -32603, &error.to_string())));
                }
            }
        }
        "device.identity.get_node_id" => json!({
            "nodeId": state.view.node_id().to_string(),
        }),
        "device.identity.get_alias" => json!({
            "alias": self_descriptor(&state).await.and_then(|d| d.alias),
        }),
        "device.identity.get_virtual_ip" => {
            // 地址只在业务数据面运行时才可用。节点暂停 / 未启动时描述符里仍可能
            // 保留配置值（默认 10.77.0.1），直接返回会让插件误报「本机虚拟 IP」。
            let runtime = state.runtime_status_snapshot();
            let active = runtime
                .as_ref()
                .is_some_and(|status| status.enabled && status.state == "running");
            let desc = if active {
                self_descriptor(&state).await
            } else {
                None
            };
            json!({
                "virtualIp": desc.and_then(|d| {
                    d.virtual_ipv4
                        .map(|a| a.to_string())
                        .or_else(|| d.virtual_ipv6.map(|a| a.to_string()))
                }),
                "active": active,
            })
        }
        "device.authorization.check" => {
            let permission = params
                .get("args")
                .and_then(Value::as_object)
                .and_then(|args| args.get("permission"))
                .and_then(Value::as_str);
            let Some(permission) = permission else {
                return Ok(Json(rpc_error(
                    id_value,
                    -32602,
                    "args.permission is required",
                )));
            };
            json!({
                "permission": permission,
                "known": Permissions::is_known_key(permission),
                "granted": plugin.granted.allows(permission),
            })
        }
        "network.node_discovery.list_peers" => {
            let peers = peer_views(&state, MAX_PEER_PAGE).await;
            json!({ "peers": peers, "truncated": peers.len() >= MAX_PEER_PAGE })
        }
        "network.node_discovery.get_peer" => {
            let peer_id = params
                .get("args")
                .and_then(Value::as_object)
                .and_then(|args| args.get("peerId"))
                .and_then(Value::as_str);
            let Some(peer_id) = peer_id else {
                return Ok(Json(rpc_error(id_value, -32602, "args.peerId is required")));
            };
            match peer_detail(&state, peer_id).await {
                Some(view) => view,
                None => return Ok(Json(rpc_error(id_value, -32004, "peer not found"))),
            }
        }
        "network.connection_status.get_peer" => {
            let peer_id = params
                .get("args")
                .and_then(Value::as_object)
                .and_then(|args| args.get("peerId"))
                .and_then(Value::as_str);
            let Some(peer_id) = peer_id else {
                return Ok(Json(rpc_error(id_value, -32602, "args.peerId is required")));
            };
            match peer_detail(&state, peer_id).await {
                Some(view) => view,
                None => return Ok(Json(rpc_error(id_value, -32004, "peer not found"))),
            }
        }
        "agent.discovery.list_agents" => {
            json!({ "agents": federated_agents(&state) })
        }
        "agent.discovery.get_tools" => {
            let agent_id = params
                .get("args")
                .and_then(Value::as_object)
                .and_then(|args| args.get("agentId"))
                .and_then(Value::as_str);
            let Some(agent_id) = agent_id else {
                return Ok(Json(rpc_error(
                    id_value,
                    -32602,
                    "args.agentId is required",
                )));
            };
            let tools: Vec<Value> = state
                .mcp_bridge
                .get()
                .map(|bridge| {
                    bridge
                        .federated_tools()
                        .into_iter()
                        .filter(|tool| tool.node_alias == agent_id)
                        .map(|tool| {
                            json!({
                                "name": tool.name,
                                "description": tool.description,
                                "permission": tool.permission.as_str(),
                                "nodeAlias": tool.node_alias,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            json!({ "agentId": agent_id, "tools": tools })
        }
        "agent.tools.list" => {
            let tools: Vec<Value> = state
                .mcp_bridge
                .get()
                .map(|bridge| {
                    bridge
                        .federated_tools()
                        .into_iter()
                        .map(|tool| {
                            json!({
                                "name": tool.name,
                                "description": tool.description,
                                "permission": tool.permission.as_str(),
                                "nodeAlias": tool.node_alias,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            json!({ "tools": tools })
        }
        "native.call" => {
            if plugin.manifest.runtime != Runtime::NativeCompanion {
                return Ok(Json(rpc_error(
                    id_value,
                    -32602,
                    "native.call is only available to native-companion plugins",
                )));
            }
            let call_args = params.get("args").and_then(Value::as_object);
            let Some(tool) = call_args
                .and_then(|a| a.get("tool"))
                .and_then(Value::as_str)
                .filter(|t| is_valid_native_tool_name(t))
            else {
                return Ok(Json(rpc_error(
                    id_value,
                    -32602,
                    "args.tool must be a valid ASCII tool name",
                )));
            };
            let tool = tool.to_string();
            let mut arguments = match call_args.and_then(|a| a.get("arguments")) {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return Ok(Json(rpc_error(
                        id_value,
                        -32602,
                        "args.arguments must be a JSON object",
                    )));
                }
            };
            // Phase 4：`relay-deploy` 非只读作业与计划执行必须由服务端签发的单次 `approvalId` 票据授权。
            // iframe 自己写 `confirm:true` 或伪造 `approvalId` 一律无效；票据验证通过即从转发参数中移除票据并盖章 confirm。
            if plugin.manifest.id == crate::relay_jobs::RELAY_PLUGIN_ID {
                if tool == "shutdown" {
                    return Ok(Json(rpc_error(
                        id_value,
                        -32602,
                        "shutdown is reserved for host lifecycle manager",
                    )));
                }
                if crate::relay_jobs::is_host_only_tool(&tool) {
                    return Ok(Json(rpc_error(
                        id_value,
                        -32003,
                        &format!("host_only_tool: {tool} 只能由宿主经 Bearer 端点调用"),
                    )));
                }
                let needs_ticket = match tool.as_str() {
                    "job_start" => {
                        let kind = arguments.get("kind").and_then(Value::as_str).unwrap_or("");
                        crate::relay_jobs::relay_job_requires_approval(kind)
                    }
                    "plan_execute" => true,
                    "cf_plan" | "plan_get" | "plan_discard" | "job_status" | "job_batch_status"
                    | "job_cancel" | "job_list" | "deployment_runs" => false,
                    _ => true,
                };
                if needs_ticket {
                    let presented = arguments
                        .get("approvalId")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("")
                        .to_string();
                    if presented.is_empty() {
                        return Ok(Json(rpc_error(
                            id_value,
                            -32006,
                            "approval_required: relay-deploy 非只读操作需要宿主原生确认后签发的 approvalId（iframe 自填 confirm 无效）",
                        )));
                    }
                    let mut stripped = arguments.clone();
                    if let Value::Object(m) = &mut stripped {
                        m.remove("approvalId");
                    }
                    if let Err(reason) = state.relay_approvals.consume(
                        &presented,
                        &plugin.manifest.id,
                        &tool,
                        &stripped,
                    ) {
                        return Ok(Json(rpc_error(
                            id_value,
                            -32003,
                            &format!("approval_invalid: {reason}"),
                        )));
                    }
                    if tool == "job_start" {
                        if let Some(Value::Object(p)) = stripped.get_mut("payload") {
                            p.insert("confirm".into(), Value::Bool(true));
                        }
                    }
                    arguments = stripped;
                }
            }
            let Some(handler) = state.plugins.native_handler() else {
                return Ok(Json(rpc_error(
                    id_value,
                    -32001,
                    "native companion runtime is not attached on this host",
                )));
            };
            let plugin_id = plugin.manifest.id.clone();
            let started = Instant::now();
            let tool_for_call = tool.clone();
            let pid_for_call = plugin_id.clone();
            let call_res = tokio::task::spawn_blocking(move || {
                handler.call_native(&pid_for_call, &tool_for_call, arguments)
            })
            .await;
            let elapsed_ms = started.elapsed().as_millis() as u64;
            match call_res {
                Ok(Ok(value)) => {
                    // 审计只记 plugin_id / tool / outcome / 耗时；绝不记 arguments 或 result（可能含 token/invite）。
                    //
                    // 工具级失败（Companion 返回 `ok:false`）**绝不能**记成 "ok"：
                    // 否则「开启本机被控失败」在审计里会显示成成功，正是「禁止伪造成功」要禁止的。
                    let tool_failed = value.get("ok").and_then(Value::as_bool) == Some(false);
                    if tool_failed {
                        let code = value.get("code").and_then(Value::as_str).unwrap_or("");
                        state.record_event(
                            crate::events::EventKind::Plugin,
                            crate::events::Severity::Warn,
                            format!(
                                "native.call {plugin_id}/{tool} failed in tool: {code} ({elapsed_ms}ms)"
                            ),
                            None,
                        );
                    } else {
                        state.record_event(
                            crate::events::EventKind::Plugin,
                            crate::events::Severity::Info,
                            format!("native.call {plugin_id}/{tool} ok ({elapsed_ms}ms)"),
                            None,
                        );
                    }
                    value
                }
                Ok(Err(err)) => {
                    state.record_event(
                        crate::events::EventKind::Plugin,
                        crate::events::Severity::Warn,
                        format!(
                            "native.call {plugin_id}/{tool} failed: {} ({elapsed_ms}ms)",
                            err.code
                        ),
                        None,
                    );
                    return Ok(Json(rpc_error(
                        id_value,
                        -32002,
                        &format!("{}: {}", err.code, err.message),
                    )));
                }
                Err(_) => {
                    return Ok(Json(rpc_error(
                        id_value,
                        -32603,
                        "native companion call task panicked",
                    )));
                }
            }
        }
        // Phase 3：受控配置写入动作**不能**由插件直接经服务端 RPC 执行——必须先由
        // 宿主 UI 弹原生二次确认框，再由宿主页调用 Core 唯一写路径
        // （`/api/v1/relay/deploy/apply` 或 `PUT /api/v1/node/config`）。
        // 这里明确拒绝，防止插件绕过宿主确认直接写节点配置（单写原则）。
        "relay.endpoint.apply" | "relay.edge_ip.apply" => {
            return Ok(Json(rpc_error(
                id_value,
                -32001,
                "relay.apply must be confirmed by the host UI and applied through the core config write path",
            )));
        }
        "relay.edge_config.get" => {
            // Phase 5：窄只读边缘摘要（需要 `network.read`）。只有 `custom` 模式回传自建 edgeUrl/固定 IP；
            // 官方 / off 模式绝不回传官方域名或 IP（即使底层快照字段意外残留也一律清零）。
            let snap = match state.config_store_handle() {
                Some(store) => tokio::task::spawn_blocking(move || store.read())
                    .await
                    .ok()
                    .and_then(Result::ok),
                None => None,
            };
            safe_edge_config_view(snap.as_ref())
        }
        other => {
            return Ok(Json(rpc_error(
                id_value,
                -32601,
                &format!("unknown host API: {other}"),
            )));
        }
    };
    // 结果大小上限：避免一次调用把超大对象塞进控制面内存 / 控制台。
    let encoded_len = serde_json::to_vec(&result).map(|v| v.len()).unwrap_or(0);
    if encoded_len > MAX_UI_RPC_RESULT_BYTES {
        return Ok(Json(rpc_error(
            id_value,
            -32005,
            "host API result exceeds the 256 KiB limit",
        )));
    }
    Ok(Json(rpc_ok(id_value, result)))
}

/// Phase 5：`relay.edge_config.get` 的非秘密安全视图（供插件概览与优选目标预填）。
pub(crate) fn safe_edge_config_view(snapshot: Option<&crate::config::NodeConfigSnapshot>) -> Value {
    let mode = snapshot
        .and_then(|s| s.edge_mode.as_deref())
        .unwrap_or("off");
    if mode == "custom" {
        if let Some(s) = snapshot {
            if let Some((target_domain, port)) = s
                .edge_url
                .as_deref()
                .and_then(crate::server::edge_target_host_port)
            {
                return json!({
                    "available": true,
                    "mode": "custom",
                    "isCustom": true,
                    "edgeUrl": s.edge_url,
                    "edgeConnectIp": s.edge_connect_ip,
                    "edgeConnectIpMode": s.edge_connect_ip_mode,
                    "targetDomain": target_domain,
                    "port": port,
                });
            }
        }
    }
    json!({
        "available": snapshot.is_some(),
        "mode": mode,
        "isCustom": false,
        "edgeUrl": null,
        "edgeConnectIp": null,
        "edgeConnectIpMode": null,
        "targetDomain": null,
        "port": null,
    })
}

/// 权限到 Host API 的映射；`None` 表示未知 API，`Some(None)` 表示无需权限。
fn required_permission(api: &str) -> Option<Option<&'static str>> {
    match api {
        "plugin.self.get"
        | "plugin.manifest.get"
        | "plugin.config.get"
        | "plugin.config.set"
        | "device.authorization.check" => Some(None),
        "network.connection_status.get"
        | "network.connection_status.get_peer"
        | "network.node_discovery.list_peers"
        | "network.node_discovery.get_peer"
        | "relay.edge_config.get" => Some(Some("network.read")),
        "device.identity.get_node_id"
        | "device.identity.get_alias"
        | "device.identity.get_virtual_ip" => Some(Some("device.read")),
        "agent.tools.list" | "agent.discovery.list_agents" | "agent.discovery.get_tools" => {
            Some(Some("agent.read"))
        }
        "native.call" => Some(Some("native.rpc")),
        // Phase 3：中继配置应用必须由宿主 UI 弹原生确认框后调用 Core 唯一写路径；
        // 服务端直接调用一律拒绝（见下方 match 分支），这里仅用于权限映射与测试。
        "relay.endpoint.apply" | "relay.edge_ip.apply" => Some(Some("relay.apply")),
        _ => None,
    }
}

fn is_valid_native_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

/// 本机在描述符里的条目（别名 / 虚拟 IP 的来源）；没有描述符时为 `None`。
async fn self_descriptor(state: &ApiState) -> Option<mobihop_routing::descriptor::NodeDescriptor> {
    let self_id = state.view.node_id();
    state
        .view
        .descriptors()
        .await
        .into_iter()
        .find(|desc| desc.node_id == self_id)
}

/// 插件 Host API 的单对端路径层级推导（与 `/api/v1/peers` 的 relayed_link 语义一致）。
fn derive_peer_path_tier(
    is_self: bool,
    online: bool,
    relayed_link: bool,
    next: Option<mobihop_proto::NodeId>,
    peer: mobihop_proto::NodeId,
    next_is_relay_node: bool,
) -> &'static str {
    if is_self {
        "direct"
    } else if !online {
        "unknown"
    } else {
        match next {
            Some(node) if node == peer && !relayed_link => "direct",
            Some(node) if node == peer => "relay",
            Some(_) if next_is_relay_node => "relay",
            Some(_) => "peer-relay",
            None => "unknown",
        }
    }
}

/// 单对端只读视图（插件 Host API 用，不含任何 Token / 包路径）。
async fn peer_view(state: &ApiState, desc: &mobihop_routing::descriptor::NodeDescriptor) -> Value {
    // 覆盖感知的下一跳：与数据面 `route_decision` 同源（Path Manager 覆盖优先）。
    let next = state.view.next_hop_effective(desc.node_id).await;
    let is_self = desc.node_id == state.view.node_id();
    let online = if is_self {
        true
    } else {
        state.view.is_peer_online(desc.node_id).await
    };
    // 边缘房间 / 盲中继 / 双入口回退腿在路由层同样表现为「下一跳即对端」，
    // 但真实链路是 `is_relayed()` 的中继腿，不能据此报 direct。
    let relayed_link = if is_self {
        false
    } else {
        state.view.is_relayed_link(desc.node_id).await
    };
    let path_tier = derive_peer_path_tier(
        is_self,
        online,
        relayed_link,
        next,
        desc.node_id,
        next.is_some_and(|node| state.view.is_relay_node(node)),
    );
    // 对端 NAT 画像来自对端描述符（随签名一起验证）；本机优先用 NodeView 的汇总。
    let nat_type = desc
        .nat_profile
        .as_ref()
        .filter(|profile| profile.is_known())
        .map(|profile| profile.mapping.clone())
        .or_else(|| {
            (desc.node_id == state.view.node_id())
                .then(|| state.view.nat_type())
                .flatten()
        });
    json!({
        "nodeId": desc.node_id.to_string(),
        "alias": desc.alias.clone(),
        "virtualIpv4": desc.virtual_ipv4.map(|addr| addr.to_string()),
        "virtualIpv6": desc.virtual_ipv6.map(|addr| addr.to_string()),
        "pathTier": path_tier,
        "nextHop": next.map(|node| node.to_string()),
        "isSelf": is_self,
        "isRelay": state.view.is_relay_node(desc.node_id),
        "online": online,
        "rttMs": state.view.measured_rtt(desc.node_id).await,
        "lossRate": state.view.measured_loss(desc.node_id).await,
        "natType": nat_type,
    })
}

/// 按 NodeId 查找单个对端；不存在返回 `None`（由调用方映射为 `-32004`）。
async fn peer_detail(state: &ApiState, peer_id: &str) -> Option<Value> {
    let desc = state
        .view
        .descriptors()
        .await
        .into_iter()
        .find(|desc| desc.node_id.to_string() == peer_id)?;
    Some(peer_view(state, &desc).await)
}

/// 最多 `limit` 条对端视图；按 NodeId 排序保证同一网络下输出稳定。
async fn peer_views(state: &ApiState, limit: usize) -> Vec<Value> {
    let mut descriptors = state.view.descriptors().await;
    descriptors.sort_by_key(|desc| desc.node_id);
    descriptors.truncate(limit);
    let mut views = Vec::with_capacity(descriptors.len());
    for desc in &descriptors {
        views.push(peer_view(state, desc).await);
    }
    views
}

/// RD21.22：启用远程桌面插件或节点就绪时，自动在后台激活被控端监听并同步组网互信列表，
/// 无需用户手动在被控端点击「打开界面」才启动服务。
pub(crate) fn spawn_remote_desktop_autostart(state: Arc<ApiState>) {
    tokio::spawn(async move {
        // 节点刚启动时虚拟 IP 可能晚几秒就绪，最多重试 6 次（间隔 2s）。
        for attempt in 0..6 {
            if ensure_remote_desktop_host_synced(&state, true).await {
                return;
            }
            if attempt < 5 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });
}

/// 后台自适应巡检：仅当 `com.mobihop.remote-desktop` 已启用、开机加载开关开启且节点运行中时，
/// 确保被控端已自动启动且新加入组网的对端 IP 自动同步到信任集；
/// 未就绪/刚切出会话/重启中按 3s 快速重试，稳定运行后按 15s 低开销巡检。
pub(crate) fn spawn_remote_desktop_watcher(state: Arc<ApiState>) {
    tokio::spawn(async move {
        // 启动后先等 2s 让节点虚拟 IP 与 peer 列表初步就绪
        tokio::time::sleep(Duration::from_secs(2)).await;
        loop {
            let synced = ensure_remote_desktop_host_synced(&state, false).await;
            let delay = if synced {
                Duration::from_secs(15)
            } else {
                Duration::from_secs(3)
            };
            tokio::time::sleep(delay).await;
        }
    });
}

/// 节点开机/启动时按 Manifest `boot_load` 声明与用户开关加载插件服务（未登录的系统服务会话同样执行）。
///
/// 仅处理已启用、已授予 `native.rpc`、`native-companion` 且「开机加载」生效的插件；
/// 远程桌面 / 文件传输调用各自的服务启动逻辑，其它插件通用预启动 Companion 进程。
pub(crate) fn spawn_plugin_boot_loader(state: Arc<ApiState>) {
    tokio::spawn(async move {
        // 节点刚启动时虚拟 IP 或显示服务可能较慢就绪，最多重试 15 次（间隔 2s，共 30s）。
        for attempt in 0..15 {
            let Some(lifecycle) = state.plugins.lifecycle() else {
                return;
            };
            let Ok(registered) = lifecycle.store().list() else {
                return;
            };
            let mut pending = false;
            for (plugin_id, installed) in registered {
                if installed.state != mhop_plugin::PluginState::Enabled
                    || installed.manifest.runtime != Runtime::NativeCompanion
                    || !installed.granted.allows("native.rpc")
                    || !installed.boot_load_enabled()
                {
                    continue;
                }
                if !boot_load_plugin_once(&state, &plugin_id).await {
                    pending = true;
                }
            }
            if !pending {
                return;
            }
            if attempt < 14 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });
}

/// 用户在插件卡片打开「开机加载」开关后立即尝试加载一次对应插件服务（不等下次开机）。
pub(crate) fn spawn_plugin_boot_load(state: Arc<ApiState>, plugin_id: String) {
    tokio::spawn(async move {
        for attempt in 0..6 {
            if boot_load_plugin_once(&state, &plugin_id).await {
                return;
            }
            if attempt < 5 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });
}

/// 单个插件的一次开机加载尝试。返回 `true` 表示无需重试（已加载/不适用/已完成）。
async fn boot_load_plugin_once(state: &ApiState, plugin_id: &str) -> bool {
    const RD_PLUGIN_ID: &str = "com.mobihop.remote-desktop";
    const FT_PLUGIN_ID: &str = "com.mobihop.file-transfer";
    let Some(lifecycle) = state.plugins.lifecycle() else {
        return true;
    };
    let Ok(Some(installed)) = lifecycle.store().get(plugin_id) else {
        return true;
    };
    if installed.state != mhop_plugin::PluginState::Enabled
        || installed.manifest.runtime != Runtime::NativeCompanion
        || !installed.granted.allows("native.rpc")
        || !installed.boot_load_enabled()
    {
        return true;
    }
    if plugin_id == RD_PLUGIN_ID {
        return ensure_remote_desktop_host_synced(state, false).await;
    }
    if plugin_id == FT_PLUGIN_ID {
        return start_file_transfer_once(state, true).await;
    }
    // 通用插件：预启动 Companion 进程（完成启动与工具握手即可，不调用业务工具）。
    let Some(handler) = state.plugins.native_handler() else {
        return true;
    };
    let runtime = state.runtime_status_snapshot();
    let active = runtime
        .as_ref()
        .is_some_and(|status| status.enabled && status.state == "running");
    if !active {
        return false;
    }
    let pid = plugin_id.to_string();
    match tokio::task::spawn_blocking(move || handler.prestart_plugin(&pid)).await {
        Ok(Ok(())) => {
            tracing::info!(plugin_id, "plugin companion prestarted on boot load");
            true
        }
        Ok(Err(err)) => {
            tracing::warn!(plugin_id, error = %err.message, "plugin companion boot prestart failed");
            false
        }
        Err(_) => false,
    }
}

pub(crate) async fn ensure_remote_desktop_host_synced(state: &ApiState, force_start: bool) -> bool {
    const RD_PLUGIN_ID: &str = "com.mobihop.remote-desktop";
    let Some(lifecycle) = state.plugins.lifecycle() else {
        return true;
    };
    let Some(handler) = state.plugins.native_handler() else {
        return true;
    };
    let installed = match lifecycle.store().get(RD_PLUGIN_ID) {
        Ok(Some(p)) => p,
        _ => return true,
    };
    if installed.state != mhop_plugin::PluginState::Enabled
        || installed.manifest.runtime != Runtime::NativeCompanion
        || !installed.granted.allows("native.rpc")
    {
        return true;
    }
    if !force_start && !installed.boot_load_enabled() {
        // 「开机加载」开关关闭：后台巡检不再自动拉起被控端服务（用户仍可在面板手动打开）。
        return true;
    }

    let runtime = state.runtime_status_snapshot();
    let active = runtime
        .as_ref()
        .is_some_and(|status| status.enabled && status.state == "running");
    if !active {
        return false;
    }
    let Some(self_desc) = self_descriptor(state).await else {
        return false;
    };
    let Some(local_vip) = self_desc
        .virtual_ipv4
        .map(|a| a.to_string())
        .or_else(|| self_desc.virtual_ipv6.map(|a| a.to_string()))
    else {
        return false;
    };

    // 收集组网内全部其它节点的虚拟 IP 作为互信直控名单
    let mut trusted_peers: Vec<String> = Vec::new();
    for desc in state.view.descriptors().await {
        if desc.node_id == self_desc.node_id || state.view.is_relay_node(desc.node_id) {
            continue;
        }
        if let Some(ip) = desc.virtual_ipv4 {
            trusted_peers.push(ip.to_string());
        }
        if let Some(ip) = desc.virtual_ipv6 {
            trusted_peers.push(ip.to_string());
        }
    }
    trusted_peers.sort();
    trusted_peers.dedup();

    // 读取插件有效配置（与 app.js derivedHostStartArgs 口径完全一致）
    let cfg = lifecycle
        .store()
        .read_config(RD_PLUGIN_ID)
        .ok()
        .map(|s| s.values)
        .unwrap_or_default();
    let listen_port = cfg
        .get("listen_port")
        .and_then(Value::as_u64)
        .filter(|&p| (1024..=65535).contains(&p))
        .unwrap_or(47900) as u16;
    let default_preset = cfg
        .get("default_preset")
        .and_then(Value::as_str)
        .unwrap_or("1080p60")
        .to_string();
    let restrict_direct = cfg
        .get("restrict_direct")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let auth_account = cfg
        .get("auth_account")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let auth_password = cfg
        .get("auth_password")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let prevent_sleep = cfg
        .get("prevent_sleep")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let allow_assist = cfg
        .get("allow_assist")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let allow_power = cfg
        .get("allow_power")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dsu_enabled = cfg
        .get("dsu_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dsu_port = cfg
        .get("dsu_port")
        .and_then(Value::as_u64)
        .filter(|&p| (1024..=65535).contains(&p))
        .unwrap_or(26760) as u16;

    // 1) 查询 companion 当前状态（首次调用会自动拉起 mobihop-rd-host.exe）
    let h1 = handler.clone();
    let status_res = tokio::task::spawn_blocking(move || {
        h1.call_native(RD_PLUGIN_ID, "desktop_status", json!({}))
    })
    .await;
    let Ok(Ok(status_val)) = status_res else {
        return false;
    };

    let host_running = status_val.get("host").is_some_and(|h| !h.is_null());
    if !host_running {
        if !force_start
            && status_val
                .get("hostStoppedManually")
                .and_then(Value::as_bool)
                == Some(true)
        {
            // 用户手动停止了被控：后台巡检尊重该决定，不自动拉起（显式启用/打开时 force_start 可再拉起）。
            return true;
        }
        if let Some(blocker) = status_val.get("hostStartBlocker").filter(|b| !b.is_null()) {
            // 服务会话（session 0）下采集不可用：丢弃该 companion 进程，返回 false 交给重试；
            // 用户登录交互会话后，巡检/开机加载会重新拉起 companion 并 relaunch 到桌面会话。
            if blocker.get("code").and_then(Value::as_str) == Some("not_interactive_session") {
                let h = handler.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    h.stop_plugin(RD_PLUGIN_ID);
                })
                .await;
                return false;
            }
            return true;
        }
        let bind_addr = if local_vip.contains(':') {
            format!("[{local_vip}]:{listen_port}")
        } else {
            format!("{local_vip}:{listen_port}")
        };
        let want_device_auth = restrict_direct && auth_account;
        let start_args = json!({
            "bindAddr": bind_addr,
            "advertiseIp": local_vip,
            "port": listen_port,
            "preset": default_preset,
            "transport": "quic",
            "persistent": true,
            "allowControl": if restrict_direct { auth_account || auth_password } else { true },
            "allowMeshTrust": !restrict_direct,
            "trustedPeerVips": if restrict_direct { Vec::<String>::new() } else { trusted_peers },
            "allowAssist": allow_assist,
            "allowDeviceAccountAuth": want_device_auth,
            "allowPowerActions": allow_power,
            "autoGeneratePassword": restrict_direct && auth_password,
            "preventSleep": prevent_sleep,
            "dsuEnabled": dsu_enabled,
            "dsuPort": dsu_port,
        });
        let h2 = handler.clone();
        match tokio::task::spawn_blocking(move || {
            h2.call_native(RD_PLUGIN_ID, "desktop_host_start", start_args)
        })
        .await
        {
            Ok(Ok(res)) if res.get("ok").and_then(Value::as_bool) == Some(true) => {
                tracing::info!(
                    plugin_id = RD_PLUGIN_ID,
                    "remote-desktop host auto-started on plugin enable"
                );
                true
            }
            Ok(Ok(res)) => {
                tracing::warn!(
                    plugin_id = RD_PLUGIN_ID,
                    response = %res,
                    "remote-desktop host auto-start returned non-ok"
                );
                false
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    plugin_id = RD_PLUGIN_ID,
                    error = ?e,
                    "remote-desktop host auto-start call failed"
                );
                false
            }
            Err(_) => false,
        }
    } else {
        // 已运行：与 app.js 同口径精确对账信任集/认证开关，只在确有差异且无入站会话时热更新，
        // 避免 8s/15s 两套口径（是否过滤离线、是否含双栈、restrictDirect 门控）互相覆盖。
        let cur_count = status_val
            .pointer("/host/trusted_peer_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let has_inbound = status_val
            .pointer("/host/inbound")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let want_mesh_trust = !restrict_direct;
        let want_trusted: Vec<String> = if restrict_direct {
            Vec::new()
        } else {
            trusted_peers.clone()
        };
        let cur_trusted: Option<Vec<String>> = status_val
            .pointer("/host/trusted_peer_vips")
            .and_then(Value::as_array)
            .map(|arr| {
                let mut v: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| {
                        s.trim()
                            .parse::<std::net::IpAddr>()
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|_| s.trim().to_ascii_lowercase())
                    })
                    .collect();
                v.sort();
                v.dedup();
                v
            });
        let trusted_matches = match &cur_trusted {
            Some(list) => *list == want_trusted,
            None => cur_count == want_trusted.len(),
        };
        let cur_mesh_trust = status_val
            .pointer("/host/allow_mesh_trust")
            .and_then(Value::as_bool)
            .unwrap_or(want_mesh_trust);
        let want_device_auth = restrict_direct && auth_account;
        let cur_device_auth = status_val
            .pointer("/host/allow_device_account_auth")
            .and_then(Value::as_bool)
            .unwrap_or(want_device_auth);
        let cur_password = status_val
            .pointer("/host/direct_mode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let want_password = restrict_direct && auth_password;
        let mut upd_args = json!({});
        let cur_assist = status_val
            .pointer("/host/allow_assist")
            .and_then(Value::as_bool);
        let cur_power = status_val
            .pointer("/host/allow_power_actions")
            .and_then(Value::as_bool);
        if !has_inbound
            && (!trusted_matches
                || cur_mesh_trust != want_mesh_trust
                || cur_device_auth != want_device_auth
                || cur_password != want_password
                || cur_assist != Some(allow_assist)
                || cur_power != Some(allow_power))
        {
            upd_args["trustedPeerVips"] = json!(if restrict_direct {
                Vec::<String>::new()
            } else {
                trusted_peers
            });
            upd_args["allowMeshTrust"] = json!(want_mesh_trust);
            upd_args["allowDeviceAccountAuth"] = json!(want_device_auth);
            upd_args["authPassword"] = json!(want_password);
            upd_args["allowAssist"] = json!(allow_assist);
            upd_args["allowPowerActions"] = json!(allow_power);
        }
        // 以下两项允许活跃会话期间热更新（面板保存设置后的行为与此一致）。
        let cur_prevent_sleep = status_val
            .pointer("/host/prevent_sleep")
            .and_then(Value::as_bool);
        if cur_prevent_sleep != Some(prevent_sleep) {
            upd_args["preventSleep"] = json!(prevent_sleep);
        }
        let want_preset = parse_preset_dims(&default_preset);
        let cur_preset = status_val.pointer("/host/stream").and_then(|s| {
            Some((
                s.get("max_width")?.as_u64()? as u32,
                s.get("max_height")?.as_u64()? as u32,
                s.get("fps")?.as_u64()? as u32,
            ))
        });
        if let (Some(want), Some(cur)) = (want_preset, cur_preset) {
            if want != cur {
                upd_args["preset"] = json!(default_preset);
            }
        }
        if upd_args.as_object().is_some_and(|o| !o.is_empty()) {
            let h2 = handler.clone();
            let _ = tokio::task::spawn_blocking(move || {
                h2.call_native(RD_PLUGIN_ID, "desktop_host_settings_update", upd_args)
            })
            .await;
        }
        true
    }
}

/// 解析 `720p60` / `2k60` / `4k30` 形式的预设为编码目标尺寸与帧率，用于判断是否需要热更新。
fn parse_preset_dims(name: &str) -> Option<(u32, u32, u32)> {
    let lower = name.to_ascii_lowercase();
    let (height_part, fps_part) = if let Some(rest) = lower.strip_prefix("2k") {
        ("2k", rest)
    } else if let Some(rest) = lower.strip_prefix("4k") {
        ("4k", rest)
    } else {
        lower.split_once('p')?
    };
    let height = match height_part {
        "2k" => 1440,
        "4k" => 2160,
        other => other.parse::<u32>().ok()?,
    };
    let fps = fps_part.parse::<u32>().ok()?;
    let width = ((height as f64) * 16.0 / 9.0).round() as u32;
    Some((width & !1, height, fps))
}

/// 文件传输插件：启用时立即拉起 Companion 与后台接收 daemon，不等用户打开界面。
pub(crate) fn spawn_file_transfer_autostart(state: Arc<ApiState>) {
    tokio::spawn(async move {
        // 节点刚启动/刚切换网络时虚拟 IP 可能晚几秒就绪，最多重试 6 次（间隔 2s）。
        for attempt in 0..6 {
            if start_file_transfer_once(&state, false).await {
                return;
            }
            if attempt < 5 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });
}

/// 后台周期巡检（15s）：仅当文件传输插件已启用、节点运行中且 Companion 尚未拉起时
/// 启动一次服务。Companion 已在运行时不重复启动，避免用户在面板里手动停止后台服务后
/// 又被自动拉起；插件未装/已停用时零开销跳过。
pub(crate) fn spawn_file_transfer_watcher(state: Arc<ApiState>) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            let _ = start_file_transfer_once(&state, true).await;
        }
    });
}

pub(crate) async fn start_file_transfer_once(state: &ApiState, only_when_stopped: bool) -> bool {
    const FT_PLUGIN_ID: &str = "com.mobihop.file-transfer";
    let Some(lifecycle) = state.plugins.lifecycle() else {
        return true;
    };
    let Some(handler) = state.plugins.native_handler() else {
        return true;
    };
    let installed = match lifecycle.store().get(FT_PLUGIN_ID) {
        Ok(Some(p)) => p,
        _ => return true,
    };
    if installed.state != mhop_plugin::PluginState::Enabled
        || installed.manifest.runtime != Runtime::NativeCompanion
        || !installed.granted.allows("native.rpc")
    {
        return true;
    }
    if only_when_stopped && !installed.boot_load_enabled() {
        // 「开机加载」开关关闭：后台巡检/开机加载不再自动拉起服务（仍可手动打开面板使用）。
        return true;
    }
    if only_when_stopped && handler.companion_status(FT_PLUGIN_ID) != 0 {
        // 运行中（1）或已失败待人工处理（2）都不在这里反复拉起。
        return true;
    }

    let runtime = state.runtime_status_snapshot();
    let active = runtime
        .as_ref()
        .is_some_and(|status| status.enabled && status.state == "running");
    if !active {
        return false;
    }
    let Some(self_desc) = self_descriptor(state).await else {
        return false;
    };
    let Some(local_vip) = self_desc
        .virtual_ipv4
        .map(|a| a.to_string())
        .or_else(|| self_desc.virtual_ipv6.map(|a| a.to_string()))
    else {
        return false;
    };
    let self_id = self_desc.node_id.to_string();
    let mut peers = Vec::new();
    for view in peer_views(state, MAX_PEER_PAGE).await {
        if view.get("isSelf").and_then(Value::as_bool) == Some(true)
            || view.get("online").and_then(Value::as_bool) == Some(false)
        {
            continue;
        }
        let Some(node_id) = view.get("nodeId").and_then(Value::as_str) else {
            continue;
        };
        if node_id == self_id {
            continue;
        }
        let Some(vip) = view
            .get("virtualIpv4")
            .and_then(Value::as_str)
            .or_else(|| view.get("virtualIpv6").and_then(Value::as_str))
        else {
            continue;
        };
        peers.push(json!({
            "nodeId": node_id,
            "alias": view.get("alias").and_then(Value::as_str),
            "virtualIp": vip,
        }));
    }

    let args = json!({
        "selfIp": local_vip,
        "peers": peers,
        "background": true,
        "openBrowser": false,
    });
    let h = handler.clone();
    match tokio::task::spawn_blocking(move || h.call_native(FT_PLUGIN_ID, "open_ui", args)).await {
        Ok(Ok(res))
            if res.get("ok").and_then(Value::as_bool) == Some(true)
                || res.get("starting").and_then(Value::as_bool) == Some(true) =>
        {
            tracing::info!(
                plugin_id = FT_PLUGIN_ID,
                "file-transfer service auto-started on plugin enable"
            );
            true
        }
        Ok(Ok(res)) => {
            tracing::warn!(
                plugin_id = FT_PLUGIN_ID,
                response = %res,
                "file-transfer service auto-start returned non-ok"
            );
            false
        }
        Ok(Err(e)) => {
            tracing::warn!(
                plugin_id = FT_PLUGIN_ID,
                error = ?e,
                "file-transfer service auto-start call failed"
            );
            false
        }
        Err(_) => false,
    }
}

/// 联邦 Agent 视图：按工具来源 `node_alias` 聚合（无桥接器时为空，不伪造）。
fn federated_agents(state: &ApiState) -> Vec<Value> {
    use std::collections::BTreeMap;
    let Some(bridge) = state.mcp_bridge.get() else {
        return Vec::new();
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for tool in bridge.federated_tools() {
        *counts.entry(tool.node_alias).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|(alias, count)| json!({ "id": alias, "toolCount": count }))
        .collect()
}

/// 生成插件 UI 静态资源的 Content-Security-Policy。
///
/// 在 WebKit（Linux WebKitGTK / macOS WKWebView）下，`sandbox allow-scripts` 会让
/// 文档变为 opaque origin（`null`），`'self'` 会按 opaque origin 匹配而被拒绝加载
/// 同路径下的 `./app.js` 等资源。因此当 `Host` 与路径参数通过严格白名单校验时，
/// 额外显式放行当前插件当前 session 自身的 URL 前缀，既兼容 WebKit 又保持跨插件/
/// 跨站严格隔离。
fn plugin_asset_csp(host: Option<&str>, id: &str, session: &str) -> String {
    let valid_host = host.filter(|h| {
        !h.is_empty()
            && h.len() <= 128
            && h.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'[' | b']' | b'-')
            })
    });
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let asset_src = match (valid_host, valid_seg(id), valid_seg(session)) {
        (Some(h), true, true) => format!(
            "'self' http://{h}/api/v1/plugins/{id}/ui/{session}/ https://{h}/api/v1/plugins/{id}/ui/{session}/"
        ),
        _ => "'self'".to_string(),
    };
    format!(
        "sandbox allow-scripts; \
         default-src {asset_src}; script-src {asset_src}; style-src {asset_src} 'unsafe-inline'; \
         img-src {asset_src} data:; connect-src 'none'; \
         frame-src http://127.0.0.1:* http://localhost:*; \
         frame-ancestors 'self' http://localhost:* http://127.0.0.1:* \
         https://localhost:* https://127.0.0.1:*; \
         base-uri 'none'; form-action 'none'; object-src 'none'"
    )
}

fn serve_plugin_asset(
    state: &ApiState,
    id: &str,
    session: &str,
    path: Option<&str>,
    host: Option<&str>,
) -> Response {
    let plugin = match session_plugin(state, id, session) {
        Ok(plugin) => plugin,
        Err(error) => return error.into_response(),
    };
    let Some(store) = state.plugins.store() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "plugin store unavailable").into_response();
    };
    let root = match store.installed_root(id) {
        Ok(root) => root,
        Err(error) => return store_error(error).into_response(),
    };
    // session 有效期内包被替换时，不允许继续提供旧 UI 的静态资源。
    if let Err(error) = verify_installed_package(&plugin, &root) {
        return error.into_response();
    }
    let relative = match path {
        Some(path) => path,
        None => plugin
            .manifest
            .ui
            .as_ref()
            .and_then(|ui| ui.index.as_deref())
            .unwrap_or("index.html"),
    };
    let Some(file) = safe_file(&root, relative) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let metadata = match std::fs::metadata(&file) {
        Ok(metadata) => metadata,
        Err(_) => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };
    if !metadata.is_file() || metadata.len() > MAX_UI_ASSET_BYTES {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };
    let mime = mime_of(relative);
    let mut response = ([(header::CONTENT_TYPE, mime)], bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // `frame-src` 只放行本机回环：远程桌面插件要把它自己的 Viewer 页面（127.0.0.1:<随机端口>）
    // 作为桌面墙的缩略格子嵌进来；公网页面与任意第三方来源仍然不能被插件 UI 内嵌。
    // 控制台页面本身在 server.rs 里带 `frame-ancestors 'none'`，因此这里放行不会把控制台
    // 变成可被插件点击劫持的目标。
    //
    // 不再发 `X-Frame-Options: SAMEORIGIN`：它无法表达「同源 + 本机开发控制台」的
    // 白名单，浏览器会把它和 CSP 叠加执行，Vite 开发态（控制台在 5173、插件资源在
    // 控制面端口）以及桌面壳打开的非同源页面都会被直接拒绝。防内嵌交给下面的
    // `frame-ancestors`：只允许同源与回环地址，公网页面仍然不能嵌入插件 UI。
    let csp = plugin_asset_csp(host, id, session);
    let csp_value = HeaderValue::from_str(&csp).unwrap_or_else(|_| {
        HeaderValue::from_static(
            "sandbox allow-scripts; \
             default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; connect-src 'none'; \
             frame-src http://127.0.0.1:* http://localhost:*; \
             frame-ancestors 'self' http://localhost:* http://127.0.0.1:* \
             https://localhost:* https://127.0.0.1:*; \
             base-uri 'none'; form-action 'none'; object-src 'none'",
        )
    });
    headers.insert(header::CONTENT_SECURITY_POLICY, csp_value);
    response
}

fn session_plugin(state: &ApiState, id: &str, token: &str) -> Result<InstalledPlugin, ApiError> {
    let now = Instant::now();
    let plugin_id = {
        let mut sessions = state
            .plugins
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match sessions.get(token) {
            Some(session) if session.expires > now => session.plugin_id.clone(),
            Some(_) => {
                sessions.remove(token);
                return Err(ApiError::NotFound(
                    "UI session is invalid or expired".into(),
                ));
            }
            None => {
                return Err(ApiError::NotFound(
                    "UI session is invalid or expired".into(),
                ))
            }
        }
    };
    if plugin_id != id {
        return Err(ApiError::NotFound(
            "UI session is invalid or expired".into(),
        ));
    }
    let store = require_store(state)?;
    let plugin = store
        .get(id)
        .map_err(store_error)?
        .ok_or_else(|| ApiError::NotFound(format!("plugin {id} is not installed")))?;
    if plugin.state != PluginState::Enabled {
        return Err(ApiError::Forbidden(format!("plugin {id} is not enabled")));
    }
    Ok(plugin)
}

fn require_store(state: &ApiState) -> Result<&PluginStore, ApiError> {
    state
        .plugins
        .store()
        .ok_or_else(|| ApiError::Unavailable("plugin store is not attached".into()))
}

fn verify_installed_package(plugin: &InstalledPlugin, root: &Path) -> Result<(), ApiError> {
    if plugin.package_hash.is_empty() {
        return Err(ApiError::Forbidden(format!(
            "plugin {} has no package hash",
            plugin.manifest.id
        )));
    }
    let actual = mhop_plugin::package_hash(root).map_err(store_error)?;
    if !actual.eq_ignore_ascii_case(&plugin.package_hash) {
        return Err(ApiError::Forbidden(format!(
            "plugin {} package integrity check failed",
            plugin.manifest.id
        )));
    }
    mhop_plugin::verify_manifest_hash(&plugin.manifest, &actual).map_err(store_error)?;
    Ok(())
}

fn safe_file(root: &Path, relative: &str) -> Option<PathBuf> {
    if relative.is_empty() || relative.contains('\\') || relative.contains('\0') {
        return None;
    }
    let rel = Path::new(relative);
    if rel.is_absolute()
        || rel
            .components()
            .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    let canonical_root = std::fs::canonicalize(root).ok()?;
    let canonical_file = std::fs::canonicalize(canonical_root.join(rel)).ok()?;
    if canonical_file.starts_with(&canonical_root) && canonical_file.is_file() {
        Some(canonical_file)
    } else {
        None
    }
}

fn store_error(error: PluginError) -> ApiError {
    match error {
        PluginError::NotFound(_) => ApiError::NotFound(error.to_string()),
        PluginError::UnsafePath(_)
        | PluginError::IntegrityMismatch(_)
        | PluginError::SignatureRejected(_) => ApiError::Forbidden(error.to_string()),
        _ => ApiError::Internal(error.to_string()),
    }
}

fn valid_request_id(value: &Value) -> bool {
    value.is_string() || value.is_number()
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_map_is_fail_closed() {
        assert_eq!(required_permission("plugin.self.get"), Some(None));
        assert_eq!(
            required_permission("network.connection_status.get"),
            Some(Some("network.read"))
        );
        assert_eq!(required_permission("plugin.manifest.get"), Some(None));
        assert_eq!(required_permission("plugin.config.get"), Some(None));
        assert_eq!(required_permission("plugin.config.set"), Some(None));
        assert_eq!(
            required_permission("device.authorization.check"),
            Some(None)
        );
        assert_eq!(
            required_permission("device.identity.get_node_id"),
            Some(Some("device.read"))
        );
        assert_eq!(
            required_permission("network.node_discovery.list_peers"),
            Some(Some("network.read"))
        );
        assert_eq!(
            required_permission("network.connection_status.get_peer"),
            Some(Some("network.read"))
        );
        assert_eq!(
            required_permission("agent.discovery.list_agents"),
            Some(Some("agent.read"))
        );
        // Phase 3：中继配置应用动作按 `relay.apply` 映射，但服务端调用一律拒绝。
        assert_eq!(
            required_permission("relay.endpoint.apply"),
            Some(Some("relay.apply"))
        );
        assert_eq!(
            required_permission("relay.edge_ip.apply"),
            Some(Some("relay.apply"))
        );
        assert_eq!(
            required_permission("relay.edge_config.get"),
            Some(Some("network.read"))
        );
        assert_eq!(required_permission("unknown"), None);
        assert!(!Permissions::default().allows("network.read"));
    }

    fn sample_edge_snapshot(
        mode: &str,
        url: Option<&str>,
        ip: Option<&str>,
    ) -> crate::config::NodeConfigSnapshot {
        crate::config::NodeConfigSnapshot {
            revision: "rev-1".into(),
            network_name: "test-net".into(),
            node_alias: None,
            listen: "0.0.0.0:51820".into(),
            tcp_listen: None,
            virtual_ipv4: Some("10.77.0.1/24".into()),
            virtual_ipv6: None,
            virtual_ipv4_auto: false,
            seeds: Vec::new(),
            relays: Vec::new(),
            psk_configured: true,
            relay_token_configured: false,
            updated_at_ms: Some(1),
            rollback_available: false,
            live_apply: None,
            mtu: 1384,
            port_mapping: "off".into(),
            port_mapping_lease_secs: None,
            port_mapping_gateway: None,
            unified_tunnel: false,
            exit_capability: None,
            exit_fail_mode: None,
            exit_proxy_endpoint: None,
            exit_quota_bytes: None,
            exit_quota_flows: None,
            exit_node: None,
            control_endpoint: None,
            control_enrollment_configured: false,
            edge_url: url.map(str::to_string),
            edge_connect_ip: ip.map(str::to_string),
            edge_mode: Some(mode.into()),
            edge_connect_ip_mode: Some("autoDns".into()),
            edge_official_available: false,
            monitoring_enabled: false,
            monitoring_endpoint: None,
            monitoring_token_configured: false,
            monitoring_interval_secs: 30,
            static_routes: Vec::new(),
            advertise_subnets: Vec::new(),
            gateway_mode: None,
            gateway_lan_ip: None,
            gateway_lan_interface: None,
            dns_upstreams: Vec::new(),
        }
    }

    #[test]
    fn safe_edge_config_view_never_leaks_official_domain_or_ip() {
        // 故意在官方模式快照中塞入残留字段（毒化输入），验证 Host API 视图仍绝不输出官方域名/IP。
        let official = sample_edge_snapshot(
            "official",
            Some("wss://official-hidden-domain.example"),
            Some("104.99.99.99"),
        );
        let v = safe_edge_config_view(Some(&official));
        assert_eq!(v["mode"], json!("official"));
        assert_eq!(v["isCustom"], json!(false));
        assert!(
            v["edgeUrl"].is_null() && v["edgeConnectIp"].is_null() && v["targetDomain"].is_null()
        );
        let text = v.to_string();
        assert!(
            !text.contains("official-hidden-domain"),
            "官方域名不得泄露：{text}"
        );
        assert!(!text.contains("104.99.99.99"), "官方 IP 不得泄露：{text}");

        let custom = sample_edge_snapshot(
            "custom",
            Some("wss://custom.example.com:8443"),
            Some("104.16.2.2"),
        );
        let vc = safe_edge_config_view(Some(&custom));
        assert_eq!(vc["isCustom"], json!(true));
        assert_eq!(vc["targetDomain"], json!("custom.example.com"));
        assert_eq!(vc["port"], json!(8443));
        assert_eq!(vc["edgeConnectIp"], json!("104.16.2.2"));

        let off = safe_edge_config_view(None);
        assert_eq!(off["available"], json!(false));
    }

    #[test]
    fn call_budget_allows_burst_then_refills() {
        let start = Instant::now();
        let mut budget = CallBudget::new(start);
        for _ in 0..UI_RPC_BURST as usize {
            assert!(budget.try_take(start), "突发额度内必须放行");
        }
        assert!(!budget.try_take(start), "突发用尽后必须拒绝");
        // 1 秒后补充 20 枚（不超过桶容量）。
        let later = start + Duration::from_secs(1);
        for _ in 0..20 {
            assert!(budget.try_take(later), "补充的令牌必须可用");
        }
        assert!(!budget.try_take(later), "补充额度同样有上限");
    }

    #[test]
    fn permission_map_covers_all_manifest_keys() {
        // 键表只维护一份：这里验证 UI 桥使用的键都在 Manifest 白名单内，
        // 防止 UI 支持了而运行时却不认识的“幽灵权限”。
        let keys = [
            "network.read",
            "network.send",
            "network.service.register",
            "network.connect",
            "network.udp.hook",
            "network.packet.subtypes",
            "device.read",
            "agent.read",
            "agent.task",
            "agent.process",
            "agent.pty",
            "agent.session.control",
            "agent.web_proxy",
            "http.loopback",
            "workspace.files.read",
            "workspace.files.write",
            "workspace.git",
            "events.subscribe",
            "gossip.meta.write",
            "native.rpc",
            "native.data_dir",
            "relay.apply",
        ];
        for key in keys {
            assert!(Permissions::is_known_key(key), "{key} 必须在权限白名单里");
        }
        assert!(!Permissions::is_known_key("plugin.self.get"));
    }

    #[test]
    fn safe_file_rejects_parent_and_absolute_paths() {
        let root = std::env::temp_dir();
        assert!(safe_file(&root, "../secret").is_none());
        assert!(safe_file(&root, "/etc/passwd").is_none());
        assert!(safe_file(&root, "..\\secret").is_none());
    }

    #[test]
    fn peer_path_tier_marks_relayed_single_hop_as_relay() {
        let peer = mobihop_proto::NodeId([7; 8]);
        let relay = mobihop_proto::NodeId([8; 8]);
        // 边缘房间 RoomLink：下一跳即对端，但真实链路是 relayed，不能报 direct。
        assert_eq!(
            derive_peer_path_tier(false, true, true, Some(peer), peer, false),
            "relay"
        );
        // 真实直连仍然报 direct。
        assert_eq!(
            derive_peer_path_tier(false, true, false, Some(peer), peer, false),
            "direct"
        );
        // 多跳经中继节点 / 对等中继。
        assert_eq!(
            derive_peer_path_tier(false, true, false, Some(relay), peer, true),
            "relay"
        );
        assert_eq!(
            derive_peer_path_tier(false, true, false, Some(relay), peer, false),
            "peer-relay"
        );
        assert_eq!(
            derive_peer_path_tier(false, false, false, Some(peer), peer, false),
            "unknown"
        );
    }

    #[test]
    fn plugin_asset_csp_scopes_prefix_and_rejects_injection() {
        let csp = plugin_asset_csp(
            Some("127.0.0.1:19900"),
            "com.mobihop.remote-desktop",
            "abc123",
        );
        assert!(csp.contains("sandbox allow-scripts;"));
        assert!(csp.contains("connect-src 'none';"));
        assert!(csp.contains(
            "script-src 'self' http://127.0.0.1:19900/api/v1/plugins/com.mobihop.remote-desktop/ui/abc123/ https://127.0.0.1:19900/api/v1/plugins/com.mobihop.remote-desktop/ui/abc123/;"
        ));

        for bad in [
            "127.0.0.1:19900; evil",
            "127.0.0.1:19900 'unsafe-eval'",
            "a\"b",
        ] {
            let fallback = plugin_asset_csp(Some(bad), "com.mobihop.remote-desktop", "abc123");
            assert!(
                fallback.contains("script-src 'self';"),
                "bad host={bad} -> {fallback}"
            );
            assert!(!fallback.contains("evil") && !fallback.contains("unsafe-eval"));
        }
    }
}
