//! Phase G1：智能体 Host 端点（会话 / 终端 / Session Token / Web 反代）。
//!
//! 这些端点只做**控制与授权**，终端字节流不经过节点数据面：
//! - 控制 API 的 Bearer Token 决定「谁能管理会话」；
//! - **Session Token** 决定「谁能连哪个会话、能读还是能写」，短有效期、绑定会话与设备；
//! - 终端写入还要同时持有控制租约（默认单写者，观察者只读）；
//! - 所有拒绝都写一条 `agent` 事件（含稳定错误码），供时间线与诊断包回查。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use mobihop_agent::identity::Principal;
use mobihop_host::error::now_ms;
use mobihop_host::{
    HostPermission, HostRuntime, InteractionMode, LeaseView, PtyFrame, SessionOutput, SessionScope,
    SessionState, SessionTokenClaims, SessionView,
};
use serde::{Deserialize, Serialize};

use crate::events::{EventKind, Severity};
use crate::server::{authorize, ApiError, ApiState};

// ---------------------------------------------------------------------------
// DTO
// ---------------------------------------------------------------------------

/// 创建会话请求（`argv` 数组，永不接受 shell 命令行字符串）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSessionRequest {
    pub provider: String,
    #[serde(default)]
    pub install_dir: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub interaction: Option<InteractionMode>,
    pub argv: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// 子进程 stdin 形态（D-P1-02）。
    ///
    /// 一次性 Agent CLI（`opencode run --auto "..."`）必须用 `null`：
    /// 默认 `piped` 的 stdin 永不关闭，子进程会一直等输入而挂起。
    #[serde(default)]
    pub stdin_mode: mobihop_host::StdinMode,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    /// 失联策略（缺省 = 节点默认，默认 `lease_bound`）。
    #[serde(default)]
    pub disconnect_policy: Option<mobihop_host::DisconnectPolicy>,
    /// 最大任务时长（毫秒）；`safe_detached` 下必需（可回退到节点配置）。
    #[serde(default)]
    pub max_runtime_ms: Option<u64>,
}

/// 会话 + 租约视图（前端一次拿全）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDetail {
    #[serde(flatten)]
    pub session: SessionView,
    pub lease: LeaseView,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionRequest {
    #[serde(default)]
    pub holder: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InputRequest {
    pub holder: String,
    /// base64（与 PTY `input` 帧同一编码）。
    pub data: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResizeRequest {
    pub cols: u16,
    pub rows: u16,
    /// 可选持有者标识：显式传入时额外校验其控制租约；缺省保留本机 Bearer 管理语义。
    #[serde(default)]
    pub holder: Option<String>,
}

/// E-3：ACP prompt 请求体。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PromptRequest {
    /// 要发给智能体的文本。
    pub text: String,
    /// Agent 侧会话 id（缺省 = 用本会话已握手的那一个）。
    #[serde(default)]
    pub acp_session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssueTokenRequest {
    pub session_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub permissions: Vec<HostPermission>,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedToken {
    pub token: String,
    pub session_id: String,
    pub expires_in_ms: u64,
    pub permissions: Vec<HostPermission>,
}

/// Phase 2：按 nonce 精确撤销单个 Session Token。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeTokenRequest {
    pub nonce: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebProxyStartRequest {
    pub target: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub owner_session_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionList {
    pub sessions: Vec<SessionDetail>,
    pub max_sessions: usize,
    /// C-6：REST 建会话允许的 provider 白名单（UI 据此渲染可选项，避免前后端漂移）。
    pub allowed_providers: Vec<String>,
    /// A1：厂商目录（显示名 / 默认 argv / 12 项能力）。前端不再硬编码厂商知识。
    pub providers: Vec<ProviderView>,
    /// 会话 `cwd` 允许落在的根目录（前端据此做校验与提示，避免直接撞 400）。
    pub workspace_roots: Vec<String>,
}

/// A1：厂商目录条目（只读视图）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderView {
    pub id: String,
    pub label: String,
    pub default_argv: Vec<String>,
    pub capabilities: mobihop_host::providers::AgentCapabilities,
    pub official: bool,
    pub requires_explicit_argv: bool,
    pub note: Option<String>,
    /// 是否在节点的 provider 白名单里（不在则不能建会话）。
    pub allowed: bool,
}

impl ProviderView {
    fn from_info(
        info: mobihop_host::providers::ProviderInfo,
        allowed_providers: &[String],
    ) -> Self {
        let allowed = allowed_providers.iter().any(|p| p == info.id);
        Self {
            id: info.id.to_string(),
            label: info.label.to_string(),
            default_argv: info.default_argv,
            capabilities: info.capabilities,
            official: info.official,
            requires_explicit_argv: info.requires_explicit_argv,
            note: info.note.map(str::to_string),
            allowed,
        }
    }
}

/// A1：厂商目录 + 安装探测结果。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderDirectory {
    pub providers: Vec<ProviderView>,
    /// 安装探测结果（`?probe=true` 时才有；探测会起进程，默认不跑 ⇒ 字段整体省略）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installations: Vec<mobihop_host::providers::InstallationStatus>,
    /// 会话 `cwd` 允许落在的根目录。
    pub workspace_roots: Vec<String>,
}

/// A1：`GET /api/v1/host/providers` 的查询参数。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderQuery {
    /// 是否顺带探测本机安装情况（会为每个厂商起一次 `--version`，默认 false）。
    #[serde(default)]
    pub probe: bool,
}

/// Phase R-1：`GET /api/v1/host/harnesses` 的查询参数。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessQuery {
    /// 是否立刻触发一次并发本机扫描（默认 false，返回最近一次缓存的扫描结果）。
    #[serde(default)]
    pub scan: bool,
}

/// Phase R-1：`GET /api/v1/host/harnesses` 与 `POST /api/v1/host/harnesses/scan` 响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessDirectoryResponse {
    pub harnesses: Vec<mobihop_host::HarnessView>,
    pub workspace_roots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_home: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalQuery {
    /// 控制 API Token 摘要（浏览器 WS 不能自定义请求头）。
    pub token: Option<String>,
    /// Session Token（绑定会话 / 设备 / 权限 / 过期）。
    pub session_token: Option<String>,
}

/// 端点路由（挂到控制 API 上）。
pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route(
            "/api/v1/host/sessions",
            get(list_sessions).post(create_session),
        )
        .route("/api/v1/host/providers", get(list_providers))
        .route(
            "/api/v1/host/harnesses",
            get(list_harnesses).post(create_harness),
        )
        .route("/api/v1/host/harnesses/scan", post(scan_harnesses))
        .route(
            "/api/v1/host/harnesses/{id}",
            get(get_harness).put(update_harness).delete(delete_harness),
        )
        .route(
            "/api/v1/host/harnesses/{id}/web-sessions",
            post(open_local_harness_web_session),
        )
        .route(
            "/api/v1/host/sessions/{id}",
            get(get_session).delete(remove_session),
        )
        .route(
            "/api/v1/host/sessions/{id}/actions/{action}",
            post(session_action),
        )
        .route(
            "/api/v1/host/sessions/{id}/tokens/revoke",
            post(revoke_session_tokens).delete(unrevoke_session_tokens),
        )
        .route("/api/v1/host/tokens/revoke", post(revoke_token_nonce))
        .route("/api/v1/host/sessions/{id}/input", post(session_input))
        .route("/api/v1/host/sessions/{id}/resize", post(session_resize))
        .route("/api/v1/host/sessions/{id}/prompt", post(session_prompt))
        .route("/api/v1/host/sessions/{id}/terminal", get(terminal_ws))
        .route("/api/v1/host/tokens", post(issue_token))
        .route(
            "/api/v1/host/webproxies",
            get(list_webproxies).post(start_webproxy),
        )
        .route("/api/v1/host/webproxies/{id}", delete(stop_webproxy))
        .route(
            "/api/v1/host/webproxies/{id}/browser-sessions",
            post(crate::host_browser::create_browser_session),
        )
        .route(
            "/api/v1/host/webproxies/{id}/browser-sessions/{grant_id}",
            delete(crate::host_browser::revoke_browser_session),
        )
        .route(
            "/api/v1/host/webproxies/{id}/gateway",
            axum::routing::any(crate::host_gateway::webproxy_gateway_base),
        )
        .route(
            "/api/v1/host/webproxies/{id}/gateway/{*rest}",
            axum::routing::any(crate::host_gateway::webproxy_gateway),
        )
        .merge(crate::host_mesh::remote_router())
}

fn host(state: &ApiState) -> Result<Arc<HostRuntime>, ApiError> {
    state.host_runtime()
}

fn audit(state: &ApiState, message: String, detail: Option<String>) {
    state.record_event(EventKind::Agent, Severity::Warn, message, detail);
}

/// 每次 Host 操作分配一个可关联的 call id（事件与审计共用同一前缀）。
static AUDIT_CALL_SEQ: AtomicU64 = AtomicU64::new(1);

/// 本机 Bearer 主体：控制面无法从摘要反推出令牌标签，如实记为 local-token。
fn bearer_principal() -> Principal {
    Principal::local_token("local-bearer")
}

/// 会话令牌主体：设备 id 由签发方指定，缺省时用 nonce 兜底（不伪造设备身份）。
fn token_principal(claims: &SessionTokenClaims) -> Principal {
    match claims.device_id.as_deref() {
        Some(device) => Principal::device(device),
        None => Principal::local_token(format!("session-token-{}", claims.nonce)),
    }
}

/// 写一条 Host 统一审计（outcome: done / denied / pending-approval）。
fn audit_op(
    state: &ApiState,
    action: &str,
    outcome: &str,
    session_id: Option<&str>,
    principal: Principal,
    reason: Option<String>,
) -> String {
    audit_op_opt(state, action, outcome, session_id, principal, reason, None)
}

/// 同 [`audit_op`]，额外记录从请求进入至本条审计的耗时。
fn audit_op_timed(
    state: &ApiState,
    action: &str,
    outcome: &str,
    session_id: Option<&str>,
    principal: Principal,
    reason: Option<String>,
    started: Instant,
) -> String {
    audit_op_opt(
        state,
        action,
        outcome,
        session_id,
        principal,
        reason,
        Some(started.elapsed().as_millis() as u64),
    )
}

fn audit_op_opt(
    state: &ApiState,
    action: &str,
    outcome: &str,
    session_id: Option<&str>,
    principal: Principal,
    reason: Option<String>,
    duration_ms: Option<u64>,
) -> String {
    let at_ms = now_ms();
    let call_id = format!(
        "host-{at_ms}-{}",
        AUDIT_CALL_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let args_summary = session_id
        .map(|id| format!("session={id}"))
        .unwrap_or_else(|| "-".into());
    state.record_audit(mobihop_agent::audit::AuditEntry {
        at_ms,
        caller_node_id: principal
            .device_id
            .clone()
            .unwrap_or_else(|| "local".into()),
        caller_alias: principal.display_name(),
        tool_name: action.into(),
        args_summary,
        outcome: outcome.into(),
        reason,
        call_id: Some(call_id.clone()),
        session_id: session_id.map(str::to_string),
        principal: Some(principal),
        duration_ms,
        ..Default::default()
    });
    call_id
}

fn detail(state: &HostRuntime, session: SessionView) -> SessionDetail {
    let lease = state.leases().view(&session.id, now_ms());
    SessionDetail { session, lease }
}

// ---------------------------------------------------------------------------
// 会话
// ---------------------------------------------------------------------------

async fn list_sessions(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<SessionList>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    let sessions = host
        .sessions()
        .list()
        .into_iter()
        .map(|view| detail(&host, view))
        .collect();
    Ok(Json(SessionList {
        sessions,
        max_sessions: host.sessions().max_sessions(),
        allowed_providers: host.config().allowed_providers.clone(),
        providers: provider_views(host.config().allowed_providers.as_slice()),
        workspace_roots: workspace_roots(host),
    }))
}

/// 会话 `cwd` 允许落在的根目录（字符串化，供前端校验与提示）。
fn workspace_roots(host: std::sync::Arc<mobihop_host::HostRuntime>) -> Vec<String> {
    host.config()
        .workspace_roots
        .iter()
        .map(|path| path.display().to_string())
        .collect()
}

/// A1：厂商目录视图（白名单外的厂商也列出，但标记 `allowed=false`）。
fn provider_views(allowed_providers: &[String]) -> Vec<ProviderView> {
    mobihop_host::providers::catalog()
        .into_iter()
        .map(|info| ProviderView::from_info(info, allowed_providers))
        .collect()
}

/// A1：厂商目录（含可选的安装探测）。
async fn list_providers(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<ProviderQuery>,
) -> Result<Json<ProviderDirectory>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    let providers = provider_views(host.config().allowed_providers.as_slice());
    let mut installations = Vec::new();
    if query.probe {
        // 并发探测，避免一个厂商卡住整页（各自有 5s 超时）。
        let probes = providers
            .iter()
            .filter(|p| p.allowed && !p.requires_explicit_argv)
            .map(|p| mobihop_host::providers::probe_installation(&p.id));
        installations = futures_util::future::join_all(probes).await;
    }
    Ok(Json(ProviderDirectory {
        providers,
        installations,
        workspace_roots: workspace_roots(host),
    }))
}

/// Phase R-1：`GET /api/v1/host/harnesses` —— 列出本机内置 + 自定义 Harness 目录（可选触发扫描）。
async fn list_harnesses(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<HarnessQuery>,
) -> Result<Json<HarnessDirectoryResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    if query.scan {
        let _ = host.harnesses().scan_all(host.config()).await;
    }
    Ok(Json(harness_directory_response(&host)))
}

/// Phase R-1：`POST /api/v1/host/harnesses/scan` —— 并发扫描本机已安装的 CLI 与本地 WebUI 端口。
async fn scan_harnesses(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<HarnessDirectoryResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let results = host.harnesses().scan_all(host.config()).await;
    let found = results.iter().filter(|r| r.installed).count();
    audit_op_timed(
        &state,
        "host.harness.scan",
        "done",
        None,
        bearer_principal(),
        Some(format!("total={}, installed={found}", results.len())),
        started,
    );
    Ok(Json(harness_directory_response(&host)))
}

/// Phase R-1：`GET /api/v1/host/harnesses/{id}` —— 查询单条 Harness。
async fn get_harness(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<mobihop_host::HarnessView>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    let view = host
        .harnesses()
        .get(&id, host.config().allowed_providers.as_slice())
        .ok_or_else(|| ApiError::NotFound(format!("未找到 Harness `{id}`")))?;
    Ok(Json(view))
}

/// Phase R-1：`POST /api/v1/host/harnesses` —— 新增自定义 CLI Harness 或外部 WebUI。
async fn create_harness(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(input): Json<mobihop_host::CustomHarnessInput>,
) -> Result<Json<mobihop_host::HarnessView>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let record = host
        .harnesses()
        .create_custom(input, host.config().workspace_roots.as_slice())?;
    audit_op_timed(
        &state,
        "host.harness.create",
        "done",
        None,
        bearer_principal(),
        Some(format!("harness={} kind={:?}", record.id, record.kind)),
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("已登记本机智能体: {} ({})", record.label, record.id),
        None,
    );
    let view = host
        .harnesses()
        .get(&record.id, host.config().allowed_providers.as_slice())
        .ok_or_else(|| ApiError::Internal("新建 Harness 视图读取失败".into()))?;
    Ok(Json(view))
}

/// Phase R-1：`PUT /api/v1/host/harnesses/{id}` —— 更新启用状态、共享范围、默认目录或启动参数。
async fn update_harness(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(input): Json<mobihop_host::HarnessUpdateInput>,
) -> Result<Json<mobihop_host::HarnessView>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let record = host
        .harnesses()
        .update(&id, input, host.config().workspace_roots.as_slice())?;
    audit_op_timed(
        &state,
        "host.harness.update",
        "done",
        None,
        bearer_principal(),
        Some(format!(
            "harness={} enabled={} share={:?}",
            record.id, record.enabled, record.share_scope
        )),
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!(
            "已更新本机智能体配置: {}（共享={:?}）",
            record.label, record.share_scope
        ),
        None,
    );
    let view = host
        .harnesses()
        .get(&record.id, host.config().allowed_providers.as_slice())
        .ok_or_else(|| ApiError::Internal("更新 Harness 视图读取失败".into()))?;
    Ok(Json(view))
}

/// Phase R-1：`DELETE /api/v1/host/harnesses/{id}` —— 删除自定义 Harness（内置项不可删除）。
async fn delete_harness(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    host.harnesses().delete_custom(&id)?;
    audit_op_timed(
        &state,
        "host.harness.delete",
        "done",
        None,
        bearer_principal(),
        Some(format!("harness={id}")),
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("已移除自定义智能体: {id}"),
        None,
    );
    Ok(Json(serde_json::json!({ "ok": true, "id": id })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OpenLocalWebRequest {
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    target_port: Option<u16>,
    #[serde(default)]
    launch_path: Option<String>,
}

/// Phase R-3（ADR-0025 D3）：一键打开本机 Harness 的 WebUI（支持托管启动 + 启动 Token URL
/// 自动捕获 + `rh-*.localhost` host-only Cookie 隔离，或外部 WebUI 直连/回环附着）。
async fn open_local_harness_web_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<OpenLocalWebRequest>>,
) -> Result<axum::response::Response, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let host = host(&state)?;
    let allowed = host.config().allowed_providers.as_slice();
    let harness = host
        .harnesses()
        .get(&id, allowed)
        .ok_or_else(|| ApiError::NotFound(format!("未找到 Harness `{id}`")))?;
    if !harness.enabled || !harness.allowed {
        return Err(ApiError::BadRequest(format!(
            "Harness `{}` 未启用或不在白名单内",
            harness.id
        )));
    }
    if !harness.capabilities.native_web_ui {
        return Err(ApiError::BadRequest(format!(
            "Harness `{}` 不支持原生 WebUI",
            harness.label
        )));
    }

    let cookie_isolated = harness
        .web_profile
        .as_ref()
        .map(|p| p.requires_cookie_isolation)
        .unwrap_or(true);

    // 1) 外部 WebUI：直接附着（Tunnel）或返回直连地址（MeshDirect）。
    if let Some(ext) = &harness.external_web {
        let launch_path = req
            .launch_path
            .clone()
            .or_else(|| ext.launch_path.clone())
            .unwrap_or_else(|| "/".into());
        if ext.access_mode == mobihop_host::WebAccessMode::MeshDirect {
            let base = ext.url.trim_end_matches('/');
            let url = format!("{base}{launch_path}");
            return Ok(crate::server::no_store(Json(serde_json::json!({
                "accessMode": "mesh_direct",
                "peer": "local",
                "harnessId": harness.id,
                "url": url,
                "cookieIsolated": false,
            }))));
        }
        let owner_id = format!("extweb:{}", harness.id);
        let proxy = match host
            .webproxies()
            .list()
            .into_iter()
            .find(|p| p.owner_session_id.as_deref() == Some(owner_id.as_str()))
        {
            Some(existing) => existing,
            None => {
                host.webproxies()
                    .start_with_owner(
                        &mobihop_host::WebProxySpec {
                            target: ext.url.clone(),
                            label: Some(harness.label.clone()),
                        },
                        Some(&owner_id),
                    )
                    .await?
            }
        };
        let view = state
            .remote_web_bridge()
            .create_grant(crate::remote_web_bridge::CreateRemoteWebGrantSpec {
                peer: "local".into(),
                harness_id: harness.id.clone(),
                session_id: owner_id,
                proxy_id: proxy.id.clone(),
                gateway_addr: std::net::SocketAddr::from(([127, 0, 0, 1], proxy.port)),
                gateway_path_prefix: proxy.path_prefix.clone(),
                session_token: String::new(),
                launch_path,
                allow_host_only_cookies: cookie_isolated,
                expires_at_ms: now_ms() + crate::remote_web_bridge::MAX_REMOTE_WEB_TTL_MS,
                renewer: None,
            })
            .await
            .map_err(ApiError::BadRequest)?;
        return Ok(crate::server::no_store(Json(view)));
    }

    // 2) 托管 WebUI：若显式指定了已在监听的回环端口则直接附着，否则按需启动并捕获启动 URL。
    let (session_id, target_origin, launch_path) = if let Some(port) = req.target_port {
        let open = mobihop_host::harness::probe_loopback_ports(&[port]).await;
        if !open.contains(&port) {
            return Err(ApiError::Unavailable(format!(
                "本机回环端口 {port} 当前未在监听"
            )));
        }
        (
            format!("extweb:{}:{port}", harness.id),
            format!("http://127.0.0.1:{port}"),
            req.launch_path.unwrap_or_else(|| "/".into()),
        )
    } else {
        if harness.web_argv.is_empty() {
            return Err(ApiError::BadRequest(format!(
                "Harness `{}` 未配置 WebUI 启动命令（webArgv）",
                harness.label
            )));
        }
        state.host_operation_gate(
            "host.session.create",
            "本机控制台请求启动智能体 WebUI 进程，需要人工审批",
        )?;
        let argv = mobihop_host::harness::resolve_harness_argv(
            &harness.web_argv,
            &harness.id,
            host.config(),
        );
        let resolved_bin = argv.first().map(std::path::Path::new);
        let session_env = mobihop_host::harness::enriched_session_env(host.config(), resolved_bin);
        let workspace = req
            .workspace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| harness.default_workspace.clone());
        let spec = mobihop_host::SessionSpec {
            provider: harness.id.clone(),
            install_dir: None,
            workspace: workspace.as_deref().map(Into::into),
            interaction: InteractionMode::Headless,
            command: mobihop_host::ProcessSpec {
                argv,
                cwd: workspace.as_deref().map(Into::into),
                env: session_env,
                stdin_mode: mobihop_host::StdinMode::Null,
            },
            cols: None,
            rows: None,
            disconnect_policy: mobihop_host::DisconnectPolicy::SafeDetached,
            max_runtime_ms: host
                .config()
                .max_session_runtime_ms
                .or(Some(mobihop_host::DEFAULT_TUI_MAX_RUNTIME_MS)),
        };
        host.validate_session(&spec)?;
        let session = host.sessions().create(&spec)?;
        let fallback_ports = harness
            .web_profile
            .as_ref()
            .map(|p| p.default_ports.clone())
            .unwrap_or_default();
        let captured = mobihop_host::web_capture::wait_for_web_launch(
            host.sessions(),
            &session.id,
            &fallback_ports,
            mobihop_host::web_capture::DEFAULT_WEB_LAUNCH_TIMEOUT,
        )
        .await
        .ok_or_else(|| {
            ApiError::Unavailable(format!(
                "已启动 `{}`（会话 {}），但在 {}s 内未捕获到本机回环 WebUI 地址",
                harness.label,
                session.id,
                mobihop_host::web_capture::DEFAULT_WEB_LAUNCH_TIMEOUT.as_secs()
            ))
        })?;
        (
            session.id,
            captured.target_origin,
            req.launch_path.unwrap_or(captured.launch_path),
        )
    };

    let proxy = match host
        .webproxies()
        .list()
        .into_iter()
        .find(|p| p.owner_session_id.as_deref() == Some(session_id.as_str()))
    {
        Some(existing) => existing,
        None => {
            host.webproxies()
                .start_with_owner(
                    &mobihop_host::WebProxySpec {
                        target: target_origin,
                        label: Some(harness.label.clone()),
                    },
                    Some(&session_id),
                )
                .await?
        }
    };
    let view = state
        .remote_web_bridge()
        .create_grant(crate::remote_web_bridge::CreateRemoteWebGrantSpec {
            peer: "local".into(),
            harness_id: harness.id.clone(),
            session_id: session_id.clone(),
            proxy_id: proxy.id.clone(),
            gateway_addr: std::net::SocketAddr::from(([127, 0, 0, 1], proxy.port)),
            gateway_path_prefix: proxy.path_prefix.clone(),
            session_token: String::new(),
            launch_path,
            allow_host_only_cookies: cookie_isolated,
            expires_at_ms: now_ms() + crate::remote_web_bridge::MAX_REMOTE_WEB_TTL_MS,
            renewer: None,
        })
        .await
        .map_err(ApiError::BadRequest)?;
    audit_op_timed(
        &state,
        "host.harness.web_open",
        "done",
        Some(&session_id),
        bearer_principal(),
        Some(format!("harness={} proxy={}", harness.id, proxy.id)),
        started,
    );
    Ok(crate::server::no_store(Json(view)))
}

fn harness_directory_response(host: &Arc<HostRuntime>) -> HarnessDirectoryResponse {
    let allowed = host.config().allowed_providers.as_slice();
    let harnesses = host.harnesses().list(allowed);
    let resolved_home =
        mobihop_host::harness::resolved_home(host.config()).map(|p| p.display().to_string());
    HarnessDirectoryResponse {
        harnesses,
        workspace_roots: workspace_roots(host.clone()),
        resolved_home,
    }
}

async fn create_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<CreateSessionRequest>,
) -> Result<Json<SessionDetail>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    // C-7（决策 D2）：会话创建会启动厂商进程，属高危操作 —— 与插件桥同口径走审批闸门。
    // 未配置授权策略的节点不设闸门；策略里 `allow_admin_without_approval = true` 时本机放行。
    if let Err(error) = state.host_operation_gate(
        "host.session.create",
        "本机控制台请求创建智能体 Host 会话（将启动厂商进程），需要人工审批",
    ) {
        audit_op_timed(
            &state,
            "host.session.create",
            "pending-approval",
            None,
            bearer_principal(),
            Some(error.to_string()),
            started,
        );
        return Err(error);
    }
    // 结合用户态安装目录解析首参数并补齐 PATH/用户目录（兼容 Windows 服务账户与 .cmd shim），
    // 再叠加请求显式 env —— **请求里的显式值优先**。
    let argv =
        mobihop_host::harness::resolve_harness_argv(&body.argv, &body.provider, host.config());
    let resolved_bin = argv.first().map(std::path::Path::new);
    let mut session_env = mobihop_host::harness::enriched_session_env(host.config(), resolved_bin);
    session_env.extend(body.env.clone());
    let interaction = body.interaction.unwrap_or(InteractionMode::Interactive);
    // ADR-0025（D4）：交互式 TUI 会话未显式指定失联策略时默认断线保活（SafeDetached + 12h 上限），
    // 关闭浏览器页面不杀进程；非交互（headless）仍保持节点默认 LeaseBound，确保一次性任务不残留。
    let (disconnect_policy, max_runtime_ms) = match (body.disconnect_policy, interaction) {
        (Some(policy), _) => (
            policy,
            body.max_runtime_ms.or(host.config().max_session_runtime_ms),
        ),
        (None, InteractionMode::Interactive) => (
            mobihop_host::DisconnectPolicy::SafeDetached,
            body.max_runtime_ms
                .or(host.config().max_session_runtime_ms)
                .or(Some(mobihop_host::DEFAULT_TUI_MAX_RUNTIME_MS)),
        ),
        (None, InteractionMode::Headless) => (
            host.config().disconnect_policy,
            body.max_runtime_ms.or(host.config().max_session_runtime_ms),
        ),
    };
    let spec = mobihop_host::SessionSpec {
        provider: body.provider,
        install_dir: body.install_dir.map(Into::into),
        workspace: body.workspace.map(Into::into),
        interaction,
        command: mobihop_host::ProcessSpec {
            argv,
            cwd: body.cwd.map(Into::into),
            env: session_env,
            stdin_mode: body.stdin_mode,
        },
        cols: body.cols,
        rows: body.rows,
        disconnect_policy,
        max_runtime_ms,
    };
    // C-7 + R-1：REST 创建走统一的 provider（含已启用的自定义 Harness）/ workspace / cwd 校验，
    // 必须在启动进程**之前**拒绝，不能把非法参数先交给 SessionManager。
    if let Err(rejection) = host.validate_session(&spec) {
        audit_op_timed(
            &state,
            "host.session.create",
            "denied",
            None,
            bearer_principal(),
            Some(rejection.to_string()),
            started,
        );
        return Err(rejection.into());
    }
    let view = match host.sessions().create(&spec) {
        Ok(view) => view,
        Err(error) => {
            audit_op_timed(
                &state,
                "host.session.create",
                "denied",
                None,
                bearer_principal(),
                Some(error.to_string()),
                started,
            );
            return Err(error.into());
        }
    };
    audit_op_timed(
        &state,
        "host.session.create",
        "done",
        Some(&view.id),
        bearer_principal(),
        None,
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("智能体 Host 会话已创建: {}", view.id),
        Some(
            serde_json::json!({
                "provider": view.provider,
                "interaction": format!("{:?}", view.interaction),
                "pid": view.pid,
            })
            .to_string(),
        ),
    );
    Ok(Json(detail(&host, view)))
}

async fn get_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<SessionDetail>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    let view = host.sessions().get(&id)?;
    Ok(Json(detail(&host, view)))
}

async fn remove_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    match host.sessions().remove(&id) {
        Ok(()) => {
            host.cleanup_session_resources(&id).await;
            audit_op_timed(
                &state,
                "host.session.remove",
                "done",
                Some(&id),
                bearer_principal(),
                None,
                started,
            );
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        Err(error) => {
            audit_op_timed(
                &state,
                "host.session.remove",
                "denied",
                Some(&id),
                bearer_principal(),
                Some(error.to_string()),
                started,
            );
            Err(error.into())
        }
    }
}

async fn session_action(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath((id, action)): AxumPath<(String, String)>,
    body: Option<Json<ActionRequest>>,
) -> Result<Json<SessionDetail>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let body = body.map(|Json(body)| body).unwrap_or(ActionRequest {
        holder: None,
        to: None,
    });
    let now = now_ms();
    let holder_for_audit = body.holder.clone().unwrap_or_default();
    let result: Result<SessionView, ApiError> = match action.as_str() {
        "attach" => {
            let holder = require_holder(&body)?;
            let view = host.sessions().attach(&id)?;
            host.leases().observe(&id, &holder, now)?;
            Ok(view)
        }
        "detach" => {
            let holder = require_holder(&body)?;
            host.leases().release(&id, &holder);
            Ok(host.sessions().detach(&id)?)
        }
        "claim" => {
            let holder = require_holder(&body)?;
            host.leases().claim(&id, &holder, now)?;
            state.record_event(
                EventKind::Agent,
                Severity::Info,
                format!("会话 {id} 控制权已授予 {holder}"),
                None,
            );
            // 任务书 §5.1「重连后能识别原任务」：租约过期只让会话挂起、
            // 进程仍在；重新拿到控制权即恢复（并留下 resumed 审计）。
            let mut view = host.sessions().get(&id)?;
            if view.state == SessionState::Suspended {
                view = host.sessions().resume(&id)?;
                audit_op_timed(
                    &state,
                    "host.session.resumed",
                    "done",
                    Some(&id),
                    bearer_principal(),
                    Some(format!("holder={holder}")),
                    started,
                );
                state.record_event(
                    EventKind::Agent,
                    Severity::Info,
                    format!("会话 {id} 控制权已恢复（{holder}）"),
                    None,
                );
            }
            Ok(view)
        }
        "observe" => {
            let holder = require_holder(&body)?;
            host.leases().observe(&id, &holder, now)?;
            Ok(host.sessions().get(&id)?)
        }
        "request-control" => {
            let holder = require_holder(&body)?;
            host.leases().request_control(&id, &holder, now)?;
            Ok(host.sessions().get(&id)?)
        }
        "grant-control" => {
            let holder = require_holder(&body)?;
            let to = body
                .to
                .as_deref()
                .ok_or_else(|| ApiError::BadRequest("缺少 to（接收控制权的持有者）".into()))?;
            host.leases().grant_control(&id, &holder, to, now)?;
            state.record_event(
                EventKind::Agent,
                Severity::Info,
                format!("会话 {id} 控制权转移 {holder} → {to}"),
                None,
            );
            Ok(host.sessions().get(&id)?)
        }
        "interrupt" => {
            let holder = require_holder(&body)?;
            // 中断等同一次「写」：必须持有有效控制权。
            host.leases().authorize_input(&id, &holder, now)?;
            host.sessions().interrupt(&id).await?;
            Ok(host.sessions().get(&id)?)
        }
        // D-P1-02：关闭会话 stdin（投递 EOF）—— 一次性 Agent CLI 借此不再挂起。
        "close-stdin" => {
            let holder = require_holder(&body)?;
            host.leases().authorize_input(&id, &holder, now)?;
            host.sessions().close_stdin(&id).await?;
            Ok(host.sessions().get(&id)?)
        }
        "terminate" => {
            let view = host.sessions().terminate(&id)?;
            host.cleanup_session_resources(&id).await;
            state.record_event(
                EventKind::Agent,
                Severity::Warn,
                format!("智能体 Host 会话已终止: {id}"),
                None,
            );
            Ok(view)
        }
        other => Err(ApiError::BadRequest(format!("未知会话动作: {other}"))),
    };
    match &result {
        Ok(view) => {
            audit_op_timed(
                &state,
                &format!("host.session.{action}"),
                "done",
                Some(&view.id),
                bearer_principal(),
                (!holder_for_audit.is_empty()).then(|| format!("holder={holder_for_audit}")),
                started,
            );
        }
        Err(error) => {
            audit_op_timed(
                &state,
                &format!("host.session.{action}"),
                "denied",
                Some(&id),
                bearer_principal(),
                Some(error.to_string()),
                started,
            );
        }
    }
    result.map(|view| Json(detail(&host, view)))
}

fn require_holder(body: &ActionRequest) -> Result<String, ApiError> {
    body.holder
        .as_deref()
        .map(str::trim)
        .filter(|holder| !holder.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ApiError::BadRequest("缺少 holder（控制者标识）".into()))
}

async fn session_input(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<InputRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    host.leases().authorize_input(&id, &body.holder, now_ms())?;
    let data = PtyFrame::decode_payload(&body.data)?;
    host.sessions().write_input(&id, &data).await?;
    Ok(Json(serde_json::json!({ "ok": true, "bytes": data.len() })))
}

async fn session_resize(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ResizeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    // 本机 Bearer 管理端点：未显式传 holder 时保持本机管理语义（与既有 REST 调用兼容）；
    // 传入 holder 时与 session_input 一致校验其写租约。
    if let Some(holder) = body
        .holder
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        host.leases().authorize_input(&id, holder, now_ms())?;
    }
    host.sessions().resize(&id, body.cols, body.rows)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// E-3：向 ACP 会话发一次 prompt（`provider = "acp"` 的会话自动协议适配）。
///
/// 第一次调用会先做 `initialize` + `session/new` 握手；后续复用同一智能体会话。
/// 非 ACP 会话返回 409（如实说明，不退化成往终端塞字节）。
/// ACP 权限请求等待人工审批的上限（略短于 Agent 协议 0x07 的默认 60s 等待）。
const ACP_PERMISSION_APPROVAL_WAIT_MS: u64 = 55_000;

/// 从 ACP `session/request_permission` 参数提取给人看的审批摘要（不展开参数原文）。
fn acp_permission_description(params: &serde_json::Value) -> String {
    let tool_call = params.get("toolCall").unwrap_or(params);
    let title = tool_call
        .get("title")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kind = tool_call
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let summary = match (title, kind) {
        (Some(title), Some(kind)) if title != kind => format!("{title}（{kind}）"),
        (Some(title), _) => title.to_string(),
        (None, Some(kind)) => format!("工具权限：{kind}"),
        (None, None) => "ACP 工具权限请求".to_string(),
    };
    summary.chars().take(200).collect()
}

async fn session_prompt(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<PromptRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let view = host.sessions().get(&id)?;
    if view.provider != "acp" {
        return Err(ApiError::Conflict(format!(
            "会话 {id} 的 provider 是 {}，只有 provider=acp 的会话支持 prompt",
            view.provider
        )));
    }
    if view.interaction != InteractionMode::Headless {
        return Err(ApiError::Conflict(
            "ACP 会话必须是无终端（headless）模式：PTY 会改写 stdio 协议帧".into(),
        ));
    }
    let text = body.text.trim().to_string();
    if text.is_empty() {
        return Err(ApiError::BadRequest("text 不能为空".into()));
    }

    // 取（或建）该会话的 ACP 客户端。
    let entries = host.acp_entries();
    let acp_approval_control = state.approval_control_available();
    let acp_approval_session = id.clone();
    let entry = {
        let mut map = entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(id.clone())
            .or_insert_with(|| {
                let mut client =
                    mobihop_host::acp::AcpClient::new(host.sessions_handle(), id.clone())
                        .expect("会话存在（上面已 get 成功）");
                if let Some(control) = acp_approval_control {
                    let session_key = acp_approval_session.clone();
                    client = client.with_permission_handler(Arc::new(move |params| {
                        let control = control.clone();
                        let session_key = session_key.clone();
                        Box::pin(async move {
                            let description = acp_permission_description(&params);
                            matches!(
                                control
                                    .authorize_acp_permission(
                                        &session_key,
                                        &description,
                                        &params,
                                        ACP_PERMISSION_APPROVAL_WAIT_MS,
                                    )
                                    .await,
                                Some(true)
                            )
                        })
                    }));
                }
                mobihop_host::AcpEntry {
                    client: Arc::new(tokio::sync::Mutex::new(client)),
                    acp_session_id: std::sync::Mutex::new(None),
                }
            })
            .client
            .clone()
    };
    // 已握手过就直接复用；否则先握手（**不得**在持 std 锁时 await）。
    let existing = {
        let map = entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&id).and_then(|e| {
            e.acp_session_id
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        })
    };
    let acp_session_id = match existing {
        Some(existing) => existing,
        None => {
            let cwd = view
                .workspace
                .clone()
                .unwrap_or_else(|| std::env::temp_dir().display().to_string());
            let mut client = entry.lock().await;
            let handshake = client
                .handshake(&cwd)
                .await
                .map_err(|e| ApiError::Conflict(format!("ACP 握手失败：{e}")))?;
            drop(client);
            let map = entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = map.get(&id) {
                *e.acp_session_id.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(handshake.acp_session_id.clone());
            }
            handshake.acp_session_id
        }
    };
    let target_session = body.acp_session_id.unwrap_or(acp_session_id);

    let outcome = {
        let mut client = entry.lock().await;
        client.prompt(&target_session, &text).await
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            audit_op_timed(
                &state,
                "host.session.prompt",
                "denied",
                Some(&id),
                bearer_principal(),
                Some(error.to_string()),
                started,
            );
            return Err(ApiError::Conflict(format!("ACP prompt 失败：{error}")));
        }
    };
    audit_op_timed(
        &state,
        "host.session.prompt",
        "done",
        Some(&id),
        bearer_principal(),
        None,
        started,
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "acpSessionId": outcome.acp_session_id,
        "stopReason": outcome.stop_reason,
        "transcript": outcome.transcript,
    })))
}

async fn issue_token(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<IssueTokenRequest>,
) -> Result<Json<IssuedToken>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    // 会话必须真实存在，避免为不存在的会话签发凭据。
    host.sessions().get(&body.session_id)?;
    if host.is_session_tokens_revoked(&body.session_id) {
        return Err(ApiError::Conflict(format!(
            "会话 {} 的 Session Token 已被撤销，需先解除撤销后才能重新签发",
            body.session_id
        )));
    }
    let scope = SessionScope {
        session_id: body.session_id.clone(),
        device_id: body.device_id,
        permissions: body.permissions,
    };
    let ttl_ms = body
        .ttl_ms
        .unwrap_or(host.config().token_ttl_ms)
        .clamp(1, mobihop_host::token::MAX_TTL_MS);
    let token = host.issue_token_with_ttl(&scope, ttl_ms)?;
    audit_op_timed(
        &state,
        "host.session.token.issue",
        "done",
        Some(&scope.session_id),
        bearer_principal(),
        Some(format!("permissions={:?}", scope.permissions)),
        started,
    );
    Ok(Json(IssuedToken {
        token,
        session_id: body.session_id,
        expires_in_ms: ttl_ms,
        permissions: scope.permissions,
    }))
}

/// Phase 2：`POST /api/v1/host/sessions/{id}/tokens/revoke` —— 立即撤销该会话全部 Session Token。
async fn revoke_session_tokens(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    host.sessions().get(&id)?;
    host.revoke_session_tokens(&id);
    audit_op_timed(
        &state,
        "host.session.tokens.revoke",
        "done",
        Some(&id),
        bearer_principal(),
        None,
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Warn,
        format!("会话 {id} 的全部 Session Token 已撤销"),
        None,
    );
    Ok(Json(
        serde_json::json!({ "ok": true, "sessionId": id, "revoked": true }),
    ))
}

/// Phase 2：`DELETE /api/v1/host/sessions/{id}/tokens/revoke` —— 解除会话级撤销。
async fn unrevoke_session_tokens(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let removed = host.unrevoke_session_tokens(&id);
    audit_op_timed(
        &state,
        "host.session.tokens.unrevoke",
        "done",
        Some(&id),
        bearer_principal(),
        Some(format!("changed={removed}")),
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("会话 {id} 的 Session Token 签发撤销已解除（changed={removed}）"),
        None,
    );
    Ok(Json(
        serde_json::json!({ "ok": true, "sessionId": id, "revoked": false, "changed": removed }),
    ))
}

/// Phase 2：`POST /api/v1/host/tokens/revoke` —— 按 nonce 精确撤销单个 Session Token。
async fn revoke_token_nonce(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<RevokeTokenRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let nonce = body.nonce.trim();
    if nonce.is_empty() {
        return Err(ApiError::BadRequest("nonce 不能为空".into()));
    }
    if nonce.len() > 128 {
        return Err(ApiError::BadRequest("nonce 长度不能超过 128 字符".into()));
    }
    host.revoke_token_nonce(nonce);
    let digest = crate::auth::token_digest(nonce);
    let short_digest = digest.get(..12).unwrap_or(&digest).to_string();
    audit_op_timed(
        &state,
        "host.token.revoke_nonce",
        "done",
        None,
        bearer_principal(),
        Some(format!("nonce_sha256_prefix={short_digest}")),
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Warn,
        format!("Session Token（nonce 摘要前缀={short_digest}）已撤销"),
        None,
    );
    Ok(Json(
        serde_json::json!({ "ok": true, "nonce": nonce, "revoked": true }),
    ))
}

// ---------------------------------------------------------------------------
// 终端 WebSocket
// ---------------------------------------------------------------------------

async fn terminal_ws(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<TerminalQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // C-6：Session Token 本身即可授权单会话终端；显式携带 Bearer 仍校验，
    // 但不要求调用方交出全域 Bearer（交出它等于交出任意进程执行权）。
    let has_bearer =
        headers.contains_key(axum::http::header::AUTHORIZATION) || query.token.is_some();
    if has_bearer {
        authorize(&state, &headers, query.token.as_deref())?;
    }
    let host = host(&state)?;
    let started = Instant::now();
    let session_token = query.session_token.as_deref().ok_or_else(|| {
        ApiError::Unauthorized("缺少 sessionToken（终端必须用短期 Session Token）".into())
    })?;
    let claims = host
        .verify_token(session_token, &id, HostPermission::TerminalRead, now_ms())
        .map_err(|err| {
            audit(
                &state,
                format!("终端 Session Token 被拒绝: {}", err.code()),
                Some(serde_json::json!({ "sessionId": id, "reason": err.to_string() }).to_string()),
            );
            audit_op_timed(
                &state,
                "host.session.terminal",
                "denied",
                Some(&id),
                Principal::local_token("session-token"),
                Some(err.to_string()),
                started,
            );
            ApiError::Unauthorized(format!("Session Token 无效: {}（{}）", err, err.code()))
        })?;
    let state_for_audit = state.clone();
    let session_id_for_audit = id.clone();
    let claims_for_audit = claims.clone();
    upgrade_terminal_ws(host, id, claims, ws, move |holder| {
        audit_op_timed(
            &state_for_audit,
            "host.session.terminal",
            "done",
            Some(&session_id_for_audit),
            token_principal(&claims_for_audit),
            Some(format!("holder={holder}")),
            started,
        );
    })
}

/// 终端连接级租约与 attach 计数的 RAII 守卫：无论正常退出、提前 `?` 返回还是任务被取消，
/// Drop 时都只释放本 `(holder, conn_id)` 自己的租约并 detach 一次。
struct TerminalLeaseGuard {
    host: Arc<HostRuntime>,
    session_id: String,
    holder: String,
    conn_id: String,
}

impl Drop for TerminalLeaseGuard {
    fn drop(&mut self) {
        self.host
            .leases()
            .release_conn(&self.session_id, &self.holder, &self.conn_id);
        let _ = self.host.sessions().detach(&self.session_id);
    }
}

/// 供本地终端 WS 与 Mesh Session 网关共用的 PTY WebSocket 升级入口。
///
/// - 令牌含 `terminal_write` 时优先重连接续 `reconnect_claim_conn`（同 holder 直接接续）；若已有其他设备控制者则温和降级为 `observe`（只读）；
/// - 成功拿到控制权且会话处于 `Suspended`（D4 断线保活挂起态）时自动 `resume`；
/// - 终端连接存活期间每 15s 心跳自动续租，避免长会话 60s 后控制权过期。
pub(crate) fn upgrade_terminal_ws<F>(
    host: Arc<HostRuntime>,
    id: String,
    claims: SessionTokenClaims,
    ws: WebSocketUpgrade,
    on_upgraded: F,
) -> Result<Response, ApiError>
where
    F: FnOnce(&str),
{
    let holder = holder_of(&claims);
    // P0-13：每次终端 WS 升级分配唯一连接 ID，租约绑定 (holder, conn_id)，
    // 同一设备的多个终端连接互不覆盖，单个连接断开不会误释放其它连接的控制权/观察者身份。
    static TERMINAL_CONN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let conn_id = format!(
        "conn-{}-{}",
        std::process::id(),
        TERMINAL_CONN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let view = host.sessions().get(&id)?;
    host.sessions().attach(&id)?;
    let lease_guard = TerminalLeaseGuard {
        host: Arc::clone(&host),
        session_id: id.clone(),
        holder: holder.clone(),
        conn_id: conn_id.clone(),
    };
    let now = now_ms();
    if claims.permissions.contains(&HostPermission::TerminalWrite) {
        match host
            .leases()
            .reconnect_claim_conn(&id, &holder, &conn_id, now)
        {
            Ok(_) => {
                if view.state == SessionState::Suspended {
                    let _ = host.sessions().resume(&id);
                }
            }
            Err(mobihop_host::HostError::Conflict(_)) => {
                // 另一台设备正在控制：温和降级为只读观察者。
                host.leases().observe_conn(&id, &holder, &conn_id, now)?;
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        host.leases().observe_conn(&id, &holder, &conn_id, now)?;
    }
    on_upgraded(&holder);
    let (history, receiver) = host.sessions().subscribe(&id)?;
    let cols = view.cols.unwrap_or(mobihop_host::pty::DEFAULT_COLS);
    let rows = view.rows.unwrap_or(mobihop_host::pty::DEFAULT_ROWS);
    Ok(ws.on_upgrade(move |socket| {
        terminal_loop(
            socket,
            host,
            id,
            holder,
            conn_id,
            claims,
            history,
            receiver,
            cols,
            rows,
            lease_guard,
        )
    }))
}

fn holder_of(claims: &SessionTokenClaims) -> String {
    claims
        .device_id
        .clone()
        .unwrap_or_else(|| format!("token-{}", claims.nonce))
}

#[allow(clippy::too_many_arguments)]
async fn terminal_loop(
    mut socket: WebSocket,
    host: Arc<HostRuntime>,
    session_id: String,
    holder: String,
    conn_id: String,
    claims: SessionTokenClaims,
    history: Vec<u8>,
    mut receiver: tokio::sync::broadcast::Receiver<SessionOutput>,
    cols: u16,
    rows: u16,
    lease_guard: TerminalLeaseGuard,
) {
    let _lease_guard = lease_guard;
    let open = PtyFrame::Open {
        session_id: session_id.clone(),
        cols,
        rows,
    };
    if socket
        .send(Message::Text(open.to_json().into()))
        .await
        .is_err()
    {
        return;
    }
    if !history.is_empty()
        && socket
            .send(Message::Text(PtyFrame::data(&history).to_json().into()))
            .await
            .is_err()
    {
        return;
    }

    // 已经是终态的会话不会再有输出事件：直接回 Close，避免客户端等心跳。
    let state = host
        .sessions()
        .get(&session_id)
        .map(|view| view.state)
        .unwrap_or(mobihop_host::SessionState::Terminated);
    if !state.is_active() {
        let frame = PtyFrame::Close { exit_code: None };
        let _ = socket.send(Message::Text(frame.to_json().into())).await;
        return;
    }

    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    heartbeat.tick().await;
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                let now = now_ms();
                // Phase 2：15s 心跳复查 token 过期 / 撤销，避免长连接把 10 分钟令牌变成永久权限。
                if let Err(err) = host.verify_claims_live(&claims, now) {
                    let frame = PtyFrame::error(
                        "token_invalid",
                        format!("Session Token 已失效: {err}（{}）", err.code()),
                    );
                    let _ = socket.send(Message::Text(frame.to_json().into())).await;
                    break;
                }
                // 存活的终端控制者随 15s 心跳幂等续租，防止 60s 后无故失锁：
                // 只严格续本连接 (holder, conn_id) 的租约（绝不抢同 holder 的新连接）；
                // 若当前会话没有控制器（旧连接断开/租约过期），本连接自动恢复控制权。
                if claims.permits(HostPermission::TerminalWrite) {
                    if host
                        .leases()
                        .owns_conn(&session_id, &holder, &conn_id, now)
                    {
                        let _ = host.leases().claim_conn(&session_id, &holder, &conn_id, now);
                    } else if host.leases().view(&session_id, now).controller.is_none() {
                        let _ = host
                            .leases()
                            .reconnect_claim_conn(&session_id, &holder, &conn_id, now);
                    }
                }
                let frame = PtyFrame::Heartbeat { at_ms: now };
                if socket.send(Message::Text(frame.to_json().into())).await.is_err() {
                    break;
                }
            }
            event = receiver.recv() => {
                match event {
                    Ok(SessionOutput::Data(bytes)) => {
                        if socket.send(Message::Text(PtyFrame::data(&bytes).to_json().into())).await.is_err() {
                            break;
                        }
                    }
                    Ok(SessionOutput::Stderr(bytes)) => {
                        let frame = PtyFrame::stream_data(&bytes, "stderr");
                        if socket.send(Message::Text(frame.to_json().into())).await.is_err() {
                            break;
                        }
                    }
                    Ok(SessionOutput::Exit(exit)) => {
                        let frame = PtyFrame::Close { exit_code: exit.and_then(|e| e.code) };
                        let _ = socket.send(Message::Text(frame.to_json().into())).await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        let frame = PtyFrame::error(
                            "backpressure",
                            format!("客户端落后 {skipped} 块输出；请重新附着以拿到回放缓冲"),
                        );
                        if socket.send(Message::Text(frame.to_json().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let reply = handle_terminal_frame(&host, &session_id, &holder, &conn_id, &claims, text.as_str()).await;
                        if let Some(frame) = reply {
                            if socket.send(Message::Text(frame.to_json().into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Binary(_))) => {
                        let frame = PtyFrame::error("invalid_frame", "终端只接受 JSON 文本帧");
                        if socket.send(Message::Text(frame.to_json().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

async fn handle_terminal_frame(
    host: &HostRuntime,
    session_id: &str,
    holder: &str,
    conn_id: &str,
    claims: &SessionTokenClaims,
    text: &str,
) -> Option<PtyFrame> {
    let frame = match PtyFrame::from_json(text) {
        Ok(frame) => frame,
        Err(err) => {
            return Some(PtyFrame::error("invalid_frame", err.to_string()));
        }
    };
    match frame {
        PtyFrame::Input { data } => {
            // 先看 token 权限，再看租约：两层都必须通过。
            if !claims.permits(HostPermission::TerminalWrite) {
                return Some(PtyFrame::error(
                    "permission_denied",
                    "该 Session Token 没有 terminal_write 权限（只读观察者不能写终端）",
                ));
            }
            if let Err(err) =
                host.leases()
                    .authorize_input_conn(session_id, holder, conn_id, now_ms())
            {
                return Some(PtyFrame::error("permission_denied", err.to_string()));
            }
            let bytes = match PtyFrame::decode_payload(&data) {
                Ok(bytes) => bytes,
                Err(err) => return Some(PtyFrame::error("invalid_frame", err.to_string())),
            };
            match host.sessions().write_input(session_id, &bytes).await {
                Ok(()) => None,
                Err(err) => match err {
                    mobihop_host::HostError::Exhausted(message) => {
                        Some(PtyFrame::error("resource_exhausted", message))
                    }
                    other => Some(PtyFrame::error(other.code(), other.to_string())),
                },
            }
        }
        PtyFrame::Resize { cols, rows } => {
            // Phase 2：只有持有 terminal_write 的控制者才能调整终端尺寸。
            if !claims.permits(HostPermission::TerminalWrite) {
                return Some(PtyFrame::error(
                    "permission_denied",
                    "该 Session Token 没有 terminal_write 权限（只读观察者不能调整终端尺寸）",
                ));
            }
            if let Err(err) =
                host.leases()
                    .authorize_input_conn(session_id, holder, conn_id, now_ms())
            {
                return Some(PtyFrame::error("permission_denied", err.to_string()));
            }
            // 同尺寸重复 resize 直接幂等忽略，避免重复 SIGWINCH 触发 TUI 反复重绘抖动。
            if host
                .sessions()
                .get(session_id)
                .is_ok_and(|view| view.cols == Some(cols) && view.rows == Some(rows))
            {
                return None;
            }
            match host.sessions().resize(session_id, cols, rows) {
                Ok(()) => None,
                Err(err) => Some(PtyFrame::error(err.code(), err.to_string())),
            }
        }
        PtyFrame::Heartbeat { .. } => Some(PtyFrame::Heartbeat { at_ms: now_ms() }),
        other => Some(PtyFrame::error(
            "unsupported_frame",
            format!("客户端不应发送 {other:?} 帧"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Web 反代
// ---------------------------------------------------------------------------

async fn list_webproxies(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = host(&state)?;
    Ok(Json(serde_json::json!({
        "proxies": host.webproxies().list(),
    })))
}

async fn start_webproxy(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<WebProxyStartRequest>,
) -> Result<Json<mobihop_host::WebProxyView>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    // C-7（决策 D2）：反代把本机回环端口暴露给会话，属高危操作 —— 同样走审批闸门。
    if let Err(error) = state.host_operation_gate(
        "host.webproxy.start",
        "本机控制台请求开启 Web 反向代理（将暴露本机回环端口），需要人工审批",
    ) {
        audit_op_timed(
            &state,
            "host.webproxy.start",
            "pending-approval",
            None,
            bearer_principal(),
            Some(error.to_string()),
            started,
        );
        return Err(error);
    }
    if let Some(id) = body.owner_session_id.as_deref() {
        host.sessions().get(id)?;
    }
    let view = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: body.target,
                label: body.label,
            },
            body.owner_session_id.as_deref(),
        )
        .await?;
    audit_op_timed(
        &state,
        "host.webproxy.start",
        "done",
        None,
        bearer_principal(),
        Some(format!("proxy={} port={}", view.id, view.port)),
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("Web 反代已启动: {} → {}", view.id, view.target),
        Some(serde_json::json!({ "port": view.port }).to_string()),
    );
    Ok(Json(view))
}

// ---------------------------------------------------------------------------
// 控制租约看门狗（任务书 §5.1 / D-P2-02）
// ---------------------------------------------------------------------------

/// 看门狗轮询周期（毫秒）。
const LEASE_WATCHDOG_TICK_MS: u64 = 250;

/// 正在被看门狗处置的会话（防止多轮 tick 重复处置同一会话）。
fn loss_inflight() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static INFLIGHT: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    INFLIGHT.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// 占用「正在处置」标记；已经被别的任务占用时返回 `None`。
fn begin_loss(session_id: &str) -> Option<LossGuard> {
    let mut set = loss_inflight().lock().unwrap_or_else(|e| e.into_inner());
    set.insert(session_id.to_string())
        .then(|| LossGuard(session_id.to_string()))
}

struct LossGuard(String);

impl Drop for LossGuard {
    fn drop(&mut self) {
        loss_inflight()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// 失联原因（决定第一条审计动作名）。
#[derive(Clone, Copy, Debug)]
enum LossCause {
    LeaseExpired,
    MaxRuntime,
}

impl LossCause {
    fn audit_action(self) -> &'static str {
        match self {
            LossCause::LeaseExpired => "host.session.lease_expired",
            LossCause::MaxRuntime => "host.session.max_runtime_exceeded",
        }
    }

    fn label(self) -> &'static str {
        match self {
            LossCause::LeaseExpired => "控制租约已过期",
            LossCause::MaxRuntime => "已超过最大任务时长",
        }
    }
}

/// 看门狗主循环：每轮检查过期租约与超时任务。
pub(crate) async fn lease_watchdog_loop(state: Arc<ApiState>) {
    let mut last_idle_sweep: Option<Instant> = None;
    loop {
        tokio::time::sleep(Duration::from_millis(LEASE_WATCHDOG_TICK_MS)).await;
        let Ok(host) = state.host_runtime() else {
            continue;
        };
        let now = now_ms();
        for view in host.sessions().list() {
            // `SAFE_DETACHED` 失联后会停在 `suspended` 等重新接管；最大运行时长
            // 仍必须对它生效（有界，不允许无限期后台运行）。
            if !matches!(
                view.state,
                SessionState::Created | SessionState::Running | SessionState::Suspended
            ) {
                continue;
            }
            let Some(limit) = view.max_runtime_ms else {
                continue;
            };
            if now.saturating_sub(view.created_at_ms) < limit {
                continue;
            }
            tokio::spawn(enforce_loss(
                Arc::clone(&state),
                view.id.clone(),
                LossCause::MaxRuntime,
            ));
        }
        for grant in host.leases().take_expired(now) {
            tokio::spawn(enforce_loss(
                Arc::clone(&state),
                grant.session_id,
                LossCause::LeaseExpired,
            ));
        }
        // 周期回收空闲 WebProxy（P1-8②）：30s 节流一次，避免每个 tick 扫描/停止。
        if last_idle_sweep.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
            let stopped = host
                .stop_idle_webproxies(mobihop_host::webproxy::IDLE_TIMEOUT_MS)
                .await;
            if !stopped.is_empty() {
                state.record_event(
                    EventKind::Agent,
                    Severity::Info,
                    format!("已回收 {} 个长期空闲的 Web 反代", stopped.len()),
                    None,
                );
            }
            last_idle_sweep = Some(Instant::now());
        }
    }
}

/// 失联处置：`LEASE_BOUND` 停输入 → cancel → 宽限期 → 终止进程树；
/// `SAFE_DETACHED` 只挂起、保留进程，等待重新接管或达到最大运行时长。
async fn enforce_loss(state: Arc<ApiState>, session_id: String, cause: LossCause) {
    let Some(_guard) = begin_loss(&session_id) else {
        return;
    };
    let Ok(host) = state.host_runtime() else {
        return;
    };
    let Ok(view) = host.sessions().get(&session_id) else {
        return;
    };
    if !view.state.is_active() {
        return;
    }

    // 任务书 §5.1：`SAFE_DETACHED` 只在「租约过期」时保留进程；
    // 达到最大运行时长时仍必须终止（有界，不允许无限期后台运行）。
    if matches!(cause, LossCause::LeaseExpired)
        && view.disconnect_policy == mobihop_host::DisconnectPolicy::SafeDetached
    {
        let suspended = match host.sessions().suspend(&session_id) {
            Ok(view) => view,
            Err(_) => return,
        };
        audit_op(
            &state,
            cause.audit_action(),
            "done",
            Some(&session_id),
            Principal::local_token("lease-watchdog"),
            Some(format!("policy={}", suspended.disconnect_policy.as_str())),
        );
        audit_op(
            &state,
            "host.session.suspended",
            "done",
            Some(&session_id),
            Principal::local_token("lease-watchdog"),
            Some(format!(
                "SAFE_DETACHED：保留进程，等待重新接管或 maxRuntimeMs={:?}",
                suspended.max_runtime_ms
            )),
        );
        state.record_event(
            EventKind::Agent,
            Severity::Warn,
            format!("SAFE_DETACHED：会话 {session_id} 失联后保持运行（禁止新远程控制）"),
            Some(
                serde_json::json!({ "sessionId": session_id, "policy": "safe_detached" })
                    .to_string(),
            ),
        );
        return;
    }

    let suspended = match host.sessions().suspend(&session_id) {
        Ok(view) => view,
        Err(_) => return,
    };
    let reason = format!("{}({})", cause.label(), suspended.state.as_str());
    audit_op(
        &state,
        cause.audit_action(),
        "done",
        Some(&session_id),
        Principal::local_token("lease-watchdog"),
        Some(reason.clone()),
    );
    audit_op(
        &state,
        "host.session.suspended",
        "done",
        Some(&session_id),
        Principal::local_token("lease-watchdog"),
        Some(reason),
    );
    state.record_event(
        EventKind::Agent,
        Severity::Warn,
        format!("失联处置：会话已挂起并停止接受新指令: {}", session_id),
        Some(
            serde_json::json!({ "sessionId": session_id, "cause": cause.audit_action() })
                .to_string(),
        ),
    );

    audit_op(
        &state,
        "host.session.cancel_requested",
        "done",
        Some(&session_id),
        Principal::local_token("lease-watchdog"),
        None,
    );
    match host.sessions().cancel(&session_id).await {
        Ok(()) => {
            audit_op(
                &state,
                "host.session.cancel_acknowledged",
                "done",
                Some(&session_id),
                Principal::local_token("lease-watchdog"),
                Some("cancel signal accepted".into()),
            );
        }
        Err(error) => {
            audit_op(
                &state,
                "host.session.cancel_failed",
                "failed",
                Some(&session_id),
                Principal::local_token("lease-watchdog"),
                Some(error.to_string()),
            );
        }
    }

    tokio::time::sleep(Duration::from_millis(host.config().cancel_grace_ms.max(1))).await;
    let Ok(view) = host.sessions().get(&session_id) else {
        return;
    };
    if view.state == SessionState::Terminated {
        return;
    }
    // 最大运行时长是**硬上限**：即使控制权在宽限期内恢复也必须终止
    // （否则 watchdog 每轮「挂起 → cancel → 宽限期内 resume」循环，
    // SAFE_DETACHED 会话永远到不了 Expired，进程树无限期存活）。
    let control_restored = matches!(cause, LossCause::LeaseExpired)
        && host
            .leases()
            .view(&session_id, now_ms())
            .controller
            .is_some();
    if control_restored {
        if view.state == SessionState::Suspended && host.sessions().resume(&session_id).is_ok() {
            audit_op(
                &state,
                "host.session.resumed",
                "done",
                Some(&session_id),
                Principal::local_token("lease-watchdog"),
                Some("controller re-attached during grace".into()),
            );
            state.record_event(
                EventKind::Agent,
                Severity::Info,
                format!("会话 {} 在宽限期内恢复控制", session_id),
                None,
            );
        }
        return;
    }

    let exited_before = view.exit.is_some();
    let expired = match host.sessions().expire(&session_id) {
        Ok(view) => view,
        Err(error) => {
            audit_op(
                &state,
                "host.session.cancel_failed",
                "failed",
                Some(&session_id),
                Principal::local_token("lease-watchdog"),
                Some(error.to_string()),
            );
            return;
        }
    };
    let action = if exited_before {
        "host.session.process_exited"
    } else {
        "host.session.process_terminated"
    };
    // 终止/过期后完整回收会话资源（ACP 条目、归属本会话的反代、租约与 Session Token）。
    host.cleanup_session_resources(&session_id).await;
    audit_op(
        &state,
        action,
        "done",
        Some(&session_id),
        Principal::local_token("lease-watchdog"),
        Some(format!("state={}", expired.state.as_str())),
    );
    state.record_event(
        EventKind::Agent,
        Severity::Warn,
        format!(
            "会话 {} 失联处置完成（终态 {}）",
            session_id,
            expired.state.as_str()
        ),
        Some(
            serde_json::json!({ "sessionId": session_id, "state": expired.state.as_str() })
                .to_string(),
        ),
    );
}

async fn stop_webproxy(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    let host = host(&state)?;
    let view = host.webproxies().stop(&id).await?;
    audit_op_timed(
        &state,
        "host.webproxy.stop",
        "done",
        None,
        bearer_principal(),
        Some(format!("proxy={}", view.id)),
        started,
    );
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("Web 反代已停止: {}", view.id),
        None,
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}
