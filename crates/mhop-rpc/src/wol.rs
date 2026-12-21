//! 远程开机（Wake-on-LAN）控制接口契约与 `/api/v1/wol/*` 路由。
//!
//! 设计要点：
//! - 目标关机后节点已停止，唤醒指令必须发给**同局域网常开辅助设备**，由其发送二层广播魔术包；
//! - 控制器只把目标 NodeId 交给辅助设备，**不接受任意 MAC 作为远程唤醒参数**；
//! - 开机信息链接（`mobihop://wake/v1/...`）只在创建时返回一次，响应带 `Cache-Control: no-store`；
//! - 响应永不包含 `grantSecret` / `grantHash`；
//! - 状态只能来自真实检测：`unknown` 不得显示成通过。

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::server::{authorize, ApiError, ApiState};

/// 开机信息链接前缀（不复用 `mobihop://join/v1/...`，避免与入网 PSK 链接混淆）。
pub const WAKE_LINK_PREFIX: &str = "mobihop://wake/v1/";
/// 开机信息链接最大长度（字节）。
pub const WAKE_LINK_MAX_LEN: usize = 4096;

/// `wol/*` 0x07 方法的错误码（与 JSON-RPC 既有错误码兼容并扩展）。
pub mod rpc_codes {
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    pub const PERMISSION_DENIED: i64 = -32000;
    /// 触发速率限制（同一目标 10 秒 1 次 / 同一调用方 1 分钟 10 次）。
    pub const RATE_LIMITED: i64 = -32029;
    /// 辅助设备未允许发送唤醒包。
    pub const HELPER_DISABLED: i64 = -32030;
    /// 辅助设备没有与目标同网段的接口。
    pub const SUBNET_REQUIRED: i64 = -32031;
    /// 辅助设备上没有该目标的登记。
    pub const UNKNOWN_TARGET: i64 = -32032;
    /// 授权存储损坏或不可读（失败关闭）。
    pub const STORE_CORRUPT: i64 = -32033;
}

/// 单项 WoL 检测状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WolCheckState {
    /// 检测到已开启。
    Enabled,
    /// 检测到明确关闭。
    Disabled,
    /// 硬件 / 驱动明确不支持。
    Unsupported,
    /// 命令不可用、输出无法解析或权限不足（**不得算通过**）。
    Unknown,
}

impl WolCheckState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

/// 汇总检测结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WolOverall {
    /// 三项检测均通过（仅真实检测通过才可能）。
    Ready,
    /// 有明确未开启项，需要用户按引导处理。
    NeedsAttention,
    /// 硬件 / 驱动明确不支持。
    Unsupported,
    /// 存在无法确认项（不得当作通过）。
    Unknown,
}

impl WolOverall {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NeedsAttention => "needs_attention",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

/// 单项检测结果（状态 + 人类可读依据）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolCheck {
    pub state: WolCheckState,
    pub detail: String,
}

impl WolCheck {
    pub fn new(state: WolCheckState, detail: impl Into<String>) -> Self {
        Self {
            state,
            detail: detail.into(),
        }
    }

    pub fn unknown(detail: impl Into<String>) -> Self {
        Self::new(WolCheckState::Unknown, detail)
    }
}

/// 网卡级检测摘要（出现在 `overview.interfaces[].wol`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolProbeSummary {
    pub magic_packet: WolCheckState,
    pub wake_armed: WolCheckState,
    pub fast_startup_disabled: WolCheckState,
    pub overall: WolOverall,
}

/// 可复制给用户的管理员 / 手动检查命令（仅文本，后端不自动执行）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolGuideCommands {
    pub inspect: String,
    pub fix_powercfg: String,
    pub fix_magic_packet: String,
    pub fix_fast_startup: String,
}

/// 网卡 WoL 能力探测结果（`POST /api/v1/wol/probe`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolProbeResult {
    pub interface_id: String,
    pub interface_name: String,
    pub checked_at_ms: u64,
    pub magic_packet: WolCheck,
    pub wake_armed: WolCheck,
    pub fast_startup_disabled: WolCheck,
    pub overall: WolOverall,
    /// `powercfg /a` 原文（解析失败时原样展示，不据此判通过）。
    #[serde(default)]
    pub sleep_states: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    pub commands: WolGuideCommands,
}

/// 本机可枚举到的网络接口。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolInterface {
    pub id: String,
    pub name: String,
    pub mac: String,
    pub ipv4: Option<String>,
    pub prefix: u8,
    pub broadcast: String,
    pub up: bool,
    pub wired: bool,
    #[serde(default)]
    pub gateway: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol: Option<WolProbeSummary>,
}

/// 目标（这台电脑）配置视图（**不含 secret**）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolTargetState {
    pub enabled: bool,
    pub interface_id: String,
    pub interface_name: String,
    pub mac_masked: String,
    pub helper_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub has_grant: bool,
    pub verified_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

/// 辅助设备已登记目标视图（不含 hash / secret）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolHelperRegistrationView {
    pub target_node_id: String,
    pub alias: String,
    pub mac_masked: String,
    pub same_subnet: bool,
    pub enabled: bool,
    pub allowed_controllers: Vec<String>,
    pub created_at_ms: u64,
    pub last_wake_at_ms: Option<u64>,
}

/// 本机作为辅助设备的视图。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolHelperState {
    pub enabled: bool,
    pub interface_name: Option<String>,
    pub allow_global_broadcast: bool,
    pub registrations: Vec<WolHelperRegistrationView>,
}

/// 一次唤醒尝试。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolAttempt {
    pub at_ms: u64,
    pub target_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// `sending` / `waiting` / `online` / `timeout` / `failed`。
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub test: bool,
}

/// 控制器侧已导入的可开机设备视图。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolTargetView {
    pub target_node_id: String,
    pub alias: String,
    pub mac_masked: String,
    pub helper_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_alias: Option<String>,
    pub helper_online: bool,
    pub online: bool,
    pub verified: bool,
    pub verified_at_ms: Option<u64>,
    pub last_attempt: Option<WolAttempt>,
    pub created_at_ms: u64,
}

/// `GET /api/v1/wol/overview` 响应。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolOverview {
    pub platform: String,
    pub can_probe: bool,
    pub can_send: bool,
    pub interfaces: Vec<WolInterface>,
    #[serde(default)]
    pub target: Option<WolTargetState>,
    #[serde(default)]
    pub helper: WolHelperState,
    #[serde(default)]
    pub targets: Vec<WolTargetView>,
    #[serde(default)]
    pub attempts: Vec<WolAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_note: Option<String>,
}

/// `POST /api/v1/wol/probe` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolProbeRequest {
    pub interface_id: String,
}

/// `POST /api/v1/wol/target/enable` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolTargetEnableRequest {
    pub interface_id: String,
    pub helper_node_id: String,
    #[serde(default)]
    pub hardware_confirmed: bool,
    #[serde(default)]
    pub alias: Option<String>,
}

/// `POST /api/v1/wol/helper/config` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolHelperConfigRequest {
    pub enabled: bool,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub allow_global_broadcast: Option<bool>,
}

/// `POST /api/v1/wol/grants` 响应：开机信息链接**只返回一次**。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolGrantResponse {
    pub grant_id: String,
    pub link: String,
    pub created_at_ms: u64,
}

/// `POST /api/v1/wol/targets` 请求（粘贴开机信息链接）。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolImportTargetRequest {
    pub link: String,
}

/// `POST /api/v1/wol/targets/{nodeId}/wake` 请求。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolWakeRequest {
    #[serde(default)]
    pub test: bool,
}

/// `POST /api/v1/wol/targets/{nodeId}/wake` 响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolWakeResponse {
    pub accepted: bool,
    pub target_node_id: String,
    pub helper_node_id: String,
    pub request_id: String,
    pub packets: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// `POST /api/v1/wol/test-send` 请求（仅本地测试发包，不证明能唤醒）。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolTestSendRequest {
    #[serde(default)]
    pub interface_id: Option<String>,
    pub mac: String,
}

/// `POST /api/v1/wol/test-send` 响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolTestSendResponse {
    pub sent: bool,
    pub packets: u32,
    pub interface: String,
    pub broadcast: String,
    pub mac_masked: String,
}

/// `GET /api/v1/wol/attempts` 响应。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolAttemptsResponse {
    pub attempts: Vec<WolAttempt>,
}

/// WoL 控制面错误（映射到 HTTP 状态码）。
#[derive(Debug, Clone, thiserror::Error)]
pub enum WolError {
    #[error("请求非法: {0}")]
    BadRequest(String),
    #[error("禁止访问: {0}")]
    Forbidden(String),
    #[error("资源不存在: {0}")]
    NotFound(String),
    #[error("资源冲突: {0}")]
    Conflict(String),
    #[error("请求过于频繁: {0}")]
    RateLimited(String),
    #[error("服务不可用: {0}")]
    Unavailable(String),
    #[error("辅助设备拒绝: {0}")]
    BadGateway(String),
    #[error("内部错误: {0}")]
    Internal(String),
}

impl From<WolError> for ApiError {
    fn from(err: WolError) -> Self {
        match err {
            WolError::BadRequest(m) => ApiError::BadRequest(m),
            WolError::Forbidden(m) => ApiError::Forbidden(m),
            WolError::NotFound(m) => ApiError::NotFound(m),
            WolError::Conflict(m) => ApiError::Conflict(m),
            WolError::RateLimited(m) => ApiError::TooManyRequests(m),
            WolError::Unavailable(m) => ApiError::Unavailable(m),
            WolError::BadGateway(m) => ApiError::BadGateway(m),
            WolError::Internal(m) => ApiError::Internal(m),
        }
    }
}

/// 远程开机后端（由节点侧注入；未注入时端点 503）。
#[async_trait::async_trait]
pub trait WolControl: Send + Sync {
    async fn overview(&self) -> Result<WolOverview, WolError>;
    async fn probe(&self, request: WolProbeRequest) -> Result<WolProbeResult, WolError>;
    async fn target_enable(&self, request: WolTargetEnableRequest)
        -> Result<WolOverview, WolError>;
    async fn target_disable(&self) -> Result<WolOverview, WolError>;
    async fn create_grant(&self) -> Result<WolGrantResponse, WolError>;
    async fn revoke_grant(&self, id: &str) -> Result<WolOverview, WolError>;
    async fn import_target(&self, request: WolImportTargetRequest)
        -> Result<WolOverview, WolError>;
    async fn remove_target(&self, node_id: &str) -> Result<WolOverview, WolError>;
    async fn wake(
        &self,
        node_id: &str,
        request: WolWakeRequest,
    ) -> Result<WolWakeResponse, WolError>;
    async fn attempts(&self) -> Result<WolAttemptsResponse, WolError>;
    async fn test_send(&self, request: WolTestSendRequest)
        -> Result<WolTestSendResponse, WolError>;
    async fn helper_config(&self, request: WolHelperConfigRequest)
        -> Result<WolOverview, WolError>;
    async fn remove_helper_target(&self, node_id: &str) -> Result<WolOverview, WolError>;
    async fn remove_helper_controller(
        &self,
        target_node_id: Option<&str>,
        controller_node_id: &str,
    ) -> Result<WolOverview, WolError>;
}

/// 取 WoL 后端（未注入 ⇒ 503）。
fn wol_backend(state: &ApiState) -> Result<std::sync::Arc<dyn WolControl>, ApiError> {
    state
        .wol_backend()
        .ok_or_else(|| ApiError::Unavailable("当前节点未接入远程开机后端（WoL 不可用）".into()))
}

/// 挂到控制 API 上的路由。
pub fn router() -> Router<std::sync::Arc<ApiState>> {
    Router::new()
        .route("/api/v1/wol/overview", get(get_overview))
        .route("/api/v1/wol/probe", post(post_probe))
        .route("/api/v1/wol/target/enable", post(post_target_enable))
        .route("/api/v1/wol/target/disable", post(post_target_disable))
        .route("/api/v1/wol/grants", post(post_grants))
        .route("/api/v1/wol/grants/{id}", delete(delete_grant))
        .route("/api/v1/wol/targets", post(post_targets))
        .route("/api/v1/wol/targets/{node_id}", delete(delete_target))
        .route("/api/v1/wol/targets/{node_id}/wake", post(post_wake))
        .route("/api/v1/wol/attempts", get(get_attempts))
        .route("/api/v1/wol/test-send", post(post_test_send))
        .route("/api/v1/wol/helper/config", post(post_helper_config))
        .route(
            "/api/v1/wol/helper/targets/{node_id}",
            delete(delete_helper_target),
        )
        // 文档契约路径：`DELETE /api/v1/wol/helper/controllers/{nodeId}?target=<targetNodeId>`。
        .route(
            "/api/v1/wol/helper/controllers/{node_id}",
            delete(delete_helper_controller_flat),
        )
        .route(
            "/api/v1/wol/helper/targets/{node_id}/controllers/{controller_node_id}",
            delete(delete_helper_controller_nested),
        )
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    if body.is_empty() {
        // 允许空请求体（例如 `POST /wol/grants`、`/wol/target/disable`、`/wol/targets/{id}/wake`）。
        return serde_json::from_str("{}")
            .map_err(|e| ApiError::BadRequest(format!("请求体解析失败: {e}")));
    }
    serde_json::from_slice(body).map_err(|e| ApiError::BadRequest(format!("请求体解析失败: {e}")))
}

fn no_store<T: Serialize>(value: T) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response()
}

async fn get_overview(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(backend.overview().await?))
}

async fn post_probe(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WolProbeResult>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    let request: WolProbeRequest = parse_body(&body)?;
    Ok(Json(backend.probe(request).await?))
}

async fn post_target_enable(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    let request: WolTargetEnableRequest = parse_body(&body)?;
    Ok(Json(backend.target_enable(request).await?))
}

async fn post_target_disable(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(backend.target_disable().await?))
}

async fn post_grants(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    // 开机信息链接等同允许开机的权限：只在创建时返回一次，禁止缓存。
    Ok(no_store(backend.create_grant().await?))
}

async fn delete_grant(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(backend.revoke_grant(&id).await?))
}

async fn post_targets(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    let request: WolImportTargetRequest = parse_body(&body)?;
    Ok(no_store(backend.import_target(request).await?))
}

async fn delete_target(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(backend.remove_target(&node_id).await?))
}

async fn post_wake(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    body: Bytes,
) -> Result<Json<WolWakeResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    let request: WolWakeRequest = parse_body(&body)?;
    Ok(Json(backend.wake(&node_id, request).await?))
}

async fn get_attempts(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<WolAttemptsResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(backend.attempts().await?))
}

async fn post_test_send(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WolTestSendResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    let request: WolTestSendRequest = parse_body(&body)?;
    Ok(Json(backend.test_send(request).await?))
}

async fn post_helper_config(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    let request: WolHelperConfigRequest = parse_body(&body)?;
    Ok(Json(backend.helper_config(request).await?))
}

async fn delete_helper_target(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(backend.remove_helper_target(&node_id).await?))
}

#[derive(Debug, Default, Deserialize)]
struct HelperControllerQuery {
    #[serde(default)]
    target: Option<String>,
}

async fn delete_helper_controller_flat(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Query(query): Query<HelperControllerQuery>,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(
        backend
            .remove_helper_controller(query.target.as_deref(), &node_id)
            .await?,
    ))
}

async fn delete_helper_controller_nested(
    State(state): State<std::sync::Arc<ApiState>>,
    headers: HeaderMap,
    Path((node_id, controller_node_id)): Path<(String, String)>,
) -> Result<Json<WolOverview>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = wol_backend(&state)?;
    Ok(Json(
        backend
            .remove_helper_controller(Some(&node_id), &controller_node_id)
            .await?,
    ))
}

/// 校验状态码辅助（测试与调用方共用）。
pub fn status_for_error(err: &WolError) -> StatusCode {
    match err {
        WolError::BadRequest(_) => StatusCode::BAD_REQUEST,
        WolError::Forbidden(_) => StatusCode::FORBIDDEN,
        WolError::NotFound(_) => StatusCode::NOT_FOUND,
        WolError::Conflict(_) => StatusCode::CONFLICT,
        WolError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
        WolError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        WolError::BadGateway(_) => StatusCode::BAD_GATEWAY,
        WolError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}
