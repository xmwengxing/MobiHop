//! 迭代 5：云控制台 REST API（`/api/v1/*`）。
//!
//! 鉴权分层（**服务端强制**，前端隐藏不构成边界）：
//!
//! | 端点 | 鉴权方式 |
//! |---|---|
//! | `POST /register`、`POST /heartbeat` | 设备 Ed25519 签名（无 Cookie；节点出站拉取） |
//! | `POST /auth/*`、`GET /health`、`GET /bootstrap-status` | 公开（登录本身；健康检查只返回最小信息） |
//! | 其余 `/api/v1/*` | 会话 Cookie + `X-CSRF-Token`（写操作）+ RBAC |
//!
//! CSRF 采用**双提交**：会话建立时下发 `csrf_token`（`GET /auth/me` 返回），
//! 所有 `POST/PUT/PATCH/DELETE` 必须带 `X-CSRF-Token`，服务端与会话绑定值比对。
//! 设备端（`/register`、`/heartbeat`）不带 Cookie，因此不受 CSRF 影响。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Extension, Json, Router};
use mobihop_proto::{
    AclAction, AclRule, ControlError as ProtoControlError, HeartbeatRequest, RegisterRequest,
};
use serde::{Deserialize, Serialize};

use mobihop_crypto::identity::IdentityKey;

use crate::auth::{AuthError, AuthStore, Principal, Role};
use crate::console::{self, ConsoleError, ConsoleStore};
use crate::service::{ControlError, ControlService};

/// 会话 Cookie 名（`Secure` 由部署决定：HTTPS 后置恒开）。
pub const SESSION_COOKIE: &str = "mh_session";

/// 统一错误体（与 `mobihop-proto::ControlError` 同形：`{code, message}`）。
#[derive(Debug, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

fn auth_response(e: AuthError) -> Response {
    let (status, code) = match &e {
        AuthError::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthError::Expired => (StatusCode::UNAUTHORIZED, "session_expired"),
        AuthError::Forbidden { .. } => (StatusCode::FORBIDDEN, "forbidden"),
        AuthError::Csrf => (StatusCode::FORBIDDEN, "csrf_failed"),
        AuthError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        AuthError::BadCredentials => (StatusCode::UNAUTHORIZED, "bad_credentials"),
        AuthError::MustChangePassword => (StatusCode::FORBIDDEN, "must_change_password"),
        AuthError::Disabled => (StatusCode::FORBIDDEN, "account_disabled"),
        AuthError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
        AuthError::Store(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    (
        status,
        Json(ApiError {
            code: code.to_string(),
            message: e.to_string(),
        }),
    )
        .into_response()
}

fn console_response(e: ConsoleError) -> Response {
    let (status, code) = match &e {
        ConsoleError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        ConsoleError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
        ConsoleError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
        ConsoleError::Db(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    (
        status,
        Json(ApiError {
            code: code.to_string(),
            message: e.to_string(),
        }),
    )
        .into_response()
}

/// 解析 16 位十六进制 NodeId（本地实现，避免控制面反向依赖 node crate）。
pub fn parse_node_id(hex: &str) -> Option<mobihop_proto::NodeId> {
    crate::store::parse_node_id_str(hex)
}

impl From<ControlError> for ApiError {
    fn from(e: ControlError) -> Self {
        let code = match &e {
            ControlError::Auth => "auth_failed",
            ControlError::NotFound(_) => "not_found",
            ControlError::BadRequest(_) => "bad_request",
            ControlError::Store(crate::store::StoreError::DeviceNotFound(_)) => "not_found",
            ControlError::Store(crate::store::StoreError::DeviceExists(_)) => "already_exists",
            ControlError::Store(crate::store::StoreError::IpConflict(_)) => "ip_conflict",
            ControlError::Store(crate::store::StoreError::PoolExhausted) => "pool_exhausted",
            ControlError::Store(crate::store::StoreError::AclSign(_)) => "acl_sign_failed",
            ControlError::Store(_) => "storage_error",
        };
        Self {
            code: code.to_string(),
            message: e.to_string(),
        }
    }
}

/// 服务层错误的精确 HTTP 状态映射（签名失败 / 存储故障返回 500，绝不伪装成 409 冲突）。
fn control_error_response(e: ControlError) -> Response {
    let status = match &e {
        ControlError::NotFound(_)
        | ControlError::Store(crate::store::StoreError::DeviceNotFound(_)) => StatusCode::NOT_FOUND,
        ControlError::BadRequest(_) => StatusCode::BAD_REQUEST,
        ControlError::Auth => StatusCode::UNAUTHORIZED,
        ControlError::Store(
            crate::store::StoreError::DeviceExists(_)
            | crate::store::StoreError::IpConflict(_)
            | crate::store::StoreError::PoolExhausted
            | crate::store::StoreError::NotApproved(_)
            | crate::store::StoreError::InvalidIp(_),
        ) => StatusCode::CONFLICT,
        ControlError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(ApiError::from(e))).into_response()
}

/// 全部依赖（axum `State`）。
pub struct ApiState {
    pub service: Arc<ControlService>,
    pub auth: Arc<AuthStore>,
    pub console: Arc<ConsoleStore>,
    /// 控制面权威签名密钥（与 ACL 签发同一把；用于签名远程动作）。
    pub issuer: IdentityKey,
    /// 迭代 6：全局请求限速（按会话摘要，防止凭据 Stuffing / 脚本刷接口）。
    /// 60 秒窗口内每个会话最多 600 次请求（正常 UI 远低于此）。
    pub rate_limiter: Arc<crate::auth::RateLimiter>,
    /// 首启引导未完成时只允许本机访问。
    pub bootstrap_only: bool,
}

/* ------------------------------------------------------------------ */
/* 中间件                                                              */
/* ------------------------------------------------------------------ */

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
    }
    None
}

fn is_write(method: &axum::http::Method) -> bool {
    !matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    )
}

/// 首启引导未完成时是否拒绝非回环来源。
///
/// 动态读取 `bootstrap_required`：完成首次改密后立即解除（无需重启控制面）；
/// 数据库读取失败回退到启动期快照（保留启动时限制，fail-closed 倾向）。
fn bootstrap_remote_denied(state: &ApiState, req: &Request) -> bool {
    let bootstrap_active = state
        .auth
        .bootstrap_required()
        .unwrap_or(state.bootstrap_only);
    if !bootstrap_active {
        return false;
    }
    !req.extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().is_loopback())
        .unwrap_or(false)
}

/// 会话鉴权 + CSRF + 首启引导闸门。
async fn require_session(
    State(state): State<Arc<ApiState>>,
    mut req: Request,
    next: Next,
) -> Response {
    // 首启引导未完成：只允许本机（回环）访问，避免「公网 + 默认凭据」窗口。
    if bootstrap_remote_denied(&state, &req) {
        return auth_response(AuthError::Unauthenticated);
    }
    let Some(token) = cookie_value(req.headers(), SESSION_COOKIE) else {
        return auth_response(AuthError::Unauthenticated);
    };
    let principal = match state.auth.authenticate(&token) {
        Ok(p) => p,
        Err(e) => return auth_response(e),
    };
    // 迭代 6：全局请求限速（按会话摘要）。超限返回 429 + Retry-After。
    if !state.rate_limiter.allow(&principal.session_digest) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("60"),
            )],
            Json(ApiError::new("rate_limited", "请求过于频繁，请稍后再试")),
        )
            .into_response();
    }
    if is_write(req.method()) {
        let provided = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if principal.csrf_token.is_empty() || provided != principal.csrf_token {
            return auth_response(AuthError::Csrf);
        }
        if principal.must_change {
            return auth_response(AuthError::MustChangePassword);
        }
    }
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/* ------------------------------------------------------------------ */
/* 路由                                                                */
/* ------------------------------------------------------------------ */

/// 构造 API 路由。
///
/// `ui` 必须是**不带状态**的静态资源路由（SPA 回退），由调用方用 `Router::new().fallback(...)`
/// 构造；与 API 路由合并后统一 `.with_state`。
pub fn build_router(
    service: Arc<ControlService>,
    state: Arc<ApiState>,
    ui: Router<Arc<ApiState>>,
) -> Router {
    let public = Router::new()
        .route("/api/v1/register", post(register))
        .route("/api/v1/heartbeat", post(heartbeat))
        .route("/api/v1/commands/result", post(command_result))
        .route("/api/v1/health", get(health))
        .route("/api/v1/bootstrap-status", get(bootstrap_status))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/me", get(me))
        // 改密：**必须对 `must_change` 会话放行**（那正是解除该状态的唯一路径），
        // 因此放在无闸门的一层；函数内部自行校验会话，并要求知道当前口令。
        .route("/api/v1/auth/password", post(change_password_self));

    let guarded = Router::new()
        .route("/api/v1/auth/users", get(list_users).post(create_user))
        .route("/api/v1/auth/users/{id}", patch(patch_user))
        .route("/api/v1/dashboard/summary", get(dashboard_summary))
        .route("/api/v1/devices", get(list_devices))
        .route(
            "/api/v1/devices/{node_id}",
            patch(patch_device).get(device_detail),
        )
        .route("/api/v1/devices/{node_id}/approve", post(approve))
        .route("/api/v1/devices/{node_id}/revoke", post(revoke))
        .route("/api/v1/devices/{node_id}/logs", get(device_logs))
        .route("/api/v1/devices/{node_id}/commands", get(list_commands))
        .route("/api/v1/networks", get(list_networks).post(create_network))
        .route("/api/v1/networks/{id}", get(network_detail))
        .route(
            "/api/v1/enrollment-tokens",
            get(list_tokens).post(create_token),
        )
        .route("/api/v1/enrollment-tokens/{id}/revoke", post(revoke_token))
        .route(
            "/api/v1/commands",
            get(list_all_commands).post(create_command),
        )
        .route("/api/v1/acl", get(get_acl).post(publish_acl))
        .route("/api/v1/alerts", get(list_alerts))
        .route("/api/v1/alerts/{id}/ack", post(ack_alert))
        .route("/api/v1/audit", get(list_audit))
        .route("/api/v1/audit/export", get(export_audit))
        .route("/api/v1/settings/backup", post(run_backup))
        .route("/api/v1/settings/backups", get(list_backups))
        .route("/api/v1/settings/backups/{name}/verify", get(verify_backup))
        .route("/api/v1/settings/restore", post(restore_backup))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    public
        .merge(guarded)
        // 静态资源路由不带状态：先补齐状态再合并（axum 0.8 的 `merge` 要求两侧状态类型一致）。
        .merge(ui.with_state(state.clone()))
        .layer(Extension(service))
        .with_state(state)
}

/* ------------------------------------------------------------------ */
/* 设备端点（M7 兼容）                                                  */
/* ------------------------------------------------------------------ */

async fn register(
    State(state): State<Arc<ApiState>>,
    Extension(service): Extension<Arc<ControlService>>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let hex = req.node_id.to_string();
    // 1) 先验设备 Ed25519 签名，避免伪造请求消耗接入凭据可用次数。
    if mobihop_crypto::verify_register(&req).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::from(ControlError::Auth)),
        )
            .into_response();
    }
    // 2) 检查设备是否已被拉黑。
    match state.console.is_device_blocked(&hex) {
        Ok(true) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError::new("device_blocked", "设备已被控制台封禁")),
            )
                .into_response();
        }
        Err(e) => return console_response(e),
        Ok(false) => {}
    }
    // 3) 若尚未注册，则执行 enrollment token 准入校验与原子扣减（已注册设备重连走 409 幂等分支，不重复扣减）。
    // 定向存在性检查（避免全量加载状态）。
    let already_registered = service.store().device_record(&hex).is_some();
    if !already_registered {
        let provided = headers
            .get("x-enrollment-token")
            .and_then(|v| v.to_str().ok());
        if let Err(e) = state.console.verify_and_consume_enrollment_token(provided) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ApiError::new("invalid_enrollment_token", e.to_string())),
            )
                .into_response();
        }
    }
    match service.register(req.clone()) {
        Ok(r) => {
            if let Err(e) = state.console.on_register(&req) {
                tracing::warn!(error = %e, node = %req.node_id, "写入设备注册运维元数据失败");
            }
            Json(r).into_response()
        }
        Err(e) => {
            let api: ApiError = e.into();
            let status = if api.code == "already_exists" {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, Json(api)).into_response()
        }
    }
}

async fn heartbeat(
    State(state): State<Arc<ApiState>>,
    Extension(service): Extension<Arc<ControlService>>,
    Json(req): Json<HeartbeatRequest>,
) -> Response {
    let hex = req.node_id.to_string();
    // 1) 查已注册公钥并强制校验心跳 Ed25519 签名与时间戳窗口（防未授权探测、伪造在线及盗取远程指令）。
    // 定向读取（单设备 + 当前 ACL），避免每个心跳全量加载状态（见 store::ControlStore::device_record）。
    let Some(pubkey) = state
        .service
        .store()
        .device_record(&hex)
        .map(|d| d.identity_pubkey)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError::from(ControlError::NotFound(req.node_id))),
        )
            .into_response();
    };
    let now = console::now_ms();
    if mobihop_crypto::verify_heartbeat(&pubkey, &req, now).is_err() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new(
                "bad_signature",
                "心跳签名无效或时间戳超出允许窗口",
            )),
        )
            .into_response();
    }
    // 2) 被封禁设备拒绝心跳与指令拉取。
    match state.console.is_device_blocked(&hex) {
        Ok(true) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError::new("device_blocked", "设备已被控制台封禁")),
            )
                .into_response();
        }
        Err(e) => return console_response(e),
        Ok(false) => {}
    }
    match service.heartbeat(req.clone()) {
        Ok(mut resp) => {
            // 心跳同时驱动在线状态机、远程动作投递与告警检查（失败不影响心跳应答）。
            if let Err(e) = state.console.on_heartbeat(&req) {
                tracing::warn!(error = %e, node = %req.node_id, "心跳后处理失败");
            }
            // 远程动作**出站投递**：节点从不接受入站管理连接，只能由已验签的本机来拉取。
            let cmds = state.console.take_pending_commands(&hex, &state.issuer);
            console::attach_commands(&mut resp, cmds);
            Json(resp).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(ApiError::from(e))).into_response(),
    }
}

async fn health(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    // 健康检查**不需要鉴权**，因此只返回最小信息（不暴露设备名、IP、版本与配置）。
    // 不调用 `service.health()`：它会全量加载控制面状态（设备、地址分配、审计），
    // 未鉴权调用方高频探测会放大成大量数据库读；存活判定与本响应语义一致（恒为 true）。
    Json(serde_json::json!({
        "ok": true,
        "schema": state.console.schema_version(),
    }))
}

/// 节点回报远程动作执行结果（**设备身份签名校验**，无 Cookie / 不受 CSRF 影响）。
async fn command_result(
    State(state): State<Arc<ApiState>>,
    Json(report): Json<mobihop_proto::CommandResultReport>,
) -> Response {
    let hex = report.node_id.to_string();
    // 定向读取单设备公钥（避免每次结果回报全量加载状态）。
    let pubkey = state
        .service
        .store()
        .device_record(&hex)
        .map(|d| d.identity_pubkey);
    let Some(pubkey) = pubkey else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError::new("not_found", format!("未注册的设备：{hex}"))),
        )
            .into_response();
    };
    if mobihop_crypto::verify_command_result(&pubkey, &report).is_err() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("bad_signature", "结果回报签名无效")),
        )
            .into_response();
    }
    // 与心跳/注册一致：被封禁设备不得继续与控制面交互（包括伪造/重放结单）。
    match state.console.is_device_blocked(&hex) {
        Ok(true) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError::new("device_blocked", "设备已被控制台封禁")),
            )
                .into_response();
        }
        Err(e) => return console_response(e),
        Ok(false) => {}
    }
    if let Err(e) =
        state
            .console
            .complete_command(&hex, &report.command_id, report.ok, &report.result)
    {
        return console_response(e);
    }
    // 诊断日志随结果一起入库（`collect_diagnostics` 的返回值就是日志行）。
    if report.ok {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&report.result) {
            if let Some(lines) = value.get("lines").and_then(|v| v.as_array()) {
                let lines: Vec<String> = lines
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                let _ = state.console.store_device_logs(&hex, &lines);
            }
        }
    }
    let _ = state.console.admin_audit(
        None,
        &hex,
        "command_result",
        Some(&report.command_id),
        &format!("动作执行结果：{}", if report.ok { "成功" } else { "失败" }),
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn bootstrap_status(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let user_count = state.auth.user_count().unwrap_or(0);
    let bootstrap_required = state
        .auth
        .bootstrap_required()
        .unwrap_or(state.bootstrap_only);
    Json(serde_json::json!({
        "initialized": !bootstrap_required && user_count > 0,
        "bootstrapRequired": bootstrap_required,
    }))
}

/* ------------------------------------------------------------------ */
/* 认证端点                                                            */
/* ------------------------------------------------------------------ */

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginBody {
    username: String,
    password: String,
}

fn session_cookie(state: &ApiState, token: &str) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        crate::auth::SESSION_TTL_MS / 1000
    );
    if state.auth.config().cookie_secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn client_ip(req: &Request) -> String {
    // 只信 `ConnectInfo`（真实 TCP 对端）；`X-Forwarded-For` 由 Caddy 注入但可伪造，
    // 这里**不采信**它做限速键，避免绕过登录限速。反向代理场景下限速粒度退化为代理 IP，
    // 文档中说明（可改为按用户名限速为主）。
    req.extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

async fn login(State(state): State<Arc<ApiState>>, req: Request) -> Response {
    // 首启引导未完成时登录同样仅限回环：否则公网可先登录再改密接管管理员。
    if bootstrap_remote_denied(&state, &req) {
        return auth_response(AuthError::Unauthenticated);
    }
    let ip = client_ip(&req);
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body: Result<Json<LoginBody>, _> =
        <Json<LoginBody> as axum::extract::FromRequest<Arc<ApiState>>>::from_request(req, &state)
            .await;
    let Ok(Json(body)) = body else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new(
                "bad_request",
                "请求体必须是 JSON {username, password}",
            )),
        )
            .into_response();
    };
    match state
        .auth
        .login(&body.username, &body.password, &ip, &user_agent)
    {
        Ok((token, csrf, principal)) => {
            tracing::info!(user = %principal.username, role = principal.role.as_str(), "控制台登录成功");
            let mut resp = Json(serde_json::json!({
                "ok": true,
                "username": principal.username,
                "role": principal.role.as_str(),
                "mustChangePassword": principal.must_change,
                "csrfToken": csrf,
            }))
            .into_response();
            match HeaderValue::from_str(&session_cookie(&state, &token)) {
                Ok(v) => {
                    resp.headers_mut().insert(header::SET_COOKIE, v);
                    resp
                }
                Err(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiError::new("internal", "会话 Cookie 生成失败")),
                )
                    .into_response(),
            }
        }
        Err(e) => auth_response(e),
    }
}

async fn logout(State(state): State<Arc<ApiState>>, req: Request) -> Response {
    if let Some(token) = cookie_value(req.headers(), SESSION_COOKIE) {
        let _ = state.auth.logout(&token);
    }
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    let clear_cookie = if state.auth.config().cookie_secure {
        HeaderValue::from_static(
            "mh_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure",
        )
    } else {
        HeaderValue::from_static("mh_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
    };
    resp.headers_mut().insert(header::SET_COOKIE, clear_cookie);
    resp
}

async fn me(State(state): State<Arc<ApiState>>, req: Request) -> Response {
    let Some(token) = cookie_value(req.headers(), SESSION_COOKIE) else {
        return auth_response(AuthError::Unauthenticated);
    };
    match state.auth.authenticate(&token) {
        Ok(p) => Json(serde_json::json!({
            "username": p.username,
            "role": p.role.as_str(),
            "mustChangePassword": p.must_change,
            "csrfToken": p.csrf_token,
        }))
        .into_response(),
        Err(e) => auth_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordBody {
    current_password: String,
    new_password: String,
}

/// 改密（**唯一**对 `must_change` 会话放行的写操作）。
///
/// 不经过 `require_session`：那里会在 `must_change` 时拒绝一切写操作，而「改密」
/// 本身正是解除该状态的唯一路径。这里只做会话校验（改密必须已登录），
/// CSRF 风险可接受：请求必须携带有效会话 Cookie 且知道当前口令。
async fn change_password_self(State(state): State<Arc<ApiState>>, req: Request) -> Response {
    // 首启引导未完成时改密仅限回环，防止非本机来源用初始口令抢占管理员。
    if bootstrap_remote_denied(&state, &req) {
        return auth_response(AuthError::Unauthenticated);
    }
    let Some(token) = cookie_value(req.headers(), SESSION_COOKIE) else {
        return auth_response(AuthError::Unauthenticated);
    };
    let principal = match state.auth.authenticate(&token) {
        Ok(p) => p,
        Err(e) => return auth_response(e),
    };
    let body: Result<Json<ChangePasswordBody>, _> =
        <Json<ChangePasswordBody> as axum::extract::FromRequest<Arc<ApiState>>>::from_request(
            req, &state,
        )
        .await;
    let Ok(Json(body)) = body else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new(
                "bad_request",
                "请求体必须是 {currentPassword, newPassword}",
            )),
        )
            .into_response();
    };
    match state.auth.change_password(
        &principal.user_id,
        &body.current_password,
        &body.new_password,
        &principal.session_digest,
    ) {
        Ok(()) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "password_change",
                None,
                "修改了自己的口令",
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => auth_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUserBody {
    username: String,
    role: String,
    #[serde(default)]
    password: Option<String>,
}

async fn list_users(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    match state.auth.list_users() {
        Ok(users) => Json(serde_json::json!({
            "users": users.into_iter().map(|u| serde_json::json!({
                "id": u.id,
                "username": u.username,
                "role": u.role,
                "createdAtMs": u.created_at_ms,
                "disabled": u.disabled,
                "mustChangePassword": u.must_change,
            })).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => auth_response(e),
    }
}

async fn create_user(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<CreateUserBody>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    let Some(role) = Role::parse(&body.role) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new(
                "bad_request",
                "role 必须是 viewer/operator/admin",
            )),
        )
            .into_response();
    };
    let generated = body.password.is_none();
    let password = body
        .password
        .unwrap_or_else(crate::auth::generate_passphrase);
    match state
        .auth
        .create_user(&body.username, &password, role, true)
    {
        Ok(u) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "user_create",
                Some(&u.username),
                &format!("创建账号（角色 {}，要求首登改密）", role.as_str()),
            );
            Json(serde_json::json!({
                "ok": true,
                "username": u.username,
                // 一次性口令只在创建应答里返回一次；不落日志、不进审计。
                "initialPassword": generated.then_some(password),
            }))
            .into_response()
        }
        Err(e) => auth_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchUserBody {
    #[serde(default)]
    disabled: Option<bool>,
}

async fn patch_user(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(body): Json<PatchUserBody>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    if id == principal.user_id && body.disabled == Some(true) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new("bad_request", "不能禁用当前登录账号")),
        )
            .into_response();
    }
    match body.disabled {
        Some(d) => match state.auth.set_disabled(&id, d) {
            Ok(()) => {
                let _ = state.console.admin_audit(
                    Some(&principal.user_id),
                    &principal.username,
                    if d { "user_disable" } else { "user_enable" },
                    Some(&id),
                    "账号状态变更",
                );
                Json(serde_json::json!({ "ok": true })).into_response()
            }
            Err(e) => auth_response(e),
        },
        None => Json(serde_json::json!({ "ok": true })).into_response(),
    }
}

/* ------------------------------------------------------------------ */
/* 控制台端点                                                          */
/* ------------------------------------------------------------------ */

async fn dashboard_summary(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.summary() {
        Ok(s) => Json(s).into_response(),
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

async fn list_devices(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<DeviceQuery>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.devices(q.status.as_deref(), q.q.as_deref()) {
        Ok(list) => Json(serde_json::json!({ "devices": list })).into_response(),
        Err(e) => console_response(e),
    }
}

async fn device_detail(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(node_id): Path<String>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.device_detail(&node_id) {
        Ok(d) => Json(d).into_response(),
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchDeviceBody {
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    blocked: Option<bool>,
}

async fn patch_device(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(node_id): Path<String>,
    Json(body): Json<PatchDeviceBody>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    // 标签是 ACL `src_tags` 的信任根：修改标签必须 Admin 权限（Operator 只能改别名/备注/拉黑）。
    if body.tags.is_some() {
        if let Err(e) = principal.require(Role::Admin) {
            return auth_response(e);
        }
    }
    // 先完成全部输入预校验，再执行任何写操作，避免「标签非法但别名已被改写」的半更新。
    if let Some(alias) = body.alias.as_deref() {
        if alias.chars().count() > 64 {
            return console_response(ConsoleError::BadRequest("别名最长 64 字符".into()));
        }
    }
    // 先原子写入「标签 + 重签 ACL 背书」（同一存储事务，失败整体回滚，绝不 `let _ =` 吞错）；
    // 随后以 `tags: None` 更新别名/备注/拉黑，避免覆盖刚写入的 `device_meta.tags`。
    let node_key = parse_node_id(&node_id)
        .map(|id| id.to_string())
        .unwrap_or_else(|| node_id.clone());
    if let Some(tags) = body.tags.as_deref() {
        if tags.len() > 32
            || tags
                .iter()
                .any(|t| t.trim().is_empty() || t.trim().chars().count() > 32)
        {
            return console_response(ConsoleError::BadRequest(
                "标签需为 1–32 字符且最多 32 个".into(),
            ));
        }
        let Some(nid) = parse_node_id(&node_id) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError::new("bad_node_id", &node_id)),
            )
                .into_response();
        };
        if let Err(e) = state
            .service
            .set_device_tags_and_publish(nid, tags, &principal.username)
        {
            return control_error_response(e);
        }
    }

    match state.console.patch_device(
        &node_key,
        body.alias.as_deref(),
        None,
        body.notes.as_deref(),
        body.blocked,
    ) {
        Ok(d) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "device_patch",
                Some(&node_key),
                if body.tags.is_some() {
                    "更新别名/标签/备注/拉黑状态（标签已同步签发 ACL 背书）"
                } else {
                    "更新别名/备注/拉黑状态"
                },
            );
            Json(d).into_response()
        }
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApproveBody {
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    requested_ipv4: Option<Ipv4Addr>,
}

async fn approve(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(node_id): Path<String>,
    body: Option<Json<ApproveBody>>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    let Some(id) = parse_node_id(&node_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new("bad_node_id", node_id)),
        )
            .into_response();
    };
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let actor = body.actor.unwrap_or_else(|| principal.username.clone());
    match state.service.approve(id, &actor, body.requested_ipv4, None) {
        Ok(resp) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "device_approve",
                Some(&node_id),
                "设备授权通过",
            );
            Json(resp).into_response()
        }
        Err(e) => {
            let api: ApiError = e.into();
            let status = if api.code == "not_found" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::CONFLICT
            };
            (status, Json(api)).into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RevokeBody {
    #[serde(default)]
    reason: String,
}

async fn revoke(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(node_id): Path<String>,
    body: Option<Json<RevokeBody>>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    let Some(id) = parse_node_id(&node_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new("bad_node_id", node_id)),
        )
            .into_response();
    };
    let reason = body
        .map(|Json(b)| b.reason)
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "控制台撤销".to_string());
    match state.service.revoke(id, &reason, &principal.username) {
        Ok(record) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "device_revoke",
                Some(&node_id),
                &format!("撤销设备：{reason}"),
            );
            Json(serde_json::json!({
                "nodeId": record.node_id.to_string(),
                "status": format!("{:?}", record.status),
                "revokedAtMs": record.revoked_at_ms,
            }))
            .into_response()
        }
        Err(e) => {
            let status = match &e {
                ControlError::NotFound(_)
                | ControlError::Store(crate::store::StoreError::DeviceNotFound(_)) => {
                    StatusCode::NOT_FOUND
                }
                ControlError::BadRequest(_) => StatusCode::BAD_REQUEST,
                ControlError::Store(crate::store::StoreError::AclSign(_)) => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
                _ => StatusCode::CONFLICT,
            };
            let api: ApiError = e.into();
            (status, Json(api)).into_response()
        }
    }
}

async fn device_logs(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(node_id): Path<String>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.device_logs(&node_id) {
        Ok(logs) => Json(serde_json::json!({ "lines": logs })).into_response(),
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_networks(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.networks() {
        Ok(n) => Json(serde_json::json!({ "networks": n })).into_response(),
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateNetworkBody {
    name: String,
    #[serde(default)]
    ipv4_pool: Option<String>,
    #[serde(default)]
    ipv6_pool: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

async fn create_network(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<CreateNetworkBody>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    match state.console.create_network(
        &body.name,
        body.ipv4_pool.as_deref(),
        body.ipv6_pool.as_deref(),
        body.description.as_deref(),
    ) {
        Ok(n) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "network_create",
                Some(&n.name),
                "创建网络实体",
            );
            Json(n).into_response()
        }
        Err(e) => console_response(e),
    }
}

async fn network_detail(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.network(&id) {
        Ok(n) => Json(n).into_response(),
        Err(e) => console_response(e),
    }
}

async fn list_tokens(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    match state.console.tokens() {
        Ok(t) => Json(serde_json::json!({ "tokens": t })).into_response(),
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateTokenBody {
    #[serde(default)]
    network_id: Option<String>,
    #[serde(default)]
    ttl_minutes: Option<u64>,
    #[serde(default)]
    max_uses: Option<u32>,
    #[serde(default)]
    note: Option<String>,
}

async fn create_token(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<CreateTokenBody>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    match state.console.create_token(
        body.network_id.as_deref(),
        body.ttl_minutes.unwrap_or(60),
        body.max_uses.unwrap_or(1),
        body.note.as_deref(),
        &principal.username,
    ) {
        Ok(t) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "enrollment_create",
                Some(&t.id),
                "创建 enrollment token（只记录 id，不记录明文）",
            );
            Json(t).into_response()
        }
        Err(e) => console_response(e),
    }
}

async fn revoke_token(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    match state.console.revoke_token(&id) {
        Ok(()) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "enrollment_revoke",
                Some(&id),
                "吊销 enrollment token",
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => console_response(e),
    }
}

async fn list_commands(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(node_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state
        .console
        .commands(Some(&node_id), q.limit.unwrap_or(50))
    {
        Ok(c) => Json(serde_json::json!({ "commands": c })).into_response(),
        Err(e) => console_response(e),
    }
}

async fn list_all_commands(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.commands(None, q.limit.unwrap_or(100)) {
        Ok(c) => Json(serde_json::json!({ "commands": c })).into_response(),
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateCommandBody {
    node_id: String,
    action: String,
    #[serde(default)]
    payload: Option<serde_json::Value>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

async fn create_command(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<CreateCommandBody>,
) -> Response {
    // 远程动作是**高权限写操作**：operator 及以上，且必须已完成改密。
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    match state.console.create_command(
        &body.node_id,
        &body.action,
        body.payload.as_ref(),
        body.ttl_seconds.unwrap_or(300),
        &principal.user_id,
        &principal.username,
    ) {
        Ok(c) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "command_queue",
                Some(&body.node_id),
                &format!("下发动作 {}（id {}）", body.action, c.id),
            );
            Json(c).into_response()
        }
        Err(e) => console_response(e),
    }
}

async fn get_acl(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    Json(state.service.current_acl()).into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishAclBody {
    #[serde(default)]
    rules: Vec<AclRule>,
    #[serde(default)]
    default_action: Option<AclAction>,
}

async fn publish_acl(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<PublishAclBody>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    let default = body.default_action.unwrap_or(AclAction::Deny);
    match state
        .service
        .publish_acl(body.rules, default, &principal.username)
    {
        Ok(acl) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "acl_publish",
                None,
                &format!("发布 ACL v{}", acl.version),
            );
            Json(acl).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(ApiError::from(e))).into_response(),
    }
}

async fn list_alerts(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.alerts(q.limit.unwrap_or(100)) {
        Ok(a) => Json(serde_json::json!({ "alerts": a })).into_response(),
        Err(e) => console_response(e),
    }
}

async fn ack_alert(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    match state.console.ack_alert(&id) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => console_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    kind: Option<String>,
}

async fn list_audit(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.audit(
        q.limit.unwrap_or(100),
        q.cursor.as_deref(),
        q.kind.as_deref(),
    ) {
        Ok((entries, next)) => Json(serde_json::json!({
            "entries": entries,
            "nextCursor": next,
        }))
        .into_response(),
        Err(e) => console_response(e),
    }
}

async fn export_audit(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    match state.console.audit(
        q.limit.unwrap_or(1000),
        q.cursor.as_deref(),
        q.kind.as_deref(),
    ) {
        Ok((entries, _)) => {
            let body = console::audit_export_csv(&entries);
            let mut resp = body.into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            );
            resp.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"mobihop-audit.csv\""),
            );
            resp
        }
        Err(e) => console_response(e),
    }
}

async fn run_backup(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    match state.console.backup() {
        Ok((path, bytes)) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "backup",
                None,
                "手动触发数据库备份",
            );
            Json(serde_json::json!({
                "ok": true,
                "file": path.file_name().map(|s| s.to_string_lossy().to_string()),
                "bytes": bytes,
            }))
            .into_response()
        }
        Err(e) => console_response(e),
    }
}

/// 列出可用备份（viewer 只读）。
async fn list_backups(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
) -> Response {
    if let Err(e) = principal.require(Role::Viewer) {
        return auth_response(e);
    }
    match state.console.list_backups() {
        Ok(list) => Json(serde_json::json!({ "backups": list })).into_response(),
        Err(e) => console_response(e),
    }
}

/// 校验备份完整性（operator）。
async fn verify_backup(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
) -> Response {
    if let Err(e) = principal.require(Role::Operator) {
        return auth_response(e);
    }
    match state.console.verify_backup(&name) {
        Ok(ok) => Json(serde_json::json!({ "ok": ok, "name": name })).into_response(),
        Err(e) => console_response(e),
    }
}

/// 从备份恢复（**仅 admin**，须显式确认；恢复后需重启控制面）。
async fn restore_backup(
    State(state): State<Arc<ApiState>>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if let Err(e) = principal.require(Role::Admin) {
        return auth_response(e);
    }
    if body.get("confirm") != Some(&serde_json::Value::Bool(true)) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new(
                "confirm_required",
                "恢复是破坏性操作，必须显式 confirm=true",
            )),
        )
            .into_response();
    }
    let Some(name) = body.get("name").and_then(|v| v.as_str()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new("bad_request", "缺少备份文件名 name")),
        )
            .into_response();
    };
    match state.console.restore_from(name) {
        Ok(result) => {
            let _ = state.console.admin_audit(
                Some(&principal.user_id),
                &principal.username,
                "restore",
                Some(name),
                &format!(
                    "从备份恢复数据库（恢复前快照 {}，需重启生效）",
                    result.snapshot_before
                ),
            );
            Json(result).into_response()
        }
        Err(e) => console_response(e),
    }
}

/// 便于其它 crate 复用的错误别名。
pub type SharedApiError = ProtoControlError;

/// 判断某个角色是否满足要求（供测试与 UI 契约共用）。
pub fn role_satisfies(role: Role, required: Role) -> bool {
    role >= required
}

/// 连接信息提取（回环判断）。
pub fn is_loopback(addr: IpAddr) -> bool {
    addr.is_loopback()
}
