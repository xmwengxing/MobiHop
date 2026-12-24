//! MCP Streamable HTTP：单请求 JSON/SSE、同源校验与服务端登记的随机会话。
//!
//! 安全边界：
//! - 独立 `run_http` 服务**只绑定回环 SocketAddr**，并强制 `Authorization: Bearer <token>`；
//! - 独立服务同时校验 `Host` 必须是 `localhost` 或回环 IP 字面量，`Origin`（若存在）同样
//!   限回环/localhost 且拒绝 `Origin: null`，阻断非浏览器直连与 DNS Rebinding 网页绕过；
//! - 附着到控制面的入口（`handle_authenticated*`）由控制面完成 Bearer 鉴权，这里不重复
//!   要求第二份 token，保持原鉴权边界不变。

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream::{self};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;

use crate::mcp::{error_codes, McpBridge, RpcId, RpcResponse};
use crate::mcp_stdio::{is_notification, parse_message, to_line, to_request};

const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
const STATELESS_PROTOCOL_VERSION: &str = "2025-11-25";
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 2] = ["2025-06-18", STATELESS_PROTOCOL_VERSION];
/// 独立 MCP HTTP 服务的本地 Bearer Token 文件名（位于节点/桥数据目录）。
pub const MCP_HTTP_TOKEN_FILE: &str = "mcp-http.token";

/// 校验 `MCP-Protocol-Version`；缺省表示旧客户端，沿用会话模式。
fn validated_protocol_version(headers: &HeaderMap) -> Result<Option<&str>, StatusCode> {
    let Some(raw) = headers.get(PROTOCOL_VERSION_HEADER) else {
        return Ok(None);
    };
    let value = raw.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if !SUPPORTED_PROTOCOL_VERSIONS.contains(&value) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some(value))
}

fn is_stateless(headers: &HeaderMap, version: Option<&str>) -> bool {
    version == Some(STATELESS_PROTOCOL_VERSION) && !headers.contains_key("mcp-session-id")
}

fn finish(mut response: Response, id: Option<&str>, version: Option<&str>) -> Response {
    if let Some(id) = id {
        if let Ok(value) = HeaderValue::from_str(id) {
            response.headers_mut().insert("mcp-session-id", value);
        }
    }
    if let Some(version) = version {
        if let Ok(value) = HeaderValue::from_str(version) {
            response
                .headers_mut()
                .insert(PROTOCOL_VERSION_HEADER, value);
        }
    }
    response
}

fn protocol_error() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(RpcResponse::err(
            RpcId::Num(0),
            error_codes::INVALID_REQUEST,
            "不支持的 MCP-Protocol-Version，仅支持 2025-06-18 / 2025-11-25",
        )),
    )
        .into_response()
}
#[derive(Clone)]
pub struct HttpState {
    bridge: Arc<McpBridge>,
    sessions: McpSessions,
    /// G-5：观测用的传输标签（`http` = 真正的 MCP 客户端；`control-api` = 控制台单次调用）。
    transport_label: &'static str,
    /// 独立 `run_http` 服务的 Bearer Token；`None` 表示已由外层（控制面）完成鉴权。
    auth_token: Option<Arc<str>>,
}

/// P0-14：有界 TTL 的 MCP 会话表（`session_id -> 最近活跃时刻 ms`）。
///
/// 附着节点模式（`/api/v1/agent/mcp`）与控制台共享同一份会话表：
/// 客户端携带 `mcp-session-id` 时校验并复用，客户端信息（`clientInfo.name`）不再每请求丢失。
/// 表大小与存活时间都有上限，过期/淘汰时同步清理桥接器的客户端活动记录，避免幽灵会话泄漏。
pub type McpSessions = Arc<Mutex<HashMap<String, u64>>>;
/// 会话最长空闲 TTL（30 分钟）。
pub const MCP_SESSION_TTL_MS: u64 = 30 * 60 * 1000;
/// 同时活跃的会话上限。
pub const MAX_MCP_SESSIONS: usize = 64;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 新建空会话表。
pub fn new_sessions() -> McpSessions {
    Arc::new(Mutex::new(HashMap::new()))
}

pub fn mcp_http_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(MCP_HTTP_TOKEN_FILE)
}

fn valid_token_format(value: &str) -> bool {
    (32..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// 常量时间比较（与 `mhop-rpc::auth` 同规则，避免时序侧信道）。
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 读取或创建 `<data_dir>/mcp-http.token`。
///
/// - 原子写入：唯一临时文件在创建时即设 `0600`（Unix），写完并 `sync_all` 后 rename；
/// - 并发首次创建竞争时，后完成方读取已落盘的那一份，避免两端各持不同 token；
/// - 已有文件内容非法时明确报错，绝不静默覆盖让运维误以为原 token 仍有效；
/// - Windows 额外收紧为当前用户 SID + Administrators + SYSTEM 的显式 DACL。
pub fn load_or_create_http_token(data_dir: &Path) -> std::io::Result<String> {
    std::fs::create_dir_all(data_dir)?;
    let path = mcp_http_token_path(data_dir);
    if path.exists() {
        let raw = std::fs::read_to_string(&path)?;
        let token = raw.trim();
        if !valid_token_format(token) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "MCP HTTP token 文件内容非法（{}）；如需轮换请删除该文件后重启服务",
                    path.display()
                ),
            ));
        }
        harden_token_file(&path);
        return Ok(token.to_string());
    }

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut salt = [0u8; 8];
    OsRng.fill_bytes(&mut salt);
    let salt_hex: String = salt.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = data_dir.join(format!(
        ".{MCP_HTTP_TOKEN_FILE}.{}.{salt_hex}.tmp",
        std::process::id()
    ));

    let write_result = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)
    })();

    match write_result {
        Ok(()) => {
            harden_token_file(&path);
            Ok(token)
        }
        Err(error) => {
            let _ = std::fs::remove_file(&tmp);
            // 并发首次启动：另一进程可能已抢先落盘，读取同一份而不是各自使用不同 token。
            if let Ok(existing) = std::fs::read_to_string(&path) {
                let existing = existing.trim();
                if valid_token_format(existing) {
                    harden_token_file(&path);
                    return Ok(existing.to_string());
                }
            }
            Err(error)
        }
    }
}

fn harden_token_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(path = %path.display(), %error, "收紧 MCP HTTP token 文件权限失败");
        }
    }
    #[cfg(windows)]
    {
        let sid = std::process::Command::new("whoami")
            .arg("/user")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .find(|t| t.starts_with("S-1-"))
                    .map(str::to_string)
            });
        let Some(sid) = sid else {
            tracing::warn!("无法获取当前用户 SID，MCP HTTP token 文件沿用继承 ACL");
            return;
        };
        match std::process::Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("*{sid}:F"))
            .arg("*S-1-5-32-544:F")
            .arg("*S-1-5-18:F")
            .output()
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => tracing::warn!(
                status = %out.status,
                "icacls 收紧 MCP HTTP token 文件 ACL 失败"
            ),
            Err(error) => {
                tracing::warn!(%error, "执行 icacls 失败，MCP HTTP token 文件沿用继承 ACL")
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
}

pub fn build_router(bridge: Arc<McpBridge>, auth_token: Option<String>) -> Router {
    Router::new()
        .route("/", get(sse_get).post(post_rpc).delete(delete_session))
        .route("/mcp", get(sse_get).post(post_rpc).delete(delete_session))
        .with_state(HttpState {
            bridge,
            sessions: new_sessions(),
            transport_label: "http",
            auth_token: auth_token.map(Into::into),
        })
}

pub async fn run_http(bridge: Arc<McpBridge>, listen: &str, token: &str) -> std::io::Result<()> {
    let addr: SocketAddr = listen.trim().parse().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "MCP HTTP 监听地址必须是回环 IP SocketAddr（例如 127.0.0.1:8765 或 [::1]:8765）",
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "MCP HTTP 仅允许绑定回环地址（127.0.0.1 / ::1），拒绝暴露到局域网或公网",
        ));
    }
    if !valid_token_format(token) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "MCP HTTP Bearer token 格式非法（需 32–128 位字母数字）",
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, build_router(bridge, Some(token.to_string()))).await
}

fn authority_host(raw: &str) -> Option<String> {
    let a = raw.trim();
    if a.is_empty() || a.chars().any(char::is_control) {
        return None;
    }
    if let Some(rest) = a.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let suffix = &rest[end + 1..];
        if !suffix.is_empty() {
            let valid_port = suffix
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
            if !valid_port {
                return None;
            }
        }
        return inner
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| ip.to_string());
    }
    if a.matches(':').count() == 1 {
        let (h, p) = a.split_once(':')?;
        if !p.is_empty() && !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if h.is_empty() {
            return None;
        }
        Some(h.to_string())
    } else {
        (!a.contains(':')).then(|| a.to_string())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim_matches(['[', ']']).trim_end_matches('.');
    normalized.eq_ignore_ascii_case("localhost")
        || normalized
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// 独立服务的 Host / Origin 校验：Host 必填且只能是 localhost 或回环 IP；Origin 若带必须是回环 HTTP(S)。
fn valid_loopback_host_origin(headers: &HeaderMap) -> bool {
    let Some(host_raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(host) = authority_host(host_raw) else {
        return false;
    };
    if !is_loopback_host(&host) {
        return false;
    }
    if let Some(origin_raw) = headers.get(header::ORIGIN) {
        let Ok(origin) = origin_raw.to_str() else {
            return false;
        };
        let origin = origin.trim();
        if !origin.is_empty() {
            if origin.eq_ignore_ascii_case("null") {
                return false;
            }
            let Ok(uri) = origin.parse::<axum::http::Uri>() else {
                return false;
            };
            if uri.scheme_str() != Some("http") && uri.scheme_str() != Some("https") {
                return false;
            }
            let Some(origin_host) = uri.host() else {
                return false;
            };
            if !is_loopback_host(origin_host) {
                return false;
            }
        }
    }
    true
}

fn valid_bearer(headers: &HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mut parts = raw.split_whitespace();
    let scheme = parts.next();
    let supplied = parts.next();
    if parts.next().is_some() {
        return false;
    }
    match (scheme, supplied) {
        (Some(scheme), Some(supplied)) if scheme.eq_ignore_ascii_case("bearer") => {
            constant_time_eq(supplied.as_bytes(), expected.as_bytes())
        }
        _ => false,
    }
}

/// 仅在独立 HTTP 服务模式（`auth_token.is_some()`）执行强鉴权；控制面已鉴权路径直接放行。
fn check_http_access(state: &HttpState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let Some(expected) = state.auth_token.as_deref() else {
        return Ok(());
    };
    if !valid_loopback_host_origin(headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    if !valid_bearer(headers, expected) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("mh-{hex}")
}

fn valid_origin(headers: &HeaderMap) -> bool {
    let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
    else {
        return true;
    };
    let mut origins = headers
        .get_all("origin")
        .iter()
        .filter_map(|v| v.to_str().ok());
    let Some(origin) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        return false;
    }
    match (
        origin.strip_prefix("http://"),
        origin.strip_prefix("https://"),
    ) {
        (Some(value), _) | (_, Some(value)) => value.eq_ignore_ascii_case(host),
        _ => false,
    }
}

/// 清理过期会话并返回被清理的 id（调用方随后同步 forget_client）。
fn prune_sessions(map: &mut HashMap<String, u64>, now: u64) -> Vec<String> {
    let mut removed = Vec::new();
    map.retain(|id, last| {
        if now.saturating_sub(*last) < MCP_SESSION_TTL_MS {
            true
        } else {
            removed.push(id.clone());
            false
        }
    });
    removed
}

fn check_session(
    state: &HttpState,
    headers: &HeaderMap,
    create: bool,
) -> Result<String, StatusCode> {
    let supplied = headers.get("mcp-session-id").and_then(|v| v.to_str().ok());
    let now = now_ms();
    let mut sessions = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
    for id in prune_sessions(&mut sessions, now) {
        state.bridge.forget_client(&id);
    }
    if let Some(id) = supplied {
        if let Some(last) = sessions.get_mut(id) {
            *last = now;
            return Ok(id.to_string());
        }
        return Err(if create {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::NOT_FOUND
        });
    }
    if !create {
        return Err(StatusCode::BAD_REQUEST);
    }
    // 有界：超过上限时淘汰最久未活跃的会话，并清理其客户端记录。
    while sessions.len() >= MAX_MCP_SESSIONS {
        if let Some(oldest) = sessions
            .iter()
            .min_by_key(|(_, last)| **last)
            .map(|(id, _)| id.clone())
        {
            sessions.remove(&oldest);
            state.bridge.forget_client(&oldest);
        } else {
            break;
        }
    }
    let id = new_session_id();
    sessions.insert(id.clone(), now);
    Ok(id)
}

/// 会话过期/未知/伪造的统一响应：带机器可读的失效头且不带 JSON-RPC 体，
/// 便于附着客户端识别「会话失效」并自动重新 initialize，而不误判为业务错误。
fn session_invalid_response() -> Response {
    let mut response = (StatusCode::BAD_REQUEST, "MCP session invalid or expired").into_response();
    response
        .headers_mut()
        .insert("x-mcp-session-invalid", HeaderValue::from_static("true"));
    response
}

pub async fn post_rpc(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    post_rpc_checked(State(state), headers, body).await
}

/// 控制 API 已完成 Bearer 鉴权，复用单请求与随机会话逻辑（独立临时会话表，测试/单次调用用）。
pub async fn handle_authenticated(
    bridge: Arc<McpBridge>,
    headers: &HeaderMap,
    body: &str,
) -> Response {
    let sessions = new_sessions();
    handle_authenticated_with_sessions(bridge, headers, body, &sessions).await
}

/// P0-14：附着节点模式入口（由控制面 `/api/v1/agent/mcp` 调用）。
///
/// 保留并校验客户端携带的 `mcp-session-id`（有界 TTL 会话表共享于控制面），
/// 使 initialize 建立的会话（含 `clientInfo.name`）在后续 tools/list、tools/call 中延续。
pub async fn handle_authenticated_with_sessions(
    bridge: Arc<McpBridge>,
    headers: &HeaderMap,
    body: &str,
    sessions: &McpSessions,
) -> Response {
    let state = HttpState {
        bridge,
        sessions: sessions.clone(),
        transport_label: "control-api",
        auth_token: None,
    };
    post_rpc_checked(State(state), headers.clone(), body.to_string()).await
}

async fn post_rpc_checked(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if state.auth_token.is_some() {
        if let Err(status) = check_http_access(&state, &headers) {
            return status.into_response();
        }
    } else if !valid_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Origin 不被允许").into_response();
    }
    let version = match validated_protocol_version(&headers) {
        Ok(version) => version,
        Err(status) => return (status, "不支持的 MCP-Protocol-Version").into_response(),
    };
    // 先解析 JSON：畸形载荷与批量请求直接拒绝，绝不为其分配会话槽。
    let value: Value = match parse_message(&body) {
        Ok(value) => value,
        Err(error) => {
            let resp = RpcResponse::err(RpcId::Num(0), error_codes::PARSE_ERROR, error);
            return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
        }
    };
    if value.is_array() {
        let resp = RpcResponse::err(
            RpcId::Num(0),
            error_codes::INVALID_REQUEST,
            "不支持批量请求",
        );
        return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
    }
    let stateless = is_stateless(&headers, version);
    let sid: Option<String> = if stateless {
        None
    } else if headers.contains_key("mcp-session-id") {
        match check_session(&state, &headers, false) {
            Ok(id) => Some(id),
            Err(_) => return session_invalid_response(),
        }
    } else if is_notification(&value) {
        // 无会话头的通知不创建会话槽，避免被匿名通知刷满会话表。
        None
    } else {
        match check_session(&state, &headers, true) {
            Ok(id) => Some(id),
            Err(_) => return session_invalid_response(),
        }
    };
    if is_notification(&value) {
        return finish(
            StatusCode::ACCEPTED.into_response(),
            sid.as_deref(),
            version,
        );
    }
    let accept_sse = headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/event-stream"))
        .unwrap_or(false);
    match to_request(&value) {
        Ok(Some(req)) => {
            // G-5：记录客户端活动（只用于观测）。
            let session_key = sid.as_deref().unwrap_or("http-stateless");
            state
                .bridge
                .touch_client(session_key, state.transport_label, &req);
            let rpc_resp = state
                .bridge
                .handle_request_scoped(Some(session_key), &req)
                .await;
            if accept_sse {
                let data = to_line(&rpc_resp);
                let body = format!("event: message\ndata: {data}\n\n");
                finish(
                    (
                        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                        body,
                    )
                        .into_response(),
                    sid.as_deref(),
                    version,
                )
            } else {
                finish(
                    (StatusCode::OK, Json(rpc_resp)).into_response(),
                    sid.as_deref(),
                    version,
                )
            }
        }
        Ok(None) => finish(
            StatusCode::ACCEPTED.into_response(),
            sid.as_deref(),
            version,
        ),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(RpcResponse::err(
                RpcId::Num(0),
                error_codes::INVALID_REQUEST,
                error,
            )),
        )
            .into_response(),
    }
}

async fn sse_get(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    if state.auth_token.is_some() {
        if let Err(status) = check_http_access(&state, &headers) {
            return status.into_response();
        }
    } else if !valid_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let version = match validated_protocol_version(&headers) {
        Ok(version) => version,
        Err(_) => return protocol_error(),
    };
    if is_stateless(&headers, version) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            "stateless MCP 不支持服务端推送 SSE",
        )
            .into_response();
    }
    let sid = match check_session(&state, &headers, false) {
        Ok(id) => id,
        Err(_) => return session_invalid_response(),
    };
    // 每 15s 周期发送注释心跳，防止中间代理/浏览器因长时间空闲断开 SSE。
    let heartbeat = stream::unfold(
        tokio::time::interval_at(
            tokio::time::Instant::now() + std::time::Duration::from_secs(15),
            std::time::Duration::from_secs(15),
        ),
        |mut interval| async move {
            interval.tick().await;
            Some((
                Ok::<_, std::convert::Infallible>(Event::default().comment("keep-alive")),
                interval,
            ))
        },
    );
    // P0-14①：把订阅接收器作为 unfold 状态持有，不再每次 `resubscribe()`（会丢事件）；
    // 多个无限流用 `select` 并发合并（`.chain()` 会串行等待，`agent_events` 永不可达）。
    let changes_rx = state.bridge.subscribe_list_changed();
    let list_changed = stream::unfold(changes_rx, move |mut rx| async move {
        match rx.recv().await {
            Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some((
                Ok::<_, std::convert::Infallible>(
                    Event::default()
                        .event("message")
                        .data(crate::mcp_stdio::list_changed_notification()),
                ),
                rx,
            )),
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    // E-7：实时推送工具调用 / 审批事件（标准 `notifications/message` 日志通知）。
    let audit_rx = state.bridge.subscribe_audit();
    let agent_events = stream::unfold(audit_rx, move |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(entry) => {
                    let payload = serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": {
                            "level": if entry.outcome == "done" || entry.outcome == "allowed" {
                                "info"
                            } else {
                                "warning"
                            },
                            "logger": "mobihop-agent",
                            "data": {
                                "kind": "agent-event",
                                "tool": entry.tool_name,
                                "outcome": entry.outcome,
                                "caller": entry.caller_alias,
                                "callId": entry.call_id,
                                "sessionId": entry.session_id,
                                "durationMs": entry.duration_ms,
                                "reason": entry.reason,
                                "atMs": entry.at_ms,
                            }
                        }
                    });
                    return Some((
                        Ok::<_, std::convert::Infallible>(
                            Event::default().event("message").data(payload.to_string()),
                        ),
                        rx,
                    ));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    let merged = stream::select(heartbeat, stream::select(list_changed, agent_events));
    finish(Sse::new(merged).into_response(), Some(&sid), version)
}

async fn delete_session(State(state): State<HttpState>, headers: HeaderMap) -> StatusCode {
    if state.auth_token.is_some() {
        if let Err(status) = check_http_access(&state, &headers) {
            return status;
        }
    } else if !valid_origin(&headers) {
        return StatusCode::FORBIDDEN;
    }
    if validated_protocol_version(&headers).is_err() {
        return StatusCode::BAD_REQUEST;
    }
    let Ok(id) = check_session(&state, &headers, false) else {
        return StatusCode::NOT_FOUND;
    };
    state
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
    state.bridge.forget_client(&id);
    StatusCode::OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::sandbox::SandboxPolicy;

    struct NullTransport;
    impl crate::mcp::AgentTransport for NullTransport {
        fn call_remote<'a>(
            &'a self,
            _target: &'a str,
            _caller: &'a str,
            _tool: &'a str,
            _args: &'a serde_json::Value,
        ) -> crate::mcp::BoxFuture<'a, Result<RpcResponse, String>> {
            Box::pin(async { Err("测试传输不可用".into()) })
        }
    }

    fn state() -> HttpState {
        let bridge = McpBridge::new(
            "0011223344556677",
            "test",
            SandboxPolicy::default(),
            Arc::new(AuditLog::new(
                std::env::temp_dir().join("mh-http-audit.jsonl"),
            )),
            Arc::new(NullTransport),
        );
        bridge.register_tool("fs_read", "read file", crate::sandbox::ToolPermission::Read);
        HttpState {
            bridge: Arc::new(bridge),
            sessions: Default::default(),
            transport_label: "http",
            auth_token: None,
        }
    }

    #[test]
    fn post_initialize_and_notification_keep_working() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state = state();
        let resp = rt.block_on(post_rpc(State(state.clone()), HeaderMap::new(),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#.into()));
        assert_eq!(resp.status(), StatusCode::OK);
        let id = resp
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(id.len(), 35);
        let mut headers = HeaderMap::new();
        headers.insert("mcp-session-id", id.parse().unwrap());
        let resp = rt.block_on(post_rpc(
            State(state),
            headers,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
        ));
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }

    #[test]
    fn stateless_2025_11_25_requests_need_no_session() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state = state();
        let mut headers = HeaderMap::new();
        headers.insert(
            PROTOCOL_VERSION_HEADER,
            STATELESS_PROTOCOL_VERSION.parse().unwrap(),
        );
        let resp = rt.block_on(post_rpc(
        State(state.clone()),
        headers.clone(),
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#.into(),
    ));
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get("mcp-session-id").is_none(),
            "无状态响应不得签发会话"
        );
        assert_eq!(
            resp.headers().get(PROTOCOL_VERSION_HEADER).unwrap(),
            STATELESS_PROTOCOL_VERSION
        );
        let bytes = rt
            .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["result"]["protocolVersion"],
            STATELESS_PROTOCOL_VERSION
        );

        // 后续请求同样不带 mcp-session-id，服务端必须能独立处理。
        let resp = rt.block_on(post_rpc(
            State(state.clone()),
            headers.clone(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.into(),
        ));
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("mcp-session-id").is_none());
        let bytes = rt
            .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(value["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "fs_read"));

        let resp = rt.block_on(post_rpc(
            State(state.clone()),
            headers.clone(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
        ));
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        assert!(resp.headers().get("mcp-session-id").is_none());

        // 无状态模式不提供服务端推送 SSE。
        let resp = rt.block_on(sse_get(State(state), headers));
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[test]
    fn rejects_unknown_protocol_version_and_strips_spoofed_session() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state = state();
        let mut headers = HeaderMap::new();
        headers.insert(PROTOCOL_VERSION_HEADER, "2024-11-05".parse().unwrap());
        let resp = rt.block_on(post_rpc(
            State(state.clone()),
            headers,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#.into(),
        ));
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 控制 API 已鉴权：伪造/未知的会话头必须被拒绝，不能冒用或重置别人的会话。
        let mut spoofed = HeaderMap::new();
        spoofed.insert(
            PROTOCOL_VERSION_HEADER,
            STATELESS_PROTOCOL_VERSION.parse().unwrap(),
        );
        spoofed.insert("mcp-session-id", "mh-forged".parse().unwrap());
        let resp = rt.block_on(handle_authenticated(
            state.bridge.clone(),
            &spoofed,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        ));
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// P0-14②：附着节点模式复用同一 mcp-session-id，后续请求保留 clientInfo.name，
    /// 且未知会话被拒绝、会话表有上限并会清理过期项。
    #[test]
    fn attached_mode_keeps_session_and_bounds_registry() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state = state();
        let sessions = new_sessions();
        let init = rt.block_on(handle_authenticated_with_sessions(
            state.bridge.clone(),
            &HeaderMap::new(),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"codex-attached","version":"1.0"}}}"#,
            &sessions,
        ));
        assert_eq!(init.status(), StatusCode::OK);
        let sid = init
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(sessions.lock().unwrap().len(), 1);
        let mut headers = HeaderMap::new();
        headers.insert("mcp-session-id", sid.parse().unwrap());
        let next = rt.block_on(handle_authenticated_with_sessions(
            state.bridge.clone(),
            &headers,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &sessions,
        ));
        assert_eq!(next.status(), StatusCode::OK);
        assert_eq!(
            next.headers()
                .get("mcp-session-id")
                .unwrap()
                .to_str()
                .unwrap(),
            sid,
            "后续响应必须回带同一会话 id"
        );
        assert_eq!(
            state.bridge.client_sessions().len(),
            1,
            "同一会话只应有一条客户端活动记录，不能每次请求新建幽灵会话"
        );
        assert_eq!(
            state.bridge.client_sessions()[0].client_name.as_deref(),
            Some("codex-attached")
        );

        // 会话表有界：塞满上限后新建会话总数不超过 MAX_MCP_SESSIONS。
        for i in 0..(MAX_MCP_SESSIONS + 5) {
            sessions.lock().unwrap().insert(format!("mh-old-{i}"), 1);
        }
        let resp = rt.block_on(handle_authenticated_with_sessions(
            state.bridge.clone(),
            &HeaderMap::new(),
            r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            &sessions,
        ));
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            sessions.lock().unwrap().len() <= MAX_MCP_SESSIONS,
            "会话表必须保持有界"
        );
    }

    #[test]
    fn rejects_origin_batches_forged_sessions_and_parse_errors() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state = state();
        let mut headers = HeaderMap::new();
        headers.insert("origin", "https://evil.example".parse().unwrap());
        headers.insert("host", "localhost:8765".parse().unwrap());
        assert_eq!(
            rt.block_on(post_rpc(State(state.clone()), headers, "{}".into()))
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            rt.block_on(post_rpc(
                State(state.clone()),
                HeaderMap::new(),
                r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#.into()
            ))
            .status(),
            StatusCode::BAD_REQUEST
        );
        let mut forged = HeaderMap::new();
        forged.insert("mcp-session-id", "mh-forged".parse().unwrap());
        assert_eq!(
            rt.block_on(post_rpc(State(state), forged, "{}".into()))
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            rt.block_on(post_rpc(
                State(super::tests::state()),
                HeaderMap::new(),
                "not json".into()
            ))
            .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn sessions_are_random_and_same_origin_is_allowed() {
        assert_ne!(new_session_id(), new_session_id());
        let mut headers = HeaderMap::new();
        headers.insert("host", "localhost:8765".parse().unwrap());
        headers.insert("origin", "http://localhost:8765".parse().unwrap());
        assert!(valid_origin(&headers));
    }

    #[test]
    fn cli_attached_response_parsing_extracts_json_lines() {
        let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1}\n\n";
        assert_eq!(
            body.lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim)
                .collect::<Vec<_>>(),
            vec![r#"{"jsonrpc":"2.0","id":1}"#]
        );
    }

    #[test]
    fn expired_session_returns_marker_and_anonymous_traffic_allocates_no_slots() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state = state();
        let sessions = new_sessions();

        // 畸形 JSON 与匿名通知不创建会话槽。
        let bad = rt.block_on(handle_authenticated_with_sessions(
            state.bridge.clone(),
            &HeaderMap::new(),
            "not json",
            &sessions,
        ));
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let notif = rt.block_on(handle_authenticated_with_sessions(
            state.bridge.clone(),
            &HeaderMap::new(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &sessions,
        ));
        assert_eq!(notif.status(), StatusCode::ACCEPTED);
        assert!(sessions.lock().unwrap().is_empty());

        // 建立会话后强制过期：带旧 sid 的 POST 与 GET SSE 都返回带 x-mcp-session-invalid 的非 JSON 400。
        let init = rt.block_on(handle_authenticated_with_sessions(
            state.bridge.clone(),
            &HeaderMap::new(),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            &sessions,
        ));
        let sid = init
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        sessions.lock().unwrap().insert(sid.clone(), 1);

        let mut headers = HeaderMap::new();
        headers.insert("mcp-session-id", sid.parse().unwrap());
        let stale_post = rt.block_on(handle_authenticated_with_sessions(
            state.bridge.clone(),
            &headers,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &sessions,
        ));
        assert_eq!(stale_post.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            stale_post
                .headers()
                .get("x-mcp-session-invalid")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert!(stale_post
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .starts_with("text/plain"));

        sessions.lock().unwrap().insert(sid.clone(), 1);
        let stale_sse = rt.block_on(sse_get(State(state), headers));
        assert_eq!(stale_sse.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            stale_sse
                .headers()
                .get("x-mcp-session-invalid")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
    }

    #[test]
    fn token_file_is_persistent_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let first = load_or_create_http_token(dir.path()).unwrap();
        assert!(valid_token_format(&first));
        let second = load_or_create_http_token(dir.path()).unwrap();
        assert_eq!(first, second, "重启读取应复用同一份持久化 token");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(mcp_http_token_path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "Unix token 文件必须仅所有者可读写");
        }

        std::fs::write(mcp_http_token_path(dir.path()), "broken").unwrap();
        assert!(
            load_or_create_http_token(dir.path()).is_err(),
            "损坏 token 文件必须显式报错而不是静默覆盖"
        );
    }

    #[tokio::test]
    async fn run_http_rejects_non_loopback_and_short_token_before_binding() {
        let bridge = state().bridge;
        let err = run_http(bridge.clone(), "0.0.0.0:0", &"a".repeat(64))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let err = run_http(bridge, "127.0.0.1:0", "too-short")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    async fn raw_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let host = extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| (*v).to_string())
            .unwrap_or_else(|| addr.to_string());
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (k, v) in extra_headers {
            if !k.eq_ignore_ascii_case("host") {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        if !body.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, body.to_string())
    }

    #[tokio::test]
    async fn standalone_router_requires_bearer_and_blocks_dns_rebinding() {
        let token = "0123456789abcdef0123456789abcdef";
        let app = build_router(state().bridge, Some(token.to_string()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;

        let (status, _) = raw_http(addr, "POST", "/mcp", &[], body).await;
        assert_eq!(status, 401, "缺少 Bearer 必须 401");
        let (status, _) = raw_http(
            addr,
            "POST",
            "/mcp",
            &[(
                "Authorization",
                "Bearer wrong-wrong-wrong-wrong-wrong-wrong",
            )],
            body,
        )
        .await;
        assert_eq!(status, 401, "错误 Bearer 必须 401");
        let bearer = format!("Bearer {token}");
        // 非回环 Origin 拒绝（Cross-site 写入）。
        let (status, _) = raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Authorization", &bearer),
                ("Origin", "https://evil.example"),
            ],
            body,
        )
        .await;
        assert_eq!(status, 403, "非回环 Origin 必须 403");
        // Origin: null（沙箱 iframe）拒绝。
        let (status, _) = raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Authorization", &bearer), ("Origin", "null")],
            body,
        )
        .await;
        assert_eq!(status, 403, "Origin: null 必须 403");

        // 伪造 Host：手工构造原始 TCP 请求绕过 helper 的默认 Host 覆盖逻辑验证。
        {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: attacker.example\r\nAuthorization: {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf);
            assert!(
                text.starts_with("HTTP/1.1 403"),
                "非回环 Host 必须 403：{text}"
            );
        }

        // 合法回环 Host + 合法 Bearer：正常初始化并返回 session id。
        let (status, body_out) = raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Authorization", &bearer),
                ("Host", &format!("localhost:{}", addr.port())),
                ("Origin", &format!("http://127.0.0.1:{}", addr.port())),
            ],
            body,
        )
        .await;
        assert_eq!(status, 200, "合法 Bearer 初始化必须成功：{body_out}");
        assert!(body_out.contains("protocolVersion"));

        // GET SSE 与 DELETE 同样要求鉴权。
        let (status, _) = raw_http(addr, "GET", "/mcp", &[], "").await;
        assert_eq!(status, 401, "SSE GET 缺少 Bearer 必须 401");
        let (status, _) = raw_http(addr, "DELETE", "/mcp", &[], "").await;
        assert_eq!(status, 401, "DELETE 缺少 Bearer 必须 401");

        server.abort();
        let _ = server.await;
    }
}
