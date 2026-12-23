//! MCP Streamable HTTP：单请求 JSON/SSE、同源校验与服务端登记的随机会话。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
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

pub fn build_router(bridge: Arc<McpBridge>) -> Router {
    Router::new()
        .route("/", get(sse_get).post(post_rpc).delete(delete_session))
        .route("/mcp", get(sse_get).post(post_rpc).delete(delete_session))
        .with_state(HttpState {
            bridge,
            sessions: new_sessions(),
            transport_label: "http",
        })
}

pub async fn run_http(bridge: Arc<McpBridge>, listen: &str) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(listener, build_router(bridge)).await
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
    if !valid_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Origin 不被允许").into_response();
    }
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
    };
    post_rpc_checked(State(state), headers.clone(), body.to_string()).await
}

async fn post_rpc_checked(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !valid_origin(&headers) {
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
    if !valid_origin(&headers) {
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
    if !valid_origin(&headers) {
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
}
