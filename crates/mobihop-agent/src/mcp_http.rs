//! MCP Streamable HTTP：单请求 JSON/SSE、同源校验与服务端登记的随机会话。

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream::{self, StreamExt};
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
    sessions: Arc<Mutex<HashSet<String>>>,
    /// G-5：观测用的传输标签（`http` = 真正的 MCP 客户端；`control-api` = 控制台单次调用）。
    transport_label: &'static str,
}

pub fn build_router(bridge: Arc<McpBridge>) -> Router {
    Router::new()
        .route("/", get(sse_get).post(post_rpc).delete(delete_session))
        .route("/mcp", get(sse_get).post(post_rpc).delete(delete_session))
        .with_state(HttpState {
            bridge,
            sessions: Mutex::new(HashSet::new()).into(),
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

fn check_session(
    state: &HttpState,
    headers: &HeaderMap,
    create: bool,
) -> Result<String, StatusCode> {
    let supplied = headers.get("mcp-session-id").and_then(|v| v.to_str().ok());
    let mut sessions = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(id) = supplied {
        if sessions.contains(id) {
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
    let id = new_session_id();
    sessions.insert(id.clone());
    Ok(id)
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

/// 控制 API 已完成 Bearer 鉴权，复用单请求与随机会话逻辑。
pub async fn handle_authenticated(
    bridge: Arc<McpBridge>,
    headers: &HeaderMap,
    body: &str,
) -> Response {
    let state = HttpState {
        bridge,
        sessions: Default::default(),
        transport_label: "control-api",
    };
    let mut scoped = headers.clone();
    scoped.remove("mcp-session-id");
    post_rpc_checked(State(state), scoped, body.to_string()).await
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
    let stateless = is_stateless(&headers, version);
    let sid: Option<String> = if stateless {
        None
    } else {
        match check_session(&state, &headers, true) {
            Ok(id) => Some(id),
            Err(status) => return status.into_response(),
        }
    };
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
        Err(status) => return status.into_response(),
    };
    let heartbeat = stream::once(async {
        Ok::<_, std::convert::Infallible>(Event::default().comment("keep-alive"))
    });
    // D-7：服务端推送 SSE —— 订阅工具列表变更（插件热对账后客户端需要重新 list）。
    // 订阅者落后（lagged）时补发一条通知，客户端重新 `tools/list` 即可。
    let changes = state.bridge.subscribe_list_changed();
    let list_changed = stream::unfold((), move |_| {
        let mut rx = changes.resubscribe();
        async move {
            match rx.recv().await {
                Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some((
                    Ok::<_, std::convert::Infallible>(
                        Event::default()
                            .event("message")
                            .data(crate::mcp_stdio::list_changed_notification()),
                    ),
                    (),
                )),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
            }
        }
    });
    // E-7：实时推送工具调用 / 审批事件（标准 `notifications/message` 日志通知）。
    let audit = state.bridge.subscribe_audit();
    let agent_events = stream::unfold((), move |_| {
        let mut rx = audit.resubscribe();
        async move {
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
                            (),
                        ));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });
    finish(
        Sse::new(heartbeat.chain(list_changed).chain(agent_events)).into_response(),
        Some(&sid),
        version,
    )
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

        // 控制 API 已鉴权：攻击者伪造的会话头必须被丢弃，不能占用/复用别人的会话。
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
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("mcp-session-id").is_none());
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
}
