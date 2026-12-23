//! R5：远程 Web UI 认证网关（任务书第七部分 / 第十一部分第 7、8 项）。
//!
//! 远程客户端不直接访问智能体的本地端口；它访问本控制 API 的网关路由，
//! 网关校验 **Session Token（web_proxy 权限，绑会话/设备/过期）** 后，把请求
//! 转发到**已登记反代**的回环监听器。C-6 起 Session Token 可单独授权：显式携带
//! Bearer 时仍会校验，但不再强制要求（避免为访问一个反代交出全域控制权）。
//!
//! 安全边界（不靠客户端输入决定目标）：
//! - 目标地址取自 `WebProxyView`（注册时固定、端口动态分配、带随机能力前缀），
//!   客户端**不能**提供任意 URL / 内网地址 → 无 SSRF。
//! - 连接的是 `127.0.0.1:<port>` **IP 字面量**，不做 DNS 解析 → 无 DNS rebinding。
//! - 只有已登记的反代 id 可访问；不存在 = 404（不泄露是否别处存在）。
//! - **会话归属**：创建时绑定；会话不匹配或未登记归属时拒绝网关请求。
//! - **凭据不外泄（ISS-P1-01④）**：转发上游的查询串**剔除** `sessionToken`；
//!   本地控制面网关默认同时剔除 `token`，但当 `token` 并非有效控制面摘要
//!   （而是上游 WebUI 自身的登录参数，如 `/?token=...`）时保留给上游。
//! - 每次访问写审计事件。
//!
//! 传输（ISS-P1-01①/②）：
//! - 普通 HTTP：原始 HTTP/1.1 字节转发（保留 GET/POST/PUT/DELETE/PATCH、查询串、
//!   请求头与请求体）；上游 `Transfer-Encoding: chunked` 会被**解码**后再以流式
//!   回传，不再出现「剥掉头却透传 chunk 帧体」的破坏响应；
//! - **WebSocket 升级**：网关作为 WS 端点分别完成两侧握手（`Connection`/`Upgrade`
//!   不再被剥掉后写死 `close`），帧级双向转发；SSE 长响应继续按字节流回传。

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use mobihop_host::{HostPermission, HostRuntime};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::events::{EventKind, Severity};
use crate::server::{authorize, ApiError, ApiState};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayQuery {
    /// 控制 API Token 摘要（浏览器可用 query，非明文）。
    pub token: Option<String>,
    /// 短期 Session Token（必须含 web_proxy 权限）。
    pub session_token: Option<String>,
}

/// `.../gateway`（无子路径）：rest 为空。
pub async fn webproxy_gateway_base(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<GatewayQuery>,
    request: Request,
) -> Result<Response, ApiError> {
    gateway_inner(state, id, String::new(), query, request).await
}

/// `.../gateway/*rest`：`rest` 是上游路径（可为空）。
pub async fn webproxy_gateway(
    State(state): State<Arc<ApiState>>,
    AxumPath((id, rest)): AxumPath<(String, String)>,
    Query(query): Query<GatewayQuery>,
    request: Request,
) -> Result<Response, ApiError> {
    gateway_inner(state, id, rest, query, request).await
}

/// 网关上下文：鉴权与目标解析完成后拿到的一致状态。
struct GatewayContext {
    /// 上游回环监听器（IP 字面量，无 DNS）。
    addr: String,
    /// 已含能力前缀的上游路径。
    upstream_path: String,
    /// **剔除凭据后**的查询串（含前导 `?`，可为空）。
    sanitized_query: String,
}

#[allow(clippy::too_many_arguments)]
async fn gateway_inner(
    state: Arc<ApiState>,
    id: String,
    rest: String,
    query: GatewayQuery,
    request: Request,
) -> Result<Response, ApiError> {
    let headers = request.headers().clone();
    // 1) 控制面 Bearer：可选。显式携带 Authorization 头时必须有效；
    // 若同时带有合法 `sessionToken` 且 query `token` 并非有效控制面摘要，则把 `token`
    // 视为上游业务参数（如 DSH 的 `/?token=...` 登录参数）保留给上游，不误判 401。
    let has_auth_header = headers.contains_key(header::AUTHORIZATION);
    let session_token_present = query
        .session_token
        .as_deref()
        .is_some_and(|s| !s.is_empty());
    let mut token_is_upstream_param = false;
    if has_auth_header {
        authorize(&state, &headers, query.token.as_deref())?;
    } else if let Some(qt) = query.token.as_deref() {
        if session_token_present && authorize(&state, &headers, Some(qt)).is_err() {
            token_is_upstream_param = true;
        } else {
            authorize(&state, &headers, Some(qt))?;
        }
    }
    let strip_control_token = !token_is_upstream_param;

    // 2) Session Token：必须含 web_proxy 权限且绑定会话。
    let session_token = query
        .session_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("网关缺少 sessionToken".into()))?;
    let host = state
        .host_runtime()
        .map_err(|_| ApiError::Unavailable("节点未接入智能体 Host 运行时".into()))?;
    forward_with_session_token(
        &host,
        id,
        rest,
        session_token,
        request,
        false,
        strip_control_token,
        None,
        Some(Arc::new(
            move |claims: &mobihop_host::SessionTokenClaims, proxy_id: &str, outcome: &str| {
                audit(&state, claims, proxy_id, outcome);
            },
        )),
    )
    .await
}

/// Phase R-2/R-3（ADR-0025）：供本地认证网关与 Mesh Session 网关共用的 SessionToken 转发内核。
///
/// 不依赖全域 Bearer，仅校验 Ed25519 `SessionToken`（含 `web_proxy` 权限与归属会话），
/// 目标只取自已登记反代视图（IP 字面量连接，零 SSRF / 零 DNS rebinding）。
/// `forward_cookies = false` 保留本地控制面网关的严格剥离；Mesh 网关传 `true` 配合
/// 控制端 `rh-*.localhost` 独立子域 host-only Cookie 隔离。
/// 流式转发的请求体硬上限（不再整包缓冲，只限制异常大上传）。
pub(crate) const MAX_STREAMED_REQUEST_BODY: u64 = 64 * 1024 * 1024;
const BODY_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// 客户端请求体的边界信息（转发前决定 Content-Length / chunked）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct BodyFraming {
    pub content_length: Option<u64>,
    pub chunked: bool,
}

#[derive(Debug)]
pub(crate) enum BodyForwardError {
    TooLarge,
    Mismatch { expected: u64, actual: u64 },
    Timeout,
    Io(String),
}

impl BodyForwardError {
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::TooLarge => format!(
                "请求体超过上限（{} MiB）",
                MAX_STREAMED_REQUEST_BODY / (1024 * 1024)
            ),
            Self::Mismatch { expected, actual } => {
                format!("请求体长度不匹配（声明 {expected}，实际 {actual}）")
            }
            Self::Timeout => "读取或转发请求体超时".into(),
            Self::Io(error) => format!("转发请求体失败: {error}"),
        }
    }
}

/// 解析请求体 framing；同时带 CL 与 TE 视为请求走私直接拒绝。
pub(crate) fn request_body_framing(
    headers: &HeaderMap,
    method: &Method,
) -> Result<BodyFraming, String> {
    let has_te = headers.contains_key(header::TRANSFER_ENCODING);
    let raw_cl = headers
        .get(header::CONTENT_LENGTH)
        .map(|v| v.to_str().map_err(|_| "Content-Length 非法".to_string()))
        .transpose()?;
    if has_te && raw_cl.is_some() {
        return Err("请求同时携带 Content-Length 与 Transfer-Encoding".into());
    }
    if let Some(raw) = raw_cl {
        let length = raw
            .trim()
            .parse::<u64>()
            .map_err(|_| "Content-Length 非法".to_string())?;
        if length > MAX_STREAMED_REQUEST_BODY {
            return Err(format!(
                "请求体超过上限（{} MiB）",
                MAX_STREAMED_REQUEST_BODY / (1024 * 1024)
            ));
        }
        return Ok(BodyFraming {
            content_length: Some(length),
            chunked: false,
        });
    }
    let method_has_body = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
    if has_te || method_has_body {
        return Ok(BodyFraming {
            content_length: None,
            chunked: true,
        });
    }
    Ok(BodyFraming {
        content_length: Some(0),
        chunked: false,
    })
}

/// 把 Axum 请求体**边读边写**到上游连接：内存占用与请求体大小无关。
pub(crate) async fn forward_request_body(
    stream: &mut tokio::net::TcpStream,
    body: Body,
    framing: BodyFraming,
) -> Result<u64, BodyForwardError> {
    async fn write_some(
        stream: &mut tokio::net::TcpStream,
        bytes: &[u8],
    ) -> Result<(), BodyForwardError> {
        tokio::time::timeout(BODY_IO_TIMEOUT, stream.write_all(bytes))
            .await
            .map_err(|_| BodyForwardError::Timeout)?
            .map_err(|e| BodyForwardError::Io(e.to_string()))
    }

    let expected = framing.content_length;
    let mut total = 0u64;
    let mut data = body.into_data_stream();
    loop {
        let next = tokio::time::timeout(BODY_IO_TIMEOUT, data.next())
            .await
            .map_err(|_| BodyForwardError::Timeout)?;
        let Some(item) = next else {
            break;
        };
        let chunk = item.map_err(|e| BodyForwardError::Io(e.to_string()))?;
        if chunk.is_empty() {
            continue;
        }
        let next_total = total.saturating_add(chunk.len() as u64);
        if next_total > MAX_STREAMED_REQUEST_BODY {
            return Err(BodyForwardError::TooLarge);
        }
        if let Some(expected) = expected {
            if next_total > expected {
                return Err(BodyForwardError::Mismatch {
                    expected,
                    actual: next_total,
                });
            }
        }
        if framing.chunked {
            let header = format!("{:x}\r\n", chunk.len());
            write_some(stream, header.as_bytes()).await?;
            write_some(stream, &chunk).await?;
            write_some(stream, b"\r\n").await?;
        } else {
            write_some(stream, &chunk).await?;
        }
        total = next_total;
    }
    if let Some(expected) = expected {
        if total != expected {
            return Err(BodyForwardError::Mismatch {
                expected,
                actual: total,
            });
        }
    }
    if framing.chunked {
        write_some(stream, b"0\r\n\r\n").await?;
    }
    tokio::time::timeout(BODY_IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| BodyForwardError::Timeout)?
        .map_err(|e| BodyForwardError::Io(e.to_string()))?;
    Ok(total)
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub(crate) async fn forward_with_session_token(
    host: &Arc<HostRuntime>,
    id: String,
    rest: String,
    session_token: &str,
    request: Request,
    forward_cookies: bool,
    strip_control_token: bool,
    expected_device: Option<&str>,
    on_audit: Option<Arc<dyn Fn(&mobihop_host::SessionTokenClaims, &str, &str) + Send + Sync>>,
) -> Result<Response, ApiError> {
    let headers = request.headers().clone();
    let method = request.method().clone();
    let uri = request.uri().clone();

    // web_proxy token 绑定到一个会话；用通配会话校验签名/过期/权限位。
    let claims = verify_webproxy_token(host, session_token, expected_device)?;

    let view = host
        .webproxies()
        .get_for_gateway(&id, &claims.session_id)
        .inspect_err(|_| {
            if let Some(cb) = &on_audit {
                cb(&claims, &id, "session_denied");
            }
        })?;

    let addr = format!("127.0.0.1:{}", view.port); // IP 字面量：无 DNS，防 rebinding
    let prefix = view.path_prefix.clone();
    let gateway_loopback = addr.clone();
    let internal_prefix = prefix.clone();
    let upstream_path = format!(
        "{}{}",
        prefix,
        if rest.is_empty() {
            "/".to_string()
        } else {
            format!("/{rest}")
        }
    );
    // ISS-P1-01④ + ADR-0025：剔除网关自身凭据；本地控制面网关同时剔除 `token` 与 `sessionToken`，
    // Mesh Session 网关不接受控制面 `?token=`，仅剔除 `sessionToken`，保留上游自身 `?token=...`（如 DSH 启动令牌）。
    let sanitized_query = sanitize_query(uri.query(), !forward_cookies && strip_control_token);
    let local_gateway_base = if forward_cookies {
        None
    } else {
        let enc_id = percent_encoding::utf8_percent_encode(&id, percent_encoding::NON_ALPHANUMERIC);
        Some(format!("/api/v1/host/webproxies/{enc_id}/gateway"))
    };
    let ctx = GatewayContext {
        addr,
        upstream_path,
        sanitized_query,
    };

    // 4) 升级请求（WebSocket）：走帧级桥接（ISS-P1-01①）。
    let framing = request_body_framing(&headers, &method).map_err(ApiError::BadRequest)?;
    let (mut parts, body) = request.into_parts();
    if is_upgrade_request(&headers) {
        let ws =
            match <WebSocketUpgrade as FromRequestParts<()>>::from_request_parts(&mut parts, &())
                .await
            {
                Ok(ws) => ws,
                Err(rejection) => return Ok(rejection.into_response()),
            };
        let proxy_id = id.clone();
        let ws_headers = headers.clone();
        let ws_audit = on_audit.clone();
        return Ok(ws.on_upgrade(move |socket| {
            if let Some(cb) = ws_audit {
                cb(&claims, &proxy_id, "ws_ok");
            }
            ws_bridge(
                socket,
                ctx.addr.clone(),
                ctx.upstream_path.clone(),
                ctx.sanitized_query.clone(),
                ws_headers,
                forward_cookies,
            )
        }));
    }

    // 5) 普通 HTTP：请求体**流式**转发到上游，不再整包缓冲（内存占用有界）。
    let _ = parts;

    // 6) 构造最小 HTTP/1.1 请求（strip hop-by-hop，Host 改为回环监听器）。
    let mut request = format!(
        "{} {}{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, ctx.upstream_path, ctx.sanitized_query, ctx.addr
    );
    let conn_named = connection_named_headers(&headers);
    for (name, value) in headers.iter() {
        let name_lc = name.as_str().to_ascii_lowercase();
        if conn_named.contains(&name_lc) || skip_forward_request_header(&name_lc, forward_cookies) {
            continue;
        }
        if let Ok(v) = value.to_str() {
            request.push_str(&format!("{}: {}\r\n", name, v));
        }
    }
    if let Some(length) = framing.content_length {
        request.push_str(&format!("Content-Length: {length}\r\n\r\n"));
    } else {
        request.push_str("Transfer-Encoding: chunked\r\n\r\n");
    }

    // 7) 连接回环监听器并转发（IP 字面量，无 DNS）。
    let mut stream = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::TcpStream::connect(&ctx.addr),
    )
    .await
    .map_err(|_| ApiError::Unavailable("连接回环反代超时".into()))?
    .map_err(|e| {
        if let Some(cb) = &on_audit {
            cb(&claims, &id, "connect_failed");
        }
        ApiError::Unavailable(format!("连接回环反代失败: {e}"))
    })?;
    tokio::time::timeout(
        Duration::from_secs(15),
        stream.write_all(request.as_bytes()),
    )
    .await
    .map_err(|_| ApiError::Unavailable("转发请求头超时".into()))?
    .map_err(|e| ApiError::Unavailable(format!("转发请求失败: {e}")))?;
    if let Err(e) = forward_request_body(&mut stream, body, framing).await {
        let status = match &e {
            BodyForwardError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            BodyForwardError::Mismatch { .. } => StatusCode::BAD_REQUEST,
            BodyForwardError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            BodyForwardError::Io(_) => StatusCode::BAD_GATEWAY,
        };
        return Ok((status, e.describe()).into_response());
    }

    // 8) 读响应头（最大 64 KiB）。
    let head = read_head(&mut stream).await?;
    let (status, resp_headers, head_tail) = parse_response_head(&head)?;

    // 9) 组装回传响应：
    // - `transfer-encoding: chunked` 声明存在 → **解码** chunk 帧体后流式回传；
    // - 否则按字节流透传（SSE / 长响应不必整包缓冲）。
    let chunked = resp_headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding")
            && v.split(',')
                .any(|s| s.trim().eq_ignore_ascii_case("chunked"))
    });
    let mut out_headers = HeaderMap::new();
    let resp_conn_named = {
        let mut hm = HeaderMap::new();
        for (k, v) in &resp_headers {
            if k.eq_ignore_ascii_case("connection") {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    hm.append(header::CONNECTION, hv);
                }
            }
        }
        connection_named_headers(&hm)
    };
    for (name, value) in resp_headers {
        let n = name.to_ascii_lowercase();
        if resp_conn_named.contains(&n)
            || matches!(
                n.as_str(),
                "connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "trailer"
                    | "upgrade"
                    | "content-length"
                    | "proxy-connection"
            )
        {
            continue;
        }
        // P0-11③：本地 `/gateway`（forward_cookies=false）严格剥离 Set-Cookie，防止向
        // 127.0.0.1:19900 控制面域注入 Cookie；隔离来源（Mesh/rh-*）才允许，且强制 host-only。
        if n == "set-cookie" || n == "set-cookie2" {
            if forward_cookies {
                if let Some(clean) = sanitize_host_only_set_cookie(&value) {
                    if let Ok(hv) = HeaderValue::from_str(&clean) {
                        out_headers.append(header::SET_COOKIE, hv);
                    }
                }
            }
            continue;
        }
        // P0-11①：剥离 webproxy 内部能力前缀与回环地址，避免 `/<32hex>` 泄漏到浏览器/404。
        if n == "location" || n == "content-location" {
            if let Some(rewritten) = rewrite_gateway_location(
                &value,
                &gateway_loopback,
                &internal_prefix,
                local_gateway_base.as_deref(),
                session_token,
            ) {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(&rewritten),
                ) {
                    out_headers.append(hn, hv);
                }
            }
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            out_headers.append(hn, hv);
        }
    }
    let out_body = if chunked {
        let decoder = ChunkedDecoder::new(stream, head_tail);
        Body::from_stream(futures_util::stream::unfold(decoder, |mut d| async move {
            match d.next_bytes().await {
                Ok(None) => None,
                Err(e) => {
                    d.done = true;
                    Some((Err(e), d))
                }
                Ok(Some(bytes)) => Some((Ok(bytes), d)),
            }
        }))
    } else {
        let initial = head_tail;
        Body::from_stream(futures_util::stream::unfold(
            (stream, Some(initial)),
            |mut state| async move {
                let (socket, pending) = &mut state;
                if let Some(first) = pending.take() {
                    if !first.is_empty() {
                        return Some((Ok::<_, std::io::Error>(Bytes::from(first)), state));
                    }
                }
                let mut buf = [0u8; 8192];
                match socket.read(&mut buf).await {
                    Ok(0) | Err(_) => None,
                    Ok(n) => Some((Ok(Bytes::copy_from_slice(&buf[..n])), state)),
                }
            },
        ))
    };

    if let Some(cb) = &on_audit {
        cb(&claims, &id, "ok");
    }
    let mut response = Response::new(out_body);
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    Ok(response)
}

/// P0-11①：把 webproxy 回写的 `http://127.0.0.1:<port>/<internalPrefix>/...` 重定向
/// 还原为外部网关可用的相对路径（剥离回环权威与内部能力前缀）。
fn rewrite_gateway_location(
    raw: &str,
    loopback_addr: &str,
    internal_prefix: &str,
    local_gateway_base: Option<&str>,
    session_token: &str,
) -> Option<String> {
    let val = raw.trim();
    if val.contains('\\') || val.chars().any(char::is_control) {
        return None;
    }
    let port = loopback_addr.rsplit_once(':').map(|(_, p)| p).unwrap_or("");
    let after_scheme = val
        .strip_prefix("http://")
        .map(|s| ("http://", s))
        .or_else(|| val.strip_prefix("https://").map(|s| ("https://", s)));
    let rest = if let Some((_scheme, after)) = after_scheme {
        let (authority, rest) = match after.find(['/', '?', '#']) {
            Some(pos) => (&after[..pos], &after[pos..]),
            None => (after, "/"),
        };
        let auth_lower = authority.to_ascii_lowercase();
        let same_host = auth_lower == loopback_addr.to_ascii_lowercase()
            || (!port.is_empty() && auth_lower == format!("localhost:{port}"));
        if !same_host {
            // 非本反代回环源的地址保持原样（由上层远程桥接按外部重定向策略阻断）。
            return Some(val.to_string());
        }
        rest.to_string()
    } else if val.starts_with("//") {
        return None;
    } else {
        let head = val.split(['/', '?', '#']).next().unwrap_or("");
        if head.contains(':') {
            return None;
        }
        val.to_string()
    };
    let stripped = if rest == internal_prefix {
        "/".to_string()
    } else if let Some(after) = rest.strip_prefix(internal_prefix) {
        if after.starts_with('/') || after.starts_with('?') || after.starts_with('#') {
            after.to_string()
        } else {
            rest.clone()
        }
    } else {
        rest.clone()
    };
    let split_idx = stripped.find(['?', '#']).unwrap_or(stripped.len());
    let (raw_path, tail) = stripped.split_at(split_idx);
    let path_norm = if raw_path.is_empty() {
        String::new()
    } else {
        format!("/{}", raw_path.trim_start_matches('/'))
    };
    let out = if let Some(base) = local_gateway_base {
        let base = base.trim_end_matches('/');
        let mut target = format!("{base}{path_norm}");
        let (query_part, frag_part) = match tail.split_once('#') {
            Some((q, f)) => (q.strip_prefix('?').unwrap_or(q), format!("#{f}")),
            None => (tail.strip_prefix('?').unwrap_or(""), String::new()),
        };
        // 上游 Location 自带的 sessionToken 参数不保留（统一由下方追加当前有效 token，避免重复）。
        let filtered_query = query_part
            .split('&')
            .filter(|pair| {
                !pair.is_empty()
                    && !pair
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .eq_ignore_ascii_case("sessionToken")
            })
            .collect::<Vec<_>>()
            .join("&");
        let encoded_session = percent_encoding::utf8_percent_encode(
            session_token,
            percent_encoding::NON_ALPHANUMERIC,
        );
        if filtered_query.is_empty() {
            target.push_str(&format!("?sessionToken={encoded_session}"));
        } else {
            target.push_str(&format!("?{filtered_query}&sessionToken={encoded_session}"));
        }
        target.push_str(&frag_part);
        target
    } else if path_norm.is_empty() {
        format!("/{tail}")
    } else {
        format!("{path_norm}{tail}")
    };
    if out.starts_with("//") || out.contains('\\') {
        return None;
    }
    Some(out)
}

/// P0-11③：把上游 `Set-Cookie` 清洗为严格 host-only（剥离 Domain/Secure，归一 Path=/）。
fn sanitize_host_only_set_cookie(raw: &str) -> Option<String> {
    let mut parts = raw.split(';').map(str::trim).filter(|s| !s.is_empty());
    let name_value = parts.next()?;
    if !name_value.contains('=') || name_value.chars().any(char::is_control) {
        return None;
    }
    let mut attrs: Vec<String> = Vec::new();
    for attr in parts {
        if attr.chars().any(char::is_control) {
            continue;
        }
        let key = attr
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(key.as_str(), "domain" | "path" | "secure") {
            continue;
        }
        attrs.push(attr.to_string());
    }
    attrs.push("Path=/".to_string());
    Some(format!("{name_value}; {}", attrs.join("; ")))
}

/// 请求是否为升级请求（`Upgrade` 非空且 `Connection` 含 `upgrade`）。
fn is_upgrade_request(headers: &HeaderMap) -> bool {
    let has_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    let conn_upgrade = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        });
    has_upgrade && conn_upgrade
}

/// 转发时跳过的请求头（hop-by-hop + Host + 由网关重写的 Content-Length）。
fn skip_forward_request_header(name_lc: &str, forward_cookies: bool) -> bool {
    if name_lc == "cookie" {
        return !forward_cookies;
    }
    // 隔离来源（rh-*.localhost）保留 Authorization（OpenCode 等密码保护 WebUI）；
    // 非隔离的控制面 `/gateway` 仍严格剥离。
    if name_lc == "authorization" {
        return !forward_cookies;
    }
    matches!(
        name_lc,
        "host"
            | "referer"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "content-length"
            | "upgrade"
            | "proxy-connection"
    )
}

/// RFC 9110 §7.6.1：收集 `Connection` 头值里列出的自定义逐跳头字段名（小写）。
pub(crate) fn connection_named_headers(headers: &HeaderMap) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for value in headers.get_all(header::CONNECTION).iter() {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    out.insert(name);
                }
            }
        }
    }
    out
}

/// 剔除查询串中的网关凭据参数（大小写不敏感），保留其它参数原样（ISS-P1-01④ / ADR-0025）。
/// 返回值含前导 `?`，无剩余参数时为空串。
fn sanitize_query(raw: Option<&str>, strip_control_token: bool) -> String {
    let Some(query) = raw else {
        return String::new();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("");
            let key = percent_encoding::percent_decode_str(key).decode_utf8_lossy();
            let is_session = key.eq_ignore_ascii_case("sessionToken");
            let is_ctrl = strip_control_token && key.eq_ignore_ascii_case("token");
            !is_session && !is_ctrl
        })
        .filter(|pair| !pair.is_empty())
        .collect();
    if kept.is_empty() {
        String::new()
    } else {
        format!("?{}", kept.join("&"))
    }
}

/// WebSocket 桥接：客户端侧由 axum 完成握手，上游侧用 tungstenite 客户端连接
/// 已登记反代（ISS-P1-01①：修复前剥掉 Upgrade 写死 close，WS 必败）。
async fn ws_bridge(
    mut client: WebSocket,
    addr: String,
    upstream_path: String,
    query: String,
    client_headers: HeaderMap,
    forward_cookies: bool,
) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as TsMessage;

    let url = format!("ws://{addr}{upstream_path}{query}");
    let Ok(mut request) = url.into_client_request() else {
        let _ = client
            .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                code: 1011,
                reason: "网关内部错误".into(),
            })))
            .await;
        return;
    };
    // 转发客户端握手里的应用层头，使用与 HTTP 相同的凭据过滤规则，
    // 跳过 hop-by-hop 与由 tungstenite 自己生成的 Upgrade/Sec-WebSocket-Key。
    let conn_named = connection_named_headers(&client_headers);
    for (name, value) in &client_headers {
        let lc = name.as_str().to_ascii_lowercase();
        if conn_named.contains(&lc)
            || matches!(
                lc.as_str(),
                "host"
                    | "connection"
                    | "upgrade"
                    | "proxy-connection"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
                    | "sec-websocket-extensions"
            )
            || skip_forward_request_header(&lc, forward_cookies)
        {
            continue;
        }
        request.headers_mut().append(name.clone(), value.clone());
    }
    let tcp = match tokio::net::TcpStream::connect(&addr).await {
        Ok(stream) => stream,
        Err(err) => {
            tracing::warn!(error = %err, addr, "WebProxy 网关 WebSocket 上游连接失败");
            let mut client = client;
            let _ = client
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code: 1011,
                    reason: format!("连接上游失败: {err}").into(),
                })))
                .await;
            return;
        }
    };
    let upstream = match tokio_tungstenite::client_async(request, tcp).await {
        Ok((stream, _response)) => stream,
        Err(err) => {
            tracing::warn!(error = %err, addr, "WebProxy 网关 WebSocket 上游握手失败");
            let mut client = client;
            let _ = client
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code: 1011,
                    reason: format!("上游 WebSocket 握手失败: {err}").into(),
                })))
                .await;
            return;
        }
    };
    let (mut up_tx, mut up_rx) = upstream.split();
    let (mut cli_tx, mut cli_rx) = client.split();

    loop {
        tokio::select! {
            incoming = cli_rx.next() => {
                match incoming {
                    None | Some(Err(_)) => break,
                    Some(Ok(msg)) => {
                        let ts = match msg {
                            Message::Text(t) => TsMessage::Text(t.to_string().into()),
                            Message::Binary(b) => TsMessage::Binary(b),
                            Message::Ping(p) => TsMessage::Ping(p),
                            Message::Pong(p) => TsMessage::Pong(p),
                            Message::Close(f) => TsMessage::Close(f.map(|f| {
                                tokio_tungstenite::tungstenite::protocol::CloseFrame {
                                    code: f.code.into(),
                                    reason: f.reason.to_string().into(),
                                }
                            })),
                        };
                        if up_tx.send(ts).await.is_err() {
                            break;
                        }
                    }
                }
            }
            incoming = up_rx.next() => {
                match incoming {
                    None | Some(Err(_)) => break,
                    Some(Ok(msg)) => {
                        let out = match msg {
                            TsMessage::Text(t) => Message::Text(t.to_string().into()),
                            TsMessage::Binary(b) => Message::Binary(b),
                            TsMessage::Ping(p) => Message::Ping(p),
                            TsMessage::Pong(p) => Message::Pong(p),
                            TsMessage::Close(f) => Message::Close(f.map(|f| {
                                let code: u16 = f.code.into();
                                axum::extract::ws::CloseFrame {
                                    code,
                                    reason: f.reason.to_string().into(),
                                }
                            })),
                            TsMessage::Frame(_) => continue,
                        };
                        let is_close = matches!(out, Message::Close(_));
                        if cli_tx.send(out).await.is_err() || is_close {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = up_tx.close().await;
    let _ = cli_tx.close().await;
}

/// 校验 web_proxy 权限的 Session Token：会话 id 取自 token 载荷，
/// 签名 / 实例 / 过期 / 权限位由 `HostRuntime::verify_webproxy_token` 完整校验。
fn verify_webproxy_token(
    host: &Arc<HostRuntime>,
    token: &str,
    expected_device: Option<&str>,
) -> Result<mobihop_host::SessionTokenClaims, ApiError> {
    let result = if let Some(device) = expected_device {
        // Phase 2：Mesh 网关按来源虚拟 IP 反查设备并强制比对绑定。
        host.verify_webproxy_token_for_device(
            token,
            HostPermission::WebProxy,
            Some(device),
            mobihop_host::error::now_ms(),
        )
    } else {
        // 本地回环网关：无法从回环地址反查设备身份，仅校验 token 自身签名/会话/权限。
        host.verify_webproxy_token(
            token,
            HostPermission::WebProxy,
            mobihop_host::error::now_ms(),
        )
    };
    result.map_err(|err| {
        ApiError::Unauthorized(format!(
            "WebProxy Session Token 被拒绝: {err}（{}）",
            err.code()
        ))
    })
}

async fn read_head(stream: &mut tokio::net::TcpStream) -> Result<Vec<u8>, ApiError> {
    const MAX_HEAD: usize = 64 * 1024;
    let mut head = Vec::with_capacity(2048);
    let mut buf = [0u8; 4096];
    loop {
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() >= MAX_HEAD {
            return Err(ApiError::Unavailable("上游响应头超过 64 KiB 上限".into()));
        }
        let n = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut buf))
            .await
            .map_err(|_| ApiError::Unavailable("读取上游响应头超时".into()))?
            .map_err(|e| ApiError::Unavailable(format!("读取上游响应失败: {e}")))?;
        if n == 0 {
            break;
        }
        let keep = (MAX_HEAD - head.len()).min(n);
        head.extend_from_slice(&buf[..keep]);
        if keep < n {
            return Err(ApiError::Unavailable("上游响应头超过 64 KiB 上限".into()));
        }
    }
    Ok(head)
}

/// 解析响应头产出：状态、头列表、**头部结束标记之后已读到的字节**（chunked 解码器续用）。
type ParsedHead = (StatusCode, Vec<(String, String)>, Vec<u8>);

/// 解析响应头；同时返回**头部结束标记之后已经读到的字节**（chunked 解码器续用）。
fn parse_response_head(head: &[u8]) -> Result<ParsedHead, ApiError> {
    let split = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ApiError::Unavailable("上游响应头不完整".into()))?;
    let text = std::str::from_utf8(&head[..split])
        .map_err(|_| ApiError::Unavailable("上游响应头非 UTF-8".into()))?;
    let tail = head[split + 4..].to_vec();
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ApiError::Unavailable("上游响应无状态行".into()))?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| ApiError::Unavailable("上游状态行非法".into()))?;
    let status =
        StatusCode::from_u16(code).map_err(|_| ApiError::Unavailable("上游状态码非法".into()))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok((status, headers, tail))
}

/// HTTP/1.1 chunked 解码器（ISS-P1-01②）：把 `长度\r\n数据\r\n … 0\r\n[trailer]\r\n`
/// 还原成纯字节流；有界缓冲、拒绝异常长度行。
struct ChunkedDecoder {
    stream: tokio::net::TcpStream,
    buf: VecDeque<u8>,
    /// 当前块剩余字节数；`None` = 下一个要读的是长度行。
    remaining: Option<u64>,
    done: bool,
}

const MAX_CHUNK_SIZE_LINE: usize = 64;
const MAX_SINGLE_CHUNK: u64 = 64 * 1024 * 1024;

impl ChunkedDecoder {
    fn new(stream: tokio::net::TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            stream,
            buf: prefix.into(),
            remaining: None,
            done: false,
        }
    }

    async fn fill(&mut self) -> Result<usize, std::io::Error> {
        let mut tmp = [0u8; 8192];
        let n = self.stream.read(&mut tmp).await?;
        self.buf.extend(tmp[..n].iter().copied());
        Ok(n)
    }

    async fn next_bytes(&mut self) -> Result<Option<Bytes>, std::io::Error> {
        if self.done {
            return Ok(None);
        }
        loop {
            match self.remaining {
                Some(0) => {
                    // 数据块结束：消费 CRLF。
                    while self.buf.len() < 2 && self.fill().await? > 0 {}
                    if self.buf.len() < 2 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "chunk 结束缺少 CRLF",
                        ));
                    }
                    let b0 = self.buf.pop_front().unwrap_or(0);
                    let b1 = self.buf.pop_front().unwrap_or(0);
                    if !(b0 == b'\r' && b1 == b'\n') {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "chunk 后缺少 CRLF",
                        ));
                    }
                    self.remaining = None;
                }
                Some(n) => {
                    if self.buf.is_empty() && self.fill().await? == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "chunk 数据被截断",
                        ));
                    }
                    let take = (self.buf.len() as u64).min(n);
                    let out: Vec<u8> = self.buf.drain(..take as usize).collect();
                    self.remaining = Some(n - take);
                    if !out.is_empty() {
                        return Ok(Some(Bytes::from(out)));
                    }
                }
                None => {
                    // 读长度行。
                    let line_end = find_crlf(&self.buf);
                    while line_end.is_none() {
                        if self.buf.len() > MAX_CHUNK_SIZE_LINE {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "chunk 长度行过长",
                            ));
                        }
                        if self.fill().await? == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "chunk 长度行不完整",
                            ));
                        }
                        let line_end_now = find_crlf(&self.buf);
                        if line_end_now.is_some() {
                            break;
                        }
                    }
                    let pos = match line_end {
                        Some(p) => p,
                        None => find_crlf(&self.buf).ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "chunk 长度行不完整",
                            )
                        })?,
                    };
                    let line: Vec<u8> = self.buf.drain(..pos).collect();
                    // 丢弃 CRLF。
                    self.buf.drain(..2);
                    let text = String::from_utf8_lossy(&line);
                    let size_part = text.split(';').next().unwrap_or("").trim();
                    if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("非法 chunk 长度: {size_part:?}"),
                        ));
                    }
                    let size = u64::from_str_radix(size_part, 16).map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("非法 chunk 长度: {size_part:?}"),
                        )
                    })?;
                    if size > MAX_SINGLE_CHUNK {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "chunk 过大",
                        ));
                    }
                    if size == 0 {
                        // 末块：吞掉 trailer（读到空行为止；连接直接关闭也接受）。
                        self.done = true;
                        self.consume_trailers().await;
                        return Ok(None);
                    }
                    self.remaining = Some(size);
                }
            }
        }
    }

    async fn consume_trailers(&mut self) {
        // trailer 处理是尽力而为：最长 8 KiB，见到空行或 EOF 即停。
        let mut budget = 8192usize;
        while budget > 0 {
            let pos = find_crlf(&self.buf);
            match pos {
                Some(0) => {
                    self.buf.drain(..2);
                    break;
                }
                Some(p) => {
                    self.buf.drain(..p + 2);
                    budget = budget.saturating_sub(p + 2);
                }
                None => {
                    let mut tmp = [0u8; 1024];
                    match self.stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            self.buf.extend(tmp[..n].iter().copied());
                            budget = budget.saturating_sub(n);
                        }
                    }
                }
            }
        }
    }
}

fn find_crlf(buf: &VecDeque<u8>) -> Option<usize> {
    let bytes: Vec<u8> = buf.iter().copied().collect();
    bytes.windows(2).position(|w| w == b"\r\n")
}

fn audit(state: &ApiState, claims: &mobihop_host::SessionTokenClaims, id: &str, outcome: &str) {
    state.record_event(
        EventKind::Agent,
        if outcome.ends_with("ok") {
            Severity::Info
        } else {
            Severity::Warn
        },
        format!(
            "WebProxy 网关 {outcome}: proxy={id} session={}",
            claims.session_id
        ),
        None,
    );
    let principal = match claims.device_id.as_deref() {
        Some(device) => mobihop_agent::identity::Principal::device(device),
        None => mobihop_agent::identity::Principal::local_token(format!(
            "session-token-{}",
            claims.nonce
        )),
    };
    let at_ms = mobihop_host::error::now_ms();
    state.record_audit(mobihop_agent::audit::AuditEntry {
        at_ms,
        caller_node_id: principal
            .device_id
            .clone()
            .unwrap_or_else(|| "local".into()),
        caller_alias: principal.display_name(),
        tool_name: "host.webproxy.gateway".into(),
        args_summary: format!("proxy={id}"),
        outcome: outcome.into(),
        reason: None,
        call_id: Some(format!("gateway-{at_ms}-{id}")),
        session_id: Some(claims.session_id.clone()),
        principal: Some(principal),
        ..Default::default()
    });
}

// 注：`From<HostError> for ApiError` 由 server.rs 提供（Unauthorized → 403）。

#[cfg(test)]
mod p0_11_tests {
    use super::*;

    /// P0-11①：webproxy 回写的回环 + 内部能力前缀重定向必须被剥离为相对路径。
    #[test]
    fn gateway_strips_internal_prefix_and_loopback_from_location() {
        let prefix = "/0123456789abcdef0123456789abcdef";
        let addr = "127.0.0.1:45678";
        assert_eq!(
            rewrite_gateway_location(
                &format!("http://127.0.0.1:45678{prefix}/chat?ok=1"),
                addr,
                prefix,
                None,
                "",
            ),
            Some("/chat?ok=1".to_string())
        );
        assert_eq!(
            rewrite_gateway_location(
                &format!("http://localhost:45678{prefix}"),
                addr,
                prefix,
                None,
                "",
            ),
            Some("/".to_string())
        );
        assert_eq!(
            rewrite_gateway_location("chat", addr, prefix, None, ""),
            Some("/chat".to_string())
        );
        // 外部重定向保持原样（由上层桥接策略判断）。
        assert_eq!(
            rewrite_gateway_location("https://example.com/x", addr, prefix, None, ""),
            Some("https://example.com/x".to_string())
        );
        // 非 http 的双斜杠/反斜杠被拒绝。
        assert_eq!(
            rewrite_gateway_location("//evil.example", addr, prefix, None, ""),
            None
        );
        assert_eq!(
            rewrite_gateway_location("javascript:alert(1)", addr, prefix, None, ""),
            None
        );
    }

    #[test]
    fn local_gateway_location_wraps_into_gateway_base_and_encodes_session_token() {
        let prefix = "/abcdef0123456789abcdef0123456789";
        let addr = "127.0.0.1:45678";
        let base = "/api/v1/host/webproxies/wp-1/gateway";
        assert_eq!(
            rewrite_gateway_location(
                &format!("http://127.0.0.1:45678{prefix}/chat?a=1"),
                addr,
                prefix,
                Some(base),
                "tok +/=",
            ),
            Some(
                "/api/v1/host/webproxies/wp-1/gateway/chat?a=1&sessionToken=tok%20%2B%2F%3D"
                    .to_string()
            )
        );
        assert_eq!(
            rewrite_gateway_location("chat", addr, prefix, Some(base), "st"),
            Some("/api/v1/host/webproxies/wp-1/gateway/chat?sessionToken=st".to_string())
        );
        assert_eq!(
            rewrite_gateway_location(
                &format!("{prefix}/next?sessionToken=old&x=2"),
                addr,
                prefix,
                Some(base),
                "new",
            ),
            Some("/api/v1/host/webproxies/wp-1/gateway/next?x=2&sessionToken=new".to_string())
        );
        assert_eq!(
            rewrite_gateway_location("javascript:alert(1)", addr, prefix, Some(base), "st"),
            None
        );
        assert_eq!(
            rewrite_gateway_location("//evil.example/x", addr, prefix, Some(base), "st"),
            None
        );
    }

    #[test]
    fn connection_named_headers_and_cl_te_smuggling_guard() {
        let mut hm = HeaderMap::new();
        hm.append(
            header::CONNECTION,
            HeaderValue::from_static("Keep-Alive, X-Hop"),
        );
        hm.append(header::CONNECTION, HeaderValue::from_static("x-other"));
        hm.insert("x-hop", HeaderValue::from_static("secret-hop"));
        hm.insert("x-other", HeaderValue::from_static("1"));
        hm.insert("x-end-to-end", HeaderValue::from_static("keep"));
        let named = connection_named_headers(&hm);
        assert!(named.contains("keep-alive"));
        assert!(named.contains("x-hop"));
        assert!(named.contains("x-other"));
        assert!(!named.contains("x-end-to-end"));

        let mut smuggle = HeaderMap::new();
        smuggle.insert(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        smuggle.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert!(request_body_framing(&smuggle, &Method::POST).is_err());
    }

    /// P0-11③：Set-Cookie 清洗为 host-only（去 Domain/Secure，Path=/）。
    #[test]
    fn gateway_set_cookie_is_host_only() {
        let clean = sanitize_host_only_set_cookie(
            "sid=abc; Domain=evil.example; Secure; HttpOnly; Path=/x",
        )
        .expect("应清洗成功");
        assert!(!clean.to_ascii_lowercase().contains("domain="), "{clean}");
        assert!(!clean.to_ascii_lowercase().contains("secure"), "{clean}");
        assert!(clean.contains("Path=/"), "{clean}");
        assert!(clean.contains("HttpOnly"), "{clean}");
        assert!(clean.starts_with("sid=abc"));
    }

    /// P0-11②/③：隔离来源保留 Cookie/Authorization；非隔离 `/gateway` 全部剥离。
    #[test]
    fn gateway_header_policy_depends_on_isolation() {
        assert!(skip_forward_request_header("cookie", false));
        assert!(skip_forward_request_header("authorization", false));
        assert!(!skip_forward_request_header("cookie", true));
        assert!(!skip_forward_request_header("authorization", true));
        assert!(skip_forward_request_header("host", true));
    }

    fn test_framing(content_length: Option<u64>, chunked: bool) -> BodyFraming {
        BodyFraming {
            content_length,
            chunked,
        }
    }

    /// Phase 3 收尾：大于旧 1 MiB 缓冲上限的请求体按 Content-Length 流式转发。
    #[tokio::test]
    async fn streaming_body_forwards_large_content_length_upload() {
        let payload = vec![b'x'; 2 * 1024 * 1024 + 17];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reader = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await.unwrap();
            received
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sent = forward_request_body(
            &mut client,
            Body::from(payload.clone()),
            test_framing(Some(payload.len() as u64), false),
        )
        .await
        .unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(sent, payload.len() as u64);
        assert_eq!(reader.await.unwrap(), payload);
    }

    /// Phase 3 收尾：未知长度请求体按 chunked 边读边写并正确收尾。
    #[tokio::test]
    async fn streaming_body_chunk_encodes_streamed_upload() {
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from(vec![b'a'; 700_000])),
            Ok(Bytes::from(vec![b'b'; 700_000])),
            Ok(Bytes::from(vec![b'c'; 17])),
        ];
        let body = Body::from_stream(futures_util::stream::iter(chunks));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reader = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await.unwrap();
            received
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sent = forward_request_body(&mut client, body, test_framing(None, true))
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let wire = reader.await.unwrap();
        assert_eq!(sent, 1_400_017);
        assert!(wire.ends_with(b"0\r\n\r\n"));
        let text = String::from_utf8_lossy(&wire);
        let mut rest = text.as_ref();
        let mut decoded = Vec::new();
        while let Some(pos) = rest.find("\r\n") {
            let size = usize::from_str_radix(&rest[..pos], 16).unwrap();
            rest = &rest[pos + 2..];
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(&rest.as_bytes()[..size]);
            rest = &rest[size + 2..];
        }
        let mut expected = vec![b'a'; 700_000];
        expected.extend(vec![b'b'; 700_000]);
        expected.extend(vec![b'c'; 17]);
        assert_eq!(decoded, expected);
    }
}
