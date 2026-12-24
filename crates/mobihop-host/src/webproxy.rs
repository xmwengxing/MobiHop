//! Web 反代（G1）：把本地 / 内网 HTTP 服务暴露成**受控**入口。
//!
//! 设计要点（ROADMAP §7.2「Web 反代」）：
//! - **动态端口**：每个服务绑定 `127.0.0.1:0`，内核分配端口后回报；不占用固定端口。
//! - **能力前缀**：URL 必须带 `/<随机 token>/` 才能访问（浏览器可以直接用），
//!   这既是「每服务独立 ID 与授权记录」，也避免同机其他进程裸猜端口。
//! - **HTTP / WS / SSE 全支持**：普通请求走共享 hyper 客户端；`Upgrade` 请求走
//!   **原始 TCP 握手 + 双向字节复制**，不依赖客户端库的升级语义。
//! - **重写**：`Host` 改成目标地址，`Origin`/`Referer` 改成目标源，`Set-Cookie`
//!   去掉 `Domain`、`Path` 归一到 `/`，`Location` 指回反代入口。
//! - **取消与心跳**：`stop()` 关闭监听并丢弃在途连接；`lastActivityMs` 供空闲回收
//!   （[`WebProxyManager::stop_idle`]）。上传下载按流式转发，不整包缓冲。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::error::{now_ms, HostError, HostResult};

#[path = "webproxy_browser.rs"]
mod browser;
pub use browser::{BrowserGrantView, MAX_BROWSER_GRANTS, MAX_GRANT_STREAMS, MAX_GRANT_TTL_MS};

type ProxyBody = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

/// 单节点同时运行的反代服务上限。
pub const MAX_PROXIES: usize = 8;
/// 空闲回收阈值（30 分钟无请求）。
pub const IDLE_TIMEOUT_MS: u64 = 30 * 60 * 1000;
/// 上游响应头超时。
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

/// 反代启动规格。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebProxySpec {
    /// 目标基址，如 `http://127.0.0.1:5173`；只支持 `http`（TLS 由上层前置）。
    ///
    /// **底座强制（ISS-P0-05）**：host 必须是回环地址字面量（127.0.0.0/8、::1）
    /// 或解析后**全部落在回环**的主机名（如 `localhost`）；校验后的 IP 会被钉扎，
    /// 转发不再重新 DNS 解析（防 DNS rebinding）。非回环目标一律拒绝。
    pub target: String,
    #[serde(default)]
    pub label: Option<String>,
}

/// 反代服务只读视图。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebProxyView {
    pub id: String,
    pub label: Option<String>,
    /// 创建方指定的宿主会话；未指定的入口只能通过本机能力前缀使用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_session_id: Option<String>,
    pub target: String,
    pub port: u16,
    /// 访问前缀（含 token），形如 `/3f2a...`；浏览器地址为
    /// `http://127.0.0.1:<port><pathPrefix>/`。
    pub path_prefix: String,
    pub created_at_ms: u64,
    pub last_activity_ms: u64,
    pub requests: u64,
    pub bytes_out: u64,
}

struct ProxyService {
    client: Client<HttpConnector, ProxyBody>,
    id: String,
    label: Option<String>,
    token: String,
    target_authority: String,
    target_root: String,
    target_addr: SocketAddr,
    /// 已校验的**数值 IP 字面量**（`ip:port`）：HTTP 转发拼 URI 用，连接层不再解析 DNS
    /// （ISS-P0-05 防 rebinding：Host 头保留原 authority，连接只认这个钉扎地址）。
    connect_authority: String,
    owner_session_id: Option<String>,
    port: u16,
    created_at_ms: u64,
    requests: AtomicU64,
    bytes_out: AtomicU64,
    last_activity_ms: AtomicU64,
    stop: watch::Sender<bool>,
    handle: Mutex<Option<JoinHandle<()>>>,
    /// 浏览器授权（ADR-0018），按主机名标签索引。
    grants: browser::Grants,
}

impl ProxyService {
    fn path_prefix(&self) -> String {
        format!("/{}", self.token)
    }

    fn view(&self) -> WebProxyView {
        WebProxyView {
            id: self.id.clone(),
            label: self.label.clone(),
            owner_session_id: self.owner_session_id.clone(),
            target: format!("http://{}{}", self.target_authority, self.target_root),
            port: self.port,
            path_prefix: self.path_prefix(),
            created_at_ms: self.created_at_ms,
            last_activity_ms: self.last_activity_ms.load(Ordering::Relaxed),
            requests: self.requests.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
        }
    }

    fn touch(&self) {
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
    }
}

impl Drop for ProxyService {
    fn drop(&mut self) {
        browser::revoke_all(&self.grants);
        let _ = self.stop.send(true);
    }
}

/// Web 反代管理器（进程内单例）。
pub struct WebProxyManager {
    client: Client<HttpConnector, ProxyBody>,
    services: Mutex<HashMap<String, Arc<ProxyService>>>,
    max: usize,
}

impl WebProxyManager {
    pub fn new(max: usize) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(5)));
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            client,
            services: Mutex::new(HashMap::new()),
            max: max.clamp(1, MAX_PROXIES),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<ProxyService>>> {
        self.services.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 启动仅供本机使用的反代（动态端口）。
    pub async fn start(&self, spec: &WebProxySpec) -> HostResult<WebProxyView> {
        self.start_with_owner(spec, None).await
    }

    /// 归属在公布入口前固定。传入会话的调用方须先校验会话存在及创建者权限。
    pub async fn start_with_owner(
        &self,
        spec: &WebProxySpec,
        owner_session_id: Option<&str>,
    ) -> HostResult<WebProxyView> {
        if owner_session_id.is_some_and(|id| id.trim().is_empty()) {
            return Err(HostError::Invalid("反代归属会话不能为空".into()));
        }
        if self.lock().len() >= self.max {
            return Err(HostError::Exhausted(format!(
                "反代服务数已达上限（{}）",
                self.max
            )));
        }
        let target = Uri::from_str(spec.target.trim())
            .map_err(|err| HostError::Invalid(format!("target 不是合法 URL: {err}")))?;
        if target.scheme_str() != Some("http") {
            return Err(HostError::Invalid(
                "Web 反代当前只支持 http 目标（TLS 目标请先用本机转发）".into(),
            ));
        }
        let authority = target
            .authority()
            .ok_or_else(|| HostError::Invalid("target 缺少 host:port".into()))?
            .as_str()
            .to_string();
        let host = target
            .host()
            .ok_or_else(|| HostError::Invalid("target 缺少 host".into()))?
            .to_string();
        let port = target.port_u16().unwrap_or(80);
        let target_addr = resolve_loopback_target(host.as_str(), port).await?;
        let connect_authority = target_addr.to_string();
        let target_root = target.path().trim_end_matches('/').to_string();

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|err| HostError::Unavailable(format!("绑定反代端口失败: {err}")))?;
        let actual_port = listener
            .local_addr()
            .map_err(|err| HostError::Internal(format!("读取反代端口失败: {err}")))?
            .port();

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let service = Arc::new(ProxyService {
            client: self.client.clone(),
            id: format!("wp-{}", crate::random_hex(8)),
            label: spec.label.clone().filter(|l| !l.trim().is_empty()),
            token: crate::random_hex(16),
            target_authority: authority,
            target_root,
            target_addr,
            connect_authority,
            owner_session_id: owner_session_id.map(str::to_owned),
            port: actual_port,
            created_at_ms: now_ms(),
            requests: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            last_activity_ms: AtomicU64::new(now_ms()),
            stop: stop_tx,
            handle: Mutex::new(None),
            grants: Mutex::new(HashMap::new()),
        });

        // DNS 和 bind 会让出执行权；以登记时的实际数量裁决并发启动。
        let mut services = self.lock();
        if services.len() >= self.max {
            return Err(HostError::Exhausted(format!(
                "反代服务数已达上限（{}）",
                self.max
            )));
        }
        let loop_service = service.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let service = loop_service.clone();
                                let mut conn_stop = stop_rx.clone();
                                tokio::spawn(async move {
                                    let io = TokioIo::new(stream);
                                    let conn = hyper::server::conn::http1::Builder::new()
                                        .serve_connection(
                                            io,
                                            service_fn(move |req| handle_request(service.clone(), req)),
                                        )
                                        .with_upgrades();
                                    tokio::pin!(conn);
                                    // `stop()` 发出信号时立即关闭在途 SSE / WebSocket 连接，而不只是停止 accept。
                                    tokio::select! {
                                        _ = &mut conn => {}
                                        _ = conn_stop.changed() => {}
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "Web 反代监听失败，服务退出");
                                break;
                            }
                        }
                    }
                }
            }
        });
        *service.handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);

        let view = service.view();
        services.insert(service.id.clone(), service);
        tracing::info!(id = %view.id, port = view.port, target = %view.target, "Web 反代已启动");
        Ok(view)
    }

    pub fn list(&self) -> Vec<WebProxyView> {
        let mut views: Vec<WebProxyView> = self.lock().values().map(|s| s.view()).collect();
        views.sort_by_key(|v| v.created_at_ms);
        views
    }

    pub fn get(&self, id: &str) -> HostResult<WebProxyView> {
        self.lock()
            .get(id)
            .map(|s| s.view())
            .ok_or_else(|| HostError::NotFound(format!("反代服务不存在: {id}")))
    }

    /// 停止服务并移除记录（等待监听任务退出，端口立即可复用）。
    pub async fn stop(&self, id: &str) -> HostResult<WebProxyView> {
        let service = self
            .lock()
            .remove(id)
            .ok_or_else(|| HostError::NotFound(format!("反代服务不存在: {id}")))?;
        let view = service.view();
        browser::revoke_all(&service.grants);
        let _ = service.stop.send(true);
        // 先取出句柄再 await：`if let` 里的临时 MutexGuard 会跨 await，导致 future 非 Send。
        let handle = {
            let mut guard = service.handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(handle) = handle {
            let mut handle = handle;
            // 先等监听循环自己退出（listener 随之 drop）；超时才 abort。
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                tracing::warn!(id = %view.id, "反代监听任务未在 2s 内退出，已强制取消");
            }
        }
        tracing::info!(id = %view.id, "Web 反代已停止");
        Ok(view)
    }

    /// 回收空闲服务（无请求超过 `idle_ms`）。
    pub async fn stop_idle(&self, idle_ms: u64) -> Vec<WebProxyView> {
        let now = now_ms();
        let expired: Vec<String> = self
            .lock()
            .values()
            .filter(|s| now.saturating_sub(s.last_activity_ms.load(Ordering::Relaxed)) > idle_ms)
            .map(|s| s.id.clone())
            .collect();
        let mut stopped = Vec::new();
        for id in expired {
            if let Ok(view) = self.stop(&id).await {
                stopped.push(view);
            }
        }
        stopped
    }

    /// 停止全部服务（节点停机）。
    pub async fn stop_all(&self) {
        let ids: Vec<String> = self.lock().keys().cloned().collect();
        for id in ids {
            let _ = self.stop(&id).await;
        }
    }

    /// 读取该会话的入口；访问请求不能建立或转移归属。
    pub fn get_for_gateway(&self, id: &str, session_id: &str) -> HostResult<WebProxyView> {
        let services = self.lock();
        let service = services
            .get(id)
            .ok_or_else(|| HostError::NotFound(format!("反代服务不存在: {id}")))?;
        if service.owner_session_id.as_deref() != Some(session_id) {
            return Err(HostError::Unauthorized("该反代未授权给此会话".into()));
        }
        Ok(service.view())
    }

    /// 发现本机可用的回环端口（常见开发端口；返回真实可连接的）。
    pub async fn discover_loopback(candidates: &[u16], timeout: Duration) -> Vec<u16> {
        let mut found = Vec::new();
        for port in candidates {
            let addr = SocketAddr::from(([127, 0, 0, 1], *port));
            if tokio::time::timeout(timeout, TcpStream::connect(addr))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                found.push(*port);
            }
        }
        found
    }
}

/// 底座回环强制（ISS-P0-05）：目标 host 必须解析为**纯回环**。
///
/// - IP 字面量：必须 `127.0.0.0/8` 或 `::1`；
/// - 主机名：解析结果的**每一个**地址都必须是回环（否则拒绝），之后连接只使用
///   校验过的 IP（钉扎），后续 DNS 应答变化不影响已建立的转发目标。
async fn resolve_loopback_target(host: &str, port: u16) -> HostResult<SocketAddr> {
    // http::Uri 的 IPv6 authority 保留方括号；IpAddr 接受裸 IPv6 字面量。
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !ip.is_loopback() {
            return Err(HostError::Invalid(format!(
                "Web 反代目标必须是本机回环地址（拒绝 {ip}:{port}；防 SSRF/内网管理面）"
            )));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| HostError::Invalid(format!("解析目标地址失败: {err}")))?
        .collect();
    if addrs.is_empty() {
        return Err(HostError::Invalid(format!("目标 {host} 没有可用 IP")));
    }
    if let Some(non_loopback) = addrs.iter().find(|addr| !addr.ip().is_loopback()) {
        return Err(HostError::Invalid(format!(
            "Web 反代目标 {host} 解析到非回环地址 {}（拒绝：防 SSRF/DNS rebinding）",
            non_loopback.ip()
        )));
    }
    // 钉扎选择：优先能连通的回环地址（服务常只绑 v4 或 v6）；都连不上时
    // 退到 v4 优先顺序（启动时服务未就绪的常见情形）。
    for addr in &addrs {
        if tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            return Ok(*addr);
        }
    }
    addrs.sort_by_key(|addr| if addr.ip().is_ipv4() { 0 } else { 1 });
    Ok(addrs[0])
}

async fn handle_request(
    service: Arc<ProxyService>,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    Ok(proxy(service, req).await)
}

async fn proxy(service: Arc<ProxyService>, req: Request<Incoming>) -> Response<ProxyBody> {
    if let Some((label, port)) = browser::host_label(req.headers()) {
        return browser::handle(service, req, label, port).await;
    }
    service.requests.fetch_add(1, Ordering::Relaxed);
    service.touch();

    let prefix = service.path_prefix();
    let full_path = req.uri().path();
    let Some(rest) = full_path.strip_prefix(&prefix) else {
        return text_response(
            StatusCode::NOT_FOUND,
            "未知的反代能力前缀（每个服务有独立 token）",
        );
    };
    if !rest.is_empty() && !rest.starts_with('/') {
        return text_response(StatusCode::NOT_FOUND, "反代路径非法");
    }
    let upstream_path = format!(
        "{}{}",
        service.target_root,
        if rest.is_empty() { "/" } else { rest }
    );
    let upstream_uri = match req.uri().query() {
        // 连接层使用**钉扎的数值 IP**（ISS-P0-05：防 DNS rebinding，不再解析）；
        // Host 头仍是原始 authority（见 forward_request_headers），虚主机校验不受影响。
        Some(query) => format!(
            "http://{}{upstream_path}?{query}",
            service.connect_authority
        ),
        None => format!("http://{}{upstream_path}", service.connect_authority),
    };

    if is_upgrade(&req) {
        return proxy_upgrade(service, req, &upstream_path).await;
    }

    let (parts, body) = req.into_parts();
    let body: ProxyBody = body
        .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
        .boxed();

    let outbound = Request::builder()
        .method(parts.method.clone())
        .uri(upstream_uri);
    let headers = forward_request_headers(&service, &parts.headers);
    let mut request = match outbound.body(body) {
        Ok(request) => request,
        Err(err) => {
            return text_response(StatusCode::BAD_REQUEST, format!("构造上游请求失败: {err}"))
        }
    };
    *request.headers_mut() = headers;

    let response =
        match tokio::time::timeout(UPSTREAM_TIMEOUT, service.client.request(request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(err)) => {
                return text_response(StatusCode::BAD_GATEWAY, format!("上游不可达: {err}"))
            }
            Err(_) => {
                return text_response(StatusCode::GATEWAY_TIMEOUT, "上游响应超时");
            }
        };

    let (parts, body) = response.into_parts();
    let mut builder = Response::builder().status(parts.status);
    for (name, value) in rewrite_response_headers(&service, &parts.headers) {
        builder = builder.header(name, value);
    }
    let body: ProxyBody = body
        .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
        .boxed();
    match builder.body(body) {
        Ok(response) => response,
        Err(err) => text_response(StatusCode::BAD_GATEWAY, format!("转发响应失败: {err}")),
    }
}

fn is_upgrade(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty())
}

/// 升级请求（WebSocket 等）：原始 TCP 握手 + 双向复制。
async fn proxy_upgrade(
    service: Arc<ProxyService>,
    mut req: Request<Incoming>,
    upstream_path: &str,
) -> Response<ProxyBody> {
    let on_upgrade = hyper::upgrade::on(&mut req);
    let path = match req.uri().query() {
        Some(query) => format!("{upstream_path}?{query}"),
        None => upstream_path.to_string(),
    };
    let mut stream = match TcpStream::connect(service.target_addr).await {
        Ok(stream) => stream,
        Err(err) => return text_response(StatusCode::BAD_GATEWAY, format!("上游连接失败: {err}")),
    };

    let mut head = format!("{} {} HTTP/1.1\r\n", req.method(), path);
    let mut wrote_host = false;
    let req_conn_named = connection_named_headers(req.headers());
    for (name, value) in req.headers() {
        let Ok(value) = value.to_str() else { continue };
        let name_lc = name.as_str().to_ascii_lowercase();
        if name_lc == "host" {
            head.push_str(&format!("Host: {}\r\n", service.target_authority));
            wrote_host = true;
            continue;
        }
        if name_lc == "origin" {
            head.push_str(&format!("Origin: http://{}\r\n", service.target_authority));
            continue;
        }
        if name_lc == "upgrade" {
            head.push_str(&format!("Upgrade: {value}\r\n"));
            continue;
        }
        if hop_header_skipped(&name_lc, &req_conn_named) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !wrote_host {
        head.push_str(&format!("Host: {}\r\n", service.target_authority));
    }
    head.push_str("Connection: Upgrade\r\n");
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).await.is_err() {
        return text_response(StatusCode::BAD_GATEWAY, "上游握手写入失败");
    }

    // 只读响应头（上限 16 KiB），升级后的字节由双向复制接管。
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
    while header_end(&buffer).is_none() {
        if buffer.len() > 16 * 1024 {
            return text_response(StatusCode::BAD_GATEWAY, "上游响应头过大");
        }
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await;
        match read {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
            _ => return text_response(StatusCode::GATEWAY_TIMEOUT, "上游握手超时"),
        }
    }
    let Some(end) = header_end(&buffer) else {
        return text_response(StatusCode::BAD_GATEWAY, "上游没有返回完整响应头");
    };
    let head_text = String::from_utf8_lossy(&buffer[..end]).to_string();
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .and_then(|code| StatusCode::from_u16(code).ok())
        .unwrap_or(StatusCode::BAD_GATEWAY);

    let mut response = Response::builder().status(status);
    let header_lines: Vec<(&str, &str)> = lines
        .filter_map(|line| {
            if line.is_empty() {
                None
            } else {
                line.split_once(':').map(|(n, v)| (n.trim(), v.trim()))
            }
        })
        .collect();
    let resp_named = connection_named_tokens(
        header_lines
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("connection"))
            .map(|(_, v)| *v),
    );
    for (name, value) in header_lines {
        let name_lc = name.to_ascii_lowercase();
        if name_lc == "upgrade" {
            response = response.header(name, value);
            continue;
        }
        if hop_header_skipped(&name_lc, &resp_named) {
            continue;
        }
        response = response.header(name, value);
    }
    if status == StatusCode::SWITCHING_PROTOCOLS {
        response = response.header(header::CONNECTION, "Upgrade");
    }
    let leftover = buffer[end..].to_vec();

    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let mut client = TokioIo::new(upgraded);
        if !leftover.is_empty() && client.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut stream).await;
    });

    match response.body(Empty::<Bytes>::new().map_err(never).boxed()) {
        Ok(response) => response,
        Err(_) => text_response(StatusCode::BAD_GATEWAY, "构造升级响应失败"),
    }
}

fn forward_request_headers(service: &ProxyService, headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    let conn_named = connection_named_headers(headers);
    for (name, value) in headers {
        if hop_header_skipped(&name.as_str().to_ascii_lowercase(), &conn_named)
            || name == header::HOST
        {
            continue;
        }
        let value = if name == header::ORIGIN {
            HeaderValue::from_str(&format!("http://{}", service.target_authority))
        } else if name == header::REFERER {
            rewrite_url(value, service, true)
        } else {
            Ok(value.clone())
        };
        if let Ok(value) = value {
            out.append(name.clone(), value);
        }
    }
    if let Ok(value) = HeaderValue::from_str(&service.target_authority) {
        out.insert(header::HOST, value);
    }
    out
}

fn rewrite_response_headers(
    service: &ProxyService,
    headers: &HeaderMap,
) -> Vec<(header::HeaderName, HeaderValue)> {
    let mut out = Vec::new();
    let conn_named = connection_named_headers(headers);
    for (name, value) in headers {
        if hop_header_skipped(&name.as_str().to_ascii_lowercase(), &conn_named)
            || name == header::CONTENT_LENGTH
        {
            continue;
        }
        if name == header::SET_COOKIE {
            if let Ok(text) = value.to_str() {
                if let Ok(rewritten) = HeaderValue::from_str(&rewrite_set_cookie(text)) {
                    out.push((name.clone(), rewritten));
                }
            }
            continue;
        }
        if name == header::LOCATION {
            if let Ok(rewritten) = rewrite_url(value, service, false) {
                out.push((name.clone(), rewritten));
            }
            continue;
        }
        out.push((name.clone(), value.clone()));
    }
    out
}

fn rewrite_url(
    value: &HeaderValue,
    service: &ProxyService,
    to_target: bool,
) -> Result<HeaderValue, header::InvalidHeaderValue> {
    let text = value.to_str().unwrap_or_default();
    let target_prefix = format!("http://{}", service.target_authority);
    let local_prefix = format!("http://127.0.0.1:{}{}", service.port, service.path_prefix());
    let rewritten = if to_target {
        if text.starts_with(&local_prefix) {
            text.replacen(&local_prefix, &target_prefix, 1)
        } else if let Some(rest) = text
            .strip_prefix("http://")
            .or_else(|| text.strip_prefix("https://"))
        {
            // 来自 `rh-<hex>.localhost:<port>` 等独立子域隧道的 Referer 同样重写到上游源。
            match rest.find('/') {
                Some(idx) => format!("{target_prefix}{}", &rest[idx..]),
                None => format!("{target_prefix}/"),
            }
        } else {
            text.to_string()
        }
    } else {
        rewrite_local_location(text, &target_prefix, &local_prefix, &service.path_prefix())
    };
    HeaderValue::from_str(&rewritten)
}

/// 把直连能力前缀入口（`http://127.0.0.1:<port>/<token>/...`）收到的上游重定向
/// 指回本反代入口：完整上游前缀替换为本机前缀，根相对路径补 `<token>` 前缀，
/// 外部绝对地址与协议相对地址保持原语义（`//evil` 不拼前缀避免变成路径里的双斜杠）。
fn rewrite_local_location(
    text: &str,
    target_prefix: &str,
    local_prefix: &str,
    path_prefix: &str,
) -> String {
    if text.starts_with(target_prefix) {
        return text.replacen(target_prefix, local_prefix, 1);
    }
    if text.starts_with('/') && !text.starts_with("//") && !text.starts_with("/\\") {
        if text == path_prefix
            || text.starts_with(&format!("{path_prefix}/"))
            || text.starts_with(&format!("{path_prefix}?"))
        {
            return text.to_string();
        }
        return format!("{path_prefix}{text}");
    }
    text.to_string()
}

/// 去掉 `Domain`，把 `Path` 归一到 `/`（否则浏览器不会把 Cookie 发给反代入口）。
fn rewrite_set_cookie(value: &str) -> String {
    let mut parts = value.split(';');
    let mut out = vec![parts.next().unwrap_or_default().trim().to_string()];
    for attribute in parts {
        let attribute = attribute.trim();
        let lower = attribute.to_ascii_lowercase();
        if lower.starts_with("domain=") {
            continue;
        }
        if lower.starts_with("path=") {
            out.push("Path=/".into());
            continue;
        }
        if !attribute.is_empty() {
            out.push(attribute.to_string());
        }
    }
    out.join("; ")
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// RFC 9110 §7.6.1：`Connection` 头逗号列表中提名的逐跳字段名集合（trim + ASCII 小写）。
fn connection_named_tokens<'a, I: Iterator<Item = &'a str>>(values: I) -> HashSet<String> {
    let mut out = HashSet::new();
    for v in values {
        for token in v.split(',') {
            let name = token.trim().to_ascii_lowercase();
            if !name.is_empty() {
                out.insert(name);
            }
        }
    }
    out
}

fn connection_named_headers(headers: &HeaderMap) -> HashSet<String> {
    connection_named_tokens(
        headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok()),
    )
}

/// HTTP 转发是否跳过该头（固定 hop-by-hop + `Connection` 提名头 + `proxy-connection`）。
fn hop_header_skipped(name_lc: &str, conn_named: &HashSet<String>) -> bool {
    is_hop_by_hop(name_lc) || conn_named.contains(name_lc)
}

fn header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn never<T>(value: T) -> Box<dyn std::error::Error + Send + Sync>
where
    T: std::error::Error + Send + Sync + 'static,
{
    Box::new(value)
}

fn text_response(status: StatusCode, message: impl Into<String>) -> Response<ProxyBody> {
    let body = Bytes::from(message.into());
    let mut response = Response::new(
        http_body_util::Full::new(body)
            .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
            .boxed(),
    );
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// 供 UI 展示：常见本地开发端口（`discover_loopback` 的默认候选）。
pub const COMMON_LOOPBACK_PORTS: &[u16] = &[3000, 3001, 5173, 7860, 8000, 8080, 8888];

/// 便捷方法：用默认候选端口发现本机服务。
pub async fn discover_common_loopback(timeout: Duration) -> Vec<u16> {
    WebProxyManager::discover_loopback(COMMON_LOOPBACK_PORTS, timeout).await
}

/// 显式声明 `Method` 依赖（避免未使用告警；转发路径按字节复制）。
pub fn supports_method(method: &Method) -> bool {
    !matches!(*method, Method::CONNECT)
}

#[cfg(test)]
mod tests {
    use super::{
        connection_named_headers, header, hop_header_skipped, rewrite_local_location, HeaderMap,
        HeaderValue,
    };

    #[test]
    fn connection_nominated_hop_headers_are_all_skipped() {
        let mut hm = HeaderMap::new();
        hm.append(
            header::CONNECTION,
            HeaderValue::from_static("X-Secret-Hop, keep-alive"),
        );
        hm.append(
            header::CONNECTION,
            HeaderValue::from_static(" x-upper-case ,  upgrade "),
        );
        hm.insert("x-secret-hop", HeaderValue::from_static("secret"));
        hm.insert("x-upper-case", HeaderValue::from_static("also-secret"));
        hm.insert("x-normal", HeaderValue::from_static("business-value"));
        hm.insert("proxy-connection", HeaderValue::from_static("keep-alive"));

        let named = connection_named_headers(&hm);
        assert!(hop_header_skipped("connection", &named));
        assert!(hop_header_skipped("keep-alive", &named));
        assert!(hop_header_skipped("upgrade", &named));
        assert!(hop_header_skipped("x-secret-hop", &named));
        assert!(hop_header_skipped("x-upper-case", &named));
        assert!(hop_header_skipped("proxy-connection", &named));
        assert!(!hop_header_skipped("x-normal", &named));
    }

    #[test]
    fn root_relative_location_keeps_capability_prefix_for_direct_access() {
        let target = "http://127.0.0.1:5173";
        let local = "http://127.0.0.1:39001/0123456789abcdef0123456789abcdef";
        let prefix = "/0123456789abcdef0123456789abcdef";
        assert_eq!(
            rewrite_local_location("/login?token=abc", target, local, prefix),
            format!("{prefix}/login?token=abc")
        );
        assert_eq!(
            rewrite_local_location("/after", target, local, prefix),
            format!("{prefix}/after")
        );
        assert_eq!(
            rewrite_local_location("http://127.0.0.1:5173/dashboard", target, local, prefix),
            format!("{local}/dashboard")
        );
        assert_eq!(
            rewrite_local_location(&format!("{prefix}/x"), target, local, prefix),
            format!("{prefix}/x")
        );
        assert_eq!(
            rewrite_local_location("//other.example/x", target, local, prefix),
            "//other.example/x"
        );
        assert_eq!(
            rewrite_local_location("https://example.com/x", target, local, prefix),
            "https://example.com/x"
        );
    }
}
