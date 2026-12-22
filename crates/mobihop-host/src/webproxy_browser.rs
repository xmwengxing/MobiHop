//! 浏览器原生 Web Session（ADR-0018 / AUD-UI-07）。
//!
//! 授权（grant）绑定「反代 + 会话 + 到期 + 撤销」，载体是独立来源的主机名
//! `bg-<随机>.localhost:<反代端口>`。每个授权一个浏览器来源，与控制面、其它授权、其它反代
//! 的存储与 Cookie 互相隔离；根相对 URL / 表单 / SSE / WS 天然留在同一授权内。
//! URL 与请求里不含控制 Bearer、摘要或 Session Token。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use super::{
    header_end, is_hop_by_hop, never, text_response, ProxyBody, ProxyService, UPSTREAM_TIMEOUT,
};
use crate::error::{now_ms, HostError, HostResult};
use crate::webproxy::WebProxyManager;

/// 每个反代同时有效的浏览器授权上限。
pub const MAX_BROWSER_GRANTS: usize = 8;
/// 授权最长有效期（再与 Session Token 到期取小）。
pub const MAX_GRANT_TTL_MS: u64 = 30 * 60 * 1000;
/// 每个授权并发连接（HTTP 请求 / 升级隧道）上限。
pub const MAX_GRANT_STREAMS: usize = 64;
const MAX_PATH_LEN: usize = 2048;

pub(super) struct BrowserGrant {
    id: String,
    session_id: String,
    expires_at_ms: u64,
    revoke: watch::Sender<bool>,
    active: Arc<AtomicUsize>,
}

impl BrowserGrant {
    fn live(&self) -> bool {
        !*self.revoke.borrow() && now_ms() < self.expires_at_ms
    }

    pub(super) fn revoke(&self) {
        // send_replace 而非 send：撤销必须无条件落值（send 在无接收者时会失败，
        // 与「撤销并发竞态」场景——撤销先于任何 stop_signal 订阅——配合 live() 的
        // borrow() 读值，保证撤销后不会再放行请求）。
        self.revoke.send_replace(true);
    }

    /// 到期或撤销时完成的 future（持久流守卫用）。
    fn stop_signal(&self) -> StopSignal {
        let mut rx = self.revoke.subscribe();
        let remaining = Duration::from_millis(self.expires_at_ms.saturating_sub(now_ms()));
        Box::pin(async move {
            let sleep = tokio::time::sleep(remaining);
            tokio::pin!(sleep);
            loop {
                if *rx.borrow() {
                    return;
                }
                tokio::select! {
                    _ = &mut sleep => return,
                    changed = rx.changed() => if changed.is_err() { return },
                }
            }
        })
    }
}

type StopSignal = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

/// 并发连接名额，Drop 归还。
struct Permit(Arc<AtomicUsize>);
impl Permit {
    fn acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        if counter.fetch_add(1, Ordering::SeqCst) >= MAX_GRANT_STREAMS {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(counter.clone()))
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 响应体守卫：授权到期 / 撤销后立即以错误结束（SSE / 长响应真正退出）。
struct GuardedBody {
    inner: ProxyBody,
    stop: StopSignal,
    done: bool,
    _permit: Permit,
}

impl Body for GuardedBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if self.stop.as_mut().poll(cx).is_ready() {
            self.done = true;
            return Poll::Ready(Some(Err("浏览器授权已到期或被撤销".into())));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }
}

/// 创建授权的返回视图。
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserGrantView {
    pub grant_id: String,
    pub proxy_id: String,
    pub session_id: String,
    /// 授权来源（`http://bg-….localhost:<port>`）。
    pub origin: String,
    /// 首个导航地址（来源 + 初始路径）。
    pub url: String,
    pub expires_at_ms: u64,
}

pub(super) type Grants = std::sync::Mutex<HashMap<String, Arc<BrowserGrant>>>;

fn valid_entry_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= MAX_PATH_LEN
        && !path
            .chars()
            .any(|c| c.is_control() || c == ' ' || c == '\\')
}

impl WebProxyManager {
    /// 为已归属会话的反代创建浏览器授权。会话 id 由调用方从已验签令牌取得。
    pub fn create_browser_grant(
        &self,
        proxy_id: &str,
        session_id: &str,
        token_expires_at_ms: u64,
        path: Option<&str>,
    ) -> HostResult<BrowserGrantView> {
        let path = path.filter(|p| !p.is_empty()).unwrap_or("/");
        if !valid_entry_path(path) {
            return Err(HostError::Invalid(
                "初始路径必须是以 / 开头的站内路径".into(),
            ));
        }
        // 与 stop 的摘除串行：不能在 revoke_all 后向旧服务插入新授权。
        let services = self.lock();
        let service = services
            .get(proxy_id)
            .ok_or_else(|| HostError::NotFound(format!("反代服务不存在: {proxy_id}")))?;
        if service.owner_session_id.as_deref() != Some(session_id) {
            return Err(HostError::Unauthorized("该反代未授权给此会话".into()));
        }
        let now = now_ms();
        let expires_at_ms = token_expires_at_ms.min(now + MAX_GRANT_TTL_MS);
        if expires_at_ms <= now {
            return Err(HostError::Unauthorized("会话令牌已过期".into()));
        }
        let mut grants = service.grants.lock().unwrap_or_else(|e| e.into_inner());
        grants.retain(|_, g| g.live());
        if grants.len() >= MAX_BROWSER_GRANTS {
            return Err(HostError::Exhausted(format!(
                "浏览器授权数已达上限（{MAX_BROWSER_GRANTS}）"
            )));
        }
        let label = format!("bg-{}", crate::random_hex(16));
        let (revoke, _) = watch::channel(false);
        let grant = Arc::new(BrowserGrant {
            id: format!("bgr-{}", crate::random_hex(8)),
            session_id: session_id.to_string(),
            expires_at_ms,
            revoke,
            active: Arc::new(AtomicUsize::new(0)),
        });
        let origin = format!("http://{label}.localhost:{}", service.port);
        let view = BrowserGrantView {
            grant_id: grant.id.clone(),
            proxy_id: proxy_id.to_string(),
            session_id: grant.session_id.clone(),
            url: format!("{origin}{path}"),
            origin,
            expires_at_ms,
        };
        grants.insert(label, grant);
        Ok(view)
    }

    /// 撤销授权（同时让其持久流退出）。授权不属于该反代 → NotFound。
    pub fn revoke_browser_grant(&self, proxy_id: &str, grant_id: &str) -> HostResult<()> {
        let service = self
            .lock()
            .get(proxy_id)
            .cloned()
            .ok_or_else(|| HostError::NotFound(format!("反代服务不存在: {proxy_id}")))?;
        let mut grants = service.grants.lock().unwrap_or_else(|e| e.into_inner());
        let label = grants
            .iter()
            .find(|(_, g)| g.id == grant_id)
            .map(|(l, _)| l.clone())
            .ok_or_else(|| HostError::NotFound(format!("浏览器授权不存在: {grant_id}")))?;
        if let Some(g) = grants.remove(&label) {
            g.revoke();
        }
        Ok(())
    }

    /// 当前有效授权数（诊断 / 测试）。
    pub fn browser_grant_count(&self, proxy_id: &str) -> usize {
        self.lock()
            .get(proxy_id)
            .map(|s| {
                let mut g = s.grants.lock().unwrap_or_else(|e| e.into_inner());
                g.retain(|_, x| x.live());
                g.len()
            })
            .unwrap_or(0)
    }
}

pub(super) fn revoke_all(grants: &Grants) {
    let mut g = grants.lock().unwrap_or_else(|e| e.into_inner());
    for grant in g.values() {
        grant.revoke();
    }
    g.clear();
}

/// 从 `Host` 头取浏览器授权标签与端口；非授权主机返回 `None`（走原有能力前缀语义）。
pub(super) fn host_label(headers: &HeaderMap) -> Option<(String, Option<u16>)> {
    let host = headers
        .get(header::HOST)?
        .to_str()
        .ok()?
        .to_ascii_lowercase();
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if !n.ends_with(']') => (n.to_string(), p.parse::<u16>().ok()),
        _ => (host.clone(), None),
    };
    let label = name.strip_suffix(".localhost")?;
    if label.starts_with("bg-") && !label.contains('.') {
        Some((label.to_string(), port))
    } else {
        None
    }
}

fn deny(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let mut response = text_response(status, message);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) async fn handle(
    service: Arc<ProxyService>,
    req: Request<Incoming>,
    label: String,
    host_port: Option<u16>,
) -> Response<ProxyBody> {
    service.touch();
    let grant = {
        let mut grants = service.grants.lock().unwrap_or_else(|e| e.into_inner());
        match grants.get(&label).cloned() {
            Some(g) if g.live() => Some(g),
            Some(_) => {
                grants.remove(&label);
                None
            }
            None => None,
        }
    };
    let Some(grant) = grant else {
        return deny(
            StatusCode::GONE,
            "浏览器授权不存在、已过期或已被撤销，请回到控制台重新打开",
        );
    };
    service
        .requests
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if host_port != Some(service.port) {
        return deny(StatusCode::MISDIRECTED_REQUEST, "来源端口不匹配");
    }
    let own_origin = format!("http://{label}.localhost:{}", service.port);
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        if origin.to_str().ok() != Some(own_origin.as_str()) {
            return deny(StatusCode::FORBIDDEN, "跨来源请求被拒绝");
        }
    }
    if req.method() == hyper::Method::CONNECT {
        return deny(StatusCode::METHOD_NOT_ALLOWED, "不支持 CONNECT");
    }
    let path = req.uri().path();
    if !path.starts_with('/') || path.split('/').any(is_dot_dot) {
        return deny(StatusCode::BAD_REQUEST, "路径非法");
    }
    // 授权主机名绝不能透出到上游：路径 / 查询里出现本授权标签（含被页面用
    // pushState 等手段塞进 URL 的情形）一律拒绝，防止经绝对请求路径回显。
    let query = req.uri().query().unwrap_or("");
    if path.contains(&label) || query.contains(&label) {
        return deny(StatusCode::BAD_REQUEST, "路径非法");
    }
    // 阻断 service worker 注册：授权是短时一次性来源，撤销后脚本与注册都不能被
    // 复用（no-store 只管 HTTP 缓存，SW 作用域会跨撤销存活，必须直接拒绝）。
    if req
        .headers()
        .get("service-worker")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty())
    {
        return deny(StatusCode::FORBIDDEN, "浏览器授权内不注册 service worker");
    }
    let Some(permit) = Permit::acquire(&grant.active) else {
        return deny(StatusCode::TOO_MANY_REQUESTS, "该授权并发连接数已达上限");
    };
    let upstream_path = format!("{}{}", service.target_root, path);
    let query = if query.is_empty() {
        None
    } else {
        Some(query.to_owned())
    };

    if req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty())
    {
        let stop = grant.stop_signal();
        let handshake = upgrade(
            service,
            grant,
            req,
            &upstream_path,
            query,
            &own_origin,
            permit,
        );
        return tokio::select! { biased;
            _ = stop => deny(StatusCode::GONE, "浏览器授权已失效"),
            result = tokio::time::timeout(UPSTREAM_TIMEOUT, handshake) => result.unwrap_or_else(|_| deny(StatusCode::GATEWAY_TIMEOUT, "上游握手超时")),
        };
    }

    let uri = match &query {
        Some(q) => format!("http://{}{upstream_path}?{q}", service.connect_authority),
        None => format!("http://{}{upstream_path}", service.connect_authority),
    };
    let (parts, body) = req.into_parts();
    let body: ProxyBody = body
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })
        .boxed();
    let mut request = match Request::builder().method(parts.method).uri(uri).body(body) {
        Ok(r) => r,
        Err(e) => return deny(StatusCode::BAD_REQUEST, &format!("构造上游请求失败: {e}")),
    };
    *request.headers_mut() = request_headers(&service, &parts.headers, &own_origin, false);

    let mut stop = grant.stop_signal();
    let response = tokio::select! {
        r = tokio::time::timeout(UPSTREAM_TIMEOUT, service.client.request(request)) => match r {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return deny(StatusCode::BAD_GATEWAY, &format!("上游不可达: {e}")),
            Err(_) => return deny(StatusCode::GATEWAY_TIMEOUT, "上游响应超时"),
        },
        _ = &mut stop => return deny(StatusCode::GONE, "浏览器授权已失效"),
    };
    let (rparts, rbody) = response.into_parts();
    let mut builder = Response::builder().status(rparts.status);
    match response_headers(&service, &rparts.headers) {
        Some(headers) => {
            for (n, v) in headers {
                builder = builder.header(n, v);
            }
        }
        None => return deny(StatusCode::BAD_GATEWAY, "上游重定向到反代之外，已阻止"),
    }
    let inner: ProxyBody = rbody
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })
        .boxed();
    let guarded = GuardedBody {
        inner,
        stop,
        done: false,
        _permit: permit,
    }
    .boxed();
    builder
        .body(guarded)
        .unwrap_or_else(|e| deny(StatusCode::BAD_GATEWAY, &format!("转发响应失败: {e}")))
}

fn is_dot_dot(seg: &str) -> bool {
    let s = seg.to_ascii_lowercase().replace("%2e", ".");
    s == ".." || s.contains('\\')
}

/// 构造上游请求头：保留 Cookie / Authorization（独立随机来源 `bg-*.localhost` 与其它域隔离），
/// 仅去代理凭据；Host / Origin / Referer 改写为目标。
fn request_headers(
    service: &ProxyService,
    headers: &HeaderMap,
    own_origin: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    let target_origin = format!("http://{}", service.target_authority);
    // 授权主机名（不含端口）：Referer 清洗后仍含它（任意端口变体）就整个丢弃。
    let label_host = own_origin
        .trim_start_matches("http://")
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(own_origin);
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        let lc = name.as_str();
        let upgrade_hdr = lc == "connection" || lc == "upgrade";
        if name == header::HOST
            || lc == "proxy-authorization"
            || (is_hop_by_hop(lc) && !(keep_upgrade && upgrade_hdr))
        {
            continue;
        }
        let value = if name == header::ORIGIN {
            HeaderValue::from_str(&target_origin).ok()
        } else if name == header::REFERER {
            value.to_str().ok().and_then(|t| {
                // 全量替换（不是只换第一处）：页面可用 pushState 把授权主机名以文本
                // 形式再塞进 Referer 的路径 / 查询；替换后仍含授权主机名则整个丢弃，
                // 不让标签经任何端口变体透出到上游。
                let replaced = t.replace(own_origin, &target_origin);
                if replaced.contains(label_host) {
                    return None;
                }
                HeaderValue::from_str(&replaced).ok()
            })
        } else {
            Some(value.clone())
        };
        if let Some(v) = value {
            out.append(name.clone(), v);
        }
    }
    if let Ok(v) = HeaderValue::from_str(&service.target_authority) {
        out.insert(header::HOST, v);
    }
    out
}

/// 重写重定向地址：`None` = 指向反代之外，必须阻断。
fn rewrite_location(service: &ProxyService, value: &str) -> Option<String> {
    let value = value.trim();
    let target_prefix = format!("http://{}", service.target_authority);
    let rest = if let Some(rest) = value.strip_prefix(&target_prefix) {
        if !(rest.is_empty() || rest.starts_with(['/', '?', '#'])) {
            return None;
        }
        rest.to_string()
    } else {
        if value.starts_with("//") || value.starts_with("/\\") {
            return None;
        }
        let head: &str = value.split(['/', '?', '#']).next().unwrap_or("");
        if head.contains(':') {
            return None; // 带 scheme 的绝对地址（含 javascript:/data:）
        }
        value.to_string()
    };
    let rest = if service.target_root.is_empty() {
        rest
    } else {
        rest.strip_prefix(&service.target_root)
            .map(str::to_string)
            .unwrap_or(rest)
    };
    if rest.starts_with("//") || rest.contains('\\') || rest.chars().any(char::is_control) {
        return None;
    }
    Some(if rest.is_empty() || rest.starts_with(['?', '#']) {
        format!("/{rest}")
    } else {
        rest
    })
}

/// 响应头：Set-Cookie 清洗为 host-only 保留（独立 bg-* 来源），丢弃 Refresh / HSTS，重定向限制在反代内，补隔离头。
fn response_headers(
    service: &ProxyService,
    headers: &HeaderMap,
) -> Option<Vec<(HeaderName, HeaderValue)>> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let lc = name.as_str();
        // P0-11②：独立来源 `bg-*.localhost` 保留 host-only 隔离 Cookie（剥离 Domain/Secure，Path=/），
        // 不再无条件丢弃造成依赖 Cookie / BasicAuth 的 WebUI 登录不可用。
        if lc == "set-cookie" {
            if let Ok(text) = value.to_str() {
                if let Some(clean) = sanitize_browser_set_cookie(text) {
                    if let Ok(hv) = HeaderValue::from_str(&clean) {
                        out.push((name.clone(), hv));
                    }
                }
            }
            continue;
        }
        if is_hop_by_hop(lc)
            || name == header::CONTENT_LENGTH
            || matches!(
                lc,
                "set-cookie2"
                    | "refresh"
                    | "strict-transport-security"
                    | "clear-site-data"
                    | "referrer-policy"
                    | "cross-origin-opener-policy"
                    | "service-worker-allowed"
                    // 上游缓存指令一并丢弃，下方无条件补 no-store（避免双头）。
                    | "cache-control"
                    | "pragma"
            )
        {
            continue;
        }
        if name == header::LOCATION || lc == "content-location" {
            let rewritten = rewrite_location(service, value.to_str().ok()?)?;
            out.push((name.clone(), HeaderValue::from_str(&rewritten).ok()?));
            continue;
        }
        out.push((name.clone(), value.clone()));
    }
    out.push((
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    ));
    out.push((
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    ));
    // 强制 no-store（覆盖上游任何缓存指令）：授权是可撤销的短时来源，撤销后
    // HTTP 缓存里的副本不能再被复用（private / max-age 都允许跨撤销命中）。
    out.push((header::CACHE_CONTROL, HeaderValue::from_static("no-store")));
    Some(out)
}

/// 严格 host-only Cookie：剥离 Domain / Secure，归一 Path=/（只回发到本次 `bg-<随机>.localhost`）。
fn sanitize_browser_set_cookie(raw: &str) -> Option<String> {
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

async fn upgrade(
    service: Arc<ProxyService>,
    grant: Arc<BrowserGrant>,
    mut req: Request<Incoming>,
    upstream_path: &str,
    query: Option<String>,
    own_origin: &str,
    permit: Permit,
) -> Response<ProxyBody> {
    let on_upgrade = hyper::upgrade::on(&mut req);
    let path = match &query {
        Some(q) => format!("{upstream_path}?{q}"),
        None => upstream_path.to_string(),
    };
    let mut stream = match TcpStream::connect(service.target_addr).await {
        Ok(s) => s,
        Err(e) => return deny(StatusCode::BAD_GATEWAY, &format!("上游连接失败: {e}")),
    };
    let mut head = format!("{} {} HTTP/1.1\r\n", req.method(), path);
    for (name, value) in &request_headers(&service, req.headers(), own_origin, true) {
        if let Ok(v) = value.to_str() {
            head.push_str(&format!("{name}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).await.is_err() {
        return deny(StatusCode::BAD_GATEWAY, "上游握手写入失败");
    }
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
    while header_end(&buffer).is_none() {
        if buffer.len() > 16 * 1024 {
            return deny(StatusCode::BAD_GATEWAY, "上游响应头过大");
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
            _ => return deny(StatusCode::GATEWAY_TIMEOUT, "上游握手超时"),
        }
    }
    let Some(end) = header_end(&buffer) else {
        return deny(StatusCode::BAD_GATEWAY, "上游没有返回完整响应头");
    };
    let head_text = String::from_utf8_lossy(&buffer[..end]).to_string();
    let mut lines = head_text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    if status != StatusCode::SWITCHING_PROTOCOLS {
        return deny(StatusCode::BAD_GATEWAY, "上游未接受升级");
    }
    let mut response = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            let lc = n.trim().to_ascii_lowercase();
            if lc == "set-cookie" {
                if let Some(clean) = sanitize_browser_set_cookie(v.trim()) {
                    response = response.header(header::SET_COOKIE, clean);
                }
                continue;
            }
            if matches!(
                lc.as_str(),
                "cache-control"
                    | "pragma"
                    | "content-location"
                    | "set-cookie2"
                    | "location"
                    | "refresh"
                    | "strict-transport-security"
                    | "clear-site-data"
                    | "referrer-policy"
                    | "cross-origin-opener-policy"
                    | "service-worker-allowed"
            ) {
                continue;
            }
            response = response.header(n.trim(), v.trim());
        }
    }
    let leftover = buffer[end..].to_vec();
    let mut stop = grant.stop_signal();
    tokio::spawn(async move {
        let _permit = permit;
        tokio::select! {
            biased;
            _ = &mut stop => {},
            _ = async {
                let Ok(upgraded) = on_upgrade.await else { return };
                let mut client = TokioIo::new(upgraded);
                if client.write_all(&leftover).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut stream).await;
                }
            } => {},
        }
    });
    response
        .body(Empty::<Bytes>::new().map_err(never).boxed())
        .unwrap_or_else(|_| deny(StatusCode::BAD_GATEWAY, "构造升级响应失败"))
}

/// P0-11②：独立随机来源 `bg-*.localhost` 内保留 Cookie/Authorization，Set-Cookie 清洗为 host-only。
#[test]
fn p11_browser_keeps_isolated_cookie_and_auth() {
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;
    let clean =
        sanitize_browser_set_cookie("sid=1; Domain=.localhost; Secure; HttpOnly; Path=/old")
            .expect("应清洗成功");
    assert!(!clean.to_ascii_lowercase().contains("domain="), "{clean}");
    assert!(!clean.to_ascii_lowercase().contains("secure"), "{clean}");
    assert!(clean.contains("Path=/"), "{clean}");

    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, HeaderValue::from_static("sid=1"));
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    headers.insert(
        header::HOST,
        HeaderValue::from_static("bg-x.localhost:1234"),
    );
    let out = request_headers(
        &ProxyService {
            client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build_http(),
            id: "wp-test".into(),
            label: None,
            token: "x".into(),
            target_authority: "127.0.0.1:9".into(),
            target_root: "/".into(),
            target_addr: "127.0.0.1:9".parse().unwrap(),
            connect_authority: "127.0.0.1:9".into(),
            owner_session_id: None,
            port: 1234,
            created_at_ms: 0,
            requests: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            last_activity_ms: AtomicU64::new(0),
            stop: watch::channel(false).0,
            handle: Mutex::new(None),
            grants: Default::default(),
        },
        &headers,
        "http://bg-x.localhost:1234",
        false,
    );
    assert!(out.iter().any(|(n, _)| *n == header::COOKIE));
    assert!(out.iter().any(|(n, _)| *n == header::AUTHORIZATION));
}

#[cfg(test)]
mod browser_tests {
    use super::*;

    /// 撤销并发竞态：revoke 时没有任何 stop_signal 接收者（watch send 会失败），
    /// send_replace 也必须落值，live() 读值立即翻 false；重复 revoke 幂等。
    #[test]
    fn revoke_lands_without_receivers() {
        let (tx, _unused_rx_keepalive) = watch::channel(false);
        drop(_unused_rx_keepalive);
        let grant = BrowserGrant {
            id: "bgr-x".into(),
            session_id: "default:ses-x".into(),
            expires_at_ms: now_ms() + 60_000,
            revoke: tx,
            active: Arc::new(AtomicUsize::new(0)),
        };
        assert!(grant.live());
        grant.revoke();
        assert!(!grant.live(), "无接收者时撤销也必须生效（send_replace）");
        grant.revoke();
        assert!(!grant.live(), "重复撤销幂等");
    }
}
