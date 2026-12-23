//! Phase R-3（ADR-0025 D3）：控制端本机独立子域 WebUI 隧道（`rh-<rand>.localhost`）。
//!
//! 解决 ADR-0018 在跨设备远程 WebUI 场景下的两项限制，同时守住零信任与控制面隔离底线：
//! 1. **支持远程节点**：监听器运行在**控制端本机** `127.0.0.1:0`，浏览器始终访问本机
//!    `http://rh-<128bit>.localhost:<port>/`，不再触发 `409 unsupported_topology`；
//! 2. **独立子域 Host-Only Cookie 隔离**：当 `allow_host_only_cookies = true`（如 DeepSeek
//!    Harness 的 token→Cookie 鉴权）时，转发上游 `Set-Cookie` 前强制**剥离 `Domain` 属性**
//!    并归一 `Path=/`，Cookie 严格锁死在该次随机主机名 `rh-<128bit>.localhost` 内，
//!    既不会发往 `127.0.0.1:19900` 控制面，也不会发往 `localhost` 或任何其他会话子域；
//! 3. **完整继承 ADR-0018 硬化措施**：
//!    - 动态响应强制 `Cache-Control: no-store`（静态 JS/CSS/字体/图片/WASM 用 `private, max-age=3600`
//!      避免大体积资源重开重下），强制 `Referrer-Policy: no-referrer`、`Cross-Origin-Opener-Policy: same-origin`；
//!    - 拒绝 Service Worker 注册（`403` + 剥离 `Service-Worker-Allowed`）；
//!    - 拒绝 `..` 路径穿越、拒绝授权主机名回显在路径/查询串中、阻断跳出上游源的重定向（`502`）；
//!    - `sessionToken` 只在本机桥接 → 远端 Mesh Session 网关的加密隧道段附带，绝不进浏览器 URL；
//!    - 撤销（`watch::send_replace(true)`）或到期立即截断在途 SSE 流与 WebSocket 隧道。

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use mobihop_host::error::now_ms;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex as AsyncMutex};

use crate::host_gateway::{forward_request_body, request_body_framing, BodyForwardError};

/// 同时存活的远程 WebUI 桥接授权上限。
pub const MAX_REMOTE_WEB_GRANTS: usize = 16;
/// 单个授权的最长有效期（30 分钟，再与 SessionToken 到期取小）。
pub const MAX_REMOTE_WEB_TTL_MS: u64 = 30 * 60 * 1000;
/// 单个授权并发连接上限。
pub const MAX_REMOTE_WEB_STREAMS: usize = 64;

type StopSignal = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

/// Phase 2：后台静默续签 SessionToken 的回调（返回新 token 与 TTL 毫秒）。
pub type RemoteWebTokenRenewer = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<(String, u64), String>> + Send>> + Send + Sync,
>;

/// 创建本机独立子域桥接授权的参数。
#[derive(Clone)]
pub struct CreateRemoteWebGrantSpec {
    pub peer: String,
    pub harness_id: String,
    pub session_id: String,
    pub proxy_id: String,
    /// 目标节点的 Mesh Session 网关地址（单播虚拟 IP + 端口；本地回环亦适用）。
    pub gateway_addr: SocketAddr,
    /// 目标节点网关上的路由前缀，如 `/mesh/webproxies/{proxy_id}/gateway`。
    pub gateway_path_prefix: String,
    /// 远端签发的短期 `web_proxy` SessionToken（仅用于节点间内部转发，不进浏览器 URL）。
    pub session_token: String,
    /// 首个导航路径（如 `/` 或 DSH 捕获到的 `/?token=...`）。
    pub launch_path: String,
    /// 是否启用独立子域 host-only Cookie 透传（DSH 等必需）。
    pub allow_host_only_cookies: bool,
    /// 令牌过期时间戳（毫秒）。
    pub expires_at_ms: u64,
    /// Phase 2：可选自动续签回调；接近过期且近期有流量时静默换新。
    pub renewer: Option<RemoteWebTokenRenewer>,
}

/// 被撤销授权的归属信息，用于在关闭最后一个浏览器授权时回收目标节点反代。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedRemoteWebGrant {
    pub peer: String,
    pub session_id: String,
    pub proxy_id: String,
}

/// 返回给前端的远程 WebUI 授权视图（不含任何 SessionToken）。
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWebGrantView {
    pub access_mode: String,
    pub grant_id: String,
    pub peer: String,
    pub harness_id: String,
    pub session_id: String,
    pub proxy_id: String,
    pub origin: String,
    pub url: String,
    pub expires_at_ms: u64,
    pub cookie_isolated: bool,
}

struct RemoteWebGrant {
    id: String,
    peer: String,
    session_id: String,
    proxy_id: String,
    gateway_addr: SocketAddr,
    gateway_path_prefix: String,
    /// 当前内部 sessionToken（续签后原地替换，不进浏览器）。
    session_token: Mutex<String>,
    token_expires_at_ms: AtomicU64,
    token_ttl_ms: AtomicU64,
    last_used_ms: AtomicU64,
    /// 续签冷却截止时刻（Unix 毫秒）：成功 15s 冷却，失败/超时 30s 退避；
    /// 续签开始即占位，配合 `renew_lock.try_lock()` 保证 single-flight 不排队。
    renew_cooldown_until_ms: AtomicU64,
    renewer: Option<RemoteWebTokenRenewer>,
    renew_lock: AsyncMutex<()>,
    allow_host_only_cookies: bool,
    expires_at_ms: AtomicU64,
    revoke: watch::Sender<bool>,
    active: Arc<AtomicUsize>,
}

impl RemoteWebGrant {
    fn live(&self) -> bool {
        !*self.revoke.borrow() && now_ms() < self.expires_at_ms.load(Ordering::Relaxed)
    }

    fn revoke(&self) {
        self.revoke.send_replace(true);
    }

    fn session_token(&self) -> String {
        self.session_token
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 记录一次真实业务流量（刷新最近活跃时间）。
    fn note_traffic(&self) {
        self.last_used_ms.store(now_ms(), Ordering::Relaxed);
    }

    /// SSE / WebSocket 长连接流式帧的活跃时间更新（5s 节流，避免每帧原子写）。
    fn note_stream_activity(&self) {
        let now = now_ms();
        let last = self.last_used_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 5_000 {
            self.last_used_ms.store(now, Ordering::Relaxed);
        }
    }

    /// 请求校验通过后记录活跃，并在后台异步触发一次续签检查（绝不阻塞当前请求）。
    fn on_traffic(self: &Arc<Self>) {
        self.note_traffic();
        self.spawn_renew_check();
    }

    fn spawn_renew_check(self: &Arc<Self>) {
        if self.renewer.is_none() || !self.live() {
            return;
        }
        let grant = Arc::clone(self);
        tokio::spawn(async move {
            grant.check_recent_and_renew().await;
        });
    }

    /// 检查过去 5 分钟内是否有活跃流量（**不刷新** `last_used_ms`），有则尝试静默续签。
    /// 供后台周期任务与流量触发任务共用。
    async fn check_recent_and_renew(&self) {
        if self.renewer.is_none() || !self.live() {
            return;
        }
        let now = now_ms();
        let last_used = self.last_used_ms.load(Ordering::Relaxed);
        if last_used == 0 || now.saturating_sub(last_used) > 5 * 60 * 1000 {
            return;
        }
        self.maybe_renew_token(now).await;
    }

    async fn maybe_renew_token(&self, _now: u64) {
        let Some(renewer) = &self.renewer else {
            return;
        };
        if !self.live() {
            return;
        }
        // single-flight：已有续签在途时直接返回，不排队等待。
        let Ok(_guard) = self.renew_lock.try_lock() else {
            return;
        };
        let now2 = now_ms();
        if now2 < self.renew_cooldown_until_ms.load(Ordering::Relaxed) {
            return;
        }
        let token_exp = self.token_expires_at_ms.load(Ordering::Relaxed);
        let ttl = self.token_ttl_ms.load(Ordering::Relaxed).max(1);
        let remaining = token_exp.saturating_sub(now2);
        if remaining.saturating_mul(4) > ttl || !self.live() {
            return;
        }
        // 立即占位冷却窗口，防止并发/后续 tick 重复发起。
        self.renew_cooldown_until_ms
            .store(now2.saturating_add(15_000), Ordering::Relaxed);
        match tokio::time::timeout(Duration::from_secs(20), renewer()).await {
            Ok(Ok((new_token, expires_in_ms))) if !new_token.trim().is_empty() => {
                let expires_in_ms = expires_in_ms.max(1);
                let done_at = now_ms();
                let new_exp = done_at.saturating_add(expires_in_ms);
                *self.session_token.lock().unwrap_or_else(|e| e.into_inner()) = new_token;
                self.token_expires_at_ms.store(new_exp, Ordering::Relaxed);
                self.token_ttl_ms.store(expires_in_ms, Ordering::Relaxed);
                self.renew_cooldown_until_ms
                    .store(done_at.saturating_add(15_000), Ordering::Relaxed);
                let grant_exp = done_at.saturating_add(MAX_REMOTE_WEB_TTL_MS).min(new_exp);
                let current = self.expires_at_ms.load(Ordering::Relaxed);
                if grant_exp > current {
                    self.expires_at_ms.store(grant_exp, Ordering::Relaxed);
                }
            }
            Ok(Ok(_)) => {
                self.renew_cooldown_until_ms
                    .store(now_ms().saturating_add(30_000), Ordering::Relaxed);
                tracing::warn!(grant = %self.id, "远程 WebUI SessionToken 续签返回空令牌，30s 后重试");
            }
            Ok(Err(err)) => {
                self.renew_cooldown_until_ms
                    .store(now_ms().saturating_add(30_000), Ordering::Relaxed);
                tracing::warn!(error = %err, grant = %self.id, "远程 WebUI SessionToken 自动续签失败");
            }
            Err(_) => {
                self.renew_cooldown_until_ms
                    .store(now_ms().saturating_add(30_000), Ordering::Relaxed);
                tracing::warn!(grant = %self.id, "远程 WebUI SessionToken 自动续签超时（20s），30s 后重试");
            }
        }
    }

    fn stop_signal(self: &Arc<Self>) -> StopSignal {
        let this = Arc::clone(self);
        let mut rx = self.revoke.subscribe();
        Box::pin(async move {
            loop {
                if *rx.borrow() || !this.live() {
                    return;
                }
                let remaining = this
                    .expires_at_ms
                    .load(Ordering::Relaxed)
                    .saturating_sub(now_ms());
                let sleep = tokio::time::sleep(Duration::from_millis(remaining.min(1000)));
                tokio::pin!(sleep);
                tokio::select! {
                    _ = &mut sleep => {}
                    changed = rx.changed() => if changed.is_err() { return },
                }
            }
        })
    }
}

struct Permit(Arc<AtomicUsize>);
impl Permit {
    fn acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        if counter.fetch_add(1, Ordering::SeqCst) >= MAX_REMOTE_WEB_STREAMS {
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

struct BridgeListenerState {
    port: u16,
    grants: Arc<Mutex<HashMap<String, Arc<RemoteWebGrant>>>>,
}

/// 控制端远程 WebUI 本地独立子域桥接管理器（懒启动 `127.0.0.1:0`）。
pub struct RemoteWebBridgeManager {
    grants: Arc<Mutex<HashMap<String, Arc<RemoteWebGrant>>>>,
    listener_port: AsyncMutex<Option<(u16, watch::Sender<bool>)>>,
}

impl Default for RemoteWebBridgeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteWebBridgeManager {
    pub fn new() -> Self {
        Self {
            grants: Arc::new(Mutex::new(HashMap::new())),
            listener_port: AsyncMutex::new(None),
        }
    }

    async fn ensure_listener(&self) -> Result<u16, String> {
        let mut guard = self.listener_port.lock().await;
        if let Some((port, _)) = *guard {
            return Ok(port);
        }
        let listener =
            tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .map_err(|e| format!("绑定本地远程 WebUI 桥接端口失败: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("读取本地远程 WebUI 桥接端口失败: {e}"))?
            .port();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let state = Arc::new(BridgeListenerState {
            port,
            grants: self.grants.clone(),
        });
        let router = Router::new()
            .fallback(any(handle_bridge_request))
            .with_state(state);
        tokio::spawn(async move {
            let serve = axum::serve(listener, router).with_graceful_shutdown(async move {
                let _ = shutdown_rx.wait_for(|v| *v).await;
            });
            if let Err(err) = serve.await {
                tracing::warn!(error = %err, port, "远程 WebUI 本地桥接异常退出");
            }
        });
        *guard = Some((port, shutdown_tx));
        Ok(port)
    }

    /// 创建一条独立的 `http://rh-<rand>.localhost:<port>` 浏览器授权。
    pub async fn create_grant(
        &self,
        spec: CreateRemoteWebGrantSpec,
    ) -> Result<RemoteWebGrantView, String> {
        let launch_path = normalize_launch_path(&spec.launch_path)?;
        let now = now_ms();
        let expires_at_ms = spec.expires_at_ms.min(now + MAX_REMOTE_WEB_TTL_MS);
        if expires_at_ms <= now {
            return Err("远程会话令牌已过期".into());
        }
        let token_ttl_ms = expires_at_ms.saturating_sub(now).max(1);
        let port = self.ensure_listener().await?;

        let label = format!("rh-{}", random_hex(16));
        let grant_id = format!("rwg-{}", random_hex(8));
        let (revoke, _) = watch::channel(false);
        let grant = Arc::new(RemoteWebGrant {
            id: grant_id.clone(),
            peer: spec.peer.clone(),
            session_id: spec.session_id.clone(),
            proxy_id: spec.proxy_id.clone(),
            gateway_addr: spec.gateway_addr,
            gateway_path_prefix: spec.gateway_path_prefix.trim_end_matches('/').to_string(),
            session_token: Mutex::new(spec.session_token),
            token_expires_at_ms: AtomicU64::new(expires_at_ms),
            token_ttl_ms: AtomicU64::new(token_ttl_ms),
            last_used_ms: AtomicU64::new(0),
            renew_cooldown_until_ms: AtomicU64::new(0),
            renewer: spec.renewer,
            renew_lock: AsyncMutex::new(()),
            allow_host_only_cookies: spec.allow_host_only_cookies,
            expires_at_ms: AtomicU64::new(expires_at_ms),
            revoke,
            active: Arc::new(AtomicUsize::new(0)),
        });

        {
            let mut map = self.grants.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, g| g.live());
            if map.len() >= MAX_REMOTE_WEB_GRANTS {
                return Err(format!(
                    "远程 WebUI 并发窗口已达上限（{MAX_REMOTE_WEB_GRANTS}），请先关闭部分窗口"
                ));
            }
            map.insert(label.clone(), Arc::clone(&grant));
        }

        // 后台周期兜底续签（P2 续签重构）：每 25s 检查一次「过去 5 分钟内仍有真实流量
        // 且 Token 剩余寿命 <25%」的授权；不依赖用户请求线程，也不因周期 tick 伪造活跃。
        // SSE / WebSocket 纯下行或空闲流同样受保护（流帧活动也会刷新 `last_used_ms`）。
        if grant.renewer.is_some() {
            let periodic = Arc::clone(&grant);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(25));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if !periodic.live() {
                        break;
                    }
                    periodic.check_recent_and_renew().await;
                }
            });
        }

        let origin = format!("http://{label}.localhost:{port}");
        let url = format!("{origin}{launch_path}");
        Ok(RemoteWebGrantView {
            access_mode: "tunnel".into(),
            grant_id,
            peer: spec.peer,
            harness_id: spec.harness_id,
            session_id: spec.session_id,
            proxy_id: spec.proxy_id,
            origin,
            url,
            expires_at_ms,
            cookie_isolated: spec.allow_host_only_cookies,
        })
    }

    /// 撤销授权并立即截断其正在进行的 SSE / WebSocket 流。
    pub fn revoke_grant(&self, grant_id: &str) -> bool {
        self.revoke_grant_info(grant_id).is_some()
    }

    /// 撤销授权并返回被撤销授权的对端/会话/反代信息（供关闭最后一个授权时回收对端反代）。
    pub fn revoke_grant_info(&self, grant_id: &str) -> Option<RevokedRemoteWebGrant> {
        let mut map = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        let label = map
            .iter()
            .find(|(_, g)| g.id == grant_id)
            .map(|(k, _)| k.clone())?;
        let grant = map.remove(&label)?;
        grant.revoke();
        Some(RevokedRemoteWebGrant {
            peer: grant.peer.clone(),
            session_id: grant.session_id.clone(),
            proxy_id: grant.proxy_id.clone(),
        })
    }

    /// 同一对端 + 反代上是否仍有其它未撤销的有效授权。
    pub fn has_grant_for_proxy(&self, peer: &str, proxy_id: &str) -> bool {
        let mut map = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, g| g.live());
        map.values()
            .any(|g| g.peer == peer && g.proxy_id == proxy_id)
    }

    /// 当前有效授权数（测试/诊断）。
    pub fn active_grant_count(&self) -> usize {
        let mut map = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, g| g.live());
        map.len()
    }
}

fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn normalize_launch_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let path = if trimmed.is_empty() { "/" } else { trimmed };
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 2048
        || path
            .chars()
            .any(|c| c.is_control() || c == ' ' || c == '\\')
    {
        return Err("初始路径必须是以 `/` 开头的合法站内路径".into());
    }
    Ok(path.to_string())
}

fn extract_rh_host(headers: &HeaderMap) -> Option<(String, Option<u16>)> {
    let host = headers
        .get(header::HOST)?
        .to_str()
        .ok()?
        .to_ascii_lowercase();
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if !n.ends_with(']') => (n.to_string(), p.parse::<u16>().ok()),
        _ => (host, None),
    };
    let label = name.strip_suffix(".localhost")?;
    if label.starts_with("rh-") && !label.contains('.') {
        Some((label.to_string(), port))
    } else {
        None
    }
}

fn is_dot_dot(seg: &str) -> bool {
    let s = seg.to_ascii_lowercase().replace("%2e", ".");
    s == ".." || s.contains('\\')
}

fn deny(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, msg.to_string()).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// ADR-0025 D3：把上游 `Set-Cookie` 清洗为严格 host-only Cookie（剥离 `Domain` 与 `Secure`，归一 `Path=/`）。
///
/// 浏览器对无 `Domain` 属性的 Cookie 严格执行 host-only 匹配：仅回发给本次唯一的
/// `rh-<128bit>.localhost`，绝不会发往 `127.0.0.1:19900`、`localhost` 或其他会话子域。
pub fn sanitize_host_only_set_cookie(raw: &str) -> Option<String> {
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
        // 剥离 Domain（强制 host-only）、Path（统一写为 /）、Secure（本地回环 HTTP 不可携带 Secure）。
        if matches!(key.as_str(), "domain" | "path" | "secure") {
            continue;
        }
        attrs.push(attr.to_string());
    }
    attrs.push("Path=/".to_string());
    Some(format!("{name_value}; {}", attrs.join("; ")))
}

async fn handle_bridge_request(
    State(state): State<Arc<BridgeListenerState>>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    let Some((label, host_port)) = extract_rh_host(&headers) else {
        return deny(
            StatusCode::GONE,
            "远程 WebUI 授权无效（必须经 rh-*.localhost 访问）",
        );
    };
    let grant = {
        let mut map = state.grants.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&label).cloned() {
            Some(g) if g.live() => Some(g),
            Some(_) => {
                map.remove(&label);
                None
            }
            None => None,
        }
    };
    let Some(grant) = grant else {
        return deny(
            StatusCode::GONE,
            "远程 WebUI 授权已过期或已被撤销，请回到控制台重新打开",
        );
    };
    if host_port != Some(state.port) {
        return deny(StatusCode::MISDIRECTED_REQUEST, "来源端口不匹配");
    }
    let own_origin = format!("http://{label}.localhost:{}", state.port);
    if let Some(origin) = headers.get(header::ORIGIN) {
        if origin.to_str().ok() != Some(own_origin.as_str()) {
            return deny(StatusCode::FORBIDDEN, "跨来源请求被拒绝");
        }
    }
    if request.method() == axum::http::Method::CONNECT {
        return deny(StatusCode::METHOD_NOT_ALLOWED, "不支持 CONNECT");
    }
    let path = request.uri().path().to_string();
    let raw_query = request.uri().query().unwrap_or("").to_string();
    if !path.starts_with('/') || path.split('/').any(is_dot_dot) {
        return deny(StatusCode::BAD_REQUEST, "路径非法");
    }
    if path.contains(&label) || raw_query.contains(&label) {
        return deny(StatusCode::BAD_REQUEST, "路径非法");
    }
    if headers
        .get("service-worker")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty())
    {
        return deny(
            StatusCode::FORBIDDEN,
            "远程 WebUI 授权内禁止注册 Service Worker",
        );
    }
    let Some(permit) = Permit::acquire(&grant.active) else {
        return deny(StatusCode::TOO_MANY_REQUESTS, "该授权并发连接数已达上限");
    };
    // 只在通过端口 / Origin / 路径 / Service-Worker 等安全校验后才记为真实活跃并后台触发续签。
    grant.on_traffic();

    // 拼接目标路径；远程 Mesh 网关段附带内部 sessionToken（本地回环反代无需追加）。
    let upstream_path = if path == "/" {
        grant.gateway_path_prefix.clone()
    } else {
        format!("{}{}", grant.gateway_path_prefix, path)
    };
    let upstream_query = if grant.session_token().is_empty() {
        if raw_query.is_empty() {
            String::new()
        } else {
            format!("?{raw_query}")
        }
    } else {
        let encoded_token = percent_encoding::utf8_percent_encode(
            &grant.session_token(),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        if raw_query.is_empty() {
            format!("?sessionToken={encoded_token}")
        } else {
            format!("?{raw_query}&sessionToken={encoded_token}")
        }
    };

    // 1) WebSocket 升级分支（受到期 + 撤销守卫）。
    let method = request.method().clone();
    let framing = match request_body_framing(&headers, &method) {
        Ok(f) => f,
        Err(message) => {
            let status = if message.contains("超过上限") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            return deny(status, &message);
        }
    };
    let (mut parts, body) = request.into_parts();
    if is_upgrade_request(&headers) {
        let ws =
            match <WebSocketUpgrade as FromRequestParts<()>>::from_request_parts(&mut parts, &())
                .await
            {
                Ok(ws) => ws,
                Err(rejection) => return rejection.into_response(),
            };
        let ws_grant = grant.clone();
        let ws_headers = headers.clone();
        return ws.on_upgrade(move |socket| {
            ws_tunnel_guarded(
                socket,
                ws_grant,
                upstream_path,
                upstream_query,
                ws_headers,
                permit,
            )
        });
    }

    // 2) 普通 HTTP / SSE 分支：请求体完全流式转发，不再整包缓冲（内存占用有界）。
    let _ = parts;

    let gw_host = grant.gateway_addr.to_string();
    let mut raw_req = format!(
        "{method} {upstream_path}{upstream_query} HTTP/1.1\r\nHost: {gw_host}\r\nConnection: close\r\n"
    );
    let conn_named = crate::host_gateway::connection_named_headers(&headers);
    for (name, value) in &headers {
        let lc = name.as_str().to_ascii_lowercase();
        if conn_named.contains(&lc)
            || skip_bridge_request_header(&lc, grant.allow_host_only_cookies)
        {
            continue;
        }
        if let Ok(v) = value.to_str() {
            raw_req.push_str(&format!("{name}: {v}\r\n"));
        }
    }
    if let Some(length) = framing.content_length {
        raw_req.push_str(&format!("Content-Length: {length}\r\n\r\n"));
    } else {
        raw_req.push_str("Transfer-Encoding: chunked\r\n\r\n");
    }

    let mut stop = grant.stop_signal();
    let mut stream = tokio::select! {
        biased;
        _ = &mut stop => return deny(StatusCode::GONE, "远程 WebUI 授权已失效"),
        res = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(grant.gateway_addr)) => {
            match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return deny(StatusCode::BAD_GATEWAY, &format!("连接远程 Mesh 网关失败: {e}")),
                Err(_) => return deny(StatusCode::GATEWAY_TIMEOUT, "连接远程 Mesh 网关超时"),
            }
        }
    };
    let send_result = tokio::select! {
        biased;
        _ = &mut stop => return deny(StatusCode::GONE, "远程 WebUI 授权已失效"),
        res = async {
            tokio::time::timeout(Duration::from_secs(30), stream.write_all(raw_req.as_bytes()))
                .await
                .map_err(|_| BodyForwardError::Timeout)?
                .map_err(|e| BodyForwardError::Io(e.to_string()))?;
            forward_request_body(&mut stream, body, framing).await
        } => res,
    };
    if let Err(e) = send_result {
        let status = match &e {
            BodyForwardError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            BodyForwardError::Mismatch { .. } => StatusCode::BAD_REQUEST,
            BodyForwardError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            BodyForwardError::Io(_) => StatusCode::BAD_GATEWAY,
        };
        return deny(status, &e.describe());
    }

    let head = tokio::select! {
        biased;
        _ = &mut stop => return deny(StatusCode::GONE, "远程 WebUI 授权已失效"),
        res = tokio::time::timeout(Duration::from_secs(30), read_head(&mut stream)) => {
            match res {
                Ok(Ok(h)) => h,
                Ok(Err(e)) => return deny(StatusCode::BAD_GATEWAY, &e),
                Err(_) => return deny(StatusCode::GATEWAY_TIMEOUT, "远程上游响应超时"),
            }
        }
    };
    let (status, resp_headers, head_tail) = match parse_response_head(&head) {
        Ok(parsed) => parsed,
        Err(e) => return deny(StatusCode::BAD_GATEWAY, &e),
    };

    let chunked = resp_headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding")
            && v.split(',')
                .any(|s| s.trim().eq_ignore_ascii_case("chunked"))
    });
    let resp_conn_named: std::collections::HashSet<String> = resp_headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let mut out_headers = HeaderMap::new();
    for (name, value) in resp_headers {
        let lc = name.to_ascii_lowercase();
        if resp_conn_named.contains(&lc)
            || matches!(
                lc.as_str(),
                "connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "trailer"
                    | "upgrade"
                    | "proxy-connection"
                    | "content-length"
                    | "set-cookie2"
                    | "refresh"
                    | "strict-transport-security"
                    | "clear-site-data"
                    | "referrer-policy"
                    | "cross-origin-opener-policy"
                    | "service-worker-allowed"
                    | "cache-control"
                    | "pragma"
            )
        {
            continue;
        }
        if lc == "set-cookie" {
            if grant.allow_host_only_cookies {
                if let Some(clean) = sanitize_host_only_set_cookie(&value) {
                    if let Ok(hv) = HeaderValue::from_str(&clean) {
                        out_headers.append(header::SET_COOKIE, hv);
                    }
                }
            }
            continue;
        }
        if lc == "location" || lc == "content-location" {
            let Some(rewritten) = rewrite_bridge_location(&value, &grant.gateway_path_prefix)
            else {
                return deny(StatusCode::BAD_GATEWAY, "上游重定向到远程授权之外，已阻止");
            };
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&rewritten),
            ) {
                out_headers.append(hn, hv);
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
    out_headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    out_headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    let static_asset = out_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_static_asset_content_type);
    out_headers.insert(
        header::CACHE_CONTROL,
        if static_asset {
            HeaderValue::from_static("private, max-age=3600")
        } else {
            HeaderValue::from_static("no-store")
        },
    );

    // 带撤销/到期守卫的流式体（SSE 与长响应撤销时立刻断开）。
    let body = if chunked {
        let decoder = ChunkedDecoder::new(stream, head_tail);
        Body::from_stream(futures_util::stream::unfold(
            (decoder, stop, permit, grant),
            |(mut dec, mut stop, permit, grant)| async move {
                tokio::select! {
                    biased;
                    _ = &mut stop => None,
                    chunk = dec.next_bytes() => match chunk {
                        Ok(None) => None,
                        Err(e) => {
                            dec.done = true;
                            Some((Err(e), (dec, stop, permit, grant)))
                        }
                        Ok(Some(bytes)) => {
                            grant.note_stream_activity();
                            Some((Ok(bytes), (dec, stop, permit, grant)))
                        }
                    }
                }
            },
        ))
    } else {
        Body::from_stream(futures_util::stream::unfold(
            (stream, Some(head_tail), stop, permit, grant),
            |(mut sock, mut pending, mut stop, permit, grant)| async move {
                if let Some(first) = pending.take() {
                    if !first.is_empty() {
                        grant.note_stream_activity();
                        return Some((
                            Ok::<_, std::io::Error>(Bytes::from(first)),
                            (sock, pending, stop, permit, grant),
                        ));
                    }
                }
                let mut buf = [0u8; 8192];
                tokio::select! {
                    biased;
                    _ = &mut stop => None,
                    res = sock.read(&mut buf) => match res {
                        Ok(0) | Err(_) => None,
                        Ok(n) => {
                            grant.note_stream_activity();
                            Some((
                                Ok(Bytes::copy_from_slice(&buf[..n])),
                                (sock, pending, stop, permit, grant),
                            ))
                        }
                    }
                }
            },
        ))
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = out_headers;
    resp
}

/// 桥接出站请求头过滤（普通 HTTP 与 WS 握手共用，另由调用方叠加 WS 专属头跳过）。
///
/// 与 `host_gateway` 本地 `/gateway` 的口径对齐：隔离子域模式（`allow_host_only_cookies = true`，
/// 如 DSH）放行应用自身的 `Authorization`（密码保护的 WebUI / Bearer 登录）与 `Cookie`；
/// 非隔离模式仍剥离二者，绝不把控制面凭据透传给上游。
fn skip_bridge_request_header(lc: &str, allow_host_only_cookies: bool) -> bool {
    if lc == "cookie" || lc == "authorization" {
        return !allow_host_only_cookies;
    }
    matches!(
        lc,
        "host"
            | "referer"
            | "origin"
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

/// 判断 `Content-Type` 是否为可私有缓存的静态资源（JS / CSS / 字体 / 图片 / WASM）。
fn is_static_asset_content_type(raw: &str) -> bool {
    let essence = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence.starts_with("text/javascript")
        || essence.starts_with("application/javascript")
        || essence.starts_with("application/x-javascript")
        || essence.starts_with("text/css")
        || essence.starts_with("font/")
        || essence.starts_with("application/font")
        || essence.starts_with("application/vnd.ms-fontobject")
        || essence.starts_with("image/")
        || essence.starts_with("application/wasm")
}

fn rewrite_bridge_location(raw: &str, gateway_prefix: &str) -> Option<String> {
    let val = raw.trim();
    if val.starts_with("//") || val.starts_with("/\\") || val.chars().any(char::is_control) {
        return None;
    }
    let rel = if let Some(after) = val.strip_prefix("http://") {
        let (authority, rest) = match after.find(['/', '?', '#']) {
            Some(pos) => (&after[..pos], &after[pos..]),
            None => (after, "/"),
        };
        let host = authority
            .split(':')
            .next()
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        let is_loopback =
            host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return None; // 跳出回环上游源的外部重定向全部阻断
        }
        rest.to_string()
    } else {
        let head = val.split(['/', '?', '#']).next().unwrap_or("");
        if head.contains(':') {
            return None; // 禁止 https://外部 / javascript: / data:
        }
        val.to_string()
    };
    let stripped = rel
        .strip_prefix(gateway_prefix)
        .map(str::to_string)
        .unwrap_or(rel);
    if stripped.starts_with("//") || stripped.contains('\\') {
        return None;
    }
    Some(if stripped.is_empty() || stripped.starts_with(['?', '#']) {
        format!("/{stripped}")
    } else {
        stripped
    })
}

async fn ws_tunnel_guarded(
    mut client: WebSocket,
    grant: Arc<RemoteWebGrant>,
    upstream_path: String,
    upstream_query: String,
    client_headers: HeaderMap,
    _permit: Permit,
) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as TsMessage;

    let url = format!("ws://{}{upstream_path}{upstream_query}", grant.gateway_addr);
    let Ok(mut req) = url.into_client_request() else {
        let _ = client.close().await;
        return;
    };
    let conn_named = crate::host_gateway::connection_named_headers(&client_headers);
    for (name, value) in &client_headers {
        let lc = name.as_str().to_ascii_lowercase();
        if conn_named.contains(&lc)
            || matches!(
                lc.as_str(),
                "sec-websocket-key" | "sec-websocket-version" | "sec-websocket-extensions"
            )
            || skip_bridge_request_header(&lc, grant.allow_host_only_cookies)
        {
            continue;
        }
        req.headers_mut().append(name.clone(), value.clone());
    }

    let mut stop = grant.stop_signal();
    let tcp = tokio::select! {
        biased;
        _ = &mut stop => { let _ = client.close().await; return; }
        res = TcpStream::connect(grant.gateway_addr) => match res {
            Ok(s) => s,
            Err(_) => { let _ = client.close().await; return; }
        }
    };
    let upstream = tokio::select! {
        biased;
        _ = &mut stop => { let _ = client.close().await; return; }
        res = tokio_tungstenite::client_async(req, tcp) => match res {
            Ok((s, _)) => s,
            Err(_) => { let _ = client.close().await; return; }
        }
    };

    let (mut up_tx, mut up_rx) = upstream.split();
    let (mut cli_tx, mut cli_rx) = client.split();
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => {
                let _ = cli_tx.send(Message::Close(None)).await;
                break;
            }
            incoming = cli_rx.next() => match incoming {
                None | Some(Err(_)) => break,
                Some(Ok(msg)) => {
                    grant.note_stream_activity();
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
            },
            incoming = up_rx.next() => match incoming {
                None | Some(Err(_)) => break,
                Some(Ok(msg)) => {
                    grant.note_stream_activity();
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
    let _ = up_tx.close().await;
    let _ = cli_tx.close().await;
}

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

async fn read_head(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    const MAX_HEAD: usize = 64 * 1024;
    let mut head = Vec::with_capacity(2048);
    let mut buf = [0u8; 4096];
    loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let mut out = head[..pos + 4].to_vec();
            out.extend_from_slice(&head[pos + 4..]);
            return Ok(out);
        }
        if head.len() >= MAX_HEAD {
            return Err("远程上游响应头超过 64 KiB 上限".into());
        }
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("读取远程上游响应头失败: {e}"))?;
        if n == 0 {
            break;
        }
        let keep = (MAX_HEAD - head.len()).min(n);
        head.extend_from_slice(&buf[..keep]);
        if keep < n {
            return Err("远程上游响应头超过 64 KiB 上限".into());
        }
    }
    Ok(head)
}

type ParsedHead = (StatusCode, Vec<(String, String)>, Vec<u8>);

fn parse_response_head(head: &[u8]) -> Result<ParsedHead, String> {
    let split = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "远程上游响应头不完整".to_string())?;
    let head_str =
        std::str::from_utf8(&head[..split]).map_err(|e| format!("远程上游响应头非 UTF-8: {e}"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "缺少状态行".to_string())?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("非法状态行: {status_line}"))?;
    let status = StatusCode::from_u16(code).map_err(|_| format!("非法状态码: {code}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((status, headers, head[split + 4..].to_vec()))
}

struct ChunkedDecoder {
    stream: TcpStream,
    buf: Vec<u8>,
    done: bool,
}

impl ChunkedDecoder {
    const MAX_LINE_BYTES: usize = 8 * 1024;
    const MAX_CHUNK_BYTES: usize = 8 * 1024 * 1024;
    const READ_TIMEOUT: Duration = Duration::from_secs(60);

    fn new(stream: TcpStream, initial: Vec<u8>) -> Self {
        Self {
            stream,
            buf: initial,
            done: false,
        }
    }

    async fn ensure(&mut self, min: usize) -> std::io::Result<bool> {
        if min > Self::MAX_CHUNK_BYTES + 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunked response chunk exceeds 8 MiB limit",
            ));
        }
        let mut tmp = [0u8; 4096];
        while self.buf.len() < min {
            let n = match tokio::time::timeout(Self::READ_TIMEOUT, self.stream.read(&mut tmp)).await
            {
                Ok(result) => result?,
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "chunked response read timeout",
                    ))
                }
            };
            if n == 0 {
                return Ok(false);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(true)
    }

    async fn read_line(&mut self) -> std::io::Result<Option<String>> {
        loop {
            if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                if pos > Self::MAX_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "chunk size line exceeds 8 KiB limit",
                    ));
                }
                let line = String::from_utf8_lossy(&self.buf[..pos]).to_string();
                self.buf.drain(..pos + 2);
                return Ok(Some(line));
            }
            if self.buf.len() > Self::MAX_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk size line exceeds 8 KiB limit",
                ));
            }
            let prev = self.buf.len();
            if !self.ensure(prev + 1).await? {
                return Ok(None);
            }
        }
    }

    async fn next_bytes(&mut self) -> std::io::Result<Option<Bytes>> {
        if self.done {
            return Ok(None);
        }
        let Some(size_line) = self.read_line().await? else {
            self.done = true;
            return Ok(None);
        };
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid or empty chunk size",
            ));
        }
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size")
        })?;
        if size > Self::MAX_CHUNK_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk exceeds 8 MiB limit",
            ));
        }
        if size == 0 {
            self.done = true;
            return Ok(None);
        }
        if !self.ensure(size + 2).await? {
            self.done = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "chunked body truncated mid-chunk",
            ));
        }
        if &self.buf[size..size + 2] != b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk missing CRLF terminator",
            ));
        }
        let data = Bytes::copy_from_slice(&self.buf[..size]);
        self.buf.drain(..size + 2);
        Ok(Some(data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_set_cookie_strips_domain_and_secure_and_normalizes_path() {
        let clean = sanitize_host_only_set_cookie(
            "dsh_sid=secret123; Domain=.localhost; Path=/api; HttpOnly; Secure; SameSite=Lax",
        )
        .unwrap();
        assert!(clean.starts_with("dsh_sid=secret123;"), "{clean}");
        assert!(!clean.to_ascii_lowercase().contains("domain="), "{clean}");
        assert!(!clean.to_ascii_lowercase().contains("secure"), "{clean}");
        assert!(clean.contains("HttpOnly"), "{clean}");
        assert!(clean.contains("SameSite=Lax"), "{clean}");
        assert!(clean.contains("Path=/"), "{clean}");
    }

    #[tokio::test]
    async fn chunked_decoder_rejects_oversized_chunk_size() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"1000000\r\n").await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut decoder = ChunkedDecoder::new(stream, Vec::new());
        let error = decoder.next_bytes().await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn chunked_decoder_streams_multiple_chunks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = tokio::io::AsyncWriteExt::write_all(
                &mut stream,
                b"4\r\ntest\r\n3\r\nabc\r\n0\r\n\r\n",
            )
            .await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut decoder = ChunkedDecoder::new(stream, Vec::new());
        assert_eq!(
            decoder.next_bytes().await.unwrap().as_deref(),
            Some(&b"test"[..])
        );
        assert_eq!(
            decoder.next_bytes().await.unwrap().as_deref(),
            Some(&b"abc"[..])
        );
        assert!(decoder.next_bytes().await.unwrap().is_none());
        server.await.unwrap();
    }

    #[test]
    fn rewrite_location_blocks_external_escape_and_allows_loopback_or_relative() {
        assert_eq!(
            rewrite_bridge_location("/chat?ok=1", "/mesh/webproxies/wp-1/gateway"),
            Some("/chat?ok=1".into())
        );
        assert_eq!(
            rewrite_bridge_location(
                "http://127.0.0.1:3080/session",
                "/mesh/webproxies/wp-1/gateway"
            ),
            Some("/session".into())
        );
        assert_eq!(
            rewrite_bridge_location(
                "https://evil.example.com/phish",
                "/mesh/webproxies/wp-1/gateway"
            ),
            None
        );
        assert_eq!(
            rewrite_bridge_location("//evil.example.com", "/mesh/webproxies/wp-1/gateway"),
            None
        );
    }

    #[test]
    fn bridge_header_filter_authorization_depends_on_cookie_isolation_mode() {
        // 隔离子域模式（DSH 等）：放行应用自身 Authorization 与 Cookie，仍剥离逐跳/代理凭据头。
        assert!(!skip_bridge_request_header("authorization", true));
        assert!(!skip_bridge_request_header("cookie", true));
        // 非隔离模式：严格剥离 Authorization 与 Cookie。
        assert!(skip_bridge_request_header("authorization", false));
        assert!(skip_bridge_request_header("cookie", false));
        for always_skip in [
            "host",
            "proxy-authorization",
            "proxy-authenticate",
            "connection",
            "proxy-connection",
            "upgrade",
            "te",
            "trailer",
            "transfer-encoding",
            "content-length",
            "origin",
            "referer",
        ] {
            assert!(
                skip_bridge_request_header(always_skip, true)
                    && skip_bridge_request_header(always_skip, false),
                "{always_skip} 两种模式都必须剥离"
            );
        }
        assert!(!skip_bridge_request_header("x-request-id", false));
    }

    #[test]
    fn static_asset_cache_policy_only_matches_static_content_types() {
        for ok in [
            "text/javascript; charset=utf-8",
            "application/javascript",
            "text/css",
            "font/woff2",
            "image/svg+xml",
            "application/wasm",
        ] {
            assert!(is_static_asset_content_type(ok), "{ok}");
        }
        for dynamic in [
            "text/html; charset=utf-8",
            "application/json",
            "text/event-stream",
            "text/plain",
        ] {
            assert!(!is_static_asset_content_type(dynamic), "{dynamic}");
        }
    }

    #[tokio::test]
    async fn chunked_decoder_errors_on_mid_chunk_eof_and_plus_sign_size() {
        // 声明 8 字节，只发 3 字节后关闭：必须返回 UnexpectedEof，绝不能当成正常流结束。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"8\r\nabc").await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut decoder = ChunkedDecoder::new(stream, Vec::new());
        let error = decoder.next_bytes().await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
        server.await.unwrap();

        // `+10` 不是合法 RFC 7230 chunk-size：必须 InvalidData 拒绝。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"+10\r\n").await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut decoder = ChunkedDecoder::new(stream, Vec::new());
        let error = decoder.next_bytes().await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
        server.await.unwrap();
    }
}
