//! Phase R-2（ADR-0025）：跨设备 Mesh Session 网关 + 控制端 Local Mesh Bridge。
//!
//! 严格分离两端职责与攻击面：
//! 1. **被控端 Mesh Session 网关**（[`start_mesh_session_gateway`]）：
//!    - **仅绑定节点的 Mesh 虚拟 IP**（拒绝 `0.0.0.0` / `::`），绝不暴露 `127.0.0.1:19900` 管理 API；
//!    - 仅开放单会话作用域端点：`/mesh/sessions/{id}/terminal` 与 `/mesh/webproxies/{id}/gateway/*`；
//!    - 强制校验 Ed25519 `SessionToken`（绑定会话 / 设备 / 权限 / 过期），无 Bearer 管理入口。
//! 2. **控制端 Local Mesh Bridge**（[`remote_router`]）：
//!    - 挂载在本机 `127.0.0.1:19900` 下的 `/api/v1/host/remote/*`（需本机 Bearer 鉴权）；
//!    - 经 `0x07` 查询远端已共享 Harness 与会话、远程建会话/控制动作；
//!    - 浏览器打开本机 WS `/api/v1/host/remote/{peer}/sessions/{id}/terminal` 时，由本机节点
//!      自动经 `0x07` 申请短期 `SessionToken` 并桥接到对端 Mesh Session 网关，实现跨设备零配置 TUI 直连。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, Request, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use mobihop_agent::audit::{AuditEntry, AuditLog};
use mobihop_agent::identity::Principal;
use mobihop_agent::remote::{
    RemoteCreatedSession, RemoteHarnessDirectory, RemoteHarnessSummary, RemoteSessionActionParams,
    RemoteSessionCreateParams, RemoteSessionSummary, RemoteWebOpenParams,
};
use mobihop_host::error::now_ms;
use mobihop_host::{HostPermission, HostRuntime, SessionTokenClaims};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::events::{EventKind, EventLog, Severity};
use crate::server::{authorize, ApiError, ApiState};

// ---------------------------------------------------------------------------
// 1. 被控端：Mesh Session 网关（仅绑定 Mesh 虚拟 IP，绝不暴露管理 API）
// ---------------------------------------------------------------------------

/// Mesh Session 网关运行状态（仅含 Host 运行时与审计/事件记录，不含任何管理控制句柄）。
pub struct MeshSessionGatewayState {
    pub host: Arc<HostRuntime>,
    pub audit: Option<Arc<AuditLog>>,
    pub events: Option<Arc<EventLog>>,
    /// Phase 2：来源虚拟 IP → 归属节点 NodeId（hex）解析器；未注入时拒绝所有网关请求。
    pub peer_resolver: Option<Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>>,
}

impl MeshSessionGatewayState {
    pub fn new(
        host: Arc<HostRuntime>,
        audit: Option<Arc<AuditLog>>,
        events: Option<Arc<EventLog>>,
    ) -> Self {
        Self {
            host,
            audit,
            events,
            peer_resolver: None,
        }
    }

    /// Phase 2：注入来源虚拟 IP → 节点 NodeId 解析器（强制 SessionToken 设备绑定校验）。
    pub fn with_peer_resolver(
        mut self,
        resolver: Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>,
    ) -> Self {
        self.peer_resolver = Some(resolver);
        self
    }

    fn expected_device(&self, source_ip: IpAddr) -> Result<String, ApiError> {
        let Some(resolver) = &self.peer_resolver else {
            return Err(ApiError::Forbidden(
                "Mesh Session 网关未配置来源虚拟 IP 归属校验，拒绝访问".into(),
            ));
        };
        resolver(source_ip).ok_or_else(|| {
            ApiError::Forbidden(format!(
                "来源虚拟 IP {source_ip} 不属于任何已入网设备，拒绝访问"
            ))
        })
    }

    fn record_event(&self, severity: Severity, message: String, detail: Option<String>) {
        if let Some(log) = &self.events {
            log.push(EventKind::Agent, severity, None, message, detail);
        }
    }

    fn record_audit(
        &self,
        action: &str,
        outcome: &str,
        session_id: Option<&str>,
        claims: Option<&SessionTokenClaims>,
        reason: Option<String>,
        duration_ms: u64,
    ) {
        let Some(log) = &self.audit else { return };
        let principal = claims
            .and_then(|c| c.device_id.as_deref().map(Principal::device))
            .unwrap_or_else(|| Principal::local_token("mesh-session-token"));
        let caller_node_id = principal
            .device_id
            .clone()
            .unwrap_or_else(|| "mesh-peer".into());
        log.record(AuditEntry {
            at_ms: now_ms(),
            caller_node_id,
            caller_alias: principal.display_name(),
            tool_name: action.into(),
            args_summary: session_id
                .map(|id| format!("session={id}"))
                .unwrap_or_else(|| "-".into()),
            outcome: outcome.into(),
            reason,
            session_id: session_id.map(str::to_string),
            principal: Some(principal),
            duration_ms: Some(duration_ms),
            ..Default::default()
        });
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MeshTokenQuery {
    session_token: Option<String>,
}

/// 构造 Mesh Session 网关独立路由（不含任何 `/api/v1/*` 管理端点）。
pub fn build_mesh_session_router(state: Arc<MeshSessionGatewayState>) -> Router {
    Router::new()
        .route("/mesh/sessions/{id}/terminal", get(mesh_terminal_ws))
        .route("/mesh/webproxies/{id}/gateway", any(mesh_webproxy_base))
        .route(
            "/mesh/webproxies/{id}/gateway/{*rest}",
            any(mesh_webproxy_rest),
        )
        .with_state(state)
}

/// 已启动的 Mesh Session 网关句柄（节点停机时发送 shutdown 信号释放端口）。
pub struct MeshSessionGatewayHandle {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl MeshSessionGatewayHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
}

impl Drop for MeshSessionGatewayHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// 在指定单播接口 IP（生产为 Mesh 虚拟 IP；测试可用 `127.0.0.1`）启动 Mesh Session 网关。
///
/// **安全硬边界**：明确拒绝未指定地址（`0.0.0.0` / `::`），避免误向局域网或公网开放端口。
pub async fn start_mesh_session_gateway(
    bind_ip: IpAddr,
    port: u16,
    state: Arc<MeshSessionGatewayState>,
) -> Result<MeshSessionGatewayHandle, String> {
    if bind_ip.is_unspecified() {
        return Err(
            "Mesh Session 网关禁止绑定通配地址（0.0.0.0 / ::），必须绑定具体虚拟 IP".into(),
        );
    }
    let bind_addr = SocketAddr::new(bind_ip, port);
    // Windows Wintun 刚配置好单播地址后可能短暂处于 DAD Tentative 状态，立即 bind 会报
    // AddrNotAvailable (os error 10049)；短退避重试最多 5s，避免 Windows 节点漏启网关。
    let mut listener = None;
    let mut last_err = None;
    for attempt in 0..20 {
        match tokio::net::TcpListener::bind(bind_addr).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable && attempt < 19 => {
                last_err = Some(err);
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }
    let listener = listener.ok_or_else(|| {
        format!(
            "绑定 Mesh Session 网关 {bind_ip}:{port} 失败: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".into())
        )
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("读取 Mesh Session 网关地址失败: {e}"))?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let router = build_mesh_session_router(state);
    tokio::spawn(async move {
        let serve = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.wait_for(|v| *v).await;
        });
        if let Err(err) = serve.await {
            tracing::warn!(error = %err, %addr, "Mesh Session 网关异常退出");
        }
    });
    Ok(MeshSessionGatewayHandle {
        addr,
        shutdown: shutdown_tx,
    })
}

async fn mesh_terminal_ws(
    State(state): State<Arc<MeshSessionGatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<MeshTokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let session_token = query
        .session_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("Mesh 终端缺少 sessionToken".into()))?;
    let expected_device = state.expected_device(peer_addr.ip()).inspect_err(|err| {
        state.record_event(
            Severity::Warn,
            "Mesh 终端来源虚拟 IP 校验失败".into(),
            Some(
                serde_json::json!({ "sessionId": id, "source": peer_addr.ip().to_string() })
                    .to_string(),
            ),
        );
        state.record_audit(
            "mesh.session.terminal",
            "denied",
            Some(&id),
            None,
            Some(err.to_string()),
            started.elapsed().as_millis() as u64,
        );
    })?;
    let claims = state
        .host
        .verify_token_for_device(
            session_token,
            &id,
            Some(&expected_device),
            HostPermission::TerminalRead,
            now_ms(),
        )
        .map_err(|err| {
            state.record_event(
                Severity::Warn,
                format!("Mesh 终端 Session Token 被拒绝: {}", err.code()),
                Some(serde_json::json!({ "sessionId": id, "reason": err.to_string() }).to_string()),
            );
            state.record_audit(
                "mesh.session.terminal",
                "denied",
                Some(&id),
                None,
                Some(err.to_string()),
                started.elapsed().as_millis() as u64,
            );
            ApiError::Unauthorized(format!("Session Token 无效: {}（{}）", err, err.code()))
        })?;
    let state_for_audit = state.clone();
    let session_id_for_audit = id.clone();
    let claims_for_audit = claims.clone();
    crate::host::upgrade_terminal_ws(state.host.clone(), id, claims, ws, move |holder| {
        state_for_audit.record_audit(
            "mesh.session.terminal",
            "done",
            Some(&session_id_for_audit),
            Some(&claims_for_audit),
            Some(format!("holder={holder}")),
            started.elapsed().as_millis() as u64,
        );
    })
}

async fn mesh_webproxy_base(
    State(state): State<Arc<MeshSessionGatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<MeshTokenQuery>,
    request: Request,
) -> Result<Response, ApiError> {
    mesh_webproxy_inner(state, id, String::new(), query, request, peer_addr.ip()).await
}

async fn mesh_webproxy_rest(
    State(state): State<Arc<MeshSessionGatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    AxumPath((id, rest)): AxumPath<(String, String)>,
    Query(query): Query<MeshTokenQuery>,
    request: Request,
) -> Result<Response, ApiError> {
    mesh_webproxy_inner(state, id, rest, query, request, peer_addr.ip()).await
}

async fn mesh_webproxy_inner(
    state: Arc<MeshSessionGatewayState>,
    id: String,
    rest: String,
    query: MeshTokenQuery,
    request: Request,
    source_ip: IpAddr,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let session_token = query
        .session_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("Mesh Web 网关缺少 sessionToken".into()))?;
    let expected_device = state.expected_device(source_ip).inspect_err(|_| {
        state.record_event(
            Severity::Warn,
            "Mesh WebProxy 网关来源虚拟 IP 校验失败".into(),
            Some(serde_json::json!({ "proxyId": id, "source": source_ip.to_string() }).to_string()),
        );
    })?;
    let audit_state = state.clone();
    crate::host_gateway::forward_with_session_token(
        &state.host,
        id,
        rest,
        session_token,
        request,
        true,
        true,
        Some(&expected_device),
        Some(Arc::new(
            move |claims: &SessionTokenClaims, proxy_id: &str, outcome: &str| {
                let sev = if outcome == "ok" || outcome == "ws_ok" {
                    Severity::Info
                } else {
                    Severity::Warn
                };
                audit_state.record_event(
                    sev,
                    format!("Mesh WebProxy 网关访问: {proxy_id} ({outcome})"),
                    Some(
                        serde_json::json!({
                            "proxyId": proxy_id,
                            "sessionId": claims.session_id,
                            "outcome": outcome,
                        })
                        .to_string(),
                    ),
                );
                audit_state.record_audit(
                    "mesh.webproxy.gateway",
                    if outcome == "ok" || outcome == "ws_ok" {
                        "done"
                    } else {
                        "denied"
                    },
                    Some(&claims.session_id),
                    Some(claims),
                    Some(format!("proxy={proxy_id} outcome={outcome}")),
                    started.elapsed().as_millis() as u64,
                );
            },
        )),
    )
    .await
}

// ---------------------------------------------------------------------------
// 2. 控制端：RemoteHostBackend 抽象与 `/api/v1/host/remote/*` 本地桥接端点
// ---------------------------------------------------------------------------

/// 组网内单台远程设备的远程智能体视图（供工作台左栏渲染）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePeerView {
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<String>,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_gateway_port: Option<u16>,
    #[serde(default)]
    pub harnesses: Vec<RemoteHarnessSummary>,
    #[serde(default)]
    pub sessions: Vec<RemoteSessionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 指定设备的 Harness 目录查询响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePeerHarnesses {
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<String>,
    pub directory: RemoteHarnessDirectory,
}

/// 控制端直连远端 Mesh Session 网关所需的已鉴权目标（仅在节点内部流转，不泄露给浏览器 URL）。
#[derive(Clone, Debug)]
pub struct RemoteGatewayTarget {
    pub node_id: String,
    pub alias: Option<String>,
    pub virtual_ip: IpAddr,
    pub mesh_gateway_port: u16,
    pub session_token: String,
}

/// 控制端打开远程 WebUI 后的解析结果（隧道模式或网内直连模式）。
#[derive(Clone, Debug)]
pub enum RemoteWebOpenResolved {
    /// 目标已开放网内端口（`0.0.0.0` / 虚拟 IP），直接经加密 TUN 虚拟 IP 打开。
    MeshDirect {
        node_id: String,
        alias: Option<String>,
        harness_id: String,
        url: String,
        direct_port: u16,
    },
    /// 目标仅监听对端回环，经本地 `rh-*.localhost` 独立子域安全隧道访问。
    Tunnel {
        node_id: String,
        alias: Option<String>,
        harness_id: String,
        session_id: String,
        proxy_id: String,
        virtual_ip: IpAddr,
        mesh_gateway_port: u16,
        session_token: String,
        expires_at_ms: u64,
        launch_path: String,
        cookie_isolated: bool,
    },
}

/// 控制端跨设备 Host 后端（由 `mobihop-node` 用 `Router` + `DataPlaneTransport` 实现）。
#[async_trait]
pub trait RemoteHostBackend: Send + Sync {
    async fn list_peers(&self) -> Vec<RemotePeerView>;
    async fn peer_harnesses(&self, peer: &str) -> Result<RemotePeerHarnesses, String>;
    async fn create_remote_session(
        &self,
        peer: &str,
        params: RemoteSessionCreateParams,
    ) -> Result<RemoteCreatedSession, String>;
    async fn act_remote_session(
        &self,
        peer: &str,
        params: RemoteSessionActionParams,
    ) -> Result<RemoteSessionSummary, String>;
    /// 解析目标设备虚拟 IP + 网关端口并经 `0x07 tokens/request` 申请短期 SessionToken。
    async fn connect_target(
        &self,
        peer: &str,
        session_id: &str,
        permissions: &[String],
    ) -> Result<RemoteGatewayTarget, String>;
    /// Phase R-3（ADR-0025）：打开远程设备的 WebUI（托管启动 / 回环隧道 / Mesh 虚拟 IP 直连）。
    async fn open_remote_web(
        &self,
        _peer: &str,
        _params: RemoteWebOpenParams,
    ) -> Result<RemoteWebOpenResolved, String> {
        Err("当前节点后端未实现远程 WebUI 打开能力".into())
    }
    /// Phase 2：为长开远程 WebUI 后台静默续签 `web_proxy` SessionToken。
    async fn renew_remote_web_token(
        &self,
        _peer: &str,
        _session_id: &str,
    ) -> Result<(String, u64), String> {
        Err("当前节点后端未实现远程 WebUI 令牌续签".into())
    }
    /// 关闭远程 WebUI 隧道时同步回收目标节点上的回环反代。
    async fn close_remote_web(
        &self,
        _peer: &str,
        _session_id: &str,
        _proxy_id: &str,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// `/api/v1/host/remote/*` 路由（挂载到控制 API）。
pub fn remote_router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/host/remote/peers", get(list_remote_peers))
        .route(
            "/api/v1/host/remote/{peer}/harnesses",
            get(get_remote_harnesses),
        )
        .route(
            "/api/v1/host/remote/{peer}/sessions",
            post(create_remote_session),
        )
        .route(
            "/api/v1/host/remote/{peer}/sessions/{id}/actions/{action}",
            post(act_remote_session),
        )
        .route(
            "/api/v1/host/remote/{peer}/sessions/{id}/terminal",
            get(remote_terminal_ws),
        )
        .route(
            "/api/v1/host/remote/{peer}/web-sessions",
            post(open_remote_web_session),
        )
        .route(
            "/api/v1/host/remote/web-sessions/{grant_id}",
            delete(revoke_remote_web_session),
        )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteTerminalQuery {
    /// 控制 API Token 摘要（浏览器 WS 无法自定义 Authorization 头）。
    pub token: Option<String>,
    /// 若为 `true`，仅申请只读观察权限（不抢写控制权）。
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RemoteActionBody {
    #[serde(default)]
    pub holder: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
}

async fn list_remote_peers(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.remote_host_backend()?;
    let peers = backend.list_peers().await;
    Ok(Json(serde_json::json!({ "peers": peers })))
}

async fn get_remote_harnesses(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(peer): AxumPath<String>,
) -> Result<Json<RemotePeerHarnesses>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.remote_host_backend()?;
    let result = backend
        .peer_harnesses(&peer)
        .await
        .map_err(map_remote_error)?;
    Ok(Json(result))
}

async fn create_remote_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(peer): AxumPath<String>,
    Json(params): Json<RemoteSessionCreateParams>,
) -> Result<Json<RemoteCreatedSession>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.remote_host_backend()?;
    let created = backend
        .create_remote_session(&peer, params)
        .await
        .map_err(map_remote_error)?;
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("已在远程设备 {peer} 创建会话 {}", created.session.id),
        None,
    );
    Ok(Json(created))
}

async fn act_remote_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath((peer, id, action)): AxumPath<(String, String, String)>,
    body: Option<Json<RemoteActionBody>>,
) -> Result<Json<RemoteSessionSummary>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.remote_host_backend()?;
    let body = body.map(|Json(b)| b).unwrap_or(RemoteActionBody {
        holder: None,
        to: None,
    });
    let summary = backend
        .act_remote_session(
            &peer,
            RemoteSessionActionParams {
                session_id: id,
                action,
                holder: body.holder,
                to: body.to,
            },
        )
        .await
        .map_err(map_remote_error)?;
    Ok(Json(summary))
}

/// Phase R-3（ADR-0025 D3）：打开远程设备 WebUI（支持隧道独立子域与 Mesh 虚拟 IP 直连双模式）。
async fn open_remote_web_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(peer): AxumPath<String>,
    Json(params): Json<RemoteWebOpenParams>,
) -> Result<axum::response::Response, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.remote_host_backend()?;
    let resolved = backend
        .open_remote_web(&peer, params)
        .await
        .map_err(map_remote_error)?;
    match resolved {
        RemoteWebOpenResolved::MeshDirect {
            node_id,
            alias,
            harness_id,
            url,
            direct_port,
        } => {
            state.record_event(
                EventKind::Agent,
                Severity::Info,
                format!("已获取远程直连 WebUI 入口: {peer} / {harness_id} (:{direct_port})"),
                None,
            );
            Ok(crate::server::no_store(Json(serde_json::json!({
                "accessMode": "mesh_direct",
                "peer": peer,
                "nodeId": node_id,
                "alias": alias,
                "harnessId": harness_id,
                "url": url,
                "directPort": direct_port,
                "cookieIsolated": false,
            }))))
        }
        RemoteWebOpenResolved::Tunnel {
            harness_id,
            session_id,
            proxy_id,
            virtual_ip,
            mesh_gateway_port,
            session_token,
            expires_at_ms,
            launch_path,
            cookie_isolated,
            ..
        } => {
            let encoded_proxy = percent_encoding::utf8_percent_encode(
                &proxy_id,
                percent_encoding::NON_ALPHANUMERIC,
            )
            .to_string();
            let renew_backend = backend.clone();
            let renew_peer = peer.clone();
            let renew_session = session_id.clone();
            let renewer: crate::remote_web_bridge::RemoteWebTokenRenewer = Arc::new(move || {
                let backend = renew_backend.clone();
                let peer = renew_peer.clone();
                let session = renew_session.clone();
                Box::pin(async move { backend.renew_remote_web_token(&peer, &session).await })
            });
            let view = state
                .remote_web_bridge()
                .create_grant(crate::remote_web_bridge::CreateRemoteWebGrantSpec {
                    peer: peer.clone(),
                    harness_id: harness_id.clone(),
                    session_id: session_id.clone(),
                    proxy_id: proxy_id.clone(),
                    gateway_addr: SocketAddr::new(virtual_ip, mesh_gateway_port),
                    gateway_path_prefix: format!("/mesh/webproxies/{encoded_proxy}/gateway"),
                    session_token,
                    launch_path,
                    allow_host_only_cookies: cookie_isolated,
                    expires_at_ms,
                    renewer: Some(renewer),
                })
                .await
                .map_err(ApiError::BadRequest)?;
            state.record_event(
                EventKind::Agent,
                Severity::Info,
                format!(
                    "已建立远程 WebUI 安全隧道: {peer} / {harness_id} (grant={})",
                    view.grant_id
                ),
                None,
            );
            Ok(crate::server::no_store(Json(view)))
        }
    }
}

/// Phase R-3（ADR-0025 D3）：撤销本机独立子域远程 WebUI 授权并立即截断在途 SSE / WS 流。
async fn revoke_remote_web_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(grant_id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let Some(revoked_info) = state.remote_web_bridge().revoke_grant_info(&grant_id) else {
        return Err(ApiError::NotFound(format!(
            "远程 WebUI 授权不存在或已失效: {grant_id}"
        )));
    };
    // 关闭窗口后若同一对端反代已无任何有效授权，同步通知对端停止回环反代（本机 + 对端回收）。
    if !state
        .remote_web_bridge()
        .has_grant_for_proxy(&revoked_info.peer, &revoked_info.proxy_id)
    {
        match state.remote_host_backend() {
            Ok(backend) => {
                if let Err(err) = backend
                    .close_remote_web(
                        &revoked_info.peer,
                        &revoked_info.session_id,
                        &revoked_info.proxy_id,
                    )
                    .await
                {
                    tracing::warn!(
                        peer = %revoked_info.peer,
                        proxy = %revoked_info.proxy_id,
                        error = %err,
                        "撤销远程 WebUI 授权后回收对端反代失败（授权已在本机撤销）"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "撤销远程 WebUI 授权后无法取得 Host 后端回收对端反代");
            }
        }
    }
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("已撤销远程 WebUI 授权: {grant_id}"),
        None,
    );
    Ok(Json(serde_json::json!({ "ok": true, "grantId": grant_id })))
}

/// 控制端远程终端 WebSocket 桥接：
/// 浏览器连本机 `127.0.0.1:19900` → 本机节点自动经 `0x07` 申请 SessionToken → 经 Mesh 虚拟 IP
/// 连对端 Mesh Session 网关，双向透传全部 PTY JSON 帧。
async fn remote_terminal_ws(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath((peer, id)): AxumPath<(String, String)>,
    Query(query): Query<RemoteTerminalQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, query.token.as_deref())?;
    let backend = state.remote_host_backend()?;
    let permissions = if query.read_only {
        vec!["terminal_read".to_string()]
    } else {
        vec!["terminal_read".to_string(), "terminal_write".to_string()]
    };
    let target = backend
        .connect_target(&peer, &id, &permissions)
        .await
        .map_err(map_remote_error)?;

    // 在完成客户端 WS 升级之前先连上远端 Mesh Session 网关，确保鉴权/可达性失败立刻以明确 HTTP 错误返回。
    let encoded_id =
        percent_encoding::utf8_percent_encode(&id, percent_encoding::NON_ALPHANUMERIC).to_string();
    let encoded_token = percent_encoding::utf8_percent_encode(
        &target.session_token,
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let host_part = match target.virtual_ip {
        IpAddr::V4(v4) => format!("{v4}:{}", target.mesh_gateway_port),
        IpAddr::V6(v6) => format!("[{v6}]:{}", target.mesh_gateway_port),
    };
    let upstream_url = format!(
        "ws://{host_part}/mesh/sessions/{encoded_id}/terminal?sessionToken={encoded_token}"
    );
    let tcp = tokio::net::TcpStream::connect(SocketAddr::new(
        target.virtual_ip,
        target.mesh_gateway_port,
    ))
    .await
    .map_err(|e| {
        ApiError::Unavailable(format!(
            "无法连接远程设备 {peer} 的 Mesh Session 网关（{host_part}）：{e}"
        ))
    })?;
    let (upstream, _resp) = tokio_tungstenite::client_async(upstream_url, tcp)
        .await
        .map_err(|e| {
            ApiError::Unauthorized(format!("远程设备 {peer} 拒绝终端 WebSocket 握手：{e}"))
        })?;

    Ok(ws.on_upgrade(move |client| bridge_terminal_ws(client, upstream)))
}

async fn bridge_terminal_ws(
    client: WebSocket,
    upstream: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
) {
    use tokio_tungstenite::tungstenite::Message as TsMessage;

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

fn map_remote_error(err: String) -> ApiError {
    if err.contains("未授权")
        || err.contains("拒绝")
        || err.contains("审批")
        || err.contains("permission")
    {
        ApiError::Forbidden(err)
    } else if err.contains("未找到") || err.contains("不存在") {
        ApiError::NotFound(err)
    } else if err.contains("超时") || err.contains("离线") || err.contains("未启动") {
        ApiError::Unavailable(err)
    } else {
        ApiError::BadRequest(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_refuses_wildcard_bind_address() {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(
            HostRuntime::new(mobihop_host::HostConfig::new("default", dir.path())).unwrap(),
        );
        let state = Arc::new(MeshSessionGatewayState::new(host, None, None));
        let err = start_mesh_session_gateway(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0, state)
            .await
            .err()
            .expect("通配地址必须被拒绝");
        assert!(err.contains("0.0.0.0"), "{err}");
    }
}
