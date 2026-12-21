//! Phase G2：统一隧道与出口路由的控制 API。
//!
//! | 端点 | 方法 | 说明 |
//! |---|---|---|
//! | `/api/v1/tunnel/status` | GET | 分流策略、五类/丢弃计数、出口状态与授权 |
//! | `/api/v1/tunnel/exit/grants` | POST | 给设备发放出口授权（能力 / 配额 / TTL） |
//! | `/api/v1/tunnel/exit/grants/{node}` | DELETE | 撤销授权 |
//!
//! 读接口只暴露策略与计数（不含包内容、不含任何凭据）；写接口与其余控制 API 一样
//! 需要 Bearer Token。授权按**设备 NodeId + instance_id** 记账，超出配额 / 过期 /
//! 实例不匹配都会被数据面拒绝并留审计。

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    routing::{delete, get},
    Json, Router,
};
use serde::{Deserialize, Serialize};

use crate::server::{authorize, ApiError, ApiState};

/// 出口授权视图。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExitGrantView {
    pub node: String,
    pub instance_id: String,
    pub capability: String,
    pub bytes_limit: u64,
    pub flows_limit: u32,
    pub granted_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub used_bytes: u64,
    pub used_flows: u32,
}

/// 出口状态视图（能力 / 故障模式 / 代理健康 / 计数）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExitStatusView {
    pub instance_id: String,
    pub capability: String,
    pub fail_mode: String,
    pub proxy_endpoint: Option<String>,
    pub proxy_healthy: bool,
    pub grants: Vec<ExitGrantView>,
    pub allowed_packets: u64,
    pub denied_packets: u64,
    pub bytes_served: u64,
}

/// 统一隧道状态视图。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatusView {
    /// 是否启用五类分流器（未启用时走旧的 LPM → Exit Node 路径）。
    pub unified: bool,
    pub instance_id: String,
    pub mesh_cidrs: Vec<String>,
    pub bypass_cidrs: Vec<String>,
    pub local_cidrs: Vec<String>,
    pub proxy_cidrs: Vec<String>,
    pub authorized_subnets: Vec<String>,
    pub exit_node: Option<String>,
    pub dns_egress: String,
    pub mtu: u16,
    pub mss: u16,
    /// 五类决策计数（键为 `mesh` / `authorized-subnet` / `proxy-flow` / `remote-exit` / `local-direct`）。
    pub classes: BTreeMap<String, u64>,
    /// 丢弃原因计数（`bypass` / `unresolved-mesh` / `unresolved-subnet` / `no-exit`）。
    pub drops: BTreeMap<String, u64>,
    /// 本机作为出口节点时的状态（未启用为 null）。
    pub exit: Option<ExitStatusView>,
    /// Proxy Flow Bridge 实现名（未装配为 null）。
    pub proxy_bridge: Option<String>,
}

/// 发放出口授权的请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitGrantRequest {
    /// 使用方 NodeId（16 位十六进制）。
    pub node: String,
    /// 授权能力（缺省 = 节点当前能力）。
    #[serde(default)]
    pub capability: Option<String>,
    /// 字节配额（0 = 不限）。
    #[serde(default)]
    pub bytes_limit: Option<u64>,
    /// 并发流配额（0 = 不限）。
    #[serde(default)]
    pub flows_limit: Option<u32>,
    /// 有效期（秒；缺省 = 不过期）。
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// 控制 API 的隧道后端（节点侧实现；未注入时端点 503）。
pub trait TunnelBackend: Send + Sync {
    fn status(&self) -> TunnelStatusView;
    fn authorize_exit(&self, request: ExitGrantRequest) -> Result<ExitGrantView, String>;
    fn revoke_exit(&self, node: &str) -> Result<bool, String>;
}

/// 端点路由（挂到控制 API 上）。
pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/tunnel/status", get(tunnel_status))
        .route(
            "/api/v1/tunnel/exit/grants",
            axum::routing::post(exit_grant),
        )
        .route("/api/v1/tunnel/exit/grants/{node}", delete(exit_revoke))
}

async fn tunnel_status(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<TunnelStatusView>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.tunnel_backend()?;
    Ok(Json(backend.status()))
}

async fn exit_grant(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(request): Json<ExitGrantRequest>,
) -> Result<Json<ExitGrantView>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.tunnel_backend()?;
    let node = request.node.clone();
    let grant = backend
        .authorize_exit(request)
        .map_err(ApiError::BadRequest)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("发现出口授权：设备 {}", &node[..node.len().min(8)]),
        Some(
            serde_json::json!({
                "capability": grant.capability,
                "bytesLimit": grant.bytes_limit,
                "flowsLimit": grant.flows_limit,
            })
            .to_string(),
        ),
    );
    Ok(Json(grant))
}

async fn exit_revoke(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.tunnel_backend()?;
    let removed = backend.revoke_exit(&node).map_err(ApiError::BadRequest)?;
    if !removed {
        return Err(ApiError::NotFound(format!("设备 {node} 没有出口授权")));
    }
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("撤销出口授权：设备 {}", &node[..node.len().min(8)]),
        None,
    );
    Ok(Json(serde_json::json!({ "revoked": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_request_defaults_are_optional() {
        let request: ExitGrantRequest = serde_json::from_str(r#"{"node":"a"}"#).unwrap();
        assert_eq!(request.node, "a");
        assert!(request.capability.is_none());
        assert!(request.bytes_limit.is_none());
    }

    #[test]
    fn status_view_serializes_camel_case() {
        let view = TunnelStatusView {
            unified: true,
            instance_id: "default".into(),
            mesh_cidrs: vec!["10.127.0.0/16".into()],
            bypass_cidrs: Vec::new(),
            local_cidrs: Vec::new(),
            proxy_cidrs: Vec::new(),
            authorized_subnets: Vec::new(),
            exit_node: None,
            dns_egress: "local".into(),
            mtu: 1384,
            mss: 1344,
            classes: BTreeMap::from([("mesh".to_string(), 3u64)]),
            drops: BTreeMap::from([("no-exit".to_string(), 1u64)]),
            exit: None,
            proxy_bridge: Some("socks5".into()),
        };
        let json = serde_json::to_string(&view).unwrap();
        assert!(json.contains("\"instanceId\":\"default\""), "{json}");
        assert!(json.contains("\"dnsEgress\":\"local\""), "{json}");
        assert!(json.contains("\"proxyBridge\":\"socks5\""), "{json}");
    }
}
