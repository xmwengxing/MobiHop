//! 浏览器原生 Web Session 端点（ADR-0018 / AUD-UI-07）。
//!
//! 已鉴权的父页面（`Authorization: Bearer` + 请求体里的 `web_proxy` Session Token）为**一个反代
//! 与一个会话**申请短时授权，返回独立来源 `http://bg-….localhost:<port>/`。
//! - 凭据只在请求头 / 请求体里出现，不进 URL，也不会交给被代理页面；
//! - 只接受 Bearer 头（不接受 `?token=` 摘要）；
//! - 浏览器与节点不同机（请求 Host 非回环）→ 409 `unsupported_topology`：`*.localhost` 只能
//!   解析到浏览器本机，强行支持只能放开裸端口，因此禁用，保留既有网关双层鉴权。

use std::sync::Arc;

use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap};
use axum::Json;
use mobihop_host::HostPermission;
use serde::Deserialize;

use crate::events::{EventKind, Severity};
use crate::server::{authorize, ApiError, ApiState};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserSessionRequest {
    /// `web_proxy` 权限的 Session Token（绑定会话 / 到期）。
    pub session_token: String,
    /// 首个导航的站内路径（默认 `/`）。
    #[serde(default)]
    pub path: Option<String>,
}

/// 请求 `Host` 是否指向回环（浏览器与节点同机的充分条件）。
pub(crate) fn host_is_loopback(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        host.rsplit_once(':')
            .map(|(n, _)| n.to_string())
            .unwrap_or(host.clone())
    };
    if name == "localhost" || name.ends_with(".localhost") {
        return true;
    }
    name.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub async fn create_browser_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<BrowserSessionRequest>,
) -> Result<axum::response::Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !host_is_loopback(&headers) {
        return Err(ApiError::Conflict(
            "unsupported_topology: 浏览器原生 Web 会话只支持浏览器与节点同机（回环访问控制台）；\
             远程访问请使用带 Bearer + Session Token 的网关"
                .into(),
        ));
    }
    let host = state.host_runtime()?;
    let claims = host
        .verify_webproxy_token(
            &body.session_token,
            HostPermission::WebProxy,
            mobihop_host::error::now_ms(),
        )
        .map_err(|err| {
            ApiError::Unauthorized(format!(
                "WebProxy Session Token 被拒绝: {err}（{}）",
                err.code()
            ))
        })?;
    let view = host
        .webproxies()
        .create_browser_grant(
            &id,
            &claims.session_id,
            claims.expires_at_ms,
            body.path.as_deref(),
        )
        .inspect_err(|err| {
            state.record_event(
                EventKind::Agent,
                Severity::Warn,
                format!(
                    "浏览器 Web 授权被拒绝: proxy={id} session={} ({err})",
                    claims.session_id
                ),
                None,
            );
        })?;
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!(
            "浏览器 Web 授权已创建: proxy={id} session={} grant={}",
            claims.session_id, view.grant_id
        ),
        None,
    );
    Ok(crate::server::no_store(Json(view)))
}

pub async fn revoke_browser_session(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    AxumPath((id, grant_id)): AxumPath<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let host = state.host_runtime()?;
    host.webproxies().revoke_browser_grant(&id, &grant_id)?;
    state.record_event(
        EventKind::Agent,
        Severity::Info,
        format!("浏览器 Web 授权已撤销: proxy={id} grant={grant_id}"),
        None,
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}
