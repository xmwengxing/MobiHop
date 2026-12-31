//! Phase 3：插件管理只读详情与治理写入口（回滚 / 撤销 / 收敛 / 审计）。
//!
//! 与 [`crate::plugins`] 共用同一生命周期层与审计/事件广播；信任写入口仍只在 CLI
//! （§2.1 安全边界不变）。所有路由要求控制面 Bearer Token。
//!
//! 路由（静态段 `audit` / `enforce` 优先于 `{id}`）：
//! - `GET  /api/v1/plugins/{id}`            详情（含版本历史；不含包路径）
//! - `POST /api/v1/plugins/{id}/rollback`   回滚到上一历史版本（`confirm` 必填）
//! - `POST /api/v1/plugins/{id}/revoke`     安全撤销（`confirm` 必填）
//! - `POST /api/v1/plugins/enforce`         按当前信任库重算并撤销不可信插件
//! - `GET  /api/v1/plugins/audit`           生命周期审计时间线（只读）

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::plugin_ui::{enriched_summary, PluginSummary};
use crate::plugins::{lifecycle_error, mutation, require_lifecycle, PluginMutationResponse};
use crate::server::{authorize, ApiError, ApiState};

/// 审计时间线一次最多返回的条数。
const MAX_AUDIT_ENTRIES: usize = 500;
/// 默认返回条数。
const DEFAULT_AUDIT_ENTRIES: usize = 100;

pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/plugins/audit", get(list_audit))
        .route("/api/v1/plugins/enforce", post(enforce))
        .route("/api/v1/plugins/{id}", get(detail))
        .route("/api/v1/plugins/{id}/rollback", post(rollback))
        .route("/api/v1/plugins/{id}/revoke", post(revoke))
}

/// 确认类写操作的请求体（回滚 / 撤销）。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmRequest {
    #[serde(default)]
    pub confirm: bool,
}

fn require_confirm(req: &ConfirmRequest, action: &str) -> Result<(), ApiError> {
    if req.confirm {
        Ok(())
    } else {
        Err(ApiError::BadRequest(format!(
            "{action} requires confirm=true"
        )))
    }
}

/// 版本历史项（只读；不含包路径）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginHistoryItem {
    pub version: String,
    pub package_hash: String,
    pub trust: String,
    pub installed_at_ms: u64,
}

/// `GET /api/v1/plugins/{id}` 详情。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginDetailResponse {
    pub plugin: PluginSummary,
    pub entrypoint: Option<String>,
    pub package_hash: String,
    pub supported_os: Vec<String>,
    pub history: Vec<PluginHistoryItem>,
}

/// 插件详情：列表项 + 入口/包哈希/平台/版本历史。不含包路径或 Token。
pub async fn detail(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PluginDetailResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let store = lifecycle.store();
    let plugin = store
        .get(&id)
        .map_err(lifecycle_error)?
        .ok_or_else(|| ApiError::NotFound(format!("plugin {id} is not installed")))?;
    let summary = enriched_summary(&state, store, &plugin);
    let history = plugin
        .history
        .iter()
        .map(|version| PluginHistoryItem {
            version: version.manifest.version.clone(),
            package_hash: version.package_hash.clone(),
            trust: version.trust.as_str().to_string(),
            installed_at_ms: version.installed_at_ms,
        })
        .collect();
    Ok(Json(PluginDetailResponse {
        plugin: summary,
        entrypoint: plugin.manifest.entrypoint.clone(),
        package_hash: plugin.package_hash.clone(),
        supported_os: plugin.manifest.supported_os.clone(),
        history,
    }))
}

/// `POST /api/v1/plugins/{id}/rollback`：回滚到最近一个历史版本。
pub async fn rollback(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let req: ConfirmRequest = parse_confirm(&body)?;
    require_confirm(&req, "rollback")?;
    let lifecycle = require_lifecycle(&state)?;
    // 先回滚再停 Companion：回滚失败（例如没有历史版本 → 409）时不能把正在正常服务的进程杀掉。
    let outcome = lifecycle.rollback(&id).map_err(lifecycle_error)?;
    state.plugins.stop_native_async(&id).await;
    Ok(Json(mutation(&state, "rollback", outcome)))
}

/// `POST /api/v1/plugins/{id}/revoke`：安全撤销（清空授权、标记 revoked）。
pub async fn revoke(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let req: ConfirmRequest = parse_confirm(&body)?;
    require_confirm(&req, "revoke")?;
    let lifecycle = require_lifecycle(&state)?;
    // 同样先完成撤销再停进程：store.revoke 失败（如插件未安装 → 404）时保持现有 Companion 不变。
    let plugin = lifecycle.store().revoke(&id).map_err(lifecycle_error)?;
    state.plugins.stop_native_async(&id).await;
    Ok(Json(mutation(
        &state,
        "revoke",
        mhop_plugin::LifecycleOutcome {
            plugin,
            warnings: vec!["插件已安全撤销：授权已清空，无法再启用，只能卸载。".into()],
        },
    )))
}

/// `POST /api/v1/plugins/enforce` 响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnforceResponse {
    pub revoked: Vec<String>,
    pub skipped: Vec<String>,
}

/// `POST /api/v1/plugins/enforce`：按当前信任库重算，撤销已不可信的插件。
pub async fn enforce(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<EnforceResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let report = lifecycle.enforce_revocations().map_err(lifecycle_error)?;
    for id in &report.revoked {
        state.plugins.stop_native_async(id).await;
    }
    if !report.revoked.is_empty() {
        state.record_event(
            crate::events::EventKind::Plugin,
            crate::events::Severity::Warn,
            format!("插件信任收敛：撤销 {} 个插件", report.revoked.len()),
            Some(report.revoked.join(", ")),
        );
    }
    Ok(Json(EnforceResponse {
        revoked: report.revoked,
        skipped: report.skipped,
    }))
}

/// 审计时间线查询参数。
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub limit: Option<usize>,
}

/// 一条生命周期审计记录。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginAuditItem {
    pub ts_ms: u64,
    pub event: String,
    pub plugin_id: String,
    pub version: String,
    pub state: String,
    pub trust: String,
}

/// `GET /api/v1/plugins/audit` 响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginAuditResponse {
    pub entries: Vec<PluginAuditItem>,
    pub total: usize,
}

/// `GET /api/v1/plugins/audit`：读取 `plugins/audit.jsonl` 尾部若干条（新→旧）。
pub async fn list_audit(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<PluginAuditResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_ENTRIES)
        .clamp(1, MAX_AUDIT_ENTRIES);
    let path = lifecycle.store().audit_path().to_path_buf();
    // 审计日志可能随长时间运行变大：把整文件读取放到阻塞线程池，避免卡住异步运行时。
    let read_result = tokio::task::spawn_blocking(move || std::fs::read_to_string(&path)).await;
    let text = match read_result {
        Ok(Ok(text)) => text,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Json(PluginAuditResponse {
                entries: Vec::new(),
                total: 0,
            }));
        }
        Ok(Err(error)) => {
            tracing::warn!(%error, "插件审计日志不可读");
            return Err(ApiError::Unavailable("插件审计日志不可读".into()));
        }
        Err(error) => {
            tracing::warn!(%error, "读取插件审计日志的后台任务失败");
            return Err(ApiError::Unavailable("插件审计日志不可读".into()));
        }
    };
    let mut all: Vec<PluginAuditItem> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|value| {
            Some(PluginAuditItem {
                ts_ms: value.get("ts_ms")?.as_u64()?,
                event: value.get("event")?.as_str()?.to_string(),
                plugin_id: value.get("plugin_id")?.as_str()?.to_string(),
                version: value
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                state: value
                    .get("state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                trust: value
                    .get("trust")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            })
        })
        .collect();
    let total = all.len();
    // 新→旧：取尾部 limit 条后反转。
    let start = total.saturating_sub(limit);
    let entries: Vec<PluginAuditItem> = all.drain(start..).rev().collect();
    Ok(Json(PluginAuditResponse { entries, total }))
}

fn parse_confirm(body: &axum::body::Bytes) -> Result<ConfirmRequest, ApiError> {
    if body.is_empty() {
        return Ok(ConfirmRequest::default());
    }
    serde_json::from_slice(body)
        .map_err(|error| ApiError::BadRequest(format!("invalid request body: {error}")))
}
