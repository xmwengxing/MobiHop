//! 「中继部署」本地控制 API 作业代理（Bearer 鉴权）。
//!
//! 设计目标：让 CLI 与脚本复用**节点上唯一长期运行的 Companion**（`NativeCallHandler`
//! -> `NativeCompanionManager`），而不是像早期 CLI 那样每次命令自行拉起一个独立
//! Companion 进程（多进程并发写同一 `relay-secrets/`、互相看不到对方的作业队列）。
//!
//! 安全纪律：
//! - 所有端点第一行执行 [`authorize`]（Bearer Token），未鉴权先 401；
//! - 校验 `com.mobihop.relay-deploy` 已安装、启用、`native-companion` runtime、且已授予
//!   `native.rpc` 与 `native.data_dir` 权限；
//! - 代理固定映射到 `job_start`/`job_status`/`job_batch_status`/`job_cancel`/`job_list` 五个工具，
//!   外部调用方不能借它调用任意 Companion 工具；
//! - 队列满（Companion 返回 `busy:`）明确映射为 **HTTP 429 + `code: "busy"`**；
//! - 审计只记录动作类型、kind/jobId、结果码与耗时；**绝不记录 `payload` 或 `arguments`**（含 API Token）。
//!
//! Phase 4 计划票据落地时，非只读 `job_start` 会在此处增加 `approvalId` 校验；当前 Phase 3
//! 仅开放给已通过本机控制 API Bearer 鉴权的本机调用方（与 `/api/v1/relay/deploy/apply` 同级）。

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use mhop_plugin::{PluginState, Runtime};
use serde_json::{json, Value};

use crate::plugin_ui::NativeCallHandler;
use crate::server::{authorize, ApiError, ApiState};

pub(crate) const RELAY_PLUGIN_ID: &str = "com.mobihop.relay-deploy";
const MAX_JOB_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_BATCH_IDS: usize = 100;

/// 允许经本地 API 提交的作业 kind（与 Companion `JOB_KINDS` 一致；绝不含测试作业类型）。
const ALLOWED_JOB_KINDS: &[&str] = &[
    "cf_deploy",
    "cf_rollback",
    "cf_instances",
    "cf_accounts_list",
    "cf_account_save",
    "cf_account_sync",
    "cf_account_delete",
    "cf_worker_delete",
    "cf_password_reset",
    "self_hosted_prepare",
    "parse_output",
    "registry_list",
    "registry_save_self_hosted",
    "registry_delete",
    "edge_sources",
    "edge_get",
    "edge_probe",
    "edge_policy_update",
    "edge_upsert",
    "edge_delete",
    "edge_clear",
];

/// 不需要审批票据的只读 / 纯本地作业 kind（白名单制，未列出的 kind 一律视为非只读）。
const READ_ONLY_JOB_KINDS: &[&str] = &[
    "cf_instances",
    "cf_accounts_list",
    "registry_list",
    "edge_sources",
    "edge_get",
    "parse_output",
    "self_hosted_prepare",
];

/// 宿主专用工具：只可通过 Bearer 保护的控制 API 调用，绝不允许 iframe 经 `/ui/rpc` 调用。
pub(crate) fn is_host_only_tool(tool: &str) -> bool {
    matches!(tool, "secret_reveal" | "monitor_export_handle")
}

pub(crate) fn relay_job_requires_approval(kind: &str) -> bool {
    !READ_ONLY_JOB_KINDS.contains(&kind)
}

/// 递归按 key 排序构造规范 JSON，消除字段顺序差异导致的参数哈希误判。
fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                out.insert(k.clone(), canonical_json(&map[k]));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn arguments_fingerprint(arguments: &Value) -> String {
    let mut cleaned = arguments.clone();
    if let Value::Object(m) = &mut cleaned {
        m.remove("approvalId");
    }
    let canon = canonical_json(&cleaned);
    let bytes = serde_json::to_vec(&canon).unwrap_or_default();
    mhop_relay_contract::store::sha256_hex(&bytes)
}

struct TicketEntry {
    plugin_id: String,
    tool: String,
    args_hash: String,
    expires_at_ms: u64,
}

/// 服务端内存审批票据表：`approvalId` 不可由 iframe 伪造，单次消费、绑定精确操作参数、短 TTL。
pub struct ApprovalTicketStore {
    inner: std::sync::Mutex<std::collections::HashMap<String, TicketEntry>>,
    ttl_ms: u64,
}

impl Default for ApprovalTicketStore {
    fn default() -> Self {
        Self {
            inner: std::sync::Mutex::new(std::collections::HashMap::new()),
            ttl_ms: 5 * 60 * 1000,
        }
    }
}

impl ApprovalTicketStore {
    #[cfg(test)]
    pub(crate) fn with_ttl_ms(ttl_ms: u64) -> Self {
        Self {
            inner: std::sync::Mutex::new(std::collections::HashMap::new()),
            ttl_ms,
        }
    }

    pub(crate) fn mint(&self, plugin_id: &str, tool: &str, arguments: &Value) -> (String, u64) {
        let now = mhop_relay_contract::store::now_ms();
        let expires_at_ms = now + self.ttl_ms;
        let id = crate::auth::generate_token();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, e| e.expires_at_ms > now);
        map.insert(
            id.clone(),
            TicketEntry {
                plugin_id: plugin_id.to_string(),
                tool: tool.to_string(),
                args_hash: arguments_fingerprint(arguments),
                expires_at_ms,
            },
        );
        (id, expires_at_ms)
    }

    /// 验证并原子消费：第一步即在锁内移除票据（即使参数不匹配或已过期也作废，绝不给二次尝试）。
    pub(crate) fn consume(
        &self,
        approval_id: &str,
        plugin_id: &str,
        tool: &str,
        arguments: &Value,
    ) -> Result<(), String> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .remove(approval_id)
            .ok_or_else(|| "审批票据不存在或已被消费".to_string())?;
        let now = mhop_relay_contract::store::now_ms();
        if entry.expires_at_ms <= now {
            return Err("审批票据已过期，请重新确认".into());
        }
        if entry.plugin_id != plugin_id || entry.tool != tool {
            return Err("审批票据绑定的插件或工具不匹配".into());
        }
        if entry.args_hash != arguments_fingerprint(arguments) {
            return Err("审批票据与本次操作参数不一致（疑似篡改），已作废该票据".into());
        }
        Ok(())
    }

    /// 本地 Bearer 控制 API 内部审批：在同一服务端进程内生成并立即消费（不向外部签发原始票据）。
    pub(crate) fn server_internal_approve(&self, plugin_id: &str, tool: &str, arguments: &Value) {
        let (id, _) = self.mint(plugin_id, tool, arguments);
        let _ = self.consume(&id, plugin_id, tool, arguments);
    }
}

pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/relay-deploy/jobs", post(submit_job).get(list_jobs))
        .route("/api/v1/relay-deploy/jobs/batch-status", post(batch_status))
        .route("/api/v1/relay-deploy/jobs/{id}", get(get_job))
        .route("/api/v1/relay-deploy/jobs/{id}/cancel", post(cancel_job))
        .route("/api/v1/relay-deploy/approvals", post(mint_approval))
        .route("/api/v1/relay-deploy/secrets/reveal", post(reveal_secret))
        .route("/api/v1/relay-deploy/monitor-export", post(monitor_export))
        .layer(DefaultBodyLimit::max(MAX_JOB_BODY_BYTES))
}

fn error_json(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let message = message.into();
    let mut body = json!({
        "ok": false,
        "code": code,
        "message": message,
    });
    if code == "busy" {
        body["busy"] = json!(true);
    }
    (status, Json(body)).into_response()
}

struct JobHttpError {
    status: StatusCode,
    code: String,
    message: String,
}

impl JobHttpError {
    fn into_response(self) -> Response {
        error_json(self.status, &self.code, self.message)
    }
}

fn herr(status: StatusCode, code: &str, message: impl Into<String>) -> JobHttpError {
    JobHttpError {
        status,
        code: code.to_string(),
        message: message.into(),
    }
}
fn is_valid_job_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// 校验插件启用与权限门并返回节点的 Native 调用后端（在阻塞线程里读注册表文件）。
async fn ensure_ready(state: &Arc<ApiState>) -> Result<Arc<dyn NativeCallHandler>, JobHttpError> {
    let Some(handler) = state.plugins.native_handler() else {
        return Err(herr(
            StatusCode::SERVICE_UNAVAILABLE,
            "native_unavailable",
            "当前节点未接入 Native Companion 运行时，无法执行中继部署作业",
        ));
    };
    let Some(store) = state.plugins.store().cloned() else {
        return Err(herr(
            StatusCode::SERVICE_UNAVAILABLE,
            "plugin_store_unavailable",
            "控制面未接入插件仓库（data_dir/plugins）",
        ));
    };
    let lookup = tokio::task::spawn_blocking(move || store.get(RELAY_PLUGIN_ID)).await;
    let plugin = match lookup {
        Ok(Ok(Some(plugin))) => plugin,
        Ok(Ok(None)) => {
            return Err(herr(
                StatusCode::NOT_FOUND,
                "plugin_not_installed",
                "中继部署内置插件（com.mobihop.relay-deploy）未安装；请在 WebUI「插件」页安装后再试",
            ));
        }
        Ok(Err(e)) => {
            return Err(herr(
                StatusCode::INTERNAL_SERVER_ERROR,
                "plugin_store_error",
                format!("读取插件安装状态失败：{e}"),
            ));
        }
        Err(_) => {
            return Err(herr(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "读取插件状态任务异常",
            ));
        }
    };
    if plugin.state != PluginState::Enabled {
        return Err(herr(
            StatusCode::FORBIDDEN,
            "plugin_disabled",
            "中继部署插件未启用；请先在「插件」页审阅权限并启用后再试",
        ));
    }
    if plugin.manifest.runtime != Runtime::NativeCompanion {
        return Err(herr(
            StatusCode::BAD_REQUEST,
            "wrong_runtime",
            "中继部署插件运行时不是 native-companion",
        ));
    }
    if !plugin.granted.allows("native.rpc") {
        return Err(herr(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "中继部署插件未获授 native.rpc 权限；请停用后重新审阅授权",
        ));
    }
    if !plugin.granted.allows("native.data_dir") {
        return Err(herr(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "中继部署插件未获授 native.data_dir 权限（无法定位本机受限账号/台账/秘密目录）",
        ));
    }
    Ok(handler)
}

/// 调 Companion 作业工具并映射错误码。`arguments` 绝不写进日志或错误响应（除非 Companion 自身安全回显）。
async fn call_job_tool(
    handler: Arc<dyn NativeCallHandler>,
    tool: &str,
    arguments: Value,
) -> Result<Value, JobHttpError> {
    let tool_owned = tool.to_string();
    let call = tokio::task::spawn_blocking(move || {
        handler.call_native(RELAY_PLUGIN_ID, &tool_owned, arguments)
    });
    match tokio::time::timeout(Duration::from_secs(15), call).await {
        Ok(Ok(Ok(value))) => Ok(value),
        Ok(Ok(Err(err))) => {
            let msg = err.message.trim();
            let lower = msg.to_ascii_lowercase();
            if lower.starts_with("busy:") {
                Err(herr(
                    StatusCode::TOO_MANY_REQUESTS,
                    "busy",
                    strip_tool_code_prefix(msg),
                ))
            } else if lower.starts_with("bad_request:") || lower.starts_with("bad_request") {
                Err(herr(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    strip_tool_code_prefix(msg),
                ))
            } else if lower.starts_with("not_found:") || msg.contains("作业不存在") {
                Err(herr(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    strip_tool_code_prefix(msg),
                ))
            } else if lower.starts_with("unavailable:") {
                Err(herr(StatusCode::SERVICE_UNAVAILABLE, "unavailable", msg))
            } else if err.code == "timeout" {
                Err(herr(
                    StatusCode::GATEWAY_TIMEOUT,
                    "timeout",
                    format!("Companion 响应超时：{msg}"),
                ))
            } else {
                Err(herr(
                    StatusCode::BAD_GATEWAY,
                    "companion_error",
                    format!("Companion 执行失败：{msg}"),
                ))
            }
        }
        Ok(Err(_join_err)) => Err(herr(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Companion 调用任务异常退出",
        )),
        Err(_) => Err(herr(
            StatusCode::GATEWAY_TIMEOUT,
            "timeout",
            "调用 Companion 超过 15 秒未返回",
        )),
    }
}
fn strip_tool_code_prefix(msg: &str) -> &str {
    if let Some((head, tail)) = msg.split_once(':') {
        if matches!(
            head.trim(),
            "busy" | "bad_request" | "not_found" | "unavailable"
        ) {
            return tail.trim();
        }
    }
    msg.trim()
}

fn record_audit(state: &ApiState, action: &str, ok: bool, code: &str, elapsed_ms: u128) {
    use crate::events::{EventKind, Severity};
    state.record_event(
        EventKind::Plugin,
        if ok { Severity::Info } else { Severity::Warn },
        format!("relay-deploy local API {action} ok={ok} code={code} elapsedMs={elapsed_ms}"),
        None,
    );
}

/// `POST /api/v1/relay-deploy/jobs`：提交作业到节点上唯一长期 Companion。
pub async fn submit_job(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    if body.len() > MAX_JOB_BODY_BYTES {
        return Ok(error_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "作业请求体超过 2 MiB 上限",
        ));
    }
    let parsed: Value = match serde_json::from_str::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "请求体必须是 JSON 对象（含 kind、可选 payload 与 idempotencyKey）",
            ));
        }
    };
    let kind = parsed
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !ALLOWED_JOB_KINDS.contains(&kind) {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!(
                "不支持的作业类型 kind={kind:?}（支持：{}）",
                ALLOWED_JOB_KINDS.join(", ")
            ),
        ));
    }
    let payload = match parsed.get("payload") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "payload 必须是 JSON 对象",
            ));
        }
    };
    let mut tool_args = json!({ "kind": kind, "payload": payload });
    if let Some(key) = parsed.get("idempotencyKey").and_then(Value::as_str) {
        if key.chars().count() > 128 || key.chars().any(char::is_control) {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "idempotencyKey 需为不超过 128 字符且不含控制字符的字符串",
            ));
        }
        tool_args["idempotencyKey"] = json!(key);
    }

    // 本地 Bearer 控制 API（CLI `--yes` 路径）同样走服务端内部审批票据；
    // `confirm: true` 由服务端在审批通过后盖章，不信任外部请求体自填 confirm。
    if relay_job_requires_approval(kind) {
        state
            .relay_approvals
            .server_internal_approve(RELAY_PLUGIN_ID, "job_start", &tool_args);
        if let Some(Value::Object(p)) = tool_args.get_mut("payload") {
            p.insert("confirm".into(), json!(true));
        }
    }
    let handler = match ensure_ready(&state).await {
        Ok(h) => h,
        Err(e) => return Ok(e.into_response()),
    };
    match call_job_tool(handler, "job_start", tool_args).await {
        Ok(value) => {
            record_audit(
                &state,
                "job_start",
                true,
                "ok",
                started.elapsed().as_millis(),
            );
            Ok(Json(value).into_response())
        }
        Err(e) => {
            record_audit(
                &state,
                "job_start",
                false,
                "rejected",
                started.elapsed().as_millis(),
            );
            Ok(e.into_response())
        }
    }
}

/// `GET /api/v1/relay-deploy/jobs`：列出最近非秘密作业摘要。
pub async fn list_jobs(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let handler = match ensure_ready(&state).await {
        Ok(h) => h,
        Err(e) => return Ok(e.into_response()),
    };
    match call_job_tool(handler, "job_list", json!({})).await {
        Ok(value) => Ok(Json(value).into_response()),
        Err(e) => Ok(e.into_response()),
    }
}

/// `GET /api/v1/relay-deploy/jobs/{id}`：查询单个作业状态。
pub async fn get_job(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !is_valid_job_id(&id) {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "jobId 格式非法",
        ));
    }
    let handler = match ensure_ready(&state).await {
        Ok(h) => h,
        Err(e) => return Ok(e.into_response()),
    };
    match call_job_tool(handler, "job_status", json!({ "jobId": id })).await {
        Ok(value) => Ok(Json(value).into_response()),
        Err(e) => Ok(e.into_response()),
    }
}

/// `POST /api/v1/relay-deploy/jobs/batch-status`：批量查询作业状态。
pub async fn batch_status(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if body.len() > MAX_JOB_BODY_BYTES {
        return Ok(error_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "批量查询请求体过大",
        ));
    }
    let parsed: Value = match serde_json::from_str::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "请求体必须是 JSON 对象",
            ))
        }
    };
    let Some(arr) = parsed.get("jobIds").and_then(Value::as_array) else {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "需要 jobIds 数组",
        ));
    };
    if arr.len() > MAX_BATCH_IDS {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("单次最多查询 {MAX_BATCH_IDS} 个作业"),
        ));
    }
    let mut ids = Vec::with_capacity(arr.len());
    for v in arr {
        let Some(s) = v.as_str().map(str::trim).filter(|s| is_valid_job_id(s)) else {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "jobIds 元素必须是合法的 jobId 字符串",
            ));
        };
        ids.push(s.to_string());
    }
    let handler = match ensure_ready(&state).await {
        Ok(h) => h,
        Err(e) => return Ok(e.into_response()),
    };
    match call_job_tool(handler, "job_batch_status", json!({ "jobIds": ids })).await {
        Ok(value) => Ok(Json(value).into_response()),
        Err(e) => Ok(e.into_response()),
    }
}

/// `POST /api/v1/relay-deploy/jobs/{id}/cancel`：取消指定作业（合作式，在 Companion 安全点收敛）。
pub async fn cancel_job(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !is_valid_job_id(&id) {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "jobId 格式非法",
        ));
    }
    let handler = match ensure_ready(&state).await {
        Ok(h) => h,
        Err(e) => return Ok(e.into_response()),
    };
    match call_job_tool(handler, "job_cancel", json!({ "jobId": id })).await {
        Ok(value) => Ok(Json(value).into_response()),
        Err(e) => Ok(e.into_response()),
    }
}

/// `POST /api/v1/relay-deploy/approvals`（Bearer）：宿主完成原生确认后换取单次 `approvalId`。
pub async fn mint_approval(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let started = Instant::now();
    if body.len() > MAX_JOB_BODY_BYTES {
        return Ok(error_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "请求体过大",
        ));
    }
    let parsed: Value = match serde_json::from_str::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "请求体必须是 JSON 对象",
            ))
        }
    };
    let tool = parsed.get("tool").and_then(Value::as_str).unwrap_or("");
    if tool != "job_start" && tool != "plan_execute" {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "审批票据仅允许绑定到 job_start（非只读）或 plan_execute 执行",
        ));
    }
    let mut arguments = match parsed.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "arguments 必须是对象",
            ))
        }
    };
    if let Value::Object(m) = &mut arguments {
        m.remove("approvalId");
    }
    if tool == "job_start" {
        let kind = arguments.get("kind").and_then(Value::as_str).unwrap_or("");
        if !relay_job_requires_approval(kind) {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("只读作业 {kind} 无需审批票据"),
            ));
        }
    }
    if let Err(resp) = ensure_ready(&state).await {
        return Ok(resp.into_response());
    }
    let (approval_id, expires_at_ms) =
        state
            .relay_approvals
            .mint(RELAY_PLUGIN_ID, tool, &arguments);
    record_audit(
        &state,
        "approval_mint",
        true,
        "ok",
        started.elapsed().as_millis(),
    );
    Ok(Json(json!({
        "ok": true,
        "approvalId": approval_id,
        "tool": tool,
        "expiresAtMs": expires_at_ms,
    }))
    .into_response())
}

/// `POST /api/v1/relay-deploy/secrets/reveal`（Bearer）：宿主顶层单次取出凭据句柄秘密（iframe `/ui/rpc` 被拒）。
pub async fn reveal_secret(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let parsed: Value = match serde_json::from_str::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "请求体必须是 JSON 对象",
            ))
        }
    };
    let handle = parsed
        .get("handle")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    if handle.is_empty() || handle.len() > 128 {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "handle 参数非法",
        ));
    }
    let handler = match ensure_ready(&state).await {
        Ok(h) => h,
        Err(e) => return Ok(e.into_response()),
    };
    match call_job_tool(handler, "secret_reveal", json!({ "handle": handle })).await {
        Ok(value) => Ok(Json(value).into_response()),
        Err(e) => Ok(e.into_response()),
    }
}

/// `POST /api/v1/relay-deploy/monitor-export`（Bearer）：为精确域名生成本机监测凭据的一次性导出句柄。
pub async fn monitor_export(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let parsed: Value = match serde_json::from_str::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return Ok(error_json(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "请求体必须是 JSON 对象",
            ))
        }
    };
    let domain = parsed
        .get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if mhop_relay_contract::validate::validate_custom_domain(domain).is_err() {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "domain 必须是合法裸域名",
        ));
    }
    let mut tool_args = json!({ "domain": domain });
    if let Some(wn) = parsed
        .get("workerName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tool_args["workerName"] = json!(wn);
    }
    let handler = match ensure_ready(&state).await {
        Ok(h) => h,
        Err(e) => return Ok(e.into_response()),
    };
    match call_job_tool(handler, "monitor_export_handle", tool_args).await {
        Ok(value) => Ok(Json(value).into_response()),
        Err(e) => Ok(e.into_response()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_ticket_store_binds_args_blocks_replay_and_expires() {
        let store = ApprovalTicketStore::default();
        let args_a =
            json!({"kind": "cf_deploy", "payload": {"domain": "a.example.com", "port": 443}});
        let args_reordered =
            json!({"payload": {"port": 443, "domain": "a.example.com"}, "kind": "cf_deploy"});
        let (id1, _) = store.mint(RELAY_PLUGIN_ID, "job_start", &args_a);

        // 字段顺序不同不影响匹配；消费一次成功。
        assert!(store
            .consume(&id1, RELAY_PLUGIN_ID, "job_start", &args_reordered)
            .is_ok());
        // 重放失败。
        assert!(store
            .consume(&id1, RELAY_PLUGIN_ID, "job_start", &args_a)
            .is_err());
        // 伪造票据失败。
        assert!(store
            .consume("forged-token", RELAY_PLUGIN_ID, "job_start", &args_a)
            .is_err());

        // 参数篡改导致失败，且篡改尝试会烧掉票据（原参数也不能再用）。
        let (id2, _) = store.mint(RELAY_PLUGIN_ID, "job_start", &args_a);
        let tampered =
            json!({"kind": "cf_deploy", "payload": {"domain": "evil.example.com", "port": 443}});
        assert!(store
            .consume(&id2, RELAY_PLUGIN_ID, "job_start", &tampered)
            .is_err());
        assert!(
            store
                .consume(&id2, RELAY_PLUGIN_ID, "job_start", &args_a)
                .is_err(),
            "篡改失败必须烧掉票据"
        );

        // 工具绑定不匹配。
        let (id3, _) = store.mint(RELAY_PLUGIN_ID, "job_start", &args_a);
        assert!(store
            .consume(&id3, RELAY_PLUGIN_ID, "plan_execute", &args_a)
            .is_err());

        // 过期失效。
        let short_store = ApprovalTicketStore::with_ttl_ms(20);
        let (id_exp, _) = short_store.mint(RELAY_PLUGIN_ID, "job_start", &args_a);
        std::thread::sleep(std::time::Duration::from_millis(40));
        assert!(short_store
            .consume(&id_exp, RELAY_PLUGIN_ID, "job_start", &args_a)
            .is_err());

        // 内部审批不遗留票据。
        short_store.server_internal_approve(RELAY_PLUGIN_ID, "job_start", &args_a);
        assert_eq!(short_store.inner.lock().unwrap().len(), 0);
    }
}
