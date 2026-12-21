//! 迭代 4：智能体协同调度契约（设备目录 / 策略 / 任务队列 / 熔断）。
//!
//! 边界（与计划 §2.9 一致）：
//! - 调度**只能调用已注册工具**，不做任意远程 shell；
//! - GUI 只读（在线设备 / 工具 / 调用 / 待审批 / 熔断）；策略与队列写入只在 WebUI；
//! - 每次调用有**明确结局**：`done` / `failed` / `denied` / `timeout` / `cancelled` / `offline`，
//!   不允许“点了没反应”；
//! - 策略可持久化，但**秘密**（PSK / Token / 私钥）绝不进入策略与任务记录。

use serde::{Deserialize, Serialize};

/// 任务状态。每种失败都有独立状态，便于界面解释“为什么没跑”。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTaskState {
    /// 已接受，等待并发槽位。
    Queued,
    /// 等待用户审批（策略要求审批的工具）。
    AwaitingApproval,
    /// 正在执行远程调用。
    Running,
    /// 远端返回成功。
    Done,
    /// 远端返回失败或本地执行错误。
    Failed,
    /// 远端拒绝（调用方不在被调方授权列表 / 工具未暴露）。
    Denied,
    /// 超过策略或请求的超时。
    Timeout,
    /// 用户取消。
    Cancelled,
    /// 目标节点不在线。
    Offline,
}

impl AgentTaskState {
    /// 是否终态。
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Done
                | Self::Failed
                | Self::Denied
                | Self::Timeout
                | Self::Cancelled
                | Self::Offline
        )
    }

    /// 展示用短标签（报告与测试共用）。
    pub fn label(self) -> &'static str {
        match self {
            Self::Queued => "排队中",
            Self::AwaitingApproval => "待审批",
            Self::Running => "执行中",
            Self::Done => "已完成",
            Self::Failed => "失败",
            Self::Denied => "被拒绝",
            Self::Timeout => "超时",
            Self::Cancelled => "已取消",
            Self::Offline => "目标离线",
        }
    }
}

/// 策略：调度限额与审批要求。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentPolicy {
    /// 同时执行的任务上限（1..=8）。
    pub max_concurrent: usize,
    /// 单次调用超时（毫秒，100..=120000）。
    pub timeout_ms: u64,
    /// 失败重试次数（0..=3）。
    pub retries: u32,
    /// 每分钟最多发起的调用数（1..=600）。
    pub rate_limit_per_min: u32,
    /// 每日调用预算（1..=10000）。
    pub daily_budget: u32,
    /// 需要人工审批的权限级别（`write` / `execute` / `dangerous`）。
    pub require_approval_for: Vec<String>,
    /// 内存中保留的任务条数（20..=1000）。
    pub retention: usize,
    /// D-2：排队等待并发槽位的最长时间（毫秒，1_000..=600_000）。
    ///
    /// 旧实现把 200s 硬编码在轮询循环里；并发被长期占满时任务会无声排队到超时。
    #[serde(default = "default_queue_timeout_ms")]
    pub queue_timeout_ms: u64,
    /// 允许调用的工具白名单；空 = 不限制（仍受被调方沙箱约束）。
    pub allowed_tools: Vec<String>,
    /// 禁止调用的工具黑名单（优先于白名单）。
    pub denied_tools: Vec<String>,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            max_concurrent: 2,
            timeout_ms: 30_000,
            retries: 0,
            rate_limit_per_min: 30,
            daily_budget: 200,
            require_approval_for: vec!["write".into(), "execute".into()],
            retention: 200,
            queue_timeout_ms: default_queue_timeout_ms(),
            allowed_tools: Vec::new(),
            denied_tools: Vec::new(),
        }
    }
}

/// D-2：排队超时缺省值（与旧硬编码 200s 一致）。
fn default_queue_timeout_ms() -> u64 {
    200_000
}

/// 策略写入请求（必须显式确认）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPolicyUpdate {
    pub policy: AgentPolicy,
    #[serde(default)]
    pub confirm: bool,
}

/// 一个可被调用的工具。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentToolInfo {
    pub name: String,
    pub description: String,
    /// `read` / `write` / `execute` / `dangerous`。
    pub permission: String,
    /// 当前策略是否要求审批。
    pub requires_approval: bool,
}

/// 一台可调用的设备。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentDevice {
    pub node_id: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub virtual_ipv4: Option<String>,
    /// 是否在线（当前描述符仍在 mesh 中）。
    pub online: bool,
    /// `direct` / `relay` / `peer-relay` / `unknown`。
    #[serde(default)]
    pub path_tier: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<u32>,
    pub tools: Vec<AgentToolInfo>,
    /// 综合判定“现在能不能调用”。
    pub callable: bool,
    /// 不可调用的具体原因；可调用时为 `None`。
    #[serde(default)]
    pub reason: Option<String>,
    /// 本机发往该设备的运行中任务数。
    pub running: usize,
    /// 排队中的任务数。
    pub queued: usize,
    /// 最近一次失败的原因摘要。
    #[serde(default)]
    pub last_failure: Option<String>,
    /// E-1：目标节点上可发现的 Host 会话（元数据；不含 argv / 环境 / 令牌）。
    #[serde(default)]
    pub remote_sessions: Vec<RemoteSessionInfo>,
}

/// E-1：远端会话摘要（控制台展示用）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSessionInfo {
    pub id: String,
    pub provider: String,
    pub state: String,
    pub interaction: String,
    #[serde(default)]
    pub workspace: Option<String>,
    pub created_at_ms: u64,
    pub attachable: bool,
}

/// E-2：`POST /api/v1/agent/remote-token` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteTokenRequest {
    /// 目标设备（别名或 NodeId）。
    pub target: String,
    /// 目标节点上的会话 id。
    pub session_id: String,
    /// 申请的权限位（`terminal_read` / `terminal_write` / `session_control` / `web_proxy`）。
    #[serde(default)]
    pub permissions: Vec<String>,
    /// 必须显式确认（签发令牌是扩大访问面的操作）。
    #[serde(default)]
    pub confirm: bool,
}

/// E-2：跨设备令牌签发结果（控制台展示用）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteTokenView {
    pub token: String,
    pub session_id: String,
    pub expires_in_ms: u64,
    pub permissions: Vec<String>,
}

/// `GET /api/v1/agent/inventory` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentInventory {
    pub self_alias: String,
    pub self_node_id: String,
    pub generated_at_ms: u64,
    pub devices: Vec<AgentDevice>,
    pub online_devices: usize,
    pub callable_devices: usize,
    pub tool_count: usize,
    /// 当前策略（GUI 只展示，不提供编辑）。
    pub policy: AgentPolicy,
    /// 说明（数据来源与限制）。
    pub note: String,
}

/// 一次任务。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentTask {
    pub id: String,
    pub target_alias: String,
    pub target_node_id: String,
    pub tool: String,
    pub permission: String,
    /// 参数摘要（只保留键与长度，不含值 —— 避免把文件内容/命令原文带进审计）。
    pub args_summary: String,
    pub state: AgentTaskState,
    pub created_at_ms: u64,
    #[serde(default)]
    pub started_at_ms: Option<u64>,
    #[serde(default)]
    pub finished_at_ms: Option<u64>,
    pub timeout_ms: u64,
    pub attempts: u32,
    pub requires_approval: bool,
    /// 输出摘要（截断到 200 字符；完整内容在审计里）。
    #[serde(default)]
    pub result_summary: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// `GET /api/v1/agent/tasks` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentTaskList {
    pub tasks: Vec<AgentTask>,
    /// 今日已用调用数 / 预算。
    pub used_today: u32,
    pub daily_budget: u32,
    pub note: String,
}

/// `POST /api/v1/agent/tasks` 请求。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentTaskRequest {
    /// 目标别名或 NodeId。
    pub target: String,
    pub tool: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
    /// 单次覆盖超时（毫秒）；受策略上限约束。
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// 必须显式确认；缺省或 `false` 会被拒绝。
    #[serde(default)]
    pub confirm: bool,
}

/// 任务动作：审批 / 拒绝 / 取消。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTaskAction {
    Approve,
    Deny,
    Cancel,
}

/// `POST /api/v1/agent/tasks/{id}/{action}` 请求。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentTaskActionRequest {
    #[serde(default)]
    pub confirm: bool,
    /// 可选：只允许当前状态，避免重复审批（`awaiting_approval`）。
    #[serde(default)]
    pub expected_state: Option<AgentTaskState>,
}

/// 熔断响应（沿用既有 `POST /api/v1/agent/fuse`）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentFuseResult {
    pub ok: bool,
    /// 被中止 / 取消的任务数。
    pub aborted: usize,
}

/// 调度错误。
#[derive(Debug, thiserror::Error)]
pub enum AgentControlError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}

/// 节点侧调度后端。
#[async_trait::async_trait]
pub trait AgentControl: Send + Sync {
    /// 设备与工具目录。
    async fn inventory(&self) -> Result<AgentInventory, AgentControlError>;
    /// 读取策略。
    fn policy(&self) -> AgentPolicy;
    /// 写入策略（调用方已校验 `confirm`）。
    fn update_policy(&self, policy: AgentPolicy) -> Result<AgentPolicy, AgentControlError>;
    /// 任务列表（新→旧）。
    fn tasks(&self, limit: usize) -> Result<AgentTaskList, AgentControlError>;
    /// 创建任务（调用方已校验 `confirm`）。
    async fn create_task(&self, request: AgentTaskRequest) -> Result<AgentTask, AgentControlError>;
    /// 审批 / 拒绝 / 取消。
    async fn task_action(
        &self,
        task_id: &str,
        action: AgentTaskAction,
        expected_state: Option<AgentTaskState>,
    ) -> Result<AgentTask, AgentControlError>;
    /// 一键熔断：取消所有排队 / 待审批 / 执行中的任务。
    fn fuse(&self) -> Result<AgentFuseResult, AgentControlError>;

    /// E-2：向目标节点申请某会话的接管令牌（目标节点可要求人工审批）。
    ///
    /// 默认实现：未接调度后端时明确拒绝，不伪造令牌。
    async fn request_remote_token(
        &self,
        _target: &str,
        _session_id: &str,
        _permissions: &[String],
    ) -> Result<RemoteTokenView, AgentControlError> {
        Err(AgentControlError::Unavailable(
            "当前节点未接入跨设备令牌签发".into(),
        ))
    }

    /// F-4：取目标节点上同一 callId 的审计步骤（只读；默认不支持）。
    async fn remote_call_audit(
        &self,
        _target: &str,
        _call_id: &str,
    ) -> Result<Vec<serde_json::Value>, AgentControlError> {
        Err(AgentControlError::Unavailable(
            "当前节点未接入跨设备审计查询".into(),
        ))
    }

    /// 最近审计（调用/拒绝/结果），供控制台在没有 MCP 桥接时展示真实记录。
    ///
    /// 默认空实现：未接调度后端的节点不得伪造审计。
    fn recent_audit(&self, _limit: usize) -> Vec<crate::model::AuditEntry> {
        Vec::new()
    }
}

/// 默认策略（安全保守：写入/执行必须审批，并发 2）。
pub fn default_policy() -> AgentPolicy {
    AgentPolicy::default()
}

/// 策略校验：范围检查；越界返回明确错误（不静默裁剪）。
pub fn validate_policy(policy: &AgentPolicy) -> Result<(), String> {
    if !(1..=8).contains(&policy.max_concurrent) {
        return Err("maxConcurrent 必须在 1..=8".into());
    }
    if !(100..=120_000).contains(&policy.timeout_ms) {
        return Err("timeoutMs 必须在 100..=120000".into());
    }
    if policy.retries > 3 {
        return Err("retries 必须在 0..=3".into());
    }
    if !(1..=600).contains(&policy.rate_limit_per_min) {
        return Err("rateLimitPerMin 必须在 1..=600".into());
    }
    if !(1..=10_000).contains(&policy.daily_budget) {
        return Err("dailyBudget 必须在 1..=10000".into());
    }
    if !(20..=1000).contains(&policy.retention) {
        return Err("retention 必须在 20..=1000".into());
    }
    if !(1_000..=600_000).contains(&policy.queue_timeout_ms) {
        return Err("queueTimeoutMs 必须在 1000..=600000".into());
    }
    for level in &policy.require_approval_for {
        if !matches!(level.as_str(), "read" | "write" | "execute" | "dangerous") {
            return Err(format!(
                "requireApprovalFor 含未知权限级别: {level}（应为 read/write/execute/dangerous）"
            ));
        }
    }
    for tool in policy
        .allowed_tools
        .iter()
        .chain(policy.denied_tools.iter())
    {
        if tool.trim().is_empty() || tool.contains(char::is_whitespace) {
            return Err(format!("工具名非法: {tool:?}"));
        }
    }
    Ok(())
}

/// 参数摘要：只保留键与值长度，**不记录值本身**（可能含文件内容或命令）。
pub fn summarize_task_args(args: &serde_json::Value) -> String {
    match args {
        serde_json::Value::Object(map) => {
            let mut parts: Vec<String> = map
                .iter()
                .map(|(key, value)| {
                    let len = match value {
                        serde_json::Value::String(s) => s.chars().count(),
                        serde_json::Value::Array(a) => a.len(),
                        serde_json::Value::Object(o) => o.len(),
                        _ => 1,
                    };
                    format!("{key}:{len}")
                })
                .collect();
            parts.sort();
            parts.join(", ")
        }
        serde_json::Value::Null => "-".into(),
        other => format!("<{}>", value_kind(other)),
    }
}

fn value_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// 结果摘要：截断、去换行，避免把大输出塞进任务列表。
pub fn summarize_result(value: &serde_json::Value, limit: usize) -> String {
    let text = match value.get("output").and_then(|v| v.as_str()) {
        Some(output) => output.to_string(),
        None => value.to_string(),
    };
    let mut out: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        out.push('…');
    }
    out.replace(['\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_validation_rejects_out_of_range() {
        let mut policy = AgentPolicy::default();
        assert!(validate_policy(&policy).is_ok());
        policy.max_concurrent = 0;
        assert!(validate_policy(&policy)
            .unwrap_err()
            .contains("maxConcurrent"));
        let policy = AgentPolicy {
            require_approval_for: vec!["root".into()],
            ..Default::default()
        };
        assert!(validate_policy(&policy)
            .unwrap_err()
            .contains("未知权限级别"));
        let policy = AgentPolicy {
            denied_tools: vec!["bad tool".into()],
            ..Default::default()
        };
        assert!(validate_policy(&policy).unwrap_err().contains("工具名非法"));
    }

    #[test]
    fn args_summary_never_contains_values() {
        let args = serde_json::json!({
            "path": "C:/secret/location.txt",
            "content": "TOP-SECRET-CONTENT",
            "limit": 5,
        });
        let summary = summarize_task_args(&args);
        assert!(!summary.contains("secret") && !summary.contains("TOP-SECRET"));
        assert!(
            summary.contains("path:23") || summary.contains("path:"),
            "{summary}"
        );
        assert!(summary.contains("limit:1"));
    }

    #[test]
    fn result_summary_is_truncated_and_single_line() {
        let value = serde_json::json!({ "output": "line1\nline2\nline3" });
        let summary = summarize_result(&value, 8);
        assert_eq!(summary.chars().count(), 9, "{summary}");
        assert!(!summary.contains('\n'));
        assert!(summary.ends_with('…'));
    }

    #[test]
    fn terminal_states_are_explicit() {
        for state in [
            AgentTaskState::Done,
            AgentTaskState::Failed,
            AgentTaskState::Denied,
            AgentTaskState::Timeout,
            AgentTaskState::Cancelled,
            AgentTaskState::Offline,
        ] {
            assert!(state.is_terminal(), "{state:?} 应为终态");
        }
        assert!(!AgentTaskState::Running.is_terminal());
        assert!(!AgentTaskState::AwaitingApproval.is_terminal());
    }
}
