//! Phase D（P5.1b 转正）：审批运行时契约与 `GET/POST /api/v1/agent/approvals`。
//!
//! 策略模型（`mobihop_agent::authorization`）早已存在但没接运行时：高危/需审批的
//! 调用在真实链路上**没有地方被拦住，也没有地方被批准**。本模块把审批队列暴露给
//! 控制台，节点侧则用同一份 [`mobihop_agent::authorization::ApprovalRuntime`] 在
//! 执行工具前裁决（见 `mobihop_agent::remote`）。
//!
//! 纪律：
//! - 控制 API 只搬运**已脱敏**的身份与目标（agent id / 设备 NodeId / 资源 id），
//!   不含工具参数原文；
//! - 支持挂起等待（oneshot）的调用在批准后被立即唤醒并自动续执行返回结果，无需手动重试；
//!   不支持挂起的旧式调用仍可按「批准一次只消费一次」重试；
//! - 批准可附带时效租约（`lease_ms`），租约绑定来源设备、具体目标、动作与参数摘要，
//!   过期或撤销后必须重新审批（避免“一次批准换来永久放行”）；
//! - 决定人与决定时间写入审批记录与哈希链审计（接入审计日志时），不做匿名批准。

use async_trait::async_trait;
use mobihop_agent::authorization::{
    ApprovalRecord, ApprovalState, AuthAction, AuthorizationPolicy,
};
use mobihop_agent::trust::ApprovalLease;
use serde::{Deserialize, Serialize};

/// 审批记录的安全视图（camelCase，控制台直接渲染）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalView {
    pub id: String,
    /// `pending` / `approved` / `denied` / `expired` / `consumed`。
    pub state: String,
    /// `read` / `write` / `execute` / `admin` / `manage`。
    pub action: String,
    pub caller_agent: String,
    pub caller_device: String,
    pub target: String,
    /// 调用参数的 SHA-256 摘要；不返回参数原文。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params_digest: Option<String>,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
}

impl From<&ApprovalRecord> for ApprovalView {
    fn from(r: &ApprovalRecord) -> Self {
        Self {
            id: r.request.id.clone(),
            state: state_str(r.state).to_string(),
            action: r.request.action.as_str().to_string(),
            caller_agent: r.request.caller.agent_id.clone(),
            caller_device: r.request.caller.device.to_string(),
            target: r.request.target.resource_id.clone(),
            params_digest: r.request.params_digest.clone(),
            requested_at_ms: r.request.requested_at_ms,
            expires_at_ms: r.request.expires_at_ms,
            reason: r.request.reason.clone(),
            decided_at_ms: r.decided_at_ms,
            decided_by: r.decided_by.clone(),
        }
    }
}

/// `ApprovalState` → 控制台字符串。
pub fn state_str(state: ApprovalState) -> &'static str {
    match state {
        ApprovalState::Pending => "pending",
        ApprovalState::Approved => "approved",
        ApprovalState::Denied => "denied",
        ApprovalState::Expired => "expired",
        ApprovalState::Consumed => "consumed",
    }
}

/// Phase 2：时效租约的安全视图。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalLeaseView {
    pub id: String,
    pub caller_device: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_agent: Option<String>,
    pub target: String,
    pub action: String,
    pub granted_by: String,
    pub granted_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// 租约绑定的参数摘要（如有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params_digest: Option<String>,
}

impl From<&ApprovalLease> for ApprovalLeaseView {
    fn from(l: &ApprovalLease) -> Self {
        Self {
            id: l.id.clone(),
            caller_device: l.caller_device.clone(),
            caller_agent: l.caller_agent.clone(),
            target: l.target.clone(),
            action: l.action.clone(),
            granted_by: l.granted_by.clone(),
            granted_at_ms: l.granted_at_ms,
            expires_at_ms: l.expires_at_ms,
            reason: l.reason.clone(),
            params_digest: l.params_digest.clone(),
        }
    }
}

/// `GET /api/v1/agent/approvals/leases` 响应。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalLeaseList {
    pub leases: Vec<ApprovalLeaseView>,
    pub note: String,
}

/// `GET /api/v1/agent/approvals` 响应。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalList {
    /// 当前挂起条数（界面红点）。
    pub pending: usize,
    /// 返回的记录总数（受 `limit` 限制）。
    pub total: usize,
    pub approvals: Vec<ApprovalView>,
    /// Phase 2：当前有效时效租约。
    #[serde(default)]
    pub leases: Vec<ApprovalLeaseView>,
    /// 策略是否已启用（未配置策略文件时为 `false`，远端调用按原有白名单口径）。
    pub policy_active: bool,
    pub note: String,
}

/// 固定提示语。
pub const APPROVAL_NOTE: &str = "统一审批/租约运行时：支持挂起等待的调用在批准后自动续执行；可一次性批准或授予时效租约（上限 4 小时，绑定目标与参数摘要）；严格零信任模式下租约不生效，逐次强制审批。";

/// `POST /api/v1/agent/approvals/{id}` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalDecisionRequest {
    pub approve: bool,
    /// 决定人标识（写入审计）；缺省 `local-console`。
    #[serde(default)]
    pub by: Option<String>,
    /// Phase 2：批准时同时授予的租约时长（毫秒；`None`/0 = 一次性）。
    #[serde(default)]
    pub lease_ms: Option<u64>,
}

/// E-5：`PUT /api/v1/agent/authorization-policy` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationPolicyUpdate {
    pub policy: AuthorizationPolicy,
    /// 写操作必须显式确认。
    #[serde(default)]
    pub confirm: bool,
}

/// 审批操作错误。
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("找不到审批 {0}")]
    NotFound(String),
    #[error("审批 {0} 已不是挂起状态（可能已批准、已拒绝或已过期）")]
    Conflict(String),
    #[error("请求非法: {0}")]
    Invalid(String),
}

/// 节点侧注入的审批控制（实现放在 `mobihop-node`）。
#[async_trait]
pub trait ApprovalControl: Send + Sync {
    /// 列出最近审批（最新在前）。
    fn approvals(&self, limit: usize) -> ApprovalList;
    /// 批准 / 拒绝一条挂起审批。
    fn decide(&self, id: &str, approve: bool, by: &str) -> Result<ApprovalView, ApprovalError>;

    /// Phase 2：批准/拒绝并可同时授予时效租约（默认退回一次性 `decide`）。
    fn decide_with_lease(
        &self,
        id: &str,
        approve: bool,
        by: &str,
        lease_ms: Option<u64>,
    ) -> Result<ApprovalView, ApprovalError> {
        if approve && lease_ms.is_some_and(|ms| ms > 0) {
            return Err(ApprovalError::Invalid("当前审批后端不支持时效租约".into()));
        }
        self.decide(id, approve, by)
    }

    /// 当前是否真实启用了授权策略规则评估（区别于常驻但仅占位的 `ApprovalRuntime`）。
    fn policy_enforced(&self) -> bool {
        self.policy().is_some()
    }

    /// Phase 2：当前有效租约列表（默认不支持，返回空）。
    fn leases(&self) -> Vec<ApprovalLeaseView> {
        Vec::new()
    }

    /// Phase 2：撤销一份租约；返回是否确实移除。
    fn revoke_lease(&self, _id: &str) -> Result<bool, ApprovalError> {
        Err(ApprovalError::Invalid("当前节点不支持审批租约管理".into()))
    }

    /// 当前生效的授权策略（未启用时为 `None`）。
    fn policy(&self) -> Option<AuthorizationPolicy>;

    /// E-5：写入并**热加载**授权策略（调用方已校验 `confirm`）。
    ///
    /// 落盘失败必须返回错误且**不得**改动运行态；成功后新裁决立即按新策略执行
    /// （不必重启节点）。挂起中的审批记录保留。
    fn update_policy(
        &self,
        _policy: AuthorizationPolicy,
    ) -> Result<AuthorizationPolicy, ApprovalError> {
        Err(ApprovalError::Invalid(
            "当前节点不支持热更新授权策略".into(),
        ))
    }

    /// C-7（决策 D2）：高危 **Host 操作**的审批闸门（与插件桥同口径）。
    ///
    /// `operation` 是稳定操作名（`host.session.create` / `host.webproxy.start`），
    /// `detail` 是给用户看的理由。返回：
    /// - `Ok(())` = 放行（策略显式 Allow，或策略关闭了高危保护）；
    /// - `Err(ApprovalError::Conflict(_))` = **挂起等审批**（消息里带审批 id，
    ///   用户在「安全 → 审批」批准后**重试一次**即可）；
    /// - `Err(ApprovalError::Invalid(_))` = 策略显式拒绝。
    ///
    /// 默认放行：未注入审批运行时的节点（没有 `agent-policy.json`）保持既有行为，
    /// 不因为「没配策略」而把本机控制台锁死。
    fn authorize_gated(&self, _operation: &str, _detail: &str) -> Result<(), ApprovalError> {
        Ok(())
    }

    /// Phase 3：ACP 权限请求桥接统一审批队列。
    ///
    /// 返回 `Some(true)` 放行、`Some(false)` 拒绝/超时，`None` 表示当前节点未挂载审批运行时
    /// （调用方必须按拒绝处理，不得静默放行）。
    async fn authorize_acp_permission(
        &self,
        _session_id: &str,
        _description: &str,
        _params: &serde_json::Value,
        _timeout_ms: u64,
    ) -> Option<bool> {
        None
    }
}

/// 动作字符串（给 UI 的筛选/配色用）。
pub fn action_str(action: AuthAction) -> &'static str {
    action.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_agent::authorization::{ApprovalRequest, ApprovalStore};
    use mobihop_agent::identity::{AgentPrincipal, ResourcePrincipal};
    use mobihop_proto::NodeId;

    fn record() -> ApprovalRecord {
        let req = ApprovalRequest {
            id: "appr-1".into(),
            caller: AgentPrincipal::new("codex-home", NodeId([7; 8])),
            target: ResourcePrincipal::new("win11__shell_exec", "tool"),
            action: AuthAction::Admin,
            requested_at_ms: 1_000,
            expires_at_ms: 301_000,
            reason: Some("rule r1 requires approval".into()),
            params_digest: Some("a".repeat(64)),
        };
        let mut store = ApprovalStore::new();
        store.submit(req);
        store.get("appr-1").unwrap().clone()
    }

    #[test]
    fn view_maps_to_camel_case_and_hides_nothing_secret() {
        let v = ApprovalView::from(&record());
        assert_eq!(v.state, "pending");
        assert_eq!(v.action, "admin");
        assert_eq!(v.caller_agent, "codex-home");
        assert_eq!(v.target, "win11__shell_exec");
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["callerAgent"], "codex-home");
        assert_eq!(json["requestedAtMs"], 1_000);
        assert!(json.get("decidedBy").is_none(), "未决定不该输出 null 字段");
    }

    #[test]
    fn state_strings_cover_every_state() {
        for (state, want) in [
            (ApprovalState::Pending, "pending"),
            (ApprovalState::Approved, "approved"),
            (ApprovalState::Denied, "denied"),
            (ApprovalState::Expired, "expired"),
            (ApprovalState::Consumed, "consumed"),
        ] {
            assert_eq!(state_str(state), want);
        }
    }

    #[test]
    fn decision_request_defaults_are_safe() {
        let parsed: ApprovalDecisionRequest = serde_json::from_str(r#"{"approve":false}"#).unwrap();
        assert!(!parsed.approve);
        assert!(parsed.by.is_none());
        // 未知字段直接拒绝：避免前端误传其他开关被静默忽略。
        assert!(serde_json::from_str::<ApprovalDecisionRequest>(
            r#"{"approve":true,"force":true}"#
        )
        .is_err());
    }
}
