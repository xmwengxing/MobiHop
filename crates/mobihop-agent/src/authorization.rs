//! 服务级授权策略模型（P5.1b）：**`<node_alias>__<tool>` 之上的策略模型**。
//!
//! 本模块只定义**策略模型**（规则、裁决、审批流），不接线运行时（运行时接入属 P6.2）。
//! 零信任默认：无匹配规则 ⇒ Deny；高危动作（Admin/Manage）即使被 Allow 规则命中也
//! 必须经过人工审批，除非策略显式关闭该保护。

use crate::identity::{AgentPrincipal, ResourcePrincipal};
use crate::trust::ApprovalLease;
use mobihop_proto::agent::ToolPermission;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// 授权动作（比工具权限更宽，覆盖服务/资源访问）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthAction {
    Read,
    Write,
    Execute,
    Admin,
    Manage,
}

impl From<ToolPermission> for AuthAction {
    fn from(p: ToolPermission) -> Self {
        match p {
            ToolPermission::Read => AuthAction::Read,
            ToolPermission::Write => AuthAction::Write,
            ToolPermission::Execute => AuthAction::Execute,
            ToolPermission::Dangerous => AuthAction::Admin,
        }
    }
}

impl AuthAction {
    /// 是否为高危动作（默认要求人工审批）。
    pub fn is_high_risk(self) -> bool {
        matches!(self, Self::Admin | Self::Manage)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
            Self::Admin => "admin",
            Self::Manage => "manage",
        }
    }
}

/// 规则效果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    Allow,
    Deny,
}

/// 单条授权规则。
///
/// 写入侧同样接受 camelCase 别名（见 [`AuthorizationPolicy`] 的说明）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    /// 调用方 agent_id；`None` 或 `"*"` = 任意 agent。
    #[serde(alias = "callerAgent")]
    pub caller_agent: Option<String>,
    /// 调用方设备 NodeId 字符串；`None` 或 `"*"` = 任意设备。
    #[serde(alias = "callerDevice")]
    pub caller_device: Option<String>,
    /// 目标资源 id 模式：精确匹配或 `"*"` 通配。
    pub target: String,
    pub action: AuthAction,
    pub effect: Effect,
    /// 命中 Allow 时是否仍需人工审批。
    #[serde(alias = "requiresApproval")]
    pub requires_approval: bool,
    /// 规则要求调用方 Agent 必须具备的标签（全部包含，fail-closed）。
    #[serde(alias = "requiredTags")]
    pub required_tags: Vec<String>,
    /// 优先级（越大越优先）。
    pub priority: i32,
}

impl PolicyRule {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.id.is_empty() {
            return Err(PolicyError::InvalidRule("empty id".into()));
        }
        if self.target.is_empty() {
            return Err(PolicyError::InvalidRule("empty target".into()));
        }
        if self.required_tags.len() > crate::identity::MAX_PRINCIPAL_TAGS {
            return Err(PolicyError::InvalidRule("too many required tags".into()));
        }
        for t in &self.required_tags {
            if t.is_empty() || t.len() > crate::identity::MAX_TAG_LEN {
                return Err(PolicyError::InvalidRule("invalid required tag".into()));
            }
        }
        // P1-7⑤：生产调用方未接入可信标签源，required_tags 规则永远不会命中；
        // 拒绝写入而不是静默接受一条永不生效的规则。
        if !self.required_tags.is_empty() {
            return Err(PolicyError::InvalidRule(
                "requiredTags 尚未接入可信标签源，暂不支持启用（拒绝写入以免规则静默失效）".into(),
            ));
        }
        Ok(())
    }

    fn matches(&self, ctx: &AuthorizationContext) -> bool {
        // caller agent
        if let Some(ca) = &self.caller_agent {
            if ca != "*" && ca != &ctx.caller.agent_id {
                return false;
            }
        }
        // caller device
        if let Some(cd) = &self.caller_device {
            if cd != "*" && cd.as_str() != ctx.caller.device.to_string() {
                return false;
            }
        }
        // target
        if self.target != "*" && self.target != ctx.target.resource_id {
            return false;
        }
        // action
        if self.action != ctx.action {
            return false;
        }
        // required tags (all)
        if !ctx.caller.has_all_tags(&self.required_tags) {
            return false;
        }
        true
    }
}

/// 无匹配规则时的默认动作（零信任：默认 Deny）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefaultAction {
    Allow,
    Deny,
}

/// 授权策略。
///
/// 字段用 snake_case —— 它同时是磁盘上的 `agent-policy.json` 格式，改成 camelCase
/// 会破坏用户已有的策略文件。**写入侧**额外接受 camelCase 别名（`serde(alias)`），
/// 方便只看到控制 API（camelCase）的外部调用者；序列化与磁盘格式保持不变。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationPolicy {
    pub name: String,
    pub version: u64,
    #[serde(alias = "defaultAction")]
    pub default_action: DefaultAction,
    pub rules: Vec<PolicyRule>,
    #[serde(alias = "requireDualSignature")]
    pub require_dual_signature: bool,
    #[serde(alias = "allowAdminWithoutApproval")]
    pub allow_admin_without_approval: bool,
}

impl Default for AuthorizationPolicy {
    fn default() -> Self {
        Self {
            name: "default".into(),
            version: 1,
            default_action: DefaultAction::Deny,
            rules: Vec::new(),
            require_dual_signature: false,
            allow_admin_without_approval: false,
        }
    }
}

impl AuthorizationPolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.name.is_empty() {
            return Err(PolicyError::InvalidPolicy("empty name".into()));
        }
        if self.require_dual_signature {
            return Err(PolicyError::InvalidPolicy(
                "require_dual_signature 尚未实现双签验签，拒绝启用（避免产生虚假防护）".into(),
            ));
        }
        for r in &self.rules {
            r.validate()?;
        }
        Ok(())
    }

    /// 评估授权请求，返回裁决。
    pub fn evaluate(&self, ctx: &AuthorizationContext) -> AuthorizationDecision {
        self.evaluate_detailed(ctx).decision
    }

    /// 评估并**同时返回命中规则与候选数**（策略模拟器用；与 `evaluate` 同一套匹配逻辑）。
    ///
    /// 模拟器必须能回答「为什么是这个裁决」，所以这里把命中规则、比较过的规则数与
    /// 默认动作一并返回；`evaluate` 只是丢掉这些细节，行为完全一致。
    pub fn evaluate_detailed(&self, ctx: &AuthorizationContext) -> DetailedDecision {
        // 校验 principal 基本合法性；失败 ⇒ Deny（fail-closed）。
        if ctx.caller.validate().is_err() || ctx.target.validate().is_err() {
            return DetailedDecision {
                decision: AuthorizationDecision::Deny {
                    reason: "invalid principal".into(),
                },
                matched_rule: None,
                candidates: 0,
                compared_rules: self.rules.len(),
                default_action: self.default_action,
            };
        }

        // 收集匹配规则，按优先级降序；**同优先级 Deny 优先**（fail-closed，
        // 与数据面 ACL「首条命中」不同，授权策略中同级冲突必须偏向拒绝）。
        let mut candidates: Vec<&PolicyRule> =
            self.rules.iter().filter(|r| r.matches(ctx)).collect();
        sort_candidates(&mut candidates);
        let matched = candidates.first().copied().cloned();
        let candidate_count = candidates.len();

        let decision = match candidates.first() {
            None => match self.default_action {
                DefaultAction::Allow => AuthorizationDecision::Allow,
                DefaultAction::Deny => AuthorizationDecision::Deny {
                    reason: "no matching rule; default deny".into(),
                },
            },
            Some(rule) => match rule.effect {
                Effect::Deny => AuthorizationDecision::Deny {
                    reason: format!("rule {} denied", rule.id),
                },
                Effect::Allow => {
                    // 高危动作：即使规则 Allow 也需审批（除非显式关闭保护）。
                    let needs_approval = rule.requires_approval
                        || (ctx.action.is_high_risk() && !self.allow_admin_without_approval);
                    if needs_approval {
                        let request = make_approval_request(
                            ctx,
                            format!("rule {} requires approval", rule.id),
                        );
                        AuthorizationDecision::RequireApproval { request }
                    } else {
                        AuthorizationDecision::Allow
                    }
                }
            },
        };

        DetailedDecision {
            decision,
            matched_rule: matched,
            candidates: candidate_count,
            compared_rules: self.rules.len(),
            default_action: self.default_action,
        }
    }

    /// Phase 2：**gated 操作**（如远程会话创建 / Host 高危操作）的统一裁决。
    ///
    /// 与 [`Self::evaluate_detailed`] 的唯一差别：策略没有显式 Allow 时，不直接
    /// Deny，而是要求人工审批（显式 Deny 仍拒绝；`allow_admin_without_approval`
    /// 为 true 时放行）。运行时与策略模拟器共用本函数，杜绝两套口径漂移。
    pub fn evaluate_gated_detailed(
        &self,
        ctx: &AuthorizationContext,
        gated_reason: &str,
    ) -> DetailedDecision {
        if ctx.caller.validate().is_err() || ctx.target.validate().is_err() {
            return DetailedDecision {
                decision: AuthorizationDecision::Deny {
                    reason: "invalid principal".into(),
                },
                matched_rule: None,
                candidates: 0,
                compared_rules: self.rules.len(),
                default_action: self.default_action,
            };
        }
        let mut candidates: Vec<&PolicyRule> =
            self.rules.iter().filter(|r| r.matches(ctx)).collect();
        sort_candidates(&mut candidates);
        let matched = candidates.first().copied().cloned();
        let candidate_count = candidates.len();
        let decision = match candidates.first() {
            Some(rule) if rule.effect == Effect::Deny => AuthorizationDecision::Deny {
                reason: format!("rule {} denied", rule.id),
            },
            Some(rule) if rule.effect == Effect::Allow => {
                // 与 `evaluate_detailed` 完全一致：高危动作即使 Allow 规则 `requires_approval=false`
                // 也必须审批，除非策略显式开启 `allow_admin_without_approval`。
                let needs_approval = rule.requires_approval
                    || (ctx.action.is_high_risk() && !self.allow_admin_without_approval);
                if needs_approval {
                    let request =
                        make_approval_request(ctx, format!("rule {} requires approval", rule.id));
                    AuthorizationDecision::RequireApproval { request }
                } else {
                    AuthorizationDecision::Allow
                }
            }
            _ => {
                if self.allow_admin_without_approval {
                    AuthorizationDecision::Allow
                } else {
                    AuthorizationDecision::RequireApproval {
                        request: make_approval_request(ctx, gated_reason.to_string()),
                    }
                }
            }
        };
        DetailedDecision {
            decision,
            matched_rule: matched,
            candidates: candidate_count,
            compared_rules: self.rules.len(),
            default_action: self.default_action,
        }
    }
}

/// 生成安全随机审批 ID（`appr-<32 hex>`，不含 `agent_id`，避免 URL 特殊字符 404 与可猜测）。
fn new_approval_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(5 + 32);
    out.push_str("appr-");
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn make_approval_request(ctx: &AuthorizationContext, reason: String) -> Box<ApprovalRequest> {
    Box::new(ApprovalRequest {
        id: new_approval_id(),
        caller: ctx.caller.clone(),
        target: ctx.target.clone(),
        action: ctx.action,
        requested_at_ms: ctx.now_ms,
        expires_at_ms: ctx.now_ms.saturating_add(5 * 60 * 1000),
        reason: Some(reason),
        params_digest: ctx.params_digest(),
    })
}

fn action_key(action: AuthAction) -> &'static str {
    match action {
        AuthAction::Read => "read",
        AuthAction::Write => "write",
        AuthAction::Execute => "execute",
        AuthAction::Admin => "admin",
        AuthAction::Manage => "manage",
    }
}

fn effect_rank(effect: Effect) -> u8 {
    match effect {
        Effect::Deny => 0,
        Effect::Allow => 1,
    }
}

fn sort_candidates(rules: &mut Vec<&PolicyRule>) {
    rules.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| effect_rank(a.effect).cmp(&effect_rank(b.effect)))
    });
}

/// 策略模拟器用的**带解释**裁决（`evaluate_detailed` 的返回）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailedDecision {
    pub decision: AuthorizationDecision,
    /// 命中的规则（按优先级最高者）；没有规则命中时为 `None`（走默认动作）。
    pub matched_rule: Option<PolicyRule>,
    /// 匹配到的规则数（优先级排序前的候选数）。
    pub candidates: usize,
    /// 策略里的规则总数（比较过的规则数）。
    pub compared_rules: usize,
    /// 策略的默认动作（没有规则命中时生效）。
    pub default_action: DefaultAction,
}

/// 授权上下文。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationContext {
    pub caller: AgentPrincipal,
    pub target: ResourcePrincipal,
    pub action: AuthAction,
    pub now_ms: u64,
    /// 工具参数原文仅保存在内存授权上下文；外发只存规范化 SHA-256 摘要。
    #[serde(default)]
    pub params: Option<serde_json::Value>,
}

impl AuthorizationContext {
    pub fn params_digest(&self) -> Option<String> {
        self.params.as_ref().map(|params| {
            // 规范化：对象键递归排序后再序列化（serde_json 的 Map 保留插入顺序，
            // 直接 to_string 会让键序不同的同一份参数算出不同摘要，破坏挂起复用与
            // 审批绑定）。
            let canonical = canonical_json(params);
            format!("{:x}", Sha256::digest(canonical.as_bytes()))
        })
    }
}

/// 规范化 JSON 文本：对象按 key 升序递归输出，数组保序。
fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(key.clone()).to_string());
                out.push(':');
                out.push_str(&canonical_json(&map[key]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => other.to_string(),
    }
}

/// 授权裁决。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationDecision {
    Allow,
    Deny { reason: String },
    RequireApproval { request: Box<ApprovalRequest> },
}

impl AuthorizationDecision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }
    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }
    pub fn is_approval_required(&self) -> bool {
        matches!(self, Self::RequireApproval { .. })
    }
}

/// 远程审批请求（H2 交叉）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub caller: AgentPrincipal,
    pub target: ResourcePrincipal,
    pub action: AuthAction,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
    pub reason: Option<String>,
    /// 调用参数的规范化摘要；旧记录没有摘要时不做参数绑定。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params_digest: Option<String>,
}

/// 审批状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Expired,
    /// 已批准且**被消费**（一次批准只放行一次）。
    Consumed,
}

/// 审批记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub request: ApprovalRequest,
    pub state: ApprovalState,
    pub decided_at_ms: Option<u64>,
    pub decided_by: Option<String>,
}

/// 内存审批存储（模型层；持久化属后续）。
#[derive(Clone, Debug, Default)]
pub struct ApprovalStore {
    records: Vec<ApprovalRecord>,
}

/// D-1：审批记录容量上限（防止长跑节点内存无界增长）。
pub const MAX_APPROVAL_RECORDS: usize = 1024;

impl ApprovalStore {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    /// Phase 2：从持久化状态恢复审批记录。
    pub fn from_records(records: Vec<ApprovalRecord>) -> Self {
        let mut store = Self { records };
        store.enforce_capacity();
        store
    }

    /// 全部记录快照（持久化用）。
    pub fn snapshot_records(&self) -> Vec<ApprovalRecord> {
        self.records.clone()
    }

    pub fn submit(&mut self, request: ApprovalRequest) -> String {
        let id = request.id.clone();
        self.records.push(ApprovalRecord {
            request,
            state: ApprovalState::Pending,
            decided_at_ms: None,
            decided_by: None,
        });
        self.enforce_capacity();
        id
    }

    /// D-1：超过容量时淘汰**最旧的非挂起记录**（挂起记录不能丢，否则用户批不了）。
    fn enforce_capacity(&mut self) {
        if self.records.len() <= MAX_APPROVAL_RECORDS {
            return;
        }
        let mut overflow = self.records.len() - MAX_APPROVAL_RECORDS;
        self.records.retain(|record| {
            if overflow == 0 {
                return true;
            }
            if record.state == ApprovalState::Pending {
                return true;
            }
            overflow -= 1;
            false
        });
        // 极端情况（全是挂起记录）仍超限时，从最旧开始硬淘汰。
        if self.records.len() > MAX_APPROVAL_RECORDS {
            let excess = self.records.len() - MAX_APPROVAL_RECORDS;
            self.records.drain(0..excess);
        }
    }

    pub fn get(&self, id: &str) -> Option<&ApprovalRecord> {
        self.records.iter().rev().find(|r| r.request.id == id)
    }

    /// 对挂起的审批做出决定；返回是否成功（挂起且未过期）。
    pub fn decide(&mut self, id: &str, approve: bool, by: impl Into<String>, now_ms: u64) -> bool {
        if let Some(r) = self
            .records
            .iter_mut()
            .rev()
            .find(|r| r.request.id == id && r.state == ApprovalState::Pending)
        {
            // 过期检查
            if now_ms >= r.request.expires_at_ms {
                r.state = ApprovalState::Expired;
                return false;
            }
            r.state = if approve {
                ApprovalState::Approved
            } else {
                ApprovalState::Denied
            };
            r.decided_at_ms = Some(now_ms);
            r.decided_by = Some(by.into());
            true
        } else {
            false
        }
    }

    /// 将已过期的挂起审批标记为 Expired。
    pub fn expire(&mut self, now_ms: u64) {
        let _ = self.expire_collect(now_ms);
    }

    /// 标记过期并返回本次新过期记录的 id（供运行时唤醒对应等待者）。
    fn expire_collect(&mut self, now_ms: u64) -> Vec<String> {
        let mut expired = Vec::new();
        for r in &mut self.records {
            if r.state == ApprovalState::Pending && now_ms >= r.request.expires_at_ms {
                r.state = ApprovalState::Expired;
                expired.push(r.request.id.clone());
            }
        }
        expired
    }

    /// 全部记录（按提交顺序）。
    pub fn all(&self) -> Vec<ApprovalRecord> {
        self.records.clone()
    }

    /// D-1：最近 `limit` 条记录（最新在前）—— **不再全量克隆**。
    pub fn recent(&self, limit: usize) -> Vec<ApprovalRecord> {
        if limit == 0 {
            return Vec::new();
        }
        self.records.iter().rev().take(limit).cloned().collect()
    }

    /// 与本次上下文**完全一致**的挂起记录（复用 id，避免同一动作刷屏）。
    pub fn pending_matching(&self, ctx: &AuthorizationContext) -> Option<&ApprovalRecord> {
        self.records.iter().rev().find(|r| {
            r.state == ApprovalState::Pending
                && ctx.now_ms < r.request.expires_at_ms
                && same_request(&r.request, ctx)
        })
    }

    /// 消费一条**已批准且未过期**的匹配记录；成功返回 `true`。
    ///
    /// 一次性语义：批准只换来**下一次**相同调用放行，不产生长期通行证。
    pub fn consume_matching(&mut self, ctx: &AuthorizationContext) -> bool {
        if let Some(r) = self.records.iter_mut().rev().find(|r| {
            r.state == ApprovalState::Approved
                && ctx.now_ms < r.request.expires_at_ms
                && same_request(&r.request, ctx)
        }) {
            r.state = ApprovalState::Consumed;
            r.decided_at_ms = Some(ctx.now_ms);
            return true;
        }
        false
    }

    /// 把已批准记录标记为已消费（转为租约时避免租约过期后还残留一次免审）。
    pub fn mark_consumed(&mut self, id: &str, now_ms: u64) -> bool {
        if let Some(r) = self.records.iter_mut().rev().find(|r| r.request.id == id) {
            if r.state == ApprovalState::Approved {
                r.state = ApprovalState::Consumed;
                r.decided_at_ms = Some(now_ms);
                return true;
            }
        }
        false
    }

    pub fn pending(&self) -> Vec<&ApprovalRecord> {
        self.records
            .iter()
            .filter(|r| r.state == ApprovalState::Pending)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// 策略错误。
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid rule: {0}")]
    InvalidRule(String),
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
    #[error("approval not found: {0}")]
    NotFound(String),
    #[error("approval is not pending: {0}")]
    NotPending(String),
}

/// 审批记录是否与该上下文指向**同一个调用**（agent + 设备 + 资源 + 动作）。
fn same_request(request: &ApprovalRequest, ctx: &AuthorizationContext) -> bool {
    request.caller.agent_id == ctx.caller.agent_id
        && request.caller.device == ctx.caller.device
        && request.target.resource_id == ctx.target.resource_id
        && request.action == ctx.action
        && request.params_digest == ctx.params_digest()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{AgentPrincipal, ResourcePrincipal};
    use mobihop_proto::header::NodeId;

    fn dev() -> NodeId {
        NodeId([1, 2, 3, 4, 5, 6, 7, 8])
    }

    fn caller(tags: &[&str]) -> AgentPrincipal {
        AgentPrincipal::new("agent-a", dev())
            .with_tags(tags.iter().map(|s| s.to_string()).collect())
    }

    fn target() -> ResourcePrincipal {
        ResourcePrincipal::new("dev__fs_read", "tool")
    }

    fn ctx(action: AuthAction, tags: &[&str]) -> AuthorizationContext {
        AuthorizationContext {
            caller: caller(tags),
            target: target(),
            action,
            now_ms: 1000,
            params: None,
        }
    }

    #[test]
    fn default_deny_no_rules() {
        let p = AuthorizationPolicy::default();
        let d = p.evaluate(&ctx(AuthAction::Read, &[]));
        assert!(d.is_deny());
    }

    /// 写入侧接受 camelCase（外部调用者只看得到控制 API 的 camelCase 约定），
    /// 序列化与磁盘格式仍是 snake_case（不破坏已有 `agent-policy.json`）。
    #[test]
    fn policy_accepts_camel_case_on_input_and_serializes_snake_case() {
        let camel = serde_json::json!({
            "name": "accept",
            "version": 1,
            "defaultAction": "deny",
            "requireDualSignature": false,
            "allowAdminWithoutApproval": false,
            "rules": [{
                "id": "r1",
                "callerAgent": "codex-home",
                "callerDevice": "aabbccddeeff0011",
                "target": "*",
                "action": "read",
                "effect": "allow",
                "requiresApproval": true,
                "requiredTags": [],
                "priority": 3
            }]
        });
        let policy: AuthorizationPolicy = serde_json::from_value(camel).unwrap();
        assert_eq!(policy.default_action, DefaultAction::Deny);
        assert_eq!(policy.rules[0].caller_agent.as_deref(), Some("codex-home"));
        assert_eq!(
            policy.rules[0].caller_device.as_deref(),
            Some("aabbccddeeff0011")
        );
        assert!(policy.rules[0].requires_approval);
        assert_eq!(policy.rules[0].priority, 3);

        // 序列化必须仍是 snake_case（磁盘格式不变）。
        let text = serde_json::to_string(&policy).unwrap();
        assert!(text.contains("\"default_action\""), "{text}");
        assert!(text.contains("\"requires_approval\""), "{text}");
        assert!(!text.contains("defaultAction"), "{text}");
        assert!(!text.contains("requiresApproval"), "{text}");

        // snake_case 输入仍然可用（向后兼容）。
        let snake: AuthorizationPolicy = serde_json::from_str(&text).unwrap();
        assert_eq!(snake, policy);
    }

    #[test]
    fn allow_rule_matches() {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "r1".into(),
            caller_agent: Some("agent-a".into()),
            caller_device: None,
            target: "dev__fs_read".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        });
        let d = p.evaluate(&ctx(AuthAction::Read, &[]));
        assert!(d.is_allow());
    }

    #[test]
    fn deny_rule_wins_by_priority() {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "allow".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        });
        p.rules.push(PolicyRule {
            id: "deny".into(),
            caller_agent: Some("agent-a".into()),
            caller_device: None,
            target: "dev__fs_read".into(),
            action: AuthAction::Read,
            effect: Effect::Deny,
            requires_approval: false,
            required_tags: vec![],
            priority: 10,
        });
        let d = p.evaluate(&ctx(AuthAction::Read, &[]));
        assert!(d.is_deny());
    }

    #[test]
    fn tag_mismatch_skips_rule() {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "r1".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec!["admin".into()],
            priority: 0,
        });
        let d = p.evaluate(&ctx(AuthAction::Read, &[]));
        assert!(d.is_deny(), "missing tag must not allow");
    }

    #[test]
    fn tag_match_allows() {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "r1".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec!["admin".into()],
            priority: 0,
        });
        let d = p.evaluate(&ctx(AuthAction::Read, &["admin"]));
        assert!(d.is_allow());
    }

    #[test]
    fn requires_approval_yields_request() {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "r1".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Write,
            effect: Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 0,
        });
        let d = p.evaluate(&ctx(AuthAction::Write, &[]));
        match d {
            AuthorizationDecision::RequireApproval { request } => {
                assert!(request.id.starts_with("appr-"));
                assert_eq!(request.action, AuthAction::Write);
            }
            _ => panic!("expected approval"),
        }
    }

    #[test]
    fn admin_action_forces_approval() {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "r1".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Admin,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        });
        let d = p.evaluate(&ctx(AuthAction::Admin, &[]));
        assert!(
            d.is_approval_required(),
            "admin must require approval by default"
        );
    }

    #[test]
    fn admin_without_approval_opt_in() {
        let mut p = AuthorizationPolicy {
            allow_admin_without_approval: true,
            ..Default::default()
        };
        p.rules.push(PolicyRule {
            id: "r1".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Admin,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        });
        let d = p.evaluate(&ctx(AuthAction::Admin, &[]));
        assert!(d.is_allow());
    }

    #[test]
    fn invalid_principal_denies() {
        let p = AuthorizationPolicy::default();
        let mut c = ctx(AuthAction::Read, &[]);
        c.caller.agent_id = String::new();
        let d = p.evaluate(&c);
        assert!(d.is_deny());
    }

    #[test]
    fn approval_store_lifecycle() {
        let mut store = ApprovalStore::new();
        let req = ApprovalRequest {
            id: "appr-1".into(),
            caller: caller(&[]),
            target: target(),
            action: AuthAction::Write,
            requested_at_ms: 1000,
            expires_at_ms: 2000,
            reason: None,
            params_digest: None,
        };
        assert_eq!(store.submit(req), "appr-1");
        assert_eq!(store.pending().len(), 1);
        assert!(store.decide("appr-1", true, "admin", 1500));
        let r = store.get("appr-1").unwrap();
        assert_eq!(r.state, ApprovalState::Approved);
        assert_eq!(r.decided_by.as_deref(), Some("admin"));
        // 重复决定失败
        assert!(!store.decide("appr-1", false, "admin", 1600));
    }

    #[test]
    fn approval_store_expiry() {
        let mut store = ApprovalStore::new();
        let req = ApprovalRequest {
            id: "appr-2".into(),
            caller: caller(&[]),
            target: target(),
            action: AuthAction::Write,
            requested_at_ms: 1000,
            expires_at_ms: 2000,
            reason: None,
            params_digest: None,
        };
        store.submit(req);
        store.expire(2500);
        assert!(store.pending().is_empty());
        let r = store.get("appr-2").unwrap();
        assert_eq!(r.state, ApprovalState::Expired);
        // 过期后决定失败
        assert!(!store.decide("appr-2", true, "admin", 2600));
    }

    #[test]
    fn policy_validate() {
        let mut p = AuthorizationPolicy::default();
        assert!(p.validate().is_ok());
        let bad = PolicyRule {
            id: String::new(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        };
        p.rules.push(bad);
        assert!(p.validate().is_err());
    }

    #[test]
    fn from_tool_permission() {
        use mobihop_proto::agent::ToolPermission;
        assert_eq!(
            AuthAction::from(ToolPermission::Dangerous),
            AuthAction::Admin
        );
        assert_eq!(AuthAction::from(ToolPermission::Read), AuthAction::Read);
    }
}
// ---------------------------------------------------------------------------
// Phase D（P5.1b 转正）：审批运行时
// ---------------------------------------------------------------------------

/// 运行时裁决（比模型层多一个“挂起等审批”的结果）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeDecision {
    Allow,
    Deny {
        reason: String,
    },
    /// 已挂起等待人工审批；调用方应把 `approval_id` 回给用户，批准后**重试一次**。
    Pending {
        approval_id: String,
    },
}

/// 审批事件（A-7：供节点侧转成 WS `approval` 事件与事件时间线）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalEvent {
    /// 新审批请求已挂起（**只在新建时**发；复用已有挂起请求不重复推送）。
    Pending(ApprovalRequest),
    /// 审批已被批准 / 拒绝。
    Decided(ApprovalRecord),
}

/// 审批事件回调（类型擦除，避免运行时 → 控制面状态的循环依赖）。
pub type ApprovalListener = std::sync::Arc<dyn Fn(&ApprovalEvent) + Send + Sync>;

/// 审批运行时：策略 + 审批队列 + 一次性消费语义。
///
/// 与模型层的区别：
/// - `AuthorizationPolicy::evaluate` 只给「Allow / Deny / 需审批」；
/// - 运行时把「需审批」变成**可排队的请求**，并在下一次相同调用时**消费**已批准的记录
///   （批准一次只放行一次，避免“批准一次=永久放行”）。
///
/// Phase 2：审批/租约持久化结构（`<data_dir>/approvals-state.json`）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedApprovalState {
    #[serde(default)]
    records: Vec<ApprovalRecord>,
    #[serde(default)]
    leases: Vec<ApprovalLease>,
}

/// Phase 2：挂起审批等待者表 `(序列号, 结果通知器)`。
type ApprovalWaiters =
    std::sync::Mutex<HashMap<String, Vec<(u64, tokio::sync::oneshot::Sender<bool>)>>>;

/// 租约默认/上限与容量。
pub const DEFAULT_LEASE_MS: u64 = 30 * 60 * 1000;
/// 租约最长有效期上限（收紧到 4 小时，禁止 24h/8h 式准永久通行证）。
pub const MAX_LEASE_MS: u64 = 4 * 60 * 60 * 1000;
pub const MAX_APPROVAL_LEASES: usize = 256;

/// `wait_for_decision` 的取消安全 RAII 守卫：future 在 `.await` 处被 drop 时也会移除等待者。
struct WaiterRegistration<'a> {
    rt: &'a ApprovalRuntime,
    approval_id: &'a str,
    seq: u64,
}

impl Drop for WaiterRegistration<'_> {
    fn drop(&mut self) {
        self.rt.remove_waiter(self.approval_id, self.seq);
    }
}

/// Phase 2：常驻热加载的统一审批/租约运行时。
///
/// 语义与 [`ApprovalRuntime`] 完全一致；类型别名用于新代码与文档对齐。
pub type UnifiedApprovalRuntime = ApprovalRuntime;

pub struct ApprovalRuntime {
    /// E-5：策略可热替换（控制台保存后立即生效，不必重启节点）。
    policy: std::sync::RwLock<AuthorizationPolicy>,
    /// 策略是否真实启用（无 `agent-policy.json` 时为 false，远端不得按占位 default-deny 策略放行/拒绝）。
    policy_enforced: std::sync::atomic::AtomicBool,
    /// 严格零信任等模式下禁止授予持久时效租约（强制一次性批准）。
    forbid_persistent_leases: std::sync::atomic::AtomicBool,
    store: std::sync::Mutex<ApprovalStore>,
    /// 新请求的有效期（缺省 5 分钟，与模型层一致）。
    ttl_ms: u64,
    /// A-7：可选事件回调（节点侧注入）。
    listener: std::sync::OnceLock<ApprovalListener>,
    /// Phase 2：已批准操作的时效租约。
    leases: std::sync::RwLock<Vec<ApprovalLease>>,
    /// Phase 2：持久化状态文件（None = 纯内存，兼容测试）。
    state_path: std::sync::RwLock<Option<std::path::PathBuf>>,
    /// Phase 2：串行化落盘，避免并发 rename 竞态。
    persist_lock: std::sync::Mutex<()>,
    /// Phase 2：等待挂起审批结果的异步唤醒表（`approval_id` → 等待者）。
    waiters: ApprovalWaiters,
    waiter_seq: AtomicU64,
    lease_seq: AtomicU64,
}

impl std::fmt::Debug for ApprovalRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let policy = self.policy();
        f.debug_struct("ApprovalRuntime")
            .field("policy", &policy.name)
            .field("version", &policy.version)
            .field("ttl_ms", &self.ttl_ms)
            .finish_non_exhaustive()
    }
}

impl ApprovalRuntime {
    pub const DEFAULT_TTL_MS: u64 = 5 * 60 * 1000;

    pub fn new(policy: AuthorizationPolicy) -> Self {
        Self {
            policy: std::sync::RwLock::new(policy),
            policy_enforced: std::sync::atomic::AtomicBool::new(true),
            forbid_persistent_leases: std::sync::atomic::AtomicBool::new(false),
            store: std::sync::Mutex::new(ApprovalStore::new()),
            ttl_ms: Self::DEFAULT_TTL_MS,
            listener: std::sync::OnceLock::new(),
            leases: std::sync::RwLock::new(Vec::new()),
            state_path: std::sync::RwLock::new(None),
            persist_lock: std::sync::Mutex::new(()),
            waiters: std::sync::Mutex::new(HashMap::new()),
            waiter_seq: AtomicU64::new(0),
            lease_seq: AtomicU64::new(0),
        }
    }

    /// Phase 2：挂上持久化状态文件并恢复审批记录 / 租约（文件不存在则从空白开始）。
    pub fn attach_persistence(
        &self,
        path: impl Into<std::path::PathBuf>,
    ) -> Result<(), PolicyError> {
        let path = path.into();
        match std::fs::read(&path) {
            Ok(bytes) => {
                match serde_json::from_slice::<PersistedApprovalState>(&bytes) {
                    Ok(state) => {
                        let now = crate::mcp::now_millis();
                        let leases: Vec<ApprovalLease> = state
                            .leases
                            .into_iter()
                            // 过滤过期租约以及历史可能残留的跨操作 "session:*" 宽泛租约。
                            .filter(|l| l.expires_at_ms > now && l.target != "session:*")
                            .take(MAX_APPROVAL_LEASES)
                            .collect();
                        {
                            let mut store = self.store();
                            *store = ApprovalStore::from_records(state.records);
                        }
                        *self.leases.write().unwrap_or_else(|e| e.into_inner()) = leases;
                    }
                    Err(e) => {
                        // 损坏文件改名备份后以空状态继续，但仍挂载 state_path 保证后续落盘不丢。
                        tracing::warn!(
                            error = %e,
                            path = %path.display(),
                            "审批持久化状态文件损坏，备份为 .corrupt 后以空状态重建（继续持久化）"
                        );
                        let backup = path.with_extension("json.corrupt");
                        if let Err(rename_err) = std::fs::rename(&path, &backup) {
                            tracing::warn!(
                                error = %rename_err,
                                "备份损坏审批状态文件失败（覆盖式持久化仍会继续尝试）"
                            );
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(PolicyError::InvalidPolicy(format!(
                    "读取审批状态文件失败: {e}"
                )))
            }
        }
        *self.state_path.write().unwrap_or_else(|e| e.into_inner()) = Some(path);
        Ok(())
    }

    /// 便捷构造：新建运行时并挂载持久化（节点常驻启动用）。
    pub fn with_persistence(
        policy: AuthorizationPolicy,
        path: impl Into<std::path::PathBuf>,
    ) -> Result<Self, PolicyError> {
        let rt = Self::new(policy);
        rt.attach_persistence(path)?;
        Ok(rt)
    }

    fn persist(&self) {
        let path = self
            .state_path
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(path) = path else {
            return;
        };
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let state = PersistedApprovalState {
            records: self.store().snapshot_records(),
            leases: self
                .leases
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        };
        let bytes = match serde_json::to_vec_pretty(&state) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::warn!(error = %e, "序列化审批持久化状态失败");
                return;
            }
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        static PERSIST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp = path.with_extension(format!(
            "json.tmp-{}-{}",
            std::process::id(),
            PERSIST_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if let Err(e) = std::fs::write(&tmp, &bytes) {
            tracing::warn!(error = %e, path = %tmp.display(), "写入审批持久化临时文件失败");
            return;
        }
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            tracing::warn!(error = %e, path = %path.display(), "替换审批持久化文件失败");
        }
    }

    /// A-7：挂上审批事件回调（只能设置一次；重复设置保留先到者）。
    pub fn set_listener(&self, listener: ApprovalListener) {
        if self.listener.set(listener).is_err() {
            tracing::warn!("审批事件回调已设置，忽略重复注入");
        }
    }

    /// 通知观测侧（在**释放存储锁之后**调用；panic 不得影响裁决主流程）。
    fn emit(&self, event: ApprovalEvent) {
        let Some(listener) = self.listener.get() else {
            return;
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| listener(&event)));
        if result.is_err() {
            tracing::warn!("审批事件回调 panic（已忽略，不影响裁决）");
        }
    }

    /// 从 JSON 文本加载（与 `agent-policy.json` 同格式）；会先做策略校验。
    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        let policy: AuthorizationPolicy =
            serde_json::from_str(text).map_err(|e| PolicyError::InvalidPolicy(e.to_string()))?;
        policy.validate()?;
        Ok(Self::new(policy))
    }

    /// 从文件加载；文件不存在时返回 `Ok(None)`（= 未启用授权策略）。
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Option<Self>, PolicyError> {
        match std::fs::read_to_string(path.as_ref()) {
            Ok(text) => Self::from_json(&text).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(PolicyError::InvalidPolicy(format!("读取策略文件失败: {e}"))),
        }
    }

    pub fn policy(&self) -> AuthorizationPolicy {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 当前是否真实启用了 `agent-policy.json` 策略评估（单一事实源，支持首份策略热开启）。
    pub fn policy_enforced(&self) -> bool {
        self.policy_enforced.load(Ordering::Relaxed)
    }

    /// 设置策略启用开关（节点启动加载与首份策略保存时调用）。
    pub fn set_policy_enforced(&self, enabled: bool) {
        self.policy_enforced.store(enabled, Ordering::Relaxed);
    }

    /// 设置是否禁止持久时效租约（严格零信任模式强制逐次审批）。
    pub fn set_forbid_persistent_leases(&self, forbid: bool) {
        self.forbid_persistent_leases
            .store(forbid, Ordering::Relaxed);
    }

    /// 当前是否禁止持久时效租约。
    pub fn forbid_persistent_leases(&self) -> bool {
        self.forbid_persistent_leases.load(Ordering::Relaxed)
    }

    /// E-5：热替换策略（调用方负责校验与落盘；挂起中的审批记录保留）。
    pub fn replace_policy(&self, policy: AuthorizationPolicy) {
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
    }

    fn store(&self) -> std::sync::MutexGuard<'_, ApprovalStore> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn purge_expired_leases(&self, now_ms: u64) {
        let mut leases = self.leases.write().unwrap_or_else(|e| e.into_inner());
        let before = leases.len();
        leases.retain(|l| l.expires_at_ms > now_ms);
        if leases.len() != before {
            drop(leases);
            self.persist();
        }
    }

    fn expire_store_and_wake(&self, now_ms: u64) {
        let expired = {
            let mut store = self.store();
            store.expire_collect(now_ms)
        };
        for id in expired {
            self.wake_waiters(&id, false);
        }
    }

    /// 匹配到的最高优先级规则若为显式 `Deny`，返回拒绝原因（不受租约或一次性批准豁免）。
    fn matched_explicit_deny(&self, ctx: &AuthorizationContext) -> Option<String> {
        if ctx.caller.validate().is_err() || ctx.target.validate().is_err() {
            return Some("invalid principal".to_string());
        }
        if !self.policy_enforced() {
            return None;
        }
        let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
        let mut candidates: Vec<&PolicyRule> =
            policy.rules.iter().filter(|r| r.matches(ctx)).collect();
        sort_candidates(&mut candidates);
        match candidates.first() {
            Some(rule) if rule.effect == Effect::Deny => Some(format!("rule {} denied", rule.id)),
            _ => None,
        }
    }

    /// 是否存在覆盖本上下文的有效租约（非消耗性）。
    ///
    /// 严格零信任等 `forbid_persistent_leases` 模式下不消费任何租约（含切换前已签发的租约），
    /// 保证每次调用都走一次性批准或重新审批。
    pub fn lease_matches(&self, ctx: &AuthorizationContext) -> bool {
        if self.forbid_persistent_leases() {
            return false;
        }
        self.purge_expired_leases(ctx.now_ms);
        let leases = self.leases.read().unwrap_or_else(|e| e.into_inner());
        let action = action_key(ctx.action);
        let params_digest = ctx.params_digest();
        leases.iter().any(|l| {
            l.matches_digest(
                &ctx.caller.device.to_string(),
                &ctx.caller.agent_id,
                &ctx.target.resource_id,
                action,
                params_digest.as_deref(),
                ctx.now_ms,
            )
        })
    }

    /// 当前有效租约（按过期时间升序，先过期的在前）。
    pub fn leases(&self, now_ms: u64) -> Vec<ApprovalLease> {
        self.purge_expired_leases(now_ms);
        let mut out = self
            .leases
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        out.sort_by_key(|l| l.expires_at_ms);
        out
    }

    /// 直接授予一份租约（批准并选择“租约”时使用；也会被 REST 手动授予）。
    pub fn grant_lease(&self, mut lease: ApprovalLease, now_ms: u64) -> ApprovalLease {
        if lease.id.trim().is_empty() {
            let seq = self.lease_seq.fetch_add(1, Ordering::Relaxed) + 1;
            lease.id = format!("lease-{}-{}-{}", now_ms, std::process::id(), seq);
        }
        if lease.expires_at_ms <= lease.granted_at_ms {
            lease.granted_at_ms = now_ms;
            lease.expires_at_ms = now_ms.saturating_add(DEFAULT_LEASE_MS);
        }
        let max_exp = lease.granted_at_ms.saturating_add(MAX_LEASE_MS);
        if lease.expires_at_ms > max_exp {
            lease.expires_at_ms = max_exp;
        }
        {
            let mut leases = self.leases.write().unwrap_or_else(|e| e.into_inner());
            leases.retain(|l| l.expires_at_ms > now_ms && l.id != lease.id);
            leases.push(lease.clone());
            while leases.len() > MAX_APPROVAL_LEASES {
                // 淘汰最早过期的（保留刚授予的）。
                if let Some(pos) = leases
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| l.id != lease.id)
                    .min_by_key(|(_, l)| l.expires_at_ms)
                    .map(|(i, _)| i)
                {
                    leases.remove(pos);
                } else {
                    break;
                }
            }
        }
        self.persist();
        lease
    }

    /// 撤销租约（返回是否确实移除了一个）。
    pub fn revoke_lease(&self, id: &str, _now_ms: u64) -> bool {
        let removed = {
            let mut leases = self.leases.write().unwrap_or_else(|e| e.into_inner());
            let before = leases.len();
            leases.retain(|l| l.id != id);
            leases.len() != before
        };
        if removed {
            self.persist();
        }
        removed
    }

    fn remove_waiter(&self, approval_id: &str, seq: u64) {
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = waiters.get_mut(approval_id) {
            list.retain(|(s, _)| *s != seq);
            if list.is_empty() {
                waiters.remove(approval_id);
            }
        }
    }

    fn wake_waiters(&self, approval_id: &str, approved: bool) {
        let list = self
            .waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(approval_id)
            .unwrap_or_default();
        for (_, tx) in list {
            let _ = tx.send(approved);
        }
    }

    /// Phase 2：等待挂起审批被决定（`Some(true/false)`；超时/未找到返回 `None`）。
    ///
    /// 使用 `oneshot` 挂起当前异步任务，**不占用** `spawn_blocking` 线程或并发信号量。
    pub async fn wait_for_decision(
        &self,
        approval_id: &str,
        timeout: std::time::Duration,
    ) -> Option<bool> {
        let now = crate::mcp::now_millis();
        self.expire_store_and_wake(now);
        {
            let store = self.store();
            match store.get(approval_id).map(|r| r.state) {
                Some(ApprovalState::Approved) => return Some(true),
                Some(ApprovalState::Denied) | Some(ApprovalState::Expired) => return Some(false),
                Some(ApprovalState::Pending) => {}
                _ => return None,
            }
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let seq = self.waiter_seq.fetch_add(1, Ordering::Relaxed) + 1;
        self.waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(approval_id.to_string())
            .or_default()
            .push((seq, tx));
        // RAII 守卫：后续任意提前 return 或 future 在 `.await` 处被取消 drop 都会注销等待者。
        let _registration = WaiterRegistration {
            rt: self,
            approval_id,
            seq,
        };
        // 注册等待者后复查，避免与 decide 之间的竞态丢失唤醒。
        {
            let store = self.store();
            match store.get(approval_id).map(|r| r.state) {
                Some(ApprovalState::Approved) => return Some(true),
                Some(ApprovalState::Denied) | Some(ApprovalState::Expired) => return Some(false),
                _ => {}
            }
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(v)) => Some(v),
            Ok(Err(_)) => None,
            Err(_) => None,
        }
    }

    /// 运行时裁决：
    /// 1. 显式 Deny 规则优先于一切（含租约与一次性批准）；
    /// 2. 再看是否有覆盖本次调用的**有效租约**（非消耗性）；
    /// 3. 再消费**已批准且未过期**的匹配记录（一次性）；
    /// 4. 否则按策略评估；需审批时复用相同的挂起请求，避免刷屏。
    pub fn authorize(&self, ctx: &AuthorizationContext) -> RuntimeDecision {
        if let Some(reason) = self.matched_explicit_deny(ctx) {
            return RuntimeDecision::Deny { reason };
        }
        if self.lease_matches(ctx) {
            return RuntimeDecision::Allow;
        }
        {
            self.expire_store_and_wake(ctx.now_ms);
            let mut store = self.store();
            if store.consume_matching(ctx) {
                drop(store);
                self.persist();
                return RuntimeDecision::Allow;
            }
        }
        let mut created: Option<ApprovalRequest> = None;
        let evaluated = self
            .policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .evaluate(ctx);
        let decision = match evaluated {
            AuthorizationDecision::Allow => RuntimeDecision::Allow,
            AuthorizationDecision::Deny { reason } => RuntimeDecision::Deny { reason },
            AuthorizationDecision::RequireApproval { request } => {
                let mut store = self.store();
                if let Some(existing) = store.pending_matching(ctx) {
                    // 复用已有挂起请求：不重复推送事件（避免刷屏）。
                    return RuntimeDecision::Pending {
                        approval_id: existing.request.id.clone(),
                    };
                }
                let mut request = *request;
                request.id = new_approval_id();
                while store.get(&request.id).is_some() {
                    request.id = new_approval_id();
                }
                request.expires_at_ms = ctx.now_ms.saturating_add(self.ttl_ms);
                let id = store.submit(request.clone());
                created = Some(request);
                RuntimeDecision::Pending { approval_id: id }
            }
        };
        if let Some(request) = created {
            self.persist();
            self.emit(ApprovalEvent::Pending(request));
        }
        decision
    }

    /// 插件 Host 高危操作：策略未显式 Allow 也要人工审批（而不是直接拒绝）。
    ///
    /// 与 [`Self::authorize`] 共用同一个审批存储 / 队列 / 租约 / 统一裁决函数：
    /// 显式 Deny 仍拒绝；同优先级 Deny 优先；只有 `allow_admin_without_approval`
    /// 为 true（用户明确关闭保护）才直接放行。
    pub fn authorize_gated_operation(
        &self,
        ctx: &AuthorizationContext,
        reason: &str,
    ) -> RuntimeDecision {
        if let Some(reason) = self.matched_explicit_deny(ctx) {
            return RuntimeDecision::Deny { reason };
        }
        if self.lease_matches(ctx) {
            return RuntimeDecision::Allow;
        }
        {
            self.expire_store_and_wake(ctx.now_ms);
            let mut store = self.store();
            if store.consume_matching(ctx) {
                drop(store);
                self.persist();
                return RuntimeDecision::Allow;
            }
        }
        let policy = self.policy();
        let detailed = policy.evaluate_gated_detailed(ctx, reason);
        let request_template = match detailed.decision {
            AuthorizationDecision::Allow => return RuntimeDecision::Allow,
            AuthorizationDecision::Deny { reason } => {
                return RuntimeDecision::Deny { reason };
            }
            AuthorizationDecision::RequireApproval { request } => *request,
        };
        let (approval_id, created) = {
            let mut store = self.store();
            if let Some(existing) = store.pending_matching(ctx) {
                return RuntimeDecision::Pending {
                    approval_id: existing.request.id.clone(),
                };
            }
            let mut request = request_template;
            let mut id = new_approval_id();
            while store.get(&id).is_some() {
                id = new_approval_id();
            }
            request.id = id.clone();
            request.expires_at_ms = ctx.now_ms.saturating_add(self.ttl_ms);
            request.reason = Some(reason.to_string());
            let id = store.submit(request.clone());
            (id, request)
        };
        self.persist();
        self.emit(ApprovalEvent::Pending(created));
        RuntimeDecision::Pending { approval_id }
    }

    /// Phase 2：信任模式要求的人工审批（例如团队模式首次建会话、严格模式逐次审批）。
    ///
    /// 即使策略里有显式 Allow 规则，也必须经过人工审批；但显式 Deny 仍然拒绝，
    /// 已授予的有效租约与已批准的一次性记录照常放行，`allow_admin_without_approval`
    /// 不能绕过信任模式（安全边界不降级）。
    /// Phase 2：信任模式触发的统一挂起/审批/租约裁决。
    ///
    /// `enforce_policy` 仅在节点实际启用了 `agent-policy.json` 时为 `true`：未配置策略的节点
    /// 使用默认拒绝策略占位，但信任模式（团队受控/严格零信任）应能正常挂起审批，不能被占位策略
    /// 直接拒绝；显式配置了策略（含损坏失败关闭）时仍先按策略评估。
    pub fn authorize_trust_approval(
        &self,
        ctx: &AuthorizationContext,
        reason: &str,
        enforce_policy: bool,
    ) -> RuntimeDecision {
        if let Some(reason) = self.matched_explicit_deny(ctx) {
            return RuntimeDecision::Deny { reason };
        }
        if self.lease_matches(ctx) {
            return RuntimeDecision::Allow;
        }
        {
            self.expire_store_and_wake(ctx.now_ms);
            let mut store = self.store();
            if store.consume_matching(ctx) {
                drop(store);
                self.persist();
                return RuntimeDecision::Allow;
            }
        }
        if enforce_policy {
            let policy = self.policy();
            let detailed = policy.evaluate_detailed(ctx);
            if let AuthorizationDecision::Deny { reason } = detailed.decision {
                return RuntimeDecision::Deny { reason };
            }
        }
        let (approval_id, created) = {
            let mut store = self.store();
            if let Some(existing) = store.pending_matching(ctx) {
                return RuntimeDecision::Pending {
                    approval_id: existing.request.id.clone(),
                };
            }
            let mut id = new_approval_id();
            while store.get(&id).is_some() {
                id = new_approval_id();
            }
            let request = ApprovalRequest {
                id: id.clone(),
                caller: ctx.caller.clone(),
                target: ctx.target.clone(),
                action: ctx.action,
                requested_at_ms: ctx.now_ms,
                expires_at_ms: ctx.now_ms.saturating_add(self.ttl_ms),
                reason: Some(reason.to_string()),
                params_digest: ctx.params_digest(),
            };
            let id = store.submit(request.clone());
            (id, request)
        };
        self.persist();
        self.emit(ApprovalEvent::Pending(created));
        RuntimeDecision::Pending { approval_id }
    }

    /// 批准 / 拒绝一条挂起审批（一次性；不授予租约）。
    pub fn decide(
        &self,
        id: &str,
        approve: bool,
        by: impl Into<String>,
        now_ms: u64,
    ) -> Result<ApprovalRecord, PolicyError> {
        self.decide_with_lease(id, approve, by, None, now_ms)
    }

    /// Phase 2：批准/拒绝挂起审批；批准时可同时授予 `lease_ms` 时效租约
    /// （`None` 或 `0` = 一次性，与旧行为一致）。
    pub fn decide_with_lease(
        &self,
        id: &str,
        approve: bool,
        by: impl Into<String>,
        lease_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<ApprovalRecord, PolicyError> {
        let by = by.into();
        // 严格零信任等禁止持久租约的模式下，强制降级为一次性批准。
        let lease_ms = if self.forbid_persistent_leases() {
            None
        } else {
            lease_ms.filter(|ms| *ms > 0)
        };
        let expired_ids;
        let mut record = {
            let mut store = self.store();
            expired_ids = store.expire_collect(now_ms);
            if store.get(id).is_none() {
                return Err(PolicyError::NotFound(format!("找不到审批 {id}")));
            }
            if !store.decide(id, approve, &by, now_ms) {
                return Err(PolicyError::NotPending(id.to_string()));
            }
            // 批准并授予租约时，把一次性批准标记为已消费：租约本身才是通行证，
            // 租约过期/撤销后必须重新审批，不能多出一次「免费放行」。
            if approve && lease_ms.is_some() {
                store.mark_consumed(id, now_ms);
            }
            store
                .get(id)
                .cloned()
                .ok_or_else(|| PolicyError::NotFound(format!("找不到审批 {id}")))?
        };
        for expired_id in expired_ids {
            self.wake_waiters(&expired_id, false);
        }
        if approve {
            // 对外事件与 REST 返回保持 Approved 终态（内部一次性记录是否标 Consumed 不影响租约语义），
            // 避免 WS 把刚批准的请求误推成 pending、事件日志误记为「已拒绝」。
            record.state = ApprovalState::Approved;
            if let Some(ms) = lease_ms {
                let req = &record.request;
                // 租约绑定精确目标资源；对非会话创建/ Web 打开的调用同时绑定参数摘要，
                // 防止 tokens/request 租约被拿去申请更高 permissions、或写文件租约跨路径复用。
                let params_digest = match req.target.resource_id.as_str() {
                    "host.session.create" | "host.webproxy.open" => None,
                    _ => req.params_digest.clone(),
                };
                let lease = ApprovalLease {
                    id: String::new(),
                    caller_device: req.caller.device.to_string(),
                    caller_agent: Some(req.caller.agent_id.clone()),
                    target: req.target.resource_id.clone(),
                    action: action_key(req.action).to_string(),
                    granted_by: by.clone(),
                    granted_at_ms: now_ms,
                    expires_at_ms: now_ms.saturating_add(ms.min(MAX_LEASE_MS)),
                    reason: req.reason.clone(),
                    params_digest,
                };
                let lease = self.grant_lease(lease, now_ms);
                tracing::info!(
                    approval = %id,
                    lease = %lease.id,
                    expires_at_ms = lease.expires_at_ms,
                    "审批已批准并授予时效租约"
                );
            }
            self.persist();
            self.wake_waiters(id, true);
            self.emit(ApprovalEvent::Decided(record.clone()));
        } else {
            self.persist();
            self.wake_waiters(id, false);
            self.emit(ApprovalEvent::Decided(record.clone()));
        }
        Ok(record)
    }

    /// 最近审批记录（最新在前）。
    pub fn records(&self, limit: usize) -> Vec<ApprovalRecord> {
        // D-1：只取最近 N 条（原来 `all()` 全量克隆后再截断，O(n) 内存）。
        self.store().recent(limit)
    }

    pub fn pending_count(&self) -> usize {
        self.store().pending().len()
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;
    use crate::identity::{AgentPrincipal, ResourcePrincipal};
    use mobihop_proto::header::NodeId;

    fn ctx(action: AuthAction) -> AuthorizationContext {
        AuthorizationContext {
            caller: AgentPrincipal::new("agent-a", NodeId([3; 8])),
            target: ResourcePrincipal::new("win11__shell_exec", "tool"),
            action,
            now_ms: 1_000,
            params: None,
        }
    }

    fn runtime_with_rule(action: AuthAction, requires_approval: bool) -> ApprovalRuntime {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "r1".into(),
            caller_agent: Some("agent-a".into()),
            caller_device: None,
            target: "win11__shell_exec".into(),
            action,
            effect: Effect::Allow,
            requires_approval,
            required_tags: vec![],
            priority: 0,
        });
        ApprovalRuntime::new(p)
    }

    #[test]
    fn admin_action_is_queued_not_executed() {
        let rt = runtime_with_rule(AuthAction::Admin, false);
        match rt.authorize(&ctx(AuthAction::Admin)) {
            RuntimeDecision::Pending { approval_id } => {
                assert!(approval_id.starts_with("appr-"));
            }
            other => panic!("高危动作必须挂起审批，实际 {other:?}"),
        }
        assert_eq!(rt.pending_count(), 1);
        // 同一动作重复调用复用同一条挂起请求（不刷屏）。
        match rt.authorize(&ctx(AuthAction::Admin)) {
            RuntimeDecision::Pending { approval_id } => {
                assert_eq!(approval_id, rt.records(10)[0].request.id);
            }
            other => panic!("应复用挂起请求，实际 {other:?}"),
        }
        assert_eq!(rt.pending_count(), 1);
    }

    /// C-2：插件 Host 操作即使策略里没有 Allow 规则也必须入队审批（不能直接拒绝，
    /// 也不能直接放行）；显式 Deny 仍优先。
    #[test]
    fn gated_operation_queues_without_allow_rule_and_honors_deny() {
        let rt = ApprovalRuntime::new(AuthorizationPolicy::default());
        let RuntimeDecision::Pending { approval_id } =
            rt.authorize_gated_operation(&ctx(AuthAction::Admin), "plugin host op")
        else {
            panic!("无 Allow 规则的插件操作应挂起审批");
        };
        rt.decide(&approval_id, true, "tester", 1_100).unwrap();
        assert_eq!(
            rt.authorize_gated_operation(&ctx(AuthAction::Admin), "plugin host op"),
            RuntimeDecision::Allow
        );
        assert!(matches!(
            rt.authorize_gated_operation(&ctx(AuthAction::Admin), "plugin host op"),
            RuntimeDecision::Pending { .. }
        ));

        let mut deny_policy = AuthorizationPolicy::default();
        deny_policy.rules.push(PolicyRule {
            id: "deny-host".into(),
            caller_agent: None,
            caller_device: None,
            target: "win11__shell_exec".into(),
            action: AuthAction::Admin,
            effect: Effect::Deny,
            requires_approval: false,
            required_tags: vec![],
            priority: 10,
        });
        let denied = ApprovalRuntime::new(deny_policy);
        assert!(matches!(
            denied.authorize_gated_operation(&ctx(AuthAction::Admin), "plugin host op"),
            RuntimeDecision::Deny { .. }
        ));
    }

    #[test]
    fn gated_operation_honors_explicit_allow_rule() {
        // 非高危动作（Read）显式 Allow 且 requires_approval=false ⇒ 直接放行。
        let mut policy = AuthorizationPolicy::default();
        policy.rules.push(PolicyRule {
            id: "allow-host".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 10,
        });
        let rt = ApprovalRuntime::new(policy);
        assert_eq!(
            rt.authorize_gated_operation(&ctx(AuthAction::Read), "read op"),
            RuntimeDecision::Allow
        );
    }

    #[test]
    fn gated_admin_allow_cannot_bypass_admin_approval_protection() {
        let mut policy = AuthorizationPolicy::default();
        policy.rules.push(PolicyRule {
            id: "allow-admin".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Admin,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 10,
        });
        let ctx = ctx(AuthAction::Admin);
        assert!(policy
            .evaluate_detailed(&ctx)
            .decision
            .is_approval_required());
        assert!(policy
            .evaluate_gated_detailed(&ctx, "gated")
            .decision
            .is_approval_required());

        let rt = ApprovalRuntime::new(policy.clone());
        assert!(matches!(
            rt.authorize_gated_operation(&ctx, "gated"),
            RuntimeDecision::Pending { .. }
        ));

        policy.allow_admin_without_approval = true;
        assert!(policy
            .evaluate_gated_detailed(&ctx, "gated")
            .decision
            .is_allow());
    }

    #[test]
    fn approval_is_bound_to_exact_arguments() {
        let rt = runtime_with_rule(AuthAction::Admin, true);
        let mut first = ctx(AuthAction::Admin);
        first.params = Some(serde_json::json!({"path": "/allowed/a.txt"}));
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&first) else {
            panic!("应等待审批");
        };
        rt.decide(&approval_id, true, "tester", 1_100).unwrap();
        let mut changed = first.clone();
        changed.now_ms = 1_200;
        changed.params = Some(serde_json::json!({"path": "/allowed/b.txt"}));
        assert!(matches!(
            rt.authorize(&changed),
            RuntimeDecision::Pending { .. }
        ));
        assert_ne!(
            rt.records(10)
                .iter()
                .find(|r| r.request.id == approval_id)
                .unwrap()
                .state,
            ApprovalState::Consumed
        );
        first.now_ms = 1_300;
        assert!(matches!(rt.authorize(&first), RuntimeDecision::Allow));
        assert!(matches!(
            rt.authorize(&first),
            RuntimeDecision::Pending { .. }
        ));
    }

    #[test]
    fn approval_is_single_use() {
        let rt = runtime_with_rule(AuthAction::Admin, false);
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&ctx(AuthAction::Admin)) else {
            panic!("应挂起");
        };
        let rec = rt.decide(&approval_id, true, "admin", 2_000).unwrap();
        assert_eq!(rec.state, ApprovalState::Approved);
        assert_eq!(
            rt.authorize(&ctx(AuthAction::Admin)),
            RuntimeDecision::Allow
        );
        // 第二次：批准已被消费 ⇒ 重新挂起（不会永久放行）。
        assert!(matches!(
            rt.authorize(&ctx(AuthAction::Admin)),
            RuntimeDecision::Pending { .. }
        ));
        // 被消费的旧记录仍在队列里（可审计），新挂起的是最新一条。
        assert!(rt
            .records(10)
            .iter()
            .any(|r| r.state == ApprovalState::Consumed));
    }

    #[test]
    fn denied_or_expired_approval_does_not_allow() {
        let rt = runtime_with_rule(AuthAction::Admin, false);
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&ctx(AuthAction::Admin)) else {
            panic!("应挂起");
        };
        rt.decide(&approval_id, false, "admin", 2_000).unwrap();
        assert!(matches!(
            rt.authorize(&ctx(AuthAction::Admin)),
            RuntimeDecision::Pending { .. } | RuntimeDecision::Deny { .. }
        ));

        let RuntimeDecision::Pending { approval_id } = rt.authorize(&ctx(AuthAction::Admin)) else {
            panic!("应再次挂起");
        };
        // 过期后批准失败。
        assert!(matches!(
            rt.decide(&approval_id, true, "admin", 10_000_000),
            Err(PolicyError::NotPending(_))
        ));
    }

    #[test]
    fn low_risk_allow_still_passes_without_approval() {
        let rt = runtime_with_rule(AuthAction::Read, false);
        assert_eq!(rt.authorize(&ctx(AuthAction::Read)), RuntimeDecision::Allow);
    }

    #[test]
    fn default_policy_denies_unknown_calls() {
        let rt = ApprovalRuntime::new(AuthorizationPolicy::default());
        assert!(matches!(
            rt.authorize(&ctx(AuthAction::Read)),
            RuntimeDecision::Deny { .. }
        ));
    }

    #[test]
    fn unknown_approval_id_is_reported() {
        let rt = ApprovalRuntime::new(AuthorizationPolicy::default());
        assert!(matches!(
            rt.decide("appr-nope", true, "admin", 1),
            Err(PolicyError::NotFound(_))
        ));
    }

    #[test]
    fn loads_policy_from_json_and_rejects_bad_rules() {
        let good = r#"{"name":"lab","version":3,"default_action":"deny","rules":[],
            "require_dual_signature":false,"allow_admin_without_approval":false}"#;
        let rt = ApprovalRuntime::from_json(good).unwrap();
        assert_eq!(rt.policy().name, "lab");
        assert_eq!(rt.policy().version, 3);

        let bad = r#"{"name":"","version":1,"default_action":"deny","rules":[],
            "require_dual_signature":false,"allow_admin_without_approval":false}"#;
        assert!(ApprovalRuntime::from_json(bad).is_err());

        let dir = tempfile::tempdir().unwrap();
        // 文件不存在 ⇒ 未启用（None），不是错误。
        assert!(ApprovalRuntime::load(dir.path().join("missing.json"))
            .unwrap()
            .is_none());
    }

    /// A-7：挂起只在**新建**时推送一次（复用挂起请求不刷屏），决定推送一次。
    #[test]
    fn listener_sees_pending_once_and_the_decision() {
        let rt = runtime_with_rule(AuthAction::Admin, false);
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let sink = events.clone();
        rt.set_listener(std::sync::Arc::new(move |event: &ApprovalEvent| {
            sink.lock().unwrap().push(match event {
                ApprovalEvent::Pending(_) => "pending",
                ApprovalEvent::Decided(_) => "decided",
            })
        }));
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&ctx(AuthAction::Admin)) else {
            panic!("高危动作必须挂起");
        };
        // 同一动作再次调用：复用挂起请求，不得重复推送。
        assert!(matches!(
            rt.authorize(&ctx(AuthAction::Admin)),
            RuntimeDecision::Pending { .. }
        ));
        rt.decide(&approval_id, true, "admin", 2_000).unwrap();
        assert_eq!(*events.lock().unwrap(), vec!["pending", "decided"]);
    }

    /// E-5：策略可热替换（控制台保存后立即生效，不必重启节点）。
    #[test]
    fn policy_can_be_hot_swapped() {
        let rt = runtime_with_rule(AuthAction::Read, false);
        assert_eq!(rt.authorize(&ctx(AuthAction::Read)), RuntimeDecision::Allow);
        // 换成默认拒绝策略：同一调用立即变成拒绝（不必重启）。
        rt.replace_policy(AuthorizationPolicy::default());
        assert!(matches!(
            rt.authorize(&ctx(AuthAction::Read)),
            RuntimeDecision::Deny { .. }
        ));
        // 挂起中的审批记录不受策略替换影响（它们绑定具体请求）。
        let mut allow_admin = AuthorizationPolicy::default();
        allow_admin.rules.push(PolicyRule {
            id: "r-admin".into(),
            caller_agent: Some("agent-a".into()),
            caller_device: None,
            target: "win11__shell_exec".into(),
            action: AuthAction::Admin,
            effect: Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 0,
        });
        rt.replace_policy(allow_admin);
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&ctx(AuthAction::Admin)) else {
            panic!("应挂起");
        };
        rt.decide(&approval_id, true, "admin", 2_000).unwrap();
        assert_eq!(
            rt.authorize(&ctx(AuthAction::Admin)),
            RuntimeDecision::Allow
        );
    }

    /// D-1：审批存储有容量上限，超限时淘汰最旧的**非挂起**记录。
    #[test]
    fn approval_store_is_bounded_and_keeps_pending() {
        let mut store = ApprovalStore::new();
        let make = |i: usize| ApprovalRequest {
            id: format!("appr-{i}"),
            caller: AgentPrincipal::new("agent-a", NodeId([3; 8])),
            target: ResourcePrincipal::new("win11__shell_exec", "tool"),
            action: AuthAction::Admin,
            requested_at_ms: 1_000 + i as u64,
            expires_at_ms: 1_000_000 + i as u64,
            reason: None,
            params_digest: None,
        };
        for i in 0..MAX_APPROVAL_RECORDS + 50 {
            store.submit(make(i));
        }
        assert!(
            store.len() <= MAX_APPROVAL_RECORDS,
            "记录数必须受限: {}",
            store.len()
        );
        // 最新一条仍在（最近 N 条视图取得到）。
        let recent = store.recent(5);
        assert_eq!(recent.len(), 5);
        assert_eq!(
            recent[0].request.id,
            format!("appr-{}", MAX_APPROVAL_RECORDS + 49)
        );
    }

    #[test]
    fn params_digest_is_canonical_across_key_order() {
        let make = |params: serde_json::Value| AuthorizationContext {
            caller: AgentPrincipal::new("agent-a", NodeId([3; 8])),
            target: ResourcePrincipal::new("win11__shell_exec", "tool"),
            action: AuthAction::Read,
            now_ms: 1_000,
            params: Some(params),
        };
        let a = make(serde_json::json!({
            "b": 1,
            "a": { "y": 2, "x": [1, { "q": 1, "p": 2 }] }
        }));
        let b = make(serde_json::json!({
            "a": { "x": [1, { "p": 2, "q": 1 }], "y": 2 },
            "b": 1
        }));
        let c = make(serde_json::json!({
            "b": 2,
            "a": { "y": 2, "x": [1, { "q": 1, "p": 2 }] }
        }));
        assert_eq!(a.params_digest(), b.params_digest(), "键序不同不得改变摘要");
        assert_ne!(a.params_digest(), c.params_digest());
        // 数组顺序是语义的一部分，不能排序。
        let d = make(serde_json::json!([1, 2]));
        let e = make(serde_json::json!([2, 1]));
        assert_ne!(d.params_digest(), e.params_digest());
    }

    #[test]
    fn recent_zero_is_empty_and_gated_ids_do_not_collide_in_same_ms() {
        let store = ApprovalStore::new();
        assert!(store.recent(0).is_empty());

        let rt = ApprovalRuntime::new(AuthorizationPolicy::default());
        let ctx_one = ctx(AuthAction::Admin);
        let mut ctx_two = ctx(AuthAction::Admin);
        ctx_two.target = ResourcePrincipal::new("win11__fs_write", "tool");
        let id_one = match rt.authorize_gated_operation(&ctx_one, "r1") {
            RuntimeDecision::Pending { approval_id } => approval_id,
            other => panic!("应挂起，实际 {other:?}"),
        };
        let id_two = match rt.authorize_gated_operation(&ctx_two, "r2") {
            RuntimeDecision::Pending { approval_id } => approval_id,
            other => panic!("应挂起，实际 {other:?}"),
        };
        assert_ne!(id_one, id_two, "同一毫秒不同目标的挂起审批不能撞 id");
        assert_eq!(rt.pending_count(), 2);
    }

    /// Phase 2：批准后可授予时效租约，租约期内免重审；过期或撤销后重新挂起。
    #[test]
    fn approval_lease_allows_within_window_and_stops_after_expiry_or_revoke() {
        let rt = runtime_with_rule(AuthAction::Admin, false);
        let id = match rt.authorize(&ctx(AuthAction::Admin)) {
            RuntimeDecision::Pending { approval_id } => approval_id,
            other => panic!("应挂起，实际 {other:?}"),
        };
        rt.decide_with_lease(&id, true, "ops", Some(60_000), 2_000)
            .unwrap();
        assert_eq!(rt.leases(2_001).len(), 1);
        let mut c = ctx(AuthAction::Admin);
        c.now_ms = 3_000;
        assert_eq!(rt.authorize(&c), RuntimeDecision::Allow, "租约期内应免重审");
        // 过期后租约不再命中，重新挂起审批。
        c.now_ms = 62_001;
        assert!(
            matches!(rt.authorize(&c), RuntimeDecision::Pending { .. }),
            "租约过期后必须重新挂起"
        );
        assert!(rt.leases(62_001).is_empty());

        // 重新批准租约后显式撤销，同样回到挂起。
        let pending = match rt.authorize(&c) {
            RuntimeDecision::Pending { approval_id } => approval_id,
            other => panic!("应挂起，实际 {other:?}"),
        };
        rt.decide_with_lease(&pending, true, "ops", Some(60_000), 70_000)
            .unwrap();
        let leases = rt.leases(70_001);
        assert_eq!(leases.len(), 1);
        assert!(rt.revoke_lease(&leases[0].id, 70_002));
        c.now_ms = 70_003;
        assert!(
            matches!(rt.authorize(&c), RuntimeDecision::Pending { .. }),
            "撤销租约后必须重新挂起"
        );
    }

    #[test]
    fn approval_ids_are_random_hex_and_url_safe_with_special_agent_id() {
        let mut rt_policy = AuthorizationPolicy::default();
        rt_policy.rules.push(PolicyRule {
            id: "require-admin".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Admin,
            effect: Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 0,
        });
        let rt = ApprovalRuntime::new(rt_policy);
        let mut c = ctx(AuthAction::Admin);
        c.caller.agent_id = "team/coder?x=1#frag".into();
        let mut seen = std::collections::HashSet::new();
        for i in 0..32 {
            let mut ci = c.clone();
            ci.params = Some(serde_json::json!({ "i": i }));
            let RuntimeDecision::Pending { approval_id } = rt.authorize(&ci) else {
                panic!("应挂起");
            };
            assert!(approval_id.starts_with("appr-"), "{approval_id}");
            let hex = &approval_id["appr-".len()..];
            assert_eq!(hex.len(), 32, "{approval_id}");
            assert!(hex
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
            assert!(seen.insert(approval_id), "审批 ID 不应重复");
        }
    }

    #[test]
    fn lease_binds_target_and_params_and_explicit_deny_overrides_lease() {
        let mut p = AuthorizationPolicy::default();
        p.rules.push(PolicyRule {
            id: "allow-write".into(),
            caller_agent: None,
            caller_device: None,
            target: "win11__fs_write".into(),
            action: AuthAction::Write,
            effect: Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 1,
        });
        let rt = ApprovalRuntime::new(p);
        let mut c = ctx(AuthAction::Write);
        c.target = ResourcePrincipal::new("win11__fs_write", "tool");
        c.params = Some(serde_json::json!({ "path": "/allowed/a.txt" }));
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&c) else {
            panic!("应挂起");
        };
        let decided = rt
            .decide_with_lease(&approval_id, true, "ops", Some(60_000), 2_000)
            .unwrap();
        assert_eq!(
            decided.state,
            ApprovalState::Approved,
            "REST/事件快照应为 Approved"
        );
        let leases = rt.leases(2_001);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].target, "win11__fs_write", "不得打包成 session:*");
        assert_eq!(leases[0].params_digest, c.params_digest());

        c.now_ms = 3_000;
        assert_eq!(rt.authorize(&c), RuntimeDecision::Allow, "同参数命中租约");
        let mut other_params = c.clone();
        other_params.params = Some(serde_json::json!({ "path": "/allowed/b.txt" }));
        assert!(
            matches!(rt.authorize(&other_params), RuntimeDecision::Pending { .. }),
            "不同路径参数不得复用同一租约"
        );

        // 事后新增显式 Deny 规则：必须立即压过已有租约。
        let mut deny_p = rt.policy();
        deny_p.rules.push(PolicyRule {
            id: "deny-write".into(),
            caller_agent: None,
            caller_device: None,
            target: "win11__fs_write".into(),
            action: AuthAction::Write,
            effect: Effect::Deny,
            requires_approval: false,
            required_tags: vec![],
            priority: 100,
        });
        rt.replace_policy(deny_p);
        assert!(matches!(rt.authorize(&c), RuntimeDecision::Deny { .. }));
        assert!(matches!(
            rt.authorize_gated_operation(&c, "gated"),
            RuntimeDecision::Deny { .. }
        ));
        assert!(matches!(
            rt.authorize_trust_approval(&c, "trust", false),
            RuntimeDecision::Deny { .. }
        ));
    }

    #[test]
    fn strict_zero_trust_forbid_persistent_leases_and_max_lease_cap() {
        let rt = runtime_with_rule(AuthAction::Admin, true);
        // 先签发一份普通模式下有效的租约，确认可用。
        let mut c0 = ctx(AuthAction::Admin);
        let RuntimeDecision::Pending { approval_id: id0 } = rt.authorize(&c0) else {
            panic!("应挂起");
        };
        rt.decide_with_lease(&id0, true, "ops", Some(60_000), 1_100)
            .unwrap();
        c0.now_ms = 1_200;
        assert_eq!(rt.authorize(&c0), RuntimeDecision::Allow);

        // 切到严格零信任：既有未过期租约也不得再自动放行，且新租约被拒绝生成。
        rt.set_forbid_persistent_leases(true);
        let mut c = ctx(AuthAction::Admin);
        c.now_ms = 1_500;
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&c) else {
            panic!("严格零信任下既有租约不得自动放行，应重新挂起");
        };
        rt.decide_with_lease(&approval_id, true, "ops", Some(30 * 60 * 1000), 2_000)
            .unwrap();
        assert_eq!(
            rt.leases(2_001).len(),
            1,
            "禁止持久租约时不应新增租约（既有租约保留但不生效）"
        );
        c.now_ms = 3_000;
        assert_eq!(
            rt.authorize(&c),
            RuntimeDecision::Allow,
            "一次性批准仍放行一次"
        );
        assert!(matches!(rt.authorize(&c), RuntimeDecision::Pending { .. }));

        rt.set_forbid_persistent_leases(false);
        // 切回非严格模式：先撤销旧租约并清理挂起，单独验证 MAX_LEASE_MS 上限。
        for l in rt.leases(4_000) {
            assert!(rt.revoke_lease(&l.id, 4_000));
        }
        for rec in rt.records(10) {
            if rec.state == ApprovalState::Pending {
                let _ = rt.decide(&rec.request.id, false, "cleanup", 3_500);
            }
        }
        c.now_ms = 4_000;
        let RuntimeDecision::Pending { approval_id: id2 } = rt.authorize(&c) else {
            panic!("撤销旧租约后应重新挂起");
        };
        rt.decide_with_lease(&id2, true, "ops", Some(24 * 60 * 60 * 1000), 5_000)
            .unwrap();
        let leases = rt.leases(5_001);
        assert_eq!(leases.len(), 1);
        assert_eq!(
            leases[0].expires_at_ms,
            5_000 + MAX_LEASE_MS,
            "租约上限应被收紧"
        );
    }

    #[tokio::test]
    async fn wait_for_decision_cleans_up_on_abort_and_wakes_on_expiry() {
        let rt = std::sync::Arc::new(runtime_with_rule(AuthAction::Admin, true));
        // wait_for_decision 以真实时钟判定过期，这里挂起记录的 now_ms 也必须用真实时钟。
        let mut live_ctx = ctx(AuthAction::Admin);
        live_ctx.now_ms = crate::mcp::now_millis();
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&live_ctx) else {
            panic!("应挂起");
        };
        let waiter_rt = rt.clone();
        let waiter_id = approval_id.clone();
        let handle = tokio::spawn(async move {
            waiter_rt
                .wait_for_decision(&waiter_id, std::time::Duration::from_secs(60))
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(!rt.waiters.lock().unwrap().is_empty(), "等待者应已注册");
        handle.abort();
        let _ = handle.await;
        assert!(
            rt.waiters.lock().unwrap().is_empty(),
            "取消 future 后等待者必须被注销"
        );

        // 记录很快过期：expire_store_and_wake 主动唤醒而不是干等 60s。
        let now = crate::mcp::now_millis();
        let req = ApprovalRequest {
            id: new_approval_id(),
            caller: ctx(AuthAction::Admin).caller,
            target: ctx(AuthAction::Admin).target,
            action: AuthAction::Admin,
            requested_at_ms: now,
            expires_at_ms: now + 50,
            reason: None,
            params_digest: None,
        };
        let exp_id = req.id.clone();
        rt.store().submit(req);
        let waiter_rt2 = rt.clone();
        let exp_id2 = exp_id.clone();
        let h2 = tokio::spawn(async move {
            waiter_rt2
                .wait_for_decision(&exp_id2, std::time::Duration::from_secs(30))
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        rt.expire_store_and_wake(crate::mcp::now_millis());
        let got = tokio::time::timeout(std::time::Duration::from_secs(1), h2)
            .await
            .expect("过期应主动唤醒等待者")
            .unwrap();
        assert_eq!(got, Some(false));
        assert!(rt.waiters.lock().unwrap().is_empty());
    }

    #[test]
    fn validate_rejects_dead_fields_and_corrupt_state_keeps_persistence() {
        let mut p = AuthorizationPolicy {
            require_dual_signature: true,
            ..Default::default()
        };
        assert!(
            p.validate().is_err(),
            "require_dual_signature=true 必须拒写"
        );
        p.require_dual_signature = false;
        p.rules.push(PolicyRule {
            id: "tag-rule".into(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec!["admin".into()],
            priority: 0,
        });
        assert!(p.validate().is_err(), "非空 required_tags 必须拒写");

        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("approvals-state.json");
        std::fs::write(&state_file, "{ broken json !!!").unwrap();
        let rt = ApprovalRuntime::with_persistence(AuthorizationPolicy::default(), &state_file)
            .expect("损坏 JSON 应备份重建而不是返回 Err");
        assert!(
            state_file.with_extension("json.corrupt").exists(),
            "应生成 .corrupt 备份"
        );
        let _ = rt.authorize_gated_operation(&ctx(AuthAction::Admin), "test");
        let written = std::fs::read_to_string(&state_file).expect("后续审批仍应写回状态文件");
        let parsed: PersistedApprovalState = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed.records.len(), 1, "持久化状态文件仍生效");
    }
}
