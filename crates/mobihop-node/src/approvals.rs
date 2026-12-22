//! Phase D：审批运行时的节点侧控制面适配（`GET/POST /api/v1/agent/approvals`）。
//!
//! 与远端智能体端点**共用同一个** [`ApprovalRuntime`]：
//! - 端点执行工具前裁决，需审批时挂起并回 `PERMISSION_DENIED` + 审批 id；
//! - 用户在控制台批准后，调用方重试一次即可放行（一次性）。
//!
//! 未配置 `agent-policy.json` 的节点**不注入**本适配器，审批端点返回 503，
//! 而不是伪造一个空队列（那样会让用户误以为“策略已生效”）。

use std::sync::Arc;

use mhop_rpc::approvals::{
    ApprovalControl, ApprovalError, ApprovalLeaseView, ApprovalList, ApprovalView,
};
use mobihop_agent::authorization::{ApprovalRuntime, AuthorizationPolicy, PolicyError};

/// 节点侧审批控制。
pub struct LocalApprovalControl {
    runtime: Arc<ApprovalRuntime>,
    /// 本机 NodeId（未注入时用一个固定占位，规则仍可用 `callerDevice: "*"` 匹配）。
    node_id: Option<mobihop_proto::NodeId>,
    /// E-5：策略文件路径（`agent-policy.json`；`None` = 只热替换不落盘）。
    policy_path: Option<std::path::PathBuf>,
}

impl LocalApprovalControl {
    pub fn new(runtime: Arc<ApprovalRuntime>) -> Self {
        Self {
            runtime,
            node_id: None,
            policy_path: None,
        }
    }

    /// 节点 NodeId（策略规则的 `callerDevice` 维度）。
    pub fn with_node_id(mut self, node_id: mobihop_proto::NodeId) -> Self {
        self.node_id = Some(node_id);
        self
    }

    /// E-5：策略文件路径（保存时原子写盘 + 热替换）。
    pub fn with_policy_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.policy_path = Some(path.into());
        self
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn map_policy_error(e: PolicyError) -> ApprovalError {
    match e {
        PolicyError::NotFound(m) => ApprovalError::NotFound(m),
        PolicyError::NotPending(m) => ApprovalError::Conflict(m),
        other => ApprovalError::Invalid(other.to_string()),
    }
}

#[async_trait::async_trait]
impl ApprovalControl for LocalApprovalControl {
    fn approvals(&self, limit: usize) -> ApprovalList {
        let records = self.runtime.records(limit);
        let pending = self.runtime.pending_count();
        let leases = self
            .runtime
            .leases(now_ms())
            .iter()
            .map(ApprovalLeaseView::from)
            .collect();
        ApprovalList {
            pending,
            total: records.len(),
            approvals: records.iter().map(ApprovalView::from).collect(),
            leases,
            policy_active: true,
            note: mhop_rpc::approvals::APPROVAL_NOTE.into(),
        }
    }

    fn decide(&self, id: &str, approve: bool, by: &str) -> Result<ApprovalView, ApprovalError> {
        self.decide_with_lease(id, approve, by, None)
    }

    fn decide_with_lease(
        &self,
        id: &str,
        approve: bool,
        by: &str,
        lease_ms: Option<u64>,
    ) -> Result<ApprovalView, ApprovalError> {
        self.runtime
            .decide_with_lease(id, approve, by, lease_ms, now_ms())
            .map(|record| ApprovalView::from(&record))
            .map_err(map_policy_error)
    }

    fn leases(&self) -> Vec<ApprovalLeaseView> {
        self.runtime
            .leases(now_ms())
            .iter()
            .map(ApprovalLeaseView::from)
            .collect()
    }

    fn revoke_lease(&self, id: &str) -> Result<bool, ApprovalError> {
        Ok(self.runtime.revoke_lease(id, now_ms()))
    }

    fn policy(&self) -> Option<AuthorizationPolicy> {
        Some(self.runtime.policy())
    }

    /// E-5：原子写盘 + 热替换（落盘失败时运行态不变）。
    fn update_policy(
        &self,
        policy: AuthorizationPolicy,
    ) -> Result<AuthorizationPolicy, ApprovalError> {
        policy
            .validate()
            .map_err(|e| ApprovalError::Invalid(e.to_string()))?;
        if let Some(path) = &self.policy_path {
            let text = serde_json::to_string_pretty(&policy)
                .map_err(|e| ApprovalError::Invalid(format!("序列化策略失败: {e}")))?;
            static POLICY_TMP_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let tmp = path.with_extension(format!(
                "json.tmp-{}-{}",
                std::process::id(),
                POLICY_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            if let Err(e) = std::fs::write(&tmp, text.as_bytes()) {
                let _ = std::fs::remove_file(&tmp);
                return Err(ApprovalError::Invalid(format!("写入策略文件失败: {e}")));
            }
            if let Err(e) = std::fs::rename(&tmp, path) {
                let _ = std::fs::remove_file(&tmp);
                return Err(ApprovalError::Invalid(format!("替换策略文件失败: {e}")));
            }
        }
        self.runtime.replace_policy(policy.clone());
        Ok(policy)
    }

    /// C-7（决策 D2）：本机控制台发起的高危 Host 操作走同一个审批队列。
    ///
    /// 与插件桥（`PluginHostApproval`）同口径：动作按 `admin` 处理，
    /// `allow_admin_without_approval = true` 时本机 Bearer 直接放行。
    fn authorize_gated(&self, operation: &str, detail: &str) -> Result<(), ApprovalError> {
        use mobihop_agent::authorization::{AuthAction, AuthorizationContext, RuntimeDecision};
        use mobihop_agent::identity::{AgentPrincipal, ResourcePrincipal};

        let ctx = AuthorizationContext {
            caller: AgentPrincipal::new(
                "local-console",
                self.node_id.unwrap_or(mobihop_proto::NodeId([0; 8])),
            ),
            target: ResourcePrincipal::new(operation, "host"),
            action: AuthAction::Admin,
            now_ms: now_ms(),
            params: None,
        };
        match self.runtime.authorize_gated_operation(&ctx, detail) {
            RuntimeDecision::Allow => Ok(()),
            RuntimeDecision::Deny { reason } => Err(ApprovalError::Invalid(format!(
                "授权策略拒绝 {operation}：{reason}"
            ))),
            RuntimeDecision::Pending { approval_id } => Err(ApprovalError::Conflict(format!(
                "需要人工审批：{approval_id}（在控制台「安全 → 审批」批准后重试一次）"
            ))),
        }
    }

    /// Phase 3：ACP 权限请求进入同一审批队列；批准一次只放行一次，拒绝/超时一律取消。
    async fn authorize_acp_permission(
        &self,
        session_id: &str,
        description: &str,
        params: &serde_json::Value,
        timeout_ms: u64,
    ) -> Option<bool> {
        use mobihop_agent::authorization::{AuthAction, AuthorizationContext, RuntimeDecision};
        use mobihop_agent::identity::{AgentPrincipal, ResourcePrincipal};

        let ctx = AuthorizationContext {
            caller: AgentPrincipal::new(
                "acp-host",
                self.node_id.unwrap_or(mobihop_proto::NodeId([0; 8])),
            ),
            target: ResourcePrincipal::new(format!("acp:{session_id}"), "acp"),
            action: AuthAction::Admin,
            now_ms: now_ms(),
            params: Some(params.clone()),
        };
        let reason = format!("ACP 会话 {session_id} 请求权限：{description}");
        match self.runtime.authorize_gated_operation(&ctx, &reason) {
            RuntimeDecision::Allow => Some(true),
            RuntimeDecision::Deny { .. } => Some(false),
            RuntimeDecision::Pending { approval_id } => {
                let approved = self
                    .runtime
                    .wait_for_decision(
                        &approval_id,
                        std::time::Duration::from_millis(timeout_ms.max(1)),
                    )
                    .await?;
                if !approved {
                    return Some(false);
                }
                // 消费掉刚批准的一次性记录，避免同一授权被后续请求复用。
                let retry = AuthorizationContext {
                    now_ms: now_ms(),
                    ..ctx
                };
                Some(matches!(
                    self.runtime.authorize_gated_operation(&retry, &reason),
                    RuntimeDecision::Allow
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_agent::authorization::{
        ApprovalState, AuthAction, AuthorizationContext, PolicyRule, RuntimeDecision,
    };
    use mobihop_agent::identity::{AgentPrincipal, ResourcePrincipal};
    use mobihop_proto::NodeId;

    fn runtime() -> Arc<ApprovalRuntime> {
        let mut policy = AuthorizationPolicy::default();
        policy.rules.push(PolicyRule {
            id: "allow-admin".into(),
            caller_agent: Some("codex".into()),
            caller_device: Some(NodeId([5; 8]).to_string()),
            target: "win11__shell_exec".into(),
            action: AuthAction::Admin,
            effect: mobihop_agent::authorization::Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        });
        Arc::new(ApprovalRuntime::new(policy))
    }

    fn ctx() -> AuthorizationContext {
        AuthorizationContext {
            caller: AgentPrincipal::new("codex", NodeId([5; 8])),
            target: ResourcePrincipal::new("win11__shell_exec", "tool"),
            action: AuthAction::Admin,
            now_ms: now_ms(),
            params: None,
        }
    }

    #[tokio::test]
    async fn approve_unblocks_exactly_one_call() {
        let rt = runtime();
        let control = LocalApprovalControl::new(rt.clone());
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&ctx()) else {
            panic!("高危动作应挂起");
        };

        let list = control.approvals(10);
        assert_eq!(list.pending, 1);
        assert!(list.policy_active);
        assert_eq!(list.approvals[0].state, "pending");

        let view = control.decide(&approval_id, true, "ops").unwrap();
        assert_eq!(view.state, "approved");
        assert_eq!(view.decided_by.as_deref(), Some("ops"));
        assert_eq!(rt.authorize(&ctx()), RuntimeDecision::Allow);
        assert!(matches!(
            rt.authorize(&ctx()),
            RuntimeDecision::Pending { .. }
        ));

        // 重复决定 ⇒ 409 语义（已不是挂起）。
        assert!(matches!(
            control.decide(&approval_id, false, "ops"),
            Err(ApprovalError::Conflict(_))
        ));
        let list = control.approvals(10);
        assert!(
            list.approvals.iter().any(|a| a.state == "consumed"),
            "消费记录必须留痕"
        );
        let _ = ApprovalState::Consumed;
    }

    #[tokio::test]
    async fn unknown_id_is_not_found() {
        let control = LocalApprovalControl::new(runtime());
        assert!(matches!(
            control.decide("appr-missing", true, "ops"),
            Err(ApprovalError::NotFound(_))
        ));
    }

    /// C-7（决策 D2）：本机控制台的高危 Host 操作走同一个审批队列。
    #[test]
    fn gated_host_operation_is_queued_by_default() {
        let control = LocalApprovalControl::new(runtime());
        let err = control
            .authorize_gated("host.session.create", "测试")
            .unwrap_err();
        assert!(matches!(err, ApprovalError::Conflict(_)), "{err:?}");
        assert!(err.to_string().contains("需要人工审批"), "{err}");
    }

    /// C-7：`allow_admin_without_approval = true` 时本机 Bearer 直接放行（D2 的逃生舱）。
    #[test]
    fn gated_host_operation_passes_when_policy_disables_protection() {
        let policy = AuthorizationPolicy {
            allow_admin_without_approval: true,
            ..Default::default()
        };
        let control = LocalApprovalControl::new(Arc::new(ApprovalRuntime::new(policy)));
        assert!(control
            .authorize_gated("host.session.create", "测试")
            .is_ok());
    }

    /// C-7：显式 Deny 规则仍然优先（不因「本机控制台」而放行）。
    #[test]
    fn gated_host_operation_honors_explicit_deny() {
        let mut policy = AuthorizationPolicy::default();
        policy.rules.push(PolicyRule {
            id: "deny-host".into(),
            caller_agent: None,
            caller_device: None,
            target: "host.session.create".into(),
            action: AuthAction::Admin,
            effect: mobihop_agent::authorization::Effect::Deny,
            requires_approval: false,
            required_tags: vec![],
            priority: 10,
        });
        let control = LocalApprovalControl::new(Arc::new(ApprovalRuntime::new(policy)));
        let err = control
            .authorize_gated("host.session.create", "测试")
            .unwrap_err();
        assert!(matches!(err, ApprovalError::Invalid(_)), "{err:?}");
    }

    /// E-5：保存授权策略 = 原子写盘 + 热加载（不必重启节点）。
    #[test]
    fn update_policy_writes_file_and_hot_swaps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent-policy.json");
        let rt = runtime();
        let control = LocalApprovalControl::new(rt.clone()).with_policy_path(&path);

        let next = AuthorizationPolicy {
            name: "hot-swapped".into(),
            version: 7,
            ..Default::default()
        };
        let saved = control.update_policy(next).expect("应保存成功");
        assert_eq!(saved.version, 7);
        // 落盘。
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("hot-swapped"), "{text}");
        // 热生效：运行时读到的是新策略。
        assert_eq!(rt.policy().name, "hot-swapped");

        // 非法策略必须被拒且不写盘。
        let mut bad = AuthorizationPolicy::default();
        bad.rules.push(PolicyRule {
            id: String::new(),
            caller_agent: None,
            caller_device: None,
            target: "*".into(),
            action: AuthAction::Read,
            effect: mobihop_agent::authorization::Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        });
        assert!(control.update_policy(bad).is_err());
        assert_eq!(rt.policy().name, "hot-swapped", "非法策略不得改动运行态");
    }

    /// Phase 3：ACP 权限请求挂起等待统一审批，批准后返回放行且一次性记录被消费。
    #[tokio::test]
    async fn acp_permission_waits_for_unified_approval() {
        let rt = runtime();
        let control = Arc::new(LocalApprovalControl::new(rt.clone()));
        let waiter = {
            let control = control.clone();
            tokio::spawn(async move {
                control
                    .authorize_acp_permission(
                        "sess-1",
                        "运行命令（execute）",
                        &serde_json::json!({ "toolCall": { "title": "运行命令" } }),
                        5_000,
                    )
                    .await
            })
        };
        let mut approval_id = None;
        for _ in 0..100 {
            if let Some(item) = control
                .approvals(10)
                .approvals
                .into_iter()
                .find(|a| a.state == "pending" && a.target == "acp:sess-1")
            {
                approval_id = Some(item.id);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let id = approval_id.expect("ACP 权限请求应进入统一审批队列");
        assert!(control.approvals(10).approvals.iter().any(|a| a
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("运行命令")));
        control.decide(&id, true, "ops").unwrap();
        assert_eq!(waiter.await.unwrap(), Some(true));
        assert!(control
            .approvals(10)
            .approvals
            .iter()
            .any(|a| a.id == id && a.state == "consumed"));
        let _ = rt;
    }
}
