//! Phase D：审批运行时的节点侧控制面适配（`GET/POST /api/v1/agent/approvals`）。
//!
//! 与远端智能体端点、信任模式审批**共用同一个常驻** [`ApprovalRuntime`]：
//! - 支持挂起等待的调用在批准后通过 oneshot 立即唤醒并自动续执行；旧式调用批准后重试一次放行；
//! - 本适配器在节点上**常驻挂载**，未配置 `agent-policy.json` 时 `policy_active=false`、
//!   `policy()` 返回 `None`，本机控制台 gated 操作不自我拦截；首份策略保存即原子落盘并热开启；
//! - 注入 `AuditLog` 后，审批决定、租约撤销与策略更新都会写入哈希链审计。

use std::sync::Arc;

use mhop_rpc::approvals::{
    ApprovalControl, ApprovalError, ApprovalLeaseView, ApprovalList, ApprovalView,
};
use mobihop_agent::audit::{AuditEntry, AuditLog};
use mobihop_agent::authorization::{ApprovalRuntime, AuthorizationPolicy, PolicyError};
use mobihop_agent::identity::Principal;

/// 节点侧审批控制。
pub struct LocalApprovalControl {
    runtime: Arc<ApprovalRuntime>,
    /// 本机 NodeId（未注入时用一个固定占位，规则仍可用 `callerDevice: "*"` 匹配）。
    node_id: Option<mobihop_proto::NodeId>,
    /// E-5：策略文件路径（`agent-policy.json`；`None` = 只热替换不落盘）。
    policy_path: Option<std::path::PathBuf>,
    /// 串行化 `update_policy` 的「写盘 + 内存替换」，避免并发保存后内存与磁盘不一致。
    write_lock: std::sync::Mutex<()>,
    /// 哈希链审计日志（注入后审批决定与租约变更写入防篡改链）。
    audit: Option<Arc<AuditLog>>,
}

impl LocalApprovalControl {
    pub fn new(runtime: Arc<ApprovalRuntime>) -> Self {
        Self {
            runtime,
            node_id: None,
            policy_path: None,
            write_lock: std::sync::Mutex::new(()),
            audit: None,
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

    /// 标记节点启动时是否实际存在并启用了 `agent-policy.json`（同步到 `ApprovalRuntime`）。
    pub fn with_policy_configured(self, configured: bool) -> Self {
        self.runtime.set_policy_enforced(configured);
        self
    }

    /// 注入统一哈希链审计日志，审批/租约决定写入防篡改审计。
    pub fn with_audit_log(mut self, audit: Arc<AuditLog>) -> Self {
        self.audit = Some(audit);
        self
    }

    fn record_audit(&self, action: &str, target: &str, outcome: &str, summary: String, by: &str) {
        let Some(audit) = &self.audit else {
            return;
        };
        let by_bounded: String = by.chars().take(64).collect();
        audit.record(AuditEntry {
            at_ms: now_ms(),
            caller_node_id: self
                .node_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "local".into()),
            caller_alias: by_bounded.clone(),
            tool_name: action.to_string(),
            args_summary: format!("target={target}; {summary}"),
            outcome: outcome.to_string(),
            reason: None,
            call_id: None,
            session_id: None,
            principal: Some(Principal::local_token(by_bounded)),
            ..Default::default()
        });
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

/// 唯一临时文件 + 0600（Unix）+ fsync + rename 原子替换策略文件。
fn write_policy_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    static POLICY_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "json.tmp-{}-{}",
        std::process::id(),
        POLICY_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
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
            policy_active: self.runtime.policy_enforced(),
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
        let view = self
            .runtime
            .decide_with_lease(id, approve, by, lease_ms, now_ms())
            .map(|record| ApprovalView::from(&record))
            .map_err(map_policy_error)?;
        let lease_note = if approve && view.state == "approved" {
            match lease_ms.filter(|ms| *ms > 0) {
                Some(ms) if !self.runtime.forbid_persistent_leases() => {
                    format!(
                        "; leaseGrantedMs={}",
                        ms.min(mobihop_agent::authorization::MAX_LEASE_MS)
                    )
                }
                _ => "; leaseGranted=false".to_string(),
            }
        } else {
            String::new()
        };
        self.record_audit(
            "approval.decide",
            &view.target,
            if approve { "allowed" } else { "denied" },
            format!(
                "approvalId={}; approve={approve}{lease_note}; callerDevice={}",
                view.id, view.caller_device
            ),
            by,
        );
        Ok(view)
    }

    fn leases(&self) -> Vec<ApprovalLeaseView> {
        self.runtime
            .leases(now_ms())
            .iter()
            .map(ApprovalLeaseView::from)
            .collect()
    }

    fn revoke_lease(&self, id: &str) -> Result<bool, ApprovalError> {
        let removed = self.runtime.revoke_lease(id, now_ms());
        if removed {
            self.record_audit(
                "approval.revoke_lease",
                id,
                "allowed",
                "revokeLease=true".to_string(),
                "local-console",
            );
        }
        Ok(removed)
    }

    fn policy(&self) -> Option<AuthorizationPolicy> {
        if self.runtime.policy_enforced() {
            Some(self.runtime.policy())
        } else {
            None
        }
    }

    fn policy_enforced(&self) -> bool {
        self.runtime.policy_enforced()
    }

    /// E-5：原子写盘 + 热替换（落盘失败时运行态不变）。
    fn update_policy(
        &self,
        policy: AuthorizationPolicy,
    ) -> Result<AuthorizationPolicy, ApprovalError> {
        policy
            .validate()
            .map_err(|e| ApprovalError::Invalid(e.to_string()))?;
        {
            let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(path) = &self.policy_path {
                let mut text = serde_json::to_string_pretty(&policy)
                    .map_err(|e| ApprovalError::Invalid(format!("序列化策略失败: {e}")))?;
                text.push('\n');
                write_policy_atomic(path, text.as_bytes())
                    .map_err(|e| ApprovalError::Invalid(format!("写入策略文件失败: {e}")))?;
            }
            self.runtime.replace_policy(policy.clone());
            // 首份策略保存即开启策略执行（单一事实源在 ApprovalRuntime）。
            self.runtime.set_policy_enforced(true);
        }
        self.record_audit(
            "policy.update",
            "agent-policy.json",
            "allowed",
            format!(
                "policyName={}; version={}; rules={}",
                policy.name,
                policy.version,
                policy.rules.len()
            ),
            "local-console",
        );
        Ok(policy)
    }

    /// C-7（决策 D2）：本机控制台发起的高危 Host 操作走同一个审批队列。
    ///
    /// 与插件桥（`PluginHostApproval`）同口径：动作按 `admin` 处理，
    /// `allow_admin_without_approval = true` 时本机 Bearer 直接放行。
    fn authorize_gated(&self, operation: &str, detail: &str) -> Result<(), ApprovalError> {
        // §4.2 本机控制台（Local Bearer）不自拦：未配置 `agent-policy.json` 时不进审批队列。
        if !self.runtime.policy_enforced() {
            return Ok(());
        }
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

    #[test]
    fn unconfigured_policy_does_not_self_block_local_console_and_first_save_enables_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent-policy.json");
        let rt = Arc::new(ApprovalRuntime::new(AuthorizationPolicy::default()));
        let control = LocalApprovalControl::new(rt.clone())
            .with_policy_path(&path)
            .with_policy_configured(false);
        assert!(!control.policy_enforced());
        assert!(control.policy().is_none());
        assert!(!control.approvals(10).policy_active);
        assert!(control
            .authorize_gated("host.session.create", "local")
            .is_ok());

        let next = AuthorizationPolicy {
            name: "first".into(),
            allow_admin_without_approval: true,
            ..Default::default()
        };
        control.update_policy(next).expect("首份策略保存应成功");
        assert!(rt.policy_enforced());
        assert!(control.policy().is_some());
        assert!(control.approvals(10).policy_active);
        assert!(path.exists());
    }

    #[test]
    fn decisions_and_leases_write_into_hash_chain_audit_when_attached() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(AuditLog::new(dir.path().join("audit.jsonl")));
        log.record(AuditEntry {
            at_ms: now_ms(),
            caller_node_id: "local".into(),
            tool_name: "seed".into(),
            outcome: "done".into(),
            ..Default::default()
        });
        let rt = runtime();
        let control = LocalApprovalControl::new(rt.clone()).with_audit_log(log.clone());
        let RuntimeDecision::Pending { approval_id } = rt.authorize(&ctx()) else {
            panic!("应挂起");
        };
        let view = control
            .decide_with_lease(&approval_id, true, "ops", Some(60_000))
            .unwrap();
        assert_eq!(view.state, "approved");
        assert_eq!(control.leases().len(), 1);
        assert!(control.revoke_lease(&control.leases()[0].id).unwrap());
        let report = log.verify().unwrap();
        assert!(report.ok, "审计哈希链必须完整: {report:?}");
        let (entries, _) = log.read_tail(10);
        assert!(entries.iter().any(|e| e.tool_name == "approval.decide"));
        assert!(entries
            .iter()
            .any(|e| e.tool_name == "approval.revoke_lease"));
    }
}
