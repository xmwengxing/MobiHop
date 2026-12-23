//! F-2：智能体授权**策略模拟器**（`POST /api/v1/agent/authorization-policy/simulate`）。
//!
//! 与 ACL 模拟器（`acl_sim.rs`）同一思路：**只读**、**与运行时同一套规则裁决函数**
//! （普通工具调用走 `AuthorizationPolicy::evaluate_detailed`，Host/gated 操作走
//! `AuthorizationPolicy::evaluate_gated_detailed`），不改计数、不写配置、不产生审批记录。
//!
//! 价值：E-5 让策略可以在线编辑，用户改完最想验证的是「这条调用会怎么判、命中了哪条规则」。

use mobihop_agent::authorization::{
    AuthAction, AuthorizationContext, AuthorizationDecision, AuthorizationPolicy, DefaultAction,
};
use mobihop_agent::identity::{AgentPrincipal, ResourcePrincipal};
use mobihop_proto::NodeId;
use serde::{Deserialize, Serialize};

/// `POST /api/v1/agent/authorization-policy/simulate` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentPolicySimRequest {
    /// 调用方设备 NodeId（16 位十六进制）。
    pub caller_device: String,
    /// 调用方 Agent 标识（可留空 = 缺省 `remote`）。
    #[serde(default)]
    pub caller_agent: Option<String>,
    /// 目标资源 id（工具是 `<节点别名>__<工具名>`；Host 操作是 `host.<操作>`）。
    pub target: String,
    /// 动作：`read` / `write` / `execute` / `admin` / `manage`。
    pub action: String,
    /// 目标资源种类（工具 = `tool`；Host 操作 = `host`）。
    #[serde(default)]
    pub target_kind: Option<String>,
    /// 可选参数（只用于摘要，不外发原文）。
    #[serde(default)]
    pub params: Option<serde_json::Value>,
}

/// 模拟结果。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPolicySimResponse {
    /// 节点是否启用了授权策略（没有策略文件时为 `false`）。
    pub policy_active: bool,
    pub policy_name: Option<String>,
    /// `allow` / `deny` / `require-approval`。
    pub decision: String,
    pub reason: String,
    /// 命中的规则（没有规则命中时为 `null`，走默认动作）。
    pub matched_rule: Option<MatchedRule>,
    /// 匹配到的候选规则数。
    pub candidates: usize,
    /// 策略里的规则总数。
    pub compared_rules: usize,
    /// 默认动作（`allow` / `deny`）。
    pub default_action: Option<String>,
    pub note: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchedRule {
    pub id: String,
    pub effect: String,
    pub requires_approval: bool,
    pub priority: i32,
    pub target: String,
    pub action: String,
}

/// 固定提示语。
pub const AGENT_SIM_NOTE: &str =
    "模拟使用本机当前生效的授权策略（与真实裁决同一套匹配函数），不改计数、不写配置、不产生审批记录。";

fn parse_node_id(raw: &str) -> Result<NodeId, String> {
    let hex = raw.trim();
    if hex.len() != 16 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("callerDevice 必须是 16 位十六进制 NodeId：{raw}"));
    }
    let mut bytes = [0u8; 8];
    for (index, chunk) in hex.as_bytes().chunks(2).enumerate() {
        bytes[index] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap_or(""), 16)
            .map_err(|_| format!("callerDevice 不是合法十六进制：{raw}"))?;
    }
    Ok(NodeId(bytes))
}

fn parse_action(raw: &str) -> Result<AuthAction, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read" => Ok(AuthAction::Read),
        "write" => Ok(AuthAction::Write),
        "execute" => Ok(AuthAction::Execute),
        "admin" => Ok(AuthAction::Admin),
        "manage" => Ok(AuthAction::Manage),
        other => Err(format!(
            "action 必须是 read / write / execute / admin / manage：{other}"
        )),
    }
}

fn decision_label(decision: &AuthorizationDecision) -> (&'static str, String) {
    match decision {
        AuthorizationDecision::Allow => ("allow", "放行".into()),
        AuthorizationDecision::Deny { reason } => ("deny", reason.clone()),
        AuthorizationDecision::RequireApproval { request } => (
            "require-approval",
            request
                .reason
                .clone()
                .unwrap_or_else(|| "命中规则要求人工审批".into()),
        ),
    }
}

fn default_action_label(action: DefaultAction) -> &'static str {
    match action {
        DefaultAction::Allow => "allow",
        DefaultAction::Deny => "deny",
    }
}

/// 做一次模拟（`policy` 为 `None` = 节点没有启用授权策略）。
pub fn simulate_request(
    policy: Option<&AuthorizationPolicy>,
    req: &AgentPolicySimRequest,
) -> Result<AgentPolicySimResponse, String> {
    let device = parse_node_id(&req.caller_device)?;
    let action = parse_action(&req.action)?;
    let target = req.target.trim();
    if target.is_empty() {
        return Err("target 不能为空".into());
    }
    let agent_id = req
        .caller_agent
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("remote")
        .to_string();

    let Some(policy) = policy else {
        return Ok(AgentPolicySimResponse {
            policy_active: false,
            policy_name: None,
            decision: "allow".into(),
            reason: "本节点未启用授权策略（策略层不拦截；实际是否放行由当前组网信任模式与沙箱目录/命令边界共同裁决）".into(),
            matched_rule: None,
            candidates: 0,
            compared_rules: 0,
            default_action: None,
            note: AGENT_SIM_NOTE.into(),
        });
    };

    let target_kind = req
        .target_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tool");
    let ctx = AuthorizationContext {
        caller: AgentPrincipal::new(agent_id, device),
        target: ResourcePrincipal::new(target, target_kind),
        action,
        now_ms: mobihop_agent::mcp::now_millis(),
        params: req.params.clone(),
    };
    // 与 remote.rs / approvals.rs 运行时对齐：Host / 会话类 gated 目标走 evaluate_gated_detailed
    // （无显式规则时要求审批而非直接 default deny），普通工具调用走 evaluate_detailed。
    let detailed = if target_kind == "host" {
        policy.evaluate_gated_detailed(&ctx, "远端 Host / 会话高危操作需要人工审批")
    } else {
        policy.evaluate_detailed(&ctx)
    };
    let (decision, reason) = decision_label(&detailed.decision);
    Ok(AgentPolicySimResponse {
        policy_active: true,
        policy_name: Some(policy.name.clone()),
        decision: decision.into(),
        reason,
        matched_rule: detailed.matched_rule.as_ref().map(|rule| MatchedRule {
            id: rule.id.clone(),
            effect: match rule.effect {
                mobihop_agent::authorization::Effect::Allow => "allow".into(),
                mobihop_agent::authorization::Effect::Deny => "deny".into(),
            },
            requires_approval: rule.requires_approval,
            priority: rule.priority,
            target: rule.target.clone(),
            action: rule.action.as_str().to_string(),
        }),
        candidates: detailed.candidates,
        compared_rules: detailed.compared_rules,
        default_action: Some(default_action_label(detailed.default_action).into()),
        note: AGENT_SIM_NOTE.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_agent::authorization::{Effect, PolicyRule};

    fn policy() -> AuthorizationPolicy {
        AuthorizationPolicy {
            name: "test".into(),
            version: 1,
            default_action: DefaultAction::Deny,
            rules: vec![
                PolicyRule {
                    id: "allow-read".into(),
                    caller_agent: None,
                    caller_device: None,
                    target: "*".into(),
                    action: AuthAction::Read,
                    effect: Effect::Allow,
                    requires_approval: false,
                    required_tags: vec![],
                    priority: 0,
                },
                PolicyRule {
                    id: "write-needs-approval".into(),
                    caller_agent: None,
                    caller_device: None,
                    target: "*".into(),
                    action: AuthAction::Write,
                    effect: Effect::Allow,
                    requires_approval: true,
                    required_tags: vec![],
                    priority: 10,
                },
            ],
            require_dual_signature: false,
            allow_admin_without_approval: false,
        }
    }

    fn request(action: &str) -> AgentPolicySimRequest {
        AgentPolicySimRequest {
            caller_device: "aabbccddeeff0011".into(),
            caller_agent: Some("codex-home".into()),
            target: "node-a__fs_read".into(),
            action: action.into(),
            target_kind: None,
            params: None,
        }
    }

    #[test]
    fn allow_reports_the_matched_rule() {
        let out = simulate_request(Some(&policy()), &request("read")).unwrap();
        assert_eq!(out.decision, "allow");
        assert!(out.policy_active);
        assert_eq!(out.matched_rule.as_ref().unwrap().id, "allow-read");
        assert_eq!(out.compared_rules, 2);
        assert_eq!(out.default_action.as_deref(), Some("deny"));
    }

    #[test]
    fn write_hits_the_approval_rule_and_says_so() {
        let out = simulate_request(Some(&policy()), &request("write")).unwrap();
        assert_eq!(out.decision, "require-approval");
        assert_eq!(
            out.matched_rule.as_ref().unwrap().id,
            "write-needs-approval"
        );
        assert!(out.reason.contains("requires approval"), "{}", out.reason);
    }

    #[test]
    fn unmatched_action_falls_back_to_default_deny() {
        let out = simulate_request(Some(&policy()), &request("execute")).unwrap();
        assert_eq!(out.decision, "deny");
        assert!(out.matched_rule.is_none());
        assert_eq!(out.candidates, 0);
        assert!(out.reason.contains("default deny"), "{}", out.reason);
    }

    #[test]
    fn no_policy_is_reported_honestly_not_as_a_fake_allow() {
        let out = simulate_request(None, &request("read")).unwrap();
        assert!(!out.policy_active);
        assert!(out.reason.contains("未启用授权策略"));
        assert!(out.matched_rule.is_none());
    }

    #[test]
    fn simulation_matches_runtime_gated_and_admin_protection_semantics() {
        let mut host_req = request("admin");
        host_req.target = "host.session.create".into();
        host_req.target_kind = Some("host".into());
        let out = simulate_request(Some(&policy()), &host_req).unwrap();
        assert_eq!(out.decision, "require-approval", "{out:?}");

        let tool_out = simulate_request(Some(&policy()), &request("admin")).unwrap();
        assert_eq!(tool_out.decision, "deny");

        let mut p = policy();
        p.rules.push(PolicyRule {
            id: "allow-admin-no-approve".into(),
            caller_agent: None,
            caller_device: None,
            target: "host.session.create".into(),
            action: AuthAction::Admin,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 100,
        });
        let sim = simulate_request(Some(&p), &host_req).unwrap();
        assert_eq!(sim.decision, "require-approval");
        let rt = mobihop_agent::authorization::ApprovalRuntime::new(p);
        let ctx = mobihop_agent::authorization::AuthorizationContext {
            caller: AgentPrincipal::new("remote", parse_node_id(&host_req.caller_device).unwrap()),
            target: ResourcePrincipal::new("host.session.create", "host"),
            action: AuthAction::Admin,
            now_ms: mobihop_agent::mcp::now_millis(),
            params: None,
        };
        assert!(matches!(
            rt.authorize_gated_operation(&ctx, "gated"),
            mobihop_agent::authorization::RuntimeDecision::Pending { .. }
        ));
    }

    #[test]
    fn invalid_inputs_are_rejected_with_actionable_messages() {
        let mut bad = request("read");
        bad.caller_device = "nope".into();
        assert!(simulate_request(Some(&policy()), &bad)
            .unwrap_err()
            .contains("16 位十六进制"));

        let bad = request("fly");
        assert!(simulate_request(Some(&policy()), &bad)
            .unwrap_err()
            .contains("action 必须是"));

        let mut bad = request("read");
        bad.target = "  ".into();
        assert!(simulate_request(Some(&policy()), &bad)
            .unwrap_err()
            .contains("target 不能为空"));
    }
}
