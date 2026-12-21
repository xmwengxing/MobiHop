//! F-1：智能体协同**健康检查**（`GET /api/v1/agent/health`）。
//!
//! 回答用户最常问的「为什么看不到远端工具 / 为什么调用被拒」：把宣告、白名单、沙箱、
//! 策略、网格、边缘房间、路径、证书公钥、桥接器、Host 运行时逐项检查，每项给
//! `status / detail / fix`（可执行的修复建议），**只读、不改任何状态**。

use serde::Serialize;

/// 单项检查。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentHealthCheck {
    /// 稳定 id（如 `callers.allowlist`）。
    pub id: String,
    /// `ok` / `warn` / `fail`。
    pub status: String,
    pub title: String,
    pub detail: String,
    /// 可执行的修复建议（没有建议时省略）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl AgentHealthCheck {
    pub fn ok(id: &str, title: &str, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            status: "ok".into(),
            title: title.into(),
            detail: detail.into(),
            fix: None,
        }
    }

    pub fn warn(id: &str, title: &str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            status: "warn".into(),
            title: title.into(),
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }

    pub fn fail(id: &str, title: &str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            status: "fail".into(),
            title: title.into(),
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }
}

/// 体检报告。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentHealthReport {
    /// 没有 `fail` 项时为 `true`（`warn` 不算失败）。
    pub ok: bool,
    pub generated_at_ms: u64,
    pub checks: Vec<AgentHealthCheck>,
    pub note: String,
}

impl AgentHealthReport {
    pub fn new(checks: Vec<AgentHealthCheck>, now_ms: u64) -> Self {
        let ok = !checks.iter().any(|check| check.status == "fail");
        Self {
            ok,
            generated_at_ms: now_ms,
            checks,
            note: "只读体检：不改配置、不发起调用、不产生审批记录。warn 不影响运行，但可能导致「看不到工具 / 调用被拒」。".into(),
        }
    }
}

/// 节点侧注入的体检后端（实现放在 `mobihop-node`）。
#[async_trait::async_trait]
pub trait AgentHealthBackend: Send + Sync {
    async fn diagnose(&self) -> Result<AgentHealthReport, crate::agent::AgentControlError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_is_ok_only_without_failures() {
        let report = AgentHealthReport::new(
            vec![
                AgentHealthCheck::ok("a", "A", "fine"),
                AgentHealthCheck::warn("b", "B", "meh", "do x"),
            ],
            1,
        );
        assert!(report.ok, "warn 不算失败");
        let report =
            AgentHealthReport::new(vec![AgentHealthCheck::fail("c", "C", "bad", "do y")], 1);
        assert!(!report.ok);
    }

    #[test]
    fn fix_is_omitted_when_absent() {
        let json = serde_json::to_value(AgentHealthCheck::ok("a", "A", "fine")).unwrap();
        assert!(json.get("fix").is_none());
        let json = serde_json::to_value(AgentHealthCheck::warn("b", "B", "meh", "do x")).unwrap();
        assert_eq!(json["fix"], "do x");
    }
}
