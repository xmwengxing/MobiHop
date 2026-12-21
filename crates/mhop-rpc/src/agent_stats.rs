//! F-6：工具使用统计（`GET /api/v1/agent/stats`）与 F-4：调用时间线
//! （`GET /api/v1/agent/calls/{call_id}`）。
//!
//! 数据源是审计 JSONL（`AuditLog::read_tail`）：内存环只有 512 条，统计与时间线
//! 必须读文件；读取上限 5000 行并在响应里如实标注，坏行跳过并计数。

use std::collections::BTreeMap;

use mobihop_agent::audit::AuditEntry;
use serde::Serialize;

/// 统计/时间线读取的审计行上限（防止大文件把控制台拖死）。
pub const AUDIT_READ_LIMIT: usize = 5000;

/// 统计窗口。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatsWindow {
    OneHour,
    OneDay,
    SevenDays,
}

impl StatsWindow {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1h" => Some(Self::OneHour),
            "24h" | "1d" => Some(Self::OneDay),
            "7d" => Some(Self::SevenDays),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OneHour => "1h",
            Self::OneDay => "24h",
            Self::SevenDays => "7d",
        }
    }

    pub fn millis(self) -> u64 {
        match self {
            Self::OneHour => 60 * 60 * 1000,
            Self::OneDay => 24 * 60 * 60 * 1000,
            Self::SevenDays => 7 * 24 * 60 * 60 * 1000,
        }
    }
}

/// 单个维度的聚合计数。
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    pub calls: u64,
    pub done: u64,
    pub denied: u64,
    pub failed: u64,
    /// 有耗时记录的调用数（`durationMs` 缺失的旧条目不计入）。
    pub timed: u64,
    pub total_duration_ms: u64,
}

impl Bucket {
    fn record(&mut self, entry: &AuditEntry) {
        self.calls += 1;
        match entry.outcome.as_str() {
            "done" | "allowed" | "forwarded" => self.done += 1,
            "denied" => self.denied += 1,
            _ => self.failed += 1,
        }
        if let Some(duration) = entry.duration_ms {
            self.timed += 1;
            self.total_duration_ms += duration;
        }
    }

    fn avg_duration_ms(&self) -> Option<u64> {
        (self.timed > 0).then(|| self.total_duration_ms / self.timed)
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolStats {
    pub tool: String,
    #[serde(flatten)]
    pub bucket: Bucket,
    pub avg_duration_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallerStats {
    pub node_id: String,
    pub alias: String,
    #[serde(flatten)]
    pub bucket: Bucket,
    pub avg_duration_ms: Option<u64>,
}

/// 统计响应。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStats {
    pub window: String,
    pub generated_at_ms: u64,
    /// 实际读取的审计条目数（受 `AUDIT_READ_LIMIT` 限制）。
    pub scanned: usize,
    /// 窗口内的条目数。
    pub matched: usize,
    /// 读取时跳过的坏行数（如实暴露，不静默丢弃）。
    pub skipped_lines: usize,
    /// 是否可能被读取上限截断（matched == scanned 时无法区分，如实标注）。
    pub truncated: bool,
    pub totals: Bucket,
    pub avg_duration_ms: Option<u64>,
    pub by_tool: Vec<ToolStats>,
    pub by_caller: Vec<CallerStats>,
    pub note: String,
}

pub const STATS_NOTE: &str =
    "统计基于审计 JSONL 的最近若干条（上限 5000 行）；窗口比读取范围长时结果会被截断，truncated 会如实标注。";

/// 按窗口聚合。
pub fn build_stats(
    entries: &[AuditEntry],
    skipped_lines: usize,
    window: StatsWindow,
    now_ms: u64,
) -> AgentStats {
    let since = now_ms.saturating_sub(window.millis());
    let mut totals = Bucket::default();
    let mut by_tool: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_caller: BTreeMap<String, (String, Bucket)> = BTreeMap::new();
    let mut matched = 0usize;

    for entry in entries.iter().filter(|e| e.at_ms >= since) {
        matched += 1;
        totals.record(entry);
        by_tool
            .entry(entry.tool_name.clone())
            .or_default()
            .record(entry);
        let caller = by_caller
            .entry(entry.caller_node_id.clone())
            .or_insert_with(|| (entry.caller_alias.clone(), Bucket::default()));
        caller.1.record(entry);
    }

    let mut tools: Vec<ToolStats> = by_tool
        .into_iter()
        .map(|(tool, bucket)| ToolStats {
            tool,
            avg_duration_ms: bucket.avg_duration_ms(),
            bucket,
        })
        .collect();
    tools.sort_by_key(|item| std::cmp::Reverse(item.bucket.calls));
    let mut callers: Vec<CallerStats> = by_caller
        .into_iter()
        .map(|(node_id, (alias, bucket))| CallerStats {
            node_id,
            alias,
            avg_duration_ms: bucket.avg_duration_ms(),
            bucket,
        })
        .collect();
    callers.sort_by_key(|item| std::cmp::Reverse(item.bucket.calls));

    AgentStats {
        window: window.as_str().into(),
        generated_at_ms: now_ms,
        scanned: entries.len(),
        matched,
        skipped_lines,
        truncated: entries.len() >= AUDIT_READ_LIMIT,
        avg_duration_ms: totals.avg_duration_ms(),
        totals,
        by_tool: tools,
        by_caller: callers,
        note: STATS_NOTE.into(),
    }
}

/// 时间线的一步。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallStep {
    pub at_ms: u64,
    /// `bridge-forward` / `remote-execute` / `local-execute` / `pending-approval` / `denied`。
    pub role: String,
    pub node_id: String,
    pub node_alias: String,
    pub tool: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// 拒绝 / 出错原因（本机条目才有；跨机取回的条目不含，避免泄漏）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 调用时间线。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallTimeline {
    pub call_id: String,
    pub steps: Vec<CallStep>,
    /// 跨机步骤是否取回（`?remote=` 生效且成功）。
    pub remote_included: bool,
    /// 取回跨机步骤失败时的原因（如实暴露，不静默）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_error: Option<String>,
    pub note: String,
}

pub const TIMELINE_NOTE: &str =
    "时间线按 callId 串联本机审计条目；跨机步骤通过只读 audit/call 取回（只含时间 / 工具 / 结果 / 耗时，不含参数摘要与拒绝原因）。";

fn role_for(entry: &AuditEntry) -> String {
    match entry.outcome.as_str() {
        "forwarded" => "bridge-forward".into(),
        "pending-approval" => "pending-approval".into(),
        "denied" => "denied".into(),
        _ => {
            if entry.tool_name.contains("__") {
                "remote-execute".into()
            } else {
                "local-execute".into()
            }
        }
    }
}

/// 由本机条目构造步骤。
pub fn local_steps(entries: &[AuditEntry], call_id: &str) -> Vec<CallStep> {
    entries
        .iter()
        .filter(|entry| entry.call_id.as_deref() == Some(call_id))
        .map(|entry| CallStep {
            at_ms: entry.at_ms,
            role: role_for(entry),
            node_id: entry.caller_node_id.clone(),
            node_alias: entry.caller_alias.clone(),
            tool: entry.tool_name.clone(),
            outcome: entry.outcome.clone(),
            duration_ms: entry.duration_ms,
            reason: entry.reason.clone(),
        })
        .collect()
}

/// 由跨机取回的精简条目构造步骤（远端节点自己的视角）。
pub fn remote_steps(items: &[serde_json::Value], node_id: &str, node_alias: &str) -> Vec<CallStep> {
    items
        .iter()
        .map(|item| CallStep {
            at_ms: item.get("atMs").and_then(|v| v.as_u64()).unwrap_or(0),
            role: "remote-execute".into(),
            node_id: node_id.to_string(),
            node_alias: node_alias.to_string(),
            tool: item
                .get("toolName")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_string(),
            outcome: item
                .get("outcome")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_string(),
            duration_ms: item.get("durationMs").and_then(|v| v.as_u64()),
            reason: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        tool: &str,
        outcome: &str,
        at_ms: u64,
        duration: Option<u64>,
        call: &str,
    ) -> AuditEntry {
        AuditEntry {
            at_ms,
            caller_node_id: "aabbccddeeff0011".into(),
            caller_alias: "node-a".into(),
            tool_name: tool.into(),
            args_summary: "path=<22 chars>".into(),
            outcome: outcome.into(),
            reason: (outcome == "denied").then(|| "策略拒绝".to_string()),
            call_id: Some(call.into()),
            session_id: None,
            principal: None,
            duration_ms: duration,
            seq: 0,
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn stats_aggregate_by_tool_and_caller_within_window() {
        let now = 10_000_000u64;
        let entries = vec![
            entry("fs_read", "done", now - 1_000, Some(20), "c1"),
            entry("fs_read", "denied", now - 2_000, None, "c2"),
            entry("work__fs_read", "forwarded", now - 3_000, Some(60), "c3"),
            // 窗口外（1h 之外）不应计入。
            entry("fs_write", "done", now - 2 * 60 * 60 * 1000, Some(5), "c4"),
        ];
        let stats = build_stats(&entries, 0, StatsWindow::OneHour, now);
        assert_eq!(stats.matched, 3);
        assert_eq!(stats.totals.calls, 3);
        assert_eq!(stats.totals.done, 2);
        assert_eq!(stats.totals.denied, 1);
        assert_eq!(stats.avg_duration_ms, Some(40));
        // 按调用数降序。
        assert_eq!(stats.by_tool[0].tool, "fs_read");
        assert_eq!(stats.by_tool[0].bucket.calls, 2);
        assert_eq!(stats.by_caller.len(), 1);
        assert_eq!(stats.by_caller[0].node_id, "aabbccddeeff0011");
        assert!(!stats.truncated);
    }

    #[test]
    fn stats_report_skipped_lines_and_truncation_honestly() {
        let now = 1_000u64;
        let entries: Vec<AuditEntry> = (0..AUDIT_READ_LIMIT)
            .map(|i| entry("fs_read", "done", now, Some(1), &format!("c{i}")))
            .collect();
        let stats = build_stats(&entries, 7, StatsWindow::OneDay, now);
        assert_eq!(stats.skipped_lines, 7);
        assert!(stats.truncated, "读满上限必须如实标注可能被截断");
    }

    #[test]
    fn timeline_filters_by_call_id_and_labels_roles() {
        let entries = vec![
            entry("work__fs_read", "forwarded", 100, Some(50), "mh-1"),
            entry("fs_read", "done", 200, None, "other"),
            entry("fs_read", "denied", 150, None, "mh-1"),
        ];
        let steps = local_steps(&entries, "mh-1");
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].role, "bridge-forward");
        assert_eq!(steps[1].role, "denied");
        assert!(steps[1].reason.is_some(), "本机条目保留拒绝原因");
    }

    #[test]
    fn remote_steps_never_carry_reason_or_args() {
        let items = vec![serde_json::json!({
            "atMs": 42, "toolName": "fs_read", "outcome": "done", "durationMs": 7
        })];
        let steps = remote_steps(&items, "28bff97d8ce47f27", "work");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].role, "remote-execute");
        assert_eq!(steps[0].node_alias, "work");
        assert!(steps[0].reason.is_none());
    }

    #[test]
    fn window_parsing_is_explicit() {
        assert_eq!(StatsWindow::parse("1h"), Some(StatsWindow::OneHour));
        assert_eq!(StatsWindow::parse("24h"), Some(StatsWindow::OneDay));
        assert_eq!(StatsWindow::parse("7d"), Some(StatsWindow::SevenDays));
        assert_eq!(StatsWindow::parse("30d"), None);
    }
}
