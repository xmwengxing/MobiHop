//! 迭代 3：共享网络体检报告、检查项与低风险修复契约。
//!
//! 两个界面（`/gui` 与 `/`）读取**同一个** [`DoctorReport`]，GUI 只展示评分、
//! 前 3 个问题和低风险修复按钮，WebUI 展示全量检查项、历史与对比。
//!
//! 纪律：
//! - 报告中的 `evidence` 必须来自真实探测或配置读取；没有测量就写“未测量”，
//!   不得用“通过”填充；
//! - 修复只允许**低风险、可逆**动作（当前为配方应用），并且必须显式确认、
//!   匹配配置 revision；涉及 ACL / 身份 / 子网的动作只给建议，不自动执行；
//! - 报告只在本机 `data_dir` 保存，不包含 PSK、Token、私钥或配置原文。

use serde::{Deserialize, Serialize};

/// 检查项严重程度。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSeverity {
    Ok,
    Info,
    Warning,
    Error,
}

impl DoctorSeverity {
    /// 展示用短标签（报告与测试共用）。
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "通过",
            Self::Info => "提示",
            Self::Warning => "警告",
            Self::Error => "严重",
        }
    }

    /// 是否算“问题”（GUI 只列前 3 个问题）。
    pub fn is_problem(self) -> bool {
        matches!(self, Self::Warning | Self::Error)
    }
}

/// 体检评级（由分数推导，前端不自行计算）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorGrade {
    Excellent,
    Good,
    Fair,
    Poor,
    Critical,
}

impl DoctorGrade {
    pub fn label(self) -> &'static str {
        match self {
            Self::Excellent => "优秀",
            Self::Good => "良好",
            Self::Fair => "一般",
            Self::Poor => "较差",
            Self::Critical => "危险",
        }
    }
}

/// 修复动作风险级别。只有 `low` 允许由体检页直接应用。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorRisk {
    Low,
    Medium,
    High,
}

/// 修复动作类型。
///
/// - `apply_preset`：应用既有配方；
/// - `update_safe_config`：受控白名单低风险字段写入（`listen_dual` / `port_mapping` / `mtu` / `stun_servers` / 路径滞回参数），
///   走同一套 `NodeConfigStore` 原子写入与回滚快照；
/// - `runtime_action`：免重启运行态即时动作（如立即唤醒重打洞）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorActionKind {
    ApplyPreset,
    UpdateSafeConfig,
    RuntimeAction,
}

/// 体检低风险配置白名单补丁（不含 PSK / ACL / 子网 / 路由等敏感或高危项）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorConfigPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_dual: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_mapping: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub restore_default_stun: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_hysteresis_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_switch_cooldown_ms: Option<u64>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl Eq for DoctorConfigPatch {}

/// 检查项建议的修复动作。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorAction {
    pub id: String,
    pub label: String,
    /// 面向用户的一句说明；不包含配置秘密。
    pub description: String,
    pub risk: DoctorRisk,
    pub kind: DoctorActionKind,
    /// 配方动作的目标配方 id；非配方动作为 `None`。
    #[serde(default)]
    pub preset_id: Option<String>,
    /// 受控白名单配置补丁；仅 `UpdateSafeConfig` 填写。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<DoctorConfigPatch>,
    /// 运行态即时动作标识（如 `trigger-repunch`）；仅 `RuntimeAction` 填写。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_op: Option<String>,
    /// 应用后是否需要重启才能生效。
    pub requires_restart: bool,
}

/// 体检/优化后自动生成的「仅用户可执行的外部优化建议」（硬件/网线/Wi-Fi/路由器/光猫/防火墙/中继）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManualRecommendation {
    pub id: String,
    /// hardware / wifi / router / modem_isp / firewall / relay
    pub category: String,
    /// high / medium / low
    pub priority: String,
    pub title: String,
    /// 预期收益说明（直连率 / 延迟 / 稳定性）。
    pub impact: String,
    /// 触发本条建议的实测证据；不得无证据输出空泛建议。
    pub evidence: Vec<String>,
    /// 可执行步骤（带本机真实内网 IP、监听端口或精确命令）。
    pub steps: Vec<String>,
}

/// 单个检查项。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub id: String,
    /// 分组：system / address / connectivity / nat / transport / quality / security。
    pub category: String,
    pub title: String,
    pub severity: DoctorSeverity,
    /// 一句结论。
    pub summary: String,
    /// 证据（实测值、读取的文件、命令输出摘要）；不得包含秘密。
    pub evidence: Vec<String>,
    /// 修复建议；`None` = 无需处理。
    pub suggestion: Option<String>,
    /// 可执行动作；只有低风险动作允许直接应用。
    pub actions: Vec<DoctorAction>,
}

/// 报告计数摘要。
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorSummary {
    pub ok: usize,
    pub info: usize,
    pub warning: usize,
    pub error: usize,
}

/// 单个检查项在修复前后的变化。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheckDelta {
    pub check_id: String,
    pub title: String,
    pub before: DoctorSeverity,
    pub after: DoctorSeverity,
    pub changed: bool,
}

/// 修复前后对比。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorComparison {
    pub before_report_id: String,
    pub before_score: u8,
    pub after_score: u8,
    pub score_delta: i32,
    pub improved: bool,
    pub checks: Vec<DoctorCheckDelta>,
}

/// 报告里记录的“已应用动作”。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorAppliedAction {
    pub action_id: String,
    pub label: String,
    pub applied_at_ms: u64,
    pub requires_restart: bool,
}

/// 一份完整体检报告。两个界面共用此结构。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub id: String,
    pub generated_at_ms: u64,
    pub duration_ms: u64,
    pub score: u8,
    pub grade: DoctorGrade,
    pub checks: Vec<DoctorCheck>,
    pub summary: DoctorSummary,
    /// `windows` / `linux` / `macos` / `unknown`。
    pub platform: String,
    pub app_version: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub network_name: Option<String>,
    /// 修复后自动复测时填写；首次体检为 `None`。
    #[serde(default)]
    pub comparison: Option<DoctorComparison>,
    /// 报告里记录的“已应用动作”。
    #[serde(default)]
    pub applied_action: Option<DoctorAppliedAction>,
    /// 体检/优化后自动提炼的「仅用户可执行的外部优化建议」。
    #[serde(default)]
    pub manual_recommendations: Vec<ManualRecommendation>,
    /// 隐私与范围说明（固定文案，避免前端各自编造）。
    pub note: String,
}

impl DoctorReport {
    /// 按检查项计算分数与评级。**唯一**的评分实现，前端不得重算。
    pub fn score_of(checks: &[DoctorCheck]) -> (u8, DoctorGrade) {
        let mut score: i32 = 100;
        for check in checks {
            score -= match check.severity {
                DoctorSeverity::Ok | DoctorSeverity::Info => 0,
                DoctorSeverity::Warning => 10,
                DoctorSeverity::Error => 30,
            };
        }
        let score = score.clamp(0, 100) as u8;
        let grade = match score {
            90..=100 => DoctorGrade::Excellent,
            75..=89 => DoctorGrade::Good,
            60..=74 => DoctorGrade::Fair,
            40..=59 => DoctorGrade::Poor,
            _ => DoctorGrade::Critical,
        };
        (score, grade)
    }

    /// 由检查项重算分数、等级与摘要（构造报告时调用）。
    pub fn recompute(&mut self) {
        let (score, grade) = Self::score_of(&self.checks);
        self.score = score;
        self.grade = grade;
        self.summary = summarize(&self.checks);
    }

    /// 前 N 个“问题”（warning / error），按严重度从高到低、同严重度保持检查顺序。
    pub fn top_problems(&self, limit: usize) -> Vec<&DoctorCheck> {
        let mut problems: Vec<&DoctorCheck> = self
            .checks
            .iter()
            .filter(|c| c.severity.is_problem())
            .collect();
        problems.sort_by_key(|c| std::cmp::Reverse(c.severity));
        problems.into_iter().take(limit).collect()
    }
}

/// 统计各严重度数量。
pub fn summarize(checks: &[DoctorCheck]) -> DoctorSummary {
    let mut summary = DoctorSummary::default();
    for check in checks {
        match check.severity {
            DoctorSeverity::Ok => summary.ok += 1,
            DoctorSeverity::Info => summary.info += 1,
            DoctorSeverity::Warning => summary.warning += 1,
            DoctorSeverity::Error => summary.error += 1,
        }
    }
    summary
}

/// 构造前后对比。
pub fn compare(before: &DoctorReport, after: &DoctorReport) -> DoctorComparison {
    let mut deltas = Vec::new();
    for old in &before.checks {
        if let Some(new) = after.checks.iter().find(|c| c.id == old.id) {
            deltas.push(DoctorCheckDelta {
                check_id: old.id.clone(),
                title: old.title.clone(),
                before: old.severity,
                after: new.severity,
                changed: old.severity != new.severity,
            });
        }
    }
    DoctorComparison {
        before_report_id: before.id.clone(),
        before_score: before.score,
        after_score: after.score,
        score_delta: i32::from(after.score) - i32::from(before.score),
        improved: after.score >= before.score,
        checks: deltas,
    }
}

/// `POST /api/v1/doctor/run` 请求（允许空对象）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorRunRequest {
    /// 保留字段：预留给“只跑某一类检查”；当前实现忽略并跑全量。
    #[serde(default)]
    pub categories: Vec<String>,
}

/// `GET /api/v1/doctor/history` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorHistory {
    pub reports: Vec<DoctorReport>,
}

/// `POST /api/v1/doctor/apply-fix` 请求。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorFixRequest {
    pub report_id: String,
    pub action_id: String,
    /// 必须显式确认；`false` / 缺省都会被拒绝。
    #[serde(default)]
    pub confirm: bool,
    /// 当前配置 revision；用于防止覆盖他人的修改（配方动作必需）。
    #[serde(default)]
    pub expected_revision: Option<String>,
}

/// 修复结果。`report` 是**自动复测后**的新报告。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorFixResult {
    pub applied: bool,
    pub action: DoctorAction,
    pub report: DoctorReport,
    pub comparison: DoctorComparison,
    pub requires_restart: bool,
    #[serde(default)]
    pub revision: Option<String>,
    pub message: String,
}

/// `POST /api/v1/doctor/optimize` 请求：一键应用全部低风险优化并自动复测。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorOptimizeRequest {
    pub report_id: String,
    /// 必须显式确认；`false` / 缺省都会被拒绝。
    #[serde(default)]
    pub confirm: bool,
    /// 当前配置 revision；防止覆盖并发修改。
    #[serde(default)]
    pub expected_revision: Option<String>,
}

/// 批量一键优化结果。`report` 是**自动复测后**的新报告。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorOptimizeResult {
    pub applied: Vec<DoctorAction>,
    pub skipped: Vec<String>,
    pub report: DoctorReport,
    pub comparison: DoctorComparison,
    pub requires_restart: bool,
    #[serde(default)]
    pub revision: Option<String>,
    pub message: String,
}

/// 优化场景方案来源：内置真实场景预设 vs 用户保存的自定义声明式方案。
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OptimizationProfileKind {
    Builtin,
    Custom,
}

/// 声明式网络优化场景方案（仅白名单参数 + 受控运行态动作，绝不含 PSK/Token/任意脚本）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OptimizationProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub scenario: String,
    pub kind: OptimizationProfileKind,
    pub risk: DoctorRisk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<DoctorConfigPatch>,
    /// 中风险安全基线方案（如 `safe-hardening`）复用既有配方引擎，避免双写。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    #[serde(default)]
    pub trigger_repunch: bool,
    pub requires_restart: bool,
    /// 当前节点生效配置是否已匹配本方案目标参数。
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_report_id: Option<String>,
}

/// `GET /api/v1/doctor/profiles` 响应：内置预设 + 用户自定义方案 + 当前生效白名单参数快照。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OptimizationProfileCatalog {
    pub profiles: Vec<OptimizationProfile>,
    pub current_patch: DoctorConfigPatch,
}

/// `POST /api/v1/doctor/profiles` 请求：保存当前优化结果或导入声明式白名单方案。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptimizationProfileSaveRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub scenario: Option<String>,
    /// 缺省时服务端直接抓取当前节点生效的白名单调优参数（MTU/双栈/端口映射/滞回等）。
    #[serde(default)]
    pub patch: Option<DoctorConfigPatch>,
    #[serde(default)]
    pub trigger_repunch: bool,
    #[serde(default)]
    pub source_report_id: Option<String>,
    /// 必须显式确认。
    #[serde(default)]
    pub confirm: bool,
}

/// `POST /api/v1/doctor/profiles/{id}/apply` 请求：启用/切换并执行一套优化方案。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptimizationProfileApplyRequest {
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub expected_revision: Option<String>,
}

/// 优化场景方案执行结果（自动复测并返回前后对比）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OptimizationProfileApplyResult {
    pub profile: OptimizationProfile,
    pub report: DoctorReport,
    #[serde(default)]
    pub comparison: Option<DoctorComparison>,
    pub requires_restart: bool,
    #[serde(default)]
    pub revision: Option<String>,
    pub message: String,
}

/// 体检后端错误。
#[derive(Debug, thiserror::Error)]
pub enum DoctorError {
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

/// 节点侧体检实现接口。
///
/// 所有方法都可能做阻塞探测（DNS、文件系统、网卡枚举），调用方应放到
/// `spawn_blocking` 中执行。
pub trait DoctorBackend: Send + Sync {
    /// 执行全量体检并保存报告。
    fn run(&self) -> Result<DoctorReport, DoctorError>;

    /// 最近一份报告；从未运行时返回 `None`。
    fn latest(&self) -> Result<Option<DoctorReport>, DoctorError>;

    /// 历史报告（新→旧，最多 `limit` 份）。
    fn history(&self, limit: usize) -> Result<Vec<DoctorReport>, DoctorError>;

    /// 应用低风险修复并自动复测。必须由调用方先校验 `confirm`。
    fn apply_fix(&self, request: DoctorFixRequest) -> Result<DoctorFixResult, DoctorError>;

    /// 一键应用报告中全部低风险优化动作并自动复测。必须由调用方先校验 `confirm`。
    fn optimize(
        &self,
        _request: DoctorOptimizeRequest,
    ) -> Result<DoctorOptimizeResult, DoctorError> {
        Err(DoctorError::Unavailable(
            "当前体检后端未接入批量一键优化".into(),
        ))
    }

    /// 列出内置网络优化场景与用户保存的自定义优化方案。
    fn list_profiles(&self) -> Result<OptimizationProfileCatalog, DoctorError> {
        Err(DoctorError::Unavailable(
            "当前体检后端未接入优化场景方案".into(),
        ))
    }

    /// 保存当前生效调优参数或导入的白名单补丁为自定义优化方案。
    fn save_profile(
        &self,
        _request: OptimizationProfileSaveRequest,
    ) -> Result<OptimizationProfile, DoctorError> {
        Err(DoctorError::Unavailable(
            "当前体检后端未接入优化场景方案".into(),
        ))
    }

    /// 删除一条自定义优化方案（禁止删除内置预设）。
    fn delete_profile(&self, _id: &str) -> Result<OptimizationProfileCatalog, DoctorError> {
        Err(DoctorError::Unavailable(
            "当前体检后端未接入优化场景方案".into(),
        ))
    }

    /// 应用指定内置或自定义优化方案，并自动复测对比分数。
    fn apply_profile(
        &self,
        _id: &str,
        _request: OptimizationProfileApplyRequest,
    ) -> Result<OptimizationProfileApplyResult, DoctorError> {
        Err(DoctorError::Unavailable(
            "当前体检后端未接入优化场景方案".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(id: &str, severity: DoctorSeverity) -> DoctorCheck {
        DoctorCheck {
            id: id.into(),
            category: "test".into(),
            title: id.into(),
            severity,
            summary: String::new(),
            evidence: Vec::new(),
            suggestion: None,
            actions: Vec::new(),
        }
    }

    #[test]
    fn scoring_is_stable_and_clamped() {
        let checks = vec![
            check("a", DoctorSeverity::Warning),
            check("b", DoctorSeverity::Error),
        ];
        let (score, grade) = DoctorReport::score_of(&checks);
        assert_eq!(score, 60);
        assert_eq!(grade, DoctorGrade::Fair);

        let mut many = Vec::new();
        for i in 0..10 {
            many.push(check(&format!("e{i}"), DoctorSeverity::Error));
        }
        let (score, grade) = DoctorReport::score_of(&many);
        assert_eq!(score, 0);
        assert_eq!(grade, DoctorGrade::Critical);

        let (score, grade) = DoctorReport::score_of(&[check("ok", DoctorSeverity::Ok)]);
        assert_eq!(score, 100);
        assert_eq!(grade, DoctorGrade::Excellent);
    }

    #[test]
    fn top_problems_prefers_errors_and_keeps_order() {
        let mut report = DoctorReport {
            id: "r".into(),
            generated_at_ms: 1,
            duration_ms: 2,
            score: 100,
            grade: DoctorGrade::Excellent,
            checks: vec![
                check("w1", DoctorSeverity::Warning),
                check("ok", DoctorSeverity::Ok),
                check("e1", DoctorSeverity::Error),
                check("w2", DoctorSeverity::Warning),
            ],
            summary: DoctorSummary::default(),
            platform: "linux".into(),
            app_version: "0".into(),
            node_id: None,
            network_name: None,
            comparison: None,
            applied_action: None,
            manual_recommendations: Vec::new(),
            note: String::new(),
        };
        report.recompute();
        let top = report.top_problems(3);
        assert_eq!(
            top.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            vec!["e1", "w1", "w2"]
        );
        assert_eq!(report.summary.warning, 2);
        assert_eq!(report.summary.error, 1);
    }

    #[test]
    fn comparison_records_changed_checks() {
        let mut before = DoctorReport {
            id: "b".into(),
            generated_at_ms: 1,
            duration_ms: 2,
            score: 90,
            grade: DoctorGrade::Excellent,
            checks: vec![check("mtu", DoctorSeverity::Warning)],
            summary: DoctorSummary::default(),
            platform: "linux".into(),
            app_version: "0".into(),
            node_id: None,
            network_name: None,
            comparison: None,
            applied_action: None,
            manual_recommendations: Vec::new(),
            note: String::new(),
        };
        let mut after = before.clone();
        after.id = "a".into();
        after.checks = vec![check("mtu", DoctorSeverity::Ok)];
        before.recompute();
        after.recompute();
        let cmp = compare(&before, &after);
        assert_eq!(cmp.before_score, 90);
        assert_eq!(cmp.after_score, 100);
        assert_eq!(cmp.score_delta, 10);
        assert!(cmp.improved);
        assert!(cmp.checks[0].changed);
    }
}
