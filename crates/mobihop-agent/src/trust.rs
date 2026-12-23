//! Phase 2：单轨分级信任模型（三档组网信任模式 + 时效租约）。
//!
//! 「信任下沉」：设备是否在网、是否未吊销由 Noise 加密握手与 ADR-0022 吊销账本
//! 决定；本模块在其上只做一层**显式共享 + 风险分级**裁决，避免在各个页面重复
//! 维护白名单。
//!
//! - [`MeshTrustMode::PersonalMutual`]（新装默认）：已加密未吊销的同网设备可访问
//!   显式共享的 Harness 与沙箱内只读工具；写入/命令执行默认仍由审批或沙箱保护。
//! - [`MeshTrustMode::TeamGoverned`]：先要求设备在「可信设备名单」内；会话创建与
//!   写入执行默认需要审批（可授予时效租约）。
//! - [`MeshTrustMode::StrictZeroTrust`]：仅显式白名单设备；会话创建与写入执行逐次
//!   审批（策略可覆盖细粒度规则）。
//!
//! 旧配置迁移（不降级）：若 `node.toml` 已显式配置非空 `agent_allowed_callers`
//! 或存在 `agent-policy.json`，未写 `mesh_trust_mode` 时自动映射为
//! [`MeshTrustMode::TeamGoverned`]，并把旧白名单带入可信设备名单，保留原有严格边界。

use std::collections::HashSet;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

/// 组网信任模式（三档）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshTrustMode {
    /// 档位 1：个人同网互信（新装默认）。
    #[default]
    PersonalMutual,
    /// 档位 2：团队受控共享。
    TeamGoverned,
    /// 档位 3：严格零信任。
    StrictZeroTrust,
}

impl MeshTrustMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PersonalMutual => "personal_mutual",
            Self::TeamGoverned => "team_governed",
            Self::StrictZeroTrust => "strict_zero_trust",
        }
    }

    /// 解析配置/API 字符串（大小写不敏感；接受少量别名）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal_mutual" | "personal" | "mutual" | "personal-mutual" => {
                Some(Self::PersonalMutual)
            }
            "team_governed" | "team" | "governed" | "team-governed" => Some(Self::TeamGoverned),
            "strict_zero_trust" | "strict" | "zero_trust" | "zero-trust" | "strict-zero-trust" => {
                Some(Self::StrictZeroTrust)
            }
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::PersonalMutual => "个人同网互信",
            Self::TeamGoverned => "团队受控共享",
            Self::StrictZeroTrust => "严格零信任",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::PersonalMutual => {
                "已加密且未吊销的同网设备可直接访问显式共享的 Harness 与沙箱内只读工具；写入/命令执行默认仍受审批或沙箱保护。"
            }
            Self::TeamGoverned => {
                "仅「可信设备名单」内的设备可访问；会话创建与写入/命令执行首次需要审批，可授予时效租约（上限 4 小时）。"
            }
            Self::StrictZeroTrust => {
                "仅显式白名单设备可访问；新建会话与写入/命令执行逐次强制审批（不自动授予长期租约）。"
            }
        }
    }
}

/// 旧配置迁移判定（纯函数，方便单测）。
///
/// - 显式配置 `mesh_trust_mode` 且合法 → 以显式配置为准；
/// - 未配置但存在历史严格配置（非空 `agent_allowed_callers` 或存在
///   `agent-policy.json`）→ 映射到 `TeamGoverned`（保留原白名单，不静默放宽）；
/// - 全新/空白配置 → 默认 `PersonalMutual`。
pub fn resolve_trust_mode(
    explicit: Option<&str>,
    legacy_allowed_callers_nonempty: bool,
    has_policy_file: bool,
) -> (MeshTrustMode, bool) {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(mode) = MeshTrustMode::parse(raw) {
            return (mode, false);
        }
    }
    if legacy_allowed_callers_nonempty || has_policy_file {
        (MeshTrustMode::TeamGoverned, true)
    } else {
        (MeshTrustMode::PersonalMutual, false)
    }
}

/// 从节点配置字段构造信任设置（启动与配置热重载共用，保证迁移规则一致）。
pub fn trust_settings_from_config(
    explicit_mode: Option<&str>,
    trusted_devices: &[String],
    legacy_allowed_callers: &[String],
    has_policy_file: bool,
    has_control_anchor: bool,
) -> TrustSettings {
    let (mode, migrated_from_legacy) = resolve_trust_mode(
        explicit_mode,
        !legacy_allowed_callers.is_empty(),
        has_policy_file,
    );
    let trusted_devices = if !trusted_devices.is_empty() {
        trusted_devices.to_vec()
    } else if mode == MeshTrustMode::TeamGoverned {
        // 旧配置迁移/团队模式未单独填可信名单：沿用历史白名单，避免放宽边界。
        legacy_allowed_callers.to_vec()
    } else {
        Vec::new()
    };
    TrustSettings {
        mode,
        trusted_devices,
        explicit_allowlist: legacy_allowed_callers.to_vec(),
        migrated_from_legacy,
        has_control_anchor,
    }
}

/// 操作风险分级（单轨裁决输入）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustClass {
    /// L0 只读发现：harnesses/list、sessions/list、tools/list、tools/schemas。
    Discover,
    /// L1 只读工具 / 只读观摩。
    ReadTool,
    /// L2 远程智能体会话（已共享 Harness 的启动/接管/打开 WebUI）。
    Session,
    /// L3 写入与命令执行。
    Write,
}

/// 单轨裁决结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustGate {
    /// 准入通过（后续仍由策略/沙箱裁决）。
    Allow,
    /// 需要人工审批（可授予租约）。
    RequireApproval { reason: String },
    /// 信任模式直接拒绝。
    Deny(String),
}

/// 信任模式设置（可序列化给控制 API）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustSettings {
    pub mode: MeshTrustMode,
    /// 团队受控模式下的可信设备 NodeId（16 位十六进制小写）。
    #[serde(default)]
    pub trusted_devices: Vec<String>,
    /// 严格零信任模式下的显式白名单（通常来自 `agent_allowed_callers`）。
    #[serde(default)]
    pub explicit_allowlist: Vec<String>,
    /// 是否由旧配置自动迁移而来（仅展示/审计）。
    #[serde(default)]
    pub migrated_from_legacy: bool,
    /// 本机是否已配置控制面/签发者信任锚（严格模式的额外提示）。
    #[serde(default)]
    pub has_control_anchor: bool,
}

impl Default for TrustSettings {
    fn default() -> Self {
        Self {
            mode: MeshTrustMode::PersonalMutual,
            trusted_devices: Vec::new(),
            explicit_allowlist: Vec::new(),
            migrated_from_legacy: false,
            has_control_anchor: false,
        }
    }
}

fn normalize_device(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() == 16 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

fn normalize_list(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if let Some(id) = normalize_device(item) {
            if seen.insert(id.clone()) {
                out.push(id);
            }
        }
    }
    out
}

/// 可热更新的信任模式状态（节点启动时创建，配置保存后 `replace`）。
pub struct TrustState {
    inner: RwLock<TrustSettings>,
}

impl std::fmt::Debug for TrustState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustState")
            .field("mode", &self.mode())
            .finish_non_exhaustive()
    }
}

impl TrustState {
    pub fn new(mut settings: TrustSettings) -> Self {
        settings.trusted_devices = normalize_list(&settings.trusted_devices);
        settings.explicit_allowlist = normalize_list(&settings.explicit_allowlist);
        Self {
            inner: RwLock::new(settings),
        }
    }

    pub fn mode(&self) -> MeshTrustMode {
        self.settings().mode
    }

    pub fn settings(&self) -> TrustSettings {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 热替换设置（配置保存/控制 API 保存后调用）。
    pub fn replace(&self, mut settings: TrustSettings) {
        settings.trusted_devices = normalize_list(&settings.trusted_devices);
        settings.explicit_allowlist = normalize_list(&settings.explicit_allowlist);
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = settings;
    }

    /// 仅切换模式（保留现有可信设备/白名单；用于快速切换档位）。
    pub fn set_mode(&self, mode: MeshTrustMode) {
        self.inner.write().unwrap_or_else(|e| e.into_inner()).mode = mode;
    }

    /// 更新可信设备名单（团队模式）。
    pub fn set_trusted_devices(&self, devices: Vec<String>) {
        self.inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .trusted_devices = normalize_list(&devices);
    }

    /// 单轨裁决：`peer` 必须来自已认证的 Noise 会话（调用方保证）。
    pub fn check(&self, peer: &str, class: TrustClass) -> TrustGate {
        let settings = self.settings();
        let peer = peer.trim().to_ascii_lowercase();
        match settings.mode {
            MeshTrustMode::PersonalMutual => TrustGate::Allow,
            MeshTrustMode::TeamGoverned => {
                if !settings.trusted_devices.iter().any(|d| d == &peer) {
                    return TrustGate::Deny(format!(
                        "设备 {peer} 不在可信设备名单（当前为团队受控共享模式）"
                    ));
                }
                match class {
                    TrustClass::Discover | TrustClass::ReadTool => TrustGate::Allow,
                    TrustClass::Session => TrustGate::RequireApproval {
                        reason: "团队受控共享：首次为受信设备创建远程会话需要审批".into(),
                    },
                    TrustClass::Write => TrustGate::RequireApproval {
                        reason: "团队受控共享：远端写入/命令执行需要审批".into(),
                    },
                }
            }
            MeshTrustMode::StrictZeroTrust => {
                if !settings.explicit_allowlist.iter().any(|d| d == &peer) {
                    return TrustGate::Deny(format!(
                        "设备 {peer} 不在显式白名单（当前为严格零信任模式）"
                    ));
                }
                match class {
                    TrustClass::Discover | TrustClass::ReadTool => TrustGate::Allow,
                    TrustClass::Session => TrustGate::RequireApproval {
                        reason: "严格零信任：每次新建远程会话强制审批".into(),
                    },
                    TrustClass::Write => TrustGate::RequireApproval {
                        reason: "严格零信任：远端写入/命令执行逐次强制审批".into(),
                    },
                }
            }
        }
    }
}

/// 时效审批租约（`checkPeriod` 语义）：批准一次后可在一段时间内免重审。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalLease {
    pub id: String,
    /// 来源设备 NodeId（16 位十六进制）。
    pub caller_device: String,
    /// 调用方 agent（`"*"` = 任意）。
    #[serde(default)]
    pub caller_agent: Option<String>,
    /// 目标资源 id（精确匹配或 `"*"`）。
    pub target: String,
    /// 动作（read/write/execute/admin/manage）。
    pub action: String,
    pub granted_by: String,
    pub granted_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub reason: Option<String>,
    /// 绑定的调用参数摘要：`Some` 时要求请求参数摘要完全一致（防租约跨路径/参数复用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params_digest: Option<String>,
}

impl ApprovalLease {
    /// 是否覆盖本次上下文（时间由调用方传入，便于测试确定性）。
    ///
    /// 注意：若租约绑定了 `params_digest` 而调用方未提供摘要，按**不匹配**处理（fail-closed）。
    pub fn matches(
        &self,
        device: &str,
        agent_id: &str,
        target: &str,
        action: &str,
        now_ms: u64,
    ) -> bool {
        self.matches_digest(device, agent_id, target, action, None, now_ms)
    }

    /// 带参数摘要的完整匹配（供 `ApprovalRuntime::lease_matches` 调用）。
    pub fn matches_digest(
        &self,
        device: &str,
        agent_id: &str,
        target: &str,
        action: &str,
        params_digest: Option<&str>,
        now_ms: u64,
    ) -> bool {
        if now_ms >= self.expires_at_ms {
            return false;
        }
        if !self.caller_device.eq_ignore_ascii_case(device) {
            return false;
        }
        if let Some(a) = &self.caller_agent {
            if a != "*" && !a.is_empty() && a != agent_id {
                return false;
            }
        }
        // 目标精确匹配或 `"*"`；不再让 `"session:*"` 跨 create/control/token/web 通配放大。
        if self.target != "*" && self.target != target {
            return false;
        }
        if let Some(expected) = self.params_digest.as_deref() {
            if params_digest != Some(expected) {
                return false;
            }
        }
        self.action == action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(n: u8) -> String {
        format!("{n:02x}").repeat(8)
    }

    #[test]
    fn migration_defaults_to_personal_but_never_downgrades_legacy() {
        assert_eq!(
            resolve_trust_mode(None, false, false),
            (MeshTrustMode::PersonalMutual, false)
        );
        assert_eq!(
            resolve_trust_mode(None, true, false),
            (MeshTrustMode::TeamGoverned, true)
        );
        assert_eq!(
            resolve_trust_mode(None, false, true),
            (MeshTrustMode::TeamGoverned, true)
        );
        // 显式配置优先（包括显式选个人互信）。
        assert_eq!(
            resolve_trust_mode(Some("personal_mutual"), true, true),
            (MeshTrustMode::PersonalMutual, false)
        );
        assert_eq!(
            resolve_trust_mode(Some("strict"), false, false),
            (MeshTrustMode::StrictZeroTrust, false)
        );
    }

    #[test]
    fn personal_mode_allows_discovered_peers_and_hot_switch_applies() {
        let state = TrustState::new(TrustSettings::default());
        let peer = hex(1);
        assert_eq!(state.check(&peer, TrustClass::Session), TrustGate::Allow);

        state.replace(TrustSettings {
            mode: MeshTrustMode::TeamGoverned,
            trusted_devices: vec![],
            ..Default::default()
        });
        assert!(matches!(
            state.check(&peer, TrustClass::Discover),
            TrustGate::Deny(_)
        ));
        state.set_trusted_devices(vec![hex(1).to_uppercase()]);
        assert_eq!(state.check(&peer, TrustClass::Discover), TrustGate::Allow);
        assert!(matches!(
            state.check(&peer, TrustClass::Session),
            TrustGate::RequireApproval { .. }
        ));

        state.set_mode(MeshTrustMode::StrictZeroTrust);
        // 切到严格模式后，可信设备名单不再生效，必须显式白名单。
        assert!(matches!(
            state.check(&peer, TrustClass::ReadTool),
            TrustGate::Deny(_)
        ));
    }

    #[test]
    fn lease_matches_device_target_action_and_expires() {
        let lease = ApprovalLease {
            id: "lease-1".into(),
            caller_device: hex(2),
            caller_agent: Some("codex".into()),
            target: "host.session.create".into(),
            action: "admin".into(),
            granted_by: "console".into(),
            granted_at_ms: 1000,
            expires_at_ms: 2000,
            reason: None,
            params_digest: None,
        };
        assert!(lease.matches(&hex(2), "codex", "host.session.create", "admin", 1500));
        assert!(!lease.matches(&hex(2), "codex", "host.session.create", "admin", 2000));
        assert!(!lease.matches(&hex(3), "codex", "host.session.create", "admin", 1500));
        assert!(!lease.matches(&hex(2), "other", "host.session.create", "admin", 1500));
        assert!(!lease.matches(&hex(2), "codex", "host.session.control", "admin", 1500));
        assert!(!lease.matches(&hex(2), "codex", "host.session.create", "write", 1500));
    }

    #[test]
    fn lease_does_not_bundle_session_targets_and_binds_params_digest() {
        let mut lease = ApprovalLease {
            id: "lease-legacy".into(),
            caller_device: hex(2),
            caller_agent: Some("codex".into()),
            target: "session:*".into(),
            action: "admin".into(),
            granted_by: "console".into(),
            granted_at_ms: 1000,
            expires_at_ms: 5000,
            reason: None,
            params_digest: None,
        };
        // 历史遗留的 "session:*" 不再跨操作通配（仅精确等于 "session:*" 才命中）。
        assert!(!lease.matches(&hex(2), "codex", "host.tokens.request", "admin", 1500));
        assert!(!lease.matches(&hex(2), "codex", "host.session.create", "admin", 1500));

        lease.target = "fs_write".into();
        lease.params_digest = Some("abc123".into());
        assert!(lease.matches_digest(&hex(2), "codex", "fs_write", "admin", Some("abc123"), 1500));
        assert!(!lease.matches_digest(&hex(2), "codex", "fs_write", "admin", Some("def456"), 1500));
        assert!(!lease.matches(&hex(2), "codex", "fs_write", "admin", 1500));
    }
}
