//! Agent 独立身份模型（P5.1b）：**设备身份 ≠ Agent 身份 ≠ 资源身份**。
//!
//! 本模块只定义**策略模型**（数据类型 + 校验），不接线运行时（运行时接入属 P6.2）。
//! 与 `authorization` 模块配合使用：`AgentPrincipal` 是授权上下文的调用方，
//! `ResourcePrincipal` 是被访问的服务/资源。
//!
//! 零信任纪律（ADR-0008 §5）：默认拒绝；Agent 身份必须独立于设备身份，
//! 即使同一设备上运行多个 Agent，每个 Agent 也有独立 principal 与标签。

use mobihop_proto::header::NodeId;
use serde::{Deserialize, Serialize};
use std::fmt;

/// 单个 Agent / 资源 principal 允许的标签数量上限（与 P5.1 节点标签一致）。
pub const MAX_PRINCIPAL_TAGS: usize = 16;
/// 单个标签最大长度。
pub const MAX_TAG_LEN: usize = 64;
/// Agent ID 最大长度。
pub const MAX_AGENT_ID_LEN: usize = 128;
/// 资源 ID 最大长度。
pub const MAX_RESOURCE_ID_LEN: usize = 256;

/// 设备身份：对应一个 MobiHop 节点（NodeId）。
///
/// 设备身份是**宿主**身份，与在其上运行的 Agent 身份严格分离。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DevicePrincipal {
    pub device_id: NodeId,
}

impl DevicePrincipal {
    pub fn new(device_id: NodeId) -> Self {
        Self { device_id }
    }
}

impl fmt::Display for DevicePrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "device:{}", self.device_id)
    }
}

/// 统一调用主体（Phase C）：设备、本机令牌、Agent 三类入口写同一字段。
///
/// 授权策略的主体仍是**设备**：`local-token` 只代表“持有本机 Bearer 的
/// 操作者”，不构成跨设备身份；`agent` 额外带 `device_id`，用于把 Agent
/// 调用归因到承载它的设备。
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Principal {
    /// `device` / `local-token` / `agent`。
    pub kind: String,
    /// 稳定标识：NodeId 十六进制、令牌标签或 `<device>/<agent>`。
    pub id: String,
    /// 所属设备（本机令牌可省略；远端设备与 Agent 必填）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

impl Principal {
    pub fn device(id: impl Into<String>) -> Self {
        let id = id.into();
        Self {
            kind: "device".into(),
            device_id: Some(id.clone()),
            id,
        }
    }

    pub fn local_token(id: impl Into<String>) -> Self {
        Self {
            kind: "local-token".into(),
            id: id.into(),
            device_id: None,
        }
    }

    pub fn agent(agent: &AgentPrincipal) -> Self {
        let device = agent.device.to_string();
        Self {
            kind: "agent".into(),
            id: format!("{device}/{}", agent.agent_id),
            device_id: Some(device),
        }
    }

    /// 校验主体字段：未知 kind、空 id、超长 id 均拒绝（默认拒绝）。
    pub fn validate(&self) -> Result<(), IdentityError> {
        if !matches!(self.kind.as_str(), "device" | "local-token" | "agent") {
            return Err(IdentityError::InvalidPrincipalKind);
        }
        if self.id.is_empty() || self.id.len() > MAX_RESOURCE_ID_LEN {
            return Err(IdentityError::InvalidPrincipalId);
        }
        if let Some(device) = &self.device_id {
            if device.is_empty() || device.len() > MAX_RESOURCE_ID_LEN {
                return Err(IdentityError::InvalidPrincipalDevice);
            }
        }
        Ok(())
    }

    /// 审计/UI 的稳定展示名。
    pub fn display_name(&self) -> String {
        format!("{}:{}", self.kind, self.id)
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind, self.id)
    }
}

/// Agent 身份：在某设备上运行的 Agent 实例，拥有**独立** principal。
///
/// 即使同一设备运行多个 Agent（如 Codex 与 Claude Code），每个 Agent 也有
/// 独立的 `agent_id`、标签集合与授权策略。
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AgentPrincipal {
    /// Agent 唯一 ID（如 `codex-home`、`claude-work`）。
    pub agent_id: String,
    /// 承载该智能体的设备。
    pub device: NodeId,
    /// Agent 种类/来源（如 `codex`、`claude-code`、`custom`），可选。
    pub kind: Option<String>,
    /// Agent 声明的标签（ACL `src_tags` 匹配用）。
    pub tags: Vec<String>,
}

impl AgentPrincipal {
    pub fn new(agent_id: impl Into<String>, device: NodeId) -> Self {
        Self {
            agent_id: agent_id.into(),
            device,
            kind: None,
            tags: Vec::new(),
        }
    }

    pub fn with_kind(mut self, kind: impl Into<String>) -> Self {
        self.kind = Some(kind.into());
        self
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    /// 校验 Agent principal 的字段合法性。
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.agent_id.is_empty() || self.agent_id.len() > MAX_AGENT_ID_LEN {
            return Err(IdentityError::InvalidAgentId);
        }
        if self.tags.len() > MAX_PRINCIPAL_TAGS {
            return Err(IdentityError::TooManyTags);
        }
        for t in &self.tags {
            if t.is_empty() || t.len() > MAX_TAG_LEN {
                return Err(IdentityError::InvalidTag);
            }
        }
        if let Some(k) = &self.kind {
            if k.is_empty() || k.len() > MAX_AGENT_ID_LEN {
                return Err(IdentityError::InvalidAgentKind);
            }
        }
        Ok(())
    }

    /// 稳定的限定名：`<device>/<agent>`。
    pub fn qualified(&self) -> String {
        format!("{}/{}", self.device, self.agent_id)
    }

    /// 该 Agent 是否具备某标签（全部匹配语义由调用方组合）。
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    /// 该 Agent 是否包含 `required` 中的**所有**标签（fail-closed：缺任一即 false）。
    pub fn has_all_tags(&self, required: &[String]) -> bool {
        required.iter().all(|t| self.tags.iter().any(|x| x == t))
    }
}

/// 资源 / 服务身份：被智能体访问的目标（工具、文件、API 端点等）。
///
/// 资源身份独立于设备与 Agent：同一资源可被多个智能体访问，
/// 资源的所有者（`owner_device`）可与调用方不同。
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourcePrincipal {
    /// 资源唯一 ID（如工具限定名 `home-win11__fs_read`、文件路径、API 名）。
    pub resource_id: String,
    /// 资源所有者设备（可选；None 表示无明确所有者/全局资源）。
    pub owner_device: Option<NodeId>,
    /// 资源种类：`tool` / `file` / `api` / `service` 等。
    pub kind: String,
    /// 资源声明的标签（用于策略匹配）。
    pub tags: Vec<String>,
}

impl ResourcePrincipal {
    pub fn new(resource_id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            resource_id: resource_id.into(),
            owner_device: None,
            kind: kind.into(),
            tags: Vec::new(),
        }
    }

    pub fn with_owner(mut self, dev: NodeId) -> Self {
        self.owner_device = Some(dev);
        self
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.resource_id.is_empty() || self.resource_id.len() > MAX_RESOURCE_ID_LEN {
            return Err(IdentityError::InvalidResourceId);
        }
        if self.kind.is_empty() {
            return Err(IdentityError::InvalidResourceKind);
        }
        if self.tags.len() > MAX_PRINCIPAL_TAGS {
            return Err(IdentityError::TooManyTags);
        }
        for t in &self.tags {
            if t.is_empty() || t.len() > MAX_TAG_LEN {
                return Err(IdentityError::InvalidTag);
            }
        }
        Ok(())
    }
}

/// 身份校验错误。
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("invalid agent id")]
    InvalidAgentId,
    #[error("invalid agent kind")]
    InvalidAgentKind,
    #[error("too many tags")]
    TooManyTags,
    #[error("invalid tag")]
    InvalidTag,
    #[error("invalid resource id")]
    InvalidResourceId,
    #[error("invalid resource kind")]
    InvalidResourceKind,
    #[error("invalid principal kind")]
    InvalidPrincipalKind,
    #[error("invalid principal id")]
    InvalidPrincipalId,
    #[error("invalid principal device")]
    InvalidPrincipalDevice,
}

/// Agent 与设备的绑定记录（运行时注册时产生；模型层仅定义形状）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentBinding {
    pub agent: AgentPrincipal,
    pub bound_at_ms: u64,
}

impl AgentBinding {
    pub fn new(agent: AgentPrincipal, now_ms: u64) -> Self {
        Self {
            agent,
            bound_at_ms: now_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::header::NodeId;

    fn dev() -> NodeId {
        NodeId([1, 2, 3, 4, 5, 6, 7, 8])
    }

    #[test]
    fn agent_principal_validate_ok() {
        let a = AgentPrincipal::new("codex-home", dev()).with_tags(vec!["admin".into()]);
        assert!(a.validate().is_ok());
        assert!(a.has_tag("admin"));
        assert!(a.has_all_tags(&["admin".into()]));
        assert!(!a.has_all_tags(&["admin".into(), "guest".into()]));
    }

    #[test]
    fn agent_principal_rejects_empty_id() {
        let a = AgentPrincipal::new("", dev());
        assert_eq!(a.validate(), Err(IdentityError::InvalidAgentId));
    }

    #[test]
    fn agent_principal_rejects_too_many_tags() {
        let tags = (0..=MAX_PRINCIPAL_TAGS).map(|i| format!("t{i}")).collect();
        let a = AgentPrincipal::new("a", dev()).with_tags(tags);
        assert_eq!(a.validate(), Err(IdentityError::TooManyTags));
    }

    #[test]
    fn agent_principal_rejects_bad_tag() {
        let a = AgentPrincipal::new("a", dev()).with_tags(vec![String::new()]);
        assert_eq!(a.validate(), Err(IdentityError::InvalidTag));
    }

    #[test]
    fn resource_principal_validate() {
        let r = ResourcePrincipal::new("home__fs_read", "tool").with_owner(dev());
        assert!(r.validate().is_ok());
        let bad = ResourcePrincipal::new("", "tool");
        assert_eq!(bad.validate(), Err(IdentityError::InvalidResourceId));
        let bad2 = ResourcePrincipal::new("x", "");
        assert_eq!(bad2.validate(), Err(IdentityError::InvalidResourceKind));
    }

    #[test]
    fn device_principal_display() {
        let d = DevicePrincipal::new(dev());
        assert!(d.to_string().starts_with("device:"));
    }

    #[test]
    fn qualified_name() {
        let a = AgentPrincipal::new("codex", dev());
        assert!(a.qualified().contains("codex"));
    }

    #[test]
    fn unified_principal_carries_device_and_validates() {
        let device = Principal::device(dev().to_string());
        assert_eq!(device.kind, "device");
        assert!(device.validate().is_ok());

        let local = Principal::local_token("local-bearer");
        assert!(local.device_id.is_none());
        assert!(local.validate().is_ok());

        let agent = Principal::agent(&AgentPrincipal::new("codex", dev()));
        assert_eq!(agent.kind, "agent");
        assert_eq!(agent.device_id.as_deref(), Some(dev().to_string().as_str()));
        assert!(agent.validate().is_ok());

        let unknown = Principal {
            kind: "root".into(),
            id: "x".into(),
            device_id: None,
        };
        assert_eq!(unknown.validate(), Err(IdentityError::InvalidPrincipalKind));
    }
}
