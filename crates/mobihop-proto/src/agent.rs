//! Harmony H1：Agent 能力宣告与 Agent RPC 帧类型（协议层）。
//!
//! 包含能力宣告、签名基线与 `0x07` 报文类型，采用零信任策略基线。
//!
//! 洁净室声明：本文档的协议形状依据 **MCP 公开规范**（JSON-RPC 2.0 形状、
//! `tools/list` / `tools/call` 方法名）与本项目自研线速协议，**未复制**任何第三方源码。
//!
//! 分两层：
//! 1. **能力宣告**（[`AgentCapabilityDescriptor`]）—— 随签名描述符全网 Gossip 同步，
//!    纳入 Ed25519 签名基线（伪造 / 篡改直接拒绝）；
//! 2. **Agent RPC 帧**（[`AgentRpcFrame`]）—— `0x07 AgentRpcStream` 的载荷，
//!    **E2E 加密**（与 `0x04 Data` 同纪律），中继只转发密文。

use serde::{Deserialize, Serialize};

use crate::header::NodeId;

// ---------------------------------------------------------------------------
// 0. 请求 ID（JSON-RPC 2.0 允许字符串或数字）
// ---------------------------------------------------------------------------

/// JSON-RPC 2.0 的请求 ID。
///
/// **规范允许字符串或数字**（「MUST contain a String, Number, or NULL」）；
/// MCP 客户端（Claude Code / Cursor / Cline）**两种都用过** ——
/// 早期实现用数字 ID，后续版本改用字符串。故此处用枚举覆盖两种，
/// 避免遇到字符串 ID 的真实客户端时**解析失败**。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrNumber {
    /// 字符串 ID。
    Str(String),
    /// 数字 ID。
    Num(u64),
}

impl Default for StringOrNumber {
    /// 缺省 = 数字 0（「无法解析时的占位 ID」）。
    fn default() -> Self {
        StringOrNumber::Num(0)
    }
}

impl StringOrNumber {
    /// 数值形式（字符串则取其长度 —— 仅用于需要数值排序的场景）。
    pub fn as_num(&self) -> u64 {
        match self {
            StringOrNumber::Str(s) => s.len() as u64,
            StringOrNumber::Num(n) => *n,
        }
    }

    /// 字符串形式。
    pub fn as_str(&self) -> String {
        match self {
            StringOrNumber::Str(s) => s.clone(),
            StringOrNumber::Num(n) => n.to_string(),
        }
    }
}

impl From<u64> for StringOrNumber {
    fn from(n: u64) -> Self {
        StringOrNumber::Num(n)
    }
}

impl From<String> for StringOrNumber {
    fn from(s: String) -> Self {
        StringOrNumber::Str(s)
    }
}

/// 与数字比较（字符串 ID 与数字**永不相等**）—— 便于调用方直接
/// `assert_eq!(frame.request_id(), 7)`。
impl PartialEq<u64> for StringOrNumber {
    fn eq(&self, other: &u64) -> bool {
        matches!(self, StringOrNumber::Num(n) if n == other)
    }
}

/// `&StringOrNumber == u64`（Rust 不会为自定义 trait 自动加引用 ⇒ 显式实现）。
impl PartialEq<u64> for &StringOrNumber {
    fn eq(&self, other: &u64) -> bool {
        matches!(self, StringOrNumber::Num(n) if n == other)
    }
}

impl PartialEq<&u64> for StringOrNumber {
    fn eq(&self, other: &&u64) -> bool {
        matches!(self, StringOrNumber::Num(n) if n == *other)
    }
}

impl PartialEq<StringOrNumber> for u64 {
    fn eq(&self, other: &StringOrNumber) -> bool {
        other == self
    }
}

// ---------------------------------------------------------------------------
// 1. 能力宣告（随签名描述符同步）
// ---------------------------------------------------------------------------

/// 工具权限级别（零信任策略的可机读分级）。
///
/// 与可行性分析第六部分的默认策略表一一对应，**从低到高**排列，
/// 便于「只允许权限 ≤ 阈值」这类策略比较（[`Ord`]）。
///
/// | 级别 | 对应默认策略 | 典型操作 |
/// |---|---|---|
/// | [`Read`](ToolPermission::Read) | 允许 / 按授权允许 | 查看设备与 Agent 状态、查看授权项目文件、查看任务日志、读取项目代码 |
/// | [`Write`](ToolPermission::Write) | 用户授权后允许 | 修改项目文件 |
/// | [`Execute`](ToolPermission::Execute) | 限定工作区与命令策略 | 执行普通命令 |
/// | [`Dangerous`](ToolPermission::Dangerous) | 必须人工审批 / 本机管理员授权 / 默认禁止 | 删除目录、修改系统网络与防火墙、提取凭据 |
///
/// 注：可行性分析把「读取项目代码」单列为「按授权允许」，但**更细的授权粒度由
/// 目标设备上的权限引擎负责**（`allowed_dirs` / 命令策略）；本级别只是
/// **网络侧可见的能力标签**，故与「查看授权项目文件」同归 [`Read`]。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolPermission {
    /// 只读（状态 / 日志 / 已授权文件 / 项目代码）。
    Read,
    /// 写入项目文件（需用户授权）。
    Write,
    /// 执行命令（限定工作区与命令策略）。
    Execute,
    /// 高危（必须人工审批 / 本机管理员授权；提取凭据默认禁止）。
    Dangerous,
}

impl ToolPermission {
    /// 是否为高危（需人工审批或本机管理员授权）。
    pub fn is_dangerous(self) -> bool {
        matches!(self, Self::Dangerous)
    }

    /// 是否只读（不改变远端状态）。
    pub fn is_read_only(self) -> bool {
        matches!(self, Self::Read)
    }

    /// 稳定的字符串标签（用于审计与前端展示）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
            Self::Dangerous => "dangerous",
        }
    }
}

/// 节点暴露的一个工具。
///
/// **不带参数 schema**（G-3 修正）：schema 很啰嗦，放进 gossip 描述符会把描述符撑过
/// 边缘房间单帧上限（真机实测 1400 字节），导致跨设备互相发现不了；
/// schema 改由调用方经 `tools/schemas` RPC 按需取回。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExposedTool {
    /// 工具名（如 `fs_read`、`shell_exec`）—— 聚合命名空间用 `<node_alias>__<tool_name>`。
    pub name: String,
    /// 简述（人类可读）。
    pub description: String,
    /// 权限级别。
    pub permission: ToolPermission,
}

impl ExposedTool {
    /// 构造工具条目。
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        permission: ToolPermission,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            permission,
        }
    }
}

/// Agent 能力宣告（随签名描述符全网同步）。
///
/// 该结构被 `NodeDescriptor` 的
/// `agent_capabilities: Option<AgentCapabilityDescriptor>` 承载，
/// **纳入 Ed25519 签名基线** —— 任何字段被篡改都会导致验签失败。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCapabilityDescriptor {
    /// 人类可读设备别名（如 `home-win11`）。
    pub node_alias: String,
    /// 操作系统 / 架构（如 `windows-x86_64`、`linux-aarch64`）。
    pub os_arch: String,
    /// 暴露的工具清单（工具名 + 简述 + 权限级别）。
    pub exposed_tools: Vec<ExposedTool>,
    /// 独立 Agent 服务的内部监听端点（仅本机 / 私网可达时填写）。
    pub a2a_endpoint: Option<String>,
}

impl AgentCapabilityDescriptor {
    /// 构造空宣告。
    pub fn new(node_alias: impl Into<String>, os_arch: impl Into<String>) -> Self {
        Self {
            node_alias: node_alias.into(),
            os_arch: os_arch.into(),
            exposed_tools: Vec::new(),
            a2a_endpoint: None,
        }
    }

    /// 追加一个工具。
    pub fn with_tool(mut self, tool: ExposedTool) -> Self {
        self.exposed_tools.push(tool);
        self
    }

    /// 设置 A2A 端点。
    pub fn with_a2a_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.a2a_endpoint = endpoint;
        self
    }

    /// 聚合命名空间前缀（工具全名由调用方拼成 `<alias>__<tool>`）。
    pub fn namespace(&self) -> &str {
        &self.node_alias
    }

    /// 按名字查找工具。
    pub fn tool(&self, name: &str) -> Option<&ExposedTool> {
        self.exposed_tools.iter().find(|t| t.name == name)
    }
}

// ---------------------------------------------------------------------------
// 2. Agent RPC 帧（0x07 载荷）
// ---------------------------------------------------------------------------

/// Agent RPC 请求（JSON-RPC 2.0 形状）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRpcRequest {
    /// 请求 ID（回显于响应；跨设备转发时保持不变）。
    pub id: StringOrNumber,
    /// 方法名（`tools/list`、`tools/call`、`stream/chunk` 等）。
    pub method: String,
    /// 方法参数（JSON 值）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

/// Agent RPC 成功响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRpcResponse {
    /// 对应请求的 ID。
    pub id: StringOrNumber,
    /// 结果值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

/// Agent RPC 错误。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRpcError {
    /// 对应请求的 ID（无法解析时为 0）。
    #[serde(default)]
    pub id: StringOrNumber,
    /// JSON-RPC 2.0 风格错误码。
    pub code: i64,
    /// 错误消息。
    pub message: String,
    /// 可选数据（调试信息）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl AgentRpcError {
    /// JSON-RPC 2.0 标准错误码：解析错误。
    pub const PARSE_ERROR: i64 = -32700;
    /// JSON-RPC 2.0 标准错误码：无效请求。
    pub const INVALID_REQUEST: i64 = -32600;
    /// JSON-RPC 2.0 标准错误码：方法不存在。
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// JSON-RPC 2.0 标准错误码：参数无效。
    pub const INVALID_PARAMS: i64 = -32602;
    /// JSON-RPC 2.0 标准错误码：内部错误。
    pub const INTERNAL_ERROR: i64 = -32603;
    /// 权限不足（零信任策略拒绝）。
    pub const PERMISSION_DENIED: i64 = -32000;
    /// 目标节点没有 Agent 端点。
    pub const NO_AGENT_ENDPOINT: i64 = -32001;

    /// 构造错误。
    pub fn new(id: impl Into<StringOrNumber>, code: i64, message: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            code,
            message: message.into(),
            data: None,
        }
    }
}

/// 流式分块（长任务的增量输出）。
///
/// **可辨识的帧类型**：不靠 JSON 内容猜测是否为分块 —— 帧枚举的
/// [`StreamChunk`](AgentRpcFrame::StreamChunk) 变体即标识。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRpcChunk {
    /// 所属请求的 ID。
    pub id: StringOrNumber,
    /// 序号（0 起递增，用于重组）。
    pub seq: u64,
    /// 是否为该流的最后一块。
    pub done: bool,
    /// 本块内容。
    pub data: serde_json::Value,
}

/// `0x07 AgentRpcStream` 的帧类型（载荷）。
///
/// 用**枚举**而非裸 JSON，使「这是请求 / 响应 / 分块 / 错误」在**帧类型层面**可辨识
/// （JSON-RPC 2.0 的通知式 `stream/chunk` 仍以 JSON 形状表达，便于与 MCP 对接）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRpcFrame {
    /// 请求（期望一个对应响应）。
    Request(AgentRpcRequest),
    /// 成功响应。
    Response(AgentRpcResponse),
    /// 流式分块（可多次，最后一块 `done = true`）。
    StreamChunk(AgentRpcChunk),
    /// 错误响应。
    Error(AgentRpcError),
}

impl AgentRpcFrame {
    /// 构造请求帧。
    pub fn request(
        id: impl Into<StringOrNumber>,
        method: impl Into<String>,
        params: Option<serde_json::Value>,
    ) -> Self {
        Self::Request(AgentRpcRequest {
            id: id.into(),
            method: method.into(),
            params,
        })
    }

    /// 构造响应帧。
    pub fn response(id: impl Into<StringOrNumber>, result: serde_json::Value) -> Self {
        Self::Response(AgentRpcResponse {
            id: id.into(),
            result: Some(result),
        })
    }

    /// 构造分块帧。
    pub fn chunk(
        id: impl Into<StringOrNumber>,
        seq: u64,
        done: bool,
        data: serde_json::Value,
    ) -> Self {
        Self::StreamChunk(AgentRpcChunk {
            id: id.into(),
            seq,
            done,
            data,
        })
    }

    /// 构造错误帧。
    pub fn error(id: impl Into<StringOrNumber>, code: i64, message: impl Into<String>) -> Self {
        Self::Error(AgentRpcError::new(id.into(), code, message))
    }

    /// 帧携带的请求 ID（用于匹配响应 / 归组分块）。
    pub fn request_id(&self) -> &StringOrNumber {
        match self {
            Self::Request(r) => &r.id,
            Self::Response(r) => &r.id,
            Self::StreamChunk(c) => &c.id,
            Self::Error(e) => &e.id,
        }
    }

    /// 是否为流式分块帧。
    pub fn is_chunk(&self) -> bool {
        matches!(self, Self::StreamChunk(_))
    }

    /// 是否为请求帧。
    pub fn is_request(&self) -> bool {
        matches!(self, Self::Request(_))
    }

    /// 是否为响应帧（成功或错误）。
    pub fn is_response(&self) -> bool {
        matches!(self, Self::Response(_) | Self::Error(_))
    }

    /// 错误的 JSON-RPC 错误码（仅错误帧）。
    pub fn error_code(&self) -> Option<i64> {
        match self {
            Self::Error(e) => Some(e.code),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 3. 工具聚合命名空间
// ---------------------------------------------------------------------------

/// 命名空间分隔符。
pub const NAMESPACE_SEP: &str = "__";

/// 校验并规范化 alias / 工具名的字符集（只允许 `[A-Za-z0-9_-]`）。
///
/// 返回 `None` 表示名称**非法** —— 非法名不得进入聚合结果（否则可能造成路由歧义
/// 或目录穿越式的作用域混淆）。
///
/// **额外约束**：名字**不得含命名空间分隔符 `__`** —— 否则 `alias__tool` 的解析
/// 会产生歧义（`a__b__c` 到底是 alias=`a` tool=`b__c` 还是 alias=`a__b` tool=`c`）。
/// 分隔符**只**由聚合器插入。
pub fn sanitize_component(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    if trimmed.contains(NAMESPACE_SEP) {
        return None;
    }
    Some(trimmed.to_string())
}

/// 构造带命名空间的工具名 `<alias>__<tool>`。
///
/// 两侧都必须通过 [`sanitize_component`]；任一非法则返回 `None`。
pub fn qualified_tool_name(node_alias: &str, tool_name: &str) -> Option<String> {
    let a = sanitize_component(node_alias)?;
    let t = sanitize_component(tool_name)?;
    Some(format!("{a}{NAMESPACE_SEP}{t}"))
}

/// 由聚合名反解出节点别名与工具名（`None` 表示格式不合法）。
///
/// 额外要求：分隔符**只出现一次**（否则解析有歧义）。
pub fn split_qualified_tool_name(qualified: &str) -> Option<(&str, &str)> {
    let (alias, tool) = qualified.split_once(NAMESPACE_SEP)?;
    if tool.contains(NAMESPACE_SEP) {
        return None;
    }
    Some((alias, tool))
}

/// 聚合某节点的已宣告工具（`None` = 该节点未宣告 Agent 能力 → 不出现在聚合结果中）。
pub fn aggregate_tools(caps: Option<&AgentCapabilityDescriptor>) -> Vec<(&str, &ExposedTool)> {
    match caps {
        Some(c) => c
            .exposed_tools
            .iter()
            .map(|t| (c.node_alias.as_str(), t))
            .collect(),
        None => Vec::new(),
    }
}

/// 目标节点的 NodeId（用于把 Agent RPC 帧路由到远端 Agent 端点）。
///
/// 协议层不关心「Agent 在哪台机器上」，只关心「发往哪个 NodeId」——
/// 跨节点转发与本地交付由数据面 / 节点层负责。
pub type AgentTarget = NodeId;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_ordering_is_from_low_to_high() {
        assert!(ToolPermission::Read < ToolPermission::Write);
        assert!(ToolPermission::Write < ToolPermission::Execute);
        assert!(ToolPermission::Execute < ToolPermission::Dangerous);
    }

    #[test]
    fn permission_classification() {
        assert!(ToolPermission::Read.is_read_only());
        assert!(!ToolPermission::Write.is_read_only());
        assert!(ToolPermission::Dangerous.is_dangerous());
        assert!(!ToolPermission::Execute.is_dangerous());
    }

    #[test]
    fn qualified_name_roundtrip() {
        let q = qualified_tool_name("home_win11", "fs_read").expect("合法名");
        assert_eq!(q, "home_win11__fs_read");
        let (alias, tool) = split_qualified_tool_name(&q).expect("应可解析");
        assert_eq!(alias, "home_win11");
        assert_eq!(tool, "fs_read");
    }

    #[test]
    fn illegal_names_are_rejected() {
        for bad in ["", "  ", "a__b", "a b", "a/b", "a.b", "../x"] {
            assert!(
                qualified_tool_name("alias", bad).is_none(),
                "应拒绝工具名: {bad:?}"
            );
            assert!(
                qualified_tool_name(bad, "tool").is_none(),
                "应拒绝别名: {bad:?}"
            );
        }
        // 分隔符只允许出现一次。
        assert!(split_qualified_tool_name("a__b__c").is_none());
        assert!(split_qualified_tool_name("no_separator").is_none());
    }

    #[test]
    fn aggregate_skips_nodes_without_capabilities() {
        let caps = AgentCapabilityDescriptor::new("n1", "linux-x86_64")
            .with_tool(ExposedTool::new("fs_read", "读文件", ToolPermission::Read));
        let agg = aggregate_tools(Some(&caps));
        assert_eq!(agg.len(), 1);
        assert_eq!(agg[0].0, "n1");
        assert_eq!(agg[0].1.name, "fs_read");
        // 未宣告 → 不出现在聚合结果中。
        assert!(aggregate_tools(None).is_empty());
    }
}
