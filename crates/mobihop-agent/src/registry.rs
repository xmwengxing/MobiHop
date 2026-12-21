//! 工具注册表与能力宣告（Harmony H1）。
//!
//! 依据：[开发指令](../docs/MobiHop%20远程agent协同模块开发指令.md) §4.2 第 1 条
//! 「动态工具聚合：当本地 Agent 发送 `tools/list` 请求时，自动读取本地路由表中的
//! 所有在线节点能力，将远端工具以 `<node_alias>__<tool_name>` 命名空间聚合返回」。
//!
//! **类型来源**：能力宣告与工具类型**直接复用协议层**（`mobihop-proto`）的定义
//! —— 这样 Gossip 同步的字节与本地聚合用的类型**天然一致**，不会漂移成两套。
//! 仅保留「聚合视图」相关的本地类型（[`FederatedTool`] / [`Federation`]）。
//!
//! **命名规范**：`<node_alias>__<tool_name>`，alias 与 tool 名都做**字符白名单过滤**
//! （只允许 `[A-Za-z0-9_-]`），避免分隔符注入导致路由歧义。

use serde::{Deserialize, Serialize};

pub use mobihop_proto::agent::{
    qualified_tool_name as namespaced, sanitize_component,
    split_qualified_tool_name as parse_namespaced, AgentCapabilityDescriptor, ExposedTool,
    ToolPermission, NAMESPACE_SEP,
};

/// 聚合后的工具条目（供 `tools/list` 返回）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FederatedTool {
    /// 完整命名空间名 `<alias>__<tool>`。
    pub name: String,
    /// 简述（可能带上来源节点）。
    pub description: String,
    /// 权限级别。
    pub permission: ToolPermission,
    /// 来源节点别名。
    pub node_alias: String,
    /// **MCP 规范要求的** JSON Schema（参数形状）。
    ///
    /// ⚠️ 缺失会让 MCP 客户端在 schema 校验阶段直接判定该 server 不可用
    /// （opencode 报 "Failed to get tools"）。见 [`tool_input_schema`]。
    pub input_schema: serde_json::Value,
}

/// 内置工具的 JSON Schema（按**工具名**查）。
///
/// **为什么需要**：MCP 规范要求 `tools/list` 的每个工具条目都带
/// `inputSchema`（JSON Schema 对象）。缺失时，MCP 客户端的 schema 校验
/// 会让**整个 server** 被判为不可用（opencode 报 "Failed to get tools"），
/// 一个工具都不用不了。
///
/// 远端节点的 `ExposedTool` 不携带 schema，故按**工具名**推导；
/// 未知的远端工具退化为宽松的对象 schema（不限制额外字段）。
pub fn tool_input_schema(name: &str) -> serde_json::Value {
    let s = |d: &str| serde_json::json!({ "type": "string", "description": d });
    let strict = |d: &str, props: serde_json::Value| {
        serde_json::json!({
            "type": "object",
            "description": d,
            "properties": props,
            "additionalProperties": false,
        })
    };
    match name {
        "fs_read" => strict(
            "读取授权目录内的文件",
            serde_json::json!({
                "path": s("目标文件路径（须在授权目录内）") ,
                "offset": {
                    "type": "integer",
                    "description": "读取起始偏移（字节，缺省从 0 开始）",
                    "minimum": 0,
                },
                "limit": {
                    "type": "integer",
                    "description": "本次读取的字节数上限（缺省为工具输出上限）",
                    "minimum": 1,
                },
            }),
        ),
        "fs_write" => strict(
            "写入授权目录内的文件",
            serde_json::json!({
                "path": s("目标文件路径（须在授权目录内）"),
                "content": s("写入内容"),
            }),
        ),
        "fs_search" => strict(
            "在授权目录内按文件名检索",
            serde_json::json!({
                "pattern": s("文件名匹配模式"),
                "path": s("检索根目录（须在授权目录内）"),
            }),
        ),
        "shell_exec" => strict(
            "在授权目录内执行受限命令",
            serde_json::json!({
                "command": s("要执行的命令"),
                "path": s("工作目录（须在授权目录内）"),
            }),
        ),
        "clipboard_sync" => strict("剪贴板同步", serde_json::json!({ "text": s("剪贴板文本") })),
        _ => serde_json::json!({
            "type": "object",
            "description": "由远端节点暴露的工具",
            "properties": {},
        }),
    }
}

/// 工具注册表（本地节点暴露哪些工具）。
#[derive(Clone, Debug, Default)]
pub struct ToolRegistry {
    tools: Vec<ExposedTool>,
}

impl ToolRegistry {
    /// 空注册表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册一个工具（**非法名会被拒绝**）。
    pub fn register(
        &mut self,
        name: &str,
        description: impl Into<String>,
        permission: ToolPermission,
    ) -> bool {
        let Some(name) = sanitize_component(name) else {
            return false;
        };
        if self.tools.iter().any(|t| t.name == name) {
            return false;
        }
        self.tools.push(ExposedTool {
            name,
            description: sanitize_description(&description.into()),
            permission,
        });
        true
    }

    /// 已注册工具。
    pub fn tools(&self) -> &[ExposedTool] {
        &self.tools
    }

    /// 注销一个工具（插件停用/卸载/升级时回收）。返回是否真的删掉了。
    ///
    /// 名字先按注册时的同一套白名单规整，避免“注册成功但删不掉”。
    pub fn remove(&mut self, name: &str) -> bool {
        let Some(name) = sanitize_component(name) else {
            return false;
        };
        let before = self.tools.len();
        self.tools.retain(|tool| tool.name != name);
        self.tools.len() != before
    }

    /// 是否已注册（用于插件对账时判断工具是否还在）。
    pub fn contains(&self, name: &str) -> bool {
        sanitize_component(name).is_some_and(|name| self.tools.iter().any(|t| t.name == name))
    }

    /// 生成本节点的能力宣告。
    pub fn capability(&self, node_alias: &str, os_arch: &str) -> Option<AgentCapabilityDescriptor> {
        let alias = sanitize_component(node_alias)?;
        if self.tools.is_empty() {
            return None;
        }
        Some(AgentCapabilityDescriptor {
            node_alias: alias,
            os_arch: os_arch.to_string(),
            exposed_tools: self.tools.clone(),
            a2a_endpoint: None,
        })
    }
}

/// 远端描述限长并去控制字符，避免协议描述被用于界面或提示词注入。
pub fn sanitize_description(description: &str) -> String {
    let mut out: String = description
        .chars()
        .filter(|ch| !ch.is_control())
        .take(256)
        .collect();
    if out.trim().is_empty() {
        out = "未提供说明".into();
    }
    out
}

/// 工具联邦聚合器：把多个节点的能力聚合成一个命名空间工具表。
#[derive(Clone, Debug, Default)]
pub struct Federation {
    /// 节点能力 → 工具。
    nodes: Vec<AgentCapabilityDescriptor>,
}

/// B-1（D3 渐进）：解析**远端**节点别名 —— 优先能力宣告里的 `node_alias`，
/// 缺失 / 非法时回退签名描述符的设备名（`descriptor.alias`）。
///
/// 混合版本网格里旧节点可能不带能力宣告、或宣告里的别名不合规范；回退保证
/// 「设备列表里看得到的名字」与「工具前缀 / 策略 target 前缀」始终一致。
/// 两者都非法时返回 `None`（该节点不进聚合表）。
pub fn resolve_remote_alias(cap_alias: &str, descriptor_alias: Option<&str>) -> Option<String> {
    if let Some(alias) = sanitize_component(cap_alias) {
        return Some(alias);
    }
    descriptor_alias.and_then(sanitize_component)
}

impl Federation {
    /// 空聚合器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 加入一个节点的在线能力。
    pub fn add_node(&mut self, cap: AgentCapabilityDescriptor) {
        // alias 非法 → 整个节点不进入聚合（宁缺毋滥）。
        if sanitize_component(&cap.node_alias).is_none() {
            return;
        }
        self.nodes.retain(|c| c.node_alias != cap.node_alias);
        self.nodes.push(cap);
    }

    /// 移除一个节点（掉线）。
    pub fn remove_node(&mut self, alias: &str) {
        self.nodes.retain(|c| c.node_alias != alias);
    }

    /// 当前参与的节点数。
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// 当前参与的节点别名列表。
    pub fn node_aliases(&self) -> Vec<String> {
        self.nodes.iter().map(|c| c.node_alias.clone()).collect()
    }

    /// 聚合出的工具列表（按 `alias__tool` 排序，保证结果稳定）。
    ///
    /// `overrides`：`alias → (工具名 → schema)`，由调用方按需从远端取回后传入
    /// （描述符里不带 schema，见 `McpBridge::set_remote_schemas`）。
    pub fn federated_tools_with(
        &self,
        overrides: &std::collections::HashMap<
            String,
            std::collections::HashMap<String, serde_json::Value>,
        >,
    ) -> Vec<FederatedTool> {
        let mut out = Vec::new();
        for node in &self.nodes {
            for tool in &node.exposed_tools {
                let Some(full) = namespaced(&node.node_alias, &tool.name) else {
                    continue;
                };
                out.push(FederatedTool {
                    name: full,
                    description: sanitize_description(&format!(
                        "{}：{}",
                        node.node_alias, tool.description
                    )),
                    permission: tool.permission,
                    node_alias: node.node_alias.clone(),
                    // G-3：schema 由调用方按需取回后注入（见 `McpBridge::set_remote_schemas`）；
                    // 描述符里**不带** schema —— 带了就撑爆边缘房间单帧上限。
                    // 这里先用调用方给的覆盖值，没有再按工具名推导（兼容旧行为）。
                    input_schema: overrides
                        .get(&node.node_alias)
                        .and_then(|schemas| schemas.get(&tool.name).cloned())
                        .unwrap_or_else(|| tool_input_schema(&tool.name)),
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// 聚合出的工具列表（无 schema 覆盖；等价于 `federated_tools_with(&Default::default())`）。
    pub fn federated_tools(&self) -> Vec<FederatedTool> {
        self.federated_tools_with(&Default::default())
    }

    /// 查找某个命名空间工具对应的目标节点别名与工具名。
    ///
    /// 返回 `(&str, &str)`（借用内部数据，避免多余分配）。
    pub fn resolve<'a>(&'a self, full_name: &'a str) -> Option<(&'a str, &'a str)> {
        let (alias, tool) = parse_namespaced(full_name)?;
        let node = self.nodes.iter().find(|c| c.node_alias == alias)?;
        if !node.exposed_tools.iter().any(|t| t.name == tool) {
            return None;
        }
        Some((alias, tool))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(alias: &str, tools: &[(&str, ToolPermission)]) -> AgentCapabilityDescriptor {
        AgentCapabilityDescriptor {
            node_alias: alias.into(),
            os_arch: "linux-x86_64".into(),
            exposed_tools: tools
                .iter()
                .map(|(n, p)| ExposedTool {
                    name: (*n).into(),
                    description: format!("{n} desc"),
                    permission: *p,
                })
                .collect(),
            a2a_endpoint: None,
        }
    }

    #[test]
    fn namespaced_name_format() {
        assert_eq!(
            namespaced("home_win11", "shell_exec").unwrap(),
            "home_win11__shell_exec"
        );
    }

    /// G-3：调用方按需取回的 schema 优先（`federated_tools_with`）；
    /// 没有覆盖值时按工具名推导（兼容旧行为）。
    #[test]
    fn federation_prefers_fetched_schema_and_falls_back_by_name() {
        let mut f = Federation::new();
        let declared = serde_json::json!({
            "type": "object",
            "properties": { "query": { "type": "string" } },
            "required": ["query"],
        });
        f.add_node(AgentCapabilityDescriptor {
            node_alias: "plugin_node".into(),
            os_arch: "linux-x86_64".into(),
            exposed_tools: vec![
                ExposedTool::new("vendor_search", "厂商检索", ToolPermission::Read),
                ExposedTool::new("fs_read", "读文件", ToolPermission::Read),
            ],
            a2a_endpoint: None,
        });
        let mut overrides = std::collections::HashMap::new();
        let mut per_node = std::collections::HashMap::new();
        per_node.insert("vendor_search".to_string(), declared.clone());
        overrides.insert("plugin_node".to_string(), per_node);
        let tools = f.federated_tools_with(&overrides);
        let vendor = tools
            .iter()
            .find(|t| t.name == "plugin_node__vendor_search")
            .expect("插件工具必须在聚合表里");
        assert_eq!(vendor.input_schema, declared, "必须用按需取回的 schema");
        let builtin = tools
            .iter()
            .find(|t| t.name == "plugin_node__fs_read")
            .expect("内置工具必须在聚合表里");
        assert_eq!(
            builtin.input_schema,
            tool_input_schema("fs_read"),
            "没有覆盖值时按工具名推导"
        );
    }

    /// G-3 修正：描述符**不带** schema（带了就撑爆边缘房间单帧上限）——
    /// 序列化结果里不得出现 `inputSchema` 字段。
    #[test]
    fn exposed_tool_never_carries_a_schema_in_the_descriptor() {
        let old: ExposedTool = serde_json::from_value(serde_json::json!({
            "name": "fs_read",
            "description": "读文件",
            "permission": "read"
        }))
        .unwrap();
        let text = serde_json::to_string(&old).unwrap();
        assert!(
            !text.contains("inputSchema") && !text.contains("input_schema"),
            "能力宣告不得携带 schema: {text}"
        );
        let back: ExposedTool = serde_json::from_str(&text).unwrap();
        assert_eq!(back, old);
    }

    #[test]
    fn illegal_names_are_rejected() {
        // 含分隔符、空格、路径分隔符、点号 → 全部拒绝。
        for bad in ["", "  ", "a__b", "a b", "a/b", "a.b", "../x"] {
            assert!(namespaced("alias", bad).is_none(), "应拒绝: {bad:?}");
            assert!(sanitize_component("alias").is_some());
        }
        assert!(namespaced("bad/alias", "tool").is_none());
        assert!(namespaced("alias", "bad/tool").is_none());
    }

    #[test]
    fn federation_aggregates_with_namespace() {
        let mut f = Federation::new();
        f.add_node(cap("home_win11", &[("fs_read", ToolPermission::Read)]));
        f.add_node(cap(
            "cloud_ubuntu",
            &[("shell_exec", ToolPermission::Execute)],
        ));
        let tools = f.federated_tools();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].name, "cloud_ubuntu__shell_exec");
        assert_eq!(tools[1].name, "home_win11__fs_read");
    }

    #[test]
    fn nodes_without_capability_are_absent() {
        // 未宣告能力的节点不出现在聚合结果里（ADR-0008 §2.6）。
        let mut f = Federation::new();
        f.add_node(cap("a", &[("t", ToolPermission::Read)]));
        assert!(f
            .federated_tools()
            .iter()
            .all(|t| t.name.starts_with("a__")));
        assert_eq!(f.node_count(), 1);
    }

    #[test]
    fn resolve_maps_full_name_to_target() {
        let mut f = Federation::new();
        f.add_node(cap("home_win11", &[("fs_read", ToolPermission::Read)]));
        let (alias, tool) = f.resolve("home_win11__fs_read").unwrap();
        assert_eq!(alias, "home_win11");
        assert_eq!(tool, "fs_read");
        // 节点存在但工具不存在 → 不解析（防止路由到未暴露的工具）。
        assert!(f.resolve("home_win11__not_exposed").is_none());
        // 节点不存在 → 不解析。
        assert!(f.resolve("other__fs_read").is_none());
    }

    #[test]
    fn remove_node_drops_its_tools() {
        let mut f = Federation::new();
        f.add_node(cap("a", &[("t", ToolPermission::Read)]));
        f.remove_node("a");
        assert!(f.federated_tools().is_empty());
        assert_eq!(f.node_count(), 0);
    }

    #[test]
    fn registry_removes_only_the_requested_tool() {
        let mut r = ToolRegistry::new();
        assert!(r.register("plugin_a", "d", ToolPermission::Execute));
        assert!(r.register("plugin_b", "d", ToolPermission::Execute));
        assert!(r.contains("plugin_a"));
        assert!(r.remove("plugin_a"));
        assert!(!r.contains("plugin_a"));
        assert!(r.contains("plugin_b"));
        // 删除不存在 / 非法名都返回 false，不会 panic。
        assert!(!r.remove("plugin_a"));
        assert!(!r.remove("bad/name"));
        assert_eq!(r.tools().len(), 1);
    }

    #[test]
    fn registry_rejects_duplicate_and_illegal_names() {
        let mut r = ToolRegistry::new();
        assert!(r.register("fs_read", "d", ToolPermission::Read));
        assert!(!r.register("fs_read", "d2", ToolPermission::Read));
        assert!(!r.register("bad/name", "d", ToolPermission::Read));
        assert_eq!(r.tools().len(), 1);
    }

    #[test]
    fn remote_descriptions_are_bounded_cleaned_and_sourced() {
        let description = "x".repeat(400);
        let cleaned = sanitize_description(&description);
        assert_eq!(cleaned.chars().count(), 256);
        assert!(!sanitize_description("bad\u{0000}\u{001b}text").contains('\u{0000}'));
        assert_eq!(sanitize_description(" \n\t"), "未提供说明");
        let source = sanitize_description(&format!("cloud：{}", description));
        assert!(source.starts_with("cloud："));
        assert!(source.chars().count() <= 256);
    }

    #[test]
    fn capability_is_none_when_no_tools() {
        let r = ToolRegistry::new();
        assert!(r.capability("alias", "linux").is_none());
    }

    /// B-1（D3 渐进）：远端别名优先能力宣告，缺失 / 非法时回退描述符设备名。
    #[test]
    fn remote_alias_falls_back_to_descriptor_alias() {
        assert_eq!(
            resolve_remote_alias("home-win11", Some("other")).as_deref(),
            Some("home-win11"),
            "能力宣告里的合法别名优先"
        );
        assert_eq!(
            resolve_remote_alias("", Some("home-win11")).as_deref(),
            Some("home-win11"),
            "空别名回退描述符"
        );
        assert_eq!(
            resolve_remote_alias("bad alias", Some("home-win11")).as_deref(),
            Some("home-win11"),
            "非法别名回退描述符"
        );
        assert_eq!(
            resolve_remote_alias("", None),
            None,
            "两者都没有 ⇒ 该节点不进聚合表"
        );
        assert_eq!(resolve_remote_alias("a__b", Some("x")), Some("x".into()));
    }
}
