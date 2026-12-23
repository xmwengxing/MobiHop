//! E-4：把插件声明的工具注册到本机 MCP 桥 + 签名描述符。
//!
//! 插件（wasm `tool-plugin` world）通过 `declare-tools` 声明工具；
//! 这里把它们：
//! 1. 注册到本机 MCP 桥（`register_tool_handler`），本机 MCP 客户端可直接调用；
//! 2. 写进**签名描述符**的 `agent_capabilities`，远端节点的工具联邦也能看到并调用。
//!
//! 纪律：
//! - 插件必须显式授予 `agent.tool` 权限（宿主侧已校验）；
//! - 工具名过 MCP 字符白名单（宿主侧已校验），重复名由桥接器拒绝；
//! - 调用走 `spawn_blocking`（宿主调用是同步阻塞的），不占 tokio worker。

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use mobihop_agent::mcp::{BoxFuture, LocalToolHandler, McpBridge};
use mobihop_agent::tools::ToolResult;
use mobihop_proto::{AgentCapabilityDescriptor, ExposedTool};
use serde_json::Value;

use crate::config_store::builtin_capability_descriptor;
use crate::plugin_events::{DeclaredTool, PluginToolRegistrar};

/// 插件工具注册器（桥接器 + 路由器 + 宿主句柄）。
pub struct PluginToolBridge {
    bridge: Arc<McpBridge>,
    router: mobihop_routing::Router,
    host: Arc<Mutex<mhop_plugin_host::WasmPluginHost>>,
    /// 本机有效别名（工具前缀与策略 target 前缀共用）。
    alias: String,
    /// 配置里显式写的 `agent_capabilities`（`None` = 自动宣告内置四件套）。
    base: Option<AgentCapabilityDescriptor>,
    /// plugin → 已注册工具（卸载时据此回收）。
    registered: Arc<Mutex<HashMap<String, Vec<DeclaredTool>>>>,
    /// Phase 3：入站远端端点（未注入时插件工具仅本机 MCP 可用）。
    remote_endpoint: Option<Arc<mobihop_agent::remote::RemoteAgentEndpoint>>,
    /// 上一次 `republish` 发布到能力宣告里的插件工具名（用于下次合成时精确移除已卸载项，
    /// 不误删用户在 `agent_capabilities` 里自建的非插件工具）。
    published_plugin_names: Arc<Mutex<HashSet<String>>>,
    /// 串行化「读 LSDB 当前宣告 → 合成 → set_agent_capabilities」的异步临界区，
    /// 防并发 spawn 后发起者先写、先发起者后写而覆盖掉新插件工具。
    publish_lock: Arc<tokio::sync::Mutex<()>>,
}

/// 合成当前应发布的能力宣告：以 LSDB 里**当前生效**的本机宣告（含用户热改后的内置工具集）
/// 为基底，移除上一轮由本桥发布的插件工具，再并入当前存活的插件工具。
fn compose_capabilities(
    current: Option<AgentCapabilityDescriptor>,
    fallback_base: &AgentCapabilityDescriptor,
    alias: &str,
    previous_plugin_names: &HashSet<String>,
    plugin_tools: &[DeclaredTool],
) -> AgentCapabilityDescriptor {
    let mut caps = current.unwrap_or_else(|| fallback_base.clone());
    caps.node_alias = alias.to_string();
    caps.exposed_tools
        .retain(|t| !previous_plugin_names.contains(&t.name));
    let mut sorted: Vec<&DeclaredTool> = plugin_tools.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    sorted.dedup_by(|a, b| a.name == b.name);
    for tool in sorted {
        if !caps.exposed_tools.iter().any(|t| t.name == tool.name) {
            // G-3 修正：不把 schema 写进能力宣告（防撑爆单帧上限），schema 经 `tools/schemas` 按需取回。
            caps.exposed_tools.push(ExposedTool::new(
                tool.name.clone(),
                tool.description.clone(),
                tool.permission,
            ));
        }
    }
    caps
}

impl PluginToolBridge {
    pub fn new(
        bridge: Arc<McpBridge>,
        router: mobihop_routing::Router,
        host: Arc<Mutex<mhop_plugin_host::WasmPluginHost>>,
        alias: impl Into<String>,
        base: Option<AgentCapabilityDescriptor>,
    ) -> Self {
        Self {
            bridge,
            router,
            host,
            alias: alias.into(),
            base,
            registered: Arc::new(Mutex::new(HashMap::new())),
            remote_endpoint: None,
            published_plugin_names: Arc::new(Mutex::new(HashSet::new())),
            publish_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Phase 3：注入远端端点，使插件工具同时支持跨机 `tools/call`。
    pub fn with_remote_endpoint(
        mut self,
        endpoint: Option<Arc<mobihop_agent::remote::RemoteAgentEndpoint>>,
    ) -> Self {
        self.remote_endpoint = endpoint;
        self
    }

    fn unregister_owned(&self, plugin_id: &str) {
        let tools = self
            .registered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(plugin_id);
        if let Some(tools) = tools {
            for tool in tools {
                self.bridge.unregister_tool(&tool.name);
                if let Some(endpoint) = &self.remote_endpoint {
                    endpoint.unregister_dynamic_tool(&tool.name);
                }
            }
        }
    }

    /// 重新发布能力宣告（当前生效的内置宣告 + 全部插件工具，合并到同一签名描述符）。
    fn republish(&self) {
        let registered_map = self.registered.clone();
        let published = self.published_plugin_names.clone();
        let publish_lock = self.publish_lock.clone();
        let fallback_base = self
            .base
            .clone()
            .unwrap_or_else(|| builtin_capability_descriptor(&self.alias));
        let alias = self.alias.clone();
        let router = self.router.clone();
        tokio::spawn(async move {
            let _publish_guard = publish_lock.lock().await;
            // 锁内重新读取最新插件注册表（不用入队时的旧快照），保证任务乱序调度也不会回退宣告。
            let plugin_tools: Vec<DeclaredTool> = {
                let registered = registered_map.lock().unwrap_or_else(|e| e.into_inner());
                registered.values().flatten().cloned().collect()
            };
            let previous: HashSet<String> = {
                let mut names = published.lock().unwrap_or_else(|e| e.into_inner());
                let current: HashSet<String> =
                    plugin_tools.iter().map(|t| t.name.clone()).collect();
                std::mem::replace(&mut *names, current)
            };
            let current = router.agent_capabilities_of(router.self_id()).await;
            let caps =
                compose_capabilities(current, &fallback_base, &alias, &previous, &plugin_tools);
            if let Err(error) = router.set_agent_capabilities(Some(caps)).await {
                tracing::warn!(error = %error, "插件工具写入能力宣告失败（桥接器内仍可调用）");
            }
        });
    }
}

impl PluginToolRegistrar for PluginToolBridge {
    fn register(&self, plugin_id: &str, tools: &[DeclaredTool]) {
        // 重载/重复同步前先回收本插件自己上一轮的注册项（只动本插件真正拥有的名字）。
        self.unregister_owned(plugin_id);
        let mut accepted: Vec<DeclaredTool> = Vec::new();
        for tool in tools {
            let handler: Arc<dyn LocalToolHandler> = Arc::new(PluginToolHandler {
                host: self.host.clone(),
                plugin_id: plugin_id.to_string(),
                name: tool.name.clone(),
            });
            let ok = self.bridge.register_tool_handler(
                &tool.name,
                tool.description.clone(),
                tool.permission,
                tool.input_schema.clone(),
                handler.clone(),
            );
            if !ok {
                tracing::warn!(
                    plugin = %plugin_id,
                    tool = %tool.name,
                    "插件工具注册被拒绝（重名或非法名）"
                );
                continue;
            }
            if let Some(endpoint) = &self.remote_endpoint {
                let host = self.host.clone();
                let remote_plugin = plugin_id.to_string();
                let remote_name = tool.name.clone();
                let remote_handler: mobihop_agent::remote::DynamicToolHandler =
                    Arc::new(move |args| {
                        call_plugin_tool_sync(&host, &remote_plugin, &remote_name, args)
                    });
                if endpoint.register_dynamic_tool(&tool.name, tool.permission, remote_handler) {
                    accepted.push(tool.clone());
                } else {
                    // 远端拒绝（如撞内置名）时回滚本地，避免本地有、远端无的分裂状态；
                    // 且不写入 registered，卸载时绝不会误删同名内置或其它插件工具。
                    self.bridge.unregister_tool(&tool.name);
                    tracing::warn!(
                        plugin = %plugin_id,
                        tool = %tool.name,
                        "插件工具与远端内置/已有工具重名，已回滚本机注册"
                    );
                }
            } else {
                accepted.push(tool.clone());
            }
        }
        self.registered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(plugin_id.to_string(), accepted);
        self.republish();
    }

    fn unregister(&self, plugin_id: &str) {
        self.unregister_owned(plugin_id);
        self.republish();
    }
}

fn call_plugin_tool_sync(
    host: &Arc<Mutex<mhop_plugin_host::WasmPluginHost>>,
    plugin_id: &str,
    name: &str,
    args: &Value,
) -> ToolResult {
    let mut host = host.lock().unwrap_or_else(|e| e.into_inner());
    match host.call_plugin_tool(plugin_id, name, &args.to_string()) {
        Ok(text) => ToolResult::ok(text),
        Err(error) => ToolResult::err(format!("插件工具调用失败: {error}")),
    }
}

/// 一次插件工具调用的处理器（同步宿主调用放进 `spawn_blocking`）。
struct PluginToolHandler {
    host: Arc<Mutex<mhop_plugin_host::WasmPluginHost>>,
    plugin_id: String,
    name: String,
}

impl LocalToolHandler for PluginToolHandler {
    fn call<'a>(&'a self, args: &'a Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            let host = self.host.clone();
            let plugin = self.plugin_id.clone();
            let name = self.name.clone();
            let args = args.clone();
            let result = tokio::task::spawn_blocking(move || {
                call_plugin_tool_sync(&host, &plugin, &name, &args)
            })
            .await;
            match result {
                Ok(result) => result,
                Err(error) => ToolResult::err(format!("插件工具调用任务失败: {error}")),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::ToolPermission;

    fn tool(name: &str) -> DeclaredTool {
        DeclaredTool {
            name: name.into(),
            description: format!("{name} desc"),
            permission: ToolPermission::Read,
            input_schema: serde_json::json!({ "type": "object" }),
        }
    }

    #[test]
    fn compose_keeps_user_disabled_builtins_off_and_removes_unloaded_plugins() {
        let alias = "node-a";
        let fallback = builtin_capability_descriptor(alias);
        // 模拟用户已在配置页热关掉 shell_exec / fs_write / fs_search（LSDB 当前只剩 fs_read），
        // 且上一轮发布过插件工具 old_tool，用户自建非插件工具 my_custom 也在宣告里。
        let mut current = AgentCapabilityDescriptor::new(alias, "linux-x86_64");
        current
            .exposed_tools
            .push(ExposedTool::new("fs_read", "读", ToolPermission::Read));
        current
            .exposed_tools
            .push(ExposedTool::new("old_tool", "旧插件", ToolPermission::Read));
        current
            .exposed_tools
            .push(ExposedTool::new("my_custom", "自建", ToolPermission::Read));
        let previous: HashSet<String> = ["old_tool".to_string()].into_iter().collect();
        let plugin_tools = vec![tool("plugin_new"), tool("plugin_new")];

        let composed =
            compose_capabilities(Some(current), &fallback, alias, &previous, &plugin_tools);
        let names: Vec<&str> = composed
            .exposed_tools
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        assert!(
            names.contains(&"fs_read"),
            "保留用户仍开启的内置工具: {names:?}"
        );
        assert!(
            !names.contains(&"shell_exec"),
            "不得复活用户已关闭的 shell_exec: {names:?}"
        );
        assert!(
            !names.contains(&"fs_write"),
            "不得复活用户已关闭的 fs_write: {names:?}"
        );
        assert!(
            !names.contains(&"old_tool"),
            "卸载插件的旧工具必须剔除: {names:?}"
        );
        assert!(
            names.contains(&"my_custom"),
            "用户自建非插件工具必须保留: {names:?}"
        );
        assert_eq!(
            names.iter().filter(|n| **n == "plugin_new").count(),
            1,
            "当前插件工具必须并入且去重: {names:?}"
        );
    }

    #[test]
    fn compose_falls_back_to_base_when_lsdb_has_no_current_capabilities() {
        let alias = "node-b";
        let fallback = AgentCapabilityDescriptor::new(alias, "linux-x86_64");
        let composed =
            compose_capabilities(None, &fallback, alias, &HashSet::new(), &[tool("plugin_a")]);
        assert_eq!(composed.node_alias, alias);
        assert!(composed.exposed_tools.iter().any(|t| t.name == "plugin_a"));
    }
}
