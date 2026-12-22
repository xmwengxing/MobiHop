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

use std::collections::HashMap;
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
    registered: Mutex<HashMap<String, Vec<DeclaredTool>>>,
    /// Phase 3：入站远端端点（未注入时插件工具仅本机 MCP 可用）。
    remote_endpoint: Option<Arc<mobihop_agent::remote::RemoteAgentEndpoint>>,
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
            registered: Mutex::new(HashMap::new()),
            remote_endpoint: None,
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

    /// 重新发布能力宣告（内置 / 显式 + 全部插件工具）。
    fn republish(&self) {
        let mut caps = self
            .base
            .clone()
            .unwrap_or_else(|| builtin_capability_descriptor(&self.alias));
        caps.node_alias = self.alias.clone();
        {
            let registered = self.registered.lock().unwrap_or_else(|e| e.into_inner());
            let mut names: Vec<&DeclaredTool> = registered.values().flatten().collect();
            names.sort_by(|a, b| a.name.cmp(&b.name));
            for tool in names {
                if !caps.exposed_tools.iter().any(|t| t.name == tool.name) {
                    // G-3 修正：**不**把 schema 写进能力宣告（会撑爆边缘房间单帧上限，
                    // 导致跨设备互相发现不了）；schema 经 `tools/schemas` RPC 按需取回。
                    caps.exposed_tools.push(ExposedTool::new(
                        tool.name.clone(),
                        tool.description.clone(),
                        tool.permission,
                    ));
                }
            }
        }
        let router = self.router.clone();
        tokio::spawn(async move {
            if let Err(error) = router.set_agent_capabilities(Some(caps)).await {
                tracing::warn!(error = %error, "插件工具写入能力宣告失败（桥接器内仍可调用）");
            }
        });
    }
}

impl PluginToolRegistrar for PluginToolBridge {
    fn register(&self, plugin_id: &str, tools: &[DeclaredTool]) {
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
            if ok {
                if let Some(endpoint) = &self.remote_endpoint {
                    let host = self.host.clone();
                    let remote_plugin = plugin_id.to_string();
                    let remote_name = tool.name.clone();
                    let remote_handler: mobihop_agent::remote::DynamicToolHandler =
                        Arc::new(move |args| {
                            call_plugin_tool_sync(&host, &remote_plugin, &remote_name, args)
                        });
                    if !endpoint.register_dynamic_tool(&tool.name, tool.permission, remote_handler)
                    {
                        tracing::warn!(
                            plugin = %plugin_id,
                            tool = %tool.name,
                            "插件工具已存在于远端内置注册表，跨机调用仍走内置实现"
                        );
                    }
                }
            }
            if !ok {
                tracing::warn!(
                    plugin = %plugin_id,
                    tool = %tool.name,
                    "插件工具注册被拒绝（重名或非法名）"
                );
            }
        }
        self.registered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(plugin_id.to_string(), tools.to_vec());
        self.republish();
    }

    fn unregister(&self, plugin_id: &str) {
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
