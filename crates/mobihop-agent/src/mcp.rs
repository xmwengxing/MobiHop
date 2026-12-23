//! MCP 桥接器（Harmony H1）。
//!
//! 依据：[开发指令](../docs/MobiHop%20远程agent协同模块开发指令.md) §4.2 第 1 条。
//!
//! 职责：
//! 1. **标准 JSON-RPC 2.0 解析**（`tools/list` / `tools/call` 等方法）；
//! 2. **工具命名空间自动聚合** —— 把网格内在线节点的工具以
//!    `<node_alias>__<tool_name>` 聚合返回；
//! 3. **透明跨网路由** —— `tools/call` 命中 `<alias>__<tool>` 时，
//!    解析目标节点 → 经 MobiHop 隧道发往目标设备执行 → 结果（含流式分块）回传。
//!
//! **传输抽象**：跨网发送抽象为 [`AgentTransport`] trait —— 这样
//! 本模块的逻辑（聚合 / 路由 / 审计）可以在**内存模拟**下完整测试，
//! 而真实实现由协议层（`0x07 AgentRpcStream`）提供。
//!
//! **纪律**：Agent 流量走数据面（E2E 加密），**不经过控制面**。

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::audit::{summarize_args, AuditEntry, AuditLog};
use crate::identity::Principal;
use crate::registry::{FederatedTool, Federation, ToolRegistry};
use crate::sandbox::{SandboxPolicy, ToolPermission};
use crate::tools::{ToolArgs, ToolResult};

/// JSON-RPC 2.0 请求 ID（字符串或数字）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    /// 字符串 ID。
    Str(String),
    /// 数字 ID。
    Num(i64),
}

impl RpcId {
    /// 数值形式（用于比较）：数字 ID 原样返回；字符串 ID 若可解析为十进制整数则取其值，
    /// 否则返回 0 作为占位（真正的字符串 ID 比较请用 [`Self::to_text`]）。
    pub fn as_num(&self) -> i64 {
        match self {
            RpcId::Str(s) => s.trim().parse::<i64>().unwrap_or(0),
            RpcId::Num(n) => *n,
        }
    }

    /// 文本形式（用于审计 `call_id`：数字 ID 转十进制字符串）。
    pub fn to_text(&self) -> String {
        match self {
            RpcId::Str(s) => s.clone(),
            RpcId::Num(n) => n.to_string(),
        }
    }
}

/// JSON-RPC 2.0 请求。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcRequest {
    /// JSON-RPC 版本（固定 "2.0"）。
    #[serde(default = "default_jsonrpc")]
    pub jsonrpc: String,
    /// 请求 ID。
    pub id: RpcId,
    /// 方法名。
    pub method: String,
    /// 参数。
    #[serde(default)]
    pub params: serde_json::Value,
}

fn default_jsonrpc() -> String {
    "2.0".into()
}

/// 规范化 `tools/call` 的结果体：确保存在 MCP 规范要求的 `content` 内容块。
///
/// **为什么需要**：MCP 的 `CallToolResult` 要求 `content` 为内容块数组
/// （`[{type:"text", text:"..."}]`）。缺失时客户端的 schema 校验会让
/// **工具调用本身**失败。`ok` / `output` / `error` 三个既有字段保留，
/// 保持向后兼容。
fn normalize_tool_result_payload(mut payload: serde_json::Value) -> serde_json::Value {
    let has_content = payload
        .get("content")
        .and_then(|c| c.as_array())
        .is_some_and(|blocks| !blocks.is_empty());
    if !has_content {
        // 执行失败时 output 常为空，错误文本在 error 字段。MCP 客户端通常只把
        // content 交给模型；若这里仍写空块，模型会收到「工具失败但没有任何原因」。
        // output 与 error 同时存在时都保留，避免部分输出掩盖真正的失败原因。
        let mut blocks = Vec::new();
        if let Some(text) = payload
            .get("output")
            .and_then(|o| o.as_str())
            .filter(|text| !text.is_empty())
        {
            blocks.push(serde_json::json!({ "type": "text", "text": text }));
        }
        if let Some(text) = payload.get("error").and_then(|e| e.as_str()) {
            blocks.push(serde_json::json!({ "type": "text", "text": text }));
        }
        if blocks.is_empty() {
            blocks.push(serde_json::json!({ "type": "text", "text": "工具执行失败" }));
        }
        payload["content"] = serde_json::Value::Array(blocks);
    }
    if payload.get("isError").is_none() {
        let ok = payload.get("ok").and_then(|o| o.as_bool()).unwrap_or(true);
        payload["isError"] = serde_json::Value::Bool(!ok);
    }
    payload
}

/// 构造本地工具执行结果的 MCP 标准结果体。
fn tool_result_payload(result: &ToolResult) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "ok": result.ok,
        "output": result.output,
    });
    if let Some(e) = &result.error {
        payload["error"] = serde_json::Value::String(e.clone());
    }
    normalize_tool_result_payload(payload)
}

/// JSON-RPC 2.0 错误对象。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    /// 错误码。
    pub code: i64,
    /// 错误信息。
    pub message: String,
    /// 可选数据。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// JSON-RPC 2.0 响应。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    /// JSON-RPC 版本。
    #[serde(default = "default_jsonrpc")]
    pub jsonrpc: String,
    /// 对应请求 ID。
    pub id: RpcId,
    /// 成功结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// 失败信息。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    /// 成功响应。
    pub fn ok(id: RpcId, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: default_jsonrpc(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// 失败响应。
    pub fn err(id: RpcId, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: default_jsonrpc(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// 标准 JSON-RPC 错误码。
pub mod error_codes {
    /// 解析错误。
    pub const PARSE_ERROR: i64 = -32700;
    /// 无效请求。
    pub const INVALID_REQUEST: i64 = -32600;
    /// 方法不存在。
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// 参数无效。
    pub const INVALID_PARAMS: i64 = -32602;
    /// 内部错误。
    pub const INTERNAL_ERROR: i64 = -32603;
    /// 沙箱拒绝（自定义，落在实现定义区间 -32000..-32099）。
    pub const SANDBOX_DENIED: i64 = -32001;
    /// 目标节点不可达。
    pub const TARGET_UNREACHABLE: i64 = -32002;
    /// **权限拒绝** —— 调用方不在授权来源列表（零信任默认）。
    pub const PERMISSION_DENIED: i64 = -32000;
    /// 本地出站保护拦截（并发/速率/日预算超限或目标熔断冷却中）。
    pub const OUTBOUND_LIMITED: i64 = -32003;
}

/// 各入口共用的内置受控工具注册。
pub fn register_builtin_tools(bridge: &mut McpBridge) {
    use crate::sandbox::ToolPermission;
    bridge.register_tool("fs_read", "读取授权目录内的文件", ToolPermission::Read);
    bridge.register_tool("fs_write", "写入授权目录内的文件", ToolPermission::Write);
    bridge.register_tool(
        "fs_search",
        "在授权目录内按文件名检索",
        ToolPermission::Read,
    );
    bridge.register_tool(
        "shell_exec",
        "在授权目录内执行受限命令",
        ToolPermission::Execute,
    );
    let mut protected = bridge
        .protected_tools
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for name in ["fs_read", "fs_write", "fs_search", "shell_exec"] {
        protected.insert(name.to_string());
    }
}

/// 装箱后的 future（供 `dyn` 兼容的 trait 使用）。
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// E-8：智能体证书签发入口（按 agent_id 签发；`None` = 不签发）。
pub type AgentCertProvider =
    Arc<dyn Fn(&str) -> Option<crate::agent_cert::AgentCertificate> + Send + Sync>;

/// H-8：文件传输 companion 提供的"取文件"工具名。
///
/// 桥接器据此判断是否把 `fs_read` 的大文件提示补成直接可执行的调用参数
/// （没装插件 / 没启用时不注册，也就不会给假提示）。
pub const TRANSFER_READ_TOOL: &str = "read_file";

/// 跨网调用的可选上下文（B-4 调用方 Agent 标识 / B-10 显式超时 / D-3 远端 request_id / E-8 证书）。
#[derive(Clone, Copy, Debug, Default)]
pub struct CallContext<'a> {
    /// 调用方声明的 Agent 标识（进 `tools/call` 的 `params.agent`）。
    pub agent_id: Option<&'a str>,
    /// 覆盖实例默认超时（调度策略超时透传）。
    pub timeout: Option<std::time::Duration>,
    /// 指定远端 request_id（取消时据此点名）；`None` = 传输层自增生成。
    pub request_id: Option<&'a str>,
    /// E-8：Agent 身份证书（被调方验签后 `caller_agent` 不可伪造）。
    pub agent_cert: Option<&'a crate::agent_cert::AgentCertificate>,
}

/// 本地工具处理器（Phase 5）：让 External MCP / Native Companion 动态注册工具，
/// 而不需要把第三方执行逻辑塞进 `ToolExecutor` 的内置 `match`。
pub trait LocalToolHandler: Send + Sync {
    /// 执行一次工具调用；参数来自 MCP `tools/call` 的 `arguments`。
    fn call<'a>(&'a self, args: &'a serde_json::Value) -> BoxFuture<'a, ToolResult>;
}

/// 跨网传输抽象（由协议层实现 `0x07 AgentRpcStream` 帧的实际收发）。
///
/// **设计意图**：把「跨网调用」抽象成 trait，使本模块的聚合 / 路由 / 审计逻辑
/// 能在**内存模拟**下完整测试（综合计划 §7 H1 单元/场景层要求 ≥3 节点跨机调用）。
///
/// **异步**：数据面本身是异步的（tokio），故 trait 方法返回 [`BoxFuture`]；
/// 用 `BoxFuture` 而非 `async fn` 是为了**保持 `dyn` 兼容**
/// （`Arc<dyn AgentTransport>` 才能注入不同实现）。
pub trait AgentTransport: Send + Sync {
    /// 发送一次智能体 RPC 到目标节点，返回最终响应。
    ///
    /// `caller` 为调用方节点 ID（用于目标端审计）。
    fn call_remote<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        tool_name: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<RpcResponse, String>>;

    /// B-4 / B-10：带**调用方 Agent 标识**与**显式超时**的跨网调用。
    ///
    /// 默认实现忽略两个新参数（既有实现无需改动即可继续工作）；真实数据面实现
    /// 覆盖它，把 `agent` 写进 `tools/call` 的 `params`，并按给定超时等待回包。
    fn call_remote_with_agent<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        tool_name: &'a str,
        args: &'a serde_json::Value,
        _ctx: CallContext<'a>,
    ) -> BoxFuture<'a, Result<RpcResponse, String>> {
        self.call_remote(target_node_id, caller_node_id, tool_name, args)
    }

    /// D-3（决策 D5）：取消目标节点上一次进行中的调用（默认不支持，返回 `false`）。
    fn cancel_remote<'a>(
        &'a self,
        _target_node_id: &'a str,
        _caller_node_id: &'a str,
        _target_request_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async { Ok(false) })
    }

    /// E-1：列出目标节点的 Host 会话（跨设备会话发现；默认空列表）。
    fn list_remote_sessions<'a>(
        &'a self,
        _target_node_id: &'a str,
        _caller_node_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<crate::remote::RemoteSessionSummary>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// E-2：向目标节点申请会话令牌（默认不支持）。
    fn request_remote_token<'a>(
        &'a self,
        _target_node_id: &'a str,
        _caller_node_id: &'a str,
        _session_id: &'a str,
        _permissions: &'a [String],
        _agent_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<crate::remote::IssuedRemoteToken, String>> {
        Box::pin(async { Err("传输层未实现跨设备令牌签发".into()) })
    }

    /// F-4：取目标节点上同一 callId 的审计步骤（默认不支持）。
    fn fetch_remote_call_audit<'a>(
        &'a self,
        _target_node_id: &'a str,
        _caller_node_id: &'a str,
        _call_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<serde_json::Value>, String>> {
        Box::pin(async { Err("传输层未实现跨设备审计查询".into()) })
    }

    /// G-3：取目标节点的工具 schema（默认不支持）。
    fn fetch_remote_tool_schemas<'a>(
        &'a self,
        _target_node_id: &'a str,
        _caller_node_id: &'a str,
    ) -> BoxFuture<'a, Result<std::collections::HashMap<String, serde_json::Value>, String>> {
        Box::pin(async { Err("传输层未实现跨设备 schema 查询".into()) })
    }

    /// 发送一次**流式**智能体 RPC，返回分块序列（`stream/chunk` 语义）。
    ///
    /// 默认实现：退化为单块（用最终响应包装）。
    fn call_remote_stream<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        tool_name: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<Vec<serde_json::Value>, String>> {
        Box::pin(async move {
            let resp = self
                .call_remote(target_node_id, caller_node_id, tool_name, args)
                .await?;
            match resp.result {
                Some(v) => Ok(vec![v]),
                None => Err(resp
                    .error
                    .map(|e| e.message)
                    .unwrap_or_else(|| "远端无结果".into())),
            }
        })
    }

    /// 网关内在线节点的 ID（供路由目标解析）。
    fn online_nodes(&self) -> Vec<(String, String)> {
        // (node_alias, node_id)
        Vec::new()
    }
}

/// 节点路由表：alias → node_id。
#[derive(Clone, Debug, Default)]
pub struct NodeDirectory {
    entries: Vec<(String, String)>,
}

impl NodeDirectory {
    /// 新目录。
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记 / 更新一个节点。
    pub fn upsert(&mut self, alias: &str, node_id: &str) {
        self.entries.retain(|(a, _)| a != alias);
        self.entries.push((alias.to_string(), node_id.to_string()));
    }

    /// 移除节点。
    pub fn remove(&mut self, alias: &str) {
        self.entries.retain(|(a, _)| a != alias);
    }

    /// alias → node_id。
    pub fn lookup(&self, alias: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(a, _)| a == alias)
            .map(|(_, id)| id.as_str())
    }

    /// 全部条目。
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }
}

/// MCP 桥接器。
pub struct McpBridge {
    /// 本节点 ID（十六进制）。
    self_node_id: String,
    /// 本节点别名。
    self_alias: String,
    /// 工具注册表（本地暴露）。
    ///
    /// 用 `Mutex` 包裹是为了支持插件热对账：启用/停用插件时要在共享的桥接器上
    /// 增删工具，而桥接器本身以 `Arc` 长期存活（`mcp-bridge` 进程与节点控制面）。
    registry: Mutex<ToolRegistry>,
    /// 联邦聚合器（远端节点能力）。
    federation: Arc<Mutex<Federation>>,
    /// 节点目录（alias → node_id）。
    directory: Arc<Mutex<NodeDirectory>>,
    /// 本地工具执行器（**可热替换**：与入站端点共用同一份策略句柄时，
    /// 控制台保存沙箱策略后本地工具调用立即按新策略裁决）。
    ///
    /// 旧实现是启动时固定的 `ToolExecutor`：`PUT /agent/sandbox` 只热更新
    /// **入站**端点，桥接器的本地 `fs_read` 仍按启动策略被拒（授权口径不一致）。
    executor: crate::remote::LiveSandbox,
    /// 审计日志。
    audit: Arc<AuditLog>,
    /// 跨网传输。
    transport: Arc<dyn AgentTransport>,
    /// 动态注册的本地工具处理器（Phase 5 外部服务 / Native Companion）。
    handlers: Arc<Mutex<HashMap<String, Arc<dyn LocalToolHandler>>>>,
    /// 动态工具的自定义 JSON Schema；缺省仍由内置工具名推导。
    schemas: Arc<Mutex<HashMap<String, serde_json::Value>>>,
    /// B-4：MCP 客户端自报的智能体名（`initialize.params.clientInfo.name`）。
    ///
    /// 转发跨网调用时写进 `tools/call` 的 `params.agent`，被调方的授权策略才能
    /// 按 `caller_agent` 维度裁决（原来这个维度恒为缺省 `remote`，规则永不匹配）。
    client_agent: Mutex<Option<String>>,
    /// D-3：进行中的跨网调用（本地 JSON-RPC id → `(目标节点, 远端 request_id)`）。
    inflight_remote: Mutex<HashMap<String, (String, String)>>,
    /// D-7：工具列表变更广播（插件热对账后客户端需要重新 `tools/list`）。
    list_changed: tokio::sync::broadcast::Sender<()>,
    /// E-8：智能体证书签发入口（节点用身份密钥签发；未注入时不带证书）。
    cert_provider: Mutex<Option<AgentCertProvider>>,
    /// G-5：已连接的 MCP 客户端（按会话键统计；仅用于观测，不参与鉴权）。
    clients: Mutex<HashMap<String, ClientSession>>,
    /// G-3：远端节点的工具 schema 缓存（按需取回；不进 gossip 描述符）。
    remote_schemas: Mutex<HashMap<String, HashMap<String, serde_json::Value>>>,
    /// G-3：各节点上次取回 schema 的时间（避免每次 `tools/list` 都打一轮）。
    remote_schema_fetched_at: Mutex<HashMap<String, u64>>,
    /// schema 刷新 singleflight：缓存过期瞬间多个客户端并发 `tools/list` 只放行一个去拉取。
    schema_refresh_lock: tokio::sync::Mutex<()>,
    /// Phase 3：统一出站保护（与调度任务共用，限制并发/速率/熔断；可运行期注入）。
    outbound: Mutex<Arc<crate::outbound_guard::OutboundGuard>>,
    /// 受保护的内置工具名：插件卸载/外部清理不得将其从 `registry` 移除。
    protected_tools: Mutex<HashSet<String>>,
}

/// G-5：已连接 MCP 客户端观测表的上限（HTTP 每次新建会话都会新增条目，必须有界）。
pub const MAX_TRACKED_CLIENTS: usize = 256;

/// G-5：一个已连接的 MCP 客户端（观测用）。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSession {
    /// 会话键（HTTP 的 `mcp-session-id` / `stdio` / `control-api` / `http-stateless`）。
    pub key: String,
    /// `http` / `stdio` / `control-api`。
    pub transport: String,
    /// `initialize.params.clientInfo.name`（未初始化时为 `None`）。
    pub client_name: Option<String>,
    pub client_version: Option<String>,
    /// 客户端自报的智能体名（B-4）。
    pub agent: Option<String>,
    pub connected_at_ms: u64,
    pub last_seen_at_ms: u64,
    /// `tools/call` 次数。
    pub calls: u64,
    /// `tools/list` 次数。
    pub list_calls: u64,
}

impl McpBridge {
    /// 创建桥接器。
    pub fn new(
        self_node_id: impl Into<String>,
        self_alias: impl Into<String>,
        policy: SandboxPolicy,
        audit: Arc<AuditLog>,
        transport: Arc<dyn AgentTransport>,
    ) -> Self {
        Self::with_sandbox(
            self_node_id,
            self_alias,
            crate::remote::LiveSandbox::new(policy),
            audit,
            transport,
        )
    }

    /// 用**共享**沙箱句柄创建桥接器（节点侧：与远端入站端点同一份策略，
    /// 控制台保存后本地与入站同时生效）。
    pub fn with_sandbox(
        self_node_id: impl Into<String>,
        self_alias: impl Into<String>,
        sandbox: crate::remote::LiveSandbox,
        audit: Arc<AuditLog>,
        transport: Arc<dyn AgentTransport>,
    ) -> Self {
        Self {
            self_node_id: self_node_id.into(),
            self_alias: self_alias.into(),
            federation: Arc::new(Mutex::new(Federation::new())),
            directory: Arc::new(Mutex::new(NodeDirectory::new())),
            registry: Mutex::new(ToolRegistry::new()),
            executor: sandbox,
            audit,
            transport,
            handlers: Arc::new(Mutex::new(HashMap::new())),
            schemas: Arc::new(Mutex::new(HashMap::new())),
            client_agent: Mutex::new(None),
            inflight_remote: Mutex::new(HashMap::new()),
            list_changed: tokio::sync::broadcast::channel(16).0,
            cert_provider: Mutex::new(None),
            clients: Mutex::new(HashMap::new()),
            remote_schemas: Mutex::new(HashMap::new()),
            remote_schema_fetched_at: Mutex::new(HashMap::new()),
            schema_refresh_lock: tokio::sync::Mutex::new(()),
            outbound: Mutex::new(crate::outbound_guard::OutboundGuard::new()),
            protected_tools: Mutex::new(HashSet::new()),
        }
    }

    /// Phase 3：注入与调度器共用的统一出站保护器（可运行期调用）。
    pub fn set_outbound_guard(&self, guard: Arc<crate::outbound_guard::OutboundGuard>) {
        *self.outbound.lock().unwrap_or_else(|e| e.into_inner()) = guard;
    }

    /// Phase 3：构造期注入统一出站保护器。
    pub fn with_outbound_guard(mut self, guard: Arc<crate::outbound_guard::OutboundGuard>) -> Self {
        self.outbound = Mutex::new(guard);
        self
    }

    /// 当前出站保护器句柄。
    pub fn outbound_guard(&self) -> Arc<crate::outbound_guard::OutboundGuard> {
        self.outbound
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 紧急熔断：向所有进行中的远端 MCP 调用发送取消，返回远端确认取消的数量。
    ///
    /// 只统计 `cancel_remote` 明确返回 `true` 的调用；传输层不支持取消时如实计 0，
    /// 不把“发出尝试”伪装成“已中止”。
    pub async fn abort_remote_calls(&self) -> usize {
        let inflight: Vec<(String, String, String)> = {
            let map = self
                .inflight_remote
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.iter()
                .map(|(local_id, (node_id, remote_id))| {
                    (local_id.clone(), node_id.clone(), remote_id.clone())
                })
                .collect()
        };
        // 并发发送取消，每个最多等 2s：避免 N 个无响应对端把急停拖成 N×30s。
        let transport = self.transport.clone();
        let self_node_id = self.self_node_id.clone();
        let outcomes =
            futures_util::future::join_all(inflight.iter().map(|(_, node_id, remote_id)| {
                let transport = transport.clone();
                let self_node_id = self_node_id.clone();
                let node_id = node_id.clone();
                let remote_id = remote_id.clone();
                async move {
                    tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        transport.cancel_remote(&node_id, &self_node_id, &remote_id),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(false)
                }
            }))
            .await;
        // 不在这里提前移除 inflight_remote：本地等待 future 仍由 InflightGuard 在自然完成/drop 时清理；
        // 保留表项让急停后尚未结束的调用仍可被 cancel_request 再次点名取消。
        outcomes.into_iter().filter(|cancelled| *cancelled).count()
    }

    /// G-5：记录一次客户端活动（**只用于观测**，不参与鉴权与路由）。
    ///
    /// `key` 由传输层给出：HTTP 用 `mcp-session-id`（无状态请求用 `http-stateless`），
    /// stdio 只有一个客户端（`stdio`），控制 API 的单次调用用 `control-api`。
    pub fn touch_client(&self, key: &str, transport: &str, req: &RpcRequest) {
        let now = crate::mcp::now_millis();
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let entry = clients
            .entry(key.to_string())
            .or_insert_with(|| ClientSession {
                key: key.to_string(),
                transport: transport.to_string(),
                client_name: None,
                client_version: None,
                agent: None,
                connected_at_ms: now,
                last_seen_at_ms: now,
                calls: 0,
                list_calls: 0,
            });
        entry.last_seen_at_ms = now;
        match req.method.as_str() {
            "initialize" => {
                let info = req.params.get("clientInfo");
                entry.client_name = info
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                entry.client_version = info
                    .and_then(|v| v.get("version"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                entry.agent = entry.client_name.clone();
            }
            "tools/call" => entry.calls += 1,
            "tools/list" => entry.list_calls += 1,
            _ => {}
        }
        // 观测表必须有界：会话持续新建时淘汰最久未活动的条目（不淘汰当前 key）。
        if clients.len() > MAX_TRACKED_CLIENTS {
            if let Some(oldest) = clients
                .iter()
                .filter(|(k, _)| k.as_str() != key)
                .min_by_key(|(_, session)| session.last_seen_at_ms)
                .map(|(k, _)| k.clone())
            {
                clients.remove(&oldest);
            }
        }
    }

    /// G-5：会话关闭（HTTP DELETE）时移除观测条目。
    pub fn forget_client(&self, key: &str) {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    /// G-5：当前已连接的客户端（按最近活动排序，最新在前）。
    pub fn client_sessions(&self) -> Vec<ClientSession> {
        let mut out: Vec<ClientSession> = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        out.sort_by_key(|session| std::cmp::Reverse(session.last_seen_at_ms));
        out
    }

    /// E-8：注入智能体证书签发入口（按 agent_id 签发短期证书）。
    pub fn set_agent_cert_provider(&self, provider: AgentCertProvider) {
        *self.cert_provider.lock().unwrap_or_else(|e| e.into_inner()) = Some(provider);
    }

    /// B-4：记录 MCP 客户端自报的智能体名（只取名字，去控制字符、限长）。
    fn remember_client_agent(&self, params: &serde_json::Value) {
        let name = params
            .get("clientInfo")
            .and_then(|info| info.get("name"))
            .and_then(|v| v.as_str());
        let Some(name) = name else { return };
        let cleaned = crate::remote::sanitize_agent_id(Some(name));
        *self.client_agent.lock().unwrap_or_else(|e| e.into_inner()) = Some(cleaned);
    }

    /// 本地执行器的沙箱句柄（节点侧与入站端点共用同一份时，配置保存后同时生效）。
    pub fn sandbox(&self) -> crate::remote::LiveSandbox {
        self.executor.clone()
    }

    /// 热替换本地执行器的沙箱策略（控制台保存后调用）。
    pub fn replace_sandbox_policy(&self, policy: SandboxPolicy) {
        self.executor.replace(policy);
    }

    /// 当前 MCP 客户端自报的智能体名（未 `initialize` 时为 `None`）。
    pub fn client_agent(&self) -> Option<String> {
        self.client_agent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// D-3：取消一次进行中的跨网调用（`notifications/cancelled` 的实现）。
    ///
    /// `local_request_id` 是客户端的 JSON-RPC id；返回 `true` 表示已向远端发出
    /// `tools/cancel` 且远端确认找到进行中的调用。找不到时返回 `false`
    /// （调用可能已结束，或本来就是本地工具）。
    pub async fn cancel_request(&self, local_request_id: &str) -> bool {
        let entry = self
            .inflight_remote
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(local_request_id)
            .cloned();
        let Some((node_id, remote_request_id)) = entry else {
            return false;
        };
        match self
            .transport
            .cancel_remote(&node_id, &self.self_node_id, &remote_request_id)
            .await
        {
            Ok(cancelled) => {
                self.audit.record(AuditEntry {
                    at_ms: now_millis(),
                    caller_node_id: self.self_node_id.clone(),
                    caller_alias: self.self_alias.clone(),
                    tool_name: "tools/cancel".into(),
                    args_summary: format!("requestId={remote_request_id}"),
                    outcome: if cancelled { "done" } else { "denied" }.into(),
                    reason: (!cancelled).then(|| "远端没有进行中的调用（可能已结束）".to_string()),
                    call_id: Some(remote_request_id.clone()),
                    principal: Some(Principal::local_token(&self.self_alias)),
                    ..Default::default()
                });
                cancelled
            }
            Err(e) => {
                tracing::warn!(error = %e, "取消远端调用失败");
                false
            }
        }
    }

    /// 控制台读取最近审计（P6.1）：复用真实 `AuditLog`，不另维护一份假数据。
    pub fn recent_audit(&self, limit: usize) -> Vec<AuditEntry> {
        self.audit.recent(limit)
    }

    /// F-6 / F-4：共享的审计记录器（统计与时间线要读 JSONL 文件，内存环只有 512 条）。
    pub fn audit_log(&self) -> Arc<AuditLog> {
        self.audit.clone()
    }

    /// F-1：当前**动态注册**的工具名（插件贡献 / External MCP / Native Companion）。
    pub fn dynamic_tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    /// G-3：本机工具的参数 schema（`tools/schemas` RPC 的数据源）。
    ///
    /// **不进能力宣告**：schema 很啰嗦，放进 gossip 描述符会把描述符撑过边缘房间
    /// 单帧上限（真机实测 1400 字节，4 个内置 schema 就让描述符到 2194），
    /// 导致跨设备互相发现不了 —— 所以改为按需取回。
    pub fn tool_schemas(&self) -> Vec<(String, serde_json::Value)> {
        let schemas = self.schemas.lock().unwrap_or_else(|e| e.into_inner());
        let registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        registry
            .tools()
            .iter()
            .map(|tool| {
                let schema = schemas
                    .get(&tool.name)
                    .cloned()
                    .unwrap_or_else(|| crate::registry::tool_input_schema(&tool.name));
                (tool.name.clone(), schema)
            })
            .collect()
    }

    /// G-3：记下某个远端节点的工具 schema（由节点侧按需取回后注入）。
    pub fn set_remote_schemas(
        &self,
        alias: &str,
        schemas: std::collections::HashMap<String, serde_json::Value>,
    ) {
        self.remote_schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(alias.to_string(), schemas);
    }

    /// G-3：清空某节点的 schema 缓存（节点下线 / 工具集变化时）。
    pub fn clear_remote_schemas(&self, alias: &str) {
        self.remote_schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(alias);
        self.remote_schema_fetched_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(alias);
    }

    /// G-3：按需取回远端节点的工具 schema（**不进 gossip 描述符**）。
    ///
    /// 只对缓存超过 `max_age_ms` 的节点发起一次只读 `tools/schemas`；
    /// 失败时保留旧缓存（不把工具退化成空 schema），只记 debug 日志。
    pub async fn refresh_remote_schemas(&self, max_age_ms: u64) {
        // singleflight：已有另一个刷新任务在跑时直接复用其即将写入的缓存，不重复拉全网。
        let Ok(_refresh_guard) = self.schema_refresh_lock.try_lock() else {
            return;
        };
        let now = crate::mcp::now_millis();
        let targets: Vec<(String, String)> = {
            let directory = self.directory.lock().unwrap_or_else(|e| e.into_inner());
            let fetched = self
                .remote_schema_fetched_at
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            directory
                .entries()
                .iter()
                .filter(|(alias, _)| {
                    fetched
                        .get(alias)
                        .map(|at| now.saturating_sub(*at) >= max_age_ms)
                        .unwrap_or(true)
                })
                .cloned()
                .collect()
        };
        if targets.is_empty() {
            return;
        }
        // Phase 3：跨机发现必须**并发 + 短超时**，任一节点离线/重启时
        // `tools/list` 不能被它拖到完整调用超时（30s）。
        let transport = self.transport.clone();
        let caller = self.self_node_id.clone();
        let timeout = std::time::Duration::from_secs(3);
        let jobs = targets.into_iter().map(|(alias, node_id)| {
            let transport = transport.clone();
            let caller = caller.clone();
            async move {
                let outcome = tokio::time::timeout(
                    timeout,
                    transport.fetch_remote_tool_schemas(&node_id, &caller),
                )
                .await;
                (alias, outcome)
            }
        });
        for (alias, outcome) in futures_util::future::join_all(jobs).await {
            match outcome {
                Ok(Ok(schemas)) => {
                    self.set_remote_schemas(&alias, schemas);
                    self.remote_schema_fetched_at
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(alias, now);
                }
                Ok(Err(error)) => {
                    tracing::debug!(alias = %alias, error = %error, "取回远端工具 schema 失败（保留旧缓存）");
                }
                Err(_) => {
                    tracing::debug!(alias = %alias, "取回远端工具 schema 超时（保留旧缓存）");
                }
            }
        }
    }

    /// 注册一个本地暴露的工具。
    pub fn register_tool(
        &self,
        name: &str,
        description: impl Into<String>,
        permission: ToolPermission,
    ) -> bool {
        let registered = self
            .registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .register(name, description, permission);
        if registered {
            self.notify_list_changed();
        }
        registered
    }

    /// D-7：订阅「工具列表已变更」通知（stdio / HTTP SSE 用它推
    /// `notifications/tools/list_changed`）。
    pub fn subscribe_list_changed(&self) -> tokio::sync::broadcast::Receiver<()> {
        self.list_changed.subscribe()
    }

    /// E-7：订阅审计事件流（HTTP SSE 实时推送工具调用 / 审批事件）。
    pub fn subscribe_audit(&self) -> tokio::sync::broadcast::Receiver<AuditEntry> {
        self.audit.subscribe()
    }

    /// D-7：工具集发生变化（注册 / 注销 / 插件对账）。
    pub fn notify_list_changed(&self) {
        let _ = self.list_changed.send(());
    }

    /// 注销一个动态注册的本地工具（插件停用/卸载/升级时回收）。
    ///
    /// 同时移除 handler 与自定义 schema；返回是否确实删除。内置工具不会被插件
    /// 注册，因此这里删不到它们。
    pub fn unregister_tool(&self, name: &str) -> bool {
        if self
            .protected_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(name)
        {
            return false;
        }
        let removed = self
            .registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        if removed {
            self.handlers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(name);
            self.schemas
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(name);
            self.notify_list_changed();
        }
        removed
    }

    /// 工具是否已注册（含本机命名空间前缀的本地执行分支）。
    fn has_tool(&self, name: &str) -> bool {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(name)
    }

    /// 当前已注册的工具名（对账时比对“插件的工具是否都还在”）。
    pub fn tool_names(&self) -> Vec<String> {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tools()
            .iter()
            .map(|tool| tool.name.clone())
            .collect()
    }

    /// 注册一个由外部运行时执行的本地工具。
    ///
    /// 工具名与内置工具共用命名空间；重名或非法名返回 `false`，不会覆盖既有工具。
    pub fn register_tool_handler(
        &self,
        name: &str,
        description: impl Into<String>,
        permission: ToolPermission,
        input_schema: serde_json::Value,
        handler: Arc<dyn LocalToolHandler>,
    ) -> bool {
        if !self.register_tool(name, description, permission) {
            return false;
        }
        self.handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), handler);
        self.schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), input_schema);
        true
    }

    /// 登记远端节点（上线）。
    pub fn add_remote_node(
        &self,
        alias: &str,
        node_id: &str,
        capability: crate::registry::AgentCapabilityDescriptor,
    ) {
        self.directory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upsert(alias, node_id);
        self.federation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add_node(capability);
    }

    /// 移除远端节点（掉线）。
    pub fn remove_remote_node(&self, alias: &str) {
        self.directory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(alias);
        self.federation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_node(alias);
    }

    /// 从**路由视图**刷新远端节点能力（`tools/list` 聚合的数据来源）。
    ///
    /// 只接纳**已宣告**智能体能力的节点（未宣告的不出现 —— 综合计划 §6.4）；
    /// 已下线（不再宣告）的节点会被移除，避免聚合结果里残留幽灵工具。
    ///
    /// `fetch` 回调返回 `(node_id, alias, capability)` 三元组列表。
    pub fn refresh_remote_nodes<F>(&self, fetch: F)
    where
        F: FnOnce() -> Vec<(String, String, crate::registry::AgentCapabilityDescriptor)>,
    {
        let caps = fetch();
        let mut seen: Vec<String> = Vec::with_capacity(caps.len());
        for (node_id, alias, cap) in caps {
            // ⚠️ **必须排除本机**：`router.agent_capabilities()` 返回的是**全网**
            // 已宣告能力的节点，**包含本机自己**。若把本机也加进联邦表，
            // 本机工具会以 `<自己的别名>__<工具>` 的形式**重复出现**
            // （实测：client-win11__fs_read 与 fs_read 并列），
            // 客户端可能误选带前缀的那个 → 变成「转发给自己」的跨网调用。
            // 本机工具**只以无前缀形式**暴露（见 `federated_tools`）。
            if node_id == self.self_node_id {
                continue;
            }
            seen.push(alias.clone());
            self.add_remote_node(&alias, &node_id, cap);
        }
        // 移除本次未见到的（已下线）节点。
        let stale: Vec<String> = self
            .federation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .node_aliases()
            .into_iter()
            .filter(|a| !seen.contains(a))
            .collect();
        for alias in stale {
            self.remove_remote_node(&alias);
        }
    }

    /// 本节点能力宣告。
    pub fn self_capability(
        &self,
        os_arch: &str,
    ) -> Option<crate::registry::AgentCapabilityDescriptor> {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .capability(&self.self_alias, os_arch)
    }

    /// 处理一个 JSON-RPC 请求（**核心入口**）。
    ///
    /// 不区分客户端会话的兼容入口（`client_agent` 回退到最近一次 `initialize`
    /// 的全局记录）；HTTP / stdio 传输层应传会话键走 [`Self::handle_request_scoped`]。
    pub async fn handle_request(&self, req: &RpcRequest) -> RpcResponse {
        self.handle_request_scoped(None, req).await
    }

    /// 按客户端会话键处理请求：`initialize` 自报的智能体名按会话隔离，
    /// 多会话共享同一桥接器时不会把 A 会话的 `caller_agent` 带给 B 会话。
    pub async fn handle_request_scoped(
        &self,
        client_key: Option<&str>,
        req: &RpcRequest,
    ) -> RpcResponse {
        match req.method.as_str() {
            "tools/list" => {
                // G-3：先按需取回远端 schema（30s 内不重复取），再聚合。
                self.refresh_remote_schemas(30_000).await;
                let tools = self.federated_tools();
                RpcResponse::ok(req.id.clone(), serde_json::json!({ "tools": tools }))
            }
            "tools/call" => self.handle_tools_call(req, client_key).await,
            "initialize" => {
                // B-4：记住客户端自报的智能体名（后续跨网调用带上它）。
                self.remember_client_agent(&req.params);
                let requested = req.params.get("protocolVersion").and_then(|v| v.as_str());
                // 支持客户端请求的版本；不支持时回退到服务端最新版本，而不是旧版本。
                let version = match requested {
                    Some("2025-06-18") => "2025-06-18",
                    _ => "2025-11-25",
                };
                RpcResponse::ok(
                    req.id.clone(),
                    serde_json::json!({
                        "protocolVersion": version,
                        // D-7：工具会随插件热对账变化，桥接器现在**有**广播通道
                        // （`notifications/tools/list_changed`），因此如实声明 true。
                        "capabilities": { "tools": { "listChanged": true } },
                        "serverInfo": { "name": "mobihop-mcp-bridge", "version": env!("CARGO_PKG_VERSION") },
                    }),
                )
            }
            // MCP 生命周期探活；不是所有客户端都会调用，但标准客户端可能用它。
            "ping" => RpcResponse::ok(req.id.clone(), serde_json::json!({})),
            other => RpcResponse::err(
                req.id.clone(),
                error_codes::METHOD_NOT_FOUND,
                format!("不支持的方法: {other}"),
            ),
        }
    }

    /// H-8：把 `fs_read` 的大文件提示补成**直接可执行**的调用参数。
    ///
    /// 只在同时满足时生效：① 结果是"大文件且未读完"（状态头带 `large=true`）；
    /// ② 桥接器上**确实**注册了文件传输的 `read_file` 工具（没装插件就不给假提示）。
    /// 提示只追加到**状态头末尾**（`transfer_tool` / `transfer_offset` /
    /// `transfer_length`），正文一字不动 —— 正文长度必须仍等于 `delivered`。
    fn enrich_transfer_hint(&self, result: ToolResult, args: &ToolArgs) -> ToolResult {
        if !result.ok {
            return result;
        }
        let has_transfer_tool = self
            .handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(TRANSFER_READ_TOOL);
        if !has_transfer_tool {
            return result;
        }
        let Some((header, body)) = result.output.split_once('\n') else {
            return result;
        };
        if !header.contains("large=true") {
            return result;
        }
        let total = header
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("total="))
            .and_then(|value| value.parse::<u64>().ok());
        let Some(total) = total else {
            return result;
        };
        // 路径里可能有空格：状态头是按空白分隔的 key=value，所以这里只放工具名与
        // 数值参数，路径由调用方用自己刚才传的那个（提示里写明"同一 path"）。
        // 因此这里要求 path 参数存在（否则无从判断"同一 path"），但不放进状态头。
        if args.path.as_deref().is_none() {
            return result;
        }
        let enriched = format!(
            "{header} transfer_tool={TRANSFER_READ_TOOL} transfer_offset=0 transfer_length={total} transfer_path=same_as_request\n{body}"
        );
        ToolResult {
            ok: result.ok,
            output: enriched,
            error: result.error,
        }
    }

    /// 聚合后的工具列表（本地工具**不带**命名空间前缀，远端带）。
    pub fn federated_tools(&self) -> Vec<FederatedTool> {
        let schemas = self.schemas.lock().unwrap_or_else(|e| e.into_inner());
        let registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<FederatedTool> = registry
            .tools()
            .iter()
            .map(|t| FederatedTool {
                name: t.name.clone(),
                description: t.description.clone(),
                permission: t.permission,
                node_alias: self.self_alias.clone(),
                input_schema: schemas
                    .get(&t.name)
                    .cloned()
                    .unwrap_or_else(|| crate::registry::tool_input_schema(&t.name)),
            })
            .collect();
        drop(registry);
        drop(schemas);
        let remote = self
            .federation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .federated_tools_with(
                &self
                    .remote_schemas
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            );
        out.extend(remote);
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// 解析本次调用应携带的调用方智能体名：优先取该会话自己的 `initialize` 记录
    /// （已登记的会话即使未初始化也返回 `None`，不回退到别的会话）；没有会话键
    /// 的兼容调用才回退到全局 `client_agent`。
    fn agent_for_client(&self, client_key: Option<&str>) -> Option<String> {
        if let Some(key) = client_key {
            let clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = clients.get(key) {
                return session.agent.clone();
            }
        }
        self.client_agent()
    }

    /// `tools/call` 处理：**本地执行** 或 **跨网转发**。
    async fn handle_tools_call(&self, req: &RpcRequest, client_key: Option<&str>) -> RpcResponse {
        let started = std::time::Instant::now();
        let name = req
            .params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let args = req
            .params
            .get("arguments")
            .cloned()
            .unwrap_or(serde_json::Value::Object(Default::default()));

        // 1) 动态本地工具（External MCP / Native Companion）→ 异步执行 + 审计。
        let handler = self
            .handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&name)
            .cloned();
        if let Some(handler) = handler {
            let result = handler.call(&args).await;
            self.audit_record(&name, &args, &result, None, Some(&req.id), started);
            return RpcResponse::ok(req.id.clone(), tool_result_payload(&result));
        }

        // 2) 内置本地工具（无命名空间前缀）→ 本地执行 + 审计。
        if self.has_tool(&name) {
            let tool_args: ToolArgs = serde_json::from_value(args.clone()).unwrap_or_default();
            // 每次调用取一次策略快照：保存后的新沙箱对后续调用立即生效。
            let mut result = self.executor.current().call(&name, &tool_args);
            // H-8：大文件提示改成**直接可执行**（只改状态头，不动正文 —— 正文长度
            // 必须仍等于 delivered，续读契约不能破）。
            if name == "fs_read" {
                result = self.enrich_transfer_hint(result, &tool_args);
            }
            self.audit_record(&name, &args, &result, None, Some(&req.id), started);
            return RpcResponse::ok(req.id.clone(), tool_result_payload(&result));
        }

        // 1b) **指向本机**的命名空间工具（`<自己的别名>__<工具>`）→ 仍按**本地**执行。
        //
        // 客户端可能缓存了带前缀的工具名；把它当远端会变成「转发给自己」的跨网调用
        // （绕一圈回到自己）。这里显式识别并**就地执行**。
        if let Some((alias, tool)) = crate::registry::parse_namespaced(&name) {
            if alias == self.self_alias && self.has_tool(tool) {
                let tool_args: ToolArgs = serde_json::from_value(args.clone()).unwrap_or_default();
                let mut result = self.executor.current().call(tool, &tool_args);
                if tool == "fs_read" {
                    result = self.enrich_transfer_hint(result, &tool_args);
                }
                self.audit_record(tool, &args, &result, None, Some(&req.id), started);
                return RpcResponse::ok(req.id.clone(), tool_result_payload(&result));
            }
        }

        // 2) 远端工具（`<alias>__<tool>`）→ 解析前缀 → 跨网转发。
        let Some((alias, tool)) = crate::registry::parse_namespaced(&name) else {
            return RpcResponse::err(
                req.id.clone(),
                error_codes::METHOD_NOT_FOUND,
                format!("未知工具: {name}"),
            );
        };
        // 必须**确实暴露**该工具（防止调用未暴露能力）。
        // 锁的持有范围**收窄到独立块** —— 后面有 await 点，不能跨 await 持锁。
        {
            let federation = self.federation.lock().unwrap_or_else(|e| e.into_inner());
            if federation.resolve(&name).is_none() {
                return RpcResponse::err(
                    req.id.clone(),
                    error_codes::METHOD_NOT_FOUND,
                    format!("节点 {alias} 未暴露该工具"),
                );
            }
        }
        // 解析目标 node_id。
        let node_id = {
            let directory = self.directory.lock().unwrap_or_else(|e| e.into_inner());
            directory.lookup(alias).map(|s| s.to_string())
        };
        let Some(node_id) = node_id else {
            return RpcResponse::err(
                req.id.clone(),
                error_codes::TARGET_UNREACHABLE,
                format!("目标节点 {alias} 不在线"),
            );
        };

        // 跨网调用（E2E 加密的 `0x07` 帧，由 transport 实现）。
        let agent_id = self.agent_for_client(client_key);
        // D-3：远端 request_id 由本地 id 派生，取消时可以精确点名；
        // 登记到进行中表，`notifications/cancelled` 据此发 `tools/cancel`。
        let local_id = req.id.to_text();
        let remote_request_id = next_remote_request_id(&local_id);
        // E-8：按客户端自报的智能体名向本节点要一张短期证书（未注入签发入口时不带）。
        let agent_cert = {
            let provider = self
                .cert_provider
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            provider.and_then(|issue| issue(agent_id.as_deref().unwrap_or("remote")))
        };
        // 先做出站保护检查（日预算 / 并发 / 速率 / 熔断），被拦截时不占用 inflight_remote。
        let outbound = self.outbound_guard();
        if let Err(error) = outbound.check_daily_budget() {
            self.audit_forward(
                &name,
                alias,
                &args,
                false,
                Some(remote_request_id.clone()),
                started,
            );
            return RpcResponse::err(
                req.id.clone(),
                error_codes::OUTBOUND_LIMITED,
                format!("本地出站保护拦截：{error}"),
            );
        }
        let _outbound_permit = match outbound.acquire(&node_id).await {
            Err(error) => {
                self.audit_forward(
                    &name,
                    alias,
                    &args,
                    false,
                    Some(remote_request_id.clone()),
                    started,
                );
                return RpcResponse::err(
                    req.id.clone(),
                    error_codes::OUTBOUND_LIMITED,
                    format!("本地出站保护拦截：{error}"),
                );
            }
            Ok(permit) => permit,
        };
        self.inflight_remote
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                local_id.clone(),
                (node_id.clone(), remote_request_id.clone()),
            );
        // RAII：请求 future 被丢弃（客户端断开 / 取消）时也要清理进行中表项，
        // 否则 `inflight_remote` 会随每次被取消的跨网调用泄漏。
        let _inflight_guard = InflightGuard {
            bridge: self,
            local_id: local_id.clone(),
            remote_request_id: remote_request_id.clone(),
        };
        let outcome = self
            .transport
            .call_remote_with_agent(
                &node_id,
                &self.self_node_id,
                tool,
                &args,
                CallContext {
                    agent_id: agent_id.as_deref(),
                    timeout: None,
                    request_id: Some(remote_request_id.as_str()),
                    agent_cert: agent_cert.as_ref(),
                },
            )
            .await;
        match &outcome {
            Ok(resp) if resp.error.is_none() => outbound.record_success(&node_id),
            Ok(resp) => {
                // 权限拒绝/参数错误/方法不存在是业务裁决，不算目标网络故障。
                let network_failure = resp
                    .error
                    .as_ref()
                    .is_some_and(|e| e.code == error_codes::TARGET_UNREACHABLE);
                if network_failure {
                    outbound.record_failure(&node_id);
                }
            }
            Err(_) => outbound.record_failure(&node_id),
        }
        match outcome {
            Ok(mut resp) => {
                // 远端已审计；本地也记一条「转发」用于端到端可追溯。
                //
                // B4：转发审计必须带上**远端**的请求 id（`mh-N`）—— 它就是被调方
                // 审计里的 `call_id`，带上了跨节点调用链才能端到端串起来。
                // 必须在下面把 `resp.id` 改写回本地 id **之前**取走。
                let remote_call_id = resp.id.to_text();
                self.audit_forward(
                    &name,
                    alias,
                    &args,
                    resp.error.is_none(),
                    Some(remote_call_id),
                    started,
                );
                // ⚠️ JSON-RPC 2.0：响应的 `id` **必须**与请求的 `id` 一致。
                //    跨网调用带回的是**远端**的响应（其 id 是远端请求 id），
                //    直接透传会让客户端等不到自己的请求 → 改写回本地 id。
                resp.id = req.id.clone();
                // 规范化结果体：确保带 MCP 规范要求的 `content` 内容块
                // （远端若跑的是旧版本二进制，其结果体没有 content）。
                if let Some(result) = resp.result.take() {
                    resp.result = Some(normalize_tool_result_payload(result));
                }
                resp
            }
            Err(e) => RpcResponse::err(
                req.id.clone(),
                error_codes::TARGET_UNREACHABLE,
                format!("跨网调用失败: {e}"),
            ),
        }
    }

    /// 发起一次**流式**跨网调用（返回分块序列）。
    pub async fn call_remote_stream(
        &self,
        alias: &str,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<Vec<serde_json::Value>, String> {
        let node_id = self
            .directory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(alias)
            .map(|s| s.to_string())
            .ok_or_else(|| format!("目标节点 {alias} 不在线"))?;
        let outbound = self.outbound_guard();
        outbound.check_daily_budget()?;
        let _permit = outbound.acquire(&node_id).await?;
        let result = self
            .transport
            .call_remote_stream(&node_id, &self.self_node_id, tool, args)
            .await;
        match &result {
            Ok(_) => outbound.record_success(&node_id),
            Err(_) => outbound.record_failure(&node_id),
        }
        result
    }

    /// 本地审计记录。
    fn audit_record(
        &self,
        tool: &str,
        args: &serde_json::Value,
        result: &ToolResult,
        reason: Option<String>,
        call_id: Option<&RpcId>,
        started: std::time::Instant,
    ) {
        self.audit.record(AuditEntry {
            at_ms: now_millis(),
            caller_node_id: self.self_node_id.clone(),
            caller_alias: self.self_alias.clone(),
            tool_name: tool.to_string(),
            args_summary: summarize_args(args),
            outcome: if result.ok {
                "done".into()
            } else {
                "denied".into()
            },
            reason: reason.or_else(|| result.error.clone()),
            call_id: call_id.map(RpcId::to_text),
            duration_ms: Some(started.elapsed().as_millis() as u64),
            principal: Some(Principal::local_token(&self.self_alias)),
            ..Default::default()
        });
    }

    /// 转发审计（记录跨网调用）。
    fn audit_forward(
        &self,
        full_name: &str,
        target_alias: &str,
        args: &serde_json::Value,
        ok: bool,
        call_id: Option<String>,
        started: std::time::Instant,
    ) {
        self.audit.record(AuditEntry {
            at_ms: now_millis(),
            caller_node_id: self.self_node_id.clone(),
            caller_alias: self.self_alias.clone(),
            tool_name: full_name.to_string(),
            args_summary: summarize_args(args),
            outcome: if ok {
                "forwarded".into()
            } else {
                "error".into()
            },
            reason: (!ok).then(|| format!("转发到 {target_alias} 失败")),
            // B4：与被调方审计同一个 call_id（远端 request_id）。
            call_id,
            duration_ms: Some(started.elapsed().as_millis() as u64),
            principal: Some(Principal::local_token(&self.self_alias)),
            ..Default::default()
        });
    }
}

/// 进行中跨网调用的清理守卫：无论正常返回还是 future 被取消都会移除表项。
struct InflightGuard<'a> {
    bridge: &'a McpBridge,
    local_id: String,
    remote_request_id: String,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self
            .bridge
            .inflight_remote
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if inflight
            .get(&self.local_id)
            .is_some_and(|(_, rid)| rid == &self.remote_request_id)
        {
            inflight.remove(&self.local_id);
        }
    }
}

/// 生成跨网请求 id：`mh-<本地 id>-<启动毫秒>-<自增序号>`。
///
/// 旧实现只用 `mh-<本地 id>`：多会话共享同一桥接器时，两个客户端并发发出
/// 同一个 JSON-RPC id（如 1）会得到相同的远端 request_id，共享的 FrameRouter
/// 按 `(对端, id)` 存帧，双方可能取走对方的回包；重启后计数归零也会与上次
/// 进程的幂等缓存撞号。加入启动时刻与进程内自增后保证唯一。
pub fn next_remote_request_id(local_id: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    static BOOT: OnceLock<u64> = OnceLock::new();
    let boot = *BOOT.get_or_init(now_millis);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    format!("mh-{local_id}-{boot:x}-{seq}")
}

/// 当前 Unix 毫秒时间戳。
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{AgentCapabilityDescriptor, ExposedTool};
    use crate::sandbox::{AllowedDir, CommandFilter, DirMode};

    /// 内存传输：模拟 ≥3 节点网格。
    struct MemTransport {
        /// node_id → (alias, 可用工具)。
        nodes: Vec<(String, String, Vec<String>)>,
        /// 记录收到的调用（用于断言路由正确性）。
        calls: Mutex<Vec<(String, String, String, serde_json::Value)>>,
        /// 目标节点是否可达。
        reachable: Mutex<Vec<String>>,
        /// B-4 / B-10 / D-3：记录桥接器透传的上下文。
        context: Mutex<Vec<SeenContext>>,
    }

    /// 测试里记录的调用上下文（避免 clippy 的 type_complexity）。
    type SeenContext = (Option<String>, Option<std::time::Duration>, Option<String>);

    impl MemTransport {
        fn new(nodes: Vec<(String, String, Vec<String>)>) -> Self {
            // 默认**全部可达**；测试需要不可达时显式调用 `set_reachable`。
            let reachable = nodes.iter().map(|(id, _, _)| id.clone()).collect();
            Self {
                nodes,
                calls: Mutex::new(Vec::new()),
                reachable: Mutex::new(reachable),
                context: Mutex::new(Vec::new()),
            }
        }
    }
    impl AgentTransport for MemTransport {
        fn call_remote<'a>(
            &'a self,
            target_node_id: &'a str,
            caller_node_id: &'a str,
            tool_name: &'a str,
            args: &'a serde_json::Value,
        ) -> BoxFuture<'a, Result<RpcResponse, String>> {
            self.call_remote_with_agent(
                target_node_id,
                caller_node_id,
                tool_name,
                args,
                CallContext::default(),
            )
        }

        fn call_remote_with_agent<'a>(
            &'a self,
            target_node_id: &'a str,
            caller_node_id: &'a str,
            tool_name: &'a str,
            args: &'a serde_json::Value,
            ctx: CallContext<'a>,
        ) -> BoxFuture<'a, Result<RpcResponse, String>> {
            Box::pin(async move {
                self.context.lock().unwrap().push((
                    ctx.agent_id.map(str::to_string),
                    ctx.timeout,
                    ctx.request_id.map(str::to_string),
                ));
                self.calls.lock().unwrap().push((
                    target_node_id.to_string(),
                    caller_node_id.to_string(),
                    tool_name.to_string(),
                    args.clone(),
                ));
                if !self
                    .reachable
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|n| n == target_node_id)
                {
                    return Err("目标不可达".into());
                }
                let (_id, alias, tools) = self
                    .nodes
                    .iter()
                    .find(|(id, _, _)| id == target_node_id)
                    .cloned()
                    .ok_or("未知节点")?;
                if !tools.iter().any(|t| t == tool_name) {
                    return Ok(RpcResponse::err(
                        RpcId::Num(0),
                        error_codes::METHOD_NOT_FOUND,
                        format!("节点 {alias} 未暴露 {tool_name}"),
                    ));
                }
                Ok(RpcResponse::ok(
                    RpcId::Num(0),
                    serde_json::json!({ "ok": true, "output": format!("{alias}:{tool_name}") }),
                ))
            })
        }

        fn call_remote_stream<'a>(
            &'a self,
            target_node_id: &'a str,
            caller_node_id: &'a str,
            tool_name: &'a str,
            args: &'a serde_json::Value,
        ) -> BoxFuture<'a, Result<Vec<serde_json::Value>, String>> {
            Box::pin(async move {
                self.call_remote(target_node_id, caller_node_id, tool_name, args)
                    .await?;
                Ok(vec![
                    serde_json::json!({ "chunk": 1, "text": "part-1" }),
                    serde_json::json!({ "chunk": 2, "text": "part-2" }),
                    serde_json::json!({ "chunk": 3, "text": "done" }),
                ])
            })
        }

        fn online_nodes(&self) -> Vec<(String, String)> {
            self.nodes
                .iter()
                .map(|(id, alias, _)| (alias.clone(), id.clone()))
                .collect()
        }
    }

    fn bridge(
        nodes: Vec<(String, String, Vec<String>)>,
    ) -> (McpBridge, Arc<MemTransport>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let transport = Arc::new(MemTransport::new(nodes));
        let policy = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter::default(),
            allow_clipboard: false,
            ..Default::default()
        };
        let audit = Arc::new(AuditLog::new(dir.path().join("audit.jsonl")));
        let b = McpBridge::new(
            "0011223344556677",
            "local_win11",
            policy,
            audit,
            transport.clone(),
        );
        (b, transport, dir)
    }

    fn cap(alias: &str, tools: &[&str]) -> AgentCapabilityDescriptor {
        AgentCapabilityDescriptor {
            node_alias: alias.into(),
            os_arch: "linux-x86_64".into(),
            exposed_tools: tools
                .iter()
                .map(|n| ExposedTool {
                    name: (*n).into(),
                    description: format!("{n} desc"),
                    permission: ToolPermission::Read,
                })
                .collect(),
            a2a_endpoint: None,
        }
    }

    /// H-8：`fs_read` 的大文件提示只有在**确实注册了**文件传输 `read_file` 工具时
    /// 才补成直接可执行的调用参数；正文长度必须仍等于 `delivered`。
    #[tokio::test]
    async fn large_file_hint_becomes_executable_only_when_transfer_tool_exists() {
        use crate::tools::ToolResult;
        struct Stub;
        impl LocalToolHandler for Stub {
            fn call<'a>(&'a self, _args: &'a serde_json::Value) -> BoxFuture<'a, ToolResult> {
                Box::pin(async { ToolResult::ok("{}") })
            }
        }

        let (b, _t, dir) = bridge(vec![]);
        b.register_tool("fs_read", "读文件", ToolPermission::Read);
        let big = dir.path().join("big.txt");
        std::fs::write(&big, "a".repeat(2 * 1024 * 1024)).unwrap();
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(1),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "fs_read",
                "arguments": { "path": big.display().to_string() }
            }),
        };

        // 1) 没装插件 ⇒ 只有通用提示，不给假工具名。
        let resp = b.handle_request(&req).await;
        let text = resp.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        let (header, body) = text.split_once('\n').unwrap();
        assert!(header.contains("large=true"), "{header}");
        assert!(!header.contains("transfer_tool="), "{header}");
        let delivered: u64 = header
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("delivered="))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(body.len() as u64, delivered, "正文长度必须等于 delivered");

        // 2) 注册了 read_file ⇒ 状态头带可直接执行的参数，正文仍不变。
        assert!(b.register_tool_handler(
            crate::mcp::TRANSFER_READ_TOOL,
            "取文件",
            ToolPermission::Execute,
            serde_json::json!({ "type": "object" }),
            Arc::new(Stub),
        ));
        let resp = b.handle_request(&req).await;
        let text = resp.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        let (header, body) = text.split_once('\n').unwrap();
        assert!(header.contains("large=true"), "{header}");
        assert!(header.contains("transfer_tool=read_file"), "{header}");
        assert!(header.contains("transfer_offset=0"), "{header}");
        assert!(header.contains("transfer_length=2097152"), "{header}");
        assert_eq!(body.len() as u64, delivered, "提示不得改动正文");
    }

    #[tokio::test]
    async fn tools_list_aggregates_namespaces() {
        let (b, _t, _d) = bridge(vec![
            (
                String::from("aa01"),
                String::from("home_win11"),
                vec![String::from("fs_read")],
            ),
            (
                String::from("bb02"),
                String::from("cloud_ubuntu"),
                vec![String::from("shell_exec")],
            ),
        ]);
        b.register_tool("local_echo", "本地", ToolPermission::Read);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        b.add_remote_node("cloud_ubuntu", "bb02", cap("cloud_ubuntu", &["shell_exec"]));

        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(1),
            method: "tools/list".into(),
            params: serde_json::json!({}),
        };
        let resp = b.handle_request(&req).await;
        let tools = resp.result.unwrap()["tools"].as_array().unwrap().clone();
        let names: Vec<String> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(
            names.contains(&"home_win11__fs_read".to_string()),
            "{names:?}"
        );
        assert!(
            names.contains(&"cloud_ubuntu__shell_exec".to_string()),
            "{names:?}"
        );
        assert!(names.contains(&"local_echo".to_string()), "{names:?}");
    }

    /// G-5：客户端会话观测（只统计，不参与鉴权）。
    #[tokio::test]
    async fn client_sessions_track_activity_per_key() {
        let (b, _t, _d) = bridge(vec![]);
        let init = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(1),
            method: "initialize".into(),
            params: serde_json::json!({
                "protocolVersion": "2025-06-18",
                "clientInfo": { "name": "claude-code", "version": "1.2.3" }
            }),
        };
        b.touch_client("sess-a", "http", &init);
        let call = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(2),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "fs_read", "arguments": {} }),
        };
        b.touch_client("sess-a", "http", &call);
        b.touch_client("stdio", "stdio", &call);
        let list = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(3),
            method: "tools/list".into(),
            params: serde_json::json!({}),
        };
        b.touch_client("sess-a", "http", &list);

        let sessions = b.client_sessions();
        assert_eq!(sessions.len(), 2, "两个会话键各一条");
        let http = sessions
            .iter()
            .find(|s| s.key == "sess-a")
            .expect("HTTP 会话必须在");
        assert_eq!(http.transport, "http");
        assert_eq!(http.client_name.as_deref(), Some("claude-code"));
        assert_eq!(http.client_version.as_deref(), Some("1.2.3"));
        assert_eq!(http.agent.as_deref(), Some("claude-code"));
        assert_eq!(http.calls, 1);
        assert_eq!(http.list_calls, 1);
        let stdio = sessions
            .iter()
            .find(|s| s.key == "stdio")
            .expect("stdio 会话必须在");
        assert_eq!(stdio.transport, "stdio");
        assert!(
            stdio.client_name.is_none(),
            "未 initialize 不得编造客户端名"
        );
        assert_eq!(stdio.calls, 1);
    }

    #[tokio::test]
    async fn prefix_routes_to_correct_node() {
        let (b, t, _d) = bridge(vec![
            (
                String::from("aa01"),
                String::from("home_win11"),
                vec![String::from("fs_read")],
            ),
            (
                String::from("bb02"),
                String::from("cloud_ubuntu"),
                vec![String::from("shell_exec")],
            ),
        ]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        b.add_remote_node("cloud_ubuntu", "bb02", cap("cloud_ubuntu", &["shell_exec"]));

        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(2),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "cloud_ubuntu__shell_exec", "arguments": { "command": "ls" } }),
        };
        let resp = b.handle_request(&req).await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        // 路由必须命中 **cloud_ubuntu**（bb02），而不是 home_win11。
        let calls = t.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "bb02", "应路由到 cloud_ubuntu");
        assert_eq!(calls[0].2, "shell_exec");
        assert_eq!(calls[0].1, "0011223344556677", "调用方 ID 应为本节点");
    }

    #[tokio::test]
    async fn call_to_unexposed_tool_is_rejected() {
        let (b, t, _d) = bridge(vec![(
            String::from("aa01"),
            String::from("home_win11"),
            vec![String::from("fs_read")],
        )]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(3),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "home_win11__shell_exec", "arguments": {} }),
        };
        let resp = b.handle_request(&req).await;
        assert!(resp.error.is_some(), "未暴露的工具必须被拒");
        assert_eq!(t.calls.lock().unwrap().len(), 0, "被拒的调用不得发出");
    }

    #[tokio::test]
    async fn call_to_offline_node_reports_unreachable() {
        let (b, t, _d) = bridge(vec![(
            String::from("aa01"),
            String::from("home_win11"),
            vec![String::from("fs_read")],
        )]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        // 目标节点**不可达**（模拟节点掉线）。
        t.reachable.lock().unwrap().clear();
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(4),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "home_win11__fs_read", "arguments": {} }),
        };
        let resp = b.handle_request(&req).await;
        assert!(resp.error.is_some());
        assert_eq!(resp.error.unwrap().code, error_codes::TARGET_UNREACHABLE);
    }

    #[tokio::test]
    async fn unknown_tool_is_rejected() {
        let (b, _t, _d) = bridge(vec![]);
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(5),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "nope__nope", "arguments": {} }),
        };
        let resp = b.handle_request(&req).await;
        assert_eq!(resp.error.unwrap().code, error_codes::METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn local_tool_executes_and_is_audited() {
        let (b, _t, d) = bridge(vec![]);
        b.register_tool("local_echo", "本地回显", ToolPermission::Read);
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(6),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "local_echo", "arguments": {} }),
        };
        let resp = b.handle_request(&req).await;
        assert!(resp.error.is_none());
        // 审计文件应有记录。
        let text = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        assert!(text.contains("local_echo"), "{text}");
        assert!(text.contains("0011223344556677"), "{text}");
    }

    #[tokio::test]
    async fn stream_returns_chunks_in_order() {
        let (b, t, _d) = bridge(vec![(
            String::from("aa01"),
            String::from("home_win11"),
            vec![String::from("fs_read")],
        )]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        t.reachable.lock().unwrap().push("aa01".into());
        let chunks = b
            .call_remote_stream("home_win11", "fs_read", &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[2]["chunk"], 3);
        assert_eq!(chunks[2]["text"], "done");
    }

    #[tokio::test]
    async fn three_node_grid_cross_call() {
        // ≥3 节点：A(本地) + B + C，验证跨机调用链。
        let (b, t, _d) = bridge(vec![
            (
                String::from("bb02"),
                String::from("node_b"),
                vec![String::from("fs_read")],
            ),
            (
                String::from("cc03"),
                String::from("node_c"),
                vec![String::from("fs_search")],
            ),
        ]);
        b.register_tool("local_tool", "本地", ToolPermission::Read);
        b.add_remote_node("node_b", "bb02", cap("node_b", &["fs_read"]));
        b.add_remote_node("node_c", "cc03", cap("node_c", &["fs_search"]));
        t.reachable
            .lock()
            .unwrap()
            .extend(["bb02".into(), "cc03".into()]);

        // 调 B。
        let r1 = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(7),
                method: "tools/call".into(),
                params: serde_json::json!({ "name": "node_b__fs_read", "arguments": {} }),
            })
            .await;
        assert!(r1.error.is_none());
        // 调 C。
        let r2 = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(8),
                method: "tools/call".into(),
                params: serde_json::json!({ "name": "node_c__fs_search", "arguments": {} }),
            })
            .await;
        assert!(r2.error.is_none());
        let calls = t.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "bb02");
        assert_eq!(calls[1].0, "cc03");
    }

    #[tokio::test]
    async fn method_not_found_for_unknown_method() {
        let (b, _t, _d) = bridge(vec![]);
        let resp = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(9),
                method: "resources/list".into(),
                params: serde_json::json!({}),
            })
            .await;
        assert_eq!(resp.error.unwrap().code, error_codes::METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn initialize_negotiates_supported_versions() {
        let (bridge, _transport, _dir) = bridge(vec![]);
        for (requested, expected) in [
            ("2025-06-18", "2025-06-18"),
            ("2025-11-25", "2025-11-25"),
            ("2099-01-01", "2025-11-25"),
        ] {
            let response = bridge
                .handle_request(&RpcRequest {
                    jsonrpc: "2.0".into(),
                    id: RpcId::Num(1),
                    method: "initialize".into(),
                    params: serde_json::json!({"protocolVersion": requested}),
                })
                .await;
            let result = response.result.unwrap();
            assert_eq!(result["protocolVersion"], expected);
            assert_eq!(
                result["capabilities"]["tools"]["listChanged"], true,
                "D-7：桥接器已有 list_changed 广播通道，必须如实声明 true"
            );
        }
    }

    #[tokio::test]
    async fn ping_and_tool_errors_are_mcp_conformant() {
        let (bridge, _transport, _dir) = bridge(vec![]);
        let response = bridge
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(7),
                method: "ping".into(),
                params: serde_json::json!({}),
            })
            .await;
        assert_eq!(response.result, Some(serde_json::json!({})));

        // 失败工具没有 output 时，content 必须携带可读错误，而不是空文本块。
        let result = ToolResult::err("路径不在允许目录内");
        let payload = tool_result_payload(&result);
        assert_eq!(payload["isError"], true);
        assert_eq!(payload["content"][0]["text"], "路径不在允许目录内");

        let payload = normalize_tool_result_payload(serde_json::json!({
            "ok": false,
            "output": "partial output",
            "error": "boom",
        }));
        assert_eq!(payload["content"].as_array().unwrap().len(), 2);
        assert_eq!(payload["content"][0]["text"], "partial output");
        assert_eq!(payload["content"][1]["text"], "boom");

        let payload = normalize_tool_result_payload(serde_json::json!({
            "ok": true,
            "content": [],
            "output": "ok",
        }));
        assert_eq!(payload["content"][0]["text"], "ok");
    }

    /// **本机节点不得出现在远端联邦表里**（否则本机工具会以
    /// `<自己的别名>__<工具>` 重复出现，客户端可能误选 ⇒ 变成「转发给自己」）。
    #[tokio::test]
    async fn self_node_is_excluded_from_remote_federation() {
        let (b, _t, _d) = bridge(vec![]);
        b.register_tool("fs_read", "读文件", ToolPermission::Read);
        // 模拟路由视图：全网已宣告能力的节点（**含本机** client-win11）+ 远端 cloud-ubuntu。
        let self_cap = cap("local_win11", &["fs_read"]);
        let remote_cap = cap("cloud-ubuntu", &["fs_read"]);
        b.refresh_remote_nodes(|| {
            vec![
                ("0011223344556677".into(), "local_win11".into(), self_cap),
                ("bb02".into(), "cloud-ubuntu".into(), remote_cap),
            ]
        });
        let names: Vec<String> = b.federated_tools().into_iter().map(|t| t.name).collect();
        // 本机工具只以**无前缀**形式出现一次。
        assert_eq!(
            names.iter().filter(|n| *n == "fs_read").count(),
            1,
            "本机工具应只出现一次（无前缀）：{names:?}"
        );
        assert!(
            !names.iter().any(|n| n == "client-win11__fs_read"),
            "本机不得以带前缀形式出现：{names:?}"
        );
        // 远端工具带前缀。
        assert!(
            names.iter().any(|n| n == "cloud-ubuntu__fs_read"),
            "远端工具应带命名空间前缀：{names:?}"
        );
    }

    #[tokio::test]
    async fn self_node_is_excluded_even_when_advertised_alias_differs() {
        let (b, _t, _d) = bridge(vec![]);
        b.register_tool("fs_read", "读文件", ToolPermission::Read);
        b.refresh_remote_nodes(|| {
            vec![(
                "0011223344556677".into(),
                "node-d0756cec".into(),
                cap("node-d0756cec", &["fs_read"]),
            )]
        });
        let names: Vec<String> = b.federated_tools().into_iter().map(|t| t.name).collect();
        assert_eq!(names, vec!["fs_read"]);
    }

    /// 客户端缓存了带前缀的本机工具名时，应**就地执行**（不绕一圈转发给自己）。
    #[tokio::test]
    async fn self_prefixed_tool_is_executed_locally() {
        let (b, t, _d) = bridge(vec![]);
        b.register_tool("fs_read", "读文件", ToolPermission::Read);
        let resp = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(21),
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "local_win11__fs_read",
                    "arguments": { "path": "/nonexistent" }
                }),
            })
            .await;
        // 应当**已执行**（得到沙箱拒绝的结果），而**不是**「未知工具」，
        // 也不该发出任何跨网调用。
        assert!(resp.error.is_none(), "应已就地处理：{:?}", resp.error);
        let payload = resp.result.unwrap();
        assert_eq!(payload["ok"], serde_json::json!(false));
        assert_eq!(t.calls.lock().unwrap().len(), 0, "不应发出跨网调用");
    }

    /// B4：本地审计必须带 `call_id`（= 客户端请求 id）与耗时。
    #[tokio::test]
    async fn local_audit_carries_request_id_and_duration() {
        let (b, _t, _d) = bridge(vec![]);
        b.register_tool("fs_read", "读文件", ToolPermission::Read);
        let _ = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Str("local-42".into()),
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "fs_read",
                    "arguments": { "path": "/nonexistent" }
                }),
            })
            .await;
        let entries = b.recent_audit(10);
        assert!(!entries.is_empty(), "本地调用必须留审计");
        let entry = &entries[0];
        assert_eq!(entry.call_id.as_deref(), Some("local-42"));
        assert!(entry.duration_ms.is_some(), "本地审计必须带耗时");
    }

    /// B4：转发审计必须带**远端**响应 id（= 被调方审计的 `call_id`）与耗时，
    /// 而不是本地请求 id —— 否则跨节点调用链在桥接处断裂。
    #[tokio::test]
    async fn forward_audit_carries_remote_call_id_and_duration() {
        let (b, _t, _d) = bridge(vec![(
            String::from("aa01"),
            String::from("home_win11"),
            vec![String::from("fs_read")],
        )]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        let resp = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(7),
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "home_win11__fs_read",
                    "arguments": { "path": "/tmp/x" }
                }),
            })
            .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        let entries = b.recent_audit(10);
        let forwarded = entries
            .iter()
            .find(|e| e.outcome == "forwarded")
            .expect("应有一条转发审计");
        // 假传输回的是 `RpcId::Num(0)`；本地请求 id 是 7 —— 必须记远端那个。
        assert_eq!(forwarded.call_id.as_deref(), Some("0"));
        assert_ne!(forwarded.call_id.as_deref(), Some("7"));
        assert!(forwarded.duration_ms.is_some(), "转发审计必须带耗时");
        // JSON-RPC 响应 id 必须改写回本地请求 id（既有契约，不能被本次改动破坏）。
        assert_eq!(resp.id, RpcId::Num(7));
    }

    /// 桥接器的本地执行器必须与入站端点**共用**沙箱句柄：保存策略后本地调用立即生效。
    ///
    /// 旧实现里桥接器持有启动时固定的 `ToolExecutor`，`PUT /agent/sandbox` 只热更新
    /// 入站端点 —— 用户在沙箱页加了目录，本地 `fs_read` 仍被旧策略拒绝。
    #[tokio::test]
    async fn bridge_local_calls_follow_hot_replaced_sandbox_policy() {
        use crate::sandbox::{AllowedDir, DirMode};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hello.txt");
        std::fs::write(&file, "shared-sandbox").unwrap();
        let (b, _t, _d) = bridge(vec![]);
        b.register_tool("fs_read", "读文件", ToolPermission::Read);
        let call = || RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(41),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "fs_read",
                "arguments": { "path": file.display().to_string() }
            }),
        };
        // 启动策略不含该目录 ⇒ 拒绝。
        let before = b.handle_request(&call()).await;
        assert_eq!(
            before.result.as_ref().unwrap()["ok"],
            serde_json::json!(false),
            "旧策略下应被拒"
        );
        // 热替换策略（与入站端点共用句柄时，控制台保存走的就是这条路径）。
        b.replace_sandbox_policy(SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            ..Default::default()
        });
        let after = b.handle_request(&call()).await;
        assert_eq!(
            after.result.as_ref().unwrap()["ok"],
            serde_json::json!(true),
            "保存后本地调用必须立即按新策略放行：{after:?}"
        );
    }

    /// B-4：桥接器把 MCP 客户端自报的智能体名（`initialize.clientInfo.name`）
    /// 透传给被调方 —— 否则被调方策略里按 `caller_agent` 写的规则永不匹配。
    #[tokio::test]
    async fn bridge_forwards_the_client_agent_name() {
        let (b, t, _d) = bridge(vec![(
            String::from("aa01"),
            String::from("home_win11"),
            vec![String::from("fs_read")],
        )]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        // 客户端握手时自报身份。
        let _ = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(1),
                method: "initialize".into(),
                params: serde_json::json!({
                    "protocolVersion": "2025-06-18",
                    "clientInfo": { "name": "codex-home", "version": "1.0" }
                }),
            })
            .await;
        assert_eq!(b.client_agent().as_deref(), Some("codex-home"));

        let resp = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(2),
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "home_win11__fs_read",
                    "arguments": { "path": "/tmp/x" }
                }),
            })
            .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        let context = t.context.lock().unwrap().clone();
        assert_eq!(context.len(), 1);
        assert_eq!(context[0].0.as_deref(), Some("codex-home"));
    }

    /// B-4：未握手（或客户端没报名字）时不带 agent 字段，被调方回退缺省 `remote`。
    #[tokio::test]
    async fn bridge_omits_agent_when_client_did_not_initialize() {
        let (b, t, _d) = bridge(vec![(
            String::from("aa01"),
            String::from("home_win11"),
            vec![String::from("fs_read")],
        )]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        let _ = b
            .handle_request(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(2),
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "home_win11__fs_read",
                    "arguments": { "path": "/tmp/x" }
                }),
            })
            .await;
        assert_eq!(b.client_agent(), None);
        let context = t.context.lock().unwrap().clone();
        assert_eq!(context.len(), 1);
        assert_eq!(context[0].0, None);
    }

    /// B-4：多会话共享同一桥接器时，`initialize` 自报的智能体名按会话隔离。
    #[tokio::test]
    async fn scoped_requests_isolate_client_agent_per_session() {
        let (b, t, _d) = bridge(vec![(
            String::from("aa01"),
            String::from("home_win11"),
            vec![String::from("fs_read")],
        )]);
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        let init = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(1),
            method: "initialize".into(),
            params: serde_json::json!({
                "protocolVersion": "2025-06-18",
                "clientInfo": { "name": "codex-home", "version": "1.0" }
            }),
        };
        b.touch_client("sess-a", "http", &init);
        let _ = b.handle_request_scoped(Some("sess-a"), &init).await;

        let call = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(2),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "home_win11__fs_read",
                "arguments": { "path": "/tmp/x" }
            }),
        };
        // 会话 A 已握手：带 codex-home；会话 B 从未握手：不能继承 A 的 agent 名。
        b.touch_client("sess-b", "http", &call);
        let _ = b.handle_request_scoped(Some("sess-b"), &call).await;
        b.touch_client("sess-a", "http", &call);
        let _ = b.handle_request_scoped(Some("sess-a"), &call).await;
        let context = t.context.lock().unwrap().clone();
        assert_eq!(context.len(), 2);
        assert_eq!(context[0].0, None, "未初始化的会话不能继承其他会话的 agent");
        assert_eq!(context[1].0.as_deref(), Some("codex-home"));
    }

    #[test]
    fn tracked_clients_are_bounded_and_forgettable() {
        let (b, _t, _d) = bridge(vec![]);
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(1),
            method: "ping".into(),
            params: serde_json::Value::Null,
        };
        for i in 0..(MAX_TRACKED_CLIENTS + 40) {
            b.touch_client(&format!("sess-{i}"), "http", &req);
        }
        assert!(b.client_sessions().len() <= MAX_TRACKED_CLIENTS);
        b.forget_client("sess-299");
        assert!(!b.client_sessions().iter().any(|s| s.key == "sess-299"));
    }

    #[test]
    fn inflight_guard_cleans_up_when_request_is_abandoned() {
        let (b, _t, _d) = bridge(vec![]);
        b.inflight_remote
            .lock()
            .unwrap()
            .insert("7".into(), ("node".into(), "remote-7".into()));
        {
            let _guard = InflightGuard {
                bridge: &b,
                local_id: "7".into(),
                remote_request_id: "remote-7".into(),
            };
        }
        assert!(b.inflight_remote.lock().unwrap().is_empty());
    }

    #[test]
    fn builtin_tools_cannot_be_unregistered_by_plugins() {
        let (mut b, _t, _d) = bridge(vec![]);
        register_builtin_tools(&mut b);
        assert!(!b.unregister_tool("fs_read"));
        assert!(!b.unregister_tool("shell_exec"));
        assert!(b
            .registry
            .lock()
            .unwrap()
            .tools()
            .iter()
            .any(|t| t.name == "fs_read"));
        assert!(b.register_tool("plugin_dyn", "动态", ToolPermission::Read));
        assert!(b.unregister_tool("plugin_dyn"));
    }

    #[tokio::test]
    async fn business_denial_does_not_open_circuit_but_daily_budget_limits_mcp() {
        struct DenyTransport {
            calls: std::sync::atomic::AtomicUsize,
        }
        impl AgentTransport for DenyTransport {
            fn call_remote<'a>(
                &'a self,
                _target: &'a str,
                _caller: &'a str,
                _tool: &'a str,
                _args: &'a serde_json::Value,
            ) -> BoxFuture<'a, Result<RpcResponse, String>> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async {
                    Ok(RpcResponse::err(
                        RpcId::Num(1),
                        error_codes::PERMISSION_DENIED,
                        "授权策略拒绝：测试拒绝",
                    ))
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let transport = Arc::new(DenyTransport {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let b = McpBridge::new(
            "0011223344556677",
            "local_win11",
            SandboxPolicy::default(),
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            transport.clone(),
        );
        b.add_remote_node("home_win11", "aa01", cap("home_win11", &["fs_read"]));
        let guard = crate::outbound_guard::OutboundGuard::with_limits(
            4,
            120,
            2,
            std::time::Duration::from_secs(60),
        );
        guard.update_limits(4, 120, 4);
        b.set_outbound_guard(guard.clone());

        for i in 0..4 {
            let req = RpcRequest {
                jsonrpc: "2.0".into(),
                id: RpcId::Num(i + 1),
                method: "tools/call".into(),
                params: serde_json::json!({ "name": "home_win11__fs_read", "arguments": {} }),
            };
            let resp = b.handle_request(&req).await;
            assert_eq!(
                resp.error.as_ref().map(|e| e.code),
                Some(error_codes::PERMISSION_DENIED),
                "第 {} 次应透传权限拒绝而非本地拦截: {:?}",
                i + 1,
                resp.error
            );
        }
        assert_eq!(transport.calls.load(std::sync::atomic::Ordering::SeqCst), 4);
        // failure_threshold=2，但 4 次 PERMISSION_DENIED 是业务拒绝，不得触发熔断。
        let permit = guard.acquire("aa01").await;
        assert!(permit.is_ok(), "业务拒绝不得计入 OutboundGuard 熔断失败");
        drop(permit);

        // 第 5 次超过 daily_budget=4，被本地 guard 拦截（OUTBOUND_LIMITED），不再打到远端。
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(99),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "home_win11__fs_read", "arguments": {} }),
        };
        let resp = b.handle_request(&req).await;
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(error_codes::OUTBOUND_LIMITED),
            "超出日预算的 MCP 跨机调用必须返回 OUTBOUND_LIMITED"
        );
        assert_eq!(transport.calls.load(std::sync::atomic::Ordering::SeqCst), 4);
    }
}
