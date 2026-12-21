//! External Service 适配器：MCP Streamable HTTP 与最小 A2A 文本技能。
//!
//! 本模块不把外部服务加载进 Core，而是把它当作已有独立进程：
//! - MCP：JSON-RPC 2.0 over HTTP，先 `initialize`，再 `tools/list` / `tools/call`；
//! - A2A：读取 agent card 的 skills，调用时发送 `message/send` 文本消息。
//!
//! 所有请求都受超时、响应体上限和 Manifest 的 `agent.read` / `agent.task`
//! 权限约束；外部工具描述被视为不可信数据，不执行其中任何指令。

use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use futures_util::StreamExt;
use mhop_plugin::{ExternalProtocol, Runtime};
use mobihop_agent::sandbox::ToolPermission;
use mobihop_agent::{LocalToolHandler, McpBridge, ToolResult};
use serde_json::{json, Value};

use crate::error::RuntimeError;
use crate::loaded::LoadedPlugin;
use crate::tool::RuntimeTool;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
static TLS_PROVIDER: Once = Once::new();

/// 外部 MCP/A2A 服务句柄。
#[derive(Clone)]
pub struct ExternalService {
    plugin_id: String,
    protocol: ExternalProtocol,
    url: String,
    endpoint: Arc<Mutex<String>>,
    session_id: Arc<Mutex<Option<String>>>,
    /// 初始化协商出的 MCP 协议版本；后续请求必须通过 MCP-Protocol-Version 回传。
    protocol_version: Arc<Mutex<Option<String>>>,
    initialized: Arc<Mutex<bool>>,
    /// 串行化首次 initialize，避免并发工具刷新重复握手。
    init_lock: Arc<tokio::sync::Mutex<()>>,
    client: reqwest::Client,
    /// 授权快照；调用前复核，撤销后立即停用。
    plugin: LoadedPlugin,
}

/// 工具调用结果；`is_error` 来自 MCP 的 `isError`。
#[derive(Clone, Debug)]
pub struct ExternalCall {
    pub value: Value,
    pub is_error: bool,
}

impl ExternalService {
    /// 从已启用插件构造，并检查外部服务所需权限。
    pub fn new(plugin: &LoadedPlugin) -> Result<Self, RuntimeError> {
        plugin.require_runtime(Runtime::ExternalService)?;
        plugin.require("agent.read")?;
        plugin.require("agent.task")?;
        let url = plugin.manifest().entrypoint.clone().ok_or_else(|| {
            RuntimeError::Config("external-service requires entrypoint URL".into())
        })?;
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(RuntimeError::Config(
                "external-service entrypoint must be http(s)".into(),
            ));
        }
        let protocol = plugin
            .manifest()
            .external
            .as_ref()
            .map(|config| config.protocol)
            .unwrap_or_default();
        TLS_PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        let client = reqwest::Client::builder()
            .timeout(DEFAULT_TIMEOUT)
            // 不跟随任何重定向：reqwest 默认最多跟随 10 跳，且跨源时会保留
            // 自定义头（如 `Mcp-Session-Id`）并可能以 307/308 重放 POST 正文。
            // external-service 的 A2A card 端点受同源约束，重定向等于绕过这层约束把
            // 工具调用参数发给另一个源；3xx 直接按 HTTP 状态错误返回（与
            // http-request 导入的“无重定向”语义一致）。
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!(
                "mobihop-plugin-runtime/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|e| RuntimeError::Http(e.to_string()))?;
        Ok(Self {
            plugin_id: plugin.manifest().id.clone(),
            protocol,
            endpoint: Arc::new(Mutex::new(url.clone())),
            url,
            session_id: Arc::new(Mutex::new(None)),
            protocol_version: Arc::new(Mutex::new(None)),
            initialized: Arc::new(Mutex::new(false)),
            init_lock: Arc::new(tokio::sync::Mutex::new(())),
            client,
            plugin: plugin.clone(),
        })
    }

    pub fn protocol(&self) -> ExternalProtocol {
        self.protocol
    }

    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// 发现外部工具。MCP 会先执行一次初始化握手。
    pub async fn list_tools(&self) -> Result<Vec<RuntimeTool>, RuntimeError> {
        self.plugin.revalidate()?;
        match self.protocol {
            ExternalProtocol::Mcp => self.list_mcp_tools().await,
            ExternalProtocol::A2a => self.list_a2a_tools().await,
        }
    }

    /// 调用一个外部工具。名称必须来自最近一次 `list_tools` 的结果。
    pub async fn call_tool(&self, name: &str, args: &Value) -> Result<ExternalCall, RuntimeError> {
        // 撤销/停用后外部服务不得再被调用。
        self.plugin.revalidate()?;
        match self.protocol {
            ExternalProtocol::Mcp => self.call_mcp_tool(name, args).await,
            ExternalProtocol::A2a => self.call_a2a_skill(name, args).await,
        }
    }

    async fn ensure_mcp_initialized(&self) -> Result<(), RuntimeError> {
        if *self.initialized.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(());
        }
        let _guard = self.init_lock.lock().await;
        if *self.initialized.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(());
        }
        let result = self
            .post_rpc(
                "initialize",
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "mobihop-plugin-runtime",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
            .await?;
        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or("2025-06-18")
            .to_string();
        *self
            .protocol_version
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(version);
        // 初始化完成后必须发送 initialized 通知；通知没有 id，也不能解析响应体。
        if let Err(err) = self
            .post_notification("notifications/initialized", json!({}))
            .await
        {
            // 通知失败时握手未完成，清掉版本以免下次 initialize 误带协议头。
            *self
                .protocol_version
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            return Err(err);
        }
        *self.initialized.lock().unwrap_or_else(|e| e.into_inner()) = true;
        Ok(())
    }

    async fn list_mcp_tools(&self) -> Result<Vec<RuntimeTool>, RuntimeError> {
        self.ensure_mcp_initialized().await?;
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..100 {
            let params = cursor
                .as_ref()
                .map(|cursor| json!({ "cursor": cursor }))
                .unwrap_or_else(|| json!({}));
            let result = self.post_rpc("tools/list", params).await?;
            let page = result
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    RuntimeError::Protocol("tools/list result has no tools array".into())
                })?;
            tools.extend(page.iter().filter_map(parse_mcp_tool));
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|cursor| !cursor.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                return Ok(tools);
            }
        }
        Err(RuntimeError::Protocol(
            "tools/list pagination exceeded 100 pages".into(),
        ))
    }

    async fn call_mcp_tool(&self, name: &str, args: &Value) -> Result<ExternalCall, RuntimeError> {
        self.ensure_mcp_initialized().await?;
        let result = self
            .post_rpc("tools/call", json!({ "name": name, "arguments": args }))
            .await?;
        Ok(ExternalCall {
            is_error: result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            value: result,
        })
    }

    async fn list_a2a_tools(&self) -> Result<Vec<RuntimeTool>, RuntimeError> {
        let card_url = if self.url.ends_with(".json") {
            self.url.clone()
        } else {
            format!(
                "{}/.well-known/agent-card.json",
                self.url.trim_end_matches('/')
            )
        };
        let card = self.get_json(&card_url).await?;
        if let Some(endpoint) = card.get("url").and_then(Value::as_str) {
            if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
                if same_origin(&self.url, endpoint) {
                    *self.endpoint.lock().unwrap_or_else(|e| e.into_inner()) = endpoint.to_string();
                } else {
                    // agent card 是**远端不可信数据**：它不能把请求改指到别的源。
                    // 不同源时忽略该字段，继续用 Manifest 里配置的 entrypoint。
                    tracing::warn!(
                        plugin = %self.plugin_id,
                        "A2A agent card 的 url 与配置的 entrypoint 不同源，已忽略该重定向"
                    );
                }
            }
        }
        let mut tools = Vec::new();
        if let Some(skills) = card.get("skills").and_then(Value::as_array) {
            for skill in skills {
                let Some(id) = skill.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let Some(name) = sanitize_tool_name(id) else {
                    continue;
                };
                let description = skill
                    .get("description")
                    .and_then(Value::as_str)
                    .or_else(|| skill.get("name").and_then(Value::as_str))
                    .unwrap_or("A2A skill");
                tools.push(RuntimeTool {
                    name,
                    description: description.to_string(),
                    input_schema: a2a_input_schema(),
                });
            }
        }
        if tools.is_empty() {
            tools.push(RuntimeTool {
                name: "a2a_message".into(),
                description: "Send a text message to the A2A agent".into(),
                input_schema: a2a_input_schema(),
            });
        }
        Ok(tools)
    }

    async fn call_a2a_skill(&self, name: &str, args: &Value) -> Result<ExternalCall, RuntimeError> {
        let text = args
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| args.to_string());
        let result = self
            .post_rpc(
                "message/send",
                json!({
                    "message": {
                        "role": "user",
                        "parts": [{ "kind": "text", "text": text }],
                        "messageId": format!("mhop-{name}-{}", now_millis())
                    }
                }),
            )
            .await?;
        let output = extract_a2a_text(&result).unwrap_or_else(|| result.clone());
        Ok(ExternalCall {
            value: output,
            is_error: false,
        })
    }

    async fn get_json(&self, url: &str) -> Result<Value, RuntimeError> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| RuntimeError::Http(e.to_string()))?;
        self.decode_response(response).await
    }

    async fn post_rpc(&self, method: &str, params: Value) -> Result<Value, RuntimeError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": next_request_id(),
            "method": method,
            "params": params,
        });
        let endpoint = self
            .endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut request = self
            .client
            .post(endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .json(&body);
        if let Some(session) = self
            .session_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            request = request.header("mcp-session-id", session);
        }
        if let Some(version) = self
            .protocol_version
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            request = request.header("mcp-protocol-version", version);
        }
        let response = request
            .send()
            .await
            .map_err(|e| RuntimeError::Http(e.to_string()))?;
        let session_id = response
            .headers()
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let value = self.decode_response(response).await?;
        if let Some(session_id) = session_id {
            *self.session_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(session_id);
        }
        if let Some(error) = value.get("error") {
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("JSON-RPC error");
            return Err(RuntimeError::Protocol(message.to_string()));
        }
        Ok(value.get("result").cloned().unwrap_or(Value::Null))
    }

    /// 发送 JSON-RPC 通知：无 id、服务端回 202/空体也属于成功。
    async fn post_notification(&self, method: &str, params: Value) -> Result<(), RuntimeError> {
        let body = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let endpoint = self
            .endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut request = self
            .client
            .post(endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .json(&body);
        if let Some(session) = self
            .session_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            request = request.header("mcp-session-id", session);
        }
        if let Some(version) = self
            .protocol_version
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            request = request.header("mcp-protocol-version", version);
        }
        let response = request
            .send()
            .await
            .map_err(|e| RuntimeError::Http(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(RuntimeError::HttpStatus {
                status: status.as_u16(),
                body: String::new(),
            });
        }
        Ok(())
    }

    async fn decode_response(&self, response: reqwest::Response) -> Result<Value, RuntimeError> {
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        if let Some(length) = response.content_length() {
            if length as usize > MAX_RESPONSE_BYTES {
                return Err(RuntimeError::Protocol(format!(
                    "external response exceeds {MAX_RESPONSE_BYTES} bytes"
                )));
            }
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| RuntimeError::Http(e.to_string()))?;
            if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(RuntimeError::Protocol(format!(
                    "external response exceeds {MAX_RESPONSE_BYTES} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !(200..300).contains(&status) {
            return Err(RuntimeError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).into_owned(),
            });
        }
        if content_type.starts_with("text/event-stream") {
            let text = String::from_utf8_lossy(&bytes);
            let mut data = String::new();
            let mut last_error = None;
            // SSE 的 data 字段可跨多行，事件以空行结束；一次响应也可能先带
            // 通知、再带真正的 JSON-RPC 结果，因此必须按事件边界解析。
            for line in text.lines().chain(std::iter::once("")) {
                let line = line.trim_end_matches('\r');
                if line.is_empty() {
                    if !data.is_empty() {
                        match serde_json::from_str::<Value>(&data) {
                            Ok(value)
                                if value.get("result").is_some()
                                    || value.get("error").is_some() =>
                            {
                                return Ok(value);
                            }
                            Ok(_) => {}
                            Err(error) => last_error = Some(error.to_string()),
                        }
                        data.clear();
                    }
                    continue;
                }
                let Some(rest) = line.strip_prefix("data:") else {
                    continue;
                };
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            }
            return Err(RuntimeError::Protocol(match last_error {
                Some(error) => format!("SSE response contains invalid JSON: {error}"),
                None => "SSE response contains no JSON-RPC result".into(),
            }));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| RuntimeError::Protocol(format!("invalid JSON response: {e}")))
    }
}

fn parse_mcp_tool(value: &Value) -> Option<RuntimeTool> {
    let name = sanitize_tool_name(value.get("name")?.as_str()?)?;
    let description = value
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("External MCP tool");
    let input_schema = value
        .get("inputSchema")
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
    Some(RuntimeTool {
        name,
        description: description.to_string(),
        input_schema,
    })
}

fn sanitize_tool_name(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > 128 {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(name.to_string())
}

fn a2a_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "message": { "type": "string", "description": "Text message sent to the A2A agent" }
        },
        "required": ["message"],
        "additionalProperties": false
    })
}

fn extract_a2a_text(value: &Value) -> Option<Value> {
    if let Some(parts) = value.get("parts").and_then(Value::as_array) {
        let text: Vec<String> = parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .map(str::to_string)
            .collect();
        if !text.is_empty() {
            return Some(Value::String(text.join("\n")));
        }
    }
    if let Some(artifacts) = value.get("artifacts").and_then(Value::as_array) {
        for artifact in artifacts {
            if let Some(parts) = artifact.get("parts").and_then(Value::as_array) {
                let text: Vec<String> = parts
                    .iter()
                    .filter_map(|part| part.get("text").and_then(Value::as_str))
                    .map(str::to_string)
                    .collect();
                if !text.is_empty() {
                    return Some(Value::String(text.join("\n")));
                }
            }
        }
    }
    value.as_str().map(|s| Value::String(s.to_string()))
}

/// 两个 URL 是否同源（scheme + host + 端口都相同）。
fn same_origin(left: &str, right: &str) -> bool {
    let (Ok(left), Ok(right)) = (reqwest::Url::parse(left), reqwest::Url::parse(right)) else {
        return false;
    };
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn next_request_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 把外部 MCP/A2A 工具注册进 MCP 桥接器。
///
/// 返回**真正注册成功**的工具：重名（与内置工具或其他插件冲突）的工具不会被注册，
/// 必须从本插件的“已加载工具”里剔除，否则卸载时会误删别人的工具。
pub async fn register_external_tools(
    bridge: &McpBridge,
    service: std::sync::Arc<ExternalService>,
) -> Result<Vec<RuntimeTool>, RuntimeError> {
    let tools = service.list_tools().await?;
    let mut registered = Vec::with_capacity(tools.len());
    for tool in tools {
        let proxy = std::sync::Arc::new(ExternalToolProxy {
            service: service.clone(),
            tool: tool.name.clone(),
        });
        if bridge.register_tool_handler(
            &tool.name,
            tool.description.clone(),
            ToolPermission::Execute,
            tool.input_schema.clone(),
            proxy,
        ) {
            registered.push(tool);
        } else {
            tracing::warn!(tool = %tool.name, "external tool name already taken; skipped");
        }
    }
    Ok(registered)
}

struct ExternalToolProxy {
    service: std::sync::Arc<ExternalService>,
    tool: String,
}

impl LocalToolHandler for ExternalToolProxy {
    fn call<'a>(&'a self, args: &'a Value) -> mobihop_agent::mcp::BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            match self.service.call_tool(&self.tool, args).await {
                Ok(result) => {
                    let output = serde_json::to_string_pretty(&result.value)
                        .unwrap_or_else(|_| result.value.to_string());
                    if result.is_error {
                        ToolResult::err(output)
                    } else {
                        ToolResult::ok(output)
                    }
                }
                Err(error) => ToolResult::err(error.to_string()),
            }
        })
    }
}
