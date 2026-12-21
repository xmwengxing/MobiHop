//! MobiHop Wasm Component 插件宿主骨架（Phase 4）。
//!
//! 本 crate 只负责**已安装、已启用**插件的加载与调用，不负责安装/授权/撤销；
//! 这些状态仍由 [`mhop_plugin::PluginStore`] 管理。宿主在每次 `load` 前重新检查：
//!
//! 1. 插件状态是 `Enabled`；
//! 2. 已授权权限覆盖 Manifest 请求的权限；
//! 3. runtime 是 `wasm-component`，入口路径在包目录内；
//! 4. 包哈希与安装时记录一致，Manifest 哈希也匹配。
//!
//! Wasmtime 只在启用 `plugin-wasm` feature 时编译。默认构建只暴露一个返回
//! [`HostError::FeatureDisabled`] 的占位实现，Core/CLI 不会被动拉入 JIT。
//!
//! 当前 WIT 有 `ping`/`add`/`shutdown`/`on-event` 导出，以及 `host.log`、
//! `host.get-time`、`host.register-udp-hook`、`host.update-node-meta`、
//! `host.subscribe-event`、`host.unsubscribe-event`、`host.send-peer-packet`、
//! `host.list-agent-tools`、`host.read-workspace-file`、`host.write-workspace-file`、
//! `host.git-status`。网络/Agent/workspace 已建立权限和路径边界；真实 Core 业务后端
//! 由 `HostServices` 注入，未注入时返回 backend error。
//!
//! **能力声明**：平台实际支持哪些 Host Function 由 [`HostCapability`] 与
//! [`HOST_CAPABILITIES`] 给出；后端可以用
//! [`HostServices::host_capability_support`] 把未实现的能力显式标成
//! [`HostCapabilitySupport::Unsupported`]，调用方会拿到
//! [`HOST_STATUS_UNSUPPORTED`]（-4），而不是“假成功”或含糊的 backend error。
//!
//! **授权复核**：宿主在每次调用和每次事件投递前都会重新读取插件 Registry，
//! 撤销（`revoke`）与停用（`disable`）对已加载实例**立即生效**。
//!
//! `mobihop-node` 的
//! `plugin_events` 在 `plugin-wasm` feature 下提供真实 Core 事件源并通过
//! `dispatch_event` 投递。宿主是单线程的；若后续需要并发，必须为每个插件使用独立
//! store/执行上下文，不能让插件共享 Core 锁或数据面线程。

use std::collections::{BTreeMap, BTreeSet};

mod http_loopback;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use mhop_plugin::{Permissions, PluginError};
use serde::Deserialize;

/// 每个插件 store 的内存上限（默认 16 MiB）。
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// 每次调用前的 fuel 预算（默认 10M，仅限制 WebAssembly 指令，不是墙钟 SLA）。
pub const DEFAULT_FUEL_PER_CALL: u64 = 10_000_000;
/// 单个 `.wasm` Component 的读取上限（默认 8 MiB）。
pub const DEFAULT_MAX_COMPONENT_BYTES: u64 = 8 * 1024 * 1024;
/// 单次插件调用的墙钟预算（默认 500ms）。
pub const DEFAULT_CALL_TIMEOUT_MS: u64 = 500;
/// 单个事件 payload 上限（默认 64 KiB）。
pub const DEFAULT_MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;
/// 插件自定义帧的 payload 上限（MTU 1400 - 32 字节核心头）。
pub const DEFAULT_MAX_PACKET_PAYLOAD_BYTES: usize = 1368;
/// 单次 workspace 读取/写入的数据上限（默认 1 MiB）。
pub const DEFAULT_MAX_WORKSPACE_BYTES: usize = 1024 * 1024;
/// Phase 7 Host Function 的 `args-json` 上限（默认 64 KiB）。
pub const DEFAULT_MAX_HOST_CALL_ARGS_BYTES: usize = 64 * 1024;
/// Phase 7 Host Function 的 JSON 结果上限（默认 1 MiB）。
pub const DEFAULT_MAX_HOST_CALL_RESULT_BYTES: usize = 1024 * 1024;

/// 宿主资源与加载限制。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConfig {
    /// 单个 store 允许的线性内存总量。
    pub max_memory_bytes: usize,
    /// 每次插件调用前重置的 fuel 预算；设为 0 会拒绝创建宿主。
    pub fuel_per_call: u64,
    /// 读取 Component 文件时允许的最大字节数。
    pub max_component_bytes: u64,
    /// 单次 guest 调用的墙钟超时；由 Wasmtime epoch 中断执行，不是“建议值”。
    pub call_timeout_ms: u64,
    /// 单个事件 payload 的 UTF-8 字节上限；超过时整次投递返回错误。
    pub max_event_payload_bytes: usize,
    /// 加载时把 Manifest 已授权的 `events_subscribe` 主题直接登记为活动订阅。
    ///
    /// 默认关闭：插件仍应通过 `host.subscribe-event` 显式订阅。Core 自动事件源
    /// 使用 `true`，这样没有额外生命周期钩子的插件也能在加载后收到事件；
    /// 插件仍可调用 `host.unsubscribe-event` 取消。
    pub auto_subscribe_events: bool,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            fuel_per_call: DEFAULT_FUEL_PER_CALL,
            max_component_bytes: DEFAULT_MAX_COMPONENT_BYTES,
            call_timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
            max_event_payload_bytes: DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
            auto_subscribe_events: false,
        }
    }
}

impl HostConfig {
    #[cfg(feature = "plugin-wasm")]
    fn validate(&self) -> Result<(), HostError> {
        if self.max_memory_bytes == 0 {
            return Err(HostError::InvalidConfig(
                "max_memory_bytes must be greater than zero".into(),
            ));
        }
        if self.fuel_per_call == 0 {
            return Err(HostError::InvalidConfig(
                "fuel_per_call must be greater than zero".into(),
            ));
        }
        if self.max_component_bytes == 0 {
            return Err(HostError::InvalidConfig(
                "max_component_bytes must be greater than zero".into(),
            ));
        }
        if self.call_timeout_ms == 0 {
            return Err(HostError::InvalidConfig(
                "call_timeout_ms must be greater than zero".into(),
            ));
        }
        if self.max_event_payload_bytes == 0 {
            return Err(HostError::InvalidConfig(
                "max_event_payload_bytes must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// Host Function 的成功状态。
pub const HOST_STATUS_OK: i32 = 0;
/// Host Function 被权限或白名单拒绝。
pub const HOST_STATUS_DENIED: i32 = -1;
/// Host Function 的后端未配置或执行失败。
pub const HOST_STATUS_BACKEND_ERROR: i32 = -2;
/// Host Function 参数非法。
pub const HOST_STATUS_INVALID_ARGUMENT: i32 = -3;
/// Host Function 在当前构建中明确**未实现**（能力声明为 unsupported）。
///
/// 该状态与 `HOST_STATUS_BACKEND_ERROR` 严格区分：前者是「这个能力本平台
/// 没有实现」，后者是「能力存在但这次调用失败」。不允许用假成功掩盖未实现。
pub const HOST_STATUS_UNSUPPORTED: i32 = -4;

/// A normalized loopback HTTP request passed from the policy layer to a backend.
///
/// The policy has already enforced scheme/loopback/header/body limits; a backend
/// must still refuse non-loopback targets if it resolves the host itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostHttpRequest {
    /// Upper-case HTTP method (GET, POST, ...).
    pub method: String,
    /// Absolute http URL. Host is a literal loopback IP or localhost.
    pub url: String,
    /// Lower-case header names. Forbidden transport headers are rejected.
    pub headers: BTreeMap<String, String>,
    /// Already decoded request body.
    pub body: Vec<u8>,
}

/// A bounded HTTP response returned by a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// WIT Host Function 的稳定标识；与 `wit/plugin.wit` 的 `host` 接口一一对应。
///
/// 这份枚举就是插件平台的**能力声明**：Core/CLI/文档都以它为准，
/// 新增 WIT 函数时必须同步登记，否则测试 `wit_capabilities_are_declared`
/// 会失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCapability {
    Log,
    GetTime,
    RegisterUdpHook,
    UpdateNodeMeta,
    SubscribeEvent,
    UnsubscribeEvent,
    SendPeerPacket,
    ListAgentTools,
    ReadWorkspaceFile,
    WriteWorkspaceFile,
    GitStatus,
    HostSessions,
    HostTerminal,
    HostWebproxy,
    HttpRequest,
}

impl HostCapability {
    /// WIT 中的函数名（`mhop:plugin/host@1.0.0` 接口内的短名）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::GetTime => "get-time",
            Self::RegisterUdpHook => "register-udp-hook",
            Self::UpdateNodeMeta => "update-node-meta",
            Self::SubscribeEvent => "subscribe-event",
            Self::UnsubscribeEvent => "unsubscribe-event",
            Self::SendPeerPacket => "send-peer-packet",
            Self::ListAgentTools => "list-agent-tools",
            Self::ReadWorkspaceFile => "read-workspace-file",
            Self::WriteWorkspaceFile => "write-workspace-file",
            Self::GitStatus => "git-status",
            Self::HostSessions => "host-sessions",
            Self::HostTerminal => "host-terminal",
            Self::HostWebproxy => "host-webproxy",
            Self::HttpRequest => "http-request",
        }
    }

    /// 该能力需要的权限键；`None` 表示不需要权限（诊断类）。
    pub fn required_permission(self) -> Option<&'static str> {
        match self {
            Self::Log | Self::GetTime => None,
            Self::RegisterUdpHook => Some("network.udp.hook"),
            Self::UpdateNodeMeta => Some("gossip.meta.write"),
            Self::SubscribeEvent | Self::UnsubscribeEvent => Some("events.subscribe"),
            Self::SendPeerPacket => Some("network.send"),
            Self::ListAgentTools => Some("agent.read"),
            Self::ReadWorkspaceFile => Some("workspace.files.read"),
            Self::WriteWorkspaceFile => Some("workspace.files.write"),
            Self::GitStatus => Some("workspace.git"),
            Self::HostSessions => Some("agent.session.control"),
            Self::HostTerminal => Some("agent.pty"),
            Self::HostWebproxy => Some("agent.web_proxy"),
            Self::HttpRequest => Some("http.loopback"),
        }
    }

    /// 按 WIT 名字查找能力。
    pub fn from_wit_name(name: &str) -> Option<Self> {
        HOST_CAPABILITIES
            .iter()
            .copied()
            .find(|capability| capability.as_str() == name)
    }
}

/// 宿主后端对某项能力的支持状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCapabilitySupport {
    /// 后端真实实现，调用会真正生效。
    Supported,
    /// 本构建**未实现**该能力：调用方必须拿到 `HOST_STATUS_UNSUPPORTED`，
    /// 绝不允许退化成假成功。
    Unsupported,
    /// 由后端自行裁决（默认）：后端错误按 `HOST_STATUS_BACKEND_ERROR` 处理。
    Delegated,
}

/// 平台声明的全部 WIT Host Function（能力清单）。
pub const HOST_CAPABILITIES: &[HostCapability] = &[
    HostCapability::Log,
    HostCapability::GetTime,
    HostCapability::RegisterUdpHook,
    HostCapability::UpdateNodeMeta,
    HostCapability::SubscribeEvent,
    HostCapability::UnsubscribeEvent,
    HostCapability::SendPeerPacket,
    HostCapability::ListAgentTools,
    HostCapability::ReadWorkspaceFile,
    HostCapability::WriteWorkspaceFile,
    HostCapability::GitStatus,
    HostCapability::HostSessions,
    HostCapability::HostTerminal,
    HostCapability::HostWebproxy,
    HostCapability::HttpRequest,
];

/// 一条 Host API/生命周期审计事件。
///
/// 不包含插件 payload、密钥或数据面句柄；`detail` 只放可安全记录的短描述，
/// 由宿主截断。实现方可异步落盘，不能让审计阻塞 guest 调用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAuditEvent {
    pub plugin_id: String,
    pub action: String,
    pub outcome: String,
    pub detail: String,
    /// 关联 Host 会话 / 反代 ID（可定位到具体操作对象）。
    pub session_id: Option<String>,
    pub at_ms: u64,
}

/// 宿主审计出口：Core 接到统一 `AuditLog`（C-1），本 crate 不依赖具体存储。
pub trait HostAuditSink: Send + Sync {
    fn record(&self, event: &HostAuditEvent);
}

/// 宿主提供给插件的受控后端。
///
/// Core 通过实现本 trait 接入日志、UDP 监听和节点元数据；插件永远拿不到
/// Core 的 `Router`、`UdpHub`、密钥或数据面句柄。实现必须是 `Send + Sync`，
/// 因为同一个宿主服务可能被多个插件 store 共享。
pub trait HostServices: Send + Sync {
    /// 写入宿主日志；允许丢弃或采样，不能阻塞插件线程。
    fn log(&self, level: &str, message: &str);

    /// 返回 Unix 毫秒。默认从系统时钟读取。
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// 注册一个已授权的 UDP 旁路监听端口。
    fn register_udp_hook(&self, plugin_id: &str, port: u16) -> Result<(), String>;

    /// 写入一个已授权的节点元数据键值。
    fn update_node_meta(&self, plugin_id: &str, key: &str, value: &str) -> Result<(), String>;

    /// 订阅一个已授权的事件 topic。
    fn subscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Err("event service is not configured".into())
    }

    /// 取消一个已授权的事件 topic。
    fn unsubscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Err("event service is not configured".into())
    }

    /// 记录宿主的加载/调用/动作审计。默认丢弃；Core 应注入真实审计后端。
    fn audit(&self, _event: &HostAuditEvent) {}

    /// 发送一个受权限约束的插件自定义帧。默认表示后端未接入。
    fn send_peer_packet(
        &self,
        _plugin_id: &str,
        _peer_id: &str,
        _subtype: u16,
        _payload: &[u8],
    ) -> Result<(), String> {
        Err("peer packet backend is not configured".into())
    }

    /// 列出某个 Agent 暴露的工具，返回 JSON 字符串。默认表示后端未接入。
    fn list_agent_tools(&self, _plugin_id: &str, _agent_id: &str) -> Result<String, String> {
        Err("agent backend is not configured".into())
    }

    /// 读取白名单 workspace 文件。默认表示后端未接入；后端必须再次做路径约束。
    fn read_workspace_file(&self, _plugin_id: &str, _path: &str) -> Result<Vec<u8>, String> {
        Err("workspace backend is not configured".into())
    }

    /// 写入白名单 workspace 文件。默认表示后端未接入；后端必须再次做路径约束。
    fn write_workspace_file(
        &self,
        _plugin_id: &str,
        _path: &str,
        _data: &[u8],
    ) -> Result<(), String> {
        Err("workspace backend is not configured".into())
    }

    /// 读取 Git 状态，返回 JSON 字符串。默认表示后端未接入。
    fn git_status(&self, _plugin_id: &str, _repo: &str) -> Result<String, String> {
        Err("git backend is not configured".into())
    }

    /// Phase 7：智能体 Host 会话域（创建 / 查询 / 附着 / 中断 / 终止）。
    ///
    /// `plugin_id` 用于确定会话归属：后端必须只让插件操作自己创建的会话，
    /// 不能因为参数里写了别人的会话 ID 就放行。参数与结果都是 JSON。
    fn host_sessions(
        &self,
        _plugin_id: &str,
        _method: &str,
        _args_json: &str,
    ) -> Result<String, String> {
        Err("agent host session backend is not configured".into())
    }

    /// Phase 7：终端域（写入 / 改尺寸），`data` 为 base64 原始字节。
    fn host_terminal(
        &self,
        _plugin_id: &str,
        _method: &str,
        _args_json: &str,
    ) -> Result<String, String> {
        Err("agent host terminal backend is not configured".into())
    }

    /// Phase 7：Web 反代域（启动 / 列表 / 查询 / 停止）。
    fn host_webproxy(
        &self,
        _plugin_id: &str,
        _method: &str,
        _args_json: &str,
    ) -> Result<String, String> {
        Err("agent host web proxy backend is not configured".into())
    }

    /// P2-1 ①: one loopback HTTP request.
    ///
    /// The policy has already validated the URL, headers and body size. A real
    /// backend must connect itself; it must not follow redirects or accept a
    /// hostname that resolves outside loopback.
    fn http_request(
        &self,
        _plugin_id: &str,
        _request: &HostHttpRequest,
    ) -> Result<HostHttpResponse, String> {
        Err("loopback http backend is not configured".into())
    }

    /// 该后端对本平台各项 Host 能力的支持状态。
    ///
    /// 默认 [`HostCapabilitySupport::Delegated`]：后端自己决定成败，错误按
    /// `HOST_STATUS_BACKEND_ERROR` 处理。真实接入 Core 的后端应当把「本构建
    /// 没实现」的能力显式标成 [`HostCapabilitySupport::Unsupported`]，让插件
    /// 能区分「不支持」和「调用失败」，杜绝假成功。
    fn host_capability_support(&self, _capability: HostCapability) -> HostCapabilitySupport {
        HostCapabilitySupport::Delegated
    }
}

/// 没有接入 Core 时的默认后端：日志丢弃，动作返回后端错误而不是假装成功。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableHostServices;

impl HostServices for UnavailableHostServices {
    fn log(&self, _level: &str, _message: &str) {}

    fn register_udp_hook(&self, _plugin_id: &str, _port: u16) -> Result<(), String> {
        Err("host services are not configured".into())
    }

    fn update_node_meta(&self, _plugin_id: &str, _key: &str, _value: &str) -> Result<(), String> {
        Err("host services are not configured".into())
    }
}

/// `host-sessions create` 的参数子集，策略层用它校验工作目录归属。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateScopeArgs {
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    install_dir: Option<String>,
}

/// 已加载插件的最小权限上下文。
///
/// 权限检查在**每次调用**执行，而不是只在 load 时执行：即使插件已启用，
/// 也不能访问 Manifest 未列出的端口或元数据键。
#[derive(Clone)]
pub struct HostPolicy {
    plugin_id: String,
    granted: Permissions,
    services: Arc<dyn HostServices>,
    subscriptions: Arc<Mutex<BTreeSet<String>>>,
}

impl HostPolicy {
    /// Phase 7：智能体 Host 会话域。
    ///
    /// 权限是两层：`agent.session.control` 对所有方法成立，`create` 额外需要
    /// `agent.process`（启动进程比管理已有会话更高危）。后端仍然必须按
    /// `plugin_id` 校验会话归属，参数里写别人的会话 ID 不能放行。
    pub fn host_sessions(&self, method: &str, args_json: &str) -> Result<String, i32> {
        let permission_ok = self.granted.agent_session_control
            && (method != "create" || self.granted.agent_process);
        let needed = if method == "create" {
            "agent.session.control+agent.process"
        } else {
            "agent.session.control"
        };
        if method == "create" && !self.create_scope_allowed(args_json) {
            self.audit(
                "host.sessions",
                "denied",
                "create scope outside granted workspace",
            );
            return Err(HOST_STATUS_DENIED);
        }
        self.host_call(
            "host.sessions",
            HostCapability::HostSessions,
            HOST_SESSIONS_METHODS,
            permission_ok,
            needed,
            method,
            args_json,
            |plugin, method, args| self.services.host_sessions(plugin, method, args),
        )
    }

    /// Phase 7：终端域（写入 / 改尺寸）。需要 `agent.pty`。
    pub fn host_terminal(&self, method: &str, args_json: &str) -> Result<String, i32> {
        self.host_call(
            "host.terminal",
            HostCapability::HostTerminal,
            HOST_TERMINAL_METHODS,
            self.granted.agent_pty,
            "agent.pty",
            method,
            args_json,
            |plugin, method, args| self.services.host_terminal(plugin, method, args),
        )
    }

    /// Phase 7：Web 反代域。需要 `agent.web_proxy`。
    pub fn host_webproxy(&self, method: &str, args_json: &str) -> Result<String, i32> {
        self.host_call(
            "host.webproxy",
            HostCapability::HostWebproxy,
            HOST_WEBPROXY_METHODS,
            self.granted.agent_web_proxy,
            "agent.web_proxy",
            method,
            args_json,
            |plugin, method, args| self.services.host_webproxy(plugin, method, args),
        )
    }

    /// P2-1 ①：一次受权限约束的回环 HTTP 请求。
    ///
    /// 顺序：权限 -> 参数解析/URL/头/体校验 -> 能力支持 -> 后端。请求正文、
    /// 响应正文和结果 JSON 都有上限；审计只记录方法、host:port 和状态码，
    /// 不记录查询串、头或正文。
    pub fn http_request(&self, request_json: &str) -> Result<String, i32> {
        if !self.granted.http_loopback {
            self.audit("http.request", "denied", "http.loopback");
            return Err(HOST_STATUS_DENIED);
        }
        let request = match http_loopback::parse_request(request_json) {
            Ok(request) => request,
            Err(status) => {
                self.audit("http.request", "invalid", "url/headers/body rejected");
                return Err(status);
            }
        };
        if self
            .services
            .host_capability_support(HostCapability::HttpRequest)
            == HostCapabilitySupport::Unsupported
        {
            self.audit("http.request", "unsupported", "http-request");
            return Err(HOST_STATUS_UNSUPPORTED);
        }
        let origin = url::Url::parse(&request.url)
            .ok()
            .and_then(|url| {
                url.host_str().map(|host| {
                    format!("{host}:{}", url.port_or_known_default().unwrap_or_default())
                })
            })
            .unwrap_or_else(|| "loopback".into());
        match self.services.http_request(&self.plugin_id, &request) {
            Ok(response) if !(100..=599).contains(&response.status) => {
                self.audit("http.request", "backend_error", "invalid response status");
                Err(HOST_STATUS_BACKEND_ERROR)
            }
            Ok(response) => {
                let encoded = serde_json::json!({
                    "status": response.status,
                    "headers": response.headers,
                    "bodyBase64": base64::engine::general_purpose::STANDARD.encode(&response.body),
                });
                match serde_json::to_string(&encoded) {
                    Ok(json) if json.len() <= 8 * 1024 * 1024 => {
                        self.audit(
                            "http.request",
                            "ok",
                            &format!("{} {} -> {}", request.method, origin, response.status),
                        );
                        Ok(json)
                    }
                    _ => {
                        self.audit("http.request", "resource_exhausted", "response too large");
                        Err(HOST_STATUS_BACKEND_ERROR)
                    }
                }
            }
            Err(_) => {
                self.audit(
                    "http.request",
                    "backend_error",
                    &format!("{} {}", request.method, origin),
                );
                Err(HOST_STATUS_BACKEND_ERROR)
            }
        }
    }

    /// `create` 的工作目录必须落在插件**已授权的 workspace** 内。
    ///
    /// 插件只能声明 `workspace.files.read` / `workspace.files.write` 路径；
    /// 既然 `agent.process` 允许它启动进程，就不能顺带把进程的工作目录/
    /// 安装目录指向授权范围之外（否则等于授予了任意目录读写与执行能力）。
    /// 未声明 cwd / installDir 时沿用宿主默认目录，不额外收紧。
    fn create_scope_allowed(&self, args_json: &str) -> bool {
        let Ok(args) = serde_json::from_str::<CreateScopeArgs>(args_json) else {
            // 参数不是合法 JSON：交给后端报错，不在这里放行。
            return true;
        };
        if let Some(cwd) = args.cwd.as_deref() {
            if !self.workspace_dir_allowed(cwd) {
                return false;
            }
        }
        if let Some(dir) = args.install_dir.as_deref() {
            if !self.workspace_dir_allowed(dir) {
                return false;
            }
        }
        true
    }

    /// 绝对路径是否落在已授权的 workspace 目录内。
    ///
    /// 只接受绝对路径：相对路径的含义取决于进程工作目录，无法可靠判定归属。
    /// 比较前先 `canonicalize`，避免 symlink / junction 绕过白名单。
    fn workspace_dir_allowed(&self, path: &str) -> bool {
        let candidate = std::path::Path::new(path);
        if path.is_empty() || !candidate.is_absolute() {
            return false;
        }
        let Ok(canonical_candidate) = std::fs::canonicalize(candidate) else {
            // 路径不存在：宿主启动进程时同样会失败，这里提前拒绝。
            return false;
        };
        self.granted
            .workspace_files_read
            .iter()
            .chain(self.workspace_files_write_all())
            .any(|base| {
                let base_path = std::path::Path::new(base);
                if !base_path.is_absolute() {
                    return false;
                }
                std::fs::canonicalize(base_path)
                    .map(|canonical_base| canonical_candidate.starts_with(&canonical_base))
                    .unwrap_or(false)
            })
    }

    fn workspace_files_write_all(&self) -> impl Iterator<Item = &String> {
        self.granted.workspace_files_write.iter()
    }

    /// 三个 Host API 域共用的校验 / 审计 / 转发。
    ///
    /// 顺序有意为之：先验方法白名单（参数错误不暴露权限信息），再验权限，
    /// 最后才调后端。失败一律进审计，`detail` 不含参数正文。
    #[allow(clippy::too_many_arguments)]
    fn host_call(
        &self,
        action: &str,
        capability: HostCapability,
        allowed: &[&str],
        permission_ok: bool,
        permission_key: &str,
        method: &str,
        args_json: &str,
        backend: impl FnOnce(&str, &str, &str) -> Result<String, String>,
    ) -> Result<String, i32> {
        if !allowed.contains(&method) {
            self.audit(action, "invalid", "method not allowed");
            return Err(HOST_STATUS_INVALID_ARGUMENT);
        }
        if args_json.is_empty() || args_json.len() > DEFAULT_MAX_HOST_CALL_ARGS_BYTES {
            self.audit(action, "invalid", "args size or shape rejected");
            return Err(HOST_STATUS_INVALID_ARGUMENT);
        }
        if !permission_ok {
            self.audit(action, "denied", permission_key);
            return Err(HOST_STATUS_DENIED);
        }
        if self.services.host_capability_support(capability) == HostCapabilitySupport::Unsupported {
            // 能力声明为未实现：必须明确返回“不支持”，不允许退化成假成功。
            self.audit(action, "unsupported", capability.as_str());
            return Err(HOST_STATUS_UNSUPPORTED);
        }
        match backend(&self.plugin_id, method, args_json) {
            Ok(result) if result.len() <= DEFAULT_MAX_HOST_CALL_RESULT_BYTES => {
                self.audit(action, "ok", method);
                Ok(result)
            }
            Ok(_) => {
                self.audit(action, "resource_exhausted", "result too large");
                Err(HOST_STATUS_BACKEND_ERROR)
            }
            Err(_) => {
                // 后端错误不向 guest 回传细节（可能是路径、会话 ID、内部状态）。
                self.audit(action, "backend_error", method);
                Err(HOST_STATUS_BACKEND_ERROR)
            }
        }
    }

    pub fn new(
        plugin_id: impl Into<String>,
        granted: Permissions,
        services: Arc<dyn HostServices>,
    ) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            granted,
            services,
            subscriptions: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// 运行期收窄授权（撤销后立即生效）。
    ///
    /// 宿主每次调用前会重新读取 Registry；如果用户收窄了授权，这里同步生效，
    /// 已加载实例不再保留旧权限。订阅集合保留（订阅本身仍受 topic 白名单约束）。
    pub fn replace_granted(&mut self, granted: Permissions) {
        self.granted = granted;
    }

    pub fn log(&self, level: &str, message: &str) {
        let level: String = level.chars().take(16).collect();
        let message: String = message.chars().take(1024).collect();
        self.services.log(&level, &message);
    }

    pub fn now_ms(&self) -> u64 {
        self.services.now_ms()
    }

    pub fn register_udp_hook(&self, port: u16) -> i32 {
        if port == 0 {
            self.audit("network.udp.hook", "invalid", "port 0");
            return HOST_STATUS_INVALID_ARGUMENT;
        }
        if !self.granted.network_udp_hook_ports.contains(&port) {
            self.audit("network.udp.hook", "denied", "port not granted");
            return HOST_STATUS_DENIED;
        }
        if self
            .services
            .host_capability_support(HostCapability::RegisterUdpHook)
            == HostCapabilitySupport::Unsupported
        {
            self.audit("network.udp.hook", "unsupported", "no udp hook backend");
            return HOST_STATUS_UNSUPPORTED;
        }
        match self.services.register_udp_hook(&self.plugin_id, port) {
            Ok(()) => {
                self.audit("network.udp.hook", "ok", "hook registered");
                HOST_STATUS_OK
            }
            Err(_) => {
                self.audit("network.udp.hook", "backend_error", "hook backend failed");
                HOST_STATUS_BACKEND_ERROR
            }
        }
    }

    pub fn update_node_meta(&self, key: &str, value: &str) -> i32 {
        if key.is_empty() || value.len() > 256 {
            self.audit("gossip.meta.write", "invalid", "key/value invalid");
            return HOST_STATUS_INVALID_ARGUMENT;
        }
        if !self.granted.gossip_meta_keys.iter().any(|k| k == key) {
            self.audit("gossip.meta.write", "denied", "key not granted");
            return HOST_STATUS_DENIED;
        }
        if self
            .services
            .host_capability_support(HostCapability::UpdateNodeMeta)
            == HostCapabilitySupport::Unsupported
        {
            self.audit("gossip.meta.write", "unsupported", "no node meta backend");
            return HOST_STATUS_UNSUPPORTED;
        }
        match self.services.update_node_meta(&self.plugin_id, key, value) {
            Ok(()) => {
                self.audit("gossip.meta.write", "ok", "metadata updated");
                HOST_STATUS_OK
            }
            Err(_) => {
                self.audit(
                    "gossip.meta.write",
                    "backend_error",
                    "metadata backend failed",
                );
                HOST_STATUS_BACKEND_ERROR
            }
        }
    }

    /// 事件 topic 是否仍在 Manifest/授权白名单中。
    ///
    /// `dispatch_event` 每次投递前也会调用它，避免只依赖订阅时的一次检查。
    pub fn allows_event(&self, topic: &str) -> bool {
        !topic.is_empty() && self.granted.events_subscribe.iter().any(|t| t == topic)
    }

    pub fn subscribe_event(&self, topic: &str) -> i32 {
        if topic.is_empty() {
            self.audit("events.subscribe", "invalid", "empty topic");
            return HOST_STATUS_INVALID_ARGUMENT;
        }
        if !self.allows_event(topic) {
            self.audit("events.subscribe", "denied", "topic not granted");
            return HOST_STATUS_DENIED;
        }
        match self.services.subscribe_event(&self.plugin_id, topic) {
            Ok(()) => {
                self.subscriptions
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(topic.to_string());
                self.audit("events.subscribe", "ok", topic);
                HOST_STATUS_OK
            }
            Err(_) => {
                self.audit("events.subscribe", "backend_error", "event backend failed");
                HOST_STATUS_BACKEND_ERROR
            }
        }
    }

    pub fn unsubscribe_event(&self, topic: &str) -> i32 {
        if topic.is_empty() {
            self.audit("events.unsubscribe", "invalid", "empty topic");
            return HOST_STATUS_INVALID_ARGUMENT;
        }
        if !self.allows_event(topic) {
            self.audit("events.unsubscribe", "denied", "topic not granted");
            return HOST_STATUS_DENIED;
        }
        match self.services.unsubscribe_event(&self.plugin_id, topic) {
            Ok(()) => {
                self.subscriptions
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .remove(topic);
                self.audit("events.unsubscribe", "ok", topic);
                HOST_STATUS_OK
            }
            Err(_) => {
                self.audit(
                    "events.unsubscribe",
                    "backend_error",
                    "event backend failed",
                );
                HOST_STATUS_BACKEND_ERROR
            }
        }
    }

    /// 该插件当前是否订阅了 topic（宿主投递事件前使用）。
    pub fn is_subscribed(&self, topic: &str) -> bool {
        self.subscriptions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(topic)
    }

    /// 当前订阅集合的快照，主要用于诊断/测试。
    pub fn subscribed_topics(&self) -> Vec<String> {
        self.subscriptions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// 记录一条不包含 payload/密钥的审计事件。
    pub fn audit(&self, action: &str, outcome: &str, detail: &str) {
        let detail: String = detail.chars().take(256).collect();
        self.services.audit(&HostAuditEvent {
            plugin_id: self.plugin_id.clone(),
            action: action.to_string(),
            outcome: outcome.to_string(),
            detail,
            session_id: None,
            at_ms: self.now_ms(),
        });
    }

    /// 发送一个受 `network.send` 和 subtype 白名单约束的自定义帧。
    pub fn send_peer_packet(&self, peer_id: &str, subtype: u16, payload: &[u8]) -> i32 {
        if peer_id.is_empty()
            || payload.is_empty()
            || payload.len() > DEFAULT_MAX_PACKET_PAYLOAD_BYTES
        {
            self.audit("network.send", "invalid", "peer/payload invalid");
            return HOST_STATUS_INVALID_ARGUMENT;
        }
        if !self.granted.network_send || !self.granted.packet_subtypes.contains(&subtype) {
            self.audit(
                "network.send",
                "denied",
                "permission or subtype not granted",
            );
            return HOST_STATUS_DENIED;
        }
        match self
            .services
            .send_peer_packet(&self.plugin_id, peer_id, subtype, payload)
        {
            Ok(()) => {
                self.audit("network.send", "ok", "packet queued");
                HOST_STATUS_OK
            }
            Err(_) => {
                self.audit("network.send", "backend_error", "packet backend failed");
                HOST_STATUS_BACKEND_ERROR
            }
        }
    }

    /// 列出智能体工具；返回 JSON 文本，失败时返回 Host 状态码。
    pub fn list_agent_tools(&self, agent_id: &str) -> Result<String, i32> {
        if agent_id.is_empty() {
            self.audit("agent.tools", "invalid", "empty agent id");
            return Err(HOST_STATUS_INVALID_ARGUMENT);
        }
        if !self.granted.agent_read {
            self.audit("agent.tools", "denied", "agent.read not granted");
            return Err(HOST_STATUS_DENIED);
        }
        match self.services.list_agent_tools(&self.plugin_id, agent_id) {
            Ok(tools) if tools.len() <= DEFAULT_MAX_WORKSPACE_BYTES => {
                self.audit("agent.tools", "ok", "tools listed");
                Ok(tools)
            }
            Ok(_) => {
                self.audit("agent.tools", "resource_exhausted", "tool list too large");
                Err(HOST_STATUS_BACKEND_ERROR)
            }
            Err(_) => {
                self.audit("agent.tools", "backend_error", "agent backend failed");
                Err(HOST_STATUS_BACKEND_ERROR)
            }
        }
    }

    /// 读取白名单 workspace 文件。
    pub fn read_workspace_file(&self, path: &str) -> Result<Vec<u8>, i32> {
        if path.is_empty() || !workspace_path_allowed(&self.granted.workspace_files_read, path) {
            self.audit("workspace.read", "denied", "path not in read allowlist");
            return Err(HOST_STATUS_DENIED);
        }
        match self.services.read_workspace_file(&self.plugin_id, path) {
            Ok(data) if data.len() <= DEFAULT_MAX_WORKSPACE_BYTES => {
                self.audit("workspace.read", "ok", "file read");
                Ok(data)
            }
            Ok(_) => {
                self.audit("workspace.read", "resource_exhausted", "file too large");
                Err(HOST_STATUS_BACKEND_ERROR)
            }
            Err(_) => {
                self.audit(
                    "workspace.read",
                    "backend_error",
                    "workspace backend failed",
                );
                Err(HOST_STATUS_BACKEND_ERROR)
            }
        }
    }

    /// 写入白名单 workspace 文件。
    pub fn write_workspace_file(&self, path: &str, data: &[u8]) -> i32 {
        if path.is_empty() || data.len() > DEFAULT_MAX_WORKSPACE_BYTES {
            self.audit("workspace.write", "invalid", "path/data invalid");
            return HOST_STATUS_INVALID_ARGUMENT;
        }
        if !workspace_path_allowed(&self.granted.workspace_files_write, path) {
            self.audit("workspace.write", "denied", "path not in write allowlist");
            return HOST_STATUS_DENIED;
        }
        match self
            .services
            .write_workspace_file(&self.plugin_id, path, data)
        {
            Ok(()) => {
                self.audit("workspace.write", "ok", "file written");
                HOST_STATUS_OK
            }
            Err(_) => {
                self.audit(
                    "workspace.write",
                    "backend_error",
                    "workspace backend failed",
                );
                HOST_STATUS_BACKEND_ERROR
            }
        }
    }

    /// 读取白名单 workspace 仓库的 Git 状态。
    pub fn git_status(&self, repo: &str) -> Result<String, i32> {
        if repo.is_empty() || !workspace_path_allowed(&self.granted.workspace_files_read, repo) {
            self.audit("workspace.git", "denied", "repo not in workspace allowlist");
            return Err(HOST_STATUS_DENIED);
        }
        if !self.granted.workspace_git {
            self.audit("workspace.git", "denied", "workspace.git not granted");
            return Err(HOST_STATUS_DENIED);
        }
        match self.services.git_status(&self.plugin_id, repo) {
            Ok(status) if status.len() <= DEFAULT_MAX_WORKSPACE_BYTES => {
                self.audit("workspace.git", "ok", "git status read");
                Ok(status)
            }
            Ok(_) => {
                self.audit(
                    "workspace.git",
                    "resource_exhausted",
                    "git status too large",
                );
                Err(HOST_STATUS_BACKEND_ERROR)
            }
            Err(_) => {
                self.audit("workspace.git", "backend_error", "git backend failed");
                Err(HOST_STATUS_BACKEND_ERROR)
            }
        }
    }
}

/// Phase 7：会话域允许的方法。白名单而不是黑名单，新增方法必须显式登记。
const HOST_SESSIONS_METHODS: &[&str] = &[
    "create",
    "list",
    "get",
    "attach",
    "detach",
    "interrupt",
    "terminate",
    "remove",
    // R5：控制租约（复用 agent.session.control 权限）。
    "claim",
    "observe",
    "request-control",
    "grant-control",
];
/// Phase 7：终端域允许的方法。
///
/// `read` 返回会话最近 64 KiB 的回放（base64），供插件拉取终端内容；
/// 推流式输出（事件订阅）不在本阶段范围内。
const HOST_TERMINAL_METHODS: &[&str] = &["write", "resize", "read"];
/// Phase 7：反代域允许的方法。
const HOST_WEBPROXY_METHODS: &[&str] = &["start", "list", "get", "stop"];

fn workspace_path_allowed(allowed: &[String], path: &str) -> bool {
    if path.contains('\0') || path.split(['/', '\\']).any(|part| part == "..") {
        return false;
    }
    let candidate = std::path::Path::new(path);
    allowed.iter().any(|base| {
        let base = std::path::Path::new(base);
        if candidate.is_absolute() != base.is_absolute() {
            // 绝对/相对混用没有可靠语义：不能把“相对于某个未知 cwd”的路径
            // 当成落在绝对白名单里。
            return false;
        }
        if candidate.is_absolute() {
            // 符号链接 / junction 必须在解析后比较；写入不存在的文件时，
            // 逐级回退到最近的已存在祖先，避免“父目录是链接”绕过。
            let Some(canonical_candidate) = canonicalize_allow_missing(candidate) else {
                return false;
            };
            let Ok(canonical_base) = std::fs::canonicalize(base) else {
                return false;
            };
            canonical_candidate.starts_with(&canonical_base)
        } else {
            path == base.to_string_lossy()
                || path
                    .strip_prefix(base.to_string_lossy().as_ref())
                    .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
        }
    })
}

/// 规范化路径；不存在的尾部组件逐级回退到最近的已存在祖先后再拼接。
fn canonicalize_allow_missing(path: &std::path::Path) -> Option<std::path::PathBuf> {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Some(canonical);
    }
    let parent = path.parent()?;
    let name = path.file_name()?;
    Some(canonicalize_allow_missing(parent)?.join(name))
}

/// 已加载插件的只读快照，不暴露 Wasmtime 的 store/instance。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPluginInfo {
    pub id: String,
    pub version: String,
    pub component_bytes: usize,
}

/// 一次事件广播的投递结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventDispatchReport {
    /// 成功调用 guest `on-event` 的插件数。
    pub delivered: usize,
    /// 调用失败的插件；事件广播不会因单个插件失败而中止其余投递。
    pub failures: Vec<EventDeliveryFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDeliveryFailure {
    pub plugin_id: String,
    pub message: String,
}

/// 宿主错误。`Store` 变体保留安装/状态层错误，便于调用方区分“未启用”和“加载失败”。
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("Wasm plugin host is disabled; build with feature `plugin-wasm`")]
    FeatureDisabled,

    #[error(transparent)]
    Store(#[from] PluginError),

    #[error("plugin {id} is already loaded")]
    AlreadyLoaded { id: String },

    #[error("plugin {id} is not loaded")]
    NotLoaded { id: String },

    #[error("plugin {id} is not enabled (state: {state})")]
    NotEnabled { id: String, state: &'static str },

    #[error("plugin {id} is not a wasm-component plugin")]
    UnsupportedRuntime { id: String },

    #[error("plugin {id} has not been granted all requested permissions")]
    PermissionsNotGranted { id: String },

    #[error(
        "plugin {id} instance is stale: loaded version {loaded_version}, current version {current_version}"
    )]
    StaleInstance {
        id: String,
        loaded_version: String,
        current_version: String,
    },

    #[error("plugin {id} package integrity check failed: {message}")]
    Integrity { id: String, message: String },

    #[error("plugin {id} component exceeds {limit} bytes: {size}")]
    ComponentTooLarge { id: String, size: u64, limit: u64 },

    #[error("event payload for {topic:?} exceeds {limit} bytes: {size}")]
    EventPayloadTooLarge {
        topic: String,
        size: usize,
        limit: usize,
    },

    #[error("plugin {id} call exceeded {timeout_ms}ms wall-clock budget")]
    Timeout { id: String, timeout_ms: u64 },

    #[error("plugin {id} I/O error: {message}")]
    Io { id: String, message: String },

    #[error("plugin {id} component compile failed: {message}")]
    Compile { id: String, message: String },

    #[error("plugin {id} component instantiate failed: {message}")]
    Instantiate { id: String, message: String },

    #[error("plugin {id} call failed: {message}")]
    Call { id: String, message: String },

    #[error("invalid host config: {0}")]
    InvalidConfig(String),
}

#[cfg(feature = "host-bridge")]
mod bridge;
#[cfg(feature = "host-bridge")]
pub use bridge::{
    HostApprovalDecision, HostOperationApproval, MobiHopHostServices, SessionEventSink,
};

#[cfg(feature = "plugin-wasm")]
mod wasm_host;
#[cfg(feature = "plugin-wasm")]
pub use wasm_host::WasmPluginHost;

#[cfg(not(feature = "plugin-wasm"))]
mod disabled;
#[cfg(not(feature = "plugin-wasm"))]
pub use disabled::WasmPluginHost;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_allowlist_canonicalizes_absolute_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("allowed");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(allowed.join("ok.txt"), b"ok").unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        let base = allowed.to_string_lossy().to_string();

        assert!(workspace_path_allowed(
            std::slice::from_ref(&base),
            &allowed.join("ok.txt").to_string_lossy()
        ));
        // 尚不存在的写入目标是合法的：父目录已在白名单内。
        assert!(workspace_path_allowed(
            std::slice::from_ref(&base),
            &allowed.join("new.txt").to_string_lossy()
        ));
        assert!(!workspace_path_allowed(
            std::slice::from_ref(&base),
            &outside.join("secret.txt").to_string_lossy()
        ));
        assert!(!workspace_path_allowed(
            std::slice::from_ref(&base),
            &allowed.join("../outside/secret.txt").to_string_lossy()
        ));
        // 绝对白名单不能接受相对路径。
        assert!(!workspace_path_allowed(&[base], "ok.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn workspace_allowlist_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("allowed");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        symlink(outside.join("secret.txt"), allowed.join("link.txt")).unwrap();
        let base = allowed.to_string_lossy().to_string();
        assert!(!workspace_path_allowed(
            &[base],
            &allowed.join("link.txt").to_string_lossy()
        ));
    }
}
