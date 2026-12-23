//! 远端智能体端点（Harmony H1）—— **被调用方**的工具执行与回包。
//!
//! 客户端侧（[`crate::transport::DataPlaneTransport`]）把 `tools/call` 封装成
//! `0x07 AgentRpcStream` 帧发出；**被调用方**节点收到**已解密**的帧后，
//! 由本模块执行受限工具并把结果**原路回传**（同样走 `0x07` 帧）。
//!
//! **为什么必须有这一半**：只有出站没有入站执行，跨机调用会**永远超时**
//! （实测：帧送达对端，但无人应答 ⇒ 30s 超时）。
//!
//! **零信任纪律**（ADR-0008 §5 / 可行性分析第六部分）：
//! - 工具执行**必须**过 [`crate::sandbox::SandboxPolicy`]（目录白名单 + 命令过滤）；
//! - **未授权的调用方**（不在授权来源列表）**直接拒绝**；
//! - 每次调用都写**结构化审计**（调用方 NodeId / 工具名 / 参数摘要 / 结果）；
//! - 流式结果按 `stream/chunk` 分块回传。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use mobihop_dataplane::session::InboundAgentRpc;
use mobihop_proto::agent::{AgentRpcChunk, AgentRpcFrame};
use mobihop_proto::header::NodeId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::audit::{summarize_args, AuditEntry, AuditLog};
use crate::authorization::{ApprovalRuntime, AuthAction, AuthorizationContext, RuntimeDecision};
use crate::identity::{AgentPrincipal, Principal, ResourcePrincipal};
use crate::mcp::{error_codes, RpcError, RpcId, RpcResponse};
use crate::registry::ToolPermission;
use crate::registry::ToolRegistry;
use crate::sandbox::SandboxPolicy;
use crate::tools::{CancelFlag, ToolArgs, ToolExecutor, ToolResult};
use crate::transport::AgentInbox;
use crate::trust::{TrustClass, TrustGate, TrustState};

/// 远程开机（WoL）辅助设备服务入口（由节点侧 `LocalWol` 实现）。
///
/// `wol/*` 方法走**独立授权域**：调用方身份由传输层 `peer` 给出，是否放行由实现方
/// 按 WoL sidecar 中的登记与允许列表裁决，不复用 `agent_allowed_callers`。
pub trait WakeHost: Send + Sync {
    /// 处理一次 `wol/*` 请求；错误为 `(错误码, 消息)`。
    fn handle(&self, method: &str, caller: &NodeId, params: &Value)
        -> Result<Value, (i64, String)>;
}

/// G-3：被调方提供的工具 schema 视图（由节点用 MCP 桥接器实现）。
pub trait ToolSchemaProvider: Send + Sync {
    /// `(工具名, JSON Schema)` 列表。
    fn schemas(&self) -> Vec<(String, Value)>;
}

/// E-1：跨设备会话发现的会话摘要（**不含** argv / 环境 / 令牌 / 输出）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSessionSummary {
    pub id: String,
    pub provider: String,
    /// `created` / `running` / `exited` / `terminated` / `suspended` / `expired` / `lost`。
    pub state: String,
    /// `interactive` / `headless`。
    pub interaction: String,
    #[serde(default)]
    pub workspace: Option<String>,
    pub created_at_ms: u64,
    /// 是否仍可接管（终态会话只能查看记录）。
    pub attachable: bool,
}

/// E-1：被调方提供的「本机会话目录」视图（由节点用 Host 运行时实现）。
pub trait SessionDirectory: Send + Sync {
    fn list(&self) -> Vec<RemoteSessionSummary>;
}

/// E-2：跨设备令牌签发结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedRemoteToken {
    pub token: String,
    pub session_id: String,
    pub expires_in_ms: u64,
    pub permissions: Vec<String>,
}

/// E-2：被调方的令牌签发入口（由节点用 Host 运行时实现；**必须**先过审批闸门）。
pub trait RemoteTokenIssuer: Send + Sync {
    fn issue(
        &self,
        session_id: &str,
        device_id: Option<&str>,
        permissions: &[String],
    ) -> Result<IssuedRemoteToken, String>;
}

/// Phase R-2（ADR-0025）：跨设备可见的本机已共享 Harness 摘要（不含本地密钥或任意路径）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteHarnessSummary {
    pub id: String,
    pub label: String,
    /// `"builtin"` / `"custom_cli"` / `"external_web"`。
    pub kind: String,
    pub tui: bool,
    pub web_ui: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_access_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub detected_web_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Phase R-2：`harnesses/list` RPC 响应（只含 `MeshShared` 项 + 被控端 Mesh Session 网关端口）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteHarnessDirectory {
    pub harnesses: Vec<RemoteHarnessSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_gateway_port: Option<u16>,
}

fn default_remote_mode() -> String {
    "tui".into()
}

/// Phase R-2：`sessions/create` RPC 请求（只接受已共享 `harnessId`，绝不接受远端任意 argv）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSessionCreateParams {
    pub harness_id: String,
    /// `"tui"`（默认）或 `"web"`。
    #[serde(default = "default_remote_mode")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runtime_ms: Option<u64>,
}

/// Phase R-2：`sessions/create` RPC 响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteCreatedSession {
    pub session: RemoteSessionSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_gateway_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_path: Option<String>,
    /// Phase 2：合并签发的短期 SessionToken（已绑定经 Noise 认证的调用方 NodeId）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token_expires_in_ms: Option<u64>,
}

/// Phase R-2：`sessions/action` RPC 请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSessionActionParams {
    pub session_id: String,
    /// `"claim"` / `"observe"` / `"request-control"` / `"grant-control"` / `"interrupt"` / `"terminate"`。
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// Phase R-3（ADR-0025）：`web/open` RPC 请求（打开远端托管或外部 WebUI 入口）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWebOpenParams {
    pub harness_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// 可选指定已运行的本地回环端口（须位于该 Harness 允许探测/登记范围）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_path: Option<String>,
}

/// `web/close` RPC 请求：控制端撤销最后一个浏览器授权后，回收目标节点上的回环反代。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWebCloseParams {
    pub proxy_id: String,
    pub session_id: String,
}

/// Phase R-3（ADR-0025）：`web/open` RPC 响应（含隧道模式反代信息或网内直连端口）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWebOpened {
    /// `"tunnel"` 或 `"mesh_direct"`。
    pub access_mode: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_gateway_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_port: Option<u16>,
    pub launch_path: String,
    pub cookie_isolated: bool,
    /// Phase 2：隧道模式下合并签发的 `web_proxy` SessionToken（已绑定调用方 NodeId）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token_expires_in_ms: Option<u64>,
}

/// Phase R-2/R-3（ADR-0025）：被控端提供的跨设备 Harness 发现与受控会话管理接口。
pub trait RemoteHarnessHost: Send + Sync {
    /// 只返回已启用且显式共享给组网的 Harness 清单与 Mesh Session 网关端口。
    fn list_shared(&self) -> RemoteHarnessDirectory;
    /// 按已共享的 `harnessId` 创建受控会话（由被控端注册表决定受控 argv）。
    fn create_session(
        &self,
        caller_node_id: &str,
        params: &RemoteSessionCreateParams,
    ) -> Result<RemoteCreatedSession, String>;
    /// 对指定会话执行控制动作（claim / interrupt / terminate 等）。
    fn session_action(
        &self,
        caller_node_id: &str,
        params: &RemoteSessionActionParams,
    ) -> Result<RemoteSessionSummary, String>;
    /// Phase R-3：打开已共享 Harness 的 WebUI（托管启动 / 附着回环反代 / 返回网内直连信息）。
    fn open_web(
        &self,
        _caller_node_id: &str,
        _params: &RemoteWebOpenParams,
    ) -> Result<RemoteWebOpened, String> {
        Err("本节点未实现远程 WebUI 打开能力".into())
    }

    /// 回收远程 WebUI 隧道对应的回环反代（仅匹配 owner 会话，供 `web/close` 调用）。
    fn close_web(
        &self,
        _caller_node_id: &str,
        _params: &RemoteWebCloseParams,
    ) -> Result<(), String> {
        Err("本节点未实现远程 WebUI 关闭能力".into())
    }
}

/// 远端智能体端点。
///
/// - `executor`：受限工具执行器（沙箱策略在此生效）；
/// - `registry`：本节点暴露的工具（**只有暴露的才可被调用**）；
/// - `audit`：结构化审计；
/// - `allowed_callers`：允许调用本节点工具的来源 NodeId（**空 = 拒绝一切远端调用**）。
pub struct RemoteAgentEndpoint {
    executor: LiveSandbox,
    registry: ToolRegistry,
    audit: Arc<AuditLog>,
    /// 允许调用本节点工具的来源（**空 = 拒绝一切远端调用**）。
    ///
    /// B-6：改成可热更新句柄 —— 控制台改白名单不必重启节点。
    allowed_callers: LiveCallers,
    /// Phase D：授权策略运行时（未配置策略文件时为 `None`，沿用白名单口径）。
    authz: Option<AuthzGuard>,
    /// Phase 2：三档组网信任模式（热更新句柄；None = 沿用旧白名单语义）。
    trust: Option<Arc<TrustState>>,
    /// Phase 2：统一审批/租约运行时（即便未配置策略文件也可挂起信任模式审批）。
    approval: Option<Arc<ApprovalRuntime>>,
    /// D-P1-09：request_id 幂等缓存（见 `RemoteAgentEndpoint::handle`）。
    dedup: Arc<Mutex<HashMap<(NodeId, String), DedupEntry>>>,
    /// D-3：进行中的调用（`(调用方, request_id)` → 取消标志），供 `tools/cancel` 置位。
    inflight: Arc<Mutex<HashMap<(NodeId, String), CancelFlag>>>,
    /// E-1：会话目录（未注入时 `sessions/list` 返回空列表）。
    sessions: Option<Arc<dyn SessionDirectory>>,
    /// E-2：令牌签发入口（未注入时 `tokens/request` 明确拒绝）。
    tokens: Option<Arc<dyn RemoteTokenIssuer>>,
    /// Phase R-2：跨设备 Harness 发现与受控会话管理（未注入时明确拒绝或返回空目录）。
    harness_host: Option<Arc<dyn RemoteHarnessHost>>,
    /// G-3：工具 schema 提供方（未注入时 `tools/schemas` 返回空表）。
    schemas: Option<Arc<dyn ToolSchemaProvider>>,
    /// E-8：对端身份公钥查询（未注入时带证书的调用会被拒绝，因为无法验签）。
    peer_keys: Option<Arc<dyn crate::agent_cert::PeerKeyResolver>>,
    /// E-8：是否要求每次调用都带合法证书（默认 false：缺证书时沿用自报 agent）。
    require_cert: bool,
    /// 远程开机（WoL）辅助设备服务（未注入时 `wol/*` 返回 `METHOD_NOT_FOUND`）。
    wake_host: Option<Arc<dyn WakeHost>>,
    /// Phase 3：插件贡献的动态工具（跨机调用时走插件宿主执行）。
    dynamic_tools: Mutex<HashMap<String, DynamicTool>>,
    /// 允许远端 `tools/list` / `tools/call` 使用的内置工具集合（与能力宣告对齐）。
    /// `None` = 不额外按宣告过滤（默认兼容旧行为/单测）；`Some(set)` = 仅放行集合内内置工具。
    exposed_builtin_tools: Arc<RwLock<Option<HashSet<String>>>>,
}

/// 远端动态工具的同步处理器（运行在请求执行的 `spawn_blocking` 线程上）。
pub type DynamicToolHandler = Arc<dyn Fn(&Value) -> ToolResult + Send + Sync>;

/// 远端可调用的动态工具条目。
#[derive(Clone)]
struct DynamicTool {
    permission: ToolPermission,
    handler: DynamicToolHandler,
}

/// 幂等缓存条目：记住某次 `tools/call` 的结果。
struct DedupEntry {
    result: Result<Value, (i64, String)>,
    at: Instant,
}

/// D-P1-09：幂等缓存的存活时间与容量上限。
///
/// 10 分钟足够覆盖「一次 30s 超时 + 重试」的窗口；容量 1024 条，满了淘汰最旧的。
const DEDUP_TTL: Duration = Duration::from_secs(600);
const DEDUP_MAX_ENTRIES: usize = 1024;

/// D-P1-09：发起侧在「超时自愈重试」时打上的标记（放在 `tools/call` 的
/// `params` 里）。
///
/// 只有带这个标记的请求才会去命中幂等缓存。理由：审批流程里调用方会用
/// **同一个 request_id** 先试一次（拿「需要人工审批」）、批准后再用同一个
/// request_id 重试 —— 这两次语义不同，不能被缓存吞掉；而传输层的超时重试是
/// 「同一次调用、只是没收到回包」，由发起侧显式标记。
pub const RETRY_FLAG: &str = "mh_retry";

/// 授权运行时 + 本机别名（资源 id 用 `<alias>__<tool>`）。
struct AuthzGuard {
    runtime: Arc<ApprovalRuntime>,
    self_alias: String,
}

/// 控制面与远端工具端点共用的沙箱。每次调用只取一次策略快照：文件或进程 I/O
/// 不持配置锁；更新对后续调用生效，不撤销已经开始的系统调用。
#[derive(Clone)]
pub struct LiveSandbox(Arc<RwLock<Arc<ToolExecutor>>>);

impl LiveSandbox {
    pub fn new(policy: SandboxPolicy) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(ToolExecutor::new(policy)))))
    }

    /// 当前执行器快照（每次调用取一次：保存后的新策略对后续调用立即生效，
    /// 已经开始的文件 / 进程 I/O 不受影响）。
    pub fn current(&self) -> Arc<ToolExecutor> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.current().policy().clone()
    }

    pub fn replace(&self, policy: SandboxPolicy) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(ToolExecutor::new(policy));
    }
}

/// 可热更新的**调用方白名单**（B-6）。
///
/// 语义不变：**空 = 拒绝一切远端调用**（零信任默认）。与 [`LiveSandbox`] 一样是
/// 共享句柄：控制面保存配置后 `replace`，后续入站调用立即按新白名单裁决，
/// 已经开始的系统调用不受影响。
#[derive(Clone, Debug, Default)]
pub struct LiveCallers(Arc<RwLock<Vec<NodeId>>>);

impl LiveCallers {
    pub fn new(callers: Vec<NodeId>) -> Self {
        Self(Arc::new(RwLock::new(callers)))
    }

    /// 当前白名单快照。
    pub fn snapshot(&self) -> Vec<NodeId> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 原子替换白名单。
    pub fn replace(&self, callers: Vec<NodeId>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = callers;
    }

    /// 某来源是否在白名单内。
    pub fn contains(&self, caller: &NodeId) -> bool {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|c| c == caller)
    }
}

/// B-4：调用方声明的 Agent 标识（进授权策略的 `caller_agent` 维度）。
///
/// 约束：去控制字符、截断到 64 字符；空 / 非法一律回退 `remote`
/// （与旧行为一致，策略里按 agent 名写的规则不会因为「没带字段」而误匹配）。
pub fn sanitize_agent_id(raw: Option<&str>) -> String {
    const MAX_AGENT_ID_LEN: usize = 64;
    let cleaned: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_AGENT_ID_LEN)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "remote".into()
    } else {
        cleaned.to_string()
    }
}

impl RemoteAgentEndpoint {
    /// 创建端点。
    ///
    /// `allowed_callers` 为空 ⇒ **拒绝所有远端调用**（零信任默认）。
    pub fn new(
        policy: SandboxPolicy,
        registry: ToolRegistry,
        audit: Arc<AuditLog>,
        allowed_callers: Vec<NodeId>,
    ) -> Self {
        Self::with_sandbox(LiveSandbox::new(policy), registry, audit, allowed_callers)
    }

    /// 用**共享**沙箱句柄创建端点（与进程内 MCP 桥同一份策略：控制台保存后
    /// 入站调用与桥接器的本地调用同时按新策略裁决）。
    pub fn with_sandbox(
        executor: LiveSandbox,
        registry: ToolRegistry,
        audit: Arc<AuditLog>,
        allowed_callers: Vec<NodeId>,
    ) -> Self {
        Self {
            executor,
            registry,
            audit,
            allowed_callers: LiveCallers::new(allowed_callers),
            authz: None,
            trust: None,
            approval: None,
            dedup: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            sessions: None,
            tokens: None,
            harness_host: None,
            schemas: None,
            peer_keys: None,
            require_cert: false,
            wake_host: None,
            dynamic_tools: Mutex::new(HashMap::new()),
            exposed_builtin_tools: Arc::new(RwLock::new(None)),
        }
    }

    /// 设置远端可调用的内置工具白名单（供节点侧把 `advertiseBuiltinTools` / `agent_capabilities` 接线到执行面）。
    /// `None` 表示恢复不按宣告额外限制；`Some(tools)` 同时约束远端 `tools/list` 与 `tools/call`。
    pub fn set_exposed_builtin_tools(&self, tools: Option<HashSet<String>>) {
        *self
            .exposed_builtin_tools
            .write()
            .unwrap_or_else(|e| e.into_inner()) = tools;
    }

    fn builtin_tool_exposed(&self, name: &str) -> bool {
        self.exposed_builtin_tools
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_none_or(|set| set.contains(name))
    }

    /// Phase 3：注册插件动态工具，使远端 `tools/call` 能执行插件工具。
    /// 已存在于内置注册表的同名工具拒绝覆盖。
    pub fn register_dynamic_tool(
        &self,
        name: &str,
        permission: ToolPermission,
        handler: DynamicToolHandler,
    ) -> bool {
        if self.registry.tools().iter().any(|t| t.name == name) {
            return false;
        }
        self.dynamic_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name.to_string(),
                DynamicTool {
                    permission,
                    handler,
                },
            );
        true
    }

    /// Phase 3：注销插件动态工具。
    pub fn unregister_dynamic_tool(&self, name: &str) -> bool {
        self.dynamic_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name)
            .is_some()
    }

    /// 挂上远程开机（WoL）辅助设备服务（独立授权域，不受 `allowed_callers` 限制）。
    pub fn with_wake_host(mut self, host: Arc<dyn WakeHost>) -> Self {
        self.wake_host = Some(host);
        self
    }

    /// E-8：挂上对端身份公钥查询（证书验签用）。
    pub fn with_peer_key_resolver(
        mut self,
        resolver: Arc<dyn crate::agent_cert::PeerKeyResolver>,
    ) -> Self {
        self.peer_keys = Some(resolver);
        self
    }

    /// E-8：要求每次 `tools/call` 都带合法智能体证书（缺证书即拒绝）。
    pub fn with_required_agent_cert(mut self, required: bool) -> Self {
        self.require_cert = required;
        self
    }

    /// E-1：挂上本机会话目录（跨设备会话发现）。
    pub fn with_session_directory(mut self, directory: Arc<dyn SessionDirectory>) -> Self {
        self.sessions = Some(directory);
        self
    }

    /// E-2：挂上令牌签发入口（跨设备令牌签发；调用前仍需过授权策略审批）。
    pub fn with_token_issuer(mut self, issuer: Arc<dyn RemoteTokenIssuer>) -> Self {
        self.tokens = Some(issuer);
        self
    }

    /// Phase R-2：挂上跨设备 Harness 发现与受控会话管理入口。
    pub fn with_harness_host(mut self, host: Arc<dyn RemoteHarnessHost>) -> Self {
        self.harness_host = Some(host);
        self
    }

    /// G-3：挂上工具 schema 提供方（`tools/schemas` 按需取回，不进 gossip 描述符）。
    pub fn with_tool_schemas(mut self, provider: Arc<dyn ToolSchemaProvider>) -> Self {
        self.schemas = Some(provider);
        self
    }

    /// B-6：调用方白名单句柄（与入站执行器同一份，配置保存后热更新）。
    pub fn callers(&self) -> LiveCallers {
        self.allowed_callers.clone()
    }

    /// 返回正在执行本节点入站请求的同一策略句柄；来源白名单、审批和工具注册不受影响。
    pub fn sandbox(&self) -> LiveSandbox {
        self.executor.clone()
    }

    /// Phase D：挂上授权策略运行时。
    ///
    /// **只在节点显式配置了策略文件时调用**；未调用时行为与 Phase D 之前完全一致
    /// （只做调用方白名单 + 沙箱），不引入隐式默认拒绝而破坏既有部署。
    pub fn with_authorization(
        mut self,
        runtime: Arc<ApprovalRuntime>,
        self_alias: impl Into<String>,
    ) -> Self {
        self.authz = Some(AuthzGuard {
            runtime,
            self_alias: self_alias.into(),
        });
        self
    }

    /// Phase 2：挂上三档组网信任模式（热更新）。
    pub fn with_trust_state(mut self, trust: Arc<TrustState>) -> Self {
        self.trust = Some(trust);
        self
    }

    /// Phase 2：挂上统一审批/租约运行时（与授权策略/控制台共用同一实例）。
    pub fn with_approval_runtime(mut self, runtime: Arc<ApprovalRuntime>) -> Self {
        self.approval = Some(runtime);
        self
    }

    /// 当前审批运行时（优先显式注入；否则复用授权策略 guard 的运行时）。
    pub fn approval_runtime(&self) -> Option<Arc<ApprovalRuntime>> {
        self.approval
            .clone()
            .or_else(|| self.authz.as_ref().map(|g| g.runtime.clone()))
    }

    /// 某来源是否被允许调用（信任模式 > 旧白名单）。
    pub fn is_allowed(&self, caller: &NodeId) -> bool {
        if let Some(trust) = &self.trust {
            return match trust.mode() {
                crate::trust::MeshTrustMode::PersonalMutual => true,
                _ => !matches!(
                    trust.check(&caller.to_string(), TrustClass::Discover),
                    TrustGate::Deny(_)
                ),
            };
        }
        self.allowed_callers.contains(caller)
    }

    fn trust_gate(&self, caller: &NodeId, class: TrustClass) -> TrustGate {
        match &self.trust {
            Some(trust) => trust.check(&caller.to_string(), class),
            None => TrustGate::Allow,
        }
    }

    /// Phase 2：统一裁决入口（信任模式 + 策略 + 审批/租约共用一套逻辑）。
    fn adjudicate_remote(
        &self,
        ctx: &AuthorizationContext,
        _policy_enforced: bool,
        gated: bool,
        trust_gate: TrustGate,
        operation_reason: &str,
    ) -> RuntimeDecision {
        let forced_reason = match trust_gate {
            TrustGate::Deny(reason) => return RuntimeDecision::Deny { reason },
            TrustGate::RequireApproval { reason } => Some(reason),
            TrustGate::Allow => None,
        };
        let Some(runtime) = self.approval_runtime() else {
            return match forced_reason {
                Some(_) => RuntimeDecision::Deny {
                    reason: "节点未启用统一审批运行时，无法挂起人工审批".into(),
                },
                None if _policy_enforced && gated => RuntimeDecision::Deny {
                    reason: "节点未启用统一审批运行时".into(),
                },
                None => RuntimeDecision::Allow,
            };
        };
        // 以运行时实时开关为准（首份 agent-policy.json 热保存后 self.authz 仍为 None，
        // 不能继续用启动时静态的 self.authz.is_some() 放行新策略的 Deny 规则）。
        let policy_enforced = runtime.policy_enforced();
        if let Some(reason) = forced_reason {
            return runtime.authorize_trust_approval(ctx, &reason, policy_enforced);
        }
        if !policy_enforced {
            return RuntimeDecision::Allow;
        }
        if gated {
            runtime.authorize_gated_operation(ctx, operation_reason)
        } else {
            runtime.authorize(ctx)
        }
    }

    /// 把运行时裁决转成 RPC 错误并写审计（Allow 返回 None）。
    fn gate_error(
        &self,
        decision: RuntimeDecision,
        caller: &NodeId,
        tool_name: &str,
        args_summary: &str,
        call_id: &str,
    ) -> Option<(i64, String)> {
        match decision {
            RuntimeDecision::Allow => None,
            RuntimeDecision::Deny { reason } => {
                self.audit.record(AuditEntry {
                    at_ms: crate::mcp::now_millis(),
                    caller_node_id: caller.to_string(),
                    caller_alias: caller.to_string(),
                    tool_name: tool_name.to_string(),
                    args_summary: args_summary.to_string(),
                    outcome: "denied".into(),
                    reason: Some(format!("授权策略：{reason}")),
                    call_id: Some(call_id.to_string()),
                    principal: Some(Principal::device(caller.to_string())),
                    ..Default::default()
                });
                Some((
                    error_codes::PERMISSION_DENIED,
                    format!("授权策略拒绝：{reason}"),
                ))
            }
            RuntimeDecision::Pending { approval_id } => {
                self.audit.record(AuditEntry {
                    at_ms: crate::mcp::now_millis(),
                    caller_node_id: caller.to_string(),
                    caller_alias: caller.to_string(),
                    tool_name: tool_name.to_string(),
                    args_summary: args_summary.to_string(),
                    outcome: "pending-approval".into(),
                    reason: Some(format!("等待审批 {approval_id}")),
                    call_id: Some(call_id.to_string()),
                    principal: Some(Principal::device(caller.to_string())),
                    ..Default::default()
                });
                Some((
                    error_codes::PERMISSION_DENIED,
                    format!("需要人工审批：{approval_id}（在控制台批准后重试一次）"),
                ))
            }
        }
    }

    /// D-3：置位某次进行中调用的取消标志（找不到返回 `false`）。
    pub fn cancel_inflight(&self, caller: &NodeId, request_id: &str) -> bool {
        let map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&(*caller, request_id.to_string())) {
            Some(flag) => {
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// D-P1-09：按 `(调用方, request_id)` 记住一次工具调用的结果。
    ///
    /// 背景：真机上「远端节点重启 → 调用方超时」的自愈方案是**用同一个
    /// request_id 重发一次**。但如果远端其实已经执行了工具（回包在网络上丢失），
    /// 重发会导致**副作用工具被执行两次**（例如 `fs_write`、进程启动）。
    /// 这个缓存让重复的 request_id 直接命中首次结果，不再执行第二次。
    fn dedup_get(&self, caller: &NodeId, request_id: &str) -> Option<Result<Value, (i64, String)>> {
        let mut map = self.dedup.lock().unwrap_or_else(|e| e.into_inner());
        let key = (*caller, request_id.to_string());
        match map.get(&key) {
            Some(entry) if entry.at.elapsed() < DEDUP_TTL => Some(entry.result.clone()),
            Some(_) => {
                map.remove(&key);
                None
            }
            None => None,
        }
    }

    /// D-P1-09：写入幂等缓存（超容量时淘汰最旧条目）。
    fn dedup_put(&self, caller: &NodeId, request_id: &str, result: Result<Value, (i64, String)>) {
        let mut map = self.dedup.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= DEDUP_MAX_ENTRIES {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, entry)| entry.at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(
            (*caller, request_id.to_string()),
            DedupEntry {
                result,
                at: Instant::now(),
            },
        );
    }

    /// 处理一条**入站**智能体 RPC 帧，返回**可选**的回包帧（通知类请求不回包）。
    ///
    /// 回包经 `reply` 通道交回数据面（与入站同一条 `0x07` 加密通道）。
    pub fn handle(&self, inbound: &InboundAgentRpc, reply: impl FnMut(AgentRpcFrame)) {
        self.handle_inner(inbound, reply, true);
    }

    fn handle_inner(
        &self,
        inbound: &InboundAgentRpc,
        mut reply: impl FnMut(AgentRpcFrame),
        remove_inflight_on_exit: bool,
    ) {
        let peer = inbound.peer;

        // 1) 先解析帧：拒绝时**必须原样回带请求 id**。
        //
        // 修复（迭代 4 真机验收发现）：未授权分支曾用固定 id `0` 回错误帧，
        // 调用方按自己的请求 id 匹配答复 ⇒ 永远等不到 ⇒ 30s 超时才失败。
        // 正确做法是先拿到请求 id，再用它构造错误帧。
        let Ok(frame) = serde_json::from_slice::<AgentRpcFrame>(&inbound.payload) else {
            reply(AgentRpcFrame::error(
                0u64,
                error_codes::PARSE_ERROR,
                "智能体帧解析失败",
            ));
            return;
        };
        let AgentRpcFrame::Request(req) = frame else {
            // 响应/分块帧是给本节点的回执，无需处理。
            return;
        };

        // 2a) 远程开机（WoL）独立授权域：`wol/*` 由 WakeHost 按 sidecar 登记裁决，
        //     **不经过** `agent_allowed_callers`（避免授予 fs/shell 等智能体工具权限）。
        //     其余方法仍走下方原有白名单检查。
        if req.method.starts_with("wol/") {
            let params = req.params.clone().unwrap_or(Value::Null);
            let result = match &self.wake_host {
                Some(host) => host.handle(req.method.as_str(), &peer, &params),
                None => Err((
                    error_codes::METHOD_NOT_FOUND,
                    "本节点未启用远程开机服务（wol/*）".to_string(),
                )),
            };
            // 审计摘要不得包含 grantSecret 等敏感字段。
            let summary = params
                .get("targetNodeId")
                .and_then(|v| v.as_str())
                .map(|t| format!("target={t}"))
                .unwrap_or_else(|| "-".into());
            let (outcome, reason) = match &result {
                Ok(_) => ("done", None),
                Err((code, msg)) => ("denied", Some(format!("[{code}] {msg}"))),
            };
            self.audit.record(AuditEntry {
                at_ms: crate::mcp::now_millis(),
                caller_node_id: peer.to_string(),
                caller_alias: peer.to_string(),
                tool_name: req.method.clone(),
                args_summary: summary,
                outcome: outcome.into(),
                reason,
                call_id: Some(req.id.as_str().to_string()),
                principal: Some(Principal::device(peer.to_string())),
                ..Default::default()
            });
            let reply_frame = match result {
                Ok(value) => AgentRpcFrame::response(req.id.clone(), value),
                Err((code, message)) => AgentRpcFrame::error(req.id.clone(), code, message),
            };
            reply(reply_frame);
            return;
        }

        // 2) 授权检查（零信任默认：不在白名单一律拒绝）。
        if !self.is_allowed(&peer) {
            self.audit.record(AuditEntry {
                at_ms: crate::mcp::now_millis(),
                caller_node_id: peer.to_string(),
                // 被调用方不知道对端别名（帧里只有 NodeId）；用 NodeId 兜底，
                // 避免控制台「调用方」列显示空白。
                caller_alias: peer.to_string(),
                tool_name: "-".into(),
                args_summary: "-".into(),
                outcome: "denied".into(),
                reason: Some(format!("调用方 {peer} 不在授权来源列表")),
                call_id: Some(req.id.as_str().to_string()),
                principal: Some(Principal::device(peer.to_string())),
                ..Default::default()
            });
            reply(AgentRpcFrame::error(
                req.id.clone(),
                error_codes::PERMISSION_DENIED,
                format!("调用方 {peer} 未获授权"),
            ));
            return;
        }

        // 3) 方法分发。
        let response = match req.method.as_str() {
            "tools/list" => {
                let mut tools: Vec<Value> = self
                    .registry
                    .tools()
                    .iter()
                    .filter(|t| self.builtin_tool_exposed(&t.name))
                    .map(|t| {
                        serde_json::json!({
                            "name": t.name,
                            "description": t.description,
                            "permission": t.permission,
                        })
                    })
                    .collect();
                // 合并插件动态工具（按名称排序稳定），使远端 0x07 tools/list 与 tools/call 一致。
                {
                    let dynamic = self.dynamic_tools.lock().unwrap_or_else(|e| e.into_inner());
                    let mut names: Vec<&String> = dynamic
                        .keys()
                        .filter(|name| {
                            !tools.iter().any(|t| {
                                t.get("name").and_then(Value::as_str) == Some(name.as_str())
                            })
                        })
                        .collect();
                    names.sort();
                    for name in names {
                        if let Some(tool) = dynamic.get(name) {
                            tools.push(serde_json::json!({
                                "name": name,
                                "description": format!("插件工具 {name}"),
                                "permission": tool.permission,
                            }));
                        }
                    }
                }
                Ok(serde_json::json!({ "tools": tools }))
            }
            "tools/call" => {
                // D-P1-09：调用方**标记为重试**的请求直接命中首次结果，不重复执行工具。
                //
                // 为什么必须靠显式标记，而不是「同一个 request_id 就是同一次调用」：
                // 高危工具的审批流程里，调用方会用**同一个 request_id** 先试一次
                // （拿到「需要人工审批」），管理员批准后**再用同一个 request_id** 重试
                // —— 这两次是**语义不同的两次尝试**，不能被幂等缓存吞掉。
                // 而传输层的超时自愈重试是「同一次调用、只是没收到回包」，
                // 由发起侧显式打上 `mh_retry` 标记，两种语义就此区分开。
                let request_id = req.id.as_str();
                // D-3：登记取消标志（`tools/cancel` 按同一 (调用方, request_id) 置位）。
                // 审批挂起-批准后重放期间复用同一个 CancelFlag：审批等待中收到的 tools/cancel
                // 不会在重放进入 handle 时被一个全新的 false 标志覆盖丢失。
                let cancel: CancelFlag = {
                    let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                    map.entry((peer, request_id.clone()))
                        .or_insert_with(|| Arc::new(std::sync::atomic::AtomicBool::new(false)))
                        .clone()
                };
                let is_retry = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get(RETRY_FLAG))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let cached = if is_retry {
                    self.dedup_get(&peer, &request_id)
                } else {
                    None
                };
                match cached {
                    Some(cached) => {
                        self.audit.record(AuditEntry {
                            at_ms: crate::mcp::now_millis(),
                            caller_node_id: peer.to_string(),
                            caller_alias: peer.to_string(),
                            tool_name: req
                                .params
                                .as_ref()
                                .and_then(|p| p.get("name"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("-")
                                .to_string(),
                            args_summary: "-".into(),
                            outcome: "done".into(),
                            reason: Some(format!(
                                "幂等命中：重复 request_id {request_id}，未重复执行"
                            )),
                            call_id: Some(request_id.clone()),
                            duration_ms: Some(0),
                            principal: Some(Principal::device(peer.to_string())),
                            ..Default::default()
                        });
                        cached
                    }
                    None => {
                        let result = self.call_tool(&peer, &req.params, &request_id, Some(&cancel));
                        // 只缓存**真正执行过**的结果。
                        //
                        // 错误结果（工具未暴露 / 策略拒绝 / 待人工审批）意味着工具
                        // **根本没有执行**，此时调用方可能紧接着就会重新发起同一个
                        // request_id（例如管理员批准后重试）。若把这类结果也缓存，
                        // 重试会一直拿到旧的错误帧，审批流程就再也走不通了。
                        if result.is_ok() {
                            self.dedup_put(&peer, &request_id, result.clone());
                        }
                        result
                    }
                }
            }
            // D-3（决策 D5）：显式取消一次进行中的调用（有回执，区别于通知）。
            "tools/cancel" => {
                let target = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get("requestId").or_else(|| p.get("id")))
                    .and_then(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .or_else(|| v.as_u64().map(|n| n.to_string()))
                    })
                    .unwrap_or_default();
                let cancelled = self.cancel_inflight(&peer, &target);
                self.audit.record(AuditEntry {
                    at_ms: crate::mcp::now_millis(),
                    caller_node_id: peer.to_string(),
                    caller_alias: peer.to_string(),
                    tool_name: "tools/cancel".into(),
                    args_summary: format!("requestId={target}"),
                    outcome: if cancelled { "done" } else { "denied" }.into(),
                    reason: (!cancelled)
                        .then(|| format!("没有进行中的调用 {target}（可能已结束或从未开始）")),
                    call_id: Some(req.id.as_str().to_string()),
                    principal: Some(Principal::device(peer.to_string())),
                    ..Default::default()
                });
                Ok(serde_json::json!({ "cancelled": cancelled, "requestId": target }))
            }
            // E-1：跨设备会话发现 —— 只回**元数据**（不含 argv / 环境 / 令牌 / 输出）。
            "sessions/list" => {
                // P0-3：只列出属于**已开启组网共享（MeshShared）**智能体的会话与网关端口；
                // 未接入 harness host 或智能体仅限本机时不得泄露其会话元数据。
                let directory = self
                    .harness_host
                    .as_ref()
                    .map(|host| host.list_shared())
                    .unwrap_or(RemoteHarnessDirectory {
                        harnesses: Vec::new(),
                        mesh_gateway_port: None,
                    });
                let shared_ids: Vec<&str> =
                    directory.harnesses.iter().map(|h| h.id.as_str()).collect();
                let sessions: Vec<RemoteSessionSummary> = self
                    .sessions
                    .as_ref()
                    .map(|directory| directory.list())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| shared_ids.contains(&s.provider.as_str()))
                    .collect();
                let mesh_gateway_port = directory.mesh_gateway_port;
                self.audit.record(AuditEntry {
                    at_ms: crate::mcp::now_millis(),
                    caller_node_id: peer.to_string(),
                    caller_alias: peer.to_string(),
                    tool_name: "sessions/list".into(),
                    args_summary: format!("{} sessions", sessions.len()),
                    outcome: "done".into(),
                    call_id: Some(req.id.as_str().to_string()),
                    principal: Some(Principal::device(peer.to_string())),
                    ..Default::default()
                });
                Ok(serde_json::json!({
                    "sessions": sessions,
                    "meshGatewayPort": mesh_gateway_port,
                }))
            }
            // Phase R-2：跨设备发现本机已共享的 Harness 清单（不进 Gossip 描述符）。
            "harnesses/list" => {
                let directory = self
                    .harness_host
                    .as_ref()
                    .map(|host| host.list_shared())
                    .unwrap_or_default();
                self.audit.record(AuditEntry {
                    at_ms: crate::mcp::now_millis(),
                    caller_node_id: peer.to_string(),
                    caller_alias: peer.to_string(),
                    tool_name: "harnesses/list".into(),
                    args_summary: format!("{} shared harnesses", directory.harnesses.len()),
                    outcome: "done".into(),
                    call_id: Some(req.id.as_str().to_string()),
                    principal: Some(Principal::device(peer.to_string())),
                    ..Default::default()
                });
                Ok(serde_json::to_value(directory).unwrap_or(Value::Null))
            }
            // Phase R-2：远端按已共享 harnessId 建会话（须过授权审批，绝不接受任意命令行）。
            "sessions/create" => {
                let params_val = req.params.clone().unwrap_or(Value::Null);
                let parsed: Result<RemoteSessionCreateParams, _> =
                    serde_json::from_value(params_val.clone());
                let harness_host = self.harness_host.clone();
                match (harness_host, parsed) {
                    (None, _) => Err((
                        error_codes::METHOD_NOT_FOUND,
                        "本节点未接入跨设备智能体会话创建能力".into(),
                    )),
                    (Some(_), Err(err)) => Err((
                        error_codes::INVALID_PARAMS,
                        format!("sessions/create 参数无效: {err}"),
                    )),
                    (Some(host), Ok(create_params)) => {
                        let self_alias = self
                            .authz
                            .as_ref()
                            .map(|g| g.self_alias.clone())
                            .unwrap_or_else(|| "local".into());
                        let ctx = AuthorizationContext {
                            caller: AgentPrincipal::new(
                                sanitize_agent_id(params_val.get("agent").and_then(|v| v.as_str())),
                                peer,
                            ),
                            target: ResourcePrincipal::new("host.session.create", "host"),
                            action: AuthAction::Admin,
                            now_ms: crate::mcp::now_millis(),
                            params: Some(
                                serde_json::to_value(&create_params).unwrap_or(Value::Null),
                            ),
                        };
                        let _ = self_alias;
                        let trust_gate = self.trust_gate(&peer, TrustClass::Session);
                        let decision = self.adjudicate_remote(
                            &ctx,
                            self.authz.is_some(),
                            true,
                            trust_gate,
                            "远端设备请求在本机创建智能体会话",
                        );
                        if let Some((code, message)) = self.gate_error(
                            decision,
                            &peer,
                            "sessions/create",
                            &format!("harness={}", create_params.harness_id),
                            &req.id.as_str(),
                        ) {
                            Err((code, message))
                        } else {
                            match host.create_session(&peer.to_string(), &create_params) {
                                Ok(created) => {
                                    // Phase 2：合并签发绑定调用方的 SessionToken，省去额外一次 tokens/request RTT 与双审批。
                                    let (session_token, session_token_expires_in_ms) =
                                        if let Some(issuer) = self.tokens.as_ref() {
                                            let permissions =
                                                if create_params.mode.eq_ignore_ascii_case("web") {
                                                    vec!["terminal_read".to_string()]
                                                } else {
                                                    vec![
                                                        "terminal_read".to_string(),
                                                        "terminal_write".to_string(),
                                                    ]
                                                };
                                            match issuer.issue(
                                                &created.session.id,
                                                Some(&peer.to_string()),
                                                &permissions,
                                            ) {
                                                Ok(issued) => {
                                                    (Some(issued.token), Some(issued.expires_in_ms))
                                                }
                                                Err(_) => (None, None),
                                            }
                                        } else {
                                            (None, None)
                                        };
                                    let created = RemoteCreatedSession {
                                        session_token,
                                        session_token_expires_in_ms,
                                        ..created
                                    };
                                    self.audit.record(AuditEntry {
                                        at_ms: crate::mcp::now_millis(),
                                        caller_node_id: peer.to_string(),
                                        caller_alias: peer.to_string(),
                                        tool_name: "sessions/create".into(),
                                        args_summary: format!(
                                            "harness={} mode={}",
                                            create_params.harness_id, create_params.mode
                                        ),
                                        outcome: "done".into(),
                                        call_id: Some(req.id.as_str().to_string()),
                                        session_id: Some(created.session.id.clone()),
                                        principal: Some(Principal::device(peer.to_string())),
                                        ..Default::default()
                                    });
                                    Ok(serde_json::to_value(created).unwrap_or(Value::Null))
                                }
                                Err(reason) => {
                                    self.audit.record(AuditEntry {
                                        at_ms: crate::mcp::now_millis(),
                                        caller_node_id: peer.to_string(),
                                        caller_alias: peer.to_string(),
                                        tool_name: "sessions/create".into(),
                                        args_summary: format!(
                                            "harness={}",
                                            create_params.harness_id
                                        ),
                                        outcome: "denied".into(),
                                        reason: Some(reason.clone()),
                                        call_id: Some(req.id.as_str().to_string()),
                                        principal: Some(Principal::device(peer.to_string())),
                                        ..Default::default()
                                    });
                                    Err((error_codes::PERMISSION_DENIED, reason))
                                }
                            }
                        }
                    }
                }
            }
            // Phase R-2：远端对本机会话执行控制动作（claim / interrupt / terminate 等）。
            "sessions/action" => {
                let params_val = req.params.clone().unwrap_or(Value::Null);
                let parsed: Result<RemoteSessionActionParams, _> =
                    serde_json::from_value(params_val.clone());
                let harness_host = self.harness_host.clone();
                match (harness_host, parsed) {
                    (None, _) => Err((
                        error_codes::METHOD_NOT_FOUND,
                        "本节点未接入跨设备会话控制能力".into(),
                    )),
                    (Some(_), Err(err)) => Err((
                        error_codes::INVALID_PARAMS,
                        format!("sessions/action 参数无效: {err}"),
                    )),
                    (Some(host), Ok(action_params)) => {
                        let ctx = AuthorizationContext {
                            caller: AgentPrincipal::new(
                                sanitize_agent_id(params_val.get("agent").and_then(|v| v.as_str())),
                                peer,
                            ),
                            target: ResourcePrincipal::new("host.session.control", "host"),
                            action: AuthAction::Admin,
                            now_ms: crate::mcp::now_millis(),
                            params: Some(
                                serde_json::to_value(&action_params).unwrap_or(Value::Null),
                            ),
                        };
                        let trust_gate = self.trust_gate(&peer, TrustClass::Session);
                        let decision = self.adjudicate_remote(
                            &ctx,
                            self.authz.is_some(),
                            true,
                            trust_gate,
                            "远端设备请求控制本机智能体会话",
                        );
                        if let Some((code, message)) = self.gate_error(
                            decision,
                            &peer,
                            "sessions/action",
                            &format!(
                                "session={} action={}",
                                action_params.session_id, action_params.action
                            ),
                            &req.id.as_str(),
                        ) {
                            Err((code, message))
                        } else {
                            match host.session_action(&peer.to_string(), &action_params) {
                                Ok(summary) => {
                                    self.audit.record(AuditEntry {
                                        at_ms: crate::mcp::now_millis(),
                                        caller_node_id: peer.to_string(),
                                        caller_alias: peer.to_string(),
                                        tool_name: "sessions/action".into(),
                                        args_summary: format!(
                                            "session={} action={}",
                                            action_params.session_id, action_params.action
                                        ),
                                        outcome: "done".into(),
                                        call_id: Some(req.id.as_str().to_string()),
                                        session_id: Some(summary.id.clone()),
                                        principal: Some(Principal::device(peer.to_string())),
                                        ..Default::default()
                                    });
                                    Ok(serde_json::to_value(summary).unwrap_or(Value::Null))
                                }
                                Err(reason) => {
                                    self.audit.record(AuditEntry {
                                        at_ms: crate::mcp::now_millis(),
                                        caller_node_id: peer.to_string(),
                                        caller_alias: peer.to_string(),
                                        tool_name: "sessions/action".into(),
                                        args_summary: format!(
                                            "session={} action={}",
                                            action_params.session_id, action_params.action
                                        ),
                                        outcome: "denied".into(),
                                        reason: Some(reason.clone()),
                                        call_id: Some(req.id.as_str().to_string()),
                                        session_id: Some(action_params.session_id.clone()),
                                        principal: Some(Principal::device(peer.to_string())),
                                        ..Default::default()
                                    });
                                    Err((error_codes::PERMISSION_DENIED, reason))
                                }
                            }
                        }
                    }
                }
            }
            // Phase R-3（ADR-0025）：打开已共享 Harness 的远程 WebUI（不记录 launch_path 中的一次性 token）。
            "web/open" => {
                let params_val = req.params.clone().unwrap_or(Value::Null);
                let parsed: Result<RemoteWebOpenParams, _> =
                    serde_json::from_value(params_val.clone());
                let harness_host = self.harness_host.clone();
                match (harness_host, parsed) {
                    (None, _) => Err((
                        error_codes::METHOD_NOT_FOUND,
                        "本节点未接入跨设备 WebUI 打开能力".into(),
                    )),
                    (Some(_), Err(err)) => Err((
                        error_codes::INVALID_PARAMS,
                        format!("web/open 参数无效: {err}"),
                    )),
                    (Some(host), Ok(open_params)) => {
                        let ctx = AuthorizationContext {
                            caller: AgentPrincipal::new(
                                sanitize_agent_id(params_val.get("agent").and_then(|v| v.as_str())),
                                peer,
                            ),
                            target: ResourcePrincipal::new("host.webproxy.open", "host"),
                            action: AuthAction::Admin,
                            now_ms: crate::mcp::now_millis(),
                            params: Some(serde_json::to_value(&open_params).unwrap_or(Value::Null)),
                        };
                        let trust_gate = self.trust_gate(&peer, TrustClass::Session);
                        let decision = self.adjudicate_remote(
                            &ctx,
                            self.authz.is_some(),
                            true,
                            trust_gate,
                            "远端设备请求打开本机智能体 WebUI 入口",
                        );
                        if let Some((code, message)) = self.gate_error(
                            decision,
                            &peer,
                            "web/open",
                            &format!("harness={}", open_params.harness_id),
                            &req.id.as_str(),
                        ) {
                            Err((code, message))
                        } else {
                            match host.open_web(&peer.to_string(), &open_params) {
                                Ok(opened) => {
                                    // Phase 2：隧道模式合并签发绑定调用方的 web_proxy SessionToken。
                                    let opened = if opened.access_mode == "tunnel" {
                                        if let Some(issuer) = self.tokens.as_ref() {
                                            match issuer.issue(
                                                &opened.session_id,
                                                Some(&peer.to_string()),
                                                &["web_proxy".to_string()],
                                            ) {
                                                Ok(issued) => RemoteWebOpened {
                                                    session_token: Some(issued.token),
                                                    session_token_expires_in_ms: Some(
                                                        issued.expires_in_ms,
                                                    ),
                                                    ..opened
                                                },
                                                Err(_) => opened,
                                            }
                                        } else {
                                            opened
                                        }
                                    } else {
                                        opened
                                    };
                                    // 严禁把 launch_path（可能含 DSH 一次性 token）写进审计。
                                    self.audit.record(AuditEntry {
                                        at_ms: crate::mcp::now_millis(),
                                        caller_node_id: peer.to_string(),
                                        caller_alias: peer.to_string(),
                                        tool_name: "web/open".into(),
                                        args_summary: format!(
                                            "harness={} mode={}",
                                            open_params.harness_id, opened.access_mode
                                        ),
                                        outcome: "done".into(),
                                        call_id: Some(req.id.as_str().to_string()),
                                        session_id: Some(opened.session_id.clone()),
                                        principal: Some(Principal::device(peer.to_string())),
                                        ..Default::default()
                                    });
                                    Ok(serde_json::to_value(opened).unwrap_or(Value::Null))
                                }
                                Err(reason) => {
                                    self.audit.record(AuditEntry {
                                        at_ms: crate::mcp::now_millis(),
                                        caller_node_id: peer.to_string(),
                                        caller_alias: peer.to_string(),
                                        tool_name: "web/open".into(),
                                        args_summary: format!("harness={}", open_params.harness_id),
                                        outcome: "denied".into(),
                                        reason: Some(reason.clone()),
                                        call_id: Some(req.id.as_str().to_string()),
                                        principal: Some(Principal::device(peer.to_string())),
                                        ..Default::default()
                                    });
                                    Err((error_codes::PERMISSION_DENIED, reason))
                                }
                            }
                        }
                    }
                }
            }
            // 控制端关闭远程 WebUI：撤销最后一个授权后回收目标节点回环反代（只允许匹配 owner 会话）。
            "web/close" => {
                let parsed: Result<RemoteWebCloseParams, _> =
                    serde_json::from_value(req.params.clone().unwrap_or(Value::Null));
                match (self.harness_host.clone(), parsed) {
                    (None, _) => Err((
                        error_codes::METHOD_NOT_FOUND,
                        "本节点未接入跨设备 WebUI 关闭能力".into(),
                    )),
                    (Some(_), Err(err)) => Err((
                        error_codes::INVALID_PARAMS,
                        format!("web/close 参数无效: {err}"),
                    )),
                    (Some(host), Ok(params)) => {
                        let ctx = AuthorizationContext {
                            caller: AgentPrincipal::new(
                                sanitize_agent_id(
                                    req.params
                                        .as_ref()
                                        .and_then(|p| p.get("agent"))
                                        .and_then(|v| v.as_str()),
                                ),
                                peer,
                            ),
                            target: ResourcePrincipal::new("host.web.close", "host"),
                            action: AuthAction::Admin,
                            now_ms: crate::mcp::now_millis(),
                            params: Some(serde_json::json!({
                                "sessionId": params.session_id,
                                "proxyId": params.proxy_id,
                            })),
                        };
                        let trust_gate = self.trust_gate(&peer, TrustClass::Session);
                        let decision = self.adjudicate_remote(
                            &ctx,
                            self.authz.is_some(),
                            true,
                            trust_gate,
                            "远端设备请求关闭远程 WebUI 反代",
                        );
                        if let Some((code, message)) = self.gate_error(
                            decision,
                            &peer,
                            "web/close",
                            &format!("session={} proxy={}", params.session_id, params.proxy_id),
                            &req.id.as_str(),
                        ) {
                            Err((code, message))
                        } else {
                            match host.close_web(&peer.to_string(), &params) {
                                Ok(()) => {
                                    self.audit.record(AuditEntry {
                                        at_ms: crate::mcp::now_millis(),
                                        caller_node_id: peer.to_string(),
                                        caller_alias: peer.to_string(),
                                        tool_name: "web/close".into(),
                                        args_summary: format!("proxy={}", params.proxy_id),
                                        outcome: "done".into(),
                                        call_id: Some(req.id.as_str().to_string()),
                                        session_id: Some(params.session_id.clone()),
                                        principal: Some(Principal::device(peer.to_string())),
                                        ..Default::default()
                                    });
                                    Ok(serde_json::json!({ "ok": true }))
                                }
                                Err(reason) => Err((error_codes::PERMISSION_DENIED, reason)),
                            }
                        }
                    }
                }
            }
            // G-3：按需取回本机工具的参数 schema（**只读**；不进 gossip 描述符）。
            "tools/schemas" => {
                let builtin_names: HashSet<String> = self
                    .registry
                    .tools()
                    .iter()
                    .map(|t| t.name.clone())
                    .collect();
                let schemas: serde_json::Map<String, Value> = self
                    .schemas
                    .as_ref()
                    .map(|provider| provider.schemas().into_iter().collect())
                    .map(|map: serde_json::Map<String, Value>| {
                        map.into_iter()
                            .filter(|(name, _)| {
                                !builtin_names.contains(name) || self.builtin_tool_exposed(name)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                self.audit.record(AuditEntry {
                    at_ms: crate::mcp::now_millis(),
                    caller_node_id: peer.to_string(),
                    caller_alias: peer.to_string(),
                    tool_name: "tools/schemas".into(),
                    args_summary: format!("{} schemas", schemas.len()),
                    outcome: "done".into(),
                    call_id: Some(req.id.as_str().to_string()),
                    principal: Some(Principal::device(peer.to_string())),
                    ..Default::default()
                });
                Ok(serde_json::json!({ "schemas": Value::Object(schemas) }))
            }
            // F-4：按 callId 取本机审计步骤（**只读、且只回精简字段**：时间 / 工具 /
            // 结果 / 耗时；不回参数摘要与拒绝原因，避免跨设备泄漏）。
            "audit/call" => {
                let params = req.params.clone().unwrap_or(Value::Null);
                let call_id = params
                    .get("callId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if call_id.is_empty() {
                    Err((error_codes::INVALID_PARAMS, "audit/call 需要 callId".into()))
                } else {
                    let peer_str = peer.to_string();
                    let (entries, skipped) = self.audit.read_tail(crate::audit::AUDIT_TAIL_LIMIT);
                    let steps: Vec<Value> = entries
                        .iter()
                        .filter(|entry| {
                            entry.call_id.as_deref() == Some(call_id.as_str())
                                && entry.caller_node_id == peer_str
                        })
                        .map(|entry| {
                            serde_json::json!({
                                "atMs": entry.at_ms,
                                "toolName": entry.tool_name,
                                "outcome": entry.outcome,
                                "durationMs": entry.duration_ms,
                            })
                        })
                        .collect();
                    self.audit.record(AuditEntry {
                        at_ms: crate::mcp::now_millis(),
                        caller_node_id: peer.to_string(),
                        caller_alias: peer.to_string(),
                        tool_name: "audit/call".into(),
                        args_summary: format!("callId={call_id} steps={}", steps.len()),
                        outcome: "done".into(),
                        call_id: Some(req.id.as_str().to_string()),
                        principal: Some(Principal::device(peer.to_string())),
                        ..Default::default()
                    });
                    Ok(serde_json::json!({ "steps": steps, "skippedLines": skipped }))
                }
            }
            // E-2：跨设备令牌签发 —— 必须先过授权策略审批（与插件 Host 操作同口径）。
            "tokens/request" => {
                let params = req.params.clone().unwrap_or(Value::Null);
                let session_id = params
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                // ADR-0025：0x07 通道上的 `peer` 是经 Noise 握手密码学认证的调用方 NodeId。
                // 强制把签发的 SessionToken `device_id` 绑定为 `peer`（不信任请求体自报的
                // `deviceId`），既防止冒充其他设备，也保证 `upgrade_terminal_ws` 推导出的
                // 租约持有者与 `sessions/create` 预占用的 `caller_node_id` 严格一致。
                let device_id = Some(peer.to_string());
                let permissions: Vec<String> = params
                    .get("permissions")
                    .and_then(|v| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_else(|| vec!["terminal_read".into()]);
                let issuer = self.tokens.clone();
                // 审批闸门：未配置授权策略时不设闸门（与 REST 侧同口径）。
                let denied: Option<(i64, String)> = if issuer.is_none() {
                    Some((
                        error_codes::METHOD_NOT_FOUND,
                        "本节点未接入令牌签发（E-2 未启用）".into(),
                    ))
                } else {
                    let ctx = AuthorizationContext {
                        caller: AgentPrincipal::new(
                            sanitize_agent_id(params.get("agent").and_then(|v| v.as_str())),
                            peer,
                        ),
                        target: ResourcePrincipal::new("host.tokens.request", "host"),
                        action: AuthAction::Admin,
                        now_ms: crate::mcp::now_millis(),
                        // 审批绑定完整请求参数（含 permissions）：批准后在重试时扩权
                        // 申请更宽的权限集，会因摘要不匹配而无法复用该次批准。
                        params: Some(serde_json::json!({
                            "sessionId": session_id,
                            "permissions": permissions,
                        })),
                    };
                    // 写终端/会话控制类令牌按写级信任门槛裁决；只读/web_proxy 保持会话级。
                    let trust_class = if permissions
                        .iter()
                        .any(|p| p == "terminal_write" || p == "session_control")
                    {
                        TrustClass::Write
                    } else {
                        TrustClass::Session
                    };
                    let trust_gate = self.trust_gate(&peer, trust_class);
                    let decision = self.adjudicate_remote(
                        &ctx,
                        self.authz.is_some(),
                        true,
                        trust_gate,
                        "远端设备请求签发本机会话令牌",
                    );
                    self.gate_error(
                        decision,
                        &peer,
                        "tokens/request",
                        &format!("session={session_id}"),
                        &req.id.as_str(),
                    )
                };
                match (issuer, denied) {
                    (Some(issuer), None) => {
                        match issuer.issue(&session_id, device_id.as_deref(), &permissions) {
                            Ok(token) => {
                                self.audit.record(AuditEntry {
                                    at_ms: crate::mcp::now_millis(),
                                    caller_node_id: peer.to_string(),
                                    caller_alias: peer.to_string(),
                                    tool_name: "tokens/request".into(),
                                    args_summary: format!("session={session_id}"),
                                    outcome: "done".into(),
                                    call_id: Some(req.id.as_str().to_string()),
                                    session_id: Some(session_id.clone()),
                                    principal: Some(Principal::device(peer.to_string())),
                                    ..Default::default()
                                });
                                Ok(serde_json::to_value(token).unwrap_or(Value::Null))
                            }
                            Err(reason) => {
                                self.audit.record(AuditEntry {
                                    at_ms: crate::mcp::now_millis(),
                                    caller_node_id: peer.to_string(),
                                    caller_alias: peer.to_string(),
                                    tool_name: "tokens/request".into(),
                                    args_summary: format!("session={session_id}"),
                                    outcome: "denied".into(),
                                    reason: Some(reason.clone()),
                                    call_id: Some(req.id.as_str().to_string()),
                                    principal: Some(Principal::device(peer.to_string())),
                                    ..Default::default()
                                });
                                Err((error_codes::PERMISSION_DENIED, reason))
                            }
                        }
                    }
                    (_, Some((code, message))) => {
                        self.audit.record(AuditEntry {
                            at_ms: crate::mcp::now_millis(),
                            caller_node_id: peer.to_string(),
                            caller_alias: peer.to_string(),
                            tool_name: "tokens/request".into(),
                            args_summary: format!("session={session_id}"),
                            outcome: "denied".into(),
                            reason: Some(message.clone()),
                            call_id: Some(req.id.as_str().to_string()),
                            principal: Some(Principal::device(peer.to_string())),
                            ..Default::default()
                        });
                        Err((code, message))
                    }
                    (None, None) => {
                        Err((error_codes::METHOD_NOT_FOUND, "本节点未接入令牌签发".into()))
                    }
                }
            }
            other => Err((
                error_codes::METHOD_NOT_FOUND,
                format!("不支持的方法: {other}"),
            )),
        };

        // 4) 回包（E2E 加密的 `0x07` 帧，原路返回）。
        // D-3：调用已结束，摘掉取消标志（迟到的 tools/cancel 会如实回「没有进行中的调用」）。
        if remove_inflight_on_exit && req.method == "tools/call" {
            self.inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(peer, req.id.as_str()));
        }
        match response {
            Ok(result) => reply(AgentRpcFrame::response(req.id.clone(), result)),
            Err((code, message)) => {
                reply(AgentRpcFrame::error(req.id.clone(), code, message));
            }
        }
    }

    /// 执行一次工具调用。
    fn call_tool(
        &self,
        caller: &NodeId,
        params: &Option<Value>,
        call_id: &str,
        cancel: Option<&CancelFlag>,
    ) -> Result<Value, (i64, String)> {
        let started = Instant::now();
        let params = params.clone().unwrap_or(Value::Null);
        let name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or(Value::Object(Default::default()));

        // 只允许**暴露的**工具（内置注册表或插件动态注册）。
        let dynamic_tool = self
            .dynamic_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&name)
            .cloned();
        if dynamic_tool.is_none()
            && (!self.builtin_tool_exposed(&name)
                || !self.registry.tools().iter().any(|t| t.name == name))
        {
            self.audit.record(AuditEntry {
                at_ms: crate::mcp::now_millis(),
                caller_node_id: caller.to_string(),
                caller_alias: caller.to_string(),
                tool_name: name.clone(),
                args_summary: summarize_args(&args),
                outcome: "denied".into(),
                reason: Some(format!("工具 {name} 未暴露")),
                call_id: Some(call_id.to_string()),
                duration_ms: Some(started.elapsed().as_millis() as u64),
                principal: Some(Principal::device(caller.to_string())),
                ..Default::default()
            });
            return Err((error_codes::METHOD_NOT_FOUND, format!("工具 {name} 未暴露")));
        }

        // E-8：确定**可信**的 agent 标识。
        //
        // 带证书 ⇒ 用设备身份密钥验签（`caller_agent` 不可伪造）；签名/格式非法一律拒绝。
        // 仅「本端尚未收录对端公钥/未接入公钥查询」导致**暂不可验**且节点未强制证书时，
        // 回退到 Noise 已认证的 `peer` + 自报 agent（authenticated=false，权限按设备主体裁决），
        // 避免新上线对端在公钥缓存刷新前被内置调用误拒。
        let declared_agent = sanitize_agent_id(params.get("agent").and_then(|v| v.as_str()));
        let (agent_id, authenticated) = match params.get("agentCert") {
            Some(cert_value) => {
                let cert: crate::agent_cert::AgentCertificate =
                    serde_json::from_value(cert_value.clone()).map_err(|e| {
                        (error_codes::INVALID_PARAMS, format!("agentCert 非法: {e}"))
                    })?;
                let public_key = self
                    .peer_keys
                    .as_ref()
                    .and_then(|resolver| resolver.peer_public_key(caller));
                match public_key {
                    Some(public_key) => {
                        if let Err(reason) =
                            cert.verify(caller, &public_key, crate::mcp::now_millis())
                        {
                            self.audit.record(AuditEntry {
                                at_ms: crate::mcp::now_millis(),
                                caller_node_id: caller.to_string(),
                                caller_alias: caller.to_string(),
                                tool_name: name.clone(),
                                args_summary: summarize_args(&args),
                                outcome: "denied".into(),
                                reason: Some(format!("智能体证书无效：{reason}")),
                                call_id: Some(call_id.to_string()),
                                duration_ms: Some(started.elapsed().as_millis() as u64),
                                principal: Some(Principal::device(caller.to_string())),
                                ..Default::default()
                            });
                            return Err((
                                error_codes::PERMISSION_DENIED,
                                format!("智能体证书无效：{reason}"),
                            ));
                        }
                        (cert.agent_id.clone(), true)
                    }
                    None if !self.require_cert => {
                        // 对端刚上线、身份公钥尚未同步到本地缓存：信任 Noise 握手已认证的 peer。
                        (declared_agent, false)
                    }
                    None => {
                        let reason = "本节点未收录对端身份公钥且已强制要求智能体证书";
                        self.audit_denied(caller, &name, &args, call_id, started, reason);
                        return Err((error_codes::PERMISSION_DENIED, reason.into()));
                    }
                }
            }
            None => {
                if self.require_cert {
                    self.audit.record(AuditEntry {
                        at_ms: crate::mcp::now_millis(),
                        caller_node_id: caller.to_string(),
                        caller_alias: caller.to_string(),
                        tool_name: name.clone(),
                        args_summary: summarize_args(&args),
                        outcome: "denied".into(),
                        reason: Some("本节点要求智能体证书，调用未携带".into()),
                        call_id: Some(call_id.to_string()),
                        duration_ms: Some(started.elapsed().as_millis() as u64),
                        principal: Some(Principal::device(caller.to_string())),
                        ..Default::default()
                    });
                    return Err((
                        error_codes::PERMISSION_DENIED,
                        "本节点要求智能体证书（agentCert），调用未携带".into(),
                    ));
                }
                (declared_agent, false)
            }
        };

        // Phase 2：单轨分级裁决（信任模式 + 策略 + 审批/租约统一入口）。
        let permission = match &dynamic_tool {
            Some(tool) => tool.permission,
            None => self
                .registry
                .tools()
                .iter()
                .find(|t| t.name == name)
                .map(|t| t.permission)
                .unwrap_or(ToolPermission::Read),
        };
        let self_alias = self
            .authz
            .as_ref()
            .map(|g| g.self_alias.clone())
            .unwrap_or_else(|| "local".into());
        let ctx = AuthorizationContext {
            caller: AgentPrincipal::new(agent_id.clone(), *caller),
            target: ResourcePrincipal::new(format!("{self_alias}__{name}"), "tool"),
            action: AuthAction::from(permission),
            now_ms: crate::mcp::now_millis(),
            params: Some(args.clone()),
        };
        let trust_class = match permission {
            ToolPermission::Read => TrustClass::ReadTool,
            _ => TrustClass::Write,
        };
        let trust_gate = self.trust_gate(caller, trust_class);
        let decision = self.adjudicate_remote(
            &ctx,
            self.authz.is_some(),
            false,
            trust_gate,
            "远端工具调用需要审批",
        );
        if let Some((code, message)) =
            self.gate_error(decision, caller, &name, &summarize_args(&args), call_id)
        {
            return Err((code, message));
        }

        // 执行：插件动态工具同步走插件宿主（当前已在请求阻塞线程上），内置工具走沙箱执行器。
        let result = match &dynamic_tool {
            Some(tool) => (tool.handler)(&args),
            None => {
                let tool_args: ToolArgs = serde_json::from_value(args.clone()).unwrap_or_default();
                self.executor
                    .current()
                    .call_with_cancel(&name, &tool_args, cancel)
            }
        };

        // 审计（E-8：证书验过的调用记 Agent 主体，未验的如实记设备主体）。
        let principal = if authenticated {
            Principal::agent(&AgentPrincipal::new(agent_id.clone(), *caller))
        } else {
            Principal::device(caller.to_string())
        };
        self.audit.record(AuditEntry {
            at_ms: crate::mcp::now_millis(),
            caller_node_id: caller.to_string(),
            caller_alias: caller.to_string(),
            tool_name: name.clone(),
            args_summary: summarize_args(&args),
            outcome: if result.ok {
                "done".into()
            } else {
                "denied".into()
            },
            reason: result.error.clone(),
            call_id: Some(call_id.to_string()),
            duration_ms: Some(started.elapsed().as_millis() as u64),
            principal: Some(principal),
            ..Default::default()
        });

        let mut payload = serde_json::json!({
            "ok": result.ok,
            "output": result.output,
        });
        if let Some(e) = &result.error {
            payload["error"] = Value::String(e.clone());
        }
        Ok(payload)
    }

    /// 记录一次「未进入工具执行就被拒绝」的调用（便于全量追溯被拒原因）。
    fn audit_denied(
        &self,
        caller: &NodeId,
        name: &str,
        args: &Value,
        call_id: &str,
        started: Instant,
        reason: impl Into<String>,
    ) {
        self.audit.record(AuditEntry {
            at_ms: crate::mcp::now_millis(),
            caller_node_id: caller.to_string(),
            caller_alias: caller.to_string(),
            tool_name: name.to_string(),
            args_summary: summarize_args(args),
            outcome: "denied".into(),
            reason: Some(reason.into()),
            call_id: Some(call_id.to_string()),
            duration_ms: Some(started.elapsed().as_millis() as u64),
            principal: Some(Principal::device(caller.to_string())),
            ..Default::default()
        });
    }
}

/// 同时在执行的工具调用上限（ISS-P1-03 队头阻塞修复）。
///
/// 被调端不在接收循环里**同步**执行工具：一个 30s 的 `shell_exec` 不会停住
/// 后续入站请求与控制帧。请求在 `spawn_blocking` 中执行，并发度由信号量封顶；
/// 饱和时最多在内存排 `MAX_QUEUED_REQUESTS` 个（排队最长 10s），超出立即回
/// `OUTBOUND_LIMITED` 繁忙错误帧 —— 接收循环本身永不阻塞。
pub const MAX_CONCURRENT_TOOL_CALLS: usize = 8;

/// 从错误帧中解析挂起审批 id（`需要人工审批：<id>（…）`）。
fn pending_approval_id(frame: &AgentRpcFrame) -> Option<String> {
    let AgentRpcFrame::Error(err) = frame else {
        return None;
    };
    if err.code != error_codes::PERMISSION_DENIED {
        return None;
    }
    let rest = err.message.strip_prefix("需要人工审批：")?;
    let id: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '（' && *c != '(')
        .collect();
    (!id.is_empty()).then_some(id)
}

/// 从载荷解析 Request 帧的原始 id（保留数字/字符串类型，回错误帧时必须原样带回）。
fn request_frame_id(payload: &[u8]) -> Option<mobihop_proto::agent::StringOrNumber> {
    match serde_json::from_slice::<AgentRpcFrame>(payload).ok()? {
        AgentRpcFrame::Request(req) => Some(req.id),
        _ => None,
    }
}

/// 从载荷解析 Request 帧的 id（字符串形式，仅用于 `inflight` 内部键）。
fn request_id_of_payload(payload: &[u8]) -> Option<String> {
    request_frame_id(payload).map(|id| id.as_str())
}

/// 读取请求帧里的 `waitApprovalMs`（缺省 55 秒；上限 60 秒，不超过常规 RPC 超时上限）。
fn requested_wait_ms(inbound: &InboundAgentRpc) -> u64 {
    const DEFAULT_WAIT_MS: u64 = 55_000;
    const MAX_WAIT_MS: u64 = 60_000;
    let Ok(AgentRpcFrame::Request(req)) = serde_json::from_slice::<AgentRpcFrame>(&inbound.payload)
    else {
        return DEFAULT_WAIT_MS;
    };
    req.params
        .as_ref()
        .and_then(|p| p.get("waitApprovalMs"))
        .and_then(|v| v.as_u64())
        .map(|ms| ms.min(MAX_WAIT_MS))
        .unwrap_or(DEFAULT_WAIT_MS)
}

/// RAII：整条请求（含审批等待与重放）结束后清理 `inflight` 项；
/// 仅当表内仍是同一个 `CancelFlag` 时移除，防误删同 id 的后继新请求。
struct InflightSlotGuard {
    map: Arc<Mutex<HashMap<(NodeId, String), CancelFlag>>>,
    key: (NodeId, String),
    flag: CancelFlag,
}

impl Drop for InflightSlotGuard {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(&self.key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.flag))
        {
            map.remove(&self.key);
        }
    }
}

/// 在入队前登记取消标志，使排队等并发许可与审批等待期间 `tools/cancel` 都能命中。
fn register_tool_call_slot(
    endpoint: &RemoteAgentEndpoint,
    inbound: &InboundAgentRpc,
) -> (CancelFlag, Option<InflightSlotGuard>) {
    if request_method(&inbound.payload).as_deref() == Some("tools/call") {
        if let Some(id) = request_id_of_payload(&inbound.payload) {
            let key = (inbound.peer, id);
            // 每次入队分配独占 flag：若同 key 有残留项直接替换，旧任务的 InflightSlotGuard
            // 在 drop 时靠 ptr_eq 检查不会误删新任务的项；handle_inner 复用 map 中此 flag。
            let flag: CancelFlag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            {
                let mut map = endpoint.inflight.lock().unwrap_or_else(|e| e.into_inner());
                map.insert(key.clone(), flag.clone());
            }
            let guard = InflightSlotGuard {
                map: endpoint.inflight.clone(),
                key,
                flag: flag.clone(),
            };
            return (flag, Some(guard));
        }
    }
    (Arc::new(std::sync::atomic::AtomicBool::new(false)), None)
}

/// 把一条请求帧异步派发给端点执行（回包经 `reply` 出口）。
///
/// 若策略/信任模式返回“需要人工审批”，**先释放并发许可**再等待（上限 `waitApprovalMs`，默认 55s）：
/// - 批准（true）：复用同一 `CancelFlag` 重放一次（仅一次），已取消则不重放；
/// - 拒绝（false）/ 超时（None）：回明确 `PERMISSION_DENIED` 错误帧，不盲重放；
/// - 整个等待期间轮询检查取消标志，`tools/cancel` 可在 500ms 内中止挂起。
fn spawn_handle(
    endpoint: Arc<RemoteAgentEndpoint>,
    inbound: InboundAgentRpc,
    reply: Arc<dyn Fn(AgentRpcFrame) + Send + Sync + 'static>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    limiter: Arc<tokio::sync::Semaphore>,
    flag: CancelFlag,
    slot_guard: Option<InflightSlotGuard>,
) {
    let wait_ms = requested_wait_ms(&inbound);
    let peer = inbound.peer;
    let reply_id =
        request_frame_id(&inbound.payload).unwrap_or(mobihop_proto::agent::StringOrNumber::Num(0));
    let request_id = reply_id.as_str();
    tokio::spawn(async move {
        let _slot_guard = slot_guard;
        let mut permit = permit;
        let mut attempt = 0u8;
        loop {
            // 重放前重新获取执行并发许可（首次由调用方传入，审批等待期间已释放）。
            if permit.is_none() {
                permit = limiter.clone().acquire_owned().await.ok();
            }
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                reply(AgentRpcFrame::error(
                    reply_id.clone(),
                    error_codes::PERMISSION_DENIED,
                    "请求在排队/执行前已取消，未执行",
                ));
                break;
            }
            let ep = endpoint.clone();
            let frame = inbound.clone();
            let frames = match tokio::task::spawn_blocking(move || {
                let mut out = Vec::new();
                ep.handle_inner(&frame, |f| out.push(f), false);
                out
            })
            .await
            {
                Ok(frames) => frames,
                Err(_) => vec![AgentRpcFrame::error(
                    reply_id.clone(),
                    error_codes::INTERNAL_ERROR,
                    "智能体请求处理异常终止",
                )],
            };
            // 端点执行已结束：立即归还并发许可，再决定是否等待审批。
            drop(permit.take());
            if attempt == 0 && wait_ms > 0 {
                let pending_id = frames.iter().find_map(pending_approval_id);
                if let (Some(id), Some(runtime)) = (pending_id, endpoint.approval_runtime()) {
                    let deadline = Instant::now() + Duration::from_millis(wait_ms);
                    let mut decision: Option<bool> = None;
                    loop {
                        if flag.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let slice = remaining.min(Duration::from_millis(500));
                        if let Some(d) = runtime.wait_for_decision(&id, slice).await {
                            decision = Some(d);
                            break;
                        }
                    }
                    if flag.load(std::sync::atomic::Ordering::Relaxed) {
                        reply(AgentRpcFrame::error(
                            reply_id.clone(),
                            error_codes::PERMISSION_DENIED,
                            "审批等待期间请求已取消，未执行",
                        ));
                        break;
                    }
                    match decision {
                        Some(true) => {
                            attempt += 1;
                            continue;
                        }
                        Some(false) => {
                            endpoint.audit.record(AuditEntry {
                                at_ms: crate::mcp::now_millis(),
                                caller_node_id: peer.to_string(),
                                caller_alias: peer.to_string(),
                                tool_name: "tools/call".into(),
                                args_summary: format!("审批 {id} 被拒绝"),
                                outcome: "denied".into(),
                                reason: Some(format!("审批已被拒绝：{id}")),
                                call_id: Some(request_id.clone()),
                                principal: Some(Principal::device(peer.to_string())),
                                ..Default::default()
                            });
                            reply(AgentRpcFrame::error(
                                reply_id.clone(),
                                error_codes::PERMISSION_DENIED,
                                format!("审批已被拒绝：{id}"),
                            ));
                            break;
                        }
                        None => {
                            reply(AgentRpcFrame::error(
                                reply_id.clone(),
                                error_codes::PERMISSION_DENIED,
                                format!(
                                    "审批等待超时（{wait_ms} ms），请求未执行；审批仍保留在待审队列，可批准后重新发起"
                                ),
                            ));
                            break;
                        }
                    }
                }
            }
            for frame in frames {
                reply(frame);
            }
            break;
        }
    });
}

/// 每池最多在内存中排队的请求数与排队等许可的最长秒数。
const MAX_QUEUED_REQUESTS: usize = 64;
const QUEUE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);

/// 有界派发：拿得到许可立即执行；拿不到时最多排 `MAX_QUEUED_REQUESTS` 个，
/// 超出立即回 `OUTBOUND_LIMITED` 繁忙错误帧；排队最长 10s，超时回错误帧不无限挂起。
fn dispatch_inbound(
    endpoint: Arc<RemoteAgentEndpoint>,
    inbound: InboundAgentRpc,
    reply: Arc<dyn Fn(AgentRpcFrame) + Send + Sync>,
    limiter: Arc<tokio::sync::Semaphore>,
    queued: &Arc<std::sync::atomic::AtomicUsize>,
) {
    let (flag, slot_guard) = register_tool_call_slot(&endpoint, &inbound);
    if let Ok(permit) = limiter.clone().try_acquire_owned() {
        spawn_handle(
            endpoint,
            inbound,
            reply,
            Some(permit),
            limiter,
            flag,
            slot_guard,
        );
        return;
    }
    let prev = queued.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if prev >= MAX_QUEUED_REQUESTS {
        queued.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        drop(slot_guard);
        if let Some(id) = request_frame_id(&inbound.payload) {
            reply(AgentRpcFrame::error(
                id,
                error_codes::OUTBOUND_LIMITED,
                "本机智能体执行队列繁忙，请稍后重试",
            ));
        }
        return;
    }
    let queued_inner = queued.clone();
    tokio::spawn(async move {
        let acquired =
            tokio::time::timeout(QUEUE_ACQUIRE_TIMEOUT, limiter.clone().acquire_owned()).await;
        queued_inner.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        match acquired {
            Ok(Ok(p)) => {
                spawn_handle(endpoint, inbound, reply, Some(p), limiter, flag, slot_guard);
            }
            _ => {
                drop(slot_guard);
                if let Some(id) = request_frame_id(&inbound.payload) {
                    reply(AgentRpcFrame::error(
                        id,
                        error_codes::OUTBOUND_LIMITED,
                        "本机智能体排队等待超时，请稍后重试",
                    ));
                }
            }
        }
    });
}

/// 把端点接到节点的入站通道上（**被调用方**）。
///
/// 循环：从 `rx` 收**已解密**的入站智能体帧 → 交给端点执行（阻塞工具在
/// `spawn_blocking` 中并行）→ 回包经 `sessions.agent_send` **原路返回**
/// （`0x07` 帧，同一条 E2E 加密通道）。
///
/// 回包用**同一个** `SessionManager`（数据面只有一个主人）⇒ 不需要第二条通道。
pub async fn serve(
    endpoint: Arc<RemoteAgentEndpoint>,
    rx: impl Into<AgentInbox>,
    sessions: mobihop_dataplane::session::SessionManager,
) {
    let mut rx = rx.into();
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TOOL_CALLS));
    let ctrl_sem = Arc::new(tokio::sync::Semaphore::new(64));
    let exec_queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ctrl_queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut reassembler = RequestReassembler::default();
    while let Some(inbound) = rx.recv().await {
        let frag_req_id = crate::transport::request_fragment_of(&inbound.payload).map(|f| f.0);
        // 授权前的分片预检：未被授权对端的请求分片直接丢弃，不占用重组缓冲。
        if frag_req_id.is_some() && !endpoint.is_allowed(&inbound.peer) {
            continue;
        }
        let peer = inbound.peer;
        let reply: Arc<dyn Fn(AgentRpcFrame) + Send + Sync> = {
            let sessions = sessions.clone();
            Arc::new(move |frame| {
                send_reply(&sessions, peer, &frame);
            })
        };
        let inbound = match reassembler.accept(inbound) {
            Ok(Some(inbound)) => inbound,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(%error, "丢弃无法重组的智能体请求分片");
                if let Some(rid) = frag_req_id {
                    reply(AgentRpcFrame::error(
                        rid,
                        error_codes::INVALID_PARAMS,
                        format!("智能体请求分片无效：{error}"),
                    ));
                }
                continue;
            }
        };
        let endpoint = endpoint.clone();
        let control = request_method(&inbound.payload)
            .as_deref()
            .is_some_and(is_control_method);
        let (limiter, queued) = if control {
            (ctrl_sem.clone(), &ctrl_queued)
        } else {
            (sem.clone(), &exec_queued)
        };
        dispatch_inbound(endpoint, inbound, reply, limiter, queued);
    }
}

/// 回包出口：超过数据面单帧上限时按 [`crate::transport::encode_reply_payloads`] 分片发送。
///
/// 单个请求的回包分片放进同一个后台任务内**顺序** `agent_send_raw_reliable`（每片最长等 5s
/// 背压），既不阻塞 Tokio worker（不 `block_on`/`block_in_place`），也严格保持该回包内的
/// 分片顺序，避免 1024 事件队列满时被 `try_send` 静默丢片。
fn send_reply(
    sessions: &mobihop_dataplane::session::SessionManager,
    peer: NodeId,
    frame: &AgentRpcFrame,
) {
    let payloads = crate::transport::encode_reply_payloads(frame);
    let sessions = sessions.clone();
    tokio::spawn(async move {
        for payload in payloads {
            if let Err(error) = sessions.agent_send_raw_reliable(peer, payload, 5_000).await {
                tracing::warn!(%peer, %error, "智能体回包分片发送失败（背压超时或通道关闭）");
                break;
            }
        }
    });
}

/// **单通道**的服务循环：同时承担「被调用方（执行 + 回包）」与
/// 「调用方（收取响应）」两个角色。
///
/// **为什么单通道够用**：入站帧的**类型**已经区分了角色 ——
/// `Request` 是别人发来的（我要执行并回包）；
/// `Response` / `StreamChunk` / `Error` 是我发出去的请求的答复（交给等待方）。
///
/// `responses` 通道交给调用方（客户端侧，即 `transport::FrameRouter`）收取答复；
/// 请求帧由本循环派发并行执行（不再阻塞循环；ISS-P1-03）。
pub async fn serve_split(
    endpoint: Arc<RemoteAgentEndpoint>,
    rx: UnboundedReceiver<InboundAgentRpc>,
    responses: tokio::sync::mpsc::UnboundedSender<InboundAgentRpc>,
    sessions: mobihop_dataplane::session::SessionManager,
) {
    serve_split_with(
        endpoint,
        rx,
        responses,
        Arc::new(move |peer, frame| {
            send_reply(&sessions, peer, &frame);
        }),
    )
    .await
}

/// 可注入回包出口的 `serve_split`（测试用假 reply；生产实现与 `serve_split` 等价）。
pub async fn serve_split_with(
    endpoint: Arc<RemoteAgentEndpoint>,
    mut rx: UnboundedReceiver<InboundAgentRpc>,
    responses: tokio::sync::mpsc::UnboundedSender<InboundAgentRpc>,
    reply_fn: Arc<dyn Fn(NodeId, AgentRpcFrame) + Send + Sync + 'static>,
) {
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TOOL_CALLS));
    let ctrl_sem = Arc::new(tokio::sync::Semaphore::new(64));
    let exec_queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ctrl_queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut reassembler = RequestReassembler::default();
    while let Some(inbound) = rx.recv().await {
        let frag_req_id = crate::transport::request_fragment_of(&inbound.payload).map(|f| f.0);
        if frag_req_id.is_some() && !endpoint.is_allowed(&inbound.peer) {
            continue;
        }
        let peer = inbound.peer;
        let reply: Arc<dyn Fn(AgentRpcFrame) + Send + Sync> = {
            let reply_fn = reply_fn.clone();
            Arc::new(move |frame| reply_fn(peer, frame))
        };
        let inbound = match reassembler.accept(inbound) {
            Ok(Some(inbound)) => inbound,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(%error, "丢弃无法重组的智能体请求分片");
                if let Some(rid) = frag_req_id {
                    reply(AgentRpcFrame::error(
                        rid,
                        error_codes::INVALID_PARAMS,
                        format!("智能体请求分片无效：{error}"),
                    ));
                }
                continue;
            }
        };
        // 按帧类型分流：响应类 → 交给调用方等待端；请求类 → 本地并行执行。
        if is_response_frame(&inbound.payload) {
            if responses.send(inbound).is_err() {
                break;
            }
            continue;
        }
        let endpoint = endpoint.clone();
        let control = request_method(&inbound.payload)
            .as_deref()
            .is_some_and(is_control_method);
        let (limiter, queued) = if control {
            (ctrl_sem.clone(), &ctrl_queued)
        } else {
            (sem.clone(), &exec_queued)
        };
        dispatch_inbound(endpoint, inbound, reply, limiter, queued);
    }
}

/// 载荷是否为「响应类」帧（Response / StreamChunk / Error）。
/// 0x07 请求分片伪装成 StreamChunk，但属于请求方向，不能被当成响应。
pub fn is_response_frame(payload: &[u8]) -> bool {
    if crate::transport::request_fragment_of(payload).is_some() {
        return false;
    }
    let Ok(frame) = serde_json::from_slice::<AgentRpcFrame>(payload) else {
        return false;
    };
    matches!(
        frame,
        AgentRpcFrame::Response(_) | AgentRpcFrame::StreamChunk(_) | AgentRpcFrame::Error(_)
    )
}

fn request_method(payload: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(payload).ok()?;
    value
        .get("Request")?
        .get("method")?
        .as_str()
        .map(str::to_string)
}

/// 轻量只读/取消控制帧走独立并发池，避免全部工具槽位被占满时 `tools/cancel` 无法执行。
/// 注意：`sessions/action`（terminate/interrupt 等）属有副作用的执行操作，放回执行池。
fn is_control_method(method: &str) -> bool {
    matches!(
        method,
        "tools/cancel"
            | "tools/list"
            | "tools/schemas"
            | "sessions/list"
            | "harnesses/list"
            | "audit/call"
    ) || method.starts_with("wol/")
}

/// 大请求分片重组器（多层有界 + 超时淘汰节流 + 严格 seq/终点/归属校验）。
struct RequestReassembler {
    entries: HashMap<(NodeId, String), ReassemblyEntry>,
    total_bytes: usize,
    last_sweep: Instant,
}

impl Default for RequestReassembler {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            last_sweep: Instant::now(),
        }
    }
}

struct ReassemblyEntry {
    updated: Instant,
    created: Instant,
    bytes_len: usize,
    chunks: BTreeMap<u64, String>,
    last_seq: Option<u64>,
}

impl RequestReassembler {
    /// 空闲超过 30s 未收到该组新片即淘汰。
    const TTL: Duration = Duration::from_secs(30);
    /// 自首片起的绝对寿命（防 slowloris 每 29s 发一片永久驻留）。
    const MAX_AGE: Duration = Duration::from_secs(60);
    /// 重组后原始字节上限（8 MiB）。
    const MAX_BYTES: usize = 8 * 1024 * 1024;
    /// 单组暂存的 base64 文本字节上限（≈9 MiB 解码量，杜绝撑爆内存）。
    const MAX_ENTRY_BYTES: usize = 12 * 1024 * 1024;
    /// 全局并发重组组数上限。
    const MAX_ENTRIES: usize = 128;
    /// 全局暂存的 base64 文本字节上限。
    const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;

    fn remove_entry(&mut self, key: &(NodeId, String)) {
        if let Some(entry) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.bytes_len);
        }
    }

    fn accept(&mut self, inbound: InboundAgentRpc) -> Result<Option<InboundAgentRpc>, String> {
        use base64::Engine;
        let Some((request_id, seq, done, text)) =
            crate::transport::request_fragment_of(&inbound.payload)
        else {
            return Ok(Some(inbound));
        };
        if seq >= crate::transport::MAX_REPLY_FRAGMENTS as u64 {
            return Err("智能体请求分片序号超过上限".into());
        }
        let now = Instant::now();
        // 全表清扫节流到最多每秒一次，避免 O(N) retain 随分片速率放大成 O(N²) CPU。
        if now.duration_since(self.last_sweep) >= Duration::from_secs(1) {
            self.entries.retain(|_, entry| {
                now.duration_since(entry.updated) < Self::TTL
                    && now.duration_since(entry.created) < Self::MAX_AGE
            });
            self.total_bytes = self.entries.values().map(|e| e.bytes_len).sum();
            self.last_sweep = now;
        }
        let key = (inbound.peer, request_id.clone());
        if self.entries.get(&key).is_some_and(|entry| {
            now.duration_since(entry.updated) >= Self::TTL
                || now.duration_since(entry.created) >= Self::MAX_AGE
        }) {
            self.remove_entry(&key);
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= Self::MAX_ENTRIES {
            return Err("智能体并发重组请求数超过上限".into());
        }
        if let Some(existing) = self.entries.get(&key) {
            if existing
                .last_seq
                .is_some_and(|last| seq > last || (done && seq != last))
            {
                self.remove_entry(&key);
                return Err("智能体请求分片终点与已声明末片不一致".into());
            }
            if existing.chunks.len() >= crate::transport::MAX_REPLY_FRAGMENTS
                && !existing.chunks.contains_key(&seq)
            {
                self.remove_entry(&key);
                return Err("智能体请求分片数量超过上限".into());
            }
            let old_len = existing.chunks.get(&seq).map(String::len).unwrap_or(0);
            let next_entry_bytes = existing.bytes_len.saturating_sub(old_len) + text.len();
            let next_total_bytes = self.total_bytes.saturating_sub(old_len) + text.len();
            if next_entry_bytes > Self::MAX_ENTRY_BYTES {
                self.remove_entry(&key);
                return Err("单组智能体请求分片缓冲超过上限".into());
            }
            if next_total_bytes > Self::MAX_TOTAL_BYTES {
                self.remove_entry(&key);
                return Err("全局智能体请求分片缓冲超过上限".into());
            }
        } else if text.len() > Self::MAX_ENTRY_BYTES
            || self.total_bytes.saturating_add(text.len()) > Self::MAX_TOTAL_BYTES
        {
            return Err("智能体请求分片缓冲超过全局/单组上限".into());
        }

        if !self.entries.contains_key(&key) {
            self.entries.insert(
                key.clone(),
                ReassemblyEntry {
                    updated: now,
                    created: now,
                    bytes_len: 0,
                    chunks: BTreeMap::new(),
                    last_seq: None,
                },
            );
        }
        // 新 entry 的单片字节检查在上面已覆盖，这里安全地取出并做账。
        let total_before = self.total_bytes;
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or_else(|| "请求分片集合丢失".to_string())?;
        let added = text.len();
        let old_len = entry.chunks.insert(seq, text).map(|s| s.len()).unwrap_or(0);
        entry.bytes_len = entry.bytes_len.saturating_sub(old_len) + added;
        self.total_bytes = total_before.saturating_sub(old_len) + added;
        entry.updated = now;
        // last_seq 一旦确定不覆盖（防伪造小 seq done 破坏已声明终点）。
        if done && entry.last_seq.is_none() {
            entry.last_seq = Some(seq);
        }
        // 网络可能乱序：done 片先到也要等收齐 0..last_seq 才能重组（去重计数精确匹配防溢出）。
        let complete = entry
            .last_seq
            .and_then(|last| last.checked_add(1))
            .and_then(|want| {
                u64::try_from(entry.chunks.len())
                    .ok()
                    .map(|have| have == want)
            })
            .unwrap_or(false);
        if !complete {
            return Ok(None);
        }
        let entry = self
            .entries
            .remove(&key)
            .ok_or_else(|| "请求分片集合丢失".to_string())?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.bytes_len);
        let chunks = entry.chunks;
        let mut bytes = Vec::new();
        for index in 0..chunks.len() {
            let part = chunks
                .get(&(index as u64))
                .ok_or_else(|| format!("请求分片缺失: seq={index}"))?;
            if bytes.len() + part.len() / 4 * 3 > Self::MAX_BYTES {
                return Err("重组后的智能体请求超过 8 MiB 上限".into());
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(part)
                .map_err(|_| "智能体请求片段 base64 解码失败".to_string())?;
            bytes.extend_from_slice(&decoded);
            if bytes.len() > Self::MAX_BYTES {
                return Err("重组后的智能体请求超过 8 MiB 上限".into());
            }
        }
        match serde_json::from_slice::<AgentRpcFrame>(&bytes) {
            Ok(AgentRpcFrame::Request(r)) if r.id.as_str() == request_id => {}
            Ok(AgentRpcFrame::Request(_)) => {
                return Err("请求分片外层 id 与内部 Request id 不一致".into());
            }
            _ => return Err("重组后的载荷不是合法 Request 帧".into()),
        }
        Ok(Some(InboundAgentRpc {
            payload: bytes::Bytes::from(bytes),
            ..inbound
        }))
    }
}

/// 把 `AgentRpcFrame` 转为 `RpcResponse`（协议层 → agent 层的互转）。
pub fn frame_to_rpc_response(frame: AgentRpcFrame) -> RpcResponse {
    match frame {
        AgentRpcFrame::Response(r) => RpcResponse {
            jsonrpc: "2.0".into(),
            id: RpcId::Str(r.id.as_str()),
            result: r.result,
            error: None,
        },
        AgentRpcFrame::Error(e) => RpcResponse {
            jsonrpc: "2.0".into(),
            id: RpcId::Str(e.id.as_str()),
            result: None,
            error: Some(RpcError {
                code: e.code,
                message: e.message,
                data: e.data,
            }),
        },
        _ => RpcResponse {
            jsonrpc: "2.0".into(),
            id: RpcId::Num(0),
            result: None,
            error: Some(RpcError {
                code: error_codes::INTERNAL_ERROR,
                message: "非响应帧".into(),
                data: None,
            }),
        },
    }
}

/// 构造一个流式分块帧（供被调用方回传流式结果）。
pub fn chunk_frame(id: u64, seq: u64, done: bool, data: Value) -> AgentRpcFrame {
    AgentRpcFrame::StreamChunk(AgentRpcChunk {
        id: mobihop_proto::agent::StringOrNumber::Num(id),
        seq,
        done,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{AllowedDir, CommandFilter, DirMode};
    use mobihop_proto::agent::StringOrNumber;

    fn endpoint(allowed: Vec<NodeId>) -> (Arc<RemoteAgentEndpoint>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter::default(),
            allow_clipboard: false,
            ..Default::default()
        };
        let mut registry = ToolRegistry::new();
        registry.register("fs_read", "读文件", crate::sandbox::ToolPermission::Read);
        let e = Arc::new(RemoteAgentEndpoint::new(
            policy,
            registry,
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            allowed,
        ));
        (e, dir)
    }

    fn inbound(peer: NodeId, payload: Value) -> InboundAgentRpc {
        InboundAgentRpc {
            peer,
            self_id: NodeId([9; 8]),
            payload: bytes::Bytes::from(serde_json::to_vec(&payload).unwrap()),
        }
    }

    struct StubWake;
    impl WakeHost for StubWake {
        fn handle(
            &self,
            method: &str,
            caller: &NodeId,
            params: &Value,
        ) -> Result<Value, (i64, String)> {
            assert_eq!(method, "wol/wake");
            assert_eq!(*caller, NodeId([1; 8]));
            assert_eq!(
                params.get("targetNodeId").and_then(|v| v.as_str()),
                Some("2222222222222222")
            );
            Ok(serde_json::json!({ "sent": true }))
        }
    }

    /// 回归：`wol/*` 走独立授权域（未在 `agent_allowed_callers` 的对端也能在授权后调用），
    /// 其余智能体方法（`tools/call`）仍受白名单限制；未挂 WakeHost 的旧节点返回 METHOD_NOT_FOUND。
    #[test]
    fn wol_methods_use_independent_authorization_domain() {
        let caller = NodeId([1; 8]);
        let dir = tempfile::tempdir().unwrap();
        let ep = RemoteAgentEndpoint::new(
            SandboxPolicy::default(),
            ToolRegistry::new(),
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            vec![],
        )
        .with_wake_host(Arc::new(StubWake));

        let req = serde_json::json!({
            "Request": { "id": 1, "method": "wol/wake", "params": { "targetNodeId": "2222222222222222" } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        assert_eq!(out.len(), 1);
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(r.result.as_ref().unwrap()["sent"], true);
            }
            other => panic!("wol/wake 应返回成功帧，实际 {other:?}"),
        }

        // 非 WoL 方法仍受 agent_allowed_callers（空 = 拒绝一切）限制。
        let req = serde_json::json!({
            "Request": { "id": 2, "method": "tools/call", "params": { "name": "fs_read" } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::PERMISSION_DENIED);
            }
            other => panic!("tools/call 应仍被拒绝，实际 {other:?}"),
        }

        // 旧节点（未注入 WakeHost）→ METHOD_NOT_FOUND。
        let (ep_old, _d) = endpoint(vec![]);
        let req = serde_json::json!({
            "Request": { "id": 3, "method": "wol/register", "params": {} }
        });
        let mut out = Vec::new();
        ep_old.handle(&inbound(caller, req), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::METHOD_NOT_FOUND);
            }
            other => panic!("旧节点应返回 METHOD_NOT_FOUND，实际 {other:?}"),
        }
    }

    #[test]
    fn unauthorized_caller_is_denied() {
        let (ep, _d) = endpoint(vec![]);
        let req = serde_json::json!({
            "Request": { "id": 1, "method": "tools/call", "params": { "name": "fs_read" } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(NodeId([1; 8]), req), |f| out.push(f));
        assert_eq!(out.len(), 1);
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::PERMISSION_DENIED);
                assert!(e.message.contains("未获授权"));
            }
            other => panic!("应返回错误帧，实际 {other:?}"),
        }
    }

    #[test]
    fn unauthorized_error_carries_request_id() {
        // 迭代 4 真机验收：id 丢失会让调用方一直等到超时。
        let (ep, _d) = endpoint(vec![]);
        let req = serde_json::json!({
            "Request": { "id": "mh-42", "method": "tools/call", "params": { "name": "fs_read" } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(NodeId([1; 8]), req), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.id.as_str(), "mh-42", "错误帧必须回带请求 id");
            }
            other => panic!("应返回错误帧，实际 {other:?}"),
        }
    }

    #[test]
    fn authorized_caller_executes_tool() {
        let caller = NodeId([1; 8]);
        let (ep, d) = endpoint(vec![caller]);
        std::fs::write(d.path().join("x.txt"), "hello-remote").unwrap();
        let req = serde_json::json!({
            "Request": {
                "id": 7,
                "method": "tools/call",
                "params": { "name": "fs_read", "arguments": { "path": d.path().join("x.txt").display().to_string() } }
            }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        assert_eq!(out.len(), 1);
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let text = r.result.as_ref().unwrap()["output"].as_str().unwrap();
                // D-P1-01：fs_read 输出首行是状态头，第二行起才是文件内容。
                let (_header, body) = text.split_once('\n').expect("输出必须是状态头 + 内容");
                assert_eq!(body, "hello-remote", "应返回远端真实文件内容");
                assert!(text.starts_with("[fs_read] "), "首行必须是状态头: {text}");
                assert_eq!(r.id, StringOrNumber::Num(7));
            }
            other => panic!("应返回响应帧，实际 {other:?}"),
        }
    }

    #[test]
    fn unexposed_tool_is_rejected() {
        let caller = NodeId([1; 8]);
        let (ep, _d) = endpoint(vec![caller]);
        let req = serde_json::json!({
            "Request": { "id": 2, "method": "tools/call", "params": { "name": "shell_exec" } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => assert_eq!(e.code, error_codes::METHOD_NOT_FOUND),
            other => panic!("应返回错误帧，实际 {other:?}"),
        }
    }

    #[test]
    fn tools_list_is_served() {
        let caller = NodeId([1; 8]);
        let (ep, _d) = endpoint(vec![caller]);
        let req = serde_json::json!({
            "Request": { "id": 3, "method": "tools/list" }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let tools = r.result.as_ref().unwrap()["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 1);
                assert_eq!(tools[0]["name"], "fs_read");
            }
            other => panic!("应返回响应帧，实际 {other:?}"),
        }
    }

    fn authz_endpoint(
        allowed: Vec<NodeId>,
        policy: crate::authorization::AuthorizationPolicy,
    ) -> (
        Arc<RemoteAgentEndpoint>,
        tempfile::TempDir,
        Arc<ApprovalRuntime>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let rt = Arc::new(ApprovalRuntime::new(policy));
        let policy_sandbox = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter::default(),
            allow_clipboard: false,
            ..Default::default()
        };
        let mut registry = ToolRegistry::new();
        registry.register("fs_read", "读文件", crate::sandbox::ToolPermission::Read);
        registry.register(
            "shell_exec",
            "执行命令",
            crate::sandbox::ToolPermission::Execute,
        );
        let ep = RemoteAgentEndpoint::new(
            policy_sandbox,
            registry,
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            allowed,
        )
        .with_authorization(rt.clone(), "win11");
        (Arc::new(ep), dir, rt)
    }

    fn admin_policy(
        rules: Vec<crate::authorization::PolicyRule>,
    ) -> crate::authorization::AuthorizationPolicy {
        crate::authorization::AuthorizationPolicy {
            name: "lab".into(),
            version: 1,
            default_action: crate::authorization::DefaultAction::Deny,
            rules,
            require_dual_signature: false,
            allow_admin_without_approval: false,
        }
    }

    #[test]
    fn policy_denial_blocks_execution_and_is_audited() {
        let caller = NodeId([1; 8]);
        let (ep, d, _rt) = authz_endpoint(vec![caller], admin_policy(Vec::new()));
        let req = serde_json::json!({
            "Request": { "id": 11, "method": "tools/call", "params": { "name": "fs_read", "arguments": { "path": "/nope" } } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::PERMISSION_DENIED);
                assert!(e.message.contains("授权策略"), "{}", e.message);
            }
            other => panic!("应返回拒绝帧，实际 {other:?}"),
        }
        let audit = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("授权策略"), "{audit}");
    }

    #[test]
    fn high_risk_call_is_queued_then_allowed_once() {
        use crate::authorization::{AuthAction, Effect};
        let caller = NodeId([1; 8]);
        let rule = crate::authorization::PolicyRule {
            id: "allow-exec".into(),
            caller_agent: None,
            caller_device: Some(caller.to_string()),
            target: "win11__shell_exec".into(),
            action: AuthAction::Execute,
            effect: Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 0,
        };
        let (ep, d, rt) = authz_endpoint(vec![caller], admin_policy(vec![rule]));
        std::fs::write(d.path().join("x.txt"), "ok").unwrap();
        let call = || {
            serde_json::json!({
                "Request": {
                    "id": 12,
                    "method": "tools/call",
                    "params": { "name": "shell_exec", "agent": "codex-home",
                                "arguments": { "command": "echo hi", "cwd": d.path().display().to_string() } }
                }
            })
        };

        // 1) 第一次：挂起等审批，不执行。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call()), |f| out.push(f));
        let message = match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::PERMISSION_DENIED);
                e.message.clone()
            }
            other => panic!("应要求审批，实际 {other:?}"),
        };
        assert!(message.contains("需要人工审批"), "{message}");
        let id = message
            .split('：')
            .nth(1)
            .and_then(|s| s.split('（').next())
            .expect("错误信息应带回审批 id")
            .to_string();
        assert_eq!(rt.pending_count(), 1);

        // 2) 批准后重试一次：执行并回包（一次批准只放行一次）。
        rt.decide(&id, true, "admin", crate::mcp::now_millis())
            .unwrap();
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call()), |f| out.push(f));
        assert!(
            matches!(&out[0], AgentRpcFrame::Response(_)),
            "批准后应真正执行，实际 {:?}",
            out[0]
        );

        // 3) 再次调用：批准已被消费 ⇒ 重新挂起。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call()), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => assert!(e.message.contains("需要人工审批")),
            other => panic!("一次批准不得永久放行，实际 {other:?}"),
        }
        let audit = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("pending-approval"), "{audit}");
    }

    #[test]
    fn audit_records_the_call() {
        let caller = NodeId([1; 8]);
        let (ep, d) = endpoint(vec![caller]);
        let req = serde_json::json!({
            "Request": { "id": 4, "method": "tools/call", "params": { "name": "fs_read", "arguments": { "path": "/nope" } } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        let text = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        assert!(text.contains("fs_read"), "{text}");
        assert!(text.contains(&caller.to_string()), "{text}");
        assert!(text.contains("\"callId\":\"4\""), "{text}");
        assert!(text.contains("\"durationMs\":"), "{text}");
    }

    /// ISS-P1-03 回归（被调端队头阻塞）：一个慢工具调用**不得**停住后续请求。
    /// 修复前 `serve_split` 在接收循环里同步执行工具（最长等到 command_timeout）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn slow_tool_does_not_block_other_requests() {
        use std::time::{Duration, Instant};
        let caller = NodeId([1; 8]);
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter {
                read_only: false,
                allow_list: vec!["sleep".into(), "ping".into()],
                deny_list: vec![],
                allow_write_commands: false,
            },
            ..Default::default()
        };
        let mut registry = ToolRegistry::new();
        registry.register("fs_read", "读", crate::sandbox::ToolPermission::Read);
        registry.register(
            "shell_exec",
            "执行",
            crate::sandbox::ToolPermission::Execute,
        );
        let ep = Arc::new(RemoteAgentEndpoint::new(
            policy,
            registry,
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            vec![caller],
        ));
        // 执行器超时 30s 太长；新建一个短策略端点不必要 —— sleep 只要 ≥1s 就能拉开差距。
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (resp_tx, mut resp_rx) = tokio::sync::mpsc::unbounded_channel();
        let replies = Arc::new(std::sync::Mutex::new(Vec::<(NodeId, AgentRpcFrame)>::new()));
        let sink = replies.clone();
        let reply_fn: Arc<dyn Fn(NodeId, AgentRpcFrame) + Send + Sync> =
            Arc::new(move |peer, frame| sink.lock().unwrap().push((peer, frame)));
        let server = tokio::spawn(serve_split_with(ep, rx, resp_tx.clone(), reply_fn));

        #[cfg(windows)]
        let slow = "ping 127.0.0.1 -n 6";
        #[cfg(not(windows))]
        let slow = "sleep 5";
        // 1) 慢调用先入队。
        let _ = tx.send(inbound(
            caller,
            serde_json::json!({
                "Request": { "id": "slow-1", "method": "tools/call",
                    "params": { "name": "shell_exec", "arguments": { "command": slow } } }
            }),
        ));
        // 2) 快请求（tools/list）随后入队：修复前必须等慢调用结束才有回包。
        let _ = tx.send(inbound(
            caller,
            serde_json::json!({
                "Request": { "id": "fast-1", "method": "tools/list" }
            }),
        ));
        // 响应帧分流到 responses：验证它不被本地执行卡住。
        let _ = tx.send(inbound(
            caller,
            serde_json::json!({
                "Response": { "id": "mh-peer", "result": { "ok": true } }
            }),
        ));
        let routed = tokio::time::timeout(Duration::from_secs(2), resp_rx.recv())
            .await
            .expect("响应帧分流不得被本地慢调用卡住")
            .unwrap();
        assert!(is_response_frame(&routed.payload));

        // 快请求的回包应在 2s 内出现（慢调用还在跑）。
        let fast_at = Instant::now();
        let deadline = fast_at + Duration::from_secs(2);
        loop {
            {
                let got = replies.lock().unwrap();
                if got.iter().any(
                    |(_, f)| matches!(f, AgentRpcFrame::Response(r) if r.id.as_str() == "fast-1"),
                ) {
                    break;
                }
            }
            if Instant::now() > deadline {
                panic!("快请求被慢工具调用队头阻塞（修复前行为）");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // 慢调用的回包最终也会到。
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            {
                let got = replies.lock().unwrap();
                if got.iter().any(
                    |(_, f)| matches!(f, AgentRpcFrame::Response(r) if r.id.as_str() == "slow-1"),
                ) {
                    break;
                }
            }
            if Instant::now() > deadline {
                panic!("慢调用应在执行器超时前回包");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    /// B-4：`caller_agent` 维度只有在调用方**真的带了 agent 字段**时才可能匹配。
    ///
    /// 旧实现里 `params` 从来不带 `agent` ⇒ 被调方恒用缺省 `remote`，
    /// 用户按智能体名写的授权规则永远不生效（静默拒绝或静默挂起）。
    #[test]
    fn caller_agent_rule_matches_only_when_the_caller_declares_an_agent() {
        use crate::authorization::{AuthAction, Effect, PolicyRule};
        let caller = NodeId([1; 8]);
        let rule = PolicyRule {
            id: "allow-codex".into(),
            caller_agent: Some("codex-home".into()),
            caller_device: Some(caller.to_string()),
            target: "win11__fs_read".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: false,
            required_tags: vec![],
            priority: 0,
        };
        let (ep, d, _rt) = authz_endpoint(vec![caller], admin_policy(vec![rule]));
        std::fs::write(d.path().join("x.txt"), "ok").unwrap();
        let call = |agent: Option<&str>| {
            let mut params = serde_json::json!({
                "name": "fs_read",
                "arguments": { "path": d.path().join("x.txt").display().to_string() }
            });
            if let Some(agent) = agent {
                params["agent"] = serde_json::json!(agent);
            }
            serde_json::json!({
                "Request": { "id": 21, "method": "tools/call", "params": params }
            })
        };

        // 带 agent 字段：规则命中 → 执行。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call(Some("codex-home"))), |f| out.push(f));
        assert!(
            matches!(&out[0], AgentRpcFrame::Response(_)),
            "声明了 agent 的调用应命中 caller_agent 规则：{out:?}"
        );

        // 不带 agent 字段：缺省 `remote` ⇒ 规则不匹配 ⇒ 默认拒绝。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call(None)), |f| out.push(f));
        assert!(
            matches!(&out[0], AgentRpcFrame::Error(_)),
            "未声明 agent 的调用不得命中按智能体名写的规则：{out:?}"
        );
    }

    /// B-4：agent 标识必须去控制字符、限长，空值回退 `remote`。
    #[test]
    fn agent_id_is_sanitized() {
        assert_eq!(sanitize_agent_id(None), "remote");
        assert_eq!(sanitize_agent_id(Some("   ")), "remote");
        assert_eq!(sanitize_agent_id(Some("codex-home")), "codex-home");
        assert_eq!(sanitize_agent_id(Some("co\ndex\u{0}")), "codex");
        assert_eq!(sanitize_agent_id(Some(&"x".repeat(200))).len(), 64);
    }

    /// E-1：会话目录只回元数据，且未注入时如实返回空列表。
    #[test]
    fn sessions_list_returns_directory_metadata() {
        struct Dir;
        impl SessionDirectory for Dir {
            fn list(&self) -> Vec<RemoteSessionSummary> {
                vec![
                    RemoteSessionSummary {
                        id: "default:ses-1".into(),
                        provider: "opencode".into(),
                        state: "running".into(),
                        interaction: "interactive".into(),
                        workspace: Some("/work".into()),
                        created_at_ms: 42,
                        attachable: true,
                    },
                    // P0-3：仅限本机（未共享）的智能体会话不得对远端泄露。
                    RemoteSessionSummary {
                        id: "default:local-secret".into(),
                        provider: "codex".into(),
                        state: "running".into(),
                        interaction: "interactive".into(),
                        workspace: Some("/private".into()),
                        created_at_ms: 43,
                        attachable: true,
                    },
                ]
            }
        }
        struct SharedHost;
        impl RemoteHarnessHost for SharedHost {
            fn list_shared(&self) -> RemoteHarnessDirectory {
                RemoteHarnessDirectory {
                    harnesses: vec![RemoteHarnessSummary {
                        id: "opencode".into(),
                        label: "OpenCode".into(),
                        kind: "builtin".into(),
                        tui: true,
                        web_ui: true,
                        web_access_mode: Some("tunnel".into()),
                        web_port: Some(4096),
                        launch_path: None,
                        default_workspace: None,
                        installed: Some(true),
                        version: None,
                        detected_web_ports: vec![4096],
                        note: None,
                    }],
                    mesh_gateway_port: Some(41234),
                }
            }
            fn create_session(
                &self,
                _caller_node_id: &str,
                _params: &RemoteSessionCreateParams,
            ) -> Result<RemoteCreatedSession, String> {
                Err("not used".into())
            }
            fn session_action(
                &self,
                _caller_node_id: &str,
                _params: &RemoteSessionActionParams,
            ) -> Result<RemoteSessionSummary, String> {
                Err("not used".into())
            }
        }
        let caller = NodeId([1; 8]);
        let (ep, _d) = endpoint(vec![caller]);
        // 未注入 ⇒ 空列表（不伪造）。
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({ "Request": { "id": 1, "method": "sessions/list" } }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(
                    r.result.as_ref().unwrap()["sessions"],
                    serde_json::json!([])
                );
            }
            other => panic!("应返回响应帧，实际 {other:?}"),
        }

        // P0-3：即使有会话目录，未接入共享 Harness 宿主时也一面不泄露。
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({ "Request": { "id": 1, "method": "sessions/list" } }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(
                    r.result.as_ref().unwrap()["sessions"],
                    serde_json::json!([])
                );
            }
            other => panic!("应返回响应帧，实际 {other:?}"),
        }

        let ep =
            ep_with_directory(vec![caller], Arc::new(Dir)).with_harness_host(Arc::new(SharedHost));
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({ "Request": { "id": 2, "method": "sessions/list" } }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let sessions = r.result.as_ref().unwrap()["sessions"].clone();
                // P0-3：只返回 MeshShared 智能体的会话，未共享的本地会话被过滤。
                assert_eq!(sessions.as_array().unwrap().len(), 1, "{sessions}");
                assert_eq!(sessions[0]["id"], "default:ses-1");
                assert_eq!(sessions[0]["attachable"], true);
                assert_eq!(r.result.as_ref().unwrap()["meshGatewayPort"], 41234);
                // 元数据里不得出现 argv / 环境 / 令牌字段。
                assert!(sessions[0].get("argv").is_none());
                assert!(sessions[0].get("env").is_none());
            }
            other => panic!("应返回响应帧，实际 {other:?}"),
        }
    }

    /// E-2：令牌签发要过审批闸门；批准后重试一次才签发。
    #[test]
    fn tokens_request_is_gated_then_issued() {
        struct Issuer;
        impl RemoteTokenIssuer for Issuer {
            fn issue(
                &self,
                session_id: &str,
                device_id: Option<&str>,
                permissions: &[String],
            ) -> Result<IssuedRemoteToken, String> {
                assert_eq!(
                    device_id,
                    Some("0101010101010101"),
                    "tokens/request 必须将 device_id 强制绑定为经 Noise 认证的调用方 NodeId"
                );
                Ok(IssuedRemoteToken {
                    token: format!("tok-{session_id}"),
                    session_id: session_id.to_string(),
                    expires_in_ms: 600_000,
                    permissions: permissions.to_vec(),
                })
            }
        }
        let caller = NodeId([1; 8]);
        let rule = crate::authorization::PolicyRule {
            id: "allow-token".into(),
            caller_agent: None,
            caller_device: Some(caller.to_string()),
            target: "host.tokens.request".into(),
            action: AuthAction::Admin,
            effect: crate::authorization::Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 0,
        };
        let (ep, _d, rt) = authz_endpoint(vec![caller], admin_policy(vec![rule]));
        let ep = Arc::new(
            Arc::try_unwrap(ep)
                .unwrap_or_else(|_| unreachable!("测试独占端点"))
                .with_token_issuer(Arc::new(Issuer)),
        );
        let call = || {
            serde_json::json!({
                "Request": { "id": 9, "method": "tokens/request",
                    "params": { "sessionId": "default:ses-1", "permissions": ["terminal_read"] } }
            })
        };
        // 第一次：挂起审批。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call()), |f| out.push(f));
        let message = match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::PERMISSION_DENIED);
                e.message.clone()
            }
            other => panic!("应要求审批，实际 {other:?}"),
        };
        assert!(message.contains("需要人工审批"), "{message}");
        let approval_id = message
            .split('：')
            .nth(1)
            .and_then(|s| s.split('（').next())
            .expect("错误信息应带回审批 id")
            .to_string();
        rt.decide(&approval_id, true, "admin", crate::mcp::now_millis())
            .unwrap();
        // 批准后重试：签发。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call()), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(r.result.as_ref().unwrap()["token"], "tok-default:ses-1");
            }
            other => panic!("批准后应签发，实际 {other:?}"),
        }
    }

    /// 审批必须绑定**完整**请求参数：批准「terminal_read」后，用同一 request_id 申请更宽的
    /// 「terminal_write」不得复用该批准，也不能消耗掉原批准（原权限申请仍可放行一次）。
    #[test]
    fn approval_is_bound_to_full_request_params() {
        struct Issuer;
        impl RemoteTokenIssuer for Issuer {
            fn issue(
                &self,
                session_id: &str,
                _device_id: Option<&str>,
                permissions: &[String],
            ) -> Result<IssuedRemoteToken, String> {
                Ok(IssuedRemoteToken {
                    token: format!("tok-{session_id}"),
                    session_id: session_id.to_string(),
                    expires_in_ms: 600_000,
                    permissions: permissions.to_vec(),
                })
            }
        }
        let caller = NodeId([1; 8]);
        let rule = crate::authorization::PolicyRule {
            id: "allow-token".into(),
            caller_agent: None,
            caller_device: Some(caller.to_string()),
            target: "host.tokens.request".into(),
            action: AuthAction::Admin,
            effect: crate::authorization::Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 0,
        };
        let (ep, _d, rt) = authz_endpoint(vec![caller], admin_policy(vec![rule]));
        let ep = Arc::new(
            Arc::try_unwrap(ep)
                .unwrap_or_else(|_| unreachable!("测试独占端点"))
                .with_token_issuer(Arc::new(Issuer)),
        );
        let call = |permission: &str| {
            serde_json::json!({
                "Request": { "id": 9, "method": "tokens/request",
                    "params": { "sessionId": "s1", "permissions": [permission] } }
            })
        };
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call("terminal_read")), |f| out.push(f));
        let message = match &out[0] {
            AgentRpcFrame::Error(e) => e.message.clone(),
            other => panic!("应要求审批，实际 {other:?}"),
        };
        let approval_id = message
            .split('：')
            .nth(1)
            .and_then(|s| s.split('（').next())
            .expect("错误信息应带回审批 id")
            .to_string();
        rt.decide(&approval_id, true, "admin", crate::mcp::now_millis())
            .unwrap();

        // 换更宽权限集重试：必须重新挂起，不能拿到批准过的 Allow。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call("terminal_write")), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert!(e.message.contains("需要人工审批"), "{}", e.message)
            }
            other => panic!("扩权重试不得复用批准，实际 {other:?}"),
        }
        // 原权限申请仍可使用那次批准（未被扩权请求误消费）。
        let mut out = Vec::new();
        ep.handle(&inbound(caller, call("terminal_read")), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(r.result.as_ref().unwrap()["token"], "tok-s1");
            }
            other => panic!("原批准应仍可放行一次，实际 {other:?}"),
        }
    }

    /// E-2：未注入签发入口时如实拒绝（不伪造令牌）。
    #[test]
    fn tokens_request_without_issuer_is_denied() {
        let caller = NodeId([1; 8]);
        let (ep, _d) = endpoint(vec![caller]);
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({
                    "Request": { "id": 3, "method": "tokens/request", "params": { "sessionId": "s" } }
                }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::METHOD_NOT_FOUND);
                assert!(e.message.contains("未接入令牌签发"), "{}", e.message);
            }
            other => panic!("应拒绝，实际 {other:?}"),
        }
    }

    /// 测试辅助：带会话目录的端点。
    fn ep_with_directory(
        allowed: Vec<NodeId>,
        directory: Arc<dyn SessionDirectory>,
    ) -> RemoteAgentEndpoint {
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter::default(),
            allow_clipboard: false,
            ..Default::default()
        };
        let mut registry = ToolRegistry::new();
        registry.register("fs_read", "读文件", crate::sandbox::ToolPermission::Read);
        RemoteAgentEndpoint::new(
            policy,
            registry,
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            allowed,
        )
        .with_session_directory(directory)
    }

    /// E-8：证书验过的调用 `caller_agent` 不可伪造；伪造 / 缺证书按规则拒绝。
    #[test]
    fn agent_certificate_makes_caller_agent_unforgeable() {
        use crate::agent_cert::{AgentCertificate, PeerKeyResolver};
        use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey};

        struct Keys(IdentityPublicKey);
        impl PeerKeyResolver for Keys {
            fn peer_public_key(&self, _peer: &NodeId) -> Option<IdentityPublicKey> {
                Some(self.0)
            }
        }

        let device = IdentityKey::from_bytes(&[3u8; 32]);
        let caller = device.node_id();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x.txt");
        std::fs::write(&file, "ok").unwrap();
        let policy = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter::default(),
            allow_clipboard: false,
            ..Default::default()
        };
        let mut registry = ToolRegistry::new();
        registry.register("fs_read", "读文件", crate::sandbox::ToolPermission::Read);
        let make = |cert: Option<&AgentCertificate>, self_reported: &str| {
            let mut params = serde_json::json!({
                "name": "fs_read",
                "agent": self_reported,
                "arguments": { "path": file.display().to_string() }
            });
            if let Some(cert) = cert {
                params["agentCert"] = serde_json::to_value(cert).unwrap();
            }
            serde_json::json!({ "Request": { "id": 31, "method": "tools/call", "params": params } })
        };
        let base = || {
            RemoteAgentEndpoint::new(
                policy.clone(),
                {
                    let mut registry = ToolRegistry::new();
                    registry.register("fs_read", "读文件", crate::sandbox::ToolPermission::Read);
                    registry
                },
                Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
                vec![caller],
            )
            .with_peer_key_resolver(Arc::new(Keys(device.public())))
        };

        // 1) 合法证书 + 自报一致 ⇒ 放行。
        let now = crate::mcp::now_millis();
        let cert = AgentCertificate::issue(&device, "codex-home", now, 600_000);
        let ep = base();
        let mut out = Vec::new();
        ep.handle(&inbound(caller, make(Some(&cert), "codex-home")), |f| {
            out.push(f)
        });
        assert!(
            matches!(&out[0], AgentRpcFrame::Response(r) if r.result.as_ref().unwrap()["ok"] == true),
            "合法证书必须放行: {out:?}"
        );

        // 2) 自报别的智能体名 + 别人的证书 ⇒ 拒绝（caller_agent 不可伪造）。
        let other = IdentityKey::from_bytes(&[9u8; 32]);
        let forged = AgentCertificate::issue(&other, "root", now, 600_000);
        let ep = base();
        let mut out = Vec::new();
        ep.handle(&inbound(caller, make(Some(&forged), "root")), |f| {
            out.push(f)
        });
        assert!(
            matches!(&out[0], AgentRpcFrame::Error(_)),
            "他人证书必须拒绝: {out:?}"
        );

        // 3) 篡改证书里的 agent_id ⇒ 签名失效 ⇒ 拒绝。
        let mut tampered = cert.clone();
        tampered.agent_id = "root".into();
        let ep = base();
        let mut out = Vec::new();
        ep.handle(&inbound(caller, make(Some(&tampered), "root")), |f| {
            out.push(f)
        });
        assert!(
            matches!(&out[0], AgentRpcFrame::Error(_)),
            "篡改证书必须拒绝: {out:?}"
        );

        // 4) 要求证书的节点：缺证书即拒绝。
        let ep = base().with_required_agent_cert(true);
        let mut out = Vec::new();
        ep.handle(&inbound(caller, make(None, "codex-home")), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => assert!(e.message.contains("证书"), "{}", e.message),
            other => panic!("缺证书必须拒绝: {other:?}"),
        }

        // 5) 不要求证书的节点（默认）：缺证书沿用自报值，保持向后兼容。
        let ep = base();
        let mut out = Vec::new();
        ep.handle(&inbound(caller, make(None, "codex-home")), |f| out.push(f));
        assert!(matches!(&out[0], AgentRpcFrame::Response(_)), "{out:?}");
    }

    /// B-6：调用方白名单可热更新（空 = 拒绝一切）。
    #[test]
    fn allowed_callers_can_be_replaced_at_runtime() {
        let caller = NodeId([1; 8]);
        let (ep, _d) = endpoint(vec![]);
        assert!(!ep.is_allowed(&caller), "空白名单必须拒绝一切");
        ep.callers().replace(vec![caller]);
        assert!(ep.is_allowed(&caller), "热更新后应立即放行");
        ep.callers().replace(Vec::new());
        assert!(!ep.is_allowed(&caller), "清空后恢复零信任默认");
    }

    /// D-3（决策 D5）：`tools/cancel` 必须真的停掉**正在执行**的远端调用
    /// （旧实现里「紧急停止」只停本地等待，远端 shell_exec 仍跑满 30s）。
    #[test]
    fn tools_cancel_stops_an_in_flight_shell_exec() {
        use std::time::{Duration, Instant};
        let caller = NodeId([1; 8]);
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter {
                read_only: false,
                allow_list: vec!["sleep".into(), "ping".into()],
                deny_list: vec![],
                allow_write_commands: false,
            },
            ..Default::default()
        };
        let mut registry = ToolRegistry::new();
        registry.register(
            "shell_exec",
            "执行命令",
            crate::sandbox::ToolPermission::Execute,
        );
        let ep = Arc::new(RemoteAgentEndpoint::new(
            policy,
            registry,
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            vec![caller],
        ));

        #[cfg(windows)]
        let slow = "ping 127.0.0.1 -n 20";
        #[cfg(not(windows))]
        let slow = "sleep 20";

        let worker = {
            let ep = ep.clone();
            std::thread::spawn(move || {
                let mut out = Vec::new();
                ep.handle(
                    &inbound(
                        caller,
                        serde_json::json!({
                            "Request": { "id": "slow-1", "method": "tools/call",
                                "params": { "name": "shell_exec",
                                    "arguments": { "command": slow, "path": dir.path().display().to_string() } } }
                        }),
                    ),
                    |f| out.push(f),
                );
                out
            })
        };
        // 等子进程真的起来。
        std::thread::sleep(Duration::from_millis(500));

        let started = Instant::now();
        let mut cancel_out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({
                    "Request": { "id": "cancel-1", "method": "tools/cancel",
                        "params": { "requestId": "slow-1" } }
                }),
            ),
            |f| cancel_out.push(f),
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "取消必须立即回执，不能等慢调用结束"
        );
        match &cancel_out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(
                    r.result.as_ref().unwrap()["cancelled"],
                    serde_json::json!(true)
                );
            }
            other => panic!("取消应返回响应帧，实际 {other:?}"),
        }

        let slow_out = worker.join().unwrap();
        match &slow_out[0] {
            AgentRpcFrame::Response(r) => {
                let payload = r.result.as_ref().unwrap();
                assert_eq!(payload["ok"], serde_json::json!(false), "{payload}");
                assert!(
                    payload["error"].as_str().unwrap().contains("取消"),
                    "{payload}"
                );
            }
            other => panic!("慢调用应返回结果帧，实际 {other:?}"),
        }

        // 取消后同一 request_id 不再处于进行中。
        assert!(!ep.cancel_inflight(&caller, "slow-1"));
    }

    /// D-3：取消一个不存在的调用如实返回 `false`（不伪造成功）。
    #[test]
    fn tools_cancel_reports_unknown_request() {
        let caller = NodeId([1; 8]);
        let (ep, _d) = endpoint(vec![caller]);
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({
                    "Request": { "id": 5, "method": "tools/cancel", "params": { "requestId": "nope" } }
                }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(
                    r.result.as_ref().unwrap()["cancelled"],
                    serde_json::json!(false)
                );
            }
            other => panic!("应返回响应帧，实际 {other:?}"),
        }
    }

    /// Phase R-2：`harnesses/list`、`sessions/create`、`sessions/action` 的零信任授权与审计闭环。
    #[test]
    fn harnesses_list_and_remote_session_lifecycle_enforce_allowlist() {
        struct FakeHarnessHost;
        impl RemoteHarnessHost for FakeHarnessHost {
            fn list_shared(&self) -> RemoteHarnessDirectory {
                RemoteHarnessDirectory {
                    harnesses: vec![RemoteHarnessSummary {
                        id: "opencode".into(),
                        label: "OpenCode".into(),
                        kind: "builtin".into(),
                        tui: true,
                        web_ui: true,
                        web_access_mode: Some("tunnel".into()),
                        web_port: Some(4096),
                        launch_path: None,
                        default_workspace: None,
                        installed: Some(true),
                        version: Some("1.20.0".into()),
                        detected_web_ports: vec![4096],
                        note: None,
                    }],
                    mesh_gateway_port: Some(41234),
                }
            }

            fn create_session(
                &self,
                _caller_node_id: &str,
                params: &RemoteSessionCreateParams,
            ) -> Result<RemoteCreatedSession, String> {
                if params.harness_id != "opencode" {
                    return Err("未共享".into());
                }
                Ok(RemoteCreatedSession {
                    session: RemoteSessionSummary {
                        id: "default:ses-r2".into(),
                        provider: "opencode".into(),
                        state: "running".into(),
                        interaction: "interactive".into(),
                        workspace: params.workspace.clone(),
                        created_at_ms: 100,
                        attachable: true,
                    },
                    mesh_gateway_port: Some(41234),
                    proxy_id: None,
                    launch_path: None,
                    session_token: None,
                    session_token_expires_in_ms: None,
                })
            }

            fn session_action(
                &self,
                _caller_node_id: &str,
                params: &RemoteSessionActionParams,
            ) -> Result<RemoteSessionSummary, String> {
                Ok(RemoteSessionSummary {
                    id: params.session_id.clone(),
                    provider: "opencode".into(),
                    state: if params.action == "terminate" {
                        "terminated".into()
                    } else {
                        "running".into()
                    },
                    interaction: "interactive".into(),
                    workspace: None,
                    created_at_ms: 100,
                    attachable: params.action != "terminate",
                })
            }
        }

        let allowed = NodeId([2; 8]);
        let intruder = NodeId([9; 8]);
        let (ep, _d) = endpoint(vec![allowed]);
        let ep = Arc::try_unwrap(ep)
            .ok()
            .expect("独占 Arc")
            .with_harness_host(Arc::new(FakeHarnessHost));

        // 未授权调用方被拒（零信任）。
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                intruder,
                serde_json::json!({ "Request": { "id": 1, "method": "harnesses/list" } }),
            ),
            |f| out.push(f),
        );
        assert!(
            matches!(&out[0], AgentRpcFrame::Error(e) if e.code == error_codes::PERMISSION_DENIED)
        );

        // 已授权调用方发现共享 Harness + 网关端口。
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                allowed,
                serde_json::json!({ "Request": { "id": 2, "method": "harnesses/list" } }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let val = r.result.as_ref().unwrap();
                assert_eq!(val["meshGatewayPort"], 41234);
                assert_eq!(val["harnesses"][0]["id"], "opencode");
            }
            other => panic!("应返回响应帧，实际 {other:?}"),
        }

        // 创建与终止会话。
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                allowed,
                serde_json::json!({
                    "Request": {
                        "id": 3,
                        "method": "sessions/create",
                        "params": { "harnessId": "opencode", "mode": "tui" }
                    }
                }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let val = r.result.as_ref().unwrap();
                assert_eq!(val["session"]["id"], "default:ses-r2");
                assert_eq!(val["meshGatewayPort"], 41234);
            }
            other => panic!("sessions/create 应成功，实际 {other:?}"),
        }

        let mut out = Vec::new();
        ep.handle(
            &inbound(
                allowed,
                serde_json::json!({
                    "Request": {
                        "id": 4,
                        "method": "sessions/action",
                        "params": { "sessionId": "default:ses-r2", "action": "terminate" }
                    }
                }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                assert_eq!(r.result.as_ref().unwrap()["state"], "terminated");
            }
            other => panic!("sessions/action 应成功，实际 {other:?}"),
        }
    }

    #[test]
    fn fragmented_requests_are_reassembled_even_when_out_of_order() {
        let peer = NodeId([7; 8]);
        let frame = AgentRpcFrame::request(
            "mh-big-req".to_string(),
            "tools/call",
            Some(serde_json::json!({
                "name": "fs_write",
                "arguments": { "content": "z".repeat(80 * 1024) }
            })),
        );
        let mut payloads =
            crate::transport::encode_request_payloads(&frame).expect("大请求应可分片");
        assert!(payloads.len() > 1);
        // 故意把 done 片（原最后一片）最先送入重组器。
        payloads.reverse();
        let mut reassembler = RequestReassembler::default();
        let mut done_inbound = None;
        for payload in payloads {
            let inbound = InboundAgentRpc {
                peer,
                self_id: peer,
                payload: bytes::Bytes::from(payload),
            };
            if let Some(out) = reassembler.accept(inbound).unwrap() {
                done_inbound = Some(out);
            }
        }
        let out = done_inbound.expect("收齐后必须产出一帧完整请求");
        let decoded: AgentRpcFrame = serde_json::from_slice(&out.payload).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn plugin_dynamic_tool_executes_remotely_and_unregisters() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let caller = NodeId([3; 8]);
        let (ep, _dir) = endpoint(vec![caller]);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_handler = calls.clone();
        let permission = crate::sandbox::ToolPermission::Read;
        assert!(ep.register_dynamic_tool(
            "plugin_echo",
            permission,
            Arc::new(move |args| {
                calls_for_handler.fetch_add(1, Ordering::SeqCst);
                ToolResult::ok(format!(
                    "echo:{}",
                    args.get("text").and_then(Value::as_str).unwrap_or("")
                ))
            }),
        ));
        // 与内置同名必须拒绝覆盖。
        assert!(!ep.register_dynamic_tool(
            "fs_read",
            permission,
            Arc::new(|_| ToolResult::ok("should not replace builtin")),
        ));

        let req = serde_json::json!({
            "Request": {
                "id": 71,
                "method": "tools/call",
                "params": {
                    "name": "plugin_echo",
                    "agent": "plugin-tester",
                    "callId": "call-plugin-1",
                    "arguments": { "text": "hello" }
                }
            }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        assert_eq!(out.len(), 1);
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let result = r.result.as_ref().expect("应返回结果");
                assert_eq!(result["ok"], true);
                assert_eq!(result["output"], "echo:hello");
            }
            other => panic!("插件动态工具应执行成功，实际 {other:?}"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        assert!(ep.unregister_dynamic_tool("plugin_echo"));
        let req = serde_json::json!({
            "Request": { "id": 72, "method": "tools/call", "params": { "name": "plugin_echo" } }
        });
        let mut out = Vec::new();
        ep.handle(&inbound(caller, req), |f| out.push(f));
        match &out[0] {
            AgentRpcFrame::Error(e) => {
                assert_eq!(e.code, error_codes::METHOD_NOT_FOUND);
            }
            other => panic!("注销后应返回未暴露错误，实际 {other:?}"),
        }
    }

    #[test]
    fn builtin_exposure_filter_governs_list_call_and_schemas() {
        let caller = NodeId([5; 8]);
        let (ep, _d) = endpoint(vec![caller]);
        ep.set_exposed_builtin_tools(Some(["fs_write".to_string()].into_iter().collect()));

        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({ "Request": { "id": 1, "method": "tools/list" } }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let tools = r.result.as_ref().unwrap()["tools"].as_array().unwrap();
                assert!(
                    tools.is_empty(),
                    "未在白名单的内置工具不得出现在 tools/list: {tools:?}"
                );
            }
            other => panic!("应返回 tools/list 响应: {other:?}"),
        }

        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({
                    "Request": { "id": 2, "method": "tools/call", "params": { "name": "fs_read", "arguments": {} } }
                }),
            ),
            |f| out.push(f),
        );
        assert!(
            matches!(&out[0], AgentRpcFrame::Error(e) if e.code == error_codes::METHOD_NOT_FOUND),
            "关闭暴露的内置工具调用必须返回未暴露: {out:?}"
        );

        // None 恢复不额外限制。
        ep.set_exposed_builtin_tools(None);
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({ "Request": { "id": 3, "method": "tools/list" } }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let tools = r.result.as_ref().unwrap()["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 1);
            }
            other => panic!("应返回 tools/list 响应: {other:?}"),
        }
    }

    #[test]
    fn tools_list_includes_dynamic_plugin_tools() {
        let caller = NodeId([5; 8]);
        let (ep, _d) = endpoint(vec![caller]);
        assert!(ep.register_dynamic_tool(
            "plugin_echo",
            crate::sandbox::ToolPermission::Read,
            Arc::new(|_| ToolResult::ok("ok")),
        ));
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller,
                serde_json::json!({ "Request": { "id": 9, "method": "tools/list" } }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let tools = r.result.as_ref().unwrap()["tools"].as_array().unwrap();
                assert_eq!(
                    tools.len(),
                    2,
                    "远端 tools/list 应合并插件动态工具: {tools:?}"
                );
                assert!(tools.iter().any(|t| t["name"] == "plugin_echo"));
            }
            other => panic!("应返回 tools/list 响应: {other:?}"),
        }
    }

    #[test]
    fn audit_call_only_returns_entries_owned_by_requesting_peer() {
        let caller_a = NodeId([1; 8]);
        let caller_b = NodeId([2; 8]);
        let (ep, _d) = endpoint(vec![caller_a, caller_b]);
        ep.audit.record(AuditEntry {
            caller_node_id: caller_b.to_string(),
            caller_alias: caller_b.to_string(),
            tool_name: "fs_read".into(),
            outcome: "done".into(),
            call_id: Some("shared-call".into()),
            ..Default::default()
        });
        let mut out = Vec::new();
        ep.handle(
            &inbound(
                caller_a,
                serde_json::json!({
                    "Request": { "id": 10, "method": "audit/call", "params": { "callId": "shared-call" } }
                }),
            ),
            |f| out.push(f),
        );
        match &out[0] {
            AgentRpcFrame::Response(r) => {
                let steps = r.result.as_ref().unwrap()["steps"].as_array().unwrap();
                assert!(
                    steps.is_empty(),
                    "不得跨调用方读取他人 callId 的审计步骤: {steps:?}"
                );
            }
            other => panic!("应返回 audit/call 响应: {other:?}"),
        }
    }

    fn frag_payload(id: &str, seq: u64, done: bool, text: &str) -> InboundAgentRpc {
        let frame = AgentRpcFrame::chunk(
            id.to_string(),
            seq,
            done,
            serde_json::json!({ crate::transport::REQ_FRAG_KEY: text }),
        );
        InboundAgentRpc {
            peer: NodeId([7; 8]),
            self_id: NodeId([9; 8]),
            payload: bytes::Bytes::from(serde_json::to_vec(&frame).unwrap()),
        }
    }

    #[test]
    fn reassembler_rejects_bad_seq_conflicting_done_and_id_mismatch() {
        use base64::Engine;
        let mut r = RequestReassembler::default();
        assert!(r
            .accept(frag_payload("r1", u64::MAX, true, "AAAA"))
            .is_err());
        assert!(r
            .accept(frag_payload(
                "r2",
                crate::transport::MAX_REPLY_FRAGMENTS as u64,
                false,
                "AAAA"
            ))
            .is_err());

        // 先收到 seq=1 done=true（缺 seq=0 未齐），再收到 seq=3 超末片越界片 → 冲突并清理该组。
        assert!(r
            .accept(frag_payload("r3", 1, true, "AAAA"))
            .unwrap()
            .is_none());
        assert!(r.accept(frag_payload("r3", 3, false, "AAAA")).is_err());
        assert!(!r.entries.contains_key(&(NodeId([7; 8]), "r3".to_string())));

        // 外层分片 id 与内部 Request.id 不一致 → 拒绝。
        let inner = AgentRpcFrame::request("inner-id".to_string(), "tools/list", None);
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&inner).unwrap());
        assert!(r
            .accept(frag_payload("outer-id", 0, true, &encoded))
            .is_err());
    }

    #[test]
    fn reassembler_bounds_concurrent_entries_and_entry_bytes() {
        let mut r = RequestReassembler::default();
        for i in 0..RequestReassembler::MAX_ENTRIES {
            assert!(r
                .accept(frag_payload(&format!("req-{i}"), 0, false, "AAAA"))
                .unwrap()
                .is_none());
        }
        assert!(
            r.accept(frag_payload("one-too-many", 0, false, "AAAA"))
                .is_err(),
            "超过 MAX_ENTRIES 的新组必须拒绝"
        );
        let huge = "A".repeat(RequestReassembler::MAX_ENTRY_BYTES + 4);
        assert!(r.accept(frag_payload("huge", 0, false, &huge)).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn approval_wait_replays_once_on_approve_and_aborts_on_cancel() {
        use crate::authorization::{AuthAction, Effect};
        let caller = NodeId([1; 8]);
        let rule = crate::authorization::PolicyRule {
            id: "read-approve".into(),
            caller_agent: None,
            caller_device: Some(caller.to_string()),
            target: "win11__fs_read".into(),
            action: AuthAction::Read,
            effect: Effect::Allow,
            requires_approval: true,
            required_tags: vec![],
            priority: 0,
        };
        let (ep, d, rt) = authz_endpoint(vec![caller], admin_policy(vec![rule]));
        let file = d.path().join("ok.txt");
        std::fs::write(&file, "approved-content").unwrap();
        let ep = Arc::new(
            Arc::try_unwrap(ep)
                .unwrap_or_else(|_| unreachable!("测试独占端点"))
                .with_approval_runtime(rt.clone()),
        );
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (resp_tx, resp_rx) = tokio::sync::mpsc::unbounded_channel();
        let replies = Arc::new(std::sync::Mutex::new(Vec::<AgentRpcFrame>::new()));
        let sink = replies.clone();
        let reply_fn: Arc<dyn Fn(NodeId, AgentRpcFrame) + Send + Sync> =
            Arc::new(move |_, frame| sink.lock().unwrap().push(frame));
        let server = tokio::spawn(serve_split_with(ep.clone(), rx, resp_tx, reply_fn));

        // 1) 批准路径：挂起后批准 → 自动重放一次并回真实结果。
        let _ = tx.send(inbound(
            caller,
            serde_json::json!({
                "Request": { "id": "ap-ok", "method": "tools/call",
                    "params": { "name": "fs_read", "waitApprovalMs": 8_000,
                        "arguments": { "path": file.display().to_string() } } }
            }),
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        while rt.pending_count() == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(rt.pending_count(), 1);
        let first_id = rt.records(5)[0].request.id.clone();
        rt.decide(&first_id, true, "admin", crate::mcp::now_millis())
            .unwrap();
        let got_ok = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                {
                    let got = replies.lock().unwrap();
                    if let Some(f) = got.iter().find(
                        |f| matches!(f, AgentRpcFrame::Response(r) if r.id.as_str() == "ap-ok"),
                    ) {
                        break f.clone();
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("批准后应及时收到结果");
        assert!(
            matches!(got_ok, AgentRpcFrame::Response(ref r) if r.result.as_ref().unwrap()["ok"] == true),
            "{got_ok:?}"
        );

        // 2) 取消路径：审批等待中 tools/cancel 必须及时终止等待，且事后批准也不执行。
        //    第一段批准已被消费（pending_count 归零），这里以当前 pending 数为基准 +1。
        let base_pending = rt.pending_count();
        let _ = tx.send(inbound(
            caller,
            serde_json::json!({
                "Request": { "id": "ap-pending-2", "method": "tools/call",
                    "params": { "name": "fs_read", "waitApprovalMs": 30_000,
                        "arguments": { "path": file.display().to_string() } } }
            }),
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        while rt.pending_count() <= base_pending && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(rt.pending_count() > base_pending);
        let _ = tx.send(inbound(
            caller,
            serde_json::json!({
                "Request": { "id": "cancel-req", "method": "tools/cancel", "params": { "requestId": "ap-pending-2" } }
            }),
        ));
        let cancelled_reply = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                {
                    let got = replies.lock().unwrap();
                    if let Some(f) = got.iter().find(
                        |f| matches!(f, AgentRpcFrame::Error(e) if e.id.as_str() == "ap-pending-2"),
                    ) {
                        break f.clone();
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("tools/cancel 应在 3s 内中止审批挂起");
        assert!(matches!(cancelled_reply, AgentRpcFrame::Error(_)));

        // 审批队列里把该请求批准后，已取消的任务也绝不能再执行回包。
        for rec in rt.records(10) {
            if rec.state == crate::authorization::ApprovalState::Pending {
                let _ = rt.decide(&rec.request.id, true, "admin", crate::mcp::now_millis());
            }
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        {
            let got = replies.lock().unwrap();
            assert!(
                !got.iter().any(
                    |f| matches!(f, AgentRpcFrame::Response(r) if r.id.as_str() == "ap-pending-2")
                ),
                "已取消的审批请求不得执行或回成功帧: {got:?}"
            );
        }

        drop(tx);
        drop(resp_rx);
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }
}
