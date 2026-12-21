//! Phase 7：把 `mobihop-host`（Phase G1）的运行时接到插件 Host Function 上。
//!
//! 这一层是**唯一的**插件到 Host 本体的桥：插件永远拿不到 `SessionManager`、
//! `WebProxyManager`、`SessionTokenIssuer` 或 PTY 句柄，只能通过三个 JSON 域
//! （`host-sessions` / `host-terminal` / `host-webproxy`）发起受控请求。
//!
//! 安全边界（与 `插件 Host API 说明` §5.1 一致）：
//! 1. 权限在 [`crate::HostPolicy`] 里按 Manifest 授予结果逐次检查，本层不重复授权判断；
//! 2. **归属**在本层强制：插件只能看到 / 操作自己创建的会话与反代，别的插件即使猜到
//!    `sessionId` 也只会得到「不存在」，不会泄露对方是否存在；
//! 3. 审计由宿主在策略层记录，本层不回传后端错误细节给 guest。
//!
//! 线程模型：Wasm 宿主的 Host Function 是同步的，而 Host 本体的部分 API 是 `async`。
//! 调用方（`mobihop-node` 的插件事件线程）不在 tokio 运行时内，因此默认
//! `Handle::block_on`；若确实在运行时内调用，则用 `block_in_place` 包一层（要求多线程
//! 运行时，current-thread 运行时会 panic，属明确的调用方约束）。

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};

use base64::Engine as _;
use mobihop_host::{
    HostRuntime, InteractionMode, ProcessExit, ProcessSpec, SessionOutput, SessionSpec,
    SessionState, SessionView, StdinMode, Stream, WebProxySpec, WebProxyView,
};
use serde::Deserialize;
use tokio::sync::broadcast;

use crate::{
    HostAuditEvent, HostCapability, HostCapabilitySupport, HostHttpRequest, HostHttpResponse,
    HostServices,
};

/// 会话事件的出口：由 Core 接到插件事件总线上。
///
/// 桥接层负责把会话广播编码成 JSON 与判定订阅，Core 负责**按插件投递**
/// （`WasmPluginHost::dispatch_event_to` 的 `audience`）。只实现这两个方法，
/// 避免把整个事件总线塞进本 crate 的依赖。
pub trait SessionEventSink: Send + Sync {
    /// `topic` 为 `session.output` / `session.exit`，`payload` 已编码为 JSON。
    fn publish(&self, plugin_id: &str, topic: &str, payload: &str);
}

/// C-2：插件高危 Host 操作的审批裁决。
///
/// 由节点侧适配 `ApprovalRuntime`（与远端工具调用共用同一队列）；本 crate
/// 不依赖 `mobihop-agent`，只消费裁决结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostApprovalDecision {
    Allow,
    Deny(String),
    /// 已入队；调用方需带上审批 id 告知用户，批准后重试一次。
    Pending(String),
}

/// 插件操作审批闸门（节点的实现把 plugin_id 映射为统一 Principal）。
pub trait HostOperationApproval: Send + Sync {
    fn authorize(&self, plugin_id: &str, operation: &str) -> HostApprovalDecision;
}

enum EventSinkRef {
    Owned(Arc<dyn SessionEventSink>),
    Borrowed(Weak<dyn SessionEventSink>),
}

/// 单次 Host Function 结果里返回的最大会话 / 反代数（防御性截断）。
const MAX_LISTED: usize = 256;

/// 基于真实 [`HostRuntime`] 的插件 Host 后端。
pub struct MobiHopHostServices {
    runtime: Arc<HostRuntime>,
    handle: tokio::runtime::Handle,
    /// plugin_id → 该插件创建的会话 ID。归属是授权的一部分，不能只靠 ID 猜。
    owned_sessions: Mutex<BTreeMap<String, BTreeSet<String>>>,
    /// plugin_id → 该插件创建的反代 ID。
    owned_proxies: Mutex<BTreeMap<String, BTreeSet<String>>>,
    /// 会话事件出口；未接线时不做推送（插件仍可用 `host-terminal read` 拉取）。
    events: Mutex<Option<EventSinkRef>>,
    /// 已发过 `session.exit` 的会话，避免「自然退出」与「主动终止」重复上报。
    exited: Arc<Mutex<BTreeSet<String>>>,
    /// C-2：启动会话 / 开启反代的高危操作审批（未接入时保持历史行为）。
    approval: Option<Arc<dyn HostOperationApproval>>,
    /// C-1：Host 操作写入 Core 的统一审计。
    audit_sink: Option<Arc<dyn crate::HostAuditSink>>,
}

impl MobiHopHostServices {
    /// 用节点现有的 `HostRuntime` 与运行时句柄构造。
    pub fn new(runtime: Arc<HostRuntime>, handle: tokio::runtime::Handle) -> Self {
        Self {
            runtime,
            handle,
            owned_sessions: Mutex::new(BTreeMap::new()),
            owned_proxies: Mutex::new(BTreeMap::new()),
            events: Mutex::new(None),
            exited: Arc::new(Mutex::new(BTreeSet::new())),
            approval: None,
            audit_sink: None,
        }
    }

    /// 接入统一审计出口（与智能体调用写同一份带哈希链的 JSONL）。
    pub fn with_audit_sink(mut self, sink: Arc<dyn crate::HostAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// 记录一条 Host 操作审计；未接入时保持原有的 tracing 行为。
    fn record_audit(
        &self,
        plugin_id: &str,
        action: &str,
        outcome: &str,
        detail: &str,
        session_id: Option<&str>,
    ) {
        let event = HostAuditEvent {
            plugin_id: plugin_id.to_string(),
            action: action.to_string(),
            outcome: outcome.to_string(),
            detail: detail.to_string(),
            session_id: session_id.map(str::to_string),
            at_ms: mobihop_host::error::now_ms(),
        };
        if let Some(sink) = &self.audit_sink {
            sink.record(&event);
        } else {
            <Self as HostServices>::audit(self, &event);
        }
    }

    /// 接入审批闸门（C-2：与远端工具调用共用同一个审批队列）。
    pub fn with_approval(mut self, approval: Arc<dyn HostOperationApproval>) -> Self {
        self.approval = Some(approval);
        self
    }

    /// 高危操作前裁决；`Pending` 与 `Deny` 都返回错误，`Pending` 带上审批 id。
    fn authorize_operation(&self, plugin_id: &str, operation: &str) -> Result<(), String> {
        let Some(gate) = &self.approval else {
            return Ok(());
        };
        match gate.authorize(plugin_id, operation) {
            HostApprovalDecision::Allow => Ok(()),
            HostApprovalDecision::Deny(reason) => Err(format!("操作被审批策略拒绝: {reason}")),
            HostApprovalDecision::Pending(id) => Err(format!(
                "操作需要人工审批（approvalId={id}）；批准后重试一次"
            )),
        }
    }

    /// 接上会话事件出口（Core 的插件事件总线）。
    pub fn with_event_sink(self, sink: Arc<dyn SessionEventSink>) -> Self {
        self.set_event_sink(sink);
        self
    }

    /// 接管独立出口，保证它与桥同寿命。
    pub fn set_event_sink(&self, sink: Arc<dyn SessionEventSink>) {
        *self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(EventSinkRef::Owned(sink));
    }

    /// 回填拥有本桥的宿主时仅借用，防止宿主 → 服务 → 宿主的强引用环。
    pub fn set_weak_event_sink(&self, sink: Weak<dyn SessionEventSink>) {
        *self.events.lock().unwrap_or_else(|e| e.into_inner()) = Some(EventSinkRef::Borrowed(sink));
    }

    fn event_sink(&self) -> Option<Weak<dyn SessionEventSink>> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|sink| match sink {
                EventSinkRef::Owned(sink) => Arc::downgrade(sink),
                EventSinkRef::Borrowed(sink) => sink.clone(),
            })
    }

    /// 订阅一个刚创建的会话，把输出与退出推给归属插件。
    ///
    /// 拉取式 `host-terminal read` 仍然保留：广播缓冲有限，插件落后时会丢块
    /// （记日志，不伪造「没有输出」），重连后应用 `read` 重新对齐画面。
    fn spawn_session_pump(&self, plugin_id: &str, session_id: &str) {
        let Some(sink) = self.event_sink() else {
            return;
        };
        let Ok((_history, mut receiver)) = self.runtime.sessions().subscribe(session_id) else {
            return;
        };
        let runtime = Arc::downgrade(&self.runtime);
        let exited = self.exited.clone();
        let plugin_id = plugin_id.to_string();
        let session_id = session_id.to_string();
        self.handle.spawn(async move {
            loop {
                let event = receiver.recv().await;
                let Some(sink) = sink.upgrade() else { break };
                match event {
                    Ok(SessionOutput::Data(data)) => {
                        publish_output(sink.as_ref(), &plugin_id, &session_id, "stdout", &data);
                    }
                    Ok(SessionOutput::Stderr(data)) => {
                        publish_output(sink.as_ref(), &plugin_id, &session_id, "stderr", &data);
                    }
                    Ok(SessionOutput::Exit(exit)) => {
                        publish_exit(
                            sink.as_ref(),
                            &plugin_id,
                            &session_id,
                            &exited,
                            "exited",
                            exit,
                        );
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(dropped)) => {
                        // 广播缓冲落后：丢块是显式的，插件应以 `read` 重新同步。
                        tracing::warn!(
                            session = %session_id,
                            dropped,
                            "会话输出推送落后，插件需用 host-terminal read 重新同步"
                        );
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        let exit = runtime
                            .upgrade()
                            .and_then(|host| host.sessions().get(&session_id).ok())
                            .and_then(|view| view.exit);
                        publish_exit(
                            sink.as_ref(),
                            &plugin_id,
                            &session_id,
                            &exited,
                            "closed",
                            exit,
                        );
                        break;
                    }
                }
            }
        });
    }

    /// 从当前 tokio 运行时构造；不在运行时内时返回 `None`。
    pub fn from_current(runtime: Arc<HostRuntime>) -> Option<Self> {
        tokio::runtime::Handle::try_current()
            .ok()
            .map(|handle| Self::new(runtime, handle))
    }

    /// 插件创建的会话 ID 快照（诊断 / 测试）。
    pub fn sessions_of(&self, plugin_id: &str) -> Vec<String> {
        self.owned(&self.owned_sessions, plugin_id)
    }

    /// 插件创建的反代 ID 快照（诊断 / 测试）。
    pub fn proxies_of(&self, plugin_id: &str) -> Vec<String> {
        self.owned(&self.owned_proxies, plugin_id)
    }

    fn owned(
        &self,
        map: &Mutex<BTreeMap<String, BTreeSet<String>>>,
        plugin_id: &str,
    ) -> Vec<String> {
        map.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(plugin_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn claim(map: &Mutex<BTreeMap<String, BTreeSet<String>>>, plugin_id: &str, id: &str) {
        map.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(plugin_id.to_string())
            .or_default()
            .insert(id.to_string());
    }

    fn release(map: &Mutex<BTreeMap<String, BTreeSet<String>>>, plugin_id: &str, id: &str) {
        map.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_mut(plugin_id)
            .map(|set| set.remove(id));
    }

    fn owns_session(&self, plugin_id: &str, id: &str) -> bool {
        self.owned_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(plugin_id)
            .is_some_and(|set| set.contains(id))
    }

    fn owns_proxy(&self, plugin_id: &str, id: &str) -> bool {
        self.owned_proxies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(plugin_id)
            .is_some_and(|set| set.contains(id))
    }

    /// 同步等待一个 Host 本体的 `async` 调用。
    fn block_on<F: Future>(&self, future: F) -> F::Output {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.handle.block_on(future))
        } else {
            self.handle.block_on(future)
        }
    }

    /// 读取本插件拥有的会话；不属于本插件时按「不存在」处理。
    fn owned_session(&self, plugin_id: &str, id: &str) -> Result<SessionView, String> {
        if !self.owns_session(plugin_id, id) {
            return Err("session is not owned by this plugin".into());
        }
        self.runtime.sessions().get(id).map_err(|e| e.to_string())
    }

    fn sessions_json(&self, plugin_id: &str, views: Vec<SessionView>) -> Result<String, String> {
        let own = self.owned(&self.owned_sessions, plugin_id);
        let filtered: Vec<&SessionView> = views
            .iter()
            .filter(|view| own.iter().any(|id| id == &view.id))
            .take(MAX_LISTED)
            .collect();
        serde_json::to_string(&filtered).map_err(|e| e.to_string())
    }

    fn proxies_json(&self, plugin_id: &str, views: Vec<WebProxyView>) -> Result<String, String> {
        let own = self.owned(&self.owned_proxies, plugin_id);
        let filtered: Vec<&WebProxyView> = views
            .iter()
            .filter(|view| own.iter().any(|id| id == &view.id))
            .take(MAX_LISTED)
            .collect();
        serde_json::to_string(&filtered).map_err(|e| e.to_string())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateSessionArgs {
    provider: String,
    argv: Vec<String>,
    #[serde(default)]
    cwd: Option<std::path::PathBuf>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    install_dir: Option<std::path::PathBuf>,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
    /// `interactive`（PTY，默认）或 `headless`（管道）。
    #[serde(default)]
    interaction: Option<String>,
    /// stdin 模式：`piped`（默认，可写 stdin）、`null`（立即 EOF）、`inherit`。
    ///
    /// D-P1-02：Agent CLI（opencode 等）在 stdin 保持打开时会等待输入直到 EOF，
    /// 表现为静默挂起；`null` 让这类 CLI 立刻开始工作。
    #[serde(default)]
    stdin_mode: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionIdArgs {
    session_id: String,
}

/// C-9：读终端时可只取某一路流（缺省 = 合并回放，兼容旧插件）。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadArgs {
    session_id: String,
    #[serde(default)]
    stream: Option<String>,
}

/// R5：控制租约方法参数。`holder` 是客户端标识，`to` 仅 grant-control 需要。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeaseArgs {
    session_id: String,
    holder: String,
    #[serde(default)]
    to: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WriteArgs {
    session_id: String,
    /// base64 原始字节，与终端 WebSocket 的 `input` 帧同编码。
    data: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResizeArgs {
    session_id: String,
    cols: u16,
    rows: u16,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StartProxyArgs {
    target: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    owner_session_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProxyIdArgs {
    proxy_id: String,
}

fn parse<T: for<'de> Deserialize<'de> + Default>(args: &str) -> Result<T, String> {
    serde_json::from_str(args).map_err(|e| format!("invalid args: {e}"))
}

impl HostServices for MobiHopHostServices {
    fn log(&self, level: &str, message: &str) {
        match level {
            "error" => tracing::error!(target: "plugin", "{message}"),
            "warn" => tracing::warn!(target: "plugin", "{message}"),
            "debug" => tracing::debug!(target: "plugin", "{message}"),
            _ => tracing::info!(target: "plugin", "{message}"),
        }
    }

    fn register_udp_hook(&self, _plugin_id: &str, _port: u16) -> Result<(), String> {
        Err("UDP hook backend is not wired".into())
    }

    fn update_node_meta(&self, _plugin_id: &str, _key: &str, _value: &str) -> Result<(), String> {
        Err("node metadata backend is not wired".into())
    }

    /// 事件订阅在本桥接层是**宿主侧**行为：事件由 Core 的事件源投递到
    /// `WasmPluginHost::dispatch_event`，后端只需要确认订阅请求。
    ///
    /// 不能返回错误：宿主在 `auto_subscribe_events` 打开时会在**加载阶段**
    /// 自动订阅 Manifest 声明的主题，后端一报错，声明了 `events_subscribe`
    /// 的插件就会直接加载失败。
    fn subscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Ok(())
    }

    fn unsubscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Ok(())
    }

    /// 能力声明：本桥接层只实现了 Phase 7 的三个域。
    ///
    /// UDP 旁路监听与节点元数据后端在本构建中**未实现**，必须显式声明为
    /// `Unsupported`，让插件拿到 `HOST_STATUS_UNSUPPORTED` 而不是把失败
    /// 当成“暂时出错”重试，也不允许出现假成功。
    fn host_capability_support(&self, capability: HostCapability) -> HostCapabilitySupport {
        match capability {
            HostCapability::HostSessions
            | HostCapability::HostTerminal
            | HostCapability::HostWebproxy
            | HostCapability::HttpRequest => HostCapabilitySupport::Supported,
            HostCapability::RegisterUdpHook | HostCapability::UpdateNodeMeta => {
                HostCapabilitySupport::Unsupported
            }
            _ => HostCapabilitySupport::Delegated,
        }
    }

    fn audit(&self, event: &HostAuditEvent) {
        tracing::info!(
            target: "plugin-audit",
            plugin = %event.plugin_id,
            action = %event.action,
            outcome = %event.outcome,
            detail = %event.detail,
            at_ms = event.at_ms,
            "插件审计"
        );
    }

    fn host_sessions(
        &self,
        plugin_id: &str,
        method: &str,
        args_json: &str,
    ) -> Result<String, String> {
        match method {
            "create" => {
                if let Err(error) = self.authorize_operation(plugin_id, "host.session.create") {
                    self.record_audit(plugin_id, "host.session.create", "denied", &error, None);
                    return Err(error);
                }
                let args: CreateSessionArgs = parse(args_json)?;
                let interaction = match args.interaction.as_deref() {
                    None | Some("interactive") => InteractionMode::Interactive,
                    Some("headless") => InteractionMode::Headless,
                    Some(other) => return Err(format!("unknown interaction {other:?}")),
                };
                let stdin_mode = match args.stdin_mode.as_deref() {
                    None => StdinMode::default(),
                    Some(raw) => serde_json::from_value::<StdinMode>(serde_json::Value::String(
                        raw.to_string(),
                    ))
                    .map_err(|e| format!("invalid stdinMode: {e}"))?,
                };
                // D-P1-03：节点级 `agent_session_env`（服务账户没有用户 HOME 时
                // 注入 HOME/USERPROFILE 等）必须对插件创建的会话同样生效；
                // 插件显式传入的 env 优先。
                let mut env = self.runtime.config().session_env.clone();
                env.extend(args.env.clone());
                let spec = SessionSpec {
                    provider: args.provider.clone(),
                    install_dir: args.install_dir.clone(),
                    workspace: args.cwd.clone(),
                    interaction,
                    command: ProcessSpec {
                        argv: args.argv.clone(),
                        cwd: args.cwd.clone(),
                        env,
                        stdin_mode,
                    },
                    cols: args.cols,
                    rows: args.rows,
                    disconnect_policy: Default::default(),
                    max_runtime_ms: None,
                };
                let view = match self.runtime.sessions().create(&spec) {
                    Ok(view) => view,
                    Err(error) => {
                        self.record_audit(
                            plugin_id,
                            "host.session.create",
                            "error",
                            &error.to_string(),
                            None,
                        );
                        return Err(error.to_string());
                    }
                };
                self.record_audit(
                    plugin_id,
                    "host.session.create",
                    "done",
                    &format!("session={} provider={}", view.id, view.provider),
                    Some(&view.id),
                );
                Self::claim(&self.owned_sessions, plugin_id, &view.id);
                // 创建成功后立即订阅：之后的输出与退出只推给这个插件。
                self.spawn_session_pump(plugin_id, &view.id);
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            "list" => {
                let views = self.runtime.sessions().list();
                self.sessions_json(plugin_id, views)
            }
            "get" => {
                let args: SessionIdArgs = parse(args_json)?;
                let view = self.owned_session(plugin_id, &args.session_id)?;
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            "attach" => {
                let args: SessionIdArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                let view = self
                    .runtime
                    .sessions()
                    .attach(&args.session_id)
                    .map_err(|e| e.to_string())?;
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            "detach" => {
                let args: SessionIdArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                let view = self
                    .runtime
                    .sessions()
                    .detach(&args.session_id)
                    .map_err(|e| e.to_string())?;
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            "interrupt" => {
                let args: SessionIdArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                self.block_on(self.runtime.sessions().interrupt(&args.session_id))
                    .map_err(|e| e.to_string())?;
                serde_json::to_string(&serde_json::json!({ "interrupted": true }))
                    .map_err(|e| e.to_string())
            }
            // R5：控制租约。holder 由插件传入（客户端标识），归属仍按 plugin_id 校验；
            // 单写者 / 转移 / 过期规则由 mobihop-host::ControlLeases 统一裁决。
            "claim" | "observe" | "request-control" | "grant-control" => {
                let args: LeaseArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                if args.holder.trim().is_empty() {
                    return Err("holder must not be empty".into());
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                match method {
                    "claim" => {
                        let grant = self
                            .runtime
                            .leases()
                            .claim(&args.session_id, &args.holder, now)
                            .map_err(|e| e.to_string())?;
                        serde_json::to_string(&grant).map_err(|e| e.to_string())
                    }
                    "observe" => {
                        let grant = self
                            .runtime
                            .leases()
                            .observe(&args.session_id, &args.holder, now)
                            .map_err(|e| e.to_string())?;
                        serde_json::to_string(&grant).map_err(|e| e.to_string())
                    }
                    "request-control" => {
                        self.runtime
                            .leases()
                            .request_control(&args.session_id, &args.holder, now)
                            .map_err(|e| e.to_string())?;
                        serde_json::to_string(&serde_json::json!({ "requested": true }))
                            .map_err(|e| e.to_string())
                    }
                    // grant-control：只有当前 Controller（holder）能把控制权转给 to。
                    _ => {
                        let to = args
                            .to
                            .as_deref()
                            .filter(|t| !t.trim().is_empty())
                            .ok_or("grant-control requires 'to'")?;
                        let grant = self
                            .runtime
                            .leases()
                            .grant_control(&args.session_id, &args.holder, to, now)
                            .map_err(|e| e.to_string())?;
                        serde_json::to_string(&grant).map_err(|e| e.to_string())
                    }
                }
            }
            "terminate" => {
                let args: SessionIdArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                // 让退出广播与主动终止对同一个会话只保留一条事件。
                let sink = self.event_sink();
                let mut exits = self.exited.lock().unwrap_or_else(|e| e.into_inner());
                let view = self
                    .runtime
                    .sessions()
                    .terminate(&args.session_id)
                    .map_err(|e| e.to_string())?;
                let notify = sink.is_some() && exits.insert(args.session_id.clone());
                drop(exits);
                self.record_audit(
                    plugin_id,
                    "host.session.terminate",
                    "done",
                    &format!("session={}", args.session_id),
                    Some(&args.session_id),
                );
                self.runtime.forget_session(&args.session_id);
                if let Some(sink) = sink.filter(|_| notify) {
                    // 该同步 Host Function 可能正在 guest 回调中。不能在持有宿主锁的
                    // 同一线程重入 guest；这里只排队，发布时再短暂借用宿主。
                    let plugin_id = plugin_id.to_owned();
                    let payload = exit_payload(&args.session_id, "terminated", view.exit.as_ref());
                    self.handle.spawn_blocking(move || {
                        if let Some(sink) = sink.upgrade() {
                            sink.publish(&plugin_id, "session.exit", &payload);
                        }
                    });
                }
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            "remove" => {
                let args: SessionIdArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                let view = self
                    .runtime
                    .sessions()
                    .get(&args.session_id)
                    .map_err(|e| e.to_string())?;
                if view.state != SessionState::Exited && view.state != SessionState::Terminated {
                    return Err("session is still running".into());
                }
                self.runtime
                    .sessions()
                    .remove(&args.session_id)
                    .map_err(|e| e.to_string())?;
                self.runtime.forget_session(&args.session_id);
                Self::release(&self.owned_sessions, plugin_id, &args.session_id);
                serde_json::to_string(&serde_json::json!({ "removed": true }))
                    .map_err(|e| e.to_string())
            }
            other => Err(format!("unknown method {other:?}")),
        }
    }

    fn host_terminal(
        &self,
        plugin_id: &str,
        method: &str,
        args_json: &str,
    ) -> Result<String, String> {
        match method {
            "write" => {
                let args: WriteArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                let data = base64::engine::general_purpose::STANDARD
                    .decode(args.data.as_bytes())
                    .map_err(|e| format!("invalid base64: {e}"))?;
                self.block_on(self.runtime.sessions().write_input(&args.session_id, &data))
                    .map_err(|e| e.to_string())?;
                self.record_audit(
                    plugin_id,
                    "host.terminal.write",
                    "done",
                    &format!("session={} bytes={}", args.session_id, data.len()),
                    Some(&args.session_id),
                );
                serde_json::to_string(&serde_json::json!({ "written": data.len() }))
                    .map_err(|e| e.to_string())
            }
            "resize" => {
                let args: ResizeArgs = parse(args_json)?;
                self.owned_session(plugin_id, &args.session_id)?;
                self.runtime
                    .sessions()
                    .resize(&args.session_id, args.cols, args.rows)
                    .map_err(|e| e.to_string())?;
                serde_json::to_string(&serde_json::json!({
                    "cols": args.cols,
                    "rows": args.rows,
                }))
                .map_err(|e| e.to_string())
            }
            "read" => {
                let args: ReadArgs = parse(args_json)?;
                let view = self.owned_session(plugin_id, &args.session_id)?;
                // C-9：stdout / stderr 分开回放；`stream` 缺省仍返回合并流，兼容旧插件。
                let stdout = self
                    .runtime
                    .sessions()
                    .history_for(&args.session_id, Stream::Stdout)
                    .map_err(|e| e.to_string())?;
                let stderr = self
                    .runtime
                    .sessions()
                    .history_for(&args.session_id, Stream::Stderr)
                    .map_err(|e| e.to_string())?;
                let history = match args.stream.as_deref() {
                    None | Some("merged") => {
                        self.runtime
                            .sessions()
                            .subscribe(&args.session_id)
                            .map_err(|e| e.to_string())?
                            .0
                    }
                    Some("stdout") => stdout.clone(),
                    Some("stderr") => stderr.clone(),
                    Some(other) => {
                        return Err(format!(
                            "unknown stream {other:?}（仅 stdout / stderr / merged）"
                        ))
                    }
                };
                serde_json::to_string(&serde_json::json!({
                    "data": base64::engine::general_purpose::STANDARD.encode(&history),
                    "bytes": history.len(),
                    "stdout": base64::engine::general_purpose::STANDARD.encode(&stdout),
                    "stderr": base64::engine::general_purpose::STANDARD.encode(&stderr),
                    "state": view.state,
                }))
                .map_err(|e| e.to_string())
            }
            other => Err(format!("unknown method {other:?}")),
        }
    }

    fn host_webproxy(
        &self,
        plugin_id: &str,
        method: &str,
        args_json: &str,
    ) -> Result<String, String> {
        match method {
            "start" => {
                if let Err(error) = self.authorize_operation(plugin_id, "host.webproxy.start") {
                    self.record_audit(plugin_id, "host.webproxy.start", "denied", &error, None);
                    return Err(error);
                }
                let args: StartProxyArgs = parse(args_json)?;
                if let Some(id) = args.owner_session_id.as_deref() {
                    self.owned_session(plugin_id, id)?;
                }
                let view = self
                    .block_on(self.runtime.webproxies().start_with_owner(
                        &WebProxySpec {
                            target: args.target,
                            label: args.label,
                        },
                        args.owner_session_id.as_deref(),
                    ))
                    .map_err(|e| e.to_string())?;
                Self::claim(&self.owned_proxies, plugin_id, &view.id);
                self.record_audit(
                    plugin_id,
                    "host.webproxy.start",
                    "done",
                    &format!("proxy={}", view.id),
                    Some(&view.id),
                );
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            "list" => {
                let views = self.runtime.webproxies().list();
                self.proxies_json(plugin_id, views)
            }
            "get" => {
                let args: ProxyIdArgs = parse(args_json)?;
                if !self.owns_proxy(plugin_id, &args.proxy_id) {
                    return Err("proxy is not owned by this plugin".into());
                }
                let view = self
                    .runtime
                    .webproxies()
                    .get(&args.proxy_id)
                    .map_err(|e| e.to_string())?;
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            "stop" => {
                let args: ProxyIdArgs = parse(args_json)?;
                if !self.owns_proxy(plugin_id, &args.proxy_id) {
                    return Err("proxy is not owned by this plugin".into());
                }
                let view = self
                    .block_on(self.runtime.webproxies().stop(&args.proxy_id))
                    .map_err(|e| e.to_string())?;
                Self::release(&self.owned_proxies, plugin_id, &args.proxy_id);
                serde_json::to_string(&view).map_err(|e| e.to_string())
            }
            other => Err(format!("unknown method {other:?}")),
        }
    }

    /// P2-1 ①: execute the already-validated loopback HTTP request.
    fn http_request(
        &self,
        _plugin_id: &str,
        request: &HostHttpRequest,
    ) -> Result<HostHttpResponse, String> {
        crate::http_loopback::send(request)
    }
}

/// 发出一次会话退出事件（同一会话只发一次，见 `MobiHopHostServices::exited`）。
fn publish_exit(
    sink: &dyn SessionEventSink,
    plugin_id: &str,
    session_id: &str,
    exited: &Mutex<BTreeSet<String>>,
    state: &str,
    exit: Option<ProcessExit>,
) {
    let first = exited
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(session_id.to_string());
    if !first {
        return;
    }
    sink.publish(
        plugin_id,
        "session.exit",
        &exit_payload(session_id, state, exit.as_ref()),
    );
}

fn publish_output(
    sink: &dyn SessionEventSink,
    plugin_id: &str,
    session_id: &str,
    stream: &str,
    data: &[u8],
) {
    let payload = serde_json::json!({
        "sessionId": session_id,
        "stream": stream,
        "data": base64::engine::general_purpose::STANDARD.encode(data),
        "bytes": data.len(),
    });
    sink.publish(plugin_id, "session.output", &payload.to_string());
}

fn exit_payload(session_id: &str, state: &str, exit: Option<&ProcessExit>) -> String {
    serde_json::json!({
        "sessionId": session_id,
        "state": state,
        "exitCode": exit.and_then(|e| e.code),
        "signal": exit.and_then(|e| e.signal.as_deref()),
        "abnormal": exit.is_some_and(|e| e.abnormal),
    })
    .to_string()
}
