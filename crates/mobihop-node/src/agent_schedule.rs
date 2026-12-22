//! 迭代 4：智能体协同调度（设备目录 / 策略 / 任务队列 / 熔断）。
//!
//! 只调用**已注册工具**（远端由被调方 `RemoteAgentEndpoint` 再过一次沙箱与授权），
//! 不做任意远程 shell。任务有明确终态：`done` / `failed` / `denied` / `timeout` /
//! `cancelled` / `offline`，绝不“点了没反应”。
//!
//! 设计要点：
//! - [`RemoteCall`] 抽象把“真实数据面调用 + 拓扑快照”与调度状态机解耦，
//!   让超时 / 取消 / 拒绝 / 离线可以用**确定性假实现**单测，不依赖真机；
//! - 策略持久化到 `<data_dir>/agent-schedule.json`（原子写），用量写 `agent-usage.json`。
//!   `agent-policy.json` 属于授权策略（`AuthorizationPolicy`），调度器绝不写它；
//!   旧版本误写进去的调度策略由 [`migrate_legacy_schedule_policy`] 在启动时迁走；
//! - 并发 / 超时 / 重试 / 限速 / 每日预算 / 审批都在本模块内强制执行，界面只读结果。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use mhop_rpc::agent::{
    summarize_result, summarize_task_args, validate_policy, AgentControl, AgentControlError,
    AgentDevice, AgentFuseResult, AgentInventory, AgentPolicy, AgentTask, AgentTaskAction,
    AgentTaskList, AgentTaskRequest, AgentTaskState, AgentToolInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::task::AbortHandle;

use crate::config::Config;

static TASK_SEQ: AtomicU64 = AtomicU64::new(1);

/// B3：失败标记的有效期。
///
/// 旧实现只插不清 —— 一次「远端拒绝」会把设备**永久**标成不可调用，即使对端随后
/// 已经授权也必须重启节点才能恢复。现在成功即清除，且过期标记不再参与判定。
const LAST_FAILURE_TTL_MS: u64 = 10 * 60 * 1000;

/// 最近一次失败的标记（带时间戳）。
#[derive(Clone, Debug)]
struct FailureMark {
    reason: String,
    at_ms: u64,
}

/// 调度策略文件名（与授权策略 `agent-policy.json` 分开存放）。
pub const SCHEDULE_POLICY_FILE: &str = "agent-schedule.json";
/// D-4：任务历史文件名（JSONL，一行一条任务快照）。
pub const TASKS_FILE: &str = "agent-tasks.jsonl";
/// B-4：调度器发起调用时声明的 Agent 标识（被调方授权策略的 `caller_agent` 维度）。
pub const SCHEDULER_AGENT_ID: &str = "agent-scheduler";

/// D-3：任务在远端的 request_id（由任务 id 派生，取消 / 熔断时据此发 `tools/cancel`）。
pub fn remote_request_id(task_id: &str) -> String {
    format!("mh-task-{task_id}")
}
/// 授权策略文件名（`mobihop_agent::authorization::AuthorizationPolicy`）。
const AUTHZ_POLICY_FILE: &str = "agent-policy.json";
/// 迁移时旧文件的备份名（保留原文，便于用户核对）。
const LEGACY_BACKUP_FILE: &str = "agent-policy.schedule-backup.json";

/// 旧版本迁移结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyMigration {
    /// 无需迁移：文件不存在、是合法授权策略，或无法识别（保持失败关闭）。
    NotNeeded,
    /// `agent-policy.json` 实为调度策略：已迁到 `agent-schedule.json` 并备份原文件。
    Migrated,
}

/// 修复旧版本把调度策略写进 `agent-policy.json` 的问题。
///
/// 两个结构的必填字段互不相交，可以无歧义判断：能按 `AuthorizationPolicy` 解析的
/// 保持不动；只能按 [`AgentPolicy`] 解析的迁走（目标文件已存在时以目标为准）；
/// 两者都不能解析的视为损坏的授权策略，不动它，节点照旧按默认拒绝运行。
pub fn migrate_legacy_schedule_policy(data_dir: &Path) -> std::io::Result<LegacyMigration> {
    let legacy = data_dir.join(AUTHZ_POLICY_FILE);
    let text = match std::fs::read_to_string(&legacy) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LegacyMigration::NotNeeded)
        }
        Err(e) => return Err(e),
    };
    if serde_json::from_str::<mobihop_agent::authorization::AuthorizationPolicy>(&text).is_ok() {
        return Ok(LegacyMigration::NotNeeded);
    }
    let Ok(policy) = serde_json::from_str::<AgentPolicy>(&text) else {
        return Ok(LegacyMigration::NotNeeded);
    };
    let schedule = data_dir.join(SCHEDULE_POLICY_FILE);
    if !schedule.exists() {
        persist_json(&schedule, &policy)?;
    }
    std::fs::rename(&legacy, data_dir.join(LEGACY_BACKUP_FILE))?;
    Ok(LegacyMigration::Migrated)
}

/// 单台设备的一次拓扑快照（与 RPC 展示解耦，便于测试）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSnapshot {
    pub node_id: String,
    pub alias: Option<String>,
    pub virtual_ipv4: Option<String>,
    pub path_tier: Option<String>,
    pub rtt_ms: Option<u32>,
    pub online: bool,
    /// `(工具名, 描述, 权限)`。
    pub tools: Vec<(String, String, String)>,
}

/// 远端调用的结局。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallOutcome {
    /// 成功，结果体（含 `output` 等）。
    Ok(Value),
    /// 远端拒绝（未授权 / 工具未暴露）。
    Denied(String),
    /// 目标不可达 / 不在线。
    Offline(String),
    /// 其它失败。
    Failed(String),
}

/// 真实数据面调用 + 拓扑快照。
#[async_trait]
pub trait RemoteCall: Send + Sync {
    /// 当前已知设备快照（含是否在线）。
    async fn devices(&self) -> Vec<DeviceSnapshot>;
    /// 发起一次远程工具调用（**不含**超时/重试策略，由调度器包住）。
    async fn call(&self, target_node_id: &str, tool: &str, args: &Value) -> CallOutcome;

    /// B-4 / B-10：带**调用方 Agent 标识**与**显式超时**的调用。
    ///
    /// 默认实现忽略两个参数（确定性假实现无需改动）；真实数据面实现必须把它们
    /// 透传给传输层 —— 否则调度策略 5s 的任务会被传输层固定的 30s 截断，
    /// 且被调方策略里按 `caller_agent` 写的规则永远不匹配。
    async fn call_with_context(
        &self,
        target_node_id: &str,
        tool: &str,
        args: &Value,
        _agent_id: Option<&str>,
        _timeout: Option<Duration>,
        _request_id: Option<&str>,
    ) -> CallOutcome {
        self.call(target_node_id, tool, args).await
    }

    /// D-3（决策 D5）：取消远端一次进行中的调用（默认不支持，返回 `false`）。
    async fn cancel(&self, _target_node_id: &str, _request_id: &str) -> bool {
        false
    }

    /// E-1：读取目标节点的会话目录（默认空列表）。
    async fn remote_sessions(
        &self,
        _target_node_id: &str,
    ) -> Vec<mobihop_agent::remote::RemoteSessionSummary> {
        Vec::new()
    }

    /// E-2：向目标节点申请会话令牌（默认不支持）。
    async fn request_remote_token(
        &self,
        _target_node_id: &str,
        _session_id: &str,
        _permissions: &[String],
    ) -> Result<mobihop_agent::remote::IssuedRemoteToken, String> {
        Err("本节点未接入跨设备令牌签发".into())
    }

    /// F-4：取目标节点上同一 callId 的审计步骤（默认不支持）。
    async fn remote_call_audit(
        &self,
        _target_node_id: &str,
        _call_id: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        Err("本节点未接入跨设备审计查询".into())
    }
}

/// 单对端路径层级推导（与 `mhop_rpc::server::collect_peers` **同口径**）。
///
/// D-P2-06：只看「转发下一跳」会把边缘房间 / 盲中继单腿误报成 `direct`；
/// 必须同时看**这条链路本身是不是中继腿**（`relayed`）。
pub(crate) fn derive_path_tier(
    next: Option<mobihop_proto::NodeId>,
    target: mobihop_proto::NodeId,
    online: bool,
    relayed: bool,
    next_hop_is_relay: bool,
) -> &'static str {
    if !online {
        return "unknown";
    }
    match next {
        Some(n) if n == target && !relayed => "direct",
        Some(_) if relayed => "relay",
        Some(_) if next_hop_is_relay => "relay",
        Some(_) => "peer-relay",
        None => "unknown",
    }
}

/// 基于真实数据面传输的远端调用。
pub struct DataPlaneRemoteCall {
    transport: mobihop_agent::transport::DataPlaneTransport,
    view: Arc<dyn mhop_rpc::server::NodeView>,
    /// P0-10：按需签发证书的提供器（每次调用现签，不再使用启动时签发的 10 分钟静态证书）。
    agent_cert_provider: Option<mobihop_agent::mcp::AgentCertProvider>,
}

impl DataPlaneRemoteCall {
    pub fn new(
        transport: mobihop_agent::transport::DataPlaneTransport,
        view: Arc<dyn mhop_rpc::server::NodeView>,
    ) -> Self {
        Self {
            transport,
            view,
            agent_cert_provider: None,
        }
    }

    /// P0-10：设置按需签发器（每次调用实时签发新的短期证书，节点长跑不再过期）。
    pub fn with_agent_cert_provider(
        mut self,
        provider: mobihop_agent::mcp::AgentCertProvider,
    ) -> Self {
        self.agent_cert_provider = Some(provider);
        self
    }
}

#[async_trait]
impl RemoteCall for DataPlaneRemoteCall {
    async fn devices(&self) -> Vec<DeviceSnapshot> {
        let descriptors = self.view.descriptors().await;
        let self_id = self.view.node_id();
        let mut out = Vec::new();
        for desc in descriptors {
            if desc.node_id == self_id {
                continue;
            }
            // 覆盖感知的下一跳：与数据面 `route_decision` 同源（Path Manager 覆盖优先）。
            let next = self.view.next_hop_effective(desc.node_id).await;
            let online = next.is_some() && self.view.is_peer_online(desc.node_id).await;
            // B2：与 `/peers` 同源 —— 单腿中继链路不得报 `direct`。
            let relayed = self.view.is_relayed_link(desc.node_id).await;
            let next_hop_is_relay = next.is_some_and(|n| self.view.is_relay_node(n));
            let path_tier = Some(
                derive_path_tier(next, desc.node_id, online, relayed, next_hop_is_relay)
                    .to_string(),
            );
            let tools = desc
                .agent_capabilities
                .as_ref()
                .map(|cap| {
                    cap.exposed_tools
                        .iter()
                        .map(|tool| {
                            (
                                tool.name.clone(),
                                tool.description.clone(),
                                tool.permission.as_str().to_string(),
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            out.push(DeviceSnapshot {
                node_id: desc.node_id.to_string(),
                alias: desc.alias.clone(),
                virtual_ipv4: desc.virtual_ipv4.map(|ip| ip.to_string()),
                path_tier,
                // 只信本机实测（与 /peers 同源），不取对端声明值。
                rtt_ms: self.view.measured_rtt(desc.node_id).await,
                // 在线 = 有下一跳**且链路仍在**（描述符租约比链路长）。
                online,
                tools,
            });
        }
        out
    }

    async fn call(&self, target_node_id: &str, tool: &str, args: &Value) -> CallOutcome {
        self.call_with_context(target_node_id, tool, args, None, None, None)
            .await
    }

    async fn call_with_context(
        &self,
        target_node_id: &str,
        tool: &str,
        args: &Value,
        agent_id: Option<&str>,
        timeout: Option<Duration>,
        request_id: Option<&str>,
    ) -> CallOutcome {
        // P0-10：每次调用现签证书（短 TTL 足够覆盖单次 RPC，不会随节点运行时长过期）。
        let agent_cert = self
            .agent_cert_provider
            .as_ref()
            .and_then(|provider| provider(SCHEDULER_AGENT_ID));
        match self
            .transport
            .call_remote_with_agent_async(
                target_node_id,
                "",
                tool,
                args,
                mobihop_agent::mcp::CallContext {
                    agent_id,
                    timeout,
                    request_id,
                    agent_cert: agent_cert.as_ref(),
                },
            )
            .await
        {
            Ok(response) => match (response.result, response.error) {
                (_, Some(error)) => classify_error(&error.message),
                (Some(result), None) => {
                    // 远端工具执行失败时 RPC 仍成功返回，结果体里是 `ok:false` +
                    // `error`。不能把它当 Done 掩盖掉（真机验收发现）。
                    let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(true);
                    if ok {
                        CallOutcome::Ok(result)
                    } else {
                        let message = result
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("远端工具执行失败（未返回原因）");
                        classify_error(message)
                    }
                }
                (None, None) => CallOutcome::Failed("远端返回空响应".into()),
            },
            Err(e) => classify_error(&e),
        }
    }

    /// D-3：把取消传播到远端（`tools/cancel`），远端终止正在执行的子进程树。
    async fn cancel(&self, target_node_id: &str, request_id: &str) -> bool {
        self.transport
            .cancel_remote_async(target_node_id, "", request_id)
            .await
            .unwrap_or(false)
    }

    /// E-1：跨设备会话发现。
    async fn remote_sessions(
        &self,
        target_node_id: &str,
    ) -> Vec<mobihop_agent::remote::RemoteSessionSummary> {
        self.transport
            .list_remote_sessions_async(target_node_id, "")
            .await
            .unwrap_or_default()
    }

    /// E-2：跨设备令牌签发（目标节点可要求审批）。
    async fn request_remote_token(
        &self,
        target_node_id: &str,
        session_id: &str,
        permissions: &[String],
    ) -> Result<mobihop_agent::remote::IssuedRemoteToken, String> {
        self.transport
            .request_remote_token_async(
                target_node_id,
                "",
                session_id,
                permissions,
                Some(SCHEDULER_AGENT_ID),
            )
            .await
    }

    /// F-4：跨设备取同一 callId 的审计步骤（只读、精简字段）。
    async fn remote_call_audit(
        &self,
        target_node_id: &str,
        call_id: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        self.transport
            .fetch_remote_call_audit_async(target_node_id, "", call_id)
            .await
    }
}

/// 把远端错误文本归类为「拒绝 / 离线 / 失败」。
fn classify_error(message: &str) -> CallOutcome {
    if message.contains("未获授权") || message.contains("不在授权来源列表") {
        return CallOutcome::Denied(format!("远端拒绝：{message}"));
    }
    if message.contains("未暴露") {
        return CallOutcome::Denied(format!("远端未暴露该工具：{message}"));
    }
    if message.contains("不在白名单")
        || message.contains("白名单内")
        || message.contains("高危黑名单")
        || message.contains("授权目录")
    {
        return CallOutcome::Denied(format!("远端沙箱拒绝：{message}"));
    }
    if message.contains("不在线")
        || message.contains("不可达")
        || message.contains("没有到目标的路径")
    {
        return CallOutcome::Offline(format!("目标不可达：{message}"));
    }
    CallOutcome::Failed(message.to_string())
}

/// 每日用量（按 UTC 日期）。
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct UsageFile {
    date: String,
    used: u32,
}

/// 内存任务记录 + 生命周期。
struct TaskStore {
    tasks: HashMap<String, AgentTask>,
    order: Vec<String>,
    /// D-4：任务历史 JSONL（与审计同模式；`None` = 不持久化，如单测）。
    path: Option<PathBuf>,
    /// 自上次压缩以来追加的行数。
    appended: usize,
}

impl TaskStore {
    /// D-4：带持久化路径的存储。
    fn with_path(path: PathBuf) -> Self {
        Self {
            tasks: HashMap::new(),
            order: Vec::new(),
            path: Some(path),
            appended: 0,
        }
    }

    /// D-4：追加一条任务快照（JSONL，一行一条）。
    fn append(&mut self, task: &AgentTask) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let Ok(line) = serde_json::to_string(task) else {
            return;
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(mut file) => {
                use std::io::Write;
                if writeln!(file, "{line}").is_ok() {
                    self.appended += 1;
                }
            }
            Err(e) => tracing::warn!(error = %e, "任务历史写入失败（不影响调度）"),
        }
    }

    /// D-4：把磁盘上的历史读回内存 —— **只恢复终态记录**（重启时仍在跑的任务
    /// 已经随进程消失，恢复成 running 是伪造）。
    fn restore(&mut self, retention: usize) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let mut restored: Vec<AgentTask> = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(task) = serde_json::from_str::<AgentTask>(line) {
                if task.state.is_terminal() {
                    restored.push(task);
                }
            }
        }
        // 同一 id 多次出现（状态推进）时以最后一条为准。
        let mut latest: HashMap<String, AgentTask> = HashMap::new();
        for task in restored {
            latest.insert(task.id.clone(), task);
        }
        let mut list: Vec<AgentTask> = latest.into_values().collect();
        list.sort_by_key(|task| task.created_at_ms);
        let keep = retention.clamp(20, 1000);
        if list.len() > keep {
            let excess = list.len() - keep;
            list.drain(0..excess);
        }
        for task in list {
            self.insert(task);
        }
    }

    /// D-4：文件过大时按当前内存态重写（保留上限内）。
    fn compact(&mut self, retention: usize) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let keep = retention.clamp(20, 1000);
        let mut lines: Vec<String> = self
            .order
            .iter()
            .filter_map(|id| self.tasks.get(id))
            .filter_map(|task| serde_json::to_string(task).ok())
            .collect();
        // 只保留最近 keep 条。
        if lines.len() > keep {
            let excess = lines.len() - keep;
            lines.drain(0..excess);
        }
        let mut body = lines.join("\n");
        body.push('\n');
        // 走共享原子写（唯一临时名 + sync + 目录 fsync / Windows 原子替换）；
        // 只有真正写入成功才清零追加计数，避免 rename 失败后长期跳过压缩。
        if crate::config_store::atomic_write(&path, body.as_bytes()).is_ok() {
            self.appended = 0;
        }
    }

    fn insert(&mut self, task: AgentTask) {
        if !self.tasks.contains_key(&task.id) {
            self.order.push(task.id.clone());
        }
        self.tasks.insert(task.id.clone(), task);
    }

    fn list(&self, limit: usize, retention: usize) -> Vec<AgentTask> {
        let mut out = Vec::new();
        for id in self.order.iter().rev() {
            if let Some(task) = self.tasks.get(id) {
                out.push(task.clone());
                if out.len() >= limit.max(1).min(retention) {
                    break;
                }
            }
        }
        out
    }

    fn prune(&mut self, retention: usize) {
        let retention = retention.clamp(20, 1000);
        while self.order.len() > retention {
            let oldest = self.order.remove(0);
            self.tasks.remove(&oldest);
        }
        // D-4：追加行数超过保留上限两倍时压缩一次，避免文件无界增长。
        if self.appended > retention * 2 {
            self.compact(retention);
        }
    }
}

/// 并发槽位 RAII 守卫：任务 future 被 `AbortHandle::abort()` 丢弃时也会释放槽位。
///
/// 旧实现只在 `run_task` 正常执行到末尾时调用 `release_slot()`；取消 / 熔断
/// abort 正在执行的任务会跳过释放，永久占用一个并发槽位。
struct SlotGuard(Arc<NodeAgentControl>);

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.release_slot();
    }
}

/// 节点侧智能体调度器。
pub struct NodeAgentControl {
    self_alias: String,
    self_node_id: String,
    caller: Arc<dyn RemoteCall>,
    policy: Mutex<AgentPolicy>,
    policy_path: PathBuf,
    usage_path: PathBuf,
    usage: Mutex<UsageFile>,
    tasks: Mutex<TaskStore>,
    aborts: Mutex<HashMap<String, AbortHandle>>,
    running: Mutex<usize>,
    rate_window: Mutex<Vec<u64>>,
    audit: Arc<mobihop_agent::audit::AuditLog>,
    last_failure: Mutex<HashMap<String, FailureMark>>,
    /// D-2：并发槽位释放通知（取代原来的 25ms 轮询）。
    slot_notify: Arc<tokio::sync::Notify>,
    /// 任务参数原文（只用于执行，不进入对外任务记录）。
    pending_args: Mutex<HashMap<String, Value>>,
    /// 弱自引用：create_task(&self) 需要 spawn 后台执行。
    self_ref: std::sync::OnceLock<std::sync::Weak<Self>>,
    /// Phase 3：与 MCP 桥接共用的统一出站保护器。
    outbound: Arc<mobihop_agent::outbound_guard::OutboundGuard>,
}

impl NodeAgentControl {
    /// 创建调度器（加载已持久化策略，缺失时用默认值）。
    pub fn new(
        config: &Config,
        self_alias: impl Into<String>,
        self_node_id: impl Into<String>,
        caller: Arc<dyn RemoteCall>,
        audit: Arc<mobihop_agent::audit::AuditLog>,
    ) -> Arc<Self> {
        Self::new_with_outbound_guard(
            config,
            self_alias,
            self_node_id,
            caller,
            audit,
            mobihop_agent::outbound_guard::OutboundGuard::new(),
        )
    }

    /// Phase 3：注入与 MCP 桥接共享的统一出站保护器。
    pub fn new_with_outbound_guard(
        config: &Config,
        self_alias: impl Into<String>,
        self_node_id: impl Into<String>,
        caller: Arc<dyn RemoteCall>,
        audit: Arc<mobihop_agent::audit::AuditLog>,
        outbound: Arc<mobihop_agent::outbound_guard::OutboundGuard>,
    ) -> Arc<Self> {
        let data_dir = config.data_dir.clone();
        if let Err(e) = migrate_legacy_schedule_policy(&data_dir) {
            tracing::warn!(error = %e, "迁移旧版调度策略文件失败");
        }
        let policy_path = data_dir.join(SCHEDULE_POLICY_FILE);
        let usage_path = data_dir.join("agent-usage.json");
        let policy = load_policy(&policy_path).unwrap_or_default();
        let usage = load_usage(&usage_path);
        // D-4：任务历史持久化（JSONL，与审计同模式；重启后恢复终态记录）。
        let mut tasks = TaskStore::with_path(data_dir.join(TASKS_FILE));
        tasks.restore(policy.retention);
        Arc::new_cyclic(|weak| Self {
            self_alias: self_alias.into(),
            self_node_id: self_node_id.into(),
            caller,
            policy: Mutex::new(policy),
            policy_path,
            usage_path,
            usage: Mutex::new(usage),
            tasks: Mutex::new(tasks),
            aborts: Mutex::new(HashMap::new()),
            running: Mutex::new(0),
            rate_window: Mutex::new(Vec::new()),
            audit,
            last_failure: Mutex::new(HashMap::new()),
            slot_notify: Arc::new(tokio::sync::Notify::new()),
            pending_args: Mutex::new(HashMap::new()),
            self_ref: {
                let cell = std::sync::OnceLock::new();
                let _ = cell.set(weak.clone());
                cell
            },
            outbound,
        })
    }

    fn policy_snapshot(&self) -> AgentPolicy {
        self.policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn bump_usage(&self) -> Result<u32, AgentControlError> {
        let today = utc_date();
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        if usage.date != today {
            usage.date = today;
            usage.used = 0;
        }
        let previous = usage.clone();
        usage.used = usage.used.saturating_add(1);
        // 持锁落盘：写失败时回滚内存计数，避免「任务没创建却消耗了一次每日预算」；
        // 同时防止并发 create_task 的计数回滚互相覆盖。
        if let Err(e) = persist_json(&self.usage_path, &*usage) {
            *usage = previous;
            return Err(AgentControlError::Internal(format!("写入用量失败: {e}")));
        }
        Ok(usage.used)
    }

    fn used_today(&self) -> u32 {
        let today = utc_date();
        let usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        if usage.date == today {
            usage.used
        } else {
            0
        }
    }

    /// 滑动窗口限速检查（60 秒）。
    fn check_rate(&self, limit: u32) -> bool {
        let now = now_ms();
        let mut window = self.rate_window.lock().unwrap_or_else(|e| e.into_inner());
        window.retain(|at| now.saturating_sub(*at) < 60_000);
        if window.len() as u32 >= limit {
            return false;
        }
        window.push(now);
        true
    }

    /// 找一个目标设备。
    async fn resolve_device(&self, target: &str) -> Option<DeviceSnapshot> {
        let devices = self.caller.devices().await;
        devices.into_iter().find(|device| {
            device.node_id == target || device.alias.as_deref().is_some_and(|alias| alias == target)
        })
    }

    /// Phase 3：移除调用方独立审批队列 —— 审批/租约统一由被调方裁决与挂起，
    /// 调用方只排队执行，不再停在 `AwaitingApproval` 等第二套审批。
    fn requires_approval(_policy: &AgentPolicy, _permission: &str) -> bool {
        false
    }

    fn tools_allowed(policy: &AgentPolicy, tool: &str) -> Result<(), String> {
        if policy.denied_tools.iter().any(|t| t == tool) {
            return Err(format!("工具 {tool} 在禁止列表中"));
        }
        if !policy.allowed_tools.is_empty() && !policy.allowed_tools.iter().any(|t| t == tool) {
            return Err(format!("工具 {tool} 不在允许列表中"));
        }
        Ok(())
    }

    fn record_audit(&self, task: &AgentTask) {
        let outcome = match task.state {
            AgentTaskState::Done => "done",
            AgentTaskState::Denied | AgentTaskState::Cancelled => "denied",
            _ => "error",
        };
        self.audit.record(mobihop_agent::audit::AuditEntry {
            at_ms: now_ms(),
            caller_node_id: self.self_node_id.clone(),
            // B1：调用方是**本机调度器**，不是被调设备。旧实现写的是 target_alias，
            // 会让审计「调用方」列显示被调设备，导出语义错误。
            caller_alias: self.self_alias.clone(),
            tool_name: task.tool.clone(),
            args_summary: task.args_summary.clone(),
            outcome: outcome.into(),
            reason: task.error.clone(),
            call_id: Some(task.id.clone()),
            principal: Some(mobihop_agent::identity::Principal::local_token(
                "agent-scheduler",
            )),
            ..Default::default()
        });
    }

    fn set_state(
        &self,
        task_id: &str,
        state: AgentTaskState,
        error: Option<String>,
        result: Option<String>,
    ) {
        let snapshot = {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(task) = tasks.tasks.get_mut(task_id) {
                task.state = state;
                if error.is_some() {
                    task.error = error;
                }
                if result.is_some() {
                    task.result_summary = result;
                }
                if state.is_terminal() {
                    task.finished_at_ms = Some(now_ms());
                }
                Some(task.clone())
            } else {
                None
            }
        };
        if let Some(snapshot) = snapshot {
            self.record_audit(&snapshot);
            // D-4：终态快照落盘（重启后仍能回查）。
            self.tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .append(&snapshot);
            // B3：失败写入标记、成功立即清除 —— 否则一次拒绝会永久把设备标成不可调用。
            let mut failures = self.last_failure.lock().unwrap_or_else(|e| e.into_inner());
            match &snapshot.error {
                Some(reason) => {
                    failures.insert(
                        snapshot.target_node_id.clone(),
                        FailureMark {
                            reason: reason.clone(),
                            at_ms: now_ms(),
                        },
                    );
                }
                None => {
                    failures.remove(&snapshot.target_node_id);
                }
            }
            drop(failures);
            // 终态统一清掉未执行的参数原文（正常完成 / 失败 / 超时 / 离线 / 取消 / 熔断 / 拒绝），
            // 避免 pending_args 随任务历史持续增长；排队中与待审批任务仍保留。
            if state.is_terminal() {
                self.pending_args
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(task_id);
            }
        }
    }

    fn task_snapshot(&self, task_id: &str) -> Result<AgentTask, AgentControlError> {
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tasks
            .get(task_id)
            .cloned()
            .ok_or_else(|| AgentControlError::NotFound(format!("任务不存在: {task_id}")))
    }

    /// 启动一次执行（异步）；审批通过后也走这里。
    fn spawn_after_create(&self, task_id: &str) {
        let Some(this) = self.self_ref.get().and_then(std::sync::Weak::upgrade) else {
            tracing::warn!(task = %task_id, "调度器弱引用未就绪，任务保持排队");
            return;
        };
        let id = task_id.to_string();
        let handle = tokio::spawn(async move {
            this.run_task(&id).await;
        });
        self.aborts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(task_id.to_string(), handle.abort_handle());
    }

    async fn run_task(self: Arc<Self>, task_id: &str) {
        // 1) 并发槽位（D-2：等待通知而不是 25ms 轮询；排队超时可配）。
        let policy = self.policy_snapshot();
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(policy.queue_timeout_ms.clamp(1_000, 600_000));
        loop {
            {
                let running = *self.running.lock().unwrap_or_else(|e| e.into_inner());
                if running < policy.max_concurrent {
                    break;
                }
            }
            // 用户取消 / 熔断时不要继续排队。
            match self.task_snapshot(task_id) {
                Ok(task) if task.state == AgentTaskState::Cancelled => return,
                _ => {}
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                self.set_state(
                    task_id,
                    AgentTaskState::Timeout,
                    Some(format!(
                        "排队超时：并发槽位长期被占用（上限 {} ms）",
                        policy.queue_timeout_ms
                    )),
                    None,
                );
                return;
            }
            // 先登记兴趣再复查，避免「检查之后、睡下之前」释放槽位而丢通知。
            let notified = self.slot_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let running = *self.running.lock().unwrap_or_else(|e| e.into_inner());
                if running < policy.max_concurrent {
                    continue;
                }
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                // 超时前最后看一眼（通知与超时竞态兜底）。
                let running = *self.running.lock().unwrap_or_else(|e| e.into_inner());
                if running < policy.max_concurrent {
                    continue;
                }
                self.set_state(
                    task_id,
                    AgentTaskState::Timeout,
                    Some(format!(
                        "排队超时：并发槽位长期被占用（上限 {} ms）",
                        policy.queue_timeout_ms
                    )),
                    None,
                );
                return;
            }
        }

        // 2) 占用槽位并标记运行中。
        {
            let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
            *running += 1;
        }
        // 槽位由 RAII 守卫持有：任务在等待 / 调用期间被 cancel/fuse abort 丢弃 future 时也会释放。
        let slot_guard = SlotGuard(self.clone());
        {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(task) = tasks.tasks.get_mut(task_id) {
                if task.state == AgentTaskState::Cancelled {
                    drop(tasks);
                    return;
                }
                task.state = AgentTaskState::Running;
                task.started_at_ms = Some(now_ms());
            }
        }

        let result = self.execute(task_id, &policy).await;
        drop(slot_guard);
        self.aborts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(task_id);

        match result {
            Ok(()) => {}
            Err(error) => {
                self.set_state(task_id, AgentTaskState::Failed, Some(error), None);
            }
        }
    }

    fn release_slot(&self) {
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        *running = running.saturating_sub(1);
        drop(running);
        // D-2：唤醒排队等待者。
        self.slot_notify.notify_waiters();
    }

    /// 真正执行：超时 + 重试 + 结局映射。
    async fn execute(self: &Arc<Self>, task_id: &str, policy: &AgentPolicy) -> Result<(), String> {
        let task = self.task_snapshot_sync(task_id)?;
        let target = task.target_node_id.clone();
        let tool = task.tool.clone();
        let args = self
            .pending_args
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(task_id)
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        let mut attempt = 0u32;
        loop {
            attempt += 1;
            {
                let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(record) = tasks.tasks.get_mut(task_id) {
                    record.attempts = attempt;
                }
            }
            let timeout = Duration::from_millis(task.timeout_ms);
            let outcome = tokio::time::timeout(timeout, async {
                // Phase 3：与 MCP 桥接共享同一出站保护（并发 / 速率 / 熔断）。
                let _outbound_permit = match self.outbound.acquire(&target).await {
                    Ok(permit) => permit,
                    Err(error) => return CallOutcome::Failed(error),
                };
                // B-4：告诉被调方「这是调度器发起的调用」；B-10：把策略超时
                // 透传给传输层（否则长超时会被传输层固定的 30s 截断）；
                // D-3：远端 request_id 由任务 id 派生，取消 / 熔断时据此点名。
                let outcome = self
                    .caller
                    .call_with_context(
                        &target,
                        &tool,
                        &args,
                        Some(SCHEDULER_AGENT_ID),
                        Some(timeout),
                        Some(&remote_request_id(task_id)),
                    )
                    .await;
                match &outcome {
                    CallOutcome::Ok(_) | CallOutcome::Denied(_) => {
                        self.outbound.record_success(&target)
                    }
                    _ => self.outbound.record_failure(&target),
                }
                outcome
            })
            .await;
            match outcome {
                Err(_) => {
                    // 超时：不再重试（重试只会放大等待）。
                    self.set_state(
                        task_id,
                        AgentTaskState::Timeout,
                        Some(format!("调用超时（{} ms）", task.timeout_ms)),
                        None,
                    );
                    return Ok(());
                }
                Ok(CallOutcome::Ok(result)) => {
                    let summary = summarize_result(&result, 200);
                    self.set_state(task_id, AgentTaskState::Done, None, Some(summary));
                    return Ok(());
                }
                Ok(CallOutcome::Denied(reason)) => {
                    self.set_state(task_id, AgentTaskState::Denied, Some(reason), None);
                    return Ok(());
                }
                Ok(CallOutcome::Offline(reason)) => {
                    self.set_state(task_id, AgentTaskState::Offline, Some(reason), None);
                    return Ok(());
                }
                Ok(CallOutcome::Failed(reason)) => {
                    if attempt > policy.retries {
                        self.set_state(task_id, AgentTaskState::Failed, Some(reason), None);
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    fn task_snapshot_sync(&self, task_id: &str) -> Result<AgentTask, String> {
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tasks
            .get(task_id)
            .cloned()
            .ok_or_else(|| format!("任务不存在: {task_id}"))
    }

    /// D-3：把取消传播到远端（异步发 `tools/cancel`，不阻塞调用方）。
    fn propagate_cancel(&self, target_node_id: &str, task_id: &str) {
        let caller = self.caller.clone();
        let target = target_node_id.to_string();
        let request_id = remote_request_id(task_id);
        tokio::spawn(async move {
            if !caller.cancel(&target, &request_id).await {
                tracing::debug!(
                    target = %target,
                    request_id = %request_id,
                    "远端没有进行中的调用可取消（可能已结束或未开始）"
                );
            }
        });
    }
}

#[async_trait]
impl AgentControl for NodeAgentControl {
    async fn inventory(&self) -> Result<AgentInventory, AgentControlError> {
        let policy = self.policy_snapshot();
        let devices = self.caller.devices().await;
        // Phase 3：跨机会话发现并发执行且各自 800ms 超时，避免一台离线设备
        // 串行拖住整个设备列表。
        let mut discovery = tokio::task::JoinSet::new();
        for device in devices.iter().filter(|d| d.online) {
            let caller = self.caller.clone();
            let node_id = device.node_id.clone();
            discovery.spawn(async move {
                let sessions = tokio::time::timeout(
                    Duration::from_millis(800),
                    caller.remote_sessions(&node_id),
                )
                .await
                .unwrap_or_default();
                (node_id, sessions)
            });
        }
        let mut discovered: HashMap<String, Vec<mobihop_agent::remote::RemoteSessionSummary>> =
            HashMap::new();
        while let Some(joined) = discovery.join_next().await {
            if let Ok((node_id, sessions)) = joined {
                discovered.insert(node_id, sessions);
            }
        }
        let (running_map, queued_map) = {
            let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            let mut running = HashMap::new();
            let mut queued = HashMap::new();
            for task in tasks.tasks.values() {
                match task.state {
                    AgentTaskState::Running => {
                        *running.entry(task.target_node_id.clone()).or_insert(0usize) += 1
                    }
                    AgentTaskState::Queued | AgentTaskState::AwaitingApproval => {
                        *queued.entry(task.target_node_id.clone()).or_insert(0usize) += 1
                    }
                    _ => {}
                }
            }
            (running, queued)
        };
        // B3：过期标记不再参与「可调用」判定（对端可能早已授权）。
        let now = now_ms();
        let last_failure: HashMap<String, String> = self
            .last_failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, mark)| now.saturating_sub(mark.at_ms) < LAST_FAILURE_TTL_MS)
            .map(|(node_id, mark)| (node_id.clone(), mark.reason.clone()))
            .collect();
        let mut out = Vec::new();
        for device in devices {
            // E-1：在线设备顺带问一次会话目录（只读元数据；失败按空处理）。
            let remote_sessions = discovered
                .remove(&device.node_id)
                .unwrap_or_default()
                .into_iter()
                .map(|summary| mhop_rpc::agent::RemoteSessionInfo {
                    id: summary.id,
                    provider: summary.provider,
                    state: summary.state,
                    interaction: summary.interaction,
                    workspace: summary.workspace,
                    created_at_ms: summary.created_at_ms,
                    attachable: summary.attachable,
                })
                .collect();
            let tools: Vec<AgentToolInfo> = device
                .tools
                .iter()
                .map(|(name, description, permission)| AgentToolInfo {
                    name: name.clone(),
                    description: description.clone(),
                    permission: permission.clone(),
                    requires_approval: Self::requires_approval(&policy, permission),
                })
                .collect();
            let (callable, reason) = if !device.online {
                (false, Some("节点不在线（没有可用的下一跳）".to_string()))
            } else if tools.is_empty() {
                (
                    false,
                    Some("该节点未宣告智能体工具（需在配置中声明 agent_capabilities）".to_string()),
                )
            } else if let Some(reason) = last_failure.get(&device.node_id) {
                if reason.contains("远端拒绝") {
                    (false, Some(format!("上次被远端拒绝：{reason}")))
                } else {
                    (true, None)
                }
            } else {
                (true, None)
            };
            out.push(AgentDevice {
                node_id: device.node_id.clone(),
                alias: device.alias.clone(),
                virtual_ipv4: device.virtual_ipv4.clone(),
                online: device.online,
                path_tier: device.path_tier.clone(),
                rtt_ms: device.rtt_ms,
                tools,
                callable,
                reason,
                running: *running_map.get(&device.node_id).unwrap_or(&0),
                queued: *queued_map.get(&device.node_id).unwrap_or(&0),
                last_failure: last_failure.get(&device.node_id).cloned(),
                remote_sessions,
            });
        }
        let online_devices = out.iter().filter(|d| d.online).count();
        let callable_devices = out.iter().filter(|d| d.callable).count();
        let tool_count = out.iter().map(|d| d.tools.len()).sum();
        Ok(AgentInventory {
            self_alias: self.self_alias.clone(),
            self_node_id: self.self_node_id.clone(),
            generated_at_ms: now_ms(),
            devices: out,
            online_devices,
            callable_devices,
            tool_count,
            policy,
            note: "设备与工具来自已签名描述符的能力宣告；可调用判定 = 在线 + 已宣告工具 + 未被远端拒绝。\
                   被调方的最终授权（agent_allowed_callers / 沙箱）只在真正调用时生效，拒绝会记录在任务与审计中。\
                   本调度策略只约束本页创建的调度任务；MCP 客户端发起的跨机调用不受它约束，由被调方的授权策略与沙箱裁决。"
                .into(),
        })
    }

    fn policy(&self) -> AgentPolicy {
        self.policy_snapshot()
    }

    fn update_policy(&self, policy: AgentPolicy) -> Result<AgentPolicy, AgentControlError> {
        validate_policy(&policy).map_err(AgentControlError::Invalid)?;
        persist_json(&self.policy_path, &policy)
            .map_err(|e| AgentControlError::Internal(format!("写入策略失败: {e}")))?;
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = policy.clone();
        // D-2：并发上限可能被调大，唤醒排队等待者重新判定。
        self.slot_notify.notify_waiters();
        Ok(policy)
    }

    fn tasks(&self, limit: usize) -> Result<AgentTaskList, AgentControlError> {
        let policy = self.policy_snapshot();
        let tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list(limit, policy.retention);
        Ok(AgentTaskList {
            tasks,
            used_today: self.used_today(),
            daily_budget: policy.daily_budget,
            note: "任务只记录参数摘要（键与长度），不保存参数原文；完整结果见被调方审计日志。"
                .into(),
        })
    }

    async fn create_task(&self, request: AgentTaskRequest) -> Result<AgentTask, AgentControlError> {
        let policy = self.policy_snapshot();
        let tool = request.tool.trim().to_string();
        if tool.is_empty() {
            return Err(AgentControlError::Invalid("工具名不能为空".into()));
        }
        Self::tools_allowed(&policy, &tool).map_err(AgentControlError::Invalid)?;

        let device = self
            .resolve_device(request.target.trim())
            .await
            .ok_or_else(|| {
                AgentControlError::NotFound(format!(
                    "未知目标: {}（既不在线也未出现在 mesh 中）",
                    request.target
                ))
            })?;
        let target_node_id = device.node_id.clone();
        let target_alias = device
            .alias
            .clone()
            .unwrap_or_else(|| format!("node-{}", &target_node_id[..8.min(target_node_id.len())]));
        let permission = device
            .tools
            .iter()
            .find(|(name, _, _)| name == &tool)
            .map(|(_, _, permission)| permission.clone())
            .ok_or_else(|| {
                AgentControlError::Invalid(format!(
                    "目标 {target_alias} 未宣告工具 {tool}（只能调用已注册工具）"
                ))
            })?;

        if !device.online {
            // 目标存在但不可达：仍然落一条**终态**任务，界面能看到“为什么没跑”。
            let seq = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
            let task = AgentTask {
                id: format!("t-{:x}-{seq}", now_ms()),
                target_alias: target_alias.clone(),
                target_node_id: target_node_id.clone(),
                tool,
                permission,
                args_summary: summarize_task_args(&request.arguments),
                state: AgentTaskState::Offline,
                created_at_ms: now_ms(),
                started_at_ms: None,
                finished_at_ms: Some(now_ms()),
                timeout_ms: policy.timeout_ms,
                attempts: 0,
                requires_approval: false,
                result_summary: None,
                error: Some(format!(
                    "目标 {target_alias} 不在线（没有可用的下一跳），未发起调用"
                )),
            };
            {
                let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
                tasks.insert(task.clone());
                tasks.prune(policy.retention);
                tasks.append(&task);
            }
            return Ok(task);
        }
        if self.used_today() >= policy.daily_budget {
            return Err(AgentControlError::Conflict(format!(
                "已达到今日调用预算（{}），请在策略页调整后再试",
                policy.daily_budget
            )));
        }
        if !self.check_rate(policy.rate_limit_per_min) {
            return Err(AgentControlError::Conflict(format!(
                "超过每分钟调用上限（{}）",
                policy.rate_limit_per_min
            )));
        }

        let timeout_ms = request
            .timeout_ms
            .unwrap_or(policy.timeout_ms)
            .clamp(100, policy.timeout_ms);
        let requires_approval = Self::requires_approval(&policy, &permission);
        let seq = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
        let task_id = format!("t-{:x}-{seq}", now_ms());
        let task = AgentTask {
            id: task_id.clone(),
            target_alias,
            target_node_id,
            tool,
            permission,
            args_summary: summarize_task_args(&request.arguments),
            state: if requires_approval {
                AgentTaskState::AwaitingApproval
            } else {
                AgentTaskState::Queued
            },
            created_at_ms: now_ms(),
            started_at_ms: None,
            finished_at_ms: None,
            timeout_ms,
            attempts: 0,
            requires_approval,
            result_summary: None,
            error: None,
        };
        self.bump_usage()?;
        {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.insert(task.clone());
            tasks.prune(policy.retention);
            tasks.append(&task);
        }
        // 记录参数原文供执行（不进入任务对外字段）。
        self.pending_args
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(task_id.clone(), request.arguments.clone());
        if !requires_approval {
            // create_task 需要 &Arc<Self> 才能 spawn；trait 方法签名是 &self，改用全局弱引用：
            // 这里通过 `Arc` 包装调用见 `spawn_task_after_create`（节点侧持有 Arc）。
            self.spawn_after_create(&task_id);
        }
        Ok(task)
    }

    async fn task_action(
        &self,
        task_id: &str,
        action: AgentTaskAction,
        expected_state: Option<AgentTaskState>,
    ) -> Result<AgentTask, AgentControlError> {
        let current = self.task_snapshot(task_id)?;
        if let Some(expected) = expected_state {
            if current.state != expected {
                return Err(AgentControlError::Conflict(format!(
                    "任务状态已变化：期望 {expected:?}，当前 {:?}",
                    current.state
                )));
            }
        }
        match action {
            AgentTaskAction::Approve => {
                if current.state != AgentTaskState::AwaitingApproval {
                    return Err(AgentControlError::Conflict(format!(
                        "只有待审批任务可以批准（当前 {:?}）",
                        current.state
                    )));
                }
                {
                    let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(task) = tasks.tasks.get_mut(task_id) {
                        task.state = AgentTaskState::Queued;
                    }
                }
                self.spawn_after_create(task_id);
            }
            AgentTaskAction::Deny => {
                if !matches!(
                    current.state,
                    AgentTaskState::AwaitingApproval | AgentTaskState::Queued
                ) {
                    return Err(AgentControlError::Conflict(format!(
                        "只有待审批 / 排队任务可以拒绝（当前 {:?}）",
                        current.state
                    )));
                }
                self.set_state(
                    task_id,
                    AgentTaskState::Denied,
                    Some("用户拒绝执行".into()),
                    None,
                );
            }
            AgentTaskAction::Cancel => {
                if current.state.is_terminal() {
                    return Err(AgentControlError::Conflict(format!(
                        "任务已结束（{:?}），无需取消",
                        current.state
                    )));
                }
                if let Some(abort) = self
                    .aborts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(task_id)
                {
                    abort.abort();
                }
                // D-3：本地 future 停了不等于远端停 —— 显式发 `tools/cancel`，
                // 否则被调方的 shell_exec 仍会跑满 30s。
                self.propagate_cancel(&current.target_node_id, task_id);
                self.set_state(
                    task_id,
                    AgentTaskState::Cancelled,
                    Some("用户取消".into()),
                    None,
                );
            }
        }
        self.task_snapshot(task_id)
    }

    fn recent_audit(&self, limit: usize) -> Vec<mhop_rpc::model::AuditEntry> {
        self.audit
            .recent(limit)
            .into_iter()
            .map(|entry| mhop_rpc::model::AuditEntry {
                at_ms: entry.at_ms,
                node_alias: entry.caller_alias,
                tool_name: entry.tool_name,
                summary: entry.args_summary,
                outcome: entry.outcome,
                // B5：与桥接路径同口径 —— 不再丢 call_id / reason / durationMs，
                // 否则没有桥接器时控制台审计表整列空白、调用链无法串联。
                caller_node_id: Some(entry.caller_node_id),
                reason: entry.reason,
                call_id: entry.call_id,
                session_id: entry.session_id,
                duration_ms: entry.duration_ms,
            })
            .collect()
    }

    async fn request_remote_token(
        &self,
        target: &str,
        session_id: &str,
        permissions: &[String],
    ) -> Result<mhop_rpc::agent::RemoteTokenView, AgentControlError> {
        let device = self
            .resolve_device(target)
            .await
            .ok_or_else(|| AgentControlError::NotFound(format!("未知目标: {target}")))?;
        if !device.online {
            return Err(AgentControlError::Conflict(format!(
                "目标 {} 不在线，无法签发令牌",
                device
                    .alias
                    .clone()
                    .unwrap_or_else(|| device.node_id.clone())
            )));
        }
        let issued = self
            .caller
            .request_remote_token(&device.node_id, session_id, permissions)
            .await
            .map_err(AgentControlError::Conflict)?;
        Ok(mhop_rpc::agent::RemoteTokenView {
            token: issued.token,
            session_id: issued.session_id,
            expires_in_ms: issued.expires_in_ms,
            permissions: issued.permissions,
        })
    }

    async fn remote_call_audit(
        &self,
        target: &str,
        call_id: &str,
    ) -> Result<Vec<serde_json::Value>, AgentControlError> {
        let device = self
            .resolve_device(target)
            .await
            .ok_or_else(|| AgentControlError::NotFound(format!("未知目标: {target}")))?;
        self.caller
            .remote_call_audit(&device.node_id, call_id)
            .await
            .map_err(AgentControlError::Conflict)
    }

    fn fuse(&self) -> Result<AgentFuseResult, AgentControlError> {
        let mut aborted = 0usize;
        let targets: Vec<(String, String)> = {
            let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks
                .tasks
                .values()
                .filter(|task| !task.state.is_terminal())
                .map(|task| (task.id.clone(), task.target_node_id.clone()))
                .collect()
        };
        let ids: Vec<String> = targets.iter().map(|(id, _)| id.clone()).collect();
        let aborts: Vec<AbortHandle> = {
            let mut aborts = self.aborts.lock().unwrap_or_else(|e| e.into_inner());
            ids.iter().filter_map(|id| aborts.remove(id)).collect()
        };
        for handle in aborts {
            handle.abort();
        }
        for (id, target) in &targets {
            // D-3：熔断同样要停远端正在执行的调用。
            self.propagate_cancel(target, id);
            self.set_state(
                id,
                AgentTaskState::Cancelled,
                Some("一键熔断：任务被中止".into()),
                None,
            );
            aborted += 1;
        }
        Ok(AgentFuseResult { ok: true, aborted })
    }
}

/// 持久化策略（原子写）。
fn persist_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let json = serde_json::to_vec_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    crate::config_store::atomic_write(path, &json)
}

fn load_policy(path: &Path) -> Option<AgentPolicy> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<AgentPolicy>(&text).ok()
}

fn load_usage(path: &Path) -> UsageFile {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<UsageFile>(&text).ok())
        .unwrap_or_default()
}

fn utc_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    // 简化：用“天序号”作为日期键，避免引入日历依赖；跨日即重置。
    format!("d{days}")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mhop_rpc::agent::{
        validate_policy, AgentPolicy, AgentTaskAction, AgentTaskRequest, AgentTaskState,
    };

    fn device(online: bool, tools: &[(&str, &str)]) -> DeviceSnapshot {
        DeviceSnapshot {
            node_id: "aabbccddeeff0011".into(),
            alias: Some("remote-win".into()),
            virtual_ipv4: Some("10.99.0.2".into()),
            path_tier: Some("direct".into()),
            rtt_ms: Some(1),
            online,
            tools: tools
                .iter()
                .map(|(name, permission)| {
                    (
                        name.to_string(),
                        format!("{name} 测试工具"),
                        permission.to_string(),
                    )
                })
                .collect(),
        }
    }

    /// 测试里记录的调用上下文（避免 clippy 的 type_complexity）。
    type SeenContext = (Option<String>, Option<Duration>, Option<String>);

    /// 确定性假实现：按工具名决定行为，用于覆盖拒绝/离线/超时/取消。
    struct FakeCall {
        device: DeviceSnapshot,
        behaviors: Arc<Mutex<HashMap<String, FakeBehavior>>>,
        /// B-4 / B-10 / D-3：记录调度器透传给传输层的上下文。
        seen_context: Mutex<Vec<SeenContext>>,
        /// D-3：记录取消传播（目标节点 + 远端 request_id）。
        cancels: Mutex<Vec<(String, String)>>,
    }

    #[derive(Clone, Copy)]
    #[allow(dead_code)] // `Offline` / `Fail` 供后续场景复用；当前用例未直接触发。
    enum FakeBehavior {
        Ok,
        Denied,
        Offline,
        Fail,
        Sleep(u64),
    }

    #[async_trait]
    impl RemoteCall for FakeCall {
        async fn devices(&self) -> Vec<DeviceSnapshot> {
            vec![self.device.clone()]
        }

        async fn call(&self, _target: &str, tool: &str, _args: &Value) -> CallOutcome {
            self.call_with_context(_target, tool, _args, None, None, None)
                .await
        }

        async fn call_with_context(
            &self,
            _target: &str,
            tool: &str,
            _args: &Value,
            agent_id: Option<&str>,
            timeout: Option<Duration>,
            request_id: Option<&str>,
        ) -> CallOutcome {
            self.seen_context.lock().unwrap().push((
                agent_id.map(str::to_string),
                timeout,
                request_id.map(str::to_string),
            ));
            let behavior = *self
                .behaviors
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(tool)
                .unwrap_or(&FakeBehavior::Ok);
            match behavior {
                FakeBehavior::Ok => CallOutcome::Ok(serde_json::json!({ "output": "ok-output" })),
                FakeBehavior::Denied => CallOutcome::Denied("远端拒绝：调用方未获授权".into()),
                FakeBehavior::Offline => CallOutcome::Offline("目标不可达".into()),
                FakeBehavior::Fail => CallOutcome::Failed("远端内部错误".into()),
                FakeBehavior::Sleep(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    CallOutcome::Ok(serde_json::json!({ "output": "slow" }))
                }
            }
        }

        async fn cancel(&self, target_node_id: &str, request_id: &str) -> bool {
            self.cancels
                .lock()
                .unwrap()
                .push((target_node_id.to_string(), request_id.to_string()));
            true
        }
    }

    fn scheduler(
        dir: &std::path::Path,
        device: DeviceSnapshot,
        behaviors: &[(&str, FakeBehavior)],
    ) -> Arc<NodeAgentControl> {
        scheduler_with_behaviors(dir, device, behaviors).0
    }

    /// 同 [`scheduler`]，额外返回行为表与假调用句柄（测试中途改行为 / 断言透传上下文用）。
    type SchedulerHarness = (
        Arc<NodeAgentControl>,
        Arc<Mutex<HashMap<String, FakeBehavior>>>,
        Arc<FakeCall>,
    );

    fn scheduler_with_behaviors(
        dir: &std::path::Path,
        device: DeviceSnapshot,
        behaviors: &[(&str, FakeBehavior)],
    ) -> SchedulerHarness {
        let mut config: Config = toml::from_str(
            r#"network_name = "agent-test"
psk = "AGENT-TEST-PSK-DO-NOT-LEAK"
listen = "127.0.0.1:51860"
virtual_ipv4 = "10.99.0.1/24"
data_dir = "." 
"#,
        )
        .unwrap();
        config.data_dir = dir.to_path_buf();
        let behaviors = Arc::new(Mutex::new(
            behaviors
                .iter()
                .map(|(name, behavior)| (name.to_string(), *behavior))
                .collect(),
        ));
        let fake = Arc::new(FakeCall {
            device,
            behaviors: behaviors.clone(),
            seen_context: Mutex::new(Vec::new()),
            cancels: Mutex::new(Vec::new()),
        });
        let audit = Arc::new(mobihop_agent::audit::AuditLog::new(dir.join("audit.jsonl")));
        (
            NodeAgentControl::new(
                &config,
                "self-node",
                "0099887766554433",
                fake.clone(),
                audit,
            ),
            behaviors,
            fake,
        )
    }

    async fn wait_state(
        control: &NodeAgentControl,
        id: &str,
        want: AgentTaskState,
        timeout: Duration,
    ) -> AgentTask {
        let start = std::time::Instant::now();
        loop {
            let task = control.task_snapshot(id).unwrap();
            if task.state == want {
                return task;
            }
            assert!(
                start.elapsed() < timeout,
                "等待 {:?} 超时，当前 {:?}",
                want,
                task.state
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn sandbox_rejection_is_classified_as_denied() {
        // 真机验收发现：远端 `ok:false` 不能被当成 Done。
        assert_eq!(
            classify_error("命令不在白名单内: ping -c 10 127.0.0.1"),
            CallOutcome::Denied("远端沙箱拒绝：命令不在白名单内: ping -c 10 127.0.0.1".into())
        );
        assert!(matches!(
            classify_error("调用方 a4af4eed6d80f161 未获授权"),
            CallOutcome::Denied(_)
        ));
        assert!(matches!(
            classify_error("节点不在线"),
            CallOutcome::Offline(_)
        ));
        assert!(matches!(
            classify_error("远端内部错误"),
            CallOutcome::Failed(_)
        ));
    }

    #[tokio::test]
    async fn read_tool_runs_to_done() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({ "path": "/tmp/x" }),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        assert_eq!(task.state, AgentTaskState::Queued);
        assert!(!task.requires_approval, "read 默认不需要审批");
        assert!(
            !task.args_summary.contains("/tmp/x"),
            "参数摘要不得包含值: {}",
            task.args_summary
        );
        let done = wait_state(
            &control,
            &task.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;
        assert!(done.result_summary.unwrap().contains("ok-output"));
    }

    #[tokio::test]
    async fn denied_by_remote_is_explicit_and_marks_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Denied)],
        );
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        let denied = wait_state(
            &control,
            &task.id,
            AgentTaskState::Denied,
            Duration::from_secs(5),
        )
        .await;
        assert!(denied.error.as_deref().unwrap().contains("远端拒绝"));
        let inventory = control.inventory().await.unwrap();
        let dev = inventory
            .devices
            .iter()
            .find(|d| d.node_id == "aabbccddeeff0011")
            .unwrap();
        assert!(!dev.callable, "被远端拒绝后不得继续声称可调用");
        assert!(dev.reason.as_deref().unwrap().contains("远端拒绝"));
    }

    #[tokio::test]
    async fn offline_target_creates_terminal_offline_task() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(false, &[("fs_read", "read")]), &[]);
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        assert_eq!(task.state, AgentTaskState::Offline);
        assert!(task.error.as_deref().unwrap().contains("不在线"));
        let inventory = control.inventory().await.unwrap();
        assert_eq!(inventory.online_devices, 0);
        assert!(!inventory.devices[0].callable);
    }

    #[tokio::test]
    async fn unknown_target_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let err = control
            .create_task(AgentTaskRequest {
                target: "ghost".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AgentControlError::NotFound(_)), "{err}");
    }

    #[tokio::test]
    async fn unregistered_tool_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let err = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "shell_exec".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("未宣告"), "{err}");
    }

    #[tokio::test]
    async fn timeout_is_enforced_by_policy() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Sleep(2_000))],
        );
        let policy = AgentPolicy {
            timeout_ms: 100,
            ..Default::default()
        };
        control.update_policy(policy).unwrap();
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        let timed_out = wait_state(
            &control,
            &task.id,
            AgentTaskState::Timeout,
            Duration::from_secs(5),
        )
        .await;
        assert!(timed_out.error.unwrap().contains("超时"));
    }

    #[tokio::test]
    async fn write_tool_runs_without_caller_approval_queue() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_write", "write")]), &[]);
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_write".into(),
                arguments: serde_json::json!({ "content": "x" }),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        // Phase 3：调用方不再维护第二套审批队列；写工具直接执行，由被调方统一裁决。
        assert!(!task.requires_approval);
        assert!(matches!(
            task.state,
            AgentTaskState::Queued | AgentTaskState::Running | AgentTaskState::Done
        ));
        wait_state(
            &control,
            &task.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;

        // 已终态不允许重复取消（明确冲突，不静默成功）。
        let err = control
            .task_action(&task.id, AgentTaskAction::Cancel, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AgentControlError::Conflict(_)));
    }

    #[tokio::test]
    async fn write_tool_completes_directly() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_write", "write")]), &[]);
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_write".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        let done = wait_state(
            &control,
            &task.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;
        assert!(done.started_at_ms.is_some());
    }

    #[tokio::test]
    async fn fuse_cancels_running_and_queued_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Sleep(1_500))],
        );
        let policy = AgentPolicy {
            max_concurrent: 1,
            ..Default::default()
        };
        control.update_policy(policy).unwrap();
        let first = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        let second = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        // 等第一个进入执行中。
        wait_state(
            &control,
            &first.id,
            AgentTaskState::Running,
            Duration::from_secs(3),
        )
        .await;
        let result = control.fuse().unwrap();
        assert_eq!(result.aborted, 2, "两个未结束任务都应被中止");
        assert_eq!(
            control.task_snapshot(&first.id).unwrap().state,
            AgentTaskState::Cancelled
        );
        assert_eq!(
            control.task_snapshot(&second.id).unwrap().state,
            AgentTaskState::Cancelled
        );
    }

    #[tokio::test]
    async fn budget_and_rate_limits_are_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let policy = AgentPolicy {
            daily_budget: 1,
            rate_limit_per_min: 1,
            timeout_ms: 500,
            ..Default::default()
        };
        control.update_policy(policy).unwrap();
        let first = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &first.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;
        let err = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, AgentControlError::Conflict(_)) && err.to_string().contains("预算"),
            "{err}"
        );
        let tasks = control.tasks(10).unwrap();
        assert_eq!(tasks.used_today, 1);
        assert_eq!(tasks.daily_budget, 1);
    }

    #[test]
    fn policy_persists_across_instances() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let policy = AgentPolicy {
            max_concurrent: 3,
            timeout_ms: 5_000,
            ..Default::default()
        };
        control.update_policy(policy.clone()).unwrap();
        let loaded = load_policy(&dir.path().join(SCHEDULE_POLICY_FILE)).unwrap();
        assert_eq!(loaded.max_concurrent, 3);
        assert_eq!(loaded.timeout_ms, 5_000);
        assert!(validate_policy(&loaded).is_ok());
        assert!(
            !dir.path().join(AUTHZ_POLICY_FILE).exists(),
            "调度器不得写授权策略文件"
        );
    }

    #[test]
    fn saving_schedule_policy_keeps_authorization_policy_intact() {
        let dir = tempfile::tempdir().unwrap();
        let authz = mobihop_agent::authorization::AuthorizationPolicy::default();
        let authz_text = serde_json::to_string_pretty(&authz).unwrap();
        std::fs::write(dir.path().join(AUTHZ_POLICY_FILE), &authz_text).unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        control
            .update_policy(AgentPolicy {
                max_concurrent: 4,
                ..Default::default()
            })
            .unwrap();
        let after = std::fs::read_to_string(dir.path().join(AUTHZ_POLICY_FILE)).unwrap();
        assert_eq!(after, authz_text);
        assert!(mobihop_agent::authorization::ApprovalRuntime::from_json(&after).is_ok());
    }

    #[test]
    fn legacy_schedule_policy_in_authz_file_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = AgentPolicy {
            max_concurrent: 5,
            ..Default::default()
        };
        persist_json(&dir.path().join(AUTHZ_POLICY_FILE), &legacy).unwrap();
        assert_eq!(
            migrate_legacy_schedule_policy(dir.path()).unwrap(),
            LegacyMigration::Migrated
        );
        assert!(!dir.path().join(AUTHZ_POLICY_FILE).exists());
        assert!(dir.path().join(LEGACY_BACKUP_FILE).exists());
        let moved = load_policy(&dir.path().join(SCHEDULE_POLICY_FILE)).unwrap();
        assert_eq!(moved.max_concurrent, 5);
        assert_eq!(
            migrate_legacy_schedule_policy(dir.path()).unwrap(),
            LegacyMigration::NotNeeded
        );
    }

    #[test]
    fn migration_leaves_real_or_corrupt_authz_policy_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUTHZ_POLICY_FILE);
        let authz =
            serde_json::to_string(&mobihop_agent::authorization::AuthorizationPolicy::default())
                .unwrap();
        std::fs::write(&path, &authz).unwrap();
        assert_eq!(
            migrate_legacy_schedule_policy(dir.path()).unwrap(),
            LegacyMigration::NotNeeded
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), authz);

        std::fs::write(&path, "{ not json").unwrap();
        assert_eq!(
            migrate_legacy_schedule_policy(dir.path()).unwrap(),
            LegacyMigration::NotNeeded
        );
        assert!(path.exists(), "损坏的授权策略保持原样，节点照旧失败关闭");
    }

    #[test]
    fn migration_prefers_existing_schedule_file() {
        let dir = tempfile::tempdir().unwrap();
        persist_json(
            &dir.path().join(SCHEDULE_POLICY_FILE),
            &AgentPolicy {
                max_concurrent: 7,
                ..Default::default()
            },
        )
        .unwrap();
        persist_json(
            &dir.path().join(AUTHZ_POLICY_FILE),
            &AgentPolicy {
                max_concurrent: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            migrate_legacy_schedule_policy(dir.path()).unwrap(),
            LegacyMigration::Migrated
        );
        let kept = load_policy(&dir.path().join(SCHEDULE_POLICY_FILE)).unwrap();
        assert_eq!(kept.max_concurrent, 7);
    }

    #[test]
    fn inventory_lists_tools_and_approval_flags() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(
            dir.path(),
            device(true, &[("fs_read", "read"), ("shell_exec", "execute")]),
            &[],
        );
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let inventory = runtime.block_on(control.inventory()).unwrap();
        let dev = &inventory.devices[0];
        assert_eq!(dev.tools.len(), 2);
        let exec = dev.tools.iter().find(|t| t.name == "shell_exec").unwrap();
        assert!(
            !exec.requires_approval,
            "Phase 3：调用方不再标记独立审批队列，由被调方统一裁决"
        );
        let read = dev.tools.iter().find(|t| t.name == "fs_read").unwrap();
        assert!(!read.requires_approval);
        assert_eq!(inventory.tool_count, 2);
    }

    #[test]
    fn task_records_never_store_argument_values() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let task = runtime
            .block_on(control.create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({ "path": "C:/secret-place/file.txt" }),
                timeout_ms: None,
                confirm: true,
            }))
            .unwrap();
        let json = serde_json::to_string(&task).unwrap();
        assert!(!json.contains("secret-place"), "{json}");
        assert!(json.contains("path:"), "{json}");
    }

    /// B1：调度器审计的「调用方」必须是**本机**（self_alias），不是被调设备。
    #[tokio::test]
    async fn scheduler_audit_records_the_caller_alias_not_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({ "path": "/tmp/x" }),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &task.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;
        let audit = control.recent_audit(10);
        assert!(!audit.is_empty(), "终态任务必须写审计");
        assert_eq!(audit[0].node_alias, "self-node", "调用方必须是本机别名");
        assert_ne!(audit[0].node_alias, "remote-win");
    }

    /// B5：调度器审计映射不得丢 call_id / reason / durationMs（与桥接路径同口径）。
    #[tokio::test]
    async fn scheduler_audit_keeps_call_id_and_reason() {
        let dir = tempfile::tempdir().unwrap();
        let control = scheduler(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Denied)],
        );
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &task.id,
            AgentTaskState::Denied,
            Duration::from_secs(5),
        )
        .await;
        let audit = control.recent_audit(10);
        let entry = &audit[0];
        assert_eq!(entry.call_id.as_deref(), Some(task.id.as_str()));
        assert!(
            entry
                .reason
                .as_deref()
                .unwrap_or_default()
                .contains("远端拒绝"),
            "拒绝原因必须保留：{:?}",
            entry.reason
        );
        assert!(entry.caller_node_id.is_some());
    }

    /// B3：一次「远端拒绝」不得把设备**永久**标成不可调用 —— 成功一次即恢复。
    #[tokio::test]
    async fn a_later_success_clears_the_previous_denial() {
        let dir = tempfile::tempdir().unwrap();
        let (control, behaviors, _fake) = scheduler_with_behaviors(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Denied)],
        );
        let denied_task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &denied_task.id,
            AgentTaskState::Denied,
            Duration::from_secs(5),
        )
        .await;
        let inventory = control.inventory().await.unwrap();
        assert!(!inventory.devices[0].callable, "拒绝后立即不可调用");

        // 对端授权后重试：成功一次即可恢复可调用。
        behaviors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert("fs_read".to_string(), FakeBehavior::Ok);
        let ok_task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &ok_task.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;
        let inventory = control.inventory().await.unwrap();
        assert!(
            inventory.devices[0].callable,
            "成功后必须恢复可调用（旧实现需要重启节点）"
        );
        assert!(inventory.devices[0].last_failure.is_none());
    }

    /// B-4 / B-10：调度器必须把「调度器身份」与**策略超时**透传给传输层。
    ///
    /// 旧实现不透传：被调方策略里按 `caller_agent` 写的规则永不匹配，
    /// 且策略 120s 的任务会被传输层固定的 30s 截断。
    #[tokio::test]
    async fn scheduler_forwards_agent_id_and_policy_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (control, _behaviors, fake) =
            scheduler_with_behaviors(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        control
            .update_policy(AgentPolicy {
                timeout_ms: 5_000,
                ..Default::default()
            })
            .unwrap();
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &task.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;
        let seen = fake.seen_context.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "应记录一次调用上下文");
        assert_eq!(seen[0].0.as_deref(), Some(SCHEDULER_AGENT_ID));
        assert_eq!(
            seen[0].1,
            Some(Duration::from_millis(5_000)),
            "策略 5s 必须透传给传输层（否则传输层按 30s 等）"
        );
    }

    /// D-3（决策 D5）：取消 / 熔断必须把取消**传播到远端**，否则被调方的
    /// shell_exec 仍会跑满 30s（旧实现只 abort 本地 future）。
    #[tokio::test]
    async fn cancel_propagates_to_the_remote_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let (control, _behaviors, fake) = scheduler_with_behaviors(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Sleep(5_000))],
        );
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: Some(30_000),
                confirm: true,
            })
            .await
            .unwrap();
        // 等调用真正发出去。
        wait_state(
            &control,
            &task.id,
            AgentTaskState::Running,
            Duration::from_secs(5),
        )
        .await;
        control
            .task_action(&task.id, AgentTaskAction::Cancel, None)
            .await
            .unwrap();
        // 取消传播是异步 spawn 的，给它一点时间。
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while fake.cancels.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let cancels = fake.cancels.lock().unwrap().clone();
        assert_eq!(cancels.len(), 1, "取消必须传播到远端");
        assert_eq!(cancels[0].0, "aabbccddeeff0011");
        assert_eq!(cancels[0].1, remote_request_id(&task.id));
    }

    /// D-4：任务历史持久化 —— 重启后恢复终态记录（进行中的任务不伪造）。
    #[tokio::test]
    async fn task_history_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = {
            let mut config: Config = toml::from_str(
                r#"network_name = "agent-test"
psk = "AGENT-TEST-PSK-DO-NOT-LEAK"
listen = "127.0.0.1:51860"
virtual_ipv4 = "10.99.0.1/24"
data_dir = "."
"#,
            )
            .unwrap();
            config.data_dir = dir.path().to_path_buf();
            config
        };
        let fake = Arc::new(FakeCall {
            device: device(true, &[("fs_read", "read")]),
            behaviors: Arc::new(Mutex::new(HashMap::new())),
            seen_context: Mutex::new(Vec::new()),
            cancels: Mutex::new(Vec::new()),
        });
        let audit = Arc::new(mobihop_agent::audit::AuditLog::new(
            dir.path().join("audit.jsonl"),
        ));
        let control = NodeAgentControl::new(
            &config,
            "self-node",
            "0099887766554433",
            fake.clone(),
            audit.clone(),
        );
        let task = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &task.id,
            AgentTaskState::Done,
            Duration::from_secs(5),
        )
        .await;
        assert!(
            dir.path().join(TASKS_FILE).exists(),
            "终态任务必须落盘到 JSONL"
        );

        // 「重启」：新调度器实例从同一 data_dir 恢复。
        let restarted =
            NodeAgentControl::new(&config, "self-node", "0099887766554433", fake, audit);
        let list = restarted.tasks(10).unwrap();
        assert_eq!(list.tasks.len(), 1, "重启后应恢复终态记录");
        assert_eq!(list.tasks[0].id, task.id);
        assert_eq!(list.tasks[0].state, AgentTaskState::Done);
    }

    /// B2：路径层级推导必须与 `/peers` 同口径 —— 单腿中继链路不得报 `direct`。
    #[test]
    fn path_tier_treats_relayed_links_as_relay() {
        let target = mobihop_proto::NodeId([1; 8]);
        let other = mobihop_proto::NodeId([2; 8]);
        // 直连腿、非中继链路 ⇒ direct。
        assert_eq!(
            derive_path_tier(Some(target), target, true, false, false),
            "direct"
        );
        // 下一跳就是目标，但这条腿是中继腿（边缘房间 / 盲中继单腿）⇒ relay，不是 direct。
        assert_eq!(
            derive_path_tier(Some(target), target, true, true, false),
            "relay"
        );
        // 经中继节点转发 ⇒ relay。
        assert_eq!(
            derive_path_tier(Some(other), target, true, false, true),
            "relay"
        );
        // 经普通对端转发 ⇒ peer-relay。
        assert_eq!(
            derive_path_tier(Some(other), target, true, false, false),
            "peer-relay"
        );
        // 离线 / 无下一跳 ⇒ unknown。
        assert_eq!(
            derive_path_tier(None, target, false, false, false),
            "unknown"
        );
        assert_eq!(
            derive_path_tier(Some(target), target, false, false, false),
            "unknown"
        );
    }

    /// 取消正在执行的任务后必须释放并发槽位并清掉参数原文，否则后续任务永久排队。
    #[tokio::test]
    async fn cancel_releases_slot_and_pending_args() {
        let dir = tempfile::tempdir().unwrap();
        let (control, behaviors, _fake) = scheduler_with_behaviors(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Sleep(5_000))],
        );
        control
            .update_policy(AgentPolicy {
                max_concurrent: 1,
                timeout_ms: 30_000,
                ..Default::default()
            })
            .unwrap();
        let first = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({ "path": "/tmp/first" }),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &first.id,
            AgentTaskState::Running,
            Duration::from_secs(3),
        )
        .await;
        control
            .task_action(&first.id, AgentTaskAction::Cancel, None)
            .await
            .unwrap();
        assert!(
            control.pending_args.lock().unwrap().is_empty(),
            "取消后应释放任务参数原文"
        );
        // 让第二个任务能快速完成。
        behaviors
            .lock()
            .unwrap()
            .insert("fs_read".into(), FakeBehavior::Ok);
        let second = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({ "path": "/tmp/second" }),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &second.id,
            AgentTaskState::Done,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(
            *control.running.lock().unwrap(),
            0,
            "所有任务结束后并发槽位必须归零"
        );
        assert!(
            control.pending_args.lock().unwrap().is_empty(),
            "正常完成后也应清理参数原文"
        );
    }

    /// 一键熔断中止运行中 / 排队任务后：槽位全部归还、参数原文清空，新任务可立即执行。
    #[tokio::test]
    async fn fuse_releases_slots_and_pending_args() {
        let dir = tempfile::tempdir().unwrap();
        let (control, behaviors, _fake) = scheduler_with_behaviors(
            dir.path(),
            device(true, &[("fs_read", "read")]),
            &[("fs_read", FakeBehavior::Sleep(5_000))],
        );
        control
            .update_policy(AgentPolicy {
                max_concurrent: 1,
                timeout_ms: 30_000,
                ..Default::default()
            })
            .unwrap();
        let first = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({ "path": "/tmp/first" }),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        let second = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({ "path": "/tmp/second" }),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &first.id,
            AgentTaskState::Running,
            Duration::from_secs(3),
        )
        .await;
        let aborted = control.fuse().unwrap();
        assert_eq!(aborted.aborted, 2);
        assert!(
            control.pending_args.lock().unwrap().is_empty(),
            "熔断后应清空所有未执行完任务的参数原文"
        );
        // abort 的 future 在运行时被丢弃，给调度器一点时间 drop guard。
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while *control.running.lock().unwrap() != 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*control.running.lock().unwrap(), 0, "熔断后槽位必须归零");
        assert_eq!(
            control.task_snapshot(&second.id).unwrap().state,
            AgentTaskState::Cancelled
        );
        behaviors
            .lock()
            .unwrap()
            .insert("fs_read".into(), FakeBehavior::Ok);
        let third = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap();
        wait_state(
            &control,
            &third.id,
            AgentTaskState::Done,
            Duration::from_secs(3),
        )
        .await;
    }

    /// 用量写盘失败时不得把内存里的今日用量加 1（否则任务未创建却消耗预算）。
    #[tokio::test]
    async fn failed_usage_persist_rolls_back_daily_count() {
        let dir = tempfile::tempdir().unwrap();
        // 用同名目录阻塞 `agent-usage.json` 原子替换，强制写盘失败。
        std::fs::create_dir_all(dir.path().join("agent-usage.json")).unwrap();
        let control = scheduler(dir.path(), device(true, &[("fs_read", "read")]), &[]);
        let err = control
            .create_task(AgentTaskRequest {
                target: "remote-win".into(),
                tool: "fs_read".into(),
                arguments: serde_json::json!({}),
                timeout_ms: None,
                confirm: true,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AgentControlError::Internal(_)), "{err}");
        assert_eq!(control.used_today(), 0, "写盘失败必须回滚内存用量");
        assert!(control.pending_args.lock().unwrap().is_empty());
        assert!(
            control.tasks.lock().unwrap().tasks.is_empty(),
            "用量写盘失败时不应插入半成品任务"
        );
    }
}
