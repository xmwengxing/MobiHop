//! Harmony H1：节点侧 Agent 运行句柄与上下文。
//!
//! **问题**：MCP 客户端（如 opencode / Claude Code）以 **stdio 子进程**的方式
//! 启动 MCP 服务器（`mobihop mcp-bridge`）。若 MCP 桥接与**数据面**分属两个进程，
//! 桥接就拿不到会话管理器 ⇒ **无法发送 `0x07` 帧** ⇒ 跨机智能体调用无法验收。
//!
//! **本模块的解法**（不引入 RPC 转发，避免第二条控制路径）：
//! 调用方在**启动节点之前**创建 [`AgentHandle`]，把它交给节点运行时；
//! 节点就绪后把 [`AgentContext`] 放进句柄；调用方 `await` 一下就能拿到
//! **会话管理器 + 拓扑视图 + 节点身份**，在**同一进程内**起 MCP 桥接。
//!
//! ```text
//!   ┌───────────────── 同一进程 ─────────────────┐
//!   │  mobihop up --agent-alias home-win11        │
//!   │    ├─ 数据面（TUN / 会话 / 0x07 收发）        │
//!   │    └─ MCP 桥接（stdio）                       │
//!   │         ↑ AgentContext.sessions.agent_send()  │
//!   └──────────────────────────────────────────────┘
//! ```
//!
//! 数据面**仍然只有一个主人**（节点进程）—— 不出现第二个 TUN、不冲突端口。

use std::sync::{Arc, OnceLock};

use mobihop_agent::mcp::McpBridge;
use mobihop_dataplane::{InboundAgentRpc, SessionManager};
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use tokio::sync::mpsc;

/// 节点侧的 Agent 运行时上下文 —— 交给进程内的 MCP 桥接 / 本地工具执行器。
#[derive(Clone)]
pub struct AgentContext {
    /// **出站接缝**：发送 `0x07 AgentRpcStream` 帧到目标节点。
    ///
    /// 也用于**回包**（收到远端请求后，把响应帧发回对端）。
    pub sessions: SessionManager,
    /// **拓扑视图**：发现**已宣告**智能体能力的节点（`tools/list` 聚合用）。
    pub router: Router,
    /// 本机节点 ID（作为调用方标识回传）。
    pub self_id: NodeId,
    /// 节点与控制 API / MCP 桥接**共享**的审计日志。
    ///
    /// 被调用方端点与调用方桥接写同一份日志，控制台才能看到真实的
    /// 「本机执行 + 跨机转发」记录（否则被调用方页面的审计永远是空的）。
    pub audit: Arc<mobihop_agent::audit::AuditLog>,
    /// 与远端入站端点**同一份**沙箱句柄（控制台保存沙箱策略后，进程内 MCP 桥的
    /// 本地工具调用与入站调用同时按新策略裁决）。
    pub sandbox: mobihop_agent::remote::LiveSandbox,
}

/// Agent 请求 / 响应通道容量（ISS-P2-08：不再用无界通道）。
///
///智能体 RPC 是低频控制流；容量足够缓冲一次突发，满时由数据面
/// [`mobihop_dataplane::sink`] 丢帧 + 计数，绝不阻塞解密流水线。
pub const AGENT_CHANNEL_CAP: usize = 512;

/// 节点侧 Agent 运行句柄。
///
/// 调用方创建 → 交给节点运行时（[`crate::node::run_with_agent`]）→
/// 节点就绪后 `context()` 可取回 [`AgentContext`]。
#[derive(Clone)]
pub struct AgentHandle {
    /// 入站智能体 RPC **请求**帧的投递端（交给数据面）。
    tx: mpsc::Sender<InboundAgentRpc>,
    /// 入站智能体 RPC **响应**帧的投递端（交给数据面）。
    tx_responses: mpsc::Sender<InboundAgentRpc>,
    /// 节点就绪后填充的上下文。
    ready: Arc<OnceLock<AgentContext>>,
    /// 控制台共用的 MCP 桥接器（P6.1）：节点先启动控制 API，调用方拿到
    /// `AgentContext` 后再把真实桥接器填进来（避免启动时序死锁）。
    bridge: Arc<OnceLock<Arc<McpBridge>>>,
    /// 「请求」通道的接收端（**由节点消费** —— 执行受限工具并回包）。
    requests: Arc<std::sync::Mutex<Option<mpsc::Receiver<InboundAgentRpc>>>>,
    /// 「响应」通道的接收端（**由调用方消费** —— 收取自己发出的请求的答复）。
    responses: Arc<std::sync::Mutex<Option<mpsc::Receiver<InboundAgentRpc>>>>,
}

impl Default for AgentHandle {
    /// 等价于 [`AgentHandle::new`]（两条通道：请求 / 响应）。
    fn default() -> Self {
        Self::new()
    }
}

impl AgentHandle {
    /// 创建句柄（**两条通道**：请求 / 响应）。
    ///
    /// **为什么是两条**：tokio 的 `mpsc` 通道**只有一个接收端**，
    /// 而「处理入站请求」与「收取出站响应」是**两个不同的消费者**。
    ///
    /// 接收端**不**在这里返回 —— 用 [`Self::take_requests`]（节点侧）与
    /// [`Self::take_responses`]（调用方侧）各自取走，避免所有权歧义。
    ///
    /// ```ignore
    /// let handle = AgentHandle::new();
    /// let mut responses = handle.take_responses().expect("响应通道");
    /// tokio::spawn(node::run_with_agent(config, handle.clone()));
    /// let ctx = handle.context().await.expect("节点就绪");
    /// // ctx.sessions.agent_send(dst, &frame)?;       // 发请求
    /// // while let Some(f) = responses.recv().await { } // 收响应
    /// ```
    pub fn new() -> Self {
        let (tx, rx_requests) = mpsc::channel::<InboundAgentRpc>(AGENT_CHANNEL_CAP);
        let (tx_responses, rx_responses) = mpsc::channel::<InboundAgentRpc>(AGENT_CHANNEL_CAP);
        Self {
            tx,
            tx_responses,
            ready: Arc::new(OnceLock::new()),
            bridge: Arc::new(OnceLock::new()),
            requests: Arc::new(std::sync::Mutex::new(Some(rx_requests))),
            responses: Arc::new(std::sync::Mutex::new(Some(rx_responses))),
        }
    }

    /// 取走「请求」通道的接收端（**只能取一次**；节点侧消费）。
    ///
    /// 节点运行时用它启动**被调用方**的智能体端点（执行工具 + 回包）。
    pub fn take_requests(&self) -> Option<mpsc::Receiver<InboundAgentRpc>> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// 取走「响应」通道的接收端（**只能取一次**；调用方消费）。
    pub fn take_responses(&self) -> Option<mpsc::Receiver<InboundAgentRpc>> {
        self.responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// 「响应」通道的投递端（节点内部用：交给数据面）。
    pub fn responses_tx(&self) -> mpsc::Sender<InboundAgentRpc> {
        self.tx_responses.clone()
    }

    /// 入站通道的投递端（节点内部用）。
    pub fn tx(&self) -> mpsc::Sender<InboundAgentRpc> {
        self.tx.clone()
    }

    /// 等待节点就绪并取回上下文。
    ///
    /// 节点尚未就绪时返回 `None`（例如节点启动失败）。
    pub async fn context(&self) -> Option<AgentContext> {
        self.ready.get().cloned()
    }

    /// 控制 API 的 MCP 桥接槽（节点启动时交给 `mhop-rpc`）。
    pub fn bridge_slot(&self) -> Arc<OnceLock<Arc<McpBridge>>> {
        self.bridge.clone()
    }

    /// 后置注入真实 MCP 桥接器（调用方在节点就绪后调用；只会成功一次）。
    pub fn set_bridge(&self, bridge: Arc<McpBridge>) {
        let _ = self.bridge.set(bridge);
    }

    /// 读取当前桥接器（控制 API 用；未注入时为 `None`）。
    pub fn bridge(&self) -> Option<Arc<McpBridge>> {
        self.bridge.get().cloned()
    }

    /// 节点就绪后填充上下文。
    ///
    /// 节点运行时在数据面装配完成后调用；**重复调用无效**（只填充一次）。
    /// 外部集成方（如自建宿主程序）也可调用 —— 但通常应改用
    /// [`crate::node::run_with_agent`]，由它自动填充。
    pub fn publish(&self, ctx: AgentContext) {
        let _ = self.ready.set(ctx);
    }
}

impl std::fmt::Debug for AgentContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentContext")
            .field("self_id", &self.self_id)
            .finish_non_exhaustive()
    }
}
