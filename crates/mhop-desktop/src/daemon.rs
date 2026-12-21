//! 桌面端与 `mhopd` 本地控制 API 的联动通道。
//!
//! 规范（`docs/本地控制接口、系统托盘与按需 GUI 控制台开发规范指令.md` §5.2）：
//! 托盘图标状态随 `mhopd` WebSocket 事件动态切换（正常连通 / AI 智能体正在跨机调用中 /
//! 待审批提醒）。
//!
//! 鉴权：浏览器与 Tauri 的 WebSocket 都无法自定义请求头，故使用 **Token 的 SHA-256 摘要**
//! 作为 `?token=` 查询参数（明文 Token 不进 URL、不进日志）。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use serde::Deserialize;
use tokio_tungstenite::tungstenite::Message;

use crate::token::TokenSource;

/// 桌面端连接状态（决定托盘图标与提示文字）。
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum LinkState {
    /// 未连接到 `mhopd`（守护进程未运行或端口未开）。
    #[default]
    Disconnected,
    /// 已连接，正常工作。
    Connected,
    /// AI 智能体正在跨机调用中。
    AgentCalling,
    /// 有待审批的高危命令。
    PendingApproval,
}

impl LinkState {
    /// 托盘提示文字（默认中文，兼容既有调用）。
    pub fn tooltip(&self) -> &'static str {
        self.tooltip_for(false)
    }

    /// 按语言返回托盘提示文字。
    pub fn tooltip_for(&self, is_en: bool) -> &'static str {
        match (self, is_en) {
            (LinkState::Disconnected, false) => "MobiHop · 未连接到守护进程",
            (LinkState::Connected, false) => "MobiHop · 已连接",
            (LinkState::AgentCalling, false) => "MobiHop · AI 智能体正在跨机调用",
            (LinkState::PendingApproval, false) => "MobiHop · 有待审批的命令",
            (LinkState::Disconnected, true) => "MobiHop · Daemon disconnected",
            (LinkState::Connected, true) => "MobiHop · Connected",
            (LinkState::AgentCalling, true) => "MobiHop · AI agent call in progress",
            (LinkState::PendingApproval, true) => "MobiHop · Approval pending",
        }
    }
}

/// 从 `mhopd` WebSocket 收到的事件（只需解析关心的几种）。
#[derive(Debug, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum WsEvent {
    Stats {
        #[serde(default, alias = "peers_up")]
        peers_up: usize,
        #[serde(default, alias = "peers_down")]
        peers_down: usize,
    },
    AgentCall {
        #[serde(default)]
        state: String,
    },
    Approval {
        #[serde(alias = "request_id")]
        request_id: String,
        /// 审批状态（`pending` / `approved` / `denied`）；旧服务端缺省 `pending`。
        #[serde(default = "default_approval_state")]
        state: String,
    },
    PeerState {
        #[serde(alias = "node_id")]
        node_id: String,
        #[serde(default)]
        up: bool,
    },
}

fn default_approval_state() -> String {
    "pending".into()
}

/// 联动状态（供托盘读取）。
#[derive(Clone, Debug, Default)]
pub struct LinkSnapshot {
    pub state: LinkState,
    pub peers_up: usize,
    pub peers_down: usize,
    /// 是否收到过真实统计；未收到时零值不代表在线设备为零。
    pub stats_received: bool,
    /// 最近一次智能体调用的描述（托盘提示用）。
    pub last_agent_call: Option<String>,
    /// 最近一次审批请求 ID。
    pub pending_approval: Option<String>,
}

/// 与 `mhopd` 的联动句柄。
pub struct DaemonLink {
    snapshot: Arc<Mutex<LinkSnapshot>>,
    /// 本地控制 API 地址（默认回环 19900，与 mhop-rpc::DEFAULT_LISTEN 一致）。
    pub api_base: String,
}

impl DaemonLink {
    /// 创建联动句柄。
    pub fn new(api_base: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            snapshot: Arc::new(Mutex::new(LinkSnapshot::default())),
            api_base: api_base.into(),
        })
    }

    /// 当前快照。
    pub fn snapshot(&self) -> LinkSnapshot {
        let guard = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }

    /// WebSocket URL（含 Token 摘要）。
    pub fn ws_url(&self, token_digest: &str) -> String {
        let base = self
            .api_base
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/');
        format!("ws://{base}/api/v1/ws?token={token_digest}")
    }

    /// 应用一条事件到快照（返回状态是否发生变化，供托盘决定是否换图标）。
    pub fn apply(&self, event: WsEvent) -> bool {
        let mut snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        let before = snap.state.clone();
        match event {
            WsEvent::Stats {
                peers_up,
                peers_down,
            } => {
                snap.peers_up = peers_up;
                snap.peers_down = peers_down;
                snap.stats_received = true;
                // 统计事件不代表异常；保持当前高优先级状态不变。
                if before == LinkState::Disconnected {
                    snap.state = LinkState::Connected;
                }
            }
            WsEvent::AgentCall { state } => {
                snap.last_agent_call = Some(state.clone());
                if state == "running" && snap.state != LinkState::PendingApproval {
                    snap.state = LinkState::AgentCalling;
                } else if snap.state == LinkState::AgentCalling {
                    snap.state = LinkState::Connected;
                }
            }
            WsEvent::Approval { request_id, state } => {
                // A-7：决定事件不得再把托盘推回「有待审批」—— 只有挂起才置位，
                // 且只清除**当前挂起的那一条**（不误清别的审批）。
                if state == "pending" || state.is_empty() {
                    snap.pending_approval = Some(request_id);
                    snap.state = LinkState::PendingApproval;
                } else if snap.pending_approval.as_deref() == Some(request_id.as_str()) {
                    snap.pending_approval = None;
                    if snap.state == LinkState::PendingApproval {
                        snap.state = LinkState::Connected;
                    }
                }
            }
            WsEvent::PeerState { node_id, up } => {
                // 节点上下线仅作展示，不改变托盘状态机。
                let _ = (node_id, up);
            }
        }
        before != snap.state
    }

    /// 标记为断开（连接失败或中断）。
    pub fn mark_disconnected(&self) {
        let mut snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        snap.state = if snap.pending_approval.is_some() {
            LinkState::PendingApproval
        } else {
            LinkState::Disconnected
        };
        snap.peers_up = 0;
        snap.peers_down = 0;
        snap.stats_received = false;
        snap.last_agent_call = None;
    }

    /// WebSocket 已建立但尚未收到首条统计：连接已恢复，设备数仍未知。
    pub fn mark_connected(&self) {
        let mut snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        if snap.state == LinkState::Disconnected {
            snap.state = LinkState::Connected;
        }
    }

    /// 审批队列回读为空时清除旧事件状态。API 读取失败时不得调用。
    pub fn clear_pending_approval(&self) {
        let mut snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        if snap.state == LinkState::PendingApproval {
            snap.state = LinkState::Connected;
        }
        snap.pending_approval = None;
    }
}

/// 当前可用的 Token 摘要（每次重连重算：服务可能晚于托盘启动，也可能已轮换
/// `mhop-rpc.token`，ISS-P1-13③）。
pub fn link_token_digest(tokens: &TokenSource) -> String {
    tokens
        .token()
        .as_deref()
        .map(mhop_rpc::auth::token_digest)
        .unwrap_or_default()
}

/// 后台任务：持续连接 `mhopd` WebSocket，断线自动重连；Token 轮换后下一次连接生效。
///
/// `on_change` 在托盘状态变化时被调用（用于换提示 / 联动状态）。
pub async fn run_link(
    link: Arc<DaemonLink>,
    tokens: TokenSource,
    on_change: impl Fn(LinkState) + Send + 'static,
) {
    run_link_with_backoff(link, tokens, Duration::from_secs(3), on_change).await
}

/// `run_link` 的可测版本（重连退避可注入，便于单测不睡 3 秒）。
pub async fn run_link_with_backoff(
    link: Arc<DaemonLink>,
    tokens: TokenSource,
    reconnect_delay: Duration,
    on_change: impl Fn(LinkState) + Send + 'static,
) {
    loop {
        let digest = link_token_digest(&tokens);
        let url = link.ws_url(&digest);
        match tokio_tungstenite::connect_async(&url).await {
            Ok((mut ws, _)) => {
                link.mark_connected();
                on_change(link.snapshot().state);
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let Ok(event) = serde_json::from_str::<WsEvent>(&text) else {
                        continue;
                    };
                    if link.apply(event) {
                        on_change(link.snapshot().state);
                    }
                }
                link.mark_disconnected();
                on_change(link.snapshot().state);
            }
            Err(_) => {
                link.mark_disconnected();
                on_change(link.snapshot().state);
            }
        }
        // 断线重连退避（默认 3s，避免空转）。
        tokio::time::sleep(reconnect_delay).await;
    }
}
