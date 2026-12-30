//! 真实可起服的专用中继服务（M6 生产接线）。
//!
//! # 装配顺序（`RelayServer::start`）
//!
//! 1. `keystore::load_or_generate_keys`：身份 / 隧道密钥持久化，重启恢复同一 `NodeId`；
//! 2. `Router::new` → `set_capabilities(CAP_RELAY)`：本地签名描述符发布 `CAP_RELAY`；
//! 3. `set_ingress_filter(RelayAdmission)`：**任何入站帧在处理前先过准入**，
//!    业务帧零豁免地走 `manager.forward()`；
//! 4. `UdpHub::bind(listen)`：绑定真实 UDP socket，为 seeds 建 `link_to` + `add_link`；
//! 5. 入站发现任务：`incoming` → `Router::add_link(peer, HubLink)`；
//! 6. RelayMgmt 状态机任务：从 `data_rx` 读本地交付的 0x06 帧，
//!    [`crate::mgmt::handle_relay_message`] 处理并回帧；
//! 7. 每 1s `manager.expire()` 摘除心跳超时会话。
//!
//! # 回帧路径
//!
//! 新注册节点尚未进入 Gossip 表，Dijkstra 转发表查不到它。这里用
//! `Router::set_path_overrides({node_id: node_id})` 把回帧的下一跳强制指向该
//! 直连邻居；`Router::send_frame` 由 `next_hop` 优先查覆盖表，再经 `links[node_id]`
//! 里的 `HubLink` 发回其源 socket 地址。`Disconnect` 时移除对应覆盖。
//! （另一种方案是维护 `NodeId → SocketAddr` 用 `hub.link_to` 直发，本实现选覆盖表，
//! 因为它复用 Router 的统一发送路径、不改路由层。）
//!
//! # 安全与诚实边界
//!
//! - **无 TUN / 无 `spawn_engine` / 绝不解密**：中继不创建虚拟网卡、不启动数据面流水线、
//!   不持有任何端到端会话密钥；发往本节点的非 0x06 本地交付帧一律丢弃并记日志。
//! - **先准入再转发**：由 `RelayAdmission` 保证，未认证 / 超限的业务帧在
//!   `Router::process_frame` 之前就被丢弃并计入 `ingress_dropped()`。
//! - 控制帧（`RelayMgmt` / `Gossip` / `Ping`）为解除注册死锁与保证 mesh 收敛必须放行，
//!   但按源限速（P5.1 [`crate::admission::ControlRateLimiter`]，默认 100 pkt/s + 64 KiB/s）；
//!   盲中继 0x06 管理帧限速见 `room::run_pump`。
//! - `set_path_overrides` 是整表替换，故本任务维护一份累计 map；过期（心跳超时）
//!   会话的覆盖项不会自动清除，仅 `Disconnect` 会移除——残留项只会导致向已无链路的
//!   邻居静默丢包，不影响安全。
//! - Windows 下密钥文件通过 `icacls` 收紧为显式 DACL（当前用户 / Administrators / SYSTEM），
//!   Unix 下为 0600（见 `keystore` 模块头）。
//!
//! # WSS 入站（P4.1 遗留补齐）
//!
//! UDP 被阻断的节点无法把首帧送进中继。`RelayServerConfig::ws_listen` 让中继额外开
//! 一个 **TLS/WebSocket 端口**接受节点主动拨号，服务端链路与 UDP 链路走**同一**
//! `Router::try_add_link` 与**同一** `RelayAdmission`（控制帧限速、业务帧零豁免全部照旧）。
//!
//! - 握手完成后先读首帧取 `Header::src`（与 `UdpHub` 入站发现同纪律），再 `push_back`
//!   把该帧放回队首交给 `recv_loop`，因此 `Register` 不会被吞掉；
//! - 回帧路径不变：`run_mgmt_loop` 的 `path_overrides` 按 `NodeId` 记录，与链路是 UDP 还是
//!   WSS 无关；
//! - 首帧的源 ID 不是身份证明；同一 `NodeId` 已有链路时保留现有链路；
//! - TLS 只是**伪装层**：中继仍然绝不解密、不持有会话密钥，身份由端到端 Noise 承担；
//! - 证书 / 私钥由运维自备（与节点 `[[ws_listen]]` 同约定），程序不自动生成；
//! - 盲中继（`--relay-only`）**不支持** WSS：其房间 pump 按真实 UDP 源地址工作，
//!   配置阶段即 fail-closed 拒绝；盲中继的 TCP 入站走 `tcp_listen`（房间 pump 独立融合）。

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{decode_frame, decode_msg, MessageType, NodeId, RelayMessage};
use mobihop_routing::{Router, CAP_RELAY};
use mobihop_transport::ws::{ServerWsLink, WsListener};
use mobihop_transport::{PeerLink, TcpLink, UdpHub};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::admission::RelayAdmission;
use crate::error::RelayError;
use crate::keystore::load_or_generate_keys;
use crate::manager::{RelayConfig, RelaySessionManager, RelaySnapshot};
use crate::mgmt::{encode_relay_reply, handle_relay_message, relay_message_node};
use crate::room::BlindRuntime;

/// 静态 seed 邻居（`<addr>=<16 位十六进制 NodeId>`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelaySeed {
    pub addr: SocketAddr,
    pub node_id: NodeId,
}

impl RelaySeed {
    /// 解析 `127.0.0.1:51820=0102030405060708` 形式。
    pub fn parse(text: &str) -> Result<Self, RelayError> {
        let (addr, hex) = text.split_once('=').ok_or_else(|| {
            RelayError::InvalidConfig("seed 格式应为 <addr>=<16 位十六进制 NodeId>".into())
        })?;
        let addr = addr
            .parse::<SocketAddr>()
            .map_err(|e| RelayError::InvalidConfig(format!("seed 地址非法: {e}")))?;
        Ok(Self {
            addr,
            node_id: parse_node_id_hex(hex)?,
        })
    }
}

fn parse_node_id_hex(hex: &str) -> Result<NodeId, RelayError> {
    if hex.len() != 16 || !hex.is_ascii() {
        return Err(RelayError::InvalidConfig(
            "NodeId 必须为 16 位十六进制字符".into(),
        ));
    }
    let mut out = [0u8; 8];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| RelayError::InvalidConfig(format!("NodeId 含非法字符: {e}")))?;
    }
    Ok(NodeId(out))
}

/// WSS 入站监听配置（P4.1）：UDP 被阻断的节点可用 `wss://` 主动拨号到中继。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayWsListen {
    /// TCP 监听地址（端口 0 由内核分配，实际地址见 `RelayServer::ws_addrs`）。
    pub addr: SocketAddr,
    /// PEM 证书链（运维自备，程序不自动生成）。
    pub cert: PathBuf,
    /// PEM 私钥。
    pub key: PathBuf,
}

impl RelayWsListen {
    pub fn new(addr: SocketAddr, cert: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Self {
        Self {
            addr,
            cert: cert.into(),
            key: key.into(),
        }
    }
}

/// 中继服务配置。
#[derive(Clone, Debug)]
pub struct RelayServerConfig {
    /// UDP 监听地址（端口 0 由内核分配，实际地址见 `RelayServer::local_addr`）。
    pub listen: SocketAddr,
    /// 密钥持久化目录。
    pub data_dir: PathBuf,
    /// 静态 seed 邻居。
    pub seeds: Vec<RelaySeed>,
    /// 会话准入配置（令牌 / 配额 / 限速 / 心跳超时 / 会话上限）。
    pub admission: RelayConfig,
    /// 可选 TCP 入站监听地址（与 UDP 同端口或独立端口；令牌模式与盲模式均支持）。
    pub tcp_listen: Option<SocketAddr>,
    /// WSS 入站监听（可选；盲中继不支持）。
    pub ws_listen: Vec<RelayWsListen>,
}

impl RelayServerConfig {
    pub fn new(listen: SocketAddr, data_dir: impl Into<PathBuf>, token: impl Into<String>) -> Self {
        Self {
            listen,
            data_dir: data_dir.into(),
            seeds: Vec::new(),
            admission: RelayConfig::new(token),
            tcp_listen: None,
            ws_listen: Vec::new(),
        }
    }

    pub fn with_seed(mut self, seed: RelaySeed) -> Self {
        self.seeds.push(seed);
        self
    }

    pub fn with_tcp_listen(mut self, addr: SocketAddr) -> Self {
        self.tcp_listen = Some(addr);
        self
    }

    pub fn with_ws_listen(mut self, ws: RelayWsListen) -> Self {
        self.ws_listen.push(ws);
        self
    }

    pub fn with_admission(mut self, admission: RelayConfig) -> Self {
        self.admission = admission;
        self
    }

    /// 运行模式（令牌 / 盲中继），真值来自 `admission`。
    pub fn mode(&self) -> crate::manager::RelayMode {
        self.admission.mode()
    }

    /// 是否盲中继（`--relay-only`）。
    pub fn is_blind(&self) -> bool {
        self.admission.is_blind()
    }

    pub fn validate(&self) -> Result<(), RelayError> {
        self.admission.validate()?;
        if self.data_dir.as_os_str().is_empty() {
            return Err(RelayError::InvalidConfig("data-dir 不得为空".into()));
        }
        if !self.ws_listen.is_empty() && self.admission.is_blind() {
            return Err(RelayError::InvalidConfig(
                "盲中继（--relay-only）暂不支持 WSS 入站：房间 pump 按真实 UDP 源地址工作".into(),
            ));
        }
        for ws in &self.ws_listen {
            if ws.cert.as_os_str().is_empty() || ws.key.as_os_str().is_empty() {
                return Err(RelayError::InvalidConfig(
                    "WSS 监听的 cert / key 不能为空（证书由运维自备，不自动生成）".into(),
                ));
            }
        }
        Ok(())
    }
}

/// 已启动的中继服务句柄。持有后台任务，drop 前请调用 `shutdown()`。
pub struct RelayServer {
    router: Router,
    manager: Arc<StdMutex<RelaySessionManager>>,
    node_id: NodeId,
    local_addr: SocketAddr,
    /// 实际绑定的 TCP 监听地址（未配置为 `None`；端口 0 时为内核分配值）。
    tcp_addr: Option<SocketAddr>,
    /// 实际绑定的 WSS 监听地址（端口 0 时为内核分配值）。
    ws_addrs: Vec<SocketAddr>,
    hub: Arc<UdpHub>,
    tasks: Vec<JoinHandle<()>>,
    /// 盲中继运行时（令牌模式为 `None`）。
    blind: Option<BlindRuntime>,
}

impl RelayServer {
    /// 绑定真实 UDP socket 并启动全部后台任务。
    ///
    /// - 令牌模式（默认）：M6 生产接线，行为与既有实现一致。
    /// - 盲模式（`--relay-only`）：按房间标签准入，每房间一套 Router（ADR-0009）。
    pub async fn start(config: RelayServerConfig) -> Result<Self, RelayError> {
        config.validate()?;
        let (identity, tunnel) = load_or_generate_keys(&config.data_dir)?;
        let node_id = identity.node_id();
        let identity_bytes = identity.to_bytes();
        let tunnel_bytes = tunnel.to_bytes();

        let manager = Arc::new(StdMutex::new(RelaySessionManager::new(
            config.admission.clone(),
        )?));

        let (router, data_rx) = Router::new(
            IdentityKey::from_bytes(&identity_bytes),
            TunnelKey::from_bytes(tunnel_bytes),
        )
        .map_err(|e| RelayError::Server(format!("Router::new: {e}")))?;
        router
            .set_capabilities(CAP_RELAY)
            .await
            .map_err(|e| RelayError::Server(format!("set_capabilities: {e}")))?;

        let (hub, incoming) = UdpHub::bind(config.listen)
            .await
            .map_err(|e| RelayError::Server(format!("UdpHub::bind: {e}")))?;
        let local_addr = hub
            .local_addr()
            .map_err(|e| RelayError::Server(format!("local_addr: {e}")))?;
        let hub = Arc::new(hub);

        // 可选 TCP 入站监听（令牌模式与盲模式均支持；fail-closed：显式配置却绑定失败则报错）。
        let (tcp_listener, tcp_addr) = match config.tcp_listen {
            Some(addr) => {
                let listener = TcpListener::bind(addr)
                    .await
                    .map_err(|e| RelayError::Server(format!("TCP 监听 {addr} 初始化失败: {e}")))?;
                let bound = listener
                    .local_addr()
                    .map_err(|e| RelayError::Server(format!("TCP local_addr: {e}")))?;
                tracing::info!(addr = %bound, "中继 TCP 入站监听就绪（32B 线速分帧，绝不解密）");
                (Some(listener), Some(bound))
            }
            None => (None, None),
        };

        if config.admission.is_blind() {
            if !config.seeds.is_empty() {
                tracing::warn!(
                    seeds = config.seeds.len(),
                    "盲中继模式忽略 --seed（房间成员由 Register 动态登记）"
                );
            }
            // 帧副本通道：首帧 Register 决定房间，随后复用同一 UdpHub PeerEntry 建链。
            //
            // ISS-P2-08：用**有界 + 帧类型过滤**的观察通道（满则丢帧并计数），
            // 避免入站洪泛把无界队列撑爆（盲中继对每个未知包都要看一眼）。
            // 只复制 0x06 RelayMgmt 帧：垃圾业务帧不占队列，注册/心跳不会被挤掉。
            let inbound = hub.observe_incoming_bounded_filtered(|header| {
                header
                    .map(|h| h.msg_type == MessageType::RelayMgmt)
                    .unwrap_or(false)
            });
            // `incoming` 通道必须保持被消费：`UdpHub` 在其发送失败时会退出分解循环，
            // 盲模式不需要它来建链（房间链路由 pump 用 `link_to(addr)` 复用 PeerEntry），
            // 但仍必须有人收，否则第二个客户端的首帧起就再也收不到。
            let mut drain = incoming;
            let drain_task = tokio::spawn(async move { while drain.recv().await.is_some() {} });
            let blind = BlindRuntime::start_with_tcp(
                Arc::clone(&manager),
                identity_bytes,
                tunnel_bytes,
                node_id,
                Arc::clone(&hub),
                inbound,
                tcp_listener,
            )
            .await?;
            tracing::info!(
                %node_id,
                %local_addr,
                ?tcp_addr,
                profile = crate::RELAY_PROFILE,
                "零知识盲中继已启动（--relay-only / 无令牌 / 无 TUN / 绝不解密）"
            );
            return Ok(Self {
                router,
                manager,
                node_id,
                local_addr,
                tcp_addr,
                ws_addrs: Vec::new(),
                hub,
                tasks: vec![drain_task],
                blind: Some(blind),
            });
        }

        // ---- 令牌模式（M6 原接线，逐字节保持）----
        // P5.1：控制帧限速阈值来自配置（默认 100 pkt/s + 64 KiB/s per 源地址）。
        let control_limits = manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config()
            .control_limits;
        let admission =
            RelayAdmission::new(Arc::clone(&manager)).with_control_limits(control_limits);
        router.set_ingress_filter(Arc::new(admission));

        // P4.1：WSS 入站监听（UDP 被阻断的节点靠它把首帧送进来）。
        // 监听失败 ⇒ 启动失败（fail-closed：配置了证书却监听不起来，静默降级会误导运维）。
        let mut ws_addrs = Vec::with_capacity(config.ws_listen.len());
        let mut listeners = Vec::new();
        for ws in &config.ws_listen {
            let listener = WsListener::bind(ws.addr, &ws.cert, &ws.key)
                .await
                .map_err(|e| RelayError::Server(format!("WSS 监听 {} 初始化失败: {e}", ws.addr)))?;
            let bound = listener.local_addr();
            ws_addrs.push(bound);
            tracing::info!(
                addr = %bound,
                cert = %ws.cert.display(),
                "中继 WSS 入站监听就绪（TLS 仅伪装层；中继仍绝不解密）"
            );
            listeners.push(listener);
        }

        for seed in &config.seeds {
            let link = hub.link_to(seed.addr).await;
            router
                .add_link(seed.node_id, Arc::new(link))
                .await
                .map_err(|e| RelayError::Server(format!("add seed link: {e}")))?;
            tracing::info!(seed = %seed.node_id, addr = %seed.addr, "已添加 seed 链路");
        }

        // 所有可能失败的绑定/配置完成后再启动监听任务，避免启动失败仍占端口。
        let mut tasks = Vec::with_capacity(5 + listeners.len());
        if let Some(tcp_listener) = tcp_listener {
            tasks.push(tokio::spawn(run_tcp_accept_loop(
                tcp_listener,
                router.clone(),
            )));
        }
        for listener in listeners {
            tasks.push(tokio::spawn(run_ws_accept_loop(listener, router.clone())));
        }

        // 入站链路发现：UdpHub 从首帧 32B 头解析 src，未建链则 add_link。
        {
            let router = router.clone();
            let mut incoming = incoming;
            tasks.push(tokio::spawn(async move {
                while let Some((peer, link)) = incoming.recv().await {
                    if let Err(e) = router.try_add_link(peer, Arc::new(link)).await {
                        tracing::warn!(%peer, error = %e, "入站链路添加失败");
                    }
                }
            }));
        }

        // RelayMgmt 状态机：读本地交付的 0x06 帧，处理后回帧。
        {
            let router = router.clone();
            let manager = Arc::clone(&manager);
            tasks.push(tokio::spawn(async move {
                run_mgmt_loop(router, data_rx, manager, node_id).await;
            }));
        }

        // 心跳超时摘除（每 1s）。
        {
            let expire_manager = Arc::clone(&manager);
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    let removed = expire_manager
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .expire();
                    if removed > 0 {
                        tracing::info!(count = removed, "心跳超时会话已摘除");
                    }
                }
            }));
            // P2.10 排查：**帧级**统计（每 10 s 一行，只打计数、绝不打载荷）。
            // 用来区分三种情况：「帧没到中继」/「到了但被拒」/「到了并转发」——
            // 这是定位「Init 到了、KeyMaterial 丢」的关键证据。
            let stats_manager = Arc::clone(&manager);
            // P2.10：中继自身的 Router 转发计数（中继会不会因「无下一跳」丢帧）。
            let stats_router = router.clone();
            tasks.push(tokio::spawn(async move {
                let mut stat_tick = tokio::time::interval(Duration::from_secs(10));
                loop {
                    stat_tick.tick().await;
                    let (rx_ok, rx_hs, deliver_drop) = stats_router.rx_counters();
                    let (relay_nr, relay_cache, relay_fwd) = stats_router.relay_counters();
                    let snap = stats_manager
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .snapshot();
                    tracing::info!(
                        rx_packets = snap.rx_packets,
                        tx_packets = snap.tx_packets,
                        rejected = snap.rejected_packets,
                        control_dropped = snap.control_dropped,
                        active_sessions = snap.active_sessions,
                        control_rx_packets = snap.control_rx_packets,
                        reject_parse = snap.reject_parse,
                        reject_not_authed = snap.reject_not_authed,
                        reject_heartbeat = snap.reject_heartbeat,
                        reject_rate = snap.reject_rate,
                        reject_dedup = snap.reject_dedup,
                        reject_route = snap.reject_route,
                        rx_ok = rx_ok,
                        rx_handshake = rx_hs,
                        deliver_dropped = deliver_drop,
                        relay_no_route = relay_nr,
                        relay_cache = relay_cache,
                        relay_forwarded = relay_fwd,
                        "中继帧统计"
                    );
                }
            }));
        }

        tracing::info!(
            %node_id,
            %local_addr,
            profile = crate::RELAY_PROFILE,
            "专用中继已启动（无 TUN / 先准入再转发 / 绝不解密）"
        );
        Ok(Self {
            router,
            manager,
            node_id,
            local_addr,
            tcp_addr,
            ws_addrs,
            hub,
            tasks,
            blind: None,
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 实际绑定的 TCP 监听地址（未配置为 `None`）。
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// 实际绑定的 WSS 监听地址（未配置则为空）。
    pub fn ws_addrs(&self) -> &[SocketAddr] {
        &self.ws_addrs
    }

    pub fn router(&self) -> &Router {
        &self.router
    }

    pub fn manager(&self) -> Arc<StdMutex<RelaySessionManager>> {
        Arc::clone(&self.manager)
    }

    /// 是否盲中继（`--relay-only`）。
    pub fn is_blind(&self) -> bool {
        self.blind.is_some()
    }

    /// K12/U-30：房间 Router 的转发计数（无房间 / 令牌模式返回空）。
    ///
    /// 返回值每项：`(tag_prefix, ingress_dropped, relay_entry, relay_ttl_dropped, ...)`。
    #[allow(clippy::type_complexity)]
    pub fn room_router_stats(&self) -> Vec<(String, u64, u64, u64, u64, u64, u64, u64)> {
        match &self.blind {
            Some(blind) => blind.room_router_stats(),
            None => Vec::new(),
        }
    }

    /// 按房间聚合的观测快照（令牌模式为空）。
    pub fn room_snapshots(&self) -> Vec<crate::manager::RoomSnapshot> {
        match &self.blind {
            Some(blind) => blind.room_snapshots(),
            None => Vec::new(),
        }
    }

    /// 当前活跃房间数（令牌模式为 0）。
    pub fn room_count(&self) -> usize {
        self.blind.as_ref().map(|b| b.room_count()).unwrap_or(0)
    }

    /// 指定房间是否有已建链的成员（盲模式观测 / 单测）。
    pub async fn room_has_member(&self, tag: crate::session::RoomTag, node: NodeId) -> bool {
        match &self.blind {
            Some(blind) => blind.room_has_member(tag, node).await,
            None => false,
        }
    }

    pub fn snapshot(&self) -> RelaySnapshot {
        self.manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    /// 停机：中止后台任务、清除准入钩子与路径覆盖。
    pub async fn shutdown(mut self) {
        self.router.shutdown();
        // 中止后**等待任务真正退出**（abort 只是发出取消信号）。
        for task in &self.tasks {
            task.abort();
        }
        let tasks = std::mem::take(&mut self.tasks);
        for task in tasks {
            let _ = task.await;
        }
        if let Some(blind) = self.blind {
            blind.shutdown().await;
        }
        self.router.shutdown_and_wait().await;
        self.router.set_path_overrides(HashMap::new()).await;
        self.hub.stop_demux().await;
        tracing::info!(node_id = %self.node_id, "专用中继已停机");
    }
}

/// 前台运行中继：装配后等待 `shutdown` future（CLI 传 `ctrl_c`），停机时清理。
pub async fn run_relay(
    config: RelayServerConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), RelayError> {
    let server = RelayServer::start(config).await?;
    shutdown.await;
    server.shutdown().await;
    Ok(())
}

/// TCP 入站接受循环：每个连接独立读取首帧识别 `Header::src` 并接入 Router。
async fn run_tcp_accept_loop(listener: TcpListener, router: Router) {
    let mut pending = tokio::task::JoinSet::new();
    loop {
        while pending.try_join_next().is_some() {}
        match listener.accept().await {
            Ok((stream, _)) => {
                let router = router.clone();
                pending.spawn(adopt_tcp_inbound(stream, router));
            }
            Err(e) => {
                tracing::warn!(error = %e, "中继 TCP 接受连接失败（继续监听）");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn adopt_tcp_inbound(stream: TcpStream, router: Router) {
    let link = match TcpLink::from_stream(stream) {
        Ok(link) => link,
        Err(e) => {
            tracing::debug!(error = %e, "TCP 入站初始化失败");
            return;
        }
    };
    let first = match tokio::time::timeout(Duration::from_secs(5), link.recv()).await {
        Ok(Ok(frame)) => frame,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "TCP 入站首帧读取失败/连接关闭");
            return;
        }
        Err(_) => {
            tracing::warn!("TCP 入站连接 5s 内无首帧，丢弃");
            return;
        }
    };
    let peer = match decode_frame(&first) {
        Ok((header, _)) => header.src,
        Err(e) => {
            tracing::warn!(error = %e, "TCP 入站首帧畸形，丢弃");
            return;
        }
    };
    link.push_back(first);
    match router.try_add_link(peer, Arc::new(link)).await {
        Ok(true) => tracing::info!(%peer, "TCP 入站链路已接入，业务流仍须中继准入"),
        Ok(false) => tracing::debug!(%peer, "保留已有链路"),
        Err(e) => tracing::warn!(%peer, error = %e, "TCP 入站链路接入失败"),
    }
}

/// WSS 入站接受循环（P4.1）：每个连接一个任务，互不阻塞。
///
/// 接受失败（TLS 握手错误 / 对端提前断开）只记日志并短暂退避，**不退出循环**：
/// 扫描或探测流量不得让中继失去后续真实连接。
async fn run_ws_accept_loop(listener: WsListener, router: Router) {
    let mut pending = tokio::task::JoinSet::new();
    loop {
        while pending.try_join_next().is_some() {}
        match listener.accept().await {
            Ok(link) => {
                let router = router.clone();
                pending.spawn(adopt_ws_inbound(link, router));
            }
            Err(e) => {
                tracing::warn!(error = %e, "中继 WSS 接受连接失败（继续监听）");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// 把一条刚握手的 WSS 连接接入 Router。
///
/// 与 `UdpHub` 入站发现同纪律：先读首帧取 `Header::src`，再 `push_back` 放回队首，
/// 因此首帧（通常是 `Register`）仍会经 `recv_loop` 进入 `RelayMgmt` 状态机，
/// 不会被「只为拿 NodeId」而吞掉。
///
/// 首帧只用于发现。已有链路（包括并发注册的 UDP 通路）不可由入站连接抢占。
async fn adopt_ws_inbound(link: ServerWsLink, router: Router) {
    let first = match tokio::time::timeout(Duration::from_secs(5), link.recv()).await {
        Ok(Ok(frame)) => frame,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "WSS 入站首帧读取失败/连接关闭");
            return;
        }
        Err(_) => {
            tracing::warn!("WSS 入站连接 5s 内无首帧，丢弃");
            return;
        }
    };
    let peer = match decode_frame(&first) {
        Ok((header, _)) => header.src,
        Err(e) => {
            tracing::warn!(error = %e, "WSS 入站首帧畸形，丢弃");
            return;
        }
    };
    link.push_back(first);
    match router.try_add_link(peer, Arc::new(link)).await {
        Ok(true) => tracing::info!(%peer, "WSS 入站链路已接入，业务流仍须中继准入"),
        Ok(false) => tracing::debug!(%peer, "保留已有链路"),
        Err(e) => tracing::warn!(%peer, error = %e, "WSS 入站链路接入失败"),
    }
}

/// RelayMgmt 本地交付帧驱动。
///
/// 每帧先校验 32B 头与载荷长度（由 `decode_frame` 完成），再要求
/// 消息内 `node_id` 与帧头 `src` 一致（防冒名注册）；不合规直接丢弃。
async fn run_mgmt_loop(
    router: Router,
    mut data_rx: mpsc::Receiver<Bytes>,
    manager: Arc<StdMutex<RelaySessionManager>>,
    self_id: NodeId,
) {
    let mut counter = 0u64;
    let mut overrides: HashMap<NodeId, NodeId> = HashMap::new();

    while let Some(frame) = data_rx.recv().await {
        let Ok((header, payload)) = decode_frame(&frame) else {
            continue;
        };
        if header.msg_type != MessageType::RelayMgmt {
            // 中继没有会话，发往本节点的业务帧一律丢弃（绝不解密）。
            tracing::debug!(
                msg_type = ?header.msg_type,
                "非 RelayMgmt 本地交付帧丢弃"
            );
            continue;
        }
        let Ok(msg) = decode_msg::<RelayMessage>(payload) else {
            tracing::debug!("畸形 RelayMgmt 载荷丢弃");
            continue;
        };
        let declared = relay_message_node(&msg);
        if declared != header.src {
            tracing::warn!(%declared, src = %header.src, "RelayMgmt node_id 与帧源不符，丢弃");
            continue;
        }
        let peer = header.src;

        // 回帧路径覆盖：新节点尚未进 Gossip 表 → 强制下一跳为该直连邻居。
        if overrides.insert(peer, peer).is_none() {
            router.set_path_overrides(overrides.clone()).await;
        }
        tracing::debug!(
            %peer,
            overrides = ?overrides,
            "中继管理帧：已登记回帧下一跳"
        );

        // 锁内只做纯内存状态机判定，绝不跨 await 持锁。
        let mut reply = {
            let mut guard = manager.lock().unwrap_or_else(|e| e.into_inner());
            handle_relay_message(&mut guard, &msg)
        };
        if matches!(
            reply,
            Some(RelayMessage::AuthAccept { .. } | RelayMessage::Stats { .. })
        ) {
            if let Some(addr) = router
                .current_link(peer)
                .await
                .and_then(|link| link.peer_addr())
            {
                reply = crate::mgmt::attach_observed_addr(reply, addr);
            }
        }

        // 上报 / 断开类消息只记日志，绝不回显令牌。
        match &msg {
            RelayMessage::Disconnect { .. } => {
                overrides.remove(&peer);
                router.set_path_overrides(overrides.clone()).await;
                tracing::info!(%peer, "节点主动断开");
            }
            RelayMessage::ErrorReport { reason, detail, .. } => {
                tracing::warn!(%peer, ?reason, %detail, "节点上报错误");
            }
            RelayMessage::Stats { stats, .. } => {
                tracing::debug!(%peer, ?stats, "节点上传统计");
            }
            _ => {}
        }

        if let Some(reply) = reply {
            counter = counter.wrapping_add(1);
            match encode_relay_reply(self_id, peer, counter, &reply) {
                Ok(wire) => {
                    if let Err(e) = router.send_frame(Bytes::from(wire)).await {
                        tracing::warn!(%peer, error = %e, "RelayMgmt 回帧发送失败");
                    }
                }
                Err(e) => tracing::warn!(%peer, error = %e, "RelayMgmt 回帧编码失败"),
            }
        }
    }
}
