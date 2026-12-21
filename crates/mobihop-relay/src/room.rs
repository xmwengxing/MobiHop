//! 盲中继房间运行时（ADR-0009）：**每房间一套 Router**，隔离由构造保证。
//!
//! # 为什么按房间建 Router
//!
//! 中继自身的本地描述符会经 Gossip 扩散给邻居。若所有房间共用一套 Router，
//! 它的描述符会把**所有**房间的邻居 NodeId 混在一起，跨房间泄露成员关系
//! （违反 ADR-0009 §隔离）。改为每房间独立 Router 后，每个房间的描述符只含
//! 本房间邻居；房间之间没有任何共享的 LSDB / 链路 / 转发表。
//!
//! # 分层
//!
//! | 层 | 职责 |
//! | --- | --- |
//! | [`BlindRuntime`] | 全局：监听 `UdpHub` 的观察通道、驱动 0x06 管理面、房间生命周期、广播扇出 |
//! | [`RoomRuntime`] | 单房间：复用既有 [`Router`]（准入钩子 [`BlindAdmission`] 已装配） |
//!
//! # 管理面为什么在 Router 之外
//!
//! 盲中继的 `Register` 到达时还不知道房间（首帧），而 Router 的链路必须先知道邻居
//! NodeId 才能建链。这里监听 `UdpHub::observe_incoming` 的**帧副本**：
//! 解码 `Register` → 定房间 → 建/取房间 Router → `add_link`（复用同一个 `UdpHub`
//! `PeerEntry`，不为房间另开 socket）。之后所有 0x06 帧也由这里统一处理，
//! 房间 Router 的准入钩子明确丢弃 0x06，避免同一帧被两处状态机重复处理。
//!
//! # 诚实边界
//!
//! - 房间 Router 由 [`Router::new`] 创建。**空房回收时必须调用 [`Router::shutdown`]**：
//!   routing 层的维护任务（200ms tick）此前没有公开出口，房间被驱逐后任务仍永久空转
//!   （ISS-P2-09 / AUD-REL-01：每驱逐一个房间泄漏一个协程）。现在 routing 侧补了
//!   `Router::shutdown()`，且维护任务只持有 `Weak<Inner>`，最后一个句柄消失即退出。
//!   `max_rooms` 仍限制同时常驻的房间数。
//! - 节点地址在**注册时**绑定；换房 / NAT 端口变化需重新注册（旧会话到期后允许换地址）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{decode_frame, decode_msg, MessageType, NodeId, RelayMessage, RelayReason};
use mobihop_routing::{Router, CAP_RELAY};
use mobihop_transport::{BoxFuture, LinkTransportKind, PeerLink, TcpLink, TransportError, UdpHub};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::admission::{
    BlindAdmission, ControlLimitConfig, ControlRateLimiter, ControlVerdict, RoomBroadcast,
};
use crate::error::RelayError;
use crate::manager::{RelaySessionManager, RoomSnapshot};
use crate::mgmt::{
    attach_observed_addr, encode_relay_reply, handle_relay_message_blind, relay_message_node,
};
use crate::session::{room_tag_prefix, RoomTag};

/// 管理面驱动的 tick：与既有中继一致，每 1s 摘除心跳超时会话并回收空房。
const JANITOR_INTERVAL: Duration = Duration::from_secs(1);
/// H0-3：房间广播队列容量。满时丢广播并计数（绝不阻塞准入热路径）。
const ROOM_BROADCAST_CAP: usize = 4096;
/// H0-3：房间广播因队列满而丢弃的帧数（进程级）。
static BROADCAST_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// H0-3：记一次房间广播丢弃（由准入钩子在 `try_send` 失败时调用）。
pub(crate) fn record_broadcast_drop() {
    use std::sync::atomic::Ordering;
    let n = BROADCAST_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
    // 只计数不打日志：中继热路径上逐帧 warn 会反过来拖垮广播。
    if n % 1000 == 1 {
        tracing::warn!(
            drops = n,
            cap = ROOM_BROADCAST_CAP,
            "房间广播队列满，丢弃广播"
        );
    }
}

/// H0-3 诊断：房间广播累计丢弃数。
pub fn room_broadcast_drops() -> u64 {
    use std::sync::atomic::Ordering;
    BROADCAST_DROPS.load(Ordering::Relaxed)
}
/// 同一源地址的注册尝试限速窗口（防公共中继被 Register 洪泛）。
const REGISTER_WINDOW: Duration = Duration::from_secs(10);
/// 单源地址每窗口允许的 Register 次数。
const REGISTERS_PER_WINDOW: u32 = 40;
/// 关闭一条链路后等待 routing 层清理完成的最长时长。
const LINK_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

/// 单房间运行时：一个只服务本房间成员的 [`Router`]。
pub struct RoomRuntime {
    tag: RoomTag,
    router: Router,
}

impl RoomRuntime {
    pub fn tag(&self) -> RoomTag {
        self.tag
    }

    pub fn router(&self) -> &Router {
        &self.router
    }
}

/// 一条会被 routing 层**立即判死**的链路，用于在换房 / 空房回收时精确摘除旧链路。
///
/// `peer_addr()` 返回 `None`：不触发 `UdpHub::forget`，从而保留 `PeerEntry`，
/// 让新房间的 `add_link` 复用同一个接收通道（不为房间另开 socket）。
struct ClosedLink;

impl PeerLink for ClosedLink {
    fn send(&self, _frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async { Err(TransportError::Closed) })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async { Err(TransportError::Closed) })
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }
}

/// 成员回报/广播到达点：支持 UDP（共用 `UdpHub`）与 TCP（各自长连接 `TcpLink`）。
#[derive(Clone)]
enum MemberEndpoint {
    Udp(SocketAddr),
    Tcp(SocketAddr, Arc<TcpLink>),
}

impl MemberEndpoint {
    fn addr(&self) -> SocketAddr {
        match self {
            Self::Udp(addr) | Self::Tcp(addr, _) => *addr,
        }
    }
}

/// 盲中继 TCP 入站连接上下文：复用单条 `TcpLink` 做 0x06 管理帧与业务帧的分流。
struct BlindTcpConn {
    addr: SocketAddr,
    link: Arc<TcpLink>,
    /// 业务帧接收通道。**共享**而非一次性 `take`：同一连接上换房重新注册时，
    /// 新房间的链路必须继续读同一条通道，否则旧 `BlindTcpPeerLink` 被摘除后
    /// 接收端随之析构，`data_tx` 永久发送失败、新房间数据面静默丢失。
    data_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Bytes>>>,
}

impl BlindTcpConn {
    fn peer_link(&self) -> Arc<dyn PeerLink> {
        Arc::new(BlindTcpPeerLink {
            addr: self.addr,
            link: Arc::clone(&self.link),
            rx: Arc::clone(&self.data_rx),
        })
    }
}

/// 盲中继房间 Router 持有的 TCP 成员链路：发帧直写 `TcpLink`，收帧读分流后的非 0x06 通道。
struct BlindTcpPeerLink {
    addr: SocketAddr,
    link: Arc<TcpLink>,
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Bytes>>>,
}

impl PeerLink for BlindTcpPeerLink {
    fn transport_kind(&self) -> LinkTransportKind {
        LinkTransportKind::Tcp
    }

    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        let link = Arc::clone(&self.link);
        Box::pin(async move { link.send(frame).await })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv().await.ok_or(TransportError::Closed)
        })
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.addr)
    }
}

/// 盲中继管理面统一入站事件（UDP 观察通道 + TCP 连接分流）。
enum BlindInbound {
    Udp {
        addr: SocketAddr,
        frame: Bytes,
    },
    Tcp {
        addr: SocketAddr,
        frame: Bytes,
        conn: Arc<BlindTcpConn>,
    },
}

impl BlindInbound {
    fn addr(&self) -> SocketAddr {
        match self {
            Self::Udp { addr, .. } | Self::Tcp { addr, .. } => *addr,
        }
    }

    fn frame(&self) -> &Bytes {
        match self {
            Self::Udp { frame, .. } | Self::Tcp { frame, .. } => frame,
        }
    }

    fn endpoint(&self) -> MemberEndpoint {
        match self {
            Self::Udp { addr, .. } => MemberEndpoint::Udp(*addr),
            Self::Tcp { addr, conn, .. } => MemberEndpoint::Tcp(*addr, Arc::clone(&conn.link)),
        }
    }

    fn tcp_conn(&self) -> Option<&Arc<BlindTcpConn>> {
        match self {
            Self::Udp { .. } => None,
            Self::Tcp { conn, .. } => Some(conn),
        }
    }
}

type AddressBook = Arc<StdMutex<HashMap<NodeId, MemberEndpoint>>>;

/// 中继全局状态（房间 Router 们共享这一个状态）。
pub(crate) struct BlindState {
    manager: Arc<StdMutex<RelaySessionManager>>,
    self_id: NodeId,
    identity_bytes: [u8; 32],
    tunnel_bytes: [u8; 32],
    hub: Arc<UdpHub>,
    addrs: AddressBook,
    rooms: StdMutex<HashMap<RoomTag, Arc<RoomRuntime>>>,
    broadcast_tx: mpsc::Sender<RoomBroadcast>,
    /// 房间创建 / 销毁的串行化锁，避免「刚建好就被空房回收」的竞态。
    lifecycle: tokio::sync::Mutex<()>,
    /// 容量拒绝日志节流。
    capacity_logged: StdMutex<Option<std::time::Instant>>,
    /// P5.1：0x06 管理帧按源地址限速阈值（可由 [`BlindRuntime::set_control_limits`] 覆盖）。
    control_limits: StdMutex<ControlLimitConfig>,
}

/// 盲中继运行时句柄：持有全部后台任务，`shutdown()` 时中止。
pub struct BlindRuntime {
    state: Arc<BlindState>,
    tasks: Vec<JoinHandle<()>>,
}

impl BlindRuntime {
    /// 装配并启动盲中继运行时（仅 UDP 入站，兼容既有调用方）。
    pub async fn start(
        manager: Arc<StdMutex<RelaySessionManager>>,
        identity_bytes: [u8; 32],
        tunnel_bytes: [u8; 32],
        self_id: NodeId,
        hub: Arc<UdpHub>,
        inbound: mpsc::Receiver<(SocketAddr, Bytes)>,
    ) -> Result<Self, RelayError> {
        Self::start_with_tcp(
            manager,
            identity_bytes,
            tunnel_bytes,
            self_id,
            hub,
            inbound,
            None,
        )
        .await
    }

    /// 装配并启动盲中继运行时（同时支持 UDP + 可选 TCP 入站；同房间 UDP/TCP 成员可互通）。
    pub async fn start_with_tcp(
        manager: Arc<StdMutex<RelaySessionManager>>,
        identity_bytes: [u8; 32],
        tunnel_bytes: [u8; 32],
        self_id: NodeId,
        hub: Arc<UdpHub>,
        mut inbound_udp: mpsc::Receiver<(SocketAddr, Bytes)>,
        tcp_listener: Option<TcpListener>,
    ) -> Result<Self, RelayError> {
        let (broadcast_tx, broadcast_rx) = mpsc::channel(ROOM_BROADCAST_CAP);
        let state = Arc::new(BlindState {
            manager,
            self_id,
            identity_bytes,
            tunnel_bytes,
            hub,
            addrs: Arc::new(StdMutex::new(HashMap::new())),
            rooms: StdMutex::new(HashMap::new()),
            broadcast_tx,
            lifecycle: tokio::sync::Mutex::new(()),
            capacity_logged: StdMutex::new(None),
            control_limits: StdMutex::new(ControlLimitConfig::default()),
        });

        let (mgmt_tx, mgmt_rx) = mpsc::channel::<BlindInbound>(4096);
        let udp_bridge = {
            let mgmt_tx = mgmt_tx.clone();
            tokio::spawn(async move {
                while let Some((addr, frame)) = inbound_udp.recv().await {
                    if mgmt_tx.try_send(BlindInbound::Udp { addr, frame }).is_err() {
                        tracing::debug!(%addr, "盲中继管理面队列满，丢弃 UDP 控制帧");
                    }
                }
            })
        };

        let mut tasks = Vec::with_capacity(6);
        tasks.push(udp_bridge);
        if let Some(listener) = tcp_listener {
            let mgmt_tx = mgmt_tx.clone();
            tasks.push(tokio::spawn(run_blind_tcp_accept_loop(listener, mgmt_tx)));
        }
        drop(mgmt_tx);

        let pump = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { run_pump(state, mgmt_rx).await })
        };
        let fanout = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { run_broadcast_fanout(state, broadcast_rx).await })
        };
        let janitor = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { run_janitor(state).await })
        };
        let stats = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { run_stats_log(state).await })
        };
        tasks.extend([pump, fanout, janitor, stats]);

        tracing::info!(
            %self_id,
            "盲中继已启动（--relay-only：无令牌 / 无 TUN / 按房间标签转发密文）"
        );
        Ok(Self { state, tasks })
    }

    /// K12/U-30：房间 Router 的转发计数（`跟房间准入计数分开看`）。
    ///
    /// 返回值每项：`(tag_prefix, ingress_dropped, relay_entry, relay_ttl_dropped,
    /// relay_no_route, relay_forwarded, send_no_route, send_link_error)`。
    /// 用途：区分「准入后本房间 Router 有没有真的把帧发出去」——此前只有房间级
    /// `rx`/`tx` 两个数，`relay_no_route`（无下一跳）与 `send_link_error`（链路发不出）
    /// 都不可见，真机上表现为「中继收到了但什么都没发到对端」。
    #[allow(clippy::type_complexity)]
    pub fn room_router_stats(&self) -> Vec<(String, u64, u64, u64, u64, u64, u64, u64)> {
        let rooms: Vec<(RoomTag, Arc<RoomRuntime>)> = self
            .state
            .rooms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(tag, room)| (*tag, Arc::clone(room)))
            .collect();
        rooms
            .into_iter()
            .map(|(tag, room)| {
                let (relay_no_route, _cache, relay_forwarded) = room.router.relay_counters();
                let (relay_entry, relay_ttl) = room.router.relay_entry_counters();
                let (send_no_route, send_link_error) = room.router.send_error_counters();
                (
                    room_tag_prefix(&tag),
                    room.router.ingress_dropped(),
                    relay_entry,
                    relay_ttl,
                    relay_no_route,
                    relay_forwarded,
                    send_no_route,
                    send_link_error,
                )
            })
            .collect()
    }

    /// 按房间聚合的观测快照。
    pub fn room_snapshots(&self) -> Vec<RoomSnapshot> {
        self.state
            .manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .room_snapshots()
    }

    /// 当前活跃房间数（观测 / 单测）。
    pub fn room_count(&self) -> usize {
        self.state
            .rooms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// 指定房间是否有已建链的成员（观测 / 单测）。
    pub async fn room_has_member(&self, tag: RoomTag, node: NodeId) -> bool {
        let room = self
            .state
            .rooms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tag)
            .cloned();
        match room {
            Some(room) => room.router.has_link(node).await,
            None => false,
        }
    }

    /// P5.1：运行时覆盖 0x06 管理帧按源地址限速阈值。
    ///
    /// pump 每帧读取该配置，故调用后即刻生效；生产默认 100 pkt/s + 64 KiB/s，
    /// 运维可按部署规模调整（不新增依赖、不改 `RelayConfig` 尺寸）。
    pub fn set_control_limits(&self, config: ControlLimitConfig) {
        *self
            .state
            .control_limits
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = config;
    }

    /// 停机：中止全部后台任务并回收全部房间链路 / 准入钩子。
    pub async fn shutdown(mut self) {
        // 先中止再**等待退出**：中止只是发出取消信号，任务可能还在跑最后一轮；
        // 不等它退出就返回，调用方会以为资源已经收净（Lead 复核意见）。
        for task in &self.tasks {
            task.abort();
        }
        let tasks = std::mem::take(&mut self.tasks);
        for task in tasks {
            let _ = task.await;
        }
        let rooms: Vec<(RoomTag, Arc<RoomRuntime>)> = {
            let map = self.state.rooms.lock().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .map(|(tag, room)| (*tag, Arc::clone(room)))
                .collect()
        };
        for (tag, room) in rooms {
            let members = {
                self.state
                    .manager
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .room_members(tag)
            };
            for member in members {
                close_room_link(&room, member).await;
            }
            // 停机同样要回收房间 Router 的维护任务（否则进程退出前仍在空转）。
            room.router.shutdown_and_wait().await;
            room.router.set_path_overrides(HashMap::new()).await;
        }
        tracing::info!("盲中继已停机（房间链路与准入钩子已回收）");
    }
}

/// 摘除旧链路：换成「立即判死」链路 → 等 routing 清理 → 旧 recv_loop 干净退出。
///
/// 必须在 `add_link` 新链路**之前**完成，否则两条 recv_loop 会共享同一个
/// `UdpHub` 接收通道并互相抢帧。
async fn close_room_link(room: &RoomRuntime, node: NodeId) {
    if !room.router.has_link(node).await {
        return;
    }
    let _ = room
        .router
        .replace_link(node, Arc::new(ClosedLink) as Arc<dyn PeerLink>)
        .await;
    let started = std::time::Instant::now();
    while room.router.has_link(node).await && started.elapsed() < LINK_CLOSE_TIMEOUT {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// 取或创建房间 Router。容量耗尽返回 `None`（调用方回 `RoomCapacity`）。
async fn ensure_room(state: &Arc<BlindState>, tag: RoomTag) -> Option<Arc<RoomRuntime>> {
    {
        let rooms = state.rooms.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(room) = rooms.get(&tag) {
            return Some(Arc::clone(room));
        }
        let limit = state
            .manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config()
            .max_rooms;
        if rooms.len() >= limit {
            return None;
        }
    }
    // 单写者（pump）创建；janitor 只销毁，且二者由 `lifecycle` 串行化。
    let (router, _local_rx) = Router::new(
        IdentityKey::from_bytes(&state.identity_bytes),
        TunnelKey::from_bytes(state.tunnel_bytes),
    )
    .map_err(|e| RelayError::Server(format!("room router: {e}")))
    .ok()?;
    if let Err(e) = router.set_capabilities(CAP_RELAY).await {
        tracing::warn!(room = %room_tag_prefix(&tag), error = %e, "房间 Router 能力位设置失败");
    }
    // P5.1：控制帧限速阈值来自配置（默认 100 pkt/s + 64 KiB/s per 源地址）。
    let control_limits = state
        .manager
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .config()
        .control_limits;
    let admission = BlindAdmission::new(
        Arc::clone(&state.manager),
        tag,
        state.self_id,
        state.broadcast_tx.clone(),
    )
    .with_control_limits(control_limits);
    router.set_ingress_filter(Arc::new(admission));
    let room = Arc::new(RoomRuntime { tag, router });
    let mut rooms = state.rooms.lock().unwrap_or_else(|e| e.into_inner());
    // 双保险：若并发创建，后来的直接复用已有实例。
    if let Some(existing) = rooms.get(&tag) {
        return Some(Arc::clone(existing));
    }
    rooms.insert(tag, Arc::clone(&room));
    tracing::debug!(room = %room_tag_prefix(&tag), "盲中继房间已创建");
    Some(room)
}

/// 空房回收：关闭全部成员链路 → 清准入钩子 → 从房间表摘除。
async fn destroy_room(state: &Arc<BlindState>, tag: RoomTag) {
    let Some(room) = state
        .rooms
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&tag)
    else {
        return;
    };
    let members = {
        state
            .manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .room_members(tag)
    };
    for member in &members {
        close_room_link(&room, *member).await;
    }
    // 停掉该房间 Router 的 200ms 维护任务（否则房间被驱逐后任务仍永久空转）。
    room.router.shutdown_and_wait().await;
    room.router.set_path_overrides(HashMap::new()).await;
    // 释放 manager 中的房间分片：否则历史 room_tag 会永久占用 max_rooms（公共中继长期运行会耗尽）。
    state
        .manager
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .forget_room(tag);
    tracing::debug!(room = %room_tag_prefix(&tag), "盲中继空房已回收");
}

/// 重新对齐本房间的路由覆盖：成员 `NodeId → 下一跳=自身`（复用 Router 统一发送路径）。
async fn apply_room_overrides(state: &Arc<BlindState>, room: &RoomRuntime) {
    let members = {
        state
            .manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .room_members(room.tag)
    };
    let overrides: HashMap<NodeId, NodeId> =
        members.iter().map(|member| (*member, *member)).collect();
    room.router.set_path_overrides(overrides).await;
}

/// 盲中继 TCP 入站接受循环：每个连接独立分流 0x06 管理帧与业务帧。
async fn run_blind_tcp_accept_loop(listener: TcpListener, mgmt_tx: mpsc::Sender<BlindInbound>) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        while conns.try_join_next().is_some() {}
        match listener.accept().await {
            Ok((stream, _)) => {
                let mgmt_tx = mgmt_tx.clone();
                conns.spawn(drive_blind_tcp_conn(stream, mgmt_tx));
            }
            Err(e) => {
                tracing::warn!(error = %e, "盲中继 TCP 接受连接失败（继续监听）");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn drive_blind_tcp_conn(stream: TcpStream, mgmt_tx: mpsc::Sender<BlindInbound>) {
    let Ok(link) = TcpLink::from_stream(stream) else {
        return;
    };
    let addr = link.peer_addr();
    let link = Arc::new(link);
    let (data_tx, data_rx) = mpsc::channel::<Bytes>(512);
    let conn = Arc::new(BlindTcpConn {
        addr,
        link: Arc::clone(&link),
        data_rx: Arc::new(tokio::sync::Mutex::new(data_rx)),
    });

    // 首帧 5s 超时防空闲连接占用 fd。
    let first = match tokio::time::timeout(Duration::from_secs(5), link.recv()).await {
        Ok(Ok(frame)) => frame,
        Ok(Err(e)) => {
            tracing::debug!(%addr, error = %e, "盲中继 TCP 首帧读取失败");
            return;
        }
        Err(_) => {
            tracing::debug!(%addr, "盲中继 TCP 5s 内无首帧，关闭连接");
            return;
        }
    };

    let mut next = Some(first);
    while let Some(frame) = next.take() {
        if let Ok((header, _)) = decode_frame(&frame) {
            if header.msg_type == MessageType::RelayMgmt {
                if mgmt_tx
                    .try_send(BlindInbound::Tcp {
                        addr,
                        frame,
                        conn: Arc::clone(&conn),
                    })
                    .is_err()
                {
                    tracing::debug!(%addr, "盲中继管理面队列满，丢弃 TCP 控制帧");
                }
            } else if data_tx.try_send(frame).is_err() {
                tracing::debug!(%addr, "盲中继 TCP 数据通道满或已关闭，丢弃帧");
            }
        }
        match link.recv().await {
            Ok(frame) => next = Some(frame),
            Err(TransportError::Closed) => break,
            Err(e) => {
                tracing::debug!(%addr, error = %e, "盲中继 TCP 连接读取异常，关闭");
                break;
            }
        }
    }
}

/// 0x06 管理面驱动：定房间、建链、注册 / 心跳 / 统计 / 断开。
async fn run_pump(state: Arc<BlindState>, mut inbound: mpsc::Receiver<BlindInbound>) {
    let mut counter = 0u64;
    let mut register_window: HashMap<SocketAddr, (std::time::Instant, u32)> = HashMap::new();
    // N2：发现请求按源地址 5 秒 1 次（比 Register 更紧）：应答不建会话、不建房间，
    // 但要避免被当作反射源扫描 / 探测中继身份。
    let mut discover_window: HashMap<SocketAddr, std::time::Instant> = HashMap::new();
    // P5.1：0x06 管理帧按真实源地址限速（默认 100 pkt/s + 64 KiB/s）。
    // 与既有 Register 40/10s 规则**叠加**：先过控制帧限额，Register 再单独收紧。
    // 每帧从 BlindState 读一次配置，使 `BlindRuntime::set_control_limits` 可运行时生效。
    let mut control_limiter: ControlRateLimiter<SocketAddr> =
        ControlRateLimiter::new(ControlLimitConfig::default());

    while let Some(item) = inbound.recv().await {
        let addr = item.addr();
        let frame = item.frame();
        let Ok((header, payload)) = decode_frame(frame) else {
            continue;
        };
        if header.msg_type != MessageType::RelayMgmt {
            continue;
        }
        // P5.1：管理帧豁免认证但绝不豁免限速；在 decode_msg / 状态机之前先判定，
        // 避免洪泛把 CPU 耗在 MessagePack 解码与房间状态机上。
        control_limiter.set_config(
            *state
                .control_limits
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        let now_ms = state
            .manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .now_ms();
        if let ControlVerdict::Dropped { warn } = control_limiter.check(addr, frame.len(), now_ms) {
            if warn {
                // 只记源地址，绝不打印载荷 / 房间标签 / 令牌。
                tracing::warn!(%addr, "盲中继管理帧超过按源限速，丢弃（P5.1）");
            }
            state
                .manager
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .observe_control_dropped(None);
            continue;
        }
        let Ok(msg) = decode_msg::<RelayMessage>(payload) else {
            continue;
        };
        let declared = relay_message_node(&msg);
        if declared != header.src {
            tracing::warn!(%declared, src = %header.src, "盲中继 RelayMgmt node_id 与帧源不符，丢弃");
            continue;
        }

        let endpoint = item.endpoint();

        // N2：发现请求——不建会话、不进房间，直接回中继 NodeId。
        // 放在 Register 限速之前：发现与注册是两条独立路径，互不消耗配额。
        if let RelayMessage::Discover { version, .. } = msg {
            if !allow_discover(&mut discover_window, addr) {
                tracing::debug!(%addr, "盲中继发现请求超限，静默丢弃");
                continue;
            }
            counter = counter.wrapping_add(1);
            let reply = RelayMessage::DiscoverReply {
                node_id: state.self_id,
                version,
                // 不回显房间标签：发现应答只暴露中继公开 NodeId，不泄露任何房间信息。
                room_tag: None,
            };
            send_mgmt_reply(
                &state.hub,
                state.self_id,
                declared,
                &endpoint,
                counter,
                &reply,
            )
            .await;
            continue;
        }

        // 仅注册尝试限速（心跳 / 统计不消耗配额）。
        if matches!(msg, RelayMessage::Register { .. })
            && !allow_register(&mut register_window, addr)
        {
            tracing::debug!(%addr, "盲中继注册尝试超限，静默丢弃");
            continue;
        }

        counter = counter.wrapping_add(1);
        let reply = attach_observed_addr(
            handle_mgmt_frame(&state, &endpoint, item.tcp_conn(), &msg).await,
            addr,
        );
        if let Some(reply) = reply {
            send_mgmt_reply(
                &state.hub,
                state.self_id,
                declared,
                &endpoint,
                counter,
                &reply,
            )
            .await;
        }
    }
}

/// N2：发现请求限速窗口（每源 5 秒 1 次）。
const DISCOVER_WINDOW: Duration = Duration::from_secs(5);

/// 限速窗口表条目上限（源地址可由 UDP 伪造，表必须有界，防内存耗尽）。
const RATE_WINDOW_MAX_ENTRIES: usize = 4096;

/// 表满时先清过期条目；仍满（大量活跃伪造源）则任意淘汰约 1/4 条目给新源腾位。
///
/// 摊销 O(1)：每淘汰 1/4 后至少还要再插入约 `RATE_WINDOW_MAX_ENTRIES / 4` 个新地址
/// 才会再次触发。代价是极端伪造洪泛下个别源的配额被提前重置——限速表是 best-effort
/// 防护，有界内存优先于绝对精确；若直接整表清空，持续洪泛会让限速在每帧都重置而形同虚设。
fn bound_rate_window<K: Clone + std::hash::Hash + Eq, V>(
    window: &mut HashMap<K, V>,
    expired: impl Fn(&V) -> bool,
) {
    if window.len() < RATE_WINDOW_MAX_ENTRIES {
        return;
    }
    window.retain(|_, v| !expired(v));
    if window.len() >= RATE_WINDOW_MAX_ENTRIES {
        let excess = window.len() - RATE_WINDOW_MAX_ENTRIES * 3 / 4;
        let victims: Vec<K> = window.keys().take(excess).cloned().collect();
        for key in victims {
            window.remove(&key);
        }
    }
}

fn allow_discover(window: &mut HashMap<SocketAddr, std::time::Instant>, addr: SocketAddr) -> bool {
    let now = std::time::Instant::now();
    bound_rate_window(window, |at| now.duration_since(*at) >= DISCOVER_WINDOW);
    match window.get(&addr) {
        Some(at) if now.duration_since(*at) < DISCOVER_WINDOW => false,
        _ => {
            window.insert(addr, now);
            true
        }
    }
}

fn allow_register(
    window: &mut HashMap<SocketAddr, (std::time::Instant, u32)>,
    addr: SocketAddr,
) -> bool {
    let now = std::time::Instant::now();
    bound_rate_window(window, |(start, _)| {
        now.duration_since(*start) >= REGISTER_WINDOW
    });
    let entry = window.entry(addr).or_insert((now, 0));
    if now.duration_since(entry.0) >= REGISTER_WINDOW {
        *entry = (now, 0);
    }
    if entry.1 >= REGISTERS_PER_WINDOW {
        return false;
    }
    entry.1 += 1;
    true
}

async fn send_mgmt_reply(
    hub: &UdpHub,
    self_id: NodeId,
    node: NodeId,
    endpoint: &MemberEndpoint,
    counter: u64,
    reply: &RelayMessage,
) {
    match encode_relay_reply(self_id, node, counter, reply) {
        Ok(wire) => {
            let bytes = Bytes::from(wire);
            let res = match endpoint {
                MemberEndpoint::Udp(addr) => hub.send_probe_to(*addr, bytes).await,
                MemberEndpoint::Tcp(_, link) => link.send(bytes).await,
            };
            if let Err(e) = res {
                tracing::debug!(%node, error = %e, "盲中继回帧发送失败");
            }
        }
        Err(e) => tracing::warn!(%node, error = %e, "盲中继回帧编码失败"),
    }
}

/// 处理一条 RelayMgmt，返回需要回给节点的消息；同时完成房间 / 链路的副作用。
async fn handle_mgmt_frame(
    state: &Arc<BlindState>,
    endpoint: &MemberEndpoint,
    tcp_conn: Option<&Arc<BlindTcpConn>>,
    msg: &RelayMessage,
) -> Option<RelayMessage> {
    let addr = endpoint.addr();
    match msg {
        RelayMessage::Register {
            node_id, room_tag, ..
        } => {
            let Some(tag) = *room_tag else {
                return Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::RoomRequired,
                });
            };
            if tag == [0u8; 8] {
                return Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::RoomRequired,
                });
            }

            let _lifecycle = state.lifecycle.lock().await;

            let current = {
                state
                    .manager
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .room_of(*node_id)
            };
            // 地址绑定：已在线成员只有从同一地址重新注册才被接受（防同房间冒名）；
            // 旧会话到期后允许地址变化（NAT 端口变化）。
            if current.is_some() {
                let known = state
                    .addrs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(node_id)
                    .map(MemberEndpoint::addr);
                if known.is_some_and(|known| known != addr) {
                    tracing::warn!(%node_id, %addr, "盲中继拒绝来自新地址的已在线成员注册");
                    return Some(RelayMessage::AuthReject {
                        node_id: *node_id,
                        reason: RelayReason::AuthFailed,
                    });
                }
            }

            let reply = {
                let mut manager = state.manager.lock().unwrap_or_else(|e| e.into_inner());
                handle_relay_message_blind(&mut manager, msg, tag)
            };
            let accepted = matches!(reply, Some(RelayMessage::AuthAccept { .. }));
            if !accepted {
                if matches!(
                    reply,
                    Some(RelayMessage::AuthReject {
                        reason: RelayReason::RoomCapacity,
                        ..
                    })
                ) {
                    log_capacity_throttled(state, tag);
                }
                return reply;
            }

            // 换房：先摘旧房间链路（避免两条 recv_loop 共享同一接收通道），再进新房间。
            if let Some(old) = current.filter(|old| *old != tag) {
                let old_room = {
                    state
                        .rooms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&old)
                        .cloned()
                };
                if let Some(old_room) = old_room {
                    close_room_link(&old_room, *node_id).await;
                    apply_room_overrides(state, &old_room).await;
                }
            }

            let Some(room) = ensure_room(state, tag).await else {
                log_capacity_throttled(state, tag);
                // 回滚：manager 已接受注册（会话已写入并绑定），但房间 Router 因容量
                // 建不出来；若不撤销会话，客户端收到 AuthReject 却已在 manager 里占着
                // 一个新房间成员关系，重试还会被当作已在线成员。
                state
                    .manager
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .disconnect(*node_id);
                return Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::RoomCapacity,
                });
            };
            if !room.router.has_link(*node_id).await {
                let link: Arc<dyn PeerLink> = match tcp_conn {
                    Some(conn) => conn.peer_link(),
                    None => Arc::new(state.hub.link_to(addr).await),
                };
                if let Err(e) = room.router.add_link(*node_id, link).await {
                    tracing::warn!(node = %node_id, error = %e, "盲中继成员建链失败");
                }
                // 成员链路的健康由**会话心跳**（[`RelaySessionManager`] 过期）负责，
                // 不是 Router 的通用活性探测：成员只发 0x06 管理帧，而这些帧在
                // `run_pump` 里就被处理、**根本不进 Router**，于是 Router 的
                // `last_seen` 永远停在建链那一刻 → 2s 后「活性超时：摘除邻居」
                // 把链路摘掉，而 `apply_room_overrides` 仍把它算作本房间成员 ⇒
                // 单播 `has_link=false` 静默丢帧（真机症状：广播能到、单播不到、
                // 握手恒「握手中」）。粘性化后由本模块在会话过期 / Disconnect 时回收。
                room.router.mark_link_sticky(*node_id).await;
            }
            // K12/U-30 诊断：成员链路是否真的在 Router 里（转发/回包都依赖它）。
            let has_link = room.router.has_link(*node_id).await;
            tracing::info!(
                node = %node_id,
                %addr,
                transport = if tcp_conn.is_some() { "tcp" } else { "udp" },
                has_link,
                members = room.router.routes().len(),
                "盲中继成员链路就绪"
            );
            state
                .addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(*node_id, endpoint.clone());
            apply_room_overrides(state, &room).await;
            reply
        }
        RelayMessage::Heartbeat { node_id, .. } => {
            let room = {
                state
                    .manager
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .room_of(*node_id)
            };
            let Some(room) = room else {
                return Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::AuthFailed,
                });
            };
            let mut manager = state.manager.lock().unwrap_or_else(|e| e.into_inner());
            handle_relay_message_blind(&mut manager, msg, room)
        }
        RelayMessage::Disconnect { node_id, .. } => {
            let tag = {
                let manager = state.manager.lock().unwrap_or_else(|e| e.into_inner());
                manager.room_of(*node_id)
            };
            // 地址绑定：已在线成员的 Disconnect 必须来自其登记地址；
            // 否则任何知道 NodeId 的源都能伪造一帧把在线成员踢下线（UDP 源可伪造，
            // RelayMgmt 豁免认证，只有地址一致才能证明是本人连接）。
            if tag.is_some() {
                let known = state
                    .addrs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(node_id)
                    .map(MemberEndpoint::addr);
                if known.is_some_and(|known| known != addr) {
                    tracing::warn!(%node_id, %addr, "盲中继忽略来自非登记地址的 Disconnect");
                    return None;
                }
            }
            {
                let mut manager = state.manager.lock().unwrap_or_else(|e| e.into_inner());
                handle_relay_message_blind(&mut manager, msg, [0u8; 8]);
            }
            state
                .addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(node_id);
            // 与过期回收同理：成员链路是粘性的，Disconnect 必须显式摘除。
            if let Some(tag) = tag {
                let room = {
                    state
                        .rooms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&tag)
                        .cloned()
                };
                if let Some(room) = room {
                    close_room_link(&room, *node_id).await;
                    apply_room_overrides(state, &room).await;
                }
            }
            None
        }
        RelayMessage::SessionBind { .. } => {
            let room = {
                let manager = state.manager.lock().unwrap_or_else(|e| e.into_inner());
                manager.room_of(relay_message_node(msg)).unwrap_or([0u8; 8])
            };
            let mut manager = state.manager.lock().unwrap_or_else(|e| e.into_inner());
            handle_relay_message_blind(&mut manager, msg, room)
        }
        RelayMessage::Stats { node_id, stats, .. } => {
            tracing::debug!(%node_id, ?stats, "盲中继收到节点上传统计");
            None
        }
        RelayMessage::ErrorReport {
            node_id,
            reason,
            detail,
        } => {
            tracing::warn!(%node_id, ?reason, %detail, "盲中继收到节点错误上报");
            None
        }
        RelayMessage::AuthAccept { .. }
        | RelayMessage::AuthReject { .. }
        | RelayMessage::Discover { .. }
        | RelayMessage::DiscoverReply { .. } => None,
    }
}

fn log_capacity_throttled(state: &BlindState, tag: RoomTag) {
    let mut last = state
        .capacity_logged
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if last.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(30)) {
        *last = Some(now);
        tracing::warn!(
            room = %room_tag_prefix(&tag),
            "盲中继房间容量已满，拒绝新的 Register（考虑多实例分片）"
        );
    }
}

/// 房间广播扇出：只发给**本房间**、除发送方外的已登记成员；绝不反射回源地址。
async fn run_broadcast_fanout(state: Arc<BlindState>, mut rx: mpsc::Receiver<RoomBroadcast>) {
    while let Some(req) = rx.recv().await {
        let members = {
            state
                .manager
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .room_members(req.room)
        };
        let targets: Vec<(NodeId, MemberEndpoint)> = {
            let addrs = state.addrs.lock().unwrap_or_else(|e| e.into_inner());
            members
                .iter()
                .filter(|member| **member != req.except)
                .filter_map(|member| addrs.get(member).map(|ep| (*member, ep.clone())))
                .collect()
        };
        for (_member, endpoint) in targets {
            let sent = match endpoint {
                MemberEndpoint::Udp(addr) => state
                    .hub
                    .send_probe_to(addr, req.frame.clone())
                    .await
                    .is_ok(),
                MemberEndpoint::Tcp(_, link) => link.send(req.frame.clone()).await.is_ok(),
            };
            if sent {
                state
                    .manager
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_room_broadcast_tx(req.room, req.frame.len());
            }
        }
    }
}

/// 周期维护：摘除心跳超时会话、回收空房、重算本房间路由覆盖。
async fn run_janitor(state: Arc<BlindState>) {
    let mut tick = tokio::time::interval(JANITOR_INTERVAL);
    loop {
        tick.tick().await;
        let removed = {
            let mut manager = state.manager.lock().unwrap_or_else(|e| e.into_inner());
            manager.expire_detailed()
        };
        for (node, tag) in &removed {
            state
                .addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(node);
            // 成员链路是粘性的（见 Register 分支），Router 不会因活性超时自动摘除，
            // 因此会话过期必须在这里由**会话生命周期的权威方**精确回收：否则过期成员
            // 会留下一条死腿，占据房间 Router 的 links 与路由覆盖。
            if let Some(tag) = tag {
                let room = {
                    state
                        .rooms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(tag)
                        .cloned()
                };
                if let Some(room) = room {
                    close_room_link(&room, *node).await;
                    apply_room_overrides(&state, &room).await;
                }
            }
        }

        let rooms: Vec<(RoomTag, Arc<RoomRuntime>)> = {
            let map = state.rooms.lock().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .map(|(tag, room)| (*tag, Arc::clone(room)))
                .collect()
        };
        for (tag, room) in rooms {
            let empty = {
                state
                    .manager
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .room_is_empty(tag)
            };
            if empty {
                let _lifecycle = state.lifecycle.lock().await;
                // 二次确认：避免与并发的 Register 抢跑（lifecycle 串行化）。
                let still_empty = {
                    state
                        .manager
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .room_is_empty(tag)
                };
                if still_empty {
                    destroy_room(&state, tag).await;
                }
            } else {
                apply_room_overrides(&state, &room).await;
            }
        }
    }
}

/// 周期输出**按房间聚合**的统计（INFO 只出总量，逐房间明细降为 DEBUG）。
///
/// 公共盲中继会承载很多网络：日志里只允许出现 room_tag 前 4 字节，不出现任何
/// 载荷 / 会话密钥。
async fn run_stats_log(state: Arc<BlindState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tick.tick().await;
        let rooms = {
            state
                .manager
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .room_snapshots()
        };
        let members: usize = rooms.iter().map(|r| r.active_members).sum();
        let rejected: u64 = rooms.iter().map(|r| r.rejected_packets).sum();
        let control_dropped: u64 = rooms.iter().map(|r| r.control_dropped).sum();
        let global_control_dropped = state
            .manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
            .control_dropped;
        tracing::info!(
            rooms = rooms.len(),
            members,
            rejected_packets = rejected,
            control_dropped,
            global_control_dropped,
            "盲中继房间统计（按房间聚合）"
        );
        for room in rooms {
            tracing::debug!(
                room = %room.tag_prefix,
                members = room.active_members,
                rx_packets = room.rx_packets,
                tx_packets = room.tx_packets,
                rejected_packets = room.rejected_packets,
                control_dropped = room.control_dropped,
                "盲中继房间明细"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn spoofed_addr(i: u32) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, i as u8)),
            5000,
        )
    }

    fn probe_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 5000)
    }

    /// P10-04：Register 窗口表在大量伪造源地址下必须有界（此前从不淘汰）。
    #[test]
    fn register_window_is_bounded_under_spoofed_sources() {
        let mut window: HashMap<SocketAddr, (std::time::Instant, u32)> = HashMap::new();
        for i in 0..(RATE_WINDOW_MAX_ENTRIES as u32 * 3) {
            assert!(allow_register(&mut window, spoofed_addr(i)));
            assert!(window.len() <= RATE_WINDOW_MAX_ENTRIES);
        }
        // 清理后仍能正常登记与限速（同一地址窗口内超过 REGISTERS_PER_WINDOW 次不再放行）。
        let probe = probe_addr();
        for _ in 0..REGISTERS_PER_WINDOW {
            assert!(allow_register(&mut window, probe));
        }
        assert!(!allow_register(&mut window, probe));
        assert!(window.len() <= RATE_WINDOW_MAX_ENTRIES);
    }

    /// P10-04：Discover 窗口表在大量伪造源地址下必须有界（此前 600s 内仍可无限增长）。
    #[test]
    fn discover_window_is_bounded_under_spoofed_sources() {
        let mut window: HashMap<SocketAddr, std::time::Instant> = HashMap::new();
        for i in 0..(RATE_WINDOW_MAX_ENTRIES as u32 * 3) {
            assert!(allow_discover(&mut window, spoofed_addr(i)));
            assert!(window.len() <= RATE_WINDOW_MAX_ENTRIES);
        }
        let probe = probe_addr();
        assert!(allow_discover(&mut window, probe));
        assert!(!allow_discover(&mut window, probe));
    }

    /// 过期条目在表满时先被清理，不触发活跃条目淘汰。
    #[test]
    fn expired_entries_are_pruned_before_clearing() {
        let mut window: HashMap<SocketAddr, (std::time::Instant, u32)> = HashMap::new();
        let stale = std::time::Instant::now() - REGISTER_WINDOW - Duration::from_secs(1);
        // 先放一个长期不再出现的过期源，再把表填到上限。
        let old_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2)), 5000);
        window.insert(old_addr, (stale, 1));
        for i in 0..(RATE_WINDOW_MAX_ENTRIES as u32 - 1) {
            window.insert(spoofed_addr(i), (std::time::Instant::now(), 0));
        }
        assert_eq!(window.len(), RATE_WINDOW_MAX_ENTRIES);
        // 表满触发清理：过期条目被移除，活跃条目保留。
        assert!(allow_register(&mut window, probe_addr()));
        assert!(!window.contains_key(&old_addr));
        assert!(window.contains_key(&spoofed_addr(0)));
        assert_eq!(window.len(), RATE_WINDOW_MAX_ENTRIES);
    }
}
