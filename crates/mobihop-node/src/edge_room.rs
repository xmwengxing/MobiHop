//! N6：Cloudflare 边缘房间客户端。
//!
//! 一条 WSS 连接承载同一房间内所有对端：按帧头 `src` 拆成虚拟 [`PeerLink`]，
//! 使路由层把每个房间对端当作普通邻居；发送仍走同一条 WSS。
//!
//! 约束（与 CF Worker 契约一致）：
//! - 只承载**本机直接产生**的帧（Worker 强制 `header.src == peer_id`），不转发多跳帧；
//! - 房间号由入网凭据派生，用户只填边缘域名；
//! - 证书按系统根证书校验，公共端点不要求用户维护叶子指纹。

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mobihop_proto::{
    decode_frame_exact, encode_frame, encode_msg, Header, MessageType, NodeId, MAX_FRAME,
};
use mobihop_routing::{GossipMessage, Router};
use mobihop_transport::{ws::ClientWsLink, ws::WsUrl, PeerLink, TransportError};
use tokio::sync::{mpsc, watch};

use crate::config::{Config, EdgeConnectIpMode, EdgeMode, EdgeRoomConfig};

/// 边缘房间域名派生标签（与 Worker 侧房间命名约定一致）。
const EDGE_ROOM_LABEL: &[u8] = b"mobihop/edge-room/v1";
/// 稳定无变化时的 Gossip 周期阶梯：10s → 20s → 60s（较固定 10s 约降为 1/6 消息量）。
const GOSSIP_INTERVALS: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(60),
];
/// 拓扑 / 描述符变化后的防抖窗口：1s 内无新变化则立即发送。
const GOSSIP_CHANGE_DEBOUNCE: Duration = Duration::from_secs(1);
/// 检查拓扑 / 描述符变化的轮询间隔（仅比较轻量指纹）。
const GOSSIP_WATCH_INTERVAL: Duration = Duration::from_millis(500);
/// 断线重连退避（固定短退避；房间是低带宽兜底，不需要激进重连）。
const RECONNECT_DELAY: Duration = Duration::from_secs(3);
/// 每个房间对端的接收缓冲帧数。
const PEER_CHANNEL: usize = 256;

/// 归一化边缘基址：接受裸域名、`https://`、`wss://`；统一为 `wss://host[:port][/path]`。
pub fn normalize_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("边缘地址不能为空".into());
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err("边缘地址不能包含查询串或片段".into());
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if trimmed.starts_with("http://") || trimmed.starts_with("ws://") {
        return Err("边缘地址必须使用 TLS（wss:// 或 https://）".into());
    } else {
        format!("wss://{trimmed}")
    };
    let parsed = WsUrl::parse(&normalized).map_err(|e| e.to_string())?;
    if parsed.path != "/" {
        return Err("只填边缘域名 / 端口，不要包含路径或 /mesh/ 房间路径".into());
    }
    Ok(parsed.url.trim_end_matches('/').to_string())
}

/// 由入网凭据派生边缘房间标识（16 字节 → 32 hex）；不写入配置 / 日志 / RPC。
pub fn derive_room_tag(config: &Config) -> String {
    let psk = mobihop_crypto::kdf::psk(&config.network_name, &config.psk);
    let hash = blake3::keyed_hash(&psk, EDGE_ROOM_LABEL);
    hex_lower(&hash.as_bytes()[..16])
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 一次运行所需的完整边缘参数（房间号不对外暴露）。
#[derive(Clone)]
struct EdgeSpec {
    base: String,
    mode: EdgeMode,
    connect_ip_mode: EdgeConnectIpMode,
    room: String,
    peer_id: String,
    connect_ip: Option<std::net::IpAddr>,
    insecure_skip_verify: bool,
}

impl EdgeSpec {
    fn from_config(config: &Config, self_id: NodeId) -> Result<Option<Self>, String> {
        let Some(edge) = config.edge.as_ref() else {
            return Ok(None);
        };
        Ok(Some(Self::from_edge(edge, config, self_id)?))
    }

    fn from_edge(edge: &EdgeRoomConfig, config: &Config, self_id: NodeId) -> Result<Self, String> {
        let mode = edge.edge_mode();
        let connect_ip_mode = edge.resolved_connect_ip_mode();
        let base = match mode {
            EdgeMode::Custom => normalize_base_url(&edge.url)?,
        };
        let room = derive_room_tag(config);
        let connect_ip = if connect_ip_mode == EdgeConnectIpMode::Custom {
            edge.connect_ip
        } else {
            None
        };
        Ok(Self {
            base,
            mode,
            connect_ip_mode,
            room,
            peer_id: self_id.to_string(),
            connect_ip,
            insecure_skip_verify: edge.insecure_skip_verify,
        })
    }

    fn url(&self) -> String {
        format!("{}/mesh/{}?peer_id={}", self.base, self.room, self.peer_id)
    }

    fn scrub(&self, message: &str) -> String {
        let mut scrubbed = message
            .replace(&self.room, "<room>")
            .replace(&self.peer_id, "<peer>");
        if let Some(ip) = self.connect_ip {
            scrubbed = scrubbed.replace(&ip.to_string(), "<connect-ip>");
        }
        if scrubbed.chars().count() > 300 {
            let mut short: String = scrubbed.chars().take(300).collect();
            short.push('…');
            short
        } else {
            scrubbed
        }
    }
}

impl fmt::Debug for EdgeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeSpec")
            .field("base", &self.base.as_str())
            .field("mode", &self.mode.as_str())
            .field("connect_ip_mode", &self.connect_ip_mode.as_str())
            .field("room", &"<redacted>")
            .field("peer_id", &"<peer>")
            .finish()
    }
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct EdgeStatus {
    configured: AtomicBool,
    connected: AtomicBool,
    peers: AtomicUsize,
    endpoint: Mutex<Option<String>>,
    last_error: Mutex<Option<String>>,
    last_connected_ms: AtomicU64,
    reconnects: AtomicU64,
    mode: Mutex<&'static str>,
    connect_ip_mode: Mutex<&'static str>,
}

impl EdgeStatus {
    fn new(configured: bool, endpoint: Option<String>) -> Self {
        Self {
            configured: AtomicBool::new(configured),
            connected: AtomicBool::new(false),
            peers: AtomicUsize::new(0),
            endpoint: Mutex::new(endpoint),
            last_error: Mutex::new(None),
            last_connected_ms: AtomicU64::new(0),
            reconnects: AtomicU64::new(0),
            mode: Mutex::new("off"),
            connect_ip_mode: Mutex::new("autoDns"),
        }
    }

    fn set_mode(&self, mode: &'static str, connect_ip_mode: &'static str) {
        *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
        *self
            .connect_ip_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = connect_ip_mode;
    }
    fn set_error(&self, error: Option<String>) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = error;
    }

    fn set_endpoint(&self, endpoint: Option<String>) {
        *self.endpoint.lock().unwrap_or_else(|e| e.into_inner()) = endpoint;
    }

    fn inc_peers(&self) {
        self.peers.fetch_add(1, Ordering::Relaxed);
    }

    fn dec_peers(&self) {
        let _ = self
            .peers
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }

    fn snapshot(&self) -> mhop_rpc::model::EdgeRoomSnapshot {
        let last_connected_ms = self.last_connected_ms.load(Ordering::Relaxed);
        mhop_rpc::model::EdgeRoomSnapshot {
            configured: self.configured.load(Ordering::Relaxed),
            endpoint: self
                .endpoint
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            connected: self.connected.load(Ordering::Relaxed),
            peers: self.peers.load(Ordering::Relaxed),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            last_connected_ms: (last_connected_ms > 0).then_some(last_connected_ms),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            mode: self
                .mode
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .to_string(),
            connect_ip_mode: self
                .connect_ip_mode
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .to_string(),
            colo: None,
            latency_ms: None,
            preferred_updated_at_ms: None,
        }
    }
}
/// 运行中的边缘房间句柄：热更新配置 + 只读状态。
#[derive(Clone)]
pub struct EdgeRoomHandle {
    inner: Arc<EdgeStatus>,
    spec_tx: watch::Sender<Option<EdgeSpec>>,
    self_id: NodeId,
}

impl EdgeRoomHandle {
    /// 启动后台监督任务；`config.edge` 为空时只保持未配置状态。
    pub fn spawn(router: Router, self_id: NodeId, config: &Config) -> Self {
        let initial = EdgeSpec::from_config(config, self_id);
        let (initial_spec, initial_error) = match initial {
            Ok(spec) => (spec, None),
            Err(e) => (None, Some(e)),
        };
        let endpoint = initial_spec.as_ref().map(|s| s.base.clone());
        let inner = Arc::new(EdgeStatus::new(initial_spec.is_some(), endpoint));
        if let Some(spec) = initial_spec.as_ref() {
            inner.set_mode(spec.mode.as_str(), spec.connect_ip_mode.api_name());
        }
        if let Some(err) = initial_error {
            inner.set_error(Some(format!("边缘配置无效: {err}")));
        }
        let (spec_tx, spec_rx) = watch::channel(initial_spec);
        let handle = Self {
            inner,
            spec_tx,
            self_id,
        };
        tokio::spawn(supervise(router, self_id, handle.inner.clone(), spec_rx));
        handle
    }

    /// 应用新配置（`node.toml` 热更新）；房间随 PSK 变化自动切换。
    pub fn apply_config(&self, config: &Config) -> Result<(), String> {
        let spec = EdgeSpec::from_config(config, self.self_id)?;
        let endpoint = spec.as_ref().map(|s| s.base.clone());
        self.inner
            .configured
            .store(spec.is_some(), Ordering::Relaxed);
        self.inner.set_endpoint(endpoint);
        if let Some(spec) = spec.as_ref() {
            self.inner
                .set_mode(spec.mode.as_str(), spec.connect_ip_mode.api_name());
        } else {
            self.inner.set_mode("off", "autoDns");
            self.inner.set_error(None);
        }
        self.spec_tx
            .send(spec)
            .map_err(|_| "边缘监督任务已退出".to_string())?;
        Ok(())
    }

    /// 当前状态快照（不含房间号）。
    pub fn snapshot(&self) -> mhop_rpc::model::EdgeRoomSnapshot {
        self.inner.snapshot()
    }
}
async fn supervise(
    router: Router,
    self_id: NodeId,
    status: Arc<EdgeStatus>,
    mut spec_rx: watch::Receiver<Option<EdgeSpec>>,
) {
    loop {
        let spec = spec_rx.borrow().clone();
        let Some(spec) = spec else {
            status.connected.store(false, Ordering::Relaxed);
            status.peers.store(0, Ordering::Relaxed);
            status.set_error(None);
            if spec_rx.changed().await.is_err() {
                return;
            }
            continue;
        };

        let connect_ip = spec.connect_ip;
        let connect = if spec.insecure_skip_verify {
            ClientWsLink::connect_with_ip(&spec.url(), connect_ip, None, true).await
        } else {
            ClientWsLink::connect_system_roots(&spec.url(), connect_ip).await
        };
        match connect {
            Ok(ws) => {
                status.connected.store(true, Ordering::Relaxed);
                status.set_error(None);
                status.last_connected_ms.store(now_ms(), Ordering::Relaxed);
                let reason = run_connection(
                    router.clone(),
                    self_id,
                    Arc::new(ws),
                    status.clone(),
                    &mut spec_rx,
                )
                .await;
                status.connected.store(false, Ordering::Relaxed);
                status.peers.store(0, Ordering::Relaxed);
                if let Some(reason) = reason {
                    status.set_error(Some(spec.scrub(&reason)));
                }
            }
            Err(e) => {
                tracing::warn!("边缘房间连接失败: {}", spec.scrub(&e.to_string()));
                status.connected.store(false, Ordering::Relaxed);
                status.set_error(Some(spec.scrub(&format!("连接边缘失败: {e}"))));
            }
        }
        status.reconnects.fetch_add(1, Ordering::Relaxed);

        tokio::select! {
            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
            changed = spec_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// 运行一条已连上的边缘连接；返回 `None` 表示配置切换（不记错误），
/// `Some(reason)` 表示连接/收发失败。
async fn run_connection(
    router: Router,
    self_id: NodeId,
    ws: Arc<ClientWsLink>,
    status: Arc<EdgeStatus>,
    spec_rx: &mut watch::Receiver<Option<EdgeSpec>>,
) -> Option<String> {
    let mut recv = tokio::spawn(recv_loop(
        router.clone(),
        self_id,
        ws.clone(),
        status.clone(),
    ));
    let mut gossip = tokio::spawn(gossip_loop(router.clone(), self_id, ws.clone()));

    let mut recv_done = false;
    let mut gossip_done = false;
    let reason = tokio::select! {
        changed = spec_rx.changed() => {
            if changed.is_err() {
                Some("边缘配置通道已关闭".to_string())
            } else {
                None
            }
        }
        result = &mut recv => {
            recv_done = true;
            Some(match result {
                Ok(Ok(())) => "边缘连接已断开".to_string(),
                Ok(Err(e)) => format!("边缘接收失败: {e}"),
                Err(e) => format!("边缘接收任务异常: {e}"),
            })
        }
        result = &mut gossip => {
            gossip_done = true;
            Some(match result {
                Ok(Ok(())) => "边缘发送任务结束".to_string(),
                Ok(Err(e)) => format!("边缘发送失败: {e}"),
                Err(e) => format!("边缘发送任务异常: {e}"),
            })
        }
    };
    // 已完成的 JoinHandle 不能再 await（Tokio 会 panic: JoinHandle polled after completion）。
    // 之前无条件 `recv.await; gossip.await`，任一任务先结束就会让整个连接监督任务
    // 静默崩溃，此后不再重连、状态永久停在 connected=true / peers=0。
    if !recv_done {
        recv.abort();
        let _ = recv.await;
    }
    if !gossip_done {
        gossip.abort();
        let _ = gossip.await;
    }
    let _ = ws.close().await;
    reason
}

async fn recv_loop(
    router: Router,
    self_id: NodeId,
    ws: Arc<ClientWsLink>,
    status: Arc<EdgeStatus>,
) -> Result<(), TransportError> {
    let mut links: HashMap<NodeId, mpsc::Sender<Bytes>> = HashMap::new();
    loop {
        let frame = ws.recv().await?;
        let (header, _payload) = match decode_frame_exact(&frame) {
            Ok(decoded) => decoded,
            Err(e) => {
                tracing::debug!("边缘房间丢弃畸形帧: {e}");
                continue;
            }
        };
        if header.msg_type == MessageType::UdpProbe {
            continue;
        }
        if header.src == self_id || header.src.is_broadcast() {
            continue;
        }
        if header.dst != self_id && !header.dst.is_broadcast() {
            continue;
        }

        let sender = if let Some(tx) = links.get(&header.src) {
            tx.clone()
        } else {
            let (tx, rx) = mpsc::channel(PEER_CHANNEL);
            let link = Arc::new(RoomLink {
                ws: ws.clone(),
                rx: tokio::sync::Mutex::new(rx),
                self_id,
                status: status.clone(),
                active: AtomicBool::new(false),
            });
            match router.try_add_link(header.src, link.clone()).await {
                Ok(true) => {
                    link.active.store(true, Ordering::Relaxed);
                    status.inc_peers();
                    links.insert(header.src, tx.clone());
                    tx
                }
                Ok(false) => continue,
                Err(e) => {
                    tracing::debug!("边缘房间建链失败 {}: {e}", header.src);
                    continue;
                }
            }
        };
        if sender.send(frame).await.is_err() {
            links.remove(&header.src);
        }
    }
}

/// 边缘房间 Gossip 的装帧结果。
struct PackedGossip {
    /// 可直接发送的帧载荷（每个都是一条 ≤ `MAX_FRAME` 的 Gossip 载荷）。
    payloads: Vec<Vec<u8>>,
    /// 走了**跨帧分片**的超大描述符（已单独记账，不再静默丢弃）。
    oversized: Vec<mobihop_routing::NodeDescriptor>,
}

/// 按 `MAX_FRAME` 字节上限把描述符贪心装帧，避免 2 个以上带 `NatProfile.endpoints` 的
/// 描述符合并编码超过单帧上限而被整轮跳过（导致对端永远收不到更新后的 NAT 画像）。
///
/// **单条描述符装不进一帧时不再静默丢弃**：他方描述符已签名（本机无权裁剪，
/// 裁了就验签失败），故改为**跨帧分片**（`GossipMessage.fragment`），
/// 接收端重组后签名仍可验；旧节点收到分片帧会安全忽略。
fn pack_gossip_payloads(descriptors: Vec<mobihop_routing::NodeDescriptor>) -> PackedGossip {
    let mut payloads = Vec::new();
    let mut oversized = Vec::new();
    let mut current: Vec<mobihop_routing::NodeDescriptor> = Vec::new();
    for desc in descriptors {
        let mut candidate = current.clone();
        candidate.push(desc.clone());
        if let Ok(encoded) = encode_msg(&GossipMessage {
            descriptors: candidate,
            fragment: None,
            digest: None,
            need_sync: None,
        }) {
            if encoded.len() <= MAX_FRAME {
                current.push(desc);
                continue;
            }
        }
        if !current.is_empty() {
            if let Ok(encoded) = encode_msg(&GossipMessage {
                descriptors: std::mem::take(&mut current),
                fragment: None,
                digest: None,
                need_sync: None,
            }) {
                if encoded.len() <= MAX_FRAME {
                    payloads.push(encoded);
                }
            }
        }
        match encode_msg(&GossipMessage {
            descriptors: vec![desc.clone()],
            fragment: None,
            digest: None,
            need_sync: None,
        }) {
            Ok(encoded) if encoded.len() <= MAX_FRAME => {
                current.push(desc);
            }
            Ok(_) => {
                // 单条超过单帧上限 ⇒ 跨帧分片（并记录体积画像，见 `gossip_loop`）。
                oversized.push(desc.clone());
                pack_descriptor_fragments(&desc, &mut payloads);
            }
            Err(e) => {
                tracing::warn!(node = %desc.node_id, error = %e, "边缘 Gossip 单条描述符编码失败");
            }
        }
    }
    if !current.is_empty() {
        if let Ok(encoded) = encode_msg(&GossipMessage {
            descriptors: current,
            fragment: None,
            digest: None,
            need_sync: None,
        }) {
            if encoded.len() <= MAX_FRAME {
                payloads.push(encoded);
            }
        }
    }
    PackedGossip {
        payloads,
        oversized,
    }
}

/// 把一条超大描述符切成多个分片帧（追加到 `payloads`）。
fn pack_descriptor_fragments(desc: &mobihop_routing::NodeDescriptor, payloads: &mut Vec<Vec<u8>>) {
    let fragments = match mobihop_routing::fragment_descriptor(desc) {
        Ok(fragments) => fragments,
        Err(e) => {
            tracing::warn!(
                node = %desc.node_id,
                error = %e,
                "边缘 Gossip 描述符过大且无法分片，已丢弃"
            );
            return;
        }
    };
    for fragment in fragments {
        let msg = GossipMessage {
            descriptors: Vec::new(),
            fragment: Some(fragment),
            digest: None,
            need_sync: None,
        };
        match encode_msg(&msg) {
            Ok(encoded) if encoded.len() <= MAX_FRAME => payloads.push(encoded),
            Ok(encoded) => {
                tracing::warn!(
                    node = %desc.node_id,
                    len = encoded.len(),
                    limit = MAX_FRAME,
                    "边缘 Gossip 分片帧仍超过单帧上限，已丢弃"
                );
            }
            Err(e) => {
                tracing::warn!(node = %desc.node_id, error = %e, "边缘 Gossip 分片编码失败");
            }
        }
    }
}

/// 边缘 Gossip 发送节奏：建连 / 变化即发 + 稳定态阶梯退避。
#[derive(Debug, Clone)]
struct GossipPacer {
    step: usize,
    pending_since: Option<Duration>,
}

impl GossipPacer {
    fn new() -> Self {
        Self {
            step: 0,
            pending_since: None,
        }
    }

    /// 当前稳定态等待周期。
    fn interval(&self) -> Duration {
        GOSSIP_INTERVALS[self.step.min(GOSSIP_INTERVALS.len() - 1)]
    }

    /// 一次定时发送后推进到下一档退避周期。
    fn on_scheduled_send(&mut self) {
        self.step = (self.step + 1).min(GOSSIP_INTERVALS.len() - 1);
        self.pending_since = None;
    }

    /// 建连首帧 / 变化唤醒发送后回到最短周期（10s）。
    fn on_immediate_send(&mut self) {
        self.step = 0;
        self.pending_since = None;
    }

    /// 观测到拓扑 / 描述符变化：开启或重置 1s 防抖窗口。
    fn on_change(&mut self, now: Duration) {
        self.pending_since = Some(now);
    }

    /// 防抖窗口已满（期间无新变化）则返回 true，调用方立即发送。
    fn poll_debounce(&mut self, now: Duration) -> bool {
        match self.pending_since {
            Some(since) if now.saturating_sub(since) >= GOSSIP_CHANGE_DEBOUNCE => {
                self.pending_since = None;
                true
            }
            _ => false,
        }
    }
}

/// 计算拓扑 / 描述符内容的轻量指纹（忽略续租导致的 seq/签名变化与邻居测量值抖动）。
///
/// 只关注「真正需要让对端重新发现的内容」：节点集合、虚拟地址、子网、能力、
/// 邻居成员（不含 RTT/丢包率）、NAT 画像、共享中继、别名/标签/智能体能力等。
fn descriptor_fingerprint(descriptors: &[mobihop_routing::NodeDescriptor]) -> u64 {
    let mut acc = 0u64;
    for desc in descriptors {
        let mut normalized = desc.clone();
        normalized.seq = 0;
        normalized.signature.clear();
        normalized.raw_signed_bytes = None;
        for neighbor in &mut normalized.neighbors {
            neighbor.rtt_ms = 0;
            neighbor.loss_rate = 0.0;
            neighbor.rtt_min_ms = None;
            neighbor.jitter_ms = None;
        }
        let Ok(bytes) = encode_msg(&normalized) else {
            continue;
        };
        let hash = blake3::hash(&bytes);
        let mut first = [0u8; 8];
        first.copy_from_slice(&hash.as_bytes()[..8]);
        // XOR 聚合：与描述符在快照中的迭代顺序无关。
        acc ^= u64::from_le_bytes(first);
    }
    acc
}

async fn send_gossip_snapshot(
    router: &Router,
    self_id: NodeId,
    ws: &ClientWsLink,
    counter: &mut u64,
) -> Result<(), TransportError> {
    let descriptors = router.descriptors().await;
    if descriptors.is_empty() {
        return Ok(());
    }
    let packed = pack_gossip_payloads(descriptors);
    // **可观测性**：谁、总体积、各字段体积、最大字段名 —— 记进日志与计数，
    // 下次再出现「反复重启才能连通」时能一眼定位到撑爆单帧的字段。
    for desc in &packed.oversized {
        router.note_oversized_descriptor(desc, "edge_room");
    }
    for payload in packed.payloads {
        let header = Header::new(
            MessageType::Gossip,
            self_id,
            NodeId::BROADCAST,
            *counter,
            payload.len() as u16,
        );
        *counter = counter.wrapping_add(1);
        let mut buf = Vec::with_capacity(mobihop_proto::HEADER_LEN + payload.len());
        encode_frame(&header, &payload, &mut buf)
            .map_err(|e| TransportError::InvalidFrame(format!("边缘 Gossip 帧编码失败: {e}")))?;
        ws.send(Bytes::from(buf)).await?;
    }
    Ok(())
}

async fn gossip_loop(
    router: Router,
    self_id: NodeId,
    ws: Arc<ClientWsLink>,
) -> Result<(), TransportError> {
    let started = tokio::time::Instant::now();
    let mut counter = 0u64;
    let mut pacer = GossipPacer::new();

    // 建连立即发送一次，随后稳定态按 10s → 20s → 60s 退避。
    send_gossip_snapshot(&router, self_id, &ws, &mut counter).await?;
    let mut last_fingerprint = descriptor_fingerprint(&router.descriptors().await);
    let mut next_send = tokio::time::Instant::now() + pacer.interval();

    let mut watch = tokio::time::interval(GOSSIP_WATCH_INTERVAL);
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(next_send) => {
                send_gossip_snapshot(&router, self_id, &ws, &mut counter).await?;
                pacer.on_scheduled_send();
                next_send = tokio::time::Instant::now() + pacer.interval();
                last_fingerprint = descriptor_fingerprint(&router.descriptors().await);
            }
            _ = watch.tick() => {
                let elapsed = started.elapsed();
                let fingerprint = descriptor_fingerprint(&router.descriptors().await);
                if fingerprint != last_fingerprint {
                    last_fingerprint = fingerprint;
                    pacer.on_change(elapsed);
                } else if pacer.poll_debounce(elapsed) {
                    send_gossip_snapshot(&router, self_id, &ws, &mut counter).await?;
                    pacer.on_immediate_send();
                    next_send = tokio::time::Instant::now() + pacer.interval();
                }
            }
        }
    }
}

/// 房间内一个对端的虚拟链路：发送复用共享 WSS，接收来自拆包队列。
struct RoomLink {
    ws: Arc<ClientWsLink>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    self_id: NodeId,
    status: Arc<EdgeStatus>,
    active: AtomicBool,
}

impl Drop for RoomLink {
    fn drop(&mut self) {
        if self.active.load(Ordering::Relaxed) {
            self.status.dec_peers();
        }
    }
}

impl PeerLink for RoomLink {
    fn send(&self, frame: Bytes) -> mobihop_transport::BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            // CF Worker 强制 `header.src == 本连接 peer_id`。路由层可能把其他来源的
            // 帧转发到本链路（多跳），这里必须报错而不是假装发送成功——否则调用方
            // 会误以为切换到了备用路径，且 Worker 会直接断开连接。
            let header = Header::decode(&frame)
                .map_err(|e| TransportError::InvalidFrame(format!("边缘发送帧头非法: {e}")))?;
            if header.src != self.self_id {
                return Err(TransportError::InvalidFrame(
                    "边缘房间只承载本机直发帧，拒绝转发第三方源地址".into(),
                ));
            }
            let sent = self.ws.send(frame).await;
            if sent.is_ok() {
                // WSS 出口单列记账（「中继与路径」卡片的边缘房间桶）；
                // 失败帧不计数，与 UDP 三桶「只统计真正发出去的帧」同口径。
                mobihop_transport::UdpHub::record_ws_relay_egress();
            }
            sent
        })
    }

    fn send_probe(
        &self,
        frame: Bytes,
    ) -> mobihop_transport::BoxFuture<'_, Result<(), TransportError>> {
        self.send(frame)
    }

    fn recv(&self) -> mobihop_transport::BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv().await.ok_or(TransportError::Closed)
        })
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        // 虚拟链路没有独立套接字；返回 `None` 表示不参与 UDP 地址表清理。
        None
    }

    fn is_relayed(&self) -> bool {
        true
    }

    fn is_transit_capable(&self) -> bool {
        // CF Worker 校验 header.src == 本连接 peer_id：边缘链路只能承载本机
        // 直发帧，不能成为他人多跳路径的中继跳。声明为不可中转后，路由层
        // 不会把它写进邻居声明，也不会把第三方帧选到这条链路上。
        false
    }

    fn has_fallback(&self) -> bool {
        // 边缘房间本身就是低带宽兜底；不应被路由层按「无兜底」拆链。
        true
    }

    fn wss_direction(&self) -> Option<mobihop_transport::link::WssDirection> {
        Some(mobihop_transport::link::WssDirection::Outbound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_edge(url: &str) -> Config {
        toml::from_str(&format!(
            "network_name = \"edge-test\"\npsk = \"edge-test-psk\"\nlisten = \"127.0.0.1:51820\"\n[edge]\nurl = \"{url}\"\n"
        ))
        .unwrap()
    }

    #[test]
    fn normalize_accepts_bare_and_https_but_never_plaintext() {
        assert_eq!(
            normalize_base_url("edge.example.com").unwrap(),
            "wss://edge.example.com:443"
        );
        assert_eq!(
            normalize_base_url("https://edge.example.com/").unwrap(),
            "wss://edge.example.com:443"
        );
        assert_eq!(
            normalize_base_url("wss://edge.example.com:8443").unwrap(),
            "wss://edge.example.com:8443"
        );
        for bad in [
            "http://edge.example.com",
            "ws://edge.example.com",
            "edge.example.com/mesh/abc",
            "edge.example.com/base",
            "edge.example.com?x=1",
            "edge.example.com#frag",
            "",
        ] {
            assert!(normalize_base_url(bad).is_err(), "应拒绝 {bad}");
        }
    }

    #[test]
    fn room_tag_is_derived_from_credentials_and_stays_hidden() {
        let a = config_with_edge("edge.example.com");
        let b = config_with_edge("edge.example.com");
        assert_eq!(derive_room_tag(&a), derive_room_tag(&b));
        assert_eq!(derive_room_tag(&a).len(), 32);
        assert!(derive_room_tag(&a).chars().all(|c| c.is_ascii_hexdigit()));

        let mut c = config_with_edge("edge.example.com");
        c.psk = "another-psk".into();
        assert_ne!(derive_room_tag(&a), derive_room_tag(&c));

        let spec = EdgeSpec::from_config(&a, NodeId([1; 8])).unwrap().unwrap();
        assert_eq!(spec.peer_id, "0101010101010101");
        let debug = format!("{spec:?}");
        assert!(!debug.contains(&spec.room), "Debug 不得泄露房间号: {debug}");
        assert!(debug.contains("<redacted>"));
        assert_eq!(
            spec.url(),
            format!(
                "wss://edge.example.com:443/mesh/{}?peer_id={}",
                spec.room, spec.peer_id
            )
        );

        let scrubbed = spec.scrub(&format!("failed {} {}", spec.room, spec.peer_id));
        assert!(!scrubbed.contains(&spec.room));
        assert!(!scrubbed.contains(&spec.peer_id));
        assert!(scrubbed.contains("<room>"));
    }

    #[test]
    fn room_changes_when_network_name_changes() {
        let a = config_with_edge("edge.example.com");
        let mut b = config_with_edge("edge.example.com");
        b.network_name = "edge-test-renamed".into();
        assert_ne!(derive_room_tag(&a), derive_room_tag(&b));
    }

    #[test]
    fn custom_spec_connect_ip_and_debug_redaction() {
        let config: Config = toml::from_str(
            "network_name = \"custom-net\"\npsk = \"custom-psk\"\nlisten = \"127.0.0.1:51820\"\n[edge]\nmode = \"custom\"\nurl = \"wss://custom.example.com\"\nconnect_ip_mode = \"custom\"\nconnect_ip = \"104.16.1.1\"\n",
        )
        .unwrap();
        let spec = EdgeSpec::from_config(&config, NodeId([2; 8]))
            .unwrap()
            .unwrap();
        assert_eq!(spec.mode, EdgeMode::Custom);
        assert_eq!(spec.connect_ip_mode, EdgeConnectIpMode::Custom);
        assert_eq!(spec.connect_ip, Some("104.16.1.1".parse().unwrap()));

        let debug = format!("{spec:?}");
        assert!(
            !debug.contains("104.16.1.1"),
            "Debug 不应直接输出固定 IP: {debug}"
        );
        assert!(!debug.contains(&spec.room), "Debug 不得泄露房间号: {debug}");

        let scrubbed = spec.scrub(&format!("connect to 104.16.1.1 failed room {}", spec.room));
        assert!(!scrubbed.contains("104.16.1.1"), "{scrubbed}");
        assert!(scrubbed.contains("<connect-ip>"), "{scrubbed}");
        assert!(!scrubbed.contains(&spec.room), "{scrubbed}");

        let status = EdgeStatus::new(true, Some(spec.base.clone()));
        status.set_mode("custom", "custom");
        let snap = status.snapshot();
        assert_eq!(snap.mode, "custom");
        assert_eq!(snap.connect_ip_mode, "custom");
        assert!(snap.colo.is_none() && snap.latency_ms.is_none());
    }

    #[test]
    fn retired_official_toml_and_programmatic_config_rejected() {
        let e1 = toml::from_str::<Config>(
            "network_name = \"n\"\npsk = \"p\"\nlisten = \"127.0.0.1:51820\"\n[edge]\nmode = \"official\"\n",
        )
        .unwrap_err();
        assert!(e1.to_string().contains("已下线"), "{e1}");
        let e2 = toml::from_str::<Config>(
            "network_name = \"n\"\npsk = \"p\"\nlisten = \"127.0.0.1:51820\"\n[edge]\nurl = \"wss://e.example.com\"\nconnect_ip_mode = \"official_auto\"\n",
        )
        .unwrap_err();
        assert!(e2.to_string().contains("已下线"), "{e2}");

        // 程序化构造绕过 serde 时，validate_static 同样明确拒绝。
        let mut cfg: Config = toml::from_str(
            "network_name = \"n\"\npsk = \"p\"\nlisten = \"127.0.0.1:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\n[edge]\nmode = \"custom\"\nurl = \"wss://e.example.com\"\n",
        )
        .unwrap();
        cfg.edge.as_mut().unwrap().mode = Some("official".into());
        let ve = cfg.validate_static().unwrap_err();
        assert!(ve.to_string().contains("已下线"), "{ve}");
    }
    #[test]
    fn pack_gossip_payloads_splits_oversized_batches() {
        use mobihop_crypto::identity::{IdentityKey, TunnelKey};
        use mobihop_proto::{Candidate, CandidateAddr, CandidateKind};
        use mobihop_routing::{NatProfile, NodeDescriptor};

        let make_desc = |seed: u8| {
            let id_key = IdentityKey::generate();
            let tun_key = TunnelKey::generate();
            let mut desc = NodeDescriptor::new(&id_key, &tun_key);
            desc.nat_profile = Some(NatProfile {
                mapping: "APDM".into(),
                filtering: "port-change-blocked".into(),
                mapped_port: Some(60000 + u16::from(seed)),
                port_step: Some(1),
                endpoints: (0..6u16)
                    .map(|i| {
                        Candidate::new(
                            CandidateAddr::V4 {
                                ip: [203, 0, 113, seed],
                                port: 60000 + i,
                            },
                            CandidateKind::ServerReflexive,
                        )
                    })
                    .collect(),
            });
            desc.sign(&id_key).unwrap();
            desc
        };

        let descriptors: Vec<NodeDescriptor> = (1..=6u8).map(make_desc).collect();
        let whole = encode_msg(&GossipMessage {
            descriptors: descriptors.clone(),
            fragment: None,
            digest: None,
            need_sync: None,
        })
        .unwrap();
        assert!(
            whole.len() > MAX_FRAME,
            "6 条带 endpoints 的描述符必须超过单帧上限才能测拆分逻辑"
        );

        let payloads = pack_gossip_payloads(descriptors).payloads;
        assert!(payloads.len() >= 2, "必须拆分为多帧发送");
        let mut unpacked = 0usize;
        for payload in payloads {
            assert!(payload.len() <= MAX_FRAME);
            let msg: GossipMessage = mobihop_proto::decode_msg(&payload).unwrap();
            unpacked += msg.descriptors.len();
        }
        assert_eq!(unpacked, 6, "拆帧后不得丢失任何描述符");
    }

    /// ② 超大描述符**不再被静默整条丢弃**：改走跨帧分片，且每片都能装进单帧。
    #[test]
    fn oversized_descriptor_is_fragmented_instead_of_dropped() {
        use mobihop_crypto::identity::{IdentityKey, TunnelKey};
        use mobihop_routing::{NeighborEntry, NodeDescriptor};

        let id_key = IdentityKey::generate();
        let tun_key = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id_key, &tun_key);
        desc.neighbors = (1..=48u8)
            .map(|i| NeighborEntry {
                node_id: NodeId([i; 8]),
                rtt_ms: 10 + u32::from(i),
                loss_rate: 0.01 * f64::from(i),
                rtt_min_ms: Some(5),
                jitter_ms: Some(1),
            })
            .collect();
        desc.sign(&id_key).unwrap();
        assert!(
            desc.encoded_size() > MAX_FRAME,
            "构造的描述符必须超过单帧上限"
        );

        let packed = pack_gossip_payloads(vec![desc.clone()]);
        assert_eq!(packed.oversized.len(), 1, "超大描述符必须被识别出来");
        assert!(
            !packed.payloads.is_empty(),
            "超大描述符必须被分片发出，而不是整条丢弃"
        );
        let mut fragments = Vec::new();
        for payload in &packed.payloads {
            assert!(payload.len() <= MAX_FRAME, "每个分片帧都必须装进单帧");
            let msg: GossipMessage = mobihop_proto::decode_msg(payload).unwrap();
            if let Some(fragment) = msg.fragment {
                fragments.push(fragment);
            }
        }
        assert!(fragments.len() >= 2, "必须切成多片");

        // 重组后签名仍可验 ⇒ 对端拿到的仍是可信描述符。
        let mut assembler = mobihop_routing::GossipFragmentAssembler::default();
        let mut outcome = None;
        for fragment in fragments {
            match assembler.accept(desc.node_id, fragment) {
                mobihop_routing::FragmentOutcome::Pending => {}
                other => {
                    outcome = Some(other);
                    break;
                }
            }
        }
        let mobihop_routing::FragmentOutcome::Reassembled(reassembled) =
            outcome.expect("应重组完成")
        else {
            panic!("重组必须成功");
        };
        reassembled.verify().expect("重组后的描述符必须仍能验签");
    }

    #[test]
    fn gossip_pacer_backs_off_from_10s_to_20s_to_60s() {
        let mut pacer = GossipPacer::new();
        assert_eq!(pacer.interval(), Duration::from_secs(10));
        pacer.on_scheduled_send();
        assert_eq!(pacer.interval(), Duration::from_secs(20));
        pacer.on_scheduled_send();
        assert_eq!(pacer.interval(), Duration::from_secs(60));
        pacer.on_scheduled_send();
        assert_eq!(pacer.interval(), Duration::from_secs(60), "60s 封顶");

        // 立即发送（建连/变化唤醒）后回到最短周期。
        pacer.on_immediate_send();
        assert_eq!(pacer.interval(), Duration::from_secs(10));
    }

    #[test]
    fn gossip_pacer_debounces_topology_changes_by_one_second() {
        let mut pacer = GossipPacer::new();
        pacer.on_change(Duration::from_millis(100));
        assert!(!pacer.poll_debounce(Duration::from_millis(1099)));
        assert!(pacer.poll_debounce(Duration::from_millis(1100)));
        assert!(
            !pacer.poll_debounce(Duration::from_millis(1200)),
            "发送后应清空待发"
        );

        // 防抖窗口内的新变化会重置 1s 窗口。
        pacer.on_change(Duration::from_millis(2000));
        pacer.on_change(Duration::from_millis(2500));
        assert!(!pacer.poll_debounce(Duration::from_millis(3000)));
        assert!(!pacer.poll_debounce(Duration::from_millis(3499)));
        assert!(pacer.poll_debounce(Duration::from_millis(3500)));
    }

    #[test]
    fn descriptor_fingerprint_tracks_topology_but_ignores_lease_refresh() {
        use mobihop_crypto::identity::{IdentityKey, TunnelKey};
        use mobihop_routing::{NeighborEntry, NodeDescriptor};

        let id_key = IdentityKey::generate();
        let tun_key = TunnelKey::generate();
        let desc = NodeDescriptor::new(&id_key, &tun_key);

        // 仅 seq 增加 + 重签（续租）：指纹不变，避免 30s 续租不断重置退避。
        let mut refreshed = desc.clone();
        refreshed.seq += 1;
        refreshed.sign(&id_key).unwrap();
        assert_eq!(
            descriptor_fingerprint(std::slice::from_ref(&desc)),
            descriptor_fingerprint(std::slice::from_ref(&refreshed)),
        );

        // 邻居测量值抖动：不算拓扑变化。
        let mut with_neighbor = desc.clone();
        with_neighbor.neighbors = vec![NeighborEntry {
            node_id: NodeId([9; 8]),
            rtt_ms: 10,
            loss_rate: 0.0,
            rtt_min_ms: Some(8),
            jitter_ms: Some(1),
        }];
        with_neighbor.sign(&id_key).unwrap();
        let mut noisy = with_neighbor.clone();
        noisy.neighbors[0].rtt_ms = 123;
        noisy.neighbors[0].loss_rate = 0.25;
        noisy.sign(&id_key).unwrap();
        assert_eq!(
            descriptor_fingerprint(std::slice::from_ref(&with_neighbor)),
            descriptor_fingerprint(std::slice::from_ref(&noisy)),
        );

        // 邻居成员变化 → 指纹变化（1s 防抖后立即唤醒）。
        let mut added = with_neighbor.clone();
        added.neighbors.push(NeighborEntry {
            node_id: NodeId([10; 8]),
            rtt_ms: 0,
            loss_rate: 0.0,
            rtt_min_ms: None,
            jitter_ms: None,
        });
        added.sign(&id_key).unwrap();
        assert_ne!(
            descriptor_fingerprint(std::slice::from_ref(&with_neighbor)),
            descriptor_fingerprint(std::slice::from_ref(&added)),
        );

        // 节点集合变化 / 顺序无关（XOR 聚合）。
        assert_ne!(
            descriptor_fingerprint(std::slice::from_ref(&desc)),
            descriptor_fingerprint(&[desc.clone(), added.clone()]),
        );
        let pair_a = descriptor_fingerprint(&[desc.clone(), added.clone()]);
        let pair_b = descriptor_fingerprint(&[added.clone(), desc.clone()]);
        assert_eq!(pair_a, pair_b);
    }
}
