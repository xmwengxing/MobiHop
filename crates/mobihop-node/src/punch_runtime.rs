//! M4 打洞运行时驱动（node 侧，接入 UdpHub / Router 真实 socket）。
//!
//! 三个协作循环：
//! - **observer**：消费 `UdpHub::observe_incoming` 上报的 `(源 SocketAddr, 帧副本)`，
//!   处理全部 `0x05 HolePunch` 消息（STUN-lite 应答、候选交换、探测、Ack、直连升级）。
//!   真实源地址是 STUN-lite 反射地址与直连地址的唯一可信来源。
//! - **initiator**：启动时向已知公网 seed 发 STUN-lite 查询；周期性对「经中继的对端」
//!   发起 PunchRequest、在约定时刻同步高频探测、窗口结束未成功则降级中继。
//! - **clock**：把协调器的模型化时间同步到真实墙钟，驱动超时判定。
//!
//! 纪律：只有收到合法 `PunchAck` 才 `Router::replace_link` 升级直连（先探测后切换）；
//! 失败/超时保持中继，绝不宣称直连成功。打洞帧与会话数据帧共用同一 UDP socket。

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, CandidateAddr, CandidateKind, Header,
    MessageType, NodeId, PunchMessage, MAX_FRAME,
};
use mobihop_routing::{NatProfile, Router, MAX_PROFILE_ENDPOINTS};
use mobihop_transport::stun::{self, ProbeRound, StunObservations};
use mobihop_transport::{
    DedicatedUdpLink, UdpHub, UdpSocketPool, DEFAULT_BOTH_SYM_SOCKETS, DEFAULT_SYM_TO_CONE_SOCKETS,
};
use tokio::sync::mpsc;

use crate::punch::PunchCoordinator;

/// 单个实例的 STUN 探测配置。
///
/// D8-P4：配置随实例传入 `StunProbeRunner`，不再有进程级 `OnceLock`；
/// 同一进程的多个网络实例可以使用不同服务器池和超时。
#[derive(Clone, Debug)]
pub struct StunStartup {
    /// 原始 `host:port` 服务器池（探测任务异步解析，避免阻塞节点启动）。
    pub servers: Vec<String>,
    /// 单轮探测超时。
    pub timeout: Duration,
    /// 是否追加 `CHANGE-REQUEST` 过滤探测（RFC 5780）。
    pub probe_filtering: bool,
}

/// 一个实例独占的 STUN 状态句柄。
pub type StunStatusHandle = Arc<StdMutex<StunProbeStatus>>;

/// 新建默认（未探测）的实例状态。
pub fn new_stun_status_handle() -> StunStatusHandle {
    Arc::new(StdMutex::new(StunProbeStatus::default()))
}

const STUN_REPLY_CAP: usize = 64;
/// Phase B：多 socket 生日悖论打洞窗口（毫秒）。
const MULTI_SOCKET_PUNCH_WINDOW_MS: u64 = 5_000;
/// Phase B：发起方等待 `PunchReply(nonce)` 的上限（毫秒），确保对端已收到本轮 `PunchRequest`
/// 并同步切换到同一 `nonce` 后再打开多 socket 池，避免高抖动 WSS 下直连探测先到被拒或空耗 CGNAT 端口。
const MULTI_SOCKET_REPLY_WAIT_MS: u64 = 2_500;
/// Phase B：锥形侧响应对称对端时的微型限速批大小与批间隔（4 包 / 40ms ≈ 100 pkt/s）。
///
/// 避免 Windows 默认 15.6ms 时钟粒度造成发包抖动，同时严控速率防止触发家用路由或宽带 UDP 整形。
const BIRTHDAY_SCAN_MINI_BATCH: u64 = 4;
const BIRTHDAY_SCAN_PACE_MS: u64 = 40;
/// 周期 STUN 映射刷新间隔（秒）：既能跟踪家用路由器映射漂移，又避免高频刷新惊扰退避冷却。
const STUN_PERIODIC_REFRESH_SECS: u64 = 180;
/// 单轮探测包上限（Initiator / Responder / 多 socket 池均受同一 `PunchBudget` 约束）。
const INITIATOR_STAGE0_MAX_PROBES: u32 = 64;
const INITIATOR_STAGE2_MAX_PROBES: u32 = 240;
const MULTI_SOCKET_MAX_PROBES: u32 = 160;
const RESPONDER_STAGE0_MAX_PROBES: u32 = 48;
const RESPONDER_STAGE2_MAX_PROBES: u32 = 200;
const RESPONDER_MULTI_SOCKET_MAX_PROBES: u32 = 128;
/// 响应方连续未直连时的指数退避冷却（10s → 20s → 40s → 80s → 160s → 300s）。
const RESPONDER_BASE_COOLDOWN_MS: u64 = 10_000;
const RESPONDER_MAX_COOLDOWN_MS: u64 = 300_000;

/// P0：打洞观测计数（进程级，`status` 只读）。
///
/// 这些计数回答「打洞有没有发生、卡在哪一步」：请求/应答/探测/Ack/升级/失败。
#[derive(Default)]
struct PunchMetrics {
    attempts: AtomicU64,
    requests_sent: AtomicU64,
    requests_received: AtomicU64,
    replies_sent: AtomicU64,
    replies_received: AtomicU64,
    probes_sent: AtomicU64,
    probes_received: AtomicU64,
    acks_sent: AtomicU64,
    acks_received: AtomicU64,
    upgrades: AtomicU64,
    failures: AtomicU64,
    stun_reply_drops: AtomicU64,
    first_attempt_ms: AtomicU64,
    direct_at_ms: AtomicU64,
}

static PUNCH_METRICS: OnceLock<PunchMetrics> = OnceLock::new();

fn metrics() -> &'static PunchMetrics {
    PUNCH_METRICS.get_or_init(PunchMetrics::default)
}

/// P0：打洞观测快照（供 `mobihop status` 展示）。
#[derive(Clone, Copy, Debug, Default)]
pub struct PunchMetricsSnapshot {
    pub attempts: u64,
    pub requests_sent: u64,
    pub requests_received: u64,
    pub replies_sent: u64,
    pub replies_received: u64,
    pub probes_sent: u64,
    pub probes_received: u64,
    pub acks_sent: u64,
    pub acks_received: u64,
    pub upgrades: u64,
    pub failures: u64,
    pub stun_reply_drops: u64,
    pub time_to_direct_ms: Option<u64>,
}

/// 读取打洞观测快照。
pub fn metrics_snapshot() -> PunchMetricsSnapshot {
    snapshot_metrics(metrics())
}

/// 单对端打洞统计上限（超过时淘汰最早更新的对端，防止恶意节点洪泛撑爆内存）。
const MAX_PEER_PUNCH_STATS: usize = 1_024;

#[derive(Clone, Debug, Default)]
struct PeerPunchStats {
    attempts: u64,
    probes_sent: u64,
    probes_received: u64,
    acks_sent: u64,
    acks_received: u64,
    upgrades: u64,
    failures: u64,
    attempt_started_ms: u64,
    last_duration_ms: Option<u64>,
    last_update_ms: u64,
}

/// 按对端维度的打洞统计快照（Phase 0 可观测性）。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PeerPunchMetricsSnapshot {
    pub attempts: u64,
    pub probes_sent: u64,
    pub probes_received: u64,
    pub acks_sent: u64,
    pub acks_received: u64,
    pub upgrades: u64,
    pub failures: u64,
    pub last_duration_ms: Option<u64>,
    pub reply_rate: f64,
}

fn peer_metrics_map() -> &'static StdMutex<std::collections::HashMap<NodeId, PeerPunchStats>> {
    static MAP: OnceLock<StdMutex<std::collections::HashMap<NodeId, PeerPunchStats>>> =
        OnceLock::new();
    MAP.get_or_init(|| StdMutex::new(std::collections::HashMap::new()))
}

fn update_peer_stats(peer: NodeId, f: impl FnOnce(&mut PeerPunchStats, u64)) {
    let now = unix_now_ms();
    let mut map = peer_metrics_map().lock().unwrap_or_else(|e| e.into_inner());
    if !map.contains_key(&peer) && map.len() >= MAX_PEER_PUNCH_STATS {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, s)| s.last_update_ms)
            .map(|(k, _)| *k)
        {
            map.remove(&oldest);
        }
    }
    let entry = map.entry(peer).or_default();
    f(entry, now);
    entry.last_update_ms = now;
}

fn peer_stats_to_snapshot(s: &PeerPunchStats) -> PeerPunchMetricsSnapshot {
    let reply_rate = if s.probes_sent == 0 {
        0.0
    } else {
        (s.acks_received as f64 / s.probes_sent as f64).clamp(0.0, 1.0)
    };
    PeerPunchMetricsSnapshot {
        attempts: s.attempts,
        probes_sent: s.probes_sent,
        probes_received: s.probes_received,
        acks_sent: s.acks_sent,
        acks_received: s.acks_received,
        upgrades: s.upgrades,
        failures: s.failures,
        last_duration_ms: s.last_duration_ms,
        reply_rate,
    }
}

/// 读取指定对端的打洞统计快照。
pub fn peer_metrics_snapshot(peer: NodeId) -> Option<PeerPunchMetricsSnapshot> {
    let map = peer_metrics_map().lock().unwrap_or_else(|e| e.into_inner());
    map.get(&peer).map(peer_stats_to_snapshot)
}

/// 读取所有已记录对端的打洞统计快照（按 `NodeId` 排序）。
pub fn all_peer_metrics() -> Vec<(NodeId, PeerPunchMetricsSnapshot)> {
    let map = peer_metrics_map().lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<(NodeId, PeerPunchMetricsSnapshot)> = map
        .iter()
        .map(|(id, s)| (*id, peer_stats_to_snapshot(s)))
        .collect();
    out.sort_by_key(|(id, _)| id.0);
    out
}

fn record_peer_attempt(peer: NodeId) {
    metrics().attempts.fetch_add(1, Ordering::Relaxed);
    mark_first_attempt();
    update_peer_stats(peer, |s, now| {
        s.attempts = s.attempts.saturating_add(1);
        s.attempt_started_ms = now;
    });
}

fn record_peer_probe_sent(peer: NodeId) {
    record_peer_probes_sent(peer, 1);
}

fn record_peer_probes_sent(peer: NodeId, count: u64) {
    if count == 0 {
        return;
    }
    metrics().probes_sent.fetch_add(count, Ordering::Relaxed);
    update_peer_stats(peer, |s, _| {
        s.probes_sent = s.probes_sent.saturating_add(count);
    });
}

fn record_peer_probe_received(peer: NodeId) {
    metrics().probes_received.fetch_add(1, Ordering::Relaxed);
    update_peer_stats(peer, |s, _| {
        s.probes_received = s.probes_received.saturating_add(1);
    });
}

fn record_peer_ack_sent(peer: NodeId, count: u64) {
    metrics().acks_sent.fetch_add(count, Ordering::Relaxed);
    update_peer_stats(peer, |s, _| {
        s.acks_sent = s.acks_sent.saturating_add(count);
    });
}

fn record_peer_ack_received(peer: NodeId) {
    metrics().acks_received.fetch_add(1, Ordering::Relaxed);
    update_peer_stats(peer, |s, _| {
        s.acks_received = s.acks_received.saturating_add(1);
    });
}

fn record_peer_upgrade(peer: NodeId) {
    metrics().upgrades.fetch_add(1, Ordering::Relaxed);
    mark_direct();
    update_peer_stats(peer, |s, now| {
        s.upgrades = s.upgrades.saturating_add(1);
        if s.attempt_started_ms > 0 && now >= s.attempt_started_ms {
            s.last_duration_ms = Some(now - s.attempt_started_ms);
        }
    });
}

fn record_peer_failure(peer: NodeId) {
    metrics().failures.fetch_add(1, Ordering::Relaxed);
    update_peer_stats(peer, |s, now| {
        s.failures = s.failures.saturating_add(1);
        if s.attempt_started_ms > 0 && now >= s.attempt_started_ms {
            s.last_duration_ms = Some(now - s.attempt_started_ms);
        }
    });
}

/// 入站打洞观察者过滤器：只放行 `HolePunch` 控制帧与非 MobiHop 线速帧（如裸 STUN 回包）。
///
/// 避免数据面流量洪泛占满 `UdpHub` 有界观察者队列、挤掉关键打洞探测/确认帧。
pub(crate) fn is_punch_or_stun_frame(hdr: Option<&mobihop_proto::Header>) -> bool {
    hdr.is_none() || hdr.is_some_and(|h| h.msg_type == MessageType::HolePunch)
}

fn snapshot_metrics(m: &PunchMetrics) -> PunchMetricsSnapshot {
    let first = m.first_attempt_ms.load(Ordering::Relaxed);
    let direct = m.direct_at_ms.load(Ordering::Relaxed);
    PunchMetricsSnapshot {
        attempts: m.attempts.load(Ordering::Relaxed),
        requests_sent: m.requests_sent.load(Ordering::Relaxed),
        requests_received: m.requests_received.load(Ordering::Relaxed),
        replies_sent: m.replies_sent.load(Ordering::Relaxed),
        replies_received: m.replies_received.load(Ordering::Relaxed),
        probes_sent: m.probes_sent.load(Ordering::Relaxed),
        probes_received: m.probes_received.load(Ordering::Relaxed),
        acks_sent: m.acks_sent.load(Ordering::Relaxed),
        acks_received: m.acks_received.load(Ordering::Relaxed),
        upgrades: m.upgrades.load(Ordering::Relaxed),
        failures: m.failures.load(Ordering::Relaxed),
        stun_reply_drops: m.stun_reply_drops.load(Ordering::Relaxed),
        time_to_direct_ms: (first > 0 && direct >= first).then(|| direct - first),
    }
}

fn mark_first_attempt() {
    let m = metrics();
    let now = unix_now_ms();
    let _ = m
        .first_attempt_ms
        .compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
}

fn mark_direct() {
    let m = metrics();
    let now = unix_now_ms();
    let _ = m
        .direct_at_ms
        .compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
}

/// 公共 STUN 探测状态快照（供本地 RPC `Status` 展示）。
///
/// 字段语义：`nat_type` 是**主动探测判定的真实值**（`detected`）；
/// 配置里的 `nat_type` 是**声明值**（`declared`），两者在 RPC 响应中分开呈现。
#[derive(Clone, Debug)]
pub struct StunProbeStatus {
    /// 状态机：`disabled`（未配置/空池）/ `running` / `done` / `failed`。
    pub state: &'static str,
    /// 判定出的 NAT 类型标签（`None` = 未完成或失败）。
    pub nat_type: Option<String>,
    /// 置信度（high/medium/low）。
    pub confidence: Option<String>,
    /// 映射行为判据（EIM/ADM/APDM/insufficient）。
    pub mapping: Option<String>,
    /// 过滤行为判据。
    pub filtering: Option<String>,
    /// 逐条判定理由。
    pub reasons: Vec<String>,
    /// 共识映射地址（`ip:port`；对称 NAT 不可用则为 `None`）。
    pub mapped: Option<String>,
    /// 去重后的映射地址个数：1 = 一致（EIM）；>1 = 地址/端口相关映射（APDM）。
    ///
    /// U-10：热点 CGNAT 下 `mapped` 为 `None` 曾经看不出原因（像"探测失败"），
    /// 现在配合 `observed` 可以直接看出"每个服务器各报了哪个端口"。
    pub mapped_variants: usize,
    /// 每个映射轮观测的详情（`服务器 → 映射地址` 或 `服务器 → 失败原因`）。
    pub observed: Vec<String>,
    /// 有效回包的服务器数。
    pub servers_ok: usize,
    /// 探测的服务器总数（解析成功数）。
    pub servers_total: usize,
    /// 探测总耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 失败原因（解析失败等）。
    pub error: Option<String>,
}

impl Default for StunProbeStatus {
    fn default() -> Self {
        Self {
            state: "disabled",
            nat_type: None,
            confidence: None,
            mapping: None,
            filtering: None,
            reasons: Vec::new(),
            mapped: None,
            mapped_variants: 0,
            observed: Vec::new(),
            servers_ok: 0,
            servers_total: 0,
            elapsed_ms: 0,
            error: None,
        }
    }
}

/// 读取某个实例的 STUN 探测状态快照（未探测/禁用时为默认快照）。
pub fn stun_status(handle: &StunStatusHandle) -> StunProbeStatus {
    handle.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn update_status(handle: &StunStatusHandle, update: impl FnOnce(&mut StunProbeStatus)) {
    let mut guard = handle.lock().unwrap_or_else(|e| e.into_inner());
    update(&mut guard);
}

/// 把一次探测结果压成「逐台映射观测 + 去重映射数」（U-10）。
///
/// 抽成纯函数是为了可单测：每个实例的状态各自独立，测试可并行驱动不同 runner。
fn summarize_mapping(result: &stun::StunObservations) -> (Vec<String>, usize) {
    let observed: Vec<String> = result
        .observations
        .iter()
        .filter(|observation| observation.phase == stun::ProbePhase::Mapping)
        .map(|observation| match observation.mapped {
            Some(addr) => format!("{} → {}", observation.dest, SocketAddr::from(addr)),
            None => format!(
                "{} → {}",
                observation.dest,
                observation
                    .error
                    .map(|e| format!("{e:?}"))
                    .unwrap_or_else(|| "无回包".to_string())
            ),
        })
        .collect();
    (observed, result.mapped_candidates().len())
}

/// 启动后台 STUN 探测（**绝不阻塞节点启动**；失败/超时只记状态，不影响组网）。
///
/// 使用节点**已绑定的监听 socket** 发 Binding Request：这样得到的映射地址
/// 与真实数据面一致，可直接作为 `PunchCoordinator` 反射候选；
/// 裸 STUN 回包由 observer 循环识别后转交本任务（不污染 MobiHop 帧路径）。
pub struct StunProbeRunner {
    startup: StunStartup,
    hub: Arc<UdpHub>,
    coordinator: Arc<StdMutex<PunchCoordinator>>,
    round: tokio::sync::Mutex<StunRound>,
    /// 本实例独占的状态；RPC/Doctor/NAT 画像只读这里。
    status: StunStatusHandle,
    /// STUN 得到新公网/IPv6 候选时立即唤醒打洞循环。
    repunch_notify: Option<Arc<tokio::sync::Notify>>,
}

impl StunProbeRunner {
    /// 本实例的状态句柄（供控制 API、指标、Doctor 与 NAT 画像共享）。
    pub fn status_handle(&self) -> StunStatusHandle {
        self.status.clone()
    }

    /// 本实例的当前 STUN 快照。
    pub fn status(&self) -> StunProbeStatus {
        stun_status(&self.status)
    }
}

struct StunRound {
    datagrams: mpsc::Receiver<(SocketAddr, Bytes)>,
    last_start: Option<tokio::time::Instant>,
}

impl StunProbeStatus {
    pub(crate) fn http_snapshot(&self) -> mhop_rpc::StunProbeSnapshot {
        mhop_rpc::StunProbeSnapshot {
            state: self.state.into(),
            nat_type: self.nat_type.clone(),
            confidence: self.confidence.clone(),
            mapping: self.mapping.clone(),
            filtering: self.filtering.clone(),
            mapped: self.mapped.clone(),
            servers_ok: self.servers_ok,
            servers_total: self.servers_total,
            elapsed_ms: self.elapsed_ms,
            mapped_variants: self.mapped_variants,
            observed: self.observed.clone(),
        }
    }
}

#[async_trait::async_trait]
impl mhop_rpc::server::StunControl for StunProbeRunner {
    async fn probe(
        &self,
    ) -> Result<mhop_rpc::model::StunProbeResponse, mhop_rpc::server::ApiError> {
        use mhop_rpc::server::ApiError;
        let mut round = self
            .round
            .try_lock()
            .map_err(|_| ApiError::Conflict("已有一轮 STUN 探测正在进行，请稍后重试".into()))?;
        let start = tokio::time::Instant::now();
        if self.startup.servers.is_empty()
            || self.hub.local_addr().is_ok_and(|a| a.ip().is_loopback())
        {
            return Err(ApiError::Unavailable(
                if self.startup.servers.is_empty() {
                    "节点未配置 STUN 服务器"
                } else {
                    "节点只监听回环地址，不能测量外部映射"
                }
                .into(),
            ));
        }
        if round
            .last_start
            .is_some_and(|t| start.duration_since(t) < Duration::from_secs(3))
        {
            return Err(ApiError::TooManyRequests(
                "STUN 探测间隔过短，请稍后重试".into(),
            ));
        }
        round.last_start = Some(start);
        // 清空旧的迟到回包（有界）；本轮仍按新的随机事务 ID 配对。
        for _ in 0..STUN_REPLY_CAP {
            if round.datagrams.try_recv().is_err() {
                break;
            }
        }
        let (mut status, server, candidate_added) = tokio::time::timeout(
            stun_probe_budget(self.startup.timeout),
            run_stun_detection(
                &self.startup,
                &self.hub,
                &self.coordinator,
                &mut round.datagrams,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            (
                StunProbeStatus {
                    state: "failed",
                    error: Some("本轮 STUN 探测超时".into()),
                    ..Default::default()
                },
                None,
                false,
            )
        });
        if candidate_added {
            if let Some(notify) = &self.repunch_notify {
                notify.notify_one();
            }
        }
        status.elapsed_ms = start.elapsed().as_millis() as u64;
        let ok = status.servers_ok > 0;
        let note = status
            .error
            .clone()
            .or_else(|| (!ok).then(|| "本轮没有收到有效映射回包".into()));
        let response = mhop_rpc::model::StunProbeResponse {
            ok,
            reflected_addr: status.mapped.clone(),
            stun_server: server.map(|addr| addr.to_string()),
            elapsed_ms: status.elapsed_ms,
            measurement: Some(status.http_snapshot()),
            note,
        };
        update_status(&self.status, |s| *s = status);
        Ok(response)
    }
}

/// 探测任务本体（显式传入配置，便于单测用假服务器驱动同一接线）。
async fn run_stun_detection(
    startup: &StunStartup,
    hub: &UdpHub,
    coordinator: &Arc<StdMutex<PunchCoordinator>>,
    datagrams: &mut mpsc::Receiver<(SocketAddr, Bytes)>,
) -> (StunProbeStatus, Option<SocketAddr>, bool) {
    tracing::info!(
        servers = startup.servers.len(),
        timeout_ms = startup.timeout.as_millis() as u64,
        "开始后台公共 STUN 探测（不阻塞节点启动）"
    );

    // 双栈 socket（`:UdpHub` 对 IPv6 监听统一关闭 `IPV6_V6ONLY`）：先用 **IPv4** 判 NAT
    // 类型（NAT 语义只对 v4 有意义），再用一轮 IPv6 STUN 补 v6 反射候选。
    let socket_is_v6 = hub.local_addr().map(|addr| addr.is_ipv6()).unwrap_or(false);
    let prefer_ipv6 = false;
    let (servers, unresolved) = resolve_stun_servers(&startup.servers, prefer_ipv6).await;
    let servers_total = servers.len();
    if servers.is_empty() {
        let error = format!("全部 STUN 服务器无法解析（{} 个）", unresolved.len());
        tracing::warn!(%error, "公共 STUN 探测跳过：服务器不可用");
        return (
            StunProbeStatus {
                state: "failed",
                error: Some(error),
                ..Default::default()
            },
            None,
            false,
        );
    }

    let local_port = hub.local_addr().map(|addr| addr.port()).unwrap_or(0);
    let mut local_ips = stun::discover_local_ips(&servers).await;
    if let Ok(bound) = hub.local_addr() {
        let ip = bound.ip();
        if !ip.is_unspecified() && !local_ips.contains(&ip) {
            local_ips.push(ip);
        }
    }

    let started = std::time::Instant::now();
    let mut observations = Vec::new();
    let mapping_round = ProbeRound::mapping(&servers);
    observations.extend(run_probe_round(hub, datagrams, mapping_round, startup.timeout).await);

    let preliminary = StunObservations {
        local_port,
        local_ips: local_ips.clone(),
        observations: observations.clone(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    };
    if startup.probe_filtering && preliminary.classify().nat_type.is_cone() {
        if let Some(server) = stun::filtering_target(&observations) {
            let port_round = ProbeRound::change_port_probe(server);
            let port_observations =
                run_probe_round(hub, datagrams, port_round, startup.timeout).await;
            let port_honored = port_observations
                .iter()
                .any(|observation| observation.succeeded() && observation.from_changed_address());
            observations.extend(port_observations);
            if port_honored {
                let ip_round = ProbeRound::change_ip_probe(server);
                observations
                    .extend(run_probe_round(hub, datagrams, ip_round, startup.timeout).await);
            }
        }
    }

    let result = StunObservations {
        local_port,
        local_ips: local_ips.clone(),
        observations,
        elapsed_ms: started.elapsed().as_millis() as u64,
    };
    let assessment = stun::classify(&result);
    let mapped = result.consensus_mapped();
    let mapped_text = mapped.map(|addr| SocketAddr::from(addr).to_string());
    // U-10：逐台记录映射观测，`mapped` 为空时能立刻看出是「哪几台报了不同端口」。
    let (observed, mapped_variants) = summarize_mapping(&result);
    let status = StunProbeStatus {
        state: "done",
        nat_type: Some(assessment.nat_type.label().into()),
        confidence: Some(assessment.confidence.label().into()),
        mapping: Some(assessment.mapping.label().into()),
        filtering: Some(assessment.filtering.label().into()),
        reasons: assessment.reasons.clone(),
        mapped: mapped_text.clone(),
        mapped_variants,
        observed: observed.clone(),
        servers_ok: result.success_count(),
        servers_total,
        elapsed_ms: result.elapsed_ms,
        error: None,
    };
    tracing::info!(
        nat_type = assessment.nat_type.label(),
        confidence = assessment.confidence.label(),
        mapping = assessment.mapping.label(),
        filtering = assessment.filtering.label(),
        servers_ok = result.success_count(),
        servers_total,
        mapped = mapped_text.as_deref().unwrap_or("-"),
        mapped_variants,
        elapsed_ms = result.elapsed_ms,
        "公共 STUN 探测完成：NAT 类型判定"
    );
    if mapped_variants != 1 {
        // 0 = 没有可用映射；>1 = 每个目的一个端口（APDM/对称）。两种情况都不该只留一句
        // `mapped = -`：把逐台观测打出来，否则只能靠 tcpdump 猜（U-10 的原始症状）。
        tracing::info!(
            variants = mapped_variants,
            observations = ?observed,
            "STUN 映射不一致：逐台观测如下（1 台 = EIM 单端口，多台 = 每个目的各分一个端口）"
        );
    }

    // 反射候选注入：
    // - EIM / Public：外部端口固定，注入共识映射并关闭无意义的 +1..+8 端口喷洒；
    // - APDM（对称 NAT）：注入观测到的公网 IPv4 映射端口并开启前向端口喷洒，
    //   让本机能算出端口步长、发布 NatProfile.endpoints，并供对端做定向/洗牌扫描；
    // - 单台服务器成功回退：尽力注入该公网 IPv4 映射，避免仅 1 台 STUN 可达时完全失明。
    let mut candidate_added = false;
    if let Some(mapped) = assessment.reflexive {
        let injected = {
            let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
            pc.set_port_scan(0);
            pc.replace_reflexive(vec![mapped])
        };
        if injected {
            candidate_added = true;
            tracing::info!(
                mapped = %SocketAddr::from(mapped),
                "公共 STUN 反射地址已注入打洞候选（EIM/Public 已关闭无效端口喷洒）"
            );
        }
    } else if assessment.mapping == stun::MappingVerdict::AddressPortDependent {
        let pattern = result.symmetric_pattern();
        let v4_candidates: Vec<CandidateAddr> = result
            .mapped_candidates()
            .into_iter()
            .filter(|addr| SocketAddr::from(*addr).is_ipv4())
            .collect();
        let (injected_count, observed_step, new_ip_appeared) = {
            let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
            if pc.port_scan() == 0 {
                pc.set_port_scan(8);
            }
            let before = pc.reflexive_candidates();
            let prev_v4_ips: HashSet<std::net::IpAddr> = before
                .iter()
                .map(|a| SocketAddr::from(*a).ip())
                .filter(|ip| ip.is_ipv4())
                .collect();
            let changed = pc.replace_reflexive(v4_candidates);
            let after = pc.reflexive_candidates();
            let new_v4_ips: HashSet<std::net::IpAddr> = after
                .iter()
                .map(|a| SocketAddr::from(*a).ip())
                .filter(|ip| ip.is_ipv4())
                .collect();
            let count = after.iter().filter(|addr| !before.contains(addr)).count();
            let new_ip_appeared = (prev_v4_ips.is_empty() && !new_v4_ips.is_empty())
                || new_v4_ips.iter().any(|ip| !prev_v4_ips.contains(ip));
            (
                if changed { count.max(1) } else { 0 },
                pc.observed_port_step(),
                new_ip_appeared,
            )
        };
        if new_ip_appeared {
            candidate_added = true;
        }
        tracing::info!(
            pattern = pattern.map(|p| p.label()).unwrap_or("unknown"),
            injected = injected_count,
            new_ip_appeared,
            port_step = ?observed_step,
            "对称 NAT（APDM）公网 IPv4 观测映射已注入打洞候选"
        );
    } else if result.success_count() == 1 {
        if let Some(mapped) = result
            .mapped_candidates()
            .into_iter()
            .find(|addr| SocketAddr::from(*addr).is_ipv4())
        {
            let injected = {
                let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                pc.replace_reflexive(vec![mapped])
            };
            if injected {
                candidate_added = true;
                tracing::info!(
                    mapped = %SocketAddr::from(mapped),
                    "仅 1 台 STUN 服务器回包，已尽力注入公网 IPv4 反射候选"
                );
            }
        }
    }

    // 双栈：再补一轮 IPv6 映射。IPv6 没有 NAT，映射地址就是本机全局地址，
    // 对端据此可以直接打进来（免端口映射直连的关键路径）。
    if socket_is_v6 && inject_v6_reflexive(hub, datagrams, coordinator, startup, &local_ips).await {
        candidate_added = true;
    }
    (
        status,
        result.mapping_successes().first().map(|o| o.dest),
        candidate_added,
    )
}

/// 双栈 socket 的 IPv6 补充探测：只用于注入 v6 反射候选，**不**参与 NAT 类型判定。
async fn inject_v6_reflexive(
    hub: &UdpHub,
    datagrams: &mut mpsc::Receiver<(SocketAddr, Bytes)>,
    coordinator: &Arc<StdMutex<PunchCoordinator>>,
    startup: &StunStartup,
    local_ips: &[std::net::IpAddr],
) -> bool {
    let (servers, _) = resolve_stun_servers(&startup.servers, true).await;
    let v6_servers: Vec<SocketAddr> = servers.into_iter().filter(|s| s.is_ipv6()).collect();
    if v6_servers.is_empty() {
        tracing::info!("无 IPv6 STUN 端点：跳过 v6 反射候选（不影响 IPv4 打洞）");
        return false;
    }
    let local_port = hub.local_addr().map(|addr| addr.port()).unwrap_or(0);
    let started = std::time::Instant::now();
    let observations = run_probe_round(
        hub,
        datagrams,
        ProbeRound::mapping(&v6_servers),
        startup.timeout,
    )
    .await;
    let result = StunObservations {
        local_port,
        local_ips: local_ips.to_vec(),
        observations,
        elapsed_ms: started.elapsed().as_millis() as u64,
    };
    let assessment = stun::classify(&result);
    // A2：IPv6 没有 NAT，哪怕只有 1 台 IPv6 STUN 服务器回包也能确定本机真实出站全局 IPv6
    // （Windows 上尤为关键：它选中的正是可入站的 SuffixOrigin=Random 隐私地址）。
    // `stun::classify` 要求 ≥2 台才给 reflexive，单台回包时会丢掉有效 v6 候选；这里回退到首条成功观测。
    let v6_mapped = assessment.reflexive.or_else(|| {
        result
            .mapping_successes()
            .into_iter()
            .find_map(|obs| obs.mapped)
    });
    if let Some(mapped) = v6_mapped {
        let injected = {
            let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
            // A3 修复：IPv6 免 NAT 映射，端口固定为本机监听端口；走 `add_static_reflexive`
            // 排在 IPv4 端口喷洒之前、不展开无意义的 +1..+8 假端口、不被载荷上限裁剪。
            pc.add_static_reflexive(mapped)
        };
        tracing::info!(
            mapped = %SocketAddr::from(mapped),
            servers_ok = result.success_count(),
            injected,
            "IPv6 反射地址（免映射直连候选）"
        );
        injected
    } else {
        tracing::info!(
            servers_ok = result.success_count(),
            "IPv6 STUN 未得到映射地址，跳过 v6 候选"
        );
        false
    }
}

/// 单个 STUN 服务器 DNS 解析硬上限：Windows 存在失效 IPv6 DNS 时 `getaddrinfo` 回退 IPv4
/// 实测约 7.6~10s；12s 硬上限保证这类主机并发一轮全部解析成功。
const STUN_DNS_TIMEOUT: Duration = Duration::from_secs(12);
/// 软提前结束门槛：已有足够多的服务器解析成功且超过该时长，不再死等个别失联域名。
const STUN_DNS_SOFT_WAIT: Duration = Duration::from_secs(2);
const STUN_DNS_EARLY_ENOUGH: usize = 3;

/// 单轮 STUN 探测的整体超时预算：最多 4 次映射/过滤探测（IPv4 探测 + 过滤计数 +
/// IPv6 补探）加两轮 DNS 解析（IPv4 首探与 IPv6 补探各自独立超时）与收尾余量。
fn stun_probe_budget(stun_timeout: Duration) -> Duration {
    stun_timeout.saturating_mul(4) + STUN_DNS_TIMEOUT * 2 + Duration::from_secs(4)
}

/// 解析服务器池：并发异步 DNS 解析（每项独立 12s 硬上限；已有 ≥3 台就绪且满 2s 即提前收尾），
/// 优先与本机 socket 同族地址（`prefer_ipv6` 决定 IPv6/IPv4 优先序），失败或超时的记录但不阻断其余端点。
async fn resolve_stun_servers(raw: &[String], prefer_ipv6: bool) -> (Vec<SocketAddr>, Vec<String>) {
    let mut join_set = tokio::task::JoinSet::new();
    for (idx, entry) in raw.iter().cloned().enumerate() {
        join_set.spawn(async move {
            let chosen = match tokio::time::timeout(
                STUN_DNS_TIMEOUT,
                tokio::net::lookup_host(entry.as_str()),
            )
            .await
            {
                Ok(Ok(addrs)) => {
                    let mut picked: Option<SocketAddr> = None;
                    for addr in addrs {
                        if addr.is_ipv6() == prefer_ipv6 {
                            picked = Some(addr);
                            break;
                        }
                        if picked.is_none() {
                            picked = Some(addr);
                        }
                    }
                    picked
                }
                Ok(Err(e)) => {
                    tracing::debug!(server = %entry, error = %e, "STUN 服务器解析失败");
                    None
                }
                Err(_) => {
                    tracing::debug!(
                        server = %entry,
                        timeout_ms = STUN_DNS_TIMEOUT.as_millis() as u64,
                        "STUN 服务器 DNS 解析超时，已跳过"
                    );
                    None
                }
            };
            (idx, entry, chosen)
        });
    }

    let started = tokio::time::Instant::now();
    let hard_deadline = started + STUN_DNS_TIMEOUT;
    let soft_deadline = started + STUN_DNS_SOFT_WAIT;
    let mut ordered: Vec<(usize, String, Option<SocketAddr>)> = Vec::with_capacity(raw.len());
    let mut resolved_count = 0usize;
    while !join_set.is_empty() {
        let wait_until = if resolved_count >= STUN_DNS_EARLY_ENOUGH {
            soft_deadline.min(hard_deadline)
        } else {
            hard_deadline
        };
        match tokio::time::timeout_at(wait_until, join_set.join_next()).await {
            Ok(Some(Ok(item))) => {
                if item.2.is_some() {
                    resolved_count += 1;
                }
                ordered.push(item);
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_) => {
                // 已满足软提前条件或到达硬上限：中止剩余慢查询，避免阻塞 STUN 探测。
                join_set.abort_all();
                break;
            }
        }
    }

    let mut seen_idx = vec![false; raw.len()];
    for (idx, _, _) in &ordered {
        if let Some(slot) = seen_idx.get_mut(*idx) {
            *slot = true;
        }
    }
    for (idx, entry) in raw.iter().enumerate() {
        if !seen_idx[idx] {
            ordered.push((idx, entry.clone(), None));
        }
    }
    ordered.sort_by_key(|(idx, _, _)| *idx);

    let mut servers = Vec::new();
    let mut unresolved = Vec::new();
    for (_, entry, chosen) in ordered {
        match chosen {
            Some(addr) if !servers.contains(&addr) => servers.push(addr),
            Some(_) => {}
            None => unresolved.push(entry),
        }
    }
    (servers, unresolved)
}

/// 发送一轮 STUN 请求并通过 observer 转交的裸回包驱动状态机（超时即收尾）。
async fn run_probe_round(
    hub: &UdpHub,
    datagrams: &mut mpsc::Receiver<(SocketAddr, Bytes)>,
    mut round: ProbeRound,
    timeout: Duration,
) -> Vec<stun::StunObservation> {
    for (dest, wire) in round.outbound() {
        if let Err(e) = hub.send_probe_to(dest, wire).await {
            tracing::debug!(%dest, error = %e, "STUN 探测报文发送失败");
        }
    }
    let deadline = tokio::time::Instant::now() + timeout;
    while round.pending() > 0 {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            maybe = datagrams.recv() => {
                match maybe {
                    Some((src, raw)) => {
                        round.feed(src, &raw);
                    }
                    None => break,
                }
            }
        }
    }
    round.finish()
}

/// 打洞运行时所需参数。
pub struct PunchRuntime {
    pub self_id: NodeId,
    pub hub: Arc<UdpHub>,
    pub router: Router,
    pub coordinator: Arc<StdMutex<PunchCoordinator>>,
    /// 已知公网 seed（用于 STUN-lite 查询与初始中继路径）。
    ///
    /// ISS-P2-09：共享句柄 —— 配置热加载后原子替换，打洞循环每轮读取快照，
    /// 对新 seed 补发 STUN-lite 查询（反射地址发现跟上新配置）。
    pub seeds: Arc<StdMutex<Vec<(NodeId, SocketAddr)>>>,
    /// 主动打洞的重试周期。
    pub retry_interval: Duration,
    /// P2-4：路径切换记录（与传输策略快照同一份账本）。
    ///
    /// `None` 只出现在单测 / 工具调用里：没有控制面时静默不记。
    pub decisions: Option<Arc<mhop_rpc::PolicyState>>,
    /// 即时重打洞唤醒信号：网络切换、中继获得新观测地址、STUN 完成或体检一键优化时触发，
    /// 打断退避睡眠并重置退避索引。
    pub repunch_notify: Option<Arc<tokio::sync::Notify>>,
    /// 中继实测 RTT（毫秒，0 = 未测量）：用于动态计算相对同步延迟 `sync_delay_ms`。
    pub relay_rtt_ms: Option<Arc<AtomicU64>>,
}

/// 启动打洞运行时（自行注册入站观察者，必须在任何探测发出前调用）。
///
/// ISS-P2-08：生产入口用**有界**观察者（容量由 hub 内部固定）——
/// 观察者把所有入站帧（含数据）复制一份；无界通道意味着对端洪泛时
/// 内存可被无限堆积。满时由 hub 丢帧 + 计数，打洞逻辑靠重试自然恢复。
pub fn spawn(rt: PunchRuntime) {
    let observer_rx = rt
        .hub
        .observe_incoming_bounded_filtered(is_punch_or_stun_frame);
    spawn_with_observer(rt, observer_rx);
}

/// 节点实例与控制 API 共享同一启动配置及收包通道。
pub fn spawn_with_stun(rt: PunchRuntime, startup: StunStartup) -> Arc<StunProbeRunner> {
    spawn_with_stun_and_signaling(rt, startup, None)
}

/// 节点完整装配入口：同时接管 UDP socket 观察者与 Router 分流来的 `0x05 HolePunch` 信令。
///
/// A1 修复：经 CF Edge Room（WSS `RoomLink`）或其它非 UDP 链路送达的 `PunchRequest` /
/// `PunchReply` 不经过 `UdpHub`，而是由 Router 本地交付经 `control_rx` 分流到 `signaling_rx`。
/// 此前 `relay_control_loop` 将非 `RelayMgmt` 帧静默丢弃，导致边缘房间模式下永远无法交换打洞候选。
pub fn spawn_with_stun_and_signaling(
    rt: PunchRuntime,
    startup: StunStartup,
    signaling_rx: Option<mpsc::Receiver<Bytes>>,
) -> Arc<StunProbeRunner> {
    let observer = rt
        .hub
        .observe_incoming_bounded_filtered(is_punch_or_stun_frame);
    install_punch(rt, observer, startup, signaling_rx)
}

/// 带外部 observer 接收端的启动入口（不配置 STUN；需要探测时用
/// [`spawn_with_stun_and_signaling`] 显式传入本实例的 `StunStartup`）。
pub fn spawn_with_observer(rt: PunchRuntime, observer_rx: mpsc::Receiver<(SocketAddr, Bytes)>) {
    let startup = StunStartup {
        servers: Vec::new(),
        timeout: Duration::from_secs(1),
        probe_filtering: false,
    };
    install_punch(rt, observer_rx, startup, None);
}

fn install_punch(
    rt: PunchRuntime,
    observer_rx: mpsc::Receiver<(SocketAddr, Bytes)>,
    startup: StunStartup,
    signaling_rx: Option<mpsc::Receiver<Bytes>>,
) -> Arc<StunProbeRunner> {
    let PunchRuntime {
        self_id,
        hub,
        router,
        coordinator,
        seeds,
        retry_interval,
        decisions,
        repunch_notify,
        relay_rtt_ms,
    } = rt;
    let notify = repunch_notify.unwrap_or_else(|| Arc::new(tokio::sync::Notify::new()));
    // P2.1：裸 STUN 回包转交通道（observer 只转「疑似 STUN」数据报）。
    let (stun_tx, stun_rx) = mpsc::channel(STUN_REPLY_CAP);
    let runner = Arc::new(StunProbeRunner {
        startup,
        hub: hub.clone(),
        coordinator: coordinator.clone(),
        round: tokio::sync::Mutex::new(StunRound {
            datagrams: stun_rx,
            last_start: None,
        }),
        status: new_stun_status_handle(),
        repunch_notify: Some(notify.clone()),
    });
    let wait_for_boot_stun =
        !runner.startup.servers.is_empty() && !hub.local_addr().is_ok_and(|a| a.ip().is_loopback());
    let boot_stun_budget = wait_for_boot_stun.then(|| stun_probe_budget(runner.startup.timeout));
    let boot = runner.clone();
    tokio::spawn(async move {
        use mhop_rpc::server::StunControl;
        let _ = boot.probe().await;
    });
    if wait_for_boot_stun {
        // 周期刷新公网映射：家用路由器/CGNAT 的 UDP 映射可能在数分钟内漂移或过期；
        // 仅启动时探测一次会长期向对端通告过期端口（真机：NAS 侧端口从 2910 变为 2535，
        // 导致后续所有打洞与扫描都瞄向旧端口）。刷新成功时替换旧候选并唤醒打洞。
        let refresh = runner.clone();
        tokio::spawn(async move {
            use mhop_rpc::server::StunControl;
            loop {
                tokio::time::sleep(Duration::from_secs(STUN_PERIODIC_REFRESH_SECS)).await;
                if let Err(error) = refresh.probe().await {
                    tracing::debug!(%error, "周期 STUN 刷新跳过");
                }
            }
        });
    }
    let shared_budget = Arc::new(StdMutex::new(crate::punch::PunchBudget::default_desktop(
        unix_now_ms(),
    )));
    spawn_clock(coordinator.clone());
    spawn_profile_publisher(router.clone(), runner.status_handle(), coordinator.clone());
    spawn_initiator(
        self_id,
        hub.clone(),
        router.clone(),
        coordinator.clone(),
        seeds,
        retry_interval,
        runner.status_handle(),
        notify,
        relay_rtt_ms,
        decisions.clone(),
        boot_stun_budget,
        shared_budget.clone(),
    );
    spawn_observer(
        self_id,
        hub,
        router,
        coordinator,
        observer_rx,
        signaling_rx,
        stun_tx,
        runner.status_handle(),
        decisions,
        shared_budget,
    );
    runner
}

/// 每 200ms 把协调器时间同步到墙钟，并对超时对端降级中继。
fn spawn_clock(coordinator: Arc<StdMutex<PunchCoordinator>>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        tick.tick().await; // 跳过首次立即触发
        loop {
            tick.tick().await;
            let now = unix_now_ms();
            let stale = {
                let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                pc.sync_now(now);
                pc.timed_out_peers()
            };
            if !stale.is_empty() {
                let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                for peer in stale {
                    if pc.on_timeout(peer) {
                        tracing::info!(%peer, "打洞超时：保持/回退中继");
                    }
                }
            }
        }
    });
}

/// 由中继实测 RTT 推导相对同步延迟（毫秒）：保证 `PunchRequest` 到达对端后
/// 双方探测窗口高度重叠，同时省去旧版固定 3 秒空等。
pub fn compute_sync_delay_ms(relay_rtt_ms: Option<u64>, default_delay_ms: u64) -> u64 {
    match relay_rtt_ms.filter(|rtt| *rtt > 0) {
        Some(rtt) => (rtt / 2).saturating_add(50).clamp(50, 400),
        None => default_delay_ms.clamp(50, 400),
    }
}

/// STUN-lite 启动查询 + 周期性对经中继对端发起同步打洞。
#[allow(clippy::too_many_arguments)]
fn spawn_initiator(
    self_id: NodeId,
    hub: Arc<UdpHub>,
    router: Router,
    coordinator: Arc<StdMutex<PunchCoordinator>>,
    seeds: Arc<StdMutex<Vec<(NodeId, SocketAddr)>>>,
    retry_interval: Duration,
    stun_status: StunStatusHandle,
    repunch_notify: Arc<tokio::sync::Notify>,
    relay_rtt_ms: Option<Arc<AtomicU64>>,
    decisions: Option<Arc<mhop_rpc::PolicyState>>,
    boot_stun_budget: Option<Duration>,
    budget: Arc<StdMutex<crate::punch::PunchBudget>>,
) {
    tokio::spawn(async move {
        // 等待启动 STUN 完成（或到达上限），避免对称 NAT 节点在 STUN 测出当前端口基准前
        // 抢先向对端发包、把过时的旧端口锁死在 NAT 映射表里，导致对端预测端口整体偏移。
        if let Some(budget) = boot_stun_budget {
            let boot_deadline = tokio::time::Instant::now() + budget;
            loop {
                let state = self::stun_status(&stun_status).state;
                if state == "done" || state == "failed" {
                    break;
                }
                let now = tokio::time::Instant::now();
                if now >= boot_deadline {
                    break;
                }
                let step = Duration::from_millis(200).min(boot_deadline - now);
                tokio::select! {
                    _ = tokio::time::sleep(step) => {}
                    _ = repunch_notify.notified() => {}
                }
            }
        }
        // ISS-P2-09：每轮读取共享 seed 快照，只对还没查过的地址补发 STUN-lite
        // 查询 —— 启动时全量查一次；热加载新增的 seed 在下一轮（最多退避周期）
        // 补上；被移除的 seed 不再查询。
        let mut queried = HashSet::new();

        // P0：中继腿建立后**立即**尝试第一轮，而不是等一个 retry_interval。
        // 失败后按 2s / 5s / 10s / retry_interval 退避；收到即时唤醒信号（网络变化/新观测地址）
        // 时立即打断睡眠并重置退避。
        let backoff = [
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(10),
            retry_interval.max(Duration::from_secs(10)),
        ];
        // Phase 2：并发调度上限 + 共享两级 Token Bucket 预算 + 在途对端去重。
        const MAX_CONCURRENT_PUNCHES: usize = 4;
        let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PUNCHES));
        let in_flight: Arc<StdMutex<HashSet<NodeId>>> = Arc::new(StdMutex::new(HashSet::new()));

        let mut backoff_idx = 0usize;
        loop {
            if backoff_idx > 0 {
                let wait = backoff[(backoff_idx - 1).min(backoff.len() - 1)];
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = repunch_notify.notified() => {
                        backoff_idx = 0;
                    }
                }
            }
            {
                let seeds_snapshot = seeds.lock().unwrap_or_else(|e| e.into_inner()).clone();
                queried.retain(|pair| seeds_snapshot.contains(pair));
                for (seed_id, seed_addr) in &seeds_snapshot {
                    if !queried.insert((*seed_id, *seed_addr)) {
                        continue;
                    }
                    let query = {
                        let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                        pc.new_stun_query()
                    };
                    send_probe_to(&hub, *seed_addr, self_id, *seed_id, &query).await;
                    tracing::debug!(seed = %seed_id, "已发起 STUN-lite 查询");
                }
            }
            let descriptors = router.descriptors().await;
            let local_profile = current_nat_profile(&stun_status, &coordinator);
            let local_is_sym = local_profile
                .as_ref()
                .is_some_and(|p| p.is_symmetric_mapping());

            // Phase 2：先筛出本轮待打洞对端，并按 Stage 0 → Stage 1 → Stage 2 优先级排序，
            // 确保同 LAN / IPv6 / 固定映射快路径永远先于难穿透对称 NAT 启动且不被其阻塞。
            let mut candidates: Vec<(crate::punch::PunchStage, NodeId, bool, bool)> = Vec::new();
            let now_tick = unix_now_ms();
            {
                let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                pc.sync_now(now_tick);
            }
            for desc in descriptors {
                let peer = desc.node_id;
                if peer == self_id {
                    continue;
                }
                if let Some(peer_profile) = desc.nat_profile.as_ref() {
                    let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    if !peer_profile.endpoints.is_empty() {
                        pc.seed_remote_candidates(peer, &peer_profile.endpoints);
                    }
                    if peer_profile.port_step.is_some() {
                        pc.set_peer_port_step(peer, peer_profile.port_step);
                    }
                }
                let next = router.tables().next_hop(peer);
                let has_link = router.has_link(peer).await;
                let direct = has_link && next == Some(peer) && !router.is_relayed_link(peer).await;
                if !direct {
                    let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    pc.note_link_not_direct(peer);
                }
                if !should_initiate_to(local_profile.as_ref(), desc.nat_profile.as_ref()) {
                    continue;
                }
                if next.is_none() || direct {
                    continue;
                }
                let peer_is_sym = should_spray_hard_sym(desc.nat_profile.as_ref());
                let (allowed, stage) = {
                    let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        pc.punch_allowed(peer) && !pc.is_direct(peer),
                        pc.classify_stage(peer, local_is_sym, peer_is_sym),
                    )
                };
                if !allowed {
                    continue;
                }
                candidates.push((stage, peer, local_is_sym, peer_is_sym));
            }
            candidates.sort_by_key(|(stage, peer, _, _)| (*stage, peer.0));

            for (stage, peer, local_is_sym, peer_is_sym) in candidates {
                {
                    let mut set = in_flight.lock().unwrap_or_else(|e| e.into_inner());
                    if !set.insert(peer) {
                        continue;
                    }
                }
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    in_flight
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&peer);
                    break;
                };
                let hub = hub.clone();
                let router = router.clone();
                let coordinator = coordinator.clone();
                let decisions = decisions.clone();
                let relay_rtt_ms = relay_rtt_ms.clone();
                let budget = budget.clone();
                let in_flight = in_flight.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let hard_sym = peer_is_sym;
                    let round_max_probes = match stage {
                        crate::punch::PunchStage::Stage2Symmetric => INITIATOR_STAGE2_MAX_PROBES,
                        _ => INITIATOR_STAGE0_MAX_PROBES,
                    };
                    let allow_birthday = {
                        let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                        pc.birthday_scan_allowed(peer)
                    };
                    let mut round_probes = 0u32;
                    let reply_before = peer_metrics_snapshot(peer)
                        .map(|s| s.acks_received)
                        .unwrap_or(0);

                    // Stage 1/2 做轻量确定性错峰抖动，平滑突发而不拖慢快路径。
                    if stage != crate::punch::PunchStage::Stage0FastPath {
                        let jitter_ms = u64::from(peer.0[7] % 4) * 15;
                        if jitter_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                        }
                    }

                    record_peer_attempt(peer);
                    let rtt_sample = relay_rtt_ms
                        .as_ref()
                        .map(|r| r.load(Ordering::Relaxed))
                        .filter(|r| *r > 0);
                    let (req, punch_at, cfg, warmup_targets) = {
                        let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                        pc.sync_now(unix_now_ms());
                        let delay_ms = compute_sync_delay_ms(rtt_sample, pc.config().sync_delay_ms);
                        let req = pc.start_punch_with_delay(peer, delay_ms);
                        let punch_at = pc.punch_at_ms(peer).unwrap_or_else(unix_now_ms);
                        let cfg = pc.config().clone();
                        let warmup = pc.fast_warmup_targets(peer);
                        (req, punch_at, cfg, warmup)
                    };
                    if send_via_router(&router, self_id, peer, &req).await {
                        metrics().requests_sent.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::info!(%peer, ?stage, "经中继发起并发 PunchRequest");

                    let nonce = match &req {
                        PunchMessage::PunchRequest { nonce, .. } => *nonce,
                        _ => 0,
                    };
                    if !warmup_targets.is_empty() {
                        let probe = {
                            let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                            pc.build_probe(nonce)
                        };
                        for target in warmup_targets {
                            if round_probes >= round_max_probes {
                                break;
                            }
                            let ok_budget = budget
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .try_acquire(peer, 1, unix_now_ms());
                            if !ok_budget {
                                break;
                            }
                            if send_probe_to(&hub, target, self_id, peer, &probe).await {
                                round_probes += 1;
                                record_peer_probe_sent(peer);
                            }
                        }
                    }

                    let now = unix_now_ms();
                    if punch_at > now {
                        tokio::time::sleep(Duration::from_millis(punch_at - now)).await;
                    }

                    let multi_socket_task = if local_is_sym && allow_birthday {
                        let pool_size = if peer_is_sym {
                            DEFAULT_BOTH_SYM_SOCKETS
                        } else {
                            DEFAULT_SYM_TO_CONE_SOCKETS
                        };
                        let coord_clone = coordinator.clone();
                        let router_clone = router.clone();
                        let decisions_clone = decisions.clone();
                        let budget_clone = budget.clone();
                        Some(tokio::spawn(async move {
                            let wait_start = tokio::time::Instant::now();
                            let reply_wait = Duration::from_millis(MULTI_SOCKET_REPLY_WAIT_MS);
                            let replied = loop {
                                let (direct, got_reply) = {
                                    let pc = coord_clone.lock().unwrap_or_else(|e| e.into_inner());
                                    (pc.is_direct(peer), pc.has_punch_reply(peer, nonce))
                                };
                                if direct {
                                    return false;
                                }
                                if got_reply {
                                    break true;
                                }
                                if wait_start.elapsed() >= reply_wait {
                                    break false;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            };
                            if !replied {
                                tracing::debug!(
                                    %peer,
                                    nonce,
                                    "未在同步窗口内收到 PunchReply，跳过本轮多 socket 池以避免空耗对称 NAT 端口"
                                );
                                return false;
                            }
                            let targets = {
                                let pc = coord_clone.lock().unwrap_or_else(|e| e.into_inner());
                                if pc.is_direct(peer) {
                                    return false;
                                }
                                if peer_is_sym {
                                    pc.both_sym_target_ports(peer)
                                } else {
                                    pc.cone_ipv4_targets(peer)
                                }
                            };
                            if targets.is_empty() {
                                return false;
                            }
                            run_multi_socket_punch(
                                self_id,
                                peer,
                                nonce,
                                pool_size,
                                targets,
                                Duration::from_millis(MULTI_SOCKET_PUNCH_WINDOW_MS),
                                coord_clone,
                                router_clone,
                                decisions_clone,
                                Some(budget_clone),
                                MULTI_SOCKET_MAX_PROBES,
                            )
                            .await
                        }))
                    } else {
                        None
                    };

                    let effective_window_ms = if local_is_sym && allow_birthday {
                        cfg.window_ms
                            .max(MULTI_SOCKET_PUNCH_WINDOW_MS + MULTI_SOCKET_REPLY_WAIT_MS)
                    } else {
                        cfg.window_ms
                    };
                    let window_start = unix_now_ms();
                    loop {
                        let already_direct = {
                            let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                            pc.is_direct(peer)
                        };
                        if already_direct {
                            break;
                        }
                        if multi_socket_task
                            .as_ref()
                            .is_some_and(|task| task.is_finished())
                        {
                            break;
                        }
                        let targets = {
                            let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                            pc.probe_targets(peer)
                        };
                        if targets.is_empty() {
                            tokio::time::sleep(Duration::from_millis(cfg.probe_interval_ms)).await;
                        } else {
                            let probe = {
                                let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                                pc.build_probe(nonce)
                            };
                            for target in targets {
                                if round_probes >= round_max_probes {
                                    break;
                                }
                                let ok_budget = budget
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .try_acquire(peer, 1, unix_now_ms());
                                if !ok_budget {
                                    break;
                                }
                                if send_probe_to(&hub, target, self_id, peer, &probe).await {
                                    round_probes += 1;
                                    record_peer_probe_sent(peer);
                                }
                            }
                            if hard_sym
                                && !local_is_sym
                                && allow_birthday
                                && round_probes < round_max_probes
                            {
                                let sweep = {
                                    let mut pc =
                                        coordinator.lock().unwrap_or_else(|e| e.into_inner());
                                    pc.hard_sym_targets(peer, cfg.hard_sym_batch)
                                };
                                for target in sweep {
                                    if round_probes >= round_max_probes {
                                        break;
                                    }
                                    let ok_budget = budget
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .try_acquire(peer, 1, unix_now_ms());
                                    if !ok_budget {
                                        break;
                                    }
                                    if send_probe_to(&hub, target, self_id, peer, &probe).await {
                                        round_probes += 1;
                                        record_peer_probe_sent(peer);
                                    }
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(cfg.probe_interval_ms)).await;
                        }
                        if unix_now_ms().saturating_sub(window_start) > effective_window_ms
                            || round_probes >= round_max_probes
                        {
                            break;
                        }
                    }
                    if let Some(task) = multi_socket_task {
                        let abort_handle = task.abort_handle();
                        if tokio::time::timeout(Duration::from_millis(150), task)
                            .await
                            .is_err()
                        {
                            abort_handle.abort();
                        }
                    }
                    let (direct, got_direct_reply) = {
                        let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                        let acks_after = peer_metrics_snapshot(peer)
                            .map(|s| s.acks_received)
                            .unwrap_or(0);
                        // 仅将真实直连 UDP Ack 计为回包；经中继转发的 PunchReply 不得清零长冷却退避。
                        (pc.is_direct(peer), acks_after > reply_before)
                    };
                    {
                        let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                        pc.record_round_result(peer, got_direct_reply, direct, unix_now_ms());
                    }
                    if !direct {
                        record_peer_failure(peer);
                        tracing::info!(
                            %peer,
                            ?stage,
                            probes = round_probes,
                            got_direct_reply,
                            allow_birthday,
                            "同步打洞窗口结束未验证直连，保持中继"
                        );
                    }
                    in_flight
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&peer);
                });
            }
            backoff_idx = backoff_idx.saturating_add(1);
        }
    });
}

/// 从 STUN 探测快照与打洞协调器构造本机 NAT 画像（含观测步长与精简候选）。
///
/// 当 STUN 尚未完成/禁用，但已通过中继观测、端口映射或本机网卡获得有效端点时，
/// 仍以 `mapping = "insufficient"` 发布精简 `endpoints`，让对端提前获得签名候选，
/// 且 `NatProfile::is_known()` 保持 `false` 不干扰角色决策。
fn current_nat_profile(
    handle: &StunStatusHandle,
    coordinator: &Arc<StdMutex<PunchCoordinator>>,
) -> Option<NatProfile> {
    let status = stun_status(handle);
    let (port_step, endpoints, latest_v4_port) = {
        let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
        (
            pc.observed_port_step(),
            pc.profile_endpoints(MAX_PROFILE_ENDPOINTS),
            pc.latest_reflexive_v4_port(),
        )
    };
    if status.state == "done" {
        if let (Some(mapping), Some(filtering)) = (status.mapping, status.filtering) {
            if mapping != "insufficient" {
                let mapped_port = status
                    .mapped
                    .as_deref()
                    .and_then(|addr| addr.rsplit_once(':'))
                    .and_then(|(_, port)| port.parse::<u16>().ok())
                    .or(latest_v4_port);
                return Some(NatProfile {
                    mapping,
                    filtering,
                    mapped_port,
                    port_step,
                    endpoints,
                });
            }
        }
    }
    if endpoints.is_empty() && port_step.is_none() {
        return None;
    }
    Some(NatProfile {
        mapping: "insufficient".into(),
        filtering: String::new(),
        mapped_port: latest_v4_port,
        port_step,
        endpoints,
    })
}

/// 是否需要对目标对端启用硬对称洗牌扫描：仅当**目标对端**为每目的独立映射（APDM/对称）时启用。
///
/// 对称侧面向锥形侧时必须保持单端口干净探测，避免把自身 NAT 映射表打爆；
/// 锥形侧作为响应方（或对称×对称双方）在目标为对称 NAT 时启用扫描。
fn should_spray_hard_sym(peer: Option<&NatProfile>) -> bool {
    matches!(peer, Some(p) if p.is_symmetric_mapping())
}

/// 判断 `PunchRequest` 携带的候选中是否存在「同一公网 IPv4 对应多个不同反射端口」。
///
/// 在边缘房间（Gossip 周期 10s）场景下，对称 NAT 节点 STUN 刚完成就会立刻发 `PunchRequest`，
/// 此时响应方可能还没收到最新 `NatProfile`；依据候选里多端口特征即可立即判定对端为对称 NAT，
/// 避免错过首轮黄金窗口。
fn candidates_indicate_symmetric_v4(candidates: &[mobihop_proto::Candidate]) -> bool {
    let mut seen: std::collections::HashMap<std::net::Ipv4Addr, u16> =
        std::collections::HashMap::new();
    for c in candidates {
        if c.kind != CandidateKind::ServerReflexive {
            continue;
        }
        if let SocketAddr::V4(v4) = SocketAddr::from(c.addr) {
            match seen.get(v4.ip()) {
                Some(&port) if port != v4.port() => return true,
                None => {
                    seen.insert(*v4.ip(), v4.port());
                }
                _ => {}
            }
        }
    }
    false
}

/// P1：是否由本端主动发起对某对端的打洞。
///
/// 规则沿用对称 NAT 的语义：
/// - 本端对称、对端锥形 ⇒ 本端发起（对称侧主动）；
/// - 本端锥形、对端对称 ⇒ 本端不发起（由对称侧发起）；
/// - 其余（含画像未知）⇒ 本端发起，保持向后兼容。
fn should_initiate_to(local: Option<&NatProfile>, peer: Option<&NatProfile>) -> bool {
    let (Some(local), Some(peer)) = (local, peer) else {
        return true;
    };
    if !local.is_known() || !peer.is_known() {
        return true;
    }
    if local.is_symmetric_mapping() {
        true
    } else {
        !peer.is_symmetric_mapping()
    }
}

/// P1：把本机 NAT 画像与精简端点持续同步进签名描述符（变化时才签发，≥2s 节流）。
fn spawn_profile_publisher(
    router: Router,
    stun_status: StunStatusHandle,
    coordinator: Arc<StdMutex<PunchCoordinator>>,
) {
    tokio::spawn(async move {
        let mut published: Option<NatProfile> = None;
        let mut last_published_at: Option<tokio::time::Instant> = None;
        loop {
            if let Some(profile) = current_nat_profile(&stun_status, &coordinator) {
                let changed = published.as_ref() != Some(&profile);
                let throttled =
                    last_published_at.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                if changed && !throttled {
                    match router.set_nat_profile(Some(profile.clone())).await {
                        Ok(()) => {
                            tracing::info!(
                                mapping = %profile.mapping,
                                filtering = %profile.filtering,
                                mapped_port = ?profile.mapped_port,
                                port_step = ?profile.port_step,
                                endpoints = profile.endpoints.len(),
                                "NAT 画像与精简端点已发布到描述符"
                            );
                            published = Some(profile);
                            last_published_at = Some(tokio::time::Instant::now());
                        }
                        Err(e) => tracing::warn!(error = %e, "NAT 画像发布失败，稍后重试"),
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
}

fn forward_stun_reply(
    tx: &mpsc::Sender<(SocketAddr, Bytes)>,
    reply: (SocketAddr, Bytes),
    m: &PunchMetrics,
) {
    if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(reply) {
        m.stun_reply_drops.fetch_add(1, Ordering::Relaxed);
    }
}

/// 处理所有入站 HolePunch 帧（含 UDP 原始观测与经 Router/WSS 送达的信令帧）。
// 装配点参数已按现有运行时拆分；再包一层结构体只会复制一遍生命周期。
#[allow(clippy::too_many_arguments)]
fn spawn_observer(
    self_id: NodeId,
    hub: Arc<UdpHub>,
    router: Router,
    coordinator: Arc<StdMutex<PunchCoordinator>>,
    mut observer_rx: mpsc::Receiver<(SocketAddr, Bytes)>,
    mut signaling_rx: Option<mpsc::Receiver<Bytes>>,
    stun_tx: mpsc::Sender<(SocketAddr, Bytes)>,
    stun_status: StunStatusHandle,
    decisions: Option<Arc<mhop_rpc::PolicyState>>,
    budget: Arc<StdMutex<crate::punch::PunchBudget>>,
) {
    tokio::spawn(async move {
        // UDP 中继场景下同一条 PunchRequest/PunchReply 可能同时经 `observer_rx` 与
        // `signaling_rx` 到达；按 (peer, nonce) 去重，避免重复回包和重复计数。
        let mut seen_req: std::collections::HashMap<NodeId, u64> = std::collections::HashMap::new();
        let mut seen_reply: std::collections::HashMap<NodeId, u64> =
            std::collections::HashMap::new();
        // 响应方并发去重与指数退避（防止远端持续重发 PunchRequest 驱动本地反复开生日扫描/多 socket 池）。
        let responder_in_flight: Arc<StdMutex<HashSet<NodeId>>> =
            Arc::new(StdMutex::new(HashSet::new()));
        let responder_backoff: Arc<StdMutex<std::collections::HashMap<NodeId, (u32, u64)>>> =
            Arc::new(StdMutex::new(std::collections::HashMap::new()));
        loop {
            let (udp_src, frame): (Option<SocketAddr>, Bytes) = match signaling_rx.as_mut() {
                Some(sig_rx) => tokio::select! {
                    item = observer_rx.recv() => match item {
                        Some((s, f)) => (Some(s), f),
                        None => break,
                    },
                    item = sig_rx.recv() => match item {
                        Some(f) => (None, f),
                        None => {
                            signaling_rx = None;
                            continue;
                        }
                    },
                },
                None => match observer_rx.recv().await {
                    Some((s, f)) => (Some(s), f),
                    None => break,
                },
            };
            let Ok((header, payload)) = decode_frame(&frame) else {
                // P2.1：无法解码为 MobiHop 帧的裸 STUN 回包转交后台探测任务；
                // 仅转发「疑似 STUN」（头部长度 + magic cookie 匹配），避免垃圾数据报进入通道。
                if let Some(src) = udp_src {
                    if stun::looks_like_stun(&frame) {
                        forward_stun_reply(&stun_tx, (src, frame), metrics());
                    }
                }
                continue;
            };
            if header.msg_type != MessageType::HolePunch {
                continue;
            }
            let Ok(msg) = decode_msg::<PunchMessage>(payload) else {
                continue;
            };
            let from = header.src;

            // 回帧先在锁外算好，避免持锁跨 await。
            // P1.5：升级必须由「本轮首次验证成功」这个**边沿**触发。
            // `is_direct` 在整个直连期间恒为真，用它做条件会让每个后续 Ack 都
            // replace_link（epoch 递增、recv_loop 重建），真机一轮刷了 28 次。
            let mut became_direct = false;
            // ① 响应方回发 probe-back（拿到属于自己的直连证据）。
            let mut probe_back: Option<PunchMessage> = None;
            let reply: Option<PunchMessage> = {
                let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                match &msg {
                    PunchMessage::StunQuery { nonce } => udp_src.map(|src| {
                        PunchCoordinator::stun_response(*nonce, CandidateAddr::from(src))
                    }),
                    PunchMessage::StunResponse { reflexive, .. } => {
                        if udp_src.is_some() {
                            let accepted = pc.on_stun_response(&msg);
                            if accepted {
                                // P0：这里必须打印**反射候选本身**，而不是回包源地址（中继）；
                                // 旧日志把 `src`（中继）当成反射地址，排障时会误判。
                                tracing::info!(
                                    candidate = %SocketAddr::from(*reflexive),
                                    "STUN-lite 获得反射地址"
                                );
                            }
                        }
                        None
                    }
                    PunchMessage::PunchRequest { nonce, .. } => {
                        if seen_req.get(&from) == Some(nonce) {
                            None
                        } else {
                            seen_req.insert(from, *nonce);
                            metrics().requests_received.fetch_add(1, Ordering::Relaxed);
                            pc.sync_now(unix_now_ms());
                            let reply = pc.on_punch_request(from, &msg);
                            if reply.is_some() {
                                metrics().replies_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            reply
                        }
                    }
                    PunchMessage::PunchReply { nonce, .. } => {
                        if seen_reply.get(&from) != Some(nonce) && pc.on_punch_reply(from, &msg) {
                            seen_reply.insert(from, *nonce);
                            metrics().replies_received.fetch_add(1, Ordering::Relaxed);
                        }
                        None
                    }
                    PunchMessage::PunchProbe { .. } => {
                        if let Some(src) = udp_src {
                            record_peer_probe_received(from);
                            let ack = pc.on_probe(from, &msg, src);
                            if ack.is_some() {
                                record_peer_ack_sent(from, 1);
                                // ① 只回 Ack 是单边的：发起方一验证成功就升级，响应方却没有
                                // 任何「收到过对方 Ack」这件事 ⇒ 永远停在「未验证」，
                                // 一升级就变成单边直连，随后按链路活性回落中继。
                                // 回 Ack 的同时回发一条 probe-back；对端 observer 会用同一
                                // nonce 回 Ack，本端 `on_ack` 点亮，两端都能升级。
                                let nonce = match &msg {
                                    PunchMessage::PunchProbe { nonce, .. } => *nonce,
                                    _ => 0,
                                };
                                if pc.should_probe_back(from, nonce) {
                                    probe_back = Some(PunchMessage::PunchProbe {
                                        from: self_id,
                                        nonce,
                                    });
                                }
                            }
                            ack
                        } else {
                            None
                        }
                    }
                    PunchMessage::PunchAck { .. } => {
                        if let Some(src) = udp_src {
                            became_direct = pc.on_ack(from, &msg, src);
                            if became_direct {
                                record_peer_ack_received(from);
                                tracing::info!(
                                    %from,
                                    ?src,
                                    skip = pc.effective_port_spray_skip(from),
                                    "直连探测已验证：准备升级链路"
                                );
                            }
                        }
                        None
                    }
                }
            };

            if let Some(reply) = &reply {
                if matches!(reply, PunchMessage::PunchReply { .. }) {
                    // PunchReply 是信令帧：统一走 Router 转发表（覆盖 CF Edge Room WSS 与
                    // UDP 中继）；若路由尚未收敛且具备 UDP 源地址则回退直发。
                    if !send_via_router(&router, self_id, from, reply).await {
                        if let Some(src) = udp_src {
                            send_probe_to(&hub, src, self_id, from, reply).await;
                        }
                    }
                } else if let Some(src) = udp_src {
                    send_probe_to(&hub, src, self_id, from, reply).await;
                }
            }
            if let (Some(back), Some(src)) = (&probe_back, udp_src) {
                send_probe_to(&hub, src, self_id, from, back).await;
            }

            // 同时打洞的另一半：**响应方也要向发起方候选持续发包**。
            //
            // 只回 Ack 不够：云安全组 / NAT 只放行「先出后进」的方向。发起方（在家庭 NAT 后）
            // 的首批探测会被 ECS 主机防火墙丢弃，而响应方不先发包就不会有 conntrack，两边互等。
            // P1.5 真机复现：入站链路不再无条件建立后，双方永远停在「未验证直连」。
            if let (
                PunchMessage::PunchRequest {
                    nonce, candidates, ..
                },
                Some(_),
            ) = (&msg, &reply)
            {
                let already_direct = {
                    let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    pc.is_direct(from)
                };
                if already_direct {
                    // 本端已处于 Direct：仅按预算回少量预热探测帮对端完成单边补齐，不再拉起多 socket/生日扫描。
                    let probe = PunchMessage::PunchProbe {
                        from: self_id,
                        nonce: *nonce,
                    };
                    let warmup: Vec<SocketAddr> = {
                        let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                        pc.fast_warmup_targets(from).into_iter().take(2).collect()
                    };
                    for target in warmup {
                        let ok = budget
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .try_acquire(from, 1, unix_now_ms());
                        if !ok {
                            break;
                        }
                        if send_probe_to(&hub, target, self_id, from, &probe).await {
                            record_peer_probe_sent(from);
                        }
                    }
                    continue;
                }

                // 响应方退避与在途去重：同一对端在冷却期内或已有响应任务在跑时，仅回复信令而不启动新一轮探测风暴。
                let now_resp = unix_now_ms();
                let in_cooldown = responder_backoff
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&from)
                    .is_some_and(|(_, until)| now_resp < *until);
                if in_cooldown {
                    tracing::debug!(%from, "响应方处于退避冷却期，跳过本轮主动探测与生日扫描");
                    continue;
                }
                let inserted = responder_in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(from);
                if !inserted {
                    tracing::debug!(%from, "响应方已有在途打洞任务，跳过重复拉起");
                    continue;
                }

                // 响应方同样同步对端签名描述符中的 NAT 画像与步长：
                // 在 Sym → Cone 场景下，Cone 侧正是响应方，必须由响应方执行定向 easy-sym 与硬对称洗牌扫描；
                // 若最新 Gossip 尚未送达，但 PunchRequest 候选已出现同 IPv4 多反射端口，同样立即视作对称 NAT 处理。
                let peer_profile = router
                    .descriptors()
                    .await
                    .into_iter()
                    .find(|d| d.node_id == from)
                    .and_then(|d| d.nat_profile);
                let local_is_sym = current_nat_profile(&stun_status, &coordinator)
                    .is_some_and(|p| p.is_symmetric_mapping());
                let inferred_sym = candidates_indicate_symmetric_v4(candidates);
                let peer_is_sym = should_spray_hard_sym(peer_profile.as_ref()) || inferred_sym;
                tracing::info!(
                    %from,
                    local_is_sym,
                    peer_is_sym,
                    inferred_sym,
                    has_profile = peer_profile.is_some(),
                    "PunchRequest 响应方对称判定"
                );

                let probe = PunchMessage::PunchProbe {
                    from: self_id,
                    nonce: *nonce,
                };
                let (
                    punch_at_ms,
                    warmup_targets,
                    targets,
                    both_sym_targets,
                    window_ms,
                    interval_ms,
                    hard_sym_batch,
                    birthday_allowed,
                ) = {
                    let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(profile) = peer_profile.as_ref() {
                        if !profile.endpoints.is_empty() {
                            pc.seed_remote_candidates(from, &profile.endpoints);
                        }
                        if profile.port_step.is_some() {
                            pc.set_peer_port_step(from, profile.port_step);
                        }
                    }
                    if peer_is_sym && pc.peer_port_step(from).is_none() {
                        pc.set_peer_port_step(from, Some(1));
                    }
                    (
                        pc.punch_at_ms(from).unwrap_or_else(unix_now_ms),
                        pc.fast_warmup_targets(from),
                        pc.direct_probe_targets(from),
                        pc.both_sym_target_ports(from),
                        pc.window_ms(),
                        pc.probe_interval_ms().max(20),
                        pc.config().hard_sym_batch,
                        pc.birthday_scan_allowed(from),
                    )
                };

                // 预热：响应方最多向 4 个高确定性候选各发一帧（受共享预算约束）。
                let mut sent_total = 0u32;
                for target in &warmup_targets {
                    let ok = budget
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .try_acquire(from, 1, unix_now_ms());
                    if !ok {
                        break;
                    }
                    if send_probe_to(&hub, *target, self_id, from, &probe).await {
                        sent_total += 1;
                        record_peer_probe_sent(from);
                    }
                }
                if targets.is_empty() {
                    tracing::warn!(
                        %from,
                        local_is_sym,
                        peer_is_sym,
                        "PunchRequest 无可用直连探测目标，跳过响应方探测"
                    );
                    responder_in_flight
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&from);
                } else {
                    let hub = hub.clone();
                    let probe = probe.clone();
                    let coord = coordinator.clone();
                    let router_clone = router.clone();
                    let decisions_clone = decisions.clone();
                    let budget_clone = budget.clone();
                    let in_flight_clone = responder_in_flight.clone();
                    let backoff_clone = responder_backoff.clone();
                    let nonce_val = *nonce;
                    tokio::spawn(async move {
                        let now = unix_now_ms();
                        if punch_at_ms > now {
                            tokio::time::sleep(Duration::from_millis(punch_at_ms - now)).await;
                        }
                        // Phase B：若双端均为对称 NAT 且允许生日扫描，响应方拉起受限多 socket 池。
                        let ms_task = if local_is_sym
                            && peer_is_sym
                            && !both_sym_targets.is_empty()
                            && birthday_allowed
                        {
                            Some(tokio::spawn(run_multi_socket_punch(
                                self_id,
                                from,
                                nonce_val,
                                DEFAULT_BOTH_SYM_SOCKETS,
                                both_sym_targets,
                                Duration::from_millis(MULTI_SOCKET_PUNCH_WINDOW_MS),
                                coord.clone(),
                                router_clone,
                                decisions_clone,
                                Some(budget_clone.clone()),
                                RESPONDER_MULTI_SOCKET_MAX_PROBES,
                            )))
                        } else {
                            None
                        };

                        if !local_is_sym && peer_is_sym && hard_sym_batch > 0 && birthday_allowed {
                            tracing::info!(
                                %from,
                                targets = targets.len(),
                                max_probes = RESPONDER_STAGE2_MAX_PROBES,
                                "响应方对称扫描开始（受预算与限频保护）"
                            );
                            for target in &warmup_targets {
                                if sent_total >= RESPONDER_STAGE2_MAX_PROBES {
                                    break;
                                }
                                let ok = budget_clone
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .try_acquire(from, 1, unix_now_ms());
                                if !ok {
                                    break;
                                }
                                if send_probe_to(&hub, *target, self_id, from, &probe).await {
                                    sent_total += 1;
                                    record_peer_probe_sent(from);
                                }
                            }
                            let scan_start = tokio::time::Instant::now();
                            let scan_budget = Duration::from_millis(MULTI_SOCKET_PUNCH_WINDOW_MS);
                            let mut sent_in_scan = 0u64;
                            while scan_start.elapsed() < scan_budget
                                && sent_total < RESPONDER_STAGE2_MAX_PROBES
                            {
                                let done = {
                                    let pc = coord.lock().unwrap_or_else(|e| e.into_inner());
                                    pc.is_direct(from)
                                };
                                if done {
                                    break;
                                }
                                let batch = {
                                    let mut pc = coord.lock().unwrap_or_else(|e| e.into_inner());
                                    pc.birthday_sym_targets(from, 32)
                                };
                                if batch.is_empty() {
                                    break;
                                }
                                for target in batch {
                                    if scan_start.elapsed() >= scan_budget
                                        || sent_total >= RESPONDER_STAGE2_MAX_PROBES
                                    {
                                        break;
                                    }
                                    if sent_in_scan.is_multiple_of(16) {
                                        let done = {
                                            let pc =
                                                coord.lock().unwrap_or_else(|e| e.into_inner());
                                            pc.is_direct(from)
                                        };
                                        if done {
                                            tracing::info!(
                                                %from,
                                                sent = sent_in_scan,
                                                "响应方对称扫描验证直连"
                                            );
                                            break;
                                        }
                                    }
                                    let ok = budget_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .try_acquire(from, 1, unix_now_ms());
                                    if !ok {
                                        tokio::time::sleep(Duration::from_millis(
                                            BIRTHDAY_SCAN_PACE_MS,
                                        ))
                                        .await;
                                        continue;
                                    }
                                    if send_probe_to(&hub, target, self_id, from, &probe).await {
                                        sent_total += 1;
                                        sent_in_scan += 1;
                                        record_peer_probe_sent(from);
                                    }
                                    if sent_in_scan.is_multiple_of(BIRTHDAY_SCAN_MINI_BATCH) {
                                        tokio::time::sleep(Duration::from_millis(
                                            BIRTHDAY_SCAN_PACE_MS,
                                        ))
                                        .await;
                                    }
                                }
                            }
                            tracing::info!(
                                %from,
                                sent = sent_in_scan,
                                "响应方对称扫描结束"
                            );
                        } else {
                            let start = unix_now_ms();
                            while unix_now_ms().saturating_sub(start) <= window_ms
                                && sent_total < RESPONDER_STAGE0_MAX_PROBES
                            {
                                let done = {
                                    let pc = coord.lock().unwrap_or_else(|e| e.into_inner());
                                    pc.is_direct(from)
                                };
                                if done {
                                    break;
                                }
                                for target in &targets {
                                    if sent_total >= RESPONDER_STAGE0_MAX_PROBES {
                                        break;
                                    }
                                    let ok = budget_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .try_acquire(from, 1, unix_now_ms());
                                    if !ok {
                                        break;
                                    }
                                    if send_probe_to(&hub, *target, self_id, from, &probe).await {
                                        sent_total += 1;
                                        record_peer_probe_sent(from);
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                            }
                        }

                        if let Some(task) = ms_task {
                            let abort_handle = task.abort_handle();
                            if tokio::time::timeout(Duration::from_millis(150), task)
                                .await
                                .is_err()
                            {
                                abort_handle.abort();
                            }
                        }
                        let is_direct = {
                            let pc = coord.lock().unwrap_or_else(|e| e.into_inner());
                            pc.is_direct(from)
                        };
                        if is_direct {
                            backoff_clone
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&from);
                        } else {
                            let mut map = backoff_clone.lock().unwrap_or_else(|e| e.into_inner());
                            let entry = map.entry(from).or_insert((0, 0));
                            entry.0 = entry.0.saturating_add(1);
                            let shift = (entry.0 - 1).min(5);
                            let wait = RESPONDER_BASE_COOLDOWN_MS
                                .saturating_mul(1u64 << shift)
                                .min(RESPONDER_MAX_COOLDOWN_MS);
                            entry.1 = unix_now_ms().saturating_add(wait);
                        }
                        in_flight_clone
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&from);
                    });
                }
            }

            // 只有「本轮首次合法 Ack」且状态机已进入 Direct 才升级链路（先探测后切换）。
            if let (true, Some(src)) = (became_direct, udp_src) {
                responder_backoff
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&from);
                let upgraded = {
                    let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    pc.is_direct(from)
                };
                if upgraded {
                    let link = hub.link_for_direct(src).await;
                    // P2-4：只有真正把路由层链路换成直连才记一次路径切换；
                    // `dual_entry` 表示升级时是否保留了原有中继腿（双入口）。
                    let mut dual_entry = None;
                    if let Err(e) = router.replace_link(from, Arc::new(link)).await {
                        tracing::warn!(%from, error = %e, "直连链路升级失败，保持中继");
                    } else if let Some(link) = hub.upgrade_to_dual(from, src).await {
                        // P1.5b：已有中继腿 ⇒ 升级为**双入口**（直连 + 经中继同一通道）。
                        // 用返回的共享句柄替换路由层链路：通道与新鲜度原子都是同一个，
                        // 不会出现「升级了另一条句柄、出口永不切」的情况；
                        // 通道未变，旧 recv_loop 仅因代次变化退出，不存在拆链抖动。
                        match router.replace_link(from, Arc::new(link)).await {
                            Ok(()) => {
                                dual_entry = Some(true);
                                record_peer_upgrade(from);
                                tracing::info!(%from, ?src, "中继→直连升级完成（双入口）");
                            }
                            Err(e) => {
                                // 替换失败 ⇒ 路由层仍是中继，不能记成“已升级”。
                                tracing::warn!(%from, error = %e, "双入口链路替换失败，保持中继");
                            }
                        }
                    } else {
                        dual_entry = Some(false);
                        record_peer_upgrade(from);
                        tracing::info!(%from, ?src, "中继→直连升级完成");
                    }
                    if let (Some(dual_entry), Some(log)) = (dual_entry, decisions.as_ref()) {
                        log.record_path_decision(mhop_rpc::PathDecision {
                            at_ms: unix_now_ms(),
                            peer: from.to_string(),
                            from: "relay".into(),
                            to: "direct".into(),
                            code: "punch_upgrade".into(),
                            detail: if dual_entry {
                                "打洞确认：中继→直连升级完成（双入口，保留中继腿）".into()
                            } else {
                                "打洞确认：中继→直连升级完成".into()
                            },
                            evidence: mhop_rpc::PathEvidence {
                                candidate: Some(src.to_string()),
                                dual_entry: Some(dual_entry),
                                ..Default::default()
                            },
                        });
                    }
                }
            }
        }
    });
}

/// Phase B：运行一轮多 socket 生日悖论打洞并在双向验证通过后将获胜 socket 移交路由层。
///
/// - 池内 `pool_size` 个临时 IPv4 socket 周期向 `targets` 发送 `PunchProbe(nonce)`，在对称 NAT 上
///   同时打开 `pool_size` 个独立外部端口映射；
/// - 任一 socket 收到对端同 `nonce` 的 `PunchProbe` 或 `PunchAck` 后，在该获胜 socket 上完成
///   双向 `PunchAck` 确认（遵守「先探测后切换」纪律），随后封装为 [`DedicatedUdpLink`] 经
///   `Router::replace_link` 升级为直连链路；其余临时 socket 随 `UdpSocketPool` 销毁自动释放。
#[allow(clippy::too_many_arguments)]
async fn run_multi_socket_punch(
    self_id: NodeId,
    peer: NodeId,
    nonce: u64,
    pool_size: usize,
    targets: Vec<SocketAddr>,
    duration: Duration,
    coordinator: Arc<StdMutex<PunchCoordinator>>,
    router: Router,
    decisions: Option<Arc<mhop_rpc::PolicyState>>,
    budget: Option<Arc<StdMutex<crate::punch::PunchBudget>>>,
    max_probes: u32,
) -> bool {
    let probe_msg = PunchMessage::PunchProbe {
        from: self_id,
        nonce,
    };
    let Some(probe_wire) = encode_punch_frame(self_id, peer, &probe_msg) else {
        return false;
    };
    let mut pool = match UdpSocketPool::bind_v4(pool_size, move |_src, data| {
        let Ok((header, payload)) = decode_frame(data) else {
            return false;
        };
        if header.msg_type != MessageType::HolePunch || header.src != peer {
            return false;
        }
        match decode_msg::<PunchMessage>(payload) {
            Ok(PunchMessage::PunchProbe { from, nonce: n })
            | Ok(PunchMessage::PunchAck { from, nonce: n, .. }) => from == peer && n == nonce,
            _ => false,
        }
    })
    .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(%peer, error = %e, "多 socket 生日悖论池绑定失败，退回单 socket 打洞");
            return false;
        }
    };
    tracing::info!(
        %peer,
        sockets = pool.len(),
        targets = targets.len(),
        "启动 Phase B 多 socket 生日悖论打洞"
    );

    let deadline = tokio::time::Instant::now() + duration;
    let max_probes = max_probes.max(1);
    let mut total_sent = 0u32;
    loop {
        let already_direct = {
            let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
            pc.is_direct(peer)
        };
        if already_direct || tokio::time::Instant::now() >= deadline {
            return already_direct;
        }

        if total_sent < max_probes {
            let wave_cap =
                (pool.len().saturating_mul(targets.len().max(1))).min(u32::MAX as usize) as u32;
            let wave_want = (max_probes - total_sent).min(wave_cap.max(1));
            let granted = match budget.as_ref() {
                Some(b) => b
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .try_acquire_up_to(peer, wave_want, unix_now_ms()),
                None => wave_want,
            };
            if granted > 0 {
                let sent = pool
                    .send_paced_to(
                        &probe_wire,
                        &targets,
                        granted as usize,
                        8,
                        Duration::from_millis(20),
                    )
                    .await;
                if sent > 0 {
                    total_sent = total_sent.saturating_add(sent as u32);
                    record_peer_probes_sent(peer, sent as u64);
                }
            }
        }

        let wait_step = Duration::from_millis(400)
            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        let hit = tokio::select! {
            item = pool.recv_hit() => item,
            _ = tokio::time::sleep(wait_step) => None,
        };
        let Some(hit) = hit else {
            continue;
        };

        let Ok((_, payload)) = decode_frame(&hit.payload) else {
            continue;
        };
        let Ok(msg) = decode_msg::<PunchMessage>(payload) else {
            continue;
        };
        let remote = hit.remote_addr;
        let winning_socket = hit.socket;

        let mut validated = false;
        match msg {
            PunchMessage::PunchAck { .. } => {
                record_peer_ack_received(peer);
                let accepted = {
                    let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    pc.on_ack(peer, &msg, remote)
                };
                if accepted {
                    // 回发 2 份 Ack 保证对端也能收到直连凭据并同步升级。
                    let ack = PunchMessage::PunchAck {
                        from: self_id,
                        nonce,
                        observed: Some(CandidateAddr::from(remote)),
                    };
                    if let Some(ack_wire) = encode_punch_frame(self_id, peer, &ack) {
                        for _ in 0..2 {
                            let _ = winning_socket.send_to(&ack_wire, remote).await;
                        }
                        record_peer_ack_sent(peer, 2);
                    }
                    validated = true;
                }
            }
            PunchMessage::PunchProbe { .. } => {
                record_peer_probe_received(peer);
                let ack = {
                    let mut pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
                    pc.on_probe(peer, &msg, remote)
                };
                let ack_wire = ack
                    .as_ref()
                    .and_then(|m| encode_punch_frame(self_id, peer, m));
                // 在获胜 socket 上双向确认（最长 1.5s），拿到对端真实 PunchAck 才升级链路。
                let confirm_deadline = tokio::time::Instant::now() + Duration::from_millis(1_500);
                let mut buf = vec![0u8; 2048];
                while tokio::time::Instant::now() < confirm_deadline {
                    if let Some(ref w) = ack_wire {
                        let _ = winning_socket.send_to(w, remote).await;
                        record_peer_ack_sent(peer, 1);
                    }
                    let _ = winning_socket.send_to(&probe_wire, remote).await;
                    record_peer_probe_sent(peer);

                    let step = Duration::from_millis(150).min(
                        confirm_deadline.saturating_duration_since(tokio::time::Instant::now()),
                    );
                    match tokio::time::timeout(step, winning_socket.recv_from(&mut buf)).await {
                        Ok(Ok((len, src))) if src == remote => {
                            let Ok((hdr, pl)) = decode_frame(&buf[..len]) else {
                                continue;
                            };
                            if hdr.msg_type != MessageType::HolePunch || hdr.src != peer {
                                continue;
                            }
                            if let Ok(reply_msg @ PunchMessage::PunchAck { .. }) =
                                decode_msg::<PunchMessage>(pl)
                            {
                                let accepted = {
                                    let mut pc =
                                        coordinator.lock().unwrap_or_else(|e| e.into_inner());
                                    pc.on_ack(peer, &reply_msg, remote)
                                };
                                if accepted {
                                    record_peer_ack_received(peer);
                                    if let Some(ref w) = ack_wire {
                                        let _ = winning_socket.send_to(w, remote).await;
                                    }
                                    validated = true;
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        if validated {
            pool.shutdown();
            // Phase 2：若当前存在中继/双入口回退腿，则包装为双入口热备 `DedicatedUdpLink`，
            // 共享 2s `DIRECT_LIVENESS` 自愈窗口与 `send_probe` 破冰能力，消除闪断 15s 黑洞。
            let existing_fallback = router
                .current_link(peer)
                .await
                .filter(|l| l.is_relayed() || l.has_fallback());
            let has_fallback = existing_fallback.is_some();
            let link = match existing_fallback {
                Some(fb) => DedicatedUdpLink::with_fallback(winning_socket, remote, fb),
                None => DedicatedUdpLink::new(winning_socket, remote),
            };
            match router.replace_link(peer, Arc::new(link)).await {
                Ok(()) => {
                    record_peer_upgrade(peer);
                    tracing::info!(
                        %peer,
                        local = %hit.local_addr,
                        remote = %remote,
                        dual_entry = has_fallback,
                        "Phase B 多 socket 生日悖论直连升级完成"
                    );
                    if let Some(log) = decisions.as_ref() {
                        log.record_path_decision(mhop_rpc::PathDecision {
                            at_ms: unix_now_ms(),
                            peer: peer.to_string(),
                            from: "relay".into(),
                            to: "direct".into(),
                            code: "punch_upgrade_multisocket".into(),
                            detail: if has_fallback {
                                "打洞确认：多 socket 生日悖论双入口热备升级完成（保留中继腿）"
                                    .into()
                            } else {
                                "打洞确认：多 socket 生日悖论直连升级完成".into()
                            },
                            evidence: mhop_rpc::PathEvidence {
                                candidate: Some(remote.to_string()),
                                dual_entry: Some(has_fallback),
                                ..Default::default()
                            },
                        });
                    }
                    return true;
                }
                Err(e) => {
                    tracing::warn!(%peer, error = %e, "多 socket 直连链路替换失败，保持中继");
                    return false;
                }
            }
        }
    }
}

/// Phase 2：处理入站 `MRBD` 认证 NAT 重绑定挑战/应答帧。
///
/// 返回 `true` 表示该帧为 `MRBD` 帧（已消费）；返回 `false` 表示非重绑定帧。
pub(crate) async fn handle_incoming_rebind_probe(
    controller: &Arc<StdMutex<mobihop_transport::rebinding::RebindingController>>,
    self_id: NodeId,
    hub: &UdpHub,
    coordinator: &Arc<StdMutex<PunchCoordinator>>,
    addr: SocketAddr,
    header_src: NodeId,
    payload: &[u8],
) -> bool {
    use mobihop_transport::rebinding::{
        decode_rebind_msg, encode_rebind_frame, verify_rebind_msg, REBIND_KIND_CHALLENGE,
        REBIND_KIND_RESPONSE,
    };
    let Some(msg) = decode_rebind_msg(payload) else {
        return false;
    };
    let key = *controller.lock().unwrap_or_else(|e| e.into_inner()).key();
    if !verify_rebind_msg(&key, header_src, self_id, &msg) {
        controller
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_forged();
        tracing::debug!(%header_src, %addr, "拒绝未认证的 NAT 重绑定探针");
        return true;
    }
    match msg.kind {
        REBIND_KIND_CHALLENGE => {
            if let Some(reply) =
                encode_rebind_frame(&key, REBIND_KIND_RESPONSE, self_id, header_src, msg.nonce)
            {
                if let Err(e) = hub.send_probe_to(addr, reply).await {
                    tracing::debug!(error = %e, %addr, "NAT 重绑定应答发送失败");
                }
            }
        }
        REBIND_KIND_RESPONSE => {
            let now_ms = unix_now_ms();
            let mig = controller
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .on_challenge_response(header_src, msg.nonce, addr, now_ms);
            if let Some(mig) = mig {
                let migrated = hub.migrate_direct_addr(mig.peer, mig.new_addr).await;
                if migrated {
                    coordinator
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .update_direct_addr(mig.peer, mig.new_addr);
                    tracing::info!(
                        peer = %mig.peer,
                        new_addr = %mig.new_addr,
                        old_addr = ?mig.old_addr,
                        "认证 NAT 重绑定完成：已原地平滑迁移直连地址（零拆链/零重握手）"
                    );
                }
            }
        }
        _ => {}
    }
    true
}

/// 用同一 UDP socket 向指定地址发一条 HolePunch 帧（不经 Router 转发表）。
pub async fn send_probe_to(
    hub: &UdpHub,
    dst_addr: SocketAddr,
    self_id: NodeId,
    dst_node: NodeId,
    msg: &PunchMessage,
) -> bool {
    let Some(frame) = encode_punch_frame(self_id, dst_node, msg) else {
        return false;
    };
    match hub.send_probe_to(dst_addr, frame).await {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!(error = %e, "打洞帧发送失败");
            false
        }
    }
}

/// 经 Router 转发表发送（PunchRequest 走中继路径到目的节点）。
async fn send_via_router(
    router: &Router,
    self_id: NodeId,
    dst_node: NodeId,
    msg: &PunchMessage,
) -> bool {
    // H2：打洞控制帧也要按对端听得懂的线速版本编码，否则旧节点会在
    // 头部版本校验处直接丢掉（旧向新发起打洞就永远不会成功）。
    let Some(frame) = encode_punch_frame_v(self_id, dst_node, msg, router.wire_version(dst_node))
    else {
        return false;
    };
    tracing::debug!(dst = %dst_node, "发送 PunchRequest 到路由");
    match router.send_frame(frame).await {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!(error = %e, "PunchRequest 发送失败（无路由则保持中继）");
            false
        }
    }
}

/// 打洞控制帧的安全载荷上限。
///
/// 早期把上限压到 160B 是为了规避台架 L2 的假丢包；真正根因是 A/B NAT
/// 公网口 MAC 冲突（已在 `nat4-matrix.sh` 修复）。压得过小会只剩预测端口，
/// 锥形 NAT（n1n1/n2n2）的真实映射端口被裁掉，只能退化中继。
/// 这里恢复到能容纳正常候选集（12 候选约 841B）的上限；仍保留协议级上限，
/// 防止恶意/异常候选制造超大控制帧。
const MAX_PUNCH_PAYLOAD: usize = 1200;

fn encode_punch_frame(self_id: NodeId, dst_node: NodeId, msg: &PunchMessage) -> Option<Bytes> {
    encode_punch_frame_v(self_id, dst_node, msg, mobihop_proto::VERSION)
}

/// H2：按指定线速版本编码打洞帧（v1 时 `key_meta` 归零）。
fn encode_punch_frame_v(
    self_id: NodeId,
    dst_node: NodeId,
    msg: &PunchMessage,
    version: u8,
) -> Option<Bytes> {
    let payload = encode_punch_payload(msg)?;
    if payload.len() > MAX_FRAME {
        return None;
    }
    let header = Header::new(
        MessageType::HolePunch,
        self_id,
        dst_node,
        0,
        payload.len() as u16,
    )
    .with_version(version);
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).ok()?;
    Some(Bytes::from(buf))
}

/// 编码打洞载荷；候选过多时按「Relayed → 尾部 ServerReflexive → 尾部 Host」裁剪。
///
/// 候选列表按优先级降序排列（Host > Reflexive > Relayed）。Host 是同 LAN/同上游 NAT
/// 直连的关键快路径，不能因为前面塞满 NAT 端口喷洒项就优先被删掉；同时仍按尾部优先
/// 压缩喷洒项，保留靠前的基准反射候选与首个探测目标。
fn encode_punch_payload(msg: &PunchMessage) -> Option<Vec<u8>> {
    let payload = encode_msg(msg).ok()?;
    if payload.len() <= MAX_PUNCH_PAYLOAD {
        return Some(payload);
    }
    let candidates = match msg {
        PunchMessage::PunchRequest { candidates, .. }
        | PunchMessage::PunchReply { candidates, .. } => candidates,
        _ => return Some(payload),
    };
    let mut kept = candidates.clone();
    while !kept.is_empty() {
        let removable = kept
            .iter()
            .rposition(|c| c.kind == CandidateKind::Relayed)
            .or_else(|| {
                kept.iter()
                    .rposition(|c| c.kind == CandidateKind::ServerReflexive)
            })
            .or_else(|| kept.iter().rposition(|c| c.kind == CandidateKind::Host));
        let Some(pos) = removable else {
            break;
        };
        kept.remove(pos);
        if kept.is_empty() {
            break;
        }
        let trimmed = match msg {
            PunchMessage::PunchRequest {
                from,
                punch_at_ms,
                nonce,
                sync_delay_ms,
                ..
            } => PunchMessage::PunchRequest {
                from: *from,
                candidates: kept.clone(),
                punch_at_ms: *punch_at_ms,
                nonce: *nonce,
                sync_delay_ms: *sync_delay_ms,
            },
            PunchMessage::PunchReply { from, nonce, .. } => PunchMessage::PunchReply {
                from: *from,
                candidates: kept.clone(),
                nonce: *nonce,
            },
            _ => unreachable!(),
        };
        let encoded = encode_msg(&trimmed).ok()?;
        if encoded.len() <= MAX_PUNCH_PAYLOAD {
            return Some(encoded);
        }
    }
    None
}

pub fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::{Candidate, CandidateKind};
    use mobihop_transport::stun::{self, BINDING_SUCCESS_RESPONSE_TYPE, MAGIC_COOKIE};
    use std::net::IpAddr;
    use tokio::net::UdpSocket;

    #[test]
    fn punch_timing_is_pending_until_direct_connection() {
        let metrics = PunchMetrics::default();
        assert_eq!(snapshot_metrics(&metrics).time_to_direct_ms, None);
        metrics.first_attempt_ms.store(1_000, Ordering::Relaxed);
        assert_eq!(snapshot_metrics(&metrics).time_to_direct_ms, None);
        metrics.direct_at_ms.store(1_150, Ordering::Relaxed);
        assert_eq!(snapshot_metrics(&metrics).time_to_direct_ms, Some(150));
    }

    #[test]
    fn compute_sync_delay_clamps_to_safe_bounds() {
        assert_eq!(compute_sync_delay_ms(None, 120), 120);
        assert_eq!(compute_sync_delay_ms(Some(0), 120), 120);
        assert_eq!(compute_sync_delay_ms(Some(20), 120), 60);
        assert_eq!(compute_sync_delay_ms(Some(100), 120), 100);
        assert_eq!(compute_sync_delay_ms(Some(2_000), 120), 400);
    }

    #[test]
    fn stun_status_handles_are_per_instance() {
        let home = new_stun_status_handle();
        let office = new_stun_status_handle();
        update_status(&home, |status| {
            status.state = "done";
            status.nat_type = Some("full-cone".into());
            status.mapped = Some("203.0.113.7:45678".into());
        });
        assert_eq!(stun_status(&home).nat_type.as_deref(), Some("full-cone"));
        assert_eq!(
            stun_status(&home).mapped.as_deref(),
            Some("203.0.113.7:45678")
        );
        // 另一个实例不能被 home 的探测结果污染。
        assert_eq!(stun_status(&office).nat_type, None);
        assert_eq!(stun_status(&office).mapped, None);
        assert_ne!(stun_status(&office).state, "done");
    }

    /// 12 候选的 PunchRequest 约 841B；在 512B 安全上限下必须裁剪到可单包通过。
    #[test]
    fn punch_request_is_capped_to_safe_payload() {
        let candidates: Vec<Candidate> = (0..40u16)
            .map(|i| {
                Candidate::new(
                    CandidateAddr::V4 {
                        ip: [203, 0, 113, 9],
                        port: 41000 + i,
                    },
                    CandidateKind::ServerReflexive,
                )
            })
            .collect();
        let msg = PunchMessage::PunchRequest {
            from: NodeId([1; 8]),
            candidates: candidates.clone(),
            punch_at_ms: 123,
            nonce: 7,
            sync_delay_ms: Some(120),
        };
        let encoded = encode_punch_payload(&msg).expect("payload");
        assert!(encoded.len() <= MAX_PUNCH_PAYLOAD, "{}B", encoded.len());
        let decoded: PunchMessage = decode_msg(&encoded).expect("decode");
        let PunchMessage::PunchRequest {
            candidates: kept, ..
        } = decoded
        else {
            panic!("not a request");
        };
        assert!(!kept.is_empty());
        assert_eq!(kept[0], candidates[0]);
    }

    #[test]
    fn punch_payload_keeps_host_when_reflexive_spray_exceeds_budget() {
        let host = Candidate::new(
            CandidateAddr::V4 {
                ip: [192, 168, 31, 8],
                port: 52018,
            },
            CandidateKind::Host,
        );
        let mut candidates = vec![host.clone()];
        // 模拟多 STUN 映射端点 × 端口喷洒：60 个反射候选会超过 1200B 载荷上限。
        for port in 40000..40060u16 {
            candidates.push(Candidate::new(
                CandidateAddr::V4 {
                    ip: [203, 0, 113, 9],
                    port,
                },
                CandidateKind::ServerReflexive,
            ));
        }
        let msg = PunchMessage::PunchReply {
            from: NodeId([1; 8]),
            candidates: candidates.clone(),
            nonce: 7,
        };
        let encoded = encode_punch_payload(&msg).expect("payload");
        assert!(encoded.len() <= MAX_PUNCH_PAYLOAD, "{}B", encoded.len());
        let decoded: PunchMessage = decode_msg(&encoded).expect("decode");
        let PunchMessage::PunchReply {
            candidates: kept, ..
        } = decoded
        else {
            panic!("not a reply");
        };
        assert!(
            kept.iter()
                .any(|c| c.kind == CandidateKind::Host && c.addr == host.addr),
            "裁剪喷洒反射候选时不得丢掉 Host 快路径候选: {:?}",
            kept
        );
        assert!(
            kept.iter()
                .any(|c| c.kind == CandidateKind::ServerReflexive),
            "裁剪后仍需保留反射候选"
        );
    }

    fn xor_mapped_attribute(mapped: CandidateAddr, txid: &[u8; 12]) -> Vec<u8> {
        let _ = txid; // IPv4 的 XOR 键只用 cookie；IPv6 才把 txid 拼进 16 字节键。
        let cookie = MAGIC_COOKIE;
        let cookie_bytes = cookie.to_be_bytes();
        let mut value = vec![0u8, 0x01];
        match mapped {
            CandidateAddr::V4 { ip, port } => {
                value.extend_from_slice(&(port ^ ((cookie >> 16) as u16)).to_be_bytes());
                for (index, byte) in ip.iter().enumerate() {
                    value.push(byte ^ cookie_bytes[index]);
                }
            }
            CandidateAddr::V6 { .. } => panic!("测试仅构造 IPv4 映射"),
        }
        let mut attribute = Vec::new();
        attribute.extend_from_slice(&stun::ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        attribute.extend_from_slice(&(value.len() as u16).to_be_bytes());
        attribute.extend_from_slice(&value);
        attribute
    }

    fn success_response(mapped: CandidateAddr, txid: [u8; 12]) -> Vec<u8> {
        let attributes = xor_mapped_attribute(mapped, &txid);
        let mut response = Vec::new();
        response.extend_from_slice(&BINDING_SUCCESS_RESPONSE_TYPE.to_be_bytes());
        response.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        response.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        response.extend_from_slice(&txid);
        response.extend_from_slice(&attributes);
        response
    }

    /// 假 STUN 服务器：按 RFC 5389 回 `XOR-MAPPED-ADDRESS`。
    async fn spawn_fake_stun(mapped: CandidateAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind fake stun");
        let addr = socket.local_addr().expect("fake stun addr");
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, src)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(request) = stun::parse_message(&buf[..len]) else {
                    continue;
                };
                let _ = socket
                    .send_to(&success_response(mapped, request.txid), src)
                    .await;
            }
        });
        (addr, handle)
    }

    /// 端到端接线：监听 socket 发 STUN → observer 转交裸回包 → 判定 → 注入反射候选。
    #[tokio::test]
    async fn hub_socket_detection_injects_reflexive_candidate_and_updates_status() {
        let mapped = CandidateAddr::V4 {
            ip: [203, 0, 113, 7],
            port: 45678,
        };
        let (addr_a, task_a) = spawn_fake_stun(mapped).await;
        let (addr_b, task_b) = spawn_fake_stun(mapped).await;

        let (hub, _incoming) = UdpHub::bind("0.0.0.0:0".parse().expect("bind addr"))
            .await
            .expect("bind hub");
        let hub = Arc::new(hub);
        let (tx, rx) = mpsc::channel(STUN_REPLY_CAP);
        let mut observer = hub.observe_incoming_bounded();
        let forwarder = tokio::spawn(async move {
            while let Some((src, frame)) = observer.recv().await {
                if stun::looks_like_stun(&frame) {
                    forward_stun_reply(&tx, (src, frame), metrics());
                }
            }
        });

        let coordinator = Arc::new(StdMutex::new(PunchCoordinator::new(
            NodeId([7; 8]),
            vec![CandidateAddr::V4 {
                ip: [10, 0, 0, 1],
                port: 41000,
            }],
            0,
        )));
        let startup = StunStartup {
            servers: vec![addr_a.to_string(), addr_b.to_string()],
            timeout: Duration::from_millis(150),
            probe_filtering: false,
        };
        let notify = Arc::new(tokio::sync::Notify::new());
        let runner = StunProbeRunner {
            startup,
            hub,
            coordinator: coordinator.clone(),
            round: tokio::sync::Mutex::new(StunRound {
                datagrams: rx,
                last_start: None,
            }),
            status: new_stun_status_handle(),
            repunch_notify: Some(notify.clone()),
        };
        use mhop_rpc::server::{ApiError, StunControl};
        let response = runner.probe().await.unwrap();
        assert!(response.ok);
        assert_eq!(
            response.reflected_addr.as_deref(),
            Some("203.0.113.7:45678")
        );
        assert_eq!(response.stun_server, Some(addr_a.to_string()));
        assert!(matches!(
            runner.probe().await,
            Err(ApiError::TooManyRequests(_))
        ));
        let status = response.measurement.unwrap();
        assert_eq!(status.state, "done");
        assert_eq!(status.servers_ok, 2);
        assert_eq!(status.servers_total, 2);
        assert_eq!(status.nat_type.as_deref(), Some("NAT3(PortRestricted)"));
        assert_eq!(status.mapping.as_deref(), Some("EIM"));
        assert_eq!(status.mapped.as_deref(), Some("203.0.113.7:45678"));

        let candidates = coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reflexive_candidates();
        assert_eq!(candidates, vec![mapped], "反射地址必须进入打洞候选");

        task_a.abort();
        task_b.abort();
        let _ = tokio::join!(task_a, task_b);
        // 新一轮不能沿用上次的成功值；服务器已停止，没回包须返回真实失败。
        runner.round.lock().await.last_start = None;
        let (first, busy) = tokio::join!(runner.probe(), runner.probe());
        assert!(matches!(busy, Err(ApiError::Conflict(_))));
        let no_answer = first.unwrap();
        assert!(!no_answer.ok && no_answer.reflected_addr.is_none() && no_answer.note.is_some());
        assert!(no_answer.elapsed_ms >= 100);
        forwarder.abort();
    }

    #[test]
    fn stun_handoff_counts_full_but_not_completed_rounds() {
        let m = PunchMetrics::default();
        let (tx, mut rx) = mpsc::channel(1);
        let sample = (
            "127.0.0.1:3478".parse().unwrap(),
            Bytes::from_static(b"sample"),
        );
        forward_stun_reply(&tx, sample.clone(), &m);
        forward_stun_reply(&tx, sample.clone(), &m);
        assert_eq!(rx.try_recv().unwrap(), sample);
        drop(rx);
        forward_stun_reply(&tx, sample, &m);
        assert_eq!(snapshot_metrics(&m).stun_reply_drops, 1);
    }

    /// U-10：热点 CGNAT 下每台服务器报不同端口时，`mapped` 为空**不是失败**，
    /// 而是 APDM；`mapped_variants` 与逐台观测必须能把这个区别表达出来。
    #[test]
    fn apdm_mapping_is_summarized_with_variants_and_per_server_detail() {
        let dest_a: SocketAddr = "203.0.113.10:3478".parse().expect("dest a");
        let dest_b: SocketAddr = "203.0.113.11:3478".parse().expect("dest b");
        let result = stun::StunObservations {
            local_port: 51900,
            local_ips: vec![IpAddr::from([10, 0, 0, 5])],
            observations: vec![
                stun::StunObservation {
                    phase: stun::ProbePhase::Mapping,
                    dest: dest_a,
                    mapped: Some(CandidateAddr::V4 {
                        ip: [203, 0, 113, 7],
                        port: 45678,
                    }),
                    response_src: Some(dest_a),
                    elapsed_ms: 12,
                    error: None,
                },
                stun::StunObservation {
                    phase: stun::ProbePhase::Mapping,
                    dest: dest_b,
                    mapped: Some(CandidateAddr::V4 {
                        ip: [203, 0, 113, 7],
                        port: 45679,
                    }),
                    response_src: Some(dest_b),
                    elapsed_ms: 14,
                    error: None,
                },
            ],
            elapsed_ms: 26,
        };

        let (observed, variants) = summarize_mapping(&result);
        assert_eq!(variants, 2, "两台服务器各分一个端口 ⇒ 2 个不同映射");
        assert_eq!(observed.len(), 2);
        assert!(
            observed[0].contains("203.0.113.10:3478") && observed[0].contains(":45678"),
            "逐台观测必须带上服务器与映射地址: {observed:?}"
        );
        assert!(observed[1].contains(":45679"), "{observed:?}");
        // 对称/APDM 不应产生"共识映射"，否则会把不可达地址当候选发出去。
        assert_eq!(result.consensus_mapped(), None);
        assert_eq!(
            stun::classify(&result).reflexive,
            None,
            "APDM 不能注入反射候选"
        );
    }

    /// 空池 / 回环监听：手动探测必须直接拒绝（503 Unavailable），
    /// 不发送任何报文、不伪造结果。
    #[tokio::test]
    async fn manual_probe_rejects_empty_pool_and_loopback_only_hub() {
        use mhop_rpc::server::{ApiError, StunControl};

        // ① 配置里没有 STUN 服务器（空池）。
        let (hub, _incoming) = UdpHub::bind("0.0.0.0:0".parse().expect("bind addr"))
            .await
            .expect("bind hub");
        let runner = StunProbeRunner {
            startup: StunStartup {
                servers: Vec::new(),
                timeout: Duration::from_millis(100),
                probe_filtering: false,
            },
            hub: Arc::new(hub),
            coordinator: Arc::new(StdMutex::new(PunchCoordinator::new(
                NodeId([9; 8]),
                Vec::new(),
                0,
            ))),
            round: tokio::sync::Mutex::new(StunRound {
                datagrams: mpsc::channel(STUN_REPLY_CAP).1,
                last_start: None,
            }),
            status: new_stun_status_handle(),
            repunch_notify: None,
        };
        match runner.probe().await {
            Err(ApiError::Unavailable(msg)) => {
                assert!(msg.contains("STUN"), "错误要说明原因: {msg}");
            }
            other => panic!("空池必须返回 Unavailable，实际 {other:?}"),
        }

        // ② 有服务器池但节点只监听回环：不能测量外部映射，同样拒绝。
        let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().expect("bind addr"))
            .await
            .expect("bind loopback hub");
        let runner = StunProbeRunner {
            startup: StunStartup {
                servers: vec!["203.0.113.1:3478".into()],
                timeout: Duration::from_millis(100),
                probe_filtering: false,
            },
            hub: Arc::new(hub),
            coordinator: Arc::new(StdMutex::new(PunchCoordinator::new(
                NodeId([9; 8]),
                Vec::new(),
                0,
            ))),
            round: tokio::sync::Mutex::new(StunRound {
                datagrams: mpsc::channel(STUN_REPLY_CAP).1,
                last_start: None,
            }),
            status: new_stun_status_handle(),
            repunch_notify: None,
        };
        assert!(
            matches!(runner.probe().await, Err(ApiError::Unavailable(_))),
            "回环监听不得发起外部映射测量"
        );
    }

    /// 全部服务器无法解析：本轮如实失败（ok=false / state=failed），
    /// 且不留下可用反射地址或「上轮成功」的残留。
    #[tokio::test]
    async fn manual_probe_with_unresolvable_pool_reports_honest_failure() {
        use mhop_rpc::server::StunControl;

        let (hub, _incoming) = UdpHub::bind("0.0.0.0:0".parse().expect("bind addr"))
            .await
            .expect("bind hub");
        let runner = StunProbeRunner {
            startup: StunStartup {
                // RFC 2606 保留 TLD：在线环境 NXDOMAIN、离线环境解析失败，两条路都走「解析失败」。
                servers: vec!["probe-unresolvable.invalid:3478".into()],
                timeout: Duration::from_millis(100),
                probe_filtering: false,
            },
            hub: Arc::new(hub),
            coordinator: Arc::new(StdMutex::new(PunchCoordinator::new(
                NodeId([9; 8]),
                Vec::new(),
                0,
            ))),
            round: tokio::sync::Mutex::new(StunRound {
                datagrams: mpsc::channel(STUN_REPLY_CAP).1,
                last_start: None,
            }),
            status: new_stun_status_handle(),
            repunch_notify: None,
        };
        let response = runner
            .probe()
            .await
            .expect("解析失败是本轮结果，不是 API 错误");
        assert!(!response.ok, "全部解析失败不得声称成功");
        assert!(response.reflected_addr.is_none(), "不得伪造反射地址");
        assert!(response.note.is_some(), "必须给出失败原因");
        let status = response.measurement.expect("本轮快照必须返回");
        assert_eq!(status.state, "failed");
        assert_eq!(status.servers_ok, 0);
        assert_eq!(status.servers_total, 0);
        assert!(status.observed.is_empty(), "没有有效映射就没有逐台观测");
    }

    #[test]
    fn should_spray_hard_sym_targets_only_symmetric_peer() {
        let cone = NatProfile {
            mapping: "EIM".into(),
            filtering: "not-probed".into(),
            mapped_port: Some(51820),
            port_step: None,
            endpoints: Vec::new(),
        };
        let sym = NatProfile {
            mapping: "APDM".into(),
            filtering: "not-probed".into(),
            mapped_port: Some(60002),
            port_step: Some(1),
            endpoints: Vec::new(),
        };
        assert!(!should_spray_hard_sym(None));
        assert!(!should_spray_hard_sym(Some(&cone)));
        assert!(should_spray_hard_sym(Some(&sym)));
    }

    #[tokio::test]
    async fn resolve_stun_servers_concurrent_preserves_order_and_skips_bad_entry() {
        let input = vec![
            "203.0.113.1:3478".to_string(),
            "definitely-nonexistent.invalid:3478".to_string(),
            "203.0.113.2:3478".to_string(),
        ];
        let (servers, unresolved) = resolve_stun_servers(&input, false).await;
        assert_eq!(
            servers,
            vec![
                "203.0.113.1:3478".parse::<SocketAddr>().unwrap(),
                "203.0.113.2:3478".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(unresolved, vec!["definitely-nonexistent.invalid:3478"]);
    }

    /// 对称 NAT（APDM）下 STUN 仍应把观测到的 IPv4 映射注入打洞协调器，
    /// 并让 `current_nat_profile` 产出带 `mapped_port` + `port_step` + `endpoints` 的完整画像。
    #[tokio::test]
    async fn symmetric_stun_probe_injects_v4_candidates_and_populates_nat_profile() {
        let mapped_a = CandidateAddr::V4 {
            ip: [203, 0, 113, 9],
            port: 61000,
        };
        let mapped_b = CandidateAddr::V4 {
            ip: [203, 0, 113, 9],
            port: 61001,
        };
        let (addr_a, task_a) = spawn_fake_stun(mapped_a).await;
        let (addr_b, task_b) = spawn_fake_stun(mapped_b).await;

        let (hub, _incoming) = UdpHub::bind("0.0.0.0:0".parse().expect("bind addr"))
            .await
            .expect("bind hub");
        let hub = Arc::new(hub);
        let (tx, rx) = mpsc::channel(STUN_REPLY_CAP);
        let mut observer = hub.observe_incoming_bounded();
        let forwarder = tokio::spawn(async move {
            while let Some((src, frame)) = observer.recv().await {
                if stun::looks_like_stun(&frame) {
                    forward_stun_reply(&tx, (src, frame), metrics());
                }
            }
        });

        let coordinator = Arc::new(StdMutex::new(PunchCoordinator::new(
            NodeId([8; 8]),
            vec![CandidateAddr::V4 {
                ip: [192, 168, 1, 10],
                port: 51820,
            }],
            0,
        )));
        let status_handle = new_stun_status_handle();
        let runner = StunProbeRunner {
            startup: StunStartup {
                servers: vec![addr_a.to_string(), addr_b.to_string()],
                timeout: Duration::from_millis(200),
                probe_filtering: false,
            },
            hub,
            coordinator: coordinator.clone(),
            round: tokio::sync::Mutex::new(StunRound {
                datagrams: rx,
                last_start: None,
            }),
            status: status_handle.clone(),
            repunch_notify: None,
        };
        use mhop_rpc::server::StunControl;
        let response = runner.probe().await.unwrap();
        let measurement = response.measurement.unwrap();
        assert_eq!(measurement.mapping.as_deref(), Some("APDM"));
        assert_eq!(measurement.nat_type.as_deref(), Some("NAT4(Symmetric)"));

        let (reflexive, step, port_scan) = {
            let pc = coordinator.lock().unwrap_or_else(|e| e.into_inner());
            (
                pc.reflexive_candidates(),
                pc.observed_port_step(),
                pc.port_scan(),
            )
        };
        assert_eq!(reflexive, vec![mapped_a, mapped_b]);
        assert_eq!(step, Some(1));
        assert!(port_scan > 0, "对称 NAT 必须保留前向端口喷洒");

        let profile = current_nat_profile(&status_handle, &coordinator)
            .expect("对称 NAT 必须能生成完整 NatProfile");
        assert!(profile.is_symmetric_mapping());
        assert_eq!(profile.mapped_port, Some(61001));
        assert_eq!(profile.port_step, Some(1));
        assert!(
            profile
                .endpoints
                .iter()
                .any(|c| c.addr == mapped_a || c.addr == mapped_b),
            "NatProfile.endpoints 必须包含对称 NAT 观测到的公网 IPv4 映射"
        );

        task_a.abort();
        task_b.abort();
        forwarder.abort();
    }

    #[test]
    fn candidates_indicate_symmetric_v4_distinguishes_cone_and_sym() {
        let cone = vec![
            Candidate::new(
                CandidateAddr::V4 {
                    ip: [121, 207, 158, 205],
                    port: 51820,
                },
                CandidateKind::ServerReflexive,
            ),
            Candidate::new(
                CandidateAddr::V4 {
                    ip: [192, 168, 1, 6],
                    port: 51820,
                },
                CandidateKind::Host,
            ),
        ];
        assert!(!candidates_indicate_symmetric_v4(&cone));

        let sym = vec![
            Candidate::new(
                CandidateAddr::V4 {
                    ip: [27, 154, 162, 206],
                    port: 15000,
                },
                CandidateKind::ServerReflexive,
            ),
            Candidate::new(
                CandidateAddr::V4 {
                    ip: [27, 154, 162, 206],
                    port: 15001,
                },
                CandidateKind::ServerReflexive,
            ),
        ];
        assert!(candidates_indicate_symmetric_v4(&sym));
    }

    /// Phase B 端到端回环验证：多 socket 池向模拟 Cone 对端发送探测 → 对端随机选 1 个源端口回
    /// PunchProbe + PunchAck → 获胜 socket 经 DedicatedUdpLink 移交 Router 并完成直连升级。
    #[tokio::test]
    async fn multi_socket_punch_upgrades_router_link_over_loopback() {
        use mobihop_crypto::identity::{IdentityKey, TunnelKey};

        let id_self = IdentityKey::generate();
        let tun_self = TunnelKey::generate();
        let peer_id = NodeId([0x42; 8]);

        let (router, _rx) = Router::new(id_self, tun_self).expect("router");
        let self_id = router.self_id();
        let cone_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cone_addr = cone_sock.local_addr().unwrap();

        let mut pc = PunchCoordinator::new(
            self_id,
            vec![CandidateAddr::V4 {
                ip: [127, 0, 0, 1],
                port: 51820,
            }],
            unix_now_ms(),
        );
        let req = pc.start_punch(peer_id);
        let nonce = match req {
            PunchMessage::PunchRequest { nonce, .. } => nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        assert!(pc.on_punch_reply(
            peer_id,
            &PunchMessage::PunchReply {
                from: peer_id,
                candidates: vec![Candidate::new(
                    CandidateAddr::from(cone_addr),
                    CandidateKind::ServerReflexive,
                )],
                nonce,
            },
        ));
        let coordinator = Arc::new(StdMutex::new(pc));

        // 先给 router 挂一条占位链路，验证 replace_link 能替换为 DedicatedUdpLink。
        let placeholder_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        router
            .add_link(
                peer_id,
                Arc::new(DedicatedUdpLink::new(placeholder_sock, cone_addr)),
            )
            .await
            .unwrap();

        // 模拟 Cone 对端：收到池中任意 socket 的 PunchProbe 后，先回 PunchProbe 再回 PunchAck。
        let cone_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let mut chosen: Option<SocketAddr> = None;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                let Ok(Ok((len, src))) =
                    tokio::time::timeout(Duration::from_millis(200), cone_sock.recv_from(&mut buf))
                        .await
                else {
                    continue;
                };
                let Ok((hdr, pl)) = decode_frame(&buf[..len]) else {
                    continue;
                };
                if hdr.msg_type != MessageType::HolePunch || hdr.src != self_id {
                    continue;
                }
                if let Ok(PunchMessage::PunchProbe { nonce: n, .. }) =
                    decode_msg::<PunchMessage>(pl)
                {
                    if n != nonce {
                        continue;
                    }
                    let target = *chosen.get_or_insert(src);
                    if src != target {
                        continue;
                    }
                    let probe = encode_punch_frame(
                        peer_id,
                        self_id,
                        &PunchMessage::PunchProbe {
                            from: peer_id,
                            nonce,
                        },
                    )
                    .unwrap();
                    let ack = encode_punch_frame(
                        peer_id,
                        self_id,
                        &PunchMessage::PunchAck {
                            from: peer_id,
                            nonce,
                            observed: Some(CandidateAddr::from(target)),
                        },
                    )
                    .unwrap();
                    let _ = cone_sock.send_to(&probe, target).await;
                    let _ = cone_sock.send_to(&ack, target).await;
                }
            }
        });

        let ok = run_multi_socket_punch(
            self_id,
            peer_id,
            nonce,
            10,
            vec![cone_addr],
            Duration::from_secs(3),
            coordinator.clone(),
            router.clone(),
            None,
            None,
            200,
        )
        .await;
        cone_task.abort();

        assert!(ok, "多 socket 生日悖论打洞必须在回环上成功升级");
        assert!(
            coordinator.lock().unwrap().is_direct(peer_id),
            "协调器状态必须进入 Direct"
        );
        assert!(router.has_link(peer_id).await);
        assert!(!router.is_relayed_link(peer_id).await);
    }

    #[test]
    fn observer_filter_keeps_hole_punch_and_stun_and_drops_data() {
        let punch_hdr = mobihop_proto::Header::new(
            MessageType::HolePunch,
            NodeId([1; 8]),
            NodeId([2; 8]),
            1,
            0,
        );
        let data_hdr =
            mobihop_proto::Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 1, 0);
        let ping_hdr =
            mobihop_proto::Header::new(MessageType::Ping, NodeId([1; 8]), NodeId([2; 8]), 1, 0);
        assert!(is_punch_or_stun_frame(None), "裸 STUN 帧必须放行");
        assert!(
            is_punch_or_stun_frame(Some(&punch_hdr)),
            "HolePunch 帧必须放行"
        );
        assert!(
            !is_punch_or_stun_frame(Some(&data_hdr)),
            "Data 帧不得挤占打洞观察者队列"
        );
        assert!(
            !is_punch_or_stun_frame(Some(&ping_hdr)),
            "Ping 帧不得挤占打洞观察者队列"
        );
    }

    #[test]
    fn per_peer_punch_metrics_track_reply_rate_and_duration() {
        let peer = NodeId([0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x00, 0x00, 0x42]);
        record_peer_attempt(peer);
        record_peer_probe_sent(peer);
        record_peer_probe_sent(peer);
        record_peer_ack_received(peer);
        record_peer_upgrade(peer);

        let snap = peer_metrics_snapshot(peer).expect("应存在该对端打洞统计");
        assert!(snap.attempts >= 1);
        assert!(snap.probes_sent >= 2);
        assert!(snap.acks_received >= 1);
        assert!(snap.upgrades >= 1);
        assert!(snap.last_duration_ms.is_some());
        assert!((0.0..=1.0).contains(&snap.reply_rate));
        assert!(all_peer_metrics().iter().any(|(id, _)| *id == peer));
    }

    #[tokio::test]
    async fn authenticated_nat_rebinding_migrates_in_place_and_rejects_forgery() {
        use mobihop_transport::rebinding::{
            derive_rebinding_key, encode_rebind_frame, RebindingController, REBIND_KIND_CHALLENGE,
            REBIND_KIND_RESPONSE,
        };
        let a_id = NodeId([0x11; 8]);
        let b_id = NodeId([0x22; 8]);
        let key = derive_rebinding_key(&[0x33; 32], &[0x44; 32]);
        let bad_key = derive_rebinding_key(&[0x33; 32], &[0x55; 32]);

        let (hub_a, _in_a) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (hub_b, _in_b) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let relay: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let old_direct: SocketAddr = "198.51.100.11:41001".parse().unwrap();
        let new_direct = hub_b.local_addr().unwrap();

        let _ = hub_a.link_relayed_via(b_id, relay).await;
        let dual_link = hub_a.upgrade_to_dual(b_id, old_direct).await.unwrap();
        let coord_a = Arc::new(StdMutex::new(PunchCoordinator::new(
            a_id,
            Vec::new(),
            1_000,
        )));
        let coord_b = Arc::new(StdMutex::new(PunchCoordinator::new(
            b_id,
            Vec::new(),
            1_000,
        )));
        let ctrl_a = Arc::new(StdMutex::new(RebindingController::new(key)));
        let ctrl_b = Arc::new(StdMutex::new(RebindingController::new(key)));

        let mut probes_a = hub_a.observe_probes();
        let nonce = ctrl_a
            .lock()
            .unwrap()
            .on_authenticated_observation(b_id, Some(old_direct), new_direct, unix_now_ms())
            .unwrap();

        // 伪造挑战必须被拒绝并计数
        let forged =
            encode_rebind_frame(&bad_key, REBIND_KIND_RESPONSE, b_id, a_id, nonce).unwrap();
        let (fhdr, fpl) = decode_frame(&forged).unwrap();
        assert!(
            handle_incoming_rebind_probe(
                &ctrl_a, a_id, &hub_a, &coord_a, new_direct, fhdr.src, fpl
            )
            .await
        );
        assert_eq!(ctrl_a.lock().unwrap().metrics().forged_rejected, 1);
        assert_eq!(
            mobihop_transport::PeerLink::peer_addr(&dual_link),
            Some(old_direct)
        );

        // 合法挑战由 B 回显到 A，A 验证后原地迁移
        let chal = encode_rebind_frame(&key, REBIND_KIND_CHALLENGE, a_id, b_id, nonce).unwrap();
        let (chdr, cpl) = decode_frame(&chal).unwrap();
        assert!(
            handle_incoming_rebind_probe(
                &ctrl_b,
                b_id,
                &hub_b,
                &coord_b,
                hub_a.local_addr().unwrap(),
                chdr.src,
                cpl
            )
            .await
        );
        let (src_a, resp_frame) = tokio::time::timeout(Duration::from_secs(2), probes_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src_a, new_direct);
        let (rhdr, rpl) = decode_frame(&resp_frame).unwrap();
        assert!(
            handle_incoming_rebind_probe(&ctrl_a, a_id, &hub_a, &coord_a, src_a, rhdr.src, rpl)
                .await
        );
        assert_eq!(
            mobihop_transport::PeerLink::peer_addr(&dual_link),
            Some(new_direct)
        );
        assert!(hub_a.has_relay_leg(b_id).await, "迁移不得拆除原有中继腿");
        assert_eq!(ctrl_a.lock().unwrap().metrics().migrations_succeeded, 1);
    }

    #[tokio::test]
    async fn multi_socket_punch_respects_max_probes_and_budget() {
        use mobihop_crypto::identity::{IdentityKey, TunnelKey};

        let id_self = IdentityKey::generate();
        let tun_self = TunnelKey::generate();
        let peer_id = NodeId([0x77; 8]);
        let (router, _rx) = Router::new(id_self, tun_self).expect("router");
        let self_id = router.self_id();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        let coord = Arc::new(StdMutex::new(PunchCoordinator::new(
            self_id,
            vec![CandidateAddr::from(silent_addr)],
            unix_now_ms(),
        )));
        let budget = Arc::new(StdMutex::new(crate::punch::PunchBudget::new(
            30.0,
            15.0,
            unix_now_ms(),
        )));
        let before = peer_metrics_snapshot(peer_id)
            .map(|s| s.probes_sent)
            .unwrap_or(0);
        let ok = run_multi_socket_punch(
            self_id,
            peer_id,
            99,
            16,
            vec![silent_addr],
            Duration::from_millis(1_100),
            coord,
            router,
            None,
            Some(budget),
            20,
        )
        .await;
        let after = peer_metrics_snapshot(peer_id)
            .map(|s| s.probes_sent)
            .unwrap_or(0);
        let sent = after.saturating_sub(before);
        assert!(!ok);
        assert!(
            sent > 0 && sent <= 20,
            "实际发送 {sent} 包必须严格受 max_probes=20 限制"
        );
    }

    #[tokio::test]
    async fn apdm_same_ipv4_port_rotation_does_not_wake_repunch() {
        let mapped_a1 = CandidateAddr::V4 {
            ip: [203, 0, 113, 42],
            port: 41000,
        };
        let mapped_b1 = CandidateAddr::V4 {
            ip: [203, 0, 113, 42],
            port: 41001,
        };
        let (addr_a, task_a) = spawn_fake_stun(mapped_a1).await;
        let (addr_b, task_b) = spawn_fake_stun(mapped_b1).await;
        let (hub, _inc) = UdpHub::bind("0.0.0.0:0".parse().unwrap()).await.unwrap();
        let hub = Arc::new(hub);
        let (tx, mut rx) = mpsc::channel(STUN_REPLY_CAP);
        let mut observer = hub.observe_incoming_bounded();
        let fwd = tokio::spawn(async move {
            while let Some((src, frame)) = observer.recv().await {
                if stun::looks_like_stun(&frame) {
                    forward_stun_reply(&tx, (src, frame), metrics());
                }
            }
        });
        let coord = Arc::new(StdMutex::new(PunchCoordinator::new(
            NodeId([0x55; 8]),
            Vec::new(),
            0,
        )));
        let startup = StunStartup {
            servers: vec![addr_a.to_string(), addr_b.to_string()],
            timeout: Duration::from_millis(200),
            probe_filtering: false,
        };

        let (_, _, first_added) = run_stun_detection(&startup, &hub, &coord, &mut rx).await;
        assert!(first_added, "首次探测到新公网 IPv4 必须唤醒重打洞");
        task_a.abort();
        task_b.abort();

        // 模拟对称 NAT 同 IPv4 轮换端口
        let mapped_a2 = CandidateAddr::V4 {
            ip: [203, 0, 113, 42],
            port: 42000,
        };
        let mapped_b2 = CandidateAddr::V4 {
            ip: [203, 0, 113, 42],
            port: 42001,
        };
        let (addr_a2, task_a2) = spawn_fake_stun(mapped_a2).await;
        let (addr_b2, task_b2) = spawn_fake_stun(mapped_b2).await;
        let startup2 = StunStartup {
            servers: vec![addr_a2.to_string(), addr_b2.to_string()],
            timeout: Duration::from_millis(200),
            probe_filtering: false,
        };
        let (_, _, second_added) = run_stun_detection(&startup2, &hub, &coord, &mut rx).await;
        assert!(!second_added, "同公网 IPv4 仅端口轮换不得反复唤醒重打洞");

        task_a2.abort();
        task_b2.abort();
        fwd.abort();
    }
}
