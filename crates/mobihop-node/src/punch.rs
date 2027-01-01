//! M4 打洞运行时协调器（node 侧，M6 收尾接入）。
//!
//! 把 M4 的库级资产（[`PunchMessage`] / [`CandidateCollector`] /
//! [`ConnectionStateMachine`]）组装成可驱动的真实打洞流程：
//!
//! ```text
//! STUN-lite 反射地址 → 候选收集 → 经中继交换 PunchRequest / PunchReply
//!   → 约定时刻同步高频 PunchProbe → PunchAck 验证
//!   → 中继→直连升级（由 node 调 Router::replace_link + UdpHub::link_for_direct）
//! ```
//!
//! 本结构是**纯逻辑 + 事件驱动**（不含 I/O、不读墙钟，时间由 `advance` / 构造参数注入），
//! 可确定性单测；真实 UDP 收发由 `node.rs` 驱动。打洞失败/超时保持中继（降级兜底），
//! 遵守「先探测后切换、禁止模拟成功冒充真实功能」纪律。
//!
//! 运行时校准分两层：首轮用多 STUN 映射增量估计 `skip`（没有 Ack 也能工作）；
//! 一旦收到验证通过的 `PunchAck`，用其中回带的真实探测源地址按 peer 修正偏移，
//! 供后续轮次使用。校准值只影响候选喷洒起点，不改变直连验证纪律。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use mobihop_proto::{Candidate, CandidateAddr, CandidateKind, NodeId, PunchMessage};
use mobihop_transport::{CandidateCollector, ConnEvent, ConnState, ConnectionStateMachine};

/// 同步打洞窗口（毫秒）：窗口内高频互发探测。
///
/// P0：对称/受限 NAT 的同步窗口需要覆盖多个 RTT，300ms 只够单次往返；
/// 提到 3s，配合 100ms 探测间隔与多轮重试，避免「刚发出就判超时」。
pub const DEFAULT_PUNCH_WINDOW_MS: u64 = 3_000;
/// 默认相对同步延迟（毫秒）：发/收 `PunchRequest` 后等待该时长启动同步探测。
///
/// 相比旧版固定等待一个完整 `window_ms`（3s），压缩到 120ms 可把首轮建链从秒级降到百毫秒级，
/// 同时携带相对偏移（`sync_delay_ms`）彻底免疫双端系统墙钟偏差。
pub const DEFAULT_PUNCH_SYNC_DELAY_MS: u64 = 120;
/// 探测间隔（毫秒）。
pub const DEFAULT_PROBE_INTERVAL_MS: u64 = 100;
/// 打洞超时（毫秒）：超时未收到 Ack 即降级中继（需覆盖高抖动 WSS 的 PunchReply 同步等待 + Phase B 5s 生日悖论窗口）。
pub const DEFAULT_PUNCH_TIMEOUT_MS: u64 = 10_000;
/// 打洞失败后的冷却（毫秒），抑制反复打洞。
pub const DEFAULT_PUNCH_COOLDOWN_MS: u64 = 2_000;
/// 端口喷洒起点相对 STUN-lite 候选的偏移。
///
/// 默认 2 = 一次 seed 查询 + 一次 relay 注册；节点会按实际
/// `seeds + relays` 数量覆盖（见 `PunchCoordinator::set_port_spray_skip`）。
pub const DEFAULT_PORT_SPRAY_SKIP: u16 = 2;
/// ③ 硬对称扫描每批端口数默认值（每个探测间隔 100ms 一批，≈ 400 pkt/s）。
pub const DEFAULT_HARD_SYM_BATCH: u16 = 40;
/// 多 STUN 端口增量的上限（防止随机分配型 NAT 把回退 `skip` 推得过大）。
const MAX_STUN_PORT_STEP: u16 = 16;

/// 是否属于可从未通告源地址学习的本地/NAT 网关地址（私有、CGNAT 100.64/10、
/// 链路本地；IPv6 ULA / link-local）。公网未知源不在此列，继续拒绝。
fn is_learnable_nat_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_link_local() || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn median_u16(values: &[u16]) -> Option<u16> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    Some(if sorted.len().is_multiple_of(2) {
        ((u32::from(sorted[mid - 1]) + u32::from(sorted[mid])) / 2) as u16
    } else {
        sorted[mid]
    })
}
/// 运行时校准的 `skip` 上限。
///
/// 真实公网里 seed / relay / STUN 服务器可能有一些预映射，但不应无限放大：
/// 每个反射候选都会展开 `port_scan` 个目标，`skip` 过大只会把探测预算推到
/// 不可能命中的端口区。超过上限的观测视为异常值丢弃。
const MAX_PORT_SPRAY_SKIP: u16 = 256;
/// 每个对端保留的观测样本数（取中位数，抑制单次异常回包）。
const PORT_CALIBRATION_SAMPLES: usize = 4;

/// 硬对称（每目的独立映射）扫描的总跨度：从对端反射候选端口起算。
///
/// 借鉴 easytier `send_punch_packet_hard_sym`（`easytier-core/src/connectivity/
/// hole_punch/udp/server.rs`）：全局 65535 端口乱序表、每轮取 600–800 个、逐轮推进
/// 游标、每包 1ms 限速。这里取 2048：一个 3s 窗口按 ~400 pkt/s 正好扫完一轮，
/// 既覆盖家用 NAT 的「逐目的递增/随机分配」区间，又不会把路由器映射表打爆。
const HARD_SYM_SPAN: u16 = 2048;
/// 洗牌步长：与 [`HARD_SYM_SPAN`] 互质 ⇒ `cursor * STEP % SPAN` 是 `[0, SPAN)` 上的
/// 置换，连续调用等价于「打乱顺序、不重复」的全覆盖扫描（不引入 rand 依赖，可确定性单测）。
const HARD_SYM_STEP: u16 = 1021;
/// ① probe-back 去重表上限（`(peer, nonce)`）。超过即清空重来：条目只用于抑制
/// 回环风暴，不需要长期保存。
const MAX_PROBE_BACK_TRACKED: usize = 256;

/// Phase 2：网络变化防抖合并窗口（ms），避免接口抖动瞬间触发多次全量扫描。
pub const DEFAULT_NET_CHANGE_DEBOUNCE_MS: u64 = 300;
/// Phase 2：连续零回包轮数达到该值后进入长冷却（指数退避 60s → 120s → 240s → 480s → 600s）。
pub const LONG_COOLDOWN_FAILURE_THRESHOLD: u32 = 2;
pub const INITIAL_LONG_COOLDOWN_MS: u64 = 60_000;
pub const MAX_LONG_COOLDOWN_MS: u64 = 600_000;
/// 连续失败达到该轮数后暂停多 socket 生日悖论扫描与硬对称洗牌扫描，避免 UDP 风暴触发宽带限速。
pub const BIRTHDAY_SCAN_MAX_FAILED_ROUNDS: u32 = 2;
/// 同一公网 IPv4 保留的反射候选端口上限，防止对称 NAT 端口轮换导致候选集无界膨胀。
const MAX_REFLEXIVE_PORTS_PER_IPV4: usize = 4;
/// Phase 2：两级 Token Bucket 默认全局发包速率上限（pkt/s）。
pub const DEFAULT_GLOBAL_PUNCH_PPS: f64 = 150.0;
/// Phase 2：移动端/省电模式全局发包速率上限（pkt/s）。
pub const POWER_SAVE_GLOBAL_PUNCH_PPS: f64 = 60.0;
/// Phase 2：单对端默认子预算速率上限（pkt/s），防止单难穿透对端饿死其余对端。
pub const DEFAULT_PEER_PUNCH_PPS: f64 = 50.0;
/// Phase 2：候选默认 TTL（ms）。
pub const DEFAULT_CANDIDATE_TTL_MS: u64 = 300_000;

/// Phase 2：ICE-like 候选来源分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CandidateSource {
    Host,
    Static,
    PortMap,
    Stun,
    RelayObserved,
    PeerReflexive,
}

/// Phase 2：候选生命周期元数据。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateMeta {
    pub generation: u64,
    pub source: CandidateSource,
    pub created_ms: u64,
    pub ttl_ms: u64,
    /// 置信度（0..=100，高置信度候选优先调度）。
    pub confidence: u8,
    pub last_check_ms: u64,
}

impl CandidateMeta {
    pub fn new(generation: u64, source: CandidateSource, now_ms: u64) -> Self {
        let confidence = match source {
            CandidateSource::Static | CandidateSource::PortMap => 95,
            CandidateSource::Host => 90,
            CandidateSource::PeerReflexive => 85,
            CandidateSource::Stun => 70,
            CandidateSource::RelayObserved => 65,
        };
        Self {
            generation,
            source,
            created_ms: now_ms,
            ttl_ms: DEFAULT_CANDIDATE_TTL_MS,
            confidence,
            last_check_ms: now_ms,
        }
    }

    pub fn is_stale(&self, current_generation: u64, now_ms: u64) -> bool {
        self.generation != current_generation
            || now_ms.saturating_sub(self.created_ms) > self.ttl_ms
    }
}

/// Phase 2：分阶段探测优先级（数字越小越优先，低成本快路径绝不被对称 NAT 阻塞）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PunchStage {
    /// 已验证 / 同 LAN Host / 全局 IPv6 / 固定映射 / UPnP-PCP 映射。
    Stage0FastPath = 0,
    /// 常规锥形 NAT（STUN 反射 + 校准 `skip` 小窗口）。
    Stage1RegularNat = 1,
    /// 难穿透对称 NAT（受预算约束的多 socket 生日悖论池 + 洗牌扫描）。
    Stage2Symmetric = 2,
}

/// Phase 2：两级 Token Bucket 打洞预算（全局节点桶 + per-peer 公平子桶）。
#[derive(Clone, Debug)]
pub struct PunchBudget {
    global_rate_pps: f64,
    global_burst: f64,
    global_tokens: f64,
    peer_rate_pps: f64,
    peer_burst: f64,
    last_refill_ms: u64,
    peer_tokens: HashMap<NodeId, f64>,
}

impl PunchBudget {
    pub fn new(global_rate_pps: f64, peer_rate_pps: f64, now_ms: u64) -> Self {
        let g = global_rate_pps.max(10.0);
        let p = peer_rate_pps.max(5.0).min(g);
        Self {
            global_rate_pps: g,
            global_burst: g.max(16.0),
            global_tokens: g.max(16.0),
            peer_rate_pps: p,
            peer_burst: p.max(8.0),
            last_refill_ms: now_ms,
            peer_tokens: HashMap::new(),
        }
    }

    pub fn default_desktop(now_ms: u64) -> Self {
        Self::new(DEFAULT_GLOBAL_PUNCH_PPS, DEFAULT_PEER_PUNCH_PPS, now_ms)
    }

    pub fn power_save(now_ms: u64) -> Self {
        Self::new(POWER_SAVE_GLOBAL_PUNCH_PPS, 40.0, now_ms)
    }

    fn refill(&mut self, now_ms: u64) {
        if now_ms <= self.last_refill_ms {
            return;
        }
        let elapsed_s = (now_ms - self.last_refill_ms) as f64 / 1000.0;
        self.last_refill_ms = now_ms;
        self.global_tokens =
            (self.global_tokens + elapsed_s * self.global_rate_pps).min(self.global_burst);
        for tok in self.peer_tokens.values_mut() {
            *tok = (*tok + elapsed_s * self.peer_rate_pps).min(self.peer_burst);
        }
    }

    /// 尝试为 `peer` 扣减 `count` 个探测包令牌；全局或单对端任一不足则拒绝。
    pub fn try_acquire(&mut self, peer: NodeId, count: u32, now_ms: u64) -> bool {
        self.refill(now_ms);
        let need = count as f64;
        if self.global_tokens < need {
            return false;
        }
        let ptok = self.peer_tokens.entry(peer).or_insert(self.peer_burst);
        if *ptok < need {
            return false;
        }
        *ptok -= need;
        self.global_tokens -= need;
        true
    }

    /// 尝试为 `peer` 最多扣减 `want` 个探测包令牌，返回实际获得的令牌数（可用于分波次平滑发送）。
    pub fn try_acquire_up_to(&mut self, peer: NodeId, want: u32, now_ms: u64) -> u32 {
        self.refill(now_ms);
        if want == 0 {
            return 0;
        }
        let ptok = self.peer_tokens.entry(peer).or_insert(self.peer_burst);
        let avail = self.global_tokens.min(*ptok).floor().max(0.0) as u32;
        let granted = want.min(avail);
        if granted > 0 {
            let cost = granted as f64;
            *ptok -= cost;
            self.global_tokens -= cost;
        }
        granted
    }

    /// 查询某对端当前立即可用的最小令牌数。
    pub fn remaining_for(&mut self, peer: NodeId, now_ms: u64) -> u32 {
        self.refill(now_ms);
        let ptok = self
            .peer_tokens
            .get(&peer)
            .copied()
            .unwrap_or(self.peer_burst);
        self.global_tokens.min(ptok).floor().max(0.0) as u32
    }

    /// 清理已移除对端的子桶状态。
    pub fn forget_peer(&mut self, peer: NodeId) {
        self.peer_tokens.remove(&peer);
    }
}

#[derive(Clone, Debug)]
pub struct PunchConfig {
    pub window_ms: u64,
    /// 发/收 `PunchRequest` 后进入同步探测窗口的相对延迟（毫秒）。
    pub sync_delay_ms: u64,
    pub probe_interval_ms: u64,
    pub timeout_ms: u64,
    pub cooldown_ms: u64,
    /// ③ 硬对称扫描每批端口数（0 = 关闭）。
    ///
    /// 只在有一端判为「每目的独立映射」（symmetric）时由运行时启用；
    /// 每个探测间隔发一批，默认 40 个/100ms ≈ 400 pkt/s（easytier 是 600–800 个/轮）。
    pub hard_sym_batch: u16,
}

impl Default for PunchConfig {
    fn default() -> Self {
        Self {
            window_ms: DEFAULT_PUNCH_WINDOW_MS,
            sync_delay_ms: DEFAULT_PUNCH_SYNC_DELAY_MS,
            probe_interval_ms: DEFAULT_PROBE_INTERVAL_MS,
            timeout_ms: DEFAULT_PUNCH_TIMEOUT_MS,
            cooldown_ms: DEFAULT_PUNCH_COOLDOWN_MS,
            hard_sym_batch: DEFAULT_HARD_SYM_BATCH,
        }
    }
}

/// 单个对端的打洞会话。
#[derive(Clone, Debug)]
struct PeerPunch {
    sm: ConnectionStateMachine,
    /// 对端候选（**保留 kind**：`Relayed` 不是直连地址，不能当直连凭据）。
    remote: Vec<Candidate>,
    punch_at_ms: u64,
    nonce: u64,
    direct_addr: Option<SocketAddr>,
    started_ms: u64,
    acked: bool,
    reply_received: bool,
    /// Phase 2：连续零回包失败轮数（用于指数长冷却）。
    consecutive_zero_reply_rounds: u32,
    /// Phase 2：长冷却截止时间（ms，`0` 表示无长冷却）。
    long_cooldown_until_ms: u64,
}

impl PeerPunch {
    fn new(now_ms: u64, cooldown_ms: u64, window_ms: u64) -> Self {
        let mut sm = ConnectionStateMachine::new(cooldown_ms);
        sm.on(ConnEvent::StartDiscovery);
        Self {
            sm,
            remote: Vec::new(),
            punch_at_ms: now_ms.saturating_add(window_ms),
            nonce: 0,
            direct_addr: None,
            started_ms: now_ms,
            acked: false,
            reply_received: false,
            consecutive_zero_reply_rounds: 0,
            long_cooldown_until_ms: 0,
        }
    }
}

/// 打洞协调器：每个对端一个会话，聚合本地候选与 STUN-lite 状态。
pub struct PunchCoordinator {
    cfg: PunchConfig,
    self_id: NodeId,
    now_ms: u64,
    /// 静态回退：打洞前已知的 NAT 映射数（seed + relay）。
    ///
    /// 运行时校准会优先使用 `PunchAck.observed` 和公共 STUN 映射增量；
    /// 该字段只在尚无可用观测时作为起点。
    base_skip: u16,
    /// 每个对端最近几次「本端外部端口 - 反射候选端口」的观测值。
    ///
    /// 不同对端可能触发不同的 NAT 映射（尤其对称 NAT 按目的分配端口），
    /// 因此校准必须按 peer 隔离，不能用一个全局 `skip` 覆盖所有 peer。
    peer_skip_samples: HashMap<NodeId, Vec<u16>>,
    /// 反射候选端口扫描半径（0 = 关闭）。
    ///
    /// P1：对称 NAT 会为每个目的分配不同外部端口；只打 STUN 反射候选的
    /// 单一端口必然失败。这里在反射候选端口附近展开一个扫描窗口，双方同时
    /// 向窗口内所有端口发探测，给 APDF 过滤制造匹配机会。
    port_scan: u16,
    local: CandidateCollector,
    /// P2.1：公共 STUN 探测得到的反射地址（**独立注入路径**，不经 STUN-lite nonce
    /// 校验 —— 公共服务器没有 MobiHop 的 nonce 机制；故单独保存，绝不复用
    /// `CandidateCollector::on_stun_response` 的 nonce 语义）。
    reflexive: Vec<CandidateAddr>,
    /// ② 固定公网端口候选（`public_addr` / 端口映射）：按原样注入，不展开喷洒。
    static_reflexive: Vec<CandidateAddr>,
    /// ① 已回发过 probe-back 的 `(peer, nonce)`，防两端互相回探测形成回环。
    probe_back_sent: std::collections::HashSet<(NodeId, u64)>,
    /// ③ 每个对端的硬对称扫描游标（已扫描端口数）。
    hard_sym_cursor: HashMap<NodeId, usize>,
    /// Phase B：全区间 + 本地 CGNAT 块交错生日悖论扫描游标（跨轮连续推进不重复）。
    birthday_sym_cursor: HashMap<NodeId, usize>,
    /// 对端在签名描述符中自报的对称 NAT 端口分配步长（如 1 / 2）。
    peer_port_steps: HashMap<NodeId, u16>,
    stun_nonces: Vec<u64>,
    peers: HashMap<NodeId, PeerPunch>,
    next_nonce: u64,
    /// Phase 2：当前网络代次（网络切换递增，旧候选标记为 stale）。
    network_generation: u64,
    /// Phase 2：最近一次已生效网络变化时刻（用于 300ms 防抖合并）。
    last_net_change_ms: Option<u64>,
    /// Phase 2：候选元数据索引（本地/远端地址 → 元数据）。
    local_meta: HashMap<SocketAddr, CandidateMeta>,
    remote_meta: HashMap<(NodeId, SocketAddr), CandidateMeta>,
}

impl PunchCoordinator {
    pub fn new(self_id: NodeId, local_hosts: Vec<CandidateAddr>, now_ms: u64) -> Self {
        Self::with_config(self_id, local_hosts, now_ms, PunchConfig::default())
    }

    pub fn with_config(
        self_id: NodeId,
        local_hosts: Vec<CandidateAddr>,
        now_ms: u64,
        cfg: PunchConfig,
    ) -> Self {
        Self {
            cfg,
            self_id,
            now_ms,
            base_skip: DEFAULT_PORT_SPRAY_SKIP,
            peer_skip_samples: HashMap::new(),
            port_scan: 0,
            local: CandidateCollector::from_hosts(
                local_hosts
                    .into_iter()
                    .map(SocketAddr::from)
                    .collect::<Vec<_>>(),
            ),
            reflexive: Vec::new(),
            static_reflexive: Vec::new(),
            probe_back_sent: std::collections::HashSet::new(),
            hard_sym_cursor: HashMap::new(),
            birthday_sym_cursor: HashMap::new(),
            peer_port_steps: HashMap::new(),
            stun_nonces: Vec::new(),
            peers: HashMap::new(),
            next_nonce: 1,
            network_generation: 0,
            last_net_change_ms: None,
            local_meta: HashMap::new(),
            remote_meta: HashMap::new(),
        }
    }

    /// Phase 2：当前网络代次。
    pub fn network_generation(&self) -> u64 {
        self.network_generation
    }

    /// Phase 2：记录网络变化事件（300ms 防抖合并），生效时递增 `network_generation` 并重置非直连冷却。
    pub fn on_network_change(&mut self, now_ms: u64) -> bool {
        if let Some(last) = self.last_net_change_ms {
            if now_ms.saturating_sub(last) < DEFAULT_NET_CHANGE_DEBOUNCE_MS {
                return false;
            }
        }
        self.last_net_change_ms = Some(now_ms);
        self.network_generation = self.network_generation.wrapping_add(1);
        self.reset_non_direct_cooldowns();
        true
    }

    /// Phase 2：查询指定本机候选的生命周期元数据。
    pub fn local_candidate_meta(&self, addr: SocketAddr) -> Option<CandidateMeta> {
        self.local_meta.get(&addr).copied()
    }

    /// Phase 2：读取候选是否已过期（代次不匹配或超 TTL）。
    pub fn is_candidate_stale(&self, meta: &CandidateMeta, now_ms: u64) -> bool {
        meta.is_stale(self.network_generation, now_ms)
    }

    /// Phase 2：按候选与 NAT 先验划分探测阶段（NAT 标签仅为先验，不永久禁直连）。
    pub fn classify_stage(
        &self,
        peer: NodeId,
        local_is_sym: bool,
        peer_is_sym: bool,
    ) -> PunchStage {
        if let Some(entry) = self.peers.get(&peer) {
            let has_fast_candidate = entry.remote.iter().any(|c| {
                c.kind == CandidateKind::Host
                    || c.addr.is_v6()
                    || self
                        .remote_meta
                        .get(&(peer, SocketAddr::from(c.addr)))
                        .is_some_and(|m| {
                            matches!(
                                m.source,
                                CandidateSource::Static
                                    | CandidateSource::PortMap
                                    | CandidateSource::Host
                            )
                        })
            });
            if has_fast_candidate {
                return PunchStage::Stage0FastPath;
            }
        }
        if local_is_sym || peer_is_sym {
            PunchStage::Stage2Symmetric
        } else {
            PunchStage::Stage1RegularNat
        }
    }

    /// Phase 2：记录一轮打洞结束结果。
    ///
    /// - 直连成功：立即清零连续失败轮数与长冷却；
    /// - 未直连且零直连 UDP 回包：≥ 2 轮进入指数长冷却（`60s → 120s → 240s → 480s → 600s`）；
    /// - 未直连但收到过直连 UDP Ack（单边/抖动未能升级）：≥ 3 轮同样进入指数长冷却（`30s → 60s → ... → 600s`）。
    pub fn record_round_result(
        &mut self,
        peer: NodeId,
        got_any_reply: bool,
        is_direct: bool,
        now_ms: u64,
    ) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        if is_direct {
            entry.consecutive_zero_reply_rounds = 0;
            entry.long_cooldown_until_ms = 0;
            return;
        }
        entry.consecutive_zero_reply_rounds = entry.consecutive_zero_reply_rounds.saturating_add(1);
        let rounds = entry.consecutive_zero_reply_rounds;
        if !got_any_reply {
            if rounds >= LONG_COOLDOWN_FAILURE_THRESHOLD {
                let shift = (rounds - LONG_COOLDOWN_FAILURE_THRESHOLD).min(4);
                let wait = INITIAL_LONG_COOLDOWN_MS
                    .saturating_mul(1u64 << shift)
                    .min(MAX_LONG_COOLDOWN_MS);
                entry.long_cooldown_until_ms = now_ms.saturating_add(wait);
            }
        } else if rounds >= 3 {
            let shift = (rounds - 3).min(4);
            let wait = 30_000u64
                .saturating_mul(1u64 << shift)
                .min(MAX_LONG_COOLDOWN_MS);
            entry.long_cooldown_until_ms = now_ms.saturating_add(wait);
        }
    }

    /// 读取指定对端当前连续未直连失败轮数。
    pub fn consecutive_failed_rounds(&self, peer: NodeId) -> u32 {
        self.peers
            .get(&peer)
            .map(|e| e.consecutive_zero_reply_rounds)
            .unwrap_or(0)
    }

    /// 是否允许对该对端启用多 socket 生日悖论池或硬对称洗牌扫描。
    pub fn birthday_scan_allowed(&self, peer: NodeId) -> bool {
        self.consecutive_failed_rounds(peer) < BIRTHDAY_SCAN_MAX_FAILED_ROUNDS
    }

    /// 检查本机当前已知的公网反射候选是否已包含该 IP（忽略对称 NAT 临时端口轮换）。
    pub fn has_reflexive_ip(&self, ip: IpAddr) -> bool {
        self.static_reflexive
            .iter()
            .any(|a| SocketAddr::from(*a).ip() == ip)
            || self
                .reflexive
                .iter()
                .any(|a| SocketAddr::from(*a).ip() == ip)
            || self.local.candidates().iter().any(|c| {
                c.kind == CandidateKind::ServerReflexive && SocketAddr::from(c.addr).ip() == ip
            })
    }

    /// Phase 2：认证 NAT 重绑定迁移成功后原地更新协调器记录的已验证直连地址（不重置会话）。
    pub fn update_direct_addr(&mut self, peer: NodeId, new_addr: SocketAddr) {
        let now = self.now_ms;
        let gen = self.network_generation;
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.direct_addr = Some(new_addr);
            entry.acked = true;
            entry.consecutive_zero_reply_rounds = 0;
            entry.long_cooldown_until_ms = 0;
            self.remote_meta.insert(
                (peer, new_addr),
                CandidateMeta::new(gen, CandidateSource::PeerReflexive, now),
            );
        }
    }

    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn config(&self) -> &PunchConfig {
        &self.cfg
    }

    /// 推进模型化时间。
    pub fn advance(&mut self, ms: u64) {
        self.now_ms = self.now_ms.saturating_add(ms);
    }

    /// 同步到真实墙钟（node 运行时每 tick 调用；单测仍用 `advance`）。
    /// 取 `max` 防止系统时间回拨破坏超时/冷却判定。
    pub fn sync_now(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
    }

    fn alloc_nonce(&mut self) -> u64 {
        let n = self.next_nonce;
        self.next_nonce = self.next_nonce.wrapping_add(1).max(1);
        n
    }

    /// 本地候选（按优先级降序：Host > Reflexive > Relayed）。
    ///
    /// P2.1：除 STUN-lite/中继候选外，合并公共 STUN 探测注入的反射地址
    /// （[`PunchCoordinator::add_reflexive`]）——它们与 Host/Relayed 去重后按优先级排序。
    ///
    /// P1：对称 NAT 的候选不是一个固定端口，而是**顺序分配的下一个端口块**。
    /// 这里为每个反射候选生成 `[port+skip ..= port+skip+spray-1]`，再打原 `port`，
    /// 最后打 `port+skip+spray`。`skip` 是打洞前已消耗的外部端口数（seed 查询 + relay 注册）。
    /// 双方按同一顺序先打 `port+skip`，第一对映射的外部端口就都等于 `port+skip`；
    /// 后续每一项也逐项对齐 —— 存在 `ext(p) == p` 的固定点。
    /// 如果原候选排在前面，它会先消耗一个映射，使后续每一项都偏移，
    /// 双方偏移相同 ⇒ 永远不存在固定点（n4n4 实测根因）。
    pub fn local_candidates(&self) -> Vec<Candidate> {
        self.local_candidates_with_skip(self.fallback_skip())
    }

    /// 针对某个对端生成候选：优先使用该 peer 的 `PunchAck.observed` 校准值。
    ///
    /// 对称 NAT 的外部端口是「按目的」分配的，不同 peer 的偏移可能不同；
    /// 因此 `PunchRequest` / `PunchReply` 里的喷洒起点必须按 peer 取。
    pub fn local_candidates_for(&self, peer: NodeId) -> Vec<Candidate> {
        self.local_candidates_with_skip(self.effective_skip(peer))
    }

    fn local_candidates_with_skip(&self, skip: u16) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = Vec::new();
        // ② 固定公网端口排最前：外部端口已经固定且可达，对端第一轮就该打中它，
        // 不能先花预算在按 `skip` 猜出来的喷洒端口上。
        for addr in &self.static_reflexive {
            let candidate = Candidate::new(*addr, CandidateKind::ServerReflexive);
            if !out.iter().any(|c| c.addr == candidate.addr) {
                out.push(candidate);
            }
        }
        for c in self.local.candidates() {
            if c.kind == CandidateKind::ServerReflexive {
                self.push_reflexive_spray(c.addr, skip, &mut out);
            } else {
                out.push(c);
            }
        }
        for addr in &self.reflexive {
            self.push_reflexive_spray(*addr, skip, &mut out);
        }
        out.sort_by_key(|c| std::cmp::Reverse(c.priority));
        out
    }

    /// 把一个反射候选展开为「前向端口喷洒 + 原候选 + 喷洒后的原候选」。
    ///
    /// 起点是 `候选+skip`：节点在第一次打洞前已经为 **seed 的 STUN-lite** 和
    /// **relay 注册** 各建了一个映射。n4n4 的 NAT MAP 实测：
    /// `41000 -> seed`、`41001 -> relay`，第一次打洞分配的是 `41002`。
    /// 若从 `候选+1` 开始，双方外部端口都比目标大 1，仍然同偏移、无固定点。
    fn push_reflexive_spray(&self, addr: CandidateAddr, skip: u16, out: &mut Vec<Candidate>) {
        let base_addr = SocketAddr::from(addr);
        // A3 修复：IPv6 没有 NAT 端口转换，外部端口恒等于本机监听端口。
        // 对 IPv6 做前向端口喷洒不仅毫无意义，还会把每个 IPv6 候选膨胀成 10 个
        // （撑爆 MAX_PUNCH_PAYLOAD 触发尾部裁剪，反把真正的监听端口裁掉）。
        if base_addr.is_ipv6() {
            let base = Candidate::new(addr, CandidateKind::ServerReflexive);
            if !out.iter().any(|c| c.addr == base.addr) {
                out.push(base);
            }
            return;
        }
        let skip = skip.max(1);
        if self.port_scan > 0 {
            let start = skip;
            let end = start.saturating_add(self.port_scan).saturating_sub(1);
            for offset in start..=end {
                let Some(port) = base_addr.port().checked_add(offset) else {
                    break;
                };
                let candidate = Candidate::new(
                    CandidateAddr::from(SocketAddr::new(base_addr.ip(), port)),
                    CandidateKind::ServerReflexive,
                );
                if !out.iter().any(|c| c.addr == candidate.addr) {
                    out.push(candidate);
                }
            }
        }
        let base = Candidate::new(addr, CandidateKind::ServerReflexive);
        if !out.iter().any(|c| c.addr == base.addr) {
            out.push(base);
        }
        // 「喷洒后的原候选」：双方先打 N 个前向端口，最后打原候选时，
        // 对称侧为这次探测分配的外部端口是 `base+N+1`。锥形侧必须也打这个端口，
        // 否则它的 APDF 过滤会拒绝这次探测（n4n3 的关键配对）。
        if self.port_scan > 0 {
            // 先打 N 个前向端口，再打原候选时，对称侧为这次探测分配的外部端口
            // 正好是 `候选 + skip + N`；锥形侧必须也打它。
            let post_offset = skip.saturating_add(self.port_scan);
            if let Some(port) = base_addr.port().checked_add(post_offset) {
                let post = Candidate::new(
                    CandidateAddr::from(SocketAddr::new(base_addr.ip(), port)),
                    CandidateKind::ServerReflexive,
                );
                if !out.iter().any(|c| c.addr == post.addr) {
                    out.push(post);
                }
            }
        }
    }

    /// 打洞窗口时长（毫秒）：响应方开窗时长与发起方保持一致。
    pub fn window_ms(&self) -> u64 {
        self.cfg.window_ms
    }

    /// 探测间隔（毫秒）。
    pub fn probe_interval_ms(&self) -> u64 {
        self.cfg.probe_interval_ms
    }

    /// P1：设置前向端口喷洒数量（0 = 只打原候选端口）。
    pub fn set_port_scan(&mut self, radius: u16) {
        self.port_scan = radius;
    }

    /// P1：当前前向端口喷洒数量（观测/测试用）。
    pub fn port_scan(&self) -> u16 {
        self.port_scan
    }

    /// 设置静态回退的喷洒起点：打洞前已创建的 NAT 映射数（seed + relay）。
    /// 0 会被提升为 1，避免原地重打原候选。
    ///
    /// 一旦收到带 `observed` 的 `PunchAck`，该对端会改用实测偏移；
    /// 公共 STUN 候选也会按映射步长计入回退值。
    pub fn set_port_spray_skip(&mut self, skip: u16) {
        self.base_skip = skip.max(1);
    }

    /// 当前对某对端实际使用的喷洒起点（观测/测试用）。
    pub fn effective_port_spray_skip(&self, peer: NodeId) -> u16 {
        self.peer_skip_samples
            .get(&peer)
            .and_then(|samples| median_u16(samples))
            .map(|skip| skip.clamp(1, MAX_PORT_SPRAY_SKIP))
            .unwrap_or_else(|| self.fallback_skip())
    }

    fn effective_skip(&self, peer: NodeId) -> u16 {
        self.effective_port_spray_skip(peer)
    }

    /// 所有已知反射候选的 `(IP, 端口)`，含 STUN-lite 与公共 STUN。
    fn reflexive_base_entries(&self) -> Vec<(IpAddr, u16)> {
        let mut out = Vec::new();
        for c in self.local.candidates() {
            if c.kind == CandidateKind::ServerReflexive {
                let addr = SocketAddr::from(c.addr);
                out.push((addr.ip(), addr.port()));
            }
        }
        for addr in &self.reflexive {
            let addr = SocketAddr::from(*addr);
            out.push((addr.ip(), addr.port()));
        }
        out
    }

    /// 最新观测到的 IPv4 反射端口（取同族最大端口，供对称 NAT 在无共识映射时写入 `NatProfile.mapped_port`）。
    pub fn latest_reflexive_v4_port(&self) -> Option<u16> {
        self.reflexive_base_entries()
            .into_iter()
            .filter_map(|(ip, port)| ip.is_ipv4().then_some(port))
            .max()
            .or_else(|| {
                self.static_reflexive
                    .iter()
                    .map(|a| SocketAddr::from(*a))
                    .filter(|a| a.is_ipv4())
                    .map(|a| a.port())
                    .max()
            })
    }

    fn reflexive_base_ports_for(&self, ip: IpAddr) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .reflexive_base_entries()
            .into_iter()
            .filter_map(|(candidate_ip, port)| (candidate_ip == ip).then_some(port))
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// 多 STUN / 多中继观测到的端口递增步长：仅在同公网 IPv4 观测到 ≥2 个不同端口时返回 `Some`。
    ///
    /// 锥形 NAT（EIM）或单点观测时返回 `None`，避免在描述符中序列化无意义的步长字段。
    pub fn observed_port_step(&self) -> Option<u16> {
        let mut entries = self.reflexive_base_entries();
        entries.sort_unstable();
        let mut diffs = Vec::new();
        for pair in entries.windows(2) {
            if pair[0].0 != pair[1].0 {
                continue;
            }
            if let Some(diff) = pair[1].1.checked_sub(pair[0].1) {
                if diff > 0 {
                    diffs.push(diff);
                }
            }
        }
        median_u16(&diffs).map(|step| step.clamp(1, MAX_STUN_PORT_STEP))
    }

    /// 多 STUN 映射的端口步长：同一 IP 下相邻反射端口的差取中位数。
    ///
    /// 锥形 NAT（EIM）多个服务器看到同一端口 ⇒ 无差值 ⇒ 步长 1；
    /// 对称 NAT 常见逐端口递增 ⇒ 步长 1；部分实现按 2 或更大步长分配。
    /// 随机分配型 NAT 的差值没有统计意义，上限钳到
    /// [`MAX_STUN_PORT_STEP`]，避免回退值失控。
    fn stun_mapping_step(&self) -> u16 {
        self.observed_port_step().unwrap_or(1)
    }

    /// 尚无 Ack 观测时的回退：已知映射数 × 多 STUN 端口步长。
    ///
    /// `base_skip`（seed + relay）只在存在 STUN-lite 反射候选时有意义：
    /// 该候选是 seed 查询建立的第一个映射，偏移从它算起。若没有 STUN-lite、
    /// 只有公共 STUN，则第一个公共候选就是基准，不能再叠加 seed/relay，
    /// 否则会把回退值推后一倍。
    fn fallback_skip(&self) -> u16 {
        let public_stun = self.reflexive.len() as u32;
        let has_stun_lite = self
            .local
            .candidates()
            .iter()
            .any(|candidate| candidate.kind == CandidateKind::ServerReflexive);
        let mappings = if has_stun_lite {
            u32::from(self.base_skip).saturating_add(public_stun)
        } else {
            public_stun.max(1)
        };
        let skip = mappings.saturating_mul(u32::from(self.stun_mapping_step()));
        skip.clamp(1, u32::from(MAX_PORT_SPRAY_SKIP)) as u16
    }

    /// 用对端回带的源地址校准该 peer 的喷洒起点。
    ///
    /// `observed` 是「对端看到的、本端这条直连路径的真实外部地址」。
    /// 取同一公网 IP 下不大于它的最近反射候选作为基准，差值即本轮真实偏移。
    fn record_observed_mapping(&mut self, peer: NodeId, observed: CandidateAddr) {
        let observed = SocketAddr::from(observed);
        let Some(base) = self
            .reflexive_base_ports_for(observed.ip())
            .into_iter()
            .filter(|port| *port <= observed.port())
            .max()
        else {
            return;
        };
        let delta = observed.port() - base;
        if delta == 0 || delta > MAX_PORT_SPRAY_SKIP {
            return;
        }
        let samples = self.peer_skip_samples.entry(peer).or_default();
        samples.push(delta);
        if samples.len() > PORT_CALIBRATION_SAMPLES {
            samples.remove(0);
        }
    }

    /// 加入中继候选。
    pub fn add_relayed(&mut self, addr: CandidateAddr) {
        self.local.add_relayed(addr);
    }

    /// P2.1：注入公共 STUN 探测得到的反射地址（候选收集的**独立路径**）。
    ///
    /// 与 STUN-lite 的 `on_stun_response` 严格分离：公共 STUN 服务器没有 MobiHop
    /// 帧/no nonce 机制，不能复用其 nonce 校验（否则会把合法公共回包当作重放丢弃）。
    /// 重复地址忽略；返回是否新增。
    pub fn add_reflexive(&mut self, addr: CandidateAddr) -> bool {
        // 只与**真实基准候选**去重。不能拿 `local_candidates()` 的喷洒展开结果来比较：
        // 对称 NAT 的下一个 STUN 映射（如 50002）很可能正好落在 50000 的预测窗口里，
        // 若按展开结果去重会把真实映射丢掉，多 STUN 步长永远算不出来。
        let known = self
            .local
            .candidates()
            .iter()
            .any(|c| c.kind == CandidateKind::ServerReflexive && c.addr == addr)
            || self.reflexive.contains(&addr);
        if known {
            return false;
        }
        let sock = SocketAddr::from(addr);
        if sock.is_ipv4() {
            let same_ip_count = self
                .reflexive
                .iter()
                .filter(|a| SocketAddr::from(**a).ip() == sock.ip())
                .count();
            if same_ip_count >= MAX_REFLEXIVE_PORTS_PER_IPV4 {
                if let Some(pos) = self
                    .reflexive
                    .iter()
                    .position(|a| SocketAddr::from(*a).ip() == sock.ip())
                {
                    self.reflexive.remove(pos);
                }
            }
        }
        self.reflexive.push(addr);
        true
    }

    /// 已注入的公共 STUN 反射候选（观测/测试用）。
    pub fn reflexive_candidates(&self) -> Vec<CandidateAddr> {
        self.reflexive.clone()
    }

    /// 用一轮新的公共 STUN 探测结果整体替换旧反射候选。
    ///
    /// NAT 映射可能因重启/重拨/租约刷新而改变；若只追加不清理，旧端口会占满
    /// `PunchRequest` 候选预算并让新映射被裁剪，打洞会一直瞄准过期端口。
    /// 返回候选集合是否发生变化。
    pub fn replace_reflexive(&mut self, fresh: Vec<CandidateAddr>) -> bool {
        let mut next: Vec<CandidateAddr> = Vec::new();
        for addr in fresh {
            let known_local = self
                .local
                .candidates()
                .iter()
                .any(|c| c.kind == CandidateKind::ServerReflexive && c.addr == addr);
            if !known_local && !next.contains(&addr) {
                next.push(addr);
            }
        }
        if next == self.reflexive {
            return false;
        }
        self.reflexive = next;
        true
    }

    /// ② 注入**固定公网端口**候选（`public_addr` 配置 / 端口映射结果）。
    ///
    /// 与 [`PunchCoordinator::add_reflexive`] 的区别：这些地址的外部端口是固定的
    /// （路由器端口映射 / DMZ / 公网 IP 直连），不需要按 `skip` 展开端口喷洒，
    /// 也**不参与** `skip` 校准（拿固定映射去推对称 NAT 的分配步长只会算出错误偏移）。
    /// 重复地址忽略；返回是否新增。
    pub fn add_static_reflexive(&mut self, addr: CandidateAddr) -> bool {
        if self.static_reflexive.contains(&addr) {
            return false;
        }
        self.static_reflexive.push(addr);
        true
    }

    /// ② 已注入的固定公网候选（观测/测试用）。
    pub fn static_reflexive_candidates(&self) -> Vec<CandidateAddr> {
        self.static_reflexive.clone()
    }

    /// 供签名描述符预分发的精简直连候选（不含端口喷洒展开，严格限量）。
    ///
    /// 优先序：固定公网/IPv6 → STUN/中继基准反射 → 非回环本机 Host（用于同局域网快路径）。
    pub fn profile_endpoints(&self, max: usize) -> Vec<Candidate> {
        if max == 0 {
            return Vec::new();
        }
        let mut out: Vec<Candidate> = Vec::with_capacity(max);
        let push_unique = |out: &mut Vec<Candidate>, candidate: Candidate| {
            if out.len() < max && !out.iter().any(|c| c.addr == candidate.addr) {
                out.push(candidate);
            }
        };
        // 先放 Host（局域网直连）候选：它们优先级最高（PRIORITY_HOST），且同网段
        // 对端只需要这一个候选就能直连。旧实现把 STUN 反射候选排在前面，5 个公网
        // 观测变体 + 1 个 static 候选就会把 `max=6` 占满，局域网地址根本进不了
        // 签名描述符；同网设备收不到对方的 Host 候选，只能打出半开直连，数据包
        // 全部落空（真机：Windows 端口顺延后 51820→52027，macOS 侧 probe=false）。
        for c in self.local.candidates() {
            if c.kind == CandidateKind::Host {
                let ip = SocketAddr::from(c.addr).ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    push_unique(&mut out, c);
                }
            }
        }
        for addr in &self.static_reflexive {
            push_unique(
                &mut out,
                Candidate::new(*addr, CandidateKind::ServerReflexive),
            );
        }
        for c in self.local.candidates() {
            if c.kind == CandidateKind::ServerReflexive {
                push_unique(&mut out, c);
            }
        }
        for addr in &self.reflexive {
            push_unique(
                &mut out,
                Candidate::new(*addr, CandidateKind::ServerReflexive),
            );
        }
        out
    }

    /// 网络接口地址变化时刷新本机 Host 候选（保留既有反射/中继候选与对端状态）。
    pub fn refresh_local_hosts(&mut self, local_hosts: Vec<CandidateAddr>) {
        let now = self.now_ms;
        let gen = self.network_generation;
        let host_addrs: Vec<SocketAddr> = local_hosts.into_iter().map(SocketAddr::from).collect();
        self.local_meta.retain(|addr, _| host_addrs.contains(addr));
        for addr in &host_addrs {
            self.local_meta
                .insert(*addr, CandidateMeta::new(gen, CandidateSource::Host, now));
        }
        let mut rebuilt = CandidateCollector::from_hosts(host_addrs);
        for c in self.local.candidates() {
            if c.kind == CandidateKind::Relayed {
                rebuilt.add_relayed(c.addr);
            } else if c.kind == CandidateKind::ServerReflexive {
                // 保留原 STUN-lite 反射候选到独立集合中，不丢掉历史观测。
                let _ = self.add_reflexive(c.addr);
            }
        }
        self.local = rebuilt;
    }

    /// 预填充从对端 Ed25519 签名描述符收到的直连候选（不覆盖已进行的会话状态/nonce）。
    ///
    /// 返回是否新增了非中继直连候选。
    pub fn seed_remote_candidates(&mut self, peer: NodeId, candidates: &[Candidate]) -> bool {
        let non_relayed: Vec<Candidate> = candidates
            .iter()
            .filter(|c| c.kind != CandidateKind::Relayed)
            .cloned()
            .collect();
        if non_relayed.is_empty() {
            return false;
        }
        let now = self.now_ms;
        let cooldown = self.cfg.cooldown_ms;
        let window = self.cfg.window_ms;
        let entry = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerPunch::new(now, cooldown, window));
        let mut added = false;
        let mut meaningful_change = false;
        let gen = self.network_generation;
        for candidate in non_relayed {
            let sock = SocketAddr::from(candidate.addr);
            let source = match candidate.kind {
                CandidateKind::Host => CandidateSource::Host,
                CandidateKind::ServerReflexive => CandidateSource::Stun,
                CandidateKind::Relayed => CandidateSource::RelayObserved,
            };
            self.remote_meta
                .insert((peer, sock), CandidateMeta::new(gen, source, now));
            if !entry.remote.iter().any(|c| c.addr == candidate.addr) {
                let is_new_ip = !entry
                    .remote
                    .iter()
                    .any(|c| SocketAddr::from(c.addr).ip() == sock.ip());
                if candidate.kind == CandidateKind::Host || sock.is_ipv6() || is_new_ip {
                    meaningful_change = true;
                }
                if candidate.kind == CandidateKind::ServerReflexive && sock.is_ipv4() {
                    let same_ip_count = entry
                        .remote
                        .iter()
                        .filter(|c| {
                            c.kind == CandidateKind::ServerReflexive
                                && SocketAddr::from(c.addr).ip() == sock.ip()
                        })
                        .count();
                    if same_ip_count >= MAX_REFLEXIVE_PORTS_PER_IPV4 {
                        if let Some(pos) = entry.remote.iter().position(|c| {
                            c.kind == CandidateKind::ServerReflexive
                                && SocketAddr::from(c.addr).ip() == sock.ip()
                        }) {
                            entry.remote.remove(pos);
                        }
                    }
                }
                entry.remote.push(candidate);
                added = true;
            }
        }
        if meaningful_change {
            // 仅在出现新 Host / 新 IPv6 / 新公网 IP 时解除长冷却；对称 NAT 同 IPv4 临时端口轮换不得打断退避。
            entry.consecutive_zero_reply_rounds = 0;
            entry.long_cooldown_until_ms = 0;
        }
        added
    }

    /// 记录对端在签名描述符中声明的对称 NAT 端口步长（`None` 表示清除）。
    pub fn set_peer_port_step(&mut self, peer: NodeId, step: Option<u16>) {
        match step.filter(|s| *s >= 1) {
            Some(s) => {
                self.peer_port_steps
                    .insert(peer, s.clamp(1, MAX_STUN_PORT_STEP));
            }
            None => {
                self.peer_port_steps.remove(&peer);
            }
        }
    }

    /// 读取对端声明的对称 NAT 端口步长。
    pub fn peer_port_step(&self, peer: NodeId) -> Option<u16> {
        self.peer_port_steps.get(&peer).copied()
    }

    /// 在真实网络变化或获得新公网观测时重置未直连对端的失败冷却，允许立即重打洞。
    pub fn reset_non_direct_cooldowns(&mut self) {
        let cooldown = self.cfg.cooldown_ms;
        for entry in self.peers.values_mut() {
            entry.consecutive_zero_reply_rounds = 0;
            entry.long_cooldown_until_ms = 0;
            if entry.sm.state() == ConnState::Relay {
                entry.sm = ConnectionStateMachine::new(cooldown);
                entry.sm.on(ConnEvent::StartDiscovery);
            }
        }
    }

    // ---- STUN-lite ----

    /// 生成一次 STUN-lite 查询（向已连接的公网邻居问「我从你看来是什么地址」）。
    pub fn new_stun_query(&mut self) -> PunchMessage {
        let nonce = self.alloc_nonce();
        self.stun_nonces.push(nonce);
        PunchMessage::StunQuery { nonce }
    }

    /// 对端视角：由它观察到的 UDP 源地址生成应答。
    pub fn stun_response(nonce: u64, reflexive: CandidateAddr) -> PunchMessage {
        PunchMessage::StunResponse { nonce, reflexive }
    }

    /// 处理 STUN-lite 应答：nonce 必须匹配已发出的查询（防串扰/重放）。
    pub fn on_stun_response(&mut self, msg: &PunchMessage) -> bool {
        let PunchMessage::StunResponse { nonce, .. } = msg else {
            return false;
        };
        if !self.stun_nonces.contains(nonce) {
            return false;
        }
        self.stun_nonces.retain(|n| n != nonce);
        self.local.on_stun_response(*nonce, msg)
    }

    // ---- 经中继交换候选 ----

    /// 主动发起对某对端的打洞：构造 PunchRequest（经中继转发，默认使用配置的相对同步延迟）。
    pub fn start_punch(&mut self, peer: NodeId) -> PunchMessage {
        self.start_punch_with_delay(peer, self.cfg.sync_delay_ms)
    }

    /// 主动发起打洞并指定相对同步延迟（毫秒）：运行时可根据实测中继 RTT 动态传入。
    pub fn start_punch_with_delay(&mut self, peer: NodeId, sync_delay_ms: u64) -> PunchMessage {
        let nonce = self.alloc_nonce();
        let window_ms = self.cfg.window_ms;
        let delay_ms = sync_delay_ms.min(window_ms);
        let cooldown_ms = self.cfg.cooldown_ms;
        let now = self.now_ms;
        let local_len = self.local.len();
        let candidates = self.local_candidates_for(peer);
        let entry = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerPunch::new(now, cooldown_ms, window_ms));
        entry.nonce = nonce;
        entry.started_ms = now;
        entry.punch_at_ms = now.saturating_add(delay_ms);
        entry.acked = false;
        entry.reply_received = false;
        // P1.5：每一轮都要**重新进入**发现/连接状态。
        // 否则上一轮失败把状态打到 `Relay` 后，`CandidatesCollected` 与 `PunchValidated`
        // 都不会生效（它们只从 Discovering / Connecting 出发），后续所有轮永远无法升级直连
        // ——真机现象就是「Ack 到了但 `升级完成` 计数恒为 0」。
        entry.sm.on(ConnEvent::StartDiscovery);
        entry
            .sm
            .on(ConnEvent::CandidatesCollected { count: local_len });
        PunchMessage::PunchRequest {
            from: self.self_id,
            candidates,
            punch_at_ms: entry.punch_at_ms,
            nonce,
            sync_delay_ms: Some(delay_ms),
        }
    }

    /// 收到对端 PunchRequest：记录对端候选、对齐同步时刻，回 PunchReply。
    pub fn on_punch_request(&mut self, from: NodeId, msg: &PunchMessage) -> Option<PunchMessage> {
        let PunchMessage::PunchRequest {
            from: claimed,
            candidates,
            punch_at_ms,
            nonce,
            sync_delay_ms,
        } = msg
        else {
            return None;
        };
        if *claimed != from {
            return None;
        }
        let now = self.now_ms;
        let cooldown = self.cfg.cooldown_ms;
        let window = self.cfg.window_ms;
        let local_len = self.local.len();
        let reply_candidates = self.local_candidates_for(from);
        // PunchRequest/Reply 受 MAX_PUNCH_PAYLOAD 限制，对端可能只带精简候选而丢掉
        // Host；这里不要把已知的 LAN Host 冲掉，否则同网段/同上游 NAT 的直连路径
        // 会在下一轮悄悄失效，表现为「偶发直连后又掉回中继」。
        let merged_candidates = {
            let mut merged = candidates.clone();
            if let Some(existing) = self.peers.get(&from) {
                for c in &existing.remote {
                    if c.kind == CandidateKind::Host && !merged.iter().any(|x| x.addr == c.addr) {
                        merged.push(c.clone());
                    }
                }
            }
            merged
        };
        let entry = self
            .peers
            .entry(from)
            .or_insert_with(|| PeerPunch::new(now, cooldown, window));
        let was_direct = entry.acked && entry.sm.state() == ConnState::Direct;
        tracing::debug!(
            %from,
            total = candidates.len(),
            reflexive = candidates
                .iter()
                .filter(|c| c.kind == CandidateKind::ServerReflexive)
                .count(),
            host = candidates
                .iter()
                .filter(|c| c.kind == CandidateKind::Host)
                .count(),
            relayed = candidates
                .iter()
                .filter(|c| c.kind == CandidateKind::Relayed)
                .count(),
            sync_delay_ms = ?sync_delay_ms,
            "收到 PunchRequest 候选"
        );
        entry.remote = merged_candidates;
        // 新协议携带相对同步延迟 `sync_delay_ms`：基于本机时钟偏移，彻底免疫双端墙钟不同步；
        // 旧节点不携带该字段时退回绝对 `punch_at_ms`（并钳位在本机 `window` 内防无限空等）。
        entry.punch_at_ms = match sync_delay_ms {
            Some(delay) => now.saturating_add((*delay).min(window)),
            None => (*punch_at_ms)
                .max(now.saturating_add(self.cfg.sync_delay_ms.min(window)))
                .min(now.saturating_add(window)),
        };
        entry.nonce = *nonce;
        entry.started_ms = now;
        // 已确认直连的对端仍会周期性发 PunchRequest（例如对端刚重启/刚抖动）。
        // 此时只刷新 nonce 以便回 Ack/探测回包，不能把本端已验证的 Direct 状态清零：
        // 否则对端未升级成功时本端也会在 timeout 后掉回中继，并反复重建直连链路。
        if !was_direct {
            entry.acked = false;
            entry.reply_received = false;
            // 响应方也要重开发现态，否则上一轮失败后的 Ack 永远无法让状态机回到 Direct。
            entry.sm.on(ConnEvent::StartDiscovery);
            entry
                .sm
                .on(ConnEvent::CandidatesCollected { count: local_len });
        }
        Some(PunchMessage::PunchReply {
            from: self.self_id,
            candidates: reply_candidates,
            nonce: *nonce,
        })
    }

    /// 收到 PunchReply：记录对端候选。
    pub fn on_punch_reply(&mut self, from: NodeId, msg: &PunchMessage) -> bool {
        let PunchMessage::PunchReply {
            candidates,
            nonce,
            from: claimed,
            ..
        } = msg
        else {
            return false;
        };
        // 帧头 src / 会话键 / 消息声明的发送方三者一致（防冒名注入候选）。
        if *claimed != from {
            return false;
        }
        let Some(entry) = self.peers.get_mut(&from) else {
            return false;
        };
        if entry.nonce != *nonce {
            return false;
        }
        let mut merged = candidates.clone();
        for c in &entry.remote {
            if c.kind == CandidateKind::Host && !merged.iter().any(|x| x.addr == c.addr) {
                merged.push(c.clone());
            }
        }
        entry.remote = merged;
        entry.reply_received = true;
        true
    }

    /// 检查本轮 `nonce` 是否已收到对端 `PunchReply`（用于高抖动中继下同步启动 Phase B 多 socket 池）。
    pub fn has_punch_reply(&self, peer: NodeId, nonce: u64) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|entry| entry.nonce == nonce && entry.reply_received)
    }

    /// 对某对端的探测目标。
    ///
    /// P1：跨公网 NAT 场景下，**反射候选必须排在 Host 前面**，且保持对端通告的顺序
    /// （`[port+1 ..= port+N, port]`）。先打 Host 会消耗对称 NAT 的下一个外部端口，
    /// 把整组喷洒整体推后一位，双方偏移仍相同，固定点再次消失。
    ///
    /// 同局域网快路径：仅当**双方共享同一公网反射 IPv4**（说明在同一路由器/NAT 后）
    /// 且对端 `Host` 与本机物理 `Host` 同 `/24` 网段时，将匹配的 LAN `Host` 提到最前，
    /// 绕开 NAT Hairpin 失败并实现局域网毫秒级直连。
    /// 中继候选不参与直连探测。
    pub fn probe_targets(&self, peer: NodeId) -> Vec<SocketAddr> {
        let Some(entry) = self.peers.get(&peer) else {
            return Vec::new();
        };
        let mut reflexive = Vec::new();
        let mut hosts = Vec::new();
        for c in &entry.remote {
            match c.kind {
                CandidateKind::ServerReflexive => {
                    let addr = SocketAddr::from(c.addr);
                    if !reflexive.contains(&addr) {
                        reflexive.push(addr);
                    }
                }
                CandidateKind::Host => {
                    let addr = SocketAddr::from(c.addr);
                    if !hosts.contains(&addr) {
                        hosts.push(addr);
                    }
                }
                CandidateKind::Relayed => {}
            }
        }
        // 若对端通过签名描述符声明了对称 NAT 端口步长（含最常见的 step == 1），
        // 按 IPv4 基准端口的上下界交错补入前向（+step * 1..=32）与后向（-step * 1..=32）
        // 预测目标，对称覆盖递增型（EasyInc）与递减型（EasyDec）对称 NAT。
        if let Some(step) = self.peer_port_steps.get(&peer).copied().filter(|s| *s >= 1) {
            let mut v4_ranges: Vec<(IpAddr, u16, u16)> = Vec::new();
            for addr in reflexive.iter().copied().filter(|a| a.is_ipv4()) {
                if let Some(slot) = v4_ranges.iter_mut().find(|(ip, _, _)| *ip == addr.ip()) {
                    slot.1 = slot.1.min(addr.port());
                    slot.2 = slot.2.max(addr.port());
                } else if v4_ranges.len() < 2 {
                    v4_ranges.push((addr.ip(), addr.port(), addr.port()));
                }
            }
            for (ip, min_port, max_port) in v4_ranges {
                for mult in 1..=32u16 {
                    let delta = step.saturating_mul(mult);
                    if let Some(port) = max_port.checked_add(delta) {
                        let predicted = SocketAddr::new(ip, port);
                        if !reflexive.contains(&predicted) {
                            reflexive.push(predicted);
                        }
                    }
                    if let Some(port) = min_port.checked_sub(delta).filter(|p| *p > 0) {
                        let predicted = SocketAddr::new(ip, port);
                        if !reflexive.contains(&predicted) {
                            reflexive.push(predicted);
                        }
                    }
                }
            }
        }
        let lan_fast = self.matched_lan_hosts(&reflexive, &hosts);
        if lan_fast.is_empty() {
            reflexive.extend(hosts);
            return reflexive;
        }
        let mut out = Vec::with_capacity(reflexive.len() + hosts.len());
        out.extend(lan_fast.iter().copied());
        out.extend(reflexive);
        for host in hosts {
            if !out.contains(&host) {
                out.push(host);
            }
        }
        out
    }

    /// 预热快路径目标：用于发 `PunchRequest` 时不等 `PunchReply` 即可先行探测的高确定性地址
    /// （同 NAT 下的匹配 LAN Host、或对端签名描述符已提供的 IPv6 / 反射候选，最多 4 个）。
    pub fn fast_warmup_targets(&self, peer: NodeId) -> Vec<SocketAddr> {
        let targets = self.probe_targets(peer);
        targets.into_iter().take(4).collect()
    }

    /// 判断本机与对端是否位于同一公网 NAT 下，若是则返回同 `/24` 网段的匹配 LAN Host。
    fn matched_lan_hosts(
        &self,
        remote_reflexive: &[SocketAddr],
        remote_hosts: &[SocketAddr],
    ) -> Vec<SocketAddr> {
        if remote_hosts.is_empty() || remote_reflexive.is_empty() {
            return Vec::new();
        }
        let local_outer_v4: Vec<IpAddr> = self
            .static_reflexive
            .iter()
            .map(|a| SocketAddr::from(*a).ip())
            .chain(self.reflexive_base_entries().into_iter().map(|(ip, _)| ip))
            .filter(|ip| ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified())
            .collect();
        if local_outer_v4.is_empty() {
            return Vec::new();
        }
        let shared_outer_nat = remote_reflexive
            .iter()
            .any(|addr| addr.is_ipv4() && local_outer_v4.contains(&addr.ip()));
        if !shared_outer_nat {
            return Vec::new();
        }
        let local_hosts_v4: Vec<[u8; 4]> = self
            .local
            .candidates()
            .into_iter()
            .filter(|c| c.kind == CandidateKind::Host)
            .filter_map(|c| match SocketAddr::from(c.addr).ip() {
                IpAddr::V4(v4) if v4.is_private() => Some(v4.octets()),
                _ => None,
            })
            .collect();
        remote_hosts
            .iter()
            .copied()
            .filter(|addr| match addr.ip() {
                IpAddr::V4(v4) if v4.is_private() => {
                    let o = v4.octets();
                    local_hosts_v4
                        .iter()
                        .any(|lh| lh[0] == o[0] && lh[1] == o[1] && lh[2] == o[2])
                }
                _ => false,
            })
            .collect()
    }

    /// 可作为**直连验证凭据**的目标：对端候选里排除 `Relayed`。
    ///
    /// P1.5：中继会把 `PunchAck` 原样转发，帧的 UDP 源地址因此是**中継自己**。
    /// 若拿它当直连证据，会把「经中继」误报成「直连已验证」，并让
    /// `Router::replace_link` 指向中继地址（路径档位错误 + 路由被钉死）。
    /// 因此只接受「对端亲口宣告、且非中继」的地址。
    pub fn direct_probe_targets(&self, peer: NodeId) -> Vec<SocketAddr> {
        self.probe_targets(peer)
    }

    /// 约定的同步打洞时刻。
    pub fn punch_at_ms(&self, peer: NodeId) -> Option<u64> {
        self.peers.get(&peer).map(|e| e.punch_at_ms)
    }

    // ---- 同步探测 / 验证 ----

    pub fn build_probe(&self, nonce: u64) -> PunchMessage {
        PunchMessage::PunchProbe {
            from: self.self_id,
            nonce,
        }
    }

    /// 收到对端探测：回 PunchAck（先探测后切换的凭据）。
    ///
    /// `observed_src` 是探测帧的真实 UDP 源地址。把它原样回带，发起方就能
    /// 知道「我在这条路径上的外部端口是多少」，从而校准下一轮 `skip`。
    pub fn on_probe(
        &mut self,
        from: NodeId,
        msg: &PunchMessage,
        observed_src: SocketAddr,
    ) -> Option<PunchMessage> {
        let PunchMessage::PunchProbe {
            from: claimed,
            nonce,
        } = msg
        else {
            return None;
        };
        if *claimed != from {
            return None;
        }
        let entry = self.peers.get(&from)?;
        if entry.nonce != *nonce {
            return None;
        }
        Some(PunchMessage::PunchAck {
            from: self.self_id,
            nonce: *nonce,
            observed: Some(CandidateAddr::from(observed_src)),
        })
    }

    /// 收到 PunchAck：直连验证通过，驱动状态机进入 Direct。
    ///
    /// `observed_src` 是 Ack 帧的 UDP 源地址（真实直连地址），由 node 从 socket 观察传入。
    pub fn on_ack(&mut self, from: NodeId, msg: &PunchMessage, observed_src: SocketAddr) -> bool {
        let PunchMessage::PunchAck {
            from: claimed,
            nonce,
            observed,
        } = msg
        else {
            return false;
        };
        if *claimed != from {
            return false;
        }
        // P1.5：只有「对端宣告过的非中继地址」才能证明直连（先探测后切换）。
        // 中继转发来的 Ack 源地址是中继，之前会被当成直连证据（真机复现）。
        //
        // P1：对称 NAT 侧的实际源端口与它通告的候选端口不同（每目的独立映射），
        // 严格端口相等会让**锥形侧拒绝对称侧回包**，造成「单边升级 → 2s 后回落」。
        // 因此允许同 IP、不同端口：仍要求 nonce 匹配、帧头 src 匹配，且源 IP
        // 必须是该对端宣告过的公网 IP —— 中继地址（不同 IP）仍会被拒绝。
        let targets = self.direct_probe_targets(from);
        let exact = targets.contains(&observed_src);
        let same_public_ip = targets.iter().any(|t| t.ip() == observed_src.ip());
        // 中继转发的 Ack 源地址是中继服务器，绝不能作为直连证据。
        let from_relay_ip = self.peers.get(&from).is_some_and(|entry| {
            entry.remote.iter().any(|c| {
                c.kind == CandidateKind::Relayed
                    && SocketAddr::from(c.addr).ip() == observed_src.ip()
            })
        });
        // 允许 nonce 匹配的 Ack 从「未预先通告但真实可达」的内网/NAT 网关源地址回来：
        // 常见于非对称 NAT / 宿主机双网卡（VMnet）/ 二级路由源地址转换——
        // 探测包能到达对端，对端从同一路径回 Ack，但源地址是 NAT 后的网关私有地址，
        // 不等于对端通告的 Host/STUN 候选。之前只放行「同 IP 不同端口」会拒绝这类
        // Ack，导致单边升级、几秒后直连静默回落中继并反复横跳。
        // 只学习私有/CGNAT/链路本地源，公网陌生地址仍拒绝，避免被任意第三方污染直连地址。
        let learnable_source = !from_relay_ip && is_learnable_nat_source(observed_src.ip());
        if !exact && !same_public_ip && !learnable_source {
            return false;
        }
        let Some(entry) = self.peers.get_mut(&from) else {
            return false;
        };
        if entry.nonce != *nonce || entry.acked {
            return false;
        }
        entry.acked = true;
        entry.direct_addr = Some(observed_src);
        entry.sm.on(ConnEvent::PunchValidated);
        // 只有验证通过的 Ack 才能用于校准，且只影响该 peer 的下一轮喷洒。
        if let Some(observed) = *observed {
            self.record_observed_mapping(from, observed);
        }
        true
    }

    /// 打洞超时：降级并保持/回退中继（不宣称直连成功）。
    ///
    /// 返回 `true` 仅当状态机确实从打洞态转入 `Relay`（用于调用方去重日志）。
    pub fn on_timeout(&mut self, peer: NodeId) -> bool {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return false;
        };
        if entry.acked {
            return false;
        }
        let before = entry.sm.state();
        entry.sm.on(ConnEvent::PunchFailed {
            now_ms: self.now_ms,
        });
        entry.sm.state() != before
    }

    /// 已超时应处理的对端（node 周期调用）。
    ///
    /// 只返回仍处于打洞握手态（`Connecting` / `Reconnecting`）的对端：
    /// `ConnEvent::PunchFailed` 对 `Direct` / `Relay` / `Discovering` 等状态均为 no-op，
    /// 若不按状态过滤，已直连后又收到对端 `PunchRequest`（会清零 `acked`）的对端会
    /// 每 200ms 被重复返回并刷屏「打洞超时」。
    pub fn timed_out_peers(&self) -> Vec<NodeId> {
        self.peers
            .iter()
            .filter(|(_, e)| {
                !e.acked
                    && self.now_ms.saturating_sub(e.started_ms) > self.cfg.timeout_ms
                    && matches!(
                        e.sm.state(),
                        ConnState::Connecting | ConnState::Reconnecting
                    )
            })
            .map(|(id, _)| *id)
            .collect()
    }

    pub fn state(&self, peer: NodeId) -> ConnState {
        self.peers
            .get(&peer)
            .map(|e| e.sm.state())
            .unwrap_or(ConnState::Disconnected)
    }

    pub fn direct_addr(&self, peer: NodeId) -> Option<SocketAddr> {
        self.peers.get(&peer).and_then(|e| e.direct_addr)
    }

    pub fn is_direct(&self, peer: NodeId) -> bool {
        self.state(peer) == ConnState::Direct
    }

    /// 路由器已确认该对端不再直连（链路超时/对端重启/改走中继）：
    /// 清掉陈旧的 Direct 状态，使调用方可以重新发起打洞而不是永久跳过。
    pub fn note_link_not_direct(&mut self, peer: NodeId) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        if entry.sm.state() != ConnState::Direct {
            return;
        }
        entry.direct_addr = None;
        entry.acked = false;
        entry.reply_received = false;
        entry.nonce = 0;
        entry.sm = ConnectionStateMachine::new(self.cfg.cooldown_ms);
        entry.sm.on(ConnEvent::StartDiscovery);
    }

    /// 网络身份切换/停用档案：旧网络的打洞候选、观察映射与对端状态全部作废。
    pub fn reset_for_network_change(&mut self) {
        self.peers.clear();
        self.probe_back_sent.clear();
        self.hard_sym_cursor.clear();
        self.birthday_sym_cursor.clear();
        self.peer_skip_samples.clear();
        self.peer_port_steps.clear();
        self.reflexive.clear();
        self.stun_nonces.clear();
    }

    /// ① 是否允许对该 `(peer, nonce)` 回发 probe-back（每对只允许一次）。
    ///
    /// 没有这道闸时，A 回 probe-back、B 把它当普通探测再回 probe-back，两端会一直
    /// 互相回探测；有它之后最坏只多一个往返：一端先发过就不再发，另一端收到即收手。
    pub fn should_probe_back(&mut self, peer: NodeId, nonce: u64) -> bool {
        if self.probe_back_sent.len() >= MAX_PROBE_BACK_TRACKED {
            self.probe_back_sent.clear();
        }
        self.probe_back_sent.insert((peer, nonce))
    }

    /// ③ 硬对称扫描：返回最多 `count` 个「对端公网 IP + 洗牌端口」目标。
    ///
    /// 每调用一次游标前进，连续调用覆盖 `[base, base+HARD_SYM_SPAN)` 且**不重复**
    /// （游标 × 互质步长的置换性质）。对端尚未通告反射候选时返回空。
    ///
    /// 为什么不把这张表放进 `PunchRequest`：2048 个候选会撑爆控制帧
    /// （`MAX_PUNCH_PAYLOAD` 1200B），所以只在发送侧扫，靠对端的对称映射撞上来。
    pub fn hard_sym_targets(&mut self, peer: NodeId, count: u16) -> Vec<SocketAddr> {
        let count = count.min(HARD_SYM_SPAN);
        if count == 0 {
            return Vec::new();
        }
        let Some(entry) = self.peers.get(&peer) else {
            return Vec::new();
        };
        // 硬对称扫描仅面向 IPv4 公网反射地址，且按 IP 去重取最大基准端口：
        // - IPv6 无 NAT 端口转换，扫描 2048 个端口毫无意义；
        // - 同 IP 多基准端口不去重会把批大小放大数倍并产生大量重叠探测。
        let mut base: Vec<(IpAddr, u16)> = Vec::new();
        for c in entry
            .remote
            .iter()
            .filter(|c| c.kind == CandidateKind::ServerReflexive)
        {
            let addr = SocketAddr::from(c.addr);
            if !addr.is_ipv4() {
                continue;
            }
            if let Some(slot) = base.iter_mut().find(|(ip, _)| *ip == addr.ip()) {
                slot.1 = slot.1.max(addr.port());
            } else {
                base.push((addr.ip(), addr.port()));
            }
        }
        base.sort_unstable();
        if base.is_empty() {
            return Vec::new();
        }
        let cursor = self.hard_sym_cursor.entry(peer).or_insert(0usize);
        let half_span = HARD_SYM_SPAN / 2;
        let mut out: Vec<SocketAddr> = Vec::with_capacity(usize::from(count) * base.len());
        for _ in 0..count {
            let offset = ((*cursor % usize::from(HARD_SYM_SPAN)) as u16)
                .wrapping_mul(HARD_SYM_STEP)
                % HARD_SYM_SPAN;
            *cursor = cursor.wrapping_add(1);
            for (ip, base_port) in &base {
                // 以 base_port 为中心双向覆盖 [base_port - 1024, base_port + 1024)，
                // 同时覆盖递增型（EasyInc）、递减型（EasyDec）及漂移后的对称 NAT 映射。
                let start = base_port
                    .saturating_sub(half_span)
                    .clamp(1024, u16::MAX - HARD_SYM_SPAN);
                let Some(port) = start.checked_add(offset) else {
                    continue;
                };
                let addr = SocketAddr::new(*ip, port);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        out
    }

    /// Phase B：全区间 + 本地 CGNAT 端口块交错生日悖论扫描目标（IPv4 专用，跨轮不重复）。
    ///
    /// - 偶数步扫「以对端基准端口为中心的 ±2048 块」（跨度 4096，互质步长 2053），
    ///   对运营商按用户分配 3000~4000 端口块的 CGNAT 命中率 >99%；
    /// - 奇数步扫「全公网非特权端口区间 `[1024, 65536)`」（跨度 64512，互质步长 39989），
    ///   即使对称 NAT 在全端口空间完全随机分配，配合对端 64 socket 池在 1–2 轮内仍有 ~77–95% 命中率。
    pub fn birthday_sym_targets(&mut self, peer: NodeId, count: u16) -> Vec<SocketAddr> {
        const LOCAL_BLOCK_SPAN: u16 = 4096;
        const LOCAL_BLOCK_STEP: u16 = 2053;
        const FULL_PORT_BASE: u16 = 1024;
        const FULL_PORT_SPAN: u16 = 64_512;
        const FULL_PORT_STEP: u16 = 39_989;

        if count == 0 {
            return Vec::new();
        }
        let Some(entry) = self.peers.get(&peer) else {
            return Vec::new();
        };
        let mut base: Vec<(IpAddr, u16)> = Vec::new();
        for c in entry
            .remote
            .iter()
            .filter(|c| c.kind == CandidateKind::ServerReflexive)
        {
            let addr = SocketAddr::from(c.addr);
            if !addr.is_ipv4() {
                continue;
            }
            if let Some(slot) = base.iter_mut().find(|(ip, _)| *ip == addr.ip()) {
                slot.1 = slot.1.max(addr.port());
            } else {
                base.push((addr.ip(), addr.port()));
            }
        }
        base.sort_unstable();
        if base.is_empty() {
            return Vec::new();
        }

        let cursor = self.birthday_sym_cursor.entry(peer).or_insert(0usize);
        let mut out: Vec<SocketAddr> = Vec::with_capacity(usize::from(count) * base.len());
        let half_local = LOCAL_BLOCK_SPAN / 2;
        for _ in 0..count {
            let step_idx = *cursor;
            *cursor = cursor.wrapping_add(1);
            let half_idx = step_idx / 2;
            let use_local_block = step_idx.is_multiple_of(2);
            for (ip, base_port) in &base {
                let port = if use_local_block {
                    let offset = ((half_idx % usize::from(LOCAL_BLOCK_SPAN)) as u16)
                        .wrapping_mul(LOCAL_BLOCK_STEP)
                        % LOCAL_BLOCK_SPAN;
                    let start = base_port
                        .saturating_sub(half_local)
                        .clamp(FULL_PORT_BASE, u16::MAX - LOCAL_BLOCK_SPAN);
                    start.saturating_add(offset)
                } else {
                    let offset = ((half_idx % usize::from(FULL_PORT_SPAN)) as u16)
                        .wrapping_mul(FULL_PORT_STEP)
                        % FULL_PORT_SPAN;
                    FULL_PORT_BASE.saturating_add(offset)
                };
                let addr = SocketAddr::new(*ip, port);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        out
    }

    /// Phase B：`Sym → Cone` 多 socket 池瞄准的锥形对端公网 IPv4 固定端口（最多 2 个）。
    pub fn cone_ipv4_targets(&self, peer: NodeId) -> Vec<SocketAddr> {
        let Some(entry) = self.peers.get(&peer) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for c in entry
            .remote
            .iter()
            .filter(|c| c.kind == CandidateKind::ServerReflexive)
        {
            let addr = SocketAddr::from(c.addr);
            if addr.is_ipv4() && !out.contains(&addr) {
                out.push(addr);
                if out.len() >= 2 {
                    break;
                }
            }
        }
        out
    }

    /// Phase B：`Sym ↔ Sym` 双端 32-socket 池确定性交汇目标端口。
    ///
    /// 按间隔 `> 64` 识别对端可能存在的多个 CGNAT 端口簇（如手机热点双核双池），
    /// 为至多 2 个簇分别生成 `cluster_max + 16` 与 `cluster_min - 16` 目标端口，
    /// 使双端 32 个连续分配的临时 socket 有确定性碰撞点。
    pub fn both_sym_target_ports(&self, peer: NodeId) -> Vec<SocketAddr> {
        const CLUSTER_GAP: u16 = 64;
        const OFFSET: u16 = 16;

        let Some(entry) = self.peers.get(&peer) else {
            return Vec::new();
        };
        let mut by_ip: Vec<(IpAddr, Vec<u16>)> = Vec::new();
        for c in entry
            .remote
            .iter()
            .filter(|c| c.kind == CandidateKind::ServerReflexive)
        {
            let addr = SocketAddr::from(c.addr);
            if !addr.is_ipv4() {
                continue;
            }
            if let Some((_, ports)) = by_ip.iter_mut().find(|(ip, _)| *ip == addr.ip()) {
                ports.push(addr.port());
            } else if by_ip.is_empty() {
                by_ip.push((addr.ip(), vec![addr.port()]));
            }
        }
        let mut out = Vec::new();
        for (ip, mut ports) in by_ip {
            ports.sort_unstable();
            ports.dedup();
            let mut clusters: Vec<(u16, u16)> = Vec::new();
            for p in ports {
                if let Some(last) = clusters.last_mut() {
                    if p.saturating_sub(last.1) <= CLUSTER_GAP {
                        last.1 = p;
                        continue;
                    }
                }
                clusters.push((p, p));
            }
            for (cmin, cmax) in clusters.into_iter().take(2) {
                if let Some(up) = cmax.checked_add(OFFSET) {
                    let a = SocketAddr::new(ip, up);
                    if !out.contains(&a) {
                        out.push(a);
                    }
                }
                if let Some(down) = cmin.checked_sub(OFFSET).filter(|p| *p >= 1024) {
                    let a = SocketAddr::new(ip, down);
                    if !out.contains(&a) {
                        out.push(a);
                    }
                }
            }
        }
        out
    }

    /// 是否允许对该对端发起新一轮打洞（滞回冷却 + Phase 2 指数长冷却）。
    pub fn punch_allowed(&self, peer: NodeId) -> bool {
        self.peers
            .get(&peer)
            .map(|e| self.now_ms >= e.long_cooldown_until_ms && e.sm.punch_allowed(self.now_ms))
            .unwrap_or(true)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::{CandidateAddr, PRIORITY_HOST, PRIORITY_REFLEXIVE};

    fn nid(value: u8) -> NodeId {
        NodeId([value; 8])
    }

    fn v4(ip: [u8; 4], port: u16) -> CandidateAddr {
        CandidateAddr::V4 { ip, port }
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn stun_reflexive_candidate_injection_is_deduped_and_ordered() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        let mapped = v4([203, 0, 113, 5], 45678);
        assert!(c.add_reflexive(mapped), "首次注入应成功");
        assert!(!c.add_reflexive(mapped), "重复注入必须被忽略");
        assert_eq!(c.reflexive_candidates(), vec![mapped]);

        let candidates = c.local_candidates();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].priority, PRIORITY_HOST, "Host 优先");
        assert_eq!(candidates[1].priority, PRIORITY_REFLEXIVE, "反射次之");
        assert!(candidates.iter().any(|c| c.addr == mapped));

        // 反射候选必须进入经中继交换的候选列表（对端可见）。
        let msg = c.start_punch(nid(2));
        match msg {
            PunchMessage::PunchRequest { candidates, .. } => {
                assert!(candidates.iter().any(|candidate| candidate.addr == mapped));
            }
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        }
    }

    #[test]
    fn replace_reflexive_removes_stale_mapping_ports() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        let stale = v4([203, 0, 113, 5], 2910);
        let fresh = v4([203, 0, 113, 5], 2535);
        assert!(c.add_reflexive(stale));
        assert!(c.replace_reflexive(vec![fresh]), "新映射必须替换旧映射");
        assert_eq!(c.reflexive_candidates(), vec![fresh]);
        assert!(!c.replace_reflexive(vec![fresh]), "相同集合不应触发变更");
        let candidates = c.local_candidates();
        assert!(candidates.iter().any(|x| x.addr == fresh));
        assert!(candidates.iter().all(|x| x.addr != stale));
    }

    #[test]
    fn stun_reflexive_injection_does_not_touch_stun_lite_nonce_state() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        // 公共 STUN 注入不消耗 nonce，也不影响 STUN-lite 应答的门控语义。
        let mapped = v4([203, 0, 113, 5], 45678);
        assert!(c.add_reflexive(mapped));

        let query = c.new_stun_query();
        let nonce = match query {
            PunchMessage::StunQuery { nonce } => nonce,
            _ => panic!("期望 StunQuery"),
        };
        // 未经请求的 nonce 仍被拒绝。
        assert!(!c.on_stun_response(&PunchCoordinator::stun_response(
            nonce.wrapping_add(1),
            v4([203, 0, 113, 6], 45679),
        )));
        assert!(c.on_stun_response(&PunchCoordinator::stun_response(nonce, mapped)));
    }

    // ---- P1.5：直连验证的凭据必须是对端亲口宣告的**非中继**地址 ----

    fn punch_with_candidates() -> (PunchCoordinator, NodeId, u64) {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        let peer = nid(2);
        let nonce = match c.start_punch(peer) {
            PunchMessage::PunchRequest { nonce, .. } => nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        let candidates = vec![
            Candidate::new(v4([203, 0, 113, 9], 51850), CandidateKind::ServerReflexive),
            Candidate::new(v4([47, 104, 173, 139], 51820), CandidateKind::Relayed),
        ];
        assert!(c.on_punch_reply(
            peer,
            &PunchMessage::PunchReply {
                from: peer,
                candidates,
                nonce,
            }
        ));
        (c, peer, nonce)
    }

    #[test]
    fn ack_relayed_through_relay_is_not_direct_evidence() {
        let (mut c, peer, nonce) = punch_with_candidates();
        // 真机复现：中继把 PunchAck 原样转回来 ⇒ 源地址是**中继**，不是对端。
        let relay: SocketAddr = SocketAddr::from(([47, 104, 173, 139], 51820));
        assert!(!c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            relay
        ));
        assert_eq!(c.direct_addr(peer), None, "中继地址绝不能被记为直连地址");
    }

    #[test]
    fn ack_from_peer_advertised_address_validates_direct() {
        let (mut c, peer, nonce) = punch_with_candidates();
        let direct: SocketAddr = SocketAddr::from(([203, 0, 113, 9], 51850));
        assert!(c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            direct
        ));
        assert_eq!(c.direct_addr(peer), Some(direct));
    }

    #[test]
    fn ack_from_nat_learned_source_validates_direct() {
        let (mut c, peer, nonce) = punch_with_candidates();
        // 二级路由/VM NAT 场景：探测能到达对端，但 Ack 的真实源地址是 NAT 后的
        // 网关地址，不在对端通告的 Host/STUN 候选内。nonce 校验通过后应学习该地址，
        // 否则只能单边升级并很快回落中继。
        let learned: SocketAddr = SocketAddr::from(([192, 168, 1, 1], 40123));
        assert!(c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            learned
        ));
        assert_eq!(c.direct_addr(peer), Some(learned));
        assert!(c.is_direct(peer));
    }

    #[test]
    fn asymmetric_double_nat_path_validates_both_sides_via_learned_gateway_source() {
        // 现场拓扑：Surface 在二级路由 LAN(192.168.31.8)，Win 直连光猫 LAN(192.168.1.5)；
        // Surface 能访问 Win 的 Host，但 Win 侧看到的源地址是二级路由 NAT 后的网关地址。
        let surface_id = nid(1);
        let win_id = nid(2);
        let mut surface = PunchCoordinator::new(surface_id, vec![v4([192, 168, 31, 8], 52018)], 0);
        let mut win = PunchCoordinator::new(win_id, vec![v4([192, 168, 1, 5], 52018)], 0);
        assert!(surface.add_reflexive(v4([27, 154, 155, 21], 17449)));
        assert!(win.add_reflexive(v4([27, 154, 155, 21], 21275)));

        let request = surface.start_punch(win_id);
        let nonce = match &request {
            PunchMessage::PunchRequest { nonce, .. } => *nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        let reply = win
            .on_punch_request(surface_id, &request)
            .expect("Win 应回 PunchReply");
        assert!(surface.on_punch_reply(win_id, &reply));

        // Surface 探测 Win 的 Host 192.168.1.5:52018；Win 看到的源是二级路由网关地址。
        let nat_gateway_source: SocketAddr = SocketAddr::from(([192, 168, 1, 1], 45000));
        let ack_to_surface = win
            .on_probe(
                surface_id,
                &PunchMessage::PunchProbe {
                    from: surface_id,
                    nonce,
                },
                nat_gateway_source,
            )
            .expect("Win 应回 Ack");
        assert!(surface.on_ack(win_id, &ack_to_surface, sa("192.168.1.5:52018")));
        assert!(surface.is_direct(win_id));

        // Surface 对 Win 的探测回发 Ack，经二级路由 conntrack 从 nat_gateway_source 回到 Win。
        let ack_to_win = surface
            .on_probe(
                win_id,
                &PunchMessage::PunchProbe {
                    from: win_id,
                    nonce,
                },
                sa("192.168.1.5:52018"),
            )
            .expect("Surface 应回 Ack");
        assert!(
            win.on_ack(surface_id, &ack_to_win, nat_gateway_source),
            "Win 必须接受来自网关 NAT 源地址的 Ack 并学习该直连地址"
        );
        assert!(win.is_direct(surface_id));
        assert_eq!(win.direct_addr(surface_id), Some(nat_gateway_source));

        // 对端再次发 PunchRequest 时，两端已验证的直连状态不能被打回未验证。
        let next = PunchMessage::PunchRequest {
            from: surface_id,
            candidates: vec![Candidate::new(
                v4([27, 154, 155, 21], 17449),
                CandidateKind::ServerReflexive,
            )],
            punch_at_ms: 0,
            nonce: nonce.wrapping_add(1),
            sync_delay_ms: Some(60),
        };
        assert!(win.on_punch_request(surface_id, &next).is_some());
        assert!(win.is_direct(surface_id), "Win 已验证直连不应被新请求清零");
    }

    #[test]
    fn punch_request_does_not_clear_verified_direct_state() {
        let (mut c, peer, nonce) = punch_with_candidates();
        let direct: SocketAddr = SocketAddr::from(([203, 0, 113, 9], 51850));
        assert!(c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            direct
        ));
        assert!(c.is_direct(peer));

        let new_nonce = nonce.wrapping_add(1);
        let request = PunchMessage::PunchRequest {
            from: peer,
            candidates: vec![Candidate::new(
                v4([203, 0, 113, 9], 51850),
                CandidateKind::ServerReflexive,
            )],
            punch_at_ms: 0,
            nonce: new_nonce,
            sync_delay_ms: Some(60),
        };
        assert!(c.on_punch_request(peer, &request).is_some());
        assert!(
            c.is_direct(peer),
            "已直连对端重新发 PunchRequest 时不得把本端 Direct 状态清零"
        );
        assert_eq!(c.state(peer), ConnState::Direct);
        assert!(
            c.on_probe(
                peer,
                &PunchMessage::PunchProbe {
                    from: peer,
                    nonce: new_nonce,
                },
                direct
            )
            .is_some(),
            "新 nonce 仍需能回 Ack/探测回包，帮助对端校验"
        );
    }

    #[test]
    fn punch_messages_preserve_seeded_lan_host() {
        let local_host = v4([192, 168, 1, 10], 51820);
        let peer = nid(2);
        let peer_host = Candidate::new(v4([192, 168, 31, 8], 52018), CandidateKind::Host);
        let suffix_only_reflexive = vec![Candidate::new(
            v4([203, 0, 113, 9], 50000),
            CandidateKind::ServerReflexive,
        )];

        // 响应方收到精简 PunchRequest：之前描述符里学到的 Host 不能丢。
        let mut responder = PunchCoordinator::new(nid(1), vec![local_host], 0);
        assert!(responder.seed_remote_candidates(peer, std::slice::from_ref(&peer_host)));
        let request = PunchMessage::PunchRequest {
            from: peer,
            candidates: suffix_only_reflexive.clone(),
            punch_at_ms: 0,
            nonce: 7,
            sync_delay_ms: Some(60),
        };
        assert!(responder.on_punch_request(peer, &request).is_some());
        assert!(
            responder
                .probe_targets(peer)
                .contains(&sa("192.168.31.8:52018")),
            "PunchRequest 覆盖候选后仍应保留已学到的 LAN Host"
        );

        // 发起方收到精简 PunchReply：同样不能冲掉已 seed 的 Host。
        let mut initiator = PunchCoordinator::new(nid(1), vec![local_host], 0);
        let nonce = match initiator.start_punch(peer) {
            PunchMessage::PunchRequest { nonce, .. } => nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        assert!(initiator.seed_remote_candidates(peer, &[peer_host]));
        let reply = PunchMessage::PunchReply {
            from: peer,
            candidates: suffix_only_reflexive,
            nonce,
        };
        assert!(initiator.on_punch_reply(peer, &reply));
        assert!(
            initiator
                .probe_targets(peer)
                .contains(&sa("192.168.31.8:52018")),
            "PunchReply 覆盖候选后仍应保留已学到的 LAN Host"
        );
    }

    #[test]
    fn retry_after_failure_can_validate_direct_again() {
        let mut c = PunchCoordinator::with_config(
            nid(1),
            vec![v4([10, 0, 0, 1], 41000)],
            0,
            PunchConfig {
                window_ms: 100,
                probe_interval_ms: 10,
                timeout_ms: 500,
                cooldown_ms: 0,
                ..Default::default()
            },
        );
        // 第一轮失败 → 降到 Relay。
        let _ = c.start_punch(nid(2));
        c.advance(600);
        c.on_timeout(nid(2));
        assert_eq!(c.state(nid(2)), ConnState::Relay);

        // 第二轮必须能重新进入连接态，否则 Ack 永远无效（真机 `升级完成=0` 的根因）。
        c.advance(1_000);
        let nonce = match c.start_punch(nid(2)) {
            PunchMessage::PunchRequest { nonce, .. } => nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        assert_eq!(c.state(nid(2)), ConnState::Connecting);
        let candidates = vec![Candidate::new(
            v4([203, 0, 113, 9], 51850),
            CandidateKind::ServerReflexive,
        )];
        assert!(c.on_punch_reply(
            nid(2),
            &PunchMessage::PunchReply {
                from: nid(2),
                candidates,
                nonce,
            }
        ));
        let direct: SocketAddr = SocketAddr::from(([203, 0, 113, 9], 51850));
        assert!(c.on_ack(
            nid(2),
            &PunchMessage::PunchAck {
                from: nid(2),
                nonce,
                observed: None,
            },
            direct
        ));
        assert_eq!(
            c.state(nid(2)),
            ConnState::Direct,
            "重试成功后必须能升级直连"
        );
        // 同一轮重复 Ack 不得再次触发升级（否则每个后续 Ack 都 replace_link，真机一轮 28 次）。
        assert!(
            !c.on_ack(
                nid(2),
                &PunchMessage::PunchAck {
                    from: nid(2),
                    nonce,
                    observed: None,
                },
                direct
            ),
            "重复 Ack 必须返回 false（升级只由轮次边沿触发）"
        );
    }

    #[test]
    fn ack_from_unadvertised_address_is_rejected() {
        let (mut c, peer, nonce) = punch_with_candidates();
        let stranger: SocketAddr = SocketAddr::from(([192, 0, 2, 77], 1234));
        assert!(!c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            stranger
        ));
    }

    #[test]
    fn ack_from_same_public_ip_different_port_is_accepted_for_symmetric_nat() {
        let (mut c, peer, nonce) = punch_with_candidates();
        // 对称 NAT 侧为「本端目的」分配的外部端口通常不同于 STUN 候选端口；
        // 只要 IP 是对端宣告过的公网 IP、nonce 匹配，就必须接受，否则只能单边升级。
        let observed: SocketAddr = SocketAddr::from(([203, 0, 113, 9], 61000));
        assert!(c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            observed
        ));
        assert_eq!(c.direct_addr(peer), Some(observed));
    }

    #[test]
    fn port_spray_advertises_forward_ports_with_base_last() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        c.set_port_scan(3);
        let mapped = v4([203, 0, 113, 9], 51850);
        assert!(c.add_reflexive(mapped));

        let reflex: Vec<u16> = c
            .local_candidates()
            .into_iter()
            .filter(|candidate| candidate.kind == CandidateKind::ServerReflexive)
            .map(|candidate| SocketAddr::from(candidate.addr).port())
            .collect();
        // 这里没有 STUN-lite，只有一次公共 STUN 映射：它就是基准，
        // 第一对可用映射是 base+1，不能把默认的 seed/relay 基数再叠上去。
        assert_eq!(reflex, vec![51851, 51852, 51853, 51850, 51854]);
    }

    #[test]
    fn ack_observed_mapping_recalibrates_skip_per_peer() {
        let mut a = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        a.set_port_scan(3);
        a.set_port_spray_skip(2);
        assert!(a.add_reflexive(v4([203, 0, 113, 9], 51850)));

        let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 42000)], 0);
        // B 的反射候选与 A 同公网 IP，Ack 才能通过对端地址校验。
        assert!(b.add_reflexive(v4([203, 0, 113, 9], 60000)));

        let peer = nid(2);
        let req = a.start_punch(peer);
        let nonce = match &req {
            PunchMessage::PunchRequest { nonce, .. } => *nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        let reply = b.on_punch_request(nid(1), &req).unwrap();
        assert!(a.on_punch_reply(peer, &reply));

        let probe = a.build_probe(nonce);
        // 对端实际看到的 A 外部端口是 51860（比初始喷洒窗口更远）。
        let ack = b.on_probe(nid(1), &probe, sa("203.0.113.9:51860")).unwrap();
        assert!(a.on_ack(peer, &ack, sa("203.0.113.9:60000")));

        // 校准后下一次给该 peer 的候选从 51860 起，而不是固定 base+3。
        assert_eq!(a.effective_port_spray_skip(peer), 10);
        let reflex: Vec<u16> = a
            .local_candidates_for(peer)
            .into_iter()
            .filter(|candidate| candidate.kind == CandidateKind::ServerReflexive)
            .map(|candidate| SocketAddr::from(candidate.addr).port())
            .collect();
        assert_eq!(reflex, vec![51860, 51861, 51862, 51850, 51863]);
    }

    #[test]
    fn multiple_stun_mapping_increments_scale_fallback_skip() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        c.set_port_scan(2);
        c.set_port_spray_skip(2);
        // 同一公网 IP、三个 STUN 服务器看到 50000/50002/50004：步长 2。
        assert!(c.add_reflexive(v4([203, 0, 113, 9], 50000)));
        assert!(c.add_reflexive(v4([203, 0, 113, 9], 50002)));
        assert!(c.add_reflexive(v4([203, 0, 113, 9], 50004)));

        // 只有公共 STUN：3 个映射 * 步长 2 = 6（基准是 50000，不是 seed/relay）。
        assert_eq!(c.effective_port_spray_skip(nid(2)), 6);
        let first = c
            .local_candidates()
            .into_iter()
            .find(|candidate| candidate.kind == CandidateKind::ServerReflexive)
            .map(|candidate| SocketAddr::from(candidate.addr).port())
            .unwrap();
        assert_eq!(first, 50006);
    }

    #[test]
    fn stun_lite_plus_public_stun_skips_all_pre_mappings() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        c.set_port_scan(2);
        c.set_port_spray_skip(2);
        // STUN-lite 基准（seed 映射）+ 两个公共 STUN 映射。
        let query = c.new_stun_query();
        let nonce = match query {
            PunchMessage::StunQuery { nonce } => nonce,
            other => panic!("期望 StunQuery，实际 {other:?}"),
        };
        assert!(c.on_stun_response(&PunchCoordinator::stun_response(
            nonce,
            v4([203, 0, 113, 9], 41000),
        )));
        assert!(c.add_reflexive(v4([203, 0, 113, 9], 41002)));
        assert!(c.add_reflexive(v4([203, 0, 113, 9], 41003)));

        // seed+relay 2 + 公共 STUN 2 = 4，步长 1。
        assert_eq!(c.effective_port_spray_skip(nid(2)), 4);
        let first = c
            .local_candidates()
            .into_iter()
            .find(|candidate| candidate.kind == CandidateKind::ServerReflexive)
            .map(|candidate| SocketAddr::from(candidate.addr).port())
            .unwrap();
        assert_eq!(first, 41004);
    }

    #[test]
    fn legacy_ack_without_observed_keeps_fallback_skip() {
        let (mut c, peer, nonce) = punch_with_candidates();
        let before = c.effective_port_spray_skip(peer);
        let direct = sa("203.0.113.9:51850");
        assert!(c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            direct
        ));
        assert_eq!(c.effective_port_spray_skip(peer), before);
    }

    #[test]
    fn implausible_observed_mapping_is_ignored() {
        let mut a = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        a.set_port_scan(3);
        a.set_port_spray_skip(2);
        assert!(a.add_reflexive(v4([203, 0, 113, 9], 51850)));

        let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 42000)], 0);
        assert!(b.add_reflexive(v4([203, 0, 113, 9], 60000)));

        let peer = nid(2);
        let req = a.start_punch(peer);
        let nonce = match &req {
            PunchMessage::PunchRequest { nonce, .. } => *nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        let reply = b.on_punch_request(nid(1), &req).unwrap();
        assert!(a.on_punch_reply(peer, &reply));

        let before = a.effective_port_spray_skip(peer);
        let probe = a.build_probe(nonce);
        // 远超端口喷洒上限的观测值必须被丢弃，不能把探测预算推到无效端口区。
        let ack = b.on_probe(nid(1), &probe, sa("203.0.113.9:65000")).unwrap();
        assert!(a.on_ack(peer, &ack, sa("203.0.113.9:60000")));
        assert_eq!(a.effective_port_spray_skip(peer), before);
    }

    #[test]
    fn probe_targets_put_reflexive_spray_before_host() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        c.set_port_scan(2);
        let peer = nid(2);
        let nonce = match c.start_punch(peer) {
            PunchMessage::PunchRequest { nonce, .. } => nonce,
            other => panic!("期望 PunchRequest，实际 {other:?}"),
        };
        let candidates = vec![
            Candidate::new(v4([10, 0, 0, 2], 42000), CandidateKind::Host),
            Candidate::new(v4([203, 0, 113, 9], 51851), CandidateKind::ServerReflexive),
            Candidate::new(v4([203, 0, 113, 9], 51852), CandidateKind::ServerReflexive),
            Candidate::new(v4([203, 0, 113, 9], 51850), CandidateKind::ServerReflexive),
        ];
        assert!(c.on_punch_reply(
            peer,
            &PunchMessage::PunchReply {
                from: peer,
                candidates,
                nonce,
            }
        ));

        let targets = c.probe_targets(peer);
        assert_eq!(
            targets,
            vec![
                sa("203.0.113.9:51851"),
                sa("203.0.113.9:51852"),
                sa("203.0.113.9:51850"),
                sa("10.0.0.2:42000"),
            ],
            "反射喷洒必须整体先于 Host，且保持对端通告顺序"
        );
        // 喷洒窗口内的任一端口回来都应被接受。
        assert!(c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            sa("203.0.113.9:51852")
        ));
        assert!(c.is_direct(peer));
    }

    #[test]
    fn relative_sync_delay_is_immune_to_large_clock_skew() {
        // A 时钟 10s，B 时钟 60s（相差 50 秒）；使用相对同步延迟后双方都只等 120ms。
        let mut a = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 10_000);
        let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 42000)], 60_000);

        let req = a.start_punch_with_delay(nid(2), 120);
        assert_eq!(a.punch_at_ms(nid(2)), Some(10_120));
        assert!(matches!(
            req,
            PunchMessage::PunchRequest {
                sync_delay_ms: Some(120),
                ..
            }
        ));

        let reply = b.on_punch_request(nid(1), &req).expect("reply");
        assert_eq!(
            b.punch_at_ms(nid(1)),
            Some(60_120),
            "响应方必须基于本机时钟偏移 120ms，不受 50s 墙钟偏差影响"
        );
        assert!(a.on_punch_reply(nid(2), &reply));
    }

    #[test]
    fn legacy_punch_request_without_sync_delay_is_bounded_by_window() {
        let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 42000)], 50_000);
        let legacy = PunchMessage::PunchRequest {
            from: nid(1),
            candidates: vec![Candidate::new(
                v4([203, 0, 113, 1], 51820),
                CandidateKind::ServerReflexive,
            )],
            // 模拟旧节点快表 10 分钟：不能让响应方白等 10 分钟。
            punch_at_ms: 650_000,
            nonce: 9,
            sync_delay_ms: None,
        };
        assert!(b.on_punch_request(nid(1), &legacy).is_some());
        assert_eq!(
            b.punch_at_ms(nid(1)),
            Some(50_000 + DEFAULT_PUNCH_WINDOW_MS),
            "旧节点快表必须钳位在 window_ms 内"
        );
    }

    #[test]
    fn same_public_nat_promotes_matching_lan_host_but_different_nat_does_not() {
        let mut a = PunchCoordinator::new(nid(1), vec![v4([192, 168, 1, 10], 51820)], 0);
        assert!(a.add_reflexive(v4([203, 0, 113, 9], 51820)));

        // 同公网出口 + 同 /24 局域网对端 B：应优先打内网 LAN Host（避免 Hairpin 失败）。
        let peer_lan = nid(2);
        assert!(a.seed_remote_candidates(
            peer_lan,
            &[
                Candidate::new(v4([203, 0, 113, 9], 51821), CandidateKind::ServerReflexive),
                Candidate::new(v4([192, 168, 1, 20], 51821), CandidateKind::Host),
            ]
        ));
        let targets_lan = a.probe_targets(peer_lan);
        assert_eq!(targets_lan[0], sa("192.168.1.20:51821"));
        assert_eq!(targets_lan[1], sa("203.0.113.9:51821"));

        // 不同公网出口、只是恰好也用 192.168.1.x 的远端 C：必须仍把反射候选排在 Host 前面。
        let peer_wan = nid(3);
        assert!(a.seed_remote_candidates(
            peer_wan,
            &[
                Candidate::new(v4([198, 51, 100, 8], 51822), CandidateKind::ServerReflexive),
                Candidate::new(v4([192, 168, 1, 30], 51822), CandidateKind::Host),
            ]
        ));
        let targets_wan = a.probe_targets(peer_wan);
        assert_eq!(targets_wan[0], sa("198.51.100.8:51822"));
        assert_eq!(targets_wan[1], sa("192.168.1.30:51822"));
    }

    #[test]
    fn profile_endpoints_and_peer_port_step_work_together() {
        let mut a = PunchCoordinator::new(
            nid(1),
            vec![v4([127, 0, 0, 1], 51820), v4([192, 168, 1, 10], 51820)],
            0,
        );
        a.set_port_scan(8);
        assert!(a.add_static_reflexive(CandidateAddr::V6 {
            ip: [0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 51820,
        }));
        assert!(a.add_reflexive(v4([203, 0, 113, 9], 50000)));
        assert!(a.add_reflexive(v4([203, 0, 113, 9], 50002)));
        assert_eq!(a.observed_port_step(), Some(2));

        let endpoints = a.profile_endpoints(6);
        // 含 1 个非回环 Host + static v6 + 2 个基准反射（不包含 127.0.0.1 也不包含 8 项喷洒）。
        assert_eq!(endpoints.len(), 4);
        assert_eq!(endpoints[0].kind, CandidateKind::Host);
        assert_eq!(
            SocketAddr::from(endpoints[0].addr),
            sa("192.168.1.10:51820")
        );
        assert!(endpoints[1].addr.is_v6());
        assert!(!endpoints
            .iter()
            .any(|c| SocketAddr::from(c.addr).ip().is_loopback()));

        // B 消费 A 的步长与基准反射后，probe_targets 会补入 +2/+4/+6/+8 步长预测端口。
        let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 51820)], 0);
        b.seed_remote_candidates(
            nid(1),
            &[Candidate::new(
                v4([203, 0, 113, 9], 50000),
                CandidateKind::ServerReflexive,
            )],
        );
        b.set_peer_port_step(nid(1), Some(2));
        let targets = b.probe_targets(nid(1));
        assert!(targets.contains(&sa("203.0.113.9:50002")));
        assert!(targets.contains(&sa("203.0.113.9:50004")));
        assert!(targets.contains(&sa("203.0.113.9:50006")));
        assert!(targets.contains(&sa("203.0.113.9:50008")));
    }

    #[test]
    fn profile_endpoints_never_drops_lan_host_when_stun_variants_fill_budget() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([192, 168, 77, 19], 52027)], 0);
        for port in 33140..=33145u16 {
            assert!(c.add_reflexive(v4([222, 76, 198, 43], port)));
        }
        let endpoints = c.profile_endpoints(6);
        assert_eq!(endpoints.len(), 1 + MAX_REFLEXIVE_PORTS_PER_IPV4);
        assert_eq!(
            SocketAddr::from(endpoints[0].addr),
            sa("192.168.77.19:52027"),
            "同网直连必须把 Host 候选带进签名描述符"
        );
    }

    #[test]
    fn refresh_local_hosts_preserves_reflexive_and_relayed() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([192, 168, 1, 10], 51820)], 0);
        assert!(c.add_reflexive(v4([203, 0, 113, 9], 51820)));
        c.add_relayed(v4([47, 104, 173, 139], 51820));

        c.refresh_local_hosts(vec![v4([10, 10, 0, 5], 51820)]);
        let all = c.local_candidates();
        assert!(all
            .iter()
            .any(|cand| cand.addr == v4([10, 10, 0, 5], 51820)));
        assert!(!all
            .iter()
            .any(|cand| cand.addr == v4([192, 168, 1, 10], 51820)));
        assert!(all
            .iter()
            .any(|cand| cand.addr == v4([203, 0, 113, 9], 51820)));
        assert!(all
            .iter()
            .any(|cand| cand.addr == v4([47, 104, 173, 139], 51820)));
    }

    #[test]
    fn step_one_expands_directional_easy_sym_window() {
        let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 51820)], 0);
        b.seed_remote_candidates(
            nid(1),
            &[
                Candidate::new(v4([203, 0, 113, 9], 50000), CandidateKind::ServerReflexive),
                Candidate::new(v4([203, 0, 113, 9], 50002), CandidateKind::ServerReflexive),
            ],
        );
        // step == 1 是最常见的 EasyInc 对称 NAT 步长，必须展开前向 +1..=+32 与后向 -1..=-8。
        b.set_peer_port_step(nid(1), Some(1));
        let targets = b.probe_targets(nid(1));
        assert!(targets.contains(&sa("203.0.113.9:50003")));
        assert!(targets.contains(&sa("203.0.113.9:50034")));
        assert!(targets.contains(&sa("203.0.113.9:49999")));
        assert!(targets.contains(&sa("203.0.113.9:49968")));
    }

    #[test]
    fn hard_sym_targets_dedups_by_ipv4_and_skips_ipv6() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
        let peer = nid(2);
        c.seed_remote_candidates(
            peer,
            &[
                Candidate::new(
                    CandidateAddr::V6 {
                        ip: [0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                        port: 51820,
                    },
                    CandidateKind::ServerReflexive,
                ),
                Candidate::new(v4([203, 0, 113, 9], 50000), CandidateKind::ServerReflexive),
                Candidate::new(v4([203, 0, 113, 9], 50001), CandidateKind::ServerReflexive),
                Candidate::new(v4([203, 0, 113, 9], 50002), CandidateKind::ServerReflexive),
            ],
        );
        let batch = c.hard_sym_targets(peer, 16);
        assert_eq!(
            batch.len(),
            16,
            "同 IPv4 多基准端口必须去重，不得放大批大小"
        );
        assert!(
            batch.iter().all(|a| a.is_ipv4()),
            "IPv6 不参与硬对称端口扫描"
        );
        assert!(
            batch
                .iter()
                .all(|a| (50002 - 1024..50002 + 1024).contains(&a.port())),
            "硬对称扫描应以最大基准端口为中心覆盖 ±1024"
        );
    }

    #[test]
    fn latest_reflexive_v4_port_returns_max_observed_ipv4_port() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 51820)], 0);
        assert_eq!(c.latest_reflexive_v4_port(), None);
        c.add_reflexive(v4([203, 0, 113, 9], 60001));
        c.add_reflexive(v4([203, 0, 113, 9], 60004));
        c.add_static_reflexive(CandidateAddr::V6 {
            ip: [0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            port: 65000,
        });
        assert_eq!(c.latest_reflexive_v4_port(), Some(60004));
    }

    #[test]
    fn birthday_sym_targets_interleaves_local_block_and_full_range() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 51820)], 0);
        let peer = nid(2);
        c.seed_remote_candidates(
            peer,
            &[
                Candidate::new(v4([203, 0, 113, 9], 15000), CandidateKind::ServerReflexive),
                Candidate::new(v4([203, 0, 113, 9], 15002), CandidateKind::ServerReflexive),
            ],
        );
        let b1 = c.birthday_sym_targets(peer, 100);
        let b2 = c.birthday_sym_targets(peer, 100);
        assert_eq!(b1.len(), 100);
        assert_eq!(b2.len(), 100);
        // 必须同时包含本地 ±2048 块内端口与块外全区间端口。
        let in_local = b1
            .iter()
            .filter(|a| (15002 - 2048..15002 + 2048).contains(&a.port()))
            .count();
        let outside_local = b1.len() - in_local;
        assert!(
            in_local >= 45,
            "应有至少约一半落在本地 CGNAT 块内: {in_local}"
        );
        assert!(
            outside_local >= 35,
            "应覆盖全端口空间块外区间: {outside_local}"
        );
    }

    #[test]
    fn both_sym_target_ports_covers_dual_pool_cgnat_clusters() {
        let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 51820)], 0);
        let peer = nid(2);
        c.seed_remote_candidates(
            peer,
            &[
                Candidate::new(v4([27, 148, 46, 73], 11866), CandidateKind::ServerReflexive),
                Candidate::new(v4([27, 148, 46, 73], 11869), CandidateKind::ServerReflexive),
                Candidate::new(v4([27, 148, 46, 73], 12025), CandidateKind::ServerReflexive),
                Candidate::new(v4([27, 148, 46, 73], 12026), CandidateKind::ServerReflexive),
            ],
        );
        let targets = c.both_sym_target_ports(peer);
        assert!(targets.contains(&sa("27.148.46.73:11885")));
        assert!(targets.contains(&sa("27.148.46.73:11850")));
        assert!(targets.contains(&sa("27.148.46.73:12042")));
        assert!(targets.contains(&sa("27.148.46.73:12009")));
        assert_eq!(targets.len(), 4);
    }

    #[test]
    fn has_punch_reply_tracks_matching_nonce_across_rounds() {
        let mut a = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 51820)], 0);
        let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 51821)], 0);
        let req1 = a.start_punch(nid(2));
        let nonce1 = match &req1 {
            PunchMessage::PunchRequest { nonce, .. } => *nonce,
            _ => panic!("expected PunchRequest"),
        };
        assert!(!a.has_punch_reply(nid(2), nonce1));
        let reply1 = b.on_punch_request(nid(1), &req1).unwrap();
        assert!(a.on_punch_reply(nid(2), &reply1));
        assert!(a.has_punch_reply(nid(2), nonce1));

        // 新一轮 PunchRequest 必须清除旧轮的 reply_received，避免未等对端确认就提前开池。
        let req2 = a.start_punch(nid(2));
        let nonce2 = match &req2 {
            PunchMessage::PunchRequest { nonce, .. } => *nonce,
            _ => panic!("expected PunchRequest"),
        };
        assert!(!a.has_punch_reply(nid(2), nonce1));
        assert!(!a.has_punch_reply(nid(2), nonce2));
    }

    #[test]
    fn timed_out_peers_ignores_discovering_and_only_fires_once_on_connecting() {
        let mut c = PunchCoordinator::with_config(
            nid(1),
            vec![v4([10, 0, 0, 1], 41000)],
            0,
            PunchConfig {
                window_ms: 100,
                probe_interval_ms: 10,
                timeout_ms: 500,
                cooldown_ms: 0,
                ..Default::default()
            },
        );
        // 场景 1：仅通过 Gossip 预填充候选（PeerPunch 停留在 Discovering，未发起打洞）
        // 超过 timeout 后不得被 timed_out_peers() 命中并每 200ms 刷屏「打洞超时」。
        assert!(c.seed_remote_candidates(
            nid(2),
            &[Candidate::new(
                v4([203, 0, 113, 9], 51850),
                CandidateKind::ServerReflexive,
            )],
        ));
        assert_eq!(c.state(nid(2)), ConnState::Discovering);
        c.advance(1_000);
        assert!(
            c.timed_out_peers().is_empty(),
            "Discovering 状态不得触发打洞超时刷屏"
        );
        assert!(
            !c.on_timeout(nid(2)),
            "Discovering 上调用 on_timeout 无状态迁移，必须返回 false"
        );

        // 场景 2：真正发起打洞进入 Connecting 后超时，应恰好触发一次超时迁移到 Relay。
        let _ = c.start_punch(nid(2));
        assert_eq!(c.state(nid(2)), ConnState::Connecting);
        c.advance(600);
        assert_eq!(c.timed_out_peers(), vec![nid(2)]);
        assert!(
            c.on_timeout(nid(2)),
            "首次超时从 Connecting 迁入 Relay 应返回 true"
        );
        assert_eq!(c.state(nid(2)), ConnState::Relay);
        assert!(c.timed_out_peers().is_empty());
        assert!(!c.on_timeout(nid(2)), "已在 Relay 态重复调用必须返回 false");

        // 场景 3：网络变化调用 reset_non_direct_cooldowns 将 Relay 重置回 Discovering，
        // 即使 started_ms 已远超 timeout，也不得在下次 start_punch 前反复刷屏超时。
        c.reset_non_direct_cooldowns();
        assert_eq!(c.state(nid(2)), ConnState::Discovering);
        assert!(
            c.timed_out_peers().is_empty(),
            "冷却重置回 Discovering 后不得触发打洞超时刷屏"
        );
        assert!(!c.on_timeout(nid(2)));
    }

    #[test]
    fn stale_direct_state_is_cleared_when_router_reports_no_direct_link() {
        let (mut c, peer, nonce) = punch_with_candidates();
        let direct: SocketAddr = SocketAddr::from(([203, 0, 113, 9], 51850));
        assert!(c.on_ack(
            peer,
            &PunchMessage::PunchAck {
                from: peer,
                nonce,
                observed: None,
            },
            direct
        ));
        assert!(c.is_direct(peer));

        c.note_link_not_direct(peer);
        assert!(
            !c.is_direct(peer),
            "路由器已确认非直连后不得继续保留 Direct"
        );
        assert!(c.punch_allowed(peer), "降级后应允许下一轮重新打洞");
        assert!(c.direct_addr(peer).is_none());
        // 能再次发起新一轮打洞，而不是永久跳过。
        let _ = c.start_punch(peer);
        assert_eq!(c.state(peer), ConnState::Connecting);
    }

    #[test]
    fn reset_for_network_change_discards_old_peers() {
        let (mut c, peer, _) = punch_with_candidates();
        assert!(c.peers.contains_key(&peer));
        c.reset_for_network_change();
        assert!(!c.peers.contains_key(&peer));
        assert_eq!(c.state(peer), ConnState::Disconnected);
    }

    #[test]
    fn network_change_debounces_and_marks_old_candidates_stale() {
        let mut c = PunchCoordinator::new(nid(1), vec![], 1_000);
        assert_eq!(c.network_generation(), 0);
        let meta = CandidateMeta::new(0, CandidateSource::Stun, 1_000);
        assert!(!c.is_candidate_stale(&meta, 1_500));

        assert!(c.on_network_change(1_000));
        assert_eq!(c.network_generation(), 1);
        assert!(
            c.is_candidate_stale(&meta, 1_500),
            "代次递增后旧候选应为 stale"
        );

        // 300ms 防抖窗口内重复变化被合并
        assert!(!c.on_network_change(1_200));
        assert_eq!(c.network_generation(), 1);
        assert!(c.on_network_change(1_301));
        assert_eq!(c.network_generation(), 2);
    }

    #[test]
    fn two_level_punch_budget_enforces_fairness_and_power_save() {
        let peer_a = nid(0xaa);
        let peer_b = nid(0xbb);
        let mut budget = PunchBudget::new(300.0, 100.0, 0);
        // 单对端打满子桶后不得继续消耗全局桶，另一对端仍能正常发包。
        assert!(budget.try_acquire(peer_a, 100, 0));
        assert!(
            !budget.try_acquire(peer_a, 1, 0),
            "单对端超子预算必须被限流"
        );
        assert!(
            budget.try_acquire(peer_b, 100, 0),
            "peer_a 打满子预算不得饿死 peer_b"
        );
        // 省电档速率低于桌面档
        let mut ps = PunchBudget::power_save(0);
        assert!(ps.remaining_for(peer_a, 0) < budget.remaining_for(peer_b, 0) + 100);
        assert!(ps.try_acquire(peer_a, 40, 0));
        assert!(!ps.try_acquire(peer_a, 1, 0));
    }

    #[test]
    fn stage_classification_prioritizes_fast_path_and_long_cooldown_resets() {
        let mut c = PunchCoordinator::new(nid(1), vec![], 1_000);
        let fast = nid(2);
        let sym = nid(3);

        // 带 IPv6 / Host 候选的对端即使 NAT 标为对称也优先走 Stage 0 快路径
        c.seed_remote_candidates(
            fast,
            &[Candidate {
                addr: CandidateAddr::from(sa("[2001:db8::2]:51820")),
                kind: CandidateKind::Host,
                priority: PRIORITY_HOST,
            }],
        );
        assert_eq!(
            c.classify_stage(fast, true, true),
            PunchStage::Stage0FastPath
        );
        c.seed_remote_candidates(
            sym,
            &[Candidate {
                addr: CandidateAddr::from(sa("198.51.100.5:51820")),
                kind: CandidateKind::ServerReflexive,
                priority: PRIORITY_REFLEXIVE,
            }],
        );
        assert_eq!(
            c.classify_stage(sym, true, true),
            PunchStage::Stage2Symmetric
        );

        // 连续 2 轮零回包进入 60s 长冷却
        c.record_round_result(sym, false, false, 1_000);
        assert!(c.punch_allowed(sym));
        c.record_round_result(sym, false, false, 2_000);
        assert!(!c.punch_allowed(sym), "连续 2 轮零回包应进入长冷却");

        // 新端点注入立即解除长冷却
        c.seed_remote_candidates(
            sym,
            &[Candidate {
                addr: CandidateAddr::from(sa("198.51.100.6:51820")),
                kind: CandidateKind::ServerReflexive,
                priority: PRIORITY_REFLEXIVE,
            }],
        );
        assert!(c.punch_allowed(sym), "新候选出现应立即解除长冷却");
    }

    #[test]
    fn failed_rounds_enter_exponential_long_cooldown_even_after_relay_reply() {
        let mut c = PunchCoordinator::new(nid(1), vec![], 1_000);
        let peer = nid(2);
        let _ = c.start_punch(peer);

        // 第 1 轮失败：尚未到阈值
        c.record_round_result(peer, false, false, 1_000);
        assert_eq!(c.consecutive_failed_rounds(peer), 1);
        assert!(c.birthday_scan_allowed(peer));
        assert!(c.punch_allowed(peer));

        // 连续失败 2→6 轮：冷却指数退避 60s → 120s → 240s → 480s → 600s 封顶，且关闭生日扫描
        let expected_waits = [60_000u64, 120_000, 240_000, 480_000, 600_000];
        let mut now = 10_000u64;
        for wait in expected_waits {
            c.record_round_result(peer, false, false, now);
            assert!(!c.birthday_scan_allowed(peer));
            c.sync_now(now + wait - 1);
            assert!(
                !c.punch_allowed(peer),
                "wait={wait}ms 前 1ms 仍应处于长冷却"
            );
            c.sync_now(now + wait);
            assert!(c.punch_allowed(peer), "wait={wait}ms 到达后应允许重试");
            now += wait;
        }

        // 第 7 轮（有直连 Ack 但仍未升级）同样保持长冷却封顶
        c.record_round_result(peer, true, false, now);
        c.sync_now(now + 480_000 - 1);
        assert!(!c.punch_allowed(peer));

        // 网络变化后重置失败计数与生日扫描门控
        assert!(c.on_network_change(now + 600_000));
        assert_eq!(c.consecutive_failed_rounds(peer), 0);
        assert!(c.birthday_scan_allowed(peer));
        assert!(c.punch_allowed(peer));
    }

    #[test]
    fn same_ipv4_port_rotation_does_not_clear_long_cooldown() {
        let mut c = PunchCoordinator::new(nid(1), vec![], 1_000);
        let peer = nid(2);
        c.seed_remote_candidates(
            peer,
            &[Candidate::new(
                v4([198, 51, 100, 5], 40000),
                CandidateKind::ServerReflexive,
            )],
        );
        c.record_round_result(peer, false, false, 1_000);
        c.record_round_result(peer, false, false, 2_000);
        assert!(!c.punch_allowed(peer));

        // 同 IPv4 不断轮换端口：不得打断长冷却，且每 IPv4 存储端口数受限 ≤ 4
        for p in 40001..=40010u16 {
            c.seed_remote_candidates(
                peer,
                &[Candidate::new(
                    v4([198, 51, 100, 5], p),
                    CandidateKind::ServerReflexive,
                )],
            );
            assert!(
                !c.punch_allowed(peer),
                "同 IPv4 端口轮换 {p} 不得解除长冷却"
            );
        }
        let stored_v4 = c.peers[&peer]
            .remote
            .iter()
            .filter(|cand| {
                cand.kind == CandidateKind::ServerReflexive
                    && SocketAddr::from(cand.addr).ip() == IpAddr::from([198, 51, 100, 5])
            })
            .count();
        assert_eq!(stored_v4, MAX_REFLEXIVE_PORTS_PER_IPV4);

        // 真正的新公网 IP 或 IPv6/Host 到达时立即解除冷却
        c.seed_remote_candidates(
            peer,
            &[Candidate::new(
                CandidateAddr::from(sa("[2001:db8::9]:52018")),
                CandidateKind::ServerReflexive,
            )],
        );
        assert!(c.punch_allowed(peer), "新 IPv6 候选应立即解除长冷却");
    }

    #[test]
    fn add_reflexive_bounds_same_ipv4_ports_and_tracks_known_ip() {
        let mut c = PunchCoordinator::new(nid(1), vec![], 0);
        assert!(!c.has_reflexive_ip(IpAddr::from([203, 0, 113, 8])));
        for p in 50000..50008u16 {
            assert!(c.add_reflexive(v4([203, 0, 113, 8], p)));
        }
        assert!(c.has_reflexive_ip(IpAddr::from([203, 0, 113, 8])));
        assert_eq!(c.reflexive_candidates().len(), MAX_REFLEXIVE_PORTS_PER_IPV4);
        assert_eq!(
            c.reflexive_candidates().first().copied(),
            Some(v4([203, 0, 113, 8], 50004))
        );
    }

    #[test]
    fn punch_budget_try_acquire_up_to_caps_global_and_peer() {
        let a = nid(1);
        let b = nid(2);
        let mut budget = PunchBudget::new(30.0, 20.0, 0);
        assert_eq!(budget.try_acquire_up_to(a, 50, 0), 20);
        assert_eq!(budget.try_acquire_up_to(a, 5, 0), 0);
        assert_eq!(budget.try_acquire_up_to(b, 50, 0), 10);
        assert_eq!(budget.try_acquire_up_to(b, 1, 0), 0);
        // 100ms 补充：global +3，peer +2
        assert_eq!(budget.try_acquire_up_to(a, 10, 100), 2);
        assert_eq!(budget.try_acquire_up_to(b, 10, 100), 1);
    }
}
