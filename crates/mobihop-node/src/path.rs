//! M6 完整 Path Manager、网络变化监听与 Exit Node 策略。
//!
//! 综合计划 §7 M6 要求：评分 + 滞回防抖 + 先探测后切换 + 回滚 + 切换原因日志、
//! 多中继故障切换、网络变化监听触发重探测、Exit Node。
//!
//! 设计纪律：
//! - **先探测后切换**：只有 `mark_validated` 后的候选才参与选路，探测失败绝不切换；
//! - **滞回防抖**：新路径需优于当前路径超过 `hysteresis_ms` 且过了 `switch_cooldown_ms`；
//! - **回滚**：当前路径失效时优先回滚到上一个已验证路径，其次选最优，中继路径永远兜底；
//! - **切换原因日志**：每次切换记录时间/from/to/原因（M6 Path Manager 观测核心）；
//! - **时间模型化**：全部用注入的 `now_ms`（`advance` 推进），**不读墙钟**，保证
//!   「杀中继切换 < 5s」「网络变化恢复 < 10s」等时延断言可确定性复现。
//!
//! **边界**：本模块是纯逻辑选路层与事件注入式网络监听；
//! 真实 Linux netlink / Windows `NotifyAddrChange` 监听、以及把选路结果热替换进
//! [`mobihop_routing::Router`] 链路尚未接入节点运行时。它验证的是选路状态机
//! 与切换时延上界。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use ipnet::IpNet;
use mobihop_proto::NodeId;
use mobihop_routing::LOSS_WEIGHT;

/// 每条路径的中继惩罚基准（毫秒），直接复用 M2 Dijkstra 边权的同一定义，避免两处常量漂移。
pub const DEFAULT_RELAY_PENALTY_MS: u32 = mobihop_routing::RELAY_PENALTY_MS as u32;

// ---------------------------------------------------------------------------
// 1. 路径与候选
// ---------------------------------------------------------------------------

/// 一条到目的节点的候选路径：直连，或经某中继节点。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathId {
    /// 直连到目的节点。
    Direct(NodeId),
    /// 经指定中继节点转发。
    Relay(NodeId),
}

impl PathId {
    pub fn is_direct(self) -> bool {
        matches!(self, Self::Direct(_))
    }

    pub fn relay_node(self) -> Option<NodeId> {
        match self {
            Self::Relay(id) => Some(id),
            Self::Direct(_) => None,
        }
    }

    pub fn relay_penalty_ms(self) -> u32 {
        match self {
            Self::Direct(_) => 0,
            Self::Relay(_) => DEFAULT_RELAY_PENALTY_MS,
        }
    }
}

/// 路径承载层级（Phase 3 四级级联：`DirectV6`/`DirectV4` → `PeerRelay` → `DedicatedRelay` → `WsEdge`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathTier {
    DirectV6 = 0,
    DirectV4 = 1,
    PeerRelay = 2,
    DedicatedRelay = 3,
    WsEdge = 4,
}

impl PathTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectV6 => "direct_v6",
            Self::DirectV4 => "direct_v4",
            Self::PeerRelay => "peer_relay",
            Self::DedicatedRelay => "dedicated_relay",
            Self::WsEdge => "ws_edge",
        }
    }
}

/// 多目标选路偏好（Phase 3）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PathPreference {
    #[default]
    Balanced,
    LowLatency,
    HighThroughput,
}

impl PathPreference {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("low_latency" | "low-latency" | "latency") => Self::LowLatency,
            Some("high_throughput" | "high-throughput" | "throughput") => Self::HighThroughput,
            _ => Self::Balanced,
        }
    }
}

/// 统一链路质量快照（Phase 3：直接对接路由层 `LinkQosSnapshot`）。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PathQos {
    pub rtt_min_ms: u32,
    pub rtt_ewma_ms: f64,
    pub rtt_p95_ms: u32,
    pub jitter_ms: f64,
    pub loss_rate: f64,
    pub goodput_bps: u64,
    pub samples: u32,
    pub age_ms: u64,
}

/// 候选路径的测量与状态。
#[derive(Clone, Debug, PartialEq)]
pub struct PathCandidate {
    pub path: PathId,
    pub rtt_ms: u32,
    pub loss_rate: f64,
    /// Phase 3：统一 QoS 快照（`None` 时退回传统 `rtt_ms + loss_rate × 500 + relay_penalty` 口径）。
    pub qos: Option<PathQos>,
    /// Phase 3：四级级联层级。
    pub tier: PathTier,
    /// Phase 3：中继容量/限速拒绝率产生的额外惩罚（ms）。
    pub relay_load_penalty_ms: f64,
    /// Phase 3：连续满足更优条件的确认样本数（防抖）。
    pub confirm_count: u32,
    /// 是否已被探测验证（先探测后切换的凭据）。
    pub validated: bool,
    /// 是否失效（链路丢失 / 中继宕机）。
    pub failed: bool,
    pub last_probe_ms: u64,
}

impl PathCandidate {
    pub fn new(path: PathId, now_ms: u64) -> Self {
        let tier = match path {
            PathId::Direct(_) => PathTier::DirectV4,
            PathId::Relay(_) => PathTier::DedicatedRelay,
        };
        Self {
            path,
            rtt_ms: 0,
            loss_rate: 0.0,
            qos: None,
            tier,
            relay_load_penalty_ms: 0.0,
            confirm_count: 0,
            validated: false,
            failed: false,
            last_probe_ms: now_ms,
        }
    }

    /// 路径代价（越小越好）：均衡模式与传统公式保持兼容。
    pub fn score(&self) -> f64 {
        self.score_with_preference(PathPreference::Balanced)
    }

    /// 按策略权重计算多目标代价（越小越好）。
    pub fn score_with_preference(&self, pref: PathPreference) -> f64 {
        let loss = self.qos.map(|q| q.loss_rate).unwrap_or(self.loss_rate);
        let base_latency = match self.qos {
            Some(q) if q.samples > 0 => {
                let delta = (q.rtt_ewma_ms - q.rtt_min_ms as f64).max(0.0);
                let p95_tail = (q.rtt_p95_ms as f64 - q.rtt_ewma_ms).max(0.0);
                match pref {
                    PathPreference::Balanced => {
                        q.rtt_min_ms as f64 + 1.5 * delta + 2.0 * q.jitter_ms + 0.25 * p95_tail
                    }
                    PathPreference::LowLatency => {
                        q.rtt_min_ms as f64 + 2.0 * delta + 3.0 * q.jitter_ms + 0.5 * p95_tail
                    }
                    PathPreference::HighThroughput => q.rtt_ewma_ms + 1.0 * q.jitter_ms,
                }
            }
            _ => self.rtt_ms as f64,
        };
        let loss_weight = match pref {
            PathPreference::Balanced => LOSS_WEIGHT,
            PathPreference::LowLatency => LOSS_WEIGHT * 0.8,
            PathPreference::HighThroughput => LOSS_WEIGHT * 1.4,
        };
        // 高吞吐倾向时给予已观测高 goodput 适量减分（上限 25ms，不掩盖高丢包/高延迟）。
        let goodput_bonus = if pref == PathPreference::HighThroughput {
            self.qos
                .map(|q| ((q.goodput_bps as f64) / 1_000_000.0).min(25.0))
                .unwrap_or(0.0)
        } else {
            0.0
        };
        (base_latency
            + loss * loss_weight
            + self.path.relay_penalty_ms() as f64
            + self.relay_load_penalty_ms
            - goodput_bonus)
            .max(0.0)
    }

    fn effective_rtt(&self) -> f64 {
        self.qos
            .filter(|q| q.samples > 0)
            .map(|q| q.rtt_ewma_ms + q.jitter_ms)
            .unwrap_or(self.rtt_ms as f64)
    }

    fn effective_loss(&self) -> f64 {
        self.qos.map(|q| q.loss_rate).unwrap_or(self.loss_rate)
    }

    fn usable(&self) -> bool {
        self.validated && !self.failed
    }
}

/// Phase 3：Pareto 支配过滤 —— 剔除在延迟、丢包、中继负载三个维度均劣于另一可用候选的劣质路径。
pub fn pareto_front<'a>(candidates: &[&'a PathCandidate]) -> Vec<&'a PathCandidate> {
    candidates
        .iter()
        .copied()
        .filter(|cand| {
            !candidates.iter().any(|other| {
                if other.path == cand.path {
                    return false;
                }
                let o_rtt = other.effective_rtt();
                let c_rtt = cand.effective_rtt();
                let o_loss = other.effective_loss();
                let c_loss = cand.effective_loss();
                let o_load = other.relay_load_penalty_ms;
                let c_load = cand.relay_load_penalty_ms;
                let no_worse = o_rtt <= c_rtt && o_loss <= c_loss && o_load <= c_load;
                let strictly_better = o_rtt < c_rtt || o_loss < c_loss || o_load < c_load;
                no_worse && strictly_better
            })
        })
        .collect()
}

/// Phase 3：按四级级联选出首个可用候选（`DirectV6/V4` → `PeerRelay` → `DedicatedRelay` → `WsEdge`）。
pub fn select_four_tier_cascade<'a>(candidates: &[&'a PathCandidate]) -> Option<&'a PathCandidate> {
    candidates
        .iter()
        .copied()
        .filter(|c| c.usable())
        .min_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| a.score().total_cmp(&b.score()))
                .then_with(|| a.path.cmp(&b.path))
        })
}

/// Phase 3：对端路径决策诊断摘要（供完整 WebUI / 诊断接口消费）。
#[derive(Clone, Debug, PartialEq)]
pub struct PathDecisionSummary {
    pub dst: NodeId,
    pub active: Option<PathId>,
    pub tier: Option<PathTier>,
    pub score: Option<f64>,
    pub candidate_count: usize,
    pub pareto_count: usize,
    pub last_reason: Option<&'static str>,
}

// ---------------------------------------------------------------------------
// 2. 切换日志与配置
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchRecord {
    pub at_ms: u64,
    pub dst: NodeId,
    pub from: Option<PathId>,
    pub to: Option<PathId>,
    pub reason: &'static str,
}

/// Path Manager 配置。
#[derive(Clone, Debug)]
pub struct PathConfig {
    /// 滞回阈值：新路径需比当前路径优至少这么多才切换（防抖）。
    pub hysteresis_ms: f64,
    /// 切换后的冷却期（毫秒），冷却内不再切换。
    pub switch_cooldown_ms: u64,
    /// 探测超时（毫秒）；超时未验证的候选不参与选路。
    pub probe_timeout_ms: u64,
    /// Phase 3：多目标策略偏好。
    pub preference: PathPreference,
    /// Phase 3：最小驻留时间（ms）；故障 failover 自动绕过。
    pub min_dwell_ms: u64,
    /// Phase 3：主动优化切换需连续确认样本数；故障 failover 自动绕过。
    pub confirm_samples: u32,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            hysteresis_ms: 10.0,
            switch_cooldown_ms: 1_000,
            probe_timeout_ms: 2_000,
            preference: PathPreference::Balanced,
            // 保持既有单测语义兼容；生产运行时使用 `PathConfig::anti_flapping()`。
            min_dwell_ms: 0,
            confirm_samples: 1,
        }
    }
}

impl PathConfig {
    /// Phase 3 生产抗抖动推荐配置（最小驻留 3s + 连续 2 样本确认）。
    pub fn anti_flapping(preference: PathPreference) -> Self {
        Self {
            preference,
            min_dwell_ms: 3_000,
            confirm_samples: 2,
            ..Self::default()
        }
    }
}

// ---------------------------------------------------------------------------
// 3. 网络变化事件与监听抽象
// ---------------------------------------------------------------------------

/// 网络变化事件（对应综合计划 §6.5「网络变化触发重探测」）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkEvent {
    AddressChanged { interface: String },
    InterfaceDown { interface: String },
    InterfaceUp { interface: String },
    PublicIpChanged,
    RelayLost(NodeId),
    PeerOnline(NodeId),
}

/// 平台网络监听抽象。
///
/// 真实实现（Linux netlink `RTM_NEWADDR`/`RTM_DELLINK`、Windows `NotifyAddrChange`）
/// 留待后续；本阶段用 [`MemoryNetworkMonitor`] 事件注入验证状态机，不冒充已接入 OS。
pub trait NetworkMonitor: Send + Sync {
    /// 取出自上次 poll 以来累积的事件。
    fn poll(&self) -> Vec<NetworkEvent>;
}

/// 空监听（无事件；禁用网络变化监听时使用）。
#[derive(Default)]
pub struct NullNetworkMonitor;

impl NetworkMonitor for NullNetworkMonitor {
    fn poll(&self) -> Vec<NetworkEvent> {
        Vec::new()
    }
}

/// 内存事件注入监听（确定性测试用）。
#[derive(Default)]
pub struct MemoryNetworkMonitor {
    events: Mutex<Vec<NetworkEvent>>,
}

impl MemoryNetworkMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// 注入一个网络变化事件。
    pub fn push(&self, event: NetworkEvent) {
        self.events
            .lock()
            .expect("network monitor lock")
            .push(event);
    }
}

impl NetworkMonitor for MemoryNetworkMonitor {
    fn poll(&self) -> Vec<NetworkEvent> {
        self.events
            .lock()
            .expect("network monitor lock")
            .drain(..)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// 4. Exit Node 策略
// ---------------------------------------------------------------------------

/// Exit Node 策略：非 mesh 目的地址的流量经指定出口节点转发。
#[derive(Clone, Debug, Default)]
pub struct ExitPolicy {
    pub exit_node: Option<NodeId>,
    /// mesh 内目的网段（命中则不走 exit）。
    pub mesh_cidrs: Vec<IpNet>,
}

impl ExitPolicy {
    pub fn new(exit_node: NodeId, mesh_cidrs: Vec<IpNet>) -> Self {
        Self {
            exit_node: Some(exit_node),
            mesh_cidrs,
        }
    }

    /// 返回该目的 IP 应导向的出口节点；`None` 表示按常规 mesh 路由。
    pub fn route_for(&self, dst_ip: IpAddr) -> Option<NodeId> {
        let exit = self.exit_node?;
        if self.mesh_cidrs.iter().any(|net| contains(net, dst_ip)) {
            return None;
        }
        Some(exit)
    }
}

fn contains(net: &IpNet, addr: IpAddr) -> bool {
    match (net, addr) {
        (IpNet::V4(n), IpAddr::V4(a)) => n.network() <= a && a <= n.broadcast(),
        (IpNet::V6(n), IpAddr::V6(a)) => n.network() <= a && a <= n.broadcast(),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 5. Path Manager
// ---------------------------------------------------------------------------

/// 多目的节点的多路径管理器（纯逻辑、时间可注入）。
#[derive(Clone, Debug)]
pub struct PathManager {
    cfg: PathConfig,
    now_ms: u64,
    candidates: HashMap<NodeId, Vec<PathCandidate>>,
    active: HashMap<NodeId, PathId>,
    previous: HashMap<NodeId, PathId>,
    last_switch_ms: HashMap<NodeId, u64>,
    switch_log: Vec<SwitchRecord>,
    /// 待重探测的目的节点（网络变化后）。
    reprobe_pending: Vec<NodeId>,
    /// 最近一次网络变化时刻（用于恢复时延推算）。
    last_network_change_ms: Option<u64>,
}

impl Default for PathManager {
    fn default() -> Self {
        Self::new(PathConfig::default())
    }
}

impl PathManager {
    pub fn new(cfg: PathConfig) -> Self {
        Self {
            cfg,
            now_ms: 0,
            candidates: HashMap::new(),
            active: HashMap::new(),
            previous: HashMap::new(),
            last_switch_ms: HashMap::new(),
            switch_log: Vec::new(),
            reprobe_pending: Vec::new(),
            last_network_change_ms: None,
        }
    }

    /// 以指定模型化起始时间构造（测试用）。
    pub fn with_now_ms(cfg: PathConfig, now_ms: u64) -> Self {
        let mut pm = Self::new(cfg);
        pm.now_ms = now_ms;
        pm
    }

    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// 推进模型化时间。
    pub fn advance(&mut self, ms: u64) {
        self.now_ms = self.now_ms.saturating_add(ms);
    }

    pub fn config(&self) -> &PathConfig {
        &self.cfg
    }

    pub fn switch_log(&self) -> &[SwitchRecord] {
        &self.switch_log
    }

    /// 当前激活路径数量（状态面板）。
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// 当前激活路径 → 下一跳映射（**仅状态展示**）。
    ///
    /// - `Direct(dst)` → 下一跳即 `dst`；
    /// - `Relay(_)` → 下一跳仍是 `dst`：中继腿挂在目的节点的链路上，
    ///   物理 UDP 目标由 `HubLink` 指向中继。若把下一跳覆盖成中继节点本身，
    ///   过境帧会被送到中继节点的路由层而不是目的节点，n4n4 的
    ///   `PunchRequest` 因此被 R 收下后无法到 B。
    ///
    /// **不得直接喂给 `Router::set_path_overrides`**：H0-2b 之前就是这么接的，
    /// 而 `Direct(dst)` 的恒等覆盖会把 Dijkstra 的结果按回直连——真实丢包写进
    /// LSDB 后 Dijkstra 会认为「30% 丢包的直连边不如 2 跳中继」，覆盖却强制单跳，
    /// H0-2 的收益对直连邻居归零（§4.1 D-1）。路由请用 [`Self::routing_overrides`]。
    pub fn active_paths_map(&self) -> HashMap<NodeId, NodeId> {
        self.active.keys().map(|dst| (*dst, *dst)).collect()
    }

    /// H0-2b：真正需要覆盖 `Router` 的条目——**只含经中继的激活路径**。
    ///
    /// 直连边本来就在转发表里（下一跳 == 目的节点），下发恒等覆盖只会遮蔽 Dijkstra；
    /// 只有「档位选了中继」时才有必要压过 Dijkstra，把出口锁在已经探测过的中继上。
    /// 值仍为 `dst → dst`（原因见 [`Self::active_paths_map`]）。
    pub fn routing_overrides(&self) -> HashMap<NodeId, NodeId> {
        self.routing_overrides_with(|_| true)
    }

    /// 同 [`Self::routing_overrides`]，但剔除「对端已无链路」的条目。
    ///
    /// §4.1 D-2：激活表自己不会裁剪，对端消失后覆盖会永久残留，把流量钉在一条
    /// 不存在的路径上。调用方以 Router 的链路快照作 `alive` 判据（与 `node.rs`
    /// 重探测证据同一口径）。
    pub fn routing_overrides_with<F>(&self, alive: F) -> HashMap<NodeId, NodeId>
    where
        F: Fn(NodeId) -> bool,
    {
        self.active
            .iter()
            .filter(|(dst, path)| !path.is_direct() && alive(**dst))
            .map(|(dst, _)| (*dst, *dst))
            .collect()
    }

    /// 累计切换次数（状态面板）。
    pub fn switch_count(&self) -> usize {
        self.switch_log.len()
    }

    /// 最近一次切换原因（状态面板）。
    pub fn last_switch_reason(&self) -> Option<&'static str> {
        self.switch_log.last().map(|r| r.reason)
    }

    pub fn active_path(&self, dst: NodeId) -> Option<PathId> {
        self.active.get(&dst).copied()
    }

    pub fn previous_path(&self, dst: NodeId) -> Option<PathId> {
        self.previous.get(&dst).copied()
    }

    pub fn reprobe_pending(&self) -> &[NodeId] {
        &self.reprobe_pending
    }

    pub fn last_network_change_ms(&self) -> Option<u64> {
        self.last_network_change_ms
    }

    /// 注册/更新一条候选路径的探测测量（不自动验证，须 `mark_validated`）。
    pub fn on_probe(&mut self, dst: NodeId, path: PathId, rtt_ms: u32, loss_rate: f64) {
        let entry = self.candidates.entry(dst).or_default();
        let now = self.now_ms;
        if let Some(c) = entry.iter_mut().find(|c| c.path == path) {
            c.rtt_ms = rtt_ms;
            c.loss_rate = loss_rate;
            c.last_probe_ms = now;
            c.failed = false;
        } else {
            let mut c = PathCandidate::new(path, now);
            c.rtt_ms = rtt_ms;
            c.loss_rate = loss_rate;
            entry.push(c);
        }
    }

    /// 标记探测成功（**先探测后切换**：只有验证过的路径才可选）。
    /// 返回是否真的新增了验证（重复验证返回 false）。
    pub fn mark_validated(&mut self, dst: NodeId, path: PathId) -> bool {
        let Some(entry) = self.candidates.get_mut(&dst) else {
            return false;
        };
        let Some(c) = entry.iter_mut().find(|c| c.path == path) else {
            return false;
        };
        if c.validated && !c.failed {
            return false;
        }
        c.validated = true;
        c.failed = false;
        c.last_probe_ms = self.now_ms;
        true
    }

    /// 候选列表（只读）。
    pub fn candidates(&self, dst: NodeId) -> &[PathCandidate] {
        self.candidates.get(&dst).map(Vec::as_slice).unwrap_or(&[])
    }

    /// 摘除超过 `probe_timeout_ms` 仍未验证的候选（防陈旧探测污染选路）。
    pub fn expire_stale_probes(&mut self) -> usize {
        let timeout = self.cfg.probe_timeout_ms;
        let now = self.now_ms;
        let mut removed = 0;
        for entry in self.candidates.values_mut() {
            let before = entry.len();
            entry.retain(|c| c.validated || now.saturating_sub(c.last_probe_ms) <= timeout);
            removed += before - entry.len();
        }
        removed
    }

    /// 当前最优的可用候选（Phase 3：Pareto 过滤后按策略偏好权重择优）。
    fn best_usable(&self, dst: NodeId) -> Option<&PathCandidate> {
        let usable: Vec<&PathCandidate> = self
            .candidates
            .get(&dst)?
            .iter()
            .filter(|c| c.usable())
            .collect();
        if usable.is_empty() {
            return None;
        }
        let front = pareto_front(&usable);
        let pool = if front.is_empty() { &usable } else { &front };
        let pref = self.cfg.preference;
        pool.iter().copied().min_by(|a, b| {
            a.score_with_preference(pref)
                .total_cmp(&b.score_with_preference(pref))
                .then_with(|| a.tier.cmp(&b.tier))
                .then_with(|| a.path.cmp(&b.path))
        })
    }

    /// 当前激活路径的代价。
    fn active_score(&self, dst: NodeId) -> Option<f64> {
        let active = *self.active.get(&dst)?;
        let pref = self.cfg.preference;
        self.candidates
            .get(&dst)?
            .iter()
            .find(|c| c.path == active)
            .map(|c| c.score_with_preference(pref))
    }

    /// Phase 3：写入统一 `PathQos` 快照（同时同步 `rtt_ms` 与 `loss_rate` 便于兼容观测）。
    pub fn on_probe_qos(&mut self, dst: NodeId, path: PathId, qos: PathQos) {
        let now = self.now_ms;
        let entry = self.candidates.entry(dst).or_default();
        if let Some(c) = entry.iter_mut().find(|c| c.path == path) {
            c.rtt_ms = qos.rtt_ewma_ms.round().max(0.0) as u32;
            c.loss_rate = qos.loss_rate;
            c.qos = Some(qos);
            c.last_probe_ms = now;
        } else {
            let mut c = PathCandidate::new(path, now);
            c.rtt_ms = qos.rtt_ewma_ms.round().max(0.0) as u32;
            c.loss_rate = qos.loss_rate;
            c.qos = Some(qos);
            entry.push(c);
        }
    }

    /// Phase 3：设置候选路径的四级级联层级。
    pub fn set_candidate_tier(&mut self, dst: NodeId, path: PathId, tier: PathTier) {
        if let Some(c) = self
            .candidates
            .entry(dst)
            .or_default()
            .iter_mut()
            .find(|c| c.path == path)
        {
            c.tier = tier;
        }
    }

    /// Phase 3：把盲中继容量利用率和最近限速拒绝增量接入 `PathId::Relay(relay)` 评分。
    ///
    /// 返回因中继拥塞触发自动切换的记录列表。
    pub fn update_relay_capacity(
        &mut self,
        relay: NodeId,
        rejected_delta: u64,
        utilization: f64,
    ) -> Vec<SwitchRecord> {
        let util = utilization.clamp(0.0, 1.0);
        let penalty = util * 60.0
            + if rejected_delta > 0 { 120.0 } else { 0.0 }
            + if rejected_delta >= 100 { 200.0 } else { 0.0 };
        let target_path = PathId::Relay(relay);
        let mut affected = Vec::new();
        for (dst, list) in &mut self.candidates {
            if let Some(c) = list.iter_mut().find(|c| c.path == target_path) {
                if (c.relay_load_penalty_ms - penalty).abs() > f64::EPSILON {
                    c.relay_load_penalty_ms = penalty;
                    affected.push(*dst);
                }
            }
        }
        let mut switches = Vec::new();
        for dst in affected {
            if let Some(rec) = self.reevaluate(dst) {
                switches.push(rec);
            }
        }
        switches
    }

    /// Phase 3：导出指定对端的路径决策诊断摘要。
    pub fn decision_summary(&self, dst: NodeId) -> Option<PathDecisionSummary> {
        let list = self.candidates.get(&dst)?;
        let usable: Vec<&PathCandidate> = list.iter().filter(|c| c.usable()).collect();
        let front = pareto_front(&usable);
        let active = self.active.get(&dst).copied();
        let pref = self.cfg.preference;
        let (tier, score) = active
            .and_then(|aid| list.iter().find(|c| c.path == aid))
            .map(|c| (Some(c.tier), Some(c.score_with_preference(pref))))
            .unwrap_or((None, None));
        let last_reason = self
            .switch_log
            .iter()
            .rev()
            .find(|r| r.dst == dst)
            .map(|r| r.reason);
        Some(PathDecisionSummary {
            dst,
            active,
            tier,
            score,
            candidate_count: list.len(),
            pareto_count: front.len(),
            last_reason,
        })
    }

    fn record_switch(&mut self, dst: NodeId, to: PathId, reason: &'static str) -> SwitchRecord {
        let from = self.active.insert(dst, to);
        if let Some(prev) = from {
            self.previous.insert(dst, prev);
        }
        self.last_switch_ms.insert(dst, self.now_ms);
        let record = SwitchRecord {
            at_ms: self.now_ms,
            dst,
            from,
            to: Some(to),
            reason,
        };
        self.switch_log.push(record.clone());
        record
    }

    /// 重新评估某目的节点的路径（滞回 + 冷却 + 回滚）。返回本次是否发生切换。
    pub fn reevaluate(&mut self, dst: NodeId) -> Option<SwitchRecord> {
        let best = self.best_usable(dst).cloned()?;
        let current = self.active.get(&dst).copied();
        let Some(cur) = current else {
            return Some(self.record_switch(dst, best.path, "初始选路"));
        };

        // 当前激活路径已失效：优先回滚到上一路径，其次选最优。
        let cur_failed = self
            .candidates
            .get(&dst)
            .and_then(|cs| cs.iter().find(|c| c.path == cur))
            .map(|c| !c.usable())
            .unwrap_or(true);
        if cur_failed {
            let rollback = self.previous.get(&dst).copied().filter(|p| {
                self.candidates
                    .get(&dst)
                    .map(|cs| cs.iter().any(|c| c.path == *p && c.usable()))
                    .unwrap_or(false)
            });
            let target = rollback.unwrap_or(best.path);
            let reason = if rollback.is_some() {
                "当前路径失效：回滚到上一路径"
            } else {
                "当前路径失效：切换到最优路径"
            };
            return Some(self.record_switch(dst, target, reason));
        }

        // 滞回：新路径必须明显更优。
        let cur_score = self.active_score(dst)?;
        let pref = self.cfg.preference;
        let best_score = best.score_with_preference(pref);
        if best.path == cur || best_score + self.cfg.hysteresis_ms >= cur_score {
            if let Some(list) = self.candidates.get_mut(&dst) {
                for c in list {
                    c.confirm_count = 0;
                }
            }
            return None;
        }
        // 冷却与最小驻留时间：主动优化切换必须过了两者，故障 failover 在上方已绕过。
        let last = self.last_switch_ms.get(&dst).copied().unwrap_or(0);
        let min_wait = self.cfg.switch_cooldown_ms.max(self.cfg.min_dwell_ms);
        if self.now_ms.saturating_sub(last) < min_wait {
            return None;
        }
        // 连续样本确认防抖。
        let required = self.cfg.confirm_samples.max(1);
        let confirmed = if let Some(list) = self.candidates.get_mut(&dst) {
            let mut ok = false;
            for c in list {
                if c.path == best.path {
                    c.confirm_count = c.confirm_count.saturating_add(1);
                    ok = c.confirm_count >= required;
                    if ok {
                        c.confirm_count = 0;
                    }
                } else {
                    c.confirm_count = 0;
                }
            }
            ok
        } else {
            false
        };
        if !confirmed {
            return None;
        }
        let reason = if best.relay_load_penalty_ms < 1.0
            && self
                .candidates
                .get(&dst)
                .and_then(|cs| cs.iter().find(|c| c.path == cur))
                .is_some_and(|c| c.relay_load_penalty_ms >= 100.0)
        {
            "中继限速拥塞：切往更优路径"
        } else {
            "探测到更优路径"
        };
        Some(self.record_switch(dst, best.path, reason))
    }

    /// 链路丢失：标记失效并立即重新评估（返回切换记录）。
    pub fn on_link_loss(&mut self, dst: NodeId, path: PathId) -> Option<SwitchRecord> {
        if let Some(entry) = self.candidates.get_mut(&dst) {
            if let Some(c) = entry.iter_mut().find(|c| c.path == path) {
                c.failed = true;
                c.validated = false;
            }
        }
        self.reevaluate(dst)
    }

    /// 中继节点宕机：把所有以该中继为激活/候选的路径标记失效，并强制切换到备用中继。
    /// 返回所有受影响的切换记录（用于「备用中继切换 < 5s」验收）。
    pub fn on_relay_failure(&mut self, relay: NodeId) -> Vec<SwitchRecord> {
        let lost = PathId::Relay(relay);
        let affected: Vec<NodeId> = self
            .active
            .iter()
            .filter(|(_, p)| **p == lost)
            .map(|(dst, _)| *dst)
            .collect();

        for entry in self.candidates.values_mut() {
            for c in entry.iter_mut().filter(|c| c.path == lost) {
                c.failed = true;
                c.validated = false;
            }
        }

        let mut records = Vec::new();
        for dst in affected {
            // 强制切换：忽略滞回与冷却（故障切换优先于防抖）。
            if let Some(best) = self.best_usable(dst).cloned() {
                records.push(self.record_switch(dst, best.path, "中继故障：切换备用路径"));
            }
        }
        records
    }

    /// 处理一个网络变化事件：触发受影响目的节点的重探测。
    /// 返回被标记为「需重探测」的路径数量。
    pub fn on_network_change(&mut self, event: NetworkEvent) -> usize {
        self.last_network_change_ms = Some(self.now_ms);
        match event {
            NetworkEvent::RelayLost(relay) => {
                let records = self.on_relay_failure(relay);
                return records.len();
            }
            NetworkEvent::PeerOnline(dst) if !self.reprobe_pending.contains(&dst) => {
                self.reprobe_pending.push(dst);
            }
            _ => {}
        }

        // 网络变化（地址/接口/公网 IP）→ 所有直连路径需重新探测验证，
        // 中继路径保持可用（兜底），不重新 join、不关闭隧道。
        let mut count = 0;
        let mut newly_pending = Vec::new();
        for (dst, entry) in self.candidates.iter_mut() {
            let mut has_direct = false;
            for c in entry.iter_mut().filter(|c| c.path.is_direct()) {
                c.validated = false;
                c.last_probe_ms = self.now_ms;
                count += 1;
                has_direct = true;
            }
            if has_direct {
                newly_pending.push(*dst);
            }
        }
        for dst in newly_pending {
            if !self.reprobe_pending.contains(&dst) {
                self.reprobe_pending.push(dst);
            }
        }
        count
    }

    /// 消费一批重探测结果（`on_probe` + `mark_validated`），并重新评估。
    pub fn apply_reprobe(&mut self, results: &[(NodeId, PathId, u32, f64)]) -> Vec<SwitchRecord> {
        let resolved: std::collections::HashSet<NodeId> =
            results.iter().map(|(dst, ..)| *dst).collect();
        let pending: Vec<NodeId> = self.reprobe_pending.clone();
        self.reprobe_pending.retain(|dst| !resolved.contains(dst));
        let mut records = Vec::new();
        for (dst, path, rtt, loss) in results {
            self.on_probe(*dst, *path, *rtt, *loss);
            self.mark_validated(*dst, *path);
            if pending.contains(dst) {
                if let Some(rec) = self.reevaluate(*dst) {
                    records.push(rec);
                }
            }
        }
        records
    }

    /// P2.7 **实测闭环**：把路由层本机 Ping/Pong 的**实测**值喂进选路状态机。
    ///
    /// `measurements` 为 `(dst, rtt_ms, loss_rate, samples)`；`samples` 是丢包率
    /// 滑动窗口的有效样本数。仅当 `samples >= min_samples` 时才更新探测值并重评估：
    /// **样本不足**（刚建链 / 窗口未填满）时整条跳过，避免单次抖动或无效样本误切换。
    ///
    /// 语义保持（与网络变化重探测一致，先探测后切换 / 滞回 / 冷却 / 回滚）：
    /// - 只刷新 `PathId::Direct(dst)` 候选（实测的就是到该邻居的直连链路）；
    /// - `on_probe` 只登记测量、不自动验证，随后 `mark_validated` 以「收到 Pong」
    ///   作为探测成功凭据；已是已验证路径时 `mark_validated` 返回 false、不改状态；
    /// - `reevaluate` 内置滞回阈值 + 切换冷却 + 当前路径失效回滚，
    ///   **单次 RTT 抖动绝不触发切换**；
    /// - 返回本次实际发生的切换记录（空 = 没切）。
    ///
    /// 由 `node.rs` 的 PathManager 对账 tick（约每秒）调用；调用方随后照旧用
    /// [`Self::active_paths_map`] → `Router::set_path_overrides` 应用选路结果。
    pub fn apply_real_measurements(
        &mut self,
        measurements: &[(NodeId, u32, f64, u32)],
        min_samples: u32,
    ) -> Vec<SwitchRecord> {
        let mut records = Vec::new();
        for &(dst, rtt, loss, samples) in measurements {
            if samples < min_samples {
                continue;
            }
            let path = PathId::Direct(dst);
            self.on_probe(dst, path, rtt, loss);
            self.mark_validated(dst, path);
            if let Some(rec) = self.reevaluate(dst) {
                records.push(rec);
            }
        }
        records
    }

    /// Phase 3：实测闭环（完整 `PathQos` 快照版，供 `node.rs` 生产 tick 调用）。
    pub fn apply_real_measurements_qos(
        &mut self,
        measurements: &[(NodeId, PathQos)],
        min_samples: u32,
    ) -> Vec<SwitchRecord> {
        let mut records = Vec::new();
        for &(dst, qos) in measurements {
            if qos.samples < min_samples {
                continue;
            }
            let path = PathId::Direct(dst);
            self.on_probe_qos(dst, path, qos);
            self.mark_validated(dst, path);
            if let Some(rec) = self.reevaluate(dst) {
                records.push(rec);
            }
        }
        records
    }

    /// 从 `NetworkMonitor` 拉取并应用事件（节点运行时调用点）。
    pub fn poll_monitor(&mut self, monitor: &dyn NetworkMonitor) -> usize {
        let events = monitor.poll();
        let mut total = 0;
        for event in events {
            total += self.on_network_change(event);
        }
        total
    }
}

#[cfg(test)]
mod phase3_tests {
    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId([n; 8])
    }

    #[test]
    fn pareto_front_filters_dominated_candidates() {
        let r1 = id(1);
        let r2 = id(2);
        let r3 = id(3);
        let mut a = PathCandidate::new(PathId::Relay(r1), 0);
        a.rtt_ms = 20;
        a.loss_rate = 0.01;
        let mut b = PathCandidate::new(PathId::Relay(r2), 0);
        b.rtt_ms = 60;
        b.loss_rate = 0.05; // 严格被 a 支配
        let mut c = PathCandidate::new(PathId::Relay(r3), 0);
        c.rtt_ms = 35;
        c.loss_rate = 0.0; // 与 a 互不支配
        let refs = vec![&a, &b, &c];
        let front = pareto_front(&refs);
        assert_eq!(front.len(), 2);
        assert!(front.iter().any(|x| x.path == PathId::Relay(r1)));
        assert!(front.iter().any(|x| x.path == PathId::Relay(r3)));
    }

    #[test]
    fn relay_congestion_triggers_switch_to_idle_backup_relay() {
        let dst = id(10);
        let relay_a = id(1);
        let relay_b = id(2);
        let mut pm = PathManager::new(PathConfig::default());
        pm.on_probe(dst, PathId::Relay(relay_a), 20, 0.0);
        pm.mark_validated(dst, PathId::Relay(relay_a));
        pm.on_probe(dst, PathId::Relay(relay_b), 35, 0.0);
        pm.mark_validated(dst, PathId::Relay(relay_b));
        assert_eq!(pm.reevaluate(dst).unwrap().to, Some(PathId::Relay(relay_a)));

        pm.advance(2_000);
        let switches = pm.update_relay_capacity(relay_a, 150, 0.95);
        assert_eq!(switches.len(), 1);
        assert_eq!(switches[0].to, Some(PathId::Relay(relay_b)));
        assert_eq!(switches[0].reason, "中继限速拥塞：切往更优路径");
    }

    #[test]
    fn anti_flapping_requires_dwell_and_confirm_while_failover_is_instant() {
        let dst = id(20);
        let r1 = id(1);
        let r2 = id(2);
        let mut pm = PathManager::new(PathConfig::anti_flapping(PathPreference::Balanced));
        pm.on_probe(dst, PathId::Relay(r1), 50, 0.0);
        pm.mark_validated(dst, PathId::Relay(r1));
        assert_eq!(pm.reevaluate(dst).unwrap().to, Some(PathId::Relay(r1)));

        // 新路径更优但未过最小驻留时间（3s）。
        pm.on_probe(dst, PathId::Relay(r2), 15, 0.0);
        pm.mark_validated(dst, PathId::Relay(r2));
        pm.advance(1_000);
        assert!(pm.reevaluate(dst).is_none());

        // 过最小驻留时间后，首样本只累计 confirm_count（需连续 2 次）。
        pm.advance(2_500);
        assert!(pm.reevaluate(dst).is_none());
        assert_eq!(pm.reevaluate(dst).unwrap().to, Some(PathId::Relay(r2)));

        // 故障切换必须无视最小驻留与确认次数，立即生效。
        pm.advance(100);
        let fail = pm.on_link_loss(dst, PathId::Relay(r2));
        assert_eq!(fail.unwrap().to, Some(PathId::Relay(r1)));
    }

    #[test]
    fn four_tier_cascade_prefers_v6_v4_peer_dedicated_ws() {
        let dst = id(30);
        let peer_r = id(3);
        let ded_r = id(4);
        let ws_r = id(5);
        let mut pm = PathManager::new(PathConfig::default());
        pm.on_probe(dst, PathId::Relay(ws_r), 20, 0.0);
        pm.set_candidate_tier(dst, PathId::Relay(ws_r), PathTier::WsEdge);
        pm.mark_validated(dst, PathId::Relay(ws_r));

        pm.on_probe(dst, PathId::Relay(ded_r), 20, 0.0);
        pm.set_candidate_tier(dst, PathId::Relay(ded_r), PathTier::DedicatedRelay);
        pm.mark_validated(dst, PathId::Relay(ded_r));

        pm.on_probe(dst, PathId::Relay(peer_r), 20, 0.0);
        pm.set_candidate_tier(dst, PathId::Relay(peer_r), PathTier::PeerRelay);
        pm.mark_validated(dst, PathId::Relay(peer_r));

        let cands = pm.candidates(dst);
        let best = select_four_tier_cascade(&cands.iter().collect::<Vec<_>>()).unwrap();
        assert_eq!(best.tier, PathTier::PeerRelay);
    }

    #[test]
    fn preference_weights_favor_low_latency_or_high_throughput() {
        let dst = id(40);
        let a = PathId::Direct(dst);
        let b = PathId::Relay(id(9));
        let mut low_lat = PathCandidate::new(a, 0);
        low_lat.qos = Some(PathQos {
            rtt_min_ms: 10,
            rtt_ewma_ms: 12.0,
            rtt_p95_ms: 15,
            jitter_ms: 1.0,
            loss_rate: 0.0,
            goodput_bps: 2_000_000,
            samples: 10,
            age_ms: 100,
        });
        let mut high_tp = PathCandidate::new(b, 0);
        high_tp.qos = Some(PathQos {
            rtt_min_ms: 12,
            rtt_ewma_ms: 14.0,
            rtt_p95_ms: 20,
            jitter_ms: 2.0,
            loss_rate: 0.0,
            goodput_bps: 80_000_000,
            samples: 10,
            age_ms: 100,
        });
        assert!(
            low_lat.score_with_preference(PathPreference::LowLatency)
                < high_tp.score_with_preference(PathPreference::LowLatency)
        );
        // 高吞吐模式下 goodput 加分显著缩小与直连的差距。
        let gap_lat = high_tp.score_with_preference(PathPreference::LowLatency)
            - low_lat.score_with_preference(PathPreference::LowLatency);
        let gap_tp = high_tp.score_with_preference(PathPreference::HighThroughput)
            - low_lat.score_with_preference(PathPreference::HighThroughput);
        assert!(gap_tp < gap_lat);
    }
}
