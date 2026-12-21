//! 每路径 RFC 8899 DPLPMTUD 状态机、认证探针编解码与 OS DF（Don't Fragment）辅助。
//!
//! 关键约束：
//! - 严格遵守线速 `MAX_FRAME = 1400`、`HEADER_LEN = 32` 与 AEAD 标签 `TAG_LEN = 16`；
//! - 内层 MTU 范围 `[1184, 1384]`（IPv6 外层 96B 封装 overhead：1184 + 96 = 1280B 绝对安全底线）；
//! - 探针复用 `MessageType::UdpProbe (0x08)`，以 4B 魔数 `b"MPMT"` 区分既有 `Ping/Pong`；
//! - 使用基于 `(network_id, psk)` 派生的 HMAC-SHA256 截断 16B MAC 进行双向认证，
//!   拒绝未认证伪造的大 MTU 确认或降级 DoS；
//! - 仅在请求方向发满长度帧（`probe_mtu + 16`），应答方向发轻量 31B 帧，避免非对称下行丢包误杀上行 PMTU。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use arc_swap::ArcSwap;
use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId, HEADER_LEN, MAX_FRAME};
use sha2::{Digest, Sha256};

/// 线速 AEAD 标签字节数（用于将内层 `probe_mtu` 对齐到真实 `Data` 帧线速长度）。
pub const AEAD_TAG_LEN: usize = 16;

/// IPv6 最小外层包 1280B 扣除 40B IPv6 + 8B UDP + 32B 头 + 16B 标签后的绝对安全内层 MTU。
pub const MIN_PMTU_V6: u16 = 1184;
/// 严格 1280B 禁分片 IPv4 underlay 下扣除 20B IPv4 + 8B UDP + 32B 头 + 16B 标签 = 76B
/// （实际最大 1204B），取 1200B 留 4B 安全余量。
pub const MIN_PMTU_V4: u16 = 1200;
/// 保守初始安全值（IPv6）。
pub const BASE_PMTU_V6: u16 = 1200;
/// 保守初始安全值（IPv4）。
pub const BASE_PMTU_V4: u16 = 1280;
/// 默认最大内层 MTU（与 `MAX_PLAINTEXT = 1384` 一致）。
pub const MAX_PMTU: u16 = (MAX_FRAME - AEAD_TAG_LEN) as u16;

/// RFC 8899 阶梯探测表（升序）。
pub const PMTU_LADDER: &[u16] = &[1184, 1200, 1240, 1280, 1320, 1360, 1384];

/// 探针魔数（与 MessagePack `Ping`/`Pong` map 头字节严格不冲突）。
pub const PMTU_MAGIC: &[u8; 4] = b"MPMT";
pub const PMTU_KIND_REQUEST: u8 = 1;
pub const PMTU_KIND_REPLY: u8 = 2;
/// 探针固定头部：`4B magic + 1B kind + 2B mtu + 8B nonce + 16B mac`。
pub const PMTU_PROBE_HEADER_LEN: usize = 31;

/// 同一探测步长允许的最大连续超时次数（单次丢包防抖）。
pub const DEFAULT_MAX_PROBES: u32 = 3;
/// 单次探针超时（ms）。
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 1_500;
/// `Error` 状态冷却时间（ms）。
pub const DEFAULT_ERROR_COOLDOWN_MS: u64 = 30_000;
/// `SearchComplete` 状态重新探测间隔（ms）。
pub const DEFAULT_RECONFIRM_INTERVAL_MS: u64 = 60_000;

/// 路径承载类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathKind {
    Direct,
    Relay,
    WsRelay,
}

impl PathKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PathKind::Direct => "direct",
            PathKind::Relay => "relay",
            PathKind::WsRelay => "ws_relay",
        }
    }
}

/// 底层承载地址族。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddrFamily {
    V4,
    V6,
}

impl AddrFamily {
    pub fn from_addr(addr: SocketAddr) -> Self {
        if addr.is_ipv6() {
            AddrFamily::V6
        } else {
            AddrFamily::V4
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AddrFamily::V4 => "v4",
            AddrFamily::V6 => "v6",
        }
    }

    pub fn base_mtu(self) -> u16 {
        match self {
            AddrFamily::V4 => BASE_PMTU_V4,
            AddrFamily::V6 => BASE_PMTU_V6,
        }
    }

    pub fn min_mtu(self) -> u16 {
        match self {
            AddrFamily::V4 => MIN_PMTU_V4,
            AddrFamily::V6 => MIN_PMTU_V6,
        }
    }
}

/// 每路径 PMTU 状态键。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PmtuKey {
    pub peer: NodeId,
    pub path_kind: PathKind,
    pub addr_family: AddrFamily,
    pub net_gen: u64,
}

/// RFC 8899 DPLPMTUD 状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DplpmtudState {
    Base,
    Searching,
    SearchComplete,
    Error,
}

impl DplpmtudState {
    pub fn as_str(self) -> &'static str {
        match self {
            DplpmtudState::Base => "base",
            DplpmtudState::Searching => "searching",
            DplpmtudState::SearchComplete => "search_complete",
            DplpmtudState::Error => "error",
        }
    }
}

/// 状态机策略参数。
#[derive(Clone, Copy, Debug)]
pub struct PmtuConfig {
    pub max_mtu: u16,
    pub max_probes: u32,
    pub probe_timeout_ms: u64,
    pub error_cooldown_ms: u64,
    pub reconfirm_interval_ms: u64,
}

impl Default for PmtuConfig {
    fn default() -> Self {
        Self {
            max_mtu: MAX_PMTU,
            max_probes: DEFAULT_MAX_PROBES,
            probe_timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
            error_cooldown_ms: DEFAULT_ERROR_COOLDOWN_MS,
            reconfirm_interval_ms: DEFAULT_RECONFIRM_INTERVAL_MS,
        }
    }
}

/// 待发送的探测指令。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeAction {
    pub nonce: u64,
    pub probe_mtu: u16,
}

/// 单路径 RFC 8899 DPLPMTUD 状态机（纯逻辑、无 I/O、确定性可测）。
#[derive(Clone, Debug)]
pub struct DplpmtudMachine {
    key: PmtuKey,
    cfg: PmtuConfig,
    state: DplpmtudState,
    /// 当前已确认可用（或保守安全）的内层 MTU。
    effective_mtu: u16,
    /// 已观测到失败的最小上界 MTU（`None` = 尚未撞墙）。
    upper_bound: Option<u16>,
    /// 当前在途探测信息。
    pending_mtu: Option<u16>,
    pending_nonce: Option<u64>,
    pending_sent_ms: Option<u64>,
    probe_count: u32,
    /// 下一次可启动搜索 / 重新确认的时刻（ms）。
    next_action_ms: u64,
    /// 累计黑洞回退次数（连续超时回退）。
    blackhole_fallbacks: u64,
    /// 累计 `EMSGSIZE` 回退次数。
    emsgsize_fallbacks: u64,
    /// 递增 nonce 生成基值。
    nonce_seq: u64,
}

impl DplpmtudMachine {
    pub fn new(key: PmtuKey, cfg: PmtuConfig) -> Self {
        let max_mtu = cfg.max_mtu.clamp(MIN_PMTU_V6, MAX_PMTU);
        let cfg = PmtuConfig { max_mtu, ..cfg };
        let base = key.addr_family.base_mtu().min(max_mtu);
        Self {
            key,
            cfg,
            state: DplpmtudState::Base,
            effective_mtu: base,
            upper_bound: None,
            pending_mtu: None,
            pending_nonce: None,
            pending_sent_ms: None,
            probe_count: 0,
            next_action_ms: 0,
            blackhole_fallbacks: 0,
            emsgsize_fallbacks: 0,
            nonce_seq: 0,
        }
    }

    pub fn key(&self) -> PmtuKey {
        self.key
    }

    pub fn state(&self) -> DplpmtudState {
        self.state
    }

    pub fn effective_mtu(&self) -> u16 {
        self.effective_mtu
    }

    pub fn upper_bound(&self) -> Option<u16> {
        self.upper_bound
    }

    pub fn blackhole_fallbacks(&self) -> u64 {
        self.blackhole_fallbacks
    }

    pub fn emsgsize_fallbacks(&self) -> u64 {
        self.emsgsize_fallbacks
    }

    /// 路径切换或 `net_gen` 递增时复位到保守确认态。
    pub fn reset_for_path(&mut self, new_key: PmtuKey) {
        let bh = self.blackhole_fallbacks;
        let em = self.emsgsize_fallbacks;
        let seq = self.nonce_seq;
        *self = Self::new(new_key, self.cfg);
        self.blackhole_fallbacks = bh;
        self.emsgsize_fallbacks = em;
        self.nonce_seq = seq;
    }

    fn next_nonce(&mut self) -> u64 {
        self.nonce_seq = self.nonce_seq.wrapping_add(1);
        // 混入 peer 字节与代次，避免重启/多路径 nonce 巧合碰撞。
        let p = u64::from_le_bytes(self.key.peer.0);
        p ^ self.key.net_gen.rotate_left(17) ^ self.nonce_seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    fn next_candidate_above(&self, current: u16) -> Option<u16> {
        let ceiling = match self.upper_bound {
            Some(ub) => ub.saturating_sub(1).min(self.cfg.max_mtu),
            None => self.cfg.max_mtu,
        };
        PMTU_LADDER
            .iter()
            .copied()
            .find(|&m| m > current && m <= ceiling)
    }

    fn prev_candidate_below(&self, failed: u16) -> u16 {
        let floor = self.key.addr_family.min_mtu().min(self.cfg.max_mtu);
        PMTU_LADDER
            .iter()
            .rev()
            .copied()
            .find(|&m| m < failed && m >= floor)
            .unwrap_or(floor)
    }

    /// 推进状态机并返回当前需要发送的探针（若无待发探针则返回 `None`）。
    pub fn next_probe(&mut self, now_ms: u64) -> Option<ProbeAction> {
        if self.key.path_kind == PathKind::WsRelay {
            // WSS 走 TCP 流承载且受 1400B 单帧约束，直接保持保守安全值并完成。
            self.state = DplpmtudState::SearchComplete;
            return None;
        }
        if let Some(sent_ms) = self.pending_sent_ms {
            if now_ms.saturating_sub(sent_ms) < self.cfg.probe_timeout_ms {
                return None;
            }
            self.on_probe_timeout(now_ms);
        }

        match self.state {
            DplpmtudState::Base => {
                // 先升探下一档；若配置 max_mtu 已经等于 base，则直接发一次确认探针。
                let target = self
                    .next_candidate_above(self.effective_mtu)
                    .unwrap_or(self.effective_mtu);
                self.state = DplpmtudState::Searching;
                self.probe_count = 1;
                let nonce = self.next_nonce();
                self.pending_mtu = Some(target);
                self.pending_nonce = Some(nonce);
                self.pending_sent_ms = Some(now_ms);
                Some(ProbeAction {
                    nonce,
                    probe_mtu: target,
                })
            }
            DplpmtudState::Searching => {
                let target = self
                    .pending_mtu
                    .or_else(|| self.next_candidate_above(self.effective_mtu))?;
                if self.probe_count >= self.cfg.max_probes {
                    self.on_probe_timeout(now_ms);
                    return None;
                }
                self.probe_count += 1;
                let nonce = self.next_nonce();
                self.pending_mtu = Some(target);
                self.pending_nonce = Some(nonce);
                self.pending_sent_ms = Some(now_ms);
                Some(ProbeAction {
                    nonce,
                    probe_mtu: target,
                })
            }
            DplpmtudState::SearchComplete => {
                if self.effective_mtu >= self.cfg.max_mtu || now_ms < self.next_action_ms {
                    return None;
                }
                // 到达重探周期：清除旧上界，尝试向上搜索。
                self.upper_bound = None;
                self.state = DplpmtudState::Base;
                self.next_probe(now_ms)
            }
            DplpmtudState::Error => {
                if now_ms < self.next_action_ms {
                    return None;
                }
                self.upper_bound = None;
                self.state = DplpmtudState::Base;
                self.next_probe(now_ms)
            }
        }
    }

    /// 收到经过认证的探针应答时调用；严格校验 `nonce` 与 `probe_mtu`。
    pub fn on_probe_ack(&mut self, nonce: u64, probe_mtu: u16, now_ms: u64) -> bool {
        if self.pending_nonce != Some(nonce) || self.pending_mtu != Some(probe_mtu) {
            return false;
        }
        self.pending_nonce = None;
        self.pending_mtu = None;
        self.pending_sent_ms = None;
        self.probe_count = 0;

        let accepted_mtu = probe_mtu.clamp(self.key.addr_family.min_mtu(), self.cfg.max_mtu);
        if accepted_mtu > self.effective_mtu {
            self.effective_mtu = accepted_mtu;
        }
        if let Some(next_mtu) = self.next_candidate_above(self.effective_mtu) {
            self.state = DplpmtudState::Searching;
            self.pending_mtu = Some(next_mtu);
            self.next_action_ms = now_ms;
        } else {
            self.state = DplpmtudState::SearchComplete;
            self.next_action_ms = now_ms.saturating_add(self.cfg.reconfirm_interval_ms);
        }
        true
    }

    /// 处理在途探针超时（内置 `max_probes` 防抖与黑洞回退）。
    pub fn on_probe_timeout(&mut self, now_ms: u64) -> bool {
        let Some(failed_mtu) = self.pending_mtu else {
            return false;
        };
        self.pending_sent_ms = None;
        self.pending_nonce = None;

        if self.probe_count < self.cfg.max_probes {
            // 尚未达到连续超时阈值，保持 `Searching` 并等待重发。
            return false;
        }

        self.pending_mtu = None;
        self.probe_count = 0;

        if failed_mtu > self.effective_mtu {
            // 向上探索撞墙：锁定当前已确认的 `effective_mtu` 为可用最大值。
            self.upper_bound = Some(failed_mtu);
            self.state = DplpmtudState::SearchComplete;
            self.next_action_ms = now_ms.saturating_add(self.cfg.reconfirm_interval_ms);
        } else {
            // 保守基础值本身也失败：判定黑洞，立即回退并进入冷却。
            self.effective_mtu = self.prev_candidate_below(failed_mtu);
            self.upper_bound = Some(failed_mtu);
            self.state = DplpmtudState::Error;
            self.next_action_ms = now_ms.saturating_add(self.cfg.error_cooldown_ms);
            self.blackhole_fallbacks = self.blackhole_fallbacks.saturating_add(1);
        }
        true
    }

    /// 内核直接返回 `EMSGSIZE`（`WSAEMSGSIZE`）时立即回退并记录上界。
    pub fn on_emsgsize(&mut self, failed_mtu: u16, now_ms: u64) {
        self.pending_nonce = None;
        self.pending_mtu = None;
        self.pending_sent_ms = None;
        self.probe_count = 0;
        self.emsgsize_fallbacks = self.emsgsize_fallbacks.saturating_add(1);

        let fallback = self.prev_candidate_below(failed_mtu);
        self.upper_bound = Some(
            self.upper_bound
                .map_or(failed_mtu, |cur| cur.min(failed_mtu)),
        );
        let min_mtu = self.key.addr_family.min_mtu();
        // 严格 1280B 禁分片 IPv4 underlay：若升探值（如 1320）触发 EMSGSIZE 且尚未验证
        // 当前 `effective_mtu`（如 1280）本身能否通过，不得直接锁定 SearchComplete，
        // 而是立刻向下探测 `effective_mtu`；若它同样失败则会继续阶梯回退至 `MIN_PMTU_V4 (1200)`。
        if failed_mtu > self.effective_mtu
            && fallback == self.effective_mtu
            && self.effective_mtu > min_mtu
        {
            self.state = DplpmtudState::Searching;
            self.pending_mtu = Some(self.effective_mtu);
            self.next_action_ms = now_ms;
            return;
        }
        if fallback < self.effective_mtu {
            self.effective_mtu = fallback;
            // 尚未真正探测过 fallback（包括刚好落到 min_mtu 时）：先验证 fallback 可达性，
            // 只有 min_mtu 本身也失败（failed_mtu <= min_mtu）才进入 Error 冷却。
            if failed_mtu > min_mtu {
                self.state = DplpmtudState::Searching;
                self.pending_mtu = Some(fallback);
                self.next_action_ms = now_ms;
                return;
            }
        }
        self.state = if self.effective_mtu <= min_mtu && failed_mtu <= min_mtu {
            DplpmtudState::Error
        } else {
            DplpmtudState::SearchComplete
        };
        self.next_action_ms = now_ms.saturating_add(self.cfg.error_cooldown_ms);
    }

    /// 供 RPC / Doctor 诊断读取的只读快照。
    pub fn snapshot(&self) -> PmtuPeerSnapshot {
        PmtuPeerSnapshot {
            peer: self.key.peer,
            path_kind: self.key.path_kind,
            addr_family: self.key.addr_family,
            net_gen: self.key.net_gen,
            state: self.state,
            effective_mtu: self.effective_mtu,
            upper_bound: self.upper_bound,
            blackhole_fallbacks: self.blackhole_fallbacks,
            emsgsize_fallbacks: self.emsgsize_fallbacks,
        }
    }
}

/// 单对端 PMTU 快照。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PmtuPeerSnapshot {
    pub peer: NodeId,
    pub path_kind: PathKind,
    pub addr_family: AddrFamily,
    pub net_gen: u64,
    pub state: DplpmtudState,
    pub effective_mtu: u16,
    pub upper_bound: Option<u16>,
    pub blackhole_fallbacks: u64,
    pub emsgsize_fallbacks: u64,
}

/// 全节点共享的每对端 PMTU 管理表（数据面读取完全无锁：`ArcSwap`）。
pub struct PmtuTable {
    cfg: PmtuConfig,
    probe_key: [u8; 32],
    inner: StdMutex<HashMap<NodeId, DplpmtudMachine>>,
    /// 供数据面热路径零锁读取的每对端 `effective_mtu` 快照。
    effective_mtus: Arc<ArcSwap<HashMap<NodeId, u16>>>,
    ptb_injected: AtomicU64,
    mss_clamped: AtomicU64,
}

impl PmtuTable {
    pub fn new(cfg: PmtuConfig, probe_key: [u8; 32]) -> Self {
        Self {
            cfg,
            probe_key,
            inner: StdMutex::new(HashMap::new()),
            effective_mtus: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            ptb_injected: AtomicU64::new(0),
            mss_clamped: AtomicU64::new(0),
        }
    }

    pub fn probe_key(&self) -> &[u8; 32] {
        &self.probe_key
    }

    pub fn config(&self) -> PmtuConfig {
        self.cfg
    }

    /// 零锁共享快照句柄（供 `mobihop-dataplane` 热路径使用）。
    pub fn effective_mtus_handle(&self) -> Arc<ArcSwap<HashMap<NodeId, u16>>> {
        self.effective_mtus.clone()
    }

    /// 无锁读取某对端当前有效内层 MTU（未追踪时回退到 `cfg.max_mtu`）。
    #[inline]
    pub fn effective_mtu(&self, peer: NodeId) -> u16 {
        self.effective_mtus
            .load()
            .get(&peer)
            .copied()
            .unwrap_or(self.cfg.max_mtu)
    }

    fn publish_locked(&self, map: &HashMap<NodeId, DplpmtudMachine>) {
        let snap: HashMap<NodeId, u16> = map
            .iter()
            .map(|(peer, m)| (*peer, m.effective_mtu()))
            .collect();
        self.effective_mtus.store(Arc::new(snap));
    }

    /// 确保对端条目存在且匹配当前 `(path_kind, addr_family, net_gen)`；变化时自动复位。
    pub fn ensure_path(&self, key: PmtuKey) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let changed = match map.get_mut(&key.peer) {
            Some(m) if m.key() == key => false,
            Some(m) => {
                m.reset_for_path(key);
                true
            }
            None => {
                map.insert(key.peer, DplpmtudMachine::new(key, self.cfg));
                true
            }
        };
        if changed {
            self.publish_locked(&map);
        }
    }

    /// 移除已下线对端。
    pub fn remove_peer(&self, peer: NodeId) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.remove(&peer).is_some() {
            self.publish_locked(&map);
        }
    }

    /// 计算该对端下一次要发送的探针。
    pub fn next_probe(&self, peer: NodeId, now_ms: u64) -> Option<ProbeAction> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let m = map.get_mut(&peer)?;
        let before = m.effective_mtu();
        let action = m.next_probe(now_ms);
        if m.effective_mtu() != before {
            self.publish_locked(&map);
        }
        action
    }

    /// 处理经认证的 `MPMT` 应答。
    pub fn on_probe_ack(&self, peer: NodeId, nonce: u64, probe_mtu: u16, now_ms: u64) -> bool {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(m) = map.get_mut(&peer) else {
            return false;
        };
        let before = m.effective_mtu();
        let ok = m.on_probe_ack(nonce, probe_mtu, now_ms);
        if ok && m.effective_mtu() != before {
            self.publish_locked(&map);
        }
        ok
    }

    /// 处理内核 `EMSGSIZE` 发送错误。
    pub fn on_emsgsize(&self, peer: NodeId, failed_mtu: u16, now_ms: u64) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = map.get_mut(&peer) {
            m.on_emsgsize(failed_mtu, now_ms);
            self.publish_locked(&map);
        }
    }

    /// 扫描所有对端超时状态。
    pub fn check_timeouts(&self, now_ms: u64) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        for m in map.values_mut() {
            let before = m.effective_mtu();
            if m.pending_sent_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= self.cfg.probe_timeout_ms)
            {
                let _ = m.on_probe_timeout(now_ms);
                if m.effective_mtu() != before {
                    changed = true;
                }
            }
        }
        if changed {
            self.publish_locked(&map);
        }
    }

    pub fn record_ptb_injected(&self) {
        self.ptb_injected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn ptb_injected(&self) -> u64 {
        self.ptb_injected.load(Ordering::Relaxed)
    }

    pub fn record_mss_clamped(&self) {
        self.mss_clamped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn mss_clamped(&self) -> u64 {
        self.mss_clamped.load(Ordering::Relaxed)
    }

    /// 导出全部对端快照（按 `NodeId` 排序）。
    pub fn snapshots(&self) -> Vec<PmtuPeerSnapshot> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<PmtuPeerSnapshot> = map.values().map(DplpmtudMachine::snapshot).collect();
        out.sort_by_key(|s| s.peer.0);
        out
    }
}

// ---------------------------------------------------------------------------
// 认证 PMTU 探针线速编解码（复用 MessageType::UdpProbe = 0x08）
// ---------------------------------------------------------------------------

/// 解码后的 `MPMT` 探针载荷。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmtuProbeMsg {
    pub kind: u8,
    pub probe_mtu: u16,
    pub nonce: u64,
    pub mac: [u8; 16],
}

/// 由 `(network_id, psk)` 派生 PMTU 探针专用认证密钥（RFC 2104 HMAC-SHA256）。
pub fn derive_pmtu_probe_key(network_id: &[u8; 32], psk: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 49];
    msg[..17].copy_from_slice(b"mobihop-pmtu-key1");
    msg[17..].copy_from_slice(network_id);
    hmac_sha256(psk, &msg)
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn compute_probe_mac(
    key: &[u8; 32],
    kind: u8,
    probe_mtu: u16,
    nonce: u64,
    src: NodeId,
    dst: NodeId,
) -> [u8; 16] {
    let mut input = [0u8; 15 + 1 + 2 + 8 + 8 + 8];
    input[..15].copy_from_slice(b"mobihop-pmtu-v1");
    input[15] = kind;
    input[16..18].copy_from_slice(&probe_mtu.to_be_bytes());
    input[18..26].copy_from_slice(&nonce.to_be_bytes());
    input[26..34].copy_from_slice(&src.0);
    input[34..42].copy_from_slice(&dst.0);
    let full = hmac_sha256(key, &input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 判断 `UdpProbe` 载荷是否为 `MPMT` PMTU 探针。
#[inline]
pub fn is_pmtu_probe_payload(payload: &[u8]) -> bool {
    payload.len() >= PMTU_PROBE_HEADER_LEN && &payload[..4] == PMTU_MAGIC
}

/// 解码 `MPMT` 探针载荷；非 PMTU 探针或字段非法时返回 `None`。
pub fn decode_pmtu_probe(payload: &[u8]) -> Option<PmtuProbeMsg> {
    if !is_pmtu_probe_payload(payload) {
        return None;
    }
    let kind = payload[4];
    if kind != PMTU_KIND_REQUEST && kind != PMTU_KIND_REPLY {
        return None;
    }
    let probe_mtu = u16::from_be_bytes([payload[5], payload[6]]);
    if !(MIN_PMTU_V6..=MAX_PMTU).contains(&probe_mtu) {
        return None;
    }
    let nonce = u64::from_be_bytes(payload[7..15].try_into().ok()?);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&payload[15..31]);
    Some(PmtuProbeMsg {
        kind,
        probe_mtu,
        nonce,
        mac,
    })
}

/// 校验 `MPMT` 探针 MAC（恒定时间比较）。
pub fn verify_pmtu_probe(key: &[u8; 32], src: NodeId, dst: NodeId, msg: &PmtuProbeMsg) -> bool {
    let expected = compute_probe_mac(key, msg.kind, msg.probe_mtu, msg.nonce, src, dst);
    ct_eq_16(&expected, &msg.mac)
}

/// 编码满长度 `MPMT` 请求帧（线速载荷长度 `probe_mtu + AEAD_TAG_LEN <= MAX_FRAME`，
/// 与真实加密 `Data` 帧严格等长）。
pub fn encode_pmtu_probe_request(
    key: &[u8; 32],
    src: NodeId,
    dst: NodeId,
    probe_mtu: u16,
    nonce: u64,
) -> Option<Bytes> {
    if !(MIN_PMTU_V6..=MAX_PMTU).contains(&probe_mtu) {
        return None;
    }
    let payload_len = (probe_mtu as usize) + AEAD_TAG_LEN;
    if payload_len > MAX_FRAME {
        return None;
    }
    let mac = compute_probe_mac(key, PMTU_KIND_REQUEST, probe_mtu, nonce, src, dst);
    let mut payload = vec![0u8; payload_len];
    payload[..4].copy_from_slice(PMTU_MAGIC);
    payload[4] = PMTU_KIND_REQUEST;
    payload[5..7].copy_from_slice(&probe_mtu.to_be_bytes());
    payload[7..15].copy_from_slice(&nonce.to_be_bytes());
    payload[15..31].copy_from_slice(&mac);

    let header = Header::new(MessageType::UdpProbe, src, dst, nonce, payload.len() as u16);
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    encode_frame(&header, &payload, &mut frame).ok()?;
    Some(Bytes::from(frame))
}

/// 编码轻量 `MPMT` 应答帧（31B 载荷，避免非对称下行丢包误杀上行探测）。
pub fn encode_pmtu_probe_reply(
    key: &[u8; 32],
    src: NodeId,
    dst: NodeId,
    probe_mtu: u16,
    nonce: u64,
) -> Option<Bytes> {
    if !(MIN_PMTU_V6..=MAX_PMTU).contains(&probe_mtu) {
        return None;
    }
    let mac = compute_probe_mac(key, PMTU_KIND_REPLY, probe_mtu, nonce, src, dst);
    let mut payload = [0u8; PMTU_PROBE_HEADER_LEN];
    payload[..4].copy_from_slice(PMTU_MAGIC);
    payload[4] = PMTU_KIND_REPLY;
    payload[5..7].copy_from_slice(&probe_mtu.to_be_bytes());
    payload[7..15].copy_from_slice(&nonce.to_be_bytes());
    payload[15..31].copy_from_slice(&mac);

    let header = Header::new(MessageType::UdpProbe, src, dst, nonce, payload.len() as u16);
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    encode_frame(&header, &payload, &mut frame).ok()?;
    Some(Bytes::from(frame))
}

// ---------------------------------------------------------------------------
// OS Don't Fragment (DF) Socket Option 辅助
// ---------------------------------------------------------------------------

/// 尝试在 UDP socket 上启用 OS 级 DF（Don't Fragment），使超限探测帧触发内核 `EMSGSIZE`。
///
/// 不支持的平台或内核返回错误时由调用方降级记录 debug 日志，不阻塞节点启动。
#[cfg(target_os = "linux")]
pub fn set_dont_fragment(socket: &tokio::net::UdpSocket, is_ipv6: bool) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = socket.as_raw_fd();
    let v4_val: libc::c_int = libc::IP_PMTUDISC_DO;
    let rc_v4 = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            (&v4_val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if !is_ipv6 {
        return if rc_v4 == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
    }
    let v6_val: libc::c_int = libc::IPV6_PMTUDISC_DO;
    let rc_v6 = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            (&v6_val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc_v6 == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
pub fn set_dont_fragment(socket: &tokio::net::UdpSocket, is_ipv6: bool) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // macOS SDK 常量：IP_DONTFRAG = 28 (IPPROTO_IP=0), IPV6_DONTFRAG = 62 (IPPROTO_IPV6=41)。
    const IP_DONTFRAG: libc::c_int = 28;
    const IPV6_DONTFRAG: libc::c_int = 62;
    let fd = socket.as_raw_fd();
    let val: libc::c_int = 1;
    let rc = if is_ipv6 {
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IPV6_DONTFRAG,
                (&val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        }
    } else {
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                IP_DONTFRAG,
                (&val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub fn set_dont_fragment(socket: &tokio::net::UdpSocket, is_ipv6: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, IP_DONTFRAGMENT, SOCKET,
    };
    let s = socket.as_raw_socket() as SOCKET;
    let val: i32 = 1;
    let (level, opt) = if is_ipv6 {
        (IPPROTO_IPV6, IPV6_DONTFRAG)
    } else {
        (IPPROTO_IP, IP_DONTFRAGMENT)
    };
    let rc = unsafe {
        setsockopt(
            s,
            level,
            opt,
            (&val as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn set_dont_fragment(_socket: &tokio::net::UdpSocket, _is_ipv6: bool) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(peer: u8, path_kind: PathKind, addr_family: AddrFamily, net_gen: u64) -> PmtuKey {
        PmtuKey {
            peer: NodeId([peer; 8]),
            path_kind,
            addr_family,
            net_gen,
        }
    }

    #[test]
    fn dplpmtud_steps_up_to_max_and_completes() {
        let mut m = DplpmtudMachine::new(
            key(1, PathKind::Direct, AddrFamily::V6, 1),
            PmtuConfig::default(),
        );
        assert_eq!(m.state(), DplpmtudState::Base);
        assert_eq!(m.effective_mtu(), BASE_PMTU_V6);

        let mut now = 1_000u64;
        for expected in [1240u16, 1280, 1320, 1360, 1384] {
            let act = m.next_probe(now).expect("应发起升档探针");
            assert_eq!(act.probe_mtu, expected);
            assert_eq!(m.state(), DplpmtudState::Searching);
            // 错误 nonce 必须被拒绝
            assert!(!m.on_probe_ack(act.nonce ^ 1, act.probe_mtu, now + 10));
            // 错误 mtu 必须被拒绝
            assert!(!m.on_probe_ack(act.nonce, expected - 40, now + 10));
            // 合法确认推进有效 MTU
            assert!(m.on_probe_ack(act.nonce, act.probe_mtu, now + 20));
            assert_eq!(m.effective_mtu(), expected);
            now += 100;
        }
        assert_eq!(m.state(), DplpmtudState::SearchComplete);
        assert!(m.next_probe(now + 100).is_none());
    }

    #[test]
    fn dplpmtud_debounces_single_loss_and_caps_at_upper_bound() {
        let mut m = DplpmtudMachine::new(
            key(2, PathKind::Direct, AddrFamily::V4, 1),
            PmtuConfig::default(),
        );
        let mut now = 0u64;
        let p1 = m.next_probe(now).unwrap();
        assert_eq!(p1.probe_mtu, 1320);
        // 丢 1 次不应退出 Searching
        now += DEFAULT_PROBE_TIMEOUT_MS + 1;
        let p2 = m.next_probe(now).unwrap();
        assert_eq!(p2.probe_mtu, 1320);
        assert_eq!(m.state(), DplpmtudState::Searching);
        // 丢 2 次仍重探
        now += DEFAULT_PROBE_TIMEOUT_MS + 1;
        let p3 = m.next_probe(now).unwrap();
        assert_eq!(p3.probe_mtu, 1320);
        // 连续 3 次超时：锁定在 1280，记录 upper_bound = 1320
        now += DEFAULT_PROBE_TIMEOUT_MS + 1;
        assert!(m.next_probe(now).is_none());
        assert_eq!(m.state(), DplpmtudState::SearchComplete);
        assert_eq!(m.effective_mtu(), BASE_PMTU_V4);
        assert_eq!(m.upper_bound(), Some(1320));
    }

    #[test]
    fn dplpmtud_emsgsize_and_path_reset_work() {
        let k1 = key(3, PathKind::Direct, AddrFamily::V6, 1);
        let mut m = DplpmtudMachine::new(k1, PmtuConfig::default());
        m.on_emsgsize(1200, 500);
        assert_eq!(m.effective_mtu(), MIN_PMTU_V6);
        assert_eq!(m.emsgsize_fallbacks(), 1);
        assert_eq!(m.state(), DplpmtudState::Searching);

        // 先探测下限 MIN_PMTU_V6，下限本身也失败才进入 Error 冷却
        let p_min = m.next_probe(500).unwrap();
        assert_eq!(p_min.probe_mtu, MIN_PMTU_V6);
        m.on_emsgsize(MIN_PMTU_V6, 510);
        assert_eq!(m.state(), DplpmtudState::Error);
        assert_eq!(m.emsgsize_fallbacks(), 2);

        // 冷却期内不再发探针
        assert!(m.next_probe(1_000).is_none());
        // 网络代次变化立即复位回保守值并允许重新探测
        m.reset_for_path(key(3, PathKind::Direct, AddrFamily::V6, 2));
        assert_eq!(m.state(), DplpmtudState::Base);
        assert_eq!(m.effective_mtu(), BASE_PMTU_V6);
        assert!(m.next_probe(1_000).is_some());
    }

    #[test]
    fn authenticated_probe_roundtrip_and_forgery_rejection() {
        let k_ok = derive_pmtu_probe_key(&[0x11; 32], &[0x22; 32]);
        let k_bad = derive_pmtu_probe_key(&[0x11; 32], &[0x33; 32]);
        let a = NodeId([1; 8]);
        let b = NodeId([2; 8]);

        let req = encode_pmtu_probe_request(&k_ok, a, b, 1360, 42).unwrap();
        let (hdr, payload) = mobihop_proto::decode_frame_exact(&req).unwrap();
        assert_eq!(hdr.msg_type, MessageType::UdpProbe);
        assert_eq!(payload.len(), 1360 + AEAD_TAG_LEN);

        let decoded = decode_pmtu_probe(payload).unwrap();
        assert_eq!(decoded.kind, PMTU_KIND_REQUEST);
        assert_eq!(decoded.probe_mtu, 1360);
        assert_eq!(decoded.nonce, 42);
        assert!(verify_pmtu_probe(&k_ok, a, b, &decoded));
        assert!(!verify_pmtu_probe(&k_bad, a, b, &decoded));
        assert!(!verify_pmtu_probe(&k_ok, b, a, &decoded));

        let rep = encode_pmtu_probe_reply(&k_ok, b, a, 1360, 42).unwrap();
        let (_, rpl) = mobihop_proto::decode_frame_exact(&rep).unwrap();
        assert_eq!(rpl.len(), PMTU_PROBE_HEADER_LEN);
        let drep = decode_pmtu_probe(rpl).unwrap();
        assert_eq!(drep.kind, PMTU_KIND_REPLY);
        assert!(verify_pmtu_probe(&k_ok, b, a, &drep));

        // 越界 MTU 拒绝编码/解码
        assert!(encode_pmtu_probe_request(&k_ok, a, b, 1385, 1).is_none());
        assert!(encode_pmtu_probe_request(&k_ok, a, b, 1000, 1).is_none());
        assert!(decode_pmtu_probe(&[0x82, 0xaa, 0x00]).is_none());
    }

    #[test]
    fn pmtu_table_isolates_peers_with_lock_free_snapshot() {
        let key = derive_pmtu_probe_key(&[1; 32], &[2; 32]);
        let table = PmtuTable::new(PmtuConfig::default(), key);
        let p_ok = NodeId([0x10; 8]);
        let p_small = NodeId([0x20; 8]);

        table.ensure_path(PmtuKey {
            peer: p_ok,
            path_kind: PathKind::Direct,
            addr_family: AddrFamily::V4,
            net_gen: 1,
        });
        table.ensure_path(PmtuKey {
            peer: p_small,
            path_kind: PathKind::Direct,
            addr_family: AddrFamily::V6,
            net_gen: 1,
        });

        let act = table.next_probe(p_ok, 100).unwrap();
        assert!(table.on_probe_ack(p_ok, act.nonce, act.probe_mtu, 120));
        table.on_emsgsize(p_small, 1200, 120);

        assert_eq!(table.effective_mtu(p_ok), 1320);
        assert_eq!(table.effective_mtu(p_small), MIN_PMTU_V6);
        assert_eq!(table.snapshots().len(), 2);
    }

    #[test]
    fn dplpmtud_v4_steps_down_to_1200_on_strict_1280_underlay() {
        let mut m = DplpmtudMachine::new(
            key(7, PathKind::Direct, AddrFamily::V4, 1),
            PmtuConfig::default(),
        );
        assert_eq!(m.effective_mtu(), BASE_PMTU_V4);
        let p1 = m.next_probe(0).unwrap();
        assert_eq!(p1.probe_mtu, 1320);

        // 1320 撞 EMSGSIZE → 不得误锁在未经确认的 1280，应立刻探测 1280。
        m.on_emsgsize(1320, 10);
        assert_eq!(m.state(), DplpmtudState::Searching);
        let p2 = m.next_probe(10).unwrap();
        assert_eq!(p2.probe_mtu, 1280);

        // 1280（外层 1356B）继续撞 EMSGSIZE → 降到 1240（外层 1316B）并立即验证。
        m.on_emsgsize(1280, 20);
        assert_eq!(m.effective_mtu(), 1240);
        let p3 = m.next_probe(20).unwrap();
        assert_eq!(p3.probe_mtu, 1240);

        // 1240 仍撞 EMSGSIZE → 落到 MIN_PMTU_V4 (1200，外层 1276B <= 1280B) 并立即探测 1200。
        m.on_emsgsize(1240, 30);
        assert_eq!(m.effective_mtu(), MIN_PMTU_V4);
        assert_eq!(m.state(), DplpmtudState::Searching);
        let p4 = m.next_probe(30).unwrap();
        assert_eq!(p4.probe_mtu, MIN_PMTU_V4);
        // 1200 收到确认后直接收敛到 SearchComplete，不得再按 1B 步长重探 1239。
        assert!(m.on_probe_ack(p4.nonce, MIN_PMTU_V4, 40));
        assert_eq!(m.effective_mtu(), MIN_PMTU_V4);
        assert_eq!(m.state(), DplpmtudState::SearchComplete);
        assert!(m.next_probe(50).is_none());
    }
}
