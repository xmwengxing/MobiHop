//! M4：NAT 穿透内存模拟、候选收集（STUN-lite）与连接状态机。
//!
//! 本模块提供内存模拟传输在 NAT 维度的扩展：
//! 以**包级语义**模拟 RFC 4787 的映射/过滤行为组合（NAT1–NAT4），确定性复现同步打洞
//! 的成功与失败，并驱动显式连接状态机完成「中继 → 直连」升级与失败回滚。
//!
//! **口径声明**：本模块产出的是**内存模拟**结论，用于单元/场景测试与矩阵推演，
//! 不等价于真实 NAT 设备上的直连成功率。
//! 洁净室：仅依据 RFC 4787（NAT 行为术语）与 RFC 8445（候选优先级）公开概念全新设计。

use std::collections::HashMap;
use std::net::SocketAddr;

use mobihop_proto::{
    Candidate, CandidateAddr, CandidateKind, PunchMessage, PRIORITY_HOST, PRIORITY_REFLEXIVE,
    PRIORITY_RELAYED,
};

// ---------------------------------------------------------------------------
// 1. NAT 行为模型（RFC 4787）
// ---------------------------------------------------------------------------

/// NAT 映射行为：内网端点 → 外部端口的分配策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingBehavior {
    /// 端点无关（EIM / Cone）：对不同目的复用同一外部端口。
    EndpointIndependent,
    /// 地址相关（ADM）：按目的 IP 分配外部端口。
    AddressDependent,
    /// 地址与端口相关（APDM / 对称 NAT）：按目的 IP:端口分配外部端口。
    AddressAndPortDependent,
}

/// NAT 过滤行为：外部主机发入时的放行策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilteringBehavior {
    /// 端点无关（EIF / Full Cone）：任意外部主机可发入已建立的映射。
    EndpointIndependent,
    /// 地址相关（ADF / Restricted Cone）：仅已发送过的目的 IP 可发入（端口不限）。
    AddressDependent,
    /// 地址与端口相关（APDF / Port-Restricted & Symmetric）：仅已发送过的目的 IP:端口可发入。
    AddressAndPortDependent,
}

/// NAT 画像（映射 × 过滤）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatProfile {
    pub mapping: MappingBehavior,
    pub filtering: FilteringBehavior,
}

impl NatProfile {
    pub const fn new(mapping: MappingBehavior, filtering: FilteringBehavior) -> Self {
        Self { mapping, filtering }
    }

    /// NAT1：Full Cone。
    pub const fn full_cone() -> Self {
        Self::new(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::EndpointIndependent,
        )
    }

    /// NAT2：Restricted Cone。
    pub const fn restricted_cone() -> Self {
        Self::new(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::AddressDependent,
        )
    }

    /// NAT3：Port-Restricted Cone。
    pub const fn port_restricted_cone() -> Self {
        Self::new(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::AddressAndPortDependent,
        )
    }

    /// NAT4：Symmetric。
    pub const fn symmetric() -> Self {
        Self::new(
            MappingBehavior::AddressAndPortDependent,
            FilteringBehavior::AddressAndPortDependent,
        )
    }

    pub const fn is_symmetric(self) -> bool {
        matches!(self.mapping, MappingBehavior::AddressAndPortDependent)
    }

    pub const fn name(self) -> &'static str {
        match (self.mapping, self.filtering) {
            (MappingBehavior::EndpointIndependent, FilteringBehavior::EndpointIndependent) => {
                "NAT1(FullCone)"
            }
            (MappingBehavior::EndpointIndependent, FilteringBehavior::AddressDependent) => {
                "NAT2(Restricted)"
            }
            (MappingBehavior::EndpointIndependent, FilteringBehavior::AddressAndPortDependent) => {
                "NAT3(PortRestricted)"
            }
            (
                MappingBehavior::AddressAndPortDependent,
                FilteringBehavior::AddressAndPortDependent,
            ) => "NAT4(Symmetric)",
            (MappingBehavior::AddressAndPortDependent, _) => "NAT4(APDM-custom)",
            (MappingBehavior::AddressDependent, _) => "ADM-custom",
        }
    }
}

/// 标准 NAT1–NAT4 组合（供矩阵测试遍历）。
pub const NAT_PROFILES: [NatProfile; 4] = [
    NatProfile::full_cone(),
    NatProfile::restricted_cone(),
    NatProfile::port_restricted_cone(),
    NatProfile::symmetric(),
];

/// 映射键：按映射行为决定哪些维度参与哈希。
///
/// - EIM：仅 `private_port`（`dest_host` 为空、`dest_port` 为 0）
/// - ADM：`(private_port, dest_host)`
/// - APDM：`(private_port, dest_host, dest_port)`
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MappingKey {
    private_port: u16,
    dest_host: Vec<u8>,
    dest_port: u16,
}

/// 单台 NAT 设备的内存模型（包级语义，非查表结论）。
pub struct NatDevice {
    profile: NatProfile,
    /// NAT 公网基地址（IP 固定，端口由映射分配）。
    public_base: CandidateAddr,
    /// 映射键 → 分配的外部端口。
    mappings: HashMap<MappingKey, u16>,
    /// 外部端口 → 内网端口（入站交付用）。
    reverse: HashMap<u16, u16>,
    /// 出站建立的过滤许可 `(目的主机字节, 目的端口)`；端口 0 表示「该主机任意端口」。
    permissions: Vec<(Vec<u8>, u16)>,
    next_port: u16,
}

impl NatDevice {
    pub fn new(profile: NatProfile, public_base: CandidateAddr) -> Self {
        Self {
            profile,
            public_base,
            mappings: HashMap::new(),
            reverse: HashMap::new(),
            permissions: Vec::new(),
            next_port: 40000,
        }
    }

    pub fn profile(&self) -> NatProfile {
        self.profile
    }

    fn mapping_key(&self, private: CandidateAddr, dest: CandidateAddr) -> MappingKey {
        let (dest_host, dest_port) = match self.profile.mapping {
            MappingBehavior::EndpointIndependent => (Vec::new(), 0),
            MappingBehavior::AddressDependent => (dest.host_bytes(), 0),
            MappingBehavior::AddressAndPortDependent => (dest.host_bytes(), dest.port()),
        };
        MappingKey {
            private_port: private.port(),
            dest_host,
            dest_port,
        }
    }

    /// 一次出站：为 `(内网端点, 目的)` 分配/复用外部端口，并记录过滤许可。
    /// 返回可供对端看到的外部（反射）地址。
    pub fn outbound(&mut self, private: CandidateAddr, dest: CandidateAddr) -> CandidateAddr {
        let key = self.mapping_key(private, dest);
        let ext_port = match self.mappings.get(&key) {
            Some(port) => *port,
            None => {
                let port = self.next_port;
                self.next_port = self.next_port.wrapping_add(1);
                self.mappings.insert(key.clone(), port);
                self.reverse.insert(port, private.port());
                port
            }
        };
        // 出站创建过滤许可：ADF 用端口通配（0），APDF 记录精确端口，EIF 无需许可。
        // 许可只需存在性，重复 push 会让 `permissions` 随包数无限增长（长跑泄漏），
        // 而 ADF 恒为 `(host, 0)`、APDF 为 `(host, port)`，查表去重即可。
        let permit = match self.profile.filtering {
            FilteringBehavior::EndpointIndependent => None,
            FilteringBehavior::AddressDependent => Some((dest.host_bytes(), 0)),
            FilteringBehavior::AddressAndPortDependent => Some((dest.host_bytes(), dest.port())),
        };
        if let Some(permit) = permit {
            if !self.permissions.contains(&permit) {
                self.permissions.push(permit);
            }
        }
        self.public_base.with_port(ext_port)
    }

    /// 一次入站：外部 `from` 发往 `to_external_port`。返回可交付的内网端口，否则 None（丢弃）。
    pub fn inbound(&self, from: CandidateAddr, to_external_port: u16) -> Option<u16> {
        let private_port = *self.reverse.get(&to_external_port)?;
        let allowed = match self.profile.filtering {
            FilteringBehavior::EndpointIndependent => true,
            FilteringBehavior::AddressDependent => {
                // 主机字节只取一次，避免在许可列表里逐条分配。
                let from_host = from.host_bytes();
                self.permissions
                    .iter()
                    .any(|(host, _)| host.as_slice() == from_host.as_slice())
            }
            FilteringBehavior::AddressAndPortDependent => {
                let from_host = from.host_bytes();
                self.permissions.iter().any(|(host, port)| {
                    host.as_slice() == from_host.as_slice() && *port == from.port()
                })
            }
        };
        allowed.then_some(private_port)
    }
}

// ---------------------------------------------------------------------------
// 2. 候选收集（STUN-lite）
// ---------------------------------------------------------------------------

/// 构造 STUN-lite 查询消息。
pub fn stun_query(nonce: u64) -> PunchMessage {
    PunchMessage::StunQuery { nonce }
}

/// 候选收集器：聚合 Host / ServerReflexive / Relayed 候选，按优先级降序输出。
#[derive(Clone, Debug, Default)]
pub struct CandidateCollector {
    candidates: Vec<Candidate>,
}

impl CandidateCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// 由本机接口地址构造 Host 候选。
    pub fn from_hosts<I: IntoIterator<Item = SocketAddr>>(hosts: I) -> Self {
        let candidates = hosts
            .into_iter()
            .map(|addr| Candidate::new(CandidateAddr::from(addr), CandidateKind::Host))
            .collect();
        Self { candidates }
    }

    /// 处理 STUN-lite 应答：nonce 匹配才接受反射地址（防串扰/重放）。
    pub fn on_stun_response(&mut self, expected_nonce: u64, msg: &PunchMessage) -> bool {
        if let PunchMessage::StunResponse { nonce, reflexive } = msg {
            if *nonce == expected_nonce {
                self.candidates
                    .push(Candidate::new(*reflexive, CandidateKind::ServerReflexive));
                return true;
            }
        }
        false
    }

    /// 加入中继候选。
    pub fn add_relayed(&mut self, addr: CandidateAddr) {
        self.candidates
            .push(Candidate::new(addr, CandidateKind::Relayed));
    }

    /// 手工加入对端候选（经中继交换得到）。
    pub fn add_peer_candidate(&mut self, addr: CandidateAddr) {
        self.candidates
            .push(Candidate::new(addr, CandidateKind::ServerReflexive));
    }

    /// 候选数量。
    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// 按优先级降序（Host > Reflexive > Relayed）返回候选，体现「直连优先」。
    pub fn candidates(&self) -> Vec<Candidate> {
        let mut out = self.candidates.clone();
        out.sort_by_key(|c| std::cmp::Reverse(c.priority));
        out
    }
}

/// 候选优先级常量再导出（便于上层策略使用）。
pub const PRIORITIES: (u32, u32, u32) = (PRIORITY_HOST, PRIORITY_REFLEXIVE, PRIORITY_RELAYED);

// ---------------------------------------------------------------------------
// 3. 连接状态机（先探测后切换 / 失败回滚 / 滞回防抖）
// ---------------------------------------------------------------------------

/// 连接状态（综合计划 §6.5）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    Disconnected,
    Discovering,
    Connecting,
    Relay,
    Direct,
    Degraded,
    Reconnecting,
}

/// 状态机事件（显式、可测）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnEvent {
    StartDiscovery,
    CandidatesCollected {
        count: usize,
    },
    /// 直连探测已被对端确认（「先探测后切换」的凭据）。
    PunchValidated,
    /// 打洞失败/超时（携带模型化时刻，用于滞回冷却）。
    PunchFailed {
        now_ms: u64,
    },
    /// 直连链路失效。
    DirectLinkLost,
    /// 中继路径恢复（回滚目标）。
    RelayRestored,
    /// 重连超时。
    ReconnectTimeout,
}

/// 显式连接状态机。
///
/// 纪律（综合计划 §3.6 / §6.5）：
/// - **先探测后切换**：只有 `PunchValidated` 才进入 `Direct`，绝不在探测成功前切换；
/// - **失败回滚**：`PunchFailed` 保持/回到 `Relay`，`DirectLinkLost` 经 `Degraded` 回滚中继；
/// - **滞回防抖**：失败后 `punch_cooldown_ms` 内 `punch_allowed` 为 false，抑制反复打洞。
#[derive(Clone, Debug)]
pub struct ConnectionStateMachine {
    state: ConnState,
    punch_cooldown_ms: u64,
    /// 上次打洞失败时刻；`None` 表示尚未失败过（初始即允许打洞）。
    last_failure_ms: Option<u64>,
    /// 切换原因日志（观测 / 审计，M6 Path Manager 复用）。
    pub switch_log: Vec<&'static str>,
}

impl Default for ConnectionStateMachine {
    fn default() -> Self {
        Self::new(500)
    }
}

impl ConnectionStateMachine {
    pub fn new(punch_cooldown_ms: u64) -> Self {
        Self {
            state: ConnState::Disconnected,
            punch_cooldown_ms,
            last_failure_ms: None,
            switch_log: Vec::new(),
        }
    }

    pub fn state(&self) -> ConnState {
        self.state
    }

    /// 滞回防抖：距离上次失败是否已达冷却期。
    pub fn punch_allowed(&self, now_ms: u64) -> bool {
        match self.last_failure_ms {
            None => true,
            Some(t) => now_ms.saturating_sub(t) >= self.punch_cooldown_ms,
        }
    }

    pub fn cooldown_ms(&self) -> u64 {
        self.punch_cooldown_ms
    }

    fn transition(&mut self, to: ConnState, reason: &'static str) {
        self.state = to;
        self.switch_log.push(reason);
    }

    /// 投递事件，推进状态机。
    pub fn on(&mut self, event: ConnEvent) {
        match (self.state, event) {
            (_, ConnEvent::StartDiscovery) => {
                self.transition(ConnState::Discovering, "开始候选发现/重探测");
            }
            (ConnState::Discovering, ConnEvent::CandidatesCollected { count }) if count > 0 => {
                self.transition(ConnState::Connecting, "候选就绪，进入同步打洞");
            }
            (ConnState::Discovering, ConnEvent::CandidatesCollected { count: 0 }) => {
                self.transition(ConnState::Relay, "无可用候选，中继兜底");
            }
            (ConnState::Connecting | ConnState::Reconnecting, ConnEvent::PunchValidated) => {
                self.transition(ConnState::Direct, "直连探测已验证：中继→直连升级");
            }
            (
                ConnState::Connecting | ConnState::Reconnecting,
                ConnEvent::PunchFailed { now_ms },
            ) => {
                self.last_failure_ms = Some(now_ms);
                self.transition(ConnState::Relay, "打洞失败：保持/回退中继");
            }
            (ConnState::Direct, ConnEvent::DirectLinkLost) => {
                self.transition(ConnState::Degraded, "直连失效：进入降级");
            }
            (ConnState::Degraded, ConnEvent::ReconnectTimeout) => {
                self.transition(ConnState::Reconnecting, "重连超时：进入重连");
            }
            (ConnState::Degraded | ConnState::Reconnecting, ConnEvent::RelayRestored) => {
                self.transition(ConnState::Relay, "回滚到中继");
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// 4. 内存 NAT 实验室：同步打洞 + 中继兜底 + 中继→直连升级
// ---------------------------------------------------------------------------

/// 一次打洞的确定性结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PunchOutcome {
    /// 是否建立直连（双向验证通过）。
    pub direct: bool,
    /// 中继路径是否始终可用（强制兜底）。
    pub relay_available: bool,
    /// 完成的信号往返轮数。
    pub rounds: u32,
    /// 模型化总耗时（毫秒；由每跳延迟推算，非真实墙钟）。
    pub elapsed_ms: u64,
    /// 最终连接状态。
    pub state: ConnState,
    /// A 侧聚合到的候选数。
    pub a_candidate_count: usize,
    /// B 侧聚合到的候选数。
    pub b_candidate_count: usize,
    /// 切换原因日志。
    pub switch_log: Vec<&'static str>,
}

/// 内存 NAT 实验室：A（nat_a）与 B（nat_b）经公网中继 R 做同步打洞。
pub struct NatLab {
    a: NatDevice,
    b: NatDevice,
    relay: CandidateAddr,
    a_private: CandidateAddr,
    b_private: CandidateAddr,
    per_hop_ms: u64,
    a_collector: CandidateCollector,
    b_collector: CandidateCollector,
}

impl NatLab {
    pub fn new(a_profile: NatProfile, b_profile: NatProfile, per_hop_ms: u64) -> Self {
        let v4 = |ip: [u8; 4], port: u16| CandidateAddr::V4 { ip, port };
        Self {
            a: NatDevice::new(a_profile, v4([203, 0, 113, 1], 0)),
            b: NatDevice::new(b_profile, v4([203, 0, 113, 2], 0)),
            relay: v4([198, 51, 100, 1], 3478),
            a_private: v4([10, 0, 0, 1], 41000),
            b_private: v4([10, 0, 0, 2], 42000),
            per_hop_ms,
            a_collector: CandidateCollector::new(),
            b_collector: CandidateCollector::new(),
        }
    }

    pub fn a_profile(&self) -> NatProfile {
        self.a.profile()
    }

    pub fn b_profile(&self) -> NatProfile {
        self.b.profile()
    }

    /// 运行完整流程：注册/发现 → 经中继交换候选 → 同步打洞 → 双向验证 → 状态机切换。
    pub fn run(&mut self) -> PunchOutcome {
        let mut sm = ConnectionStateMachine::new(500);
        sm.on(ConnEvent::StartDiscovery);
        let mut rounds = 0u32;
        let mut elapsed = 0u64;

        // --- Phase 1：注册（A→R、B→R），中继回送反射地址（STUN-lite）---
        let a_ext_reg = self.a.outbound(self.a_private, self.relay);
        let b_ext_reg = self.b.outbound(self.b_private, self.relay);
        let nonce_a = 0xA1A1;
        let nonce_b = 0xB2B2;
        self.a_collector.on_stun_response(
            nonce_a,
            &PunchMessage::StunResponse {
                nonce: nonce_a,
                reflexive: a_ext_reg,
            },
        );
        self.b_collector.on_stun_response(
            nonce_b,
            &PunchMessage::StunResponse {
                nonce: nonce_b,
                reflexive: b_ext_reg,
            },
        );
        self.a_collector.add_relayed(self.relay);
        self.b_collector.add_relayed(self.relay);
        rounds += 1;
        elapsed += 2 * self.per_hop_ms; // 出站到 R + 反射地址应答
        sm.on(ConnEvent::CandidatesCollected {
            count: self.a_collector.len(),
        });

        // --- Phase 2：经中继交换 PunchRequest / PunchReply，双方获得对端候选 ---
        self.a_collector.add_peer_candidate(b_ext_reg);
        self.b_collector.add_peer_candidate(a_ext_reg);
        rounds += 1;
        elapsed += 2 * self.per_hop_ms; // R 转发一来一回

        // --- Phase 3：同步打洞（同一窗口双方同时发 PunchProbe）---
        // 关键：双方出站先于双方入站判定，还原「同时打洞」——出站创建过滤许可，
        // 使对端的入站探测得以放行；APDM 侧会为新目的分配新外部端口，从而被 APDF 拒绝。
        let a_ext_punch = self.a.outbound(self.a_private, b_ext_reg);
        let b_ext_punch = self.b.outbound(self.b_private, a_ext_reg);
        let a_probe_delivered = self.b.inbound(a_ext_punch, b_ext_reg.port()).is_some();
        let b_probe_delivered = self.a.inbound(b_ext_punch, a_ext_reg.port()).is_some();
        rounds += 1;
        elapsed += self.per_hop_ms;

        // --- Phase 4：双向验证（先探测后切换的凭据）---
        // 仅当双方都收到探测、彼此学到对方真实源地址后，才验证直连双向可用。
        let direct = if a_probe_delivered && b_probe_delivered {
            let a_to_b = self.a.outbound(self.a_private, b_ext_punch);
            let b_to_a = self.b.outbound(self.b_private, a_ext_punch);
            let forward = self.b.inbound(a_to_b, b_ext_punch.port()).is_some();
            let backward = self.a.inbound(b_to_a, a_ext_punch.port()).is_some();
            rounds += 1;
            elapsed += self.per_hop_ms;
            forward && backward
        } else {
            false
        };

        if direct {
            sm.on(ConnEvent::PunchValidated);
        } else {
            sm.on(ConnEvent::PunchFailed { now_ms: elapsed });
        }

        PunchOutcome {
            direct,
            relay_available: true, // 中继路径在全部场景下均可用（强制兜底）
            rounds,
            elapsed_ms: elapsed,
            state: sm.state(),
            a_candidate_count: self.a_collector.len(),
            b_candidate_count: self.b_collector.len(),
            switch_log: sm.switch_log.clone(),
        }
    }
}
