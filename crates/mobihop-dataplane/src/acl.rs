//! M7：数据面 ACL 真实执行（版本化签名策略）。
//!
//! 综合计划 §3.10 / §9 要求「版本化签名 ACL 下发并在数据面钩子**真实执行**」。
//! 本模块：
//! - 只接受「验签通过 + `network_id` 匹配 + version 严格递增」的 [`SignedAcl`]；
//! - 从解密后的 IP 包解析源/目的 IP、L4 协议与端口（只读头部，不做完整协议栈）；
//! - 规则按 `priority` 升序，首条命中即裁决；无命中走 `default_action`；
//! - **没有安装 ACL 时直通**（M0–M6 兼容），一旦安装则真实丢弃 Deny 包并计数，
//!   绝不是「只在界面展示」。
//!
//! 中继节点不解密载荷，因此 ACL 只在隧道两端（E2E 会话解密后）执行。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use mobihop_crypto::identity::IdentityPublicKey;
use mobihop_crypto::verify_acl;
use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, NodeId, SignedAcl};

/// ACL 安装/校验错误。
#[derive(Debug, thiserror::Error)]
pub enum AclError {
    #[error("acl signature invalid")]
    BadSignature,
    /// P0-1：未固定控制面签发公钥（或消息签发者不是本机信任锚中的控制面）。
    #[error("acl issuer is not the pinned trusted issuer")]
    UntrustedIssuer,
    #[error("acl network_id mismatch")]
    NetworkMismatch,
    #[error("acl version {got} is not newer than {current}")]
    StaleVersion { got: u64, current: u64 },
    /// **本地授权上限**拒绝（P5.1）：控制面下发的策略超出了本机允许的上限。
    ///
    /// 用于缓解「控制面被攻陷 ⇒ 可签发任意合法 ACL」的风险：节点保留上一版策略，
    /// 不会因控制面被接管而变成「全放行」。
    #[error("acl exceeds local ceiling: {0}")]
    ExceedsLocalCeiling(String),
}

/// **本地授权上限**（P5.1 的「控制面被攻陷」技术缓解）。
///
/// 语义：控制面仍是策略权威（签名合法即视为授权），但**节点可以声明自己的底线**，
/// 超出底线的策略一律**拒绝安装并保留上一版**。三项检查都可独立关闭，便于分阶段落地：
/// - `forbid_any_allow`：禁止 `protocol: Any` + `action: Allow` 规则（默认 **开**）。
///   这种规则等价于"放行全部已知协议"，一旦被攻陷的控制面下发，节点即成开放转发器。
/// - `require_default_deny`：要求 `default_action == Deny`（默认 **关**，避免破坏既有部署）。
/// - `max_allow_rules`：Allow 规则数量上限（`None` = 不限）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AclCeiling {
    pub forbid_any_allow: bool,
    pub require_default_deny: bool,
    pub max_allow_rules: Option<usize>,
}

impl AclCeiling {
    /// 不做任何检查（保持 `install` / `install_authoritative` 的既有语义与测试）。
    pub const PERMISSIVE: Self = Self {
        forbid_any_allow: false,
        require_default_deny: false,
        max_allow_rules: None,
    };

    /// 推荐默认（节点未显式配置时使用）：只禁止 `Any`-Allow。
    pub const RECOMMENDED: Self = Self {
        forbid_any_allow: true,
        require_default_deny: false,
        max_allow_rules: None,
    };

    /// 按上限校验一份（**已验签**的）策略；违反返回 [`AclError::ExceedsLocalCeiling`]。
    pub fn check(&self, acl: &SignedAcl) -> Result<(), AclError> {
        if self.forbid_any_allow
            && acl
                .rules
                .iter()
                .any(|r| r.action == AclAction::Allow && r.protocol == AclProtocol::Any)
        {
            return Err(AclError::ExceedsLocalCeiling(
                "策略包含 protocol=Any 的 Allow 规则（等价于放行全部已知协议）".into(),
            ));
        }
        if self.require_default_deny && acl.default_action != AclAction::Deny {
            return Err(AclError::ExceedsLocalCeiling(
                "策略 default_action 不是 Deny（本机要求默认拒绝）".into(),
            ));
        }
        if let Some(max) = self.max_allow_rules {
            let allow = acl
                .rules
                .iter()
                .filter(|r| r.action == AclAction::Allow)
                .count();
            if allow > max {
                return Err(AclError::ExceedsLocalCeiling(format!(
                    "Allow 规则数 {allow} 超过本机上限 {max}"
                )));
            }
        }
        Ok(())
    }
}

impl Default for AclCeiling {
    fn default() -> Self {
        Self::RECOMMENDED
    }
}

/// 从解密后的 IP 包提取的匹配元数据。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketMeta {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: AclProtocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

/// 协议号 → [`AclProtocol`]。
///
/// **P5.1 收紧（安全审查发现 #7）**：未知协议号（GRE=47、ESP=50、OSPF=89 等）
/// 映射为 [`AclProtocol::Other`] 而**不是** [`AclProtocol::Any`]，使 `Any` 规则不会
/// 意外放行它们；放行未知协议必须显式写 `protocol = Other`。
fn protocol_from_v4(n: u8) -> AclProtocol {
    match n {
        1 | 58 => AclProtocol::Icmp,
        6 => AclProtocol::Tcp,
        17 => AclProtocol::Udp,
        _ => AclProtocol::Other,
    }
}

/// 是否从中解析 L4 端口：**只有 TCP/UDP** 的头才有可用的源/目的端口布局。
///
/// 未知协议（`Other`，如 GRE/ESP）头部布局不同，若强行读 4 字节会被当成端口，
/// 从而可能出现「端口恰好等于规则端口而被放行」的误判。
fn has_l4_ports(protocol: AclProtocol) -> bool {
    matches!(protocol, AclProtocol::Tcp | AclProtocol::Udp)
}

/// 极简 IP 包解析（与 [`crate::ip`] 同源，只多读 L4 端口与协议）。
/// 非法/截断包返回 `None`（由调用方按「拒绝」处理，不放行畸形包）。
pub fn parse_packet(packet: &[u8]) -> Option<PacketMeta> {
    match packet.first()? >> 4 {
        4 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < 20 {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < ihl || packet.len() < total {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            let protocol = protocol_from_v4(packet[9]);
            // Phase 2：IPv4 分片 —— 只有首个分片（fragment offset == 0）才含 L4 头。
            // 非首分片若仍去读载荷开头当端口，攻击者可用伪造的「端口字节」绕过端口 ACL。
            let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
            let is_non_first_fragment = (frag_field & 0x1fff) != 0;
            let (src_port, dst_port) =
                if !is_non_first_fragment && packet.len() >= ihl + 4 && has_l4_ports(protocol) {
                    (
                        Some(u16::from_be_bytes([packet[ihl], packet[ihl + 1]])),
                        Some(u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]])),
                    )
                } else {
                    (None, None)
                };
            Some(PacketMeta {
                src,
                dst,
                protocol,
                src_port,
                dst_port,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&packet[8..24]);
            d.copy_from_slice(&packet[24..40]);
            // Phase 2：遍历 IPv6 扩展头（Hop-by-Hop / Routing / Destination Options /
            // Fragment / AH），不能直接把 `packet[6]` 当作上层协议，否则
            // 「分片首片 + 扩展头」可让端口落在错误偏移、绕过端口 ACL。
            let mut next = packet[6];
            let mut offset = 40usize;
            let mut non_first_fragment = false;
            let mut ext_count = 0usize;
            loop {
                match next {
                    // Hop-by-Hop(0) / Routing(43) / Destination Options(60)
                    0 | 43 | 60 => {
                        if offset + 2 > packet.len() || ext_count >= 8 {
                            return None;
                        }
                        let hdr_len = (packet[offset + 1] as usize + 1) * 8;
                        if hdr_len == 0 || offset + hdr_len > packet.len() {
                            return None;
                        }
                        next = packet[offset];
                        offset += hdr_len;
                    }
                    // Fragment(44)：next(1) reserved(1) offset+flags(2) id(4)
                    44 => {
                        if offset + 8 > packet.len() || ext_count >= 8 {
                            return None;
                        }
                        let frag = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                        if (frag >> 3) != 0 {
                            non_first_fragment = true;
                        }
                        next = packet[offset];
                        offset += 8;
                    }
                    // Authentication Header(51)：length 以 32-bit 字计且不含首 8 字节
                    51 => {
                        if offset + 2 > packet.len() || ext_count >= 8 {
                            return None;
                        }
                        let hdr_len = (packet[offset + 1] as usize + 2) * 4;
                        if hdr_len < 8 || offset + hdr_len > packet.len() {
                            return None;
                        }
                        next = packet[offset];
                        offset += hdr_len;
                    }
                    _ => break,
                }
                ext_count += 1;
            }
            let protocol = protocol_from_v4(next);
            let (src_port, dst_port) =
                if !non_first_fragment && packet.len() >= offset + 4 && has_l4_ports(protocol) {
                    (
                        Some(u16::from_be_bytes([packet[offset], packet[offset + 1]])),
                        Some(u16::from_be_bytes([packet[offset + 2], packet[offset + 3]])),
                    )
                } else {
                    (None, None)
                };
            Some(PacketMeta {
                src: IpAddr::V6(Ipv6Addr::from(s)),
                dst: IpAddr::V6(Ipv6Addr::from(d)),
                protocol,
                src_port,
                dst_port,
            })
        }
        _ => None,
    }
}

fn endpoint_matches(endpoint: &AclEndpoint, ip: IpAddr, node: NodeId) -> bool {
    match endpoint {
        AclEndpoint::Any => true,
        AclEndpoint::Node(id) => *id == node,
        AclEndpoint::CidrV4 {
            network,
            prefix_len,
        } => match ip {
            IpAddr::V4(a) => {
                let p = (*prefix_len).min(32);
                let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                (u32::from(a) & mask) == (u32::from(*network) & mask)
            }
            IpAddr::V6(_) => false,
        },
        AclEndpoint::CidrV6 {
            network,
            prefix_len,
        } => match ip {
            IpAddr::V6(a) => {
                let p = (*prefix_len).min(128);
                let a128 = u128::from(a);
                let n128 = u128::from(*network);
                let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                (a128 & mask) == (n128 & mask)
            }
            IpAddr::V4(_) => false,
        },
    }
}

fn rule_matches(
    rule: &AclRule,
    packet: &PacketMeta,
    peer: NodeId,
    self_id: NodeId,
    peer_tags: &[String],
) -> bool {
    // P5.1 收紧：`Any` **只匹配已知协议**（Tcp/Udp/Icmp）；未知协议必须显式 `Other`。
    // 这样「Any-Allow」不会再顺带放行 GRE/ESP/OSPF 等未知协议（安全审查发现 #7）。
    let protocol_ok = match rule.protocol {
        AclProtocol::Any => !matches!(packet.protocol, AclProtocol::Other),
        p => p == packet.protocol,
    };
    if !protocol_ok {
        return false;
    }
    if let Some(port) = rule.dst_port {
        if packet.dst_port != Some(port) {
            return false;
        }
    }
    // P5.1：标签维度 —— 规则要求的标签必须**全部**出现在对端签名描述符里。
    // 标签未经数据包传递，只能来自对端签名描述符（Ed25519 验证、Gossip 传播），
    // 所以对端无法在包里"自称"自己是 `admin`。
    if !rule.src_tags.is_empty()
        && !rule
            .src_tags
            .iter()
            .all(|want| peer_tags.iter().any(|have| have.eq_ignore_ascii_case(want)))
    {
        return false;
    }
    endpoint_matches(&rule.src, packet.src, peer)
        && endpoint_matches(&rule.dst, packet.dst, self_id)
}

/// ACL 裁决结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclDecision {
    Allow,
    Deny,
}

/// 已安装并验证过的 ACL 执行引擎。
pub struct AclEngine {
    acl: SignedAcl,
    /// 按 priority 排序的规则副本。
    rules: Vec<AclRule>,
    /// P0-5：签发者背书的对端标签（`SignedAcl::peer_tags`，已规范化为小写并去重）。
    /// `src_tags` 规则**只**认这份数据，不采信对端在 Gossip 描述符里自报的标签。
    endorsed_tags: std::collections::HashMap<NodeId, Vec<String>>,
    pub allowed: AtomicU64,
    pub denied: AtomicU64,
}

impl AclEngine {
    /// 安装一份 ACL：钉扎验签 + network_id 绑定 + version 严格递增。
    ///
    /// P0-1：`expected_issuer` 必须是节点本地信任锚里的控制面签发公钥。
    pub fn install(
        acl: SignedAcl,
        expected_issuer: &IdentityPublicKey,
        expected_network_id: &[u8; 32],
        current_version: Option<u64>,
    ) -> Result<Self, AclError> {
        Self::install_with_ceiling(
            acl,
            expected_issuer,
            expected_network_id,
            current_version,
            AclCeiling::PERMISSIVE,
        )
    }

    /// 安装并**额外做本地授权上限校验**（P5.1：控制面被攻陷的技术缓解）。
    ///
    /// 校验顺序：钉扎验签 → network_id → 本地上限 → 版本严格递增。
    /// 任一失败都不改变现有策略（调用方只在 `Ok` 时替换引擎）。
    pub fn install_with_ceiling(
        acl: SignedAcl,
        expected_issuer: &IdentityPublicKey,
        expected_network_id: &[u8; 32],
        current_version: Option<u64>,
        ceiling: AclCeiling,
    ) -> Result<Self, AclError> {
        verify_acl(&acl, expected_issuer).map_err(|_| AclError::BadSignature)?;
        if acl.network_id != *expected_network_id {
            return Err(AclError::NetworkMismatch);
        }
        ceiling.check(&acl)?;
        if let Some(current) = current_version {
            if acl.version <= current {
                return Err(AclError::StaleVersion {
                    got: acl.version,
                    current,
                });
            }
        }
        Ok(Self::from_verified(acl))
    }

    /// **以控制面为权威**强制安装（忽略本地版本比较）。
    ///
    /// 仅用于控制面版本回退（数据目录重建 / 回滚）时重新同步策略；
    /// 仍强制钉扎验签 + network_id 绑定，**不接受未签名、自签伪造或跨网的策略**。
    pub fn install_authoritative(
        acl: SignedAcl,
        expected_issuer: &IdentityPublicKey,
        expected_network_id: &[u8; 32],
    ) -> Result<Self, AclError> {
        verify_acl(&acl, expected_issuer).map_err(|_| AclError::BadSignature)?;
        if acl.network_id != *expected_network_id {
            return Err(AclError::NetworkMismatch);
        }
        Ok(Self::from_verified(acl))
    }

    /// **权威安装 + 本地授权上限**（控制面版本回退时不比较版本，但仍受本机底线约束）。
    pub fn install_authoritative_with_ceiling(
        acl: SignedAcl,
        expected_issuer: &IdentityPublicKey,
        expected_network_id: &[u8; 32],
        ceiling: AclCeiling,
    ) -> Result<Self, AclError> {
        verify_acl(&acl, expected_issuer).map_err(|_| AclError::BadSignature)?;
        if acl.network_id != *expected_network_id {
            return Err(AclError::NetworkMismatch);
        }
        ceiling.check(&acl)?;
        Ok(Self::from_verified(acl))
    }

    fn from_verified(acl: SignedAcl) -> Self {
        let mut rules = acl.rules.clone();
        rules.sort_by_key(|r| r.priority);
        // P0-5：只采信控制面在签名 ACL 里背书的标签（规范化小写；同一设备多条取并集）。
        let mut endorsed_tags: std::collections::HashMap<NodeId, Vec<String>> =
            std::collections::HashMap::new();
        for entry in &acl.peer_tags {
            let slot = endorsed_tags.entry(entry.node_id).or_default();
            for tag in &entry.tags {
                let lowered = tag.to_ascii_lowercase();
                if !lowered.is_empty() && !slot.contains(&lowered) {
                    slot.push(lowered);
                }
            }
        }
        endorsed_tags.retain(|_, tags| !tags.is_empty());
        Self {
            acl,
            rules,
            endorsed_tags,
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
        }
    }

    /// P0-5：某对端被控制面背书的标签集合（未背书 = 空，带 `src_tags` 的规则不命中）。
    pub fn endorsed_tags(&self, peer: NodeId) -> &[String] {
        self.endorsed_tags
            .get(&peer)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn version(&self) -> u64 {
        self.acl.version
    }

    /// 已安装策略的只读副本（Phase D：控制台策略模拟器用，不改计数器）。
    pub fn policy(&self) -> &SignedAcl {
        &self.acl
    }

    pub fn default_action(&self) -> AclAction {
        self.acl.default_action
    }

    /// 对一个解密后的 IP 包做 ACL 裁决并计数。
    /// `peer` 是隧道对端 NodeId，`self_id` 是本节点 NodeId（用于 `AclEndpoint::Node`）。
    ///
    /// P0-5：`src_tags` 使用控制面在签名 ACL 中背书的 `peer_tags`（不采信自报标签）。
    pub fn check(&self, packet: &[u8], peer: NodeId, self_id: NodeId) -> AclDecision {
        let tags = self.endorsed_tags(peer);
        self.check_with_tags(packet, peer, self_id, tags)
    }

    /// 带**源节点标签**的裁决：`peer_tags` 必须来自控制面签名背书的 `SignedAcl::peer_tags`
    /// （或策略模拟器显式入参）；未背书时传空切片 ⇒ 带 `src_tags` 的规则一律不命中（fail-closed）。
    pub fn check_with_tags(
        &self,
        packet: &[u8],
        peer: NodeId,
        self_id: NodeId,
        peer_tags: &[String],
    ) -> AclDecision {
        let Some(meta) = parse_packet(packet) else {
            self.denied.fetch_add(1, Ordering::Relaxed);
            return AclDecision::Deny; // 畸形包一律不放行
        };
        let action = self
            .rules
            .iter()
            .find(|r| rule_matches(r, &meta, peer, self_id, peer_tags))
            .map(|r| r.action)
            .unwrap_or(self.acl.default_action);
        match action {
            AclAction::Allow => {
                self.allowed.fetch_add(1, Ordering::Relaxed);
                AclDecision::Allow
            }
            AclAction::Deny => {
                self.denied.fetch_add(1, Ordering::Relaxed);
                AclDecision::Deny
            }
        }
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.allowed.load(Ordering::Relaxed),
            self.denied.load(Ordering::Relaxed),
        )
    }
}

// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Phase D：ACL 策略模拟（N6）
// ---------------------------------------------------------------------------

/// 模拟查询：**不构造真实数据包**，直接给出五元组与对端标签。
///
/// 与真实裁决走**同一套** `rule_matches`（同一 `priority` 顺序、同一 `Any` 语义、
/// 同一标签 fail-closed），因此模拟结论与数据面一致；区别只在于它不改计数器。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclQuery {
    /// 对端节点 ID（匹配 `AclEndpoint::Node`）。`None` 时只按 IP 匹配 CIDR 规则。
    pub src_node: Option<NodeId>,
    pub src: IpAddr,
    /// 目的 IP；本机侧（`self_id`）用于匹配 `AclEndpoint::Node(self)` 规则。
    pub dst: IpAddr,
    pub protocol: AclProtocol,
    pub dst_port: Option<u16>,
    /// 对端签名描述符里的标签（`src_tags` 规则用）；空 = 带标签的规则一律不命中。
    pub peer_tags: Vec<String>,
    /// 本节点 ID（`dst_node` 语义）。
    pub self_id: NodeId,
}

/// 命中的规则摘要（模拟结果用）。
///
/// `AclRule` 没有 id 字段（wire 契约按 priority 升序裁决），因此用
/// `index`（排序后的第几条，1 起）+ `priority` 定位，控制台按同一口径展示。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclMatch {
    pub index: usize,
    pub priority: u32,
    pub action: AclAction,
}

/// 模拟结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclSimulation {
    pub action: AclDecision,
    /// 命中的规则；`None` = 走默认动作。
    pub matched: Option<AclMatch>,
    /// 实际参与比较的规则条数（命中即停，因此可能小于总条数）。
    pub evaluated: usize,
    pub total_rules: usize,
    pub default_action: AclAction,
    pub version: u64,
}

impl AclSimulation {
    /// 面向用户的裁决说明（控制台直接展示，避免前端复述规则语义）。
    pub fn reason(&self) -> String {
        match (&self.matched, self.action) {
            (Some(m), AclDecision::Allow) => {
                format!("放行：命中第 {} 条规则（priority {}）", m.index, m.priority)
            }
            (Some(m), AclDecision::Deny) => {
                format!("阻断：命中第 {} 条规则（priority {}）", m.index, m.priority)
            }
            (None, AclDecision::Allow) => "放行：没有规则命中，默认动作是 Allow".into(),
            (None, AclDecision::Deny) => "阻断：没有规则命中，默认动作是 Deny".into(),
        }
    }
}

/// 按 priority 升序找出**第一条**命中规则；与 `AclEngine::check_with_tags` 同语义。
pub fn simulate(acl: &SignedAcl, query: &AclQuery) -> AclSimulation {
    let mut rules = acl.rules.clone();
    rules.sort_by_key(|r| r.priority);
    let peer = query.src_node.unwrap_or(NodeId([0; 8]));
    let packet = PacketMeta {
        src: query.src,
        dst: query.dst,
        protocol: query.protocol,
        src_port: None,
        dst_port: query.dst_port,
    };

    for (i, rule) in rules.iter().enumerate() {
        if rule_matches(rule, &packet, peer, query.self_id, &query.peer_tags) {
            return AclSimulation {
                action: match rule.action {
                    AclAction::Allow => AclDecision::Allow,
                    AclAction::Deny => AclDecision::Deny,
                },
                matched: Some(AclMatch {
                    index: i + 1,
                    priority: rule.priority,
                    action: rule.action,
                }),
                evaluated: i + 1,
                total_rules: rules.len(),
                default_action: acl.default_action,
                version: acl.version,
            };
        }
    }

    AclSimulation {
        action: match acl.default_action {
            AclAction::Allow => AclDecision::Allow,
            AclAction::Deny => AclDecision::Deny,
        },
        matched: None,
        evaluated: rules.len(),
        total_rules: rules.len(),
        default_action: acl.default_action,
        version: acl.version,
    }
}

#[cfg(test)]
mod simulate_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn acl(default_action: AclAction, rules: Vec<AclRule>) -> SignedAcl {
        SignedAcl {
            version: 7,
            network_id: [9; 32],
            issued_at_ms: 0,
            default_action,
            rules,
            issuer_pubkey: [1; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
            peer_tags: Vec::new(),
        }
    }

    fn rule(
        priority: u32,
        action: AclAction,
        protocol: AclProtocol,
        dst_port: Option<u16>,
        src_tags: &[&str],
    ) -> AclRule {
        AclRule {
            priority,
            action,
            src: AclEndpoint::Any,
            dst: AclEndpoint::Any,
            protocol,
            dst_port,
            src_tags: src_tags.iter().map(|t| (*t).to_string()).collect(),
        }
    }

    fn query(protocol: AclProtocol) -> AclQuery {
        AclQuery {
            src_node: Some(NodeId([1; 8])),
            src: IpAddr::V4(Ipv4Addr::new(10, 127, 0, 2)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 127, 0, 1)),
            protocol,
            dst_port: Some(22),
            peer_tags: Vec::new(),
            self_id: NodeId([2; 8]),
        }
    }

    #[test]
    fn allow_by_matching_rule() {
        let policy = acl(
            AclAction::Deny,
            vec![rule(10, AclAction::Allow, AclProtocol::Tcp, Some(22), &[])],
        );
        let sim = simulate(&policy, &query(AclProtocol::Tcp));
        assert_eq!(sim.action, AclDecision::Allow);
        assert_eq!(sim.matched.as_ref().unwrap().index, 1);
        assert_eq!(sim.matched.as_ref().unwrap().priority, 10);
        assert_eq!(sim.evaluated, 1);
        assert_eq!(sim.total_rules, 1);
        assert_eq!(sim.version, 7);
        assert!(sim.reason().contains("放行"));
    }

    #[test]
    fn earlier_rule_blocks_before_later_allow() {
        let policy = acl(
            AclAction::Deny,
            vec![
                rule(0, AclAction::Deny, AclProtocol::Tcp, Some(22), &[]),
                rule(10, AclAction::Allow, AclProtocol::Tcp, None, &[]),
            ],
        );
        let sim = simulate(&policy, &query(AclProtocol::Tcp));
        assert_eq!(sim.action, AclDecision::Deny);
        assert_eq!(sim.matched.as_ref().unwrap().priority, 0);
        // 命中即停：后面那条更宽的放行规则根本没被比较。
        assert_eq!(sim.evaluated, 1);
        assert_eq!(sim.total_rules, 2);
        assert!(sim.reason().contains("阻断"));
    }

    #[test]
    fn no_match_uses_default_action() {
        let policy = acl(
            AclAction::Deny,
            vec![rule(1, AclAction::Allow, AclProtocol::Udp, Some(53), &[])],
        );
        let sim = simulate(&policy, &query(AclProtocol::Tcp));
        assert_eq!(sim.action, AclDecision::Deny);
        assert!(sim.matched.is_none());
        assert_eq!(sim.evaluated, 1);
        assert!(sim.reason().contains("默认动作"));

        let open = acl(AclAction::Allow, Vec::new());
        let sim = simulate(&open, &query(AclProtocol::Tcp));
        assert_eq!(sim.action, AclDecision::Allow);
        assert!(sim.reason().contains("Allow"));
    }

    #[test]
    fn tag_rules_are_fail_closed() {
        let policy = acl(
            AclAction::Deny,
            vec![rule(
                0,
                AclAction::Allow,
                AclProtocol::Tcp,
                Some(22),
                &["admin"],
            )],
        );
        let sim = simulate(&policy, &query(AclProtocol::Tcp));
        assert_eq!(sim.action, AclDecision::Deny, "缺标签必须不命中");
        assert!(sim.matched.is_none());

        let mut q = query(AclProtocol::Tcp);
        q.peer_tags = vec!["Admin".into()];
        let sim = simulate(&policy, &q);
        assert_eq!(sim.action, AclDecision::Allow, "标签匹配忽略大小写");
    }

    #[test]
    fn any_protocol_does_not_cover_unknown_l4() {
        let policy = acl(
            AclAction::Deny,
            vec![rule(0, AclAction::Allow, AclProtocol::Any, None, &[])],
        );
        assert_eq!(
            simulate(&policy, &query(AclProtocol::Tcp)).action,
            AclDecision::Allow
        );
        assert_eq!(
            simulate(&policy, &query(AclProtocol::Other)).action,
            AclDecision::Deny,
            "Any 不得顺带放行未知协议"
        );
    }

    #[test]
    fn node_endpoint_rules_need_source_node() {
        let mut r = rule(0, AclAction::Allow, AclProtocol::Tcp, None, &[]);
        r.src = AclEndpoint::Node(NodeId([1; 8]));
        let policy = acl(AclAction::Deny, vec![r]);

        let mut q = query(AclProtocol::Tcp);
        assert_eq!(simulate(&policy, &q).action, AclDecision::Allow);

        // 不给来源 NodeId 时，Node 规则按「不匹配」处理（fail-closed）。
        q.src_node = None;
        assert_eq!(simulate(&policy, &q).action, AclDecision::Deny);
    }
}
