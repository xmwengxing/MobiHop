//! 签名节点描述符（PROTOCOL_DESIGN §4.1）。
//!
//! `NodeDescriptor` 由源节点 Ed25519 身份密钥签名，覆盖除 signature 外全部字段；
//! `node_id` 必须等于 `BLAKE3(identity_pubkey)[0..8]`（防身份冒充）。
//! 签名基线（`sig_version`）：
//! - v1：将 signature 置零（64 字节占位）后做 MessagePack named 编码；
//! - v2（wire-canonical，H1-4）：去掉 signature / raw_signed_bytes 字段，`loss_rate`
//!   量化到 0.01 后规范化重编码；收到 v2 描述符时还会捕获原始载荷字节（`raw_signed_bytes`），
//!   验签优先用捕获字节、缺失时才回退规范化重编码。
//!
//! 两条基线都对上述字节串签/验。

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey, Signature, TunnelKey};
use mobihop_proto::{AgentCapabilityDescriptor, Candidate, NodeId};
use serde::{Deserialize, Serialize};

use crate::error::RoutingError;

/// P3.2：设备名最大长度（DNS label 上限内，留足余量）。
pub const ALIAS_MAX_LEN: usize = 64;

/// **本机描述符的总体积预算**（序列化后字节数上限）。
///
/// 背景：描述符是 Ed25519 **签名**结构，签名覆盖全部字段 ⇒ **签名之后不可裁剪**
/// （裁了就验签失败，对端只能丢弃）。所以体积控制必须发生在**构造期**（签名前），
/// 否则超大描述符会被边缘房间 Gossip 整条跳过（`MAX_FRAME` = 1400），
/// 对端永远收不到该节点的最新描述符/地址 ⇒ 表现为「节点反复重启才能连通」。
///
/// 1200 = `MAX_FRAME`(1400) − 帧头/字段名开销的安全余量：描述符要装进
/// `GossipMessage { descriptors: [...] }` 的载荷里，不能只按裸描述符算。
pub const DESCRIPTOR_MAX_BYTES: usize = 1200;

/// `signature` 字段（`Vec<u8>`）的**最坏情况线上字节数**。
///
/// MessagePack 按「u8 数组」编码 `Vec<u8>`：每个 **≥ 128** 的字节多占 1 字节
/// ⇒ 64 字节签名最坏占 **128** 字节（最短 64 字节）。
///
/// 这正是「节点反复重启才能连通」的隐性根因之一：描述符每次重签，
/// 线上体积都会随签名随机字节**抖动最多 64 字节** —— 刚好卡在单帧边界上的
/// 描述符会「时大时小」⇒ 时而装得进单帧、时而装不进 ⇒ 对端时而收得到、
/// 时而收不到。所以**构造期预算必须按最坏情况留量**（见
/// [`NodeDescriptor::encoded_size_worst_case`]），不能按当次签名的实际字节算。
pub const SIGNATURE_WIRE_BYTES_MAX: usize = 128;

/// P3.2：校验设备名（DNS 安全字符集）。
///
/// 规则：非空、长度 ≤ [`ALIAS_MAX_LEN`]、仅 `[a-z0-9-]`、不能以 `-` 开头/结尾。
/// 小写是刻意的：DNS 名字大小写不敏感，统一小写避免同网内出现大小写变体歧义。
pub fn validate_alias(alias: &str) -> Result<(), String> {
    if alias.is_empty() {
        return Err("node_alias 不能为空".into());
    }
    if alias.len() > ALIAS_MAX_LEN {
        return Err(format!(
            "node_alias 长度 {} 超过上限 {}",
            alias.len(),
            ALIAS_MAX_LEN
        ));
    }
    if !alias
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("node_alias 只允许小写字母、数字与连字符 [a-z0-9-]".into());
    }
    if alias.starts_with('-') || alias.ends_with('-') {
        return Err("node_alias 不能以 '-' 开头或结尾".into());
    }
    Ok(())
}

/// P3.2：同别名冲突时的决胜规则 —— **node_id 字典序小者胜出**。
///
/// 唯一性不做强制（配置侧不校验全网唯一）；名字撞车时用稳定的全序决胜，
/// 避免依赖 Gossip 到达顺序造成不同节点看到不同结果。
pub fn alias_conflict_winner(a: NodeId, b: NodeId) -> NodeId {
    // `NodeId` 的 Ord 是 8 字节字典序，与十六进制 Display 字符串序一致；直接比较避免每次分配两个 String。
    a.min(b)
}

/// 默认租约（秒）。
pub const DEFAULT_LEASE_SECS: u32 = 90;

/// 能力位：可中继。
pub const CAP_RELAY: u32 = 0x01;
/// 签名描述符中 `NatProfile.endpoints` 的数量上限（控帧体积，防单节点膨胀）。
pub const MAX_PROFILE_ENDPOINTS: usize = 6;
/// 签名描述符中共享中继摘要数量上限（防单节点膨胀，仅含公开地址/类型，零凭据）。
pub const MAX_ANNOUNCED_RELAYS: usize = 8;

/// 同网共享的脱敏中继实例摘要（随 `NodeDescriptor` 签名广播，防重复部署）。
///
/// 严格只含公开信息（类型、域名或 `IP:端口`、可读名称、是否有监测台），
/// **绝不含** Cloudflare API Token、监测令牌、监测密码或任何服务器凭据。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedRelaySummary {
    /// `"cloudflareEdgeRoom"` 或 `"selfHosted"`。
    pub kind: String,
    /// 到达点地址（CF 自定义域名 或 `IP:端口`）。
    pub addr: String,
    /// 可读名称（Worker 名或自建别名）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 是否关联云监测台（公开提示，不含任何口令/令牌）。
    #[serde(default)]
    pub has_monitor: bool,
}

/// P1：节点自报的 NAT 画像（由公共 STUN / 中继观测得出）。
///
/// 只用于**选择打洞策略、发起方角色与直连候选预分发**，不是安全凭据；但为防伪造，
/// 随描述符一起签名（篡改会导致验签失败）。字段用字符串以保持跨版本兼容：
/// `mapping` = EIM / ADM / APDM / insufficient，`filtering` = EIF / ADF / APDF / ...。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatProfile {
    #[serde(default)]
    pub mapping: String,
    #[serde(default)]
    pub filtering: String,
    /// 对称 NAT 下 STUN 观测到的映射端口（易对称端口预测的基准）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapped_port: Option<u16>,
    /// 对称 NAT 多点观测推导的端口分配步长（如 1 / 2）；`None` = 未知或非对称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_step: Option<u16>,
    /// 节点自报的精简直连候选（经 Ed25519 签名防篡改，上限 [`MAX_PROFILE_ENDPOINTS`]）。
    /// 为空时该键不出现在编码中，与旧版 `NatProfile` 逐字节一致。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<Candidate>,
}

impl NatProfile {
    /// 是否对称映射（每目的独立外部端口）。
    pub fn is_symmetric_mapping(&self) -> bool {
        matches!(self.mapping.as_str(), "ADM" | "APDM")
    }

    /// 是否已知（探测完成且不是 insufficient）。
    pub fn is_known(&self) -> bool {
        !self.mapping.is_empty() && self.mapping != "insufficient"
    }
}

/// 能力位：子网网关。
pub const CAP_SUBNET_GATEWAY: u32 = 0x02;
/// 能力位：出口节点。
pub const CAP_EXIT_NODE: u32 = 0x04;

/// Phase 3：Peer Relay 容量等级（bits 6–7，仅 `CAP_RELAY` 置位时有意义；旧节点安全忽略）。
pub const CAP_PEER_RELAY_CAP_MASK: u32 = 0x3 << 6;
/// Phase 3：Peer Relay 当前负载等级（bits 8–9）。
pub const CAP_PEER_RELAY_LOAD_MASK: u32 = 0x3 << 8;
/// Phase 3：受限节点提示（bit 10：电池/移动/计费网络，不应作为默认大流量中继）。
pub const CAP_PEER_RELAY_CONSTRAINED: u32 = 1 << 10;

/// Peer Relay 容量等级（脱敏提示，不含地址或凭据）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelayCapacityTier {
    Low = 0,
    Medium = 1,
    High = 2,
    Unlimited = 3,
}

/// Peer Relay 负载等级。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelayLoadTier {
    Idle = 0,
    Moderate = 1,
    Busy = 2,
    Overloaded = 3,
}

/// Peer Relay 签名能力元数据（编码进 `capabilities: u32` 空闲高位，100% 兼容旧节点验签）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerRelayMeta {
    pub capacity: RelayCapacityTier,
    pub load: RelayLoadTier,
    pub constrained: bool,
}

/// 将 [`PeerRelayMeta`] 编码为能力位掩码（含 `CAP_RELAY`）。
pub fn encode_peer_relay_bits(meta: PeerRelayMeta) -> u32 {
    let mut bits = CAP_RELAY;
    bits |= (meta.capacity as u32) << 6;
    bits |= (meta.load as u32) << 8;
    if meta.constrained {
        bits |= CAP_PEER_RELAY_CONSTRAINED;
    }
    bits
}

/// 幂等地更新能力位中的 Peer Relay 元数据。
pub fn with_peer_relay_meta(capabilities: u32, meta: PeerRelayMeta) -> u32 {
    let mask = CAP_PEER_RELAY_CAP_MASK | CAP_PEER_RELAY_LOAD_MASK | CAP_PEER_RELAY_CONSTRAINED;
    (capabilities & !mask) | encode_peer_relay_bits(meta)
}

/// 从签名 `capabilities` 解码 Peer Relay 元数据（未声明 `CAP_RELAY` 时返回 `None`）。
pub fn decode_peer_relay_meta(capabilities: u32) -> Option<PeerRelayMeta> {
    if (capabilities & CAP_RELAY) == 0 {
        return None;
    }
    let capacity = match (capabilities & CAP_PEER_RELAY_CAP_MASK) >> 6 {
        1 => RelayCapacityTier::Medium,
        2 => RelayCapacityTier::High,
        3 => RelayCapacityTier::Unlimited,
        _ => RelayCapacityTier::Low,
    };
    let load = match (capabilities & CAP_PEER_RELAY_LOAD_MASK) >> 8 {
        1 => RelayLoadTier::Moderate,
        2 => RelayLoadTier::Busy,
        3 => RelayLoadTier::Overloaded,
        _ => RelayLoadTier::Idle,
    };
    let constrained = (capabilities & CAP_PEER_RELAY_CONSTRAINED) != 0;
    Some(PeerRelayMeta {
        capacity,
        load,
        constrained,
    })
}

/// 判断节点是否适合作为自动选路的 Peer Relay 候选（未受限且未过载）。
pub fn is_peer_relay_eligible(capabilities: u32) -> bool {
    decode_peer_relay_meta(capabilities)
        .is_some_and(|m| !m.constrained && m.load != RelayLoadTier::Overloaded)
}

/// 能力位：操作系统（bits 3–5，值 ×8）。编码进既有 `capabilities` u32 并随描述符
/// 签名——老节点会忽略未知能力位且验签字节不变（新增描述符字段则会让混合版本
/// 网格互不可见，能力宣告字段踩过这个边界），故 OS 信息走能力位而非新字段。
pub const CAP_OS_MASK: u32 = 0x38;
/// 能力位中的操作系统：Windows。
pub const CAP_OS_WINDOWS: u32 = 1 << 3;
/// 能力位中的操作系统：Linux。
pub const CAP_OS_LINUX: u32 = 2 << 3;
/// 能力位中的操作系统：macOS。
pub const CAP_OS_MACOS: u32 = 3 << 3;
/// 能力位中的操作系统：Android。
pub const CAP_OS_ANDROID: u32 = 4 << 3;
/// 能力位中的操作系统：iOS。
pub const CAP_OS_IOS: u32 = 5 << 3;
/// 能力位中的操作系统：其它/未分类。
pub const CAP_OS_OTHER: u32 = 6 << 3;

/// 本进程的操作系统能力位（`std::env::consts::OS` 映射；未知归 OTHER）。
pub fn os_capability_bits() -> u32 {
    match std::env::consts::OS {
        "windows" => CAP_OS_WINDOWS,
        "linux" => CAP_OS_LINUX,
        "macos" => CAP_OS_MACOS,
        "android" => CAP_OS_ANDROID,
        "ios" => CAP_OS_IOS,
        _ => CAP_OS_OTHER,
    }
}

/// 给一组能力位补上本机操作系统位（先清 OS 掩码位再写入，保证幂等）。
pub fn with_os_capability_bits(capabilities: u32) -> u32 {
    (capabilities & !CAP_OS_MASK) | os_capability_bits()
}

/// 从能力位解出操作系统标签（设备列表展示用）：`0` = 未宣告 → `None`。
pub fn os_label_from_capabilities(capabilities: u32) -> Option<&'static str> {
    match capabilities & CAP_OS_MASK {
        CAP_OS_WINDOWS => Some("windows"),
        CAP_OS_LINUX => Some("linux"),
        CAP_OS_MACOS => Some("macos"),
        CAP_OS_ANDROID => Some("android"),
        CAP_OS_IOS => Some("ios"),
        CAP_OS_OTHER => Some("other"),
        _ => None,
    }
}

/// 档案外观宣告（bits 11–18，编码进既有 `capabilities` u32，100% 兼容旧节点验签）。
///
/// 本机激活档案的图标与配色随签名描述符向全网宣告，供拓扑图直接绘制对端
/// 「档案外观」；旧节点会忽略这些空闲位，不会破坏混合版本网格。
pub const CAP_PROFILE_APPEARANCE_PRESENT: u32 = 1 << 11;
/// bits 12–15：档案图标索引（[`NODE_PROFILE_ICONS`]）。
pub const CAP_PROFILE_ICON_MASK: u32 = 0xF << 12;
/// bits 16–18：档案配色索引（[`NODE_PROFILE_COLORS`]）。
pub const CAP_PROFILE_COLOR_MASK: u32 = 0x7 << 16;
const CAP_PROFILE_APPEARANCE_MASK: u32 =
    CAP_PROFILE_APPEARANCE_PRESENT | CAP_PROFILE_ICON_MASK | CAP_PROFILE_COLOR_MASK;

/// 与 `mhop-rpc::profiles::PROFILE_ICONS` 保持同序的图标 id（路由层不反向依赖 RPC 层）。
pub const NODE_PROFILE_ICONS: &[&str] = &[
    "laptop", "desktop", "server", "phone", "tablet", "router", "nas", "home", "office", "cloud",
    "iot", "code", "game", "shield",
];
/// 与 `mobihop-node::profiles::PROFILE_COLORS` 保持同序的档案配色板。
pub const NODE_PROFILE_COLORS: &[&str] = &[
    "#22d3ee", "#a855f7", "#f472b6", "#f97316", "#22c55e", "#eab308", "#60a5fa", "#94a3b8",
];

fn nearest_profile_color_index(color: &str) -> Option<usize> {
    let raw = color.trim().strip_prefix('#')?;
    if raw.len() != 6 || !raw.is_ascii() {
        return None;
    }
    let r = i32::from_str_radix(&raw[0..2], 16).ok()?;
    let g = i32::from_str_radix(&raw[2..4], 16).ok()?;
    let b = i32::from_str_radix(&raw[4..6], 16).ok()?;
    NODE_PROFILE_COLORS
        .iter()
        .enumerate()
        .min_by_key(|(_, candidate)| {
            let c = &candidate[1..];
            let cr = i32::from_str_radix(&c[0..2], 16).unwrap_or(0);
            let cg = i32::from_str_radix(&c[2..4], 16).unwrap_or(0);
            let cb = i32::from_str_radix(&c[4..6], 16).unwrap_or(0);
            (r - cr).pow(2) + (g - cg).pow(2) + (b - cb).pow(2)
        })
        .map(|(index, _)| index)
}

/// 幂等地把激活档案的图标与配色写入能力位；两者均缺省时清除外观位。
pub fn with_profile_appearance(capabilities: u32, icon: Option<&str>, color: Option<&str>) -> u32 {
    let base = capabilities & !CAP_PROFILE_APPEARANCE_MASK;
    let icon = icon.map(str::trim).filter(|value| !value.is_empty());
    let color = color.map(str::trim).filter(|value| !value.is_empty());
    if icon.is_none() && color.is_none() {
        return base;
    }
    let icon_index = icon
        .and_then(|value| NODE_PROFILE_ICONS.iter().position(|known| *known == value))
        .unwrap_or(0);
    let color_index = color.and_then(nearest_profile_color_index).unwrap_or(0);
    base | CAP_PROFILE_APPEARANCE_PRESENT
        | ((icon_index as u32) << 12)
        | ((color_index as u32) << 16)
}

/// 从签名能力位解码对端档案外观；未宣告或索引越界时返回 `None`。
pub fn decode_profile_appearance(capabilities: u32) -> Option<(String, String)> {
    if capabilities & CAP_PROFILE_APPEARANCE_PRESENT == 0 {
        return None;
    }
    let icon_index = ((capabilities & CAP_PROFILE_ICON_MASK) >> 12) as usize;
    let color_index = ((capabilities & CAP_PROFILE_COLOR_MASK) >> 16) as usize;
    let icon = NODE_PROFILE_ICONS.get(icon_index)?;
    let color = NODE_PROFILE_COLORS.get(color_index)?;
    Some(((*icon).to_string(), (*color).to_string()))
}

/// 邻居声明（用于双向边确认与 Dijkstra 边权）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NeighborEntry {
    /// 邻居节点标识。
    pub node_id: NodeId,
    /// 测得 RTT（毫秒）。H3-2 起发送方填**平滑值**（`rtt_ewma`）。
    pub rtt_ms: u32,
    /// 测得丢包率 [0,1]。
    pub loss_rate: f64,
    /// H3-2：窗口内最小 RTT（毫秒）。
    ///
    /// `skip_serializing_if` 让「没有样本」的描述符编码与旧版本**逐字节一致**，
    /// 而 `default` 让新节点能解旧节点的描述符；MessagePack 是自描述格式，旧节点
    /// 解新描述符时自动忽略未知字段。故该字段既不破签名基线，也不破双版本互通。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_min_ms: Option<u32>,
    /// H3-2：RFC 3550 平滑抖动（毫秒）。编码兼容性同 `rtt_min_ms`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<u32>,
}

impl Default for NeighborEntry {
    fn default() -> Self {
        Self {
            node_id: NodeId([0; 8]),
            rtt_ms: 0,
            loss_rate: 0.0,
            rtt_min_ms: None,
            jitter_ms: None,
        }
    }
}

/// 签名节点描述符。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeDescriptor {
    /// 节点标识（须与 identity_pubkey 派生一致）。
    pub node_id: NodeId,
    /// Ed25519 身份公钥（32B）。
    pub identity_pubkey: [u8; 32],
    /// X25519 隧道公钥（32B）。
    pub tunnel_pubkey: [u8; 32],
    /// 虚拟 IPv4。
    pub virtual_ipv4: Option<Ipv4Addr>,
    /// 虚拟 IPv6。
    pub virtual_ipv6: Option<Ipv6Addr>,
    /// 宣告的代理子网（M5）。
    pub subnet_cidrs: Vec<IpNet>,
    /// 邻居声明。
    pub neighbors: Vec<NeighborEntry>,
    /// 能力位（CAP_*）。
    pub capabilities: u32,
    /// 单调递增序号（Lamport）。
    pub seq: u64,
    /// 租约（秒）。
    pub lease_secs: u32,
    /// Harmony H1：智能体能力宣告（ADR-0008 裁决 #6）。
    ///
    /// **末尾追加 + `Option` + `skip_serializing_if`** —— 三者缺一不可：
    /// - `Option`：未宣告能力的节点填 `None`；
    /// - `skip_serializing_if = "Option::is_none"`：为 `None` 时该键**完全不出现**在
    ///   MessagePack 编码里 ⇒ 与 M1–M8 的描述符**逐字节一致** ⇒
    ///   **旧节点仍能验签**新节点签的描述符（混合版本网格不因本字段而断裂）；
    /// - `default`：旧版本签出的描述符（无该键）能被新代码解析。
    ///
    /// ⚠️ **已知边界**：一旦 `Some(...)`（节点确实宣告了智能体能力），编码字节即与
    /// 旧版不同 ⇒ **M1–M8 的旧节点无法验签该描述符**。这是「能力宣告纳入签名基线」
    /// 的必然结果（防伪造），属 ADR-0008 的既定语义。
    ///
    /// 该字段**纳入 Ed25519 签名基线**（见 [`NodeDescriptor::signing_bytes`]）：
    /// 篡改其中任一字段都会导致验签失败。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_capabilities: Option<AgentCapabilityDescriptor>,
    /// P3.2：设备名（DNS 安全字符，见 [`validate_alias`]）。
    ///
    /// **末尾追加 + `Option` + `skip_serializing_if`**（与 H1 能力宣告同一兼容手法）：
    /// 为 `None` 时该键完全不出现在 MessagePack 编码里 ⇒ 与 P3.2 之前的描述符
    /// **逐字节一致** ⇒ 旧节点仍能验签；`default` 保证旧描述符可被新代码解析。
    /// 纳入 Ed25519 签名基线（篡改别名 → 验签失败）。
    /// 由 [`NodeDescriptor::new_with_alias`] 按实例注入；单节点从配置读取。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// P5.1：节点标签（ACL 的 `src_tags` 据此匹配）。
    ///
    /// **末尾追加 + `skip_serializing_if = "Vec::is_empty"`**：为空时该键不出现 ⇒ 与
    /// 加字段前的描述符**逐字节一致**，旧节点仍能验签；`default` 让旧描述符可解析。
    /// 纳入 Ed25519 签名基线（[`NodeDescriptor::signing_bytes`]）—— 对端不能自称标签。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// P1：NAT 画像（`None` = 未探测/不宣告）。
    ///
    /// 末尾追加 + `Option` + `skip_serializing_if`：为 `None` 时与旧描述符逐字节一致。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_profile: Option<NatProfile>,
    /// R8-P1：同网共享的脱敏中继实例摘要（上限 [`MAX_ANNOUNCED_RELAYS`]，零凭据）。
    ///
    /// 末尾追加 + `skip_serializing_if = "Vec::is_empty"`：为空时与旧描述符逐字节一致。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub announced_relays: Vec<SharedRelaySummary>,
    /// H1-4：签名基线版本。
    ///
    /// - `None` / `Some(1)`：旧基线（重编码签名，兼容历史描述符）。
    /// - `Some(2)`：wire-canonical 基线（签名覆盖线上原始载荷字节）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_version: Option<u8>,
    /// 不可作为第三方转发跳板的邻居（如边缘房间 RoomLink）。
    ///
    /// 这些边仍是本机与邻居之间的真实单跳链路（必须保留在邻居声明中以
    /// 维持双向可达性/在线判定），但不能让其它节点把它当多跳中继跳板：
    /// 边缘房间 Worker 只允许 `header.src == 连接身份`，第三方帧会被丢弃。
    /// 末尾追加 + `Vec::is_empty` 跳过：没有此类边时编码与旧版逐字节一致；
    /// 旧节点忽略未知字段，仍可验签 v2 描述符。
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "nt")]
    pub non_transit_neighbors: Vec<NodeId>,
    /// H1-4 (raw-byte)：v2 签名覆盖的原始载荷字节（不含 signature），
    /// 由签名/解码时捕获；`None` 时回退到重编码近似。
    #[serde(skip)]
    pub raw_signed_bytes: Option<Vec<u8>>,
    /// Ed25519 签名（64B），覆盖以上全部字段。
    pub signature: Vec<u8>,
}

impl NodeDescriptor {
    /// 由身份密钥与隧道密钥构造空描述符（node_id/公钥自动派生，待签名）。
    ///
    /// 不携带设备名；需要 alias 时用 [`Self::new_with_alias`]。
    pub fn new(identity: &IdentityKey, tunnel: &TunnelKey) -> Self {
        Self::new_with_alias(identity, tunnel, None)
    }

    /// 构造空描述符并写入本实例的设备名。
    ///
    /// D8-P4：alias 属于实例配置，不再存在进程级槽；同一进程的多个实例
    /// 可以各自使用不同设备名。
    pub fn new_with_alias(
        identity: &IdentityKey,
        tunnel: &TunnelKey,
        alias: Option<String>,
    ) -> Self {
        Self {
            node_id: identity.node_id(),
            identity_pubkey: identity.public().to_bytes(),
            tunnel_pubkey: tunnel.public().to_bytes(),
            virtual_ipv4: None,
            virtual_ipv6: None,
            subnet_cidrs: Vec::new(),
            neighbors: Vec::new(),
            // OS 位自带：节点一建描述符就宣告系统（设备列表据此显示系统信息）；
            // 后续 set_capabilities 按位或累加，不会清掉它（直接赋值处须用
            // with_os_capability_bits，见中继 profile）。
            capabilities: os_capability_bits(),
            seq: 0,
            lease_secs: DEFAULT_LEASE_SECS,
            agent_capabilities: None,
            alias,
            tags: Vec::new(),
            nat_profile: None,
            announced_relays: Vec::new(),
            sig_version: None,
            non_transit_neighbors: Vec::new(),
            raw_signed_bytes: None,
            signature: vec![0u8; 64],
        }
    }

    /// v2 wire-canonical 签名基线：去掉 `signature` / `raw_signed_bytes`，
    /// `loss_rate` 量化到 0.01 后做 MessagePack named 编码。
    ///
    /// `sign`（签名前）与 `signing_bytes`（回退重编码验签）共用，避免两份逻辑漂移。
    fn canonical_v2_bytes(&self) -> Result<Vec<u8>, RoutingError> {
        let mut copy = self.clone();
        copy.signature.clear();
        copy.raw_signed_bytes = None;
        for n in &mut copy.neighbors {
            n.loss_rate = (n.loss_rate * 100.0).round() / 100.0;
        }
        let mut value =
            serde_json::to_value(&copy).map_err(|e| RoutingError::Serialization(e.to_string()))?;
        if let serde_json::Value::Object(map) = &mut value {
            map.remove("signature");
            map.remove("raw_signed_bytes");
        }
        rmp_serde::to_vec_named(&value).map_err(|e| RoutingError::Serialization(e.to_string()))
    }

    /// 签名基线字节：
    /// - v1（默认）：signature 置零（64 字节）后 MessagePack named 编码；
    /// - v2：wire-canonical 基线。优先使用捕获的原始载荷字节（raw_signed_bytes），
    ///   缺失时回退到规范化重编码（loss_rate 量化到 0.01）。
    fn signing_bytes(&self) -> Result<Vec<u8>, RoutingError> {
        let version = self.sig_version.unwrap_or(1);
        if version >= 2 {
            if let Some(raw) = &self.raw_signed_bytes {
                return Ok(raw.clone());
            }
            self.canonical_v2_bytes()
        } else {
            let mut copy = self.clone();
            copy.signature = vec![0u8; 64];
            copy.raw_signed_bytes = None;
            rmp_serde::to_vec_named(&copy).map_err(|e| RoutingError::Serialization(e.to_string()))
        }
    }

    /// 用身份私钥签名（覆盖全字段）。
    pub fn sign(&mut self, identity: &IdentityKey) -> Result<(), RoutingError> {
        self.signature.clear();
        let version = self.sig_version.unwrap_or(1);
        let bytes = if version >= 2 {
            let b = self.canonical_v2_bytes()?;
            self.raw_signed_bytes = Some(b.clone());
            b
        } else {
            let mut copy = self.clone();
            copy.signature = vec![0u8; 64];
            copy.raw_signed_bytes = None;
            rmp_serde::to_vec_named(&copy)
                .map_err(|e| RoutingError::Serialization(e.to_string()))?
        };
        self.signature = identity.sign(&bytes).to_bytes().to_vec();
        Ok(())
    }

    /// 从原始字节解码并捕获 v2 签名载荷。
    pub fn from_bytes(buf: &[u8]) -> Result<Self, RoutingError> {
        let mut obj: Self =
            rmp_serde::from_slice(buf).map_err(|e| RoutingError::Serialization(e.to_string()))?;
        if obj.sig_version.unwrap_or(1) >= 2 {
            let mut value: serde_json::Value = rmp_serde::from_slice(buf)
                .map_err(|e| RoutingError::Serialization(e.to_string()))?;
            if let serde_json::Value::Object(map) = &mut value {
                map.remove("signature");
                map.remove("raw_signed_bytes");
            }
            obj.raw_signed_bytes = Some(
                rmp_serde::to_vec_named(&value)
                    .map_err(|e| RoutingError::Serialization(e.to_string()))?,
            );
        }
        Ok(obj)
    }

    /// 校验签名与 node_id 绑定。伪造/篡改返回 Err。
    pub fn verify(&self) -> Result<(), RoutingError> {
        let pubkey = IdentityPublicKey::from_bytes(&self.identity_pubkey)
            .map_err(|_| RoutingError::BadSignature)?;
        if pubkey.node_id() != self.node_id {
            return Err(RoutingError::NodeIdMismatch);
        }
        // 从切片借用转换，验签热路径不再 clone 整个 signature Vec。
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| RoutingError::BadSignature)?;
        let bytes = self.signing_bytes()?;
        pubkey
            .verify(&bytes, &Signature::from_bytes(sig))
            .map_err(|_| RoutingError::BadSignature)
    }

    /// 是否声明了某邻居。
    pub fn has_neighbor(&self, id: NodeId) -> bool {
        self.neighbors.iter().any(|n| n.node_id == id)
    }

    /// 到某邻居的边权测量（若声明）。
    pub fn neighbor_measurement(&self, id: NodeId) -> Option<&NeighborEntry> {
        self.neighbors.iter().find(|n| n.node_id == id)
    }

    /// 该邻居边是否被声明为「不可作为第三方转发跳板」。
    pub fn is_non_transit_neighbor(&self, id: NodeId) -> bool {
        self.non_transit_neighbors.contains(&id)
    }

    /// 序列化后的字节数（MessagePack named，含 signature 字段本身）。
    ///
    /// 未签名时 `signature` 是 64 字节零值占位，与真实签名**等长**，
    /// 故签名前后测得的体积一致，构造期预算可以直接用这个值。
    pub fn encoded_size(&self) -> usize {
        rmp_serde::to_vec_named(self).map(|v| v.len()).unwrap_or(0)
    }

    /// 按**最坏情况签名**测量的编码长度（见 [`SIGNATURE_WIRE_BYTES_MAX`]）。
    ///
    /// 裁剪预算**必须**用它：裁剪之后描述符会**重新签名**，新签名的字节是随机的
    /// ⇒ 线上体积会抖动（最多 ±64 字节）；按最坏情况留量才能保证
    /// 「裁完一定装得下单帧」，而不是「这次刚好装得下、下次重签就装不下」。
    pub fn encoded_size_worst_case(&self) -> usize {
        let mut probe = self.clone();
        probe.signature = vec![0xFFu8; 64];
        probe.encoded_size()
    }

    /// 各字段的**序列化字节画像**（回答「哪个字段把单帧撑爆了」）。
    pub fn field_sizes(&self) -> DescriptorSizes {
        let neighbors = enc_len(&self.neighbors);
        let tags = enc_len(&self.tags);
        let subnet_cidrs = enc_len(&self.subnet_cidrs);
        let announced_relays = enc_len(&self.announced_relays);
        let nat_profile = enc_len(&self.nat_profile);
        let nat_endpoints = self
            .nat_profile
            .as_ref()
            .map(|p| enc_len(&p.endpoints))
            .unwrap_or(0);
        let agent_capabilities = enc_len(&self.agent_capabilities);
        let alias = self.alias.as_ref().map(|a| a.len() + 1).unwrap_or(0);
        let total = self.encoded_size();
        let base = total.saturating_sub(
            neighbors + tags + subnet_cidrs + announced_relays + agent_capabilities + alias,
        );
        DescriptorSizes {
            total,
            base,
            neighbors,
            tags,
            subnet_cidrs,
            announced_relays,
            nat_profile,
            nat_endpoints,
            agent_capabilities,
            alias,
        }
    }

    /// **构造期总体积裁剪**：按优先级裁剪可变字段，直到序列化体积 <= `max_bytes`。
    ///
    /// 必须在**签名前**调用：描述符的 Ed25519 签名覆盖全部字段，
    /// 签完再裁会让对端验签失败（比整条丢弃更糟：会被当成伪造）。
    ///
    /// 本函数**不区分**哪些邻居必须保留；要保护「与本机有新鲜链路」的邻居，
    /// 请用 [`Self::trim_to_budget_protected`]。
    pub fn trim_to_budget(&mut self, max_bytes: usize) -> TrimReport {
        self.trim_to_budget_protected(max_bytes, &[])
    }

    /// **构造期总体积裁剪**（带保护名单）。
    ///
    /// 必须在**签名前**调用：描述符的 Ed25519 签名覆盖全部字段，
    /// 签完再裁会让对端验签失败（比整条丢弃更糟：会被当成伪造）。
    ///
    /// 裁剪优先级（先影响最小、最可替代的信息）：
    /// 1. `neighbors` 的**可选测量字段**（`rtt_min_ms` / `jitter_ms`）——
    ///    只丢「细化测量」，**保留成员关系**（双向边确认靠成员关系，
    ///    砍掉成员就等于砍断链路）；
    /// 2. `neighbors` 的**整条声明** —— 只删**不在保护名单里**的
    ///    （保护名单 = 与本机有新鲜链路的邻居；这些必须保留，
    ///    否则会造成「反复重启才能连通」的断链）；
    /// 3. `tags`；
    /// 4. `subnet_cidrs`；
    /// 5. `announced_relays`；
    /// 6. `nat_profile.endpoints` —— 最后手段（NAT 画像是打洞的关键信息）。
    ///
    /// 裁剪后仍超标（例如保护名单里的邻居本身就装不下）时，
    /// 返回的 [`TrimReport::over_budget`] 为 `true`，由调用方告警；
    /// 这种情况下只能靠**跨帧分片**转发（见 `crate::fragment`），
    /// **不能**靠删掉保护名单里的邻居 —— 那会造成断链。
    pub fn trim_to_budget_protected(
        &mut self,
        max_bytes: usize,
        protected: &[NodeId],
    ) -> TrimReport {
        let before = self.encoded_size();
        let mut report = TrimReport {
            before,
            after: before,
            ..TrimReport::default()
        };
        // 决策一律按**最坏情况签名**的体积（裁剪后会重新签名，体积会抖动）。
        if self.encoded_size_worst_case() <= max_bytes {
            return report;
        }
        report.trimmed = true;

        // 阶段 1：邻居的**可选字段**（保成员、丢细化）
        if !self.neighbors.is_empty() {
            let order = self.neighbor_relevance_order();
            let keep_optional = self.max_prefix_len(self.neighbors.len(), max_bytes, |probe, k| {
                for (rank, &idx) in order.iter().enumerate() {
                    if rank >= k {
                        let entry = &mut probe.neighbors[idx];
                        entry.rtt_min_ms = None;
                        entry.jitter_ms = None;
                    }
                }
            });
            report.stripped_optional_neighbors = self.strip_optional_beyond(&order, keep_optional);
        }
        if self.encoded_size_worst_case() <= max_bytes {
            report.after = self.encoded_size_worst_case();
            return report;
        }

        // 阶段 2：整条删除**不受保护**的邻居（最不相关优先）
        if !self.neighbors.is_empty() {
            let order = self.neighbor_relevance_order();
            // 可删候选：不受保护、且最不相关者排前面。
            let deletable: Vec<NodeId> = order
                .iter()
                .rev()
                .map(|&i| self.neighbors[i].node_id)
                .filter(|id| !protected.contains(id))
                .collect();
            if !deletable.is_empty() {
                // 二分：找**最小**的删除数，使体积 ≤ 预算（体积随删除数单调不增）。
                let mut lo = 0usize;
                let mut hi = deletable.len();
                let mut best = deletable.len();
                while lo <= hi {
                    let mid = lo + (hi - lo) / 2;
                    let mut probe = self.clone();
                    let drop: std::collections::HashSet<NodeId> =
                        deletable.iter().take(mid).copied().collect();
                    probe.neighbors.retain(|n| !drop.contains(&n.node_id));
                    if probe.encoded_size_worst_case() <= max_bytes {
                        best = mid;
                        if mid == 0 {
                            break;
                        }
                        hi = mid - 1;
                    } else {
                        lo = mid + 1;
                    }
                }
                if best > 0 {
                    let drop: std::collections::HashSet<NodeId> =
                        deletable.iter().take(best).copied().collect();
                    report.dropped_neighbors = best;
                    self.neighbors.retain(|n| !drop.contains(&n.node_id));
                }
            }
        }
        if self.encoded_size_worst_case() <= max_bytes {
            report.after = self.encoded_size_worst_case();
            return report;
        }

        // 阶段 3：tags
        if !self.tags.is_empty() {
            let len = self.tags.len();
            let keep = self.max_prefix_len(len, max_bytes, |probe, k| {
                probe.tags.truncate(k);
            });
            if keep < len {
                report.dropped_tags = len - keep;
                self.tags.truncate(keep);
            }
        }
        if self.encoded_size_worst_case() <= max_bytes {
            report.after = self.encoded_size_worst_case();
            return report;
        }

        // 阶段 4：subnet_cidrs
        if !self.subnet_cidrs.is_empty() {
            let len = self.subnet_cidrs.len();
            let keep = self.max_prefix_len(len, max_bytes, |probe, k| {
                probe.subnet_cidrs.truncate(k);
            });
            if keep < len {
                report.dropped_subnets = len - keep;
                self.subnet_cidrs.truncate(keep);
            }
        }
        if self.encoded_size_worst_case() <= max_bytes {
            report.after = self.encoded_size_worst_case();
            return report;
        }

        // 阶段 5：announced_relays
        if !self.announced_relays.is_empty() {
            let len = self.announced_relays.len();
            let keep = self.max_prefix_len(len, max_bytes, |probe, k| {
                probe.announced_relays.truncate(k);
            });
            if keep < len {
                report.dropped_relays = len - keep;
                self.announced_relays.truncate(keep);
            }
        }
        if self.encoded_size_worst_case() <= max_bytes {
            report.after = self.encoded_size_worst_case();
            return report;
        }

        // 阶段 6（最后手段）：nat_profile.endpoints
        if let Some(profile) = self.nat_profile.as_ref() {
            if !profile.endpoints.is_empty() {
                // 保留优先级最高的候选（priority 越大越优先）。
                let mut endpoints = profile.endpoints.clone();
                endpoints.sort_by_key(|c| std::cmp::Reverse(c.priority));
                let len = endpoints.len();
                let keep = self.max_prefix_len(len, max_bytes, |probe, k| {
                    if let Some(p) = probe.nat_profile.as_mut() {
                        p.endpoints = endpoints[..k].to_vec();
                    }
                });
                if keep < len {
                    report.dropped_endpoints = len - keep;
                    if let Some(p) = self.nat_profile.as_mut() {
                        p.endpoints = endpoints[..keep].to_vec();
                    }
                }
            }
        }

        report.after = self.encoded_size_worst_case();
        report.over_budget = report.after > max_bytes;
        report
    }

    /// 邻居声明的**相关性排序**（返回下标，最好者在前）。
    ///
    /// 排序键：丢包率低 → RTT 小 → node_id 小（稳定、可复现）。
    fn neighbor_relevance_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.neighbors.len()).collect();
        order.sort_by(|&a, &b| {
            let na = &self.neighbors[a];
            let nb = &self.neighbors[b];
            let ra = na.rtt_min_ms.unwrap_or(na.rtt_ms);
            let rb = nb.rtt_min_ms.unwrap_or(nb.rtt_ms);
            na.loss_rate
                .partial_cmp(&nb.loss_rate)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| ra.cmp(&rb))
                .then_with(|| na.rtt_ms.cmp(&nb.rtt_ms))
                .then_with(|| na.node_id.cmp(&nb.node_id))
        });
        order
    }

    /// 清掉相关性排名 `k` 之后那些邻居的**可选测量字段**
    /// （`rtt_min_ms` / `jitter_ms`），返回被清掉的邻居条数。
    ///
    /// **成员关系保留** ⇒ 双向边确认不受影响（只丢「细化测量」，
    /// 路由质量权重退化为 `rtt_ms` + `loss_rate`）。
    fn strip_optional_beyond(&mut self, order: &[usize], k: usize) -> usize {
        let mut stripped = 0usize;
        for (rank, &idx) in order.iter().enumerate() {
            if rank < k {
                continue;
            }
            let entry = &mut self.neighbors[idx];
            if entry.rtt_min_ms.is_some() || entry.jitter_ms.is_some() {
                entry.rtt_min_ms = None;
                entry.jitter_ms = None;
                stripped += 1;
            }
        }
        stripped
    }

    /// 二分查找「前 k 个元素」时，仍能装进 `max_bytes` 的最大 k。
    ///
    /// 体积随 k 单调不减（少一个元素只会更小），故可二分。
    /// 返回 0 表示一个都不留也装不下 —— 调用方据此判定 `over_budget`。
    fn max_prefix_len<F>(&self, len: usize, max_bytes: usize, mut apply: F) -> usize
    where
        F: FnMut(&mut NodeDescriptor, usize),
    {
        let mut lo = 0usize;
        let mut hi = len;
        let mut best = 0usize;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let mut probe = self.clone();
            apply(&mut probe, mid);
            if probe.encoded_size_worst_case() <= max_bytes {
                best = mid;
                lo = mid + 1;
            } else {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
        best
    }
}

/// 编码某值的字节长度（失败按 0 计）。
fn enc_len<T: Serialize>(value: &T) -> usize {
    rmp_serde::to_vec_named(value).map(|v| v.len()).unwrap_or(0)
}

/// 描述符各字段的**序列化字节画像**（定位「哪个字段把单帧撑爆」）。
///
/// 字段字节数 = 该字段值自身的 MessagePack 编码长度（不含键名与 map 头开销），
/// 故各字段之和小于 `total`；差值计入 `base`（固定字段 + 编码结构开销）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescriptorSizes {
    /// 整个描述符的序列化字节数。
    pub total: usize,
    /// 固定字段与编码结构开销。
    pub base: usize,
    /// `neighbors` 字节数。
    pub neighbors: usize,
    /// `tags` 字节数。
    pub tags: usize,
    /// `subnet_cidrs` 字节数。
    pub subnet_cidrs: usize,
    /// `announced_relays` 字节数。
    pub announced_relays: usize,
    /// `nat_profile` 字节数（含 `nat_endpoints`）。
    pub nat_profile: usize,
    /// `nat_profile.endpoints` 字节数（已含在 `nat_profile` 内）。
    pub nat_endpoints: usize,
    /// `agent_capabilities` 字节数。
    pub agent_capabilities: usize,
    /// `alias` 字节数。
    pub alias: usize,
}

impl DescriptorSizes {
    /// 最大的可变字段名（`"base"` 表示都是固定字段）。
    pub fn largest_field(&self) -> &'static str {
        let mut best = ("base", self.base);
        for (name, size) in [
            ("neighbors", self.neighbors),
            ("tags", self.tags),
            ("subnet_cidrs", self.subnet_cidrs),
            ("announced_relays", self.announced_relays),
            ("nat_profile.endpoints", self.nat_endpoints),
            ("agent_capabilities", self.agent_capabilities),
            ("alias", self.alias),
        ] {
            if size > best.1 {
                best = (name, size);
            }
        }
        best.0
    }
}

/// 构造期裁剪的结果（供日志与计数使用）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrimReport {
    /// 裁剪前的序列化字节数。
    pub before: usize,
    /// 裁剪后的序列化字节数。
    pub after: usize,
    /// 是否发生过裁剪。
    pub trimmed: bool,
    /// 裁剪后仍然超标（固定字段本身就超限）。
    pub over_budget: bool,
    /// 丢弃的邻居条数。
    pub dropped_neighbors: usize,
    /// 被清掉可选测量字段（`rtt_min_ms` / `jitter_ms`）的邻居条数。
    pub stripped_optional_neighbors: usize,
    /// 丢弃的标签数。
    pub dropped_tags: usize,
    /// 丢弃的子网宣告数。
    pub dropped_subnets: usize,
    /// 丢弃的共享中继摘要数。
    pub dropped_relays: usize,
    /// 丢弃的 NAT 候选地址数。
    pub dropped_endpoints: usize,
}

#[cfg(test)]
mod nat_profile_wire_tests {
    use super::*;
    use mobihop_proto::{CandidateAddr, CandidateKind};

    #[derive(Serialize)]
    struct LegacyNatProfile {
        mapping: String,
        filtering: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mapped_port: Option<u16>,
    }

    #[test]
    fn nat_profile_without_new_fields_is_byte_identical_to_legacy() {
        let legacy = LegacyNatProfile {
            mapping: "EIM".into(),
            filtering: "APDF".into(),
            mapped_port: Some(51820),
        };
        let current = NatProfile {
            mapping: "EIM".into(),
            filtering: "APDF".into(),
            mapped_port: Some(51820),
            port_step: None,
            endpoints: Vec::new(),
        };
        assert_eq!(
            rmp_serde::to_vec_named(&current).unwrap(),
            rmp_serde::to_vec_named(&legacy).unwrap()
        );
    }

    #[test]
    fn signed_descriptor_covers_nat_profile_endpoints_and_port_step() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        desc.sig_version = Some(2);
        desc.nat_profile = Some(NatProfile {
            mapping: "APDM".into(),
            filtering: "APDF".into(),
            mapped_port: Some(41000),
            port_step: Some(2),
            endpoints: vec![Candidate::new(
                CandidateAddr::V4 {
                    ip: [192, 168, 1, 10],
                    port: 51820,
                },
                CandidateKind::Host,
            )],
        });
        desc.sign(&id).unwrap();
        let raw = rmp_serde::to_vec_named(&desc).unwrap();
        let decoded = NodeDescriptor::from_bytes(&raw).unwrap();
        decoded.verify().expect("签名应通过");
        let prof = decoded.nat_profile.as_ref().unwrap();
        assert_eq!(prof.port_step, Some(2));
        assert_eq!(prof.endpoints.len(), 1);

        // 篡改 endpoints（例如恶意中继企图劫持候选地址）必须验签失败。
        let mut tampered = desc.clone();
        tampered.raw_signed_bytes = None;
        tampered.nat_profile.as_mut().unwrap().endpoints[0] = Candidate::new(
            CandidateAddr::V4 {
                ip: [203, 0, 113, 66],
                port: 51820,
            },
            CandidateKind::ServerReflexive,
        );
        assert!(
            tampered.verify().is_err(),
            "篡改 endpoints 必须导致验签失败"
        );
    }

    #[test]
    fn announced_relays_are_signed_and_omitted_when_empty() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut empty_desc = NodeDescriptor::new(&id, &tun);
        empty_desc.sig_version = Some(2);
        empty_desc.sign(&id).unwrap();
        let empty_raw = rmp_serde::to_vec_named(&empty_desc).unwrap();
        let empty_text = String::from_utf8_lossy(&empty_raw);
        assert!(
            !empty_text.contains("announced_relays"),
            "为空时不应序列化 announced_relays 键以兼容旧节点"
        );

        let mut desc = NodeDescriptor::new(&id, &tun);
        desc.sig_version = Some(2);
        desc.announced_relays = vec![SharedRelaySummary {
            kind: "cloudflareEdgeRoom".into(),
            addr: "relay.example.com".into(),
            label: Some("team-relay".into()),
            has_monitor: true,
        }];
        desc.sign(&id).unwrap();
        let raw = rmp_serde::to_vec_named(&desc).unwrap();
        let decoded = NodeDescriptor::from_bytes(&raw).unwrap();
        decoded.verify().expect("携带 announced_relays 应验签通过");
        assert_eq!(decoded.announced_relays.len(), 1);
        assert_eq!(decoded.announced_relays[0].addr, "relay.example.com");

        let mut tampered = decoded.clone();
        tampered.raw_signed_bytes = None;
        tampered.announced_relays[0].addr = "evil.example.com".into();
        assert!(
            tampered.verify().is_err(),
            "篡改 announced_relays 必须验签失败"
        );
    }
}

/// 构造期总体积预算（裁剪 → 签名 → 对端验签）。
#[cfg(test)]
mod budget_tests {
    use super::*;
    use mobihop_proto::MAX_FRAME;

    /// 造一条**故意超大**的描述符（邻居声明撑爆单帧）。
    fn oversized_descriptor(identity: &IdentityKey, tunnel: &TunnelKey) -> NodeDescriptor {
        let mut desc = NodeDescriptor::new(identity, tunnel);
        desc.neighbors = (1..=48u8)
            .map(|i| NeighborEntry {
                node_id: NodeId([i; 8]),
                rtt_ms: 10 + u32::from(i),
                loss_rate: 0.01 * f64::from(i),
                rtt_min_ms: Some(5),
                jitter_ms: Some(1),
            })
            .collect();
        desc.tags = (0..8).map(|i| format!("tag-{i}")).collect();
        desc
    }

    /// ① 裁剪后体积 ≤ 阈值，且**签名仍可验**（裁剪必须发生在签名前）。
    #[test]
    fn trim_to_budget_shrinks_to_budget_and_signature_still_verifies() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = oversized_descriptor(&id, &tun);
        assert!(
            desc.encoded_size() > MAX_FRAME,
            "构造的描述符必须超过单帧上限（{}）",
            desc.encoded_size()
        );

        let report = desc.trim_to_budget(DESCRIPTOR_MAX_BYTES);
        assert!(report.trimmed, "超限描述符必须被裁剪");
        assert!(
            report.after <= DESCRIPTOR_MAX_BYTES,
            "裁剪后体积 {} 必须 ≤ 预算 {}",
            report.after,
            DESCRIPTOR_MAX_BYTES
        );
        assert!(
            !report.over_budget,
            "邻居/标签裁剪后应能装进预算（报告: {report:?}）"
        );
        assert!(report.dropped_neighbors > 0, "应优先裁剪邻居声明");

        // 裁剪发生在**签名前** ⇒ 签名覆盖裁剪后的内容 ⇒ 对端验签通过。
        desc.sign(&id).unwrap();
        let raw = rmp_serde::to_vec_named(&desc).unwrap();
        assert!(raw.len() <= MAX_FRAME, "裁剪后应能装进单帧");
        let decoded = NodeDescriptor::from_bytes(&raw).unwrap();
        decoded.verify().expect("裁剪后的描述符必须仍能验签");
    }

    /// 裁剪优先级：先裁 `neighbors`，再 `tags` / `subnet_cidrs` / `announced_relays`。
    #[test]
    fn trim_keeps_the_most_relevant_neighbors() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        // 造 30 个邻居：前 3 个质量最好（低 RTT / 低丢包），其余很差。
        desc.neighbors = (0..30u32)
            .map(|i| {
                let good = i < 3;
                NeighborEntry {
                    node_id: NodeId([(i % 250 + 1) as u8; 8]),
                    rtt_ms: if good { 5 } else { 900 },
                    loss_rate: if good { 0.0 } else { 0.9 },
                    rtt_min_ms: Some(if good { 3 } else { 800 }),
                    jitter_ms: Some(1),
                }
            })
            .collect();
        let good_ids: Vec<NodeId> = desc.neighbors[..3].iter().map(|n| n.node_id).collect();

        let report = desc.trim_to_budget(DESCRIPTOR_MAX_BYTES);
        assert!(report.trimmed);
        assert!(
            desc.neighbors.len() < 30,
            "邻居应被裁剪（剩 {}）",
            desc.neighbors.len()
        );
        for id in good_ids {
            assert!(desc.has_neighbor(id), "质量最好的邻居必须被保留");
        }
    }

    /// 邻居数超预算时，与本机有**新鲜链路**（受保护）的邻居必须保留。
    ///
    /// 双向边确认要求双方互相声明 ⇒ 砍掉「与本机直连那条边」的邻居声明，
    /// 等于自己把这条边作废 ⇒ 断链（表现为「反复重启才能连通」）。
    /// 装不下时应该走**跨帧分片**，而不是删掉受保护的邻居。
    #[test]
    fn trim_keeps_protected_neighbors() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        desc.neighbors = (0..40u32)
            .map(|i| NeighborEntry {
                node_id: NodeId([(i % 250 + 1) as u8; 8]),
                rtt_ms: 50,
                loss_rate: 0.5,
                rtt_min_ms: Some(40),
                jitter_ms: Some(9),
            })
            .collect();
        // 前 3 个模拟「与本机有新鲜链路」的邻居。
        let protected: Vec<NodeId> = desc.neighbors.iter().take(3).map(|n| n.node_id).collect();
        assert!(desc.encoded_size() > DESCRIPTOR_MAX_BYTES);

        let report = desc.trim_to_budget_protected(DESCRIPTOR_MAX_BYTES, &protected);
        assert!(report.trimmed);
        for id in &protected {
            assert!(
                desc.has_neighbor(*id),
                "与本机有新鲜链路的邻居必须保留（否则双向边确认失败 ⇒ 断链）"
            );
        }
        assert!(
            report.stripped_optional_neighbors > 0,
            "应先丢可选测量字段（保成员、丢细化），而不是整条删"
        );
        assert!(
            report.dropped_neighbors > 0,
            "丢可选字段仍装不下时，才整条删不受保护的邻居"
        );
        // 裁剪后仍要能签名 + 验签。
        desc.sign(&id).unwrap();
        desc.verify().expect("裁剪后的描述符必须仍能验签");
    }

    /// `signature` 是 `Vec<u8>`：MessagePack 按「u8 数组」编码 ⇒ 每个 ≥128 的字节
    /// 多占 1 字节 ⇒ **同一份描述符每次重签的线上体积会抖动**（最多 64 字节）。
    ///
    /// 这正是「节点反复重启才能连通」的隐性根因：刚好卡在单帧边界上的描述符
    /// 会「时大时小」⇒ 时而装得进单帧、时而装不进 ⇒ 对端时而收得到。
    /// 因此裁剪预算必须按**最坏情况**留量。
    #[test]
    fn signature_bytes_make_wire_size_jitter() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        let mut sizes = Vec::new();
        for _ in 0..32 {
            desc.sign(&id).unwrap();
            sizes.push(desc.encoded_size());
        }
        let min = sizes.iter().min().copied().unwrap();
        let max = sizes.iter().max().copied().unwrap();
        assert!(
            max - min <= 64,
            "签名字节造成的体积抖动必须在 64 字节内（实测 {min}..{max}）"
        );
        let worst = desc.encoded_size_worst_case();
        assert!(worst >= max, "最坏情况测量 {worst} 必须 ≥ 实际最大值 {max}");
    }

    /// 体积画像：能看出「哪个字段撑爆的」。
    #[test]
    fn field_sizes_report_the_largest_field() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = oversized_descriptor(&id, &tun);
        let sizes = desc.field_sizes();
        assert_eq!(sizes.total, desc.encoded_size());
        assert!(
            sizes.neighbors > 0 && sizes.tags > 0,
            "可变字段字节数必须分别统计（{sizes:?}）"
        );
        assert_eq!(sizes.largest_field(), "neighbors");

        desc.neighbors.clear();
        desc.tags = (0..20).map(|i| format!("a-very-long-tag-{i:04}")).collect();
        let sizes = desc.field_sizes();
        assert_eq!(sizes.largest_field(), "tags");
    }

    /// 不超预算时**不裁剪**（描述符逐字节不变 ⇒ 签名基线不变）。
    #[test]
    fn trim_is_a_noop_below_budget() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        let before = desc.encoded_size();
        let report = desc.trim_to_budget(DESCRIPTOR_MAX_BYTES);
        assert!(!report.trimmed);
        assert!(!report.over_budget);
        assert_eq!(report.before, before);
        assert_eq!(report.after, before);
    }

    #[test]
    fn peer_relay_meta_roundtrip_and_eligibility() {
        let base = CAP_OS_LINUX | CAP_SUBNET_GATEWAY | CAP_EXIT_NODE;
        let meta = PeerRelayMeta {
            capacity: RelayCapacityTier::High,
            load: RelayLoadTier::Moderate,
            constrained: false,
        };
        let encoded = with_peer_relay_meta(base, meta);
        // 不得与 OS 位、子网网关或出口节点位冲突。
        assert_eq!(encoded & CAP_OS_MASK, CAP_OS_LINUX);
        assert_ne!(encoded & CAP_SUBNET_GATEWAY, 0);
        assert_ne!(encoded & CAP_EXIT_NODE, 0);
        assert_ne!(encoded & CAP_RELAY, 0);
        assert_eq!(decode_peer_relay_meta(encoded), Some(meta));
        assert!(is_peer_relay_eligible(encoded));

        // 未声明 CAP_RELAY 时返回 None，且不入选 Peer Relay。
        assert_eq!(decode_peer_relay_meta(base), None);
        assert!(!is_peer_relay_eligible(base));

        // 受限节点与过载节点自动排除。
        let constrained = with_peer_relay_meta(
            CAP_OS_ANDROID,
            PeerRelayMeta {
                capacity: RelayCapacityTier::Medium,
                load: RelayLoadTier::Idle,
                constrained: true,
            },
        );
        assert!(!is_peer_relay_eligible(constrained));

        let overloaded = with_peer_relay_meta(
            encoded,
            PeerRelayMeta {
                capacity: RelayCapacityTier::High,
                load: RelayLoadTier::Overloaded,
                constrained: false,
            },
        );
        assert!(!is_peer_relay_eligible(overloaded));
        assert_eq!(
            decode_peer_relay_meta(overloaded).unwrap().load,
            RelayLoadTier::Overloaded
        );
    }

    #[test]
    fn profile_appearance_capability_bits_roundtrip_without_clobbering_other_bits() {
        let base = CAP_OS_LINUX | CAP_SUBNET_GATEWAY | CAP_EXIT_NODE | CAP_RELAY;
        let encoded = with_profile_appearance(base, Some("server"), Some("#a855f7"));
        assert_eq!(
            decode_profile_appearance(encoded),
            Some(("server".to_string(), "#a855f7".to_string()))
        );
        assert_eq!(encoded & CAP_OS_MASK, CAP_OS_LINUX);
        assert_ne!(encoded & CAP_SUBNET_GATEWAY, 0);
        assert_ne!(encoded & CAP_EXIT_NODE, 0);
        assert_ne!(encoded & CAP_RELAY, 0);

        // 未知图标回退默认图标；缺省配色回退默认色。
        let unknown_icon = with_profile_appearance(0, Some("future-icon"), Some("not-a-color"));
        assert_eq!(
            decode_profile_appearance(unknown_icon),
            Some(("laptop".to_string(), "#22d3ee".to_string()))
        );
        assert_eq!(with_profile_appearance(base, None, None), base);
        assert_eq!(decode_profile_appearance(base), None);

        // 幂等清除外观位后回到原始能力位。
        let cleared = with_profile_appearance(encoded, None, None);
        assert_eq!(cleared, base);
        assert_eq!(decode_profile_appearance(cleared), None);
    }
}
