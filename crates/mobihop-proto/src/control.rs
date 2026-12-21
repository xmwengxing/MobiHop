//! 控制面消息序列化（MessagePack / rmp-serde，ADR-0005）。
//!
//! 提供通用编解码入口：Ping/Pong（M1）、E2E 握手 [`HandshakeMsg`]、HolePunch/候选地址（M4）、
//! RelayMgmt（M6）。Agent RPC 载荷是 JSON（见 [`crate::agent`]），不走本模块的 MessagePack；
//! 数据面 Data 不走 serde（零拷贝）。

use std::net::SocketAddr;

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::header::NodeId;
use crate::ProtoError;

/// 将控制消息编码为 MessagePack（named 形式，自描述、利于版本演进）。
pub fn encode_msg<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtoError> {
    rmp_serde::to_vec_named(msg).map_err(|e| ProtoError::Serialization(e.to_string()))
}

/// 从 MessagePack 解码控制消息。
pub fn decode_msg<T: DeserializeOwned>(buf: &[u8]) -> Result<T, ProtoError> {
    rmp_serde::from_slice(buf).map_err(|e| ProtoError::Serialization(e.to_string()))
}

/// 链路测量请求（携带发送时间戳与随机 nonce 用于 RTT/丢包）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ping {
    pub timestamp_ms: u64,
    pub nonce: u64,
}

/// 链路测量应答（回显 nonce 与接收时间戳）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    pub timestamp_ms: u64,
    pub nonce: u64,
}

/// D7：可选大块随机字节用 MessagePack bin（而非整数数组）编码。
mod optional_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_bytes(bytes),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Option::<serde_bytes::ByteBuf>::deserialize(deserializer)?;
        Ok(value.map(serde_bytes::ByteBuf::into_vec))
    }
}
/// E2E 会话握手消息（MessageType::Handshake 载荷，MessagePack；PROTOCOL_DESIGN §3.5）。
///
/// 三消息流程：发起方 `Init`(Noise msg1) → 响应方 `Reply`(Noise msg2) →
/// 发起方 `KeyMaterial`(经 Noise 传输态加密的会话主密钥)。Noise 自身提供加密与认证，
/// 故握手帧不置 Encrypted 标志；响应方须校验远端静态密钥与描述符 `tunnel_pubkey` 一致。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeMsg {
    /// 发起方第一条握手消息（`-> e, es, s, ss`）。
    Init { noise: Vec<u8> },
    /// 响应方第二条握手消息（`<- e, ee, se, psk`）。
    Reply { noise: Vec<u8> },
    /// D7：混合握手的响应方第二条消息。
    ///
    /// 与 `Reply` 的 Noise 内容相同，但 `noise` 用 MessagePack **bin** 编码：
    /// ML-KEM-768 封装公钥（1184B）若按 `Vec<u8>` 的默认整数数组编码会膨胀到
    /// 约 2.4KB，超过 `MAX_FRAME`。旧节点不会协商 PQ，因此永远收不到本变体。
    PqReply {
        #[serde(with = "serde_bytes")]
        noise: Vec<u8>,
    },
    /// 发起方输送会话主密钥（Noise 传输态密文）。
    KeyMaterial {
        wire: Vec<u8>,
        /// D7：混合握手的 ML-KEM-768 密文（1088B），bin 编码。
        ///
        /// 仅在双方通过 Noise 认证载荷协商出混合握手时出现；旧节点解码时
        /// 忽略未知字段（得到 `None`），因此保持向后兼容。
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "optional_bytes"
        )]
        pq_ciphertext: Option<Vec<u8>>,
    },
    /// H2-2：密钥确认（ADR-0016）。
    ///
    /// 双方对同一 `data_key` 各自算出 `key_confirmation(data_key)`；发起方在
    /// `KeyMaterial` 后紧跟一条本消息，响应方比对后即可区分「密钥一致」与
    /// 「密钥派生/握手被换」。旧节点不认识本变体，解码失败后丢帧 ——
    /// 此时会话已由 `KeyMaterial` 建立，不影响互通（仅少了确认信号）。
    Reply2 { key_confirm: [u8; 32] },
}

// ---------------------------------------------------------------------------
// M4：NAT 穿透 / 候选地址 / 打洞协调（MessageType::HolePunch 载荷）
// 仅依据 RFC 4787（NAT 行为术语）与 RFC 8445（候选优先级）的公开概念全新定义。
// ---------------------------------------------------------------------------

/// 候选基准优先级（RFC 8445 风格：Host > ServerReflexive > Relayed）。
pub const PRIORITY_HOST: u32 = 1_000_000;
pub const PRIORITY_REFLEXIVE: u32 = 500_000;
pub const PRIORITY_RELAYED: u32 = 100_000;
/// P4.4：同类型候选中的 IPv6 优先增量（RFC 6724 的「同范围优先 v6」）。
pub const PRIORITY_IPV6_BONUS: u32 = 10_000;

/// 候选传输地址：`SocketAddr` 的跨平台等价表示。
///
/// 不直接 serde `SocketAddr`（不同平台/版本编码不稳定），V4 用 4B、V6 用 16B。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CandidateAddr {
    V4 { ip: [u8; 4], port: u16 },
    V6 { ip: [u8; 16], port: u16 },
}

impl CandidateAddr {
    /// 端口。
    pub fn port(self) -> u16 {
        match self {
            Self::V4 { port, .. } | Self::V6 { port, .. } => port,
        }
    }

    /// 主机地址字节（V4 = 4B，V6 = 16B），用于 NAT 过滤的「地址」维度比较。
    pub fn host_bytes(self) -> Vec<u8> {
        match self {
            Self::V4 { ip, .. } => ip.to_vec(),
            Self::V6 { ip, .. } => ip.to_vec(),
        }
    }

    pub fn is_v6(self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    /// 保留 IP、替换端口（NAT 分配外部端口时使用）。
    pub fn with_port(self, port: u16) -> Self {
        match self {
            Self::V4 { ip, .. } => Self::V4 { ip, port },
            Self::V6 { ip, .. } => Self::V6 { ip, port },
        }
    }
}

impl From<SocketAddr> for CandidateAddr {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::V4 {
                ip: v4.ip().octets(),
                port: v4.port(),
            },
            SocketAddr::V6(v6) => Self::V6 {
                ip: v6.ip().octets(),
                port: v6.port(),
            },
        }
    }
}

impl From<CandidateAddr> for SocketAddr {
    fn from(addr: CandidateAddr) -> Self {
        match addr {
            CandidateAddr::V4 { ip, port } => {
                SocketAddr::from((std::net::Ipv4Addr::from(ip), port))
            }
            CandidateAddr::V6 { ip, port } => {
                SocketAddr::from((std::net::Ipv6Addr::from(ip), port))
            }
        }
    }
}

/// 候选类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CandidateKind {
    /// 本机接口地址。
    Host,
    /// STUN-lite 反射地址。
    ServerReflexive,
    /// 中继地址。
    Relayed,
}

/// 单个候选地址（带类型与优先级）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub addr: CandidateAddr,
    pub kind: CandidateKind,
    pub priority: u32,
}

impl Candidate {
    pub fn new(addr: CandidateAddr, kind: CandidateKind) -> Self {
        let base = match kind {
            CandidateKind::Host => PRIORITY_HOST,
            CandidateKind::ServerReflexive => PRIORITY_REFLEXIVE,
            CandidateKind::Relayed => PRIORITY_RELAYED,
        };
        // 同类型候选优先 IPv6：不改变 v4 的既有优先级，只给 v6 一个稳定增量。
        let priority = if addr.is_v6() {
            base.saturating_add(PRIORITY_IPV6_BONUS)
        } else {
            base
        };
        Self {
            addr,
            kind,
            priority,
        }
    }
}

/// HolePunch / STUN-lite 控制消息（MessagePack 编码，作为 `0x05 HolePunch` 帧载荷）。
///
/// 流程：向已连接公网邻居 `StunQuery`→`StunResponse` 得反射地址 → 经中继交换
/// `PunchRequest`/`PunchReply` 约定同步时间戳与候选 → 窗口内高频 `PunchProbe` →
/// 直连探测成功后以 `PunchAck` 作为「先探测后切换」的凭据。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PunchMessage {
    /// 向已连接公网邻居询问本端反射地址（STUN-lite）。
    StunQuery { nonce: u64 },
    /// 反射地址应答。
    StunResponse {
        nonce: u64,
        reflexive: CandidateAddr,
    },
    /// 经中继转发的打洞请求（携带本端候选 + 约定同步时间戳 + 可选相对同步延迟）。
    PunchRequest {
        from: NodeId,
        candidates: Vec<Candidate>,
        punch_at_ms: u64,
        nonce: u64,
        /// 相对同步延迟（毫秒）：新节点收到请求后延迟该时长启动同步探测，
        /// 免疫两台设备的墙钟偏差并省去固定 `window_ms`（3s）空等；
        /// 旧节点不携带该字段时为 `None`，回退到 `punch_at_ms`。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sync_delay_ms: Option<u64>,
    },
    /// 打洞应答（携带本端候选，确认参与同步打洞）。
    PunchReply {
        from: NodeId,
        candidates: Vec<Candidate>,
        nonce: u64,
    },
    /// 同步打洞窗口内的高频探测包。
    PunchProbe { from: NodeId, nonce: u64 },
    /// 直连探测确认（先探测后切换的凭据）。
    ///
    /// `observed` 是**响应方看到的探测源地址**，即发起方在该条直连路径上的
    /// 真实外部映射。发起方据此校准下一轮端口喷洒的 `skip`：
    /// 多 STUN 映射增量只能估计分配步长，只有真实回包能给出该对端的准确偏移。
    /// 旧节点不携带该字段时按 `None` 处理，行为回退到静态 `skip`。
    PunchAck {
        from: NodeId,
        nonce: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed: Option<CandidateAddr>,
    },
}

// ---------------------------------------------------------------------------
// M6：专用中继管理面（MessageType::RelayMgmt / 0x06 帧载荷）
//
// 洁净室定义：仅承载「准入 / 保活 / 计量」元信息，绝不携带端到端会话密钥，
// 也绝不承载解密后的 IP 包。令牌原文永不上线：节点只提交 BLAKE3(token) 摘要。
// ---------------------------------------------------------------------------

/// 中继侧单会话流量统计快照（tx/rx 字节与包累计数）。
///
/// 由中继在 [`RelayMessage::Stats`] 中下发给节点；字段为累计值，节点自行差分。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStats {
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
}

/// 盲中继房间容量参数（U-26 方案 A：`AuthAccept.room_limit`）。
///
/// **只包含中继自己公布的上限 + 本房间的累计拒绝数**，不含任何成员身份、地址、房间人数，
/// 因此不改变"零知识转发"边界（ADR 草案：`架构与安全文档`）。
/// 客户端据此可以：
/// 1. 在 `status` 里显示"经中继 · 上限 x Mbps"；
/// 2. 发现 `rejected_packets` 持续增长时给出可见告警（默认 1 MiB/s ≈ 8 Mbps 很容易撞上）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRoomLimit {
    /// 整房间每滑动窗口的字节上限。
    pub max_bytes_per_window: u64,
    /// 整房间每滑动窗口的包数上限。
    pub max_packets_per_window: u64,
    /// 滑动窗口长度（毫秒）。
    pub window_ms: u64,
    /// 本房间累计因限速/配额被丢弃的帧数（房间级，不是单节点）。
    pub rejected_packets: u64,
}

impl RelayRoomLimit {
    /// 换算成"等效持续速率"（bit/s）：窗口上限 ÷ 窗口长度。
    ///
    /// 例：1 MiB/1 s ⇒ 8_388_608 bit/s（≈ 8.4 Mbps），这正是默认房间配置的实际上限。
    pub fn bytes_per_sec(&self) -> Option<u64> {
        if self.window_ms == 0 {
            return None;
        }
        Some(self.max_bytes_per_window.saturating_mul(1000) / self.window_ms)
    }

    /// 等效持续包速率（pkt/s）。
    pub fn packets_per_sec(&self) -> Option<u64> {
        if self.window_ms == 0 {
            return None;
        }
        Some(self.max_packets_per_window.saturating_mul(1000) / self.window_ms)
    }
}

/// 中继拒绝 / 断开 / 错误的统一原因码。
///
/// 刻意把「令牌错误」与「节点未注册」等认证失败合并为一个不透明原因，
/// 避免为离线爆破令牌提供 oracle；令牌原文绝不出现在线上或日志中。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayReason {
    /// 令牌认证失败或节点未注册（合并，避免认证 oracle）。
    AuthFailed,
    /// 配额耗尽。
    QuotaExceeded,
    /// 触发限速。
    RateLimited,
    /// 心跳超时。
    HeartbeatTimeout,
    /// 会话过期。
    SessionExpired,
    /// 畸形帧。
    MalformedFrame,
    /// 对端已离开。
    PeerGone,
    /// 运维主动关闭。
    OperatorShutdown,
    /// 其它内部错误。
    Internal,
    /// 盲中继房间模式：`Register` 未携带非零 `room_tag`（或与当前房间不符）。
    ///
    /// 只在盲中继上出现；文案不包含任何网络名 / 口令 / 房间标签原文。
    RoomRequired,
    /// 公共盲中继的房间数已达容量上限（运维扩容：多实例分片）。
    RoomCapacity,
}

/// 专用中继管理消息（MessagePack 编码，作为 `0x06 RelayMgmt` 帧载荷）。
///
/// 流程：节点提交 `Register{token_hash}` → 中继回 `AuthAccept{session_id}` 或
/// `AuthReject` → 节点以 `SessionBind` 确认绑定 → 周期 `Heartbeat` 保活、中继按需
/// 回 `Stats` → 任一方 `Disconnect` 结束；异常以 `ErrorReport` 上报。
///
/// 安全纪律：
/// - `token_hash = BLAKE3(token)`，节点只提交摘要，令牌原文永不上线、永不写日志；
/// - 本消息只承载准入 / 保活 / 计量元信息，**绝不**携带端到端会话密钥；
/// - 中继对 `Data` / `Handshake` / `HolePunch` 等过境帧只读 32B 头部做零拷贝转发，
///   不解析、不认证、更不解密载荷（端到端加解密在端节点完成）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayMessage {
    /// 节点注册：提交令牌摘要并声明期望带宽（预留，当前固定 0）。
    ///
    /// **盲中继房间（ADR-0009）**：`room_tag` 为可选房间标签，只在盲中继模式下使用。
    /// 令牌中继保持 `room_tag = None`，编码与旧版**逐字节一致**（`skip_serializing_if`
    /// 保证 None 时字段完全不出现），旧节点 / 旧中继可照常互通。
    Register {
        node_id: NodeId,
        token_hash: Vec<u8>,
        requested_kbps: u32,
        /// 派生房间标签（8 字节）。节点由 `BLAKE3_keyed(psk, "mobihop/relay-room/v1")[0..8]`
        /// 现算，配置中不落盘明文；中继只能看到标签、无法反推网络名 / 口令。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room_tag: Option<[u8; 8]>,
    },
    /// 认证通过，下发会话号与心跳周期。
    AuthAccept {
        node_id: NodeId,
        session_id: u64,
        heartbeat_interval_ms: u32,
        /// 盲中继房间容量（U-26 方案 A）。令牌中继与旧版中继为 `None`，
        /// `skip_serializing_if` 保证此时编码与旧版**逐字节一致**。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room_limit: Option<RelayRoomLimit>,
        /// 中继观察到的该节点真实 UDP 源地址（Zero-RTT 反射地址，仅回给节点本人）。
        /// 不跨节点共享，不破坏 ADR-0009 零知识转发边界；为 `None` 时编码与旧版逐字节一致。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_addr: Option<CandidateAddr>,
    },
    /// 认证拒绝（不回显令牌、不暴露具体失败原因）。
    AuthReject {
        node_id: NodeId,
        reason: RelayReason,
    },
    /// 会话绑定确认（对应 `RelaySessionManager::bind`）。
    SessionBind { node_id: NodeId, session_id: u64 },
    /// 心跳保活。
    Heartbeat {
        node_id: NodeId,
        seq: u64,
        sent_at_ms: u64,
    },
    /// 流量统计下发。
    Stats {
        node_id: NodeId,
        stats: RelayStats,
        /// 中继观察到的该节点最新 UDP 源地址（仅回给节点本人，供心跳期间感知 NAT 映射变化）。
        /// 为 `None` 时编码与旧版逐字节一致。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_addr: Option<CandidateAddr>,
    },
    /// 断开会话。
    Disconnect {
        node_id: NodeId,
        reason: RelayReason,
    },
    /// 错误上报（双向）。
    ErrorReport {
        node_id: NodeId,
        reason: RelayReason,
        detail: String,
    },
    /// N2：中继发现（请求）。
    ///
    /// 客户端只知道 `域名:端口`、不知道中继 NodeId 时发送：`src = 本机 NodeId`、
    /// `dst = 0`，载荷即本变体。盲中继的 `room::run_pump` 不校验帧头 `dst`，因此
    /// 请求不需要先知道中继身份；**不建会话、不建房间、不计费**。
    ///
    /// 追加在枚举末尾：老中继解码到未知变体失败后静默丢弃（既有行为），
    /// 老客户端也不认识 `DiscoverReply`，双向都不破坏旧版本。
    ///
    /// 防放大：请求带 8 字节 `room_tag`、应答为 `nil`，因此应答天然比请求小；
    /// **不要**用尾随字节把请求填充到某个长度——`UdpHub::decode_frame_exact`
    /// 会把带多余字节的帧判为非法并在进入 pump 前丢弃（N2 实测踩坑）。
    Discover {
        node_id: NodeId,
        version: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room_tag: Option<[u8; 8]>,
    },
    /// N2：中继发现（应答）。`node_id` 为中继自身 NodeId；不回显房间标签。
    DiscoverReply {
        node_id: NodeId,
        version: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room_tag: Option<[u8; 8]>,
    },
}

#[cfg(test)]
mod handshake_wire_tests {
    use super::*;

    /// 模拟旧节点编码（没有 `pq_ciphertext` 字段），新节点必须仍能解码。
    #[derive(Serialize)]
    enum LegacyHandshake {
        KeyMaterial { wire: Vec<u8> },
    }

    #[test]
    fn legacy_key_material_without_pq_field_still_decodes() {
        let bytes = encode_msg(&LegacyHandshake::KeyMaterial {
            wire: vec![1, 2, 3, 4],
        })
        .unwrap();
        let decoded: HandshakeMsg = decode_msg(&bytes).unwrap();
        assert_eq!(
            decoded,
            HandshakeMsg::KeyMaterial {
                wire: vec![1, 2, 3, 4],
                pq_ciphertext: None,
            }
        );
    }

    /// 反向兼容：旧节点只有 `wire` 字段时，必须能忽略新节点的 `pq_ciphertext`。
    #[derive(Deserialize)]
    enum LegacyDecode {
        KeyMaterial { wire: Vec<u8> },
    }

    #[test]
    fn new_key_material_is_decodable_by_legacy_shape() {
        let msg = HandshakeMsg::KeyMaterial {
            wire: vec![9, 8, 7],
            pq_ciphertext: Some(vec![0x55; 1088]),
        };
        let bytes = encode_msg(&msg).unwrap();
        let legacy: LegacyDecode = decode_msg(&bytes).unwrap();
        let LegacyDecode::KeyMaterial { wire } = legacy;
        assert_eq!(wire, vec![9, 8, 7]);
    }
    #[test]
    fn hybrid_key_material_roundtrips_and_fits_one_frame() {
        let msg = HandshakeMsg::KeyMaterial {
            wire: vec![0xAA; 80],
            pq_ciphertext: Some(vec![0x55; 1088]),
        };
        let bytes = encode_msg(&msg).unwrap();
        assert!(
            bytes.len() < crate::MAX_FRAME,
            "混合 KeyMaterial 必须能装进单帧（{} >= {}）",
            bytes.len(),
            crate::MAX_FRAME
        );
        assert_eq!(decode_msg::<HandshakeMsg>(&bytes).unwrap(), msg);
    }

    #[test]
    fn pq_reply_payload_fits_one_frame() {
        // Noise msg2 认证载荷 = 1 字节套件 + 1184B ML-KEM 封装公钥；
        // Noise 开销约 48B，故 1240B 是真实上界。bin 编码必须让它 ≤ MAX_FRAME。
        let msg = HandshakeMsg::PqReply {
            noise: vec![0xCC; 1240],
        };
        let bytes = encode_msg(&msg).unwrap();
        assert!(bytes.len() < crate::MAX_FRAME, "{} bytes", bytes.len());
        assert_eq!(decode_msg::<HandshakeMsg>(&bytes).unwrap(), msg);
    }

    #[derive(Serialize, Deserialize)]
    enum LegacyPunchRequest {
        PunchRequest {
            from: NodeId,
            candidates: Vec<Candidate>,
            punch_at_ms: u64,
            nonce: u64,
        },
    }

    #[test]
    fn punch_request_sync_delay_is_wire_compatible_both_ways() {
        let ca = CandidateAddr::V4 {
            ip: [203, 0, 113, 1],
            port: 51820,
        };
        let candidates = vec![Candidate::new(ca, CandidateKind::ServerReflexive)];
        let legacy = LegacyPunchRequest::PunchRequest {
            from: NodeId([1; 8]),
            candidates: candidates.clone(),
            punch_at_ms: 9_000,
            nonce: 7,
        };
        let legacy_bytes = encode_msg(&legacy).unwrap();
        let current_none = PunchMessage::PunchRequest {
            from: NodeId([1; 8]),
            candidates: candidates.clone(),
            punch_at_ms: 9_000,
            nonce: 7,
            sync_delay_ms: None,
        };
        // 未设 sync_delay_ms 时与旧版编码逐字节一致。
        assert_eq!(encode_msg(&current_none).unwrap(), legacy_bytes);
        // 旧编码可由新版本无损解码。
        assert_eq!(
            decode_msg::<PunchMessage>(&legacy_bytes).unwrap(),
            current_none
        );

        // 新版携带 sync_delay_ms 时，旧解码器忽略未知字段仍能解出原字段。
        let current_some = PunchMessage::PunchRequest {
            from: NodeId([1; 8]),
            candidates,
            punch_at_ms: 9_120,
            nonce: 7,
            sync_delay_ms: Some(120),
        };
        let some_bytes = encode_msg(&current_some).unwrap();
        assert_eq!(
            decode_msg::<PunchMessage>(&some_bytes).unwrap(),
            current_some
        );
        let decoded_legacy: LegacyPunchRequest = decode_msg(&some_bytes).unwrap();
        let LegacyPunchRequest::PunchRequest {
            punch_at_ms, nonce, ..
        } = decoded_legacy;
        assert_eq!(punch_at_ms, 9_120);
        assert_eq!(nonce, 7);
    }

    #[derive(Serialize, Deserialize)]
    enum LegacyRelayMgmt {
        AuthAccept {
            node_id: NodeId,
            session_id: u64,
            heartbeat_interval_ms: u32,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            room_limit: Option<RelayRoomLimit>,
        },
        Stats {
            node_id: NodeId,
            stats: RelayStats,
        },
    }

    #[test]
    fn relay_observed_addr_is_wire_compatible_both_ways() {
        let obs = CandidateAddr::V4 {
            ip: [198, 51, 100, 9],
            port: 41234,
        };
        let legacy_accept = encode_msg(&LegacyRelayMgmt::AuthAccept {
            node_id: NodeId([2; 8]),
            session_id: 99,
            heartbeat_interval_ms: 5_000,
            room_limit: None,
        })
        .unwrap();
        let accept_none = RelayMessage::AuthAccept {
            node_id: NodeId([2; 8]),
            session_id: 99,
            heartbeat_interval_ms: 5_000,
            room_limit: None,
            observed_addr: None,
        };
        assert_eq!(encode_msg(&accept_none).unwrap(), legacy_accept);
        assert_eq!(
            decode_msg::<RelayMessage>(&legacy_accept).unwrap(),
            accept_none
        );

        let accept_some = RelayMessage::AuthAccept {
            node_id: NodeId([2; 8]),
            session_id: 99,
            heartbeat_interval_ms: 5_000,
            room_limit: None,
            observed_addr: Some(obs),
        };
        let accept_some_bytes = encode_msg(&accept_some).unwrap();
        assert_eq!(
            decode_msg::<RelayMessage>(&accept_some_bytes).unwrap(),
            accept_some
        );
        assert!(matches!(
            decode_msg::<LegacyRelayMgmt>(&accept_some_bytes).unwrap(),
            LegacyRelayMgmt::AuthAccept { session_id: 99, .. }
        ));

        let legacy_stats = encode_msg(&LegacyRelayMgmt::Stats {
            node_id: NodeId([3; 8]),
            stats: RelayStats::default(),
        })
        .unwrap();
        let stats_none = RelayMessage::Stats {
            node_id: NodeId([3; 8]),
            stats: RelayStats::default(),
            observed_addr: None,
        };
        assert_eq!(encode_msg(&stats_none).unwrap(), legacy_stats);
        let stats_some = RelayMessage::Stats {
            node_id: NodeId([3; 8]),
            stats: RelayStats::default(),
            observed_addr: Some(obs),
        };
        let stats_some_bytes = encode_msg(&stats_some).unwrap();
        assert_eq!(
            decode_msg::<RelayMessage>(&stats_some_bytes).unwrap(),
            stats_some
        );
        assert!(matches!(
            decode_msg::<LegacyRelayMgmt>(&stats_some_bytes).unwrap(),
            LegacyRelayMgmt::Stats { .. }
        ));
    }
}
