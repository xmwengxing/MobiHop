//! P2.1：RFC 5389 / RFC 8489 STUN Binding 客户端、公共服务器池并发探测与 NAT 类型判定。
//!
//! **洁净室**：本模块只依据 RFC 5389（STUN）、RFC 8489（STUNbis）与 RFC 5780（NAT 行为
//! 发现）的公开规范自行实现报文编解码、探测流程与判据，未参考/复制任何现成实现。
//!
//! ## 能力边界
//!
//! - 只做**观测与判定**：不参与选路、不打洞、不改链路质量；判定结果供
//!   `mobihop-node` 的 `PunchCoordinator`（反射候选）与状态面板（RPC Status）消费。
//! - 探测**不发源端口**：多个目的服务器用同一个 UDP socket，故「不同目的映射是否一致」
//!   是可信的映射行为观测（EIM / APDM）。
//! - 过滤行为（全锥 / 受限 / 端口受限）精确区分依赖服务器支持 `CHANGE-REQUEST`（RFC 5780）。
//!   公网服务器普遍不实现该属性时，退化为**保守判据**（按端口受限锥形 NAT3、低置信度），
//!   并逐条记录理由，绝不按「看起来好看」的方向调整。
//!
//! ## 判据摘要
//!
//! | 观测 | 结论 |
//! | --- | --- |
//! | 有效服务器 < 2（不同目的） | `Unknown`（原因：服务器不足/超时/畸形回包） |
//! | 多服务器映射一致（同 IP:port），且 `映射 == 本机出口地址:监听端口` | `Public`（无 NAT） |
//! | 多服务器映射一致（EIM） | 锥形 NAT：由过滤观测细分 `NAT1/NAT2/NAT3`，未测得时保守 `NAT3` |
//! | 同 IP 不同端口（APDM） | `NAT4`（对称 NAT） |
//! | 不同 IP 的映射 | `NAT4`（地址相关映射/多公网出口，保守按对称处理） |
//!
//! 纯函数入口为 [`classify`]，输入 [`StunObservations`]，输出 [`NatAssessment`]，
//! 便于确定性单测（无需真实网络）。

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_proto::CandidateAddr;

// ---------------------------------------------------------------------------
// 1. RFC 5389 常量与报文编解码
// ---------------------------------------------------------------------------

/// STUN magic cookie（RFC 5389 §7.1）。
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
/// Binding Request 消息类型（0b00 class=request, method=Binding）。
pub const BINDING_REQUEST_TYPE: u16 = 0x0001;
/// Binding Success Response 消息类型。
pub const BINDING_SUCCESS_RESPONSE_TYPE: u16 = 0x0101;
/// Binding Error Response 消息类型。
pub const BINDING_ERROR_RESPONSE_TYPE: u16 = 0x0111;

/// `MAPPED-ADDRESS`（RFC 5389 §15.1；非 XOR 编码，兼容旧实现）。
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
/// `CHANGE-REQUEST`（RFC 5780 §7.2；要求服务器换 IP/端口回包的「换目的」探测）。
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
/// `XOR-MAPPED-ADDRESS`（RFC 5389 §15.2）——本模块首选反射地址属性。
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// `SOFTWARE`（RFC 5389 §15.5；可选，仅用于观测/日志）。
pub const ATTR_SOFTWARE: u16 = 0x8022;
/// `OTHER-ADDRESS`（RFC 5780 §7.2；服务器「另一个地址」的 XOR 编码，可选观测）。
pub const ATTR_OTHER_ADDRESS: u16 = 0x802C;

/// `CHANGE-REQUEST` 的「换 IP」标志位（RFC 5780 §7.2）。
pub const CHANGE_IP_FLAG: u32 = 0x04;
/// `CHANGE-REQUEST` 的「换端口」标志位（RFC 5780 §7.2）。
pub const CHANGE_PORT_FLAG: u32 = 0x02;

/// 地址族：IPv4（RFC 5389 §15.2）。
const FAMILY_IPV4: u8 = 0x01;
/// 地址族：IPv6。
const FAMILY_IPV6: u8 = 0x02;

/// STUN 报文头长度（2B 类型 + 2B 长度 + 4B cookie + 12B 事务 ID）。
const HEADER_LEN: usize = 20;
/// 属性头长度（2B 类型 + 2B 长度）。
const ATTR_HEADER_LEN: usize = 4;

/// 默认探测超时（1.5s，任务要求默认值）。
pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_millis(1500);
/// 有效判定所需的最少服务器数（不同目的地址）。
pub const MIN_SERVERS: usize = 2;

/// STUN 报文解析错误。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StunError {
    /// 数据报过短，连头部都不完整。
    #[error("STUN 报文过短（{0} 字节，头部需 20 字节）")]
    TooShort(usize),
    /// 消息类型首字节高 2 位必须为 0（RFC 5389 §7.3.1）。
    #[error("STUN 消息类型保留位非 0（首字节 0x{0:02x}）")]
    BadTypeBits(u8),
    /// 长度字段与数据报长度不一致（或不是 4 的倍数，RFC 5389 §7.3.1）。
    #[error("STUN 长度字段 {declared} 与数据报长度 {actual} 不一致")]
    LengthMismatch { declared: u16, actual: usize },
    /// magic cookie 不匹配。
    #[error("STUN magic cookie 不匹配（实际 0x{0:08x}）")]
    BadMagicCookie(u32),
    /// 属性越界/长度非法（超长或畸形属性）。
    #[error("STUN 属性畸形（类型 0x{attr_type:04x}，偏移 {offset}）")]
    MalformedAttribute { attr_type: u16, offset: usize },
    /// 地址属性族不支持。
    #[error("STUN 地址族不支持（0x{0:02x}）")]
    UnsupportedFamily(u8),
    /// 不是 Binding Success Response（例如回错了消息类型）。
    #[error("STUN 消息类型非 Binding Success Response（0x{0:04x}）")]
    UnexpectedMessageType(u16),
    /// 事务 ID 与本次请求不匹配（防串扰/重放）。
    #[error("STUN 事务 ID 不匹配")]
    TxidMismatch,
}

/// `CHANGE-REQUEST` 标志（RFC 5780 §7.2）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeRequest {
    /// 要求服务器从**另一个 IP** 回包。
    pub ip: bool,
    /// 要求服务器从**另一个端口**回包。
    pub port: bool,
}

impl ChangeRequest {
    const fn new(ip: bool, port: bool) -> Self {
        Self { ip, port }
    }

    fn flags(self) -> u32 {
        let mut flags = 0;
        if self.ip {
            flags |= CHANGE_IP_FLAG;
        }
        if self.port {
            flags |= CHANGE_PORT_FLAG;
        }
        flags
    }
}

/// 一次 RFC 5389 Binding Request（事务 ID + 可选 `CHANGE-REQUEST`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingRequest {
    txid: [u8; 12],
    change: Option<ChangeRequest>,
}

impl Default for BindingRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl BindingRequest {
    /// 新建事务 ID 随机的普通映射探测请求。
    pub fn new() -> Self {
        Self {
            txid: random_txid(),
            change: None,
        }
    }

    /// 指定事务 ID 的普通映射探测请求（测试/重放用）。
    pub fn with_txid(txid: [u8; 12]) -> Self {
        Self { txid, change: None }
    }

    /// 新建「换目的」探测请求（`CHANGE-REQUEST`）。
    pub fn change(ip: bool, port: bool) -> Self {
        Self {
            txid: random_txid(),
            change: Some(ChangeRequest::new(ip, port)),
        }
    }

    /// 指定事务 ID 的「换目的」探测请求。
    pub fn with_txid_change(txid: [u8; 12], ip: bool, port: bool) -> Self {
        Self {
            txid,
            change: Some(ChangeRequest::new(ip, port)),
        }
    }

    /// 事务 ID。
    pub fn txid(&self) -> [u8; 12] {
        self.txid
    }

    /// 编码为 UDP 数据报字节（头部长度字段等于属性长度）。
    pub fn encode(&self) -> Bytes {
        let mut body = Vec::new();
        if let Some(change) = self.change {
            body.extend_from_slice(&ATTR_CHANGE_REQUEST.to_be_bytes());
            body.extend_from_slice(&4u16.to_be_bytes());
            body.extend_from_slice(&change.flags().to_be_bytes());
        }
        let mut buf = Vec::with_capacity(HEADER_LEN + body.len());
        buf.extend_from_slice(&BINDING_REQUEST_TYPE.to_be_bytes());
        buf.extend_from_slice(&(body.len() as u16).to_be_bytes());
        buf.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        buf.extend_from_slice(&self.txid);
        buf.extend_from_slice(&body);
        Bytes::from(buf)
    }
}

/// 生成 RFC 5389 §7.1 的 96-bit 随机事务 ID（用 `rand`，无新依赖）。
pub fn random_txid() -> [u8; 12] {
    let mut txid = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut txid);
    txid
}

/// 解析后的 STUN 消息（已通过 cookie / 长度 / 属性边界校验）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMessage {
    /// 消息类型（16 bit，含 class/method）。
    pub msg_type: u16,
    /// 事务 ID。
    pub txid: [u8; 12],
    /// `XOR-MAPPED-ADDRESS`（首选）。
    pub xor_mapped: Option<CandidateAddr>,
    /// `MAPPED-ADDRESS`（兼容旧实现）。
    pub mapped: Option<CandidateAddr>,
    /// `OTHER-ADDRESS`（RFC 5780；本模块仅观测，不用于判据）。
    pub other_address: Option<CandidateAddr>,
    /// `CHANGE-REQUEST` 标志位（若请求/回包携带；RFC 5780）。
    pub change_request: Option<u32>,
    /// `SOFTWARE`（可选观测）。
    pub software: Option<String>,
}

impl ParsedMessage {
    /// 是否为 Binding Success Response。
    pub fn is_success(&self) -> bool {
        self.msg_type == BINDING_SUCCESS_RESPONSE_TYPE
    }

    /// 反射地址（优先 XOR-MAPPED-ADDRESS，回退 MAPPED-ADDRESS）。
    pub fn reflexive(&self) -> Option<CandidateAddr> {
        self.xor_mapped.or(self.mapped)
    }
}

/// 按 RFC 5389 §7.3.1/§7.3.2 校验并解析 STUN 报文（不校验消息类型语义）。
pub fn parse_message(buf: &[u8]) -> Result<ParsedMessage, StunError> {
    if buf.len() < HEADER_LEN {
        return Err(StunError::TooShort(buf.len()));
    }
    if buf[0] & 0xC0 != 0 {
        return Err(StunError::BadTypeBits(buf[0]));
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let declared = u16::from_be_bytes([buf[2], buf[3]]);
    if usize::from(declared) % 4 != 0 || usize::from(declared) + HEADER_LEN != buf.len() {
        return Err(StunError::LengthMismatch {
            declared,
            actual: buf.len(),
        });
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != MAGIC_COOKIE {
        return Err(StunError::BadMagicCookie(cookie));
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&buf[8..20]);

    let mut parsed = ParsedMessage {
        msg_type,
        txid,
        xor_mapped: None,
        mapped: None,
        other_address: None,
        change_request: None,
        software: None,
    };

    let end = buf.len();
    let mut offset = HEADER_LEN;
    while offset < end {
        if offset + ATTR_HEADER_LEN > end {
            return Err(StunError::MalformedAttribute {
                attr_type: 0,
                offset,
            });
        }
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]));
        let value_start = offset + ATTR_HEADER_LEN;
        let Some(value_end) = value_start.checked_add(attr_len).filter(|e| *e <= end) else {
            return Err(StunError::MalformedAttribute { attr_type, offset });
        };
        let value = &buf[value_start..value_end];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                parsed.xor_mapped = Some(parse_address_attribute(value, true, cookie, &txid)?);
            }
            ATTR_MAPPED_ADDRESS => {
                parsed.mapped = Some(parse_address_attribute(value, false, cookie, &txid)?);
            }
            ATTR_SOFTWARE => {
                let text = String::from_utf8_lossy(value);
                parsed.software = Some(text.trim_end_matches('\0').to_string());
            }
            ATTR_OTHER_ADDRESS => {
                parsed.other_address = Some(parse_address_attribute(value, true, cookie, &txid)?);
            }
            ATTR_CHANGE_REQUEST if value.len() >= 4 => {
                parsed.change_request =
                    Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            ATTR_CHANGE_REQUEST => {}
            _ => {}
        }
        // 属性值按 4 字节对齐补零（RFC 5389 §7.3.2）；补零越界即畸形。
        let padded_len = (attr_len + 3) & !3;
        let Some(next) = value_start.checked_add(padded_len).filter(|e| *e <= end) else {
            return Err(StunError::MalformedAttribute { attr_type, offset });
        };
        offset = next;
    }
    Ok(parsed)
}

/// 严格解析 Binding Success Response：校验消息类型与事务 ID。
pub fn parse_binding_response(
    buf: &[u8],
    expected_txid: [u8; 12],
) -> Result<ParsedMessage, StunError> {
    let msg = parse_message(buf)?;
    if msg.msg_type != BINDING_SUCCESS_RESPONSE_TYPE {
        return Err(StunError::UnexpectedMessageType(msg.msg_type));
    }
    if msg.txid != expected_txid {
        return Err(StunError::TxidMismatch);
    }
    Ok(msg)
}

/// 解析地址属性（`XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS` / `OTHER-ADDRESS`）。
fn parse_address_attribute(
    value: &[u8],
    xor: bool,
    cookie: u32,
    txid: &[u8; 12],
) -> Result<CandidateAddr, StunError> {
    if value.len() < 4 {
        return Err(StunError::MalformedAttribute {
            attr_type: ATTR_XOR_MAPPED_ADDRESS,
            offset: 0,
        });
    }
    let family = value[1];
    let raw_port = u16::from_be_bytes([value[2], value[3]]);
    let port = if xor {
        raw_port ^ ((cookie >> 16) as u16)
    } else {
        raw_port
    };
    let cookie_bytes = cookie.to_be_bytes();
    match family {
        FAMILY_IPV4 => {
            if value.len() < 8 {
                return Err(StunError::MalformedAttribute {
                    attr_type: ATTR_XOR_MAPPED_ADDRESS,
                    offset: 0,
                });
            }
            let mut ip = [0u8; 4];
            for (i, slot) in ip.iter_mut().enumerate() {
                let raw = value[4 + i];
                *slot = if xor { raw ^ cookie_bytes[i] } else { raw };
            }
            Ok(CandidateAddr::V4 { ip, port })
        }
        FAMILY_IPV6 => {
            if value.len() < 20 {
                return Err(StunError::MalformedAttribute {
                    attr_type: ATTR_XOR_MAPPED_ADDRESS,
                    offset: 0,
                });
            }
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&cookie_bytes);
            key[4..].copy_from_slice(txid);
            let mut ip = [0u8; 16];
            for (i, slot) in ip.iter_mut().enumerate() {
                let raw = value[4 + i];
                *slot = if xor { raw ^ key[i] } else { raw };
            }
            Ok(CandidateAddr::V6 { ip, port })
        }
        other => Err(StunError::UnsupportedFamily(other)),
    }
}

/// 廉价预筛：是否是「疑似 STUN」数据报（头部长度 + magic cookie 匹配）。
///
/// 节点侧单 socket 多路分解用它把无法解码为 MobiHop 帧的裸 STUN 回包
/// 转交给探测状态机，避免把任意垃圾数据报都当候选。
pub fn looks_like_stun(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN
        && buf[0] & 0xC0 == 0
        && u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) == MAGIC_COOKIE
}

// ---------------------------------------------------------------------------
// 2. 观测模型与 NAT 类型判据
// ---------------------------------------------------------------------------

/// 探测阶段（同一 socket、同一事务表，用于区分「换目的」观测语义）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbePhase {
    /// 普通映射探测（多服务器并发，用于判 EIM/APDM）。
    Mapping,
    /// `CHANGE-REQUEST`（换端口）过滤探测。
    ChangePort,
    /// `CHANGE-REQUEST`（换 IP + 端口）过滤探测。
    ChangeIp,
}

impl ProbePhase {
    /// 展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::Mapping => "mapping",
            Self::ChangePort => "change-port",
            Self::ChangeIp => "change-ip",
        }
    }
}

/// 单次观测的失败原因（无有效映射地址时记录）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StunFailure {
    /// 超时：无回包，或回包 cookie/长度/属性非法而被丢弃（RFC 5389 §7.3 校验失败）。
    Timeout,
    /// 服务器回 Binding Error Response（0x0111）。
    ErrorResponse,
    /// 回包类型不是 Success / Error（无法归类的异常类型）。
    UnexpectedType,
}

impl StunFailure {
    /// 展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::ErrorResponse => "error-response",
            Self::UnexpectedType => "unexpected-type",
        }
    }
}

/// 单次 STUN 观测（一次请求 → 一次回包/超时）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunObservation {
    /// 探测阶段。
    pub phase: ProbePhase,
    /// 探测目的（STUN 服务器）。
    pub dest: SocketAddr,
    /// 服务器观测到的反射地址（`XOR-MAPPED-ADDRESS` 优先，回退 `MAPPED-ADDRESS`）。
    pub mapped: Option<CandidateAddr>,
    /// 实际回包源地址（与 `dest` 不同 ⇒ `CHANGE-REQUEST` 生效）。
    pub response_src: Option<SocketAddr>,
    /// 从发出到收到/超时的耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 失败原因（`None` = 有有效回包）。
    pub error: Option<StunFailure>,
}

impl StunObservation {
    /// 是否收到有效映射地址。
    pub fn succeeded(&self) -> bool {
        self.mapped.is_some()
    }

    /// 回包是否来自「与探测目的不同的地址」（`CHANGE-REQUEST` 生效的直接证据）。
    pub fn from_changed_address(&self) -> bool {
        matches!((self.response_src, Some(self.dest)), (Some(src), Some(dest)) if src != dest)
    }

    /// 回包是否来自「与探测目的不同的 IP」（RFC 5780 换 IP 生效的直接证据）。
    ///
    /// 仅端口不同的回包只能证明「换端口生效」，不能证明端点无关过滤（NAT1）。
    pub fn from_changed_ip(&self) -> bool {
        matches!((self.response_src, Some(self.dest)), (Some(src), Some(dest)) if src.ip() != dest.ip())
    }
}

/// 一轮探测的完整观测集合（纯数据，供 [`classify`] 判定）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StunObservations {
    /// 探测 socket 的本机端口（用于 Public 判定）。
    pub local_port: u16,
    /// 本机出口 IP 候选（由 `connect` 路由推导，可能为空）。
    pub local_ips: Vec<IpAddr>,
    /// 全部观测（映射轮 + 可选过滤轮）。
    pub observations: Vec<StunObservation>,
    /// 探测总耗时（毫秒）。
    pub elapsed_ms: u64,
}

impl StunObservations {
    /// 有效回包数（映射轮成功数；用于「至少 2 台才有效」判定）。
    pub fn success_count(&self) -> usize {
        self.observations
            .iter()
            .filter(|o| o.phase == ProbePhase::Mapping && o.succeeded())
            .count()
    }

    /// 映射轮有效观测。
    pub fn mapping_successes(&self) -> Vec<&StunObservation> {
        self.observations
            .iter()
            .filter(|o| o.phase == ProbePhase::Mapping && o.succeeded())
            .collect()
    }

    /// 一致映射地址（所有映射观测完全相同才返回）。
    pub fn consensus_mapped(&self) -> Option<CandidateAddr> {
        let successes = self.mapping_successes();
        let first = successes.first()?.mapped?;
        successes
            .iter()
            .all(|o| o.mapped == Some(first))
            .then_some(first)
    }

    /// 可作为 `PunchCoordinator` 反射候选的地址（去重后的映射观测）。
    pub fn mapped_candidates(&self) -> Vec<CandidateAddr> {
        let mut out: Vec<CandidateAddr> = Vec::new();
        for obs in self.mapping_successes() {
            if let Some(mapped) = obs.mapped {
                if !out.contains(&mapped) {
                    out.push(mapped);
                }
            }
        }
        out
    }

    /// 推导对称 NAT（APDM）的端口分配模式（递增 / 递减 / 随机硬对称）。
    ///
    /// 仅在「同一公网 IP 下观测到 ≥2 个不同映射端口」时返回 `Some`；
    /// 锥形（EIM）、多公网出口（ADM）或有效观测不足时返回 `None`。
    pub fn symmetric_pattern(&self) -> Option<SymmetricPattern> {
        const MAX_EASY_STEP: u16 = 16;

        let successes: Vec<SocketAddr> = self
            .mapping_successes()
            .into_iter()
            .filter_map(|obs| obs.mapped.map(SocketAddr::from))
            .collect();
        if successes.len() < MIN_SERVERS {
            return None;
        }
        // 优先取 IPv4 观测（NAT 主要发生在 IPv4）；若无则取首个观测 IP。
        let primary_ip = successes
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| successes.first())?
            .ip();
        let ports: Vec<u16> = successes
            .iter()
            .filter(|a| a.ip() == primary_ip)
            .map(SocketAddr::port)
            .collect();
        if ports.len() < MIN_SERVERS {
            return None;
        }
        let min_port = *ports.iter().min()?;
        let max_port = *ports.iter().max()?;
        if min_port == max_port {
            // 同 IP 同端口 ⇒ EIM，不是对称 NAT。
            return None;
        }

        let mut pos_deltas: Vec<u16> = Vec::new();
        let mut neg_deltas: Vec<u16> = Vec::new();
        for pair in ports.windows(2) {
            let delta = i32::from(pair[1]) - i32::from(pair[0]);
            if delta > 0 {
                pos_deltas.push(delta as u16);
            } else if delta < 0 {
                neg_deltas.push((-delta) as u16);
            }
        }
        let median_of = |vals: &[u16]| -> Option<u16> {
            if vals.is_empty() {
                return None;
            }
            let mut s = vals.to_vec();
            s.sort_unstable();
            let mid = s.len() / 2;
            Some(if s.len().is_multiple_of(2) {
                ((u32::from(s[mid - 1]) + u32::from(s[mid])) / 2) as u16
            } else {
                s[mid]
            })
        };

        let max_burst = MAX_EASY_STEP.saturating_mul(4);
        if neg_deltas.is_empty() && !pos_deltas.is_empty() {
            let step = median_of(&pos_deltas)?;
            let max_d = *pos_deltas.iter().max()?;
            if (1..=MAX_EASY_STEP).contains(&step) && max_d <= max_burst {
                return Some(SymmetricPattern::EasyInc {
                    step,
                    base_port: max_port,
                });
            }
        } else if pos_deltas.is_empty() && !neg_deltas.is_empty() {
            let step = median_of(&neg_deltas)?;
            let max_d = *neg_deltas.iter().max()?;
            if (1..=MAX_EASY_STEP).contains(&step) && max_d <= max_burst {
                return Some(SymmetricPattern::EasyDec {
                    step,
                    base_port: min_port,
                });
            }
        } else {
            // 并发探测下路由器内核偶发 1~2 端口乱序到达：若整体跨度紧凑且排序后相邻步长小，仍判为 Easy。
            let mut sorted = ports.clone();
            sorted.sort_unstable();
            let sorted_diffs: Vec<u16> = sorted
                .windows(2)
                .filter_map(|w| w[1].checked_sub(w[0]).filter(|d| *d > 0))
                .collect();
            let span_limit = MAX_EASY_STEP
                .saturating_mul(ports.len() as u16)
                .saturating_mul(2);
            if let Some(step) = median_of(&sorted_diffs) {
                if (1..=MAX_EASY_STEP).contains(&step) && max_port - min_port <= span_limit {
                    return if *ports.last()? >= *ports.first()? {
                        Some(SymmetricPattern::EasyInc {
                            step,
                            base_port: max_port,
                        })
                    } else {
                        Some(SymmetricPattern::EasyDec {
                            step,
                            base_port: min_port,
                        })
                    };
                }
            }
        }

        Some(SymmetricPattern::Hard {
            base_port: *ports.last()?,
        })
    }

    /// 便捷判定入口（等价于 [`classify`]）。
    pub fn classify(&self) -> NatAssessment {
        classify(self)
    }
}

/// 对称 NAT（APDM）的端口分配模式（纯观测推导，供打洞策略决定定向预测 vs 宽幅洗牌扫描）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymmetricPattern {
    /// 易预测递增型（相邻映射端口正向小步长增长，`step ∈ 1..=16`）。
    EasyInc { step: u16, base_port: u16 },
    /// 易预测递减型（相邻映射端口负向小步长递减，`step ∈ 1..=16`）。
    EasyDec { step: u16, base_port: u16 },
    /// 随机/大跳变硬对称（无小步长规律）。
    Hard { base_port: u16 },
}

impl SymmetricPattern {
    /// 展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::EasyInc { .. } => "easy-inc",
            Self::EasyDec { .. } => "easy-dec",
            Self::Hard { .. } => "hard",
        }
    }
}

/// 映射行为判据（RFC 4787 术语）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingVerdict {
    /// 数据不足（有效服务器 < 2）。
    InsufficientData,
    /// 端点无关映射（EIM）：不同目的复用同一外部地址。
    Consistent,
    /// 地址相关映射（ADM）：映射 IP 随目的变化。
    AddressDependent,
    /// 地址与端口相关映射（APDM / 对称 NAT）：不同目的映射端口不同。
    AddressPortDependent,
}

impl MappingVerdict {
    /// 展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::InsufficientData => "insufficient",
            Self::Consistent => "EIM",
            Self::AddressDependent => "ADM",
            Self::AddressPortDependent => "APDM",
        }
    }
}

/// 过滤行为判据（RFC 5780 `CHANGE-REQUEST` 观测；不支持时保守推断）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilteringVerdict {
    /// 未做换目的探测（或无法发起）。
    NotProbed,
    /// 服务器忽略 `CHANGE-REQUEST`（回包仍来自原目的地址）。
    ServerIgnoredChange,
    /// 换端口生效（回包来自同 IP、不同端口）。
    PortChangeHonored,
    /// 换端口无回包（服务器对普通探测有回包 ⇒ 端口受限过滤）。
    PortChangeBlocked,
    /// 换 IP + 端口生效（回包来自另一个地址）。
    IpChangeHonored,
    /// 换端口生效、换 IP 无回包 ⇒ 地址相关过滤。
    IpChangeBlocked,
    /// 换端口生效、但换 IP 回包仍来自原地址（服务器未处理换 IP，无法区分 NAT1/NAT2）。
    IpChangeIgnored,
}

impl FilteringVerdict {
    /// 展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::NotProbed => "not-probed",
            Self::ServerIgnoredChange => "server-ignored-change",
            Self::PortChangeHonored => "port-change-honored",
            Self::PortChangeBlocked => "port-change-blocked",
            Self::IpChangeHonored => "ip-change-honored",
            Self::IpChangeBlocked => "ip-change-blocked",
            Self::IpChangeIgnored => "ip-change-ignored",
        }
    }
}

/// NAT 类型判定结果（RFC 4787 术语；与 `nat.rs` 的 `NatProfile::name` 对齐）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatType {
    /// 无 NAT（映射地址 == 本机出口地址:端口）。
    Public,
    /// NAT1：全锥形（EIM + EIF）。
    Nat1FullCone,
    /// NAT2：受限锥形（EIM + ADF）。
    Nat2Restricted,
    /// NAT3：端口受限锥形（EIM + APDF）。
    Nat3PortRestricted,
    /// NAT4：对称 NAT（APDM）。
    Nat4Symmetric,
    /// 无法判定（服务器不足/超时/畸形回包/被禁用）。
    Unknown,
}

impl NatType {
    /// 与 `nat.rs` 一致的展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::Public => "Public",
            Self::Nat1FullCone => "NAT1(FullCone)",
            Self::Nat2Restricted => "NAT2(Restricted)",
            Self::Nat3PortRestricted => "NAT3(PortRestricted)",
            Self::Nat4Symmetric => "NAT4(Symmetric)",
            Self::Unknown => "Unknown",
        }
    }

    /// 是否为锥形 NAT（EIM 且非 Public/NAT4），供过滤探测决策使用。
    pub fn is_cone(self) -> bool {
        matches!(
            self,
            Self::Nat1FullCone | Self::Nat2Restricted | Self::Nat3PortRestricted
        )
    }
}

/// 判定置信度（判据强弱，而非「猜中概率」的精确量化）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    /// 多台服务器一致观测 + 过滤行为已测得。
    High,
    /// 观测一致但过滤行为仅部分测得。
    Medium,
    /// 有效观测不足 2 台以外的保守推断（过滤行为未测得等）。
    Low,
}

impl Confidence {
    /// 展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// NAT 判定结论（含置信理由，便于状态面板与审计展示）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NatAssessment {
    /// NAT 类型。
    pub nat_type: NatType,
    /// 判定置信度。
    pub confidence: Confidence,
    /// 映射行为判据。
    pub mapping: MappingVerdict,
    /// 过滤行为判据。
    pub filtering: FilteringVerdict,
    /// 逐条置信理由（中文，可直接展示/写入报告）。
    pub reasons: Vec<String>,
    /// 可注入打洞协调器的反射地址（映射一致时为 `Some`，含 Public；对称 NAT 为 `None`）。
    pub reflexive: Option<CandidateAddr>,
}

impl NatAssessment {
    /// 展示标签。
    pub fn label(&self) -> &'static str {
        self.nat_type.label()
    }
}

/// 由过滤轮观测推断过滤行为判据（纯函数，供 [`classify`] 与测试直接使用）。
pub fn filtering_verdict(observations: &[StunObservation]) -> FilteringVerdict {
    let port_probe = observations
        .iter()
        .find(|o| o.phase == ProbePhase::ChangePort);
    let ip_probe = observations
        .iter()
        .find(|o| o.phase == ProbePhase::ChangeIp);
    let Some(port_probe) = port_probe else {
        return FilteringVerdict::NotProbed;
    };
    match port_probe.error {
        Some(StunFailure::Timeout) => return FilteringVerdict::PortChangeBlocked,
        Some(_) => return FilteringVerdict::ServerIgnoredChange,
        None => {}
    }
    if !port_probe.succeeded() {
        return FilteringVerdict::PortChangeBlocked;
    }
    if !port_probe.from_changed_address() {
        return FilteringVerdict::ServerIgnoredChange;
    }
    match ip_probe {
        None => FilteringVerdict::PortChangeHonored,
        Some(probe) => match probe.error {
            Some(StunFailure::Timeout) => FilteringVerdict::IpChangeBlocked,
            Some(_) => FilteringVerdict::IpChangeIgnored,
            None if probe.from_changed_ip() => FilteringVerdict::IpChangeHonored,
            None => FilteringVerdict::IpChangeIgnored,
        },
    }
}

/// 是否需要（以及向哪台服务器）发起 `CHANGE-REQUEST` 过滤探测。
///
/// 只在「映射一致（EIM）且已有 ≥2 台服务器有效回包」时返回服务器地址；
/// 对称 NAT（APDM）与数据不足时返回 `None`（过滤行为对判定无意义）。
pub fn filtering_target(observations: &[StunObservation]) -> Option<SocketAddr> {
    let successes: Vec<&StunObservation> = observations
        .iter()
        .filter(|o| o.phase == ProbePhase::Mapping && o.succeeded())
        .collect();
    if successes.len() < MIN_SERVERS {
        return None;
    }
    let first = successes[0].mapped?;
    successes
        .iter()
        .all(|o| o.mapped == Some(first))
        .then(|| successes[0].dest)
}

/// **纯函数判据**：由一组 STUN 观测判定本机 NAT 类型。
///
/// 判定顺序（每条结论都附理由）：
/// 1. 映射轮有效服务器 < 2（不同目的）⇒ `Unknown`；
/// 2. 映射地址一致（EIM）且等于本机出口地址:端口 ⇒ `Public`；
/// 3. 映射地址一致 ⇒ 锥形 NAT：过滤探测可区分 `NAT1`/`NAT2`/`NAT3`；
///    未测得（服务器不支持 CHANGE-REQUEST）⇒ 保守 `NAT3`（低置信度）；
/// 4. 同 IP 不同端口 ⇒ `NAT4`（APDM）；不同 IP ⇒ `NAT4`（ADM/多出口，保守）。
pub fn classify(observations: &StunObservations) -> NatAssessment {
    let mapping_observations: Vec<&StunObservation> = observations
        .observations
        .iter()
        .filter(|o| o.phase == ProbePhase::Mapping)
        .collect();
    let successes: Vec<&StunObservation> = mapping_observations
        .iter()
        .copied()
        .filter(|o| o.succeeded())
        .collect();

    let mut reasons = vec![format!(
        "映射探测：{} 台服务器有效回包（共 {} 台探测）",
        successes.len(),
        mapping_observations.len()
    )];

    let mut distinct_dest: Vec<SocketAddr> = Vec::new();
    let mut distinct_mapped: Vec<CandidateAddr> = Vec::new();
    for obs in &successes {
        if !distinct_dest.contains(&obs.dest) {
            distinct_dest.push(obs.dest);
        }
        if let Some(mapped) = obs.mapped {
            if !distinct_mapped.contains(&mapped) {
                distinct_mapped.push(mapped);
            }
        }
    }

    let filtering = filtering_verdict(&observations.observations);

    if distinct_dest.len() < MIN_SERVERS {
        reasons.push(format!(
            "有效服务器不足（需 ≥{MIN_SERVERS} 台不同目的，实际 {} 台）⇒ 判定 Unknown",
            distinct_dest.len()
        ));
        return NatAssessment {
            nat_type: NatType::Unknown,
            confidence: Confidence::Low,
            mapping: MappingVerdict::InsufficientData,
            filtering,
            reasons,
            reflexive: None,
        };
    }

    let mapping = if distinct_mapped.len() == 1 {
        MappingVerdict::Consistent
    } else if distinct_mapped
        .iter()
        .all(|mapped| same_ip(mapped, &distinct_mapped[0]))
    {
        MappingVerdict::AddressPortDependent
    } else {
        MappingVerdict::AddressDependent
    };

    match mapping {
        MappingVerdict::InsufficientData => NatAssessment {
            nat_type: NatType::Unknown,
            confidence: Confidence::Low,
            mapping,
            filtering,
            reasons,
            reflexive: None,
        },
        MappingVerdict::AddressPortDependent => {
            reasons.push(format!(
                "不同目的观测到 {} 个不同映射端口 ⇒ 地址/端口相关映射（APDM，对称 NAT）",
                distinct_mapped.len()
            ));
            let confidence = if distinct_dest.len() > 2 {
                Confidence::High
            } else {
                Confidence::Medium
            };
            NatAssessment {
                nat_type: NatType::Nat4Symmetric,
                confidence,
                mapping,
                filtering,
                reasons,
                // 对称 NAT 的映射按目的分配，单独一个映射不能作为通用反射候选。
                reflexive: None,
            }
        }
        MappingVerdict::AddressDependent => {
            reasons.push(
                "映射 IP 随目的变化 ⇒ 地址相关映射（常见于多公网出口/分布式 NAT）".to_string(),
            );
            NatAssessment {
                nat_type: NatType::Nat4Symmetric,
                confidence: Confidence::Medium,
                mapping,
                filtering,
                reasons,
                reflexive: None,
            }
        }
        MappingVerdict::Consistent => {
            let mapped = distinct_mapped[0];
            let mapped_sa: SocketAddr = mapped.into();
            reasons.push(format!(
                "一致映射（EIM）：{mapped_sa}（{} 台不同目的服务器观测一致）",
                distinct_dest.len()
            ));

            let local_ip_known = !observations.local_ips.is_empty();
            let public = observations.local_port != 0
                && mapped_sa.port() == observations.local_port
                && (!local_ip_known || observations.local_ips.contains(&mapped_sa.ip()));
            if public {
                let (confidence, note) = if local_ip_known {
                    (
                        Confidence::High,
                        "映射地址与本机出口地址/端口一致 ⇒ 无 NAT（Public）",
                    )
                } else {
                    (
                        Confidence::Low,
                        "源端口未被改写（本机出口 IP 未能确认，存在端口保持型 NAT 的可能）⇒ Public（低置信）",
                    )
                };
                reasons.push(note.to_string());
                return NatAssessment {
                    nat_type: NatType::Public,
                    confidence,
                    mapping,
                    filtering,
                    reasons,
                    // 无 NAT 时映射即本机可达地址：仍注入候选（节点的 Host 候选可能只是
                    // 0.0.0.0 占位，此值才可直接使用）。
                    reflexive: Some(mapped),
                };
            }

            reasons.push(format!(
                "映射端口 {} ≠ 本机端口 {} ⇒ 位于 NAT 之后",
                mapped_sa.port(),
                observations.local_port
            ));
            let (nat_type, confidence) = match filtering {
                FilteringVerdict::IpChangeHonored => {
                    reasons.push("换 IP+端口回包来自新地址 ⇒ 端点无关过滤（全锥形）".to_string());
                    (NatType::Nat1FullCone, Confidence::High)
                }
                FilteringVerdict::IpChangeBlocked => {
                    reasons.push(
                        "换端口回包生效、换 IP 无回包 ⇒ 地址相关过滤（受限锥形）".to_string(),
                    );
                    (NatType::Nat2Restricted, Confidence::High)
                }
                FilteringVerdict::IpChangeIgnored => {
                    reasons.push(
                        "换端口生效，但换 IP 回包仍来自原地址（服务器未处理换 IP）⇒ 无法区分 NAT1/NAT2，保守判 NAT2"
                            .to_string(),
                    );
                    (NatType::Nat2Restricted, Confidence::Medium)
                }
                FilteringVerdict::PortChangeHonored => {
                    reasons.push("换端口回包生效，但未完成换 IP 探测 ⇒ 保守判 NAT2".to_string());
                    (NatType::Nat2Restricted, Confidence::Medium)
                }
                FilteringVerdict::PortChangeBlocked => {
                    reasons.push(
                        "换端口探测无回包（同一服务器对普通探测有回包）⇒ 端口受限过滤；\
                         注：服务器若直接丢弃 CHANGE-REQUEST 亦呈此现象（已知局限）"
                            .to_string(),
                    );
                    (NatType::Nat3PortRestricted, Confidence::Medium)
                }
                FilteringVerdict::ServerIgnoredChange | FilteringVerdict::NotProbed => {
                    reasons.push(
                        "过滤行为未测得（服务器未支持 CHANGE-REQUEST 或未做换目的探测）⇒ 按端口受限锥形保守判定"
                            .to_string(),
                    );
                    (NatType::Nat3PortRestricted, Confidence::Low)
                }
            };
            NatAssessment {
                nat_type,
                confidence,
                mapping,
                filtering,
                reasons,
                reflexive: Some(mapped),
            }
        }
    }
}

/// 是否同一 IP（不比较端口，不分配临时 `Vec`）。
fn same_ip(a: &CandidateAddr, b: &CandidateAddr) -> bool {
    match (a, b) {
        (CandidateAddr::V4 { ip: a, .. }, CandidateAddr::V4 { ip: b, .. }) => a == b,
        (CandidateAddr::V6 { ip: a, .. }, CandidateAddr::V6 { ip: b, .. }) => a == b,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 3. 探测轮（I/O 无关的事务表，确定性单测与节点侧复用）
// ---------------------------------------------------------------------------

/// 一轮探测中尚未应答的请求。
#[derive(Clone, Debug)]
struct PendingRequest {
    seq: usize,
    dest: SocketAddr,
    txid: [u8; 12],
    wire: Bytes,
}

/// 一轮 STUN 探测（可同时服务 socket 直连探测与节点单 socket 多路分解场景）。
///
/// 使用方式：`outbound()` 取待发报文 → 逐条发送 → 回包到来时 `feed(源地址, 数据报)`
/// → 轮末 `finish()` 按发送顺序排列结果（未应答请求转为 `Timeout` 观测），
/// 确保对称 NAT 的递增/递减端口顺序不被网络 RTT 差异打乱。
#[derive(Debug)]
pub struct ProbeRound {
    phase: ProbePhase,
    started: Instant,
    pending: Vec<PendingRequest>,
    observations: Vec<(usize, StunObservation)>,
}

impl ProbeRound {
    /// 构造映射轮：对池内每台服务器各发一条普通 Binding Request。
    pub fn mapping(servers: &[SocketAddr]) -> Self {
        let pending = servers
            .iter()
            .enumerate()
            .map(|(seq, dest)| {
                let request = BindingRequest::new();
                PendingRequest {
                    seq,
                    dest: *dest,
                    txid: request.txid(),
                    wire: request.encode(),
                }
            })
            .collect();
        Self {
            phase: ProbePhase::Mapping,
            started: Instant::now(),
            pending,
            observations: Vec::new(),
        }
    }

    /// 构造「换端口」过滤探测（RFC 5780 `CHANGE-REQUEST`，仅端口位）。
    pub fn change_port_probe(server: SocketAddr) -> Self {
        Self::single(
            server,
            BindingRequest::change(false, true),
            ProbePhase::ChangePort,
        )
    }

    /// 构造「换 IP + 端口」过滤探测（RFC 5780 `CHANGE-REQUEST`，IP 位隐含端口位）。
    pub fn change_ip_probe(server: SocketAddr) -> Self {
        Self::single(
            server,
            BindingRequest::change(true, true),
            ProbePhase::ChangeIp,
        )
    }

    fn single(server: SocketAddr, request: BindingRequest, phase: ProbePhase) -> Self {
        Self {
            phase,
            started: Instant::now(),
            pending: vec![PendingRequest {
                seq: 0,
                dest: server,
                txid: request.txid(),
                wire: request.encode(),
            }],
            observations: Vec::new(),
        }
    }

    /// 本轮探测阶段。
    pub fn phase(&self) -> ProbePhase {
        self.phase
    }

    /// 待发报文（目的地址 + 完整 UDP 数据报）。
    pub fn outbound(&self) -> Vec<(SocketAddr, Bytes)> {
        self.pending
            .iter()
            .map(|p| (p.dest, p.wire.clone()))
            .collect()
    }

    /// 尚未应答的请求数。
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// 喂入一个入站数据报；事务 ID 匹配则记录观测并返回 `true`。
    pub fn feed(&mut self, src: SocketAddr, datagram: &[u8]) -> bool {
        let Ok(message) = parse_message(datagram) else {
            return false;
        };
        let Some(index) = self.pending.iter().position(|p| p.txid == message.txid) else {
            return false;
        };
        let pending = self.pending.remove(index);
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let observation = match message.msg_type {
            BINDING_SUCCESS_RESPONSE_TYPE => StunObservation {
                phase: self.phase,
                dest: pending.dest,
                mapped: message.reflexive(),
                response_src: Some(src),
                elapsed_ms,
                error: None,
            },
            BINDING_ERROR_RESPONSE_TYPE => StunObservation {
                phase: self.phase,
                dest: pending.dest,
                mapped: None,
                response_src: Some(src),
                elapsed_ms,
                error: Some(StunFailure::ErrorResponse),
            },
            _ => StunObservation {
                phase: self.phase,
                dest: pending.dest,
                mapped: None,
                response_src: Some(src),
                elapsed_ms,
                error: Some(StunFailure::UnexpectedType),
            },
        };
        self.observations.push((pending.seq, observation));
        true
    }

    /// 结束本轮：未应答请求转为 `Timeout` 观测，并按请求发送顺序返回。
    pub fn finish(self) -> Vec<StunObservation> {
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let mut out = self.observations;
        for pending in self.pending {
            out.push((
                pending.seq,
                StunObservation {
                    phase: self.phase,
                    dest: pending.dest,
                    mapped: None,
                    response_src: None,
                    elapsed_ms,
                    error: Some(StunFailure::Timeout),
                },
            ));
        }
        out.sort_by_key(|(seq, _)| *seq);
        out.into_iter().map(|(_, obs)| obs).collect()
    }
}

// ---------------------------------------------------------------------------
// 4. 真实 UDP 探测（独立 socket；用于真实公网验证与集成测试）
// ---------------------------------------------------------------------------

/// 探测配置。
#[derive(Clone, Debug)]
pub struct StunProbeConfig {
    /// 服务器池（已解析为具体地址；空 = 不探测）。
    pub servers: Vec<SocketAddr>,
    /// 每轮探测总超时（默认 1.5s）。
    pub timeout: Duration,
    /// 是否在锥形候选上追加 `CHANGE-REQUEST` 过滤探测（默认 true）。
    pub probe_filtering: bool,
}

impl Default for StunProbeConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            timeout: DEFAULT_STUN_TIMEOUT,
            probe_filtering: true,
        }
    }
}

impl StunProbeConfig {
    /// 由服务器池与超时构造（过滤探测默认开启）。
    pub fn new(servers: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self {
            servers,
            timeout,
            probe_filtering: true,
        }
    }
}

/// 真实 UDP STUN 探测器（自建 socket，一次 `probe` 完成映射 + 可选过滤探测）。
///
/// 注意：本探测器使用**自己的** UDP socket，其映射地址只用于 **NAT 类型判定**；
/// 节点的反射候选由节点侧用**监听 socket**探测得到（见 `mobihop-node` 的接线），
/// 二者端口不同，不能混用。
#[derive(Clone, Debug)]
pub struct StunProber {
    cfg: StunProbeConfig,
}

impl StunProber {
    /// 由服务器池构造（默认 1.5s 超时、开启过滤探测）。
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Self {
            cfg: StunProbeConfig::new(servers, DEFAULT_STUN_TIMEOUT),
        }
    }

    /// 由完整配置构造。
    pub fn with_config(cfg: StunProbeConfig) -> Self {
        Self { cfg }
    }

    /// 当前配置。
    pub fn config(&self) -> &StunProbeConfig {
        &self.cfg
    }

    /// 并发探测服务器池并完成判定所需观测采集。
    pub async fn probe(&self) -> StunObservations {
        let started = Instant::now();
        let mut out = StunObservations {
            local_port: 0,
            local_ips: discover_local_ips(&self.cfg.servers).await,
            observations: Vec::new(),
            elapsed_ms: 0,
        };
        if self.cfg.servers.is_empty() {
            return out;
        }
        let Ok(socket) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
            tracing::debug!("STUN 探测无法绑定临时 UDP socket");
            return out;
        };
        crate::protect::protect_tokio_udp(&socket);
        if let Ok(local) = socket.local_addr() {
            out.local_port = local.port();
        }

        let mut observations = Vec::new();
        let mut round = ProbeRound::mapping(&self.cfg.servers);
        drive_round(&socket, &mut round, self.cfg.timeout).await;
        observations.extend(round.finish());

        let preliminary = StunObservations {
            local_port: out.local_port,
            local_ips: out.local_ips.clone(),
            observations: observations.clone(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        };
        if self.cfg.probe_filtering && preliminary.classify().nat_type.is_cone() {
            if let Some(server) = filtering_target(&observations) {
                let mut port_round = ProbeRound::change_port_probe(server);
                drive_round(&socket, &mut port_round, self.cfg.timeout).await;
                let port_observations = port_round.finish();
                let port_honored = port_observations
                    .iter()
                    .any(|o| o.succeeded() && o.from_changed_address());
                observations.extend(port_observations);
                if port_honored {
                    let mut ip_round = ProbeRound::change_ip_probe(server);
                    drive_round(&socket, &mut ip_round, self.cfg.timeout).await;
                    observations.extend(ip_round.finish());
                }
            }
        }

        out.observations = observations;
        out.elapsed_ms = started.elapsed().as_millis() as u64;
        out
    }
}

/// 在给定 socket 上发送本轮报文并等待回包/超时（未应答请求由 [`ProbeRound::finish`] 收尾）。
async fn drive_round(socket: &tokio::net::UdpSocket, round: &mut ProbeRound, timeout: Duration) {
    for (dest, wire) in round.outbound() {
        if let Err(e) = socket.send_to(&wire, dest).await {
            tracing::debug!(%dest, error = %e, "STUN 探测报文发送失败");
        }
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 2048];
    while round.pending() > 0 {
        match tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                round.feed(src, &buf[..len]);
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "STUN 接收错误，结束本轮");
                break;
            }
            Err(_) => break,
        }
    }
}

/// 通过「绑定临时 socket + `connect` 路由」推导本机出口 IP（无新依赖）。
///
/// 取每个服务器对应路由的本机源地址；`connect` 不发送任何数据包。
pub async fn discover_local_ips(servers: &[SocketAddr]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for server in servers.iter().take(2) {
        let Ok(socket) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        crate::protect::protect_tokio_udp(&socket);
        if socket.connect(server).await.is_err() {
            continue;
        }
        if let Ok(local) = socket.local_addr() {
            let ip = local.ip();
            if !ip.is_unspecified() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}
