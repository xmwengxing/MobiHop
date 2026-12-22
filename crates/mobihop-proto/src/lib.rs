//! MobiHop 协议层：32 字节线速报文头编解码、消息类型注册表与控制面消息序列化。
//!
//! 线速格式见 `协议说明` §1–2（洁净室全新定义）。
//! 控制面消息用 MessagePack（rmp-serde，ADR-0005）；数据面载荷为原始 IP 包加密，零拷贝。

pub mod agent;
pub mod control;
pub mod control_plane;
pub mod device_credential;
pub mod header;

pub use agent::{
    aggregate_tools, qualified_tool_name, sanitize_component, split_qualified_tool_name,
    AgentCapabilityDescriptor, AgentRpcChunk, AgentRpcError, AgentRpcFrame, AgentRpcRequest,
    AgentRpcResponse, AgentTarget, ExposedTool, StringOrNumber, ToolPermission, NAMESPACE_SEP,
};
pub use control::{
    decode_msg, encode_msg, Candidate, CandidateAddr, CandidateKind, HandshakeMsg, Ping, Pong,
    PunchMessage, RelayMessage, RelayReason, RelayRoomLimit, RelayStats, PRIORITY_HOST,
    PRIORITY_IPV6_BONUS, PRIORITY_REFLEXIVE, PRIORITY_RELAYED,
};
pub use control_plane::{
    AclAction, AclEndpoint, AclProtocol, AclRule, AuditAction, AuditEvent, CommandResultReport,
    ControlCommand, ControlError, DeviceStatus, HeartbeatRequest, HeartbeatResponse, PeerTags,
    RegisterRequest, RegisterResponse, RevokeRequest, SignedAcl,
};
pub use device_credential::{DeviceCredential, RevocationList};
pub use header::{
    classify_ip_qos, frame_qos_class, qos_class_for_msg_type, Flags, Header, MessageType, NodeId,
    QOS_CLASS_BULK, QOS_CLASS_CONTROL, QOS_CLASS_INTERACTIVE,
};

/// 报文头魔数 'M'。
pub const MAGIC: u8 = 0x4D;
/// 当前线速协议版本（ADR-0016：v2 = `buf[5]` 为 `key_meta`）。
pub const VERSION: u8 = 0x02;
/// 向后兼容的旧版线速协议版本（v1 帧 `buf[5]` 必须为 0）。
///
/// 双栈并存一个发布周期；v1 帧永远以 `key_meta == 0` 解码（单槽降级）。
pub const LEGACY_VERSION: u8 = 0x01;
/// 定长报文头字节数。
pub const HEADER_LEN: usize = 32;
/// 单帧载荷上限（隧道 MTU 1400，MVP 不做线速分片）。
pub const MAX_FRAME: usize = 1400;
/// 默认 TTL。
pub const DEFAULT_TTL: u8 = 16;
/// TTL 上限（含）。
pub const MAX_TTL: u8 = 64;

/// 协议层错误。
#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("bad magic: 0x{0:02x}")]
    BadMagic(u8),
    #[error("bad version: {0}")]
    BadVersion(u8),
    #[error("reserved field must be zero")]
    ReservedField,
    #[error("invalid message type: 0x{0:02x}")]
    InvalidType(u8),
    #[error("ttl out of range: {0}")]
    TtlOutOfRange(u8),
    #[error("oversized payload: {len} > max {max}")]
    Oversized { len: usize, max: usize },
    #[error("truncated frame: need {need} bytes, got {got}")]
    Truncated { need: usize, got: usize },
    #[error("payload length mismatch: header {header}, actual {actual}")]
    LengthMismatch { header: usize, actual: usize },
    #[error("messagepack serialization: {0}")]
    Serialization(String),
}

/// 将报文头与载荷编码为一个完整帧（追加到 `out`）。
pub fn encode_frame(header: &Header, payload: &[u8], out: &mut Vec<u8>) -> Result<(), ProtoError> {
    if payload.len() > MAX_FRAME {
        return Err(ProtoError::Oversized {
            len: payload.len(),
            max: MAX_FRAME,
        });
    }
    if header.payload_len as usize != payload.len() {
        return Err(ProtoError::LengthMismatch {
            header: header.payload_len as usize,
            actual: payload.len(),
        });
    }
    let mut hdr = [0u8; HEADER_LEN];
    header.encode(&mut hdr)?;
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(())
}

/// 解码一个完整帧，返回报文头与载荷切片（载荷长度取自头部 `payload_len`）。
///
/// **不校验尾随字节**：`buf.len() >= HEADER_LEN + payload_len` 即可，尾部多余字节被忽略。
/// 适用于流式/内存链路与遗留调用方。UDP 热路径请用 [`decode_frame_exact`]。
pub fn decode_frame(buf: &[u8]) -> Result<(Header, &[u8]), ProtoError> {
    let header = Header::decode(buf)?;
    let end = HEADER_LEN + header.payload_len as usize;
    if buf.len() < end {
        return Err(ProtoError::Truncated {
            need: end,
            got: buf.len(),
        });
    }
    Ok((header, &buf[HEADER_LEN..end]))
}

/// 严格解码一个完整帧：`buf.len()` 必须**恰好**等于 `HEADER_LEN + payload_len`，
/// 尾随字节或截断均返回 [`ProtoError::LengthMismatch`] / [`ProtoError::Truncated`]。
///
/// 用于 UDP 热路径（`hub.rs` demux、`dataplane` 入站），拒绝平台/中继带的 padding 或粘包尾随字节。
pub fn decode_frame_exact(buf: &[u8]) -> Result<(Header, &[u8]), ProtoError> {
    let (header, payload) = decode_frame(buf)?;
    let expected = HEADER_LEN + header.payload_len as usize;
    if buf.len() != expected {
        return Err(ProtoError::LengthMismatch {
            header: header.payload_len as usize,
            actual: buf.len().saturating_sub(HEADER_LEN),
        });
    }
    Ok((header, payload))
}
