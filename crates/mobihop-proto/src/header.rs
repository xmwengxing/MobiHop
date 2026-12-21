//! 32 字节定长报文头（Big-Endian）与节点标识、消息类型、标志位。

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{ProtoError, DEFAULT_TTL, HEADER_LEN, MAGIC, MAX_FRAME, MAX_TTL, VERSION};

/// 节点标识：`BLAKE3(Ed25519 身份公钥)[0..8]`（由 crypto 层派生）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 8]);

impl NodeId {
    /// 广播地址（全 0xFF）。
    pub const BROADCAST: Self = Self([0xFF; 8]);

    pub fn is_broadcast(self) -> bool {
        self.0 == [0xFF; 8]
    }

    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }
}

impl From<[u8; 8]> for NodeId {
    fn from(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

/// 消息类型注册表（PROTOCOL_DESIGN §2）。
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageType {
    Handshake = 0x01,
    Gossip = 0x02,
    Ping = 0x03,
    Data = 0x04,
    HolePunch = 0x05,
    RelayMgmt = 0x06,
    /// Harmony H1：Agent RPC 流（ADR-0008 裁决 #4 —— `0x06` 保持 RelayMgmt 不变）。
    ///
    /// 与 `0x04 Data` 同纪律：**E2E 加密**，中继只转发密文、绝不解密载荷。
    AgentRpcStream = 0x07,
    /// P4.1：UDP 健康探测（WSS 降级期间测量真实 UDP 双向连通性，触发回切）。
    ///
    /// **不是** e2e_routed：仅对端直连 UDP，不经中继/多跳；中继收到应直接丢弃。
    UdpProbe = 0x08,
    /// ADR-0022：按设备凭据（签发者签发的「该 node_id 获准入网」声明）。
    ///
    /// **独立消息类型**（不塞进 `NodeDescriptor`）：描述符是全网 Gossip 同步的热点结构，
    /// 且 `signing_bytes` 覆盖全字段 —— 旧节点解码到未知键会**验签失败**，混合版本网格直接断裂。
    /// 独立类型让旧节点在 `TryFrom<u8>` 处自然忽略（见 ADR-0022 §3）。
    DeviceCredential = 0x09,
    /// ADR-0022：签名吊销列表（定点止血，不需全网轮换 PSK）。
    ///
    /// 同样走独立类型：旧节点忽略该帧只会退回「无吊销」的旧行为（吊销是**额外收紧**），
    /// 不会误放行任何新东西 —— 因此这里**不是** fail-closed 场景。
    Revocation = 0x0A,
}

impl MessageType {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// 是否为**端到端控制帧**（不是业务 IP 包，但需按转发表路由、可多跳）。
    ///
    /// `0x07 AgentRpcStream` 与 `0x04 Data` / `0x01 Handshake` / `0x05 HolePunch` /
    /// `0x06 RelayMgmt` 同属此类：发往本节点则交付上层，否则零拷贝中继。
    ///
    /// ADR-0022 的 `0x09 DeviceCredential` / `0x0A Revocation` 也归此类：
    /// 吊销列表必须能**多跳扩散**到全网（单跳网络之外的节点也要收到），
    /// 否则「定点止血」只在邻居一跳内生效。
    pub fn is_e2e_routed(self) -> bool {
        matches!(
            self,
            Self::Data
                | Self::Handshake
                | Self::HolePunch
                | Self::RelayMgmt
                | Self::AgentRpcStream
                | Self::DeviceCredential
                | Self::Revocation
        )
    }
}

impl TryFrom<u8> for MessageType {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Handshake),
            0x02 => Ok(Self::Gossip),
            0x03 => Ok(Self::Ping),
            0x04 => Ok(Self::Data),
            0x05 => Ok(Self::HolePunch),
            0x06 => Ok(Self::RelayMgmt),
            0x07 => Ok(Self::AgentRpcStream),
            0x08 => Ok(Self::UdpProbe),
            0x09 => Ok(Self::DeviceCredential),
            0x0A => Ok(Self::Revocation),
            other => Err(ProtoError::InvalidType(other)),
        }
    }
}

/// 标志位：bit0 Encrypted、bit1 Relayed、bit2 AckReq，其余保留必须为 0。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags(u8);

impl Flags {
    const ENCRYPTED: u8 = 0x01;
    const RELAYED: u8 = 0x02;
    const ACK_REQ: u8 = 0x04;
    const RESERVED: u8 = 0xF8;

    pub fn empty() -> Self {
        Self(0)
    }

    /// 从原始位构造；保留位非零则拒绝。
    pub fn from_bits(bits: u8) -> Result<Self, ProtoError> {
        if bits & Self::RESERVED != 0 {
            return Err(ProtoError::ReservedField);
        }
        Ok(Self(bits))
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn encrypted(self) -> bool {
        self.0 & Self::ENCRYPTED != 0
    }

    pub fn relayed(self) -> bool {
        self.0 & Self::RELAYED != 0
    }

    pub fn ack_req(self) -> bool {
        self.0 & Self::ACK_REQ != 0
    }

    pub fn with_encrypted(mut self, yes: bool) -> Self {
        self.0 = if yes {
            self.0 | Self::ENCRYPTED
        } else {
            self.0 & !Self::ENCRYPTED
        };
        self
    }

    pub fn with_relayed(mut self, yes: bool) -> Self {
        self.0 = if yes {
            self.0 | Self::RELAYED
        } else {
            self.0 & !Self::RELAYED
        };
        self
    }

    pub fn with_ack_req(mut self, yes: bool) -> Self {
        self.0 = if yes {
            self.0 | Self::ACK_REQ
        } else {
            self.0 & !Self::ACK_REQ
        };
        self
    }
}

/// 32 字节报文头。Magic 为固定值，编解码时校验；`version` 可变（H2 双栈：向旧对端降级发 `0x01`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// 线速版本：`0x02`（默认）或 `0x01`（尚未升级的对端）。
    pub version: u8,
    pub msg_type: MessageType,
    pub flags: Flags,
    pub ttl: u8,
    /// H2：`buf[5]` 原值；高 4 位 `key_slot`（0–15），低 4 位 `qos_class`（H2 只写 0）。
    /// v1 帧中必须为 0。
    pub key_meta: u8,
    pub payload_len: u16,
    pub src: NodeId,
    pub dst: NodeId,
    pub counter: u64,
}

impl Header {
    /// 以默认 TTL 与空标志构造。
    pub fn new(
        msg_type: MessageType,
        src: NodeId,
        dst: NodeId,
        counter: u64,
        payload_len: u16,
    ) -> Self {
        Self {
            version: VERSION,
            msg_type,
            flags: Flags::empty(),
            ttl: DEFAULT_TTL,
            key_meta: 0,
            payload_len,
            src,
            dst,
            counter,
        }
    }

    pub fn with_ttl(mut self, ttl: u8) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn with_flags(mut self, flags: Flags) -> Self {
        self.flags = flags;
        self
    }

    /// H2（ADR-0016）：向尚未升级的对端降级到 v1 线速（`buf[5]` 必须为 0）。
    ///
    /// 降级时 `key_meta` 一并归零 —— v1 对端把非零 `buf[5]` 当保留字段拒绝，
    /// 且它只有单槽会话，槽位号对它没有意义。
    pub fn with_version(mut self, version: u8) -> Self {
        self.version = version;
        if version == crate::LEGACY_VERSION {
            self.key_meta = 0;
        }
        self
    }

    /// H2：buf[5] 高 4 位，0–15 环形 key slot。
    pub fn key_slot(self) -> u8 {
        self.key_meta >> 4
    }

    /// H2：buf[5] 低 4 位，qos_class（H2 只写 0）。
    pub fn qos_class(self) -> u8 {
        self.key_meta & 0x0F
    }

    pub fn with_key_meta(mut self, key_meta: u8) -> Self {
        self.key_meta = key_meta;
        self
    }

    /// 端到端 AEAD 附加认证数据（AAD）。
    ///
    /// 中继逐跳修改 TTL 与 Relayed 标志，若纳入认证会破坏 E2E 解密；故 AAD 将这两个
    /// 逐跳可变字段归零后编码，其余字段（类型/Encrypted/AckReq/长度/源/目的/counter）
    /// 全部纳入认证。发送方与接收方对同一帧计算出的 AAD 一致，与中继跳数无关。
    pub fn aad_bytes(&self) -> Result<[u8; HEADER_LEN], ProtoError> {
        let canonical = Self {
            ttl: 0,
            flags: self.flags.with_relayed(false),
            ..*self
        };
        let mut out = [0u8; HEADER_LEN];
        canonical.encode(&mut out)?;
        Ok(out)
    }

    /// 编码 32 字节头到 `out` 前 32 字节。
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, ProtoError> {
        if out.len() < HEADER_LEN {
            return Err(ProtoError::Truncated {
                need: HEADER_LEN,
                got: out.len(),
            });
        }
        if self.payload_len as usize > MAX_FRAME {
            return Err(ProtoError::Oversized {
                len: self.payload_len as usize,
                max: MAX_FRAME,
            });
        }
        if self.ttl > MAX_TTL {
            return Err(ProtoError::TtlOutOfRange(self.ttl));
        }
        if self.version != VERSION && self.version != crate::LEGACY_VERSION {
            return Err(ProtoError::BadVersion(self.version));
        }
        if self.version == crate::LEGACY_VERSION && self.key_meta != 0 {
            return Err(ProtoError::ReservedField);
        }
        out[0] = MAGIC;
        out[1] = self.version;
        out[2] = self.msg_type.as_u8();
        out[3] = self.flags.bits();
        out[4] = self.ttl;
        out[5] = self.key_meta;
        out[6..8].copy_from_slice(&self.payload_len.to_be_bytes());
        out[8..16].copy_from_slice(&self.src.0);
        out[16..24].copy_from_slice(&self.dst.0);
        out[24..32].copy_from_slice(&self.counter.to_be_bytes());
        Ok(HEADER_LEN)
    }

    /// 从缓冲区解码 32 字节头（不消费载荷）。
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() < HEADER_LEN {
            return Err(ProtoError::Truncated {
                need: HEADER_LEN,
                got: buf.len(),
            });
        }
        if buf[0] != MAGIC {
            return Err(ProtoError::BadMagic(buf[0]));
        }
        // H2：v1(0x01) 与 v2(0x02) 双栈并存一个发布周期。
        let version = buf[1];
        if version != crate::LEGACY_VERSION && version != VERSION {
            return Err(ProtoError::BadVersion(buf[1]));
        }
        let is_v1 = version == crate::LEGACY_VERSION;
        let msg_type = MessageType::try_from(buf[2])?;
        let flags = Flags::from_bits(buf[3])?;
        let ttl = buf[4];
        if ttl > MAX_TTL {
            return Err(ProtoError::TtlOutOfRange(ttl));
        }
        let key_meta = buf[5];
        if is_v1 && key_meta != 0 {
            return Err(ProtoError::ReservedField);
        }
        let payload_len = u16::from_be_bytes([buf[6], buf[7]]);
        if payload_len as usize > MAX_FRAME {
            return Err(ProtoError::Oversized {
                len: payload_len as usize,
                max: MAX_FRAME,
            });
        }
        let src = NodeId(buf[8..16].try_into().expect("8 bytes"));
        let dst = NodeId(buf[16..24].try_into().expect("8 bytes"));
        let counter = u64::from_be_bytes(buf[24..32].try_into().expect("8 bytes"));
        Ok(Self {
            version,
            msg_type,
            flags,
            ttl,
            key_meta,
            payload_len,
            src,
            dst,
            counter,
        })
    }
}
