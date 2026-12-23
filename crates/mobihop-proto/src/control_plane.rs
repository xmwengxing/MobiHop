//! M7 控制面共享线类型（proto 层，控制面与节点侧共用）。
//!
//! 全部用 MessagePack（rmp-serde named）序列化，与 ADR-0005 一致。
//! 签名基线统一：把 `signature` 字段置零后做 named 编码，对该字节串签/验。
//! 节点侧收到 ACL 后必须验签 + 校验 version/network_id，绝不执行未签名策略。

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::header::NodeId;
use crate::ProtoError;

/// H1-4 v2 签名基线（wire-canonical），由对象内容重算：
/// 先转成自描述 JSON 对象、去掉 `signature`（与永不落线的 `raw_signed_bytes`），
/// 再按 MessagePack named 重编码 —— 不依赖 Rust 结构体字段声明顺序。
pub(crate) fn v2_signing_bytes_from_obj<T: Serialize>(obj: &T) -> Result<Vec<u8>, ProtoError> {
    let mut value =
        serde_json::to_value(obj).map_err(|e| ProtoError::Serialization(e.to_string()))?;
    if let serde_json::Value::Object(map) = &mut value {
        map.remove("signature");
        map.remove("raw_signed_bytes");
    }
    rmp_serde::to_vec_named(&value).map_err(|e| ProtoError::Serialization(e.to_string()))
}

/// H1-4 v2：从线上原始字节捕获签名基线（`from_bytes` 专用）。
///
/// 去掉 `signature` 键后重编码，结果存进 `raw_signed_bytes`；该字段 `#[serde(skip)]`
/// 不落线，因此对端永远按自己收到的字节重算同一份基线。
pub(crate) fn capture_v2_raw(buf: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let mut value: serde_json::Value =
        rmp_serde::from_slice(buf).map_err(|e| ProtoError::Serialization(e.to_string()))?;
    if let serde_json::Value::Object(map) = &mut value {
        map.remove("signature");
        map.remove("raw_signed_bytes");
    }
    rmp_serde::to_vec_named(&value).map_err(|e| ProtoError::Serialization(e.to_string()))
}

/// 设备生命周期状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceStatus {
    /// 已注册，等待管理员授权。
    Pending,
    /// 已授权，可入网。
    Approved,
    /// 已撤销，30s 内全网生效。
    Revoked,
}

/// 节点 → 控制面：注册请求（身份密钥自签名，防冒充与重放）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub node_id: NodeId,
    pub identity_pubkey: [u8; 32],
    pub hostname: String,
    pub os_arch: String,
    pub requested_ipv4: Option<Ipv4Addr>,
    pub requested_ipv6: Option<Ipv6Addr>,
    pub nonce: u64,
    /// 身份私钥对 [`Self::signing_bytes`] 的 Ed25519 签名。
    pub signature: Vec<u8>,
    /// 迭代 5：节点自报版本（`0.1.0`），缺省不算错（兼容旧节点）。
    ///
    /// **位于签名基线内**：篡改版本会破坏验签。`serde(default)` + `skip` 保证
    /// 旧节点（没有该字段）与旧控制面交互时**逐字节兼容**。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// H1-4：签名基线版本（None/1=旧基线，2=wire-canonical）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_version: Option<u8>,
    /// H1-4 (raw-byte)：v2 签名覆盖的原始载荷字节（不含 signature）。
    #[serde(skip)]
    pub raw_signed_bytes: Option<Vec<u8>>,
}

impl RegisterRequest {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let version = self.sig_version.unwrap_or(1);
        if version >= 2 {
            if let Some(raw) = &self.raw_signed_bytes {
                return Ok(raw.clone());
            }
            v2_signing_bytes_from_obj(self)
        } else {
            let mut copy = self.clone();
            copy.signature.clear();
            copy.raw_signed_bytes = None;
            rmp_serde::to_vec_named(&copy).map_err(|e| ProtoError::Serialization(e.to_string()))
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut obj: Self =
            rmp_serde::from_slice(buf).map_err(|e| ProtoError::Serialization(e.to_string()))?;
        if obj.sig_version.unwrap_or(1) >= 2 {
            obj.raw_signed_bytes = Some(capture_v2_raw(buf)?);
        }
        Ok(obj)
    }
}

/// 控制面 → 节点：注册应答（含 IPAM 分配结果与当前签名 ACL）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub node_id: NodeId,
    pub status: DeviceStatus,
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub virtual_ipv6: Option<Ipv6Addr>,
    /// 当前生效的版本化签名 ACL（未授权时为 None）。
    pub acl: Option<SignedAcl>,
    pub heartbeat_interval_ms: u64,
}

/// ACL 动作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AclAction {
    Allow,
    Deny,
}

/// L4 协议过滤。
///
/// **`Other` 的语义（P5.1 收紧，安全审查发现 #7）**：
/// - IP 头里的协议号若不是 TCP(6)/UDP(17)/ICMP(1)（例如 GRE=47、ESP=50、OSPF=89、SCTP=132），
///   一律解析为 [`AclProtocol::Other`]，**而不再被当作 `Any`**。
/// - `Any` **Allow** 规则只匹配已知协议（Tcp/Udp/Icmp）；要放行未知协议必须**显式**写
///   `protocol = Other`。这样「只允许 TCP 443 + 默认拒绝」的策略不会因一条
///   `Any`-Allow 规则被 GRE 封装绕过；而 `Any` **Deny** 规则覆盖包括 `Other` 在内的全部协议，
///   确保吊销/封禁 Deny 能阻断 GRE/ESP 等其它协议流量。
/// - **兼容性**：旧节点解码到 `Other` 会反序列化失败 ⇒ 整份 ACL 被拒绝安装（fail-closed）。
///   因此下发了含 `Other` 的策略后，需确认节点版本已升级（滚动升级期请避免混用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AclProtocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    /// 未知/其他 L4 协议（GRE/ESP/OSPF/SCTP…）。`Any` **Allow** 不匹配它（需显式允许），
    /// `Any` **Deny** 覆盖它。
    Other,
}

/// ACL 端点匹配（节点身份 / CIDR / 任意）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AclEndpoint {
    Any,
    Node(NodeId),
    CidrV4 { network: Ipv4Addr, prefix_len: u8 },
    CidrV6 { network: Ipv6Addr, prefix_len: u8 },
}

/// 单条 ACL 规则。按 `priority` 升序匹配，首条命中即裁决；无命中走默认策略。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRule {
    pub priority: u32,
    pub action: AclAction,
    pub src: AclEndpoint,
    pub dst: AclEndpoint,
    pub protocol: AclProtocol,
    /// 目的端口（TCP/UDP）；None 表示任意端口。
    pub dst_port: Option<u16>,
    /// 源节点标签要求（匹配签名 ACL 内 `SignedAcl::peer_tags` 背书标签的子集）。
    ///
    /// 语义：本规则只匹配「在签名 ACL 的 `peer_tags` 中**被签发者背书包齐**这些标签」的对端；空数组 = 不限标签。
    /// 标签的信任根是**签发者（控制面）签名的 `SignedAcl.peer_tags`**（ASCII 大小写不敏感比较），
    /// 不采信对端在 `NodeDescriptor.tags` 中自签自报的标签（P0-5）。
    ///
    /// **兼容性**：空数组时该键完全不出现 ⇒ 与加字段前的 MessagePack 编码**逐字节一致**，
    /// 旧节点照常验签；`default` 让旧 ACL 能被新代码解析。一旦非空，旧节点会因未知键
    /// 反序列化失败而**拒绝整份 ACL**（fail-closed，与 `AclProtocol::Other` 同一纪律）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_tags: Vec<String>,
}

/// P0-5：控制面**背书**的对端标签条目（`SignedAcl::peer_tags`）。
///
/// 只有控制面签发者签过名的标签才能作为 ACL `src_tags` 的匹配依据；
/// 节点自己在 Gossip 描述符里自报的 `NodeDescriptor.tags` 仅作展示，不参与裁决。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTags {
    /// 被背书标签的设备节点 ID。
    pub node_id: NodeId,
    /// 控制台管理员为该设备分配的标签（大小写不敏感匹配）。
    pub tags: Vec<String>,
}

/// 版本化签名 ACL 策略（控制面用独立签名密钥签发）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAcl {
    /// 单调递增版本号；节点只接受更高版本。
    pub version: u64,
    /// 绑定网络（防跨网重放）。
    pub network_id: [u8; 32],
    pub issued_at_ms: u64,
    /// 默认动作（无规则命中时）。
    pub default_action: AclAction,
    pub rules: Vec<AclRule>,
    /// P0-5：控制面签名的对端标签背书（`src_tags` 规则的唯一信任根）。
    ///
    /// 空时该键不出现 ⇒ 与加字段前的 MessagePack 编码逐字节一致（旧节点兼容）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_tags: Vec<PeerTags>,
    /// 签发者 Ed25519 公钥（控制面独立生成，不与设备身份/隧道密钥混用）。
    pub issuer_pubkey: [u8; 32],
    /// H1-4：签名基线版本（None/1=旧基线，2=wire-canonical）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_version: Option<u8>,
    /// H1-4 (raw-byte)：v2 签名覆盖的原始载荷字节（不含 signature）。
    #[serde(skip)]
    pub raw_signed_bytes: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

impl SignedAcl {
    /// 签名基线：
    /// - v1：signature 置零后的 MessagePack named 编码；
    /// - v2：优先使用捕获的原始载荷字节，缺失时回退到重编码。
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let version = self.sig_version.unwrap_or(1);
        if version >= 2 {
            if let Some(raw) = &self.raw_signed_bytes {
                return Ok(raw.clone());
            }
            v2_signing_bytes_from_obj(self)
        } else {
            let mut copy = self.clone();
            copy.signature.clear();
            copy.raw_signed_bytes = None;
            rmp_serde::to_vec_named(&copy).map_err(|e| ProtoError::Serialization(e.to_string()))
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut obj: Self =
            rmp_serde::from_slice(buf).map_err(|e| ProtoError::Serialization(e.to_string()))?;
        if obj.sig_version.unwrap_or(1) >= 2 {
            obj.raw_signed_bytes = Some(capture_v2_raw(buf)?);
        }
        Ok(obj)
    }
}

/// 审计动作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditAction {
    Register,
    Approve,
    Revoke,
    AclPublish,
    Heartbeat,
    Rejected,
}

/// 审计事件（控制面持久化；节点侧也记录策略变更）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub at_ms: u64,
    pub actor: String,
    pub action: AuditAction,
    pub target: Option<NodeId>,
    pub detail: String,
}

/// 节点 → 控制面：远程动作执行结果回报（**由设备身份密钥签名**）。
///
/// 为什么要签名：结果回报会把动作标记为 `done/failed` 并写入审计与诊断日志。
/// 若不签名，任何知道 `node_id` 的人都能伪造「已执行」。签名覆盖
/// `node_id / command_id / ok / result / at_ms`，控制面用注册时保存的
/// `identity_pubkey` 验签（`node_id` 与公钥绑定关系在注册时已校验）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResultReport {
    pub node_id: NodeId,
    pub command_id: String,
    pub ok: bool,
    /// 结果文本（JSON 或人类可读摘要；长度由控制面裁剪到 2000 字符）。
    pub result: String,
    pub at_ms: u64,
    /// 设备身份私钥对 [`Self::signing_bytes`] 的签名。
    pub signature: Vec<u8>,
}

impl CommandResultReport {
    /// 签名基线：`signature` 清空后的 MessagePack named 编码。
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let mut copy = self.clone();
        copy.signature.clear();
        rmp_serde::to_vec_named(&copy).map_err(|e| ProtoError::Serialization(e.to_string()))
    }
}

/// 节点 → 控制面：心跳（携带本地 ACL 版本，便于增量下发）。
///
/// 安全纪律：
/// - HTTP `/api/v1/heartbeat` 会更新设备在线状态并拉取待执行远程动作（`commands`），
///   因此在线接口要求携带 `at_ms` 与设备身份密钥 Ed25519 签名（防伪造在线与盗取动作队列）；
/// - `signing_bytes()` 将 `signature` 清空后按 MessagePack named 编码，覆盖全部请求字段。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub node_id: NodeId,
    pub acl_version: u64,
    pub nonce: u64,
    /// 迭代 5：节点运行版本（`0.1.0`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// 迭代 5：节点已收到的远程动作序号（用于幂等去重与投递确认）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_seq: Option<u64>,
    /// 仅在服务端声明支持后随下一次签名心跳发送。缺失（旧节点）与显式空集不同。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_actions: Option<Vec<String>>,
    /// 心跳签发毫秒时间戳（防重放；控制面校验与当前时钟偏差在允许窗口内）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<u64>,
    /// 设备身份密钥（Ed25519）对 `signing_bytes()` 的 64 字节签名。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature: Vec<u8>,
}

impl HeartbeatRequest {
    /// 签名基线：`signature` 清空后的 MessagePack named 编码。
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let mut copy = self.clone();
        copy.signature.clear();
        rmp_serde::to_vec_named(&copy).map_err(|e| ProtoError::Serialization(e.to_string()))
    }
}

/// 控制面 → 节点：心跳应答。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// 仅当节点版本落后时下发新 ACL。
    pub acl: Option<SignedAcl>,
    pub revoked: bool,
    pub heartbeat_interval_ms: u64,
    /// 迭代 5：待执行的远程动作（白名单 action，已签名；节点执行前必须验签 + 查过期）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<ControlCommand>,
    /// 协商可选签名字段，避免新节点向旧验签实现直接发送扩展心跳。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accepts_action_report: bool,
}

/// 白名单远程动作（控制面 → 节点，**出站拉取**，节点从不接受入站管理连接）。
///
/// 安全纪律：
/// - 指令体由控制面独立 Ed25519 密钥签名，签名覆盖 `id/node_id/action/payload/expires_at_ms`；
/// - 节点必须校验 `node_id == 本机`、`expires_at_ms > now`、签名有效，任一失败即**拒绝执行**；
/// - `id` 同时是幂等键：节点按 `id` 去重，重复投递不会重复执行；
/// - 动作集合是**封闭白名单**，不提供任意 shell。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlCommand {
    pub id: String,
    pub node_id: NodeId,
    /// `collect_diagnostics` / `reload_config` / `restart_service` / `rotate_enrollment` / `upgrade`。
    pub action: String,
    /// 动作参数（JSON 文本；**不允许**包含密钥/口令，由控制面校验）。
    pub payload: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub issuer_pubkey: [u8; 32],
    /// H1-4：签名基线版本（None/1=旧基线，2=wire-canonical）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_version: Option<u8>,
    /// H1-4 (raw-byte)：v2 签名覆盖的原始载荷字节（不含 signature）。
    #[serde(skip)]
    pub raw_signed_bytes: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

impl ControlCommand {
    /// 签名基线：
    /// - v1：`signature` 置空后的 MessagePack named 编码；
    /// - v2：优先使用捕获的原始载荷字节，缺失时回退到重编码。
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let version = self.sig_version.unwrap_or(1);
        if version >= 2 {
            if let Some(raw) = &self.raw_signed_bytes {
                return Ok(raw.clone());
            }
            v2_signing_bytes_from_obj(self)
        } else {
            let mut copy = self.clone();
            copy.signature.clear();
            copy.raw_signed_bytes = None;
            rmp_serde::to_vec_named(&copy).map_err(|e| ProtoError::Serialization(e.to_string()))
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut obj: Self =
            rmp_serde::from_slice(buf).map_err(|e| ProtoError::Serialization(e.to_string()))?;
        if obj.sig_version.unwrap_or(1) >= 2 {
            obj.raw_signed_bytes = Some(capture_v2_raw(buf)?);
        }
        Ok(obj)
    }

    /// 白名单动作集合（封闭；未知动作必须拒绝）。
    pub const ACTIONS: [&'static str; 5] = [
        "collect_diagnostics",
        "reload_config",
        "restart_service",
        "rotate_enrollment",
        "upgrade",
    ];

    /// 当前发行版有真实远程执行和签名回报的子集；已知的 wire 名字不等于能力。
    pub const IMPLEMENTED: [&'static str; 1] = ["collect_diagnostics"];

    pub fn is_known_action(action: &str) -> bool {
        Self::ACTIONS.contains(&action)
    }
}

/// 管理员 → 控制面：撤销设备（签名，防伪造撤销）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub node_id: NodeId,
    pub reason: String,
    pub version: u64,
    pub signature: Vec<u8>,
}

/// 控制面 REST 统一错误/成功包装。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    pub code: String,
    pub message: String,
}
