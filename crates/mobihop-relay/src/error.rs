//! 中继层统一错误类型。
//!
//! 纪律：任何错误变体都 **不得** 内嵌令牌原文；`Display` 只输出原因码与数值，
//! 使得把错误直接写日志也不会泄露凭据。

use std::fmt;

use thiserror::Error;

/// 日志脱敏占位符：`Debug` 固定输出 `<redacted>`，用于替代令牌 / 指纹等敏感值。
///
/// 存在意义：让 `RelayConfig` / `RelaySession` 的 `Debug` 结构里可以放一个真正的
/// `Debug` 值，而不是把字符串字面量套一层无意义的引用（也避开借用的 lint）。
pub(crate) struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// 触发限速的维度（字节 / 包数），用于「字节、包数双限」的可观测性。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitDimension {
    /// 字节配额耗尽。
    Bytes,
    /// 包数配额耗尽。
    Packets,
}

impl fmt::Display for RateLimitDimension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes => f.write_str("bytes"),
            Self::Packets => f.write_str("packets"),
        }
    }
}

/// 中继准入 / 会话管理错误。
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RelayError {
    /// 令牌摘要不匹配（不区分「令牌错」与「节点不存在」，避免认证 oracle）。
    #[error("token authentication failed")]
    InvalidToken,
    /// 节点未完成认证与会话绑定（禁止开放 UDP 转发代理）。
    #[error("node is not authenticated; open relay is forbidden")]
    NotAuthenticated,
    /// 会话不存在或已被摘除。
    #[error("session unknown or already expired")]
    SessionUnknown,
    /// 会话号不匹配（绑定凭据错误）。
    #[error("session id mismatch")]
    SessionIdMismatch,
    /// 活跃会话数已达上限。
    #[error("too many active sessions")]
    TooManySessions,
    /// 帧短于 32B 定长头。
    #[error("frame shorter than 32-byte header: got {got} bytes")]
    FrameTooShort { got: usize },
    /// 头部非法或帧长与头部声明不符。
    #[error("malformed frame: {0}")]
    MalformedFrame(String),
    /// 触发滑动窗口限速，给出建议的重试等待时间。
    #[error("rate limited on {dimension}: retry after {retry_after_ms} ms")]
    RateLimited {
        dimension: RateLimitDimension,
        retry_after_ms: u64,
    },
    /// 心跳超时（会话仍存在，等待 `expire()` 摘除）。
    #[error("heartbeat timed out")]
    HeartbeatTimeout,
    /// 盲中继房间模式：`Register` 缺少非零 `room_tag`，或与该房间不一致。
    #[error("relay room tag required")]
    RoomRequired,
    /// 公共盲中继房间数已达容量上限。
    #[error("relay room capacity exhausted")]
    RoomCapacity,
    /// 目标节点不在发送方所在房间（跨房间转发被拒绝，绝不泄露具体原因）。
    #[error("destination is not in the sender's relay room")]
    NotMember,
    /// 同一 `(src, counter, payload)` 的去重窗口内重复帧（不二次转发）。
    #[error("duplicate frame within dedup window")]
    DuplicateFrame,
    /// TTL 已在转发前耗尽。
    #[error("frame ttl expired")]
    TtlExpired,
    /// 配置非法。
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// 路由层（描述符 / Router）错误。
    #[error("routing layer: {0}")]
    Routing(String),
    /// 密钥库读写失败（含损坏的密钥文件）。
    #[error("keystore: {0}")]
    KeyStore(String),
    /// 中继服务装配 / 运行错误（socket 绑定、Router、链路等）。
    #[error("relay server: {0}")]
    Server(String),
}
