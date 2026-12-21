//! RelayMgmt（0x06）状态机：纯函数式消息处理 + 回帧编码。
//!
//! 抽成纯函数是为了让准入状态机可以脱离 socket / tokio 独立单测；
//! 真实驱动见 [`crate::server::RelayServer`] 的 `run_mgmt_loop`。
//!
//! 安全纪律（令牌模式，[`handle_relay_message`]）：
//! - `Register` 失败只回 `AuthReject{reason: AuthFailed}`，**不区分**「令牌错 /
//!   会话满 / 节点不存在」，也不回显令牌或摘要，避免认证 oracle；
//! - 盲模式（[`handle_relay_message_blind`]）额外区分 `RoomRequired` / `RoomCapacity` /
//!   `QuotaExceeded`（容量类原因，不泄露房间内容/人数），其余失败仍为不透明 `AuthFailed`；
//! - 调用方须先把 32B 头的 `src` 与 [`relay_message_node`] 比对，防冒名注册；
//! - 状态机只操作准入元数据，**绝不**接触或解密业务载荷。

use std::net::SocketAddr;

use mobihop_proto::{
    encode_frame, encode_msg, CandidateAddr, Header, MessageType, NodeId, RelayMessage,
    RelayReason, HEADER_LEN, MAX_FRAME,
};

use crate::error::RelayError;
use crate::manager::RelaySessionManager;
use crate::session::RoomTag;

/// 提取消息内声明的 `node_id`（所有变体都带）。
///
/// 驱动层据此与 32B 头 `src` 绑定：不一致则丢弃，防止 A 用 B 的 node_id 注册。
pub fn relay_message_node(msg: &RelayMessage) -> NodeId {
    match msg {
        RelayMessage::Register { node_id, .. }
        | RelayMessage::AuthAccept { node_id, .. }
        | RelayMessage::AuthReject { node_id, .. }
        | RelayMessage::SessionBind { node_id, .. }
        | RelayMessage::Heartbeat { node_id, .. }
        | RelayMessage::Stats { node_id, .. }
        | RelayMessage::Disconnect { node_id, .. }
        | RelayMessage::ErrorReport { node_id, .. }
        | RelayMessage::Discover { node_id, .. }
        | RelayMessage::DiscoverReply { node_id, .. } => *node_id,
    }
}

/// 由心跳超时推导下发给节点的心跳周期（约为超时的 1/3，至少 1ms）。
fn heartbeat_interval_ms(manager: &RelaySessionManager) -> u32 {
    let ms = manager.config().heartbeat_timeout_ms / 3;
    u32::try_from(ms).unwrap_or(u32::MAX).max(1)
}

/// 处理一条本地交付的 `RelayMessage`，返回需要回给节点的消息（`None` 表示不回复）。
///
/// - `Register` → 认证 + 绑定，回 `AuthAccept` / `AuthReject`；
/// - `SessionBind` → 幂等确认绑定（成功不回复，失败回 `ErrorReport`）；
/// - `Heartbeat` → 刷新活性并回 `Stats`，未知节点回 `AuthReject`；
/// - `Disconnect` → 清理会话（不回复）；
/// - `Stats` / `ErrorReport` / 服务端发起的 `AuthAccept` / `AuthReject` → 仅日志（不回复）。
pub fn handle_relay_message(
    manager: &mut RelaySessionManager,
    msg: &RelayMessage,
) -> Option<RelayMessage> {
    match msg {
        RelayMessage::Register {
            node_id,
            token_hash,
            ..
        } => match manager.authenticate_and_bind(*node_id, token_hash) {
            Ok(session_id) => Some(RelayMessage::AuthAccept {
                node_id: *node_id,
                session_id,
                heartbeat_interval_ms: heartbeat_interval_ms(manager),
                // 令牌中继不限房间容量：保持 `None`（编码与旧版逐字节一致）。
                room_limit: None,
                observed_addr: None,
            }),
            Err(_) => Some(RelayMessage::AuthReject {
                node_id: *node_id,
                reason: RelayReason::AuthFailed,
            }),
        },
        RelayMessage::SessionBind {
            node_id,
            session_id,
        } => {
            if manager.bind(*node_id, *session_id).is_ok() {
                None
            } else {
                Some(RelayMessage::ErrorReport {
                    node_id: *node_id,
                    reason: RelayReason::SessionExpired,
                    detail: "session bind rejected".to_string(),
                })
            }
        }
        RelayMessage::Heartbeat { node_id, .. } => {
            if manager.heartbeat(*node_id).is_ok() {
                let stats = manager.stats(*node_id).unwrap_or_default();
                Some(RelayMessage::Stats {
                    node_id: *node_id,
                    stats,
                    observed_addr: None,
                })
            } else {
                Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::AuthFailed,
                })
            }
        }
        RelayMessage::Disconnect { node_id, .. } => {
            manager.disconnect(*node_id);
            None
        }
        RelayMessage::Stats { .. }
        | RelayMessage::ErrorReport { .. }
        | RelayMessage::AuthAccept { .. }
        | RelayMessage::AuthReject { .. } => None,
        // N2：发现只在盲中继实现（`room::handle_mgmt_frame`）；令牌中继不响应。
        RelayMessage::Discover { .. } | RelayMessage::DiscoverReply { .. } => None,
    }
}

/// 盲中继（`--relay-only`）状态机：与令牌版共用**同一** `RelaySessionManager`，
/// 区别仅在于 `Register` 用 `room_tag` 而非令牌准入。
///
/// 纪律与令牌版一致：
/// - `room_tag` 缺失 / 全零 / 与所处房间不符 → `AuthReject{reason: RoomRequired}`，
///   错误文案不含任何标签内容；
/// - 房间容量耗尽 → `AuthReject{reason: RoomCapacity}`（不泄露当前房间数）；
/// - 其余失败沿用不透明 `AuthFailed`，避免认证 oracle；
/// - 状态机只操作准入元数据，绝不接触或解密业务载荷。
pub fn handle_relay_message_blind(
    manager: &mut RelaySessionManager,
    msg: &RelayMessage,
    room_tag: RoomTag,
) -> Option<RelayMessage> {
    match msg {
        RelayMessage::Register {
            node_id,
            room_tag: tag,
            ..
        } => {
            let Some(tag) = *tag else {
                // 缺失标签：仍交给管理器计数（全零触发 RoomRequired 拒绝）。
                manager.authenticate_and_bind_blind(*node_id, [0u8; 8]).ok();
                return Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::RoomRequired,
                });
            };
            if tag != room_tag || tag == [0u8; 8] {
                manager.authenticate_and_bind_blind(*node_id, [0u8; 8]).ok();
                return Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::RoomRequired,
                });
            }
            match manager.authenticate_and_bind_blind(*node_id, tag) {
                // U-26 方案 A：只回中继自己公布的上限与本房间的累计拒绝数（零知识边界不变）。
                Ok(session_id) => {
                    let limit = manager.room_limit(tag);
                    tracing::info!(
                        node = %node_id,
                        room = ?tag,
                        max_bytes = limit.max_bytes_per_window,
                        max_packets = limit.max_packets_per_window,
                        window_ms = limit.window_ms,
                        rejected = limit.rejected_packets,
                        "盲中继下发房间容量（U-26 方案 A）"
                    );
                    Some(RelayMessage::AuthAccept {
                        node_id: *node_id,
                        session_id,
                        heartbeat_interval_ms: heartbeat_interval_ms(manager),
                        room_limit: Some(limit),
                        observed_addr: None,
                    })
                }
                Err(RelayError::RoomCapacity) => Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::RoomCapacity,
                }),
                Err(RelayError::TooManySessions) => Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::QuotaExceeded,
                }),
                Err(_) => Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::AuthFailed,
                }),
            }
        }
        RelayMessage::SessionBind {
            node_id,
            session_id,
        } => {
            if manager.bind(*node_id, *session_id).is_ok() {
                None
            } else {
                Some(RelayMessage::ErrorReport {
                    node_id: *node_id,
                    reason: RelayReason::SessionExpired,
                    detail: "session bind rejected".to_string(),
                })
            }
        }
        RelayMessage::Heartbeat { node_id, .. } => {
            if manager.room_of(*node_id).is_none() {
                return Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::AuthFailed,
                });
            }
            if manager.heartbeat(*node_id).is_ok() {
                let stats = manager.stats(*node_id).unwrap_or_default();
                Some(RelayMessage::Stats {
                    node_id: *node_id,
                    stats,
                    observed_addr: None,
                })
            } else {
                Some(RelayMessage::AuthReject {
                    node_id: *node_id,
                    reason: RelayReason::AuthFailed,
                })
            }
        }
        RelayMessage::Disconnect { node_id, .. } => {
            manager.disconnect(*node_id);
            None
        }
        RelayMessage::Stats { .. }
        | RelayMessage::ErrorReport { .. }
        | RelayMessage::AuthAccept { .. }
        | RelayMessage::AuthReject { .. } => None,
        // 发现由 `room::handle_mgmt_frame` 直接处理；这里不建会话。
        RelayMessage::Discover { .. } | RelayMessage::DiscoverReply { .. } => None,
    }
}

/// 为回给节点本人的 `AuthAccept` / `Stats` 填充中继观察到的真实 UDP 源地址。
///
/// 只回给请求节点本人，绝不跨节点或跨房间暴露，保持 ADR-0009 零知识转发边界。
pub fn attach_observed_addr(reply: Option<RelayMessage>, addr: SocketAddr) -> Option<RelayMessage> {
    reply.map(|msg| match msg {
        RelayMessage::AuthAccept {
            node_id,
            session_id,
            heartbeat_interval_ms,
            room_limit,
            ..
        } => RelayMessage::AuthAccept {
            node_id,
            session_id,
            heartbeat_interval_ms,
            room_limit,
            observed_addr: Some(CandidateAddr::from(addr)),
        },
        RelayMessage::Stats { node_id, stats, .. } => RelayMessage::Stats {
            node_id,
            stats,
            observed_addr: Some(CandidateAddr::from(addr)),
        },
        other => other,
    })
}

/// 把一条 `RelayMgmt` 回帧编码为完整线速帧（32B 头 + MessagePack 载荷）。
///
/// 载荷超过 `MAX_FRAME` 直接拒绝，绝不静默截断；`src` 为本中继、`dst` 为请求节点。
pub fn encode_relay_reply(
    src: NodeId,
    dst: NodeId,
    counter: u64,
    msg: &RelayMessage,
) -> Result<Vec<u8>, RelayError> {
    let payload =
        encode_msg(msg).map_err(|e| RelayError::MalformedFrame(format!("reply encode: {e}")))?;
    if payload.len() > MAX_FRAME {
        return Err(RelayError::MalformedFrame(
            "relay reply exceeds MAX_FRAME".into(),
        ));
    }
    let header = Header::new(
        MessageType::RelayMgmt,
        src,
        dst,
        counter,
        payload.len() as u16,
    );
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    encode_frame(&header, &payload, &mut out)
        .map_err(|e| RelayError::MalformedFrame(format!("reply frame: {e}")))?;
    Ok(out)
}
