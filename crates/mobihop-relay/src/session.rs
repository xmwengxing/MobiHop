//! 单个中继会话的状态与配额窗口（纯内存模型，无 I/O、无密钥）。
//!
//! 会话只保存「准入与计量」所需的最小状态：节点标识、令牌认证状态、
//! 令牌指纹（`BLAKE3(token)` 摘要，**绝非明文**）、绑定时刻、最后心跳、
//! tx/rx 累计计数与精确滑动配额窗口。
//!
//! 关键安全属性：会话 **不持有任何端到端会话密钥**，因此中继无法解密过境载荷。
//! 自定义 `Debug` 会脱敏令牌指纹，避免摘要本身经日志外泄。

use std::collections::VecDeque;
use std::fmt;

use mobihop_proto::{NodeId, RelayStats};

use crate::error::Redacted;

/// 盲中继房间标签：`BLAKE3_keyed(psk, "mobihop/relay-room/v1")[0..8]`。
///
/// 全零标签视为非法（由管理器拒绝），避免与「未携带」混淆。
pub type RoomTag = [u8; 8];

/// 房间标签的日志前缀（**只输出前 4 字节**，且仅用于 DEBUG 级日志）。
///
/// 标签本身不是秘密，但完整标签可用于跨进程关联；日志里只留前 4 字节。
pub fn room_tag_prefix(tag: &RoomTag) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", tag[0], tag[1], tag[2], tag[3])
}

/// 令牌认证状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayAuthState {
    /// 已通过令牌校验、`register` 成功，但尚未 `bind`。
    Pending,
    /// 已完成会话绑定，允许准入过境帧。
    Authenticated,
}

/// 精确滑动配额窗口。
///
/// 记录窗口内每个已准入帧的 `(时间戳 ms, 帧字节数)`；准入前先淘汰
/// `now_ms - ts >= window_ms` 的旧记录，再按「字节 / 包数」双维度求和判定。
/// 与固定窗口相比不会在窗口边界出现两倍突发；与令牌桶相比语义精确、时间可注入。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuotaWindow {
    entries: VecDeque<(u64, u64)>,
    /// 窗口内累计字节（与 `entries` 同步维护）：`bytes()` 为热路径，必须 O(1)。
    total_bytes: u64,
}

impl QuotaWindow {
    /// 淘汰已滑出窗口的记录。帧在窗口内的条件是 `now_ms < ts + window_ms`。
    pub fn prune(&mut self, now_ms: u64, window_ms: u64) {
        while self
            .entries
            .front()
            .is_some_and(|(ts, _)| now_ms >= ts.saturating_add(window_ms))
        {
            if let Some((_, len)) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(len);
            }
        }
    }

    /// 窗口内累计字节数（O(1)：只读维护好的累计值）。
    pub fn bytes(&self) -> u64 {
        self.total_bytes
    }

    /// 窗口内累计包数。
    pub fn packets(&self) -> u64 {
        self.entries.len() as u64
    }

    /// 记录一个已准入帧。
    pub fn push(&mut self, now_ms: u64, frame_len: u64) {
        self.entries.push_back((now_ms, frame_len));
        self.total_bytes = self.total_bytes.saturating_add(frame_len);
    }

    /// 窗口内最旧帧的时间戳（用于计算 `retry_after_ms`）。
    pub fn oldest_ts(&self) -> Option<u64> {
        self.entries.front().map(|(ts, _)| *ts)
    }
}

/// 单个已注册节点的中继会话。
#[derive(Clone, PartialEq, Eq)]
pub struct RelaySession {
    node_id: NodeId,
    auth: RelayAuthState,
    /// `BLAKE3(token)` 的 32B 摘要；令牌原文从不落盘、从不进日志。
    token_fingerprint: [u8; 32],
    /// 盲中继房间标签（令牌中继为 `None`）；同样属派生值，`Debug` 只出前 4 字节。
    room_tag: Option<RoomTag>,
    session_id: u64,
    bound_at_ms: u64,
    last_heartbeat_ms: u64,
    tx_bytes: u64,
    tx_packets: u64,
    rx_bytes: u64,
    rx_packets: u64,
    window: QuotaWindow,
}

impl fmt::Debug for RelaySession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySession")
            .field("node_id", &self.node_id)
            .field("auth", &self.auth)
            // 令牌指纹也属敏感派生值，一并脱敏。
            .field("token_fingerprint", &Redacted)
            .field(
                "room_tag_prefix",
                &self.room_tag.as_ref().map(room_tag_prefix),
            )
            .field("session_id", &self.session_id)
            .field("bound_at_ms", &self.bound_at_ms)
            .field("last_heartbeat_ms", &self.last_heartbeat_ms)
            .field("tx_bytes", &self.tx_bytes)
            .field("tx_packets", &self.tx_packets)
            .field("rx_bytes", &self.rx_bytes)
            .field("rx_packets", &self.rx_packets)
            .field("window_packets", &self.window.packets())
            .finish()
    }
}

impl RelaySession {
    pub(crate) fn new(
        node_id: NodeId,
        session_id: u64,
        token_fingerprint: [u8; 32],
        now_ms: u64,
    ) -> Self {
        Self {
            node_id,
            auth: RelayAuthState::Pending,
            token_fingerprint,
            room_tag: None,
            session_id,
            bound_at_ms: now_ms,
            last_heartbeat_ms: now_ms,
            tx_bytes: 0,
            tx_packets: 0,
            rx_bytes: 0,
            rx_packets: 0,
            window: QuotaWindow::default(),
        }
    }

    /// 盲中继房间会话（不持有令牌指纹：该模式的准入凭据是房间标签）。
    pub(crate) fn new_blind(
        node_id: NodeId,
        session_id: u64,
        room_tag: RoomTag,
        now_ms: u64,
    ) -> Self {
        Self {
            node_id,
            auth: RelayAuthState::Pending,
            token_fingerprint: [0u8; 32],
            room_tag: Some(room_tag),
            session_id,
            bound_at_ms: now_ms,
            last_heartbeat_ms: now_ms,
            tx_bytes: 0,
            tx_packets: 0,
            rx_bytes: 0,
            rx_packets: 0,
            window: QuotaWindow::default(),
        }
    }

    /// 盲中继房间标签；令牌中继为 `None`。
    pub fn room_tag(&self) -> Option<RoomTag> {
        self.room_tag
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn auth_state(&self) -> RelayAuthState {
        self.auth
    }

    pub fn is_authenticated(&self) -> bool {
        self.auth == RelayAuthState::Authenticated
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn bound_at_ms(&self) -> u64 {
        self.bound_at_ms
    }

    pub fn last_heartbeat_ms(&self) -> u64 {
        self.last_heartbeat_ms
    }

    /// 令牌指纹长度（不暴露内容，用于断言「不持有明文令牌」）。
    pub fn fingerprint_len(&self) -> usize {
        self.token_fingerprint.len()
    }

    /// 导出会话流量统计（可直接装入 `RelayMessage::Stats`）。
    pub fn stats(&self) -> RelayStats {
        RelayStats {
            tx_bytes: self.tx_bytes,
            tx_packets: self.tx_packets,
            rx_bytes: self.rx_bytes,
            rx_packets: self.rx_packets,
        }
    }

    pub fn window_bytes(&self) -> u64 {
        self.window.bytes()
    }

    pub fn window_packets(&self) -> u64 {
        self.window.packets()
    }

    pub fn window_oldest_ts(&self) -> Option<u64> {
        self.window.oldest_ts()
    }

    pub(crate) fn authenticate(&mut self) {
        self.auth = RelayAuthState::Authenticated;
    }

    /// 刷新活性：显式心跳或已准入的业务帧都算存活。
    pub(crate) fn touch_heartbeat(&mut self, now_ms: u64) {
        self.last_heartbeat_ms = now_ms;
    }

    pub(crate) fn window_mut(&mut self) -> &mut QuotaWindow {
        &mut self.window
    }

    pub(crate) fn record_rx(&mut self, frame_len: u64) {
        self.rx_bytes = self.rx_bytes.saturating_add(frame_len);
        self.rx_packets = self.rx_packets.saturating_add(1);
    }

    pub(crate) fn record_tx(&mut self, frame_len: u64) {
        self.tx_bytes = self.tx_bytes.saturating_add(frame_len);
        self.tx_packets = self.tx_packets.saturating_add(1);
    }
}
