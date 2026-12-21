//! 中继会话管理器：**纯内存准入层**，确定性时钟，无网络 I/O、无会话密钥。
//!
//! 这是整个中继 crate 的安全边界所在，负责：
//!
//! - **令牌认证**：只比较 `BLAKE3(token)` 摘要，使用逐字节 OR 累积的常量时间比较，
//!   绝不 `==` 比较明文字符串；令牌原文不写日志、不进错误、不进 `Debug`。
//! - **会话绑定 + 准入**：`register` 校验令牌 → `bind` 确认会话 → 之后才允许 `admit`。
//!   未认证节点的帧一律拒绝，**禁止开放 UDP 转发代理**。
//! - **配额 / 限速**：精确滑动窗口，字节与包数双限；时间由 `Clock` 注入，
//!   生产用单调墙钟，测试用 `with_now_ms` / `advance_ms` 完全确定性。
//! - **流量统计**：每会话 tx/rx 字节与包数 + 全局聚合快照（含控制帧拆分计数）。
//! - **健康检查**：心跳超时拒绝准入，`expire()` 摘除过期会话，`disconnect()` 主动清理。
//!
//! `admit` 是唯一的业务帧入口：**只解析 32B 头部**（`Header::decode`）并校验准入，
//! 不读取、不认证、更不解密载荷。它返回的 `Header` 供上层零拷贝转发，
//! 载荷原封不动地交回调用方。
//!
//! 生产接线见 [`crate::admission::RelayAdmission`]：Router 的每个入站帧都会先过
//! 该过滤器，业务帧一律走 [`RelaySessionManager::forward`]。

use std::collections::HashMap;
use std::fmt;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mobihop_proto::{Header, NodeId, RelayStats, HEADER_LEN};

use crate::admission::ControlLimitConfig;
use crate::error::{RateLimitDimension, Redacted, RelayError};
use crate::session::{room_tag_prefix, RelaySession, RoomTag};

/// 令牌最小长度（字节）。过短令牌在配置校验阶段即被拒绝。
pub const MIN_TOKEN_LEN: usize = 8;

/// 房间 `MessageType` 直方图槽位数：覆盖 `0x00..=0x0A`（`MessageType` 最大值为 0x0A）。
pub const MESSAGE_TYPE_HIST_SLOTS: usize = 11;

/// 令牌摘要：`BLAKE3(token)`。返回 32 字节摘要，令牌原文不落任何结构或日志。
pub fn token_fingerprint(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

/// 常量时间逐字节比较：对全部字节做 OR 累积，**绝不短路**。
///
/// 长度不同立即返回 false（长度本身不是秘密，且本场景两端恒为 32B）；
/// 长度相同则遍历全部字节后再一次性判断累积值，避免按字节提前退出泄露前缀信息。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (*x ^ *y)) == 0
}

/// 常量时间校验令牌摘要；只比较 `BLAKE3(token)`，绝不比较明文字符串。
pub fn verify_token(token: &str, presented: &[u8]) -> bool {
    let expected = token_fingerprint(token);
    constant_time_eq(&expected, presented)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 可注入时钟。生产使用墙钟；一旦调用 `advance_ms` / `set_now_ms`
/// 即切换为手动时钟，使配额与超时的单测完全确定性。
#[derive(Clone, Copy, Debug)]
enum Clock {
    Wall { base_ms: u64, origin: Instant },
    Manual(u64),
}

impl Clock {
    fn wall() -> Self {
        Self::Wall {
            base_ms: unix_now_ms(),
            origin: Instant::now(),
        }
    }

    fn now(&self) -> u64 {
        match *self {
            Self::Wall { base_ms, origin } => {
                base_ms.saturating_add(origin.elapsed().as_millis() as u64)
            }
            Self::Manual(ms) => ms,
        }
    }
}

/// 中继运行模式。
///
/// - [`RelayMode::Token`]：M6 专用中继，按令牌准入；行为与既有实现**逐字节不变**。
/// - [`RelayMode::Blind`]：ADR-0009 零知识公共盲中继，按房间标签（`room_tag`）分组准入。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RelayMode {
    /// 令牌准入（默认，向后兼容）。
    #[default]
    Token,
    /// 房间标签准入（`--relay-only`）。
    Blind,
}

/// 中继运行配置。
///
/// `Debug` 刻意脱敏：只显示令牌长度，不显示令牌内容，也不显示其摘要。
#[derive(Clone, PartialEq, Eq)]
pub struct RelayConfig {
    mode: RelayMode,
    token: String,
    pub window_ms: u64,
    pub max_bytes_per_window: u64,
    pub max_packets_per_window: u64,
    pub heartbeat_timeout_ms: u64,
    pub max_sessions: usize,
    /// 盲中继：**整房间**滑动窗口字节上限（默认 1 MiB/s）。
    pub room_max_bytes_per_window: u64,
    /// 盲中继：**整房间**滑动窗口包数上限（默认 2000 pkt/s）。
    pub room_max_packets_per_window: u64,
    /// 盲中继：单房间会话上限。
    pub max_sessions_per_room: usize,
    /// 盲中继：房间数量上限（超过回 `RoomCapacity`，扩容方式为多实例分片）。
    pub max_rooms: usize,
    /// 盲中继：`(src, counter, payload)` 去重窗口长度（毫秒）。
    pub dedup_window_ms: u64,
    /// P5.1：豁免类控制帧（RelayMgmt/Gossip/Ping）按源地址的限速配置。
    pub control_limits: ControlLimitConfig,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("mode", &self.mode)
            .field("token", &Redacted)
            .field("token_len_bytes", &self.token.len())
            .field("window_ms", &self.window_ms)
            .field("max_bytes_per_window", &self.max_bytes_per_window)
            .field("max_packets_per_window", &self.max_packets_per_window)
            .field("heartbeat_timeout_ms", &self.heartbeat_timeout_ms)
            .field("max_sessions", &self.max_sessions)
            .field("room_max_bytes_per_window", &self.room_max_bytes_per_window)
            .field(
                "room_max_packets_per_window",
                &self.room_max_packets_per_window,
            )
            .field("max_sessions_per_room", &self.max_sessions_per_room)
            .field("max_rooms", &self.max_rooms)
            .field("dedup_window_ms", &self.dedup_window_ms)
            .finish()
    }
}

impl RelayConfig {
    /// 以令牌构造（令牌模式，默认值保持 M6 原样）。
    ///
    /// 令牌原文只保存在进程内存中的本结构里；`Debug` 与所有错误均不泄露它。
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            mode: RelayMode::Token,
            token: token.into(),
            window_ms: 1_000,
            max_bytes_per_window: 1 << 20,
            max_packets_per_window: 10_000,
            heartbeat_timeout_ms: 30_000,
            max_sessions: 1_024,
            room_max_bytes_per_window: 1 << 20,
            room_max_packets_per_window: 2_000,
            max_sessions_per_room: 256,
            max_rooms: 256,
            dedup_window_ms: 2_000,
            control_limits: ControlLimitConfig::default(),
        }
    }

    /// 盲中继（`--relay-only`）配置：不持有任何令牌，按房间标签准入。
    ///
    /// 默认限速按 ADR-0009：每房间 / 每节点 1 MiB/s、2000 pkt/s。
    pub fn blind() -> Self {
        Self {
            mode: RelayMode::Blind,
            token: String::new(),
            window_ms: 1_000,
            max_bytes_per_window: 1 << 20,
            max_packets_per_window: 2_000,
            heartbeat_timeout_ms: 30_000,
            max_sessions: 4_096,
            room_max_bytes_per_window: 1 << 20,
            room_max_packets_per_window: 2_000,
            max_sessions_per_room: 256,
            max_rooms: 256,
            dedup_window_ms: 2_000,
            control_limits: ControlLimitConfig::default(),
        }
    }

    /// 运行模式。
    pub fn mode(&self) -> RelayMode {
        self.mode
    }

    /// 是否盲中继模式。
    pub fn is_blind(&self) -> bool {
        self.mode == RelayMode::Blind
    }

    pub fn with_window_ms(mut self, ms: u64) -> Self {
        self.window_ms = ms;
        self
    }

    pub fn with_max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes_per_window = bytes;
        self
    }

    pub fn with_max_packets(mut self, packets: u64) -> Self {
        self.max_packets_per_window = packets;
        self
    }

    pub fn with_heartbeat_timeout_ms(mut self, ms: u64) -> Self {
        self.heartbeat_timeout_ms = ms;
        self
    }

    pub fn with_max_sessions(mut self, n: usize) -> Self {
        self.max_sessions = n;
        self
    }

    /// 盲中继：设置整房间窗口字节上限。
    pub fn with_room_max_bytes(mut self, bytes: u64) -> Self {
        self.room_max_bytes_per_window = bytes;
        self
    }

    /// 盲中继：设置整房间窗口包数上限。
    pub fn with_room_max_packets(mut self, packets: u64) -> Self {
        self.room_max_packets_per_window = packets;
        self
    }

    /// P5.1：设置豁免类控制帧的限速窗口/包数/字节上限（0 或未设 = 保持默认）。
    pub fn with_control_window_ms(mut self, ms: u64) -> Self {
        self.control_limits.window_ms = ms;
        self
    }

    /// P5.1：设置每源地址每窗口允许的控制帧包数。
    pub fn with_control_max_packets(mut self, packets: u64) -> Self {
        self.control_limits.max_packets = packets;
        self
    }

    /// P5.1：设置每源地址每窗口允许的控制帧字节数。
    pub fn with_control_max_bytes(mut self, bytes: u64) -> Self {
        self.control_limits.max_bytes = bytes;
        self
    }

    /// 盲中继：设置单房间会话上限。
    pub fn with_max_sessions_per_room(mut self, n: usize) -> Self {
        self.max_sessions_per_room = n;
        self
    }

    /// 盲中继：设置房间数量上限。
    pub fn with_max_rooms(mut self, n: usize) -> Self {
        self.max_rooms = n;
        self
    }

    /// 盲中继：设置去重窗口长度（毫秒）。
    pub fn with_dedup_window_ms(mut self, ms: u64) -> Self {
        self.dedup_window_ms = ms;
        self
    }

    /// 令牌长度（不返回令牌内容）。
    pub fn token_len(&self) -> usize {
        self.token.len()
    }

    /// 校验配置；任何一项非法都返回 `InvalidConfig`。
    ///
    /// 令牌模式（默认）校验项与 M6 完全一致；盲模式不要求令牌，改为校验房间限速参数。
    pub fn validate(&self) -> Result<(), RelayError> {
        if self.mode == RelayMode::Token && self.token.len() < MIN_TOKEN_LEN {
            return Err(RelayError::InvalidConfig(format!(
                "token shorter than {MIN_TOKEN_LEN} bytes"
            )));
        }
        if self.window_ms == 0 {
            return Err(RelayError::InvalidConfig("window_ms must be > 0".into()));
        }
        if self.max_bytes_per_window < HEADER_LEN as u64 {
            return Err(RelayError::InvalidConfig(
                "max_bytes_per_window must cover one 32-byte header".into(),
            ));
        }
        if self.max_packets_per_window == 0 {
            return Err(RelayError::InvalidConfig(
                "max_packets_per_window must be > 0".into(),
            ));
        }
        if self.heartbeat_timeout_ms == 0 {
            return Err(RelayError::InvalidConfig(
                "heartbeat_timeout_ms must be > 0".into(),
            ));
        }
        if self.max_sessions == 0 {
            return Err(RelayError::InvalidConfig("max_sessions must be > 0".into()));
        }
        if self.room_max_bytes_per_window < HEADER_LEN as u64 {
            return Err(RelayError::InvalidConfig(
                "room_max_bytes_per_window must cover one 32-byte header".into(),
            ));
        }
        if self.room_max_packets_per_window == 0 {
            return Err(RelayError::InvalidConfig(
                "room_max_packets_per_window must be > 0".into(),
            ));
        }
        if self.max_sessions_per_room == 0 || self.max_rooms == 0 {
            return Err(RelayError::InvalidConfig(
                "max_sessions_per_room / max_rooms must be > 0".into(),
            ));
        }
        if self.dedup_window_ms == 0 {
            return Err(RelayError::InvalidConfig(
                "dedup_window_ms must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// 全局聚合统计快照（跨会话累计，含已摘除会话）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelaySnapshot {
    pub active_sessions: usize,
    pub total_sessions: u64,
    pub expired_sessions: u64,
    pub disconnected_sessions: u64,
    pub rejected_auth: u64,
    pub rejected_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    /// 已放行的控制帧（RelayMgmt / Gossip / Ping）包数拆分。
    pub control_rx_packets: u64,
    /// 已放行的控制帧字节数拆分。
    pub control_rx_bytes: u64,
    /// P5.1：因按源地址限速被丢弃的豁免类控制帧数（令牌 / 盲中继共用全局快照）。
    pub control_dropped: u64,
    /// P2.10 **分类拒绝计数**：把「收到却不转发」拆开（解析/未认证/心跳/配额/去重/路由）。
    ///
    /// 只有总数时排障无从下手（真机实测：`rx 3598 / tx 26 / rejected 2` 看不出原因）。
    pub reject_parse: u64,
    pub reject_not_authed: u64,
    pub reject_heartbeat: u64,
    pub reject_rate: u64,
    pub reject_dedup: u64,
    pub reject_route: u64,
}

/// 单个盲中继房间的聚合快照（**按房间聚合**，不含其它房间信息）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomSnapshot {
    /// 房间标签（完整 8 字节；只在观测 API 返回，不写日志）。
    pub tag: RoomTag,
    /// 日志用前 4 字节十六进制前缀。
    pub tag_prefix: String,
    /// 当前活跃成员数。
    pub active_members: usize,
    /// 累计注册数（含重新注册 / 换房间迁入）。
    pub total_registrations: u64,
    /// 该房间累计转发（tx）字节 / 包数。
    pub tx_bytes: u64,
    pub tx_packets: u64,
    /// 该房间累计准入（rx）字节 / 包数。
    pub rx_bytes: u64,
    pub rx_packets: u64,
    /// 其中被判为「本地控制帧（Ping/Gossip）」的包数（K12/U-30）。
    pub local_packets: u64,
    /// 其中被判为「房间广播」的包数（K12/U-30）。
    pub broadcast_packets: u64,
    /// 准入帧的 `MessageType` 直方图（下标 = `msg_type as u8`，K12/U-30；
    /// 11 槽覆盖 0x00..=0x0A，含 ADR-0022 新增的 `DeviceCredential`(9) / `Revocation`(10)）。
    pub type_hist: [u64; MESSAGE_TYPE_HIST_SLOTS],
    /// 该房间被限速 / 去重 / 跨房间拒绝的帧数。
    pub rejected_packets: u64,
    /// P5.1：该房间因控制帧限速被丢弃的帧数（单列，不并入 `rejected_packets`
    /// 以免改变既有配额拒绝统计的语义）。
    pub control_dropped: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct RoomCounters {
    total_registrations: u64,
    tx_bytes: u64,
    tx_packets: u64,
    rx_bytes: u64,
    rx_packets: u64,
    rejected_packets: u64,
    control_dropped: u64,
    /// K12/U-30：按处置分类的准入计数。`rx_packets` 混着本地控制帧（Ping/Gossip）与广播，
    /// 只有 `tx_packets` 才是真正转发给对端的单播 —— 拆开才能判「收得到不转发」卡在哪。
    local_packets: u64,
    broadcast_packets: u64,
    /// K12/U-30：按 `MessageType` 的准入直方图（`msg_type as u8` → 包数），
    /// 用来直接看「这些帧到底是什么类型」，不再靠猜。
    type_hist: [u64; MESSAGE_TYPE_HIST_SLOTS],
}

struct RoomState {
    members: HashMap<NodeId, u64>,
    window: crate::session::QuotaWindow,
    counters: RoomCounters,
}

impl RoomState {
    fn new() -> Self {
        Self {
            members: HashMap::new(),
            window: crate::session::QuotaWindow::default(),
            counters: RoomCounters::default(),
        }
    }
}

/// 盲中继一帧的处置结果（由 [`RelaySessionManager::admit_blind`] 返回）。
///
/// `Local` = 交给本房间 Router 的本地处理（RelayMgmt / Ping / Gossip）；
/// `Forward` = 交给本房间 Router 的单播转发（同房间成员）；
/// `Broadcast` = 房间广播：由房间扇出任务发给**除发送方外**全部成员。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlindDisposition {
    /// 本地处理（控制帧 / Gossip）：Router 收到后自行处理。
    Local,
    /// 单播转发给同房间成员（交给 Router 的零拷贝转发路径）。
    Forward,
    /// 房间广播（`Dst = 0xFF…`）：扇出给房间内其它成员。
    Broadcast,
}

#[derive(Clone, Copy, Debug, Default)]
struct GlobalCounters {
    total_sessions: u64,
    expired_sessions: u64,
    disconnected_sessions: u64,
    rejected_auth: u64,
    rejected_packets: u64,
    tx_bytes: u64,
    tx_packets: u64,
    rx_bytes: u64,
    rx_packets: u64,
    control_rx_bytes: u64,
    control_rx_packets: u64,
    control_dropped: u64,
    /// P2.10 分类拒绝计数：解析失败（帧太短/头非法）。
    reject_parse: u64,
    /// 未认证 / 会话不存在。
    reject_not_authed: u64,
    /// 心跳超时。
    reject_heartbeat: u64,
    /// 配额（字节/包数滑动窗口）。
    reject_rate: u64,
    /// 重复帧。
    reject_dedup: u64,
    /// TTL 耗尽 / 发往自身 / 跨房间等路由层拒绝。
    reject_route: u64,
}

/// 只解析 32B 头部做准入，绝不触碰载荷内容。
///
/// `pub(crate)`：供 [`crate::admission::RelayAdmission`] 复用同一套头部校验纪律。
pub(crate) fn parse_header_only(frame: &[u8]) -> Result<Header, RelayError> {
    if frame.len() < HEADER_LEN {
        return Err(RelayError::FrameTooShort { got: frame.len() });
    }
    let header = Header::decode(&frame[..HEADER_LEN])
        .map_err(|e| RelayError::MalformedFrame(e.to_string()))?;
    let expected = HEADER_LEN.saturating_add(header.payload_len as usize);
    let actual = frame.len();
    if actual != expected {
        return Err(RelayError::MalformedFrame(format!(
            "frame length {actual}, header declares {expected}"
        )));
    }
    Ok(header)
}

/// 中继会话管理器。
pub struct RelaySessionManager {
    config: RelayConfig,
    sessions: HashMap<NodeId, RelaySession>,
    /// 盲中继房间分片：`room_tag → 成员 / 房间窗口 / 房间统计`。
    rooms: HashMap<RoomTag, RoomState>,
    /// `(src, counter, payload 摘要)` 去重窗口：值 = 最近一次见到的时间戳。
    dedup: HashMap<(NodeId, u64, [u8; 8]), u64>,
    globals: GlobalCounters,
    clock: Clock,
    next_session_id: u64,
}

/// 盲中继 payload 摘要（只用于去重，不参与任何安全判定）。
///
/// 取 BLAKE3 载荷的前 8 字节：去重窗口 2s 内碰撞概率可忽略，且不保存载荷内容
/// （中继仍只读头部，不解析 / 不解密载荷）。
fn payload_digest(frame: &[u8]) -> [u8; 8] {
    let digest = blake3::hash(&frame[HEADER_LEN..]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[..8]);
    out
}

impl RelaySessionManager {
    /// 生产构造：墙钟、校验配置。
    pub fn new(config: RelayConfig) -> Result<Self, RelayError> {
        config.validate()?;
        Ok(Self {
            config,
            sessions: HashMap::new(),
            rooms: HashMap::new(),
            dedup: HashMap::new(),
            globals: GlobalCounters::default(),
            clock: Clock::wall(),
            next_session_id: 1,
        })
    }

    /// 确定性构造：时钟固定在 `now_ms`（单测 / 离线装配）。
    pub fn with_now_ms(config: RelayConfig, now_ms: u64) -> Result<Self, RelayError> {
        config.validate()?;
        Ok(Self {
            config,
            sessions: HashMap::new(),
            rooms: HashMap::new(),
            dedup: HashMap::new(),
            globals: GlobalCounters::default(),
            clock: Clock::Manual(now_ms),
            next_session_id: 1,
        })
    }

    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// 当前逻辑时间（毫秒）。
    pub fn now_ms(&self) -> u64 {
        self.clock.now()
    }

    /// 推进逻辑时间；此后时钟切换为手动模式（生产代码不应调用）。
    pub fn advance_ms(&mut self, delta_ms: u64) {
        let now = self.now_ms().saturating_add(delta_ms);
        self.clock = Clock::Manual(now);
    }

    /// 直接设定逻辑时间；此后时钟切换为手动模式（生产代码不应调用）。
    pub fn set_now_ms(&mut self, now_ms: u64) {
        self.clock = Clock::Manual(now_ms);
    }

    /// 令牌认证 + 建立待绑定会话，返回 `session_id`。
    ///
    /// 失败时不创建任何会话、不回显令牌、错误信息不含令牌内容。
    pub fn register(&mut self, node_id: NodeId, token_hash: &[u8]) -> Result<u64, RelayError> {
        if self.config.mode != RelayMode::Token {
            return Err(RelayError::RoomRequired);
        }
        if !verify_token(&self.config.token, token_hash) {
            self.globals.rejected_auth = self.globals.rejected_auth.saturating_add(1);
            return Err(RelayError::InvalidToken);
        }
        // 已在线节点重连（同一 NodeId 重新注册并替换旧会话）不占新名额；
        // 只有真正新增会话才受 max_sessions 约束。
        if !self.sessions.contains_key(&node_id) && self.sessions.len() >= self.config.max_sessions
        {
            return Err(RelayError::TooManySessions);
        }
        let now = self.now_ms();
        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1);
        let fingerprint = token_fingerprint(&self.config.token);
        self.sessions.insert(
            node_id,
            RelaySession::new(node_id, session_id, fingerprint, now),
        );
        self.globals.total_sessions = self.globals.total_sessions.saturating_add(1);
        Ok(session_id)
    }

    /// 盲中继注册：按房间标签准入，**不校验令牌**。
    ///
    /// - `room_tag` 全零 → [`RelayError::RoomRequired`]（不创建任何会话）；
    /// - 已存在的会话若在不同房间：换房语义（旧房间成员关系摘除后迁入新房间）；
    /// - 所有容量检查（会话总数 / 房间数 / 房间成员数）**都在任何改动之前**完成：
    ///   被拒绝的换房/重注册不会留下「会话还在旧房、成员表已被摘除」的半迁移状态；
    /// - 已在线节点在**目标房间**内重新注册（刷新 / 重连）不占新名额；
    /// - 会话数 / 房间成员数上限由配置约束。
    pub fn register_blind(
        &mut self,
        node_id: NodeId,
        room_tag: RoomTag,
    ) -> Result<u64, RelayError> {
        if self.config.mode != RelayMode::Blind {
            return Err(RelayError::RoomRequired);
        }
        if room_tag == [0u8; 8] {
            self.globals.rejected_auth = self.globals.rejected_auth.saturating_add(1);
            return Err(RelayError::RoomRequired);
        }
        let existing_room = self.sessions.get(&node_id).and_then(RelaySession::room_tag);
        let is_existing = self.sessions.contains_key(&node_id);
        if !is_existing && self.sessions.len() >= self.config.max_sessions {
            return Err(RelayError::TooManySessions);
        }
        // 目标房间的成员上限：已在目标房间的会话刷新不占新名额。
        let member_count = self
            .rooms
            .get(&room_tag)
            .map(|r| r.members.len())
            .unwrap_or(0);
        let already_in_target = existing_room == Some(room_tag);
        let effective_members = member_count.saturating_sub(usize::from(already_in_target));
        if effective_members >= self.config.max_sessions_per_room {
            return Err(RelayError::TooManySessions);
        }
        if !self.rooms.contains_key(&room_tag) && self.rooms.len() >= self.config.max_rooms {
            return Err(RelayError::RoomCapacity);
        }
        // 全部容量检查通过后才摘旧房间：失败路径绝不产生半迁移状态。
        if let Some(old) = existing_room.filter(|old| *old != room_tag) {
            self.leave_room(node_id, old);
        }

        let now = self.now_ms();
        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1);
        self.sessions.insert(
            node_id,
            RelaySession::new_blind(node_id, session_id, room_tag, now),
        );
        let room = self.rooms.entry(room_tag).or_insert_with(RoomState::new);
        room.members.insert(node_id, session_id);
        room.counters.total_registrations = room.counters.total_registrations.saturating_add(1);
        self.globals.total_sessions = self.globals.total_sessions.saturating_add(1);
        Ok(session_id)
    }

    /// 便捷入口：盲中继一步完成「注册 + 绑定」。
    pub fn authenticate_and_bind_blind(
        &mut self,
        node_id: NodeId,
        room_tag: RoomTag,
    ) -> Result<u64, RelayError> {
        let session_id = self.register_blind(node_id, room_tag)?;
        self.bind(node_id, session_id)?;
        Ok(session_id)
    }

    /// 把节点从某个房间摘除（会话保留时仅移除成员关系；换房由 `register_blind` 处理）。
    fn leave_room(&mut self, node_id: NodeId, room_tag: RoomTag) {
        if let Some(room) = self.rooms.get_mut(&room_tag) {
            room.members.remove(&node_id);
            if room.members.is_empty() {
                // 空房保留在 manager 中（窗口/统计继续聚合），由中继运行时按需回收 Router。
                room.window = crate::session::QuotaWindow::default();
            }
        }
    }

    /// 节点所在房间（令牌模式恒为 `None`）。
    pub fn room_of(&self, node_id: NodeId) -> Option<RoomTag> {
        self.sessions.get(&node_id).and_then(RelaySession::room_tag)
    }

    /// 房间成员列表（不含发送方时由调用方过滤；顺序不做保证）。
    pub fn room_members(&self, room_tag: RoomTag) -> Vec<NodeId> {
        self.rooms
            .get(&room_tag)
            .map(|r| r.members.keys().copied().collect())
            .unwrap_or_default()
    }

    /// 节点是否属于该房间。
    pub fn is_room_member(&self, room_tag: RoomTag, node_id: NodeId) -> bool {
        self.rooms
            .get(&room_tag)
            .is_some_and(|r| r.members.contains_key(&node_id))
    }

    /// 当前房间数。
    pub fn room_count(&self) -> usize {
        self.rooms.len()
    }

    /// 房间是否已无成员（供运行时回收 Router）。
    pub fn room_is_empty(&self, room_tag: RoomTag) -> bool {
        self.rooms
            .get(&room_tag)
            .map(|r| r.members.is_empty())
            .unwrap_or(true)
    }

    /// 回收一个**已无成员**的房间分片（释放房间容量与内存）。
    ///
    /// 公共盲中继长期运行会不断出现新 `room_tag`；若空房分片永不删除，
    /// `max_rooms` 会被历史房间永久占用。返回是否真的删除。
    pub fn forget_room(&mut self, room_tag: RoomTag) -> bool {
        if self.room_is_empty(room_tag) {
            self.rooms.remove(&room_tag).is_some()
        } else {
            false
        }
    }

    /// 会话绑定：把 `Pending` 会话置为 `Authenticated`（对应 `SessionBind`）。
    pub fn bind(&mut self, node_id: NodeId, session_id: u64) -> Result<(), RelayError> {
        match self.sessions.get_mut(&node_id) {
            Some(s) if s.session_id() != session_id => Err(RelayError::SessionIdMismatch),
            Some(s) => {
                s.authenticate();
                Ok(())
            }
            None => Err(RelayError::SessionUnknown),
        }
    }

    /// 便捷入口：一次完成认证与绑定，返回 `session_id`。
    pub fn authenticate_and_bind(
        &mut self,
        node_id: NodeId,
        token_hash: &[u8],
    ) -> Result<u64, RelayError> {
        let session_id = self.register(node_id, token_hash)?;
        self.bind(node_id, session_id)?;
        Ok(session_id)
    }

    /// 显式心跳保活（对应 `RelayMessage::Heartbeat`）。
    pub fn heartbeat(&mut self, node_id: NodeId) -> Result<(), RelayError> {
        let now = self.now_ms();
        match self.sessions.get_mut(&node_id) {
            Some(s) if s.is_authenticated() => {
                s.touch_heartbeat(now);
                Ok(())
            }
            Some(_) | None => Err(RelayError::NotAuthenticated),
        }
    }

    /// 主动断开：移除会话，返回该会话此前是否存在。
    pub fn disconnect(&mut self, node_id: NodeId) -> bool {
        let removed = self.sessions.remove(&node_id);
        let previous = removed.is_some();
        if let Some(session) = removed {
            if let Some(tag) = session.room_tag() {
                self.leave_room(node_id, tag);
            }
        }
        if previous {
            self.globals.disconnected_sessions =
                self.globals.disconnected_sessions.saturating_add(1);
        }
        previous
    }

    /// 盲中继：控制帧（Ping / Gossip）已由 `admit_blind` 计入 rx / 房间配额，
    /// 这里只补控制帧拆分计数（不重复计 rx）。
    pub fn observe_blind_control(&mut self, frame_len: usize) {
        let len = frame_len as u64;
        self.globals.control_rx_bytes = self.globals.control_rx_bytes.saturating_add(len);
        self.globals.control_rx_packets = self.globals.control_rx_packets.saturating_add(1);
    }

    /// 记录已放行的**控制帧**（`RelayMgmt` / `Gossip` / `Ping`）。
    ///
    /// 只记全局计数：不要求会话、不消耗配额、不刷新心跳、不接触载荷。
    /// 控制帧必须放行（否则注册死锁 / mesh 无法收敛），但不能借此给业务帧开口子。
    pub fn observe_control(&mut self, _node_id: NodeId, frame_len: usize) {
        let len = frame_len as u64;
        self.globals.control_rx_bytes = self.globals.control_rx_bytes.saturating_add(len);
        self.globals.control_rx_packets = self.globals.control_rx_packets.saturating_add(1);
        self.globals.rx_bytes = self.globals.rx_bytes.saturating_add(len);
        self.globals.rx_packets = self.globals.rx_packets.saturating_add(1);
    }

    /// P5.1：记录一次「豁免类控制帧因按源地址限速被丢弃」。
    ///
    /// `room_tag = Some(..)` 时同时计入该房间的 `control_dropped`；
    /// **不并入 `rejected_packets`**（既有配额/去重拒绝统计语义保持不变）。
    pub fn observe_control_dropped(&mut self, room_tag: Option<RoomTag>) {
        self.globals.control_dropped = self.globals.control_dropped.saturating_add(1);
        if let Some(tag) = room_tag {
            if let Some(room) = self.rooms.get_mut(&tag) {
                room.counters.control_dropped = room.counters.control_dropped.saturating_add(1);
            }
        }
    }

    fn reject_packet(&mut self, err: RelayError) -> RelayError {
        self.globals.rejected_packets = self.globals.rejected_packets.saturating_add(1);
        // P2.10：**分类**计数 —— 「收到却不转发」必须能一眼拆开，否则只有一个总数
        // （真机排障时 rx 3598 / tx 26 而无从判断，踩过这个坑）。
        match &err {
            RelayError::FrameTooShort { .. } | RelayError::MalformedFrame(_) => {
                self.globals.reject_parse = self.globals.reject_parse.saturating_add(1);
            }
            RelayError::NotAuthenticated
            | RelayError::SessionUnknown
            | RelayError::SessionIdMismatch
            | RelayError::InvalidToken => {
                self.globals.reject_not_authed = self.globals.reject_not_authed.saturating_add(1);
            }
            RelayError::HeartbeatTimeout => {
                self.globals.reject_heartbeat = self.globals.reject_heartbeat.saturating_add(1);
            }
            RelayError::RateLimited { .. }
            | RelayError::TooManySessions
            | RelayError::RoomCapacity => {
                self.globals.reject_rate = self.globals.reject_rate.saturating_add(1);
            }
            RelayError::DuplicateFrame => {
                self.globals.reject_dedup = self.globals.reject_dedup.saturating_add(1);
            }
            RelayError::TtlExpired | RelayError::NotMember | RelayError::RoomRequired => {
                self.globals.reject_route = self.globals.reject_route.saturating_add(1);
            }
            _ => {}
        }
        err
    }
    /// 令牌模式业务帧准入。
    ///
    /// 只做四件事：解析 32B 头部、确认会话已认证且心跳未超时、检查滑动窗口双限、
    /// 记录 rx 统计。返回的 `Header` 供上层零拷贝转发；载荷从不被读取或解密。
    pub fn admit(&mut self, node_id: NodeId, frame: &[u8]) -> Result<Header, RelayError> {
        let header = parse_header_only(frame).map_err(|e| self.reject_packet(e))?;

        let now = self.now_ms();
        let window_ms = self.config.window_ms;
        let max_bytes = self.config.max_bytes_per_window;
        let max_packets = self.config.max_packets_per_window;
        let timeout = self.config.heartbeat_timeout_ms;
        let frame_len = frame.len() as u64;

        let state = self
            .sessions
            .get(&node_id)
            .map(|s| (s.is_authenticated(), s.last_heartbeat_ms()));
        let Some((authenticated, last_hb)) = state else {
            return Err(self.reject_packet(RelayError::NotAuthenticated));
        };
        if !authenticated {
            return Err(self.reject_packet(RelayError::NotAuthenticated));
        }
        if now.saturating_sub(last_hb) > timeout {
            return Err(self.reject_packet(RelayError::HeartbeatTimeout));
        }

        let (used_bytes, used_packets, oldest_ts) = {
            let s = self
                .sessions
                .get_mut(&node_id)
                .expect("session existence checked above");
            s.window_mut().prune(now, window_ms);
            (s.window_bytes(), s.window_packets(), s.window_oldest_ts())
        };
        let retry_after_ms = oldest_ts.map_or(window_ms, |ts| {
            ts.saturating_add(window_ms).saturating_sub(now)
        });
        if used_bytes.saturating_add(frame_len) > max_bytes {
            return Err(self.reject_packet(RelayError::RateLimited {
                dimension: RateLimitDimension::Bytes,
                retry_after_ms,
            }));
        }
        if used_packets.saturating_add(1) > max_packets {
            return Err(self.reject_packet(RelayError::RateLimited {
                dimension: RateLimitDimension::Packets,
                retry_after_ms,
            }));
        }

        {
            let s = self
                .sessions
                .get_mut(&node_id)
                .expect("session existence checked above");
            // 已准入的业务帧也视为存活证据（与显式心跳等价）。
            s.touch_heartbeat(now);
            s.window_mut().push(now, frame_len);
            s.record_rx(frame_len);
        }
        self.globals.rx_bytes = self.globals.rx_bytes.saturating_add(frame_len);
        self.globals.rx_packets = self.globals.rx_packets.saturating_add(1);
        Ok(header)
    }

    /// 转发成功后记 tx 统计（配额只在 `admit` 的入口侧收取，避免双向重复计费）。
    pub fn record_forward(&mut self, node_id: NodeId, frame: &[u8]) -> Result<(), RelayError> {
        let frame_len = frame.len() as u64;
        match self.sessions.get_mut(&node_id) {
            Some(s) if s.is_authenticated() => s.record_tx(frame_len),
            Some(_) => return Err(RelayError::NotAuthenticated),
            None => return Err(RelayError::SessionUnknown),
        }
        self.globals.tx_bytes = self.globals.tx_bytes.saturating_add(frame_len);
        self.globals.tx_packets = self.globals.tx_packets.saturating_add(1);
        Ok(())
    }

    /// 一次完整的中继过境：`admit` + tx 记账，返回可供零拷贝转发的头部。
    pub fn forward(&mut self, node_id: NodeId, frame: &[u8]) -> Result<Header, RelayError> {
        let header = self.admit(node_id, frame)?;
        self.record_forward(node_id, frame)?;
        Ok(header)
    }

    /// **盲中继唯一准入入口**：房间校验 + 双维限速（节点 / 房间）+ 去重 + 处置判定。
    ///
    /// 只解析 32B 头部并读取载荷做**去重摘要**（BLAKE3 前 8 字节，绝不保存明文），
    /// 不解密、不认证载荷。返回：
    /// - [`BlindDisposition::Local`]：控制帧（Ping / Gossip），交给房间 Router 本地处理；
    /// - [`BlindDisposition::Forward`]：同房间单播，交给房间 Router 的零拷贝转发（已记 rx+tx）；
    /// - [`BlindDisposition::Broadcast`]：`Dst=0xFF…`，由房间扇出任务发给其它成员。
    ///
    /// 跨房间单播、发给中继自身、TTL 耗尽、重复帧、超限一律返回错误（绝不转发）。
    pub fn admit_blind(
        &mut self,
        node_id: NodeId,
        frame: &[u8],
        self_id: NodeId,
    ) -> Result<(Header, BlindDisposition), RelayError> {
        let header = parse_header_only(frame).map_err(|e| self.reject_packet(e))?;
        // 盲中继每条入站链路只对应一个房间成员：帧头 `src` 必须等于会话节点本身
        // （防同房间冒名）。admission 层已校验一次，这里在权威入口再做纵深防御。
        if header.src != node_id {
            return Err(self.reject_packet(RelayError::NotAuthenticated));
        }
        let now = self.now_ms();
        let window_ms = self.config.window_ms;
        let timeout = self.config.heartbeat_timeout_ms;
        let frame_len = frame.len() as u64;

        let Some(session) = self.sessions.get(&node_id) else {
            return Err(self.reject_packet(RelayError::NotAuthenticated));
        };
        if !session.is_authenticated() {
            return Err(self.reject_packet(RelayError::NotAuthenticated));
        }
        if now.saturating_sub(session.last_heartbeat_ms()) > timeout {
            return Err(self.reject_packet(RelayError::HeartbeatTimeout));
        }
        let Some(room_tag) = session.room_tag() else {
            return Err(self.reject_packet(RelayError::RoomRequired));
        };
        if !self.rooms.contains_key(&room_tag) {
            return Err(self.reject_packet(RelayError::RoomRequired));
        }

        // 处置判定（只读头部，不碰载荷语义）。
        let disposition = match header.msg_type {
            // RelayMgmt 在盲模式由中继运行时在 Router 之外处理（见 `room` 模块），
            // 绝不进入转发路径。
            mobihop_proto::MessageType::RelayMgmt => {
                return Err(self.reject_packet(RelayError::NotAuthenticated));
            }
            mobihop_proto::MessageType::Ping | mobihop_proto::MessageType::Gossip => {
                BlindDisposition::Local
            }
            _ => {
                if header.dst.is_broadcast() {
                    BlindDisposition::Broadcast
                } else if header.dst == self_id {
                    // 中继没有 TUN / 会话，发往自身的业务帧一律不转发。
                    return Err(self.reject_packet(RelayError::NotMember));
                } else if self.is_room_member(room_tag, header.dst) {
                    BlindDisposition::Forward
                } else {
                    return Err(self.reject_packet(RelayError::NotMember));
                }
            }
        };

        // TTL：只有会被转发的帧才需要跳数预算（Router 的单播转发会自行递减；
        // 广播扇出由我们在 admission 侧递减）。
        if matches!(
            disposition,
            BlindDisposition::Forward | BlindDisposition::Broadcast
        ) && header.ttl <= 1
        {
            return Err(self.reject_packet(RelayError::TtlExpired));
        }

        // 去重：`(src, counter, payload 摘要)` 在窗口内只转发一次。
        // 纯 `(src, counter)` 不足以覆盖 hole-punch（其 counter 恒为 0、以 nonce 区分），
        // 故把载荷摘要并入 key，只抑制**真正相同的重复帧**。
        // 注意：这里只**查重**，不立即写入；必须等配额全部通过后再登记，
        // 否则被限速拒绝的帧会在窗口内占住 key，限速恢复后同一帧被误判为 DuplicateFrame。
        let dedup_key = if matches!(
            disposition,
            BlindDisposition::Forward | BlindDisposition::Broadcast
        ) {
            let key = (node_id, header.counter, payload_digest(frame));
            if self.dedup_hit(&key, now) {
                return Err(self.reject_packet(RelayError::DuplicateFrame));
            }
            Some(key)
        } else {
            None
        };

        // 每节点滑动窗口（字节 / 包数双限）。
        let (used_bytes, used_packets, oldest_ts) = {
            let s = self
                .sessions
                .get_mut(&node_id)
                .expect("session existence checked above");
            s.window_mut().prune(now, window_ms);
            (s.window_bytes(), s.window_packets(), s.window_oldest_ts())
        };
        let retry_after_ms = oldest_ts.map_or(window_ms, |ts| {
            ts.saturating_add(window_ms).saturating_sub(now)
        });
        if used_bytes.saturating_add(frame_len) > self.config.max_bytes_per_window {
            self.mark_room_rejected(room_tag);
            return Err(self.reject_packet(RelayError::RateLimited {
                dimension: RateLimitDimension::Bytes,
                retry_after_ms,
            }));
        }
        if used_packets.saturating_add(1) > self.config.max_packets_per_window {
            self.mark_room_rejected(room_tag);
            return Err(self.reject_packet(RelayError::RateLimited {
                dimension: RateLimitDimension::Packets,
                retry_after_ms,
            }));
        }

        // 每房间滑动窗口（ADR-0009：默认 1 MiB/s、2000 pkt/s，可配）。
        let (room_over, room_retry_ms) = {
            let room = self.rooms.get_mut(&room_tag).expect("room checked above");
            room.window.prune(now, window_ms);
            let used_bytes = room.window.bytes();
            let used_packets = room.window.packets();
            let retry = room.window.oldest_ts().map_or(window_ms, |ts| {
                ts.saturating_add(window_ms).saturating_sub(now)
            });
            let over =
                if used_bytes.saturating_add(frame_len) > self.config.room_max_bytes_per_window {
                    Some(RateLimitDimension::Bytes)
                } else if used_packets.saturating_add(1) > self.config.room_max_packets_per_window {
                    Some(RateLimitDimension::Packets)
                } else {
                    room.window.push(now, frame_len);
                    room.counters.rx_bytes = room.counters.rx_bytes.saturating_add(frame_len);
                    room.counters.rx_packets = room.counters.rx_packets.saturating_add(1);
                    None
                };
            (over, retry)
        };
        if let Some(dimension) = room_over {
            self.mark_room_rejected(room_tag);
            return Err(self.reject_packet(RelayError::RateLimited {
                dimension,
                retry_after_ms: room_retry_ms,
            }));
        }
        let _ = room_retry_ms;

        // 所有配额都通过后才登记去重 key（被限速/拒绝的帧不占去重窗口）。
        if let Some(key) = dedup_key {
            self.dedup.insert(key, now);
            if self.dedup.len() >= 4096 {
                let window = self.config.dedup_window_ms;
                self.dedup
                    .retain(|_, ts| now.saturating_sub(*ts) < window.max(1));
            }
        }

        {
            let s = self
                .sessions
                .get_mut(&node_id)
                .expect("session existence checked above");
            s.touch_heartbeat(now);
            s.window_mut().push(now, frame_len);
            s.record_rx(frame_len);
            if disposition == BlindDisposition::Forward {
                // 与令牌模式 `forward` 的记账语义一致：准入即记一次转发。
                s.record_tx(frame_len);
            }
        }
        self.globals.rx_bytes = self.globals.rx_bytes.saturating_add(frame_len);
        self.globals.rx_packets = self.globals.rx_packets.saturating_add(1);
        if let Some(room) = self.rooms.get_mut(&room_tag) {
            match disposition {
                BlindDisposition::Forward => {
                    room.counters.tx_bytes = room.counters.tx_bytes.saturating_add(frame_len);
                    room.counters.tx_packets = room.counters.tx_packets.saturating_add(1);
                }
                BlindDisposition::Local => {
                    room.counters.local_packets = room.counters.local_packets.saturating_add(1);
                }
                BlindDisposition::Broadcast => {
                    room.counters.broadcast_packets =
                        room.counters.broadcast_packets.saturating_add(1);
                }
            }
            let idx = header.msg_type as usize;
            if let Some(slot) = room.counters.type_hist.get_mut(idx) {
                *slot = slot.saturating_add(1);
            }
        }
        if disposition == BlindDisposition::Forward {
            self.globals.tx_bytes = self.globals.tx_bytes.saturating_add(frame_len);
            self.globals.tx_packets = self.globals.tx_packets.saturating_add(1);
        }
        Ok((header, disposition))
    }

    fn dedup_hit(&self, key: &(NodeId, u64, [u8; 8]), now: u64) -> bool {
        self.dedup
            .get(key)
            .is_some_and(|ts| now.saturating_sub(*ts) < self.config.dedup_window_ms)
    }

    fn mark_room_rejected(&mut self, room_tag: RoomTag) {
        self.mark_room_rejected_in(room_tag);
    }

    fn mark_room_rejected_in(&mut self, room_tag: RoomTag) {
        if let Some(room) = self.rooms.get_mut(&room_tag) {
            room.counters.rejected_packets = room.counters.rejected_packets.saturating_add(1);
        }
    }

    /// 记录一次房间广播的发送（每个接收成员调用一次），用于房间聚合统计。
    pub fn record_room_broadcast_tx(&mut self, room_tag: RoomTag, frame_len: usize) {
        let len = frame_len as u64;
        if let Some(room) = self.rooms.get_mut(&room_tag) {
            room.counters.tx_bytes = room.counters.tx_bytes.saturating_add(len);
            room.counters.tx_packets = room.counters.tx_packets.saturating_add(1);
        }
        self.globals.tx_bytes = self.globals.tx_bytes.saturating_add(len);
        self.globals.tx_packets = self.globals.tx_packets.saturating_add(1);
    }

    /// 按房间聚合的观测快照（含空房；按标签排序保证可复现）。
    pub fn room_snapshots(&self) -> Vec<RoomSnapshot> {
        let mut out: Vec<RoomSnapshot> = self
            .rooms
            .iter()
            .map(|(tag, room)| RoomSnapshot {
                tag: *tag,
                tag_prefix: room_tag_prefix(tag),
                active_members: room.members.len(),
                total_registrations: room.counters.total_registrations,
                tx_bytes: room.counters.tx_bytes,
                tx_packets: room.counters.tx_packets,
                rx_bytes: room.counters.rx_bytes,
                rx_packets: room.counters.rx_packets,
                local_packets: room.counters.local_packets,
                broadcast_packets: room.counters.broadcast_packets,
                type_hist: room.counters.type_hist,
                rejected_packets: room.counters.rejected_packets,
                control_dropped: room.counters.control_dropped,
            })
            .collect();
        out.sort_by_key(|s| s.tag);
        out
    }

    /// U-26 方案 A：某房间的容量参数快照（**只**含中继自己公布的上限与本房间拒绝计数；
    /// 不含成员身份/地址/人数，零知识边界不变）。
    pub fn room_limit(&self, tag: RoomTag) -> mobihop_proto::RelayRoomLimit {
        let rejected = self
            .rooms
            .get(&tag)
            .map_or(0, |room| room.counters.rejected_packets);
        mobihop_proto::RelayRoomLimit {
            max_bytes_per_window: self.config.room_max_bytes_per_window,
            max_packets_per_window: self.config.room_max_packets_per_window,
            window_ms: self.config.window_ms,
            rejected_packets: rejected,
        }
    }

    /// 健康检查：摘除心跳超时会话，返回被摘除数量。
    pub fn expire(&mut self) -> usize {
        self.expire_detailed().len()
    }

    /// 健康检查（详细版）：返回被摘除的 `(NodeId, 所属房间)`，供中继运行时回收房间。
    ///
    /// 房间成员关系同步摘除；房间本身保留在 manager 中，空房 Router 回收由运行时决定。
    pub fn expire_detailed(&mut self) -> Vec<(NodeId, Option<RoomTag>)> {
        let now = self.now_ms();
        let timeout = self.config.heartbeat_timeout_ms;
        let dead: Vec<(NodeId, Option<RoomTag>)> = self
            .sessions
            .iter()
            .filter(|(_, s)| now.saturating_sub(s.last_heartbeat_ms()) > timeout)
            .map(|(id, s)| (*id, s.room_tag()))
            .collect();
        let count = dead.len();
        for (id, tag) in &dead {
            self.sessions.remove(id);
            if let Some(tag) = tag {
                self.leave_room(*id, *tag);
            }
        }
        self.globals.expired_sessions = self.globals.expired_sessions.saturating_add(count as u64);
        dead
    }

    pub fn session(&self, node_id: NodeId) -> Option<&RelaySession> {
        self.sessions.get(&node_id)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn stats(&self, node_id: NodeId) -> Option<RelayStats> {
        self.sessions.get(&node_id).map(RelaySession::stats)
    }

    /// 全局聚合快照（含已摘除会话的累计值）。
    pub fn snapshot(&self) -> RelaySnapshot {
        RelaySnapshot {
            active_sessions: self.sessions.len(),
            total_sessions: self.globals.total_sessions,
            expired_sessions: self.globals.expired_sessions,
            disconnected_sessions: self.globals.disconnected_sessions,
            rejected_auth: self.globals.rejected_auth,
            rejected_packets: self.globals.rejected_packets,
            tx_bytes: self.globals.tx_bytes,
            tx_packets: self.globals.tx_packets,
            rx_bytes: self.globals.rx_bytes,
            rx_packets: self.globals.rx_packets,
            control_rx_packets: self.globals.control_rx_packets,
            control_rx_bytes: self.globals.control_rx_bytes,
            control_dropped: self.globals.control_dropped,
            reject_parse: self.globals.reject_parse,
            reject_not_authed: self.globals.reject_not_authed,
            reject_heartbeat: self.globals.reject_heartbeat,
            reject_rate: self.globals.reject_rate,
            reject_dedup: self.globals.reject_dedup,
            reject_route: self.globals.reject_route,
        }
    }
}
