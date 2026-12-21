//! 生产入站准入钩子：[`RelayAdmission`] 实现 [`IngressFilter`]，装配到
//! [`mobihop_routing::Router`] 后，**任何入站帧在处理前都会先过这里**。
//!
//! # 策略与理由
//!
//! `IngressFilter::admit` 是 **同步** 方法（不能 await），因此管理器用
//! `std::sync::Mutex` 包装；锁内只做纯内存判定，绝不跨 await 持锁。
//!
//! | 消息类型 | 策略 | 理由 |
//! | --- | --- | --- |
//! | `RelayMgmt` (0x06) | 放行 + 记全局 rx | 节点必须先能 `Register`，否则永远无法认证，形成死锁；真正的认证在 [`crate::mgmt::handle_relay_message`] 里做，失败只回 `AuthReject`、绝不回显令牌 |
//! | `Gossip` / `Ping` | 放行 + 记全局 rx | 拓扑收敛与活性探测必需，且不含业务载荷；否则 mesh 无法形成、中继永远不会成为路径中间节点 |
//! | `Data` / `Handshake` / `HolePunch` / 任何未来业务类型 | **必须** `manager.forward()` | 走令牌认证 + 心跳检查 + 字节/包双限 + tx/rx 记账；未认证 / 超时 / 超限一律拒绝 |
//!
//! # 安全不变量
//!
//! **业务帧没有任何豁免**。这是「禁止开放 UDP 代理」在生产里真正生效的关键：
//! 若给 `Data` 开任何口子，中继就退化为任意地址的 UDP 反射器。控制帧虽然放行，
//! 但只记全局计数、不消耗会话配额、不建立会话、不刷新心跳，也不接触载荷内容。
//!
//! # 诚实边界
//!
//! - 控制帧（`RelayMgmt` / `Gossip` / `Ping`）**必须放行**（否则注册死锁 / mesh 无法收敛），
//!   但 P5.1 起统一走 [`ControlRateLimiter`] 的**按源地址精确滑动窗口**限速
//!   （默认每源 100 pkt/s + 64 KiB/s，可经 [`crate::manager::RelayConfig`] 配置）；
//!   超限直接丢弃、计入 `control_dropped`，并按源节流 WARN。业务帧仍零豁免。
//! - 本过滤器只读 32B 头部做决策，**绝不解密载荷**（中继不持有会话密钥）。

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use mobihop_proto::{Header, MessageType, NodeId, HEADER_LEN};
use mobihop_routing::IngressFilter;
use tokio::sync::mpsc;

use crate::manager::{parse_header_only, BlindDisposition, RelaySessionManager, RelaySnapshot};
use crate::session::{QuotaWindow, RoomTag};

/// P5.1：豁免类控制帧按源地址的限速配置（默认 100 pkt/s + 64 KiB/s / 1s 窗口）。
///
/// 之所以单独限额：这三类帧为注册与收敛而**豁免认证**，若不限额，任何未认证来源
/// 都能以线速打 `RelayMgmt` / `Gossip` / `Ping` 消耗中继 CPU 与带宽。
/// 默认值远高于正常收敛所需（10–20 节点 Gossip 每秒仅数十帧），不会破坏收敛。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlLimitConfig {
    /// 精确滑动窗口长度（毫秒）。
    pub window_ms: u64,
    /// 窗口内每源地址允许的控制帧包数。
    pub max_packets: u64,
    /// 窗口内每源地址允许的控制帧字节数。
    pub max_bytes: u64,
}

impl Default for ControlLimitConfig {
    fn default() -> Self {
        Self {
            window_ms: 1_000,
            max_packets: 100,
            max_bytes: 64 * 1024,
        }
    }
}

impl ControlLimitConfig {
    /// 设置窗口长度（毫秒）。
    pub fn with_window_ms(mut self, ms: u64) -> Self {
        self.window_ms = ms;
        self
    }

    /// 设置每窗口每源地址允许的控制帧包数。
    pub fn with_max_packets(mut self, n: u64) -> Self {
        self.max_packets = n;
        self
    }

    /// 设置每窗口每源地址允许的控制帧字节数。
    pub fn with_max_bytes(mut self, n: u64) -> Self {
        self.max_bytes = n;
        self
    }
}

/// 同一源地址的 WARN 日志最小间隔（30s），避免洪泛时日志本身成为放大面。
const CONTROL_WARN_INTERVAL_MS: u64 = 30_000;
/// 限速器最多保留的源地址数；超过时清掉已滑出窗口的空条目，防止表本身被撑爆。
const CONTROL_LIMITER_MAX_KEYS: usize = 4096;

/// 一次控制帧限速判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlVerdict {
    /// 未超限，放行。
    Allowed,
    /// 超限，丢弃；`warn` 表示本次应打一条 WARN（同源 30s 内至多一条）。
    Dropped { warn: bool },
}

/// 按源地址的**精确滑动窗口**限速器（复用 [`QuotaWindow`]，与业务配额同语义）。
///
/// 时间由调用方以 `now_ms` 注入 ⇒ 完全确定性，单测无需真实等待。
/// `K` 为源标识：令牌 / 房间 Router 用 [`NodeId`]，盲中继管理面用 [`std::net::SocketAddr`]。
pub struct ControlRateLimiter<K> {
    config: ControlLimitConfig,
    windows: HashMap<K, QuotaWindow>,
    last_warn_ms: HashMap<K, u64>,
}

impl<K> ControlRateLimiter<K>
where
    K: Eq + Hash + Clone,
{
    /// 以给定配置构造。
    pub fn new(config: ControlLimitConfig) -> Self {
        Self {
            config,
            windows: HashMap::new(),
            last_warn_ms: HashMap::new(),
        }
    }

    /// 当前配置（观测 / 单测）。
    pub fn config(&self) -> &ControlLimitConfig {
        &self.config
    }

    /// 运行时替换配置（供盲中继 pump 响应 `BlindRuntime::set_control_limits`）。
    pub fn set_config(&mut self, config: ControlLimitConfig) {
        self.config = config;
    }

    /// 判定一帧控制帧是否允许通过。
    ///
    /// 先淘汰已滑出窗口的记录，再做「包数 / 字节数」双维判定；**超限不记账**，
    /// 因此窗口到期后会自动恢复放行（无需额外定时器）。
    pub fn check(&mut self, key: K, frame_len: usize, now_ms: u64) -> ControlVerdict {
        self.maybe_prune(now_ms);
        let window_ms = self.config.window_ms;
        let max_packets = self.config.max_packets;
        let max_bytes = self.config.max_bytes;
        let len = frame_len as u64;
        let window = self.windows.entry(key.clone()).or_default();
        window.prune(now_ms, window_ms);
        if window.packets().saturating_add(1) > max_packets
            || window.bytes().saturating_add(len) > max_bytes
        {
            return ControlVerdict::Dropped {
                warn: self.should_warn(key, now_ms),
            };
        }
        window.push(now_ms, len);
        ControlVerdict::Allowed
    }

    /// 同源 WARN 节流：从未告警或距上次 ≥30s 才返回 true。
    fn should_warn(&mut self, key: K, now_ms: u64) -> bool {
        let should = self
            .last_warn_ms
            .get(&key)
            .is_none_or(|ts| now_ms.saturating_sub(*ts) >= CONTROL_WARN_INTERVAL_MS);
        if should {
            self.last_warn_ms.insert(key, now_ms);
        }
        should
    }

    /// 表容量保护：源地址过多时清掉空窗口与过期 WARN 记录。
    fn maybe_prune(&mut self, now_ms: u64) {
        if self.windows.len() > CONTROL_LIMITER_MAX_KEYS {
            let window_ms = self.config.window_ms;
            self.windows.retain(|_, w| {
                w.prune(now_ms, window_ms);
                w.packets() > 0
            });
        }
        if self.last_warn_ms.len() > CONTROL_LIMITER_MAX_KEYS {
            self.last_warn_ms
                .retain(|_, ts| now_ms.saturating_sub(*ts) < CONTROL_WARN_INTERVAL_MS);
        }
    }
}

/// Router 入站准入钩子（可由多个 Router / 任务共享同一管理器）。
pub struct RelayAdmission {
    manager: Arc<Mutex<RelaySessionManager>>,
    /// P5.1：按链路源 [`NodeId`] 的控制帧限速器。
    control: Mutex<ControlRateLimiter<NodeId>>,
}

impl RelayAdmission {
    /// 由共享管理器构造；控制帧限额使用 [`ControlLimitConfig::default()`]
    /// （100 pkt/s + 64 KiB/s），可用 [`Self::with_control_limits`] 覆盖。
    pub fn new(manager: Arc<Mutex<RelaySessionManager>>) -> Self {
        Self {
            manager,
            control: Mutex::new(ControlRateLimiter::new(ControlLimitConfig::default())),
        }
    }

    /// P5.1：覆盖控制帧限速阈值（运维/测试可调，生产默认见 [`ControlLimitConfig`]）。
    pub fn with_control_limits(mut self, config: ControlLimitConfig) -> Self {
        self.control = Mutex::new(ControlRateLimiter::new(config));
        self
    }

    /// 便捷构造：返回 `(过滤器, 同一份共享管理器)`，供状态机任务共用。
    pub fn shared(manager: RelaySessionManager) -> (Self, Arc<Mutex<RelaySessionManager>>) {
        let arc = Arc::new(Mutex::new(manager));
        (Self::new(Arc::clone(&arc)), arc)
    }

    /// 取出共享管理器句柄（状态机任务 / 周期清理任务用）。
    pub fn manager(&self) -> Arc<Mutex<RelaySessionManager>> {
        Arc::clone(&self.manager)
    }

    fn guard(&self) -> MutexGuard<'_, RelaySessionManager> {
        // 锁内只做纯内存操作；若曾 panic 中毒，取回内部状态继续服务（不放大故障）。
        self.manager.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 全局统计快照（观测 / 单测）。
    pub fn snapshot(&self) -> RelaySnapshot {
        self.guard().snapshot()
    }

    /// 当前活跃会话数（观测 / 单测）。
    pub fn session_count(&self) -> usize {
        self.guard().session_count()
    }
}

impl IngressFilter for RelayAdmission {
    fn admit(&self, from: NodeId, frame: &[u8]) -> bool {
        // 只解析 32B 头 + 校验帧长一致；畸形帧一律丢弃（不进入 Router 处理）。
        let header = match parse_header_only(frame) {
            Ok(header) => header,
            Err(_) => return false,
        };
        match header.msg_type {
            MessageType::RelayMgmt | MessageType::Gossip | MessageType::Ping => {
                // P5.1：豁免认证 ≠ 豁免限速。时间取自管理器（可注入，单测确定性）。
                let now_ms = self.guard().now_ms();
                let verdict = self
                    .control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check(from, frame.len(), now_ms);
                match verdict {
                    ControlVerdict::Allowed => {
                        self.guard().observe_control(from, frame.len());
                        true
                    }
                    ControlVerdict::Dropped { warn } => {
                        if warn {
                            // 只记源 NodeId / 类型，绝不打印载荷或令牌。
                            tracing::warn!(
                                source = %from,
                                msg_type = ?header.msg_type,
                                "控制帧超过按源限速，丢弃（P5.1）"
                            );
                        }
                        self.guard().observe_control_dropped(None);
                        false
                    }
                }
            }
            // 业务帧（含未来新增类型）零豁免：必须过认证 + 配额 + 记账。
            _ => self.guard().forward(from, frame).is_ok(),
        }
    }
}

// ---------------------------------------------------------------------------
// 盲中继（ADR-0009）：按房间分片的入站准入
// ---------------------------------------------------------------------------

/// 一条需要房间广播扇出的帧（已递减 TTL、置 Relayed 标志）。
#[derive(Debug)]
pub struct RoomBroadcast {
    /// 所属房间（扇出任务据此只发给本房间成员）。
    pub room: RoomTag,
    /// 30B 头已重写的完整帧（`Dst = 0xFF…`）。
    pub frame: Bytes,
    /// 发送方（扇出时排除，绝不反射回源地址）。
    pub except: NodeId,
}

/// 盲中继单房间准入钩子：装配到**本房间**的 Router，只放行本房间成员。
///
/// | 消息类型 | 策略 |
/// | --- | --- |
/// | `RelayMgmt` | **一律不入 Router**：盲模式下由中继运行时在 Router 之外处理（注册 / 心跳 / 统计），避免「首帧未知房间」死锁 |
/// | `Ping` / `Gossip` | 成员准入（房间 + 节点双维限速）后交给房间 Router：Ping 由 Router 应答，Gossip 由房间 Router 在**本房间内**分发（不引入第二条控制路径） |
/// | 业务单播 | 同房间成员 → 交给 Router 零拷贝转发（只读 32B 头，绝不解密） |
/// | 广播 `0xFF…` | 交给房间扇出任务，发给本房间**除发送方外**全部成员 |
/// | 其余（跨房间 / 发往中继自身 / TTL 耗尽 / 重复 / 超限） | 丢弃并计数 |
///
/// `from` 必须与帧头 `src` 一致（防同房间内冒名；中继每条链路对应一个成员）。
pub struct BlindAdmission {
    manager: Arc<Mutex<RelaySessionManager>>,
    room: RoomTag,
    self_id: NodeId,
    broadcast_tx: mpsc::Sender<RoomBroadcast>,
    /// P5.1：按链路源 [`NodeId`] 的 Ping / Gossip 限速器（RelayMgmt 由
    /// [`crate::room`] 的 pump 在 Router 之外按真实 UDP 源地址限速）。
    control: Mutex<ControlRateLimiter<NodeId>>,
}

impl BlindAdmission {
    pub fn new(
        manager: Arc<Mutex<RelaySessionManager>>,
        room: RoomTag,
        self_id: NodeId,
        broadcast_tx: mpsc::Sender<RoomBroadcast>,
    ) -> Self {
        Self {
            manager,
            room,
            self_id,
            broadcast_tx,
            control: Mutex::new(ControlRateLimiter::new(ControlLimitConfig::default())),
        }
    }

    /// P5.1：覆盖本房间 Ping / Gossip 限速阈值（测试内可显式收紧）。
    pub fn with_control_limits(mut self, config: ControlLimitConfig) -> Self {
        self.control = Mutex::new(ControlRateLimiter::new(config));
        self
    }

    fn guard(&self) -> MutexGuard<'_, RelaySessionManager> {
        self.manager.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl IngressFilter for BlindAdmission {
    fn admit(&self, from: NodeId, frame: &[u8]) -> bool {
        let header = match parse_header_only(frame) {
            Ok(header) => header,
            Err(_) => return false,
        };
        if header.src != from {
            // 链路身份与帧头源不符：可能是同房间内冒名，直接丢弃。
            return false;
        }
        if header.msg_type == MessageType::RelayMgmt {
            // 盲中继的管理面在 Router 之外（见 `room` 模块），这里明确拒绝，
            // 避免同一帧被两处状态机重复处理。P5.1 的 RelayMgmt 限速由 room::run_pump
            // 按真实 UDP 源地址执行（那里才是管理帧实际被处理的地方）。
            return false;
        }

        // P5.1：Ping / Gossip 在盲模式同样豁免认证，按源地址限速，防止未认证洪泛
        // 打进 `admit_blind` 的会话/房间/去重计算路径。
        if matches!(header.msg_type, MessageType::Ping | MessageType::Gossip) {
            let now_ms = self.guard().now_ms();
            let verdict = self
                .control
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check(from, frame.len(), now_ms);
            if let ControlVerdict::Dropped { warn } = verdict {
                if warn {
                    tracing::warn!(source = %from, "盲中继控制帧超过按源限速，丢弃（P5.1）");
                }
                self.guard().observe_control_dropped(Some(self.room));
                return false;
            }
        }

        let Ok((header, disposition)) = self.guard().admit_blind(from, frame, self.self_id) else {
            return false;
        };

        match disposition {
            BlindDisposition::Local => {
                self.guard().observe_blind_control(frame.len());
                true
            }
            BlindDisposition::Forward => {
                tracing::debug!(
                    src = %header.src,
                    dst = %header.dst,
                    msg_type = ?header.msg_type,
                    "盲中继准入：转发"
                );
                true
            }
            BlindDisposition::Broadcast => {
                let Some(forwarded) = rewrite_for_room_broadcast(frame, &header) else {
                    return false;
                };
                // H0-3：广播队列有界（4096）。满时丢弃本次广播并计数，
                // 绝不阻塞中继的准入热路径（广播本就允许丢，端到端会重传）。
                if self
                    .broadcast_tx
                    .try_send(RoomBroadcast {
                        room: self.room,
                        frame: forwarded,
                        except: from,
                    })
                    .is_err()
                {
                    crate::room::record_broadcast_drop();
                }
                false
            }
        }
    }
}

/// 广播扇出前重写 32B 头：TTL 递减 + 置 Relayed 标志。
///
/// 不改 `Dst`（已是 `0xFF…`），因此不影响 E2E AEAD 的 AAD；返回 `None` 表示
/// 头部重写失败（理论上不会发生，因为原帧刚通过 `Header::decode`）。
fn rewrite_for_room_broadcast(frame: &[u8], header: &Header) -> Option<Bytes> {
    let mut out = frame.to_vec();
    let mut forwarded = *header;
    forwarded.ttl = forwarded.ttl.saturating_sub(1);
    forwarded.flags = forwarded.flags.with_relayed(true);
    forwarded.encode(&mut out[..HEADER_LEN]).ok()?;
    Some(Bytes::from(out))
}
