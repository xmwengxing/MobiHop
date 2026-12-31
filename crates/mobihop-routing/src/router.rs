//! 异步路由驱动 `Router`：在 [`PeerLink`] 之上跑 Gossip 扩散、反熵收敛、
//! 数据面零拷贝多跳中继与 Ping/Pong 活性探测。
//!
//! 中继纪律：只读 32B 头部、TTL 递减、`BytesMut` 原地重写头部复用载荷分配，
//! **绝不解密载荷**（端到端加密由 [`mobihop_crypto::session`] 在端节点完成）。
//!
//! 锁纪律：`gossip` / `links` / `last_seen` / `measurements` 四把异步锁绝不嵌套持有；
//! 发送前先克隆 `Arc<dyn PeerLink>` 句柄并释放锁，再 await，避免持锁跨 await 死锁。
//! 数据面热路径只读无锁快照（`ArcSwap`：`ingress` / `blocked` / `path_overrides` /
//! `link_cancel` / `relay_hops`），不因转发一帧就去抢互斥锁。

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, AgentCapabilityDescriptor, Flags, Header,
    MessageType, NodeId, Ping, Pong, HEADER_LEN, MAX_FRAME,
};
use mobihop_transport::PeerLink;
use tokio::sync::{mpsc, Mutex};
// 活性计时用 tokio 时钟：生产环境与 std 等价，暂停时钟的确定性测试中随虚拟时间推进。
use tokio::time::Instant;

use crate::descriptor::{NeighborEntry, NodeDescriptor};
use crate::error::RoutingError;
use crate::gossip::{Gossip, GossipMessage};
use crate::ingress::IngressFilter;
use crate::route::RouteDecision;
use crate::table::ForwardingTables;

/// 维护 tick（活性探测 / 租约过期检查周期）。
const MAINTENANCE_TICK: Duration = Duration::from_millis(200);
/// Phase 3：邻居静默多久后进入空闲探测降频（ms）。
pub const IDLE_PING_THRESHOLD_MS: u64 = 15_000;
/// Phase 3：深度空闲阈值（ms）。
pub const DEEP_IDLE_PING_THRESHOLD_MS: u64 = 60_000;
/// Phase 3：`LinkQos` 的 RTT 分位环形样本容量。
const RTT_RING_CAP: usize = 32;

/// Phase 3：根据对端空闲时长与省电模式计算 Ping 探测周期（以 200ms maintenance tick 为单位）。
///
/// - 活跃期（`< 15s`）：每 tick（200ms）；
/// - 桌面空闲：`15s..60s` → 10 ticks（2s），`>= 60s` → 25 ticks（5s）；
/// - 移动/省电（`power_save = true`）：`15s..60s` → 50 ticks（10s），`>= 60s` → 125 ticks（25s）。
pub fn adaptive_ping_interval_ticks(idle_ms: u64, power_save: bool) -> u64 {
    if idle_ms < IDLE_PING_THRESHOLD_MS {
        1
    } else if idle_ms < DEEP_IDLE_PING_THRESHOLD_MS {
        if power_save {
            50
        } else {
            10
        }
    } else if power_save {
        125
    } else {
        25
    }
}
/// P1.5b：直连入口的**双向**活性窗口 —— 对端 Pong 超过它未到，出口回落中继。
/// 取 2s：与 Ping 周期（200ms）相比留足 10 个往返，又不至于让切断后的空洞过长。
const LINK_PROBE_TIMEOUT: Duration = Duration::from_millis(2000);
/// 直连优先保护阈值：直连链路样本充足且丢包 > 20% 或 RTT > 300ms 时视为
/// 明显劣化，允许 Dijkstra 改走多跳；健康直连不被仅因更低延迟的多跳路径挤走。
/// 与传输策略默认阈值（loss_bad = 0.2 / rtt_bad_ms = 300）保持一致。
const DIRECT_PREFER_MAX_LOSS: f64 = 0.2;
const DIRECT_PREFER_MAX_RTT_MS: u32 = 300;
/// P1.5b：有中继兜底的对端，对端级活性降到 30s 兜底（真死亡的真正判定交给 Pong
/// 双向活性 + 出口自愈；短时间内拆链只会造成抖动）。
const FALLBACK_LIVENESS_TIMEOUT: Duration = Duration::from_secs(30);

/// P2.7：每邻居 Ping/Pong 丢包率**滑动窗口**长度（以 maintenance tick 计）。
/// 20 × 200ms = 4s 窗口；窗口推进与丢包率计算**全部在 maintenance tick 内**完成。
const LOSS_WINDOW_TICKS: usize = 20;
/// P2.7：丢包率可信所需的最小样本数。样本不足时 `measured_loss` 返回 `0.0`
/// （不误报丢包），节点侧选路闭环也据此跳过，避免单次抖动误切换。
pub const LOSS_MIN_SAMPLES: u32 = 5;

/// H0-2：邻居声明的重签最小间隔。
///
/// 实测值每次 tick 都在动，若一变就重签 + 全网泛洪，200ms 一次 Ed25519 签名对
/// 每个邻居都要付一次，且会让 `seq` 疯涨（对端要不断验签 + 落 LSDB）。1s 一次足够
/// 让 Dijkstra 跟上秒级丢包变化。
const NEIGHBOR_SYNC_INTERVAL: Duration = Duration::from_secs(1);
/// H0-2：评估/发布邻居声明的 tick 周期（5 × 200ms = 1s，与上面的窗口对齐）。
const NEIGHBOR_SYNC_TICKS: u64 = 5;
/// H0-2：RTT 变化达到「15% 或 10ms（取大者）」才值得重签。
const NEIGHBOR_RTT_REL: f64 = 0.15;
const NEIGHBOR_RTT_ABS_MS: f64 = 10.0;
/// H0-2：丢包率变化达到 5 个百分点才值得重签（丢包已量化到 0.01）。
const NEIGHBOR_LOSS_DELTA: f64 = 0.05;
/// H0-2：未测出 RTT 时的边权下限（1ms）。
///
/// 以前写 0，等于告诉 Dijkstra「这条边零成本」：0 既无法与「从未测量」区分，
/// 又会让丢包惩罚（`loss × 500`）看起来是纯增益而丢掉参照。
const MIN_EDGE_RTT_MS: u32 = 1;

/// 全量反熵周期（以 tick 计，5 × 200ms = 1s；触发泛洪负责快速收敛）。
const ANTI_ENTROPY_TICKS: u64 = 5;
/// 邻居活性超时（连续无帧此时长则判定故障摘除）。
/// RD21.21：2s 对握手期/中继 gossip 间隔太短（真机：直连握手未完邻居就被反复摘除、
/// 发现永远不稳定）；15s 与故障检测速度仍可接受（逐链路活性另有独立预算）。
const LIVENESS_TIMEOUT: Duration = Duration::from_millis(15000);
/// PLAT-3：单次活性探测发送的超时。链路底层写若因对端静默失联而阻塞，
/// 维护循环不能停在这里——超时后继续推进，由活性判定摘除死链并触发重建。
const LINK_PROBE_SEND_TIMEOUT: Duration = Duration::from_secs(3);

/// 自身租约续租周期（以 tick 计，150 × 200ms = 30s，远小于 90s 租约）。
const LEASE_REFRESH_TICKS: u64 = 150;

/// 进程内**仍在运行**的 Router 维护任务数（观测 / 回归测试用）。
///
/// 维护任务此前持有 `Arc<Inner>`，导致：Router 句柄全部丢弃后任务仍永久空转
/// （盲中继每驱逐一个房间就泄漏一个 200ms tick 的协程）。现在任务只持有
/// `Weak<Inner>`，最后一个 Router 句柄消失时任务自行退出。
static MAINTENANCE_TASKS: AtomicUsize = AtomicUsize::new(0);

/// 进程内**仍在运行**的收包循环（`recv_loop`）数（观测 / 回归测试用）。
///
/// 与 [`MAINTENANCE_TASKS`] 分开统计：收包循环阻塞在 `link.recv()` 上时仍持有
/// `Arc<Inner>`，维护任务归零**不代表**资源已全部回收。
static RECV_LOOPS: AtomicUsize = AtomicUsize::new(0);

/// 收包循环的存活计数守卫（任务退出 / 被中止时自动减一）。
struct RecvLoopGuard;

impl RecvLoopGuard {
    fn new() -> Self {
        RECV_LOOPS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for RecvLoopGuard {
    fn drop(&mut self) {
        RECV_LOOPS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 维护任务的存活计数守卫：任务退出（正常 / 提前返回 / 被中止）时自动减一。
struct MaintenanceGuard;

impl MaintenanceGuard {
    /// 登记一个存活任务（与析构时的减一严格配对）。
    fn new() -> Self {
        MAINTENANCE_TASKS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for MaintenanceGuard {
    fn drop(&mut self) {
        MAINTENANCE_TASKS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 对端级活性是否已超时。
///
/// 从未收到过帧时返回 `false`（新链路需要机会收到第一帧）。有中继兜底的
/// 链路使用 30s 预算，普通链路使用 2s；粘性中继链路由调用方直接豁免。
/// 默认活性判定（测试与旧调用语义；生产用 [`liveness_expired_with`]）。
#[cfg(test)]
fn liveness_expired(last_seen: Option<Instant>, has_fallback: bool, now: Instant) -> bool {
    liveness_expired_with(last_seen, has_fallback, LIVENESS_TIMEOUT, now)
}

/// PLAT-3：带可配置普通链路预算的活性判定（中继兜底链路仍用
/// [`FALLBACK_LIVENESS_TIMEOUT`]，但不少于普通预算）。
fn liveness_expired_with(
    last_seen: Option<Instant>,
    has_fallback: bool,
    normal_budget: Duration,
    now: Instant,
) -> bool {
    let budget = if has_fallback {
        FALLBACK_LIVENESS_TIMEOUT.max(normal_budget)
    } else {
        normal_budget
    };
    last_seen
        .map(|t| now.duration_since(t) > budget)
        .unwrap_or(false)
}

/// H0-2：**进程内单调**毫秒（Ping/Pong 计时基准）。
///
/// 以前用 `SystemTime` 距 epoch 的毫秒数。墙钟会被 NTP 校时/手动改表瞬间改动，
/// 而 RTT 是「发时戳 − 收时戳」：跳快则 RTT 变 0（零成本边），跳慢则 RTT 暴涨
/// （假的坏链路，甚至触发回落中继）。单调时钟天然免疫这类跳变。
///
/// 兼容性：`Ping.timestamp_ms` 只是**发送方自己**的基准，`Pong` 原样回显、
/// 只在发送侧相减，因此本端换成单调基准后，对端用墙钟还是单调都无关。
fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_millis() as u64
}

fn proto_err(e: mobihop_proto::ProtoError) -> RoutingError {
    RoutingError::Proto(e.to_string())
}

/// H0-2：丢包率量化到 0.01，并夹到 `[0,1]`。
///
/// 描述符要签名：不对齐到 0.01 的话，窗口删一个旧样本带来的第 N 位小数抖动都会
/// 被当成「声明变了」，白重签（阈值比较本身也在量化后的值上做）。
fn quantize_loss(loss: f64) -> f64 {
    (loss.clamp(0.0, 1.0) * 100.0).round() / 100.0
}

/// H0-2：邻居声明是否需要重签扩散（纯函数，供确定性单测）。
///
/// - 成员变化（增删邻居）⇒ **立刻**发布，不受节流窗口限制：新邻居不及时扩散，
///   全网要等到下一个反熵周期才能收敛；
/// - 仅数值变化 ⇒ 需跨过阈值（RTT 15% 或 10ms 取大者、丢包 5 个百分点）**且**
///   距上次发布已满 [`NEIGHBOR_SYNC_INTERVAL`]；
/// - 未跨阈值 ⇒ 从不发布，哪怕已过窗口。
fn should_publish(
    published: &[NeighborEntry],
    next: &[NeighborEntry],
    since: Option<Duration>,
) -> bool {
    let same_members = published.len() == next.len()
        && published
            .iter()
            .zip(next)
            .all(|(a, b)| a.node_id == b.node_id);
    if !same_members {
        return true;
    }
    let changed = published.iter().zip(next).any(|(a, b)| {
        let rtt_delta = a.rtt_ms.abs_diff(b.rtt_ms) as f64;
        let rtt_threshold = (a.rtt_ms as f64 * NEIGHBOR_RTT_REL).max(NEIGHBOR_RTT_ABS_MS);
        rtt_delta >= rtt_threshold || (a.loss_rate - b.loss_rate).abs() >= NEIGHBOR_LOSS_DELTA
    });
    if !changed {
        return false;
    }
    since
        .map(|elapsed| elapsed >= NEIGHBOR_SYNC_INTERVAL)
        .unwrap_or(true)
}

/// P2.7：本机对某邻居的**实测**链路质量快照（只读旁路，不进入 Gossip）。
///
/// 与描述符里的 [`crate::descriptor::NeighborEntry`] 区别：
/// - 这里是**本机 Ping/Pong 实测**（本机怎么看对端）；
/// - 描述符邻居声明是**对端声明的测量**（对端怎么看我们），`sync_neighbors`
///   把本机 `measurements` 写进本机描述符后经 Gossip 扩散给其它节点。
///
/// 两者方向相反，不可混用。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LinkQuality {
    /// 最近一次 Ping/Pong 实测 RTT（ms）；无样本为 0。
    pub rtt_ms: u32,
    /// 滑动窗口实测丢包率 [0,1]；样本不足时为 `0.0`。
    pub loss_rate: f64,
    /// 滑动窗口内有效 Ping/Pong 样本数（判断丢包率是否可信）。
    pub samples: u32,
}

/// Phase 3：统一链路 QoS 快照（供 PathManager / 诊断面消费，兼容既有 [`LinkQuality`]）。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LinkQosSnapshot {
    pub rtt_min_ms: u32,
    pub rtt_ewma_ms: f64,
    pub rtt_p95_ms: u32,
    pub jitter_ms: f64,
    pub loss_rate: f64,
    pub samples: u32,
    /// 最近一次 RTT 样本距当前的毫秒数。
    pub age_ms: u64,
    /// 最近观测的对端有效吞吐（bps，0 = 未知）。
    pub goodput_bps: u64,
}

/// H3-2：每邻居 RTT 质量样本（边权专用，Phase 3 扩展 P95 环形窗 / 样本时效 / goodput）。
///
/// - `rtt_min`：窗口内最小 RTT（链路固有延迟）；
/// - `rtt_ewma`：α=0.2 的平滑 RTT（作为宣告给全网的 `rtt_ms`）；
/// - `jitter`：RFC 3550 §6.4.1 平滑抖动，`j += (|d| − j)/16`；
/// - `ring`：固定容量 32 的 RTT 环形样本（零堆分配），用于计算 `rtt_p95`。
///
/// 唯一写入点是 Pong 分支（与可选的吞吐回写），tick 级频率，不进数据面热路径。
#[derive(Clone, Copy, Debug)]
struct LinkQos {
    rtt_min: u32,
    rtt_ewma: f64,
    jitter: f64,
    last: u32,
    samples: u32,
    last_sample_ms: u64,
    goodput_bps: u64,
    ring: [u32; RTT_RING_CAP],
    ring_len: u8,
    ring_idx: u8,
}

impl Default for LinkQos {
    fn default() -> Self {
        Self {
            rtt_min: 0,
            rtt_ewma: 0.0,
            jitter: 0.0,
            last: 0,
            samples: 0,
            last_sample_ms: 0,
            goodput_bps: 0,
            ring: [0; RTT_RING_CAP],
            ring_len: 0,
            ring_idx: 0,
        }
    }
}

impl LinkQos {
    fn record(&mut self, rtt: u32) {
        self.record_at(rtt, monotonic_ms());
    }

    fn record_at(&mut self, rtt: u32, now_ms: u64) {
        if self.samples == 0 {
            self.rtt_min = rtt;
            self.rtt_ewma = rtt as f64;
            self.jitter = 0.0;
        } else {
            self.rtt_min = self.rtt_min.min(rtt);
            self.rtt_ewma = 0.8 * self.rtt_ewma + 0.2 * rtt as f64;
            let d = (rtt as f64 - self.last as f64).abs();
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.last = rtt;
        self.last_sample_ms = now_ms;
        self.samples = self.samples.saturating_add(1);
        let idx = self.ring_idx as usize;
        self.ring[idx] = rtt;
        self.ring_idx = ((idx + 1) % RTT_RING_CAP) as u8;
        if (self.ring_len as usize) < RTT_RING_CAP {
            self.ring_len += 1;
        }
    }

    fn rtt_p95(&self) -> u32 {
        let len = self.ring_len as usize;
        if len == 0 {
            return 0;
        }
        let mut buf = [0u32; RTT_RING_CAP];
        buf[..len].copy_from_slice(&self.ring[..len]);
        buf[..len].sort_unstable();
        let rank = ((len * 95).div_ceil(100)).saturating_sub(1).min(len - 1);
        buf[rank]
    }
}

/// P2.7：每邻居 Ping/Pong 滑动窗口。
///
/// 纪律：**仅 `maintenance()` 单 tick 内推进**（唯一写入点）。Pong 到达只在
/// 控制帧分支里对无锁原子计数做一次 `Relaxed fetch_add`，不进入数据面每包热路径，
/// 也不新增 per-packet async 锁。窗口内每个元素代表一个 tick 发出的 1 个 Ping
/// 是否在下一个 tick 前收到了 Pong。
#[derive(Default)]
struct LossWindow {
    answered: VecDeque<bool>,
    last_total: u64,
    initialized: bool,
}

impl LossWindow {
    /// 以本 tick 观测到的累计 Pong 计数推进一个样本。
    fn record(&mut self, pong_total: u64) {
        if !self.initialized {
            // 首个 tick 只建立计数基线，不产生样本（否则会凭空记一次「丢包」）。
            self.initialized = true;
            self.last_total = pong_total;
            return;
        }
        let delta = pong_total.saturating_sub(self.last_total);
        self.last_total = pong_total;
        // 每 tick 恰好发 1 个 Ping：期间收到 ≥1 个 Pong 即视为该样本已应答。
        // 迟到/突发回包用「是否收到」语义吸收，不做逐包序列关联。
        let answered = delta > 0;
        if self.answered.len() >= LOSS_WINDOW_TICKS {
            self.answered.pop_front();
        }
        self.answered.push_back(answered);
    }

    fn samples(&self) -> u32 {
        self.answered.len() as u32
    }

    /// 丢包率 [0,1]；样本数 < [`LOSS_MIN_SAMPLES`] 时返回 `0.0`（样本不足，不误报）。
    fn loss_rate(&self) -> f64 {
        let n = self.answered.len();
        if (n as u32) < LOSS_MIN_SAMPLES {
            return 0.0;
        }
        let got = self.answered.iter().filter(|a| **a).count();
        1.0 - (got as f64) / (n as f64)
    }
}

/// 按真实发送而非维护 tick 记账，只统计已回包或已过期的探针。
#[derive(Default)]
struct UdpProbeWindow(VecDeque<ProbeSample>);

struct ProbeSample {
    echo: Option<(u64, u64)>,
    sent: Instant,
    rtt: Option<u32>,
}

impl UdpProbeWindow {
    fn sent(&mut self, echo: Option<(u64, u64)>, now: Instant) {
        if self.0.len() == LOSS_WINDOW_TICKS {
            self.0.pop_front();
        }
        self.0.push_back(ProbeSample {
            echo,
            sent: now,
            rtt: None,
        });
    }

    fn reply(&mut self, pong: &Pong, now: Instant) -> bool {
        let echo = Some((pong.nonce, pong.timestamp_ms));
        let matched = self.0.iter().position(|s| s.echo == echo).or_else(|| {
            self.0.iter().position(|s| {
                s.echo.is_none()
                    && s.rtt.is_none()
                    && now.duration_since(s.sent) < LINK_PROBE_TIMEOUT
            })
        });
        let Some(sample) = matched.and_then(|i| self.0.get_mut(i)) else {
            return false;
        };
        let elapsed = now.duration_since(sample.sent);
        if sample.rtt.is_some() || elapsed >= LINK_PROBE_TIMEOUT {
            return false;
        }
        sample.rtt = Some(elapsed.as_millis() as u32);
        true
    }

    fn quality(&self, now: Instant) -> (f64, u32, Option<u32>) {
        let mut received = 0u32;
        let mut lost = 0u32;
        let mut last_rtt = None;
        for sample in &self.0 {
            if let Some(rtt) = sample.rtt {
                received += 1;
                last_rtt = Some(rtt);
            } else if now.duration_since(sample.sent) >= LINK_PROBE_TIMEOUT {
                lost += 1;
            }
        }
        let samples = received + lost;
        let loss = if samples < LOSS_MIN_SAMPLES {
            0.0
        } else {
            f64::from(lost) / f64::from(samples)
        };
        (loss, samples, last_rtt)
    }
}

/// H0-3：Router → 数据面（本地投递）通道容量。
///
/// 原本是无界通道：数据面处理慢于入站时内存单调上涨。现在满即丢帧并计
/// [`Router::local_drops`]（带 1s 限流 `warn!`），不阻塞 Router 的收包/转发循环。
pub const LOCAL_DELIVERY_CAP: usize = 1024;

struct Inner {
    self_id: NodeId,
    identity: IdentityKey,
    gossip: Mutex<Gossip>,
    links: Mutex<HashMap<NodeId, Arc<dyn PeerLink>>>,
    last_seen: Mutex<HashMap<NodeId, Instant>>,
    /// PLAT-3：普通邻居活性超时（毫秒；0 = 使用默认 [`LIVENESS_TIMEOUT`]）。
    liveness_timeout_ms: AtomicU64,

    measurements: Mutex<HashMap<NodeId, u32>>,
    /// H3-2：每邻居的 RTT 质量样本（`rtt_min` / `rtt_ewma` / RFC 3550 抖动）。
    ///
    /// 与 `measurements`（最近一次 RTT，供状态面板与 PathManager 实测闭环使用）并存：
    /// 后者语义与读取方保持不变，本表只服务于边权与邻居宣告。唯一写入点是 Pong 分支。
    quality: Mutex<HashMap<NodeId, LinkQos>>,
    tables: ForwardingTables,
    data_tx: mpsc::Sender<Bytes>,
    /// H0-3：本地投递通道满而丢弃的帧数（满则丢，绝不阻塞转发）。
    local_drops: AtomicU64,
    /// Phase 0：LSDB → 转发表全量重算次数（静止网络下不应随 maintenance tick 增长）。
    recompute_count: AtomicU64,
    /// H0-3：`local_drops` 的告警节流时刻（单调毫秒；1s 最多一条 warn）。
    ///
    /// 用原子而不是锁：这是每帧都可能走到的路径（通道满时）。
    local_drop_warn: AtomicU64,
    counter: AtomicU64,
    /// 迭代 1：业务数据面总开关。关闭时仅丢弃 `Data` / `AgentRpcStream`，
    /// 保留 Gossip / Ping / Handshake / RelayMgmt，确保控制台仍可启动恢复。
    dataplane_enabled: AtomicBool,
    /// 已停机标记：置位后不再接受发送，维护任务退出。
    closed: AtomicBool,
    /// 维护任务句柄（供 [`Router::shutdown`] 精确中止）。
    ///
    /// 任务本身只持有 `Weak<Inner>`，因此**句柄放在 Inner 里不会形成引用环**：
    /// Inner 被释放 ⇒ 任务升级失败 ⇒ 任务退出。
    maintenance_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    receive_tasks: StdMutex<tokio::task::JoinSet<()>>,
    /// 停机通知：停机时唤醒**所有**阻塞在收包上的 `recv_loop`。
    ///
    /// 没有它时，停机后的 `recv_loop` 会一直阻塞在 `link.recv()` 上（直到对端
    /// 发来一帧或链路关闭），持续持有 `Arc<Inner>` —— “维护任务归零”并不等于
    /// 资源全部回收（Lead 复核意见）。
    shutdown_notify: Arc<tokio::sync::Notify>,
    /// 每个对端的「换链取消」通知：安装新链路时唤醒旧 `recv_loop`。
    ///
    /// 旧 `recv_loop` 阻塞在**旧链路**的 `recv()` 上（静默链路可能永远不醒），
    /// 旧实现只能等下一次有帧时才发现代次变化 ⇒ 换链后旧循环可能长期滞留。
    ///
    /// 无锁快照（`ArcSwap`）：所有写者（安装 / 摘链 / 驱逐 / 停机）都在
    /// `install_lock` 内串行执行，COW 替换即可；收包循环**每帧**校验代次因此
    /// 不再抢异步锁。
    link_cancel: ArcSwap<HashMap<NodeId, Arc<tokio::sync::Notify>>>,
    /// 链路安装序列的串行锁（**整个** Router 共用一把）。
    ///
    /// 「检查是否存在」与「写入链路」必须在同一个临界区内：否则
    /// 「先 `has_link` 再 `replace_link`」的写法会与并发换链互相覆盖。
    install_lock: Mutex<()>,
    /// M6：入站准入钩子（None 表示未设置，等价于全放行）。
    ingress: ArcSwap<Option<Arc<dyn IngressFilter>>>,
    /// M6：被准入钩子丢弃的帧计数（观测）。
    ingress_dropped: AtomicU64,
    /// P2.9：发送失败计数（`NoRoute` = 转发表无下一跳；`LinkError` = 链路发送失败/链路已消失）。
    send_no_route: AtomicU64,
    send_link_error: AtomicU64,
    /// P2.10：**中继转发**时无下一跳（此前 `relay_frame` 静默 return，排障看不见）。
    relay_no_route: AtomicU64,
    /// P2.10：中继转发时用「最近成功下一跳缓存」救回的次数（应对路由表重算窗口）。
    relay_used_cache: AtomicU64,
    /// P2.10：**实际尝试转发**的中继帧数（判断「R 到底有没有转发」的关键量）。
    relay_forwarded: AtomicU64,
    /// P2.10：`relay_frame` **被调用**次数（区分「根本没调用」与「调用后提前 return」）。
    relay_entry: AtomicU64,
    /// P2.10：因 TTL≤1 在 `relay_frame` 提前返回的次数。
    relay_ttl_dropped: AtomicU64,
    /// P2.10：最近成功的中继下一跳（`dst -> 记录`）；仅用于**短时窗口兜底**。
    ///
    /// 转发热路径每包都要「确认并刷新」：读快照无锁，命中同一主用时只做一次
    /// Relaxed 原子写（[`RelayHopEntry::at_ms`]）；主用变化时才在 `relay_hops_write`
    /// 下发串行 COW 替换整张表。
    relay_hops: ArcSwap<HashMap<NodeId, Arc<RelayHopEntry>>>,
    /// 串行化 `relay_hops` 的 COW 写者（命中同一主用的热路径不走这里）。
    relay_hops_write: StdMutex<()>,
    /// H3-1：主用下一跳发送失败、改用备用首跳成功的次数。
    send_backup_used: AtomicU64,
    /// H3-1：中继水平分割丢弃（主用与备用都是来源节点，继续转发必成微环）。
    relay_loop_dropped: AtomicU64,
    /// H3-1：主用指向上一跳、改走备用避环的次数。
    relay_loop_switched: AtomicU64,
    /// P2.10：**入站帧观测** —— 解码成功的总帧数 / 其中 Handshake（0x01）帧数。
    ///
    /// 用途：区分「帧根本没到 Router（hub/demux 丢）」与「到了 Router 但上层没处理」。
    rx_frames: AtomicU64,
    rx_handshake: AtomicU64,
    /// P2.10：本地交付失败（`data_tx` 已关闭）次数。
    deliver_dropped: AtomicU64,
    /// P2.10：**发送通道选择** —— 下一跳「就是目的节点（直连）」vs「经其它节点中转」各多少。
    sent_direct: AtomicU64,
    sent_via_relay: AtomicU64,
    /// P2.10b：同上，但**只统计 Handshake 帧** —— 直接回答「Init 到底走了直连还是经 R」。
    ///
    /// 必须单独统计：`RelayMgmt` 注册/心跳的 `dst` 就是中继节点本身，会被计入
    /// 「直连」（下一跳==目的），混在总计数里会把「发给中继的控制帧」误读成
    /// 「发给对端的直连业务帧」（P2.9 §12 的 `直连 12` 很可能就是这种）。
    sent_direct_handshake: AtomicU64,
    sent_via_relay_handshake: AtomicU64,
    /// M6：Path Manager 选路覆盖（DstNodeId → 指定下一跳），优先于 Dijkstra 表。
    ///
    /// 无锁快照：`route_decision` 每帧（发送与中继转发）都读它；写者很少
    /// （Path Manager 周期覆盖 / 驱逐 / 重置），统一在 `path_overrides_write` 下 COW。
    path_overrides: ArcSwap<HashMap<NodeId, NodeId>>,
    /// 串行化 `path_overrides` 的 COW 写者。
    path_overrides_write: StdMutex<()>,
    /// M6：Exit Node（非 mesh 目的的默认出口）。
    exit_node: RwLock<Option<NodeId>>,
    /// 配置声明的中继链路：不能被通用对端活性超时摘除。
    ///
    /// P2.11 §7：盲中继没有业务流量时，节点收不到任何入站帧，普通邻居活性会按
    /// 2s 摘除中继链路，自愈又立刻重建，形成周期性 `MissingLink`。中继失联由
    /// `relay_control_loop` 的连续心跳无应答判定，不走这条通用活性路径。
    sticky_links: Mutex<HashSet<NodeId>>,
    /// 链路失效时的传输层清理回调（按地址清理 `UdpHub` 的 peers 表）。
    ///
    /// 若不清理，对端重新上线后的首帧会被投进「死链路」的通道，从此不再触发
    /// 入站发现 → 启动期互等死锁（真机 2 节点启动实测发现）。
    link_cleanup: ArcSwap<Option<LinkCleanupFn>>,
    /// P2.7：每邻居 **Pong 到达**原子计数（install_link 时登记一次）。
    /// Pong 是 200ms 级的**控制帧**，不是数据面每包热路径：`process_frame`
    /// 只对它做一次无锁 `Relaxed fetch_add`，不新增 per-packet async 锁。
    pong_tallies: ArcSwap<HashMap<NodeId, Arc<AtomicU64>>>,
    /// P1.5b：每邻居最近一次收到 Pong 的时刻（只用于双向活性判定）。
    pong_seen: Mutex<HashMap<NodeId, Instant>>,
    /// P2.7：每邻居 Ping/Pong 丢包率滑动窗口（**仅 maintenance tick 内读写**；
    /// `measured_loss` / `loss_samples` / `link_qualities` 只读地取走结果）。
    loss_windows: Mutex<HashMap<NodeId, LossWindow>>,
    /// Phase 3：上一 tick 实际发出过 Ping 的邻居集合（空闲降频跳过 Ping 时不误记丢包）。
    ping_inflight: StdMutex<HashSet<NodeId>>,
    /// Phase 3：省电模式开关（移动后台/Doze 可拉长空闲探测周期）。
    power_save: AtomicBool,
    /// Phase 3：每邻居最近一次业务流量活跃的单调毫秒时间戳。
    peer_last_active: StdMutex<HashMap<NodeId, u64>>,
    udp_probes: Mutex<HashMap<NodeId, UdpProbeWindow>>,
    /// H0-2：本机邻居声明的发布状态（上次发布的声明 + 上次实际重签时刻）。
    ///
    /// 两个用途：判定「声明是否真的变了」（避免每次建链/摘链都重签重泛洪），
    /// 以及在丢包率跨过阈值时把它写进 LSDB。
    sync_state: Mutex<SyncState>,
    /// H0-5：Gossip 成功发出的帧数（分片后每帧计 1）。
    gossip_frames_sent: AtomicU64,
    /// Phase 5A：Gossip 累计发出载荷字节数（不含 32B 帧头，用于控制面带宽基准）。
    gossip_bytes_sent: AtomicU64,
    /// Phase 5A：Digest-First 反熵命中一致并跳过快照传输的次数。
    gossip_digest_matched: AtomicU64,
    /// H0-5：单条描述符序列化后超过 `MAX_FRAME`、无法放入任何帧而保留到下一轮的次数。
    gossip_descriptor_oversized: AtomicU64,
    /// 超大描述符**被整条丢弃**的次数（不可裁剪他方已签名描述符时的兜底计数）。
    ///
    /// 正常情况下应为 0：超大描述符改走**跨帧分片**（`fragment`）。
    gossip_descriptor_dropped: AtomicU64,
    /// 已发出的分片帧数。
    gossip_fragments_sent: AtomicU64,
    /// 已收到的分片帧数。
    gossip_fragments_received: AtomicU64,
    /// 重组成功并进入 LSDB 的描述符数。
    gossip_fragments_reassembled: AtomicU64,
    /// 非法 / 重组失败的分片数。
    gossip_fragments_invalid: AtomicU64,
    /// 接收端分片重组器（按 `(来源, 描述符 node_id)` 分组）。
    gossip_fragments: Mutex<crate::fragment::GossipFragmentAssembler>,
    /// H2（ADR-0016 策略 A）：每个对端最近一次入站帧的线速版本。
    ///
    /// 控制面帧（Gossip / Ping / Pong / UdpProbe）由 Router 自己编码，若一律写
    /// `VERSION`，旧节点会在头部版本校验处丢掉新节点的所有控制帧 —— 于是混合集群
    /// 永远交换不到描述符。这里只从**成功解码**的入站帧学习（v1 头部还要过保留字节
    /// 校验），据此给对端发 v1 控制帧。伪造 v1 帧只能让本机把该对端的出站降级到
    /// v1（仍是 AEAD 认证的单槽会话），不影响机密性，只损失槽位效率。
    peer_wire_version: RwLock<HashMap<NodeId, u8>>,
    /// N3：被本机**拒绝**的对端（临时协助结束后只断这一台）。
    ///
    /// 入口阻断发生在解码之前、建链之前，并同时从 LSDB / 转发表里摘除；
    /// 它只表达「本机不再转发 / 接受这台设备」，不是密码学撤销（见 ADR-0004）。
    ///
    /// 无锁快照：`is_blocked` 每帧入站都要读；写者很少（运维阻断 / 解除），
    /// 统一在 `blocked_write` 下 COW。
    blocked: ArcSwap<HashSet<NodeId>>,
    /// 串行化 `blocked` 的 COW 写者。
    blocked_write: StdMutex<()>,
    /// N3：被拒绝的入站帧数（状态 / 诊断只报计数，不报载荷）。
    blocked_frames: AtomicU64,
    /// N3：被拒绝的建链尝试数。
    blocked_links: AtomicU64,
    /// D-P2-06：智能体通道（`0x07 AgentRpcStream`）独立路径遥测。
    ///
    /// 与控制面 `pathTier` 完全分离：只由真实 `0x07` 帧的底层承载链路与
    /// 发送/超时结果更新，绝不借用控制面直连结论。
    agent_path: AgentPathTracker,
}

/// D-P2-06：单帧 `0x07 AgentRpcStream` 实际经过的承载路径分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgentFramePath {
    Direct,
    Relay,
    PeerRelay,
}

impl AgentFramePath {
    fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::PeerRelay => "peer-relay",
        }
    }
}

/// D-P2-06：智能体通道独立路径遥测快照（只读，供节点控制 API / Prometheus 导出）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentPathSnapshot {
    /// 经真实直连链路发/收的 `0x07` 帧总数。
    pub via_direct: u64,
    /// 经中继链路（边缘房间 / 专用中继 / 盲中继 / peer-relay）发/收的 `0x07` 帧总数。
    pub via_relay: u64,
    /// 其中经普通对端多跳转发（`peer-relay`）的 `0x07` 帧数。
    pub via_peer_relay: u64,
    /// 出站 `0x07` 帧因无路由/链路发送错误而失败的次数。
    pub send_failures: u64,
    ///智能体 RPC 调用超时次数（含自愈重试前的首次超时与最终超时）。
    pub timeouts: u64,
    /// Agent 数据流退化累计次数（发送失败 + 调用超时）。
    pub degraded_events: u64,
    /// 当前是否处于退化态（发生发送失败/超时后置位，收到对端响应或调用成功后复位）。
    pub degraded: bool,
    /// 最近一次退化原因（正常态为 `None`）。
    pub degraded_reason: Option<String>,
    /// 最近一次观测到的真实 `0x07` 帧路径（`"direct"` / `"relay"` / `"peer-relay"`）。
    pub last_observed_tier: Option<String>,
    /// 最近一次观测到 `0x07` 帧的 unix 毫秒时间戳。
    pub last_observed_ms: Option<u64>,
    /// 按对端记录的最近一次智能体帧实际承载路径。
    pub peer_tiers: HashMap<NodeId, String>,
}

#[derive(Default)]
struct AgentPathState {
    degraded: bool,
    degraded_reason: Option<String>,
    last_observed_tier: Option<&'static str>,
    last_observed_ms: Option<u64>,
    peer_tiers: HashMap<NodeId, &'static str>,
}

#[derive(Default)]
struct AgentPathTracker {
    via_direct: AtomicU64,
    via_relay: AtomicU64,
    via_peer_relay: AtomicU64,
    send_failures: AtomicU64,
    timeouts: AtomicU64,
    degraded_events: AtomicU64,
    state: StdMutex<AgentPathState>,
}

impl AgentPathTracker {
    fn now_unix_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn record_frame(&self, peer: NodeId, path: AgentFramePath) {
        match path {
            AgentFramePath::Direct => {
                self.via_direct.fetch_add(1, Ordering::Relaxed);
            }
            AgentFramePath::Relay => {
                self.via_relay.fetch_add(1, Ordering::Relaxed);
            }
            AgentFramePath::PeerRelay => {
                self.via_relay.fetch_add(1, Ordering::Relaxed);
                self.via_peer_relay.fetch_add(1, Ordering::Relaxed);
            }
        }
        let tier = path.as_str();
        let now = Self::now_unix_ms();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.last_observed_tier = Some(tier);
        st.last_observed_ms = Some(now);
        st.peer_tiers.insert(peer, tier);
    }

    fn record_send_failure(&self, peer: NodeId, reason: &str) {
        self.send_failures.fetch_add(1, Ordering::Relaxed);
        self.degraded_events.fetch_add(1, Ordering::Relaxed);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.degraded = true;
        st.degraded_reason = Some(reason.to_string());
        st.peer_tiers.insert(peer, "degraded");
    }

    fn record_timeout(&self, peer: NodeId, reason: String) {
        self.timeouts.fetch_add(1, Ordering::Relaxed);
        self.degraded_events.fetch_add(1, Ordering::Relaxed);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.degraded = true;
        st.degraded_reason = Some(reason);
        st.peer_tiers.insert(peer, "degraded");
    }

    fn record_success(&self, peer: NodeId) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.degraded = false;
        st.degraded_reason = None;
        if st.peer_tiers.get(&peer) == Some(&"degraded") {
            if let Some(last) = st.last_observed_tier {
                st.peer_tiers.insert(peer, last);
            }
        }
    }

    fn peer_tier(&self, peer: NodeId) -> Option<String> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.peer_tiers.get(&peer).map(|s| (*s).to_string())
    }

    fn snapshot(&self) -> AgentPathSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        AgentPathSnapshot {
            via_direct: self.via_direct.load(Ordering::Relaxed),
            via_relay: self.via_relay.load(Ordering::Relaxed),
            via_peer_relay: self.via_peer_relay.load(Ordering::Relaxed),
            send_failures: self.send_failures.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            degraded_events: self.degraded_events.load(Ordering::Relaxed),
            degraded: st.degraded,
            degraded_reason: st.degraded_reason.clone(),
            last_observed_tier: st.last_observed_tier.map(str::to_string),
            last_observed_ms: st.last_observed_ms,
            peer_tiers: st
                .peer_tiers
                .iter()
                .map(|(k, v)| (*k, (*v).to_string()))
                .collect(),
        }
    }
}

/// H0-2：邻居声明的发布状态。
#[derive(Default)]
struct SyncState {
    /// 上次真正发布出去的声明（已按 `node_id` 排序，可与新值逐项比对）。
    published: Vec<NeighborEntry>,
    /// 上次发布的不可中转邻居集合（成员变化必须立刻重签）。
    published_non_transit: Vec<NodeId>,
    /// 上次发布时刻；`None` = 尚未发布过。
    at: Option<Instant>,
}

/// 链路失效时的传输层清理回调类型。
type LinkCleanupFn = Arc<dyn Fn(NodeId, std::net::SocketAddr) + Send + Sync>;

/// P2.10：中继下一跳缓存的**有效期**（只用于路由重算窗口的短时兜底）。
///
/// 取 2 s：路由重算窗口实测为毫秒级；2 s 足以覆盖连续 gossip 引发的多次重算，
/// 又不至于把帧发到早已失效的下一跳。
pub const RELAY_HOP_CACHE_TTL: Duration = Duration::from_secs(2);

/// P2.10：缓存的下一跳是否仍可用（纯函数，便于确定性单测）。
pub fn relay_hop_cache_usable(elapsed: Duration) -> bool {
    elapsed <= RELAY_HOP_CACHE_TTL
}

/// [`RELAY_HOP_CACHE_TTL`] 的毫秒形式（缓存条目存 `monotonic_ms()` 时间戳）。
const RELAY_HOP_CACHE_TTL_MS: u64 = RELAY_HOP_CACHE_TTL.as_millis() as u64;

/// P2.10：中继下一跳缓存条目（`Arc` 共享，COW 克隆整表时复用同一份条目）。
struct RelayHopEntry {
    next: NodeId,
    /// 最近一次确认该主用可用的时刻（[`monotonic_ms`]）。
    ///
    /// 热路径命中同一主用只 `Relaxed` 刷新它，不再抢互斥锁、不重写 HashMap。
    at_ms: AtomicU64,
}

impl RelayHopEntry {
    fn new(next: NodeId, at_ms: u64) -> Self {
        Self {
            next,
            at_ms: AtomicU64::new(at_ms),
        }
    }

    fn at_ms(&self) -> u64 {
        self.at_ms.load(Ordering::Relaxed)
    }

    fn touch(&self, now_ms: u64) {
        self.at_ms.store(now_ms, Ordering::Relaxed);
    }
}

/// 只借用描述符切片的 Gossip 载荷序列化视图。
///
/// 与 `GossipMessage { descriptors, fragment: None }` 的 named 编码**逐字节一致**
/// （`fragment` 为 `None` 时被 `skip_serializing_if` 完全省略，结构里只剩 `descriptors` 字段），
/// 但不需要为了测体积而克隆整批描述符。
#[derive(serde::Serialize)]
struct GossipBatchRef<'a> {
    descriptors: &'a [NodeDescriptor],
}

/// 异步路由驱动。克隆共享同一内部状态。
#[derive(Clone)]
pub struct Router {
    inner: Arc<Inner>,
    /// 「最后一个 Router 句柄」的守卫。
    ///
    /// `Router` 是可克隆的共享句柄，不能在 `Drop for Router` 里直接停机
    /// （否则克隆一份再丢掉就会把整个路由器停掉）。因此用一个**共享的**
    /// `Arc<RouterLifetime>`：它只在**最后一个** `Router` 句柄被丢弃时析构，
    /// 析构时把 `closed` 置位并唤醒所有阻塞中的收包循环 ——
    /// 此前“丢掉 Router = 资源随之释放”并不成立（收包循环持有 `Arc<Inner>`）。
    _lifetime: Arc<RouterLifetime>,
}

/// Router 的弱句柄：供存储于 `Router` 内部状态的回调反向使用，避免
/// 「回调捕获 `Router` 强引用 → `Inner` 被自己引用 → 永不析构」的环。
///
/// D8-P4：多实例热重启时这个环会把 `UdpHub`（及其 UDP 端口）一起留在进程里，
/// 导致同一实例重启时 `bind udp hub` 失败。
#[derive(Clone)]
pub struct RouterWeak {
    lifetime: Weak<RouterLifetime>,
}

impl RouterWeak {
    /// 升级为临时 `Router` 句柄；最后一个强句柄已释放时返回 `None`。
    pub fn upgrade(&self) -> Option<Router> {
        let lifetime = self.lifetime.upgrade()?;
        let inner = lifetime.inner.upgrade()?;
        Some(Router {
            inner,
            _lifetime: lifetime,
        })
    }
}

/// Router 句柄的寿命守卫（见 [`Router::_lifetime`]）。
struct RouterLifetime {
    inner: Weak<Inner>,
}

impl Drop for RouterLifetime {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            inner.stop_tasks();
        }
    }
}

impl Router {
    /// 构造路由器并启动后台反熵任务，返回 `(Router, 本地交付帧接收端)`。
    ///
    /// 须在 tokio 运行时内调用。`data_rx` 收到的是发往本节点的**完整加密帧**
    /// （32B 头 + 密文，零拷贝 `Bytes`），供上层会话以头部为 AAD 解密；
    /// 中继节点不会收到过境帧。
    pub fn new(
        identity: IdentityKey,
        tunnel: TunnelKey,
    ) -> Result<(Self, mpsc::Receiver<Bytes>), RoutingError> {
        Self::new_with_alias(identity, tunnel, None)
    }

    /// 与 [`Router::new`] 相同，但把本实例的设备名写入签名描述符。
    ///
    /// D8-P4：同一进程可运行多个网络实例，alias 必须由各实例配置注入，
    /// 不能依赖进程级单例。
    pub fn new_with_alias(
        identity: IdentityKey,
        tunnel: TunnelKey,
        alias: Option<String>,
    ) -> Result<(Self, mpsc::Receiver<Bytes>), RoutingError> {
        let mut local_desc = NodeDescriptor::new_with_alias(&identity, &tunnel, alias);
        local_desc.sign(&identity)?;
        let self_id = identity.node_id();
        let gossip = Gossip::new(local_desc)?;
        let (data_tx, data_rx) = mpsc::channel(LOCAL_DELIVERY_CAP);
        let inner = Arc::new(Inner {
            self_id,
            identity,
            gossip: Mutex::new(gossip),
            links: Mutex::new(HashMap::new()),
            last_seen: Mutex::new(HashMap::new()),
            liveness_timeout_ms: AtomicU64::new(0),
            measurements: Mutex::new(HashMap::new()),
            quality: Mutex::new(HashMap::new()),
            tables: ForwardingTables::new(),
            data_tx,
            local_drops: AtomicU64::new(0),
            recompute_count: AtomicU64::new(0),
            local_drop_warn: AtomicU64::new(0),
            counter: AtomicU64::new(0),
            dataplane_enabled: AtomicBool::new(true),
            closed: AtomicBool::new(false),
            maintenance_task: StdMutex::new(None),
            receive_tasks: StdMutex::new(tokio::task::JoinSet::new()),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            link_cancel: ArcSwap::from_pointee(HashMap::new()),
            install_lock: Mutex::new(()),
            ingress: ArcSwap::from_pointee(None),
            ingress_dropped: AtomicU64::new(0),
            send_no_route: AtomicU64::new(0),
            send_link_error: AtomicU64::new(0),
            relay_no_route: AtomicU64::new(0),
            relay_used_cache: AtomicU64::new(0),
            relay_forwarded: AtomicU64::new(0),
            relay_entry: AtomicU64::new(0),
            relay_ttl_dropped: AtomicU64::new(0),
            relay_hops: ArcSwap::from_pointee(HashMap::new()),
            relay_hops_write: StdMutex::new(()),
            send_backup_used: AtomicU64::new(0),
            relay_loop_dropped: AtomicU64::new(0),
            relay_loop_switched: AtomicU64::new(0),
            rx_frames: AtomicU64::new(0),
            rx_handshake: AtomicU64::new(0),
            deliver_dropped: AtomicU64::new(0),
            sent_direct: AtomicU64::new(0),
            sent_via_relay: AtomicU64::new(0),
            sent_direct_handshake: AtomicU64::new(0),
            sent_via_relay_handshake: AtomicU64::new(0),
            path_overrides: ArcSwap::from_pointee(HashMap::new()),
            path_overrides_write: StdMutex::new(()),
            exit_node: RwLock::new(None),
            sticky_links: Mutex::new(HashSet::new()),
            link_cleanup: ArcSwap::from_pointee(None),
            pong_tallies: ArcSwap::from_pointee(HashMap::new()),
            pong_seen: Mutex::new(HashMap::new()),
            loss_windows: Mutex::new(HashMap::new()),
            ping_inflight: StdMutex::new(HashSet::new()),
            power_save: AtomicBool::new(false),
            peer_last_active: StdMutex::new(HashMap::new()),
            udp_probes: Mutex::new(HashMap::new()),
            sync_state: Mutex::new(SyncState::default()),
            gossip_frames_sent: AtomicU64::new(0),
            gossip_bytes_sent: AtomicU64::new(0),
            gossip_digest_matched: AtomicU64::new(0),
            gossip_descriptor_oversized: AtomicU64::new(0),
            gossip_descriptor_dropped: AtomicU64::new(0),
            gossip_fragments_sent: AtomicU64::new(0),
            gossip_fragments_received: AtomicU64::new(0),
            gossip_fragments_reassembled: AtomicU64::new(0),
            gossip_fragments_invalid: AtomicU64::new(0),
            gossip_fragments: Mutex::new(crate::fragment::GossipFragmentAssembler::default()),
            peer_wire_version: RwLock::new(HashMap::new()),
            blocked: ArcSwap::from_pointee(HashSet::new()),
            blocked_write: StdMutex::new(()),
            blocked_frames: AtomicU64::new(0),
            blocked_links: AtomicU64::new(0),
            agent_path: AgentPathTracker::default(),
        });
        // 维护任务只持有 `Weak<Inner>`：最后一个 Router 句柄被丢弃时任务自行退出，
        // 不再出现「Router 已死、维护协程永久空转」的泄漏（盲中继按房间建 Router，
        // 房间驱逐必须能真正释放该协程）。
        let weak = Arc::downgrade(&inner);
        let guard = MaintenanceGuard::new();
        let handle = tokio::spawn(async move {
            let _guard = guard;
            Inner::maintenance(weak).await;
        });
        *inner
            .maintenance_task
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
        let lifetime = Arc::new(RouterLifetime {
            inner: Arc::downgrade(&inner),
        });
        Ok((
            Self {
                inner,
                _lifetime: lifetime,
            },
            data_rx,
        ))
    }

    /// 本节点标识。
    pub fn self_id(&self) -> NodeId {
        self.inner.self_id
    }

    /// PLAT-3：设置普通邻居活性超时（毫秒取整；≤0 忽略，恢复默认 15s）。
    pub fn set_liveness_timeout(&self, timeout: Duration) {
        let ms = timeout.as_millis().min(u64::MAX as u128) as u64;
        self.inner.liveness_timeout_ms.store(ms, Ordering::Relaxed);
    }

    /// 生成不延长生命周期的弱句柄，供内部回调避免强引用环。
    pub fn downgrade(&self) -> RouterWeak {
        RouterWeak {
            lifetime: Arc::downgrade(&self._lifetime),
        }
    }

    /// 停机：中止维护任务、停掉所有收包循环并标记本 Router 不可再发送 / 建链。
    ///
    /// 之前没有这个出口：维护任务持有 `Arc<Inner>`，Router 句柄全部丢弃后它仍
    /// 永久空转（盲中继每驱逐一个房间泄漏一个 200ms tick 的协程，
    /// 见 ISS-P2-09 / AUD-REL-01）。现在：
    ///
    /// - 维护任务被显式中止，且置位 `closed` 使其自然退出路径也立即生效；
    /// - **阻塞在收包上的 `recv_loop` 被唤醒并退出**（否则它们会一直持有
    ///   `Arc<Inner>`，停机后资源并未真正释放）；
    /// - 之后再调用 [`Self::send_frame`] 一律返回 [`RoutingError::Closed`]，
    ///   [`Self::add_link`] / [`Self::replace_link`] 一律返回 [`RoutingError::Closed`]，
    ///   避免「已停机但仍在发帧 / 建链」的幽灵行为。
    ///
    /// 幂等：可重复调用。
    pub fn shutdown(&self) {
        self.inner.stop_tasks();
    }

    /// 服务停机时等待本路由器的收包与维护任务退出，并释放注册的链路。
    /// 外部诊断句柄可以继续存在，不应因此占用监听端口。
    pub async fn shutdown_and_wait(&self) {
        let _install_guard = self.inner.install_lock.lock().await;
        self.shutdown();
        let mut receives = std::mem::take(
            &mut *self
                .inner
                .receive_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        let maintenance = self
            .inner
            .maintenance_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        while receives.join_next().await.is_some() {}
        if let Some(task) = maintenance {
            let _ = task.await;
        }
        self.inner.links.lock().await.clear();
        self.inner.link_cancel.store(Arc::new(HashMap::new()));
    }

    /// 本 Router 是否已停机。
    pub fn is_shutdown(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// 进程内仍在运行的 Router 维护任务数（观测 / 回归断言）。
    ///
    /// 正常情况下：每个存活的 Router 恰好对应 1 个维护任务。
    pub fn live_maintenance_tasks() -> usize {
        MAINTENANCE_TASKS.load(Ordering::SeqCst)
    }

    /// 进程内仍在运行的 **收包循环**（`recv_loop`）数（观测 / 回归断言）。
    ///
    /// 与 [`Self::live_maintenance_tasks`] 分开看：维护任务归零**不等于**
    /// 资源全部回收（收包循环可能仍阻塞在 `link.recv()` 上并持有 `Arc<Inner>`）。
    pub fn live_receive_loops() -> usize {
        RECV_LOOPS.load(Ordering::SeqCst)
    }

    /// H2：向该对端发控制帧应使用的线速版本（已经由入站帧学到就用它，未知按当前版本）。
    pub fn wire_version(&self, dst: NodeId) -> u8 {
        self.inner.wire_version(dst)
    }

    /// 迭代 1：启用 / 暂停业务数据面。
    ///
    /// 只拦截业务帧（`Data` / `AgentRpcStream`），不拦截控制帧；这样控制 API
    /// 与拓扑活性保持可用，用户可以从同一页面重新启动。
    pub fn set_dataplane_enabled(&self, enabled: bool) {
        self.inner
            .dataplane_enabled
            .store(enabled, Ordering::SeqCst);
    }

    /// 业务数据面当前是否启用。
    pub fn dataplane_enabled(&self) -> bool {
        self.inner.dataplane_enabled.load(Ordering::SeqCst)
    }

    /// 数据面只读转发表（无锁 ArcSwap）。
    pub fn tables(&self) -> &ForwardingTables {
        &self.inner.tables
    }

    /// 当前邻居链路数。
    pub async fn link_count(&self) -> usize {
        self.inner.links.lock().await.len()
    }

    /// 当前邻居链路快照（用于 Core 事件源检测 peer 上下线）。
    pub async fn link_ids(&self) -> Vec<NodeId> {
        self.inner.links.lock().await.keys().copied().collect()
    }

    /// 该邻居当前链路的真实对端地址（直连 / 中继腿的 socket 地址）。
    ///
    /// 入站发现用它判断「被拒绝的新链路」是否与现存链路同址：同址说明
    /// 这只是重复帧，不能 `UdpHub::forget`，否则会拆掉正在用的收包通道。
    pub async fn link_addr(&self, peer: NodeId) -> Option<SocketAddr> {
        let link = self.inner.links.lock().await.get(&peer).cloned();
        link.and_then(|l| l.peer_addr())
    }

    /// P1.5b：该邻居当前的链路是否为「经中继的只出腿」。
    ///
    /// `next_hop == peer` 在两种链路类型下都成立，但只有直连才算 `direct`、才不需要再打洞。
    pub async fn is_relayed_link(&self, peer: NodeId) -> bool {
        // P1.5b：按**当前链路状态**判，而不是建链时的快照 ——
        // 双入口链路会在「直连新鲜 / 直连静默回落中继」之间动态切换。
        let link = self.inner.links.lock().await.get(&peer).cloned();
        match link {
            Some(l) => l.is_relayed(),
            None => false,
        }
    }

    /// 到某对端的直连模式标签：`UDP` / `UDP6` / `TCP` / `TCP6` / `WSS`(/`WSS6`)。
    ///
    /// 只描述**真实直连链路**的底层传输（协议 + 对端地址族）：链路为中继腿
    /// （含双入口已降级中继）或测试/内存链路时返回 `None`，前端不得虚构。
    /// 地址族取链路报告的对端地址（双入口 HubLink 优先直连地址）。
    pub async fn peer_direct_mode(&self, peer: NodeId) -> Option<String> {
        let link = self.inner.links.lock().await.get(&peer).cloned()?;
        if link.is_relayed() {
            return None;
        }
        let base = match link.transport_kind() {
            mobihop_transport::LinkTransportKind::Udp => "UDP",
            mobihop_transport::LinkTransportKind::Tcp => "TCP",
            mobihop_transport::LinkTransportKind::Ws => "WSS",
            mobihop_transport::LinkTransportKind::Other => return None,
        };
        let v6 = matches!(link.peer_addr(), Some(std::net::SocketAddr::V6(_)));
        Some(if v6 {
            format!("{base}6")
        } else {
            base.to_string()
        })
    }

    /// 是否已有到某节点的链路（入站发现去重用）。
    pub async fn has_link(&self, peer: NodeId) -> bool {
        self.inner.links.lock().await.contains_key(&peer)
    }

    /// 观察真实安装对象。需要据此换链时用 `install_link_if` 再验同一对象。
    pub async fn current_link(&self, peer: NodeId) -> Option<Arc<dyn PeerLink>> {
        self.inner.links.lock().await.get(&peer).cloned()
    }

    /// 当前有链路的对端集合（选路覆盖过滤 / 诊断用）。
    pub async fn linked_peers(&self) -> Vec<NodeId> {
        self.inner.links.lock().await.keys().copied().collect()
    }

    /// 当前**有效**下一跳（Path Manager 覆盖优先，否则 Dijkstra 转发表）。
    ///
    /// 与 [`crate::table::ForwardingTables::next_hop`] 的区别是它含覆盖；
    /// 数据面实际就是走这个值，诊断/回归应以它为准。
    pub async fn next_hop(&self, dst: NodeId) -> Option<NodeId> {
        self.inner.next_hop(dst).await
    }

    /// 把配置声明的中继链路标记为粘性：通用对端活性超时不得摘除它。
    ///
    /// 中继没有业务流量时链路天然静默；其健康由 `RelaySessionState` 的心跳
    /// 无应答计数判定。配置中继的中继会话仍会按 `StaleSession` 重建。
    pub async fn mark_link_sticky(&self, peer: NodeId) {
        self.inner.sticky_links.lock().await.insert(peer);
    }

    /// 当前 LSDB 已知节点数（状态观测）。
    pub async fn known_nodes(&self) -> usize {
        self.inner.gossip.lock().await.lsdb().len()
    }

    /// 查询某节点的签名描述符（会话握手取隧道公钥用）。
    pub async fn descriptor(&self, id: NodeId) -> Option<NodeDescriptor> {
        if self.inner.is_blocked(id) {
            return None;
        }
        self.inner.gossip.lock().await.lsdb().get(id).cloned()
    }

    /// 全量描述符快照（状态观测 / CLI peers）。
    ///
    /// N3：已被本机拒绝的对端不会出现在这里 —— 对上层而言它已经从网络里消失。
    pub async fn descriptors(&self) -> Vec<NodeDescriptor> {
        let blocked = self.inner.blocked_snapshot();
        self.inner
            .gossip
            .lock()
            .await
            .snapshot()
            .into_iter()
            .filter(|d| !blocked.contains(&d.node_id))
            .collect()
    }

    // ---- N3：临时协助结束后的「只断这一台」 ----

    /// 拒绝来自 / 发往某对端的后续通信（幂等）。
    ///
    /// 只影响本机：不再与它建链、不再解码它的帧、不再转发它的描述符；
    /// 与密码学撤销无关（要全局撤销必须轮换网络密钥）。
    pub fn block_peer(&self, id: NodeId) {
        if id == self.inner.self_id {
            return; // 拒绝自己不构成任何策略，避免状态页出现“本机已断”的误导。
        }
        self.inner.update_blocked(|blocked| blocked.insert(id));
    }

    /// 解除拒绝；返回是否确实存在该条记录。
    pub fn unblock_peer(&self, id: NodeId) -> bool {
        self.inner.update_blocked(|blocked| blocked.remove(&id))
    }

    /// 某对端当前是否被本机拒绝。
    pub fn is_peer_blocked(&self, id: NodeId) -> bool {
        self.inner.is_blocked(id)
    }

    /// 当前被拒绝的对端（按 node_id 排序，状态页 / 回归断言用）。
    pub fn blocked_peers(&self) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self.inner.blocked_snapshot().into_iter().collect();
        out.sort();
        out
    }

    /// 被拒绝的入站帧数与建链尝试数（诊断用，不含载荷）。
    pub fn denied_peer(&self) -> (u64, u64) {
        (
            self.inner.blocked_frames.load(Ordering::Relaxed),
            self.inner.blocked_links.load(Ordering::Relaxed),
        )
    }

    /// 彻底摘除一个对端：链路、活跃时间、实测状态、LSDB 描述符、转发表与虚拟 IP。
    ///
    /// 返回是否确实移除了链路或描述符（重复调用 / 从未见过的节点返回 false）。
    /// 与 [`Self::block_peer`] 组合使用：先拒绝再摘除，才能挡住下一帧 / 下一次握手。
    pub async fn evict(&self, id: NodeId) -> bool {
        if id == self.inner.self_id {
            return false;
        }
        let mut removed = false;
        let link = {
            let _install_guard = self.inner.install_lock.lock().await;
            let link = self.inner.links.lock().await.remove(&id);
            if link.is_some() {
                removed = true;
            }
            // 取消通知是无锁快照（写者都在 `install_lock` 内串行），按值 COW 摘除。
            let cancels = self.inner.link_cancel.load();
            if let Some(cancel) = cancels.get(&id).cloned() {
                cancel.notify_one();
                let mut next = (**cancels).clone();
                next.remove(&id);
                self.inner.link_cancel.store(Arc::new(next));
            }
            self.inner.last_seen.lock().await.remove(&id);
            // 摘除链路时一并取消配置中继的 sticky 豁免：否则旧链路的 sticky 标记会
            // 永久阻止活性摘除，对端重启/卸载后无法重建或升级直连。
            self.inner.sticky_links.lock().await.remove(&id);
            self.inner.pong_seen.lock().await.remove(&id);
            self.inner.measurements.lock().await.remove(&id);
            self.inner.quality.lock().await.remove(&id);
            self.inner.loss_windows.lock().await.remove(&id);
            self.inner
                .ping_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            self.inner
                .peer_last_active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            self.inner.udp_probes.lock().await.remove(&id);
            // 路径覆盖若还指着它，下一次发送会直接落到“已摘除”的邻居上。
            self.inner.remove_path_override(id);
            self.inner
                .peer_wire_version
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            // P2.7：Pong 计数是 ArcSwap 快照，按值重建（不持有旧快照迭代）。
            let tallies = self.inner.pong_tallies.load_full();
            if tallies.contains_key(&id) {
                let mut next = (*tallies).clone();
                next.remove(&id);
                self.inner.pong_tallies.store(Arc::new(next));
            }
            link
        };

        if let Some(link) = &link {
            if let Some(addr) = link.peer_addr() {
                let cleanup = self.inner.link_cleanup.load_full();
                if let Some(f) = cleanup.as_ref() {
                    f(id, addr);
                }
            }
        }
        // 从 LSDB 摘除并重算：转发表与虚拟 IP 表由 LSDB 派生，不会留下“幽灵主机”。
        {
            let mut gossip = self.inner.gossip.lock().await;
            if gossip.remove(id) {
                removed = true;
                gossip.recompute(&self.inner.tables);
                self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Ok(snapshot) = self.inner.sync_neighbors().await {
            self.inner.flood(snapshot, None).await;
        }
        removed
    }

    /// 切换网络身份（激活/禁用档案）时清空所有旧网络的运行态：
    /// 链路、sticky 标记、邻居实测、中继下一跳缓存、他人 LSDB 描述符与转发
    /// 表。保留本机身份与配置；seed/中继链路由自愈循环按新配置重建。
    pub async fn reset_network_state(&self) {
        let mut ids: std::collections::HashSet<NodeId> = {
            let links = self.inner.links.lock().await;
            links.keys().copied().collect()
        };
        {
            let gossip = self.inner.gossip.lock().await;
            for desc in gossip.snapshot() {
                if desc.node_id != self.inner.self_id {
                    ids.insert(desc.node_id);
                }
            }
        }
        for id in ids {
            self.evict(id).await;
        }
        self.inner.sticky_links.lock().await.clear();
        self.inner.relay_hops.store(Arc::new(HashMap::new()));
        *self.inner.sync_state.lock().await = SyncState::default();
        self.inner.loss_windows.lock().await.clear();
        self.inner
            .ping_inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.inner
            .peer_last_active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.inner.udp_probes.lock().await.clear();
        self.inner.pong_seen.lock().await.clear();
        self.inner.replace_path_overrides(HashMap::new());
        {
            let gossip = self.inner.gossip.lock().await;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(snapshot) = self.inner.sync_neighbors().await {
            self.inner.flood(snapshot, None).await;
        }
    }

    // ---- P2.7 本机实测只读旁路 ----
    //
    // 纪律：以下接口**只读**，不改动 `measurements` 的写入管线，也不触碰
    // `sync_neighbors()` 的 Gossip 行为（其它节点依赖本机描述符里的邻居声明）。
    // `measurements[peer]` = 本机 Ping/Pong 实测 RTT（本机怎么看对端）；
    // 描述符里的 `NeighborEntry` = 对端声明的测量（对端怎么看我们），方向相反。

    /// 本机**实测**的每邻居 RTT 快照（ms）。
    ///
    /// 纯增量只读旁路：返回 `measurements` 的克隆，不改变其语义。
    /// 供 `peers.rtt_ms` / 状态聚合 / PathManager 实测闭环使用。
    pub async fn measured_rtts(&self) -> HashMap<NodeId, u32> {
        self.inner.measurements.lock().await.clone()
    }

    /// 本机**实测**到某邻居的 RTT（ms）；无实测样本返回 `None`。
    pub async fn measured_rtt(&self, peer: NodeId) -> Option<u32> {
        self.inner.measurements.lock().await.get(&peer).copied()
    }

    /// 本机**实测**到某邻居的丢包率 `[0,1]`（滑动窗口，见 [`LossWindow`]）。
    ///
    /// **样本不足时返回 `0.0` 并如实标注**（不误报丢包）；调用方可用
    /// [`Self::loss_samples`] 判断样本是否可信。无该邻居窗口时同样返回 `0.0`。
    pub async fn measured_loss(&self, peer: NodeId) -> f64 {
        self.inner
            .loss_windows
            .lock()
            .await
            .get(&peer)
            .map(LossWindow::loss_rate)
            .unwrap_or(0.0)
    }

    /// 该邻居丢包率滑动窗口内的有效 Ping/Pong 样本数（判断实测是否可信）。
    pub async fn loss_samples(&self, peer: NodeId) -> u32 {
        self.inner
            .loss_windows
            .lock()
            .await
            .get(&peer)
            .map(LossWindow::samples)
            .unwrap_or(0)
    }

    /// P4.1：UDP 探针实测丢包率（WSS 降级期使用）。
    pub async fn measured_udp_loss(&self, peer: NodeId) -> f64 {
        self.udp_probe_quality(peer).await.0
    }

    /// P4.1：UDP 探针样本数。
    pub async fn udp_probe_samples(&self, peer: NodeId) -> u32 {
        self.udp_probe_quality(peer).await.1
    }

    /// P4.1：UDP 探针最近 RTT。
    pub async fn measured_udp_rtt(&self, peer: NodeId) -> Option<u32> {
        self.udp_probe_quality(peer).await.2
    }

    /// 同一时间点的丢包、已结算样本数和最近发送的已应答探针 RTT。
    pub async fn udp_probe_quality(&self, peer: NodeId) -> (f64, u32, Option<u32>) {
        self.inner
            .udp_probes
            .lock()
            .await
            .get(&peer)
            .map(|w| w.quality(Instant::now()))
            .unwrap_or_default()
    }

    /// P4.1：登记「已向某邻居发出一个 UDP 探针」。
    ///
    /// 兼容自行构帧的旧调用方（应答按顺序匹配）。节点用 [`Self::prepare_udp_probe`] 精确匹配回显。
    pub async fn note_udp_probe_sent(&self, peer: NodeId) {
        if let Some(w) = self.inner.udp_probes.lock().await.get_mut(&peer) {
            w.sent(None, Instant::now());
        }
    }

    /// 先登记再发送；线速载荷仍为可原样回显的 Ping。没有链路时不创建计数项。
    pub async fn prepare_udp_probe(&self, peer: NodeId) -> Option<Bytes> {
        let ping = Ping {
            nonce: self.inner.counter.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: monotonic_ms(),
        };
        let payload = encode_msg(&ping).ok()?;
        let header = Header::new(
            MessageType::UdpProbe,
            self.self_id(),
            peer,
            0,
            payload.len() as u16,
        )
        .with_version(self.wire_version(peer))
        .with_flags(Flags::empty().with_ack_req(true));
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        encode_frame(&header, &payload, &mut frame).ok()?;
        self.inner
            .udp_probes
            .lock()
            .await
            .get_mut(&peer)?
            .sent(Some((ping.nonce, ping.timestamp_ms)), Instant::now());
        Some(Bytes::from(frame))
    }

    /// 全体**当前活跃邻居**的实测质量快照（一次调用取齐 rtt / loss / samples）。
    ///
    /// 键集合取自 `loss_windows`（在 `remove_peer` 时清理），故不含已摘除链路的
    /// 陈旧 RTT 条目；供节点侧选路闭环与状态聚合使用。
    pub async fn link_qualities(&self) -> HashMap<NodeId, LinkQuality> {
        let rtts = self.inner.measurements.lock().await.clone();
        let windows = self.inner.loss_windows.lock().await;
        windows
            .iter()
            .map(|(id, w)| {
                (
                    *id,
                    LinkQuality {
                        rtt_ms: rtts.get(id).copied().unwrap_or(0),
                        loss_rate: w.loss_rate(),
                        samples: w.samples(),
                    },
                )
            })
            .collect()
    }

    /// Phase 3：设置省电模式（移动后台 / Doze 时拉长空闲 Ping 周期，业务流量到来即刻恢复）。
    pub fn set_power_save(&self, enabled: bool) {
        self.inner.power_save.store(enabled, Ordering::Relaxed);
    }

    /// Phase 3：读取当前是否处于省电模式。
    pub fn is_power_save(&self) -> bool {
        self.inner.power_save.load(Ordering::Relaxed)
    }

    /// Phase 3：标记对端有业务流量（立即退出空闲探测降频）。
    pub fn mark_peer_active(&self, peer: NodeId) {
        self.mark_peer_active_at(peer, monotonic_ms());
    }

    /// Phase 3：以指定单调毫秒时间戳标记对端活跃。
    pub fn mark_peer_active_at(&self, peer: NodeId, now_ms: u64) {
        self.inner
            .peer_last_active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer, now_ms);
    }

    /// Phase 3：记录对端近期观测到的有效吞吐（bps，用于高吞吐选路偏好）。
    pub async fn record_peer_goodput(&self, peer: NodeId, goodput_bps: u64) {
        let mut quality = self.inner.quality.lock().await;
        quality.entry(peer).or_default().goodput_bps = goodput_bps;
    }

    /// Phase 3：全体活跃邻居的统一 QoS 快照（min / ewma / p95 / jitter / loss / age / goodput）。
    pub async fn link_qos_snapshots(&self) -> HashMap<NodeId, LinkQosSnapshot> {
        let now_ms = monotonic_ms();
        let quality = self.inner.quality.lock().await.clone();
        let windows = self.inner.loss_windows.lock().await;
        windows
            .iter()
            .map(|(id, w)| {
                let q = quality.get(id).copied().unwrap_or_default();
                let age_ms = if q.last_sample_ms > 0 {
                    now_ms.saturating_sub(q.last_sample_ms)
                } else {
                    0
                };
                (
                    *id,
                    LinkQosSnapshot {
                        rtt_min_ms: q.rtt_min,
                        rtt_ewma_ms: q.rtt_ewma,
                        rtt_p95_ms: q.rtt_p95(),
                        jitter_ms: q.jitter,
                        loss_rate: w.loss_rate(),
                        samples: w.samples().min(q.samples.max(w.samples())),
                        age_ms,
                        goodput_bps: q.goodput_bps,
                    },
                )
            })
            .collect()
    }

    /// 设置本节点虚拟 IP：更新描述符、重签、重算转发表并扩散。
    pub async fn set_virtual_ips(
        &self,
        ipv4: Option<std::net::Ipv4Addr>,
        ipv6: Option<std::net::Ipv6Addr>,
    ) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_virtual_ips(ipv4, ipv6, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// 宣告本机代理的子网 CIDR（M5）：更新签名描述符、置 `CAP_SUBNET_GATEWAY`、
    /// 重算 LPM 转发表并向全网扩散。其他节点据此把落在该 CIDR 的流量路由到本节点。
    pub async fn advertise_subnets(&self, cidrs: Vec<IpNet>) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_subnet_cidrs(cidrs, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// Harmony H1：声明/撤销本机的智能体能力宣告，并向全网扩散。
    ///
    /// 能力宣告写入**签名描述符**（纳入 Ed25519 签名基线）⇒ 篡改会被验签拒绝。
    /// 传 `None` 表示撤销宣告。
    pub async fn set_agent_capabilities(
        &self,
        capabilities: Option<AgentCapabilityDescriptor>,
    ) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_agent_capabilities(capabilities, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// P5.1 修复：本机描述符当前 `seq`（节点侧用于持久化，重启后作为下限）。
    pub async fn local_descriptor_seq(&self) -> u64 {
        self.inner.gossip.lock().await.local_seq()
    }

    /// P5.1 修复：启动时把本机 `seq` 抬到持久化旧值之上并扩散。
    ///
    /// 不这样做的话，重启后 `seq` 从 0 重来，邻居会把它当陈旧描述符丢弃，
    /// 导致「重启后改的标签/别名/能力宣告」永远不生效（真机复测发现）。
    pub async fn seed_local_seq(&self, floor: u64) -> Result<u64, RoutingError> {
        let (seq, snapshot) = {
            let mut gossip = self.inner.gossip.lock().await;
            let seq = gossip.seed_seq_floor(floor, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            (seq, gossip.snapshot())
        };
        self.inner.flood(snapshot, None).await;
        Ok(seq)
    }

    /// P5.1：声明本机标签并向全网扩散（标签写入签名描述符，纳入 Ed25519 签名基线）。
    pub async fn set_tags(&self, tags: Vec<String>) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_tags(tags, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// 宣告本机激活档案的图标与配色并向全网扩散。
    pub async fn set_profile_appearance(
        &self,
        icon: Option<&str>,
        color: Option<&str>,
    ) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_profile_appearance(icon, color, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// P1：声明本机 NAT 画像并向全网扩散（纳入签名基线）。
    pub async fn set_nat_profile(
        &self,
        profile: Option<crate::descriptor::NatProfile>,
    ) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_nat_profile(profile, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// R8-P1：宣告本机同网共享的脱敏中继摘要并向全网扩散（防重复部署，零凭据）。
    pub async fn set_announced_relays(
        &self,
        relays: Vec<crate::descriptor::SharedRelaySummary>,
    ) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_announced_relays(relays, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// P1：某节点的 NAT 画像（`None` = 未宣告/不在 LSDB）。
    pub async fn nat_profile_of(&self, id: NodeId) -> Option<crate::descriptor::NatProfile> {
        self.inner
            .gossip
            .lock()
            .await
            .lsdb()
            .get(id)
            .and_then(|d| d.nat_profile.clone())
    }

    /// Harmony H1：全网**已宣告**智能体能力的节点（`(node_id, 能力宣告)` 对）。
    ///
    /// 未宣告能力的节点**不出现**在结果中（综合开发计划 §6.4）。
    /// 结果按 `node_id` 排序，保证聚合顺序稳定可复现。
    pub async fn agent_capabilities(&self) -> Vec<(NodeId, AgentCapabilityDescriptor)> {
        let gossip = self.inner.gossip.lock().await;
        gossip
            .lsdb()
            .all_agent_capabilities()
            .into_iter()
            .map(|(id, c)| (id, c.clone()))
            .collect()
    }

    /// Harmony H1：某节点的智能体能力宣告（`None` = 未宣告或不在 LSDB 中）。
    pub async fn agent_capabilities_of(&self, id: NodeId) -> Option<AgentCapabilityDescriptor> {
        let gossip = self.inner.gossip.lock().await;
        gossip.lsdb().agent_capabilities(id).cloned()
    }

    /// 当前虚拟 IP / 子网转发表快照（按前缀长度降序，M5 `mobihop routes` 用）。
    pub fn routes(&self) -> Vec<(IpNet, NodeId)> {
        self.inner.tables.virtual_ip_table().sorted_entries()
    }

    /// 追加本地能力位并向全网扩散（M6 专用中继发布 `CAP_RELAY`、Exit Node 发布
    /// `CAP_EXIT_NODE`）。能力位写入签名描述符，篡改会被验签拒绝。
    pub async fn set_capabilities(&self, capabilities: u32) -> Result<(), RoutingError> {
        let snapshot = {
            let mut gossip = self.inner.gossip.lock().await;
            gossip.set_capabilities(capabilities, &self.inner.identity)?;
            gossip.recompute(&self.inner.tables);
            self.inner.recompute_count.fetch_add(1, Ordering::Relaxed);
            gossip.snapshot()
        };
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    // ---- M6 生产接线接口 ----

    /// 设置入站准入钩子（专用中继必须「先准入再转发」，否则会退化为开放 UDP 代理）。
    pub fn set_ingress_filter(&self, filter: Arc<dyn IngressFilter>) {
        self.inner.ingress.store(Arc::new(Some(filter)));
    }

    /// 清除准入钩子（恢复全放行）。
    pub fn clear_ingress_filter(&self) {
        self.inner.ingress.store(Arc::new(None));
    }

    /// P2.10：发送通道选择 `(直连, 经中继)`。
    pub fn link_selection_counters(&self) -> (u64, u64) {
        (
            self.inner.sent_direct.load(Ordering::Relaxed),
            self.inner.sent_via_relay.load(Ordering::Relaxed),
        )
    }

    /// P2.10b：**Handshake 帧**的发送通道 `(直连, 经中继)`。
    ///
    /// 与 [`Self::link_selection_counters`] 的区别只在筛选：这里只统计
    /// `MessageType::Handshake`（Init / Reply / KeyMaterial），因此不会被
    /// 发往中继节点自身的 `RelayMgmt` 控制帧污染。
    pub fn handshake_channel_counters(&self) -> (u64, u64) {
        (
            self.inner.sent_direct_handshake.load(Ordering::Relaxed),
            self.inner.sent_via_relay_handshake.load(Ordering::Relaxed),
        )
    }

    /// P2.10：入站观测 `(解码成功帧数, 其中 Handshake 帧数, 本地交付失败数)`。
    pub fn rx_counters(&self) -> (u64, u64, u64) {
        (
            self.inner.rx_frames.load(Ordering::Relaxed),
            self.inner.rx_handshake.load(Ordering::Relaxed),
            self.inner.deliver_dropped.load(Ordering::Relaxed),
        )
    }
    /// P2.10：中继入口/提前返回计数 `(relay_frame 调用, TTL 丢弃)`。
    pub fn relay_entry_counters(&self) -> (u64, u64) {
        (
            self.inner.relay_entry.load(Ordering::Relaxed),
            self.inner.relay_ttl_dropped.load(Ordering::Relaxed),
        )
    }

    /// D-P2-06：智能体通道（`0x07 AgentRpcStream`）独立路径遥测快照。
    pub fn agent_path_snapshot(&self) -> AgentPathSnapshot {
        self.inner.agent_path.snapshot()
    }

    /// D-P2-06：查询某对端最近一次观测到的智能体通道承载路径。
    pub fn peer_agent_path_tier(&self, peer: NodeId) -> Option<String> {
        self.inner.agent_path.peer_tier(peer)
    }

    /// D-P2-06：记录一次智能体 RPC 超时 / 数据流退化事件。
    pub fn record_agent_timeout(&self, peer: NodeId, reason: impl Into<String>) {
        self.inner.agent_path.record_timeout(peer, reason.into());
    }

    /// D-P2-06：记录一次智能体 RPC 调用成功（解除退化态，保留历史累计计数）。
    pub fn record_agent_success(&self, peer: NodeId) {
        self.inner.agent_path.record_success(peer);
    }

    /// P2.10：中继转发计数 `(无下一跳丢弃, 缓存兜底救回, 实际转发尝试)`。
    pub fn relay_counters(&self) -> (u64, u64, u64) {
        (
            self.inner.relay_no_route.load(Ordering::Relaxed),
            self.inner.relay_used_cache.load(Ordering::Relaxed),
            self.inner.relay_forwarded.load(Ordering::Relaxed),
        )
    }

    /// P2.9：发送失败计数 `(无路由, 链路错误)`。
    ///
    /// 背景：`send_frame` 的 `NoRoute` 与 `send_to` 的链路错误此前**静默丢弃**，
    /// 真机排障时只能看到「握手超时 / TX=0」而无从判断原因（P2.6b 用 strace+tcpdump 才定位）。
    pub fn send_error_counters(&self) -> (u64, u64) {
        (
            self.inner.send_no_route.load(Ordering::Relaxed),
            self.inner.send_link_error.load(Ordering::Relaxed),
        )
    }

    /// H3-1：`(主用失败改备用成功, 水平分割改道, 水平分割丢弃)`。
    pub fn h3_counters(&self) -> (u64, u64, u64) {
        (
            self.inner.send_backup_used.load(Ordering::Relaxed),
            self.inner.relay_loop_switched.load(Ordering::Relaxed),
            self.inner.relay_loop_dropped.load(Ordering::Relaxed),
        )
    }

    /// 被准入钩子丢弃的帧计数（观测 / 审计）。
    pub fn ingress_dropped(&self) -> u64 {
        self.inner.ingress_dropped.load(Ordering::Relaxed)
    }

    /// 应用 Path Manager 的选路覆盖（`DstNodeId → 指定下一跳`）；空 map 表示清除。
    /// 覆盖优先于 Dijkstra 转发表，且在 Gossip 重算后依然保持。
    pub async fn set_path_overrides(&self, overrides: HashMap<NodeId, NodeId>) {
        self.inner.replace_path_overrides(overrides);
    }

    /// H0-3：本地投递通道满而丢弃的帧数（累计）。
    pub fn local_drops(&self) -> u64 {
        self.inner.local_drops.load(Ordering::Relaxed)
    }

    /// Phase 0：LSDB → 转发表重算次数（观测与静止零重算回归断言用）。
    pub fn recompute_count(&self) -> u64 {
        self.inner.recompute_count.load(Ordering::Relaxed)
    }

    /// H0-5：Gossip 成功发出的帧数（分片后每帧计 1）。
    pub fn gossip_frames_sent(&self) -> u64 {
        self.inner.gossip_frames_sent.load(Ordering::Relaxed)
    }

    /// Phase 5A：Gossip 累计发送载荷字节数。
    pub fn gossip_bytes_sent(&self) -> u64 {
        self.inner.gossip_bytes_sent.load(Ordering::Relaxed)
    }

    /// Phase 5A：Digest-First 反熵摘要一致、跳过快照传输的累计次数。
    pub fn gossip_digest_matched(&self) -> u64 {
        self.inner.gossip_digest_matched.load(Ordering::Relaxed)
    }

    /// Phase 5A：主动发送一次 Digest-First 周期反熵探针（测试与维护循环共用）。
    pub async fn send_digest_anti_entropy(&self) {
        self.inner.send_digest_anti_entropy().await;
    }

    /// H0-5：单条描述符序列化后超过 `MAX_FRAME`、无法放入任何帧而保留到下一轮的次数。
    pub fn gossip_descriptor_oversized(&self) -> u64 {
        self.inner
            .gossip_descriptor_oversized
            .load(Ordering::Relaxed)
    }

    /// 超大描述符被**整条丢弃**的次数（正常应为 0：改走跨帧分片）。
    pub fn gossip_descriptor_dropped(&self) -> u64 {
        self.inner.gossip_descriptor_dropped.load(Ordering::Relaxed)
    }

    /// 已发出的分片帧数。
    pub fn gossip_fragments_sent(&self) -> u64 {
        self.inner.gossip_fragments_sent.load(Ordering::Relaxed)
    }

    /// 已收到的分片帧数。
    pub fn gossip_fragments_received(&self) -> u64 {
        self.inner.gossip_fragments_received.load(Ordering::Relaxed)
    }

    /// 重组成功并进入 LSDB 的描述符数。
    pub fn gossip_fragments_reassembled(&self) -> u64 {
        self.inner
            .gossip_fragments_reassembled
            .load(Ordering::Relaxed)
    }

    /// 非法 / 重组失败的分片数。
    pub fn gossip_fragments_invalid(&self) -> u64 {
        self.inner.gossip_fragments_invalid.load(Ordering::Relaxed)
    }

    /// **可观测性入口**：记录一条「装不进单帧」的描述符。
    ///
    /// 记下总字节数、各字段字节数与最大字段名，并计数 + 告警：
    /// 这样下次再出现「节点反复重启才能连通」时，能一眼看出**是谁**、
    /// **哪个字段**把单帧撑爆的（而不是只看到一句「已跳过」）。
    pub fn note_oversized_descriptor(&self, desc: &NodeDescriptor, context: &str) {
        self.inner.note_oversized_descriptor(desc, context)
    }

    /// H0-5 测试/外部入口：直接向指定邻居发送一批描述符（按字节预算分片）。
    pub async fn send_snapshot_to(&self, peer: NodeId, descriptors: Vec<NodeDescriptor>) {
        self.inner.send_snapshot_to(peer, descriptors).await
    }

    pub async fn path_overrides_len(&self) -> usize {
        self.inner.path_overrides.load().len()
    }

    /// 设置 / 清除 Exit Node（非 mesh 目的的默认出口节点）。
    pub fn set_exit_node(&self, exit: Option<NodeId>) {
        *self
            .inner
            .exit_node
            .write()
            .unwrap_or_else(|e| e.into_inner()) = exit;
    }

    pub fn exit_node(&self) -> Option<NodeId> {
        *self
            .inner
            .exit_node
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// 注册链路失效时的传输层清理回调（`(peer_id, peer_addr)`）。
    ///
    /// 由 node 侧注册为 `UdpHub::forget`；避免对端重新上线后首帧被投进死链路。
    pub fn set_link_cleanup(&self, cleanup: LinkCleanupFn) {
        self.inner.link_cleanup.store(Arc::new(Some(cleanup)));
    }

    /// 解析目的 IP：mesh 内按 LPM；未命中且配置了 Exit Node 时导向出口节点。
    pub fn resolve_or_exit(&self, addr: IpAddr) -> Option<NodeId> {
        self.inner
            .tables
            .resolve_ip(addr)
            .or_else(|| self.exit_node())
    }

    /// 添加到对端的链路：启动收发循环、更新本地邻居声明并扩散拓扑。
    ///
    /// 若该对端已有链路，会自动让旧 `recv_loop` 退出（epoch 变更通知），不产生双循环。
    pub async fn add_link(
        &self,
        peer: NodeId,
        link: Arc<dyn PeerLink>,
    ) -> Result<(), RoutingError> {
        self.install_link_if(peer, link, |_| Some(())).await?;
        Ok(())
    }

    /// 原子「**仅当不存在时**建链」。
    ///
    /// 与「先 [`Self::has_link`] 再 [`Self::replace_link`]」的区别：检查与安装
    /// 发生在**同一个 per-router 安装序列**内（`install_lock` 串行化），
    /// 不会与并发的换链互相覆盖（预检查 + 替换会把别人刚装上的链路顶掉）。
    ///
    /// 返回值：
    /// - `Ok(true)`：本次安装了新链路；
    /// - `Ok(false)`：该对端**已有**链路，本次**未安装**，既有链路保持不变。
    ///
    /// 典型用途：入站 WSS 连接**不抢占**已存在的 UDP 链路（反之亦然）。
    pub async fn try_add_link(
        &self,
        peer: NodeId,
        link: Arc<dyn PeerLink>,
    ) -> Result<bool, RoutingError> {
        self.install_link_if(peer, link, |current| current.is_none().then_some(()))
            .await
    }

    /// M4：替换到某对端的链路（中继→直连升级）。
    ///
    /// 与 [`Self::add_link`] 语义一致：通知旧接收任务退出，迟到的关闭通知不能删除替换链路。
    pub async fn replace_link(
        &self,
        peer: NodeId,
        link: Arc<dyn PeerLink>,
    ) -> Result<(), RoutingError> {
        self.add_link(peer, link).await
    }

    /// 在安装序列内检查实际旧链路；`None` 保留原链路，`Some(guard)` 在该守卫
    /// 释放前完成换链。判据同步执行，不在任何 `.await` 或网络 I/O 上持业务锁。
    pub async fn install_link_if<G>(
        &self,
        peer: NodeId,
        link: Arc<dyn PeerLink>,
        admit: impl FnOnce(Option<&Arc<dyn PeerLink>>) -> Option<G>,
    ) -> Result<bool, RoutingError> {
        if !self.stage_link_if(peer, link, admit).await? {
            return Ok(false);
        }
        self.publish_link_change().await?;
        Ok(true)
    }

    /// 只完成本地条件安装，不等待网络。握手端可在确认准入后开放收发、再发布拓扑。
    pub async fn stage_link_if<G>(
        &self,
        peer: NodeId,
        link: Arc<dyn PeerLink>,
        admit: impl FnOnce(Option<&Arc<dyn PeerLink>>) -> Option<G>,
    ) -> Result<bool, RoutingError> {
        self.stage_link_with(peer, |current| Some((link, admit(current)?)))
            .await
    }

    /// 条件和传输通道的构造都在同一安装点，拒绝时不会先拆掉 UDP 通道。
    pub async fn stage_link_with<G>(
        &self,
        peer: NodeId,
        build: impl FnOnce(Option<&Arc<dyn PeerLink>>) -> Option<(Arc<dyn PeerLink>, G)>,
    ) -> Result<bool, RoutingError> {
        if self.inner.closed.load(Ordering::SeqCst) {
            // 已停机：不得再建链（否则又是一个永不退出的收包循环）。
            return Err(RoutingError::Closed);
        }
        // N3：被拒绝的对端不能再建链（否则它的握手会重新打开一条链路）。
        if self.inner.is_blocked(peer) {
            self.inner.blocked_links.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        // 建链与摘链共用一个临界区；不在锁内向网络发送 Gossip。
        let install_guard = self.inner.install_lock.lock().await;
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(RoutingError::Closed);
        }
        // 换链取消：唤醒旧 recv_loop（否则它会阻塞在**旧链路**的 recv() 上，
        // 静默链路可能永远不醒 ⇒ 旧循环长期滞留并持有 Arc<Inner>）。
        //
        // 新的取消句柄**直接**交给本次的 recv_loop（不再从表里回读），
        // 避免并发换链时拿到别人的句柄而忙循环。
        let cancel = Arc::new(tokio::sync::Notify::new());
        let (previous, link) = {
            let mut links = self.inner.links.lock().await;
            let mut last_seen = self.inner.last_seen.lock().await;
            let mut probes = self.inner.udp_probes.lock().await;
            let Some((link, _guard)) = build(links.get(&peer)) else {
                return Ok(false);
            };
            let now = Instant::now();
            last_seen.insert(peer, now);
            probes.insert(peer, UdpProbeWindow::default());
            links.insert(peer, link.clone());
            // 取消通知表是 ArcSwap 快照：写者都在 `install_lock` 内串行，按值 COW。
            let mut cancels = (**self.inner.link_cancel.load()).clone();
            let previous = cancels.insert(peer, cancel.clone());
            self.inner.link_cancel.store(Arc::new(cancels));
            (previous, link)
        };
        if let Some(previous) = previous {
            previous.notify_one();
            // 换链（例如 WSS 中继 → UDP 直连升级）：旧链路的 RTT/抖动/丢包样本不再
            // 代表新链路；若不清零，EWMA（α=0.2）与 RFC 3550 抖动会把旧中继的
            // 高延迟残留拖在直连边上，使 Dijkstra 误判经第三方 peer-relay 更优。
            // 同时清空 `sync_state.at`，让随后的 `publish_link_change` 不被节流窗口挡住。
            self.inner.measurements.lock().await.remove(&peer);
            self.inner.quality.lock().await.remove(&peer);
            self.inner.loss_windows.lock().await.remove(&peer);
            self.inner.clear_loss_state(peer);
            self.inner.sync_state.lock().await.at = None;
        }
        // P2.7：登记该邻居的 Pong 原子计数（首次建链或换链后重新建立基线）。
        // 必须在 spawn recv_loop 之前完成，避免首个 Pong 到达时查不到计数。
        self.inner.ensure_pong_tally(peer);
        let bg = self.inner.clone();
        let shutdown = self.inner.shutdown_notify.clone();
        {
            let mut receives = self
                .inner
                .receive_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            while receives.try_join_next().is_some() {}
            receives.spawn(async move {
                let _guard = RecvLoopGuard::new();
                bg.recv_loop(peer, link, cancel, shutdown).await;
            });
        }
        drop(install_guard);
        Ok(true)
    }

    /// 对当前真实链路集合重算并广播；不持有换链锁。
    pub async fn publish_link_change(&self) -> Result<(), RoutingError> {
        let snapshot = self.inner.sync_neighbors().await?;
        self.inner.flood(snapshot, None).await;
        Ok(())
    }

    /// 源节点发送一个完整帧：本地交付或按转发表转发（源节点不递减 TTL）。
    pub async fn send_frame(&self, frame: Bytes) -> Result<(), RoutingError> {
        if self.inner.closed.load(Ordering::SeqCst) {
            // 已停机：不得再发帧（盲中继房间回收后仍持有句柄时，旧代码会继续发）。
            return Err(RoutingError::Closed);
        }
        let (header, _) = decode_frame(&frame).map_err(proto_err)?;
        if self.inner.blocks_dataplane(header.msg_type) {
            return Ok(());
        }
        if header.dst == self.inner.self_id || header.dst.is_broadcast() {
            self.inner.deliver_local(&frame);
            return Ok(());
        }
        let is_agent = matches!(header.msg_type, MessageType::AgentRpcStream);
        if is_agent || matches!(header.msg_type, MessageType::Data) {
            self.mark_peer_active(header.dst);
        }
        let decision = match self.inner.route_decision(header.dst).await {
            Some(decision) => decision,
            None => {
                // P2.9：无下一跳**必须计数**（此前静默返回 Err，排障看不见）。
                self.inner.send_no_route.fetch_add(1, Ordering::Relaxed);
                if is_agent {
                    self.inner
                        .agent_path
                        .record_send_failure(header.dst, "no_route");
                }
                return Err(RoutingError::NoRoute);
            }
        };
        let is_handshake = matches!(header.msg_type, MessageType::Handshake);
        // H3-1：主用发送失败时**同函数内**回退备用首跳，不等下一次 200ms tick；
        // 两者都失败才是真的 `NoRoute`（D-2：以前 `send_to` 静默，这里永远返回 Ok）。
        // D-P2-06：按实际发出该帧的底层链路类型（`is_relayed()` + 实际跳点）记账，
        // 不再把边缘房间 / 盲中继单腿误算为直连。
        if let Some((actual_hop, link_is_relayed)) =
            self.inner.send_with_fallback(decision, frame).await
        {
            let actual_direct = actual_hop == header.dst && !link_is_relayed;
            if actual_direct {
                self.inner.sent_direct.fetch_add(1, Ordering::Relaxed);
                if is_handshake {
                    self.inner
                        .sent_direct_handshake
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else {
                self.inner.sent_via_relay.fetch_add(1, Ordering::Relaxed);
                if is_handshake {
                    self.inner
                        .sent_via_relay_handshake
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            if is_agent {
                let path = if actual_direct {
                    AgentFramePath::Direct
                } else if link_is_relayed {
                    AgentFramePath::Relay
                } else {
                    AgentFramePath::PeerRelay
                };
                self.inner.agent_path.record_frame(header.dst, path);
            }
            Ok(())
        } else {
            self.inner.send_no_route.fetch_add(1, Ordering::Relaxed);
            if is_agent {
                self.inner
                    .agent_path
                    .record_send_failure(header.dst, "link_send_failed");
            }
            Err(RoutingError::NoRoute)
        }
    }

    /// PLAT-3：批量发送加密数据帧。
    ///
    /// 会话层一次交来同一对端的多帧时：只做一次路由决策、一次链路查找，
    /// 底层支持批量的链路（UDP → `sendmmsg`）一次系统调用发出。
    /// 非同目的地/非同类帧、本地交付或控制面帧自动退回逐帧 [`Self::send_frame`]。
    pub async fn send_frames(&self, frames: Vec<Bytes>) -> Result<(), RoutingError> {
        if frames.is_empty() {
            return Ok(());
        }
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(RoutingError::Closed);
        }
        if frames.len() == 1 {
            return self.send_frame(frames.into_iter().next().unwrap()).await;
        }
        let mut expected: Option<(NodeId, MessageType)> = None;
        let mut batch_ok = true;
        for frame in &frames {
            let Ok((header, _)) = decode_frame(frame) else {
                batch_ok = false;
                break;
            };
            if header.dst == self.inner.self_id
                || header.dst.is_broadcast()
                || self.inner.blocks_dataplane(header.msg_type)
            {
                batch_ok = false;
                break;
            }
            match expected {
                None => expected = Some((header.dst, header.msg_type)),
                Some((dst, msg_type)) if dst == header.dst && msg_type == header.msg_type => {}
                Some(_) => {
                    batch_ok = false;
                    break;
                }
            }
        }
        if !batch_ok {
            for frame in frames {
                self.send_frame(frame).await?;
            }
            return Ok(());
        }
        let (dst, msg_type) = expected.unwrap();
        let is_agent = matches!(msg_type, MessageType::AgentRpcStream);
        if is_agent || matches!(msg_type, MessageType::Data) {
            self.mark_peer_active(dst);
        }
        let Some(decision) = self.inner.route_decision(dst).await else {
            self.inner
                .send_no_route
                .fetch_add(frames.len() as u64, Ordering::Relaxed);
            if is_agent {
                self.inner.agent_path.record_send_failure(dst, "no_route");
            }
            return Err(RoutingError::NoRoute);
        };
        let n = frames.len() as u64;
        if let Some(relayed) = self.inner.send_batch_to(decision.primary, &frames).await {
            let actual_direct = decision.primary == dst && !relayed;
            if actual_direct {
                self.inner.sent_direct.fetch_add(n, Ordering::Relaxed);
            } else {
                self.inner.sent_via_relay.fetch_add(n, Ordering::Relaxed);
            }
            if is_agent {
                let path = if actual_direct {
                    AgentFramePath::Direct
                } else if relayed {
                    AgentFramePath::Relay
                } else {
                    AgentFramePath::PeerRelay
                };
                for _ in 0..frames.len() {
                    self.inner.agent_path.record_frame(dst, path);
                }
            }
            return Ok(());
        }
        // 主用批量失败：按既有单帧语义逐帧重试（含备用首跳）。
        let mut any_failed = false;
        for frame in frames {
            match self.inner.send_with_fallback(decision, frame).await {
                Some((actual_hop, link_is_relayed)) => {
                    let actual_direct = actual_hop == dst && !link_is_relayed;
                    if actual_direct {
                        self.inner.sent_direct.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.inner.sent_via_relay.fetch_add(1, Ordering::Relaxed);
                    }
                    if is_agent {
                        let path = if actual_direct {
                            AgentFramePath::Direct
                        } else if link_is_relayed {
                            AgentFramePath::Relay
                        } else {
                            AgentFramePath::PeerRelay
                        };
                        self.inner.agent_path.record_frame(dst, path);
                    }
                }
                None => any_failed = true,
            }
        }
        if any_failed {
            self.inner.send_no_route.fetch_add(1, Ordering::Relaxed);
            if is_agent {
                self.inner
                    .agent_path
                    .record_send_failure(dst, "link_send_failed");
            }
            Err(RoutingError::NoRoute)
        } else {
            Ok(())
        }
    }

    /// P4.1 修复：处理**直接来自 UDP socket** 的探针帧（不经 PeerLink）。
    ///
    /// 降级到 WSS 后 `UdpHub::forget` 拆掉了对端地址的通道，对端的 UDP 探针
    /// 落进“未知来源”分支，由 hub 的探针通道上报给节点；节点用本方法记账并
    /// 拿到原路应答帧（同一个 socket 发回）。没有这一步，WSS 期探针丢包恒为
    /// 1.0，回切判据永远不满足（真机实测，见 `可观测性说明` §8.3）。
    pub async fn handle_udp_probe_frame(
        &self,
        from: NodeId,
        ack_req: bool,
        payload: &[u8],
    ) -> Option<Bytes> {
        self.inner
            .handle_udp_probe_frame(from, ack_req, payload)
            .await
    }
}

impl Inner {
    /// PLAT-3：当前生效的普通链路活性预算。
    fn normal_liveness_timeout(&self) -> Duration {
        match self.liveness_timeout_ms.load(Ordering::Relaxed) {
            0 => LIVENESS_TIMEOUT,
            ms => Duration::from_millis(ms),
        }
    }

    /// 迭代 1：业务数据面暂停时只丢弃业务帧，控制帧保持可用。
    fn blocks_dataplane(&self, msg_type: MessageType) -> bool {
        matches!(msg_type, MessageType::Data | MessageType::AgentRpcStream)
            && !self.dataplane_enabled.load(Ordering::SeqCst)
    }

    /// P2.7：为邻居登记 Pong 计数原子（一次性；ArcSwap 无锁读，写只在建链/摘链）。
    fn ensure_pong_tally(&self, peer: NodeId) {
        let cur = self.pong_tallies.load_full();
        if cur.contains_key(&peer) {
            return;
        }
        let mut next = (*cur).clone();
        next.insert(peer, Arc::new(AtomicU64::new(0)));
        self.pong_tallies.store(Arc::new(next));
    }

    async fn record_udp_reply(&self, peer: NodeId, pong: &Pong) -> bool {
        self.udp_probes
            .lock()
            .await
            .get_mut(&peer)
            .is_some_and(|w| w.reply(pong, Instant::now()))
    }

    /// P2.7：链路摘除时清理计数与滑动窗口（重连后重新建立基线）。
    fn clear_loss_state(&self, peer: NodeId) {
        let cur = self.pong_tallies.load_full();
        if cur.contains_key(&peer) {
            let mut next = (*cur).clone();
            next.remove(&peer);
            self.pong_tallies.store(Arc::new(next));
        }
    }

    /// M6：优先用 Path Manager 覆盖的下一跳，再回退 Dijkstra 转发表。
    async fn next_hop(&self, dst: NodeId) -> Option<NodeId> {
        self.route_decision(dst).await.map(|d| d.primary)
    }

    /// H3-1：完整路由决策（主用 + 备用首跳）。
    ///
    /// 覆盖生效时，备用取转发表里与覆盖不同的那个首跳（先用表主用，再退表备用）；
    /// 覆盖与表都没给出时可退，返回 `None`。
    async fn direct_link_preferred(&self, dst: NodeId) -> bool {
        let (samples, loss) = {
            let windows = self.loss_windows.lock().await;
            match windows.get(&dst) {
                Some(w) => (w.samples(), w.loss_rate()),
                None => (0, 0.0),
            }
        };
        if samples < LOSS_MIN_SAMPLES {
            return true;
        }
        let rtt = self.measurements.lock().await.get(&dst).copied();
        loss <= DIRECT_PREFER_MAX_LOSS && rtt.is_none_or(|r| r <= DIRECT_PREFER_MAX_RTT_MS)
    }

    async fn route_decision(&self, dst: NodeId) -> Option<RouteDecision> {
        self.route_decision_for(dst, true).await
    }

    async fn route_decision_for(&self, dst: NodeId, local_origin: bool) -> Option<RouteDecision> {
        // 无锁快照读：中继节点每帧都要走这里，不再抢 path_overrides 互斥锁。
        let override_next = self.path_overrides.load().get(&dst).copied();
        match override_next {
            Some(next) => {
                let table_decision = if local_origin {
                    self.tables.route(dst)
                } else {
                    self.tables.transit_route(dst)
                };
                let backup = match table_decision {
                    Some(d) if d.primary != next => Some(d.primary),
                    Some(d) => d.backup,
                    None => None,
                }
                .filter(|b| *b != next);
                Some(RouteDecision {
                    primary: next,
                    backup,
                })
            }
            // 第三方转发（relay_frame）只能走「剔除不可中转边」的转发表：
            // 边缘房间 RoomLink 等链路由中继强制 src == 连接身份，转发第三方来源帧
            // 必被丢弃；即便路径更短也绝不能被选中（本机直发仍可用 source-aware 表）。
            // 显式 path_overrides（测试/运维钉路径）优先于该表；若覆盖指向不可中转
            // 链路，send_to 会在发送前拒绝并回退备用首跳。
            None if !local_origin => self.tables.transit_route(dst),
            // 本机直发的不可中转链路（边缘房间）：它不进入邻居声明，因此
            // Dijkstra 看不到它；但对本机而言它是一条真实可用的单跳中继，
            // 应优先于「经其它对端多跳 peer-relay」承载本机到该对端的流量。
            // 第三方转发帧绝不能选它（Worker 会因 src != 连接身份断链），
            // 仅在 local_origin 时生效，且发送失败会回退到转发表的备用首跳。
            //
            // 先查转发表：Dijkstra 已给出直连（primary == dst）时不取
            // links 的异步锁，避免给常见数据面热路径增加每帧互斥开销。
            None => {
                let table_decision = self.tables.route(dst);
                if local_origin && table_decision.is_none_or(|d| d.primary != dst) {
                    // 先看本机是否直接持有到 dst 的链路：
                    // - 健康直连链路：直连优先，避免另一条低延迟多跳路径把直连
                    //   挤成 peer-relay（链路仍在，但路径档位与数据实际绕行）。
                    // 直连明显劣化（丢包 > 20% 或 RTT > 300ms，样本充足时）则
                    // 不抢回，仍由 Dijkstra 走更优的多跳/中继路径（H0-2b）。
                    //
                    // 不可中转链路（边缘房间 RoomLink）不再强制覆盖 Dijkstra：
                    // 它已作为 source-aware 边进入本机转发表，代价过高或单跳腿不可用
                    // （例如 Worker 纯信令模式丢弃 Data）时必须允许回落到多跳对等中继。
                    // 若转发表没有到 dst 的路径，下方仍会以本机直持链路兜底。
                    let local_link = {
                        let links = self.links.lock().await;
                        links
                            .get(&dst)
                            .map(|l| (!l.is_transit_capable(), !l.is_relayed()))
                    };
                    if let Some((_, direct)) = local_link {
                        if direct && self.direct_link_preferred(dst).await {
                            return Some(RouteDecision {
                                primary: dst,
                                backup: table_decision.map(|d| d.primary).filter(|p| *p != dst),
                            });
                        }
                    }
                }
                // 直连邻居兜底：盲中继（`mobihop-relay --relay-only`）只处理 `0x06`、
                // 永不发送自身描述符，因此 LSDB / Dijkstra 里永远查不到它。但它确实是
                // 本机一条真实的 UDP 直连链路，首帧 `RelayMgmt Register` 必须发得出去，
                // 否则节点永远注册不上（症状：`出站丢弃 无路由` 持续增长、中继 `rooms=0`）。
                // 仅在**完全没有路由**时兜底：有表项时一律以 Dijkstra 为准，H0-2b
                // 「恒等覆盖不得遮蔽选路」的约束仍然成立。
                match table_decision {
                    Some(decision) => Some(decision),
                    None => {
                        if self.links.lock().await.contains_key(&dst) {
                            Some(RouteDecision {
                                primary: dst,
                                backup: None,
                            })
                        } else {
                            None
                        }
                    }
                }
            }
        }
    }

    async fn recv_loop(
        self: Arc<Self>,
        peer: NodeId,
        link: Arc<dyn PeerLink>,
        cancel: Arc<tokio::sync::Notify>,
        shutdown: Arc<tokio::sync::Notify>,
    ) {
        // 停机通知只注册一次并跨轮复用：避免每收一帧都重建/入队 Notify waiter。
        let stopped = shutdown.notified();
        tokio::pin!(stopped);
        stopped.as_mut().enable();
        loop {
            // 先注册广播唤醒再读停机标志，两步之间发生的 shutdown 也不会遗失。
            if self.closed.load(Ordering::SeqCst) {
                tracing::debug!(%peer, "Router 已停机，收包循环退出");
                break;
            }
            // 可取消收包：换链 / 停机都能打断阻塞中的 `link.recv()`。
            //
            // 旧实现只在“有帧到达”时才检查代次：静默链路（对端不再发帧）会让旧
            // 循环无限期阻塞在 `recv()` 上，并持续持有 `Arc<Inner>`（停机后资源
            // 并未真正释放）。`link.recv()` 必须是 cancel-safe（tokio 的
            // `mpsc::Receiver::recv` 满足；取消不会丢帧）。
            let outcome = tokio::select! {
                biased;
                _ = &mut stopped => {
                    tracing::debug!(%peer, "Router 停机，收包循环退出");
                    break;
                }
                _ = cancel.notified() => {
                    break; // 通知只属于这一次安装，替换和摘除都会发给旧循环。
                }
                res = link.recv_batch(32) => res,
            };
            match outcome {
                Ok(frames) => {
                    let mut stale = false;
                    for frame in frames {
                        // 每帧校验本循环是否仍是该对端的当前安装：读 ArcSwap 快照，无锁。
                        if !self
                            .link_cancel
                            .load()
                            .get(&peer)
                            .is_some_and(|active| Arc::ptr_eq(active, &cancel))
                        {
                            stale = true;
                            break;
                        }
                        self.process_frame(peer, frame, &link).await;
                    }
                    if stale {
                        break;
                    }
                }
                Err(_) => {
                    self.remove_peer_if_current(peer, &link, Some(&cancel))
                        .await;
                    break;
                }
            }
        }
    }

    async fn process_frame(&self, from: NodeId, frame: Bytes, incoming: &Arc<dyn PeerLink>) {
        // N3：被拒绝的对端在**解码之前**丢弃；判据是链路身份（from），
        // 不是载荷里可伪造的 src。
        if self.is_blocked(from) {
            self.blocked_frames.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // M6 生产接线：入站帧先过准入钩子；未通过立即丢弃并计数。
        // 未设置 filter 时 `ingress` 为 None，行为与 M3–M5 完全一致。
        // 用 `load()` 守卫（不抬引用计数），并在任何 `.await` 前结束作用域。
        {
            let ingress = self.ingress.load();
            if let Some(filter) = ingress.as_ref() {
                if !filter.admit(from, &frame) {
                    self.ingress_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
        {
            self.last_seen.lock().await.insert(from, Instant::now());
        }
        let Ok((header, payload)) = decode_frame(&frame) else {
            return;
        };
        // H2：能解码就记下对端线速版本（v1 头部此时已过保留字节校验），
        // 之后本机发给它的控制帧与业务帧都用它听得懂的版本。
        self.note_wire_version(header.src, header.version);
        if self.blocks_dataplane(header.msg_type) {
            return;
        }
        // P2.10：入站观测（解码成功才算真的到了 Router）。
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
        if matches!(header.msg_type, MessageType::Handshake) {
            self.rx_handshake.fetch_add(1, Ordering::Relaxed);
        }
        match header.msg_type {
            MessageType::Gossip => self.on_gossip(from, payload).await,
            // Data 与端到端控制帧（Handshake/HolePunch/RelayMgmt/AgentRpcStream）按转发表路由：
            // 发往本节点则交付上层，否则零拷贝中继（只读头部，绝不解密载荷）。
            // E2E 握手须能多跳到达目的节点（中继不持有会话密钥）。
            // Harmony H1：`0x07 AgentRpcStream` 与 `0x04 Data` **同纪律** ——
            // E2E 加密，中继只转发密文（`relay_frame` 只读 32B 头，不碰载荷）。
            MessageType::Data
            | MessageType::Handshake
            | MessageType::HolePunch
            | MessageType::RelayMgmt
            | MessageType::AgentRpcStream
            // ADR-0022：设备凭据 / 吊销列表必须能**多跳扩散**到全网，
            // 否则「定点止血」只在邻居一跳内生效。与其它端到端控制帧同一纪律：
            // 发往本节点则交付上层，否则零拷贝中继（只读头部，绝不解密载荷）。
            | MessageType::DeviceCredential
            | MessageType::Revocation => {
                if header.dst == self.self_id || header.dst.is_broadcast() {
                    if header.msg_type == MessageType::AgentRpcStream {
                        let link = { self.links.lock().await.get(&from).cloned() };
                        let path = match link {
                            Some(l)
                                if from == header.src
                                    && !l.is_relayed()
                                    && l.last_ingress_direct() =>
                            {
                                AgentFramePath::Direct
                            }
                            Some(l) if from != header.src && !l.is_relayed() => {
                                AgentFramePath::PeerRelay
                            }
                            _ => AgentFramePath::Relay,
                        };
                        self.agent_path.record_frame(header.src, path);
                    }
                    self.deliver_local(&frame);
                }
                if header.dst != self.self_id {
                    self.relay_frame(frame, &header).await;
                }
            }
            MessageType::Ping => {
                // Ping/Pong 共用 Ping 类型，以 AckReq 标志区分请求与应答（避免无限回声）。
                if header.flags.ack_req() {
                    if let Ok(ping) = decode_msg::<Ping>(payload) {
                        let pong = Pong {
                            timestamp_ms: ping.timestamp_ms,
                            nonce: ping.nonce,
                        };
                        // 探针原路应答：对端是我们在这个入站链路上的直接邻居时，
                        // Pong 必须沿同一入口链路返回，而不是按全局选路发给它。
                        // 否则一旦选路改走更便宜的多跳 peer-relay，直连链路只能
                        // 收到出站 Ping、收不到 Pong，15s 后因活性超时被摘除，
                        // 形成「直连→转对等中继→直连永久消失」的假性故障。
                        if header.src == from {
                            if let Some(reply) = self.build_pong_frame(header.src, &pong) {
                                if incoming.send_probe(reply).await.is_ok() {
                                    return;
                                }
                            }
                        }
                        self.send_pong(header.src, pong).await;
                    }
                } else if let Ok(pong) = decode_msg::<Pong>(payload) {
                    // 只有「发送方 == 入站链路邻居」的 Pong 才是该直连链路的
                    // 双向活性样本。经第三方转发的 Pong 若按 from 记账，会把
                    // 过境节点的延迟/活性误写成本邻居的质量，掩盖直连失效。
                    if header.src != from {
                        return;
                    }
                    let rtt = monotonic_ms().saturating_sub(pong.timestamp_ms) as u32;
                    self.measurements.lock().await.insert(from, rtt);
                    // H3-2：同一份样本推进边权用的质量状态（min / ewma / 抖动）。
                    self.note_rtt_quality(from, rtt).await;
                    // P2.7：Pong 是 200ms 级**控制帧**（非数据面每包热路径）。
                    // 这里只做一次无锁 Relaxed 原子自增；滑动窗口与丢包率计算
                    // 全部推迟到 maintenance tick 内完成，不引入 per-packet 锁。
                    let tallies = self.pong_tallies.load_full();
                    if let Some(t) = tallies.get(&from) {
                        t.fetch_add(1, Ordering::Relaxed);
                    }
                    // P1.5b：只把**直连入口**回来的 Pong 记为直连存活 —— 经中继回来的
                    // Pong 只证明中继通（真机：切断后中继 Pong 照到，直连被误判为健康）。
                    let direct_ingress = {
                        let links = self.links.lock().await;
                        links
                            .get(&from)
                            .map(|l| l.last_ingress_direct())
                            .unwrap_or(true)
                    };
                    if direct_ingress {
                        self.pong_seen.lock().await.insert(from, Instant::now());
                    }
                }
            }
            MessageType::UdpProbe => {
                self.handle_udp_probe(from, header.flags.ack_req(), payload)
                    .await;
            }
        }
    }

    // P4.1：UDP 健康探测（仅在 WSS 降级期由对端经 UDP 直发）。
    // 请求（ack_req）→ 按入站链路原路回显；应答 → 记录 RTT 与计数。
    // 不走转发表（send_to 选路可能走 WSS），直接用入站链路发送。
    async fn handle_udp_probe(&self, from: NodeId, frame_header_ack: bool, payload: &[u8]) {
        if frame_header_ack {
            if let Ok(probe) = decode_msg::<Ping>(payload) {
                let reply = Pong {
                    timestamp_ms: probe.timestamp_ms,
                    nonce: probe.nonce,
                };
                self.send_udp_probe_reply(from, reply).await;
            }
        } else if let Ok(pong) = decode_msg::<Pong>(payload) {
            if !self.record_udp_reply(from, &pong).await {
                return;
            }
            let direct_ingress = {
                let links = self.links.lock().await;
                links
                    .get(&from)
                    .map(|l| l.last_ingress_direct())
                    .unwrap_or(true)
            };
            if direct_ingress {
                // 复用 pong_seen 语义：UDP 探针应答也刷新活性
                self.pong_seen.lock().await.insert(from, Instant::now());
            }
        }
    }

    /// P4.1 修复：处理**直接来自 UDP socket** 的探针帧（不经 PeerLink）。
    ///
    /// 降级到 WSS 后，对端的探针从本机 UDP 端口进来但没有 peers 条目，
    /// `UdpHub` 把它单独上报；节点调用这里：
    ///
    /// - 请求（`ack_req`）→ 返回应答帧，节点用同一个 socket 原路发回；
    /// - 应答 → 记录 RTT / 计数并刷新活性，返回 `None`。
    ///
    /// 与 [`Self::handle_udp_probe`] 共用同一套计数，因此回切判据看到的样本
    /// 口径与 UDP 档位完全一致。
    async fn handle_udp_probe_frame(
        &self,
        from: NodeId,
        ack_req: bool,
        payload: &[u8],
    ) -> Option<Bytes> {
        if ack_req {
            let probe = decode_msg::<Ping>(payload).ok()?;
            let reply = Pong {
                timestamp_ms: probe.timestamp_ms,
                nonce: probe.nonce,
            };
            self.build_udp_probe_reply(from, reply)
        } else {
            let pong = decode_msg::<Pong>(payload).ok()?;
            if !self.record_udp_reply(from, &pong).await {
                return None;
            }
            // 探针应答证明 UDP 路径通：刷新活性，避免 WSS 期被误判为邻居离线。
            self.pong_seen.lock().await.insert(from, Instant::now());
            None
        }
    }

    async fn on_gossip(&self, from: NodeId, payload: &[u8]) {
        let Ok(msg) = decode_msg::<GossipMessage>(payload) else {
            return;
        };
        // Phase 5A：Digest-First 反熵消息处理（无描述符/分片载荷）。
        if msg.descriptors.is_empty() && msg.fragment.is_none() {
            if let Some(remote_digest) = msg.digest {
                let local_digest = { self.gossip.lock().await.digest() };
                if remote_digest == local_digest {
                    self.gossip_digest_matched.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if msg.need_sync == Some(true) {
                    let snapshot = {
                        let blocked = self.blocked_snapshot();
                        self.gossip
                            .lock()
                            .await
                            .snapshot()
                            .into_iter()
                            .filter(|d| !blocked.contains(&d.node_id))
                            .collect()
                    };
                    self.send_snapshot_to(from, snapshot).await;
                } else {
                    self.send_gossip_control(from, &GossipMessage::sync_request(local_digest))
                        .await;
                }
            }
            return;
        }
        // 分片帧（超大描述符跨帧传输）：先重组，再走与普通描述符**完全相同**的
        // 摄入路径（验签 + seq 新鲜度由 LSDB 统一做）。
        let mut descriptors = msg.descriptors;
        if let Some(fragment) = msg.fragment {
            self.gossip_fragments_received
                .fetch_add(1, Ordering::Relaxed);
            let outcome = {
                let mut assembler = self.gossip_fragments.lock().await;
                assembler.accept(from, fragment)
            };
            match outcome {
                crate::fragment::FragmentOutcome::Pending => return,
                crate::fragment::FragmentOutcome::Invalid(reason) => {
                    self.gossip_fragments_invalid
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        from = %from,
                        reason = %reason,
                        "Gossip 分片非法，已丢弃"
                    );
                    return;
                }
                crate::fragment::FragmentOutcome::Reassembled(desc) => {
                    self.gossip_fragments_reassembled
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        from = %from,
                        node_id = %desc.node_id,
                        "Gossip 分片重组完成"
                    );
                    descriptors.push(*desc);
                }
            }
        }
        // 触发泛洪只转发**本次新接受**的描述符（非全量快照），避免 Gossip 风暴。
        let accepted = {
            let mut gossip = self.gossip.lock().await;
            let mut accepted = Vec::new();
            for descriptor in descriptors {
                // N3：被本机拒绝的节点不得重新进入 LSDB（否则转发表会“复活”它）。
                if self.is_blocked(descriptor.node_id) {
                    continue;
                }
                if let Ok(true) = gossip.on_descriptor(descriptor.clone()) {
                    accepted.push(descriptor);
                }
            }
            if !accepted.is_empty() {
                gossip.recompute(&self.tables);
                self.recompute_count.fetch_add(1, Ordering::Relaxed);
            }
            accepted
        };
        if !accepted.is_empty() {
            // 触发泛洪：只转发**本次新接受**的描述符（非全量快照），并排除来源邻居
            // （水平分割，防 Gossip 风暴）。
            self.flood(accepted, Some(from)).await;

            // **把全量快照回送给来源邻居**（含自己与所有已知节点）：
            // ① 新节点靠 seed 的描述符通过信任锚校验；seed 若只回送「自己」的描述符，
            //    新节点仍拿不到其他节点 → 双向边确认不成立 → 路由表缺其他节点
            //    （真机 2 节点启动 + 10 节点收敛实测发现）。
            // ② 水平分割只把**新接受**的描述符转发给「除来源以外」的邻居，这些邻居
            //    不会把自己的描述符回传给新节点 → 新节点缺少反向声明。
            //
            // 发送全量快照（而非逐条）可一次性补齐，且只在新拓扑出现时发生。
            let snapshot = {
                let blocked = self.blocked_snapshot();
                self.gossip
                    .lock()
                    .await
                    .snapshot()
                    .into_iter()
                    .filter(|d| !blocked.contains(&d.node_id))
                    .collect()
            };
            self.send_snapshot_to(from, snapshot).await;
        }
    }

    /// 把一批描述符直接发给指定邻居（回送全量快照用；不经过水平分割）。
    pub async fn send_snapshot_to(&self, peer: NodeId, mut descriptors: Vec<NodeDescriptor>) {
        if descriptors.is_empty() || self.is_blocked(peer) {
            return;
        }
        let blocked = self.blocked_snapshot();
        descriptors.retain(|d| !blocked.contains(&d.node_id));
        if descriptors.is_empty() {
            return;
        }
        let link = { self.links.lock().await.get(&peer).cloned() };
        let Some(link) = link else { return };
        // H0-5：按**序列化后字节预算**分片（目标 ≤ MAX_FRAME - 512，预留 named
        // 编码与字段名开销），单帧至少 1 条。单条描述符序列化后仍超过 MAX_FRAME
        // 时改走**跨帧分片**（他方描述符已签名，本机无权裁剪）。
        let budget = MAX_FRAME.saturating_sub(512);
        // 每片直接存**已编码载荷**：候选判定用借用视图编码（不再克隆整批描述符），
        // 发送时也不重复编码；单条描述符只编码一次，同时用于预算与整帧上限判定。
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let mut oversized: Vec<NodeDescriptor> = Vec::new();
        let mut current: Vec<NodeDescriptor> = Vec::new();
        let encode_descriptors = |descs: &[NodeDescriptor]| -> Option<Vec<u8>> {
            encode_msg(&GossipBatchRef { descriptors: descs }).ok()
        };
        for desc in descriptors {
            current.push(desc);
            let candidate_fits = encode_descriptors(&current)
                .as_ref()
                .is_some_and(|p| p.len() <= budget);
            if candidate_fits {
                continue;
            }
            let desc = current.pop().expect("刚 push 的描述符必定存在");
            if !current.is_empty() {
                if let Some(payload) = encode_descriptors(&current) {
                    payloads.push(payload);
                }
                current.clear();
            }
            let single = encode_descriptors(std::slice::from_ref(&desc));
            let single_len = single.as_ref().map(|p| p.len()).unwrap_or(usize::MAX);
            if single_len <= budget {
                current.push(desc);
            } else if single_len <= MAX_FRAME {
                if let Some(payload) = single {
                    payloads.push(payload);
                }
            } else {
                self.note_oversized_descriptor(&desc, "send_snapshot_to");
                oversized.push(desc);
            }
        }
        if !current.is_empty() {
            if let Some(payload) = encode_descriptors(&current) {
                payloads.push(payload);
            }
        }
        for payload in payloads {
            if payload.len() > MAX_FRAME {
                continue;
            }
            let counter = self.counter.fetch_add(1, Ordering::Relaxed);
            let header = Header::new(
                MessageType::Gossip,
                self.self_id,
                peer,
                counter,
                payload.len() as u16,
            )
            .with_version(self.wire_version(peer));
            let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
            if encode_frame(&header, &payload, &mut buf).is_ok() {
                let _ = link.send(Bytes::from(buf)).await;
                self.gossip_frames_sent.fetch_add(1, Ordering::Relaxed);
                self.gossip_bytes_sent
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
        }
        // 超大描述符：跨帧分片发给同一对端（接收端重组后签名仍可验）。
        if !oversized.is_empty() {
            let peers = vec![(peer, link)];
            for desc in &oversized {
                self.send_descriptor_fragments(&peers, desc).await;
            }
        }
    }

    /// 零拷贝中继：TTL≤1 丢弃断环；否则原地重写 32B 头部（复用载荷分配）转发。
    async fn relay_frame(&self, frame: Bytes, header: &Header) {
        // P2.10b：入口计数此前**只定义不递增**，于是 `中继入口 0` 被误读成
        // 「relay_frame 从未被调用」（P2.9 §12.3 据此得出「帧被本地交付了」）。
        // 这里补上递增点，让该计数真的能回答「转发路径有没有被走到」。
        self.relay_entry.fetch_add(1, Ordering::Relaxed);
        if header.ttl <= 1 {
            self.relay_ttl_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // P2.10：中继转发**无下一跳时不得静默丢弃**。
        //
        // 真机证据（NAT4×NAT4）：R 成功中继了 A 的 Init（189B），但 6 s 后 A 的 KeyMaterial
        // （252B）没被转发 —— 期间路由表在 gossip 重算窗口短暂失去 B 的下一跳，旧实现
        // 在这里直接 `return`，于是握手必然「Init 到、KeyMaterial 丢」而超时。
        // 这里用「最近成功下一跳」做**短窗口兜底**（默认 2 s），并计数；超出窗口仍无路由
        // 则丢弃（避免过期缓存把帧发到错的地方）。
        // 热路径：读无锁快照，命中同一主用只刷新原子时间戳；
        // 只有主用变化/首次记录时才 COW 替换整张表（见 `record_relay_hop`）。
        let now_ms = monotonic_ms();
        let decision = match self.route_decision_for(header.dst, false).await {
            Some(decision) => {
                self.record_relay_hop(header.dst, decision.primary, now_ms);
                decision
            }
            None => {
                self.relay_no_route.fetch_add(1, Ordering::Relaxed);
                match self.cached_relay_hop(header.dst, now_ms) {
                    Some(next) => {
                        self.relay_used_cache.fetch_add(1, Ordering::Relaxed);
                        RouteDecision::primary_only(next)
                    }
                    None => return,
                }
            }
        };
        // H3-1 水平分割：主用首跳就是上一跳（`header.src`）时，继续发给它必然形成
        // 瞬态微环（典型：路由表重算窗口内的旧缓存 / 两边互相认为对方是出口）。
        // 此时改走与主路径节点集不相交的备用；备用也指向来源则直接丢弃并计数。
        let (next, backup) = if decision.primary == header.src {
            match decision.backup.filter(|b| *b != header.src) {
                Some(backup) => {
                    self.relay_loop_switched.fetch_add(1, Ordering::Relaxed);
                    (backup, None)
                }
                None => {
                    self.relay_loop_dropped.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        src = %header.src,
                        dst = %header.dst,
                        "中继水平分割：主用与备用都是来源节点，丢弃"
                    );
                    return;
                }
            }
        } else {
            (
                decision.primary,
                decision.backup.filter(|b| *b != header.src),
            )
        };
        let decision = RouteDecision {
            primary: next,
            backup,
        };
        let new_header = header
            .with_ttl(header.ttl - 1)
            .with_flags(header.flags.with_relayed(true));
        let mut buf = BytesMut::from(frame);
        if new_header.encode(&mut buf[..HEADER_LEN]).is_err() {
            return;
        }
        // P2.10b：`relay_forwarded` 此前**只定义不自增**（第三个同类 bug），
        // 导致「实际转发 0」被误读成「中继一帧都没转发」。它与 `relay_entry`（入口）配对，
        // 差值才是「进入 relay_frame 但在转发前就返回」的数量。
        self.relay_forwarded.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            src = %header.src,
            dst = %header.dst,
            %next,
            msg_type = ?header.msg_type,
            "relay_frame 转发下一跳"
        );
        if self
            .send_with_fallback(decision, buf.freeze())
            .await
            .is_none()
        {
            // 主用与备用都发不出去：与源侧同样计入 `NoRoute`，排障时能对上账。
            self.relay_no_route.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn deliver_local(&self, frame: &Bytes) {
        // H0-3：**不阻塞**转发循环。通道满（数据面处理不过来）就丢本地帧并计数；
        // 10 秒级日志节流，避免风暴时把日志本身变成瓶颈。
        match self.data_tx.try_send(frame.clone()) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                let n = self.local_drops.fetch_add(1, Ordering::Relaxed) + 1;
                let now = monotonic_ms();
                let last = self.local_drop_warn.load(Ordering::Relaxed);
                if now.saturating_sub(last) >= 1000 {
                    self.local_drop_warn.store(now, Ordering::Relaxed);
                    tracing::warn!(
                        drops = n,
                        cap = LOCAL_DELIVERY_CAP,
                        "本地投递通道满，丢帧（H0-3 背压计数）"
                    );
                }
            }
            // 通道已关闭 = 数据面已停止：沿用 `deliver_dropped`（P2.10 口径）。
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.deliver_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 向指定邻居发一帧；返回 `Some(is_relayed)` 表示实际交给了链路及其是否为中继腿。
    ///
    /// D-2：以前无链路时静默返回 `()`，调用方无从得知；现在返回 `None` 并计数，
    /// 由 [`Self::send_with_fallback`] 决定是否退备用、由 `send_frame` 报 `NoRoute`。
    async fn send_to(&self, peer: NodeId, frame: Bytes) -> Option<bool> {
        let link = { self.links.lock().await.get(&peer).cloned() };
        tracing::debug!(
            dst = %peer,
            has_link = link.is_some(),
            len = frame.len(),
            "房间/节点路由发送"
        );
        match link {
            Some(link) => {
                let relayed = link.is_relayed();
                // 不可中转链路只接受本机直发帧（header.src == self_id）。
                // 作为兜底，即便调用方误把第三方来源帧选到这里，也在发送前
                // 拒绝并返回 None，让 send_with_fallback 有机会改走备用首跳。
                if !link.is_transit_capable() {
                    let own_source =
                        Header::decode(&frame).is_ok_and(|header| header.src == self.self_id);
                    if !own_source {
                        tracing::debug!(
                            dst = %peer,
                            "不可中转链路拒绝转发第三方来源帧"
                        );
                        return None;
                    }
                }
                match link.send(frame).await {
                    Ok(()) => Some(relayed),
                    Err(e) => {
                        let n = self.send_link_error.fetch_add(1, Ordering::Relaxed) + 1;
                        // K12/U-30：链路层发送失败此前只有计数，看不到**为什么**（真机上表现为
                        // 「中继收到了、对端一帧没收到」）。抽样打日志，避免刷爆。
                        if n % 500 == 1 {
                            tracing::warn!(dst = %peer, error = %e, count = n, "链路发送失败（房间/节点路由）");
                        }
                        None
                    }
                }
            }
            None => {
                // 链路已被摘除/替换：发送目标已不存在，同样计入链路错误。
                let n = self.send_link_error.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 500 == 1 {
                    tracing::warn!(dst = %peer, count = n, "发送目标没有链路（房间/节点路由）");
                }
                None
            }
        }
    }

    /// PLAT-3：向同一邻居批量发送；一次查链路、一次调用 `send_batch_ref`（避免克隆整批 `Vec<Bytes>`）。
    async fn send_batch_to(&self, peer: NodeId, frames: &[Bytes]) -> Option<bool> {
        let link = { self.links.lock().await.get(&peer).cloned() };
        match link {
            Some(link) => {
                let relayed = link.is_relayed();
                match link.send_batch_ref(frames).await {
                    Ok(()) => Some(relayed),
                    Err(e) => {
                        let n = self.send_link_error.fetch_add(1, Ordering::Relaxed) + 1;
                        if n % 500 == 1 {
                            tracing::warn!(dst = %peer, error = %e, count = n, "链路批量发送失败");
                        }
                        None
                    }
                }
            }
            None => {
                let n = self.send_link_error.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 500 == 1 {
                    tracing::warn!(dst = %peer, count = n, "批量发送目标没有链路");
                }
                None
            }
        }
    }

    /// H3-1：主用 → 备用。`Bytes` 克隆只是引用计数，重试无拷贝成本。
    ///
    /// D-P2-06：返回实际发出的 `(hop, link_is_relayed)`，供调用方按真实承载链路记账。
    async fn send_with_fallback(
        &self,
        decision: RouteDecision,
        frame: Bytes,
    ) -> Option<(NodeId, bool)> {
        if let Some(relayed) = self.send_to(decision.primary, frame.clone()).await {
            return Some((decision.primary, relayed));
        }
        if let Some(backup) = decision.backup.filter(|b| *b != decision.primary) {
            tracing::debug!(
                primary = %decision.primary,
                %backup,
                "主用下一跳发送失败，改走备用首跳"
            );
            if let Some(relayed) = self.send_to(backup, frame).await {
                self.send_backup_used.fetch_add(1, Ordering::Relaxed);
                return Some((backup, relayed));
            }
        }
        None
    }

    /// H3-2：用一次 Pong 样本推进该邻居的 `rtt_min` / `rtt_ewma` / 抖动。
    async fn note_rtt_quality(&self, peer: NodeId, rtt: u32) {
        let mut quality = self.quality.lock().await;
        quality.entry(peer).or_default().record(rtt);
    }

    /// H2：记录对端线速版本（只接受两种已知版本；其余值由 `decode` 就挡掉了）。
    ///
    /// 热路径快路径：先取共享读锁，值未变（绝大多数入站帧）直接返回，不取排他写锁
    /// —— 多个 `recv_loop` 同时处理不同来源的帧时不再互相争用写锁。
    fn note_wire_version(&self, src: NodeId, version: u8) {
        if version != mobihop_proto::VERSION && version != mobihop_proto::LEGACY_VERSION {
            return;
        }
        if self
            .peer_wire_version
            .read()
            .ok()
            .is_some_and(|map| map.get(&src) == Some(&version))
        {
            return;
        }
        if let Ok(mut map) = self.peer_wire_version.write() {
            map.insert(src, version);
        }
    }

    /// H2：向该对端发控制帧用的版本。
    fn wire_version(&self, dst: NodeId) -> u8 {
        self.peer_wire_version
            .read()
            .ok()
            .and_then(|m| m.get(&dst).copied())
            .unwrap_or(mobihop_proto::VERSION)
    }

    fn build_pong_frame(&self, dst: NodeId, pong: &Pong) -> Option<Bytes> {
        let payload = encode_msg(pong).ok()?;
        let counter = self.counter.fetch_add(1, Ordering::Relaxed);
        // 应答不带 AckReq，接收方据此判定为 Pong 而非新 Ping。
        let header = Header::new(
            MessageType::Ping,
            self.self_id,
            dst,
            counter,
            payload.len() as u16,
        )
        .with_version(self.wire_version(dst));
        let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
        encode_frame(&header, &payload, &mut buf).ok()?;
        Some(Bytes::from(buf))
    }

    async fn send_pong(&self, dst: NodeId, pong: Pong) {
        if let Some(frame) = self.build_pong_frame(dst, &pong) {
            self.send_to(dst, frame).await;
        }
    }

    /// P4.1：UDP 健康探测应答（ MessageType::UdpProbe, ack_req=false ）。
    async fn send_udp_probe_reply(&self, dst: NodeId, pong: Pong) {
        if let Some(frame) = self.build_udp_probe_reply(dst, pong) {
            self.send_to(dst, frame).await;
        }
    }

    /// 构造 `UdpProbe` 应答帧（`ack_req=false`），供两条路径共用：
    /// 常规链路（`send_to`）与 WSS 降级期的 UDP 原路回显（节点直接用 hub 的
    /// 已绑定 socket 发往入站源地址）。
    fn build_udp_probe_reply(&self, dst: NodeId, pong: Pong) -> Option<Bytes> {
        let payload = encode_msg(&pong).ok()?;
        let counter = self.counter.fetch_add(1, Ordering::Relaxed);
        let header = Header::new(
            MessageType::UdpProbe,
            self.self_id,
            dst,
            counter,
            payload.len() as u16,
        )
        .with_version(self.wire_version(dst));
        let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
        encode_frame(&header, &payload, &mut buf).ok()?;
        Some(Bytes::from(buf))
    }

    /// **可观测性**：记录一条「装不进单帧」的描述符（总字节 + 各字段字节 + 最大字段名）。
    fn note_oversized_descriptor(&self, desc: &NodeDescriptor, context: &str) {
        let sizes = desc.field_sizes();
        self.gossip_descriptor_oversized
            .fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            node_id = %desc.node_id,
            context = context,
            total_bytes = sizes.total,
            limit = MAX_FRAME,
            largest_field = sizes.largest_field(),
            neighbors_bytes = sizes.neighbors,
            tags_bytes = sizes.tags,
            subnet_cidrs_bytes = sizes.subnet_cidrs,
            announced_relays_bytes = sizes.announced_relays,
            nat_endpoints_bytes = sizes.nat_endpoints,
            agent_capabilities_bytes = sizes.agent_capabilities,
            alias_bytes = sizes.alias,
            base_bytes = sizes.base,
            "描述符超过单帧上限（已按体积画像记录）"
        );
    }

    /// 把一条**超大描述符**切成多个分片帧发给给定对端（跨帧传输兜底）。
    ///
    /// 他方描述符已签名 ⇒ 本机**无权裁剪**（裁了就验签失败），
    /// 唯一出路就是把字节流切开放进多个 Gossip 帧，接收端重组。
    async fn send_descriptor_fragments(
        &self,
        peers: &[(NodeId, Arc<dyn PeerLink>)],
        descriptor: &NodeDescriptor,
    ) {
        let fragments = match crate::fragment::fragment_descriptor(descriptor) {
            Ok(fragments) => fragments,
            Err(e) => {
                self.gossip_descriptor_dropped
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    node_id = %descriptor.node_id,
                    error = %e,
                    "描述符过大且无法分片，已丢弃"
                );
                return;
            }
        };
        for fragment in fragments {
            let msg = GossipMessage {
                descriptors: Vec::new(),
                fragment: Some(fragment),
                digest: None,
                need_sync: None,
            };
            let Ok(payload) = encode_msg(&msg) else {
                continue;
            };
            if payload.len() > MAX_FRAME {
                self.gossip_descriptor_dropped
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    node_id = %descriptor.node_id,
                    len = payload.len(),
                    limit = MAX_FRAME,
                    "分片帧仍超过单帧上限，已丢弃"
                );
                continue;
            }
            for (peer, link) in peers {
                let counter = self.counter.fetch_add(1, Ordering::Relaxed);
                let header = Header::new(
                    MessageType::Gossip,
                    self.self_id,
                    *peer,
                    counter,
                    payload.len() as u16,
                )
                .with_version(self.wire_version(*peer));
                let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
                if encode_frame(&header, &payload, &mut buf).is_ok() {
                    let _ = link.send(Bytes::from(buf)).await;
                    self.gossip_fragments_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Phase 5A：向单个邻居发送轻量 Gossip 控制帧（摘要探针 / 同步请求）。
    async fn send_gossip_control(&self, peer: NodeId, msg: &GossipMessage) {
        if self.is_blocked(peer) {
            return;
        }
        let link = { self.links.lock().await.get(&peer).cloned() };
        let Some(link) = link else { return };
        let Ok(payload) = encode_msg(msg) else {
            return;
        };
        if payload.len() > MAX_FRAME {
            return;
        }
        let counter = self.counter.fetch_add(1, Ordering::Relaxed);
        let header = Header::new(
            MessageType::Gossip,
            self.self_id,
            peer,
            counter,
            payload.len() as u16,
        )
        .with_version(self.wire_version(peer));
        let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
        if encode_frame(&header, &payload, &mut buf).is_ok() {
            let _ = link.send(Bytes::from(buf)).await;
            self.gossip_frames_sent.fetch_add(1, Ordering::Relaxed);
            self.gossip_bytes_sent
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
    }

    /// Phase 5A：向全体活跃邻居发送 Digest-First 周期反熵摘要帧（单帧 ~45B）。
    async fn send_digest_anti_entropy(&self) {
        let blocked = self.blocked_snapshot();
        let peers: Vec<(NodeId, Arc<dyn PeerLink>)> = {
            let links = self.links.lock().await;
            links
                .iter()
                .filter(|(id, _)| !blocked.contains(*id))
                .map(|(id, link)| (*id, link.clone()))
                .collect()
        };
        if peers.is_empty() {
            return;
        }
        let digest = { self.gossip.lock().await.digest() };
        let Ok(payload) = encode_msg(&GossipMessage::digest_only(digest)) else {
            return;
        };
        for (peer, link) in &peers {
            let counter = self.counter.fetch_add(1, Ordering::Relaxed);
            let header = Header::new(
                MessageType::Gossip,
                self.self_id,
                *peer,
                counter,
                payload.len() as u16,
            )
            .with_version(self.wire_version(*peer));
            let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
            if encode_frame(&header, &payload, &mut buf).is_ok() {
                let _ = link.send(Bytes::from(buf)).await;
                self.gossip_frames_sent.fetch_add(1, Ordering::Relaxed);
                self.gossip_bytes_sent
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
        }
    }

    /// 向邻居扩散描述符（Phase 5A：按 `MAX_FRAME - 512` 字节预算贪心合包，单条超限走跨帧分片）；
    /// `exclude` 为来源邻居（水平分割）。
    async fn flood(&self, descriptors: Vec<NodeDescriptor>, exclude: Option<NodeId>) {
        let blocked = self.blocked_snapshot();
        let descriptors: Vec<NodeDescriptor> = descriptors
            .into_iter()
            .filter(|d| !blocked.contains(&d.node_id))
            .collect();
        if descriptors.is_empty() {
            return;
        }
        let peers: Vec<(NodeId, Arc<dyn PeerLink>)> = {
            let links = self.links.lock().await;
            links
                .iter()
                .filter(|(id, _)| Some(**id) != exclude && !blocked.contains(*id))
                .map(|(id, link)| (*id, link.clone()))
                .collect()
        };
        if peers.is_empty() {
            return;
        }
        let budget = MAX_FRAME.saturating_sub(512);
        let encode_batch = |descs: &[NodeDescriptor]| -> Option<Vec<u8>> {
            encode_msg(&GossipBatchRef { descriptors: descs }).ok()
        };
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let mut oversized: Vec<NodeDescriptor> = Vec::new();
        let mut current: Vec<NodeDescriptor> = Vec::new();
        for desc in descriptors {
            current.push(desc);
            let fits = encode_batch(&current)
                .as_ref()
                .is_some_and(|p| p.len() <= budget);
            if fits {
                continue;
            }
            let desc = current.pop().expect("刚 push 的描述符必定存在");
            if !current.is_empty() {
                if let Some(p) = encode_batch(&current) {
                    payloads.push(p);
                }
                current.clear();
            }
            let single = encode_batch(std::slice::from_ref(&desc));
            let single_len = single.as_ref().map(|p| p.len()).unwrap_or(usize::MAX);
            if single_len <= budget {
                current.push(desc);
            } else if single_len <= MAX_FRAME {
                if let Some(p) = single {
                    payloads.push(p);
                }
            } else {
                self.note_oversized_descriptor(&desc, "flood");
                oversized.push(desc);
            }
        }
        if !current.is_empty() {
            if let Some(p) = encode_batch(&current) {
                payloads.push(p);
            }
        }
        for payload in payloads {
            if payload.len() > MAX_FRAME {
                continue;
            }
            for (peer, link) in &peers {
                let counter = self.counter.fetch_add(1, Ordering::Relaxed);
                let header = Header::new(
                    MessageType::Gossip,
                    self.self_id,
                    *peer,
                    counter,
                    payload.len() as u16,
                )
                .with_version(self.wire_version(*peer));
                let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
                if encode_frame(&header, &payload, &mut buf).is_ok() {
                    let _ = link.send(Bytes::from(buf)).await;
                    self.gossip_frames_sent.fetch_add(1, Ordering::Relaxed);
                    self.gossip_bytes_sent
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
            }
        }
        for desc in &oversized {
            self.send_descriptor_fragments(&peers, desc).await;
        }
    }

    /// 本机邻居声明快照：成员取自活跃链路，数值取**本机 Ping/Pong 实测**。
    ///
    /// H0-2：`loss_rate` 以前恒为 `0.0`，Dijkstra 因此把「30% 丢包的直连边」当零成本边，
    /// 真实丢包永远进不了 LSDB。现取每邻居丢包窗口并量化到 0.01（见 [`quantize_loss`]）；
    /// `rtt_ms` 未测出时给 [`MIN_EDGE_RTT_MS`] 而不是 0。
    ///
    /// 结果按 `node_id` 排序：`HashMap` 迭代顺序不稳定，不排序会让「声明是否变化」的
    /// 判定随调度抖动，白白触发重签。
    async fn current_neighbors(&self) -> (Vec<NeighborEntry>, Vec<NodeId>) {
        // 所有活跃链路都写入邻居声明：边缘房间 RoomLink 也是本机到对端的真实
        // 单跳链路，必须保留双向边才能让在线判定/直发与旧客户端保活成立。
        // 不可中转语义单独写入描述符 `nt` 列表，由路由层禁止它做第三方跳板。
        let links: Vec<(NodeId, bool)> = {
            self.links
                .lock()
                .await
                .iter()
                .map(|(id, link)| (*id, link.is_transit_capable()))
                .collect()
        };
        let mut non_transit: Vec<NodeId> = links
            .iter()
            .filter(|(_, transit)| !*transit)
            .map(|(id, _)| *id)
            .collect();
        non_transit.sort_by_key(|id| id.0);
        let peers: Vec<NodeId> = links.into_iter().map(|(id, _)| id).collect();
        let measurements = { self.measurements.lock().await.clone() };
        // H3-2：质量样本只取一次快照（锁不与下面的丢包窗口嵌套持有）。
        let quality = { self.quality.lock().await.clone() };
        let mut neighbors: Vec<NeighborEntry> = {
            let windows = self.loss_windows.lock().await;
            peers
                .iter()
                .map(|peer| {
                    let q = quality.get(peer).copied().filter(|q| q.samples > 0);
                    // 无质量样本（刚建链/未发过 Ping）时退回最近一次 RTT，再退回下限。
                    let rtt_ms = q
                        .map(|q| (q.rtt_ewma.round() as u32).max(1))
                        .or_else(|| measurements.get(peer).copied().filter(|rtt| *rtt > 0))
                        .unwrap_or(MIN_EDGE_RTT_MS);
                    NeighborEntry {
                        node_id: *peer,
                        rtt_ms,
                        loss_rate: quantize_loss(
                            windows.get(peer).map(LossWindow::loss_rate).unwrap_or(0.0),
                        ),
                        rtt_min_ms: q.map(|q| q.rtt_min),
                        jitter_ms: q.map(|q| q.jitter.round() as u32),
                    }
                })
                .collect()
        };
        neighbors.sort_by_key(|n| n.node_id.0);
        (neighbors, non_transit)
    }

    /// 与本机有**新鲜链路**的邻居（裁剪本机描述符时必须保留）。
    ///
    /// 判据：链路仍在（`links` 里）且未过活性超时（`liveness_expired`）。
    /// 从未收到过帧的新链路按「新鲜」处理（与活性判定的既有语义一致）。
    async fn fresh_link_neighbors(&self) -> Vec<NodeId> {
        let links: Vec<(NodeId, Arc<dyn PeerLink>)> = {
            let links = self.links.lock().await;
            links.iter().map(|(id, link)| (*id, link.clone())).collect()
        };
        let last_seen = { self.last_seen.lock().await.clone() };
        let sticky = { self.sticky_links.lock().await.clone() };
        let now = Instant::now();
        let normal_budget = self.normal_liveness_timeout();
        links
            .into_iter()
            .filter(|(id, link)| {
                sticky.contains(id)
                    || !liveness_expired_with(
                        last_seen.get(id).copied(),
                        link.has_fallback(),
                        normal_budget,
                        now,
                    )
            })
            .map(|(id, _)| id)
            .collect()
    }

    /// 由当前活跃链路 + 实测值重建本地邻居声明、重签、重算并返回快照。
    ///
    /// H0-2：**不是每次调用都重签**。邻居成员变化立刻发布（拓扑收敛优先）；仅数值
    /// 变化时由 [`should_publish`] 判定：跨过阈值且距上次发布 ≥ [`NEIGHBOR_SYNC_INTERVAL`]
    /// 才重签。无实质变化时返回空快照，调用方的泛洪自然成为空操作。
    async fn sync_neighbors(&self) -> Result<Vec<NodeDescriptor>, RoutingError> {
        let (neighbors, non_transit) = self.current_neighbors().await;
        {
            // 锁纪律：`sync_state` 与 `gossip` 不嵌套持有。
            let mut state = self.sync_state.lock().await;
            let since = state.at.map(|at| at.elapsed());
            let transit_changed = state.published_non_transit != non_transit;
            if !transit_changed && !should_publish(&state.published, &neighbors, since) {
                return Ok(Vec::new());
            }
            state.published = neighbors.clone();
            state.published_non_transit = non_transit.clone();
            state.at = Some(Instant::now());
        }
        // 与本机有新鲜链路的邻居受保护：裁剪本机描述符时不能整条删掉它们
        // （双向边确认靠成员关系，删了等于自己断链）。
        let protected = self.fresh_link_neighbors().await;
        let mut gossip = self.gossip.lock().await;
        gossip.set_protected_neighbors(protected);
        gossip.set_non_transit_neighbors(non_transit);
        gossip.set_neighbors(neighbors, &self.identity)?;
        gossip.recompute(&self.tables);
        self.recompute_count.fetch_add(1, Ordering::Relaxed);
        Ok(gossip.snapshot())
    }

    fn stop_tasks(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        // 亦取消可能正在写另一条拥塞链路的收包任务。
        self.receive_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abort_all();
        if let Some(task) = self
            .maintenance_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            task.abort();
        }
    }

    /// N3：拷贝一份被拒绝对端集合（快照只读，克隆后不再持有任何锁/守卫）。
    fn blocked_snapshot(&self) -> HashSet<NodeId> {
        (**self.blocked.load()).clone()
    }

    /// N3：该对端是否被拒绝（热路径读无锁快照，不取锁）。
    fn is_blocked(&self, id: NodeId) -> bool {
        self.blocked.load().contains(&id)
    }

    /// N3：在 `blocked_write` 串行下 COW 更新被拒绝对端集合。
    fn update_blocked<T>(&self, update: impl FnOnce(&mut HashSet<NodeId>) -> T) -> T {
        let _guard = self.blocked_write.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = (**self.blocked.load()).clone();
        let out = update(&mut next);
        self.blocked.store(Arc::new(next));
        out
    }

    /// M6：整体替换路径覆盖表（写者串行，读路径无锁）。
    ///
    /// P5：Path Manager 每秒都会以「当前存活链路」重算一次覆盖表；内容未变时
    /// 直接返回，避免无意义的 ArcSwap 发布与新 HashMap 分配。
    fn replace_path_overrides(&self, overrides: HashMap<NodeId, NodeId>) {
        let _guard = self
            .path_overrides_write
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if **self.path_overrides.load() == overrides {
            return;
        }
        self.path_overrides.store(Arc::new(overrides));
    }

    /// 摘除某目的地的路径覆盖条目（若存在才 COW 替换）。
    fn remove_path_override(&self, dst: NodeId) {
        let _guard = self
            .path_overrides_write
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = self.path_overrides.load();
        if !cur.contains_key(&dst) {
            return;
        }
        let mut next = (**cur).clone();
        next.remove(&dst);
        self.path_overrides.store(Arc::new(next));
    }

    /// P2.10：记录/刷新中继下一跳缓存。
    ///
    /// 转发热路径：读快照，命中同一主用只原子刷新时间戳后返回（零分配、零锁）；
    /// 首次记录或主用变化才在 `relay_hops_write` 下 COW 替换整张表。
    fn record_relay_hop(&self, dst: NodeId, next: NodeId, now_ms: u64) {
        {
            let cur = self.relay_hops.load();
            if let Some(entry) = cur.get(&dst) {
                if entry.next == next {
                    entry.touch(now_ms);
                    return;
                }
            }
        }
        let _guard = self
            .relay_hops_write
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = self.relay_hops.load_full();
        let mut next_map = (*cur).clone();
        next_map.insert(dst, Arc::new(RelayHopEntry::new(next, now_ms)));
        self.relay_hops.store(Arc::new(next_map));
    }

    /// P2.10：读取仍在有效期内的缓存下一跳（无锁快照）。
    fn cached_relay_hop(&self, dst: NodeId, now_ms: u64) -> Option<NodeId> {
        let map = self.relay_hops.load();
        let entry = map.get(&dst)?;
        (now_ms.saturating_sub(entry.at_ms()) <= RELAY_HOP_CACHE_TTL_MS).then_some(entry.next)
    }

    async fn remove_peer_if_current(
        &self,
        peer: NodeId,
        observed: &Arc<dyn PeerLink>,
        receiver: Option<&Arc<tokio::sync::Notify>>,
    ) {
        let install_guard = self.install_lock.lock().await;
        if let Some(token) = receiver {
            if !self
                .link_cancel
                .load()
                .get(&peer)
                .is_some_and(|active| Arc::ptr_eq(active, token))
            {
                return;
            }
        }
        let mut links = self.links.lock().await;
        if !links
            .get(&peer)
            .is_some_and(|active| Arc::ptr_eq(active, observed))
        {
            return; // 失效检测/收包退出之后，已有另一条链路完成安装。
        }
        links.remove(&peer);
        drop(links);
        {
            // 取消通知表是无锁快照（写者都在 `install_lock` 内串行），按值 COW 摘除。
            let cancels = self.link_cancel.load();
            if cancels.contains_key(&peer) {
                let mut next = (**cancels).clone();
                if let Some(cancel) = next.remove(&peer) {
                    cancel.notify_one();
                }
                self.link_cancel.store(Arc::new(next));
            }
        }
        {
            self.last_seen.lock().await.remove(&peer);
        }
        {
            self.pong_seen.lock().await.remove(&peer);
        }
        // P2.7：摘除链路时清理实测旁路状态（计数 + 丢包窗口）。
        // 不动 `measurements` 的写入语义与 `sync_neighbors` 的 Gossip 行为：
        // 陈旧 RTT 条目由 `link_qualities()` / 调用方按活跃窗口过滤。
        self.clear_loss_state(peer);
        {
            self.loss_windows.lock().await.remove(&peer);
            self.ping_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&peer);
            self.peer_last_active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&peer);
        }
        // H3-2：邻居摘除后丢弃其质量样本（重连重建基线，不继承旧抖动）。
        {
            self.quality.lock().await.remove(&peer);
        }
        {
            self.udp_probes.lock().await.remove(&peer);
        }
        // 通知传输层清理该地址的条目：否则对端重新上线后的首帧会被投进「死链路」的
        // 通道，从此不再触发入站发现 → 启动期互等死锁（真机实测发现）。
        if let Some(addr) = observed.peer_addr() {
            let cleanup = self.link_cleanup.load_full();
            if let Some(f) = cleanup.as_ref() {
                f(peer, addr);
            }
        }
        drop(install_guard);
        if let Ok(snapshot) = self.sync_neighbors().await {
            self.flood(snapshot, None).await;
        }
    }

    /// 维护循环（后台任务）。
    ///
    /// 只持有 `Weak<Inner>`：Router 句柄全部丢弃后 `upgrade()` 失败，任务自行退出，
    /// 不再出现「Router 已死、维护协程永久空转」的泄漏（ISS-P2-09 / AUD-REL-01）。
    async fn maintenance(weak: Weak<Inner>) {
        let mut tick = tokio::time::interval(MAINTENANCE_TICK);
        // 卡顿/调度延迟后不得连发补偿 tick：突发 tick 会在极短时间内重复采样同一个
        // Pong 计数，把「一次未及应答」放大成多个丢包样本（与 `monitor.rs` 同纪律）。
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut ticks = 0u64;
        loop {
            tick.tick().await;
            let Some(inner) = weak.upgrade() else {
                // 最后一个 Router 句柄已释放：维护任务随之退出。
                return;
            };
            if inner.closed.load(Ordering::SeqCst) {
                // 显式停机：立即退出。
                return;
            }
            ticks += 1;
            inner.maintenance_round(ticks).await;
        }
    }

    /// 单个维护 tick 的全部工作（活性探测 / 声明同步 / 摘除 / 租约续期）。
    async fn maintenance_round(&self, ticks: u64) {
        {
            let peers: Vec<(NodeId, Arc<dyn PeerLink>)> = {
                let links = self.links.lock().await;
                links.iter().map(|(id, link)| (*id, link.clone())).collect()
            };
            // Phase 3：按每邻居业务空闲时长与省电模式计算本 tick 是否发送 Ping。
            let now_ms = monotonic_ms();
            let power_save = self.power_save.load(Ordering::Relaxed);
            let ping_plan: HashMap<NodeId, (u64, u64)> = {
                let mut active = self
                    .peer_last_active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                peers
                    .iter()
                    .map(|(peer, _)| {
                        let last = *active.entry(*peer).or_insert(now_ms);
                        let idle_ms = now_ms.saturating_sub(last);
                        let interval = adaptive_ping_interval_ticks(idle_ms, power_save);
                        (*peer, (idle_ms, interval))
                    })
                    .collect()
            };
            // P2.7：推进每邻居 Ping/Pong 滑动窗口（**唯一写入点**，全程只在
            // maintenance tick 内）。仅对上一 tick 确实发出过 Ping 的邻居推进样本，
            // 避免空闲降频跳过探测时制造假丢包。
            {
                let tallies = self.pong_tallies.load_full();
                let inflight = std::mem::take(
                    &mut *self.ping_inflight.lock().unwrap_or_else(|e| e.into_inner()),
                );
                let mut windows = self.loss_windows.lock().await;
                for (peer, _) in &peers {
                    let entry = windows.entry(*peer).or_default();
                    if !entry.initialized || inflight.contains(peer) {
                        let total = tallies
                            .get(peer)
                            .map(|t| t.load(Ordering::Relaxed))
                            .unwrap_or(0);
                        entry.record(total);
                    }
                }
            }
            // P1.5b：**双向**活性 —— 直连入口连续收不到 Pong（本机 Ping 发得出去、
            // 对端却没回）就不是健康链路：让双入口链路立刻把出口切回中继。
            // 只在活跃探测期（interval == 1）判定，避免空闲降频期间误降级直连。
            {
                let mut seen = self.pong_seen.lock().await;
                let now = Instant::now();
                for (peer, link) in &peers {
                    if link.is_relayed() {
                        continue;
                    }
                    let interval = ping_plan.get(peer).map(|(_, iv)| *iv).unwrap_or(1);
                    if interval > 1 {
                        continue;
                    }
                    let stale = seen
                        .get(peer)
                        .map(|t| now.duration_since(*t) > LINK_PROBE_TIMEOUT)
                        .unwrap_or(false);
                    if stale && link.demote_direct() {
                        seen.insert(*peer, now);
                        tracing::info!(%peer, "双向活性失效：出口已回落中继");
                    }
                }
            }
            // 活性探测：按自适应周期向邻居发 Ping。
            //
            // P1.6b：走 `send_probe` 而不是 `send` —— 双入口链路在「直连入口不新鲜」时
            // 仍会尝试直连。否则两端都改走中继后，没有任何帧走直连，双方直连入口
            // 永远凉，互相把对方锁死在中继上（真机：`路径档位=direct` 但 82% 走中继）。
            // Ping 是可丢弃帧，丢一个只影响丢包统计，不会让业务数据掉包。
            let mut sent_this_tick = Vec::new();
            for (peer, link) in &peers {
                let interval = ping_plan.get(peer).map(|(_, iv)| *iv).unwrap_or(1);
                if !ticks.is_multiple_of(interval) {
                    continue;
                }
                let ping = Ping {
                    timestamp_ms: monotonic_ms(),
                    nonce: peer.0[0] as u64,
                };
                if let Ok(payload) = encode_msg(&ping) {
                    let counter = self.counter.fetch_add(1, Ordering::Relaxed);
                    let header = Header::new(
                        MessageType::Ping,
                        self.self_id,
                        *peer,
                        counter,
                        payload.len() as u16,
                    )
                    .with_version(self.wire_version(*peer))
                    .with_flags(Flags::empty().with_ack_req(true));
                    let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
                    if encode_frame(&header, &payload, &mut buf).is_ok() {
                        // PLAT-3：发送必须有界，否则静默失联的 WSS 写阻塞会让维护
                        // 循环无法走到下方活性摘除，链路永远不重建。
                        let _ = tokio::time::timeout(
                            LINK_PROBE_SEND_TIMEOUT,
                            link.send_probe(Bytes::from(buf)),
                        )
                        .await;
                        sent_this_tick.push(*peer);
                    }
                }
            }
            if !sent_this_tick.is_empty() {
                let mut inflight = self.ping_inflight.lock().unwrap_or_else(|e| e.into_inner());
                for peer in sent_this_tick {
                    inflight.insert(peer);
                }
            }
            // H0-2：把**实测** RTT/丢包率写进本机邻居声明并扩散。
            //
            // 这是「真实丢包进 LSDB」的唯一通道：`sync_neighbors` 原本只在建链/
            // 摘链时被调用，丢包率又恒为 0.0，于是 Dijkstra 永远看不到链路恶化。
            // 每 1s 评估一次，内部再按阈值节流（无实质变化不重签）。
            if ticks.is_multiple_of(NEIGHBOR_SYNC_TICKS) {
                if let Ok(snapshot) = self.sync_neighbors().await {
                    self.flood(snapshot, None).await;
                }
            }
            // Phase 5A：Digest-First 周期反熵（稳态仅发 ~45B 摘要，一致即跳过快照）。
            if ticks.is_multiple_of(ANTI_ENTROPY_TICKS) {
                self.send_digest_anti_entropy().await;
            }
            // 活性超时摘除故障邻居。
            let dead: Vec<_> = {
                let last_seen = self.last_seen.lock().await;
                let sticky = self.sticky_links.lock().await;
                let now = Instant::now();
                let normal_budget = self.normal_liveness_timeout();
                peers
                    .iter()
                    .filter(|(id, link)| {
                        // 对端级：整条对端全无帧。从未收到过帧时**不**立即摘除
                        // （否则新链路会在收到第一个帧前被误判并断开）。
                        // P1.5b：有中继兜底的链路用长超时（它可能只在一个入口安静），
                        // 拆链会关闭接收通道并引发「重建→再拆」抖动（真机 4–5s 环）。
                        // P2.11：配置中继链路在无业务时天然静默，必须豁免通用活性
                        // 摘除；其会话失联由心跳无应答计数负责。
                        if sticky.contains(id) {
                            return false;
                        }
                        let peer_dead = liveness_expired_with(
                            last_seen.get(id).copied(),
                            link.has_fallback(),
                            normal_budget,
                            now,
                        );
                        // P1.5b：不再做「链路级」活性摘除 —— 双入口链路的出口
                        // 自愈（直连不新鲜即走中继），拆链只会制造抖动。
                        peer_dead
                    })
                    .cloned()
                    .collect()
            };
            for (peer, link) in dead {
                // P1.5b 诊断：摘除原因必须可见（真机就靠它区分「中性超时」与「拆链抖动」）。
                tracing::info!(%peer, "活性超时：摘除邻居");
                self.remove_peer_if_current(peer, &link, None).await;
            }
            // 租约过期摘除 + 重算（Phase 0：仅在确实有节点过期时才重算，消除静止网络每秒 5 次全图 Dijkstra）。
            {
                let mut gossip = self.gossip.lock().await;
                if gossip.expire() {
                    gossip.recompute(&self.tables);
                    self.recompute_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            // 周期性自身续租。
            if ticks.is_multiple_of(LEASE_REFRESH_TICKS) {
                let snapshot = {
                    let mut gossip = self.gossip.lock().await;
                    if gossip.refresh(&self.identity).is_ok() {
                        gossip.recompute(&self.tables);
                        self.recompute_count.fetch_add(1, Ordering::Relaxed);
                        Some(gossip.snapshot())
                    } else {
                        None
                    }
                };
                if let Some(snapshot) = snapshot {
                    self.flood(snapshot, None).await;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// P2.7 丢包率滑动窗口单测（纯逻辑、确定性；不触网、不依赖时钟）
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::{
        liveness_expired, liveness_expired_with, monotonic_ms, quantize_loss, should_publish,
        LossWindow, Router, FALLBACK_LIVENESS_TIMEOUT, LIVENESS_TIMEOUT, LOSS_MIN_SAMPLES,
        LOSS_WINDOW_TICKS,
    };
    use bytes::Bytes;
    use mobihop_crypto::identity::{IdentityKey, TunnelKey};
    use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::Instant;

    fn neighbor(id: u8, rtt_ms: u32, loss_rate: f64) -> crate::descriptor::NeighborEntry {
        crate::descriptor::NeighborEntry {
            node_id: NodeId([id; 8]),
            rtt_ms,
            loss_rate,
            ..Default::default()
        }
    }

    /// H0-2 时钟：必须是**进程内 elapsed**，不能是 epoch 毫秒。
    ///
    /// 这是回退到墙钟的回归防线：NTP 校时会让 `SystemTime` 跳变，而 RTT 是
    /// 「发时戳 − 收时戳」，跳快会算出 0ms 的零成本边、跳慢则凭空造出坏链路。
    #[test]
    fn clock_is_monotonic_and_not_wall_clock() {
        let first = monotonic_ms();
        let second = monotonic_ms();
        assert!(second >= first, "单调时钟不得回退");
        assert!(
            first < 86_400_000,
            "应为进程启动后的 elapsed（<1 天），而 epoch 毫秒约 1.7e12；实际 {first}"
        );
    }

    /// H0-2：丢包率量化到 0.01（避免签名基线被第 N 位小数抖动推翻）。
    #[test]
    fn loss_rate_is_quantized_to_hundredth() {
        assert_eq!(quantize_loss(0.0), 0.0);
        assert_eq!(quantize_loss(0.3049), 0.3);
        assert_eq!(quantize_loss(0.3051), 0.31);
        assert_eq!(quantize_loss(-0.2), 0.0, "下限夹到 0");
        assert_eq!(quantize_loss(1.7), 1.0, "上限夹到 1");
    }

    /// H0-2：连续小抖动不得反复重签（否则 200ms 一次 Ed25519 + 全网泛洪）。
    #[test]
    fn publish_is_throttled_for_measurement_jitter() {
        let base = vec![neighbor(1, 100, 0.0)];
        // 首次（上次发布为空）必须发布：把当前声明推出去。
        assert!(should_publish(&[], &base, None));
        // 已经发布过同样的声明 → 不得重签。
        assert!(!should_publish(&base, &base, None));
        let published = base.clone();

        let mut bumps = 0;
        for i in 0..10u32 {
            // RTT ±2ms、丢包 ±0.01，全部在阈值内。
            let jittered = vec![neighbor(1, 102 - (i % 3), 0.01 * (i % 2) as f64)];
            if should_publish(&published, &jittered, Some(Duration::from_millis(400))) {
                bumps += 1;
            }
        }
        assert_eq!(bumps, 0, "阈值内的抖动一次都不该重签");
    }

    /// H0-2：跨过阈值才重签，且要等满 1s 节流窗口。
    #[test]
    fn publish_triggers_on_material_change_after_window() {
        let base = vec![neighbor(1, 100, 0.0)];
        // RTT +20%（≥15% 且 ≥10ms）且已过窗口。
        assert!(should_publish(
            &base,
            &[neighbor(1, 120, 0.0)],
            Some(Duration::from_secs(1))
        ));
        // 丢包 +6 个百分点。
        assert!(should_publish(
            &base,
            &[neighbor(1, 100, 0.06)],
            Some(Duration::from_secs(1))
        ));
        // 跨阈值但距上次发布不足 1s → 等下一轮，不重签。
        assert!(!should_publish(
            &base,
            &[neighbor(1, 200, 0.0)],
            Some(Duration::from_millis(500))
        ));
        // 未跨阈值 → 哪怕已过窗口也不重签。
        assert!(!should_publish(
            &base,
            &[neighbor(1, 105, 0.04)],
            Some(Duration::from_secs(5))
        ));
    }

    /// H0-2：成员变化不受节流限制（新邻居必须立刻扩散，否则收敛要等反熵）。
    #[test]
    fn publish_membership_change_bypasses_throttle() {
        let base = vec![neighbor(1, 100, 0.0)];
        assert!(should_publish(
            &base,
            &[neighbor(1, 100, 0.0), neighbor(2, 1, 0.0)],
            Some(Duration::from_millis(1))
        ));
        assert!(should_publish(&base, &[], Some(Duration::from_millis(1))));
    }

    #[test]
    fn udp_probe_window_only_samples_when_a_probe_was_sent() {
        let mut w = super::UdpProbeWindow::default();
        let t = Instant::now();
        let arrival = t + Duration::from_millis(31);
        let pong = |nonce| mobihop_proto::Pong {
            nonce,
            timestamp_ms: 17,
        };
        assert_eq!(w.quality(t), (0.0, 0, None));
        for n in 0..6 {
            w.sent(Some((n, 17)), t);
        }
        assert_eq!(w.quality(arrival), (0.0, 0, None), "在飞不是丢包");
        for n in (0..5).rev() {
            assert!(w.reply(&pong(n), arrival));
        }
        assert!(!w.reply(&pong(0), arrival));
        assert_eq!(w.quality(arrival), (0.0, 5, Some(31)));
        assert_eq!(
            w.quality(t + super::LINK_PROBE_TIMEOUT),
            (1.0 / 6.0, 6, Some(31))
        );
        assert!(!w.reply(&pong(5), t + super::LINK_PROBE_TIMEOUT));
    }

    #[test]
    fn liveness_uses_normal_budget_for_plain_link() {
        let now = Instant::now();
        assert!(!liveness_expired(None, false, now), "新链路不得立即判死");
        assert!(!liveness_expired(Some(now - LIVENESS_TIMEOUT), false, now));
        assert!(liveness_expired(
            Some(now - LIVENESS_TIMEOUT - std::time::Duration::from_millis(1)),
            false,
            now
        ));
    }

    #[test]
    fn liveness_uses_fallback_budget_when_relay_exists() {
        let now = Instant::now();
        let stale_plain = now - LIVENESS_TIMEOUT - std::time::Duration::from_millis(1);
        assert!(
            !liveness_expired(Some(stale_plain), true, now),
            "有中继兜底时不能用 2s 预算拆链"
        );
        assert!(liveness_expired(
            Some(now - FALLBACK_LIVENESS_TIMEOUT - std::time::Duration::from_millis(1)),
            true,
            now
        ));
    }

    #[test]
    fn liveness_budget_is_configurable() {
        let now = Instant::now();
        let age = now - Duration::from_secs(10);
        // 10s 未收到帧：默认 15s 预算不摘除，显式调到 5s 则摘除。
        assert!(!liveness_expired(Some(age), false, now));
        assert!(liveness_expired_with(
            Some(age),
            false,
            Duration::from_secs(5),
            now
        ));
        // 显式调大到 30s：15s 陈旧也不摘除。
        let age15 = now - Duration::from_secs(16);
        assert!(liveness_expired(Some(age15), false, now));
        assert!(!liveness_expired_with(
            Some(age15),
            false,
            Duration::from_secs(30),
            now
        ));
        // 有中继兜底时预算取 max(30s, 普通预算)。
        assert!(!liveness_expired_with(
            Some(now - Duration::from_secs(35)),
            true,
            Duration::from_secs(40),
            now
        ));
        assert!(liveness_expired_with(
            Some(now - Duration::from_secs(41)),
            true,
            Duration::from_secs(40),
            now
        ));
    }

    #[test]
    fn first_tick_only_establishes_baseline() {
        let mut w = LossWindow::default();
        w.record(0);
        assert_eq!(w.samples(), 0, "首 tick 不应凭空产生一个「丢包」样本");
        assert_eq!(w.loss_rate(), 0.0, "样本不足返回 0.0");
    }

    #[test]
    fn insufficient_samples_never_report_loss() {
        let mut w = LossWindow::default();
        w.record(0); // 基线
                     // 连续 (LOSS_MIN_SAMPLES - 1) 个「未收到 Pong」样本。
        for _ in 0..(LOSS_MIN_SAMPLES as usize - 1) {
            w.record(0);
        }
        assert!(w.samples() < LOSS_MIN_SAMPLES);
        assert_eq!(w.loss_rate(), 0.0, "样本不足不得误报丢包");
    }

    #[test]
    fn loss_rate_reflects_answered_ratio() {
        let mut w = LossWindow::default();
        w.record(0); // 基线
                     // 10 个 Pong 全部收到 → 0% 丢包。
        for i in 1..=10 {
            w.record(i);
        }
        assert_eq!(w.samples(), 10);
        assert!((w.loss_rate() - 0.0).abs() < 1e-9);
        // 再来 10 个 tick 一个 Pong 都没收到 → 窗口 (20) 内一半丢失 → 0.5。
        for _ in 0..10 {
            w.record(10);
        }
        assert_eq!(w.samples(), LOSS_WINDOW_TICKS as u32);
        assert!(
            (w.loss_rate() - 0.5).abs() < 1e-9,
            "实测：{:?}",
            w.loss_rate()
        );
    }

    fn self_frame(id: mobihop_proto::NodeId, msg_type: MessageType) -> Bytes {
        let header = Header::new(msg_type, id, id, 1, 1);
        let mut buf = Vec::new();
        encode_frame(&header, &[0u8], &mut buf).unwrap();
        Bytes::from(buf)
    }

    /// D8-P4：存放在 `Router::Inner` 里的回调只能用弱句柄，否则 `Inner` 自引用，
    /// 最后一个 Router 句柄丢弃后仍不析构（多实例热重启时旧 UDP 端口不释放）。
    #[tokio::test]
    async fn link_cleanup_weak_handle_does_not_keep_router_alive() {
        let (router, _data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).expect("router init");
        let weak = router.downgrade();
        assert!(weak.upgrade().is_some(), "持有强句柄时应可升级");
        router.set_link_cleanup(Arc::new(move |_, _| {
            let _ = weak.upgrade();
        }));
        let after_drop = router.downgrade();
        drop(router);
        assert!(
            after_drop.upgrade().is_none(),
            "链路清理回调不得让 Router/Inner 存活"
        );
    }

    #[tokio::test]
    async fn dataplane_gate_drops_business_frames_not_control_frames() {
        let (router, mut data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).expect("router init");
        let id = router.self_id();
        router.set_dataplane_enabled(false);

        router
            .send_frame(self_frame(id, MessageType::Data))
            .await
            .expect("paused send should be a no-op, not an error");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), data_rx.recv())
                .await
                .is_err(),
            "暂停后不得交付业务数据"
        );

        // 控制帧仍可交付：控制台/拓扑活性不因暂停而断开。
        router
            .send_frame(self_frame(id, MessageType::Ping))
            .await
            .expect("control frame");
        let frame = tokio::time::timeout(std::time::Duration::from_millis(200), data_rx.recv())
            .await
            .expect("control frame should be delivered")
            .expect("data channel open");
        assert_eq!(
            mobihop_proto::decode_frame(&frame).unwrap().0.msg_type,
            MessageType::Ping
        );

        router.set_dataplane_enabled(true);
        router
            .send_frame(self_frame(id, MessageType::Data))
            .await
            .expect("resumed send");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), data_rx.recv())
                .await
                .is_ok(),
            "恢复后业务数据应重新交付"
        );
    }

    #[test]
    fn window_is_bounded_and_slides() {
        let mut w = LossWindow::default();
        w.record(0);
        for i in 1..=(LOSS_WINDOW_TICKS as u64 + 7) {
            w.record(i); // 每个 tick 都收到 Pong
        }
        assert_eq!(w.samples(), LOSS_WINDOW_TICKS as u32, "窗口应有上界");
        assert!((w.loss_rate() - 0.0).abs() < 1e-9, "滑动后仍应 0% 丢包");
    }

    #[tokio::test]
    async fn replace_link_resets_stale_quality_and_sync_throttle() {
        use mobihop_transport::memory::{LinkConfig, MemoryNetwork};

        let (router, _data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).expect("router init");
        let self_id = router.self_id();
        let peer = IdentityKey::generate().node_id();
        let net = MemoryNetwork::new(42);
        let (link_relay, _peer_relay) = net.add_link(self_id, peer, LinkConfig::default());
        router
            .add_link(peer, Arc::new(link_relay))
            .await
            .expect("add relay link");

        // 模拟旧中继链路留下高延迟 + 大抖动样本，且刚刚发布过邻居宣告（处于节流窗口内）。
        router.inner.measurements.lock().await.insert(peer, 480);
        {
            let mut q = router.inner.quality.lock().await;
            let entry = q.entry(peer).or_default();
            entry.record(480);
            entry.record(240);
        }
        let stale_neighbors = router.inner.current_neighbors().await.0;
        assert!(stale_neighbors[0].rtt_ms > 200);
        assert!(stale_neighbors[0].jitter_ms.unwrap_or(0) > 0);
        {
            let mut sync = router.inner.sync_state.lock().await;
            sync.published = stale_neighbors;
            sync.at = Some(Instant::now());
        }

        // 升级到新链路：旧质量样本必须清空，且同步节流立即复位以便马上扩散。
        let (link_direct, _peer_direct) = net.add_link(self_id, peer, LinkConfig::default());
        router
            .replace_link(peer, Arc::new(link_direct))
            .await
            .expect("replace direct link");

        assert!(
            router.inner.measurements.lock().await.get(&peer).is_none(),
            "换链后旧 RTT 测量必须清空"
        );
        assert!(
            router.inner.quality.lock().await.get(&peer).is_none(),
            "换链后旧质量样本必须清空"
        );
        let refreshed = router.inner.current_neighbors().await.0;
        assert_eq!(refreshed.len(), 1);
        assert_eq!(refreshed[0].rtt_ms, super::MIN_EDGE_RTT_MS);
        assert_eq!(refreshed[0].jitter_ms, None);
        // 新链路首次实测（4ms）应直接成为基线，不再被 480ms EWMA 拖累。
        router.inner.note_rtt_quality(peer, 4).await;
        let after_pong = router.inner.current_neighbors().await.0;
        assert_eq!(after_pong[0].rtt_ms, 4);
        assert_eq!(after_pong[0].jitter_ms, Some(0));
    }

    /// 直连模式：真实 TCP 回环链路按「协议 + 对端地址族」标注；
    /// 内存链路（Other）与无链路对端恒为 None，绝不虚构。
    #[tokio::test]
    async fn peer_direct_mode_reports_protocol_and_family() {
        use mobihop_transport::memory::{LinkConfig, MemoryNetwork};
        use std::net::SocketAddr;

        let (router, _data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).expect("router init");
        let self_id = router.self_id();

        // 内存链路：Other → None。
        let mem_peer = IdentityKey::generate().node_id();
        let net = MemoryNetwork::new(7);
        let (mem_link, _peer_side) = net.add_link(self_id, mem_peer, LinkConfig::default());
        router
            .add_link(mem_peer, Arc::new(mem_link))
            .await
            .expect("add memory link");
        assert_eq!(router.peer_direct_mode(mem_peer).await, None);
        // 无链路对端 → None。
        assert_eq!(
            router
                .peer_direct_mode(IdentityKey::generate().node_id())
                .await,
            None
        );

        // TCP/IPv4 回环 → "TCP"。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let tcp_peer = IdentityKey::generate().node_id();
        let tcp_link = mobihop_transport::TcpLink::from_stream(client).expect("tcp link");
        router
            .add_link(tcp_peer, Arc::new(tcp_link))
            .await
            .expect("add tcp link");
        assert_eq!(
            router.peer_direct_mode(tcp_peer).await.as_deref(),
            Some("TCP")
        );

        // 专用 UDP/IPv6 → "UDP6"（DedicatedUdpLink 报告远端 IPv6 地址）。
        let socket = Arc::new(tokio::net::UdpSocket::bind("[::1]:0").await.unwrap());
        let remote6: SocketAddr = "[::1]:51820".parse().unwrap();
        let udp_peer = IdentityKey::generate().node_id();
        let udp_link = mobihop_transport::DedicatedUdpLink::new(socket, remote6);
        router
            .add_link(udp_peer, Arc::new(udp_link))
            .await
            .expect("add udp6 link");
        assert_eq!(
            router.peer_direct_mode(udp_peer).await.as_deref(),
            Some("UDP6")
        );
    }

    #[tokio::test]
    async fn evict_and_network_reset_clear_sticky_links() {
        let (router, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let a = NodeId([1; 8]);
        let b = NodeId([2; 8]);
        router.mark_link_sticky(a).await;
        router.evict(a).await;
        assert!(!router.inner.sticky_links.lock().await.contains(&a));

        router.mark_link_sticky(b).await;
        router.reset_network_state().await;
        assert!(router.inner.sticky_links.lock().await.is_empty());
    }

    /// P4：借用视图 `GossipBatchRef` 的 named 编码必须与
    /// `GossipMessage { descriptors, fragment: None }` **逐字节一致**
    /// （`send_snapshot_to` 用它测体积并直接把同一载荷发出去，容不得字节差异）。
    #[test]
    fn gossip_batch_ref_encoding_matches_gossip_message() {
        let id = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let mut a =
            crate::descriptor::NodeDescriptor::new_with_alias(&id, &tunnel, Some("alpha".into()));
        a.sign(&id).unwrap();
        let mut b =
            crate::descriptor::NodeDescriptor::new_with_alias(&id, &tunnel, Some("beta".into()));
        b.sign(&id).unwrap();
        let batch = vec![a, b];
        let via_ref = mobihop_proto::encode_msg(&super::GossipBatchRef {
            descriptors: &batch,
        })
        .unwrap();
        let via_msg = mobihop_proto::encode_msg(&super::GossipMessage {
            descriptors: batch.clone(),
            fragment: None,
            digest: None,
            need_sync: None,
        })
        .unwrap();
        assert_eq!(via_ref, via_msg);
    }

    /// P4：中继下一跳缓存命中同一主用时只刷新原子时间戳（不重建条目），
    /// 超过 TTL 后不可用，主用变化时替换条目。
    #[tokio::test]
    async fn relay_hop_cache_is_touched_in_place_and_ttl_bounded() {
        let (router, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let dst = NodeId([9; 8]);
        let hop_a = NodeId([1; 8]);
        let hop_b = NodeId([2; 8]);
        assert!(router.inner.cached_relay_hop(dst, 1_000).is_none());
        router.inner.record_relay_hop(dst, hop_a, 1_000);
        assert_eq!(
            router
                .inner
                .cached_relay_hop(dst, 1_000 + super::RELAY_HOP_CACHE_TTL_MS),
            Some(hop_a),
            "TTL 边界内仍可用"
        );
        assert!(
            router
                .inner
                .cached_relay_hop(dst, 1_000 + super::RELAY_HOP_CACHE_TTL_MS + 1)
                .is_none(),
            "超过 TTL 不得再用过期下一跳"
        );
        // 命中同一主用：快照里的条目仍是同一个 Arc，只刷新时间戳。
        let before = router
            .inner
            .relay_hops
            .load_full()
            .get(&dst)
            .cloned()
            .unwrap();
        router.inner.record_relay_hop(dst, hop_a, 2_000);
        let after = router
            .inner
            .relay_hops
            .load_full()
            .get(&dst)
            .cloned()
            .unwrap();
        assert!(Arc::ptr_eq(&before, &after), "同一主用不得重建缓存条目");
        assert!(router
            .inner
            .cached_relay_hop(dst, 2_000 + super::RELAY_HOP_CACHE_TTL_MS)
            .is_some());
        // 主用变化：替换条目。
        router.inner.record_relay_hop(dst, hop_b, 2_500);
        assert_eq!(router.inner.cached_relay_hop(dst, 2_500), Some(hop_b));
    }

    /// Phase 0：静止网络下 `gossip.expire()` 返回 `false` 时，维护轮次不应重算全图路由。
    #[tokio::test]
    async fn idle_maintenance_round_does_not_recompute_without_expiry() {
        let (router, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let before = router.recompute_count();
        // 手动执行「仅在过期时才重算」检查，模拟静止网络的 1s 维护 tick。
        {
            let mut gossip = router.inner.gossip.lock().await;
            if gossip.expire() {
                gossip.recompute(&router.inner.tables);
                router
                    .inner
                    .recompute_count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        assert_eq!(
            router.recompute_count(),
            before,
            "无租约过期时不得触发冗余 Dijkstra 重算"
        );
    }

    #[test]
    fn link_qos_tracks_p95_jitter_and_goodput() {
        let mut q = super::LinkQos::default();
        for i in 0..20u32 {
            let rtt = if i == 19 { 120 } else { 20 };
            q.record_at(rtt, 1_000 + i as u64 * 200);
        }
        q.goodput_bps = 50_000_000;
        assert_eq!(q.rtt_min, 20);
        // nearest-rank P95：19/20 = 95% 的样本 <= 20，故 P95 为 20。
        assert_eq!(q.rtt_p95(), 20);
        // 再来一个 120ms 尖峰（2/21 ≈ 9.5% 尾部），P95 应立刻抬升至 120。
        q.record_at(120, 5_000);
        assert_eq!(q.rtt_p95(), 120);
        assert!(q.jitter > 0.0);
        assert_eq!(q.goodput_bps, 50_000_000);
        assert_eq!(q.samples, 21);
    }

    #[test]
    fn adaptive_ping_cadence_backs_off_and_resumes_on_traffic() {
        // 活跃期：无论是否省电均为每 tick（200ms）。
        assert_eq!(super::adaptive_ping_interval_ticks(0, false), 1);
        assert_eq!(super::adaptive_ping_interval_ticks(14_999, true), 1);
        // 桌面空闲：15s -> 2s(10 ticks)，60s -> 5s(25 ticks)。
        assert_eq!(super::adaptive_ping_interval_ticks(15_000, false), 10);
        assert_eq!(super::adaptive_ping_interval_ticks(60_000, false), 25);
        // 移动/省电（Doze）：15s -> 10s(50 ticks)，60s -> 25s(125 ticks)。
        assert_eq!(super::adaptive_ping_interval_ticks(15_000, true), 50);
        assert_eq!(super::adaptive_ping_interval_ticks(60_000, true), 125);
        // 业务流量到来将 idle_ms 归零，立刻回到 200ms 探测。
        assert_eq!(super::adaptive_ping_interval_ticks(0, true), 1);
    }

    /// 回归：不可中转链路（边缘房间 RoomLink）仍须写入邻居声明，保证本机直发
    /// 与在线判定成立；同时其边不得进入第三方转发专用路由表。
    #[tokio::test]
    async fn non_transit_link_stays_in_topology_but_not_in_transit_table() {
        use mobihop_transport::memory::{LinkConfig, MemoryNetwork};
        use mobihop_transport::{BoxFuture, PeerLink, TransportError};

        struct NonTransitLink(Arc<dyn PeerLink>);
        impl PeerLink for NonTransitLink {
            fn is_transit_capable(&self) -> bool {
                false
            }
            fn is_relayed(&self) -> bool {
                true
            }
            fn has_fallback(&self) -> bool {
                true
            }
            fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
                self.0.send(frame)
            }
            fn send_probe(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
                self.0.send_probe(frame)
            }
            fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
                self.0.recv()
            }
            fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, TransportError>> {
                self.0.recv_batch(max)
            }
        }

        let net = MemoryNetwork::new(7);
        let a = Router::new(IdentityKey::generate(), TunnelKey::generate())
            .unwrap()
            .0;
        let b = Router::new(IdentityKey::generate(), TunnelKey::generate())
            .unwrap()
            .0;
        let (a_id, b_id) = (a.self_id(), b.self_id());
        let (la, lb) = net.add_link(a_id, b_id, LinkConfig::default());
        a.add_link(b_id, Arc::new(NonTransitLink(Arc::new(la))))
            .await
            .unwrap();
        b.add_link(a_id, Arc::new(NonTransitLink(Arc::new(lb))))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if a.tables().next_hop(b_id) == Some(b_id)
                && b.tables().next_hop(a_id) == Some(a_id)
                && a.inner.measurements.lock().await.contains_key(&b_id)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "RoomLink 应保留在拓扑中并被在线判定/直发使用，且 Ping/Pong 应测得 RTT"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(a
            .descriptors()
            .await
            .iter()
            .find(|d| d.node_id == a_id)
            .is_some_and(|d| d.is_non_transit_neighbor(b_id)));
        assert_eq!(a.next_hop(b_id).await, Some(b_id));
        assert_eq!(
            a.tables().transit_route(b_id),
            None,
            "第三方转发表必须剔除不可中转边（即便它对端点本机可达）"
        );
    }

    /// 回归：本机经不可中转 RoomLink 到对端时，若转发表给出更优的多跳
    /// peer-relay 路径（主用下一跳为第三方），不得再被「RoomLink 强制优先」
    /// 覆盖；否则单跳中继腿不可用时永远不会回落到多跳网络。
    #[tokio::test]
    async fn local_origin_respects_peer_relay_over_non_transit_roomlink() {
        use mobihop_transport::memory::{LinkConfig, MemoryNetwork};
        use mobihop_transport::{BoxFuture, PeerLink, TransportError};

        struct NonTransitLink(Arc<dyn PeerLink>);
        impl PeerLink for NonTransitLink {
            fn is_transit_capable(&self) -> bool {
                false
            }
            fn is_relayed(&self) -> bool {
                true
            }
            fn has_fallback(&self) -> bool {
                true
            }
            fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
                self.0.send(frame)
            }
            fn send_probe(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
                self.0.send_probe(frame)
            }
            fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
                self.0.recv()
            }
            fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, TransportError>> {
                self.0.recv_batch(max)
            }
        }

        let net = MemoryNetwork::new(9);
        let a = Router::new(IdentityKey::generate(), TunnelKey::generate())
            .unwrap()
            .0;
        let (a_id, dst_id) = (a.self_id(), NodeId([2; 8]));
        let hop_id = NodeId([3; 8]);
        let (la, _lb) = net.add_link(a_id, dst_id, LinkConfig::default());
        a.add_link(dst_id, Arc::new(NonTransitLink(Arc::new(la))))
            .await
            .unwrap();
        let (lc, _lc_peer) = net.add_link(a_id, hop_id, LinkConfig::default());
        a.add_link(hop_id, Arc::new(lc)).await.unwrap();

        let mut forward = std::collections::HashMap::new();
        forward.insert(
            dst_id,
            crate::route::RouteDecision {
                primary: hop_id,
                backup: Some(dst_id),
            },
        );
        a.tables()
            .update_routes(forward, crate::table::VirtualIpTable::new());

        let decision = a.inner.route_decision_for(dst_id, true).await.unwrap();
        assert_eq!(
            decision.primary, hop_id,
            "有第三方多跳路径时不得强行走不可中转 RoomLink"
        );
        assert_eq!(decision.backup, Some(dst_id));
    }
}
