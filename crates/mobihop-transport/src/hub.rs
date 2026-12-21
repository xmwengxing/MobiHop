//! 节点级单 UDP socket 多路分解（M3 数据面）。
//!
//! 一个 [`UdpHub`] 绑定节点监听地址，按**源 socket 地址**把数据报分解到每邻居通道；
//! 每个 [`HubLink`] 实现 [`PeerLink`]，供路由层以 `Arc<dyn PeerLink>` 持有。
//! 入站未知地址的首帧从 32B 头部解析源 [`NodeId`]，经 `incoming` 通道上报，
//! 节点据此 `Router::add_link`（无需预先配置对端标识）。
//!
//! M4 打洞接入：所有探测/控制帧都复用**同一个已绑定 socket**（[`UdpHub::send_probe_to`]），
//! 这是 NAT 打洞能打通端口映射的前提；[`UdpHub::observe_incoming`] 上报真实入站源地址，
//! 供节点侧 STUN-lite 反射地址与 HolePunch 状态机使用。
//!
//! P1.5b 双入口：对端可能同时从「直连地址」与「经中继的本机地址」两条路径到达。
//! 同一 socket 地址只能持有一个接收通道，所以两者必须**合并进同一个通道**
//! （[`UdpHub::link_relayed_via`] + [`UdpHub::upgrade_to_dual`]），否则中继转发帧
//! 会与中继自身的帧互抢，直连失效后无法回退。出口按直连新鲜度自愈：
//! 直连入站静默超过 [`DIRECT_LIVENESS`] 即自动改走中继，恢复后由打洞 Ack 重新点亮。

use arc_swap::{ArcSwap, ArcSwapOption};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mobihop_proto::{decode_frame_exact, Header, MessageType, NodeId};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

use crate::error::TransportError;
use crate::link::{BoxFuture, LinkTransportKind, PeerLink};
use crate::qos::{peer_inbox, PeerInboxRx, PeerInboxTx};

/// P4.1 修复：WSS 降级期探针帧的上报槽（`(来源地址, 完整帧)`）。
///
/// H0-3：改为**有界**通道 —— 探针是可丢的测量帧，消费端卡住时不能把 demux
/// 循环拖进无界内存增长。满了就丢并计 [`PROBE_DROPS`]。
type ProbeSink = Arc<StdMutex<Option<mpsc::Sender<(SocketAddr, Bytes)>>>>;

/// 每邻居通道容量（满则丢帧，UDP 语义）。
///
/// H0-3：4096 → 1024。最坏内存从 `1024×256×~1.4KB ≈ 366MB` 降到 `≈92MB`；
/// `PEER_DROPS` 计数保留（满时本来就会丢，UDP 语义不变）。
pub const PEER_CHANNEL_CAP: usize = 1024;
/// H0-3：入站发现通道容量（新邻居通知 → 节点装配链路）。
///
/// 节点侧装配是异步的；无界通道在装配卡住时会被入站洪泛撑爆。
/// 满时丢弃这条新邻居通知（同时撤掉刚建的 peers 条目）并计 [`DISCOVERY_DROPS`]。
pub const DISCOVERY_CAP: usize = 256;
/// H0-3：探针上报通道容量（可丢的测量帧）。
pub const PROBE_CAP: usize = 256;
/// 有界入站观察通道容量（帧副本：`(来源地址, 完整帧)`）。
///
/// ISS-P2-08：盲中继的「未知包观测」用无界通道时，入站洪泛会让队列无限增长
/// （每个入站 UDP 包都被克隆一份入队）。有界通道在满时丢帧并计数，
/// 内存占用有上界（`1024 × ~64KiB ≈ 64MB` 上限，实际按 MTU 量级远小于此）。
pub const OBSERVER_CAP: usize = 1024;
/// 入站邻居上限（抑制链路泛洪 DoS）。
const MAX_PEERS: usize = 256;
/// P1.5b：直连入口的存活窗口。超过它没有从直连地址进来任何帧，
/// 出口立即改走中继（**不拆链路**，避免「拆链路→重建→再拆」的抖动环）。
pub const DIRECT_LIVENESS: Duration = Duration::from_millis(2000);

/// P1.2 诊断：`peers` 通道满导致的累计丢帧数（所有 UdpHub 实例共享）。
/// 只用于区分「channel 满」与「内核 socket 缓冲溢出」两种丢包来源，不改变任何转发行为。
static PEER_DROPS: AtomicU64 = AtomicU64::new(0);
/// H0-3：入站发现通道满/已关闭而丢弃的新邻居通知数。
static DISCOVERY_DROPS: AtomicU64 = AtomicU64::new(0);
/// H0-3：探针上报通道满/已关闭而丢弃的探针帧数（探针本身可丢）。
static PROBE_DROPS: AtomicU64 = AtomicU64::new(0);
/// ISS-P2-08：有界观察通道满/已关闭而丢弃的帧副本数。
static OBSERVER_DROPS: AtomicU64 = AtomicU64::new(0);
/// ISS-P2-09：UDP 出口发送失败次数（自愈探测 / 直连回退都计入）。
static EGRESS_SEND_ERRORS: AtomicU64 = AtomicU64::new(0);
/// Phase 0：UDP 出口因消息过大（`EMSGSIZE` / `WSAEMSGSIZE`）发送失败次数。
static EGRESS_EMSGSIZE_ERRORS: AtomicU64 = AtomicU64::new(0);
/// Phase 0：每 peer 入站通道高水位（包数 / 估算字节数）。
static QUEUE_HIGH_WATER_PACKETS: AtomicUsize = AtomicUsize::new(0);
static QUEUE_HIGH_WATER_BYTES: AtomicUsize = AtomicUsize::new(0);

/// 判断 I/O 错误是否为路径/套接字消息超限（`EMSGSIZE` / Windows `WSAEMSGSIZE`）。
#[inline]
pub(crate) fn is_emsgsize(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(10040)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

#[inline]
fn record_egress_send_error(err: &TransportError, count: u64) -> u64 {
    if let TransportError::Io(io_err) = err {
        if is_emsgsize(io_err) {
            EGRESS_EMSGSIZE_ERRORS.fetch_add(count, Ordering::Relaxed);
        }
    }
    EGRESS_SEND_ERRORS.fetch_add(count, Ordering::Relaxed) + count
}

#[inline]
fn update_high_water(slot: &AtomicUsize, value: usize) {
    let mut cur = slot.load(Ordering::Relaxed);
    while value > cur {
        match slot.compare_exchange_weak(cur, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

#[cfg(test)]
#[inline]
fn note_peer_enqueue(tx: &mpsc::Sender<Bytes>, queued_bytes: &AtomicUsize, frame_len: usize) {
    let pkts = PEER_CHANNEL_CAP.saturating_sub(tx.capacity());
    update_high_water(&QUEUE_HIGH_WATER_PACKETS, pkts);
    let bytes = queued_bytes.fetch_add(frame_len, Ordering::Relaxed) + frame_len;
    update_high_water(&QUEUE_HIGH_WATER_BYTES, bytes);
}

#[inline]
fn note_peer_dequeue(queued_bytes: &AtomicUsize, frame_len: usize) {
    let mut cur = queued_bytes.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(frame_len);
        match queued_bytes.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// P1.5b 诊断：双入口链路的**实际出口**计数（直连 / 中继）。
/// 只读观测量，不参与任何选路决策；用来区分「路由报直连」与「帧真的走直连」。
static EGRESS_DIRECT: AtomicU64 = AtomicU64::new(0);
static EGRESS_RELAY: AtomicU64 = AtomicU64::new(0);
/// K1（F-2 修复）：发给「中继节点」让它代转的帧数。
///
/// 旧口径把这类帧记进 `EGRESS_DIRECT`：中继节点是按 `[[relays]]` 用**普通邻居链路**
/// 接入的（`link_to`，`relayed == false`），于是「经中继上传」被统计成「直连上传」。
/// 实测（netns relay 组）：`egress_direct` 386 万 / `egress_relay` 仅 1310，
/// 而真正的路径是 `A → relay(普通链路) → relay 转发 → B`。
/// 单独成桶后，`egress_direct` 才能作为「帧真的点对点直达对端」的证据。
static EGRESS_TRANSIT: AtomicU64 = AtomicU64::new(0);
/// WSS 边缘房间出口帧数（真机反馈「中继帧从来没反应」的根源）。
///
/// 三桶（direct/relay/transit）只统计 **UDP Hub** 的出口；跨 NAT 走 CF 边缘房间
/// 的流量全程经 WSS `RoomLink`，此前在这三桶里完全不可见——卡片中继行恒 0、
/// 总帧数也不包含这部分业务流量。单列一桶如实记账（不混进 `udp_egress` 口径）。
static EGRESS_WS_RELAY: AtomicU64 = AtomicU64::new(0);
/// K1：最近一次**任意出口**发包时刻（墙钟 ms，UNIX epoch）；0 = 从未发过。
///
/// 控制面据此判断「近期确有流量出口」：**没有任何出口流量**的空闲网关不该被
/// 判成「直连被数据面否证」；有出口却没有直连出口才是真正的矛盾。
static EGRESS_LAST_MS: AtomicU64 = AtomicU64::new(0);
/// K1：最近一次**直连出口**发包时刻（墙钟 ms，UNIX epoch）；0 = 从未直连发过。
///
/// 与 [`EGRESS_LAST_MS`] 配套：控制面只有同时看到「近期有出口」且「近期没有
/// 直连出口」时，才判定控制面的 `direct` 结论被数据面否证。
static EGRESS_DIRECT_LAST_MS: AtomicU64 = AtomicU64::new(0);
/// P1.5b 诊断：命中「经中继对端」入口的帧数（区分回退帧是否真的被认领）。
static RELAY_HITS: AtomicU64 = AtomicU64::new(0);
/// K24（分账第八类）：**从注册中继地址到达、但原本会记成「直连收」的帧数**。
///
/// 中继是按 `link_to(via)` 接入的普通邻居，它的 `peers` 条目同样带
/// `ingress_direct`；于是从该地址到达的帧（中继自身的管理帧、以及中继转交但帧头
/// `src` 不匹配任何已登记路由的帧）会被算成「直连收」。真机实测（K24 §6，强制中继、
/// 两端按 /64 封全部 UDP）：`direct_rx` 仍占 `rx_total` 的 23 %–72 %，而出口侧
/// `egress_direct` 只有个位数到几千帧 —— 收侧分账与出口侧自相矛盾。
/// 该桶把这类帧从中继地址改记中继入口，`rx_total` 仍严格闭合。
static RELAY_VIA_RX: AtomicU64 = AtomicU64::new(0);
/// P1.6b 诊断：为打破「双方都走中继」互锁而发出的直连探测帧数。
static DIRECT_PROBES: AtomicU64 = AtomicU64::new(0);
/// P1.6c 诊断：直连方向的**收发帧数 + 最近一次地址**。
///
/// 这是回答「直连为什么不通」的第一手证据：发 > 0 而收 == 0 ⇒ 回程被 NAT/防火墙
/// 丢弃（与出口选路无关）；收 > 0 ⇒ 直连本来就通，只是此前被新鲜度判定放凉。
static DIRECT_TX: AtomicU64 = AtomicU64::new(0);
static DIRECT_RX: AtomicU64 = AtomicU64::new(0);
static DIRECT_TX_LAST: AtomicU64 = AtomicU64::new(0);
static DIRECT_RX_LAST: AtomicU64 = AtomicU64::new(0);
/// P1.6c 诊断：来自**未登记地址**的帧（对端观测到的映射端口与它通告的不一致时会涨，
/// 这也会让直连入口永远新鲜不起来）。
static UNKNOWN_SRC: AtomicU64 = AtomicU64::new(0);
static UNKNOWN_SRC_LAST: AtomicU64 = AtomicU64::new(0);
/// P1.6c 对账用：收到的所有数据报总数 / 命中「普通（非双入口）地址通道」的帧数。
/// `总 = 中继命中 + 直连收 + 普通入口 + 未知来源` 必须近似相等，否则说明有帧被无计数地吞掉。
static RX_TOTAL: AtomicU64 = AtomicU64::new(0);
static PEERS_HITS_PLAIN: AtomicU64 = AtomicU64::new(0);
/// P1.6d：本会被中继路由命中、但来源是对端**直连地址**而改按直连入口处理的帧数。
static DIRECT_ROUTE_BYPASS: AtomicU64 = AtomicU64::new(0);
/// K1：路由命中「经中继的中继腿」但腿已被摘除（重注册竞态）而丢弃的帧数。
///
/// 这条路径**故意不回退**（回退会产生错误的入站发现），但它此前既不计数也不进分账，
/// 于是 `rx_total` 比四类入站之和多出固定的几帧 —— K0/K1 真机都稳定出现「残差 = 5」。
/// 单独成桶后 `rx_total = direct + relay + plain + unknown + leg_missing` 严格成立。
static LEG_MISSING_RX: AtomicU64 = AtomicU64::new(0);
/// K1：入站 `UdpProbe` 测量帧数（分账第六类）。
///
/// 探针帧在「未知来源」分支之前就被转入探针通道并 `continue`，既不算邻居发现
/// 也不进任何一类入站，于是 `rx_total` 恒比分类之和多出几帧（真机两跑都是 5 帧）。
static PROBE_RX: AtomicU64 = AtomicU64::new(0);
/// K1：**解不出帧头**的入站数据报数（分账第七类）。
///
/// 打洞探针 / 握手前置的裸 UDP 负载不是 32B 头帧，`decode_frame_exact` 会失败；
/// 该路径 `continue` 前只累加 `rx_total`，于是分账残差恒定多出这几帧
/// （真机两跑都是 5 帧，正是打洞探针的量级）。
static UNDECODABLE_RX: AtomicU64 = AtomicU64::new(0);
/// H0-1：经「未中继帧 + 已验证直连候选」判为直连入口的帧数。
///
/// 与 [`DIRECT_ROUTE_BYPASS`] 区分：后者要求来源地址**恰好等于**当前直连地址，
/// 这里覆盖「候选仍在、当前出口地址已换（NAT 映射变化/多候选）」的情形。
static DIRECT_CANDIDATE_HITS: AtomicU64 = AtomicU64::new(0);
/// H0-1：每条中继腿最多保留多少个已验证直连候选（旧地址按先进先出淘汰）。
///
/// 只需覆盖「最近几次 NAT 映射」，256 个候选地址既无必要也会放大伪造面。
const MAX_VALIDATED_DIRECT: usize = 8;

/// K1：直连对端地址登记表的上界（分账口径，不参与任何信任判断）。
///
/// 只用于「链路重建后仍把该地址的帧记作直连」，登记多了也只是内存上限；
/// 512 足以覆盖任何单机规模的邻居集合。
const MAX_DIRECT_ADDRS: usize = 512;

/// P1.6e 直连回帧探针：保留最近若干条「直连相关收发」事件（带墙钟毫秒）。
///
/// 目的：**不依赖网关抓包**也能回答三个问题 —— 直连帧发去了哪、有没有帧从那个地址回来、
/// 回来的帧被入口分解归成了哪一类（直连 / 中继 / 普通 / 未知）。
/// 真机背景：A 侧主机已抓到对端直连 Pong，但 `直连收` 恒为 0；只有把「发 / 收 / 归类」
/// 三条放到同一时间轴上，才能区分「回程被 NAT 丢掉」与「收到了但归错类」。
const DIRECT_TRACE_CAP: usize = 32;
/// 同一类事件的最小记录间隔（毫秒）：避免数据面每帧加锁。
const DIRECT_TRACE_MIN_GAP_MS: u64 = 100;

/// 探针事件类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectTraceKind {
    /// 业务帧走直连发出。
    TxData,
    /// 探测帧走直连发出（P1.6b）。
    TxProbe,
    /// 从直连入口收到帧（已刷新新鲜度）。
    RxDirect,
    /// 从中继入口收到帧。
    RxRelay,
    /// 从普通（非双入口）地址通道收到帧。
    RxPlain,
    /// 从完全未登记的地址收到可解帧。
    RxUnknown,
}

impl DirectTraceKind {
    /// 展示用短名（CLI 直接打印）。
    pub fn label(self) -> &'static str {
        match self {
            Self::TxData => "TX 直连",
            Self::TxProbe => "TX 探测",
            Self::RxDirect => "RX 直连",
            Self::RxRelay => "RX 中继",
            Self::RxPlain => "RX 普通",
            Self::RxUnknown => "RX 未知",
        }
    }

    fn idx(self) -> usize {
        self as usize
    }
}

/// 一条探针事件。
#[derive(Clone, Copy, Debug)]
pub struct DirectTrace {
    /// 墙钟毫秒（UNIX epoch），显示时换算成相对时间。
    pub at_ms: u64,
    pub kind: DirectTraceKind,
    /// 发送目的地址（TX）或收到帧的源地址（RX）。
    pub addr: SocketAddr,
}

static DIRECT_TRACE: StdMutex<VecDeque<DirectTrace>> = StdMutex::new(VecDeque::new());
static DIRECT_TRACE_LAST: [AtomicU64; 6] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 记录一条探针事件（同类事件按 [`DIRECT_TRACE_MIN_GAP_MS`] 节流）。
fn trace_direct(kind: DirectTraceKind, addr: SocketAddr) {
    trace_direct_at(kind, addr, unix_ms_now());
}

/// 同 [`trace_direct`]，但复用调用方刚取到的墙钟毫秒（发送热路径一包只读一次时钟）。
fn trace_direct_at(kind: DirectTraceKind, addr: SocketAddr, now: u64) {
    let slot = &DIRECT_TRACE_LAST[kind.idx()];
    let last = slot.load(Ordering::Relaxed);
    if now.saturating_sub(last) < DIRECT_TRACE_MIN_GAP_MS {
        return;
    }
    if slot
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let mut q = DIRECT_TRACE.lock().unwrap_or_else(|e| e.into_inner());
    if q.len() >= DIRECT_TRACE_CAP {
        q.pop_front();
    }
    q.push_back(DirectTrace {
        at_ms: now,
        kind,
        addr,
    });
}
/// P1.5b 诊断：当前中继腿数 / 中继路由数（进程内，多个 hub 实例求和）。
static RELAY_LEGS_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static RELAY_ROUTES_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub(crate) fn record_dedicated_direct_tx(addr: SocketAddr) {
    EGRESS_DIRECT.fetch_add(1, Ordering::Relaxed);
    DIRECT_TX.fetch_add(1, Ordering::Relaxed);
    DIRECT_TX_LAST.store(UdpHub::pack_last_addr(addr), Ordering::Relaxed);
    let now_ms = unix_ms_now();
    EGRESS_LAST_MS.store(now_ms, Ordering::Relaxed);
    EGRESS_DIRECT_LAST_MS.store(now_ms, Ordering::Relaxed);
    trace_direct(DirectTraceKind::TxData, addr);
}

pub(crate) fn record_dedicated_direct_rx(addr: SocketAddr) {
    RX_TOTAL.fetch_add(1, Ordering::Relaxed);
    DIRECT_RX.fetch_add(1, Ordering::Relaxed);
    DIRECT_RX_LAST.store(UdpHub::pack_last_addr(addr), Ordering::Relaxed);
    trace_direct(DirectTraceKind::RxDirect, addr);
}

/// UDP socket 缓冲区可调上限（8 MiB 硬上界）。
///
/// 风险说明（内存放大）：内核会为每个 socket 按该值预留队列（Linux 记账还会翻倍），
/// 公共中继 / 多实例节点上 N 个 socket 会放大到 N × 上界，故必须用常量硬钳，
/// **不允许**通过配置无限增大；未显式配置时保持内核默认，零额外内存开销。
pub const UDP_SOCKBUF_MAX: usize = 8 * 1024 * 1024;
/// 接收缓冲目标值（`MH_UDP_RCVBUF`）。
const UDP_RCVBUF_ENV: &str = "MH_UDP_RCVBUF";
/// 发送缓冲目标值（`MH_UDP_SNDBUF`）。
const UDP_SNDBUF_ENV: &str = "MH_UDP_SNDBUF";

/// 解析 socket 缓冲区配置（纯函数，便于确定性单测）：
/// `None` = 不改动内核默认；`Some(n)` = 请求 n 字节（已钳到 [`UDP_SOCKBUF_MAX`]）。
/// 非法值 / 0 / 未设置 ⇒ `None`（保持默认），绝不因配置错误放大内存。
pub fn parse_sockbuf(raw: Option<&str>) -> Option<usize> {
    let n: usize = raw?.trim().parse().ok()?;
    (n != 0).then(|| n.min(UDP_SOCKBUF_MAX))
}

fn configured_sockbuf(env: &str) -> Option<usize> {
    parse_sockbuf(std::env::var(env).ok().as_deref())
}

/// 按配置调整 UDP socket 的收发缓冲，返回 (rcvbuf, sndbuf) 的请求值（未配置为 None）。
///
/// **为什么两端都要调、两个方向都要调**：隧道是「一条 UDP socket 承载全部流量」，
/// 吞吐上限 ≈ 缓冲区 / RTT。K1.6 在真 WAN（RTT 25 ms）上量到 MobiHop 单流 TCP
/// 只有 20 Mbps，而同链路裸转发 53 Mbps；Windows 默认 UDP 缓冲 64 KiB，
/// 64 KiB / 25 ms ≈ 21 Mbps —— 与实测吻合。接收缓冲之外，发送缓冲同样会卡住
/// 单流（内核排队不足 ⇒ 每次唤醒只能发一小批）。
///
/// 早先实现只在 `cfg(unix)` 下、且只调 `SO_RCVBUF`，Windows 侧完全没调过，
/// 而真 WAN 那一对机器**两端都是 Windows**，等于两边都用默认值。
fn tune_socket_buffers(socket: &UdpSocket) -> (Option<usize>, Option<usize>) {
    let want_rx = configured_sockbuf(UDP_RCVBUF_ENV);
    let want_tx = configured_sockbuf(UDP_SNDBUF_ENV);
    if want_rx.is_none() && want_tx.is_none() {
        return (None, None);
    }
    let sock_ref = socket2::SockRef::from(socket);
    if let Some(want) = want_rx {
        match sock_ref.set_recv_buffer_size(want) {
            Ok(()) => tracing::info!(
                requested = want,
                actual = sock_ref.recv_buffer_size().unwrap_or(0),
                "UDP SO_RCVBUF 已调整"
            ),
            Err(e) => {
                tracing::warn!(error = %e, requested = want, "SO_RCVBUF 设置失败，使用内核默认")
            }
        }
    }
    if let Some(want) = want_tx {
        match sock_ref.set_send_buffer_size(want) {
            Ok(()) => tracing::info!(
                requested = want,
                actual = sock_ref.send_buffer_size().unwrap_or(0),
                "UDP SO_SNDBUF 已调整"
            ),
            Err(e) => {
                tracing::warn!(error = %e, requested = want, "SO_SNDBUF 设置失败，使用内核默认")
            }
        }
    }
    (want_rx, want_tx)
}

/// M4：入站帧观察通道的**帧类型过滤器**。
///
/// 参数是**已解码的头部**；`None` 表示该帧不是 MobiHop 线速帧（例如裸 STUN 回包）。
pub type ObserverFilter = Arc<dyn Fn(Option<&Header>) -> bool + Send + Sync>;

/// M4：入站帧观察通道的发送端（带真实源地址）。
///
/// 两种形态：
/// - [`ObserverSink::Bounded`]：**有界**通道（推荐）。满时丢帧并计数，内存有界。
/// - [`ObserverSink::Legacy`]：历史无界通道，为兼容既有调用方保留；
///   其队列长度无上界，洪泛下会持续增长（ISS-P2-08），新代码请用有界变体。
enum ObserverSink {
    /// 有界观察通道（可选帧类型过滤）。
    Bounded {
        tx: mpsc::Sender<(SocketAddr, Bytes)>,
        /// 只复制满足条件的帧。
        ///
        /// 参数是**已解码的头部**；`None` 表示该帧不是 MobiHop 线速帧
        /// （例如裸 STUN 回包）—— 调用方要保留这类帧时必须放行 `None`。
        ///
        /// 过滤让「有界队列」在面对垃圾洪泛时仍然可用：只关心 0x06 的中继
        /// 不会被无关业务帧占满队列。
        filter: ObserverFilter,
    },
    /// 无界观察通道（兼容保留）。
    Legacy(mpsc::UnboundedSender<(SocketAddr, Bytes)>),
}

/// M4：可替换的观察者槽位（只允许注册一次）。
///
/// demux 循环每帧只做一次无锁 `load()`：未注册观察者时零锁开销，
/// 注册后也不必与注册方争用互斥量。
type ObserverSlot = Arc<ArcSwapOption<ObserverSink>>;

/// 双入口链路的直连地址槽位（`None` = 纯中继腿 / 普通链路未升级）。
///
/// 热路径（每包出口 `live_direct()`、入口分类）只做无锁 `load()`；
/// 写入只发生在升级 / 摘链等低频控制路径。
type DirectAddrSlot = Arc<ArcSwap<Option<SocketAddr>>>;

fn new_direct_slot(addr: Option<SocketAddr>) -> DirectAddrSlot {
    Arc::new(ArcSwap::from_pointee(addr))
}

/// 若槽位当前是 `addr` 则原子清空并返回 `true`（CAS 避免覆盖并发写入的新地址）。
fn clear_direct_if(slot: &DirectAddrSlot, addr: SocketAddr) -> bool {
    loop {
        let cur = slot.load_full();
        if *cur != Some(addr) {
            return false;
        }
        let prev = slot.compare_and_swap(&cur, Arc::new(None));
        if Arc::ptr_eq(&cur, &prev) {
            return true;
        }
    }
}

/// P1.5b：直连入口「最近一次入站时刻」的无锁槽位。
///
/// 收发是两个独立任务：demux 每收到一帧直连帧要刷新一次，出口每发一包要读一次。
/// 用 `StdMutex<Option<Instant>>` 时两边会在同一把锁上互相争用（缓存行乒乓），
/// 这里改为「距基准单调时钟的微秒偏移」原子量（0 = 从未入站）。
#[derive(Debug)]
pub(crate) struct DirectSeen {
    base: Instant,
    /// 距 `base` 的微秒数 + 1；0 表示从未从直连入口入站（或已被清除）。
    since_base_us: AtomicU64,
}

impl DirectSeen {
    pub(crate) fn new() -> Self {
        Self::starting_at(Instant::now())
    }

    fn starting_at(base: Instant) -> Self {
        Self {
            base,
            since_base_us: AtomicU64::new(0),
        }
    }

    /// 记录一次直连入站。
    pub(crate) fn mark(&self, now: Instant) {
        let us = now.saturating_duration_since(self.base).as_micros() as u64 + 1;
        self.since_base_us.store(us, Ordering::Relaxed);
    }

    /// 清除记录（降级 / 摘链），原子地返回清除前是否存在记录。
    fn take(&self) -> bool {
        self.since_base_us.swap(0, Ordering::Relaxed) != 0
    }

    /// 清除记录且不关心之前是否存在。
    pub(crate) fn clear(&self) {
        self.since_base_us.store(0, Ordering::Relaxed);
    }

    /// 最近一次直连入站是否仍在 `window` 内。
    pub(crate) fn is_fresh(&self, now: Instant, window: Duration) -> bool {
        let seen = self.since_base_us.load(Ordering::Relaxed);
        if seen == 0 {
            return false;
        }
        let now_us = now.saturating_duration_since(self.base).as_micros() as u64 + 1;
        now_us.saturating_sub(seen) <= window.as_micros() as u64
    }
}

#[derive(Clone)]
struct PeerEntry {
    tx: PeerInboxTx,
    rx: Arc<Mutex<PeerInboxRx>>,
    /// Phase 0：当前已入队等待消费的估算字节数（仅用于高水位观测）。
    queued_bytes: Arc<AtomicUsize>,
    /// P1.5b：该地址是某个双入口链路的**直连入口**时，指向其新鲜度时间戳。
    direct_seen: Option<Arc<DirectSeen>>,
    /// P1.5b：最近一帧的入口路径（true = 直连入口）。
    ingress_direct: Option<Arc<std::sync::atomic::AtomicBool>>,
}

/// P1.5b：经中继链路的登记项（一个对端一条）。
#[derive(Clone)]
struct LegEntry {
    /// 该对端帧必须来自的中继地址（防伪造）。
    via: SocketAddr,
    tx: PeerInboxTx,
    rx: Arc<Mutex<PeerInboxRx>>,
    /// Phase 0：当前已入队等待消费的估算字节数（与直连入口共享）。
    queued_bytes: Arc<AtomicUsize>,
    /// 升级后填入直连地址；`None` = 纯中继腿。
    ///
    /// H0-1：降级（`demote_direct`）**不清空**该字段 —— 它同时是破冰探测的目标
    /// 与入口分类的比对基准，清掉就等于把直连永久锁死在中继上。
    direct: DirectAddrSlot,
    /// 最近一次从直连地址收到帧的时刻。
    direct_seen: Arc<DirectSeen>,
    /// 最近一帧的入口路径（true = 直连入口）。
    ingress_direct: Arc<std::sync::atomic::AtomicBool>,
    /// H0-1：**已验证**的直连候选地址（打洞 Ack / 升级成功时登记）。
    ///
    /// 入口分类的第二判据：来源地址在集合内且帧未经中继转发 ⇒ 直连入口。
    /// 只接受已验证地址，避免伪造 32B 头（分解早于 AEAD 校验）把任意源地址
    /// 塞进直连入口。
    validated: Arc<StdMutex<Vec<SocketAddr>>>,
}

/// 双栈 socket 的**入站**地址规范化。
///
/// IPv4 对端在 IPv6 socket 上表现为 v4-mapped 地址（`::ffff:a.b.c.d`）。不还原就会让
/// 同一个对端在 peers / 中继路由 / 直连候选里各存一份，出现“地址不匹配 ⇒ 直连永远
/// 认不出来”的假故障。还原只发生在收包边界（`demux` 循环入口）。
pub fn canonical_peer(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// 双栈 socket 的**出站**地址映射：IPv6 socket 向 IPv4 目的发包必须写成 v4-mapped
/// 形式（Windows 上直接给 IPv4 sockaddr 会返回 `WSAEAFNOSUPPORT`）。
///
/// `socket_is_v6` 在构造时缓存，热路径不做 `getsockname` 系统调用。
fn wire_dst(socket_is_v6: bool, dst: SocketAddr) -> SocketAddr {
    match dst {
        SocketAddr::V4(v4) if socket_is_v6 => SocketAddr::V6(std::net::SocketAddrV6::new(
            v4.ip().to_ipv6_mapped(),
            v4.port(),
            0,
            0,
        )),
        _ => dst,
    }
}

/// 绑定双栈 UDP socket。
///
/// `std` / `tokio` 不暴露 `IPV6_V6ONLY`，而该选项**必须在 bind 之前**设置
/// （Linux 上 bind 后再改直接 EINVAL），所以用 `socket2` 手工建 socket。
/// Windows 各版本默认值不一致，显式关闭才能保证「一个 socket 收两族」。
fn bind_dual_stack(local: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.bind(&local.into())?;
    Ok(socket.into())
}

/// 节点级 UDP 多路分解器。
pub struct UdpHub {
    socket: Arc<UdpSocket>,
    demux: Arc<DemuxLifetime>,
    /// 监听 socket 是否为 IPv6（双栈）：出站 IPv4 目的需要写成 v4-mapped。
    socket_is_v6: bool,
    peers: Arc<ArcSwap<HashMap<SocketAddr, PeerEntry>>>,
    /// Phase 0：串行化 `peers` 的 COW 写者（读路径仍无锁；绝不跨 await 持有）。
    peers_write: Arc<StdMutex<()>>,
    /// P1.5b：纯逻辑索引 `NodeId -> 该对端帧必须来自的中继地址`（地址匹配防伪造）。
    /// 必须与 `peers`（按地址）分开：中继转发的帧与发给中继自己的帧来自同一个地址。
    relay_routes: Arc<StdMutex<crate::hub_relay::RelayRoutes>>,
    /// P1.5b：经中继 / 双入口链路的登记项（按 NodeId）。
    relay_legs: Arc<ArcSwap<HashMap<NodeId, LegEntry>>>,
    /// Phase 0：串行化 `relay_legs` 的 COW 写者。
    relay_legs_write: Arc<StdMutex<()>>,
    /// 中继腿数量的非空快照（热路径免锁：为空时零额外开销）。
    relay_legs_count: Arc<std::sync::atomic::AtomicUsize>,
    /// K1：**已建过链**的直连对端地址（`link_to` 登记、`forget` 撤销）。
    ///
    /// 为什么需要单独一份：`peers` 条目会因为链路重建（`forget` → 链路自愈）被删掉，
    /// 之后同一地址的帧会走「未知来源」分支重新建**占位条目**——占位条目没有
    /// `ingress_direct` 标记，于是整条链路又变回 `plain_rx`（实测同一拓扑两次跑出
    /// `direct_rx=580872` 与 `direct_rx=13` 两种结果）。分账不能取决于链路是否重建过，
    /// 所以「这个地址是直连对端」这件事记在这里，占位条目重建时按它归类。
    direct_addrs: Arc<ArcSwap<std::collections::HashSet<SocketAddr>>>,
    /// Phase 0：串行化 `direct_addrs` 的 COW 写者。
    direct_addrs_write: Arc<StdMutex<()>>,
    /// K24 收口：**配置里的中继地址**（节点启动时登记，早于中继腿建立）。
    ///
    /// 中继腿登记之前到达的帧（首轮注册窗口、中继重启后）走的是普通地址通道，
    /// 没有这条集合就会被记进 `direct_rx`（实测每轮残差 24–36 帧）。集合只在启动 /
    /// 热加载时追加，热路径是一次 `contains`（空集时零成本）。
    known_relay_addrs: Arc<ArcSwap<std::collections::HashSet<SocketAddr>>>,
    /// Phase 0：串行化 `known_relay_addrs` 的 COW 写者。
    known_relay_addrs_write: Arc<StdMutex<()>>,
    /// Phase 2：未认证未知源地址提示（按 `(NodeId, counter)` 暂存；仅在 AEAD 解密 + 防重放通过后消费）。
    unauth_hints: Arc<StdMutex<crate::rebinding::UnauthSrcHints>>,
    /// M4：入站帧副本观察通道（带真实源地址，供 STUN-lite / HolePunch 使用）。
    observer: ObserverSlot,
    /// P4.1 修复：`UdpProbe` 专用入站通道。
    ///
    /// 降级到 WSS 后 `forget(对端udp地址)` 会拆掉该地址的 peers 条目，
    /// 对端发来的 UDP 探针就落到“未知来源”分支 —— 过去它只会被当成新邻居
    /// 去建链（探针进了 never-polled 的通道），控制器永远收不到应答，
    /// 丢包恒为 1.0、回切判据永远不满足（真机实测，见 OBSERVABILITY §8.3）。
    /// 现在这类帧单独上报，由节点侧用它回显，且**不会**建立数据链路。
    probe_tx: ProbeSink,
}

/// 每个可收包的句柄都拥有一份。后台任务只借 Weak，最后一个句柄释放时才停机。
#[derive(Default)]
struct DemuxLifetime(StdMutex<Option<tokio::task::JoinHandle<()>>>);

impl Drop for DemuxLifetime {
    fn drop(&mut self) {
        if let Some(task) = self.0.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            task.abort();
        }
    }
}

impl UdpHub {
    /// 绑定监听地址并启动分解任务，返回入站邻居发现接收端。
    pub async fn bind(
        local: SocketAddr,
    ) -> Result<(Self, mpsc::Receiver<(NodeId, HubLink)>), TransportError> {
        // IPv6 监听 → 双栈（IPV6_V6ONLY=0）：一个 socket 同时收 IPv4（v4-mapped）与 IPv6。
        // 失败（宿主禁用 IPv6 / 不支持该选项）时回退普通绑定，行为与改动前一致。
        let socket = if local.is_ipv6() {
            match bind_dual_stack(local) {
                Ok(std_sock) => {
                    tracing::info!(%local, "UDP 监听为双栈（IPV6_V6ONLY=0，IPv4 走 v4-mapped）");
                    Arc::new(UdpSocket::from_std(std_sock)?)
                }
                Err(e) => {
                    tracing::warn!(error = %e, %local, "双栈绑定失败，回退单族绑定");
                    Arc::new(UdpSocket::bind(local).await?)
                }
            }
        } else {
            Arc::new(UdpSocket::bind(local).await?)
        };
        crate::protect::protect_tokio_udp(&socket);
        let socket_is_v6 = socket.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
        // K2：收发缓冲按配置调整（两端、两个方向都调）。
        // 注意：Linux 会把值钳制到 net.core.rmem_max / wmem_max；Windows 上
        // `SO_RCVBUF` 直接决定内核接收队列，是 RTT 25 ms 级别链路上的吞吐上限。
        let _ = tune_socket_buffers(&socket);
        // Phase 1：启用 OS 级 DF（Don't Fragment），使超限探测触发真实 EMSGSIZE 而非静默分片。
        if let Err(e) = crate::pmtu::set_dont_fragment(&socket, socket_is_v6) {
            tracing::debug!(error = %e, is_v6 = socket_is_v6, "UDP DF socket option 不可用，降级为无 DF 探测");
        }
        let peers = Arc::new(ArcSwap::from_pointee(
            HashMap::<SocketAddr, PeerEntry>::new(),
        ));
        let peers_write = Arc::new(StdMutex::new(()));
        let relay_routes = Arc::new(StdMutex::new(crate::hub_relay::RelayRoutes::new()));
        let relay_legs: Arc<ArcSwap<HashMap<NodeId, LegEntry>>> =
            Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let relay_legs_write = Arc::new(StdMutex::new(()));
        let relay_legs_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let direct_addrs: Arc<ArcSwap<std::collections::HashSet<SocketAddr>>> =
            Arc::new(ArcSwap::from_pointee(std::collections::HashSet::new()));
        let direct_addrs_write = Arc::new(StdMutex::new(()));
        let known_relay_addrs: Arc<ArcSwap<std::collections::HashSet<SocketAddr>>> =
            Arc::new(ArcSwap::from_pointee(std::collections::HashSet::new()));
        let known_relay_addrs_write = Arc::new(StdMutex::new(()));
        let unauth_hints = Arc::new(StdMutex::new(crate::rebinding::UnauthSrcHints::default()));
        let task_unauth_hints = unauth_hints.clone();
        let observer: ObserverSlot = Arc::new(ArcSwapOption::empty());
        let probe_tx: ProbeSink = Arc::new(StdMutex::new(None));
        let (incoming_tx, incoming_rx) = mpsc::channel(DISCOVERY_CAP);
        let task_socket = socket.clone();
        let task_socket_is_v6 = socket_is_v6;
        let task_peers = peers.clone();
        let task_peers_write = peers_write.clone();
        let task_routes = relay_routes.clone();
        let task_legs = relay_legs.clone();
        let task_legs_count = relay_legs_count.clone();
        let task_direct_addrs = direct_addrs.clone();
        let task_known_relays = known_relay_addrs.clone();
        let task_observer = observer.clone();
        let task_probe = probe_tx.clone();
        let lifetime = Arc::new(DemuxLifetime::default());
        let task_lifetime = Arc::downgrade(&lifetime);
        let demux = tokio::spawn(async move {
            // P1.10b：Linux 批量收包（默认 16，`MH_UDP_BATCH=1` 关闭）。
            // P1.10 原型的教训：批量路径一失败就必须**永久降级回单包**，否则
            // `readable()→recvmmsg(失败)→继续` 会忙转一整个核且零吞吐。
            let batch_n = crate::batch::batch_size();
            let mut batch = crate::batch::BatchRecv::new(batch_n);
            #[cfg(target_os = "linux")]
            let gro_on = {
                use std::os::fd::AsRawFd;
                batch.enable_gro(task_socket.as_raw_fd())
            };
            #[cfg(not(target_os = "linux"))]
            let gro_on = false;
            let mut pending: VecDeque<(SocketAddr, Bytes)> = VecDeque::new();
            let mut batch_failures = 0u32;
            tracing::info!(batch = batch.capacity(), gro = gro_on, "UDP 收包路径已就绪");
            loop {
                if pending.is_empty() {
                    match crate::batch::recv_frames(&task_socket, &mut batch).await {
                        Ok(frames) => {
                            batch_failures = 0;
                            pending.extend(frames);
                        }
                        Err(e) => {
                            // Windows：向未绑定端口发送会触发 ICMP Port Unreachable，使下一次
                            // recv_from 返回 WSAECONNRESET(10054)。UDP 无连接，socket 仍可用，
                            // 瞬时错误不应终止分解循环（否则节点永久失收）。
                            tracing::debug!(error = %e, "UDP recv 瞬时错误，继续");
                            if batch.capacity() > 1 {
                                batch_failures += 1;
                                if batch_failures >= 3 {
                                    tracing::warn!(error = %e, "批量收包连续失败，降级为单包路径");
                                    batch = crate::batch::BatchRecv::new(1);
                                    batch_failures = 0;
                                }
                            }
                            continue;
                        }
                    }
                    if pending.is_empty() {
                        continue;
                    }
                }
                let Some((addr, frame)) = pending.pop_front() else {
                    continue;
                };
                // 双栈：把 v4-mapped 源地址还原成普通 IPv4。下游（peers / 中继路由 /
                // 观察者 / 直连候选）只见到一种表示，出站再由 `wire_dst` 映射回去。
                let addr = canonical_peer(addr);
                // H1-1：每帧只解码一次，供探针/中继/发现分支共用。
                let decoded = decode_frame_exact(&frame).ok();
                let decoded_header = decoded.as_ref().map(|(h, _)| *h);
                let decoded_payload_len = decoded.as_ref().map(|(_, p)| p.len()).unwrap_or(0);
                let _ = decoded;
                RX_TOTAL.fetch_add(1, Ordering::Relaxed);
                // M4：把 (源地址, 帧副本) 上报给打洞状态机；绝不阻塞 demux 循环。
                // P1.2 A/B：observer 收窄无可复现收益，按证据回退为「每帧上报」。
                // ISS-P2-08：有界观察通道满了就丢并计数（内存有上界）。
                {
                    let obs = task_observer.load();
                    if let Some(sink) = obs.as_ref() {
                        match &**sink {
                            ObserverSink::Bounded { tx, filter } => {
                                let keep = filter(decoded_header.as_ref());
                                if keep && tx.try_send((addr, frame.clone())).is_err() {
                                    let n = OBSERVER_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                                    if n % 1000 == 1 {
                                        tracing::warn!(
                                            drops = n,
                                            cap = OBSERVER_CAP,
                                            "入站观察通道满/已关闭，丢帧副本"
                                        );
                                    }
                                }
                            }
                            // 兼容路径：无界通道（历史 API）。队列无上界，洪泛下会增长，
                            // 新接入方请改用 `observe_incoming_bounded`。
                            ObserverSink::Legacy(tx) => {
                                let _ = tx.send((addr, frame.clone()));
                            }
                        }
                    }
                }
                // P4.1 修复：`UdpProbe` 是**测量**帧，不是数据帧。它的应答必须不依赖
                // 「该地址当前是否有一条被读取的链路」：降级到 WSS 后本机会 `forget`
                // 对端地址，而对端地址残留的旧通道可能没人读 —— 探针就被吃掉了。
                // 因此探针**总是**上报一份给专用通道，由节点侧原路回显；若该地址同时
                // 有一条活跃 UDP 链路，路由层也会正常应答（多一个回包不影响判定，
                // 窗口只比较「发出了几个探针 / 收到几个应答」）。
                if let Some(probe_header) = decoded_header.as_ref() {
                    if probe_header.msg_type == MessageType::UdpProbe {
                        let tx = task_probe.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        if let Some(tx) = tx {
                            // H0-3：有界通道，满则丢探针并计数（探针可丢）。
                            if tx.try_send((addr, frame.clone())).is_err() {
                                let n = PROBE_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                                tracing::warn!(drops = n, %addr, "探针通道满/已关闭，丢探针帧");
                            }
                        }
                    }
                }
                // P1.5b：先看这帧是否属于某个「经中继的对端」。
                // 判据：来源地址 == 该对端注册的中继地址，且帧头 `src` == 对端 NodeId。
                // 命中即投递给它的通道并结束 —— **同一帧只能有一个读者**。
                if task_legs_count.load(Ordering::Relaxed) > 0 {
                    let hit = decoded_header.as_ref().and_then(|header| {
                        let routes = task_routes.lock().unwrap_or_else(|e| e.into_inner());
                        routes.route(header.src, addr)
                    });
                    if let Some(peer) = hit {
                        // P1.6d（真机根因）：**对端直连地址的帧不能当中继入口**。
                        //
                        // 帧头 `src` 是已登记对端并不等于「这帧走了中继」：只要两端都
                        // 有中继腿，直连帧也会命中这里 → `ingress_direct=false` →
                        // `direct_seen` 永不刷新 → 2s 后 `demote_direct`、打洞每 30s
                        // 只点亮 2 秒。这就是「两端都记 direct 却 82% 走中继」的根因。
                        //
                        // H0-1：判据升级为**双条件**（满足其一即为直连入口）——
                        //   ① 来源地址 == 该对端当前直连地址（打洞升级写入）；
                        //   ② 来源地址 ∈ 该对端**已验证**直连候选，**且**帧未经中继转发
                        //      （`flags.relayed() == false`）。
                        // 不可只凭 `!relayed` 放行：本次分解**早于** AEAD 校验，任意伪造
                        // 32B 头都能声称自己未中继；候选集合只接受打洞 Ack / 升级成功
                        // 这类已验证事件写入的地址。
                        let unrelayed = decoded_header
                            .as_ref()
                            .map(|header| !header.flags.relayed())
                            .unwrap_or(false);
                        let staged = {
                            let legs = task_legs.load();
                            legs.get(&peer).map(|leg| {
                                let direct_of = **leg.direct.load();
                                let validated_candidate = unrelayed
                                    && direct_of != Some(addr)
                                    && leg
                                        .validated
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .contains(&addr);
                                (
                                    direct_of,
                                    validated_candidate,
                                    leg.tx.clone(),
                                    leg.queued_bytes.clone(),
                                    leg.direct_seen.clone(),
                                    leg.ingress_direct.clone(),
                                )
                            })
                        };
                        match staged {
                            Some((direct_of, _, _, _, _, _)) if direct_of == Some(addr) => {
                                // ①：落到下面的地址通道，当直连入口处理
                                // （刷新新鲜度 + 计直连收帧）。
                                DIRECT_ROUTE_BYPASS.fetch_add(1, Ordering::Relaxed);
                            }
                            Some((_, true, tx, queued_bytes, seen, path)) => {
                                // ②：已验证候选 + 未中继 ⇒ 直连入口。
                                //
                                // 只刷新新鲜度与入口标记，**不重写** `direct`：本循环早于
                                // AEAD 校验，用未认证的源地址改写出站目标 = 把出口交给
                                // 伪造者（黑洞）。端口漫游换址留给「解密成功后回调」。
                                DIRECT_CANDIDATE_HITS.fetch_add(1, Ordering::Relaxed);
                                seen.mark(Instant::now());
                                path.store(true, Ordering::Relaxed);
                                trace_direct(DirectTraceKind::RxDirect, addr);
                                DIRECT_RX.fetch_add(1, Ordering::Relaxed);
                                DIRECT_RX_LAST.store(Self::pack_last_addr(addr), Ordering::Relaxed);
                                let frame_len = frame.len();
                                if tx.try_send(frame).is_err() {
                                    let n = PEER_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                                    tracing::warn!(
                                        drops = n,
                                        %peer,
                                        "直连候选入口通道满/已关闭，丢帧"
                                    );
                                } else {
                                    queued_bytes.store(tx.queued_bytes(), Ordering::Relaxed);
                                    update_high_water(
                                        &QUEUE_HIGH_WATER_BYTES,
                                        tx.high_water_bytes(),
                                    );
                                    let _ = frame_len;
                                }
                                continue;
                            }
                            Some((_, false, tx, queued_bytes, _, path)) => {
                                // ③：真正的中继入口。
                                trace_direct(DirectTraceKind::RxRelay, addr);
                                RELAY_HITS.fetch_add(1, Ordering::Relaxed);
                                path.store(false, Ordering::Relaxed);
                                let frame_len = frame.len();
                                if tx.try_send(frame).is_err() {
                                    let n = PEER_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                                    tracing::warn!(drops = n, %peer, "中继入口通道满/已关闭，丢帧");
                                } else {
                                    queued_bytes.store(tx.queued_bytes(), Ordering::Relaxed);
                                    update_high_water(
                                        &QUEUE_HIGH_WATER_BYTES,
                                        tx.high_water_bytes(),
                                    );
                                    let _ = frame_len;
                                }
                                continue;
                            }
                            None => {
                                // 路由命中但腿缺失（重注册竞态）也不回退：回退会产生错误的入站发现。
                                // K1：但必须计数，否则分账残差永远关不上（实测恒为 5 帧）。
                                LEG_MISSING_RX.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        }
                    }
                }
                let peers = task_peers.load();
                if let Some(entry) = peers.get(&addr) {
                    // K24（收侧分账）：**注册中继地址不是直连入口**。
                    //
                    // 判据只看「来源地址是否某个中继腿的 via」，不看帧头 `src` 是否
                    // 命中路由：中继自身的管理帧、以及中继转交但 `src` 未登记（重注册
                    // 竞态 / 中继侧改写）的帧都会走到这条普通地址通道。它们**不是**
                    // 点对点送达，记进 `direct_rx` 会让「是否走直连」的证据链自相矛盾
                    // （真机：`direct_rx` 23 %–72 % 而 `egress_direct` 恒为个位数）。
                    // K24 收口：`known_relay_addrs` 覆盖「中继腿还没登记」的窗口 —— 配置里
                    // 声明的中继地址在节点启动时就登记，首轮注册 / 中继重启后的帧不再被
                    // 误记成 `direct_rx`（实测每轮 24–36 帧残差）。
                    // `link_relayed_via` 建腿时会把 `via` 一并登记进 `known_relay_addrs`，
                    // 因此这里只需一次 O(1) 查询，不必每帧遍历全部中继腿。
                    let from_relay_via = task_known_relays.load().contains(&addr);
                    if from_relay_via {
                        RELAY_HITS.fetch_add(1, Ordering::Relaxed);
                        RELAY_VIA_RX.fetch_add(1, Ordering::Relaxed);
                        trace_direct(DirectTraceKind::RxRelay, addr);
                        // 中继地址的帧不能点亮直连入口：否则出口会把业务帧发给一条
                        // 被封禁/不可达的直连路径，同时把直连新鲜度刷亮。
                        if let Some(path) = entry.ingress_direct.as_ref() {
                            path.store(false, Ordering::Relaxed);
                        }
                    }
                    // K1（F-1 修复）：`plain` 的判据从「`direct_seen` 为空」改成
                    // 「连入口标记都没有」—— 后者只可能是「入站发现刚建的占位条目」。
                    //
                    // 旧判据下，**纯直连链路**（seed / 对端直连，没有中继腿）的每一帧
                    // 都同时满足「`direct_seen` 为空」⇒ 记 `plain_rx`，而
                    // 「`ingress_direct` 为空」⇒ 不记 `direct_rx`：整条链路 100% 直连，
                    // 却报 `direct_rx = 0 / plain_rx = 188 万`（K0 实测，见
                    // 外部归档：`架构与安全文档` §5 F-1）。
                    if !from_relay_via && entry.ingress_direct.is_none() {
                        PEERS_HITS_PLAIN.fetch_add(1, Ordering::Relaxed);
                        trace_direct(DirectTraceKind::RxPlain, addr);
                    }
                    // P1.5b：直连入口收到帧 ⇒ 刷新直连新鲜度（出口据此自愈回直连）。
                    // 中继地址来的帧不算「直连有回声」，否则出口会一直试着走直连。
                    if !from_relay_via {
                        if let Some(seen) = entry.direct_seen.as_ref() {
                            seen.mark(Instant::now());
                        }
                        if let Some(path) = entry.ingress_direct.as_ref() {
                            path.store(true, Ordering::Relaxed);
                            trace_direct(DirectTraceKind::RxDirect, addr);
                            // P1.6c：只有真正的直连入口才计直连收帧（纯直连链路不算）。
                            DIRECT_RX.fetch_add(1, Ordering::Relaxed);
                            DIRECT_RX_LAST.store(Self::pack_last_addr(addr), Ordering::Relaxed);
                        }
                    }
                    // 通道满则丢弃（UDP 语义），不阻塞分解循环。
                    let frame_len = frame.len();
                    if entry.tx.try_send(frame).is_err() {
                        let n = PEER_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                        tracing::warn!(drops = n, %addr, "peers 通道满丢帧（P1.2 诊断计数）");
                    } else {
                        entry
                            .queued_bytes
                            .store(entry.tx.queued_bytes(), Ordering::Relaxed);
                        update_high_water(&QUEUE_HIGH_WATER_BYTES, entry.tx.high_water_bytes());
                        let _ = frame_len;
                    }
                    continue;
                }
                if peers.len() >= MAX_PEERS {
                    continue;
                }
                let Some(header) = decoded_header else {
                    // K1：分账必须覆盖这条路径，否则残差恒定多出「解不出的裸负载」。
                    UNDECODABLE_RX.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                // P4.1 修复：探针已在上面上报给探针通道；这里**不**为它建链、
                // 也不占用 `MAX_PEERS`（探针不是邻居发现帧）。
                if header.msg_type == MessageType::UdpProbe {
                    // K1：探针帧要进分账，否则 `rx_total` 与分类之和永远差这几帧。
                    PROBE_RX.fetch_add(1, Ordering::Relaxed);
                    tracing::trace!(%addr, payload = decoded_payload_len, "UDP 探针已转入探针通道");
                    continue;
                }
                // P1.6c：从没登记过的地址收到可解帧 —— 可能是对端的映射端口与通告不一致。
                // Phase 2：仅对 Data / AgentRpcStream 记录未认证源地址提示，等待会话层 AEAD + 防重放确认后再挑战迁移。
                if matches!(
                    header.msg_type,
                    MessageType::Data | MessageType::AgentRpcStream
                ) {
                    task_unauth_hints
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record(header.src, header.counter, addr);
                }
                UNKNOWN_SRC.fetch_add(1, Ordering::Relaxed);
                UNKNOWN_SRC_LAST.store(Self::pack_last_addr(addr), Ordering::Relaxed);
                trace_direct(DirectTraceKind::RxUnknown, addr);
                let (tx, rx) = peer_inbox();
                let rx = Arc::new(Mutex::new(rx));
                let queued_bytes = Arc::new(AtomicUsize::new(0));
                let frame_len = frame.len();
                if tx.try_send(frame).is_ok() {
                    queued_bytes.store(tx.queued_bytes(), Ordering::Relaxed);
                    update_high_water(&QUEUE_HIGH_WATER_BYTES, tx.high_water_bytes());
                    let _ = frame_len;
                }
                // K1：该地址曾经建过直连链路（`link_to` 登记）。链路重建会先删 peers 条目，
                // 之后同一地址的首帧落到这里；若不按登记表恢复标记，整条链路会被重新记成
                // `plain_rx`，分账结果随「有没有发生过链路重建」漂移（实测两跑 580872 vs 13）。
                let known_direct = task_direct_addrs.load().contains(&addr);
                let (inserted_rx, inserted_queued, inserted_ingress) = {
                    let _guard = task_peers_write.lock().unwrap_or_else(|e| e.into_inner());
                    let cur = task_peers.load();
                    if let Some(existing) = cur.get(&addr) {
                        (
                            existing.rx.clone(),
                            existing.queued_bytes.clone(),
                            existing.ingress_direct.clone().unwrap_or_else(|| {
                                Arc::new(std::sync::atomic::AtomicBool::new(true))
                            }),
                        )
                    } else {
                        let ingress = if known_direct {
                            Some(Arc::new(std::sync::atomic::AtomicBool::new(true)))
                        } else {
                            None
                        };
                        let mut new_peers = (**cur).clone();
                        new_peers.insert(
                            addr,
                            PeerEntry {
                                tx,
                                rx: rx.clone(),
                                queued_bytes: queued_bytes.clone(),
                                direct_seen: None,
                                ingress_direct: ingress.clone(),
                            },
                        );
                        task_peers.store(Arc::new(new_peers));
                        (
                            rx,
                            queued_bytes,
                            ingress.unwrap_or_else(|| {
                                Arc::new(std::sync::atomic::AtomicBool::new(true))
                            }),
                        )
                    }
                };
                let Some(owner) = task_lifetime.upgrade() else {
                    break;
                };
                let link = HubLink {
                    _demux: owner,
                    socket: task_socket.clone(),
                    socket_is_v6: task_socket_is_v6,
                    peer: addr,
                    rx: inserted_rx,
                    queued_bytes: inserted_queued,
                    relayed: false,
                    transit: false,
                    direct: new_direct_slot(None),
                    direct_seen: Arc::new(DirectSeen::new()),
                    ingress_direct: inserted_ingress,
                };
                // H0-3：有界通道。装配端（节点侧）卡住时丢弃本次发现并撤掉刚建的
                // peers 条目，避免留下一个「没人读的通道」把后续帧全部吃掉。
                if incoming_tx.try_send((header.src, link)).is_err() {
                    {
                        let _guard = task_peers_write.lock().unwrap_or_else(|e| e.into_inner());
                        let cur = task_peers.load();
                        if cur.contains_key(&addr) {
                            let mut new_peers = (**cur).clone();
                            new_peers.remove(&addr);
                            task_peers.store(Arc::new(new_peers));
                        }
                    }
                    let n = DISCOVERY_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::warn!(drops = n, %addr, "入站发现通道满/已关闭，丢弃新邻居");
                }
            }
        });
        *lifetime.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(demux);
        Ok((
            Self {
                socket,
                socket_is_v6,
                peers,
                peers_write,
                relay_routes,
                relay_legs,
                relay_legs_write,
                relay_legs_count,
                direct_addrs,
                direct_addrs_write,
                known_relay_addrs,
                known_relay_addrs_write,
                unauth_hints,
                observer,
                probe_tx,
                demux: lifetime,
            },
            incoming_rx,
        ))
    }

    /// 等待收包任务释放它持有的 socket。外部持有的 HubLink 仍由各自所有者释放。
    pub async fn stop_demux(&self) {
        let task = self
            .demux
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    /// 本地绑定地址。
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.socket.local_addr()?)
    }

    /// H0-1 诊断：经「未中继帧 + 已验证候选」判为直连入口的帧数。
    ///
    /// 长期为 0 而 `直连收` 也不涨，说明候选集合从未被登记（打洞未升级）——
    /// 与「帧根本没到」是两种不同故障。
    pub fn direct_candidate_hits() -> u64 {
        DIRECT_CANDIDATE_HITS.load(Ordering::Relaxed)
    }

    /// P1.2 诊断：`peers` 通道满累计丢帧数（用于区分 channel 满 / socket 缓冲两种丢包源）。
    /// 只读快照，不改变任何转发行为。
    pub fn peer_drops() -> u64 {
        PEER_DROPS.load(Ordering::Relaxed)
    }

    /// H0-3 诊断：入站发现通道满而丢弃的新邻居通知数。
    pub fn discovery_drops() -> u64 {
        DISCOVERY_DROPS.load(Ordering::Relaxed)
    }

    /// H0-3 诊断：探针上报通道满而丢弃的探针帧数。
    pub fn probe_drops() -> u64 {
        PROBE_DROPS.load(Ordering::Relaxed)
    }

    /// ISS-P2-09：UDP 出口发送失败次数。
    ///
    /// 与出口三桶互补：三桶只统计**真正发出去**的帧，本计数统计发不出去的那些
    /// （自愈探测往已失效的直连地址发是典型场景）。
    pub fn egress_send_errors() -> u64 {
        EGRESS_SEND_ERRORS.load(Ordering::Relaxed)
    }

    /// Phase 0：UDP 出口因 `EMSGSIZE` / `WSAEMSGSIZE` 发送失败的次数（PMTU 黑洞信号）。
    pub fn egress_emsgsize_errors() -> u64 {
        EGRESS_EMSGSIZE_ERRORS.load(Ordering::Relaxed)
    }

    /// Phase 0：每 peer 入站通道高水位 `(峰值包数, 峰值估算字节数)`。
    pub fn queue_high_water() -> (usize, usize) {
        (
            QUEUE_HIGH_WATER_PACKETS.load(Ordering::Relaxed),
            QUEUE_HIGH_WATER_BYTES.load(Ordering::Relaxed),
        )
    }

    /// P1.5b 诊断：双入口链路的实际出口计数 `(直连, 中继)`。
    ///
    /// K1 起「直连」不再包含「发给中继节点代转」的帧（见 [`EGRESS_TRANSIT`]）；
    /// 需要三桶时用 [`Self::egress_transit`] 一并取。
    pub fn egress_counts() -> (u64, u64) {
        (
            EGRESS_DIRECT.load(Ordering::Relaxed),
            EGRESS_RELAY.load(Ordering::Relaxed),
        )
    }

    /// K1：最近一次**任意出口**发包时刻（墙钟 ms，UNIX epoch）；从未发过为 `None`。
    ///
    /// 控制面用它区分「网格空闲（没有出口流量可比）」与
    /// 「有出口流量却全走了中继」—— 后者才是「直连被否证」的真证据。
    pub fn egress_last_ms() -> Option<u64> {
        match EGRESS_LAST_MS.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        }
    }

    /// K1：最近一次**直连出口**发包时刻（墙钟 ms，UNIX epoch）；从未直连发过为 `None`。
    ///
    /// 与 [`Self::egress_last_ms`] 配套：控制面要求「控制面 tier=direct」**且**
    /// 「近期确有直连出口」才承认直连。
    pub fn egress_direct_last_ms() -> Option<u64> {
        match EGRESS_DIRECT_LAST_MS.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        }
    }

    /// K1：经「中继节点代转」出口发出的帧数（F-2 修复后从 `egress_direct` 里分出来）。
    pub fn egress_transit() -> u64 {
        EGRESS_TRANSIT.load(Ordering::Relaxed)
    }

    /// 经 WSS 边缘房间出口发出的帧数（单列一桶，不混进 UDP 三桶）。
    pub fn egress_ws_relay() -> u64 {
        EGRESS_WS_RELAY.load(Ordering::Relaxed)
    }

    /// 记一帧 WSS 边缘房间出口（发送成功后由链路实现调用）。
    ///
    /// 同时刷新「最近任意出口」时刻：控制面据此判断网格是否有出口流量
    /// （只有 WSS 边缘路径的节点也应被算作「有出口、无直连出口」）。
    pub fn record_ws_relay_egress() {
        EGRESS_WS_RELAY.fetch_add(1, Ordering::Relaxed);
        EGRESS_LAST_MS.store(unix_ms_now(), Ordering::Relaxed);
    }

    /// K1：路由命中中继腿但腿已缺失而丢弃的帧数（分账第五类，见 [`LEG_MISSING_RX`]）。
    pub fn leg_missing_count() -> u64 {
        LEG_MISSING_RX.load(Ordering::Relaxed)
    }

    /// K1：入站 UDP 探针帧数（分账第六类，见 [`PROBE_RX`]）。
    pub fn probe_rx_count() -> u64 {
        PROBE_RX.load(Ordering::Relaxed)
    }

    /// K1：解不出帧头的入站数据报数（分账第七类，见 [`UNDECODABLE_RX`]）。
    pub fn undecodable_rx_count() -> u64 {
        UNDECODABLE_RX.load(Ordering::Relaxed)
    }

    /// P1.6b 诊断：直连探测帧累计数（用于确认互锁打破机制真的在工作）。
    pub fn direct_probe_count() -> u64 {
        DIRECT_PROBES.load(Ordering::Relaxed)
    }

    /// P1.6c 对账：`(收帧总数, 普通地址通道命中数)`，与 `relay_stats().2` / `direct_diag().2` /
    /// `direct_diag().4` 相加应覆盖全部收帧。
    pub fn rx_diag() -> (u64, u64) {
        (
            RX_TOTAL.load(Ordering::Relaxed),
            PEERS_HITS_PLAIN.load(Ordering::Relaxed),
        )
    }

    /// P1.6e 探针快照：最近的直连相关收发事件（旧 → 新）。
    ///
    /// 按 `at_ms` 排在同一时间轴上后可直接读出：
    /// - 有 `TX 直连 → P` 但无任何 `RX *` ← P ⇒ 回程丢在路径上（NAT/防火墙）；
    /// - 有 `RX 普通/中继 ← P`（P = 直连地址）⇒ 帧到了但被归错类；
    /// - 有 `RX 未知 ← P` ⇒ 对端实际映射端口与它通告的不一致。
    pub fn direct_trace_snapshot() -> Vec<DirectTrace> {
        let q = DIRECT_TRACE.lock().unwrap_or_else(|e| e.into_inner());
        q.iter().copied().collect()
    }

    /// P1.6d 诊断：被中继路由命中、但确实来自对端直连地址而改判为直连的帧数。
    /// 修复前这部分帧会被算作中继入口，直连新鲜度永远刷不亮。
    pub fn direct_route_bypass_count() -> u64 {
        DIRECT_ROUTE_BYPASS.load(Ordering::Relaxed)
    }

    fn pack_last_addr(addr: SocketAddr) -> u64 {
        match addr {
            SocketAddr::V4(v4) => {
                let ip = u32::from(*v4.ip()) as u64;
                let port = v4.port() as u64;
                (1u64 << 63) | (ip << 16) | port
            }
            SocketAddr::V6(_) => 0,
        }
    }

    fn unpack_last_addr(v: u64) -> Option<SocketAddr> {
        if v == 0 {
            return None;
        }
        let ip = ((v >> 16) & 0xffff_ffff) as u32;
        let port = (v & 0xffff) as u16;
        Some(SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::from(ip),
            port,
        )))
    }

    /// P1.6c 诊断：直连方向的收发取证 `(发帧数, 最近目的地址, 收帧数, 最近来源地址,
    /// 未知来源帧数, 最近未知来源地址)`。
    pub fn direct_diag() -> (
        u64,
        Option<SocketAddr>,
        u64,
        Option<SocketAddr>,
        u64,
        Option<SocketAddr>,
    ) {
        (
            DIRECT_TX.load(Ordering::Relaxed),
            Self::unpack_last_addr(DIRECT_TX_LAST.load(Ordering::Relaxed)),
            DIRECT_RX.load(Ordering::Relaxed),
            Self::unpack_last_addr(DIRECT_RX_LAST.load(Ordering::Relaxed)),
            UNKNOWN_SRC.load(Ordering::Relaxed),
            Self::unpack_last_addr(UNKNOWN_SRC_LAST.load(Ordering::Relaxed)),
        )
    }

    /// K24：从注册中继地址到达、按中继入口入账的帧数（分账第八类）。
    ///
    /// 与 [`Self::relay_stats`] 的第三项区分：后者是「帧头 `src` 命中中继路由」的帧，
    /// 这里统计「来源地址是某个中继腿的 `via`」的帧 —— 后者此前被误记成 `direct_rx`。
    pub fn relay_via_rx_count() -> u64 {
        RELAY_VIA_RX.load(Ordering::Relaxed)
    }

    /// P1.5b 诊断：`(中继腿数, 已登记中继路由数, 命中中继入口的帧数)`。
    /// 走进程级原子量，供 RPC 状态无需持有 hub 也能读取。
    pub fn relay_stats() -> (usize, usize, u64) {
        (
            RELAY_LEGS_LEN.load(Ordering::Relaxed),
            RELAY_ROUTES_LEN.load(Ordering::Relaxed),
            RELAY_HITS.load(Ordering::Relaxed),
        )
    }

    /// M4：注册一个入站帧观察者，返回 `(源 SocketAddr, 完整帧副本)` 接收端。
    ///
    /// demux 循环对每个入站帧都 `try_send` 一份副本，用于 STUN-lite 反射地址
    /// 与 HolePunch 状态机（这些逻辑必须知道真实 UDP 源地址）。
    /// **只允许注册一次**：再次调用会替换旧 sender（旧接收端随即关闭）。
    /// 副本上报不改变 `peers` 分解与 `incoming` 通道的任何行为。
    ///
    /// ⚠️ 该 API 返回**无界**通道：入站洪泛时队列长度没有上界（ISS-P2-08）。
    /// 新代码请改用 [`Self::observe_incoming_bounded`]；本函数仅为兼容既有调用方保留。
    pub fn observe_incoming(&self) -> mpsc::UnboundedReceiver<(SocketAddr, Bytes)> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.observer
            .store(Some(Arc::new(ObserverSink::Legacy(tx))));
        rx
    }

    /// ISS-P2-08：注册一个**有界**入站帧观察者，返回 `(源 SocketAddr, 完整帧副本)` 接收端。
    ///
    /// 与 [`Self::observe_incoming`] 的唯一区别是队列**有上界**（[`OBSERVER_CAP`]）：
    /// 消费端卡住时新到的帧副本被丢弃并计入 [`Self::observer_drops`]，
    /// 洪泛下内存占用不再无上限增长。
    ///
    /// **只允许注册一次**：再次调用会替换旧 sender（旧接收端随即关闭）。
    pub fn observe_incoming_bounded(&self) -> mpsc::Receiver<(SocketAddr, Bytes)> {
        self.observe_incoming_bounded_filtered(|_| true)
    }

    /// ISS-P2-08：注册一个**有界且带帧类型过滤**的入站帧观察者。
    ///
    /// `filter` 的参数是**已解码的帧头**；`None` 表示该帧不是 MobiHop 线速帧
    /// （例如裸 STUN 回包）。
    ///
    /// 为什么需要过滤：有界队列在「垃圾洪泛」下会被无关帧占满，导致真正需要的
    /// 帧（例如中继的 0x06 管理帧）被丢弃。过滤后队列只装自己关心的帧类型。
    ///
    /// ⚠️ 需要消费**裸 STUN 回包**的调用方（节点侧打洞状态机）必须放行 `None`，
    /// 否则裸 STUN 会被过滤掉（它们不是 MobiHop 线速帧）。
    pub fn observe_incoming_bounded_filtered<F>(
        &self,
        filter: F,
    ) -> mpsc::Receiver<(SocketAddr, Bytes)>
    where
        F: Fn(Option<&Header>) -> bool + Send + Sync + 'static,
    {
        let (tx, rx) = mpsc::channel(OBSERVER_CAP);
        self.observer.store(Some(Arc::new(ObserverSink::Bounded {
            tx,
            filter: Arc::new(filter),
        })));
        rx
    }

    /// ISS-P2-08：有界观察通道因满而丢弃的帧副本数（观测）。
    pub fn observer_drops() -> u64 {
        OBSERVER_DROPS.load(Ordering::Relaxed)
    }

    /// P4.1 修复：订阅「经 UDP 直收的探针帧」。
    ///
    /// 所有 `MessageType::UdpProbe` 入站帧都会上报一份（不依赖来源地址是否已有
    /// peers 条目：降级到 WSS 后旧地址条目被 `forget`，探针仍必须能被应答）。
    /// 若该地址同时有活跃链路，探针也会照常投递给链路（路由层应答一次不影响丢包判定）。
    /// 只允许注册一次。
    pub fn observe_probes(&self) -> mpsc::Receiver<(SocketAddr, Bytes)> {
        let (tx, rx) = mpsc::channel(PROBE_CAP);
        *self.probe_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        rx
    }

    /// M4：用本节点**已绑定的同一 UDP socket** 向任意候选地址发一个打洞探测帧。
    ///
    /// 不注册 `PeerEntry`、不改变任何现有链路；端口复用是 NAT 打洞能打通映射的前提。
    pub async fn send_probe_to(
        &self,
        addr: SocketAddr,
        frame: Bytes,
    ) -> Result<(), TransportError> {
        let wire = wire_dst(self.socket_is_v6, addr);
        send_frame_to(&self.socket, &frame, wire).await?;
        Ok(())
    }

    /// Phase 1：发送 DF 约束的 PMTU 探测帧。
    ///
    /// 返回值：
    /// - `Ok(true)`：已成功交由内核发出；
    /// - `Ok(false)`：命中 `EMSGSIZE` / `WSAEMSGSIZE`（调用方应立即回退 PMTU）；
    /// - `Err(_)`：其它 I/O 错误。
    pub async fn send_pmtu_probe_to(
        &self,
        addr: SocketAddr,
        frame: Bytes,
    ) -> Result<bool, TransportError> {
        let wire = wire_dst(self.socket_is_v6, addr);
        match send_frame_to(&self.socket, &frame, wire).await {
            Ok(()) => Ok(true),
            Err(e) => {
                if matches!(e, TransportError::Io(ref io) if is_emsgsize(io)) {
                    record_egress_send_error(&e, 1);
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    }

    /// M4：直连建立后为一个新地址建立（或复用已有）入站链路；语义同 [`Self::link_to`]，
    /// 单独命名以表明「中继→直连升级」用途。
    pub async fn link_for_direct(&self, addr: SocketAddr) -> HubLink {
        self.link_to(addr).await
    }

    /// 清理某个地址的链路条目（链路失效时调用）。
    ///
    /// 若不清理，对方重新上线后的首帧会被投进「死链路」的通道，
    /// 从此不再触发入站发现 → 启动期互等死锁（真机实测发现）。
    ///
    /// P1.5b：若该地址是某条双入口链路的直连入口，只**熄灭直连**（出口回落中继），
    /// 不拆除中继腿 —— 拆了就得重建，正是抖动环的来源。
    pub async fn forget(&self, addr: SocketAddr) -> bool {
        self.forget_channel(addr)
    }

    /// 同步版用于路由器的条件换链临界区，无网络 I/O。
    pub fn forget_channel(&self, addr: SocketAddr) -> bool {
        // K1 决策：**保留** `direct_addrs` 里的登记。`forget` 同时被「链路自愈重建」和
        // 「切到 WSS」使用，两者都意味着「该地址上的帧确实是从对端地址直达的」；
        // 而删掉登记会让重建后的整条链路退化成 plain（分账随「有没有重建过」漂移）。
        // 登记表有上界（MAX_DIRECT_ADDRS），不会无限增长。
        {
            let legs = self.relay_legs.load();
            for leg in legs.values() {
                // H0-1 与 `demote_direct` 的区别（有意保留这种行为差异）：
                // `demote_direct` 是「路径不新鲜」，地址仍有效、要能继续被探针命中；
                // `forget` 是**传输替换/清理**原语（WSS 切换、链路摘除后重建），此处地址
                // 已经属于要拆掉的 socket。保留它会让 WSS 驻留期间旧 UDP 地址的帧
                // 又被当一手直连帧收下，等于把刚摘掉的 UDP 通道偷偷复活。
                // 因此这里继续连地址一起清，但候选集合不清（打洞记录仍然有效）。
                if clear_direct_if(&leg.direct, addr) {
                    leg.direct_seen.clear();
                }
            }
        }
        {
            let _guard = self.peers_write.lock().unwrap_or_else(|e| e.into_inner());
            let cur = self.peers.load();
            if !cur.contains_key(&addr) {
                return false;
            }
            let mut peers = (**cur).clone();
            let removed = peers.remove(&addr).is_some();
            self.peers.store(Arc::new(peers));
            removed
        }
    }

    /// P1.5b：为**经中继的对端**建一条链路（初始只有中继入口）。
    ///
    /// 只有「来源地址 == `via` 且帧头 `src` == `peer`」的帧会被投递到这里，
    /// 中继自身及其它对端的帧仍走地址通道。发送目标初始为中继地址。
    ///
    /// 重复注册同一对端会替换旧腿（旧接收端随即关闭，路由层不得同时持有两条）。
    pub async fn link_relayed_via(&self, peer: NodeId, via: SocketAddr) -> HubLink {
        // 幂等：同一对端同一中继地址反复注册必须复用同一条通道，
        // 否则旧通道关闭会让路由层看到 Closed 而触发新一轮建链（抖动环）。
        {
            let legs = self.relay_legs.load();
            if let Some(leg) = legs.get(&peer) {
                if leg.via == via {
                    return HubLink {
                        _demux: self.demux.clone(),
                        socket: self.socket.clone(),
                        socket_is_v6: self.socket_is_v6,
                        peer: via,
                        rx: leg.rx.clone(),
                        queued_bytes: leg.queued_bytes.clone(),
                        relayed: true,
                        transit: false,
                        direct: leg.direct.clone(),
                        direct_seen: leg.direct_seen.clone(),
                        ingress_direct: leg.ingress_direct.clone(),
                    };
                }
            }
        }
        // 建腿即登记 `via` 为已知中继地址：demux 的收侧分账（`from_relay_via`）
        // 只需一次 O(1) 查询，不必每帧遍历中继腿。
        self.note_relay_addr(via);
        let (tx, rx) = peer_inbox();
        let rx = Arc::new(Mutex::new(rx));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let direct = new_direct_slot(None);
        let direct_seen = Arc::new(DirectSeen::new());
        let ingress_direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let validated: Arc<StdMutex<Vec<SocketAddr>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let _guard = self
                .relay_legs_write
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut legs = (**self.relay_legs.load()).clone();
            legs.insert(
                peer,
                LegEntry {
                    via,
                    tx,
                    rx: rx.clone(),
                    queued_bytes: queued_bytes.clone(),
                    direct: direct.clone(),
                    direct_seen: direct_seen.clone(),
                    ingress_direct: ingress_direct.clone(),
                    validated: validated.clone(),
                },
            );
            self.relay_legs_count.store(legs.len(), Ordering::Relaxed);
            RELAY_LEGS_LEN.store(legs.len(), Ordering::Relaxed);
            self.relay_legs.store(Arc::new(legs));
        }
        // 顺序：先有腿再开路由 —— 保证「route 命中时腿一定存在」。
        {
            let mut routes = self.relay_routes.lock().unwrap_or_else(|e| e.into_inner());
            routes.insert(peer, via);
            RELAY_ROUTES_LEN.store(routes.len(), Ordering::Relaxed);
        }
        HubLink {
            _demux: self.demux.clone(),
            socket: self.socket.clone(),
            socket_is_v6: self.socket_is_v6,
            peer: via,
            rx,
            queued_bytes,
            relayed: true,
            transit: false,
            direct,
            direct_seen,
            ingress_direct,
        }
    }

    /// P1.5b：把已有的中继腿升级为**双入口**链路：直连地址的帧与经中继的帧
    /// 进入同一通道，出口在直连新鲜时走直连、静默后自动回落中继。
    ///
    /// 幂等；对端没有中继腿时返回 `false`（调用方应走普通 `link_for_direct`）。
    /// 关键：**不替换链路、不移除中继路由** —— 路由层持有的是同一个 `Arc<dyn PeerLink>`，
    /// 因此不会出现「拆链路→重建→再拆」的抖动，也不会有单边升级导致的丢帧。
    pub async fn upgrade_to_dual(&self, peer: NodeId, direct_addr: SocketAddr) -> Option<HubLink> {
        let legs = self.relay_legs.load();
        let leg = legs.get(&peer)?;
        let via = leg.via;
        leg.direct.store(Arc::new(Some(direct_addr)));
        leg.direct_seen.mark(Instant::now());
        // H0-1：打洞升级成功 = 该地址**已验证**。登记进候选集合，供「当前直连地址
        // 已换掉（NAT 映射变化）时仍能识别一手直连帧」使用。
        {
            let mut validated = leg.validated.lock().unwrap_or_else(|e| e.into_inner());
            if !validated.contains(&direct_addr) {
                if validated.len() >= MAX_VALIDATED_DIRECT {
                    validated.remove(0);
                }
                validated.push(direct_addr);
            }
        }
        let tx = leg.tx.clone();
        let rx = leg.rx.clone();
        let queued_bytes = leg.queued_bytes.clone();
        let direct = leg.direct.clone();
        let seen = leg.direct_seen.clone();
        let path = leg.ingress_direct.clone();
        drop(legs);
        // 直连地址也指向同一通道：直连帧与中继帧合并，一个读者。
        {
            let _guard = self.peers_write.lock().unwrap_or_else(|e| e.into_inner());
            let mut peers = (**self.peers.load()).clone();
            peers.insert(
                direct_addr,
                PeerEntry {
                    tx,
                    rx: rx.clone(),
                    queued_bytes: queued_bytes.clone(),
                    direct_seen: Some(seen.clone()),
                    ingress_direct: Some(path.clone()),
                },
            );
            self.peers.store(Arc::new(peers));
        }
        // 返回共享同一通道与同一新鲜度原子的句柄：调用方据此替换路由层链路，
        // 保证路由持有的就是这条双入口链路（而不是别的同对端句柄）。
        Some(HubLink {
            _demux: self.demux.clone(),
            socket: self.socket.clone(),
            socket_is_v6: self.socket_is_v6,
            peer: via,
            rx,
            queued_bytes,
            relayed: true,
            transit: false,
            direct,
            direct_seen: seen,
            ingress_direct: path,
        })
    }

    /// Phase 2：消费已通过 AEAD 解密 + 防重放帧对应的未知源地址提示。
    pub fn take_unauth_src(&self, peer: NodeId, counter: u64) -> Option<SocketAddr> {
        self.unauth_hints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(peer, counter)
    }

    /// Phase 2：在认证 `PathChallenge`/`PathResponse` 通过后原地迁移双入口直连地址。
    ///
    /// 不拆链、不重握手；旧地址保留在 `validated` 集合中短暂排水，新地址立刻成为活跃直连出口。
    pub async fn migrate_direct_addr(&self, peer: NodeId, new_addr: SocketAddr) -> bool {
        let legs = self.relay_legs.load();
        let Some(leg) = legs.get(&peer) else {
            return false;
        };
        leg.direct.store(Arc::new(Some(new_addr)));
        leg.direct_seen.mark(Instant::now());
        {
            let mut validated = leg.validated.lock().unwrap_or_else(|e| e.into_inner());
            if !validated.contains(&new_addr) {
                if validated.len() >= MAX_VALIDATED_DIRECT {
                    validated.remove(0);
                }
                validated.push(new_addr);
            }
        }
        let tx = leg.tx.clone();
        let rx = leg.rx.clone();
        let queued_bytes = leg.queued_bytes.clone();
        let seen = leg.direct_seen.clone();
        let path = leg.ingress_direct.clone();
        drop(legs);

        {
            let _guard = self.peers_write.lock().unwrap_or_else(|e| e.into_inner());
            let mut peers = (**self.peers.load()).clone();
            peers.insert(
                new_addr,
                PeerEntry {
                    tx,
                    rx,
                    queued_bytes,
                    direct_seen: Some(seen),
                    ingress_direct: Some(path),
                },
            );
            self.peers.store(Arc::new(peers));
        }
        {
            let _guard = self
                .direct_addrs_write
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut set = (**self.direct_addrs.load()).clone();
            set.insert(new_addr);
            self.direct_addrs.store(Arc::new(set));
        }
        true
    }

    /// 该对端是否已有中继 / 双入口链路（出口自愈已覆盖回退，无需再建链）。
    pub async fn has_relay_leg(&self, peer: NodeId) -> bool {
        self.relay_legs.load().contains_key(&peer)
    }

    /// 移除某个对端的中继 / 双入口链路。先关路由，再删腿与其直连入口。
    pub async fn forget_relayed(&self, peer: NodeId) -> bool {
        let existed = {
            let mut routes = self.relay_routes.lock().unwrap_or_else(|e| e.into_inner());
            let existed = routes.remove(peer).is_some();
            RELAY_ROUTES_LEN.store(routes.len(), Ordering::Relaxed);
            existed
        };
        let direct_addr = {
            let _guard = self
                .relay_legs_write
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut legs = (**self.relay_legs.load()).clone();
            let entry = legs.remove(&peer);
            self.relay_legs_count.store(legs.len(), Ordering::Relaxed);
            RELAY_LEGS_LEN.store(legs.len(), Ordering::Relaxed);
            self.relay_legs.store(Arc::new(legs));
            entry.and_then(|l| **l.direct.load())
        };
        if let Some(addr) = direct_addr {
            let _guard = self.peers_write.lock().unwrap_or_else(|e| e.into_inner());
            let cur = self.peers.load();
            // 只删仍指向本链路的那一条，避免误删同地址的普通链路。
            if cur.get(&addr).is_some_and(|e| e.direct_seen.is_some()) {
                let mut peers = (**cur).clone();
                peers.remove(&addr);
                self.peers.store(Arc::new(peers));
            }
        }
        existed
    }

    /// K24 收口：登记「该地址是配置里声明的中继」——**在中继腿建立之前**调用。
    ///
    /// 中继腿登记之前到达的帧（首轮注册、中继重启后的第一帧）没有腿可以匹配，
    /// 若按普通地址归类会记进 `direct_rx`（实测每轮残差 24–36 帧）。节点启动 /
    /// 热加载时把 `[[relays]].addr` 登记进来即可；集合只增不删，热路径一次
    /// `contains`（空集时零成本）。[`Self::link_relayed_via`] 建腿时也会自动登记 `via`。
    ///
    /// 幂等：重复登记同一地址不产生新副本。
    pub fn note_relay_addr(&self, addr: SocketAddr) {
        if self.known_relay_addrs.load().contains(&addr) {
            return;
        }
        let _guard = self
            .known_relay_addrs_write
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = self.known_relay_addrs.load();
        if cur.contains(&addr) {
            return;
        }
        let mut next = (**cur).clone();
        next.insert(addr);
        self.known_relay_addrs.store(Arc::new(next));
    }

    /// 建立到固定对端地址的出站链路（seed 配置用）。
    ///
    /// 若该地址已有入站链路，则共享其接收通道（节点侧按 NodeId 去重，避免重复 add_link）。
    pub async fn link_to(&self, peer: SocketAddr) -> HubLink {
        self.link_with_role(peer, false)
    }

    /// K1：为**中继节点**建普通邻居链路（帧由它代转，不是点对点直达）。
    ///
    /// 与 [`Self::link_to`] 只差出口计数桶：经中继节点上传记 `egress_transit`，
    /// 不再污染 `egress_direct`（F-2）。
    pub async fn link_to_transit(&self, peer: SocketAddr) -> HubLink {
        self.link_with_role(peer, true)
    }

    /// WSS 回切：路由器确认旧链仍是同一条后，重建该地址通道。
    pub fn fresh_udp_channel(&self, peer: SocketAddr, transit: bool) -> HubLink {
        self.forget_channel(peer);
        self.link_with_role(peer, transit)
    }

    fn link_with_role(&self, peer: SocketAddr, transit: bool) -> HubLink {
        // K1：登记「该地址是直连对端」，让链路重建后重新出现的帧仍按直连归类。
        if !self.direct_addrs.load().contains(&peer) {
            let _guard = self
                .direct_addrs_write
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let cur = self.direct_addrs.load();
            if !cur.contains(&peer) {
                let mut next = (**cur).clone();
                while next.len() >= MAX_DIRECT_ADDRS {
                    if let Some(victim) = next.iter().next().copied() {
                        next.remove(&victim);
                    } else {
                        break;
                    }
                }
                next.insert(peer);
                self.direct_addrs.store(Arc::new(next));
            }
        }
        let _guard = self.peers_write.lock().unwrap_or_else(|e| e.into_inner());
        let peers = self.peers.load();
        if let Some(entry) = peers.get(&peer) {
            // K1：入站先到的地址（占位条目）在此补上「直连入口」标记 —— 否则这条链路
            // 一辈子按 `plain` 记账（F-1 的真机形态：占位条目被复用，标记永远补不上）。
            let ingress = Self::promote_direct_ingress_locked(self, peer, &entry.rx);
            let seen = entry
                .direct_seen
                .clone()
                .unwrap_or_else(|| Arc::new(DirectSeen::new()));
            return HubLink {
                _demux: self.demux.clone(),
                socket: self.socket.clone(),
                socket_is_v6: self.socket_is_v6,
                peer,
                rx: entry.rx.clone(),
                queued_bytes: entry.queued_bytes.clone(),
                relayed: false,
                transit,
                direct: new_direct_slot(None),
                direct_seen: seen,
                ingress_direct: ingress,
            };
        }
        let (tx, rx) = peer_inbox();
        let rx = Arc::new(Mutex::new(rx));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let ingress = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut new_peers = (**peers).clone();
        new_peers.insert(
            peer,
            PeerEntry {
                tx,
                rx: rx.clone(),
                queued_bytes: queued_bytes.clone(),
                direct_seen: None,
                ingress_direct: Some(ingress.clone()),
            },
        );
        self.peers.store(Arc::new(new_peers));
        HubLink {
            _demux: self.demux.clone(),
            socket: self.socket.clone(),
            socket_is_v6: self.socket_is_v6,
            peer,
            rx,
            queued_bytes,
            relayed: false,
            transit,
            direct: new_direct_slot(None),
            direct_seen: Arc::new(DirectSeen::new()),
            ingress_direct: ingress,
        }
    }

    /// K1：确保 `addr` 的 peers 条目带「直连入口」标记，返回共享的入口原子量。
    ///
    /// 调用方必须持有 `peers_write` 锁。
    fn promote_direct_ingress_locked(
        &self,
        addr: SocketAddr,
        rx: &Arc<Mutex<PeerInboxRx>>,
    ) -> Arc<std::sync::atomic::AtomicBool> {
        let peers = self.peers.load();
        let Some(entry) = peers.get(&addr) else {
            return Arc::new(std::sync::atomic::AtomicBool::new(true));
        };
        if let Some(path) = entry.ingress_direct.as_ref() {
            return path.clone();
        }
        if !Arc::ptr_eq(&entry.rx, rx) {
            // 条目已被另一条链路替换：标记属于新链路，这里只返回一个不入库的原子量。
            return Arc::new(std::sync::atomic::AtomicBool::new(true));
        }
        let path = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut new_peers = (**peers).clone();
        if let Some(slot) = new_peers.get_mut(&addr) {
            slot.ingress_direct = Some(path.clone());
        }
        self.peers.store(Arc::new(new_peers));
        path
    }
}

/// 经 [`UdpHub`] 分解到单个对端的链路。
pub struct HubLink {
    _demux: Arc<DemuxLifetime>,
    socket: Arc<UdpSocket>,
    /// 监听 socket 是否为 IPv6（双栈）：出站 IPv4 目的需要写成 v4-mapped。
    socket_is_v6: bool,
    /// 发送目标：中继地址（双入口链路在直连失效时也用它）。
    peer: SocketAddr,
    rx: Arc<Mutex<PeerInboxRx>>,
    /// Phase 0：当前已入队估算字节数（与 demux / `PeerEntry` / `LegEntry` 共享）。
    queued_bytes: Arc<AtomicUsize>,
    /// P1.5b：纯中继腿（从未升级为双入口）。
    relayed: bool,
    /// K1：对端是**中继节点**，帧由它代转（出口记 `egress_transit`，不记直连）。
    transit: bool,
    /// 双入口链路的直连地址（无锁读；热路径每包只做一次 `load()`）。
    direct: DirectAddrSlot,
    /// 最近一次直连入站时刻（无锁原子量）。
    direct_seen: Arc<DirectSeen>,
    /// 最近一帧的入口路径（true = 直连入口）。
    ingress_direct: Arc<std::sync::atomic::AtomicBool>,
}

impl HubLink {
    /// 直连入口是否新鲜（`Some(addr)` = 当前走直连）。
    fn live_direct(&self) -> Option<SocketAddr> {
        let addr = (**self.direct.load())?;
        self.direct_seen
            .is_fresh(Instant::now(), DIRECT_LIVENESS)
            .then_some(addr)
    }
}

/// K7：先试非阻塞发送，只有 `WouldBlock` 才等可写。
///
/// `send_to().await` 每包都要过一遍 tokio 的就绪状态机（必要时还要 `epoll_ctl`
/// 重新注册）；数据面里 socket 绝大多数时候都可写，直接 `try_send_to` 省掉这部分开销。
/// K6 profile：发送路径占总 CPU 34.6%。
pub(crate) async fn send_frame_to(
    socket: &tokio::net::UdpSocket,
    frame: &[u8],
    dst: std::net::SocketAddr,
) -> Result<(), TransportError> {
    match socket.try_send_to(frame, dst) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            socket.send_to(frame, dst).await?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// PLAT-3：Linux 下用一次 `sendmmsg` 发出同目的地址的一批帧。
#[cfg(target_os = "linux")]
fn sendmmsg_once(
    socket: &tokio::net::UdpSocket,
    frames: &[Bytes],
    dst: std::net::SocketAddr,
) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;

    let n = frames.len().min(64);
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let addr_len = {
        match dst {
            std::net::SocketAddr::V4(a) => {
                let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = a.port().to_be();
                sin.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            std::net::SocketAddr::V6(a) => {
                let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = a.port().to_be();
                sin6.sin6_addr.s6_addr = a.ip().octets();
                sin6.sin6_scope_id = a.scope_id();
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    };
    let mut iovs: [libc::iovec; 64] = unsafe { std::mem::zeroed() };
    let mut hdrs: [libc::mmsghdr; 64] = unsafe { std::mem::zeroed() };
    for (i, frame) in frames[..n].iter().enumerate() {
        iovs[i].iov_base = frame.as_ptr() as *mut libc::c_void;
        iovs[i].iov_len = frame.len();
        hdrs[i].msg_hdr.msg_name = &mut storage as *mut _ as *mut libc::c_void;
        hdrs[i].msg_hdr.msg_namelen = addr_len;
        hdrs[i].msg_hdr.msg_iov = &mut iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
    }
    let ret = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            hdrs.as_mut_ptr(),
            n as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret as usize)
    }
}

pub(crate) async fn send_frames_to(
    socket: &tokio::net::UdpSocket,
    frames: &[Bytes],
    dst: std::net::SocketAddr,
) -> Result<(), TransportError> {
    #[cfg(target_os = "linux")]
    {
        if frames.len() > 1 {
            let mut sent = 0usize;
            while sent < frames.len() {
                if let Some(res) = {
                    use std::os::fd::AsRawFd;
                    crate::offload_linux::send_gso_once(socket.as_raw_fd(), &frames[sent..], dst)
                } {
                    match res {
                        Ok(n) if n > 0 => {
                            sent += n;
                            continue;
                        }
                        Ok(_) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e.into()),
                    }
                }
                match sendmmsg_once(socket, &frames[sent..], dst) {
                    Ok(n) if n > 0 => sent += n,
                    Ok(_) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
            // 部分发送或瞬间满队列：余下帧走现有快路径（必要时等待可写）。
            for frame in &frames[sent..] {
                send_frame_to(socket, frame, dst).await?;
            }
            return Ok(());
        }
    }
    for frame in frames {
        send_frame_to(socket, frame, dst).await?;
    }
    Ok(())
}

impl PeerLink for HubLink {
    fn transport_kind(&self) -> LinkTransportKind {
        LinkTransportKind::Udp
    }

    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            // P1.5b：直连新鲜走直连，否则回落中继 —— 出口自愈，不依赖上层拆链。
            let direct = self.live_direct();
            let dst = direct.unwrap_or(self.peer);
            let wire = wire_dst(self.socket_is_v6, dst);
            // ISS-P2-09：**发送成功之后**才计入出口桶。
            //
            // 旧实现先自增再发送：自愈探测（直连不新鲜时强行往直连地址发）一旦
            // 发送失败（直连已死 / 地址不可达），`egress_direct` 仍然 +1，
            // 于是「自愈中的中继回退」被误记成直连出口，出口口径与真实路径矛盾。
            // 现在失败单独计入 `EGRESS_SEND_ERRORS`，出口桶只反映**真正发出去**的帧。
            if let Err(e) = send_frame_to(&self.socket, &frame, wire).await {
                let n = record_egress_send_error(&e, 1);
                if n % 1000 == 1 {
                    tracing::warn!(errors = n, error = %e, %dst, "UDP 出口发送失败");
                }
                return Err(e);
            }
            // 出口三桶（K1）：直连出口 / 中继腿 / 中继节点代转。
            // 旧实现把「发给中继节点代转」也算成直连（中继节点是按普通邻居链路接入的），
            // 于是 netns 中继组出现 `egress_direct` 386 万 / `egress_relay` 1310 的假象。
            //
            // K1：同时记录出口时刻（墙钟 ms）。一次 `SystemTime::now()` 约 20–30ns，
            // 相对一次 `sendto`（微秒级）可忽略；换来控制面能回答
            // 「近期到底有没有真的直连出口」。
            let now_ms = unix_ms_now();
            EGRESS_LAST_MS.store(now_ms, Ordering::Relaxed);
            if direct.is_some() || (!self.relayed && !self.transit) {
                EGRESS_DIRECT.fetch_add(1, Ordering::Relaxed);
                EGRESS_DIRECT_LAST_MS.store(now_ms, Ordering::Relaxed);
            } else if self.relayed {
                EGRESS_RELAY.fetch_add(1, Ordering::Relaxed);
            } else {
                EGRESS_TRANSIT.fetch_add(1, Ordering::Relaxed);
            }
            // P1.6c：只统计**双入口链路**的直连出口。纯直连链路（如与中继节点自己的直连）
            // 会把「最近目的地址」污染成中继端点，让诊断看起来像「直连发给了中继」。
            if direct.is_some() && self.relayed {
                DIRECT_TX.fetch_add(1, Ordering::Relaxed);
                DIRECT_TX_LAST.store(UdpHub::pack_last_addr(dst), Ordering::Relaxed);
                // 复用上面刚取的墙钟，不为一包读两次时钟。
                trace_direct_at(DirectTraceKind::TxData, dst, now_ms);
            }
            Ok(())
        })
    }

    /// PLAT-3：同目的地址批量发送（Linux 合并为 `sendmmsg`）。
    fn send_batch(&self, frames: Vec<Bytes>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move { self.send_batch_ref(&frames).await })
    }

    fn send_batch_ref<'a>(
        &'a self,
        frames: &'a [Bytes],
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            if frames.is_empty() {
                return Ok(());
            }
            let n = frames.len() as u64;
            let direct = self.live_direct();
            let dst = direct.unwrap_or(self.peer);
            let wire = wire_dst(self.socket_is_v6, dst);
            if let Err(e) = send_frames_to(&self.socket, frames, wire).await {
                let errors = record_egress_send_error(&e, n);
                if errors / n.max(1) % 1000 == 1 {
                    tracing::warn!(dst = %dst, sent = n, error = %e, "UDP 出口批量发送失败");
                }
                return Err(e);
            }
            let now_ms = unix_ms_now();
            EGRESS_LAST_MS.store(now_ms, Ordering::Relaxed);
            if direct.is_some() || (!self.relayed && !self.transit) {
                EGRESS_DIRECT.fetch_add(n, Ordering::Relaxed);
                EGRESS_DIRECT_LAST_MS.store(now_ms, Ordering::Relaxed);
            } else if self.relayed {
                EGRESS_RELAY.fetch_add(n, Ordering::Relaxed);
            } else {
                EGRESS_TRANSIT.fetch_add(n, Ordering::Relaxed);
            }
            if direct.is_some() && self.relayed {
                DIRECT_TX.fetch_add(n, Ordering::Relaxed);
                DIRECT_TX_LAST.store(UdpHub::pack_last_addr(dst), Ordering::Relaxed);
                trace_direct_at(DirectTraceKind::TxData, dst, now_ms);
            }
            Ok(())
        })
    }

    /// P1.6b：探测帧优先尝试直连入口（即使它已不新鲜）。
    ///
    /// 这是打破「两端都走中继 ⇒ 双方直连入口都凉」互锁的唯一动作：
    /// 直连入口的新鲜度只由**对端**的直连帧刷新，所以必须有人先往直连上发一帧。
    /// 只在「不新鲜」时改写路径，新鲜时走普通 `send`（行为与之前一致）。
    fn send_probe(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            let direct = **self.direct.load();
            match direct {
                Some(addr) if self.live_direct().is_none() => {
                    let wire = wire_dst(self.socket_is_v6, addr);
                    // ISS-P2-09：发送成功之后才计入出口桶（自愈探测发不出去时
                    // 不得虚增 `egress_direct`）。
                    if let Err(e) = send_frame_to(&self.socket, &frame, wire).await {
                        let n = record_egress_send_error(&e, 1);
                        if n % 1000 == 1 {
                            tracing::warn!(errors = n, error = %e, %addr, "UDP 自愈探测发送失败");
                        }
                        return Err(e);
                    }
                    DIRECT_PROBES.fetch_add(1, Ordering::Relaxed);
                    EGRESS_DIRECT.fetch_add(1, Ordering::Relaxed);
                    DIRECT_TX.fetch_add(1, Ordering::Relaxed);
                    DIRECT_TX_LAST.store(UdpHub::pack_last_addr(addr), Ordering::Relaxed);
                    // 自愈探测也是**真的从直连口发出去**的帧，计入直连出口时刻。
                    let now_ms = unix_ms_now();
                    EGRESS_LAST_MS.store(now_ms, Ordering::Relaxed);
                    EGRESS_DIRECT_LAST_MS.store(now_ms, Ordering::Relaxed);
                    trace_direct(DirectTraceKind::TxProbe, addr);
                    Ok(())
                }
                _ => self.send(frame).await,
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let frame = rx.recv().await.ok_or(TransportError::Closed)?;
            note_peer_dequeue(&self.queued_bytes, frame.len());
            Ok(frame)
        })
    }

    /// PLAT-3：一次持锁排空通道里已到达的帧，减少每帧 Arc<Mutex> 与唤醒成本。
    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, TransportError>> {
        Box::pin(async move {
            let max = max.max(1);
            let mut rx = self.rx.lock().await;
            let first = rx.recv().await.ok_or(TransportError::Closed)?;
            let mut total_bytes = first.len();
            let mut out = Vec::with_capacity(max.min(32));
            out.push(first);
            while out.len() < max {
                match rx.try_recv() {
                    Some(frame) => {
                        total_bytes += frame.len();
                        out.push(frame);
                    }
                    None => break,
                }
            }
            note_peer_dequeue(&self.queued_bytes, total_bytes);
            Ok(out)
        })
    }

    /// 返回该链路当前的真实对端地址。
    ///
    /// 双入口链路优先返回直连地址；普通 seed/入站链路没有 `direct`，回退到
    /// `peer`（否则入站发现循环拿到 `None` 会直接丢弃，纯 seed 永远建不了链）。
    /// 纯中继腿不返回地址：中继腿的清理不能把中继自身的地址条目拆掉
    /// （那会导致中继链路被反复重建，正是 P1.5b 抖动环的一半）。
    fn peer_addr(&self) -> Option<SocketAddr> {
        if let Some(addr) = **self.direct.load() {
            Some(addr)
        } else if self.relayed {
            None
        } else {
            Some(self.peer)
        }
    }

    fn has_fallback(&self) -> bool {
        self.relayed || (**self.direct.load()).is_some()
    }

    fn last_ingress_direct(&self) -> bool {
        // 纯直连链路恒为真；双入口/中继按最近一帧的实际入口报。
        if !self.relayed && (**self.direct.load()).is_none() {
            return true;
        }
        self.ingress_direct.load(Ordering::Relaxed)
    }

    fn demote_direct(&self) -> bool {
        // H0-1：**只熄灭新鲜度，保留 `direct` 地址**。
        //
        // 旧实现连地址一起清空，于是：
        // ① `send_probe` 再无直连目标（它靠非空 `direct` 才能抢在 `send` 前破冰），
        // ② 入口分类失去比对基准（`direct_of == Some(addr)` 恒为假），
        // 两端都不再产生任何直连帧 → 直连永久锁死在中继，只能等下一轮打洞
        // （真机：每 30s 只点亮 2 秒、82% 流量走中继）。
        // 保留地址后，"不新鲜"是**可恢复状态**：探针会继续尝试，对端一手帧一到
        // 就重新点亮；出口自愈仍由 `live_direct()` 的 2s 新鲜度窗口控制。
        self.direct_seen.take()
    }

    fn is_relayed(&self) -> bool {
        let has_direct = (**self.direct.load()).is_some();
        if !has_direct {
            // 纯中继腿 = 中继；普通直连（seed 建立的 link_to）= 直连。
            return self.relayed;
        }
        // 双入口：直连不新鲜即报中继（打洞据此继续尝试升级）。
        self.live_direct().is_none()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{parse_sockbuf, UDP_SOCKBUF_MAX};

    /// P1.2 / K2：socket 缓冲配置必须「有上界 + 拒绝非法值」，否则公共/多实例节点
    /// 会因单个配置把 N 个 socket 的缓冲放大到无上限（内存放大风险）。
    /// 收发两个方向共用同一个解析函数，避免「只测了 RCVBUF」。
    #[test]
    fn sockbuf_config_is_bounded_and_rejects_bad_values() {
        // 未设置 / 空串 / 空白 / 非数字 / 负数 / 0 ⇒ None（保持内核默认，零额外内存）
        assert_eq!(parse_sockbuf(None), None);
        assert_eq!(parse_sockbuf(Some("")), None);
        assert_eq!(parse_sockbuf(Some("   ")), None);
        assert_eq!(parse_sockbuf(Some("not-a-number")), None);
        assert_eq!(parse_sockbuf(Some("-1")), None);
        assert_eq!(parse_sockbuf(Some("0")), None);
        // 正常值原样返回（允许两端空白）
        assert_eq!(parse_sockbuf(Some("262144")), Some(262144));
        assert_eq!(parse_sockbuf(Some(" 1048576 ")), Some(1048576));
        // 超过 8 MiB 硬上界 ⇒ 一律钳到上界
        assert_eq!(UDP_SOCKBUF_MAX, 8 * 1024 * 1024);
        assert_eq!(parse_sockbuf(Some("8388608")), Some(UDP_SOCKBUF_MAX));
        assert_eq!(parse_sockbuf(Some("8388609")), Some(UDP_SOCKBUF_MAX));
        assert_eq!(parse_sockbuf(Some("999999999")), Some(UDP_SOCKBUF_MAX));
    }

    /// P1.6e：探针必须记下「发去哪 / 从哪回 / 归成哪类」，且同类事件要节流
    /// （否则数据面每帧都要抢一把全局锁）。
    #[test]
    fn direct_trace_records_events_and_throttles() {
        use super::{trace_direct, DirectTraceKind, UdpHub};
        use std::net::SocketAddr;

        let addr: SocketAddr = "203.0.113.7:1234".parse().unwrap();
        // 同一类事件 100ms 内只记一条：第二个 TxProbe 必须被吞掉。
        trace_direct(DirectTraceKind::TxProbe, addr);
        trace_direct(DirectTraceKind::TxProbe, addr);
        // 不同类事件不受影响。
        trace_direct(DirectTraceKind::RxDirect, addr);

        let snap = UdpHub::direct_trace_snapshot();
        let probes = snap
            .iter()
            .filter(|e| e.kind == DirectTraceKind::TxProbe && e.addr == addr)
            .count();
        assert_eq!(probes, 1, "同类探针事件必须节流");
        assert!(
            snap.iter()
                .any(|e| e.kind == DirectTraceKind::RxDirect && e.addr == addr),
            "直连收帧必须出现在探针轨迹里"
        );
    }

    /// P1.6b：直连入口不新鲜时，**数据帧回中继、探测帧仍走直连** ——
    /// 后者是打破「两端都走中继 ⇒ 双方直连入口都凉」互锁的唯一手段。
    /// 若这里退化成「探测也走中继」，互锁会永久成立（真机：`路径档位=direct`
    /// 但 82% 的帧实际走中继）。
    #[tokio::test]
    async fn probe_uses_stale_direct_while_data_falls_back() {
        use super::{HubLink, DIRECT_LIVENESS};
        use crate::link::PeerLink;
        use bytes::Bytes;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        use tokio::sync::Mutex;

        let direct_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let (_tx, rx) = super::peer_inbox();
        // 构造一条「直连入站已超过 DIRECT_LIVENESS」的链路记录。
        let stale_base = Instant::now() - DIRECT_LIVENESS - Duration::from_secs(1);
        let direct_seen = Arc::new(super::DirectSeen::starting_at(stale_base));
        direct_seen.mark(stale_base);
        let link = HubLink {
            _demux: Default::default(),
            socket: send_sock,
            // Linux 才会编译这些测试（`cfg(all(test, unix))`），字段必须与生产初始值一致。
            socket_is_v6: false,
            peer: relay_sock.local_addr().unwrap(),
            rx: Arc::new(Mutex::new(rx)),
            queued_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            relayed: true,
            transit: false,
            direct: Arc::new(arc_swap::ArcSwap::from_pointee(Some(
                direct_sock.local_addr().unwrap(),
            ))),
            direct_seen,
            ingress_direct: Arc::new(AtomicBool::new(false)),
        };

        link.send(Bytes::from_static(b"data")).await.unwrap();
        let mut buf = [0u8; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), relay_sock.recv_from(&mut buf))
            .await
            .expect("直连不新鲜时数据帧应回中继")
            .unwrap();
        assert_eq!(&buf[..n], b"data");

        link.send_probe(Bytes::from_static(b"ping")).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), direct_sock.recv_from(&mut buf))
            .await
            .expect("探测帧必须送到直连地址（否则互锁永不解开）")
            .unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    /// 普通 seed/入站链路没有 `direct`，`peer_addr` 必须回退到实际 UDP 对端；
    /// 否则节点入站发现循环拿到 `None` 会丢弃链路（纯 seed 无法建立首连）。
    #[tokio::test]
    async fn peer_addr_falls_back_to_plain_peer() {
        use super::HubLink;
        use crate::link::PeerLink;
        use std::net::SocketAddr;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let peer: SocketAddr = "203.0.113.10:51900".parse().unwrap();
        let direct: SocketAddr = "203.0.113.11:41000".parse().unwrap();
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (tx, rx) = super::peer_inbox();
        drop(tx);

        let plain = HubLink {
            _demux: Default::default(),
            socket: socket.clone(),
            socket_is_v6: false,
            peer,
            rx: Arc::new(Mutex::new(rx)),
            queued_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            relayed: false,
            transit: false,
            direct: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
            direct_seen: Arc::new(super::DirectSeen::new()),
            ingress_direct: Arc::new(AtomicBool::new(true)),
        };
        assert_eq!(plain.peer_addr(), Some(peer));

        let (tx, rx) = super::peer_inbox();
        drop(tx);
        let dual = HubLink {
            _demux: Default::default(),
            socket,
            socket_is_v6: false,
            peer,
            rx: Arc::new(Mutex::new(rx)),
            queued_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            relayed: true,
            transit: false,
            direct: Arc::new(arc_swap::ArcSwap::from_pointee(Some(direct))),
            direct_seen: Arc::new(super::DirectSeen::new()),
            ingress_direct: Arc::new(AtomicBool::new(true)),
        };
        assert_eq!(dual.peer_addr(), Some(direct), "双入口优先返回直连地址");
    }
}

#[cfg(test)]
mod phase0_tests {
    #[tokio::test]
    async fn emsgsize_detection_and_queue_high_water_tracking() {
        #[cfg(unix)]
        let raw_code = libc::EMSGSIZE;
        #[cfg(windows)]
        let raw_code = 10040;
        assert!(super::is_emsgsize(&std::io::Error::from_raw_os_error(
            raw_code
        )));
        assert!(!super::is_emsgsize(&std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "would block"
        )));

        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let queued = std::sync::atomic::AtomicUsize::new(0);
        super::note_peer_enqueue(&tx, &queued, 1200);
        let _ = tx.try_send(bytes::Bytes::from_static(b"x"));
        super::note_peer_enqueue(&tx, &queued, 800);
        let (hw_pkts, hw_bytes) = super::UdpHub::queue_high_water();
        assert!(hw_pkts >= 1, "队列包高水位应更新");
        assert!(hw_bytes >= 2000, "队列字节高水位应更新");
        super::note_peer_dequeue(&queued, 2000);
        assert_eq!(queued.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn concurrent_cow_mutations_do_not_lose_peers() {
        let (hub, _incoming) = super::UdpHub::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let hub = std::sync::Arc::new(hub);
        let tasks: Vec<_> = (0u16..16)
            .map(|i| {
                let hub = std::sync::Arc::clone(&hub);
                tokio::spawn(async move {
                    let addr: std::net::SocketAddr = format!("198.51.100.{}:{}", i + 1, 40000 + i)
                        .parse()
                        .unwrap();
                    let _ = hub.link_to(addr).await;
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
        let peers = hub.peers.load();
        assert_eq!(peers.len(), 16, "并发 COW 注册不得丢失任意对端条目");
    }

    #[tokio::test]
    async fn migrate_direct_addr_updates_slot_in_place_without_dropping_relay_leg() {
        use mobihop_proto::NodeId;
        let (hub, _incoming) = super::UdpHub::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer = NodeId([0x77; 8]);
        let relay: std::net::SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let old_direct: std::net::SocketAddr = "198.51.100.11:41001".parse().unwrap();
        let new_direct: std::net::SocketAddr = "198.51.100.12:41002".parse().unwrap();

        let _ = hub.link_relayed_via(peer, relay).await;
        let link = hub.upgrade_to_dual(peer, old_direct).await.unwrap();
        assert_eq!(crate::link::PeerLink::peer_addr(&link), Some(old_direct));

        assert!(hub.migrate_direct_addr(peer, new_direct).await);
        assert_eq!(crate::link::PeerLink::peer_addr(&link), Some(new_direct));
        assert!(hub.has_relay_leg(peer).await, "迁移不得拆除原有中继腿");
        assert!(hub.peers.load().contains_key(&new_direct));
    }
}
