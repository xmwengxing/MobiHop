//! 节点生命周期：密钥 → TUN → 路由/传输 → 数据面 → RPC → 等待停机。
//!
//! 每个节点独占一个 tokio 运行时；停机（RPC Down / ctrl-c / 外部信号）后运行时释放，
//! 所有派生任务中止，TUN 适配器随句柄 drop 移除，路由随接口删除自动清理。
//! 密钥与配置持久化于 data_dir，重启即恢复（M3 验收项）。

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use ipnet::IpNet;
use mobihop_crypto::identity::TunnelKey;
use mobihop_crypto::kdf;
#[cfg(target_os = "linux")]
use mobihop_dataplane::gateway::UserNatLan;
#[cfg(target_os = "linux")]
use mobihop_dataplane::platform::USER_NAT_ROUTE_TABLE;
#[cfg(all(not(target_os = "macos"), not(target_os = "android")))]
use mobihop_dataplane::TappersTun;
use mobihop_dataplane::{
    build_gateway, platform, DataPlaneError, GatewayConfig, GatewayMode, TunDevice,
    KERNEL_NAT_TABLE,
};
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, CandidateAddr, Header, MessageType, NodeId,
    RelayMessage, MAX_FRAME,
};
use mobihop_routing::Router;
use mobihop_transport::{BoxFuture, UdpHub};
use tokio::sync::mpsc;

#[cfg(feature = "agent")]
use crate::agent::{AgentContext, AgentHandle};
// `agent` feature 关闭时：`run_impl` 仍保留同名形参（恒为 `None`），
// 避免把「有没有 Agent」的差异扩散到每个调用点。
#[cfg(not(feature = "agent"))]
#[derive(Clone, Copy)]
pub(crate) struct AgentHandle;

///智能体入站通道容量：feature 关闭时数据面仍要建通道（帧直接丢弃），
/// 用与 `crate::agent::AGENT_CHANNEL_CAP` 相同的默认值。
#[cfg(not(feature = "agent"))]
const AGENT_CHANNEL_CAP: usize = 64;
#[cfg(feature = "agent")]
const AGENT_CHANNEL_CAP: usize = crate::agent::AGENT_CHANNEL_CAP;
/// D8 PoC：把单个节点实例限制在自己的虚拟网段内。
///
/// 同一进程内运行多个实例时，内核路由表会同时看到多条 TUN 路由；若某个实例的
/// 应用把包发到另一个网络的虚拟地址，内核可能直接把它送进另一条 TUN。仅在启动
/// 层做「不同网段 / 不同接口」不足以证明隔离，因此给每个实例的 TUN 加一层
/// **源/目的地址域**过滤：
///
/// - `recv`（本机应用 → 虚拟网络）只接受源地址属于本实例虚拟网段的包；
/// - `send`（解密后 → 本机协议栈）只交付目的地址属于本实例虚拟网段的包。
///
/// 这是 PoC 的第二道闸门，不替代 ACL / 子网路由；带 `routes` / 出口节点的配置
/// 不走这条路径（`run_multi` 会拒绝），避免把合法的转发流量误伤。
struct ScopedTun {
    inner: Arc<dyn TunDevice>,
    cidrs: Vec<IpNet>,
}

impl ScopedTun {
    fn new(inner: Arc<dyn TunDevice>, cidrs: Vec<IpNet>) -> Self {
        Self { inner, cidrs }
    }

    fn allows(&self, addr: &IpAddr) -> bool {
        self.cidrs.iter().any(|cidr| cidr.contains(addr))
    }
}

impl TunDevice for ScopedTun {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            loop {
                let packet = self.inner.recv().await?;
                match ip_packet_addrs(&packet) {
                    Some((src, _)) if self.allows(&src) => return Ok(packet),
                    Some((src, _)) => tracing::debug!(
                        interface = %self.inner.name(),
                        %src,
                        "多实例隔离：丢弃源地址不属于本网络的 TUN 出站包"
                    ),
                    None => tracing::debug!(
                        interface = %self.inner.name(),
                        "多实例隔离：丢弃非 IP 的 TUN 出站包"
                    ),
                }
            }
        })
    }

    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            match ip_packet_addrs(&packet) {
                Some((_, dst)) if self.allows(&dst) => self.inner.send(packet).await,
                Some((_, dst)) => {
                    tracing::debug!(
                        interface = %self.inner.name(),
                        %dst,
                        "多实例隔离：丢弃目的地址不属于本网络的入站包"
                    );
                    Ok(())
                }
                None => {
                    tracing::debug!(
                        interface = %self.inner.name(),
                        "多实例隔离：丢弃非 IP 的入站包"
                    );
                    Ok(())
                }
            }
        })
    }
}

/// 取 IP 包的源 / 目的地址（仅 IPv4 / IPv6 固定头；TUN 是 L3，不处理以太网帧）。
fn ip_packet_addrs(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            Some((IpAddr::V4(src), IpAddr::V4(dst)))
        }
        6 if packet.len() >= 40 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            Some((
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
            ))
        }
        _ => None,
    }
}
use crate::config::{parse_node_id, relay_room_tag, Config};
use crate::control_client::{self, ControlClientConfig};
use crate::dynamic_routes::FileDynRouteStore;
use crate::keystore;
use crate::network::{self, NetworkSnapshot, OsNetworkMonitor};
use crate::path::{NetworkMonitor, PathId, PathManager};
use crate::plugin_events::{self, LinkEventTracker};
use crate::portmap::PortMap;
use crate::punch::PunchCoordinator;
use crate::punch_runtime::{self, PunchRuntime};
use crate::reconcile::{self, ReconcileState};
use crate::rpc::{self, RpcState};
use crate::selfcheck;
use crate::TaskGuard;

/// 配置链路（`[[seeds]]` / `[[relays]]`）自愈对账周期。
///
/// 取 2s：与路由层活性超时（`LIVENESS_TIMEOUT = 2s`）同量级，链路被摘除后一轮内即可补建；
/// 再快没有收益（摘除本身要 2s），只会增加空轮询。
/// Phase D：智能体授权策略文件名（放在数据目录下；存在即启用审批运行时）。
pub const AGENT_POLICY_FILE: &str = "agent-policy.json";

const LINK_HEAL_INTERVAL: Duration = Duration::from_secs(2);

/// ISS-P2-08：0x06 RelayMgmt 控制帧投递通道容量（有界）。
/// 注册 / 心跳 / 描述符同步是低频控制流，512 帧已远超突发需求；
/// 满时由数据面丢帧 + 计数，绝不阻塞解密流水线。
const CONTROL_FRAME_CAP: usize = 512;

/// relay 连续「心跳无任何 RelayMgmt 应答」达到该次数 → 判定「链路在但会话已坏」并重建。
///
/// 心跳周期 5s（`AuthAccept` 可下调），3 次 ≈ 15s：既不会把偶发丢包误判为陈旧，
/// 又能覆盖「中继重启后会话表丢失、但 UDP 链路尚未被活性超时摘除」的窗口。
pub const RELAY_STALE_HEARTBEAT_MISSES: u32 = 3;

/// 同一 peer 的重建日志最小间隔（避免对端长期离线时每 2s 刷 INFO）。
const HEAL_LOG_REPEAT: Duration = Duration::from_secs(30);

/// 直接 seed 链路「重建后仍然没有链路」时的退避上限。
///
/// K23 中继浸泡实测：对端长期离线时 `relay=false` 的 `配置链路已重建` 30 分钟 25 条
/// （每轮对账都重建一次入站链路，纯噪声）。2→4→8→15 s 递增后对账频率降到 1/7，
/// 同时保证对端回来后最迟 15 s 内重新建链。中继链路**不参与退避**（粘性会话要快速恢复）。
const HEAL_BACKOFF_MAX: Duration = Duration::from_secs(15);

/// 前几次「无进展重建」仍按 [`HEAL_LOG_REPEAT`] 逐级打印，便于定位首次断链。
const HEAL_LOG_TIERS: u32 = 5;

/// 连续无进展重建进入退避上限后的日志合并窗口。
const HEAL_LOG_QUIET: Duration = Duration::from_secs(300);

/// 两次重建间隔小于该窗口 ⇒ 判定为「抖动」而不是「对端离线」。
///
/// K24 真机实测（`-Relay` + `-BlockDirect`，对端只能经中继到达）：配置里的直连 seed
/// 被活性超时摘除后立刻补建，`note_progress` 每次又把 `silent` 归零 —— 于是
/// 「无进展退避」永远不生效，38.7 min 里打了 38 条 INFO。实测相邻两条 INFO 的间隔在
/// 60–150 s（活动期更密），故窗口取 300 s：一次抖动链压到一条/5 min。
const HEAL_CHURN_WINDOW: Duration = Duration::from_secs(300);

/// 对端只能经中继到达时，直连 seed 的**首个**重建等待（见 [`direct_under_relay_delay`]）。
///
/// K24 实测：`-BlockDirect` 下直连 seed 被活性超时摘除后立刻补建，60–150 s 一轮，
/// 而业务帧全程走中继、数据面零丢包 ⇒ 这是纯噪声的握手与日志。中继已承载该对端时，
/// 直连重建改为「先等一个窗口再看」，把「每 1–2 min 一次」压到「每 5 min 一次」。
pub const DIRECT_UNDER_RELAY_BASE: Duration = Duration::from_secs(60);

/// 对端只能经中继到达时，直连 seed 重建等待的第二次（60 → 120 → 300）。
pub const DIRECT_UNDER_RELAY_MID: Duration = Duration::from_secs(120);

/// 对端只能经中继到达时，直连 seed 重建等待的上限。
///
/// 不设成「永不重建」：直连一旦恢复可用（对端换网、封禁解除），最迟一个窗口内仍会试一次，
/// 保留「自愈回直连」的能力；窗口内业务帧继续走中继，不受影响。
pub const DIRECT_UNDER_RELAY_MAX: Duration = Duration::from_secs(300);

/// 第 `holds` 次「中继已可达，暂缓重建直连」之后，下一次允许重建的等待时长。
///
/// 1 → 60 s、2 → 120 s、≥3 → 300 s（封顶）。
pub fn direct_under_relay_delay(holds: u32) -> Duration {
    match holds {
        0 | 1 => DIRECT_UNDER_RELAY_BASE,
        2 => DIRECT_UNDER_RELAY_MID,
        _ => DIRECT_UNDER_RELAY_MAX,
    }
}

/// 一次「无进展重建」之后，同一 peer 的等待时长。
///
/// 中继恒为 [`LINK_HEAL_INTERVAL`]；直接 seed 第 1 次也是 2 s，之后 4/8/15 s 封顶。
pub fn heal_backoff(is_relay: bool, silent: u32) -> Duration {
    if is_relay || silent <= 1 {
        return LINK_HEAL_INTERVAL;
    }
    // 2 * 2^(n-1)，n ≥ 2：4/8/15（16 被上限夹到 15）。
    let shift = (silent - 1).min(3);
    LINK_HEAL_INTERVAL
        .saturating_mul(1u32 << shift)
        .min(HEAL_BACKOFF_MAX)
}

/// 这次重建是否值得打 INFO（并写入事件时间线）。
///
/// 前 [`HEAL_LOG_TIERS`] 次按 [`HEAL_LOG_REPEAT`] 节流；进入退避上限后每
/// [`HEAL_LOG_QUIET`] 一条，避免「对端长期离线」把日志与事件环刷满。
pub fn heal_log_due(silent: u32, since_last: Option<Duration>) -> bool {
    let Some(elapsed) = since_last else {
        return true;
    };
    if silent <= HEAL_LOG_TIERS {
        elapsed >= HEAL_LOG_REPEAT
    } else {
        elapsed >= HEAL_LOG_QUIET
    }
}

/// 单个 peer 的自愈节流状态：只决定「什么时候再试」和「这次是否打日志」。
///
/// 判据仍是 [`decide_link_heal`]（缺链接 / 会话陈旧）；本结构只给失败重试加退避，
/// 一旦链路真的健在（`decide_link_heal` 返回 `None`）就立刻归零 —— 不允许退避拖慢
/// 正常恢复。
#[derive(Default)]
pub struct HealBackoff {
    /// 该 peer 当前的配置地址；地址变了立即重试（改配置不该等退避窗口）。
    addr: Option<SocketAddr>,
    /// 连续「重建后依旧没有链路 / 重建失败」的次数。
    silent: u32,
    /// 下一次允许重建的时刻。
    next_at: Option<Instant>,
    /// 上一次 INFO 的时刻。
    last_log: Option<Instant>,
    /// 上一次重建尝试的时刻（判定抖动用）。
    last_heal: Option<Instant>,
    /// 与上一次重建间隔 ≤ [`HEAL_CHURN_WINDOW`] 的连续次数（抖动计数）。
    churn: u32,
    /// 连续「中继已可达 ⇒ 暂缓重建直连」的次数（决定 [`direct_under_relay_delay`] 档位）。
    holds: u32,
}

impl HealBackoff {
    /// 配置地址变化时重置退避。
    pub fn note_addr(&mut self, addr: SocketAddr) {
        if self.addr != Some(addr) {
            *self = Self {
                addr: Some(addr),
                ..Self::default()
            };
        }
    }

    /// 退避窗口内返回 false（本轮不重建、也不产生日志）。
    pub fn ready_at(&self, now: Instant) -> bool {
        self.next_at.map(|t| now >= t).unwrap_or(true)
    }

    /// 有链路且会话健康 = 有进展：计数与退避归零（日志节流保留）。
    pub fn note_progress(&mut self) {
        self.silent = 0;
        self.next_at = None;
    }

    /// 记录一次重建尝试，并按当前级别排下一次。
    pub fn note_attempt(&mut self, now: Instant, is_relay: bool) {
        // 抖动判定先于静默计数：链路被摘除后立刻补建属于「抖动」，不是「对端离线」。
        self.churn = match self.last_heal {
            Some(prev) if now.saturating_duration_since(prev) <= HEAL_CHURN_WINDOW => {
                self.churn.saturating_add(1)
            }
            _ => 0,
        };
        self.last_heal = Some(now);
        self.silent = if is_relay {
            0
        } else {
            self.silent.saturating_add(1)
        };
        self.next_at = Some(now + heal_backoff(is_relay, self.silent));
    }

    /// 本次重建是否打 INFO / 发事件（内部推进节流时刻）。
    pub fn log_due(&mut self, now: Instant) -> bool {
        let since_last = self.last_log.map(|t| now.duration_since(t));
        let due = if self.churn >= 1 {
            // 抖动链：`silent` 会被 `note_progress` 反复归零，改按 5 min 合并。
            since_last.map(|d| d >= HEAL_LOG_QUIET).unwrap_or(true)
        } else {
            heal_log_due(self.silent, since_last)
        };
        if due {
            self.last_log = Some(now);
        }
        due
    }

    /// 连续无进展次数（只读，供日志字段使用）。
    pub fn silent(&self) -> u32 {
        self.silent
    }

    /// 抖动链长度（只读，供日志字段与单测使用）。
    pub fn churn(&self) -> u32 {
        self.churn
    }

    /// 「中继已可达」的持有次数（只读，供日志字段与单测使用）。
    pub fn holds(&self) -> u32 {
        self.holds
    }

    /// 中继已承载该对端：本次**不重建直连 seed**，只把窗口往后推一档。
    ///
    /// 返回本次实际使用的等待时长；调用方据此打 DEBUG 日志。持有不代表放弃：
    /// 窗口结束后仍会照常尝试一次重建（自愈回直连的能力保留）。
    pub fn hold_under_relay(&mut self, now: Instant) -> Duration {
        self.holds = self.holds.saturating_add(1);
        let delay = direct_under_relay_delay(self.holds);
        self.next_at = Some(now + delay);
        delay
    }

    /// 真的发起了一次直连重建：持有链结束，档位归零。
    pub fn note_direct_attempt(&mut self) {
        self.holds = 0;
    }
}

/// 节点核心（监听 + 可选控制 API）就绪后的只读快照。
#[derive(Clone, Debug)]
pub struct NodeReadyInfo {
    pub node_id: NodeId,
    pub udp_addr: SocketAddr,
    pub api_addr: Option<SocketAddr>,
}

/// 节点启动扩展选项（供宿主注入外部 TUN、跳过 OS 网卡配置、获取就绪端口）。
#[derive(Default)]
pub struct NodeLaunchOptions {
    /// 由宿主（如 Android `VpnService` 或集成测试）提供并管理生命周期的 TUN 设备。
    pub external_tun: Option<Arc<dyn TunDevice>>,
    /// 跳过 OS 级网卡/路由/防火墙/reconcile 操作（Android 或无特权测试使用）。
    pub skip_platform_configure: bool,
    /// 节点启动就绪（UDP 与控制 API 已绑定）时回传运行态地址。
    pub ready_tx: Option<tokio::sync::oneshot::Sender<NodeReadyInfo>>,
    /// 动态物理网段来源（Android 由 `ConnectivityManager` 提供，替代系统命令探测）。
    pub host_subnets: Option<Arc<dyn Fn() -> Vec<ipnet::IpNet> + Send + Sync>>,
    /// 动态网卡地址快照来源（Android 由 `ConnectivityManager` 提供，驱动候选收集与网络变化重探测）。
    pub host_snapshot: Option<Arc<dyn Fn() -> NetworkSnapshot + Send + Sync>>,
}

/// 前台运行节点（ctrl-c 停机）。
pub async fn run(config: Config) -> Result<()> {
    run_impl(
        config,
        None,
        shutdown_signal(),
        None,
        NodeLaunchOptions::default(),
    )
    .await
}

/// 前台运行节点，并把实际加载的配置文件路径接入控制 API。
pub async fn run_with_config_path(config: Config, config_path: PathBuf) -> Result<()> {
    if let Some(manifest) = crate::multi_setup::active_manifest_for(&config_path)? {
        tracing::info!(
            config = %config_path.display(),
            manifest = %manifest.display(),
            "检测到受控多网并发标记，按清单模式启动"
        );
        return crate::multi::run_manifest_with_shutdown(&manifest, shutdown_signal()).await;
    }
    run_impl(
        config,
        Some(config_path),
        shutdown_signal(),
        None,
        NodeLaunchOptions::default(),
    )
    .await
}

/// 使用扩展选项运行节点（支持外部 TUN 注入与就绪地址回传）。
pub async fn run_with_options(
    config: Config,
    config_path: Option<PathBuf>,
    external_shutdown: impl Future<Output = ()>,
    options: NodeLaunchOptions,
) -> Result<()> {
    run_impl(config, config_path, external_shutdown, None, options).await
}

pub(crate) async fn shutdown_signal() {
    // ⚠️ 服务化后**必须**同时处理 SIGTERM：systemd `stop`、DSM 开机脚本、
    // `docker stop`、`kill <pid>` 发的都是 TERM。只处理 Ctrl-C 时进程会被
    // 默认处置直接杀掉，reconcile 不执行 ⇒ iptables/NAT 规则与 ip_forward 残留。
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "SIGTERM 处理器注册失败，仅响应 Ctrl-C");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

/// Harmony H1：运行节点并接入 **Agent RPC 通道**。
///
/// **推荐用法**（同进程 MCP 桥接）：
/// ```ignore
/// let (handle, mut rx) = AgentHandle::new();
/// let h = handle.clone();
/// tokio::spawn(node::run_with_agent(config, h));
/// let ctx = handle.context().await.expect("节点就绪");
/// // ctx.sessions.agent_send(dst, &frame)?;  // 发送 / 回包
/// // while let Some(f) = rx.recv().await { ... }  // 接收（**已解密**）
/// ```
///
/// **约定**：[`AgentHandle`] 内部持有入站通道的投递端（交给数据面），
/// 节点就绪后把 [`AgentContext`] 填进句柄 ⇒ 调用方在**同一进程内**即可
/// 拿到会话管理器与拓扑视图，**跨机智能体调用无需 RPC 转发**。
///
/// 本函数**不实现**任何 MCP / 沙箱逻辑 —— 那属于 agent crate。
#[cfg(feature = "agent")]
pub async fn run_with_agent(config: Config, handle: AgentHandle) -> Result<()> {
    run_impl(
        config,
        None,
        shutdown_signal(),
        Some(handle),
        NodeLaunchOptions::default(),
    )
    .await
}

/// 同进程 Agent 运行时，并把实际配置文件路径接入控制 API。
#[cfg(feature = "agent")]
pub async fn run_with_agent_config_path(
    config: Config,
    config_path: PathBuf,
    handle: AgentHandle,
) -> Result<()> {
    if let Some(manifest) = crate::multi_setup::active_manifest_for(&config_path)? {
        tracing::info!(
            config = %config_path.display(),
            manifest = %manifest.display(),
            "检测到受控多网并发标记，按清单模式启动（未加载单实例 Agent 句柄）"
        );
        return crate::multi::run_manifest_with_shutdown(&manifest, shutdown_signal()).await;
    }
    run_impl(
        config,
        Some(config_path),
        shutdown_signal(),
        Some(handle),
        NodeLaunchOptions::default(),
    )
    .await
}

/// ISS-P2-08：普通 `up` 模式的有界 Agent 通道（丢帧 + 计数语义一致），
/// 节点自己持有响应接收端供本地任务调度器使用。
/// 节点 ↔ 数据面的 Agent 请求/回包三件套（发起方发送端 ×2 + 被调用方接收端）。
type AgentChannels = (
    Option<mpsc::Sender<mobihop_dataplane::InboundAgentRpc>>,
    Option<mpsc::Sender<mobihop_dataplane::InboundAgentRpc>>,
    Option<mpsc::Receiver<mobihop_dataplane::InboundAgentRpc>>,
);

fn plain_agent_channels(
    responses_rx: &mut Option<mpsc::Receiver<mobihop_dataplane::InboundAgentRpc>>,
) -> AgentChannels {
    let (tx_req, rx_req) = mpsc::channel(AGENT_CHANNEL_CAP);
    let (tx_resp, rx_resp) = mpsc::channel(AGENT_CHANNEL_CAP);
    *responses_rx = Some(rx_resp);
    (Some(tx_req), Some(tx_resp), Some(rx_req))
}

/// Phase 2：节点侧运行时健康提供者。
///
/// 只依赖 `mhop-rpc` 的 trait 与本 crate 的事件出口，不直接依赖
/// `mhop-plugin-runtime` / `mhop-plugin-host`，因此默认构建（无 plugin-wasm）也能编译：
/// 此时 `wasm_sink` 为 `None`，wasm 插件如实标"当前构建不支持"。
struct NodeRuntimeHealth {
    native: Option<std::sync::Arc<dyn mhop_rpc::NativeCallHandler>>,
    wasm_sink: Option<std::sync::Arc<dyn crate::plugin_events::PluginEventSink>>,
}

impl mhop_rpc::PluginRuntimeHealth for NodeRuntimeHealth {
    fn health(&self, plugin: &mhop_rpc::InstalledPlugin) -> mhop_rpc::RuntimeHealth {
        use mhop_rpc::{PluginState, Runtime};
        let enabled = plugin.state == PluginState::Enabled;
        match plugin.manifest.runtime {
            Runtime::NativeCompanion => match &self.native {
                Some(handler) => {
                    let (state, detail) = if !enabled {
                        ("stopped", None)
                    } else {
                        match handler.companion_status(&plugin.manifest.id) {
                            1 => ("running", None),
                            2 => ("failed", Some("Companion 启动失败或已崩溃".to_string())),
                            _ => (
                                "stopped",
                                Some("已启用；首次打开界面会启动 Companion".to_string()),
                            ),
                        }
                    };
                    mhop_rpc::RuntimeHealth {
                        attached: true,
                        state: state.into(),
                        detail,
                    }
                }
                None => {
                    mhop_rpc::RuntimeHealth::unsupported("当前进程未挂载 Native Companion 运行时")
                }
            },
            Runtime::WasmComponent => match &self.wasm_sink {
                Some(sink) => {
                    if !enabled {
                        mhop_rpc::RuntimeHealth {
                            attached: true,
                            state: "stopped".into(),
                            detail: None,
                        }
                    } else if sink
                        .loaded_plugin_ids()
                        .iter()
                        .any(|id| id == &plugin.manifest.id)
                    {
                        mhop_rpc::RuntimeHealth {
                            attached: true,
                            state: "running".into(),
                            detail: None,
                        }
                    } else {
                        mhop_rpc::RuntimeHealth {
                            attached: true,
                            state: "stopped".into(),
                            detail: Some("已启用；等待事件宿主加载".into()),
                        }
                    }
                }
                None => mhop_rpc::RuntimeHealth::unsupported(
                    "当前构建未包含 Wasm 运行时（plugin-wasm）",
                ),
            },
            Runtime::Declarative => mhop_rpc::RuntimeHealth {
                attached: true,
                state: if enabled { "running" } else { "stopped" }.into(),
                detail: None,
            },
            Runtime::ExternalService => mhop_rpc::RuntimeHealth::unsupported(
                "由 mobihop mcp-bridge 承载，节点控制面不运行该运行时",
            ),
        }
    }
}

/// 以外部停机信号运行节点（测试/服务包装用）。
pub async fn run_with_shutdown(
    config: Config,
    external_shutdown: impl Future<Output = ()>,
) -> Result<()> {
    run_impl(
        config,
        None,
        external_shutdown,
        None,
        NodeLaunchOptions::default(),
    )
    .await
}

/// 以外部停机信号运行节点，并接入配置文件读写 API。
pub async fn run_with_shutdown_config_path(
    config: Config,
    config_path: PathBuf,
    external_shutdown: impl Future<Output = ()>,
) -> Result<()> {
    if let Some(manifest) = crate::multi_setup::active_manifest_for(&config_path)? {
        tracing::info!(
            config = %config_path.display(),
            manifest = %manifest.display(),
            "检测到受控多网并发标记，按清单模式启动"
        );
        return crate::multi::run_manifest_with_shutdown(&manifest, external_shutdown).await;
    }
    run_impl(
        config,
        Some(config_path),
        external_shutdown,
        None,
        NodeLaunchOptions::default(),
    )
    .await
}

/// 以外部停机信号运行节点，**并**可选接入 Agent RPC 通道（Harmony H1）。
///
/// `agent = None` ⇒ 与 M3–M8 行为完全一致（`0x07` 入站帧被丢弃）。
#[cfg(feature = "agent")]
pub async fn run_with_shutdown_and_agent(
    config: Config,
    external_shutdown: impl Future<Output = ()>,
    agent: Option<AgentHandle>,
) -> Result<()> {
    run_impl(
        config,
        None,
        external_shutdown,
        agent,
        NodeLaunchOptions::default(),
    )
    .await
}

/// D8 PoC：校验一组准备在同一进程内运行的独立网络实例。
///
/// 只做**无副作用**的静态校验（不创建 TUN、不写 disk、不安装进程级全局），
/// 供 CLI 启动前 fail-fast 与单测复用。除常规 `Config::validate_static` 外，
/// 额外拒绝会让两个实例互相踩踏的配置：
///
/// - 网络名 / 接口名 / 数据目录重复；
/// - 固定监听地址冲突（UDP / 本地 API / DNS / WSS）；
/// - 虚拟网段（含 `routes`）重叠；
/// - 进程级全局（设备名、STUN 池）不一致；
/// - 多个实例同时配置本地 API / DNS（事件日志与系统 DNS 是进程级）；
/// - PoC 暂不覆盖的网关 / 出口 / 统一隧道。
pub fn validate_multi_instances(configs: &[Config]) -> Result<()> {
    if configs.len() < 2 {
        bail!(
            "多网络实例至少需要两个 --config（当前 {} 个）",
            configs.len()
        );
    }
    for (i, config) in configs.iter().enumerate() {
        config
            .validate_static()
            .with_context(|| format!("{} 配置非法", multi_instance_label(i, config)))?;
        if config.network_name.is_empty() {
            bail!(
                "{} 未入网（network_name 为空）；多网络实例要求每个实例都绑定独立网络",
                multi_instance_label(i, config)
            );
        }
    }

    // D8-P4：设备名与 STUN 服务器都属于实例配置，允许各实例不同；
    // 描述符与 STUN 状态由启动链按实例注入，不再有进程级一致性约束。
    for (i, config) in configs.iter().enumerate() {
        if config.is_gateway() {
            bail!(
                "{} 宣告了代理子网；PoC 暂不支持多实例同时承担子网网关",
                multi_instance_label(i, config)
            );
        }
        if config.exit_node.is_some() {
            bail!(
                "{} 配置了 exit_node；PoC 暂不支持多实例同时使用出口节点（会争用系统默认路由）",
                multi_instance_label(i, config)
            );
        }
        if config.unified_tunnel {
            bail!(
                "{} 启用了统一隧道；PoC 暂不支持多实例同时接管分流路由",
                multi_instance_label(i, config)
            );
        }
        if !config.routes.is_empty() {
            bail!(
                "{} 配置了 routes；PoC 暂不支持多实例同时下发额外系统路由",
                multi_instance_label(i, config)
            );
        }
        if config.virtual_ipv4_auto {
            bail!(
                "{} 启用了 virtual_ipv4_auto；PoC 要求显式虚拟地址，以便启动前确定隔离域",
                multi_instance_label(i, config)
            );
        }
    }

    if configs
        .iter()
        .filter(|config| config.dns_listen.is_some())
        .count()
        > 1
    {
        bail!("PoC 只允许一个实例配置 dns_listen（避免多个 DNS 监听/系统设置互相覆盖）");
    }
    if configs
        .iter()
        .filter(|config| config.dns_configure_system)
        .count()
        > 1
    {
        bail!("PoC 只允许一个实例接管系统 DNS（dns_configure_system）");
    }

    for (i, a) in configs.iter().enumerate() {
        for (j, b) in configs.iter().enumerate().skip(i + 1) {
            if a.network_name == b.network_name {
                bail!(
                    "{} 与 {} 使用了相同的 network_name `{}`；两个实例必须是独立网络",
                    multi_instance_label(i, a),
                    multi_instance_label(j, b),
                    a.network_name
                );
            }
            if a.interface_name.eq_ignore_ascii_case(&b.interface_name) {
                bail!(
                    "{} 与 {} 使用了相同的 interface_name `{}`；每个实例需要独立 TUN",
                    multi_instance_label(i, a),
                    multi_instance_label(j, b),
                    a.interface_name
                );
            }
            if data_dir_identity(&a.data_dir) == data_dir_identity(&b.data_dir) {
                bail!(
                    "{} 与 {} 使用了相同的 data_dir `{}`；实例锁与身份/状态必须隔离",
                    multi_instance_label(i, a),
                    multi_instance_label(j, b),
                    a.data_dir.display()
                );
            }
            if socket_addr_binds_same(a.listen, b.listen) {
                bail!(
                    "{} 与 {} 的 UDP listen 冲突：{} / {}",
                    multi_instance_label(i, a),
                    multi_instance_label(j, b),
                    a.listen,
                    b.listen
                );
            }
            if let (Some(la), Some(lb)) = (a.local_api_listen, b.local_api_listen) {
                if socket_addr_binds_same(la, lb) {
                    bail!(
                        "{} 与 {} 的控制 API 监听地址冲突：{} / {}",
                        multi_instance_label(i, a),
                        multi_instance_label(j, b),
                        la,
                        lb
                    );
                }
            }
            for wa in &a.ws_listen {
                for wb in &b.ws_listen {
                    if socket_addr_binds_same(wa.addr, wb.addr) {
                        bail!(
                            "{} 与 {} 的 WSS 监听地址冲突：{} / {}",
                            multi_instance_label(i, a),
                            multi_instance_label(j, b),
                            wa.addr,
                            wb.addr
                        );
                    }
                }
            }
            if let (Some(ta), Some(tb)) = (a.tcp_listen, b.tcp_listen) {
                if socket_addr_binds_same(ta, tb) {
                    bail!(
                        "{} 与 {} 的 TCP 监听地址冲突：{} / {}",
                        multi_instance_label(i, a),
                        multi_instance_label(j, b),
                        ta,
                        tb
                    );
                }
            }
            for ca in a.mesh_cidrs() {
                for cb in b.mesh_cidrs() {
                    if crate::profiles::overlaps(&ca, &cb) {
                        bail!(
                            "{} 与 {} 的虚拟/路由网段重叠：{} / {}；同一主机上的多个实例不能共享地址空间",
                            multi_instance_label(i, a),
                            multi_instance_label(j, b),
                            ca,
                            cb
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn multi_instance_label(index: usize, config: &Config) -> String {
    if config.network_name.is_empty() {
        format!("实例 #{}", index + 1)
    } else {
        format!("实例 #{}（{}）", index + 1, config.network_name)
    }
}

fn data_dir_identity(path: &std::path::Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn socket_addr_binds_same(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() != 0
        && a.port() == b.port()
        && (a == b || a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// D8-P1：一个待启动实例的运行时描述。
pub(crate) struct MultiRuntimeInstance {
    pub id: String,
    pub label: String,
    pub config: Config,
    pub cidrs: Vec<IpNet>,
}

/// D8 PoC 的兼容入口：`mhop multi -c a.toml -c b.toml`。
///
/// 每个实例仍走完整的 `run_impl` 启动链（独立 data_dir / InstanceLock / TUN /
/// UdpHub / Router / ACL），并在 TUN 两侧额外加 [`ScopedTun`] 地址域过滤，
/// 保证同一主机上的两个网络不会通过内核路由互相漏包。
///
/// 边界：
/// - 配置参数是「一份 TOML 一个实例」，不引入单文件多网络目录；
/// - 每个实例有独立的事件日志与指标命名空间（`instanceId` / `instance` 标签）；
///   设备名与 STUN 仍是进程级；
/// - 网关、出口节点与统一隧道暂不支持；
/// - 这是 PoC 兼容入口；产品化清单走 [`crate::multi::run_manifest`]。
pub async fn run_multi(configs: Vec<Config>) -> Result<()> {
    validate_multi_instances(&configs)?;
    let instances: Vec<MultiRuntimeInstance> = configs
        .into_iter()
        .enumerate()
        .map(|(index, config)| MultiRuntimeInstance {
            id: format!("instance-{}", index + 1),
            label: multi_instance_label(index, &config),
            cidrs: isolation_cidrs(&config),
            config,
        })
        .collect();
    tracing::info!(
        instances = instances.len(),
        "多网络实例启动（兼容 -c 模式）"
    );
    run_multi_runtime(instances, None).await
}

pub(crate) fn isolation_cidrs(config: &Config) -> Vec<IpNet> {
    config
        .mesh_cidrs()
        .into_iter()
        .filter(|cidr| Some(*cidr) == config.virtual_ipv4 || Some(*cidr) == config.virtual_ipv6)
        .collect()
}

/// 启动多网络 supervisor，可选注入只读状态。
///
/// 状态注入只影响展示与控制 API（挂到每个配置了 `local_api_listen` 的实例）；
/// 可观测性（事件 / 指标）按实例隔离，设备名与 STUN 仍是进程级。
pub(crate) async fn run_multi_runtime(
    instances: Vec<MultiRuntimeInstance>,
    status: Option<crate::multi::StatusTracker>,
) -> Result<()> {
    let total = instances.len();
    tracing::info!(instances = total, "多网络实例 supervisor 启动");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    for instance in instances {
        let MultiRuntimeInstance {
            id,
            label,
            config,
            cidrs,
        } = instance;
        let mut rx = shutdown_rx.clone();
        let task_status = status.clone();
        let multi_view: Option<Arc<dyn mhop_rpc::MultiControl>> = task_status
            .as_ref()
            .map(|tracker| Arc::new(tracker.clone()) as Arc<dyn mhop_rpc::MultiControl>);
        tasks.spawn(async move {
            let shutdown = async move {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Some(tracker) = &task_status {
                tracker.mark_running(&id, std::process::id());
            }
            let started = std::time::Instant::now();
            tracing::info!(instance = %label, interface = %config.interface_name, "实例启动");
            let scope = mhop_rpc::InstanceScope::new(id.clone(), label.clone());
            let result = run_impl_scoped(
                config,
                None,
                shutdown,
                None,
                Some(cidrs),
                multi_view,
                Some(scope),
                NodeLaunchOptions::default(),
            )
            .await;
            if let Some(tracker) = &task_status {
                let state = if result.is_ok() {
                    mhop_rpc::MultiInstanceState::Stopped
                } else {
                    mhop_rpc::MultiInstanceState::Failed
                };
                tracker.mark_terminal(
                    &id,
                    state,
                    result.as_ref().err().map(|error| error.to_string()),
                );
            }
            tracing::info!(
                instance = %label,
                elapsed_ms = started.elapsed().as_millis(),
                "实例退出"
            );
            (id, label, result)
        });
    }

    let mut first_error: Option<anyhow::Error> = None;
    tokio::select! {
        _ = shutdown_signal() => {
            tracing::info!("多网络实例收到停机信号，正在停止全部实例");
        }
        joined = tasks.join_next() => {
            if let Some(joined) = joined {
                record_multi_instance_result(joined, &mut first_error, &status);
            }
        }
    }
    if let Some(tracker) = &status {
        tracker.mark_stopping_all();
    }
    let _ = shutdown_tx.send(true);
    while let Some(joined) = tasks.join_next().await {
        record_multi_instance_result(joined, &mut first_error, &status);
    }
    if let Some(tracker) = &status {
        tracker.finish(if first_error.is_some() {
            mhop_rpc::MultiManagerState::Failed
        } else {
            mhop_rpc::MultiManagerState::Stopped
        });
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn record_multi_instance_result(
    joined: std::result::Result<(String, String, Result<()>), tokio::task::JoinError>,
    first_error: &mut Option<anyhow::Error>,
    status: &Option<crate::multi::StatusTracker>,
) {
    match joined {
        Ok((_id, label, Ok(()))) => tracing::info!(instance = %label, "实例已干净退出"),
        Ok((_id, label, Err(error))) => {
            tracing::error!(instance = %label, error = %error, "实例异常退出");
            if first_error.is_none() {
                *first_error = Some(error.context(format!("多网络实例 {label} 异常退出")));
            }
        }
        Err(error) => {
            tracing::error!(error = %error, "多网络实例任务异常终止");
            if let Some(tracker) = status {
                tracker.fail_all_unfinished("多网络实例任务异常终止");
            }
            if first_error.is_none() {
                *first_error = Some(anyhow::anyhow!("多网络实例任务异常终止: {error}"));
            }
        }
    }
}
/// 入站直连首帧是否可信。
///
/// - 配置过的 seed / 中继地址；
/// - 打洞阶段已交换到的对端候选地址；
/// - 或**当前没有活着链路**（首次接触、断链重连、或手里只有过期描述符）。
///
/// 首次接触只放行建链，真正的身份认证仍由数据面 Noise IK + PSK 完成；已有链路
/// 的 peer 更换源地址必须命中前两类候选，防止正在使用的连接被钉到任意地址。
/// 不能把「有描述符」当成「有活链路」：受邀方换网/重启后，旧描述符可能长期留在
/// LSDB 里；此时若拒绝新地址，对方就再也回不来（真机已踩）。
fn inbound_candidate_trusted(
    configured_addrs: &[SocketAddr],
    probe_targets: &[SocketAddr],
    addr: SocketAddr,
    has_link: bool,
) -> bool {
    configured_addrs.contains(&addr) || probe_targets.contains(&addr) || !has_link
}
/// Phase D / Phase 2：加载/构造**常驻统一审批运行时**（策略 + 审批队列 + 租约 + 持久化）。
///
/// 返回 `(runtime, policy_configured)`：即使没有 `agent-policy.json` 也会有一个
/// 常驻运行时（默认策略 = 拒绝，但可承接信任模式触发的审批与时效租约）；只有
/// 存在策略文件（或文件损坏失败关闭）时 `policy_configured = true`，远端端点才
/// 额外启用策略规则评估，旧部署不引入隐式默认拒绝。
#[cfg(feature = "agent")]
fn load_agent_authorization(
    config: &Config,
) -> (Arc<mobihop_agent::authorization::ApprovalRuntime>, bool) {
    // 先迁走旧版本误写进该文件的调度策略，否则本次启动就会按默认拒绝运行。
    match crate::agent_schedule::migrate_legacy_schedule_policy(&config.data_dir) {
        Ok(crate::agent_schedule::LegacyMigration::Migrated) => tracing::warn!(
            "agent-policy.json 实为旧版调度策略：已迁到 agent-schedule.json，原文件备份为 agent-policy.schedule-backup.json"
        ),
        Ok(crate::agent_schedule::LegacyMigration::NotNeeded) => {}
        Err(e) => tracing::warn!(error = %e, "迁移旧版调度策略文件失败"),
    }
    let state_path = config.data_dir.join("approvals-state.json");
    let build = |policy: mobihop_agent::authorization::AuthorizationPolicy| {
        match mobihop_agent::authorization::ApprovalRuntime::with_persistence(
            policy,
            state_path.clone(),
        ) {
            Ok(rt) => rt,
            Err(e) => {
                tracing::warn!(error = %e, "审批/租约持久化状态恢复失败：以内存态启动");
                mobihop_agent::authorization::ApprovalRuntime::new(
                    mobihop_agent::authorization::AuthorizationPolicy::default(),
                )
            }
        }
    };
    let (rt, configured): (Arc<mobihop_agent::authorization::ApprovalRuntime>, bool) =
        match mobihop_agent::authorization::ApprovalRuntime::load(
            config.data_dir.join(AGENT_POLICY_FILE),
        ) {
            Ok(Some(loaded)) => {
                let policy = loaded.policy();
                let rt = build(policy);
                tracing::info!(
                    policy = %rt.policy().name,
                    rules = rt.policy().rules.len(),
                    "智能体授权策略已启用（常驻统一审批/租约运行时）"
                );
                (Arc::new(rt), true)
            }
            Ok(None) => (
                Arc::new(build(
                    mobihop_agent::authorization::AuthorizationPolicy::default(),
                )),
                false,
            ),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "智能体授权策略文件解析失败：按**默认拒绝**运行（修好后需重启节点）"
                );
                (
                    Arc::new(build(
                        mobihop_agent::authorization::AuthorizationPolicy::default(),
                    )),
                    true,
                )
            }
        };
    rt.set_policy_enforced(configured);
    (rt, configured)
}

/// E-8：对端身份公钥缓存（描述符查询是异步的，而端点验签在阻塞线程里同步执行）。
#[cfg(feature = "agent")]
struct NodePeerKeys {
    cache: Arc<StdMutex<std::collections::HashMap<mobihop_proto::NodeId, [u8; 32]>>>,
}

#[cfg(feature = "agent")]
impl mobihop_agent::agent_cert::PeerKeyResolver for NodePeerKeys {
    fn peer_public_key(
        &self,
        peer: &mobihop_proto::NodeId,
    ) -> Option<mobihop_crypto::identity::IdentityPublicKey> {
        let bytes = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            .copied()?;
        mobihop_crypto::identity::IdentityPublicKey::from_bytes(&bytes).ok()
    }
}

/// E-8：周期性把签名描述符里的身份公钥刷进缓存（未知对端 ⇒ 证书不可验证 ⇒ 拒绝）。
#[cfg(feature = "agent")]
fn spawn_peer_key_refresh(
    router: mobihop_routing::Router,
    cache: Arc<StdMutex<std::collections::HashMap<mobihop_proto::NodeId, [u8; 32]>>>,
) {
    tokio::spawn(async move {
        loop {
            let descriptors = router.descriptors().await;
            {
                let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                guard.clear();
                for descriptor in descriptors {
                    guard.insert(descriptor.node_id, descriptor.identity_pubkey);
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
}

/// E-8：用本节点身份密钥为 Agent 签发短期证书。
#[cfg(feature = "agent")]
fn agent_cert_issuer(
    identity: mobihop_crypto::identity::IdentityKey,
) -> mobihop_agent::mcp::AgentCertProvider {
    Arc::new(move |agent_id: &str| {
        let agent_id = mobihop_agent::remote::sanitize_agent_id(Some(agent_id));
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Some(mobihop_agent::agent_cert::AgentCertificate::issue(
            &identity,
            agent_id,
            now_ms,
            mobihop_agent::agent_cert::AGENT_CERT_DEFAULT_TTL_MS,
        ))
    })
}

/// G-3：本机工具 schema 提供方（`tools/schemas` RPC 用；数据来自 MCP 桥接器）。
#[cfg(feature = "agent")]
struct NodeToolSchemas {
    bridge: Arc<std::sync::OnceLock<Arc<mobihop_agent::mcp::McpBridge>>>,
}

#[cfg(feature = "agent")]
impl mobihop_agent::remote::ToolSchemaProvider for NodeToolSchemas {
    fn schemas(&self) -> Vec<(String, serde_json::Value)> {
        self.bridge
            .get()
            .map(|bridge| bridge.tool_schemas())
            .unwrap_or_default()
    }
}

/// E-1：本机会话目录（跨设备会话发现只回元数据：不含 argv / 环境 / 令牌 / 输出）。
#[cfg(feature = "agent")]
struct NodeSessionDirectory {
    runtime: Arc<mobihop_host::HostRuntime>,
}

#[cfg(feature = "agent")]
impl mobihop_agent::remote::SessionDirectory for NodeSessionDirectory {
    fn list(&self) -> Vec<mobihop_agent::remote::RemoteSessionSummary> {
        let allowed = self.runtime.config().allowed_providers.clone();
        self.runtime
            .sessions()
            .list()
            .into_iter()
            .filter(|view| {
                self.runtime
                    .harnesses()
                    .get(&view.provider, &allowed)
                    .is_some_and(|h| {
                        h.enabled
                            && h.allowed
                            && h.share_scope == mobihop_host::ShareScope::MeshShared
                    })
            })
            .map(|view| mobihop_agent::remote::RemoteSessionSummary {
                id: view.id,
                provider: view.provider,
                state: view.state.as_str().to_string(),
                interaction: match view.interaction {
                    mobihop_host::InteractionMode::Interactive => "interactive".into(),
                    mobihop_host::InteractionMode::Headless => "headless".into(),
                },
                workspace: view.workspace,
                created_at_ms: view.created_at_ms,
                attachable: view.state.is_active(),
            })
            .collect()
    }
}

/// E-2：跨设备令牌签发（调用前已由端点过授权策略审批闸门）。
#[cfg(feature = "agent")]
struct NodeRemoteTokenIssuer {
    runtime: Arc<mobihop_host::HostRuntime>,
}

#[cfg(feature = "agent")]
impl mobihop_agent::remote::RemoteTokenIssuer for NodeRemoteTokenIssuer {
    fn issue(
        &self,
        session_id: &str,
        device_id: Option<&str>,
        permissions: &[String],
    ) -> Result<mobihop_agent::remote::IssuedRemoteToken, String> {
        // 会话必须存在（或是已登记的外部 WebUI 归属句柄 `extweb:*`），否则签发无意义。
        // P0-3：令牌只能签发给**已开启组网共享（MeshShared）**的智能体会话；
        // 否则远端可对仅限本机的智能体申请终端/Web 代理令牌，绕过共享开关。
        let harness_id = if let Some(rest) = session_id.strip_prefix("extweb:") {
            let harness = rest.split(':').next().unwrap_or(rest);
            let exists = self
                .runtime
                .webproxies()
                .list()
                .iter()
                .any(|p| p.owner_session_id.as_deref() == Some(session_id));
            if !exists {
                return Err(format!("外部 WebUI 反代不存在或已停止: {session_id}"));
            }
            harness.to_string()
        } else {
            let view = self
                .runtime
                .sessions()
                .get(session_id)
                .map_err(|e| format!("会话不存在或不可用: {e}"))?;
            view.provider
        };
        let allowed = self.runtime.config().allowed_providers.as_slice();
        let harness = self
            .runtime
            .harnesses()
            .get(&harness_id, allowed)
            .ok_or_else(|| format!("未找到目标智能体 `{harness_id}`"))?;
        if !harness.enabled || !harness.allowed {
            return Err(format!("智能体 `{harness_id}` 未启用或不在白名单内"));
        }
        if harness.share_scope != mobihop_host::ShareScope::MeshShared {
            return Err(format!(
                "智能体 `{harness_id}` 仅限本机使用（未开启组网共享），拒绝签发远程令牌"
            ));
        }
        let mut parsed = Vec::new();
        for raw in permissions {
            let permission = match raw.as_str() {
                "terminal_read" => mobihop_host::HostPermission::TerminalRead,
                "terminal_write" => mobihop_host::HostPermission::TerminalWrite,
                "session_control" => mobihop_host::HostPermission::SessionControl,
                "web_proxy" => mobihop_host::HostPermission::WebProxy,
                other => return Err(format!("未知权限位: {other}")),
            };
            parsed.push(permission);
        }
        if parsed.is_empty() {
            parsed.push(mobihop_host::HostPermission::TerminalRead);
        }
        let scope = mobihop_host::SessionScope {
            session_id: session_id.to_string(),
            device_id: device_id.map(str::to_string),
            permissions: parsed.clone(),
        };
        let token = self
            .runtime
            .issue_token(&scope)
            .map_err(|e| format!("签发令牌失败: {e}"))?;
        Ok(mobihop_agent::remote::IssuedRemoteToken {
            token,
            session_id: session_id.to_string(),
            expires_in_ms: self.runtime.config().token_ttl_ms,
            permissions: parsed.into_iter().map(|p| p.as_str().to_string()).collect(),
        })
    }
}

/// B-2：本机**内置**四件套的能力宣告（与入站端点注册的工具、mcp-bridge 模式一致）。///
/// 只在用户没有显式写 `agent_capabilities` 时使用；别名统一取有效设备名。
#[cfg(feature = "agent")]
fn builtin_agent_capability(alias: &str) -> mobihop_proto::AgentCapabilityDescriptor {
    crate::config_store::builtin_capability_descriptor(alias)
}

/// F H1/H6：准入安全锁定状态（控制面吊销或准入账本 fail-closed 时阻止重开数据面）。
#[derive(Default)]
pub struct AdmissionHaltState {
    pub(crate) control_revoked: AtomicBool,
    pub(crate) admission_fail_closed: AtomicBool,
}

impl AdmissionHaltState {
    pub(crate) fn is_halted(&self) -> bool {
        self.control_revoked.load(Ordering::SeqCst)
            || self.admission_fail_closed.load(Ordering::SeqCst)
    }
}

/// B-7：能力宣告热改入口 —— 把新宣告写进签名描述符并全网扩散（异步、不阻塞调用方）。
///
/// `None` 或 `exposed_tools` 为空 = 明确不对外宣告（调用 `set_agent_capabilities(None)` 撤销），
/// 绝不回退成内置四件套。
type BuiltinExposureFilter = Arc<dyn Fn(std::collections::HashSet<String>) + Send + Sync>;

fn capabilities_applier(
    router: Arc<mobihop_routing::Router>,
    self_alias: String,
    builtin_filter: Option<BuiltinExposureFilter>,
) -> crate::config_store::CapabilitiesApplier {
    Arc::new(
        move |caps: Option<mobihop_proto::AgentCapabilityDescriptor>| {
            let router = router.clone();
            let self_alias = self_alias.clone();
            let builtin_filter = builtin_filter.clone();
            tokio::spawn(async move {
                let mut merged = match caps {
                    Some(mut c) => {
                        c.node_alias = self_alias.clone();
                        c
                    }
                    None => mobihop_proto::AgentCapabilityDescriptor::new(
                        self_alias.clone(),
                        std::env::consts::OS,
                    ),
                };
                let is_builtin = |name: &str| {
                    crate::config_store::BUILTIN_AGENT_TOOLS
                        .iter()
                        .any(|(b, _, _)| *b == name)
                };
                let exposed_builtins: std::collections::HashSet<String> = merged
                    .exposed_tools
                    .iter()
                    .filter(|t| is_builtin(&t.name))
                    .map(|t| t.name.clone())
                    .collect();
                // 执行面同步过滤：关闭内置开关后远端 `tools/list` 与按名 `tools/call` 都会被拒。
                if let Some(filter) = &builtin_filter {
                    filter(exposed_builtins);
                }
                // 保留当前 LSDB 本机宣告中非内置四件套的插件工具（合并去重，不冲掉插件工具）。
                if let Some(current) = router.agent_capabilities_of(router.self_id()).await {
                    if merged.a2a_endpoint.is_none() {
                        merged.a2a_endpoint = current.a2a_endpoint;
                    }
                    for tool in current.exposed_tools {
                        if !is_builtin(&tool.name)
                            && !merged.exposed_tools.iter().any(|t| t.name == tool.name)
                        {
                            merged.exposed_tools.push(tool);
                        }
                    }
                }
                let next = if merged.exposed_tools.is_empty() {
                    None
                } else {
                    Some(merged)
                };
                if let Err(error) = router.set_agent_capabilities(next).await {
                    tracing::warn!(error = %error, "能力宣告热更新失败（配置已写盘，重启后生效）");
                }
            });
        },
    )
}

/// A-6 / A-7：把**审计条目**与**审批事件**转成 WS 实时事件 + 事件时间线。
///
/// 旧实现里这两类事件**从未发射**（`WsEvent::AgentCall` / `Approval` 的构造只存在于
/// 测试里），导致 WebUI/GUI 的「实时脉冲监控」永远是空的、事件时间线没有工具调用。
///
/// 纪律：只持有 `broadcast::Sender`（可克隆，**不**延长 `ApiState` 生命周期）与本实例
/// 自己的 `EventLog`，因此 `AuditLog` ↔ `ApiState` 之间不会形成强引用环。
#[cfg(feature = "agent")]
struct AgentEventSink {
    self_alias: String,
    event_log: Arc<mhop_rpc::EventLog>,
    ws: std::sync::OnceLock<tokio::sync::broadcast::Sender<mhop_rpc::model::WsEvent>>,
}

#[cfg(feature = "agent")]
impl AgentEventSink {
    fn new(self_alias: impl Into<String>, event_log: Arc<mhop_rpc::EventLog>) -> Arc<Self> {
        Arc::new(Self {
            self_alias: self_alias.into(),
            event_log,
            ws: std::sync::OnceLock::new(),
        })
    }

    /// 控制 API 启动后挂上广播出口；未启用控制 API 时只写事件时间线。
    fn attach_ws(&self, tx: tokio::sync::broadcast::Sender<mhop_rpc::model::WsEvent>) {
        let _ = self.ws.set(tx);
    }

    /// 审计 → `WsEvent::AgentCall` + `EventKind::Agent`。
    fn on_audit(&self, entry: &mobihop_agent::audit::AuditEntry) {
        // WS 契约只有三态（running / done / denied）；未知值前端会兜底成 done。
        let state = match entry.outcome.as_str() {
            "done" | "allowed" | "forwarded" => "done",
            _ => "denied",
        };
        let alias = if entry.caller_alias.is_empty() {
            entry.caller_node_id.clone()
        } else {
            entry.caller_alias.clone()
        };
        if let Some(tx) = self.ws.get() {
            let _ = tx.send(mhop_rpc::model::WsEvent::AgentCall {
                node_alias: alias.clone(),
                tool_name: entry.tool_name.clone(),
                args_summary: entry.args_summary.clone(),
                at_ms: entry.at_ms,
                state: state.to_string(),
            });
        }
        let severity = if state == "denied" {
            mhop_rpc::Severity::Warn
        } else {
            mhop_rpc::Severity::Info
        };
        let mut detail = serde_json::json!({
            "tool": entry.tool_name,
            "outcome": entry.outcome,
            "callerNodeId": entry.caller_node_id,
        });
        if let Some(call_id) = &entry.call_id {
            detail["callId"] = serde_json::json!(call_id);
        }
        if let Some(duration) = entry.duration_ms {
            detail["durationMs"] = serde_json::json!(duration);
        }
        if let Some(reason) = &entry.reason {
            detail["reason"] = serde_json::json!(reason);
        }
        if let Some(session) = &entry.session_id {
            detail["sessionId"] = serde_json::json!(session);
        }
        self.event_log.emit(
            mhop_rpc::EventKind::Agent,
            severity,
            Some(entry.caller_node_id.clone()),
            format!(
                "智能体调用 {} · {}（{}）",
                entry.tool_name, entry.outcome, alias
            ),
            Some(detail.to_string()),
        );
    }

    /// 审批挂起 / 决定 → `WsEvent::Approval` + `EventKind::Agent`。
    fn on_approval(&self, event: &mobihop_agent::authorization::ApprovalEvent) {
        use mobihop_agent::authorization::{ApprovalEvent, ApprovalState};
        let (request, state, at_ms) = match event {
            ApprovalEvent::Pending(request) => (request, "pending", request.requested_at_ms),
            ApprovalEvent::Decided(record) => {
                let state = match record.state {
                    ApprovalState::Approved => "approved",
                    ApprovalState::Consumed => "approved",
                    ApprovalState::Denied => "denied",
                    _ => "pending",
                };
                (
                    &record.request,
                    state,
                    record
                        .decided_at_ms
                        .unwrap_or(record.request.requested_at_ms),
                )
            }
        };
        let command = format!(
            "{}（{}）",
            request.target.resource_id,
            request.action.as_str()
        );
        if let Some(tx) = self.ws.get() {
            let _ = tx.send(mhop_rpc::model::WsEvent::Approval {
                request_id: request.id.clone(),
                node_alias: self.self_alias.clone(),
                command: command.clone(),
                at_ms,
                state: state.to_string(),
                caller_device: Some(request.caller.device.to_string()),
                caller_agent: Some(request.caller.agent_id.clone()),
                target: Some(command.clone()),
                expires_at_ms: Some(request.expires_at_ms),
            });
        }
        let (severity, message) = if state == "pending" {
            (
                mhop_rpc::Severity::Warn,
                format!("审批请求已挂起：{command}"),
            )
        } else {
            (
                mhop_rpc::Severity::Info,
                format!(
                    "审批已{}：{command}",
                    if state == "approved" {
                        "批准"
                    } else {
                        "拒绝"
                    }
                ),
            )
        };
        self.event_log.emit(
            mhop_rpc::EventKind::Agent,
            severity,
            Some(request.caller.device.to_string()),
            message,
            Some(
                serde_json::json!({
                    "approvalId": request.id,
                    "state": state,
                    "action": request.action.as_str(),
                    "target": request.target.resource_id,
                    "callerAgent": request.caller.agent_id,
                    // H-7：订阅了 agent/warn 的 Webhook 端点会收到这条事件；
                    // 带上可执行的审批指引，接收方（手机 / 值班机器人）才知道下一步。
                    "approveHint": "POST /api/v1/agent/approvals/{approvalId} {\"approve\":true}（需控制面可达；默认只监听回环）",
                })
                .to_string(),
            ),
        );
    }
}

async fn run_impl(
    config: Config,
    config_path: Option<PathBuf>,
    external_shutdown: impl Future<Output = ()>,
    agent: Option<AgentHandle>,
    options: NodeLaunchOptions,
) -> Result<()> {
    run_impl_scoped(
        config,
        config_path,
        external_shutdown,
        agent,
        None,
        None,
        None,
        options,
    )
    .await
}

/// `run_impl` 的实际实现；`isolation` 仅由 D8 多网络 supervisor 传入。
///
/// `multi_view` 仅由清单启动的多网络 supervisor 注入到**配置了 `local_api_listen` 的实例**
/// 的控制 API；普通单节点与旧 `-c` 入口传 `None`，端点保持 503。
///
/// `instance` 是多网络 supervisor 给本实例的可观测作用域：事件日志写入
/// `<data_dir>/observability/events.jsonl` 并给每条事件标注 `instanceId`，
/// 本实例的 `/metrics` 每条样本带 `instance` 标签。单节点传 `None`，事件 JSON
/// 与指标文本和旧版本逐字节一致。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_impl_scoped(
    mut config: Config,
    config_path: Option<PathBuf>,
    external_shutdown: impl Future<Output = ()>,
    agent: Option<AgentHandle>,
    isolation: Option<Vec<IpNet>>,
    multi_view: Option<Arc<dyn mhop_rpc::MultiControl>>,
    instance: Option<mhop_rpc::InstanceScope>,
    mut options: NodeLaunchOptions,
) -> Result<()> {
    let skip_os_net = options.skip_platform_configure || cfg!(target_os = "android");
    // 最小构建不装配 Agent：显式消费形参，保持签名与调用点一致。
    #[cfg(not(feature = "agent"))]
    let _ = &agent;
    // 必须持锁才能发布运行态、初始化 Host/插件或清理原实例的网络状态。
    // 打不开锁文件与已有持有者都是启动错误；保留两者不同的诊断。
    let _instance_lock = crate::instance_lock::InstanceLock::acquire(&config.data_dir)
        .map_err(anyhow::Error::msg)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "数据目录已有运行中的实例: {}（请先停掉旧实例再启动）",
                config.data_dir.display()
            )
        })?;
    config.validate()?;
    // D8-P3：事件日志在实例启动早期创建并**属于本实例**（单节点也走同一条路径）。
    // 之后所有发射点都显式持有这份句柄，不再有进程级全局日志 —— 多个实例的
    // `/events`、`/metrics` 事件计数与磁盘 JSONL 因此天然隔离。
    let event_log = match &instance {
        Some(scope) => mhop_rpc::EventLog::with_file_for_instance(
            mhop_rpc::events::DEFAULT_CAPACITY,
            &config.data_dir,
            scope.id.clone(),
        ),
        None => mhop_rpc::EventLog::with_file(mhop_rpc::events::DEFAULT_CAPACITY, &config.data_dir),
    };
    // H1-3：进程级健康状态，贯穿所有长任务监督。
    let task_health = crate::TaskHealth::new();
    // Phase G1 / Phase 7：Host 运行时只有一份，同时供 `/api/v1/host/*` 与插件
    // Host Function（host-sessions / host-terminal / host-webproxy）使用；
    // 初始化失败时 `/host/*` 返回 503、插件 Host Function 返回 backend error，
    // 不影响节点其余功能。
    #[cfg(feature = "agent")]
    let host_runtime: Option<crate::plugin_events::HostRuntimeSlot> =
        match mobihop_host::HostRuntime::new({
            // D-P1-03：节点配置里的「Agent 会话环境 / 用户主目录」注入 Host，
            // 让以服务账户运行的节点仍能把 Agent CLI 跑在用户态环境下。
            let mut host_config = mobihop_host::HostConfig::new("default", config.data_dir.clone());
            // 先写「由 agent_home 派生的环境」，再写运维显式配置的
            // `agent_session_env` —— 显式值优先（复审 P2-2）。
            if let Some(home) = &config.agent_home {
                let home = std::path::PathBuf::from(home);
                host_config = host_config.with_workspace_root(home.clone());
                let home_str = home.to_string_lossy().to_string();
                let derived: Vec<(String, String)> = if cfg!(windows) {
                    // Windows：Agent CLI（opencode 等）靠 APPDATA / LOCALAPPDATA
                    // 找用户配置与凭据，只给 HOME/USERPROFILE 是不够的。
                    let appdata = home.join("AppData").join("Roaming");
                    let localappdata = home.join("AppData").join("Local");
                    vec![
                        ("HOME".to_string(), home_str.clone()),
                        ("USERPROFILE".to_string(), home_str.clone()),
                        ("APPDATA".to_string(), appdata.to_string_lossy().to_string()),
                        (
                            "LOCALAPPDATA".to_string(),
                            localappdata.to_string_lossy().to_string(),
                        ),
                    ]
                } else {
                    // Linux：XDG 目录决定 opencode / codex 等 CLI 的数据落点。
                    vec![
                        ("HOME".to_string(), home_str.clone()),
                        (
                            "XDG_CONFIG_HOME".to_string(),
                            home.join(".config").to_string_lossy().to_string(),
                        ),
                        (
                            "XDG_DATA_HOME".to_string(),
                            home.join(".local")
                                .join("share")
                                .to_string_lossy()
                                .to_string(),
                        ),
                    ]
                };
                for (key, value) in derived {
                    host_config = host_config.with_session_env(key, value);
                }
            }
            for (key, value) in &config.agent_session_env {
                host_config = host_config.with_session_env(key.clone(), value.clone());
            }
            host_config
        }) {
            Ok(runtime) => Some(std::sync::Arc::new(runtime)),
            Err(err) => {
                tracing::warn!(error = %err, "智能体 Host 运行时初始化失败，/host/* 端点不可用");
                None
            }
        };
    // 最小构建没有 Host 运行时：槽位恒为空，`/host/*` 与插件 Host Function 如实不可用。
    #[cfg(not(feature = "agent"))]
    let _host_runtime: Option<crate::plugin_events::HostRuntimeSlot> = None;
    // plugin-wasm：自动加载已启用插件并接收 Core 事件；默认构建为空。
    // 最小构建没有智能体 Host 运行时，直接传空槽（`HostRuntimeSlot` = `()`）。
    #[cfg(not(feature = "agent"))]
    let plugin_sink = crate::plugin_events::automatic_sink(&config.data_dir, None);
    let (down_tx, mut down_rx) = mpsc::channel::<()>(1);

    // M5 reconcile：先清理上一次（可能 kill -9）残留的路由 / 网卡 / NAT 规则。
    // 状态落盘于下发之前，故崩溃后此处仍能还原平台配置。
    if !skip_os_net {
        let previous = reconcile::load(&config.data_dir);
        let prev_report = tokio::task::spawn_blocking(move || reconcile::execute(&previous))
            .await
            .context("join reconcile cleanup")?;
        for action in &prev_report.actions {
            tracing::info!(%action, "reconcile 清理");
        }
        for error in &prev_report.errors {
            tracing::warn!(%error, "reconcile 清理失败（best-effort，不阻断启动）");
        }
        let _ = reconcile::clear(&config.data_dir);
    }

    // 密钥（持久化，重启恢复）。
    // NodeId 冲突自动重生（H4）：克隆 identity 文件 / VM 快照会让两台机器得到相同
    // NodeId → 握手双方都不发起 → 永久死锁。把已知对端 ID 列表传入，冲突时重生。
    let peer_ids: Vec<mobihop_proto::NodeId> = config
        .seeds
        .iter()
        .filter_map(|s| crate::config::parse_node_id(&s.node_id).ok())
        .collect();
    let (identity, tunnel, regenerated) = keystore::ensure_distinct(&config.data_dir, &peer_ids)?;
    if regenerated {
        tracing::warn!(new_node_id = %identity.node_id(), "NodeId 冲突重生：身份公钥已变更，种子钉扎的 identity_pubkey 需同步更新");
    }
    let node_id = identity.node_id();
    // Phase D：授权策略在插件宿主之前加载，让插件高危 Host 操作与远端工具调用
    // 共用**同一个** ApprovalRuntime / 审批队列（C-2）。
    // B-1：Agent 侧统一别名 —— 授权策略 target 前缀 / 桥接工具前缀 / 调度器 / 能力宣告
    // 全部用**同一个**有效设备名（`node_alias` 或主机名派生）。只有主机名也不可用时
    // 才回退 `node-<id8>`；旧实现四处各算各的（其中两处直接用 node-id8），
    // 导致「设备列表显示名 ≠ 工具前缀 ≠ 策略 target 前缀」。
    // 远程开机（WoL）服务在关闭 `agent` feature 的构建（如 Android 宿主）里也要用。
    let self_alias = config.agent_self_alias(&node_id.to_string());
    #[cfg(feature = "agent")]
    let (agent_runtime, agent_policy_configured) = load_agent_authorization(&config);
    #[cfg(feature = "agent")]
    let agent_authz = agent_policy_configured.then(|| agent_runtime.clone());
    // Phase 2：三档组网信任模式（默认个人同网互信；旧白名单/策略自动迁移为团队受控）。
    #[cfg(feature = "agent")]
    let trust_state = Arc::new(mobihop_agent::trust::TrustState::new(
        mobihop_agent::trust::trust_settings_from_config(
            config.mesh_trust_mode.as_deref(),
            &config.agent_trusted_devices,
            &config.agent_allowed_callers,
            agent_policy_configured,
            config.control_issuer_pubkey.is_some() || config.trusted_issuer_pubkey.is_some(),
        ),
    ));
    #[cfg(feature = "agent")]
    tracing::info!(
        mode = %trust_state.mode().as_str(),
        migrated = trust_state.settings().migrated_from_legacy,
        "组网信任模式已加载"
    );
    #[cfg(feature = "agent")]
    {
        // 常驻统一审批运行时同时供策略已配置与未配置两条路径使用：
        // 显式同步策略启用开关与严格零信任下的持久租约禁令，避免漏配。
        agent_runtime.set_policy_enforced(agent_policy_configured);
        agent_runtime.set_forbid_persistent_leases(
            trust_state.mode() == mobihop_agent::trust::MeshTrustMode::StrictZeroTrust,
        );
    }
    #[cfg(feature = "agent")]
    let agent_audit = Arc::new(mobihop_agent::audit::AuditLog::new(
        config.data_dir.join("agent-audit.jsonl"),
    ));
    // A-6 / A-7：审计与审批事件 → WS 实时事件 + 事件时间线（实时脉冲监控的发射点）。
    #[cfg(feature = "agent")]
    let agent_event_sink = {
        let sink = AgentEventSink::new(self_alias.clone(), event_log.clone());
        agent_audit.set_listener({
            let sink = sink.clone();
            Arc::new(move |entry: &mobihop_agent::audit::AuditEntry| sink.on_audit(entry))
        });
        // 无条件挂到常驻运行时：即使启动时未配置策略，后续新建首份策略或信任模式审批也要发事件。
        agent_runtime.set_listener({
            let sink = sink.clone();
            Arc::new(move |event: &mobihop_agent::authorization::ApprovalEvent| {
                sink.on_approval(event)
            })
        });
        sink
    };
    #[cfg(all(feature = "agent", feature = "plugin-wasm"))]
    let plugin_sink = crate::plugin_events::automatic_sink(
        &config.data_dir,
        host_runtime.clone(),
        agent_authz.clone().map(|runtime| {
            Arc::new(crate::plugin_events::PluginHostApproval::new(
                runtime, node_id,
            )) as Arc<dyn mhop_plugin_host::HostOperationApproval>
        }),
        Some(Arc::new(crate::plugin_events::PluginAuditSink::new(
            agent_audit.clone(),
            node_id,
        )) as Arc<dyn mhop_plugin_host::HostAuditSink>),
    );
    #[cfg(all(feature = "agent", not(feature = "plugin-wasm")))]
    let plugin_sink = crate::plugin_events::automatic_sink(&config.data_dir, None);
    let network_id = kdf::network_id(&config.network_name);
    let psk = kdf::psk(&config.network_name, &config.psk);
    // N1：虚拟地址自动派生（`virtual_ipv4_auto`）。必须在平台配置（TUN 地址下发）
    // 之前完成，因此放在身份加载之后、传输/路由装配之前。
    if let Some(cidr) = config.apply_auto_virtual_ipv4(&psk, &node_id) {
        tracing::info!(%cidr, "虚拟地址由网络身份自动派生（virtual_ipv4_auto）");
    }
    // N2：到达点地址化 —— 空 `node_id` 的盲中继在启动时自动发现（TOFU 钉扎）；
    // 显式 NodeId 原样保留，行为与 N1 完全一致。发现失败只跳过该项，不阻断启动。
    config.relays = crate::bootstrap::resolve_relays(
        &config.relays,
        node_id,
        config
            .relays
            .iter()
            .any(|r| r.blind)
            .then(|| relay_room_tag(&psk)),
        &config.data_dir,
    )
    .await;

    // P2.2 / ADR-0009：只要配置里存在盲中继，就用**派生后的 PSK** 现算房间标签。
    // 标签只进内存与 0x06 Register，不写配置文件、日志最多 DEBUG 打前 4 字节。
    let relay_room: Option<[u8; 8]> = config
        .relays
        .iter()
        .any(|relay| relay.blind)
        .then(|| relay_room_tag(&psk));
    // 配置热加载共享状态：控制 API 保存后原子替换，自愈 / 中继注册循环每轮读取。
    let live_seeds: Arc<StdMutex<Vec<(NodeId, SocketAddr)>>> = Arc::new(StdMutex::new(
        config
            .seeds
            .iter()
            .filter(|s| !s.ws_only && !s.tcp)
            .filter_map(|s| {
                parse_node_id(&s.node_id)
                    .ok()
                    .map(|id| (id, s.addr.socket()))
            })
            .collect(),
    ));
    let live_tcp_targets: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>> =
        Arc::new(StdMutex::new(collect_tcp_targets(&config)));
    let live_room: Arc<StdMutex<Option<[u8; 8]>>> = Arc::new(StdMutex::new(relay_room));
    // P0-6：远端出口节点的热加载共享句柄。
    //
    // `LocalTunnel`（`/api/v1/tunnel/status`）与 `NodeLiveConfig`（配置保存后的热切换）
    // 共用这一份，避免状态页停留在启动快照上。
    let live_exit_node: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(
        config
            .exit_node
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
    ));
    tracing::info!(%node_id, network = %config.network_name, "密钥就绪");

    // 先把 UDP 监听 socket 绑定好，再创建/配置 TUN。
    //
    // 绑定失败（端口被占 / 落入 Windows 动态排除段）必须在创建 TUN 之前暴露：
    // 否则服务会先创建 Wintun 适配器、改地址/MTU，再因绑定失败退出，SCM 反复拉起时
    // 网卡被反复创建销毁，宿主网络会短暂断开（真机症状：服务一跑网络就掉，过一会儿恢复）。
    //
    // 双栈监听（默认开）：`listen` 为未指定地址时改绑 `[::]:端口`，
    // 由 `UdpHub` 关闭 `IPV6_V6ONLY` 后一个 socket 同时收两族。
    // 绑定失败（宿主机禁用 IPv6）回退配置地址，IPv4 路径不受影响。
    // 记录配置文件里的原始 UDP 监听地址：下面双栈绑定可能会把 `config.listen`
    // 改写成 `[::]:端口`，但 TCP 回退的默认地址要沿用配置里的未指定族（通常
    // 0.0.0.0，保证 Windows/macOS 下 IPv4 客户端都能连上，而不是只监听 IPv6）。
    let configured_listen = config.listen;
    let dual_listen: Option<SocketAddr> = match (config.listen_dual, config.listen) {
        (true, SocketAddr::V4(v4)) if v4.ip().is_unspecified() => Some(SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            v4.port(),
        )),
        _ => None,
    };
    // RD21.20：绑定失败（端口被占 / 落入系统动态排除段，如 Hyper-V 51727–51926）
    // 时顺延扫描可用端口，避免服务崩溃重启循环（真机主控机 51820 被排除段命中）。
    let (hub, incoming) = {
        let primary = dual_listen.unwrap_or(config.listen);
        let excluded = windows_excluded_udp_port_ranges();
        let candidates =
            udp_listen_candidates(primary, dual_listen.map(|_| config.listen), &excluded);
        let mut bound: Option<(SocketAddr, _)> = None;
        let mut first_err: Option<anyhow::Error> = None;
        for cand in candidates {
            match UdpHub::bind(cand).await {
                Ok(pair) => {
                    bound = Some((cand, pair));
                    break;
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.into());
                    }
                }
            }
        }
        match bound {
            Some((addr, pair)) => {
                if addr != config.listen {
                    tracing::warn!(configured = %config.listen, actual = %addr, "监听端口绑定失败（占用/系统排除），已顺延到可用端口：后续宣告以实际端口为准");
                    config.listen = addr;
                } else if dual_listen.is_some() {
                    tracing::info!(listen = %addr, configured = %config.listen, "双栈监听已启用");
                }
                pair
            }
            None => {
                let e = first_err.expect("candidate list non-empty");
                Err(e).context("bind udp hub")?
            }
        }
    };
    // M4 打洞接入：hub 需在多个循环间共享（探测发送 / 入站观察 / 直连链路建立）。
    let hub = Arc::new(hub);
    let local_addr = hub.local_addr()?;
    tracing::info!(%local_addr, "UDP 监听就绪");

    // TCP 直连回退监听（默认开启）：同样在创建 TUN 之前绑定。
    // 默认自动启用时绑定失败只记告警、降级为仅 UDP，绝不因回退通道阻断节点启动；
    // 用户显式填写 tcp_listen 时仍保持 fail-closed（避免悄悄偏离显式配置）。
    let mut tcp_listener_bound: Option<tokio::net::TcpListener> = None;
    let effective_tcp_addr = config.tcp_listen_enabled.then(|| {
        config
            .tcp_listen
            .unwrap_or_else(|| SocketAddr::new(configured_listen.ip(), configured_listen.port()))
    });
    if let Some(tcp_addr) = effective_tcp_addr {
        let explicit = config.tcp_listen.is_some();
        let excluded = windows_excluded_tcp_port_ranges();
        let candidates = udp_listen_candidates(tcp_addr, None, &excluded);
        let mut first_err: Option<std::io::Error> = None;
        for cand in candidates {
            match tokio::net::TcpListener::bind(cand).await {
                Ok(listener) => {
                    let bound = listener.local_addr().unwrap_or(cand);
                    if bound != tcp_addr {
                        tracing::warn!(
                            configured = %tcp_addr,
                            actual = %bound,
                            "TCP 监听端口绑定失败（占用/系统排除），已顺延到可用端口：后续端口展示以实际端口为准"
                        );
                    }
                    config.tcp_listen = Some(bound);
                    config.tcp_listen_enabled = true;
                    tcp_listener_bound = Some(listener);
                    break;
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if tcp_listener_bound.is_none() {
            let e = first_err.expect("candidate list non-empty");
            if explicit {
                return Err(anyhow::Error::new(e))
                    .with_context(|| format!("bind TCP listen {tcp_addr}"));
            }
            config.tcp_listen = None;
            config.tcp_listen_enabled = false;
            tracing::warn!(
                addr = %tcp_addr,
                error = %e,
                "默认 TCP 直连回退监听绑定失败，本次仅使用 UDP（不阻断节点启动）"
            );
        }
    }

    let tun: Arc<dyn TunDevice> = match options.external_tun.take() {
        Some(ext) => ext,
        None => create_platform_tun(&config).await?,
    };
    let interface = tun.name().to_string();
    let primary = config.primary_cidr().context("无虚拟 IP 配置")?;
    if !skip_os_net {
        if config.is_network_configured() {
            let configured_interface = interface.clone();
            let routes = config.routes.clone();
            let mtu = config.mtu;
            tokio::task::spawn_blocking(move || {
                platform::configure(&configured_interface, &primary, &routes, mtu)
            })
            .await
            .context("join platform configure")??;
            tracing::info!(interface = %interface, %primary, mtu = config.mtu, "TUN 已配置");
        } else {
            // 首次安装 / 清空档案后：保留一个**空 TUN 占位**给启动流程和后续热切换，
            // 但不下发 10.77.0.1/24 这个占位地址和任何路由。否则用户什么都没配置，
            // 系统里却多出一个和物理 LAN 可能重叠的网段（真机误报的根源之一）。
            tracing::info!(
                %interface,
                "未入网：TUN 已创建但未下发虚拟 IP/路由（等待创建或加入网络）"
            );
        }
    } else {
        tracing::info!(
            interface = %interface,
            %primary,
            mtu = config.mtu,
            "使用外部注入 TUN（跳过 OS 网卡与路由配置）"
        );
    }
    // D8：多实例模式在 TUN 入口/出口加地址域闸门；单实例路径保持零开销。
    let tun: Arc<dyn TunDevice> = match isolation {
        Some(cidrs) if !cidrs.is_empty() => Arc::new(ScopedTun::new(tun, cidrs)),
        _ => tun,
    };

    // M5 子网网关：记录 sysctl 原值 → 下发规则 → 落盘平台状态（供崩溃后 reconcile 清理）。
    //
    // P2.5：**两种网关模式都需要 `ip_forward=1`** —— kernel-nat 之前要靠内核转发才能到达
    // masquerade 链；user-nat 要靠内核转发把 mesh 收到的包经 LAN 侧 TUN 送到物理网卡
    //（以及 LAN→mesh 的入口方向）。故 sysctl 原值对任何网关都记录并纳入 reconcile 恢复。
    let gateway_mode = config.gateway_mode()?;
    let ip_forward_original = if config.is_gateway() {
        let original = tokio::task::spawn_blocking(platform::read_ip_forward)
            .await
            .context("join read ip_forward")?
            .unwrap_or_else(|| "0".to_string());
        Some(original)
    } else {
        None
    };
    let gateway = if config.is_gateway() {
        let cfg = GatewayConfig {
            mode: gateway_mode,
            lan_ip: config.gateway_lan_ip,
            lan_interface: config.gateway_lan_interface.clone(),
            subnets: config.advertise_subnets.clone(),
            peer_subnets: config.routes.clone(),
            mtu: config.mtu,
        };
        let gw = build_gateway(&cfg).map_err(|e| anyhow::anyhow!(e))?;
        let (gw, enabled) = tokio::task::spawn_blocking({
            let cfg = cfg.clone();
            move || {
                let result = gw.enable(&cfg);
                (gw, result)
            }
        })
        .await
        .context("join gateway enable")?;
        enabled.map_err(|e| anyhow::anyhow!(e))?;
        tracing::info!(
            mode = gateway_mode.as_str(),
            subnets = ?config.advertise_subnets,
            "子网网关已启用"
        );
        Some(gw)
    } else {
        None
    };

    // P2.5：user-nat 的**物理 LAN 出口**（Linux）。此前 UserNat 只是包级 NAT44 核心，
    // 转换后的包没有出口；这里创建 LAN 侧 TUN 并下发策略路由/proxy_arp，随后由
    // `UserNatLan::run` 把 SNAT/DNAT 后的包真正送到物理网卡并从回程取回。
    #[cfg(target_os = "linux")]
    let user_nat_lan = if config.is_gateway() && gateway_mode == GatewayMode::UserNat {
        let cfg = GatewayConfig {
            mode: gateway_mode,
            lan_ip: config.gateway_lan_ip,
            lan_interface: config.gateway_lan_interface.clone(),
            subnets: config.advertise_subnets.clone(),
            peer_subnets: config.routes.clone(),
            mtu: config.mtu,
        };
        let mesh_name = interface.clone();
        let lan = tokio::task::spawn_blocking(move || UserNatLan::create(&cfg, &mesh_name))
            .await
            .context("join user-nat lan create")?
            .context("user-nat LAN 出口初始化失败")?;
        tracing::info!(
            mesh = %interface,
            lan_tun = %lan.lan_tun_name(),
            lan_iface = %lan.lan_interface(),
            nat_ips = ?lan.nat_ips(),
            "user-nat 物理 LAN 出口已启用（LAN 侧 TUN + 策略路由 + proxy_arp）"
        );
        Some(Arc::new(lan))
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    if config.is_gateway() && gateway_mode == GatewayMode::UserNat {
        tracing::warn!(
            "user-nat 的物理 LAN 出口仅在 Linux 实现；Windows 上子网网关仍只有包级 NAT44 核心"
        );
    }

    // P2.5：user-nat LAN 出口的平台状态（reconcile 据此在 kill -9 后清理 ip rule/路由并
    // 恢复 proxy_arp）。非 Linux / 非 user-nat 网关时全部为空。
    #[cfg(target_os = "linux")]
    let (user_nat_table, user_nat_nat_ips, proxy_arp_iface, proxy_arp_original) =
        match &user_nat_lan {
            Some(lan) => (
                Some(USER_NAT_ROUTE_TABLE),
                lan.nat_ips().iter().map(|ip| ip.to_string()).collect(),
                Some(lan.lan_interface().to_string()),
                lan.proxy_arp_original().map(str::to_string),
            ),
            None => (None, Vec::new(), None, None),
        };
    #[cfg(not(target_os = "linux"))]
    let (user_nat_table, user_nat_nat_ips, proxy_arp_iface, proxy_arp_original): (
        Option<u32>,
        Vec<String>,
        Option<String>,
        Option<String>,
    ) = (None, Vec::new(), None, None);

    // 平台状态落盘：即使随后 kill -9，下次启动也能据此清理残留。
    // Linux 的代理出口会把 redirect 接口写回这里；其它平台没有这个分支。
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut current_state = ReconcileState {
        interface: interface.clone(),
        extra_routes: config.routes.iter().map(|r| r.to_string()).collect(),
        advertised_subnets: config
            .advertise_subnets
            .iter()
            .map(|r| r.to_string())
            .collect(),
        gateway_mode: config
            .is_gateway()
            .then(|| gateway_mode.as_str().to_string()),
        nft_table: (config.is_gateway() && gateway_mode == GatewayMode::KernelNat)
            .then(|| KERNEL_NAT_TABLE.to_string()),
        ip_forward_original,
        exit_redirect_interface: None,
        user_nat_table,
        user_nat_nat_ips,
        proxy_arp_iface,
        proxy_arp_original,
        pid: std::process::id(),
    };
    if !skip_os_net {
        reconcile::save(&config.data_dir, &current_state).context("save reconcile state")?;
    }

    // 路由 + UDP 多路分解。
    // 身份密钥副本供控制面客户端自签名注册请求使用（IdentityKey 不实现 Clone）。
    let identity_for_control =
        mobihop_crypto::identity::IdentityKey::from_bytes(&identity.to_bytes());
    // Phase 2：纯 P2P 模式本机自签 ACL 使用节点身份密钥副本。
    let identity_bytes_for_local_acl = identity.to_bytes();
    // ADR-0019：WSS 链路认证用身份副本（与控制面副本同模式）。
    let identity_for_wss = Arc::new(mobihop_crypto::identity::IdentityKey::from_bytes(
        &identity.to_bytes(),
    ));
    // E-8：Agent 证书签发用身份副本（身份密钥随后交给 Router，不能再借用）。
    #[cfg(feature = "agent")]
    let identity_bytes_for_agent_cert = identity.to_bytes();
    let (router, data_rx) = Router::new_with_alias(
        identity,
        TunnelKey::from_bytes(tunnel.to_bytes()),
        config.effective_alias(),
    )
    .context("router init")?;
    // 激活档案的图标与配色写入签名描述符能力位，供对端拓扑展示本机档案外观。
    let profile_file = config_path
        .as_ref()
        .and_then(|path| path.parent().map(|dir| dir.join("network-profiles.json")))
        .unwrap_or_else(|| config.data_dir.join("network-profiles.json"));
    if let Some((icon, color)) = crate::profiles::active_profile_appearance(&profile_file, &config)
    {
        if let Err(error) = router
            .set_profile_appearance(Some(&icon), Some(&color))
            .await
        {
            tracing::warn!(%error, "宣告本机档案外观失败");
        }
    }
    // PLAT-3：路由层邻居活性超时可配置（高 RTT/丢包或代理链路可调大）。
    router.set_liveness_timeout(config.liveness_timeout());
    // 未入网（idle）启动：安装后尚未创建/加入网络时，节点仍然提供本地控制 API
    // （面板要靠它完成引导），但数据面默认暂停 —— 不对外宣告一个空网络，也不把
    // 「没有网络」伪装成「运行中」。运行态切换由面板的启动/暂停按钮驱动。
    if !config.is_network_configured() {
        router.set_dataplane_enabled(false);
        tracing::info!("节点处于未入网状态：控制 API 可用，数据面暂停（等待创建或加入网络）");
    }
    // F H1：设备准入（按设备凭据 + 密码学吊销）脱离 `local_api_listen` / `config_path` 门控，
    // 紧随 Router 创建即初始化并立即封禁已吊销设备；账本损坏时 fail-closed 暂停数据面。
    let admission_halt = Arc::new(AdmissionHaltState::default());
    let trusted_pk = config
        .trusted_issuer_pubkey
        .as_deref()
        .and_then(crate::config::parse_issuer_pubkey_hex);
    if config.trusted_issuer_pubkey.is_some() && trusted_pk.is_none() {
        // 显式配置了锚点但 hex 非法：绝不回退为自签（否则攻击者改坏配置即可伪造签发者）。
        admission_halt
            .admission_fail_closed
            .store(true, Ordering::SeqCst);
        tracing::error!("trusted_issuer_pubkey 配置非法：准入进入 fail-closed，数据面保持关闭");
    }
    let admission_build: anyhow::Result<crate::device_admission::DeviceAdmission> = match trusted_pk
    {
        Some(pk) => {
            crate::device_admission::DeviceAdmission::new_trusting(&config.data_dir, network_id, pk)
        }
        None if config.trusted_issuer_pubkey.is_some() => {
            crate::device_admission::DeviceAdmission::new_unloaded(
                &config.data_dir,
                network_id,
                Some([0u8; 32]),
            )
        }
        None => {
            crate::device_admission::DeviceAdmission::new_self_issued(&config.data_dir, network_id)
        }
    };
    let admission = match admission_build {
        Ok(adm) => Arc::new(adm),
        Err(e) => {
            admission_halt
                .admission_fail_closed
                .store(true, Ordering::SeqCst);
            tracing::error!(error = %e, "设备准入账本加载/验签失败（fail-closed）：已暂停数据面");
            Arc::new(
                crate::device_admission::DeviceAdmission::new_unloaded(
                    &config.data_dir,
                    network_id,
                    trusted_pk,
                )
                .context("设备准入 fail-closed 兜底初始化失败")?,
            )
        }
    };
    for id in admission.revoked_peers() {
        router.block_peer(id);
    }
    if !config.is_network_configured() || admission_halt.is_halted() {
        router.set_dataplane_enabled(false);
    }
    let dyn_routes = Arc::new(FileDynRouteStore::new(&config.data_dir, router.clone()));
    if let Err(err) = dyn_routes.restore() {
        tracing::error!(error = %err, "手工路由未恢复；保留原文件，自动学习路由继续工作");
    }

    // Core → 插件：链路表是 peer 上下线的真实来源。按固定周期比较快照，
    // 只对跃迁投递；链路被活性超时/手动摘除都会产生 `peer.down`。
    {
        TaskGuard::new("link-events", task_health.clone()).spawn({
            let router = router.clone();
            let sink = plugin_sink.clone();
            let log = event_log.clone();
            move || {
                let router = router.clone();
                let sink = sink.clone();
                let log = log.clone();
                async move {
                    let mut tracker = LinkEventTracker::default();
                    let mut tick = tokio::time::interval(Duration::from_secs(1));
                    loop {
                        tick.tick().await;
                        for event in tracker.observe(router.link_ids().await) {
                            // Phase B：同一处跃迁同时进事件时间线（不重复探测）。
                            match &event {
                                plugin_events::PluginEvent::PeerUp { peer_id } => {
                                    log.emit(
                                        mhop_rpc::EventKind::PeerUp,
                                        mhop_rpc::Severity::Info,
                                        Some(peer_id.to_string()),
                                        "邻居链路已建立",
                                        None,
                                    );
                                }
                                plugin_events::PluginEvent::PeerDown { peer_id } => {
                                    log.emit(
                                        mhop_rpc::EventKind::PeerDown,
                                        mhop_rpc::Severity::Warn,
                                        Some(peer_id.to_string()),
                                        "邻居链路已摘除（活性超时或主动断开）",
                                        None,
                                    );
                                }
                                _ => {}
                            }
                            plugin_events::dispatch(&sink, event);
                        }
                    }
                } // async move
            } // factory
        });
    }

    // P5.1 修复：描述符 `seq` 跨重启持久化。
    //
    // 重启后 `seq` 若从 0 重来，邻居 LSDB 里更高 `seq` 的旧描述符会把它当陈旧条目丢弃，
    // 于是「重启后修改的标签/别名/智能体能力宣告」永远不生效（真机 ACL 标签撤销复测暴露）。
    if let Some(floor) = crate::descriptor_seq::load_seq(&config.data_dir) {
        let seq = router
            .seed_local_seq(floor)
            .await
            .context("seed descriptor seq")?;
        tracing::info!(seq, floor, "描述符 seq 已从持久化值起跳");
    }
    {
        // 滚动持久化：seq 变化后 1s 内落盘（原子写），崩溃最多丢一个 tick 的增量。
        TaskGuard::new("descriptor-seq-persist", task_health.clone()).spawn({
            let router = router.clone();
            let dir = config.data_dir.clone();
            move || {
                let router = router.clone();
                let dir = dir.clone();
                async move {
                    let mut last = crate::descriptor_seq::load_seq(&dir).unwrap_or(0);
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
                    loop {
                        tick.tick().await;
                        let seq = router.local_descriptor_seq().await;
                        if seq != last && crate::descriptor_seq::save_seq(&dir, seq) {
                            last = seq;
                        }
                    }
                } // async move
            } // factory
        });
    }
    // 未创建/未加入网络时不把默认模板里的占位 virtual_ipv4/virtual_ipv6 写进路由与描述符：
    // 那不是活动网络地址，暴露给拓扑/对端会显示成“已分配的假 IP”。
    let network_configured = config.is_network_configured();
    let v4 = network_configured
        .then_some(config.virtual_ipv4)
        .flatten()
        .and_then(|n| match n {
            ipnet::IpNet::V4(v) => Some(v.addr()),
            _ => None,
        });
    let v6 = network_configured
        .then_some(config.virtual_ipv6)
        .flatten()
        .and_then(|n| match n {
            ipnet::IpNet::V6(v) => Some(v.addr()),
            _ => None,
        });
    router
        .set_virtual_ips(v4, v6)
        .await
        .context("set virtual ips")?;

    // M5：把本机代理子网写入签名描述符，经 Gossip 全网同步后其他节点按 LPM 路由到本网关。
    if !config.advertise_subnets.is_empty() {
        router
            .advertise_subnets(config.advertise_subnets.clone())
            .await
            .context("advertise subnets")?;
    }

    // P5.1：本机标签写入**签名描述符**并全网扩散（ACL 的 `src_tags` 据此匹配）。
    // 留空时描述符与加字段前逐字节一致（混合版本网格不受影响）。
    if !config.tags.is_empty() {
        crate::config::validate_tags(&config.tags).map_err(|e| anyhow::anyhow!(e))?;
        router
            .set_tags(config.tags.clone())
            .await
            .context("set tags")?;
    }

    // Phase 3：仅在显式启用 `peer_relay_enabled` 时宣告 Peer Relay 能力位，
    // 防止普通设备或手机在默认配置下被当作中继耗电耗流量。
    if config.peer_relay_enabled {
        let capacity = if config.peer_relay_max_kbps == 0 {
            mobihop_routing::RelayCapacityTier::Unlimited
        } else if config.peer_relay_max_kbps >= 50_000 {
            mobihop_routing::RelayCapacityTier::High
        } else if config.peer_relay_max_kbps >= 10_000 {
            mobihop_routing::RelayCapacityTier::Medium
        } else {
            mobihop_routing::RelayCapacityTier::Low
        };
        let meta = mobihop_routing::PeerRelayMeta {
            capacity,
            load: mobihop_routing::RelayLoadTier::Idle,
            constrained: cfg!(any(target_os = "android", target_os = "ios")),
        };
        let caps = mobihop_routing::encode_peer_relay_bits(meta);
        router
            .set_capabilities(caps)
            .await
            .context("advertise peer relay capability")?;
        tracing::info!(
            ?capacity,
            max_kbps = config.peer_relay_max_kbps,
            "Peer Relay 能力已宣告"
        );
    }

    // Harmony H1：把本机智能体能力宣告写入签名描述符并全网扩散。
    //
    // B-2：`up` 模式**自动宣告**内置四件套（与 `mcp-bridge` 模式同逻辑），用户不必
    // 手改 TOML 才能让远端看到本机工具；显式写了 `agent_capabilities` 时以配置为准
    // （显式给空 `exposed_tools` = 明确不对外宣告）。
    //
    // B-1：发布前把 `node_alias` 统一成有效设备名 —— 工具前缀、策略 target 前缀与
    // 设备列表显示名因此永远一致；配置里写了别的别名只记 warning，不阻断启动。
    #[cfg(feature = "agent")]
    {
        let caps = match config.agent_capabilities.clone() {
            Some(mut caps) => {
                if caps.node_alias != self_alias {
                    tracing::warn!(
                        configured = %caps.node_alias,
                        effective = %self_alias,
                        "agent_capabilities.node_alias 与本机有效别名不一致：按有效别名发布（工具前缀与授权策略 target 前缀统一）"
                    );
                    caps.node_alias = self_alias.clone();
                }
                caps
            }
            None => builtin_agent_capability(&self_alias),
        };
        if caps.exposed_tools.is_empty() {
            tracing::info!("本机未对外宣告任何智能体工具（显式配置为空）");
        } else {
            router
                .set_agent_capabilities(Some(caps))
                .await
                .context("advertise agent capabilities")?;
            tracing::info!(alias = %self_alias, "智能体能力宣告已发布（内置工具）");
        }
    }

    // P1.6f：宿主防火墙自检（只读、不阻断启动）。firewalld/ufw 的默认策略会把公网对端发来的
    // 直连包 REJECT/DROP，症状是「中继正常、直连永远不通」；日志里直接给出放行命令，
    // 省掉「先怀疑产品、最后发现是环境」的一整轮排查（真机踩过，见 DEPLOYMENT §11.1）。
    // RD21.21：先自愈程序防火墙规则（指向当前 exe），再自检告警；
    // 规则缺失/指向旧路径时物理网卡直连入站会被默认拦截（真机主控机实证）。
    if !skip_os_net {
        crate::hostfw::ensure_windows_program_rules();
        crate::hostfw::warn_if_blocking(crate::hostfw::detect().as_ref(), local_addr);
    }

    // M4：打洞協调器提前到「监听就绪」之后创建——入站链路发现需要它校验来源。
    // 已知公网邻居（seed + 专用中继）作为 STUN-lite 查询目标与初始中继路径。
    // ISS-P2-09：列表同时暴露为共享句柄（`live_punch_seeds`），配置热加载后
    // `PunchRuntime` 能对新 seed 补发 STUN-lite 查询（反射地址发现跟上新配置）。
    let punch_seeds = punch_targets(&config);
    let live_punch_seeds = Arc::new(StdMutex::new(punch_seeds.clone()));
    let host_snapshot_fn = options.host_snapshot.clone();
    let host_subnets_fn = options.host_subnets.clone();
    let local_candidates = if local_addr.ip().is_unspecified() {
        let tun_name = interface.clone();
        let mesh_cidrs = config.mesh_cidrs();
        let seed_addresses: Vec<_> = punch_seeds.iter().map(|(_, addr)| *addr).collect();
        let snapshot_fn = host_snapshot_fn.clone();
        tokio::task::spawn_blocking(move || {
            let snapshot = snapshot_fn
                .as_ref()
                .map(|f| f())
                .unwrap_or_else(network::host_network_snapshot);
            let preferred = seed_addresses
                .into_iter()
                .filter_map(network::route_source_ip);
            local_host_candidates(local_addr, &snapshot, &tun_name, &mesh_cidrs, preferred)
        })
        .await
        .unwrap_or_else(|_| vec![CandidateAddr::from(local_addr)])
    } else {
        vec![CandidateAddr::from(local_addr)]
    };
    // K8（U-20）：入站地址自检。本地候选 = 本机宣告给对端的地址，出站源地址由内核
    // 路由/源地址选择给出（`UdpSocket::connect` 不发包）。两者跨前缀是最常见的
    // 「对端连不上」原因，K4 真机就是这个形态，当时没有任何提示。
    let self_check = {
        let advertised: Vec<std::net::IpAddr> = local_candidates
            .iter()
            .map(|c| SocketAddr::from(*c).ip())
            .collect();
        let peers: Vec<SocketAddr> = punch_seeds.iter().map(|(_, addr)| *addr).collect();
        let sources = selfcheck::outbound_sources(selfcheck::route_probe_targets(peers));
        // D8-P4：STUN 探测在 Router 装配之后才启动，此处没有本实例的映射结果；
        // 不能读进程级旧状态（多实例下会串到别的实例）。Doctor 会在探测后
        // 用本实例的状态补充映射判断。
        selfcheck::assess(&advertised, sources, None)
    };
    if !self_check.warnings.is_empty() {
        for warning in &self_check.warnings {
            tracing::warn!(state = %self_check.state, "入站地址自检：{warning}");
        }
    } else {
        tracing::info!(
            advertised = ?self_check.advertised,
            outbound = ?self_check.outbound_source,
            "入站地址自检通过"
        );
    }
    let self_check = Arc::new(StdMutex::new(Some(self_check)));

    let mut punch_coordinator =
        PunchCoordinator::new(node_id, local_candidates, punch_runtime::unix_now_ms());
    // P1：对称 NAT 每目的独立外部端口，且顺序分配。这里启用**前向端口喷洒**：
    // 先打 `候选+skip .. 候选+skip+7`，再打原候选，最后打 `候选+skip+8`。
    // 对称×对称时第 k 对映射的外部端口都等于目标端口，逐项对齐；
    // 对称→端口受限锥形时，锥形侧会打到对称侧 `候选+skip+8`，从而通过 APDF。
    //
    // `skip` 的静态起点是 `seeds + relays`，但公共 STUN 也会消耗映射；
    // 实际值由协调器用多 STUN 端口增量估计，并在收到 `PunchAck.observed`
    // 后按 peer 用真实外部端口校准（见 `PunchCoordinator::effective_port_spray_skip`）。
    punch_coordinator.set_port_scan(8);
    punch_coordinator.set_port_spray_skip(u16::try_from(punch_seeds.len()).unwrap_or(u16::MAX));
    for relay in &config.relays {
        punch_coordinator.add_relayed(CandidateAddr::from(relay.addr.socket()));
    }

    // P4.4：端口映射（UPnP / NAT-PMP / PCP）。
    //
    // 失败绝不阻断组网：映射只是「提前拿到稳定公网端口」的优化，打洞/中继仍然兜底。
    // 只有外网地址确实是公网单播时才注入反射候选；双 NAT / CGNAT 下注入私网地址会
    // 把不可达候选发给对端（本机 MiWiFi WAN=192.168.1.3 就是这样）。
    let port_mapping: Option<PortMap> = match config.port_mapping_provider() {
        Ok(crate::portmap::Provider::Off) => None,
        Ok(provider) => {
            let req = crate::portmap::PortMapRequest {
                listen: local_addr,
                provider,
                gateway: config.port_mapping_gateway,
                lease_secs: config.port_mapping_lease_secs(),
            };
            match tokio::time::timeout(
                Duration::from_secs(8),
                tokio::task::spawn_blocking(move || crate::portmap::negotiate(&req)),
            )
            .await
            {
                Ok(Ok(Ok(Some(map)))) => {
                    if map.external_is_public() {
                        let injected =
                            punch_coordinator.add_reflexive(CandidateAddr::from(map.external));
                        tracing::info!(
                            provider = map.provider(),
                            internal = %map.internal,
                            external = %map.external,
                            lease_secs = map.lease_secs,
                            injected,
                            "P4.4 端口映射已建立（公网候选）"
                        );
                    } else if crate::portmap::is_cgnat(map.external.ip()) {
                        // 运营商 CGNAT（RFC 6598 `100.64.0.0/10`）：映射只到「运营商给的那一跳」，
                        // 用户在自己光猫/路由器上再加静态映射也永远收不到入站包
                        //（U-2 现场：光猫 WAN 使用运营商 NAT 池地址）。
                        tracing::warn!(
                            provider = map.provider(),
                            internal = %map.internal,
                            external = %map.external,
                            "P4.4 端口映射已建立，但外网地址是运营商 CGNAT 地址：公网 IPv4 入站不可能生效（在光猫/路由器上再加映射也没用）。出路：① 用 IPv6 直连（对端也有 IPv6 时自动优选）；② 走中继；③ 向运营商申请公网 IPv4（多数地区可免费开通「公网 IP」）。"
                        );
                    } else {
                        tracing::warn!(
                            provider = map.provider(),
                            internal = %map.internal,
                            external = %map.external,
                            "P4.4 端口映射已建立，但外网地址不是公网（双层 NAT），不注入候选；请把映射做在最外层那台设备上（或让内层路由器 DMZ 到本机）"
                        );
                    }
                    Some(map)
                }
                Ok(Ok(Ok(None))) => None,
                Ok(Ok(Err(e))) => {
                    tracing::warn!(error = %e, "P4.4 端口映射失败，继续打洞/中继");
                    None
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "P4.4 端口映射任务异常，继续打洞/中继");
                    None
                }
                Err(_) => {
                    tracing::warn!("P4.4 端口映射超时（8s），继续打洞/中继");
                    None
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "P4.4 port_mapping 配置非法，已禁用");
            None
        }
    };
    // ② 手工声明的公网地址（路由器端口映射 / DMZ / 拨号公网 IP）。
    //
    // 与上面的自动端口映射走**同一个**注入点，但按固定端口注入：外部地址不变，
    // 不需要按 `skip` 展开端口喷洒。自动协商不可用（路由器不支持 UPnP/PCP）时，
    // 这是唯一能在第一轮打洞就拿到稳定公网端口的路径。
    if let Some(addr) = config.public_addr {
        if !supports_udp_candidate_family(local_addr, addr.ip()) {
            tracing::warn!(
                %addr,
                %local_addr,
                "public_addr 与监听 socket 地址族不一致，已跳过注入（IPv6 需 listen = \"[::]:<port>\"）"
            );
        } else {
            let injected = punch_coordinator.add_static_reflexive(CandidateAddr::from(addr));
            tracing::info!(
                %addr,
                injected,
                "public_addr 已注入固定公网候选（不参与端口喷洒）"
            );
        }
    }
    let punch = Arc::new(StdMutex::new(punch_coordinator));

    // Phase C：传输策略状态（阈值 + 每邻居档位 + 路径切换记录）。节点每 tick 写入，
    // 控制 API `/api/v1/transport/policy` 读取；调参经代次反馈到降级控制器。
    //
    // P2-4：提前到链路清理回调之前创建，让“直连失效回落中继”与传输档位写进同一份快照。
    let policy_state = mhop_rpc::PolicyState::new();

    // 链路失效时清理 UdpHub 的地址条目：对端重新上线后的首帧必须能再次触发入站发现，
    // 否则会形成「启动期互等」死锁（真机 2 节点启动实测发现）。
    {
        // 弱引用：回调本身存放在 `Router::Inner` 里，捕获 `Router`/`UdpHub` 的强引用
        // 会让 `Inner` 自己引用自己，最后一个 Router 句柄丢弃后仍不析构；
        // D8-P4 多实例热重启表现为旧 UDP 端口一直被占用（`bind udp hub` 失败）。
        let hub = Arc::downgrade(&hub);
        let decisions = policy_state.clone();
        let router_for_fallback = router.downgrade();
        let log = event_log.clone();
        // P1.5b：直连链路被按链路活性摘除时，立即挂回中继腿（否则摘除即刻断流）。
        let relay_fallback: Option<SocketAddr> = config.relays.first().map(|r| r.addr.socket());
        // K12（U-28）：**配置里声明过的对端**（seed / 中继）允许在没有描述符时也建中继腿。
        //
        // 旧实现要求 `router.descriptor(peer).is_some()`，而描述符只能由**对端发来的帧**学到；
        // 当直连腿「配了但一直不通」时（防火墙挡掉、对端不在、地址轮换），唯一通道就是那条
        // 死掉的直连腿 ⇒ 没有描述符 → 不建中继腿 → 帧过不去 → 永远拿不到描述符（K11 死锁）。
        // 配置 seed 自带 `node_id + identity_pubkey`，身份仍由 E2E Noise 校验（pinning），
        // 因此这里放行不会放宽任何认证边界。
        let configured_peers: Arc<HashSet<NodeId>> = Arc::new(
            config
                .seeds
                .iter()
                .filter_map(|seed| parse_node_id(&seed.node_id).ok())
                .chain(
                    config
                        .relays
                        .iter()
                        .filter_map(|relay| parse_node_id(&relay.node_id).ok()),
                )
                .collect(),
        );
        let configured_peers_for_cleanup = configured_peers.clone();
        router.set_link_cleanup(Arc::new(move |peer, addr| {
            let Some(hub) = hub.upgrade() else { return };
            let Some(router) = router_for_fallback.upgrade() else {
                return;
            };
            let configured_peers = configured_peers_for_cleanup.clone();
            let decisions = decisions.clone();
            let log = log.clone();
            tokio::spawn(async move {
                hub.forget(addr).await;
                // P1.5b：双入口链路的出口自愈（直连静默 2s 即走中继），
                // 中继腿还在就不要重建链路 —— 重建会关闭旧通道并引发抖动环。
                if hub.has_relay_leg(peer).await {
                    decisions.record_path_decision(mhop_rpc::PathDecision {
                        at_ms: punch_runtime::unix_now_ms(),
                        peer: peer.to_string(),
                        from: "direct".into(),
                        to: "relay".into(),
                        code: "direct_egress_fallback".into(),
                        detail: "直连入口失效：出口已回落中继（双入口链路保留）".into(),
                        evidence: mhop_rpc::PathEvidence {
                            relay: relay_fallback.map(|r| r.to_string()),
                            addr: Some(addr.to_string()),
                            dual_entry: Some(true),
                            ..Default::default()
                        },
                    });
                    tracing::info!(%peer, "直连入口失效：出口已回落中继（链路保留）");
                    return;
                }
                let Some(relay) = relay_fallback else { return };
                if addr == relay || router.has_link(peer).await {
                    return;
                }
                let has_descriptor = router.descriptor(peer).await.is_some();
                let configured_peer = configured_peers.contains(&peer);
                if !may_fallback_to_relay(has_descriptor, configured_peer) {
                    tracing::debug!(%peer, "无描述符且非配置对端，跳过中继回退");
                    return;
                }
                let link = hub.link_relayed_via(peer, relay).await;
                match router.try_add_link(peer, Arc::new(link)).await {
                    Ok(false) => {}
                    Ok(true) => {
                        decisions.record_path_decision(mhop_rpc::PathDecision {
                            at_ms: punch_runtime::unix_now_ms(),
                            peer: peer.to_string(),
                            from: "direct".into(),
                            to: "relay".into(),
                            code: "direct_link_lost".into(),
                            detail: "直连失效：已回退中继腿".into(),
                            evidence: mhop_rpc::PathEvidence {
                                relay: Some(relay.to_string()),
                                addr: Some(addr.to_string()),
                                has_descriptor: Some(has_descriptor),
                                configured_peer: Some(configured_peer),
                                dual_entry: Some(false),
                                ..Default::default()
                            },
                        });
                        // K13：这里**不做** `mark_link_sticky`（K12 曾加过，A/B 实测多余）。
                        //
                        // K12 时观察到「回退腿 30 s 后被活性摘除」，以为是腿自身的问题；
                        // K13 查明那是测试环境把中继→A 的出口一起封死导致的，中继腿一次往返都拿不到，
                        // `last_seen` 自然不刷新。环境修正后 A/B 对照：加不加粘性都是
                        // TCP1 78–79 Mbps / 0 拒绝，故回退腿沿用通用活性语义（对端真不可达时
                        // 该摘就摘，不额外留一条永不回收的链路）。
                        log.emit(
                            mhop_rpc::EventKind::RelayHealed,
                            mhop_rpc::Severity::Warn,
                            Some(peer.to_string()),
                            "直连失效：已回退中继腿".to_string(),
                            Some(
                                serde_json::json!({
                                    "relay": relay.to_string(),
                                    "has_descriptor": has_descriptor,
                                    "configured_peer": configured_peer,
                                })
                                .to_string(),
                            ),
                        );
                        tracing::info!(
                            %peer,
                            %relay,
                            has_descriptor,
                            configured_peer,
                            "直连失效：已回退中继腿"
                        );
                    }
                    Err(e) => tracing::warn!(%peer, error = %e, "回退中继腿安装失败"),
                }
            });
        }));
    }

    // ISS-P2-09：`ws_only` 邻居集合改为共享句柄 —— 配置热加载后新声明的
    // `ws_only` seed 会被自愈对账 / UDP 入站 demux / WSS 控制器同步感知。
    //（此前是启动快照，热加载后新增的 ws_only seed 会被 UDP 自愈误建链。）
    let ws_only_peers: Arc<StdMutex<HashSet<NodeId>>> = Arc::new(StdMutex::new(
        config
            .seeds
            .iter()
            .filter(|seed| seed.ws_only)
            .filter_map(|seed| parse_node_id(&seed.node_id).ok())
            .collect(),
    ));

    // Seed 出站链路。
    for seed in &config.seeds {
        let id = parse_node_id(&seed.node_id).map_err(|e| anyhow::anyhow!(e))?;
        // P4.1：`ws_only` 邻居只走 WSS（UDP 被阻断场景），不建 UDP 链路；
        // WSS 控制器会在后台建立链路。
        if seed.ws_only {
            tracing::info!(
                seed = %id,
                ws = seed.ws.as_deref().unwrap_or(""),
                "seed 声明 ws_only：跳过 UDP 建链，仅使用 WSS"
            );
            continue;
        }
        if seed.tcp {
            tracing::info!(
                seed = %id,
                addr = %seed.addr,
                "seed 声明 tcp：跳过 UDP 建链，交由 TCP 传输器连接"
            );
            continue;
        }
        let link = hub.link_to(seed.addr.socket()).await;
        router
            .add_link(id, Arc::new(link))
            .await
            .context("add seed link")?;
        tracing::info!(seed = %id, addr = %seed.addr, "已添加 seed 链路");
    }

    // M6：专用中继作为额外直连邻居接入 UdpHub（与 seed 同纪律）。
    // 中继服务器的准入认证 / 配额 / 限速由 mobihop-relay 提供；节点侧随后经
    // `relay_control_loop` 发送 RelayMgmt Register / Heartbeat 完成注册握手。
    for relay in &config.relays {
        let id = parse_node_id(&relay.node_id).map_err(|e| anyhow::anyhow!(e))?;
        if ws_only_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&id)
        {
            router.mark_link_sticky(id).await;
            continue;
        }
        if relay.tcp {
            router.mark_link_sticky(id).await;
            tracing::info!(
                relay = %id,
                addr = %relay.addr,
                "中继声明 tcp：跳过 UDP 建链，交由 TCP 传输器连接"
            );
            continue;
        }
        // K24 收口：先登记「这是配置中继地址」，再建腿 —— 中继腿登记之前到达的帧
        // （首轮注册 / 中继重启后的第一帧）就不会被误记成 `direct_rx`。
        hub.note_relay_addr(relay.addr.socket());
        // K1（F-2）：中继节点按普通邻居链路接入，但帧由它**代转**，出口必须记
        // `egress_transit` —— 否则「经中继上传」会被统计成「直连上传」
        // （netns 实测：`egress_direct` 386 万 / `egress_relay` 1310）。
        let link = hub.link_to_transit(relay.addr.socket()).await;
        router
            .add_link(id, Arc::new(link))
            .await
            .context("add relay link")?;
        // P2.11 §7：中继链路无业务时天然静默，不能按普通邻居的 2s 活性摘除。
        router.mark_link_sticky(id).await;
        tracing::info!(relay = %id, addr = %relay.addr, "已添加中继链路");
    }

    // P4.1：WSS 传输装配（独立 TCP 端口；TLS 仅伪装层，身份仍由 Noise IKpsk2/E2E 保证）。
    //
    // - `[[ws_listen]]`：加载用户自备证书；只有完成 ADR-0019 的连接才能成为邻居。
    // - `seed.ws`：为邻居记录 WSS 端点；`ws_only` 在后台建链，其余保持 UDP 并由控制器按
    //   P2.7 实测 `measured_loss`/`measured_rtts` 做**降级/回切**（只换 PeerLink，不重建 E2E 会话）。
    let wss_settings = wss::SharedSettings::default();
    wss::install(
        &config,
        &router,
        &hub,
        identity_for_wss,
        &policy_state,
        Some(task_health.clone()),
        wss_settings.clone(),
        event_log.clone(),
    )
    .await?;

    // TCP 监听已在创建 TUN 之前绑定；这里启动入站接受循环。
    if let Some(listener) = tcp_listener_bound {
        let bound = listener.local_addr().ok();
        tracing::info!(addr = ?bound, "节点 TCP 入站监听已就绪（32B 线速分帧，E2E Noise 保护）");
        tokio::spawn(run_node_tcp_accept_loop(listener, router.clone()));
    }

    // N6：Cloudflare 边缘房间。房间号由当前网络凭据派生；配置可在保存后热切换。
    let edge_room = crate::edge_room::EdgeRoomHandle::spawn(router.clone(), node_id, &config);

    // Phase 1：初始化每路径 RFC 8899 DPLPMTUD 管理表与网络代次计数。
    let pmtu_key = mobihop_transport::pmtu::derive_pmtu_probe_key(&network_id, &psk);
    let pmtu_table = std::sync::Arc::new(mobihop_transport::pmtu::PmtuTable::new(
        mobihop_transport::pmtu::PmtuConfig {
            max_mtu: config.mtu,
            ..Default::default()
        },
        pmtu_key,
    ));
    let pmtu_net_gen = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    crate::pmtu_runtime::register(
        node_id,
        &pmtu_table,
        config.pmtu_probe_enabled,
        config.tcp_mss_clamp,
    );
    crate::pmtu_runtime::spawn_probe_loop(
        pmtu_table.clone(),
        node_id,
        hub.clone(),
        router.clone(),
        pmtu_net_gen.clone(),
        config.pmtu_probe_enabled,
    );

    // Phase 2：初始化认证 NAT 重绑定控制器（密钥由 `(network_id, psk)` 派生）。
    let rebind_key = mobihop_transport::rebinding::derive_rebinding_key(&network_id, &psk);
    let rebinding = std::sync::Arc::new(std::sync::Mutex::new(
        mobihop_transport::rebinding::RebindingController::new(rebind_key),
    ));

    // P4.1 修复：WSS 降级期经 UDP socket 直收的探针帧（含 Phase 1 `MPMT` 认证 PMTU 与 Phase 2 `MRBD` NAT 重绑定探针）。
    //
    // 降级后 `forget(对端udp地址)` 拆掉了该地址的 peers 条目，对端的 UDP 探针
    // 落到“未知来源”分支；UdpHub 现在把它们单独上报，这里原路回显并记账 ——
    // 没有这一步，探针丢包恒为 1.0，回切判据永远不满足（真机实测见 OBSERVABILITY §8.3）。
    {
        let router = router.clone();
        let hub = hub.clone();
        let pmtu_table = pmtu_table.clone();
        let rebinding = rebinding.clone();
        let punch = punch.clone();
        let mut probes = hub.observe_probes();
        tokio::spawn(async move {
            while let Some((addr, frame)) = probes.recv().await {
                let Ok((header, payload)) = decode_frame(&frame) else {
                    continue;
                };
                if header.msg_type != MessageType::UdpProbe {
                    continue;
                }
                if crate::punch_runtime::handle_incoming_rebind_probe(
                    &rebinding, node_id, &hub, &punch, addr, header.src, payload,
                )
                .await
                {
                    continue;
                }
                if crate::pmtu_runtime::handle_incoming_probe(
                    &pmtu_table,
                    node_id,
                    &hub,
                    addr,
                    header.src,
                    payload,
                )
                .await
                {
                    continue;
                }
                if let Some(reply) = router
                    .handle_udp_probe_frame(header.src, header.flags.ack_req(), payload)
                    .await
                {
                    if let Err(e) = hub.send_probe_to(addr, reply).await {
                        tracing::debug!(error = %e, %addr, "UDP 探针应答发送失败");
                    }
                }
            }
        });
    }

    // M8：内置 DNS（解析 mesh 内虚拟 IP 名字）。
    // 默认**不启用**；启用后若 `dns_configure_system` 为真，会把系统 DNS 指向
    // 本机解析器，**退出时自动恢复**（避免系统 DNS 指向已不存在的端口）。
    let dns_handle = match config.dns_listen {
        Some(listen) => {
            let handle = crate::dns::DnsHandle::new(crate::dns::DnsConfig {
                listen,
                network_name: config.network_name.clone(),
                configure_system_dns: config.dns_configure_system,
                upstream: config.dns_upstream_config(),
            });
            if let Err(e) = handle.configure_system_dns() {
                tracing::error!(error = %e, "配置系统 DNS 失败（内置 DNS 仍会监听）");
            }
            let socket = tokio::net::UdpSocket::bind(listen)
                .await
                .with_context(|| format!("内置 DNS 监听失败: {listen}"))?;
            tokio::spawn(crate::dns::serve(handle.clone(), socket));
            tracing::info!(%listen, "M8 内置 DNS 已监听（仅解析 mesh 域）");
            plugin_events::dispatch(
                &plugin_sink,
                plugin_events::service_event("dns", node_id, true),
            );
            // 周期性把 LSDB（签名描述符）同步为 DNS 记录。
            {
                let handle = handle.clone();
                let router = router.clone();
                let network_name = config.network_name.clone();
                let primary = config.primary_cidr();
                let mut warned: std::collections::HashSet<mobihop_proto::NodeId> =
                    std::collections::HashSet::new();
                tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
                    loop {
                        ticker.tick().await;
                        let records = router.descriptors().await;
                        // K1：虚拟 IP 落在别的 /24 是对端「在线但 ping 不通」的静默陷阱
                        // （内核只把本机 CIDR 的流量送进 TUN）。逐对端只告警一次，避免刷屏。
                        if let Some(primary) = primary.as_ref() {
                            for (id, ip) in crate::vip::peers_outside_subnet(primary, &records) {
                                if warned.insert(id) {
                                    tracing::warn!(
                                        peer = %id,
                                        peer_virtual_ip = %ip,
                                        local = %primary,
                                        "对端虚拟 IP 不在本机网段内：宿主不会把该地址的流量送进隧道（隧道状态会显示直连，但 ping/数据 0 字节）。同一网络内所有设备必须使用同一虚拟 /24。"
                                    );
                                }
                            }
                        }
                        // P3.2：名字生成（alias / 回退 + 冲突决胜）抽到 dns.rs 纯函数。
                        let mapped =
                            crate::dns::dns_records_from_descriptors(&records, &network_name);
                        handle.sync(mapped);
                    }
                });
            }
            Some(handle)
        }
        None => None,
    };

    // 入站链路发现（按 NodeId 去重）。
    //
    // P1.5：**必须**校验来源地址属于该对端宣告过的直连候选（且非中继）。
    // 此前任何入站帧都会无条件建立直连链路：32B 头里的 `src` 未经验证，
    // 既能让本机把一个 `NodeId` 的流量钉到任意地址（路由投毒 / DoS），
    // 也会让 `PATH=direct` 在打洞验证之前就成立，档位语义失真。
    {
        let router = router.clone();
        let punch = punch.clone();
        let hub = hub.clone();
        let configured_addrs: Vec<SocketAddr> = punch_seeds.iter().map(|(_, a)| *a).collect();
        let ws_only_peers = ws_only_peers.clone();
        let incoming = Arc::new(tokio::sync::Mutex::new(Some(incoming)));
        let _udp_demux_handle = TaskGuard::new("udp-demux", task_health.clone()).spawn(move || {
            let incoming = incoming.clone();
            let router = router.clone();
            let punch = punch.clone();
            let hub = hub.clone();
            let configured_addrs = configured_addrs.clone();
            let ws_only_peers = ws_only_peers.clone();
            async move {
                let rx = incoming.lock().await.take();
                let Some(rx) = rx else {
                    return;
                };
                #[allow(clippy::type_complexity)]
                struct Restore {
                    slot: Arc<
                        tokio::sync::Mutex<
                            Option<
                                mpsc::Receiver<(mobihop_proto::NodeId, mobihop_transport::HubLink)>,
                            >,
                        >,
                    >,
                    rx: Option<mpsc::Receiver<(mobihop_proto::NodeId, mobihop_transport::HubLink)>>,
                }
                impl Drop for Restore {
                    fn drop(&mut self) {
                        if let Some(rx) = self.rx.take() {
                            if let Ok(mut slot) = self.slot.try_lock() {
                                slot.replace(rx);
                            }
                        }
                    }
                }
                let mut guard = Restore {
                    slot: incoming.clone(),
                    rx: Some(rx),
                };
                while let Some((peer, link)) = guard.rx.as_mut().unwrap().recv().await {
                    if ws_only_peers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains(&peer)
                    {
                        continue;
                    }
                    // `PeerLink::peer_addr` 是 trait 方法（返回 Option），不能用固有方法遮蔽。
                    let Some(addr) = mobihop_transport::PeerLink::peer_addr(&link) else {
                        continue;
                    };
                    // P1.5b：已配置的 seed / 中继地址是**可信入口** —— 它们既是中继自身那条链路，
                    // 也是「经中继转发的对端帧」的真实来源；只按打洞候选校验会把中继链路一并挡掉。
                    //
                    // N3 真机修复：邀请加入是**首次接触**，被邀请方不可能先出现在邀请方的
                    // seed / 打洞候选里。对「当前没有活链路」的 peer 放行首帧（首次接触、
                    // 断链重连、换网后只剩旧描述符），由数据面 Noise IK 握手用 PSK 认证；
                    // 已有活链路的 peer 换源仍必须命中候选，避免把在用连接钉到任意地址。
                    let probe_targets = {
                        let pc = punch.lock().unwrap_or_else(|e| e.into_inner());
                        pc.direct_probe_targets(peer)
                    };
                    let has_link = router.has_link(peer).await;
                    let has_descriptor = router.descriptor(peer).await.is_some();
                    let trusted = inbound_candidate_trusted(
                        &configured_addrs,
                        &probe_targets,
                        addr,
                        has_link,
                    );
                    tracing::info!(
                        %peer,
                        %addr,
                        trusted,
                        has_link,
                        has_descriptor,
                        configured = configured_addrs.contains(&addr),
                        probe = probe_targets.contains(&addr),
                        "N3 入站链路判定"
                    );
                    if !trusted {
                        tracing::debug!(
                            %peer,
                            %addr,
                            "入站链路未通过对端候选校验，暂不建链（等待打洞交换候选）"
                        );
                        // 被拒绝的链路不能把 `UdpHub` 的 peers 条目留在那里：
                        // 没人读的有界通道会越积越满，下一次（例如解除拒绝后）
                        // 的首帧会直接落进死通道，再也触发不了入站发现。
                        if router.link_addr(peer).await != Some(addr) {
                            hub.forget(addr).await;
                        }
                        continue;
                    }
                    // P1.5b：已持有该对端的中继腿时，直连地址进入 = 升级为双入口，
                    // 绝不 replace 链路（那会丢掉中继入口，且旧 recv_loop 收尾会再拆一次）。
                    if hub.has_relay_leg(peer).await {
                        if let Some(dual) = hub.upgrade_to_dual(peer, addr).await {
                            if let Err(e) = router.replace_link(peer, Arc::new(dual)).await {
                                tracing::warn!(%peer, error = %e, "双入口链路替换失败");
                            }
                            tracing::info!(%peer, %addr, "直连入口已并入双入口链路");
                        }
                        continue;
                    }
                    match router.try_add_link(peer, Arc::new(link)).await {
                        Ok(true) => tracing::info!(%peer, %addr, "入站链路已建立（候选校验通过）"),
                        Ok(false) => {
                            // 已有链路：只有新地址才丢弃它的死通道；同址重复帧要保留。
                            if router.link_addr(peer).await != Some(addr) {
                                hub.forget(addr).await;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(%peer, error = %e, "入站链路添加失败");
                            if router.link_addr(peer).await != Some(addr) {
                                hub.forget(addr).await;
                            }
                        }
                    }
                } // while
            } // async move
        }); // TaskGuard::spawn
    }

    // Seed 信任锚校验（钉住身份公钥）。**后台执行**，不阻塞启动：
    // 对端离线时等待会白白吃掉 seed_verify_timeout（默认 10s），真机实测足以撞上
    // SCM 的 30s 启动窗口，导致「另一台没开机时服务起不来」——两台机器永远凑不到
    // 一起。身份不符仍在日志里明确报错，且入站链路只接受已配置地址 + PSK 握手通过
    // 的帧，不会因为跳过等待而放宽数据面。
    // 等待上限压到 500ms：对端已在线时描述符已在缓存里（立即通过），离线时不再
    // 白白吃掉 10s（足以撞上 SCM 30s 启动窗口，真机实测）。
    let pin_wait = std::time::Duration::from_millis(500).min(config.seed_verify_timeout());
    for seed in &config.seeds {
        let Some(pin) = &seed.identity_pubkey else {
            continue;
        };
        let id = parse_node_id(&seed.node_id).map_err(|e| anyhow::anyhow!(e))?;
        let expected = match crate::config::parse_hex_array::<32>(pin) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(seed = %id, error = %e, "seed 身份公钥格式非法，跳过校验");
                continue;
            }
        };
        match verify_seed_pin(&router, id, &expected, pin_wait).await {
            Ok(()) => {}
            Err(e) => tracing::warn!(
                seed = %id,
                error = %e,
                "seed 信任锚暂未校验（对端可能离线或身份不符），本机继续运行"
            ),
        }
    }

    // M6 生产接线：Exit Node —— 非 mesh 目的流量经出口节点转发（数据面 resolve_or_exit）。
    router.set_exit_node(config.exit_node_id());
    if let Some(exit) = config.exit_node_id() {
        tracing::info!(exit = %exit, "Exit Node 已启用");
    }

    // M6 生产接线：把本地交付的 0x06 RelayMgmt 帧从数据面分流到节点侧状态机。
    // ISS-P2-08：控制帧走**有界**通道（容量远大于注册/心跳节奏的需求）；
    // 满时数据面丢帧 + 计数，绝不阻塞解密。
    let (control_tx, control_rx) = mpsc::channel::<Bytes>(CONTROL_FRAME_CAP);

    // Harmony H1：Agent RPC 通道。
    //
    // **约定（单向下游）**：[`AgentHandle`] 持有入站通道的投递端；
    // 本函数把 `tx` 交给数据面（解密后投递），调用方保留**接收端** `rx` 自行 `recv()`。
    //
    // tokio 的 channel 是 MPSC 单向的，故「发送端给数据面、接收端留调用方」是正确配对。
    // Harmony H1：Agent RPC 通道。
    //
    // **两条通道**（请求 / 响应）：
    // - `agent_tx`：入站**请求**帧的投递端（被调用方执行工具并回包）；
    // - `agent_responses_tx`：入站**响应**帧的投递端（调用方收取答复）。
    //
    // **端点在所有节点上都启动**（不只在传了 `AgentHandle` 的情况下）——
    // 被调用方通常用普通 `mobihop up` 启动（不传句柄）；若端点缺失，
    // 远端调用会送达但**无人应答** ⇒ 调用方超时（实测踩到）。
    // 迭代 4：普通 `up` 模式下**由节点自己**持有响应接收端，供本地任务调度器使用
    // （桥接进程模式下响应由桥接消费，调度器不重复接管，避免第二个消费者吞帧）。
    let mut agent_responses_rx: Option<mpsc::Receiver<mobihop_dataplane::InboundAgentRpc>> = None;
    #[cfg(feature = "agent")]
    let (agent_tx, agent_responses_tx, agent_requests_rx) = match &agent {
        Some(handle) => (
            Some(handle.tx()),
            Some(handle.responses_tx()),
            handle.take_requests(),
        ),
        None => plain_agent_channels(&mut agent_responses_rx),
    };
    // 最小构建：没有 Agent 句柄，只建普通 `up` 的通道（入站帧被丢弃）。
    #[cfg(not(feature = "agent"))]
    let (agent_tx, agent_responses_tx, agent_requests_rx) =
        plain_agent_channels(&mut agent_responses_rx);
    #[cfg(not(feature = "agent"))]
    let _ = &agent_requests_rx;

    // Phase G2：统一隧道（五类分流）与出口路由装配。
    //
    // 两者独立：`unified_tunnel` 决定是否走五类决策；`exit_capability` 决定本机是否
    // 为别人提供出口。二者都不开时，行为与 M6 完全一致（LPM → Exit Node）。
    let dispatcher = if config.unified_tunnel {
        if let Some(message) = config.proxy_flow_warning() {
            tracing::warn!("{message}");
        }
        let policy = config.dispatch_policy();
        policy
            .validate()
            .map_err(|e| anyhow::anyhow!("统一隧道配置非法: {e}"))?;
        tracing::info!(
            mesh = ?policy.mesh_cidrs,
            authorized_subnets = ?policy.authorized_subnets,
            proxy = ?policy.proxy_cidrs,
            bypass = ?policy.bypass_cidrs,
            exit = ?policy.exit,
            dns = policy.dns_egress.as_str(),
            mtu = policy.mtu,
            mss = policy.mss(),
            "统一隧道分流器已启用"
        );
        Some(std::sync::Arc::new(mobihop_dataplane::Dispatcher::new(
            policy,
        )))
    } else {
        None
    };
    let exit_capability = config.exit_capability();
    let exit_router = if exit_capability == mobihop_dataplane::ExitCapability::Off {
        None
    } else {
        let policy = config.exit_policy();
        let router = std::sync::Arc::new(mobihop_dataplane::ExitNodeRouter::new(policy.clone()));
        router.set_audit(std::sync::Arc::new(crate::tunnel::ExitAuditLog::new(
            &config.data_dir,
        )));
        tracing::info!(
            capability = policy.capability.as_str(),
            fail_mode = policy.fail_mode.as_str(),
            instance = %policy.instance_id,
            "出口节点已启用（授权 / 配额 / fail-closed 由数据面执行）"
        );
        Some(router)
    };

    // 数据面流水线（含 Exit Node 解析与 RelayMgmt 控制帧分流）。
    //
    // Harmony H1：`agent_tx` 把**已解密**的入站 Agent RPC 帧交给 agent crate；
    // `0x07` 帧走同一条 E2E 会话（与 `0x04 Data` 同纪律），中继只见密文。
    // ISS-P2-08：数据面统一走「有界」装配入口 —— control / agent 投递端满时
    // 丢帧 + 计数（`sink_drop_counters`），不阻塞解密流水线，也不无界堆积内存。
    let pmtu_feedback = std::sync::Arc::new(mobihop_dataplane::PmtuFeedbackHandle::new(
        pmtu_table.clone(),
        config.tcp_mss_clamp,
    ));
    let sessions = mobihop_dataplane::engine::spawn_bounded_with_pmtu(
        tun.clone(),
        router.clone(),
        data_rx,
        tunnel,
        network_id,
        psk,
        Some(control_tx),
        agent_tx,
        agent_responses_tx,
        dispatcher
            .as_ref()
            .map(|d| std::sync::Arc::new(mobihop_dataplane::engine::UnifiedTunnel::new(d.clone()))),
        Some(pmtu_feedback),
    );
    // F H1：统一准入守卫与邀请会话账本在数据面会话就绪后立即建立，脱离 HTTP/config_path 门控。
    let admission_guard = Arc::new(crate::admission_guard::PeerAdmissionGuard::new(
        admission.clone(),
        router.clone(),
        sessions.clone(),
    ));
    admission_guard.enforce_all().await;
    let invite_sessions = Arc::new(crate::invite_sessions::InviteSessionStore::new(
        &config.data_dir,
    ));
    let restored_invite_blocks = admission_guard.sync_invite_blocks(&invite_sessions);
    if restored_invite_blocks > 0 {
        tracing::info!(
            count = restored_invite_blocks,
            "已恢复邀请访客封禁名单（重启后仍然生效）"
        );
    }
    if !admission.revoked_peers().is_empty() {
        tracing::info!(
            count = admission.revoked_peers().len(),
            version = admission.revocation_version(),
            "已恢复吊销名单（重启后仍然生效）"
        );
    }
    // 本机自签 ACL 控制实例：供 HTTP ACL 接口与切网热加载共用同一实例。
    let local_acl_control = Arc::new(crate::local_acl::LocalAclControl::new(
        sessions.clone(),
        identity_bytes_for_local_acl,
        network_id,
        config.data_dir.clone(),
        config.control_endpoint.is_some(),
        config.acl_ceiling(),
    ));
    // Phase 2：挂接认证入站观察者 —— 仅在 AEAD 解密 + 防重放校验通过后才检查未知源地址提示并挑战迁移。
    {
        let hub = hub.clone();
        let rebinding = rebinding.clone();
        let punch = punch.clone();
        sessions.set_auth_rx_observer(std::sync::Arc::new(move |peer, counter| {
            let Some(observed) = hub.take_unauth_src(peer, counter) else {
                return;
            };
            let current = punch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .direct_addr(peer);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let (nonce, key) = {
                let mut ctrl = rebinding.lock().unwrap_or_else(|e| e.into_inner());
                let nonce = ctrl.on_authenticated_observation(peer, current, observed, now_ms);
                (nonce, *ctrl.key())
            };
            if let Some(nonce) = nonce {
                if let Some(frame) = mobihop_transport::rebinding::encode_rebind_frame(
                    &key,
                    mobihop_transport::rebinding::REBIND_KIND_CHALLENGE,
                    node_id,
                    peer,
                    nonce,
                ) {
                    let hub = hub.clone();
                    tokio::spawn(async move {
                        let _ = hub.send_probe_to(observed, frame).await;
                    });
                }
            }
        }));
    }

    // Phase G2：出口节点的入站准入 —— 目的不在 mesh 的入站包必须授权 + 配额通过
    // 才能写回 TUN（TUN 就是出口节点的出网口）。
    if let Some(exit) = &exit_router {
        sessions.set_inbound_gate(std::sync::Arc::new(mobihop_dataplane::MeshExitGate::new(
            exit.clone(),
            config.mesh_cidrs(),
        )));

        // 代理出口：Linux 上把 mesh 入口的出口流量重定向到代理内核；同时周期探测
        // 代理是否存活 —— 探测失败即 `fail-closed` 断流（默认），不会偷偷直连。
        let policy = exit.policy();
        if policy.capability == mobihop_dataplane::ExitCapability::Proxy {
            if let Some(endpoint) = policy.proxy_endpoint {
                #[cfg(target_os = "linux")]
                match mobihop_dataplane::platform::enable_exit_redirect(
                    &interface,
                    endpoint.port(),
                    &config.mesh_cidrs(),
                ) {
                    Ok(()) => {
                        tracing::info!(
                            %endpoint,
                            "出口流量已重定向到代理内核（内核 REDIRECT，规则集随停机清理）"
                        );
                        // 记录到平台状态：kill -9 后下次启动也能删掉这批残留规则。
                        current_state.exit_redirect_interface = Some(interface.clone());
                        if let Err(err) = reconcile::save(&config.data_dir, &current_state) {
                            tracing::warn!(error = %err, "出口重定向状态落盘失败（停机仍会清理）");
                        }
                    }
                    Err(err) => tracing::warn!(
                        error = %err,
                        "出口重定向下发失败：代理模式下将 fail-closed 断流"
                    ),
                }
                #[cfg(not(target_os = "linux"))]
                tracing::warn!(
                    %endpoint,
                    "出口代理模式的 nft redirect 仅支持 Linux（本机 fail-closed）"
                );

                let exit = exit.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                    loop {
                        tick.tick().await;
                        let healthy = tokio::time::timeout(
                            std::time::Duration::from_millis(800),
                            tokio::net::TcpStream::connect(endpoint),
                        )
                        .await
                        .map(|r| r.is_ok())
                        .unwrap_or(false);
                        exit.set_proxy_healthy(healthy);
                    }
                });
            }
        }
    }

    // P2.5：user-nat 的 LAN 出口收发循环 —— 读 LAN TUN → NAT44 → 写回物理 LAN / mesh。
    // 与数据面并行运行；TUN 读写失败（进程退出/TUN 销毁）时循环自行结束。
    #[cfg(target_os = "linux")]
    if let Some(lan) = user_nat_lan {
        let mesh = tun.clone();
        tokio::spawn(async move { lan.run(mesh).await });
    }

    // E-8：对端公钥缓存（端点验签用；体检也要读它判断"带证书的调用会不会被拒"）。
    #[cfg(feature = "agent")]
    let agent_peer_keys: Arc<
        StdMutex<std::collections::HashMap<mobihop_proto::NodeId, [u8; 32]>>,
    > = Arc::new(StdMutex::new(std::collections::HashMap::new()));
    // G-3：MCP 桥接器槽提前建好 —— 入站端点的 `tools/schemas` 与控制 API 共用同一份。
    #[cfg(feature = "agent")]
    let bridge_slot: Arc<std::sync::OnceLock<Arc<mobihop_agent::mcp::McpBridge>>> =
        agent.as_ref().map(|h| h.bridge_slot()).unwrap_or_default();

    // Harmony H1：数据面就绪 ⇒ 把运行时上下文填进句柄，调用方（进程内的 MCP 桥接）
    // 由此拿到会话管理器与拓扑视图 —— **跨机智能体调用无需第二条控制路径**。
    //
    // 审计日志也一并共享：被调用方端点与调用方桥接写同一份日志，
    // 控制台（读桥接的 `AuditLog`）才能显示被调用方的真实执行记录。
    //
    // 沙箱句柄也共享：控制台保存沙箱策略后，**入站调用与进程内 MCP 桥的本地
    // 调用同时**按新策略裁决（旧实现桥接器用启动时的固定策略，会出现
    // 「在沙箱页加了目录，本地 fs_read 仍被拒」的口径不一致）。
    #[cfg(feature = "agent")]
    let agent_sandbox =
        mobihop_agent::remote::LiveSandbox::new(crate::config_store::sandbox_policy(&config));
    #[cfg(feature = "agent")]
    if let Some(handle) = &agent {
        handle.publish(AgentContext {
            sessions: sessions.clone(),
            router: router.clone(),
            self_id: node_id,
            audit: agent_audit.clone(),
            sandbox: agent_sandbox.clone(),
        });
    }

    // Harmony H1：**被调用方**的智能体端点 —— 收到远端 `tools/call` 时执行受限工具
    // 并回包（否则跨机调用永远超时：帧送达但无人应答）。
    //
    // **关键**：端点必须在**所有**节点上都启动（不只在传了 `AgentHandle` 的情况下）——
    // 被调用方通常是用普通 `mobihop up` 启动的（不传句柄），若端点缺失，
    // 远端调用会送达但**无人应答** ⇒ 调用方 30s 超时（实测踩到）。
    //
    // 零信任：只有 `config.agent_allowed_callers` 里的来源才被允许调用本机工具
    // （**空列表 = 拒绝一切远端调用**）。
    // 远程开机（WoL）：节点侧服务（本机控制 API 后端 + 0x07 辅助设备服务）。
    // 与主配置隔离，授权数据在 `<data_dir>/wol.json` sidecar。
    let wol = crate::wol::LocalWol::new(
        node_id.to_string(),
        self_alias.clone(),
        &config.data_dir,
        Some(event_log.clone()),
    );
    // 入站端点整块只在 `agent` feature 下编入；块尾返回沙箱句柄供配置热改使用。
    // 授权策略与插件宿主已在 node_id 就绪后加载（C-2，共用同一个队列）。
    #[cfg(feature = "agent")]
    let mesh_gateway_port = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0));
    // Phase 3：把入站远端端点句柄传给插件工具注册器（让远端也能调用插件工具）。
    #[cfg(all(feature = "agent", feature = "plugin-wasm"))]
    let remote_endpoint_for_plugins: Arc<mobihop_agent::remote::RemoteAgentEndpoint>;
    #[cfg(feature = "agent")]
    let (inbound_sandbox, inbound_callers, inbound_builtin_filter): (
        Option<crate::config_store::SandboxHandle>,
        Option<crate::config_store::CallersHandle>,
        Option<BuiltinExposureFilter>,
    ) = {
        let Some(inbound) = agent_requests_rx else {
            return Err(anyhow::anyhow!(
                "智能体入站通道已被取走（每个节点只允许一个智能体端点）"
            ));
        };
        // 本机暴露的工具（与能力宣告一致）。
        let mut registry = mobihop_agent::registry::ToolRegistry::new();
        for tool in &[
            (
                "fs_read",
                "读取授权目录内的文件",
                mobihop_proto::ToolPermission::Read,
            ),
            (
                "fs_write",
                "写入授权目录内的文件",
                mobihop_proto::ToolPermission::Write,
            ),
            (
                "fs_search",
                "在授权目录内检索",
                mobihop_proto::ToolPermission::Read,
            ),
            (
                "shell_exec",
                "在授权目录内执行受限命令",
                mobihop_proto::ToolPermission::Execute,
            ),
        ] {
            registry.register(tool.0, tool.1, tool.2);
        }
        // 沙箱策略（授权目录 + 命令策略）：与进程内 MCP 桥**共用同一份句柄**。
        let policy = crate::config_store::sandbox_policy(&config);
        let _ = &policy;
        // 允许调用本机工具的来源（**空 = 拒绝一切远端调用**）。
        let mut allowed_callers = Vec::new();
        for raw in &config.agent_allowed_callers {
            let id = parse_node_id(raw).map_err(|e| anyhow::anyhow!(e))?;
            allowed_callers.push(id);
        }
        let endpoint = {
            let base = mobihop_agent::remote::RemoteAgentEndpoint::with_sandbox(
                agent_sandbox.clone(),
                registry,
                agent_audit.clone(),
                allowed_callers,
            );
            // 远程开机（WoL）：`wol/*` 走独立授权域（sidecar 登记表 + 允许列表）。
            let base = base.with_wake_host(wol.clone());
            // E-1 / E-2 / Phase R-2：跨设备会话发现、令牌签发与受控 Harness 宿主（有 Host 运行时才接）。
            let base = match &host_runtime {
                Some(runtime) => base
                    .with_session_directory(std::sync::Arc::new(NodeSessionDirectory {
                        runtime: runtime.clone(),
                    }))
                    .with_token_issuer(std::sync::Arc::new(NodeRemoteTokenIssuer {
                        runtime: runtime.clone(),
                    }))
                    .with_harness_host(std::sync::Arc::new(
                        crate::remote_host::NodeHarnessHost::new(
                            runtime.clone(),
                            mesh_gateway_port.clone(),
                        )
                        .with_extra_blocked_ports(config.local_api_listen.map(|a| a.port())),
                    )),
                None => base,
            };
            // E-8：对端公钥缓存 + 证书验签（缺公钥 ⇒ 带证书的调用被拒，不退回自报值）。
            spawn_peer_key_refresh(router.clone(), agent_peer_keys.clone());
            let base = base.with_peer_key_resolver(std::sync::Arc::new(NodePeerKeys {
                cache: agent_peer_keys.clone(),
            }));
            // G-3：按需取回本机工具 schema（`tools/schemas`；不进 gossip 描述符）。
            let base = base.with_tool_schemas(std::sync::Arc::new(NodeToolSchemas {
                bridge: bridge_slot.clone(),
            }));
            // Phase 2：三档信任模式 + 常驻统一审批/租约运行时（即使无策略文件也可挂起审批）。
            let base = base
                .with_trust_state(trust_state.clone())
                .with_approval_runtime(agent_runtime.clone());
            // Phase D（P5.1b）：配置了 `agent-policy.json` 才启用授权策略规则评估；
            // 文件损坏时**失败关闭**（默认拒绝一切），不会静默退化成“全部放行”。
            // 加载已在插件宿主之前完成（同一个 Arc 同时供插件 Host 操作使用）。
            match &agent_authz {
                Some(rt) => base.with_authorization(rt.clone(), self_alias.clone()),
                None => base,
            }
        };
        let endpoint = Arc::new(endpoint);
        // 初始内置工具暴露集合与能力宣告一致：显式关闭 / 空列表时传 `Some(空集)` 全部拦截。
        {
            let is_builtin = |name: &str| {
                crate::config_store::BUILTIN_AGENT_TOOLS
                    .iter()
                    .any(|(b, _, _)| *b == name)
            };
            let initial_builtins: std::collections::HashSet<String> =
                match &config.agent_capabilities {
                    Some(caps) => caps
                        .exposed_tools
                        .iter()
                        .filter(|t| is_builtin(&t.name))
                        .map(|t| t.name.clone())
                        .collect(),
                    None => crate::config_store::BUILTIN_AGENT_TOOLS
                        .iter()
                        .map(|(name, _, _)| (*name).to_string())
                        .collect(),
                };
            endpoint.set_exposed_builtin_tools(Some(initial_builtins));
        }
        let inbound_builtin_filter: Option<BuiltinExposureFilter> = {
            let endpoint = endpoint.clone();
            Some(Arc::new(move |tools| {
                endpoint.set_exposed_builtin_tools(Some(tools));
            }))
        };
        #[cfg(feature = "plugin-wasm")]
        {
            remote_endpoint_for_plugins = endpoint.clone();
        }
        let inbound_sandbox = endpoint.sandbox();
        // B-6：调用方白名单句柄（与沙箱同一份，控制台保存后热生效）。
        let inbound_callers = endpoint.callers();
        let sessions = sessions.clone();
        tokio::spawn(async move {
            mobihop_agent::remote::serve(endpoint, inbound, sessions).await;
        });
        tracing::info!("远端智能体端点已启动（被调用方工具执行 + 回包）");
        plugin_events::dispatch(
            &plugin_sink,
            plugin_events::service_event("agent.remote", node_id, true),
        );
        (
            Some(inbound_sandbox),
            Some(inbound_callers),
            inbound_builtin_filter,
        )
    };
    // 最小构建：没有入站执行器 ⇒ 配置存储不挂沙箱（`sandbox` RPC 返回「不支持」）。
    #[cfg(not(feature = "agent"))]
    let inbound_sandbox: Option<crate::config_store::SandboxHandle> = None;
    #[cfg(not(feature = "agent"))]
    let inbound_callers: Option<crate::config_store::CallersHandle> = None;
    #[cfg(not(feature = "agent"))]
    let inbound_builtin_filter: Option<BuiltinExposureFilter> = None;
    // M6：Path Manager 装配到运行时状态与 RPC。
    // 静态配置的 seed / relay 是 UdpHub 直接邻居，启动时即视为已建立并验证的直连路径；
    // 动态发现的路径仍须 `mark_validated` 后才参与选路（先探测后切换）。
    let mut path_cfg = config.path_config();
    let anti = crate::path::PathConfig::anti_flapping(path_cfg.preference);
    path_cfg.min_dwell_ms = anti.min_dwell_ms;
    path_cfg.confirm_samples = anti.confirm_samples;
    let path_manager = Arc::new(StdMutex::new(PathManager::new(path_cfg)));
    let initial_path_events = {
        let mut pm = path_manager.lock().expect("path manager lock");
        let mut records = Vec::new();
        for seed in &config.seeds {
            if let Ok(id) = parse_node_id(&seed.node_id) {
                pm.on_probe(id, PathId::Direct(id), 0, 0.0);
                pm.mark_validated(id, PathId::Direct(id));
                if let Some(record) = pm.reevaluate(id) {
                    records.push(record);
                }
            }
        }
        for relay in &config.relays {
            if let Ok(id) = parse_node_id(&relay.node_id) {
                pm.on_probe(id, PathId::Direct(id), relay.priority, 0.0);
                pm.mark_validated(id, PathId::Direct(id));
                if let Some(record) = pm.reevaluate(id) {
                    records.push(record);
                }
            }
        }
        records
    };
    for record in &initial_path_events {
        if let Some(event) = plugin_events::path_event(record) {
            plugin_events::dispatch(&plugin_sink, event);
        }
    }

    // 立即应用选路结果，保证注册/心跳帧可送达尚未收敛进 Gossip 表的静态邻居。
    apply_path_overrides(&router, &path_manager).await;

    // M6 生产接线：节点侧 RelayMgmt 注册 / 心跳 / 认证响应处理。
    //
    // P2.2：中继目标带 `blind` 标记 —— 盲中继的 Register 走 room_tag（无令牌），
    // 令牌中继保持原有 `BLAKE3(token)` 摘要形态；两种可混合配置。
    let relay_targets: Vec<(NodeId, SocketAddr, bool)> = config
        .relays
        .iter()
        .filter_map(|r| {
            parse_node_id(&r.node_id)
                .ok()
                .map(|id| (id, r.addr.socket(), r.blind))
        })
        .collect();
    // 中继列表同样可热加载（控制 API 保存后替换；注册循环每轮读取）。
    let live_relays: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>> =
        Arc::new(StdMutex::new(relay_targets.clone()));
    // 中继会话健康共享给自愈任务：命中「链路在但会话已坏」时才强制重建。
    let relay_health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    // A1 修复：数据面 `control_rx` 同时承接 `0x06 RelayMgmt` 与 `0x05 HolePunch`；
    // 按帧类型分流，确保经 CF Edge Room（WSS）或非 UDP 链路送达的打洞信令直通 punch_runtime。
    let (relay_control_tx, relay_control_rx) = mpsc::channel::<Bytes>(CONTROL_FRAME_CAP);
    let (punch_sig_tx, punch_sig_rx) = mpsc::channel::<Bytes>(CONTROL_FRAME_CAP);
    // ADR-0022：设备凭据 / 吊销列表帧的分流通道。
    let (admission_tx, admission_rx) = mpsc::channel::<Bytes>(CONTROL_FRAME_CAP);
    // F H1：入站吊销/凭据处理与审批闸门只 spawn 一次，绝不依赖本地 HTTP 或 config_path 是否开启。
    tokio::spawn(admission_control_loop(
        router.clone(),
        admission_rx,
        admission.clone(),
        node_id,
        admission_guard.clone(),
    ));
    tokio::spawn(approval_gate_loop(
        router.clone(),
        admission.clone(),
        node_id,
        admission_guard.clone(),
    ));
    tokio::spawn(async move {
        let mut control_rx = control_rx;
        while let Some(frame) = control_rx.recv().await {
            let Ok((header, _)) = mobihop_proto::decode_frame(&frame) else {
                continue;
            };
            match header.msg_type {
                MessageType::RelayMgmt => {
                    let _ = relay_control_tx.try_send(frame);
                }
                MessageType::HolePunch => {
                    let _ = punch_sig_tx.try_send(frame);
                }
                MessageType::DeviceCredential | MessageType::Revocation => {
                    let _ = admission_tx.try_send(frame);
                }
                _ => {}
            }
        }
    });
    let repunch_notify = Arc::new(tokio::sync::Notify::new());
    let relay_rtt_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    tokio::spawn(relay_control_loop_with_feedback(
        router.clone(),
        relay_control_rx,
        config.relay_token.clone(),
        live_relays.clone(),
        live_room.clone(),
        node_id,
        relay_health.clone(),
        Some(RelayPunchFeedback {
            coordinator: punch.clone(),
            repunch_notify: repunch_notify.clone(),
            relay_rtt_ms: relay_rtt_ms.clone(),
        }),
    ));
    // N2：`域名:端口` 到达点的后台刷新（字面量地址零开销，直接返回）。
    crate::bootstrap::spawn_refresh_loop(
        config.relays.clone(),
        live_relays.clone(),
        hub.clone(),
        router.clone(),
    );

    // M9/P2：**配置声明的** seed/relay 链路自愈（D1 修复）。
    //
    // 背景：路由层活性超时（2s）会摘除静默邻居，而启动路径只在进程启动时建链，
    // 于是中继重启 / 链路闪断后节点永久掉线，必须重启进程才能恢复（真机实测）。
    // 这里每 [`LINK_HEAL_INTERVAL`] 对账一次：配置里声明但当前**无链路**的直接重建；
    // relay 额外用「连续心跳无应答」判据覆盖「链路还在但会话已死」的情形。
    // 只处理 `[[seeds]]` / `[[relays]]`，**不碰打洞得到的直连链路**。
    {
        // P4.1：`ws_only` 邻居的链路由 WSS 控制器负责重建，不能经 UDP 自愈回填
        // （否则「纯 WSS」会被 D1 自愈偷偷改回 UDP）——自愈只处理 UDP 目标。
        let token_hash = config
            .relay_token
            .as_deref()
            .map(|t| blake3::hash(t.as_bytes()).as_bytes().to_vec());
        let ctx = LinkHealCtx {
            router: router.clone(),
            hub: hub.clone(),
            self_id: node_id,
            relay_token_hash: token_hash,
            relay_room: live_room.clone(),
            health: relay_health.clone(),
            events: event_log.clone(),
        };
        tokio::spawn(configured_link_heal_loop(
            ctx,
            live_seeds.clone(),
            live_relays.clone(),
            ws_only_peers.clone(),
            live_tcp_targets.clone(),
        ));
    }

    // 可选 TCP 出站连接器：为 `seed.tcp` / `relay.tcp` 维护长连接并断线指数退避重连（无配置时零开销）。
    tokio::spawn(run_tcp_outbound_loop(
        router.clone(),
        live_tcp_targets.clone(),
        relay_health.clone(),
    ));

    // P2.7 生产接线：Path Manager 对账 tick —— 把路由层**本机实测** RTT / 丢包率
    // 喂给 `PathManager::apply_real_measurements`（先探测后切换 + 滞回 + 冷却 + 回滚），
    // 再由 `active_paths_map()` → `set_path_overrides()` 保持既有接线。
    // 样本不足（未达 `LOSS_MIN_SAMPLES`）的邻居自动跳过，绝不因一次抖动就切。
    // 只改这一小段；D1 自愈 / blind-relay 接线保持不变。
    //
    // ISS-P0-02：PathManager 是纯逻辑、时间可注入的状态机，生产协程**必须**用单调
    // 时钟推进它（`advance`）。此前两个生产循环都不推进，`now_ms` 恒为 0，切换冷却
    // `0 - 0 < switch_cooldown_ms(1000)` 恒为真 —— 初始选路之后一切「更优路径」升级
    // 永久死锁。现在每 tick 用 tokio 单调时钟的真实流逝推进，测试与生产共用
    // [`path_manager_tick_step`]。
    {
        TaskGuard::new("path-manager-tick", task_health.clone()).spawn({
            let router = router.clone();
            let paths = path_manager.clone();
            let sink = plugin_sink.clone();
            let instance_scope = node_id.to_string();
            move || {
                let router = router.clone();
                let paths = paths.clone();
                let sink = sink.clone();
                let instance_scope = instance_scope.clone();
                async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(1));
                    let mut last_tick = tokio::time::Instant::now();
                    let mut prev_rejected: std::collections::HashMap<NodeId, u64> =
                        std::collections::HashMap::new();
                    loop {
                        tick.tick().await;
                        let elapsed = last_tick.elapsed();
                        last_tick = tokio::time::Instant::now();
                        // 1) 本机统一 QoS 快照（min / ewma / p95 / jitter / loss / age / goodput）。
                        let snapshots = router.link_qos_snapshots().await;
                        let batch_qos: Vec<(NodeId, crate::path::PathQos)> = snapshots
                            .into_iter()
                            .map(|(dst, s)| {
                                (
                                    dst,
                                    crate::path::PathQos {
                                        rtt_min_ms: s.rtt_min_ms,
                                        rtt_ewma_ms: s.rtt_ewma_ms,
                                        rtt_p95_ms: s.rtt_p95_ms,
                                        jitter_ms: s.jitter_ms,
                                        loss_rate: s.loss_rate,
                                        goodput_bps: s.goodput_bps,
                                        samples: s.samples,
                                        age_ms: s.age_ms,
                                    },
                                )
                            })
                            .collect();
                        // 1b) 读取盲中继限速拒绝增量，供拥塞切流闭环消费。
                        let relay_snaps =
                            crate::relay_capacity::snapshots_for_instance(&instance_scope);
                        // 2) 喂进选路状态机（Pareto / 策略偏好 / 防抖 / 故障即时切换）。
                        let mut records = {
                            let mut pm = paths.lock().expect("path manager lock");
                            path_manager_tick_step_qos(&mut pm, elapsed, &batch_qos)
                        };
                        if !relay_snaps.is_empty() {
                            let mut pm = paths.lock().expect("path manager lock");
                            for (relay, limit) in relay_snaps {
                                let prev = prev_rejected
                                    .insert(relay, limit.rejected_packets)
                                    .unwrap_or(limit.rejected_packets);
                                let delta = limit.rejected_packets.saturating_sub(prev);
                                let util = if delta > 0 { 1.0 } else { 0.0 };
                                records.extend(pm.update_relay_capacity(relay, delta, util));
                            }
                        }
                        for rec in records {
                            tracing::info!(reason = rec.reason, "实测 QoS/中继负载触发选路切换");
                            if let Some(event) = plugin_events::path_event(&rec) {
                                plugin_events::dispatch(&sink, event);
                            }
                        }
                        // 3) 保持既有接线：`active_paths_map` → `Router` 覆盖。
                        apply_path_overrides(&router, &paths).await;
                    }
                } // async move
            } // factory
        });
    }

    // M6 生产接线：真实 OS 网络状态采样 → PathManager 重探测 → 重新应用选路。
    {
        TaskGuard::new("network-monitor", task_health.clone()).spawn({
            let router = router.clone();
            let paths = path_manager.clone();
            let sink = plugin_sink.clone();
            let monitor = Arc::new(OsNetworkMonitor::new());
            let punch_coord = punch.clone();
            let punch_notify = repunch_notify.clone();
            let seeds_for_monitor = live_punch_seeds.clone();
            let tun_name_for_monitor = interface.clone();
            let mesh_cidrs_for_monitor = config.mesh_cidrs();
            let snapshot_fn = host_snapshot_fn.clone();
            let pmtu_net_gen = pmtu_net_gen.clone();
            move || {
                let router = router.clone();
                let paths = paths.clone();
                let sink = sink.clone();
                let monitor = monitor.clone();
                let punch_coord = punch_coord.clone();
                let punch_notify = punch_notify.clone();
                let seeds_for_monitor = seeds_for_monitor.clone();
                let tun_name_for_monitor = tun_name_for_monitor.clone();
                let mesh_cidrs_for_monitor = mesh_cidrs_for_monitor.clone();
                let snapshot_fn = snapshot_fn.clone();
                let pmtu_net_gen = pmtu_net_gen.clone();
                async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(2));
                    // ISS-P0-02 / Lead 复核：模型化时钟只由 `path-manager-tick` 推进。
                    // 本循环若也累加 elapsed，两循环会在网络变化时**双算**时间；
                    // 这里只做「事件 → 重探测」，不碰时钟。
                    loop {
                        tick.tick().await;
                        let m = monitor.clone();
                        let snap_provider = snapshot_fn.clone();
                        let events = tokio::task::spawn_blocking(move || match &snap_provider {
                            Some(f) => m.poll_with(f()),
                            None => m.poll(),
                        })
                        .await
                        .unwrap_or_default();
                        if events.is_empty() {
                            continue;
                        }
                        for event in &events {
                            tracing::info!(?event, "检测到网络变化");
                        }
                        // Phase 1：网络接口/地址变化递增代次，促使各路径 DPLPMTUD 复位到保守值并重探。
                        pmtu_net_gen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        // 网络地址/接口变化时刷新本机 Host 候选、清除失败冷却并即时唤醒重打洞。
                        if local_addr.ip().is_unspecified() {
                            let seed_addrs: Vec<SocketAddr> = seeds_for_monitor
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .iter()
                                .map(|(_, addr)| *addr)
                                .collect();
                            let iface = tun_name_for_monitor.clone();
                            let mesh_cidrs = mesh_cidrs_for_monitor.clone();
                            let snap_provider = snapshot_fn.clone();
                            let refreshed = tokio::task::spawn_blocking(move || {
                                let snapshot = snap_provider
                                    .as_ref()
                                    .map(|f| f())
                                    .unwrap_or_else(network::host_network_snapshot);
                                let preferred =
                                    seed_addrs.into_iter().filter_map(network::route_source_ip);
                                local_host_candidates(
                                    local_addr,
                                    &snapshot,
                                    &iface,
                                    &mesh_cidrs,
                                    preferred,
                                )
                            })
                            .await
                            .unwrap_or_default();
                            if !refreshed.is_empty() {
                                let now_ms = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis() as u64)
                                    .unwrap_or(0);
                                let mut pc = punch_coord.lock().unwrap_or_else(|e| e.into_inner());
                                pc.refresh_local_hosts(refreshed);
                                let _ = pc.on_network_change(now_ms);
                            }
                        } else {
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64)
                                .unwrap_or(0);
                            let mut pc = punch_coord.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = pc.on_network_change(now_ms);
                        }
                        punch_notify.notify_one();
                        let (pending, changed) = {
                            let mut pm = paths.lock().expect("path manager lock");
                            let before = pm.switch_count();
                            for event in events {
                                let _ = pm.on_network_change(event);
                            }
                            (
                                pm.reprobe_pending().to_vec(),
                                pm.switch_log()[before..].to_vec(),
                            )
                        };
                        for record in changed {
                            if let Some(event) = plugin_events::path_event(&record) {
                                plugin_events::dispatch(&sink, event);
                            }
                        }
                        // 以真实链路状态与实测样本作为重探测证据：
                        // 仅当目标为非中继直连且具备足够 Ping/Pong 样本与有效 RTT 时才回填，
                        // 避免在无测量数据时伪造 `(0ms, 0%)` 误导选路状态机。
                        let qualities = router.link_qualities().await;
                        let mut direct_candidates = Vec::new();
                        for dst in &pending {
                            if !router.is_relayed_link(*dst).await {
                                if let Some(q) = qualities.get(dst) {
                                    direct_candidates.push((*dst, *q));
                                }
                            }
                        }
                        let results = build_reprobe_results(&pending, &direct_candidates);
                        if !results.is_empty() {
                            let records = {
                                let mut pm = paths.lock().expect("path manager lock");
                                pm.apply_reprobe(&results)
                            };
                            for rec in records {
                                tracing::info!(reason = rec.reason, "网络变化后路径恢复");
                                if let Some(event) = plugin_events::path_event(&rec) {
                                    plugin_events::dispatch(&sink, event);
                                }
                            }
                        }
                        apply_path_overrides(&router, &paths).await;
                    }
                } // async move
            } // factory
        });
    }

    // M4 打洞运行时装配（協调器与 seed 列表已在监听就绪后创建，见上）。
    // ISS-P2-09（node 部分）：seed 列表改为共享句柄，配置热加载后新 seed 的
    // STUN-lite 查询也能跟上（见 `punch_runtime::PunchRuntime::seeds`）。
    let stun_runner = punch_runtime::spawn_with_stun_and_signaling(
        PunchRuntime {
            self_id: node_id,
            hub: hub.clone(),
            router: router.clone(),
            coordinator: punch.clone(),
            seeds: live_punch_seeds.clone(),
            retry_interval: Duration::from_secs(30),
            decisions: Some(policy_state.clone()),
            repunch_notify: Some(repunch_notify.clone()),
            relay_rtt_ms: Some(relay_rtt_ms.clone()),
        },
        punch_runtime::StunStartup {
            servers: config.stun_servers.clone(),
            timeout: config.stun_probe_timeout(),
            probe_filtering: true,
        },
        Some(punch_sig_rx),
    );
    tracing::info!("M4 打洞运行时已装配（STUN-lite / 同步探测 / 直连升级）");

    // P1.5b：**先通后优**的保底腿 —— 有中继时，任何已知且可路由的对端只要缺链路，
    // 就先挂一条经中继的接收腿。否则会出现「有表无链」：转发表认为对端是邻居，
    // 但 `links` 里没有它，连 `PunchRequest` 都发不出去（真机：链路数=1、会话数=0）。
    // P0-5：`src_tags` 的信任根是控制面签名的 `SignedAcl.peer_tags`（管理员分配、控制面背书）；
    // 不再用对端自报的描述符标签喂给 ACL 引擎（自报标签可被任意对端伪造）。

    if let Some(relay_addr) = config.relays.first().map(|r| r.addr.socket()) {
        let relay_ids: Vec<NodeId> = config
            .relays
            .iter()
            .filter_map(|r| parse_node_id(&r.node_id).ok())
            .collect();
        let router = router.clone();
        let hub = hub.clone();
        TaskGuard::new("link-heal", task_health.clone()).spawn({
            let router = router.clone();
            let relay_ids = relay_ids.clone();
            let hub = hub.clone();
            move || {
                let router = router.clone();
                let relay_ids = relay_ids.clone();
                let hub = hub.clone();
                async move {
                    let mut tick = tokio::time::interval(LINK_HEAL_INTERVAL);
                    loop {
                        tick.tick().await;
                        for desc in router.descriptors().await {
                            let peer = desc.node_id;
                            if peer == node_id
                                || relay_ids.contains(&peer)
                                || router.tables().next_hop(peer).is_none()
                                || router.has_link(peer).await
                            {
                                continue;
                            }
                            let link = hub.link_relayed_via(peer, relay_addr).await;
                            match router.add_link(peer, Arc::new(link)).await {
                                Ok(()) => {
                                    tracing::info!(%peer, %relay_addr, "无直连：已挂中继腿（先通）")
                                }
                                Err(e) => tracing::debug!(%peer, error = %e, "中继腿安装失败"),
                            }
                        }
                    }
                } // async move
            } // factory
        });
    }

    // M7：控制面客户端（独立 tokio 任务；数据面绝不等待控制面往返）。
    // 不配置 control_endpoint 则完全不启用，保持 M0–M6 的去中心化 PSK 入网。
    let control = config.control_endpoint.as_ref().map(|endpoint| {
        // 迭代 5：诊断提供者只持有只读句柄（路由器 + 会话），完全不参与数据面路径。
        let diagnostics: std::sync::Arc<dyn control_client::DiagnosticsProvider> =
            std::sync::Arc::new(ControlDiagnostics {
                router: router.clone(),
                sessions: sessions.clone(),
                interface: interface.clone(),
                node_id,
                started: Instant::now(),
            });
        let cfg = ControlClientConfig {
            endpoint: endpoint.clone(),
            data_dir: config.data_dir.clone(),
            network_id,
            heartbeat_interval: config.control_heartbeat(),
            hostname: hostname(),
            os_arch: os_arch(),
            requested_ipv4: config.control_requested_ipv4,
            requested_ipv6: config.control_requested_ipv6,
            // 迭代 5：控制台签发的 enrollment token（未配置则不带该请求头）。
            enrollment_token: config.control_enrollment_token.clone(),
            // 迭代 5：`collect_diagnostics` 远程动作的数据来源（真实路由/会话状态）。
            diagnostics: Some(diagnostics.clone()),
            // P0-1：本机 ACL 授权上限（控制面签名有效 ≠ 本机必须接受该策略）。
            acl_ceiling: config.acl_ceiling(),
            // P0-1：钉扎的控制面签发公钥（未配置则首次接触 TOFU 钉扎并持久化）。
            control_issuer_pubkey: config
                .control_issuer_pubkey
                .as_deref()
                .and_then(crate::config::parse_issuer_pubkey_hex),
        };
        let handle = control_client::spawn(
            cfg,
            mobihop_crypto::identity::IdentityKey::from_bytes(&identity_for_control.to_bytes()),
            sessions.clone(),
        );
        tracing::info!(endpoint = %endpoint, "M7 控制面客户端已启动（独立任务）");
        // P1-5：控制面吊销必须真正驱动本机下线（此前只改内存标志，数据面照常跑）。
        let watch_handle = handle.clone();
        let watch_router = router.clone();
        let watch_sessions = sessions.clone();
        let watch_halt = admission_halt.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            // F H6：持续监视控制面吊销状态而非一次性锁存：吊销期间每轮强制数据面关闭，
            // 控制面解除吊销且本机无其它准入锁定时才恢复数据面。
            let mut was_revoked = false;
            loop {
                tick.tick().await;
                let revoked = watch_handle.snapshot().revoked;
                if revoked {
                    watch_halt.control_revoked.store(true, Ordering::SeqCst);
                    watch_router.set_dataplane_enabled(false);
                    for peer in watch_router.descriptors().await {
                        watch_router.evict(peer.node_id).await;
                        watch_sessions.drop_session(peer.node_id).await;
                    }
                    if !was_revoked {
                        tracing::error!(
                            "控制面已撤销本设备：已暂停数据面并清理全部对端会话（持续监视中）"
                        );
                    }
                } else if was_revoked {
                    watch_halt.control_revoked.store(false, Ordering::SeqCst);
                    if !watch_halt.is_halted() {
                        watch_router.set_dataplane_enabled(true);
                    }
                    tracing::warn!("控制面已解除本设备吊销：准入锁定标记已清除");
                }
                was_revoked = revoked;
            }
        });
        handle
    });

    tracing::info!(
        paths = path_manager
            .lock()
            .expect("path manager lock")
            .active_count(),
        "Path Manager 与生产接线已装配"
    );

    // 本地 RPC。
    let state = Arc::new(RpcState {
        router: router.clone(),
        sessions: sessions.clone(),
        config: config.clone(),
        interface: interface.clone(),
        node_id,
        started: Instant::now(),
        paths: path_manager.clone(),
        control: control.clone(),
        task_health: task_health.clone(),
        live_network_name: Arc::new(StdMutex::new(None)),
        self_check: self_check.clone(),
        path_tier_cache: Arc::new(StdMutex::new(None)),
        relay_name_cache: Arc::new(StdMutex::new(None)),
        edge_room: Some(edge_room.clone()),
        monitor: Arc::new(StdMutex::new(None)),
        stun: stun_runner.status_handle(),
        wss_configured: {
            let settings = wss_settings.clone();
            let listens = !config.ws_listen.is_empty();
            Arc::new(move || listens || settings.snapshot().is_some_and(|e| !e.peers.is_empty()))
        },
    });
    // 云监测台：可选心跳上报（默认关闭），支持配置保存后热启停与周期调整。
    let monitor_manager = crate::monitor::MonitorManager::new(
        &config,
        node_id.to_string(),
        config.node_alias.clone(),
        config.virtual_ipv4.map(|n| n.to_string()),
        state.clone(),
    );
    *state.monitor.lock().unwrap_or_else(|e| e.into_inner()) = Some(monitor_manager.clone());
    let endpoint = rpc::endpoint(&config.data_dir);
    {
        let endpoint = endpoint.clone();
        let down_tx = down_tx.clone();
        let rpc_state = state.clone();
        TaskGuard::new("rpc-serve", task_health.clone()).spawn({
            let endpoint = endpoint.clone();
            let rpc_state = rpc_state.clone();
            let down_tx = down_tx.clone();
            move || {
                let endpoint = endpoint.clone();
                let rpc_state = rpc_state.clone();
                let down_tx = down_tx.clone();
                async move {
                    if let Err(e) = rpc::serve(endpoint, rpc_state, down_tx).await {
                        tracing::error!(error = %e, "RPC 服务退出");
                    }
                } // async move
            } // factory
        });
    }

    // Phase B：本地可观测基座。事件日志即使**不启用控制 API** 也会写盘，
    // 这样 `mobihop diag export` 在节点离线/无控制台时仍能拿到时间线。
    event_log.push(
        mhop_rpc::EventKind::Node,
        mhop_rpc::Severity::Info,
        None,
        format!("节点已启动（接口 {interface}，listen {}）", config.listen),
        Some(serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }).to_string()),
    );

    // M8：本地控制 API（嵌入式 Web 控制台）。默认仅监听回环 + Bearer Token 鉴权。
    // 未配置 `local_api_listen` 时**不启用**（保持最小暴露面）。
    //
    // D8-P3：保留服务任务的 JoinHandle。以前这里拿到句柄就丢弃，任务与节点生命周期
    // 脱钩；单节点靠进程退出兜底看不出来，但多实例热移除时实例已停止而 API 仍在
    // 监听，既泄漏端口又让「实例已移除」与外部观测不一致。停机时必须显式 abort。
    let mut api_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut api_addr: Option<SocketAddr> = None;
    // 停机时显式停止插件 Native Companion：后台任务（开机加载/巡检）持有 ApiState，
    // 不能依赖 ApiState Drop 触发管理器 Drop，否则前台节点/服务停止后插件子进程可能残留。
    #[cfg(feature = "agent")]
    let mut native_handler_shutdown: Option<std::sync::Arc<dyn mhop_rpc::NativeCallHandler>> = None;
    #[cfg(feature = "agent")]
    let mut _mesh_gateway_handle: Option<mhop_rpc::host_mesh::MeshSessionGatewayHandle> = None;
    if let Some(listen) = config.local_api_listen {
        match mhop_rpc::TokenAuth::load_or_generate(&config.data_dir) {
            Ok(auth) => {
                // mhop-rpc.token 的 DACL 已由 `TokenAuth::load_or_generate` 内部的
                // `harden_token_file` 统一收紧，这里不再重复调用 icacls。
                // `RpcState` 实现 `NodeView`，控制 API 只读其状态视图。
                let view: Arc<dyn mhop_rpc::server::NodeView> = state.clone();
                // 远程开机（WoL）：在线状态 / 别名查询与控制 API 后端。
                wol.set_peer_directory(view.clone());
                // P6.1：控制 API 与 MCP 桥接共用同一个后置注入槽。
                // 节点先启动 API，CLI 拿到 AgentContext 后再填充真实桥接器。
                // G-3：与入站端点的 `tools/schemas` 共用同一份槽（`bridge_slot`）。
                #[cfg(feature = "agent")]
                let api_bridge_slot = bridge_slot.clone();
                #[cfg(not(feature = "agent"))]
                let api_bridge_slot = Default::default();
                let api_state =
                    mhop_rpc::ApiState::with_mcp_bridge_slot(view, auth, api_bridge_slot);
                // 远程开机（WoL）控制 API 后端（`/api/v1/wol/*`）。
                api_state.attach_wol(wol.clone());
                if let Some(multi_view) = &multi_view {
                    api_state.attach_multi(multi_view.clone());
                }
                // C-1：Host 会话 / 反代 / 令牌操作写与智能体调用同一份审计（带哈希链）。
                #[cfg(feature = "agent")]
                api_state.attach_audit_log(agent_audit.clone());
                #[cfg(feature = "agent")]
                api_state.attach_audit_export(std::sync::Arc::new(
                    crate::audit_export::NodeAuditExportControl::new(
                        agent_audit.path().to_path_buf(),
                        config.data_dir.join("audit-exports"),
                        Arc::new(mobihop_crypto::identity::IdentityKey::from_bytes(
                            &identity_bytes_for_local_acl,
                        )),
                    ),
                ));
                // A-6 / A-7：控制 API 就绪后把 WS 广播出口交给事件汇聚点。
                #[cfg(feature = "agent")]
                agent_event_sink.attach_ws(api_state.events.clone());
                api_state.attach_stun_control(stun_runner.clone());
                // Phase B：`/api/v1/events` 与 `/metrics` 读**本实例自己的**事件日志。
                api_state.attach_event_log(event_log.clone());
                // D8-P3：多网络实例的 `/metrics` 每条样本带 `instance` 标签；单节点
                // 不标注，输出与旧版本逐字节一致。
                if let Some(scope) = &instance {
                    api_state.attach_instance_scope(scope.clone());
                }
                // P1-5：事件推送出口（Webhook）。配置从 `<data_dir>/observability/
                // webhooks.json` 加载；未配置任何端点时不启动投递循环（零开销）。
                // 每个实例的 data_dir 不同 ⇒ Webhook 队列与配置文件同样按实例隔离。
                let webhook_hub = mhop_rpc::WebhookHub::with_file(&config.data_dir);
                // 无条件挂上：这样用户可以在界面里**新增第一个端点**并立即生效，
                // 而不是必须先手写配置文件再重启节点。投递循环空闲时只做 200ms
                // 轮询（队列为空直接 sleep），不占 CPU。
                event_log.attach_webhook(webhook_hub.clone());
                tokio::spawn(mhop_rpc::webhook::delivery_loop(webhook_hub));
                // Phase C：`/api/v1/transport/policy` 读同一份策略状态。
                api_state.attach_policy(policy_state.clone());
                api_state.attach_dynamic_routes(dyn_routes);
                // Phase D：ACL 模拟器读数据面**已安装**的那份策略（只读）。
                api_state.attach_acl_simulator(std::sync::Arc::new(
                    crate::acl_view::SessionAclView::new(sessions.clone()),
                ));
                // Phase 2：纯 P2P 本机自签 ACL（接控制面后只读 + 本机 Ceiling）。
                api_state.attach_acl_control(local_acl_control.clone());
                // ADR-0022：按设备凭据与定点吊销（脱离 config_path 门控，只要开启本地 API 即挂载）。
                api_state.attach_device_admission(std::sync::Arc::new(
                    crate::device_admission::LocalDeviceAdmission::new(
                        admission.clone(),
                        router.clone(),
                    )
                    .with_sessions(sessions.clone()),
                ));
                // Phase 2：审批队列常驻（统一审批/租约运行时），与远端端点共用同一个实例。
                #[cfg(feature = "agent")]
                {
                    api_state.attach_approvals(std::sync::Arc::new(
                        crate::approvals::LocalApprovalControl::new(agent_runtime.clone())
                            .with_node_id(node_id)
                            // E-5：保存授权策略时原子写回同一个文件并热加载。
                            .with_policy_path(config.data_dir.join(AGENT_POLICY_FILE))
                            .with_policy_configured(agent_policy_configured)
                            .with_audit_log(agent_audit.clone()),
                    ));
                    // Phase 2：三档组网信任模式（热切换 + 写回 node.toml）。
                    let trust_config_path = config_path
                        .clone()
                        .unwrap_or_else(|| config.data_dir.join("node.toml"));
                    api_state.attach_trust_control(std::sync::Arc::new(
                        crate::trust_api::NodeTrustControl::new(
                            trust_state.clone(),
                            trust_config_path,
                        )
                        .with_approval_runtime(agent_runtime.clone())
                        .with_audit_log(agent_audit.clone()),
                    ));
                    // E-5 补：路径始终注入 —— 未启用策略时控制台据此**创建首份策略**。
                    api_state.attach_agent_policy_path(config.data_dir.join(AGENT_POLICY_FILE));
                }
                // Phase G1 + Phase R-2：智能体 Host 端点 + Mesh Session 网关（仅绑定 Mesh 虚拟 IP）。
                #[cfg(feature = "agent")]
                if let Some(runtime) = &host_runtime {
                    api_state.attach_host_runtime(runtime.clone());
                    if let Some(vip) = config.virtual_ipv4.map(|net| net.addr()) {
                        let resolver_router = router.clone();
                        let peer_resolver = std::sync::Arc::new(
                            move |source_ip: std::net::IpAddr| -> Option<String> {
                                resolver_router
                                    .tables()
                                    .resolve_ip(source_ip)
                                    .map(|node_id| node_id.to_string())
                            },
                        );
                        let gw_state = std::sync::Arc::new(
                            mhop_rpc::host_mesh::MeshSessionGatewayState::new(
                                runtime.clone(),
                                Some(agent_audit.clone()),
                                Some(event_log.clone()),
                            )
                            .with_peer_resolver(peer_resolver),
                        );
                        match mhop_rpc::host_mesh::start_mesh_session_gateway(vip, 0, gw_state)
                            .await
                        {
                            Ok(handle) => {
                                mesh_gateway_port
                                    .store(handle.port(), std::sync::atomic::Ordering::Relaxed);
                                tracing::info!(
                                    addr = %handle.addr(),
                                    "Mesh Session 网关已启动（仅绑定 Mesh 虚拟 IP）"
                                );
                                _mesh_gateway_handle = Some(handle);
                            }
                            Err(err) => {
                                tracing::warn!(
                                    error = %err,
                                    "Mesh Session 网关未启动（可能运行在无 TUN 模式，不影响组网）"
                                );
                            }
                        }
                    }
                }
                // Phase 5 前置（D-P2-02）：控制租约看门狗必须由远端 Host 自己跑，
                // 不依赖 UI / 客户端轮询（断网时同样生效）。
                api_state.start_lease_watchdog();
                // Phase G2：统一隧道与出口路由（读的就是数据面正在用的那一份）。
                if dispatcher.is_some() || exit_router.is_some() {
                    api_state.attach_tunnel(std::sync::Arc::new(crate::tunnel::LocalTunnel::new(
                        dispatcher.clone(),
                        exit_router.clone(),
                        live_exit_node.clone(),
                        config.instance_id(),
                    )));
                }
                // P1-3：诊断包导出（文件节与 CLI 共用 `mhop_rpc::collect_files`；
                // 快照节取自同一份 `RpcState`，不上传任何端点）。
                api_state.attach_diag(std::sync::Arc::new(
                    crate::diag_backend::NodeDiagBackend::new(
                        state.clone(),
                        config.data_dir.clone(),
                        config_path.clone(),
                    ),
                ));
                // 迭代 1：配置 API 必须知道启动时实际加载的文件路径，才能做
                // revision 校验、原子写与快照回滚。未从 CLI/service 启动时
                // （测试或库调用）不暴露配置写接口。
                let local_live = std::sync::Arc::new(NodeLiveConfig {
                    hub: hub.clone(),
                    sessions: sessions.clone(),
                    seeds: live_seeds.clone(),
                    relays: live_relays.clone(),
                    tcp_targets: live_tcp_targets.clone(),
                    room: live_room.clone(),
                    network_name: state.live_network_name_handle(),
                    self_id: node_id,
                    wss_settings: wss_settings.clone(),
                    ws_only_peers: ws_only_peers.clone(),
                    punch_seeds: live_punch_seeds.clone(),
                    data_dir: config.data_dir.clone(),
                    edge_room: Some(edge_room.clone()),
                    monitor: Some(monitor_manager.clone()),
                    router: router.clone(),
                    exit_node: live_exit_node.clone(),
                    punch: Some(punch.clone()),
                    admission_halt: Some(admission_halt.clone()),
                    admission: Some(admission.clone()),
                    admission_guard: Some(admission_guard.clone()),
                    local_acl: Some(local_acl_control.clone()),
                });
                if let Some(path) = &config_path {
                    let peers = std::sync::Arc::new(RouterPeers {
                        router: router.clone(),
                    });
                    let mut base_store = crate::config_store::FileConfigStore::new(path)
                        .with_audit_log(&config.data_dir)
                        .with_sandbox(inbound_sandbox)
                        .with_callers(inbound_callers)
                        .with_live_applier(local_live.clone())
                        .with_peer_addresses(peers)
                        .with_invite_sessions(invite_sessions.clone())
                        .with_capabilities(Some(capabilities_applier(
                            std::sync::Arc::new(router.clone()),
                            self_alias.clone(),
                            inbound_builtin_filter.clone(),
                        )))
                        .with_appearance(Some(std::sync::Arc::new({
                            let router = router.clone();
                            move |icon: Option<String>, color: Option<String>| {
                                let router = router.clone();
                                tokio::spawn(async move {
                                    if let Err(error) = router
                                        .set_profile_appearance(icon.as_deref(), color.as_deref())
                                        .await
                                    {
                                        tracing::warn!(%error, "档案外观热更新失败");
                                    }
                                });
                            }
                        })))
                        .with_node_id(node_id);
                    #[cfg(feature = "agent")]
                    {
                        base_store = base_store.with_trust(Some(trust_state.clone()));
                    }
                    if let Some(provider) = host_subnets_fn.clone() {
                        base_store = base_store.with_host_subnets_provider(provider);
                    }
                    let file_store = std::sync::Arc::new(base_store);
                    let store: std::sync::Arc<dyn mhop_rpc::NodeConfigStore> = file_store.clone();
                    api_state.attach_config_store(store.clone());
                    // N3：临时协助的会话账本 + 「只断开这一台」控制面（接入统一守卫）。
                    // DeviceAdmission / PeerAdmissionGuard 已在 HTTP 块外全局唯一初始化，
                    // 吊销循环与审批闸门也已全局唯一 spawn，这里不再重复构造或 spawn。
                    api_state.attach_invite_control(std::sync::Arc::new(
                        crate::invite_control::LocalInviteControl::new(
                            file_store.clone(),
                            invite_sessions.clone(),
                            router.clone(),
                            sessions.clone(),
                            node_id,
                        )
                        .with_admission_guard(admission_guard.clone()),
                    ));
                    // 迭代 3 + Phase 2：网络体检读取同一份配置与数据目录，并接入运行态观测/免重启重打洞钩子；报告保存在 data_dir/doctor。
                    api_state.attach_doctor(crate::doctor::LocalDoctor::with_hooks(
                        std::sync::Arc::new(config.clone()),
                        path.clone(),
                        store,
                        interface.clone(),
                        node_id.to_string(),
                        stun_runner.status_handle(),
                        crate::doctor::DoctorRuntimeHooks {
                            repunch_notify: Some(repunch_notify.clone()),
                            punch: Some(punch.clone()),
                            relay_rtt_ms: Some(relay_rtt_ms.clone()),
                            policy: Some(policy_state.clone()),
                        },
                    ));
                    // Phase 4：中继部署只读视图（重型部署能力已迁移到官方内置插件
                    // com.mobihop.relay-deploy）。只读取 data_dir/relay-secrets/ 的既有
                    // 只读快照供 Gossip 宣告与配置写路径使用；不联网、不写文件。
                    match crate::relay_deploy::RelayDeployer::new(
                        config.data_dir.join("relay-secrets"),
                    ) {
                        Ok(deployer) => {
                            // 启动时向同网对端广播本机脱敏中继摘要（零凭据），避免网内重复部署。
                            let initial_relays = collect_announced_relays(&config, Some(&deployer));
                            if !initial_relays.is_empty() {
                                let router_for_relays = router.clone();
                                tokio::spawn(async move {
                                    let _ = router_for_relays
                                        .set_announced_relays(initial_relays)
                                        .await;
                                });
                            }
                            api_state.attach_relay_deploy(std::sync::Arc::new(deployer));
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "中继部署后端不可用（不影响组网）");
                        }
                    }
                }
                // 迭代 4 / Phase R-2：远端会话控制端后端（`remote-client`，Android 与桌面共享）
                // 与本机 Agent 调度 / MCP 桥接（`agent`，仅桌面端）。
                #[cfg(feature = "remote-client")]
                if let Some(resp_rx) = agent_responses_rx.take() {
                    // A-4：调度器与内建 MCP 桥接共用一个分发器（同一个响应接收端只有一个消费者）。
                    let frame_router = mobihop_agent::transport::FrameRouter::new(resp_rx);
                    // 远程开机（WoL）控制器侧：用同一 0x07 响应分发器调用辅助设备。
                    let wol_transport = mobihop_agent::transport::DataPlaneTransport::with_router(
                        sessions.clone(),
                        frame_router.clone(),
                        node_id,
                    );
                    wol.set_controller(std::sync::Arc::new(crate::wol::TransportWolClient::new(
                        wol_transport,
                    )));
                    let remote_transport =
                        mobihop_agent::transport::DataPlaneTransport::with_router(
                            sessions.clone(),
                            frame_router.clone(),
                            node_id,
                        );
                    let view: std::sync::Arc<dyn mhop_rpc::server::NodeView> = state.clone();
                    api_state.attach_remote_host(std::sync::Arc::new(
                        crate::remote_host::NodeRemoteHostBackend::new(
                            remote_transport,
                            view.clone(),
                            node_id.to_string(),
                        ),
                    ));
                    #[cfg(feature = "agent")]
                    {
                        let transport = mobihop_agent::transport::DataPlaneTransport::with_router(
                            sessions.clone(),
                            frame_router.clone(),
                            node_id,
                        );
                        let caller: std::sync::Arc<dyn crate::agent_schedule::RemoteCall> =
                            std::sync::Arc::new(
                                crate::agent_schedule::DataPlaneRemoteCall::new(transport, view)
                                    // P0-10：按需现签证书（被调方验签后 caller_agent 不可伪造，
                                    // 且不再受启动时静态证书 10 分钟过期影响）。
                                    .with_agent_cert_provider(agent_cert_issuer(
                                        mobihop_crypto::identity::IdentityKey::from_bytes(
                                            &identity_bytes_for_agent_cert,
                                        ),
                                    )),
                            );
                        // B-1：与授权策略 / 能力宣告 / 设备列表**同一个**有效别名。
                        let alias = self_alias.clone();
                        // 出站保护器初始限额与持久化的调度策略对齐，避免重启后回落硬编码默认值。
                        let outbound_guard = {
                            let policy_path = config
                                .data_dir
                                .join(crate::agent_schedule::SCHEDULE_POLICY_FILE);
                            let policy: mhop_rpc::AgentPolicy =
                                std::fs::read_to_string(&policy_path)
                                    .ok()
                                    .and_then(|text| serde_json::from_str(&text).ok())
                                    .unwrap_or_default();
                            let guard = mobihop_agent::outbound_guard::OutboundGuard::with_limits(
                                policy.max_concurrent,
                                policy.rate_limit_per_min,
                                5,
                                Duration::from_secs(30),
                            );
                            guard.update_limits(
                                policy.max_concurrent,
                                policy.rate_limit_per_min,
                                policy.daily_budget,
                            );
                            guard
                        };
                        let control =
                            crate::agent_schedule::NodeAgentControl::new_with_outbound_guard(
                                &config,
                                alias.clone(),
                                node_id.to_string(),
                                caller,
                                agent_audit.clone(),
                                outbound_guard.clone(),
                            );
                        api_state.attach_agent_control(control);
                        // A-4：`up` 模式内建 MCP 桥接器，`/api/v1/agent/mcp` 不再 503；
                        // `mobihop mcp-bridge --config` 探测到本机控制面在线时附着到这里。
                        if api_state.mcp_bridge.get().is_none() {
                            let bridge = builtin_mcp_bridge(
                                &config,
                                &alias,
                                node_id,
                                sessions.clone(),
                                frame_router,
                                agent_audit.clone(),
                                agent_sandbox.clone(),
                            );
                            // Phase 3：MCP 与调度任务共用同一出站保护器。
                            bridge.set_outbound_guard(outbound_guard);
                            // E-8：桥接器按客户端自报的 Agent 名签发短期证书。
                            bridge.set_agent_cert_provider(agent_cert_issuer(
                                mobihop_crypto::identity::IdentityKey::from_bytes(
                                    &identity_bytes_for_agent_cert,
                                ),
                            ));
                            let refresher = bridge.clone();
                            let topo = router.clone();
                            tokio::spawn(async move {
                                loop {
                                    let caps = topo.agent_capabilities().await;
                                    // B-1（D3 渐进）：优先能力宣告里的 node_alias，
                                    // 缺失 / 非法时回退签名描述符的设备名，避免
                                    // 「设备列表看得到、工具前缀却没有」或整节点被静默丢弃。
                                    let descriptors = topo.descriptors().await;
                                    let alias_by_id: std::collections::HashMap<
                                        mobihop_proto::NodeId,
                                        Option<String>,
                                    > = descriptors
                                        .into_iter()
                                        .map(|desc| (desc.node_id, desc.alias))
                                        .collect();
                                    refresher.refresh_remote_nodes(|| {
                                        caps.into_iter()
                                            .filter_map(|(id, mut cap)| {
                                                let fallback = alias_by_id
                                                    .get(&id)
                                                    .and_then(|alias| alias.clone());
                                                let alias =
                                                    mobihop_agent::registry::resolve_remote_alias(
                                                        &cap.node_alias,
                                                        fallback.as_deref(),
                                                    )?;
                                                cap.node_alias = alias.clone();
                                                Some((id.to_string(), alias, cap))
                                            })
                                            .collect()
                                    });
                                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                                }
                            });
                            // E-4：把插件声明的工具接到桥接器 + 能力宣告上。
                            #[cfg(all(feature = "agent", feature = "plugin-wasm"))]
                            if let Some(sink) = plugin_sink.as_ref() {
                                if let Some(host) = sink.wasm_host() {
                                    let registrar = std::sync::Arc::new(
                                        crate::plugin_tools::PluginToolBridge::new(
                                            bridge.clone(),
                                            router.clone(),
                                            host,
                                            alias.clone(),
                                            config.agent_capabilities.clone(),
                                        )
                                        .with_remote_endpoint(Some(
                                            remote_endpoint_for_plugins.clone(),
                                        )),
                                    );
                                    sink.set_tool_registrar(registrar);
                                    tracing::info!("插件工具注册入口已就绪（E-4）");
                                }
                            }
                            let _ = api_state.mcp_bridge.set(bridge);
                        }
                        // F-1：智能体协同一键体检（只读；沙箱 / 白名单读实时视图）。
                        api_state.attach_agent_health(std::sync::Arc::new(
                            crate::agent_health::NodeAgentHealth {
                                config: std::sync::Arc::new(config.clone()),
                                store: api_state.config_store_handle(),
                                router: router.clone(),
                                view: state.clone(),
                                authz: agent_authz.clone(),
                                bridge: api_state.mcp_bridge.clone(),
                                host: host_runtime.clone(),
                                peer_keys: agent_peer_keys.clone(),
                            },
                        ));
                    }
                }
                // 迭代 1：运行状态 / 系统路径 / 服务控制。
                // 始终注入；没有启动配置路径时，重启与安装服务会明确返回“不支持”。
                api_state.attach_system_control(
                    crate::system_control::LocalSystemControl::new(
                        router.clone(),
                        config.clone(),
                        config_path.clone(),
                        down_tx.clone(),
                    )
                    .with_admission_halt(admission_halt.clone()),
                );
                // Phase 6 / B-2：插件中心读写同一 data_dir 下的 PluginStore，生命周期
                // 写操作与 CLI 共用 PluginLifecycle（同一注册表、信任判定与审计）。
                // 接入时顺带做撤销收敛，并每 30s 再收敛一次。
                api_state.attach_plugins(&config.data_dir);
                // Phase 1：接入安装包携带的内置插件目录。它只是发现入口，
                // 安装仍走同一生命周期（哈希/签名/权限复核），且不自动启用。
                match mhop_rpc::BundledCatalog::locate(config.bundled_plugins_dir.as_deref()) {
                    Ok(Some(catalog)) => {
                        tracing::info!(
                            root = %catalog.root().display(),
                            entries = catalog.entries().len(),
                            "内置插件目录已加载"
                        );
                        api_state.attach_bundled_catalog(std::sync::Arc::new(catalog));
                    }
                    Ok(None) => tracing::info!("当前发行未携带内置插件目录"),
                    Err(error) => {
                        tracing::warn!(%error, "内置插件目录不可用（插件中心只显示已安装插件）")
                    }
                }
                // RD5：挂载 Native Companion 管理器，供已启用 native-companion 插件 UI
                // 经 `native.call` 按需调用（带 `native.rpc` 权限门、64K/256K 上限与停用清理）。
                #[cfg(feature = "agent")]
                {
                    struct NodeNativeHandler(mhop_plugin_runtime::NativeCompanionManager);
                    impl mhop_rpc::NativeCallHandler for NodeNativeHandler {
                        fn call_native(
                            &self,
                            plugin_id: &str,
                            tool: &str,
                            arguments: serde_json::Value,
                        ) -> Result<serde_json::Value, mhop_rpc::NativeCallError>
                        {
                            self.0.call(plugin_id, tool, arguments).map_err(|e| {
                                let code = match &e {
                                    mhop_plugin_runtime::RuntimeError::Timeout => "timeout",
                                    mhop_plugin_runtime::RuntimeError::Protocol(_) => {
                                        "companion_protocol"
                                    }
                                    mhop_plugin_runtime::RuntimeError::WrongRuntime { .. } => {
                                        "wrong_runtime"
                                    }
                                    _ => "companion_error",
                                };
                                mhop_rpc::NativeCallError::new(code, e.to_string())
                            })
                        }
                        fn stop_plugin(&self, plugin_id: &str) {
                            self.0.stop_plugin(plugin_id);
                        }
                        fn stop_all(&self) {
                            self.0.stop_all();
                        }
                        fn companion_status(&self, plugin_id: &str) -> u8 {
                            match self.0.status(plugin_id) {
                                mhop_plugin_runtime::CompanionStatus::Running => 1,
                                mhop_plugin_runtime::CompanionStatus::Failed => 2,
                                mhop_plugin_runtime::CompanionStatus::Stopped => 0,
                            }
                        }
                        fn prestart_plugin(
                            &self,
                            plugin_id: &str,
                        ) -> Result<(), mhop_rpc::NativeCallError> {
                            self.0.prestart(plugin_id).map_err(|e| {
                                let code = match &e {
                                    mhop_plugin_runtime::RuntimeError::Timeout => "timeout",
                                    mhop_plugin_runtime::RuntimeError::Protocol(_) => {
                                        "companion_protocol"
                                    }
                                    mhop_plugin_runtime::RuntimeError::WrongRuntime { .. } => {
                                        "wrong_runtime"
                                    }
                                    _ => "companion_error",
                                };
                                mhop_rpc::NativeCallError::new(code, e.to_string())
                            })
                        }
                    }
                    let native_handler: std::sync::Arc<dyn mhop_rpc::NativeCallHandler> =
                        std::sync::Arc::new(NodeNativeHandler(
                            mhop_plugin_runtime::NativeCompanionManager::new(&config.data_dir),
                        ));
                    api_state.attach_native_handler(native_handler.clone());
                    native_handler_shutdown = Some(native_handler.clone());
                    // Phase 2：注入运行时健康（native 状态 + wasm 已加载实例）。
                    api_state.attach_runtime_health(std::sync::Arc::new(NodeRuntimeHealth {
                        native: Some(native_handler),
                        wasm_sink: plugin_sink.clone(),
                    }));
                }
                #[cfg(not(feature = "agent"))]
                {
                    api_state.attach_runtime_health(std::sync::Arc::new(NodeRuntimeHealth {
                        native: None,
                        wasm_sink: plugin_sink.clone(),
                    }));
                }
                match mhop_rpc::serve(api_state, listen).await {
                    Ok((addr, handle)) => {
                        api_task = Some(handle);
                        api_addr = Some(addr);
                        // Token 路径可打印（值不打印）：便于用户取用。
                        tracing::info!(
                            %addr,
                            token_file = %mhop_rpc::TokenAuth::path(&config.data_dir).display(),
                            "M8 本地控制 API 已启动"
                        );
                    }
                    Err(e) => tracing::error!(error = %e, "M8 本地控制 API 启动失败"),
                }
            }
            Err(e) => tracing::error!(error = %e, "M8 本地控制 API Token 初始化失败"),
        }
    }

    #[cfg(target_os = "windows")]
    let mut firewall_setup = if !skip_os_net {
        let mut tasks = tokio::task::JoinSet::new();
        let interface = interface.clone();
        tasks.spawn(async move { platform::configure_windows_tun_firewall(&interface).await });
        tasks
    } else {
        tokio::task::JoinSet::new()
    };
    if let Some(tx) = options.ready_tx.take() {
        let _ = tx.send(NodeReadyInfo {
            node_id,
            udp_addr: local_addr,
            api_addr,
        });
    }
    tracing::info!(%node_id, %interface, rpc = %endpoint, "节点已启动");

    // 等待停机信号。
    tokio::select! {
        _ = external_shutdown => {
            tracing::info!("收到外部停机信号");
            event_log.emit(
                mhop_rpc::EventKind::Node,
                mhop_rpc::Severity::Info,
                None,
                "节点正在停机（外部信号）",
                None,
            );
        }
        _ = down_rx.recv() => {
            tracing::info!("收到 RPC Down 请求");
            event_log.emit(
                mhop_rpc::EventKind::Node,
                mhop_rpc::Severity::Info,
                None,
                "节点正在停机（RPC Down）",
                None,
            );
        }
    }

    // D8-P3：实例停机必须释放自己的控制 API 监听；否则热移除后端口仍被占用，
    // 同一 id 重新添加会因旧监听无法绑定而失败。abort 是安全的：运行未来已经
    // 返回，实例不再需要接受新请求；在途请求由移除方等待退出时已被拒绝或完成。
    if let Some(handle) = api_task.take() {
        handle.abort();
        let _ = handle.await;
        tracing::info!("M8 本地控制 API 已停止");
    }

    #[cfg(target_os = "windows")]
    firewall_setup.shutdown().await;

    // 云监测台：停机前补发一次 `online=false`，让面板立刻显示离线（不等 90 s 超时）。
    monitor_manager.shutdown();

    // Core 服务停止事件：先通知插件，再拆除网络/平台资源。
    plugin_events::dispatch(
        &plugin_sink,
        plugin_events::service_event("agent.remote", node_id, false),
    );
    if dns_handle.is_some() {
        plugin_events::dispatch(
            &plugin_sink,
            plugin_events::service_event("dns", node_id, false),
        );
    }

    // P4.4：停机删除端口映射（租约到期也会自动回收；这里只是尽快释放）。
    if let Some(mapping) = port_mapping {
        let provider = mapping.provider();
        let external = mapping.external;
        match tokio::task::spawn_blocking(move || mapping.remove()).await {
            Ok(Ok(())) => tracing::info!(provider, %external, "P4.4 端口映射已删除"),
            Ok(Err(e)) => tracing::warn!(provider, %external, error = %e, "P4.4 端口映射删除失败"),
            Err(e) => tracing::warn!(provider, %external, error = %e, "P4.4 端口映射删除任务异常"),
        }
    }

    // M5 reconcile：停机清理本次下发的路由 / 网卡 / NAT 规则，删除状态文件。
    if !skip_os_net {
        let report = tokio::task::spawn_blocking({
            let state = current_state.clone();
            move || reconcile::execute(&state)
        })
        .await
        .context("join reconcile shutdown")?;
        for action in &report.actions {
            tracing::info!(%action, "停机 reconcile");
        }
        for error in &report.errors {
            tracing::warn!(%error, "停机 reconcile 失败（best-effort）");
        }
    }
    // M8：退出恢复 —— 撤销对系统 DNS 的修改（避免系统 DNS 指向已不存在的本机端口）。
    if let Some(dns) = &dns_handle {
        dns.restore_system_dns();
        tracing::info!("已恢复系统 DNS 设置");
    }
    if let Some(gw) = gateway {
        let _ = tokio::task::spawn_blocking(move || gw.disable()).await;
    }
    if !skip_os_net {
        let _ = reconcile::clear(&config.data_dir);
    }

    // 清理 Unix socket（Windows 命名管道随任务中止自动关闭）。
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::fs::remove_file(&endpoint);
    }
    // 显式回收插件 Native Companion（远程桌面宿主、文件传输等）并给带 shutdown 工具的
    // Companion 一次收敛机会，确保托盘退出 / 后台服务停止后没有遗留服务进程。
    #[cfg(feature = "agent")]
    if let Some(handler) = native_handler_shutdown.take() {
        match tokio::task::spawn_blocking(move || handler.stop_all()).await {
            Ok(()) => tracing::info!("已停止全部插件 Native Companion 进程"),
            Err(error) => {
                tracing::warn!(%error, "停止插件 Native Companion 任务异常");
            }
        }
    }
    drop(tun);
    tracing::info!(%node_id, "节点已停机");
    Ok(())
}

/// UDP 监听端口顺延时最多尝试的端口号跨度。
///
/// Windows 的 Hyper-V / WinNAT 会按 100 个端口一组保留动态排除段（常见连续
/// 200 个端口，如 51727–51926），旧实现只顺延 100 个端口，配置 51820 时会全部
/// 落在排除段里 → `bind udp hub` 10013 / WSAEACCES → 服务启动失败并反复重启。
const UDP_LISTEN_PORT_SCAN_LIMIT: u16 = 4096;

/// 解析 `netsh interface ipv4|ipv6 show excludedportrange protocol=udp` 输出中的
/// `起始端口 结束端口` 行。表头与 `*` 标记行会被忽略。
#[cfg(any(target_os = "windows", test))]
fn parse_excluded_udp_port_ranges(text: &str) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(a), Some(b)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>()) {
            if start > 0 && end >= start {
                out.push((start, end));
            }
        }
    }
    out
}

/// 读取 Windows 当前被系统保留的指定协议（udp/tcp）端口段；非 Windows 返回空。
fn windows_excluded_port_ranges(protocol: &str) -> Vec<(u16, u16)> {
    #[cfg(target_os = "windows")]
    {
        let netsh = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .map(|r| r.join("System32").join("netsh.exe"))
            .unwrap_or_else(|| std::path::PathBuf::from("netsh.exe"));
        let mut ranges = Vec::new();
        for family in ["ipv4", "ipv6"] {
            if let Ok(output) = std::process::Command::new(&netsh)
                .args(["interface", family, "show", "excludedportrange"])
                .arg(format!("protocol={protocol}"))
                .output()
            {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    ranges.extend(parse_excluded_udp_port_ranges(&text));
                }
            }
        }
        ranges.sort_unstable();
        ranges.dedup();
        ranges
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = protocol;
        Vec::new()
    }
}

/// 读取 Windows 当前被系统保留的 UDP 端口段。
fn windows_excluded_udp_port_ranges() -> Vec<(u16, u16)> {
    windows_excluded_port_ranges("udp")
}

/// 读取 Windows 当前被系统保留的 TCP 端口段。
fn windows_excluded_tcp_port_ranges() -> Vec<(u16, u16)> {
    windows_excluded_port_ranges("tcp")
}

/// 生成 UDP 监听候选地址：主地址 → 回退地址 → 从配置端口向上顺延（跳过系统排除段）。
fn udp_listen_candidates(
    primary: SocketAddr,
    fallback: Option<SocketAddr>,
    excluded: &[(u16, u16)],
) -> Vec<SocketAddr> {
    let mut candidates = vec![primary];
    if let Some(raw) = fallback {
        if raw != primary {
            candidates.push(raw);
        }
    }
    let scan_ip = fallback.unwrap_or(primary).ip();
    let base_port = primary.port();
    for off in 1..=UDP_LISTEN_PORT_SCAN_LIMIT {
        let Some(port) = base_port.checked_add(off) else {
            break;
        };
        if excluded.iter().any(|&(s, e)| port >= s && port <= e) {
            continue;
        }
        let addr = SocketAddr::new(scan_ip, port);
        if !candidates.contains(&addr) {
            candidates.push(addr);
        }
    }
    candidates
}

#[cfg(target_os = "android")]
async fn create_platform_tun(_config: &Config) -> Result<Arc<dyn TunDevice>> {
    bail!("Android 平台必须通过 NodeLaunchOptions::external_tun 注入 VpnService TUN 设备");
}

#[cfg(not(target_os = "android"))]
async fn create_platform_tun(config: &Config) -> Result<Arc<dyn TunDevice>> {
    // Windows：校验并加载本地 Wintun（ADR-0021）。
    #[cfg(target_os = "windows")]
    {
        let dll =
            mobihop_dataplane::wintun::ensure(&config.data_dir).map_err(|e| anyhow::anyhow!(e))?;
        tracing::info!(dll = %dll.display(), "wintun.dll 就绪");
    }

    let base_name = config.interface_name.clone();
    #[cfg(target_os = "macos")]
    let tun = {
        let created = tokio::task::spawn_blocking(|| mobihop_dataplane::UtunDevice::create(None))
            .await
            .context("join utun create")??;
        tracing::info!(
            interface = %created.interface_name(),
            configured = %base_name,
            "utun 已创建（接口名由内核分配，配置里的 interface_name 在 macOS 上仅作参考）"
        );
        created
    };
    #[cfg(not(target_os = "macos"))]
    let tun = {
        let remembered = remembered_tun_name(&config.data_dir);
        let mut tun_name = remembered
            .clone()
            .filter(|name| name != &base_name)
            .unwrap_or_else(|| base_name.clone());
        if let Some(name) = &remembered {
            if name != &base_name {
                tracing::info!(
                    configured = %base_name,
                    remembered = %name,
                    "上次成功使用的 TUN 名与配置不同（坏名字自愈留下的记录），优先沿用"
                );
            }
        }
        let mut renames = 0u32;
        let mut attempt = 0u32;
        loop {
            #[cfg(target_os = "windows")]
            if attempt == 0 && TappersTun::interface_exists(&tun_name) {
                let mut index = 2u32;
                let next = loop {
                    let candidate = format!("{base_name}-{index}");
                    if !TappersTun::interface_exists(&candidate) {
                        break candidate;
                    }
                    index += 1;
                    if index > 64 {
                        break format!("{base_name}-{}", std::process::id());
                    }
                };
                tracing::warn!(
                    stale = %tun_name,
                    next = %next,
                    "检测到同名 TUN 适配器仍被系统登记（多为上次进程未完全释放），跳过阻塞打开，直接使用新名字"
                );
                tun_name = next;
                attempt = 0;
                continue;
            }
            attempt += 1;
            let name = tun_name.clone();
            let result = match tokio::time::timeout(
                Duration::from_secs(TUN_CREATE_TIMEOUT_SECS),
                tokio::task::spawn_blocking(move || TappersTun::create(&name)),
            )
            .await
            {
                Ok(joined) => joined.context("join tun create")?,
                Err(_) => Err(DataPlaneError::Tun(format!(
                    "TUN 创建超时（{TUN_CREATE_TIMEOUT_SECS}s 未返回；上一次实例可能仍持有适配器）"
                ))),
            };
            match result {
                Ok(tun) => break tun,
                Err(e) if is_tun_create_timeout(&e) => {
                    if renames < TUN_MAX_AUTO_RENAMES {
                        renames += 1;
                        let next = next_tun_name(&base_name, &tun_name, renames);
                        tracing::warn!(
                            timed_out = %tun_name,
                            next = %next,
                            "TUN 创建超时，自动改用新适配器名重建（不复用可能被旧实例占住的适配器）"
                        );
                        tun_name = next;
                        attempt = 0;
                        continue;
                    }
                    return Err(e).context(format!(
                        "连续 {} 个 TUN 适配器名创建超时（每个等待 {TUN_CREATE_TIMEOUT_SECS}s）。这通常是上一次异常退出仍持有适配器，或 wintun/网络驱动未就绪：请重启 MobiHop 服务或重启系统；仍失败可在 node.toml 改用另一个 interface_name（例如 `{base_name}-9`）。",
                        renames + 1
                    ));
                }
                Err(e) if is_tun_initialization_state_error(&e) => {
                    if renames < TUN_MAX_AUTO_RENAMES {
                        renames += 1;
                        let next = next_tun_name(&base_name, &tun_name, renames);
                        tracing::warn!(
                            unusable = %tun_name,
                            next = %next,
                            error = %e,
                            "TUN 适配器名处于异常初始化状态，自动改用新名字重建（不删除旧适配器）"
                        );
                        tun_name = next;
                        attempt = 0;
                        continue;
                    }
                    return Err(e).context(format!(
                        "TUN 适配器名 `{tun_name}` 初始化状态异常（ERROR_ALREADY_INITIALIZED / os error 1247，已换名 {renames} 次仍失败）。旧适配器可能仍被上一次会话持有：请确认旧 MobiHop 进程已退出后重启节点，或在 node.toml 改用另一个 interface_name（例如 `{base_name}-9`）。"
                    ));
                }
                Err(e)
                    if attempt < 20
                        && is_transient_tun_error(&e)
                        && !tun_name_poisoned(&e, attempt) =>
                {
                    tracing::warn!(attempt, error = %e, "TUN 尚未就绪，重试");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) if tun_name_poisoned(&e, attempt) => {
                    if renames < TUN_MAX_AUTO_RENAMES {
                        renames += 1;
                        let next = next_tun_name(&base_name, &tun_name, renames);
                        tracing::warn!(
                            poisoned = %tun_name,
                            next = %next,
                            error = %e,
                            "TUN 适配器名已不可用，自动改用新名字重建（不删除旧适配器）"
                        );
                        tun_name = next;
                        attempt = 0;
                        continue;
                    }
                    return Err(e).context(format!(
                        "TUN 适配器名 `{tun_name}` 不可用（系统找不到指定的文件 / os error 2，已重试 {attempt} 次，换名 {renames} 次仍失败）。这通常是上一次异常退出（强制结束进程、手工删除适配器）把名字打进坏状态：请改用另一个 interface_name（例如 `{base_name}-9`）后重启节点，或重启系统。"
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }
    };
    #[cfg(not(target_os = "macos"))]
    let interface = tun.name().to_string();
    #[cfg(not(target_os = "macos"))]
    if interface != base_name {
        remember_tun_name(&config.data_dir, &interface);
    } else {
        clear_remembered_tun_name(&config.data_dir);
    }
    Ok(Arc::new(tun))
}

/// K12（U-28）：「直连腿失效」时**是否允许**回退到中继腿。
///
/// 旧实现无条件要求对端描述符（`router.descriptor(peer).is_some()`），而描述符只能由对端
/// 发来的帧学到；当直连腿「配了但一直不通」时，唯一通道就是那条死掉的腿 ⇒ 死锁（K11 实测）。
///
/// 配置里声明的对端（seed / relay）自带 `node_id + identity_pubkey`，身份仍由 E2E Noise
/// 校验并 pinning，因此允许在没有描述符时先建中继腿；未知对端仍要求描述符。
fn may_fallback_to_relay(has_descriptor: bool, configured_peer: bool) -> bool {
    has_descriptor || configured_peer
}

/// Wintun 在旧适配器/会话刚释放时会返回“设备未就绪”；可按短间隔重试。
/// Windows `WintunCreateAdapter` 返回 `ERROR_FILE_NOT_FOUND (os error 2)` 的两种成因。
///
/// ①**可恢复竞态**：上一个实例刚被结束、适配器还在异步拆除 —— 实测十几秒内自愈。
/// ②**名字被打坏**（U-29）：强制结束进程后再 `Remove-NetAdapter`（或在设备管理器里删适配器）
///   会把该名字打进坏状态：同一份配置持续失败，换一个名字**立即可用**，原名字要数十分钟
///   才自愈。继续重试只会白等（实测重试 19 次 ≈ 5 分钟后仍然失败）。
///
/// 因此给这类错误一个**很短**的重试预算（[`TUN_FILE_NOT_FOUND_ATTEMPTS`]），超出即 fail-fast。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn tun_name_poisoned(err: &DataPlaneError, attempt: u32) -> bool {
    attempt > TUN_FILE_NOT_FOUND_ATTEMPTS && is_file_not_found_tun_error(err)
}

/// 是否是 `os error 2`（文件不存在）类的 TUN 创建失败。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn is_file_not_found_tun_error(err: &DataPlaneError) -> bool {
    match err {
        DataPlaneError::Tun(message) => {
            message.contains("os error 2") || message.contains("系统找不到指定的文件")
        }
        _ => false,
    }
}

/// `os error 2` 允许的重试次数。
///
/// 注意：**每次** `WintunCreateAdapter` 失败本身就要约 15 s（驱动内部超时），所以这里的
/// 预算直接决定「白等多久」。K4 记录的可恢复竞态在十几秒内自愈 ⇒ 2 次重试（≈ 45 s 内
/// 给出结论）足够；名字被污染时不再重试到 19 次（≈ 5 分钟）。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
const TUN_FILE_NOT_FOUND_ATTEMPTS: u32 = 2;

/// U-29：坏名字自愈时最多换几次名字（`-2`、`-3`），之后才 fail-fast。
///
/// 只换名字、**不删除**任何适配器：`WintunDeleteAdapter` 对坏名字本身也可能失败，
/// 而 `Remove-NetAdapter` 正是把名字打坏的原因之一（K13/K14 实测），绝不能在自愈里用。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
const TUN_MAX_AUTO_RENAMES: u32 = 8;

/// 单次 `TUN 创建` 的等待上限。
///
/// 正常创建在真机约 3–5s，但驱动内部对坏名字/刚释放适配器的失败本身就要约
/// 15s；旧值 10s 会在 Wintun 自己返回之前就放弃并启动下一次创建，留下仍在
/// 后台运行的阻塞调用和幽灵适配器（连续换名，启动拖到 20–30s）。设为 20s
/// 足以让驱动先给出真实结果，避免并发创建；service.rs 的 API 等待上限相应放宽。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
const TUN_CREATE_TIMEOUT_SECS: u64 = 20;

/// 自愈换名：`mhk1w` → `mhk1w-2` → `mhk1w-3`（始终基于**配置里的原名**，不叠加后缀）。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn auto_rename_tun_name(base: &str, rename_index: u32) -> String {
    format!("{base}-{}", rename_index + 1)
}

/// 选一个与当前名字不同的新名字。
///
/// `tun_name` 可能已经是上次自愈记住的 `mobihop0-2`；此时从 `renames` 算出的
/// 第一个候选正好等于当前名，直接复用等于原地重试。跳过它，保证每次超时/坏名
/// 都真的换到一个新适配器。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn next_tun_name(base: &str, current: &str, renames: u32) -> String {
    // 当前名可能是 `mobihop0-3`：从它的后缀继续往上，避免退回一个已经失败的旧名字。
    let current_index = current
        .strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|suffix| suffix.parse::<u32>().ok())
        .unwrap_or(0);
    let mut index = renames.max(current_index);
    loop {
        let candidate = auto_rename_tun_name(base, index);
        if candidate != current {
            return candidate;
        }
        index += 1;
    }
}

/// 记录「上次成功用的 TUN 名」的文件（只在名字与配置不同时存在）。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn tun_effective_name_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("tun-effective.txt")
}

/// 读取上次成功使用的 TUN 名（坏名字自愈后沿用，避免每次启动都先撞一次坏名字）。
#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn remembered_tun_name(data_dir: &std::path::Path) -> Option<String> {
    let raw = std::fs::read_to_string(tun_effective_name_path(data_dir)).ok()?;
    let name = raw.trim().to_string();
    (!name.is_empty()).then_some(name)
}

#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn remember_tun_name(data_dir: &std::path::Path, interface: &str) {
    let path = tun_effective_name_path(data_dir);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::write(&path, interface) {
        tracing::warn!(error = %e, path = %path.display(), "记不住自愈后的 TUN 名（下次启动会先撞一次坏名字）");
    }
}

#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn clear_remembered_tun_name(data_dir: &std::path::Path) {
    let path = tun_effective_name_path(data_dir);
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn is_tun_create_timeout(err: &DataPlaneError) -> bool {
    matches!(err, DataPlaneError::Tun(message) if message.contains("TUN 创建超时"))
}

#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn is_tun_initialization_state_error(err: &DataPlaneError) -> bool {
    match err {
        DataPlaneError::Tun(message) => {
            message.contains("os error 1247")
                || message.contains("ERROR_ALREADY_INITIALIZED")
                // 真机复现：存在性探测刚看到名字空闲，WintunCreateAdapter 仍以
                // ERROR_ALREADY_EXISTS（183 / 0x800700B7）返回；旧适配器尚在异步拆除。
                // 与 1247 一样不能原地重试，必须换名。
                || message.contains("os error 183")
                || message.contains("-2147024713")
                || message.contains("ERROR_ALREADY_EXISTS")
                || message.contains("文件已存在")
        }
        _ => false,
    }
}

#[cfg_attr(any(target_os = "macos", target_os = "android"), allow(dead_code))]
fn is_transient_tun_error(err: &DataPlaneError) -> bool {
    match err {
        DataPlaneError::Tun(message) => {
            message.contains("4319")
                || message.contains("not ready")
                || message.contains("未就绪")
                || message.contains("ERROR_DEVICE_NOT_READY")
                // K4：Windows 上「上一个实例刚被结束、适配器还在异步拆除」时，
                // `WintunCreateAdapter` 会返回 os error 2（ERROR_FILE_NOT_FOUND）。
                // 实测同一份配置隔十几秒再起就正常，所以这是可恢复竞态，必须重试
                // （2026-11-25 在真 WAN 实验里因此白白损失了三轮测量）。
                || message.contains("os error 2")
        }
        _ => false,
    }
}

fn local_host_candidates(
    bound: SocketAddr,
    snapshot: &NetworkSnapshot,
    tun_name: &str,
    mesh_cidrs: &[ipnet::IpNet],
    preferred: impl IntoIterator<Item = std::net::IpAddr>,
) -> Vec<CandidateAddr> {
    if !bound.ip().is_unspecified() {
        return vec![CandidateAddr::from(bound)];
    }
    let mut candidates: Vec<_> = network::reachable_interface_ips(snapshot, tun_name, preferred)
        .into_iter()
        .filter(|ip| supports_udp_candidate_family(bound, *ip))
        .filter(|ip| !mesh_cidrs.iter().any(|net| net.contains(ip)))
        .map(|ip| CandidateAddr::from(SocketAddr::new(ip, bound.port())))
        .collect();
    if candidates.is_empty() {
        // 保留占位，使仅有反射候选的节点仍能发起打洞。
        candidates.push(CandidateAddr::from(bound));
    }
    candidates
}

fn supports_udp_candidate_family(bound: SocketAddr, candidate: std::net::IpAddr) -> bool {
    match bound {
        SocketAddr::V4(_) => candidate.is_ipv4(),
        SocketAddr::V6(bound) => bound.ip().is_unspecified() || candidate.is_ipv6(),
    }
}

async fn verify_seed_pin(
    router: &Router,
    id: mobihop_proto::NodeId,
    expected: &[u8; 32],
    timeout: std::time::Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(desc) = router.descriptor(id).await {
            if desc.identity_pubkey == *expected {
                tracing::info!(seed = %id, "seed 信任锚校验通过");
                return Ok(());
            }
            anyhow::bail!("seed {id} 身份公钥与钉住值不符（可能的冒充）");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!(
        "{:?} 内未发现 seed {id} 描述符，无法校验信任锚（对端可能尚未上线；\
         可用 seed_verify_timeout_ms 延长等待）",
        timeout
    );
}

/// 把 Path Manager 的**中继**激活路径映射成 Router 的下一跳覆盖并应用（M6 生产接线）。
///
/// H0-2b：改用 `routing_overrides_with` 而不是 `active_paths_map`。
/// - 直连路径**不下发覆盖**：恒等覆盖（`dst → dst`）会遮蔽 Dijkstra，把真实丢包
///   已经算出来的「改走 2 跳中继」按回直连（§4.1 D-1）；
/// - 以 Router 的链路快照过滤：激活表自己不裁剪，对端消失后覆盖会永久残留（D-2）。
async fn apply_path_overrides(router: &Router, paths: &Arc<StdMutex<PathManager>>) {
    let alive: std::collections::HashSet<NodeId> =
        router.linked_peers().await.into_iter().collect();
    let map = {
        let pm = paths.lock().unwrap_or_else(|e| e.into_inner());
        pm.routing_overrides_with(|dst| alive.contains(&dst))
    };
    router.set_path_overrides(map).await;
}

/// path-manager-tick 的单步逻辑（生产循环与回归测试共用，ISS-P0-02）。
///
/// 先用单调时钟的真实流逝推进 PathManager 的模型化时间（`advance`），再喂
/// 本机实测样本。生产协程此前从不调用 `advance`，`now_ms` 恒为 0，切换冷却
/// `0 < switch_cooldown_ms` 恒为真 —— 初始选路后的升级切换永久死锁。回归测试
/// 在 `tests/p2_7_path_closed_loop.rs` 直接调用本函数，防止生产接线再丟推进。
pub fn path_manager_tick_step(
    pm: &mut PathManager,
    elapsed: Duration,
    batch: &[(NodeId, u32, f64, u32)],
) -> Vec<crate::path::SwitchRecord> {
    pm.advance(elapsed.as_millis() as u64);
    pm.apply_real_measurements(batch, mobihop_routing::router::LOSS_MIN_SAMPLES)
}

/// Phase 3：path-manager-tick 的统一 `PathQos` 单步逻辑。
pub fn path_manager_tick_step_qos(
    pm: &mut PathManager,
    elapsed: Duration,
    batch: &[(NodeId, crate::path::PathQos)],
) -> Vec<crate::path::SwitchRecord> {
    pm.advance(elapsed.as_millis() as u64);
    pm.apply_real_measurements_qos(batch, mobihop_routing::router::LOSS_MIN_SAMPLES)
}

/// 构造一条 `Register`：令牌中继提交 `BLAKE3(token)` 摘要，盲中继携带 `room_tag`。
///
/// 三处调用（启动注册 / 未认证时重注册 / D1 自愈重建后重注册）都走本函数，
/// 保证「自愈路径也必须带 room_tag」这一约束只有一处实现、不会漏。
pub fn relay_register_message(
    node_id: NodeId,
    token_hash: Option<&[u8]>,
    room_tag: Option<[u8; 8]>,
) -> RelayMessage {
    RelayMessage::Register {
        node_id,
        token_hash: token_hash.map(|hash| hash.to_vec()).unwrap_or_default(),
        requested_kbps: 0,
        room_tag,
    }
}

const RELAY_REGISTER_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_CONFIG_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const RELAY_MAX_HEARTBEAT_MS: u64 = 60_000;

struct RelayClientTimer {
    blind: bool,
    room: Option<[u8; 8]>,
    interval: Duration,
    due: tokio::time::Instant,
    sent: bool,
    last_sent_at: Option<tokio::time::Instant>,
}

impl RelayClientTimer {
    fn new(blind: bool, room: Option<[u8; 8]>, now: tokio::time::Instant) -> Self {
        Self {
            blind,
            room,
            interval: RELAY_REGISTER_INTERVAL,
            due: now,
            sent: false,
            last_sent_at: None,
        }
    }
}

/// 中继控制循环与打洞运行时的轻耦合反馈通道：
/// - 将中继在 `AuthAccept`/`Stats` 中回带的 `observed_addr` 注入打洞候选（Zero-RTT 反射）；
/// - 将中继实测 RTT 供打洞动态计算相对同步延迟；
/// - 首次注册成功或外部映射变化时即时唤醒重打洞。
#[derive(Clone)]
struct RelayPunchFeedback {
    coordinator: Arc<StdMutex<PunchCoordinator>>,
    repunch_notify: Arc<tokio::sync::Notify>,
    relay_rtt_ms: Arc<std::sync::atomic::AtomicU64>,
}

/// 节点侧 RelayMgmt 状态机（M6 生产接线）：启动时注册、周期心跳、处理中继响应。
///
/// 令牌原文只在进程内用于计算 `BLAKE3(token)` 摘要，线上只传摘要；不写日志。
/// `control_rx` 由数据面 `spawn_engine_with_control` 分流本地交付的 `0x06` 帧。
///
/// P2.2：`relays` 为 `(NodeId, addr, blind)` 三元组。盲中继不发送令牌摘要、改发
/// `room_tag`；令牌中继行为与 M6 完全一致；两者可混合。
#[cfg_attr(not(test), allow(dead_code))]
async fn relay_control_loop(
    router: Router,
    control_rx: mpsc::Receiver<Bytes>,
    token: Option<String>,
    relays: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>>,
    room_tag: Arc<StdMutex<Option<[u8; 8]>>>,
    self_id: NodeId,
    health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>>,
) {
    relay_control_loop_with_feedback(
        router, control_rx, token, relays, room_tag, self_id, health, None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn relay_control_loop_with_feedback(
    router: Router,
    mut control_rx: mpsc::Receiver<Bytes>,
    token: Option<String>,
    relays: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>>,
    room_tag: Arc<StdMutex<Option<[u8; 8]>>>,
    self_id: NodeId,
    health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>>,
    feedback: Option<RelayPunchFeedback>,
) {
    let token_hash = token
        .as_deref()
        .map(|t| blake3::hash(t.as_bytes()).as_bytes().to_vec());

    let mut timers = HashMap::<NodeId, RelayClientTimer>::new();
    let mut refresh_at = tokio::time::Instant::now();
    let mut seq = 0u64;
    loop {
        let wake_at = timers
            .values()
            .map(|timer| timer.due)
            .fold(refresh_at, |next, due| next.min(due));
        tokio::select! {
            frame = control_rx.recv() => {
                let Some(frame) = frame else { return };
                let Ok((header, payload)) = decode_frame(&frame) else { continue };
                if header.msg_type != MessageType::RelayMgmt || header.dst != self_id {
                    continue;
                }
                let Some(timer) = timers.get_mut(&header.src) else { continue };
                let current = relay_client_targets(&relays, &room_tag);
                if !timer.sent || !current.iter().any(|(id, blind, room)| {
                    *id == header.src && *blind == timer.blind && *room == timer.room
                }) {
                    continue;
                }
                let Ok(msg) = decode_msg::<RelayMessage>(payload) else { continue };
                let effect = {
                    let mut map = health.lock().unwrap_or_else(|e| e.into_inner());
                    let state = map.entry(header.src).or_default();
                    record_relay_reply(state, timer, header.src, self_id, &msg)
                };
                if let Some(fb) = feedback.as_ref() {
                    apply_relay_feedback(fb, header.src, effect);
                }
            }
            _ = tokio::time::sleep_until(wake_at) => {
                let now = tokio::time::Instant::now();
                refresh_at = now + RELAY_CONFIG_REFRESH_INTERVAL;
                let targets = relay_client_targets(&relays, &room_tag);
                timers.retain(|id, _| targets.iter().any(|(target, _, _)| target == id));
                health.lock().unwrap_or_else(|e| e.into_inner())
                    .retain(|id, _| targets.iter().any(|(target, _, _)| target == id));
                for (relay, blind, room) in targets {
                    let timer = timers.entry(relay).or_insert_with(|| RelayClientTimer::new(blind, room, now));
                    let registered = {
                        let mut map = health.lock().unwrap_or_else(|e| e.into_inner());
                        let state = map.entry(relay).or_default();
                        if timer.blind != blind || timer.room != room {
                            *timer = RelayClientTimer::new(blind, room, now);
                            after_relink(state);
                        }
                        if timer.due > now {
                            continue;
                        }
                        if timer.sent {
                            let answered = state.answered;
                            tick_relay_health(state, answered);
                        }
                        state.registered
                    };
                    let msg = if registered {
                        seq = seq.wrapping_add(1);
                        Some(RelayMessage::Heartbeat {
                            node_id: self_id,
                            seq,
                            sent_at_ms: unix_now_ms(),
                        })
                    } else if blind {
                        room.map(|room| relay_register_message(self_id, None, Some(room)))
                    } else {
                        token_hash.as_deref().map(|hash| relay_register_message(self_id, Some(hash), None))
                    };
                    timer.sent = if let Some(msg) = msg {
                        let sent_at = tokio::time::Instant::now();
                        let sent = send_relay_message(&router, relay, self_id, &msg).await;
                        if sent {
                            timer.last_sent_at = Some(sent_at);
                        } else {
                            let mut map = health.lock().unwrap_or_else(|e| e.into_inner());
                            tick_relay_health(map.entry(relay).or_default(), false);
                        }
                        sent
                    } else {
                        false
                    };
                    let interval = if registered { timer.interval } else { RELAY_REGISTER_INTERVAL };
                    timer.due = tokio::time::Instant::now() + interval;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RelayReplyEffect {
    newly_registered: bool,
    observed_addr: Option<CandidateAddr>,
    rtt_ms: Option<u64>,
}

fn apply_relay_feedback(fb: &RelayPunchFeedback, relay: NodeId, effect: RelayReplyEffect) {
    if let Some(rtt) = effect.rtt_ms {
        fb.relay_rtt_ms
            .store(rtt.max(1), std::sync::atomic::Ordering::Relaxed);
    }
    let mut should_wake = effect.newly_registered;
    if let Some(observed) = effect.observed_addr {
        let sock = SocketAddr::from(observed);
        if crate::portmap::is_public_ip(sock.ip()) {
            let (injected, is_new_ip) = {
                let mut pc = fb.coordinator.lock().unwrap_or_else(|e| e.into_inner());
                let is_new_ip = !pc.has_reflexive_ip(sock.ip());
                let added = pc.add_reflexive(observed);
                if added && is_new_ip {
                    pc.reset_non_direct_cooldowns();
                }
                (added, is_new_ip)
            };
            if injected && is_new_ip {
                tracing::info!(
                    %relay,
                    observed = %sock,
                    "中继回传公网观测地址（Zero-RTT 反射），已注入打洞候选"
                );
                should_wake = true;
            }
        }
    }
    if should_wake {
        fb.repunch_notify.notify_one();
    }
}

type RelayClientTarget = (NodeId, bool, Option<[u8; 8]>);

fn build_reprobe_results(
    pending: &[NodeId],
    direct_qualities: &[(NodeId, mobihop_routing::router::LinkQuality)],
) -> Vec<(NodeId, PathId, u32, f64)> {
    let mut results = Vec::new();
    for &dst in pending {
        if let Some((_, q)) = direct_qualities.iter().find(|(id, _)| *id == dst) {
            if q.samples >= mobihop_routing::router::LOSS_MIN_SAMPLES && q.rtt_ms > 0 {
                results.push((dst, PathId::Direct(dst), q.rtt_ms, q.loss_rate));
            }
        }
    }
    results
}

#[cfg(test)]
mod reprobe_tests {
    use super::*;
    use mobihop_routing::router::{LinkQuality, LOSS_MIN_SAMPLES};

    #[test]
    fn build_reprobe_results_requires_real_samples_and_non_zero_rtt() {
        let a = NodeId([1; 8]);
        let b = NodeId([2; 8]);
        let c = NodeId([3; 8]);
        let d = NodeId([4; 8]);
        let direct = vec![
            (
                a,
                LinkQuality {
                    rtt_ms: 25,
                    loss_rate: 0.05,
                    samples: LOSS_MIN_SAMPLES,
                },
            ),
            (
                b,
                LinkQuality {
                    rtt_ms: 15,
                    loss_rate: 0.0,
                    samples: LOSS_MIN_SAMPLES - 1,
                },
            ),
            (
                c,
                LinkQuality {
                    rtt_ms: 0,
                    loss_rate: 0.0,
                    samples: LOSS_MIN_SAMPLES,
                },
            ),
        ];
        let results = build_reprobe_results(&[a, b, c, d], &direct);
        assert_eq!(results, vec![(a, PathId::Direct(a), 25, 0.05)]);
    }

    #[test]
    fn apply_reprobe_retains_unresolved_pending_peers() {
        let a = NodeId([1; 8]);
        let b = NodeId([2; 8]);
        let mut pm = PathManager::default();
        pm.on_network_change(crate::path::NetworkEvent::PeerOnline(a));
        pm.on_network_change(crate::path::NetworkEvent::PeerOnline(b));
        let _ = pm.apply_reprobe(&[(a, PathId::Direct(a), 18, 0.0)]);
        assert_eq!(pm.reprobe_pending(), &[b]);
    }
}

fn relay_client_targets(
    relays: &StdMutex<Vec<(NodeId, SocketAddr, bool)>>,
    room_tag: &StdMutex<Option<[u8; 8]>>,
) -> Vec<RelayClientTarget> {
    let relays = relays.lock().unwrap_or_else(|e| e.into_inner());
    let room = *room_tag.lock().unwrap_or_else(|e| e.into_inner());
    relays
        .iter()
        .map(|(id, _, blind)| (*id, *blind, if *blind { room } else { None }))
        .collect()
}

fn record_relay_reply(
    state: &mut RelaySessionState,
    timer: &mut RelayClientTimer,
    relay: NodeId,
    self_id: NodeId,
    msg: &RelayMessage,
) -> RelayReplyEffect {
    if state.answered {
        return RelayReplyEffect::default();
    }
    let mut effect = RelayReplyEffect::default();
    match msg {
        RelayMessage::AuthAccept {
            node_id,
            session_id,
            heartbeat_interval_ms,
            room_limit,
            observed_addr,
        } if *node_id == self_id && !state.registered => {
            state.registered = true;
            let interval_ms = u64::from(*heartbeat_interval_ms).clamp(100, RELAY_MAX_HEARTBEAT_MS);
            timer.interval = Duration::from_millis(interval_ms);
            timer.due = tokio::time::Instant::now() + timer.interval;
            effect.newly_registered = true;
            effect.observed_addr = *observed_addr;
            effect.rtt_ms = timer
                .last_sent_at
                .take()
                .map(|t| t.elapsed().as_millis().max(1) as u64);
            tracing::info!(%relay, session_id = *session_id, "中继认证通过");
            // U-26 方案 A：盲中继会下发房间限速与本房间拒绝计数（按本节点实例 + 中继作用域隔离）。
            if let Some(limit) = room_limit {
                let instance_scope = self_id.to_string();
                crate::relay_capacity::record_for(&instance_scope, relay, *limit);
                crate::relay_capacity::note_rejected_for(
                    &instance_scope,
                    relay,
                    limit.rejected_packets,
                );
            }
        }
        RelayMessage::AuthReject { node_id, reason }
        | RelayMessage::Disconnect { node_id, reason }
            if *node_id == self_id =>
        {
            state.registered = false;
            timer.interval = RELAY_REGISTER_INTERVAL;
            timer.due = timer.due.min(tokio::time::Instant::now() + timer.interval);
            timer.last_sent_at = None;
            tracing::warn!(%relay, ?reason, "中继认证被拒");
        }
        RelayMessage::Stats {
            node_id,
            stats,
            observed_addr,
        } if *node_id == self_id && state.registered => {
            effect.observed_addr = *observed_addr;
            effect.rtt_ms = timer
                .last_sent_at
                .take()
                .map(|t| t.elapsed().as_millis().max(1) as u64);
            tracing::debug!(%relay, ?stats, "收到中继统计");
        }
        RelayMessage::ErrorReport {
            node_id, reason, ..
        } if *node_id == self_id => {
            tracing::warn!(%relay, ?reason, "中继错误上报");
            return effect;
        }
        _ => return effect,
    }
    state.misses = 0;
    state.answered = true;
    effect
}

#[cfg(feature = "agent")]
fn builtin_mcp_bridge(
    config: &Config,
    alias: &str,
    node_id: NodeId,
    sessions: mobihop_dataplane::SessionManager,
    router: mobihop_agent::transport::FrameRouter,
    audit: Arc<mobihop_agent::audit::AuditLog>,
    sandbox: mobihop_agent::remote::LiveSandbox,
) -> Arc<mobihop_agent::mcp::McpBridge> {
    // 节点侧 MCP 桥接器与「远端智能体端点」**共用同一份沙箱句柄**：
    // 否则同一个节点的本地 `fs_read` 与远端调用会按两套策略裁决 —— 用户在
    // `agent_allowed_dirs` / 沙箱页里改完目录，本地调用仍被旧策略拒绝。
    let _ = config;
    let transport = Arc::new(mobihop_agent::transport::DataPlaneTransport::with_router(
        sessions, router, node_id,
    ));
    let mut bridge = mobihop_agent::mcp::McpBridge::with_sandbox(
        node_id.to_string(),
        alias,
        sandbox,
        audit,
        transport,
    );
    mobihop_agent::mcp::register_builtin_tools(&mut bridge);
    Arc::new(bridge)
}

#[cfg(test)]
mod relay_control_tests {
    use super::*;
    use mobihop_crypto::identity::IdentityKey;
    use mobihop_proto::RelayReason;
    use mobihop_transport::{LinkConfig, MemoryLink, MemoryNetwork, PeerLink};

    async fn relay_link(router: &Router, relay: NodeId) -> MemoryLink {
        let network = MemoryNetwork::new(1);
        let (client, server) = network.add_link(router.self_id(), relay, LinkConfig::default());
        router.add_link(relay, Arc::new(client)).await.unwrap();
        router.mark_link_sticky(relay).await;
        server
    }

    async fn next_request(link: &MemoryLink) -> RelayMessage {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let frame = link.recv().await.unwrap();
                let (header, payload) = decode_frame(&frame).unwrap();
                if header.msg_type == MessageType::RelayMgmt {
                    return decode_msg(payload).unwrap();
                }
            }
        })
        .await
        .unwrap()
    }

    fn reply_frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
        let header = Header::new(MessageType::RelayMgmt, src, dst, 0, payload.len() as u16);
        let mut frame = Vec::new();
        encode_frame(&header, payload, &mut frame).unwrap();
        Bytes::from(frame)
    }

    fn reply(control: &mpsc::Sender<Bytes>, src: NodeId, dst: NodeId, message: &RelayMessage) {
        // 有界通道：测试在 tokio 运行时内运行，不能 blocking_send；容量足够，直接 try_send。
        control
            .try_send(reply_frame(src, dst, &encode_msg(message).unwrap()))
            .unwrap();
    }

    fn accept(node_id: NodeId, heartbeat_interval_ms: u32) -> RelayMessage {
        RelayMessage::AuthAccept {
            node_id,
            session_id: 1,
            heartbeat_interval_ms,
            room_limit: None,
            observed_addr: None,
        }
    }

    #[tokio::test]
    async fn live_seed_changes_reach_wss_healing_and_punch_consumers() {
        use crate::live::ConfigLiveApplier;
        let base = "network_name='fixture'\npsk='fixture'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n";
        let old: Config = toml::from_str(base).unwrap();
        let new: Config = toml::from_str(&format!("{base}[[seeds]]\nnode_id='0101010101010101'\naddr='127.0.0.1:9001'\nws='wss://localhost:9002'\nws_only=true\n[[seeds]]\nnode_id='0202020202020202'\naddr='127.0.0.1:9003'\n")).unwrap();
        let tunnel = TunnelKey::generate();
        let (router, _) = Router::new(
            IdentityKey::generate(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let (hub, _) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let router_for_live = router.clone();
        let live = NodeLiveConfig {
            hub: Arc::new(hub),
            self_id: router.self_id(),
            sessions: mobihop_dataplane::SessionManager::spawn(
                router, tunnel, [7; 32], [8; 32], tx,
            ),
            seeds: Default::default(),
            relays: Default::default(),
            tcp_targets: Default::default(),
            room: Default::default(),
            network_name: Default::default(),
            wss_settings: Default::default(),
            ws_only_peers: Default::default(),
            punch_seeds: Default::default(),
            data_dir: std::env::temp_dir().join("mhop-live-test"),
            edge_room: None,
            monitor: None,
            router: router_for_live,
            exit_node: Default::default(),
            punch: None,
            admission_halt: None,
            admission: None,
            admission_guard: None,
            local_acl: None,
        };
        assert_eq!(live.apply_live(&old, &new).unwrap(), ["seeds"]);
        assert_eq!(
            live.wss_settings.snapshot().unwrap().peers[0].node_id,
            NodeId([1; 8])
        );
        assert!(live.ws_only_peers.lock().unwrap().contains(&NodeId([1; 8])));
        let udp = (NodeId([2; 8]), "127.0.0.1:9003".parse().unwrap());
        assert_eq!(*live.seeds.lock().unwrap(), [udp]);
        assert_eq!(*live.punch_seeds.lock().unwrap(), [udp]);
        live.apply_live(&new, &old).unwrap();
        assert!(live.wss_settings.snapshot().unwrap().peers.is_empty());
        assert!(live.punch_seeds.lock().unwrap().is_empty());
        assert!(live.ws_only_peers.lock().unwrap().is_empty());
    }

    /// P0-6：切换远端出口节点必须**热生效** —— 数据面 `Router` 与
    /// `/api/v1/tunnel/status` 共享的句柄都要立即变成新值，不能停在启动快照。
    #[tokio::test]
    async fn p0_6_exit_node_hot_switch_reaches_router_and_status_handle() {
        use crate::live::ConfigLiveApplier;
        let base = "network_name='fixture'\npsk='fixture'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n";
        let old: Config = toml::from_str(base).unwrap();
        let new: Config = toml::from_str(&format!("{base}exit_node='0707070707070707'\n")).unwrap();
        let tunnel = TunnelKey::generate();
        let (router, _) = Router::new(
            IdentityKey::generate(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let (hub, _) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let router_for_live = router.clone();
        let live = NodeLiveConfig {
            hub: Arc::new(hub),
            self_id: router.self_id(),
            sessions: mobihop_dataplane::SessionManager::spawn(
                router, tunnel, [7; 32], [8; 32], tx,
            ),
            seeds: Default::default(),
            relays: Default::default(),
            tcp_targets: Default::default(),
            room: Default::default(),
            network_name: Default::default(),
            wss_settings: Default::default(),
            ws_only_peers: Default::default(),
            punch_seeds: Default::default(),
            data_dir: std::env::temp_dir().join("mhop-live-exit-test"),
            edge_room: None,
            monitor: None,
            router: router_for_live.clone(),
            exit_node: Default::default(),
            punch: None,
            admission_halt: None,
            admission: None,
            admission_guard: None,
            local_acl: None,
        };
        assert!(router_for_live.exit_node().is_none(), "初始无出口");

        assert_eq!(live.apply_live(&old, &new).unwrap(), ["exitNode"]);
        assert_eq!(
            router_for_live.exit_node(),
            Some(NodeId([7; 8])),
            "数据面必须立即按新出口解析"
        );
        assert_eq!(
            live.exit_node.lock().unwrap().as_deref(),
            Some("0707070707070707"),
            "状态页句柄必须同步（否则 /tunnel/status 会显示旧出口）"
        );

        // 清空出口同样热生效，且不能留下空串。
        assert_eq!(live.apply_live(&new, &old).unwrap(), ["exitNode"]);
        assert!(router_for_live.exit_node().is_none());
        assert!(live.exit_node.lock().unwrap().is_none());
    }

    /// 激活档案（未配置 → 已配置）必须重新启用数据面；禁用后再激活同样恢复。
    #[tokio::test]
    async fn activating_profile_reenables_dataplane_after_deactivation() {
        use crate::live::ConfigLiveApplier;
        let unconfigured: Config = toml::from_str(
            "network_name=''\npsk=''\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n",
        )
        .unwrap();
        let configured: Config = toml::from_str(
            "network_name='fixture'\npsk='fixture'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n",
        )
        .unwrap();
        let tunnel = TunnelKey::generate();
        let (router, _) = Router::new(
            IdentityKey::generate(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        router.set_dataplane_enabled(false);
        let (hub, _) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let live = NodeLiveConfig {
            hub: Arc::new(hub),
            self_id: router.self_id(),
            sessions: mobihop_dataplane::SessionManager::spawn(
                router.clone(),
                tunnel,
                [7; 32],
                [8; 32],
                tx,
            ),
            seeds: Default::default(),
            relays: Default::default(),
            tcp_targets: Default::default(),
            room: Default::default(),
            network_name: Default::default(),
            wss_settings: Default::default(),
            ws_only_peers: Default::default(),
            punch_seeds: Default::default(),
            data_dir: std::env::temp_dir().join("mhop-live-activate-test"),
            edge_room: None,
            monitor: None,
            router: router.clone(),
            exit_node: Default::default(),
            punch: Some(Arc::new(StdMutex::new(
                crate::punch::PunchCoordinator::new(router.self_id(), Vec::new(), 0),
            ))),
            admission_halt: None,
            admission: None,
            admission_guard: None,
            local_acl: None,
        };

        live.apply_live(&unconfigured, &configured).unwrap();
        assert!(
            router.dataplane_enabled(),
            "从无网络激活档案后数据面必须自动恢复"
        );
        live.apply_live(&configured, &unconfigured).unwrap();
        assert!(!router.dataplane_enabled(), "禁用网络后数据面应暂停");
        live.apply_live(&unconfigured, &configured).unwrap();
        assert!(
            router.dataplane_enabled(),
            "再次激活档案后数据面必须再次恢复"
        );
    }

    /// P0-6：非法出口节点 ID 必须让整次热加载失败（磁盘已写、重启可生效），
    /// 而不是静默降级成「不设出口」。
    #[tokio::test]
    async fn p0_6_illegal_exit_node_fails_hot_apply_instead_of_silently_clearing() {
        use crate::live::ConfigLiveApplier;
        let base = "network_name='fixture'\npsk='fixture'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n";
        let old: Config = toml::from_str(base).unwrap();
        let new: Config = toml::from_str(&format!("{base}exit_node='zz'\n")).unwrap();
        let tunnel = TunnelKey::generate();
        let (router, _) = Router::new(
            IdentityKey::generate(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let (hub, _) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let router_for_live = router.clone();
        let live = NodeLiveConfig {
            hub: Arc::new(hub),
            self_id: router.self_id(),
            sessions: mobihop_dataplane::SessionManager::spawn(
                router, tunnel, [7; 32], [8; 32], tx,
            ),
            seeds: Default::default(),
            relays: Default::default(),
            tcp_targets: Default::default(),
            room: Default::default(),
            network_name: Default::default(),
            wss_settings: Default::default(),
            ws_only_peers: Default::default(),
            punch_seeds: Default::default(),
            data_dir: std::env::temp_dir().join("mhop-live-exit-bad"),
            edge_room: None,
            monitor: None,
            router: router_for_live.clone(),
            exit_node: Default::default(),
            punch: None,
            admission_halt: None,
            admission: None,
            admission_guard: None,
            local_acl: None,
        };
        let err = live.apply_live(&old, &new).unwrap_err();
        assert!(err.contains("出口节点 ID 非法"), "{err}");
        assert!(
            router_for_live.exit_node().is_none(),
            "失败的切换不得留下半生效状态"
        );
    }

    /// 热加载失败必须发生在任何运行态改动之前：不能出现「密钥/Seed 已换、出口却报错」
    /// 这种半生效混合状态（此前解析顺序是先改密钥与 Seed，再校验出口节点）。
    #[tokio::test]
    async fn failed_live_apply_keeps_prior_network_state_untouched() {
        use crate::live::ConfigLiveApplier;
        let base = "network_name='fixture'\npsk='fixture'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n";
        let old: Config = toml::from_str(base).unwrap();
        let new: Config = toml::from_str(
            "network_name='next-net'\npsk='next-psk'\nlisten='127.0.0.1:0'\n\
             virtual_ipv4='10.77.0.1/24'\nexit_node='zz'\n\
             [[seeds]]\nnode_id='0202020202020202'\naddr='127.0.0.1:9003'\n",
        )
        .unwrap();
        let tunnel = TunnelKey::generate();
        let (router, _) = Router::new(
            IdentityKey::generate(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let (hub, _) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let live = NodeLiveConfig {
            hub: Arc::new(hub),
            self_id: router.self_id(),
            sessions: mobihop_dataplane::SessionManager::spawn(
                router.clone(),
                tunnel,
                [7; 32],
                [8; 32],
                tx,
            ),
            seeds: Default::default(),
            relays: Default::default(),
            tcp_targets: Default::default(),
            room: Default::default(),
            network_name: Default::default(),
            wss_settings: Default::default(),
            ws_only_peers: Default::default(),
            punch_seeds: Default::default(),
            data_dir: std::env::temp_dir().join("mhop-live-atomic-test"),
            edge_room: None,
            monitor: None,
            router: router.clone(),
            exit_node: Default::default(),
            punch: None,
            admission_halt: None,
            admission: None,
            admission_guard: None,
            local_acl: None,
        };

        let err = live.apply_live(&old, &new).unwrap_err();
        assert!(err.contains("出口节点 ID 非法"), "{err}");
        assert!(live.seeds.lock().unwrap().is_empty(), "Seed 不应被提前替换");
        assert!(
            live.punch_seeds.lock().unwrap().is_empty(),
            "打洞列表不应被提前替换"
        );
        assert!(
            live.ws_only_peers.lock().unwrap().is_empty(),
            "ws_only 集合不应被提前替换"
        );
        assert!(
            live.wss_settings
                .snapshot()
                .map(|s| s.peers.is_empty())
                .unwrap_or(true),
            "WSS 邻居表不应被提前替换"
        );
        assert!(live.network_name.lock().unwrap().is_none());
        assert!(router.exit_node().is_none());
    }

    #[tokio::test]
    async fn validates_replies_and_reregisters_after_reject_or_room_change() {
        let (router, _data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let self_id = router.self_id();
        let relay = NodeId([1; 8]);
        let other = NodeId([2; 8]);
        let server = relay_link(&router, relay).await;
        let (control_tx, control_rx) = mpsc::channel(64);
        let health = Arc::new(StdMutex::new(HashMap::new()));
        let room = Arc::new(StdMutex::new(Some([1; 8])));
        let task = tokio::spawn(relay_control_loop(
            router,
            control_rx,
            None,
            Arc::new(StdMutex::new(vec![(
                relay,
                "127.0.0.1:1".parse().unwrap(),
                true,
            )])),
            room.clone(),
            self_id,
            health.clone(),
        ));
        let register = |room| relay_register_message(self_id, None, Some(room));
        assert_eq!(next_request(&server).await, register([1; 8]));

        reply(&control_tx, other, self_id, &accept(self_id, 100));
        reply(&control_tx, relay, other, &accept(self_id, 100));
        reply(&control_tx, relay, self_id, &accept(other, 100));
        control_tx
            .try_send(reply_frame(relay, self_id, &[0xc1]))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(health.lock().unwrap().len(), 1);
        assert_eq!(health.lock().unwrap()[&relay], RelaySessionState::default());

        reply(&control_tx, relay, self_id, &accept(self_id, 100));
        assert!(matches!(next_request(&server).await,
            RelayMessage::Heartbeat { node_id, seq: 1, .. } if node_id == self_id));
        reply(
            &control_tx,
            relay,
            self_id,
            &RelayMessage::Stats {
                node_id: self_id,
                stats: Default::default(),
                observed_addr: None,
            },
        );
        assert!(matches!(
            next_request(&server).await,
            RelayMessage::Heartbeat { seq: 2, .. }
        ));
        assert_eq!(health.lock().unwrap()[&relay].misses, 0);

        reply(
            &control_tx,
            relay,
            self_id,
            &RelayMessage::AuthReject {
                node_id: self_id,
                reason: RelayReason::AuthFailed,
            },
        );
        assert_eq!(next_request(&server).await, register([1; 8]));
        reply(&control_tx, relay, self_id, &accept(self_id, 2_000));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while !health.lock().unwrap()[&relay].registered {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }
        *room.lock().unwrap() = Some([3; 8]);
        assert_eq!(next_request(&server).await, register([3; 8]));
        assert!(!health.lock().unwrap()[&relay].registered);
        drop(control_tx);
        task.await.unwrap();
    }

    #[test]
    fn each_relay_uses_its_own_heartbeat_interval() {
        let self_id = NodeId([1; 8]);
        let now = tokio::time::Instant::now();
        let mut fast = RelayClientTimer::new(false, None, now);
        let mut slow = RelayClientTimer::new(false, None, now);
        record_relay_reply(
            &mut RelaySessionState::default(),
            &mut fast,
            NodeId([2; 8]),
            self_id,
            &accept(self_id, 100),
        );
        record_relay_reply(
            &mut RelaySessionState::default(),
            &mut slow,
            NodeId([3; 8]),
            self_id,
            &accept(self_id, u32::MAX),
        );
        assert_eq!(fast.interval, Duration::from_millis(100));
        assert_eq!(slow.interval, Duration::from_millis(RELAY_MAX_HEARTBEAT_MS));
        assert!(fast.due < slow.due);
    }

    #[tokio::test]
    async fn relay_feedback_injects_public_observed_addr_and_wakes_punch() {
        let self_id = NodeId([1; 8]);
        let relay_id = NodeId([2; 8]);
        let coord = Arc::new(StdMutex::new(PunchCoordinator::new(
            self_id,
            vec![CandidateAddr::V4 {
                ip: [192, 168, 1, 10],
                port: 51820,
            }],
            0,
        )));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rtt = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let fb = RelayPunchFeedback {
            coordinator: coord.clone(),
            repunch_notify: notify.clone(),
            relay_rtt_ms: rtt.clone(),
        };

        // 1) 私网/回环地址不应注入公网反射候选。
        apply_relay_feedback(
            &fb,
            relay_id,
            RelayReplyEffect {
                newly_registered: false,
                observed_addr: Some(CandidateAddr::V4 {
                    ip: [127, 0, 0, 1],
                    port: 51820,
                }),
                rtt_ms: Some(36),
            },
        );
        assert!(coord.lock().unwrap().reflexive_candidates().is_empty());
        assert_eq!(rtt.load(std::sync::atomic::Ordering::Relaxed), 36);

        // 2) 公网观测地址立即注入反射候选，并触发 repunch_notify（不用 RFC 5737 文档段，
        // 因为 `is_public_ip` 刻意排除文档保留段）。
        let pub_addr = CandidateAddr::V4 {
            ip: [1, 1, 1, 42],
            port: 43210,
        };
        let notified = notify.notified();
        tokio::pin!(notified);
        apply_relay_feedback(
            &fb,
            relay_id,
            RelayReplyEffect {
                newly_registered: true,
                observed_addr: Some(pub_addr),
                rtt_ms: Some(48),
            },
        );
        assert_eq!(coord.lock().unwrap().reflexive_candidates(), vec![pub_addr]);
        assert_eq!(rtt.load(std::sync::atomic::Ordering::Relaxed), 48);
        tokio::time::timeout(Duration::from_millis(100), notified)
            .await
            .expect("收到新公网观测地址后应即时唤醒打洞循环");
    }
}

/// 中继会话健康（**纯状态**，供控制循环推进、供自愈任务判定/单测）。
///
/// 只用于「链路还在但会话已坏」的判据，不参与任何数据面转发决策。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelaySessionState {
    /// relay 侧是否已认证（最近一次收到 `AuthAccept`，且此后未被 `AuthReject` 否定）。
    pub registered: bool,
    /// 连续「心跳发出但无任何 RelayMgmt 应答」的周期数。
    pub misses: u32,
    /// 本周期内是否收到过应答（由控制循环在心跳 tick 时消费后清零）。
    pub answered: bool,
}

/// 一次心跳周期的健康推进：有应答清零，无应答则计数 +1（饱和，不溢出）。
///
/// 纯逻辑，便于确定性单测（不触网、不依赖时钟）。
pub fn tick_relay_health(state: &mut RelaySessionState, got_response: bool) {
    state.answered = false;
    if got_response {
        state.misses = 0;
    } else {
        state.misses = state.misses.saturating_add(1);
    }
}

/// 重建链路并重发注册后：回到「未认证」态，等待下一次 `AuthAccept` 重新置位。
///
/// **必须**在重建后调用：否则旧的 `registered=true` 会让心跳继续发出去并被中继拒绝。
pub fn after_relink(state: &mut RelaySessionState) {
    state.registered = false;
    state.misses = 0;
    state.answered = false;
}

/// 自愈原因（日志与测试断言共用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkHealReason {
    /// 配置声明的链路当前不存在（被活性超时摘除 / 从未建立成功）。
    MissingLink,
    /// 链路存在但对端会话已坏（relay 连续心跳无应答）。
    StaleSession,
}

/// 自愈判据（纯逻辑）：
/// - 无链路 → 重建；
/// - relay 且有链路但连续 [`RELAY_STALE_HEARTBEAT_MISSES`] 次心跳无应答 → 视为会话陈旧重建；
/// - 其余 → 不动（用 `has_link` 门控，避免每 tick 白重启 `recv_loop`）。
pub fn decide_link_heal(
    is_relay: bool,
    has_link: bool,
    state: RelaySessionState,
) -> Option<LinkHealReason> {
    if !has_link {
        return Some(LinkHealReason::MissingLink);
    }
    if is_relay && state.misses >= RELAY_STALE_HEARTBEAT_MISSES {
        return Some(LinkHealReason::StaleSession);
    }
    None
}

// 启动与热加载共用查询目标；纯 WSS 邻居不应收到 UDP 查询。
fn punch_targets(cfg: &Config) -> Vec<(NodeId, SocketAddr)> {
    let ws_only: HashSet<_> = cfg
        .seeds
        .iter()
        .filter(|s| s.ws_only)
        .filter_map(|s| parse_node_id(&s.node_id).ok())
        .collect();
    cfg.seeds
        .iter()
        .map(|s| (&s.node_id, s.addr.socket()))
        .chain(cfg.relays.iter().map(|r| (&r.node_id, r.addr.socket())))
        .filter_map(|(raw, addr)| {
            parse_node_id(raw)
                .ok()
                .filter(|id| !ws_only.contains(id))
                .map(|id| (id, addr))
        })
        .collect()
}

/// 控制 API 保存配置后的热加载实现。
///
/// 只处理网络名 / 入网凭据 / Seed / 中继；监听地址、虚拟地址、网关等仍需要重启。
struct NodeLiveConfig {
    /// K24 收口：热加载新增的中继同样要在建腿之前登记地址（收侧分账用）。
    hub: std::sync::Arc<UdpHub>,
    sessions: mobihop_dataplane::SessionManager,
    seeds: Arc<StdMutex<Vec<(NodeId, SocketAddr)>>>,
    relays: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>>,
    tcp_targets: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>>,
    room: Arc<StdMutex<Option<[u8; 8]>>>,
    /// 控制 API / 状态页读取的网络名（热加载后立即可见）。
    network_name: Arc<StdMutex<Option<String>>>,
    /// 本机 NodeId（`initiator` 判定需要）。
    self_id: NodeId,
    /// WSS 端点、角色、信任锚与入网凭据属于同一代，不能拼接新旧快照。
    wss_settings: wss::SharedSettings,
    /// ISS-P2-09：`ws_only` 邻居集合（热加载后同步自愈 / demux / WSS 控制器）。
    ws_only_peers: Arc<StdMutex<HashSet<NodeId>>>,
    /// ISS-P2-09：打洞 STUN-lite 查询目标（热加载后新 seed 也能补查）。
    punch_seeds: Arc<StdMutex<Vec<(NodeId, SocketAddr)>>>,
    /// 数据目录：热加载新增盲中继时读写 TOFU 钉扎（`bootstrap-pins.json`）。
    data_dir: std::path::PathBuf,
    /// N6：边缘房间（`None` 仅测试装配）。
    edge_room: Option<crate::edge_room::EdgeRoomHandle>,
    /// 云监测台管理器（`None` 仅测试装配）。
    monitor: Option<crate::monitor::MonitorManager>,
    /// P0-6：数据面路由（热切换远端出口节点）。
    ///
    /// `Router::set_exit_node` 只写一个 `RwLock`，因此切换出口**不需要重启**；
    /// 同一份 `Router` 也是 `/api/v1/tunnel/status` 的数据源，不会出现
    /// 「状态页显示旧出口、数据面已按新出口走」的分裂。
    router: Router,
    /// P0-6：当前生效的远端出口节点（与 `LocalTunnel` 共享同一句柄）。
    ///
    /// `LocalTunnel` 启动时拿到的是配置快照；热切换后必须从这里读，
    /// 否则状态页会一直显示启动时的旧值。
    exit_node: Arc<StdMutex<Option<String>>>,
    /// 网络身份变化时清空旧网络的打洞状态；`None` 仅测试装配。
    punch: Option<Arc<StdMutex<crate::punch::PunchCoordinator>>>,
    /// 准入安全锁定状态（`None` 仅测试装配）。
    admission_halt: Option<Arc<AdmissionHaltState>>,
    /// 共享的设备准入实例（切网热重载账本，保持 Arc 指针不变）。
    admission: Option<Arc<crate::device_admission::DeviceAdmission>>,
    /// 统一准入守卫（切网后强制执行新网络吊销名单）。
    admission_guard: Option<Arc<crate::admission_guard::PeerAdmissionGuard>>,
    /// 本机 ACL 控制器（切网/控制面接入状态变化时同步）。
    local_acl: Option<Arc<crate::local_acl::LocalAclControl>>,
}

impl crate::live::ConfigLiveApplier for NodeLiveConfig {
    fn apply_live(&self, old: &Config, new: &Config) -> Result<Vec<String>, String> {
        // 1) 先完成**所有可能失败**的准备：Seed / 中继解析（含盲中继自动发现）、
        //    出口节点 ID、边缘房间配置。全部通过后才改共享运行态 —— 否则某一步返回
        //    Err 时会留下「密钥已换、Seed 已换、出口却还是旧的」这种半生效状态。
        let mut seeds = Vec::with_capacity(new.seeds.len());
        let mut tcp_targets: Vec<(NodeId, SocketAddr, bool)> = Vec::new();
        for seed in &new.seeds {
            if seed.ws_only {
                continue;
            }
            let id = parse_node_id(&seed.node_id).map_err(|e| format!("Seed 节点 ID 非法：{e}"))?;
            if seed.tcp {
                tcp_targets.push((id, seed.addr.socket(), false));
            } else {
                seeds.push((id, seed.addr.socket()));
            }
        }
        let psk = kdf::psk(&new.network_name, &new.psk);
        let room_tag = relay_room_tag(&psk);
        let mut relays = Vec::with_capacity(new.relays.len());
        let mut pins = crate::bootstrap::PinStore::load(&self.data_dir);
        for relay in &new.relays {
            // N2：`node_id` 留空的盲中继在保存后立即发现（同步，最多 3 秒），
            // 结果照常写入 TOFU 钉扎；失败则整体报错并要求重启重试。
            let mut node_id = relay.node_id.trim().to_string();
            if node_id.is_empty() {
                if !relay.blind {
                    return Err("非盲中继必须填写节点 ID".into());
                }
                let found = if relay.tcp {
                    crate::bootstrap::discover_tcp_blocking(
                        relay.addr.socket(),
                        self.self_id,
                        Some(room_tag),
                        std::time::Duration::from_secs(3),
                    )
                } else {
                    crate::bootstrap::discover_blocking(
                        relay.addr.socket(),
                        self.self_id,
                        Some(room_tag),
                        std::time::Duration::from_secs(3),
                    )
                }
                .map_err(|e| format!("中继 {} 自动发现失败：{e}", relay.addr))?;
                pins.check_and_pin(relay.addr.raw(), found.node_id)?;
                crate::bootstrap::record_discovered(relay.addr.raw(), found.node_id, found.socket);
                node_id = found.node_id.to_string();
            }
            let id = parse_node_id(&node_id).map_err(|e| format!("中继节点 ID 非法：{e}"))?;
            relays.push((id, relay.addr.socket(), relay.blind));
            if relay.tcp {
                tcp_targets.push((id, relay.addr.socket(), true));
            }
        }
        // P0-6：远端出口节点先解析，失败则整次热加载在任何运行态改动前退出。
        let next_exit = match new.exit_node.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(parse_node_id(raw.trim()).map_err(|e| format!("出口节点 ID 非法：{e}"))?)
            }
            _ => None,
        };
        // N6：边缘房间基址或房间凭据变化时热切换（内部先校验再落地）。
        if let Some(edge) = &self.edge_room {
            if old.edge != new.edge || old.psk != new.psk || old.network_name != new.network_name {
                edge.apply_config(new)
                    .map_err(|e| format!("边缘房间配置应用失败：{e}"))?;
            }
        }
        let ws_only: HashSet<NodeId> = new
            .seeds
            .iter()
            .filter(|seed| seed.ws_only)
            .filter_map(|seed| parse_node_id(&seed.node_id).ok())
            .collect();
        let punch_seed_list = punch_targets(new);

        // 2) 以下不再有可失败的校验：按最终配置一次性更新共享运行态。
        //
        // 网络名 / 凭据：换密钥 + 代次递增 → actor 丢弃旧会话，下一帧重新握手。
        // 当新配置已清空网络身份（例如删除当前激活档案）时，同时立即暂停数据面，
        // 避免出现「无档案却仍在运行」的孤儿节点。
        if old.network_name != new.network_name || old.psk != new.psk {
            let network_id = kdf::network_id(&new.network_name);
            self.sessions.apply_network_keys(network_id, psk);
            *self.network_name.lock().unwrap_or_else(|e| e.into_inner()) = new
                .is_network_configured()
                .then(|| new.network_name.clone());
            let configured = new.is_network_configured();
            // 关键：激活档案（未配置 → 已配置）时不仅要恢复网络密钥，还必须
            // 重新打开数据面并将旧网络的链路/LSDB/打洞状态作废；否则会出现
            // “节点在跑但完全静止”或“永久困在旧中继/旧直连状态”。
            let allow_dp =
                configured && !self.admission_halt.as_ref().is_some_and(|h| h.is_halted());
            self.router.set_dataplane_enabled(allow_dp);
            if let Some(punch) = &self.punch {
                punch
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reset_for_network_change();
            }
            let router = self.router.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    router.reset_network_state().await;
                });
            }
        }

        // F H2：网络名 / 签发者锚点 / 数据目录变化时，热重载 DeviceAdmission 账本与锚点。
        // 先完整验签新账本再替换内存；失败则进入 fail-closed 并关闭数据面，绝不带 A 锚点跑 B。
        if old.network_name != new.network_name
            || old.trusted_issuer_pubkey != new.trusted_issuer_pubkey
            || old.data_dir != new.data_dir
        {
            let new_network_id = kdf::network_id(&new.network_name);
            let new_trusted = new
                .trusted_issuer_pubkey
                .as_deref()
                .and_then(crate::config::parse_issuer_pubkey_hex);
            let anchor_invalid = new.trusted_issuer_pubkey.is_some() && new_trusted.is_none();
            let reload_result = if anchor_invalid {
                Err(anyhow::anyhow!("trusted_issuer_pubkey 格式非法"))
            } else if let Some(adm) = &self.admission {
                adm.reload_for_network(&new.data_dir, new_network_id, new_trusted)
            } else {
                Ok(())
            };
            match reload_result {
                Ok(()) => {
                    if let Some(halt) = &self.admission_halt {
                        halt.admission_fail_closed.store(false, Ordering::SeqCst);
                    }
                    if let Some(adm) = &self.admission {
                        for id in adm.revoked_peers() {
                            self.router.block_peer(id);
                        }
                        let adm = adm.clone();
                        let router = self.router.clone();
                        let sessions = self.sessions.clone();
                        let guard = self.admission_guard.clone();
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            handle.spawn(async move {
                                if let Some(guard) = guard {
                                    guard.enforce_all().await;
                                } else {
                                    adm.enforce_on(&router).await;
                                }
                                for id in adm.revoked_peers() {
                                    sessions.drop_session(id).await;
                                }
                            });
                        }
                    }
                    let halted = self.admission_halt.as_ref().is_some_and(|h| h.is_halted());
                    self.router
                        .set_dataplane_enabled(!halted && new.is_network_configured());
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "切网/锚点变更后准入账本重载失败：进入 fail-closed 并关闭数据面"
                    );
                    if let Some(halt) = &self.admission_halt {
                        halt.admission_fail_closed.store(true, Ordering::SeqCst);
                    }
                    self.router.set_dataplane_enabled(false);
                }
            }
            if let Some(local_acl) = &self.local_acl {
                local_acl.set_network(new_network_id, new.control_endpoint.is_some());
            }
        }

        // ISS-P2-09：同步 ws_only / WSS 邻居表 / 打洞 seed 列表。
        *self.ws_only_peers.lock().unwrap_or_else(|e| e.into_inner()) = ws_only;
        *self.punch_seeds.lock().unwrap_or_else(|e| e.into_inner()) = punch_seed_list;
        if old.network_name != new.network_name
            || old.psk != new.psk
            || !crate::live::same_seeds(old, new)
            || !crate::live::same_relays(old, new)
        {
            self.wss_settings.update(new, self.self_id);
        }
        *self.seeds.lock().unwrap_or_else(|e| e.into_inner()) = seeds;
        *self.tcp_targets.lock().unwrap_or_else(|e| e.into_inner()) = tcp_targets;
        // K24 收口：新配置里的中继地址先登记，避免「腿还没建」窗口里的帧记进 direct_rx。
        for relay in &new.relays {
            self.hub.note_relay_addr(relay.addr.socket());
        }
        let mut live_relays = self.relays.lock().unwrap_or_else(|e| e.into_inner());
        *live_relays = relays;
        *self.room.lock().unwrap_or_else(|e| e.into_inner()) =
            new.relays.iter().any(|r| r.blind).then_some(room_tag);
        drop(live_relays);

        self.router.set_exit_node(next_exit);
        *self.exit_node.lock().unwrap_or_else(|e| e.into_inner()) = new
            .exit_node
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);

        // 云监测台自动上报热启停/周期热更新。
        let monitoring_changed = old.monitoring_enabled != new.monitoring_enabled
            || old.monitoring_endpoint != new.monitoring_endpoint
            || old.monitoring_token != new.monitoring_token
            || old.monitoring_interval_ms != new.monitoring_interval_ms;
        if monitoring_changed {
            if let Some(monitor) = &self.monitor {
                monitor.apply_config(new);
            }
        }

        // 中继或边缘房间变化时刷新同网共享中继宣告（异步广播，不阻塞保存）。
        if old.edge != new.edge || !crate::live::same_relays(old, new) {
            let relays = collect_announced_relays(new, None);
            let router = self.router.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = router.set_announced_relays(relays).await;
                });
            }
        }

        let mut applied = Vec::new();
        if old.network_name != new.network_name {
            applied.push("networkName".to_string());
        }
        if old.trusted_issuer_pubkey != new.trusted_issuer_pubkey {
            applied.push("trustedIssuerPubkey".to_string());
        }
        if old.psk != new.psk {
            applied.push("psk".to_string());
        }
        if !crate::live::same_seeds(old, new) {
            applied.push("seeds".to_string());
        }
        if !crate::live::same_relays(old, new) {
            applied.push("relays".to_string());
        }
        if old.edge != new.edge
            || (new.edge.is_some() && (old.psk != new.psk || old.network_name != new.network_name))
        {
            applied.push("edge".to_string());
        }
        if old.exit_node != new.exit_node {
            applied.push("exitNode".to_string());
        }
        if monitoring_changed {
            applied.push("monitoring".to_string());
        }
        // 最终兜底：任何热加载后续步骤都不得在被吊销 / 准入失败关闭 / 未入网时重开数据面。
        if !new.is_network_configured()
            || self.admission_halt.as_ref().is_some_and(|h| h.is_halted())
        {
            self.router.set_dataplane_enabled(false);
        }
        Ok(applied)
    }
}

/// 收集本机可向同网广播的脱敏中继摘要（上限 `MAX_ANNOUNCED_RELAYS`，严格零凭据）。
fn collect_announced_relays(
    config: &Config,
    deployer: Option<&crate::relay_deploy::RelayDeployer>,
) -> Vec<mobihop_routing::SharedRelaySummary> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let has_monitor = config.monitoring_effective_enabled();
    if let Some(edge) = &config.edge {
        // 边缘房间：仅向同网广播自建 WSS 边缘域名（custom 模式）。
        if edge.edge_mode() == crate::config::EdgeMode::Custom {
            let trimmed = edge
                .url
                .trim()
                .trim_start_matches("wss://")
                .trim_start_matches("https://");
            let host_port = trimmed.split('/').next().unwrap_or("");
            let host = host_port
                .strip_suffix(":443")
                .unwrap_or(host_port)
                .to_ascii_lowercase();
            if !host.is_empty() && seen.insert(("cloudflareEdgeRoom".to_string(), host.clone())) {
                out.push(mobihop_routing::SharedRelaySummary {
                    kind: "cloudflareEdgeRoom".into(),
                    addr: host,
                    label: None,
                    has_monitor,
                });
            }
        }
    }
    for relay in &config.relays {
        if !relay.blind {
            continue;
        }
        let addr = relay.addr.raw().trim().to_string();
        if !addr.is_empty() && seen.insert(("selfHosted".to_string(), addr.to_ascii_lowercase())) {
            out.push(mobihop_routing::SharedRelaySummary {
                kind: "selfHosted".into(),
                addr,
                label: None,
                has_monitor: false,
            });
        }
    }
    if let Some(dep) = deployer {
        for rec in dep.snapshot_saved_relays() {
            if out.len() >= mobihop_routing::MAX_ANNOUNCED_RELAYS {
                break;
            }
            let addr = rec.addr.trim().to_string();
            if addr.is_empty() {
                continue;
            }
            let key = (rec.kind.clone(), addr.to_ascii_lowercase());
            if seen.insert(key) {
                out.push(mobihop_routing::SharedRelaySummary {
                    kind: rec.kind,
                    addr,
                    label: Some(rec.name),
                    has_monitor: rec.has_monitor_db,
                });
            }
        }
    }
    out.truncate(mobihop_routing::MAX_ANNOUNCED_RELAYS);
    out
}

/// 邻居地址视图（生成邀请时避免重复分配虚拟 IP）。
struct RouterPeers {
    router: Router,
}

impl crate::live::PeerAddresses for RouterPeers {
    fn used_virtual_ips(&self) -> Vec<String> {
        self.router
            .routes()
            .into_iter()
            .map(|(net, _)| net.addr().to_string())
            .collect()
    }

    fn known_peer_ids(&self) -> Vec<String> {
        self.router
            .routes()
            .into_iter()
            .map(|(_, id)| id.to_string())
            .collect()
    }
}

/// 配置链路（seed/relay）自愈上下文。
struct LinkHealCtx {
    router: Router,
    hub: Arc<UdpHub>,
    self_id: NodeId,
    /// `BLAKE3(relay_token)`；`None` 表示未配置令牌（只重建链路，不注册）。
    relay_token_hash: Option<Vec<u8>>,
    /// 盲中继房间标签（D1 自愈重注册同样必须携带；ADR-0009）；可随凭据热轮换。
    relay_room: Arc<StdMutex<Option<[u8; 8]>>>,
    health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>>,
    /// 本实例的事件日志（自愈事件必须落在本实例的时间线里）。
    events: Arc<mhop_rpc::EventLog>,
}

impl LinkHealCtx {
    /// 该对端当前的业务帧是否由中继承载。
    ///
    /// 判据与 `pathTier` 同源：先取实际生效的下一跳（含 Path Manager 覆盖），
    /// 再看那条链路是不是中继腿；对端自己就是中继腿（P1.5b 双入口）时 `next` 即 peer。
    async fn peer_relay_carried(&self, peer: NodeId) -> bool {
        let next = self.router.next_hop(peer).await.unwrap_or(peer);
        self.router.is_relayed_link(next).await
    }

    /// 对一条配置声明的链路做一次对账；返回是否真的重建了。
    ///
    /// `backoff` 是该 peer 的退避状态：窗口内直接返回（不重建、不打日志）；
    /// 一旦判定「链路健在」立刻归零 —— 退避只约束**失败重试**，不拖慢正常恢复。
    async fn heal_once(
        &self,
        id: NodeId,
        addr: SocketAddr,
        is_relay: bool,
        blind: bool,
        backoff: &mut HealBackoff,
    ) -> bool {
        backoff.note_addr(addr);
        let observed = self.router.current_link(id).await;
        let has_link = observed.is_some();
        let state = if is_relay {
            let map = self.health.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&id).copied().unwrap_or_default()
        } else {
            RelaySessionState::default()
        };
        let Some(reason) = decide_link_heal(is_relay, has_link, state) else {
            backoff.note_progress();
            return false;
        };
        let now = Instant::now();
        if !backoff.ready_at(now) {
            return false;
        }

        // K24 §9：对端只能经中继到达时，业务帧已由中继承载，被摘除的只是那条「打不通的直连」。
        // 立刻补建只会每 1–2 min 白跑一次握手并刷日志（数据面并不受影响），故先持有窗口。
        if !is_relay && self.peer_relay_carried(id).await {
            let hold = backoff.hold_under_relay(now);
            tracing::debug!(
                peer = %id,
                addr = %addr,
                hold_ms = hold.as_millis() as u64,
                holds = backoff.holds(),
                "中继已承载该对端，直连 seed 暂缓重建"
            );
            return false;
        }

        // 重建链路：缺失 → add_link；链路在但会话坏 → replace_link（代次递增，
        // 旧 recv_loop 检测到 epoch 变化后干净退出，见 routing 的 install_link 语义）。
        let link = Arc::new(self.hub.link_to(addr).await);
        let result = self
            .router
            .install_link_if(id, link, |current| match (observed.as_ref(), current) {
                (Some(a), Some(b)) if Arc::ptr_eq(a, b) => Some(()),
                (None, None) => Some(()),
                _ => None,
            })
            .await;
        if matches!(result, Ok(false)) {
            return false;
        }
        let now = Instant::now();
        if !is_relay {
            // 真的试过一次直连：持有链结束，下次若再被摘除从 60 s 重新起算。
            backoff.note_direct_attempt();
        }
        backoff.note_attempt(now, is_relay);
        let should_log = backoff.log_due(now);
        if let Err(e) = result {
            if should_log {
                tracing::warn!(
                    peer = %id,
                    addr = %addr,
                    error = %e,
                    silent = backoff.silent(),
                    churn = backoff.churn(),
                    "配置链路重建失败"
                );
            } else {
                tracing::debug!(peer = %id, addr = %addr, error = %e, "配置链路重建失败（退避中）");
            }
            return false;
        }
        let silent = backoff.silent();
        let churn = backoff.churn();

        if is_relay {
            // 自愈重建同样保持粘性（配置中继不参与 2s 通用活性摘除）。
            self.router.mark_link_sticky(id).await;
            {
                let mut map = self.health.lock().unwrap_or_else(|e| e.into_inner());
                after_relink(map.entry(id).or_default());
            }
            // **立即重发注册**（中继重启后其会话表为空，必须重新认证）。
            // D1 修复的关键路径：盲中继在此同样必须带 room_tag，否则重建后永久未认证。
            if blind {
                let room = *self.relay_room.lock().unwrap_or_else(|e| e.into_inner());
                send_relay_message(
                    &self.router,
                    id,
                    self.self_id,
                    &relay_register_message(self.self_id, None, room),
                )
                .await;
            } else if let Some(hash) = &self.relay_token_hash {
                send_relay_message(
                    &self.router,
                    id,
                    self.self_id,
                    &relay_register_message(self.self_id, Some(hash), None),
                )
                .await;
            }
        }

        // Phase B：自愈进事件时间线（与日志同一节流：前几次 30s、退避到顶后 5min）。
        if should_log {
            self.events.emit(
                mhop_rpc::EventKind::RelayHealed,
                if is_relay {
                    mhop_rpc::Severity::Warn
                } else {
                    mhop_rpc::Severity::Info
                },
                Some(id.to_string()),
                format!(
                    "配置链路已重建（{}，原因 {reason:?}）",
                    if is_relay { "中继" } else { "直连 seed" }
                ),
                Some(
                    serde_json::json!({
                        "addr": addr.to_string(),
                        "relay": is_relay,
                        "blind": blind,
                        "silent": silent,
                        "churn": churn,
                    })
                    .to_string(),
                ),
            );
        }
        if should_log {
            tracing::info!(peer = %id, addr = %addr, relay = is_relay, blind, ?reason, silent, churn, "配置链路已重建");
        } else {
            tracing::debug!(peer = %id, ?reason, silent, churn, "配置链路重建（退避中）");
        }
        true
    }
}

/// 周期对账：`[[seeds]]` 与 `[[relays]]` 声明的链路缺失/陈旧时重建。
async fn configured_link_heal_loop(
    ctx: LinkHealCtx,
    seeds: Arc<StdMutex<Vec<(NodeId, SocketAddr)>>>,
    relays: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>>,
    ws_only_peers: Arc<StdMutex<HashSet<NodeId>>>,
    tcp_targets: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>>,
) {
    let mut tick = tokio::time::interval(LINK_HEAL_INTERVAL);
    // 第一次 tick 立即触发：启动后若 seed 当时不在线，第一轮就能补建。
    // K24：每个 peer 一份退避状态。对端长期离线时不再每 2s 重建一次（日志/事件/入站链路
    // 全在刷），而是 2→4→8→15s 递增；链路一恢复就归零。
    let mut backoff: HashMap<NodeId, HealBackoff> = HashMap::new();
    loop {
        tick.tick().await;
        // 每轮重读（配置可热加载）；快照后立即释放锁，不把锁带进网络 await。
        let seed_list = seeds.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let relay_list = relays.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let ws_only = ws_only_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let tcp_only: HashSet<NodeId> = tcp_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(id, _, _)| *id)
            .collect();
        for (id, addr) in &seed_list {
            if !ws_only.contains(id) && !tcp_only.contains(id) {
                let st = backoff.entry(*id).or_default();
                ctx.heal_once(*id, *addr, false, false, st).await;
            }
        }
        for (id, addr, blind) in &relay_list {
            if !ws_only.contains(id) && !tcp_only.contains(id) {
                let st = backoff.entry(*id).or_default();
                ctx.heal_once(*id, *addr, true, *blind, st).await;
            }
        }
    }
}

/// 收集配置中显式指定 `tcp = true` 的 Seed 与中继目标（`(node_id, addr, is_relay)`）。
fn collect_tcp_targets(config: &Config) -> Vec<(NodeId, SocketAddr, bool)> {
    let mut out = Vec::new();
    for seed in &config.seeds {
        if seed.tcp && !seed.ws_only {
            if let Ok(id) = parse_node_id(&seed.node_id) {
                out.push((id, seed.addr.socket(), false));
            }
        }
    }
    for relay in &config.relays {
        if relay.tcp {
            if let Ok(id) = parse_node_id(&relay.node_id) {
                out.push((id, relay.addr.socket(), true));
            }
        }
    }
    out
}

/// 节点 TCP 入站接受循环：读取首帧识别 `Header::src`，经 `push_back` 保留首帧后接入 Router。
///
/// 安全边界：与 UDP 入站同纪律 —— 首帧源 ID 仅用于索引，端到端身份与解密仍由
/// Noise IKpsk2（绑定 network_id prologue）与本机设备准入闸门保证。
async fn run_node_tcp_accept_loop(listener: tokio::net::TcpListener, router: Router) {
    use mobihop_transport::PeerLink;
    let mut pending = tokio::task::JoinSet::new();
    loop {
        while pending.try_join_next().is_some() {}
        match listener.accept().await {
            Ok((stream, _)) => {
                let router = router.clone();
                pending.spawn(async move {
                    let Ok(link) = mobihop_transport::TcpLink::from_stream(stream) else {
                        return;
                    };
                    let first =
                        match tokio::time::timeout(Duration::from_secs(5), link.recv()).await {
                            Ok(Ok(frame)) => frame,
                            Ok(Err(e)) => {
                                tracing::debug!(error = %e, "节点 TCP 入站首帧读取失败");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!("节点 TCP 入站 5s 内无首帧，关闭");
                                return;
                            }
                        };
                    let peer = match decode_frame(&first) {
                        Ok((header, _)) => header.src,
                        Err(e) => {
                            tracing::debug!(error = %e, "节点 TCP 入站首帧畸形，丢弃");
                            return;
                        }
                    };
                    link.push_back(first);
                    match router.try_add_link(peer, Arc::new(link)).await {
                        Ok(true) => tracing::info!(%peer, "节点 TCP 入站直连链路已接入"),
                        Ok(false) => tracing::debug!(%peer, "节点已有活跃链路，忽略重复 TCP 入站"),
                        Err(e) => tracing::warn!(%peer, error = %e, "节点 TCP 入站链路接入失败"),
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "节点 TCP 监听接受失败（继续监听）");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// TCP 出站连接与断线自愈循环：维护 `seed.tcp` 与 `relay.tcp` 长连接。
async fn run_tcp_outbound_loop(
    router: Router,
    targets: Arc<StdMutex<Vec<(NodeId, SocketAddr, bool)>>>,
    relay_health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut installed: HashMap<NodeId, SocketAddr> = HashMap::new();
    let mut next_attempt: HashMap<NodeId, (Instant, u32)> = HashMap::new();
    loop {
        tick.tick().await;
        let snapshot = targets.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if snapshot.is_empty() {
            installed.clear();
            next_attempt.clear();
            continue;
        }
        let active_ids: HashSet<NodeId> = snapshot.iter().map(|(id, _, _)| *id).collect();
        installed.retain(|id, _| active_ids.contains(id));
        next_attempt.retain(|id, _| active_ids.contains(id));

        for (id, addr, is_relay) in snapshot {
            let has_link = router.has_link(id).await;
            let addr_changed = installed.get(&id).copied() != Some(addr);
            let relay_unhealthy = is_relay
                && relay_health
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .is_some_and(|st| st.misses >= 3);
            if has_link && !addr_changed && !relay_unhealthy {
                next_attempt.remove(&id);
                continue;
            }
            let now = Instant::now();
            if let Some((until, _)) = next_attempt.get(&id) {
                if now < *until {
                    continue;
                }
            }
            match mobihop_transport::TcpLink::connect_timeout(addr, Duration::from_secs(5)).await {
                Ok(link) => {
                    if let Err(e) = router.replace_link(id, Arc::new(link)).await {
                        tracing::warn!(peer = %id, %addr, error = %e, "TCP 链路安装失败");
                    } else {
                        if is_relay {
                            router.mark_link_sticky(id).await;
                            if let Some(st) = relay_health
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get_mut(&id)
                            {
                                st.misses = 0;
                            }
                        }
                        installed.insert(id, addr);
                        next_attempt.remove(&id);
                        tracing::info!(
                            peer = %id,
                            %addr,
                            kind = if is_relay { "relay" } else { "seed" },
                            "TCP 出站链路已建立"
                        );
                    }
                }
                Err(e) => {
                    let prev_failures = next_attempt.get(&id).map(|(_, f)| *f).unwrap_or(0);
                    let failures = prev_failures.saturating_add(1);
                    let delay_secs = (1u64 << failures.min(4)).min(10);
                    next_attempt.insert(id, (now + Duration::from_secs(delay_secs), failures));
                    if failures <= 2 || failures.is_multiple_of(6) {
                        tracing::warn!(
                            peer = %id,
                            %addr,
                            failures,
                            retry_in_secs = delay_secs,
                            error = %e,
                            "TCP 出站拨号失败，将退避重试"
                        );
                    }
                }
            }
        }
    }
}

/// 构造并发送一条 `0x06 RelayMgmt` 帧（只读/写头部与 MessagePack 载荷，绝不解密）。
async fn send_relay_message(
    router: &Router,
    dst: NodeId,
    self_id: NodeId,
    msg: &RelayMessage,
) -> bool {
    let Ok(payload) = encode_msg(msg) else {
        return false;
    };
    if payload.len() > MAX_FRAME {
        return false;
    }
    // H2：RelayMgmt 也要按对端线速版本编码（旧中继会在头部版本校验处丢掉 v2 帧）。
    let header = Header::new(
        MessageType::RelayMgmt,
        self_id,
        dst,
        0,
        payload.len() as u16,
    )
    .with_version(router.wire_version(dst));
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).is_ok()
        && router.send_frame(Bytes::from(buf)).await.is_ok()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 构造并发送一条 ADR-0022 帧（设备凭据 / 吊销列表）。
///
/// 与 [`send_relay_message`] 同一纪律：只读写头部与 MessagePack 载荷；
/// 按对端线速版本编码（旧节点会在头部版本校验处丢掉 v2 帧）。
async fn send_admission_message(
    router: &Router,
    dst: NodeId,
    self_id: NodeId,
    msg_type: MessageType,
    payload: &[u8],
) -> bool {
    if payload.len() > MAX_FRAME {
        return false;
    }
    let header = Header::new(msg_type, self_id, dst, 0, payload.len() as u16)
        .with_version(router.wire_version(dst));
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).is_ok()
        && router.send_frame(Bytes::from(buf)).await.is_ok()
}

/// P1-2（B 方案）：本机入网审批闸门。
///
/// 轮询已知描述符，把**未获批准**的新设备用 `block_peer` 挡在本机之外；
/// 签发者在 WebUI 点「批准」后 `approve_device` 会 `unblock_peer` 放行。
///
/// 边界（必须写清，否则会被误读成「全网入网审批」）：
/// - **只在本机生效**：被挡的设备仍可与网络里其它节点互通（它们各有自己的闸门，
///   且旧节点根本没有这道闸门）。真正的全网入网审批需要 A 方案（凭据强制执行 +
///   旧节点兼容策略），涉及「两台设备 3 分钟互通」验收路径改动，属单独决策。
/// - **默认策略为 `auto`**：本循环在 `auto` 下**不写账本、不挡任何设备**，
///   与今天行为逐字节一致。
/// - **不替代吊销**：吊销是密码学定点止血（跨节点生效）；审批只是本机准入闸门。
async fn approval_gate_loop(
    router: Router,
    admission: std::sync::Arc<crate::device_admission::DeviceAdmission>,
    self_id: NodeId,
    guard: std::sync::Arc<crate::admission_guard::PeerAdmissionGuard>,
) {
    use crate::device_admission::ApprovalState;
    // Phase 2：把轮询间隔从 2s 收到 100ms，尽量压缩新设备待批准到被封禁的窗口。
    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(100));
    // 已挡过的设备（避免每轮重复 evict 造成抖动）。
    let mut gated: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
    loop {
        ticker.tick().await;
        // 策略为 auto 时立即放行已挡设备并继续等待：
        // 用户从 manual 切回 auto 后，不该需要重启节点才恢复互通。
        if !admission.approval_policy().requires_approval() {
            for id in gated.drain() {
                if !admission.is_revoked(id) {
                    router.unblock_peer(id);
                }
            }
            continue;
        }
        for descriptor in router.descriptors().await {
            let id = descriptor.node_id;
            if id == self_id || admission.is_revoked(id) {
                continue;
            }
            let allowed =
                admission.observe(id, &descriptor.identity_pubkey, descriptor.alias.clone());
            if allowed {
                // 已批准（可能是刚在 WebUI 点的）：放行并移出已挡集合。
                if gated.remove(&id) {
                    guard.unblock_if_not_revoked(id);
                    tracing::info!(peer = %id, "设备已获批准，本机闸门放行");
                }
            } else if gated.insert(id) {
                // 新发现且未批准：挡住（判据是链路身份，建链期与收帧期都会拒绝）。
                guard.block_and_cut(id).await;
                tracing::info!(
                    peer = %id,
                    "新设备待批准：本机闸门已挡住，请在 WebUI「网络管理 → 邀请与临时协助」批准"
                );
            }
        }
        // 账本里已批准但曾被挡的设备，确保放行（批准动作与轮询解耦时兜底）。
        for entry in admission.approval_entries() {
            if entry.state != ApprovalState::Approved {
                continue;
            }
            if let Ok(id) = crate::config::parse_node_id(&entry.node_id) {
                if gated.remove(&id) {
                    guard.unblock_if_not_revoked(id);
                }
            }
        }
    }
}

/// ADR-0022：处理入站的吊销列表 —— 验签采纳 + 本机立即强制执行 + 继续扩散。
///
/// **防回滚**：只接受更高 `version`（[`DeviceAdmission::adopt`] 内部保证）。
/// **扩散**：采纳后广播给邻居，否则吊销只在两跳内生效。
/// **强制执行**：采纳即 `block_peer` + `evict`，建链期与收帧期都会拒绝它
/// （判据是链路身份 `from`，不是载荷里可伪造的 `src`）。
async fn admission_control_loop(
    router: Router,
    mut rx: mpsc::Receiver<Bytes>,
    admission: std::sync::Arc<crate::device_admission::DeviceAdmission>,
    self_id: NodeId,
    guard: std::sync::Arc<crate::admission_guard::PeerAdmissionGuard>,
) {
    while let Some(frame) = rx.recv().await {
        let Ok((header, payload)) = mobihop_proto::decode_frame(&frame) else {
            continue;
        };
        // P1-2（C 方案）：设备凭据帧 —— 验收通过即记录，不落盘、不转发。
        //
        // 此前这里 `if msg_type != Revocation { continue; }` 把凭据帧**直接丢弃**，
        // 导致 ADR-0022 §2.2 承诺的「签发 → 下发 → 验收」链路从未真正上线
        // （`issue()` / `accept()` 只有测试调用）。
        if header.msg_type == MessageType::DeviceCredential {
            let Ok(cred) = rmp_serde::from_slice::<mobihop_proto::DeviceCredential>(payload) else {
                continue;
            };
            match admission.adopt_credential(&cred) {
                Ok(()) => {
                    tracing::info!(
                        peer = %cred.node_id,
                        from = %header.src,
                        "已验收设备入网凭据"
                    );
                }
                Err(e) => {
                    tracing::warn!(from = %header.src, error = %e, "设备凭据验收失败（丢弃该帧）");
                }
            }
            continue;
        }
        // 广播帧不再回传（避免回声风暴）；这里只处理吊销列表。
        if header.msg_type != MessageType::Revocation {
            continue;
        }
        let Ok(list) = rmp_serde::from_slice::<mobihop_proto::RevocationList>(payload) else {
            continue;
        };
        match admission.adopt(&list) {
            Ok(true) => {
                guard.enforce_all().await;
                tracing::info!(
                    version = list.version,
                    revoked = list.revoked.len(),
                    from = %header.src,
                    "采纳新的吊销列表并已在本机强制执行"
                );
                // 继续扩散：让两跳以外的节点也收到（源节点除外，避免回声）。
                let Ok(bytes) = rmp_serde::to_vec_named(&list) else {
                    continue;
                };
                for peer in router.descriptors().await {
                    if peer.node_id == self_id || peer.node_id == header.src {
                        continue;
                    }
                    if admission.is_revoked(peer.node_id) {
                        continue;
                    }
                    send_admission_message(
                        &router,
                        peer.node_id,
                        self_id,
                        MessageType::Revocation,
                        &bytes,
                    )
                    .await;
                }
            }
            Ok(false) => {
                tracing::debug!(version = list.version, "吊销列表版本不高于本地，忽略");
            }
            Err(e) => {
                // 即使本帧吊销列表验签/版本校验失败，也重新强制执行当前内存中的吊销名单。
                guard.enforce_all().await;
                tracing::warn!(error = %e, from = %header.src, "吊销列表验收失败（忽略该帧）");
            }
        }
    }
}

/// 主机名（控制面注册用；取不到则用 "unknown"）。与设备名派生同源
/// （系统 API 优先、环境变量兜底），避免服务进程里取空。
fn hostname() -> String {
    crate::config::os_hostname().unwrap_or_else(|| "unknown".to_string())
}

/// 操作系统与架构标识（控制面注册用）。
fn os_arch() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

// ---------------------------------------------------------------------------
// 迭代 5：控制面 `collect_diagnostics` 远程动作的真实数据来源
// ---------------------------------------------------------------------------

/// 诊断提供者：只读路由器/会话/虚拟网卡状态，**不持有任何写句柄**。
///
/// 它的唯一调用者是控制面客户端在收到 `collect_diagnostics` 时；
/// 因此不会进入数据面热路径，也不会因控制面故障而影响转发。
struct ControlDiagnostics {
    /// `Router` 本身就是 `Clone`（内部持有 Arc），这里直接持有即可。
    router: Router,
    sessions: mobihop_dataplane::SessionManager,
    /// 只保存接口名（字符串），不持有 TUN 写句柄 —— 诊断是纯只读路径。
    interface: String,
    node_id: NodeId,
    started: Instant,
}

#[async_trait::async_trait]
impl control_client::DiagnosticsProvider for ControlDiagnostics {
    async fn collect(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("node_id = {}", self.node_id));
        lines.push(format!("uptime_s = {}", self.started.elapsed().as_secs()));
        lines.push(match self.sessions.acl_version() {
            Some(v) => format!("acl_version = {v}"),
            None => "acl_version = none（未收到策略）".to_string(),
        });
        lines.push(format!("interface = {}", self.interface));
        lines.push(format!("known_nodes = {}", self.router.known_nodes().await));
        let links = self.router.link_ids().await;
        lines.push(format!("links = {}", links.len()));
        for peer in links.iter().take(16) {
            let relayed = self.router.is_relayed_link(*peer).await;
            let rtt = self
                .router
                .measured_rtt(*peer)
                .await
                .map(|v| format!("{v}ms"))
                .unwrap_or_else(|| "未测".to_string());
            let next = self
                .router
                .tables()
                .next_hop(*peer)
                .map(|h| h.to_string())
                .unwrap_or_else(|| "-".to_string());
            lines.push(format!(
                "link {peer} relayed={relayed} rtt={rtt} next_hop={next}"
            ));
        }
        let entries = self.router.tables().virtual_ip_table().sorted_entries();
        lines.push(format!("routes = {}", entries.len()));
        for (net, node) in entries.iter().take(16) {
            lines.push(format!("route {net} -> {node}"));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// P4.1：WSS 传输装配与「UDP ↔ WSS」自适应降级（节点侧，最小接线）
// ---------------------------------------------------------------------------
mod wss {
    use super::ws_degrade::{Decision, TransportKind, WsDegradePolicy};
    use super::*;
    use std::time::Instant as StdInstant;

    use mobihop_crypto::identity::IdentityKey;
    use mobihop_crypto::link_auth::{self, NetCredential};
    use mobihop_transport::link::WssDirection;
    use mobihop_transport::ws::{self, ClientWsLink, ServerWsLink, WsListener};
    use mobihop_transport::PeerLink;
    use tokio::sync::watch;

    mod admission;
    pub(super) use admission::SharedSettings;
    use admission::{same_link, BoundLink, Epoch};

    /// 整个节点共用；超限不创建等待任务，不占慢握手队列。
    const MAX_INBOUND_AUTH: usize = 32;
    /// ADR-0019：链路认证全链默认时限（仅在配置代次尚未建立时兜底；
    /// 实际生效值取 `Config::ws_auth_timeout_ms`，未配置时默认 5s）。
    const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
    /// 认证消息首字节（线速帧首字节恒为 MAGIC `0x4D`，字节层互斥）。
    const AUTH_TAG: u8 = 0x4C;
    const AUTH_KIND_CHALLENGE: u8 = 0x01;
    const AUTH_KIND_RESPONSE: u8 = 0x02;
    const AUTH_KIND_CONFIRM: u8 = 0x03;

    /// 一个声明了 WSS 端点的邻居。
    #[derive(Clone, Debug)]
    pub(super) struct WsPeer {
        pub node_id: NodeId,
        /// UDP 地址（回切/清残留用）。
        pub udp_addr: SocketAddr,
        /// `wss://host:port[/path]`。
        pub url: String,
        /// P4.2：实际 TCP 连接 IP（CF 优选 IP）；`None` = P4.1 行为（按域名解析）。
        pub connect_ip: Option<std::net::IpAddr>,
        /// 服务端叶子证书 SHA-256（pinning；insecure 模式下为 None）。
        pub pin: Option<[u8; 32]>,
        /// 该条目是否跳过证书校验（按条目覆盖优先于全局）。
        pub insecure: bool,
        /// 纯 WSS（不建 UDP）。
        pub ws_only: bool,
        pub outbound_required: bool,
        /// `NodeId` 较小的一方负责主动拨号，避免双向同时拨号→互踢（真机实测的抖动源）。
        pub initiator: bool,
        /// ADR-0019：中继端点（在 `[[relays]]` 登记）⇒ 拨号走既有无认证路径，
        /// 准入由中继 token/room（ADR-0009）在 RelayMgmt 层完成；中继从不回拨节点。
        pub is_relay: bool,
    }

    /// ADR-0019：链路认证上下文（监听/拨号两侧共用）。
    struct AuthCtx {
        identity: Arc<IdentityKey>,
        self_id: NodeId,
        settings: SharedSettings,
        policy: SharedPolicy,
        hub: Arc<UdpHub>,
        /// 入站认证并发许可（上限 [`MAX_INBOUND_AUTH`]）。
        inbound_permits: Arc<tokio::sync::Semaphore>,
    }

    // ---- ADR-0019 认证消息编解码（首字节 `0x4C`，与线速帧 MAGIC `0x4D` 互斥） ----

    fn encode_auth(kind: u8, body: &[&[u8]]) -> Bytes {
        let len = 2 + body.iter().map(|b| b.len()).sum::<usize>();
        let mut buf = Vec::with_capacity(len);
        buf.push(AUTH_TAG);
        buf.push(kind);
        for b in body {
            buf.extend_from_slice(b);
        }
        Bytes::from(buf)
    }

    fn decode_auth(msg: &[u8], kind: u8, body_len: usize) -> Result<&[u8], &'static str> {
        if msg.len() != 2 + body_len || msg[0] != AUTH_TAG || msg[1] != kind {
            return Err("认证协议不符（旧版或未认证对端）");
        }
        Ok(&msg[2..])
    }

    fn encode_challenge(server_nonce: &[u8; 32]) -> Bytes {
        encode_auth(AUTH_KIND_CHALLENGE, &[server_nonce])
    }

    fn decode_challenge(msg: &[u8]) -> Result<[u8; 32], &'static str> {
        let body = decode_auth(msg, AUTH_KIND_CHALLENGE, 32)?;
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&body[..32]);
        Ok(nonce)
    }

    /// RESPONSE: node_id(8) + identity_pk(32) + client_nonce(32) + sig(64) + net_proof(32)。
    fn encode_response(
        node_id: NodeId,
        identity_pk: &[u8; 32],
        client_nonce: &[u8; 32],
        sig: &[u8; 64],
        net_proof: &[u8; 32],
    ) -> Bytes {
        encode_auth(
            AUTH_KIND_RESPONSE,
            &[
                node_id.as_bytes(),
                identity_pk,
                client_nonce,
                sig,
                net_proof,
            ],
        )
    }

    type ResponseFields = (NodeId, [u8; 32], [u8; 32], [u8; 64], [u8; 32]);
    fn decode_response(msg: &[u8]) -> Result<ResponseFields, &'static str> {
        const LEN: usize = 8 + 32 + 32 + 64 + 32;
        let body = decode_auth(msg, AUTH_KIND_RESPONSE, LEN)?;
        let mut id = [0u8; 8];
        id.copy_from_slice(&body[..8]);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&body[8..40]);
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&body[40..72]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&body[72..136]);
        let mut proof = [0u8; 32];
        proof.copy_from_slice(&body[136..168]);
        Ok((NodeId(id), pk, nonce, sig, proof))
    }

    /// CONFIRM: node_id(8) + identity_pk(32) + sig(64) + net_proof(32)。
    fn encode_confirm(
        node_id: NodeId,
        identity_pk: &[u8; 32],
        sig: &[u8; 64],
        net_proof: &[u8; 32],
    ) -> Bytes {
        encode_auth(
            AUTH_KIND_CONFIRM,
            &[node_id.as_bytes(), identity_pk, sig, net_proof],
        )
    }

    type ConfirmFields = (NodeId, [u8; 32], [u8; 64], [u8; 32]);
    fn decode_confirm(msg: &[u8]) -> Result<ConfirmFields, &'static str> {
        const LEN: usize = 8 + 32 + 64 + 32;
        let body = decode_auth(msg, AUTH_KIND_CONFIRM, LEN)?;
        let mut id = [0u8; 8];
        id.copy_from_slice(&body[..8]);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&body[8..40]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&body[40..104]);
        let mut proof = [0u8; 32];
        proof.copy_from_slice(&body[104..136]);
        Ok((NodeId(id), pk, sig, proof))
    }

    /// 由配置构建 WSS 邻居端点表（启动装配与配置热加载共用同一实现）。
    pub(super) fn build_ws_peers(config: &Config, self_id: NodeId) -> Vec<WsPeer> {
        let relays: Vec<NodeId> = config
            .relays
            .iter()
            .filter_map(|relay| parse_node_id(&relay.node_id).ok())
            .collect();
        let mut peers = Vec::new();
        for seed in &config.seeds {
            let Some(url) = seed.ws.clone() else {
                continue;
            };
            let Ok(node_id) = parse_node_id(&seed.node_id) else {
                continue;
            };
            let insecure = seed
                .ws_insecure_skip_verify
                .unwrap_or(config.ws_insecure_skip_verify);
            if seed.ws_insecure_skip_verify == Some(true) {
                tracing::warn!(
                    seed = %node_id,
                    "该 Seed 显式开启 ws_insecure_skip_verify：仅限开发/实验室"
                );
            }
            let pin = if insecure {
                None
            } else {
                seed.ws_fingerprint
                    .as_deref()
                    .and_then(|fp| ws::parse_sha256_fingerprint(fp).ok())
            };
            peers.push(WsPeer {
                node_id,
                udp_addr: seed.addr.socket(),
                url,
                connect_ip: seed.ws_connect_ip,
                pin,
                insecure,
                ws_only: seed.ws_only,
                outbound_required: seed.ws_only
                    && (relays.contains(&node_id) || config.ws_listen.is_empty()),
                initiator: self_id < node_id,
                is_relay: relays.contains(&node_id),
            });
        }
        peers
    }

    /// 安装 WSS 监听 / 邻居端点 / 降级控制器。
    ///
    /// 监听器和控制器使用同一身份、配置代次与并发预算。
    /// 参数确实偏多，但每一项都是不同的长生命周期依赖；再包一层结构体只会把
    /// 「谁提供什么」藏进无名元组，故保留平铺签名。
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn install(
        config: &Config,
        router: &Router,
        hub: &Arc<UdpHub>,
        identity: Arc<IdentityKey>,
        policy_state: &Arc<mhop_rpc::PolicyState>,
        task_health: Option<crate::TaskHealth>,
        settings: SharedSettings,
        events: Arc<mhop_rpc::EventLog>,
    ) -> Result<()> {
        let task_health = task_health.unwrap_or_default();
        let self_id = identity.node_id();
        anyhow::ensure!(self_id == router.self_id(), "WSS 身份与本机路由身份不一致");
        settings.update(config, self_id);
        // 入站 WSS 的采纳判据与降级控制器共用同一份策略（真机：回切后对端仍在拨
        // WSS，若无条件采纳，会立刻被拉回 WSS，形成来回切换）。
        let policy: Arc<StdMutex<WsDegradePolicy>> =
            Arc::new(StdMutex::new(WsDegradePolicy::new()));
        let auth = Arc::new(AuthCtx {
            identity,
            self_id,
            settings,
            hub: hub.clone(),
            policy: policy.clone(),
            inbound_permits: Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_AUTH)),
        });

        // 2) 监听器：证书/私钥由用户自备（不自动生成）。监听失败 ⇒ 启动失败（fail-closed）。
        for listen in &config.ws_listen {
            let listener = WsListener::bind(listen.addr, &listen.cert, &listen.key)
                .await
                .map_err(|e| anyhow::anyhow!("WSS 监听 {} 初始化失败: {e}", listen.addr))?;
            tracing::info!(
                addr = %listener.local_addr(),
                cert = %listen.cert.display(),
                "节点 WSS 监听就绪（双向持钥认证，ADR-0019）"
            );
            let listener = Arc::new(listener);
            let router = router.clone();
            let task_health = task_health.clone();
            TaskGuard::new("wss-accept", task_health).spawn({
                let listener = listener.clone();
                let router = router.clone();
                let auth = auth.clone();
                move || {
                    let listener = listener.clone();
                    let router = router.clone();
                    let auth = auth.clone();
                    async move { accept_loop(listener, router, auth).await }
                }
            });
        }
        // ISS-P2-09：即使启动时没有 WSS 邻居也启动控制器 —— 配置热加载后新增的
        // 邻居表条目由它消费（空表 tick 无操作，开销可忽略）。
        if config.ws_insecure_skip_verify {
            tracing::warn!(
                "WSS insecure_skip_verify 已开启：不校验服务端证书，仅限开发/实验室，生产必须 pinning"
            );
        }

        // 3) 控制器：度量驱动降级/回切 + 链路缺失重建。
        let controller = Arc::new(WssController {
            router: router.clone(),
            hub: hub.clone(),
            auth,
            state: StdMutex::new(HashMap::new()),
            policy,
            policy_state: policy_state.clone(),
            events,
        });
        let task_health = task_health.clone();
        TaskGuard::new("ws-controller", task_health).spawn({
            let controller = controller.clone();
            move || {
                let controller = controller.clone();
                async move { controller.run().await }
            }
        });
        Ok(())
    }

    type SharedPolicy = Arc<StdMutex<WsDegradePolicy>>;

    /// PLAT-3：WSS 协议层心跳任务。
    ///
    /// 与路由层 200ms Ping/Pong 活性探测互补：定期发 WS Ping；若超过
    /// `timeout` 未收到任何 WS 消息（含 Pong），发 Close 让路由层尽快摘除重建。
    /// 任务只持弱引用，链路被替换/摘除后自动退出。
    fn spawn_ws_heartbeat<S>(
        link: &Arc<ws::WsLink<S>>,
        interval: Option<Duration>,
        timeout: Duration,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let Some(interval) = interval else {
            return;
        };
        let weak = Arc::downgrade(link);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(link) = weak.upgrade() else {
                    break;
                };
                if link.last_rx_elapsed() > timeout {
                    tracing::warn!(
                        last_rx_ms = link.last_rx_elapsed().as_millis() as u64,
                        timeout_ms = timeout.as_millis() as u64,
                        "WSS 心跳超时（超过阈值未收到任何 WS 消息），关闭连接以待重建"
                    );
                    link.close().await;
                    break;
                }
                if let Err(e) = link.send_ping().await {
                    tracing::warn!(error = %e, "WSS 心跳 Ping 发送失败，关闭连接以待重建");
                    link.close().await;
                    break;
                }
            }
        });
    }

    async fn accept_loop(listener: Arc<WsListener>, router: Router, auth: Arc<AuthCtx>) {
        loop {
            match listener.accept_tcp().await {
                Ok(pending) => {
                    let Ok(permit) = auth.inbound_permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    let auth_timeout = auth
                        .settings
                        .snapshot()
                        .map(|e| e.auth_timeout)
                        .unwrap_or(AUTH_TIMEOUT);
                    let deadline = tokio::time::Instant::now() + auth_timeout;
                    let router = router.clone();
                    let auth = auth.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let outcome = tokio::time::timeout_at(deadline, async {
                            let link = pending.handshake().await.map_err(|_| "TLS/WS 握手失败")?;
                            inbound_link(link, &router, &auth).await
                        })
                        .await;
                        match outcome {
                            Ok(Ok(_)) => {}
                            Ok(Err(reason)) => tracing::debug!(reason, "WSS 入站未采纳"),
                            Err(_) => tracing::debug!("WSS 入站总时限已到"),
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "WSS 接受连接失败（继续监听）");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    /// 入站连接的处置结果（回归测试断言用）。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum InboundAdoption {
        /// 采纳：此前无既有链路，认证通过后已接入。
        Adopted,
        /// 认证通过后顶替了既有链路（ADR-0010 §4 语义在认证前提下恢复）。
        ReplacedExisting,
        /// 保留现有链路：重复入站（现有链路即入站 WSS），保持单链路。
        KeptExisting,
    }

    /// 入站 WSS 链路认证（ADR-0019 `mhop-node-wss-auth/v1`，监听侧）。
    ///
    /// 通过前不得写 route/origin、不得触发发现、不得触碰既有链接。
    /// 成功 = 拿到对端「身份私钥持有 + 入网凭据持有」的连接级证明，
    /// 返回已认证邻居及待发送的确认。监听端保留原链路时不发确认，拨号端也保持原链路。
    async fn authenticate_inbound(
        link: &ServerWsLink,
        auth: &AuthCtx,
        epoch: &Epoch,
    ) -> Result<(NodeId, Bytes), &'static str> {
        let cred = &epoch.cred;
        let exporter = link.tls_exporter().ok_or("TLS exporter 不可用")?;
        // 1) 挑战：每连接一次性 nonce（连接绑定 + 随机新鲜性）。
        let server_nonce = link_auth::fresh_nonce();
        link.send_raw(encode_challenge(&server_nonce))
            .await
            .map_err(|_| "发送挑战失败")?;
        // 2) 响应：身份签名 + 网络凭证 MAC（不泄露 PSK）。
        let msg = link.recv_raw().await.map_err(|_| "认证响应读取失败")?;
        let (peer_id, peer_pk, client_nonce, sig, net_proof) = decode_response(&msg)?;
        if !epoch.allows_identity(auth.self_id, peer_id, &peer_pk) {
            return Err("邻居身份或角色不匹配");
        }
        let transcript = link_auth::transcript(
            link_auth::ROLE_DIALER,
            &cred.network_id,
            auth.self_id,
            peer_id,
            &server_nonce,
            &client_nonce,
            &exporter,
        );
        if !cred.verify_network_proof(&transcript, &net_proof) {
            return Err("对端入网凭据校验失败（换网络名/PSK 后旧凭据失效）");
        }
        link_auth::verify_identity(peer_id, &peer_pk, &transcript, &sig)
            .map_err(|_| "对端身份验签失败")?;
        // 3) 确认：双向认证（监听方也证明自己），角色标签不同不可互换重放。
        let server_transcript = link_auth::transcript(
            link_auth::ROLE_LISTENER,
            &cred.network_id,
            auth.self_id,
            peer_id,
            &server_nonce,
            &client_nonce,
            &exporter,
        );
        let server_sig = link_auth::sign(&auth.identity, &server_transcript);
        let server_proof = cred.network_proof(&server_transcript);
        Ok((
            peer_id,
            encode_confirm(
                auth.self_id,
                &auth.identity.public().to_bytes(),
                &server_sig,
                &server_proof,
            ),
        ))
    }

    /// 不从业务首帧学习邻居身份：中转帧的源可以不是这一跳。只有通过持钥证明的身份可接链。
    async fn inbound_link(
        link: ServerWsLink,
        router: &Router,
        auth: &AuthCtx,
    ) -> Result<InboundAdoption, &'static str> {
        let epoch = auth.settings.snapshot().ok_or("入网凭据未初始化")?;
        let (peer, confirm) = authenticate_inbound(&link, auth, &epoch).await?;
        let link = Arc::new(link);
        spawn_ws_heartbeat(&link, epoch.ping_interval, epoch.ping_timeout);
        let (ready, gate) = watch::channel(false);
        let bound = BoundLink::new(link.clone(), WssDirection::Inbound, &epoch, Some(gate));
        let ws_only = epoch.peers.iter().any(|p| p.node_id == peer && p.ws_only);
        let mut replaced = false;
        let installed = router
            .stage_link_if(peer, bound, |current| {
                let guard = auth.settings.guard(&epoch)?;
                if let Some(old) = current {
                    let allowed = match old.wss_direction() {
                        Some(WssDirection::Inbound) => false,
                        Some(WssDirection::Outbound) => peer < auth.self_id,
                        None => {
                            ws_only
                                || auth
                                    .policy
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .bad_link(peer, old)
                        }
                    };
                    if !allowed {
                        return None;
                    }
                    if let Some(addr) = old.peer_addr() {
                        auth.hub.forget_channel(addr);
                    }
                    replaced = true;
                }
                Some(guard)
            })
            .await
            .map_err(|_| "路由安装失败")?;
        if !installed {
            return Ok(InboundAdoption::KeptExisting);
        }
        link.send_raw(confirm).await.map_err(|_| "发送确认失败")?;
        ready.send_replace(true);
        router
            .publish_link_change()
            .await
            .map_err(|_| "拓扑发布失败")?;
        tracing::info!(%peer, replaced, "已采纳通过身份与入网认证的 WSS 邻居");
        Ok(if replaced {
            InboundAdoption::ReplacedExisting
        } else {
            InboundAdoption::Adopted
        })
    }

    /// 出站 WSS 拨号（ADR-0019）：普通节点端点必须完成双向认证后才能装链；
    /// 中继端点走既有无认证路径（准入由中继 token/room 承担，ADR-0009）。
    async fn connect_authenticated(
        peer: &WsPeer,
        auth: &AuthCtx,
        epoch: &Epoch,
    ) -> Result<ClientWsLink> {
        let auth_timeout = epoch.auth_timeout;
        tokio::time::timeout(auth_timeout, async {
            let link = ClientWsLink::connect_with_ip_timeout(
                &peer.url,
                peer.connect_ip,
                peer.pin,
                peer.insecure,
                auth_timeout,
            )
            .await
            .context("WSS 连接失败")?;
            if peer.is_relay {
                return Ok(link);
            }
            // 1) 等挑战。
            let msg = link.recv_raw().await.context("认证挑战读取失败")?;
            let server_nonce = decode_challenge(&msg)
                .map_err(|e| anyhow::anyhow!("对端未按 ADR-0019 应答挑战（旧版服务端？）: {e}"))?;
            answer_challenge(&link, peer.node_id, auth, epoch, server_nonce).await?;
            Ok(link)
        })
        .await
        .context("WSS 建链超时（含 TLS、WS 及节点认证）")?
    }

    async fn answer_challenge(
        link: &ClientWsLink,
        expected: NodeId,
        auth: &AuthCtx,
        epoch: &Epoch,
        server_nonce: [u8; 32],
    ) -> Result<()> {
        let cred = &epoch.cred;
        let exporter = link.tls_exporter().context("TLS exporter 不可用")?;
        // 2) 响应：拨号方角色（listener/dialer 标签不同，不可互换重放）。
        let client_nonce = link_auth::fresh_nonce();
        let transcript = link_auth::transcript(
            link_auth::ROLE_DIALER,
            &cred.network_id,
            expected,
            auth.self_id,
            &server_nonce,
            &client_nonce,
            &exporter,
        );
        let sig = link_auth::sign(&auth.identity, &transcript);
        let proof = cred.network_proof(&transcript);
        link.send_raw(encode_response(
            auth.self_id,
            &auth.identity.public().to_bytes(),
            &client_nonce,
            &sig,
            &proof,
        ))
        .await
        .context("发送认证响应失败")?;
        // 3) 确认：对端 NodeId 必须 pin 到配置声明的邻居（不只 pin 证书）。
        let msg = link.recv_raw().await.context("认证确认读取失败")?;
        let (server_id, server_pk, server_sig, server_proof) =
            decode_confirm(&msg).map_err(|e| anyhow::anyhow!("认证确认解码失败: {e}"))?;
        anyhow::ensure!(
            server_id == expected && epoch.allows_identity(auth.self_id, server_id, &server_pk),
            "服务端身份与预期邻居不符"
        );
        let server_transcript = link_auth::transcript(
            link_auth::ROLE_LISTENER,
            &cred.network_id,
            server_id,
            auth.self_id,
            &server_nonce,
            &client_nonce,
            &exporter,
        );
        link_auth::verify_identity(server_id, &server_pk, &server_transcript, &server_sig)
            .map_err(|e| anyhow::anyhow!("对端身份验签失败: {e}"))?;
        if !cred.verify_network_proof(&server_transcript, &server_proof) {
            anyhow::bail!("对端入网凭据校验失败");
        }
        Ok(())
    }

    #[derive(Clone, Debug)]
    struct PeerState {
        kind: TransportKind,
        /// 连续无链路 tick 数（非发起方 fallback 拨号用）。
        missing_ticks: u32,
        /// 上次 WSS 建链尝试时间。
        last_attempt: Option<StdInstant>,
        /// 最近一次切换原因（Phase C：面板要能解释「为什么现在是这档」）。
        reason: Option<String>,
        /// 当前档位生效时刻（毫秒时间戳）。
        since_ms: Option<u64>,
        /// P2-4：最近一次**成功**切换的结构化证据。
        last_switch: Option<mhop_rpc::TransportSwitch>,
        /// P2-4：最近若干次成功切换（最新在前）。
        switch_history: Vec<mhop_rpc::TransportSwitch>,
        /// P2-4：最近一次切换失败的原因与时刻（失败不算切换）。
        last_error: Option<String>,
        last_error_at_ms: Option<u64>,
    }

    impl Default for PeerState {
        fn default() -> Self {
            Self {
                kind: TransportKind::Udp,
                missing_ticks: 0,
                last_attempt: None,
                reason: None,
                since_ms: None,
                last_switch: None,
                switch_history: Vec::new(),
                last_error: None,
                last_error_at_ms: None,
            }
        }
    }

    impl PeerState {
        /// 记一次成功切换：写最近记录并压入有界历史（最新在前，去重同刻）。
        fn push_switch(&mut self, switch: mhop_rpc::TransportSwitch) {
            if self
                .switch_history
                .first()
                .is_some_and(|last| last.at_ms == switch.at_ms && last.code == switch.code)
            {
                return;
            }
            self.last_switch = Some(switch.clone());
            self.switch_history.insert(0, switch);
            self.switch_history
                .truncate(mhop_rpc::policy::SWITCH_HISTORY_LIMIT);
        }
    }

    /// 切换发生前的实测证据。链路层跃迁没有质量样本时保持 `None` / 0。
    #[derive(Clone, Debug)]
    struct SwitchEvidence {
        code: &'static str,
        loss: Option<f64>,
        samples: u32,
        rtt_ms: Option<u32>,
        bad_windows: u32,
        good_windows: u32,
        cooldown_ticks: u32,
        generation: u64,
        thresholds: mhop_rpc::TransportThresholds,
    }

    impl Default for SwitchEvidence {
        fn default() -> Self {
            Self {
                code: "unknown",
                loss: None,
                samples: 0,
                rtt_ms: None,
                bad_windows: 0,
                good_windows: 0,
                cooldown_ticks: 0,
                generation: 0,
                thresholds: mhop_rpc::TransportThresholds::default(),
            }
        }
    }

    impl SwitchEvidence {
        fn into_switch(
            self,
            from: TransportKind,
            to: TransportKind,
            detail: &str,
            at_ms: u64,
            elapsed_ms: Option<u64>,
        ) -> mhop_rpc::TransportSwitch {
            mhop_rpc::TransportSwitch {
                at_ms,
                from: from.as_str().into(),
                to: to.as_str().into(),
                code: self.code.into(),
                detail: detail.to_string(),
                loss: self.loss,
                samples: self.samples,
                rtt_ms: self.rtt_ms,
                bad_windows: self.bad_windows,
                good_windows: self.good_windows,
                cooldown_ticks: self.cooldown_ticks,
                generation: self.generation,
                thresholds: self.thresholds,
                elapsed_ms,
            }
        }
    }

    /// 事件 detail 用同一份结构化证据；额外保留 `reason` 兼容旧读取方。
    fn switch_detail(switch: &mhop_rpc::TransportSwitch, reason: &str) -> String {
        let mut value = serde_json::to_value(switch).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(obj) = value.as_object_mut() {
            obj.insert(
                "reason".into(),
                serde_json::Value::String(reason.to_string()),
            );
        }
        value.to_string()
    }

    struct WssController {
        router: Router,
        hub: Arc<UdpHub>,
        /// ADR-0019：出站拨号的链路认证上下文（身份密钥 + 入网凭据快照）。
        auth: Arc<AuthCtx>,
        state: StdMutex<HashMap<NodeId, PeerState>>,
        policy: SharedPolicy,
        /// Phase C：对外暴露的阈值与档位快照（控制 API 读取）。
        policy_state: Arc<mhop_rpc::PolicyState>,
        /// D8-P3：本实例的事件日志（档位切换事件不得写进别的实例）。
        events: Arc<mhop_rpc::EventLog>,
    }

    impl WssController {
        fn state_get(&self, peer: NodeId) -> PeerState {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&peer)
                .cloned()
                .unwrap_or_default()
        }

        fn state_update(&self, peer: NodeId, f: impl FnOnce(&mut PeerState)) {
            let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
            f(map.entry(peer).or_default());
        }

        fn policy_begin_cooldown(&self, peer: NodeId) {
            let mut policy = self.policy.lock().unwrap_or_else(|e| e.into_inner());
            policy.begin_cooldown(peer);
        }

        async fn switch_to_wss(
            &self,
            peer: &WsPeer,
            epoch: &Arc<Epoch>,
            observed: Option<&Arc<dyn PeerLink>>,
            reason: &str,
            evidence: SwitchEvidence,
        ) -> Result<()> {
            let started = StdInstant::now();
            // ADR-0019：普通节点端点必须完成双向链路认证；中继端点（is_relay）
            // 走既有无认证路径（准入由中继 token/room 承担，ADR-0009）。
            let link = connect_authenticated(peer, &self.auth, epoch).await?;
            let link = Arc::new(link);
            spawn_ws_heartbeat(&link, epoch.ping_interval, epoch.ping_timeout);
            let bound = BoundLink::new(link, WssDirection::Outbound, epoch, None);
            let installed = self
                .router
                .install_link_if(peer.node_id, bound, |current| {
                    let guard = self.auth.settings.guard(epoch)?;
                    let elected = peer.initiator
                        && current
                            .is_some_and(|l| l.wss_direction() == Some(WssDirection::Inbound));
                    if !same_link(current, observed) && !elected {
                        return None;
                    }
                    if let Some(addr) = current.and_then(|l| l.peer_addr()) {
                        self.hub.forget_channel(addr);
                    }
                    Some(guard)
                })
                .await?;
            anyhow::ensure!(installed, "配置或链路已变化，保留当前链路");
            let code = evidence.code;
            let at_ms = punch_runtime::unix_now_ms();
            let switch = evidence.into_switch(
                self.state_get(peer.node_id).kind,
                TransportKind::Wss,
                reason,
                at_ms,
                Some(started.elapsed().as_millis() as u64),
            );
            self.state_update(peer.node_id, |st| {
                st.kind = TransportKind::Wss;
                st.last_attempt = Some(started);
                st.reason = Some(reason.to_string());
                st.since_ms = Some(at_ms);
                st.last_error = None;
                st.last_error_at_ms = None;
                // 同一档位的链路重建只刷新原因，不再伪造一条“切换”记录。
                if switch.from != switch.to {
                    st.push_switch(switch.clone());
                }
            });
            tracing::info!(
                peer = %peer.node_id,
                reason,
                code,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "已切换到 WSS（只更换 PeerLink，E2E 会话保持不变）"
            );
            let message = match code {
                "policy_degrade" => format!("UDP 质量劣化，已降级到 WSS：{reason}"),
                "link_rebuild" => format!("链路缺失，已重建 WSS 链路：{reason}"),
                "link_initial" => format!("已建立 WSS 链路：{reason}"),
                _ => format!("传输档位切换到 WSS：{reason}"),
            };
            let detail = switch_detail(&switch, reason);
            self.events.emit(
                mhop_rpc::EventKind::TransportDegraded,
                if code == "link_initial" {
                    mhop_rpc::Severity::Info
                } else {
                    mhop_rpc::Severity::Warn
                },
                Some(peer.node_id.to_string()),
                message,
                Some(detail),
            );
            Ok(())
        }

        async fn switch_to_udp(
            &self,
            peer: &WsPeer,
            epoch: &Arc<Epoch>,
            observed: Option<&Arc<dyn PeerLink>>,
            reason: &str,
            evidence: SwitchEvidence,
        ) -> Result<()> {
            let started = StdInstant::now();
            let installed = self
                .router
                .stage_link_with(peer.node_id, |current| {
                    let guard = self.auth.settings.guard(epoch)?;
                    if current?.wss_direction().is_none() || !same_link(current, observed) {
                        return None;
                    }
                    Some((
                        Arc::new(self.hub.fresh_udp_channel(peer.udp_addr, peer.is_relay)),
                        guard,
                    ))
                })
                .await?;
            anyhow::ensure!(installed, "配置或链路已变化，保留当前链路");
            self.router.publish_link_change().await?;
            let at_ms = punch_runtime::unix_now_ms();
            let switch = evidence.into_switch(
                self.state_get(peer.node_id).kind,
                TransportKind::Udp,
                reason,
                at_ms,
                Some(started.elapsed().as_millis() as u64),
            );
            self.state_update(peer.node_id, |st| {
                st.kind = TransportKind::Udp;
                st.reason = Some(reason.to_string());
                st.since_ms = Some(at_ms);
                st.last_error = None;
                st.last_error_at_ms = None;
                st.push_switch(switch.clone());
            });
            tracing::info!(
                peer = %peer.node_id,
                reason,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "已回切 UDP（只更换 PeerLink，E2E 会话保持不变）"
            );
            let detail = switch_detail(&switch, reason);
            self.events.emit(
                mhop_rpc::EventKind::TransportRecovered,
                mhop_rpc::Severity::Info,
                Some(peer.node_id.to_string()),
                format!("UDP 质量恢复，已回切 UDP：{reason}"),
                Some(detail),
            );
            Ok(())
        }

        async fn run(self: Arc<Self>) {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Phase C：已生效的策略代次（控制 API 调参后自增）。
            let mut applied_generation = self.policy_state.generation();
            loop {
                tick.tick().await;
                let generation = self.policy_state.generation();
                if generation != applied_generation {
                    let thresholds = self.policy_state.thresholds();
                    {
                        let mut policy = self.policy.lock().unwrap_or_else(|e| e.into_inner());
                        policy.set_thresholds(thresholds);
                        // 护栏：换了阈值先冷却一轮，绝不立刻切换（避免把自己切进抖动）。
                        policy.begin_cooldown_all();
                    }
                    applied_generation = generation;
                    tracing::info!(
                        generation,
                        loss_bad = thresholds.loss_bad,
                        rtt_bad_ms = thresholds.rtt_bad_ms,
                        loss_good = thresholds.loss_good,
                        rtt_good_ms = thresholds.rtt_good_ms,
                        consecutive_bad = thresholds.consecutive_bad,
                        consecutive_good = thresholds.consecutive_good,
                        cooldown_ticks = thresholds.cooldown_ticks,
                        "传输策略阈值已更新（进入冷却）"
                    );
                    self.events.emit(
                        mhop_rpc::EventKind::Config,
                        mhop_rpc::Severity::Info,
                        None,
                        format!("传输策略阈值已更新（代次 {generation}，进入冷却）"),
                        Some(
                            serde_json::json!({
                                "lossBad": thresholds.loss_bad,
                                "rttBadMs": thresholds.rtt_bad_ms,
                                "lossGood": thresholds.loss_good,
                                "rttGoodMs": thresholds.rtt_good_ms,
                                "consecutiveBad": thresholds.consecutive_bad,
                                "consecutiveGood": thresholds.consecutive_good,
                                "cooldownTicks": thresholds.cooldown_ticks,
                            })
                            .to_string(),
                        ),
                    );
                }
                // 每 tick 读取共享邻居表快照（配置热加载后立即生效；ISS-P2-09）。
                let Some(epoch) = self.auth.settings.snapshot() else {
                    continue;
                };
                for peer in &epoch.peers {
                    let current = self.router.current_link(peer.node_id).await;
                    let direction = current.as_ref().and_then(|l| l.wss_direction());
                    if current.is_none() || (peer.ws_only && direction.is_none()) {
                        // P2-4：链路缺失不再把邻居从快照里删掉——否则界面只会“消失”，
                        // 看不到正在重建、上一次档位与失败原因。保留最后生效档位并标 missing。
                        self.state_update(peer.node_id, |s| {
                            s.missing_ticks = s.missing_ticks.saturating_add(1);
                        });
                        let st = self.state_get(peer.node_id);
                        // 中继不会回拨；节点间只有发起方立即拨号，另一方延迟兜底。
                        let should_dial = peer.outbound_required
                            || (!peer.ws_only && st.kind == TransportKind::Wss)
                            || peer.initiator
                            || st.missing_ticks >= 10;
                        let backoff_ok = st
                            .last_attempt
                            .map(|t| t.elapsed() >= Duration::from_secs(3))
                            .unwrap_or(true);
                        let initial = st.since_ms.is_none();
                        let (code, reason) = if initial {
                            ("link_initial", "首次建立 WSS 链路")
                        } else {
                            ("link_rebuild", "链路缺失，重建 WSS")
                        };
                        let mut established = false;
                        if should_dial && backoff_ok {
                            let evidence = SwitchEvidence {
                                code,
                                generation: self.policy_state.generation(),
                                thresholds: self.policy_state.thresholds(),
                                ..Default::default()
                            };
                            match self
                                .switch_to_wss(peer, &epoch, current.as_ref(), reason, evidence)
                                .await
                            {
                                Ok(()) => established = true,
                                Err(e) => {
                                    self.state_update(peer.node_id, |s| {
                                        s.last_attempt = Some(StdInstant::now());
                                        s.last_error = Some(e.to_string());
                                        s.last_error_at_ms = Some(punch_runtime::unix_now_ms());
                                    });
                                    tracing::warn!(
                                        peer = %peer.node_id,
                                        error = %e,
                                        "WSS 建链失败（退避后重试）"
                                    );
                                }
                            }
                        }
                        let after = self.state_get(peer.node_id);
                        self.policy_state.record_peer(mhop_rpc::PeerTransport {
                            peer: peer.node_id.to_string(),
                            transport: after.kind.as_str().into(),
                            reason: after.reason.clone(),
                            since_ms: after.since_ms,
                            loss: None,
                            samples: 0,
                            rtt_ms: None,
                            bad_windows: 0,
                            good_windows: 0,
                            cooldown_ticks: 0,
                            // 本 tick 重建成功就不是“缺失”了；失败的尝试只留 lastError。
                            link_missing: !established,
                            last_switch: after.last_switch.clone(),
                            switch_history: after.switch_history.clone(),
                            last_error: after.last_error.clone(),
                            last_error_at_ms: after.last_error_at_ms,
                        });
                        continue;
                    }

                    // P2-4：入站采纳 / UDP 恢复也是档位变化，必须留一条可解释的记录。
                    // 链路层跃迁没有本机质量样本，样本字段如实为空。
                    let before = self.state_get(peer.node_id);
                    let actual = if direction.is_some() {
                        TransportKind::Wss
                    } else {
                        TransportKind::Udp
                    };
                    let adopted = (before.kind != actual && before.since_ms.is_some()).then(|| {
                        let (code, detail) = if actual == TransportKind::Wss {
                            ("wss_adopted", "已采纳经认证的 WSS 链路（无本机质量样本）")
                        } else {
                            ("udp_restored", "链路已切回 UDP（无本机质量样本）")
                        };
                        SwitchEvidence {
                            code,
                            generation: self.policy_state.generation(),
                            thresholds: self.policy_state.thresholds(),
                            ..Default::default()
                        }
                        .into_switch(
                            before.kind,
                            actual,
                            detail,
                            punch_runtime::unix_now_ms(),
                            None,
                        )
                    });
                    self.state_update(peer.node_id, |s| {
                        s.missing_ticks = 0;
                        if s.kind != actual {
                            s.kind = actual;
                            s.reason = Some(
                                if direction.is_some() {
                                    "已采纳经认证的 WSS 链路"
                                } else {
                                    "UDP 链路已恢复"
                                }
                                .into(),
                            );
                            s.since_ms = Some(punch_runtime::unix_now_ms());
                            if let Some(switch) = adopted.clone() {
                                s.push_switch(switch);
                            }
                            s.last_error = None;
                            s.last_error_at_ms = None;
                            self.policy_begin_cooldown(peer.node_id);
                        }
                    });
                    if let Some(switch) = adopted {
                        self.events.emit(
                            if actual == TransportKind::Wss {
                                mhop_rpc::EventKind::TransportDegraded
                            } else {
                                mhop_rpc::EventKind::TransportRecovered
                            },
                            mhop_rpc::Severity::Info,
                            Some(peer.node_id.to_string()),
                            switch.detail.clone(),
                            Some(switch_detail(&switch, &switch.detail)),
                        );
                    }
                    let st = self.state_get(peer.node_id);
                    if peer.ws_only {
                        // 纯 WSS 邻居不参与 UDP 降级判定，但仍要出现在策略快照里
                        // （面板要能解释「这条链路为什么一定是 WSS」）。
                        self.policy_state.record_peer(mhop_rpc::PeerTransport {
                            peer: peer.node_id.to_string(),
                            transport: "wss".into(),
                            reason: Some("配置声明 ws_only（不参与 UDP 降级判定）".into()),
                            since_ms: st.since_ms,
                            last_switch: st.last_switch.clone(),
                            switch_history: st.switch_history.clone(),
                            last_error: st.last_error.clone(),
                            last_error_at_ms: st.last_error_at_ms,
                            ..Default::default()
                        });
                        continue;
                    }
                    // P4.1：WSS 模式下用 UDP 探针测量真实 UDP 健康（供回切判定）。
                    if st.kind == TransportKind::Wss {
                        if let Some(f) = self.router.prepare_udp_probe(peer.node_id).await {
                            let _ = self.hub.send_probe_to(peer.udp_addr, f).await;
                        }
                    }
                    let (loss, samples, rtt) = if st.kind == TransportKind::Wss {
                        self.router.udp_probe_quality(peer.node_id).await
                    } else {
                        (
                            self.router.measured_loss(peer.node_id).await,
                            self.router.loss_samples(peer.node_id).await,
                            self.router.measured_rtt(peer.node_id).await,
                        )
                    };
                    // P2-4：切换证据必须取**判定前**的计数——`observe` 一旦做出决定
                    // 就会清零 bad/good 并进入冷却，事后再读只能读到 0。
                    let generation = self.policy_state.generation();
                    let thresholds = self.policy_state.thresholds();
                    let (bad_before, good_before, cooldown_before) = {
                        let policy = self.policy.lock().unwrap_or_else(|e| e.into_inner());
                        policy.counters(peer.node_id)
                    };
                    let decision = {
                        let mut policy = self.policy.lock().unwrap_or_else(|e| e.into_inner());
                        policy.observe_link(
                            peer.node_id,
                            current.as_ref().expect("checked active link"),
                            st.kind,
                            loss,
                            samples,
                            rtt,
                        )
                    };
                    // Phase C：把本 tick 的判定进度与实测口径写进策略快照。
                    {
                        let (bad, good, cooldown) = {
                            let policy = self.policy.lock().unwrap_or_else(|e| e.into_inner());
                            policy.counters(peer.node_id)
                        };
                        self.policy_state.record_peer(mhop_rpc::PeerTransport {
                            peer: peer.node_id.to_string(),
                            transport: st.kind.as_str().to_string(),
                            reason: st.reason.clone(),
                            since_ms: st.since_ms,
                            loss: (samples > 0).then_some(loss),
                            samples,
                            rtt_ms: rtt,
                            bad_windows: bad,
                            good_windows: good,
                            cooldown_ticks: cooldown,
                            link_missing: false,
                            last_switch: st.last_switch.clone(),
                            switch_history: st.switch_history.clone(),
                            last_error: st.last_error.clone(),
                            last_error_at_ms: st.last_error_at_ms,
                        });
                    }
                    match decision {
                        Decision::Stay => {}
                        Decision::ToWss(reason) => {
                            if peer.initiator || st.missing_ticks >= 10 {
                                let evidence = SwitchEvidence {
                                    code: "policy_degrade",
                                    loss: (samples > 0).then_some(loss),
                                    samples,
                                    rtt_ms: rtt,
                                    bad_windows: bad_before,
                                    good_windows: good_before,
                                    cooldown_ticks: cooldown_before,
                                    generation,
                                    thresholds,
                                };
                                if let Err(e) = self
                                    .switch_to_wss(
                                        peer,
                                        &epoch,
                                        current.as_ref(),
                                        &reason,
                                        evidence,
                                    )
                                    .await
                                {
                                    self.state_update(peer.node_id, |s| {
                                        s.last_error = Some(e.to_string());
                                        s.last_error_at_ms = Some(punch_runtime::unix_now_ms());
                                    });
                                    tracing::warn!(peer = %peer.node_id, error = %e, "降级 WSS 失败（保持 UDP）");
                                }
                            } else {
                                // 非发起方等对端拨号；冷却避免每 3 个窗口重复触发。
                                self.policy_begin_cooldown(peer.node_id);
                                tracing::info!(
                                    peer = %peer.node_id,
                                    "检测到 UDP 质量差，等待发起方建立 WSS"
                                );
                            }
                        }
                        Decision::ToUdp(reason) => {
                            let evidence = SwitchEvidence {
                                code: "policy_recover",
                                loss: (samples > 0).then_some(loss),
                                samples,
                                rtt_ms: rtt,
                                bad_windows: bad_before,
                                good_windows: good_before,
                                cooldown_ticks: cooldown_before,
                                generation,
                                thresholds,
                            };
                            if let Err(e) = self
                                .switch_to_udp(peer, &epoch, current.as_ref(), &reason, evidence)
                                .await
                            {
                                tracing::warn!(peer = %peer.node_id, error = %e, "回切 UDP 失败（保持 WSS）");
                                self.state_update(peer.node_id, |s| {
                                    s.kind = TransportKind::Wss;
                                    s.last_error = Some(e.to_string());
                                    s.last_error_at_ms = Some(punch_runtime::unix_now_ms());
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    /// ISS-P1-07 回归：未认证的入站 WSS 不得顶替现有稳定链路。
    /// 证书复用 `mobihop-relay/tests/data/localhost.{cert,key}.pem`（同 relay_wss_tests）。
    #[cfg(test)]
    mod inbound_tests;
}

/// P4.1 遗留：**节点 ↔ 自建令牌中继经 WSS** 的端到端测试（真实 TLS+WS + 真实中继实现）。
///
/// 复刻 `run_with_shutdown` 的装配顺序：先按 `[[relays]]` 建 UDP 链路，再 [`install`]——
/// `ws_only` 邻居的 WSS 链路把它替换掉。中继的 UDP 地址在这里**故意指向黑洞端口**
/// （`127.0.0.1:9`，无监听），因此 `AuthAccept` **只可能沿 WSS 回来**：这是
/// 「UDP 被封时节点仍能接入中继」的直接证据，而非「两条路都能通」。
///
/// 数据面的 `0x06` 分流由 `tests/production_wiring.rs` 覆盖；此处用等价的几行 stand-in，
/// 只把 `RelayMgmt` 帧交给 `relay_control_loop`，本测试只关注传输与装配。
#[cfg(test)]
mod relay_wss_tests {
    use super::*;
    use mobihop_crypto::identity::IdentityKey;

    const TOKEN: &str = "node-relay-wss-token-2026";
    /// 无监听端口：任何发往此处的 UDP 帧必然丢失。
    const BLACKHOLE: &str = "127.0.0.1:9";

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../mobihop-relay/tests/data")
            .join(name)
    }

    /// 按 `NodeId` 与中继的大小关系挑一个节点身份。
    ///
    /// ⚠️ 不能用「随机生成 + 拒绝采样」：`NodeId = BLAKE3(公钥)[0..8]` 均匀分布，
    /// 谓词 `id < relay_id` 的单次成功概率只有 `relay_id / 2^64`。中继身份同样是随机的，
    /// 一旦它落在低位（前几字节为 0），512 次上限内几乎必然全部失败 ——
    /// 全量门禁实测到 `initiator_node_registers_to_relay_over_wss`
    /// 以「无法生成满足条件的节点身份」偶发 panic（单独重跑 3 次全绿）。
    ///
    /// 改为**确定性构造**：从固定种子递增派生身份，直到满足谓词。
    /// 派生是纯函数（`SigningKey::from_bytes(seed)` → `node_id()`），所以
    /// 同一谓词永远得到同一身份，结果可复现、不依赖运气，也不引入新的随机源。
    async fn pick_identity(pred: impl Fn(NodeId) -> bool) -> (IdentityKey, NodeId) {
        /// 域分隔：避免与任何其它「从种子派生身份」的实现撞同一批密钥。
        const DOMAIN: &[u8] = b"mh-pick-identity-test-seed";
        for counter in 0u32..1 << 20 {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&counter.to_le_bytes());
            seed[4..4 + DOMAIN.len()].copy_from_slice(DOMAIN);
            let key = IdentityKey::from_bytes(&seed);
            let id = key.node_id();
            if pred(id) {
                return (key, id);
            }
        }
        panic!("无法生成满足条件的节点身份（确定性派生 2^20 次仍不满足，谓词本身不可满足）");
    }

    fn registered(health: &Arc<StdMutex<HashMap<NodeId, RelaySessionState>>>, id: NodeId) -> bool {
        health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .map(|s| s.registered)
            .unwrap_or(false)
    }

    /// 纯 WSS 中继不会回拨，所以无论双方 NodeId 的顺序如何，节点都需主动拨号。
    async fn relay_wss_case(initiator: bool) {
        // 1) 真中继：只开 WSS 入站。
        //
        // 目录必须**逐用例唯一**：两个用例并行跑时若共用 `data_dir`，会读写同一份密钥文件，
        // 中继身份与实际运行的实例不一致（表现为「注册一直超时」的假失败）。
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mh-node-relay-wss-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (relay_identity, _) = mobihop_relay::load_or_generate_keys(&dir).unwrap();
        let relay_id = relay_identity.node_id();
        let server = mobihop_relay::RelayServer::start(mobihop_relay::RelayServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seeds: Vec::new(),
            admission: mobihop_relay::RelayConfig::new(TOKEN),
            tcp_listen: None,
            ws_listen: vec![mobihop_relay::RelayWsListen::new(
                "127.0.0.1:0".parse().unwrap(),
                fixture("localhost.cert.pem"),
                fixture("localhost.key.pem"),
            )],
        })
        .await
        .unwrap();
        let ws_port = server.ws_addrs()[0].port();

        // 2) 身份按与中继 NodeId 的大小关系挑选，分别为「立即拨号」与「控制器补拨」两条路径。
        let (identity, node_id) = pick_identity(|id| (id < relay_id) == initiator).await;

        let relay_hex = crate::config::hex_encode(&relay_id.0);
        let config: Config = toml::from_str(&format!(
            r#"
network_name = "wss-relay-test"
psk = "wss-relay-test-psk"
listen = "127.0.0.1:0"
virtual_ipv4 = "10.99.0.1/24"
ws_insecure_skip_verify = true

[[seeds]]
addr = "{BLACKHOLE}"
node_id = "{relay_hex}"
ws = "wss://localhost:{ws_port}/"
ws_only = true

[[relays]]
addr = "{BLACKHOLE}"
node_id = "{relay_hex}"
"#
        ))
        .unwrap();
        config.validate().unwrap();

        // ADR-0019：链路认证用身份副本（中继端点不走认证，但 install 统一持有）。
        let identity_wss = Arc::new(IdentityKey::from_bytes(&identity.to_bytes()));
        let (router, mut data_rx) = Router::new(identity, TunnelKey::generate()).unwrap();
        let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let hub = Arc::new(hub);

        // 起步顺序与 `run_with_shutdown` 一致：`[[relays]]` 先装 UDP 链路（此处链到黑洞）。
        let udp = hub.link_to(BLACKHOLE.parse().unwrap()).await;
        router.add_link(relay_id, Arc::new(udp)).await.unwrap();
        assert!(router.has_link(relay_id).await, "前置：UDP 链路已装入");

        // WSS 控制器不能把已有的 UDP 占位链路当成可用的 WSS。
        wss::install(
            &config,
            &router,
            &hub,
            identity_wss,
            &mhop_rpc::PolicyState::new(),
            None,
            Default::default(),
            mhop_rpc::EventLog::new(8),
        )
        .await
        .unwrap();

        // 3) `0x06` 分流（等价 stand-in）+ 节点侧 RelayMgmt 状态机。
        let (ctl_tx, ctl_rx) = mpsc::channel::<Bytes>(64);
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                if let Ok((header, _)) = decode_frame(&frame) {
                    if header.msg_type == MessageType::RelayMgmt {
                        // 有界通道：async 上下文不能丢 await；满时丢弃（与
                        // ISS-P2-08 丢帧语义一致，注册/心跳会重试）。
                        if let Err(e) = ctl_tx.try_send(frame) {
                            tracing::warn!(error = %e, "RelayMgmt 分流通道满，丢弃控制帧");
                        }
                    }
                }
            }
        });
        let health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        tokio::spawn(relay_control_loop(
            router.clone(),
            ctl_rx,
            Some(TOKEN.to_string()),
            Arc::new(StdMutex::new(vec![(
                relay_id,
                BLACKHOLE.parse().unwrap(),
                false,
            )])),
            Arc::new(StdMutex::new(None)),
            node_id,
            health.clone(),
        ));

        // 4) 等 AuthAccept 落地。UDP 目标是黑洞 ⇒ 只有 WSS 能把它送回来。
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline && !registered(&health, relay_id) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            registered(&health, relay_id),
            "20s 内未完成中继注册：WSS 链路没有承载 RelayMgmt"
        );
        assert_eq!(
            server.snapshot().active_sessions,
            1,
            "中继侧应有且只有一条（WSS）会话"
        );

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Phase 3 端到端：节点 `tcp_listen` 入站接受直连 TCP 对端首帧后自动接入 Router 并可双向交换帧。
    #[tokio::test]
    async fn node_tcp_listener_accepts_direct_tcp_peer_frame() {
        let (id_a, node_a) = pick_identity(|id| id.0[0] & 1 == 0).await;
        let (id_b, node_b) = pick_identity(|id| id != node_a).await;
        let (router_a, mut rx_a) = Router::new(id_a, TunnelKey::generate()).unwrap();
        let (router_b, _rx_b) = Router::new(id_b, TunnelKey::generate()).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener.local_addr().unwrap();
        let accept = tokio::spawn(run_node_tcp_accept_loop(listener, router_a.clone()));

        let link_b = mobihop_transport::TcpLink::connect_timeout(addr_a, Duration::from_secs(3))
            .await
            .unwrap();
        router_b.add_link(node_a, Arc::new(link_b)).await.unwrap();

        // B 发业务帧给 A：A 通过首帧识别 node_b、push_back 保留首帧，随后本地交付给 rx_a。
        let body = b"direct-tcp-mesh-frame";
        let hdr =
            mobihop_proto::Header::new(MessageType::Data, node_b, node_a, 1, body.len() as u16);
        let mut wire = Vec::new();
        mobihop_proto::encode_frame(&hdr, body, &mut wire).unwrap();
        router_b.send_frame(Bytes::from(wire)).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(frame) = rx_a.recv().await {
                if let Ok((h, payload)) = decode_frame(&frame) {
                    if h.msg_type == MessageType::Data {
                        return (h.src, payload.to_vec());
                    }
                }
            }
            panic!("rx_a 意外关闭");
        })
        .await
        .expect("5s 内 A 应收到 B 通过 TCP 直连发来的首帧");
        assert_eq!(received.0, node_b);
        assert_eq!(received.1, body);
        assert!(
            router_a.has_link(node_b).await,
            "A 应已将 B 接入 Router 邻居表"
        );

        accept.abort();
    }

    #[tokio::test]
    async fn initiator_node_registers_to_relay_over_wss() {
        relay_wss_case(true).await;
    }

    /// 反向用例：`ws_only` 中继**不**要求本节点 `NodeId` 更小。
    /// 若不是如此，大约一半节点将永远连不上纯 WSS 中继 —— 这是 `initiator`
    /// 规则最容易读错的地方（它只管「谁先拨」，以及非 `ws_only` 邻居的降级触发方）。
    #[tokio::test]
    async fn non_initiator_node_registers_to_relay_over_wss() {
        relay_wss_case(false).await;
    }

    /// N2：`[[relays]]` 只写 `localhost:端口`、NodeId 留空 —— 启动期自动发现（TOFU 钉扎）
    /// 后节点必须能真正注册进盲中继房间；发现结果与钉扎文件都要可追溯。
    #[tokio::test]
    async fn hostname_relay_is_discovered_then_registers() {
        let dir = std::env::temp_dir().join(format!(
            "mh-node-relay-discover-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (_relay_identity, _) = mobihop_relay::load_or_generate_keys(&dir).unwrap();
        let server = mobihop_relay::RelayServer::start(mobihop_relay::RelayServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seeds: Vec::new(),
            admission: mobihop_relay::RelayConfig::blind(),
            tcp_listen: None,
            ws_listen: Vec::new(),
        })
        .await
        .unwrap();
        let relay_id = server.node_id();
        let relay_port = server.local_addr().port();

        // 1) 用户配置：域名到达点 + 空 NodeId（N2 的唯一新增写法）。
        let config: Config = toml::from_str(&format!(
            r#"
network_name = "discover-test"
psk = "discover-test-psk"
listen = "127.0.0.1:0"
virtual_ipv4 = "10.99.0.2/24"

[[relays]]
addr = "localhost:{relay_port}"
node_id = ""
blind = true
"#
        ))
        .unwrap();
        config.validate().unwrap();
        let (identity, node_id) = pick_identity(|_| true).await;
        let room_tag = crate::config::relay_room_tag(&kdf::psk(&config.network_name, &config.psk));

        // 2) 启动期解析：域名 → 发现 → 钉扎。
        let resolved =
            crate::bootstrap::resolve_relays(&config.relays, node_id, Some(room_tag), &dir).await;
        assert_eq!(resolved.len(), 1, "发现失败时该中继会被跳过");
        assert_eq!(resolved[0].node_id, relay_id.to_string());
        assert_eq!(
            resolved[0].addr.raw(),
            format!("localhost:{relay_port}"),
            "运行时地址必须保留用户输入原样，TOML 才能原样回写"
        );
        let pins = std::fs::read_to_string(dir.join("bootstrap-pins.json")).unwrap();
        assert!(
            pins.contains(&relay_id.to_string()),
            "首次发现必须写入 TOFU 钉扎：{pins}"
        );

        // 3) 用解析结果装配链路（与 `run_with_shutdown` 同一顺序）并注册。
        let relay_addr = resolved[0].addr.socket();
        let (router, mut data_rx) = Router::new(identity, TunnelKey::generate()).unwrap();
        let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let hub = Arc::new(hub);
        let udp = hub.link_to(relay_addr).await;
        router.add_link(relay_id, Arc::new(udp)).await.unwrap();
        let (ctl_tx, ctl_rx) = mpsc::channel::<Bytes>(64);
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                if let Ok((header, _)) = decode_frame(&frame) {
                    if header.msg_type == MessageType::RelayMgmt {
                        let _ = ctl_tx.try_send(frame);
                    }
                }
            }
        });
        let health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        tokio::spawn(relay_control_loop(
            router.clone(),
            ctl_rx,
            None,
            Arc::new(StdMutex::new(vec![(relay_id, relay_addr, true)])),
            Arc::new(StdMutex::new(Some(room_tag))),
            node_id,
            health.clone(),
        ));
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline && !registered(&health, relay_id) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            registered(&health, relay_id),
            "20s 内未注册：域名中继的发现结果没有真正用于注册"
        );
        assert_eq!(server.room_count(), 1, "盲中继应因 Register 建出 1 个房间");

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Phase 3 端到端：`[[relays]] tcp = true` 时，自动发现走 TCP、出站建链走 `run_tcp_outbound_loop`，
    /// 在完全不使用 UDP 的情况下完成盲中继房间注册。
    #[tokio::test]
    async fn tcp_relay_discover_and_outbound_registration_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "mh-node-tcp-relay-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (_relay_identity, _) = mobihop_relay::load_or_generate_keys(&dir).unwrap();
        let server = mobihop_relay::RelayServer::start(mobihop_relay::RelayServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seeds: Vec::new(),
            admission: mobihop_relay::RelayConfig::blind(),
            tcp_listen: Some("127.0.0.1:0".parse().unwrap()),
            ws_listen: Vec::new(),
        })
        .await
        .unwrap();
        let relay_id = server.node_id();
        let tcp_addr = server.tcp_addr().expect("盲中继 TCP 监听应已绑定");
        // 注意：只填 TCP 端口，与 UDP 端口不同 ⇒ 保证整个流程 100% 走 TCP 而非 UDP。
        assert_ne!(tcp_addr.port(), server.local_addr().port());

        let config: Config = toml::from_str(&format!(
            r#"
network_name = "tcp-relay-test"
psk = "tcp-relay-test-psk"
listen = "127.0.0.1:0"
virtual_ipv4 = "10.99.3.2/24"

[[relays]]
addr = "127.0.0.1:{}"
node_id = ""
blind = true
tcp = true
"#,
            tcp_addr.port()
        ))
        .unwrap();
        config.validate().unwrap();
        let (identity, node_id) = pick_identity(|_| true).await;
        let room_tag = crate::config::relay_room_tag(&kdf::psk(&config.network_name, &config.psk));

        // 1) TCP Discover + TOFU 钉扎
        let resolved =
            crate::bootstrap::resolve_relays(&config.relays, node_id, Some(room_tag), &dir).await;
        assert_eq!(resolved.len(), 1, "TCP 盲中继自动发现必须成功");
        assert_eq!(resolved[0].node_id, relay_id.to_string());
        assert!(resolved[0].tcp);

        // 2) 通过 `run_tcp_outbound_loop` 建立 TCP 链路并完成盲中继房间注册
        let (router, mut data_rx) = Router::new(identity, TunnelKey::generate()).unwrap();
        let (ctl_tx, ctl_rx) = mpsc::channel::<Bytes>(64);
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                if let Ok((header, _)) = decode_frame(&frame) {
                    if header.msg_type == MessageType::RelayMgmt {
                        let _ = ctl_tx.try_send(frame);
                    }
                }
            }
        });
        let health: Arc<StdMutex<HashMap<NodeId, RelaySessionState>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let tcp_targets = Arc::new(StdMutex::new(vec![(relay_id, tcp_addr, true)]));
        let outbound = tokio::spawn(run_tcp_outbound_loop(
            router.clone(),
            tcp_targets,
            health.clone(),
        ));
        let ctrl = tokio::spawn(relay_control_loop(
            router.clone(),
            ctl_rx,
            None,
            Arc::new(StdMutex::new(vec![(relay_id, tcp_addr, true)])),
            Arc::new(StdMutex::new(Some(room_tag))),
            node_id,
            health.clone(),
        ));

        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline && !registered(&health, relay_id) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            registered(&health, relay_id),
            "15s 内未通过 TCP 完成盲中继注册"
        );
        assert_eq!(server.room_count(), 1, "TCP 盲中继应建出 1 个房间");

        outbound.abort();
        ctrl.abort();
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wss_install_does_not_wait_for_stalled_outbound_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let peer = NodeId([0x80; 8]);
        let (identity, _) = pick_identity(|id| id < peer).await;
        let config: Config = toml::from_str(&format!(
            r#"
network_name = "wss-relay-test"
psk = "wss-relay-test-psk"
listen = "127.0.0.1:0"
virtual_ipv4 = "10.99.0.1/24"
ws_insecure_skip_verify = true

[[seeds]]
addr = "{BLACKHOLE}"
node_id = "{peer}"
ws = "wss://{ws_addr}/"
ws_only = true
"#
        ))
        .unwrap();
        config.validate().unwrap();
        let identity_wss = Arc::new(IdentityKey::from_bytes(&identity.to_bytes()));
        let (router, _data_rx) = Router::new(identity, TunnelKey::generate()).unwrap();
        let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let hub = Arc::new(hub);
        let policy = mhop_rpc::PolicyState::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            wss::install(
                &config,
                &router,
                &hub,
                identity_wss,
                &policy,
                None,
                Default::default(),
                mhop_rpc::EventLog::new(8),
            ),
        )
        .await
        .expect("setup must not wait for the outbound handshake")
        .unwrap();
        let (_stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the controller must dial on its first tick")
            .unwrap();
        assert!(policy.snapshot().peers.is_empty());
    }
}

/// 节点 ↔ 节点 WSS 建链收敛测试（真实 TLS+WS，无中继）。
///
/// 覆盖：发起方（NodeId 较小）启动即拨号 + 对端入站采纳；非发起方不主动拨号，
/// 仅靠入站收敛。**不**覆盖互拨孤儿链路清理（那需要链路抖动 fault injection，
/// 现有 harness 不具备），但把 install/controller/inbound 采纳整条路径跑通。
#[cfg(test)]
mod node_node_wss_tests {
    use super::*;
    use mobihop_crypto::identity::IdentityKey;

    const BLACKHOLE: &str = "127.0.0.1:9";

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../mobihop-relay/tests/data")
            .join(name)
    }

    fn cert_path() -> std::path::PathBuf {
        fixture("localhost.cert.pem")
    }
    fn key_path() -> std::path::PathBuf {
        fixture("localhost.key.pem")
    }

    async fn run_case() {
        // 两个身份：A 为较小 NodeId（发起方），B 为较大（非发起方）。
        let (mut a_key, a_id, mut b_key, b_id) = loop {
            let ka = IdentityKey::generate();
            let kb = IdentityKey::generate();
            let ia = ka.node_id();
            let ib = kb.node_id();
            if ia != ib {
                if ia < ib {
                    break (ka, ia, kb, ib);
                } else {
                    break (kb, ib, ka, ia);
                }
            }
        };
        let _ = (&mut a_key, &mut b_key);

        let a_port: u16 = 19011;
        let b_port: u16 = 19012;
        let a_listen = format!("127.0.0.1:{}", a_port);
        let b_listen = format!("127.0.0.1:{}", b_port);
        let a_url = format!("wss://localhost:{}/", a_port);
        let b_url = format!("wss://localhost:{}/", b_port);

        let a_hex = crate::config::hex_encode(&b_id.0); // peer = B
        let b_hex = crate::config::hex_encode(&a_id.0); // peer = A

        let a_config: Config = toml::from_str(&format!(
            r#"
network_name = "node-node-wss-test"
psk = "node-node-wss-test-psk"
listen = "127.0.0.1:0"
virtual_ipv4 = "10.99.0.1/24"
ws_insecure_skip_verify = true

[[seeds]]
addr = "{BLACKHOLE}"
node_id = "{a_hex}"
ws = "{b_url}"
ws_only = true

[[ws_listen]]
addr = "{a_listen}"
            cert = "{cert}"
            key = "{key}"
"#,
            cert = cert_path().display().to_string().replace('\\', "/"),
            key = key_path().display().to_string().replace('\\', "/"),
        ))
        .unwrap();
        a_config.validate().unwrap();

        let b_config: Config = toml::from_str(&format!(
            r#"
network_name = "node-node-wss-test"
psk = "node-node-wss-test-psk"
listen = "127.0.0.1:0"
virtual_ipv4 = "10.99.0.2/24"
ws_insecure_skip_verify = true

[[seeds]]
addr = "{BLACKHOLE}"
node_id = "{b_hex}"
ws = "{a_url}"
ws_only = true

[[ws_listen]]
addr = "{b_listen}"
            cert = "{cert}"
            key = "{key}"
"#,
            cert = cert_path().display().to_string().replace('\\', "/"),
            key = key_path().display().to_string().replace('\\', "/"),
        ))
        .unwrap();
        b_config.validate().unwrap();

        // 装配 B 先（监听就绪），再 A（发起方立刻拨号）。
        // ADR-0019：两端都需要身份副本供双向链路认证。
        let b_key_wss = Arc::new(IdentityKey::from_bytes(&b_key.to_bytes()));
        let a_key_wss = Arc::new(IdentityKey::from_bytes(&a_key.to_bytes()));
        let (router_b, _data_rx_b) = Router::new(b_key, TunnelKey::generate()).unwrap();
        let (hub_b, _inc_b) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let hub_b = Arc::new(hub_b);
        wss::install(
            &b_config,
            &router_b,
            &hub_b,
            b_key_wss,
            &mhop_rpc::PolicyState::new(),
            None,
            Default::default(),
            mhop_rpc::EventLog::new(8),
        )
        .await
        .unwrap();

        let (router_a, _data_rx_a) = Router::new(a_key, TunnelKey::generate()).unwrap();
        let (hub_a, _inc_a) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let hub_a = Arc::new(hub_a);
        wss::install(
            &a_config,
            &router_a,
            &hub_a,
            a_key_wss,
            &mhop_rpc::PolicyState::new(),
            None,
            Default::default(),
            mhop_rpc::EventLog::new(8),
        )
        .await
        .unwrap();

        // 等 A 拨号 + B 入站采纳收敛。
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if router_a.has_link(b_id).await && router_b.has_link(a_id).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(router_a.has_link(b_id).await, "A 侧应与 B 建链");
        assert!(router_b.has_link(a_id).await, "B 侧应与 A 建链（入站采纳）");

        // 保持 controller 运行片刻，确认无 panic。
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn node_to_node_wss_converges() {
        run_case().await;
    }
}

// P4.1：降级判据（纯逻辑、确定性可单测；输入来自 P2.7 的 measured_loss/RTT）
// ---------------------------------------------------------------------------
mod ws_degrade {
    use super::*;
    use mhop_rpc::TransportThresholds;

    /// Phase C：判据阈值来自 `mhop_rpc::TransportThresholds`（可经控制 API 调参）。
    ///
    /// 下面这些常量只给测试用（断言默认值没有漂移），`WsDegradePolicy` 实际使用
    /// 运行期阈值；`defaults_match_legacy_constants` 保证两者不会悄悄分叉。
    #[cfg(test)]
    pub(super) const N_BAD: u32 = TransportThresholds::DEFAULT.consecutive_bad;
    #[cfg(test)]
    pub(super) const N_GOOD: u32 = TransportThresholds::DEFAULT.consecutive_good;
    #[cfg(test)]
    pub(super) const COOLDOWN_TICKS: u32 = TransportThresholds::DEFAULT.cooldown_ticks;
    #[cfg(test)]
    pub(super) const LOSS_BAD: f64 = TransportThresholds::DEFAULT.loss_bad;
    #[cfg(test)]
    pub(super) const RTT_BAD_MS: u32 = TransportThresholds::DEFAULT.rtt_bad_ms;
    #[cfg(test)]
    pub(super) const LOSS_GOOD: f64 = TransportThresholds::DEFAULT.loss_good;
    #[cfg(test)]
    pub(super) const RTT_GOOD_MS: u32 = TransportThresholds::DEFAULT.rtt_good_ms;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum TransportKind {
        Udp,
        Wss,
    }

    impl TransportKind {
        pub(super) fn as_str(self) -> &'static str {
            match self {
                Self::Udp => "udp",
                Self::Wss => "wss",
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) enum Decision {
        Stay,
        /// 降级原因（含当前阈值，便于面板解释「为什么切了」）。
        ToWss(String),
        /// 回切原因（含当前阈值与实测口径）。
        ToUdp(String),
    }

    #[derive(Default)]
    struct Counter {
        bad: u32,
        good: u32,
        cooldown: u32,
        /// UDP 档位下最近一次「样本足够」的判定结果（`Some(false)` = 差）。
        /// 供入站 WSS 采纳护栏使用：UDP 健康时不接受对端多拨的 WSS。
        udp_ok: Option<bool>,
        observed: Option<std::sync::Weak<dyn mobihop_transport::PeerLink>>,
        /// 本条链路已触发过实测降级；只在最近仍有劣化样本时允许对端接替。
        bad_at: Option<Instant>,
    }

    /// 每邻居独立计数器；观测频率由控制器固定为 1s。
    #[derive(Default)]
    pub(super) struct WsDegradePolicy {
        counters: HashMap<NodeId, Counter>,
        thresholds: TransportThresholds,
    }

    impl WsDegradePolicy {
        pub(super) fn new() -> Self {
            Self::default()
        }

        /// 应用调参后的阈值；计数器保留（观测口径不变）。
        pub(super) fn set_thresholds(&mut self, thresholds: TransportThresholds) {
            self.thresholds = thresholds;
        }

        /// 调参后对所有邻居强制一次冷却：新阈值不允许立刻把链路切走。
        pub(super) fn begin_cooldown_all(&mut self) {
            let ticks = self.thresholds.cooldown_ticks;
            for counter in self.counters.values_mut() {
                counter.cooldown = ticks;
                counter.bad = 0;
                counter.good = 0;
                counter.bad_at = None;
            }
        }

        #[cfg(test)]
        pub(super) fn udp_healthy(&self, peer: NodeId) -> bool {
            self.counters
                .get(&peer)
                .and_then(|c| c.udp_ok)
                .unwrap_or(false)
        }

        pub(super) fn bad_link(
            &self,
            peer: NodeId,
            current: &Arc<dyn mobihop_transport::PeerLink>,
        ) -> bool {
            self.counters.get(&peer).is_some_and(|c| {
                c.udp_ok == Some(false)
                    && c.bad_at
                        .is_some_and(|at| at.elapsed() <= Duration::from_secs(3))
                    && c.observed
                        .as_ref()
                        .is_some_and(|l| l.ptr_eq(&Arc::downgrade(current)))
            })
        }

        pub(super) fn observe_link(
            &mut self,
            peer: NodeId,
            link: &Arc<dyn mobihop_transport::PeerLink>,
            kind: TransportKind,
            loss: f64,
            samples: u32,
            rtt: Option<u32>,
        ) -> Decision {
            let c = self.counters.entry(peer).or_default();
            let current = Arc::downgrade(link);
            if !c.observed.as_ref().is_some_and(|l| l.ptr_eq(&current)) {
                c.observed = Some(current);
                c.bad_at = None;
                c.bad = 0;
                c.good = 0;
            }
            let decision = self.observe(peer, kind, loss, samples, rtt);
            let c = self.counters.get_mut(&peer).expect("just observed");
            c.bad_at = (c.udp_ok == Some(false)
                && (c.bad_at.is_some() || matches!(decision, Decision::ToWss(_))))
            .then(Instant::now);
            decision
        }

        /// 某邻居的 `(连续差窗, 连续好窗, 剩余冷却)`，用于面板展示判定进度。
        pub(super) fn counters(&self, peer: NodeId) -> (u32, u32, u32) {
            self.counters
                .get(&peer)
                .map(|c| (c.bad, c.good, c.cooldown))
                .unwrap_or((0, 0, 0))
        }

        /// 切换/采纳链路后进入冷却（观测 tick 数），避免 UDP 未恢复时来回抖动。
        pub(super) fn begin_cooldown(&mut self, peer: NodeId) {
            let ticks = self.thresholds.cooldown_ticks;
            self.counters.entry(peer).or_default().cooldown = ticks;
        }

        /// 单次观测（每 tick 每邻居一次）。纯函数式：无时间依赖，测试可确定性驱动。
        pub(super) fn observe(
            &mut self,
            peer: NodeId,
            kind: TransportKind,
            loss: f64,
            samples: u32,
            rtt_ms: Option<u32>,
        ) -> Decision {
            let counter = self.counters.entry(peer).or_default();
            let t = self.thresholds;
            let enough = samples >= mobihop_routing::router::LOSS_MIN_SAMPLES;
            // 样本不足（P2.7 LOSS_MIN_SAMPLES 门槛）时**不判差也不判好**，避免抖动误切。
            let bad_loss = enough && loss > t.loss_bad;
            let bad_rtt = enough && rtt_ms.map(|r| r > t.rtt_bad_ms).unwrap_or(false);
            let good_loss = enough && loss < t.loss_good;
            let good_rtt = enough && rtt_ms.map(|r| r <= t.rtt_good_ms).unwrap_or(false);

            counter.udp_ok =
                (kind == TransportKind::Udp && enough).then_some(!(bad_loss || bad_rtt));
            if counter.cooldown > 0 {
                counter.cooldown -= 1;
                return Decision::Stay;
            }

            match kind {
                TransportKind::Udp => {
                    counter.good = 0;
                    if bad_loss || bad_rtt {
                        counter.bad = counter.bad.saturating_add(1);
                    } else {
                        counter.bad = 0;
                    }
                    if counter.bad >= t.consecutive_bad {
                        counter.bad = 0;
                        counter.cooldown = t.cooldown_ticks;
                        // P2-4：原因写**末窗实测值**，避免“连续 3 窗丢包”被误读成
                        // 3 个窗口都因丢包触发（可能是丢包 + RTT 混合判差）。
                        if bad_loss {
                            Decision::ToWss(format!(
                                "UDP 连续 {} 窗判差（末窗丢包 {:.1}% > {}%）",
                                t.consecutive_bad,
                                loss * 100.0,
                                (t.loss_bad * 100.0).round() as u32
                            ))
                        } else {
                            Decision::ToWss(format!(
                                "UDP 连续 {} 窗判差（末窗 RTT {}ms > {}ms）",
                                t.consecutive_bad,
                                rtt_ms.unwrap_or(0),
                                t.rtt_bad_ms
                            ))
                        }
                    } else {
                        Decision::Stay
                    }
                }
                TransportKind::Wss => {
                    counter.bad = 0;
                    if good_loss && good_rtt {
                        counter.good = counter.good.saturating_add(1);
                    } else {
                        counter.good = 0;
                    }
                    if counter.good >= t.consecutive_good {
                        counter.good = 0;
                        counter.cooldown = t.cooldown_ticks;
                        Decision::ToUdp(format!(
                            "UDP 探针连续 {} 窗良好（丢包 {:.1}% < {}% 且 RTT {}ms ≤{}ms）",
                            t.consecutive_good,
                            loss * 100.0,
                            (t.loss_good * 100.0).round() as u32,
                            rtt_ms.unwrap_or(0),
                            t.rtt_good_ms
                        ))
                    } else {
                        Decision::Stay
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod ws_degrade_tests {
    use super::ws_degrade::*;
    use mobihop_proto::NodeId;

    const PEER: NodeId = NodeId([1, 2, 3, 4, 5, 6, 7, 8]);
    const SAMPLES: u32 = 20;

    #[test]
    fn udp_degrades_only_after_three_consecutive_bad_windows() {
        let mut p = WsDegradePolicy::new();
        assert_eq!(
            p.observe(PEER, TransportKind::Udp, 0.5, SAMPLES, Some(50)),
            Decision::Stay
        );
        assert_eq!(
            p.observe(PEER, TransportKind::Udp, 0.5, SAMPLES, Some(50)),
            Decision::Stay
        );
        assert_eq!(
            p.observe(PEER, TransportKind::Udp, 0.5, SAMPLES, Some(50)),
            Decision::ToWss("UDP 连续 3 窗判差（末窗丢包 50.0% > 20%）".to_string())
        );
    }

    #[test]
    fn defaults_match_legacy_constants() {
        let d = mhop_rpc::TransportThresholds::default();
        assert_eq!(d.consecutive_bad, N_BAD);
        assert_eq!(d.consecutive_good, N_GOOD);
        assert_eq!(d.cooldown_ticks, COOLDOWN_TICKS);
        assert_eq!(d.loss_bad, LOSS_BAD);
        assert_eq!(d.rtt_bad_ms, RTT_BAD_MS);
        assert_eq!(d.loss_good, LOSS_GOOD);
        assert_eq!(d.rtt_good_ms, RTT_GOOD_MS);
    }

    #[test]
    fn udp_health_flag_tracks_samples_and_quality() {
        let mut p = WsDegradePolicy::new();
        assert!(
            !p.udp_healthy(PEER),
            "无样本时不得断言 UDP 健康（否则会拒绝必要的 WSS）"
        );
        p.observe(PEER, TransportKind::Udp, 0.9, 3, Some(50));
        assert!(!p.udp_healthy(PEER), "样本不足时同样不得断言健康");
        p.observe(PEER, TransportKind::Udp, 0.0, SAMPLES, Some(20));
        assert!(p.udp_healthy(PEER));
        p.observe(PEER, TransportKind::Udp, 0.5, SAMPLES, Some(50));
        assert!(!p.udp_healthy(PEER), "窗口变差后必须重新允许 WSS");
    }

    #[test]
    fn insufficient_samples_never_trigger_switch() {
        let mut p = WsDegradePolicy::new();
        for _ in 0..10 {
            assert_eq!(
                p.observe(PEER, TransportKind::Udp, 1.0, 3, Some(500)),
                Decision::Stay,
                "样本不足不得误判（P2.7 LOSS_MIN_SAMPLES 门槛）"
            );
        }
    }

    #[test]
    fn high_rtt_alone_can_trigger_degrade() {
        let mut p = WsDegradePolicy::new();
        for _ in 0..2 {
            assert_eq!(
                p.observe(PEER, TransportKind::Udp, 0.0, SAMPLES, Some(400)),
                Decision::Stay
            );
        }
        assert_eq!(
            p.observe(PEER, TransportKind::Udp, 0.0, SAMPLES, Some(400)),
            Decision::ToWss("UDP 连续 3 窗判差（末窗 RTT 400ms > 300ms）".to_string())
        );
    }

    #[test]
    fn cooldown_prevents_immediate_flap_and_allows_recovery() {
        let mut p = WsDegradePolicy::new();
        for _ in 0..3 {
            p.observe(PEER, TransportKind::Udp, 0.5, SAMPLES, Some(50));
        }
        // 刚切换：冷却期内不得回切。
        for _ in 0..COOLDOWN_TICKS {
            assert_eq!(
                p.observe(PEER, TransportKind::Wss, 0.0, SAMPLES, Some(20)),
                Decision::Stay,
                "冷却期内不得回切"
            );
        }
        // 冷却结束后：连续 3 个良好窗口才回切（滞回）。
        assert_eq!(
            p.observe(PEER, TransportKind::Wss, 0.0, SAMPLES, Some(20)),
            Decision::Stay
        );
        assert_eq!(
            p.observe(PEER, TransportKind::Wss, 0.0, SAMPLES, Some(20)),
            Decision::Stay
        );
        assert_eq!(
            p.observe(PEER, TransportKind::Wss, 0.0, SAMPLES, Some(20)),
            Decision::ToUdp(
                "UDP 探针连续 3 窗良好（丢包 0.0% < 5% 且 RTT 20ms ≤150ms）".to_string()
            )
        );
    }

    #[test]
    fn alternating_quality_does_not_flap() {
        let mut p = WsDegradePolicy::new();
        for _ in 0..20 {
            p.observe(PEER, TransportKind::Udp, 0.1, SAMPLES, Some(50));
            p.observe(PEER, TransportKind::Udp, 0.5, SAMPLES, Some(50));
            assert_ne!(
                p.observe(PEER, TransportKind::Udp, 0.1, SAMPLES, Some(50)),
                Decision::ToWss("UDP 连续 3 窗判差（末窗丢包 50.0% > 20%）".to_string()),
                "好/差交替不得触发降级"
            );
        }
    }
}

#[cfg(test)]
mod ws_degrade_pipeline_tests {
    //! P4.1 验收（真实帧，非纯逻辑）：
    //!
    //! 1. 降级：真实 Ping/Pong 在 30% 丢包链路上测出 > 20% 丢包 ⇒ 策略连续 3 窗后 `ToWss`；
    //! 2. 回切：健康链路上按节点真实节奏（1s 一个）发 `0x08 UdpProbe`，
    //!    断言探针丢包 < 5% 且样本足够 ⇒ 策略连续 3 窗后 `ToUdp`。
    //!
    //! 第 2 条是修复 F1 的回归防线：修复前维护 tick（200ms）无条件记样本，
    //! 探针（1s 一个）会被算成约 80% 丢包，回切判据（<5%）永远不可能满足。
    use super::ws_degrade::{
        Decision, TransportKind, WsDegradePolicy, LOSS_BAD, LOSS_GOOD, N_BAD, N_GOOD,
    };
    use super::*;
    use mobihop_crypto::identity::{IdentityKey, TunnelKey};
    use mobihop_transport::{LinkConfig, MemoryNetwork, PeerLink};

    fn router() -> (Router, NodeId) {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (r, _data_rx) = Router::new(
            IdentityKey::from_bytes(&identity.to_bytes()),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let id = r.self_id();
        (r, id)
    }

    #[tokio::test]
    async fn lossy_udp_link_drives_policy_to_wss() {
        let (a, a_id) = router();
        let (b, b_id) = router();

        // 单向 30% 丢包：Ping/Pong 往返 ⇒ A 侧期望丢包约 51%，远超 LOSS_BAD(20%)。
        let net = MemoryNetwork::new(0x4A11_0001);
        let (link_ab, link_ba) = net.add_link(
            a_id,
            b_id,
            LinkConfig {
                loss_rate: 0.30,
                delay_ms: 5,
                ..Default::default()
            },
        );
        a.add_link(b_id, Arc::new(link_ab)).await.unwrap();
        b.add_link(a_id, Arc::new(link_ba)).await.unwrap();

        // 滑动窗口固定为 20 个样本。等窗口填满后再观察，避免测试在随机丢包
        // 序列的低谷采样：14 个样本时实际丢包率可能只有 2/14。
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let target_samples = 20;
        let (loss, samples) = loop {
            let loss = a.measured_loss(b_id).await;
            let samples = a.loss_samples(b_id).await;
            if samples >= target_samples {
                break (loss, samples);
            }
            assert!(
                std::time::Instant::now() < deadline,
                "滑动窗口未填满：samples={samples}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let rtt = a.measured_rtt(b_id).await;
        println!("降级前置：loss={loss:.4} samples={samples} rtt={rtt:?}");
        assert!(
            samples >= target_samples,
            "应积累完整 {target_samples} 个 Ping 样本，实际 {samples}"
        );
        assert!(
            loss > LOSS_BAD,
            "构造的 30% 单向丢包应超过差判据 {LOSS_BAD}，实际 {loss:.4}"
        );

        let mut policy = WsDegradePolicy::new();
        let mut last = Decision::Stay;
        for _ in 0..N_BAD {
            last = policy.observe(b_id, TransportKind::Udp, loss, samples, rtt);
        }
        assert!(
            matches!(last, Decision::ToWss(_)),
            "连续 {N_BAD} 窗 UDP 差应降级到 WSS，实际 {last:?}"
        );
    }

    #[tokio::test]
    async fn healthy_udp_probes_keep_loss_below_recovery_threshold() {
        let (a, a_id) = router();
        let (b, b_id) = router();

        let net = MemoryNetwork::new(0x4A11_0002);
        let (link_ab, link_ba) = net.add_link(
            a_id,
            b_id,
            LinkConfig {
                loss_rate: 0.0,
                delay_ms: 1,
                ..Default::default()
            },
        );
        let link_a: Arc<dyn PeerLink> = Arc::new(link_ab);
        a.add_link(b_id, link_a.clone()).await.unwrap();
        b.add_link(a_id, Arc::new(link_ba)).await.unwrap();

        // 复刻节点降级循环的发送节奏：每 1s 一个 UdpProbe，发送前登记（与 node.rs 同序）。
        for _ in 0..7 {
            let frame = a.prepare_udp_probe(b_id).await.unwrap();
            link_a.send_probe(frame).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }

        // 末尾几个探针的应答可能还排在 in-memory 链路上：整仓并发跑（同时有 20+ 个
        // 测试二进制抢 CPU）时实测出现过「samples 已够、RTT 还没落地 → None」与
        // 「在飞探针计入丢包分母（1/6 = 0.1667）」两种偶发失败（ISS-P2-02）。
        // 这里等**全部已发探针结清**（samples == 发送数且 RTT 落地）再断言，
        // 判据本身不变（等不到仍然失败）。
        let sent = 7u32;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut rtt = a.measured_udp_rtt(b_id).await;
        let mut samples = a.udp_probe_samples(b_id).await;
        let mut loss = a.measured_udp_loss(b_id).await;
        // 无损链路上所有探针都应得到应答；等「样本结清 + RTT 落地 + 丢包率收敛」
        // 后再断言，去掉对调度时机的依赖（等待超时仍走原断言给出真实失败原因）。
        while (rtt.is_none() || samples < sent || loss >= LOSS_GOOD)
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
            rtt = a.measured_udp_rtt(b_id).await;
            samples = a.udp_probe_samples(b_id).await;
            loss = a.measured_udp_loss(b_id).await;
        }

        let probe_loss = a.measured_udp_loss(b_id).await;
        let samples = a.udp_probe_samples(b_id).await;
        println!("回切前置：udp_loss={probe_loss:.4} samples={samples} rtt={rtt:?}");

        assert_eq!(samples, sent, "已发送的探针应全部进入测量窗口");
        assert!(
            probe_loss < LOSS_GOOD,
            "健康链路探针丢包必须 < {LOSS_GOOD}（修复前恒约 0.8），实际 {probe_loss:.4}"
        );
        let rtt = rtt.expect("探针应答应带回可测 RTT");
        assert!(rtt <= 150, "链路 RTT 应满足回切好判据，实际 {rtt}");

        // 回切判据现在确实可满足。
        let mut policy = WsDegradePolicy::new();
        let mut last = Decision::Stay;
        for _ in 0..N_GOOD {
            last = policy.observe(b_id, TransportKind::Wss, probe_loss, samples, Some(rtt));
        }
        assert!(
            matches!(last, Decision::ToUdp(_)),
            "连续 {N_GOOD} 窗 WSS 良好应回切 UDP，实际 {last:?}"
        );
    }
}

#[cfg(test)]
mod p44_candidates {
    use super::*;

    #[test]
    fn wildcard_ipv6_accepts_an_explicit_ipv4_public_candidate() {
        let v4 = "203.0.113.10".parse().unwrap();
        let v6 = "2001:db8::10".parse().unwrap();
        assert!(supports_udp_candidate_family(
            "[::]:41000".parse().unwrap(),
            v4
        ));
        assert!(supports_udp_candidate_family(
            "[::]:41000".parse().unwrap(),
            v6
        ));
        assert!(!supports_udp_candidate_family(
            "[::1]:41000".parse().unwrap(),
            v4
        ));
        assert!(!supports_udp_candidate_family(
            "0.0.0.0:41000".parse().unwrap(),
            v6
        ));
    }

    #[test]
    fn explicit_host_candidate_uses_only_the_bound_address() {
        let bound = "[::1]:41000".parse().unwrap();
        let snapshot = NetworkSnapshot::default();
        assert_eq!(
            local_host_candidates(
                bound,
                &snapshot,
                "test-tun",
                &[],
                ["192.168.1.10".parse().unwrap()],
            ),
            vec![CandidateAddr::from(bound)]
        );
    }

    #[test]
    fn automatic_host_candidates_use_listener_port_and_supported_families() {
        let mut snapshot = NetworkSnapshot::default();
        snapshot.up.insert("eth0".into());
        snapshot.up.insert("et_lab0".into());
        snapshot.up.insert("Tailscale".into());
        snapshot.up.insert("custom-overlay-2".into());
        snapshot.addresses.insert(
            "eth0".into(),
            vec![
                "192.168.1.10/24".into(),
                "100.64.88.9/32".into(),
                "2001:db8::10/64".into(),
            ],
        );
        snapshot
            .addresses
            .insert("et_lab0".into(), vec!["10.99.200.3/24".into()]);
        snapshot
            .addresses
            .insert("Tailscale".into(), vec!["100.100.1.2/32".into()]);
        snapshot
            .addresses
            .insert("custom-overlay-2".into(), vec!["10.77.22.1/24".into()]);
        let mesh_cidrs = vec!["10.77.22.0/24".parse().unwrap()];
        let preferred = [
            "10.99.200.3".parse().unwrap(),
            "100.64.88.9".parse().unwrap(),
        ];
        let ipv4 = CandidateAddr::from("192.168.1.10:41000".parse::<SocketAddr>().unwrap());
        let ipv6 = CandidateAddr::from("[2001:db8::10]:41000".parse::<SocketAddr>().unwrap());
        assert_eq!(
            local_host_candidates(
                "[::]:41000".parse().unwrap(),
                &snapshot,
                "test-tun",
                &mesh_cidrs,
                preferred,
            ),
            vec![ipv4, ipv6]
        );
        assert_eq!(
            local_host_candidates(
                "0.0.0.0:41000".parse().unwrap(),
                &snapshot,
                "test-tun",
                &mesh_cidrs,
                preferred,
            ),
            vec![ipv4]
        );
    }
}

#[cfg(test)]
mod relay_fallback_guard_tests {
    use super::may_fallback_to_relay;

    /// K12（U-28）回归：直连腿「配了但一直不通」时，配置声明的对端必须能建中继腿。
    ///
    /// K11 现场：A 与 B 互为配置 seed，直连端口被封 → 没有描述符 → 旧守卫直接 return →
    /// 20 分钟 0 吞吐（`egress_relay=0`）。
    #[test]
    fn configured_peer_without_descriptor_may_fall_back() {
        assert!(may_fallback_to_relay(false, true));
    }

    /// 有描述符的普通对端本来就可以回退（旧行为保持）。
    #[test]
    fn descriptor_holder_may_fall_back() {
        assert!(may_fallback_to_relay(true, false));
        assert!(may_fallback_to_relay(true, true));
    }

    /// 既没有描述符、也不是配置声明的对端 ⇒ 仍然不许建中继腿（不放宽认证边界）。
    #[test]
    fn unknown_peer_without_descriptor_is_refused() {
        assert!(!may_fallback_to_relay(false, false));
    }
}

#[cfg(test)]
mod inbound_trust_tests {
    use super::*;

    #[test]
    fn linkless_peer_is_trusted_but_live_link_source_change_is_not() {
        let configured: Vec<SocketAddr> = vec!["10.0.0.1:51820".parse().unwrap()];
        let targets: Vec<SocketAddr> = vec!["10.0.0.3:51820".parse().unwrap()];
        let unknown: SocketAddr = "10.0.0.9:51820".parse().unwrap();
        // 首次接触、断链重连、只剩过期描述符：都允许建链（数据面仍验 PSK）。
        assert!(inbound_candidate_trusted(
            &configured,
            &targets,
            unknown,
            false
        ));
        // 已有活链路时，源地址变化必须命中配置 / 打洞候选。
        assert!(!inbound_candidate_trusted(
            &configured,
            &targets,
            unknown,
            true
        ));
        assert!(inbound_candidate_trusted(
            &configured,
            &targets,
            configured[0],
            true
        ));
        assert!(inbound_candidate_trusted(
            &configured,
            &targets,
            targets[0],
            true
        ));
    }
}

#[cfg(test)]
mod tun_name_poisoned_tests {
    use super::*;

    fn err(msg: &str) -> DataPlaneError {
        DataPlaneError::Tun(msg.to_string())
    }

    #[test]
    fn file_not_found_is_detected_in_both_locales() {
        assert!(is_file_not_found_tun_error(&err(
            "tun device: 系统找不到指定的文件。 (os error 2)"
        )));
        assert!(is_file_not_found_tun_error(&err(
            "tun device: The system cannot find the file specified. (os error 2)"
        )));
        assert!(!is_file_not_found_tun_error(&err(
            "tun device: 另一个程序正在使用此文件 (os error 32)"
        )));
    }

    #[test]
    fn poisoned_name_fails_fast_after_budget() {
        let e = err("tun device: 系统找不到指定的文件。 (os error 2)");
        // 预算内仍按可恢复竞态重试（K4：上一个实例刚结束）。
        for attempt in 1..=super::TUN_FILE_NOT_FOUND_ATTEMPTS {
            assert!(!tun_name_poisoned(&e, attempt), "attempt={attempt}");
        }
        assert!(tun_name_poisoned(
            &e,
            super::TUN_FILE_NOT_FOUND_ATTEMPTS + 1
        ));
    }

    #[test]
    fn other_transient_errors_are_not_treated_as_poisoned() {
        let e = err("TUN 未就绪 (4319)");
        assert!(!tun_name_poisoned(&e, 19));
        assert!(is_transient_tun_error(&e));
    }

    /// TUN 创建超时必须走「换名」路径，不能当成同名字的瞬态错误继续重试。
    #[test]
    fn tun_create_timeout_is_classified_for_rename() {
        let e = err("TUN 创建超时（10s 未返回；上一次实例可能仍持有适配器）");
        assert!(is_tun_create_timeout(&e));
        assert!(!is_transient_tun_error(&e));
        assert!(!is_tun_create_timeout(&err("TUN 未就绪 (4319)")));
    }

    #[test]
    fn already_initialized_is_classified_for_immediate_rename() {
        let e = err("tun device: 试图在已完成初始化的对象上执行初始化操作。 (os error 1247)");
        assert!(is_tun_initialization_state_error(&e));
        assert!(!is_transient_tun_error(&e));
        assert!(!tun_name_poisoned(&e, 1));
        assert!(is_tun_initialization_state_error(&err(
            "tun device: An attempt was made to perform an initialization operation when initialization has already been completed. (os error 1247)"
        )));
        assert!(is_tun_initialization_state_error(&err(
            "tun device: ERROR_ALREADY_INITIALIZED"
        )));
        assert!(is_tun_initialization_state_error(&err(
            "tun device: 当文件已存在时，无法创建该文件。 (os error -2147024713)"
        )));
        assert!(is_tun_initialization_state_error(&err(
            "tun device: ERROR_ALREADY_EXISTS"
        )));
    }

    #[test]
    fn initialization_classifier_does_not_match_other_errors() {
        for message in [
            "tun device: The system cannot find the file specified. (os error 2)",
            "tun device: 另一个程序正在使用此文件 (os error 32)",
            "tun device: 另一个程序正在使用此文件 (os error 124)",
            "TUN 未就绪 (4319)",
        ] {
            assert!(
                !is_tun_initialization_state_error(&err(message)),
                "{message}"
            );
        }
    }

    /// 上次自愈记住的名字若也超时，换名必须跳过当前名，不能原地重试。
    #[test]
    fn next_tun_name_skips_the_current_name() {
        assert_eq!(next_tun_name("mhk1w", "mhk1w", 1), "mhk1w-2");
        assert_eq!(next_tun_name("mhk1w", "mhk1w-2", 1), "mhk1w-3");
        assert_eq!(next_tun_name("mhk1w", "mhk1w-3", 1), "mhk1w-4");
    }

    /// U-29 自愈：换名始终基于配置原名、后缀递增，不会叠成 `mhk1w-2-2`。
    #[test]
    fn auto_rename_derives_distinct_names_from_the_configured_base() {
        assert_eq!(auto_rename_tun_name("mhk1w", 1), "mhk1w-2");
        assert_eq!(auto_rename_tun_name("mhk1w", 2), "mhk1w-3");
        assert_eq!(
            auto_rename_tun_name("mhk1w", super::TUN_MAX_AUTO_RENAMES),
            "mhk1w-9",
            "换名次数上限与命名后缀必须对齐"
        );
    }

    /// U-29 自愈：自愈后用过的名字要能被记住（下次启动不再先撞一次坏名字）。
    #[test]
    fn effective_tun_name_is_remembered_and_cleared() {
        // 不用系统临时目录：受限环境（本机桌面沙箱）会拒绝写
        // `%LOCALAPPDATA%\Temp`，与仓库里 TEMP→target/mh-tmp 的约定也不一致。
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/mh-tmp/tun-name-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("测试目录");

        assert_eq!(remembered_tun_name(&dir), None);
        remember_tun_name(&dir, "mhk1w-2");
        assert_eq!(remembered_tun_name(&dir).as_deref(), Some("mhk1w-2"));

        clear_remembered_tun_name(&dir);
        assert_eq!(remembered_tun_name(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod listen_port_tests {
    use super::*;

    #[test]
    fn parses_windows_excluded_udp_ranges() {
        let text = "\n协议 udp 端口排除范围\n\n起始端口    结束端口\n----------    --------\n   51727       51826     *\n   51827       51926\n";
        assert_eq!(
            parse_excluded_udp_port_ranges(text),
            vec![(51727, 51826), (51827, 51926)]
        );
        assert!(parse_excluded_udp_port_ranges("没有数据").is_empty());
    }

    #[test]
    fn candidates_skip_windows_excluded_range_before_scanning_too_far() {
        // 复现真机：Hyper-V 连续保留 51727–51926，配置端口 51820 全段不可用。
        let primary: SocketAddr = "[::]:51820".parse().unwrap();
        let raw: SocketAddr = "0.0.0.0:51820".parse().unwrap();
        let excluded = vec![(51727, 51826), (51827, 51926)];
        let candidates = udp_listen_candidates(primary, Some(raw), &excluded);
        assert_eq!(candidates[0], primary);
        assert_eq!(candidates[1], raw);
        assert_eq!(
            candidates[2],
            "0.0.0.0:51927".parse::<SocketAddr>().unwrap(),
            "必须直接跳到排除段结束后的第一个端口"
        );
        assert!(candidates[2..].iter().all(|a| !excluded
            .iter()
            .any(|&(s, e)| a.port() >= s && a.port() <= e)));
    }

    #[test]
    fn candidates_keep_configured_port_first_when_not_excluded() {
        let primary: SocketAddr = "[::]:52018".parse().unwrap();
        let raw: SocketAddr = "0.0.0.0:52018".parse().unwrap();
        let candidates = udp_listen_candidates(primary, Some(raw), &[]);
        assert_eq!(candidates[0], primary);
        assert_eq!(candidates[1], raw);
        assert_eq!(
            candidates[2],
            "0.0.0.0:52019".parse::<SocketAddr>().unwrap()
        );
    }
}

#[cfg(test)]
mod multi_instance_tests {
    use super::*;

    fn cfg(tag: &str, network: &str, interface: &str, listen_port: u16, cidr: &str) -> Config {
        let data_dir = std::env::temp_dir().join(format!(
            "mobihop-d8-{tag}-{}-{listen_port}",
            std::process::id()
        ));
        let text = format!(
            r#"
network_name = "{network}"
psk = "{}"
interface_name = "{interface}"
data_dir = {data_dir:?}
listen = "127.0.0.1:{listen_port}"
virtual_ipv4 = "{cidr}"
node_alias = "d8-test"
stun_servers = []
port_mapping = "off"
"#,
            "11".repeat(32)
        );
        toml::from_str(&text).expect("测试配置应可解析")
    }

    #[test]
    fn accepts_two_isolated_configs() {
        let configs = vec![
            cfg("a", "net-a", "mha0", 31001, "10.91.1.1/24"),
            cfg("b", "net-b", "mhb0", 31002, "10.91.2.1/24"),
        ];
        validate_multi_instances(&configs).expect("两个独立配置应通过");
    }

    #[test]
    fn rejects_gateway_exit_and_unified_tunnel_even_on_first_instance() {
        // 回归：限制必须覆盖实例 #1，不能只从 skip(1) 开始检查。
        type Mutation = fn(&mut Config);
        type Case = (&'static str, Mutation, &'static str);
        let cases: Vec<Case> = vec![
            (
                "首实例宣告子网",
                |config: &mut Config| {
                    config.advertise_subnets = vec!["10.50.0.0/24".parse().unwrap()];
                    config.gateway_mode = Some("user-nat".into());
                    config.gateway_lan_ip = Some("10.50.0.1".parse().unwrap());
                },
                "子网网关",
            ),
            (
                "首实例配置出口",
                |config: &mut Config| {
                    config.exit_node = Some("11".repeat(8));
                },
                "exit_node",
            ),
            (
                "首实例启用统一隧道",
                |config: &mut Config| {
                    config.unified_tunnel = true;
                },
                "统一隧道",
            ),
            (
                "首实例配置额外路由",
                |config: &mut Config| {
                    config.routes = vec!["10.60.0.0/24".parse().unwrap()];
                },
                "routes",
            ),
            (
                "首实例启用自动虚拟地址",
                |config: &mut Config| {
                    config.virtual_ipv4_auto = true;
                },
                "virtual_ipv4_auto",
            ),
        ];
        for (name, mutate, expected) in cases {
            let mut a = cfg("a", "net-a", "mha0", 31003, "10.91.3.1/24");
            let b = cfg("b", "net-b", "mhb0", 31004, "10.91.4.1/24");
            mutate(&mut a);
            let error = validate_multi_instances(&[a, b]).unwrap_err().to_string();
            assert!(error.contains(expected), "{name}: {error}");
        }
    }

    /// D8-P4：设备名与 STUN 池按实例配置，不再要求进程级一致。
    #[test]
    fn allows_different_alias_and_stun_per_instance() {
        let mut a = cfg("a", "net-a", "mha0", 31121, "10.91.81.1/24");
        let mut b = cfg("b", "net-b", "mhb0", 31122, "10.91.82.1/24");
        a.node_alias = Some("home-box".into());
        b.node_alias = Some("office-box".into());
        a.stun_servers = vec!["stun-a.invalid:3478".into()];
        b.stun_servers = vec!["stun-b.invalid:3478".into()];
        validate_multi_instances(&[a.clone(), b.clone()]).expect("不同别名/STUN 应允许");
        assert_eq!(a.effective_alias().as_deref(), Some("home-box"));
        assert_eq!(b.effective_alias().as_deref(), Some("office-box"));
    }

    #[test]
    fn rejects_duplicate_network_name() {
        let configs = vec![
            cfg("a", "same-net", "mha0", 31011, "10.91.11.1/24"),
            cfg("b", "same-net", "mhb0", 31012, "10.91.12.1/24"),
        ];
        let error = validate_multi_instances(&configs).unwrap_err().to_string();
        assert!(error.contains("network_name"), "{error}");
    }

    #[test]
    fn rejects_duplicate_interface_name() {
        let configs = vec![
            cfg("a", "net-a", "same0", 31021, "10.91.21.1/24"),
            cfg("b", "net-b", "same0", 31022, "10.91.22.1/24"),
        ];
        let error = validate_multi_instances(&configs).unwrap_err().to_string();
        assert!(error.contains("interface_name"), "{error}");
    }

    #[test]
    fn rejects_overlapping_virtual_cidrs() {
        let configs = vec![
            cfg("a", "net-a", "mha0", 31031, "10.91.31.1/24"),
            cfg("b", "net-b", "mhb0", 31032, "10.91.31.2/24"),
        ];
        let error = validate_multi_instances(&configs).unwrap_err().to_string();
        assert!(error.contains("重叠"), "{error}");
    }

    #[test]
    fn rejects_shared_data_dir() {
        let mut a = cfg("a", "net-a", "mha0", 31041, "10.91.41.1/24");
        let mut b = cfg("b", "net-b", "mhb0", 31042, "10.91.42.1/24");
        b.data_dir = a.data_dir.clone();
        a.data_dir = b.data_dir.clone();
        let error = validate_multi_instances(&[a, b]).unwrap_err().to_string();
        assert!(error.contains("data_dir"), "{error}");
    }

    #[test]
    fn rejects_conflicting_udp_listen() {
        let configs = vec![
            cfg("a", "net-a", "mha0", 31051, "10.91.51.1/24"),
            cfg("b", "net-b", "mhb0", 31051, "10.91.52.1/24"),
        ];
        let error = validate_multi_instances(&configs).unwrap_err().to_string();
        assert!(error.contains("UDP listen"), "{error}");
    }

    /// D8-P3：每个实例都可以有自己的控制 API，端口互不冲突即可。
    #[test]
    fn allows_control_api_on_every_instance() {
        let mut a = cfg("a", "net-a", "mha0", 31101, "10.91.71.1/24");
        let mut b = cfg("b", "net-b", "mhb0", 31102, "10.91.72.1/24");
        a.local_api_listen = Some("127.0.0.1:31181".parse().unwrap());
        b.local_api_listen = Some("127.0.0.1:31182".parse().unwrap());
        validate_multi_instances(&[a, b]).expect("两个实例各开一个控制 API 应通过");
    }

    /// 端口冲突仍必须在启动前拒绝，否则第二个实例会在 bind 时才失败。
    #[test]
    fn rejects_conflicting_control_api_listen() {
        let mut a = cfg("a", "net-a", "mha0", 31111, "10.91.73.1/24");
        let mut b = cfg("b", "net-b", "mhb0", 31112, "10.91.74.1/24");
        a.local_api_listen = Some("127.0.0.1:31183".parse().unwrap());
        b.local_api_listen = Some("0.0.0.0:31183".parse().unwrap());
        let error = validate_multi_instances(&[a, b]).unwrap_err().to_string();
        assert!(error.contains("控制 API 监听地址冲突"), "{error}");
    }

    #[tokio::test]
    async fn run_multi_rejects_single_config_before_tun() {
        let config = cfg("a", "net-a", "mha0", 31061, "10.91.61.1/24");
        let error = run_multi(vec![config]).await.unwrap_err().to_string();
        assert!(error.contains("至少需要两个"), "{error}");
    }

    #[test]
    fn parses_ipv4_and_ipv6_packet_addresses() {
        let mut v4 = vec![0u8; 20];
        v4[0] = 0x45;
        v4[12..16].copy_from_slice(&[10, 0, 0, 1]);
        v4[16..20].copy_from_slice(&[10, 0, 0, 2]);
        assert_eq!(
            ip_packet_addrs(&v4),
            Some((
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
            ))
        );

        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(
            ip_packet_addrs(&v6),
            Some((
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ))
        );
        assert_eq!(ip_packet_addrs(&[]), None);
        assert_eq!(ip_packet_addrs(&[0x45; 19]), None);
    }
}

#[cfg(test)]
mod edge_announce_tests {
    use super::collect_announced_relays;
    use crate::config::Config;

    fn config_with_edge(edge: &str) -> Config {
        toml::from_str(&format!(
            "network_name = \"announce-net\"\npsk = \"announce-psk\"\nlisten = \"127.0.0.1:51820\"\n[edge]\n{edge}\n"
        ))
        .unwrap()
    }

    #[test]
    fn custom_edge_mode_is_still_announced_to_peers() {
        let config = config_with_edge("url = \"wss://relay.example.com\"");
        let announced = collect_announced_relays(&config, None);
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].kind, "cloudflareEdgeRoom");
        assert_eq!(announced[0].addr, "relay.example.com");
    }
}
