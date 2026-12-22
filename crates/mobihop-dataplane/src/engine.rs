//! ForwardingEngine 全流水线（ARCHITECTURE §4）。
//!
//! 三条异步循环 + 会话 actor：
//! - TUN 读：出站 IP 包 → 目的地址 LPM 解析 → 目的节点 → 会话加密 → Router 发送。
//! - 本地交付：Router `data_rx` 帧 → 会话解密/握手 → 入站 IP 包。
//! - TUN 写：解密后的入站 IP 包 → 写回本机协议栈。
//!
//! 中继路径完全复用 M2 [`Router`] 零拷贝转发（绝不解密过境载荷）。
//!
//! Harmony H1：`0x07 AgentRpcStream` 与 `0x04 Data` **同纪律** —— 走同一条 E2E 会话，
//! 在会话层解密后投递给本机智能体端点（**不写 TUN**）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use mobihop_crypto::identity::TunnelKey;
use mobihop_proto::{decode_frame, MessageType};
use mobihop_routing::Router;
use tokio::sync::mpsc;

use crate::dispatch::{DispatchDecision, Dispatcher};
use crate::ip;
use crate::pmtu_feedback::PmtuFeedbackHandle;
use crate::proxy::{FlowProtocol, FlowRequest, ProxyFlowBridge};
use crate::session::{InboundAgentRpc, SessionManager};
use crate::sink::{FrameSink, SinkKind};
use crate::tun::TunDevice;

/// TUN 写通道容量。
const TUN_WRITE_CAP: usize = 4096;
/// PLAT-3：单次 TUN 批量读/写上限（减少 Cortex-A9 上每包唤醒与 readiness 往返）。
const TUN_BATCH: usize = 32;
/// PLAT-3：Router 本地交付一次排空上限。
const INBOUND_BATCH: usize = 32;

/// ISS-P2-09：TUN 写失败次数（累计）。
///
/// 此前写协程遇错只 `break`，**不记数、不打日志**：TUN 设备被拔出 / 驱动异常时
/// 表现为“上行静默失效”，排障时看不到任何痕迹（与出站侧的
/// [`DropReason`] 丢弃计数对称）。
static TUN_WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// ISS-P2-09：TUN 写失败累计次数（观测）。
pub fn tun_write_errors() -> u64 {
    TUN_WRITE_ERRORS.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// 出站丢弃原因计数（P2.6 专项暴露的可观测性缺陷修复）
// ---------------------------------------------------------------------------

/// 出站包被丢弃的原因。
///
/// **为什么需要**：出站流水线原先对「解析不到 IP 目的」「查不到路由」**静默 `continue`**，
/// 且不计任何流量/丢弃计数 —— 真机排障时表现为「TX=0、ping 100% 丢包，但看不出为什么」
/// （P2.6 对称 NAT 矩阵装置就卡在这里，浪费了一整轮排查）。
/// 现按原因计数，运维可用 `mobihop status` 或控制台直接判断「是没路由还是包畸形」。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// IP 头非法/截断，取不到目的地址。
    NoIpDst,
    /// 目的 IP 在转发表与 Exit Node 中都无匹配（无路由）。
    NoRoute,
    /// 包超过 `MAX_PLAINTEXT`（会话层拒收，见 `SessionManager::outbound`）。
    SessionRejected,
    /// 分流器判为代理流，但没有装配 Proxy Flow Bridge（或没有流消费者）。
    ProxyUnbridged,
}

impl DropReason {
    /// 固定索引（用于原子计数数组；顺序即对外字段顺序）。
    const fn index(self) -> usize {
        match self {
            DropReason::NoIpDst => 0,
            DropReason::NoRoute => 1,
            DropReason::SessionRejected => 2,
            DropReason::ProxyUnbridged => 3,
        }
    }

    /// 全部原因（口径单一来源）。
    pub const ALL: [DropReason; 4] = [
        DropReason::NoIpDst,
        DropReason::NoRoute,
        DropReason::SessionRejected,
        DropReason::ProxyUnbridged,
    ];
}

/// 进程级丢弃计数（无锁、热路径仅一次 Relaxed 自增）。
static DROPS: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

/// 记录一次出站丢弃（热路径调用，代价 ≈ 一次原子自增）。
#[inline]
pub fn record_drop(reason: DropReason) {
    DROPS[reason.index()].fetch_add(1, Ordering::Relaxed);
}

/// 读取丢弃计数快照（顺序与 [`DropReason::ALL`] 一致）。
pub fn drop_counters() -> [u64; 4] {
    [
        DROPS[0].load(Ordering::Relaxed),
        DROPS[1].load(Ordering::Relaxed),
        DROPS[2].load(Ordering::Relaxed),
        DROPS[3].load(Ordering::Relaxed),
    ]
}

/// Phase G2：统一隧道装配（分流器 + Proxy Flow Bridge 入口）。
///
/// `flow_intents` 把「判定为代理流」的请求交给持有用户态协议栈的一方
/// （插件或后续 G2.x）；没有消费者时按 [`DropReason::ProxyUnbridged`] 计数。
pub struct UnifiedTunnel {
    pub dispatcher: Arc<Dispatcher>,
    pub bridge: Option<Arc<dyn ProxyFlowBridge>>,
    pub flow_intents: Option<mpsc::UnboundedSender<FlowRequest>>,
}

impl UnifiedTunnel {
    pub fn new(dispatcher: Arc<Dispatcher>) -> Self {
        Self {
            dispatcher,
            bridge: None,
            flow_intents: None,
        }
    }

    pub fn with_bridge(mut self, bridge: Arc<dyn ProxyFlowBridge>) -> Self {
        self.bridge = Some(bridge);
        self
    }

    pub fn with_flow_intents(mut self, tx: mpsc::UnboundedSender<FlowRequest>) -> Self {
        self.flow_intents = Some(tx);
        self
    }
}

/// 启动数据面流水线，返回会话管理句柄（供状态查询）。
///
/// 须在 tokio 运行时内调用。`data_rx` 为 [`Router::new`] 返回的本地交付接收端。
/// 保留 M3 起的两参数语义（无中继控制帧分流）；需要节点侧 RelayMgmt 处理时用
/// [`spawn_with_control`]。
pub fn spawn(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
) -> SessionManager {
    spawn_full(
        tun, router, data_rx, tunnel, network_id, psk, None, None, None, None,
    )
}

/// 完整装配：`control_tx` 用于把本地交付的 `0x06 RelayMgmt` 帧分流给节点侧
/// 注册/心跳状态机（M6 生产接线）；其余帧仍送 `SessionManager` 解密。
///
/// Exit Node：TUN 出站包目的 IP 若在 mesh 内按 LPM 解析，未命中则走
/// [`Router::resolve_or_exit`] 导向出口节点。
pub fn spawn_with_control(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control_tx: Option<mpsc::UnboundedSender<Bytes>>,
) -> SessionManager {
    spawn_full(
        tun, router, data_rx, tunnel, network_id, psk, control_tx, None, None, None,
    )
}

/// 完整装配（Harmony H1）：在 [`spawn_with_control`] 基础上接入 **智能体 RPC 通道**。
///
/// `agent_tx` 是入站智能体 RPC 帧的**投递端**（**解密后**的明文载荷）。
/// `0x07 AgentRpcStream` 帧走**同一条 E2E 会话**（与 `0x04 Data` 同纪律），
/// 在会话层解密后投递给本机智能体端点 —— 中继/过境节点永远只见密文。
#[allow(clippy::too_many_arguments)]
pub fn spawn_with_agent(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control_tx: Option<mpsc::UnboundedSender<Bytes>>,
    agent_tx: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    agent_responses: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
) -> SessionManager {
    spawn_full(
        tun,
        router,
        data_rx,
        tunnel,
        network_id,
        psk,
        control_tx,
        agent_tx,
        agent_responses,
        None,
    )
}

/// 完整装配：同时接入 RelayMgmt 控制帧分流 **与**智能体 RPC 通道。
///
/// 这是节点侧（`node.rs`）使用的入口 —— 两者可同时启用。
#[allow(clippy::too_many_arguments)]
pub fn spawn_with_control_and_agent(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control_tx: Option<mpsc::UnboundedSender<Bytes>>,
    agent_tx: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    agent_responses: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
) -> SessionManager {
    spawn_full(
        tun,
        router,
        data_rx,
        tunnel,
        network_id,
        psk,
        control_tx,
        agent_tx,
        agent_responses,
        None,
    )
}

/// Phase G2：统一隧道装配 —— 在 [`spawn_with_control_and_agent`] 之上接入分流器
/// （与可选的 Proxy Flow Bridge 入口）。不传时行为与 M6 完全一致。
#[allow(clippy::too_many_arguments)]
pub fn spawn_unified(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control_tx: Option<mpsc::UnboundedSender<Bytes>>,
    agent_tx: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    agent_responses: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    unified: Arc<UnifiedTunnel>,
) -> SessionManager {
    spawn_full(
        tun,
        router,
        data_rx,
        tunnel,
        network_id,
        psk,
        control_tx,
        agent_tx,
        agent_responses,
        Some(unified),
    )
}

/// ISS-P2-08：**有界**投递端的生产装配入口（推荐）。
///
/// 前 6 个参数与 [`spawn`] / [`spawn_full`] 一致；其后是：
/// - `control`：节点控制帧（`0x06 RelayMgmt`）投递端（**有界**）；
/// - `requests` / `responses`：智能体 RPC 请求 / 响应投递端（**有界**）；
/// - `unified`：统一隧道（分流器 + Proxy Flow Bridge）。
///
/// 与旧入口的差别只在投递端类型：有界通道满时**丢帧 + 计数**
/// （[`crate::sink::sink_drop_counters`]），**绝不阻塞数据面**。
/// 旧入口保留兼容（内部仍走无界投递端）。
#[allow(clippy::too_many_arguments)]
pub fn spawn_bounded(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control: Option<mpsc::Sender<Bytes>>,
    requests: Option<mpsc::Sender<InboundAgentRpc>>,
    responses: Option<mpsc::Sender<InboundAgentRpc>>,
    unified: Option<Arc<UnifiedTunnel>>,
) -> SessionManager {
    spawn_full_with_sinks(
        tun,
        router,
        data_rx,
        tunnel,
        network_id,
        psk,
        control.map(|tx| FrameSink::bounded(tx, SinkKind::Control)),
        requests.map(|tx| FrameSink::bounded(tx, SinkKind::AgentRequest)),
        responses.map(|tx| FrameSink::bounded(tx, SinkKind::AgentResponse)),
        unified,
        None,
    )
}

/// Phase 1：在 [`spawn_bounded`] 基础上挂载每路径 PMTU 双保险反馈（ICMP PTB 回注 + TCP MSS Clamping）。
#[allow(clippy::too_many_arguments)]
pub fn spawn_bounded_with_pmtu(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control: Option<mpsc::Sender<Bytes>>,
    requests: Option<mpsc::Sender<InboundAgentRpc>>,
    responses: Option<mpsc::Sender<InboundAgentRpc>>,
    unified: Option<Arc<UnifiedTunnel>>,
    pmtu: Option<Arc<PmtuFeedbackHandle>>,
) -> SessionManager {
    spawn_full_with_sinks(
        tun,
        router,
        data_rx,
        tunnel,
        network_id,
        psk,
        control.map(|tx| FrameSink::bounded(tx, SinkKind::Control)),
        requests.map(|tx| FrameSink::bounded(tx, SinkKind::AgentRequest)),
        responses.map(|tx| FrameSink::bounded(tx, SinkKind::AgentResponse)),
        unified,
        pmtu,
    )
}

/// 内部统一装配（保留 M3 起的两参数语义与 M6 的 control 分流）。
#[allow(clippy::too_many_arguments)]
fn spawn_full(
    tun: Arc<dyn TunDevice>,
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control_tx: Option<mpsc::UnboundedSender<Bytes>>,
    agent_tx: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    agent_responses: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    unified: Option<Arc<UnifiedTunnel>>,
) -> SessionManager {
    spawn_full_with_sinks(
        tun,
        router,
        data_rx,
        tunnel,
        network_id,
        psk,
        control_tx.map(|tx| FrameSink::unbounded(tx, SinkKind::Control)),
        agent_tx.map(|tx| FrameSink::unbounded(tx, SinkKind::AgentRequest)),
        agent_responses.map(|tx| FrameSink::unbounded(tx, SinkKind::AgentResponse)),
        unified,
        None,
    )
}

/// 统一装配（投递端抽象版）。
#[allow(clippy::too_many_arguments)]
fn spawn_full_with_sinks(
    tun: Arc<dyn TunDevice>,
    router: Router,
    mut data_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
    network_id: [u8; 32],
    psk: [u8; 32],
    control_tx: Option<FrameSink<Bytes>>,
    agent_tx: Option<FrameSink<InboundAgentRpc>>,
    agent_responses: Option<FrameSink<InboundAgentRpc>>,
    unified: Option<Arc<UnifiedTunnel>>,
    pmtu: Option<Arc<PmtuFeedbackHandle>>,
) -> SessionManager {
    let (tun_tx, tun_rx) = mpsc::channel::<Bytes>(TUN_WRITE_CAP);
    let sessions = SessionManager::spawn_with_agent_sinks(
        router.clone(),
        tunnel,
        network_id,
        psk,
        tun_tx.clone(),
        agent_tx,
        agent_responses,
    );

    // TUN 读 → 分流（五类决策）→ 每路径 PMTU 检查/PTB/MSS 钳制 → 会话出站 / 代理流 / 丢弃。
    {
        let tun = tun.clone();
        let router = router.clone();
        let sessions = sessions.clone();
        let pmtu = pmtu.clone();
        let ptb_tun_tx = tun_tx;
        tokio::spawn(async move {
            loop {
                let Ok(packets) = tun.recv_batch(TUN_BATCH).await else {
                    break;
                };
                let mut outbound: Vec<(mobihop_proto::NodeId, Bytes)> =
                    Vec::with_capacity(packets.len());
                for packet in packets {
                    let Some(dst_ip) = ip::dst_addr(&packet) else {
                        record_drop(DropReason::NoIpDst);
                        continue;
                    };

                    // Phase G2：装配了分流器就走五类决策；否则保持 M6 的
                    // 「LPM → Exit Node」两段式（无分流器的部署行为不变）。
                    let dst_node = if let Some(unified) = &unified {
                        let l4 = ip::l4(&packet);
                        let dst_port = l4.and_then(|(_, ports)| ports).map(|(_, dst)| dst);
                        let decision = unified
                            .dispatcher
                            .decide(dst_ip, dst_port, &|addr| router.tables().resolve_ip(addr));
                        match decision {
                            DispatchDecision::Tunnel { next, .. } => next,
                            DispatchDecision::ProxyFlow => {
                                let request = flow_request(&packet, dst_ip, dst_port);
                                match (&unified.flow_intents, request) {
                                    (Some(intents), Some(request)) => {
                                        let _ = intents.send(request);
                                    }
                                    _ => record_drop(DropReason::ProxyUnbridged),
                                }
                                continue;
                            }
                            DispatchDecision::LocalDirect | DispatchDecision::Drop(_) => continue,
                        }
                    } else {
                        let Some(dst_node) = router.resolve_or_exit(dst_ip) else {
                            record_drop(DropReason::NoRoute);
                            continue;
                        };
                        dst_node
                    };

                    if let Some(pmtu) = &pmtu {
                        let eff_mtu = pmtu.effective_mtu(dst_node);
                        if packet.len() > eff_mtu as usize {
                            let is_v6 = (packet[0] >> 4) == 6;
                            let is_v4_df = (packet[0] >> 4) == 4
                                && packet.len() >= 20
                                && (packet[6] & 0x40) != 0;
                            if is_v6 || is_v4_df {
                                if let Some(ptb) =
                                    pmtu.build_ptb_if_allowed(dst_node, &packet, eff_mtu)
                                {
                                    let _ = ptb_tun_tx.try_send(ptb);
                                }
                                continue;
                            }
                        }
                        if let Some(clamped) = pmtu.clamp_mss_if_needed(&packet, eff_mtu) {
                            outbound.push((dst_node, clamped));
                            continue;
                        }
                    }
                    outbound.push((dst_node, packet));
                }
                if !outbound.is_empty() {
                    sessions.outbound_batch(outbound).await;
                }
            }
        });
    }

    // Router 本地交付 → RelayMgmt 控制帧分流 / 会话入站。
    {
        let sessions = sessions.clone();
        let control_tx = control_tx.clone();
        tokio::spawn(async move {
            while let Some(first) = data_rx.recv().await {
                let mut frames = Vec::with_capacity(INBOUND_BATCH);
                frames.push(first);
                while frames.len() < INBOUND_BATCH {
                    match data_rx.try_recv() {
                        Ok(frame) => frames.push(frame),
                        Err(_) => break,
                    }
                }
                let mut inbound = Vec::with_capacity(frames.len());
                for frame in frames {
                    if is_control_frame(&frame) {
                        if let Some(tx) = &control_tx {
                            // ISS-P2-08：有界投递端满时**丢帧 + 计数**，不阻塞数据面。
                            let _ = tx.try_deliver(frame);
                            continue;
                        }
                    }
                    // `0x04 Data` 与 `0x07 AgentRpcStream` 都进会话层解密 ——
                    // 后者解密后走智能体通道（**不写 TUN**）。
                    inbound.push(frame);
                }
                sessions.inbound_batch(inbound);
            }
        });
    }

    // 解密入站包 → 可选 TCP SYN-ACK MSS 钳制 → TUN 写。
    {
        let tun = tun.clone();
        let router = router.clone();
        let pmtu = pmtu.clone();
        tokio::spawn(async move {
            if let Some(pmtu) = pmtu {
                tun_write_loop_with_pmtu(tun, tun_rx, router, pmtu).await;
            } else {
                tun_write_loop(tun, tun_rx).await;
            }
        });
    }

    sessions
}

/// Phase 1：带入站 TCP SYN/SYN-ACK MSS 钳制的 TUN 写循环。
pub async fn tun_write_loop_with_pmtu(
    tun: Arc<dyn TunDevice>,
    mut tun_rx: mpsc::Receiver<Bytes>,
    router: Router,
    pmtu: Arc<PmtuFeedbackHandle>,
) {
    while let Some(first) = tun_rx.recv().await {
        let mut batch = Vec::with_capacity(TUN_BATCH);
        batch.push(clamp_inbound_packet(&router, &pmtu, first));
        while batch.len() < TUN_BATCH {
            match tun_rx.try_recv() {
                Ok(packet) => batch.push(clamp_inbound_packet(&router, &pmtu, packet)),
                Err(_) => break,
            }
        }
        if let Err(e) = tun.send_batch(batch).await {
            let n = TUN_WRITE_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::error!(
                errors = n,
                error = %e,
                interface = tun.name(),
                "TUN 写入失败，停止向本机协议栈交付（入站上行已中断）"
            );
            break;
        }
    }
}

#[inline]
fn clamp_inbound_packet(router: &Router, pmtu: &PmtuFeedbackHandle, packet: Bytes) -> Bytes {
    if !pmtu.mss_clamp_enabled() || !crate::pmtu_feedback::is_tcp_syn_fast(&packet) {
        return packet;
    }
    let Some(src_ip) = ip::src_addr(&packet) else {
        return packet;
    };
    let Some(src_node) = router.tables().resolve_ip(src_ip) else {
        return packet;
    };
    let eff_mtu = pmtu.effective_mtu(src_node);
    pmtu.clamp_mss_if_needed(&packet, eff_mtu).unwrap_or(packet)
}

/// 解密后的入站包 → TUN 写循环。
///
/// ISS-P2-09：写失败此前只 `break`（静默），TUN 设备异常时表现为“上行静默失效”。
/// 现在：失败即计数 + 记日志，并**退出写循环**（设备已不可用，继续写只会
/// 反复失败；会话层仍在运行，可通过计数器判定是写侧还是解密侧的问题）。
pub async fn tun_write_loop(tun: Arc<dyn TunDevice>, mut tun_rx: mpsc::Receiver<Bytes>) {
    while let Some(first) = tun_rx.recv().await {
        let mut batch = Vec::with_capacity(TUN_BATCH);
        batch.push(first);
        while batch.len() < TUN_BATCH {
            match tun_rx.try_recv() {
                Ok(packet) => batch.push(packet),
                Err(_) => break,
            }
        }
        if let Err(e) = tun.send_batch(batch).await {
            let n = TUN_WRITE_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::error!(
                errors = n,
                error = %e,
                interface = tun.name(),
                "TUN 写入失败，停止向本机协议栈交付（入站上行已中断）"
            );
            break;
        }
    }
}

/// 把出站 IP 包转成 Proxy Flow Bridge 的流请求（只支持 TCP/UDP）。
fn flow_request(
    packet: &[u8],
    dst: std::net::IpAddr,
    dst_port: Option<u16>,
) -> Option<FlowRequest> {
    let (proto, ports) = ip::l4(packet)?;
    let (src_port, dst_port) = match (ports, dst_port) {
        (Some((src_port, dst_port)), _) => (src_port, dst_port),
        (None, Some(dst_port)) => (0, dst_port),
        (None, None) => return None,
    };
    let src = match ip::src_addr(packet)? {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => return None,
    };
    let protocol = match proto {
        6 => FlowProtocol::Tcp,
        17 => FlowProtocol::Udp,
        _ => return None,
    };
    Some(FlowRequest {
        src,
        src_port,
        dst: std::net::SocketAddr::new(dst, dst_port),
        protocol,
    })
}

/// 是否本地交付的控制帧（`0x06 RelayMgmt` / `0x05 HolePunch` / 设备凭据 / 吊销列表）。
/// 只读头部，绝不解密；这些帧由节点侧状态机处理，不进会话解密流水线。
fn is_control_frame(frame: &[u8]) -> bool {
    decode_frame(frame)
        .map(|(header, _)| {
            matches!(
                header.msg_type,
                MessageType::RelayMgmt
                    | MessageType::HolePunch
                    | MessageType::DeviceCredential
                    | MessageType::Revocation
            )
        })
        .unwrap_or(false)
}
