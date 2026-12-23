//! 本地 RPC（Windows 命名管道 / Unix socket）：CLI 与守护进程通信。
//!
//! 帧格式：4B 大端长度 + MessagePack  body（ADR-0005）。短连接：每连接一请求一响应。
//! 端点由数据目录派生，CLI 与节点用同一函数计算，无需共享网络名。

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use anyhow::{Context, Result};
use ipnet::IpNet;
use mobihop_dataplane::SessionManager;
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::config::Config;
use crate::control_client::ControlClientHandle;
use crate::path::{PathId, PathManager};

/// RPC 请求。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RpcRequest {
    Status,
    Peers,
    /// 查询虚拟 IP / 子网转发表（M5 子网代理）。
    Routes,
    /// 查询 Path Manager 切换原因日志（M6）。
    Paths,
    Down,
}

/// P1.6e：一条直连探针事件（对外展示用）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectTraceLine {
    pub at_ms: u64,
    pub kind: String,
    pub addr: String,
}

/// 节点状态响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    pub node_id: String,
    pub network_name: String,
    pub interface: String,
    pub listen: String,
    pub virtual_ipv4: Option<String>,
    pub virtual_ipv6: Option<String>,
    pub known_nodes: usize,
    pub link_count: usize,
    pub session_count: usize,
    pub uptime_secs: u64,
    /// 网关模式（user-nat / kernel-nat / unknown）。
    pub gateway_mode: String,
    /// 是否作为子网网关。
    pub is_gateway: bool,
    /// 本机宣告的代理子网。
    pub advertised_subnets: Vec<String>,
    /// NAT 类型：**优先主动探测的真实值**（`detected`），未探测/禁用时回退配置声明
    /// （`declared`）。字段语义见 `nat_type_declared` / `nat_type_detected`。
    pub nat_type: Option<String>,
    /// 配置声明的 NAT 类型（仅声明，不代表探测结果）。
    pub nat_type_declared: Option<String>,
    /// 本机主动探测判定的 NAT 类型（`None` = 未探测/禁用/未知）。
    pub nat_type_detected: Option<String>,
    /// P2.1：公共 STUN 探测详情（服务器数、映射地址、置信理由）。
    pub stun_probe: StunProbeInfo,
    /// U-26 方案 A：盲中继下发的房间容量（中继在 `AuthAccept.room_limit` 里回）。
    pub relay_limit: Option<mhop_rpc::RelayLimitSnapshot>,
    /// N2：中继到达点（域名解析 / 自动发现 / 钉扎）状态；供 `mobihop status` 展示。
    #[serde(default)]
    pub bootstrap: Option<mhop_rpc::BootstrapSnapshot>,
    /// K8（U-20）：入站地址自检（宣告地址 vs 内核出站源地址）。
    pub inbound_selfcheck: Option<mhop_rpc::InboundSelfCheck>,
    /// 转发表条目数（虚拟 IP + 子网）。
    pub route_count: usize,
    /// 直连对端数 / 经中继对端数（按下一跳是否即目的节点推导）。
    pub direct_peers: usize,
    pub relay_peers: usize,
    /// 数据面流量计数。
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    /// P2.6b：握手观测（出站「有路由但会话没建」时区分原因）。
    ///
    /// `pending_handshakes` = 当前处于握手中的对端数；`handshake_timeouts` = 累计放弃次数
    /// （发起方 4 次重试耗尽 / 响应方超时）；`handshake_ok` = 累计建成的会话数。
    #[serde(default)]
    pub pending_handshakes: u64,
    #[serde(default)]
    pub handshake_timeouts: u64,
    #[serde(default)]
    pub handshake_ok: u64,
    /// P2.9：握手帧因**无路由**未发出的次数（路由抖动诊断）。
    #[serde(default)]
    pub handshake_send_no_route: u64,
    /// P2.9：Router 发送失败计数 `(无路由, 链路错误)`。
    #[serde(default)]
    pub send_no_route: u64,
    #[serde(default)]
    pub send_link_error: u64,
    /// P2.10：中继转发时**无下一跳被丢弃**的次数（路由重算窗口的诊断量）。
    #[serde(default)]
    pub relay_no_route: u64,
    /// P2.10：中继转发用「最近下一跳缓存」救回的次数。
    #[serde(default)]
    pub relay_used_cache: u64,
    /// P2.10：实际尝试转发的中继帧数。
    #[serde(default)]
    pub relay_forwarded: u64,
    /// H3-1：主用下一跳发送失败、改走备用首跳成功的次数。
    #[serde(default)]
    pub send_backup_used: u64,
    /// H3-1：中继水平分割改道次数（主用指向上一跳，改用备用避开微环）。
    #[serde(default)]
    pub relay_loop_switched: u64,
    /// H3-1：中继水平分割丢弃次数（主用与备用都指向上一条）。
    #[serde(default)]
    pub relay_loop_dropped: u64,
    /// P2.10：入站观测 —— 解码成功的帧数 / 其中 Handshake 帧数 / 本地交付失败数。
    #[serde(default)]
    pub rx_frames: u64,
    #[serde(default)]
    pub rx_handshake: u64,
    #[serde(default)]
    pub deliver_dropped: u64,
    /// P2.10：发送通道选择（直连 / 经中继）。
    #[serde(default)]
    pub sent_direct: u64,
    #[serde(default)]
    pub sent_via_relay: u64,
    /// P1.5b：双入口链路的**实际出口**计数（区分「路由报直连」与「帧真走直连」）。
    #[serde(default)]
    pub egress_direct: u64,
    #[serde(default)]
    pub egress_relay: u64,
    /// P1.6b：为打破「双方都走中继」互锁而发出的直连探测帧数。
    #[serde(default)]
    pub direct_probes: u64,
    /// P0：打洞观测（尝试/请求/应答/探测/Ack/升级/失败/首次直连耗时）。
    #[serde(default)]
    pub punch_attempts: u64,
    #[serde(default)]
    pub punch_requests_sent: u64,
    #[serde(default)]
    pub punch_requests_received: u64,
    #[serde(default)]
    pub punch_replies_sent: u64,
    #[serde(default)]
    pub punch_replies_received: u64,
    #[serde(default)]
    pub punch_probes_sent: u64,
    #[serde(default)]
    pub punch_probes_received: u64,
    #[serde(default)]
    pub punch_acks_sent: u64,
    #[serde(default)]
    pub punch_acks_received: u64,
    #[serde(default)]
    pub punch_upgrades: u64,
    #[serde(default)]
    pub punch_failures: u64,
    #[serde(default)]
    pub punch_time_to_direct_ms: Option<u64>,
    /// P1.6c：直连方向收发取证（发帧数 / 最近目的地址 / 收帧数 / 最近来源地址）。
    #[serde(default)]
    pub direct_tx: u64,
    #[serde(default)]
    pub direct_tx_last: Option<String>,
    #[serde(default)]
    pub direct_rx: u64,
    #[serde(default)]
    pub direct_rx_last: Option<String>,
    /// P1.6d：来源地址 **==** 当前直连地址、却被中继路由先命中的帧（已改判为直连入口）。
    /// 与 `direct_candidate_hits` 区别：这里地址没变，只是被 `RelayRoutes` 错分类。
    #[serde(default)]
    pub direct_route_bypass: u64,
    /// H0-1：其中来自「**已验证**直连候选、但非当前出口地址」的入口帧（NAT 映射变化/多候选）。
    /// 恒为 0 时要配合 `punch_upgrades` 才能判「候选没登记」还是「帧没到」。
    #[serde(default)]
    pub direct_candidate_hits: u64,
    /// H0-3：队列满/关闭导致的丢弃与阻塞（全 0 = 从未发生）。
    ///
    /// 与「静默丢包」相反：每一处满队列都有计数，读法见 `可观测性说明`。
    #[serde(default)]
    pub peer_channel_drops: u64,
    #[serde(default)]
    pub discovery_drops: u64,
    #[serde(default)]
    pub probe_drops: u64,
    #[serde(default)]
    pub local_delivery_drops: u64,
    #[serde(default)]
    pub session_queue_blocked: u64,
    #[serde(default)]
    pub session_queue_dropped: u64,
    /// P1.6c：来自未登记地址的帧数（对端映射端口与通告不一致时会涨）。
    #[serde(default)]
    pub unknown_src: u64,
    #[serde(default)]
    pub unknown_src_last: Option<String>,
    /// P1.6c 对账：收帧总数 / 普通地址通道命中数（与中继命中、直连收、未知来源相加）。
    #[serde(default)]
    pub rx_total: u64,
    #[serde(default)]
    pub peers_hits_plain: u64,
    /// P1.6e：直连回帧探针的最近事件（旧 → 新），用于区分「回程丢失」与「归错类」。
    #[serde(default)]
    pub direct_trace: Vec<DirectTraceLine>,
    /// P1.5b 诊断：中继腿数 / 中继路由数 / 命中中继入口的帧数。
    #[serde(default)]
    pub relay_legs: usize,
    #[serde(default)]
    pub relay_routes: usize,
    #[serde(default)]
    pub relay_hits: u64,
    /// P2.10b：其中 **Handshake 帧**的发送通道（回答「Init 走了哪条路」）。
    #[serde(default)]
    pub sent_direct_handshake: u64,
    #[serde(default)]
    pub sent_via_relay_handshake: u64,
    /// P2.10：`relay_frame` 调用次数 / TTL 丢弃次数。
    #[serde(default)]
    pub relay_entry: u64,
    #[serde(default)]
    pub relay_ttl_dropped: u64,
    /// P2.6b：入站 `HandshakeMsg::Init` 次数（区分「握手帧没到」与「到了」）。
    #[serde(default)]
    pub handshake_init_received: u64,
    /// P2.6b：Handshake 类型帧载荷解析失败次数（区分「到了但解不开」）。
    #[serde(default)]
    pub handshake_parse_failed: u64,
    /// P2.6b：成功创建 `Pending::Responder` 的次数（响应方真正开始）。
    #[serde(default)]
    pub handshake_responder_started: u64,
    /// P2.6b：握手被拒（描述符缺失/身份不符/Noise 失败）次数。
    #[serde(default)]
    pub handshake_rejected: u64,
    /// M3：其中 **Noise 层失败** 的次数（≈ PSK / 网络名不一致）。
    #[serde(default)]
    pub handshake_noise_failed: u64,
    /// H0-4：发送计数器到顶（`REKEY_PACKET_LIMIT`）而**强制 rekey** 的次数。
    ///
    /// 正常运行时几乎恒为 0；非 0 说明旧会话真的跑满了 2³² 包（不是故障，
    /// 每次强制 rekey 都会起新握手并把排队包重发）。
    #[serde(default)]
    pub rekey_exhausted: u64,
    /// H0-4：因描述符未收敛而**保帧等待**的帧数（每 tick 重试，不丢）。
    #[serde(default)]
    pub rekey_deferred: u64,
    /// H0-4：保帧队列溢出而丢弃的帧数（每对端上限 `QUEUE_CAP`）。
    #[serde(default)]
    pub rekey_deferred_dropped: u64,
    /// H2（ADR-0016）：入站 AEAD 解密尝试次数。
    ///
    /// 健康时 ≈ `rx_packets`（按 `header.key_slot()` O(1) 命中，每帧只试一次）；
    /// 持续数倍于 `rx_packets` 说明双方槽位没对齐（回退扫描在兜底），
    /// 或有人在注入伪造帧。
    #[serde(default)]
    pub decrypt_attempts: u64,
    /// H2-2：`Reply2` 密钥确认通过次数（健康时与 `handshake_ok` 同步增长）。
    #[serde(default)]
    pub handshake_key_confirmed: u64,
    /// H2-2：`Reply2` 密钥确认不匹配次数（> 0 ⇒ 两端会话密钥派生不一致）。
    #[serde(default)]
    pub handshake_key_mismatch: u64,
    /// D7：成功安装的混合握手会话数。
    #[serde(default)]
    pub handshake_pq_ok: u64,
    /// D7：对端不支持 PQ 而回退纯 X25519 的次数。
    #[serde(default)]
    pub handshake_pq_fallback: u64,
    /// D7：PQ 协商/解封装/确认失败次数（fail-closed）。
    #[serde(default)]
    pub handshake_pq_failed: u64,
    /// D-P1-09：收到对端加密帧（`0x04`/`0x07`）但本端**没有该对端会话槽**的次数。
    ///
    /// 旧实现是静默丢弃（无日志无计数），真机上表现为「远端节点重启后跨设备
    /// 调用永久 30s 超时」且毫无线索。> 0 基本等价于「对端重启过，本端还握着
    /// 旧会话」。
    #[serde(default)]
    pub session_missing: u64,
    /// D-P1-09：入站加密帧**解密失败**次数（两端会话密钥不一致）。
    #[serde(default)]
    pub decrypt_failures: u64,
    /// D-P1-09：因会话失效而主动作废本地旧会话并重新握手的次数（自愈计数）。
    #[serde(default)]
    pub session_reset: u64,
    /// P5.1（P2.6 专项暴露的可观测性缺陷修复）：**出站丢弃原因计数**。
    ///
    /// 出站流水线原先对「取不到 IP 目的」「无路由」静默丢弃且不计数，导致真机排障时
    /// 只有「TX=0 / ping 100% 丢包」而无从判断原因（对称 NAT 矩阵装置即卡在此）。
    /// 现在按原因计数：`no_ip_dst`（包畸形/截断）、`no_route`（转发表与 Exit Node 都无匹配）、
    /// `session_rejected`（超过 `MAX_PLAINTEXT` 被会话层拒收）。
    #[serde(default)]
    pub drop_no_ip_dst: u64,
    #[serde(default)]
    pub drop_no_route: u64,
    #[serde(default)]
    pub drop_session_rejected: u64,
    /// P2.6b：Router **准入钩子**丢弃的帧计数（`RelayAdmission` 未认证/超限拒绝等）。
    #[serde(default)]
    pub ingress_dropped: u64,
    /// M6：配置的专用中继数量。
    pub relay_count: usize,
    /// M6：Exit Node 的 NodeId。
    pub exit_node: Option<String>,
    /// M6：Path Manager 激活路径数 / 累计切换次数 / 最近切换原因。
    pub active_paths: usize,
    pub switch_count: usize,
    pub last_switch_reason: Option<String>,
    /// M7：控制面状态（未启用控制面时为 None）。
    pub control: Option<ControlStatus>,
    /// P2.7：当前活跃路径层级（"direct" | "peer-relay" | "relay" | "unknown"），
    /// 按 PathManager 激活路径**推导**，不是配置声明。
    #[serde(default)]
    pub path_tier: Option<String>,
    /// P2.7：所有已知对端**本机实测** RTT 平均值（ms）；无实测样本为 null。
    #[serde(default)]
    pub avg_rtt_ms: Option<f64>,
    /// P2.7：所有已知对端**本机实测**丢包率平均值 `[0,1]`；无实测样本为 null。
    #[serde(default)]
    pub avg_loss_rate: Option<f64>,
    /// P3.2：本机设备名（DNS 安全字符）；`None` = 未配置且主机名不可用。
    #[serde(default)]
    pub alias: Option<String>,
}

/// M7 控制面状态快照。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlStatus {
    pub reachable: bool,
    pub acl_version: Option<u64>,
    pub device_status: Option<String>,
    pub revoked: bool,
    pub last_error: String,
}

/// P2.1：公共 STUN 主动探测状态快照（`Status` 响应内）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StunProbeInfo {
    /// `disabled`（未配置/空池）/ `running` / `done` / `failed`。
    pub state: String,
    /// 判定出的 NAT 类型（`Public` / `NAT1(FullCone)` / … / `Unknown`）。
    pub nat_type: Option<String>,
    /// 判定置信度（high/medium/low）。
    pub confidence: Option<String>,
    /// 映射行为判据（EIM/ADM/APDM/insufficient）。
    pub mapping: Option<String>,
    /// 过滤行为判据（not-probed/ip-change-honored/…）。
    pub filtering: Option<String>,
    /// 逐条置信理由。
    pub reasons: Vec<String>,
    /// 共识反射地址（`ip:port`；对称 NAT 无通用映射时为 `None`）。
    pub mapped_address: Option<String>,
    /// 去重后的映射地址个数：1 = 一致（EIM）；>1 = 每个目的各分一个端口（APDM）。
    ///
    /// U-10：只有 `mapped_address = null` 时无法区分「探测失败」与「NAT 本来就按目的
    /// 分端口」，这个计数 + `observed` 把两者分开。
    pub mapped_variants: usize,
    /// 逐台映射观测（`服务器 → 映射地址` / `服务器 → 失败原因`）。
    #[serde(default)]
    pub observed: Vec<String>,
    /// 有效回包服务器数。
    pub servers_ok: usize,
    /// 探测服务器总数（解析成功数）。
    pub servers_total: usize,
    /// 探测总耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 失败原因（服务器全部不可解析等）。
    pub error: Option<String>,
}

/// 单个对端观测。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    pub node_id: String,
    pub virtual_ipv4: Option<String>,
    pub virtual_ipv6: Option<String>,
    pub next_hop: Option<String>,
    pub session_epoch: Option<u32>,
    /// **本机实测**到该对端的 RTT（ms）；无实测样本时回退对端描述符声明值
    /// （见 `rtt_declared_ms`）。
    pub rtt_ms: Option<u32>,
    /// **本机实测**到该对端的丢包率 [0,1]；无实测样本时回退声明值。
    pub loss_rate: Option<f64>,
    /// 对端描述符里**声明**的邻居测量 RTT（对照用）。
    ///
    /// 注意方向：这是对端怎么看我们（经 Gossip 扩散的 `NeighborEntry`），
    /// 与 `rtt_ms`（本机 Ping/Pong 实测、本机怎么看对端）**相反**，不可混用。
    #[serde(default)]
    pub rtt_declared_ms: Option<u32>,
    /// 该对端当前路径层级（按下一跳推导："direct" / "peer-relay" / "relay" / "unknown"）。
    #[serde(default)]
    pub path_tier: Option<String>,
    /// P3.2：该对端在**签名描述符**里宣告的设备名；`None` = 未宣告。
    #[serde(default)]
    pub alias: Option<String>,
    /// 该对端宣告的代理子网。
    pub subnet_cidrs: Vec<String>,
    /// 是否直连（下一跳即目的节点）。
    pub direct: bool,
    /// 是否子网网关。
    pub is_gateway: bool,
}

/// 一条虚拟 IP / 子网路由（M5 `mobihop routes`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteInfo {
    pub prefix: String,
    pub node_id: String,
    /// "host"（/32、/128）或 "subnet"。
    pub kind: String,
    pub next_hop: Option<String>,
    pub is_local: bool,
}

/// 一条 Path Manager 切换记录（M6 `mobihop paths`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PathRecordInfo {
    pub at_ms: u64,
    pub dst: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub reason: String,
}

fn path_label(path: Option<PathId>) -> Option<String> {
    path.map(|p| match p {
        PathId::Direct(id) => format!("direct:{id}"),
        PathId::Relay(id) => format!("relay:{id}"),
    })
}

/// 对一组实测值求平均；空集合返回 `None`（无样本则 null）。
fn mean(values: impl Iterator<Item = f64>) -> Option<f64> {
    let mut n = 0usize;
    let mut sum = 0.0;
    for v in values {
        sum += v;
        n += 1;
    }
    (n > 0).then(|| sum / n as f64)
}

/// 配置声明的**专用中继** NodeId 集合（区分 "relay" 与 "peer-relay"）。
fn configured_relay_ids(config: &Config) -> HashSet<NodeId> {
    config
        .relays
        .iter()
        .filter_map(|r| crate::config::parse_node_id(&r.node_id).ok())
        .collect()
}

/// 一条对端路径的档位判定输入（K10：由**链路类型 + 转发下一跳**得出，不再靠映射恒等）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerTier {
    /// 转发下一跳（Dijkstra/覆盖表）。
    next: Option<NodeId>,
    /// 到该对端的链路是不是中继腿（纯中继腿或双入口回落中继）。
    relayed_link: bool,
}

/// 单条对端路径的档位。
///
/// - 下一跳就是自己、且链路非中继腿 → `direct`；
/// - 下一跳是配置声明的专用中继，或链路本身是中继腿 → `relay`；
/// - 下一跳是普通对端（多跳，对端替我们转） → `peer-relay`；
/// - 无下一跳 → `None`（不参与聚合）。
fn classify_peer_tier(
    t: PeerTier,
    dst: NodeId,
    relay_ids: &HashSet<NodeId>,
) -> Option<&'static str> {
    match t.next {
        None => None,
        Some(next) if next == dst && !t.relayed_link => Some("direct"),
        Some(next) if relay_ids.contains(&next) => Some("relay"),
        Some(_) if t.relayed_link => Some("relay"),
        Some(_) => Some("peer-relay"),
    }
}

/// 聚合整体档位（**取最差的一条**）与所用的中继下一跳。
///
/// 顺序：`relay` > `peer-relay` > `direct` > `unknown`。
fn aggregate_tier(
    tiers: &[(Option<&'static str>, Option<NodeId>, bool)],
) -> (String, Option<NodeId>) {
    let (mut any_direct, mut any_relay, mut any_peer_relay) = (false, false, false);
    let mut relay_hop: Option<NodeId> = None;
    for (tier, next, is_configured_relay) in tiers {
        match *tier {
            Some("direct") => any_direct = true,
            Some("relay") => {
                any_relay = true;
                // 优先记配置声明的中继 id（纯中继腿的 next 就是对端自己，没有 id 可记）。
                match (*is_configured_relay, relay_hop) {
                    (true, _) => relay_hop = *next,
                    (false, None) => relay_hop = *next,
                    (false, Some(_)) => {}
                }
            }
            Some("peer-relay") => {
                any_peer_relay = true;
                if relay_hop.is_none() {
                    relay_hop = *next;
                }
            }
            _ => {}
        }
    }
    let tier = if any_relay {
        "relay"
    } else if any_peer_relay {
        "peer-relay"
    } else if any_direct {
        "direct"
    } else {
        "unknown"
    };
    (tier.to_string(), relay_hop)
}

/// RPC 响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RpcResponse {
    Status(Box<StatusResponse>),
    Peers(Vec<PeerInfo>),
    Routes(Vec<RouteInfo>),
    Paths(Vec<PathRecordInfo>),
    Down,
    Error(String),
}

/// 由数据目录派生 RPC 端点（命名管道名 / socket 路径）。
pub fn endpoint(data_dir: &Path) -> String {
    #[cfg(target_os = "windows")]
    {
        let hash = blake3::hash(data_dir.to_string_lossy().as_bytes());
        format!(r"\\.\pipe\mobihop-{}", &hash.to_hex()[..16])
    }
    #[cfg(not(target_os = "windows"))]
    {
        data_dir.join("node.sock").to_string_lossy().into_owned()
    }
}

async fn write_msg<W, T>(writer: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let body = rmp_serde::to_vec_named(msg).context("encode rpc")?;
    writer.write_u32(body.len() as u32).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_msg<R, T>(reader: &mut R) -> Result<T>
where
    R: AsyncReadExt + Unpin,
    T: DeserializeOwned,
{
    let len = reader.read_u32().await.context("read rpc length")?;
    if len > 1 << 20 {
        anyhow::bail!("oversized rpc frame: {len}");
    }
    let mut buf = vec![0u8; len as usize];
    reader.read_exact(&mut buf).await.context("read rpc body")?;
    rmp_serde::from_slice(&buf).context("decode rpc")
}

/// RPC 共享状态。
pub struct RpcState {
    pub router: Router,
    pub sessions: SessionManager,
    pub config: Config,
    pub task_health: crate::TaskHealth,
    pub interface: String,
    pub node_id: NodeId,
    pub started: Instant,
    /// M6：Path Manager（同步锁，操作不跨 await）。
    pub paths: Arc<StdMutex<PathManager>>,
    /// M7：控制面客户端句柄（None = 未启用控制面）。
    pub control: Option<ControlClientHandle>,
    /// 热加载后的网络名（配置保存后由 [`crate::live::ConfigLiveApplier`] 更新）。
    ///
    /// `None` = 尚未热加载，使用启动时的 `config.network_name`；非 `None` 时
    /// `/api/v1/status` 与 `/api/v1/peers` 立即反映新名字，不用重启进程。
    pub(crate) live_network_name: Arc<StdMutex<Option<String>>>,
    /// K8（U-20）：入站地址自检结果（启动时算一次；`None` = 还没算）。
    pub(crate) self_check: Arc<StdMutex<Option<mhop_rpc::InboundSelfCheck>>>,
    /// K10（U-27）：最近一次算出的路径档位与中继名。
    ///
    /// `NodeView::path_tier()/relay_name()` 是同步 trait 方法，而真实档位要读
    /// 链路类型（`is_relayed_link`，async）⇒ `status()` 里算好后缓存，插件面板读缓存。
    pub(crate) path_tier_cache: Arc<StdMutex<Option<String>>>,
    pub(crate) relay_name_cache: Arc<StdMutex<Option<String>>>,
    /// N6：边缘房间句柄（`None` = 测试装配 / 未启用）。
    pub(crate) edge_room: Option<crate::edge_room::EdgeRoomHandle>,
    /// 云监测台管理器（可热启停，提供公开运行态快照）。
    pub(crate) monitor: Arc<StdMutex<Option<crate::monitor::MonitorManager>>>,
    pub(crate) wss_configured: Arc<dyn Fn() -> bool + Send + Sync>,
    /// D8-P4：本实例的 STUN 状态（不再读进程级全局）。
    pub(crate) stun: crate::punch_runtime::StunStatusHandle,
}

/// M8：把节点状态暴露给本地控制 API（`mhop-rpc`）。
///
/// `mhop-rpc` 只依赖 routing/dataplane/proto，不反向依赖 node（避免循环依赖），
/// 故此处实现其 `NodeView` trait。
#[async_trait::async_trait]
impl mhop_rpc::server::NodeView for RpcState {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn network_name(&self) -> String {
        self.current_network_name()
    }

    fn udp_listen_addr(&self) -> Option<String> {
        Some(self.config.listen.to_string())
    }

    fn tcp_listen_addr(&self) -> Option<String> {
        self.config.tcp_listen.map(|addr| addr.to_string())
    }

    fn local_virtual_ipv4(&self) -> Option<ipnet::Ipv4Net> {
        if !self.config.is_network_configured() {
            return None;
        }
        match self.config.virtual_ipv4 {
            Some(ipnet::IpNet::V4(net)) => Some(net),
            _ => None,
        }
    }

    fn network_configured(&self) -> bool {
        self.config.is_network_configured()
    }

    fn local_hostname(&self) -> Option<String> {
        crate::config::os_hostname()
    }

    fn nat_type(&self) -> Option<String> {
        // P2.1：优先主动探测的真实值，未探测时回退配置声明。
        crate::punch_runtime::stun_status(&self.stun)
            .nat_type
            .or_else(|| self.config.nat_type.clone())
    }

    async fn descriptors(&self) -> Vec<mobihop_routing::descriptor::NodeDescriptor> {
        self.router.descriptors().await
    }

    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        self.router.tables().next_hop(target)
    }

    /// 覆盖感知的下一跳：与数据面 `route_decision` 同源。
    ///
    /// 旧的 `next_hop()` 查的是**纯 Dijkstra 转发表**，看不到 Path Manager 的
    /// 选路覆盖 ⇒ 覆盖生效时控制面报「下一跳即对端（直连）」，数据面却锁在
    /// 覆盖指定的中继腿。这里直接用 `Router::next_hop`（覆盖优先 → 转发表 →
    /// 直连邻居兜底），与数据面发包路径完全一致。
    async fn next_hop_effective(&self, target: NodeId) -> Option<NodeId> {
        self.router.next_hop(target).await
    }

    /// LSDB 已知节点数（含本机）。
    async fn known_nodes(&self) -> u32 {
        self.router.known_nodes().await as u32
    }

    /// 当前邻居链路数（数据面真实链路）。
    async fn link_count(&self) -> u32 {
        self.router.link_count().await as u32
    }

    /// 被本机拒绝的对端 `node_id`（字典序）。
    async fn blocked_peers(&self) -> Vec<String> {
        self.router
            .blocked_peers()
            .iter()
            .map(|id| id.to_string())
            .collect()
    }

    /// K1：数据面出口证据（进程级 UDP 出口分账）。
    ///
    /// 与 [`Self::path_accounting`] 同一批原子计数器（`UdpHub::egress_counts`
    /// 等），**不另建第二套口径**：测量工具抓 `/metrics` 与 `/api/v1/status`
    /// 时两边数字必须一致。
    fn direct_egress_evidence(&self) -> Option<mhop_rpc::model::DirectEgressEvidence> {
        let egress = mobihop_transport::UdpHub::egress_counts();
        Some(mhop_rpc::model::DirectEgressEvidence {
            direct: egress.0,
            relay: egress.1,
            transit: mobihop_transport::UdpHub::egress_transit(),
            last_egress_at_ms: mobihop_transport::UdpHub::egress_last_ms(),
            last_direct_tx_at_ms: mobihop_transport::UdpHub::egress_direct_last_ms(),
        })
    }

    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        self.router.tables().learned_ip_table().sorted_entries()
    }

    fn edge_room(&self) -> Option<mhop_rpc::model::EdgeRoomSnapshot> {
        self.edge_room.as_ref().map(|edge| edge.snapshot())
    }

    async fn refresh_official_edge(
        &self,
    ) -> Result<mhop_rpc::model::OfficialEdgeRefreshResult, String> {
        let Some(edge) = &self.edge_room else {
            return Err("当前节点未启用边缘房间".into());
        };
        let outcome = edge.refresh_official().await?;
        Ok(mhop_rpc::model::OfficialEdgeRefreshResult {
            ok: true,
            colo: outcome.colo,
            latency_ms: outcome.latency_ms,
            candidate_count: outcome.candidate_count,
            updated_at_ms: outcome.updated_at_ms,
        })
    }

    fn monitoring_status(&self) -> Option<mhop_rpc::model::MonitoringStatusSnapshot> {
        self.monitor
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|m| m.snapshot()))
    }

    fn transport_config(&self) -> mhop_rpc::model::TransportConfig {
        mhop_rpc::model::TransportConfig {
            udp: true,
            quic: false,
            ws: (self.wss_configured)(),
        }
    }

    fn traffic(&self) -> (u64, u64) {
        let t = self.sessions.traffic();
        (t.tx_bytes, t.rx_bytes)
    }

    fn peer_traffic(&self) -> std::collections::HashMap<mobihop_proto::NodeId, (u64, u64)> {
        self.sessions.peer_traffic()
    }

    async fn monitor_rtt(&self) -> Option<(f64, f64)> {
        let (avg, p95) = self.measured_summary().await;
        Some((avg.unwrap_or(0.0), p95.unwrap_or(0.0)))
    }

    fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// H0-3：队列背压 / 丢弃快照（`/metrics` 的 `mobihop_queue_drops_total`）。
    fn queue_drops(&self) -> mhop_rpc::server::QueueDrops {
        let t = self.sessions.traffic();
        let [control, agent_request, agent_response] =
            mobihop_dataplane::sink::sink_drop_counters();
        mhop_rpc::server::QueueDrops {
            peer_channel: mobihop_transport::UdpHub::peer_drops(),
            discovery: mobihop_transport::UdpHub::discovery_drops(),
            probe: mobihop_transport::UdpHub::probe_drops(),
            local_delivery: self.router.local_drops(),
            session_blocked: t.queue_blocked,
            session_dropped: t.queue_dropped,
            observer: mobihop_transport::UdpHub::observer_drops(),
            stun_reply: crate::punch_runtime::metrics_snapshot().stun_reply_drops,
            control,
            agent_request,
            agent_response,
        }
    }

    fn dataplane_enabled(&self) -> bool {
        self.router.dataplane_enabled()
    }

    fn control_status(&self) -> Option<mhop_rpc::ControlStatusSnapshot> {
        self.control.as_ref().map(|handle| {
            let snapshot = handle.snapshot();
            mhop_rpc::ControlStatusSnapshot {
                reachable: handle.is_reachable(),
                acl_version: snapshot.acl_version_opt(),
                device_status: snapshot.status.map(|status| format!("{status:?}")),
                revoked: snapshot.revoked,
                last_error: handle.last_error(),
            }
        })
    }

    fn gossip_counters(&self) -> (u64, u64) {
        (
            self.router.gossip_frames_sent(),
            self.router.gossip_descriptor_oversized(),
        )
    }

    fn gossip_fragment_counters(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.router.gossip_fragments_sent(),
            self.router.gossip_fragments_received(),
            self.router.gossip_fragments_reassembled(),
            self.router.gossip_fragments_invalid(),
            self.router.gossip_descriptor_dropped(),
        )
    }

    fn task_health(&self) -> (bool, u64, Option<String>) {
        (
            self.task_health.is_degraded(),
            self.task_health.restarts(),
            self.task_health.reason(),
        )
    }

    fn health_components(&self) -> mhop_rpc::server::HealthComponents {
        let traffic = self.sessions.traffic();
        let transport = self.router.dataplane_enabled();
        let mesh = !self.router.routes().is_empty()
            || self.router.tables().next_hop(self.node_id).is_some();
        let session = traffic.handshake_ok > 0 || traffic.tx_bytes > 0 || traffic.rx_bytes > 0;
        let dataplane = traffic.tx_bytes > 0 && traffic.rx_bytes > 0;
        mhop_rpc::server::HealthComponents {
            process: true,
            transport,
            mesh,
            session,
            dataplane,
            degraded: self.task_health.is_degraded(),
            degraded_reason: self.task_health.reason(),
        }
    }

    // ---- P2.7 后端可观测字段（真实语义，覆盖 trait 默认实现）----

    async fn is_peer_online(&self, node: NodeId) -> bool {
        // 可达 = 有下一跳，且到该下一跳的链路仍然存在。
        // 描述符租约比链路更久，只看描述符会把已断开的节点误报为在线。
        let Some(next) = self.router.tables().next_hop(node) else {
            return false;
        };
        self.router.link_ids().await.contains(&next)
    }

    async fn route_target_error(&self, target: NodeId) -> Option<String> {
        if target == self.node_id() {
            return Some("目标节点不能是本机".into());
        }
        let descriptors = self.router.descriptors().await;
        if !descriptors.iter().any(|d| d.node_id == target) {
            return Some("目标节点不在当前网络或尚未被发现，请先确认设备已入网".into());
        }
        if !self.is_peer_online(target).await {
            return Some("目标节点当前离线，无法作为手工路由的下一跳".into());
        }
        None
    }

    fn nat_type_detected(&self) -> Option<String> {
        // 主动探测判定的真实值；只读本实例的状态句柄。
        crate::punch_runtime::stun_status(&self.stun).nat_type
    }

    fn nat_type_declared(&self) -> Option<String> {
        self.config.nat_type.clone()
    }

    fn path_tier(&self) -> Option<String> {
        // 同步入口只读缓存（插件面板用）；权威值走 `path_tier_live`。
        self.path_tier_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn relay_name(&self) -> Option<String> {
        self.relay_name_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn path_tier_live(&self) -> Option<String> {
        Some(self.refresh_path_tier().await.0)
    }

    async fn relay_name_live(&self) -> Option<String> {
        self.refresh_path_tier().await.1
    }

    fn is_relay_node(&self, id: NodeId) -> bool {
        configured_relay_ids(&self.config).contains(&id)
    }

    async fn is_relayed_link(&self, peer: NodeId) -> bool {
        self.router.is_relayed_link(peer).await
    }

    async fn peer_direct_mode(&self, peer: NodeId) -> Option<String> {
        self.router.peer_direct_mode(peer).await
    }

    fn agent_path_status(&self) -> Option<mhop_rpc::AgentPathStatus> {
        let snap = self.router.agent_path_snapshot();
        // D-P2-06：若已配置边缘房间且当前断链，且 Agent 通道最近未在真实直连上运行，
        // 则立刻标为退化态，确保「edge 不可达」在 API 中直接可见，而不借用控制面结论。
        let edge_down_reason = self.edge_room.as_ref().and_then(|edge| {
            let es = edge.snapshot();
            if es.configured && !es.connected {
                Some(
                    es.last_error
                        .unwrap_or_else(|| "edge_room_disconnected".to_string()),
                )
            } else {
                None
            }
        });
        let edge_degraded =
            edge_down_reason.is_some() && snap.last_observed_tier.as_deref() != Some("direct");
        let degraded = snap.degraded || edge_degraded;
        let degraded_reason = snap.degraded_reason.or(if edge_degraded {
            edge_down_reason
        } else {
            None
        });
        let agent_relay_degraded = snap
            .degraded_events
            .saturating_add(u64::from(edge_degraded && !snap.degraded));
        let path_tier = if degraded {
            "degraded".to_string()
        } else if let Some(ref tier) = snap.last_observed_tier {
            tier.clone()
        } else {
            // 尚未观测到任何真实 0x07 帧时绝不借用控制面 pathTier 伪装为 direct。
            "none".to_string()
        };
        Some(mhop_rpc::AgentPathStatus {
            path_tier,
            via_direct: snap.via_direct,
            via_relay: snap.via_relay,
            via_peer_relay: snap.via_peer_relay,
            send_failures: snap.send_failures,
            timeouts: snap.timeouts,
            agent_relay_degraded,
            degraded,
            degraded_reason,
            last_observed_tier: snap.last_observed_tier,
            last_observed_ms: snap.last_observed_ms,
        })
    }

    fn peer_agent_path_tier(&self, peer: NodeId) -> Option<String> {
        self.router.peer_agent_path_tier(peer)
    }

    async fn measured_rtt(&self, peer: NodeId) -> Option<u32> {
        // 本机 Ping/Pong 实测（不是描述符声明值）。
        self.router.measured_rtt(peer).await
    }

    async fn measured_loss(&self, peer: NodeId) -> Option<f64> {
        // 样本不足时不暴露 0.0（避免把「无数据」误读成「零丢包」）。
        let samples = self.router.loss_samples(peer).await;
        if samples < mobihop_routing::router::LOSS_MIN_SAMPLES {
            return None;
        }
        Some(self.router.measured_loss(peer).await)
    }

    async fn avg_rtt_ms(&self) -> Option<f64> {
        self.measured_summary().await.0
    }

    async fn avg_loss_rate(&self) -> Option<f64> {
        self.measured_summary().await.1
    }

    fn handshake_health(&self) -> Option<mhop_rpc::HandshakeHealth> {
        let t = self.sessions.traffic();
        Some(mhop_rpc::HandshakeHealth {
            ok: t.handshake_ok,
            rejected: t.handshake_rejected,
            noise_failed: t.handshake_noise_failed,
            init_received: t.handshake_init_received,
            timeouts: t.handshake_timeouts,
            pending: t.pending_handshakes,
            rekey_exhausted: t.rekey_exhausted,
            deferred: t.rekey_deferred,
            deferred_dropped: t.rekey_deferred_dropped,
            decrypt_attempts: t.decrypt_attempts,
            key_confirmed: t.handshake_key_confirmed,
            key_mismatch: t.handshake_key_mismatch,
            pq_ok: t.handshake_pq_ok,
            pq_fallback: t.handshake_pq_fallback,
            pq_failed: t.handshake_pq_failed,
            session_missing: t.session_missing,
            decrypt_failures: t.decrypt_failures,
            session_reset: t.session_reset,
        })
    }

    /// K0：UDP 入口/出口分账快照。
    ///
    /// 与 `status()` 用的是**同一批原子计数器**，不另建一套口径：`/metrics`
    /// 与 `/api/v1/status` 两边数字必须一致，否则说明有第二个真相源。
    fn path_accounting(&self) -> Option<mhop_rpc::server::PathAccounting> {
        let diag = mobihop_transport::UdpHub::direct_diag();
        let rx = mobihop_transport::UdpHub::rx_diag();
        let egress = mobihop_transport::UdpHub::egress_counts();
        let relay = mobihop_transport::UdpHub::relay_stats();
        Some(mhop_rpc::server::PathAccounting {
            rx_total: rx.0,
            direct_rx: diag.2,
            relay_rx: relay.2,
            relay_via_rx: mobihop_transport::UdpHub::relay_via_rx_count(),
            plain_rx: rx.1,
            leg_missing_rx: mobihop_transport::UdpHub::leg_missing_count(),
            probe_rx: mobihop_transport::UdpHub::probe_rx_count(),
            undecodable_rx: mobihop_transport::UdpHub::undecodable_rx_count(),
            unknown_rx: diag.4,
            direct_tx: diag.0,
            egress_direct: egress.0,
            egress_relay: egress.1,
            egress_transit: mobihop_transport::UdpHub::egress_transit(),
            egress_ws_relay: mobihop_transport::UdpHub::egress_ws_relay(),
            direct_route_bypass: mobihop_transport::UdpHub::direct_route_bypass_count(),
            direct_candidate_hits: mobihop_transport::UdpHub::direct_candidate_hits(),
            relay_forwarded: self.router.relay_counters().2,
            egress_emsgsize_errors: mobihop_transport::UdpHub::egress_emsgsize_errors(),
            queue_high_water_packets: mobihop_transport::UdpHub::queue_high_water().0,
            queue_high_water_bytes: mobihop_transport::UdpHub::queue_high_water().1,
        })
    }

    /// U-26 方案 A：盲中继下发的房间容量（`AuthAccept.room_limit` 的客户端镜像）。
    fn relay_limit(&self) -> Option<mhop_rpc::RelayLimitSnapshot> {
        crate::relay_capacity::snapshot().map(|limit| mhop_rpc::RelayLimitSnapshot {
            max_bytes_per_window: limit.max_bytes_per_window,
            max_packets_per_window: limit.max_packets_per_window,
            window_ms: limit.window_ms,
            max_bps: limit.bytes_per_sec().unwrap_or(0).saturating_mul(8),
            rejected_packets: limit.rejected_packets,
        })
    }

    /// Phase 1：每路径 DPLPMTUD 状态与黑洞/PTB/MSS 计数。
    fn pmtu_status(&self) -> Option<mhop_rpc::PmtuStatusSnapshot> {
        crate::pmtu_runtime::status_for(self.router.self_id())
    }

    /// K8（U-20）：入站地址自检（宣告地址 vs 内核出站源地址）。
    fn inbound_selfcheck(&self) -> Option<mhop_rpc::InboundSelfCheck> {
        self.self_check
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// K0：STUN 画像（与 `status()` 的 `stun_probe` 同源，供测量工具经 HTTP 读取）。
    fn stun_snapshot(&self) -> Option<mhop_rpc::StunProbeSnapshot> {
        let probe = crate::punch_runtime::stun_status(&self.stun);
        if probe.state == "disabled" && probe.servers_total == 0 {
            return None;
        }
        Some(probe.http_snapshot())
    }

    async fn bootstrap_peers(&self) -> Vec<mhop_rpc::BootstrapPeer> {
        let mut out = Vec::with_capacity(self.config.seeds.len());
        for seed in &self.config.seeds {
            let connected = match crate::config::parse_node_id(&seed.node_id) {
                Ok(id) => self.router.has_link(id).await,
                Err(_) => false,
            };
            out.push(mhop_rpc::BootstrapPeer {
                addr: seed.addr.to_string(),
                node_id: seed.node_id.clone(),
                connected,
            });
        }
        out
    }

    fn bootstrap_snapshot(&self) -> Option<mhop_rpc::BootstrapSnapshot> {
        let relays = crate::bootstrap::relay_statuses();
        if relays.is_empty() {
            return None;
        }
        Some(mhop_rpc::BootstrapSnapshot {
            pins_file: self
                .config
                .data_dir
                .join("bootstrap-pins.json")
                .display()
                .to_string(),
            relays: relays
                .into_iter()
                .map(|status| mhop_rpc::BootstrapRelay {
                    addr: status.addr,
                    node_id: status.node_id,
                    source: status.source.to_string(),
                    resolved: status.resolved,
                    last_resolved_ms: status.last_resolved_ms,
                    error: status.error,
                })
                .collect(),
        })
    }
}

impl RpcState {
    /// 网络名的热加载共享句柄（节点启动时交给配置热加载实现）。
    pub fn live_network_name_handle(&self) -> Arc<StdMutex<Option<String>>> {
        self.live_network_name.clone()
    }

    /// 当前生效的网络名：热加载过就用新值，否则用启动配置。
    pub fn current_network_name(&self) -> String {
        self.live_network_name
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| self.config.network_name.clone())
    }

    /// P2.7：本机实测聚合（平均 RTT / 平均丢包率）。
    ///
    /// 对 `Router::link_qualities()` 里**样本充足**的对端求平均；样本不足的对端
    /// 不计入，全部无样本则返回 `(None, None)`（状态字段为 null）。
    async fn measured_summary(&self) -> (Option<f64>, Option<f64>) {
        let qualities = self.router.link_qualities().await;
        let enough: Vec<mobihop_routing::router::LinkQuality> = qualities
            .values()
            .copied()
            .filter(|q| q.samples >= mobihop_routing::router::LOSS_MIN_SAMPLES)
            .collect();
        (
            mean(enough.iter().map(|q| q.rtt_ms as f64)),
            mean(enough.iter().map(|q| q.loss_rate)),
        )
    }

    /// K10（U-27）：按**每条对端的真实转发路径**算档位与中继名，并刷新同步缓存。
    ///
    /// 返回 `(tier, relay_name)`。旧实现拿 `active_paths_map()`（恒等映射 dst→dst）
    /// 去推档位，判据是 `dst != next`，所以只要有任何激活路径就恒为 `direct`；
    /// `relay_name` 同理恒为 `None`。K9 的四次中继测量全部因为这个显示成「直连」。
    async fn refresh_path_tier(&self) -> (String, Option<String>) {
        let descriptors = self.router.descriptors().await;
        let relay_ids = configured_relay_ids(&self.config);
        let mut tiers: Vec<(Option<&'static str>, Option<NodeId>, bool)> = Vec::new();
        for desc in &descriptors {
            if desc.node_id == self.node_id {
                continue;
            }
            let via_relay = self.router.is_relayed_link(desc.node_id).await;
            let next = self.router.tables().next_hop(desc.node_id);
            let tier = classify_peer_tier(
                PeerTier {
                    next,
                    relayed_link: via_relay,
                },
                desc.node_id,
                &relay_ids,
            );
            tracing::debug!(peer = %desc.node_id, ?next, via_relay, ?tier, "路径档位判定");
            let configured = next.is_some_and(|n| relay_ids.contains(&n));
            tiers.push((tier, next, configured));
        }
        let (tier, relay_hop) = aggregate_tier(&tiers);
        // 纯中继腿没有可报的中继 NodeId（下一跳就是对端自己）⇒ 回退到配置里的第一个中继。
        let relay_name = relay_hop.map(|n| n.to_string()).or_else(|| {
            (tier == "relay")
                .then(|| relay_ids.iter().next().map(|n| n.to_string()))
                .flatten()
        });
        *self
            .path_tier_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tier.clone());
        *self
            .relay_name_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = relay_name.clone();
        (tier, relay_name)
    }

    pub async fn status(&self) -> RpcResponse {
        let sessions = self.sessions.query().await;
        let traffic = self.sessions.traffic();
        // 出站丢弃原因计数（进程级原子；顺序 = NoIpDst / NoRoute / SessionRejected）。
        let drops = mobihop_dataplane::drop_counters();
        let descriptors = self.router.descriptors().await;
        // 同步块内取快照：std::sync::MutexGuard 不可跨 await（保证 future 为 Send）。
        let (active_paths, switch_count, last_switch_reason) = {
            let paths = self.paths.lock().expect("path manager lock");
            (
                paths.active_count(),
                paths.switch_count(),
                paths.last_switch_reason().map(|r| r.to_string()),
            )
        };
        // P2.7：实测聚合 + **按每条对端的真实转发路径**推导层级（实测 / 推导，非配置声明）。
        let (avg_rtt_ms, avg_loss_rate) = self.measured_summary().await;
        let relay_ids = configured_relay_ids(&self.config);
        let (path_tier, _relay_name) = self.refresh_path_tier().await;
        let route_count = self.router.routes().len();
        let (mut direct_peers, mut relay_peers) = (0usize, 0usize);
        for desc in &descriptors {
            if desc.node_id == self.node_id {
                continue;
            }
            // P1.5b：中继腿 `next == node_id`，但那是中继路径，不是直连。
            let via_relay = self.router.is_relayed_link(desc.node_id).await;
            match classify_peer_tier(
                PeerTier {
                    next: self.router.tables().next_hop(desc.node_id),
                    relayed_link: via_relay,
                },
                desc.node_id,
                &relay_ids,
            ) {
                Some("direct") => direct_peers += 1,
                Some(_) => relay_peers += 1,
                None => {}
            }
        }
        let gateway_mode = self
            .config
            .gateway_mode()
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        // P2.1：主动 STUN 探测结果（后台任务写本实例快照；本函数只读）。
        let probe = crate::punch_runtime::stun_status(&self.stun);
        let declared_nat = self.config.nat_type.clone();
        let detected_nat = probe.nat_type.clone();
        let stun_probe = StunProbeInfo {
            state: probe.state.to_string(),
            nat_type: detected_nat.clone(),
            confidence: probe.confidence.clone(),
            mapping: probe.mapping.clone(),
            filtering: probe.filtering.clone(),
            reasons: probe.reasons.clone(),
            mapped_address: probe.mapped.clone(),
            mapped_variants: probe.mapped_variants,
            observed: probe.observed.clone(),
            servers_ok: probe.servers_ok,
            servers_total: probe.servers_total,
            elapsed_ms: probe.elapsed_ms,
            error: probe.error.clone(),
        };
        // P1.6c：直连方向收发取证（机制级，与路由/会话状态无关）。
        let diag = mobihop_transport::UdpHub::direct_diag();
        let punch_metrics = crate::punch_runtime::metrics_snapshot();
        RpcResponse::Status(Box::new(StatusResponse {
            node_id: self.node_id.to_string(),
            network_name: self.current_network_name(),
            interface: self.interface.clone(),
            listen: self.config.listen.to_string(),
            virtual_ipv4: self.config.virtual_ipv4.map(|n| n.to_string()),
            virtual_ipv6: self.config.virtual_ipv6.map(|n| n.to_string()),
            known_nodes: self.router.known_nodes().await,
            link_count: self.router.link_count().await,
            session_count: sessions.len(),
            uptime_secs: self.started.elapsed().as_secs(),
            gateway_mode,
            is_gateway: self.config.is_gateway(),
            advertised_subnets: self
                .config
                .advertise_subnets
                .iter()
                .map(|n| n.to_string())
                .collect(),
            nat_type: detected_nat.clone().or(declared_nat.clone()),
            nat_type_declared: declared_nat,
            nat_type_detected: detected_nat,
            stun_probe,
            relay_limit: <Self as mhop_rpc::server::NodeView>::relay_limit(self),
            bootstrap: <Self as mhop_rpc::server::NodeView>::bootstrap_snapshot(self),
            inbound_selfcheck: self
                .self_check
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            route_count,
            direct_peers,
            relay_peers,
            tx_bytes: traffic.tx_bytes,
            rx_bytes: traffic.rx_bytes,
            tx_packets: traffic.tx_packets,
            rx_packets: traffic.rx_packets,
            pending_handshakes: traffic.pending_handshakes,
            handshake_timeouts: traffic.handshake_timeouts,
            handshake_ok: traffic.handshake_ok,
            handshake_send_no_route: traffic.handshake_send_no_route,
            send_no_route: self.router.send_error_counters().0,
            send_link_error: self.router.send_error_counters().1,
            relay_no_route: self.router.relay_counters().0,
            send_backup_used: self.router.h3_counters().0,
            relay_loop_switched: self.router.h3_counters().1,
            relay_loop_dropped: self.router.h3_counters().2,
            relay_used_cache: self.router.relay_counters().1,
            relay_forwarded: self.router.relay_counters().2,
            rx_frames: self.router.rx_counters().0,
            rx_handshake: self.router.rx_counters().1,
            deliver_dropped: self.router.rx_counters().2,
            sent_direct: self.router.link_selection_counters().0,
            sent_via_relay: self.router.link_selection_counters().1,
            sent_direct_handshake: self.router.handshake_channel_counters().0,
            sent_via_relay_handshake: self.router.handshake_channel_counters().1,
            egress_direct: mobihop_transport::UdpHub::egress_counts().0,
            egress_relay: mobihop_transport::UdpHub::egress_counts().1,
            direct_probes: mobihop_transport::UdpHub::direct_probe_count(),
            punch_attempts: punch_metrics.attempts,
            punch_requests_sent: punch_metrics.requests_sent,
            punch_requests_received: punch_metrics.requests_received,
            punch_replies_sent: punch_metrics.replies_sent,
            punch_replies_received: punch_metrics.replies_received,
            punch_probes_sent: punch_metrics.probes_sent,
            punch_probes_received: punch_metrics.probes_received,
            punch_acks_sent: punch_metrics.acks_sent,
            punch_acks_received: punch_metrics.acks_received,
            punch_upgrades: punch_metrics.upgrades,
            punch_failures: punch_metrics.failures,
            punch_time_to_direct_ms: punch_metrics.time_to_direct_ms,
            direct_tx: diag.0,
            direct_tx_last: diag.1.map(|a| a.to_string()),
            direct_rx: diag.2,
            direct_rx_last: diag.3.map(|a| a.to_string()),
            direct_route_bypass: mobihop_transport::UdpHub::direct_route_bypass_count(),
            direct_candidate_hits: mobihop_transport::UdpHub::direct_candidate_hits(),
            peer_channel_drops: mobihop_transport::UdpHub::peer_drops(),
            discovery_drops: mobihop_transport::UdpHub::discovery_drops(),
            probe_drops: mobihop_transport::UdpHub::probe_drops(),
            local_delivery_drops: self.router.local_drops(),
            session_queue_blocked: traffic.queue_blocked,
            session_queue_dropped: traffic.queue_dropped,
            unknown_src: diag.4,
            unknown_src_last: diag.5.map(|a| a.to_string()),
            rx_total: mobihop_transport::UdpHub::rx_diag().0,
            peers_hits_plain: mobihop_transport::UdpHub::rx_diag().1,
            direct_trace: mobihop_transport::UdpHub::direct_trace_snapshot()
                .into_iter()
                .map(|t| DirectTraceLine {
                    at_ms: t.at_ms,
                    kind: t.kind.label().to_string(),
                    addr: t.addr.to_string(),
                })
                .collect(),
            relay_legs: mobihop_transport::UdpHub::relay_stats().0,
            relay_routes: mobihop_transport::UdpHub::relay_stats().1,
            relay_hits: mobihop_transport::UdpHub::relay_stats().2,
            relay_entry: self.router.relay_entry_counters().0,
            relay_ttl_dropped: self.router.relay_entry_counters().1,
            handshake_init_received: traffic.handshake_init_received,
            handshake_parse_failed: traffic.handshake_parse_failed,
            handshake_responder_started: traffic.handshake_responder_started,
            handshake_rejected: traffic.handshake_rejected,
            handshake_noise_failed: traffic.handshake_noise_failed,
            rekey_exhausted: traffic.rekey_exhausted,
            rekey_deferred: traffic.rekey_deferred,
            rekey_deferred_dropped: traffic.rekey_deferred_dropped,
            decrypt_attempts: traffic.decrypt_attempts,
            handshake_key_confirmed: traffic.handshake_key_confirmed,
            handshake_key_mismatch: traffic.handshake_key_mismatch,
            handshake_pq_ok: traffic.handshake_pq_ok,
            handshake_pq_fallback: traffic.handshake_pq_fallback,
            handshake_pq_failed: traffic.handshake_pq_failed,
            session_missing: traffic.session_missing,
            decrypt_failures: traffic.decrypt_failures,
            session_reset: traffic.session_reset,
            drop_no_ip_dst: drops[0],
            drop_no_route: drops[1],
            drop_session_rejected: drops[2],
            ingress_dropped: self.router.ingress_dropped(),
            relay_count: self.config.relays.len(),
            exit_node: self.config.exit_node_id().map(|id| id.to_string()),
            active_paths,
            switch_count,
            last_switch_reason,
            path_tier: Some(path_tier),
            avg_rtt_ms,
            avg_loss_rate,
            alias: self.config.effective_alias(),
            control: self.control.as_ref().map(|handle| {
                let snap = handle.snapshot();
                ControlStatus {
                    reachable: handle.is_reachable(),
                    acl_version: snap.acl_version_opt(),
                    device_status: snap.status.map(|s| format!("{s:?}")),
                    revoked: snap.revoked,
                    last_error: handle.last_error(),
                }
            }),
        }))
    }

    pub async fn peers(&self) -> RpcResponse {
        let sessions = self.sessions.query().await;
        let descriptors = self.router.descriptors().await;
        let relay_ids = configured_relay_ids(&self.config);
        let mut peers = Vec::new();
        for desc in descriptors {
            if desc.node_id == self.node_id {
                continue;
            }
            let epoch = sessions
                .iter()
                .find(|s| s.node_id == desc.node_id)
                .map(|s| s.epoch_id);
            // 描述符邻居声明（**对端怎么看我们**，方向相反）；降级为回退 / 对照。
            let declared = desc.neighbor_measurement(self.node_id);
            let declared_rtt = declared.map(|n| n.rtt_ms);
            let declared_loss = declared.map(|n| n.loss_rate);
            let next_hop = self.router.tables().next_hop(desc.node_id);
            let relayed_link = self.router.is_relayed_link(desc.node_id).await;
            // P2.7：本机 **Ping/Pong 实测**优先，声明值回退（并单列 `rtt_declared_ms` 对照）。
            let rtt_ms = self
                .router
                .measured_rtt(desc.node_id)
                .await
                .or(declared_rtt);
            let loss_rate = if self.router.loss_samples(desc.node_id).await
                >= mobihop_routing::router::LOSS_MIN_SAMPLES
            {
                Some(self.router.measured_loss(desc.node_id).await)
            } else {
                declared_loss
            };
            peers.push(PeerInfo {
                node_id: desc.node_id.to_string(),
                virtual_ipv4: desc.virtual_ipv4.map(|a| a.to_string()),
                virtual_ipv6: desc.virtual_ipv6.map(|a| a.to_string()),
                next_hop: next_hop.map(|n| n.to_string()),
                session_epoch: epoch,
                rtt_ms,
                loss_rate,
                rtt_declared_ms: declared_rtt,
                path_tier: Some(
                    classify_peer_tier(
                        PeerTier {
                            next: next_hop,
                            relayed_link,
                        },
                        desc.node_id,
                        &relay_ids,
                    )
                    .unwrap_or("unknown")
                    .to_string(),
                ),
                alias: desc.alias.clone(),
                subnet_cidrs: desc.subnet_cidrs.iter().map(|c| c.to_string()).collect(),
                direct: next_hop == Some(desc.node_id) && !relayed_link,
                is_gateway: (desc.capabilities & mobihop_routing::CAP_SUBNET_GATEWAY) != 0,
            });
        }
        RpcResponse::Peers(peers)
    }

    /// 虚拟 IP / 子网转发表（按前缀长度降序；M5 `mobihop routes`）。
    pub fn routes(&self) -> RpcResponse {
        let infos = self
            .router
            .routes()
            .into_iter()
            .map(|(net, node)| {
                let kind = match net {
                    IpNet::V4(v4) if v4.prefix_len() == 32 => "host",
                    IpNet::V6(v6) if v6.prefix_len() == 128 => "host",
                    _ => "subnet",
                };
                RouteInfo {
                    prefix: net.to_string(),
                    node_id: node.to_string(),
                    kind: kind.to_string(),
                    next_hop: self.router.tables().next_hop(node).map(|n| n.to_string()),
                    is_local: node == self.node_id,
                }
            })
            .collect();
        RpcResponse::Routes(infos)
    }

    /// M6：Path Manager 切换原因日志（观测 / 审计）。
    pub fn paths(&self) -> RpcResponse {
        let paths = self.paths.lock().expect("path manager lock");
        let infos = paths
            .switch_log()
            .iter()
            .map(|r| PathRecordInfo {
                at_ms: r.at_ms,
                dst: r.dst.to_string(),
                from: path_label(r.from),
                to: path_label(r.to),
                reason: r.reason.to_string(),
            })
            .collect();
        RpcResponse::Paths(infos)
    }

    async fn handle(&self, request: RpcRequest, down_tx: &mpsc::Sender<()>) -> RpcResponse {
        match request {
            RpcRequest::Status => self.status().await,
            RpcRequest::Peers => self.peers().await,
            RpcRequest::Routes => self.routes(),
            RpcRequest::Paths => self.paths(),
            RpcRequest::Down => {
                let _ = down_tx.send(()).await;
                RpcResponse::Down
            }
        }
    }
}

#[cfg(target_os = "windows")]
/// 创建带显式 DACL 的命名管道（P0-7）：仅 SYSTEM / Administrators / 当前用户可访问。
/// 不再使用默认安全描述符（默认允许其他本机用户连接并调用 shell_exec 等）。
fn create_hardened_pipe(
    endpoint: &str,
    first_instance: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    // SDDL：D:P 禁用继承；SYSTEM / Administrators / 当前交互用户 SID 完全访问。
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    let mut added_sids = std::collections::HashSet::new();
    if let Some(sid) = crate::keystore::current_user_sid() {
        if added_sids.insert(sid.clone()) {
            sddl.push_str(&format!("(A;;GA;;;{sid})"));
        }
    }
    if let Some(sid) = crate::keystore::interactive_user_sid() {
        if added_sids.insert(sid.clone()) {
            sddl.push_str(&format!("(A;;GA;;;{sid})"));
        }
    }
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance);
    let result = unsafe {
        opts.create_with_security_attributes_raw(endpoint, &mut sa as *mut _ as *mut c_void)
    };
    unsafe {
        LocalFree(sd);
    }
    result
}

/// 启动 RPC 服务（随节点运行时存活；运行时退出即关闭）。
pub async fn serve(
    endpoint: String,
    state: Arc<RpcState>,
    down_tx: mpsc::Sender<()>,
) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let mut server = create_hardened_pipe(&endpoint, true).context("create named pipe")?;
        loop {
            server.connect().await.context("pipe connect")?;
            let next = create_hardened_pipe(&endpoint, false).context("create next pipe")?;
            let handled = std::mem::replace(&mut server, next);
            let state = state.clone();
            let down_tx = down_tx.clone();
            tokio::spawn(async move {
                let mut stream = handled;
                if let Ok(request) = read_msg::<_, RpcRequest>(&mut stream).await {
                    let response = state.handle(request, &down_tx).await;
                    let _ = write_msg(&mut stream, &response).await;
                }
            });
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        use tokio::net::UnixListener;
        // 清理陈旧 socket：若仍可连接说明已有节点运行，拒绝启动。
        let path = Path::new(&endpoint);
        if path.exists() {
            if tokio::net::UnixStream::connect(path).await.is_ok() {
                anyhow::bail!("RPC socket 已存在且可连接，节点可能已在运行: {endpoint}");
            }
            let _ = std::fs::remove_file(path);
        }
        let listener = UnixListener::bind(path).context("bind unix socket")?;
        harden_unix_socket(path);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            #[cfg(target_os = "linux")]
            if !unix_peer_allowed(&stream) {
                tracing::warn!("拒绝来自非授权本机用户的 RPC socket 连接");
                drop(stream);
                continue;
            }
            let state = state.clone();
            let down_tx = down_tx.clone();
            tokio::spawn(async move {
                if let Ok(request) = read_msg::<_, RpcRequest>(&mut stream).await {
                    let response = state.handle(request, &down_tx).await;
                    let _ = write_msg(&mut stream, &response).await;
                }
            });
        }
        Ok(())
    }
}

/// P0-7：Unix socket 权限 — 默认 `0600`（仅属主）；配置 `MOBIHOP_RPC_ACCESS_GROUP`
/// 时为 `0660` + 组属主，供同组桌面托盘连接。
#[cfg(not(target_os = "windows"))]
fn harden_unix_socket(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut mode = 0o600;
    if let Some(group) = mhop_rpc::auth::access_group_name() {
        if std::process::Command::new("chgrp")
            .arg(&group)
            .arg(path)
            .status()
            .is_ok_and(|s| s.success())
        {
            mode = 0o660;
        }
    }
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

/// P0-7：Linux 上额外校验 SO_PEERCRED（未配置访问组时仅允许 root 或同用户连接）。
#[cfg(target_os = "linux")]
fn unix_peer_allowed(stream: &tokio::net::UnixStream) -> bool {
    if mhop_rpc::auth::access_group_name().is_some() {
        // 组场景由 socket 0660 的文件系统权限强制校验组成员关系。
        return true;
    }
    match stream.peer_cred() {
        Ok(cred) => {
            let uid = cred.uid();
            uid == 0 || uid == unsafe { libc::geteuid() }
        }
        Err(_) => false,
    }
}

/// CLI 客户端：发送一请求并读取响应。
pub async fn request(endpoint: &str, request: RpcRequest) -> Result<RpcResponse> {
    #[cfg(target_os = "windows")]
    let mut stream = {
        use tokio::net::windows::named_pipe::ClientOptions;
        ClientOptions::new()
            .open(endpoint)
            .with_context(|| format!("连接命名管道 {endpoint}（节点是否运行？）"))?
    };

    #[cfg(not(target_os = "windows"))]
    let mut stream = tokio::net::UnixStream::connect(endpoint)
        .await
        .with_context(|| format!("连接 socket {endpoint}（节点是否运行？）"))?;

    write_msg(&mut stream, &request).await?;
    read_msg::<_, RpcResponse>(&mut stream).await
}

#[cfg(test)]
mod tier_tests {
    use super::*;

    fn nid(hex: &'static str) -> NodeId {
        crate::config::parse_node_id(hex).expect("hex node id")
    }

    fn ids(v: &[&'static str]) -> HashSet<NodeId> {
        v.iter().map(|s| nid(s)).collect()
    }

    const PEER: &str = "aaaaaaaaaaaaaaaa";
    const RELAY: &str = "bbbbbbbbbbbbbbbb";
    const MID: &str = "cccccccccccccccc";

    /// K10（U-27）回归：直连腿不能因为「下一跳 == 对端」就被误判成中继，反之亦然。
    #[test]
    fn direct_leg_is_direct() {
        let relay_ids = ids(&[RELAY]);
        let peer = nid(PEER);
        let tier = classify_peer_tier(
            PeerTier {
                next: Some(peer),
                relayed_link: false,
            },
            peer,
            &relay_ids,
        );
        assert_eq!(tier, Some("direct"));
    }

    /// 纯中继腿：下一跳仍是**对端自己**，但链路类型是中继腿 ⇒ 必须报 `relay`。
    /// 这正是 K9 四次测量里全部显示成 `direct` 的那条路径。
    #[test]
    fn relayed_leg_reports_relay_even_if_next_hop_is_peer() {
        let relay_ids = ids(&[RELAY]);
        let peer = nid(PEER);
        let tier = classify_peer_tier(
            PeerTier {
                next: Some(peer),
                relayed_link: true,
            },
            peer,
            &relay_ids,
        );
        assert_eq!(tier, Some("relay"));
    }

    /// 多跳：下一跳是配置声明的专用中继 ⇒ `relay`；是普通对端 ⇒ `peer-relay`。
    #[test]
    fn transit_hop_splits_relay_and_peer_relay() {
        let relay_ids = ids(&[RELAY]);
        let peer = nid(PEER);
        let relay = nid(RELAY);
        let mid = nid(MID);
        let via_relay = classify_peer_tier(
            PeerTier {
                next: Some(relay),
                relayed_link: false,
            },
            peer,
            &relay_ids,
        );
        let via_peer = classify_peer_tier(
            PeerTier {
                next: Some(mid),
                relayed_link: false,
            },
            peer,
            &relay_ids,
        );
        assert_eq!(via_relay, Some("relay"));
        assert_eq!(via_peer, Some("peer-relay"));
    }

    /// 无下一跳不参与聚合（否则「刚起、还没有路由」会被报成 direct）。
    #[test]
    fn no_next_hop_is_not_judged() {
        let peer = nid(PEER);
        let tier = classify_peer_tier(
            PeerTier {
                next: None,
                relayed_link: true,
            },
            peer,
            &ids(&[RELAY]),
        );
        assert_eq!(tier, None);
    }

    /// 聚合取**最差**一条：直连 + 中继同时存在时报 relay，中继名优先记配置中继的 NodeId。
    #[test]
    fn aggregate_takes_worst_and_prefers_configured_relay_name() {
        let relay = nid(RELAY);
        let mid = nid(MID);
        let (tier, hop) = aggregate_tier(&[
            (Some("direct"), None, false),
            (Some("peer-relay"), Some(mid), false),
            (Some("relay"), Some(relay), true),
        ]);
        assert_eq!(tier, "relay");
        assert_eq!(hop, Some(relay));

        let (tier, hop) = aggregate_tier(&[(Some("direct"), None, false)]);
        assert_eq!(tier, "direct");
        assert_eq!(hop, None);

        let (tier, hop) = aggregate_tier(&[(None, None, false)]);
        assert_eq!(tier, "unknown");
        assert_eq!(hop, None);
    }
}
