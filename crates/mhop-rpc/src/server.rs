//! M8 本地控制 API 服务：`mhopd` 内置 axum 服务器。
//!
//! 规范（`docs/本地控制接口、系统托盘与按需 GUI 控制台开发规范指令.md` §5.1）：
//! - 默认监听 `127.0.0.1:19900`，Bearer Token 鉴权；
//! - REST `/api/v1/*`：peers / agent sandbox / agent tools / agent mcp-config / routes；
//! - WebSocket `/api/v1/ws`：1 秒粒度推送吞吐、节点上下线、智能体调用审计流、审批请求；
//! - 前端产物经 `rust-embed` 单二进制内嵌，无桌面环境（Linux 服务器 / 路由器）也能浏览器访问。
//!
//! 纪律：控制 API **只读/管理本地节点状态**，不承载任何业务隧道流量（控制面与数据面分离）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
#[cfg(feature = "agent")]
use axum::extract::DefaultBodyLimit;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use tokio::sync::broadcast;

use crate::acl_control::{AclControl, LocalAclUpdateRequest, LocalAclView};
use crate::acl_sim::{self, AclSimRequest, AclSimResponse, AclSimulator};
use crate::agent::{
    AgentControl, AgentControlError, AgentInventory, AgentPolicy, AgentPolicyUpdate, AgentTask,
    AgentTaskAction, AgentTaskActionRequest, AgentTaskList, AgentTaskRequest,
};
use crate::approvals::{
    ApprovalControl, ApprovalDecisionRequest, ApprovalError, ApprovalLeaseList, ApprovalList,
    ApprovalView,
};
use crate::audit_control::AuditExportControl;
use crate::auth::TokenAuth;
use crate::config::{
    ApprovalInfo, ApprovalPolicyRequest, ApprovalPolicyResult, ConfigStoreError,
    DeviceApproveRequest, DeviceApproveResult, DeviceRevokeRequest, DeviceRevokeResult,
    EndTemporaryRequest, EndTemporaryResult, InviteGuestRequest, InviteGuestResult, InviteList,
    InviteSessionInfo, NetworkRotateKeyRequest, NetworkRotateKeyResult, NodeConfigSnapshot,
    NodeConfigStore, NodeConfigUpdate, NodeConfigValidation, NodeDeviceAdmission,
    NodeInviteControl, NodeInviteRequest, NodeJoinRequest, RevocationInfo,
};
use crate::doctor::{
    DoctorBackend, DoctorError, DoctorFixRequest, DoctorFixResult, DoctorHistory,
    DoctorOptimizeRequest, DoctorOptimizeResult, DoctorReport, DoctorRunRequest,
};
use crate::logs::{LogLevelUpdate, LogLevelView, LogTail};
use crate::model::{
    AgentTool, ApiErrorBody, AuditEntry, BootstrapPeer, CapabilitySnapshot, DirectEgressEvidence,
    FuseResponse, HandshakeHealth, McpConfig, PeerInfo, PmtuStatusSnapshot, RelayLimitSnapshot,
    RouteEntry, RouteRequest, RouteSource, SandboxConfig, SandboxDir, StatusSnapshot,
    StunProbeResponse, TransportConfig, WsEvent,
};
use crate::multi::{
    MultiAddRequest, MultiControl, MultiControlError, MultiDisableRequest, MultiRemoveRequest,
    MultiSetupRequest,
};
use crate::plugin_ui::{self, PluginUiState};
use crate::policy::{PolicyState, TransportPolicySnapshot, TransportPolicyUpdate};
use crate::presets::{
    self, NodePresetApplyRequest, NodePresetCatalog, NodePresetRequest, PresetApplyResult,
    PresetPreview,
};
use crate::profiles::{
    NetworkProfile, NetworkProfileActivateRequest, NetworkProfileActivateResult,
    NetworkProfileCatalog, NetworkProfileCreateRequest,
};
use crate::relay_deploy::{
    RelayDeployControl, RelayDeployError, RelayEdgeIpApplyRequest, RelayEndpointApplyRequest,
    RelayEndpointApplyResult, RelayRegistrySnapshot, SharedRelayInstance,
};
use crate::system::{
    NodeRuntimeRequest, NodeRuntimeStatus, NodeSystemControl, ServiceActionRequest,
    ServiceActionResult, SystemError, SystemInfo,
};
use crate::trust_control::{TrustControl, TrustUpdateRequest, TrustView};
use mobihop_agent::McpBridge;

/// 查找内嵌资源。
fn ui_asset(path: &str) -> Option<&'static [u8]> {
    UI_ASSETS
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, bytes)| *bytes)
}

/// 默认监听地址（仅回环）。
pub const DEFAULT_LISTEN: &str = "127.0.0.1:19900";

/// 直连出口证据的「近期」窗口（毫秒）。
///
/// 控制面只有在「近期有出口流量」且「近期没有直连出口」时才否证控制面的
/// `direct` 结论。窗口取值参照传输层直连入口新鲜度（`DIRECT_LIVENESS` = 2s）
/// 放宽一个量级：直连入口按 2s 判新鲜，但「整机近期到底有没有真的直连发过包」
/// 需要覆盖业务流量的自然间歇（秒级探测 / 偶发会话）。
pub const DIRECT_EGRESS_FRESH_MS: u64 = 30_000;

/// 当前墙钟毫秒（UNIX epoch）；系统时间不可用时为 0。
fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 前端静态资源（`ui/dist`）。
///
/// 由 `build.rs` 递归收集并生成清单（`include_bytes!` 展开），并声明
/// `rerun-if-changed` —— 保证前端产物变化时重新编译。
///
/// **不用 `include_dir!` 宏的原因**：该宏不生成 `rerun-if-changed`，
/// 当「前端构建产物晚于 Rust 首次编译」时会展开出**不完整**的目录
/// （实测 `ui/dist/assets/` 下的 JS/CSS 缺失），且后续新增文件不触发重建。
pub static UI_ASSETS: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/ui_assets.rs"));

/// H0-3：队列背压 / 丢弃计数快照（全 0 = 未发生）。
///
/// 全部只做**观测**：数值非 0 说明对应通道曾经满过，不是配置错误；
/// 但它回答了一个以前看不见的问题——「丢在哪里」。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueDrops {
    /// Hub 每邻居通道满而丢的业务帧。
    pub peer_channel: u64,
    /// Hub 入站发现通道满而丢弃的新邻居通知。
    pub discovery: u64,
    /// Hub 探针上报通道满而丢弃的探针帧（探针本就可丢）。
    pub probe: u64,
    /// Router 本地投递通道满而丢弃的帧。
    pub local_delivery: u64,
    /// 会话事件队列满导致的**阻塞**次数（有背压，未丢包）。
    pub session_blocked: u64,
    /// 会话事件队列满/已关闭导致的丢弃次数（入站 / Agent 出站）。
    pub session_dropped: u64,
    pub observer: u64,
    pub stun_reply: u64,
    pub control: u64,
    pub agent_request: u64,
    pub agent_response: u64,
}

/// K0（测量校准）：UDP 入口/出口分账快照。
///
/// **为什么需要它**：`PathManager` 说「直连」只是内存里的选路结论；真实证据是
/// wire 上帧的归属。`rx_total` 必须近似等于
/// `direct_rx + relay_rx + plain_rx + unknown_rx`，残差
/// （[`PathAccounting::rx_unexplained`]）非 0 说明有帧被无计数地吞掉。
///
/// 各项来自**同一进程内的独立原子计数器**，读取不在同一瞬间完成，因此残差在
/// 高流量下会短暂出现 ±几帧的抖动；稳定增长才是问题。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_field_names)] // 字段名与既有 status JSON 字段一一对应，改名会破坏契约
pub struct PathAccounting {
    /// demux 收到的数据报总数。
    pub rx_total: u64,
    /// 判为直连入口的帧数。
    ///
    /// K1 起包含**纯直连链路**（没有中继腿、也没有配置中继的直连邻居）；
    /// K0 之前这类链路的入站帧全被算进 [`Self::plain_rx`]（见 K0 报告 F-1）。
    pub direct_rx: u64,
    /// 判为中继入口（经中继到达）的帧数。
    ///
    /// K24 起包含 [`Self::relay_via_rx`]：来源地址是已注册中继地址的帧**一律**算中继
    /// 入口，不再按「该地址的 peers 条目带直连标记」记成直连收（见 K24 §6）。
    pub relay_rx: u64,
    /// K24（分账第八类）：从注册中继地址到达、原本会被记成直连收的帧数。
    ///
    /// 中继按普通邻居链路接入（link_to），其 peers 条目带 ingress_direct；
    /// 中继自身的管理帧与「转交但 src 未登记」的帧因此曾被统计成 direct_rx。
    /// 真机强制中继实测 direct_rx 占 rx_total 23 %–72 %、而 egress_direct
    /// 恒为个位数——这条口径把收侧与出口侧对齐。**已含在 relay_rx 里**，
    /// 分账求和时不要再加一遍。
    pub relay_via_rx: u64,
    /// 路由命中中继腿、但腿已被摘除（重注册竞态）而丢弃的帧数。
    ///
    /// K1 起单列：这条路径不回退也不建链，但**必须进分账**，否则
    /// `rx_total` 会恒定多出几帧（实测残差恒为 5）。
    pub leg_missing_rx: u64,
    /// 入站 UDP 探针（测量帧）数。K1 起单列：探针在分类之前就被转入探针通道，
    /// 不进任何入站类，但同样计入 `rx_total`。
    pub probe_rx: u64,
    /// 解不出帧头的入站数据报数（打洞探针等裸负载）。K1 起单列，让残差能真正闭合。
    pub undecodable_rx: u64,
    /// 命中「入站发现刚建、尚未被建链顶替」的占位条目的帧数。
    ///
    /// K1 前语义是「普通（非双入口）地址通道」——即所有无中继腿链路的帧，
    /// 会让纯直连链路看起来「没有直连入站」。K1 起只统计真正的占位条目。
    pub plain_rx: u64,
    /// 来自未登记地址、仍能解出帧头的帧数。
    pub unknown_rx: u64,
    /// 出口按直连发出的帧数。
    pub direct_tx: u64,
    /// 出口走直连的帧数（[`Self::direct_tx`] 的业务帧子集 + 探针）。
    pub egress_direct: u64,
    /// 出口走中继腿的帧数（有 `via` 的中继腿）。
    pub egress_relay: u64,
    /// 出口交给**中继节点代转**的帧数。
    ///
    /// K1 起从 [`Self::egress_direct`] 里分出来：中继节点是按普通邻居链路接入的，
    /// 旧口径把「经中继上传」记成「直连上传」（K0 报告 F-2）。
    pub egress_transit: u64,
    /// 出口经 **WSS 边缘房间**发出的帧数（单列一桶；此前完全不在任何桶里，
    /// 真机表现为「中继帧从来没反应」）。`#[serde(default)]` 兼容旧快照缺字段。
    #[serde(default)]
    pub egress_ws_relay: u64,
    /// 本会命中中继路由、但来源是对端直连地址而改判的帧数。
    pub direct_route_bypass: u64,
    /// 来自已验证直连候选（非当前出口地址）的入口帧数。
    pub direct_candidate_hits: u64,
    /// 本机作为中继转发出去的帧数（对端经我转发）。
    pub relay_forwarded: u64,
    /// 出站 UDP `send` 命中 `EMSGSIZE`（`WSAEMSGSIZE`）的次数。
    #[serde(default)]
    pub egress_emsgsize_errors: u64,
    /// UDP 入站 per-peer 队列历史高水位（包数）。
    #[serde(default)]
    pub queue_high_water_packets: usize,
    /// UDP 入站 per-peer 队列历史高水位（字节数）。
    #[serde(default)]
    pub queue_high_water_bytes: usize,
}

impl PathAccounting {
    /// 对账残差：`rx_total - Σ(入口分类)`。
    ///
    /// 允许为负（计数器读取不同步）；测量工具只要求它**不持续增长**。
    pub fn rx_unexplained(&self) -> i128 {
        i128::from(self.rx_total)
            - (i128::from(self.direct_rx)
                + i128::from(self.relay_rx)
                + i128::from(self.plain_rx)
                + i128::from(self.unknown_rx)
                + i128::from(self.leg_missing_rx)
                + i128::from(self.probe_rx)
                + i128::from(self.undecodable_rx))
    }
}

/// H1-3：健康分级快照（供 `/metrics` 与节点状态读取）。
#[derive(Debug, Clone, Default)]
pub struct HealthComponents {
    pub process: bool,
    pub transport: bool,
    pub mesh: bool,
    pub session: bool,
    pub dataplane: bool,
    pub degraded: bool,
    pub degraded_reason: Option<String>,
}

/// 节点状态提供者（由 `mobihop-node` 实现；`mhop-rpc` 不反向依赖 node，避免循环依赖）。
///
/// 只暴露控制台**只读视图**所需的数据；控制 API 不承载业务隧道流量。
#[async_trait::async_trait]
pub trait NodeView: Send + Sync {
    /// 本机节点 ID。
    fn node_id(&self) -> mobihop_proto::NodeId;
    /// 网络名（本机节点展示用）。
    fn network_name(&self) -> String;
    /// NAT 类型声明。
    fn nat_type(&self) -> Option<String>;
    /// 本机实际绑定的 UDP 监听地址（`host:port`），用于控制台展示真实端口。
    fn udp_listen_addr(&self) -> Option<String> {
        None
    }
    /// 本机实际绑定的 TCP 直连回退监听地址；`None` = 未启用。
    fn tcp_listen_addr(&self) -> Option<String> {
        None
    }
    /// 已签名的节点描述符（拓扑与路由数据来源）。
    async fn descriptors(&self) -> Vec<mobihop_routing::descriptor::NodeDescriptor>;
    /// 下一跳（直连判定）。
    fn next_hop(&self, target: mobihop_proto::NodeId) -> Option<mobihop_proto::NodeId>;
    /// **覆盖感知**的下一跳（与数据面 `route_decision` 同源）。
    ///
    /// 与 [`Self::next_hop`] 的区别：后者是纯 Dijkstra 转发表查表，
    /// **看不到 Path Manager 的选路覆盖**。Path Manager 覆盖生效时数据面已经
    /// 锁在中继腿，纯表查询却会报「下一跳即目的节点」⇒ 控制面说直连、
    /// 数据面在绕路。本方法含覆盖（覆盖优先，其次转发表，最后直连邻居兜底），
    /// 与数据面同源；默认实现回退到 [`Self::next_hop`]（旧实现 / 测试桩兼容）。
    async fn next_hop_effective(
        &self,
        target: mobihop_proto::NodeId,
    ) -> Option<mobihop_proto::NodeId> {
        self.next_hop(target)
    }
    /// LSDB 已知节点数（含本机）。
    async fn known_nodes(&self) -> u32 {
        0
    }
    /// 当前邻居链路数（数据面真实链路）。
    async fn link_count(&self) -> u32 {
        0
    }
    /// 被本机拒绝的对端 `node_id`（字典序）。
    async fn blocked_peers(&self) -> Vec<String> {
        Vec::new()
    }
    /// 数据面出口证据（进程级直连 / 中继出口分账）。
    ///
    /// 默认 `None` = 该视图不提供出口口径 ⇒ 控制面**不**据此否证直连结论
    /// （没有证据不等于有反证）。
    fn direct_egress_evidence(&self) -> Option<DirectEgressEvidence> {
        None
    }
    /// 当前转发表（CIDR → 下一跳节点）。
    fn routes(&self) -> Vec<(ipnet::IpNet, mobihop_proto::NodeId)>;
    /// 手工路由目标节点校验；默认允许（兼容旧测试桩）。
    async fn route_target_error(&self, _target: mobihop_proto::NodeId) -> Option<String> {
        None
    }
    /// 流量计数（TX/RX 字节）。
    fn traffic(&self) -> (u64, u64);

    /// T1：按对端 NodeId 统计的累计 `(tx_bytes, rx_bytes)`（默认空，保持旧实现/测试兼容）。
    fn peer_traffic(&self) -> std::collections::HashMap<mobihop_proto::NodeId, (u64, u64)> {
        std::collections::HashMap::new()
    }

    /// 实测 RTT 聚合（avg, p95，毫秒）；未启用测量时返回 `None`。
    async fn monitor_rtt(&self) -> Option<(f64, f64)> {
        None
    }

    /// 进程已运行秒数；默认 0（旧实现/测试无需改动）。
    fn uptime_secs(&self) -> u64 {
        0
    }

    /// 运行态 TUN 实际绑定的虚拟 IPv4 网段（用于判定对端是否跨网段不可达）。
    fn local_virtual_ipv4(&self) -> Option<ipnet::Ipv4Net> {
        None
    }

    /// 本机是否已创建/加入网络（有网络名与 PSK）。未入网时不把默认配置占位当活动地址。
    fn network_configured(&self) -> bool {
        true
    }

    /// 操作系统原始主机名（仅用于展示名兜底，不参与鉴权）。
    fn local_hostname(&self) -> Option<String> {
        None
    }

    /// 配置视图，不代表当前流量正在使用该协议。
    fn transport_config(&self) -> TransportConfig {
        TransportConfig {
            udp: true,
            quic: false,
            ws: false,
        }
    }

    /// H0-3：队列背压 / 丢弃计数（默认全 0；真实语义由节点侧覆盖）。
    fn queue_drops(&self) -> QueueDrops {
        QueueDrops::default()
    }

    /// H0-5：Gossip 分片计数（frames_sent, descriptor_oversized）。
    fn gossip_counters(&self) -> (u64, u64) {
        (0, 0)
    }

    /// 描述符体积预算：超大描述符**跨帧分片**计数。
    ///
    /// 返回 `(fragments_sent, fragments_received, fragments_reassembled, fragments_invalid,
    /// descriptor_dropped)`；默认全 0（真实节点覆盖）。
    /// `descriptor_dropped` 正常应为 0（超大描述符改走分片，不再整条丢弃）。
    fn gossip_fragment_counters(&self) -> (u64, u64, u64, u64, u64) {
        (0, 0, 0, 0, 0)
    }

    /// H1-3：健康分级快照（默认全 ok，供真实节点覆盖）。
    fn health_components(&self) -> HealthComponents {
        HealthComponents {
            process: true,
            transport: true,
            mesh: true,
            session: true,
            dataplane: true,
            degraded: false,
            degraded_reason: None,
        }
    }

    /// H1-3：任务监督状态（degraded, restarts, reason）。
    fn task_health(&self) -> (bool, u64, Option<String>) {
        (false, 0, None)
    }

    /// 迭代 1：业务数据面是否启用；默认 `true`（旧 mock / 测试实现无需改动）。
    fn dataplane_enabled(&self) -> bool {
        true
    }

    /// 自托管控制面注册状态；未配置控制面时返回 `None`。
    fn control_status(&self) -> Option<crate::model::ControlStatusSnapshot> {
        None
    }

    /// N6：Cloudflare 边缘房间状态；默认 `None`（旧实现 / 未启用）。
    fn edge_room(&self) -> Option<crate::model::EdgeRoomSnapshot> {
        None
    }

    // ---- P2.7 后端可观测字段 ----
    //
    // 全部给**默认实现**：`mhop-rpc` 的既有单测 / 示例 / bench 里的 mock
    // `NodeView` 实现者无需改动即可编译；真实语义由 `mobihop-node::rpc::RpcState`
    // 覆盖实现。

    /// 主动探测判定的 NAT 类型（**真实值**）；默认 `None` = 未探测 / 未知。
    fn nat_type_detected(&self) -> Option<String> {
        None
    }

    /// 配置**声明**的 NAT 类型；默认回退 [`Self::nat_type`]（声明/合并值）。
    fn nat_type_declared(&self) -> Option<String> {
        self.nat_type()
    }

    /// 当前活跃路径层级（"direct" | "peer-relay" | "relay" | "unknown"，按活跃路径推导）。
    fn path_tier(&self) -> Option<String> {
        None
    }

    /// 当前活跃中继名（走中继时）；默认 `None`。
    fn relay_name(&self) -> Option<String> {
        None
    }

    /// U-26 方案 A：盲中继下发的房间容量（默认 `None`，节点侧覆盖）。
    fn relay_limit(&self) -> Option<RelayLimitSnapshot> {
        None
    }

    /// Phase 1：每路径 DPLPMTUD 状态与黑洞/PTB/MSS 计数。
    fn pmtu_status(&self) -> Option<PmtuStatusSnapshot> {
        None
    }

    /// K10（U-27）：**实时**路径层级。
    ///
    /// 真实档位要看「转发下一跳 + 链路是不是中继腿」，后者是异步查询；
    /// 默认回退同步 [`Self::path_tier`]，节点侧覆盖为实时计算。
    async fn path_tier_live(&self) -> Option<String> {
        self.path_tier()
    }

    /// K10（U-27）：**实时**中继名；默认回退同步 [`Self::relay_name`]。
    async fn relay_name_live(&self) -> Option<String> {
        self.relay_name()
    }

    /// 某节点是否为**配置的专用中继**（用于区分 "relay" 与 "peer-relay"）。
    fn is_relay_node(&self, _id: mobihop_proto::NodeId) -> bool {
        false
    }

    /// D-P2-06：到某对端的直达链路是否为中继腿（纯中继腿 / 边缘房间 / 双入口已降级中继）。
    ///
    /// 默认 `false`（测试桩兼容）；节点侧覆盖为 `Router::is_relayed_link(peer)`，
    /// 防止 `/api/v1/peers` 把边缘房间或中继腿误报成 `direct=true`。
    async fn is_relayed_link(&self, _peer: mobihop_proto::NodeId) -> bool {
        false
    }

    /// 到某对端的直连模式标签（`UDP`/`UDP6`/`TCP`/`TCP6`/`WSS…`）；默认 `None`，
    /// 节点侧覆盖为 `Router::peer_direct_mode(peer)`（中继腿恒为 `None`）。
    async fn peer_direct_mode(&self, _peer: mobihop_proto::NodeId) -> Option<String> {
        None
    }

    /// D-P2-06：智能体通道（`0x07 AgentRpcStream`）独立路径遥测快照；默认 `None`。
    fn agent_path_status(&self) -> Option<crate::model::AgentPathStatus> {
        None
    }

    /// D-P2-06：某对端最近一次观测到的智能体通道承载路径；默认 `None`。
    fn peer_agent_path_tier(&self, _peer: mobihop_proto::NodeId) -> Option<String> {
        None
    }

    /// 云监测台自动上报运行态（默认 `None`；节点侧覆盖）。
    fn monitoring_status(&self) -> Option<crate::model::MonitoringStatusSnapshot> {
        None
    }

    /// 该节点当前是否**真的可达**（存在活跃下一跳链路）。
    ///
    /// 默认 `true`：测试桩无需推测；节点侧用真实链路判定，把
    /// “描述符还在、链路已断”的设备如实标成离线（迭代 4 真机验收需求）。
    async fn is_peer_online(&self, _node: mobihop_proto::NodeId) -> bool {
        true
    }

    /// 本机**实测**到某对端的 RTT（ms）；`None` = 无实测样本。
    async fn measured_rtt(&self, _peer: mobihop_proto::NodeId) -> Option<u32> {
        None
    }

    /// 本机**实测**到某对端的丢包率 `[0,1]`；`None` = 无实测样本。
    async fn measured_loss(&self, _peer: mobihop_proto::NodeId) -> Option<f64> {
        None
    }

    /// 所有已知对端**实测** RTT 的平均值（ms）；无样本为 `None`。
    async fn avg_rtt_ms(&self) -> Option<f64> {
        None
    }

    /// 所有已知对端**实测**丢包率平均值 `[0,1]`；无样本为 `None`。
    async fn avg_loss_rate(&self) -> Option<f64> {
        None
    }

    /// M3：握手健康度（实测计数）；默认 `None` = 该实现不提供。
    fn handshake_health(&self) -> Option<HandshakeHealth> {
        None
    }

    /// K0：UDP 入口/出口分账快照；默认 `None` = 该实现不提供
    /// （测试桩 / 离线视图无需伪造计数）。
    fn path_accounting(&self) -> Option<PathAccounting> {
        None
    }

    /// K8（U-20）：入站地址自检；默认 `None` = 该视图不提供。
    fn inbound_selfcheck(&self) -> Option<crate::model::InboundSelfCheck> {
        None
    }

    /// K0：STUN 探测画像（反射地址 / 映射与过滤判据）；默认 `None` = 未探测。
    fn stun_snapshot(&self) -> Option<crate::model::StunProbeSnapshot> {
        None
    }

    /// M3：配置声明的引导节点 + 当前链路状态；默认空（测试桩无需实现）。
    async fn bootstrap_peers(&self) -> Vec<BootstrapPeer> {
        Vec::new()
    }

    /// N2：中继到达点解析 / 自动发现状态；默认 `None` = 无中继或测试桩。
    fn bootstrap_snapshot(&self) -> Option<crate::model::BootstrapSnapshot> {
        None
    }
}

/// 在节点实际监听 socket 上执行一轮探测。目的地址只取节点配置，不接受 HTTP 参数。
#[async_trait::async_trait]
pub trait StunControl: Send + Sync {
    async fn probe(&self) -> Result<StunProbeResponse, ApiError>;
}

/// 多网络实例的可观测作用域。
///
/// 一个 MobiHop 进程在清单模式下跑多个网络实例；每个实例都有自己的控制 API
/// 端口、事件日志与数据目录。本结构把「这个 `ApiState` 属于哪个实例」显式记录下来，
/// 让 `/metrics` 的每条样本都带 `instance` 标签、事件带上 `instanceId`，
/// 多个实例被同一个 Prometheus 抓取时不会互相覆盖。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceScope {
    /// 清单里的稳定实例 id（也是指标 `instance` 标签值）。
    pub id: String,
    /// 给人看的实例名（可与 id 不同）。
    pub label: String,
}

impl InstanceScope {
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
        }
    }
}

/// 控制 API 的共享状态。
pub struct ApiState {
    pub view: Arc<dyn NodeView>,
    pub auth: TokenAuth,
    /// 事件广播（WebSocket 订阅）。
    pub events: broadcast::Sender<WsEvent>,
    /// 审计日志（智能体调用 / 命令审批留痕）。
    pub audit: Mutex<Vec<AuditEntry>>,
    /// 已熔断的任务计数（前端「一键熔断」按钮）。
    pub aborted_tasks: Mutex<usize>,
    /// MCP 桥接器槽（P6.1）：节点先启动控制 API，调用方拿到 AgentContext
    /// 后再后置注入真实桥接器；存在时 `/agent/mcp` 与 `/agent/tools` 使用真实数据。
    pub mcp_bridge: Arc<OnceLock<Arc<McpBridge>>>,
    /// P0-14：`/api/v1/agent/mcp` 附着模式的共享有界 TTL 会话表（透传 `mcp-session-id`）。
    mcp_sessions: mobihop_agent::mcp_http::McpSessions,
    /// Phase 6：插件中心与沙箱 UI 会话。
    pub plugins: PluginUiState,
    /// Phase 4：
    pub relay_approvals: crate::relay_jobs::ApprovalTicketStore,
    /// 节点配置文件存储（由节点侧在启动控制 API 前注入）。
    config_store: OnceLock<Arc<dyn NodeConfigStore>>,
    /// 迭代 1：运行状态、系统路径与服务控制（由节点侧注入）。
    system: OnceLock<Arc<dyn NodeSystemControl>>,
    /// 迭代 3：网络体检后端（由节点侧注入）。
    doctor: OnceLock<Arc<dyn DoctorBackend>>,
    /// Phase G2：统一隧道与出口路由后端（节点侧注入）。
    tunnel: OnceLock<Arc<dyn crate::tunnel::TunnelBackend>>,
    /// P1-3：诊断包后端（节点侧注入；未注入时只导出文件节，不伪造运行中快照）。
    diag: OnceLock<Arc<dyn crate::diag_export::DiagBackend>>,
    /// 迭代 4：智能体调度后端（由节点侧注入）。
    agent_control: OnceLock<Arc<dyn AgentControl>>,
    /// Phase B：结构化事件日志（由节点侧注入；未注入时 `/events` 返回空列表）。
    events_log: OnceLock<Arc<crate::events::EventLog>>,
    /// Phase C：传输策略快照与调参（节点侧注入；未注入时为默认值 + 空邻居列表）。
    policy: OnceLock<Arc<PolicyState>>,
    /// Phase D：ACL 模拟器的策略来源（未注入时按“未安装策略”回答）。
    acl_simulator: OnceLock<Arc<dyn AclSimulator>>,
    /// Phase 2：本机 ACL 管理与只读状态（未注入时返回 503）。
    acl_control: OnceLock<Arc<dyn AclControl>>,
    /// Phase 2：三档组网信任模式（未注入时返回 503）。
    trust_control: OnceLock<Arc<dyn TrustControl>>,
    /// Phase D：审批运行时（未注入时审批端点返回 503，不伪造队列）。
    approvals: OnceLock<Arc<dyn ApprovalControl>>,
    /// Phase 4：审计签名导出（需要节点身份私钥；未注入时导出端点返回 503）。
    audit_export: OnceLock<Arc<dyn AuditExportControl>>,
    /// Phase G1：智能体 Host 运行时（会话 / PTY / 租约 / token / Web 反代）。
    host: OnceLock<Arc<mobihop_host::HostRuntime>>,
    /// Phase R-2（ADR-0025）：跨设备远程智能体后端（未注入时 `/host/remote/*` 返回 503）。
    remote_host: OnceLock<Arc<dyn crate::host_mesh::RemoteHostBackend>>,
    /// Phase R-3（ADR-0025 D3）：本机独立子域远程 WebUI 隧道管理器（懒启动 `127.0.0.1:0`）。
    remote_web_bridge: Arc<crate::remote_web_bridge::RemoteWebBridgeManager>,
    /// Phase 5 前置（D-P2-02）：控制租约看门狗是否已启动（幂等标记）。
    watchdog_started: OnceLock<()>,
    /// Phase C：统一审计日志（与 MCP / 远端 Agent 共用同一份 JSONL 哈希链）。
    audit_log: OnceLock<Arc<mobihop_agent::audit::AuditLog>>,
    /// 进程启动时刻（`/metrics` 的 uptime）。
    started: std::time::Instant,
    /// ISS-P2-03：REST `/peers` 速率采样的上一次采样（WS 每连接用各自的
    /// [`TrafficWindow`]，互不偷窗口；Lead 交接④）。
    last_traffic: Mutex<TrafficWindow>,
    /// ISS-P2-03：动态路由持久化后端（节点侧注入；未注入时内存态并如实标注）。
    dynamic_routes: OnceLock<Arc<dyn DynRouteStore>>,
    stun_control: OnceLock<Arc<dyn StunControl>>,
    /// N3：临时协助的邀请会话与断开控制（节点侧注入；未注入时端点 503）。
    invite_control: OnceLock<Arc<dyn NodeInviteControl>>,
    /// ADR-0022：设备凭据与定点吊销控制（节点侧注入；未注入时端点 503）。
    device_admission: OnceLock<Arc<dyn NodeDeviceAdmission>>,
    /// R8：中继部署执行器（节点侧注入；未注入时端点 503）。
    relay_deploy: OnceLock<Arc<dyn RelayDeployControl>>,
    /// D8：多网络实例视图与热增删控制（仅清单启动时注入；未注入时端点 503）。
    multi: OnceLock<Arc<dyn MultiControl>>,
    /// D8-P3：本 API 所属实例（单节点模式未标注 ⇒ 指标不加 `instance` 标签）。
    instance_scope: OnceLock<InstanceScope>,
    /// F-1：智能体协同健康检查后端。
    agent_health: OnceLock<Arc<dyn crate::agent_health::AgentHealthBackend>>,
    /// E-5 补：授权策略文件路径（未启用策略时用它创建首份策略）。
    agent_policy_path: OnceLock<std::path::PathBuf>,
    /// 远程开机（WoL）后端（节点侧注入；未注入时 `/api/v1/wol/*` 返回 503）。
    wol: OnceLock<Arc<dyn crate::wol::WolControl>>,
}

/// 单个消费者的流量速率窗口（Lead 交接④）。
///
/// `NodeView::traffic()` 返回**累计字节**；UI 的 `txBps/rxBps` 契约是 **bit/s**
/// （`ui/src/api/types.ts` / `StatusCard::formatBps`），这里把两次采样间的增量
/// ×8 换算为 bit/s。每个 WS 连接独享一个窗口；REST `/peers` 共用 ApiState 的
/// 采样点（两次 REST 调用之间的平均速率，同样真实）。
type PeerTrafficMap = std::collections::HashMap<mobihop_proto::NodeId, (u64, u64)>;

#[derive(Default)]
struct TrafficWindow {
    last: Option<(u64, u64, std::time::Instant)>,
    last_peers: Option<(PeerTrafficMap, std::time::Instant)>,
}

/// 单次流量窗口采样结果（总速率 + 可选逐对端速率，单位均为 bit/s）。
#[derive(Default)]
struct TrafficSample {
    total: (u64, u64),
    per_peer: PeerTrafficMap,
}

impl TrafficWindow {
    fn rate_at(&mut self, traffic: (u64, u64), now: std::time::Instant) -> (u64, u64) {
        let (tx, rx) = traffic;
        let rate = match self.last {
            None => (0, 0),
            Some((ptx, prx, at)) => {
                let elapsed = now.saturating_duration_since(at).as_secs_f64().max(1e-3);
                (
                    (tx.saturating_sub(ptx) as f64 * 8.0 / elapsed) as u64,
                    (rx.saturating_sub(prx) as f64 * 8.0 / elapsed) as u64,
                )
            }
        };
        self.last = Some((tx, rx, now));
        rate
    }

    fn peer_rates_at(
        &mut self,
        current: PeerTrafficMap,
        now: std::time::Instant,
    ) -> PeerTrafficMap {
        let mut out = PeerTrafficMap::with_capacity(current.len());
        if let Some((prev, at)) = &self.last_peers {
            let elapsed = now.saturating_duration_since(*at).as_secs_f64().max(1e-3);
            for (&peer, &(tx, rx)) in &current {
                let (ptx, prx) = prev.get(&peer).copied().unwrap_or((tx, rx));
                out.insert(
                    peer,
                    (
                        (tx.saturating_sub(ptx) as f64 * 8.0 / elapsed) as u64,
                        (rx.saturating_sub(prx) as f64 * 8.0 / elapsed) as u64,
                    ),
                );
            }
        } else {
            for &peer in current.keys() {
                out.insert(peer, (0, 0));
            }
        }
        self.last_peers = Some((current, now));
        out
    }

    fn sample(&mut self, traffic: (u64, u64), per_peer: PeerTrafficMap) -> TrafficSample {
        let now = std::time::Instant::now();
        TrafficSample {
            total: self.rate_at(traffic, now),
            per_peer: self.peer_rates_at(per_peer, now),
        }
    }
}

/// REST `/peers` 用的共享速率窗口（两次调用之间的平均速率）。
fn rest_traffic_sample(state: &ApiState) -> TrafficSample {
    state
        .last_traffic
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sample(state.view.traffic(), state.view.peer_traffic())
}

impl ApiState {
    pub fn new(view: Arc<dyn NodeView>, auth: TokenAuth) -> Arc<Self> {
        Self::with_mcp_bridge_slot(view, auth, Arc::new(OnceLock::new()))
    }

    /// 带 MCP 桥接器的构造（控制台接入真实 Agent 数据）。
    pub fn with_mcp_bridge(
        view: Arc<dyn NodeView>,
        auth: TokenAuth,
        bridge: Arc<McpBridge>,
    ) -> Arc<Self> {
        let slot = Arc::new(OnceLock::new());
        let _ = slot.set(bridge);
        Self::with_mcp_bridge_slot(view, auth, slot)
    }

    /// 带**可后置注入**桥接槽的构造（节点先起控制 API，MCP 桥接稍后装配）。
    pub fn with_mcp_bridge_slot(
        view: Arc<dyn NodeView>,
        auth: TokenAuth,
        slot: Arc<OnceLock<Arc<McpBridge>>>,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        Arc::new(Self {
            view,
            auth,
            events,
            audit: Mutex::new(Vec::new()),
            aborted_tasks: Mutex::new(0),
            mcp_bridge: slot,
            mcp_sessions: mobihop_agent::mcp_http::new_sessions(),
            plugins: PluginUiState::default(),
            relay_approvals: Default::default(),
            config_store: OnceLock::new(),
            system: OnceLock::new(),
            doctor: OnceLock::new(),
            tunnel: OnceLock::new(),
            diag: OnceLock::new(),
            agent_control: OnceLock::new(),
            events_log: OnceLock::new(),
            policy: OnceLock::new(),
            acl_simulator: OnceLock::new(),
            acl_control: OnceLock::new(),
            trust_control: OnceLock::new(),
            approvals: OnceLock::new(),
            audit_export: OnceLock::new(),
            host: OnceLock::new(),
            remote_host: OnceLock::new(),
            remote_web_bridge: Arc::new(crate::remote_web_bridge::RemoteWebBridgeManager::new()),
            watchdog_started: OnceLock::new(),
            audit_log: OnceLock::new(),
            started: std::time::Instant::now(),
            last_traffic: Mutex::new(TrafficWindow::default()),
            dynamic_routes: OnceLock::new(),
            stun_control: OnceLock::new(),
            invite_control: OnceLock::new(),
            device_admission: OnceLock::new(),
            relay_deploy: OnceLock::new(),
            multi: OnceLock::new(),
            instance_scope: OnceLock::new(),
            agent_health: OnceLock::new(),
            agent_policy_path: OnceLock::new(),
            wol: OnceLock::new(),
        })
    }

    /// 注入远程开机（WoL）后端（幂等；未注入时 `/api/v1/wol/*` 返回 503）。
    pub fn attach_wol(&self, backend: Arc<dyn crate::wol::WolControl>) {
        let _ = self.wol.set(backend);
    }

    /// 远程开机后端句柄（未注入时为 `None`）。
    pub fn wol_backend(&self) -> Option<Arc<dyn crate::wol::WolControl>> {
        self.wol.get().cloned()
    }

    /// E-5 补：注入授权策略文件路径（未启用策略时控制台据此创建首份策略）。
    pub fn attach_agent_policy_path(&self, path: std::path::PathBuf) {
        let _ = self.agent_policy_path.set(path);
    }

    /// F-1：注入智能体协同健康检查后端（幂等；重复注入只保留第一次）。
    pub fn attach_agent_health(&self, backend: Arc<dyn crate::agent_health::AgentHealthBackend>) {
        let _ = self.agent_health.set(backend);
    }

    /// D8：接入多网络实例视图与热增删控制（幂等；重复注入只保留第一次）。
    pub fn attach_multi(&self, control: Arc<dyn MultiControl>) {
        let _ = self.multi.set(control);
    }

    /// 接入事件日志（幂等；重复注入只保留第一次）。
    pub fn attach_event_log(&self, log: Arc<crate::events::EventLog>) {
        let _ = self.events_log.set(log);
    }

    /// D8-P3：标注本控制 API 所属的网络实例（幂等）。
    pub fn attach_instance_scope(&self, scope: InstanceScope) {
        let _ = self.instance_scope.set(scope);
    }

    /// 本控制 API 的实例作用域（单节点模式为 `None`）。
    pub fn instance_scope(&self) -> Option<&InstanceScope> {
        self.instance_scope.get()
    }

    /// Phase C：注入传输策略状态（节点侧每 tick 写入邻居档位）。
    ///
    /// 未注入时 `/api/v1/transport/policy` 仍可用：返回默认阈值 + 空邻居列表，
    /// 不伪造任何档位。
    pub fn attach_policy(&self, policy: Arc<PolicyState>) {
        let _ = self.policy.set(policy);
    }

    /// 策略状态句柄（未注入时惰性创建默认实例，保证只读端点恒可用）。
    pub fn policy(&self) -> Arc<PolicyState> {
        self.policy.get_or_init(PolicyState::new).clone()
    }

    /// Phase D：注入 ACL 策略来源（节点侧读数据面已安装策略）。
    pub fn attach_acl_simulator(&self, simulator: Arc<dyn AclSimulator>) {
        let _ = self.acl_simulator.set(simulator);
    }

    /// Phase 2：注入本机 ACL 管理后端（纯 P2P 可写、接控制面只读）。
    pub fn attach_acl_control(&self, control: Arc<dyn AclControl>) {
        let _ = self.acl_control.set(control);
    }

    /// Phase 2：注入三档组网信任模式控制（热更新）。
    pub fn attach_trust_control(&self, control: Arc<dyn TrustControl>) {
        let _ = self.trust_control.set(control);
    }

    /// Phase D：注入审批运行时（节点侧与远端智能体端点共用同一实例）。
    pub fn attach_approvals(&self, control: Arc<dyn ApprovalControl>) {
        let _ = self.approvals.set(control);
    }

    /// Phase 3：ACP 权限请求桥接读取已挂载的统一审批运行时（未挂载时为 `None`）。
    pub(crate) fn approval_control_available(&self) -> Option<Arc<dyn ApprovalControl>> {
        self.approvals.get().cloned()
    }

    /// Phase G1：注入智能体 Host 运行时（幂等；未注入时 `/host/*` 返回 503）。
    pub fn attach_host_runtime(&self, runtime: Arc<mobihop_host::HostRuntime>) {
        let _ = self.host.set(runtime);
    }

    /// Phase R-2（ADR-0025）：注入跨设备远程智能体后端（未注入时 `/host/remote/*` 返回 503）。
    pub fn attach_remote_host(&self, backend: Arc<dyn crate::host_mesh::RemoteHostBackend>) {
        let _ = self.remote_host.set(backend);
    }

    /// 跨设备远程智能体后端句柄（未注入时 503）。
    pub(crate) fn remote_host_backend(
        &self,
    ) -> Result<Arc<dyn crate::host_mesh::RemoteHostBackend>, ApiError> {
        self.remote_host
            .get()
            .cloned()
            .ok_or_else(|| ApiError::Unavailable("当前节点未接入跨设备远程智能体通道".into()))
    }

    /// Phase R-3：控制端本机独立子域远程 WebUI 隧道管理器。
    pub fn remote_web_bridge(&self) -> Arc<crate::remote_web_bridge::RemoteWebBridgeManager> {
        self.remote_web_bridge.clone()
    }

    /// Phase C：注入统一审计日志（与 MCP 桥接 / 远端端点共用；未注入时只写事件日志）。
    pub fn attach_audit_log(&self, log: Arc<mobihop_agent::audit::AuditLog>) {
        let _ = self.audit_log.set(log);
    }

    /// 统一审计日志句柄（未注入时为 None）。
    pub fn audit_log(&self) -> Option<Arc<mobihop_agent::audit::AuditLog>> {
        self.audit_log.get().cloned()
    }

    /// Phase 4：注入审计签名导出后端（节点侧提供身份私钥）。
    pub fn attach_audit_export(&self, control: Arc<dyn AuditExportControl>) {
        let _ = self.audit_export.set(control);
    }

    /// 写一条统一审计（未注入时静默忽略；链字段由 AuditLog 填写）。
    pub fn record_audit(&self, entry: mobihop_agent::audit::AuditEntry) {
        if let Some(log) = self.audit_log() {
            log.record(entry);
        }
    }

    /// 启动 Host 控制租约看门狗（幂等；节点注入 HostRuntime 后调用一次）。
    ///
    /// 失联处理必须由**远端 Host 自己**执行：客户端不能再发指令，也不能依赖
    /// 下一次 REST 查询顺带清理（节点可能长时间无人访问）。
    pub fn start_lease_watchdog(self: &Arc<Self>) {
        if self.watchdog_started.set(()).is_err() {
            return;
        }
        let state = Arc::clone(self);
        tokio::spawn(async move { crate::host::lease_watchdog_loop(state).await });
    }

    /// 看门狗是否已经启动（测试 / 诊断用）。
    pub fn lease_watchdog_started(&self) -> bool {
        self.watchdog_started.get().is_some()
    }

    ///智能体 Host 运行时（未注入 ⇒ 503：节点没有启用 host 能力）。
    pub(crate) fn host_runtime(&self) -> Result<Arc<mobihop_host::HostRuntime>, ApiError> {
        self.host.get().cloned().ok_or_else(|| {
            ApiError::Unavailable("当前节点未接入智能体 Host 运行时（Phase G1 能力未启用）".into())
        })
    }

    /// 审批后端（未注入 ⇒ 503：节点没有配置授权策略）。
    fn approval_control(&self) -> Result<Arc<dyn ApprovalControl>, ApiError> {
        self.approvals.get().cloned().ok_or_else(|| {
            ApiError::Unavailable(
                "当前节点未启用智能体授权策略（没有 agent-policy.json），审批队列不可用".into(),
            )
        })
    }

    /// C-7（决策 D2）：高危 Host 操作的审批闸门。
    ///
    /// **未配置授权策略的节点不设闸门**（保持既有行为）；配置了策略后与插件桥同口径：
    /// 挂起 → `Forbidden`（消息带审批 id，用户批准后重试一次），显式拒绝 → `Forbidden`。
    pub(crate) fn host_operation_gate(
        &self,
        operation: &str,
        detail: &str,
    ) -> Result<(), ApiError> {
        let Some(control) = self.approvals.get() else {
            return Ok(());
        };
        control
            .authorize_gated(operation, detail)
            .map_err(|e| match e {
                crate::approvals::ApprovalError::Conflict(message) => ApiError::Forbidden(message),
                crate::approvals::ApprovalError::Invalid(message) => ApiError::Forbidden(message),
                crate::approvals::ApprovalError::NotFound(message) => ApiError::NotFound(message),
            })
    }

    /// 事件日志句柄（未注入时为 `None`；调用方据此降级为“只写 tracing”）。
    pub fn event_log(&self) -> Option<Arc<crate::events::EventLog>> {
        self.events_log.get().cloned()
    }

    /// 记录一条事件（未接入日志时静默忽略）。
    pub fn record_event(
        &self,
        kind: crate::events::EventKind,
        severity: crate::events::Severity,
        message: impl Into<String>,
        detail: Option<String>,
    ) {
        // 未注入时静默忽略（单测 / 未启用控制 API 的节点不需要伪造事件）。
        if let Some(log) = self.event_log() {
            log.push(kind, severity, None, message, detail);
        }
    }

    /// 接入节点的 `<data_dir>/plugins` 仓库（Phase 6 插件中心）。
    ///
    /// 幂等；节点在启动控制 API 前调用。未接入时插件中心返回空列表而不是失败。
    pub fn attach_plugins(&self, data_dir: impl AsRef<std::path::Path>) {
        self.plugins.attach(data_dir);
    }

    /// 接入安装包携带的内置插件目录（Phase 1；未接入时 `/plugins/catalog` 返回空目录说明）。
    pub fn attach_bundled_catalog(&self, catalog: Arc<crate::plugin_catalog::BundledCatalog>) {
        self.plugins.attach_bundled_catalog(catalog);
    }

    /// 注入运行时健康提供者（Phase 2；未注入时列表按"未承载"如实标注）。
    pub fn attach_runtime_health(&self, health: Arc<dyn crate::plugin_ui::PluginRuntimeHealth>) {
        self.plugins.attach_runtime_health(health);
    }

    /// 注入 Native Companion 调用后端（RD5：供已启用 native-companion 插件 UI 经 `native.call` 调用）。
    pub fn attach_native_handler(&self, handler: Arc<dyn crate::plugin_ui::NativeCallHandler>) {
        self.plugins.attach_native_handler(handler);
    }

    /// 注入节点配置文件存储（幂等；重复注入只保留第一次）。
    pub fn attach_config_store(&self, store: Arc<dyn NodeConfigStore>) {
        let _ = self.config_store.set(store);
    }

    /// 已注入的配置存储（只读；未注入时为 `None`）。
    pub fn config_store_handle(&self) -> Option<Arc<dyn NodeConfigStore>> {
        self.config_store.get().cloned()
    }

    pub fn attach_stun_control(&self, control: Arc<dyn StunControl>) {
        let _ = self.stun_control.set(control);
    }

    /// N3：注入邀请会话控制（幂等；未注入时 `/node/invites*` 返回 503）。
    pub fn attach_invite_control(&self, control: Arc<dyn NodeInviteControl>) {
        let _ = self.invite_control.set(control);
    }

    /// ADR-0022：注入设备准入控制（幂等；未注入时 `/node/devices/*` 返回 503）。
    pub fn attach_device_admission(&self, control: Arc<dyn NodeDeviceAdmission>) {
        let _ = self.device_admission.set(control);
    }

    /// R8：接入中继部署执行器（幂等；重复注入只保留第一次）。
    pub fn attach_relay_deploy(&self, deploy: Arc<dyn RelayDeployControl>) {
        let _ = self.relay_deploy.set(deploy);
    }

    fn invite_control(&self) -> Result<Arc<dyn NodeInviteControl>, ApiError> {
        self.invite_control.get().cloned().ok_or_else(|| {
            ApiError::Unavailable("当前节点未接入临时协助控制（邀请会话 / 断开设备不可用）".into())
        })
    }

    fn device_admission(&self) -> Result<Arc<dyn NodeDeviceAdmission>, ApiError> {
        self.device_admission.get().cloned().ok_or_else(|| {
            ApiError::Unavailable("当前节点未接入设备准入控制（按设备吊销不可用）".into())
        })
    }

    fn config_store(&self) -> Result<Arc<dyn NodeConfigStore>, ApiError> {
        self.config_store.get().cloned().ok_or_else(|| {
            ApiError::Unavailable("当前节点未暴露配置文件路径，无法读写节点配置".into())
        })
    }

    /// R8：中继部署执行器；未注入时端点返回 503。
    fn relay_deploy(&self) -> Result<Arc<dyn RelayDeployControl>, ApiError> {
        self.relay_deploy.get().cloned().ok_or_else(|| {
            ApiError::Unavailable("当前节点未接入中继部署后端，无法部署到达点".into())
        })
    }

    /// 注入运行状态与服务控制（幂等；重复注入只保留第一次）。
    pub fn attach_system_control(&self, control: Arc<dyn NodeSystemControl>) {
        let _ = self.system.set(control);
    }

    /// 注入网络体检后端（幂等；重复注入只保留第一次）。
    pub fn attach_doctor(&self, doctor: Arc<dyn DoctorBackend>) {
        let _ = self.doctor.set(doctor);
    }

    /// Phase G2：注入统一隧道后端（幂等）。
    pub fn attach_tunnel(&self, tunnel: Arc<dyn crate::tunnel::TunnelBackend>) {
        let _ = self.tunnel.set(tunnel);
    }

    pub(crate) fn tunnel_backend(&self) -> Result<Arc<dyn crate::tunnel::TunnelBackend>, ApiError> {
        self.tunnel.get().cloned().ok_or_else(|| {
            ApiError::Unavailable(
                "当前节点未启用统一隧道（unified_tunnel / exit_capability）".into(),
            )
        })
    }

    /// P1-3：注入诊断包后端（幂等）。
    pub fn attach_diag(&self, diag: Arc<dyn crate::diag_export::DiagBackend>) {
        let _ = self.diag.set(diag);
    }

    pub(crate) fn diag_backend(
        &self,
    ) -> Result<Option<Arc<dyn crate::diag_export::DiagBackend>>, ApiError> {
        Ok(self.diag.get().cloned())
    }

    fn doctor_backend(&self) -> Result<Arc<dyn DoctorBackend>, ApiError> {
        self.doctor
            .get()
            .cloned()
            .ok_or_else(|| ApiError::Unavailable("当前节点未接入网络体检后端，无法运行检测".into()))
    }
    /// 注入智能体调度后端（幂等；重复注入只保留第一次）。
    pub fn attach_agent_control(&self, control: Arc<dyn AgentControl>) {
        let _ = self.agent_control.set(control);
    }

    fn agent_control(&self) -> Result<Arc<dyn AgentControl>, ApiError> {
        self.agent_control.get().cloned().ok_or_else(|| {
            ApiError::Unavailable("当前节点未接入智能体调度后端，无法创建任务".into())
        })
    }

    fn system_control(&self) -> Result<Arc<dyn NodeSystemControl>, ApiError> {
        self.system
            .get()
            .cloned()
            .ok_or_else(|| ApiError::Unavailable("当前节点未接入系统控制接口".into()))
    }

    /// 供只读 Host API 复用的运行态快照。
    ///
    /// 返回 `None` 表示当前嵌入式/测试装配没有注入系统控制，不能据此宣称
    /// 节点正在运行；插件 UI 必须把该情况显示为「状态未知」。
    pub(crate) fn runtime_status_snapshot(&self) -> Option<NodeRuntimeStatus> {
        self.system.get().map(|control| control.runtime_status())
    }
}

/// 最小构建（未编入 `agent` feature）对 `/api/v1/agent/*` 与本地 `/api/v1/host/*` 的统一应答。
///
/// 仍先做 Bearer 鉴权，与其余端点保持同一鉴权语义（不向未认证请求暴露构建差异）；
/// 通过鉴权后返回 503 `unavailable` + 明确「未编入」文案，而不是空壳 200 / 404。
#[cfg(not(feature = "agent"))]
async fn agent_not_compiled(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    Err(ApiError::Unavailable(
        "本次构建未编入智能体工具执行器（最小构建不含 /api/v1/agent/* 与本地 /api/v1/host/*）"
            .into(),
    ))
}

/// 构造控制 API 路由。
///
/// `agent` feature 决定是否注册 `/api/v1/agent/*` 与本地 `/api/v1/host/*`：
/// - 开启（默认，桌面/完整服务端）：与历史行为一致；
/// - 关闭（`--no-default-features` 的最小构建，NAS / 路由器 / 容器）：这些路径改由
///   兜底处理器鉴权后返回 503「本次构建未编入智能体工具执行器」，
///   `/api/v1/host/remote/*`（远端会话控制端）不受影响、始终保留。
pub fn build_router(state: Arc<ApiState>) -> Router {
    let router = Router::new()
        .route("/api/v1/peers", get(peers))
        .route("/api/v1/status", get(status))
        .route("/api/v1/capabilities", get(capabilities_handler))
        .route(
            "/api/v1/node/config",
            get(get_node_config).put(put_node_config),
        )
        .route("/api/v1/node/config/validate", post(validate_node_config))
        .route("/api/v1/node/config/rollback", post(rollback_node_config))
        .route("/api/v1/node/join", post(post_node_join))
        .route("/api/v1/node/invite", post(post_node_invite))
        .route("/api/v1/node/invites", get(get_node_invites))
        .route("/api/v1/node/invites/{id}", delete(delete_node_invite))
        .route(
            "/api/v1/node/invites/{id}/disconnect",
            post(post_invite_disconnect),
        )
        .route(
            "/api/v1/node/invites/{id}/unblock",
            post(post_invite_unblock),
        )
        .route(
            "/api/v1/node/network/rotate-key",
            post(post_network_rotate_key),
        )
        .route(
            "/api/v1/node/network/end-temporary",
            post(post_network_end_temporary),
        )
        .route(
            "/api/v1/node/devices/revocations",
            get(get_device_revocations),
        )
        .route("/api/v1/node/devices/revoke", post(post_device_revoke))
        .route("/api/v1/node/devices/approvals", get(get_device_approvals))
        .route("/api/v1/node/devices/approve", post(post_device_approve))
        .route("/api/v1/node/devices/reject", post(post_device_reject))
        .route(
            "/api/v1/node/devices/approval-policy",
            post(post_approval_policy),
        )
        // Phase 4：重型部署端点统一 410 并引导使用官方内置插件；轻量只读与配置写入保留。
        .route(
            "/api/v1/relay/deploy/cloudflare",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/deploy/self-hosted",
            post(post_relay_deploy_moved),
        )
        .route("/api/v1/relay/deploy/parse", post(post_relay_deploy_moved))
        .route(
            "/api/v1/relay/deploy/instances",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/deploy/rollback",
            post(post_relay_deploy_moved),
        )
        .route("/api/v1/relay/deploy/delete", post(post_relay_deploy_moved))
        .route("/api/v1/relay/deploy/apply", post(post_relay_deploy_apply))
        .route(
            "/api/v1/relay/edge-ips/apply",
            post(post_relay_edge_ip_apply),
        )
        .route(
            "/api/v1/relay/monitor-secret",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/accounts",
            get(post_relay_deploy_moved).post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/accounts/{id}/sync",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/accounts/{id}",
            delete(post_relay_deploy_moved),
        )
        .route("/api/v1/relay/registry", get(get_relay_registry))
        .route(
            "/api/v1/edge/official/refresh",
            post(post_edge_official_retired),
        )
        .route(
            "/api/v1/relay/registry/self-hosted",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/registry/{id}",
            delete(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/edge-ips/sources",
            get(post_relay_deploy_moved),
        )
        .route("/api/v1/relay/edge-ips", get(get_edge_preferred_ips))
        .route(
            "/api/v1/relay/edge-ips/probe",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/edge-ips/policy",
            put(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/edge-ips/entries",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/edge-ips/entries/{ip}",
            delete(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/relay/edge-ips/clear",
            post(post_relay_deploy_moved),
        )
        .route(
            "/api/v1/multi/instances",
            get(get_multi_instances).post(post_multi_instance),
        )
        .route(
            "/api/v1/multi/setup",
            get(get_multi_setup).post(post_multi_setup),
        )
        .route(
            "/api/v1/multi/setup/disable",
            post(post_multi_setup_disable),
        )
        .route(
            "/api/v1/multi/instances/{id}",
            delete(delete_multi_instance),
        )
        .route("/api/v1/node/presets", get(get_node_presets))
        .route("/api/v1/node/presets/preview", post(preview_node_preset))
        .route("/api/v1/node/presets/apply", post(apply_node_preset))
        .route(
            "/api/v1/node/profiles",
            get(get_network_profiles).post(post_network_profile),
        )
        .route(
            "/api/v1/node/profiles/clear-orphan",
            post(post_clear_orphan_network),
        )
        .route(
            "/api/v1/node/profiles/{id}",
            delete(delete_network_profile).put(put_network_profile),
        )
        .route(
            "/api/v1/node/profiles/{id}/activate",
            post(post_activate_network_profile),
        )
        .route(
            "/api/v1/node/profiles/{id}/deactivate",
            post(post_deactivate_network_profile),
        )
        .route("/api/v1/doctor/run", post(run_doctor))
        .route("/api/v1/doctor/latest", get(latest_doctor))
        .route("/api/v1/doctor/history", get(doctor_history))
        .route("/api/v1/doctor/apply-fix", post(apply_doctor_fix))
        .route("/api/v1/doctor/optimize", post(optimize_doctor))
        .route(
            "/api/v1/doctor/profiles",
            get(get_doctor_profiles).post(post_doctor_profile),
        )
        .route(
            "/api/v1/doctor/profiles/{id}",
            delete(delete_doctor_profile),
        )
        .route(
            "/api/v1/doctor/profiles/{id}/apply",
            post(apply_doctor_profile),
        )
        .route(
            "/api/v1/node/runtime",
            get(get_node_runtime).post(post_node_runtime),
        )
        .route("/api/v1/system", get(get_system_info))
        .route("/api/v1/system/service", post(post_service_action))
        // 仅供桌面端在「前台节点」所有权下优雅退出；系统服务只能由 SCM 停。
        .route("/api/v1/system/shutdown", post(post_system_shutdown))
        .route("/api/v1/logs", get(get_logs))
        .route("/api/v1/logs/level", get(get_log_level).put(put_log_level))
        .route("/api/v1/plugins", get(plugin_ui::list_plugins))
        // P2-3：信任链只读展示（可信公钥 / 撤销名单）。只挂 GET，信任写入口只在 CLI
        // （`mobihop plugin trust …`），否则被 XSS 的前端可以自己给自己加可信公钥。
        // 静态段 `trust` 优先于 `{id}`，对 `/api/v1/plugins/trust` 的非 GET 一律 405。
        .route("/api/v1/plugins/trust", get(plugin_ui::list_trust))
        // Phase 1：安装包携带的内置插件目录（静态段优先于 `{id}`）。
        .merge(crate::plugin_catalog::router())
        // Phase 3：详情 / 回滚 / 撤销 / 收敛 / 审计（静态段 audit/enforce 优先于 `{id}`）。
        .merge(crate::plugin_admin::router())
        // Phase B-2：与 CLI 共用同一个生命周期层（安装/升级/启停/授权/卸载）。
        .merge(crate::plugins::router())
        .merge(crate::plugin_index::router())
        .merge(crate::plugin_npm::router())
        .route(
            "/api/v1/plugins/{id}/ui-session",
            post(plugin_ui::create_ui_session),
        )
        .route(
            "/api/v1/plugins/{id}/ui-session/{session}/close",
            post(plugin_ui::close_ui_session),
        )
        .route(
            "/api/v1/plugins/{id}/ui/rpc",
            post(plugin_ui::plugin_ui_rpc),
        )
        .route(
            "/api/v1/plugins/{id}/ui/{session}",
            get(plugin_ui::plugin_ui_index),
        )
        .route(
            "/api/v1/plugins/{id}/ui/{session}/{*path}",
            get(plugin_ui::plugin_ui_asset),
        )
        .route("/api/v1/transport", get(get_transport).put(put_transport))
        .route(
            "/api/v1/transport/policy",
            get(get_transport_policy).put(put_transport_policy),
        )
        .route("/api/v1/acl/simulate", post(acl_simulate))
        .route(
            "/api/v1/acl/local",
            get(acl_local_get)
                .put(acl_local_put)
                .delete(acl_local_delete),
        )
        .route("/api/v1/trust", get(trust_get).put(trust_put))
        .route("/api/v1/stun/probe", post(stun_probe))
        .route("/api/v1/routes", get(routes).post(add_route))
        .route("/api/v1/routes/{prefix}", delete(delete_route))
        .merge(crate::tunnel::router())
        .merge(crate::relay_jobs::router())
        .merge(crate::diag_export::router())
        .merge(crate::webhook::router())
        .merge(crate::wol::router());

    // 智能体 / 本机 Host 端点（仅 `agent` feature 的构建注册）。
    #[cfg(feature = "agent")]
    let router = router
        .route("/api/v1/agent/sandbox", get(get_sandbox).put(put_sandbox))
        .route("/api/v1/agent/tools", get(agent_tools))
        .route(
            "/api/v1/agent/mcp",
            post(agent_mcp).layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/v1/agent/mcp-config", get(mcp_config))
        .route("/api/v1/agent/audit", get(agent_audit))
        .route("/api/v1/agent/audit/verify", get(agent_audit_verify))
        .route("/api/v1/agent/audit/export", get(agent_audit_export))
        .route("/api/v1/agent/health", get(agent_health))
        .route("/api/v1/agent/mcp/clients", get(agent_mcp_clients))
        .route("/api/v1/agent/mcp-clients", get(agent_mcp_client_discovery))
        .route(
            "/api/v1/agent/mcp-clients/{client}/inject",
            post(agent_mcp_client_inject),
        )
        .route(
            "/api/v1/agent/mcp-clients/{client}/entry",
            delete(agent_mcp_client_remove),
        )
        .route("/api/v1/agent/stats", get(agent_stats))
        .route("/api/v1/agent/calls/{call_id}", get(agent_call_timeline))
        .route("/api/v1/agent/inventory", get(agent_inventory))
        .route(
            "/api/v1/agent/policies",
            get(get_agent_policy).put(put_agent_policy),
        )
        .route(
            "/api/v1/agent/tasks",
            get(agent_tasks).post(post_agent_task),
        )
        .route(
            "/api/v1/agent/tasks/{id}/{action}",
            post(post_agent_task_action),
        )
        .route("/api/v1/agent/fuse", post(agent_fuse))
        .route("/api/v1/agent/remote-token", post(agent_remote_token))
        .route("/api/v1/agent/approvals", get(agent_approvals))
        .route("/api/v1/agent/approvals/{id}", post(decide_agent_approval))
        .route("/api/v1/agent/approvals/leases", get(agent_approval_leases))
        .route(
            "/api/v1/agent/approvals/leases/{id}",
            delete(revoke_agent_approval_lease),
        )
        .route(
            "/api/v1/agent/authorization-policy",
            get(get_authorization_policy).put(put_authorization_policy),
        )
        .route(
            "/api/v1/agent/authorization-policy/simulate",
            post(simulate_authorization_policy),
        )
        .merge(crate::host::router());

    // 最小构建：不注册 Agent / 本机 Host 路由；远端会话控制端（remote-client）保持可用，
    // 其余匹配到 `/api/v1/agent/*`、`/api/v1/host/*` 的请求统一返回 503「未编入」。
    #[cfg(not(feature = "agent"))]
    let router = router
        .merge(crate::host_mesh::remote_router())
        .route(
            "/api/v1/agent/{*rest}",
            axum::routing::any(agent_not_compiled),
        )
        .route(
            "/api/v1/host/{*rest}",
            axum::routing::any(agent_not_compiled),
        );

    router
        .route("/api/v1/ws", get(ws_upgrade))
        .route("/api/v1/events", get(events_handler))
        // Prometheus 文本端点（与其余 API 一样需 Bearer Token；只监听回环）。
        .route("/metrics", get(metrics_handler))
        .route("/api/v1/health", get(health))
        .route("/", get(index))
        .fallback(static_asset)
        .with_state(state)
}

// ---------------------------------------------------------------------------
// 鉴权中间件
// ---------------------------------------------------------------------------

/// 控制 API 的错误（比 `Response` 小，避免 `large_enum_variant`）。
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("认证失败: {0}")]
    Unauthorized(String),
    #[error("请求非法: {0}")]
    BadRequest(String),
    #[error("禁止访问: {0}")]
    Forbidden(String),
    #[error("资源不存在: {0}")]
    NotFound(String),
    #[error("资源冲突: {0}")]
    Conflict(String),
    #[error("缺少前置条件: {0}")]
    PreconditionRequired(String),
    #[error("服务不可用: {0}")]
    Unavailable(String),
    /// R8：外部服务（Cloudflare）拒绝了请求。
    #[error("上游服务拒绝: {0}")]
    BadGateway(String),
    /// Phase 4：重型中继部署端点已迁移到官方内置插件。
    #[error("已迁移: {0}")]
    Gone(String),
    #[error("资源耗尽: {0}")]
    TooManyRequests(String),
    #[error("内部错误: {0}")]
    Internal(String),
}

impl From<mobihop_host::HostError> for ApiError {
    fn from(err: mobihop_host::HostError) -> Self {
        use mobihop_host::HostError as Host;
        match err {
            Host::Invalid(message) => ApiError::BadRequest(message),
            Host::NotFound(message) => ApiError::NotFound(message),
            Host::Conflict(message) => ApiError::Conflict(message),
            Host::Unauthorized(message) => ApiError::Forbidden(message),
            Host::Exhausted(message) => ApiError::TooManyRequests(message),
            Host::Unavailable(message) => ApiError::Unavailable(message),
            Host::Internal(message) => ApiError::Internal(message),
            Host::Io(err) => ApiError::Internal(format!("io: {err}")),
        }
    }
}

impl From<MultiControlError> for ApiError {
    fn from(err: MultiControlError) -> Self {
        match err {
            MultiControlError::Invalid(message) => ApiError::BadRequest(message),
            MultiControlError::NotFound(message) => ApiError::NotFound(message),
            MultiControlError::Conflict(message) => ApiError::Conflict(message),
            MultiControlError::Unavailable(message) => ApiError::Unavailable(message),
            MultiControlError::Internal(message) => ApiError::Internal(message),
        }
    }
}

impl From<ConfigStoreError> for ApiError {
    fn from(err: ConfigStoreError) -> Self {
        match err {
            ConfigStoreError::Invalid(message) => ApiError::BadRequest(message),
            ConfigStoreError::Conflict(message) => ApiError::Conflict(message),
            ConfigStoreError::NotFound(message) => ApiError::NotFound(message),
            ConfigStoreError::Unavailable(message) => ApiError::Unavailable(message),
            ConfigStoreError::Internal(message) => ApiError::Internal(message),
        }
    }
}

impl From<RelayDeployError> for ApiError {
    fn from(err: RelayDeployError) -> Self {
        match err {
            RelayDeployError::BadRequest(m) => ApiError::BadRequest(m),
            // 外部服务（Cloudflare）拒绝：502 表示「上游拒绝了」，不是本节点参数错。
            RelayDeployError::Upstream(m) => ApiError::BadGateway(m),
            RelayDeployError::Unavailable(m) => ApiError::Unavailable(m),
            RelayDeployError::Internal(m) => ApiError::Internal(m),
        }
    }
}

impl From<SystemError> for ApiError {
    fn from(err: SystemError) -> Self {
        match err {
            SystemError::Forbidden(message) => ApiError::Forbidden(message),
            SystemError::Unsupported(message) => ApiError::BadRequest(message),
            SystemError::NotFound(message) => ApiError::NotFound(message),
            SystemError::Conflict(message) => ApiError::Conflict(message),
            SystemError::Internal(message) => ApiError::Internal(message),
        }
    }
}

impl From<AgentControlError> for ApiError {
    fn from(err: AgentControlError) -> Self {
        match err {
            AgentControlError::Invalid(message) => ApiError::BadRequest(message),
            AgentControlError::NotFound(message) => ApiError::NotFound(message),
            AgentControlError::Conflict(message) => ApiError::Conflict(message),
            AgentControlError::Unavailable(message) => ApiError::Unavailable(message),
            AgentControlError::Internal(message) => ApiError::Internal(message),
        }
    }
}

impl From<DoctorError> for ApiError {
    fn from(err: DoctorError) -> Self {
        match err {
            DoctorError::Invalid(message) => ApiError::BadRequest(message),
            DoctorError::NotFound(message) => ApiError::NotFound(message),
            DoctorError::Conflict(message) => ApiError::Conflict(message),
            DoctorError::Unavailable(message) => ApiError::Unavailable(message),
            DoctorError::Internal(message) => ApiError::Internal(message),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            ApiError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ApiError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            ApiError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            ApiError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            ApiError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            ApiError::PreconditionRequired(_) => {
                (StatusCode::PRECONDITION_REQUIRED, "precondition_required")
            }
            ApiError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            ApiError::BadGateway(_) => (StatusCode::BAD_GATEWAY, "upstream_rejected"),
            ApiError::Gone(_) => (StatusCode::GONE, "gone"),
            ApiError::TooManyRequests(_) => (StatusCode::TOO_MANY_REQUESTS, "resource_exhausted"),
            ApiError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        let body = ApiErrorBody {
            code: code.to_string(),
            message: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}

/// 从请求头或查询参数取 Bearer Token 并校验。
///
/// WebSocket 握手无法自定义请求头（浏览器限制），故额外接受 `?token=` 查询参数；
/// 该值是 Token 的 **SHA-256 摘要**而非明文（见 `TokenAuth::digest`）。
pub(crate) fn authorize(
    state: &ApiState,
    headers: &axum::http::HeaderMap,
    query_token_digest: Option<&str>,
) -> Result<(), ApiError> {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if let Some(raw) = presented {
        return state
            .auth
            .verify_header(Some(raw))
            .map_err(|e| ApiError::Unauthorized(e.to_string()));
    }
    if let Some(digest) = query_token_digest {
        return state
            .auth
            .verify_digest(digest)
            .map_err(|e| ApiError::Unauthorized(e.to_string()));
    }
    Err(ApiError::Unauthorized(
        "缺少 Authorization: Bearer <token>".into(),
    ))
}

// ---------------------------------------------------------------------------
// REST
// ---------------------------------------------------------------------------

/// 节点状态快照（P2.7 后端可观测字段：实测 / 推导，非配置声明）。
///
/// 与 WS `Stats` 同源：`natTypeDetected` / `natTypeDeclared` / `pathTier` /
/// `rttMs` / `lossRate` / `relayName`。需鉴权（与其它 `/api/v1/*` 一致）。
async fn status(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<StatusSnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    let view = state.view.as_ref();
    Ok(Json(StatusSnapshot {
        node_id: view.node_id().to_string(),
        network_name: view.network_name(),
        network_configured: view.network_configured(),
        udp_listen: view.udp_listen_addr(),
        tcp_listen: view.tcp_listen_addr(),
        // 拓扑规模：让用户能区分「没发现对端」与「对端被本机拒绝」。
        known_nodes: view.known_nodes().await,
        link_count: view.link_count().await,
        blocked_peers: view.blocked_peers().await,
        relay_limit: view.relay_limit(),
        nat_type_detected: view.nat_type_detected(),
        nat_type_declared: view.nat_type_declared(),
        path_tier: view.path_tier_live().await,
        rtt_ms: view.avg_rtt_ms().await,
        loss_rate: view.avg_loss_rate().await,
        relay_name: view.relay_name_live().await,
        network_enabled: view.dataplane_enabled(),
        handshake: view.handshake_health(),
        bootstrap_peers: view.bootstrap_peers().await,
        path_accounting: view.path_accounting(),
        inbound_selfcheck: view.inbound_selfcheck(),
        stun_probe: view.stun_snapshot(),
        control: view.control_status(),
        bootstrap: view.bootstrap_snapshot(),
        edge_room: view.edge_room(),
        agent_path: view.agent_path_status(),
        monitoring: view.monitoring_status(),
        pmtu_status: view.pmtu_status(),
    }))
}

/// 能力状态目录（`GET /api/v1/capabilities`）。
///
/// 前端据此决定哪些操作可点、哪些必须置灰。
/// 该端点只返回静态能力描述，不包含节点私钥、PSK、Token 或运行时秘密。
async fn capabilities_handler(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<CapabilityQuery>,
) -> Result<Json<CapabilitySnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    let mut snapshot = crate::capabilities::snapshot();
    if let Some(surface) = query.surface {
        if !matches!(surface.as_str(), "webui" | "gui" | "cli") {
            return Err(ApiError::BadRequest(format!(
                "未知界面: {surface}（应为 webui / gui / cli）"
            )));
        }
        snapshot
            .features
            .retain(|_, feature| feature.surfaces.iter().any(|s| s == &surface));
    }
    Ok(Json(snapshot))
}

/// 能力目录的可选界面过滤。
#[derive(Debug, Deserialize)]
pub struct CapabilityQuery {
    pub surface: Option<String>,
}

/// 健康检查（需鉴权 —— 前端用它探测后端可达性）。
///
/// 注意：**必须传入真实请求头**。早期实现传空 HeaderMap，导致该端点恒返回 401，
/// 前端的后端探测因此永远失败（真机联调发现）。
async fn health(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "listen": DEFAULT_LISTEN,
        "api": "mhop-rpc/1",
    })))
}

/// 事件查询参数。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventsQuery {
    /// 最多返回条数（默认 200，上限 2000）。
    pub limit: Option<usize>,
    /// 只返回 `seq > sinceSeq` 的事件（增量轮询用）。
    pub since_seq: Option<u64>,
    /// 逗号分隔的事件类别（如 `peer_up,transport_degraded`）。
    pub kind: Option<String>,
}

/// 事件查询结果。
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventsResponse {
    pub events: Vec<crate::events::Event>,
    /// 进程启动以来的事件总数（含已溢出）。
    pub total: u64,
    /// 因环形缓冲溢出而丢弃的条数。
    pub dropped: u64,
    pub capacity: usize,
    /// 请求里无法识别的类别（显式回报，避免前端静默拿到空列表）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_kinds: Option<Vec<String>>,
}

/// `GET /api/v1/events`：结构化事件时间线（Phase B）。
async fn events_handler(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventsResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let limit = query.limit.unwrap_or(200).clamp(1, 2000);
    let mut kinds = Vec::new();
    let mut unknown = Vec::new();
    for raw in query
        .kind
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match crate::events::EventKind::parse(raw) {
            Some(kind) => kinds.push(kind),
            None => unknown.push(raw.to_string()),
        }
    }

    let (events, total, dropped, capacity) = match state.event_log() {
        Some(log) => (
            log.snapshot(limit, query.since_seq, &kinds),
            log.total(),
            log.dropped(),
            log.capacity(),
        ),
        None => (Vec::new(), 0, 0, 0),
    };
    Ok(Json(EventsResponse {
        events,
        total,
        dropped,
        capacity,
        unknown_kinds: if unknown.is_empty() {
            None
        } else {
            Some(unknown)
        },
    }))
}

/// `GET /metrics`：Prometheus 文本格式（text/plain; version=0.0.4）。
///
/// 指标口径：peer 级为**本机实测**（与 `/api/v1/peers` 同源），事件计数来自事件日志。
async fn metrics_handler(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let mut body = prometheus_text(&state).await;
    if let Some(scope) = state.instance_scope() {
        body = scope_metric_sample_lines(&body, &scope.id);
    }
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response())
}

/// 给每条指标样本行加上 `instance` 标签（多网络实例模式）。
///
/// 为什么在文本层加：`prometheus_text` 有上百个样本写入点，逐个改标签既容易漏、
/// 也让单节点输出与历史抓取结果产生无谓差异。这里只处理**样本行**（不以 `#`
/// 开头的行），`# HELP` / `# TYPE` 原样保留；单节点模式根本不调用本函数，
/// 因此旧部署的指标文本逐字节不变。
fn scope_metric_sample_lines(text: &str, instance: &str) -> String {
    let label = format!("instance=\"{}\"", prometheus_escape(instance));
    let mut out = String::with_capacity(text.len() + 32 * text.lines().count());
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some(open) = line.find('{') {
            let (head, rest) = line.split_at(open + 1);
            out.push_str(head);
            out.push_str(&label);
            if !rest.starts_with('}') {
                out.push(',');
            }
            out.push_str(rest);
        } else if let Some(space) = line.find(' ') {
            let (name, rest) = line.split_at(space);
            out.push_str(name);
            out.push('{');
            out.push_str(&label);
            out.push('}');
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

fn prometheus_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

async fn prometheus_text(state: &ApiState) -> String {
    use std::fmt::Write as _;

    let view = state.view.as_ref();
    let mut out = String::with_capacity(2048);
    let node = prometheus_escape(&view.node_id().to_string());
    let network = prometheus_escape(&view.network_name());
    let _ = writeln!(out, "# HELP mobihop_info 节点身份与版本（常量 1）");
    let _ = writeln!(out, "# TYPE mobihop_info gauge");
    let _ = writeln!(
        out,
        "mobihop_info{{node_id=\"{node}\",network=\"{network}\",version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );

    let _ = writeln!(out, "# HELP mobihop_uptime_seconds 控制 API 进程运行时长");
    let _ = writeln!(out, "# TYPE mobihop_uptime_seconds gauge");
    let _ = writeln!(
        out,
        "mobihop_uptime_seconds {}",
        state.started.elapsed().as_secs()
    );

    // `collect_peers` 含本机条目（描述符来自本机网关视图）；指标只统计**邻居**，
    // 否则 `peers_up` 会把自己算进去、并凭空多出一条 `tier="unknown"` 的 peer 序列。
    let self_id = view.node_id().to_string();
    let peers: Vec<_> = collect_peers(state, None)
        .await
        .into_iter()
        .filter(|p| p.node_id != self_id)
        .collect();
    let up = peers.iter().filter(|p| p.up).count();
    let _ = writeln!(out, "# HELP mobihop_peers_up 在线邻居数");
    let _ = writeln!(out, "# TYPE mobihop_peers_up gauge");
    let _ = writeln!(out, "mobihop_peers_up {up}");
    let _ = writeln!(out, "# HELP mobihop_peers_down 离线邻居数");
    let _ = writeln!(out, "# TYPE mobihop_peers_down gauge");
    let _ = writeln!(out, "mobihop_peers_down {}", peers.len() - up);

    let (tx, rx) = view.traffic();
    let _ = writeln!(out, "# HELP mobihop_traffic_tx_bytes_total 数据面发送字节");
    let _ = writeln!(out, "# TYPE mobihop_traffic_tx_bytes_total counter");
    let _ = writeln!(out, "mobihop_traffic_tx_bytes_total {tx}");
    let _ = writeln!(out, "# HELP mobihop_traffic_rx_bytes_total 数据面接收字节");
    let _ = writeln!(out, "# TYPE mobihop_traffic_rx_bytes_total counter");
    let _ = writeln!(out, "mobihop_traffic_rx_bytes_total {rx}");

    // H0-3：队列背压 / 丢弃。`session_blocked` 是**阻塞次数**（背压生效，未丢包），
    // 其余是各通道满而丢弃的帧数。
    let q = view.queue_drops();
    let _ = writeln!(
        out,
        "# HELP mobihop_queue_drops_total 队列满导致的丢弃（session_blocked=阻塞次数）"
    );
    let _ = writeln!(out, "# TYPE mobihop_queue_drops_total counter");
    for (source, value) in [
        ("hub_peer_channel", q.peer_channel),
        ("hub_discovery", q.discovery),
        ("hub_probe", q.probe),
        ("router_local_delivery", q.local_delivery),
        ("session_blocked", q.session_blocked),
        ("session_dropped", q.session_dropped),
        ("hub_observer", q.observer),
        ("stun_reply", q.stun_reply),
        ("control", q.control),
        ("agent_request", q.agent_request),
        ("agent_response", q.agent_response),
    ] {
        let _ = writeln!(
            out,
            "mobihop_queue_drops_total{{source=\"{source}\"}} {value}"
        );
    }

    // K0：UDP 入口/出口分账（直连真实性的可核验证据，见 `可观测性说明` §10）。
    if let Some(a) = view.path_accounting() {
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_rx_total demux 收到的数据报总数（分账分母）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_rx_total counter");
        let _ = writeln!(out, "mobihop_udp_rx_total {}", a.rx_total);
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_rx_classified_total 按入口分类的收帧数（direct/relay/relay_via/plain/unknown/leg_missing/probe）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_rx_classified_total counter");
        for (kind, value) in [
            ("direct", a.direct_rx),
            ("relay", a.relay_rx),
            ("relay_via", a.relay_via_rx),
            ("plain", a.plain_rx),
            ("unknown", a.unknown_rx),
            ("leg_missing", a.leg_missing_rx),
            ("probe", a.probe_rx),
            ("undecodable", a.undecodable_rx),
        ] {
            let _ = writeln!(
                out,
                "mobihop_udp_rx_classified_total{{class=\"{kind}\"}} {value}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_rx_unexplained 分账残差 rx_total-Σ(class)；稳定非 0 说明有帧被无计数吞掉"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_rx_unexplained gauge");
        let _ = writeln!(out, "mobihop_udp_rx_unexplained {}", a.rx_unexplained());
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_egress_total 出口按路径发出的帧数（direct/relay/transit）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_egress_total counter");
        for (path, value) in [
            ("direct", a.egress_direct),
            ("relay", a.egress_relay),
            ("transit", a.egress_transit),
        ] {
            let _ = writeln!(out, "mobihop_udp_egress_total{{path=\"{path}\"}} {value}");
        }
        let _ = writeln!(
            out,
            "# HELP mobihop_edge_relay_egress_total 出口经 WSS 边缘房间发出的帧数（单列，不混进 udp 三桶）"
        );
        let _ = writeln!(out, "# TYPE mobihop_edge_relay_egress_total counter");
        let _ = writeln!(
            out,
            "mobihop_edge_relay_egress_total {{}} {}",
            a.egress_ws_relay
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_direct_tx_total 出口发往直连地址的帧数（含探针）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_direct_tx_total counter");
        let _ = writeln!(out, "mobihop_udp_direct_tx_total {}", a.direct_tx);
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_direct_ingress_total 直连入口的两类兜底命中（bypass=地址相同、candidate=已验候选）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_direct_ingress_total counter");
        for (kind, value) in [
            ("bypass", a.direct_route_bypass),
            ("candidate", a.direct_candidate_hits),
        ] {
            let _ = writeln!(
                out,
                "mobihop_udp_direct_ingress_total{{kind=\"{kind}\"}} {value}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_relay_forwarded_total 本机作为中继转发的帧数（对端经我转发）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_relay_forwarded_total counter");
        let _ = writeln!(
            out,
            "mobihop_udp_relay_forwarded_total {}",
            a.relay_forwarded
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_egress_emsgsize_errors_total 出站 UDP 发送触发 EMSGSIZE/WSAEMSGSIZE 的次数"
        );
        let _ = writeln!(
            out,
            "# TYPE mobihop_udp_egress_emsgsize_errors_total counter"
        );
        let _ = writeln!(
            out,
            "mobihop_udp_egress_emsgsize_errors_total {}",
            a.egress_emsgsize_errors
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_queue_high_water_packets UDP 入站单对端队列历史高水位（包数）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_queue_high_water_packets gauge");
        let _ = writeln!(
            out,
            "mobihop_udp_queue_high_water_packets {}",
            a.queue_high_water_packets
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_udp_queue_high_water_bytes UDP 入站单对端队列历史高水位（字节）"
        );
        let _ = writeln!(out, "# TYPE mobihop_udp_queue_high_water_bytes gauge");
        let _ = writeln!(
            out,
            "mobihop_udp_queue_high_water_bytes {}",
            a.queue_high_water_bytes
        );
    }

    // Phase 1：每路径 DPLPMTUD 与黑洞治理指标。
    if let Some(pmtu) = view.pmtu_status() {
        let _ = writeln!(
            out,
            "# HELP mobihop_pmtu_effective_mtu_bytes 每对端当前有效内层 MTU（字节）"
        );
        let _ = writeln!(out, "# TYPE mobihop_pmtu_effective_mtu_bytes gauge");
        for peer in &pmtu.peers {
            let _ = writeln!(
                out,
                "mobihop_pmtu_effective_mtu_bytes{{peer=\"{}\",path=\"{}\",family=\"{}\"}} {}",
                peer.peer, peer.path_kind, peer.addr_family, peer.effective_mtu
            );
        }
        let _ = writeln!(
            out,
            "# HELP mobihop_pmtu_blackhole_fallbacks_total DPLPMTUD 黑洞超时回退累计次数"
        );
        let _ = writeln!(out, "# TYPE mobihop_pmtu_blackhole_fallbacks_total counter");
        let _ = writeln!(
            out,
            "mobihop_pmtu_blackhole_fallbacks_total {}",
            pmtu.blackhole_fallbacks
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_pmtu_emsgsize_fallbacks_total DPLPMTUD 命中 EMSGSIZE 回退累计次数"
        );
        let _ = writeln!(out, "# TYPE mobihop_pmtu_emsgsize_fallbacks_total counter");
        let _ = writeln!(
            out,
            "mobihop_pmtu_emsgsize_fallbacks_total {}",
            pmtu.emsgsize_fallbacks
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_pmtu_ptb_injected_total 回注本机 TUN 的 ICMPv4/v6 PTB 报文数"
        );
        let _ = writeln!(out, "# TYPE mobihop_pmtu_ptb_injected_total counter");
        let _ = writeln!(out, "mobihop_pmtu_ptb_injected_total {}", pmtu.ptb_injected);
        let _ = writeln!(
            out,
            "# HELP mobihop_pmtu_mss_clamped_total 钳制过的 TCP SYN/SYN-ACK MSS 报文数"
        );
        let _ = writeln!(out, "# TYPE mobihop_pmtu_mss_clamped_total counter");
        let _ = writeln!(out, "mobihop_pmtu_mss_clamped_total {}", pmtu.mss_clamped);
    }

    // D-P2-06：智能体通道（0x07 AgentRpcStream）独立路径遥测（与控制面 pathTier 分离）。
    if let Some(ap) = view.agent_path_status() {
        let _ = writeln!(
            out,
            "# HELP mobihop_agent_path_frames_total 智能体 0x07 帧按真实承载路径分类数（direct/relay/peer_relay）"
        );
        let _ = writeln!(out, "# TYPE mobihop_agent_path_frames_total counter");
        for (path, value) in [
            ("direct", ap.via_direct),
            ("relay", ap.via_relay),
            ("peer_relay", ap.via_peer_relay),
        ] {
            let _ = writeln!(
                out,
                "mobihop_agent_path_frames_total{{path=\"{path}\"}} {value}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP mobihop_agent_path_degraded_total 智能体数据流退化累计次数（发送失败/超时/中继断链）"
        );
        let _ = writeln!(out, "# TYPE mobihop_agent_path_degraded_total counter");
        let _ = writeln!(
            out,
            "mobihop_agent_path_degraded_total {}",
            ap.agent_relay_degraded
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_agent_path_send_failures_total 智能体 0x07 出站发送失败次数"
        );
        let _ = writeln!(out, "# TYPE mobihop_agent_path_send_failures_total counter");
        let _ = writeln!(
            out,
            "mobihop_agent_path_send_failures_total {}",
            ap.send_failures
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_agent_path_timeouts_total 智能体 RPC 调用超时次数"
        );
        let _ = writeln!(out, "# TYPE mobihop_agent_path_timeouts_total counter");
        let _ = writeln!(out, "mobihop_agent_path_timeouts_total {}", ap.timeouts);
        let _ = writeln!(
            out,
            "# HELP mobihop_agent_path_degraded 智能体通道当前是否处于退化态（1=退化，0=正常）"
        );
        let _ = writeln!(out, "# TYPE mobihop_agent_path_degraded gauge");
        let _ = writeln!(
            out,
            "mobihop_agent_path_degraded{{tier=\"{}\"}} {}",
            prometheus_escape(&ap.path_tier),
            u8::from(ap.degraded)
        );
    }

    let (gossip_frames_sent, gossip_descriptor_oversized) = view.gossip_counters();
    let _ = writeln!(
        out,
        "# HELP mobihop_gossip_frames_sent_total Gossip 快照分片发送的帧数（H0-5）"
    );
    let _ = writeln!(out, "# TYPE mobihop_gossip_frames_sent_total counter");
    let _ = writeln!(out, "mobihop_gossip_frames_sent_total {gossip_frames_sent}");
    let _ = writeln!(
        out,
        "# HELP mobihop_gossip_descriptor_oversized_total 序列化后超过单帧上限的 Gossip 描述符数（H0-5）"
    );
    let _ = writeln!(
        out,
        "# TYPE mobihop_gossip_descriptor_oversized_total counter"
    );
    let _ = writeln!(
        out,
        "mobihop_gossip_descriptor_oversized_total {gossip_descriptor_oversized}"
    );

    let (
        gossip_fragments_sent,
        gossip_fragments_received,
        gossip_fragments_reassembled,
        gossip_fragments_invalid,
        gossip_descriptor_dropped,
    ) = view.gossip_fragment_counters();
    for (name, help, value) in [
        (
            "mobihop_gossip_fragments_sent_total",
            "超大描述符跨帧分片的发送帧数",
            gossip_fragments_sent,
        ),
        (
            "mobihop_gossip_fragments_received_total",
            "收到的超大描述符分片帧数",
            gossip_fragments_received,
        ),
        (
            "mobihop_gossip_fragments_reassembled_total",
            "重组成功并进入 LSDB 的超大描述符数",
            gossip_fragments_reassembled,
        ),
        (
            "mobihop_gossip_fragments_invalid_total",
            "非法或重组失败被丢弃的分片数",
            gossip_fragments_invalid,
        ),
        (
            "mobihop_gossip_descriptor_dropped_total",
            "超大描述符被整条丢弃的次数（正常应为 0：改走跨帧分片）",
            gossip_descriptor_dropped,
        ),
    ] {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} counter");
        let _ = writeln!(out, "{name} {value}");
    }

    let health = view.health_components();
    let _ = writeln!(
        out,
        "# HELP mobihop_health 节点健康分级（1=ok, 0=degraded）"
    );
    let _ = writeln!(out, "# TYPE mobihop_health gauge");
    for (name, ok) in [
        ("process", health.process),
        ("transport", health.transport),
        ("mesh", health.mesh),
        ("session", health.session),
        ("dataplane", health.dataplane),
    ] {
        let _ = writeln!(
            out,
            "mobihop_health{{component=\"{name}\"}} {}",
            if ok { 1 } else { 0 }
        );
    }
    let _ = writeln!(
        out,
        "# HELP mobihop_task_degraded 任务监督是否进入 degraded（1=是）"
    );
    let _ = writeln!(out, "# TYPE mobihop_task_degraded gauge");
    let _ = writeln!(
        out,
        "mobihop_task_degraded {}",
        if health.degraded { 1 } else { 0 }
    );
    let _ = writeln!(out, "# HELP mobihop_task_restarts_total 监督任务重启次数");
    let _ = writeln!(out, "# TYPE mobihop_task_restarts_total counter");
    let _ = writeln!(out, "mobihop_task_restarts_total {}", view.task_health().1);
    if let Some(reason) = health.degraded_reason.as_ref() {
        let _ = writeln!(out, "# HELP mobihop_task_degraded_reason degraded 原因");
        let _ = writeln!(out, "# TYPE mobihop_task_degraded_reason gauge");
        let _ = writeln!(
            out,
            "mobihop_task_degraded_reason{{reason=\"{}\"}} 1",
            prometheus_escape(reason)
        );
    }

    if let Some(h) = view.handshake_health() {
        let _ = writeln!(
            out,
            "# HELP mobihop_rekey_exhausted_total 发送计数器到顶强制 rekey 的次数（非 0 不是故障）"
        );
        let _ = writeln!(out, "# TYPE mobihop_rekey_exhausted_total counter");
        let _ = writeln!(out, "mobihop_rekey_exhausted_total {}", h.rekey_exhausted);
        let _ = writeln!(
            out,
            "# HELP mobihop_rekey_deferred 密钥耗尽后保帧等待中的帧数（描述符未收敛，tick 重试）"
        );
        let _ = writeln!(out, "# TYPE mobihop_rekey_deferred gauge");
        let _ = writeln!(out, "mobihop_rekey_deferred {}", h.deferred);
        let _ = writeln!(
            out,
            "# HELP mobihop_rekey_deferred_dropped_total 保帧队列溢出丢弃的帧数（每对端上限）"
        );
        let _ = writeln!(out, "# TYPE mobihop_rekey_deferred_dropped_total counter");
        let _ = writeln!(
            out,
            "mobihop_rekey_deferred_dropped_total {}",
            h.deferred_dropped
        );
        // H2（ADR-0016）：槽位命中质量与 H2-2 密钥确认。
        let _ = writeln!(
            out,
            "# HELP mobihop_decrypt_attempts_total 入站 AEAD 解密尝试次数（健康时 ≈ 收包数）"
        );
        let _ = writeln!(out, "# TYPE mobihop_decrypt_attempts_total counter");
        let _ = writeln!(out, "mobihop_decrypt_attempts_total {}", h.decrypt_attempts);
        let _ = writeln!(
            out,
            "# HELP mobihop_handshake_key_confirmed_total Reply2 密钥确认通过次数"
        );
        let _ = writeln!(out, "# TYPE mobihop_handshake_key_confirmed_total counter");
        let _ = writeln!(
            out,
            "mobihop_handshake_key_confirmed_total {}",
            h.key_confirmed
        );
        let _ = writeln!(
            out,
            "# HELP mobihop_handshake_key_mismatch_total Reply2 密钥确认不匹配次数（>0 说明两端密钥派生不一致）"
        );
        let _ = writeln!(out, "# TYPE mobihop_handshake_key_mismatch_total counter");
        let _ = writeln!(
            out,
            "mobihop_handshake_key_mismatch_total {}",
            h.key_mismatch
        );
        // D-P1-09：会话失效的可观测性与自愈计数。
        let _ = writeln!(
            out,
            "# HELP mobihop_session_missing_total 收到加密帧但本端无该对端会话槽的次数（>0 说明对端重启过）"
        );
        let _ = writeln!(out, "# TYPE mobihop_session_missing_total counter");
        let _ = writeln!(out, "mobihop_session_missing_total {}", h.session_missing);
        let _ = writeln!(
            out,
            "# HELP mobihop_decrypt_failures_total 入站加密帧解密失败次数（两端会话密钥不一致）"
        );
        let _ = writeln!(out, "# TYPE mobihop_decrypt_failures_total counter");
        let _ = writeln!(out, "mobihop_decrypt_failures_total {}", h.decrypt_failures);
        let _ = writeln!(
            out,
            "# HELP mobihop_session_reset_total 因会话失效主动作废旧会话并重新握手的次数（D-P1-09 自愈）"
        );
        let _ = writeln!(out, "# TYPE mobihop_session_reset_total counter");
        let _ = writeln!(out, "mobihop_session_reset_total {}", h.session_reset);
        // D7：混合握手实际使用情况（不是配置声明）。
        let _ = writeln!(
            out,
            "# HELP mobihop_handshake_pq_ok_total 成功安装的 X25519 + ML-KEM-768 混合会话数"
        );
        let _ = writeln!(out, "# TYPE mobihop_handshake_pq_ok_total counter");
        let _ = writeln!(out, "mobihop_handshake_pq_ok_total {}", h.pq_ok);
        let _ = writeln!(
            out,
            "# HELP mobihop_handshake_pq_fallback_total 对端不支持 PQ 而回退纯 X25519 的次数"
        );
        let _ = writeln!(out, "# TYPE mobihop_handshake_pq_fallback_total counter");
        let _ = writeln!(out, "mobihop_handshake_pq_fallback_total {}", h.pq_fallback);
        let _ = writeln!(
            out,
            "# HELP mobihop_handshake_pq_failed_total PQ 协商/解封装/确认失败而拒绝的次数"
        );
        let _ = writeln!(out, "# TYPE mobihop_handshake_pq_failed_total counter");
        let _ = writeln!(out, "mobihop_handshake_pq_failed_total {}", h.pq_failed);
    }

    let _ = writeln!(out, "# HELP mobihop_peer_rtt_ms 本机实测 RTT（ms）");
    let _ = writeln!(out, "# TYPE mobihop_peer_rtt_ms gauge");
    for peer in peers.iter().filter(|p| p.up) {
        if let Some(rtt) = peer.rtt_ms {
            let _ = writeln!(
                out,
                "mobihop_peer_rtt_ms{{peer=\"{}\"}} {rtt}",
                prometheus_escape(&peer.node_id)
            );
        }
    }
    let _ = writeln!(out, "# HELP mobihop_peer_loss_ratio 本机实测丢包率 [0,1]");
    let _ = writeln!(out, "# TYPE mobihop_peer_loss_ratio gauge");
    for peer in peers.iter().filter(|p| p.up) {
        if let Some(loss) = peer.loss_rate {
            let _ = writeln!(
                out,
                "mobihop_peer_loss_ratio{{peer=\"{}\"}} {loss:.4}",
                prometheus_escape(&peer.node_id)
            );
        }
    }
    let _ = writeln!(
        out,
        "# HELP mobihop_peer_direct 是否直连（1=直连，0=经中继路径）"
    );
    let _ = writeln!(out, "# TYPE mobihop_peer_direct gauge");
    for peer in peers.iter().filter(|p| p.up) {
        let _ = writeln!(
            out,
            "mobihop_peer_direct{{peer=\"{}\",tier=\"{}\"}} {}",
            prometheus_escape(&peer.node_id),
            prometheus_escape(peer.path_tier.as_deref().unwrap_or("unknown")),
            u8::from(peer.direct)
        );
    }

    let (total, dropped, counts) = match state.event_log() {
        Some(log) => (log.total(), log.dropped(), log.counts()),
        None => (0, 0, Vec::new()),
    };
    let _ = writeln!(out, "# HELP mobihop_events_total 已记录的事件数（按类别）");
    let _ = writeln!(out, "# TYPE mobihop_events_total counter");
    for (kind, value) in counts {
        let _ = writeln!(
            out,
            "mobihop_events_total{{kind=\"{}\"}} {value}",
            kind.as_str()
        );
    }
    let _ = writeln!(
        out,
        "# HELP mobihop_events_recorded_total 事件总条数（含已溢出）"
    );
    let _ = writeln!(out, "# TYPE mobihop_events_recorded_total counter");
    let _ = writeln!(out, "mobihop_events_recorded_total {total}");
    let _ = writeln!(
        out,
        "# HELP mobihop_events_dropped_total 环形缓冲溢出丢弃数"
    );
    let _ = writeln!(out, "# TYPE mobihop_events_dropped_total counter");
    let _ = writeln!(out, "mobihop_events_dropped_total {dropped}");
    out
}

/// 读取 `If-Match`，并去掉 ETag 的引号 / `W/` 前缀。
fn require_if_match(headers: &axum::http::HeaderMap) -> Result<String, ApiError> {
    let raw = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            ApiError::PreconditionRequired(
                "写配置必须携带 If-Match: <当前 revision>（避免覆盖他人的修改）".into(),
            )
        })?;
    let value = raw.strip_prefix("W/").unwrap_or(raw).trim();
    let value = value.strip_prefix('"').unwrap_or(value);
    let value = value.strip_suffix('"').unwrap_or(value);
    if value.is_empty() || value == "*" {
        return Err(ApiError::BadRequest(
            "If-Match 必须是当前配置 revision，不能使用通配符".into(),
        ));
    }
    Ok(value.to_string())
}

async fn store_read(state: Arc<ApiState>) -> Result<NodeConfigSnapshot, ApiError> {
    let store = state.config_store()?;
    tokio::task::spawn_blocking(move || store.read())
        .await
        .map_err(|e| ApiError::Internal(format!("配置读取任务失败: {e}")))?
        .map_err(ApiError::from)
}

/// 读取节点配置文件的安全视图。
async fn get_node_config(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<NodeConfigSnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    Ok(Json(store_read(state).await?))
}

/// 只校验候选配置，不写盘、不改运行态。
async fn validate_node_config(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(update): Json<NodeConfigUpdate>,
) -> Result<Json<NodeConfigValidation>, ApiError> {
    authorize(&state, &headers, None)?;
    let store = state.config_store()?;
    let validation = tokio::task::spawn_blocking(move || store.validate(&update))
        .await
        .map_err(|e| ApiError::Internal(format!("配置校验任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(validation))
}

/// 原子写入配置。必须显式确认并携带当前 revision。
async fn put_node_config(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(update): Json<NodeConfigUpdate>,
) -> Result<Json<NodeConfigSnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    let expected_revision = require_if_match(&headers)?;
    if !update.confirm {
        return Err(ApiError::BadRequest(
            "写配置必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let snapshot = tokio::task::spawn_blocking(move || store.apply(update, &expected_revision))
        .await
        .map_err(|e| ApiError::Internal(format!("配置写入任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(snapshot))
}

/// 回滚到上一版快照。必须携带当前 revision。
async fn rollback_node_config(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<NodeConfigSnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    let expected_revision = require_if_match(&headers)?;
    let store = state.config_store()?;
    let snapshot = tokio::task::spawn_blocking(move || store.rollback(&expected_revision))
        .await
        .map_err(|e| ApiError::Internal(format!("配置回滚任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(snapshot))
}

/// 用邀请链接入网：解析、校验、原子写入，并尽可能热加载。
async fn post_node_join(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<NodeJoinRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "用邀请链接入网必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let result = tokio::task::spawn_blocking(move || store.join(&request))
        .await
        .map_err(|e| ApiError::Internal(format!("入网任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(no_store(Json(result)))
}

/// 给响应加 `no-store`：请求 / 响应涉及入网凭据或刚生成的配置，不得缓存。
pub(crate) fn no_store(response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::PRAGMA, "no-cache".parse().unwrap());
    response
}

/// 节点运行状态（业务数据面是否启用、是否正在重启）。
async fn get_node_runtime(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<NodeRuntimeStatus>, ApiError> {
    authorize(&state, &headers, None)?;
    Ok(Json(state.system_control()?.runtime_status()))
}

/// 启动 / 暂停业务流量，或重启并重新加载配置。
async fn post_node_runtime(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<NodeRuntimeRequest>,
) -> Result<Json<NodeRuntimeStatus>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "节点运行控制必须显式确认（confirm=true）".into(),
        ));
    }
    let status = state.system_control()?.runtime_action(request.action)?;
    Ok(Json(status))
}

/// 生成入网邀请链接。
///
/// 该响应包含 PSK（在 join URI 载荷内），与普通配置读取的“永不返回秘密”
/// 边界不同：它是一次**显式凭据导出**。因此必须 `confirm=true`，响应禁止缓存，
/// 且不得记录到日志 / 审计。
async fn post_node_invite(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<NodeInviteRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "生成邀请链接必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let ttl_secs = request.ttl_secs;
    let invite = tokio::task::spawn_blocking(move || store.invite(ttl_secs))
        .await
        .map_err(|e| ApiError::Internal(format!("生成邀请链接任务失败: {e}")))?
        .map_err(ApiError::from)?;
    let mut response = Json(invite).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::PRAGMA, "no-cache".parse().unwrap());
    Ok(response)
}

/// N3：列出临时协助会话（返回前把当前在线的新设备归因到最新会话）。
async fn get_node_invites(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<InviteList>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.invite_control()?;
    Ok(Json(control.list().await.map_err(ApiError::from)?))
}

/// 撤销邀请链接（已连接的设备不因此断开）。
async fn delete_node_invite(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<InviteSessionInfo>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.invite_control()?;
    Ok(Json(control.revoke(&id).await.map_err(ApiError::from)?))
}

/// 只断开这一台设备（本机拒绝其帧 / 摘除链路，不会轮换全网密钥）。
async fn post_invite_disconnect(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(request): Json<InviteGuestRequest>,
) -> Result<Json<InviteGuestResult>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.invite_control()?;
    Ok(Json(
        control
            .disconnect(&id, &request.node_id)
            .await
            .map_err(ApiError::from)?,
    ))
}

/// 解除「断开这台」：允许它再次握手。
async fn post_invite_unblock(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(request): Json<InviteGuestRequest>,
) -> Result<Json<InviteGuestResult>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.invite_control()?;
    Ok(Json(
        control
            .unblock(&id, &request.node_id)
            .await
            .map_err(ApiError::from)?,
    ))
}

/// 轮换网络密钥：全网作废旧凭据，旧邀请会话全部失效。
async fn post_network_rotate_key(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<NetworkRotateKeyRequest>,
) -> Result<Json<NetworkRotateKeyResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "轮换网络密钥必须二次确认（confirm=true）：旧邀请与旧设备都会失效".into(),
        ));
    }
    let control = state.invite_control()?;
    Ok(Json(control.rotate_key().await.map_err(ApiError::from)?))
}

/// 结束临时协助：断开所有受邀设备并回滚到加入前的网络。
async fn post_network_end_temporary(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<EndTemporaryRequest>,
) -> Result<Json<EndTemporaryResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "结束临时协助必须显式确认（confirm=true）".into(),
        ));
    }
    let control = state.invite_control()?;
    Ok(Json(control.end_temporary().await.map_err(ApiError::from)?))
}

// ---------- ADR-0022：按设备吊销（定点止血） ----------

/// 当前吊销状态（只读）。
async fn get_device_revocations(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<RevocationInfo>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.device_admission()?;
    Ok(Json(control.revocations().await.map_err(ApiError::from)?))
}

/// 吊销一台设备：签发新版本签名吊销列表 + 落盘 + 本机立即拒绝。
///
/// 与「断开这台」的区别：断开只是**本机策略**（换一个入口仍能回来），
/// 吊销是**密码学定点止血** —— 其余节点经 Gossip 扩散采纳后同样拒绝它，
/// 且它持同一邀请链接也无法再拿到新凭据。**不需要全网轮换 PSK。**
async fn post_device_revoke(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DeviceRevokeRequest>,
) -> Result<Json<DeviceRevokeResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "吊销设备必须二次确认（confirm=true）：被吊销的设备持同一邀请链接也无法再入网".into(),
        ));
    }
    let control = state.device_admission()?;
    Ok(Json(
        control
            .revoke_device(&request.node_id)
            .await
            .map_err(ApiError::from)?,
    ))
}

// ---------- P1-2：入网审批（本机闸门） ----------

/// 当前审批状态（只读）。
async fn get_device_approvals(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<ApprovalInfo>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.device_admission()?;
    Ok(Json(control.approvals().await.map_err(ApiError::from)?))
}

/// 批准一台设备：本机闸门放行 + 签发并下发入网凭据。
async fn post_device_approve(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DeviceApproveRequest>,
) -> Result<Json<DeviceApproveResult>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.device_admission()?;
    let result = control
        .approve_device(&request.node_id, &request.identity_pubkey)
        .await
        .map_err(ApiError::from)?;
    // 验收③：审批动作进事件时间线。
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("已批准设备 {} 入网", result.node_id),
        Some(
            serde_json::json!({
                "nodeId": result.node_id,
                "enforced": result.enforced,
                "credentialSent": result.credential_sent,
                "changed": result.changed,
            })
            .to_string(),
        ),
    );
    Ok(Json(result))
}

/// 拒绝一台待批准设备（从账本移除；本机闸门继续挡住它）。
async fn post_device_reject(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DeviceRevokeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.device_admission()?;
    let removed = control
        .reject_device(&request.node_id)
        .await
        .map_err(ApiError::from)?;
    // 验收③：审批动作进事件时间线。
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Warn,
        format!("已拒绝设备 {} 入网", request.node_id),
        Some(serde_json::json!({ "nodeId": request.node_id, "removed": removed }).to_string()),
    );
    Ok(Json(serde_json::json!({
        "nodeId": request.node_id,
        "removed": removed,
        "message": if removed {
            "已拒绝该设备：本机继续挡住它；若它再次出现会重新进入待批准"
        } else {
            "账本里没有该设备（可能已被拒绝或从未出现）"
        }
    })))
}

/// 切换审批策略（`auto` / `manual`）。
async fn post_approval_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ApprovalPolicyRequest>,
) -> Result<Json<ApprovalPolicyResult>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.device_admission()?;
    let result = control
        .set_approval_policy(&request.policy)
        .await
        .map_err(ApiError::from)?;
    // 验收③：策略切换进事件时间线（会改变新设备的入网行为，必须可追溯）。
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("入网审批策略已切换为 {}", result.policy),
        Some(serde_json::json!({ "policy": result.policy }).to_string()),
    );
    Ok(Json(result))
}

// ---------- R8：中继部署（Phase 4：重型能力迁移到插件） ----------

/// Phase 4：重型中继部署端点的统一 410 响应。
///
/// 重型能力（Cloudflare 部署 / 回滚 / 删除 / 账号管理 / VPS 命令 / 边缘优选与测压）
/// 已迁移到官方内置插件 `com.mobihop.relay-deploy`；Core 只保留轻量只读接口
/// （`GET /api/v1/relay/registry`、`GET /api/v1/relay/edge-ips`）与配置写入接口
/// （`POST /api/v1/relay/deploy/apply`）。未鉴权仍先返回 401（鉴权先于业务）。
fn relay_deploy_moved(state: &ApiState, headers: &axum::http::HeaderMap) -> Result<(), ApiError> {
    authorize(state, headers, None)?;
    Err(ApiError::Gone(
        "该中继部署端点已迁移到官方内置插件「中继部署」（com.mobihop.relay-deploy）：请在 WebUI「插件」安装并启用插件后，使用插件界面或 Companion 工具（job_start/job_status）执行；Core 仅保留 GET /api/v1/relay/registry、GET /api/v1/relay/edge-ips 与 POST /api/v1/relay/deploy/apply".into(),
    ))
}

async fn post_relay_deploy_moved(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    relay_deploy_moved(&state, &headers)?;
    Ok(StatusCode::GONE.into_response())
}

/// `POST /api/v1/relay/deploy/apply`：把到达点**写进本机配置**（部署 → 回填一次做完）。
///
/// 写入**只发生在配置存储**里（与「网络管理」页同一套存储 / 校验 / 回滚逻辑），
/// 本端点不直接改 `node.toml`，也不另开写路径。
async fn post_relay_deploy_apply(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<RelayEndpointApplyRequest>,
) -> Result<Json<RelayEndpointApplyResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "会改写本机配置，请显式传 confirm=true".into(),
        ));
    }
    let store = state.config_store()?;

    // 读当前快照：既要拿到 revision 做乐观锁，也要有原值才能拼出完整更新。
    let current = tokio::task::spawn_blocking({
        let store = store.clone();
        move || store.read()
    })
    .await
    .map_err(|e| ApiError::Internal(format!("读取配置失败: {e}")))?
    .map_err(ApiError::from)?;

    let expected = request
        .expected_revision
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| current.revision.clone());
    if expected != current.revision {
        return Err(ApiError::Conflict(
            "配置已被其他操作修改，请刷新后重试".into(),
        ));
    }

    let addr = request.addr.trim().to_string();
    if addr.is_empty() {
        return Err(ApiError::BadRequest("请填写到达点地址".into()));
    }

    let kind = request.kind.trim().to_ascii_lowercase();
    let blind = request.blind.unwrap_or(kind == "selfhosted");
    let node_id = request
        .node_id
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();

    let mut warnings: Vec<String> = Vec::new();
    let mut applied_fields: Vec<String> = Vec::new();

    let mut update = base_config_update_from_snapshot(&current);

    match kind.as_str() {
        "cloudflareedgeroom" | "cloudflare" | "edge" => {
            // CF 边缘房间走 **WSS**（`edge_url`），不是 UDP 中继。
            // 误写成 `[[relays]]` 会让用户以为部署了 UDP 中继。
            //
            // 归一化（`https://` → `wss://`、补端口）由配置存储统一做，
            // 这里**不重复实现**——避免两条路径算出不同的地址。
            update.edge_mode = Some("custom".into());
            update.edge_url = Some(addr.clone());
            // 新地址默认按 DNS 解析，避免把旧域名的固定 IP 套到新域名上。
            update.edge_connect_ip_mode = Some("autoDns".into());
            update.edge_connect_ip = None;
            applied_fields.push("edgeUrl".into());
            // 同一台节点只保留一个边缘房间地址：写新的就清掉旧的，
            // 否则会留下一个指向已删域名的死配置。
            applied_fields.push("edgeConnectIp".into());
            if request.enable_monitoring == Some(true) {
                let secret = state.relay_deploy.get().and_then(|deploy| {
                    deploy.lookup_local_monitor_secret(
                        &addr,
                        request.monitoring_worker_name.as_deref(),
                    )
                });
                if let Some((worker_url, monitor_token)) = secret {
                    update.monitoring_enabled = Some(true);
                    update.monitoring_endpoint = Some(worker_url);
                    update.monitoring_token = Some(monitor_token);
                    if let Some(interval) = request.monitoring_interval_secs {
                        update.monitoring_interval_secs = Some(interval);
                    }
                    applied_fields.push("monitoringEnabled".into());
                    applied_fields.push("monitoringEndpoint".into());
                } else {
                    warnings.push(
                        "未在本机受限目录找到该实例的云监测令牌，已仅写入边缘到达点；请在「网络管理」中手动配置云监测令牌。".into(),
                    );
                }
            }
        }
        "selfhosted" | "self-hosted" | "relay" => {
            // 自建中继走 **UDP**（`[[relays]]`）。只填 IP:端口即可，
            // NodeId 留空 = 盲中继，运行时由 N2 Discover 自动发现。
            let relay = crate::config::NodeConfigRelay {
                addr: addr.clone(),
                node_id: node_id.clone(),
                priority: 0,
                blind,
                tcp: request.tcp.unwrap_or(false),
            };
            let mut relays = update.relays.clone().unwrap_or_default();
            // 同地址不重复添加；地址相同但 NodeId 不同则覆盖（补齐自动发现结果）。
            relays.retain(|r| r.addr != relay.addr);
            relays.push(relay);
            update.relays = Some(relays);
            applied_fields.push("relays".into());
            if let Some(token) = request
                .relay_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if blind {
                    warnings.push(
                        "该条目为盲中继，已忽略附带的准入令牌字段（盲中继不发送准入令牌）".into(),
                    );
                } else {
                    update.relay_token = Some(token.to_string());
                    applied_fields.push("relayToken".into());
                    warnings.push(
                        "准入令牌已写入受限配置（不回显明文）；运行中的节点需重启后使用该令牌"
                            .into(),
                    );
                }
            }
            if blind && node_id.is_empty() {
                warnings.push("盲中继未填 NodeId：节点启动时会自动发现并写入（TOFU 钉扎）".into());
            }
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "未知的到达点类型 {other}（支持 cloudflareEdgeRoom / selfHosted）"
            )));
        }
    }

    let snapshot = tokio::task::spawn_blocking(move || store.apply(update, &expected))
        .await
        .map_err(|e| ApiError::Internal(format!("写配置失败: {e}")))?
        .map_err(ApiError::from)?;

    let requires_restart = snapshot
        .live_apply
        .as_ref()
        .map(|info| info.requires_restart)
        .unwrap_or(false);
    if requires_restart {
        warnings.push("部分字段仍需重启节点后加载".into());
    }

    Ok(Json(RelayEndpointApplyResult {
        ok: true,
        applied_fields,
        config: snapshot,
        requires_restart,
        warnings,
    }))
}

fn base_config_update_from_snapshot(
    current: &crate::config::NodeConfigSnapshot,
) -> crate::config::NodeConfigUpdate {
    crate::config::NodeConfigUpdate {
        network_name: current.network_name.clone(),
        node_alias: current.node_alias.clone(),
        listen: current.listen.clone(),
        tcp_listen: current.tcp_listen.clone(),
        virtual_ipv4: current.virtual_ipv4.clone(),
        virtual_ipv4_auto: Some(current.virtual_ipv4_auto),
        virtual_ipv6: current.virtual_ipv6.clone(),
        seeds: current.seeds.clone(),
        confirm: true,
        new_psk: None,
        mtu: Some(current.mtu),
        port_mapping: Some(current.port_mapping.as_str().to_string()),
        port_mapping_lease_secs: current.port_mapping_lease_secs,
        port_mapping_gateway: current.port_mapping_gateway.clone(),
        control_endpoint: current.control_endpoint.clone(),
        control_enrollment_token: None,
        edge_url: current.edge_url.clone(),
        edge_connect_ip: current.edge_connect_ip.clone(),
        edge_mode: Some(match current.edge_mode.as_deref() {
            Some("custom") => "custom".into(),
            _ => "off".into(),
        }),
        edge_connect_ip_mode: Some(
            current
                .edge_connect_ip_mode
                .clone()
                .unwrap_or_else(|| "autoDns".into()),
        ),
        relays: Some(current.relays.clone()),
        exit_node: None,
        exit_capability: None,
        exit_fail_mode: None,
        exit_proxy_endpoint: None,
        exit_quota_bytes: None,
        exit_quota_flows: None,
        static_routes: None,
        advertise_subnets: None,
        gateway_mode: None,
        gateway_lan_ip: None,
        gateway_lan_interface: None,
        monitoring_enabled: None,
        monitoring_endpoint: None,
        monitoring_token: None,
        monitoring_interval_secs: None,
        relay_token: None,
    }
}

/// 从自定义边缘 URL（如 `wss://relay.example.com:8443` 或裸 `relay.example.com`）解析 `(小写域名, 端口)`。
pub(crate) fn edge_target_host_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("wss://{trimmed}")
    };
    let u = reqwest::Url::parse(&with_scheme).ok()?;
    let host = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = u.port().unwrap_or(443);
    Some((host, port))
}

/// `POST /api/v1/relay/edge-ips/apply`：Core 侧双层校验的固定连接 IP 写入口（Bearer + 域/端口一致）。
async fn post_relay_edge_ip_apply(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<RelayEdgeIpApplyRequest>,
) -> Result<Json<RelayEndpointApplyResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "应用固定连接 IP 会改写本机配置，请显式传 confirm=true".into(),
        ));
    }
    let ip: std::net::IpAddr = request
        .ip
        .trim()
        .parse()
        .map_err(|_| ApiError::BadRequest("ip 必须是合法的 IPv4 或 IPv6 字面地址".into()))?;
    if !mhop_relay_contract::validate::is_public_ip(ip) {
        return Err(ApiError::BadRequest(format!(
            "拒绝把非公网/保留地址 {ip} 设为固定连接 IP"
        )));
    }
    let target_domain =
        mhop_relay_contract::validate::validate_custom_domain(&request.target_domain)
            .map_err(ApiError::BadRequest)?;
    if request.port == 0 {
        return Err(ApiError::BadRequest("目标端口必须在 1–65535 之间".into()));
    }

    let store = state.config_store()?;
    let current = tokio::task::spawn_blocking({
        let store = store.clone();
        move || store.read()
    })
    .await
    .map_err(|e| ApiError::Internal(format!("读取配置失败: {e}")))?
    .map_err(ApiError::from)?;

    if current.edge_mode.as_deref() != Some("custom") {
        return Err(ApiError::BadRequest(format!(
            "当前边缘模式为 {}，不是自建（custom）边缘房间；请先将边缘地址切换到该 IP 验证的目标域名后再应用固定 IP",
            current.edge_mode.as_deref().unwrap_or("off")
        )));
    }
    let (cur_domain, cur_port) = current
        .edge_url
        .as_deref()
        .and_then(edge_target_host_port)
        .ok_or_else(|| {
            ApiError::BadRequest("当前 custom 边缘地址未配置有效域名，无法校验固定 IP 目标".into())
        })?;
    if cur_domain != target_domain || cur_port != request.port {
        return Err(ApiError::BadRequest(format!(
            "该 IP 是为 {target_domain}:{} 验证的，不能直接套到当前边缘目标 {cur_domain}:{cur_port}（跨域/跨端口误套已拦截）；请先将边缘域名切换为该目标后再应用",
            request.port
        )));
    }

    let expected = request
        .expected_revision
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(&current.revision)
        .to_string();
    if expected != current.revision {
        return Err(ApiError::Conflict(
            "配置已被其他操作修改，请刷新后重试".into(),
        ));
    }

    let mut update = base_config_update_from_snapshot(&current);
    update.edge_connect_ip = Some(ip.to_string());
    update.edge_connect_ip_mode = Some("custom".into());
    update.edge_mode = Some("custom".into());

    let snapshot = tokio::task::spawn_blocking(move || store.apply(update, &expected))
        .await
        .map_err(|e| ApiError::Internal(format!("写配置失败: {e}")))?
        .map_err(ApiError::from)?;
    let requires_restart = snapshot
        .live_apply
        .as_ref()
        .map(|info| info.requires_restart)
        .unwrap_or(false);
    let mut warnings = Vec::new();
    if requires_restart {
        warnings.push("部分字段仍需重启节点后加载".into());
    }
    Ok(Json(RelayEndpointApplyResult {
        ok: true,
        applied_fields: vec!["edgeConnectIp".into(), "edgeConnectIpMode".into()],
        config: snapshot,
        requires_restart,
        warnings,
    }))
}

/// 已下线端点的显式 410 墓碑（先鉴权）：避免落入 SPA HTML 200 回退误导旧客户端。
async fn post_edge_official_retired(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    Err(ApiError::Gone(
        "官方默认边缘线路与官方优选 IP 已下线移除：POST /api/v1/edge/official/refresh 不再提供；请改用自建 custom 边缘地址（autoDns 或 custom 固定连接 IP）".into(),
    ))
}

/// `GET /api/v1/relay/registry`：返回本机已保存 CF 账号、中继实例注册表与同网对端共享的中继实例。
async fn get_relay_registry(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let (accounts, records) = match state.relay_deploy.get() {
        Some(deploy) => (
            deploy
                .list_cloudflare_accounts()
                .await
                .map_err(ApiError::from)?,
            deploy.list_saved_relays().await.map_err(ApiError::from)?,
        ),
        None => (Vec::new(), Vec::new()),
    };

    // 读取本机当前已激活的到达点，用于标注 `activeLocally`。
    let (local_edge_host, local_relay_addrs) = match state.config_store.get() {
        Some(store) => {
            let store = store.clone();
            match tokio::task::spawn_blocking(move || store.read()).await {
                Ok(Ok(snap)) => {
                    let edge_host = snap.edge_url.as_deref().map(normalize_edge_host);
                    let relay_addrs: std::collections::HashSet<String> = snap
                        .relays
                        .iter()
                        .map(|r| r.addr.trim().to_ascii_lowercase())
                        .collect();
                    (edge_host, relay_addrs)
                }
                _ => (None, std::collections::HashSet::new()),
            }
        }
        None => (None, std::collections::HashSet::new()),
    };

    // 聚合在线对端签名描述符中的脱敏中继摘要（排除本机），避免网内重复部署。
    let self_id = state.view.node_id();
    let descriptors = state.view.descriptors().await;
    let mut grouped: std::collections::BTreeMap<(String, String), SharedRelayInstance> =
        std::collections::BTreeMap::new();
    for desc in descriptors {
        if desc.node_id == self_id || desc.announced_relays.is_empty() {
            continue;
        }
        let peer_name = desc
            .alias
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| desc.node_id.to_string());
        for relay in desc.announced_relays {
            let addr = relay.addr.trim().to_string();
            let kind = relay.kind.trim().to_string();
            if addr.is_empty() || kind.is_empty() {
                continue;
            }
            let norm_addr = if kind.eq_ignore_ascii_case("cloudflareEdgeRoom") {
                normalize_edge_host(&addr)
            } else {
                addr.to_ascii_lowercase()
            };
            let key = (kind.clone(), norm_addr.clone());
            let active_locally = if kind.eq_ignore_ascii_case("cloudflareEdgeRoom") {
                local_edge_host.as_deref() == Some(norm_addr.as_str())
            } else {
                local_relay_addrs.contains(&norm_addr)
            };
            let entry = grouped.entry(key).or_insert_with(|| SharedRelayInstance {
                kind: kind.clone(),
                addr: if kind.eq_ignore_ascii_case("cloudflareEdgeRoom") {
                    norm_addr.clone()
                } else {
                    addr.clone()
                },
                label: relay.label.clone(),
                has_monitor: relay.has_monitor,
                announced_by: Vec::new(),
                active_locally,
            });
            if entry.label.is_none() && relay.label.is_some() {
                entry.label = relay.label.clone();
            }
            entry.has_monitor |= relay.has_monitor;
            if !entry.announced_by.contains(&peer_name) {
                entry.announced_by.push(peer_name.clone());
            }
        }
    }

    let snapshot = RelayRegistrySnapshot {
        accounts,
        records,
        shared_instances: grouped.into_values().collect(),
    };
    let mut response = Json(snapshot).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

fn normalize_edge_host(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("wss://")
        .trim_start_matches("https://")
        .trim_start_matches("ws://")
        .trim_start_matches("http://");
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    host_port
        .strip_suffix(":443")
        .unwrap_or(host_port)
        .to_ascii_lowercase()
}

/// `GET /api/v1/relay/edge-ips`：读取本机持久化的边缘优选 IP 清单与保存策略。
async fn get_edge_preferred_ips(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let deploy = state.relay_deploy()?;
    let store = deploy
        .get_edge_preferred_ips()
        .await
        .map_err(ApiError::from)?;
    Ok(no_store(Json(store)))
}

/// 一键配置目录：与 WebUI / GUI 共用，未接入配置存储也可读取。
async fn get_node_presets(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<NodePresetCatalog>, ApiError> {
    authorize(&state, &headers, None)?;
    Ok(Json(NodePresetCatalog {
        presets: presets::catalog(),
    }))
}

/// 取出多网络控制视图；未通过清单启动时返回 503，而不是空列表。
fn multi_control(state: &ApiState) -> Result<Arc<dyn MultiControl>, ApiError> {
    state.multi.get().cloned().ok_or_else(|| {
        ApiError::Unavailable(
            "当前节点不是多网络实例模式（请用 mhop multi --manifest 启动）".into(),
        )
    })
}

/// D8-P2：读取多网络实例聚合状态。
///
/// 未通过清单启动时返回 503，而不是空列表；这样前端能区分
/// “当前不是多网络模式”与“多网络已启动但暂时没有实例”。
async fn get_multi_instances(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let control = multi_control(&state)?;
    let status = control.snapshot().ok_or_else(|| {
        ApiError::Unavailable("多网络状态尚未生成（supervisor 可能仍在启动）".into())
    })?;
    Ok(no_store(Json(status)))
}

/// 热添加一个实例：原子改写清单并启动；返回 200 + 最新状态。
///
/// 成功只代表已进入启动链；调用方需轮询列表确认 running/failed。
async fn post_multi_instance(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<MultiAddRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "添加多网络实例需要 confirm = true".into(),
        ));
    }
    let control = multi_control(&state)?;
    let status = control
        .add_instance(request)
        .await
        .map_err(ApiError::from)?;
    Ok(no_store(Json(status)))
}

/// 热移除一个实例：等待实例干净退出、原子改写清单后返回。
///
/// 拒绝移除控制 API 所在实例，以及会让启用实例少于两个的请求。
async fn delete_multi_instance(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(request): Json<MultiRemoveRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "移除多网络实例需要 confirm = true".into(),
        ));
    }
    let control = multi_control(&state)?;
    // 调用方实例由服务端自己的作用域决定：多网络模式下每个实例的 API 都知道
    // 自己是谁，客户端无法通过请求体冒充别的实例。
    let caller = state.instance_scope().map(|scope| scope.id.clone());
    let status = control
        .remove_instance(&id, request, caller.as_deref())
        .await
        .map_err(ApiError::from)?;
    Ok(no_store(Json(status)))
}

/// 读取启用多网并发前的本地配置事实与可选档案（不含任何凭据）。
async fn get_multi_setup(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let store = state.config_store()?;
    let view = tokio::task::spawn_blocking(move || store.multi_setup())
        .await
        .map_err(|e| ApiError::Internal(format!("多网并发配置读取任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(no_store(Json(view)))
}

/// 启用控制台管理的多网并发：基于主配置与所选网络档案生成受控清单并写入
/// 启动标记。需要重启节点才会生效，响应不含凭据。
async fn post_multi_setup(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<MultiSetupRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "启用多网并发必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let profile_id = request.profile_id;
    let result = tokio::task::spawn_blocking(move || store.enable_multi_mode(&profile_id))
        .await
        .map_err(|e| ApiError::Internal(format!("启用多网并发任务失败: {e}")))?
        .map_err(ApiError::from)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        "已准备启用多网并发（重启后生效）",
        Some(
            serde_json::json!({
                "manifest": result.manifest_path,
                "instances": result.instance_ids,
            })
            .to_string(),
        ),
    );
    Ok(no_store(Json(result)))
}

/// 退出控制台管理的多网并发：只移除启动标记，重启后恢复单网卡主网络。
async fn post_multi_setup_disable(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<MultiDisableRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "退出多网并发必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let result = tokio::task::spawn_blocking(move || store.disable_multi_mode())
        .await
        .map_err(|e| ApiError::Internal(format!("退出多网并发任务失败: {e}")))?
        .map_err(ApiError::from)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        "已准备退出多网并发（重启后生效）",
        None,
    );
    Ok(no_store(Json(result)))
}

/// 读取网络配置档案目录（含自动分配建议与已占用网段）。
async fn get_network_profiles(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<NetworkProfileCatalog>, ApiError> {
    authorize(&state, &headers, None)?;
    let store = state.config_store()?;
    let catalog = tokio::task::spawn_blocking(move || store.profiles())
        .await
        .map_err(|e| ApiError::Internal(format!("档案读取任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(catalog))
}

/// 创建一份网络配置档案（不动当前生效配置）。
///
/// 服务端生成缺省的入网凭据与虚拟网段，因此响应禁止缓存。
async fn post_network_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<NetworkProfileCreateRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "创建网络配置档案必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let profile: NetworkProfile =
        tokio::task::spawn_blocking(move || store.create_profile(&request))
            .await
            .map_err(|e| ApiError::Internal(format!("创建档案任务失败: {e}")))?
            .map_err(ApiError::from)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("已创建网络配置档案「{}」", profile.name),
        Some(
            serde_json::json!({
                "profileId": profile.id,
                "virtualIpv4": profile.virtual_ipv4,
                "scenario": profile.scenario,
            })
            .to_string(),
        ),
    );
    Ok(no_store(Json(profile)))
}

/// 删除一份档案。删激活中的档案会同步清空 `node.toml` 网络身份并停止业务节点，
/// 防止留下不属于任何档案的孤儿运行节点。
async fn delete_network_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let store = state.config_store()?;
    let (catalog, was_active) = tokio::task::spawn_blocking(move || {
        let was_active = store
            .profiles()
            .ok()
            .and_then(|cat| cat.active_id)
            .as_deref()
            == Some(id.as_str());
        let catalog = store.delete_profile(&id)?;
        Ok::<_, ConfigStoreError>((catalog, was_active))
    })
    .await
    .map_err(|e| ApiError::Internal(format!("删除档案任务失败: {e}")))?
    .map_err(ApiError::from)?;
    if was_active {
        if let Ok(sys) = state.system_control() {
            let _ = sys.runtime_action(crate::system::RuntimeAction::Stop);
        }
    }
    Ok(no_store(Json(catalog)))
}

#[derive(Deserialize)]
struct ConfirmBody {
    #[serde(default)]
    confirm: bool,
}

/// 清理未归属任何档案的孤儿网络配置（清空 `node.toml` 网络身份并停止业务节点）。
async fn post_clear_orphan_network(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ConfirmBody>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "清理未归档网络配置必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let catalog = tokio::task::spawn_blocking(move || store.clear_orphan_network())
        .await
        .map_err(|e| ApiError::Internal(format!("清理未归档网络任务失败: {e}")))?
        .map_err(ApiError::from)?;
    if let Ok(sys) = state.system_control() {
        let _ = sys.runtime_action(crate::system::RuntimeAction::Stop);
    }
    Ok(no_store(Json(catalog)))
}

/// 激活档案：把该档案的网络身份写回 `node.toml`（不自动重启）。
async fn post_activate_network_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(request): Json<NetworkProfileActivateRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "激活网络配置档案必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let result: NetworkProfileActivateResult =
        tokio::task::spawn_blocking(move || store.activate_profile(&id, &request))
            .await
            .map_err(|e| ApiError::Internal(format!("激活档案任务失败: {e}")))?
            .map_err(ApiError::from)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!(
            "已激活网络配置「{}」（虚拟网段 {}）",
            result.snapshot.network_name, result.catalog.suggested_virtual_ipv4
        ),
        Some(
            serde_json::json!({
                "networkName": result.snapshot.network_name,
                "revision": result.snapshot.revision,
                "requiresRestart": result.apply.requires_restart,
            })
            .to_string(),
        ),
    );
    Ok(no_store(Json(result)))
}

/// 编辑一份网络配置档案（未激活档案同样可编辑）。
///
/// 未激活档案只更新档案存储；当前激活档案同步把网络身份写回 `node.toml`，
/// 响应携带 apply 结果说明哪些已热生效、哪些仍需重启。
async fn put_network_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(request): Json<crate::profiles::NetworkProfileUpdateRequest>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "更新网络配置档案必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let result: crate::profiles::NetworkProfileUpdateResult =
        tokio::task::spawn_blocking(move || store.update_profile(&id, &request))
            .await
            .map_err(|e| ApiError::Internal(format!("更新档案任务失败: {e}")))?
            .map_err(ApiError::from)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("已更新网络配置档案「{}」", result.profile.name),
        Some(
            serde_json::json!({
                "profileId": result.profile.id,
                "wasActive": result.apply.is_some(),
                "requiresRestart": result.apply.as_ref().map(|a| a.requires_restart).unwrap_or(false),
            })
            .to_string(),
        ),
    );
    Ok(no_store(Json(result)))
}

/// 禁用当前激活档案：清空 `node.toml` 网络身份、停止业务节点，档案本身保留
/// （可随时重新激活）。必须显式确认。
async fn post_deactivate_network_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(request): Json<ConfirmBody>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "禁用网络必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let id_for_lookup = id.clone();
    let catalog = tokio::task::spawn_blocking(move || store.deactivate_profile(&id))
        .await
        .map_err(|e| ApiError::Internal(format!("禁用网络任务失败: {e}")))?
        .map_err(ApiError::from)?;
    if let Ok(sys) = state.system_control() {
        let _ = sys.runtime_action(crate::system::RuntimeAction::Stop);
    }
    let profile_name = catalog
        .profiles
        .iter()
        .find(|p| p.id == id_for_lookup)
        .map(|p| p.name.as_str());
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        match profile_name {
            Some(name) => format!("已禁用网络配置「{name}」（档案保留，可重新激活）"),
            None => "已禁用当前网络配置".into(),
        },
        Some(serde_json::json!({ "profileId": id_for_lookup }).to_string()),
    );
    Ok(no_store(Json(catalog)))
}

/// 只生成配方差异；不写盘、不触发重启。
async fn preview_node_preset(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<NodePresetRequest>,
) -> Result<Json<PresetPreview>, ApiError> {
    authorize(&state, &headers, None)?;
    let store = state.config_store()?;
    let preview = tokio::task::spawn_blocking(move || store.preview_preset(&request.preset_id))
        .await
        .map_err(|e| ApiError::Internal(format!("配方预览任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(preview))
}

/// 快照并原子应用配方。必须显式确认并携带当前 revision。
///
/// 本接口**不会**自动重启节点；返回值明确告知 `requiresRestart`，由用户决定。
async fn apply_node_preset(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<NodePresetApplyRequest>,
) -> Result<Json<PresetApplyResult>, ApiError> {
    authorize(&state, &headers, None)?;
    let expected_revision = require_if_match(&headers)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "应用配方必须显式确认（confirm=true）".into(),
        ));
    }
    let store = state.config_store()?;
    let result = tokio::task::spawn_blocking(move || {
        store.apply_preset(&request.preset_id, &expected_revision)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("配方应用任务失败: {e}")))?
    .map_err(ApiError::from)?;
    // Phase B：配方应用属于「改了配置」，进事件时间线（含变更数与是否需重启）。
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!(
            "已应用配方「{}」（{} 项变更{}）",
            result.name,
            result.changes.len(),
            if result.requires_restart {
                "，需重启生效"
            } else {
                ""
            }
        ),
        Some(
            serde_json::json!({
                "presetId": result.preset_id,
                "revision": result.snapshot.revision,
                "requiresRestart": result.requires_restart,
            })
            .to_string(),
        ),
    );
    Ok(Json(result))
}

/// 执行一次全量网络体检并保存报告。
///
/// 只做本机检测；报告包含网络类型与地址等本机信息，**默认不上传云端**。
async fn run_doctor(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(_request): Json<DoctorRunRequest>,
) -> Result<Json<DoctorReport>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.doctor_backend()?;
    let report = tokio::task::spawn_blocking(move || backend.run())
        .await
        .map_err(|e| ApiError::Internal(format!("网络体检任务失败: {e}")))?
        .map_err(ApiError::from)?;
    // Phase B：体检完成进事件时间线（等级 + 评分，不含地址细节）。
    state.record_event(
        crate::events::EventKind::Doctor,
        if report.summary.error > 0 {
            crate::events::Severity::Warn
        } else {
            crate::events::Severity::Info
        },
        format!(
            "网络体检完成：{} 分（{} 项告警 / {} 项错误）",
            report.score, report.summary.warning, report.summary.error
        ),
        Some(
            serde_json::json!({
                "reportId": report.id,
                "score": report.score,
                "grade": report.grade,
            })
            .to_string(),
        ),
    );
    Ok(Json(report))
}

/// 最近一份体检报告；从未运行时返回 404。
async fn latest_doctor(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<DoctorReport>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.doctor_backend()?;
    let report = tokio::task::spawn_blocking(move || backend.latest())
        .await
        .map_err(|e| ApiError::Internal(format!("读取体检报告任务失败: {e}")))?
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::NotFound("还没有体检报告".into()))?;
    Ok(Json(report))
}

/// 历史体检报告（新→旧）。
#[derive(Debug, Deserialize)]
pub struct DoctorHistoryQuery {
    pub limit: Option<usize>,
}

async fn doctor_history(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<DoctorHistoryQuery>,
) -> Result<Json<DoctorHistory>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.doctor_backend()?;
    let limit = query.limit.unwrap_or(10).clamp(1, 20);
    let reports = tokio::task::spawn_blocking(move || backend.history(limit))
        .await
        .map_err(|e| ApiError::Internal(format!("读取体检历史任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(DoctorHistory { reports }))
}

/// 应用低风险修复并自动复测。必须显式确认。
async fn apply_doctor_fix(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DoctorFixRequest>,
) -> Result<Json<DoctorFixResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "一键修复必须显式确认（confirm=true）".into(),
        ));
    }
    let backend = state.doctor_backend()?;
    let result = tokio::task::spawn_blocking(move || backend.apply_fix(request))
        .await
        .map_err(|e| ApiError::Internal(format!("体检修复任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(result))
}

/// 一键应用全部低风险优化并自动复测。必须显式确认。
async fn optimize_doctor(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DoctorOptimizeRequest>,
) -> Result<Json<DoctorOptimizeResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "一键优化必须显式确认（confirm=true）".into(),
        ));
    }
    let backend = state.doctor_backend()?;
    let result = tokio::task::spawn_blocking(move || backend.optimize(request))
        .await
        .map_err(|e| ApiError::Internal(format!("体检一键优化任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(result))
}

/// 列出内置网络优化场景预设与用户自定义优化方案。
async fn get_doctor_profiles(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::doctor::OptimizationProfileCatalog>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.doctor_backend()?;
    let catalog = tokio::task::spawn_blocking(move || backend.list_profiles())
        .await
        .map_err(|e| ApiError::Internal(format!("读取优化场景方案失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(catalog))
}

/// 保存当前生效调优参数或导入的白名单方案为自定义场景方案。
async fn post_doctor_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<crate::doctor::OptimizationProfileSaveRequest>,
) -> Result<Json<crate::doctor::OptimizationProfile>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "保存优化场景方案必须显式确认（confirm=true）".into(),
        ));
    }
    let backend = state.doctor_backend()?;
    let saved = tokio::task::spawn_blocking(move || backend.save_profile(request))
        .await
        .map_err(|e| ApiError::Internal(format!("保存优化场景方案失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(saved))
}

/// 删除一条自定义优化方案（禁止删除内置预设）。
async fn delete_doctor_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<crate::doctor::OptimizationProfileCatalog>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state.doctor_backend()?;
    let catalog = tokio::task::spawn_blocking(move || backend.delete_profile(&id))
        .await
        .map_err(|e| ApiError::Internal(format!("删除优化场景方案失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(catalog))
}

/// 启用并执行一套内置或自定义优化方案，应用后自动复测并对比分数。
async fn apply_doctor_profile(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(request): Json<crate::doctor::OptimizationProfileApplyRequest>,
) -> Result<Json<crate::doctor::OptimizationProfileApplyResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "应用优化场景方案必须显式确认（confirm=true）".into(),
        ));
    }
    let backend = state.doctor_backend()?;
    let result = tokio::task::spawn_blocking(move || backend.apply_profile(&id, request))
        .await
        .map_err(|e| ApiError::Internal(format!("应用优化场景方案失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(result))
}

/// 系统页信息：版本、配置/数据/Token/日志路径与服务状态。
async fn get_system_info(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<SystemInfo>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.system_control()?;
    let info = tokio::task::spawn_blocking(move || control.system_info())
        .await
        .map_err(|e| ApiError::Internal(format!("系统信息任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(info))
}

/// 安装 / 卸载 / 启停系统服务。
async fn post_service_action(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ServiceActionRequest>,
) -> Result<Json<ServiceActionResult>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "系统服务控制必须显式确认（confirm=true）".into(),
        ));
    }
    let control = state.system_control()?;
    let result = tokio::task::spawn_blocking(move || control.service_action(request.action))
        .await
        .map_err(|e| ApiError::Internal(format!("系统服务任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(result))
}

/// 请求节点进程优雅退出（桌面端前台所有权专用）。
async fn post_system_shutdown(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.system_control()?;
    // 不在 spawn_blocking 里等待：实现只负责调度停机并立即返回。
    control.shutdown().map_err(ApiError::from)?;
    Ok(Json(serde_json::json!({ "accepted": true })))
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn get_logs(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<LogQuery>,
) -> Result<Json<LogTail>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.system_control()?;
    let limit = query.limit.unwrap_or(200).clamp(1, 2000);
    let tail = tokio::task::spawn_blocking(move || control.log_tail(limit))
        .await
        .map_err(|e| ApiError::Internal(format!("日志读取任务失败: {e}")))?
        .map_err(ApiError::from)?;
    Ok(Json(tail))
}

async fn get_log_level(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<LogLevelView>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.system_control()?;
    Ok(Json(control.log_level()))
}

async fn put_log_level(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(update): Json<LogLevelUpdate>,
) -> Result<Json<LogLevelView>, ApiError> {
    authorize(&state, &headers, None)?;
    if !update.confirm {
        return Err(ApiError::BadRequest(
            "切换日志级别必须显式确认（confirm=true）".into(),
        ));
    }
    let level = update.level.clone();
    let control = state.system_control()?;
    let view = tokio::task::spawn_blocking(move || control.set_log_level(&level))
        .await
        .map_err(|e| ApiError::Internal(format!("日志级别任务失败: {e}")))?
        .map_err(ApiError::from)?;
    if let Some(level) = &view.level {
        state.record_event(
            crate::events::EventKind::Config,
            crate::events::Severity::Info,
            format!("日志级别已切换：{level}"),
            None,
        );
    }
    Ok(Json(view))
}

/// 节点列表 + 拓扑数据。
async fn peers(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let peers = collect_peers(&state, None).await;
    Ok(Json(serde_json::json!({ "peers": peers })))
}

/// 聚合节点信息（从路由层的签名描述符 + **本机实测** + 流量导出）。
///
/// P2.7：`rtt_ms` / `loss_rate` 改为 `NodeView` 提供的**本机实测**值
/// （`Router::measured_rtt` / `measured_loss`），不再取对端描述符里声明的
/// 邻居测量（那是「对端怎么看我们」，方向相反）。`path_tier` 按下一跳推导。
async fn collect_peers(state: &ApiState, sample: Option<&TrafficSample>) -> Vec<PeerInfo> {
    let descriptors = state.view.descriptors().await;
    // ISS-P2-03 + T1：`tx_bps/rx_bps` 只在有真实速率时填写（bit/s，与 UI 契约一致）。
    // WS 调用方传入自己窗口的采样（`Some`），REST 调用方用共享采样点（`None`）。
    // 本机条目填总速率；在线对端若数据面已有逐对端计数则填真实逐对端速率，否则为 None。
    let owned_sample;
    let sample = match sample {
        Some(s) => s,
        None => {
            owned_sample = rest_traffic_sample(state);
            &owned_sample
        }
    };
    let (tx_rate, rx_rate) = sample.total;
    let self_id = state.view.node_id();
    // P1-1：设备名冲突判定 —— 与 DNS 记录生成**同源**（`alias_conflict_winner`），
    // 避免「界面说冲突」与「DNS 实际解析不到」两处口径漂移。
    // 名字按 `dns_name` 规则归一（有 alias 用 alias，否则 node_id 前 8 位）。
    let conflict_losers = {
        let network = state.view.network_name();
        let mut winners: std::collections::HashMap<String, mobihop_proto::NodeId> =
            std::collections::HashMap::new();
        for d in &descriptors {
            if d.virtual_ipv4.is_none() && d.virtual_ipv6.is_none() {
                continue;
            }
            let name = match d.alias.as_deref() {
                Some(a) if !a.is_empty() => format!("{a}.mesh.{network}"),
                _ => {
                    let id = d.node_id.to_string();
                    format!("{}.mesh.{network}", &id[..8.min(id.len())])
                }
            }
            .to_lowercase();
            let slot = winners.entry(name).or_insert(d.node_id);
            *slot = mobihop_routing::descriptor::alias_conflict_winner(*slot, d.node_id);
        }
        let mut losers = std::collections::HashSet::new();
        for d in &descriptors {
            if d.virtual_ipv4.is_none() && d.virtual_ipv6.is_none() {
                continue;
            }
            let name = match d.alias.as_deref() {
                Some(a) if !a.is_empty() => format!("{a}.mesh.{network}"),
                _ => {
                    let id = d.node_id.to_string();
                    format!("{}.mesh.{network}", &id[..8.min(id.len())])
                }
            }
            .to_lowercase();
            if winners.get(&name) != Some(&d.node_id) {
                losers.insert(d.node_id);
            }
        }
        losers
    };
    let local_v4_net = state.view.local_virtual_ipv4().or_else(|| {
        descriptors
            .iter()
            .find(|d| d.node_id == self_id)
            .and_then(|d| d.virtual_ipv4)
            .and_then(|ip| ipnet::Ipv4Net::new(ip, 24).ok())
    });
    // 数据面出口证据（**进程级**）：控制面 tier 与数据面事实必须同时成立才承认直连。
    //
    // 「档位=direct 但 82% 流量走中继」是真实机反复出现的现象（见
    // `mobihop-routing/src/router.rs` 的真机自记）：控制面只看选路结论，
    // 不知道帧到底从哪个口发出去。这里把 UDP 出口分账拉进控制面，
    // 让 `direct` 同时满足「控制面 tier=direct」**且**「近期确有直连出口」。
    let egress = state.view.direct_egress_evidence();
    let direct_contradicted = egress
        .as_ref()
        .is_some_and(|e| e.contradicts_direct(unix_ms_now(), DIRECT_EGRESS_FRESH_MS));
    let direct_egress_ratio = egress.as_ref().map(|e| e.direct_ratio()).unwrap_or(0.0);
    let last_direct_tx_at_ms = egress.as_ref().and_then(|e| e.last_direct_tx_at_ms);
    let mut out = Vec::new();
    for desc in descriptors {
        let is_self = desc.node_id == self_id;
        let subnet_mismatch = match (local_v4_net, desc.virtual_ipv4) {
            (Some(net), Some(peer_ip)) if !is_self => !net.contains(&peer_ip),
            _ => false,
        };
        // 覆盖感知的下一跳：与数据面 `route_decision` 同源（Path Manager 覆盖优先）。
        // 旧实现查纯 Dijkstra 表 ⇒ 覆盖生效时控制面报 direct、数据面锁在中继腿。
        let next = state.view.next_hop_effective(desc.node_id).await;
        let relayed_link = if is_self {
            false
        } else {
            state.view.is_relayed_link(desc.node_id).await
        };
        let online = if is_self {
            true
        } else {
            state.view.is_peer_online(desc.node_id).await
        };
        // 本机实测（非描述符声明值）。
        let rtt_ms = state.view.measured_rtt(desc.node_id).await;
        let loss_rate = state.view.measured_loss(desc.node_id).await;
        // D-P2-06：按「在线状态 + 实际链路是否为中继腿 + 转发下一跳」推导单对端路径层级，
        // 禁止在边缘房间 / 盲中继单腿 / 离线对端上误报 direct=true。
        //
        // 另加两条硬约束（拓扑标记必须与真实状态一致）：
        // ① 跨网段（L3 不通）绝不算直连 —— 控制面「下一跳即对端」只是 L2 选路
        //    结论，对端虚拟 IP 不在本机 TUN 网段时业务流量根本不通；
        // ② 控制面 tier=direct 还必须有**数据面直连出口**佐证，否则降级为
        //    `unknown`（真实档位不可判），绝不报 direct。
        let (direct, path_tier) = if is_self {
            let tier = match next {
                Some(n) if n == desc.node_id => "direct",
                Some(n) if state.view.is_relay_node(n) => "relay",
                Some(_) => "peer-relay",
                None => "unknown",
            };
            (next == Some(desc.node_id), Some(tier.to_string()))
        } else if !online {
            (false, Some("unknown".to_string()))
        } else if subnet_mismatch {
            // 跨网段：L3 不可达，无论控制面下一跳是不是它自己都算不上直连。
            (false, Some("unknown".to_string()))
        } else {
            match next {
                Some(n) if n == desc.node_id && !relayed_link => {
                    if direct_contradicted {
                        // 控制面说直连、数据面说近期根本没有直连出口 ⇒ 不可判。
                        (false, Some("unknown".to_string()))
                    } else {
                        (true, Some("direct".to_string()))
                    }
                }
                // relayed_link 只在「下一跳就是对端本人」时把单跳中继腿降级为 relay；
                // 若下一跳是第三方（多跳 peer-relay 回落），即便本机仍保留到 dst 的
                // RoomLink 备用腿，路径事实仍是经第三方的 peer-relay。
                Some(n) if n == desc.node_id => (false, Some("relay".to_string())),
                Some(n) if state.view.is_relay_node(n) => (false, Some("relay".to_string())),
                Some(_) => (false, Some("peer-relay".to_string())),
                None => (false, Some("unknown".to_string())),
            }
        };
        let agent_path_tier = if is_self {
            None
        } else {
            state.view.peer_agent_path_tier(desc.node_id)
        };
        // 直连模式标签：只对「判定为直连的远端」询问链路真实传输方式
        // （UDP/TCP/WSS + 地址族）；中继/离线/跨网段恒为 None，不虚构。
        let direct_mode = if direct && online && !is_self {
            state.view.peer_direct_mode(desc.node_id).await
        } else {
            None
        };
        let node_id = desc.node_id.to_string();
        let appearance = mobihop_routing::descriptor::decode_profile_appearance(desc.capabilities);
        out.push(PeerInfo {
            hostname: if is_self {
                // 本机展示名兜底：优先真实操作系统主机名，其次描述符里的设备名；
                // 不再拼成「网络名·node_id 前 8 位」这种让人误以为是乱码的字符串。
                state
                    .view
                    .local_hostname()
                    .filter(|name| !name.trim().is_empty())
                    .or_else(|| desc.alias.clone())
                    .unwrap_or_else(|| "本机设备".to_string())
            } else if let Some(alias) = desc.alias.as_deref().filter(|a| !a.is_empty()) {
                // 远端优先报真实设备名（描述符签名宣告的 alias）：
                // 旧实现恒填 `node-<id8>`，alias 只在单独字段里，任何只读
                // hostname 的消费端（旧客户端/CLI）都看不到真实设备名。
                alias.to_string()
            } else {
                format!("node-{}", &node_id[..8.min(node_id.len())])
            },
            node_id,
            // P3.2：描述符宣告的设备名（未宣告为 null）。
            alias: desc.alias.clone(),
            profile_icon: appearance.as_ref().map(|(icon, _)| icon.clone()),
            profile_color: appearance.as_ref().map(|(_, color)| color.clone()),
            alias_conflict: conflict_losers.contains(&desc.node_id),
            os_arch: if is_self {
                format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
            } else {
                // 远端系统由其签名描述符的能力位宣告（OS 位）；未宣告/老节点 → "unknown"。
                mobihop_routing::os_label_from_capabilities(desc.capabilities)
                    .unwrap_or("unknown")
                    .to_string()
            },
            virtual_ipv4: if is_self && !state.view.network_configured() {
                None
            } else {
                desc.virtual_ipv4.map(|a| a.to_string())
            },
            virtual_ipv6: if is_self && !state.view.network_configured() {
                None
            } else {
                desc.virtual_ipv6.map(|a| a.to_string())
            },
            subnet_mismatch,
            next_hop: next.map(|n| n.to_string()),
            direct,
            // 数据面出口证据（进程级）：与 `direct` 分列，前端据此展示
            // 「控制面说直连、实际有多少流量真的直连出去了」。
            direct_egress_ratio,
            last_direct_tx_at_ms,
            rtt_ms,
            loss_rate,
            path_tier,
            agent_path_tier,
            direct_mode,
            is_gateway: desc.capabilities & mobihop_routing::descriptor::CAP_SUBNET_GATEWAY != 0,
            agent_tools: Vec::new(),
            nat_type: if is_self {
                state.view.nat_type()
            } else {
                nat_type_from_profile(desc.nat_profile.as_ref())
            },
            up: online,
            // 本机自报全局速率；在线对端有逐对端计数时填真实速率，否则为 None（不编造）。
            tx_bps: if is_self {
                Some(tx_rate)
            } else if online {
                sample.per_peer.get(&desc.node_id).map(|(tx, _)| *tx)
            } else {
                None
            },
            rx_bps: if is_self {
                Some(rx_rate)
            } else if online {
                sample.per_peer.get(&desc.node_id).map(|(_, rx)| *rx)
            } else {
                None
            },
        });
    }
    out
}

/// 由对端签名描述符中的 `NatProfile` 推导与 `NatType::label()` 一致的展示标签。
///
/// 避免把本机 `state.view.nat_type()` 误贴到所有远端节点上；画像缺失或
/// `insufficient` 时返回 `None`（不编造）。
fn nat_type_from_profile(
    profile: Option<&mobihop_routing::descriptor::NatProfile>,
) -> Option<String> {
    let profile = profile?;
    if !profile.is_known() {
        return None;
    }
    let label = match profile.mapping.as_str() {
        "APDM" | "ADM" => "NAT4(Symmetric)",
        "EIM" => match profile.filtering.as_str() {
            "ip-change-honored" | "EIF" => "NAT1(FullCone)",
            "ip-change-blocked" | "ip-change-ignored" | "port-change-honored" | "ADF" => {
                "NAT2(Restricted)"
            }
            "port-change-blocked" | "server-ignored-change" | "not-probed" | "APDF" | "" => {
                "NAT3(PortRestricted)"
            }
            _ => "NAT3(PortRestricted)",
        },
        _ => return None,
    };
    Some(label.to_string())
}

/// 沙箱配置读取。
async fn get_sandbox(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<SandboxConfig>, ApiError> {
    authorize(&state, &headers, None)?;
    let store = state.config_store()?;
    Ok(Json(
        tokio::task::spawn_blocking(move || store.sandbox())
            .await
            .map_err(|_| ApiError::Internal("读取沙箱任务失败".into()))??,
    ))
}

/// 沙箱保存可选乐观锁参数（`?revision=` 或 `?expectedRevision=`；不传保持旧行为）。
#[derive(Debug, Deserialize)]
struct SandboxRevisionQuery {
    #[serde(default, alias = "expectedRevision")]
    revision: Option<String>,
}

/// 沙箱配置更新。
async fn put_sandbox(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(rev_q): Query<SandboxRevisionQuery>,
    Json(cfg): Json<SandboxConfig>,
) -> Result<Json<SandboxConfig>, ApiError> {
    authorize(&state, &headers, None)?;
    // 校验 mode 取值，避免非法值进入策略。
    for dir in &cfg.allowed_dirs {
        if dir.mode != "read-only" && dir.mode != "read-write" {
            return Err(ApiError::BadRequest(format!(
                "非法 mode: {}（应为 read-only / read-write）",
                dir.mode
            )));
        }
    }
    let store = state.config_store()?;
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            store.set_sandbox_with_revision(cfg, rev_q.revision.as_deref())
        })
        .await
        .map_err(|_| ApiError::Internal("保存沙箱任务失败".into()))??,
    ))
}

/// 全网 MCP 工具列表（H1 提供工具聚合；当前返回空列表 + 明确提示）。
async fn agent_tools(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let tools: Vec<AgentTool> = state
        .mcp_bridge
        .get()
        .map(|b| {
            b.federated_tools()
                .into_iter()
                .map(|t| {
                    let tool_name = t
                        .name
                        .strip_prefix(&format!("{}__", t.node_alias))
                        .unwrap_or(&t.name)
                        .to_string();
                    AgentTool {
                        node_alias: t.node_alias,
                        tool_name,
                        description: t.description,
                        permission: t.permission.as_str().to_string(),
                        input_schema: Some(t.input_schema),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let note = if state.mcp_bridge.get().is_some() {
        "智能体工具聚合由 MCP 桥接器提供（Harmony H1）"
    } else {
        "智能体工具聚合由 Harmony H1 提供（M7 阶段为空）"
    };
    Ok(Json(serde_json::json!({
        "tools": tools,
        "note": note,
    })))
}

/// MCP Streamable HTTP 入口（控制台接入）：委托给桥接器处理 JSON-RPC。
async fn agent_mcp(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    // 安全边界：MCP 端点可执行工具，必须与其它 `/api/v1/*` 一样先鉴权，
    // 再暴露桥接器是否接入（避免未鉴权请求探测节点内部集成状态）。
    if let Err(e) = authorize(&state, &headers, None) {
        return e.into_response();
    }
    let Some(bridge) = state.mcp_bridge.get() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "MCP 桥接器未接入（请用 mobihop mcp-bridge 启动）"
            })),
        )
            .into_response();
    };
    mobihop_agent::mcp_http::handle_authenticated_with_sessions(
        bridge.clone(),
        &headers,
        &body,
        &state.mcp_sessions,
    )
    .await
}

/// MCP 接入配置片段生成（支持原有 IDE 客户端及 Phase R-1 新增的 OpenCode / Codex / Gemini / Qwen）。
async fn mcp_config(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(q): Query<McpQuery>,
) -> Result<Json<McpConfig>, ApiError> {
    authorize(&state, &headers, None)?;
    let client = q.client.as_deref().unwrap_or("claude-code");
    if crate::mcp_clients::find_target(client).is_none() {
        return Err(ApiError::BadRequest(format!("未知客户端: {client}")));
    }
    let (args, note) = mcp_bridge_args(&state).map_err(ApiError::Conflict)?;
    let command = mcp_bridge_command().map_err(ApiError::Conflict)?;
    let (config, format) = crate::mcp_clients::render_snippet(client, &command, &args)
        .map_err(ApiError::BadRequest)?;
    Ok(Json(McpConfig {
        config,
        format: format.into(),
        note,
    }))
}

/// 校验并提取 MCP 桥接可执行文件路径（纯函数便于单测）。
///
/// 只接受文件主名为 `mobihop`（Windows 下 `mobihop.exe` 的 stem 即 `mobihop`）的可执行文件；
/// 若当前宿主不是 `mobihop` CLI（例如测试 harness、桌面壳或第三方嵌入进程），**失败关闭**，
/// 绝不把无 `mcp-bridge` 子命令的 exe 绝对路径写进用户客户端配置。
fn mcp_bridge_command_for_exe(exe: Option<std::path::PathBuf>) -> Result<String, String> {
    let path =
        exe.ok_or_else(|| "无法定位当前进程可执行文件路径，拒绝生成/注入 MCP 桥命令".to_string())?;
    let is_mobihop = path
        .file_stem()
        .map(|s| s.to_string_lossy().eq_ignore_ascii_case("mobihop"))
        .unwrap_or(false);
    if !is_mobihop {
        return Err(format!(
            "当前进程可执行文件（{}）不是 mobihop CLI（不支持 mcp-bridge 子命令），拒绝生成/注入 MCP 配置",
            path.display()
        ));
    }
    let text = path.display().to_string();
    if text.trim().is_empty() {
        return Err("mobihop 可执行文件路径为空，拒绝生成 MCP 配置".into());
    }
    Ok(text)
}

fn mcp_bridge_command() -> Result<String, String> {
    mcp_bridge_command_for_exe(std::env::current_exe().ok())
}

/// 生成 `mobihop mcp-bridge --config <path>` 参数列表（纯函数便于单测）。
///
/// `config_path` 缺失或为空时返回 `Err`：缺少 `--config` 的桥接进程没有数据面配置，
/// 注入客户端后只会产生一个无法工作的 MCP server。
fn mcp_bridge_args_for(
    config_path: Option<String>,
) -> Result<(Vec<String>, Option<String>), String> {
    let path = config_path
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            "无法定位节点配置文件（config_path 为空），拒绝生成/注入缺少 --config 的 MCP 桥（否则桥接进程无数据面）"
                .to_string()
        })?;
    Ok((
        vec!["mcp-bridge".to_string(), "--config".to_string(), path],
        None,
    ))
}

/// 生成 `mobihop mcp-bridge --config <path>` 参数列表与可选提示。
///
/// 片段与一键注入共用这一份（含失败关闭条件），保证「复制粘贴」与「自动写入」不会漂移。
fn mcp_bridge_args(state: &ApiState) -> Result<(Vec<String>, Option<String>), String> {
    let config_path = state
        .system
        .get()
        .and_then(|s| s.system_info().ok())
        .and_then(|info| info.config_path);
    mcp_bridge_args_for(config_path)
}

/// 解析用于 MCP 客户端发现/注入的用户主目录（优先取节点 `HostConfig.session_env` 的 `agent_home`）。
fn resolve_mcp_home(state: &ApiState) -> Option<std::path::PathBuf> {
    let host_home = state
        .host_runtime()
        .ok()
        .and_then(|host| mobihop_host::harness::resolved_home(host.config()));
    crate::mcp_clients::resolve_home_with_override(host_home)
}

/// H-9 + Phase R-1：`GET /api/v1/agent/mcp-clients` —— 发现本机 MCP 客户端配置（只读）。
async fn agent_mcp_client_discovery(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let Some(home) = resolve_mcp_home(&state) else {
        return Err(ApiError::Unavailable(
            "无法解析家目录（HOME / USERPROFILE 都未设置）".into(),
        ));
    };
    let detect_home = home.clone();
    let clients = tokio::task::spawn_blocking(move || crate::mcp_clients::detect(&detect_home))
        .await
        .map_err(|e| ApiError::Internal(format!("MCP 客户端探测任务失败: {e}")))?;
    Ok(Json(serde_json::json!({
        "home": home.display().to_string(),
        "clients": clients,
        "note": "只读发现：只读取各客户端的用户级配置文件，不写任何东西。\
                 一键注入只增改 MobiHop 对应条目，保留原有配置与注释，写前备份。",
    })))
}

/// H-9 + Phase R-1：`POST /api/v1/agent/mcp-clients/{client}/inject` —— 一键注入（必须显式确认）。
async fn agent_mcp_client_inject(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(client): AxumPath<String>,
    Json(req): Json<crate::mcp_clients::InjectRequest>,
) -> Result<Json<crate::mcp_clients::InjectOutcome>, ApiError> {
    authorize(&state, &headers, None)?;
    if !req.confirm {
        return Err(ApiError::BadRequest(
            "写入客户端配置文件必须显式确认（confirm=true）".into(),
        ));
    }
    let Some(home) = resolve_mcp_home(&state) else {
        return Err(ApiError::Unavailable(
            "无法解析家目录（HOME / USERPROFILE 都未设置）".into(),
        ));
    };
    // 先校验客户端合法性（未知/不可注入返回 400），再校验桥命令与 --config 是否具备（否则 409）。
    let target = crate::mcp_clients::find_target(&client)
        .ok_or_else(|| ApiError::BadRequest(format!("未知客户端：{client}")))?;
    if !target.injectable {
        return Err(ApiError::BadRequest(format!(
            "{} 的配置路径不固定，不支持一键注入，请手动粘贴片段",
            target.label
        )));
    }
    let (args, _note) = mcp_bridge_args(&state).map_err(ApiError::Conflict)?;
    let entry = serde_json::json!({
        "command": mcp_bridge_command().map_err(ApiError::Conflict)?,
        "args": args,
    });
    let outcome =
        tokio::task::spawn_blocking(move || crate::mcp_clients::inject(&home, &client, &entry))
            .await
            .map_err(|e| ApiError::Internal(format!("MCP 配置注入任务失败: {e}")))?
            .map_err(ApiError::BadRequest)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Warn,
        format!(
            "已写入 MCP 客户端配置：{}（{}）",
            outcome.path, outcome.outcome
        ),
        None,
    );
    Ok(Json(outcome))
}

/// H-9 + Phase 6：`DELETE /api/v1/agent/mcp-clients/{client}/entry` —— 移除注入条目（必须显式确认）。
async fn agent_mcp_client_remove(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(client): AxumPath<String>,
    Json(req): Json<crate::mcp_clients::InjectRequest>,
) -> Result<Json<crate::mcp_clients::InjectOutcome>, ApiError> {
    authorize(&state, &headers, None)?;
    if !req.confirm {
        return Err(ApiError::BadRequest(
            "修改客户端配置文件必须显式确认（confirm=true）".into(),
        ));
    }
    let Some(home) = resolve_mcp_home(&state) else {
        return Err(ApiError::Unavailable(
            "无法解析家目录（HOME / USERPROFILE 都未设置）".into(),
        ));
    };
    let outcome = tokio::task::spawn_blocking(move || crate::mcp_clients::remove(&home, &client))
        .await
        .map_err(|e| ApiError::Internal(format!("MCP 配置移除任务失败: {e}")))?
        .map_err(ApiError::BadRequest)?;
    if outcome.outcome == "removed" {
        state.record_event(
            crate::events::EventKind::Config,
            crate::events::Severity::Warn,
            format!("已移除 MCP 客户端配置：{}", outcome.path),
            None,
        );
    }
    Ok(Json(outcome))
}

/// MCP 客户端查询参数。
#[derive(Debug, Deserialize)]
pub struct McpQuery {
    pub client: Option<String>,
}

/// E-5：`GET /api/v1/agent/authorization-policy` —— 当前生效的授权策略。
///
/// 未启用策略（没有 `agent-policy.json`）时**不再 503**：返回 `enabled: false` +
/// 一份**起始策略**（默认拒绝、无规则）+ `creatable: true`，让控制台能创建第一份策略。
/// 起始策略只是编辑起点，**不代表已生效**（界面必须如实标注）。
async fn get_authorization_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.approvals.get();
    let policy = control.and_then(|control| control.policy());
    let enabled = control
        .map(|c| c.policy_enforced())
        .unwrap_or(policy.is_some());
    let policy_path = state
        .agent_policy_path
        .get()
        .map(|p| p.display().to_string());
    Ok(Json(serde_json::json!({
        "enabled": enabled,
        "policy": policy.clone().unwrap_or_else(|| {
            mobihop_agent::authorization::AuthorizationPolicy::default()
        }),
        "creatable": policy.is_none() && policy_path.is_some(),
        "policyPath": policy_path,
        // 挂载了 ApprovalControl 的节点保存即热生效；仅未挂载控制后端的纯写盘 fallback 需重启。
        "restartRequired": if control.is_some() { false } else { policy.is_none() },
    })))
}

/// E-5：`PUT /api/v1/agent/authorization-policy` —— 写入并**热加载**授权策略。
///
/// - 已挂载 `ApprovalControl`（真实节点常驻挂载）：统一走 `control.update_policy` 原子写盘 +
///   热替换并开启策略执行，立即生效（`restartRequired: false`），不重复手写策略文件。
/// - 未挂载 `ApprovalControl`（仅配置路径的测试/极简环境）：fallback 只写盘并返回
///   `restartRequired: true`。必须显式 `confirm`。
async fn put_authorization_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<crate::approvals::AuthorizationPolicyUpdate>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    if !req.confirm {
        return Err(ApiError::BadRequest(
            "写入授权策略必须显式确认（confirm=true）".into(),
        ));
    }
    req.policy
        .validate()
        .map_err(|e| ApiError::BadRequest(format!("授权策略非法：{e}")))?;

    let Some(control) = state.approvals.get() else {
        // 首份策略：只写盘 + 明确要求重启。
        let path = state.agent_policy_path.get().ok_or_else(|| {
            ApiError::Unavailable("当前节点未暴露授权策略路径，无法创建首份策略".into())
        })?;
        write_policy_file(path, &req.policy)?;
        state.record_event(
            crate::events::EventKind::Config,
            crate::events::Severity::Warn,
            format!(
                "已写入首份授权策略（{} 条规则）：重启节点后生效",
                req.policy.rules.len()
            ),
            None,
        );
        return Ok(Json(serde_json::json!({
            "ok": true,
            "policy": req.policy,
            "created": true,
            "restartRequired": true,
            "policyPath": path.display().to_string(),
        })));
    };

    // 首次创建判定：已配置文件路径且磁盘尚不存在、同时策略尚未启用；
    // 未挂 policy_path 的纯热替换后端保持 `created=false`。
    let created = !control.policy_enforced()
        && state
            .agent_policy_path
            .get()
            .is_some_and(|path| !path.exists());
    let policy = control.update_policy(req.policy).map_err(|e| match e {
        crate::approvals::ApprovalError::NotFound(m) => ApiError::NotFound(m),
        crate::approvals::ApprovalError::Conflict(m) => ApiError::Conflict(m),
        crate::approvals::ApprovalError::Invalid(m) => ApiError::BadRequest(m),
    })?;
    state.record_event(
        crate::events::EventKind::Agent,
        crate::events::Severity::Warn,
        format!(
            "授权策略已热更新（{} 条规则，版本 {}）",
            policy.rules.len(),
            policy.version
        ),
        None,
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "policy": policy,
        "created": created,
        "restartRequired": false,
    })))
}

/// 原子写入策略文件（父目录自动创建；已有文件先备份；0600 + fsync + 目录同步）。
fn write_policy_file(
    path: &std::path::Path,
    policy: &mobihop_agent::authorization::AuthorizationPolicy,
) -> Result<(), ApiError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ApiError::Internal(format!("创建策略目录失败：{e}")))?;
    }
    if path.exists() {
        // 覆盖前留一份备份（例如文件损坏导致运行时未启用时，用户正在修它）。
        let backup = path.with_extension("json.bak");
        let _ = std::fs::copy(path, backup);
    }
    let mut text = serde_json::to_string_pretty(policy)
        .map_err(|e| ApiError::Internal(format!("序列化策略失败：{e}")))?;
    text.push('\n');
    crate::fsutil::atomic_write(path, text.as_bytes())
        .map_err(|e| ApiError::Internal(format!("写入策略文件失败：{e}")))?;
    Ok(())
}

/// F-2：`POST /api/v1/agent/authorization-policy/simulate` —— 授权策略**只读模拟**。
///
/// 回答「这条调用会怎么判、命中了哪条规则」：与运行时同一套匹配函数，
/// 不改计数、不写配置、不产生审批记录。未启用策略时如实说明按白名单口径裁决。
async fn simulate_authorization_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<crate::agent_sim::AgentPolicySimRequest>,
) -> Result<Json<crate::agent_sim::AgentPolicySimResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let policy = state.approvals.get().and_then(|control| control.policy());
    crate::agent_sim::simulate_request(policy.as_ref(), &req)
        .map(Json)
        .map_err(ApiError::BadRequest)
}

/// F-6：`GET /api/v1/agent/stats?window=1h|24h|7d` —— 工具使用统计（只读）。
///
/// 数据源是审计 JSONL（内存环只有 512 条，统计必须读文件；上限 5000 行并如实标注）。
async fn agent_stats(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<StatsQuery>,
) -> Result<Json<crate::agent_stats::AgentStats>, ApiError> {
    authorize(&state, &headers, None)?;
    let window =
        crate::agent_stats::StatsWindow::parse(&query.window.unwrap_or_else(|| "24h".into()))
            .ok_or_else(|| ApiError::BadRequest("window 必须是 1h / 24h / 7d".into()))?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let (entries, skipped) = read_audit_tail(&state);
    Ok(Json(crate::agent_stats::build_stats(
        &entries, skipped, window, now_ms,
    )))
}

/// F-4：`GET /api/v1/agent/calls/{call_id}?remote=<节点>` —— 调用时间线（只读）。
///
/// 本机按 callId 聚合审计条目；给了 `remote` 就通过只读 `audit/call` 取被调方同
/// callId 的步骤（只含时间 / 工具 / 结果 / 耗时），失败时如实带 `remoteError`。
async fn agent_call_timeline(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(call_id): AxumPath<String>,
    Query(query): Query<CallQuery>,
) -> Result<Json<crate::agent_stats::CallTimeline>, ApiError> {
    authorize(&state, &headers, None)?;
    let call_id = call_id.trim().to_string();
    if call_id.is_empty() {
        return Err(ApiError::BadRequest("callId 不能为空".into()));
    }
    let (entries, _skipped) = read_audit_tail(&state);
    let mut steps = crate::agent_stats::local_steps(&entries, &call_id);
    let mut remote_included = false;
    let mut remote_error = None;
    if let Some(target) = query
        .remote
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        match state.agent_control.get() {
            Some(control) => {
                // 跨机任务远端 request_id 常带 `mh-task-` 前缀（`remote_request_id`），而调用方
                // 传入的可能是任务原始 id 或完整 `mh-task-...`：先查原值，空或失败时查备选形式。
                let alt_id = call_id
                    .strip_prefix("mh-task-")
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("mh-task-{call_id}"));
                let first = control.remote_call_audit(target, &call_id).await;
                let need_alt = match &first {
                    Ok(items) => items.is_empty(),
                    Err(_) => true,
                };
                let second = if need_alt && alt_id != call_id {
                    control.remote_call_audit(target, &alt_id).await.ok()
                } else {
                    None
                };
                match first {
                    Ok(mut items) => {
                        if let Some(extra) = second {
                            items.extend(extra);
                        }
                        let (node_id, alias) =
                            resolve_target_identity(control.as_ref(), target).await;
                        steps.extend(crate::agent_stats::remote_steps(&items, &node_id, &alias));
                        remote_included = true;
                    }
                    Err(error) => {
                        if let Some(items) = second {
                            let (node_id, alias) =
                                resolve_target_identity(control.as_ref(), target).await;
                            steps
                                .extend(crate::agent_stats::remote_steps(&items, &node_id, &alias));
                            remote_included = true;
                        } else {
                            remote_error = Some(error.to_string());
                        }
                    }
                }
            }
            None => remote_error = Some("本节点未接入调度后端，无法取回跨机步骤".into()),
        }
    }
    steps.sort_by_key(|step| step.at_ms);
    let mut seen_steps = std::collections::HashSet::new();
    steps.retain(|step| {
        seen_steps.insert((
            step.at_ms,
            step.node_id.clone(),
            step.role.clone(),
            step.tool.clone(),
            step.outcome.clone(),
            step.duration_ms,
        ))
    });
    Ok(Json(crate::agent_stats::CallTimeline {
        call_id,
        steps,
        remote_included,
        remote_error,
        note: crate::agent_stats::TIMELINE_NOTE.into(),
    }))
}

/// 读审计文件尾部（桥接器优先；没有桥接器时回退到调度器内存环）。
fn read_audit_tail(state: &ApiState) -> (Vec<mobihop_agent::audit::AuditEntry>, usize) {
    if let Some(bridge) = state.mcp_bridge.get() {
        let (entries, skipped) = bridge
            .audit_log()
            .read_tail(crate::agent_stats::AUDIT_READ_LIMIT);
        return (entries, skipped);
    }
    // 没有桥接器：只能用调度器的内存环（没有文件可读），skipped 记 0。
    let entries = state
        .agent_control
        .get()
        .map(|control| {
            control
                .recent_audit(crate::agent_stats::AUDIT_READ_LIMIT)
                .into_iter()
                .map(|view| mobihop_agent::audit::AuditEntry {
                    at_ms: view.at_ms,
                    caller_node_id: view.caller_node_id.clone().unwrap_or_default(),
                    caller_alias: view.node_alias.clone(),
                    tool_name: view.tool_name.clone(),
                    args_summary: view.summary.clone(),
                    outcome: view.outcome.clone(),
                    reason: view.reason.clone(),
                    call_id: view.call_id.clone(),
                    session_id: view.session_id.clone(),
                    principal: None,
                    duration_ms: view.duration_ms,
                    seq: 0,
                    prev_hash: String::new(),
                    hash: String::new(),
                })
                .collect()
        })
        .unwrap_or_default();
    (entries, 0)
}

/// 目标设备的 `(nodeId, alias)`（用于给跨机步骤贴标签；查不到就用原样 target）。
async fn resolve_target_identity(
    control: &dyn crate::agent::AgentControl,
    target: &str,
) -> (String, String) {
    match control.inventory().await {
        Ok(inventory) => {
            let device = inventory
                .devices
                .into_iter()
                .find(|d| d.node_id == target || d.alias.as_deref() == Some(target));
            match device {
                Some(device) => (
                    device.node_id,
                    device.alias.unwrap_or_else(|| target.to_string()),
                ),
                None => (target.to_string(), target.to_string()),
            }
        }
        Err(_) => (target.to_string(), target.to_string()),
    }
}

/// F-6：统计查询参数。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsQuery {
    #[serde(default)]
    pub window: Option<String>,
}

/// F-4：时间线查询参数。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallQuery {
    /// 目标设备（别名或 NodeId）；给了才尝试取回跨机步骤。
    #[serde(default)]
    pub remote: Option<String>,
}

/// F-1：`GET /api/v1/agent/health` ——智能体协同一键体检（只读）。
async fn agent_health(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::agent_health::AgentHealthReport>, ApiError> {
    authorize(&state, &headers, None)?;
    let backend = state
        .agent_health
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("当前节点未接入智能体协同体检后端".into()))?;
    backend.diagnose().await.map(Json).map_err(ApiError::from)
}

/// G-5：`GET /api/v1/agent/mcp/clients` —— 已连接的 MCP 客户端（只读观测）。
async fn agent_mcp_clients(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let clients = state
        .mcp_bridge
        .get()
        .map(|bridge| bridge.client_sessions())
        .unwrap_or_default();
    Ok(Json(serde_json::json!({
        "clients": clients,
        "note": "只读观测：按会话键统计客户端活动（HTTP 用 mcp-session-id，stdio 只有一个客户端，\
                 控制台单次调用记为 control-api）。不含任何令牌或参数内容。",
    })))
}

/// 审计日志读取（`GET /api/v1/agent/audit`）。
/// `POST /api/v1/acl/simulate`（Phase D / N6）。
///
/// 用**本机已安装**的 ACL 做一次只读裁决：回答「这条流量会不会被拦、被哪条规则拦」。
/// 未安装策略时如实返回 `installed=false`（数据面直通），不伪造规则。
async fn acl_simulate(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<AclSimRequest>,
) -> Result<Json<AclSimResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let acl = state.acl_simulator.get().and_then(|s| s.acl());
    let self_id = state.view.node_id();
    acl_sim::simulate_request(acl.as_ref(), &req, self_id)
        .map(Json)
        .map_err(ApiError::BadRequest)
}

/// `GET /api/v1/acl/local`（Phase 2）：当前数据面 ACL + 本机是否可写。
async fn acl_local_get(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<LocalAclView>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state
        .acl_control
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("当前节点未启用本机 ACL 管理后端".into()))?;
    Ok(Json(control.view()))
}

/// `PUT /api/v1/acl/local`（Phase 2）：纯 P2P 模式下签发并热安装本机 ACL。
async fn acl_local_put(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LocalAclUpdateRequest>,
) -> Result<Json<LocalAclView>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state
        .acl_control
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("当前节点未启用本机 ACL 管理后端".into()))?;
    let view = control
        .update_local(req)
        .await
        .map_err(classify_acl_control_error)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!(
            "本机 ACL 已更新（version={}）",
            view.version.unwrap_or_default()
        ),
        None,
    );
    Ok(Json(view))
}

/// `DELETE /api/v1/acl/local`（Phase 2）：纯 P2P 模式下移除本机 ACL（恢复直通）。
async fn acl_local_delete(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<LocalAclView>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state
        .acl_control
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("当前节点未启用本机 ACL 管理后端".into()))?;
    let view = control
        .clear_local()
        .await
        .map_err(classify_acl_control_error)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Warn,
        "本机 ACL 已移除：数据面恢复直通".to_string(),
        None,
    );
    Ok(Json(view))
}

/// `GET /api/v1/trust`（Phase 2）：当前组网信任模式与迁移/白名单状态。
async fn trust_get(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<TrustView>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state
        .trust_control
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("当前节点未启用组网信任模式控制".into()))?;
    Ok(Json(control.view()))
}

/// `PUT /api/v1/trust`（Phase 2）：热切换三档信任模式并持久化配置。
async fn trust_put(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<TrustUpdateRequest>,
) -> Result<Json<TrustView>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state
        .trust_control
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("当前节点未启用组网信任模式控制".into()))?;
    let view = control
        .update(req)
        .await
        .map_err(classify_trust_control_error)?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("组网信任模式已热切换为 {}（{}）", view.mode, view.label),
        None,
    );
    Ok(Json(view))
}

fn classify_trust_control_error(msg: String) -> ApiError {
    if msg.contains("不存在") || msg.contains("不支持") {
        ApiError::BadRequest(msg)
    } else {
        ApiError::Conflict(msg)
    }
}

fn classify_acl_control_error(msg: String) -> ApiError {
    if msg.contains("只读") || msg.contains("控制面") {
        ApiError::Conflict(msg)
    } else {
        ApiError::BadRequest(msg)
    }
}

/// 审批列表的查询参数。
#[derive(Debug, Default, Deserialize)]
struct ApprovalQuery {
    limit: Option<usize>,
}

/// `GET /api/v1/agent/approvals`（Phase D / P5.1b）。
async fn agent_approvals(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<ApprovalQuery>,
) -> Result<Json<ApprovalList>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.approval_control()?;
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    Ok(Json(control.approvals(limit)))
}

/// `POST /api/v1/agent/approvals/{id}`：批准 / 拒绝一条挂起审批。
///
/// 决定会写事件（`agent` 类别）作为审计线索；批准只放行**一次**相同调用。
async fn decide_agent_approval(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> Result<Json<ApprovalView>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.approval_control()?;
    let by = req
        .by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local-console");
    let view = control
        .decide_with_lease(&id, req.approve, by, req.lease_ms)
        .map_err(|e| match e {
            ApprovalError::NotFound(m) => ApiError::NotFound(m),
            ApprovalError::Conflict(m) => ApiError::Conflict(m),
            ApprovalError::Invalid(m) => ApiError::BadRequest(m),
        })?;
    state.record_event(
        crate::events::EventKind::Agent,
        crate::events::Severity::Info,
        format!(
            "审批 {} 已{}（由 {by}）",
            view.id,
            if req.approve { "批准" } else { "拒绝" }
        ),
        Some(
            serde_json::json!({
                "approvalId": view.id,
                "target": view.target,
                "action": view.action,
                "callerAgent": view.caller_agent,
                "state": view.state,
                "leaseMs": req.lease_ms,
            })
            .to_string(),
        ),
    );
    Ok(Json(view))
}

/// `GET /api/v1/agent/approvals/leases`：列出当前有效的时效租约。
async fn agent_approval_leases(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<ApprovalLeaseList>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.approval_control()?;
    Ok(Json(ApprovalLeaseList {
        leases: control.leases(),
        note: "租约在有效期内对匹配的来源设备/智能体/目标/动作免重审；可随时撤销。".into(),
    }))
}

/// `DELETE /api/v1/agent/approvals/leases/{id}`：撤销一份租约。
async fn revoke_agent_approval_lease(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.approval_control()?;
    let removed = control.revoke_lease(&id).map_err(|e| match e {
        ApprovalError::NotFound(m) => ApiError::NotFound(m),
        ApprovalError::Conflict(m) => ApiError::Conflict(m),
        ApprovalError::Invalid(m) => ApiError::BadRequest(m),
    })?;
    if !removed {
        return Err(ApiError::NotFound(format!("找不到租约 {id}")));
    }
    state.record_event(
        crate::events::EventKind::Agent,
        crate::events::Severity::Info,
        format!("审批租约 {id} 已撤销"),
        Some(serde_json::json!({ "leaseId": id }).to_string()),
    );
    Ok(Json(serde_json::json!({ "id": id, "revoked": true })))
}

/// Phase 4：校验当前审计 JSONL 的 SHA-256 哈希链。
async fn agent_audit_verify(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<mobihop_agent::audit::AuditChainReport>, ApiError> {
    authorize(&state, &headers, None)?;
    let log = state
        .audit_log()
        .ok_or_else(|| ApiError::Unavailable("当前节点未挂载智能体审计日志".into()))?;
    // verify 会同步读取并逐行哈希整个 JSONL 文件，放到阻塞线程池避免卡住 Tokio worker。
    tokio::task::spawn_blocking(move || log.verify())
        .await
        .map_err(|e| ApiError::Internal(format!("校验审计哈希链任务失败: {e}")))?
        .map(Json)
        .map_err(|e| ApiError::Internal(format!("校验审计哈希链失败: {e}")))
}

/// Phase 4：校验哈希链后用节点身份私钥签名导出审计包。
async fn agent_audit_export(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::audit_control::AuditExportBundle>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state
        .audit_export
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("当前节点未启用审计签名导出".into()))?;
    control.export_signed().await.map(Json).map_err(|e| {
        // 注：节点侧 export_signed 内部已用 spawn_blocking 做文件读取/验链/签名。
        // 这里只负责把错误如实分类为合适的 HTTP 状态码：
        // 哈希链断裂/日志为空/编码非法 → 409 Conflict；审计文件不存在 → 404；I/O 故障 → 500。
        if e.contains("读取审计日志失败") {
            if e.contains("NotFound")
                || e.contains("找不到")
                || e.contains("os error 2")
                || e.contains("os error 3")
            {
                ApiError::NotFound(e)
            } else {
                ApiError::Internal(e)
            }
        } else if e.contains("任务失败") || e.contains("写出") || e.contains("写入") {
            ApiError::Internal(e)
        } else {
            ApiError::Conflict(e)
        }
    })
}

async fn agent_audit(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    // P6.1：桥接器存在时读真实 AuditLog（含刚执行的远端/本地工具调用）；
    // 仅测试或未接入桥接时才回退到旧的进程内存列表。
    let entries = match state.mcp_bridge.get() {
        // 桥接审计字段名（callerAlias/argsSummary）与控制台契约
        // （nodeAlias/summary）不同，这里显式映射，避免前端表格丢行。
        Some(bridge) => serde_json::Value::Array(
            bridge
                .recent_audit(500)
                .into_iter()
                .map(|entry| {
                    serde_json::json!({
                        "atMs": entry.at_ms,
                        "callerNodeId": entry.caller_node_id,
                        "nodeAlias": entry.caller_alias,
                        "toolName": entry.tool_name,
                        "summary": entry.args_summary,
                        "outcome": entry.outcome,
                        "reason": entry.reason,
                        "callId": entry.call_id,
                        "sessionId": entry.session_id,
                        "durationMs": entry.duration_ms,
                        "principal": entry.principal,
                    })
                })
                .collect(),
        ),
        // 迭代 4：没有 MCP 桥接时（普通 `up`），从调度器读取真实审计，
        // 而不是回退到永远为空的进程内存列表。
        None => match state.agent_control.get() {
            Some(control) => serde_json::to_value(control.recent_audit(200)).unwrap_or_default(),
            None => serde_json::to_value(
                state
                    .audit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            )
            .unwrap_or_default(),
        },
    };
    Ok(Json(serde_json::json!({ "entries": entries })))
}

///智能体设备与工具目录（`GET /api/v1/agent/inventory`）。
///
/// 只读：GUI 与 WebUI 共用；可调用判定与原因由节点侧计算。
async fn agent_inventory(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<AgentInventory>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.agent_control()?;
    let inventory = control.inventory().await.map_err(ApiError::from)?;
    Ok(Json(inventory))
}

/// 读取智能体调度策略（`GET /api/v1/agent/policies`）。
async fn get_agent_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<AgentPolicy>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.agent_control()?;
    Ok(Json(control.policy()))
}

/// 更新调度策略（`PUT /api/v1/agent/policies`）。必须显式确认，并校验范围。
async fn put_agent_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(update): Json<AgentPolicyUpdate>,
) -> Result<Json<AgentPolicy>, ApiError> {
    authorize(&state, &headers, None)?;
    if !update.confirm {
        return Err(ApiError::BadRequest(
            "更新调度策略必须显式确认（confirm=true）".into(),
        ));
    }
    crate::agent::validate_policy(&update.policy).map_err(ApiError::BadRequest)?;
    let control = state.agent_control()?;
    let saved = control
        .update_policy(update.policy)
        .map_err(ApiError::from)?;
    Ok(Json(saved))
}

/// 任务列表（`GET /api/v1/agent/tasks?limit=`）。
async fn agent_tasks(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<AgentTaskQuery>,
) -> Result<Json<AgentTaskList>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state.agent_control()?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    Ok(Json(control.tasks(limit).map_err(ApiError::from)?))
}

/// `GET /api/v1/agent/tasks` 的查询参数。
#[derive(Debug, Deserialize)]
pub struct AgentTaskQuery {
    pub limit: Option<usize>,
}

/// 创建任务（`POST /api/v1/agent/tasks`）。必须显式确认，只能调用已注册工具。
async fn post_agent_task(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<AgentTaskRequest>,
) -> Result<Json<AgentTask>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "创建远程任务必须显式确认（confirm=true）".into(),
        ));
    }
    let control = state.agent_control()?;
    let task = control.create_task(request).await.map_err(ApiError::from)?;
    Ok(Json(task))
}

/// 任务动作：审批 / 拒绝 / 取消（`POST /api/v1/agent/tasks/{id}/{action}`）。
///
/// 注意：`cancel` 也要求 `confirm=true`；`approve` / `deny` 同样是显式动作。
async fn post_agent_task_action(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath((id, action)): AxumPath<(String, String)>,
    Json(request): Json<AgentTaskActionRequest>,
) -> Result<Json<AgentTask>, ApiError> {
    authorize(&state, &headers, None)?;
    if !request.confirm {
        return Err(ApiError::BadRequest(
            "任务动作必须显式确认（confirm=true）".into(),
        ));
    }
    let action = match action.as_str() {
        "approve" => AgentTaskAction::Approve,
        "deny" => AgentTaskAction::Deny,
        "cancel" => AgentTaskAction::Cancel,
        other => {
            return Err(ApiError::BadRequest(format!(
                "未知任务动作: {other}（应为 approve / deny / cancel）"
            )))
        }
    };
    let control = state.agent_control()?;
    let task = control
        .task_action(&id, action, request.expected_state)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(task))
}

/// E-2：向目标节点申请会话接管令牌（`POST /api/v1/agent/remote-token`）。
///
/// 目标节点可以按授权策略要求人工审批：挂起时返回 409 并带审批 id，
/// 用户在**目标节点**控制台批准后重试一次即可。
async fn agent_remote_token(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<crate::agent::RemoteTokenRequest>,
) -> Result<Json<crate::agent::RemoteTokenView>, ApiError> {
    authorize(&state, &headers, None)?;
    if !req.confirm {
        return Err(ApiError::BadRequest(
            "签发跨设备令牌必须显式确认（confirm=true）".into(),
        ));
    }
    if req.session_id.trim().is_empty() {
        return Err(ApiError::BadRequest("sessionId 不能为空".into()));
    }
    let control = state.agent_control()?;
    let view = control
        .request_remote_token(req.target.trim(), req.session_id.trim(), &req.permissions)
        .await
        .map_err(ApiError::from)?;
    state.record_event(
        crate::events::EventKind::Agent,
        crate::events::Severity::Warn,
        format!(
            "已向 {} 申请会话 {} 的接管令牌",
            req.target, view.session_id
        ),
        None,
    );
    Ok(Json(view))
}

/// 一键熔断正在执行的远程任务（`POST /api/v1/agent/fuse`）。
///
/// 已接入调度后端时取消所有排队 / 待审批 / 执行中的任务；否则如实返回 `aborted: 0`。
async fn agent_fuse(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<FuseResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    // 本地熔断（取消排队/待审批/执行任务）是本地同步操作，必须先立即生效；
    // 若先 await 远端 abort_remote_calls，远端卡顿会拖延本机止损。
    let local_fuse = state.agent_control.get().map(|control| control.fuse());
    let mcp_calls_aborted = match state.mcp_bridge.get() {
        Some(bridge) => bridge.abort_remote_calls().await,
        None => 0,
    };
    if let Some(result) = local_fuse {
        let result = result.map_err(ApiError::from)?;
        let guard = state.aborted_tasks.lock();
        if let Ok(mut aborted) = guard {
            *aborted = result.aborted;
        }
        return Ok(Json(FuseResponse {
            ok: result.ok,
            aborted: result.aborted,
            mcp_calls_aborted,
        }));
    }
    let aborted = *state
        .aborted_tasks
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Ok(Json(FuseResponse {
        ok: true,
        aborted,
        mcp_calls_aborted,
    }))
}

/// 传输策略快照（`GET /api/v1/transport/policy`）。
///
/// 只读：阈值（含“是否默认”）、生效代次、每个邻居的档位 / 原因 / 实测丢包与 RTT。
async fn get_transport_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<TransportPolicySnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    Ok(Json(state.policy().snapshot()))
}

/// 传输策略调参（`PUT /api/v1/transport/policy`）。
///
/// 护栏：整体校验（好阈值必须优于差阈值、窗口数/冷却下界）、代次自增
/// （节点据此强制冷却一次），非法输入返回 400 并带原因。
async fn put_transport_policy(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(update): Json<TransportPolicyUpdate>,
) -> Result<Json<TransportPolicySnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    let policy = state.policy();
    policy
        .update(update.thresholds, update.reset)
        .map_err(ApiError::BadRequest)?;
    Ok(Json(policy.snapshot()))
}

/// 传输协议开关读取（`GET /api/v1/transport`）。
async fn get_transport(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<TransportConfig>, ApiError> {
    authorize(&state, &headers, None)?;
    Ok(Json(state.view.transport_config()))
}

/// 传输协议开关更新（`PUT /api/v1/transport`）。
async fn put_transport(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(_cfg): Json<TransportConfig>,
) -> Result<Json<TransportConfig>, ApiError> {
    authorize(&state, &headers, None)?;
    Err(ApiError::BadRequest(
        "不支持全局传输开关；UDP 是基础通道，QUIC 未实现，WSS 按邻居或监听端点配置".into(),
    ))
}

/// STUN 穿透探测（`POST /api/v1/stun/probe`）。
///
/// 响应属于本次请求，不读上次的缓存。缺少真实运行时返回 503。
async fn stun_probe(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<StunProbeResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let control = state
        .stun_control
        .get()
        .ok_or_else(|| ApiError::Unavailable("节点没有装配 STUN 探测运行时".into()))?;
    Ok(Json(control.probe().await?))
}

/// 手工添加路由的前缀校验：禁止 `/0` 与多播/未指定网段，避免抢先命中并绕过出口节点。
fn validate_manual_route_prefix(raw: &str) -> Result<ipnet::IpNet, ApiError> {
    let net = raw
        .parse::<ipnet::IpNet>()
        .map_err(|_| ApiError::BadRequest("非法 CIDR".into()))?
        .trunc();
    if net.prefix_len() == 0 {
        return Err(ApiError::BadRequest(
            "不允许添加 /0 默认路由；默认出网请通过「出口节点」配置".into(),
        ));
    }
    let non_unicast = match net {
        ipnet::IpNet::V4(n) => n.network().is_multicast() || n.network().is_unspecified(),
        ipnet::IpNet::V6(n) => n.network().is_multicast() || n.network().is_unspecified(),
    };
    if non_unicast {
        return Err(ApiError::BadRequest(
            "手工路由仅支持单播子网前缀，不能使用多播或未指定地址".into(),
        ));
    }
    Ok(net)
}

/// 为磁盘动态路由补齐当前生效状态、覆盖来源和有效下一跳。
async fn enrich_dynamic_route_entry(
    state: &ApiState,
    entry: &mut RouteEntry,
    learned_prefixes: &[ipnet::IpNet],
) {
    let Ok(parsed) = entry.prefix.parse::<ipnet::IpNet>() else {
        entry.effective = false;
        entry.next_hop = None;
        return;
    };
    let net = parsed.trunc();
    entry.prefix = net.to_string();
    entry.kind = if net.prefix_len() == net.max_prefix_len() {
        "host"
    } else {
        "subnet"
    }
    .to_string();
    match entry.source {
        RouteSource::Local => {
            let shadowed = learned_prefixes.contains(&net);
            entry.effective = !shadowed;
            entry.shadowed_by = shadowed.then(|| "learned".to_string());
            entry.next_hop = if shadowed {
                None
            } else {
                match mobihop_agent::transport::parse_node_id(&entry.node_id) {
                    Ok(owner) => state
                        .view
                        .next_hop_effective(owner)
                        .await
                        .map(|n| n.to_string()),
                    Err(_) => None,
                }
            };
        }
        RouteSource::Saved => {
            entry.effective = false;
            entry.shadowed_by = None;
            entry.next_hop = None;
        }
        RouteSource::Learned => {
            entry.effective = true;
            entry.shadowed_by = None;
        }
    }
}

/// 路由列表（虚拟 IP / 子网转发表 + 用户动态添加项）。
async fn routes(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let mut warnings: Vec<String> = Vec::new();
    let mut entries: Vec<RouteEntry> = Vec::new();
    let mut learned_prefixes: Vec<ipnet::IpNet> = Vec::new();
    for (net, node) in state.view.routes() {
        let kind = if net.prefix_len() == net.max_prefix_len() {
            "host"
        } else {
            "subnet"
        };
        learned_prefixes.push(net.trunc());
        // 覆盖感知的下一跳：与数据面 `route_decision` 同源（Path Manager 覆盖优先）。
        let next_hop = state
            .view
            .next_hop_effective(node)
            .await
            .map(|n| n.to_string());
        entries.push(RouteEntry {
            prefix: net.to_string(),
            node_id: node.to_string(),
            next_hop,
            kind: kind.to_string(),
            source: RouteSource::Learned,
            effective: true,
            shadowed_by: None,
        });
    }
    if let Some(store) = state.dynamic_routes.get().cloned() {
        match tokio::task::spawn_blocking(move || store.entries()).await {
            Ok(Ok(dynamic)) => {
                for mut entry in dynamic {
                    enrich_dynamic_route_entry(&state, &mut entry, &learned_prefixes).await;
                    entries.push(entry);
                }
            }
            Ok(Err(_)) => warnings.push(
                "动态路由文件读取失败（可能已损坏）；手工路由暂不可编辑，数据面仍按上次成功恢复的路由转发。"
                    .into(),
            ),
            Err(_) => warnings.push("读取动态路由任务失败；当前仅展示学习路由。".into()),
        }
    }
    Ok(Json(serde_json::json!({
        "routes": entries,
        "warnings": warnings,
    })))
}

/// 动态路由条目的持久化后端（节点侧注入；ISS-P2-03）。
///
/// **独立**于 `node.toml` 的 `routes`（那是 TUN / 子网网关的系统路由，语义不同，
/// 不得被控制 API 的动态条目互相覆盖，也不丢「目的节点」信息 —— Lead 交接③）。
/// 节点持有读改写事务及实际转发表。未装配时不可写。
pub trait DynRouteStore: Send + Sync {
    fn entries(&self) -> Result<Vec<RouteEntry>, ConfigStoreError>;
    fn update(
        &self,
        prefix: ipnet::IpNet,
        owner: Option<mobihop_proto::NodeId>,
    ) -> Result<(), ConfigStoreError>;
}

impl ApiState {
    /// 注入动态路由持久化后端（幂等；重复注入只保留第一次）。
    pub fn attach_dynamic_routes(&self, store: Arc<dyn DynRouteStore>) {
        let _ = self.dynamic_routes.set(store);
    }
}

/// 计算 add/delete 后的动态路由列表（先在持久层完成，成功后才写内存）。
async fn apply_dynamic_route_mutation(
    state: &ApiState,
    prefix: &str,
    owner: Option<mobihop_proto::NodeId>,
) -> Result<serde_json::Value, ApiError> {
    let net = prefix
        .parse::<ipnet::IpNet>()
        .map_err(|_| ApiError::BadRequest("非法 CIDR".into()))?
        .trunc();
    let store = state
        .dynamic_routes
        .get()
        .cloned()
        .ok_or_else(|| ApiError::Unavailable("未接入路由持久化和转发表".into()))?;
    tokio::task::spawn_blocking(move || store.update(net, owner))
        .await
        .map_err(|_| ApiError::Internal("更新动态路由任务失败".into()))??;
    if let Some(owner) = owner {
        let shadowed = state.view.routes().iter().any(|(p, _)| p.trunc() == net);
        let effective = !shadowed;
        let mut value = serde_json::json!({
            "ok": true,
            "persisted": true,
            "applied": effective,
            "effective": effective,
            "note": if shadowed {
                format!(
                    "已保存手工路由 {net} → {owner}；但同前缀的学习路由优先生效，该手工条目当前未生效。系统路由未变更。"
                )
            } else {
                format!(
                    "已保存并更新本机 Mesh 转发表：{net} → {owner}。系统路由未变更。"
                )
            },
        });
        if shadowed {
            value["shadowedBy"] = serde_json::json!("learned");
        }
        Ok(value)
    } else {
        Ok(serde_json::json!({
            "ok": true,
            "persisted": true,
            "applied": true,
            "effective": true,
            "note": "已移除本机手工路由；其他节点宣告的学习路由不受影响。系统路由未变更。",
        }))
    }
}

/// 动态添加子网路由。
async fn add_route(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RouteRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let net = validate_manual_route_prefix(&req.prefix)?;
    let owner = mobihop_agent::transport::parse_node_id(&req.node_id)
        .map_err(|_| ApiError::BadRequest("非法目的节点 ID".into()))?;
    if owner.is_broadcast() || owner == state.view.node_id() {
        return Err(ApiError::BadRequest("请选择远端单播节点".into()));
    }
    if let Some(reason) = state.view.route_target_error(owner).await {
        return Err(ApiError::BadRequest(reason));
    }
    let net_text = net.to_string();
    let value = apply_dynamic_route_mutation(&state, &net_text, Some(owner)).await?;
    let effective = value
        .get("effective")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("已添加手工 Mesh 路由：{net_text} → {owner}"),
        Some(
            serde_json::json!({
                "action": "route.add",
                "prefix": net_text,
                "nodeId": owner.to_string(),
                "effective": effective,
            })
            .to_string(),
        ),
    );
    Ok(Json(value))
}

/// 动态删除子网路由。
async fn delete_route(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    AxumPath(prefix): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let net = prefix
        .parse::<ipnet::IpNet>()
        .map_err(|_| ApiError::BadRequest("非法 CIDR".into()))?
        .trunc();
    let net_text = net.to_string();
    let value = apply_dynamic_route_mutation(&state, &net_text, None).await?;
    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!("已删除手工 Mesh 路由：{net_text}"),
        Some(
            serde_json::json!({
                "action": "route.delete",
                "prefix": net_text,
            })
            .to_string(),
        ),
    );
    Ok(Json(value))
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

/// WebSocket 握手查询参数（浏览器 WS 不能自定义头 → 接受 token 摘要）。
#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub token: Option<String>,
}

/// 升级为 WebSocket（鉴权失败直接 401，不升级）。
async fn ws_upgrade(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, q.token.as_deref())?;
    Ok(ws.on_upgrade(move |socket| ws_loop(socket, state)))
}

/// WebSocket 事件循环：1 秒粒度推送统计 + 转发广播事件。
async fn ws_loop(mut socket: WebSocket, state: Arc<ApiState>) {
    let mut rx = state.events.subscribe();
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
    ticker.tick().await; // 跳过首次立即触发
                         // 用握手时的累计字节初始化本连接的窗口。
    let mut window = TrafficWindow::default();
    window.sample(state.view.traffic(), state.view.peer_traffic());

    loop {
        tokio::select! {
            // 周期统计（ISS-P2-03 + T1：按两次采样间的真实增量换算 bps，含逐对端速率）。
            _ = ticker.tick() => {
                // Lead 交接④：每个 WS 连接独享速率窗口，先采样一次再喂给
                // collect_peers，避免同一 tick 内二次消费、多客户端互偷窗口。
                let sample = window.sample(state.view.traffic(), state.view.peer_traffic());
                let (tx_bytes, rx_bytes) = sample.total;
                let peers = collect_peers(&state, Some(&sample)).await;
                let up = peers.iter().filter(|p| p.up).count();
                let view = state.view.as_ref();
                let peer_rates = if sample.per_peer.is_empty() {
                    None
                } else {
                    Some(
                        sample
                            .per_peer
                            .iter()
                            .map(|(id, &(tx_bps, rx_bps))| {
                                (
                                    id.to_string(),
                                    crate::model::PeerTrafficRate { tx_bps, rx_bps },
                                )
                            })
                            .collect(),
                    )
                };
                let event = WsEvent::Stats {
                    tx_bps: tx_bytes,
                    rx_bps: rx_bytes,
                    peers_up: up,
                    peers_down: peers.len().saturating_sub(up),
                    // P2.7：实测 / 推导字段（可选，旧客户端缺字段 tolerant）。
                    nat_type_detected: view.nat_type_detected(),
                    nat_type_declared: view.nat_type_declared(),
                    path_tier: view.path_tier_live().await,
                    rtt_ms: view.avg_rtt_ms().await,
                    loss_rate: view.avg_loss_rate().await,
                    relay_name: view.relay_name_live().await,
                    relay_limit_mbps: view
                        .relay_limit()
                        .map(|limit| (limit.max_bps as f64) / 1e6),
                    peer_rates,
                };
                let Ok(text) = serde_json::to_string(&event) else { continue };
                if socket.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
            // 广播事件（智能体调用 / 审批 / 节点状态）。
            event = rx.recv() => {
                match event {
                    Ok(event) => {
                        let Ok(text) = serde_json::to_string(&event) else { continue };
                        if socket.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            // 客户端消息（心跳等）→ 忽略但保持连接。
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(_)) => continue,
                    _ => break,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 静态资源
// ---------------------------------------------------------------------------

/// 控制台/快速面板页面不允许被任何页面内嵌。
///
/// 插件 UI 现在可以内嵌本机回环的查看器页面（远程桌面桌面墙），因此必须同时挡住
/// 「插件反过来把控制台塞进 iframe 做点击劫持」这条路：真正需要被内嵌的是插件页面，
/// 而不是持有控制权的控制台页面。
fn deny_framing(resp: Response) -> Response {
    let mut resp = resp;
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("frame-ancestors 'none'"),
    );
    resp
}

/// `/gui` → 精简快速面板入口（不存在则给出提示页）。
fn gui_index() -> Response {
    match ui_asset("gui.html") {
        Some(bytes) => deny_framing(
            (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                bytes.to_vec(),
            )
                .into_response(),
        ),
        None => (
            StatusCode::NOT_FOUND,
            "MobiHop 快速面板前端未内嵌（ui/dist/gui.html 不存在）。请先构建 ui/ 前端。",
        )
            .into_response(),
    }
}

/// 根路径 → 内嵌 WebUI 入口（不存在则给出提示页）。
async fn index() -> Response {
    match ui_asset("index.html") {
        Some(bytes) => deny_framing(
            (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                bytes.to_vec(),
            )
                .into_response(),
        ),
        None => (
            StatusCode::NOT_FOUND,
            "MobiHop 控制台前端未内嵌（ui/dist 不存在）。请先构建 ui/ 前端。",
        )
            .into_response(),
    }
}

/// 回退路由 → 内嵌静态资源（前端 SPA 路由）。
async fn static_asset(uri: axum::http::Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    // GUI 使用 hash 路由，不支持 `/gui/` 子路径；统一收敛到 `/gui`，
    // 否则相对静态资源会被解析到 `/gui/assets/...`。
    if path == "gui" {
        return gui_index();
    }
    if path == "gui/" || path.starts_with("gui/") {
        return Redirect::temporary("/gui").into_response();
    }
    // 原型设计里的语义入口：`/mini` = 快速面板，`/full` = 完整控制台。
    // 两者都收敛到既有入口，避免出现第二套页面与第二份链接文案。
    if path == "mini" || path == "mini/" {
        return Redirect::temporary("/gui").into_response();
    }
    if path == "full" || path == "full/" {
        return Redirect::temporary("/").into_response();
    }
    let path = if path.is_empty() { "index.html" } else { path };
    if let Some(bytes) = ui_asset(path) {
        let mime = mime_of(path);
        let resp = ([(header::CONTENT_TYPE, mime)], bytes.to_vec()).into_response();
        return if mime.starts_with("text/html") {
            deny_framing(resp)
        } else {
            resp
        };
    }
    // SPA 回退：未知路径返回 index.html。
    match ui_asset("index.html") {
        Some(bytes) => deny_framing(
            (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                bytes.to_vec(),
            )
                .into_response(),
        ),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

pub(crate) fn mime_of(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "map" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// 启动
// ---------------------------------------------------------------------------

/// 启动本地控制 API（返回监听地址与实际绑定的 SocketAddr）。
///
/// 默认只监听回环地址；传入非回环地址需调用方显式决定。
pub async fn serve(
    state: Arc<ApiState>,
    listen: SocketAddr,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    crate::plugin_ui::spawn_plugin_boot_loader(state.clone());
    crate::plugin_ui::spawn_remote_desktop_watcher(state.clone());
    crate::plugin_ui::spawn_file_transfer_watcher(state.clone());
    // 防 DNS Rebinding / 跨站写入守卫挂在生产监听入口 `serve()`：
    // 集成测试大量使用 `build_router` 并自定义非 IP Host（如 `Host: x`）测试网关拓扑分支，
    // 故不在 `build_router` 上强挂以免破坏拓扑契约测试。
    let app = build_router(state).layer(axum::middleware::from_fn(crate::auth::host_origin_guard));
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!(error = %e, "本地控制 API 服务退出");
        }
    });
    Ok((addr, handle))
}

/// 便捷构造：监听地址字符串解析（默认回环）。
pub fn parse_listen(spec: Option<&str>) -> SocketAddr {
    spec.unwrap_or(DEFAULT_LISTEN)
        .parse()
        .unwrap_or_else(|_| DEFAULT_LISTEN.parse().expect("默认监听地址应合法"))
}

/// 供外部（如 node 状态面板）推送事件到所有 WebSocket 订阅者。
pub fn publish(state: &ApiState, event: WsEvent) {
    let _ = state.events.send(event);
}

/// 事件类型别名（供上层构造）。
pub type Event = WsEvent;

/// 便捷别名：路由请求体。
pub type RouteReq = RouteRequest;

/// 便捷别名：沙箱目录。
pub type Dir = SandboxDir;

/// 未使用的占位（保持 import 整洁）。
type _Unused = HashMap<String, String>;

#[cfg(test)]
mod traffic_window_tests {
    use super::*;

    /// ISS-P2-03：窗口首样本返回 (0,0)，第二个样本才产生真实速率；
    /// 累计字节增量 ×8 = bit/s（与 UI `formatBps` 契约一致）。
    ///
    /// （ws_loop 的窗口在**连接循环外**创建 —— 每 tick 重建会让速率恒为首样本；
    /// W2-B 收尾复核发现，本测试钉住 `rate()` 的语义，防止再次写错作用域。）
    #[test]
    fn rate_window_first_sample_is_zero_then_real_delta() {
        let mut w = TrafficWindow::default();
        let t = std::time::Instant::now();
        assert_eq!(w.rate_at((1_000, 2_000), t), (0, 0));
        assert_eq!(
            w.rate_at((2_000, 4_000), t + std::time::Duration::from_secs(2)),
            (4_000, 8_000)
        );
    }

    /// T1：逐对端速率窗口首样本归 0，次样本输出真实 bit/s，且空输入保持空表（兼容旧实现）。
    #[test]
    fn peer_rate_window_computes_per_peer_delta_bps() {
        let mut w = TrafficWindow::default();
        let t = std::time::Instant::now();
        let p1 = mobihop_proto::NodeId([0x11; 8]);
        let p2 = mobihop_proto::NodeId([0x22; 8]);
        assert!(w.peer_rates_at(HashMap::new(), t).is_empty());

        let first = HashMap::from([(p1, (1_000, 2_000)), (p2, (500, 0))]);
        let r1 = w.peer_rates_at(first, t + std::time::Duration::from_secs(1));
        assert_eq!(r1.get(&p1), Some(&(0, 0)));
        assert_eq!(r1.get(&p2), Some(&(0, 0)));

        let second = HashMap::from([(p1, (3_000, 6_000)), (p2, (500, 1_000))]);
        let r2 = w.peer_rates_at(second, t + std::time::Duration::from_secs(3));
        assert_eq!(r2.get(&p1), Some(&(8_000, 16_000)));
        assert_eq!(r2.get(&p2), Some(&(0, 4_000)));
    }

    #[test]
    fn mcp_bridge_args_require_non_empty_config_path() {
        assert!(mcp_bridge_args_for(None).is_err());
        assert!(mcp_bridge_args_for(Some("   ".into())).is_err());
        let (args, note) = mcp_bridge_args_for(Some("C:/mock/node.toml".into())).unwrap();
        assert_eq!(args, vec!["mcp-bridge", "--config", "C:/mock/node.toml"]);
        assert!(note.is_none());
    }

    #[test]
    fn mcp_bridge_command_requires_mobihop_executable_stem() {
        assert!(mcp_bridge_command_for_exe(None).is_err());
        assert!(mcp_bridge_command_for_exe(Some(std::path::PathBuf::from(
            "C:/target/debug/deps/api-123456.exe"
        )))
        .is_err());
        assert!(mcp_bridge_command_for_exe(Some(std::path::PathBuf::from(
            "C:/target/debug/mobihop.exe"
        )))
        .is_ok());
        assert!(mcp_bridge_command_for_exe(Some(std::path::PathBuf::from(
            "/usr/local/bin/mobihop"
        )))
        .is_ok());
    }

    /// D8-P3：多网络实例的指标样本带 `instance` 标签；HELP/TYPE 行不动。
    #[test]
    fn instance_label_is_added_to_every_sample_line() {
        let text = concat!(
            "# HELP mobihop_info Static node identity.\n",
            "# TYPE mobihop_info gauge\n",
            "mobihop_info{node_id=\"a\",network=\"n\",version=\"1\"} 1\n",
            "mobihop_uptime_seconds 3\n",
        );
        let out = scope_metric_sample_lines(text, "home");
        assert_eq!(
            out,
            concat!(
                "# HELP mobihop_info Static node identity.\n",
                "# TYPE mobihop_info gauge\n",
                "mobihop_info{instance=\"home\",node_id=\"a\",network=\"n\",version=\"1\"} 1\n",
                "mobihop_uptime_seconds{instance=\"home\"} 3\n",
            )
        );
        // 标签值按 Prometheus 规则转义，不能破坏行结构。
        let escaped = scope_metric_sample_lines("mobihop_x 1\n", "a\"b\\c");
        assert_eq!(escaped, "mobihop_x{instance=\"a\\\"b\\\\c\"} 1\n");
    }

    #[test]
    fn nat_type_from_profile_maps_remote_nat_profiles_accurately() {
        use mobihop_routing::descriptor::NatProfile;

        let make = |mapping: &str, filtering: &str| NatProfile {
            mapping: mapping.into(),
            filtering: filtering.into(),
            ..Default::default()
        };

        assert_eq!(nat_type_from_profile(None), None);
        assert_eq!(
            nat_type_from_profile(Some(&make("insufficient", "not-probed"))),
            None
        );
        assert_eq!(
            nat_type_from_profile(Some(&make("APDM", "not-probed"))).as_deref(),
            Some("NAT4(Symmetric)")
        );
        assert_eq!(
            nat_type_from_profile(Some(&make("ADM", "not-probed"))).as_deref(),
            Some("NAT4(Symmetric)")
        );
        assert_eq!(
            nat_type_from_profile(Some(&make("EIM", "ip-change-honored"))).as_deref(),
            Some("NAT1(FullCone)")
        );
        assert_eq!(
            nat_type_from_profile(Some(&make("EIM", "ip-change-blocked"))).as_deref(),
            Some("NAT2(Restricted)")
        );
        assert_eq!(
            nat_type_from_profile(Some(&make("EIM", "port-change-blocked"))).as_deref(),
            Some("NAT3(PortRestricted)")
        );
        assert_eq!(
            nat_type_from_profile(Some(&make("EIM", "not-probed"))).as_deref(),
            Some("NAT3(PortRestricted)")
        );
    }
}
