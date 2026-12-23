//! M8 本地控制 API 的共享数据模型（REST / WebSocket 共用）。
//!
//! 与前端 `ui/src/api/types.ts` 的类型定义一一对应；字段名用 camelCase 序列化，
//! 便于 TypeScript 端直接使用（Rust 侧字段用 `#[serde(rename_all = "camelCase")]`）。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 节点观测信息（`GET /api/v1/peers` 的一行）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerInfo {
    pub node_id: String,
    pub hostname: String,
    /// P3.2：对端在**签名描述符**里宣告的设备名（DNS 安全字符）；`None` = 未宣告。
    /// 可选字段（旧客户端缺字段 tolerant）。
    #[serde(default)]
    pub alias: Option<String>,
    /// P1-1：该设备名与本网络内**另一台设备**冲突（同名）。
    ///
    /// DNS 记录按 `node_id` 字典序决胜（见 `mobihop_node::dns`），落败者的名字
    /// **不会**被解析 —— 这里把冲突暴露给界面，让用户能看见并改名，
    /// 而不是只在日志里 warn。`false` = 无冲突或未宣告设备名。
    #[serde(default)]
    pub alias_conflict: bool,
    pub os_arch: String,
    pub virtual_ipv4: Option<String>,
    pub virtual_ipv6: Option<String>,
    /// 该对端虚拟 IPv4 不在本机运行态 TUN 虚拟网段内（L2 控制面直连但 L3 系统路由不可达）。
    #[serde(default)]
    pub subnet_mismatch: bool,
    pub next_hop: Option<String>,
    /// 直连（下一跳即目的节点）而非经中继。
    pub direct: bool,
    /// **数据面出口**直连占比 `[0,1]`（本机进程级 UDP 出口分账）。
    ///
    /// 与 `direct` 分开：`direct` 只是**控制面选路结论**，本字段是「帧真的从
    /// 直连口发出去」的**数据面证据**。真机上两者长期不一致（档位报 direct 但
    /// 绝大多数流量其实走中继），前端据此显示「看起来直连、实际在绕中继」。
    #[serde(default)]
    pub direct_egress_ratio: f64,
    /// 最近一次**直连出口**发包时刻（墙钟 ms，UNIX epoch）；从未直连发过为 `null`。
    #[serde(default)]
    pub last_direct_tx_at_ms: Option<u64>,
    /// **本机实测**到该对端的 RTT（ms）；`None` = 无实测样本。
    /// P2.7 起取自 `Router::measured_rtt`，不再是对端描述符里声明的邻居测量。
    pub rtt_ms: Option<u32>,
    /// **本机实测**到该对端的丢包率 `[0,1]`；`None` = 无实测样本。
    #[serde(default)]
    pub loss_rate: Option<f64>,
    /// P2.7：该对端当前路径层级（"direct" / "peer-relay" / "relay" / "unknown"）。
    /// 可选字段（旧客户端缺字段时 tolerant）。
    #[serde(default)]
    pub path_tier: Option<String>,
    /// D-P2-06：该对端最近一次观测到的智能体通道（`0x07`）实际承载路径
    ///（"direct" / "relay" / "peer-relay" / "degraded"）；未观测到为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_path_tier: Option<String>,
    /// 到该对端的直连模式标签：`UDP` / `UDP6` / `TCP` / `TCP6` / `WSS`(/`WSS6`)。
    ///
    /// 只非空于「确有直连链路」：底层传输种类 + 对端地址族（`6` 后缀 = IPv6）。
    /// 经中继 / 尚未探测 / 测试链路为 `None`（不序列化），前端不显示该标签。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_mode: Option<String>,
    pub is_gateway: bool,
    /// 该节点暴露的 AI 智能体 工具名（H1 提供；当前为空）。
    pub agent_tools: Vec<String>,
    pub nat_type: Option<String>,
    /// 当前在线。
    pub up: bool,
    pub tx_bps: Option<u64>,
    pub rx_bps: Option<u64>,
}

/// 数据面出口证据（**进程级**：本机 UDP 出口分账的直连 / 中继占比与时刻）。
///
/// 与控制面 tier 是两套口径：控制面说「直连」只是**选路结论**，这里才是
/// 「帧真的从直连口发出去」的**事实**。真机上两者长期不一致（档位报 direct
/// 但 82% 流量走中继），所以控制面必须同时看到这两者才承认「直连」。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectEgressEvidence {
    /// 直连出口帧数。
    pub direct: u64,
    /// 中继腿出口帧数（双入口链路的直连不新鲜时回落到中继）。
    pub relay: u64,
    /// 中继节点代转出口帧数（K1 从 `direct` 里分出来的第三桶）。
    pub transit: u64,
    /// 最近一次**任意**出口发包时刻（墙钟 ms，UNIX epoch）。
    #[serde(default)]
    pub last_egress_at_ms: Option<u64>,
    /// 最近一次**直连**出口发包时刻（墙钟 ms，UNIX epoch）。
    #[serde(default)]
    pub last_direct_tx_at_ms: Option<u64>,
}

impl DirectEgressEvidence {
    /// 出口总帧数（直连 + 中继腿 + 中继代转）。
    pub fn total(&self) -> u64 {
        self.direct + self.relay + self.transit
    }

    /// 直连出口占比 `[0,1]`；没有出口流量时为 `0.0`
    /// （此时 `last_direct_tx_at_ms` 为 `None`，表示「尚未测量」而非「测得 0%」）。
    pub fn direct_ratio(&self) -> f64 {
        let total = self.total();
        if total == 0 {
            return 0.0;
        }
        self.direct as f64 / total as f64
    }

    /// 控制面的 `direct` 结论是否被数据面**否证**。
    ///
    /// 判据（任一成立即算否证）：
    /// 1. 有出口流量，但**从未**直连发过一帧（`direct == 0` 且 `total > 0`）；
    /// 2. 近期（`window_ms` 内）有出口流量，但近期没有直连出口。
    ///
    /// 「近期」窗口之外的历史流量不算证据：完全没有出口流量的空闲网格
    /// 不该被判成「直连被否证」（那是无中生有）。
    pub fn contradicts_direct(&self, now_ms: u64, window_ms: u64) -> bool {
        let total = self.total();
        if total == 0 {
            return false;
        }
        if self.direct == 0 {
            return true;
        }
        let recent_egress = self
            .last_egress_at_ms
            .is_some_and(|t| now_ms.saturating_sub(t) <= window_ms);
        let recent_direct = self
            .last_direct_tx_at_ms
            .is_some_and(|t| now_ms.saturating_sub(t) <= window_ms);
        recent_egress && !recent_direct
    }
}

/// 沙箱目录白名单条目。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxDir {
    pub path: String,
    /// `read-only` / `read-write`。
    pub mode: String,
}

/// 零信任沙箱配置。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxConfig {
    pub allowed_dirs: Vec<SandboxDir>,
    pub blocked_commands: Vec<String>,
    /// B-5：命令**只读模式**（`None` = 保持当前值；旧客户端不传该字段）。
    ///
    /// 只读模式下只允许不产生副作用的命令族；关闭后仍需显式白名单才会执行
    /// `shell_exec`（高危黑名单始终优先）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_read_only: Option<bool>,
    /// B-5：显式命令白名单（`None` = 保持当前值）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_allow_list: Option<Vec<String>>,
    /// B-6：允许调用本机智能体工具的来源 NodeId（十六进制）。
    ///
    /// `None` = 保持当前值；**空数组 = 拒绝一切远端调用**（零信任默认）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_callers: Option<Vec<String>>,
    /// B-1 / B-7：本机有效别名（工具前缀与授权策略 target 前缀共用）。
    #[serde(default)]
    pub self_alias: String,
    /// B-7：本机当前**对外宣告**的工具名（只读视图；未宣告时为空）。
    #[serde(default)]
    pub advertised_tools: Vec<String>,
    /// B-7：宣告来自显式 `agent_capabilities` 配置（否则为自动宣告内置四件套）。
    #[serde(default)]
    pub capabilities_explicit: bool,
    /// B-7：显式宣告内置四件套（`None` = 保持原值）。
    ///
    /// `Some(true)` = 开启内置工具对外宣告（保留插件工具）；
    /// `Some(false)` = 关闭内置工具对外宣告（保留插件工具，不回退自动宣告四件套）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_builtin_tools: Option<bool>,
}

/// 联邦工具条目（`GET /api/v1/agent/tools`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentTool {
    pub node_alias: String,
    pub tool_name: String,
    pub description: String,
    pub permission: String,
    /// 工具参数 JSON Schema（供控制台生成结构化表单）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<serde_json::Value>,
}

/// MCP 配置片段（`GET /api/v1/agent/mcp-config`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpConfig {
    pub config: String,
    pub format: String,
    /// 片段不完整时的说明（例如节点未暴露配置路径）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 路由条目（`GET /api/v1/routes`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteEntry {
    pub prefix: String,
    pub node_id: String,
    pub next_hop: Option<String>,
    /// `host` / `subnet`。
    pub kind: String,
    /// 旧版仅用于展示的磁盘条目没有来源字段，不能自动安装到转发表。
    #[serde(default)]
    pub source: RouteSource,
    /// 该条目是否真正参与本机 Mesh LPM 转发（学习项优先；旧版保存项不生效）。
    #[serde(default = "default_route_effective")]
    pub effective: bool,
    /// 不生效时被谁覆盖（当前仅 `"learned"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<String>,
}

fn default_route_effective() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RouteSource {
    Learned,
    Local,
    #[default]
    Saved,
}

/// 新增 / 删除路由的请求体。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRequest {
    pub prefix: String,
    pub node_id: String,
}

/// T1：单对端实时速率快照（bit/s，用于 WebSocket `stats` 事件按设备推送）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerTrafficRate {
    pub tx_bps: u64,
    pub rx_bps: u64,
}

/// WebSocket 推送事件（1 秒粒度 + 实时事件流）。
///
/// **字段统一 camelCase**（与 REST 契约一致）。
///
/// 注：早期实现用 `#[serde(tag = "type", rename_all = "camelCase")]`，
/// 而 `rename_all` 只作用于**变体名**（即 `type` 标签），**变体内部字段仍是
/// snake_case** —— 导致 REST 用 camelCase 而 WS 用 snake_case 的两套风格
/// （真机联调发现，前端被迫额外做归一化）。现用 `rename_all_fields` 统一。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum WsEvent {
    /// 周期统计。
    Stats {
        tx_bps: u64,
        rx_bps: u64,
        peers_up: usize,
        peers_down: usize,
        // P2.7 后端可观测字段：**全部可选**（`#[serde(default)]` + Option），
        // 旧客户端 / 旧服务端缺字段时 tolerant，不破坏既有契约。
        // camelCase 契约（与前端 `join-uri` 约定）：
        //   natTypeDetected? / natTypeDeclared? / pathTier? /
        //   rttMs?: number|null / lossRate?: number|null / relayName?: string|null
        /// 主动探测判定的 NAT 类型（真实值）。
        #[serde(default)]
        nat_type_detected: Option<String>,
        /// 配置声明的 NAT 类型。
        #[serde(default)]
        nat_type_declared: Option<String>,
        /// 当前活跃路径层级（"direct" | "peer-relay" | "relay" | "unknown"）。
        #[serde(default)]
        path_tier: Option<String>,
        /// 本机实测平均 RTT（ms）；无样本为 null。
        #[serde(default)]
        rtt_ms: Option<f64>,
        /// 本机实测平均丢包率 `[0,1]`；无样本为 null。
        #[serde(default)]
        loss_rate: Option<f64>,
        /// 当前活跃中继名（走中继时）。
        #[serde(default)]
        relay_name: Option<String>,
        /// U-26/U-32：盲中继房间限速的等效上限（Mbps）；未经盲中继 / 旧中继为 null。
        ///
        /// 前端据此显示「经中继 · 上限 x Mbps」，避免用户把"被中继限速"当成"链路差"。
        #[serde(default)]
        relay_limit_mbps: Option<f64>,
        /// T1：按对端 NodeId 拆分的实时上行/下行速率（bit/s）；无逐对端数据时省略。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_rates: Option<BTreeMap<String, PeerTrafficRate>>,
    },
    /// 跨机智能体调用事件。
    AgentCall {
        node_alias: String,
        tool_name: String,
        args_summary: String,
        at_ms: u64,
        /// `running` / `done` / `denied`。
        state: String,
    },
    /// 高危命令审批请求。
    Approval {
        request_id: String,
        node_alias: String,
        command: String,
        at_ms: u64,
        /// 审批状态：`pending` / `approved` / `denied`。
        ///
        /// A-7：决定事件也走同一类型（否则托盘/面板无法把「已决定」和「新请求」
        /// 区分开，会把已处理的审批继续显示成待办）。旧服务端不发该字段 ⇒ `pending`。
        #[serde(default = "default_approval_state")]
        state: String,
        /// 发起调用的设备（可选；旧服务端/旧调用方缺省时不序列化）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller_device: Option<String>,
        /// 发起调用的 Agent 标识（可选）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller_agent: Option<String>,
        /// 目标资源与动作摘要（可选）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        /// 审批过期时间（Unix 毫秒，可选）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
    },
    /// 节点上下线变更。
    PeerState { node_id: String, up: bool },
    /// 插件生命周期变更（安装/启用/停用/卸载/升级/撤销）。
    ///
    /// 控制台插件中心据此实时刷新列表；字段均为公开元数据，不含包路径或 Token。
    Plugin {
        /// `install` / `enable` / `disable` / `remove` / `upgrade` / `rollback` / `revoke` /
        /// `grants`。
        action: String,
        plugin_id: String,
        version: String,
        /// 变更后的状态（`installed` / `enabled` / `disabled` / `revoked` / `removed`）。
        state: String,
        /// `signed` / `unverified`。
        trust: String,
        at_ms: u64,
    },
}

/// 旧服务端 / 旧帧没有 `state` 字段时的缺省值。
fn default_approval_state() -> String {
    "pending".into()
}

/// 统一错误响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
}

/// 审计日志条目（`GET /api/v1/agent/audit`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    /// 事件时间戳（毫秒）。
    pub at_ms: u64,
    /// 发起方节点别名。
    pub node_alias: String,
    /// 工具名或命令名。
    pub tool_name: String,
    /// 摘要（参数摘要 / 命令摘要）。
    pub summary: String,
    /// 裁决结果：`allowed` / `denied` / `done`。
    pub outcome: String,
    /// 发起方节点 ID（十六进制）；旧记录缺省。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_node_id: Option<String>,
    /// 拒绝 / 出错原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// 调用链 ID（Host 请求 ID / Agent 请求 ID）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// 关联会话 ID（Host 会话 / Web 反代会话）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// 节点侧耗时（毫秒）；不纳入审计哈希链。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// 传输协议开关（`GET`/`PUT /api/v1/transport`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportConfig {
    /// 启用 UDP 直连。
    pub udp: bool,
    /// 启用 QUIC（裁决延后，见综合计划 §2.1）。
    pub quic: bool,
    /// 启用 WebSocket 传输（裁决延后）。
    pub ws: bool,
}

/// 熔断响应（`POST /api/v1/agent/fuse`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FuseResponse {
    pub ok: bool,
    /// 已中止的任务数。
    pub aborted: usize,
    /// 已确认取消的活跃 MCP 远端调用数。
    #[serde(default)]
    pub mcp_calls_aborted: usize,
}

/// STUN 探测响应（`POST /api/v1/stun/probe`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StunProbeResponse {
    pub ok: bool,
    /// 反射地址（公网 IP:端口）。
    pub reflected_addr: Option<String>,
    /// 使用的 STUN 服务器。
    pub stun_server: Option<String>,
    /// 耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 本次请求的探测快照（旧服务端没有此字段）；ok 指取得有效 STUN 回包，不代表 P2P 已通。
    #[serde(default)]
    pub measurement: Option<StunProbeSnapshot>,
    #[serde(default)]
    pub note: Option<String>,
}

/// P2.7：`GET /api/v1/status` 节点状态快照（后端可观测字段）。
///
/// 与 WS `Stats` 共用同一套字段语义：**实测 / 推导**，不是配置声明。
/// 全部用 `Option` + `#[serde(default)]`，旧客户端缺字段时 tolerant。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub node_id: String,
    pub network_name: String,
    /// 是否已创建/加入网络（有网络名与入网凭据）。`false` 时本机虚拟地址是未分配状态。
    #[serde(default = "default_true")]
    pub network_configured: bool,
    /// 本机实际绑定的 UDP 监听地址（含端口；端口可能因占用/系统排除段顺延，以实际值为准）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_listen: Option<String>,
    /// 本机实际绑定的 TCP 直连回退监听地址；`None` = 未启用或绑定失败降级。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_listen: Option<String>,
    /// LSDB 已知节点数（含本机）。
    ///
    /// 与 `peers` 列表长度可能不同：`peers` 只含**已发现且未被拒绝**的对端，
    /// 少掉的那部分要么是没发现（`knownNodes` 小），要么是被本机拒绝
    /// （`blockedPeers` 非空）—— 用户据此区分「没发现」与「被拒绝」。
    #[serde(default)]
    pub known_nodes: u32,
    /// 当前邻居链路数（数据面真实链路）。
    #[serde(default)]
    pub link_count: u32,
    /// 被本机拒绝的对端 `node_id`（字典序）。
    #[serde(default)]
    pub blocked_peers: Vec<String>,
    /// 盲中继房间容量（U-26 方案 A）：`None` = 未经中继 / 令牌中继 / 旧中继未下发。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_limit: Option<RelayLimitSnapshot>,
    /// 主动探测判定的 NAT 类型（真实值）；`None` = 未探测 / 禁用 / 未知。
    #[serde(default)]
    pub nat_type_detected: Option<String>,
    /// 配置声明的 NAT 类型。
    #[serde(default)]
    pub nat_type_declared: Option<String>,
    /// 当前活跃路径层级（"direct" | "peer-relay" | "relay" | "unknown"，按活跃路径推导）。
    #[serde(default)]
    pub path_tier: Option<String>,
    /// 所有已知对端**实测** RTT 的平均值（ms）；无样本为 null。
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    /// 所有已知对端**实测**丢包率的平均值 `[0,1]`；无样本为 null。
    #[serde(default)]
    pub loss_rate: Option<f64>,
    /// 当前活跃中继名（走中继时）；否则 null。
    #[serde(default)]
    pub relay_name: Option<String>,
    /// 迭代 1：业务数据面是否启用；`false` 表示已暂停，控制 API 仍在线。
    #[serde(default = "default_true")]
    pub network_enabled: bool,
    /// M3：握手健康度（把「连不上」拆成可解释原因）；无数据为 `None`。
    #[serde(default)]
    pub handshake: Option<HandshakeHealth>,
    /// M3：配置里声明的引导节点（Seed）及其链路状态（对端离线的最小可解释来源）。
    #[serde(default)]
    pub bootstrap_peers: Vec<BootstrapPeer>,
    /// K0：UDP 入口/出口分账快照（`null` = 该视图不提供）。
    ///
    /// 与 `/metrics` 的 `mobihop_udp_*` 同一批计数器；测量工具两边都要抓，
    /// 数字不一致就说明存在第二个真相源。
    #[serde(default)]
    pub path_accounting: Option<crate::server::PathAccounting>,
    /// K8（U-20）：入站地址自检（宣告地址 vs 内核实际出站源地址）；`null` = 还没判定。
    #[serde(default)]
    pub inbound_selfcheck: Option<InboundSelfCheck>,
    /// K0：STUN 探测画像（反射地址 / 映射与过滤判据）。
    ///
    /// NAT family 表的原始输入；`null` = 未探测（禁用、无服务器或还没跑完）。
    /// 只给判据与反射地址，**不含**任何会话/密钥材料。
    #[serde(default)]
    pub stun_probe: Option<StunProbeSnapshot>,
    /// 自托管控制面注册状态；未配置控制面时为 `null`。
    #[serde(default)]
    pub control: Option<ControlStatusSnapshot>,
    /// N2：中继到达点的解析 / 自动发现状态；无中继时为 `null`。
    #[serde(default)]
    pub bootstrap: Option<BootstrapSnapshot>,
    /// N6：Cloudflare 边缘房间状态；未配置时为 `null`。
    #[serde(default)]
    pub edge_room: Option<EdgeRoomSnapshot>,
    /// D-P2-06：智能体通道（`0x07 AgentRpcStream`）独立路径遥测。
    ///
    /// 与控制面 `pathTier` 口径分离：只由真实 `0x07` 帧承载链路与智能体 RPC
    /// 发送/超时结果推导，绝不借用控制面直连结论。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_path: Option<AgentPathStatus>,
    /// 云监测台自动上报运行态（不含任何上报令牌）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitoring: Option<MonitoringStatusSnapshot>,
    /// Phase 1：每路径 DPLPMTUD 状态与 ICMP PTB / TCP MSS 钳制计数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmtu_status: Option<PmtuStatusSnapshot>,
}

/// 云监测台自动上报运行态快照（只含公开遥测状态，绝不含 `monitoring_token`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoringStatusSnapshot {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ok_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
}

/// D-P2-06：智能体通道（`0x07 AgentRpcStream`）独立路径遥测快照。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPathStatus {
    ///智能体通道实测路径层级：`"direct"` / `"relay"` / `"peer-relay"` / `"degraded"` / `"none"`。
    /// 尚未观测到真实 `0x07` 帧且未退化时为 `"none"`（绝不借用控制面 `pathTier`）。
    pub path_tier: String,
    /// 经真实直连链路发/收的 `0x07` 帧总数（不含中继腿或双入口回落中继）。
    pub via_direct: u64,
    /// 经中继链路（边缘房间 / 专用中继 / 盲中继 / peer-relay）发/收的 `0x07` 帧总数。
    pub via_relay: u64,
    /// 其中经普通对端多跳转发（`peer-relay`）的 `0x07` 帧数。
    #[serde(default)]
    pub via_peer_relay: u64,
    /// 出站 `0x07` 帧因无路由/链路发送错误而失败的次数。
    #[serde(default)]
    pub send_failures: u64,
    ///智能体 RPC 调用超时次数（含自愈重试前的首次超时与最终超时）。
    #[serde(default)]
    pub timeouts: u64,
    /// Agent 数据流退化累计次数（发送失败 / 调用超时 / 中继断链）。
    pub agent_relay_degraded: u64,
    /// 当前是否处于退化态（发送失败/超时或所依赖的边缘房间已断开）。
    pub degraded: bool,
    /// 最近一次退化原因（正常时为 `null`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
    /// 最近一次观测到真实 `0x07` 帧的路径（`"direct"` / `"relay"` / `"peer-relay"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_tier: Option<String>,
    /// 最近一次观测到 `0x07` 帧的 unix 毫秒时间戳。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_ms: Option<u64>,
}

/// N6：Cloudflare 边缘房间状态。
///
/// 只含公开信息：边缘基址、连接状态与最近错误；**不含**房间哈希、PSK 或令牌。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeRoomSnapshot {
    /// 已配置边缘基址。
    pub configured: bool,
    /// 边缘模式：`off` / `official` / `custom`。
    #[serde(default)]
    pub mode: String,
    /// 归一化基址（`wss://host[:port]`），不含 `/mesh/` 与查询串。
    /// 官方模式固定返回 `"official"`，绝不回显官方明文域名。
    #[serde(default)]
    pub endpoint: Option<String>,
    /// 固定连接 IP 模式：`autoDns` / `officialAuto` / `custom`。
    #[serde(default)]
    pub connect_ip_mode: String,
    /// 当前连接机房代码（如 `"HKG"`；非敏感）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colo: Option<String>,
    /// 最近一次官方优选实测延迟（ms）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// 最近一次官方优选清单同步时间戳（epoch ms）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_updated_at_ms: Option<u64>,
    /// 当前共享 WSS 是否已连接。
    pub connected: bool,
    /// 当前通过边缘房间建立的房间对端数（近似：链路计数）。
    pub peers: usize,
    /// 最近一次连接/运行错误；连接正常时为 `null`。
    #[serde(default)]
    pub last_error: Option<String>,
    /// 最近一次连上边缘的 unix 毫秒时间戳。
    #[serde(default)]
    pub last_connected_ms: Option<u64>,
    /// 自启动/重配以来的重连次数。
    #[serde(default)]
    pub reconnects: u64,
}

/// `POST /api/v1/edge/official/refresh` 响应：**不含**任何 IP 明文。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfficialEdgeRefreshResult {
    pub ok: bool,
    #[serde(default)]
    pub colo: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    pub candidate_count: usize,
    pub updated_at_ms: u64,
}

/// N2：到达点（`域名:端口` / `IP:端口`）的解析与自动发现状态。
///
/// 只含**公开**信息：域名、解析到的地址、发现/钉扎的 NodeId 与错误原因；
/// 不含 PSK、令牌或任何会话材料。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapSnapshot {
    /// TOFU 钉扎文件路径（`data_dir/bootstrap-pins.json`）。
    pub pins_file: String,
    pub relays: Vec<BootstrapRelay>,
}

/// 单个到达点的状态。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapRelay {
    /// 用户输入原样（`域名:端口` / `IP:端口`）。
    pub addr: String,
    /// 当前使用的 NodeId；自动发现前为 `null`。
    #[serde(default)]
    pub node_id: Option<String>,
    /// `config`（显式配置）/ `discovered`（本次发现）/ `pinned`（命中钉扎）。
    pub source: String,
    /// 最近一次解析到的 IP:端口。
    #[serde(default)]
    pub resolved: Option<String>,
    /// 最近一次解析完成的 unix 毫秒时间戳。
    #[serde(default)]
    pub last_resolved_ms: Option<u64>,
    /// 该到达点当前不可用的原因（`null` = 可用）。
    #[serde(default)]
    pub error: Option<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlStatusSnapshot {
    pub reachable: bool,
    pub acl_version: Option<u64>,
    pub device_status: Option<String>,
    pub revoked: bool,
    pub last_error: String,
}

/// K8（U-20）：入站地址自检结果。
///
/// 回答一个具体问题：**本机宣告给对端的入站地址，内核真的会用它出站吗？**
/// K4 踩过的坑是「WLAN 上有一个 Deprecated 的 240e: 地址，被当成了对外地址写进对端
/// seed，对端于是往一个黑洞里打」——那时节点侧没有任何提示。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundSelfCheck {
    /// 判定状态：`ok`（已判定且无问题）/ `warn`（有问题）/ `unknown`（缺数据，无法判定）。
    pub state: String,
    /// `state == "ok"` 的便捷布尔（UI 直接用）。
    pub ok: bool,
    /// 本机宣告的入站地址。
    #[serde(default)]
    pub advertised: Vec<String>,
    /// 内核为「到公网对端」选出的源地址（`null` = 没有可用路由）。
    #[serde(default)]
    pub outbound_source: Option<String>,
    /// STUN 反射地址（有探测结果时）。
    #[serde(default)]
    pub stun_mapped: Option<String>,
    /// 人类可读的问题列表；空 = 未发现问题。**不含**任何密钥/Token。
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// 盲中继房间容量快照（U-26 方案 A）。
///
/// 只含中继**自己公布**的上限与本房间累计拒绝数：不含成员身份、地址、人数，
/// 因此不改变"零知识转发"边界。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayLimitSnapshot {
    /// 整房间每滑动窗口的字节上限。
    pub max_bytes_per_window: u64,
    /// 整房间每滑动窗口的包数上限。
    pub max_packets_per_window: u64,
    /// 滑动窗口长度（毫秒）。
    pub window_ms: u64,
    /// 等效持续速率（bit/s）：`max_bytes_per_window * 8000 / window_ms`。
    pub max_bps: u64,
    /// 本房间累计被中继丢弃的帧数（房间级）。
    pub rejected_packets: u64,
}

/// Phase 1：单对端每路径 DPLPMTUD 状态快照（camelCase）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PmtuPeerStatus {
    pub peer: String,
    pub path_kind: String,
    pub addr_family: String,
    pub state: String,
    pub effective_mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper_bound: Option<u16>,
    pub blackhole_fallbacks: u64,
    pub emsgsize_fallbacks: u64,
}

/// Phase 1：节点级每路径 PMTU 汇总快照（camelCase）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PmtuStatusSnapshot {
    pub probe_enabled: bool,
    pub mss_clamp_enabled: bool,
    pub ptb_injected: u64,
    pub mss_clamped: u64,
    pub blackhole_fallbacks: u64,
    pub emsgsize_fallbacks: u64,
    #[serde(default)]
    pub peers: Vec<PmtuPeerStatus>,
}

/// K0：STUN 探测画像（HTTP 视图）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StunProbeSnapshot {
    /// 状态机：`disabled` / `running` / `done` / `failed`。
    pub state: String,
    /// 判定出的 NAT 类型标签。
    pub nat_type: Option<String>,
    /// 置信度（high/medium/low）。
    pub confidence: Option<String>,
    /// 映射行为判据（EIM / ADM / APDM / insufficient）。
    pub mapping: Option<String>,
    /// 过滤行为判据。
    pub filtering: Option<String>,
    /// 共识反射地址（对称 NAT 不可用时为 null）。
    pub mapped: Option<String>,
    /// 有回包的服务器数 / 探测总数。
    pub servers_ok: usize,
    pub servers_total: usize,
    pub elapsed_ms: u64,
    /// 去重后的映射地址个数：1 = 一致（EIM）；>1 = 每个目的各分一个端口（APDM）。
    ///
    /// U-10：`mapped = null` 时无法从这一个字段判断"探测失败"还是"NAT 本来就按目的
    /// 分端口"，这个计数把两者分开（0 = 没有可用映射，>1 = APDM）。
    #[serde(default)]
    pub mapped_variants: usize,
    /// 逐台映射观测（`服务器 → 映射地址` / `服务器 → 失败原因`）。
    #[serde(default)]
    pub observed: Vec<String>,
}

/// M3：握手健康计数（全部为**实测**计数，不是配置声明）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeHealth {
    /// 累计握手成功次数。
    pub ok: u64,
    /// 累计握手被拒次数。
    pub rejected: u64,
    /// 其中 Noise 层失败（≈ PSK / 网络名不一致）。
    pub noise_failed: u64,
    /// 入站 Init 次数（0 = 对端根本没发握手指令）。
    pub init_received: u64,
    /// 累计握手超时/放弃次数。
    pub timeouts: u64,
    /// 当前正在握手的对端数。
    pub pending: u64,
    /// H0-4：发送计数器到顶而强制 rekey 的次数（旧会话包数用尽，不是故障）。
    #[serde(default)]
    pub rekey_exhausted: u64,
    /// H0-4：因描述符未收敛而**保帧等待**的帧数（每 tick 重试，不丢）。
    #[serde(default)]
    pub deferred: u64,
    /// H0-4：保帧队列溢出丢弃数（本路径唯一的丢失）。
    #[serde(default)]
    pub deferred_dropped: u64,
    /// H2（ADR-0016）：入站 AEAD 解密尝试次数。
    ///
    /// 健康时 ≈ 收包数（按 `header.key_slot()` O(1) 命中，每帧只试一次）。
    #[serde(default)]
    pub decrypt_attempts: u64,
    /// H2-2：`Reply2` 密钥确认通过次数。
    #[serde(default)]
    pub key_confirmed: u64,
    /// H2-2：`Reply2` 密钥确认不匹配次数（>0 ⇒ 两端密钥派生不一致）。
    #[serde(default)]
    pub key_mismatch: u64,
    /// D-P1-09：收到加密帧但本端没有该对端会话槽的次数（>0 ⇒ 对端重启过）。
    #[serde(default)]
    pub session_missing: u64,
    /// D-P1-09：入站加密帧解密失败次数。
    #[serde(default)]
    pub decrypt_failures: u64,
    /// D-P1-09：因会话失效主动作废旧会话并重新握手的次数（自愈计数）。
    #[serde(default)]
    pub session_reset: u64,
    /// D7：成功安装的 X25519 + ML-KEM-768 混合会话数。
    #[serde(default)]
    pub pq_ok: u64,
    /// D7：对端不支持 PQ、显式回退到纯 X25519 的次数。
    #[serde(default)]
    pub pq_fallback: u64,
    /// D7：PQ 协商/解封装/密钥确认失败而拒绝的次数（fail-closed）。
    #[serde(default)]
    pub pq_failed: u64,
}

/// M3：一条引导节点（Seed）配置及其当前链路状态。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapPeer {
    /// Seed 地址（`ip:port`）。
    pub addr: String,
    /// Seed 的 NodeId（十六进制）。
    pub node_id: String,
    /// 当前是否存在活跃链路。
    pub connected: bool,
}

fn default_true() -> bool {
    true
}

/// 功能能力状态（与产品计划中的状态图例一一对应）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CapabilityStatus {
    /// 已有真实实现，可使用。
    Supported,
    /// 已有部分实现，仍缺 UI / 写入 / 一致性或真机验证。
    Partial,
    /// 尚未实现，按计划排期。
    Planned,
    /// 与项目安全模型 / 架构冲突，不计划提供。
    Unsupported,
    /// 技术可行但必须先 PoC / 真机验证。
    Verify,
}

/// 单个能力的契约描述。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityFeature {
    /// 面向用户的能力名称。
    pub label: String,
    /// 状态（supported / partial / planned / unsupported / verify）。
    pub status: CapabilityStatus,
    /// 当前能力边界说明。
    pub summary: String,
    /// 未实现 / 不提供时的原因。
    pub reason: Option<String>,
    /// 计划阶段（如“迭代 1”）；已支持或明确不提供时为 `None`。
    pub phase: Option<String>,
    /// 是否允许写入；`false` 时前端必须置灰所有写操作。
    pub writable: bool,
    /// 适用界面：`webui` / `gui` / `cli`；空数组表示两个界面都不展示。
    pub surfaces: Vec<String>,
}

fn default_capability_platform() -> String {
    if cfg!(target_os = "android") {
        "android".to_string()
    } else {
        std::env::consts::OS.to_string()
    }
}

/// `GET /api/v1/capabilities` 响应。
///
/// 这是前端能力驱动 UI 的**唯一真源**：未在 `features` 中宣告或状态为
/// planned / unsupported / verify 的能力，前端不得渲染为可点击的写操作。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilitySnapshot {
    /// 控制 API 标识。
    pub api: String,
    /// 能力清单 schema 版本。
    pub schema_version: u32,
    /// 控制面版本号。
    pub version: String,
    /// 控制面运行平台（如 `windows` / `linux` / `macos` / `android`）。
    #[serde(default = "default_capability_platform")]
    pub platform: String,
    /// 能力 ID → 描述。
    pub features: BTreeMap<String, CapabilityFeature>,
}
