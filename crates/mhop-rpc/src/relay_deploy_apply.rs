use serde::{Deserialize, Serialize};

/// `POST /api/v1/relay/deploy/apply` 请求：把一个到达点**写进本机配置**。
///
/// 这是「部署 → 回填」的**单次操作**：用户不需要手工复制片段再切页粘贴。
///
/// 但**写入仍然只发生在配置存储里**（[`crate::config::NodeConfigStore`]），
/// 本端点不直接改 `node.toml`，也不另开一条写路径——它只是把
/// 「部署产物」翻译成一次普通的配置更新（含 `edge_url` / `relays`），
/// 走与「网络管理」页**完全相同**的存储、校验与回滚逻辑。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayEndpointApplyRequest {
    /// 写操作确认位；缺省 false 时服务端拒绝执行。
    #[serde(default)]
    pub confirm: bool,

    /// 到达点类型：`cloudflareEdgeRoom` / `selfHosted`。
    ///
    /// - `cloudflareEdgeRoom` → 写 `edge_url`（WSS 房间，**不是** `[[relays]]`）；
    /// - `selfHosted` → 写 `relays`（UDP 盲中继）。
    #[serde(default)]
    pub kind: String,

    /// 到达点地址：`域名`（CF）或 `IP:端口`（自建）。
    #[serde(default)]
    pub addr: String,

    /// 中继 NodeId；盲中继留空即可（运行时自动发现）。
    #[serde(default)]
    pub node_id: Option<String>,

    /// 是否为零知识盲中继。缺省按 `kind` 推断。
    #[serde(default)]
    pub blind: Option<bool>,

    /// 期望的配置 revision（`If-Match` 语义）；为空则不检查。
    #[serde(default)]
    pub expected_revision: Option<String>,

    /// 写入 CF 到达点时，是否同步开启云监测台自动上报（自动读取本机 0600 秘密文件中的 `MONITOR_TOKEN`）。
    #[serde(default)]
    pub enable_monitoring: Option<bool>,

    /// 同步开启云监测时的上报周期（秒，默认 30，范围 5..=3600）。
    #[serde(default)]
    pub monitoring_interval_secs: Option<u64>,

    /// 关联的 Worker 名（用于定位本机 0600 监测秘密文件，可选）。
    #[serde(default)]
    pub monitoring_worker_name: Option<String>,
    /// 自建非盲令牌中继的准入令牌（只写秘密，不回显；`None` = 保持节点原有 `relay_token`）。
    #[serde(default)]
    pub relay_token: Option<String>,
    /// 自建 UDP 中继是否同时启用 TCP 传输（缺省 false 保持兼容）。
    #[serde(default)]
    pub tcp: Option<bool>,
}

/// `POST /api/v1/relay/deploy/apply` 响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayEndpointApplyResult {
    pub ok: bool,
    /// 实际写入的字段（camelCase）：`edgeUrl` / `relays`。
    pub applied_fields: Vec<String>,
    /// 写盘后的配置快照（PSK / 令牌等秘密永不回显）。
    pub config: crate::config::NodeConfigSnapshot,
    /// 是否需要重启才能生效（到达点本身是热生效的，通常为 false）。
    pub requires_restart: bool,
    /// 提示 / 警告。
    pub warnings: Vec<String>,
}

fn default_edge_ip_port_443() -> u16 {
    443
}

/// `POST /api/v1/relay/edge-ips/apply` 请求（Phase 5）：宿主确认后把一条优选 IP 应用为自建边缘房间的固定连接 IP。
///
/// 安全约束：**只有 Bearer 控制面调用方可调用**（插件经 `/ui/rpc` 不可直接调用）；
/// Core 会再次校验当前边缘模式必须是 `custom`，且当前 `edgeUrl` 的 `(域名, 端口)` 与请求里该 IP
/// 验证时的 `(targetDomain, port)` 完全一致，防止把给域 X 测出的 IP 套到域 Y。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayEdgeIpApplyRequest {
    /// 写操作确认位；缺省 false 时拒绝。
    #[serde(default)]
    pub confirm: bool,
    /// 要固定的公网 IP（IPv4 或 IPv6 字面地址，不接受带端口字符串）。
    pub ip: String,
    /// 该 IP 验证时对应的目标边缘域名（必须与当前 custom `edgeUrl` 域名一致）。
    pub target_domain: String,
    /// 验证目标端口（默认 443，必须与当前 custom `edgeUrl` 端口一致）。
    #[serde(default = "default_edge_ip_port_443")]
    pub port: u16,
    /// 可选期望的 `revision`（乐观锁；缺省用当前最新 revision）。
    #[serde(default)]
    pub expected_revision: Option<String>,
}
