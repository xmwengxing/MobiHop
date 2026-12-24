//! 中继部署接口契约（R8）。
//!
//! 两条到达点路径：
//! - **Cloudflare 盲中继**：节点内置 CF API 客户端，一键部署 Worker + D1 + 自定义域；
//! - **云服务器自建中继**：生成可复制的安装脚本，部署后回填到达点。
//!
//! 共同点：**部署完成后必须产出「可直接回填到节点配置的到达点」**，
//! 让用户只填 `IP:端口`（或 `域名:端口`）就能组网，不用查 NodeId。
//!
//! 安全纪律：
//! - 请求里的 Cloudflare 令牌**只进不回**；响应里只出现掩码；
//! - 生成的脚本里若含令牌，只出现在用户自己执行的那一段，且明确标注；
//! - 写操作一律要 `confirm: true`。

use serde::{Deserialize, Serialize};

pub mod parse;
pub mod store;
pub mod validate;

pub use parse::parse_relay_output;
pub use validate::{
    normalize_relay_addr, validate_account_id_hex, validate_custom_domain, validate_worker_name,
};

/// 中继部署的两种目标形态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RelayDeployTarget {
    /// Cloudflare 盲中继（Worker + Durable Object + D1）。
    Cloudflare,
    /// 云服务器 / VPS 自建中继（自托管二进制 + systemd）。
    SelfHosted,
}

/// `POST /api/v1/relay/deploy/cloudflare` 请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareDeployRequest {
    /// 写操作确认位；缺省 false 时服务端拒绝执行。
    #[serde(default)]
    pub confirm: bool,

    /// 引用已保存的本机 Cloudflare 账号 ID（留空时使用本次手填的 `api_token` + `account_id`）。
    #[serde(default)]
    pub account_ref: Option<String>,

    /// 部署时顺手把本次输入的令牌保存为本机账号（需 `api_token` 非空）。
    #[serde(default)]
    pub save_account: Option<bool>,

    /// 保存账号时的可读备注名（可选）。
    #[serde(default)]
    pub account_label: Option<String>,

    /// Cloudflare API Token（官方权限名：Workers Scripts Edit + D1 Edit +
    /// Zone Read + DNS Edit；可选 Account Settings Read 用于列出账号、Workers KV Storage Read 用于绑定官方清单 KV；不强制要求 `cfat_` 前缀）。
    ///
    /// **只进不回**：响应里只会出现掩码。使用 `account_ref` 时可留空。
    #[serde(default)]
    pub api_token: String,

    /// 目标 Cloudflare 账号 ID（32 位 hex）；留空时若仅有一个可访问账号会自动识别。
    #[serde(default)]
    pub account_id: String,

    /// 自定义域名（必须是账号下某个 active zone 的子域，例如
    /// `relay.example.com`）；绑定自定义域是**必须**的
    /// （`*.workers.dev` 在中国大陆被 DNS 污染）。
    #[serde(default)]
    pub domain: String,

    /// Worker 名称；缺省 `mobihop-edge-relay`。
    #[serde(default)]
    pub worker_name: String,

    /// D1 数据库名；缺省 `<worker_name>-monitor`。
    #[serde(default)]
    pub d1_name: String,

    /// 监测台密码（≥ 8 位）；缺省时由服务端生成并**只在响应里返回一次**。
    #[serde(default)]
    pub monitor_password: Option<String>,

    /// 节点上报令牌（`MONITOR_TOKEN`）；缺省时由服务端生成。
    #[serde(default)]
    pub monitor_token: Option<String>,

    /// 纯信令模式（`SIGNALING_ONLY=1`）：仅转发信令帧（Gossip / Ping / HolePunch /
    /// Handshake / DeviceCredential / Revocation），Data / AgentRpcStream / RelayMgmt
    /// 一律丢弃；仍保留 D1 云监测台与面板。缺省 false（标准 WSS 盲中继）。
    #[serde(default)]
    pub signaling_only: Option<bool>,

    /// 显式改绑已存在的自定义域名（把已绑定到同账号**其它** Worker 的域名迁移到本次 `worker_name`）。
    /// 缺省 / false 时绑定到其它 Worker 的域名一律拒绝抢占；只有经确认计划明确批准后才置 true。
    #[serde(default)]
    pub override_existing_origin: Option<bool>,
}

/// 部署后非秘密核验结果（`/health` 服务标识与模式核验、WSS 101 握手核验）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelayDeployVerification {
    /// `/health` 返回 200 且 `ok=true`、`service="mobihop-edge-relay"`。
    pub health_ok: bool,
    /// `features.signalingOnly` 与请求的纯信令模式一致（且监测面板特性保留）。
    pub mode_matched: bool,
    /// `/mesh/...` WebSocket 升级握手返回 HTTP 101。
    pub wss101_ok: bool,
}

/// 部署完成后可直接回填的「到达点」。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelayEndpoint {
    /// 到达点类型。
    pub kind: String,
    /// 到达点地址（`域名:端口` 或 `IP:端口`）；**填这个就够**。
    pub addr: String,
    /// 是否为零知识盲中继（盲中继支持「只填地址」自动发现 NodeId）。
    pub blind: bool,
    /// 中继 NodeId；盲中继可为空（运行时自动发现）。
    #[serde(default)]
    pub node_id: Option<String>,
    /// 填进 `[[relays]]` 的可直接粘贴片段。
    pub config_snippet: String,
    /// 面向用户的一句话说明。
    pub note: String,
}

/// `POST /api/v1/relay/deploy/cloudflare` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareDeployResult {
    pub ok: bool,
    /// Worker 名称。
    pub worker_name: String,
    /// 是否纯信令模式（仅转发信令帧，保留云监测台）。
    #[serde(default)]
    pub signaling_only: bool,
    /// 面板与 WSS 共用的域名。
    pub domain: String,
    /// 监测台入口（Worker 根路径）。
    pub dashboard_url: String,
    /// WSS 端点模板。
    pub wss_endpoint: String,
    /// D1 数据库名。
    pub d1_name: String,
    /// D1 数据库 UUID。
    pub d1_uuid: String,
    /// 是否复用了已存在的 D1。
    pub d1_reused: bool,
    /// 监测台密码（仅当本次新生成并成功设置时返回一次；本机受限秘密库保存有效值供管理使用，列表不回显）。
    #[serde(default)]
    pub monitor_password: Option<String>,
    /// 部署后自动核验结果（不含秘密）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<RelayDeployVerification>,
    /// 上报令牌掩码（明文不返回）。
    pub monitor_token_masked: String,
    /// 可直接回填到 `[[relays]]` 的到达点。
    pub endpoint: RelayEndpoint,
    /// 部署过程中的提示 / 警告（不含秘密）。
    pub warnings: Vec<String>,
}

/// `POST /api/v1/relay/deploy/self-hosted` 请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedDeployRequest {
    /// 写操作确认位；缺省 false 时服务端拒绝执行。
    #[serde(default)]
    pub confirm: bool,
    /// 服务器公网地址（`IP` 或 `IP:端口`）；缺省端口时用 52018。
    #[serde(default)]
    pub public_addr: String,
    /// 中继监听端口；缺省 52018。
    #[serde(default)]
    pub port: Option<u16>,
    /// 是否使用零知识盲中继模式（`--relay-only`）；缺省 true。
    #[serde(default)]
    pub blind: Option<bool>,
}

/// `POST /api/v1/relay/deploy/self-hosted` 响应。
///
/// 与 Cloudflare 不同：自建中继**不能**由节点代跑（那需要用户交出服务器凭据），
/// 所以这里只产出**可复制的安装命令**；用户执行后把 `--init` 的输出粘贴回来即可回填。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedDeployResult {
    pub ok: bool,
    /// 一键安装命令（整段 bash）。
    pub install_command: String,
    /// 用户执行后需要粘贴回来的提示。
    pub paste_hint: String,
    /// 部署成功后能填的到达点（地址已知，NodeId 待回填）。
    pub endpoint: RelayEndpoint,
    /// 提示 / 警告。
    pub warnings: Vec<String>,
}

/// `POST /api/v1/relay/deploy/parse` 请求：把部署输出回填成到达点。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayDeployParseRequest {
    /// 部署脚本 / `--init` 的原始输出（整段粘贴）。
    #[serde(default)]
    pub output: String,
}

/// `POST /api/v1/relay/deploy/parse` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayDeployParseResult {
    pub ok: bool,
    /// 解析出的中继 NodeId（可能为空）。
    pub node_id: Option<String>,
    /// 解析出的对外地址（已规范化为 `host:port` / `[v6]:port`）。
    pub addr: Option<String>,
    /// 是否是盲中继（显式 `blind` 优先，否则按是否存在有效准入令牌推断）。
    pub blind: bool,
    /// 非盲中继准入令牌（只写秘密，仅用于用户显式回填；日志与诊断不得记录）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_token: Option<String>,
    /// 输出中声明的 TCP 开关（若输出显式给出）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<bool>,
    /// 可直接粘贴进 `[[relays]]` 的片段。
    pub config_snippet: String,
    /// 解析结果说明 / 未识别的原因。
    pub message: String,
}

/// `POST /api/v1/relay/deploy/rollback` 请求：把 Worker 回滚到**历史版本**。
///
/// Cloudflare 的 `GET /workers/scripts/{name}/content` 返回 405（读不回旧代码），
/// 但 **Versions API 可用**：`GET .../versions` 列出历史版本，
/// `POST .../deployments` 指定 `version_id` 即可回滚。
/// 所以回滚**不需要**旧代码内容，只需要版本 ID。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareRollbackRequest {
    /// 写操作确认位；缺省 false 时服务端拒绝执行。
    #[serde(default)]
    pub confirm: bool,

    /// 引用已保存的本机 Cloudflare 账号 ID（留空时使用 `api_token` + `account_id`）。
    #[serde(default)]
    pub account_ref: Option<String>,

    /// Cloudflare API Token（**只进不回**：响应里只出现掩码）。
    #[serde(default)]
    pub api_token: String,

    /// 目标 Cloudflare 账号 ID（32 位 hex）。
    #[serde(default)]
    pub account_id: String,

    /// Worker 名称；缺省 `mobihop-edge-relay`。
    #[serde(default)]
    pub worker_name: String,

    /// 要回滚到的**版本号**；缺省时回滚到**上一个**版本（即当前版本的前一个）。
    #[serde(default)]
    pub version_number: Option<u64>,
}

/// Worker 的一个历史版本。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelayWorkerVersion {
    /// 版本 UUID。
    pub id: String,
    /// 版本号（越大越新）。
    pub number: u64,
    /// 是否是当前生效的版本。
    pub active: bool,
}

/// `POST /api/v1/relay/deploy/rollback` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareRollbackResult {
    pub ok: bool,
    /// Worker 名称。
    pub worker_name: String,
    /// 回滚到的版本号。
    pub rolled_back_to: u64,
    /// 回滚到的版本 UUID。
    pub version_id: String,
    /// 当前可见的历史版本（新的在前）。
    pub versions: Vec<RelayWorkerVersion>,
    /// 提示 / 警告。
    pub warnings: Vec<String>,
}

/// `POST /api/v1/relay/deploy/instances` 请求：列出账号下已有的中继实例。
///
/// **R8 缺口 4**：两个 Cloudflare 账号各部署了一份 `mobihop-edge-relay` 时，
/// 用户看不到「到底哪份在用」。这里把账号里现存的 Worker / 绑定域名如实列出，
/// 让重复实例**可见**，而不是靠记忆。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayInstancesRequest {
    /// 引用已保存的本机 Cloudflare 账号 ID（留空时使用 `api_token` + `account_id`）。
    #[serde(default)]
    pub account_ref: Option<String>,

    /// Cloudflare API Token（**只进不回**：响应里只出现掩码）。
    #[serde(default)]
    pub api_token: String,

    /// 目标 Cloudflare 账号 ID（32 位 hex）。
    #[serde(default)]
    pub account_id: String,
}

/// 账号下可用的 Cloudflare 托管根域名（active zone）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareZoneSummary {
    pub id: String,
    pub name: String,
}

/// 已保存在本机受限目录（0600）的 Cloudflare 账号摘要（永不回显 Token 明文）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareAccountSummary {
    /// 本机账号引用 ID（如 `cf-<account_id前12位>`）。
    pub id: String,
    /// 可读备注名（来自用户命名或 CF 账号名）。
    pub label: String,
    /// 真实 Cloudflare 账号 ID（32 位 hex，用于区分账号；非敏感密钥）。
    pub account_id: String,
    /// 账号 ID 掩码。
    pub account_masked: String,
    /// API Token 掩码（明文永不回显）。
    pub token_masked: String,
    /// 该账号下已同步的 active 托管根域名。
    #[serde(default)]
    pub zones: Vec<CloudflareZoneSummary>,
    /// 最近同步时间戳（epoch 毫秒）。
    #[serde(default)]
    pub last_synced_at_ms: u64,
}

/// `POST /api/v1/relay/accounts` 请求：校验令牌并保存到本机 0600 账号库。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveCloudflareAccountRequest {
    #[serde(default)]
    pub confirm: bool,
    /// Cloudflare API Token（只进不回）。
    #[serde(default)]
    pub api_token: String,
    /// 指定账号 ID（可选；当令牌有多个账号权限时用于选择，留空自动取首个可访问账号）。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 自定义备注名（可选；留空使用 CF 返回的账号名）。
    #[serde(default)]
    pub label: Option<String>,
}

/// `POST /api/v1/relay/accounts` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveCloudflareAccountResult {
    pub ok: bool,
    pub account: CloudflareAccountSummary,
    /// 顺手同步出的已有中继 Worker 实例。
    #[serde(default)]
    pub instances: Vec<RelayInstance>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// `POST /api/v1/relay/deploy/delete` 请求：删除 Cloudflare 账号下指定 Worker（需二次核对名称）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareDeleteWorkerRequest {
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub account_ref: Option<String>,
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub worker_name: String,
}

/// `POST /api/v1/relay/deploy/delete` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareDeleteWorkerResult {
    pub ok: bool,
    pub worker_name: String,
    pub message: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// 本机登记的中继实例记录（CF 边缘房间或自建 VPS，绝不含 SSH 凭据或 API Token）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SavedRelayRecord {
    pub id: String,
    /// `"cloudflareEdgeRoom"` 或 `"selfHosted"`。
    pub kind: String,
    /// 可读名称（Worker 名或用户备注）。
    pub name: String,
    /// 到达点地址（CF 域名 或 `IP:端口`）。
    pub addr: String,
    /// 是否盲中继。
    #[serde(default)]
    pub blind: bool,
    /// 自建中继 NodeId（盲中继可空）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// 关联的本机 CF 账号引用 ID（仅 CF 实例）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_ref: Option<String>,
    /// 真实 Cloudflare Account ID（内部归属边界，防止不同账号同名 Worker 串号；非密钥）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Worker 名称（仅 CF 实例）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_name: Option<String>,
    /// 绑定的全部域名（仅 CF 实例）。
    #[serde(default)]
    pub domains: Vec<String>,
    /// 是否有 D1 监控库。
    #[serde(default)]
    pub has_monitor_db: bool,
    /// 云监测台 URL（仅 CF 实例）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dashboard_url: Option<String>,
    /// 本机受限目录中是否保存了该实例的 `MONITOR_TOKEN`（用于一键开启云监测自动上报，绝不回显明文）。
    #[serde(default)]
    pub monitor_secret_available: bool,
    /// 备注信息（不存任何密码/密钥）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// 是否由本机插件部署/登记产生（可信管理边界标记之一）。
    #[serde(default)]
    pub managed_by_plugin: bool,
    /// 是否通过服务身份校验或本地台账确认为 MobiHop 中继。
    #[serde(default)]
    pub verified_relay: bool,
    /// 远端同步时标记：远端已不存在（保留本地地址供人工核对，不跨账号误删）。
    #[serde(default)]
    pub orphaned: bool,
    /// 更新时间（epoch 毫秒）。
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// `POST /api/v1/relay/registry/self-hosted` 请求：登记自建 VPS 中继档案（不存 SSH 凭据）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSelfHostedRelayRequest {
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub blind: Option<bool>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// 同网其他在线设备通过签名描述符宣告的中继实例（只读公开视图，零凭据）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SharedRelayInstance {
    /// `"cloudflareEdgeRoom"` 或 `"selfHosted"`。
    pub kind: String,
    /// 到达点地址（域名或 `IP:端口`）。
    pub addr: String,
    /// 可读名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 是否具备云监测台。
    #[serde(default)]
    pub has_monitor: bool,
    /// 宣告该中继的在线设备列表（别名或 nodeId）。
    #[serde(default)]
    pub announced_by: Vec<String>,
    /// 当前本机配置是否已在使用该地址。
    #[serde(default)]
    pub active_locally: bool,
}

/// `GET /api/v1/relay/registry` 响应：本机管理实例 + 已保存账号 + 同网共享实例。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayRegistrySnapshot {
    #[serde(default)]
    pub accounts: Vec<CloudflareAccountSummary>,
    #[serde(default)]
    pub records: Vec<SavedRelayRecord>,
    #[serde(default)]
    pub shared_instances: Vec<SharedRelayInstance>,
}

/// 账号里已存在的一个中继实例。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayInstance {
    /// Worker 名。
    pub worker_name: String,
    /// 该 Worker 已绑定的自定义域（可能多个）。
    pub domains: Vec<String>,
    /// 是否有同名 D1 监控库。
    pub has_monitor_db: bool,
    /// 是否确认是 MobiHop 盲中继（本地部署台账命中或自定义域 `/health` 服务标识匹配）。
    /// 名称相似但未确认身份的 Worker 不允许一键回滚/删除，防止误伤同账号其它业务。
    #[serde(default)]
    pub verified_relay: bool,
}

/// `POST /api/v1/relay/deploy/instances` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayInstancesResult {
    pub ok: bool,
    /// 账号 ID（掩码后 8 位）。
    pub account_masked: String,
    /// 现存实例（按 Worker 名排序）。
    pub instances: Vec<RelayInstance>,
    /// 提示 / 警告。
    pub warnings: Vec<String>,
}

/// `POST /api/v1/relay/monitor-secret` 请求：显式导出本机 0600 秘密文件中的云监测接入凭据
/// （供用户将第 2 台及以后设备接入同一 Cloudflare 云监测台，必须 `confirm = true`）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayMonitorSecretRequest {
    /// Cloudflare 盲中继域名或 Worker URL（如 `wss://relay.example.com` / `relay.example.com`）。
    pub domain: String,
    /// 可选 Worker 名（多实例同域时精确匹配）。
    #[serde(default)]
    pub worker_name: Option<String>,
    /// 必须显式确认（等价于凭据导出，响应加 `Cache-Control: no-store`）。
    #[serde(default)]
    pub confirm: bool,
}

/// `POST /api/v1/relay/monitor-secret` 响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayMonitorSecretResult {
    pub endpoint: String,
    pub monitor_token: String,
    pub warning: String,
}

/// 中继部署控制面：节点侧的部署执行器。
///
/// 与 [`NodeConfigStore`] 分开：部署会**创建云资源**（CF Worker / D1），
/// 不只是改本机磁盘配置。
#[async_trait::async_trait]
pub trait RelayDeployControl: Send + Sync {
    /// 部署 Cloudflare 盲中继（Worker + D1 + 自定义域 + Cron）。
    async fn deploy_cloudflare(
        &self,
        request: CloudflareDeployRequest,
    ) -> Result<CloudflareDeployResult, RelayDeployError>;

    /// 生成云服务器自建中继的一键安装命令。
    async fn prepare_self_hosted(
        &self,
        request: SelfHostedDeployRequest,
    ) -> Result<SelfHostedDeployResult, RelayDeployError>;

    /// 把 Cloudflare Worker 回滚到历史版本（Versions API）。
    async fn rollback_cloudflare(
        &self,
        request: CloudflareRollbackRequest,
    ) -> Result<CloudflareRollbackResult, RelayDeployError>;

    /// 列出账号下已有的中继实例（重复实例可见）。
    async fn list_cloudflare_instances(
        &self,
        request: RelayInstancesRequest,
    ) -> Result<RelayInstancesResult, RelayDeployError>;

    /// 解析部署输出，回填成到达点。
    fn parse_deploy_output(&self, output: &str) -> RelayDeployParseResult;

    /// 列出已保存的 Cloudflare 账号（只返回摘要与掩码）。
    async fn list_cloudflare_accounts(
        &self,
    ) -> Result<Vec<CloudflareAccountSummary>, RelayDeployError> {
        Ok(Vec::new())
    }

    /// 校验并保存 Cloudflare 账号令牌（自动识别 Account ID 与托管域名）。
    async fn save_cloudflare_account(
        &self,
        _request: SaveCloudflareAccountRequest,
    ) -> Result<SaveCloudflareAccountResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用 Cloudflare 账号管理".into(),
        ))
    }

    /// 刷新已保存账号的托管域名与现存中继实例。
    async fn sync_cloudflare_account(
        &self,
        _account_ref: &str,
    ) -> Result<SaveCloudflareAccountResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用 Cloudflare 账号同步".into(),
        ))
    }

    /// 删除已保存的本机 Cloudflare 账号。
    async fn delete_cloudflare_account(&self, _account_ref: &str) -> Result<(), RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用 Cloudflare 账号管理".into(),
        ))
    }

    /// 删除 Cloudflare 账号下的指定 Worker。
    async fn delete_cloudflare_worker(
        &self,
        _request: CloudflareDeleteWorkerRequest,
    ) -> Result<CloudflareDeleteWorkerResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用 Cloudflare Worker 删除".into(),
        ))
    }

    /// 列出本机中继注册表记录。
    async fn list_saved_relays(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        Ok(Vec::new())
    }

    /// 登记/更新一条自建 VPS 中继档案（不存 SSH 凭据）。
    async fn save_self_hosted_relay(
        &self,
        _request: SaveSelfHostedRelayRequest,
    ) -> Result<SavedRelayRecord, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用中继注册表".into(),
        ))
    }

    /// 移除一条本机中继注册表记录。
    async fn delete_saved_relay(&self, _record_id: &str) -> Result<(), RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用中继注册表".into(),
        ))
    }

    /// 内部受限查询：按域名/Worker 名读取本机 0600 秘密文件中的 `(worker_url, monitor_token)`，
    /// 仅供节点侧写入自身配置，**绝不直接暴露给 HTTP 响应**。
    fn lookup_local_monitor_secret(
        &self,
        _domain: &str,
        _worker_name: Option<&str>,
    ) -> Option<(String, String)> {
        None
    }

    // ---- Phase 2：边缘优选 IP 引擎 ----

    /// 列出内置 Cloudflare 优选 IP 数据源清单（内置来源清单）。
    fn list_edge_ip_sources(&self) -> Vec<EdgeIpSourceInfo> {
        Vec::new()
    }

    /// 读取本机持久化的边缘优选 IP 清单与保存策略。
    async fn get_edge_preferred_ips(
        &self,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Ok(EdgePreferredIpStoreSnapshot::default())
    }

    /// 执行一次边缘优选 IP 探测（内置源 + 自定义候选 IP → TCP 初筛 → TLS(SNI)+HTTP `/health` 实连），
    /// 并按策略保存至本机优选清单。
    async fn probe_edge_preferred_ips(
        &self,
        _request: EdgePreferredIpProbeRequest,
    ) -> Result<EdgePreferredIpProbeResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用边缘优选 IP 引擎".into(),
        ))
    }

    /// 更新本机优选 IP 清单的上限与覆盖规则（立即按新上限裁剪并落盘）。
    async fn update_edge_preferred_ip_policy(
        &self,
        _request: EdgePreferredIpPolicyUpdateRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用边缘优选 IP 引擎".into(),
        ))
    }

    /// 手工新增或更新一条优选 IP（含置顶/备注切换）。
    async fn upsert_edge_preferred_ip_entry(
        &self,
        _request: EdgePreferredIpEntryUpsertRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用边缘优选 IP 引擎".into(),
        ))
    }

    /// 删除指定优选 IP 条目（给定 `target_domain` 时只删该验证目标分区内的匹配项，避免误删其它域同 IP）。
    async fn delete_edge_preferred_ip_entry(
        &self,
        _ip: &str,
        _target_domain: Option<&str>,
        _port: Option<u16>,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用边缘优选 IP 引擎".into(),
        ))
    }

    /// 清空优选 IP 清单（可选保留置顶项）。
    async fn clear_edge_preferred_ips(
        &self,
        _request: EdgePreferredIpClearRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "当前节点未启用边缘优选 IP 引擎".into(),
        ))
    }
}

/// 一条内置优选 IP 候选来源（内置来源清单）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EdgeIpSourceInfo {
    pub id: String,
    pub name: String,
    /// 主链接（优先拉取）。
    pub url: String,
    /// `"ip"` | `"domain"` | `"api"`。
    pub category: String,
    /// 备用镜像链接（主链接失败时同批竞速/顺序兜底；GitHub raw 主链接的
    /// jsDelivr 镜像由拉取层运行时派生，不写入此字段）。
    #[serde(default)]
    pub mirrors: Vec<String>,
    /// 运营商标签（电信 / 联通 / 移动 / 三网通用，可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// 是否为默认推荐的少源低噪声优选源（默认只预选 1–3 个推荐源，其余源默认不勾选）。
    #[serde(default)]
    pub recommended: bool,
}

/// 优选 IP 清单覆盖规则。
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum EdgePreferredOverwriteRule {
    /// 与现有清单按 IP 合并，保留更优延迟并按延迟升序截取前 `max_entries` 条（置顶项优先保留）。
    #[default]
    MergeFastest,
    /// 用本次优选结果覆盖所有非置顶条目（置顶项默认保留）。
    Replace,
    /// 保留已有条目，增量追加本次新优选 IP；超出上限时优先保留置顶与延迟更优条目。
    AppendKeepPinned,
}

/// 优选 IP 清单持久化策略。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpPolicy {
    /// 清单保留条目上限（1–200，默认 20）。
    #[serde(default = "default_edge_ip_max_entries", alias = "max_entries")]
    pub max_entries: usize,
    /// 覆盖规则。
    #[serde(default, alias = "overwrite_rule")]
    pub overwrite_rule: EdgePreferredOverwriteRule,
}

pub const DEFAULT_EDGE_IP_MAX_ENTRIES: usize = 20;
pub const MIN_EDGE_IP_MAX_ENTRIES: usize = 1;
pub const MAX_EDGE_IP_MAX_ENTRIES: usize = 200;

fn default_edge_ip_max_entries() -> usize {
    DEFAULT_EDGE_IP_MAX_ENTRIES
}

impl Default for EdgePreferredIpPolicy {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_EDGE_IP_MAX_ENTRIES,
            overwrite_rule: EdgePreferredOverwriteRule::MergeFastest,
        }
    }
}

/// 单条已优选 / 手工保存的边缘连接 IP。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpEntry {
    pub ip: String,
    #[serde(default = "default_edge_ip_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_ms: Option<u64>,
    /// 阶段三可选下行压测稳态吞吐（**MiB/s**，即 bytes / 1024² / s，丢弃慢启动预热后的时长加权均值）。
    /// 序列化只输出明确的 `steadyMiBPerSec`，读取兼容旧键 `steady_mbps`。
    #[serde(
        rename = "steadyMiBPerSec",
        alias = "steady_mbps",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub steady_mib_per_sec: Option<f64>,
    /// 阶段三可选下行压测滑动窗口峰值（**MiB/s**，仅作诊断参考；读取兼容旧键 `peak_mbps`）。
    #[serde(
        rename = "peakMiBPerSec",
        alias = "peak_mbps",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub peak_mib_per_sec: Option<f64>,
    /// 阶段三实收总字节数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_bytes: Option<u64>,
    /// 验证目标域名（联合键 `(targetDomain, port, ip)` 的一部分；旧文件未标注域名的条目保留为 `None` 独立分区，绝不自动并入其它域）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_domain: Option<String>,
    /// 运营商标签（电信 / 联通 / 移动 / 三网通用，可选，供筛选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// `/health` 服务身份核验状态：`verified`（`service == "mobihop-edge-relay"`）或 `unknown`（老版本未返回该字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_identity: Option<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub tested_at_ms: u64,
}

fn default_edge_ip_port() -> u16 {
    443
}

/// 本机优选 IP 清单快照。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpStoreSnapshot {
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub policy: EdgePreferredIpPolicy,
    #[serde(default)]
    pub entries: Vec<EdgePreferredIpEntry>,
}

/// `POST /api/v1/relay/edge-ips/probe` 请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpProbeRequest {
    #[serde(default)]
    pub confirm: bool,
    /// 用于 TLS SNI 与 HTTP `Host` + `/health` 实连验证的边缘中继域名（如 `relay.example.com`）。
    #[serde(default)]
    pub target_domain: String,
    /// 探测端口，默认 443。
    #[serde(default)]
    pub port: Option<u16>,
    /// 选中的内置数据源 ID 列表（须显式勾选；为空可只用自定义候选/自定义源）。
    #[serde(default)]
    pub source_ids: Vec<String>,
    /// 可选：自定义外部 HTTPS 清单 URL（受 SSRF 防护校验）。
    #[serde(default)]
    pub custom_source_urls: Vec<String>,
    /// 可选：自定义候选 IP/域名列表（支持多行、逗号、`IP:端口`、`IP#备注`、CSV、JSON）。
    #[serde(default)]
    pub custom_candidates: String,
    /// 本次最多参与探测的去重候选数量（默认 120，范围 1..=400）。
    #[serde(default)]
    pub max_candidates: Option<usize>,
    /// 并发探测数（默认 24，范围 1..=64）。
    #[serde(default)]
    pub concurrency: Option<usize>,
    /// 阶段一 TCP 握手超时毫秒（默认 1500，范围 300..=10000）。
    #[serde(default)]
    pub tcp_timeout_ms: Option<u64>,
    /// 阶段二 TLS + HTTP `/health` 超时毫秒（默认 3500，范围 500..=15000）。
    #[serde(default)]
    pub http_timeout_ms: Option<u64>,
    /// 是否将结果写入持久化清单（默认 true）。
    #[serde(default)]
    pub save: Option<bool>,
    /// 可选：本次同步覆盖保存上限。
    #[serde(default)]
    pub max_entries: Option<usize>,
    /// 可选：本次同步覆盖保存规则。
    #[serde(default)]
    pub overwrite_rule: Option<EdgePreferredOverwriteRule>,
    /// 阶段三可选开关：对通过阶段二 `/health` 校验的前若干 IP 执行多流下行带宽压测（默认 false）。
    #[serde(default)]
    pub speed_test: bool,
    /// 阶段三参与压测的候选数上限（逐个串行压测避免抢占本机下行带宽，默认 6，范围 1..=20）。
    #[serde(default)]
    pub speed_top_n: Option<usize>,
    /// 阶段三单 IP 并行连接数（默认 4，范围 1..=8）。
    #[serde(default)]
    pub speed_connections: Option<usize>,
    /// 阶段三单 IP 测量时长毫秒（默认 5000，范围 2000..=10000；前 1000ms 为慢启动预热丢弃）。
    #[serde(default)]
    pub speed_duration_ms: Option<u64>,
    /// 可选：自定义下行测速 HTTPS URL（默认 `https://speed.cloudflare.com/__down?bytes=5242880`，受 SSRF 校验）。
    #[serde(default)]
    pub speed_test_url: Option<String>,
}

/// `POST /api/v1/relay/edge-ips/probe` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpProbeResult {
    pub ok: bool,
    pub target_domain: String,
    pub port: u16,
    pub sources_fetched: usize,
    pub sources_failed: usize,
    pub raw_candidates: usize,
    pub tcp_passed: usize,
    pub http_passed: usize,
    /// 阶段三参与压测的 IP 数（未开启阶段三时为 0）。
    #[serde(default)]
    pub speed_tested: usize,
    /// 阶段三压测成功（实收 ≥ 32 KiB）的 IP 数。
    #[serde(default)]
    pub speed_passed: usize,
    pub duration_ms: u64,
    #[serde(default)]
    pub results: Vec<EdgePreferredIpEntry>,
    pub store: EdgePreferredIpStoreSnapshot,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// `PUT /api/v1/relay/edge-ips/policy` 请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpPolicyUpdateRequest {
    #[serde(default)]
    pub confirm: bool,
    pub max_entries: usize,
    pub overwrite_rule: EdgePreferredOverwriteRule,
}

/// `POST /api/v1/relay/edge-ips/entries` 请求（手动添加或更新置顶/备注）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpEntryUpsertRequest {
    #[serde(default)]
    pub confirm: bool,
    pub ip: String,
    #[serde(default)]
    pub port: Option<u16>,
    /// 验证目标域名（写入 `(targetDomain, port, ip)` 分区；为空则写入未绑定目标的旧式手工分区）。
    #[serde(default)]
    pub target_domain: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub pinned: Option<bool>,
}

/// `POST /api/v1/relay/edge-ips/clear` 请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgePreferredIpClearRequest {
    #[serde(default)]
    pub confirm: bool,
    /// 默认 true：仅清空非置顶条目；false 时连同置顶项一并清空。
    #[serde(default)]
    pub keep_pinned: Option<bool>,
}

/// 中继部署失败。
#[derive(Clone, Debug, thiserror::Error)]
pub enum RelayDeployError {
    #[error("{0}")]
    BadRequest(String),
    /// 外部服务（Cloudflare）拒绝或不可达。
    #[error("{0}")]
    Upstream(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}
