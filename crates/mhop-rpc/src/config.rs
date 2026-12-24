//! 节点配置文件的安全读写契约。
//!
//! `mhop-rpc` 不反向依赖 `mobihop-node`，因此这里只定义 DTO、错误类型与
//! [`NodeConfigStore`] trait；真正的 TOML 读取、校验、原子替换和快照回滚由节点侧实现。
//!
//! 安全边界：
//! - 读取结果**永不包含** `psk`、`relay_token`、私钥或控制 API Token；
//! - 写入请求只携带用户明确修改的字段，`newPsk` 只进不出；
//! - 写入必须匹配 revision（HTTP `If-Match`），并在节点侧串行化。

use serde::{Deserialize, Serialize};

/// 配置文件里的一个 Seed（对等信任锚）。
///
/// 保留 WSS 字段是为了让“编辑地址/节点 ID”不会意外丢掉已有的高级传输配置。
/// 这些字段不含机密；证书指纹是公开指纹。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfigSeed {
    pub addr: String,
    pub node_id: String,
    #[serde(default)]
    pub identity_pubkey: Option<String>,
    #[serde(default)]
    pub ws: Option<String>,
    #[serde(default)]
    pub ws_fingerprint: Option<String>,
    #[serde(default)]
    pub ws_only: bool,
    #[serde(default)]
    pub ws_connect_ip: Option<String>,
    /// N6：按条目覆盖全局证书策略；`None` 沿用全局。
    #[serde(default)]
    pub ws_insecure_skip_verify: Option<bool>,
    /// 是否使用 TCP 直连该 Seed（需对端开启 `tcp_listen`）。
    #[serde(default)]
    pub tcp: bool,
}

/// 配置文件里的一个中继（盲中继 / 令牌中继）。
///
/// 不含令牌：`relay_token` 属于秘密，只写不回显。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfigRelay {
    /// 中继地址（`ip:port`；N2 起允许 `host:port`）。
    pub addr: String,
    /// 中继 NodeId（16 位十六进制）。
    pub node_id: String,
    #[serde(default)]
    pub priority: u32,
    /// 是否为零知识公共盲中继（房间标签由 PSK 派生）。
    #[serde(default)]
    pub blind: bool,
    /// 是否使用 TCP 传输连接此自建中继（UDP 被限速/阻断时开启）。
    #[serde(default)]
    pub tcp: bool,
}

/// 一次配置写入之后的可生效范围（不含任何秘密）。
///
/// 「热加载」字段（网络名 / 入网凭据 / Seed / 中继）在节点运行时即可生效；
/// 其余字段（监听地址、虚拟地址、别名、接口、MTU、网关、传输策略）仍需要重启。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfigApplyInfo {
    /// 本次写入的热加载字段是否已在运行中的节点上生效。
    pub applied_live: bool,
    /// 是否仍需重启才能完全生效（`restart_fields` 非空时为 true）。
    pub requires_restart: bool,
    /// 已热加载的字段（camelCase，例如 `networkName`、`seeds`）。
    pub live_fields: Vec<String>,
    /// 仍需重启的字段（camelCase）。
    pub restart_fields: Vec<String>,
    /// 面向用户的一句话说明；不含配置内容或秘密。
    pub note: String,
}

/// `GET /api/v1/node/config` 的安全视图。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfigSnapshot {
    /// 当前磁盘配置的内容 revision（同时用于 `If-Match`）。
    pub revision: String,
    pub network_name: String,
    pub node_alias: Option<String>,
    pub listen: String,
    /// 可选节点 TCP 监听地址（直连回退，如 `0.0.0.0:52018`）；`None` = 未启用。
    #[serde(default)]
    pub tcp_listen: Option<String>,
    pub virtual_ipv4: Option<String>,
    pub virtual_ipv6: Option<String>,
    /// N1：虚拟 IPv4 是否由网络身份自动派生（`virtual_ipv4_auto`）。
    #[serde(default)]
    pub virtual_ipv4_auto: bool,
    pub seeds: Vec<NodeConfigSeed>,
    /// 中继列表（N1 起可读写；不含令牌）。
    #[serde(default)]
    pub relays: Vec<NodeConfigRelay>,
    /// 仅表示“已配置”，绝不返回 PSK 原文。
    pub psk_configured: bool,
    /// 仅表示“已配置”，绝不返回中继令牌原文。
    pub relay_token_configured: bool,
    /// 文件最后修改时间（epoch 毫秒）；无法取得时为 `null`。
    pub updated_at_ms: Option<u64>,
    /// 是否存在可回滚的上一版快照。
    pub rollback_available: bool,
    /// 最近一次写入的热加载结果；从未写入时为 `None`。
    #[serde(default)]
    pub live_apply: Option<NodeConfigApplyInfo>,
    /// 隧道 MTU（实际生效值）。
    pub mtu: u16,
    /// 端口映射协议：`off` / `auto` / `upnp` / `natpmp` / `pcp`。
    pub port_mapping: String,
    /// 端口映射租约秒数；未显式设置时为 `None`（运行时默认 3600）。
    pub port_mapping_lease_secs: Option<u32>,
    /// NAT-PMP / PCP 网关地址。
    pub port_mapping_gateway: Option<String>,
    /// 是否启用统一隧道分流器（配置声明）。
    pub unified_tunnel: bool,
    /// 本机出口能力配置（`off` / `direct` / `proxy`）。
    pub exit_capability: Option<String>,
    /// 出口故障策略（`closed` / `open`）。
    #[serde(default)]
    pub exit_fail_mode: Option<String>,
    /// 代理出口入站地址（`host:port`，不含凭据）。
    #[serde(default)]
    pub exit_proxy_endpoint: Option<String>,
    /// 出口新授权默认字节配额（0 = 不限）。
    #[serde(default)]
    pub exit_quota_bytes: Option<u64>,
    /// 出口新授权默认并发流配额（0 = 不限）。
    #[serde(default)]
    pub exit_quota_flows: Option<u32>,
    /// 使用的远端出口节点 ID（安全可见的公开标识）。
    pub exit_node: Option<String>,
    /// 自托管控制面地址（不含凭据）。
    pub control_endpoint: Option<String>,
    /// 仅表示已配置 enrollment 凭据，绝不返回原文。
    pub control_enrollment_configured: bool,
    /// N6：Cloudflare 边缘基址（`wss://host[:port]`）；`None` = 未启用。
    #[serde(default)]
    pub edge_url: Option<String>,
    /// N6：边缘 TCP 优选 IP（可选）。
    #[serde(default)]
    pub edge_connect_ip: Option<String>,
    /// 边缘模式：`off` / `custom`（历史 `official` 已下线）。
    #[serde(default)]
    pub edge_mode: Option<String>,
    /// 固定连接 IP 模式：`autoDns` / `custom`（历史 `officialAuto` 已下线）。
    #[serde(default)]
    pub edge_connect_ip_mode: Option<String>,
    /// 已废弃兼容字段：官方默认线路已下线，服务端恒返回 `false`。
    #[serde(default)]
    pub edge_official_available: bool,
    /// 云监测台自动上报开关（默认 false；旧配置同时配了 endpoint+token 且未设开关时视为 true）。
    #[serde(default)]
    pub monitoring_enabled: bool,
    /// 云监测台上报地址（如 `https://relay.example.com`）；不含令牌。
    #[serde(default)]
    pub monitoring_endpoint: Option<String>,
    /// 仅表示已配置云监测上报令牌，绝不回显原文。
    #[serde(default)]
    pub monitoring_token_configured: bool,
    /// 云监测上报周期（秒，默认 30，范围 5..=3600）。
    #[serde(default = "default_monitoring_interval_secs")]
    pub monitoring_interval_secs: u64,
    /// 配置的静态导入子网/路由 CIDR 列表（供移动端 TUN 消费）。
    #[serde(default)]
    pub static_routes: Vec<String>,
    /// 本机向 mesh 宣告的代理子网（IPv4 CIDR；保存后需重启装配网关）。
    #[serde(default)]
    pub advertise_subnets: Vec<String>,
    /// 网关工作模式：`user-nat` / `kernel-nat`。
    #[serde(default)]
    pub gateway_mode: Option<String>,
    /// user-nat 的物理 LAN SNAT 源地址（IPv4）。
    #[serde(default)]
    pub gateway_lan_ip: Option<String>,
    /// kernel-nat 的物理 LAN 出接口名。
    #[serde(default)]
    pub gateway_lan_interface: Option<String>,
    /// 配置的域外上游 DNS 服务器 IP 列表（供移动端 TUN `addDnsServer` 消费）。
    #[serde(default)]
    pub dns_upstreams: Vec<String>,
}

fn default_monitoring_interval_secs() -> u64 {
    30
}

/// 由当前配置生成的入网邀请链接。
///
/// **安全边界**：`uri` 与 CLI `mobihop invite` 等价，载荷内含 PSK，
/// 因此这是一次**显式凭据导出**而不是普通配置读取；调用方必须确认，
/// 响应必须 `no-store`，日志与审计不得记录 `uri`。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeInvite {
    /// 完整 `mobihop://join/v1/<base64url>` 链接。
    pub uri: String,
    pub network_name: String,
    pub blind_relay_count: usize,
    pub seed_count: usize,
    /// WSS 边缘房间数（0 或 1；避免仅配置 CF WSS 边缘房间时界面误显为 1 Seed / 0 盲中继）。
    #[serde(default)]
    pub edge_room_count: usize,
    /// 邀请链接携带的 WSS 边缘房间地址（非敏感，便于生成后向用户展示）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_url: Option<String>,
    /// 兼容保留字段：仅可能为 `"custom"` 或 `None`（历史 `"official"` 邀请已拒绝解码）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_mode: Option<String>,
    /// 过期时间（epoch 毫秒）；带会话账本时默认 2 小时，CLI 离线邀请仍是 24 小时。
    pub expires_at_ms: Option<u64>,
    /// N3：邀请会话 id（`sid`），用于之后「断开邀请 / 结束临时网络」。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// 面向用户的安全提示；不包含凭据。
    pub warning: String,
}

/// `POST /api/v1/node/join` 请求体：用邀请链接入网。
///
/// `link` 载荷内含网络 PSK（等价于入网凭据），因此必须显式确认，响应禁止缓存。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeJoinRequest {
    /// `mobihop://join/v1/...` 邀请链接。
    pub link: String,
    #[serde(default)]
    pub confirm: bool,
    /// 覆盖邀请里的建议虚拟 IPv4（CIDR）；缺省采用链接里的建议值。
    #[serde(default)]
    pub virtual_ipv4: Option<String>,
}

/// `POST /api/v1/node/join` 响应（不含 PSK 原文）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeJoinResult {
    pub snapshot: NodeConfigSnapshot,
    pub apply: NodeConfigApplyInfo,
    pub network_name: String,
    pub seed_count: usize,
    pub relay_count: usize,
    /// 邀请链接携带的 WSS 边缘房间数（0 或 1）。
    #[serde(default)]
    pub edge_room_count: usize,
}

/// `POST /api/v1/node/invite` 请求体。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeInviteRequest {
    /// 必须显式确认：生成链接会把入网凭据放进返回值。
    #[serde(default)]
    pub confirm: bool,
    /// N3：有效期（秒）；`None` 默认 2 小时，夹到 5 分钟–24 小时。
    ///
    /// 显式传 `0` 表示**永久有效**：链接载荷不写 `exp`，会话账本用
    /// `expires_at_ms = 0` 哨兵；只能由用户主动选择，不能靠缺省值触发。
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// 节点基础配置更新请求（只覆盖节点页可编辑的字段）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfigUpdate {
    pub network_name: String,
    #[serde(default)]
    pub node_alias: Option<String>,
    pub listen: String,
    /// 可选节点 TCP 监听地址。`None` = 保持原值；空字符串表示关闭。
    #[serde(default)]
    pub tcp_listen: Option<String>,
    #[serde(default)]
    pub virtual_ipv4: Option<String>,
    #[serde(default)]
    pub virtual_ipv6: Option<String>,
    /// N1：虚拟 IPv4 自动派生开关。`None` = 保持原值。
    #[serde(default)]
    pub virtual_ipv4_auto: Option<bool>,
    #[serde(default)]
    pub seeds: Vec<NodeConfigSeed>,
    /// 中继列表。`None` = 保持原值；`Some(vec![])` = 清空中继。
    #[serde(default)]
    pub relays: Option<Vec<NodeConfigRelay>>,
    /// 写操作必须显式确认；`false` / 缺省都会被拒绝。
    #[serde(default)]
    pub confirm: bool,
    /// 新的入网共享密钥（只写）。`None` = 保持原值；空字符串非法。
    #[serde(default)]
    pub new_psk: Option<String>,
    /// 隧道 MTU。`None` = 保持原值。
    #[serde(default)]
    pub mtu: Option<u16>,
    /// 端口映射协议。`None` = 保持原值；`off` 表示关闭。
    #[serde(default)]
    pub port_mapping: Option<String>,
    /// 端口映射租约秒数。`None` = 保持原值。
    #[serde(default)]
    pub port_mapping_lease_secs: Option<u32>,
    /// NAT-PMP / PCP 网关。`None` = 保持原值；空字符串表示清除。
    #[serde(default)]
    pub port_mapping_gateway: Option<String>,
    /// 自托管控制面地址。`None` = 保持原值；空字符串表示清除。
    #[serde(default)]
    pub control_endpoint: Option<String>,
    /// 控制面 enrollment 凭据（只写）。`None` = 保持原值；空字符串非法。
    #[serde(default)]
    pub control_enrollment_token: Option<String>,
    /// N6：边缘基址。`None` = 保持原值；空字符串表示关闭边缘房间。
    #[serde(default)]
    pub edge_url: Option<String>,
    /// N6：边缘 TCP 优选 IP。`None` = 保持原值；空字符串表示清除。
    #[serde(default)]
    pub edge_connect_ip: Option<String>,
    /// 边缘模式：`off` / `custom`（`official` 已下线并拒绝）。`None` = 兼容推断 / 保持原值。
    #[serde(default)]
    pub edge_mode: Option<String>,
    /// 固定连接 IP 模式：`autoDns` / `custom`（`officialAuto` 已下线并拒绝）。`None` = 兼容推断 / 保持原值。
    #[serde(default)]
    pub edge_connect_ip_mode: Option<String>,
    /// P0-6：使用的远端出口节点 ID（十六进制）。
    ///
    /// `None` = 保持原值；`Some("")` = 清除（不再把非 mesh 流量导向任何出口）。
    /// 合法性由 `config_store` 校验（16 位十六进制、不得全零）。
    #[serde(default)]
    pub exit_node: Option<String>,
    /// P0-6：本机出口能力（`off` / `direct` / `proxy`）。
    ///
    /// `None` = 保持原值；`Some("")` 等同 `off`（写盘时移除该键）。
    /// `proxy` 额外要求配置里已有 `exit_proxy_endpoint`，否则整次保存被拒。
    #[serde(default)]
    pub exit_capability: Option<String>,
    /// 出口故障策略（`closed` / `open`）。`None` = 保持原值；空字符串 = 清除（默认 closed）。
    #[serde(default)]
    pub exit_fail_mode: Option<String>,
    /// 代理出口入站地址（`host:port`）。`None` = 保持原值；空字符串 = 清除。
    #[serde(default)]
    pub exit_proxy_endpoint: Option<String>,
    /// 出口新授权默认字节配额（0 = 不限）。`None` = 保持原值。
    #[serde(default)]
    pub exit_quota_bytes: Option<u64>,
    /// 出口新授权默认并发流配额（0 = 不限）。`None` = 保持原值。
    #[serde(default)]
    pub exit_quota_flows: Option<u32>,
    /// 静态导入子网/路由 CIDR 列表。`None` = 保持原值；`Some(vec![])` = 清空。
    #[serde(default)]
    pub static_routes: Option<Vec<String>>,
    /// 本机向 mesh 宣告的代理子网（仅 IPv4）。`None` = 保持原值；`Some(vec![])` = 清空。
    #[serde(default)]
    pub advertise_subnets: Option<Vec<String>>,
    /// 网关模式（`user-nat` / `kernel-nat`）。`None` = 保持原值；空字符串 = 清除（默认 user-nat）。
    #[serde(default)]
    pub gateway_mode: Option<String>,
    /// user-nat 的 LAN 源地址（IPv4）。`None` = 保持原值；空字符串 = 清除。
    #[serde(default)]
    pub gateway_lan_ip: Option<String>,
    /// kernel-nat 的 LAN 出接口。`None` = 保持原值；空字符串 = 清除。
    #[serde(default)]
    pub gateway_lan_interface: Option<String>,
    /// 云监测台自动上报开关。`None` = 保持原值。
    #[serde(default)]
    pub monitoring_enabled: Option<bool>,
    /// 云监测台上报地址。`None` = 保持原值；空字符串表示清除。
    #[serde(default)]
    pub monitoring_endpoint: Option<String>,
    /// 云监测台上报令牌（只写不回显）。`None` = 保持原值；空字符串表示清除。
    #[serde(default)]
    pub monitoring_token: Option<String>,
    /// 云监测上报周期（秒，5..=3600）。`None` = 保持原值。
    #[serde(default)]
    pub monitoring_interval_secs: Option<u64>,
    /// 非盲中继准入令牌（只写不回显；`None` = 保持原值，空字符串表示清除）。修改后需重启节点生效。
    #[serde(default)]
    pub relay_token: Option<String>,
}

/// 单条配置校验错误。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfigIssue {
    /// 字段路径，例如 `seeds[0].addr`。
    pub field: String,
    pub message: String,
}

/// `POST /api/v1/node/config/validate` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfigValidation {
    pub valid: bool,
    pub errors: Vec<NodeConfigIssue>,
}

/// 配置存储错误。HTTP 层据此映射到稳定的状态码。
#[derive(Debug, thiserror::Error)]
pub enum ConfigStoreError {
    /// 请求内容不符合配置模型。
    #[error("{0}")]
    Invalid(String),
    /// revision 不匹配或存在并发修改。
    #[error("{0}")]
    Conflict(String),
    /// 配置文件或回滚快照不存在。
    #[error("{0}")]
    NotFound(String),
    /// 配置文件损坏 / 当前不可写。
    #[error("{0}")]
    Unavailable(String),
    /// 磁盘 / 序列化等内部错误。
    #[error("{0}")]
    Internal(String),
}

/// 节点侧配置文件操作接口。
///
/// 所有方法都可能做阻塞文件 IO，调用方应放到 `spawn_blocking` 中执行。
pub trait NodeConfigStore: Send + Sync {
    /// 读取磁盘配置的安全视图。
    fn read(&self) -> Result<NodeConfigSnapshot, ConfigStoreError>;

    /// 返回入站 Agent 执行器正在使用的目录权限及自定义禁令。
    fn sandbox(&self) -> Result<crate::SandboxConfig, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable("未接入入站智能体沙箱".into()))
    }

    /// 只有落盘与实际执行器更新都成功时才确认。
    fn set_sandbox(
        &self,
        _cfg: crate::SandboxConfig,
    ) -> Result<crate::SandboxConfig, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "未接入可持久化的入站智能体沙箱".into(),
        ))
    }

    /// 带乐观锁 revision 的沙箱保存：默认忽略 `expected_revision` 委托 `set_sandbox`，
    /// 支持配置 revision 的后端覆写（冲突返回 `ConfigStoreError::Conflict` → HTTP 409）。
    fn set_sandbox_with_revision(
        &self,
        cfg: crate::SandboxConfig,
        _expected_revision: Option<&str>,
    ) -> Result<crate::SandboxConfig, ConfigStoreError> {
        self.set_sandbox(cfg)
    }

    /// 只校验候选更新，不写盘、不改运行态。
    fn validate(&self, update: &NodeConfigUpdate)
        -> Result<NodeConfigValidation, ConfigStoreError>;

    /// 原子写入候选配置，并在写入前保存上一版快照。
    ///
    /// `expected_revision` 必须与当前磁盘内容 revision 一致。
    fn apply(
        &self,
        update: NodeConfigUpdate,
        expected_revision: &str,
    ) -> Result<NodeConfigSnapshot, ConfigStoreError>;

    /// 将上一版快照原子恢复为当前配置。
    fn rollback(&self, expected_revision: &str) -> Result<NodeConfigSnapshot, ConfigStoreError>;

    /// 受控低风险体检优化写入：仅允许白名单网络调优字段，复用原子写入、回滚快照与审计日志。
    /// 返回 `(最新安全视图, 是否需要重启生效)`。
    fn apply_doctor_patch(
        &self,
        _patch: &crate::doctor::DoctorConfigPatch,
        _expected_revision: &str,
    ) -> Result<(NodeConfigSnapshot, bool), ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储未接入体检低风险优化写入".into(),
        ))
    }

    /// 用邀请链接入网：解析链接 → 原子写入网络名 / PSK / Seed / 中继。
    ///
    /// 默认返回不可用：未实现该能力的存储不得伪造入网结果。
    fn join(&self, _request: &NodeJoinRequest) -> Result<NodeJoinResult, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持用邀请链接入网".into(),
        ))
    }

    /// 基于当前配置生成一次性入网邀请链接。
    ///
    /// `ttl_secs` 为本次邀请的有效期（N3；`Some(0)` = 永久，其它值夹到 5 分钟–24 小时）；
    /// `None` 沿用默认。
    /// 默认返回不可用，避免未实现该能力的测试 / 第三方存储静默伪造链接。
    fn invite(&self, _ttl_secs: Option<u64>) -> Result<NodeInvite, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持生成邀请链接".into(),
        ))
    }

    /// 只生成配方差异，不写盘。
    ///
    /// 默认返回不可用，未接入真实配置存储的节点不得伪造预览。
    fn preview_preset(
        &self,
        _preset_id: &str,
    ) -> Result<crate::presets::PresetPreview, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持配方预览".into(),
        ))
    }

    /// 快照并原子应用配方。`expected_revision` 必须等于当前 revision。
    ///
    /// 默认返回不可用，未接入真实配置存储的节点不得静默改配置。
    fn apply_preset(
        &self,
        _preset_id: &str,
        _expected_revision: &str,
    ) -> Result<crate::presets::PresetApplyResult, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持配方应用".into(),
        ))
    }

    /// 读取网络配置档案目录（含自动分配建议与已占用网段）。
    ///
    /// 默认返回不可用：没掌握磁盘配置的实现不得伪造档案列表。
    fn profiles(&self) -> Result<crate::profiles::NetworkProfileCatalog, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持网络配置档案".into(),
        ))
    }

    /// 创建一份档案（不动当前生效配置）。
    ///
    /// 默认返回不可用：档案里含入网凭据，只能由掌握磁盘的实现生成。
    fn create_profile(
        &self,
        _request: &crate::profiles::NetworkProfileCreateRequest,
    ) -> Result<crate::profiles::NetworkProfile, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持创建网络配置档案".into(),
        ))
    }

    /// 删除档案。若删的是当前激活档案，同时将 `node.toml` 清回「未入网」干净态，
    /// 避免遗留不属于任何档案的孤儿运行节点。
    fn delete_profile(
        &self,
        _id: &str,
    ) -> Result<crate::profiles::NetworkProfileCatalog, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持删除网络配置档案".into(),
        ))
    }

    /// 清空未归属任何档案的孤儿网络配置（把 `node.toml` 还原为未入网状态）。
    fn clear_orphan_network(
        &self,
    ) -> Result<crate::profiles::NetworkProfileCatalog, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持清理未归档网络配置".into(),
        ))
    }

    /// 激活档案：把网络名 / 凭据 / 虚拟网段 / Seed 写回 `node.toml` 并热加载。
    fn activate_profile(
        &self,
        _id: &str,
        _request: &crate::profiles::NetworkProfileActivateRequest,
    ) -> Result<crate::profiles::NetworkProfileActivateResult, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持激活网络配置档案".into(),
        ))
    }

    /// 禁用当前激活档案：清空 `node.toml` 网络身份并停止组网，档案本身保留
    /// （区别于删除档案：禁用后可随时重新激活；区别于暂停业务流量：退出网络身份）。
    fn deactivate_profile(
        &self,
        _id: &str,
    ) -> Result<crate::profiles::NetworkProfileCatalog, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持禁用网络配置档案".into(),
        ))
    }

    /// 编辑任意一份档案（未激活也可）。激活档案被编辑时同步写回 `node.toml`。
    fn update_profile(
        &self,
        _id: &str,
        _request: &crate::profiles::NetworkProfileUpdateRequest,
    ) -> Result<crate::profiles::NetworkProfileUpdateResult, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持编辑网络配置档案".into(),
        ))
    }

    /// 读取启用多网并发所需的本地配置事实（不返回 PSK）。
    fn multi_setup(&self) -> Result<crate::multi::MultiSetupView, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持多网并发初始化".into(),
        ))
    }

    /// 基于当前主配置与一份网络档案生成受控多实例清单，并标记下次启动进入
    /// 多网并发模式。写盘前完成多实例静态校验；需要重启节点才会生效。
    fn enable_multi_mode(
        &self,
        _profile_id: &str,
    ) -> Result<crate::multi::MultiSetupResult, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持启用多网并发".into(),
        ))
    }

    /// 移除控制台管理的多网并发标记，下次重启恢复单网卡主网络。
    /// 不删除已生成的实例配置与清单，便于再次启用或人工检查。
    fn disable_multi_mode(&self) -> Result<crate::multi::MultiSetupResult, ConfigStoreError> {
        Err(ConfigStoreError::Unavailable(
            "当前配置存储不支持退出多网并发".into(),
        ))
    }
}

/// N3：一台受邀设备的对外视图（不含任何凭据）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InviteGuestInfo {
    pub node_id: String,
    pub alias: String,
    pub virtual_ipv4: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// 当前是否在线（有会话 / 描述符）。
    pub online: bool,
    /// 本机是否已断开这台设备。
    pub blocked: bool,
}

/// N3：一次临时协助会话的对外视图。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InviteSessionInfo {
    pub id: String,
    pub network_name: String,
    pub seed_addr: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
    /// 仍在有效期内且未撤销。
    pub active: bool,
    pub guests: Vec<InviteGuestInfo>,
}

/// `GET /api/v1/node/invites` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InviteList {
    pub sessions: Vec<InviteSessionInfo>,
}

/// 断开 / 解除断开时指定设备。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteGuestRequest {
    #[serde(default)]
    pub node_id: String,
}

/// `POST /api/v1/node/invites/{id}/disconnect` / `.../unblock` 响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteGuestResult {
    pub session: InviteSessionInfo,
    pub node_id: String,
    /// true = 已断开，false = 已解除断开。
    pub blocked: bool,
    pub message: String,
}

/// `POST /api/v1/node/network/rotate-key` 请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRotateKeyRequest {
    #[serde(default)]
    pub confirm: bool,
}

/// 轮换网络密钥的结果：**不返回新 PSK**（只写盘；需要时重新生成邀请）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRotateKeyResult {
    pub network_name: String,
    /// 因轮换而作废的邀请会话数。
    pub revoked_sessions: usize,
    /// 已在运行态生效（false 表示需要重启节点）。
    pub applied: bool,
    pub message: String,
}

/// `POST /api/v1/node/network/end-temporary` 请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndTemporaryRequest {
    #[serde(default)]
    pub confirm: bool,
}

/// 结束临时协助的结果。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndTemporaryResult {
    /// 被结束的邀请会话（本机不是邀请者时为 `None`）。
    pub session_id: Option<String>,
    /// 本次断开的受邀设备数。
    pub disconnected: usize,
    /// 回滚到的档案 id / 名称（没有旧网络时为 `None`）。
    pub restored_profile_id: Option<String>,
    pub restored_profile_name: Option<String>,
    pub message: String,
}

/// N3：邀请会话与「断开这台」控制面接口。
///
/// 与 [`NodeConfigStore`] 分开：这些动作会改运行态（Router / 数据面），不只是磁盘配置。
/// `POST /api/v1/node/devices/revoke` 请求（ADR-0022）。
///
/// 吊销是**定点止血**：只踢掉这一台，其余节点不受影响（不需要全网轮换 PSK）。
/// 必须显式确认 —— 被吊销的设备持同一邀请链接也无法再入网。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRevokeRequest {
    /// 被吊销设备的 NodeId（十六进制）。
    #[serde(default)]
    pub node_id: String,
    /// 二次确认（与轮换密钥同一纪律）。
    #[serde(default)]
    pub confirm: bool,
}

/// `GET /api/v1/node/devices/revocations` 响应。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RevocationInfo {
    /// 当前吊销列表版本（`0` = 还没有任何吊销）。
    pub version: u64,
    /// 本网络签发者公钥（十六进制）。
    pub issuer_pubkey: String,
    /// 已被吊销的设备（十六进制 NodeId，升序）。
    pub revoked: Vec<String>,
    /// 本机是否就是本网络的签发者（只有签发者能新增吊销）。
    pub is_issuer: bool,
}

/// `POST /api/v1/node/devices/revoke` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRevokeResult {
    pub node_id: String,
    /// 吊销后的列表版本。
    pub version: u64,
    /// 是否已同步到运行态（Router 拒绝 + 摘除）。
    pub enforced: bool,
    pub message: String,
}

/// `GET /api/v1/node/devices/approvals` 响应（P1-2）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalInfo {
    /// 当前审批策略：`auto`（拿到邀请即入网）/ `manual`（新设备需批准）。
    pub policy: String,
    /// 账本条目（待批准 + 已批准）。
    pub entries: Vec<ApprovalEntryView>,
    /// 待批准数量（界面角标用）。
    pub pending: usize,
    /// 本机是否为本网络签发者（只有签发者能批准 / 拒绝 / 切换策略）。
    pub is_issuer: bool,
}

/// 单台设备的审批状态。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalEntryView {
    pub node_id: String,
    pub identity_pubkey: String,
    /// `pending` / `approved`。
    pub state: String,
    pub first_seen_ms: u64,
    pub updated_ms: u64,
    #[serde(default)]
    pub note: Option<String>,
}

/// `POST /api/v1/node/devices/approve` 请求体。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceApproveRequest {
    pub node_id: String,
    /// 设备身份公钥（十六进制 64 字符）；签发凭据必须用它，不能用设备自称的。
    pub identity_pubkey: String,
}

/// `POST /api/v1/node/devices/approve` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceApproveResult {
    pub node_id: String,
    /// 是否确实发生了状态变化（幂等重复批准为 `false`）。
    pub changed: bool,
    /// 是否已为本机闸门放行（`unblock_peer`）。
    pub enforced: bool,
    /// 是否已把签发的凭据下发给该设备（C 方案：凭据链路真正上线）。
    pub credential_sent: bool,
    pub message: String,
}

/// `POST /api/v1/node/devices/approval-policy` 请求体。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalPolicyRequest {
    /// `auto` / `manual`。
    pub policy: String,
}

/// `POST /api/v1/node/devices/approval-policy` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalPolicyResult {
    pub policy: String,
    pub message: String,
}

/// ADR-0022：设备凭据与定点吊销控制面接口。
#[async_trait::async_trait]
pub trait NodeDeviceAdmission: Send + Sync {
    /// 当前吊销状态（只读）。
    async fn revocations(&self) -> Result<RevocationInfo, ConfigStoreError>;
    /// 吊销一台设备：签发新版本吊销列表 + 落盘 + 本机立即拒绝（其余节点经 Gossip 扩散采纳）。
    async fn revoke_device(&self, node_id: &str) -> Result<DeviceRevokeResult, ConfigStoreError>;

    /// 当前审批状态（只读；P1-2）。
    async fn approvals(&self) -> Result<ApprovalInfo, ConfigStoreError>;
    /// 批准一台设备：本机闸门放行 + 签发并下发入网凭据。
    async fn approve_device(
        &self,
        node_id: &str,
        identity_pubkey: &str,
    ) -> Result<DeviceApproveResult, ConfigStoreError>;
    /// 拒绝一台待批准设备（从账本移除；本机闸门继续挡住）。
    async fn reject_device(&self, node_id: &str) -> Result<bool, ConfigStoreError>;
    /// 切换审批策略（`auto` / `manual`）。
    async fn set_approval_policy(
        &self,
        policy: &str,
    ) -> Result<ApprovalPolicyResult, ConfigStoreError>;
}

#[async_trait::async_trait]
pub trait NodeInviteControl: Send + Sync {
    /// 列出会话（返回前会把当前在线的新设备归因到最新会话）。
    async fn list(&self) -> Result<InviteList, ConfigStoreError>;
    /// 撤销邀请链接：已连接的设备不因此断开。
    async fn revoke(&self, id: &str) -> Result<InviteSessionInfo, ConfigStoreError>;
    /// 断开一台受邀设备：拒绝其帧、摘除链路 / 路由 / 会话（只影响本机）。
    async fn disconnect(
        &self,
        id: &str,
        node_id: &str,
    ) -> Result<InviteGuestResult, ConfigStoreError>;
    /// 解除断开：允许它再次握手（不会凭空恢复已有链路）。
    async fn unblock(&self, id: &str, node_id: &str)
        -> Result<InviteGuestResult, ConfigStoreError>;
    /// 轮换网络密钥：全网成员必须用新邀请重新入网（旧会话全部作废）。
    async fn rotate_key(&self) -> Result<NetworkRotateKeyResult, ConfigStoreError>;
    /// 结束临时协助：断开所有受邀设备，并回滚到加入前的网络档案。
    async fn end_temporary(&self) -> Result<EndTemporaryResult, ConfigStoreError>;
}
