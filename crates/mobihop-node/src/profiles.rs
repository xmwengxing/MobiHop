//! 网络配置档案的磁盘存储、网段分配与激活（`NodeConfigStore` 的节点侧实现）。
//!
//! 存储位置：配置文件同目录下的 `network-profiles.json`（与 `node.toml` 同权限纪律：
//! 含入网凭据，Unix 下 0600）。档案只保存**网络身份**（网络名 / 凭据 / 虚拟网段 /
//! Seed / 场景 / 图标），机器级设置（监听、接口、MTU、ACL、路由）始终留在 `node.toml`，
//! 切换网络不会改动它们。
//!
//! 网段隔离：档案之间的虚拟 /24 **不允许重叠**，也不允许与本机物理网段、当前生效配置
//! 重叠。自动分配从 `10.77.N.0/24`（N = 1..=254）里挑第一个空闲段；用户手填的网段
//! 一旦冲突直接拒绝，并告知与谁冲突——不静默改写用户输入。

use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use mhop_rpc::config::{ConfigStoreError, NodeConfigRelay, NodeConfigSeed};
use mhop_rpc::profiles::{
    is_known_icon, is_known_scenario, is_valid_profile_id, normalize_color, scenario_icon,
    NetworkProfile, NetworkProfileCatalog, NetworkProfileCreateRequest,
    NetworkProfileUpdateRequest, OccupiedCidr, ProfileScenario, DEFAULT_SCENARIO, MAX_PROFILE_NAME,
    PROFILE_ICONS,
};
use mobihop_proto::NodeId;
use serde::{Deserialize, Serialize};
use toml::Value;

use crate::config::{Config, EdgeConnectIpMode, EdgeMode};

/// 档案文件格式版本（将来迁移时用于拒绝未知版本，而不是猜字段）。
///
/// v2（N1）：新增 `relays` / `virtualIpv4Auto` / `temporary`，均可缺省；
/// v3（N3）：新增临时协助的 `restoreProfileId` / `joinedFromInvite` / `inviterNodeId` /
/// `expiresAtMs` / `inviteSessionId`，均可缺省；旧文件按默认值读入，保存时升级为 v3。
const FILE_VERSION: u32 = 3;
const MIN_FILE_VERSION: u32 = 1;

/// 自动分配的网段池：`10.77.<N>.0/24`。
const POOL_SECOND_OCTET_MAX: u8 = 254;

/// 默认颜色板（按档案顺序循环，用户可在创建时覆盖）。
pub const PROFILE_COLORS: &[&str] = &[
    "#22d3ee", "#a855f7", "#f472b6", "#f97316", "#22c55e", "#eab308", "#60a5fa", "#94a3b8",
];

/// 磁盘上的一份档案（含入网凭据，绝不对外序列化）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_scenario")]
    pub scenario: String,
    #[serde(default = "default_icon")]
    pub icon: String,
    #[serde(default = "default_color")]
    pub color: String,
    pub network_name: String,
    /// 入网凭据：只写不回显。
    pub psk: String,
    pub virtual_ipv4: String,
    /// N1：虚拟 IPv4 由网络身份派生（激活时写 `virtual_ipv4_auto = true`）。
    #[serde(default)]
    pub virtual_ipv4_auto: bool,
    #[serde(default)]
    pub relays: Vec<NodeConfigRelay>,
    #[serde(default)]
    pub seeds: Vec<NodeConfigSeed>,
    /// 档案自带的 WSS 边缘房间地址（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_url: Option<String>,
    /// 档案自带的边缘模式：`custom`（缺省按 `edge_url` 推 `custom`；`official` 已下线并拒绝）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_mode: Option<String>,
    /// 档案自带的固定连接 IP 模式：`auto_dns` / `custom`（`official_auto` 已下线并拒绝）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_connect_ip_mode: Option<String>,
    /// 档案自带的固定连接 IP（手动边缘模式 `custom` 时必填）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_connect_ip: Option<String>,
    /// ADR-0022 / P0-2：本档案网络签发者公钥（按档案隔离，切换档案时写回 `node.toml`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_issuer_pubkey: Option<String>,
    /// 固定 UDP 监听端口（1024..=65535；可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    /// N3：由邀请创建的临时档案；断开邀请后回滚到之前的档案并删除。
    #[serde(default)]
    pub temporary: bool,
    /// N3：结束临时网络时要恢复的档案 id（加入前已存在的网络）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_profile_id: Option<String>,
    /// N3：该档案是否由邀请链接创建。
    #[serde(default)]
    pub joined_from_invite: bool,
    /// N3：邀请方 NodeId（来自邀请里的 Seed，纯公开标识）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter_node_id: Option<String>,
    /// N3：邀请过期时间（epoch 毫秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// N3：邀请会话 id（guest 侧，便于在档案页说明「来自哪次临时协助」）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_session_id: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn default_scenario() -> String {
    DEFAULT_SCENARIO.to_string()
}

fn default_icon() -> String {
    "laptop".to_string()
}

fn default_color() -> String {
    PROFILE_COLORS[0].to_string()
}

/// 解析档案里的边缘模式：显式值优先，旧档案缺省按 `edge_url` 非空推 `custom`。
fn profile_edge_mode(edge_mode: Option<&str>, edge_url: Option<&str>) -> Option<EdgeMode> {
    if let Some(raw) = edge_mode {
        if let Some(mode) = EdgeMode::parse(raw) {
            return Some(mode);
        }
    }
    edge_url
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|_| EdgeMode::Custom)
}

/// 校验创建 / 更新请求中的边缘模式 / 固定连接 IP 模式（明确的 `official` 新请求仍报错拒绝）。
fn ensure_request_profile_edge_supported(
    edge_mode: Option<&str>,
    edge_connect_ip_mode: Option<&str>,
) -> Result<(), ConfigStoreError> {
    if let Some(raw) = edge_mode.map(str::trim).filter(|s| !s.is_empty()) {
        if EdgeMode::parse(raw).is_none() {
            return Err(ConfigStoreError::Invalid(
                crate::config::edge_mode_error_message(raw),
            ));
        }
    }
    if let Some(raw) = edge_connect_ip_mode
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if EdgeConnectIpMode::parse(raw).is_none() {
            return Err(ConfigStoreError::Invalid(
                crate::config::connect_ip_mode_error_message(raw),
            ));
        }
    }
    Ok(())
}

/// 归一 `network-profiles.json` 中旧版本残留的 `official` / `official_auto` 档案字段。
///
/// 档案存储位于 `%PROGRAMDATA%\\MobiHop`，卸载与重装都不会删除它。若在 `update_profile`
/// 应用新请求**之前**对旧残留值硬报错，用户即使在档案里手填全新的自建 WSS 地址也会一直被
/// 旧值挡死（报错 `请求非法: 官方默认边缘线路...`）。因此在读取、保存、更新、激活时统一
/// 先归一旧残留，让用户的正常修改正常生效；写盘后磁盘档案不再含 `official`。
fn normalize_legacy_profile_edge(profile: &mut StoredProfile) -> bool {
    let mut changed = false;
    let mode_official = profile
        .edge_mode
        .as_deref()
        .map(str::trim)
        .is_some_and(|m| m.eq_ignore_ascii_case("official"));
    if mode_official {
        let has_url = profile
            .edge_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|u| !u.is_empty());
        if has_url {
            profile.edge_mode = Some(EdgeMode::Custom.as_str().to_string());
        } else {
            // 原官方域名来自已删除的内置常量、档案中没有地址：干净回到关闭（off）。
            profile.edge_mode = None;
            profile.edge_url = None;
            profile.edge_connect_ip = None;
            profile.edge_connect_ip_mode = None;
        }
        changed = true;
    }

    let ip_official = profile
        .edge_connect_ip_mode
        .as_deref()
        .map(str::trim)
        .map(|raw| {
            raw.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect::<String>()
        })
        .is_some_and(|norm| norm == "officialauto");
    if ip_official {
        let has_ip = profile
            .edge_connect_ip
            .as_deref()
            .map(str::trim)
            .is_some_and(|ip| !ip.is_empty());
        profile.edge_connect_ip_mode = Some(if has_ip {
            EdgeConnectIpMode::Custom.as_str().to_string()
        } else {
            EdgeConnectIpMode::AutoDns.as_str().to_string()
        });
        changed = true;
    }
    changed
}
/// 配置中的边缘模式（缺省按 `url` 非空推 `custom`）。
fn config_edge_mode(config: &Config) -> Option<EdgeMode> {
    config.edge.as_ref().map(|e| e.edge_mode())
}

/// 配置中的固定连接 IP 模式（缺省 `auto_dns`）。
fn config_connect_ip_mode(config: &Config) -> EdgeConnectIpMode {
    config
        .edge
        .as_ref()
        .map(|e| e.resolved_connect_ip_mode())
        .unwrap_or(EdgeConnectIpMode::AutoDns)
}

/// 档案可保存的固定连接 IP 模式（原样保留 `custom`，配合 `edge_connect_ip` 使用）。
fn storable_connect_ip_mode(mode: EdgeConnectIpMode) -> &'static str {
    mode.as_str()
}

/// 校验并归一化档案里的固定连接 IP。
fn parse_profile_connect_ip(raw: Option<&str>) -> Result<Option<String>, ConfigStoreError> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let ip: std::net::IpAddr = raw
        .parse()
        .map_err(|_| ConfigStoreError::Invalid(format!("固定连接 IP 非法：{raw}")))?;
    Ok(Some(ip.to_string()))
}

/// 配置里保存为档案字段的固定连接 IP。
fn config_connect_ip(config: &Config) -> Option<String> {
    config
        .edge
        .as_ref()
        .filter(|e| e.resolved_connect_ip_mode() == EdgeConnectIpMode::Custom)
        .and_then(|e| e.connect_ip)
        .map(|ip| ip.to_string())
}

/// 磁盘文件根结构。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileFile {
    pub version: u32,
    #[serde(default)]
    pub profiles: Vec<StoredProfile>,
}

impl Default for ProfileFile {
    fn default() -> Self {
        Self {
            version: FILE_VERSION,
            profiles: Vec::new(),
        }
    }
}

/// 档案文件存储。
pub struct ProfileStore {
    path: PathBuf,
}

impl ProfileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 读取档案文件；不存在时返回空目录（首次使用不需要迁移步骤）。
    pub fn load(&self) -> Result<ProfileFile, ConfigStoreError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ProfileFile::default()),
            Err(e) => {
                return Err(ConfigStoreError::Unavailable(format!(
                    "读取网络配置档案失败: {}（{e}）",
                    self.path.display()
                )))
            }
        };
        let file: ProfileFile = serde_json::from_str(&text).map_err(|_| {
            // 文件里含 PSK：解析错误文本可能带出片段，绝不回显原文。
            ConfigStoreError::Unavailable("网络配置档案文件解析失败（内容损坏或版本不兼容）".into())
        })?;
        if !(MIN_FILE_VERSION..=FILE_VERSION).contains(&file.version) {
            return Err(ConfigStoreError::Unavailable(format!(
                "网络配置档案版本 {} 不受支持（当前支持 {}..={FILE_VERSION}）",
                file.version, MIN_FILE_VERSION
            )));
        }
        // v1 → v2：新字段都有默认值，读入后在内存里就地升级，下次保存即写成 v2。
        // 同时归一旧档案里残留的 official / official_auto，避免阻断后续编辑/激活。
        let mut file = ProfileFile {
            version: FILE_VERSION,
            ..file
        };
        for p in &mut file.profiles {
            normalize_legacy_profile_edge(p);
        }
        Ok(file)
    }

    /// 原子写入（临时文件 + rename + 目录 fsync，Unix 下 0600）。
    ///
    /// 复用 `config_store::atomic_write`：临时文件名带 PID + 纳秒后缀，不会与
    /// 崩溃残留或并发写者撞名；目录 fsync 保证重命名在掉电后仍可见。
    pub fn save(&self, file: &ProfileFile) -> Result<(), ConfigStoreError> {
        // 落盘前清掉所有档案中残留的退役字段，确保磁盘 JSON 不再含 official。
        let mut clean = file.clone();
        for p in &mut clean.profiles {
            normalize_legacy_profile_edge(p);
        }
        let json = serde_json::to_vec_pretty(&clean)
            .map_err(|_| ConfigStoreError::Internal("序列化档案失败".into()))?;
        crate::config_store::atomic_write(&self.path, &json)
            .map_err(|e| ConfigStoreError::Unavailable(format!("写入网络配置档案失败: {e}")))
    }
}

/// 网段的网络地址（`10.77.3.1/24` → `10.77.3.0/24`）。
pub fn network_of(cidr: &IpNet) -> IpNet {
    cidr.trunc()
}

/// 解析并规范化用户填写的虚拟网段 / 地址。
///
/// 只接受 IPv4、前缀 16..=30：更宽的段（/8、/12）会与太多本机网段冲突，
/// 更窄的 /31、/32 在双节点之外没有可用地址空间。
pub fn parse_virtual_ipv4(raw: &str) -> Result<IpNet, ConfigStoreError> {
    let value = raw.trim();
    let net: IpNet = value.parse().map_err(|_| {
        ConfigStoreError::Invalid("虚拟网段必须是 IPv4 CIDR，例如 10.77.3.1/24".into())
    })?;
    if !net.addr().is_ipv4() {
        return Err(ConfigStoreError::Invalid("虚拟网段目前只支持 IPv4".into()));
    }
    let prefix = net.prefix_len();
    if !(16..=30).contains(&prefix) {
        return Err(ConfigStoreError::Invalid(format!(
            "虚拟网段前缀必须在 /16 ~ /30 之间（收到 /{prefix}）"
        )));
    }
    Ok(net)
}

/// 两段是否重叠。
pub fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    network_of(a) == network_of(b) || a.contains(&b.addr()) || b.contains(&a.addr())
}

/// 收集已占用网段：档案 + 当前生效配置 + 本机物理网段。
///
/// 返回 `(网段, 来源类型, 面向用户的说明)`，顺序稳定（档案 → 当前 → 本机），
/// 便于前端直接展示「为什么这个段不能用」。
pub fn occupied_cidrs(
    file: &ProfileFile,
    current: Option<&Config>,
    host_subnets: &[IpNet],
    skip_profile: Option<&str>,
) -> Vec<(IpNet, String, String)> {
    let mut out: Vec<(IpNet, String, String)> = Vec::new();
    for profile in &file.profiles {
        if Some(profile.id.as_str()) == skip_profile {
            continue;
        }
        if let Ok(net) = parse_virtual_ipv4(&profile.virtual_ipv4) {
            // 档案里存的是「地址/前缀」（如 10.77.133.222/24），对外统一成网段
            // （10.77.133.0/24）。否则同一张网卡会被当成两个网段，产生自冲突。
            out.push((network_of(&net), "profile".into(), profile.name.clone()));
        }
    }
    if let Some(config) = current {
        if config.is_network_configured() {
            if let Some(net) = config.virtual_ipv4 {
                out.push((network_of(&net), "current".into(), "当前生效配置".into()));
            }
        }
    }
    for net in host_subnets {
        out.push((network_of(net), "host".into(), "本机网段".into()));
    }
    out
}

/// 从 `10.77.N.0/24` 池里挑第一个空闲段（返回 `<N>.1/24`）。
pub fn allocate_virtual_ipv4(
    occupied: &[(IpNet, String, String)],
) -> Result<IpNet, ConfigStoreError> {
    for second in 1..=POOL_SECOND_OCTET_MAX {
        let candidate: IpNet = format!("10.77.{second}.1/24").parse().unwrap();
        let taken = occupied.iter().any(|(net, _, _)| overlaps(&candidate, net));
        if !taken {
            return Ok(candidate);
        }
    }
    Err(ConfigStoreError::Invalid(
        "10.77.0.0/16 内的可用 /24 已耗尽，请手动指定虚拟网段".into(),
    ))
}

/// 校验候选网段不和任何已占用段重叠，冲突时给出具体来源。
fn ensure_free(
    candidate: &IpNet,
    occupied: &[(IpNet, String, String)],
) -> Result<(), ConfigStoreError> {
    for (net, source, label) in occupied {
        if overlaps(candidate, net) {
            let kind = match source.as_str() {
                "profile" => format!("档案「{label}」"),
                "current" => "当前生效配置".to_string(),
                _ => format!("本机网段 {label}"),
            };
            return Err(ConfigStoreError::Conflict(format!(
                "虚拟网段 {candidate} 与{kind}重叠（{net}），请换一个网段"
            )));
        }
    }
    Ok(())
}

/// 创建档案（只写档案文件，不改 `node.toml`）。
pub fn create_profile(
    file: &mut ProfileFile,
    request: &NetworkProfileCreateRequest,
    current: Option<&Config>,
    host_subnets: &[IpNet],
) -> Result<StoredProfile, ConfigStoreError> {
    create_profile_with_node(file, request, current, host_subnets, None)
}

/// 创建档案的完整版本：可注入本机 NodeId，从而按网络身份派生虚拟地址（N1）。
pub fn create_profile_with_node(
    file: &mut ProfileFile,
    request: &NetworkProfileCreateRequest,
    current: Option<&Config>,
    host_subnets: &[IpNet],
    node_id: Option<&NodeId>,
) -> Result<StoredProfile, ConfigStoreError> {
    if !request.confirm {
        return Err(ConfigStoreError::Invalid(
            "创建网络配置档案必须显式确认（confirm=true）".into(),
        ));
    }
    let name = request.name.trim();
    if name.is_empty() {
        return Err(ConfigStoreError::Invalid("档案名称不能为空".into()));
    }
    if name.chars().count() > MAX_PROFILE_NAME {
        return Err(ConfigStoreError::Invalid(format!(
            "档案名称过长（最多 {MAX_PROFILE_NAME} 字符）"
        )));
    }
    if file.profiles.iter().any(|p| p.name == name) {
        return Err(ConfigStoreError::Conflict(format!(
            "已存在同名档案「{name}」，请换一个名称"
        )));
    }

    let scenario = request
        .scenario
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SCENARIO)
        .to_string();
    if !is_known_scenario(&scenario) {
        return Err(ConfigStoreError::Invalid(format!(
            "未知场景「{scenario}」：场景必须来自 /api/v1/node/profiles 的 scenario 目录"
        )));
    }

    let icon = match request.icon.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() => {
            if !is_known_icon(value) {
                return Err(ConfigStoreError::Invalid(format!(
                    "未知节点图标「{value}」：可选 {PROFILE_ICONS:?}"
                )));
            }
            value.to_string()
        }
        // 场景自带建议图标时优先，否则用默认图标。
        _ => scenario_icon(&scenario).unwrap_or_else(default_icon),
    };

    let color = match request.color.as_deref() {
        Some(value) if !value.trim().is_empty() => normalize_color(value)
            .ok_or_else(|| ConfigStoreError::Invalid("颜色必须是 #RRGGBB 形式".into()))?,
        _ => PROFILE_COLORS[file.profiles.len() % PROFILE_COLORS.len()].to_string(),
    };

    let network_name = match request.network_name.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() => {
            if value.chars().count() > 128 {
                return Err(ConfigStoreError::Invalid(
                    "网络标识过长（最多 128 字符）".into(),
                ));
            }
            value.to_string()
        }
        _ => generated_network_name(),
    };

    let psk = match request.psk.as_deref() {
        Some(value) if !value.trim().is_empty() => {
            if value.chars().count() > 256 {
                return Err(ConfigStoreError::Invalid(
                    "网络凭据过长（最多 256 字符）".into(),
                ));
            }
            value.to_string()
        }
        // N1：新网络的凭据是给人传递的 base32 口令，不再是 64 位 hex。
        _ => crate::config_store::generated_network_secret(),
    };

    // 同一 network_name 配不同凭据 = 两个「同名但不同网络」，几乎肯定是笔误。
    if let Some(same) = file
        .profiles
        .iter()
        .find(|p| p.network_name == network_name && p.psk != psk)
    {
        return Err(ConfigStoreError::Conflict(format!(
            "网络标识「{network_name}」已被档案「{}」使用且凭据不同：同一网络必须共用同一份凭据",
            same.name
        )));
    }

    let occupied = occupied_cidrs(file, current, host_subnets, None);
    let (virtual_ipv4, virtual_ipv4_auto) = match request.virtual_ipv4.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() => {
            let parsed = parse_virtual_ipv4(value)?;
            ensure_free(&parsed, &occupied)?;
            (parsed, false)
        }
        // N1：留空 = 由（网络名, 口令, 本机 NodeId）派生，两端离线也能算出同一网段。
        _ => match node_id {
            Some(id) => {
                let key = mobihop_crypto::kdf::psk(&network_name, &psk);
                let derived = IpNet::V4(crate::vnet::derive_virtual_ipv4(&key, id));
                // 同一网络的多个档案本来共用一个 /24，允许重叠；其他仍是冲突。
                let shared_with_network = file.profiles.iter().any(|p| {
                    p.network_name == network_name
                        && p.psk == psk
                        && parse_virtual_ipv4(&p.virtual_ipv4).ok() == Some(derived)
                }) || current.is_some_and(|c| {
                    c.network_name == network_name
                        && c.psk == psk
                        && c.virtual_ipv4 == Some(derived)
                });
                if !shared_with_network {
                    ensure_free(&derived, &occupied).map_err(|e| match e {
                        ConfigStoreError::Conflict(msg) => ConfigStoreError::Conflict(format!(
                            "{msg}（自动派生网段与本机物理网段冲突，请手动指定虚拟网段）"
                        )),
                        other => other,
                    })?;
                }
                (derived, true)
            }
            None => (allocate_virtual_ipv4(&occupied)?, false),
        },
    };

    let edge_url = request
        .edge_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(normalize_edge_url);
    ensure_request_profile_edge_supported(
        request.edge_mode.as_deref(),
        request.edge_connect_ip_mode.as_deref(),
    )?;
    let mut edge_mode = match request
        .edge_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(
            EdgeMode::parse(raw)
                .ok_or_else(|| ConfigStoreError::Invalid(format!("未知边缘模式「{raw}」")))?
                .as_str()
                .to_string(),
        ),
        None => None,
    };
    let connect_ip = parse_profile_connect_ip(request.edge_connect_ip.as_deref())?;
    let mut connect_ip_mode = match request
        .edge_connect_ip_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(
            EdgeConnectIpMode::parse(raw)
                .ok_or_else(|| ConfigStoreError::Invalid(format!("未知固定连接 IP 模式「{raw}」")))?
                .as_str()
                .to_string(),
        ),
        None => None,
    };
    if edge_mode.is_none() && edge_url.is_some() {
        edge_mode = Some("custom".into());
    }

    if edge_mode.as_deref() != Some("custom") && connect_ip.is_some() {
        return Err(ConfigStoreError::Invalid(
            "固定连接 IP 仅在手动边缘模式下可用".into(),
        ));
    }

    if edge_mode.as_deref() == Some("custom") && edge_url.is_none() {
        return Err(ConfigStoreError::Invalid(
            "手动边缘模式必须填写边缘房间地址".into(),
        ));
    }
    if connect_ip.is_some() && connect_ip_mode.is_none() {
        connect_ip_mode = Some(EdgeConnectIpMode::Custom.as_str().into());
    }
    if connect_ip.is_none()
        && connect_ip_mode.as_deref() == Some(EdgeConnectIpMode::Custom.as_str())
    {
        return Err(ConfigStoreError::Invalid(
            "手动固定连接 IP 模式必须填写固定连接 IP".into(),
        ));
    }
    if let Some(port) = request.listen_port {
        if port < 1024 {
            return Err(ConfigStoreError::Invalid(format!(
                "监听端口必须在 1024~65535 之间（收到 {port}）"
            )));
        }
    }

    let now = now_ms();
    let profile = StoredProfile {
        id: random_hex(8),
        name: name.to_string(),
        scenario,
        icon,
        color,
        network_name,
        psk,
        virtual_ipv4: virtual_ipv4.to_string(),
        virtual_ipv4_auto,
        relays: request.relays.clone().unwrap_or_default(),
        seeds: Vec::new(),
        edge_url,
        edge_mode,
        edge_connect_ip_mode: connect_ip_mode,
        edge_connect_ip: connect_ip,
        trusted_issuer_pubkey: None,
        listen_port: request.listen_port,
        temporary: false,
        restore_profile_id: None,
        joined_from_invite: false,
        inviter_node_id: None,
        expires_at_ms: None,
        invite_session_id: None,
        created_at_ms: now,
        updated_at_ms: now,
    };
    file.profiles.push(profile.clone());
    Ok(profile)
}

/// 当前生效配置对应的档案 id（网络名与凭据都相同才算同一个网络）。
pub fn active_profile_id(file: &ProfileFile, current: Option<&Config>) -> Option<String> {
    let config = current?;
    file.profiles
        .iter()
        .find(|p| p.network_name == config.network_name && p.psk == config.psk)
        .map(|p| p.id.clone())
}

/// 读取当前生效档案的图标与配色（节点启动时写入签名描述符，供对端拓扑展示档案外观）。
pub fn active_profile_appearance(path: &Path, config: &Config) -> Option<(String, String)> {
    let file = ProfileStore::new(path).load().ok()?;
    let id = active_profile_id(&file, Some(config))?;
    let profile = file.profiles.iter().find(|p| p.id == id)?;
    Some((profile.icon.clone(), profile.color.clone()))
}

/// 当用户通过控制面直接保存 `node.toml`（网络标识 / 凭据 / 虚拟 IPv4 / Seed / 中继）时，
/// 若修改前配置对应某个已激活档案，则将该档案的网络级字段同步回写，避免「档案与当前生效配置漂移」。
///
/// 返回 `true` 表示确实改动了档案条目，需要落盘。
pub fn sync_active_profile(
    file: &mut ProfileFile,
    old_config: &Config,
    new_config: &Config,
) -> bool {
    let Some(active_id) = active_profile_id(file, Some(old_config)) else {
        return false;
    };
    let Some(profile) = file.profiles.iter_mut().find(|p| p.id == active_id) else {
        return false;
    };
    let next_relays: Vec<NodeConfigRelay> = new_config
        .relays
        .iter()
        .map(|relay| NodeConfigRelay {
            addr: relay.addr.to_string(),
            node_id: relay.node_id.clone(),
            priority: relay.priority,
            blind: relay.blind,
            tcp: relay.tcp,
        })
        .collect();
    let next_seeds: Vec<NodeConfigSeed> = new_config
        .seeds
        .iter()
        .map(|seed| NodeConfigSeed {
            addr: seed.addr.to_string(),
            node_id: seed.node_id.clone(),
            identity_pubkey: seed.identity_pubkey.clone(),
            ws: seed.ws.clone(),
            ws_fingerprint: seed.ws_fingerprint.clone(),
            ws_only: seed.ws_only,
            ws_connect_ip: seed.ws_connect_ip.map(|ip| ip.to_string()),
            ws_insecure_skip_verify: seed.ws_insecure_skip_verify,
            tcp: seed.tcp,
        })
        .collect();
    let next_ipv4 = new_config
        .virtual_ipv4
        .map(|n| n.to_string())
        .unwrap_or_else(|| profile.virtual_ipv4.clone());
    let next_edge_url = new_config
        .edge
        .as_ref()
        .filter(|e| e.edge_mode() == EdgeMode::Custom)
        .map(|e| e.url.trim().to_string())
        .filter(|v| !v.is_empty());
    let next_edge_mode = config_edge_mode(new_config).map(|m| m.as_str().to_string());
    let next_connect_ip_mode = new_config
        .edge
        .as_ref()
        .map(|e| storable_connect_ip_mode(e.resolved_connect_ip_mode()).to_string());
    let next_connect_ip = config_connect_ip(new_config);

    let changed = profile.network_name != new_config.network_name
        || profile.psk != new_config.psk
        || profile.trusted_issuer_pubkey != new_config.trusted_issuer_pubkey
        || profile.virtual_ipv4 != next_ipv4
        || profile.virtual_ipv4_auto != new_config.virtual_ipv4_auto
        || profile.relays != next_relays
        || profile.seeds != next_seeds
        || profile.edge_url != next_edge_url
        || profile.edge_mode != next_edge_mode
        || profile.edge_connect_ip_mode != next_connect_ip_mode
        || profile.edge_connect_ip != next_connect_ip;
    if !changed {
        return false;
    }
    profile.network_name = new_config.network_name.clone();
    profile.psk = new_config.psk.clone();
    profile.trusted_issuer_pubkey = new_config.trusted_issuer_pubkey.clone();
    profile.virtual_ipv4 = next_ipv4;
    profile.virtual_ipv4_auto = new_config.virtual_ipv4_auto;
    profile.relays = next_relays;
    profile.seeds = next_seeds;
    profile.edge_url = next_edge_url;
    profile.edge_mode = next_edge_mode;
    profile.edge_connect_ip_mode = next_connect_ip_mode;
    profile.edge_connect_ip = next_connect_ip;
    profile.updated_at_ms = now_ms();
    true
}

/// 生成对外安全视图（不含 PSK）。
pub fn catalog(
    file: &ProfileFile,
    current: Option<&Config>,
    host_subnets: &[IpNet],
) -> NetworkProfileCatalog {
    let active_id = active_profile_id(file, current);
    let occupied = occupied_cidrs(file, current, host_subnets, None);
    let suggested = allocate_virtual_ipv4(&occupied)
        .map(|net| net.to_string())
        .unwrap_or_else(|_| String::new());
    let profiles = file
        .profiles
        .iter()
        .map(|profile| {
            let net = parse_virtual_ipv4(&profile.virtual_ipv4)
                .ok()
                .map(|net| network_of(&net));
            // 冲突只作为历史数据回显：新建时已经拒绝，出现即说明被外部改过配置。
            // 这里**排除自己的档案条目**（而不是粗暴地跳过所有同网段条目）：
            // 本机物理网段若真的和虚拟网段相同，仍必须提示。
            let own_others = occupied_cidrs(file, current, host_subnets, Some(&profile.id));
            let active_self = Some(profile.id.as_str()) == active_id.as_deref();
            let current_is_self = active_self
                && current
                    .and_then(|c| c.virtual_ipv4)
                    .map(|net| network_of(&net))
                    .zip(net)
                    .is_some_and(|(current, own)| current == own);
            let conflict = net.and_then(|net| {
                own_others
                    .iter()
                    .find(|(other, source, _)| {
                        !(source == "current" && current_is_self) && overlaps(&net, other)
                    })
                    .map(|(other, _, label)| format!("与 {label} 的 {other} 重叠"))
            });
            NetworkProfile {
                id: profile.id.clone(),
                name: profile.name.clone(),
                scenario: profile.scenario.clone(),
                icon: profile.icon.clone(),
                color: profile.color.clone(),
                network_name: profile.network_name.clone(),
                virtual_ipv4: profile.virtual_ipv4.clone(),
                virtual_ipv4_auto: profile.virtual_ipv4_auto,
                psk_configured: !profile.psk.is_empty(),
                seed_count: profile.seeds.len(),
                relay_count: profile.relays.len(),
                relays: profile.relays.clone(),
                seeds: profile.seeds.clone(),
                edge_url: profile.edge_url.clone().or_else(|| {
                    if active_self {
                        current
                            .and_then(|c| c.edge.as_ref())
                            .filter(|e| e.edge_mode() == EdgeMode::Custom)
                            .map(|e| e.url.trim().to_string())
                            .filter(|v| !v.is_empty())
                    } else {
                        None
                    }
                }),
                edge_mode: {
                    let effective_url = profile.edge_url.as_deref().or_else(|| {
                        if active_self {
                            current
                                .and_then(|c| c.edge.as_ref())
                                .filter(|e| e.edge_mode() == EdgeMode::Custom)
                                .map(|e| e.url.as_str())
                        } else {
                            None
                        }
                    });
                    profile_edge_mode(profile.edge_mode.as_deref(), effective_url)
                        .map(|m| m.as_str().to_string())
                },
                edge_connect_ip_mode: {
                    let stored = profile
                        .edge_connect_ip_mode
                        .as_deref()
                        .and_then(EdgeConnectIpMode::parse);
                    Some(
                        stored
                            .or_else(|| {
                                if active_self {
                                    current.map(config_connect_ip_mode)
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(EdgeConnectIpMode::AutoDns)
                            .api_name()
                            .to_string(),
                    )
                },
                edge_connect_ip: profile.edge_connect_ip.clone().or_else(|| {
                    if active_self {
                        current.and_then(config_connect_ip)
                    } else {
                        None
                    }
                }),
                listen_port: profile.listen_port,
                active: active_self,
                conflict,
                temporary: profile.temporary,
                joined_from_invite: profile.joined_from_invite,
                expires_at_ms: profile.expires_at_ms,
                created_at_ms: profile.created_at_ms,
                updated_at_ms: profile.updated_at_ms,
            }
        })
        .collect();
    NetworkProfileCatalog {
        profiles,
        active_id,
        current_network_name: current
            .filter(|c| c.is_network_configured())
            .map(|c| c.network_name.clone()),
        suggested_virtual_ipv4: suggested,
        occupied: occupied
            .into_iter()
            .map(|(net, source, label)| OccupiedCidr {
                cidr: net.to_string(),
                source,
                label,
            })
            .collect(),
        scenarios: scenario_catalog_for_ui(),
    }
}

fn scenario_catalog_for_ui() -> Vec<ProfileScenario> {
    mhop_rpc::profiles::scenario_catalog()
}

/// 按 id 找档案。
pub fn find_profile<'a>(
    file: &'a ProfileFile,
    id: &str,
) -> Result<&'a StoredProfile, ConfigStoreError> {
    if !is_valid_profile_id(id) {
        return Err(ConfigStoreError::Invalid("档案 id 格式非法".into()));
    }
    file.profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| ConfigStoreError::NotFound(format!("网络配置档案 {id} 不存在")))
}

/// 删除档案；返回是否删掉的是「当前激活」的那一份。
pub fn remove_profile(
    file: &mut ProfileFile,
    current: Option<&Config>,
    id: &str,
) -> Result<bool, ConfigStoreError> {
    let profile = find_profile(file, id)?;
    let was_active = active_profile_id(file, current).as_deref() == Some(id);
    let id = profile.id.clone();
    file.profiles.retain(|p| p.id != id);
    Ok(was_active)
}

/// 编辑一份档案（未激活档案同样可编辑；校验与创建同一套规则）。
///
/// 返回 `(更新后的档案克隆, 是否为当前激活档案)` —— 激活档案由上层同步写回
/// `node.toml` 网络身份。`psk` 缺省/空白 = 保持不变；手填虚拟网段且未显式
/// 给出 `virtual_ipv4_auto` 时自动切为固定地址（与配置草稿手填页签一致）。
pub fn update_profile(
    file: &mut ProfileFile,
    current: Option<&Config>,
    host_subnets: &[IpNet],
    id: &str,
    request: &NetworkProfileUpdateRequest,
) -> Result<(StoredProfile, bool), ConfigStoreError> {
    if !request.confirm {
        return Err(ConfigStoreError::Invalid(
            "更新网络配置档案必须显式确认（confirm=true）".into(),
        ));
    }
    if !is_valid_profile_id(id) {
        return Err(ConfigStoreError::Invalid("档案 id 格式非法".into()));
    }
    let index = file
        .profiles
        .iter()
        .position(|p| p.id == id)
        .ok_or_else(|| ConfigStoreError::NotFound(format!("网络配置档案 {id} 不存在")))?;
    // 先归一磁盘里旧版本残留的 official / official_auto，再应用用户本次的新请求。
    normalize_legacy_profile_edge(&mut file.profiles[index]);
    ensure_request_profile_edge_supported(
        request.edge_mode.as_deref(),
        request.edge_connect_ip_mode.as_deref(),
    )?;
    // 激活判定必须在改动前算（改名/换凭据后与当前配置的配对会变）。
    let was_active = active_profile_id(file, current).as_deref() == Some(id);
    let existing_cidr = parse_virtual_ipv4(&file.profiles[index].virtual_ipv4).ok();

    if let Some(raw_name) = request.name.as_deref() {
        let name = raw_name.trim();
        if name.is_empty() {
            return Err(ConfigStoreError::Invalid("档案名称不能为空".into()));
        }
        if name.chars().count() > MAX_PROFILE_NAME {
            return Err(ConfigStoreError::Invalid(format!(
                "档案名称过长（最多 {MAX_PROFILE_NAME} 字符）"
            )));
        }
        if file
            .profiles
            .iter()
            .enumerate()
            .any(|(i, p)| i != index && p.name == name)
        {
            return Err(ConfigStoreError::Conflict(format!(
                "已存在同名档案「{name}」，请换一个名称"
            )));
        }
    }
    if let Some(icon) = request.icon.as_deref().map(str::trim) {
        if !icon.is_empty() && !is_known_icon(icon) {
            return Err(ConfigStoreError::Invalid(format!(
                "未知节点图标「{icon}」：可选 {PROFILE_ICONS:?}"
            )));
        }
    }
    let normalized_color = match request.color.as_deref() {
        Some(value) if !value.trim().is_empty() => Some(
            normalize_color(value)
                .ok_or_else(|| ConfigStoreError::Invalid("颜色必须是 #RRGGBB 形式".into()))?,
        ),
        _ => None,
    };
    let network_name = match request.network_name.as_deref() {
        Some(value) => {
            let value = value.trim();
            if value.is_empty() {
                return Err(ConfigStoreError::Invalid("网络标识不能为空".into()));
            }
            if value.chars().count() > 128 {
                return Err(ConfigStoreError::Invalid(
                    "网络标识过长（最多 128 字符）".into(),
                ));
            }
            Some(value.to_string())
        }
        None => None,
    };
    let new_psk = match request.psk.as_deref() {
        Some(value) if !value.trim().is_empty() => {
            if value.chars().count() > 256 {
                return Err(ConfigStoreError::Invalid(
                    "网络凭据过长（最多 256 字符）".into(),
                ));
            }
            Some(value.to_string())
        }
        _ => None,
    };
    let parsed_cidr = match request.virtual_ipv4.as_deref() {
        Some(value) if !value.trim().is_empty() => Some(parse_virtual_ipv4(value.trim())?),
        _ => None,
    };
    if let Some(parsed) = &parsed_cidr {
        // 与自身现行网段相同 = 没改地址，不因「当前生效配置」占用而误拒。
        if Some(parsed) != existing_cidr.as_ref() {
            let occupied = occupied_cidrs(file, current, host_subnets, Some(id));
            ensure_free(parsed, &occupied)?;
        }
    }

    let effective_network = network_name
        .clone()
        .unwrap_or_else(|| file.profiles[index].network_name.clone());
    let effective_psk = new_psk
        .clone()
        .unwrap_or_else(|| file.profiles[index].psk.clone());
    // 同一 network_name 配不同凭据 = 两个「同名但不同网络」（与创建时同一条纪律，排除自身）。
    if let Some(same) =
        file.profiles.iter().enumerate().find(|(i, p)| {
            *i != index && p.network_name == effective_network && p.psk != effective_psk
        })
    {
        return Err(ConfigStoreError::Conflict(format!(
            "网络标识「{effective_network}」已被档案「{}」使用且凭据不同：同一网络必须共用同一份凭据",
            same.1.name
        )));
    }
    if let Some(port) = request.listen_port {
        if port < 1024 {
            return Err(ConfigStoreError::Invalid(format!(
                "监听端口必须在 1024~65535 之间（收到 {port}）"
            )));
        }
    }
    let identity_changed = network_name
        .as_deref()
        .is_some_and(|n| n != file.profiles[index].network_name)
        || new_psk
            .as_deref()
            .is_some_and(|p| p != file.profiles[index].psk);
    let profile = &mut file.profiles[index];
    if identity_changed {
        // 网络名或凭据改变意味着可能换了另一个网络，旧网络的签发者锚点不得沿用。
        profile.trusted_issuer_pubkey = None;
    }
    if let Some(name) = request.name.as_deref() {
        profile.name = name.trim().to_string();
    }
    if let Some(icon) = request
        .icon
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        profile.icon = icon.to_string();
    }
    if let Some(color) = normalized_color {
        profile.color = color;
    }
    if let Some(network_name) = network_name {
        profile.network_name = network_name;
    }
    if let Some(psk) = new_psk {
        profile.psk = psk;
    }
    if let Some(parsed) = parsed_cidr {
        profile.virtual_ipv4 = parsed.to_string();
        if request.virtual_ipv4_auto.is_none() {
            profile.virtual_ipv4_auto = false;
        }
    }
    if let Some(auto) = request.virtual_ipv4_auto {
        profile.virtual_ipv4_auto = auto;
    }
    if let Some(raw_mode) = request.edge_mode.as_deref() {
        let raw_mode = raw_mode.trim();
        if !raw_mode.is_empty() {
            let parsed = EdgeMode::parse(raw_mode)
                .ok_or_else(|| ConfigStoreError::Invalid(format!("未知边缘模式「{raw_mode}」")))?;
            profile.edge_mode = Some(parsed.as_str().to_string());
        }
    }
    if let Some(raw_mode) = request.edge_connect_ip_mode.as_deref() {
        let raw_mode = raw_mode.trim();
        if !raw_mode.is_empty() {
            let parsed = EdgeConnectIpMode::parse(raw_mode).ok_or_else(|| {
                ConfigStoreError::Invalid(format!("未知固定连接 IP 模式「{raw_mode}」"))
            })?;
            profile.edge_connect_ip_mode = Some(storable_connect_ip_mode(parsed).to_string());
        }
    }
    if let Some(raw_ip) = request.edge_connect_ip.as_deref() {
        profile.edge_connect_ip = parse_profile_connect_ip(Some(raw_ip))?;
        if profile.edge_connect_ip.is_some() {
            profile.edge_connect_ip_mode = Some(EdgeConnectIpMode::Custom.as_str().into());
        } else if profile.edge_connect_ip_mode.as_deref()
            == Some(EdgeConnectIpMode::Custom.as_str())
        {
            profile.edge_connect_ip_mode = Some(EdgeConnectIpMode::AutoDns.as_str().into());
        }
    }
    if let Some(edge_url) = request.edge_url.as_deref() {
        let edge_url = edge_url.trim();
        if edge_url.is_empty() {
            profile.edge_url = None;
        } else {
            profile.edge_url = Some(normalize_edge_url(edge_url));
            // 旧客户端只传 edge_url 时自动映射为 custom。
            if profile.edge_mode.is_none() {
                profile.edge_mode = Some("custom".into());
            }
        }
    }
    // 模式与固定连接 IP 模式必须相容（编辑后再次校验）。
    let effective_mode =
        profile_edge_mode(profile.edge_mode.as_deref(), profile.edge_url.as_deref());
    if effective_mode == Some(EdgeMode::Custom) {
        if profile
            .edge_url
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            return Err(ConfigStoreError::Invalid(
                "手动边缘模式必须填写边缘房间地址".into(),
            ));
        }
        if profile.edge_connect_ip.is_some()
            && profile.edge_connect_ip_mode.as_deref() != Some(EdgeConnectIpMode::Custom.as_str())
        {
            profile.edge_connect_ip_mode = Some(EdgeConnectIpMode::Custom.as_str().into());
        }
        if profile.edge_connect_ip_mode.as_deref() == Some(EdgeConnectIpMode::Custom.as_str())
            && profile.edge_connect_ip.is_none()
        {
            return Err(ConfigStoreError::Invalid(
                "手动固定连接 IP 模式必须填写固定连接 IP".into(),
            ));
        }
    } else {
        profile.edge_connect_ip = None;
        if request
            .edge_connect_ip
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return Err(ConfigStoreError::Invalid(
                "固定连接 IP 仅在手动边缘模式下可用".into(),
            ));
        }
        if profile.edge_connect_ip_mode.as_deref() == Some(EdgeConnectIpMode::Custom.as_str()) {
            profile.edge_connect_ip_mode = Some(EdgeConnectIpMode::AutoDns.as_str().into());
        }
    }
    if let Some(port) = request.listen_port {
        profile.listen_port = Some(port);
    }
    if let Some(relays) = &request.relays {
        profile.relays = relays
            .iter()
            .filter(|r| !r.addr.trim().is_empty())
            .cloned()
            .collect();
    }
    if let Some(seeds) = &request.seeds {
        profile.seeds = seeds
            .iter()
            .filter(|s| !s.addr.trim().is_empty())
            .cloned()
            .collect();
    }
    profile.updated_at_ms = now_ms();
    Ok((profile.clone(), was_active))
}

/// 构造「激活档案」后的 `node.toml` 文本。
///
/// 只改网络身份字段：`network_name` / `psk` / `virtual_ipv4` / `seeds`；
/// 切换到**不同网络**时清空 `relays`（旧网络的中继不能拿去连新网络）。
/// 监听、接口、MTU、ACL、路由等机器级设置原样保留。
pub fn activate_candidate(
    current_text: &str,
    profile: &StoredProfile,
) -> Result<String, ConfigStoreError> {
    let mut normalized = profile.clone();
    normalize_legacy_profile_edge(&mut normalized);
    let profile = &normalized;
    let mut value: Value = toml::from_str(current_text)
        .map_err(|_| ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into()))?;
    let table = value
        .as_table_mut()
        .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;
    let current_network = table
        .get("network_name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    table.insert(
        "network_name".into(),
        Value::String(profile.network_name.clone()),
    );
    table.insert("psk".into(), Value::String(profile.psk.clone()));
    table.insert(
        "virtual_ipv4".into(),
        Value::String(profile.virtual_ipv4.clone()),
    );
    match profile
        .trusted_issuer_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(issuer) => {
            table.insert(
                "trusted_issuer_pubkey".into(),
                Value::String(issuer.to_string()),
            );
        }
        None => {
            table.remove("trusted_issuer_pubkey");
        }
    }
    if profile.virtual_ipv4_auto {
        table.insert("virtual_ipv4_auto".into(), Value::Boolean(true));
    } else {
        table.remove("virtual_ipv4_auto");
    }
    table.insert(
        "seeds".into(),
        Value::Array(
            profile
                .seeds
                .iter()
                .map(crate::config_store::seed_to_value)
                .collect(),
        ),
    );
    // N1：档案自带中继。切换网络时名单必须跟着换；同一网络则只在档案确实带中继时
    // 覆盖，避免把运行时手工补的中继冲掉。
    if current_network != profile.network_name || !profile.relays.is_empty() {
        table.insert(
            "relays".into(),
            Value::Array(
                profile
                    .relays
                    .iter()
                    .map(crate::config_store::relay_to_value)
                    .collect(),
            ),
        );
    }
    // 档案显式指定边缘模式 / 地址时写入 `edge`；未指定时保留当前边缘房间配置
    // （边缘房间按网络标识 + PSK 隔离房间，切网可复用同一 Worker 与优选固定 IP）。
    let stored_mode = profile_edge_mode(profile.edge_mode.as_deref(), profile.edge_url.as_deref());
    if let Some(edge_url) = profile
        .edge_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let edge_table = table
            .entry("edge".to_string())
            .or_insert_with(|| Value::Table(toml::map::Map::new()));
        if let Value::Table(t) = edge_table {
            t.remove("mode");
            t.remove("connect_ip_mode");
            t.remove("connect_ip");
            t.insert("url".into(), Value::String(normalize_edge_url(edge_url)));
            t.insert("mode".into(), Value::String("custom".into()));
            let connect_ip = profile
                .edge_connect_ip
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty());
            let ip_mode = profile
                .edge_connect_ip_mode
                .as_deref()
                .and_then(EdgeConnectIpMode::parse)
                .unwrap_or(if connect_ip.is_some() {
                    EdgeConnectIpMode::Custom
                } else {
                    EdgeConnectIpMode::AutoDns
                });
            match ip_mode {
                EdgeConnectIpMode::Custom => {
                    let raw_ip = connect_ip.ok_or_else(|| {
                        ConfigStoreError::Invalid("手动固定连接 IP 模式必须填写固定连接 IP".into())
                    })?;
                    let ip: std::net::IpAddr = raw_ip.parse().map_err(|_| {
                        ConfigStoreError::Invalid(format!("固定连接 IP 非法：{raw_ip}"))
                    })?;
                    t.insert("connect_ip_mode".into(), Value::String("custom".into()));
                    t.insert("connect_ip".into(), Value::String(ip.to_string()));
                }
                EdgeConnectIpMode::AutoDns => {
                    t.insert("connect_ip_mode".into(), Value::String("auto_dns".into()));
                }
            }
        }
    } else if profile.edge_mode.as_deref() == Some("custom")
        || profile.edge_connect_ip_mode.is_some()
    {
        if let Some(Value::Table(t)) = table.get_mut("edge") {
            if let Some(mode) = stored_mode {
                t.insert("mode".into(), Value::String(mode.as_str().into()));
            }
            if let Some(ip_mode) = profile.edge_connect_ip_mode.as_deref() {
                t.insert("connect_ip_mode".into(), Value::String(ip_mode.to_string()));
            }
        }
    }
    if let Some(port) = profile.listen_port {
        table.insert("listen".into(), Value::String(format!("[::]:{port}")));
        table.insert("listen_dual".into(), Value::Boolean(true));
    }
    toml::to_string_pretty(&value).map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))
}

/// 删除当前激活档案或清理孤儿配置时，把 `node.toml` 还原为「干净未入网」状态：
/// 清空 `network_name` / `psk` / `seeds` / `relays` / `virtual_ipv4_auto` / `exit_node`，
/// 保留监听地址、数据目录、MTU、边缘房间、云监测等本机级参数。
pub fn clear_active_network_candidate(current_text: &str) -> Result<String, ConfigStoreError> {
    let mut value: Value = toml::from_str(current_text)
        .map_err(|_| ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into()))?;
    let table = value
        .as_table_mut()
        .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;

    table.insert("network_name".into(), Value::String(String::new()));
    table.insert("psk".into(), Value::String(String::new()));
    // 占位 CIDR 与首次安装的默认模板一致，保证 `Config::validate_static` 通过且启动时不分配路由。
    table.insert(
        "virtual_ipv4".into(),
        Value::String("10.77.0.1/24".to_string()),
    );
    table.remove("virtual_ipv4_auto");
    table.remove("exit_node");
    table.remove("trusted_issuer_pubkey");
    table.insert("seeds".into(), Value::Array(Vec::new()));
    table.insert("relays".into(), Value::Array(Vec::new()));
    toml::to_string_pretty(&value).map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))
}

fn normalize_edge_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_string()
    } else {
        format!("wss://{trimmed}")
    }
}

/// N3：把当前生效配置保存成一份档案（已存在同一网络 + 凭据时直接复用）。
///
/// 用于「用邀请链接加入新网络前，先把旧网络记下来」，这样结束临时协助时能一键回滚。
pub fn ensure_profile_for_current(
    file: &mut ProfileFile,
    config: &Config,
    host_subnets: &[IpNet],
) -> Result<StoredProfile, ConfigStoreError> {
    if let Some(existing) = file
        .profiles
        .iter_mut()
        .find(|p| p.network_name == config.network_name && p.psk == config.psk)
    {
        if existing.trusted_issuer_pubkey != config.trusted_issuer_pubkey {
            existing.trusted_issuer_pubkey = config.trusted_issuer_pubkey.clone();
            existing.updated_at_ms = now_ms();
        }
        return Ok(existing.clone());
    }
    let net = config.virtual_ipv4.ok_or_else(|| {
        ConfigStoreError::Invalid("当前配置没有虚拟网段，无法保存为可回滚的档案".into())
    })?;
    for host in host_subnets {
        // 当前虚拟网段自己的 TUN 路由会出现在 host_subnets 里；它不可能与
        // “保存当前配置”冲突，否则运行中的节点永远无法建立可回滚档案。
        // 更宽的物理网段（例如 /16 覆盖本网段）仍然要拦下。
        if *host == net.trunc() {
            continue;
        }
        if overlaps(&net, host) {
            return Err(ConfigStoreError::Conflict(format!(
                "当前虚拟网段 {net} 与本机物理网段 {host} 重叠，无法保存为档案"
            )));
        }
    }
    let now = now_ms();
    let profile = StoredProfile {
        id: random_hex(8),
        name: unique_profile_name(file, &config.network_name),
        scenario: DEFAULT_SCENARIO.to_string(),
        icon: "laptop".to_string(),
        color: PROFILE_COLORS[file.profiles.len() % PROFILE_COLORS.len()].to_string(),
        network_name: config.network_name.clone(),
        psk: config.psk.clone(),
        virtual_ipv4: net.to_string(),
        virtual_ipv4_auto: config.virtual_ipv4_auto,
        relays: config
            .relays
            .iter()
            .map(|relay| NodeConfigRelay {
                addr: relay.addr.to_string(),
                node_id: relay.node_id.clone(),
                priority: relay.priority,
                blind: relay.blind,
                tcp: relay.tcp,
            })
            .collect(),
        seeds: config
            .seeds
            .iter()
            .map(|seed| NodeConfigSeed {
                addr: seed.addr.to_string(),
                node_id: seed.node_id.clone(),
                identity_pubkey: seed.identity_pubkey.clone(),
                ws: seed.ws.clone(),
                ws_fingerprint: seed.ws_fingerprint.clone(),
                ws_only: seed.ws_only,
                ws_connect_ip: seed.ws_connect_ip.map(|ip| ip.to_string()),
                ws_insecure_skip_verify: seed.ws_insecure_skip_verify,
                tcp: seed.tcp,
            })
            .collect(),
        edge_url: config
            .edge
            .as_ref()
            .filter(|e| e.edge_mode() == EdgeMode::Custom)
            .map(|e| e.url.trim().to_string())
            .filter(|v| !v.is_empty()),
        edge_mode: config_edge_mode(config).map(|m| m.as_str().to_string()),
        edge_connect_ip_mode: config
            .edge
            .as_ref()
            .map(|e| storable_connect_ip_mode(e.resolved_connect_ip_mode()).to_string()),
        edge_connect_ip: config_connect_ip(config),
        trusted_issuer_pubkey: config.trusted_issuer_pubkey.clone(),
        listen_port: None,
        temporary: false,
        restore_profile_id: None,
        joined_from_invite: false,
        inviter_node_id: None,
        expires_at_ms: None,
        invite_session_id: None,
        created_at_ms: now,
        updated_at_ms: now,
    };
    file.profiles.push(profile.clone());
    Ok(profile)
}

/// N3：为「用邀请加入的网络」建一份临时档案。
///
/// `restore_profile_id` 指向加入前保存的旧网络档案；没有旧网络时为 `None`
/// （结束临时网络时保留当前网络，只清掉临时标记）。
pub fn create_temporary_profile(
    file: &mut ProfileFile,
    config: &Config,
    restore_profile_id: Option<String>,
    invite_session_id: Option<String>,
    inviter_node_id: Option<String>,
    expires_at_ms: Option<u64>,
) -> Result<StoredProfile, ConfigStoreError> {
    let net = config.virtual_ipv4.ok_or_else(|| {
        ConfigStoreError::Invalid("入网后配置缺少虚拟网段，无法建立临时档案".into())
    })?;
    let now = now_ms();
    let profile = StoredProfile {
        id: random_hex(8),
        name: unique_profile_name(file, &format!("{}（临时）", config.network_name)),
        scenario: DEFAULT_SCENARIO.to_string(),
        icon: "clock".to_string(),
        color: PROFILE_COLORS[file.profiles.len() % PROFILE_COLORS.len()].to_string(),
        network_name: config.network_name.clone(),
        psk: config.psk.clone(),
        virtual_ipv4: net.to_string(),
        virtual_ipv4_auto: config.virtual_ipv4_auto,
        relays: config
            .relays
            .iter()
            .map(|relay| NodeConfigRelay {
                addr: relay.addr.to_string(),
                node_id: relay.node_id.clone(),
                priority: relay.priority,
                blind: relay.blind,
                tcp: relay.tcp,
            })
            .collect(),
        seeds: config
            .seeds
            .iter()
            .map(|seed| NodeConfigSeed {
                addr: seed.addr.to_string(),
                node_id: seed.node_id.clone(),
                identity_pubkey: seed.identity_pubkey.clone(),
                ws: seed.ws.clone(),
                ws_fingerprint: seed.ws_fingerprint.clone(),
                ws_only: seed.ws_only,
                ws_connect_ip: seed.ws_connect_ip.map(|ip| ip.to_string()),
                ws_insecure_skip_verify: seed.ws_insecure_skip_verify,
                tcp: seed.tcp,
            })
            .collect(),
        edge_url: config
            .edge
            .as_ref()
            .filter(|e| e.edge_mode() == EdgeMode::Custom)
            .map(|e| e.url.trim().to_string())
            .filter(|v| !v.is_empty()),
        edge_mode: config_edge_mode(config).map(|m| m.as_str().to_string()),
        edge_connect_ip_mode: config
            .edge
            .as_ref()
            .map(|e| storable_connect_ip_mode(e.resolved_connect_ip_mode()).to_string()),
        edge_connect_ip: config_connect_ip(config),
        trusted_issuer_pubkey: config.trusted_issuer_pubkey.clone(),
        listen_port: None,
        temporary: true,
        restore_profile_id,
        joined_from_invite: true,
        inviter_node_id,
        expires_at_ms,
        invite_session_id,
        created_at_ms: now,
        updated_at_ms: now,
    };
    file.profiles.push(profile.clone());
    Ok(profile)
}

/// 结束临时网络：删除当前临时档案并给出要恢复的旧档案（可能不存在）。
///
/// 返回 `(被删除的临时档案, 恢复目标)`。若当前生效配置没有对应临时档案，返回 `None`。
pub fn end_temporary_network(
    file: &mut ProfileFile,
    current: Option<&Config>,
) -> Result<Option<(StoredProfile, Option<StoredProfile>)>, ConfigStoreError> {
    let Some(current) = current else {
        return Ok(None);
    };
    let temp = file
        .profiles
        .iter()
        .find(|p| p.temporary && p.network_name == current.network_name && p.psk == current.psk)
        .cloned();
    let Some(temp) = temp else {
        return Ok(None);
    };
    file.profiles.retain(|p| p.id != temp.id);
    let restore = temp
        .restore_profile_id
        .as_deref()
        .and_then(|id| file.profiles.iter().find(|p| p.id == id).cloned());
    Ok(Some((temp, restore)))
}

/// 生成不重名的档案名（追加 ` 2`、` 3`…）。
fn unique_profile_name(file: &ProfileFile, base: &str) -> String {
    let base = base.trim();
    let base = if base.is_empty() { "网络" } else { base };
    if !file.profiles.iter().any(|p| p.name == base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base} {n}");
        if !file.profiles.iter().any(|p| p.name == candidate) {
            return candidate;
        }
    }
    format!("{base} {}", random_hex(2))
}

/// 本机现有 IPv4 网段（用于避免档案网段撞上物理局域网）。
///
/// 只做只读探测；探测失败返回空（宁可少拦，不阻塞创建网络）。
pub fn host_subnets() -> Vec<IpNet> {
    #[cfg(target_os = "windows")]
    {
        windows_subnets()
    }
    #[cfg(target_os = "linux")]
    {
        linux_subnets()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Vec::new()
    }
}

/// 是否为 MobiHop 自己的 TUN 网卡。
///
/// 这些网卡承载的是**虚拟网段**，不能出现在「本机物理网段」里；否则当前生效
/// 档案会被自己的 TUN 地址判定为「与 本机网段 重叠」（真实误报）。
/// 默认接口名是 `mobihop0`，坏名字自愈后会变成 `mobihop0-2` / `mobihop0-3`，
/// 所以按前缀匹配。
#[cfg(any(test, target_os = "linux", target_os = "windows"))]
fn is_own_interface(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with("mobihop")
}

/// Windows：直接调用 IP Helper `GetAdaptersAddresses` 枚举本机 IPv4 地址。
///
/// 之前这里每次调用都 spawn 一个 `powershell Get-NetIPAddress`，进程启动要
/// 3–5 秒，而且 `profiles()` 一次请求还会调用两次——打开「网络管理」页面时
/// 卡片和节点会明显延迟。改走系统 API 后是毫秒级、无子进程。
///
/// 过滤掉回环适配器与 `mobihop*` 适配器：后者是本进程/上次进程创建的虚拟网卡，
/// 不是物理局域网；不能简单按 CIDR 去重，否则真正的物理 LAN 恰好和虚拟网段
/// 相同时会被误吞。
#[cfg(target_os = "windows")]
fn windows_subnets() -> Vec<IpNet> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        // SAFETY: `FriendlyName` 是系统分配的空终止 UTF-16 字符串。
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    // SAFETY: 缓冲区由系统 API 按 `size` 填写；所有指针只在本次调用内解引用。
    unsafe {
        let mut size: u32 = 16 * 1024;
        let mut buffer: Vec<u8> = Vec::new();
        let mut attempt = 0;
        loop {
            buffer.resize(size as usize, 0);
            let code = GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
            if code == NO_ERROR {
                break;
            }
            if code == ERROR_BUFFER_OVERFLOW && attempt < 4 {
                attempt += 1;
                continue;
            }
            tracing::debug!(code, "读取本机网段失败（继续，不阻塞创建档案）");
            return Vec::new();
        }

        let mut nets = Vec::new();
        let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            let a = &*adapter;
            let name = pwstr_to_string(a.FriendlyName);
            if a.IfType != IF_TYPE_SOFTWARE_LOOPBACK && !is_own_interface(&name) {
                let mut unicast = a.FirstUnicastAddress;
                while !unicast.is_null() {
                    let u = &*unicast;
                    let sockaddr = u.Address.lpSockaddr;
                    if !sockaddr.is_null()
                        && u.Address.iSockaddrLength >= std::mem::size_of::<SOCKADDR_IN>() as i32
                        && (*sockaddr).sa_family == AF_INET
                    {
                        let sin = &*(sockaddr as *const SOCKADDR_IN);
                        let b = sin.sin_addr.S_un.S_un_b;
                        let prefix = u.OnLinkPrefixLength;
                        if prefix <= 32 {
                            let cidr =
                                format!("{}.{}.{}.{}/{}", b.s_b1, b.s_b2, b.s_b3, b.s_b4, prefix);
                            if let Some(net) = parse_host_cidr(&cidr) {
                                nets.push(net);
                            }
                        }
                    }
                    unicast = u.Next;
                }
            }
            adapter = a.Next;
        }
        nets.sort_by_key(|net| net.to_string());
        nets.dedup();
        nets
    }
}

/// Linux：`ip -4 -o addr show` 每行形如 `2: eth0    inet 192.168.1.5/24 ...`。
#[cfg(target_os = "linux")]
fn linux_subnets() -> Vec<IpNet> {
    let output = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            linux_subnets_from_text(&String::from_utf8_lossy(&out.stdout))
        }
        Ok(_) => Vec::new(),
        Err(e) => {
            tracing::debug!(error = %e, "读取本机网段失败（继续，不阻塞创建档案）");
            Vec::new()
        }
    }
}

/// 解析 `ip -4 -o addr show` 输出，并跳过 MobiHop 自己的 TUN。
#[cfg(any(test, target_os = "linux"))]
fn linux_subnets_from_text(text: &str) -> Vec<IpNet> {
    let mut nets = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let _index = fields.next();
        let Some(ifname) = fields.next() else {
            continue;
        };
        if is_own_interface(ifname) {
            continue;
        }
        // 形如：2: eth0    inet 192.168.1.5/24 brd ...
        if fields.next() != Some("inet") {
            continue;
        }
        if let Some(cidr) = fields.next() {
            if let Some(net) = parse_host_cidr(cidr) {
                nets.push(net);
            }
        }
    }
    nets
}

#[cfg_attr(not(test), allow(dead_code))]
fn parse_cidr_lines(text: &str) -> Vec<IpNet> {
    text.lines()
        .filter_map(|line| parse_host_cidr(line.trim()))
        .collect()
}

/// 解析 `IP/prefix` 并转成网段；跳过回环 / 链路本地 / 非法行。
fn parse_host_cidr(raw: &str) -> Option<IpNet> {
    let net: IpNet = raw.trim().parse().ok()?;
    if !net.addr().is_ipv4() {
        return None;
    }
    if net.addr().is_loopback() {
        return None;
    }
    if let IpAddr::V4(v4) = net.addr() {
        if v4.is_link_local() {
            return None;
        }
    }
    Some(net.trunc())
}

/// 生成默认网络标识（`mobi-<8 hex>`），与一键创建网络同一形态。
fn generated_network_name() -> String {
    format!("mobi-{}", random_hex(4))
}

/// 生成 `2 * bytes` 长度的十六进制随机串（OsRng）。
fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn config_with(network: &str, psk: &str, cidr: &str) -> Config {
        let text = format!(
            "network_name = \"{network}\"\n\
             psk = \"{psk}\"\n\
             listen = \"0.0.0.0:51820\"\n\
             virtual_ipv4 = \"{cidr}\"\n"
        );
        toml::from_str(&text).unwrap()
    }

    fn request(name: &str) -> NetworkProfileCreateRequest {
        NetworkProfileCreateRequest {
            name: name.into(),
            confirm: true,
            ..Default::default()
        }
    }

    #[test]
    fn create_allocates_free_subnet_and_hides_psk() {
        let mut file = ProfileFile::default();
        let created = create_profile(&mut file, &request("家庭网络"), None, &[]).unwrap();
        assert!(created.virtual_ipv4.starts_with("10.77."));
        assert_eq!(created.virtual_ipv4.rsplit('.').next(), Some("1/24"));
        // N1：新凭据是给人传递的 24 位 base32 口令。
        assert_eq!(created.psk.len(), 24);
        assert!(created
            .psk
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        assert!(!created.virtual_ipv4_auto, "未注入 NodeId 时退回池分配");
        let catalog = catalog(&file, None, &[]);
        assert_eq!(catalog.profiles.len(), 1);
        assert!(catalog.profiles[0].psk_configured);
        // 对外视图序列化后不得出现凭据原文。
        let json = serde_json::to_string(&catalog).unwrap();
        assert!(!json.contains(&created.psk), "档案视图不得回显 PSK");
        assert!(json.contains("10.77."));
    }

    #[test]
    fn second_profile_avoids_the_first_subnet() {
        let mut file = ProfileFile::default();
        let first = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        let second = create_profile(&mut file, &request("B"), None, &[]).unwrap();
        assert_ne!(first.virtual_ipv4, second.virtual_ipv4);
        assert!(!overlaps(
            &parse_virtual_ipv4(&first.virtual_ipv4).unwrap(),
            &parse_virtual_ipv4(&second.virtual_ipv4).unwrap()
        ));
    }

    #[test]
    fn explicit_subnet_conflicting_with_profile_is_rejected() {
        let mut file = ProfileFile::default();
        let first = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        let mut req = request("B");
        req.virtual_ipv4 = Some(first.virtual_ipv4.clone());
        let err = create_profile(&mut file, &req, None, &[]).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)), "{err:?}");
        assert!(err.to_string().contains("档案「A」"), "{err}");
        assert_eq!(file.profiles.len(), 1);
    }

    #[test]
    fn explicit_subnet_conflicting_with_host_network_is_rejected() {
        let mut file = ProfileFile::default();
        let host: Vec<IpNet> = vec!["192.168.1.0/24".parse().unwrap()];
        let mut req = request("A");
        req.virtual_ipv4 = Some("192.168.1.5/24".into());
        let err = create_profile(&mut file, &req, None, &host).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)), "{err:?}");
        assert!(err.to_string().contains("本机网段"), "{err}");
    }

    #[test]
    fn explicit_subnet_conflicting_with_current_config_is_rejected() {
        let mut file = ProfileFile::default();
        let current = config_with("net", &"a".repeat(64), "10.77.7.1/24");
        let mut req = request("A");
        req.virtual_ipv4 = Some("10.77.7.1/24".into());
        let err = create_profile(&mut file, &req, Some(&current), &[]).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)));
        assert!(err.to_string().contains("当前生效配置"), "{err}");
    }

    #[test]
    fn current_own_subnet_is_not_a_host_conflict() {
        let mut file = ProfileFile::default();
        let current = config_with("net", &"a".repeat(64), "10.92.1.2/24");
        let host: Vec<IpNet> = vec![
            "10.92.1.0/24".parse().unwrap(),
            "192.168.50.0/24".parse().unwrap(),
        ];
        let profile = ensure_profile_for_current(&mut file, &current, &host).unwrap();
        assert_eq!(profile.virtual_ipv4, "10.92.1.2/24");
        assert_eq!(file.profiles.len(), 1);
    }

    #[test]
    fn current_config_still_rejects_wider_physical_overlap() {
        let mut file = ProfileFile::default();
        let current = config_with("net", &"a".repeat(64), "10.92.1.2/24");
        let host: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let err = ensure_profile_for_current(&mut file, &current, &host).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)), "{err:?}");
        assert!(file.profiles.is_empty());
    }

    #[test]
    fn duplicate_name_and_unknown_scenario_and_icon_are_rejected() {
        let mut file = ProfileFile::default();
        create_profile(&mut file, &request("A"), None, &[]).unwrap();
        assert!(matches!(
            create_profile(&mut file, &request("A"), None, &[]).unwrap_err(),
            ConfigStoreError::Conflict(_)
        ));

        let mut bad = request("B");
        bad.scenario = Some("safe-hardening".into());
        assert!(matches!(
            create_profile(&mut file, &bad, None, &[]).unwrap_err(),
            ConfigStoreError::Invalid(_)
        ));

        let mut bad_icon = request("C");
        bad_icon.icon = Some("../../etc".into());
        assert!(matches!(
            create_profile(&mut file, &bad_icon, None, &[]).unwrap_err(),
            ConfigStoreError::Invalid(_)
        ));

        let mut no_confirm = request("D");
        no_confirm.confirm = false;
        assert!(matches!(
            create_profile(&mut file, &no_confirm, None, &[]).unwrap_err(),
            ConfigStoreError::Invalid(_)
        ));
    }

    #[test]
    fn scenario_supplies_default_icon() {
        let mut file = ProfileFile::default();
        let mut req = request("家里");
        req.scenario = Some("nas-private-cloud".into());
        let created = create_profile(&mut file, &req, None, &[]).unwrap();
        assert_eq!(created.icon, "nas");
        assert_eq!(created.scenario, "nas-private-cloud");
    }

    #[test]
    fn same_network_name_with_different_psk_is_rejected() {
        let mut file = ProfileFile::default();
        let mut first = request("A");
        first.network_name = Some("shared-net".into());
        create_profile(&mut file, &first, None, &[]).unwrap();
        let mut second = request("B");
        second.network_name = Some("shared-net".into());
        let err = create_profile(&mut file, &second, None, &[]).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)), "{err:?}");
    }

    #[test]
    fn active_flag_requires_same_network_and_psk() {
        let mut file = ProfileFile::default();
        let created = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        let matching = config_with(&created.network_name, &created.psk, &created.virtual_ipv4);
        let matched = catalog(&file, Some(&matching), &[]);
        assert!(matched.profiles[0].active);
        assert_eq!(matched.active_id.as_deref(), Some(created.id.as_str()));

        // 只换网络名 → 不再匹配任何档案，但保留「当前网络名」提示。
        let other = config_with("another", &created.psk, &created.virtual_ipv4);
        let unmatched = catalog(&file, Some(&other), &[]);
        assert!(!unmatched.profiles[0].active);
        assert!(unmatched.active_id.is_none());
        assert_eq!(unmatched.current_network_name.as_deref(), Some("another"));
    }

    #[test]
    fn activate_writes_identity_fields_and_clears_relays_across_networks() {
        let mut file = ProfileFile::default();
        let created = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        let current = format!(
            "network_name = \"old-net\"\n\
             psk = \"{}\"\n\
             listen = \"0.0.0.0:51820\"\n\
             virtual_ipv4 = \"10.77.9.1/24\"\n\
             mtu = 1380\n\
             seeds = []\n\
             [[relays]]\naddr = \"1.2.3.4:3478\"\nnode_id = \"0123456789abcdef\"\nblind = true\n",
            "b".repeat(64)
        );
        let text = activate_candidate(&current, &created).unwrap();
        assert!(text.contains(&format!("network_name = \"{}\"", created.network_name)));
        assert!(text.contains(&created.psk));
        assert!(text.contains(&created.virtual_ipv4));
        assert!(text.contains("mtu = 1380"), "机器级设置必须保留: {text}");
        assert!(!text.contains("[relays]"), "切换网络必须清掉旧中继: {text}");

        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.network_name, created.network_name);
        assert_eq!(parsed.mtu, 1380);
        assert!(parsed.relays.is_empty());
    }

    #[test]
    fn activate_keeps_relays_when_network_is_unchanged() {
        let mut file = ProfileFile::default();
        let mut req = request("A");
        req.network_name = Some("same-net".into());
        let created = create_profile(&mut file, &req, None, &[]).unwrap();
        let current = format!(
            "network_name = \"same-net\"\n\
             psk = \"{}\"\n\
             listen = \"0.0.0.0:51820\"\n\
             virtual_ipv4 = \"10.77.9.1/24\"\n\
             seeds = []\n\
             [[relays]]\naddr = \"1.2.3.4:3478\"\nnode_id = \"0123456789abcdef\"\nblind = true\n",
            created.psk
        );
        let text = activate_candidate(&current, &created).unwrap();
        assert!(text.contains("[relays]"), "同一网络不应清掉中继: {text}");
    }

    #[test]
    fn activate_keeps_edge_room_endpoint() {
        let mut file = ProfileFile::default();
        let created = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        let current = format!(
            "network_name = \"old-net\"\n\
             psk = \"{}\"\n\
             listen = \"0.0.0.0:51820\"\n\
             virtual_ipv4 = \"10.77.9.1/24\"\n\
             seeds = []\n\
             [edge]\n\
             url = \"edge.example.com\"\n\
             connect_ip = \"198.51.100.7\"\n",
            "b".repeat(64)
        );
        let text = activate_candidate(&current, &created).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        let edge = parsed.edge.expect("切换档案必须保留边缘房间配置");
        assert_eq!(edge.url, "edge.example.com");
        assert_eq!(edge.connect_ip, Some("198.51.100.7".parse().unwrap()));
    }

    /// 激活档案写出的 Seed 必须保留高级传输字段：此前 profiles 里私有的
    /// seed_to_value 漏写了 `ws_insecure_skip_verify` 与 `tcp`，激活后 WSS
    /// 自签证书条目与 TCP 直连 Seed 会静默退回 UDP / 严格证书校验。
    #[test]
    fn activate_preserves_seed_transport_flags() {
        let mut file = ProfileFile::default();
        let mut created = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        created.seeds = vec![
            NodeConfigSeed {
                addr: "192.0.2.10:51820".into(),
                node_id: "0123456789abcdef".into(),
                ws: Some("wss://192.0.2.10:443/ws".into()),
                ws_fingerprint: Some("ab".repeat(32)),
                ws_insecure_skip_verify: Some(true),
                ..Default::default()
            },
            NodeConfigSeed {
                addr: "192.0.2.11:51820".into(),
                node_id: "fedcba9876543210".into(),
                tcp: true,
                ..Default::default()
            },
        ];
        file.profiles[0].seeds = created.seeds.clone();
        let current = format!(
            "network_name = \"old-net\"\n\
             psk = \"{}\"\n\
             listen = \"0.0.0.0:51820\"\n\
             virtual_ipv4 = \"10.77.9.1/24\"\n\
             seeds = []\n",
            "b".repeat(64)
        );
        let text = activate_candidate(&current, &created).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.seeds.len(), 2);
        assert_eq!(parsed.seeds[0].ws_insecure_skip_verify, Some(true));
        assert!(parsed.seeds[1].tcp);
    }

    #[test]
    fn allocate_skips_occupied_octets() {
        let occupied: Vec<(IpNet, String, String)> = vec![
            (
                "10.77.1.0/24".parse().unwrap(),
                "profile".into(),
                "A".into(),
            ),
            (
                "10.77.2.0/24".parse().unwrap(),
                "host".into(),
                "本机网段".into(),
            ),
        ];
        let got = allocate_virtual_ipv4(&occupied).unwrap();
        assert_eq!(got.to_string(), "10.77.3.1/24");
    }

    #[test]
    fn virtual_ipv4_parsing_rejects_too_wide_or_ipv6_or_garbage() {
        assert!(parse_virtual_ipv4("10.77.3.1/24").is_ok());
        assert!(parse_virtual_ipv4("10.0.0.0/8").is_err());
        assert!(parse_virtual_ipv4("fd00::1/64").is_err());
        assert!(parse_virtual_ipv4("not-a-cidr").is_err());
        assert!(parse_virtual_ipv4("10.77.3.1/32").is_err());
    }

    #[test]
    fn host_cidr_parsing_skips_loopback_and_link_local() {
        assert!(parse_host_cidr("192.168.1.5/24").is_some());
        assert!(parse_host_cidr("127.0.0.1/8").is_none());
        assert!(parse_host_cidr("169.254.10.1/16").is_none());
        assert!(parse_host_cidr("garbage").is_none());
        let parsed = parse_cidr_lines("192.168.1.5/24\r\n10.0.0.9/8\r\n\r\n");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].to_string(), "192.168.1.0/24");
    }

    #[test]
    fn active_profile_with_host_bits_is_not_a_self_conflict() {
        // 真机回归：档案存 10.77.133.222/24，当前配置同网段；旧代码把
        // 10.77.133.0/24 的 TUN 地址当成本机物理网段，误报「网段冲突」。
        let mut file = ProfileFile::default();
        let mut req = request("测试网络");
        req.virtual_ipv4 = Some("10.77.133.222/24".into());
        let created = create_profile(&mut file, &req, None, &[]).unwrap();
        let current = config_with(&created.network_name, &created.psk, "10.77.133.222/24");
        let catalog = catalog(&file, Some(&current), &[]);
        assert!(catalog.profiles[0].active);
        assert_eq!(catalog.profiles[0].conflict, None);
        // 对外统一显示网段，而不是带主机位的地址。
        assert!(catalog
            .occupied
            .iter()
            .any(|entry| entry.cidr == "10.77.133.0/24"));
    }

    #[test]
    fn a_real_physical_lan_on_the_same_cidr_is_still_a_conflict() {
        let mut file = ProfileFile::default();
        let mut req = request("测试网络");
        req.virtual_ipv4 = Some("10.77.133.222/24".into());
        let created = create_profile(&mut file, &req, None, &[]).unwrap();
        let current = config_with(&created.network_name, &created.psk, "10.77.133.222/24");
        let host: Vec<IpNet> = vec!["10.77.133.0/24".parse().unwrap()];
        let catalog = catalog(&file, Some(&current), &host);
        let conflict = catalog.profiles[0].conflict.as_deref().unwrap_or("");
        assert!(conflict.contains("本机网段"), "{conflict}");
    }

    #[test]
    fn host_probe_ignores_mobihop_own_tun() {
        assert!(is_own_interface("mobihop0"));
        assert!(is_own_interface("MobiHop0-4"));
        assert!(!is_own_interface("以太网"));
        assert!(!is_own_interface("vEthernet (WSL)"));
        let nets = linux_subnets_from_text(
            "2: eth0    inet 192.168.77.19/24 brd 192.168.77.255 scope global eth0\n\
             9: mobihop0-4    inet 10.77.133.222/24 scope global mobihop0-4\n",
        );
        assert_eq!(nets.len(), 1);
        assert_eq!(nets[0].to_string(), "192.168.77.0/24");
    }

    #[test]
    fn remove_profile_reports_whether_it_was_active() {
        let mut file = ProfileFile::default();
        let created = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        let current = config_with(&created.network_name, &created.psk, &created.virtual_ipv4);
        assert!(remove_profile(&mut file, Some(&current), &created.id).unwrap());
        assert!(file.profiles.is_empty());
        assert!(matches!(
            remove_profile(&mut file, None, &created.id).unwrap_err(),
            ConfigStoreError::NotFound(_)
        ));
        assert!(matches!(
            remove_profile(&mut file, None, "../../etc/passwd").unwrap_err(),
            ConfigStoreError::Invalid(_)
        ));
    }

    #[test]
    fn store_roundtrip_is_versioned_and_does_not_leak_psk_in_catalog() {
        // 手建临时目录：本机 `tempfile` 创建目录会被宿主策略拒绝（与代码无关）。
        let dir = scratch_dir("profiles-store");
        let store = ProfileStore::new(dir.path().join("network-profiles.json"));
        assert!(store.load().unwrap().profiles.is_empty());
        let mut file = ProfileFile::default();
        let created = create_profile(&mut file, &request("A"), None, &[]).unwrap();
        store.save(&file).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles[0].psk, created.psk);
        assert_eq!(loaded.version, FILE_VERSION);

        // 版本不兼容时明确拒绝，而不是按旧字段猜。
        std::fs::write(store.path(), r#"{"version": 99, "profiles": []}"#).unwrap();
        let err = store.load().unwrap_err();
        assert!(matches!(err, ConfigStoreError::Unavailable(_)), "{err:?}");
    }

    #[test]
    fn n1_profile_derives_address_from_network_identity() {
        let mut file = ProfileFile::default();
        let node = NodeId([0x33; 8]);
        let created =
            create_profile_with_node(&mut file, &request("自动网"), None, &[], Some(&node))
                .unwrap();
        assert!(created.virtual_ipv4_auto, "注入 NodeId 后应自动派生");
        let net = parse_virtual_ipv4(&created.virtual_ipv4).unwrap();
        let key = mobihop_crypto::kdf::psk(&created.network_name, &created.psk);
        assert_eq!(
            net,
            IpNet::V4(crate::vnet::derive_virtual_ipv4(&key, &node)),
            "档案地址必须与节点启动时派生的地址一致"
        );

        // 同网络第二份档案共用同一 /24：不应被判成网段冲突。
        let mut same = request("自动网-备份");
        same.network_name = Some(created.network_name.clone());
        same.psk = Some(created.psk.clone());
        let second = create_profile_with_node(&mut file, &same, None, &[], Some(&node)).unwrap();
        assert_eq!(second.virtual_ipv4, created.virtual_ipv4);

        // 激活时把自动标记写回配置，节点重启后按同一规则重算。
        let current = format!(
            "network_name = \"old-net\"\npsk = \"{}\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.9.1/24\"\n",
            "b".repeat(64)
        );
        let text = activate_candidate(&current, &created).unwrap();
        assert!(text.contains("virtual_ipv4_auto = true"), "{text}");
    }

    #[test]
    fn n1_profile_relays_are_stored_and_written_on_activation() {
        let mut file = ProfileFile::default();
        let mut req = request("带中继");
        req.network_name = Some("relay-net".into());
        req.relays = Some(vec![NodeConfigRelay {
            addr: "203.0.113.9:51820".into(),
            node_id: "0011223344556677".into(),
            priority: 0,
            blind: true,
            tcp: false,
        }]);
        let created = create_profile(&mut file, &req, None, &[]).unwrap();
        assert_eq!(created.relays.len(), 1);
        let catalog = catalog(&file, None, &[]);
        assert_eq!(catalog.profiles[0].relay_count, 1);

        let current = format!(
            "network_name = \"old-net\"\npsk = \"{}\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.9.1/24\"\n",
            "b".repeat(64)
        );
        let text = activate_candidate(&current, &created).unwrap();
        assert!(text.contains("203.0.113.9:51820"), "{text}");
        assert!(text.contains("blind = true"), "{text}");
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.relays.len(), 1);
        assert!(parsed.relays[0].blind);
    }

    #[test]
    fn n1_v1_profile_file_is_upgraded_in_memory() {
        let dir = scratch_dir("profiles-v1");
        let store = ProfileStore::new(dir.path().join("network-profiles.json"));
        std::fs::write(
            store.path(),
            r##"{"version":1,"profiles":[{"id":"0123456789abcdef","name":"旧档案","scenario":"default","icon":"laptop","color":"#22d3ee","networkName":"mobi-old","psk":"aa","virtualIpv4":"10.77.5.1/24","seeds":[],"createdAtMs":1,"updatedAtMs":1}]}"##,
        )
        .unwrap();
        let file = store.load().unwrap();
        assert_eq!(file.version, FILE_VERSION);
        assert_eq!(file.profiles.len(), 1);
        assert!(!file.profiles[0].virtual_ipv4_auto);
        assert!(file.profiles[0].relays.is_empty());
        assert!(!file.profiles[0].temporary);
    }

    /// 测试用临时目录（写在构建目录里，由 Drop 清理）。
    ///
    /// 不用 `tempfile`：本机（Windows + 宿主策略）在 `%TEMP%` 下创建目录会返回
    /// `EACCES`，与代码行为无关；`target/` 一定可写且不入库。
    fn scratch_dir(tag: &str) -> ScratchDir {
        let root = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let base = root.join("test-scratch").join(format!(
            "{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&base).expect("创建测试临时目录");
        ScratchDir(base)
    }

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn seeds_survive_activation() {
        let mut file = ProfileFile::default();
        let mut req = request("A");
        req.network_name = Some("seeded".into());
        let mut created = create_profile(&mut file, &req, None, &[]).unwrap();
        created.seeds = vec![NodeConfigSeed {
            addr: SocketAddr::from(([203, 0, 113, 10], 51820)).to_string(),
            node_id: "0123456789abcdef".into(),
            identity_pubkey: None,
            ws: None,
            ws_fingerprint: None,
            ws_only: false,
            ws_connect_ip: None,
            ws_insecure_skip_verify: None,
            tcp: false,
        }];
        let text = activate_candidate(
            "network_name = \"x\"\npsk = \"p\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.9.1/24\"\nseeds = []\n",
            &created,
        )
        .unwrap();
        assert!(text.contains("[[seeds]]"), "{text}");
        assert!(text.contains("203.0.113.10:51820"), "{text}");
    }

    #[test]
    fn sync_active_profile_keeps_profile_aligned_with_saved_config() {
        let mut file = ProfileFile::default();
        let mut req = request("公司网");
        req.network_name = Some("corp-net".into());
        req.psk = Some("secret-v1".into());
        req.virtual_ipv4 = Some("10.77.5.1/24".into());
        let created = create_profile(&mut file, &req, None, &[]).unwrap();

        let old_cfg: Config = toml::from_str(
            r#"
network_name = "corp-net"
psk = "secret-v1"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.5.1/24"
"#,
        )
        .unwrap();
        let new_cfg: Config = toml::from_str(
            r#"
network_name = "corp-net-v2"
psk = "secret-v2"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.8.1/24"
[[relays]]
addr = "203.0.113.20:51820"
blind = true
"#,
        )
        .unwrap();

        assert!(sync_active_profile(&mut file, &old_cfg, &new_cfg));
        let synced = file.profiles.iter().find(|p| p.id == created.id).unwrap();
        assert_eq!(synced.network_name, "corp-net-v2");
        assert_eq!(synced.psk, "secret-v2");
        assert_eq!(synced.virtual_ipv4, "10.77.8.1/24");
        assert_eq!(synced.relays.len(), 1);
        assert_eq!(synced.relays[0].addr, "203.0.113.20:51820");
        // 同步后用新配置依然能精准匹配回同一激活档案。
        assert_eq!(
            active_profile_id(&file, Some(&new_cfg)).as_deref(),
            Some(created.id.as_str())
        );
        // 幂等：再同步一次无变化。
        assert!(!sync_active_profile(&mut file, &new_cfg, &new_cfg));
    }

    #[test]
    fn edge_url_persists_through_create_catalog_sync_and_activate() {
        let mut file = ProfileFile::default();
        let mut req = request("边缘房间网");
        req.network_name = Some("edge-mesh".into());
        req.edge_url = Some("relay.example.workers.dev".into());
        let created = create_profile(&mut file, &req, None, &[]).unwrap();
        assert_eq!(
            created.edge_url.as_deref(),
            Some("wss://relay.example.workers.dev")
        );

        let cat = catalog(&file, None, &[]);
        assert_eq!(
            cat.profiles[0].edge_url.as_deref(),
            Some("wss://relay.example.workers.dev")
        );

        // 激活带 edge_url 的档案时必须写入 [edge] url
        let activated = activate_candidate(
            "network_name = \"old\"\npsk = \"p\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.1.1/24\"\n",
            &created,
        )
        .unwrap();
        let parsed: Config = toml::from_str(&activated).unwrap();
        assert_eq!(
            parsed.edge.as_ref().map(|e| e.url.as_str()),
            Some("wss://relay.example.workers.dev")
        );

        // 切换到未指定 edge_url 的档案时应保留现有边缘房间（多网络可复用同一 Worker）
        let mut req2 = request("复用边缘网");
        req2.network_name = Some("reuse-edge-mesh".into());
        let created2 = create_profile(&mut file, &req2, None, &[]).unwrap();
        assert!(created2.edge_url.is_none());
        let switched = activate_candidate(&activated, &created2).unwrap();
        let parsed2: Config = toml::from_str(&switched).unwrap();
        assert_eq!(
            parsed2.edge.as_ref().map(|e| e.url.as_str()),
            Some("wss://relay.example.workers.dev"),
            "未指定 edge_url 的档案切换后应保留既有边缘房间: {switched}"
        );

        // 切换到显式指定了新 edge_url 的档案时应更新 edge.url
        let mut req3 = request("专属边缘网");
        req3.network_name = Some("custom-edge-mesh".into());
        req3.edge_url = Some("https://relay2.example.workers.dev/".into());
        let created3 = create_profile(&mut file, &req3, None, &[]).unwrap();
        let switched3 = activate_candidate(&switched, &created3).unwrap();
        let parsed3: Config = toml::from_str(&switched3).unwrap();
        assert_eq!(
            parsed3.edge.as_ref().map(|e| e.url.as_str()),
            Some("wss://relay2.example.workers.dev")
        );
    }

    #[test]
    fn official_profile_requests_rejected_but_stored_legacy_cleaned_on_use() {
        let mut file = ProfileFile::default();
        let mut req = request("遗留官方边缘网");
        req.network_name = Some("legacy-official-mesh".into());
        req.edge_mode = Some("official".into());
        req.edge_connect_ip_mode = Some("official_auto".into());
        let err = create_profile(&mut file, &req, None, &[]).unwrap_err();
        assert!(err.to_string().contains("已下线"), "{err}");
        assert!(file.profiles.is_empty(), "拒绝创建不得写入档案");

        // 先建一个合法的 custom 档案，再模拟磁盘档案里残留 official 字段。
        let mut ok_req = request("自建边缘网");
        ok_req.network_name = Some("custom-edge-mesh".into());
        ok_req.edge_mode = Some("custom".into());
        ok_req.edge_url = Some("wss://custom.example.com".into());
        let created = create_profile(&mut file, &ok_req, None, &[]).unwrap();

        let mut poisoned = created.clone();
        poisoned.edge_mode = Some("official".into());
        poisoned.edge_url = None;
        poisoned.edge_connect_ip_mode = Some("official_auto".into());
        let base = "network_name = \"old\"\npsk = \"p\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.1.1/24\"\n";
        // 磁盘残留 official：激活时自动清理为 off 而不是报错阻断。
        let a_text =
            activate_candidate(base, &poisoned).expect("存量 official 档案应归一为 off 后正常激活");
        let a_cfg: Config = toml::from_str(&a_text).unwrap();
        assert!(
            a_cfg.edge.is_none(),
            "无自建 url 的旧官方档案激活后应关闭 edge: {a_text}"
        );

        // 存量 official_auto（有固定 IP）激活时归一为 custom 保住 IP。
        let mut poisoned_ip = created.clone();
        poisoned_ip.edge_connect_ip_mode = Some("official_auto".into());
        poisoned_ip.edge_connect_ip = Some("104.16.1.1".into());
        let b_text =
            activate_candidate(base, &poisoned_ip).expect("official_auto 应归一后正常激活");
        let b_cfg: Config = toml::from_str(&b_text).unwrap();
        assert_eq!(
            b_cfg
                .edge
                .as_ref()
                .and_then(|e| e.connect_ip_mode.as_deref()),
            Some("custom")
        );
        assert_eq!(
            b_cfg
                .edge
                .as_ref()
                .and_then(|e| e.connect_ip)
                .map(|ip| ip.to_string())
                .as_deref(),
            Some("104.16.1.1")
        );

        // 更新请求携带 official 也必须拒绝。
        file.profiles[0] = created.clone();
        let up = NetworkProfileUpdateRequest {
            confirm: true,
            edge_mode: Some("official".into()),
            ..Default::default()
        };
        let uerr = update_profile(&mut file, None, &[], &created.id, &up).unwrap_err();
        assert!(uerr.to_string().contains("已下线"), "{uerr}");

        // 磁盘档案残留 official 时，用户改名或直接手填新地址都必须正常成功并清掉旧值。
        file.profiles[0].edge_mode = Some("official".into());
        let up_name = NetworkProfileUpdateRequest {
            confirm: true,
            name: Some("只改名字".into()),
            ..Default::default()
        };
        let (u_ok, _) = update_profile(&mut file, None, &[], &created.id, &up_name)
            .expect("存量 official 不得阻断正常更新");
        assert!(u_ok.edge_mode.as_deref() != Some("official"));
    }

    #[test]
    fn legacy_profile_without_mode_infers_custom_from_edge_url() {
        let file = ProfileFile {
            version: FILE_VERSION,
            profiles: vec![StoredProfile {
                id: "0123456789abcdef".into(),
                name: "旧档案".into(),
                scenario: "default".into(),
                icon: "laptop".into(),
                color: PROFILE_COLORS[0].into(),
                network_name: "legacy-net".into(),
                psk: "legacy-psk".into(),
                virtual_ipv4: "10.77.3.1/24".into(),
                virtual_ipv4_auto: false,
                relays: Vec::new(),
                seeds: Vec::new(),
                edge_url: Some("wss://legacy.example.com".into()),
                edge_mode: None,
                edge_connect_ip_mode: None,
                edge_connect_ip: None,
                trusted_issuer_pubkey: None,
                listen_port: None,
                temporary: false,
                restore_profile_id: None,
                joined_from_invite: false,
                inviter_node_id: None,
                expires_at_ms: None,
                invite_session_id: None,
                created_at_ms: 1,
                updated_at_ms: 1,
            }],
        };
        let cat = catalog(&file, None, &[]);
        assert_eq!(cat.profiles[0].edge_mode.as_deref(), Some("custom"));
        assert_eq!(
            cat.profiles[0].edge_connect_ip_mode.as_deref(),
            Some("autoDns")
        );
    }

    #[test]
    fn listen_port_is_persisted_validated_and_applied_on_activate() {
        let mut file = ProfileFile::default();
        let mut bad = request("坏端口");
        bad.listen_port = Some(80);
        assert!(create_profile(&mut file, &bad, None, &[]).is_err());

        let mut req = request("固定端口网");
        req.network_name = Some("fixed-port-net".into());
        req.listen_port = Some(52099);
        let created = create_profile(&mut file, &req, None, &[]).unwrap();
        assert_eq!(created.listen_port, Some(52099));

        let cat = catalog(&file, None, &[]);
        assert_eq!(cat.profiles[0].listen_port, Some(52099));

        let activated = activate_candidate(
            "network_name = \"old\"\npsk = \"p\"\nlisten = \"[::]:0\"\nvirtual_ipv4 = \"10.77.1.1/24\"\n",
            &created,
        )
        .unwrap();
        let parsed: Config = toml::from_str(&activated).unwrap();
        assert_eq!(parsed.listen.port(), 52099);
        assert!(parsed.listen_dual);
    }
}
