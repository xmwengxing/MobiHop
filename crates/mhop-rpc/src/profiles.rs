//! 网络配置档案（多套相互独立的网络配置）。
//!
//! 背景：节点本身**同一时刻只属于一个网络**（一份 `network_name` + `psk` + 一块 TUN），
//! 但用户经常需要在多套网络之间切换（家里 / 公司 / 演示）。档案把这套「网络身份」
//! 独立保存下来，激活时才写回 `node.toml`：
//!
//! - 档案之间存在**网段隔离约束**：创建时自动分配空闲 /24，绝不与其它档案、
//!   当前生效配置或本机物理网段重叠（见 `mobihop-node::profiles`）；
//! - 档案**不含**任何机器级设置（监听地址 / 接口名 / MTU / ACL / 路由），
//!   这些属于「这台设备」，切换网络不应把它们改掉；
//! - PSK 只写不回显：对外只有 `pskConfigured`，与 `NodeConfigSnapshot` 同一纪律。
//!
//! 该模块只放**契约**；真正的文件读写与网段分配在节点侧实现
//! （`NodeConfigStore` 的默认实现返回「不支持」，不会伪造结果）。

use serde::{Deserialize, Serialize};

use crate::config::{NodeConfigApplyInfo, NodeConfigRelay, NodeConfigSeed, NodeConfigSnapshot};

/// 默认场景 id：只创建网络身份，不套用任何配方。
pub const DEFAULT_SCENARIO: &str = "default";

/// 档案名称长度上限（字符）。
pub const MAX_PROFILE_NAME: usize = 64;

/// 档案可选设备图标（服务端白名单）。
///
/// 前端负责把 id 画成具体图标；这里只保证写进磁盘的 id 是**约定集合内的稳定标识**，
/// 避免出现「某台设备上的图标在另一台设备上变成空白」。
pub const PROFILE_ICONS: &[&str] = &[
    "laptop", "desktop", "server", "phone", "tablet", "router", "nas", "home", "office", "cloud",
    "iot", "code", "game", "shield",
];

/// 可作为「场景」的配方 id。
///
/// 只取**有网络语义**的配方：`quick-join` 是入网流程，`safe-hardening` / `weak-network`
/// 是纯调优，它们留在「场景配置」页作为可叠加配方，不出现在创建网络的场景下拉里。
pub const SCENARIO_PRESET_IDS: &[&str] = &[
    "home-remote",
    "office-branch",
    "server-gateway",
    "game-lan",
    "nas-private-cloud",
    "dev-lab",
    "iot-edge",
    "multi-region",
    "ops-jump",
    "temp-demo",
];

/// 场景选项（默认配置 + 具网络语义的配方）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileScenario {
    pub id: String,
    pub name: String,
    pub hint: String,
    /// 该场景对应的建议图标（来自配方目录，前端可覆盖）。
    pub icon: String,
}

/// 一份网络配置档案（安全视图：不含 PSK）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfile {
    pub id: String,
    /// 档案显示名（用户可读，例如「家庭网络」）。
    pub name: String,
    /// 场景 id（`default` 或配方 id）。
    pub scenario: String,
    pub icon: String,
    /// `#RRGGBB`。
    pub color: String,
    /// 该网络在网络里的标识（派生 network_id）。
    pub network_name: String,
    /// 本机在该网络中的虚拟 IPv4（CIDR）。
    pub virtual_ipv4: String,
    /// N1：该地址由网络身份自动派生（激活后写入 `virtual_ipv4_auto`）。
    #[serde(default)]
    pub virtual_ipv4_auto: bool,
    /// PSK 只报「是否已配置」。
    pub psk_configured: bool,
    pub seed_count: usize,
    /// 档案自带的中继数（N1 起档案可保存中继）。
    #[serde(default)]
    pub relay_count: usize,
    /// 档案自带的中继明细（公开端点、无令牌）；供「编辑档案」回填表单。
    #[serde(default)]
    pub relays: Vec<NodeConfigRelay>,
    /// 档案自带的 Seed 明细（公开端点）；供「编辑档案」回填表单。
    #[serde(default)]
    pub seeds: Vec<NodeConfigSeed>,
    /// 档案自带的 WSS 边缘房间地址（如 `wss://relay.example.com`，可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_url: Option<String>,
    /// 档案自带的边缘模式：`official` / `custom`（缺省按 `edgeUrl` 推）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_mode: Option<String>,
    /// 档案自带的固定连接 IP 模式：`autoDns` / `officialAuto` / `custom`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_connect_ip_mode: Option<String>,
    /// 档案自带的固定连接 IP（手动边缘模式可选；`custom` 模式必填）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_connect_ip: Option<String>,
    /// 固定 UDP 监听端口（1024..=65535；手机端创建网络指定，激活时写入 `listen = "[::]:<port>"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    /// 是否与当前生效配置一致（网络名 + 凭据都相同）。
    pub active: bool,
    /// 与其它档案 / 本机网段重叠时的说明（历史数据回显用；新建时直接拒绝）。
    pub conflict: Option<String>,
    /// N3：由邀请创建的临时档案（结束临时网络时回滚到之前的档案）。
    #[serde(default)]
    pub temporary: bool,
    /// N3：该档案来自邀请链接。
    #[serde(default)]
    pub joined_from_invite: bool,
    /// N3：邀请过期时间（epoch 毫秒）；临时档案才有。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// 一段已被占用的网段及其来源。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OccupiedCidr {
    pub cidr: String,
    /// `profile` / `current` / `host`。
    pub source: String,
    /// 面向用户的来源说明（档案名、本机网卡等）。
    pub label: String,
}

/// `GET /api/v1/node/profiles` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfileCatalog {
    pub profiles: Vec<NetworkProfile>,
    /// 当前生效配置对应的档案 id；配置被外部改过时为 `None`。
    pub active_id: Option<String>,
    /// 当前生效配置的网络名（用于提示「未保存为档案」）。
    pub current_network_name: Option<String>,
    /// 下一个空闲 /24（创建表单自动预填，可被高级项覆盖）。
    pub suggested_virtual_ipv4: String,
    /// 判定依据：档案 + 当前配置 + 本机网段。
    pub occupied: Vec<OccupiedCidr>,
    pub scenarios: Vec<ProfileScenario>,
}

/// `POST /api/v1/node/profiles` 请求体。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfileCreateRequest {
    /// 档案名称（必填，唯一必填项）。
    pub name: String,
    #[serde(default)]
    pub scenario: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
    /// 高级项：网络标识（缺省自动生成 `mobi-xxxx`）。
    #[serde(default)]
    pub network_name: Option<String>,
    /// 高级项：入网凭据（缺省自动生成 32 字节随机值）。
    #[serde(default)]
    pub psk: Option<String>,
    /// 高级项：虚拟网段（缺省按网络身份派生）。
    #[serde(default)]
    pub virtual_ipv4: Option<String>,
    /// 高级项：该网络的中继列表（盲中继 / 令牌中继），随档案一起保存。
    #[serde(default)]
    pub relays: Option<Vec<crate::config::NodeConfigRelay>>,
    /// 高级项：初始 WSS 边缘房间地址（如 `wss://relay.example.com` 或 `relay.example.com`），随档案一起保存。
    #[serde(default)]
    pub edge_url: Option<String>,
    /// 高级项：边缘模式（`official` / `custom`）。
    #[serde(default)]
    pub edge_mode: Option<String>,
    /// 高级项：固定连接 IP 模式（`autoDns` / `officialAuto` / `custom`）。
    #[serde(default)]
    pub edge_connect_ip_mode: Option<String>,
    /// 高级项：固定连接 IP（手动边缘模式可选）。
    #[serde(default)]
    pub edge_connect_ip: Option<String>,
    /// 可选固定 UDP 监听端口（1024..=65535；手机端创建网络时指定）。
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// 写操作必须显式确认。
    #[serde(default)]
    pub confirm: bool,
}

/// `POST /api/v1/node/profiles/{id}/activate` 请求体。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfileActivateRequest {
    #[serde(default)]
    pub confirm: bool,
    /// 可选并发保护：与 `GET /api/v1/node/config` 的 revision 比对。
    #[serde(default)]
    pub expected_revision: Option<String>,
}

/// 激活结果：档案已写入 `node.toml`，并给出「哪些已生效 / 是否需重启」。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfileActivateResult {
    pub catalog: NetworkProfileCatalog,
    pub snapshot: NodeConfigSnapshot,
    pub apply: NodeConfigApplyInfo,
}

/// 编辑一份档案的请求（选中任意档案卡片即可，未激活档案同样可编辑）。
///
/// 所有字段可选，缺省 = 保持不变；`psk` 为只写字段：缺省或空白 = 保持原凭据，
/// 填入新值才轮换（安全视图永不回显旧凭据，前端只能「留空保持不变」）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfileUpdateRequest {
    #[serde(default)]
    pub confirm: bool,
    pub name: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub network_name: Option<String>,
    /// 只写：`None`/空白 = 保持原入网凭据。
    pub psk: Option<String>,
    pub virtual_ipv4: Option<String>,
    pub virtual_ipv4_auto: Option<bool>,
    /// 边缘房间地址；空字符串 = 清除。
    pub edge_url: Option<String>,
    /// 边缘模式；缺省 = 保持原值。
    pub edge_mode: Option<String>,
    /// 固定连接 IP 模式；缺省 = 保持原值。
    pub edge_connect_ip_mode: Option<String>,
    /// 固定连接 IP；空字符串 = 清除。
    pub edge_connect_ip: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    pub relays: Option<Vec<NodeConfigRelay>>,
    pub seeds: Option<Vec<NodeConfigSeed>>,
}

/// 编辑档案的结果。
///
/// - 未激活档案：只更新档案存储，`apply`/`snapshot` 为 `None`（当前网络不受影响）；
/// - 当前激活档案：档案更新后同步写回 `node.toml` 网络身份，`apply`/`snapshot`
///   给出热生效范围（虚拟地址等仍需重启，由前端横幅引导）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfileUpdateResult {
    pub catalog: NetworkProfileCatalog,
    pub profile: NetworkProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply: Option<NodeConfigApplyInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<NodeConfigSnapshot>,
}

/// 场景目录（`默认配置` + 具网络语义的配方）。
pub fn scenario_catalog() -> Vec<ProfileScenario> {
    let mut out = vec![ProfileScenario {
        id: DEFAULT_SCENARIO.into(),
        name: "默认配置".into(),
        hint: "只创建网络身份（网络名 / 凭据 / 网段），不套用任何场景配方。".into(),
        icon: "laptop".into(),
    }];
    for id in SCENARIO_PRESET_IDS {
        if let Some(item) = crate::presets::catalog_item(id) {
            out.push(ProfileScenario {
                id: item.id,
                name: item.name,
                hint: item.tagline,
                icon: item.icon,
            });
        }
    }
    out
}

/// 场景 id 是否合法（`default` 或场景目录内的配方）。
pub fn is_known_scenario(scenario: &str) -> bool {
    scenario == DEFAULT_SCENARIO || SCENARIO_PRESET_IDS.contains(&scenario)
}

/// 场景的建议图标。
pub fn scenario_icon(scenario: &str) -> Option<String> {
    crate::presets::catalog_item(scenario).map(|item| item.icon)
}

/// 档案图标是否在约定集合内。
pub fn is_known_icon(icon: &str) -> bool {
    PROFILE_ICONS.contains(&icon)
}

/// 档案 ID 是否形如生成的 16 位十六进制（存储层用它拒绝路径穿越一类的输入）。
pub fn is_valid_profile_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 规范化并校验 `#RRGGBB` 颜色；非法输入返回 `None`。
pub fn normalize_color(color: &str) -> Option<String> {
    let value = color.trim();
    let hex = value.strip_prefix('#')?;
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("#{}", hex.to_ascii_lowercase()))
}

/// 把档案里的种子列表转换成安全视图（保留公开字段）。
pub fn seed_count(seeds: &[NodeConfigSeed]) -> usize {
    seeds.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_catalog_starts_with_default_and_skips_pure_tuning_presets() {
        let catalog = scenario_catalog();
        assert_eq!(catalog[0].id, DEFAULT_SCENARIO);
        let ids: Vec<&str> = catalog.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"home-remote"), "{ids:?}");
        // 纯调优 / 流程类配方不是场景。
        for excluded in ["quick-join", "safe-hardening", "weak-network"] {
            assert!(!ids.contains(&excluded), "{excluded} 不应出现在场景目录里");
        }
    }

    #[test]
    fn scenario_icon_maps_known_presets() {
        assert_eq!(scenario_icon("home-remote").as_deref(), Some("home"));
        assert!(scenario_icon(DEFAULT_SCENARIO).is_none());
        assert!(scenario_icon("nope").is_none());
    }

    #[test]
    fn icon_and_color_validation_is_strict() {
        assert!(is_known_icon("laptop"));
        assert!(!is_known_icon("../etc"));
        assert_eq!(normalize_color("#AABBCC").as_deref(), Some("#aabbcc"));
        assert!(normalize_color("aabbcc").is_none());
        assert!(normalize_color("#abc").is_none());
        assert!(normalize_color("#gggggg").is_none());
    }

    #[test]
    fn profile_ids_are_16_hex() {
        assert!(is_valid_profile_id("0123456789abcdef"));
        assert!(!is_valid_profile_id("../../etc/passwd"));
        assert!(!is_valid_profile_id("0123456789ABCDE"));
    }

    #[test]
    fn scenarios_are_known_only_when_listed() {
        assert!(is_known_scenario(DEFAULT_SCENARIO));
        assert!(is_known_scenario("office-branch"));
        assert!(!is_known_scenario("safe-hardening"));
        assert!(!is_known_scenario(""));
    }
}
