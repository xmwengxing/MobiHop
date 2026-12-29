//! 节点配置文件的读取、校验、原子写入与快照回滚。
//!
//! 该实现位于 `mobihop-node`（`mhop-rpc` 不能反向依赖节点），通过异步控制 API
//! 注入的同步 [`NodeConfigStore`] trait 使用。所有写操作都在同一把互斥锁内完成：
//! 读取当前 revision → 校验候选 → 保存旧版快照 → 原子替换 → 失败恢复。

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use mhop_rpc::config::{
    ConfigStoreError, NodeConfigApplyInfo, NodeConfigIssue, NodeConfigRelay, NodeConfigSeed,
    NodeConfigSnapshot, NodeConfigStore, NodeConfigUpdate, NodeConfigValidation, NodeInvite,
    NodeJoinRequest, NodeJoinResult,
};
use mhop_rpc::intent::{DesiredState, IntentApplyResult, IntentPlan};
use mhop_rpc::presets::{self, PresetApplyResult, PresetChange, PresetPreview, PresetStatus};
use mhop_rpc::profiles::{
    NetworkProfile, NetworkProfileActivateRequest, NetworkProfileActivateResult,
    NetworkProfileCatalog, NetworkProfileCreateRequest, NetworkProfileUpdateRequest,
    NetworkProfileUpdateResult,
};
use toml::Value;

use crate::config::{Config, EdgeConnectIpMode, EdgeMode};

/// 更新请求里的边缘模式（含关闭态）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeTarget {
    Off,
    Custom,
}

impl EdgeTarget {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// 请求中的固定连接 IP 模式（DTO camelCase）；已下线的 `officialAuto` 返回 `None`。
fn parse_api_connect_ip_mode(raw: &str) -> Option<EdgeConnectIpMode> {
    match raw.trim() {
        "autoDns" | "auto_dns" => Some(EdgeConnectIpMode::AutoDns),
        "custom" => Some(EdgeConnectIpMode::Custom),
        _ => None,
    }
}

/// 当前 `[edge]` 表的目标模式（缺省按 url 非空推 custom）。
fn current_edge_target(table: &toml::map::Map<String, Value>) -> EdgeTarget {
    let Some(edge) = table.get("edge").and_then(Value::as_table) else {
        return EdgeTarget::Off;
    };
    match edge.get("mode").and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => match EdgeMode::parse(raw) {
            Some(EdgeMode::Custom) => EdgeTarget::Custom,
            None => EdgeTarget::Off,
        },
        _ => {
            let has_url = edge
                .get("url")
                .and_then(Value::as_str)
                .is_some_and(|v| !v.trim().is_empty());
            if has_url {
                EdgeTarget::Custom
            } else {
                EdgeTarget::Off
            }
        }
    }
}

/// 当前 `[edge]` 表的固定连接 IP 模式（缺省按 connect_ip 非空推 custom）。
fn current_connect_ip_mode(edge: &toml::map::Map<String, Value>) -> EdgeConnectIpMode {
    if let Some(mode) = edge
        .get("connect_ip_mode")
        .and_then(Value::as_str)
        .and_then(EdgeConnectIpMode::parse)
    {
        return mode;
    }
    let has_ip = edge
        .get("connect_ip")
        .and_then(Value::as_str)
        .is_some_and(|v| !v.trim().is_empty());
    if has_ip {
        EdgeConnectIpMode::Custom
    } else {
        EdgeConnectIpMode::AutoDns
    }
}

/// 按请求更新 `[edge]` 表（手动自建 / 关闭 + 固定连接 IP；官方默认已下线并拒绝）。
fn apply_edge_update(
    table: &mut toml::map::Map<String, Value>,
    update: &NodeConfigUpdate,
) -> Result<(), ConfigStoreError> {
    let explicit_mode = match update
        .edge_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(EdgeTarget::parse(raw).ok_or_else(|| {
            ConfigStoreError::Invalid(
                "edgeMode 必须是 off / custom（官方默认线路 official 已下线，不再支持）".into(),
            )
        })?),
        None => None,
    };
    let url_update = update.edge_url.as_deref().map(str::trim);
    let target = match explicit_mode {
        Some(mode) => mode,
        // 旧客户端兼容：只传 edgeUrl 时，空串关闭，非空映射为 custom。
        None => match url_update {
            Some("") => EdgeTarget::Off,
            Some(_) => EdgeTarget::Custom,
            None => current_edge_target(table),
        },
    };
    if target == EdgeTarget::Off {
        table.remove("edge");
        return Ok(());
    }

    let mut edge_table = match table.get("edge") {
        Some(Value::Table(existing)) => existing.clone(),
        _ => toml::map::Map::new(),
    };
    let previous_connect_mode = current_connect_ip_mode(&edge_table);

    // 固定连接 IP 模式：显式 > 旧客户端传 edgeConnectIp（非空 → custom / 空 → autoDns）> 保持原值。
    let connect_mode = match update
        .edge_connect_ip_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => parse_api_connect_ip_mode(raw).ok_or_else(|| {
            ConfigStoreError::Invalid(
                "edgeConnectIpMode 必须是 autoDns / custom（officialAuto 已下线，不再支持）".into(),
            )
        })?,
        None => match update.edge_connect_ip.as_deref().map(str::trim) {
            Some("") => EdgeConnectIpMode::AutoDns,
            Some(_) => EdgeConnectIpMode::Custom,
            None => previous_connect_mode,
        },
    };

    match target {
        EdgeTarget::Custom => {
            let base = match url_update {
                Some(raw) if !raw.is_empty() => crate::edge_room::normalize_base_url(raw)
                    .map_err(|e| ConfigStoreError::Invalid(format!("边缘地址非法：{e}")))?,
                Some(_) => {
                    return Err(ConfigStoreError::Invalid(
                        "手动边缘模式必须填写边缘地址".into(),
                    ))
                }
                None => {
                    let existing = edge_table
                        .get("url")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| {
                            ConfigStoreError::Invalid("设置手动边缘模式前必须先配置边缘地址".into())
                        })?;
                    crate::edge_room::normalize_base_url(existing)
                        .map_err(|e| ConfigStoreError::Invalid(format!("边缘地址非法：{e}")))?
                }
            };
            edge_table.insert("mode".into(), Value::String("custom".into()));
            edge_table.insert("url".into(), Value::String(base));
            if connect_mode == EdgeConnectIpMode::Custom {
                let ip = match update.edge_connect_ip.as_deref().map(str::trim) {
                    Some("") => None,
                    Some(ip) => Some(ip.to_string()),
                    None => edge_table
                        .get("connect_ip")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_string),
                };
                match ip {
                    Some(ip) => {
                        edge_table.insert("connect_ip".into(), Value::String(ip));
                    }
                    None => {
                        return Err(ConfigStoreError::Invalid(
                            "固定连接 IP 模式（custom）必须填写边缘连接 IP".into(),
                        ));
                    }
                }
            } else {
                // autoDns：不使用固定 IP。
                edge_table.remove("connect_ip");
            }
            edge_table.insert(
                "connect_ip_mode".into(),
                Value::String(connect_mode.as_str().into()),
            );
        }
        EdgeTarget::Off => unreachable!(),
    }
    table.insert("edge".into(), Value::Table(edge_table));
    Ok(())
}
/// Agent 沙箱热改句柄。
///
/// `agent` feature 关闭时退化为 `()`：字段仍在（配置热改流程形状不变），
/// 但永远不会被构造，`sandbox`/`set_sandbox` 两个 RPC 一律返回「不支持」。
#[cfg(feature = "agent")]
pub type SandboxHandle = mobihop_agent::remote::LiveSandbox;
#[cfg(not(feature = "agent"))]
pub type SandboxHandle = ();

/// B-6：调用方白名单热改句柄（与 [`SandboxHandle`] 同样的退化策略）。
#[cfg(feature = "agent")]
pub type CallersHandle = mobihop_agent::remote::LiveCallers;
#[cfg(not(feature = "agent"))]
pub type CallersHandle = ();

/// Phase 2：三档组网信任模式热更新句柄（与 [`SandboxHandle`] 同样的退化策略）。
#[cfg(feature = "agent")]
pub type TrustHandle = Arc<mobihop_agent::trust::TrustState>;
#[cfg(not(feature = "agent"))]
pub type TrustHandle = ();

/// B-7：能力宣告热改入口。
///
/// 节点侧实现把新宣告（`None` = 撤销宣告）写进签名描述符并全网扩散；实现必须
/// **不阻塞**（控制面在同步上下文里调用），因此节点侧内部自行 spawn。
pub type CapabilitiesApplier =
    Arc<dyn Fn(Option<mobihop_proto::AgentCapabilityDescriptor>) + Send + Sync>;

/// 激活档案外观热改入口（图标 id、配色）；异步释放，不阻塞配置写盘。
pub type AppearanceApplier = Arc<dyn Fn(Option<String>, Option<String>) + Send + Sync>;

/// 磁盘配置文件存储。
pub struct FileConfigStore {
    path: PathBuf,
    /// 持久化操作审计（仅记录 revision / 动作，不记录配置内容或秘密）。
    audit_path: Option<PathBuf>,
    /// 串行化 read-modify-write，避免同进程并发请求互相覆盖。
    lock: Mutex<()>,
    /// 运行中节点的热加载入口；未注入时写入照常成功，但会报告「需要重启」。
    live: Option<Arc<dyn crate::live::ConfigLiveApplier>>,
    sandbox: Option<SandboxHandle>,
    /// B-6：入站调用方白名单热改句柄（未注入时改白名单仍写盘，但需重启）。
    callers: Option<CallersHandle>,
    /// Phase 2：组网信任模式热更新句柄（配置/白名单保存后同步刷新）。
    trust: Option<TrustHandle>,
    /// B-7：能力宣告热改入口（`None` = 未注入，写盘后需重启才对外生效）。
    capabilities: Option<CapabilitiesApplier>,
    /// 激活档案图标/配色热改入口（编辑当前档案外观后同步到签名描述符）。
    appearance: Option<AppearanceApplier>,
    /// 已知已占用的虚拟 IP（生成邀请时避免重复分配）。
    peers: Option<Arc<dyn crate::live::PeerAddresses>>,
    /// 最近一次写入的热加载结果（供 `GET /api/v1/node/config` 展示）。
    last_apply: Mutex<Option<NodeConfigApplyInfo>>,
    /// 网络配置档案文件（默认与 `node.toml` 同目录）。
    profiles_path: PathBuf,
    /// 本机网段覆盖（测试用；`None` = 真实探测）。
    host_subnets: Option<Vec<ipnet::IpNet>>,
    /// 动态本机网段提供者（Android 由 `ConnectivityManager` 推送）。
    host_subnets_provider: Option<Arc<dyn Fn() -> Vec<ipnet::IpNet> + Send + Sync>>,
    /// 本机 NodeId：N1 虚拟地址自动派生需要（未注入时退回手工地址）。
    node_id: Option<mobihop_proto::NodeId>,
    /// N3：邀请会话账本（未注入时生成邀请不创建会话，保持命令行 / 测试行为）。
    invites: Option<Arc<crate::invite_sessions::InviteSessionStore>>,
}

impl FileConfigStore {
    /// `path` 必须是启动节点时实际加载的配置文件路径。
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let profiles_path = path
            .parent()
            .map(|dir| dir.join("network-profiles.json"))
            .unwrap_or_else(|| PathBuf::from("network-profiles.json"));
        Self {
            path,
            audit_path: None,
            lock: Mutex::new(()),
            live: None,
            sandbox: None,
            callers: None,
            trust: None,
            capabilities: None,
            appearance: None,
            peers: None,
            last_apply: Mutex::new(None),
            profiles_path,
            host_subnets: None,
            host_subnets_provider: None,
            node_id: None,
            invites: None,
        }
    }

    /// 注入本机 NodeId（虚拟地址自动派生 / 无邀请入网的地址兜底）。
    pub fn with_node_id(mut self, node_id: mobihop_proto::NodeId) -> Self {
        self.node_id = Some(node_id);
        self
    }

    /// 覆盖档案文件路径（默认 `<node.toml 所在目录>/network-profiles.json`）。
    pub fn with_profiles_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.profiles_path = path.into();
        self
    }

    /// 覆盖本机网段探测结果（测试用，避免依赖真实网卡）。
    pub fn with_host_subnets(mut self, subnets: Vec<ipnet::IpNet>) -> Self {
        self.host_subnets = Some(subnets);
        self
    }

    /// 注入动态本机网段提供者（供 Android 等无法直接跑系统探测命令的平台使用）。
    pub fn with_host_subnets_provider(
        mut self,
        provider: Arc<dyn Fn() -> Vec<ipnet::IpNet> + Send + Sync>,
    ) -> Self {
        self.host_subnets_provider = Some(provider);
        self
    }

    /// 注入运行中节点的热加载入口（网络名 / 凭据 / Seed / 中继）。
    pub fn with_live_applier(mut self, live: Arc<dyn crate::live::ConfigLiveApplier>) -> Self {
        self.live = Some(live);
        self
    }

    pub fn with_sandbox(mut self, sandbox: Option<SandboxHandle>) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// B-6：注入入站调用方白名单句柄（保存后热生效，不必重启节点）。
    pub fn with_callers(mut self, callers: Option<CallersHandle>) -> Self {
        self.callers = callers;
        self
    }

    /// Phase 2：注入组网信任模式热更新句柄（白名单/策略变化后保持迁移规则一致）。
    pub fn with_trust(mut self, trust: Option<TrustHandle>) -> Self {
        self.trust = trust;
        self
    }

    /// B-7：注入能力宣告热改入口（节点侧把新宣告写进签名描述符并扩散）。
    pub fn with_capabilities(mut self, applier: Option<CapabilitiesApplier>) -> Self {
        self.capabilities = applier;
        self
    }

    /// 注入激活档案外观热改入口（编辑当前档案图标/配色后同步签名描述符）。
    pub fn with_appearance(mut self, applier: Option<AppearanceApplier>) -> Self {
        self.appearance = applier;
        self
    }

    fn refresh_active_appearance(
        &self,
        file: &crate::profiles::ProfileFile,
        current: Option<&Config>,
    ) {
        let Some(applier) = &self.appearance else {
            return;
        };
        let id = crate::profiles::active_profile_id(file, current);
        let profile = id.and_then(|id| file.profiles.iter().find(|p| p.id == id));
        applier(
            profile.map(|p| p.icon.clone()),
            profile.map(|p| p.color.clone()),
        );
    }

    /// 同步刷新入站调用方白名单与组网信任模式热句柄（`apply_live_and_record` 与 `set_sandbox` 共用）。
    fn refresh_trust_and_callers(&self, cfg: &Config) {
        #[cfg(feature = "agent")]
        {
            if let Some(handle) = &self.callers {
                let mut ids = Vec::with_capacity(cfg.agent_allowed_callers.len());
                for raw in &cfg.agent_allowed_callers {
                    if let Ok(id) = crate::config::parse_node_id(raw) {
                        ids.push(id);
                    }
                }
                handle.replace(ids);
            }
            if let Some(trust) = &self.trust {
                trust.replace(mobihop_agent::trust::trust_settings_from_config(
                    cfg.mesh_trust_mode.as_deref(),
                    &cfg.agent_trusted_devices,
                    &cfg.agent_allowed_callers,
                    cfg.data_dir.join("agent-policy.json").exists(),
                    cfg.control_issuer_pubkey.is_some() || cfg.trusted_issuer_pubkey.is_some(),
                ));
            }
        }
        #[cfg(not(feature = "agent"))]
        let _ = cfg;
    }

    /// 沙箱配置写入（带乐观锁）：`expected_revision` 为 `Some` 时与当前磁盘配置 revision 不一致即拒绝。
    ///
    /// 供控制 API 在传入 `revision` / `expectedRevision` 时调用；trait 默认 `set_sandbox` 传 `None`。
    pub fn set_sandbox_with_revision(
        &self,
        cfg: mhop_rpc::SandboxConfig,
        expected_revision: Option<&str>,
    ) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        self.set_sandbox_inner(cfg, expected_revision)
    }

    fn set_sandbox_inner(
        &self,
        cfg: mhop_rpc::SandboxConfig,
        expected_revision: Option<&str>,
    ) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        #[cfg(feature = "agent")]
        {
            let sandbox = self
                .sandbox
                .as_ref()
                .ok_or_else(|| ConfigStoreError::Unavailable("未接入入站工具执行器".into()))?;
            let _guard = self.lock();
            let (old, current) = self.current()?;
            if let Some(expected) = expected_revision {
                let actual = revision_of(&old);
                if actual != expected {
                    return Err(ConfigStoreError::Conflict(format!(
                        "沙箱配置已被并发修改：期望 revision {expected}，当前为 {actual}，请刷新后重试"
                    )));
                }
            }
            let mut dirs = Vec::new();
            let mut readonly = Vec::new();
            for d in &cfg.allowed_dirs {
                if d.path.trim().is_empty()
                    || d.path.contains('\0')
                    || dirs.contains(&d.path)
                    || (!Path::new(&d.path).is_absolute()
                        && !current.agent_allowed_dirs.contains(&d.path))
                {
                    return Err(ConfigStoreError::Invalid(
                        "目录须是非空、不重复的绝对路径".into(),
                    ));
                }
                match d.mode.as_str() {
                    "read-only" => readonly.push(d.path.clone()),
                    "read-write" => (),
                    _ => return Err(ConfigStoreError::Invalid("未知目录模式".into())),
                }
                dirs.push(d.path.clone());
            }
            let baseline = mobihop_agent::sandbox::default_deny_list();
            let mut blocked = Vec::new();
            for command in cfg.blocked_commands {
                let command = command.trim().to_owned();
                if command.is_empty() {
                    return Err(ConfigStoreError::Invalid("命令禁令不得为空".into()));
                }
                if !baseline.contains(&command) && !blocked.contains(&command) {
                    blocked.push(command);
                }
            }
            let allowed_callers: Option<Vec<String>> = match &cfg.allowed_callers {
                Some(list) => {
                    let mut normalized = Vec::with_capacity(list.len());
                    for raw in list {
                        let trimmed = raw.trim();
                        crate::config::parse_node_id(trimmed).map_err(|e| {
                            ConfigStoreError::Invalid(format!(
                                "调用方 NodeId 非法（{trimmed}）: {e}"
                            ))
                        })?;
                        if !normalized.iter().any(|kept| kept == trimmed) {
                            normalized.push(trimmed.to_string());
                        }
                    }
                    Some(normalized)
                }
                None => None,
            };
            let command_read_only = cfg.command_read_only;
            let command_allow_list: Option<Vec<String>> = match &cfg.command_allow_list {
                Some(list) => {
                    let mut normalized = Vec::with_capacity(list.len());
                    for raw in list {
                        let trimmed = raw.trim().to_string();
                        if trimmed.is_empty() {
                            return Err(ConfigStoreError::Invalid("命令白名单条目不得为空".into()));
                        }
                        if !normalized.contains(&trimmed) {
                            normalized.push(trimmed);
                        }
                    }
                    Some(normalized)
                }
                None => None,
            };
            let mut value: Value = toml::from_str(&old)
                .map_err(|_| ConfigStoreError::Unavailable("当前配置不是合法 TOML".into()))?;
            let table = value
                .as_table_mut()
                .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点不是表".into()))?;
            for (key, strings) in [
                ("agent_allowed_dirs", dirs),
                ("agent_read_only_dirs", readonly),
                ("agent_blocked_commands", blocked),
            ] {
                if strings.is_empty() {
                    table.remove(key);
                } else {
                    table.insert(
                        key.into(),
                        Value::Array(strings.into_iter().map(Value::String).collect()),
                    );
                }
            }
            if let Some(list) = allowed_callers {
                if list.is_empty() {
                    table.remove("agent_allowed_callers");
                } else {
                    table.insert(
                        "agent_allowed_callers".into(),
                        Value::Array(list.into_iter().map(Value::String).collect()),
                    );
                }
            }
            if let Some(read_only) = command_read_only {
                table.insert("agent_read_only_commands".into(), Value::Boolean(read_only));
            }
            if let Some(list) = command_allow_list {
                if list.is_empty() {
                    table.remove("agent_command_allow_list");
                } else {
                    table.insert(
                        "agent_command_allow_list".into(),
                        Value::Array(list.into_iter().map(Value::String).collect()),
                    );
                }
            }
            // B-7 / D-6：内置工具暴露开关。
            // false = 只移除内置四件套，保留已有插件等非内置工具声明（绝不删除整个 agent_capabilities
            // 回到「自动宣告内置四件套」）；true = 在内置之外保留非内置工具并补齐四件套。
            if let Some(advertise) = cfg.advertise_builtin_tools {
                let alias = current.agent_self_alias(
                    self.node_id
                        .map(|id| id.to_string())
                        .as_deref()
                        .unwrap_or_default(),
                );
                let mut caps = current
                    .agent_capabilities
                    .clone()
                    .unwrap_or_else(|| builtin_capability_descriptor(&alias));
                caps.node_alias = alias;
                if advertise {
                    for (name, description, permission) in BUILTIN_AGENT_TOOLS {
                        if !caps.exposed_tools.iter().any(|t| t.name == name) {
                            caps.exposed_tools.push(mobihop_proto::ExposedTool::new(
                                name,
                                description,
                                permission,
                            ));
                        }
                    }
                } else {
                    caps.exposed_tools.retain(|t| {
                        !BUILTIN_AGENT_TOOLS
                            .iter()
                            .any(|(name, _, _)| t.name == *name)
                    });
                }
                table.insert("agent_capabilities".into(), capability_to_toml(&caps));
            }
            let text = toml::to_string_pretty(&value)
                .map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))?;
            let next: Config = toml::from_str(&text)
                .map_err(|_| ConfigStoreError::Invalid("沙箱配置无效".into()))?;
            next.validate_static()
                .map_err(|_| ConfigStoreError::Invalid("节点配置校验失败".into()))?;
            if old != text {
                self.commit_text(&old, &text)?;
                self.audit(
                    "agent:sandbox",
                    Some(&revision_of(&old)),
                    Some(&revision_of(&text)),
                );
            }
            let policy = sandbox_policy(&next);
            let response = sandbox_view(
                &policy,
                &next,
                self.node_id.map(|id| id.to_string()).as_deref(),
            );
            sandbox.replace(policy);
            self.refresh_trust_and_callers(&next);
            if cfg.advertise_builtin_tools.is_some() {
                if let Some(applier) = &self.capabilities {
                    applier(next.agent_capabilities.clone());
                }
            }
            Ok(response)
        }
        #[cfg(not(feature = "agent"))]
        {
            let _ = (cfg, expected_revision);
            Err(ConfigStoreError::Unavailable(
                "本次构建未编入智能体工具执行器".into(),
            ))
        }
    }
    /// 注入邻居地址视图，用于邀请时的虚拟 IP 分配。
    pub fn with_peer_addresses(mut self, peers: Arc<dyn crate::live::PeerAddresses>) -> Self {
        self.peers = Some(peers);
        self
    }

    /// N3：注入邀请会话账本（生成邀请时创建 2 小时会话）。
    pub fn with_invite_sessions(
        mut self,
        store: Arc<crate::invite_sessions::InviteSessionStore>,
    ) -> Self {
        self.invites = Some(store);
        self
    }

    /// 邀请会话账本（未注入时为 `None`）。
    pub fn invite_sessions(&self) -> Option<&Arc<crate::invite_sessions::InviteSessionStore>> {
        self.invites.as_ref()
    }

    /// 把成功写入 / 回滚追加到 `<data_dir>/config-audit.jsonl`。
    pub fn with_audit_log(mut self, data_dir: impl AsRef<Path>) -> Self {
        self.audit_path = Some(data_dir.as_ref().join("config-audit.jsonl"));
        self
    }

    fn audit(&self, action: &str, old_revision: Option<&str>, new_revision: Option<&str>) {
        let Some(path) = &self.audit_path else {
            return;
        };
        let at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let entry = serde_json::json!({
            "atMs": at_ms,
            "action": action,
            "oldRevision": old_revision,
            "newRevision": new_revision,
            "source": "local-api",
            "ok": true,
        });
        let result = (|| -> io::Result<()> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(path)?;
            serde_json::to_writer(&mut file, &entry).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
            file.flush()
        })();
        if let Err(e) = result {
            // 审计写失败不把已完成的配置写入回滚，但必须留下可观测告警。
            tracing::warn!(error = %e, path = %path.display(), "配置审计日志写入失败");
        }
    }

    /// 当前配置文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read_raw(&self) -> Result<String, ConfigStoreError> {
        fs::read_to_string(&self.path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                ConfigStoreError::NotFound(format!("节点配置文件不存在: {}", self.path.display()))
            } else {
                ConfigStoreError::Unavailable(format!(
                    "读取节点配置文件失败: {}（{e}）",
                    self.path.display()
                ))
            }
        })
    }

    fn snapshot_of(&self, text: &str, config: &Config) -> NodeConfigSnapshot {
        let live_apply = self
            .last_apply
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        snapshot_from(text, config, &self.path, live_apply)
    }

    /// 原子写入候选文本并保留上一版快照（失败时恢复旧文件与旧快照）。
    fn commit_text(&self, old_text: &str, new_text: &str) -> Result<(), ConfigStoreError> {
        let backup = backup_path(&self.path);
        let previous_backup = fs::read(&backup).ok();
        atomic_write(&backup, old_text.as_bytes())
            .map_err(|e| ConfigStoreError::Unavailable(format!("保存配置回滚快照失败: {e}")))?;

        if let Err(write_err) = atomic_write(&self.path, new_text.as_bytes()) {
            let restore_err = atomic_write(&self.path, old_text.as_bytes()).err();
            let backup_restore = match previous_backup {
                Some(bytes) => atomic_write(&backup, &bytes).err(),
                None => fs::remove_file(&backup).err(),
            };
            let mut message = format!("原子写入配置失败: {write_err}");
            if let Some(e) = restore_err {
                message.push_str(&format!("；旧配置恢复失败: {e}"));
            } else {
                message.push_str("；旧配置已恢复");
            }
            if let Some(e) = backup_restore {
                message.push_str(&format!("；回滚快照恢复失败: {e}"));
            }
            return Err(ConfigStoreError::Unavailable(message));
        }
        Ok(())
    }

    /// 热加载字段的中文展示名（契约里的键不变）。
    fn field_label(key: &str) -> &'static str {
        match key {
            "networkName" => "网络名",
            "trustedIssuerPubkey" => "签发者信任锚点",
            "psk" => "入网凭据",
            "seeds" => "Seed 列表",
            "relays" => "中继",
            "listen" => "监听地址",
            "virtualIpv4" => "虚拟 IPv4",
            "virtualIpv6" => "虚拟 IPv6",
            "nodeAlias" => "设备别名",
            "agentSandbox" => "入站工具沙箱",
            "mtu" => "MTU",
            "interfaceName" => "隧道接口",
            "routes" => "系统路由",
            "gateway" => "网关",
            "agentAllowedCallers" => "入站调用方白名单",
            "aclCeiling" => "ACL 本地上限",
            "portMapping" => "端口映射",
            "control" => "控制面注册",
            "edge" => "边缘房间",
            "exitNode" => "远端出口节点",
            "exitCapability" => "本机出口能力",
            "monitoring" => "云监测台自动上报",
            "relayToken" => "中继准入令牌",
            _ => "配置项",
        }
    }

    /// 把新配置推给运行中的节点，并记录哪些字段已生效 / 仍需重启。
    ///
    /// 写入本身已经成功；热加载失败**不回滚磁盘配置**（重启后依然能生效），
    /// 但必须在返回值里如实告知，不能默默当做成功。
    fn apply_live_and_record(&self, old: &Config, new: &Config) -> NodeConfigApplyInfo {
        // 统一刷新入站白名单与组网信任模式热句柄（apply / rollback / 档案切换 / join 都走这里）。
        self.refresh_trust_and_callers(new);
        let mut live_fields: Vec<String> = Vec::new();
        let mut restart_fields: Vec<String> = Vec::new();
        let sandbox_changed = old.agent_allowed_dirs != new.agent_allowed_dirs
            || old.agent_read_only_dirs != new.agent_read_only_dirs
            || old.agent_blocked_commands != new.agent_blocked_commands
            || old.agent_read_only_commands != new.agent_read_only_commands
            || old.agent_command_allow_list != new.agent_command_allow_list;
        if sandbox_changed {
            #[cfg(feature = "agent")]
            match &self.sandbox {
                Some(sandbox) => sandbox.replace(sandbox_policy(new)),
                None => restart_fields.push("agentSandbox".into()),
            }
            // 最小构建没有 Agent 沙箱：沙箱字段只能下次重启生效。
            #[cfg(not(feature = "agent"))]
            restart_fields.push("agentSandbox".into());
        }
        if old.network_name != new.network_name {
            live_fields.push("networkName".into());
        }
        if old.trusted_issuer_pubkey != new.trusted_issuer_pubkey {
            live_fields.push("trustedIssuerPubkey".into());
        }
        if old.psk != new.psk {
            live_fields.push("psk".into());
        }
        if old.agent_allowed_callers != new.agent_allowed_callers {
            live_fields.push("agentAllowedCallers".into());
        }
        if !same_seeds(old, new) {
            live_fields.push("seeds".into());
        }
        if !same_relays(old, new) {
            live_fields.push("relays".into());
        }
        if old.relay_token != new.relay_token {
            restart_fields.push("relayToken".into());
        }
        if old.edge != new.edge {
            live_fields.push("edge".into());
        }
        // P0-6：远端出口节点可热生效 —— `Router::set_exit_node` 只是一个
        // `RwLock` 写，下一包 `resolve_or_exit` 立即按新出口解析（见
        // `NodeLiveConfig::apply_live`）。归到 restart 会让「切换出口」变成
        // 必须重启节点，违反「少一次重启」。
        if old.exit_node != new.exit_node {
            live_fields.push("exitNode".into());
        }
        if old.monitoring_enabled != new.monitoring_enabled
            || old.monitoring_endpoint != new.monitoring_endpoint
            || old.monitoring_token != new.monitoring_token
            || old.monitoring_interval_ms != new.monitoring_interval_ms
        {
            live_fields.push("monitoring".into());
        }
        if old.listen != new.listen {
            restart_fields.push("listen".into());
        }
        // 只比较运行时真正绑定的值：`tcp_listen` 缺省时按默认启用推导为
        // `listen`，保存表单把它显式写回同一地址不算监听变化，不能误报重启。
        if old.tcp_listen_enabled != new.tcp_listen_enabled
            || old.effective_tcp_listen() != new.effective_tcp_listen()
        {
            restart_fields.push("tcpListen".into());
        }
        if old.virtual_ipv4 != new.virtual_ipv4 {
            restart_fields.push("virtualIpv4".into());
        }
        if old.virtual_ipv6 != new.virtual_ipv6 {
            restart_fields.push("virtualIpv6".into());
        }
        if old.node_alias != new.node_alias {
            restart_fields.push("nodeAlias".into());
        }
        for (changed, field) in [
            (old.mtu != new.mtu, "mtu"),
            (old.routes != new.routes, "routes"),
            (old.interface_name != new.interface_name, "interfaceName"),
            (
                old.gateway_mode != new.gateway_mode
                    || old.gateway_lan_ip != new.gateway_lan_ip
                    || old.gateway_lan_interface != new.gateway_lan_interface
                    || old.advertise_subnets != new.advertise_subnets,
                "gateway",
            ),
            // D-P1-03：Agent 会话环境在 Host 运行时初始化时注入，改动需重启。
            (
                old.agent_session_env != new.agent_session_env || old.agent_home != new.agent_home,
                "agentSessionEnv",
            ),
            (
                old.acl_forbid_any_allow != new.acl_forbid_any_allow
                    || old.acl_require_default_deny != new.acl_require_default_deny
                    || old.acl_max_allow_rules != new.acl_max_allow_rules,
                "aclCeiling",
            ),
            (
                old.port_mapping != new.port_mapping
                    || old.port_mapping_lease_secs != new.port_mapping_lease_secs
                    || old.port_mapping_gateway != new.port_mapping_gateway,
                "portMapping",
            ),
            (
                old.control_endpoint != new.control_endpoint
                    || old.control_enrollment_token != new.control_enrollment_token
                    || old.control_heartbeat_ms != new.control_heartbeat_ms,
                "control",
            ),
            // P0-6：本机出口能力决定是否**装配** `ExitNodeRouter`（含审计落盘与
            // 授权表），而该装配只发生在启动路径（`node.rs` 的 `exit_router`），
            // 运行中无法凭空造出同一份实例 ⇒ 必须重启。
            (
                old.exit_capability != new.exit_capability
                    || old.exit_fail_mode != new.exit_fail_mode
                    || old.exit_proxy_endpoint != new.exit_proxy_endpoint
                    || old.exit_quota_bytes != new.exit_quota_bytes
                    || old.exit_quota_flows != new.exit_quota_flows,
                "exitCapability",
            ),
        ] {
            if changed {
                restart_fields.push(field.into());
            }
        }

        let mut applied_live = live_fields.is_empty();
        let mut applied_live_fields: Option<Vec<String>> = None;
        let mut note = if live_fields.is_empty() && restart_fields.is_empty() {
            "配置未变化。".to_string()
        } else if live_fields.is_empty() {
            "配置已保存；本次修改的字段需要重启节点后生效。".to_string()
        } else {
            String::new()
        };

        if !live_fields.is_empty() {
            match self.live.as_ref() {
                Some(applier) => match applier.apply_live(old, new) {
                    Ok(fields) => {
                        applied_live = true;
                        // 对外文案用中文字段名，契约里仍保留 camelCase 键。
                        let labels = |keys: &[String]| {
                            keys.iter()
                                .map(|key| Self::field_label(key).to_string())
                                .collect::<Vec<_>>()
                                .join(" / ")
                        };
                        note = if restart_fields.is_empty() {
                            format!("已立即生效：{}。无需重启。", labels(&fields))
                        } else {
                            format!(
                                "已立即生效：{}；{} 需要重启节点后生效。",
                                labels(&fields),
                                labels(&restart_fields)
                            )
                        };
                        // 以 applier 实际报告的字段为准，并合并前置静态比较列出的字段：
                        // 例如换 PSK 时边缘房间也会重建，它由 applier 追加 "edge"；
                        // 而轻量 / 测试用 applier 可能只返回公共字段，静态清单负责兜底。
                        applied_live_fields = Some(fields);
                    }
                    Err(err) => {
                        applied_live = false;
                        restart_fields.extend(live_fields.iter().cloned());
                        note = format!("磁盘配置已保存，但热加载失败（{err}）；请重启节点后生效。");
                    }
                },
                None => {
                    applied_live = false;
                    restart_fields.extend(live_fields.iter().cloned());
                    note = "磁盘配置已保存；当前进程未接入热加载，请重启节点后生效。".into();
                }
            }
        }

        if let Some(keys) = applied_live_fields.as_mut() {
            for key in &live_fields {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }

        if sandbox_changed && self.sandbox.is_some() {
            if live_fields.is_empty() && restart_fields.is_empty() {
                note = "入站工具沙箱已立即生效。".into();
            }
            live_fields.push("agentSandbox".into());
            if let Some(keys) = applied_live_fields.as_mut() {
                keys.push("agentSandbox".into());
            }
        }
        // `refresh_trust_and_callers` 已同步刷新 TrustState 与 LiveCallers：
        // 即使没有任何 live applier 字段，`agentAllowedCallers` 也已在运行中生效，不能误报需重启。
        restart_fields.retain(|f| f != "agentAllowedCallers");
        let info = NodeConfigApplyInfo {
            applied_live,
            requires_restart: !restart_fields.is_empty(),
            live_fields: if applied_live {
                applied_live_fields.unwrap_or(live_fields)
            } else {
                Vec::new()
            },
            restart_fields,
            note,
        };
        *self.last_apply.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
        info
    }

    /// 基于当前 TOML 文档构造候选文本：只改节点页字段，保留其他高级项与秘密。
    fn candidate_text(
        &self,
        current_text: &str,
        update: &NodeConfigUpdate,
    ) -> Result<(String, Config), ConfigStoreError> {
        let mut value: Value = toml::from_str(current_text).map_err(|_| {
            // TOML 错误文本可能回显源行；配置里有 PSK，详情绝不进入 API。
            ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into())
        })?;
        let table = value
            .as_table_mut()
            .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;

        let existing_monitoring_endpoint = table
            .get("monitoring_endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let existing_monitoring_token_configured = table
            .get("monitoring_token")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let issues = collect_update_issues(
            update,
            existing_monitoring_endpoint.as_deref(),
            existing_monitoring_token_configured,
        );
        if !issues.is_empty() {
            return Err(ConfigStoreError::Invalid(join_issues(&issues)));
        }

        let previous_network = table
            .get("network_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let network_name = update.network_name.trim();
        if previous_network != network_name {
            // 手工改网络名意味着可能切到另一个网络：旧网络的签发者锚点不得带过去。
            table.remove("trusted_issuer_pubkey");
        }
        let listen = update.listen.trim();
        let node_alias = normalize_optional(update.node_alias.as_deref());
        let explicit_v4 = normalize_optional(update.virtual_ipv4.as_deref());
        let virtual_ipv6 = normalize_optional(update.virtual_ipv6.as_deref());
        let seeds: Vec<Value> = update.seeds.iter().map(seed_to_value).collect();
        let previous_auto = table
            .get("virtual_ipv4_auto")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let previous_psk = table
            .get("psk")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        table.insert(
            "network_name".into(),
            Value::String(network_name.to_string()),
        );
        table.insert("listen".into(), Value::String(listen.to_string()));
        if let Some(raw_tcp) = update.tcp_listen.as_deref() {
            let trimmed = raw_tcp.trim();
            if trimmed.is_empty() {
                // 显式关闭：删除地址并写入总开关，避免下次升级/缺省值把 TCP 又自动打开。
                table.remove("tcp_listen");
                table.insert("tcp_listen_enabled".into(), Value::Boolean(false));
            } else {
                table.insert("tcp_listen".into(), Value::String(trimmed.to_string()));
                table.insert("tcp_listen_enabled".into(), Value::Boolean(true));
            }
        }
        insert_optional(table, "node_alias", node_alias);
        insert_optional(table, "virtual_ipv6", virtual_ipv6);
        table.insert("seeds".into(), Value::Array(seeds));
        if let Some(new_psk) = &update.new_psk {
            table.insert("psk".into(), Value::String(new_psk.clone()));
        }
        // N1：显式地址优先；否则沿用自动派生开关，并在网络名 / 口令变化后立即重算，
        // 保证写盘值就是下次启动会用的值（自动值可见、可被覆盖）。
        let effective_psk = update
            .new_psk
            .clone()
            .unwrap_or_else(|| previous_psk.clone());
        let auto = if explicit_v4.is_some() {
            false
        } else {
            update.virtual_ipv4_auto.unwrap_or(previous_auto)
        };
        if auto {
            let derived = self
                .derive_virtual_ipv4(network_name, &effective_psk)
                .ok_or_else(|| {
                    ConfigStoreError::Invalid(
                        "自动派生虚拟地址需要本机 NodeId：请重启节点后重试".into(),
                    )
                })?;
            table.insert("virtual_ipv4".into(), Value::String(derived));
            table.insert("virtual_ipv4_auto".into(), Value::Boolean(true));
        } else if let Some(value) = explicit_v4 {
            table.insert("virtual_ipv4".into(), Value::String(value));
            table.remove("virtual_ipv4_auto");
        } else if previous_auto {
            // 关闭自动派生但没有给地址：保留现有派生值，避免配置失去地址。
            table.remove("virtual_ipv4_auto");
        }
        if let Some(relays) = &update.relays {
            // 同地址的中继只保留**最后一条**。
            //
            // 为什么要在写盘时去重：前端表单每次「添加中继」都会追加一行，
            // 而编辑时行数可能与磁盘上的一致 —— 于是同一个地址被写进多份
            // （实测 5 份同地址的中继）。重复的中继会让节点反复向同一个
            // 中继发起连接，白白浪费连接数，也让「到底配了几台中继」变得看不清。
            //
            // 去重键是**地址**：同一个中继地址只应有一条记录
            // （NodeId 是它的属性，不是身份）。
            let mut deduped: Vec<&NodeConfigRelay> = Vec::with_capacity(relays.len());
            for relay in relays {
                let addr = relay.addr.trim();
                deduped.retain(|kept| kept.addr.trim() != addr);
                deduped.push(relay);
            }
            table.insert(
                "relays".into(),
                Value::Array(deduped.into_iter().map(relay_to_value).collect()),
            );
        }
        if let Some(mtu) = update.mtu {
            table.insert("mtu".into(), Value::Integer(i64::from(mtu)));
        }
        if let Some(provider) = update
            .port_mapping
            .as_deref()
            .and_then(crate::portmap::Provider::parse)
        {
            if provider == crate::portmap::Provider::Off {
                table.remove("port_mapping");
            } else {
                table.insert(
                    "port_mapping".into(),
                    Value::String(port_mapping_name(provider).into()),
                );
            }
        }
        if let Some(lease) = update.port_mapping_lease_secs {
            table.insert(
                "port_mapping_lease_secs".into(),
                Value::Integer(i64::from(lease)),
            );
        }
        if let Some(gateway) = update.port_mapping_gateway.as_deref() {
            insert_optional(
                table,
                "port_mapping_gateway",
                normalize_optional(Some(gateway)),
            );
        }
        if let Some(endpoint) = update.control_endpoint.as_deref() {
            insert_optional(
                table,
                "control_endpoint",
                normalize_optional(Some(endpoint)),
            );
        }
        if let Some(token) = update.control_enrollment_token.as_deref() {
            insert_optional(
                table,
                "control_enrollment_token",
                normalize_optional(Some(token)),
            );
        }
        if let Some(token) = update.relay_token.as_deref() {
            insert_optional(table, "relay_token", normalize_optional(Some(token)));
        }
        // N6：边缘房间（手动自建 / 关闭）与固定连接 IP 模式。
        apply_edge_update(table, update)?;
        // P0-6：远端出口节点 / 本机出口能力。`None` = 保持原值；空串 = 清除。
        //
        // 与其余字段一致地走 `insert_optional`：清除时**移除键**而不是写空字符串，
        // 这样 `Config::exit_node_id()` 解析失败会回落 `None`（不导向任何出口），
        // 而不是把一个空串当成「配了出口但解析不出来」。
        if let Some(raw) = update.exit_node.as_deref() {
            insert_optional(table, "exit_node", normalize_optional(Some(raw)));
        }
        if let Some(enabled) = update.monitoring_enabled {
            table.insert("monitoring_enabled".into(), Value::Boolean(enabled));
        }
        if let Some(endpoint) = update.monitoring_endpoint.as_deref() {
            insert_optional(
                table,
                "monitoring_endpoint",
                normalize_optional(Some(endpoint)),
            );
        }
        if let Some(token) = update.monitoring_token.as_deref() {
            insert_optional(table, "monitoring_token", normalize_optional(Some(token)));
        }
        if let Some(secs) = update.monitoring_interval_secs {
            table.insert(
                "monitoring_interval_ms".into(),
                Value::Integer((secs.clamp(5, 3600) * 1000) as i64),
            );
        }
        if let Some(raw) = update.exit_capability.as_deref() {
            // 归一化到枚举的规范写法（`off` / `direct` / `proxy`）：
            // `ExitCapability::parse` 本身大小写不敏感且会 trim，但写盘若保留
            // 用户原文（`DIRECT `）会让配置文件里出现「同一个能力多种写法」。
            let canonical = mobihop_dataplane::ExitCapability::parse(raw.trim())
                .map(mobihop_dataplane::ExitCapability::as_str);
            insert_optional(table, "exit_capability", canonical.map(str::to_string));
        }
        if let Some(raw) = update.exit_fail_mode.as_deref() {
            let trimmed = raw.trim();
            let canonical = if trimmed.is_empty() {
                None
            } else {
                match trimmed.to_ascii_lowercase().as_str() {
                    "closed" | "fail-closed" => Some("closed"),
                    "open" | "fail-open" => Some("open"),
                    _ => None,
                }
            };
            insert_optional(table, "exit_fail_mode", canonical.map(str::to_string));
        }
        if let Some(raw) = update.exit_proxy_endpoint.as_deref() {
            let endpoint = normalize_optional(Some(raw)).and_then(|v| {
                v.parse::<std::net::SocketAddr>()
                    .ok()
                    .map(|addr| addr.to_string())
            });
            insert_optional(table, "exit_proxy_endpoint", endpoint);
        }
        if let Some(v) = update.exit_quota_bytes {
            if v == 0 {
                table.remove("exit_quota_bytes");
            } else {
                table.insert("exit_quota_bytes".into(), Value::Integer(v as i64));
            }
        }
        if let Some(v) = update.exit_quota_flows {
            if v == 0 {
                table.remove("exit_quota_flows");
            } else {
                table.insert("exit_quota_flows".into(), Value::Integer(i64::from(v)));
            }
        }
        if let Some(raw) = update.gateway_mode.as_deref() {
            let canonical = mobihop_dataplane::GatewayMode::parse(raw.trim())
                .map(mobihop_dataplane::GatewayMode::as_str);
            insert_optional(table, "gateway_mode", canonical.map(str::to_string));
        }
        if let Some(raw) = update.gateway_lan_ip.as_deref() {
            let ip = normalize_optional(Some(raw)).and_then(|v| {
                v.parse::<std::net::Ipv4Addr>()
                    .ok()
                    .map(|addr| addr.to_string())
            });
            insert_optional(table, "gateway_lan_ip", ip);
        }
        if let Some(raw) = update.gateway_lan_interface.as_deref() {
            insert_optional(
                table,
                "gateway_lan_interface",
                normalize_optional(Some(raw)),
            );
        }
        if let Some(list) = update.static_routes.as_ref() {
            let values: Vec<String> = list
                .iter()
                .filter_map(|raw| raw.trim().parse::<ipnet::IpNet>().ok())
                .map(|net| net.trunc().to_string())
                .collect();
            if values.is_empty() {
                table.remove("routes");
            } else {
                table.insert(
                    "routes".into(),
                    Value::Array(values.into_iter().map(Value::String).collect()),
                );
            }
        }
        if let Some(list) = update.advertise_subnets.as_ref() {
            let values: Vec<String> = list
                .iter()
                .filter_map(|raw| raw.trim().parse::<ipnet::IpNet>().ok())
                .map(|net| net.trunc().to_string())
                .collect();
            if values.is_empty() {
                table.remove("advertise_subnets");
            } else {
                table.insert(
                    "advertise_subnets".into(),
                    Value::Array(values.into_iter().map(Value::String).collect()),
                );
            }
        }

        let text = toml::to_string_pretty(&value)
            .map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))?;
        let config: Config = toml::from_str(&text).map_err(|_| {
            ConfigStoreError::Invalid("配置结构非法（字段类型或必填项不合法）".into())
        })?;
        config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("配置校验失败: {e}")))?;
        Ok((text, config))
    }

    fn current(&self) -> Result<(String, Config), ConfigStoreError> {
        let text = self.read_raw()?;
        let config: Config = toml::from_str(&text).map_err(|_| {
            // 不返回/记录 TOML 源行：配置含 PSK，错误文本可能带出秘密。
            ConfigStoreError::Unavailable("当前配置文件解析失败（字段类型或必填项不合法）".into())
        })?;
        config
            .validate_static()
            .map_err(|e| ConfigStoreError::Unavailable(format!("当前配置文件校验失败: {e}")))?;
        Ok((text, config))
    }

    /// 读取当前配置；文件不存在或暂时非法时返回 `None`。
    ///
    /// 档案目录是“读取类”接口：配置暂时坏掉不应连带把档案页面打成错误页，
    /// 只需要不标识任何档案为 active。
    fn current_optional(&self) -> Result<Option<Config>, ConfigStoreError> {
        let text = match self.read_raw() {
            Ok(text) => text,
            Err(ConfigStoreError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(toml::from_str::<Config>(&text).ok())
    }

    /// 档案文件存储（路径默认与 `node.toml` 同目录）。
    fn profile_store(&self) -> crate::profiles::ProfileStore {
        crate::profiles::ProfileStore::new(&self.profiles_path)
    }

    /// 判定「已占用网段」用的本机网段列表。
    /// N1：按（网络名, 口令, 本机 NodeId）派生虚拟 IPv4 CIDR。
    ///
    /// 未注入 NodeId 时返回 `None`，调用方退回随机 / 池分配（旧行为）。
    fn derive_virtual_ipv4(&self, network_name: &str, psk: &str) -> Option<String> {
        let node_id = self.node_id?;
        let key = mobihop_crypto::kdf::psk(network_name, psk);
        Some(crate::vnet::derive_virtual_ipv4(&key, &node_id).to_string())
    }

    fn host_subnet_list(&self) -> Vec<ipnet::IpNet> {
        if let Some(overridden) = &self.host_subnets {
            return overridden.clone();
        }
        if let Some(provider) = &self.host_subnets_provider {
            return provider();
        }
        crate::profiles::host_subnets()
    }

    /// 基于当前 TOML 构造配方候选；保留所有未涉及字段与秘密。
    fn preset_candidate(
        &self,
        current_text: &str,
        preset_id: &str,
    ) -> Result<(String, Config, Vec<PresetChange>, bool), ConfigStoreError> {
        let item = presets::catalog_item(preset_id)
            .ok_or_else(|| ConfigStoreError::NotFound(format!("未知配方: {preset_id}")))?;
        if item.status != PresetStatus::Supported {
            return Err(ConfigStoreError::Invalid(format!(
                "配方「{}」当前不可应用：{}",
                item.name,
                item.reason.as_deref().unwrap_or("尚未接入真实配置写入")
            )));
        }

        let mut value: Value = toml::from_str(current_text)
            .map_err(|_| ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into()))?;
        let table = value
            .as_table_mut()
            .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;
        let mut changes = Vec::new();

        match item.id.as_str() {
            "safe-hardening" => {
                set_bool_preset(
                    table,
                    "acl_require_default_deny",
                    "ACL 默认拒绝",
                    true,
                    true,
                    &mut changes,
                );
                set_bool_preset(
                    table,
                    "acl_forbid_any_allow",
                    "禁止 ACL Any Allow",
                    true,
                    true,
                    &mut changes,
                );
                set_acl_max_preset(table, 32, &mut changes);
                clear_array_preset(
                    table,
                    "agent_allowed_callers",
                    "远端智能体调用白名单",
                    &mut changes,
                );
                clear_array_preset(table, "agent_allowed_dirs", "智能体授权目录", &mut changes);
                set_bool_preset(
                    table,
                    "agent_read_only_commands",
                    "智能体命令只读",
                    true,
                    false,
                    &mut changes,
                );
            }
            "weak-network" => {
                set_int_preset(table, "mtu", "隧道 MTU", 1380, &mut changes);
            }
            _ => {
                return Err(ConfigStoreError::Invalid(format!(
                    "配方「{}」没有接入安全写入实现",
                    item.name
                )));
            }
        }

        let text = toml::to_string_pretty(&value)
            .map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))?;
        let config: Config = toml::from_str(&text).map_err(|_| {
            ConfigStoreError::Invalid("配方候选配置结构非法（字段类型或必填项不合法）".into())
        })?;
        config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("配方候选配置校验失败: {e}")))?;
        Ok((text, config, changes, item.requires_restart))
    }
}

// ---------------------------------------------------------------------------
// Phase D（N5）：声明式意图的 diff / 原子写入
// ---------------------------------------------------------------------------

impl FileConfigStore {
    /// 意图候选：把 [`DesiredState`] 逐字段**精确**写入当前 TOML 副本。
    ///
    /// 与配方（preset）的区别：配方是「更安全的单调收敛」（例如只降不升），
    /// 意图是「我说什么就是什么」——因此这里用精确 setter，并同样保留未声明字段。
    fn intent_candidate(
        &self,
        current_text: &str,
        desired: &DesiredState,
    ) -> Result<(String, Config, Vec<PresetChange>), ConfigStoreError> {
        desired.validate().map_err(ConfigStoreError::Invalid)?;
        let mut value: Value = toml::from_str(current_text)
            .map_err(|_| ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into()))?;
        let table = value
            .as_table_mut()
            .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;
        let mut changes = Vec::new();

        if let Some(mtu) = desired.mtu {
            intent_set_int(table, "mtu", "隧道 MTU", i64::from(mtu), &mut changes);
        }
        if let Some(v) = desired.acl_require_default_deny {
            intent_set_bool(
                table,
                "acl_require_default_deny",
                "ACL 默认拒绝",
                v,
                &mut changes,
            );
        }
        if let Some(v) = desired.acl_forbid_any_allow {
            intent_set_bool(
                table,
                "acl_forbid_any_allow",
                "禁止 ACL Any Allow",
                v,
                &mut changes,
            );
        }
        if let Some(v) = desired.acl_max_allow_rules {
            intent_set_int(
                table,
                "acl_max_allow_rules",
                "ACL Allow 规则上限",
                i64::from(v),
                &mut changes,
            );
        }
        if let Some(list) = &desired.agent_allowed_callers {
            intent_set_array(
                table,
                "agent_allowed_callers",
                "远端智能体调用白名单",
                list,
                &mut changes,
            );
        }
        if let Some(list) = &desired.agent_allowed_dirs {
            intent_set_array(
                table,
                "agent_allowed_dirs",
                "智能体授权目录",
                list,
                &mut changes,
            );
        }
        if let Some(v) = desired.agent_read_only_commands {
            intent_set_bool(
                table,
                "agent_read_only_commands",
                "智能体命令只读",
                v,
                &mut changes,
            );
        }
        if let Some(home) = &desired.agent_home {
            intent_set_string(table, "agent_home", "智能体会话主目录", home, &mut changes);
        }
        if let Some(env) = &desired.agent_session_env {
            intent_set_string_map(
                table,
                "agent_session_env",
                "智能体会话环境变量",
                env,
                &mut changes,
            );
        }

        let text = toml::to_string_pretty(&value)
            .map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))?;
        let config: Config = toml::from_str(&text).map_err(|_| {
            ConfigStoreError::Invalid("意图候选配置结构非法（字段类型或必填项不合法）".into())
        })?;
        config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("意图候选配置校验失败: {e}")))?;
        Ok((text, config, changes))
    }

    /// 只读计划：计算字段差异，**不写盘**。
    pub fn plan_intent(
        &self,
        desired: &DesiredState,
        source: &str,
    ) -> Result<IntentPlan, ConfigStoreError> {
        let _guard = self.lock();
        let (text, _) = self.current()?;
        let revision = revision_of(&text);
        match self.intent_candidate(&text, desired) {
            Ok((_, _, changes)) => {
                let unchanged = changes.is_empty();
                Ok(IntentPlan {
                    source: source.to_string(),
                    revision,
                    valid: true,
                    errors: Vec::new(),
                    changes,
                    unchanged,
                    requires_restart: true,
                    note: mhop_rpc::intent::PLAN_NOTE.into(),
                })
            }
            // 意图文档语义错误：仍是“合法响应”，由调用方展示 errors（不抛 500）。
            Err(ConfigStoreError::Invalid(message)) => Ok(IntentPlan {
                source: source.to_string(),
                revision,
                valid: false,
                errors: vec![message],
                changes: Vec::new(),
                unchanged: false,
                requires_restart: true,
                note: mhop_rpc::intent::PLAN_NOTE.into(),
            }),
            Err(e) => Err(e),
        }
    }

    /// 写入意图（原子替换 + 上一版快照），可选乐观并发校验 `expected_revision`。
    pub fn apply_intent(
        &self,
        desired: &DesiredState,
        source: &str,
        expected_revision: Option<&str>,
    ) -> Result<IntentApplyResult, ConfigStoreError> {
        let _guard = self.lock();
        let (old_text, old_config) = self.current()?;
        let old_revision = revision_of(&old_text);
        if let Some(expected) = expected_revision {
            if expected != old_revision {
                return Err(ConfigStoreError::Conflict(format!(
                    "配置已被修改：期望 revision {expected}，当前为 {old_revision}；请重新 plan"
                )));
            }
        }

        let (new_text, new_config, changes) = self.intent_candidate(&old_text, desired)?;
        if changes.is_empty() {
            return Err(ConfigStoreError::Invalid(
                "意图目标状态已经满足，没有需要写入的变更".into(),
            ));
        }

        let backup = backup_path(&self.path);
        let previous_backup = fs::read(&backup).ok();
        atomic_write(&backup, old_text.as_bytes())
            .map_err(|e| ConfigStoreError::Unavailable(format!("保存意图回滚快照失败: {e}")))?;

        if let Err(write_err) = atomic_write(&self.path, new_text.as_bytes()) {
            let restore_err = atomic_write(&self.path, old_text.as_bytes()).err();
            let backup_restore = match previous_backup {
                Some(bytes) => atomic_write(&backup, &bytes).err(),
                None => fs::remove_file(&backup).err(),
            };
            let mut message = format!("原子写入意图失败: {write_err}");
            if let Some(e) = restore_err {
                message.push_str(&format!("；旧配置恢复失败: {e}"));
            } else {
                message.push_str("；旧配置已恢复");
            }
            if let Some(e) = backup_restore {
                message.push_str(&format!("；回滚快照恢复失败: {e}"));
            }
            return Err(ConfigStoreError::Unavailable(message));
        }

        let info = self.apply_live_and_record(&old_config, &new_config);
        let snapshot = self.snapshot_of(&new_text, &new_config);
        self.audit(
            "intent:apply",
            Some(&old_revision),
            Some(&snapshot.revision),
        );
        Ok(IntentApplyResult {
            source: source.to_string(),
            previous_revision: old_revision,
            revision: snapshot.revision,
            changes,
            requires_restart: info.requires_restart,
            rollback_available: snapshot.rollback_available,
            applied_at_ms: now_ms(),
        })
    }
}

/// 精确写入布尔字段（无论当前是否存在），并记录差异。
fn intent_set_bool(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    value: bool,
    changes: &mut Vec<PresetChange>,
) {
    let current = table.get(key).and_then(Value::as_bool);
    if current == Some(value) {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: table.get(key).map(display_value),
        to: value.to_string(),
    });
    table.insert(key.into(), Value::Boolean(value));
}

/// 精确写入整数字段。
fn intent_set_int(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    value: i64,
    changes: &mut Vec<PresetChange>,
) {
    if table.get(key).and_then(Value::as_integer) == Some(value) {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: table.get(key).map(display_value),
        to: value.to_string(),
    });
    table.insert(key.into(), Value::Integer(value));
}

/// 精确写入字符串数组字段（`[]` 即“清空”，不是“保持现状”）。
fn intent_set_array(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    value: &[String],
    changes: &mut Vec<PresetChange>,
) {
    let current: Option<Vec<String>> = table.get(key).and_then(|v| v.as_array()).map(|a| {
        a.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });
    if current.as_deref() == Some(value) {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: table.get(key).map(display_value),
        to: format!("{value:?}"),
    });
    table.insert(
        key.into(),
        Value::Array(value.iter().map(|v| Value::String(v.clone())).collect()),
    );
}

/// 精确写入字符串字段（`""` 即“清空”，不是“保持现状”）。
fn intent_set_string(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    value: &str,
    changes: &mut Vec<PresetChange>,
) {
    if table.get(key).and_then(Value::as_str) == Some(value) {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: table.get(key).map(display_value),
        to: value.to_string(),
    });
    table.insert(key.into(), Value::String(value.to_string()));
}

/// 精确写入字符串键值表字段（`{}` 即“清空”）。
fn intent_set_string_map(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    value: &BTreeMap<String, String>,
    changes: &mut Vec<PresetChange>,
) {
    let mut map = toml::map::Map::new();
    for (k, v) in value {
        map.insert(k.clone(), Value::String(v.clone()));
    }
    let current = table.get(key);
    if current
        .and_then(Value::as_table)
        .map(|t| {
            t.iter()
                .all(|(k, v)| v.as_str() == map.get(k).and_then(Value::as_str))
                && t.len() == map.len()
        })
        .unwrap_or(false)
    {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: current.map(display_value),
        to: format!("{value:?}"),
    });
    table.insert(key.into(), Value::Table(map));
}

#[cfg(test)]
mod intent_tests {
    use super::*;

    fn store_with(text: &str) -> (FileConfigStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, text).unwrap();
        (FileConfigStore::new(path), dir)
    }

    fn sample() -> String {
        format!(
            r#"network_name = "test-net"
psk = "{}"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.88.0.1/24"
data_dir = "."
mtu = 1384

[[seeds]]
node_id = "0011223344556677"
addr = "1.2.3.4:41651"
identity_pubkey = "{}"
"#,
            "A".repeat(64),
            "b".repeat(64)
        )
    }

    #[test]
    fn plan_reports_changes_without_writing() {
        let text = sample();
        let (store, dir) = store_with(&text);
        let desired = DesiredState::parse("mtu = 1380\nacl_require_default_deny = true\n").unwrap();
        let plan = store.plan_intent(&desired, "mobihop.intent.toml").unwrap();
        assert!(plan.valid, "{:?}", plan.errors);
        assert!(!plan.unchanged);
        assert_eq!(plan.changes.len(), 2);
        assert_eq!(plan.changes[0].field, "mtu");
        assert_eq!(plan.changes[0].to, "1380");
        assert!(plan.requires_restart);
        // 只读：文件内容一字未动。
        assert_eq!(
            std::fs::read_to_string(dir.path().join("node.toml")).unwrap(),
            text
        );
    }

    #[test]
    fn plan_on_unchanged_state_is_empty() {
        let (store, _dir) = store_with(&sample());
        let desired = DesiredState::parse("mtu = 1384\n").unwrap();
        let plan = store.plan_intent(&desired, "x").unwrap();
        assert!(plan.unchanged);
        assert!(plan.changes.is_empty());
        assert!(plan.valid);
    }

    #[test]
    fn plan_reports_invalid_intent_without_failing() {
        let (store, _dir) = store_with(&sample());
        let desired = DesiredState::parse("mtu = 999\n").unwrap_err();
        assert!(desired.contains("mtu"));
        // 语义错误在 plan 内表现为 valid=false 的响应（这里直接构造非法意图）。
        let bad = DesiredState {
            mtu: Some(900),
            ..Default::default()
        };
        let plan = store.plan_intent(&bad, "x").unwrap();
        assert!(!plan.valid);
        assert!(plan.errors[0].contains("mtu"));
    }

    #[test]
    fn apply_writes_atomically_and_keeps_psk() {
        let (store, dir) = store_with(&sample());
        let plan = store
            .plan_intent(
                &DesiredState::parse("mtu = 1380\nagent_allowed_callers = []\n").unwrap(),
                "x",
            )
            .unwrap();
        let desired = DesiredState::parse("mtu = 1380\nagent_allowed_callers = []\n").unwrap();
        let out = store
            .apply_intent(&desired, "x", Some(&plan.revision))
            .unwrap();
        assert_eq!(out.previous_revision, plan.revision);
        assert_ne!(out.revision, plan.revision);
        assert_eq!(out.changes.len(), 2);
        assert!(out.rollback_available);
        let written = std::fs::read_to_string(dir.path().join("node.toml")).unwrap();
        assert!(written.contains("mtu = 1380"), "{written}");
        assert!(written.contains(&"A".repeat(64)), "PSK 必须保留");
        assert!(written.contains("agent_allowed_callers = []"), "{written}");
        // 再 plan 一次应无差异。
        let again = store.plan_intent(&desired, "x").unwrap();
        assert!(again.unchanged, "{:?}", again.changes);
    }

    #[test]
    fn apply_rejects_stale_revision_and_noop() {
        let (store, _dir) = store_with(&sample());
        let desired = DesiredState::parse("mtu = 1300\n").unwrap();
        let err = store
            .apply_intent(&desired, "x", Some("deadbeef"))
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)), "{err:?}");
        let err = store
            .apply_intent(&DesiredState::parse("mtu = 1384\n").unwrap(), "x", None)
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)), "{err:?}");
    }

    #[test]
    fn apply_is_audited_without_config_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path).with_audit_log(dir.path());
        let desired = DesiredState::parse("acl_max_allow_rules = 16\n").unwrap();
        store.apply_intent(&desired, "x", None).unwrap();
        let audit = std::fs::read_to_string(dir.path().join("config-audit.jsonl")).unwrap();
        assert!(audit.contains("intent:apply"), "{audit}");
        assert!(!audit.contains(&"A".repeat(64)), "审计不得写入秘密");
    }
}

/// 与节点启动及重载共用的权限转换。内置禁令总是保留；只读根先匹配，
/// 避免被较宽的可写父目录掩盖。
#[cfg(feature = "agent")]
pub fn sandbox_policy(cfg: &Config) -> mobihop_agent::sandbox::SandboxPolicy {
    use mobihop_agent::sandbox::{AllowedDir, CommandFilter, DirMode, SandboxPolicy};
    let mut dirs: Vec<_> = cfg
        .agent_allowed_dirs
        .iter()
        .map(|p| AllowedDir {
            path: p.into(),
            mode: if cfg.agent_read_only_dirs.contains(p) {
                DirMode::ReadOnly
            } else {
                DirMode::ReadWrite
            },
        })
        .collect();
    dirs.sort_by_key(|d| d.mode.allows_write());
    let mut filter = CommandFilter {
        read_only: cfg.agent_read_only_commands.unwrap_or(true),
        allow_list: cfg.agent_command_allow_list.clone(),
        ..Default::default()
    };
    filter
        .deny_list
        .extend(cfg.agent_blocked_commands.iter().cloned());
    SandboxPolicy {
        allowed_dirs: dirs,
        command_filter: filter,
        // E-6：执行限额随策略走（保存后热更新一并生效）。
        command_timeout_ms: cfg.agent_command_timeout_ms,
        max_output_bytes: cfg.agent_max_output_bytes,
        ..Default::default()
    }
}

#[cfg(feature = "agent")]
fn sandbox_view(
    policy: &mobihop_agent::sandbox::SandboxPolicy,
    config: &Config,
    node_id: Option<&str>,
) -> mhop_rpc::SandboxConfig {
    let baseline = mobihop_agent::sandbox::default_deny_list();
    let self_alias = config.agent_self_alias(node_id.unwrap_or_default());
    // B-7 / D-6：`capabilities_explicit` 在 UI 绑定为「显式宣告内置四件套工具」开关的开关状态
    // （AgentMeshHubView.tsx 直接把它当 role=switch 的 ON/OFF 读）。因此这里表示
    // 「内置工具当前是否对外暴露」，而 `advertised_tools` 是实际对外宣告的全部工具。
    let (advertised_tools, capabilities_explicit) = match &config.agent_capabilities {
        Some(caps) => {
            let tools: Vec<String> = caps
                .exposed_tools
                .iter()
                .map(|tool| tool.name.clone())
                .collect();
            let builtin_on = BUILTIN_AGENT_TOOLS
                .iter()
                .any(|(name, _, _)| tools.iter().any(|t| t == name));
            (tools, builtin_on)
        }
        None => (
            BUILTIN_AGENT_TOOLS
                .iter()
                .map(|(name, _, _)| (*name).to_string())
                .collect::<Vec<_>>(),
            true,
        ),
    };
    mhop_rpc::SandboxConfig {
        allowed_dirs: policy
            .allowed_dirs
            .iter()
            .map(|d| mhop_rpc::SandboxDir {
                path: d.path.to_string_lossy().into_owned(),
                mode: d.mode.as_str().into(),
            })
            .collect(),
        blocked_commands: policy
            .command_filter
            .deny_list
            .iter()
            .filter(|s| !baseline.contains(s))
            .cloned()
            .collect(),
        // B-5：命令策略如实回显（原来沙箱页看不到只读模式与白名单）。
        command_read_only: Some(policy.command_filter.read_only),
        command_allow_list: Some(policy.command_filter.allow_list.clone()),
        // B-6：调用方白名单如实回显。
        allowed_callers: Some(config.agent_allowed_callers.clone()),
        self_alias,
        advertised_tools,
        capabilities_explicit,
        // B-7：写入侧字段（`Some` = 本次请求要改宣告）；读取时恒为 `None`。
        advertise_builtin_tools: None,
    }
}

/// B-2 / B-7：内置四件套（与入站端点注册的工具、`mcp-bridge` 模式一致）。
pub const BUILTIN_AGENT_TOOLS: [(&str, &str, mobihop_proto::ToolPermission); 4] = [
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
        "在授权目录内按文件名检索",
        mobihop_proto::ToolPermission::Read,
    ),
    (
        "shell_exec",
        "在授权目录内执行受限命令",
        mobihop_proto::ToolPermission::Execute,
    ),
];

/// B-2 / B-7：内置四件套的能力宣告（别名统一取有效设备名）。
///
/// **不带参数 schema**（G-3 修正）：schema 很啰嗦，放进 gossip 描述符会把描述符撑过
/// 边缘房间单帧上限（真机实测：4 个内置 schema 让描述符从 ~1400 涨到 2194 字节，
/// 上限 1400 ⇒ 两台设备互相发现不了）。schema 改为按需经 `tools/schemas` RPC 取回。
pub fn builtin_capability_descriptor(alias: &str) -> mobihop_proto::AgentCapabilityDescriptor {
    let mut caps = mobihop_proto::AgentCapabilityDescriptor::new(alias, std::env::consts::OS);
    for (name, description, permission) in BUILTIN_AGENT_TOOLS {
        caps = caps.with_tool(mobihop_proto::ExposedTool::new(
            name,
            description,
            permission,
        ));
    }
    caps
}

/// B-7：能力宣告 → TOML 值。
///
/// 键名必须与 `AgentCapabilityDescriptor` 的 serde 契约一致（`rename_all =
/// "camelCase"`），否则写进去的配置读不回来。
pub fn capability_to_toml(caps: &mobihop_proto::AgentCapabilityDescriptor) -> Value {
    let mut table = toml::map::Map::new();
    table.insert("nodeAlias".into(), Value::String(caps.node_alias.clone()));
    table.insert("osArch".into(), Value::String(caps.os_arch.clone()));
    table.insert(
        "exposedTools".into(),
        Value::Array(
            caps.exposed_tools
                .iter()
                .map(|tool| {
                    let mut entry = toml::map::Map::new();
                    entry.insert("name".into(), Value::String(tool.name.clone()));
                    entry.insert(
                        "description".into(),
                        Value::String(tool.description.clone()),
                    );
                    entry.insert(
                        "permission".into(),
                        Value::String(tool.permission.as_str().to_string()),
                    );
                    Value::Table(entry)
                })
                .collect(),
        ),
    );
    if let Some(endpoint) = &caps.a2a_endpoint {
        table.insert("a2aEndpoint".into(), Value::String(endpoint.clone()));
    }
    Value::Table(table)
}

impl FileConfigStore {
    /// N3：轮换网络密钥。
    ///
    /// 重写 `psk`，若虚拟地址是自动派生则按新凭据重算；写盘并热加载（运行态会清空
    /// 旧会话，对端必须用新邀请重新入网）。**不返回新 PSK**。
    pub fn rotate_network_key(
        &self,
    ) -> Result<mhop_rpc::config::NetworkRotateKeyResult, ConfigStoreError> {
        let _guard = self.lock();
        let (old_text, old_config) = self.current()?;
        if old_config.network_name.is_empty() || old_config.psk.is_empty() {
            return Err(ConfigStoreError::Invalid(
                "当前还没有网络凭据；请先创建网络".into(),
            ));
        }
        let secret = generated_network_secret();
        let mut value: Value = toml::from_str(&old_text)
            .map_err(|_| ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into()))?;
        let table = value
            .as_table_mut()
            .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;
        table.insert("psk".into(), Value::String(secret.clone()));
        if old_config.virtual_ipv4_auto {
            let derived = self
                .derive_virtual_ipv4(&old_config.network_name, &secret)
                .ok_or_else(|| {
                    ConfigStoreError::Unavailable(
                        "缺少本机 NodeId，无法按新凭据重算虚拟地址".into(),
                    )
                })?;
            table.insert("virtual_ipv4".into(), Value::String(derived));
        }
        let new_text = toml::to_string_pretty(&value)
            .map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))?;
        let new_config: Config = toml::from_str(&new_text).map_err(|_| {
            ConfigStoreError::Invalid("配置结构非法（字段类型或必填项不合法）".into())
        })?;
        new_config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("配置校验失败: {e}")))?;
        self.commit_text(&old_text, &new_text)?;
        let apply = self.apply_live_and_record(&old_config, &new_config);
        self.audit(
            "rotate-key",
            Some(&revision_of(&old_text)),
            Some(&revision_of(&new_text)),
        );
        Ok(mhop_rpc::config::NetworkRotateKeyResult {
            network_name: new_config.network_name.clone(),
            revoked_sessions: 0,
            applied: !apply.requires_restart,
            message: if apply.requires_restart {
                "网络密钥已更换并写入配置；需要重启节点后才能让运行态生效".into()
            } else {
                "网络密钥已更换：旧邀请与旧设备立即失效，请把新邀请发给需要保留的设备".into()
            },
        })
    }

    /// N3：结束临时网络，回滚到加入前的档案。
    ///
    /// 返回 `(恢复的档案 id, 恢复的档案名, 是否真的回滚了配置)`。
    /// 若当前网络不是通过邀请临时加入的，返回 `(None, None, false)` 且不改配置。
    pub fn end_temporary_network(
        &self,
    ) -> Result<(Option<String>, Option<String>, bool), ConfigStoreError> {
        let _guard = self.lock();
        let (old_text, old_config) = self.current()?;
        let store = self.profile_store();
        let mut file = store.load()?;
        let Some((_temp, restore)) =
            crate::profiles::end_temporary_network(&mut file, Some(&old_config))?
        else {
            return Ok((None, None, false));
        };
        let host = self.host_subnet_list();
        match restore {
            Some(restore) => {
                let new_text = crate::profiles::activate_candidate(&old_text, &restore)?;
                let new_config: Config = toml::from_str(&new_text).map_err(|_| {
                    ConfigStoreError::Invalid("配置结构非法（回滚档案字段不合法）".into())
                })?;
                new_config
                    .validate_static()
                    .map_err(|e| ConfigStoreError::Invalid(format!("配置校验失败: {e}")))?;
                self.commit_text(&old_text, &new_text)?;
                let _ = self.apply_live_and_record(&old_config, &new_config);
                store.save(&file)?;
                self.audit("temporary:end", None, Some(&restore.id));
                Ok((Some(restore.id), Some(restore.name), true))
            }
            None => {
                // 没有旧网络：保留当前网络，只把临时档案换成普通档案。
                let current =
                    crate::profiles::ensure_profile_for_current(&mut file, &old_config, &host)?;
                store.save(&file)?;
                self.audit("temporary:end", None, Some(&current.id));
                Ok((None, None, false))
            }
        }
    }
}

impl NodeConfigStore for FileConfigStore {
    fn sandbox(&self) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        #[cfg(feature = "agent")]
        {
            let sandbox = self
                .sandbox
                .as_ref()
                .ok_or_else(|| ConfigStoreError::Unavailable("未接入入站工具执行器".into()))?;
            let (_text, config) = self.current()?;
            Ok(sandbox_view(
                &sandbox.policy(),
                &config,
                self.node_id.map(|id| id.to_string()).as_deref(),
            ))
        }
        #[cfg(not(feature = "agent"))]
        Err(ConfigStoreError::Unavailable(
            "本次构建未编入智能体工具执行器".into(),
        ))
    }

    fn set_sandbox(
        &self,
        cfg: mhop_rpc::SandboxConfig,
    ) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        self.set_sandbox_inner(cfg, None)
    }

    fn set_sandbox_with_revision(
        &self,
        cfg: mhop_rpc::SandboxConfig,
        expected_revision: Option<&str>,
    ) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        FileConfigStore::set_sandbox_with_revision(self, cfg, expected_revision)
    }

    fn read(&self) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        let _guard = self.lock();
        let (text, config) = self.current()?;
        Ok(self.snapshot_of(&text, &config))
    }

    fn validate(
        &self,
        update: &NodeConfigUpdate,
    ) -> Result<NodeConfigValidation, ConfigStoreError> {
        let _guard = self.lock();
        let (text, current) = self.current()?;
        let issues = collect_update_issues(
            update,
            current.monitoring_endpoint.as_deref(),
            current
                .monitoring_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
        );
        if !issues.is_empty() {
            return Ok(NodeConfigValidation {
                valid: false,
                errors: issues,
            });
        }
        match self.candidate_text(&text, update) {
            Ok(_) => Ok(NodeConfigValidation {
                valid: true,
                errors: Vec::new(),
            }),
            Err(ConfigStoreError::Invalid(message)) => Ok(NodeConfigValidation {
                valid: false,
                errors: vec![issue("config", &message)],
            }),
            Err(e) => Err(e),
        }
    }

    fn apply(
        &self,
        update: NodeConfigUpdate,
        expected_revision: &str,
    ) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        if !update.confirm {
            return Err(ConfigStoreError::Invalid(
                "写配置必须显式确认（confirm=true）".into(),
            ));
        }
        let _guard = self.lock();
        let (old_text, old_config) = self.current()?;
        let old_revision = revision_of(&old_text);
        if old_revision != expected_revision {
            return Err(ConfigStoreError::Conflict(format!(
                "配置已被修改：期望 revision {expected_revision}，当前为 {old_revision}"
            )));
        }

        let (new_text, new_config) = self.candidate_text(&old_text, &update)?;
        self.commit_text(&old_text, &new_text)?;

        // 若修改前配置对应某个激活档案，同步更新该档案的网络级字段，避免档案视图与 node.toml 漂移。
        let profile_store = self.profile_store();
        if let Ok(mut profile_file) = profile_store.load() {
            if crate::profiles::sync_active_profile(&mut profile_file, &old_config, &new_config) {
                if let Err(err) = profile_store.save(&profile_file) {
                    tracing::warn!(error = %err, "同步激活档案失败（node.toml 已保存）");
                }
            }
        }

        self.apply_live_and_record(&old_config, &new_config);
        let snapshot = self.snapshot_of(&new_text, &new_config);
        self.audit("apply", Some(&old_revision), Some(&snapshot.revision));
        Ok(snapshot)
    }

    fn rollback(&self, expected_revision: &str) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        let _guard = self.lock();
        let (current_text, current_config) = self.current()?;
        let current_revision = revision_of(&current_text);
        if current_revision != expected_revision {
            return Err(ConfigStoreError::Conflict(format!(
                "配置已被修改：期望 revision {expected_revision}，当前为 {current_revision}"
            )));
        }
        let backup = backup_path(&self.path);
        let previous_text = fs::read_to_string(&backup).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                ConfigStoreError::NotFound("没有可回滚的配置快照".into())
            } else {
                ConfigStoreError::Unavailable(format!("读取配置回滚快照失败: {e}"))
            }
        })?;
        let previous_config: Config = toml::from_str(&previous_text)
            .map_err(|_| ConfigStoreError::Unavailable("回滚快照解析失败，已拒绝应用".into()))?;
        previous_config
            .validate_static()
            .map_err(|e| ConfigStoreError::Unavailable(format!("回滚快照校验失败: {e}")))?;

        atomic_write(&self.path, previous_text.as_bytes())
            .map_err(|e| ConfigStoreError::Unavailable(format!("原子恢复配置快照失败: {e}")))?;

        // 回滚是一次性的：避免同一份快照被重复“回滚”成假操作。
        // 删除失败不影响已经完成的恢复，只会在下一次 read 中继续显示可回滚。
        if let Err(e) = fs::remove_file(&backup) {
            if e.kind() != io::ErrorKind::NotFound {
                tracing::warn!(error = %e, path = %backup.display(), "回滚快照删除失败");
            }
        }

        self.apply_live_and_record(&current_config, &previous_config);
        let snapshot = self.snapshot_of(&previous_text, &previous_config);
        self.audit(
            "rollback",
            Some(&current_revision),
            Some(&snapshot.revision),
        );
        Ok(snapshot)
    }

    fn preview_preset(&self, preset_id: &str) -> Result<PresetPreview, ConfigStoreError> {
        let _guard = self.lock();
        let (text, _) = self.current()?;
        let revision = revision_of(&text);
        let item = presets::catalog_item(preset_id)
            .ok_or_else(|| ConfigStoreError::NotFound(format!("未知配方: {preset_id}")))?;
        if item.status != PresetStatus::Supported {
            return Err(ConfigStoreError::Invalid(format!(
                "配方「{}」当前不可应用：{}",
                item.name,
                item.reason.as_deref().unwrap_or("尚未接入真实配置写入")
            )));
        }
        match self.preset_candidate(&text, preset_id) {
            Ok((_, _, changes, requires_restart)) => Ok(PresetPreview {
                preset_id: item.id,
                name: item.name,
                valid: true,
                errors: Vec::new(),
                changes,
                warnings: item.warnings,
                requires_restart,
                revision,
                generated_at_ms: now_ms(),
            }),
            Err(ConfigStoreError::Invalid(message)) => Ok(PresetPreview {
                preset_id: item.id,
                name: item.name,
                valid: false,
                errors: vec![message],
                changes: Vec::new(),
                warnings: item.warnings,
                requires_restart: item.requires_restart,
                revision,
                generated_at_ms: now_ms(),
            }),
            Err(e) => Err(e),
        }
    }

    fn apply_preset(
        &self,
        preset_id: &str,
        expected_revision: &str,
    ) -> Result<PresetApplyResult, ConfigStoreError> {
        let _guard = self.lock();
        let (old_text, old_config) = self.current()?;
        let old_revision = revision_of(&old_text);
        if old_revision != expected_revision {
            return Err(ConfigStoreError::Conflict(format!(
                "配置已被修改：期望 revision {expected_revision}，当前为 {old_revision}"
            )));
        }
        let item = presets::catalog_item(preset_id)
            .ok_or_else(|| ConfigStoreError::NotFound(format!("未知配方: {preset_id}")))?;
        if item.status != PresetStatus::Supported {
            return Err(ConfigStoreError::Invalid(format!(
                "配方「{}」当前不可应用：{}",
                item.name,
                item.reason.as_deref().unwrap_or("尚未接入真实配置写入")
            )));
        }

        let (new_text, new_config, changes, requires_restart) =
            self.preset_candidate(&old_text, preset_id)?;
        if changes.is_empty() {
            return Err(ConfigStoreError::Invalid(format!(
                "配方「{}」的目标状态已经满足，没有需要写入的变更",
                item.name
            )));
        }
        let backup = backup_path(&self.path);
        let previous_backup = fs::read(&backup).ok();
        atomic_write(&backup, old_text.as_bytes())
            .map_err(|e| ConfigStoreError::Unavailable(format!("保存配方回滚快照失败: {e}")))?;

        if let Err(write_err) = atomic_write(&self.path, new_text.as_bytes()) {
            let restore_err = atomic_write(&self.path, old_text.as_bytes()).err();
            let backup_restore = match previous_backup {
                Some(bytes) => atomic_write(&backup, &bytes).err(),
                None => fs::remove_file(&backup).err(),
            };
            let mut message = format!("原子写入配方失败: {write_err}");
            if let Some(e) = restore_err {
                message.push_str(&format!("；旧配置恢复失败: {e}"));
            } else {
                message.push_str("；旧配置已恢复");
            }
            if let Some(e) = backup_restore {
                message.push_str(&format!("；回滚快照恢复失败: {e}"));
            }
            return Err(ConfigStoreError::Unavailable(message));
        }

        let info = self.apply_live_and_record(&old_config, &new_config);
        let snapshot = self.snapshot_of(&new_text, &new_config);
        self.audit(
            &format!("preset:{preset_id}"),
            Some(&old_revision),
            Some(&snapshot.revision),
        );
        Ok(PresetApplyResult {
            preset_id: item.id,
            name: item.name,
            rollback_available: snapshot.rollback_available,
            snapshot,
            changes,
            warnings: item.warnings,
            requires_restart: requires_restart || info.requires_restart,
        })
    }

    fn apply_doctor_patch(
        &self,
        patch: &mhop_rpc::doctor::DoctorConfigPatch,
        expected_revision: &str,
    ) -> Result<(NodeConfigSnapshot, bool), ConfigStoreError> {
        let _guard = self.lock();
        let (old_text, old_config) = self.current()?;
        let old_revision = revision_of(&old_text);
        if old_revision != expected_revision {
            return Err(ConfigStoreError::Conflict(format!(
                "配置已被修改：期望 revision {expected_revision}，当前为 {old_revision}"
            )));
        }

        let mut value: Value = toml::from_str(&old_text)
            .map_err(|_| ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into()))?;
        let table = value
            .as_table_mut()
            .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;

        let mut changed = false;
        let mut requires_restart = false;

        if let Some(listen_dual) = patch.listen_dual {
            if old_config.listen_dual != listen_dual {
                table.insert("listen_dual".into(), Value::Boolean(listen_dual));
                changed = true;
                requires_restart = true;
            }
        }
        if let Some(pm) = patch.port_mapping.as_deref() {
            if !matches!(pm, "off" | "auto" | "upnp" | "natpmp" | "pcp") {
                return Err(ConfigStoreError::Invalid(format!(
                    "不支持的端口映射模式: {pm}"
                )));
            }
            if old_config.port_mapping.as_deref().unwrap_or("off") != pm {
                table.insert("port_mapping".into(), Value::String(pm.to_string()));
                changed = true;
                requires_restart = true;
            }
        }
        if let Some(mtu) = patch.mtu {
            if !(1280..=1500).contains(&mtu) {
                return Err(ConfigStoreError::Invalid(format!(
                    "MTU 超出允许范围（1280..=1500）: {mtu}"
                )));
            }
            if old_config.mtu != mtu {
                table.insert("mtu".into(), Value::Integer(i64::from(mtu)));
                changed = true;
                requires_restart = true;
            }
        }
        if patch.restore_default_stun && old_config.stun_servers.is_empty() {
            // 移除显式的空数组，让节点恢复使用内置默认 5 路公共 STUN 池。
            table.remove("stun_servers");
            changed = true;
            requires_restart = true;
        }
        if let Some(hyst) = patch.path_hysteresis_ms {
            if !hyst.is_finite() || !(1.0..=500.0).contains(&hyst) {
                return Err(ConfigStoreError::Invalid(format!(
                    "路径滞回阈值超出允许范围（1..=500 ms）: {hyst}"
                )));
            }
            if old_config.path_hysteresis_ms != Some(hyst) {
                table.insert("path_hysteresis_ms".into(), Value::Float(hyst));
                changed = true;
                requires_restart = true;
            }
        }
        if let Some(cooldown) = patch.path_switch_cooldown_ms {
            if !(1_000..=300_000).contains(&cooldown) {
                return Err(ConfigStoreError::Invalid(format!(
                    "路径切换冷却超出允许范围（1000..=300000 ms）: {cooldown}"
                )));
            }
            if old_config.path_switch_cooldown_ms != Some(cooldown) {
                table.insert(
                    "path_switch_cooldown_ms".into(),
                    Value::Integer(cooldown as i64),
                );
                changed = true;
                requires_restart = true;
            }
        }

        if !changed {
            return Err(ConfigStoreError::Invalid(
                "目标配置状态已满足，无需重复修改".into(),
            ));
        }

        let new_text = toml::to_string_pretty(&value)
            .map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))?;
        let new_config: Config = toml::from_str(&new_text)
            .map_err(|_| ConfigStoreError::Invalid("体检优化候选配置结构非法".into()))?;
        new_config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("体检优化配置校验失败: {e}")))?;

        self.commit_text(&old_text, &new_text)?;
        let info = self.apply_live_and_record(&old_config, &new_config);
        let snapshot = self.snapshot_of(&new_text, &new_config);
        self.audit(
            "doctor-optimize",
            Some(&old_revision),
            Some(&snapshot.revision),
        );
        Ok((snapshot, requires_restart || info.requires_restart))
    }

    fn join(&self, request: &NodeJoinRequest) -> Result<NodeJoinResult, ConfigStoreError> {
        if !request.confirm {
            return Err(ConfigStoreError::Invalid(
                "用邀请链接入网必须显式确认（confirm=true）".into(),
            ));
        }
        let link =
            crate::invite::decode_join_uri(&request.link).map_err(ConfigStoreError::Invalid)?;
        let _guard = self.lock();
        let (old_text, old_config) = self.current()?;
        let mut value: Value = toml::from_str(&old_text)
            .map_err(|_| ConfigStoreError::Unavailable("当前配置文件不是合法 TOML".into()))?;
        let table = value
            .as_table_mut()
            .ok_or_else(|| ConfigStoreError::Unavailable("配置根节点必须是 TOML 表".into()))?;

        // 地址优先级：显式覆盖 > 邀请建议 > 按网络身份派生 > 本机现有值。
        //
        // 派生值优先于「本机现有值」：旧地址可能属于上一个网络，照搬会落到错误 /24。
        let derived = self.derive_virtual_ipv4(&link.network_name, &link.psk);
        let (virtual_ipv4, auto) = match normalize_optional(request.virtual_ipv4.as_deref())
            .or_else(|| link.suggested_ipv4.clone())
        {
            Some(addr) => (addr, false),
            None => match derived {
                Some(addr) => (addr, true),
                None => match old_config.virtual_ipv4.map(|n| n.to_string()) {
                    Some(addr) => (addr, false),
                    None => {
                        return Err(ConfigStoreError::Invalid(
                            "邀请里没有建议地址，也无法自动派生：请显式指定 virtualIpv4".into(),
                        ))
                    }
                },
            },
        };
        virtual_ipv4.parse::<ipnet::IpNet>().map_err(|_| {
            ConfigStoreError::Invalid("虚拟 IPv4 必须是 CIDR，例如 10.77.0.2/24".into())
        })?;

        table.insert(
            "network_name".into(),
            Value::String(link.network_name.clone()),
        );
        table.insert("psk".into(), Value::String(link.psk.clone()));
        table.insert("virtual_ipv4".into(), Value::String(virtual_ipv4));
        if auto {
            table.insert("virtual_ipv4_auto".into(), Value::Boolean(true));
        } else {
            table.remove("virtual_ipv4_auto");
        }
        table.insert(
            "seeds".into(),
            Value::Array(link.seeds.iter().map(join_seed_to_value).collect()),
        );
        // ADR-0022 / P0-2：持久化邀请携带的网络签发者公钥作为跨节点吊销信任锚。
        // 旧格式链接（无 issuer）必须清除旧网络的锚点，避免沿用上一网络的签发者。
        match link.issuer_pubkey.as_deref() {
            Some(issuer) => {
                let normalized = issuer.trim().to_ascii_lowercase();
                if crate::config::parse_issuer_pubkey_hex(&normalized).is_none() {
                    return Err(ConfigStoreError::Invalid(
                        "邀请链接里的签发者公钥非法（需 64 位十六进制）".into(),
                    ));
                }
                table.insert("trusted_issuer_pubkey".into(), Value::String(normalized));
            }
            None => {
                table.remove("trusted_issuer_pubkey");
            }
        }

        // 与 Seed 同理：入网后只信任邀请声明的中继，不继承旧网络的名单。
        table.insert(
            "relays".into(),
            Value::Array(link.relays.iter().map(join_relay_to_value).collect()),
        );
        // R8-P1：邀请链接带边缘房间地址时同步写入（不携带任何监测令牌）。
        if let Some(edge_url) = link.edge_url.as_deref() {
            let mut edge_table = toml::map::Map::new();
            edge_table.insert("mode".into(), Value::String("custom".into()));
            edge_table.insert("url".into(), Value::String(edge_url.to_string()));
            table.insert("edge".into(), Value::Table(edge_table));
        }

        let new_text = toml::to_string_pretty(&value)
            .map_err(|_| ConfigStoreError::Internal("序列化配置失败".into()))?;
        let new_config: Config = toml::from_str(&new_text).map_err(|_| {
            ConfigStoreError::Invalid("配置结构非法（字段类型或必填项不合法）".into())
        })?;
        new_config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("配置校验失败: {e}")))?;

        // N3：带会话 id 的邀请 = 临时协助。先把旧网络记成档案，再为加入的网络建
        // 临时档案；结束临时网络时据此回滚。旧格式链接（无 sid）保持原来的行为。
        let host = self.host_subnet_list();
        let profile_store = self.profile_store();
        let mut profile_file = profile_store.load()?;
        let mut temporary = None;
        if link.session_id.is_some() {
            let restore_id = if !old_config.network_name.is_empty()
                && !old_config.psk.is_empty()
                && old_config.virtual_ipv4.is_some()
            {
                Some(
                    crate::profiles::ensure_profile_for_current(
                        &mut profile_file,
                        &old_config,
                        &host,
                    )?
                    .id,
                )
            } else {
                None
            };
            temporary = Some(crate::profiles::create_temporary_profile(
                &mut profile_file,
                &new_config,
                restore_id,
                link.session_id.clone(),
                link.seeds.first().map(|seed| seed.node_id.clone()),
                link.expires_at_ms,
            )?);
        }

        self.commit_text(&old_text, &new_text)?;
        // 同步档案里的网络签发者锚点：非临时入网也登记/更新对应档案的 trusted_issuer_pubkey，
        // 确保之后切走再切回该网络时锚点随档案恢复，且不会串到其它网络档案。
        if temporary.is_none() {
            match crate::profiles::ensure_profile_for_current(&mut profile_file, &new_config, &host)
            {
                Ok(_) => {
                    if let Err(e) = profile_store.save(&profile_file) {
                        tracing::warn!(error = %e, "入网后同步档案信任锚失败（node.toml 已保存）");
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "入网后登记网络档案失败（不影响已保存的 node.toml）");
                }
            }
        }
        let apply = self.apply_live_and_record(&old_config, &new_config);
        if let Some(temp) = temporary {
            if let Err(e) = profile_store.save(&profile_file) {
                tracing::warn!(error = %e, "保存临时入网档案失败（node.toml 已保存）");
            }
            self.audit("join:temporary", None, Some(&temp.id));
        }
        self.audit(
            "join",
            Some(&revision_of(&old_text)),
            Some(&revision_of(&new_text)),
        );
        let snapshot = self.snapshot_of(&new_text, &new_config);
        Ok(NodeJoinResult {
            snapshot,
            apply,
            network_name: link.network_name,
            seed_count: link.seeds.len(),
            relay_count: link.relays.len(),
            edge_room_count: usize::from(link.edge_url.is_some()),
        })
    }

    fn invite(&self, ttl_secs: Option<u64>) -> Result<NodeInvite, ConfigStoreError> {
        let _guard = self.lock();
        let (_, config) = self.current()?;
        let used = self
            .peers
            .as_ref()
            .map(|peers| peers.used_virtual_ips())
            .unwrap_or_default();
        // N3：每次生成邀请都开一个临时会话；链接带上 sid，之后才能「断开邀请」。
        let (session_id, ttl) = match &self.invites {
            Some(store) => {
                let seed_addr = crate::invite::invite_guide_addr(&config)
                    .map_err(ConfigStoreError::Unavailable)?;
                let known = self
                    .peers
                    .as_ref()
                    .map(|peers| peers.known_peer_ids())
                    .unwrap_or_default();
                let session = store
                    .create(&config.network_name, &seed_addr, known, ttl_secs)
                    .map_err(ConfigStoreError::Unavailable)?;
                // 链接有效期必须与会话账本里的夹取结果一致（例如请求 60 s 会被抬到 300 s）。
                // 永久会话的 `expires_at_ms == 0` 会得到 0，再由邀请构造器写成「无 exp」。
                let ttl = session.expires_at_ms.saturating_sub(session.created_at_ms) / 1000;
                (Some(session.id), ttl)
            }
            None => (None, ttl_secs.unwrap_or(crate::invite::INVITE_TTL_SECS)),
        };
        let mut invite = crate::invite::build_node_invite_with_options(
            &config,
            &used,
            session_id.as_deref(),
            ttl,
        )
        .map_err(ConfigStoreError::Unavailable)?;
        // 被邀请方（配置了 trusted_issuer_pubkey 的非创建者节点）生成的邀请，
        // 其签发者锚点必须是网络创建者而非本机本地自生成的 issuer.key；
        // invite.rs 不在写集内无法改内部 payload 构造，这里统一校正 URI 里的 issuer 字段。
        let effective_issuer = config
            .trusted_issuer_pubkey
            .as_deref()
            .and_then(crate::config::parse_issuer_pubkey_hex)
            .or_else(|| {
                crate::device_admission::load_issuer(&config.data_dir)
                    .map(|k| k.public().to_bytes())
            })
            .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
        if let Some(expected_issuer) = effective_issuer {
            if let Some(encoded) = invite.uri.strip_prefix("mobihop://join/v1/") {
                use base64::Engine as _;
                if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded)
                {
                    if let Ok(mut obj) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if let Some(map) = obj.as_object_mut() {
                            map.insert("issuer".into(), serde_json::Value::String(expected_issuer));
                            if let Ok(json) = serde_json::to_vec(&obj) {
                                invite.uri = format!(
                                    "mobihop://join/v1/{}",
                                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
                                );
                            }
                        }
                    }
                }
            }
        }
        // 只记录“生成过凭据链接”，不记录 URI / PSK / Seed 详情。
        self.audit("invite", None, None);
        Ok(invite)
    }

    fn profiles(&self) -> Result<NetworkProfileCatalog, ConfigStoreError> {
        let _guard = self.lock();
        let store = self.profile_store();
        // 0.1.0 升级兼容：旧版本的 node.toml 可能是安装期直接写入网络身份、
        // 从未登记过档案。这样的网络在「网络配置档案」里看不到、也无法生成邀请
        // （真机反馈）。首次读取（档案文件还不存在）时补登记一次；之后以档案
        // 文件为准，不反复「复活」用户已经删掉的档案。
        let first_read = !store.path().exists();
        let mut file = store.load()?;
        let current = self.current_optional()?;
        // 同一请求内只探测一次本机网段（探测失败也不能阻塞档案列表）。
        let host = self.host_subnet_list();
        if first_read {
            if let Some(current) = current
                .as_ref()
                .filter(|c| c.is_network_configured() && c.virtual_ipv4.is_some())
            {
                let before = file.profiles.len();
                // 与本机物理网段重叠等冲突只影响「能否登记」，不应让整个列表报错。
                let _ = crate::profiles::ensure_profile_for_current(&mut file, current, &host);
                if file.profiles.len() > before {
                    store.save(&file)?;
                }
            }
        }
        Ok(crate::profiles::catalog(&file, current.as_ref(), &host))
    }

    fn create_profile(
        &self,
        request: &NetworkProfileCreateRequest,
    ) -> Result<NetworkProfile, ConfigStoreError> {
        let _guard = self.lock();
        let store = self.profile_store();
        let mut file = store.load()?;
        let current = self.current_optional()?;
        let host = self.host_subnet_list();
        let created = crate::profiles::create_profile_with_node(
            &mut file,
            request,
            current.as_ref(),
            &host,
            self.node_id.as_ref(),
        )?;
        store.save(&file)?;
        self.audit("profile:create", None, None);
        let catalog = crate::profiles::catalog(&file, current.as_ref(), &host);
        catalog
            .profiles
            .into_iter()
            .find(|profile| profile.id == created.id)
            .ok_or_else(|| ConfigStoreError::Internal("新建档案未能回读".into()))
    }

    fn delete_profile(&self, id: &str) -> Result<NetworkProfileCatalog, ConfigStoreError> {
        let _guard = self.lock();
        let store = self.profile_store();
        let mut file = store.load()?;
        let current = self.current_optional()?;
        let was_active = crate::profiles::remove_profile(&mut file, current.as_ref(), id)?;
        store.save(&file)?;

        let mut next_current = current;
        let mut old_rev: Option<String> = None;
        let mut new_rev: Option<String> = None;
        if was_active {
            if let Ok((old_text, old_config)) = self.current() {
                let new_text = crate::profiles::clear_active_network_candidate(&old_text)?;
                let new_config: Config = toml::from_str(&new_text).map_err(|_| {
                    ConfigStoreError::Internal("清理激活档案后的配置结构非法".into())
                })?;
                new_config.validate_static().map_err(|e| {
                    ConfigStoreError::Internal(format!("清理激活档案后配置校验失败: {e}"))
                })?;
                old_rev = Some(revision_of(&old_text));
                new_rev = Some(revision_of(&new_text));
                self.commit_text(&old_text, &new_text)?;
                let _ = self.apply_live_and_record(&old_config, &new_config);
                next_current = Some(new_config);
            }
        }

        self.audit(
            if was_active {
                "profile:delete-active"
            } else {
                "profile:delete"
            },
            old_rev.as_deref(),
            new_rev.as_deref(),
        );
        Ok(crate::profiles::catalog(
            &file,
            next_current.as_ref(),
            &self.host_subnet_list(),
        ))
    }

    fn clear_orphan_network(&self) -> Result<NetworkProfileCatalog, ConfigStoreError> {
        let _guard = self.lock();
        let store = self.profile_store();
        let file = store.load()?;
        let (old_text, old_config) = self.current()?;
        if crate::profiles::active_profile_id(&file, Some(&old_config)).is_some() {
            return Err(ConfigStoreError::Invalid(
                "当前网络已归属于激活档案，请直接删除或切换该档案".into(),
            ));
        }
        let next_current = if old_config.is_network_configured() {
            let new_text = crate::profiles::clear_active_network_candidate(&old_text)?;
            let new_config: Config = toml::from_str(&new_text)
                .map_err(|_| ConfigStoreError::Internal("清理未归档网络后的配置结构非法".into()))?;
            new_config.validate_static().map_err(|e| {
                ConfigStoreError::Internal(format!("清理未归档网络后配置校验失败: {e}"))
            })?;
            self.commit_text(&old_text, &new_text)?;
            let _ = self.apply_live_and_record(&old_config, &new_config);
            self.audit(
                "profile:clear-orphan",
                Some(&revision_of(&old_text)),
                Some(&revision_of(&new_text)),
            );
            new_config
        } else {
            old_config
        };
        Ok(crate::profiles::catalog(
            &file,
            Some(&next_current),
            &self.host_subnet_list(),
        ))
    }

    fn activate_profile(
        &self,
        id: &str,
        request: &NetworkProfileActivateRequest,
    ) -> Result<NetworkProfileActivateResult, ConfigStoreError> {
        if !request.confirm {
            return Err(ConfigStoreError::Invalid(
                "激活网络配置档案必须显式确认（confirm=true）".into(),
            ));
        }
        let _guard = self.lock();
        let store = self.profile_store();
        let file = store.load()?;
        let profile = crate::profiles::find_profile(&file, id)?.clone();

        let (old_text, old_config) = self.current()?;
        let old_revision = revision_of(&old_text);
        if let Some(expected) = &request.expected_revision {
            if expected != &old_revision {
                return Err(ConfigStoreError::Conflict(format!(
                    "配置已被修改：期望 revision {expected}，当前为 {old_revision}"
                )));
            }
        }

        let new_text = crate::profiles::activate_candidate(&old_text, &profile)?;
        let new_config: Config = toml::from_str(&new_text).map_err(|_| {
            ConfigStoreError::Invalid("配置结构非法（字段类型或必填项不合法）".into())
        })?;
        new_config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("配置校验失败: {e}")))?;

        self.commit_text(&old_text, &new_text)?;
        let apply = self.apply_live_and_record(&old_config, &new_config);
        self.audit(
            "profile:activate",
            Some(&old_revision),
            Some(&revision_of(&new_text)),
        );
        let snapshot = self.snapshot_of(&new_text, &new_config);
        let catalog = crate::profiles::catalog(&file, Some(&new_config), &self.host_subnet_list());
        Ok(NetworkProfileActivateResult {
            catalog,
            snapshot,
            apply,
        })
    }

    /// 禁用当前激活档案：把 `node.toml` 清回未入网态并停止组网，档案本身保留，
    /// 之后可再次激活（与「删除档案」的区别：数据不丢；与「暂停业务流量」的区别：
    /// 网络身份被清空、面板回到未组网引导）。
    fn deactivate_profile(&self, id: &str) -> Result<NetworkProfileCatalog, ConfigStoreError> {
        let _guard = self.lock();
        let store = self.profile_store();
        let file = store.load()?;
        let current = self.current_optional()?;
        if crate::profiles::active_profile_id(&file, current.as_ref()).as_deref() != Some(id) {
            // 先确认档案存在（格式/不存在错误优先），再拒绝「禁用非激活档案」。
            crate::profiles::find_profile(&file, id)?;
            return Err(ConfigStoreError::Invalid(
                "只能禁用当前正在激活的网络档案：该档案目前未生效".into(),
            ));
        }
        let (old_text, old_config) = self.current()?;
        let new_text = crate::profiles::clear_active_network_candidate(&old_text)?;
        let new_config: Config = toml::from_str(&new_text)
            .map_err(|_| ConfigStoreError::Internal("禁用网络后的配置结构非法".into()))?;
        new_config
            .validate_static()
            .map_err(|e| ConfigStoreError::Internal(format!("禁用网络后配置校验失败: {e}")))?;
        self.commit_text(&old_text, &new_text)?;
        let _ = self.apply_live_and_record(&old_config, &new_config);
        self.audit(
            "profile:deactivate",
            Some(&revision_of(&old_text)),
            Some(&revision_of(&new_text)),
        );
        Ok(crate::profiles::catalog(
            &file,
            Some(&new_config),
            &self.host_subnet_list(),
        ))
    }

    /// 编辑任意档案。未激活档案只改档案存储；激活档案额外把网络身份同步写回
    /// `node.toml`（与「激活档案」同一候选文本构造），生效范围由 apply 结果报告。
    fn update_profile(
        &self,
        id: &str,
        request: &NetworkProfileUpdateRequest,
    ) -> Result<NetworkProfileUpdateResult, ConfigStoreError> {
        let _guard = self.lock();
        let store = self.profile_store();
        let mut file = store.load()?;
        let current = self.current_optional()?;
        let host = self.host_subnet_list();
        let (updated, was_active) =
            crate::profiles::update_profile(&mut file, current.as_ref(), &host, id, request)?;
        store.save(&file)?;
        if was_active {
            self.refresh_active_appearance(&file, current.as_ref());
        }

        if !was_active {
            self.audit("profile:update", None, None);
            let catalog = crate::profiles::catalog(&file, current.as_ref(), &host);
            let profile = catalog
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| ConfigStoreError::Internal("更新后的档案未能回读".into()))?;
            return Ok(NetworkProfileUpdateResult {
                catalog,
                profile,
                apply: None,
                snapshot: None,
            });
        }

        let (old_text, old_config) = self.current()?;
        let new_text = crate::profiles::activate_candidate(&old_text, &updated)?;
        let new_config: Config = toml::from_str(&new_text).map_err(|_| {
            ConfigStoreError::Invalid("配置结构非法（字段类型或必填项不合法）".into())
        })?;
        new_config
            .validate_static()
            .map_err(|e| ConfigStoreError::Invalid(format!("配置校验失败: {e}")))?;
        let old_revision = revision_of(&old_text);
        self.commit_text(&old_text, &new_text)?;
        let apply = self.apply_live_and_record(&old_config, &new_config);
        self.audit(
            "profile:update-active",
            Some(&old_revision),
            Some(&revision_of(&new_text)),
        );
        let snapshot = self.snapshot_of(&new_text, &new_config);
        let catalog = crate::profiles::catalog(&file, Some(&new_config), &host);
        let profile = catalog
            .profiles
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| ConfigStoreError::Internal("更新后的档案未能回读".into()))?;
        Ok(NetworkProfileUpdateResult {
            catalog,
            profile,
            apply: Some(apply),
            snapshot: Some(snapshot),
        })
    }

    fn multi_setup(&self) -> Result<mhop_rpc::multi::MultiSetupView, ConfigStoreError> {
        let _guard = self.lock();
        crate::multi_setup::setup_view(&self.path, &self.profiles_path, self.node_id)
    }

    fn enable_multi_mode(
        &self,
        profile_id: &str,
    ) -> Result<mhop_rpc::multi::MultiSetupResult, ConfigStoreError> {
        let _guard = self.lock();
        let result = crate::multi_setup::enable_multi_mode(
            &self.path,
            &self.profiles_path,
            self.node_id,
            profile_id,
        )?;
        self.audit("multi:enable", None, None);
        Ok(result)
    }

    fn disable_multi_mode(&self) -> Result<mhop_rpc::multi::MultiSetupResult, ConfigStoreError> {
        let _guard = self.lock();
        let result = crate::multi_setup::disable_multi_mode(&self.path)?;
        self.audit("multi:disable", None, None);
        Ok(result)
    }
}

fn snapshot_from(
    text: &str,
    config: &Config,
    path: &Path,
    live_apply: Option<NodeConfigApplyInfo>,
) -> NodeConfigSnapshot {
    let updated_at_ms = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64);
    NodeConfigSnapshot {
        revision: revision_of(text),
        network_name: config.network_name.clone(),
        node_alias: config.node_alias.clone(),
        listen: config.listen.to_string(),
        tcp_listen: config.effective_tcp_listen().map(|addr| addr.to_string()),
        virtual_ipv4: config.virtual_ipv4.map(|n| n.to_string()),
        virtual_ipv6: config.virtual_ipv6.map(|n| n.to_string()),
        virtual_ipv4_auto: config.virtual_ipv4_auto,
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
        psk_configured: !config.psk.is_empty(),
        relay_token_configured: config.relay_token.as_deref().is_some_and(|v| !v.is_empty()),
        updated_at_ms,
        rollback_available: backup_path(path).is_file(),
        live_apply,
        mtu: config.mtu,
        port_mapping: config
            .port_mapping_provider()
            .map(port_mapping_name)
            .unwrap_or("off")
            .to_string(),
        port_mapping_lease_secs: config.port_mapping_lease_secs,
        port_mapping_gateway: config.port_mapping_gateway.map(|ip| ip.to_string()),
        unified_tunnel: config.unified_tunnel,
        exit_capability: config.exit_capability.clone(),
        exit_fail_mode: config.exit_fail_mode.clone(),
        exit_proxy_endpoint: config.exit_proxy_endpoint.map(|v| v.to_string()),
        exit_quota_bytes: config.exit_quota_bytes,
        exit_quota_flows: config.exit_quota_flows,
        exit_node: config.exit_node.clone(),
        control_endpoint: config.control_endpoint.clone(),
        control_enrollment_configured: config
            .control_enrollment_token
            .as_deref()
            .is_some_and(|v| !v.is_empty()),
        edge_url: config
            .edge
            .as_ref()
            .filter(|e| e.edge_mode() == EdgeMode::Custom)
            .map(|e| e.url.clone()),
        edge_connect_ip: config
            .edge
            .as_ref()
            .filter(|e| e.resolved_connect_ip_mode() == EdgeConnectIpMode::Custom)
            .and_then(|e| e.connect_ip)
            .map(|ip| ip.to_string()),
        edge_mode: Some(
            match config.edge.as_ref().map(|e| e.edge_mode()) {
                None => "off",

                Some(EdgeMode::Custom) => "custom",
            }
            .to_string(),
        ),
        edge_connect_ip_mode: Some(
            config
                .edge
                .as_ref()
                .map(|e| e.resolved_connect_ip_mode().api_name())
                .unwrap_or("autoDns")
                .to_string(),
        ),
        edge_official_available: false,
        monitoring_enabled: config.monitoring_effective_enabled(),
        monitoring_endpoint: config.monitoring_endpoint.clone(),
        monitoring_token_configured: config
            .monitoring_token
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty()),
        monitoring_interval_secs: config.monitoring_interval_secs(),
        static_routes: config.routes.iter().map(ToString::to_string).collect(),
        advertise_subnets: config
            .advertise_subnets
            .iter()
            .map(ToString::to_string)
            .collect(),
        gateway_mode: config.gateway_mode.clone(),
        gateway_lan_ip: config.gateway_lan_ip.map(|ip| ip.to_string()),
        gateway_lan_interface: config.gateway_lan_interface.clone(),
        dns_upstreams: config
            .dns_upstream
            .as_ref()
            .map(|u| {
                u.nameservers
                    .iter()
                    .map(|addr| addr.ip().to_string())
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn port_mapping_name(provider: crate::portmap::Provider) -> &'static str {
    match provider {
        crate::portmap::Provider::Off => "off",
        crate::portmap::Provider::Auto => "auto",
        crate::portmap::Provider::Upnp => "upnp",
        crate::portmap::Provider::NatPmp => "natpmp",
        crate::portmap::Provider::Pcp => "pcp",
    }
}

/// 生成 24 位 base32 网络口令（约 120 bit，去掉 0/O/1/I/L 等易混字符）。
///
/// 口令是**给人口头/粘贴传递**的凭据，短而强比 64 位 hex 更实用；强度仍由 KDF 兜底。
pub(crate) fn generated_network_secret() -> String {
    use rand::RngCore;
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
    let mut buf = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect()
}

/// 把邀请里的 Seed 写成 TOML 表（只包含公开字段）。
fn join_seed_to_value(seed: &crate::invite::JoinLinkSeed) -> Value {
    let mut table = toml::map::Map::new();
    table.insert("addr".into(), Value::String(seed.addr.clone()));
    table.insert("node_id".into(), Value::String(seed.node_id.clone()));
    if let Some(pk) = &seed.identity_pubkey {
        table.insert("identity_pubkey".into(), Value::String(pk.clone()));
    }
    Value::Table(table)
}

/// 把邀请里的盲中继写成 TOML 表。
fn join_relay_to_value(relay: &crate::invite::JoinLinkRelay) -> Value {
    let mut table = toml::map::Map::new();
    table.insert("addr".into(), Value::String(relay.addr.clone()));
    table.insert("node_id".into(), Value::String(relay.node_id.clone()));
    table.insert("blind".into(), Value::Boolean(relay.blind));
    Value::Table(table)
}

use crate::live::{same_relays, same_seeds};

fn collect_update_issues(
    update: &NodeConfigUpdate,
    existing_monitoring_endpoint: Option<&str>,
    existing_monitoring_token_configured: bool,
) -> Vec<NodeConfigIssue> {
    let mut issues = Vec::new();
    if update.network_name.trim().is_empty() {
        issues.push(issue("networkName", "网络名称不能为空"));
    }
    let listen = update.listen.trim();
    if listen.is_empty() {
        issues.push(issue("listen", "监听地址不能为空"));
    } else if listen.parse::<std::net::SocketAddr>().is_err() {
        issues.push(issue(
            "listen",
            "监听地址必须是 host:port（例如 0.0.0.0:52018）",
        ));
    }
    if let Some(raw_tcp) = update.tcp_listen.as_deref() {
        let trimmed = raw_tcp.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::SocketAddr>().is_err() {
            issues.push(issue(
                "tcpListen",
                "TCP 监听地址必须是 host:port（例如 0.0.0.0:52018），留空可关闭 TCP 直连回退",
            ));
        }
    }

    let virtual_ipv4 = normalize_optional(update.virtual_ipv4.as_deref());
    let virtual_ipv6 = normalize_optional(update.virtual_ipv6.as_deref());
    let auto_ipv4 = update.virtual_ipv4_auto.unwrap_or(false);
    if virtual_ipv4.is_none() && virtual_ipv6.is_none() && !auto_ipv4 {
        issues.push(issue(
            "virtualIpv4",
            "至少需要配置一个虚拟 IPv4 或虚拟 IPv6 地址（或打开自动派生）",
        ));
    }
    if let Some(v) = &virtual_ipv4 {
        if v.parse::<ipnet::IpNet>().is_err() {
            issues.push(issue(
                "virtualIpv4",
                "虚拟 IPv4 必须是 CIDR，例如 10.77.0.1/24",
            ));
        }
    }
    if let Some(v) = &virtual_ipv6 {
        if v.parse::<ipnet::IpNet>().is_err() {
            issues.push(issue(
                "virtualIpv6",
                "虚拟 IPv6 必须是 CIDR，例如 fd00::1/64",
            ));
        }
    }

    for (i, seed) in update.seeds.iter().enumerate() {
        let addr = seed.addr.trim();
        let node_id = seed.node_id.trim();
        if addr.is_empty() {
            issues.push(issue(&format!("seeds[{i}].addr"), "Seed 地址不能为空"));
        } else if let Err(e) = crate::bootstrap::parse_host_port(addr) {
            issues.push(issue(&format!("seeds[{i}].addr"), &e));
        }
        if node_id.is_empty() {
            issues.push(issue(
                &format!("seeds[{i}].nodeId"),
                "Seed 节点 ID 不能为空",
            ));
        } else if crate::config::parse_node_id(node_id).is_err() {
            issues.push(issue(
                &format!("seeds[{i}].nodeId"),
                "Seed 节点 ID 必须是 16 位十六进制",
            ));
        }
        for (j, previous) in update.seeds[..i].iter().enumerate() {
            if previous.addr.trim() == addr && previous.node_id.trim() == node_id {
                issues.push(issue(
                    "seeds",
                    &format!("第 {i} 项与第 {j} 项重复（地址和节点 ID 相同）"),
                ));
            }
        }
    }

    if let Some(relays) = &update.relays {
        for (i, relay) in relays.iter().enumerate() {
            let addr = relay.addr.trim();
            if addr.is_empty() {
                issues.push(issue(&format!("relays[{i}].addr"), "中继地址不能为空"));
            } else if let Err(e) = crate::bootstrap::parse_host_port(addr) {
                issues.push(issue(&format!("relays[{i}].addr"), &e));
            }
            // N2：留空 = 盲中继启动时自动发现（TOFU 钉扎）。
            let node_id = relay.node_id.trim();
            if node_id.is_empty() && !relay.blind {
                issues.push(issue(
                    &format!("relays[{i}].nodeId"),
                    "非盲中继必须填写节点 ID（自动发现只支持盲中继）",
                ));
            } else if !node_id.is_empty() && crate::config::parse_node_id(node_id).is_err() {
                issues.push(issue(
                    &format!("relays[{i}].nodeId"),
                    "中继节点 ID 必须是 16 位十六进制",
                ));
            }
            // 同地址重复**不**当成错误：写盘时会自动去重（保留最后一条），
            // 报成错误会让用户「保存不了」，反而更糟。
            // 去重后的列表由前端在保存后按新快照刷新，用户能看到结果。
        }
    }

    if update.new_psk.as_deref().is_some_and(str::is_empty) {
        issues.push(issue("newPsk", "新的入网凭据不能为空字符串"));
    }
    if let Some(mtu) = update.mtu {
        if !(576..=mobihop_dataplane::MAX_PLAINTEXT as u16).contains(&mtu) {
            issues.push(issue(
                "mtu",
                &format!("MTU 必须在 576..={} 之间", mobihop_dataplane::MAX_PLAINTEXT),
            ));
        }
    }
    if let Some(raw) = &update.port_mapping {
        if crate::portmap::Provider::parse(raw).is_none() {
            issues.push(issue(
                "portMapping",
                "端口映射协议必须是 off / auto / upnp / natpmp / pcp",
            ));
        }
    }
    if let Some(lease) = update.port_mapping_lease_secs {
        if lease == 0 || lease > 604_800 {
            issues.push(issue(
                "portMappingLeaseSecs",
                "端口映射租约必须在 1..=604800 秒之间",
            ));
        }
    }
    if let Some(raw) = update.port_mapping_gateway.as_deref() {
        let raw = raw.trim();
        if !raw.is_empty() && raw.parse::<std::net::IpAddr>().is_err() {
            issues.push(issue(
                "portMappingGateway",
                "端口映射网关必须是 IPv4 或 IPv6 地址",
            ));
        }
    }
    if let Some(raw) = update.control_endpoint.as_deref() {
        if let Err(message) = validate_control_endpoint(raw) {
            issues.push(issue("controlEndpoint", &message));
        }
    }
    if let Some(raw) = update.control_enrollment_token.as_deref() {
        let token = raw.trim();
        if token.is_empty() {
            issues.push(issue(
                "controlEnrollmentToken",
                "enrollment 凭据不能为空字符串（留空表示保持原值）",
            ));
        } else if token.len() > 4096 {
            issues.push(issue(
                "controlEnrollmentToken",
                "enrollment 凭据过长（最大 4096 字节）",
            ));
        }
    }
    if let Some(raw) = update.relay_token.as_deref() {
        let token = raw.trim();
        if token.len() < 8 || token.len() > 4096 {
            issues.push(issue(
                "relayToken",
                "中继准入令牌长度需为 8–4096 字节（不修改请传 null）",
            ));
        } else if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            issues.push(issue("relayToken", "中继准入令牌不能包含空白或控制字符"));
        }
    }
    collect_edge_issues(update, &mut issues);
    // P0-6：出口节点 / 本机出口能力。两者都只在显式给出时校验（`None` = 保持原值）。
    if let Some(raw) = update.exit_node.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if crate::config::parse_node_id(trimmed).is_err() {
                issues.push(issue("exitNode", "出口节点 ID 必须是 16 位十六进制"));
            } else if trimmed == "0000000000000000" {
                issues.push(issue(
                    "exitNode",
                    "出口节点不能全零（不需要出口时请清空该字段）",
                ));
            }
        }
    }
    if let Some(raw) = update.exit_capability.as_deref() {
        let trimmed = raw.trim();
        // 空串等同 `off`（写盘时移除键），因此只在非空时校验枚举。
        if !trimmed.is_empty() && mobihop_dataplane::ExitCapability::parse(trimmed).is_none() {
            issues.push(issue(
                "exitCapability",
                "出口能力必须是 off / direct / proxy",
            ));
        }
    }
    if let Some(raw) = update.exit_fail_mode.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && !matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "closed" | "fail-closed" | "open" | "fail-open"
            )
        {
            issues.push(issue("exitFailMode", "出口故障策略必须是 closed / open"));
        }
    }
    if let Some(raw) = update.exit_proxy_endpoint.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::SocketAddr>().is_err() {
            issues.push(issue(
                "exitProxyEndpoint",
                "代理出口入站地址必须是 host:port（例如 127.0.0.1:7893）",
            ));
        }
    }
    if let Some(v) = update.exit_quota_bytes {
        if v > i64::MAX as u64 {
            issues.push(issue("exitQuotaBytes", "出口字节配额超出允许范围"));
        }
    }
    if let Some(raw) = update.gateway_mode.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && mobihop_dataplane::GatewayMode::parse(trimmed).is_none() {
            issues.push(issue("gatewayMode", "网关模式必须是 user-nat / kernel-nat"));
        }
    }
    if let Some(raw) = update.gateway_lan_ip.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::Ipv4Addr>().is_err() {
            issues.push(issue(
                "gatewayLanIp",
                "user-nat 的 LAN 源地址必须是 IPv4 地址（例如 192.168.1.10）",
            ));
        }
    }
    if let Some(raw) = update.gateway_lan_interface.as_deref() {
        if raw.trim().chars().any(char::is_whitespace) {
            issues.push(issue(
                "gatewayLanInterface",
                "kernel-nat 的 LAN 出接口名不能包含空白字符",
            ));
        }
    }
    if let Some(list) = update.static_routes.as_ref() {
        for raw in list {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.parse::<ipnet::IpNet>() {
                Err(_) => issues.push(issue(
                    "staticRoutes",
                    "静态导入路由必须是合法 CIDR（例如 192.168.50.0/24）",
                )),
                Ok(net) if net.trunc().prefix_len() == 0 => issues.push(issue(
                    "staticRoutes",
                    "静态导入路由不允许 /0（会覆盖默认路由）",
                )),
                Ok(_) => {}
            }
        }
    }
    if let Some(list) = update.advertise_subnets.as_ref() {
        for raw in list {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.parse::<ipnet::IpNet>() {
                Err(_) => issues.push(issue(
                    "advertiseSubnets",
                    "宣告子网必须是合法 CIDR（例如 192.168.50.0/24）",
                )),
                Ok(net) if net.trunc().prefix_len() == 0 => issues.push(issue(
                    "advertiseSubnets",
                    "宣告子网不允许 /0（会宣告黑洞路由）",
                )),
                Ok(ipnet::IpNet::V6(_)) => issues.push(issue(
                    "advertiseSubnets",
                    "当前子网网关仅支持 IPv4 宣告子网（user-nat 不转发 IPv6）",
                )),
                Ok(_) => {}
            }
        }
    }
    if let Some(raw) = update.monitoring_endpoint.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        {
            issues.push(issue(
                "monitoringEndpoint",
                "云监测台上报地址必须以 https:// 或 http:// 开头",
            ));
        } else if trimmed.chars().any(char::is_whitespace) {
            issues.push(issue(
                "monitoringEndpoint",
                "云监测台上报地址不能包含空白字符",
            ));
        }
    }
    if let Some(secs) = update.monitoring_interval_secs {
        if !(5..=3600).contains(&secs) {
            issues.push(issue(
                "monitoringIntervalSecs",
                "云监测上报周期必须在 5–3600 秒之间",
            ));
        }
    }
    // 勾选启用云监测台时必须显式校验地址与令牌：避免后端静默落盘后因缺项把
    // `monitoring_effective_enabled()` 算成 false，导致前端保存提示成功但勾选框瞬间弹回关闭。
    if update.monitoring_enabled == Some(true) {
        let effective_endpoint = match update.monitoring_endpoint.as_deref() {
            Some(raw) => raw.trim(),
            None => existing_monitoring_endpoint.unwrap_or("").trim(),
        };
        if effective_endpoint.is_empty() {
            issues.push(issue(
                "monitoringEndpoint",
                "启用云监测台自动上报前必须填写上报地址（例如 https://relay.example.com）",
            ));
        }
        let has_token = update
            .monitoring_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || existing_monitoring_token_configured;
        if !has_token {
            issues.push(issue(
                "monitoringToken",
                "启用云监测台自动上报前必须填写上报令牌（MONITOR_TOKEN）；可在部署该中继的设备安装并启用官方内置插件「中继部署」（com.mobihop.relay-deploy）后，在插件界面「部署实例」一键复制",
            ));
        }
    }
    issues
}

/// 校验更新请求里的边缘模式 / 地址 / 固定连接 IP（与 `apply_edge_update` 同口径）。
fn collect_edge_issues(update: &NodeConfigUpdate, issues: &mut Vec<NodeConfigIssue>) {
    let explicit_mode = match update
        .edge_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => match EdgeTarget::parse(raw) {
            Some(mode) => Some(mode),
            None => {
                issues.push(issue(
                    "edgeMode",
                    "边缘模式必须是 off / custom（官方默认线路 official 已下线，不再支持）",
                ));
                None
            }
        },
        None => None,
    };
    let url_update = update.edge_url.as_deref().map(str::trim);
    let target = explicit_mode.or(match url_update {
        Some("") => Some(EdgeTarget::Off),
        Some(_) => Some(EdgeTarget::Custom),
        None => None,
    });
    if target == Some(EdgeTarget::Off) {
        if update
            .edge_connect_ip
            .as_deref()
            .map(str::trim)
            .is_some_and(|v| !v.is_empty())
        {
            issues.push(issue(
                "edgeConnectIp",
                "关闭边缘房间时不能同时设置固定连接 IP",
            ));
        }
        if update
            .edge_connect_ip_mode
            .as_deref()
            .map(str::trim)
            .is_some_and(|v| parse_api_connect_ip_mode(v) == Some(EdgeConnectIpMode::Custom))
        {
            issues.push(issue(
                "edgeConnectIpMode",
                "关闭边缘房间时不能设置固定连接 IP 模式",
            ));
        }
        return;
    }
    if let Some(raw) = update
        .edge_connect_ip_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        if parse_api_connect_ip_mode(raw).is_none() {
            issues.push(issue(
                "edgeConnectIpMode",
                "固定连接 IP 模式必须是 autoDns / custom（officialAuto 已下线，不再支持）",
            ));
        }
    }
    if let Some(raw) = url_update.filter(|v| !v.is_empty()) {
        match crate::edge_room::normalize_base_url(raw) {
            Ok(base) if base.contains("/mesh/") => {
                issues.push(issue(
                    "edgeUrl",
                    "只填边缘域名 / 基址，不要包含 /mesh/ 路径",
                ));
            }
            Ok(_) => {}
            Err(message) => issues.push(issue("edgeUrl", &message)),
        }
    }
    if let Some(raw) = update.edge_connect_ip.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::IpAddr>().is_err() {
            issues.push(issue(
                "edgeConnectIp",
                "边缘优选 IP 必须是 IPv4 或 IPv6 地址",
            ));
        }
    }
}
fn validate_control_endpoint(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let (scheme, authority) = trimmed.split_once("://").unwrap_or(("http", trimmed));
    if scheme != "http" && scheme != "https" {
        return Err("控制面地址只支持 http(s) 主机与端口".into());
    }
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty()
        || authority.contains(['/', '@', '?', '#', '\\'])
        || authority.chars().any(char::is_whitespace)
        || authority.chars().any(char::is_control)
    {
        return Err("控制面地址不接受凭据、路径或查询参数".into());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "IPv6 地址缺少右方括号".to_string())?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("IPv6 主机地址非法".into());
        }
        match tail {
            "" => return Ok(()),
            _ => {
                let port = tail
                    .strip_prefix(':')
                    .ok_or_else(|| "IPv6 地址端口格式非法".to_string())?;
                validate_port(port)?;
                return Ok(());
            }
        }
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty() {
        return Err("控制面地址缺少主机".into());
    }
    if let Some(port) = port {
        validate_port(port)?;
    }
    Ok(())
}

fn validate_port(raw: &str) -> Result<(), String> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| "控制面地址端口非法".to_string())?;
    if port == 0 {
        return Err("控制面地址端口必须大于 0".into());
    }
    Ok(())
}

pub(crate) fn seed_to_value(seed: &NodeConfigSeed) -> Value {
    let mut table = toml::map::Map::new();
    table.insert("addr".into(), Value::String(seed.addr.trim().to_string()));
    table.insert(
        "node_id".into(),
        Value::String(seed.node_id.trim().to_string()),
    );
    insert_optional(
        &mut table,
        "identity_pubkey",
        normalize_optional(seed.identity_pubkey.as_deref()),
    );
    insert_optional(&mut table, "ws", normalize_optional(seed.ws.as_deref()));
    insert_optional(
        &mut table,
        "ws_fingerprint",
        normalize_optional(seed.ws_fingerprint.as_deref()),
    );
    if seed.ws_only {
        table.insert("ws_only".into(), Value::Boolean(true));
    }
    insert_optional(
        &mut table,
        "ws_connect_ip",
        normalize_optional(seed.ws_connect_ip.as_deref()),
    );
    if let Some(insecure) = seed.ws_insecure_skip_verify {
        table.insert("ws_insecure_skip_verify".into(), Value::Boolean(insecure));
    }
    if seed.tcp {
        table.insert("tcp".into(), Value::Boolean(true));
    }
    Value::Table(table)
}

/// 把中继 DTO 写成 TOML 表（默认值不落盘，保持配置文件精简）。
pub(crate) fn relay_to_value(relay: &NodeConfigRelay) -> Value {
    let mut table = toml::map::Map::new();
    table.insert("addr".into(), Value::String(relay.addr.clone()));
    table.insert("node_id".into(), Value::String(relay.node_id.clone()));
    if relay.priority != 0 {
        table.insert("priority".into(), Value::Integer(i64::from(relay.priority)));
    }
    if relay.blind {
        table.insert("blind".into(), Value::Boolean(true));
    }
    if relay.tcp {
        table.insert("tcp".into(), Value::Boolean(true));
    }
    Value::Table(table)
}

fn insert_optional(table: &mut toml::map::Map<String, Value>, key: &str, value: Option<String>) {
    match value {
        Some(value) => {
            table.insert(key.into(), Value::String(value));
        }
        None => {
            table.remove(key);
        }
    }
}

fn normalize_optional(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn revision_of(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

fn backup_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".prev");
    PathBuf::from(value)
}

fn issue(field: &str, message: &str) -> NodeConfigIssue {
    NodeConfigIssue {
        field: field.into(),
        message: message.into(),
    }
}

fn join_issues(issues: &[NodeConfigIssue]) -> String {
    issues
        .iter()
        .map(|i| format!("{}: {}", i.field, i.message))
        .collect::<Vec<_>>()
        .join("；")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn display_value(value: &Value) -> String {
    value.to_string()
}

fn set_bool_preset(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    value: bool,
    add_if_absent: bool,
    changes: &mut Vec<PresetChange>,
) {
    let current = table.get(key).and_then(Value::as_bool);
    if current == Some(value) || (current.is_none() && !add_if_absent) {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: table.get(key).map(display_value),
        to: value.to_string(),
    });
    table.insert(key.into(), Value::Boolean(value));
}

fn set_int_preset(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    value: i64,
    changes: &mut Vec<PresetChange>,
) {
    if table.get(key).and_then(Value::as_integer) == Some(value) {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: table.get(key).map(display_value),
        to: value.to_string(),
    });
    table.insert(key.into(), Value::Integer(value));
}

fn set_acl_max_preset(
    table: &mut toml::map::Map<String, Value>,
    limit: i64,
    changes: &mut Vec<PresetChange>,
) {
    let current = table.get("acl_max_allow_rules").and_then(Value::as_integer);
    if current.is_some_and(|n| n <= limit) {
        return;
    }
    changes.push(PresetChange {
        field: "acl_max_allow_rules".into(),
        label: "ACL Allow 规则上限".into(),
        from: table.get("acl_max_allow_rules").map(display_value),
        to: limit.to_string(),
    });
    table.insert("acl_max_allow_rules".into(), Value::Integer(limit));
}

fn clear_array_preset(
    table: &mut toml::map::Map<String, Value>,
    key: &str,
    label: &str,
    changes: &mut Vec<PresetChange>,
) {
    let Some(value) = table.get(key) else {
        // 缺省就是空数组；不为了制造 diff 而写一条无行为变化的字段。
        return;
    };
    if value.as_array().is_some_and(Vec::is_empty) {
        return;
    }
    changes.push(PresetChange {
        field: key.into(),
        label: label.into(),
        from: Some(display_value(value)),
        to: "[]".into(),
    });
    table.insert(key.into(), Value::Array(Vec::new()));
}

/// 同目录临时文件 + flush/sync + 原子替换。
///
/// Unix 使用 0600 创建临时文件并 `rename` 覆盖；Windows 使用
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`，避免 `remove + rename` 留下空窗。
pub(crate) fn atomic_write(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));

    let result = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(content)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);

        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{
                MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            };
            let from: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
            let to: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            // SAFETY: 两个 NUL 结尾的 UTF-16 路径在同步调用期间保持存活；API 只读取缓冲区。
            let ok = unsafe {
                MoveFileExW(
                    from.as_ptr(),
                    to.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(not(windows))]
        {
            fs::rename(&tmp, path)?;
            // 目录 fsync：保证 rename 本身在崩溃后可见。
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK_MARKER: &str = "TOP-SECRET-PSK-DO-NOT-LEAK";

    fn sample() -> String {
        format!(
            r#"network_name = "test-net"
psk = "{PSK_MARKER}"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.0.1/24"
data_dir = "."
node_alias = "old-name"
relay_token = "TOP-SECRET-RELAY-TOKEN"
mtu = 1300

[[seeds]]
addr = "10.0.0.2:51820"
node_id = "aabbccddeeff0011"
ws = "wss://seed.example:8443/mesh"
ws_fingerprint = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#
        )
    }

    fn store() -> (tempfile::TempDir, FileConfigStore) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        (dir, FileConfigStore::new(path))
    }

    /// 测试临时目录：写在 `target/` 下（本机 `%TEMP%` 创建目录会被宿主策略拒绝）。
    fn scratch(tag: &str) -> PathBuf {
        let root = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let dir = root.join("test-scratch").join(format!(
            "{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    use mhop_rpc::profiles::NetworkProfileCreateRequest;

    /// 读取档案文件里临时档案的 `restore_profile_id`（测试用）。
    fn temp_restore_id(dir: &Path) -> String {
        let raw = fs::read_to_string(dir.join("network-profiles.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        value["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["temporary"].as_bool() == Some(true))
            .and_then(|p| p["restoreProfileId"].as_str())
            .expect("临时档案必须记录回滚目标")
            .to_string()
    }

    /// 档案端到端：创建（自动分配网段）→ 激活（写回 node.toml）→ 删除。
    #[test]
    fn profile_create_activate_delete_roundtrip() {
        let dir = scratch("profiles-e2e");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(vec!["192.168.50.0/24".parse().unwrap()]);

        // 初始：档案文件不存在，但 node.toml 已有一份可运行网络 → 首次读取补登记，
        // 这样「当前网络」能在档案里被选中、也能生成邀请。
        let catalog = store.profiles().unwrap();
        assert_eq!(catalog.profiles.len(), 1);
        assert_eq!(catalog.profiles[0].network_name, "test-net");
        assert!(catalog.active_id.is_some());
        assert!(catalog.suggested_virtual_ipv4.starts_with("10.77."));
        assert!(catalog.scenarios.iter().any(|s| s.id == "default"));

        // 创建：不允许撞本机网段。
        let mut bad = NetworkProfileCreateRequest {
            name: "撞车".into(),
            virtual_ipv4: Some("192.168.50.7/24".into()),
            confirm: true,
            ..Default::default()
        };
        assert!(store.create_profile(&bad).is_err());
        bad.virtual_ipv4 = None;
        let created = store.create_profile(&bad).unwrap();
        assert_eq!(created.name, "撞车");
        assert!(created.virtual_ipv4.starts_with("10.77."));
        // 档案本身不进入 node.toml：创建不改当前配置。
        let before = fs::read_to_string(&path).unwrap();
        assert!(before.contains("test-net"), "创建档案不得改动 node.toml");
        assert!(!before.contains(&created.network_name));

        // 激活：写回网络名 / 虚拟网段，并要求重启。
        let activated = store
            .activate_profile(
                &created.id,
                &mhop_rpc::profiles::NetworkProfileActivateRequest {
                    confirm: true,
                    expected_revision: None,
                },
            )
            .unwrap();
        assert_eq!(activated.snapshot.network_name, created.network_name);
        assert_eq!(
            activated.snapshot.virtual_ipv4.as_deref(),
            Some(created.virtual_ipv4.as_str())
        );
        assert!(activated.apply.requires_restart);
        assert!(activated.catalog.active_id.as_deref() == Some(created.id.as_str()));
        let after = fs::read_to_string(&path).unwrap();
        assert!(after.contains(&created.network_name));
        // 机器级设置保留。
        assert!(after.contains("mtu"));

        // 删除激活中的档案：同步将 node.toml 清回「未入网」干净态（保留监听等本机参数），
        // 避免遗留不属于任何档案的孤儿运行节点。
        let catalog = store.delete_profile(&created.id).unwrap();
        // 补登记的「旧网络」档案仍在，当前无激活档案且 node.toml 已回到未入网。
        assert_eq!(catalog.profiles.len(), 1);
        assert!(catalog.active_id.is_none());
        assert!(catalog.current_network_name.is_none());
        let cleared_snap = store.read().unwrap();
        assert!(cleared_snap.network_name.is_empty());
        assert!(!cleared_snap.psk_configured);
        assert_eq!(cleared_snap.listen, "0.0.0.0:51820");
        assert_ne!(fs::read_to_string(&path).unwrap(), after);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 激活要显式确认，并且 revision 不匹配时拒绝（避免覆盖并发修改）。
    #[test]
    fn profile_activate_requires_confirm_and_matching_revision() {
        let dir = scratch("profiles-guard");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(Vec::new());
        let created = store
            .create_profile(&NetworkProfileCreateRequest {
                name: "A".into(),
                confirm: true,
                ..Default::default()
            })
            .unwrap();

        let err = store
            .activate_profile(
                &created.id,
                &mhop_rpc::profiles::NetworkProfileActivateRequest {
                    confirm: false,
                    expected_revision: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)), "{err:?}");

        let err = store
            .activate_profile(
                &created.id,
                &mhop_rpc::profiles::NetworkProfileActivateRequest {
                    confirm: true,
                    expected_revision: Some("deadbeef".into()),
                },
            )
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)), "{err:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// 编辑档案：未激活档案可直接编辑（不碰当前网络）；激活档案被编辑时
    /// 同步写回 node.toml；空白 psk 表示保持不变。网段冲突与同名必须拒绝。
    #[test]
    fn profile_update_inactive_and_active() {
        use mhop_rpc::config::NodeConfigRelay;
        use mhop_rpc::profiles::NetworkProfileUpdateRequest;
        let dir = scratch("profiles-update");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(Vec::new());
        let _ = store.profiles().unwrap(); // 触发首次补登记（test-net 成为激活档案）
        let created = store
            .create_profile(&NetworkProfileCreateRequest {
                name: "B网络".into(),
                confirm: true,
                ..Default::default()
            })
            .unwrap();

        // 未激活也可编辑：改名 / 网段 / 边缘 / 中继全部落档案，当前网络不动。
        let before = fs::read_to_string(&path).unwrap();
        let result = store
            .update_profile(
                &created.id,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    name: Some("B网络·改名".into()),
                    virtual_ipv4: Some("10.77.9.1/24".into()),
                    edge_url: Some("edge.example.com".into()),
                    relays: Some(vec![NodeConfigRelay {
                        addr: "203.0.113.10:51820".into(),
                        node_id: String::new(),
                        priority: 0,
                        blind: true,
                        tcp: true,
                    }]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(result.apply.is_none() && result.snapshot.is_none());
        assert_eq!(result.profile.name, "B网络·改名");
        assert_eq!(result.profile.virtual_ipv4, "10.77.9.1/24");
        assert!(!result.profile.virtual_ipv4_auto);
        assert_eq!(
            result.profile.edge_url.as_deref(),
            Some("wss://edge.example.com")
        );
        assert_eq!(result.profile.relays.len(), 1);
        assert!(result.profile.relays[0].tcp);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            before,
            "未激活档案编辑不得改动 node.toml"
        );

        // 网段撞当前生效配置 ⇒ 拒绝；改回自己的现行网段则放行。
        let err = store
            .update_profile(
                &created.id,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    virtual_ipv4: Some("10.77.0.1/24".into()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)), "{err:?}");
        store
            .update_profile(
                &created.id,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    virtual_ipv4: Some("10.77.9.1/24".into()),
                    ..Default::default()
                },
            )
            .unwrap();

        // 激活后编辑 = 同步写回 node.toml；空白 psk 保持原凭据不变。
        store
            .activate_profile(
                &created.id,
                &mhop_rpc::profiles::NetworkProfileActivateRequest {
                    confirm: true,
                    expected_revision: None,
                },
            )
            .unwrap();
        let profiles_text = || {
            let raw = fs::read_to_string(dir.join("network-profiles.json")).unwrap();
            let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
            value["profiles"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["id"].as_str() == Some(created.id.as_str()))
                .unwrap()["psk"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let psk_before = profiles_text();
        let result = store
            .update_profile(
                &created.id,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    psk: Some(String::new()),
                    edge_url: Some("edge2.example.com".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(
            result.apply.is_some(),
            "激活档案编辑应回写 node.toml 并报告生效范围"
        );
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains("edge2.example.com"));
        assert_eq!(profiles_text(), psk_before, "空白 psk 必须保持原凭据");

        // 填入新凭据才轮换，且同步写回 node.toml。
        store
            .update_profile(
                &created.id,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    psk: Some("brand-new-secret".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(profiles_text(), "brand-new-secret");
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains("brand-new-secret"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 编辑档案清空固定连接 IP：前端按 API 名发送 `edgeConnectIp=""` + `edgeConnectIpMode="autoDns"`，
    /// 必须回到域名解析状态而不是报「未知模式 / 非法 IP」。
    #[test]
    fn profile_update_clear_edge_connect_ip_returns_to_auto_dns() {
        use mhop_rpc::profiles::NetworkProfileUpdateRequest;
        let dir = scratch("profiles-clear-edge-ip");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(Vec::new());
        let _ = store.profiles().unwrap();
        let created = store
            .create_profile(&NetworkProfileCreateRequest {
                name: "边缘网络".into(),
                confirm: true,
                ..Default::default()
            })
            .unwrap();
        store
            .activate_profile(
                &created.id,
                &mhop_rpc::profiles::NetworkProfileActivateRequest {
                    confirm: true,
                    expected_revision: None,
                },
            )
            .unwrap();

        // 先设为手动 WSS + 固定连接 IP（与前端编辑档案提交的字段形态一致）。
        let pinned = store
            .update_profile(
                &created.id,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    edge_mode: Some("custom".into()),
                    edge_url: Some("wss://relay.example.com".into()),
                    edge_connect_ip_mode: Some("custom".into()),
                    edge_connect_ip: Some("203.0.113.10".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            pinned.profile.edge_connect_ip_mode.as_deref(),
            Some("custom")
        );
        assert_eq!(
            pinned.profile.edge_connect_ip.as_deref(),
            Some("203.0.113.10")
        );

        // 清空固定连接 IP：前端发送 autoDns + 空串，必须成功并回到自动 DNS。
        let cleared = store
            .update_profile(
                &created.id,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    edge_mode: Some("custom".into()),
                    edge_url: Some("wss://relay.example.com".into()),
                    edge_connect_ip_mode: Some("autoDns".into()),
                    edge_connect_ip: Some(String::new()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(cleared.profile.edge_connect_ip, None);
        assert_eq!(
            cleared.profile.edge_connect_ip_mode.as_deref(),
            Some("autoDns")
        );
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("connect_ip_mode = \"auto_dns\""), "{text}");
        assert!(
            !text.contains("203.0.113.10"),
            "旧固定 IP 必须从 node.toml 移除"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// 禁用网络：清空当前网络身份并停止组网语义，档案保留且可重新激活；
    /// 禁用非激活档案必须拒绝。
    #[test]
    fn profile_deactivate_active_keeps_profile() {
        let dir = scratch("profiles-deactivate");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(Vec::new());
        let created = store
            .create_profile(&NetworkProfileCreateRequest {
                name: "C网络".into(),
                confirm: true,
                ..Default::default()
            })
            .unwrap();
        // 未激活时禁用 ⇒ Invalid。
        let err = store.deactivate_profile(&created.id).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)), "{err:?}");
        // 不存在的档案 ⇒ NotFound（优先于「未激活」判定）。
        let err = store.deactivate_profile("ffffffffffffffff").unwrap_err();
        assert!(matches!(err, ConfigStoreError::NotFound(_)), "{err:?}");

        store
            .activate_profile(
                &created.id,
                &mhop_rpc::profiles::NetworkProfileActivateRequest {
                    confirm: true,
                    expected_revision: None,
                },
            )
            .unwrap();
        let catalog = store.deactivate_profile(&created.id).unwrap();
        assert!(catalog.active_id.is_none());
        assert!(catalog.current_network_name.is_none());
        let kept = catalog
            .profiles
            .iter()
            .find(|p| p.id == created.id)
            .expect("禁用后档案必须保留");
        assert!(!kept.active);
        let snap = store.read().unwrap();
        assert!(snap.network_name.is_empty());
        assert!(!snap.psk_configured);
        assert_eq!(snap.listen, "0.0.0.0:51820", "本机级监听参数保留");
        // 禁用后可重新激活。
        let reactivated = store
            .activate_profile(
                &created.id,
                &mhop_rpc::profiles::NetworkProfileActivateRequest {
                    confirm: true,
                    expected_revision: None,
                },
            )
            .unwrap();
        assert_eq!(
            reactivated.catalog.active_id.as_deref(),
            Some(created.id.as_str())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn update_from(snapshot: &NodeConfigSnapshot) -> NodeConfigUpdate {
        NodeConfigUpdate {
            network_name: snapshot.network_name.clone(),
            node_alias: snapshot.node_alias.clone(),
            listen: snapshot.listen.clone(),
            tcp_listen: snapshot.tcp_listen.clone(),
            virtual_ipv4: snapshot.virtual_ipv4.clone(),
            virtual_ipv6: snapshot.virtual_ipv6.clone(),
            virtual_ipv4_auto: Some(snapshot.virtual_ipv4_auto),
            seeds: snapshot.seeds.clone(),
            relays: Some(snapshot.relays.clone()),
            confirm: true,
            new_psk: None,
            mtu: Some(snapshot.mtu),
            port_mapping: Some(snapshot.port_mapping.clone()),
            port_mapping_lease_secs: snapshot.port_mapping_lease_secs,
            port_mapping_gateway: snapshot.port_mapping_gateway.clone(),
            control_endpoint: snapshot.control_endpoint.clone(),
            control_enrollment_token: None,
            edge_url: snapshot.edge_url.clone(),
            edge_connect_ip: snapshot.edge_connect_ip.clone(),
            // 旧客户端兼容测试：缺省 edgeMode / edgeConnectIpMode 由旧字段推断。
            edge_mode: None,
            edge_connect_ip_mode: None,
            // P0-6：默认保持原值（`None`）；需要测写路径的用例自己显式赋值。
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

    #[test]
    fn relay_token_is_write_only_and_reports_restart_required() {
        let (_dir, store) = store();
        let snap = store.read().unwrap();
        let mut update = update_from(&snap);
        update.relay_token = Some("relay-token-secret-abcdef123456".into());
        let updated = store.apply(update, &snap.revision).unwrap();
        assert!(updated.relay_token_configured);
        let json = serde_json::to_string(&updated).unwrap();
        assert!(
            !json.contains("relay-token-secret-abcdef123456"),
            "快照不得回显明文令牌：{json}"
        );
        let info = updated.live_apply.as_ref().expect("live_apply info");
        assert!(
            info.requires_restart,
            "relay_token 变化必须如实报告需要重启"
        );
        assert!(
            info.restart_fields.iter().any(|f| f == "relayToken"),
            "{:?}",
            info.restart_fields
        );

        // 后续其它配置更新传 None 时必须保留已有令牌（快照 relay_token_configured 仍为 true），不得误清。
        let mut next = update_from(&updated);
        next.relay_token = None;
        let kept = store.apply(next, &updated.revision).unwrap();
        assert!(
            kept.relay_token_configured,
            "传 None 后续更新不得清除已保存的 relay_token"
        );
    }

    #[test]
    fn read_never_exposes_secrets() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(!json.contains(PSK_MARKER), "PSK 泄露: {json}");
        assert!(!json.contains("TOP-SECRET-RELAY-TOKEN"), "relay token 泄露");
        assert!(snapshot.psk_configured);
        assert!(snapshot.relay_token_configured);
        assert!(json.contains("\"nodeId\":\"aabbccddeeff0011\""));
        assert!(json.contains("wsFingerprint"), "高级 seed 字段应可读");
        assert_eq!(snapshot.revision.len(), 64);
    }

    #[test]
    fn successful_writes_are_audited_without_config_content() {
        let (dir, store) = store();
        let audited = store.with_audit_log(dir.path());
        let snapshot = audited.read().unwrap();
        let mut update = update_from(&snapshot);
        update.network_name = "audited-net".into();
        let next = audited.apply(update, &snapshot.revision).unwrap();
        let text = fs::read_to_string(dir.path().join("config-audit.jsonl")).unwrap();
        assert!(text.contains("\"action\":\"apply\""));
        assert!(text.contains(&snapshot.revision));
        assert!(text.contains(&next.revision));
        assert!(!text.contains(PSK_MARKER), "审计日志不得记录配置秘密");
        assert!(!text.contains("audited-net"), "审计日志不应复制配置内容");
    }

    #[test]
    fn apply_preserves_secrets_unknown_fields_and_advanced_seed_fields() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.network_name = "renamed-net".into();
        update.node_alias = Some("new-name".into());
        update.virtual_ipv6 = Some("fd00::1/64".into());
        let next = store.apply(update, &snapshot.revision).unwrap();

        assert_eq!(next.network_name, "renamed-net");
        assert_eq!(next.node_alias.as_deref(), Some("new-name"));
        assert!(next.rollback_available);
        assert_ne!(next.revision, snapshot.revision);
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.contains(PSK_MARKER), "未修改时应保留原 PSK");
        assert!(text.contains("mtu = 1300"), "应保留节点页不编辑的高级字段");
        assert!(text.contains("ws_fingerprint"));
        assert!(text.contains("TOP-SECRET-RELAY-TOKEN"));
        assert!(text.contains("node_alias = \"new-name\""));
    }

    #[test]
    fn seed_tls_override_persists_through_snapshot_and_toml() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.seeds[0].ws = Some("wss://seed.example.com:8443".into());
        update.seeds[0].ws_fingerprint = Some(format!("sha256:{}", "a".repeat(64)));
        update.seeds[0].ws_insecure_skip_verify = Some(true);
        let next = store.apply(update, &snapshot.revision).unwrap();
        assert_eq!(next.seeds[0].ws_insecure_skip_verify, Some(true));
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("ws_insecure_skip_verify = true"), "{text}");
    }

    #[test]
    fn advanced_network_update_persists_and_redacts_enrollment() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.mtu = Some(1380);
        update.port_mapping = Some("upnp".into());
        update.port_mapping_lease_secs = Some(120);
        update.port_mapping_gateway = Some("192.168.1.1".into());
        update.control_endpoint = Some("https://console.example.com:8443".into());
        update.control_enrollment_token = Some("enroll-secret-token".into());
        let next = store.apply(update, &snapshot.revision).unwrap();

        assert_eq!(next.mtu, 1380);
        assert_eq!(next.port_mapping, "upnp");
        assert_eq!(next.port_mapping_lease_secs, Some(120));
        assert_eq!(next.port_mapping_gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(
            next.control_endpoint.as_deref(),
            Some("https://console.example.com:8443")
        );
        assert!(next.control_enrollment_configured);
        let json = serde_json::to_string(&next).unwrap();
        assert!(
            !json.contains("enroll-secret-token"),
            "读取泄露凭据: {json}"
        );
        let apply = next.live_apply.as_ref().unwrap();
        assert!(apply.requires_restart);
        assert!(apply.restart_fields.contains(&"mtu".to_string()));
        assert!(apply.restart_fields.contains(&"portMapping".to_string()));
        assert!(apply.restart_fields.contains(&"control".to_string()));

        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("mtu = 1380"));
        assert!(text.contains("port_mapping = \"upnp\""));
        assert!(text.contains("port_mapping_lease_secs = 120"));
        assert!(text.contains("port_mapping_gateway = \"192.168.1.1\""));
        assert!(text.contains("control_endpoint = \"https://console.example.com:8443\""));
        assert!(text.contains("control_enrollment_token = \"enroll-secret-token\""));
        assert!(text.contains(PSK_MARKER));

        let mut again = update_from(&next);
        again.mtu = Some(1384);
        again.port_mapping = Some("off".into());
        again.port_mapping_gateway = Some(String::new());
        again.control_endpoint = Some(String::new());
        let cleared = store.apply(again, &next.revision).unwrap();
        assert_eq!(cleared.mtu, 1384);
        assert_eq!(cleared.port_mapping, "off");
        assert!(cleared.port_mapping_gateway.is_none());
        assert!(cleared.control_endpoint.is_none());
        assert!(cleared.control_enrollment_configured);
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(!text.contains("port_mapping ="));
        assert!(!text.contains("control_endpoint ="));
        assert!(text.contains("control_enrollment_token = \"enroll-secret-token\""));
    }

    #[test]
    fn advanced_network_update_rejects_bad_values() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.mtu = Some(100);
        update.port_mapping = Some("nope".into());
        update.port_mapping_lease_secs = Some(0);
        update.port_mapping_gateway = Some("not-an-ip".into());
        update.control_endpoint = Some("https://console.example.com/path".into());
        update.control_enrollment_token = Some("   ".into());
        let validation = store.validate(&update).unwrap();
        assert!(!validation.valid);
        for field in [
            "mtu",
            "portMapping",
            "portMappingLeaseSecs",
            "portMappingGateway",
            "controlEndpoint",
            "controlEnrollmentToken",
        ] {
            assert!(
                validation.errors.iter().any(|e| e.field == field),
                "缺少 {field}: {:?}",
                validation.errors
            );
        }
        assert_eq!(fs::read_to_string(store.path()).unwrap(), sample());
    }

    #[test]
    fn edge_room_round_trips_and_can_be_disabled() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.edge_url = Some("https://edge.example.com".into());
        update.edge_connect_ip = Some("1.2.3.4".into());
        let next = store.apply(update, &snapshot.revision).unwrap();
        assert_eq!(next.edge_url.as_deref(), Some("wss://edge.example.com:443"));
        assert_eq!(next.edge_connect_ip.as_deref(), Some("1.2.3.4"));
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("[edge]"));
        assert!(text.contains("url = \"wss://edge.example.com:443\""));
        assert!(text.contains("connect_ip = \"1.2.3.4\""));

        // 只改地址、不传 connectIp：按 API 语义保留原固定 IP。
        let mut moved = update_from(&next);
        moved.edge_url = Some("https://edge2.example.com".into());
        moved.edge_connect_ip = None;
        let moved = store.apply(moved, &next.revision).unwrap();
        assert_eq!(
            moved.edge_url.as_deref(),
            Some("wss://edge2.example.com:443")
        );
        assert_eq!(moved.edge_connect_ip.as_deref(), Some("1.2.3.4"));

        let mut again = update_from(&moved);
        again.edge_url = Some(String::new());
        again.edge_connect_ip = Some(String::new());
        let cleared = store.apply(again, &moved.revision).unwrap();
        assert!(cleared.edge_url.is_none());
        assert!(cleared.edge_connect_ip.is_none());
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(!text.contains("[edge]"));
    }

    #[test]
    fn edge_room_update_rejects_plaintext_and_room_paths() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.edge_url = Some("http://edge.example.com".into());
        update.edge_connect_ip = Some("not-an-ip".into());
        let validation = store.validate(&update).unwrap();
        assert!(!validation.valid);
        assert!(validation.errors.iter().any(|e| e.field == "edgeUrl"));
        assert!(validation.errors.iter().any(|e| e.field == "edgeConnectIp"));
    }

    #[test]
    fn official_edge_mode_and_official_auto_updates_are_rejected() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        assert!(
            !snapshot.edge_official_available,
            "官方可用标志必须恒为 false"
        );
        let before_text = fs::read_to_string(store.path()).unwrap();

        let mut update = update_from(&snapshot);
        update.edge_mode = Some("official".into());
        update.edge_url = None;
        update.edge_connect_ip = None;
        let err = store
            .apply(update, &snapshot.revision)
            .expect_err("official 更新必须被拒绝");
        assert!(err.to_string().contains("已下线"), "{err}");
        assert_eq!(fs::read_to_string(store.path()).unwrap(), before_text);

        let mut ip_mode_update = update_from(&snapshot);
        ip_mode_update.edge_mode = Some("custom".into());
        ip_mode_update.edge_url = Some("wss://custom.example.com".into());
        ip_mode_update.edge_connect_ip_mode = Some("officialAuto".into());
        let err2 = store
            .apply(ip_mode_update, &snapshot.revision)
            .expect_err("officialAuto 更新必须被拒绝");
        assert!(
            err2.to_string().contains("officialAuto") || err2.to_string().contains("已下线"),
            "{err2}"
        );
        assert_eq!(fs::read_to_string(store.path()).unwrap(), before_text);

        // 硬切：node.toml 中残留的 official 在 TOML 反序列化阶段即明确报错。
        let legacy = format!("{before_text}\n[edge]\nmode = \"official\"\n");
        let parse_err = toml::from_str::<Config>(&legacy).expect_err("旧 official TOML 必须拒绝");
        assert!(parse_err.to_string().contains("已下线"), "{parse_err}");
        let legacy_ip = format!(
            "{before_text}\n[edge]\nurl = \"wss://e.example.com\"\nconnect_ip_mode = \"official_auto\"\n"
        );
        let parse_err2 =
            toml::from_str::<Config>(&legacy_ip).expect_err("旧 official_auto TOML 必须拒绝");
        assert!(parse_err2.to_string().contains("已下线"), "{parse_err2}");

        // Profile update 入口同样拒绝存量 official / official_auto。
        let _ = store.profiles().unwrap();
        let cat = store.profiles().unwrap();
        let pid = cat.profiles[0].id.clone();
        let bad_upd = NetworkProfileUpdateRequest {
            confirm: true,
            edge_mode: Some("official".into()),
            ..Default::default()
        };
        let perr = store.update_profile(&pid, &bad_upd).unwrap_err();
        assert!(perr.to_string().contains("已下线"), "{perr}");
        let bad_ip_upd = NetworkProfileUpdateRequest {
            confirm: true,
            edge_connect_ip_mode: Some("officialAuto".into()),
            ..Default::default()
        };
        let perr2 = store.update_profile(&pid, &bad_ip_upd).unwrap_err();
        assert!(perr2.to_string().contains("已下线"), "{perr2}");
    }
    #[test]
    fn legacy_client_edge_url_maps_to_custom_and_empty_url_off() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        // 旧客户端只传 edgeUrl / edgeConnectIp，不传 edgeMode / edgeConnectIpMode。
        let mut update = update_from(&snapshot);
        update.edge_url = Some("https://edge.example.com".into());
        update.edge_connect_ip = Some("1.2.3.4".into());
        let next = store.apply(update, &snapshot.revision).unwrap();
        assert_eq!(next.edge_mode.as_deref(), Some("custom"));
        assert_eq!(next.edge_connect_ip_mode.as_deref(), Some("custom"));
        assert_eq!(next.edge_url.as_deref(), Some("wss://edge.example.com:443"));
        assert_eq!(next.edge_connect_ip.as_deref(), Some("1.2.3.4"));

        // edgeUrl="" 且未显式指定模式 ⇒ 关闭。
        let mut cleared = update_from(&next);
        cleared.edge_url = Some(String::new());
        cleared.edge_connect_ip = Some(String::new());
        let off = store.apply(cleared, &next.revision).unwrap();
        assert_eq!(off.edge_mode.as_deref(), Some("off"));
        assert!(off.edge_url.is_none());
        assert!(off.edge_connect_ip.is_none());
        assert!(!fs::read_to_string(store.path()).unwrap().contains("[edge]"));
    }

    /// 回归：磁盘 `network-profiles.json` 残留旧版 `edge_mode="official"` 时，
    /// 用户在档案编辑里手填新的自建 WSS 地址保存必须成功，不能被旧值报 `official` 错误。
    #[test]
    fn manual_edge_url_update_succeeds_over_legacy_official_stored_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mobihop.toml");
        let prof_path = dir.path().join("network-profiles.json");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(&prof_path)
            .with_host_subnets(Vec::new());
        let cat = store.profiles().unwrap();
        let pid = cat.profiles[0].id.clone();
        assert!(prof_path.exists(), "补登记后档案文件已落盘");

        // 模拟旧版本写入过官方模式的存量档案 JSON（卸载/重装不删除此文件）。
        let mut raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&prof_path).unwrap()).unwrap();
        raw["profiles"][0]["edge_mode"] = serde_json::Value::String("official".into());
        raw["profiles"][0]["edge_connect_ip_mode"] =
            serde_json::Value::String("official_auto".into());
        raw["profiles"][0]["edge_url"] = serde_json::Value::Null;
        raw["profiles"][0]["edge_connect_ip"] = serde_json::Value::Null;
        fs::write(&prof_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();

        // 用户手填新的 WSS 边缘地址保存。
        let res = store
            .update_profile(
                &pid,
                &NetworkProfileUpdateRequest {
                    confirm: true,
                    edge_mode: Some("custom".into()),
                    edge_url: Some("wss://manual-wss.example.com".into()),
                    edge_connect_ip_mode: Some("autoDns".into()),
                    edge_connect_ip: Some(String::new()),
                    ..Default::default()
                },
            )
            .expect("旧档案残留 official 绝不能阻断用户手填新地址");
        assert_eq!(res.profile.edge_mode.as_deref(), Some("custom"));
        assert!(
            res.profile
                .edge_url
                .as_deref()
                .is_some_and(|u| u.contains("manual-wss.example.com")),
            "{:?}",
            res.profile.edge_url
        );

        // 磁盘 network-profiles.json 已被彻底清掉 official 残留。
        let on_disk = fs::read_to_string(&prof_path).unwrap();
        assert!(
            !on_disk.contains("official"),
            "磁盘档案不得再含 official: {on_disk}"
        );

        // node.toml 同步写入的也是合法 custom 配置，可被 Config::load 正常加载。
        let cfg = Config::load(&path).expect("同步后的 node.toml 必须可被 Config::load 加载");
        let edge = cfg.edge.expect("edge 段已写入");
        assert_eq!(edge.mode.as_deref(), Some("custom"));
        assert!(edge.url.contains("manual-wss.example.com"), "{}", edge.url);
    }

    #[test]
    fn retired_official_validation_rejected_and_custom_rules_kept() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();

        let mut u1 = update_from(&snapshot);
        u1.edge_mode = Some("official".into());
        u1.edge_url = None;
        u1.edge_connect_ip = None;
        let v1 = store.validate(&u1).unwrap();
        assert!(!v1.valid);
        assert!(v1.errors.iter().any(|e| e.field == "edgeMode"));

        let mut u2 = update_from(&snapshot);
        u2.edge_mode = Some("custom".into());
        u2.edge_url = Some("wss://custom.example.com".into());
        u2.edge_connect_ip_mode = Some("officialAuto".into());
        let v2 = store.validate(&u2).unwrap();
        assert!(!v2.valid);
        assert!(v2.errors.iter().any(|e| e.field == "edgeConnectIpMode"));

        let mut u3 = update_from(&snapshot);
        u3.edge_mode = Some("custom".into());
        u3.edge_url = None;
        u3.edge_connect_ip = None;
        let v3 = store.validate(&u3).unwrap();
        assert!(!v3.valid);
    }
    #[test]
    fn stale_revision_is_rejected_without_touching_file() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.network_name = "hijack".into();
        let err = store.apply(update, "deadbeef").unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)));
        assert_eq!(fs::read_to_string(store.path()).unwrap(), sample());
    }

    #[test]
    fn invalid_candidate_is_rejected_and_validate_is_side_effect_free() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.listen = "not-an-address".into();
        let result = store.validate(&update).unwrap();
        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|e| e.field == "listen" && e.message.contains("host:port")));
        let err = store.apply(update, &snapshot.revision).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)));
        assert_eq!(fs::read_to_string(store.path()).unwrap(), sample());
        assert!(!backup_path(store.path()).exists());
    }

    #[test]
    fn duplicate_seed_is_rejected() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.seeds.push(update.seeds[0].clone());
        let result = store.validate(&update).unwrap();
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.field == "seeds"));
    }

    #[test]
    fn rollback_restores_previous_bytes_and_secrets() {
        let (_dir, store) = store();
        let original = fs::read(store.path()).unwrap();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.network_name = "after-change".into();
        let next = store.apply(update, &snapshot.revision).unwrap();

        let restored = store.rollback(&next.revision).unwrap();
        assert_eq!(fs::read(store.path()).unwrap(), original);
        assert_eq!(restored.network_name, "test-net");
        assert!(!restored.rollback_available);
        assert_eq!(restored.revision, snapshot.revision);

        let err = store.rollback(&restored.revision).unwrap_err();
        assert!(matches!(err, ConfigStoreError::NotFound(_)));
    }

    #[test]
    fn malformed_config_error_never_echoes_secret_source_line() {
        let (dir, _store) = store();
        let path = dir.path().join("broken.toml");
        fs::write(&path, "network_name = \"n\"\npsk = \"TOP-SECRET-BROKEN\n").unwrap();
        let broken = FileConfigStore::new(&path);
        let err = broken.read().unwrap_err();
        let message = err.to_string();
        assert!(
            !message.contains("TOP-SECRET-BROKEN"),
            "错误回显了 PSK：{message}"
        );
        assert!(
            !message.contains("TOML parse error"),
            "错误回显了源行：{message}"
        );
    }

    #[test]
    fn apply_requires_explicit_confirmation() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.confirm = false;
        let err = store.apply(update, &snapshot.revision).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)));
    }

    #[test]
    fn invite_is_real_join_uri_and_has_expiry() {
        let (dir, store) = store();
        let audited = store.with_audit_log(dir.path());
        let invite = audited.invite(None).unwrap();
        assert!(invite.uri.starts_with("mobihop://join/v1/"));
        assert_eq!(invite.network_name, "test-net");
        assert_eq!(invite.seed_count, 1);
        assert_eq!(invite.blind_relay_count, 0);
        assert!(invite.expires_at_ms.unwrap() > 1);
        assert!(invite.warning.contains("PSK"));
        assert!(
            !invite.uri.contains(PSK_MARKER),
            "URI 不应把 PSK 直接暴露为明文子串"
        );
        let audit = fs::read_to_string(dir.path().join("config-audit.jsonl")).unwrap();
        assert!(audit.contains("\"action\":\"invite\""));
        assert!(!audit.contains(&invite.uri), "审计不得记录完整邀请链接");
        assert!(!audit.contains(PSK_MARKER), "审计不得记录 PSK");
    }

    #[test]
    fn preset_preview_is_field_diff_only_and_never_leaks_secrets() {
        let (_dir, store) = store();
        let preview = store.preview_preset("safe-hardening").unwrap();
        assert!(preview.valid, "{:?}", preview.errors);
        assert!(preview.requires_restart);
        assert!(!preview.revision.is_empty());
        assert!(preview
            .changes
            .iter()
            .any(|c| c.field == "acl_require_default_deny"));
        let json = serde_json::to_string(&preview).unwrap();
        assert!(!json.contains(PSK_MARKER), "配方预览泄露 PSK: {json}");
        assert!(!json.contains("TOP-SECRET-RELAY-TOKEN"));
        assert!(!json.contains("network_name"), "预览不应复制配置原文");
    }

    #[test]
    fn preset_apply_snapshots_then_rollback_restores_previous_bytes() {
        let (dir, store) = store();
        let store = store.with_audit_log(dir.path());
        let original = fs::read(store.path()).unwrap();
        let snapshot = store.read().unwrap();
        let applied = store
            .apply_preset("safe-hardening", &snapshot.revision)
            .unwrap();
        assert!(applied.requires_restart);
        assert!(applied.rollback_available);
        assert_ne!(applied.snapshot.revision, snapshot.revision);
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("acl_require_default_deny = true"));
        assert!(text.contains("acl_forbid_any_allow = true"));
        assert!(text.contains("acl_max_allow_rules = 32"));
        assert!(text.contains(PSK_MARKER), "配方不得改动未涉及的秘密");
        assert!(text.contains("TOP-SECRET-RELAY-TOKEN"));

        let audit = fs::read_to_string(dir.path().join("config-audit.jsonl")).unwrap();
        assert!(audit.contains("preset:safe-hardening"));
        assert!(!audit.contains(PSK_MARKER));

        let restored = store.rollback(&applied.snapshot.revision).unwrap();
        assert_eq!(fs::read(store.path()).unwrap(), original);
        assert_eq!(restored.revision, snapshot.revision);
    }

    #[test]
    fn weak_network_preset_changes_only_mtu_and_stale_revision_is_rejected() {
        let (_dir, store) = store();
        let preview = store.preview_preset("weak-network").unwrap();
        assert_eq!(preview.changes.len(), 1);
        assert_eq!(preview.changes[0].field, "mtu");
        assert_eq!(preview.changes[0].from.as_deref(), Some("1300"));
        assert_eq!(preview.changes[0].to, "1380");

        let err = store.apply_preset("weak-network", "deadbeef").unwrap_err();
        assert!(matches!(err, ConfigStoreError::Conflict(_)));
        assert_eq!(fs::read_to_string(store.path()).unwrap(), sample());

        let applied = store
            .apply_preset("weak-network", &preview.revision)
            .unwrap();
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("mtu = 1380"));
        assert!(!text.contains("mtu = 1300"));
        let restored = store.rollback(&applied.snapshot.revision).unwrap();
        assert_eq!(fs::read_to_string(store.path()).unwrap(), sample());
        assert_eq!(restored.revision, preview.revision);
    }

    #[test]
    fn planned_and_unknown_presets_cannot_apply() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let planned = store
            .apply_preset("home-remote", &snapshot.revision)
            .unwrap_err();
        assert!(matches!(planned, ConfigStoreError::Invalid(_)));
        let unknown = store.preview_preset("does-not-exist").unwrap_err();
        assert!(matches!(unknown, ConfigStoreError::NotFound(_)));
        assert_eq!(fs::read_to_string(store.path()).unwrap(), sample());
    }

    #[cfg(unix)]
    #[test]
    fn writes_private_config_files_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.network_name = "mode-test".into();
        store.apply(update, &snapshot.revision).unwrap();
        let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "配置文件必须是 0600");
        let backup = backup_path(store.path());
        let mode = fs::metadata(backup).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "回滚快照必须是 0600");
    }

    /// 测试用热加载实现：记录调用，并报「已生效」。
    #[derive(Default)]
    struct RecordingLive {
        calls: Mutex<Vec<String>>,
    }

    impl crate::live::ConfigLiveApplier for RecordingLive {
        fn apply_live(&self, _old: &Config, new: &Config) -> Result<Vec<String>, String> {
            self.calls.lock().unwrap().push(new.network_name.clone());
            Ok(vec!["networkName".into(), "psk".into(), "seeds".into()])
        }
    }

    #[test]
    fn hot_fields_are_applied_live_and_restart_fields_reported() {
        let (_dir, store) = store();
        let live = Arc::new(RecordingLive::default());
        let store = store.with_live_applier(live.clone());
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.network_name = "hot-net".into();
        update.new_psk = Some("new-psk".into());
        let next = store.apply(update, &snapshot.revision).unwrap();
        let info = next.live_apply.clone().expect("应记录热加载结果");
        assert!(info.applied_live);
        assert!(
            !info.requires_restart,
            "只改网络名/凭据时无需重启：{info:?}"
        );
        assert!(info.live_fields.iter().any(|f| f == "psk"));
        assert_eq!(
            live.calls.lock().unwrap().as_slice(),
            ["hot-net".to_string()]
        );
        assert!(!info.note.contains("new-psk"), "说明文字不得包含凭据");

        // 监听地址 / 虚拟地址仍需要重启。
        let mut update = update_from(&next);
        update.listen = "0.0.0.0:51999".into();
        update.virtual_ipv4 = Some("10.77.9.1/24".into());
        let next = store.apply(update, &next.revision).unwrap();
        let info = next.live_apply.expect("应记录热加载结果");
        assert!(info.requires_restart);
        assert!(info.restart_fields.iter().any(|f| f == "listen"));
        assert!(info.restart_fields.iter().any(|f| f == "virtualIpv4"));
    }

    /// P0-6：出口节点可写，且切换出口**不需要重启**（`Router::set_exit_node`
    /// 只是一个 `RwLock` 写）；本机出口能力则必须重启（要重新装配 `ExitNodeRouter`）。
    #[test]
    fn p0_6_exit_node_is_writable_and_hot_but_capability_needs_restart() {
        let (_dir, store) = store();
        let live = Arc::new(RecordingLive::default());
        let store = store.with_live_applier(live.clone());
        let snapshot = store.read().unwrap();
        assert!(snapshot.exit_node.is_none(), "样例配置没有出口");

        // ① 设定远端出口：写盘 + 热生效 + 无需重启。
        let mut update = update_from(&snapshot);
        update.exit_node = Some("0707070707070707".into());
        let next = store.apply(update, &snapshot.revision).unwrap();
        assert_eq!(next.exit_node.as_deref(), Some("0707070707070707"));
        let info = next.live_apply.clone().expect("应记录热加载结果");
        assert!(info.live_fields.iter().any(|f| f == "exitNode"), "{info:?}");
        assert!(
            !info.restart_fields.iter().any(|f| f == "exitNode"),
            "切换出口不应要求重启：{info:?}"
        );
        assert_eq!(
            live.calls.lock().unwrap().len(),
            1,
            "热加载实现必须被调用一次"
        );

        // ② 清空出口：写盘时**移除键**（不是写空串），快照回落 `None`。
        let mut update = update_from(&next);
        update.exit_node = Some(String::new());
        let next = store.apply(update, &next.revision).unwrap();
        assert!(next.exit_node.is_none(), "清空后不应残留出口");
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(
            !text.contains("exit_node"),
            "清空必须移除键而不是写空串：{text}"
        );

        // ③ 本机出口能力：必须重启（`ExitNodeRouter` 只在启动路径装配）。
        let mut update = update_from(&next);
        update.exit_capability = Some("direct".into());
        let next = store.apply(update, &next.revision).unwrap();
        assert_eq!(next.exit_capability.as_deref(), Some("direct"));
        let info = next.live_apply.expect("应记录热加载结果");
        assert!(
            info.restart_fields.iter().any(|f| f == "exitCapability"),
            "改本机出口能力必须要求重启：{info:?}"
        );
    }

    /// 子网网关、静态导入路由与出口高级策略：可写、规范化、标记需重启；
    /// 非法 IPv6 宣告 / `/0` 在写盘前拒绝。
    #[test]
    fn p1_subnet_gateway_and_exit_advanced_fields_are_writable() {
        let (_dir, store) = store();
        let live = Arc::new(RecordingLive::default());
        let store = store.with_live_applier(live);
        let snapshot = store.read().unwrap();

        let mut update = update_from(&snapshot);
        update.advertise_subnets = Some(vec!["192.168.50.5/24".into()]);
        update.gateway_mode = Some(" USER-NAT ".into());
        update.gateway_lan_ip = Some("192.168.50.10".into());
        update.static_routes = Some(vec!["10.20.0.5/16".into()]);
        update.exit_fail_mode = Some("OPEN".into());
        update.exit_proxy_endpoint = Some("127.0.0.1:7893".into());
        update.exit_quota_bytes = Some(1_048_576);
        update.exit_quota_flows = Some(64);
        let next = store.apply(update, &snapshot.revision).unwrap();
        assert_eq!(next.advertise_subnets, vec!["192.168.50.0/24"]);
        assert_eq!(next.static_routes, vec!["10.20.0.0/16"]);
        assert_eq!(next.gateway_mode.as_deref(), Some("user-nat"));
        assert_eq!(next.gateway_lan_ip.as_deref(), Some("192.168.50.10"));
        assert_eq!(next.exit_fail_mode.as_deref(), Some("open"));
        assert_eq!(next.exit_proxy_endpoint.as_deref(), Some("127.0.0.1:7893"));
        assert_eq!(next.exit_quota_bytes, Some(1_048_576));
        assert_eq!(next.exit_quota_flows, Some(64));
        let info = next.live_apply.clone().expect("应记录热加载结果");
        assert!(
            info.restart_fields.iter().any(|f| f == "gateway"),
            "网关配置必须要求重启：{info:?}"
        );
        assert!(
            info.restart_fields.iter().any(|f| f == "exitCapability"),
            "出口高级策略必须要求重启：{info:?}"
        );

        // 清空宣告子网与静态路由：移除键，不再声明网关。
        let mut update = update_from(&next);
        update.advertise_subnets = Some(Vec::new());
        update.static_routes = Some(Vec::new());
        update.exit_fail_mode = Some(String::new());
        update.exit_proxy_endpoint = Some(String::new());
        update.exit_quota_bytes = Some(0);
        update.exit_quota_flows = Some(0);
        let cleared = store.apply(update, &next.revision).unwrap();
        assert!(cleared.advertise_subnets.is_empty());
        assert!(cleared.static_routes.is_empty());
        assert!(cleared.exit_fail_mode.is_none());
        assert!(cleared.exit_proxy_endpoint.is_none());
        assert!(cleared.exit_quota_bytes.is_none());
        assert!(cleared.exit_quota_flows.is_none());

        // IPv6 宣告子网与 /0 必须在写盘前拒绝，且不污染磁盘。
        let before = fs::read_to_string(store.path()).unwrap();
        for bad in ["2001:db8::/64", "0.0.0.0/0"] {
            let mut update = update_from(&cleared);
            update.advertise_subnets = Some(vec![bad.into()]);
            update.gateway_mode = Some("user-nat".into());
            update.gateway_lan_ip = Some("192.168.50.10".into());
            let err = store.apply(update, &cleared.revision).unwrap_err();
            assert!(
                matches!(err, ConfigStoreError::Invalid(_)),
                "advertise_subnets={bad} 应被拒：{err:?}"
            );
        }
        let mut update = update_from(&cleared);
        update.exit_fail_mode = Some("sometimes".into());
        assert!(store.apply(update, &cleared.revision).is_err());
        assert_eq!(fs::read_to_string(store.path()).unwrap(), before);
    }

    /// P0-6：非法出口值必须在**写盘前**被拒，且不污染磁盘配置。
    #[test]
    fn p0_6_rejects_illegal_exit_values_without_touching_disk() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let before = fs::read_to_string(store.path()).unwrap();

        for bad in ["zz", "07070707070707", "0000000000000000"] {
            let mut update = update_from(&snapshot);
            update.exit_node = Some(bad.into());
            let err = store.apply(update, &snapshot.revision).unwrap_err();
            assert!(
                matches!(err, ConfigStoreError::Invalid(_)),
                "{bad} 应被拒：{err:?}"
            );
        }
        for bad in ["nope", "on", "direct2"] {
            let mut update = update_from(&snapshot);
            update.exit_capability = Some(bad.into());
            let err = store.apply(update, &snapshot.revision).unwrap_err();
            assert!(
                matches!(err, ConfigStoreError::Invalid(_)),
                "exit_capability={bad} 应被拒：{err:?}"
            );
        }

        assert_eq!(
            fs::read_to_string(store.path()).unwrap(),
            before,
            "被拒的写入不得改动磁盘配置"
        );
    }

    /// P0-6：`ExitCapability::parse` 大小写不敏感且 trim；写盘必须归一化成
    /// 规范写法，否则配置文件里会出现「同一个能力多种写法」。
    #[test]
    fn p0_6_capability_is_canonicalized_on_write() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.exit_capability = Some("  DIRECT ".into());
        let next = store.apply(update, &snapshot.revision).unwrap();
        assert_eq!(next.exit_capability.as_deref(), Some("direct"));
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(
            text.contains(r#"exit_capability = "direct""#),
            "写盘必须是规范写法：{text}"
        );
    }

    /// P0-6：`proxy` 出口能力要求 `exit_proxy_endpoint` 已就绪，
    /// 否则整次保存被拒（与 `Config::validate_static` 同一纪律，不静默放行）。
    #[test]
    fn p0_6_proxy_capability_requires_endpoint() {
        let (_dir, store) = store();
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.exit_capability = Some("proxy".into());
        let err = store.apply(update, &snapshot.revision).unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)), "{err:?}");
        assert!(
            err.to_string().contains("exit_proxy_endpoint"),
            "错误信息应指出缺少代理入站地址：{err}"
        );
    }

    #[test]
    fn n3_invite_creates_session_without_leaking_psk() {
        let dir = scratch("n3-invite-session");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let sessions = Arc::new(crate::invite_sessions::InviteSessionStore::new(&dir));
        let store = FileConfigStore::new(&path)
            .with_invite_sessions(sessions.clone())
            .with_node_id(mobihop_proto::NodeId([0x11; 8]));
        let invite = store.invite(Some(600)).unwrap();
        let sid = invite.session_id.clone().expect("N3 邀请必须带会话 id");
        let expires = invite.expires_at_ms.expect("邀请必须带过期时间");
        assert!((now_ms() + 600_000).abs_diff(expires) < 5_000);
        let list = sessions.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, sid);
        assert_eq!(list[0].seed_addr, "10.0.0.2:51820");
        let raw = fs::read_to_string(dir.join("invite-sessions.json")).unwrap();
        assert!(!raw.contains(PSK_MARKER), "会话账本不得保存 PSK");

        // 显式给一个低于下限的 TTL：会话与链接都必须按 300 s 夹取，不能一个 60 s 一个 300 s。
        let clamped = store.invite(Some(60)).unwrap();
        let clamped_expires = clamped.expires_at_ms.expect("邀请必须带过期时间");
        assert!((now_ms() + 300_000).abs_diff(clamped_expires) < 5_000);
        let clamped_sid = clamped.session_id.expect("N3 邀请必须带会话 id");
        let session = store
            .invite_sessions()
            .unwrap()
            .get(&clamped_sid)
            .unwrap()
            .unwrap();
        assert!(session.expires_at_ms.abs_diff(clamped_expires) < 5_000);

        // 显式 TTL 0：链接不写 exp，会话以 expires_at_ms = 0 表示永久。
        let permanent = store.invite(Some(0)).unwrap();
        assert!(permanent.expires_at_ms.is_none(), "永久邀请不应有过期时间");
        assert!(
            crate::invite::decode_join_uri(&permanent.uri)
                .unwrap()
                .expires_at_ms
                .is_none(),
            "永久链接解码后不应有 exp"
        );
        let permanent_sid = permanent.session_id.expect("永久邀请也必须带会话 id");
        let session = store
            .invite_sessions()
            .unwrap()
            .get(&permanent_sid)
            .unwrap()
            .unwrap();
        assert_eq!(session.expires_at_ms, 0);
        assert!(session.is_active(now_ms()), "永久会话不应自动过期");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn n3_join_with_session_creates_temporary_profile_and_restores() {
        let dir = scratch("n3-temp-profile");
        let path = dir.join("mobihop.toml");
        fs::write(
            &path,
            format!(
                r#"network_name = "old-net"
psk = "OLD-PSK"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.0.1/24"
seeds = []
data_dir = "{}"
"#,
                dir.display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let src_config: Config = toml::from_str(&sample()).unwrap();
        let invite =
            crate::invite::build_node_invite_with_options(&src_config, &[], Some("abcd1234"), 7200)
                .unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(Vec::new());
        let joined = store
            .join(&NodeJoinRequest {
                link: invite.uri.clone(),
                confirm: true,
                virtual_ipv4: None,
            })
            .unwrap();
        assert_eq!(joined.network_name, "test-net");
        let catalog = store.profiles().unwrap();
        let temp = catalog
            .profiles
            .iter()
            .find(|p| p.temporary)
            .expect("带会话的邀请应生成临时档案");
        assert!(temp.active);
        assert_eq!(temp.network_name, "test-net");
        let restore_id = temp_restore_id(&dir);
        assert!(catalog.profiles.iter().any(|p| p.id == restore_id));

        let (restored_id, restored_name, applied) = store.end_temporary_network().unwrap();
        assert!(applied);
        assert_eq!(restored_id.as_deref(), Some(restore_id.as_str()));
        assert_eq!(restored_name.as_deref(), Some("old-net"));
        let snapshot = store.read().unwrap();
        assert_eq!(snapshot.network_name, "old-net");
        let catalog = store.profiles().unwrap();
        assert!(catalog.profiles.iter().all(|p| !p.temporary));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn n3_rotate_key_replaces_psk_and_keeps_old_out() {
        let (_dir, base) = store();
        let live = Arc::new(RecordingLive::default());
        let store = FileConfigStore::new(base.path()).with_live_applier(live);
        let old = fs::read_to_string(store.path()).unwrap();
        let result = store.rotate_network_key().unwrap();
        assert_eq!(result.network_name, "test-net");
        assert!(result.applied, "PSK 属于热加载字段");
        let after = fs::read_to_string(store.path()).unwrap();
        assert!(!after.contains(PSK_MARKER), "旧密钥必须被替换");
        assert_ne!(old, after);
    }

    #[test]
    fn n3_end_temporary_on_normal_network_is_noop() {
        let (_dir, store) = store();
        let before = fs::read_to_string(store.path()).unwrap();
        let (id, name, applied) = store.end_temporary_network().unwrap();
        assert!(id.is_none() && name.is_none() && !applied);
        assert_eq!(fs::read_to_string(store.path()).unwrap(), before);
    }

    #[test]
    fn join_writes_invite_fields_and_adopts_suggested_ip() {
        let (_src_dir, src) = store();
        let invite = src.invite(None).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mobihop.toml");
        fs::write(
            &path,
            format!(
                r#"network_name = "old-net"
psk = "OLD-PSK"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.0.1/24"
data_dir = "{}"
"#,
                dir.path().display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let live = Arc::new(RecordingLive::default());
        let target = FileConfigStore::new(&path).with_live_applier(live.clone());
        let result = target
            .join(&NodeJoinRequest {
                link: invite.uri.clone(),
                confirm: true,
                virtual_ipv4: None,
            })
            .unwrap();
        assert_eq!(result.network_name, "test-net");
        assert_eq!(result.seed_count, 1);
        assert_eq!(result.relay_count, 0);
        assert!(result.apply.applied_live, "入网字段应热加载");
        assert_eq!(
            live.calls.lock().unwrap().as_slice(),
            ["test-net".to_string()]
        );

        let snapshot = target.read().unwrap();
        assert_eq!(snapshot.network_name, "test-net");
        assert_eq!(snapshot.seeds[0].node_id, "aabbccddeeff0011");
        // 邀请者 .1 → 建议 .2；join 直接采用。
        assert_eq!(snapshot.virtual_ipv4.as_deref(), Some("10.77.0.2/24"));
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(PSK_MARKER), "邀请里的 PSK 应写入目标配置");
        assert!(!text.contains("OLD-PSK"));
    }

    /// P0-2 / ADR-0022：join() 必须持久化邀请里的签发者公钥作为跨节点吊销信任锚，
    /// 否则非创建者节点永远只信任自己的随机 `issuer.key`，创建者签发的吊销列表全部验签失败。
    #[test]
    fn join_persists_trusted_issuer_pubkey_from_invite() {
        let dir = scratch("join-trusted-issuer");
        let src_data = dir.join("src-data");
        fs::create_dir_all(&src_data).unwrap();
        let issuer_key = crate::device_admission::load_or_generate_issuer(&src_data).unwrap();
        let issuer_hex: String = issuer_key
            .public()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let mut src_config: Config = toml::from_str(&sample()).unwrap();
        src_config.data_dir = src_data;
        let invite = crate::invite::build_node_invite(&src_config).unwrap();
        let link = crate::invite::decode_join_uri(&invite.uri).unwrap();
        assert_eq!(link.issuer_pubkey.as_deref(), Some(issuer_hex.as_str()));

        let target_path = dir.join("target.toml");
        fs::write(
            &target_path,
            format!(
                "network_name = \"old-net\"\npsk = \"OLD-PSK\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\ndata_dir = \"{}\"\n",
                dir.display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let store = FileConfigStore::new(&target_path);
        store
            .join(&NodeJoinRequest {
                link: invite.uri.clone(),
                confirm: true,
                virtual_ipv4: None,
            })
            .unwrap();

        let text = fs::read_to_string(&target_path).unwrap();
        assert!(
            text.contains(&format!("trusted_issuer_pubkey = \"{issuer_hex}\"")),
            "join 必须把邀请里的 issuer 写入 trusted_issuer_pubkey: {text}"
        );
        let joined: Config = toml::from_str(&text).unwrap();
        assert_eq!(
            joined.trusted_issuer_pubkey.as_deref(),
            Some(issuer_hex.as_str())
        );
        // 按此锚点构造的从属节点必须接受创建者签发的吊销列表。
        let admission = crate::device_admission::DeviceAdmission::new_trusting(
            &dir.join("peer-data"),
            mobihop_crypto::kdf::network_id(&joined.network_name),
            crate::config::parse_issuer_pubkey_hex(&issuer_hex).unwrap(),
        )
        .unwrap();
        assert_eq!(admission.trusted_issuer(), issuer_key.public().to_bytes());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn join_official_edge_invite_is_rejected_without_touching_config() {
        use base64::Engine as _;
        let dir = scratch("join-official-edge-rejected");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let before = fs::read_to_string(&path).unwrap();

        let payload = serde_json::json!({
            "v": 1,
            "network_name": "legacy-official-net",
            "psk": PSK_MARKER,
            "relays": [],
            "seeds": [],
            "edge_mode": "official",
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let uri = format!("mobihop://join/v1/{b64}");

        let link_err = crate::invite::decode_join_uri(&uri).unwrap_err();
        assert!(link_err.contains("已下线"), "{link_err}");

        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(Vec::new());
        let err = store
            .join(&NodeJoinRequest {
                link: uri,
                confirm: true,
                virtual_ipv4: None,
            })
            .expect_err("官方模式邀请必须拒绝入网");
        assert!(err.to_string().contains("已下线"), "{err}");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            before,
            "拒绝入网不得改写配置"
        );
        let _ = fs::remove_dir_all(&dir);
    }
    /// RD21.15 回归：GUI 自动创建（auto 派生）→ 生成邀请 → 对端加入后必须同 /24。
    /// 真机症状：邀请端生成链接、受邀端粘贴启动后两端不在同一网段，无法互通。
    #[test]
    fn auto_invite_join_lands_same_subnet() {
        // 邀请者：最小旧配置经 apply 切到新网络（自动派生，与 GUI 快速创建等价路径）。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mobihop.toml");
        fs::write(
            &path,
            format!(
                "network_name = \"old\"\npsk = \"OLD-PSK\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4_auto = true\ndata_dir = \"{}\"\n",
                dir.path().display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let src = FileConfigStore::new(&path).with_node_id(mobihop_proto::NodeId([0xAA; 8]));
        let snap = src.read().unwrap();
        let mut upd = update_from(&snap);
        upd.network_name = "auto-net".into();
        upd.new_psk = Some("AUTO-PSK-9999".into());
        upd.virtual_ipv4 = None;
        upd.virtual_ipv4_auto = Some(true);
        src.apply(upd, &snap.revision).unwrap();
        // 无 Seed/中继时邀请以本机为 Seed，需要真实身份文件（与真机一致：先启动过服务）。
        crate::keystore::load_or_generate(dir.path()).unwrap();
        let inviter = src.read().unwrap();
        let invite = src.invite(None).unwrap();
        let decoded = crate::invite::decode_join_uri(&invite.uri).unwrap();
        eprintln!(
            "inviter={:?} suggested={:?}",
            inviter.virtual_ipv4, decoded.suggested_ipv4
        );

        // 被邀请者：全新机器（旧网络显式地址）加入。
        let dir2 = tempfile::tempdir().unwrap();
        let path2 = dir2.path().join("mobihop.toml");
        fs::write(
            &path2,
            format!(
                "network_name = \"old2\"\npsk = \"OLD2-PSK\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\ndata_dir = \"{}\"\n",
                dir2.path().display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let dst = FileConfigStore::new(&path2).with_node_id(mobihop_proto::NodeId([0xBB; 8]));
        dst.join(&NodeJoinRequest {
            link: invite.uri.clone(),
            confirm: true,
            virtual_ipv4: None,
        })
        .unwrap();
        let joined = dst.read().unwrap();
        eprintln!("joined={:?}", joined.virtual_ipv4);
        let net_of = |s: &Option<String>| -> String {
            s.as_deref()
                .unwrap_or("")
                .split('/')
                .next()
                .unwrap_or("")
                .rsplit_once('.')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default()
        };
        assert!(!net_of(&inviter.virtual_ipv4).is_empty());
        assert_eq!(
            net_of(&inviter.virtual_ipv4),
            net_of(&joined.virtual_ipv4),
            "inviter={:?} joined={:?} suggested={:?}",
            inviter.virtual_ipv4,
            joined.virtual_ipv4,
            decoded.suggested_ipv4
        );
    }

    #[test]
    fn join_requires_confirm_and_rejects_broken_link() {
        let (_dir, target) = store();
        let err = target
            .join(&NodeJoinRequest {
                link: "not-a-link".into(),
                confirm: true,
                virtual_ipv4: None,
            })
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)));

        let (_src_dir, src) = store();
        let invite = src.invite(None).unwrap();
        let err = target
            .join(&NodeJoinRequest {
                link: invite.uri,
                confirm: false,
                virtual_ipv4: None,
            })
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)));
        assert_eq!(fs::read_to_string(target.path()).unwrap(), sample());
    }

    /// 回归测试：同地址的中继只应保留一条。
    ///
    /// 实测：前端表单每次「添加中继」都会追加一行，保存时把**同一个地址**
    /// 写进了多份（一次测试里写了 5 份 `203.0.113.99:51820`）。
    /// 重复的中继会让节点反复连同一个中继，白白浪费连接数。
    #[test]
    fn duplicate_relay_addresses_are_deduped_on_write() {
        let (_dir, store) = store();
        let node = mobihop_proto::NodeId([0x33; 8]);
        let store = store.with_node_id(node);
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.relays = Some(vec![
            NodeConfigRelay {
                addr: "203.0.113.99:51820".into(),
                node_id: String::new(),
                priority: 0,
                blind: true,
                tcp: false,
            },
            NodeConfigRelay {
                addr: "203.0.113.10:51820".into(),
                node_id: String::new(),
                priority: 0,
                blind: true,
                tcp: false,
            },
            // 同地址重复：应被去重。
            NodeConfigRelay {
                addr: "203.0.113.99:51820".into(),
                node_id: "0011223344556677".into(),
                priority: 0,
                blind: true,
                tcp: false,
            },
        ]);
        let saved = store.apply(update, &snapshot.revision).unwrap();
        assert_eq!(
            saved.relays.len(),
            2,
            "同地址的中继只应保留一条：{:?}",
            saved.relays
        );
        let text = fs::read_to_string(store.path()).unwrap();
        assert_eq!(
            text.matches("203.0.113.99:51820").count(),
            1,
            "磁盘上不应出现重复地址：{text}"
        );
        // 保留的是**最后一条**（含 NodeId 的那条）。
        let kept = saved
            .relays
            .iter()
            .find(|r| r.addr == "203.0.113.99:51820")
            .expect("该地址应被保留");
        assert_eq!(kept.node_id, "0011223344556677");
    }
    #[test]
    fn n1_auto_address_follows_rename_and_relays_round_trip() {
        let (_dir, store) = store();
        let node = mobihop_proto::NodeId([0x22; 8]);
        let store = store.with_node_id(node);
        let snapshot = store.read().unwrap();
        let mut update = update_from(&snapshot);
        update.virtual_ipv4 = None;
        update.virtual_ipv4_auto = Some(true);
        update.relays = Some(vec![NodeConfigRelay {
            addr: "203.0.113.7:51820".into(),
            node_id: "0011223344556677".into(),
            priority: 7,
            blind: true,
            tcp: false,
        }]);
        let first = store.apply(update, &snapshot.revision).unwrap();
        assert!(first.virtual_ipv4_auto);
        assert_eq!(first.relays.len(), 1);
        assert!(first.relays[0].blind);
        let original = first.virtual_ipv4.clone().expect("应派生出地址");

        // 改名 → 自动值必须重算（否则新网络会落在旧 /24）。
        let mut rename = update_from(&first);
        rename.network_name = "renamed-net".into();
        rename.virtual_ipv4 = None;
        rename.virtual_ipv4_auto = Some(true);
        let renamed = store.apply(rename, &first.revision).unwrap();
        assert_ne!(renamed.virtual_ipv4.as_deref(), Some(original.as_str()));

        let text = fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("virtual_ipv4_auto = true"), "{text}");
        assert!(text.contains("203.0.113.7:51820"), "中继应落盘: {text}");
        assert!(text.contains("priority = 7"), "{text}");

        // 显式地址优先：填写即关闭自动派生。
        let mut explicit = update_from(&renamed);
        explicit.virtual_ipv4 = Some("10.99.0.9/24".into());
        explicit.virtual_ipv4_auto = None;
        let fixed = store.apply(explicit, &renamed.revision).unwrap();
        assert!(!fixed.virtual_ipv4_auto);
        assert_eq!(fixed.virtual_ipv4.as_deref(), Some("10.99.0.9/24"));
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(!text.contains("virtual_ipv4_auto"), "{text}");
    }

    #[test]
    fn n1_join_derives_address_when_invite_has_no_suggestion() {
        let dir = tempfile::tempdir().unwrap();
        let src_data = dir.path().join("src-data");
        crate::keystore::load_or_generate(&src_data).unwrap();
        // 邀请里没有建议地址（只宣告了 IPv6）：join 必须自己派生。
        // 显式使用测试隔离的 data_dir（默认 ~/.mobihop 在非首次运行的机器上不存在 identity.key）。
        let mut src: Config = toml::from_str(
            "network_name = \"no-v4-net\"\npsk = \"SRC-PSK\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv6 = \"fd00::1/64\"\n",
        )
        .unwrap();
        src.data_dir = src_data;
        let invite = crate::invite::build_node_invite(&src).unwrap();
        assert!(crate::invite::decode_join_uri(&invite.uri)
            .unwrap()
            .suggested_ipv4
            .is_none());

        let dst_path = dir.path().join("dst.toml");
        fs::write(&dst_path, sample()).unwrap();
        let node = mobihop_proto::NodeId([0x44; 8]);
        let dst = FileConfigStore::new(&dst_path).with_node_id(node);
        let result = dst
            .join(&NodeJoinRequest {
                link: invite.uri,
                confirm: true,
                virtual_ipv4: None,
            })
            .unwrap();
        assert!(result.snapshot.virtual_ipv4_auto, "无建议地址时应自动派生");
        let config: Config = toml::from_str(&fs::read_to_string(&dst_path).unwrap()).unwrap();
        let key = mobihop_crypto::kdf::psk(&config.network_name, &config.psk);
        assert_eq!(
            config.virtual_ipv4,
            Some(ipnet::IpNet::V4(crate::vnet::derive_virtual_ipv4(
                &key, &node
            )))
        );
    }

    #[test]
    fn enabling_monitoring_requires_endpoint_and_token_explicitly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path);
        let snap = store.read().unwrap();

        // 只勾选开关、不填地址与令牌 ⇒ 明确返回两项字段错误，而非静默落盘后弹回 false。
        let mut missing = update_from(&snap);
        missing.monitoring_enabled = Some(true);
        missing.monitoring_endpoint = Some(String::new());
        missing.monitoring_token = None;
        let validation = store.validate(&missing).unwrap();
        assert!(!validation.valid);
        assert!(validation
            .errors
            .iter()
            .any(|e| e.field == "monitoringEndpoint"));
        assert!(validation
            .errors
            .iter()
            .any(|e| e.field == "monitoringToken"));

        // 补齐地址与令牌后校验通过、落盘后回读 monitoring_enabled == true。
        let mut full = update_from(&snap);
        full.monitoring_enabled = Some(true);
        full.monitoring_endpoint = Some("https://relay.example.com".into());
        full.monitoring_token = Some("mon-secret-123".into());
        assert!(store.validate(&full).unwrap().valid);
        let saved = store.apply(full, &snap.revision).unwrap();
        assert!(saved.monitoring_enabled);
        assert!(saved.monitoring_token_configured);

        // 已存过令牌时，关闭后再重新勾选开启无需重填令牌也能通过校验。
        let mut disable = update_from(&saved);
        disable.monitoring_enabled = Some(false);
        let disabled = store.apply(disable, &saved.revision).unwrap();
        assert!(!disabled.monitoring_enabled);

        let mut reenable = update_from(&disabled);
        reenable.monitoring_enabled = Some(true);
        reenable.monitoring_token = None;
        assert!(store.validate(&reenable).unwrap().valid);
        let reenabled = store.apply(reenable, &disabled.revision).unwrap();
        assert!(reenabled.monitoring_enabled);
    }

    #[test]
    fn tcp_listen_and_relay_tcp_roundtrip_and_validation() {
        let (_dir, store) = store();
        let path = store.path().to_path_buf();
        let snap = store.read().unwrap();
        // 默认启用：旧配置没写 tcp_listen 时复用 UDP listen 的 IP/端口。
        assert_eq!(snap.tcp_listen.as_deref(), Some(snap.listen.as_str()));

        // 非法 tcpListen 地址必须被校验拦截
        let mut bad = update_from(&snap);
        bad.tcp_listen = Some("not-a-socket".into());
        let check = store.validate(&bad).unwrap();
        assert!(!check.valid);
        assert!(check.errors.iter().any(|e| e.field == "tcpListen"));

        // 显式填写 tcpListen + 中继 tcp=true + Seed tcp=true 落盘与回读
        let mut good = update_from(&snap);
        good.tcp_listen = Some("0.0.0.0:51820".into());
        good.relays = Some(vec![NodeConfigRelay {
            addr: "203.0.113.10:51820".into(),
            node_id: String::new(),
            priority: 0,
            blind: true,
            tcp: true,
        }]);
        assert!(store.validate(&good).unwrap().valid);
        let saved = store.apply(good, &snap.revision).unwrap();
        assert_eq!(saved.tcp_listen.as_deref(), Some("0.0.0.0:51820"));
        assert_eq!(saved.relays.len(), 1);
        assert!(saved.relays[0].tcp);
        // 默认启用时地址与 UDP 监听相同：显式写回同一地址不算监听变化。
        let info = saved.live_apply.as_ref().expect("应记录应用结果");
        assert!(
            !info.restart_fields.iter().any(|f| f == "tcpListen"),
            "同一有效监听地址不应要求重启：{info:?}"
        );

        // 清空 tcpListen：移除 tcp_listen 并持久化 tcp_listen_enabled=false（关闭意图在升级后仍保留）
        let mut cleared = update_from(&saved);
        cleared.tcp_listen = Some(String::new());
        let saved2 = store.apply(cleared, &saved.revision).unwrap();
        assert!(saved2.tcp_listen.is_none());
        let clear_info = saved2.live_apply.expect("应记录应用结果");
        assert!(
            clear_info.restart_fields.iter().any(|f| f == "tcpListen"),
            "清空 TCP 端口会关闭监听，必须要求重启：{clear_info:?}"
        );
        let raw = fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("tcp_listen ="),
            "清空后不应残留 tcp_listen 地址: {raw}"
        );
        assert!(
            raw.contains("tcp_listen_enabled = false"),
            "清空后应持久化关闭开关: {raw}"
        );
        let reloaded: Config = toml::from_str(&raw).unwrap();
        assert!(reloaded.effective_tcp_listen().is_none());
        assert!(raw.contains("tcp = true"), "中继 tcp=true 应持久化: {raw}");
    }

    #[test]
    fn delete_inactive_keeps_running_network_and_clear_orphan_resets_unowned_config() {
        let dir = scratch("profiles-orphan");
        let path = dir.join("mobihop.toml");
        fs::write(&path, sample()).unwrap();
        let store = FileConfigStore::new(&path)
            .with_profiles_path(dir.join("network-profiles.json"))
            .with_host_subnets(Vec::new());

        // 首次读取自动把已有配置登记为 1 号档案
        let initial = store.profiles().unwrap();
        assert_eq!(initial.profiles.len(), 1);
        let active_id = initial.active_id.clone().expect("初始档案应激活");

        // 再创建一个未激活的 2 号档案，删除 2 号档案不得影响当前运行网络
        let inactive = store
            .create_profile(&NetworkProfileCreateRequest {
                name: "备用网络".into(),
                confirm: true,
                ..Default::default()
            })
            .unwrap();
        let after_del_inactive = store.delete_profile(&inactive.id).unwrap();
        assert_eq!(
            after_del_inactive.active_id.as_deref(),
            Some(active_id.as_str())
        );
        assert_eq!(store.read().unwrap().network_name, "test-net");

        // 模拟历史版本留下的孤儿态：network-profiles.json 为空，但 node.toml 仍有网络名和凭据
        fs::write(
            dir.join("network-profiles.json"),
            r#"{"version":3,"profiles":[]}"#,
        )
        .unwrap();
        let orphan_cat = store.profiles().unwrap();
        assert!(orphan_cat.profiles.is_empty());
        assert!(orphan_cat.active_id.is_none());
        assert_eq!(orphan_cat.current_network_name.as_deref(), Some("test-net"));

        // 调用 clear_orphan_network 应将 node.toml 清回干净未入网态
        let cleaned = store.clear_orphan_network().unwrap();
        assert!(cleaned.active_id.is_none());
        assert!(cleaned.current_network_name.is_none());
        let snap = store.read().unwrap();
        assert!(snap.network_name.is_empty());
        assert!(!snap.psk_configured);
        assert_eq!(snap.listen, "0.0.0.0:51820");
        let _ = fs::remove_dir_all(&dir);
    }
}

/// B-5 / B-6 / B-7：沙箱 API 扩展（命令策略 / 调用方白名单 / 能力宣告）。
#[cfg(all(test, feature = "agent"))]
mod sandbox_extension_tests {
    use super::*;

    /// G-3 修正：能力宣告**不得**携带 schema（带了就撑爆边缘房间单帧上限，
    /// 真机实测描述符从 ~1400 涨到 2194 字节、上限 1400 ⇒ 跨设备互相发现不了）。
    /// schema 改为按需经 `tools/schemas` RPC 取回。
    #[test]
    fn builtin_capability_descriptor_never_carries_schemas() {
        let caps = builtin_capability_descriptor("node-a");
        assert_eq!(caps.exposed_tools.len(), 4);
        let text = serde_json::to_string(&caps).unwrap();
        assert!(
            !text.contains("inputSchema") && !text.contains("input_schema"),
            "能力宣告不得携带 schema: {text}"
        );
        // 描述符必须足够小，能过边缘房间 1400 字节单帧上限（留出余量）。
        assert!(
            text.len() < 1200,
            "描述符过长（{} 字节），会超过边缘房间单帧上限: {text}",
            text.len()
        );
    }

    fn base_config() -> &'static str {
        r#"network_name = "agent-sandbox"
psk = "AGENT-SANDBOX-PSK-DO-NOT-LEAK"
listen = "127.0.0.1:51870"
virtual_ipv4 = "10.97.0.1/24"
data_dir = "."
node_alias = "home-win11"
"#
    }

    struct Harness {
        dir: tempfile::TempDir,
        store: FileConfigStore,
        sandbox: mobihop_agent::remote::LiveSandbox,
        callers: mobihop_agent::remote::LiveCallers,
        published: Arc<Mutex<Vec<Option<mobihop_proto::AgentCapabilityDescriptor>>>>,
    }

    fn harness() -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        fs::write(&path, base_config()).unwrap();
        let sandbox = mobihop_agent::remote::LiveSandbox::new(
            mobihop_agent::sandbox::SandboxPolicy::default(),
        );
        let callers = mobihop_agent::remote::LiveCallers::new(Vec::new());
        let published: Arc<Mutex<Vec<Option<mobihop_proto::AgentCapabilityDescriptor>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let sink = published.clone();
        let store = FileConfigStore::new(path)
            .with_sandbox(Some(sandbox.clone()))
            .with_callers(Some(callers.clone()))
            .with_capabilities(Some(Arc::new(move |caps| sink.lock().unwrap().push(caps))));
        Harness {
            dir,
            store,
            sandbox,
            callers,
            published,
        }
    }

    fn empty_update() -> mhop_rpc::SandboxConfig {
        mhop_rpc::SandboxConfig::default()
    }

    /// B-5 / B-6：命令策略与调用方白名单写入磁盘并**热生效**（不必重启）。
    #[test]
    fn command_policy_and_callers_are_persisted_and_hot_applied() {
        let h = harness();
        let caller = "aabbccddeeff0011";
        let saved = h
            .store
            .set_sandbox(mhop_rpc::SandboxConfig {
                command_read_only: Some(false),
                command_allow_list: Some(vec!["git".into(), "git".into(), " ls ".into()]),
                allowed_callers: Some(vec![caller.into()]),
                ..empty_update()
            })
            .unwrap();

        assert_eq!(saved.command_read_only, Some(false));
        assert_eq!(
            saved.command_allow_list.as_deref(),
            Some(&["git".to_string(), "ls".to_string()][..]),
            "白名单必须去重 + trim"
        );
        assert_eq!(
            saved.allowed_callers.as_deref(),
            Some(&[caller.to_string()][..])
        );

        // 热生效：入站执行器与白名单句柄都换了。
        let policy = h.sandbox.policy();
        assert!(!policy.command_filter.read_only);
        assert_eq!(policy.command_filter.allow_list, vec!["git", "ls"]);
        let id = crate::config::parse_node_id(caller).unwrap();
        assert!(h.callers.contains(&id), "白名单必须热生效");

        // 落盘。
        let text = fs::read_to_string(h.dir.path().join("node.toml")).unwrap();
        assert!(text.contains("agent_read_only_commands = false"), "{text}");
        assert!(text.contains("agent_command_allow_list"), "{text}");
        assert!(text.contains(caller), "{text}");
    }

    /// B-6：非法 NodeId 必须拒绝（不得写盘）。
    #[test]
    fn invalid_caller_node_id_is_rejected() {
        let h = harness();
        let before = fs::read_to_string(h.dir.path().join("node.toml")).unwrap();
        let err = h
            .store
            .set_sandbox(mhop_rpc::SandboxConfig {
                allowed_callers: Some(vec!["not-a-node-id".into()]),
                ..empty_update()
            })
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Invalid(_)), "{err:?}");
        assert_eq!(
            fs::read_to_string(h.dir.path().join("node.toml")).unwrap(),
            before,
            "被拒绝的写入不得改动磁盘"
        );
    }

    /// B-7：显式宣告内置四件套 → 写盘 + 热发布；再关掉 → 回到自动宣告。
    #[test]
    fn advertise_builtin_tools_round_trips_and_publishes() {
        let h = harness();
        let saved = h
            .store
            .set_sandbox(mhop_rpc::SandboxConfig {
                advertise_builtin_tools: Some(true),
                ..empty_update()
            })
            .unwrap();
        assert!(saved.capabilities_explicit);
        assert_eq!(
            saved.advertised_tools.len(),
            4,
            "{:?}",
            saved.advertised_tools
        );
        assert_eq!(saved.self_alias, "home-win11");

        // 写进 TOML 的能力宣告必须能原样读回来（键名与 serde 契约一致）。
        let text = fs::read_to_string(h.dir.path().join("node.toml")).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        let caps = parsed.agent_capabilities.expect("显式宣告必须写进配置");
        assert_eq!(caps.node_alias, "home-win11");
        assert_eq!(caps.exposed_tools.len(), 4);

        // 热发布。
        let published = h.published.lock().unwrap().clone();
        assert_eq!(published.len(), 1);
        assert!(published[0].is_some());

        // 关闭内置四件套开关：只去掉内置四件套，保留 agent_capabilities（不回到自动宣告）。
        let cleared = h
            .store
            .set_sandbox(mhop_rpc::SandboxConfig {
                advertise_builtin_tools: Some(false),
                ..empty_update()
            })
            .unwrap();
        assert!(!cleared.capabilities_explicit);
        assert!(
            cleared.advertised_tools.is_empty(),
            "关闭后不得再宣告内置四件套: {:?}",
            cleared.advertised_tools
        );
        let text = fs::read_to_string(h.dir.path().join("node.toml")).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        let caps = parsed
            .agent_capabilities
            .expect("保留显式 agent_capabilities");
        assert!(caps.exposed_tools.is_empty());
        assert_eq!(h.published.lock().unwrap().len(), 2);
        let published_cleared = h.published.lock().unwrap()[1].clone();
        assert!(published_cleared.is_some_and(|c| c.exposed_tools.is_empty()));
    }

    #[test]
    fn advertise_builtin_tools_false_preserves_plugin_tools() {
        let h = harness();
        // 预置：内置四件套 + 一个插件工具。
        let mut caps = builtin_capability_descriptor("home-win11");
        caps.exposed_tools.push(mobihop_proto::ExposedTool::new(
            "weather_query",
            "插件天气查询",
            mobihop_proto::ToolPermission::Read,
        ));
        let toml_value = capability_to_toml(&caps);
        let mut doc: Value = toml::from_str(base_config()).unwrap();
        doc.as_table_mut()
            .unwrap()
            .insert("agent_capabilities".into(), toml_value);
        fs::write(
            h.dir.path().join("node.toml"),
            toml::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();

        let off = h
            .store
            .set_sandbox(mhop_rpc::SandboxConfig {
                advertise_builtin_tools: Some(false),
                ..empty_update()
            })
            .unwrap();
        assert!(!off.capabilities_explicit);
        assert_eq!(off.advertised_tools, vec!["weather_query".to_string()]);

        let on = h
            .store
            .set_sandbox(mhop_rpc::SandboxConfig {
                advertise_builtin_tools: Some(true),
                ..empty_update()
            })
            .unwrap();
        assert!(on.capabilities_explicit);
        assert_eq!(on.advertised_tools.len(), 5);
        assert!(on.advertised_tools.contains(&"weather_query".to_string()));
    }

    #[test]
    fn set_sandbox_revision_conflict_is_rejected() {
        let h = harness();
        let path = h.dir.path().join("node.toml");
        let before = fs::read_to_string(&path).unwrap();
        let rev = revision_of(&before);

        let stale = h.store.set_sandbox_with_revision(
            mhop_rpc::SandboxConfig {
                command_read_only: Some(true),
                ..empty_update()
            },
            Some("deadbeef"),
        );
        assert!(
            matches!(stale, Err(ConfigStoreError::Conflict(_))),
            "{stale:?}"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            before,
            "冲突拒绝不得改盘"
        );

        let ok = h.store.set_sandbox_with_revision(
            mhop_rpc::SandboxConfig {
                command_read_only: Some(true),
                ..empty_update()
            },
            Some(&rev),
        );
        assert!(ok.is_ok(), "匹配 revision 必须放行: {ok:?}");
        assert_eq!(ok.unwrap().command_read_only, Some(true));
    }

    /// B-5 / B-6：读取视图如实回显命令策略、调用方白名单与有效别名。
    #[test]
    fn sandbox_view_reports_policy_callers_and_alias() {
        let h = harness();
        h.store
            .set_sandbox(mhop_rpc::SandboxConfig {
                command_read_only: Some(true),
                command_allow_list: Some(vec!["git".into()]),
                allowed_callers: Some(vec!["aabbccddeeff0011".into()]),
                ..empty_update()
            })
            .unwrap();
        let view = h.store.sandbox().unwrap();
        assert_eq!(view.command_read_only, Some(true));
        assert_eq!(
            view.command_allow_list.as_deref(),
            Some(&["git".to_string()][..])
        );
        assert_eq!(
            view.allowed_callers.as_deref(),
            Some(&["aabbccddeeff0011".to_string()][..])
        );
        assert_eq!(view.self_alias, "home-win11");
        assert_eq!(view.advertised_tools.len(), 4, "未显式配置时回显自动宣告");
        assert!(
            view.capabilities_explicit,
            "capabilities_explicit 绑定 UI 内置工具开关：默认自动宣告四件套即为开启"
        );
    }

    #[test]
    fn join_anchor_is_isolated_per_profile() {
        let tmp_root = tempfile::tempdir().unwrap();
        let dir = tmp_root.path().to_path_buf();
        let src_data = dir.join("src-data");
        fs::create_dir_all(&src_data).unwrap();
        let issuer_key = crate::device_admission::load_or_generate_issuer(&src_data).unwrap();
        let issuer_hex: String = issuer_key
            .public()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let sample_toml = "network_name = \"net-a\"\npsk = \"PSK-A-0123456789ABCDEF\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\ndata_dir = \".\"\n";
        let mut src_config: Config = toml::from_str(sample_toml).unwrap();
        src_config.data_dir = src_data.clone();
        crate::keystore::load_or_generate(&src_data).unwrap();
        let invite = crate::invite::build_node_invite(&src_config).unwrap();

        let target_path = dir.join("target.toml");
        fs::write(
            &target_path,
            format!(
                "network_name = \"net-b\"\npsk = \"PSK-B-0123456789ABCDEF\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.88.0.2/24\"\ndata_dir = \"{}\"\n",
                dir.display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let store = FileConfigStore::new(&target_path);
        // 先为网络 B 建档案（B 无锚点）。
        {
            let (text, cfg_b) = store.current().unwrap();
            assert!(text.contains("net-b"));
            let store_p = store.profile_store();
            let mut pf = store_p.load().unwrap();
            crate::profiles::ensure_profile_for_current(&mut pf, &cfg_b, &[]).unwrap();
            store_p.save(&pf).unwrap();
        }

        store
            .join(&NodeJoinRequest {
                link: invite.uri.clone(),
                confirm: true,
                virtual_ipv4: Some("10.77.0.9/24".into()),
            })
            .unwrap();
        let joined: Config = toml::from_str(&fs::read_to_string(&target_path).unwrap()).unwrap();
        assert_eq!(
            joined.trusted_issuer_pubkey.as_deref(),
            Some(issuer_hex.as_str())
        );

        // 切回 B：B 不带 A 的锚点。
        let pf = store.profile_store().load().unwrap();
        let b_profile = pf
            .profiles
            .iter()
            .find(|p| p.network_name == "net-b")
            .expect("B 档案存在");
        assert!(b_profile.trusted_issuer_pubkey.is_none());
        let b_toml = crate::profiles::activate_candidate(
            &fs::read_to_string(&target_path).unwrap(),
            b_profile,
        )
        .unwrap();
        assert!(
            !b_toml.contains("trusted_issuer_pubkey"),
            "切到 B 不得残留 A 锚点: {b_toml}"
        );

        // 切回 A：A 的档案带回了正确锚点。
        let a_profile = pf
            .profiles
            .iter()
            .find(|p| p.network_name == joined.network_name)
            .expect("A 档案存在");
        assert_eq!(
            a_profile.trusted_issuer_pubkey.as_deref(),
            Some(issuer_hex.as_str())
        );
        let a_toml = crate::profiles::activate_candidate(&b_toml, a_profile).unwrap();
        assert!(a_toml.contains(&format!("trusted_issuer_pubkey = \"{issuer_hex}\"")));

        // 清空当前网络也不残留锚点。
        let cleared = crate::profiles::clear_active_network_candidate(&a_toml).unwrap();
        assert!(!cleared.contains("trusted_issuer_pubkey"));
        let _ = fs::remove_dir_all(&dir);
    }
}
