//! `mhop-plugin.toml` 的强类型表示、解析与严格校验。
//!
//! 纪律：
//! - Manifest 是**声明**，不是可信执行代码；仍未签名时只能用于本地开发。
//! - 校验必须拒绝路径穿越、未知字段、越界 subtype/port、非法 semver，
//!   避免后续运行时把“看起来能解析”的包当成安全包。
//! - 这里不读取插件文件内容；包完整性由安装层检查和后续签名层负责。

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::config::{validate_schema, PluginConfig};
use crate::error::PluginError;

pub const MANIFEST_FILE: &str = "mhop-plugin.toml";
pub const MANIFEST_VERSION: u32 = 1;
const MAX_ID_LEN: usize = 128;
const MAX_ID_SEGMENT_LEN: usize = 63;
const MAX_DESCRIPTION_LEN: usize = 256;

/// 插件 Manifest。字段与 `docs/mhop-plugin.schema.json` 对齐。
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    #[serde(default = "default_manifest_version")]
    pub manifest_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub min_mobihop_version: Option<String>,
    #[serde(default)]
    pub supported_os: Vec<String>,
    pub plugin_type: PluginType,
    pub runtime: Runtime,
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// 是否声明支持「开机加载」：节点以系统服务开机（未登录）时自动加载该插件服务。
    /// 仅 `native-companion` 运行时可用；缺省 false（如中继部署不需要，卡片不显示开关）。
    #[serde(default)]
    pub boot_load: bool,
    /// 是否允许把 Native Companion 工具暴露给智能体 / MCP 工具桥（`mcp-bridge`）。
    /// 缺省 true 保持其它插件历史兼容；纯界面编排或含云端高危写能力的插件显式设 false，
    /// 此时 `PluginRuntimeSet` 既不启动 Companion 子进程，也不向 `McpBridge` 注册工具。
    #[serde(default)]
    pub expose_to_agent: Option<bool>,
    #[serde(default)]
    pub ui: Option<UiExtension>,
    /// Declarative 运行时配置（仅 `runtime = "declarative"`）。
    #[serde(default)]
    pub declarative: Option<DeclarativeConfig>,
    /// External Service 运行时配置；缺省按 MCP 处理。
    #[serde(default)]
    pub external: Option<ExternalConfig>,
    /// 插件声明的非敏感配置；缺省表示该插件没有可配置项。
    #[serde(default)]
    pub config: Option<PluginConfig>,
    #[serde(default)]
    pub permissions: Permissions,
    #[serde(default)]
    pub dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub signature: Option<Signature>,
    #[serde(default)]
    pub update_url: Option<String>,
}

fn default_manifest_version() -> u32 {
    MANIFEST_VERSION
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PluginType {
    NetworkConnector,
    ApplicationAdapter,
    AgentConnector,
    Workflow,
    UiExtension,
}

impl PluginType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetworkConnector => "network-connector",
            Self::ApplicationAdapter => "application-adapter",
            Self::AgentConnector => "agent-connector",
            Self::Workflow => "workflow",
            Self::UiExtension => "ui-extension",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Runtime {
    Declarative,
    WasmComponent,
    NativeCompanion,
    ExternalService,
}

impl Runtime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Declarative => "declarative",
            Self::WasmComponent => "wasm-component",
            Self::NativeCompanion => "native-companion",
            Self::ExternalService => "external-service",
        }
    }
}

/// 插件界面的打开方式（Manifest `[ui] window`）：
/// - `embedded`（缺省）：控制台页内沙箱面板，与历史行为一致；
/// - `standalone`：点「打开界面」开独立宿主窗口（浏览器新标签 / 桌面壳独立窗），不占控制台页面版面；
/// - `both`：优先独立窗，独立窗不可用时回退页内面板。
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum UiWindowMode {
    #[default]
    Embedded,
    Standalone,
    Both,
}

impl UiWindowMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::Standalone => "standalone",
            Self::Both => "both",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct UiExtension {
    #[serde(default)]
    pub index: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    /// 界面打开方式；缺省 `embedded`，旧包行为不变。
    #[serde(default)]
    pub window: UiWindowMode,
}

/// Declarative 运行时：只声明服务映射，不携带可执行代码。
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeConfig {
    #[serde(default)]
    pub services: Vec<DeclarativeService>,
}

/// 一个声明式 TCP/UDP 服务映射。
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeService {
    /// 服务名，仅用于展示与诊断。
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub protocol: ServiceProtocol,
    /// Core 在本机 127.0.0.1 上监听的端口。
    pub listen_port: u16,
    /// 上游目标主机（域名、IPv4 或 IPv6）。
    pub target_host: String,
    /// 上游目标端口。
    pub target_port: u16,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceProtocol {
    Tcp,
    Udp,
}

impl ServiceProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// External Service 运行时配置。
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalConfig {
    #[serde(default)]
    pub protocol: ExternalProtocol,
}

impl Default for ExternalConfig {
    fn default() -> Self {
        Self {
            protocol: ExternalProtocol::Mcp,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExternalProtocol {
    #[default]
    Mcp,
    A2a,
}

impl ExternalProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::A2a => "a2a",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
}

/// 权限声明。未列出的能力一律拒绝；数组型权限表示“允许请求的范围”。
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Permissions {
    pub network_read: bool,
    pub network_send: bool,
    pub network_service_register: bool,
    pub network_connect: bool,
    pub network_udp_hook_ports: Vec<u16>,
    pub device_read: bool,
    pub agent_read: bool,
    pub agent_task: bool,
    pub workspace_files_read: Vec<String>,
    pub workspace_files_write: Vec<String>,
    pub workspace_git: bool,
    pub events_subscribe: Vec<String>,
    pub gossip_meta_keys: Vec<String>,
    pub packet_subtypes: Vec<u16>,
    /// Native Companion 本地 RPC（独立进程）能力。
    pub native_rpc: bool,
    /// Phase 7：允许通过 Host Function 启动受管进程（argv 数组，不拼 shell）。
    pub agent_process: bool,
    /// Phase 7：允许通过 Host Function 打开 / 写入 / 改变尺寸 / 关闭 PTY。
    pub agent_pty: bool,
    /// Phase 7：允许通过 Host Function 管理智能体会话（创建 / 附着 / 中断 / 终止）。
    pub agent_session_control: bool,
    /// Phase 7：允许通过 Host Function 为本地 HTTP 服务开受控回环反代。
    pub agent_web_proxy: bool,
    /// P2-1 ①：允许通过 Host Function 发起到字面量回环 / localhost 的
    /// HTTP 请求。只允许 http（不允许 https / 域名 / 重定向），并受
    /// 方法、头、请求体、响应体和超时限制。
    pub http_loopback: bool,
    /// E-4：允许组件向 mesh **贡献工具**（`declare-tools` / `handle-call`）。
    ///
    /// 授予后该插件的工具会出现在本机 MCP 桥与签名描述符里，**远端节点也能调用**
    /// —— 这是扩大攻击面的权限，必须显式授予。
    pub agent_tool: bool,
    /// Phase 3：允许 Native Companion 读取宿主传入的受控数据目录（`MHOP_DATA_DIR`），
    /// 仅用于兼容迁移 `<data_dir>/relay-secrets/` 等既有本机数据文件。
    ///
    /// 数据目录本身不授予任意文件读写；Companion 仍是拥有当前用户权限的独立进程。
    pub native_data_dir: bool,
    /// Phase 3：允许插件 UI 经宿主二次确认后，请求把「中继到达点 / 优选连接 IP」
    /// 写入本机节点配置（宿主走 Core 唯一写路径与 revision 乐观锁，插件不能直接写）。
    pub relay_apply: bool,
}

impl Permissions {
    /// 请求了哪些权限（用于 CLI 展示和授权校验）。
    pub fn requested_keys(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        if self.network_read {
            keys.push("network.read");
        }
        if self.network_send {
            keys.push("network.send");
        }
        if self.network_service_register {
            keys.push("network.service.register");
        }
        if self.network_connect {
            keys.push("network.connect");
        }
        if !self.network_udp_hook_ports.is_empty() {
            keys.push("network.udp.hook");
        }
        if self.device_read {
            keys.push("device.read");
        }
        if self.agent_read {
            keys.push("agent.read");
        }
        if self.agent_task {
            keys.push("agent.task");
        }
        if !self.workspace_files_read.is_empty() {
            keys.push("workspace.files.read");
        }
        if !self.workspace_files_write.is_empty() {
            keys.push("workspace.files.write");
        }
        if self.workspace_git {
            keys.push("workspace.git");
        }
        if !self.events_subscribe.is_empty() {
            keys.push("events.subscribe");
        }
        if !self.gossip_meta_keys.is_empty() {
            keys.push("gossip.meta.write");
        }
        if !self.packet_subtypes.is_empty() {
            keys.push("network.packet.subtypes");
        }
        if self.native_rpc {
            keys.push("native.rpc");
        }
        if self.agent_process {
            keys.push("agent.process");
        }
        if self.agent_pty {
            keys.push("agent.pty");
        }
        if self.agent_session_control {
            keys.push("agent.session.control");
        }
        if self.agent_web_proxy {
            keys.push("agent.web_proxy");
        }
        if self.http_loopback {
            keys.push("http.loopback");
        }
        if self.agent_tool {
            keys.push("agent.tool");
        }
        if self.native_data_dir {
            keys.push("native.data_dir");
        }
        if self.relay_apply {
            keys.push("relay.apply");
        }
        keys
    }

    /// 某个权限键是否已授予。
    ///
    /// 这是运行时**唯一**的权限判定入口：UI 桥、事件授权和状态展示都调用
    /// 这里，避免同一组键在多个 crate 里各写一份 `match` 后逐渐漂移。
    /// 未知键一律拒绝。
    pub fn allows(&self, key: &str) -> bool {
        match key {
            "network.read" => self.network_read,
            "network.send" => self.network_send,
            "network.service.register" => self.network_service_register,
            "network.connect" => self.network_connect,
            "network.udp.hook" => !self.network_udp_hook_ports.is_empty(),
            "device.read" => self.device_read,
            "agent.read" => self.agent_read,
            "agent.task" => self.agent_task,
            "workspace.files.read" => !self.workspace_files_read.is_empty(),
            "workspace.files.write" => !self.workspace_files_write.is_empty(),
            "workspace.git" => self.workspace_git,
            "events.subscribe" => !self.events_subscribe.is_empty(),
            "gossip.meta.write" => !self.gossip_meta_keys.is_empty(),
            "network.packet.subtypes" => !self.packet_subtypes.is_empty(),
            "native.rpc" => self.native_rpc,
            "agent.process" => self.agent_process,
            "agent.pty" => self.agent_pty,
            "agent.session.control" => self.agent_session_control,
            "agent.web_proxy" => self.agent_web_proxy,
            "http.loopback" => self.http_loopback,
            "agent.tool" => self.agent_tool,
            "native.data_dir" => self.native_data_dir,
            "relay.apply" => self.relay_apply,
            _ => false,
        }
    }

    /// 该键是否是本版本 Manifest 认识的权限键。
    ///
    /// 与 [Self::allows] 共用同一张表；新增权限必须有运行时消费点，否则只会在
    /// 授权界面出现一个永远不会生效的开关。
    pub fn is_known_key(key: &str) -> bool {
        const KEYS: &[&str] = &[
            "network.read",
            "network.send",
            "network.service.register",
            "network.connect",
            "network.udp.hook",
            "network.packet.subtypes",
            "device.read",
            "agent.read",
            "agent.task",
            "workspace.files.read",
            "workspace.files.write",
            "workspace.git",
            "events.subscribe",
            "gossip.meta.write",
            "native.rpc",
            "agent.process",
            "agent.pty",
            "agent.session.control",
            "agent.web_proxy",
            "http.loopback",
            "agent.tool",
            "native.data_dir",
            "relay.apply",
        ];
        KEYS.contains(&key)
    }

    /// 授予一项权限（数组型权限复制 `requested` 中声明的完整范围）。
    ///
    /// 注意：授权是**全量或无**的——[Self::from_grant_keys] 会要求授予集合
    /// 覆盖 Manifest 声明的全部请求权限，否则返回 `PermissionsNotGranted`。
    pub fn grant_from(&mut self, requested: &Self, key: &str) -> Result<(), PluginError> {
        match key {
            "network.read" => self.network_read = true,
            "network.send" => self.network_send = true,
            "network.service.register" => self.network_service_register = true,
            "network.connect" => self.network_connect = true,
            "network.udp.hook" => {
                self.network_udp_hook_ports = requested.network_udp_hook_ports.clone()
            }
            "device.read" => self.device_read = true,
            "agent.read" => self.agent_read = true,

            "agent.task" => self.agent_task = true,
            "workspace.files.read" => {
                self.workspace_files_read = requested.workspace_files_read.clone()
            }
            "workspace.files.write" => {
                self.workspace_files_write = requested.workspace_files_write.clone()
            }
            "workspace.git" => self.workspace_git = true,
            "events.subscribe" => self.events_subscribe = requested.events_subscribe.clone(),
            "gossip.meta.write" => self.gossip_meta_keys = requested.gossip_meta_keys.clone(),
            "network.packet.subtypes" => self.packet_subtypes = requested.packet_subtypes.clone(),

            "native.rpc" => self.native_rpc = true,
            "agent.process" => self.agent_process = true,
            "agent.pty" => self.agent_pty = true,
            "agent.session.control" => self.agent_session_control = true,
            "agent.web_proxy" => self.agent_web_proxy = true,
            "http.loopback" => self.http_loopback = true,
            "agent.tool" => self.agent_tool = true,
            "native.data_dir" => self.native_data_dir = true,
            "relay.apply" => self.relay_apply = true,
            other => return Err(PluginError::UnknownPermission(other.to_string())),
        }
        Ok(())
    }

    /// 已授予的权限是否覆盖全部请求权限。
    pub fn covers(&self, requested: &Self) -> bool {
        (!requested.network_read || self.network_read)
            && (!requested.network_send || self.network_send)
            && (!requested.network_service_register || self.network_service_register)
            && (!requested.network_connect || self.network_connect)
            && requested
                .network_udp_hook_ports
                .iter()
                .all(|p| self.network_udp_hook_ports.contains(p))
            && (!requested.device_read || self.device_read)
            && (!requested.agent_read || self.agent_read)
            && (!requested.agent_task || self.agent_task)
            && requested
                .workspace_files_read
                .iter()
                .all(|p| self.workspace_files_read.contains(p))
            && requested
                .workspace_files_write
                .iter()
                .all(|p| self.workspace_files_write.contains(p))
            && (!requested.workspace_git || self.workspace_git)
            && requested
                .events_subscribe
                .iter()
                .all(|t| self.events_subscribe.contains(t))
            && requested
                .gossip_meta_keys
                .iter()
                .all(|k| self.gossip_meta_keys.contains(k))
            && requested
                .packet_subtypes
                .iter()
                .all(|s| self.packet_subtypes.contains(s))
            && (!requested.native_rpc || self.native_rpc)
            && (!requested.agent_process || self.agent_process)
            && (!requested.agent_pty || self.agent_pty)
            && (!requested.agent_session_control || self.agent_session_control)
            && (!requested.agent_web_proxy || self.agent_web_proxy)
            && (!requested.http_loopback || self.http_loopback)
            && (!requested.agent_tool || self.agent_tool)
            && (!requested.native_data_dir || self.native_data_dir)
            && (!requested.relay_apply || self.relay_apply)
    }

    /// 从空权限集开始，按 `--grant` 列表逐项授予。
    ///
    /// 授权模型是全量或无：只要还有一项请求权限没被授予，就整体失败。
    /// 这是刻意的——部分授权需要在每个强制点重新计算“允许集合”，
    /// 容易出现“声明了范围但漏了校验点”的漏洞。
    pub fn from_grant_keys(requested: &Self, keys: &[String]) -> Result<Self, PluginError> {
        let mut granted = Self::default();
        for key in keys {
            granted.grant_from(requested, key)?;
        }
        if !granted.covers(requested) {
            return Err(PluginError::PermissionsNotGranted(
                requested.requested_keys().join(", "),
            ));
        }
        Ok(granted)
    }

    fn validate(&self, id: &str) -> Result<(), PluginError> {
        validate_ports(id, &self.network_udp_hook_ports)?;
        validate_subtypes(id, &self.packet_subtypes)?;
        for path in self
            .workspace_files_read
            .iter()
            .chain(self.workspace_files_write.iter())
        {
            validate_workspace_path(id, path)?;
        }
        if self.events_subscribe.iter().any(|s| s.trim().is_empty()) {
            return Err(PluginError::ManifestInvalid(format!(
                "plugin {id}: event topic must not be empty"
            )));
        }
        if self.gossip_meta_keys.iter().any(|s| s.trim().is_empty()) {
            return Err(PluginError::ManifestInvalid(format!(
                "plugin {id}: gossip meta key must not be empty"
            )));
        }
        Ok(())
    }
}

impl PluginManifest {
    /// 从 TOML 文本解析并校验。
    pub fn from_toml_str(text: &str) -> Result<Self, PluginError> {
        let manifest: Self =
            toml::from_str(text).map_err(|e| PluginError::ManifestParse(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// 是否向智能体 / MCP 工具桥（`mcp-bridge`）暴露 Native Companion 工具。
    /// 未显式声明 `expose_to_agent` 时默认 true，保持既有 native 插件兼容。
    pub fn exposes_to_agent(&self) -> bool {
        self.expose_to_agent.unwrap_or(true)
    }

    /// 校验已解析的 Manifest。
    pub fn validate(&self) -> Result<(), PluginError> {
        if self.manifest_version != MANIFEST_VERSION {
            return Err(PluginError::ManifestVersion {
                found: self.manifest_version,
                supported: MANIFEST_VERSION,
            });
        }
        validate_id(&self.id)?;
        if self.name.trim().is_empty() || self.name.chars().count() > 64 {
            return Err(PluginError::ManifestInvalid(
                "name must be 1..=64 characters".into(),
            ));
        }
        if let Some(desc) = &self.description {
            if desc.chars().count() > MAX_DESCRIPTION_LEN {
                return Err(PluginError::ManifestInvalid(format!(
                    "description exceeds {MAX_DESCRIPTION_LEN} characters"
                )));
            }
        }
        Version::parse(&self.version)
            .map_err(|e| PluginError::ManifestInvalid(format!("version is not semver: {e}")))?;
        if let Some(min) = &self.min_mobihop_version {
            let min = Version::parse(min).map_err(|e| {
                PluginError::ManifestInvalid(format!("min_mobihop_version is not semver: {e}"))
            })?;
            let current = Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| {
                PluginError::ManifestInvalid(format!("current MobiHop version is invalid: {e}"))
            })?;
            if min > current {
                return Err(PluginError::MobiHopTooOld {
                    id: self.id.clone(),
                    required: min.to_string(),
                    current: current.to_string(),
                });
            }
        }
        if !self.supported_os.is_empty() {
            let allowed = ["windows", "linux", "macos", "android"];
            if let Some(bad) = self
                .supported_os
                .iter()
                .find(|os| !allowed.contains(&os.as_str()))
            {
                return Err(PluginError::ManifestInvalid(format!(
                    "unsupported OS {bad:?}; allowed: windows, linux, macos, android"
                )));
            }
            let unique: BTreeSet<_> = self.supported_os.iter().collect();
            if unique.len() != self.supported_os.len() {
                return Err(PluginError::ManifestInvalid(
                    "supported_os contains duplicates".into(),
                ));
            }
        }
        self.validate_entrypoint()?;
        if self.boot_load && self.runtime != Runtime::NativeCompanion {
            return Err(PluginError::ManifestInvalid(
                "boot_load is only supported for native-companion plugins".into(),
            ));
        }
        if self.expose_to_agent.is_some() && self.runtime != Runtime::NativeCompanion {
            return Err(PluginError::ManifestInvalid(
                "expose_to_agent is only supported for native-companion plugins".into(),
            ));
        }
        self.validate_runtime_config()?;
        if let Some(config) = &self.config {
            validate_schema(config).map_err(|error| {
                PluginError::ManifestInvalid(format!("plugin {}: {error}", self.id))
            })?;
        }
        if let Some(ui) = &self.ui {
            let index = ui.index.as_deref().ok_or_else(|| {
                PluginError::ManifestInvalid("ui.index is required when [ui] is present".into())
            })?;
            if !is_safe_relative(index) {
                return Err(PluginError::UnsafePath(index.to_string()));
            }
        }
        for key in [&self.homepage, &self.repository, &self.update_url]
            .into_iter()
            .flatten()
        {
            if !is_http_url(key) {
                return Err(PluginError::ManifestInvalid(format!(
                    "not an http(s) URL: {key}"
                )));
            }
        }
        for (dependency, range) in &self.dependencies {
            validate_id(dependency)?;
            VersionReq::parse(range).map_err(|e| {
                PluginError::ManifestInvalid(format!(
                    "invalid dependency range for {dependency}: {e}"
                ))
            })?;
        }
        if let Some(signature) = &self.signature {
            if let Some(algorithm) = &signature.algorithm {
                if algorithm != "ed25519" {
                    return Err(PluginError::ManifestInvalid(format!(
                        "unsupported signature algorithm {algorithm:?}; only ed25519"
                    )));
                }
            }
        }
        self.permissions.validate(&self.id)?;
        Ok(())
    }

    fn validate_entrypoint(&self) -> Result<(), PluginError> {
        match self.runtime {
            Runtime::Declarative => {
                if let Some(entrypoint) = &self.entrypoint {
                    if !is_safe_relative(entrypoint) {
                        return Err(PluginError::UnsafePath(entrypoint.clone()));
                    }
                }
            }
            Runtime::WasmComponent | Runtime::NativeCompanion => {
                let entrypoint = self.entrypoint.as_deref().ok_or_else(|| {
                    PluginError::ManifestInvalid(format!(
                        "runtime {} requires entrypoint",
                        self.runtime.as_str()
                    ))
                })?;
                if !is_safe_relative(entrypoint) {
                    return Err(PluginError::UnsafePath(entrypoint.to_string()));
                }
            }
            Runtime::ExternalService => {
                let entrypoint = self.entrypoint.as_deref().ok_or_else(|| {
                    PluginError::ManifestInvalid(
                        "runtime external-service requires entrypoint URL".into(),
                    )
                })?;
                if !is_http_url(entrypoint) {
                    return Err(PluginError::ManifestInvalid(
                        "external-service entrypoint must be http(s)".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_runtime_config(&self) -> Result<(), PluginError> {
        match self.runtime {
            Runtime::Declarative => {
                if self.external.is_some() {
                    return Err(PluginError::ManifestInvalid(
                        "declarative plugin cannot declare [external]".into(),
                    ));
                }
                let config = self.declarative.as_ref().ok_or_else(|| {
                    PluginError::ManifestInvalid(
                        "runtime declarative requires a [declarative] section".into(),
                    )
                })?;
                if config.services.is_empty() {
                    return Err(PluginError::ManifestInvalid(
                        "runtime declarative requires at least one service".into(),
                    ));
                }
                if config.services.len() > 16 {
                    return Err(PluginError::ManifestInvalid(
                        "declarative plugin supports at most 16 services".into(),
                    ));
                }
                let mut names = BTreeSet::new();
                let mut ports = BTreeSet::new();
                for service in &config.services {
                    validate_service_name(&service.name)?;
                    if !names.insert(service.name.as_str()) {
                        return Err(PluginError::ManifestInvalid(format!(
                            "duplicate declarative service name {:?}",
                            service.name
                        )));
                    }
                    if service.listen_port == 0 || service.target_port == 0 {
                        return Err(PluginError::ManifestInvalid(
                            "declarative service ports must be 1..=65535".into(),
                        ));
                    }
                    if !ports.insert(service.listen_port) {
                        return Err(PluginError::ManifestInvalid(format!(
                            "duplicate declarative listen port {}",
                            service.listen_port
                        )));
                    }
                    if let Some(description) = &service.description {
                        if description.chars().count() > MAX_DESCRIPTION_LEN {
                            return Err(PluginError::ManifestInvalid(format!(
                                "declarative service description exceeds {MAX_DESCRIPTION_LEN} characters"
                            )));
                        }
                    }
                    validate_target_host(&service.target_host)?;
                }
            }
            Runtime::ExternalService => {
                if self.declarative.is_some() {
                    return Err(PluginError::ManifestInvalid(
                        "external-service plugin cannot declare [declarative]".into(),
                    ));
                }
            }
            Runtime::WasmComponent => {
                if self.declarative.is_some() || self.external.is_some() {
                    return Err(PluginError::ManifestInvalid(
                        "wasm-component plugin cannot declare [declarative] or [external]".into(),
                    ));
                }
            }
            Runtime::NativeCompanion => {
                if self.declarative.is_some() || self.external.is_some() {
                    return Err(PluginError::ManifestInvalid(
                        "native-companion plugin cannot declare [declarative] or [external]".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// 是否缺少可用于分发的签名材料。Phase 2 只允许本地未验证安装。
    pub fn is_unsigned(&self) -> bool {
        match &self.signature {
            None => true,
            Some(signature) => {
                signature
                    .public_key
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                    || signature
                        .signature
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    || signature
                        .hash
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
            }
        }
    }

    /// 需要随包存在的文件（相对路径）。
    pub fn required_package_files(&self) -> Vec<&str> {
        let mut files = Vec::new();
        if let Some(entrypoint) = &self.entrypoint {
            if self.runtime != Runtime::ExternalService {
                files.push(entrypoint.as_str());
            }
        }
        if let Some(ui) = &self.ui {
            if let Some(index) = &ui.index {
                files.push(index.as_str());
            }
        }
        files
    }
}

fn validate_id(id: &str) -> Result<(), PluginError> {
    if id.len() > MAX_ID_LEN {
        return Err(PluginError::ManifestInvalid(format!(
            "id exceeds {MAX_ID_LEN} bytes"
        )));
    }
    let parts: Vec<&str> = id.split('.').collect();
    if parts.len() < 2 {
        return Err(PluginError::ManifestInvalid(
            "id must use reverse-domain style, e.g. com.example.plugin".into(),
        ));
    }
    for part in parts {
        if part.is_empty() || part.len() > MAX_ID_SEGMENT_LEN {
            return Err(PluginError::ManifestInvalid(
                "id segments must be 1..=63 characters".into(),
            ));
        }
        let mut chars = part.chars();
        let Some(first) = chars.next() else {
            return Err(PluginError::ManifestInvalid("empty id segment".into()));
        };
        if !first.is_ascii_lowercase()
            || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(PluginError::ManifestInvalid(format!(
                "invalid id segment {part:?}"
            )));
        }
    }
    Ok(())
}

fn validate_workspace_path(id: &str, value: &str) -> Result<(), PluginError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(PluginError::ManifestInvalid(format!(
            "plugin {id}: workspace file path must not be empty or contain NUL"
        )));
    }
    if Path::new(value)
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(PluginError::ManifestInvalid(format!(
            "plugin {id}: workspace file path must not contain '..': {value:?}"
        )));
    }
    Ok(())
}

fn validate_ports(id: &str, ports: &[u16]) -> Result<(), PluginError> {
    if ports.contains(&0) {
        return Err(PluginError::ManifestInvalid(format!(
            "plugin {id}: UDP hook port 0 is invalid"
        )));
    }
    let unique: BTreeSet<_> = ports.iter().collect();
    if unique.len() != ports.len() {
        return Err(PluginError::ManifestInvalid(format!(
            "plugin {id}: duplicate UDP hook port"
        )));
    }
    Ok(())
}

fn validate_subtypes(id: &str, subtypes: &[u16]) -> Result<(), PluginError> {
    if subtypes
        .iter()
        .any(|subtype| !(0x10..=0xff).contains(subtype))
    {
        return Err(PluginError::ManifestInvalid(format!(
            "plugin {id}: packet subtypes must be in 0x10..=0xFF"
        )));
    }
    let unique: BTreeSet<_> = subtypes.iter().collect();
    if unique.len() != subtypes.len() {
        return Err(PluginError::ManifestInvalid(format!(
            "plugin {id}: duplicate packet subtype"
        )));
    }
    Ok(())
}

fn validate_service_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty() || name.len() > 64 {
        return Err(PluginError::ManifestInvalid(
            "declarative service name must be 1..=64 bytes".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(PluginError::ManifestInvalid(format!(
            "invalid declarative service name {name:?}"
        )));
    }
    Ok(())
}

fn validate_target_host(host: &str) -> Result<(), PluginError> {
    if host.is_empty() || host.len() > 253 || host.contains('\0') {
        return Err(PluginError::ManifestInvalid(
            "declarative target_host must be 1..=253 bytes and contain no NUL".into(),
        ));
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c == '/' || c == '\\' || c == '@')
    {
        return Err(PluginError::ManifestInvalid(format!(
            "declarative target_host is not a host name or address: {host:?}"
        )));
    }
    Ok(())
}

fn is_safe_relative(value: &str) -> bool {
    if value.trim().is_empty() || value.contains('\\') || value.contains('\0') {
        return false;
    }
    let path = Path::new(value);
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

fn is_http_url(value: &str) -> bool {
    value.starts_with("https://") || value.starts_with("http://")
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../docs/mhop-plugin.example.toml");
    /// 不带 `[config]` 的完整示例，用于测试追加配置块。
    const BASE: &str = include_str!("../../../docs/mhop-plugin.declarative.example.toml");

    #[test]
    fn example_manifest_is_valid() {
        let manifest = PluginManifest::from_toml_str(EXAMPLE).unwrap();
        assert_eq!(manifest.id, "com.example.lan-broadcast");
        assert_eq!(manifest.plugin_type, PluginType::NetworkConnector);
        assert_eq!(manifest.runtime, Runtime::WasmComponent);
        assert_eq!(manifest.permissions.packet_subtypes, vec![16]);
        assert!(manifest.is_unsigned());
    }

    #[test]
    fn unknown_top_level_field_is_rejected() {
        let text = EXAMPLE.replace(
            "manifest_version = 1",
            "manifest_version = 1\nsurprise = true",
        );
        let err = PluginManifest::from_toml_str(&text).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn invalid_id_and_version_are_rejected() {
        let mut manifest: PluginManifest = toml::from_str(EXAMPLE).unwrap();
        manifest.id = "Example".into();
        assert!(manifest.validate().is_err());
        manifest.id = "com.example.demo".into();
        manifest.version = "not-semver".into();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn unsafe_entrypoint_is_rejected() {
        let mut manifest: PluginManifest = toml::from_str(EXAMPLE).unwrap();
        manifest.entrypoint = Some("../escape.wasm".into());
        let err = manifest.validate().unwrap_err();
        assert!(matches!(err, PluginError::UnsafePath(_)));
    }

    #[test]
    fn invalid_subtypes_and_duplicate_ports_are_rejected() {
        let mut manifest: PluginManifest = toml::from_str(EXAMPLE).unwrap();
        manifest.permissions.packet_subtypes = vec![0x0f];
        assert!(manifest.validate().is_err());
        manifest.permissions.packet_subtypes = vec![0x10];
        manifest.permissions.network_udp_hook_ports = vec![25565, 25565];
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn permission_grant_must_cover_requested_set() {
        let manifest = PluginManifest::from_toml_str(EXAMPLE).unwrap();
        let granted = Permissions::from_grant_keys(
            &manifest.permissions,
            &["network.read".into(), "network.send".into()],
        )
        .unwrap_err();
        assert!(matches!(granted, PluginError::PermissionsNotGranted(_)));

        let granted = Permissions::from_grant_keys(&manifest.permissions, &["network.read".into()]);
        assert!(granted.is_err());
        let granted = Permissions::from_grant_keys(
            &manifest.permissions,
            &manifest
                .permissions
                .requested_keys()
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(granted.covers(&manifest.permissions));
        assert_eq!(
            granted.network_udp_hook_ports,
            manifest.permissions.network_udp_hook_ports
        );
        assert_eq!(
            granted.packet_subtypes,
            manifest.permissions.packet_subtypes
        );
    }

    #[test]
    fn permission_allow_table_is_the_single_source_of_truth() {
        let mut granted = Permissions::default();
        assert!(!granted.allows("network.read"));
        assert!(!granted.allows("definitely.unknown"));
        granted.network_read = true;
        granted.agent_task = true;
        granted.network_udp_hook_ports = vec![9000];
        assert!(granted.allows("network.read"));
        assert!(granted.allows("agent.task"));
        assert!(granted.allows("network.udp.hook"));
        assert!(Permissions::is_known_key("network.read"));
        assert!(!Permissions::is_known_key("plugin.self.get"));

        // 已删除的无消费点权限键必须被拒绝，而不是静默接受后永不生效。
        for dead in ["agent.session", "audit.write", "audit.export"] {
            assert!(!Permissions::is_known_key(dead));
            let err = granted
                .grant_from(&Permissions::default(), dead)
                .unwrap_err();
            assert!(matches!(err, PluginError::UnknownPermission(_)));
        }
    }

    #[test]
    fn workspace_path_traversal_is_rejected() {
        let mut manifest: PluginManifest = toml::from_str(EXAMPLE).unwrap();
        manifest.permissions.workspace_files_read = vec!["../secret".into()];
        assert!(manifest.validate().is_err());
        manifest.permissions.workspace_files_read = vec!["/var/lib/mobihop-plugin".into()];
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn external_service_requires_http_entrypoint() {
        let mut manifest: PluginManifest = toml::from_str(EXAMPLE).unwrap();
        manifest.runtime = Runtime::ExternalService;
        manifest.entrypoint = Some("plugin.wasm".into());
        assert!(manifest.validate().is_err());
        manifest.entrypoint = Some("https://example.com/mcp".into());
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn declarative_requires_valid_service_mapping() {
        let mut manifest: PluginManifest = toml::from_str(EXAMPLE).unwrap();
        manifest.runtime = Runtime::Declarative;
        manifest.entrypoint = None;
        assert!(manifest.validate().is_err());
        manifest.declarative = Some(DeclarativeConfig {
            services: vec![DeclarativeService {
                name: "web".into(),
                description: None,
                protocol: ServiceProtocol::Tcp,
                listen_port: 18080,
                target_host: "127.0.0.1".into(),
                target_port: 8080,
            }],
        });
        assert!(manifest.validate().is_ok());
        manifest.external = Some(ExternalConfig::default());
        assert!(manifest.validate().is_err());
        manifest.external = None;
        manifest.declarative.as_mut().unwrap().services[0].target_host = "bad host".into();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn agent_tool_permission_is_grantable_and_enforced() {
        // E-4：贡献 mesh 工具必须显式授予 `agent.tool`。
        assert!(Permissions::is_known_key("agent.tool"));
        let requested = Permissions {
            agent_tool: true,
            ..Default::default()
        };
        assert_eq!(requested.requested_keys(), vec!["agent.tool"]);
        // 未授予 ⇒ 整体失败（全量或无）。
        assert!(Permissions::from_grant_keys(&requested, &[]).is_err());
        let granted = Permissions::from_grant_keys(&requested, &["agent.tool".into()]).unwrap();
        assert!(granted.agent_tool);
        assert!(granted.allows("agent.tool"));
        // 未请求的权限不得被授予。
        assert!(!Permissions::default().allows("agent.tool"));
    }

    /// Phase 3：内置中继部署插件的 Manifest 必须能解析，且声明了异步 Companion
    /// 所需权限（native.rpc / native.data_dir / relay.apply）与三页签 UI。
    #[test]
    fn relay_deploy_bundled_manifest_is_valid() {
        let text = include_str!("../../../plugins/relay-deploy/plugin/mhop-plugin.toml");
        let manifest = PluginManifest::from_toml_str(text).unwrap();
        assert_eq!(manifest.id, "com.mobihop.relay-deploy");
        assert!(matches!(manifest.runtime, Runtime::NativeCompanion));
        assert!(
            !manifest.exposes_to_agent(),
            "中继部署含云端写/删除能力，不得向 mcp-bridge 智能体工具桥暴露工具"
        );
        // Manifest 版本必须与 Companion crate 版本一致（serverInfo 返回 crate 版本）。
        let companion_cargo = include_str!("../../../plugins/relay-deploy/companion/Cargo.toml");
        let expected_cargo_line = format!("version = \"{}\"", manifest.version);
        assert!(
            companion_cargo
                .lines()
                .any(|line| line.trim() == expected_cargo_line),
            "Companion Cargo.toml version 必须与插件 Manifest {} 一致",
            manifest.version
        );
        let ui = manifest.ui.as_ref().expect("ui");
        assert_eq!(ui.window, UiWindowMode::Both);
        assert_eq!(ui.title.as_deref(), Some("中继部署"));
        let keys = manifest.permissions.requested_keys();
        for expected in ["native.rpc", "native.data_dir", "relay.apply"] {
            assert!(keys.contains(&expected), "missing permission {expected}");
        }
        assert!(manifest.validate().is_ok());
    }

    /// Phase 3：`native.data_dir` 与 `relay.apply` 可授予且必须被显式覆盖。
    #[test]
    fn phase3_permissions_are_grantable_and_covered() {
        for key in ["native.data_dir", "relay.apply"] {
            assert!(Permissions::is_known_key(key), "{key} 必须已知");
            let requested = Permissions {
                native_data_dir: key == "native.data_dir",
                relay_apply: key == "relay.apply",
                ..Default::default()
            };
            assert_eq!(requested.requested_keys(), vec![key]);
            assert!(Permissions::from_grant_keys(&requested, &[]).is_err());
            let granted = Permissions::from_grant_keys(&requested, &[key.to_string()]).unwrap();
            assert!(granted.allows(key));
            assert!(!Permissions::default().allows(key));
            assert!(granted.covers(&requested));
        }
        let both = Permissions {
            native_data_dir: true,
            relay_apply: true,
            ..Default::default()
        };
        assert_eq!(
            both.requested_keys(),
            vec!["native.data_dir", "relay.apply"]
        );
    }

    #[test]
    fn external_protocol_defaults_to_mcp_and_native_rpc_is_grantable() {
        let mut manifest: PluginManifest = toml::from_str(EXAMPLE).unwrap();
        manifest.runtime = Runtime::ExternalService;
        manifest.entrypoint = Some("https://example.com/mcp".into());
        manifest.permissions.agent_read = true;
        manifest.permissions.agent_task = true;
        manifest.permissions.native_rpc = true;
        assert_eq!(
            manifest.external.as_ref().map(|c| c.protocol),
            None,
            "absent [external] is valid and defaults at runtime"
        );
        let keys = manifest.permissions.requested_keys();
        assert!(keys.contains(&"native.rpc"));
        let granted = Permissions::from_grant_keys(
            &manifest.permissions,
            &keys.into_iter().map(str::to_string).collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(granted.native_rpc);
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn config_block_is_parsed_and_validated() {
        let text = format!(
            "{BASE}\n\n[config]\nschema_version = 1\n\n[[config.items]]\nkey = \"mode\"\ntype = \"enum\"\ntitle = \"Run mode\"\noptions = [\"fast\", \"safe\"]\ndefault = \"fast\"\n\n[[config.items]]\nkey = \"enabled\"\ntype = \"boolean\"\ndefault = true\n\n[[config.items]]\nkey = \"label\"\ntype = \"string\"\nmin_length = 0\nmax_length = 16\ndefault = \"\"\n\n[[config.items]]\nkey = \"limit\"\ntype = \"number\"\nmin = 1\nmax = 100\ndefault = 10\n"
        );
        let manifest = PluginManifest::from_toml_str(&text).unwrap();
        let config = manifest.config.as_ref().expect("config");
        assert_eq!(config.schema_version, 1);
        assert_eq!(config.items.len(), 4);
        assert_eq!(config.items[0].key, "mode");
        assert_eq!(config.items[0].default, serde_json::json!("fast"));
        assert_eq!(config.items[2].max_length, Some(16));
    }

    #[test]
    fn config_block_rejects_unsupported_schema_and_secret_like_types() {
        let text = format!(
            "{BASE}\n\n[config]\nschema_version = 2\n\n[[config.items]]\nkey = \"mode\"\ntype = \"enum\"\noptions = [\"a\"]\ndefault = \"a\"\n"
        );
        let error = PluginManifest::from_toml_str(&text).unwrap_err();
        assert!(error.to_string().contains("schema_version 2"));

        let text = format!(
            "{BASE}\n\n[config]\nschema_version = 1\n\n[[config.items]]\nkey = \"token\"\ntype = \"secret\"\ndefault = \"x\"\n"
        );
        assert!(PluginManifest::from_toml_str(&text).is_err());
    }

    #[test]
    fn manifest_without_config_remains_valid() {
        let manifest = PluginManifest::from_toml_str(BASE).unwrap();
        assert!(manifest.config.is_none());
    }

    #[test]
    fn ui_window_mode_defaults_to_embedded_and_parses_standalone_both() {
        // 缺省：旧包不写 window，行为与历史一致（页内面板）。
        let text = format!("{BASE}\n\n[ui]\nindex = \"ui/index.html\"\n");
        let manifest = PluginManifest::from_toml_str(&text).unwrap();
        let ui = manifest.ui.as_ref().expect("ui");
        assert_eq!(ui.window, UiWindowMode::Embedded);
        assert_eq!(ui.window.as_str(), "embedded");

        for (raw, expected) in [
            ("standalone", UiWindowMode::Standalone),
            ("both", UiWindowMode::Both),
            ("embedded", UiWindowMode::Embedded),
        ] {
            let text = format!("{BASE}\n\n[ui]\nindex = \"ui/index.html\"\nwindow = \"{raw}\"\n");
            let manifest = PluginManifest::from_toml_str(&text).unwrap();
            assert_eq!(manifest.ui.as_ref().expect("ui").window, expected);
            assert_eq!(expected.as_str(), raw);
        }
    }

    #[test]
    fn ui_window_mode_rejects_unknown_value() {
        let text = format!("{BASE}\n\n[ui]\nindex = \"ui/index.html\"\nwindow = \"fullscreen\"\n");
        assert!(PluginManifest::from_toml_str(&text).is_err());
    }

    #[test]
    fn expose_to_agent_defaults_true_and_is_native_only() {
        let native_base = "manifest_version = 1\nid = \"com.example.native-flag\"\nname = \"Native Flag\"\nversion = \"1.0.0\"\nplugin_type = \"application-adapter\"\nruntime = \"native-companion\"\nentrypoint = \"bin/test\"\n\n[permissions]\nnative_rpc = true\n";
        let default_manifest = PluginManifest::from_toml_str(native_base).unwrap();
        assert!(default_manifest.exposes_to_agent());
        assert!(default_manifest.expose_to_agent.is_none());

        let disabled = native_base.replacen(
            "[permissions]",
            "expose_to_agent = false\n\n[permissions]",
            1,
        );
        let disabled_manifest = PluginManifest::from_toml_str(&disabled).unwrap();
        assert!(!disabled_manifest.exposes_to_agent());

        // 非 native-companion 插件（BASE 为 declarative）在根表显式声明该字段一律拒绝。
        for raw in ["expose_to_agent = true", "expose_to_agent = false"] {
            let text = BASE.replacen("[permissions]", &format!("{raw}\n\n[permissions]"), 1);
            let err = PluginManifest::from_toml_str(&text).unwrap_err();
            assert!(
                err.to_string().contains("expose_to_agent"),
                "应由根字段运行时限制拒绝而非无关语法错误：{err}"
            );
        }
    }

    /// 内置 Remote Desktop 插件的 Manifest 必须能解析且声明独立窗 + 配置 schema
    /// （standalone 与 [config] 任一被误改都应在这里先红，避免装机后才发现）。
    #[test]
    fn remote_desktop_bundled_manifest_is_valid() {
        let text = include_str!("../../../plugins/remote-desktop/plugin/mhop-plugin.toml");
        let manifest = PluginManifest::from_toml_str(text).unwrap();
        assert_eq!(manifest.id, "com.mobihop.remote-desktop");
        let ui = manifest.ui.as_ref().expect("ui");
        assert_eq!(ui.window, UiWindowMode::Standalone);
        let config = manifest.config.as_ref().expect("config");
        let keys: Vec<&str> = config.items.iter().map(|i| i.key.as_str()).collect();
        for expected in [
            "default_preset",
            "listen_port",
            "restrict_direct",
            "auth_password",
            "auth_account",
            "allow_assist",
            "allow_power",
            "wall_favorites",
        ] {
            assert!(keys.contains(&expected), "missing config item {expected}");
        }
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn phase5_examples_are_valid() {
        for text in [
            include_str!("../../../docs/mhop-plugin.declarative.example.toml"),
            include_str!("../../../docs/mhop-plugin.external-mcp.example.toml"),
            include_str!("../../../docs/mhop-plugin.native-companion.example.toml"),
        ] {
            let manifest = PluginManifest::from_toml_str(text).unwrap();
            assert!(matches!(
                manifest.runtime,
                Runtime::Declarative | Runtime::ExternalService | Runtime::NativeCompanion
            ));
        }
    }

    #[test]
    fn android_supported_os_is_allowed_for_declarative() {
        let text = r#"
manifest_version = 1
id = "com.example.android.panel"
name = "Android Panel"
version = "0.1.0"
plugin_type = "ui-extension"
runtime = "declarative"
supported_os = ["windows", "linux", "android"]

[permissions]
network_service_register = true
network_connect = true

[declarative]
services = [
  { name = "web", protocol = "tcp", listen_port = 18080, target_host = "127.0.0.1", target_port = 8080 }
]

[ui]
index = "index.html"
"#;
        let manifest = PluginManifest::from_toml_str(text).expect("android supported_os valid");
        assert_eq!(manifest.supported_os, vec!["windows", "linux", "android"]);
    }
}
