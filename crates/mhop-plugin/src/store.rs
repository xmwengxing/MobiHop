//! 本地插件仓库（Phase 2）。
//!
//! 目录布局（全部位于节点 `data_dir` 下）：
//! ```text
//! plugins/
//!   registry.json          # 已安装插件、状态、已授予权限
//!   audit.jsonl            # 本地生命周期审计（Phase 8 接签名导出）
//!   config/<id>.json       # 用户写入的插件配置（不含秘密；升级保留）
//!   packages/<id>/<ver>/   # 插件包文件（Manifest + entrypoint + UI）
//! ```
//!
//! 这里**不执行**包内代码，也不把 Manifest 当成可信输入：安装时校验路径、
//! 拒绝符号链接和超限包；卸载只删除由校验过的 id/version 推导出的目录。

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::PluginConfigSnapshot;
use crate::error::PluginError;
use crate::manifest::{Permissions, PluginManifest, Runtime, MANIFEST_FILE};
use crate::package::{self, MAX_PACKAGE_BYTES, MAX_PACKAGE_ENTRIES};
use crate::signature::{SignatureVerifier, UnverifiedVerifier};

const REGISTRY_VERSION: u32 = 1;
static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);
/// 等待 registry 文件锁的上限；超时给出可重试的 `RegistryBusy`，不做无限阻塞。
///
/// 锁在 `install` 里覆盖「暂存拷贝 + 哈希校验 + 写 registry」整段，大包（≤64 MiB）
/// 加上杀毒扫描/慢盘可以占住几百毫秒到数秒；早先的 1.5 s 在并发安装或全量测试
/// 负载下会误报 `RegistryBusy`（实测 4 个并发安装即触发）。这里放宽到 30 s：
/// 进程崩溃时 OS 会释放文件锁，所以最坏等待仍是「一次合法安装」的量级。
const REGISTRY_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
const REGISTRY_LOCK_STEP: Duration = Duration::from_millis(20);

/// 跨进程 registry 写锁（RAII：文件关闭即释放）。
struct RegistryLock {
    _file: std::fs::File,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PluginState {
    /// 已安装但未获授权，不可运行。
    Installed,
    /// 权限已确认，可交给运行时（Phase 3 起才真正加载）。
    Enabled,
    /// 用户主动停用；保留包与授权记录，便于重新启用。
    Disabled,
    /// 安全撤销；所有受保护 Host API 必须拒绝。
    Revoked,
}

impl PluginState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TrustLevel {
    /// 本地开发包；尚未由可信验证器验证签名。
    #[default]
    Unverified,
    /// 签名已由 [`SignatureVerifier`] 验证；默认验证器不会产生此值。
    Signed,
}

impl TrustLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Signed => "signed",
        }
    }
}

/// 插件的来源（用于界面标注与"恢复内置"判定，不影响信任级别）。
///
/// 该字段只记录"包从哪里来"，**不是信任锚**：`official` 不代表 `Signed`，
/// 未签名内置包仍需显式放行才能启用。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PluginOrigin {
    /// 手动安装 / 上传 / 本机路径。
    #[default]
    Local,
    /// 来自安装包携带的内置目录。
    Official,
    /// 来自静态索引或第三方分发。
    ThirdParty,
    /// 来自 npm registry（`npm:<spec>`）。
    Npm,
}

impl PluginOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Official => "official",
            Self::ThirdParty => "third-party",
            Self::Npm => "npm",
        }
    }
}

/// npm 安装来源信息；仅用于升级核对与审计，不构成信任锚。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NpmSource {
    pub package: String,
    pub version: String,
    /// 主包 `dist.integrity`（sha512 SRI）。
    pub integrity: String,
    #[serde(default)]
    pub registry: String,
    #[serde(default)]
    pub tarball: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledPlugin {
    pub manifest: PluginManifest,
    pub state: PluginState,
    #[serde(default)]
    pub granted: Permissions,
    #[serde(default)]
    pub trust: TrustLevel,
    #[serde(default)]
    pub installed_at_ms: u64,
    /// 当前包内容的 SHA-256（不含 `[signature]` 的规范化 Manifest + 其他文件）。
    #[serde(default)]
    pub package_hash: String,
    /// 旧版本快照，按升级顺序排列；用于显式 rollback。
    #[serde(default)]
    pub history: Vec<InstalledVersion>,
    /// 包来源；旧 registry 缺省按 `local` 读取。
    #[serde(default)]
    pub origin: PluginOrigin,
    /// 用户级「开机加载」开关：`None` 表示跟随 Manifest `boot_load` 声明（声明支持则默认开启）。
    /// 升级 / 回滚保留该偏好（`updated` 沿用已有记录）。
    #[serde(default)]
    pub boot_load: Option<bool>,
    /// npm 安装来源（`origin=npm` 时存在）；升级时用于核对包来源与完整性。
    #[serde(default)]
    pub npm_source: Option<NpmSource>,
}

impl InstalledPlugin {
    /// 「开机加载」是否生效：Manifest 声明支持，且用户未关闭（缺省开启）。
    pub fn boot_load_enabled(&self) -> bool {
        self.manifest.boot_load && self.boot_load.unwrap_or(true)
    }
}

/// 已加载实例的**包身份**。
///
/// 运行中的实例（Wasm / Declarative / External / Native Companion）持有的是
/// 加载瞬间的包快照。插件被升级（版本变化）或包文件被替换（哈希变化）后，
/// 旧实例必须被识别为“与当前安装包不一致”，不能继续用旧代码旧权限服务。
///
/// 宿主与运行时共用这一个判定，避免两处各写一套比较逻辑而出现分歧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginIdentity {
    pub id: String,
    pub version: String,
    pub package_hash: String,
}

impl PluginIdentity {
    pub fn of(plugin: &InstalledPlugin) -> Self {
        Self {
            id: plugin.manifest.id.clone(),
            version: plugin.manifest.version.clone(),
            package_hash: plugin.package_hash.clone(),
        }
    }

    /// registry 中的**当前**条目是否仍然是同一份包。
    ///
    /// 版本不同 = 插件已升级；哈希不同 = 包文件被换掉（旧 registry 没有哈希
    /// 时只能用版本判断）。
    pub fn matches(&self, current: &InstalledPlugin) -> bool {
        if self.id != current.manifest.id || self.version != current.manifest.version {
            return false;
        }
        if self.package_hash.is_empty() || current.package_hash.is_empty() {
            return true;
        }
        eq_hash(&self.package_hash, &current.package_hash)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledVersion {
    pub manifest: PluginManifest,
    #[serde(default)]
    pub package_hash: String,
    #[serde(default)]
    pub trust: TrustLevel,
    #[serde(default)]
    pub installed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Registry {
    #[serde(default = "default_registry_version")]
    version: u32,
    #[serde(default)]
    plugins: BTreeMap<String, InstalledPlugin>,
}

fn default_registry_version() -> u32 {
    REGISTRY_VERSION
}

/// `config/<id>.json` 的磁盘格式。
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPluginConfig {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    values: BTreeMap<String, Value>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            version: REGISTRY_VERSION,
            plugins: BTreeMap::new(),
        }
    }
}

/// 本地插件仓库句柄。所有方法按需读写磁盘，不持有长期锁。
#[derive(Debug, Clone)]
pub struct PluginStore {
    root: PathBuf,
}

impl PluginStore {
    /// 以节点数据目录创建仓库（实际目录为 `<data_dir>/plugins`）。
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            root: data_dir.as_ref().join("plugins"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn packages_dir(&self) -> PathBuf {
        self.root.join("packages")
    }

    pub fn registry_path(&self) -> PathBuf {
        self.root.join("registry.json")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.root.join("audit.jsonl")
    }

    /// 插件配置目录；与版本化包目录分离，升级/回滚不会覆盖它。
    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    /// 单个插件的配置文件路径。id 来自 registry，不接受任意路径。
    pub fn config_path(&self, id: &str) -> PathBuf {
        self.config_dir().join(format!("{id}.json"))
    }

    /// 读取并校验一个插件目录或 `mhop-plugin.toml` 文件；不安装。
    pub fn inspect(path: &Path) -> Result<PluginManifest, PluginError> {
        let root = source_root(path)?;
        read_manifest(&root)
    }

    /// 已安装插件列表（按 id 排序）。
    pub fn list(&self) -> Result<Vec<(String, InstalledPlugin)>, PluginError> {
        Ok(self
            .load_registry()?
            .plugins
            .into_iter()
            .collect::<Vec<_>>())
    }

    pub fn get(&self, id: &str) -> Result<Option<InstalledPlugin>, PluginError> {
        Ok(self.load_registry()?.plugins.get(id).cloned())
    }

    /// 读取插件配置快照：Manifest 默认值 + 已落盘值。
    ///
    /// 未声明 `[config]` 的插件返回 [`PluginError::ConfigMissing`]；文件损坏返回
    /// [`PluginError::ConfigCorrupt`]，绝不静默回退到默认值而掩盖磁盘问题。
    pub fn read_config(&self, id: &str) -> Result<PluginConfigSnapshot, PluginError> {
        let plugin = self
            .get(id)?
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        let config = plugin
            .manifest
            .config
            .as_ref()
            .ok_or_else(|| PluginError::ConfigMissing(plugin.manifest.id.clone()))?;
        let stored = self.load_config_file(id)?;
        let mut warnings = Vec::new();
        let values = if stored.schema_version != 0 && stored.schema_version != config.schema_version
        {
            warnings.push(format!(
                "配置 schema 版本 {} 与当前版本 {} 不一致；已显示默认值，保存后会覆盖旧值",
                stored.schema_version, config.schema_version
            ));
            config.defaults()
        } else {
            let (values, ignored) = config.effective_values(&stored.values);
            warnings.extend(ignored);
            values
        };
        Ok(config.snapshot(id, values, warnings))
    }

    /// 原子写入插件配置。缺失的键在读取时回退 Manifest 默认值；未知键/类型错误
    /// 整体拒绝，绝不部分写入。撤销状态的插件拒绝写入，停用状态允许提前配置。
    pub fn write_config(
        &self,
        id: &str,
        values: &BTreeMap<String, Value>,
    ) -> Result<PluginConfigSnapshot, PluginError> {
        let _lock = self.lock_registry()?;
        let registry = self.load_registry()?;
        let plugin = registry
            .plugins
            .get(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        if plugin.state == PluginState::Revoked {
            return Err(PluginError::InvalidState {
                id: id.to_string(),
                state: plugin.state.as_str().into(),
                action: "update config".into(),
            });
        }
        let config = plugin
            .manifest
            .config
            .as_ref()
            .ok_or_else(|| PluginError::ConfigMissing(plugin.manifest.id.clone()))?;
        config
            .validate_values(values)
            .map_err(PluginError::ConfigInvalid)?;
        // 通用配置弹窗不会提交 hidden 内部项；未提交时保留磁盘上的旧值（或默认值），
        // 避免保存无关设置时把插件内部状态（如桌面墙收藏）重置。
        let mut stored_values = values.clone();
        let old_map = self
            .load_config_file(id)
            .map(|stored| config.effective_values(&stored.values).0)
            .unwrap_or_default();
        for item in config.items.iter().filter(|item| item.hidden) {
            if !stored_values.contains_key(&item.key) {
                let carried = old_map
                    .get(&item.key)
                    .cloned()
                    .unwrap_or_else(|| item.default.clone());
                stored_values.insert(item.key.clone(), carried);
            }
        }
        let values = &stored_values;

        std::fs::create_dir_all(self.config_dir())
            .map_err(|e| PluginError::io(self.config_dir(), e))?;
        let path = self.config_path(id);
        let text = serde_json::to_vec_pretty(&StoredPluginConfig {
            schema_version: config.schema_version,
            values: values.clone(),
        })
        .map_err(|e| PluginError::ConfigCorrupt(e.to_string()))?;
        let mut tmp = tempfile::NamedTempFile::new_in(self.config_dir())
            .map_err(|e| PluginError::io(self.config_dir(), e))?;
        tmp.write_all(&text)
            .map_err(|e| PluginError::io(&path, e))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| PluginError::io(&path, e))?;
        tmp.persist(&path)
            .map_err(|e| PluginError::io(&path, e.error))?;

        // 审计只记录事件，不记录值；配置可能包含用户偏好，避免扩大泄露面。
        self.audit(
            "config.update",
            &plugin.manifest,
            plugin.state,
            plugin.trust,
        )?;
        let (effective, warnings) = config.effective_values(values);
        Ok(config.snapshot(id, effective, warnings))
    }

    fn load_config_file(&self, id: &str) -> Result<StoredPluginConfig, PluginError> {
        let path = self.config_path(id);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(StoredPluginConfig::default());
            }
            Err(e) => return Err(PluginError::io(path, e)),
        };
        serde_json::from_slice(&bytes).map_err(|e| {
            PluginError::ConfigCorrupt(format!("plugin {id} config is not valid JSON: {e}"))
        })
    }

    /// 已安装插件当前版本的包目录（只从校验过的 id/version 推导）。
    ///
    /// 运行时必须从该目录加载入口，不能使用 Manifest 中任意相对路径；
    /// 目录不存在时返回 `NotFound`，避免把半安装包当作可用插件。
    pub fn installed_root(&self, id: &str) -> Result<PathBuf, PluginError> {
        let plugin = self
            .get(id)?
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        let root = self.package_dir(id, &plugin.manifest.version);
        if !root.is_dir() {
            return Err(PluginError::PackageInvalid(format!(
                "plugin {id} package directory is missing: {}",
                root.display()
            )));
        }
        Ok(root)
    }

    /// 安装一个本地目录；默认验证器只产生 `unverified`。
    pub fn install(&self, source: &Path) -> Result<InstalledPlugin, PluginError> {
        self.install_with_verifier(source, &UnverifiedVerifier)
    }

    /// 安装并调用指定的签名验证器。验证器返回 `Signed` 时才写入 `signed`；
    /// Manifest 自带的 `public_key`/`signature` 不会被当作信任锚。
    pub fn install_with_verifier(
        &self,
        source: &Path,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        self.install_with_origin(source, PluginOrigin::Local, verifier)
    }

    /// 安装并记录包来源（内置目录安装用 `Official`）。
    pub fn install_with_origin(
        &self,
        source: &Path,
        origin: PluginOrigin,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        self.install_with_origin_meta(source, origin, None, verifier)
    }

    /// 安装并记录来源与可选的 npm 元数据（`origin=npm` 时使用）。
    pub fn install_with_origin_meta(
        &self,
        source: &Path,
        origin: PluginOrigin,
        npm_source: Option<NpmSource>,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        let source = source_root(source)?;
        let manifest = read_manifest(&source)?;
        validate_package(&source, &manifest)?;

        let _lock = self.lock_registry()?;
        let registry = self.load_registry()?;
        if registry.plugins.contains_key(&manifest.id) {
            return Err(PluginError::AlreadyInstalled(manifest.id));
        }
        self.check_dependency_cycle(&registry, &manifest)?;
        // 上次卸载在 registry 提交后失败会留下孤立目录；同一版本重新安装时先清掉。
        self.clear_stale_target(&manifest.id, &manifest.version, &registry)?;

        let (target, package_hash) = self.stage_package(&source, &manifest)?;
        let trust = match verifier.verify(&manifest, &package_hash) {
            Ok(trust) => trust,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&target);
                return Err(e);
            }
        };
        if trust == TrustLevel::Signed && manifest.is_unsigned() {
            let _ = std::fs::remove_dir_all(&target);
            return Err(PluginError::SignatureRejected(manifest.id));
        }

        let installed = InstalledPlugin {
            manifest: manifest.clone(),
            state: PluginState::Installed,
            granted: Permissions::default(),
            trust,
            installed_at_ms: now_ms(),
            package_hash,
            history: Vec::new(),
            origin,
            boot_load: None,
            npm_source,
        };
        let mut registry = registry;
        registry
            .plugins
            .insert(manifest.id.clone(), installed.clone());
        if let Err(e) = self.save_registry(&registry) {
            let _ = std::fs::remove_dir_all(&target);
            return Err(e);
        }
        self.audit("install", &manifest, PluginState::Installed, trust)?;
        Ok(installed)
    }

    /// 把新包复制到 staging、校验哈希，再改名到版本目录。
    /// 任何失败都不污染旧版本；成功返回目标目录与实际包哈希。
    fn stage_package(
        &self,
        source: &Path,
        manifest: &PluginManifest,
    ) -> Result<(PathBuf, String), PluginError> {
        validate_package(source, manifest)?;
        let target = self.package_dir(&manifest.id, &manifest.version);
        if target.exists() {
            return Err(PluginError::AlreadyInstalled(manifest.id.clone()));
        }
        // 先建目录，才能对仓库根做规范化比较（数据目录可能在软链后面）。
        self.ensure_dirs()?;
        let source_canonical =
            std::fs::canonicalize(source).map_err(|e| PluginError::io(source.to_path_buf(), e))?;
        // 不能从插件仓库**内部**安装：源目录包含 staging/目标目录时，复制会
        // 自我嵌套（无界递归 + 磁盘写满）。数据目录在软链后面时，仅比较
        // 词法路径会漏判，因此两边都做规范化比较。
        let root_canonical =
            std::fs::canonicalize(&self.root).map_err(|e| PluginError::io(self.root.clone(), e))?;
        if source_canonical.starts_with(&root_canonical)
            || root_canonical.starts_with(&source_canonical)
        {
            return Err(PluginError::UnsafePath(
                "plugin source must not be inside the plugin store".into(),
            ));
        }

        let source_hash = package::package_hash(source)?;
        package::verify_manifest_hash(manifest, &source_hash)?;

        let staging = self.staging_dir(&manifest.id, &manifest.version);
        let mut total = 0u64;
        let mut entries = 0usize;
        if let Err(e) = copy_tree(source, &staging, &mut total, &mut entries) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }

        let staged_hash = match package::package_hash(&staging) {
            Ok(hash) => hash,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(e);
            }
        };
        if staged_hash != source_hash {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(PluginError::HashMismatch {
                expected: source_hash,
                actual: staged_hash,
            });
        }

        if let Some(parent) = target.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(PluginError::io(parent.to_path_buf(), e));
            }
        }
        if let Err(e) = std::fs::rename(&staging, &target) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(PluginError::io(target, e));
        }
        Ok((target, source_hash))
    }

    /// 启用插件：必须显式提供覆盖全部请求权限的授权。
    ///
    /// Phase 2 的启用只改变 registry 状态；Phase 3 的 Wasm 宿主必须在加载前
    /// 再调用 `get` 检查 `state == Enabled` 且 `granted` 覆盖 Manifest。
    pub fn enable(
        &self,
        id: &str,
        grant_all: bool,
        grant_keys: &[String],
        allow_unsigned: bool,
    ) -> Result<InstalledPlugin, PluginError> {
        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let mut plugin = registry
            .plugins
            .get(id)
            .cloned()
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;

        if plugin.state == PluginState::Revoked {
            return Err(PluginError::InvalidState {
                id: id.to_string(),
                state: plugin.state.as_str().into(),
                action: "enable".into(),
            });
        }

        // 依赖必须已安装、未被撤销，且版本满足声明的范围。
        self.check_dependencies_of(&registry, &plugin.manifest)?;

        // 加载前重新计算包哈希，防止安装后被替换；旧 registry 没有哈希时
        // 在本版本首次启用时补齐，仍会继续执行后续的 trust/权限检查。
        let current_hash = self.current_package_hash(id, &plugin)?;
        package::verify_manifest_hash(&plugin.manifest, &current_hash)?;
        if !plugin.package_hash.is_empty() && !eq_hash(&plugin.package_hash, &current_hash) {
            return Err(PluginError::IntegrityMismatch(format!(
                "plugin {id}: package hash changed since install"
            )));
        }

        // 只有“签名已验证”的 trust 才能免于开发开关；Manifest 中非空的
        // signature 字段本身不构成验证结果，不能绕过这一检查。
        let verified = plugin.trust == TrustLevel::Signed && !plugin.manifest.is_unsigned();
        if !verified && !allow_unsigned {
            return Err(PluginError::UnsignedNotAllowed(id.to_string()));
        }
        if plugin.trust == TrustLevel::Signed && plugin.manifest.is_unsigned() {
            return Err(PluginError::SignatureRejected(id.to_string()));
        }

        let granted = if grant_all {
            plugin.manifest.permissions.clone()
        } else {
            Permissions::from_grant_keys(&plugin.manifest.permissions, grant_keys)?
        };
        if !granted.covers(&plugin.manifest.permissions) {
            return Err(PluginError::PermissionsNotGranted(
                plugin.manifest.permissions.requested_keys().join(", "),
            ));
        }

        plugin.granted = granted;
        plugin.package_hash = current_hash;
        plugin.state = PluginState::Enabled;
        registry.plugins.insert(id.to_string(), plugin.clone());
        self.save_registry(&registry)?;
        self.audit(
            "enable",
            &plugin.manifest,
            PluginState::Enabled,
            plugin.trust,
        )?;
        Ok(plugin)
    }

    /// 升级到更高的 semver 版本；旧版本保留在 history 中供 rollback。
    /// 新版本默认回到 `installed` 并清空授权，避免升级后自动继承旧权限。
    pub fn upgrade(&self, source: &Path) -> Result<InstalledPlugin, PluginError> {
        self.upgrade_with_verifier(source, &UnverifiedVerifier)
    }

    pub fn upgrade_with_verifier(
        &self,
        source: &Path,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        self.upgrade_with_origin(source, PluginOrigin::Local, verifier)
    }

    /// 升级并记录包来源；手动升级官方包时保留 `official` 身份。
    pub fn upgrade_with_origin(
        &self,
        source: &Path,
        origin: PluginOrigin,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        self.upgrade_with_origin_meta(source, origin, None, verifier)
    }

    /// 升级并更新来源/npm 元数据；`origin=local` 时保留原 npm_source。
    pub fn upgrade_with_origin_meta(
        &self,
        source: &Path,
        origin: PluginOrigin,
        npm_source: Option<NpmSource>,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        let source = source_root(source)?;
        let manifest = read_manifest(&source)?;
        validate_package(&source, &manifest)?;

        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let existing = registry
            .plugins
            .get(&manifest.id)
            .cloned()
            .ok_or_else(|| PluginError::NotFound(manifest.id.clone()))?;
        if existing.state == PluginState::Revoked {
            return Err(PluginError::InvalidState {
                id: manifest.id.clone(),
                state: existing.state.as_str().into(),
                action: "upgrade".into(),
            });
        }
        let current = Version::parse(&existing.manifest.version)
            .map_err(|e| PluginError::ManifestInvalid(format!("current version: {e}")))?;
        let candidate = Version::parse(&manifest.version)
            .map_err(|e| PluginError::ManifestInvalid(format!("candidate version: {e}")))?;
        if candidate <= current {
            return Err(PluginError::VersionNotNewer {
                id: manifest.id.clone(),
                current: current.to_string(),
                candidate: candidate.to_string(),
            });
        }

        self.check_dependency_cycle(&registry, &manifest)?;
        let previous_hash = self.current_package_hash(&manifest.id, &existing)?;
        // 官方内置包（catalog 已在调用方完成哈希校验）允许覆盖“旧安装包与
        // registry 哈希不一致”的损坏/历史构建不一致状态：例如 macOS 旧版构建脚本
        // 在生成 catalog 后才 codesign，导致已安装插件的哈希与记录不符，若这里
        // 一律拒绝，用户只能手工卸载旧插件才能升级。非官方来源仍严格拒绝。
        let hash_mismatch =
            !existing.package_hash.is_empty() && !eq_hash(&existing.package_hash, &previous_hash);
        if hash_mismatch {
            if origin != PluginOrigin::Official {
                return Err(PluginError::IntegrityMismatch(format!(
                    "plugin {}: current package hash changed before upgrade",
                    manifest.id
                )));
            }
        } else if let Err(error) = package::verify_manifest_hash(&existing.manifest, &previous_hash)
        {
            if origin != PluginOrigin::Official {
                return Err(error);
            }
        }

        self.clear_stale_target(&manifest.id, &manifest.version, &registry)?;
        let (target, package_hash) = self.stage_package(&source, &manifest)?;
        let trust = match verifier.verify(&manifest, &package_hash) {
            Ok(trust) => trust,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&target);
                return Err(e);
            }
        };
        if trust == TrustLevel::Signed && manifest.is_unsigned() {
            let _ = std::fs::remove_dir_all(&target);
            return Err(PluginError::SignatureRejected(manifest.id));
        }

        let mut updated = existing;
        updated.history.push(InstalledVersion {
            manifest: updated.manifest.clone(),
            package_hash: previous_hash,
            trust: updated.trust,
            installed_at_ms: updated.installed_at_ms,
        });
        updated.manifest = manifest.clone();
        updated.state = PluginState::Installed;
        updated.granted = Permissions::default();
        updated.trust = trust;
        updated.package_hash = package_hash;
        updated.installed_at_ms = now_ms();
        if origin != PluginOrigin::Local {
            updated.origin = origin;
            updated.npm_source = npm_source;
        }
        registry
            .plugins
            .insert(manifest.id.clone(), updated.clone());
        if let Err(e) = self.save_registry(&registry) {
            let _ = std::fs::remove_dir_all(&target);
            return Err(e);
        }
        self.audit("upgrade", &manifest, PluginState::Installed, trust)?;
        Ok(updated)
    }

    /// 同版本修复重装官方内置插件。
    ///
    /// 仅在已安装包完整性校验失败（例如历史版本 macOS 构建脚本在 catalog
    /// 生成后才对插件签名，导致 registry 哈希与磁盘文件不一致）时由内置目录
    /// 安装入口调用：保留插件配置，用已通过 catalog 校验的官方包覆盖当前版本，
    /// 并回到 `installed` 状态让用户重新审阅授权后再启用。
    pub fn repair_official(
        &self,
        source: &Path,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        let source = source_root(source)?;
        let manifest = read_manifest(&source)?;
        validate_package(&source, &manifest)?;

        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let existing = registry
            .plugins
            .get(&manifest.id)
            .cloned()
            .ok_or_else(|| PluginError::NotFound(manifest.id.clone()))?;
        if existing.state == PluginState::Revoked {
            return Err(PluginError::InvalidState {
                id: manifest.id.clone(),
                state: existing.state.as_str().into(),
                action: "repair".into(),
            });
        }
        if existing.manifest.version != manifest.version {
            return Err(PluginError::VersionNotNewer {
                id: manifest.id.clone(),
                current: existing.manifest.version.clone(),
                candidate: manifest.version.clone(),
            });
        }
        self.check_dependency_cycle(&registry, &manifest)?;

        let target = self.package_dir(&manifest.id, &manifest.version);
        let backup = target.with_file_name(format!("{}.repair-old-{}", manifest.version, now_ms()));
        let had_old = target.exists();
        if had_old {
            std::fs::rename(&target, &backup).map_err(|e| PluginError::io(target.clone(), e))?;
        }
        let staged = self.stage_package(&source, &manifest);
        let (target, package_hash) = match staged {
            Ok(value) => value,
            Err(error) => {
                if had_old {
                    let _ = std::fs::rename(&backup, &target);
                }
                return Err(error);
            }
        };
        let trust = match verifier.verify(&manifest, &package_hash) {
            Ok(trust) => trust,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&target);
                if had_old {
                    let _ = std::fs::rename(&backup, &target);
                }
                return Err(error);
            }
        };
        if trust == TrustLevel::Signed && manifest.is_unsigned() {
            let _ = std::fs::remove_dir_all(&target);
            if had_old {
                let _ = std::fs::rename(&backup, &target);
            }
            return Err(PluginError::SignatureRejected(manifest.id));
        }

        let mut updated = existing;
        updated.manifest = manifest.clone();
        updated.state = PluginState::Installed;
        updated.granted = Permissions::default();
        updated.trust = trust;
        updated.package_hash = package_hash;
        updated.origin = PluginOrigin::Official;
        updated.installed_at_ms = now_ms();
        registry
            .plugins
            .insert(manifest.id.clone(), updated.clone());
        if let Err(error) = self.save_registry(&registry) {
            let _ = std::fs::remove_dir_all(&target);
            if had_old {
                let _ = std::fs::rename(&backup, &target);
            }
            return Err(error);
        }
        if had_old {
            let _ = std::fs::remove_dir_all(&backup);
        }
        self.audit("repair", &manifest, PluginState::Installed, trust)?;
        Ok(updated)
    }

    /// 内置官方包的显式恢复性重装：用于已安装包处于 `revoked` 等无法走普通 upgrade / repair 的状态。
    ///
    /// 与 `repair_official` 一样原子暂存 + 备份原目录、**保留磁盘配置文件**、失败自动回滚原目录；
    /// 但不限同版本：跨版本时把旧版本记入 `history`，提交后回到 `installed` 并清空旧授权，
    /// 由用户重新审阅权限后再启用。
    pub fn reinstall_official(
        &self,
        source: &Path,
        verifier: &dyn SignatureVerifier,
    ) -> Result<InstalledPlugin, PluginError> {
        let source = source_root(source)?;
        let manifest = read_manifest(&source)?;
        validate_package(&source, &manifest)?;

        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let existing = registry
            .plugins
            .get(&manifest.id)
            .cloned()
            .ok_or_else(|| PluginError::NotFound(manifest.id.clone()))?;
        self.check_dependency_cycle(&registry, &manifest)?;

        let old_version = existing.manifest.version.clone();
        let previous_hash = package::package_hash(&self.package_dir(&manifest.id, &old_version))
            .unwrap_or_default();
        let target = self.package_dir(&manifest.id, &manifest.version);
        let backup = target.with_file_name(format!(
            "{}.reinstall-backup-{}",
            manifest.version,
            now_ms()
        ));
        let had_target = target.exists();
        if had_target {
            std::fs::rename(&target, &backup).map_err(|e| PluginError::io(target.clone(), e))?;
        }

        let staged = self.stage_package(&source, &manifest);
        let (target, package_hash) = match staged {
            Ok(value) => value,
            Err(error) => {
                if had_target {
                    let _ = std::fs::rename(&backup, &target);
                }
                return Err(error);
            }
        };
        let trust = match verifier.verify(&manifest, &package_hash) {
            Ok(trust) => trust,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&target);
                if had_target {
                    let _ = std::fs::rename(&backup, &target);
                }
                return Err(error);
            }
        };
        if trust == TrustLevel::Signed && manifest.is_unsigned() {
            let _ = std::fs::remove_dir_all(&target);
            if had_target {
                let _ = std::fs::rename(&backup, &target);
            }
            return Err(PluginError::SignatureRejected(manifest.id.clone()));
        }

        let mut updated = existing;
        if old_version != manifest.version {
            updated.history.push(InstalledVersion {
                manifest: updated.manifest.clone(),
                package_hash: previous_hash,
                trust: updated.trust,
                installed_at_ms: updated.installed_at_ms,
            });
        }
        updated.manifest = manifest.clone();
        updated.state = PluginState::Installed;
        updated.granted = Permissions::default();
        updated.trust = trust;
        updated.package_hash = package_hash;
        updated.origin = PluginOrigin::Official;
        updated.installed_at_ms = now_ms();
        registry
            .plugins
            .insert(manifest.id.clone(), updated.clone());
        if let Err(error) = self.save_registry(&registry) {
            let _ = std::fs::remove_dir_all(&target);
            if had_target {
                let _ = std::fs::rename(&backup, &target);
            }
            return Err(error);
        }
        if had_target {
            let _ = std::fs::remove_dir_all(&backup);
        }
        self.audit("reinstall", &manifest, PluginState::Installed, trust)?;
        Ok(updated)
    }

    /// 回滚到最近一个历史版本；先验证旧包完整性，再切换 registry。
    pub fn rollback(&self, id: &str) -> Result<InstalledPlugin, PluginError> {
        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let mut plugin = registry
            .plugins
            .get(id)
            .cloned()
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        let previous = plugin
            .history
            .last()
            .cloned()
            .ok_or_else(|| PluginError::NoRollback(id.to_string()))?;

        let old_target = self.package_dir(id, &previous.manifest.version);
        let actual_hash = package::package_hash(&old_target)?;
        if !previous.package_hash.is_empty() && !eq_hash(&previous.package_hash, &actual_hash) {
            return Err(PluginError::IntegrityMismatch(format!(
                "plugin {id}: rollback package hash does not match"
            )));
        }
        package::verify_manifest_hash(&previous.manifest, &actual_hash)?;
        if previous.trust == TrustLevel::Signed && previous.manifest.is_unsigned() {
            return Err(PluginError::SignatureRejected(id.to_string()));
        }

        let current_version = plugin.manifest.version.clone();
        plugin.history.pop();
        plugin.manifest = previous.manifest.clone();
        plugin.package_hash = actual_hash;
        plugin.trust = previous.trust;
        plugin.installed_at_ms = previous.installed_at_ms;
        plugin.state = PluginState::Installed;
        plugin.granted = Permissions::default();
        registry.plugins.insert(id.to_string(), plugin.clone());
        self.save_registry(&registry)?;
        if current_version != previous.manifest.version {
            // registry 已经安全切换；旧当前版本目录只是清理失败，不应把回滚
            // 误报为失败。
            let _ = self.remove_version_dir(id, &current_version);
        }
        self.audit(
            "rollback",
            &plugin.manifest,
            PluginState::Installed,
            plugin.trust,
        )?;
        Ok(plugin)
    }

    pub fn disable(&self, id: &str) -> Result<InstalledPlugin, PluginError> {
        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let plugin = registry
            .plugins
            .get_mut(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        if plugin.state == PluginState::Revoked {
            return Err(PluginError::InvalidState {
                id: id.to_string(),
                state: plugin.state.as_str().into(),
                action: "disable".into(),
            });
        }
        plugin.state = PluginState::Disabled;
        let result = plugin.clone();
        self.save_registry(&registry)?;
        self.audit(
            "disable",
            &result.manifest,
            PluginState::Disabled,
            result.trust,
        )?;
        Ok(result)
    }

    /// 设置用户级「开机加载」开关。仅 Manifest 声明 `boot_load = true` 的插件可设置。
    pub fn set_boot_load(&self, id: &str, enabled: bool) -> Result<InstalledPlugin, PluginError> {
        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let plugin = registry
            .plugins
            .get_mut(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        if !plugin.manifest.boot_load {
            return Err(PluginError::ManifestInvalid(format!(
                "plugin {id} does not declare boot_load support"
            )));
        }
        plugin.boot_load = Some(enabled);
        let result = plugin.clone();
        self.save_registry(&registry)?;
        self.audit("boot_load", &result.manifest, result.state, result.trust)?;
        Ok(result)
    }

    /// 安全撤销：保留包和记录，但清空授权并标记 `revoked`。
    pub fn revoke(&self, id: &str) -> Result<InstalledPlugin, PluginError> {
        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let plugin = registry
            .plugins
            .get_mut(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        plugin.state = PluginState::Revoked;
        plugin.granted = Permissions::default();
        let result = plugin.clone();
        self.save_registry(&registry)?;
        self.audit(
            "revoke",
            &result.manifest,
            PluginState::Revoked,
            result.trust,
        )?;
        Ok(result)
    }

    /// 卸载：从 registry 和所有版本的包目录中移除。撤销状态也可卸载。
    ///
    /// **顺序**：先提交 registry（唯一事实源），再删包目录。这样即使删目录中途
    /// 失败/断电，也不会留下“registry 说有插件、磁盘上没有文件”的脏状态；
    /// 残留目录由下次安装的 [`Self::clear_stale_target`] 回收。
    ///
    /// **配置保留**：保留 `plugins/config/<id>.json`，与安装包卸载保留用户数据约定一致，
    /// 避免“卸载重装 / 覆盖升级”清空插件配置与内部状态（如桌面墙收藏）；需要彻底清除
    /// 配置时请显式调用 [`Self::purge_config`]。
    pub fn remove(&self, id: &str) -> Result<(), PluginError> {
        let _lock = self.lock_registry()?;
        let mut registry = self.load_registry()?;
        let plugin = registry
            .plugins
            .remove(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        self.save_registry(&registry)?;
        let mut versions = vec![plugin.manifest.version.clone()];
        versions.extend(
            plugin
                .history
                .iter()
                .map(|version| version.manifest.version.clone()),
        );
        versions.sort();
        versions.dedup();
        let mut leftovers = Vec::new();
        for version in &versions {
            if let Err(error) = self.remove_version_dir(id, version) {
                leftovers.push(format!("{version}: {error}"));
            }
        }
        self.audit("remove", &plugin.manifest, plugin.state, plugin.trust)?;
        if !leftovers.is_empty() {
            // registry 已经提交，插件确实已卸载；这里只报告残留文件，便于手工清理。
            return Err(PluginError::PackageInvalid(format!(
                "plugin {id} was removed from the registry, but package files remain: {}",
                leftovers.join("; ")
            )));
        }
        Ok(())
    }

    /// 显式删除插件持久化配置文件（`plugins/config/<id>.json`）；文件不存在视为成功。
    pub fn purge_config(&self, id: &str) -> Result<(), PluginError> {
        match std::fs::remove_file(self.config_path(id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(PluginError::io(self.config_path(id), error)),
        }
    }

    fn current_package_hash(
        &self,
        id: &str,
        plugin: &InstalledPlugin,
    ) -> Result<String, PluginError> {
        let target = self.package_dir(id, &plugin.manifest.version);
        package::package_hash(&target)
    }

    /// 校验 Manifest 声明的依赖是否已安装、未被撤销且版本匹配。
    ///
    /// 依赖不做隐式安装：缺失时直接报错，不让插件在“依赖缺失”的不确定
    /// 状态下运行。
    pub fn check_dependencies(&self, manifest: &PluginManifest) -> Result<(), PluginError> {
        let registry = self.load_registry()?;
        self.check_dependencies_of(&registry, manifest)
    }

    /// 检查依赖图是否成环（含间接依赖）。
    ///
    /// 依赖可以指向尚未安装的插件（安装顺序自由），因此这里只沿已安装节点
    /// 递归；一旦回到候选插件自身即判环。缺少依赖由启用时的
    /// [Self::check_dependencies_of] 负责报错。
    fn check_dependency_cycle(
        &self,
        registry: &Registry,
        candidate: &PluginManifest,
    ) -> Result<(), PluginError> {
        fn walk(
            root: &str,
            dependencies: &BTreeMap<String, String>,
            registry: &Registry,
            visiting: &mut Vec<String>,
            visited: &mut BTreeSet<String>,
        ) -> Result<(), PluginError> {
            for dependency in dependencies.keys() {
                if dependency == root {
                    visiting.push(dependency.clone());
                    return Err(PluginError::DependencyCycle {
                        chain: visiting.join(" -> "),
                    });
                }
                if !visited.insert(dependency.clone()) {
                    continue;
                }
                if let Some(node) = registry.plugins.get(dependency) {
                    visiting.push(dependency.clone());
                    walk(
                        root,
                        &node.manifest.dependencies,
                        registry,
                        visiting,
                        visited,
                    )?;
                    visiting.pop();
                }
            }
            Ok(())
        }

        let mut visited = BTreeSet::new();
        let mut visiting = vec![candidate.id.clone()];
        visited.insert(candidate.id.clone());
        walk(
            &candidate.id,
            &candidate.dependencies,
            registry,
            &mut visiting,
            &mut visited,
        )
    }

    fn check_dependencies_of(
        &self,
        registry: &Registry,
        manifest: &PluginManifest,
    ) -> Result<(), PluginError> {
        for (dependency, range) in &manifest.dependencies {
            let Some(installed) = registry.plugins.get(dependency) else {
                return Err(PluginError::DependencyMissing {
                    id: manifest.id.clone(),
                    dependency: dependency.clone(),
                });
            };
            if installed.state == PluginState::Revoked {
                return Err(PluginError::DependencyRevoked {
                    id: manifest.id.clone(),
                    dependency: dependency.clone(),
                });
            }
            let requirement = semver::VersionReq::parse(range).map_err(|e| {
                PluginError::ManifestInvalid(format!(
                    "invalid dependency range for {dependency}: {e}"
                ))
            })?;
            let version = semver::Version::parse(&installed.manifest.version).map_err(|e| {
                PluginError::ManifestInvalid(format!(
                    "dependency {dependency} has invalid version: {e}"
                ))
            })?;
            if !requirement.matches(&version) {
                return Err(PluginError::DependencyVersionMismatch {
                    id: manifest.id.clone(),
                    dependency: dependency.clone(),
                    required: range.clone(),
                    actual: version.to_string(),
                });
            }
        }
        Ok(())
    }

    fn remove_version_dir(&self, id: &str, version: &str) -> Result<(), PluginError> {
        let target = self.package_dir(id, version);
        if !target.exists() {
            return Ok(());
        }
        let canonical_root =
            std::fs::canonicalize(&self.root).map_err(|e| PluginError::io(self.root.clone(), e))?;
        let canonical_target =
            std::fs::canonicalize(&target).map_err(|e| PluginError::io(target.clone(), e))?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(PluginError::UnsafePath(target.display().to_string()));
        }
        std::fs::remove_dir_all(&canonical_target)
            .map_err(|e| PluginError::io(canonical_target.clone(), e))?;
        if let Some(parent) = canonical_target.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        Ok(())
    }

    fn package_dir(&self, id: &str, version: &str) -> PathBuf {
        self.packages_dir().join(id).join(version)
    }

    fn staging_dir(&self, id: &str, version: &str) -> PathBuf {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        self.root
            .join(".staging")
            .join(format!("{id}-{version}-{}-{seq}", std::process::id()))
    }

    fn ensure_dirs(&self) -> Result<(), PluginError> {
        for dir in [
            &self.root,
            &self.packages_dir(),
            &self.config_dir(),
            &self.root.join(".staging"),
        ] {
            std::fs::create_dir_all(dir).map_err(|e| PluginError::io(dir.to_path_buf(), e))?;
        }
        Ok(())
    }

    /// 取 registry 写锁：同一数据目录的多进程（节点 + CLI）写操作串行化。
    ///
    /// 锁文件固定在 `plugins/.registry.lock`，只加排他锁、不删文件（删除会引入
    /// inode 竞态）；等待超时返回可重试的 [`PluginError::RegistryBusy`]。
    fn lock_registry(&self) -> Result<RegistryLock, PluginError> {
        self.ensure_dirs()?;
        let path = self.root.join(".registry.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| PluginError::io(path.clone(), e))?;
        let mut waited = Duration::ZERO;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(RegistryLock { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if waited >= REGISTRY_LOCK_TIMEOUT {
                        return Err(PluginError::RegistryBusy);
                    }
                    std::thread::sleep(REGISTRY_LOCK_STEP);
                    waited += REGISTRY_LOCK_STEP;
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(PluginError::io(path, e));
                }
            }
        }
    }

    /// 清理“registry 里没有任何引用”的遗留版本目录（上次卸载/升级中途失败）。
    fn clear_stale_target(
        &self,
        id: &str,
        version: &str,
        registry: &Registry,
    ) -> Result<(), PluginError> {
        let target = self.package_dir(id, version);
        if !target.exists() {
            return Ok(());
        }
        let referenced = registry.plugins.get(id).is_some_and(|plugin| {
            plugin.manifest.version == version
                || plugin
                    .history
                    .iter()
                    .any(|entry| entry.manifest.version == version)
        });
        if referenced {
            return Ok(());
        }
        self.remove_version_dir(id, version)
    }
    fn load_registry(&self) -> Result<Registry, PluginError> {
        let path = self.registry_path();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(self.load_registry_backup()?.unwrap_or_default());
            }
            Err(e) => return Err(PluginError::io(path, e)),
        };
        match serde_json::from_slice::<Registry>(&bytes) {
            Ok(registry) => {
                if registry.version != REGISTRY_VERSION {
                    return Err(PluginError::RegistryCorrupt(format!(
                        "unsupported registry version {}",
                        registry.version
                    )));
                }
                Ok(registry)
            }
            Err(error) => match self.load_registry_backup()? {
                Some(backup) => Ok(backup),
                None => Err(PluginError::RegistryCorrupt(error.to_string())),
            },
        }
    }

    /// 备份可能早于最近一次撤销，只用于恢复清单，不恢复可运行状态和授权。
    fn load_registry_backup(&self) -> Result<Option<Registry>, PluginError> {
        let backup = self.registry_path().with_extension("json.bak");
        let bytes = match std::fs::read(&backup) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(PluginError::io(backup, e)),
        };
        let mut registry: Registry = serde_json::from_slice(&bytes)
            .map_err(|e| PluginError::RegistryCorrupt(e.to_string()))?;
        if registry.version != REGISTRY_VERSION {
            return Err(PluginError::RegistryCorrupt(format!(
                "unsupported backup registry version {}",
                registry.version
            )));
        }
        for plugin in registry.plugins.values_mut() {
            plugin.state = PluginState::Revoked;
            plugin.granted = Permissions::default();
        }
        Ok(Some(registry))
    }

    fn save_registry(&self, registry: &Registry) -> Result<(), PluginError> {
        self.ensure_dirs()?;
        let path = self.registry_path();
        let text = serde_json::to_vec_pretty(registry)
            .map_err(|e| PluginError::RegistryCorrupt(e.to_string()))?;
        match std::fs::read(&path) {
            Ok(previous) => {
                // 走过备份恢复时，不能再拿已损坏的主文件覆盖唯一完好的备份。
                if serde_json::from_slice::<Registry>(&previous)
                    .is_ok_and(|r| r.version == REGISTRY_VERSION)
                {
                    self.persist_registry_file(&path.with_extension("json.bak"), &previous)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(PluginError::io(path, e)),
        }
        self.persist_registry_file(&path, &text)
    }

    // 在同一目录原子替换；写入或替换失败时旧文件仍在，临时文件由 RAII 回收。
    fn persist_registry_file(&self, path: &Path, bytes: &[u8]) -> Result<(), PluginError> {
        let io_error = |e| PluginError::io(path, e);
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root).map_err(io_error)?;
        tmp.write_all(bytes).map_err(io_error)?;
        tmp.as_file().sync_all().map_err(io_error)?;
        tmp.persist(path).map_err(|e| io_error(e.error))?;
        Ok(())
    }

    fn audit(
        &self,
        event: &str,
        manifest: &PluginManifest,
        state: PluginState,
        trust: TrustLevel,
    ) -> Result<(), PluginError> {
        self.ensure_dirs()?;
        let path = self.audit_path();
        let line = serde_json::json!({
            "ts_ms": now_ms(),
            "event": event,
            "plugin_id": manifest.id,
            "version": manifest.version,
            "state": state.as_str(),
            "trust": trust.as_str(),
        });
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| PluginError::io(path.clone(), e))?;
        writeln!(file, "{line}").map_err(|e| PluginError::Audit(e.to_string()))
    }
}

fn eq_hash(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn source_root(path: &Path) -> Result<PathBuf, PluginError> {
    if !path.exists() {
        return Err(PluginError::io(
            path.to_path_buf(),
            std::io::Error::new(std::io::ErrorKind::NotFound, "path does not exist"),
        ));
    }
    if path.is_file() {
        if path.file_name().and_then(|n| n.to_str()) != Some(MANIFEST_FILE) {
            return Err(PluginError::ManifestInvalid(format!(
                "expected a plugin directory or {MANIFEST_FILE}"
            )));
        }
        return path
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| PluginError::UnsafePath(path.display().to_string()));
    }
    Ok(path.to_path_buf())
}

fn read_manifest(root: &Path) -> Result<PluginManifest, PluginError> {
    let path = root.join(MANIFEST_FILE);
    let metadata =
        std::fs::symlink_metadata(&path).map_err(|e| PluginError::io(path.clone(), e))?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::UnsafePath(path.display().to_string()));
    }
    if !metadata.is_file() {
        return Err(PluginError::ManifestInvalid(format!(
            "{MANIFEST_FILE} is not a regular file"
        )));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| PluginError::io(path, e))?;
    PluginManifest::from_toml_str(&text)
}

fn validate_package(root: &Path, manifest: &PluginManifest) -> Result<(), PluginError> {
    for relative in manifest.required_package_files() {
        let path = root.join(relative);
        let metadata =
            std::fs::symlink_metadata(&path).map_err(|e| PluginError::io(path.clone(), e))?;
        if metadata.file_type().is_symlink() {
            return Err(PluginError::UnsafePath(path.display().to_string()));
        }
        if !metadata.is_file() {
            return Err(PluginError::ManifestInvalid(format!(
                "required package file is not a regular file: {relative}"
            )));
        }
    }
    // `external-service` 的 entrypoint 是 URL，没有本地文件；declarative 可以没有入口。
    if matches!(
        manifest.runtime,
        Runtime::WasmComponent | Runtime::NativeCompanion
    ) && manifest.entrypoint.is_none()
    {
        return Err(PluginError::ManifestInvalid(
            "runtime requires an entrypoint".into(),
        ));
    }
    Ok(())
}

fn copy_tree(
    source: &Path,
    target: &Path,
    total: &mut u64,
    entries: &mut usize,
) -> Result<(), PluginError> {
    let metadata =
        std::fs::symlink_metadata(source).map_err(|e| PluginError::io(source.to_path_buf(), e))?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::UnsafePath(source.display().to_string()));
    }
    *entries += 1;
    if *entries > MAX_PACKAGE_ENTRIES {
        return Err(PluginError::TooManyEntries(MAX_PACKAGE_ENTRIES));
    }
    if metadata.is_dir() {
        std::fs::create_dir_all(target).map_err(|e| PluginError::io(target.to_path_buf(), e))?;
        let mut children = std::fs::read_dir(source)
            .map_err(|e| PluginError::io(source.to_path_buf(), e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PluginError::io(source.to_path_buf(), e))?;
        children.sort_by_key(|entry| entry.file_name());
        for entry in children {
            copy_tree(
                &entry.path(),
                &target.join(entry.file_name()),
                total,
                entries,
            )?;
        }
        return Ok(());
    }
    if !metadata.is_file() {
        return Err(PluginError::UnsafePath(format!(
            "unsupported package entry: {}",
            source.display()
        )));
    }
    *total = total
        .checked_add(metadata.len())
        .ok_or(PluginError::PackageTooLarge(MAX_PACKAGE_BYTES))?;
    if *total > MAX_PACKAGE_BYTES {
        return Err(PluginError::PackageTooLarge(MAX_PACKAGE_BYTES));
    }
    std::fs::copy(source, target).map_err(|e| PluginError::io(target.to_path_buf(), e))?;
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mhop-plugin-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_plugin(dir: &Path, id: &str, runtime: &str, permissions: &str) -> PathBuf {
        write_plugin_version(dir, "source", id, "1.2.3", runtime, permissions)
    }

    fn write_config_plugin(
        dir: &Path,
        subdir: &str,
        id: &str,
        version: &str,
        schema_version: u32,
    ) -> PathBuf {
        let root = dir.join(subdir);
        std::fs::create_dir_all(&root).unwrap();
        let manifest = format!(
            "manifest_version = 1\nid = \"{id}\"\nname = \"Config Plugin\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\nnetwork_read = true\n\n[config]\nschema_version = {schema_version}\n\n[[config.items]]\nkey = \"mode\"\ntype = \"enum\"\noptions = [\"fast\", \"safe\"]\ndefault = \"fast\"\n\n[[config.items]]\nkey = \"enabled\"\ntype = \"boolean\"\ndefault = true\n\n[[config.items]]\nkey = \"label\"\ntype = \"string\"\nmin_length = 0\nmax_length = 8\ndefault = \"\"\n\n[[config.items]]\nkey = \"limit\"\ntype = \"number\"\nmin = 1\nmax = 100\ndefault = 10\n"
        );
        std::fs::write(root.join(MANIFEST_FILE), manifest).unwrap();
        std::fs::write(root.join("plugin.wasm"), b"\0asm").unwrap();
        root
    }
    fn write_plugin_version(
        dir: &Path,
        subdir: &str,
        id: &str,
        version: &str,
        runtime: &str,
        permissions: &str,
    ) -> PathBuf {
        let root = dir.join(subdir);
        std::fs::create_dir_all(&root).unwrap();
        let declarative = if runtime == "declarative" {
            "\n[declarative]\nservices = [{ name = \"demo\", protocol = \"tcp\", listen_port = 18080, target_host = \"127.0.0.1\", target_port = 8080 }]\n"
        } else {
            ""
        };
        let manifest = format!(
            "manifest_version = 1\nid = \"{id}\"\nname = \"Test Plugin\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"{runtime}\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\n{permissions}\n{declarative}"
        );
        std::fs::write(root.join(MANIFEST_FILE), manifest).unwrap();
        std::fs::write(root.join("plugin.wasm"), b"\0asm").unwrap();
        root
    }

    #[test]
    fn reinstall_official_recovers_revoked_state_and_preserves_config() {
        let dir = temp_dir("reinstall-official");
        let source_v1 = write_config_plugin(&dir, "src-v1", "com.example.reinstall", "1.0.0", 1);
        let source_v2 = write_config_plugin(&dir, "src-v2", "com.example.reinstall", "1.0.1", 1);
        let store = PluginStore::new(&dir);
        store.install(&source_v1).unwrap();

        let mut vals = BTreeMap::new();
        vals.insert(
            "mode".to_string(),
            serde_json::Value::String("safe".to_string()),
        );
        store.write_config("com.example.reinstall", &vals).unwrap();

        store.revoke("com.example.reinstall").unwrap();
        assert_eq!(
            store.get("com.example.reinstall").unwrap().unwrap().state,
            PluginState::Revoked
        );
        assert!(store.write_config("com.example.reinstall", &vals).is_err());

        let verifier = crate::signature::UnverifiedVerifier;
        let restored = store.reinstall_official(&source_v1, &verifier).unwrap();
        assert_eq!(restored.state, PluginState::Installed);
        assert_eq!(restored.manifest.version, "1.0.0");
        assert_eq!(
            store
                .read_config("com.example.reinstall")
                .unwrap()
                .values
                .get("mode"),
            Some(&serde_json::Value::String("safe".to_string())),
            "同版本恢复必须保留磁盘配置"
        );

        store.revoke("com.example.reinstall").unwrap();
        let upgraded = store.reinstall_official(&source_v2, &verifier).unwrap();
        assert_eq!(upgraded.manifest.version, "1.0.1");
        assert_eq!(upgraded.state, PluginState::Installed);
        assert_eq!(upgraded.history.len(), 1);
        assert_eq!(upgraded.history[0].manifest.version, "1.0.0");
    }

    #[test]
    fn install_list_enable_disable_remove() {
        let dir = temp_dir("lifecycle");
        let source = write_plugin(
            &dir,
            "com.example.demo",
            "wasm-component",
            "network_read = true",
        );
        let store = PluginStore::new(&dir);

        let installed = store.install(&source).unwrap();
        assert_eq!(installed.state, PluginState::Installed);
        assert_eq!(installed.trust, TrustLevel::Unverified);
        assert_eq!(store.list().unwrap().len(), 1);
        assert!(store
            .packages_dir()
            .join("com.example.demo")
            .join("1.2.3")
            .join("plugin.wasm")
            .is_file());

        assert!(store.enable("com.example.demo", false, &[], false).is_err());
        let enabled = store.enable("com.example.demo", true, &[], true).unwrap();
        assert_eq!(enabled.state, PluginState::Enabled);
        assert!(enabled.granted.network_read);
        assert_eq!(
            store.get("com.example.demo").unwrap().unwrap().state,
            PluginState::Enabled
        );

        let disabled = store.disable("com.example.demo").unwrap();
        assert_eq!(disabled.state, PluginState::Disabled);
        store.remove("com.example.demo").unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(!store.packages_dir().join("com.example.demo").exists());
        let audit = std::fs::read_to_string(store.audit_path()).unwrap();
        assert_eq!(audit.lines().count(), 4);
    }

    #[test]
    fn install_rejects_duplicate_and_unknown_manifest() {
        let dir = temp_dir("duplicate");
        let source = write_plugin(&dir, "com.example.dupe", "wasm-component", "");
        let store = PluginStore::new(&dir);
        store.install(&source).unwrap();
        assert!(matches!(
            store.install(&source),
            Err(PluginError::AlreadyInstalled(_))
        ));

        let bad = dir.join("bad");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(
            bad.join(MANIFEST_FILE),
            "id = \"com.example.bad\"\nname = \"Bad\"\nversion = \"1.0.0\"\nplugin_type = \"workflow\"\nruntime = \"declarative\"\nsurprise = true\n",
        )
        .unwrap();
        assert!(PluginStore::inspect(&bad).is_err());
    }

    #[test]
    fn inspect_does_not_install() {
        let dir = temp_dir("inspect");
        let source = write_plugin(&dir, "com.example.inspect", "declarative", "");
        // declarative 不要求 entrypoint 文件，源目录里的多余文件也不会被执行。
        let manifest = PluginStore::inspect(&source).unwrap();
        assert_eq!(manifest.id, "com.example.inspect");
        assert!(!PluginStore::new(&dir).registry_path().exists());
    }

    #[test]
    fn declared_signature_does_not_bypass_verification() {
        let dir = temp_dir("fake-signature");
        let source = write_plugin(
            &dir,
            "com.example.fake-signature",
            "wasm-component",
            "network_read = true",
        );
        let manifest_path = source.join(MANIFEST_FILE);
        let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
        manifest.push_str(
            "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"not-a-real-key\"\nsignature = \"not-a-real-signature\"\nhash = \"\"\n",
        );
        std::fs::write(&manifest_path, manifest).unwrap();
        let digest = package::package_hash(&source).unwrap();
        let manifest = std::fs::read_to_string(&manifest_path).unwrap();
        std::fs::write(
            &manifest_path,
            manifest.replace("hash = \"\"", &format!("hash = \"{digest}\"")),
        )
        .unwrap();

        let store = PluginStore::new(&dir);
        let installed = store.install(&source).unwrap();
        assert_eq!(installed.trust, TrustLevel::Unverified);
        assert!(matches!(
            store.enable("com.example.fake-signature", true, &[], false),
            Err(PluginError::UnsignedNotAllowed(_))
        ));
    }

    #[test]
    fn upgrade_resets_grants_and_rollback_restores_previous_package() {
        let dir = temp_dir("upgrade");
        let v1 = write_plugin_version(
            &dir,
            "v1",
            "com.example.upgrade",
            "1.0.0",
            "wasm-component",
            "network_read = true",
        );
        let v2 = write_plugin_version(
            &dir,
            "v2",
            "com.example.upgrade",
            "1.1.0",
            "wasm-component",
            "network_read = true",
        );
        let store = PluginStore::new(&dir);
        store.install(&v1).unwrap();
        store
            .enable("com.example.upgrade", true, &[], true)
            .unwrap();

        let upgraded = store.upgrade(&v2).unwrap();
        assert_eq!(upgraded.manifest.version, "1.1.0");
        assert_eq!(upgraded.state, PluginState::Installed);
        assert!(upgraded.granted.requested_keys().is_empty());
        assert_eq!(upgraded.history.len(), 1);
        assert!(store
            .packages_dir()
            .join("com.example.upgrade/1.0.0")
            .is_dir());
        assert!(store
            .packages_dir()
            .join("com.example.upgrade/1.1.0")
            .is_dir());

        let rolled_back = store.rollback("com.example.upgrade").unwrap();
        assert_eq!(rolled_back.manifest.version, "1.0.0");
        assert!(rolled_back.granted.requested_keys().is_empty());
        assert!(rolled_back.history.is_empty());
        assert!(store
            .packages_dir()
            .join("com.example.upgrade/1.0.0")
            .is_dir());
        assert!(!store
            .packages_dir()
            .join("com.example.upgrade/1.1.0")
            .exists());

        store.remove("com.example.upgrade").unwrap();
        assert!(!store.packages_dir().join("com.example.upgrade").exists());
    }

    #[test]
    fn install_rejects_manifest_hash_mismatch() {
        let dir = temp_dir("install-hash");
        let source = write_plugin(
            &dir,
            "com.example.install-hash",
            "wasm-component",
            "network_read = true",
        );
        let manifest_path = source.join(MANIFEST_FILE);
        let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
        manifest.push_str("\n[signature]\nhash = \"0000000000000000000000000000000000000000000000000000000000000000\"\n");
        std::fs::write(&manifest_path, manifest).unwrap();

        let store = PluginStore::new(&dir);
        assert!(matches!(
            store.install(&source),
            Err(PluginError::HashMismatch { .. })
        ));
        assert!(!store.registry_path().exists());
    }

    #[test]
    fn upgrade_hash_failure_keeps_old_version() {
        let dir = temp_dir("upgrade-fail");
        let v1 = write_plugin_version(
            &dir,
            "v1",
            "com.example.upgrade-fail",
            "1.0.0",
            "wasm-component",
            "network_read = true",
        );
        let v2 = write_plugin_version(
            &dir,
            "v2",
            "com.example.upgrade-fail",
            "1.1.0",
            "wasm-component",
            "network_read = true",
        );
        let manifest_path = v2.join(MANIFEST_FILE);
        let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
        manifest.push_str("\n[signature]\nhash = \"0000000000000000000000000000000000000000000000000000000000000000\"\n");
        std::fs::write(&manifest_path, manifest).unwrap();

        let store = PluginStore::new(&dir);
        store.install(&v1).unwrap();
        assert!(matches!(
            store.upgrade(&v2),
            Err(PluginError::HashMismatch { .. })
        ));
        assert_eq!(
            store
                .get("com.example.upgrade-fail")
                .unwrap()
                .unwrap()
                .manifest
                .version,
            "1.0.0"
        );
        assert!(!store
            .packages_dir()
            .join("com.example.upgrade-fail/1.1.0")
            .exists());
    }

    #[test]
    fn upgrade_rejects_tampered_current_package() {
        let dir = temp_dir("upgrade-tamper");
        let v1 = write_plugin_version(
            &dir,
            "v1",
            "com.example.upgrade-tamper",
            "1.0.0",
            "wasm-component",
            "network_read = true",
        );
        let v2 = write_plugin_version(
            &dir,
            "v2",
            "com.example.upgrade-tamper",
            "1.1.0",
            "wasm-component",
            "network_read = true",
        );
        let store = PluginStore::new(&dir);
        store.install(&v1).unwrap();
        std::fs::write(
            store
                .packages_dir()
                .join("com.example.upgrade-tamper/1.0.0/plugin.wasm"),
            b"tampered",
        )
        .unwrap();
        assert!(matches!(
            store.upgrade(&v2),
            Err(PluginError::IntegrityMismatch(_))
        ));
        assert_eq!(
            store
                .get("com.example.upgrade-tamper")
                .unwrap()
                .unwrap()
                .manifest
                .version,
            "1.0.0"
        );
        assert!(!store
            .packages_dir()
            .join("com.example.upgrade-tamper/1.1.0")
            .exists());
    }

    #[test]
    fn enable_rejects_package_tampering() {
        let dir = temp_dir("tamper");
        let source = write_plugin(
            &dir,
            "com.example.tamper",
            "wasm-component",
            "network_read = true",
        );
        let store = PluginStore::new(&dir);
        store.install(&source).unwrap();
        std::fs::write(
            store
                .packages_dir()
                .join("com.example.tamper/1.2.3/plugin.wasm"),
            b"tampered",
        )
        .unwrap();
        assert!(matches!(
            store.enable("com.example.tamper", true, &[], true),
            Err(PluginError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn trusted_verifier_can_install_signed_package() {
        struct AlwaysSigned;
        impl crate::signature::SignatureVerifier for AlwaysSigned {
            fn verify(
                &self,
                _manifest: &PluginManifest,
                _package_hash: &str,
            ) -> Result<TrustLevel, PluginError> {
                Ok(TrustLevel::Signed)
            }
        }

        let dir = temp_dir("signed");
        let source = write_plugin(
            &dir,
            "com.example.signed",
            "wasm-component",
            "network_read = true",
        );
        let manifest_path = source.join(MANIFEST_FILE);
        let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
        manifest.push_str(
            "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"test-key\"\nsignature = \"test-signature\"\nhash = \"\"\n",
        );
        std::fs::write(&manifest_path, manifest).unwrap();
        let digest = package::package_hash(&source).unwrap();
        let manifest = std::fs::read_to_string(&manifest_path).unwrap();
        std::fs::write(
            &manifest_path,
            manifest.replace("hash = \"\"", &format!("hash = \"{digest}\"")),
        )
        .unwrap();

        let store = PluginStore::new(&dir);
        let installed = store.install_with_verifier(&source, &AlwaysSigned).unwrap();
        assert_eq!(installed.trust, TrustLevel::Signed);
        let enabled = store
            .enable("com.example.signed", true, &[], false)
            .unwrap();
        assert_eq!(enabled.state, PluginState::Enabled);
    }

    /// 不能从插件仓库**内部**安装：源目录包含 staging/目标目录时，
    /// 复制会自我嵌套（无界递归 + 磁盘写满）。
    #[test]
    fn install_from_inside_the_store_is_rejected() {
        let dir = temp_dir("install-inside");
        let store = PluginStore::new(dir.join("data"));
        std::fs::create_dir_all(store.packages_dir()).unwrap();
        let source = write_plugin(
            &store.packages_dir(),
            "com.example.inside",
            "wasm-component",
            "",
        );
        assert!(matches!(
            store.install(&source),
            Err(PluginError::UnsafePath(_))
        ));
        assert!(store.list().unwrap().is_empty());
    }

    /// 备份只能恢复包清单，不能证明运行权限仍然有效。
    #[test]
    fn registry_recovers_from_an_interrupted_write() {
        let dir = temp_dir("registry-backup");
        let source = write_plugin(
            &dir,
            "com.example.backup",
            "wasm-component",
            "network_read = true",
        );
        let store = PluginStore::new(&dir);
        store.install(&source).unwrap();
        store.enable("com.example.backup", true, &[], true).unwrap();
        store.revoke("com.example.backup").unwrap();
        assert!(store.registry_path().with_extension("json.bak").exists());

        // 在临时目录内模拟主文件损坏，再检查主文件缺失的恢复分支。
        std::fs::write(store.registry_path(), b"{ broken").unwrap();
        for missing in [false, true] {
            if missing {
                std::fs::remove_file(store.registry_path()).unwrap();
            }
            let recovered = store.get("com.example.backup").unwrap().unwrap();
            assert_eq!(recovered.state, PluginState::Revoked);
            assert_eq!(recovered.granted, Permissions::default());
        }
    }

    /// 包身份：升级或换包后，旧实例必须能被识别为“不一致”。
    #[test]
    fn plugin_identity_detects_upgrade_and_replacement() {
        let dir = temp_dir("identity");
        let v1 = write_plugin_version(
            &dir,
            "v1",
            "com.example.identity",
            "1.0.0",
            "wasm-component",
            "network_read = true",
        );
        let v2 = write_plugin_version(
            &dir,
            "v2",
            "com.example.identity",
            "1.1.0",
            "wasm-component",
            "network_read = true",
        );
        let store = PluginStore::new(&dir);
        store.install(&v1).unwrap();

        let installed = store.get("com.example.identity").unwrap().unwrap();
        let identity = PluginIdentity::of(&installed);
        assert!(identity.matches(&installed));

        // 升级：版本变化 → 旧身份不再匹配当前条目。
        store.upgrade(&v2).unwrap();
        let upgraded = store.get("com.example.identity").unwrap().unwrap();
        assert!(!identity.matches(&upgraded));
        assert!(PluginIdentity::of(&upgraded).matches(&upgraded));

        // 换包（哈希变化）→ 即使版本相同也不再匹配。
        let mut replaced = upgraded.clone();
        replaced.package_hash = "00".repeat(32);
        assert!(!PluginIdentity::of(&upgraded).matches(&replaced));
    }

    /// 声明的依赖必须真实存在且版本匹配，否则不得启用。
    #[test]
    fn enable_requires_declared_dependencies() {
        let dir = temp_dir("dependencies");

        fn write_with_deps(dir: &Path, sub: &str, id: &str, version: &str, deps: &str) -> PathBuf {
            let root = dir.join(sub);
            std::fs::create_dir_all(&root).unwrap();
            let manifest = format!(
                "manifest_version = 1\nid = \"{id}\"\nname = \"Dep Plugin\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\nnetwork_read = true\n\n[dependencies]\n{deps}\n"
            );
            std::fs::write(root.join(MANIFEST_FILE), manifest).unwrap();
            std::fs::write(root.join("plugin.wasm"), b"\0asm").unwrap();
            root
        }

        let store = PluginStore::new(&dir);

        // 依赖未安装。
        let dependent = write_with_deps(
            &dir,
            "dependent",
            "com.example.dependent",
            "1.0.0",
            "\"com.example.base\" = \"^1.0.0\"",
        );
        store.install(&dependent).unwrap();
        assert!(matches!(
            store.enable("com.example.dependent", true, &[], true),
            Err(PluginError::DependencyMissing { .. })
        ));

        // 依赖已安装但版本不满足。
        let base = write_with_deps(&dir, "base", "com.example.base", "0.9.0", "");
        store.install(&base).unwrap();
        assert!(matches!(
            store.enable("com.example.dependent", true, &[], true),
            Err(PluginError::DependencyVersionMismatch { .. })
        ));

        // 升级到满足范围的版本后可启用。
        let base_v2 = write_with_deps(&dir, "base-v2", "com.example.base", "1.2.0", "");
        store.upgrade(&base_v2).unwrap();
        let enabled = store
            .enable("com.example.dependent", true, &[], true)
            .unwrap();
        assert_eq!(enabled.state, PluginState::Enabled);

        // 依赖被撤销后，依赖方的再次启用必须失败。
        store.revoke("com.example.base").unwrap();
        assert!(matches!(
            store.enable("com.example.dependent", true, &[], true),
            Err(PluginError::DependencyRevoked { .. })
        ));
    }

    #[test]
    fn install_rejects_dependency_cycles() {
        let dir = temp_dir("dependency-cycle");
        fn write_with_deps(dir: &Path, sub: &str, id: &str, version: &str, deps: &str) -> PathBuf {
            let root = dir.join(sub);
            std::fs::create_dir_all(&root).unwrap();
            let manifest = format!(
 "manifest_version = 1\nid = \"{id}\"\nname = \"Cycle Plugin\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\nnetwork_read = true\n\n[dependencies]\n{deps}\n"
 );
            std::fs::write(root.join(MANIFEST_FILE), manifest).unwrap();
            std::fs::write(root.join("plugin.wasm"), b"\0asm").unwrap();
            root
        }
        let store = PluginStore::new(&dir);
        let a = write_with_deps(
            &dir,
            "a",
            "com.example.cycle-a",
            "1.0.0",
            "\"com.example.cycle-b\" = \"^1.0.0\"",
        );
        store.install(&a).unwrap();
        let b = write_with_deps(
            &dir,
            "b",
            "com.example.cycle-b",
            "1.0.0",
            "\"com.example.cycle-a\" = \"^1.0.0\"",
        );
        let err = store.install(&b).unwrap_err();
        assert!(matches!(err, PluginError::DependencyCycle { .. }));
        let self_ref = write_with_deps(
            &dir,
            "self",
            "com.example.cycle-self",
            "1.0.0",
            "\"com.example.cycle-self\" = \"^1.0.0\"",
        );
        let err = store.install(&self_ref).unwrap_err();
        assert!(matches!(err, PluginError::DependencyCycle { .. }));
    }

    #[test]
    fn remove_after_revoke_clears_grants() {
        let dir = temp_dir("revoke");
        let source = write_plugin(
            &dir,
            "com.example.revoke",
            "wasm-component",
            "network_read = true",
        );
        let store = PluginStore::new(&dir);
        store.install(&source).unwrap();
        store.enable("com.example.revoke", true, &[], true).unwrap();
        let revoked = store.revoke("com.example.revoke").unwrap();
        assert_eq!(revoked.state, PluginState::Revoked);
        assert!(revoked.granted.requested_keys().is_empty());
        store.remove("com.example.revoke").unwrap();
    }

    #[test]
    fn config_roundtrip_is_validated_atomic_and_removed_with_plugin() {
        let dir = temp_dir("config-roundtrip");
        let source = write_config_plugin(&dir, "source", "com.example.config", "1.0.0", 1);
        let store = PluginStore::new(&dir);
        store.install(&source).unwrap();

        let snapshot = store.read_config("com.example.config").unwrap();
        assert_eq!(snapshot.values.len(), 4);
        assert_eq!(snapshot.values["mode"], serde_json::json!("fast"));
        assert_eq!(snapshot.values["limit"], serde_json::json!(10));
        assert!(snapshot.warnings.is_empty());

        let mut values = BTreeMap::new();
        values.insert("mode".to_string(), serde_json::json!("safe"));
        values.insert("label".to_string(), serde_json::json!("hello"));
        store.write_config("com.example.config", &values).unwrap();
        let path = store.config_path("com.example.config");
        assert!(path.is_file());
        let disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(disk["values"]["mode"], serde_json::json!("safe"));
        assert!(disk.get("secret").is_none());

        // 停用只影响运行，不阻止提前配置。
        store.disable("com.example.config").unwrap();
        let snapshot = store.read_config("com.example.config").unwrap();
        assert_eq!(snapshot.values["label"], serde_json::json!("hello"));

        // 非法值整体拒绝，旧文件与临时文件都不留下部分写入。
        let before = std::fs::read(&path).unwrap();
        let mut invalid = BTreeMap::new();
        invalid.insert("mode".to_string(), serde_json::json!("turbo"));
        assert!(matches!(
            store.write_config("com.example.config", &invalid),
            Err(PluginError::ConfigInvalid(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::read_dir(store.config_dir()).unwrap().count(), 1);

        store.revoke("com.example.config").unwrap();
        assert!(matches!(
            store.write_config("com.example.config", &values),
            Err(PluginError::InvalidState { .. })
        ));
        store.remove("com.example.config").unwrap();
        assert!(path.exists(), "卸载重装必须保留插件配置文件");

        // 重装后仍能读回原配置，显式 purge_config 才删除文件。
        store.install(&source).unwrap();
        let restored = store.read_config("com.example.config").unwrap();
        assert_eq!(restored.values["label"], serde_json::json!("hello"));
        assert_eq!(restored.values["mode"], serde_json::json!("safe"));

        store.purge_config("com.example.config").unwrap();
        assert!(!path.exists(), "显式 purge_config 应删除配置文件");
        store.purge_config("com.example.config").unwrap();
    }

    #[test]
    fn config_survives_upgrade_and_rollback() {
        let dir = temp_dir("config-upgrade");
        let v1 = write_config_plugin(&dir, "v1", "com.example.config-upgrade", "1.0.0", 1);
        let v2 = write_config_plugin(&dir, "v2", "com.example.config-upgrade", "1.1.0", 1);
        let store = PluginStore::new(&dir);
        store.install(&v1).unwrap();
        let mut values = BTreeMap::new();
        values.insert("label".to_string(), serde_json::json!("keep-me"));
        store
            .write_config("com.example.config-upgrade", &values)
            .unwrap();

        store.upgrade(&v2).unwrap();
        let upgraded = store.read_config("com.example.config-upgrade").unwrap();
        assert_eq!(upgraded.values["label"], serde_json::json!("keep-me"));

        store.rollback("com.example.config-upgrade").unwrap();
        let rolled_back = store.read_config("com.example.config-upgrade").unwrap();
        assert_eq!(rolled_back.values["label"], serde_json::json!("keep-me"));
    }

    #[test]
    fn config_reports_missing_corrupt_and_schema_mismatch() {
        let dir = temp_dir("config-errors");
        let source = write_config_plugin(&dir, "source", "com.example.config-errors", "1.0.0", 1);
        let store = PluginStore::new(&dir);
        store.install(&source).unwrap();

        std::fs::write(store.config_path("com.example.config-errors"), b"{ broken").unwrap();
        assert!(matches!(
            store.read_config("com.example.config-errors"),
            Err(PluginError::ConfigCorrupt(_))
        ));

        // 未来 schema 版本不静默覆盖：显示默认值并给出可见警告。
        std::fs::write(
            store.config_path("com.example.config-errors"),
            br#"{"schema_version":2,"values":{"mode":"safe"}}"#,
        )
        .unwrap();
        let snapshot = store.read_config("com.example.config-errors").unwrap();
        assert_eq!(snapshot.values["mode"], serde_json::json!("fast"));
        assert!(snapshot
            .warnings
            .iter()
            .any(|warning| warning.contains("2")));

        let plain = write_plugin(&dir, "com.example.no-config", "wasm-component", "");
        store.install(&plain).unwrap();
        assert!(matches!(
            store.read_config("com.example.no-config"),
            Err(PluginError::ConfigMissing(_))
        ));
    }
}
