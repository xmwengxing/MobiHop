//! Phase 1：安装包携带的内置插件目录。
//!
//! 内置目录是**发现入口**：除编译期钉死的官方发布公钥（见下方安装信任说明）外，
//! `catalog.json` 本身不作为其它信任根：
//! - `catalog.json` 只声明"安装包带了哪些官方包、放在哪个子目录、期望哈希"；
//! - 安装仍走 [`mhop_plugin::PluginLifecycle`]（Manifest / 包哈希 / 签名 / 依赖 / 权限全部复核）；
//! - 若包签名公钥等于编译期钉死的官方发布公钥，安装/升级前把该公钥幂等写入本地信任库
//!   （显式撤销过则不解除并拒绝），随后仍走完整密码学验签与运行期 reconcile 复核；
//!   非该官方公钥签名的包绝不自动信任，仍按原规则要求先加入信任库；
//! - 安装后状态是 `installed`，**不自动启用**；启用仍需权限审阅与未签名放行；
//! - 目录缺失或损坏只让 `catalogAvailable=false`，不影响插件中心的其他功能。
//!
//! 安全边界：
//! - 目录内路径必须是相对路径，规范化后必须仍在 catalog 根目录内（拒绝 `..` / 绝对路径 / 逃逸软链）；
//! - `catalog.json` 有 1 MiB 上限；单个平台包必须能被 `PluginStore::inspect` 解析；
//! - `sha256` 存在时安装前重新计算并与记录比对（目录被替换即拒绝）；
//! - `supported_os` 与当前平台不匹配时拒绝安装，而不是等到首次调用才报入口缺失。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use mhop_plugin::registry::{index_action, IndexAction};
use mhop_plugin::{package_hash, verify_manifest_hash, PluginManifest, PluginStore};

use crate::plugins::{
    after_upgrade_restart, lifecycle_error, mutation, require_lifecycle, PluginMutationResponse,
};
use crate::server::{authorize, ApiError, ApiState};

/// 目录内的索引文件名。
pub const CATALOG_FILE: &str = "catalog.json";
/// 当前只接受 1。
pub const CATALOG_SCHEMA_VERSION: u32 = 1;
/// 索引本身的大小上限。
const MAX_CATALOG_BYTES: u64 = 1024 * 1024;
/// 允许的平台键（与 `std::env::consts::OS` 一致）。
const KNOWN_PLATFORMS: [&str; 4] = ["windows", "linux", "macos", "android"];
/// 可执行文件同级的内置目录名。
const BUNDLED_DIR_NAME: &str = "plugins-bundled";
/// 开发/测试用的环境变量覆盖。
const BUNDLED_ENV: &str = "MOBIHOP_BUNDLED_PLUGINS";

/// 返回内置目录路由（由 [`crate::server::build_router`] 合并）。
pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/plugins/catalog", get(list_catalog))
        .route(
            "/api/v1/plugins/catalog/{id}/install",
            post(install_bundled),
        )
}

// ---------------------------------------------------------------------------
// catalog.json 的磁盘格式
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CatalogFile {
    schema_version: u32,
    #[serde(default)]
    name: Option<String>,
    entries: Vec<CatalogEntryFile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CatalogEntryFile {
    id: String,
    version: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    publisher: Option<String>,
    /// Optional signing key id recorded by the staging scripts (must match the signed Manifest).
    /// 打包脚本（stage-bundled-plugins.ps1 / build-linux.sh）写的是驼峰 `signatureKeyId`；
    /// 这里必须接受驼峰（同时兼容旧的手写下划线 `signature_key_id`），否则
    /// `deny_unknown_fields` 会在解析真实安装包的 catalog.json 时直接失败，导致内置目录不可用。
    #[serde(default, alias = "signature_key_id")]
    signature_key_id: Option<String>,
    platforms: BTreeMap<String, CatalogPackageFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogPackageFile {
    /// 相对 catalog 根目录的子目录（POSIX 分隔符）。
    path: String,
    /// 包目录的 `package_hash`（64 位十六进制，大小写不敏感）；缺省表示目录未记录哈希。
    #[serde(default)]
    sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// 内存视图
// ---------------------------------------------------------------------------

/// 某个平台的可安装包。
#[derive(Debug, Clone)]
pub struct BundledPackage {
    pub platform: String,
    pub root: PathBuf,
    pub sha256: Option<String>,
    pub manifest: PluginManifest,
    pub size_bytes: u64,
}

/// 一个内置插件（可带多平台包）。
#[derive(Debug, Clone)]
pub struct BundledEntry {
    pub id: String,
    pub version: String,
    pub description: Option<String>,
    pub publisher: Option<String>,
    pub signature_key_id: Option<String>,
    pub packages: BTreeMap<String, BundledPackage>,
}

impl BundledEntry {
    /// 当前平台的可安装包。
    pub fn package_for_current_platform(&self) -> Option<&BundledPackage> {
        self.packages.get(std::env::consts::OS)
    }

    /// 指定平台的可安装包。
    pub fn package_for(&self, platform: &str) -> Option<&BundledPackage> {
        self.packages.get(platform)
    }

    /// 是否至少有一个可用平台包。
    pub fn platform_list(&self) -> Vec<String> {
        self.packages.keys().cloned().collect()
    }
}

/// 已加载的内置目录。
#[derive(Debug, Clone)]
pub struct BundledCatalog {
    root: PathBuf,
    name: Option<String>,
    entries: Vec<BundledEntry>,
}

impl BundledCatalog {
    /// 从指定根目录读取 `catalog.json`。
    ///
    /// `Ok(None)` 表示目录存在但没有索引文件（未携带内置插件）；
    /// `Err` 表示索引存在但损坏/路径越界——调用方应明确告警，不能伪装成"没有内置插件"。
    pub fn load(root: impl AsRef<Path>) -> Result<Option<Self>, String> {
        let root = root.as_ref();
        let path = root.join(CATALOG_FILE);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("读取 {} 失败: {error}", path.display())),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(format!(
                "{} 必须是普通文件（不能是软链或目录）",
                path.display()
            ));
        }
        if metadata.len() > MAX_CATALOG_BYTES {
            return Err(format!(
                "{} 超过 {MAX_CATALOG_BYTES} 字节上限",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("读取 {} 失败: {error}", path.display()))?;
        let file: CatalogFile = serde_json::from_str(&text)
            .map_err(|error| format!("解析 {} 失败: {error}", path.display()))?;
        if file.schema_version != CATALOG_SCHEMA_VERSION {
            return Err(format!(
                "{} 的 schemaVersion={}，当前只接受 {}",
                path.display(),
                file.schema_version,
                CATALOG_SCHEMA_VERSION
            ));
        }
        let root_canonical = std::fs::canonicalize(root)
            .map_err(|error| format!("规范化内置目录 {} 失败: {error}", root.display()))?;
        let mut entries = Vec::with_capacity(file.entries.len());
        let mut seen = std::collections::BTreeSet::new();
        for entry in file.entries {
            if !seen.insert(entry.id.clone()) {
                return Err(format!("内置目录出现重复插件 id: {}", entry.id));
            }
            if entry.version.trim().is_empty() {
                return Err(format!("内置插件 {} 缺少版本号", entry.id));
            }
            if let Some(key_id) = &entry.signature_key_id {
                if key_id.len() != 16 || !key_id.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(format!(
                        "内置插件 {} 的 signatureKeyId 不是 16 位十六进制",
                        entry.id
                    ));
                }
            }
            let mut packages = BTreeMap::new();
            for (platform, package) in entry.platforms {
                if !KNOWN_PLATFORMS.contains(&platform.as_str()) {
                    return Err(format!(
                        "内置插件 {} 声明了未知平台 {:?}（只允许 {:?}）",
                        entry.id, platform, KNOWN_PLATFORMS
                    ));
                }
                let relative = validate_relative(&package.path)?;
                let dir = root_canonical.join(&relative);
                let canonical = std::fs::canonicalize(&dir).map_err(|error| {
                    format!(
                        "内置插件 {} 的 {} 包目录 {} 不存在或不可读: {error}",
                        entry.id,
                        platform,
                        dir.display()
                    )
                })?;
                if !canonical.starts_with(&root_canonical) {
                    return Err(format!(
                        "内置插件 {} 的 {} 包目录逃逸到 catalog 根之外",
                        entry.id, platform
                    ));
                }
                let manifest = PluginStore::inspect(&canonical).map_err(|error| {
                    format!(
                        "内置插件 {} 的 {} 包 Manifest 非法: {error}",
                        entry.id, platform
                    )
                })?;
                if manifest.id != entry.id {
                    return Err(format!(
                        "内置插件 {} 的 {} 包 Manifest id 是 {}（不一致）",
                        entry.id, platform, manifest.id
                    ));
                }
                if manifest.version != entry.version {
                    return Err(format!(
                        "内置插件 {} 的 {} 包版本是 {}，索引写的是 {}",
                        entry.id, platform, manifest.version, entry.version
                    ));
                }
                if let Some(hash) = &package.sha256 {
                    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(format!(
                            "内置插件 {} 的 {} 包 sha256 不是 64 位十六进制",
                            entry.id, platform
                        ));
                    }
                }
                if let Some(expected_key_id) = &entry.signature_key_id {
                    let actual = signature_key_id(&manifest);
                    if actual.as_deref() != Some(expected_key_id.as_str()) {
                        return Err(format!(
                            "内置插件 {} 的 {} 包签名密钥 {:?} 与 catalog 声明的 {} 不一致",
                            entry.id, platform, actual, expected_key_id
                        ));
                    }
                }
                let size_bytes = dir_size(&canonical)?;
                packages.insert(
                    platform.clone(),
                    BundledPackage {
                        platform,
                        root: canonical,
                        sha256: package.sha256.map(|hash| hash.to_ascii_lowercase()),
                        manifest,
                        size_bytes,
                    },
                );
            }
            if packages.is_empty() {
                return Err(format!("内置插件 {} 没有声明任何平台包", entry.id));
            }
            entries.push(BundledEntry {
                id: entry.id,
                version: entry.version,
                description: entry.description,
                publisher: entry.publisher,
                signature_key_id: entry.signature_key_id,
                packages,
            });
        }
        Ok(Some(Self {
            root: root_canonical,
            name: file.name,
            entries,
        }))
    }

    /// 按启动约定定位内置目录：
    /// 1. 显式配置（`bundled_plugins_dir`）；
    /// 2. 环境变量 `MOBIHOP_BUNDLED_PLUGINS`；
    /// 3. 可执行文件同级的 `plugins-bundled/`（Windows 安装目录 / Linux deb `/usr/bin`）；
    /// 4. `<exe>/../Resources/plugins-bundled/`（macOS `.app`：`Contents/MacOS` → `Contents/Resources`）；
    /// 5. `<exe>/../share/mobihop/plugins-bundled/`（Linux deb / macOS pkg）。
    ///
    /// 显式路径存在但没有 `catalog.json` 时返回 `Ok(None)`，**不**继续回退到别的目录
    /// （配置是管理员的明确意图，回退会让人误以为配置被忽略）。
    pub fn locate(explicit: Option<&Path>) -> Result<Option<Self>, String> {
        if let Some(path) = explicit {
            return Self::load(path);
        }
        if let Some(path) = std::env::var_os(BUNDLED_ENV) {
            return Self::load(PathBuf::from(path));
        }
        let exe = std::env::current_exe()
            .map_err(|error| format!("无法取得当前可执行文件路径: {error}"))?;
        let Some(dir) = exe.parent() else {
            return Ok(None);
        };
        if let Some(catalog) = Self::load(dir.join(BUNDLED_DIR_NAME))? {
            return Ok(Some(catalog));
        }
        if let Some(resources) = dir
            .parent()
            .map(|parent| parent.join("Resources").join(BUNDLED_DIR_NAME))
        {
            if let Some(catalog) = Self::load(resources)? {
                return Ok(Some(catalog));
            }
        }
        if let Some(share) = dir
            .parent()
            .map(|parent| parent.join("share/mobihop").join(BUNDLED_DIR_NAME))
        {
            if let Some(catalog) = Self::load(share)? {
                return Ok(Some(catalog));
            }
        }
        Ok(None)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn entries(&self) -> &[BundledEntry] {
        &self.entries
    }

    pub fn entry(&self, id: &str) -> Option<&BundledEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }
}

/// 只允许普通相对路径；拒绝绝对路径、`..`、盘符、空段与 NUL。
fn validate_relative(path: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(format!("内置包路径非法: {path:?}"));
    }
    if Path::new(trimmed).is_absolute() || trimmed.contains('\\') || trimmed.contains(':') {
        return Err(format!("内置包路径必须是相对 POSIX 路径: {path:?}"));
    }
    let mut out = PathBuf::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("内置包路径包含非法段: {path:?}"));
        }
        out.push(segment);
    }
    Ok(out)
}

/// 目录内普通文件字节数之和（用于界面显示体积）。
fn dir_size(root: &Path) -> Result<u64, String> {
    fn walk(path: &Path, total: &mut u64) -> Result<(), String> {
        for entry in std::fs::read_dir(path)
            .map_err(|error| format!("读取 {} 失败: {error}", path.display()))?
        {
            let entry = entry.map_err(|error| format!("读取目录项失败: {error}"))?;
            let metadata = entry
                .metadata()
                .map_err(|error| format!("读取 {} 元数据失败: {error}", entry.path().display()))?;
            if metadata.is_dir() {
                walk(&entry.path(), total)?;
            } else if metadata.is_file() {
                *total = total.saturating_add(metadata.len());
            }
        }
        Ok(())
    }
    let mut total = 0;
    walk(root, &mut total)?;
    Ok(total)
}

// ---------------------------------------------------------------------------
// HTTP 视图
// ---------------------------------------------------------------------------

/// `GET /api/v1/plugins/catalog` 的一条记录。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogItem {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub publisher: Option<String>,
    pub plugin_type: String,
    pub runtime: String,
    pub permissions: Vec<String>,
    /// 索引里声明的平台（用于界面区分"只支持 Windows"）。
    pub platforms: Vec<String>,
    pub platform: String,
    pub platform_supported: bool,
    pub package_sha256: Option<String>,
    pub package_size_bytes: u64,
    /// 未签名包在启用时仍需显式放行；索引不宣称"已信任"。
    pub unsigned: bool,
    pub signature_key_id: Option<String>,
    pub installed_version: Option<String>,
    pub installed_state: Option<String>,
    /// `install` / `upgrade` / `current` / `downgrade` / `unsupported`.
    pub action: String,
}

/// `GET /api/v1/plugins/catalog` 响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginCatalogResponse {
    pub catalog_available: bool,
    pub source: String,
    pub entries: Vec<CatalogItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn signature_key_id(manifest: &PluginManifest) -> Option<String> {
    manifest
        .signature
        .as_ref()
        .and_then(|signature| signature.public_key.as_deref())
        .and_then(|encoded| mhop_plugin::parse_public_key(encoded).ok())
        .map(|record| mhop_plugin::key_id_hex(&record.key_id))
}

fn action_for(installed: Option<&str>, candidate: &str, supported: bool) -> &'static str {
    if !supported {
        return "unsupported";
    }
    match index_action(installed, candidate) {
        IndexAction::Install => "install",
        IndexAction::Upgrade => "upgrade",
        IndexAction::Current => "current",
        IndexAction::Downgrade => "downgrade",
    }
}

/// 包 Manifest 签名公钥是否与编译期钉死的官方内置发布公钥完全一致。
fn manifest_uses_official_bundled_key(manifest: &PluginManifest) -> bool {
    let Some(raw_pk) = manifest
        .signature
        .as_ref()
        .and_then(|sig| sig.public_key.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let (Some(pinned), Some(candidate)) = (
        mhop_plugin::parse_public_key(mhop_plugin::OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY).ok(),
        mhop_plugin::parse_public_key(raw_pk).ok(),
    ) else {
        return false;
    };
    candidate.public_key == pinned.public_key
}

/// 为内置目录包准备信任判定：仅当包签名公钥与编译期钉死的官方发布公钥完全一致时，
/// 把该官方公钥写入本地信任库（`TrustStore::ensure_official_bundled_key_trusted`），
/// 让后续安装/升级与运行期 reconcile 都通过常规 `MinisignVerifier` 密码学复核。
/// 其它公钥/未签名包不改动信任库，保持原 D4-B / D6 行为。
fn ensure_official_key_trusted_for_bundled(
    trust_store: &mhop_plugin::TrustStore,
    manifest: &PluginManifest,
) -> Result<(), ApiError> {
    if !manifest_uses_official_bundled_key(manifest) {
        return Ok(());
    }
    trust_store
        .ensure_official_bundled_key_trusted()
        .map_err(|error| ApiError::Forbidden(error.to_string()))
}

/// 读取安装包携带的内置插件目录。没有目录时返回 `catalogAvailable=false` + 说明。
pub async fn list_catalog(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<PluginCatalogResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let Some(catalog) = state.plugins.bundled_catalog() else {
        return Ok(Json(PluginCatalogResponse {
            catalog_available: false,
            source: "none".into(),
            entries: Vec::new(),
            note: Some(
                "当前发行未携带内置插件目录（未找到 catalog.json）；可在「安装插件」中手动安装。"
                    .into(),
            ),
        }));
    };
    let installed: BTreeMap<String, (String, String)> = state
        .plugins
        .lifecycle()
        .map(|lifecycle| lifecycle.store().list())
        .transpose()
        .map_err(lifecycle_error)?
        .unwrap_or_default()
        .into_iter()
        .map(|(id, plugin)| {
            (
                id,
                (plugin.manifest.version, plugin.state.as_str().to_string()),
            )
        })
        .collect();
    let os = std::env::consts::OS;
    let entries = catalog
        .entries()
        .iter()
        .map(|entry| {
            let package = entry.package_for(os);
            let manifest = package.map(|package| &package.manifest).or_else(|| {
                entry
                    .packages
                    .values()
                    .next()
                    .map(|package| &package.manifest)
            });
            let current = installed.get(&entry.id);
            let supported = package.is_some();
            CatalogItem {
                id: entry.id.clone(),
                name: manifest
                    .map(|manifest| manifest.name.clone())
                    .unwrap_or_else(|| entry.id.clone()),
                version: entry.version.clone(),
                description: entry
                    .description
                    .clone()
                    .or_else(|| manifest.and_then(|manifest| manifest.description.clone())),
                publisher: entry
                    .publisher
                    .clone()
                    .or_else(|| manifest.and_then(|manifest| manifest.author.clone())),
                plugin_type: manifest
                    .map(|manifest| manifest.plugin_type.as_str().to_string())
                    .unwrap_or_default(),
                runtime: manifest
                    .map(|manifest| manifest.runtime.as_str().to_string())
                    .unwrap_or_default(),
                permissions: manifest
                    .map(|manifest| {
                        manifest
                            .permissions
                            .requested_keys()
                            .into_iter()
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                platforms: entry.platform_list(),
                platform: os.to_string(),
                platform_supported: supported,
                package_sha256: package.and_then(|package| package.sha256.clone()),
                package_size_bytes: package.map(|package| package.size_bytes).unwrap_or(0),
                unsigned: manifest.is_some_and(|manifest| manifest.is_unsigned()),
                signature_key_id: manifest.and_then(signature_key_id),
                installed_version: current.map(|(version, _)| version.clone()),
                installed_state: current.map(|(_, state)| state.clone()),
                action: action_for(
                    current.map(|(version, _)| version.as_str()),
                    &entry.version,
                    supported,
                )
                .to_string(),
            }
        })
        .collect();
    Ok(Json(PluginCatalogResponse {
        catalog_available: true,
        source: "bundled".into(),
        entries,
        note: None,
    }))
}

/// `POST /api/v1/plugins/catalog/{id}/install`：安装/升级内置包（不自动启用）。
pub async fn install_bundled(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let catalog = state
        .plugins
        .bundled_catalog()
        .ok_or_else(|| ApiError::Unavailable("当前发行未携带内置插件目录".into()))?;
    let entry = catalog
        .entry(&id)
        .ok_or_else(|| ApiError::NotFound(format!("内置插件目录中没有 {id}")))?;
    let os = std::env::consts::OS;
    let package = entry.package_for(os).ok_or_else(|| {
        ApiError::Conflict(format!(
            "内置插件 {id} 没有 {os} 平台包（可用平台：{}）",
            entry.platform_list().join(", ")
        ))
    })?;
    if !package.manifest.supported_os.is_empty()
        && !package
            .manifest
            .supported_os
            .iter()
            .any(|platform| platform == os)
    {
        return Err(ApiError::Conflict(format!(
            "内置插件 {id} 的 Manifest 不支持当前平台 {os}（supported_os={:?}）",
            package.manifest.supported_os
        )));
    }
    let mut warnings = Vec::new();
    if let Some(expected) = &package.sha256 {
        let actual = package_hash(&package.root).map_err(|error| {
            ApiError::Internal(format!("计算内置插件 {id} 的包哈希失败: {error}"))
        })?;
        if !expected.eq_ignore_ascii_case(&actual) {
            return Err(ApiError::Forbidden(format!(
                "内置插件 {id} 的包哈希不符：catalog={expected}，实际={actual}"
            )));
        }
    } else {
        warnings.push(format!(
            "内置目录未记录 {id} 的包哈希；本次安装未校验安装包是否被替换"
        ));
    }
    // 钉死的官方内置签名密钥按需写入本地信任库；非官方密钥不改动信任库。
    ensure_official_key_trusted_for_bundled(lifecycle.trust_store(), &package.manifest)?;
    let installed = lifecycle.store().get(&id).map_err(lifecycle_error)?;
    let was_installed = installed.is_some();
    let outcome = match installed {
        // 钉死官方公钥包此前因信任库缺 key 等原因被热对账标为 revoked（终态，普通 upgrade/repair 拒绝）：
        // 用户显式点内置卡片安装/升级时走原子恢复性重装（已通过上方哈希比对，随后完整验签，保留配置）。
        // 非官方公钥包绝不进入此分支。
        Some(cur)
            if cur.state == mhop_plugin::PluginState::Revoked
                && manifest_uses_official_bundled_key(&package.manifest) =>
        {
            warnings.push(format!(
                "内置插件 {id} 此前处于 revoked 撤销状态（原版本 {}）；本次按用户点击用官方内置包恢复重装（保留配置，回到已安装待审阅授权状态）",
                cur.manifest.version
            ));
            lifecycle.reinstall_official(&package.root)
        }
        None => lifecycle.install_official(&package.root),
        Some(current) if current.manifest.version == entry.version => {
            // 同版本已安装：完整性正常时保持“已安装”冲突；若现有包哈希/manifest
            // 校验失败（例如历史 macOS 构建先算 catalog 后签名导致漂移），用刚通过
            // catalog 校验的官方包做同版本修复重装，避免用户只能手工卸载且配置丢失。
            let root = lifecycle.store().installed_root(&id).map_err(lifecycle_error)?;
            let intact = package_hash(&root)
                .ok()
                .is_some_and(|actual| {
                    actual.eq_ignore_ascii_case(&current.package_hash)
                        && verify_manifest_hash(&current.manifest, &actual).is_ok()
                });
            if intact {
                return Err(ApiError::Conflict(format!(
                    "内置插件 {id} 的 {} 已安装",
                    entry.version
                )));
            }
            warnings.push(format!(
                "已安装的 {id} {} 包完整性校验失败，已用内置官方包同版本重装修复；请重新审阅并启用授权",
                entry.version
            ));
            lifecycle.repair_official(&package.root)
        }
        Some(current) => {
            let current_version = semver::Version::parse(&current.manifest.version)
                .map_err(|error| ApiError::Internal(format!("已安装版本无法解析: {error}")))?;
            let candidate_version = semver::Version::parse(&entry.version)
                .map_err(|error| ApiError::Internal(format!("内置版本无法解析: {error}")))?;
            if candidate_version <= current_version {
                return Err(ApiError::Conflict(format!(
                    "内置插件 {id} 的 {} 不高于已安装的 {}",
                    entry.version, current.manifest.version
                )));
            }
            lifecycle.upgrade_official(&package.root)
        }
    }
    .map_err(lifecycle_error)?;
    if was_installed {
        // 与 `/upgrade` 一致：升级后停旧 Companion 并按需拉起新版被控端。
        after_upgrade_restart(&state, &id, &outcome.plugin).await;
    }
    let action = if was_installed { "upgrade" } else { "install" };
    let mut response = mutation(&state, action, outcome);
    response.warnings.extend(warnings);
    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mh-plugin-catalog-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_package(root: &Path, id: &str, version: &str, os: &str) {
        let package = root.join("pkg");
        std::fs::create_dir_all(package.join("bin")).unwrap();
        std::fs::write(
            package.join("mhop-plugin.toml"),
            format!(
                "manifest_version = 1\n\
                 id = \"{id}\"\n\
                 name = \"Bundled Test\"\n\
                 version = \"{version}\"\n\
                 plugin_type = \"application-adapter\"\n\
                 runtime = \"native-companion\"\n\
                 entrypoint = \"bin/demo.exe\"\n\
                 supported_os = [\"{os}\"]\n\
                 \n\
                 [permissions]\n\
                 native_rpc = true\n"
            ),
        )
        .unwrap();
        std::fs::write(package.join("bin/demo.exe"), b"\0demo").unwrap();
    }

    fn write_catalog(root: &Path, body: &str) {
        std::fs::write(root.join(CATALOG_FILE), body).unwrap();
    }

    #[test]
    fn loads_catalog_and_resolves_platform_package() {
        let root = unique_dir("load");
        write_package(&root, "com.test.demo", "0.1.0", std::env::consts::OS);
        let hash = package_hash(&root.join("pkg")).unwrap();
        let body = format!(
            r#"{{
  "schemaVersion": 1,
  "entries": [
    {{
      "id": "com.test.demo",
      "version": "0.1.0",
      "platforms": {{ "{}": {{ "path": "pkg", "sha256": "{}" }} }}
    }}
  ]
}}"#,
            std::env::consts::OS,
            hash
        );
        write_catalog(&root, &body);
        let catalog = BundledCatalog::load(&root).unwrap().unwrap();
        let entry = catalog.entry("com.test.demo").unwrap();
        let package = entry.package_for_current_platform().unwrap();
        assert_eq!(package.manifest.version, "0.1.0");
        assert_eq!(package.sha256.as_deref(), Some(hash.as_str()));
    }

    #[test]
    fn rejects_path_escape_and_unknown_platform() {
        let root = unique_dir("escape");
        std::fs::create_dir_all(root.join("pkg")).unwrap();
        write_catalog(
            &root,
            r#"{"schemaVersion":1,"entries":[{"id":"com.test.x","version":"1.0.0","platforms":{"windows":{"path":"../pkg"}}}]}"#,
        );
        assert!(BundledCatalog::load(&root).is_err());
        write_catalog(
            &root,
            r#"{"schemaVersion":1,"entries":[{"id":"com.test.x","version":"1.0.0","platforms":{"plan9":{"path":"pkg"}}}]}"#,
        );
        assert!(BundledCatalog::load(&root).is_err());
    }

    #[test]
    fn loads_catalog_with_android_platform_package() {
        let root = unique_dir("android");
        let package = root.join("pkg");
        std::fs::create_dir_all(package.join("ui")).unwrap();
        std::fs::write(
            package.join("mhop-plugin.toml"),
            "manifest_version = 1\n\
             id = \"com.mobihop.android.lan-panel\"\n\
             name = \"Android Declarative\"\n\
             version = \"0.1.0\"\n\
             plugin_type = \"network-connector\"\n\
             runtime = \"declarative\"\n\
             supported_os = [\"android\"]\n\
             \n\
             [permissions]\n\
             network_service_register = true\n\
             network_connect = true\n\
             \n\
             [declarative]\n\
             services = [\n\
               { name = \"web\", protocol = \"tcp\", listen_port = 18080, target_host = \"127.0.0.1\", target_port = 8080 }\n\
             ]\n\
             \n\
             [ui]\n\
             index = \"ui/index.html\"\n\
             title = \"Android Panel\"\n\
             window = \"both\"\n",
        )
        .unwrap();
        std::fs::write(
            package.join("ui/index.html"),
            "<!doctype html><title>ok</title>",
        )
        .unwrap();
        write_catalog(
            &root,
            r#"{"schemaVersion":1,"entries":[{"id":"com.mobihop.android.lan-panel","version":"0.1.0","platforms":{"android":{"path":"pkg"}}}]}"#,
        );
        let catalog = BundledCatalog::load(&root)
            .expect("Android 平台键必须被内置目录接受")
            .expect("catalog.json 存在时必须返回目录");
        let entry = catalog
            .entries()
            .iter()
            .find(|entry| entry.id == "com.mobihop.android.lan-panel")
            .expect("应能定位 Android 声明式插件");
        let package = entry
            .package_for("android")
            .expect("应解析到 android 平台包");
        assert_eq!(package.manifest.runtime, mhop_plugin::Runtime::Declarative);
    }

    #[test]
    fn missing_catalog_is_not_an_error() {
        let root = unique_dir("missing");
        assert!(BundledCatalog::load(&root).unwrap().is_none());
    }

    #[test]
    fn catalog_entry_accepts_staging_camel_case_key_id_and_rejects_unknown_fields() {
        // 与 tools/stage-bundled-plugins.ps1 / build-linux.sh 输出的条目字段完全一致。
        let camel = r#"{
          "schemaVersion": 1,
          "name": "MobiHop",
          "entries": [{
            "id": "com.test.demo",
            "version": "0.1.0",
            "description": "desc",
            "publisher": "MobiHop",
            "signatureKeyId": "8304D000B4C801E9",
            "platforms": { "windows": { "path": "pkg", "sha256": "abcd" } }
          }]
        }"#;
        let file: CatalogFile =
            serde_json::from_str(camel).expect("驼峰 signatureKeyId 必须可解析");
        assert_eq!(
            file.entries[0].signature_key_id.as_deref(),
            Some("8304D000B4C801E9")
        );

        // 兼容手写的下划线别名。
        let snake = camel.replace("signatureKeyId", "signature_key_id");
        let file2: CatalogFile = serde_json::from_str(&snake).expect("下划线别名也兼容");
        assert_eq!(
            file2.entries[0].signature_key_id.as_deref(),
            Some("8304D000B4C801E9")
        );

        // deny_unknown_fields 不能被破坏（真正拼错的字段仍须报错）。
        let bad = camel.replace("\"publisher\": \"MobiHop\",", "\"unexpectedField\": 1,");
        assert!(serde_json::from_str::<CatalogFile>(&bad).is_err());
    }

    #[test]
    fn only_pinned_official_public_key_triggers_trust_provisioning() {
        let root = unique_dir("trust-provision");
        let trust = mhop_plugin::TrustStore::new(&root);

        let mut other_pk = mhop_plugin::signature::encode_public_key(&[1u8; 8], &[2u8; 32]);
        assert!(!other_pk.is_empty());
        let other_toml = format!(
            "manifest_version = 1\nid = \"com.test.other\"\nname = \"Other\"\nversion = \"1.0.0\"\nplugin_type = \"application-adapter\"\nruntime = \"native-companion\"\nentrypoint = \"bin/demo.exe\"\n\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{other_pk}\"\nsignature = \"invalid\"\n"
        );
        let other_manifest: PluginManifest = toml::from_str(&other_toml).unwrap();
        ensure_official_key_trusted_for_bundled(&trust, &other_manifest).unwrap();
        assert!(
            trust.load().unwrap().keys().is_empty(),
            "非官方公钥绝不能自动写入信任库"
        );

        let official_toml = format!(
            "manifest_version = 1\nid = \"com.test.official\"\nname = \"Official\"\nversion = \"1.0.0\"\nplugin_type = \"application-adapter\"\nruntime = \"native-companion\"\nentrypoint = \"bin/demo.exe\"\n\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{}\"\nsignature = \"placeholder\"\n",
            mhop_plugin::OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY
        );
        let official_manifest: PluginManifest = toml::from_str(&official_toml).unwrap();
        ensure_official_key_trusted_for_bundled(&trust, &official_manifest).unwrap();
        let keys = trust.load().unwrap();
        assert_eq!(keys.keys().len(), 1);
        assert_eq!(keys.keys()[0].key_id, "8304D000B4C801E9");
        other_pk.clear();
        let _ = std::fs::remove_dir_all(&root);
    }
}
