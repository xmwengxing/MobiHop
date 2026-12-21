//! npm 插件包解析、SRI 校验与安全解包（Phase 3）。
//!
//! 本模块**绝不执行 npm 或任何生命周期脚本**：它只解析 npm specifier、读取
//! registry packument 对应的元数据、校验 `sha512-...` SRI、把 `.tgz` 解压成
//! `(相对路径, 字节)` 文件表，然后交给 [`crate::PluginLifecycle`] 做 Manifest、
//! 包哈希、签名与信任校验。网络拉取在 `mhop-rpc` / `mobihop-cli` 层完成。

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::error::PluginError;
use crate::manifest::PluginManifest;
use crate::package::{MAX_PACKAGE_BYTES, MAX_PACKAGE_ENTRIES};

pub const DEFAULT_NPM_REGISTRY: &str = "https://registry.npmjs.org";
pub const NPM_PLUGIN_KEYWORD: &str = "mobihop-plugin";
const MAX_PACKUMENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_TARBALL_BYTES: usize = 64 * 1024 * 1024;

/// 解析后的 `npm:<name>[@<version-or-tag>]` 说明符。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmSpec {
    pub package: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

impl NpmSpec {
    /// 解析 `npm:pkg`、`npm:pkg@1.2.3`、`npm:@scope/pkg@next`。
    ///
    /// 为兼容 UI/clipboard，也接受省略 `npm:` 前缀的包名；但拒绝空白、控制字符、
    /// 超过 npm 限制的包名以及 semver range（避免把 `latest` 之外的范围当成精确版本）。
    pub fn parse(input: &str) -> Result<Self, PluginError> {
        let raw = input.trim();
        let raw = raw.strip_prefix("npm:").unwrap_or(raw).trim();
        if raw.is_empty()
            || raw.len() > 220
            || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(PluginError::PackageInvalid(format!(
                "invalid npm specifier {input:?}"
            )));
        }
        let (package, selector) = if let Some(rest) = raw.strip_prefix('@') {
            let slash = rest.find('/').ok_or_else(|| {
                PluginError::PackageInvalid(format!(
                    "scoped npm package must be @scope/name: {raw:?}"
                ))
            })?;
            let scope = &rest[..slash];
            let after = &rest[slash + 1..];
            if scope.is_empty() || after.is_empty() {
                return Err(PluginError::PackageInvalid(format!(
                    "invalid scoped npm package {raw:?}"
                )));
            }
            let (name, selector) = match after.rfind('@') {
                Some(at) => (&after[..at], Some(&after[at + 1..])),
                None => (after, None),
            };
            (format!("@{scope}/{name}"), selector)
        } else {
            match raw.find('@') {
                Some(at) => (raw[..at].to_string(), Some(&raw[at + 1..])),
                None => (raw.to_string(), None),
            }
        };
        validate_package_name(&package)?;
        let selector = selector
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(validate_selector)
            .transpose()?;
        Ok(Self {
            package: package.to_string(),
            selector,
        })
    }

    /// npm registry 文档路径（scoped 包把 `/` 编码为 `%2f`）。
    pub fn registry_path(&self) -> String {
        self.package.replace('/', "%2f")
    }

    /// 规范化后的安装说明符。
    pub fn canonical(&self) -> String {
        match &self.selector {
            Some(selector) => format!("npm:{}@{selector}", self.package),
            None => format!("npm:{}", self.package),
        }
    }
}

fn validate_package_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty() || name.len() > 214 {
        return Err(PluginError::PackageInvalid(format!(
            "invalid npm package name {name:?}"
        )));
    }
    if let Some(rest) = name.strip_prefix('@') {
        let (scope, pkg) = rest.split_once('/').ok_or_else(|| {
            PluginError::PackageInvalid(format!("invalid scoped npm package {name:?}"))
        })?;
        validate_name_segment(scope)?;
        validate_name_segment(pkg)?;
    } else {
        validate_name_segment(name)?;
    }
    Ok(())
}

fn validate_name_segment(segment: &str) -> Result<(), PluginError> {
    if segment.is_empty()
        || segment.len() > 214
        || segment.starts_with('.')
        || segment.starts_with('_')
        || segment.ends_with('.')
        || segment.contains("..")
        || !segment.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_' | '.')
        })
    {
        return Err(PluginError::PackageInvalid(format!(
            "invalid npm package name segment {segment:?}"
        )));
    }
    Ok(())
}

fn validate_selector(selector: &str) -> Result<String, PluginError> {
    if selector.len() > 128 {
        return Err(PluginError::PackageInvalid(
            "npm version selector is too long".into(),
        ));
    }
    if Version::parse(selector).is_ok() {
        return Ok(selector.to_string());
    }
    // dist-tag：不允许 semver range 前缀（^ / ~ / > / < / * / 空格 / ||）。
    let valid_tag = !selector.is_empty()
        && selector.len() <= 64
        && selector
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if !valid_tag || selector.contains("..") {
        return Err(PluginError::PackageInvalid(format!(
            "npm selector {selector:?} must be an exact semver version or a dist-tag"
        )));
    }
    Ok(selector.to_string())
}

/// 校验并规范化 npm registry URL。
///
/// 默认 `https://registry.npmjs.org`；只允许 `https://`，以及回环地址上的 `http://`
/// （本机镜像/测试服务器）。拒绝 userinfo、非根 host 与 query/fragment。
pub fn normalize_registry_url(raw: Option<&str>) -> Result<String, PluginError> {
    let raw = raw.map(str::trim).filter(|value| !value.is_empty());
    let raw = raw.unwrap_or(DEFAULT_NPM_REGISTRY);
    let url = reqwest_like_url(raw)?;
    if !url.username.is_empty() || url.password.is_some() {
        return Err(PluginError::PackageInvalid(
            "npm registry URL must not contain credentials".into(),
        ));
    }
    let host = url
        .host
        .as_deref()
        .ok_or_else(|| PluginError::PackageInvalid("npm registry URL has no host".into()))?;
    let loopback = matches!(host, "127.0.0.1" | "::1" | "localhost");
    if url.scheme == "http" && !loopback {
        return Err(PluginError::PackageInvalid(
            "http npm registry URLs are allowed only for loopback testing".into(),
        ));
    }
    if !matches!(url.scheme.as_str(), "http" | "https") {
        return Err(PluginError::PackageInvalid(
            "npm registry URL must use http or https".into(),
        ));
    }
    let mut normalized = if let Some(port) = url.port {
        format!("{}://{}:{}", url.scheme, host, port)
    } else {
        format!("{}://{}", url.scheme, host)
    };
    normalized.push_str(url.path.trim_end_matches('/'));
    Ok(normalized)
}

struct SimpleUrl {
    scheme: String,
    username: String,
    password: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    path: String,
}

fn reqwest_like_url(raw: &str) -> Result<SimpleUrl, PluginError> {
    // 复用 reqwest::Url 的解析与 IDNA 行为，避免手写 URL 解析出现 SSRF 绕过。
    let url = url::Url::parse(raw)
        .map_err(|e| PluginError::PackageInvalid(format!("invalid npm registry URL: {e}")))?;
    if !url.query().is_none() || url.fragment().is_some() {
        return Err(PluginError::PackageInvalid(
            "npm registry URL must not contain query or fragment".into(),
        ));
    }
    Ok(SimpleUrl {
        scheme: url.scheme().to_string(),
        username: url.username().to_string(),
        password: url.password().map(str::to_string),
        host: url.host_str().map(str::to_string),
        port: url.port(),
        path: url.path().to_string(),
    })
}

/// npm packument 顶层（只声明用到的字段）。
#[derive(Debug, Clone, Deserialize)]
pub struct NpmPackument {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "dist-tags", default)]
    pub dist_tags: HashMap<String, String>,
    #[serde(default)]
    pub versions: HashMap<String, NpmVersion>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NpmVersion {
    #[serde(default)]
    pub name: Option<String>,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(rename = "optionalDependencies", default)]
    pub optional_dependencies: HashMap<String, String>,
    pub dist: NpmDist,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NpmDist {
    pub tarball: String,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub shasum: Option<String>,
}

impl NpmPackument {
    pub fn parse(bytes: &[u8]) -> Result<Self, PluginError> {
        if bytes.len() > MAX_PACKUMENT_BYTES {
            return Err(PluginError::PackageInvalid(format!(
                "npm packument exceeds {MAX_PACKUMENT_BYTES} bytes"
            )));
        }
        serde_json::from_slice(bytes)
            .map_err(|e| PluginError::ManifestParse(format!("npm packument: {e}")))
    }

    /// 按 selector（精确版本或 dist-tag；缺省 latest）解析目标版本。
    pub fn resolve(&self, selector: Option<&str>) -> Result<&NpmVersion, PluginError> {
        let picked = match selector {
            Some(selector) => {
                if self.versions.contains_key(selector) {
                    selector.to_string()
                } else if let Some(tag_version) = self.dist_tags.get(selector) {
                    tag_version.clone()
                } else {
                    return Err(PluginError::PackageInvalid(format!(
                        "npm package {} has no version or dist-tag {selector:?}",
                        self.name
                    )));
                }
            }
            None => self
                .dist_tags
                .get("latest")
                .cloned()
                .or_else(|| {
                    self.versions
                        .values()
                        .filter_map(|v| Version::parse(&v.version).ok().map(|p| (p, &v.version)))
                        .max_by(|a, b| a.0.cmp(&b.0))
                        .map(|(_, raw)| raw.clone())
                })
                .ok_or_else(|| {
                    PluginError::PackageInvalid(format!(
                        "npm package {} has no installable versions",
                        self.name
                    ))
                })?,
        };
        self.versions.get(&picked).ok_or_else(|| {
            PluginError::PackageInvalid(format!(
                "npm package {} dist-tag points to missing version {picked}",
                self.name
            ))
        })
    }
}

impl NpmVersion {
    /// 返回经过校验的 `sha512-...` SRI 原文（强制要求 sha512）。
    pub fn sha512_integrity(&self) -> Result<String, PluginError> {
        let integrity = self
            .dist
            .integrity
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                PluginError::IntegrityMismatch(format!(
                    "npm package {} {} has no dist.integrity",
                    self.name.as_deref().unwrap_or("<unknown>"),
                    self.version
                ))
            })?;
        parse_integrity(integrity)?;
        Ok(integrity.to_string())
    }
}

/// 解析出的 SRI 项；目前只接受 `sha512-<base64>`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SriSha512 {
    pub expected: Vec<u8>,
}

/// 解析 SRI 字符串（空格分隔多个候选），要求至少有一个合法的 sha512 摘要。
pub fn parse_integrity(raw: &str) -> Result<Vec<SriSha512>, PluginError> {
    let mut out = Vec::new();
    for token in raw.split_whitespace() {
        let Some((algorithm, encoded)) = token.split_once('-') else {
            continue;
        };
        if algorithm != "sha512" {
            continue;
        }
        let encoded = encoded.split('?').next().unwrap_or(encoded);
        let bytes = STANDARD.decode(encoded).map_err(|e| {
            PluginError::IntegrityMismatch(format!("invalid sha512 SRI digest: {e}"))
        })?;
        if bytes.len() != 64 {
            return Err(PluginError::IntegrityMismatch(format!(
                "sha512 SRI digest has {} bytes (expected 64)",
                bytes.len()
            )));
        }
        out.push(SriSha512 { expected: bytes });
    }
    if out.is_empty() {
        return Err(PluginError::IntegrityMismatch(
            "npm dist.integrity must contain a sha512-<base64> entry".into(),
        ));
    }
    Ok(out)
}

/// 校验下载字节是否匹配 SRI 中任意一个 sha512 摘要。
pub fn verify_integrity(bytes: &[u8], raw_integrity: &str) -> Result<(), PluginError> {
    let candidates = parse_integrity(raw_integrity)?;
    let actual = Sha512::digest(bytes);
    if candidates
        .iter()
        .any(|candidate| candidate.expected.as_slice() == actual.as_slice())
    {
        return Ok(());
    }
    Err(PluginError::IntegrityMismatch(format!(
        "npm tarball failed SRI sha512 verification ({raw_integrity})"
    )))
}

/// 生成 `sha512-<base64>` SRI（测试与工具用）。
pub fn sha512_sri(bytes: &[u8]) -> String {
    format!("sha512-{}", STANDARD.encode(Sha512::digest(bytes)))
}

/// 当前平台对应的 npm optionalDependencies 平台后缀（如 `win32-x64`）。
pub fn platform_suffix() -> String {
    platform_suffix_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn platform_suffix_for(os: &str, arch: &str) -> String {
    let os = match os {
        "windows" | "win32" => "win32",
        "macos" | "darwin" => "darwin",
        other => other,
    };
    let arch = match arch {
        "x86_64" | "amd64" | "x64" => "x64",
        "aarch64" | "arm64" => "arm64",
        "x86" | "i686" | "ia32" => "ia32",
        other => other,
    };
    format!("{os}-{arch}")
}

/// 从 optionalDependencies 中选出匹配当前平台的包（键名以 `-<os>-<arch>` 结尾）。
pub fn select_platform_dependencies(
    deps: &HashMap<String, String>,
    os: &str,
    arch: &str,
) -> Vec<(String, String)> {
    let suffix = format!("-{}", platform_suffix_for(os, arch));
    let mut selected: Vec<(String, String)> = deps
        .iter()
        .filter(|(name, _)| name.ends_with(&suffix))
        .map(|(name, version)| (name.clone(), version.clone()))
        .collect();
    selected.sort();
    selected
}

/// 安全解包 npm `.tgz`（去掉顶层 `package/` 前缀）。
///
/// 拒绝：绝对路径、`..`、反斜杠、盘符、NUL、重复条目、符号链接、硬链接、设备/管道条目、
/// 压缩包超过 64 MiB、解压后总字节超过 64 MiB、条目数超过 4096。
pub fn extract_npm_tarball(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, PluginError> {
    if bytes.len() > MAX_TARBALL_BYTES {
        return Err(PluginError::PackageTooLarge(MAX_TARBALL_BYTES as u64));
    }
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| PluginError::PackageInvalid(format!("npm tarball: {e}")))?;
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    let mut count = 0usize;
    for entry in entries {
        let mut entry =
            entry.map_err(|e| PluginError::PackageInvalid(format!("npm tarball entry: {e}")))?;
        count += 1;
        if count > MAX_PACKAGE_ENTRIES {
            return Err(PluginError::TooManyEntries(MAX_PACKAGE_ENTRIES));
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink()
            || entry_type.is_hard_link()
            || entry_type.is_character_special()
            || entry_type.is_block_special()
            || entry_type.is_fifo()
        {
            return Err(PluginError::UnsafePath(format!(
                "npm tarball contains non-regular entry ({entry_type:?})"
            )));
        }
        if !entry_type.is_file() && !entry_type.is_dir() {
            return Err(PluginError::UnsafePath(format!(
                "npm tarball contains unsupported entry type {entry_type:?}"
            )));
        }
        let raw = entry.path_bytes();
        let raw = std::str::from_utf8(&raw)
            .map_err(|_| PluginError::UnsafePath("npm tarball path is not valid UTF-8".into()))?;
        let Some(relative) = archive_relative_path(raw)? else {
            if entry_type.is_dir() {
                continue;
            }
            return Err(PluginError::UnsafePath(format!(
                "npm tarball file outside package/: {raw:?}"
            )));
        };
        if entry_type.is_dir() {
            continue;
        }
        if files.contains_key(&relative) {
            return Err(PluginError::UnsafePath(format!(
                "duplicate npm tarball path {relative:?}"
            )));
        }
        let size = entry.size();
        if total.saturating_add(size) > MAX_PACKAGE_BYTES {
            return Err(PluginError::PackageTooLarge(MAX_PACKAGE_BYTES));
        }
        let remaining = MAX_PACKAGE_BYTES - total;
        let mut data = Vec::new();
        (&mut entry)
            .take(remaining.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|e| PluginError::PackageInvalid(format!("read npm tarball entry: {e}")))?;
        if data.len() as u64 > remaining {
            return Err(PluginError::PackageTooLarge(MAX_PACKAGE_BYTES));
        }
        total += data.len() as u64;
        files.insert(relative, data);
    }
    if files.is_empty() {
        return Err(PluginError::PackageInvalid(
            "npm tarball contains no files".into(),
        ));
    }
    Ok(files)
}

/// 校验并去掉 npm tarball 顶层 `package/` 前缀；顶层目录本身返回 `Ok(None)`。
fn archive_relative_path(raw: &str) -> Result<Option<String>, PluginError> {
    let raw = raw.trim_end_matches('/');
    let raw = raw.strip_prefix("./").unwrap_or(raw);
    let Some(rest) = raw.strip_prefix("package/") else {
        if raw == "package" {
            return Ok(None);
        }
        return Err(PluginError::UnsafePath(format!(
            "npm tarball entry must live under package/: {raw:?}"
        )));
    };
    validate_archive_relative(rest)?;
    Ok(Some(rest.to_string()))
}

fn validate_archive_relative(path: &str) -> Result<(), PluginError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.contains('\0')
    {
        return Err(PluginError::UnsafePath(format!(
            "unsafe npm tarball path {path:?}"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(PluginError::UnsafePath(format!(
                "unsafe npm tarball path {path:?}"
            )));
        }
    }
    Ok(())
}

/// `package.json` 中 `mobihop.pluginRoot` 的可选声明。
#[derive(Debug, Default, Deserialize)]
struct NpmPackageJson {
    #[serde(default)]
    mobihop: Option<NpmMobihopField>,
}

#[derive(Debug, Default, Deserialize)]
struct NpmMobihopField {
    #[serde(rename = "pluginRoot", default)]
    plugin_root: Option<String>,
}

/// 从包文件表读取 `mobihop.pluginRoot`、裁剪到该子目录并校验之后仍含 Manifest。
pub fn select_plugin_root(
    files: BTreeMap<String, Vec<u8>>,
    root_override: Option<&str>,
) -> Result<BTreeMap<String, Vec<u8>>, PluginError> {
    let declared = match files.get("package.json") {
        Some(bytes) => {
            let parsed: NpmPackageJson = serde_json::from_slice(bytes)
                .map_err(|e| PluginError::ManifestParse(format!("npm package.json: {e}")))?;
            parsed
                .mobihop
                .and_then(|field| field.plugin_root)
                .map(|root| root.trim().to_string())
                .filter(|root| !root.is_empty() && root != ".")
        }
        None => None,
    };
    let root = root_override
        .map(str::trim)
        .filter(|value| !value.is_empty() && *value != ".")
        .map(str::to_string)
        .or(declared);
    let selected = match root {
        Some(root) => {
            let root = root.trim_matches('/');
            validate_archive_relative(root)?;
            let prefix = format!("{root}/");
            let mut out = BTreeMap::new();
            for (path, bytes) in files {
                if let Some(rest) = path.strip_prefix(&prefix) {
                    validate_archive_relative(rest)?;
                    out.insert(rest.to_string(), bytes);
                }
            }
            out
        }
        None => files,
    };
    if selected.is_empty() {
        return Err(PluginError::PackageInvalid(
            "npm package mobihop.pluginRoot selects no files".into(),
        ));
    }
    if selected.len() > MAX_PACKAGE_ENTRIES {
        return Err(PluginError::TooManyEntries(MAX_PACKAGE_ENTRIES));
    }
    let total: u64 = selected.values().map(|bytes| bytes.len() as u64).sum();
    if total > MAX_PACKAGE_BYTES {
        return Err(PluginError::PackageTooLarge(total));
    }
    if !selected.contains_key(crate::manifest::MANIFEST_FILE) {
        return Err(PluginError::PackageInvalid(format!(
            "npm package does not contain {} at its plugin root",
            crate::manifest::MANIFEST_FILE
        )));
    }
    Ok(selected)
}

/// 合并主包与平台子包文件；同一路径出现不同内容时拒绝（避免静默覆盖）。
pub fn merge_platform_files(
    primary: BTreeMap<String, Vec<u8>>,
    overlay: BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, Vec<u8>>, PluginError> {
    let mut merged = primary;
    for (path, bytes) in overlay {
        if let Some(existing) = merged.get(&path) {
            if existing != &bytes {
                return Err(PluginError::PackageInvalid(format!(
                    "platform npm package conflicts with existing file {path:?}"
                )));
            }
        } else {
            merged.insert(path, bytes);
        }
    }
    if merged.len() > MAX_PACKAGE_ENTRIES {
        return Err(PluginError::TooManyEntries(MAX_PACKAGE_ENTRIES));
    }
    let total: u64 = merged.values().map(|bytes| bytes.len() as u64).sum();
    if total > MAX_PACKAGE_BYTES {
        return Err(PluginError::PackageTooLarge(total));
    }
    Ok(merged)
}

/// 从主包 `.tgz` + 平台子包 `.tgz` 组装可交给 `PluginLifecycle` 的文件表。
pub fn assemble_npm_files(
    primary_tgz: &[u8],
    platform_tgzs: &[Vec<u8>],
) -> Result<Vec<(String, Vec<u8>)>, PluginError> {
    let mut files = select_plugin_root(extract_npm_tarball(primary_tgz)?, None)?;
    for tgz in platform_tgzs {
        let overlay = extract_npm_tarball(tgz)?;
        // 平台子包可能只有 payload、没有 package.json；仅在声明 pluginRoot 时裁剪。
        let overlay = if overlay.contains_key("package.json") {
            select_plugin_root(overlay, None)?
        } else {
            overlay
        };
        files = merge_platform_files(files, overlay)?;
    }
    // 组装后的 Manifest 必须可解析（后续生命周期还会再校验一次）。
    let manifest_bytes = files
        .get(crate::manifest::MANIFEST_FILE)
        .ok_or_else(|| PluginError::PackageInvalid("missing mhop-plugin.toml".into()))?;
    let text = std::str::from_utf8(manifest_bytes)
        .map_err(|_| PluginError::PackageInvalid("mhop-plugin.toml is not UTF-8".into()))?;
    let manifest = PluginManifest::from_toml_str(text)?;
    if manifest.supported_os.is_empty()
        || manifest
            .supported_os
            .iter()
            .any(|os| os == std::env::consts::OS)
    {
        // ok
    }
    Ok(files.into_iter().collect())
}

/// 将组装后的文件表写入临时目录供生命周期预览（不安装）。
pub fn materialize_files(
    files: &[(String, Vec<u8>)],
    data_dir: &Path,
) -> Result<tempfile::TempDir, PluginError> {
    let staging = tempfile::Builder::new()
        .prefix("plugin-npm-")
        .tempdir_in(data_dir)
        .map_err(|error| PluginError::io(data_dir.to_path_buf(), error))?;
    for (relative, bytes) in files {
        validate_archive_relative(relative)?;
        let target = staging.path().join(relative);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| PluginError::io(parent.to_path_buf(), error))?;
        }
        std::fs::write(&target, bytes).map_err(|error| PluginError::io(target, error))?;
    }
    Ok(staging)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar);
            for (path, bytes) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, *bytes).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn parses_scoped_and_unscoped_specs() {
        let plain = NpmSpec::parse("npm:@example/mobihop-plugin-hello@1.2.3").unwrap();
        assert_eq!(plain.package, "@example/mobihop-plugin-hello");
        assert_eq!(plain.selector.as_deref(), Some("1.2.3"));
        assert_eq!(plain.registry_path(), "@example%2fmobihop-plugin-hello");

        let tag = NpmSpec::parse("mobihop-plugin-demo@next").unwrap();
        assert_eq!(tag.package, "mobihop-plugin-demo");
        assert_eq!(tag.selector.as_deref(), Some("next"));

        assert!(NpmSpec::parse("npm:../evil").is_err());
        assert!(NpmSpec::parse("npm:demo@^1.0.0").is_err());
        assert!(NpmSpec::parse("npm:@scope").is_err());
    }

    #[test]
    fn normalizes_registry_and_rejects_remote_http_or_credentials() {
        assert_eq!(
            normalize_registry_url(None).unwrap(),
            "https://registry.npmjs.org"
        );
        assert_eq!(
            normalize_registry_url(Some("http://127.0.0.1:4873/")).unwrap(),
            "http://127.0.0.1:4873"
        );
        assert_eq!(
            normalize_registry_url(Some("https://registry.npmmirror.com/")).unwrap(),
            "https://registry.npmmirror.com"
        );
        assert!(normalize_registry_url(Some("http://example.com")).is_err());
        assert!(normalize_registry_url(Some("https://user:pass@example.com")).is_err());
    }

    #[test]
    fn resolves_packument_version_and_integrity() {
        let integrity = sha512_sri(b"tarball");
        let json = serde_json::json!({
            "name": "demo",
            "dist-tags": {"latest": "1.1.0", "beta": "2.0.0-beta.1"},
            "versions": {
                "1.0.0": {"version": "1.0.0", "dist": {"tarball": "https://example.invalid/a.tgz", "integrity": integrity}},
                "1.1.0": {"version": "1.1.0", "dist": {"tarball": "https://example.invalid/b.tgz", "integrity": integrity}},
                "2.0.0-beta.1": {"version": "2.0.0-beta.1", "dist": {"tarball": "https://example.invalid/c.tgz", "integrity": integrity}}
            }
        });
        let packument = NpmPackument::parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(packument.resolve(None).unwrap().version, "1.1.0");
        assert_eq!(
            packument.resolve(Some("beta")).unwrap().version,
            "2.0.0-beta.1"
        );
        assert_eq!(packument.resolve(Some("1.0.0")).unwrap().version, "1.0.0");
        assert!(packument.resolve(Some("9.9.9")).is_err());

        verify_integrity(b"tarball", &integrity).unwrap();
        assert!(matches!(
            verify_integrity(b"tampered", &integrity),
            Err(PluginError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn requires_sha512_sri() {
        let valid = sha512_sri(&[0u8; 64]);
        assert!(parse_integrity(&valid).is_ok());
        assert!(parse_integrity("sha512-bm9wZQ==").is_err());
        assert!(parse_integrity("sha1-AAAA").is_err());
        assert!(parse_integrity("sha512-notbase64!!!").is_err());
    }

    #[test]
    fn extracts_package_prefix_and_plugin_root() {
        let tgz = build_tgz(&[
            (
                "package/package.json",
                br#"{"name":"demo","mobihop":{"pluginRoot":"dist"}}"#,
            ),
            ("package/README.md", b"readme"),
            (
                "package/dist/mhop-plugin.toml",
                br#"manifest_version = 1
id = "com.example.demo"
name = "Demo"
version = "1.0.0"
plugin_type = "ui-extension"
runtime = "declarative"

[[declarative.services]]
name = "demo"
protocol = "tcp"
listen_port = 18080
target_host = "127.0.0.1"
target_port = 8080
"#,
            ),
            ("package/dist/ui/index.html", b"<html></html>"),
        ]);
        let files = assemble_npm_files(&tgz, &[]).unwrap();
        let paths: Vec<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
        assert!(paths.contains(&"mhop-plugin.toml"));
        assert!(paths.contains(&"ui/index.html"));
        assert!(!paths.iter().any(|path| path.starts_with("package/")));
        assert!(!paths.contains(&"README.md"));
    }

    #[test]
    fn rejects_path_traversal_and_unsupported_entries() {
        assert!(validate_archive_relative("../evil").is_err());
        assert!(validate_archive_relative("a/../../evil").is_err());
        assert!(validate_archive_relative("a\\b").is_err());
        assert!(validate_archive_relative("C:evil").is_err());
        assert!(validate_archive_relative("/abs").is_err());
        // 顶层没有 package/ 目录的归档直接拒绝。
        let bad = build_tgz(&[("evil.txt", b"x")]);
        assert!(matches!(
            extract_npm_tarball(&bad),
            Err(PluginError::UnsafePath(_))
        ));
        // 符号链接条目拒绝。
        let mut tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_link_name("/etc/passwd").unwrap();
            builder
                .append_data(&mut header, "package/link", &[][..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        let bad_link = gz.finish().unwrap();
        assert!(matches!(
            extract_npm_tarball(&bad_link),
            Err(PluginError::UnsafePath(_))
        ));
    }

    #[test]
    fn rejects_oversized_tar_entry_before_reading() {
        let mut tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar);
            let mut header = tar::Header::new_gnu();
            header.set_size(MAX_PACKAGE_BYTES + 1);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/huge.bin", &[0u8; 1][..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        let tgz = gz.finish().unwrap();
        assert!(matches!(
            extract_npm_tarball(&tgz),
            Err(PluginError::PackageTooLarge(_))
        ));
    }

    #[test]
    fn selects_platform_dependencies_for_current_platform() {
        let mut deps = HashMap::new();
        deps.insert("demo-win32-x64".to_string(), "1.0.0".to_string());
        deps.insert("demo-linux-x64".to_string(), "1.0.0".to_string());
        deps.insert("unrelated".to_string(), "1.0.0".to_string());
        let picked = select_platform_dependencies(&deps, "windows", "x86_64");
        assert_eq!(picked, vec![("demo-win32-x64".into(), "1.0.0".into())]);
        assert_eq!(platform_suffix_for("macos", "aarch64"), "darwin-arm64");
    }
}
