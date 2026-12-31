//! Native npm plugin resolution and installation (Phase 3).
//!
//! Security model (D6 option A):
//! - no `npm` subprocess and no lifecycle scripts are ever executed;
//! - only `https://` registry/tarball URLs (loopback `http://` allowed for tests);
//! - every tarball must pass `dist.integrity` `sha512-...` SRI verification;
//! - optionalDependencies platform packages are fetched through the same checks;
//! - remote packages are installed only after strict Ed25519 signature + local trust
//!   verification (no `allowUnsigned` bypass).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use mhop_plugin::lifecycle::UploadPreview;
use mhop_plugin::npm::{
    assemble_npm_files, normalize_registry_url, select_platform_dependencies, verify_integrity,
    NpmPackument, NpmSpec, NpmVersion,
};
use mhop_plugin::registry::index_action;
use mhop_plugin::store::NpmSource;
use mhop_plugin::{PluginError, PluginLifecycle, PluginManifest};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::plugin_index::fetch_limited_accept;
use crate::plugins::{after_upgrade_restart, lifecycle_error, mutation, require_lifecycle};
use crate::server::{authorize, ApiError, ApiState};

const MAX_PACKUMENT_FETCH: usize = 8 * 1024 * 1024;
const MAX_TARBALL_FETCH: usize = 64 * 1024 * 1024;
const MAX_PLATFORM_PACKAGES: usize = 4;

pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/plugins/npm/resolve", get(resolve_npm))
        .route(
            "/api/v1/plugins/install-from-npm",
            post(install_from_npm).layer(DefaultBodyLimit::max(16 * 1024)),
        )
}

/// npm 解析/拉取错误；区分客户端输入（400）与上游（502）。
#[derive(Debug)]
pub enum NpmFetchError {
    Invalid(String),
    Upstream(String),
    Plugin(PluginError),
}

impl From<PluginError> for NpmFetchError {
    fn from(error: PluginError) -> Self {
        Self::Plugin(error)
    }
}

impl std::fmt::Display for NpmFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(error) => f.write_str(error),
            Self::Upstream(error) => f.write_str(error),
            Self::Plugin(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for NpmFetchError {}

impl NpmFetchError {
    pub fn into_api_error(self) -> ApiError {
        match self {
            Self::Invalid(error) => ApiError::BadRequest(error),
            Self::Upstream(error) => ApiError::BadGateway(error),
            Self::Plugin(error) => lifecycle_error(error),
        }
    }
}

impl From<ApiError> for NpmFetchError {
    fn from(error: ApiError) -> Self {
        Self::Upstream(format!("{error}"))
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmPlatformPackage {
    pub package: String,
    pub version: String,
    pub integrity: String,
    pub tarball: String,
}

/// 一次 npm 解析的完整结果（预览与安装共用同一份文件表，避免 TOCTOU）。
#[derive(Debug, Clone)]
pub struct NpmPrepared {
    pub canonical_spec: String,
    pub registry: String,
    pub package: String,
    pub version: String,
    pub tarball: String,
    pub integrity: String,
    pub files: Vec<(String, Vec<u8>)>,
    pub manifest: PluginManifest,
    pub preview: UploadPreview,
    pub platform_packages: Vec<NpmPlatformPackage>,
    pub platform_supported: bool,
    pub compatible: bool,
    pub action: &'static str,
    pub installed_version: Option<String>,
}

impl NpmPrepared {
    pub fn npm_source(&self) -> NpmSource {
        NpmSource {
            package: self.package.clone(),
            version: self.version.clone(),
            integrity: self.integrity.clone(),
            registry: self.registry.clone(),
            tarball: self.tarball.clone(),
        }
    }

    pub fn response(&self) -> serde_json::Value {
        json!({
            "spec": self.canonical_spec,
            "registry": self.registry,
            "package": self.package,
            "version": self.version,
            "tarball": self.tarball,
            "integrity": self.integrity,
            "id": self.manifest.id,
            "name": self.manifest.name,
            "description": self.manifest.description.clone().unwrap_or_default(),
            "publisher": self.manifest.author.clone().unwrap_or_default(),
            "homepage": self.manifest.homepage.clone().unwrap_or_default(),
            "permissions": self.manifest.permissions.requested_keys(),
            "runtime": self.manifest.runtime.as_str(),
            "platforms": self.manifest.supported_os,
            "currentPlatform": std::env::consts::OS,
            "platformSupported": self.platform_supported,
            "minMobihopVersion": self.manifest.min_mobihop_version.clone().unwrap_or_default(),
            "compatible": self.compatible,
            "action": self.action,
            "installedVersion": self.installed_version,
            "signatureKeyId": self.preview.signature_key_id,
            "trust": self.preview.trust.as_str(),
            "trustDetail": self.preview.detail,
            "platformPackages": self.platform_packages,
        })
    }
}

fn validate_tarball_url(raw: &str) -> Result<reqwest::Url, NpmFetchError> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|error| NpmFetchError::Invalid(format!("invalid npm tarball URL: {error}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| NpmFetchError::Invalid("npm tarball URL has no host".into()))?;
    let loopback = matches!(host, "127.0.0.1" | "::1" | "localhost");
    if !matches!(url.scheme(), "https" | "http") || (url.scheme() == "http" && !loopback) {
        return Err(NpmFetchError::Invalid(
            "npm tarball URL must use https (http is loopback-only)".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(NpmFetchError::Invalid(
            "npm tarball URL must not contain credentials".into(),
        ));
    }
    Ok(url)
}

async fn fetch_packument(registry: &str, package: &str) -> Result<NpmPackument, NpmFetchError> {
    let registry_url = reqwest::Url::parse(registry)
        .map_err(|error| NpmFetchError::Invalid(format!("invalid registry URL: {error}")))?;
    let mut url = registry_url.clone();
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| NpmFetchError::Invalid("invalid registry URL".into()))?;
        segments.pop_if_empty();
        for segment in package.split('/') {
            segments.push(segment);
        }
    }
    let bytes = fetch_limited_accept(&url, MAX_PACKUMENT_FETCH, "application/json")
        .await
        .map_err(|error| NpmFetchError::Upstream(format!("fetch {url}: {error}")))?;
    NpmPackument::parse(&bytes).map_err(|error| NpmFetchError::Invalid(error.to_string()))
}

async fn fetch_tarball(version: &NpmVersion) -> Result<(String, String, Vec<u8>), NpmFetchError> {
    let integrity = version.sha512_integrity()?;
    let url = validate_tarball_url(&version.dist.tarball)?;
    let bytes = fetch_limited_accept(&url, MAX_TARBALL_FETCH, "application/octet-stream")
        .await
        .map_err(|error| NpmFetchError::Upstream(format!("fetch {url}: {error}")))?;
    verify_integrity(&bytes, &integrity)?;
    Ok((version.version.clone(), integrity, bytes))
}

/// 拉取、校验并组装 `npm:<spec>` 对应的插件包（不安装）。
pub async fn prepare_npm_package(
    lifecycle: &PluginLifecycle,
    spec: &str,
    registry: Option<&str>,
) -> Result<NpmPrepared, NpmFetchError> {
    let parsed = NpmSpec::parse(spec).map_err(|error| NpmFetchError::Invalid(error.to_string()))?;
    let registry = normalize_registry_url(registry)
        .map_err(|error| NpmFetchError::Invalid(error.to_string()))?;
    let packument = fetch_packument(&registry, &parsed.package).await?;
    let version = packument
        .resolve(parsed.selector.as_deref())
        .map_err(|error| NpmFetchError::Invalid(error.to_string()))?;
    let (version_string, integrity, primary_tgz) = fetch_tarball(version).await?;

    let mut platform_packages = Vec::new();
    let mut platform_tgzs = Vec::new();
    let platform_deps = select_platform_dependencies(
        &version.optional_dependencies,
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    if platform_deps.len() > MAX_PLATFORM_PACKAGES {
        return Err(NpmFetchError::Invalid(format!(
            "npm package declares {} matching platform packages (max {MAX_PLATFORM_PACKAGES})",
            platform_deps.len()
        )));
    }
    for (dep_name, dep_selector) in platform_deps {
        let dep_spec = NpmSpec::parse(&format!("{dep_name}@{dep_selector}"))
            .map_err(|error| NpmFetchError::Invalid(error.to_string()))?;
        let dep_packument = fetch_packument(&registry, &dep_spec.package).await?;
        let dep_version = dep_packument
            .resolve(dep_spec.selector.as_deref())
            .map_err(|error| NpmFetchError::Invalid(error.to_string()))?;
        let (dep_version_string, dep_integrity, dep_tgz) = fetch_tarball(dep_version).await?;
        platform_packages.push(NpmPlatformPackage {
            package: dep_spec.package.clone(),
            version: dep_version_string,
            integrity: dep_integrity,
            tarball: dep_version.dist.tarball.clone(),
        });
        platform_tgzs.push(dep_tgz);
    }

    let files = assemble_npm_files(&primary_tgz, &platform_tgzs)?;
    let manifest = files
        .iter()
        .find(|(path, _)| path == mhop_plugin::MANIFEST_FILE)
        .and_then(|(_, bytes)| std::str::from_utf8(bytes).ok())
        .ok_or_else(|| NpmFetchError::Invalid("npm package manifest is not UTF-8".into()))
        .and_then(|text| {
            PluginManifest::from_toml_str(text)
                .map_err(|error| NpmFetchError::Invalid(error.to_string()))
        })?;
    if manifest.version != version_string {
        return Err(NpmFetchError::Invalid(format!(
            "npm package {} version {version_string} does not match manifest version {}",
            parsed.package, manifest.version
        )));
    }
    let manifest_min = manifest.min_mobihop_version.as_deref();
    if let Some(min) = manifest_min {
        let required = semver::Version::parse(min).map_err(|error| {
            NpmFetchError::Invalid(format!("manifest min_mobihop_version: {error}"))
        })?;
        let host = host_version();
        if host < required {
            return Err(NpmFetchError::Invalid(format!(
                "plugin {} requires MobiHop {required} or newer (this node is {host})",
                manifest.id
            )));
        }
    }
    let platform_supported = manifest.supported_os.is_empty()
        || manifest
            .supported_os
            .iter()
            .any(|os| os == std::env::consts::OS);
    let installed = lifecycle
        .store()
        .get(&manifest.id)
        .map_err(NpmFetchError::Plugin)?;
    let installed_version = installed.map(|plugin| plugin.manifest.version);
    let action = match index_action(installed_version.as_deref(), &manifest.version) {
        mhop_plugin::IndexAction::Install => "install",
        mhop_plugin::IndexAction::Upgrade => "upgrade",
        mhop_plugin::IndexAction::Current => "current",
        mhop_plugin::IndexAction::Downgrade => "downgrade",
    };
    let preview = lifecycle
        .inspect_upload(&files)
        .map_err(NpmFetchError::Plugin)?;

    Ok(NpmPrepared {
        canonical_spec: parsed.canonical(),
        registry,
        package: parsed.package,
        version: version_string,
        tarball: version.dist.tarball.clone(),
        integrity,
        files,
        manifest,
        preview,
        platform_packages,
        platform_supported,
        compatible: platform_supported,
        action,
        installed_version,
    })
}

fn host_version() -> semver::Version {
    semver::Version::parse(env!("CARGO_PKG_VERSION"))
        .unwrap_or_else(|_| semver::Version::new(0, 0, 0))
}

#[derive(Debug, Deserialize)]
struct ResolveQuery {
    spec: String,
    #[serde(default)]
    registry: Option<String>,
}

async fn resolve_npm(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<ResolveQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let prepared = prepare_npm_package(lifecycle, &query.spec, query.registry.as_deref())
        .await
        .map_err(NpmFetchError::into_api_error)?;
    Ok(Json(prepared.response()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstallNpmRequest {
    spec: String,
    #[serde(default)]
    registry: Option<String>,
    #[serde(default)]
    expected_integrity: Option<String>,
}

async fn install_from_npm(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::plugins::PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let request: InstallNpmRequest = serde_json::from_slice(&body)
        .map_err(|error| ApiError::BadRequest(format!("invalid request body: {error}")))?;
    let lifecycle = require_lifecycle(&state)?;
    let prepared = prepare_npm_package(lifecycle, &request.spec, request.registry.as_deref())
        .await
        .map_err(NpmFetchError::into_api_error)?;
    if let Some(expected) = request.expected_integrity.as_deref() {
        if expected.trim() != prepared.integrity {
            return Err(ApiError::Conflict(
                "npm package integrity changed since it was reviewed; resolve again".into(),
            ));
        }
    }
    if !prepared.platform_supported {
        return Err(ApiError::Conflict(format!(
            "plugin {} does not support platform {}",
            prepared.manifest.id,
            std::env::consts::OS
        )));
    }
    if !prepared.compatible {
        return Err(ApiError::Conflict(format!(
            "plugin {} is not compatible with this MobiHop version",
            prepared.manifest.id
        )));
    }
    match prepared.action {
        "current" => {
            return Err(ApiError::Conflict(format!(
                "plugin {} {} is already installed",
                prepared.manifest.id, prepared.version
            )));
        }
        "downgrade" => {
            return Err(ApiError::Conflict(format!(
                "refusing to downgrade plugin {} to {}",
                prepared.manifest.id, prepared.version
            )));
        }
        _ => {}
    }
    if cfg!(target_os = "android") {
        ensure_android_declarative_only(&prepared.manifest)?;
    }
    let npm_source = prepared.npm_source();
    let outcome = if prepared.action == "upgrade" {
        let outcome = lifecycle
            .upgrade_npm_upload(&prepared.files, npm_source)
            .map_err(lifecycle_error)?;
        after_upgrade_restart(&state, &prepared.manifest.id, &outcome.plugin).await;
        outcome
    } else {
        lifecycle
            .install_npm_upload(&prepared.files, npm_source)
            .map_err(lifecycle_error)?
    };
    let action_label = if prepared.action == "upgrade" {
        "npm-upgrade"
    } else {
        "npm-install"
    };
    Ok(Json(mutation(&state, action_label, outcome)))
}

fn ensure_android_declarative_only(manifest: &PluginManifest) -> Result<(), ApiError> {
    if !cfg!(target_os = "android") {
        return Ok(());
    }
    if manifest.runtime != mhop_plugin::Runtime::Declarative {
        return Err(ApiError::Forbidden(format!(
            "Android supports declarative plugins only (plugin {} uses {})",
            manifest.id,
            manifest.runtime.as_str()
        )));
    }
    Ok(())
}
