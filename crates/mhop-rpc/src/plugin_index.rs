//! Phase E-2: install and update plugins from a static JSON index.
//!
//! The node never trusts the index: the catalog is only a discovery hint. The
//! downloaded bundle is hash-checked, and the installed manifest still has to pass
//! the existing signature/trust verification in [`mhop_plugin::PluginLifecycle`].
//! Enabling remains a separate, explicit permission-review step.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use mhop_plugin::registry::{
    index_action, IndexAction, IndexLocalizedText, IndexNpmSource, PluginBundle, PluginIndex,
};
use mhop_plugin::PluginOrigin;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::plugins::{after_upgrade_restart, lifecycle_error, mutation, require_lifecycle};
use crate::server::{authorize, ApiError, ApiState};

const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
/// Default official marketplace index (overridable in UI/CLI).
pub const DEFAULT_MARKET_INDEX_URL: &str =
    "https://raw.githubusercontent.com/xmwengxing/mobihop-plugins/main/index.json";
/// 只随安装包内置目录分发、不通过远程 npm/市场索引安装的官方插件。
///
/// 即使外部旧索引仍残留同名 npm 条目，这里也在展示与安装两端同时拦截，引导用户走内置目录卡片。
const BUNDLED_ONLY_PLUGIN_IDS: &[&str] = &["com.mobihop.relay-deploy"];
const MAX_BUNDLE_BYTES: usize = 96 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(90);

fn is_bundled_only_plugin(id: &str) -> bool {
    BUNDLED_ONLY_PLUGIN_IDS.contains(&id)
}

/// Catalog API and index-backed installation.
pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/plugin-index", get(get_index))
        .route(
            "/api/v1/plugins/install-from-index",
            post(install_from_index).layer(DefaultBodyLimit::max(16 * 1024)),
        )
}

#[derive(Debug, Deserialize)]
struct IndexQuery {
    url: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CatalogEntry {
    id: String,
    name: String,
    version: String,
    description: String,
    publisher: String,
    homepage: String,
    permissions: Vec<String>,
    package_url: String,
    package_sha256: String,
    category: Option<String>,
    runtime: Option<String>,
    platforms: Vec<String>,
    tags: Vec<String>,
    description_i18n: Option<IndexLocalizedText>,
    npm: Option<IndexNpmSource>,
    official: bool,
    signature_key_id: Option<String>,
    /// `install` / `upgrade` / `current` / `downgrade`.
    action: &'static str,
    installed_version: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CatalogResponse {
    source: String,
    name: String,
    plugins: Vec<CatalogEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallRequest {
    source_url: String,
    plugin_id: String,
    /// Optional exact release; defaults to the newest entry in the catalog.
    #[serde(default)]
    version: Option<String>,
    /// Optional pin supplied by the UI; must match the catalog entry.
    #[serde(default)]
    expected_package_sha256: Option<String>,
}

async fn get_index(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<IndexQuery>,
) -> Result<Json<CatalogResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let source = parse_source(&query.url)?;
    let index = fetch_index(&source).await?;
    let installed: HashMap<String, String> = lifecycle
        .store()
        .list()
        .map_err(lifecycle_error)?
        .into_iter()
        .map(|(id, plugin)| (id, plugin.manifest.version))
        .collect();
    let plugins = index
        .plugins
        .iter()
        .filter(|entry| !is_bundled_only_plugin(&entry.id))
        .map(|entry| {
            let current = installed.get(&entry.id).map(String::as_str);
            let package_url = if entry.package_url.is_empty() {
                String::new()
            } else {
                source
                    .join(&entry.package_url)
                    .map(|url| url.to_string())
                    .unwrap_or_else(|_| entry.package_url.clone())
            };
            CatalogEntry {
                id: entry.id.clone(),
                name: entry.name.clone(),
                version: entry.version.clone(),
                description: entry.description.clone(),
                publisher: entry.publisher.clone(),
                homepage: entry.homepage.clone(),
                permissions: entry.permissions.clone(),
                package_url,
                package_sha256: entry.package_sha256.clone(),
                category: entry.category.clone(),
                runtime: entry.runtime.clone(),
                platforms: entry.platforms.clone(),
                tags: entry.tags.clone(),
                description_i18n: entry.description_i18n.clone(),
                npm: entry.npm.clone(),
                official: entry.official,
                signature_key_id: entry.signature_key_id.clone(),
                action: match index_action(current, &entry.version) {
                    IndexAction::Install => "install",
                    IndexAction::Upgrade => "upgrade",
                    IndexAction::Current => "current",
                    IndexAction::Downgrade => "downgrade",
                },
                installed_version: current.map(str::to_string),
            }
        })
        .collect();
    Ok(Json(CatalogResponse {
        source: source.to_string(),
        name: index.name,
        plugins,
    }))
}

async fn install_from_index(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::plugins::PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let request: InstallRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid request body: {e}")))?;
    if is_bundled_only_plugin(&request.plugin_id) {
        return Err(ApiError::BadRequest(format!(
            "插件 {} 随安装包内置目录分发，请使用「获取插件」中的内置目录卡片安装，不支持从远程市场索引安装",
            request.plugin_id
        )));
    }
    let lifecycle = require_lifecycle(&state)?;
    let source = parse_source(&request.source_url)?;
    let index = fetch_index(&source).await?;
    let entry = match &request.version {
        Some(version) => index
            .plugins
            .iter()
            .find(|entry| entry.id == request.plugin_id && entry.version == *version)
            .ok_or_else(|| {
                ApiError::NotFound(format!(
                    "plugin {} {} is not in the index",
                    request.plugin_id, version
                ))
            })?,
        None => index.newest(&request.plugin_id).ok_or_else(|| {
            ApiError::NotFound(format!("plugin {} is not in the index", request.plugin_id))
        })?,
    };
    if let Some(expected) = &request.expected_package_sha256 {
        if !expected.eq_ignore_ascii_case(&entry.package_sha256) {
            return Err(ApiError::Conflict(
                "index entry changed since it was reviewed; refresh the catalog".into(),
            ));
        }
    }
    if !entry.min_mobihop_version.trim().is_empty() {
        let required = semver::Version::parse(&entry.min_mobihop_version).map_err(|e| {
            ApiError::BadGateway(format!("index entry has invalid minMobihopVersion: {e}"))
        })?;
        let host = semver::Version::parse(env!("CARGO_PKG_VERSION"))
            .unwrap_or_else(|_| semver::Version::new(0, 0, 0));
        if host < required {
            return Err(ApiError::Conflict(format!(
                "plugin requires MobiHop {required} or newer (this node is {host})"
            )));
        }
    }

    let installed = lifecycle.store().get(&entry.id).map_err(lifecycle_error)?;
    let action = index_action(
        installed
            .as_ref()
            .map(|plugin| plugin.manifest.version.as_str()),
        &entry.version,
    );
    match action {
        IndexAction::Current => {
            return Err(ApiError::Conflict(format!(
                "plugin {} {} is already installed",
                entry.id, entry.version
            )));
        }
        IndexAction::Downgrade => {
            return Err(ApiError::Conflict(format!(
                "refusing to downgrade plugin {} to {}",
                entry.id, entry.version
            )));
        }
        IndexAction::Install | IndexAction::Upgrade => {}
    }

    let (files, npm_source) = if let Some(npm) = &entry.npm {
        if request
            .expected_package_sha256
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
        {
            return Err(ApiError::Conflict(
                "npm index entries are pinned by SRI integrity, not packageSha256".into(),
            ));
        }
        let prepared = crate::plugin_npm::prepare_npm_package(
            lifecycle,
            &format!("npm:{}@{}", npm.package, entry.version),
            None,
        )
        .await
        .map_err(crate::plugin_npm::NpmFetchError::into_api_error)?;
        if prepared.manifest.id != entry.id || prepared.version != entry.version {
            return Err(ApiError::Forbidden(format!(
                "npm package identity {} {} does not match catalog {} {}",
                prepared.manifest.id, prepared.version, entry.id, entry.version
            )));
        }
        if !prepared.platform_supported {
            return Err(ApiError::Conflict(format!(
                "plugin {} does not support platform {}",
                entry.id,
                std::env::consts::OS
            )));
        }
        let npm_source = prepared.npm_source();
        (prepared.files, Some(npm_source))
    } else {
        let package_url = source
            .join(&entry.package_url)
            .map_err(|e| ApiError::BadGateway(format!("invalid packageUrl in index: {e}")))?;
        let package_url = parse_source(package_url.as_str())?;
        let bytes = fetch_limited(&package_url, MAX_BUNDLE_BYTES).await?;
        if !sha256_hex(&bytes).eq_ignore_ascii_case(&entry.package_sha256) {
            return Err(ApiError::Forbidden(format!(
                "bundle {} failed the catalog SHA-256 check",
                entry.id
            )));
        }
        let bundle = PluginBundle::parse(&bytes)
            .map_err(|e| ApiError::Forbidden(format!("invalid plugin bundle: {e}")))?;
        if bundle.id != entry.id || bundle.version != entry.version {
            return Err(ApiError::Forbidden(format!(
                "bundle identity {} {} does not match catalog {} {}",
                bundle.id, bundle.version, entry.id, entry.version
            )));
        }
        let files = bundle
            .decode_files()
            .map_err(|e| ApiError::Forbidden(format!("invalid plugin bundle: {e}")))?;
        (files, None)
    };

    let origin = if npm_source.is_some() {
        PluginOrigin::Npm
    } else {
        PluginOrigin::ThirdParty
    };
    let outcome = match action {
        IndexAction::Install => lifecycle
            .install_remote_upload(&files, origin, npm_source)
            .map_err(lifecycle_error)?,
        IndexAction::Upgrade => {
            let outcome = lifecycle
                .upgrade_remote_upload(&files, origin, npm_source)
                .map_err(lifecycle_error)?;
            // 与 `/upgrade` 一致：升级后停旧 Companion 并按需拉起新版被控端。
            after_upgrade_restart(&state, &entry.id, &outcome.plugin).await;
            outcome
        }
        IndexAction::Current | IndexAction::Downgrade => unreachable!(),
    };
    // `mutation` 内部已调用 announce；这里不再重复广播，避免一次安装写两条事件。
    let action_label = match action {
        IndexAction::Install => "index-install",
        _ => "index-upgrade",
    };
    Ok(Json(mutation(&state, action_label, outcome)))
}

fn parse_source(raw: &str) -> Result<reqwest::Url, ApiError> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid index URL: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ApiError::BadRequest(
            "plugin index URLs must use http or https".into(),
        ));
    }
    if url.host_str().is_none() {
        return Err(ApiError::BadRequest("plugin index URL has no host".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "plugin index URLs must not contain credentials".into(),
        ));
    }
    Ok(url)
}

async fn fetch_index(source: &reqwest::Url) -> Result<PluginIndex, ApiError> {
    let bytes = fetch_limited(source, MAX_INDEX_BYTES).await?;
    PluginIndex::parse(&bytes).map_err(|e| ApiError::BadGateway(format!("invalid index: {e}")))
}

pub(crate) fn http_client() -> Result<&'static reqwest::Client, ApiError> {
    // 全进程复用一个 Client：每次请求新建 Client 会重新初始化 TLS 与连接池，
    // 且会让 TCP 连接无法复用。构建失败结果也缓存，避免反复初始化。
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    let entry = CLIENT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::limited(4))
            .build()
            .map_err(|e| e.to_string())
    });
    entry
        .as_ref()
        .map_err(|e| ApiError::Internal(format!("http client: {e}")))
}

async fn fetch_limited(url: &reqwest::Url, limit: usize) -> Result<Vec<u8>, ApiError> {
    fetch_limited_accept(url, limit, "application/json").await
}

pub(crate) async fn fetch_limited_accept(
    url: &reqwest::Url,
    limit: usize,
    accept: &str,
) -> Result<Vec<u8>, ApiError> {
    let client = http_client()?;
    let response = client
        .get(url.clone())
        .header(reqwest::header::ACCEPT, accept)
        .send()
        .await
        .map_err(|e| ApiError::BadGateway(format!("fetch {url}: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(ApiError::BadGateway(format!(
            "fetch {url} returned HTTP {}",
            status.as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(ApiError::BadGateway(format!(
            "fetch {url} exceeds the {limit} byte limit"
        )));
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| ApiError::BadGateway(format!("read {url}: {e}")))?;
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(ApiError::BadGateway(format!(
                "fetch {url} exceeds the {limit} byte limit"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
