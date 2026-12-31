//! Phase B-2：插件生命周期写入 API。
//!
//! 与 `mobihop plugin ...` CLI 共用 [`PluginLifecycle`]（安装/升级/启停/卸载/授权/撤销），
//! 因此两条入口的校验、信任判定与审计完全一致。
//!
//! 安全边界：
//! - 全部路由都要求控制面 Bearer Token，且控制面默认只监听回环地址；
//! - 上传包限制 64 MiB（解码后）与 4096 个条目，路径拒绝 `..`、绝对路径与盘符；
//! - 卸载要求显式 `?confirm=true`，避免误点；
//! - 响应只返回公开元数据与信任摘要，不回传包路径或 Token。

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use mhop_plugin::package::MAX_PACKAGE_BYTES;
use mhop_plugin::{
    InstalledPlugin, LifecycleOutcome, PluginConfigSnapshot, PluginError, PluginLifecycle,
};

use crate::events::{EventKind, Severity};
use crate::model::WsEvent;
use crate::plugin_ui::PluginSummary;
use crate::server::{authorize, publish, ApiError, ApiState};

/// 上传请求体上限：base64 比原文大约 4/3，留一点余量。
const MAX_UPLOAD_BODY_BYTES: usize = (MAX_PACKAGE_BYTES as usize / 3) * 4 + 1024 * 1024;

/// 返回一组生命周期写路由（由 [`crate::server::build_router`] 合并）。
pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route(
            "/api/v1/plugins",
            post(install_plugin).layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES)),
        )
        .route(
            "/api/v1/plugins/{id}/upgrade",
            post(upgrade_plugin).layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES)),
        )
        .route("/api/v1/plugins/{id}/enable", post(enable_plugin))
        .route("/api/v1/plugins/{id}/disable", post(disable_plugin))
        .route("/api/v1/plugins/{id}/boot-load", put(set_boot_load))
        .route("/api/v1/plugins/{id}/grants", put(set_grants))
        .route(
            "/api/v1/plugins/{id}/config",
            get(get_plugin_config).put(put_plugin_config),
        )
        .route("/api/v1/plugins/{id}", delete(remove_plugin))
        .route(
            "/api/v1/plugins/{id}/ui-session/{session}/renew",
            post(crate::plugin_ui::renew_ui_session),
        )
}

/// 安装/升级的来源：本机目录或上传文件表（二选一）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageSourceRequest {
    /// 节点本机上的插件目录绝对路径（CLI 等价入口）。
    #[serde(default)]
    pub path: Option<String>,
    /// 浏览器上传的文件表（目录选择后逐文件 base64）。
    #[serde(default)]
    pub files: Option<Vec<UploadedFile>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadedFile {
    /// 包内相对路径（`/` 分隔）。
    pub path: String,
    #[serde(default)]
    pub content_base64: String,
}

/// 启用/授权请求。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnableRequest {
    /// 授予 Manifest 声明的全部权限。
    #[serde(default)]
    pub grant_all: bool,
    /// 显式授权列表（`grantAll` 为 false 时生效）。
    #[serde(default)]
    pub grants: Vec<String>,
    /// 明确允许启用未签名插件（仅本地开发）。
    #[serde(default)]
    pub allow_unsigned: bool,
}

/// `PUT /api/v1/plugins/{id}/boot-load` 请求：开启/关闭插件「开机加载」。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootLoadRequest {
    pub enabled: bool,
}

/// `PUT /api/v1/plugins/{id}/boot-load`：设置插件是否随 MobiHop 开机加载服务。
///
/// 仅支持 Manifest 声明 `boot_load = true` 的 native-companion 插件；
/// 打开开关后立即尝试加载一次服务，关闭后仅停止后台自动拉起（已在运行的服务不强行中断）。
pub async fn set_boot_load(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    // 先鉴权再解析 JSON：未认证请求无论请求体是否合法都必须先得到 401。
    authorize(&state, &headers, None)?;
    let request: BootLoadRequest = parse_body(&body)?;
    let lifecycle = require_lifecycle(&state)?;
    let enabled = request.enabled;
    let plugin = lifecycle
        .store()
        .set_boot_load(&id, enabled)
        .map_err(lifecycle_error)?;
    if enabled && plugin.state == mhop_plugin::PluginState::Enabled {
        crate::plugin_ui::spawn_plugin_boot_load(state.clone(), id.clone());
    }
    let response = mutation(
        &state,
        if enabled {
            "开启开机加载"
        } else {
            "关闭开机加载"
        },
        LifecycleOutcome {
            plugin,
            warnings: Vec::new(),
        },
    );
    Ok(Json(response))
}

/// `PUT /api/v1/plugins/{id}/config` 请求：按 Manifest 校验的值集合；缺省键读取时由默认值补齐。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginConfigUpdate {
    pub values: BTreeMap<String, serde_json::Value>,
}

/// 生命周期写操作响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginMutationResponse {
    pub plugin: PluginSummary,
    pub warnings: Vec<String>,
}

/// 卸载响应。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRemoveResponse {
    pub removed: String,
}

/// `POST /api/v1/plugins`：安装（本地路径或上传）。
pub async fn install_plugin(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let request: PackageSourceRequest = parse_body(&body)?;
    let source = source_of(&request, true)?;
    if cfg!(target_os = "android") {
        let manifest = manifest_from_source(&source)?;
        enforce_android_declarative_only(&manifest)?;
    }
    let outcome = match source {
        Source::Path(path) => lifecycle.install_path(&path),
        Source::Files(files) => lifecycle.install_upload(&files),
    }
    .map_err(lifecycle_error)?;
    let response = mutation(&state, "install", outcome);
    Ok(Json(response))
}

/// `POST /api/v1/plugins/{id}/upgrade`：升级。
pub async fn upgrade_plugin(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let request: PackageSourceRequest = parse_body(&body)?;
    let source = source_of(&request, false)?;
    // 先解析清单并校验包 id 与路径 id 一致，再进入生命周期变更：
    // `upgrade_path/upgrade_upload` 按包内清单 id 定位插件，若等变更完成后再比对，
    // 实际已经升级了另一个插件却返回 400（调用方以为失败）。
    let manifest = manifest_from_source(&source)?;
    enforce_android_declarative_only(&manifest)?;
    if manifest.id != id {
        return Err(ApiError::BadRequest(format!(
            "package id {} does not match path id {id}",
            manifest.id
        )));
    }
    let outcome = match source {
        Source::Path(path) => lifecycle.upgrade_path(&path),
        Source::Files(files) => lifecycle.upgrade_upload(&files),
    }
    .map_err(lifecycle_error)?;
    after_upgrade_restart(&state, &id, &outcome.plugin).await;
    let response = mutation(&state, "upgrade", outcome);
    Ok(Json(response))
}

/// `POST /api/v1/plugins/{id}/enable`：启用并按声明授权。
pub async fn enable_plugin(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    if cfg!(target_os = "android") {
        if let Some(installed) = lifecycle.store().get(&id).map_err(lifecycle_error)? {
            enforce_android_declarative_only(&installed.manifest)?;
        }
    }
    let request: EnableRequest = parse_body(&body)?;
    let outcome = lifecycle
        .enable(
            &id,
            request.grant_all,
            &request.grants,
            request.allow_unsigned,
        )
        .map_err(lifecycle_error)?;
    if id == "com.mobihop.remote-desktop" {
        crate::plugin_ui::spawn_remote_desktop_autostart(state.clone());
    } else if id == "com.mobihop.file-transfer" {
        // 在启用响应返回前等一次启动尝试，确保插件卡片刷新时已显示“运行中”；
        // 节点虚拟 IP 尚未就绪或启动较慢时交给后台重试。
        let started = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            crate::plugin_ui::start_file_transfer_once(&state, false),
        )
        .await
        .unwrap_or(false);
        if !started {
            crate::plugin_ui::spawn_file_transfer_autostart(state.clone());
        }
    }
    Ok(Json(mutation(&state, "enable", outcome)))
}

/// `GET /api/v1/plugins/{id}/config`：读取 Manifest schema + 当前有效值。
pub async fn get_plugin_config(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PluginConfigSnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let snapshot = lifecycle
        .store()
        .read_config(&id)
        .map_err(lifecycle_error)?;
    Ok(Json(snapshot))
}

/// `PUT /api/v1/plugins/{id}/config`：校验后原子替换插件配置。
pub async fn put_plugin_config(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PluginConfigSnapshot>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    let request: PluginConfigUpdate = parse_body(&body)?;
    let snapshot = lifecycle
        .store()
        .write_config(&id, &request.values)
        .map_err(lifecycle_error)?;
    // 配置写入统一路由：远程桌面的配置需同步到运行中的被控端（或下次自动启动），
    // 避免通用弹窗保存后与插件设置页/被控端状态不一致。
    if id == "com.mobihop.remote-desktop" {
        let _ = crate::plugin_ui::ensure_remote_desktop_host_synced(&state, false).await;
    }
    Ok(Json(snapshot))
}

/// `PUT /api/v1/plugins/{id}/grants`：修改授权（按新授权重新启用）。
pub async fn set_grants(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    if cfg!(target_os = "android") {
        if let Some(installed) = lifecycle.store().get(&id).map_err(lifecycle_error)? {
            enforce_android_declarative_only(&installed.manifest)?;
        }
    }
    let request: EnableRequest = parse_body(&body)?;
    let outcome = lifecycle
        .set_grants(&id, &request.grants, request.allow_unsigned)
        .map_err(lifecycle_error)?;
    Ok(Json(mutation(&state, "grants", outcome)))
}

/// `POST /api/v1/plugins/{id}/disable`：停用。
pub async fn disable_plugin(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PluginMutationResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let lifecycle = require_lifecycle(&state)?;
    // H-5：先停 Companion（触发其 `shutdown` 清理 detached 后台服务），再落盘停用。
    // 停用失败时 Companion 会在下次调用按需重新拉起，不影响插件可用性。
    state.plugins.stop_native_async(&id).await;
    let outcome = lifecycle.disable(&id).map_err(lifecycle_error)?;
    Ok(Json(mutation(&state, "disable", outcome)))
}

/// `DELETE /api/v1/plugins/{id}?confirm=true`：卸载（先提交 registry 再删文件）。
pub async fn remove_plugin(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<PluginRemoveResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let confirmed = query
        .get("confirm")
        .map(|value| matches!(value.as_str(), "true" | "1" | "yes"))
        .unwrap_or(false);
    if !confirmed {
        return Err(ApiError::BadRequest(
            "uninstall requires ?confirm=true".into(),
        ));
    }
    let lifecycle = require_lifecycle(&state)?;
    let plugin = lifecycle
        .store()
        .get(&id)
        .map_err(lifecycle_error)?
        .ok_or_else(|| ApiError::NotFound(format!("plugin {id} is not installed")))?;
    state.plugins.stop_native_async(&id).await;
    lifecycle.remove(&id).map_err(lifecycle_error)?;
    announce(&state, "remove", &plugin);
    Ok(Json(PluginRemoveResponse { removed: id }))
}

enum Source {
    Path(PathBuf),
    Files(Vec<(String, Vec<u8>)>),
}

fn enforce_android_declarative_only(
    manifest: &mhop_plugin::PluginManifest,
) -> Result<(), ApiError> {
    if cfg!(target_os = "android") {
        return ensure_android_declarative_only(manifest);
    }
    Ok(())
}

fn ensure_android_declarative_only(manifest: &mhop_plugin::PluginManifest) -> Result<(), ApiError> {
    if manifest.runtime != mhop_plugin::Runtime::Declarative {
        return Err(ApiError::Forbidden(format!(
            "Android 端仅支持 Declarative 轻插件；插件 {} 使用 {:?} 运行时，无法在移动端安装或启用",
            manifest.id, manifest.runtime
        )));
    }
    if !manifest.supported_os.is_empty() && !manifest.supported_os.iter().any(|os| os == "android")
    {
        return Err(ApiError::Forbidden(format!(
            "插件 {} 未声明支持 android（supported_os={:?}）",
            manifest.id, manifest.supported_os
        )));
    }
    Ok(())
}

fn manifest_from_source(source: &Source) -> Result<mhop_plugin::PluginManifest, ApiError> {
    let raw = match source {
        Source::Path(path) => std::fs::read_to_string(path.join(mhop_plugin::MANIFEST_FILE))
            .map_err(|error| {
                ApiError::BadRequest(format!(
                    "无法读取插件清单 {}: {error}",
                    mhop_plugin::MANIFEST_FILE
                ))
            })?,
        Source::Files(files) => {
            let entry = files
                .iter()
                .find(|(rel, _)| rel.trim_start_matches("./") == mhop_plugin::MANIFEST_FILE)
                .ok_or_else(|| {
                    ApiError::BadRequest(format!(
                        "上传文件缺少根目录清单 {}",
                        mhop_plugin::MANIFEST_FILE
                    ))
                })?;
            String::from_utf8(entry.1.clone()).map_err(|_| {
                ApiError::BadRequest(format!(
                    "{} 不是有效 UTF-8 文本",
                    mhop_plugin::MANIFEST_FILE
                ))
            })?
        }
    };
    mhop_plugin::PluginManifest::from_toml_str(&raw).map_err(lifecycle_error)
}

fn source_of(request: &PackageSourceRequest, require_absolute: bool) -> Result<Source, ApiError> {
    match (&request.path, &request.files) {
        (Some(_), Some(_)) => Err(ApiError::BadRequest(
            "provide either path or files, not both".into(),
        )),
        (Some(path), None) => {
            let path = PathBuf::from(path.trim());
            if path.as_os_str().is_empty() {
                return Err(ApiError::BadRequest("path must not be empty".into()));
            }
            if require_absolute && !path.is_absolute() {
                return Err(ApiError::BadRequest(
                    "path must be an absolute directory on the node machine".into(),
                ));
            }
            Ok(Source::Path(path))
        }
        (None, Some(files)) => {
            if files.is_empty() {
                return Err(ApiError::BadRequest("files must not be empty".into()));
            }
            let mut decoded = Vec::with_capacity(files.len());
            let mut total = 0usize;
            for file in files {
                let bytes = STANDARD
                    .decode(file.content_base64.trim())
                    .map_err(|error| {
                        ApiError::BadRequest(format!("invalid base64 for {}: {error}", file.path))
                    })?;
                total = total.saturating_add(bytes.len());
                if total > MAX_PACKAGE_BYTES as usize {
                    return Err(ApiError::BadRequest(format!(
                        "upload exceeds the {} byte package limit",
                        MAX_PACKAGE_BYTES
                    )));
                }
                decoded.push((file.path.clone(), bytes));
            }
            Ok(Source::Files(decoded))
        }
        (None, None) => Err(ApiError::BadRequest(
            "package source is required: path or files".into(),
        )),
    }
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    if body.is_empty() {
        return Err(ApiError::BadRequest("request body is required".into()));
    }
    serde_json::from_slice(body)
        .map_err(|error| ApiError::BadRequest(format!("invalid request body: {error}")))
}

pub(crate) fn require_lifecycle(state: &ApiState) -> Result<&PluginLifecycle, ApiError> {
    state
        .plugins
        .lifecycle()
        .ok_or_else(|| ApiError::Unavailable("plugin store is not attached".into()))
}

pub(crate) fn mutation(
    state: &ApiState,
    action: &str,
    outcome: LifecycleOutcome,
) -> PluginMutationResponse {
    announce(state, action, &outcome.plugin);
    // 变更响应与 GET /api/v1/plugins 列表使用同一套补全（entrypointPresent / runtimeAttached /
    // runtimeState / platformSupported 等）；否则前端按响应回填卡片会看到 "unknown"。
    let plugin = match state.plugins.store() {
        Some(store) => crate::plugin_ui::enriched_summary(state, store, &outcome.plugin),
        None => PluginSummary::from_installed(&outcome.plugin),
    };
    PluginMutationResponse {
        plugin,
        warnings: outcome.warnings,
    }
}

/// 升级完成后的统一收尾：停掉旧版本 Native Companion（避免页面显示新版本但后台仍跑旧进程），
/// 并在插件仍启用时为远程桌面 / 文件传输拉起新版被控端。
/// `/upgrade`、内置目录升级与插件索引升级共用，避免索引升级漏停旧进程。
pub(crate) async fn after_upgrade_restart(
    state: &Arc<ApiState>,
    id: &str,
    plugin: &InstalledPlugin,
) {
    state.plugins.stop_native_async(id).await;
    if plugin.state == mhop_plugin::PluginState::Enabled {
        if id == "com.mobihop.remote-desktop" {
            crate::plugin_ui::spawn_remote_desktop_autostart(state.clone());
        } else if id == "com.mobihop.file-transfer" {
            crate::plugin_ui::spawn_file_transfer_autostart(state.clone());
        }
    }
}

/// 记入事件日志并广播给 WebSocket 订阅者（插件中心据此实时刷新）。
pub(crate) fn announce(state: &ApiState, action: &str, plugin: &InstalledPlugin) {
    let id = plugin.manifest.id.clone();
    let version = plugin.manifest.version.clone();
    state.record_event(
        EventKind::Plugin,
        Severity::Info,
        format!("插件{action}：{id} {version}"),
        Some(format!(
            "state={} trust={}",
            plugin.state.as_str(),
            plugin.trust.as_str()
        )),
    );
    publish(
        state,
        WsEvent::Plugin {
            action: action.to_string(),
            plugin_id: id,
            version,
            state: plugin.state.as_str().to_string(),
            trust: plugin.trust.as_str().to_string(),
            at_ms: now_ms(),
        },
    );
}

pub(crate) fn lifecycle_error(error: PluginError) -> ApiError {
    match &error {
        PluginError::NotFound(_) | PluginError::ConfigMissing(_) => {
            ApiError::NotFound(error.to_string())
        }
        PluginError::AlreadyInstalled(_)
        | PluginError::InvalidState { .. }
        | PluginError::VersionNotNewer { .. }
        | PluginError::NoRollback(_)
        | PluginError::PlatformUnsupported { .. } => ApiError::Conflict(error.to_string()),
        PluginError::UnsafePath(_)
        | PluginError::IntegrityMismatch(_)
        | PluginError::SignatureRejected(_)
        | PluginError::SignatureInvalid(_)
        | PluginError::UntrustedKey(_)
        | PluginError::RevokedKey(_)
        | PluginError::RevokedPackage(_)
        | PluginError::UnsignedNotAllowed(_) => ApiError::Forbidden(error.to_string()),
        PluginError::ManifestParse(_)
        | PluginError::ManifestInvalid(_)
        | PluginError::ManifestVersion { .. }
        | PluginError::MobiHopTooOld { .. }
        | PluginError::PackageInvalid(_)
        | PluginError::PackageTooLarge(_)
        | PluginError::TooManyEntries(_)
        | PluginError::UnknownPermission(_)
        | PluginError::PermissionsNotGranted(_)
        | PluginError::DependencyMissing { .. }
        | PluginError::DependencyRevoked { .. }
        | PluginError::DependencyVersionMismatch { .. }
        | PluginError::HashMismatch { .. }
        | PluginError::ConfigInvalid(_) => ApiError::BadRequest(error.to_string()),
        PluginError::RegistryBusy
        | PluginError::RegistryCorrupt(_)
        | PluginError::CatalogInvalid(_) => ApiError::Unavailable(error.to_string()),
        PluginError::ConfigCorrupt(_) => ApiError::Internal(error.to_string()),
        _ => ApiError::Internal(error.to_string()),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_requires_exactly_one_kind() {
        let empty = PackageSourceRequest {
            path: None,
            files: None,
        };
        assert!(source_of(&empty, true).is_err());
        let both = PackageSourceRequest {
            path: Some("E:\\demo".into()),
            files: Some(Vec::new()),
        };
        assert!(source_of(&both, true).is_err());
        let relative = PackageSourceRequest {
            path: Some("demo".into()),
            files: None,
        };
        assert!(source_of(&relative, true).is_err());
    }

    #[test]
    fn android_declarative_policy_allows_declarative_and_rejects_other_runtimes() {
        let declarative = mhop_plugin::PluginManifest::from_toml_str(
            r#"
manifest_version = 1
id = "com.example.android.panel"
name = "Android Panel"
version = "0.1.0"
plugin_type = "ui-extension"
runtime = "declarative"
supported_os = ["windows", "android"]

[permissions]
network_service_register = true
network_connect = true

[declarative]
services = [
  { name = "web", protocol = "tcp", listen_port = 18080, target_host = "127.0.0.1", target_port = 8080 }
]

[ui]
index = "index.html"
"#,
        )
        .unwrap();
        assert!(ensure_android_declarative_only(&declarative).is_ok());

        let wasm = mhop_plugin::PluginManifest::from_toml_str(
            r#"
manifest_version = 1
id = "com.example.wasm.only"
name = "Wasm Plugin"
version = "0.1.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"
"#,
        )
        .unwrap();
        assert!(matches!(
            ensure_android_declarative_only(&wasm),
            Err(ApiError::Forbidden(_))
        ));

        let desktop_only_declarative = mhop_plugin::PluginManifest::from_toml_str(
            r#"
manifest_version = 1
id = "com.example.desktop.only"
name = "Desktop Only"
version = "0.1.0"
plugin_type = "ui-extension"
runtime = "declarative"
supported_os = ["windows", "linux"]

[permissions]
network_service_register = true
network_connect = true

[declarative]
services = [
  { name = "web", protocol = "tcp", listen_port = 18080, target_host = "127.0.0.1", target_port = 8080 }
]

[ui]
index = "index.html"
"#,
        )
        .unwrap();
        assert!(matches!(
            ensure_android_declarative_only(&desktop_only_declarative),
            Err(ApiError::Forbidden(_))
        ));
    }
}
