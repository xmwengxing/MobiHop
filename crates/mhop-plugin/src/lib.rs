//! MobiHop 插件平台基础库（Phase 2–5 的 Manifest/Registry 层 + Phase B 的信任与生命周期）。
//!
//! 本 crate **不加载任何插件代码**：只负责 Manifest 校验、安装目录、状态注册表、
//! 权限授予、签名信任与本地审计。执行层在 `mhop-plugin-host`（Wasm，feature-gated）
//! 和 `mhop-plugin-runtime`（Declarative / External / Native，Phase 5）中；
//! 本 crate 只依赖 `std` + 序列化 + ed25519 验证。

pub mod config;
pub mod error;
pub mod lifecycle;
pub mod manifest;
pub mod npm;
pub mod package;
pub mod registry;
pub mod signature;
pub mod store;
pub mod trust;

pub use config::{
    PluginConfig, PluginConfigItem, PluginConfigItemKind, PluginConfigItemView,
    PluginConfigSnapshot, CONFIG_SCHEMA_VERSION,
};
pub use error::PluginError;
pub use lifecycle::{
    LifecycleOutcome, PluginLifecycle, PreviewTrust, RevocationReport, UploadPreview,
};
pub use manifest::{
    DeclarativeConfig, DeclarativeService, ExternalConfig, ExternalProtocol, Permissions,
    PluginManifest, PluginType, Runtime, ServiceProtocol, UiExtension, UiWindowMode, MANIFEST_FILE,
    MANIFEST_VERSION,
};
pub use package::{package_hash, verify_manifest_hash};
pub use registry::{
    index_action, BundleFile, IndexAction, IndexEntry, IndexLocalizedText, IndexNpmSource,
    PluginBundle, PluginIndex,
};
pub use signature::{key_id_hex, parse_public_key, SignatureVerifier, UnverifiedVerifier};
pub use store::{
    InstalledPlugin, InstalledVersion, NpmSource, PluginIdentity, PluginOrigin, PluginState,
    PluginStore, TrustLevel,
};
pub use trust::{
    MinisignVerifier, RevokedPackage, TrustRegistryView, TrustStore, TrustedKey,
    OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY,
};
