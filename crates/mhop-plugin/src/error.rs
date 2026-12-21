use std::path::PathBuf;

/// 插件平台的可诊断错误。
///
/// 所有错误都携带足够上下文，CLI 直接打印 `{error}` 即可；不会把 Manifest
/// 中的敏感字段（通常没有）或宿主环境细节拼进错误文本。
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("manifest parse failed: {0}")]
    ManifestParse(String),

    #[error("manifest validation failed: {0}")]
    ManifestInvalid(String),

    #[error("unsupported manifest_version {found}; this Core supports only {supported}")]
    ManifestVersion { found: u32, supported: u32 },

    #[error("plugin {id} requires MobiHop >= {required}, current is {current}")]
    MobiHopTooOld {
        id: String,
        required: String,
        current: String,
    },

    #[error("plugin {0} is already installed")]
    AlreadyInstalled(String),

    #[error("package hash mismatch: expected {expected}, actual {actual}")]
    HashMismatch { expected: String, actual: String },

    #[error("package is not installable: {0}")]
    PackageInvalid(String),

    #[error("installed package failed integrity verification: {0}")]
    IntegrityMismatch(String),

    #[error("signature verification rejected plugin {0}")]
    SignatureRejected(String),

    #[error("signature is not valid: {0}")]
    SignatureInvalid(String),

    #[error("signing key {0} is not in the local trusted key store")]
    UntrustedKey(String),

    #[error("signing key {0} has been revoked")]
    RevokedKey(String),

    #[error("plugin package {0} has been revoked")]
    RevokedPackage(String),

    #[error("trust store is corrupt: {0}")]
    TrustStoreCorrupt(String),

    #[error("plugin registry is locked by another process; retry")]
    RegistryBusy,

    #[error("plugin {id} candidate version {candidate} is not newer than {current}")]
    VersionNotNewer {
        id: String,
        current: String,
        candidate: String,
    },

    #[error("plugin {0} has no previous version to roll back to")]
    NoRollback(String),

    #[error("plugin {id} does not support platform {platform}")]
    PlatformUnsupported { id: String, platform: String },

    #[error("bundled plugin catalog is invalid: {0}")]
    CatalogInvalid(String),

    #[error("plugin {0} does not declare a [config] section")]
    ConfigMissing(String),

    #[error("invalid plugin config: {0}")]
    ConfigInvalid(String),

    #[error("plugin config is corrupt: {0}")]
    ConfigCorrupt(String),

    #[error("plugin {0} is not installed")]
    NotFound(String),

    #[error("plugin {id} is in state {state}; cannot {action}")]
    InvalidState {
        id: String,
        state: String,
        action: String,
    },

    #[error("unknown permission key: {0}")]
    UnknownPermission(String),

    #[error("required permissions were not granted: {0}")]
    PermissionsNotGranted(String),

    #[error("plugin {0} is unsigned/unverified; pass --allow-unsigned for local development")]
    UnsignedNotAllowed(String),

    #[error("unsafe relative path: {0}")]
    UnsafePath(String),

    #[error("plugin package exceeds the {0} byte limit")]
    PackageTooLarge(u64),

    #[error("plugin package contains more than {0} entries")]
    TooManyEntries(usize),

    #[error("plugin registry is corrupt: {0}")]
    RegistryCorrupt(String),

    #[error("plugin {id} requires dependency {dependency}, which is not installed")]
    DependencyMissing { id: String, dependency: String },

    #[error("plugin dependency cycle detected: {chain}")]
    DependencyCycle { chain: String },

    #[error("plugin {id} requires dependency {dependency}, but it is revoked")]
    DependencyRevoked { id: String, dependency: String },

    #[error(
        "plugin {id} requires dependency {dependency} {required}, but the installed version is {actual}"
    )]
    DependencyVersionMismatch {
        id: String,
        dependency: String,
        required: String,
        actual: String,
    },

    #[error("plugin audit log could not be written: {0}")]
    Audit(String),
}

impl PluginError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
