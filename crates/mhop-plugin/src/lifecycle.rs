//! 插件生命周期服务（Phase B-2 / B-4）。
//!
//! 控制 API（`mhop-rpc`）与 CLI（`mobihop plugin ...`）共用这一层，避免两条写路径
//! 各写一套“先装再启、失败怎么回滚”的逻辑。所有写操作最后都落到
//! [`PluginStore`] 的同一把 registry 文件锁上。
//!
//! **信任判定**：安装/升级用 [`MinisignVerifier`]（本地可信公钥库 + 撤销名单）；
//! 启用前重新校验“当前磁盘上的包是否仍然可信”，撤销后不再放行。

use std::path::{Path, PathBuf};

use crate::error::PluginError;
use crate::manifest::MANIFEST_FILE;
use crate::package::{self, MAX_PACKAGE_BYTES, MAX_PACKAGE_ENTRIES};
use crate::signature::key_id_hex;
use crate::signature::parse_public_key;
use crate::signature::SignatureVerifier;
use crate::store::{
    InstalledPlugin, NpmSource, PluginOrigin, PluginState, PluginStore, TrustLevel,
};
use crate::trust::{MinisignVerifier, TrustStore};

/// 一次生命周期操作的结果。
#[derive(Debug, Clone)]
pub struct LifecycleOutcome {
    pub plugin: InstalledPlugin,
    /// 需要呈现给用户的提示（未签名警告 / 签名 key 等）。
    pub warnings: Vec<String>,
}

/// 撤销收敛结果。
#[derive(Debug, Clone, Default)]
pub struct RevocationReport {
    /// 本次由撤销检查改为 `revoked` 的插件。
    pub revoked: Vec<String>,
    /// 因包目录缺失等原因跳过检查的插件（保留原状态，运行时仍会拒绝）。
    pub skipped: Vec<String>,
}

impl RevocationReport {
    pub fn changed(&self) -> bool {
        !self.revoked.is_empty()
    }
}

/// 远程安装包（索引 / npm）的预览信任状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewTrust {
    Signed,
    Unsigned,
    UntrustedKey(String),
    Revoked(String),
    Invalid(String),
}

impl PreviewTrust {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::Unsigned => "unsigned",
            Self::UntrustedKey(_) => "untrusted-key",
            Self::Revoked(_) => "revoked",
            Self::Invalid(_) => "invalid",
        }
    }
}

/// `inspect_upload` 的只读预览（不写 registry、不安装）。
#[derive(Debug, Clone)]
pub struct UploadPreview {
    pub manifest: crate::manifest::PluginManifest,
    pub package_hash: String,
    pub trust: PreviewTrust,
    pub signature_key_id: Option<String>,
    pub detail: Option<String>,
}

/// 远程来源（插件索引 / npm）的严格验签器：未签名一律拒绝，没有 allowUnsigned 旁路。
struct StrictMinisignVerifier<'a> {
    inner: MinisignVerifier<'a>,
}

impl<'a> StrictMinisignVerifier<'a> {
    fn new(trust: &'a TrustStore) -> Self {
        Self {
            inner: MinisignVerifier::new(trust),
        }
    }
}

impl SignatureVerifier for StrictMinisignVerifier<'_> {
    fn verify(
        &self,
        manifest: &crate::manifest::PluginManifest,
        package_hash: &str,
    ) -> Result<TrustLevel, PluginError> {
        match self.inner.verify(manifest, package_hash)? {
            TrustLevel::Signed => Ok(TrustLevel::Signed),
            TrustLevel::Unverified => Err(PluginError::SignatureRejected(format!(
                "{}: remote plugins must be signed and the key trusted via CLI",
                manifest.id
            ))),
        }
    }
}

/// 生命周期服务：一个数据目录一个实例（内部只持有路径，克隆开销可忽略）。
#[derive(Debug, Clone)]
pub struct PluginLifecycle {
    store: PluginStore,
    trust: TrustStore,
}

impl PluginLifecycle {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        let data_dir = data_dir.as_ref();
        Self {
            store: PluginStore::new(data_dir),
            trust: TrustStore::new(data_dir),
        }
    }

    pub fn store(&self) -> &PluginStore {
        &self.store
    }

    pub fn trust_store(&self) -> &TrustStore {
        &self.trust
    }

    /// 从本地目录安装（开发机 / CLI 路径）。
    pub fn install_path(&self, source: &Path) -> Result<LifecycleOutcome, PluginError> {
        PluginStore::inspect(source)?;
        let verifier = MinisignVerifier::new(&self.trust);
        let plugin = self.store.install_with_verifier(source, &verifier)?;
        Ok(self.outcome(plugin))
    }

    /// 从安装包携带的内置目录安装；记录 `origin=official`，信任判定不变。
    pub fn install_official(&self, source: &Path) -> Result<LifecycleOutcome, PluginError> {
        PluginStore::inspect(source)?;
        let verifier = MinisignVerifier::new(&self.trust);
        let plugin = self.store.install_with_origin(
            source,
            crate::store::PluginOrigin::Official,
            &verifier,
        )?;
        Ok(self.outcome(plugin))
    }

    /// 从内存文件表安装（控制 API 上传路径）。
    ///
    /// 文件先落到数据目录下的临时 staging（**不在 `plugins/` 内**，否则安装层会
    /// 拒绝“从仓库内部安装”），装完即删。
    pub fn install_upload(
        &self,
        files: &[(String, Vec<u8>)],
    ) -> Result<LifecycleOutcome, PluginError> {
        let staging = self.write_upload(files)?;
        let result = self.install_path(staging.path());
        drop(staging);
        result
    }

    /// 升级到更高版本（本地目录）。
    pub fn upgrade_path(&self, source: &Path) -> Result<LifecycleOutcome, PluginError> {
        PluginStore::inspect(source)?;
        let verifier = MinisignVerifier::new(&self.trust);
        let plugin = self.store.upgrade_with_verifier(source, &verifier)?;
        Ok(self.outcome(plugin))
    }

    /// 同版本修复重装官方内置插件（保留配置，仅用于已安装包完整性校验失败）。
    pub fn repair_official(&self, source: &Path) -> Result<LifecycleOutcome, PluginError> {
        let verifier = MinisignVerifier::new(&self.trust);
        let plugin = self.store.repair_official(source, &verifier)?;
        Ok(self.outcome(plugin))
    }

    /// 内置官方包显式恢复性重装：用于已安装包处于 `revoked` 等无法直接 upgrade/repair 的状态。
    /// 保留配置文件、完整验签、回到 `installed` 待用户重新审阅权限。
    pub fn reinstall_official(&self, source: &Path) -> Result<LifecycleOutcome, PluginError> {
        let verifier = MinisignVerifier::new(&self.trust);
        let plugin = self.store.reinstall_official(source, &verifier)?;
        Ok(self.outcome(plugin))
    }

    /// 升级内置插件；保留 `official` 来源。
    pub fn upgrade_official(&self, source: &Path) -> Result<LifecycleOutcome, PluginError> {
        PluginStore::inspect(source)?;
        let verifier = MinisignVerifier::new(&self.trust);
        let plugin = self.store.upgrade_with_origin(
            source,
            crate::store::PluginOrigin::Official,
            &verifier,
        )?;
        Ok(self.outcome(plugin))
    }

    /// 升级（上传文件表）。
    pub fn upgrade_upload(
        &self,
        files: &[(String, Vec<u8>)],
    ) -> Result<LifecycleOutcome, PluginError> {
        let staging = self.write_upload(files)?;
        let result = self.upgrade_path(staging.path());
        drop(staging);
        result
    }

    /// 从内存文件表安装远程插件（索引 / npm 通用）：**强制**通过本地可信库验签，
    /// 未签名或密钥未信任一律拒绝（D6 方案 A，无 allowUnsigned 旁路）。
    pub fn install_remote_upload(
        &self,
        files: &[(String, Vec<u8>)],
        origin: PluginOrigin,
        npm_source: Option<NpmSource>,
    ) -> Result<LifecycleOutcome, PluginError> {
        let staging = self.write_upload(files)?;
        let verifier = StrictMinisignVerifier::new(&self.trust);
        let result = PluginStore::inspect(staging.path()).and_then(|_| {
            self.store
                .install_with_origin_meta(staging.path(), origin, npm_source, &verifier)
        });
        drop(staging);
        Ok(self.outcome(result?))
    }

    /// 从内存文件表升级远程插件；同 `install_remote_upload` 强制验签。
    pub fn upgrade_remote_upload(
        &self,
        files: &[(String, Vec<u8>)],
        origin: PluginOrigin,
        npm_source: Option<NpmSource>,
    ) -> Result<LifecycleOutcome, PluginError> {
        let staging = self.write_upload(files)?;
        let verifier = StrictMinisignVerifier::new(&self.trust);
        let result = PluginStore::inspect(staging.path()).and_then(|_| {
            self.store
                .upgrade_with_origin_meta(staging.path(), origin, npm_source, &verifier)
        });
        drop(staging);
        Ok(self.outcome(result?))
    }

    /// 安装 `npm:` 来源插件：强制验签并记录 npm 来源元数据。
    pub fn install_npm_upload(
        &self,
        files: &[(String, Vec<u8>)],
        npm_source: NpmSource,
    ) -> Result<LifecycleOutcome, PluginError> {
        self.install_remote_upload(files, PluginOrigin::Npm, Some(npm_source))
    }

    /// 升级 `npm:` 来源插件：强制验签并更新 npm 来源元数据。
    pub fn upgrade_npm_upload(
        &self,
        files: &[(String, Vec<u8>)],
        npm_source: NpmSource,
    ) -> Result<LifecycleOutcome, PluginError> {
        self.upgrade_remote_upload(files, PluginOrigin::Npm, Some(npm_source))
    }

    /// 预览上传文件表的 Manifest / 包哈希 / 信任状态（不安装、不写 registry）。
    pub fn inspect_upload(
        &self,
        files: &[(String, Vec<u8>)],
    ) -> Result<UploadPreview, PluginError> {
        let staging = self.write_upload(files)?;
        let manifest = PluginStore::inspect(staging.path())?;
        let package_hash = package::package_hash(staging.path())?;
        package::verify_manifest_hash(&manifest, &package_hash)?;
        let signature_key_id = manifest
            .signature
            .as_ref()
            .and_then(|block| block.public_key.as_deref())
            .and_then(|encoded| parse_public_key(encoded).ok())
            .map(|record| key_id_hex(&record.key_id));
        let (trust, detail) = match self.trust.verify_package(&manifest, &package_hash) {
            Ok(TrustLevel::Signed) => (PreviewTrust::Signed, None),
            Ok(TrustLevel::Unverified) => (PreviewTrust::Unsigned, None),
            Err(PluginError::UntrustedKey(key)) => {
                let detail = format!("signing key {key} is not in the local trust store");
                (PreviewTrust::UntrustedKey(key), Some(detail))
            }
            Err(PluginError::RevokedKey(key)) => {
                let detail = format!("signing key {key} is revoked");
                (PreviewTrust::Revoked(key), Some(detail))
            }
            Err(error) => (
                PreviewTrust::Invalid(error.to_string()),
                Some(error.to_string()),
            ),
        };
        drop(staging);
        Ok(UploadPreview {
            manifest,
            package_hash,
            trust,
            signature_key_id,
            detail,
        })
    }

    /// 启用：先确认当前磁盘上的包没有变、且仍然可信，再写授权。
    pub fn enable(
        &self,
        id: &str,
        grant_all: bool,
        grant_keys: &[String],
        allow_unsigned: bool,
    ) -> Result<LifecycleOutcome, PluginError> {
        self.verify_current(id)?;
        let plugin = self
            .store
            .enable(id, grant_all, grant_keys, allow_unsigned)?;
        Ok(self.outcome(plugin))
    }

    /// 修改授权：按新的授权集合重新启用（停用状态下也会变为启用）。
    pub fn set_grants(
        &self,
        id: &str,
        grant_keys: &[String],
        allow_unsigned: bool,
    ) -> Result<LifecycleOutcome, PluginError> {
        self.verify_current(id)?;
        let plugin = self.store.enable(id, false, grant_keys, allow_unsigned)?;
        Ok(self.outcome(plugin))
    }

    pub fn disable(&self, id: &str) -> Result<LifecycleOutcome, PluginError> {
        let plugin = self.store.disable(id)?;
        Ok(self.outcome(plugin))
    }

    pub fn remove(&self, id: &str) -> Result<(), PluginError> {
        self.store.remove(id)?;
        // 卸载后清掉已无引用的包目录是尽力而为；registry 已经安全，无需回滚。
        Ok(())
    }

    pub fn rollback(&self, id: &str) -> Result<LifecycleOutcome, PluginError> {
        let plugin = self.store.rollback(id)?;
        Ok(self.outcome(plugin))
    }

    /// 把撤销名单/可信库的当前判定收敛到 registry。
    ///
    /// 在节点启动、每次热对账（10 秒）与每次生命周期写操作前调用；返回本次被
    /// 撤销的插件，调用方据此停止运行实例。
    pub fn enforce_revocations(&self) -> Result<RevocationReport, PluginError> {
        let mut report = RevocationReport::default();
        for (id, plugin) in self.store.list()? {
            if plugin.state == PluginState::Revoked {
                continue;
            }
            let hash = match self.current_hash(&id, &plugin) {
                Ok(hash) => hash,
                Err(_) => {
                    report.skipped.push(id);
                    continue;
                }
            };
            let verdict = self.trust.verify_package(&plugin.manifest, &hash);
            let must_revoke = match verdict {
                Ok(TrustLevel::Signed) => false,
                // 曾经是签名包，但可信库里已经没有这把 key：信任锚消失，按撤销处理。
                Ok(TrustLevel::Unverified) => plugin.trust == TrustLevel::Signed,
                // 撤销名单命中 / 签名不再有效 / 包被换掉：一律不再放行。
                Err(_) => true,
            };
            if must_revoke {
                self.store.revoke(&id)?;
                report.revoked.push(id);
            }
        }
        Ok(report)
    }

    /// 以**磁盘上的真实内容**计算哈希：registry 记录的哈希只用于一致性提示，
    /// 信任判定不能拿旧记录自我证明。
    fn current_hash(&self, id: &str, _plugin: &InstalledPlugin) -> Result<String, PluginError> {
        let root = self.store.installed_root(id)?;
        package::package_hash(&root)
    }

    /// 启用前的“当前包仍然可信”检查。
    fn verify_current(&self, id: &str) -> Result<(), PluginError> {
        let plugin = self
            .store
            .get(id)?
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        if plugin.state == PluginState::Revoked {
            return Err(PluginError::InvalidState {
                id: id.to_string(),
                state: plugin.state.as_str().into(),
                action: "enable".into(),
            });
        }
        let hash = self.current_hash(id, &plugin)?;
        let trust = self.trust.verify_package(&plugin.manifest, &hash)?;
        // 安装时记录为 signed、现在却验不过，说明信任锚已变；不能静默降级为未签名。
        if plugin.trust == TrustLevel::Signed && trust != TrustLevel::Signed {
            return Err(PluginError::SignatureRejected(id.to_string()));
        }
        Ok(())
    }

    fn outcome(&self, plugin: InstalledPlugin) -> LifecycleOutcome {
        let mut warnings = Vec::new();
        match plugin.trust {
            TrustLevel::Signed => {
                if let Some(key) = plugin
                    .manifest
                    .signature
                    .as_ref()
                    .and_then(|block| block.public_key.as_deref())
                    .and_then(|encoded| parse_public_key(encoded).ok())
                {
                    warnings.push(format!("签名已验证（key {}）", key_id_hex(&key.key_id)));
                }
            }
            TrustLevel::Unverified => warnings
                .push("未签名/未验证的插件：仅限本地开发，启用时必须显式允许未签名".to_string()),
        }
        LifecycleOutcome { plugin, warnings }
    }

    /// 把上传的文件表写到临时 staging 目录（RAII 删除）。
    fn write_upload(&self, files: &[(String, Vec<u8>)]) -> Result<tempfile::TempDir, PluginError> {
        if files.is_empty() {
            return Err(PluginError::PackageInvalid(
                "upload contains no files".into(),
            ));
        }
        if files.len() > MAX_PACKAGE_ENTRIES {
            return Err(PluginError::TooManyEntries(files.len()));
        }
        let mut total = 0u64;
        for (_, bytes) in files {
            total = total.saturating_add(bytes.len() as u64);
        }
        if total > MAX_PACKAGE_BYTES {
            return Err(PluginError::PackageTooLarge(total));
        }
        // 先校验全部路径，再谈内容：恶意路径不能借“缺 Manifest”这类错误绕过检查。
        for (relative, _) in files {
            validate_relative(relative)?;
        }
        if !files.iter().any(|(path, _)| path == MANIFEST_FILE) {
            return Err(PluginError::PackageInvalid(format!(
                "upload is missing {MANIFEST_FILE}"
            )));
        }
        let data_dir = self
            .store
            .root()
            .parent()
            .ok_or_else(|| PluginError::UnsafePath("plugin store has no parent".into()))?;
        std::fs::create_dir_all(data_dir)
            .map_err(|error| PluginError::io(data_dir.to_path_buf(), error))?;
        let staging = tempfile::Builder::new()
            .prefix("plugin-upload-")
            .tempdir_in(data_dir)
            .map_err(|error| PluginError::io(data_dir.to_path_buf(), error))?;
        for (relative, bytes) in files {
            let target = staging.path().join(validate_relative(relative)?);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| PluginError::io(parent.to_path_buf(), error))?;
            }
            std::fs::write(&target, bytes).map_err(|error| PluginError::io(target, error))?;
        }
        Ok(staging)
    }
}

/// 校验上传路径：只允许普通相对路径，拒绝绝对路径、`..`、盘符与 NUL。
pub fn validate_relative(path: &str) -> Result<PathBuf, PluginError> {
    let path = path.trim().replace('\\', "/");
    if path.is_empty() || path.contains('\0') {
        return Err(PluginError::UnsafePath(path));
    }
    let mut out = PathBuf::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(':') {
            return Err(PluginError::UnsafePath(path.to_string()));
        }
        out.push(segment);
    }
    Ok(out)
}
