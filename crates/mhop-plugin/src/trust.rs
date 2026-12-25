//! 本地可信公钥库与撤销名单（Phase B-1）。
//!
//! 信任锚只来自 `<data_dir>/plugins/trust/trusted-keys.json`，**不从 Manifest 读取**：
//! Manifest 里的 `[signature].public_key` 仅用于定位“哪把钥匙签的”，是否可信由本模块
//! 决定。撤销分两级：
//!
//! - 撤销公钥：该 key 签过的所有插件都不再是 `Signed`；
//! - 撤销包哈希：这一份构建（任意签名者）被拒绝。
//!
//! 撤销只影响信任判定与运行许可，不删除包文件与审计记录；由
//! [`crate::lifecycle::PluginLifecycle::enforce_revocations`] 把已安装插件收敛到
//! `revoked` 状态并清空授权。

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::PluginError;
use crate::manifest::PluginManifest;
use crate::package::verify_manifest_hash;
use crate::signature::{
    self, key_id_hex, parse_key_id, parse_public_key, parse_signature_record, signature_message,
    verify_ed25519, PublicKeyRecord, SignatureVerifier,
};
use crate::store::TrustLevel;

/// 可信库文件名（位于 `plugins/trust/`）。
pub const TRUST_FILE: &str = "trusted-keys.json";
const TRUST_VERSION: u32 = 1;

/// MobiHop 官方内置插件发布公钥（编译期钉死的一手信任根；私钥只在发布签名环境，绝不入库）。
/// 对应 key id：`8304D000B4C801E9`。
pub const OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY: &str =
    "RWSDBNAAtMgB6YME0AC0yAHpMu2NisYgGLzCbN34ZweWo1mKfb6dRT6G";

/// 一把被显式信任的公钥。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedKey {
    /// 16 位大写十六进制 key id。
    pub key_id: String,
    /// minisign 公钥记录（base64）。
    pub public_key: String,
    /// 人类可读备注（开发者名 / 团队名）。
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub added_at_ms: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at_ms: u64,
}

/// 被点名的坏包。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokedPackage {
    pub package_hash: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub revoked_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustRegistry {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    keys: Vec<TrustedKey>,
    #[serde(default)]
    revoked_packages: Vec<RevokedPackage>,
}

fn default_version() -> u32 {
    TRUST_VERSION
}

impl Default for TrustRegistry {
    fn default() -> Self {
        Self {
            version: TRUST_VERSION,
            keys: Vec::new(),
            revoked_packages: Vec::new(),
        }
    }
}

/// 可信库句柄；所有方法按需读写磁盘。
#[derive(Debug, Clone)]
pub struct TrustStore {
    root: PathBuf,
}

impl TrustStore {
    /// `<data_dir>/plugins/trust`（与插件仓库同一个数据目录）。
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            root: data_dir.as_ref().join("plugins").join("trust"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path(&self) -> PathBuf {
        self.root.join(TRUST_FILE)
    }

    /// 读取可信库；文件不存在时返回空库（等价于“没有信任任何 key”）。
    pub fn load(&self) -> Result<TrustRegistryView, PluginError> {
        let path = self.path();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let registry = TrustRegistry::default();
                return Ok(TrustRegistryView::from_inner(registry));
            }
            Err(error) => return Err(PluginError::io(path, error)),
        };
        let registry: TrustRegistry = serde_json::from_slice(&bytes)
            .map_err(|error| PluginError::TrustStoreCorrupt(error.to_string()))?;
        if registry.version != TRUST_VERSION {
            return Err(PluginError::TrustStoreCorrupt(format!(
                "unsupported trust store version {}",
                registry.version
            )));
        }
        Ok(TrustRegistryView::from_inner(registry))
    }

    fn mutate<T>(
        &self,
        change: impl FnOnce(&mut TrustRegistry) -> Result<T, PluginError>,
    ) -> Result<T, PluginError> {
        let mut registry = self.load()?.inner;
        let outcome = change(&mut registry)?;
        self.save(&registry)?;
        Ok(outcome)
    }

    fn save(&self, registry: &TrustRegistry) -> Result<(), PluginError> {
        std::fs::create_dir_all(&self.root)
            .map_err(|error| PluginError::io(self.root.clone(), error))?;
        let path = self.path();
        let bytes = serde_json::to_vec_pretty(registry)
            .map_err(|error| PluginError::TrustStoreCorrupt(error.to_string()))?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root)
            .map_err(|error| PluginError::io(self.root.clone(), error))?;
        std::io::Write::write_all(&mut tmp, &bytes)
            .map_err(|error| PluginError::io(path.clone(), error))?;
        tmp.as_file()
            .sync_all()
            .map_err(|error| PluginError::io(path.clone(), error))?;
        tmp.persist(&path)
            .map_err(|error| PluginError::io(path, error.error))?;
        Ok(())
    }

    /// 加入一把可信公钥；同一 key id 重复加入时更新备注（公钥必须一致）。
    pub fn add_key(&self, encoded: &str, name: &str) -> Result<TrustedKey, PluginError> {
        let record = parse_public_key(encoded)?;
        let key_id = key_id_hex(&record.key_id);
        let public_key = signature::encode_public_key(&record.key_id, &record.public_key);
        self.mutate(|registry| {
            if let Some(existing) = registry.keys.iter_mut().find(|key| key.key_id == key_id) {
                if existing.public_key != public_key {
                    return Err(PluginError::SignatureInvalid(format!(
                        "key id {key_id} is already trusted with a different public key"
                    )));
                }
                if !name.trim().is_empty() {
                    existing.name = name.trim().to_string();
                }
                existing.revoked = false;
                existing.revoked_at_ms = 0;
                return Ok(existing.clone());
            }
            let key = TrustedKey {
                key_id,
                public_key,
                name: name.trim().to_string(),
                added_at_ms: now_ms(),
                revoked: false,
                revoked_at_ms: 0,
            };
            registry.keys.push(key.clone());
            Ok(key)
        })
    }

    /// 确保编译期钉死的官方内置插件发布公钥在本地信任库中（用于安装包自带内置目录的安装/升级）。
    ///
    /// 安全约束：
    /// - 只写入 [`OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY`] 这一把公钥，绝不自动信任任意其它密钥；
    /// - 若管理员曾显式 `revoke_key` 撤销过它（`revoked == true`），**不**自动解除撤销，返回
    ///   [`PluginError::RevokedKey`] 让上层拒绝安装/启用；
    /// - 已存在且未撤销则原样保留（不覆盖用户自定义备注）。
    pub fn ensure_official_bundled_key_trusted(&self) -> Result<(), PluginError> {
        let record = parse_public_key(OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY)?;
        let key_id = key_id_hex(&record.key_id);
        let public_key = signature::encode_public_key(&record.key_id, &record.public_key);
        self.mutate(|registry| {
            if let Some(existing) = registry.keys.iter_mut().find(|k| k.key_id == key_id) {
                if existing.public_key != public_key {
                    return Err(PluginError::SignatureInvalid(format!(
                        "key id {key_id} public key mismatch with pinned official key"
                    )));
                }
                if existing.revoked {
                    return Err(PluginError::RevokedKey(key_id.clone()));
                }
                return Ok(());
            }
            registry.keys.push(TrustedKey {
                key_id: key_id.clone(),
                public_key: public_key.clone(),
                name: "MobiHop Official Bundled Release".to_string(),
                added_at_ms: now_ms(),
                revoked: false,
                revoked_at_ms: 0,
            });
            Ok(())
        })
    }

    /// 撤销一把公钥（按 key id 或备注名精确匹配）。
    pub fn revoke_key(&self, selector: &str) -> Result<TrustedKey, PluginError> {
        let selector = selector.trim();
        let wanted = parse_key_id(selector).ok().map(|id| key_id_hex(&id));
        self.mutate(|registry| {
            let key = registry
                .keys
                .iter_mut()
                .find(|key| {
                    key.key_id == selector.to_ascii_uppercase()
                        || wanted.as_deref() == Some(key.key_id.as_str())
                        || (!key.name.is_empty() && key.name == selector)
                })
                .ok_or_else(|| {
                    PluginError::UntrustedKey(format!("{selector} is not a trusted key"))
                })?;
            if !key.revoked {
                key.revoked = true;
                key.revoked_at_ms = now_ms();
            }
            Ok(key.clone())
        })
    }

    /// 从可信库删除一把公钥（仅用于清理；撤销请用 [`Self::revoke_key`]）。
    pub fn remove_key(&self, selector: &str) -> Result<TrustedKey, PluginError> {
        let selector = selector.trim().to_string();
        let wanted = parse_key_id(&selector).ok().map(|id| key_id_hex(&id));
        self.mutate(|registry| {
            let index = registry
                .keys
                .iter()
                .position(|key| {
                    key.key_id == selector.to_ascii_uppercase()
                        || wanted.as_deref() == Some(key.key_id.as_str())
                        || (!key.name.is_empty() && key.name == selector)
                })
                .ok_or_else(|| {
                    PluginError::UntrustedKey(format!("{selector} is not a trusted key"))
                })?;
            Ok(registry.keys.remove(index))
        })
    }

    /// 撤销某个包哈希（这一份构建被点名拒绝）。
    pub fn revoke_package(
        &self,
        package_hash: &str,
        reason: &str,
    ) -> Result<RevokedPackage, PluginError> {
        let hash = signature_message(package_hash)?;
        self.mutate(|registry| {
            if let Some(existing) = registry
                .revoked_packages
                .iter_mut()
                .find(|entry| entry.package_hash.eq_ignore_ascii_case(&hash))
            {
                if !reason.trim().is_empty() {
                    existing.reason = reason.trim().to_string();
                }
                return Ok(existing.clone());
            }
            let entry = RevokedPackage {
                package_hash: hash,
                reason: reason.trim().to_string(),
                revoked_at_ms: now_ms(),
            };
            registry.revoked_packages.push(entry.clone());
            Ok(entry)
        })
    }

    /// 该包哈希是否在撤销名单里。
    pub fn package_revoked(
        &self,
        package_hash: &str,
    ) -> Result<Option<RevokedPackage>, PluginError> {
        Ok(self
            .load()?
            .revoked_packages()
            .to_vec()
            .into_iter()
            .find(|entry| entry.package_hash.eq_ignore_ascii_case(package_hash.trim())))
    }

    /// 解析并校验包签名，返回可信级别。
    ///
    /// 规则：
    /// - 没有签名材料 → `Unverified`（是否允许启用由 `allow_unsigned` 决定）；
    /// - 签名材料不完整 / 密码学不通过 / key 不在可信库 / key 或包被撤销 → `Err`。
    pub fn verify_package(
        &self,
        manifest: &PluginManifest,
        package_hash: &str,
    ) -> Result<TrustLevel, PluginError> {
        // 一次读取可信库同时服务“包哈希撤销”与“公钥信任”两项判定：
        // 该函数在每次启用 / 每次授权复核（reconcile 周期）里都会被调用，
        // 过去分两次读盘 + 解析 JSON 纯属重复开销。
        let view = self.load()?;
        let wanted_hash = package_hash.trim();
        if let Some(entry) = view
            .revoked_packages()
            .iter()
            .find(|entry| entry.package_hash.eq_ignore_ascii_case(wanted_hash))
        {
            return Err(PluginError::RevokedPackage(entry.package_hash.clone()));
        }
        let Some(block) = manifest.signature.as_ref() else {
            return Ok(TrustLevel::Unverified);
        };
        let public_key = block.public_key.as_deref().unwrap_or("").trim();
        let signature = block.signature.as_deref().unwrap_or("").trim();
        let declared_hash = block.hash.as_deref().unwrap_or("").trim();
        if public_key.is_empty() && signature.is_empty() && declared_hash.is_empty() {
            return Ok(TrustLevel::Unverified);
        }
        if public_key.is_empty() || signature.is_empty() {
            return Err(PluginError::SignatureInvalid(
                "incomplete [signature] block: public_key and signature are required".into(),
            ));
        }
        verify_manifest_hash(manifest, package_hash)?;
        let record: PublicKeyRecord = parse_public_key(public_key)?;
        let key_id = key_id_hex(&record.key_id);
        let trusted = view
            .keys()
            .iter()
            .find(|key| key.key_id.eq_ignore_ascii_case(&key_id))
            .ok_or_else(|| PluginError::UntrustedKey(key_id.clone()))?;
        if trusted.revoked {
            return Err(PluginError::RevokedKey(key_id));
        }
        let trusted_record = parse_public_key(&trusted.public_key)?;
        if trusted_record.public_key != record.public_key {
            return Err(PluginError::SignatureInvalid(format!(
                "manifest public key does not match trusted key {key_id}"
            )));
        }
        let signature_record = parse_signature_record(signature)?;
        let message = signature_message(package_hash)?;
        verify_ed25519(&trusted_record, &signature_record, message.as_bytes())?;
        Ok(TrustLevel::Signed)
    }
}

/// 只读视图，避免调用方直接改内部结构。
#[derive(Debug, Clone, Default)]
pub struct TrustRegistryView {
    inner: TrustRegistry,
}

impl TrustRegistryView {
    fn from_inner(inner: TrustRegistry) -> Self {
        Self { inner }
    }

    pub fn keys(&self) -> &[TrustedKey] {
        &self.inner.keys
    }

    pub fn revoked_packages(&self) -> &[RevokedPackage] {
        &self.inner.revoked_packages
    }
}

/// 把 [`TrustStore`] 适配成安装层使用的 [`SignatureVerifier`]。
#[derive(Debug, Clone, Copy)]
pub struct MinisignVerifier<'a> {
    pub trust: &'a TrustStore,
}

impl<'a> MinisignVerifier<'a> {
    pub fn new(trust: &'a TrustStore) -> Self {
        Self { trust }
    }
}

impl SignatureVerifier for MinisignVerifier<'_> {
    fn verify(
        &self,
        manifest: &PluginManifest,
        package_hash: &str,
    ) -> Result<TrustLevel, PluginError> {
        self.trust.verify_package(manifest, package_hash)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_trust_store(tag: &str) -> (PathBuf, TrustStore) {
        let dir = std::env::temp_dir().join(format!("mh-trust-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = TrustStore::new(&dir);
        (dir, store)
    }

    #[test]
    fn pinned_official_key_id_matches_expected_constant() {
        let record = parse_public_key(OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY).unwrap();
        assert_eq!(key_id_hex(&record.key_id), "8304D000B4C801E9");
    }

    #[test]
    fn ensure_official_key_trusted_is_idempotent_and_preserves_revocation() {
        let (dir, trust) = temp_trust_store("official");
        assert!(trust.load().unwrap().keys().is_empty());

        trust.ensure_official_bundled_key_trusted().unwrap();
        let keys = trust.load().unwrap();
        assert_eq!(keys.keys().len(), 1);
        assert_eq!(keys.keys()[0].key_id, "8304D000B4C801E9");
        assert!(!keys.keys()[0].revoked);

        // 自定义备注不被覆盖、不重复添加。
        trust
            .add_key(OFFICIAL_BUNDLED_PLUGIN_PUBLIC_KEY, "Custom Label")
            .unwrap();
        trust.ensure_official_bundled_key_trusted().unwrap();
        let again = trust.load().unwrap();
        assert_eq!(again.keys().len(), 1);
        assert_eq!(again.keys()[0].name, "Custom Label");

        // 显式撤销后绝不静默解除撤销。
        trust.revoke_key("8304D000B4C801E9").unwrap();
        let err = trust.ensure_official_bundled_key_trusted().unwrap_err();
        assert!(matches!(err, PluginError::RevokedKey(_)), "{err:?}");
        assert!(trust.load().unwrap().keys()[0].revoked);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
