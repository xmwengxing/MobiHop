//! 签名升级清单 + 「健康检查失败自动回滚」（Phase E）。
//!
//! 三件事，全部离线可验证：
//! 1. **清单**：`mobihop-update.json` 描述一次发布（版本、渠道、各平台产物 url/sha256/size），
//!    并用 Ed25519 对「去掉 signature 字段的规范 JSON」签名——签名只覆盖内容，不覆盖自身；
//! 2. **校验**：验签 + 校验产物 sha256/size，任何一项不符都拒绝升级；
//! 3. **升级与回滚**：备份当前可执行文件为 `<target>.prev` → 落盘新文件 → 跑健康检查；
//!    健康检查失败则把 `.prev` 放回去（离线兜底，不依赖网络与控制面）。
//!
//! 本模块不下载任何东西：调用方给本地产物路径（离线优先），下载由发布脚本/运维决定。

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 清单格式版本（不兼容变更必须进位，旧客户端会拒绝）。
pub const UPDATE_SCHEMA: u32 = 1;

/// 默认清单文件名。
pub const UPDATE_MANIFEST_FILE: &str = "mobihop-update.json";

/// 上一版可执行文件的后缀（回滚用）。
pub const PREVIOUS_SUFFIX: &str = ".prev";

/// 健康检查默认重试次数与间隔。
const HEALTH_ATTEMPTS: u32 = 3;
const HEALTH_INTERVAL: Duration = Duration::from_millis(600);

/// 升级清单里的一个产物。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateArtifact {
    /// 目标系统：`windows` / `linux`。
    pub os: String,
    /// 目标架构：`x86_64` / `aarch64`。
    pub arch: String,
    /// 产物类型：`setup-exe` / `deb` / `appimage` / `binary`。
    pub kind: String,
    /// 下载地址（发布脚本填写；本地升级不使用）。
    pub url: String,
    /// 产物 sha256（小写十六进制）。
    pub sha256: String,
    /// 产物字节数。
    pub size: u64,
}

/// 一次发布的签名清单。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateManifest {
    /// 清单格式版本。
    pub schema: u32,
    /// 产品名。
    pub product: String,
    /// 版本号（语义化，单调递增）。
    pub version: String,
    /// 渠道：`stable` / `beta`。
    pub channel: String,
    /// 发布时间（毫秒时间戳）。
    pub released_at_ms: i64,
    /// 发布说明（纯文本）。
    pub notes: String,
    /// 允许升级的最低版本（更低版本必须先手工升级）。
    pub min_version: String,
    /// 产物列表。
    pub artifacts: Vec<UpdateArtifact>,
    /// Ed25519 签名（小写十六进制，64 字节）。签名覆盖 `signable_bytes()`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// 升级相关的错误（全部为「拒绝执行」语义，不吞掉原因）。
#[derive(Debug)]
pub enum UpdateError {
    /// JSON 解析/序列化失败。
    Json(serde_json::Error),
    /// 文件读写失败。
    Io(std::io::Error),
    /// 十六进制非法。
    Hex(String),
    /// 公钥非法。
    PublicKey,
    /// 清单缺少签名或签名不匹配。
    Signature(String),
    /// 清单格式版本不支持。
    UnsupportedSchema(u32),
    /// 没有匹配当前平台的产物。
    ArtifactNotFound {
        /// 当前系统。
        os: String,
        /// 当前架构。
        arch: String,
    },
    /// 产物哈希不符。
    HashMismatch {
        /// 清单声明值。
        expected: String,
        /// 实际计算值。
        actual: String,
    },
    /// 产物大小不符。
    SizeMismatch {
        /// 清单声明值。
        expected: u64,
        /// 实际字节数。
        actual: u64,
    },
    /// 目标文件不存在。
    MissingTarget(PathBuf),
    /// 没有可回滚的上一版。
    NoPrevious(PathBuf),
    /// 用新产物覆盖目标文件失败；`rolled_back` 表示是否已用备份恢复原文件。
    CopyFailed {
        /// 覆盖失败原因。
        detail: String,
        /// 是否已用 `.prev` 备份恢复。
        rolled_back: bool,
    },
    /// 健康检查失败；`rolled_back` 表示是否已自动回滚。
    HealthFailed {
        /// 失败原因。
        detail: String,
        /// 是否已回滚到上一版。
        rolled_back: bool,
    },
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Json(e) => write!(f, "清单 JSON 非法：{e}"),
            UpdateError::Io(e) => write!(f, "文件操作失败：{e}"),
            UpdateError::Hex(s) => write!(f, "十六进制非法：{s}"),
            UpdateError::PublicKey => write!(f, "公钥非法（需要 32 字节 Ed25519 压缩公钥）"),
            UpdateError::Signature(s) => write!(f, "签名校验失败：{s}"),
            UpdateError::UnsupportedSchema(v) => {
                write!(f, "不支持的清单版本 {v}（本机支持 {UPDATE_SCHEMA}）")
            }
            UpdateError::ArtifactNotFound { os, arch } => {
                write!(f, "清单里没有 {os}/{arch} 的产物")
            }
            UpdateError::HashMismatch { expected, actual } => {
                write!(f, "产物 sha256 不符：清单 {expected}，实际 {actual}")
            }
            UpdateError::SizeMismatch { expected, actual } => {
                write!(f, "产物大小不符：清单 {expected} 字节，实际 {actual} 字节")
            }
            UpdateError::MissingTarget(p) => write!(f, "目标文件不存在：{}", p.display()),
            UpdateError::NoPrevious(p) => {
                write!(f, "没有可回滚的上一版：{}{PREVIOUS_SUFFIX}", p.display())
            }
            UpdateError::CopyFailed {
                detail,
                rolled_back,
            } => {
                if *rolled_back {
                    write!(f, "替换可执行文件失败，已恢复上一版：{detail}")
                } else {
                    write!(f, "替换可执行文件失败，且无法恢复上一版：{detail}")
                }
            }
            UpdateError::HealthFailed {
                detail,
                rolled_back,
            } => {
                if *rolled_back {
                    write!(f, "健康检查失败，已自动回滚：{detail}")
                } else {
                    write!(f, "健康检查失败，且无法回滚：{detail}")
                }
            }
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<std::io::Error> for UpdateError {
    fn from(value: std::io::Error) -> Self {
        UpdateError::Io(value)
    }
}

impl From<serde_json::Error> for UpdateError {
    fn from(value: serde_json::Error) -> Self {
        UpdateError::Json(value)
    }
}

/// 十六进制编码（小写）。
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 十六进制解码（拒绝奇数长度与非十六进制字符）。
pub fn hex_decode(text: &str) -> Result<Vec<u8>, UpdateError> {
    let trimmed = text.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(UpdateError::Hex("长度为奇数".into()));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| UpdateError::Hex(trimmed.into()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| UpdateError::Hex(trimmed.into()))?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

/// 计算文件 sha256 与字节数。
pub fn sha256_file(path: &Path) -> Result<(String, u64), UpdateError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let size = std::io::copy(&mut file, &mut hasher)?;
    Ok((hex_encode(&hasher.finalize()), size))
}

impl UpdateManifest {
    /// 构造一个空清单（无产物、未签名）。
    pub fn new(
        product: impl Into<String>,
        version: impl Into<String>,
        channel: impl Into<String>,
    ) -> Self {
        Self {
            schema: UPDATE_SCHEMA,
            product: product.into(),
            version: version.into(),
            channel: channel.into(),
            released_at_ms: 0,
            notes: String::new(),
            min_version: "0.0.0".into(),
            artifacts: Vec::new(),
            signature: None,
        }
    }

    /// 追加一个产物。
    pub fn with_artifact(mut self, artifact: UpdateArtifact) -> Self {
        self.artifacts.push(artifact);
        self
    }

    /// 被签名的规范字节：**去掉 signature 字段**后的紧凑 JSON。
    ///
    /// `serde_json` 按结构体字段声明顺序输出，因此同一份清单在任何平台上字节一致；
    /// 签名者与校验者用同一函数，避免「字段顺序不同导致验签失败」。
    pub fn signable_bytes(&self) -> Result<Vec<u8>, UpdateError> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        Ok(serde_json::to_vec(&unsigned)?)
    }

    /// 用发布私钥签名。
    pub fn sign(&mut self, key: &IdentityKey) -> Result<(), UpdateError> {
        let sig: Signature = key.sign(&self.signable_bytes()?);
        self.signature = Some(hex_encode(&sig.to_bytes()));
        Ok(())
    }

    /// 用发布公钥验签（未签名同样视为失败）。
    pub fn verify_signature(&self, public_key: &IdentityPublicKey) -> Result<(), UpdateError> {
        let raw = self
            .signature
            .as_deref()
            .ok_or_else(|| UpdateError::Signature("清单未签名".into()))?;
        let bytes = hex_decode(raw)?;
        let array: [u8; 64] = bytes
            .try_into()
            .map_err(|_| UpdateError::Signature("签名长度不是 64 字节".into()))?;
        public_key
            .verify(&self.signable_bytes()?, &Signature::from_bytes(array))
            .map_err(|_| UpdateError::Signature("内容被改动或密钥不匹配".into()))
    }

    /// 解析清单（同时检查格式版本）。
    pub fn parse(bytes: &[u8]) -> Result<Self, UpdateError> {
        let manifest: Self = serde_json::from_slice(bytes)?;
        if manifest.schema != UPDATE_SCHEMA {
            return Err(UpdateError::UnsupportedSchema(manifest.schema));
        }
        Ok(manifest)
    }

    /// 读取清单文件。
    pub fn read(path: &Path) -> Result<Self, UpdateError> {
        Self::parse(&std::fs::read(path)?)
    }

    /// 序列化为带缩进的 JSON（便于人工 review 与 diff）。
    pub fn to_pretty_json(&self) -> Result<String, UpdateError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// 按平台挑选产物（`kind` 为空表示不限制类型）。
    pub fn select(&self, os: &str, arch: &str, kind: Option<&str>) -> Option<&UpdateArtifact> {
        self.artifacts.iter().find(|artifact| {
            artifact.os.eq_ignore_ascii_case(os)
                && artifact.arch.eq_ignore_ascii_case(arch)
                && kind
                    .map(|k| artifact.kind.eq_ignore_ascii_case(k))
                    .unwrap_or(true)
        })
    }

    /// 校验本地产物与清单一致（sha256 + size）。
    pub fn verify_artifact(
        &self,
        artifact: &UpdateArtifact,
        path: &Path,
    ) -> Result<(), UpdateError> {
        let (actual_hash, actual_size) = sha256_file(path)?;
        if actual_size != artifact.size {
            return Err(UpdateError::SizeMismatch {
                expected: artifact.size,
                actual: actual_size,
            });
        }
        if !actual_hash.eq_ignore_ascii_case(&artifact.sha256) {
            return Err(UpdateError::HashMismatch {
                expected: artifact.sha256.clone(),
                actual: actual_hash,
            });
        }
        Ok(())
    }
}

/// 升级参数。
pub struct ApplyOptions<'a> {
    /// 已解析（未验签）的清单。
    pub manifest: &'a UpdateManifest,
    /// 发布公钥（32 字节 Ed25519 压缩公钥）。
    pub public_key: [u8; 32],
    /// 清单中选定的产物。
    pub artifact: &'a UpdateArtifact,
    /// 本地产物路径。
    pub artifact_path: &'a Path,
    /// 要被替换的可执行文件。
    pub target: &'a Path,
}

/// 升级结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyReport {
    /// 已安装版本。
    pub version: String,
    /// 上一版备份路径（成功时保留，便于人工回滚）。
    pub previous: Option<PathBuf>,
    /// 健康检查的描述文本（成功时）。
    pub health: String,
}

/// 上一版备份路径：`<target>.prev`。
pub fn previous_path(target: &Path) -> PathBuf {
    // 用 OsString 追加后缀，非 UTF-8 路径不会被 display() 的有损转换破坏。
    let mut os = target.as_os_str().to_os_string();
    os.push(PREVIOUS_SUFFIX);
    PathBuf::from(os)
}

/// 执行升级：验签 → 校验产物 → 备份 → 替换 → 健康检查 → 失败自动回滚。
///
/// `health` 回调由调用方提供（CLI 里是真实 HTTP 探测，测试里是注入的假探测），
/// 返回 `Ok(())` 表示新版本健康；任何 `Err` 都会触发回滚。
pub fn apply_update<F>(options: &ApplyOptions<'_>, health: F) -> Result<ApplyReport, UpdateError>
where
    F: FnMut() -> Result<(), String>,
{
    apply_update_with(options, || Ok(()), health)
}

/// 同 [`apply_update`]，但在「新文件已落盘、健康检查尚未开始」之间插入一个钩子。
///
/// CLI 用它重启系统服务：替换二进制后必须让服务跑新版本，健康检查才有意义。
/// 钩子失败同样触发回滚（服务起不来就不是一次成功升级）。
pub fn apply_update_with<H, F>(
    options: &ApplyOptions<'_>,
    installed: H,
    mut health: F,
) -> Result<ApplyReport, UpdateError>
where
    H: FnOnce() -> Result<(), String>,
    F: FnMut() -> Result<(), String>,
{
    // 1) 验签：未签名/被改动/密钥不匹配一律拒绝，先于任何文件操作。
    let public_key =
        IdentityPublicKey::from_bytes(&options.public_key).map_err(|_| UpdateError::PublicKey)?;
    options.manifest.verify_signature(&public_key)?;

    // 2) 产物字节必须与清单一致（防中间损坏/替换）。
    options
        .manifest
        .verify_artifact(options.artifact, options.artifact_path)?;

    if !options.target.exists() {
        return Err(UpdateError::MissingTarget(options.target.to_path_buf()));
    }

    // 3) 备份当前版本。
    let previous = previous_path(options.target);
    std::fs::copy(options.target, &previous)?;

    // 4) 替换（直接覆盖内容，保留原文件权限/所有者）。
    // 覆盖失败时目标可能已被截断/写了一半：立刻用备份恢复，绝不留下损坏的可执行文件。
    if let Err(error) = std::fs::copy(options.artifact_path, options.target) {
        let restored = std::fs::copy(&previous, options.target).is_ok();
        return Err(UpdateError::CopyFailed {
            detail: error.to_string(),
            rolled_back: restored,
        });
    }

    // 4b) 装好之后的钩子（重启服务）：失败即回滚，不进入健康检查。
    if let Err(detail) = installed() {
        let rolled_back = std::fs::copy(&previous, options.target).is_ok();
        return Err(UpdateError::HealthFailed {
            detail: format!("升级后重启服务失败：{detail}"),
            rolled_back,
        });
    }

    // 5) 健康检查（带重试）：失败则回滚，回滚失败如实报告。
    let mut last_error = String::new();
    for attempt in 0..HEALTH_ATTEMPTS {
        match health() {
            Ok(()) => {
                return Ok(ApplyReport {
                    version: options.manifest.version.clone(),
                    previous: Some(previous),
                    health: format!("健康检查通过（第 {} 次尝试）", attempt + 1),
                });
            }
            Err(error) => {
                last_error = error;
                if attempt + 1 < HEALTH_ATTEMPTS {
                    std::thread::sleep(HEALTH_INTERVAL);
                }
            }
        }
    }

    let rolled_back = std::fs::copy(&previous, options.target).is_ok();
    Err(UpdateError::HealthFailed {
        detail: last_error,
        rolled_back,
    })
}

/// 手工回滚：把 `<target>.prev` 放回 `<target>`（保留 `.prev` 以便再次回滚）。
pub fn rollback(target: &Path) -> Result<PathBuf, UpdateError> {
    let previous = previous_path(target);
    if !previous.exists() {
        return Err(UpdateError::NoPrevious(target.to_path_buf()));
    }
    std::fs::copy(&previous, target)?;
    Ok(previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_for(path: &Path) -> (UpdateManifest, IdentityKey, UpdateArtifact) {
        let (sha256, size) = sha256_file(path).expect("hash");
        let artifact = UpdateArtifact {
            os: "windows".into(),
            arch: "x86_64".into(),
            kind: "binary".into(),
            url: "file:///tmp/mobihop.exe".into(),
            sha256,
            size,
        };
        let key = IdentityKey::generate();
        let mut manifest =
            UpdateManifest::new("MobiHop", "0.2.0", "stable").with_artifact(artifact.clone());
        manifest.sign(&key).expect("sign");
        (manifest, key, artifact)
    }

    #[test]
    fn signature_roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().expect("tmp");
        let artifact_path = dir.path().join("artifact.bin");
        std::fs::write(&artifact_path, b"new-binary").expect("write");
        let (mut manifest, key, _) = manifest_for(&artifact_path);
        let public = key.public();
        manifest.verify_signature(&public).expect("验签通过");

        // 改版本号 → 签名不匹配
        manifest.version = "9.9.9".into();
        assert!(matches!(
            manifest.verify_signature(&public),
            Err(UpdateError::Signature(_))
        ));

        // 换公钥 → 签名不匹配
        let mut clean = manifest_for(&artifact_path).0;
        let other = IdentityKey::generate().public();
        assert!(matches!(
            clean.verify_signature(&other),
            Err(UpdateError::Signature(_))
        ));

        // 去掉 signature → 拒绝
        clean.signature = None;
        assert!(matches!(
            clean.verify_signature(&public),
            Err(UpdateError::Signature(_))
        ));
    }

    #[test]
    fn artifact_hash_and_size_are_enforced() {
        let dir = tempfile::tempdir().expect("tmp");
        let artifact_path = dir.path().join("artifact.bin");
        std::fs::write(&artifact_path, b"payload").expect("write");
        let (manifest, _key, mut artifact) = manifest_for(&artifact_path);
        manifest
            .verify_artifact(&artifact, &artifact_path)
            .expect("校验通过");

        std::fs::write(&artifact_path, b"payloaD").expect("rewrite");
        assert!(matches!(
            manifest.verify_artifact(&artifact, &artifact_path),
            Err(UpdateError::HashMismatch { .. })
        ));

        artifact.size += 1;
        assert!(matches!(
            manifest.verify_artifact(&artifact, &artifact_path),
            Err(UpdateError::SizeMismatch { .. })
        ));
    }

    #[test]
    fn select_matches_platform_and_kind() {
        let manifest = UpdateManifest::new("MobiHop", "0.2.0", "stable")
            .with_artifact(UpdateArtifact {
                os: "windows".into(),
                arch: "x86_64".into(),
                kind: "setup-exe".into(),
                url: String::new(),
                sha256: String::new(),
                size: 0,
            })
            .with_artifact(UpdateArtifact {
                os: "linux".into(),
                arch: "x86_64".into(),
                kind: "deb".into(),
                url: String::new(),
                sha256: String::new(),
                size: 0,
            });
        assert_eq!(
            manifest
                .select("windows", "x86_64", None)
                .map(|a| a.kind.as_str()),
            Some("setup-exe")
        );
        assert_eq!(
            manifest
                .select("linux", "x86_64", Some("deb"))
                .map(|a| a.kind.as_str()),
            Some("deb")
        );
        assert!(manifest.select("macos", "arm64", None).is_none());
    }

    #[test]
    fn unsupported_schema_is_rejected() {
        let manifest = UpdateManifest::new("MobiHop", "0.2.0", "stable");
        let mut value = serde_json::to_value(&manifest).expect("json");
        value["schema"] = serde_json::json!(99);
        let bytes = serde_json::to_vec(&value).expect("bytes");
        assert!(matches!(
            UpdateManifest::parse(&bytes),
            Err(UpdateError::UnsupportedSchema(99))
        ));
    }

    #[test]
    fn apply_success_keeps_previous_copy() {
        let dir = tempfile::tempdir().expect("tmp");
        let target = dir.path().join("mobihop.exe");
        std::fs::write(&target, b"old-binary").expect("old");
        let artifact_path = dir.path().join("new.bin");
        std::fs::write(&artifact_path, b"new-binary").expect("new");
        let (manifest, key, artifact) = manifest_for(&artifact_path);

        let report = apply_update(
            &ApplyOptions {
                manifest: &manifest,
                public_key: key.public().to_bytes(),
                artifact: &artifact,
                artifact_path: &artifact_path,
                target: &target,
            },
            || Ok(()),
        )
        .expect("升级成功");

        assert_eq!(report.version, "0.2.0");
        assert_eq!(std::fs::read(&target).expect("read"), b"new-binary");
        let previous = previous_path(&target);
        assert_eq!(std::fs::read(&previous).expect("read prev"), b"old-binary");
    }

    #[test]
    fn failed_health_check_rolls_back_automatically() {
        let dir = tempfile::tempdir().expect("tmp");
        let target = dir.path().join("mobihop.exe");
        std::fs::write(&target, b"old-binary").expect("old");
        let artifact_path = dir.path().join("new.bin");
        std::fs::write(&artifact_path, b"broken-binary").expect("new");
        let (manifest, key, artifact) = manifest_for(&artifact_path);

        let error = apply_update(
            &ApplyOptions {
                manifest: &manifest,
                public_key: key.public().to_bytes(),
                artifact: &artifact,
                artifact_path: &artifact_path,
                target: &target,
            },
            || Err("本机控制 API 不可达".to_string()),
        )
        .expect_err("应当失败");

        match error {
            UpdateError::HealthFailed {
                rolled_back,
                detail,
            } => {
                assert!(rolled_back, "必须回滚");
                assert!(detail.contains("不可达"));
            }
            other => panic!("错误类型不对：{other}"),
        }
        assert_eq!(std::fs::read(&target).expect("read"), b"old-binary");
    }

    #[test]
    fn unsigned_manifest_is_rejected_before_any_write() {
        let dir = tempfile::tempdir().expect("tmp");
        let target = dir.path().join("mobihop.exe");
        std::fs::write(&target, b"old-binary").expect("old");
        let artifact_path = dir.path().join("new.bin");
        std::fs::write(&artifact_path, b"new-binary").expect("new");
        let (mut manifest, key, artifact) = manifest_for(&artifact_path);
        manifest.signature = None;

        assert!(matches!(
            apply_update(
                &ApplyOptions {
                    manifest: &manifest,
                    public_key: key.public().to_bytes(),
                    artifact: &artifact,
                    artifact_path: &artifact_path,
                    target: &target,
                },
                || Ok(()),
            ),
            Err(UpdateError::Signature(_))
        ));
        assert_eq!(std::fs::read(&target).expect("read"), b"old-binary");
        assert!(!previous_path(&target).exists(), "拒绝时不应产生备份");
    }

    #[test]
    fn overwrite_failure_is_reported_without_leaving_target_corrupted() {
        let dir = tempfile::tempdir().expect("tmp");
        let target = dir.path().join("mobihop.exe");
        std::fs::write(&target, b"old-binary").expect("old");
        let artifact_path = dir.path().join("new.bin");
        std::fs::write(&artifact_path, b"new-binary").expect("new");
        let (manifest, key, artifact) = manifest_for(&artifact_path);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o444))
                .expect("chmod");
            // root 无视只读权限，无法在本环境模拟覆盖失败 → 跳过。
            if std::fs::OpenOptions::new()
                .write(true)
                .open(&target)
                .is_ok()
            {
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644));
                return;
            }
        }
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(&target).expect("meta").permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(&target, perms).expect("readonly");
        }

        let error = apply_update(
            &ApplyOptions {
                manifest: &manifest,
                public_key: key.public().to_bytes(),
                artifact: &artifact,
                artifact_path: &artifact_path,
                target: &target,
            },
            || Ok(()),
        )
        .expect_err("只读目标不可覆盖，必须报错");
        match error {
            UpdateError::CopyFailed { rolled_back, .. } => {
                assert!(!rolled_back, "只读目标无法回滚覆盖");
            }
            other => panic!("错误类型不对：{other}"),
        }
        assert_eq!(
            std::fs::read(&target).expect("read"),
            b"old-binary",
            "覆盖失败后目标必须保持原内容"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644));
        }
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(&target).expect("meta").permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&target, perms);
        }
    }

    #[test]
    fn manual_rollback_requires_previous_copy() {
        let dir = tempfile::tempdir().expect("tmp");
        let target = dir.path().join("mobihop.exe");
        std::fs::write(&target, b"current").expect("current");
        assert!(matches!(rollback(&target), Err(UpdateError::NoPrevious(_))));

        std::fs::write(previous_path(&target), b"previous").expect("prev");
        rollback(&target).expect("回滚成功");
        assert_eq!(std::fs::read(&target).expect("read"), b"previous");
    }
}
