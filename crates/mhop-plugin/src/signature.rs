//! ed25519 签名验证（Phase B-1；minisign 兼容记录格式）。
//!
//! 信任模型：
//!
//! - **默认** [`UnverifiedVerifier`] 永远返回 `Unverified`，因此“Manifest 里写了
//!   `[signature]`”本身不构成可信；
//! - [`crate::trust::MinisignVerifier`] 用本地可信公钥库 + 撤销名单做真实 ed25519
//!   验证，只有验证通过才返回 `Signed`；
//! - 公钥**绝不**从 Manifest 自带的 `public_key` 取信任锚：它只用来定位“这是哪把
//!   钥匙签的”，是否可信查本地 [`crate::trust::TrustStore`]。
//!
//! ## 记录格式（minisign FORMAT.md 的二进制布局）
//!
//! ```text
//! 公钥记录 42 字节：[ "Ed" ][ 8 字节 key id ][ 32 字节公钥 ]   → base64
//! 签名记录 74 字节：[ "Ed"/"ED" ][ 8 字节 key id ][ 64 字节签名 ] → base64
//! ```
//!
//! `Ed` = 直接对消息做 ed25519；`ED` = 先做 BLAKE2b-512 预哈希（minisign 默认）。
//! 两种都接受，签名消息是**包哈希的小写十六进制 ASCII**（与 `[signature].hash` 同值），
//! 因此可以用 `minisign -Vm hash.txt` 独立复核。

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use blake2::digest::Digest;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};

use crate::error::PluginError;
use crate::manifest::PluginManifest;
use crate::store::TrustLevel;

/// Manifest 目前接受的唯一算法名。
pub const SIGNATURE_ALGORITHM: &str = "ed25519";
/// minisign 公钥记录长度。
pub const PUBLIC_KEY_RECORD_LEN: usize = 42;
/// minisign 签名记录长度。
pub const SIGNATURE_RECORD_LEN: usize = 74;
const KEY_ALGORITHM: &[u8; 2] = b"Ed";
const SIG_ALGORITHM_RAW: &[u8; 2] = b"Ed";
const SIG_ALGORITHM_PREHASHED: &[u8; 2] = b"ED";

/// 验证器返回的信任级别；`Signed` 只能由已验证签名的实现返回。
pub trait SignatureVerifier {
    fn verify(
        &self,
        manifest: &PluginManifest,
        package_hash: &str,
    ) -> Result<TrustLevel, PluginError>;
}

/// 默认行为：不做密码学验证，只把包标记为 `Unverified`。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnverifiedVerifier;

impl SignatureVerifier for UnverifiedVerifier {
    fn verify(
        &self,
        _manifest: &PluginManifest,
        _package_hash: &str,
    ) -> Result<TrustLevel, PluginError> {
        Ok(TrustLevel::Unverified)
    }
}

/// 解析出的 minisign 公钥记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKeyRecord {
    /// minisign 的 8 字节 key id（用于在可信库里查表）。
    pub key_id: [u8; 8],
    /// 32 字节 ed25519 公钥。
    pub public_key: [u8; 32],
}

/// 解析出的 minisign 签名记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureRecord {
    pub key_id: [u8; 8],
    pub signature: [u8; 64],
    /// `true` 表示 `ED`（BLAKE2b-512 预哈希）模式。
    pub prehashed: bool,
}

/// 把 8 字节 key id 渲染成 minisign 风格的 16 位大写十六进制。
pub fn key_id_hex(key_id: &[u8; 8]) -> String {
    let mut out = String::with_capacity(16);
    for byte in key_id {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// 解析 key id（接受 16 位十六进制，忽略大小写）。
pub fn parse_key_id(text: &str) -> Result<[u8; 8], PluginError> {
    let text = text.trim();
    if text.len() != 16 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::SignatureInvalid(format!(
            "invalid key id {text:?}: expected 16 hex characters"
        )));
    }
    let mut out = [0u8; 8];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|e| PluginError::SignatureInvalid(format!("invalid key id {text:?}: {e}")))?;
    }
    Ok(out)
}

fn decode_base64(text: &str) -> Result<Vec<u8>, PluginError> {
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .map_err(|e| PluginError::SignatureInvalid(format!("invalid base64 record: {e}")))
}

/// 解析 minisign 公钥记录；也接受完整的 `.pub` 文件文本（跳过注释行）。
pub fn parse_public_key(input: &str) -> Result<PublicKeyRecord, PluginError> {
    if input.trim().is_empty() {
        return Err(PluginError::SignatureInvalid("empty public key".into()));
    }
    let mut last_error = None;
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.contains(':') {
            continue;
        }
        match decode_base64(line) {
            Ok(bytes) if bytes.len() == PUBLIC_KEY_RECORD_LEN => {
                if &bytes[0..2] != KEY_ALGORITHM {
                    return Err(PluginError::SignatureInvalid(format!(
                        "unsupported public key algorithm {:?}",
                        String::from_utf8_lossy(&bytes[0..2])
                    )));
                }
                let mut key_id = [0u8; 8];
                key_id.copy_from_slice(&bytes[2..10]);
                let mut public_key = [0u8; 32];
                public_key.copy_from_slice(&bytes[10..42]);
                return Ok(PublicKeyRecord { key_id, public_key });
            }
            Ok(bytes) => {
                last_error = Some(PluginError::SignatureInvalid(format!(
                    "public key record has {} bytes; expected {PUBLIC_KEY_RECORD_LEN}",
                    bytes.len()
                )));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error
        .unwrap_or_else(|| PluginError::SignatureInvalid("no public key record found".into())))
}

/// 解析 minisign 签名记录。
pub fn parse_signature_record(input: &str) -> Result<SignatureRecord, PluginError> {
    let bytes = decode_base64(input)?;
    if bytes.len() != SIGNATURE_RECORD_LEN {
        return Err(PluginError::SignatureInvalid(format!(
            "signature record has {} bytes; expected {SIGNATURE_RECORD_LEN}",
            bytes.len()
        )));
    }
    let prehashed = if &bytes[0..2] == SIG_ALGORITHM_RAW {
        false
    } else if &bytes[0..2] == SIG_ALGORITHM_PREHASHED {
        true
    } else {
        return Err(PluginError::SignatureInvalid(format!(
            "unsupported signature algorithm {:?}",
            String::from_utf8_lossy(&bytes[0..2])
        )));
    };
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&bytes[2..10]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[10..74]);
    Ok(SignatureRecord {
        key_id,
        signature,
        prehashed,
    })
}

/// 生成 minisign 公钥记录（base64）。
pub fn encode_public_key(key_id: &[u8; 8], public_key: &[u8; 32]) -> String {
    let mut record = Vec::with_capacity(PUBLIC_KEY_RECORD_LEN);
    record.extend_from_slice(KEY_ALGORITHM);
    record.extend_from_slice(key_id);
    record.extend_from_slice(public_key);
    STANDARD.encode(record)
}

/// 生成 minisign 签名记录（base64）。
pub fn encode_signature_record(key_id: &[u8; 8], signature: &[u8; 64], prehashed: bool) -> String {
    let mut record = Vec::with_capacity(SIGNATURE_RECORD_LEN);
    record.extend_from_slice(if prehashed {
        SIG_ALGORITHM_PREHASHED
    } else {
        SIG_ALGORITHM_RAW
    });
    record.extend_from_slice(key_id);
    record.extend_from_slice(signature);
    STANDARD.encode(record)
}

/// 被签名的消息：包哈希的小写十六进制 ASCII（固定 64 字节）。
pub fn signature_message(package_hash: &str) -> Result<String, PluginError> {
    let hash = package_hash.trim().to_ascii_lowercase();
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::SignatureInvalid(format!(
            "package hash must be 64 hex characters, got {}",
            hash.len()
        )));
    }
    Ok(hash)
}

/// 校验 ed25519 签名；`ED` 模式先做 BLAKE2b-512 预哈希。
pub fn verify_ed25519(
    public_key: &PublicKeyRecord,
    signature: &SignatureRecord,
    message: &[u8],
) -> Result<(), PluginError> {
    if public_key.key_id != signature.key_id {
        return Err(PluginError::SignatureInvalid(format!(
            "signature key id {} does not match public key id {}",
            key_id_hex(&signature.key_id),
            key_id_hex(&public_key.key_id)
        )));
    }
    let key = VerifyingKey::from_bytes(&public_key.public_key)
        .map_err(|e| PluginError::SignatureInvalid(format!("invalid ed25519 public key: {e}")))?;
    let ed_signature = Ed25519Signature::from_bytes(&signature.signature);
    let verified = if signature.prehashed {
        key.verify_strict(&prehash(message), &ed_signature)
    } else {
        key.verify_strict(message, &ed_signature)
    };
    verified.map_err(|_| PluginError::SignatureInvalid("signature does not verify".into()))
}

/// 计算 `ED` 模式的消息预哈希。
pub fn prehash(message: &[u8]) -> [u8; 64] {
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(message);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}
