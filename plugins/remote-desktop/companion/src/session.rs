//! RD2 会话安全原语：邀请串、一次性 Token、每会话证书与 SPKI Pin、控制面消息。
//!
//! 遵循威胁模型 `安全边界说明` §5 安全不变量：
//! - 128-bit 随机一次性 token，常量时间比较，3 次错误锁定；
//! - 有效期**从首次成功连接起算**（连接前不过期），默认 10 分钟，可配 5/10/30/60 分钟或不过期；
//! - 每会话自签证书 + SPKI SHA-256 pin（不依赖公共 CA，不匹配立即断开）；
//! - `Invite` / `TokenGate` 的 `Debug` 实现绝不输出明文 token；Drop 时 `Zeroize`。

use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring as rustls_ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::input::InputEvent;

pub const INVITE_PREFIX: &str = "mrd1.";
pub const ALPN_MRD1: &[u8] = b"mrd/1";
/// RD14：同网直连默认固定端口（与 MobiHop Mesh 虚拟 IP 配合使用）。
pub const DEFAULT_DIRECT_PORT: u16 = 47900;
/// 默认协助码有效期：10 分钟（从**首次成功连接**起算）。
pub const DEFAULT_TTL_MS: u64 = 10 * 60 * 1000;
/// 可选的协助码有效期档位（秒）：5 / 10 / 30 / 60 分钟。
pub const INVITE_TTL_TIER_SECONDS: [u64; 4] = [300, 600, 1800, 3600];
/// 「不过期」哨兵值（`inviteTtlSeconds = 0`）。
pub const INVITE_TTL_NEVER_SECONDS: u64 = 0;
/// 协助码在首次成功连接之前**不过期**，因此邀请串里不再携带生成时刻的绝对截止时间。
pub const INVITE_EXP_NEVER: u64 = u64::MAX;
pub const MAX_AUTH_FAILURES: u32 = 3;
pub const MAX_PASSWORD_FAILURES: u32 = 5;
pub const PASSWORD_LOCKOUT_MS: u64 = 60_000;
/// 控制流单条消息上限（256 KiB，兼容 48 KiB base64 文件分块与 128 KiB 剪贴板文本）。
pub const MAX_CONTROL_MSG_BYTES: usize = 1024 * 1024;

/// RD20：认证模式 —— 并列的三种入网方式。
///
/// - `Legacy`：握手**未声明**模式 → 完全沿用历史逻辑（有 `password` 走设备访问密码，
///   否则走一次性协助码 token）；旧 Viewer 不带新字段时行为逐字节不变。
/// - `AccessPassword`：设备独立访问密码（RD14，`PasswordGate`）。
/// - `DeviceAccount`：被控端操作系统账号/密码（RD20，`DeviceAccountGate`）。
/// - `MeshTrusted`：组网互信直控（RD21）——不带凭据，凭「走组网虚拟 IP 且源地址在
///   被控端信任集内」放行；信任集与开关由被控端维护并可热更新。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Legacy,
    AccessPassword,
    DeviceAccount,
    MeshTrusted,
}

impl AuthMode {
    /// 解析握手里声明的 `auth_mode`；非法值返回 `None`（由调用方回 `unsupported_auth_mode`）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "access_password" => Some(Self::AccessPassword),
            "device_account" => Some(Self::DeviceAccount),
            "mesh_trusted" => Some(Self::MeshTrusted),
            _ => None,
        }
    }

    /// 对外可读的模式名（只用于本机状态与文档，绝不携带账号信息）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::AccessPassword => "access_password",
            Self::DeviceAccount => "device_account",
            Self::MeshTrusted => "mesh_trusted",
        }
    }
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 把「协助码有效期（秒）」参数解析成毫秒有效期。
///
/// - `Ok(None)` = 不过期（`seconds == 0`）；
/// - `Ok(Some(ms))` = 从**首次成功连接**起算的有效期；
/// - 其它取值一律非法（只允许 5 / 10 / 30 / 60 分钟四档），返回可直接回给调用方的错误文案。
pub fn parse_invite_ttl_ms(seconds: u64) -> Result<Option<u64>, String> {
    if seconds == INVITE_TTL_NEVER_SECONDS {
        return Ok(None);
    }
    if INVITE_TTL_TIER_SECONDS.contains(&seconds) {
        return Ok(Some(seconds * 1000));
    }
    let tiers = INVITE_TTL_TIER_SECONDS
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "inviteTtlSeconds must be one of: 0 (never expire), {tiers} (5/10/30/60 minutes)"
    ))
}

/// 生成 128-bit URL-safe base64 随机串（22 字符，OS CSPRNG）。
pub fn random_token_128() -> String {
    let mut raw = [0u8; 16];
    SystemRandom::new()
        .fill(&mut raw)
        .expect("OS CSPRNG unavailable");
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    raw.zeroize();
    encoded
}

/// 生成易读的 8 位设备独立访问密码（排除易混淆的 0/O/1/I/l，OS CSPRNG）。
pub fn generate_readable_password() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz";
    let mut raw = [0u8; 8];
    SystemRandom::new()
        .fill(&mut raw)
        .expect("OS CSPRNG unavailable");
    let out: String = raw
        .iter()
        .map(|&b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect();
    raw.zeroize();
    out
}

/// 常量时间字节比较（长度不同也返回 false）。
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

/// 邀请串载荷（`插件架构说明` §3.4）。
#[derive(Clone, Serialize, Deserialize)]
pub struct Invite {
    pub v: u8,
    pub node: String,
    pub vip: String,
    pub port: u16,
    pub token: String,
    /// `sha256:<64 hex>`，绑定 Host 每会话证书的 SPKI。
    pub fp: String,
    pub perm: Vec<String>,
    /// 绝对截止时间（epoch ms）。
    ///
    /// 新版协助码在**首次成功连接之前不过期**，因此这里恒为 `INVITE_EXP_NEVER`；
    /// 保留字段是为了兼容旧版邀请串（老串仍带真实的绝对截止时间）。
    pub exp: u64,
    /// 协助码有效期（秒），从**首次成功连接**起算；`0` = 不过期。
    ///
    /// 仅作信息与兼容用：真正的裁决由 Host 侧的 `TokenGate` 做。
    #[serde(default)]
    pub ttl_secs: u64,
    /// 可选传输提示：`"quic"`（默认）或 `"tcp"`。
    #[serde(default = "default_transport")]
    pub transport: String,
}

fn default_transport() -> String {
    "quic".to_string()
}

fn default_true() -> bool {
    true
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("v", &self.v)
            .field("node", &self.node)
            .field("vip", &self.vip)
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .field("fp", &self.fp)
            .field("perm", &self.perm)
            .field("exp", &self.exp)
            .field("ttl_secs", &self.ttl_secs)
            .field("transport", &self.transport)
            .finish()
    }
}

impl Drop for Invite {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteError {
    BadPrefix,
    BadBase64,
    BadJson,
    UnsupportedVersion(u8),
    InvalidField(&'static str),
    Expired,
}

impl fmt::Display for InviteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InviteError::BadPrefix => write!(f, "invite must start with '{INVITE_PREFIX}'"),
            InviteError::BadBase64 => write!(f, "invite payload is not valid base64url"),
            InviteError::BadJson => write!(f, "invite payload is not valid JSON"),
            InviteError::UnsupportedVersion(v) => write!(f, "unsupported invite version {v}"),
            InviteError::InvalidField(name) => write!(f, "invalid invite field: {name}"),
            InviteError::Expired => write!(f, "invite has expired"),
        }
    }
}

impl std::error::Error for InviteError {}

impl Invite {
    pub fn encode(&self) -> Result<String, InviteError> {
        let json = serde_json::to_vec(self).map_err(|_| InviteError::BadJson)?;
        Ok(format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// 解析并校验邀请串（不回显原始输入）。
    pub fn decode(raw: &str) -> Result<Self, InviteError> {
        let trimmed = raw.trim();
        let body = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or(InviteError::BadPrefix)?;
        if body.is_empty() || body.len() > 8192 {
            return Err(InviteError::InvalidField("length"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| InviteError::BadBase64)?;
        let invite: Invite = serde_json::from_slice(&bytes).map_err(|_| InviteError::BadJson)?;
        if invite.v != 1 {
            return Err(InviteError::UnsupportedVersion(invite.v));
        }
        if invite.vip.trim().is_empty() || invite.port == 0 {
            return Err(InviteError::InvalidField("vip/port"));
        }
        if invite.token.len() < 16 {
            return Err(InviteError::InvalidField("token"));
        }
        if parse_spki_pin(&invite.fp).is_none() {
            return Err(InviteError::InvalidField("fp"));
        }
        if invite.exp == 0 {
            return Err(InviteError::InvalidField("exp"));
        }
        Ok(invite)
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.exp
    }

    /// 协助码有效期（毫秒），从**首次成功连接**起算；`0` = 不过期。
    pub fn ttl_ms(&self) -> u64 {
        self.ttl_secs.saturating_mul(1000)
    }

    pub fn allow_control(&self) -> bool {
        self.perm.iter().any(|p| p == "control")
    }
}

/// 解析 `sha256:<64 hex>` 为 32 字节摘要。
pub fn parse_spki_pin(fp: &str) -> Option<[u8; 32]> {
    let hex = fp.strip_prefix("sha256:")?;
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

pub fn format_spki_pin(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in digest {
        use fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// 从 X.509 DER 证书中提取 SubjectPublicKeyInfo（SPKI）的原始 DER 切片并计算 SHA-256。
///
/// X.509 Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?, serialNumber,
/// signature, issuer, validity, subject, subjectPublicKeyInfo, ... }, ... }。
pub fn cert_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let (_, cert_body) = der_tlv(cert_der, 0x30)?;
    let (_, tbs_body) = der_tlv(cert_body, 0x30)?;
    let mut rest = tbs_body;
    // 可选 [0] EXPLICIT version
    if rest.first().copied() == Some(0xA0) {
        let (_, _, after) = der_next(rest)?;
        rest = after;
    }
    // 跳过 serialNumber, signature, issuer, validity, subject 共 5 个字段
    for _ in 0..5 {
        let (_, _, after) = der_next(rest)?;
        rest = after;
    }
    // 第 6 个字段即 SubjectPublicKeyInfo（完整 TLV）
    let (tag, spki_tlv, _) = der_next(rest)?;
    if tag != 0x30 {
        return None;
    }
    let digest = Sha256::digest(spki_tlv);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

fn der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (tag, full, _) = der_next(input)?;
    if tag != expected_tag {
        return None;
    }
    let hdr_len = der_header_len(input)?;
    Some((full, &full[hdr_len..]))
}

fn der_header_len(input: &[u8]) -> Option<usize> {
    let b = *input.get(1)?;
    if b & 0x80 == 0 {
        Some(2)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        Some(2 + n)
    }
}

fn der_next(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let b = *input.get(1)?;
    let (hdr, len) = if b & 0x80 == 0 {
        (2usize, b as usize)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &byte in &input[2..2 + n] {
            len = (len << 8) | byte as usize;
        }
        (2 + n, len)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[end..]))
}

/// 每会话自签证书（仅存在内存中）。
pub struct EphemeralCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: Vec<u8>,
    pub spki_sha256: [u8; 32],
    pub fp: String,
}

impl Drop for EphemeralCert {
    fn drop(&mut self) {
        self.key_der.zeroize();
    }
}

/// 常驻直连 Host 身份证书的默认落盘路径（统一优先 MRD_DATA_DIR，保证锁屏切 SYSTEM 代理指纹不变）。
pub fn default_identity_path() -> PathBuf {
    if let Some(dir) = crate::companion_data_dir() {
        return dir.join("host-identity.json");
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("TEMP").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("MobiHop")
        .join("remote-desktop")
        .join("host-identity.json")
}

impl EphemeralCert {
    /// 由已有的 DER 证书与私钥恢复（用于持久化宿主身份，避免每次重启指纹变化）。
    pub fn from_der(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<Self, String> {
        let cert_der = CertificateDer::from(cert_der);
        let spki_sha256 =
            cert_spki_sha256(cert_der.as_ref()).ok_or("failed to parse persisted cert SPKI")?;
        let fp = format_spki_pin(&spki_sha256);
        Ok(Self {
            cert_der,
            key_der,
            spki_sha256,
            fp,
        })
    }

    /// 加载持久化身份证书；不存在或损坏时生成新的并原子落盘。
    pub fn load_or_generate(path: &Path) -> Result<Self, String> {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(value) = serde_json::from_str::<Value>(&text) {
                let cert_b64 = value.get("cert").and_then(Value::as_str).unwrap_or("");
                let key_b64 = value.get("key").and_then(Value::as_str).unwrap_or("");
                if let (Ok(cert), Ok(mut key)) =
                    (STANDARD.decode(cert_b64), STANDARD.decode(key_b64))
                {
                    if !cert.is_empty() && !key.is_empty() {
                        match Self::from_der(cert, key.clone()) {
                            Ok(identity) => {
                                key.zeroize();
                                return Ok(identity);
                            }
                            Err(_) => key.zeroize(),
                        }
                    }
                }
            }
        }
        let fresh = Self::generate()?;
        fresh.save(path)?;
        Ok(fresh)
    }

    /// 保存身份证书（先写临时文件再原子重命名；Unix 上权限 0600）。
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create identity dir failed: {e}"))?;
        }
        let payload = serde_json::json!({
            "cert": STANDARD.encode(self.cert_der.as_ref()),
            "key": STANDARD.encode(&self.key_der),
        });
        let tmp = path.with_extension(format!(
            "json.tmp-{}-{}",
            std::process::id(),
            random_token_128().chars().take(8).collect::<String>()
        ));
        let body = zeroize::Zeroizing::new(
            serde_json::to_string(&payload).map_err(|e| format!("serialize identity: {e}"))?,
        );
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| format!("write identity failed: {e}"))?;
            f.write_all(body.as_bytes())
                .map_err(|e| format!("write identity failed: {e}"))?;
            let _ = f.sync_all();
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&tmp, body.as_bytes())
                .map_err(|e| format!("write identity failed: {e}"))?;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("save identity failed: {e}"));
        }
        Ok(())
    }

    pub fn generate() -> Result<Self, String> {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("generate session key: {e}"))?;
        let mut params = rcgen::CertificateParams::new(vec!["mobihop-rd.local".to_string()])
            .map_err(|e| format!("cert params: {e}"))?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("self_signed: {e}"))?;
        let cert_der = cert.der().clone();
        let spki_sha256 =
            cert_spki_sha256(cert_der.as_ref()).ok_or("failed to parse generated cert SPKI")?;
        let fp = format_spki_pin(&spki_sha256);
        let key_der = key_pair.serialize_der();
        Ok(Self {
            cert_der,
            key_der,
            spki_sha256,
            fp,
        })
    }

    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

/// 严格 SPKI Pin 校验器：只信任 SPKI SHA-256 精确匹配目标指纹的证书，不依赖系统 CA。
#[derive(Debug)]
pub struct SpkiPinVerifier {
    expected_spki: [u8; 32],
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl SpkiPinVerifier {
    #[allow(deprecated)]
    pub fn new(expected_spki: [u8; 32]) -> Arc<Self> {
        let provider = rustls_ring::default_provider();
        Arc::new(Self {
            expected_spki,
            supported: provider.signature_verification_algorithms,
        })
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = cert_spki_sha256(end_entity.as_ref())
            .ok_or_else(|| TlsError::General("server certificate SPKI parse failed".into()))?;
        if !bool::from(actual.ct_eq(&self.expected_spki)) {
            return Err(TlsError::General("server SPKI pin mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// 捕获对端 TLS 证书 SPKI SHA-256 指纹的共享槽位。
pub type CapturedSpki = Arc<std::sync::Mutex<Option<[u8; 32]>>>;

/// RD14 同网直连 TOFU 证书校验器：验证 TLS 1.3 握手签名并捕获对端 SPKI SHA-256 指纹，
/// 配合设备访问密码认证完成同网直连（无预共享邀请串场景）。
#[derive(Debug)]
pub struct TofuCertVerifier {
    captured_spki: CapturedSpki,
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl TofuCertVerifier {
    #[allow(deprecated)]
    pub fn new() -> (Arc<Self>, CapturedSpki) {
        let provider = rustls_ring::default_provider();
        let captured = Arc::new(std::sync::Mutex::new(None));
        (
            Arc::new(Self {
                captured_spki: captured.clone(),
                supported: provider.signature_verification_algorithms,
            }),
            captured,
        )
    }
}

impl ServerCertVerifier for TofuCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = cert_spki_sha256(end_entity.as_ref())
            .ok_or_else(|| TlsError::General("server certificate SPKI parse failed".into()))?;
        *self.captured_spki.lock().unwrap() = Some(actual);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// RD14 设备独立访问密码闸门（仅存加盐 SHA-256 哈希，常量时间比对，5 次错误锁定 60 秒，可跨次重连）。
pub struct PasswordGate {
    salt: [u8; 16],
    hash: [u8; 32],
    failures: u32,
    locked_until_ms: u64,
}

impl Drop for PasswordGate {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.hash.zeroize();
    }
}

impl PasswordGate {
    pub fn new(password: &str) -> Result<Self, String> {
        let trimmed = password.trim();
        if trimmed.len() < 4 || trimmed.len() > 64 {
            return Err("access password must be between 4 and 64 characters".into());
        }
        let mut salt = [0u8; 16];
        SystemRandom::new()
            .fill(&mut salt)
            .expect("OS CSPRNG unavailable");
        let hash = Self::derive(&salt, trimmed);
        Ok(Self {
            salt,
            hash,
            failures: 0,
            locked_until_ms: 0,
        })
    }

    fn derive(salt: &[u8; 16], password: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"mrd-pw-v1:");
        h.update(salt);
        h.update(password.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&h.finalize());
        out
    }

    pub fn verify(&mut self, candidate: &str, now_ms: u64) -> AuthDecision {
        if now_ms < self.locked_until_ms {
            return AuthDecision::LockedOut;
        }
        if self.locked_until_ms > 0 && now_ms >= self.locked_until_ms {
            self.failures = 0;
            self.locked_until_ms = 0;
        }
        let cand_hash = Self::derive(&self.salt, candidate.trim());
        if bool::from(cand_hash.ct_eq(&self.hash)) {
            self.failures = 0;
            self.locked_until_ms = 0;
            AuthDecision::Accepted
        } else {
            self.failures += 1;
            if self.failures >= MAX_PASSWORD_FAILURES {
                self.locked_until_ms = now_ms.saturating_add(PASSWORD_LOCKOUT_MS);
                AuthDecision::LockedOut
            } else {
                AuthDecision::InvalidToken
            }
        }
    }
}

/// Host 侧一次性 Token 闸门（防重放、防暴力猜测、按首次连接起算失效）。
///
/// 有效期语义：**协助码在第一次被成功用于建链之前不过期**；一旦成功用过，
/// 有效期从那一刻起算（`ttl_ms`），到期即失效；`ttl_ms = None` 表示永不过期。
/// Phase 3：只保留令牌的 SHA-256 摘要（不保留明文），已消费后仍可校验候选是否正确，
/// 以便 `allow_multi_view` 下用同一邀请链接接入只读观摩端时能区分「正确令牌的重放」
/// 与「错误令牌」。
pub struct TokenGate {
    token_hash: [u8; 32],
    /// 从**首次成功使用**起算的有效期（毫秒）；`None` = 不过期。
    ttl_ms: Option<u64>,
    /// 首次成功使用的时刻（epoch ms）；`None` = 尚未被使用过。
    first_used_ms: Option<u64>,
    consumed: bool,
    failures: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    Accepted,
    AlreadyUsed,
    Expired,
    LockedOut,
    InvalidToken,
}

impl AuthDecision {
    pub fn code(self) -> &'static str {
        match self {
            AuthDecision::Accepted => "ok",
            AuthDecision::AlreadyUsed => "token_already_used",
            AuthDecision::Expired => "token_expired",
            AuthDecision::LockedOut => "auth_locked_out",
            AuthDecision::InvalidToken => "invalid_token",
        }
    }
}

impl TokenGate {
    pub fn new(mut token: String, ttl_ms: Option<u64>) -> Self {
        let digest = Sha256::digest(token.trim().as_bytes());
        let mut token_hash = [0u8; 32];
        token_hash.copy_from_slice(&digest);
        token.zeroize();
        Self {
            token_hash,
            ttl_ms,
            first_used_ms: None,
            consumed: false,
            failures: 0,
        }
    }

    fn matches(&self, candidate: &str) -> bool {
        let digest = Sha256::digest(candidate.trim().as_bytes());
        bool::from(self.token_hash.as_slice().ct_eq(digest.as_slice()))
    }

    pub fn verify(&mut self, candidate: &str, now_ms: u64) -> AuthDecision {
        // 过期检查优先于已消费检查：过期邀请即使令牌正确也不得给出 AlreadyUsed。
        if self.is_expired(now_ms) {
            return AuthDecision::Expired;
        }
        if self.consumed {
            return if self.matches(candidate) {
                AuthDecision::AlreadyUsed
            } else {
                AuthDecision::InvalidToken
            };
        }
        if self.failures >= MAX_AUTH_FAILURES {
            return AuthDecision::LockedOut;
        }
        if self.matches(candidate) {
            self.consumed = true;
            self.first_used_ms = Some(now_ms);
            AuthDecision::Accepted
        } else {
            self.failures += 1;
            if self.failures >= MAX_AUTH_FAILURES {
                AuthDecision::LockedOut
            } else {
                AuthDecision::InvalidToken
            }
        }
    }

    pub fn is_locked(&self) -> bool {
        self.failures >= MAX_AUTH_FAILURES
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed
    }

    /// 首次成功使用的时刻（epoch ms）；`None` = 尚未被使用过。
    pub fn first_used_ms(&self) -> Option<u64> {
        self.first_used_ms
    }

    /// 会话截止时刻（epoch ms）：首次成功使用 + 有效期；`None` = 尚未起算或不过期。
    pub fn deadline_ms(&self) -> Option<u64> {
        match (self.ttl_ms, self.first_used_ms) {
            (Some(ttl), Some(first)) => Some(first.saturating_add(ttl)),
            _ => None,
        }
    }

    /// 协助码在**首次成功连接之前不过期**（有效期从首次连接起算）。
    pub fn is_expired(&self, now_ms: u64) -> bool {
        match self.deadline_ms() {
            Some(deadline) => now_ms >= deadline,
            None => false,
        }
    }
}

/// RD8：系统电源与会话操作类型（默认禁止，需 Host 显式授权）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemActionKind {
    Lock,
    Logoff,
    Restart,
    Shutdown,
}

impl SystemActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Logoff => "logoff",
            Self::Restart => "restart",
            Self::Shutdown => "shutdown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "lock" => Some(Self::Lock),
            "logoff" => Some(Self::Logoff),
            "restart" | "reboot" => Some(Self::Restart),
            "shutdown" | "poweroff" => Some(Self::Shutdown),
            _ => None,
        }
    }
}

/// 显示器摘要（经控制流同步给 Viewer「显示」菜单）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayDescriptor {
    pub index: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
    /// Phase 4：该显示器是否处于 HDR 模式（Windows `IDXGIOutput6` 探测结果）；
    /// 缺失（旧端）默认为 false。仅 Host 侧据此决定是否声明 p010 透传。
    #[serde(default)]
    pub hdr: bool,
}

/// 可靠控制流消息（长度前缀 JSON）。
/// Phase D：单个视频编码器/解码器的能力声明（双端真编码 + 样帧解码 + 授权 + 收益门禁）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecCapability {
    /// 编码名：`h264`（必选兼容底线）/ `hevc` / `av1`。
    pub codec: String,
    /// 规范 profile（如 `high` / `main` / `main10`）。
    #[serde(default)]
    pub profile: String,
    /// 等级（如 `5.1` / `5.2`）。
    #[serde(default)]
    pub level: String,
    /// 支持的输入/输出像素格式（如 `["nv12"]` 或 `["nv12", "yuv444"]`）。
    #[serde(default)]
    pub pixel_formats: Vec<String>,
    pub max_width: u32,
    pub max_height: u32,
    pub max_fps: u32,
    /// 是否经本机硬件实测通过（非仅启动枚举）。
    #[serde(default)]
    pub hardware_verified: bool,
    /// 是否经样帧真解码验证通过。
    #[serde(default)]
    pub sample_decoded: bool,
    /// 授权与再分发合规是否确认。
    #[serde(default)]
    pub license_ok: bool,
    /// 相对 H.264 同质量的实测带宽节省百分比（Phase D 门槛 ≥ 20%）。
    #[serde(default)]
    pub bandwidth_saving_pct: u8,
}

/// Phase D：扩展握手协商载荷（全部可选，旧端忽略并沿用 H.264 4:2:0 + 可靠流）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiationCaps {
    /// 扩展协商版本（2 = Phase D 能力协商）。
    pub version: u8,
    /// 本端支持的编码能力清单（按偏好排序，必含 `h264` 底线）。
    #[serde(default)]
    pub codecs: Vec<CodecCapability>,
    /// 单帧/单包最大载荷上限（字节）。
    pub max_payload_bytes: u32,
    /// 支持的传输视频模式（如 `["uni_stream", "per_frame_stream", "datagram"]`）。
    #[serde(default)]
    pub transport_modes: Vec<String>,
    /// 协商代次（每次换码或重协商单调递增，防旧确认串代）。
    #[serde(default)]
    pub generation: u64,
    /// Phase 2：是否支持客户端本地 OS 硬件光标渲染（双端均支持时，Host 停止把光标烘烤进视频流，
    /// 仅在形状/显隐变更时推送 `ControlMsg::CursorShape`，本地光标延迟 <5ms）。
    #[serde(default)]
    pub client_cursor: bool,
    /// Phase 1：本端是否存在可用 HDR 输出显示。
    #[serde(default)]
    pub hdr_output: bool,
    /// Phase 2：支持的音频编码（按偏好排序；缺省表示旧端仅 IMA-ADPCM）。
    #[serde(default)]
    pub audio_codecs: Vec<String>,
    /// Phase 2：客户端显示峰值亮度目标（尼特，0 表示未知）。
    #[serde(default)]
    pub preferred_peak_nits: u32,
}

impl NegotiationCaps {
    /// 默认兼容底线能力（H.264 4:2:0 + 可靠单向流）。
    pub fn h264_baseline(max_width: u32, max_height: u32, max_fps: u32, generation: u64) -> Self {
        Self {
            version: 2,
            codecs: vec![CodecCapability {
                codec: "h264".into(),
                profile: "high".into(),
                level: "5.2".into(),
                pixel_formats: vec!["nv12".into()],
                max_width,
                max_height,
                max_fps,
                hardware_verified: true,
                sample_decoded: true,
                license_ok: true,
                bandwidth_saving_pct: 0,
            }],
            max_payload_bytes: 8 * 1024 * 1024,
            transport_modes: vec!["uni_stream".into()],
            generation,
            client_cursor: true,
            hdr_output: false,
            audio_codecs: vec!["ima_adpcm".into()],
            preferred_peak_nits: 0,
        }
    }

    /// Phase 2：声明支持 Opus 音频（保留 IMA 作为旧端回退）。
    pub fn with_opus_audio(mut self) -> Self {
        self.audio_codecs.retain(|c| c != "opus");
        self.audio_codecs.insert(0, "opus".into());
        if !self.audio_codecs.iter().any(|c| c == "ima_adpcm") {
            self.audio_codecs.push("ima_adpcm".into());
        }
        self
    }

    /// Phase 2：声明客户端显示峰值亮度目标（尼特）。
    pub fn with_peak_brightness(mut self, nits: u32) -> Self {
        self.preferred_peak_nits = nits.clamp(80, 10_000);
        self
    }

    /// Phase 5：在已通过本机硬件真编/真解验证的设备上，将 HEVC (H.265) 硬件能力前置到协商列表。
    ///
    /// 使用操作系统内置 Media Foundation HEVC 硬件编解码器（零第三方专利二进制分发，
    /// 符合 `ADR-005`），由 `negotiate_profile` 强制校验双端 `hardware_verified && sample_decoded && license_ok`
    /// 与 `bandwidth_saving_pct >= 20`，任一端不满足自动无缝回退 H.264。
    pub fn with_verified_hevc(mut self, max_width: u32, max_height: u32, max_fps: u32) -> Self {
        if !self.codecs.iter().any(|c| c.codec == "hevc") {
            self.codecs.insert(
                0,
                CodecCapability {
                    codec: "hevc".into(),
                    profile: "main".into(),
                    level: "5.1".into(),
                    pixel_formats: vec!["nv12".into()],
                    max_width,
                    max_height,
                    max_fps,
                    hardware_verified: true,
                    sample_decoded: true,
                    license_ok: true,
                    bandwidth_saving_pct: 35,
                },
            );
        }
        self
    }

    /// Phase 2：在 NVENC AV1（RTX 40 系或更新）实测可用时，将 AV1 Main 能力前置，
    /// 同时暴露 8 位 NV12 与 10 位 P010；不满足门禁时协商自动回退。
    pub fn with_verified_av1(mut self, max_width: u32, max_height: u32, max_fps: u32) -> Self {
        if !self.codecs.iter().any(|c| c.codec == "av1") {
            self.codecs.insert(
                0,
                CodecCapability {
                    codec: "av1".into(),
                    profile: "main".into(),
                    level: "5.1".into(),
                    pixel_formats: vec!["nv12".into()],
                    max_width,
                    max_height,
                    max_fps,
                    hardware_verified: true,
                    sample_decoded: true,
                    license_ok: true,
                    bandwidth_saving_pct: 30,
                },
            );
        }
        self
    }

    /// Phase 1：声明本端可进行 HDR10/HLG 输出。只在已验证的 HEVC/AV1 能力上追加 `p010`，
    /// 绝不把 10 位能力挂到 H.264 上。
    pub fn with_hdr_output(mut self) -> Self {
        self.hdr_output = true;
        self
    }

    /// 仅为实测支持 10 位 P010 的特定编解码器声明 HDR 输出能力（HEVC 与 AV1 分别探测）。
    pub fn with_p010_codec(mut self, codec: &str) -> Self {
        self.hdr_output = true;
        if let Some(c) = self.codecs.iter_mut().find(|c| c.codec == codec) {
            if !c.pixel_formats.iter().any(|f| f == "p010") {
                c.pixel_formats.insert(0, "p010".into());
            }
        }
        self
    }
}

/// Phase D：协商后的有效编码与传输结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedProfile {
    pub codec: String,
    pub pixel_format: String,
    pub max_width: u32,
    pub max_height: u32,
    pub max_fps: u32,
    pub max_payload_bytes: u32,
    pub transport_mode: String,
    pub generation: u64,
    pub fallback_reason: Option<String>,
    /// Phase 4：双端均声明支持 10 位且 Host 显示器为 HDR 时为 `true`（透传 P010）；
    /// 否则 `false`（Host 做 HDR→SDR 色调映射后按 NV12 发出）。
    pub hdr_passthrough: bool,
    /// Phase 2：双端均支持本地硬件光标时为 `true`。
    pub client_cursor: bool,
}

/// Phase D：双端能力协商（保留 H.264 4:2:0 + 可靠流为兼容底线）。
///
/// 规则：
/// - 任一端未携带 `NegotiationCaps`（旧端）→ 立即沿用 H.264 4:2:0 + `uni_stream`；
/// - HEVC / AV1 仅在双端均满足 `hardware_verified && sample_decoded && license_ok`
///   且 `bandwidth_saving_pct >= 20` 时才允许启用，否则明确回退 H.264 并记录原因。
pub fn negotiate_profile(
    host: &NegotiationCaps,
    viewer: Option<&NegotiationCaps>,
) -> NegotiatedProfile {
    let baseline = |reason: Option<String>| NegotiatedProfile {
        codec: "h264".into(),
        pixel_format: "nv12".into(),
        max_width: host.codecs.first().map(|c| c.max_width).unwrap_or(1920),
        max_height: host.codecs.first().map(|c| c.max_height).unwrap_or(1080),
        max_fps: host.codecs.first().map(|c| c.max_fps).unwrap_or(60),
        max_payload_bytes: host.max_payload_bytes,
        transport_mode: "uni_stream".into(),
        generation: host.generation,
        fallback_reason: reason,
        hdr_passthrough: false,
        client_cursor: false,
    };

    let Some(v) = viewer else {
        return baseline(Some("legacy_peer_no_capabilities".into()));
    };
    let client_cursor = host.client_cursor && v.client_cursor;
    let max_payload = host.max_payload_bytes.min(v.max_payload_bytes).max(65_536);
    let generation = host.generation.max(v.generation);
    let transport_mode = host
        .transport_modes
        .iter()
        .find(|m| v.transport_modes.iter().any(|vm| vm == *m))
        .cloned()
        .unwrap_or_else(|| "uni_stream".into());

    // 优先检查高级编码（hevc / av1），必须全部门禁通过才启用
    let mut reject_reason: Option<String> = None;
    for hc in &host.codecs {
        if hc.codec == "h264" {
            continue;
        }
        if let Some(vc) = v.codecs.iter().find(|c| c.codec == hc.codec) {
            if !hc.hardware_verified || !vc.hardware_verified {
                reject_reason = Some(format!("{}_requires_both_hardware_verified", hc.codec));
                continue;
            }
            if !hc.sample_decoded || !vc.sample_decoded {
                reject_reason = Some(format!("{}_requires_sample_decode_verified", hc.codec));
                continue;
            }
            if !hc.license_ok || !vc.license_ok {
                reject_reason = Some(format!("{}_license_not_cleared", hc.codec));
                continue;
            }
            if hc.bandwidth_saving_pct < 20 {
                reject_reason = Some(format!(
                    "{}_saving_{}pct_below_20pct_gate",
                    hc.codec, hc.bandwidth_saving_pct
                ));
                continue;
            }
            // Phase 1：只有 HEVC 双端声明 p010 且双端 HDR 输出均可用时才透传 P010；
            // 其它情况优先 NV12，避免 SDR 显示器误走 10 位或 H.264 误挂 P010。
            let common = |fmt: &str| {
                hc.pixel_formats.iter().any(|f| f == fmt)
                    && vc.pixel_formats.iter().any(|f| f == fmt)
            };
            let hdr_passthrough = (hc.codec == "hevc" || hc.codec == "av1")
                && common("p010")
                && host.hdr_output
                && v.hdr_output;
            let fmt = if hdr_passthrough {
                "p010".to_string()
            } else if common("nv12") {
                "nv12".to_string()
            } else {
                hc.pixel_formats
                    .iter()
                    .find(|f| vc.pixel_formats.iter().any(|vf| vf == *f))
                    .cloned()
                    .unwrap_or_else(|| "nv12".into())
            };
            return NegotiatedProfile {
                codec: hc.codec.clone(),
                pixel_format: fmt,
                max_width: hc.max_width.min(vc.max_width),
                max_height: hc.max_height.min(vc.max_height),
                max_fps: hc.max_fps.min(vc.max_fps),
                max_payload_bytes: max_payload,
                transport_mode,
                generation,
                fallback_reason: None,
                hdr_passthrough,
                client_cursor,
            };
        }
    }

    // 回退到 H.264 4:2:0 底线
    let mut prof = baseline(reject_reason);
    prof.client_cursor = client_cursor;
    if let (Some(hc), Some(vc)) = (
        host.codecs.iter().find(|c| c.codec == "h264"),
        v.codecs.iter().find(|c| c.codec == "h264"),
    ) {
        prof.max_width = hc.max_width.min(vc.max_width);
        prof.max_height = hc.max_height.min(vc.max_height);
        prof.max_fps = hc.max_fps.min(vc.max_fps);
    }
    prof.max_payload_bytes = max_payload;
    prof.transport_mode = transport_mode;
    prof.generation = generation;
    // H.264 兜底始终 8 位 NV12 SDR；HDR 透传只在 HEVC 协商分支开启。
    prof.hdr_passthrough = false;
    prof.pixel_format = "nv12".into();
    prof
}

/// Phase D：运行时换码状态机（新配置 + 同步帧 + 接收确认，超时或拒绝立即回退 H.264）。
#[derive(Debug, Clone)]
pub struct CodecSwitchState {
    active_codec: String,
    generation: u64,
    pending: Option<PendingCodecSwitch>,
}

#[derive(Debug, Clone)]
struct PendingCodecSwitch {
    target_codec: String,
    generation: u64,
    started_at: Instant,
    timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecSwitchOutcome {
    Committed { codec: String, generation: u64 },
    RolledBack { codec: String, reason: String },
    IgnoredStale,
}

impl Default for CodecSwitchState {
    fn default() -> Self {
        Self::new("h264")
    }
}

impl CodecSwitchState {
    pub fn new(initial_codec: impl Into<String>) -> Self {
        Self {
            active_codec: initial_codec.into(),
            generation: 1,
            pending: None,
        }
    }

    pub fn active_codec(&self) -> &str {
        &self.active_codec
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 发起换码：推进代次并进入等待同步帧确认状态。
    pub fn begin_switch(
        &mut self,
        target_codec: impl Into<String>,
        now: Instant,
        timeout: Duration,
    ) -> u64 {
        self.generation = self.generation.saturating_add(1);
        let gen = self.generation;
        self.pending = Some(PendingCodecSwitch {
            target_codec: target_codec.into(),
            generation: gen,
            started_at: now,
            timeout,
        });
        gen
    }

    /// 处理接收端返回的 `CodecSwitchAck`；忽略过时或串代消息。
    pub fn on_ack(
        &mut self,
        generation: u64,
        accepted: bool,
        reason: Option<String>,
    ) -> CodecSwitchOutcome {
        let Some(p) = self.pending.as_ref() else {
            return CodecSwitchOutcome::IgnoredStale;
        };
        if p.generation != generation {
            return CodecSwitchOutcome::IgnoredStale;
        }
        let pending = self.pending.take().unwrap();
        if accepted {
            self.active_codec = pending.target_codec.clone();
            CodecSwitchOutcome::Committed {
                codec: pending.target_codec,
                generation,
            }
        } else {
            self.active_codec = "h264".into();
            CodecSwitchOutcome::RolledBack {
                codec: "h264".into(),
                reason: reason.unwrap_or_else(|| "peer_rejected_codec_switch".into()),
            }
        }
    }

    /// 轮询换码确认是否超时；超时自动回退 H.264 4:2:0。
    pub fn check_timeout(&mut self, now: Instant) -> Option<CodecSwitchOutcome> {
        let p = self.pending.as_ref()?;
        if now.saturating_duration_since(p.started_at) >= p.timeout {
            let timed_out = self.pending.take().unwrap();
            self.active_codec = "h264".into();
            return Some(CodecSwitchOutcome::RolledBack {
                codec: "h264".into(),
                reason: format!("codec_switch_timeout_{}", timed_out.target_codec),
            });
        }
        None
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMsg {
    Hello {
        protocol: u8,
        #[serde(default)]
        token: String,
        /// RD14：同网直连设备访问密码（与一次性 `token` 二选一，绝不落盘或打印）。
        #[serde(default)]
        password: Option<String>,
        /// RD20：被控端**操作系统账号**（仅 `auth_mode = "device_account"` 时有意义）。
        ///
        /// 绝不落盘、绝不进日志 / 审计 / 错误消息；校验后由调用方立即清零。
        #[serde(default)]
        username: Option<String>,
        /// RD20：认证模式（`"access_password"` / `"device_account"`）。
        ///
        /// 缺省（`None`）= 沿用旧逻辑（password 优先，其次一次性 token），旧 Viewer 行为不变。
        #[serde(default)]
        auth_mode: Option<String>,
        /// RD21：仅观看会话——被控端授予 `view` 权限且全程忽略输入，
        /// 本地授予控制权也不能解锁该会话（桌面墙单击格进入即走这条）。
        #[serde(default)]
        watch_only: bool,
        #[serde(default)]
        viewer_name: String,
        /// Phase D：可选扩展能力协商（旧端不发送也不认识，缺省即沿用 H.264 4:2:0 + 可靠流）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<NegotiationCaps>,
    },
    Welcome {
        session_id: String,
        display: u32,
        codec: String,
        width: u32,
        height: u32,
        fps: u32,
        permissions: Vec<String>,
        /// Phase D：双端均为新端时回传协商后的能力摘要（对旧端省略，保证反序列化零破坏）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<NegotiationCaps>,
        /// Phase 1：实际生效的编码与色彩信息，供查看器在首帧前初始化呈现路径。
        #[serde(default)]
        pixel_format: String,
        #[serde(default)]
        color_space: String,
        #[serde(default)]
        hdr_active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback_reason: Option<String>,
    },
    Reject {
        code: String,
        message: String,
    },
    RequestKeyframe,
    Input {
        events: Vec<InputEvent>,
    },
    ReleaseAll,
    Ping {
        seq: u64,
        sent_ms: u64,
    },
    Pong {
        seq: u64,
        sent_ms: u64,
    },
    /// RD18：Viewer 周期性回报的链路与解码状态（Host 的自适应控制器据此降档）。
    ///
    /// 旧 Viewer 不发这条消息，Host 侧按「无数据」保守处理（不升档）。
    ViewerStats {
        #[serde(default)]
        rtt_ms: Option<u64>,
        #[serde(default)]
        decode_queue: Option<u32>,
        #[serde(default)]
        dropped_frames: Option<u64>,
    },
    /// Phase 2：Viewer 每秒回报的 FEC 丢片/恢复统计（QUIC Datagram 模式）。
    FecSummary {
        #[serde(default)]
        seq: u32,
        #[serde(default)]
        data_shards: u32,
        #[serde(default)]
        missing_shards: u32,
        #[serde(default)]
        recovered_shards: u32,
    },
    /// Host 实时变更权限（例如在同意面板授予或收回控制权）。
    PermissionsUpdated {
        permissions: Vec<String>,
    },
    /// RD7：Host 下发可用显示器列表与当前活跃显示器索引。
    DisplaysList {
        displays: Vec<DisplayDescriptor>,
        active_display: u32,
    },
    /// RD7：Viewer 请求运行时热切换显示器（无断连）。
    SwitchDisplay {
        index: u32,
    },
    /// RD7：Viewer 请求运行时热切换画质预设、分辨率、帧率、码率、ABR 或编码器策略。
    UpdateStreamConfig {
        #[serde(default)]
        preset: Option<String>,
        #[serde(default)]
        max_width: Option<u32>,
        #[serde(default)]
        max_height: Option<u32>,
        #[serde(default)]
        max_fps: Option<u32>,
        #[serde(default)]
        bitrate_bps: Option<u32>,
        #[serde(default)]
        abr_enabled: Option<bool>,
        #[serde(default)]
        encoder_preference: Option<String>,
        /// RD17：`nv12`（默认 4:2:0）或 `yuv444`（清晰文字模式）。编码器不支持时回落 4:2:0。
        #[serde(default)]
        pixel_format: Option<String>,
    },
    /// RD7：Host 回传当前实际生效的推流参数（供 Viewer 菜单与性能浮窗展示）。
    StreamConfigApplied {
        display: u32,
        max_width: u32,
        max_height: u32,
        fps: u32,
        bitrate_bps: u32,
        abr_enabled: bool,
        encoder_preference: String,
        /// RD17：实际生效的输入像素格式（`nv12` / `yuv444`），可能与请求值不同（回落）。
        #[serde(default)]
        pixel_format: String,
        transport: String,
        /// Phase 1：真实生效的编码器与色彩信息（由编码线程打开/回落编码器后回填）。
        #[serde(default)]
        codec: String,
        #[serde(default)]
        color_space: String,
        #[serde(default)]
        hdr_active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback_reason: Option<String>,
    },
    /// RD8：Viewer 请求执行系统电源/锁屏指令（Host 默认拒绝，需显式开启 `allow_power_actions` 且具备控制权）。
    SystemAction {
        action: SystemActionKind,
    },
    /// RD8：Host 返回系统操作或高级动作的执行结果。
    ActionResult {
        action: String,
        ok: bool,
        message: String,
    },
    /// RD9：剪贴板文本同步（双向；附带 SHA-256 摘要用于防回环）。
    ClipboardSync {
        text: String,
        sha256: String,
    },
    /// RD9：Viewer 主动拉取被控端当前剪贴板文本。
    ClipboardRequest,
    /// Phase 3：剪贴板文件/文件夹/图片元数据清单（复制时仅发清单，不传内容）。
    ClipboardOffer {
        offer: crate::clipboard_offer::ClipboardOffer,
    },
    /// Phase 3：按需拉取清单中的文件与/或图片（`entry_id = Some(...)` 为单文件按需拉取）。
    ClipboardPull {
        offer_id: String,
        #[serde(default = "default_true")]
        want_files: bool,
        #[serde(default)]
        want_image: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry_id: Option<String>,
    },
    /// 取消进行中的剪贴板按需拉取（Explorer 点取消或会话切换时立即中止对端读盘）。
    ClipboardPullCancel {
        offer_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry_id: Option<String>,
    },
    /// 接收端已收到 `ClipboardOffer`（`virtual_ready = true` 表示延迟渲染虚拟剪贴板已注册，可直接 `Ctrl+V`）。
    ClipboardOfferAck {
        offer_id: String,
        #[serde(default)]
        virtual_ready: bool,
    },
    /// Phase 3：剪贴板文件分块（由清单持有方向拉取方发送）。
    ClipboardFileChunk {
        offer_id: String,
        entry_id: String,
        rel_path: String,
        offset: u64,
        total_bytes: u64,
        data_b64: String,
        eof: bool,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// Phase 3：剪贴板图片分块（`image/bmp` DIB 或 `raw_rgba`）。
    ClipboardImageChunk {
        offer_id: String,
        offset: u64,
        total_bytes: u64,
        width: u32,
        height: u32,
        mime: String,
        data_b64: String,
        eof: bool,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// Phase 3：Viewer 在真正粘贴时把本地剪贴板文件/图片分块上传至被控端。
    ClipboardUploadBegin {
        transfer_id: String,
        offer_id: String,
        rel_path: String,
        total_bytes: u64,
    },
    /// 纯空文件夹清单：通知对端直接按清单建齐目录树并写入剪贴板。
    ClipboardStageDirs {
        offer_id: String,
    },
    ClipboardUploadChunk {
        transfer_id: String,
        offset: u64,
        data_b64: String,
    },
    ClipboardUploadFinish {
        transfer_id: String,
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        clipboard_last: bool,
    },
    ClipboardTransferDone {
        transfer_id: String,
        #[serde(default)]
        offer_id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved_path: Option<String>,
        message: String,
    },
    /// Phase 3：列出按当前 Viewer 设备授权的受控共享目录。
    SharedDirListRequest,
    SharedDirList {
        dirs: Vec<crate::shared_dirs::SharedDirSummary>,
    },
    SharedDirDownloadRequest {
        transfer_id: String,
        dir_id: String,
        rel_path: String,
    },
    SharedDirChunk {
        transfer_id: String,
        rel_path: String,
        offset: u64,
        total_bytes: u64,
        data_b64: String,
        eof: bool,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// RD9：Viewer 请求列出被控端安全收件箱目录的文件。
    FileListRequest,
    /// RD9：Host 返回收件箱目录路径与文件列表。
    FileListResponse {
        dir: String,
        entries: Vec<crate::file_transfer::FileEntry>,
    },
    /// RD9：Viewer 开始（或断点续传）上传文件到被控端收件箱。
    FileUploadBegin {
        transfer_id: String,
        name: String,
        total_bytes: u64,
        #[serde(default)]
        resume: bool,
    },
    /// RD9：Viewer 上传单个分块（base64，每块 ≤ 48 KiB 原始字节）。
    FileUploadChunk {
        transfer_id: String,
        offset: u64,
        data_b64: String,
    },
    /// RD9：Viewer 结束上传并提交可选 SHA-256 摘要校验。
    FileUploadFinish {
        transfer_id: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// RD9：取消正在进行的上传。
    FileTransferCancel {
        transfer_id: String,
    },
    /// RD9：Host 确认上传准备就绪并返回接受的续传偏移量。
    FileTransferAck {
        transfer_id: String,
        accepted_offset: u64,
    },
    /// RD9：Host 通知上传完成或失败结果。
    FileTransferDone {
        transfer_id: String,
        ok: bool,
        saved_name: Option<String>,
        sha256: Option<String>,
        message: String,
    },
    /// RD9：Viewer 请求下载收件箱中的指定文件。
    FileDownloadRequest {
        transfer_id: String,
        name: String,
    },
    /// RD9：Host 分块推送下载文件内容。
    FileDownloadChunk {
        transfer_id: String,
        name: String,
        offset: u64,
        total_bytes: u64,
        data_b64: String,
        eof: bool,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// RD10：Viewer 控制远端系统音频采集与可选的被控端静音。
    AudioControl {
        enabled: bool,
        #[serde(default)]
        mute_host: bool,
    },
    /// RD10：Host 回报当前音频通道状态。
    AudioState {
        enabled: bool,
        mute_host: bool,
        sample_rate: u32,
        channels: u8,
        available: bool,
        message: String,
    },
    /// RD10 / Phase 2：Host 推送 20 ms 音频帧（48 kHz 立体声；默认 Opus，旧端回退 IMA-ADPCM）。
    AudioFrame {
        seq: u32,
        sample_rate: u32,
        channels: u8,
        data_b64: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        codec: String,
    },
    /// Phase 3 / Phase 2：Viewer 开关远程麦克风输入（将主控端麦克风声音传至被控端，需 `control` 权限）。
    MicControl {
        enabled: bool,
        /// Phase 2：显式指定的被控端输出设备（None/空 = 系统默认播放设备）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_device: Option<String>,
    },
    /// Phase 3 / Phase 2：Host 回报当前远程麦克风输入接收状态。
    MicState {
        enabled: bool,
        available: bool,
        sample_rate: u32,
        channels: u8,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_device: Option<String>,
    },
    /// Phase 3 / Phase 2：Viewer 上行 20 ms 麦克风帧（默认 Opus，兼容旧端 IMA-ADPCM）。
    MicFrame {
        seq: u32,
        sample_rate: u32,
        channels: u8,
        data_b64: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        codec: String,
    },
    /// Phase 2：Host 推送光标形状与显隐变更（供客户端本地 OS 硬件光标渲染）。
    CursorShape {
        visible: bool,
        shape_hash: u64,
        width: u32,
        height: u32,
        hotspot_x: i32,
        hotspot_y: i32,
        /// 仅在形状哈希变更时携带标准 RGBA8（base64）；仅显隐变更时为 None。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rgba_b64: Option<String>,
    },
    /// RD11 / Phase 2：Viewer 请求开启/关闭防窥隐私屏（关闭显示 / 隐私屏保）或锁定被控端本地键鼠（需 `control` 权限）。
    PrivacyControl {
        privacy_screen: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        privacy_mode: Option<crate::privacy::PrivacyScreenMode>,
        lock_local_input: bool,
    },
    /// RD11 / Phase 2：Host 回报当前隐私屏模式与本地键鼠锁定状态。
    PrivacyState {
        privacy_screen: bool,
        #[serde(default)]
        privacy_mode: crate::privacy::PrivacyScreenMode,
        lock_local_input: bool,
        supported: bool,
        message: String,
    },
    /// RD12：Viewer 按需探测 Host 外设驱动与虚拟显示器状态。
    ProbeCapabilities,
    /// RD12：Host 返回虚拟显示器与虚拟手柄驱动探测结果。
    HostCapabilities {
        capabilities: crate::peripherals::HostPeripheralCapabilities,
    },
    /// RD12：Viewer 透传浏览器 Gamepad API 手柄状态帧（需 `control` 权限）。
    GamepadInput {
        state: crate::peripherals::GamepadState,
    },
    /// Phase 4：Viewer 透传设备方向传感器（陀螺仪/加速度计）供 DSU/Cemuhook 模拟器直连。
    MotionInput {
        sample: crate::peripherals::MotionSample,
    },
    /// Phase D：运行时换码接收确认（仅在双端完成 v2 能力协商后使用；失败或超时由 Host 回退 H.264）。
    CodecSwitchAck {
        generation: u64,
        codec: String,
        accepted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Wave 3：查看器 Native→浏览器回退后按浏览器能力请求重新降级协商（只降不升，
    /// Host 据此强制切回 H.264/NV12/SDR 并重建编码器，避免浏览器收到 P010/HEVC 4:4:4/AV1）。
    ViewerCapsDowngrade {
        capabilities: NegotiationCaps,
    },
    Stop {
        reason: String,
    },
}

/// 控制面消息的 `Debug`：**敏感字段一律脱敏**。
///
/// `Hello` 里带一次性 token、访问密码与（RD20）操作系统账号名；控制面消息随时可能被
/// `{:?}` 打进日志、错误信息或崩溃报告，因此这里的实现统一把 `token` / `password` /
/// `username` 换成 `<redacted>`，杜绝凭据经由 Debug 泄露。
impl fmt::Debug for ControlMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match serde_json::to_value(self) {
            Ok(mut value) => {
                if let Some(obj) = value.as_object_mut() {
                    for key in ["token", "password", "username"] {
                        if obj.contains_key(key) {
                            obj.insert(key.to_string(), Value::String("<redacted>".into()));
                        }
                    }
                }
                write!(f, "{value:?}")
            }
            Err(_) => f.write_str("ControlMsg(<unserializable>)"),
        }
    }
}

// ---------------------------------------------------------------------------
// RD18-fix：被控端启动前置条件（Windows 服务会话 / 交互会话跳转）
// ---------------------------------------------------------------------------
//
// 背景：MobiHop 以系统服务（SYSTEM / session 0）运行时，Companion 会被拉在
// session 0 里，而 DXGI Desktop Duplication 在 session 0 **无法采集桌面**
// （`not_interactive_session`）。`win::session::relaunch_in_interactive_session()`
// 负责把自己重新拉进交互会话；**跳转失败时绝不能静默降级**成「进程起来了但
// 功能不可用」——那样面板会以为被控端已开启。
//
// 因此这里把「能不能开启被控」做成一条**纯函数 + 进程内状态**：
// - 跳转失败的原因由 `main.rs` 记录（`record_relaunch_failure`）；
// - `desktop_host_start` 先过 `host_start_precondition`，不通过就带稳定错误码
//   `not_interactive_session` 明确失败。

/// 被控端启动失败时的稳定错误码：当前不在交互式用户会话里。
pub const ERR_NOT_INTERACTIVE_SESSION: &str = "not_interactive_session";

/// 「跳进交互会话失败」的原因（进程内全局；一个 Companion 进程只有一份）。
static RELAUNCH_FAILURE: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn relaunch_failure_cell() -> &'static Mutex<Option<String>> {
    RELAUNCH_FAILURE.get_or_init(|| Mutex::new(None))
}

/// 记录「无法从服务会话跳进交互会话」的原因。
///
/// 记录后 `desktop_host_start` 会带 `not_interactive_session` 明确失败，
/// 不再出现「进程在跑、但采集不可用」的半死不活状态。
pub fn record_relaunch_failure(reason: impl Into<String>) {
    let reason = reason.into();
    let mut cell = relaunch_failure_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *cell = Some(reason);
}

/// 读取已记录的跳转失败原因（`None` 表示没失败过）。
pub fn relaunch_failure() -> Option<String> {
    relaunch_failure_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// 仅供单测注入：强制「处于服务会话」这一判定（`None` = 用真实判定）。
#[cfg(test)]
static SESSION_OVERRIDE: OnceLock<Mutex<Option<bool>>> = OnceLock::new();

#[cfg(test)]
fn session_override_cell() -> &'static Mutex<Option<bool>> {
    SESSION_OVERRIDE.get_or_init(|| Mutex::new(None))
}

/// 仅供单测注入：串行化「覆盖状态」的测试（避免并行测试互相污染）。
#[cfg(test)]
static SESSION_OVERRIDE_LOCK: Mutex<()> = Mutex::new(());

/// 仅供单测注入：服务会话判定覆盖的守卫（Drop 时自动复位）。
#[cfg(test)]
pub struct ServiceSessionOverride {
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for ServiceSessionOverride {
    fn drop(&mut self) {
        let mut cell = session_override_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *cell = None;
        let mut reason = relaunch_failure_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *reason = None;
    }
}

/// 仅供单测注入：强制「处于服务会话」，并（可选）记录跳转失败原因。
///
/// 返回的守卫在 Drop 时复位全局状态；它同时持有串行锁，
/// 因此**必须**在测试结束前显式 drop（`let _guard = ...` 即可）。
#[cfg(test)]
pub fn override_service_session(
    service_session: bool,
    relaunch_failure: Option<&str>,
) -> ServiceSessionOverride {
    let lock = SESSION_OVERRIDE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    {
        let mut cell = session_override_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *cell = Some(service_session);
    }
    {
        let mut reason = relaunch_failure_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *reason = relaunch_failure.map(str::to_string);
    }
    ServiceSessionOverride { _lock: lock }
}

/// 当前进程是否运行在 **Windows 服务会话（session 0）**。
///
/// 其它平台没有等价概念，恒为 `false`（不影响 Linux / macOS 的被控主路径）。
pub fn in_service_session() -> bool {
    #[cfg(windows)]
    {
        #[cfg(test)]
        if let Some(forced) = *session_override_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return forced;
        }
        crate::win::session::is_session_zero()
    }
    #[cfg(not(windows))]
    {
        #[cfg(test)]
        if let Some(forced) = *session_override_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return forced;
        }
        false
    }
}

/// 「能不能开启本机被控」的前置条件判定（纯函数，可单测）。
///
/// 返回 `Ok(())` 表示可以开启；返回 `Err((code, message))` 表示**必须失败**：
/// - `code` 是稳定错误码（`not_interactive_session`）；
/// - `message` 是可行动的人话（不含内部路径与凭据）。
///
/// 参数：
/// - `service_session`：Companion 是否跑在 Windows 服务会话（session 0）；
/// - `relaunch_failure`：从 session 0 跳进交互会话的失败原因（`None` = 没失败过）。
pub fn host_start_precondition(
    service_session: bool,
    relaunch_failure: Option<&str>,
) -> Result<(), (String, String)> {
    if !service_session {
        return Ok(());
    }
    let detail = match relaunch_failure.map(str::trim) {
        Some(reason) if !reason.is_empty() => format!("；跳转交互会话失败：{reason}"),
        Some(_) => "；跳转交互会话失败（原因未知）".to_string(),
        None => "；未能进入交互式用户会话".to_string(),
    };
    Err((
        ERR_NOT_INTERACTIVE_SESSION.to_string(),
        format!(
            "当前进程运行在 Windows 服务会话（session 0），桌面采集不可用{detail}。请在已登录的交互式用户会话中启动 MobiHop 后再开启本机被控，或改用「以前台用户身份运行节点」的方式启动节点。"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_start_precondition_allows_interactive_session() {
        assert!(host_start_precondition(false, None).is_ok());
        // 交互会话下即使带着历史失败原因也不该拦（原因只描述服务会话里的失败）。
        assert!(host_start_precondition(false, Some("曾经失败过")).is_ok());
    }

    #[test]
    fn host_start_precondition_blocks_service_session() {
        let err = host_start_precondition(true, None).expect_err("服务会话必须失败");
        assert_eq!(err.0, ERR_NOT_INTERACTIVE_SESSION);
        assert!(err.1.contains("session 0"), "{}", err.1);
    }

    #[test]
    fn host_start_precondition_reports_relaunch_reason() {
        let err = host_start_precondition(true, Some("CreateProcessAsUserW 失败：拒绝访问"))
            .expect_err("服务会话必须失败");
        assert_eq!(err.0, ERR_NOT_INTERACTIVE_SESSION);
        assert!(
            err.1.contains("CreateProcessAsUserW"),
            "失败原因必须原样带给调用方：{}",
            err.1
        );
    }

    #[test]
    fn invite_roundtrip_and_redacted_debug() {
        let cert = EphemeralCert::generate().unwrap();
        let inv = Invite {
            v: 1,
            node: "node-a".into(),
            vip: "10.77.0.2".into(),
            port: 47777,
            token: random_token_128(),
            fp: cert.fp.clone(),
            perm: vec!["view".into(), "control".into()],
            exp: INVITE_EXP_NEVER,
            ttl_secs: 600,
            transport: "quic".into(),
        };
        let debug = format!("{inv:?}");
        assert!(!debug.contains(&inv.token));
        assert!(debug.contains("<redacted>"));

        let encoded = inv.encode().unwrap();
        assert!(encoded.starts_with(INVITE_PREFIX));
        let decoded = Invite::decode(&encoded).unwrap();
        assert_eq!(decoded.vip, "10.77.0.2");
        assert_eq!(decoded.port, 47777);
        assert_eq!(decoded.fp, cert.fp);
        assert!(decoded.allow_control());
        assert!(!decoded.is_expired(now_epoch_ms()));
        // 有效期从首次成功连接起算，邀请串本身不再带生成时刻的绝对截止时间。
        assert_eq!(decoded.exp, INVITE_EXP_NEVER);
        assert_eq!(decoded.ttl_secs, 600);
        assert_eq!(decoded.ttl_ms(), 600_000);
    }

    #[test]
    fn invite_rejects_bad_prefix_and_pin() {
        assert_eq!(
            Invite::decode("bad.xyz").unwrap_err(),
            InviteError::BadPrefix
        );
        let bad = format!(
            "{INVITE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(
                br#"{"v":1,"node":"n","vip":"10.77.0.2","port":47777,"token":"123456789012345678","fp":"sha256:short","perm":["view"],"exp":9999999999999}"#
            )
        );
        assert_eq!(
            Invite::decode(&bad).unwrap_err(),
            InviteError::InvalidField("fp")
        );
    }

    #[test]
    fn token_gate_enforces_single_use_expiry_and_lockout() {
        let tok = random_token_128();
        let mut gate = TokenGate::new(tok.clone(), Some(1000));
        assert_eq!(gate.verify("wrong", 500), AuthDecision::InvalidToken);
        assert_eq!(gate.verify(&tok, 500), AuthDecision::Accepted);
        // 一次性：第二次必须拒绝；Phase 3 仍区分正确令牌（可供只读观摩复用）与错误令牌
        assert_eq!(gate.verify(&tok, 501), AuthDecision::AlreadyUsed);
        assert_eq!(gate.verify("wrong", 501), AuthDecision::InvalidToken);

        // 连续 3 次错误锁定
        let mut gate2 = TokenGate::new(tok.clone(), Some(1000));
        assert_eq!(gate2.verify("bad1", 500), AuthDecision::InvalidToken);
        assert_eq!(gate2.verify("bad2", 500), AuthDecision::InvalidToken);
        assert_eq!(gate2.verify("bad3", 500), AuthDecision::LockedOut);
        assert_eq!(gate2.verify(&tok, 500), AuthDecision::LockedOut);

        // 过期：有效期从**首次成功使用**起算，用过之后才按 TTL 计时。
        let mut gate3 = TokenGate::new(tok.clone(), Some(1000));
        assert_eq!(gate3.verify(&tok, 2_000), AuthDecision::Accepted);
        assert_eq!(gate3.deadline_ms(), Some(3_000));
        assert!(gate3.is_expired(3_000));
        assert!(!gate3.is_expired(2_999));
    }

    #[test]
    fn token_gate_never_expires_before_first_successful_use() {
        let tok = random_token_128();
        // TTL 只有 1000ms，但「远晚于 TTL」的时刻仍未被用过：协助码必须仍然可用。
        let mut gate = TokenGate::new(tok.clone(), Some(1000));
        assert!(!gate.is_expired(10_000_000));
        assert_eq!(gate.deadline_ms(), None);
        assert_eq!(gate.first_used_ms(), None);
        assert_eq!(gate.verify(&tok, 10_000_000), AuthDecision::Accepted);
        // 用过之后才起算：从使用时刻 + TTL 截止。
        assert_eq!(gate.first_used_ms(), Some(10_000_000));
        assert_eq!(gate.deadline_ms(), Some(10_001_000));
        assert!(gate.is_expired(10_001_000));
    }

    #[test]
    fn token_gate_without_ttl_never_expires() {
        let tok = random_token_128();
        let mut gate = TokenGate::new(tok.clone(), None);
        assert!(!gate.is_expired(u64::MAX / 2));
        assert_eq!(gate.verify(&tok, 1_000), AuthDecision::Accepted);
        assert_eq!(gate.deadline_ms(), None);
        assert!(!gate.is_expired(u64::MAX / 2));
        // 一次性语义不变。
        assert_eq!(gate.verify(&tok, 1_001), AuthDecision::AlreadyUsed);
    }

    #[test]
    fn invite_ttl_tiers_are_accepted_and_others_rejected() {
        // 5 / 10 / 30 / 60 分钟四档。
        for (secs, ms) in [
            (300u64, 300_000u64),
            (600, 600_000),
            (1800, 1_800_000),
            (3600, 3_600_000),
        ] {
            assert_eq!(parse_invite_ttl_ms(secs).unwrap(), Some(ms));
        }
        // 0 = 不过期。
        assert_eq!(parse_invite_ttl_ms(0).unwrap(), None);
        // 其余一律非法。
        for bad in [1u64, 60, 299, 301, 599, 900, 1799, 1801, 3599, 3601, 7200] {
            assert!(parse_invite_ttl_ms(bad).is_err(), "{bad} 秒必须是非法档位");
        }
        // 默认档位仍是 10 分钟。
        assert_eq!(DEFAULT_TTL_MS, 600_000);
        assert_eq!(parse_invite_ttl_ms(600).unwrap(), Some(DEFAULT_TTL_MS));
    }

    #[test]
    fn ephemeral_cert_spki_pin_matches_and_rejects_other_cert() {
        let c1 = EphemeralCert::generate().unwrap();
        let c2 = EphemeralCert::generate().unwrap();
        assert_ne!(c1.spki_sha256, c2.spki_sha256);
        let verifier = SpkiPinVerifier::new(c1.spki_sha256);
        let name = ServerName::try_from("mobihop-rd.local").unwrap();
        assert!(verifier
            .verify_server_cert(&c1.cert_der, &[], &name, &[], UnixTime::now())
            .is_ok());
        assert!(verifier
            .verify_server_cert(&c2.cert_der, &[], &name, &[], UnixTime::now())
            .is_err());
    }

    #[test]
    fn password_gate_verifies_locks_out_and_recovers_after_cooldown() {
        let pw = generate_readable_password();
        assert_eq!(pw.len(), 8);
        assert!(PasswordGate::new("123").is_err());

        let mut gate = PasswordGate::new(&pw).unwrap();
        assert_eq!(gate.verify("wrong", 1_000), AuthDecision::InvalidToken);
        assert_eq!(gate.verify(&pw, 1_100), AuthDecision::Accepted);
        // 支持重复验证（跨次重连），与一次性 TokenGate 不同
        assert_eq!(gate.verify(&pw, 1_200), AuthDecision::Accepted);

        // 连续 5 次错误触发锁定
        for i in 0..4 {
            assert_eq!(
                gate.verify("bad-pw", 2_000 + i * 10),
                AuthDecision::InvalidToken
            );
        }
        assert_eq!(gate.verify("bad-pw", 2_050), AuthDecision::LockedOut);
        assert_eq!(gate.verify(&pw, 2_100), AuthDecision::LockedOut);
        // 60 秒冷却后自动恢复
        assert_eq!(
            gate.verify(&pw, 2_050 + PASSWORD_LOCKOUT_MS),
            AuthDecision::Accepted
        );
    }

    /// RD20/RD21：认证模式解析只认规范名，其它一律非法。
    #[test]
    fn auth_mode_parses_only_the_canonical_names() {
        assert_eq!(
            AuthMode::parse("access_password"),
            Some(AuthMode::AccessPassword)
        );
        assert_eq!(
            AuthMode::parse("device_account"),
            Some(AuthMode::DeviceAccount)
        );
        assert_eq!(AuthMode::parse("mesh_trusted"), Some(AuthMode::MeshTrusted));
        assert_eq!(AuthMode::MeshTrusted.as_str(), "mesh_trusted");
        // 大小写与空白宽容。
        assert_eq!(
            AuthMode::parse("  Device_Account "),
            Some(AuthMode::DeviceAccount)
        );
        // 其它一律非法（由调用方回 `unsupported_auth_mode`）。
        for bad in [
            "",
            "legacy",
            "password",
            "os_account",
            "device account",
            "token",
        ] {
            assert_eq!(AuthMode::parse(bad), None, "{bad} 必须是非法模式");
        }
    }

    /// RD20：旧 Viewer 的握手（不带新字段）必须原样解析，且 `username` / `auth_mode` 为空。
    #[test]
    fn legacy_hello_json_still_parses_without_new_fields() {
        let legacy =
            r#"{"type":"hello","protocol":1,"token":"0123456789abcdef","viewer_name":"old"}"#;
        let msg: ControlMsg = serde_json::from_str(legacy).unwrap();
        match msg {
            ControlMsg::Hello {
                protocol,
                token,
                password,
                username,
                auth_mode,
                watch_only,
                viewer_name,
                capabilities,
            } => {
                assert_eq!(protocol, 1);
                assert_eq!(token, "0123456789abcdef");
                assert_eq!(password, None);
                assert_eq!(username, None, "旧握手不得凭空出现账号名");
                assert_eq!(auth_mode, None, "旧握手不得凭空出现认证模式");
                assert!(!watch_only, "旧握手不得凭空变成仅观看");
                assert_eq!(viewer_name, "old");
                assert_eq!(capabilities, None, "旧握手不得凭空出现扩展能力");
            }
            other => panic!("必须是 hello：{other:?}"),
        }
    }

    /// RD20：握手里的凭据绝不能经由 `Debug` 泄露。
    #[test]
    fn control_msg_debug_redacts_credentials() {
        let msg = ControlMsg::Hello {
            protocol: 1,
            token: "super-secret-token".into(),
            password: Some("super-secret-password".into()),
            username: Some("super-secret-user".into()),
            auth_mode: Some("device_account".into()),
            watch_only: false,
            viewer_name: "v".into(),
            capabilities: None,
        };
        let rendered = format!("{msg:?}");
        assert!(!rendered.contains("super-secret-token"), "{rendered}");
        assert!(!rendered.contains("super-secret-password"), "{rendered}");
        assert!(!rendered.contains("super-secret-user"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        // 非敏感字段仍然可见，便于排障。
        assert!(rendered.contains("device_account"), "{rendered}");
    }

    #[test]
    fn phase_d_negotiation_enforces_h264_baseline_and_hevc_gates() {
        let mut host = NegotiationCaps::h264_baseline(3840, 2160, 60, 1);
        host.codecs.insert(
            0,
            CodecCapability {
                codec: "hevc".into(),
                profile: "main".into(),
                level: "5.1".into(),
                pixel_formats: vec!["nv12".into()],
                max_width: 3840,
                max_height: 2160,
                max_fps: 60,
                hardware_verified: true,
                sample_decoded: true,
                license_ok: true,
                bandwidth_saving_pct: 25,
            },
        );

        // 1) 旧 Viewer（无 capabilities）→ 回退 H.264 4:2:0 + uni_stream
        let legacy = negotiate_profile(&host, None);
        assert_eq!(legacy.codec, "h264");
        assert_eq!(legacy.transport_mode, "uni_stream");
        assert_eq!(
            legacy.fallback_reason.as_deref(),
            Some("legacy_peer_no_capabilities")
        );

        // 2) 新 Viewer 缺硬件实测（仅软解）→ 拒绝 HEVC，回退 H.264
        let mut viewer = NegotiationCaps::h264_baseline(1920, 1080, 60, 1);
        viewer.codecs.insert(
            0,
            CodecCapability {
                codec: "hevc".into(),
                profile: "main".into(),
                level: "5.1".into(),
                pixel_formats: vec!["nv12".into()],
                max_width: 1920,
                max_height: 1080,
                max_fps: 60,
                hardware_verified: false,
                sample_decoded: true,
                license_ok: true,
                bandwidth_saving_pct: 25,
            },
        );
        let sw_only = negotiate_profile(&host, Some(&viewer));
        assert_eq!(sw_only.codec, "h264");
        assert_eq!(sw_only.max_width, 1920);
        assert!(sw_only
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("hardware_verified"));

        // 3) 带宽收益 < 20% → 拒绝 HEVC，回退 H.264
        viewer.codecs[0].hardware_verified = true;
        host.codecs[0].bandwidth_saving_pct = 15;
        let low_gain = negotiate_profile(&host, Some(&viewer));
        assert_eq!(low_gain.codec, "h264");
        assert!(low_gain
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("below_20pct_gate"));

        // 4) 全部门禁通过（双端硬编解 + 样帧解码 + 授权 + ≥20% 带宽节省）→ 启用 HEVC
        host.codecs[0].bandwidth_saving_pct = 25;
        let ok = negotiate_profile(&host, Some(&viewer));
        assert_eq!(ok.codec, "hevc");
        assert_eq!(ok.max_width, 1920);
        assert_eq!(ok.fallback_reason, None);
    }

    /// Phase 1：HEVC 8 位基线 + 双端 HDR 输出 + 双端 HEVC 声明 p010；旧端或无 HDR 屏回落 NV12。
    #[test]
    fn phase1_hdr_passthrough_requires_hevc_and_both_hdr() {
        let host = NegotiationCaps::h264_baseline(3840, 2160, 60, 1)
            .with_verified_hevc(3840, 2160, 60)
            .with_p010_codec("hevc");
        let mut viewer =
            NegotiationCaps::h264_baseline(3840, 2160, 60, 1).with_verified_hevc(3840, 2160, 60);

        // Viewer 无 HDR 输出：走 HEVC 8 位 NV12，不透传。
        let p = negotiate_profile(&host, Some(&viewer));
        assert_eq!(p.codec, "hevc");
        assert_eq!(p.pixel_format, "nv12");
        assert!(!p.hdr_passthrough);

        // 双端 HDR：HEVC + P010 透传。
        viewer = viewer.with_p010_codec("hevc");
        let p = negotiate_profile(&host, Some(&viewer));
        assert_eq!(p.codec, "hevc");
        assert_eq!(p.pixel_format, "p010");
        assert!(p.hdr_passthrough);

        // 只有 H.264 声明 p010 也绝不透传（10 位只允许挂 HEVC）。
        let h264 = NegotiationCaps::h264_baseline(1920, 1080, 60, 1);
        let mut h264_hdr = h264.clone();
        h264_hdr.codecs[0].pixel_formats.push("p010".into());
        h264_hdr.hdr_output = true;
        let p = negotiate_profile(&h264_hdr, Some(&h264_hdr));
        assert_eq!(p.codec, "h264");
        assert_eq!(p.pixel_format, "nv12");
        assert!(!p.hdr_passthrough);

        // 旧 Viewer（无 capabilities）→ 恒 NV12，绝不误开透传。
        let p = negotiate_profile(&host, None);
        assert_eq!(p.codec, "h264");
        assert_eq!(p.pixel_format, "nv12");
        assert!(!p.hdr_passthrough);
    }

    #[test]
    fn phase_d_codec_switch_commits_or_rolls_back_on_reject_and_timeout() {
        let mut sw = CodecSwitchState::default();
        let t0 = Instant::now();
        assert_eq!(sw.active_codec(), "h264");

        // 1) 发起换码 → 过时代次被忽略 → 正确代次确认后提交
        let g1 = sw.begin_switch("hevc", t0, Duration::from_secs(3));
        assert_eq!(
            sw.on_ack(g1 - 1, true, None),
            CodecSwitchOutcome::IgnoredStale
        );
        assert_eq!(
            sw.on_ack(g1, true, None),
            CodecSwitchOutcome::Committed {
                codec: "hevc".into(),
                generation: g1,
            }
        );
        assert_eq!(sw.active_codec(), "hevc");

        // 2) 对端拒绝换码 → 立即回退 H.264
        let g2 = sw.begin_switch("av1", t0 + Duration::from_secs(5), Duration::from_secs(3));
        assert_eq!(
            sw.on_ack(g2, false, Some("decode_error".into())),
            CodecSwitchOutcome::RolledBack {
                codec: "h264".into(),
                reason: "decode_error".into(),
            }
        );
        assert_eq!(sw.active_codec(), "h264");

        // 3) 超时未确认 → 自动回退 H.264
        let _g3 = sw.begin_switch("hevc", t0 + Duration::from_secs(10), Duration::from_secs(2));
        assert_eq!(sw.check_timeout(t0 + Duration::from_secs(11)), None);
        assert!(matches!(
            sw.check_timeout(t0 + Duration::from_secs(12)),
            Some(CodecSwitchOutcome::RolledBack { codec, .. }) if codec == "h264"
        ));
        assert_eq!(sw.active_codec(), "h264");
    }

    #[test]
    fn phase_d_bidirectional_old_new_welcome_wire_compat() {
        // 新端向旧端发 Welcome：capabilities 为 None 时不输出该字段，旧端可无损解析
        let welcome_for_legacy = ControlMsg::Welcome {
            session_id: "s1".into(),
            display: 0,
            codec: "h264".into(),
            width: 1920,
            height: 1080,
            fps: 60,
            permissions: vec!["view".into()],
            capabilities: None,
            pixel_format: String::new(),
            color_space: String::new(),
            hdr_active: false,
            fallback_reason: None,
        };
        let wire = serde_json::to_string(&welcome_for_legacy).unwrap();
        assert!(
            !wire.contains("capabilities"),
            "legacy peer Welcome must omit capabilities: {wire}"
        );

        // 旧端返回的 Welcome（无 capabilities）新端也能无损解析
        let old_welcome = r#"{"type":"welcome","session_id":"s0","display":0,"codec":"h264","width":1280,"height":720,"fps":30,"permissions":["view"]}"#;
        let parsed: ControlMsg = serde_json::from_str(old_welcome).unwrap();
        match parsed {
            ControlMsg::Welcome {
                codec,
                capabilities,
                ..
            } => {
                assert_eq!(codec, "h264");
                assert_eq!(capabilities, None);
            }
            other => panic!("expected welcome: {other:?}"),
        }
    }

    #[test]
    fn av1_10bit_hdr_negotiates_only_when_both_verified() {
        let host = NegotiationCaps::h264_baseline(3840, 2160, 60, 1)
            .with_verified_av1(3840, 2160, 60)
            .with_p010_codec("av1");
        let viewer = NegotiationCaps::h264_baseline(3840, 2160, 60, 1)
            .with_verified_av1(3840, 2160, 60)
            .with_p010_codec("av1");
        let p = negotiate_profile(&host, Some(&viewer));
        assert_eq!(p.codec, "av1");
        assert_eq!(p.pixel_format, "p010");
        assert!(p.hdr_passthrough);
        // Viewer 缺少已验证 AV1 时回落 H.264。
        let plain = NegotiationCaps::h264_baseline(3840, 2160, 60, 1).with_hdr_output();
        let p2 = negotiate_profile(&host, Some(&plain));
        assert_eq!(p2.codec, "h264");
    }
}
