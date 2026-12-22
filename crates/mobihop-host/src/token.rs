//! 短期 Session Token（G1）。
//!
//! 设计约束（ROADMAP §7.2「授权」）：
//! - Token **只绑定一个会话**：签名载荷里带 `sessionId`、`instanceId`、`deviceId`、
//!   权限位与过期时间；跨会话、跨实例、跨设备复用一律拒绝。
//! - 用**独立密钥**签名（`<data_dir>/host-token.key`，0600），不复用节点身份/隧道密钥。
//! - 只在内存中比对，不落盘、不进日志；拒绝原因以稳定错误码返回给审计。
//! - 默认 TTL 10 分钟，上限 60 分钟（`MAX_TTL_MS`），过期即失效。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey};
use mobihop_proto::NodeId;
use serde::{Deserialize, Serialize};

use crate::error::{HostError, HostResult};

/// 载荷版本前缀（升级 token 格式时递增）。
pub const TOKEN_VERSION: &str = "v1";
/// 默认有效期：10 分钟。
pub const DEFAULT_TTL_MS: u64 = 10 * 60 * 1000;
/// 有效期上限：60 分钟（超过按上限截断并记录）。
pub const MAX_TTL_MS: u64 = 60 * 60 * 1000;
/// 允许的签发时间偏移（避免刚签发的 token 因时钟抖动被判为「未来」）。
const CLOCK_SKEW_MS: u64 = 30_000;
const SIGN_PREFIX: &str = "mhop-session-token-v1|";
/// 密钥文件名（放在节点 data_dir 下；0600）。
pub const KEY_FILE: &str = "host-token.key";
/// Token 文本长度上限：畸形/超大输入直接判 Malformed（避免未验签就解码巨型载荷）。
const MAX_TOKEN_LEN: usize = 4096;

/// Session Token 可授予的权限位。
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum HostPermission {
    /// 读取终端输出 / 会话状态。
    TerminalRead,
    /// 向终端写入（还需同时持有控制器租约）。
    TerminalWrite,
    /// 创建 / 中断 / 终止会话、转移控制权。
    SessionControl,
    /// 启动 / 停止 Web 反代服务。
    WebProxy,
}

impl HostPermission {
    pub fn as_str(self) -> &'static str {
        match self {
            HostPermission::TerminalRead => "terminal_read",
            HostPermission::TerminalWrite => "terminal_write",
            HostPermission::SessionControl => "session_control",
            HostPermission::WebProxy => "web_proxy",
        }
    }
}

/// 签发时的作用域（调用方给出；`instanceId` 由签发器补齐）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionScope {
    pub session_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub permissions: Vec<HostPermission>,
}

/// Token 载荷（签名覆盖整个载荷）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionTokenClaims {
    pub session_id: String,
    pub instance_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub permissions: Vec<HostPermission>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: String,
    /// 签发节点 ID（hex；只用于审计与排障，不作为信任依据）。
    pub node_id: String,
}

impl SessionTokenClaims {
    /// 是否持有某权限位。
    pub fn permits(&self, permission: HostPermission) -> bool {
        self.permissions.contains(&permission)
    }

    /// 该 token 是否已过期。
    pub fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

/// Token 校验失败原因（稳定码，进审计）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("Token 格式非法")]
    Malformed,
    #[error("Token 签名无效")]
    BadSignature,
    #[error("Token 不属于本节点实例")]
    WrongInstance,
    #[error("Token 与会话不匹配（禁止跨会话复用）")]
    WrongSession,
    #[error("Token 已过期")]
    Expired,
    #[error("Token 绑定的设备不匹配")]
    WrongDevice,
    #[error("Token 缺少所需权限")]
    MissingPermission,
    #[error("Token 已被撤销")]
    Revoked,
}

impl TokenError {
    pub fn code(self) -> &'static str {
        match self {
            TokenError::Malformed => "token_malformed",
            TokenError::BadSignature => "token_bad_signature",
            TokenError::WrongInstance => "token_wrong_instance",
            TokenError::WrongSession => "token_wrong_session",
            TokenError::Expired => "token_expired",
            TokenError::WrongDevice => "token_wrong_device",
            TokenError::MissingPermission => "token_missing_permission",
            TokenError::Revoked => "token_revoked",
        }
    }
}

/// Phase 2：进程内共享的 token 撤销表（按整会话与按 nonce）。
///
/// 只存在内存中；节点重启后旧 token 仍受短 TTL 上限约束（≤60 分钟）。
#[derive(Debug, Default)]
pub struct TokenRevocationStore {
    revoked_sessions: RwLock<HashSet<String>>,
    revoked_nonces: RwLock<HashSet<String>>,
    /// 每个会话已签发的 nonce 集合：整会话撤销时逐个搬进 `revoked_nonces`，
    /// 这样之后即使解除会话撤销，旧 token 也永远不会复活（只允许重新签发新 token）。
    session_nonces: RwLock<HashMap<String, HashSet<String>>>,
}

impl TokenRevocationStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn register_issued(&self, session_id: &str, nonce: &str) {
        if session_id.is_empty() || nonce.is_empty() {
            return;
        }
        self.session_nonces
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(session_id.to_string())
            .or_default()
            .insert(nonce.to_string());
    }

    /// 撤销某个会话的全部 Session Token。
    pub fn revoke_session(&self, session_id: &str) {
        if session_id.is_empty() {
            return;
        }
        self.revoked_sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id.to_string());
        if let Some(nonces) = self
            .session_nonces
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id)
        {
            self.revoked_nonces
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .extend(nonces);
        }
    }

    /// 解除会话撤销（旧 token 已逐个撤销，不会复活；允许重新签发新 token）。
    pub fn unrevoke_session(&self, session_id: &str) -> bool {
        self.revoked_sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id)
    }

    /// 会话是否处于撤销态（新签发应被拒绝）。
    pub fn is_session_revoked(&self, session_id: &str) -> bool {
        self.revoked_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(session_id)
    }

    /// 按 token 的 nonce 精确撤销单个 token。
    pub fn revoke_nonce(&self, nonce: &str) {
        if nonce.is_empty() {
            return;
        }
        self.revoked_nonces
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(nonce.to_string());
    }

    pub fn is_nonce_revoked(&self, nonce: &str) -> bool {
        self.revoked_nonces
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(nonce)
    }

    pub fn is_revoked(&self, claims: &SessionTokenClaims) -> bool {
        self.is_session_revoked(&claims.session_id) || self.is_nonce_revoked(&claims.nonce)
    }
}

/// 签发器：持有签名私钥，只在本机进程内使用。
pub struct SessionTokenIssuer {
    key: IdentityKey,
    instance_id: String,
    revocations: Arc<TokenRevocationStore>,
}

impl std::fmt::Debug for SessionTokenIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 私钥不外泄：只打印节点 ID 与实例 ID。
        write!(
            f,
            "SessionTokenIssuer {{ node_id: {}, instance: {} }}",
            hex(&self.key.node_id().0),
            self.instance_id
        )
    }
}

impl SessionTokenIssuer {
    /// 用给定密钥与实例 ID 构造。
    pub fn new(key: IdentityKey, instance_id: impl Into<String>) -> HostResult<Self> {
        let instance_id = instance_id.into();
        if instance_id.trim().is_empty() {
            return Err(HostError::Invalid("instance_id 不能为空".into()));
        }
        Ok(Self {
            key,
            instance_id,
            revocations: Arc::new(TokenRevocationStore::new()),
        })
    }

    /// 从 data_dir 载入密钥；不存在则生成并安全落盘（0600，尽力）。
    pub fn load_or_generate(data_dir: &Path, instance_id: impl Into<String>) -> HostResult<Self> {
        let key = load_or_generate_key(data_dir)?;
        Self::new(key, instance_id)
    }

    pub fn node_id(&self) -> NodeId {
        self.key.node_id()
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// 签发 token（TTL 截断到 `[1ms, MAX_TTL_MS]`）。
    pub fn issue(&self, scope: &SessionScope, ttl_ms: u64, now_ms: u64) -> HostResult<String> {
        if scope.session_id.trim().is_empty() {
            return Err(HostError::Invalid("sessionId 不能为空".into()));
        }
        if scope.permissions.is_empty() {
            return Err(HostError::Invalid(
                "permissions 不能为空（最小权限：至少 terminal_read）".into(),
            ));
        }
        if self.revocations.is_session_revoked(&scope.session_id) {
            return Err(HostError::Invalid(
                "该会话的 Session Token 已被撤销，需先解除撤销后才能重新签发".into(),
            ));
        }
        let ttl_ms = ttl_ms.clamp(1, MAX_TTL_MS);
        let claims = SessionTokenClaims {
            session_id: scope.session_id.clone(),
            instance_id: self.instance_id.clone(),
            device_id: scope.device_id.clone(),
            permissions: scope.permissions.clone(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            nonce: crate::random_hex(12),
            node_id: hex(&self.key.node_id().0),
        };
        let payload = serde_json::to_vec(&claims)?;
        let encoded = URL_SAFE_NO_PAD.encode(payload);
        let signature = self.key.sign(signing_message(&encoded).as_bytes());
        self.revocations
            .register_issued(&claims.session_id, &claims.nonce);
        Ok(format!(
            "{TOKEN_VERSION}.{encoded}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }

    /// 用默认 TTL 签发。
    pub fn issue_default(&self, scope: &SessionScope, now_ms: u64) -> HostResult<String> {
        self.issue(scope, DEFAULT_TTL_MS, now_ms)
    }

    /// 导出只含公钥的校验器（可交给插件宿主 / 反代进程）。
    pub fn verifier(&self) -> SessionTokenVerifier {
        SessionTokenVerifier {
            public: self.key.public(),
            instance_id: self.instance_id.clone(),
            revocations: self.revocations.clone(),
        }
    }

    /// Phase 2：共享撤销表的句柄（撤销后已导出的校验器立即生效）。
    pub fn revocations(&self) -> Arc<TokenRevocationStore> {
        self.revocations.clone()
    }

    /// 撤销某会话已签发的全部 token。
    pub fn revoke_session(&self, session_id: &str) {
        self.revocations.revoke_session(session_id);
    }

    /// 按 nonce 撤销单个 token。
    pub fn revoke_nonce(&self, nonce: &str) {
        self.revocations.revoke_nonce(nonce);
    }
}

/// 校验器：只持有公钥，可安全放进任何宿主。
#[derive(Clone, Debug)]
pub struct SessionTokenVerifier {
    public: IdentityPublicKey,
    instance_id: String,
    revocations: Arc<TokenRevocationStore>,
}

impl SessionTokenVerifier {
    /// 校验签名、实例、会话与过期时间。
    pub fn verify(
        &self,
        token: &str,
        expected_session: &str,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        let mut parts = token.split('.');
        if token.len() > MAX_TOKEN_LEN {
            return Err(TokenError::Malformed);
        }
        let (Some(version), Some(encoded), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::Malformed);
        };
        if version != TOKEN_VERSION {
            return Err(TokenError::Malformed);
        }
        let signature = URL_SAFE_NO_PAD
            .decode(sig)
            .map_err(|_| TokenError::Malformed)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| TokenError::Malformed)?;
        self.public
            .verify(
                signing_message(encoded).as_bytes(),
                &mobihop_crypto::identity::Signature::from_bytes(signature),
            )
            .map_err(|_| TokenError::BadSignature)?;
        let payload = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| TokenError::Malformed)?;
        let claims: SessionTokenClaims =
            serde_json::from_slice(&payload).map_err(|_| TokenError::Malformed)?;
        if claims.instance_id != self.instance_id {
            return Err(TokenError::WrongInstance);
        }
        if expected_session.is_empty() || claims.session_id != expected_session {
            return Err(TokenError::WrongSession);
        }
        if claims.issued_at_ms > now_ms.saturating_add(CLOCK_SKEW_MS) {
            // 未来签发（不是我们签的，或时钟被拨动）→ 拒绝。
            return Err(TokenError::BadSignature);
        }
        if claims.expired(now_ms) {
            return Err(TokenError::Expired);
        }
        if self.revocations.is_revoked(&claims) {
            return Err(TokenError::Revoked);
        }
        Ok(claims)
    }

    /// 复查一份已解析 claims 是否仍然有效（过期 / 已撤销）。
    pub fn verify_claims_live(
        &self,
        claims: &SessionTokenClaims,
        now_ms: u64,
    ) -> Result<(), TokenError> {
        if claims.instance_id != self.instance_id {
            return Err(TokenError::WrongInstance);
        }
        if claims.expired(now_ms) {
            return Err(TokenError::Expired);
        }
        if self.revocations.is_revoked(claims) {
            return Err(TokenError::Revoked);
        }
        Ok(())
    }

    /// 校验并检查设备绑定。
    ///
    /// Phase 2：token 若绑定了设备，调用方**必须**提供实际设备 id 且完全一致；
    /// `device = None` 不再绕过绑定（原实现会放行）。
    pub fn verify_for_device(
        &self,
        token: &str,
        expected_session: &str,
        device: Option<&str>,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        let claims = self.verify(token, expected_session, now_ms)?;
        if let Some(bound) = claims.device_id.as_deref() {
            match device {
                Some(actual) if bound == actual => {}
                _ => return Err(TokenError::WrongDevice),
            }
        }
        Ok(claims)
    }

    /// 校验 + 设备绑定 + 权限位。
    pub fn verify_for_device_permission(
        &self,
        token: &str,
        expected_session: &str,
        device: Option<&str>,
        permission: HostPermission,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        let claims = self.verify_for_device(token, expected_session, device, now_ms)?;
        if !claims.permits(permission) {
            return Err(TokenError::MissingPermission);
        }
        Ok(claims)
    }

    /// 校验并检查权限位。
    pub fn verify_permission(
        &self,
        token: &str,
        expected_session: &str,
        permission: HostPermission,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        let claims = self.verify(token, expected_session, now_ms)?;
        if !claims.permits(permission) {
            return Err(TokenError::MissingPermission);
        }
        Ok(claims)
    }

    /// R5 WebProxy 网关专用：校验签名 / 实例 / 过期 / 权限位，会话 id 取自 token 载荷
    /// （不再要求调用方预先提供）。签名覆盖整个载荷，伪造的 sessionId 必然验签失败。
    /// 校验逻辑复用 [`Self::verify`]，把载荷里的 sessionId 作为 expected_session 传入。
    pub fn verify_webproxy(
        &self,
        token: &str,
        permission: HostPermission,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        // 未校验解析只用于取 sessionId 喂给 verify；信任决策完全在 verify 内。
        let session_id = self.peek_session_id(token)?;
        let claims = self.verify(token, &session_id, now_ms)?;
        if !claims.permits(permission) {
            return Err(TokenError::MissingPermission);
        }
        Ok(claims)
    }

    /// 从未校验载荷中读 sessionId，仅用于路由到 `verify`（不是信任决策）。
    pub fn peek_session_id(&self, token: &str) -> Result<String, TokenError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(TokenError::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(version), Some(encoded), Some(_sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::Malformed);
        };
        if version != TOKEN_VERSION {
            return Err(TokenError::Malformed);
        }
        let payload = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| TokenError::Malformed)?;
        let claims: SessionTokenClaims =
            serde_json::from_slice(&payload).map_err(|_| TokenError::Malformed)?;
        if claims.session_id.is_empty() {
            return Err(TokenError::Malformed);
        }
        Ok(claims.session_id)
    }
}

fn signing_message(encoded_payload: &str) -> String {
    format!("{SIGN_PREFIX}{encoded_payload}")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(KEY_FILE)
}

fn load_or_generate_key(data_dir: &Path) -> HostResult<IdentityKey> {
    let path = key_path(data_dir);
    if path.exists() {
        return read_key_retry(&path);
    }
    std::fs::create_dir_all(data_dir)
        .map_err(|e| HostError::Internal(format!("创建 token 密钥目录失败: {e}")))?;
    let key = IdentityKey::generate();
    let hex_key = hex(&key.to_bytes());
    // 先把完整内容写进同目录临时文件，再通过 hard_link 原子发布到最终文件名：
    // 并发启动时任何线程/进程看到 `host-token.key` 都必然是完整的 64 位 hex，
    // 不会读到 `create_new` 刚创建但尚未写入的空文件（半成品密钥）。
    let tmp_path = data_dir.join(format!(
        "{KEY_FILE}.{}.{}.tmp",
        std::process::id(),
        crate::random_hex(6)
    ));
    if let Err(err) = write_key_temp(&tmp_path, &hex_key) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    match std::fs::hard_link(&tmp_path, &path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp_path);
            Ok(key)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            // 另一个线程/进程先发布了密钥：直接读取它（原子发布保证内容完整）。
            let _ = std::fs::remove_file(&tmp_path);
            read_key_retry(&path)
        }
        Err(_) => {
            // 少数文件系统不支持硬链接：回退到 create_new + 写入，并靠 read_key_retry
            // 容忍并发窗口内短暂读到的空文件。
            let _ = std::fs::remove_file(&tmp_path);
            if create_key_file(&path, &hex_key)
                .map_err(|e| HostError::Internal(format!("创建 host-token.key 失败: {e}")))?
            {
                Ok(key)
            } else {
                read_key_retry(&path)
            }
        }
    }
}

fn write_key_temp(tmp_path: &Path, hex_key: &str) -> HostResult<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(tmp_path)
        .map_err(|e| HostError::Internal(format!("创建 host-token.key 临时文件失败: {e}")))?;
    file.write_all(hex_key.as_bytes())
        .map_err(|e| HostError::Internal(format!("写入 host-token.key 失败: {e}")))?;
    file.sync_all()
        .map_err(|e| HostError::Internal(format!("落盘 host-token.key 失败: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 回退路径：以 `create_new` 独占创建并写入。返回 `Ok(true)` 表示本次创建成功，
/// `Ok(false)` 表示文件已被并发者创建（调用方应读取现有文件）。
fn create_key_file(path: &Path, hex_key: &str) -> std::io::Result<bool> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(mut file) => {
            file.write_all(hex_key.as_bytes())?;
            file.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

/// 读取密钥；若文件刚刚被并发创建、内容尚未就绪（空文件或半截），短暂重试。
fn read_key_retry(path: &Path) -> HostResult<IdentityKey> {
    let mut last_err = None;
    for attempt in 0..50 {
        match read_key(path) {
            Ok(key) => return Ok(key),
            Err(err) => last_err = Some(err),
        }
        if attempt < 49 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    Err(last_err.unwrap_or_else(|| {
        HostError::Internal("并发创建的 host-token.key 在重试窗口内仍不可读".into())
    }))
}

fn read_key(path: &Path) -> HostResult<IdentityKey> {
    let text = std::fs::read_to_string(path)?;
    let bytes = decode_hex32(text.trim())
        .ok_or_else(|| HostError::Internal("host-token.key 不是 32 字节 hex".into()))?;
    Ok(IdentityKey::from_bytes(&bytes))
}

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in text.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issuer() -> SessionTokenIssuer {
        SessionTokenIssuer::new(IdentityKey::generate(), "inst-test").unwrap()
    }

    fn scope(session: &str) -> SessionScope {
        SessionScope {
            session_id: session.into(),
            device_id: Some("device-a".into()),
            permissions: vec![HostPermission::TerminalRead, HostPermission::TerminalWrite],
        }
    }

    #[test]
    fn issued_token_verifies_for_the_same_session() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        let token = issuer.issue_default(&scope("s1"), 1_000).unwrap();
        let claims = verifier.verify(&token, "s1", 1_000).unwrap();
        assert_eq!(claims.session_id, "s1");
        assert_eq!(claims.instance_id, "inst-test");
        assert!(claims.permits(HostPermission::TerminalWrite));
        assert!(!claims.permits(HostPermission::WebProxy));
    }

    #[test]
    fn token_is_rejected_for_another_session_instance_or_device() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        let token = issuer.issue_default(&scope("s1"), 1_000).unwrap();
        assert_eq!(
            verifier.verify(&token, "s2", 1_000).unwrap_err(),
            TokenError::WrongSession
        );
        assert_eq!(
            verifier
                .verify_for_device(&token, "s1", Some("device-b"), 1_000)
                .unwrap_err(),
            TokenError::WrongDevice
        );
        // 同一个密钥、**不同实例**的校验器：签名有效但实例不匹配。
        let key = || IdentityKey::from_bytes(&[7u8; 32]);
        let a = SessionTokenIssuer::new(key(), "inst-test").unwrap();
        let b = SessionTokenIssuer::new(key(), "inst-other").unwrap();
        let token = a.issue_default(&scope("s1"), 1_000).unwrap();
        assert_eq!(
            b.verifier().verify(&token, "s1", 1_000).unwrap_err(),
            TokenError::WrongInstance
        );
    }

    #[test]
    fn webproxy_gateway_token_verifies_permission_without_preknown_session() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        // 含 web_proxy 权限的 token：网关无需预先知道 sessionId，载荷内取即可校验。
        let mut web_scope = scope("gw-s1");
        web_scope.permissions = vec![HostPermission::WebProxy];
        let token = issuer.issue_default(&web_scope, 1_000).unwrap();
        let claims = verifier
            .verify_webproxy(&token, HostPermission::WebProxy, 1_100)
            .unwrap();
        assert_eq!(claims.session_id, "gw-s1");
        assert_eq!(verifier.peek_session_id(&token).unwrap(), "gw-s1");

        // 缺 web_proxy 权限（只有终端权限）→ MissingPermission。
        let terminal = issuer.issue_default(&scope("gw-s2"), 1_000).unwrap();
        assert_eq!(
            verifier
                .verify_webproxy(&terminal, HostPermission::WebProxy, 1_100)
                .unwrap_err(),
            TokenError::MissingPermission
        );
        // 过期 → Expired（用短 TTL 单独签发）。
        let short = issuer.issue(&web_scope, 500, 1_000).unwrap();
        assert_eq!(
            verifier
                .verify_webproxy(&short, HostPermission::WebProxy, 2_000)
                .unwrap_err(),
            TokenError::Expired
        );
        // 篡改载荷 → 验签失败（伪造 sessionId 不可能放行）。
        let mut parts: Vec<&str> = token.split('.').collect();
        let mut payload = parts[1].to_string();
        payload.push('A');
        parts[1] = payload.as_str();
        let forged = parts.join(".");
        assert!(verifier
            .verify_webproxy(&forged, HostPermission::WebProxy, 1_100)
            .is_err());
    }

    #[test]
    fn expired_and_forged_tokens_are_rejected() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        let token = issuer.issue(&scope("s1"), 500, 1_000).unwrap();
        assert!(verifier.verify(&token, "s1", 1_200).is_ok());
        assert_eq!(
            verifier.verify(&token, "s1", 1_500).unwrap_err(),
            TokenError::Expired
        );

        // 改一个载荷字符 → 签名不再匹配。
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered = {
            let mut payload = parts[1].to_string();
            payload.push('A');
            parts[1] = payload.as_str();
            parts.join(".")
        };
        assert_eq!(
            verifier.verify(&tampered, "s1", 1_100).unwrap_err(),
            TokenError::BadSignature
        );

        // 另一个密钥签的 token 也不行。
        let foreign = SessionTokenIssuer::new(IdentityKey::generate(), "inst-test").unwrap();
        let foreign_token = foreign.issue_default(&scope("s1"), 1_000).unwrap();
        assert_eq!(
            verifier.verify(&foreign_token, "s1", 1_100).unwrap_err(),
            TokenError::BadSignature
        );
    }

    #[test]
    fn permissions_are_enforced() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        let token = issuer.issue_default(&scope("s1"), 1_000).unwrap();
        assert!(verifier
            .verify_permission(&token, "s1", HostPermission::TerminalWrite, 1_100)
            .is_ok());
        assert_eq!(
            verifier
                .verify_permission(&token, "s1", HostPermission::SessionControl, 1_100)
                .unwrap_err(),
            TokenError::MissingPermission
        );
    }

    #[test]
    fn ttl_is_capped_and_empty_scope_rejected() {
        let issuer = issuer();
        let token = issuer.issue(&scope("s1"), MAX_TTL_MS * 10, 1_000).unwrap();
        let claims = issuer.verifier().verify(&token, "s1", 1_100).unwrap();
        assert_eq!(claims.expires_at_ms, 1_000 + MAX_TTL_MS);

        let mut empty = scope("s1");
        empty.permissions.clear();
        assert!(matches!(
            issuer.issue_default(&empty, 1_000),
            Err(HostError::Invalid(_))
        ));
    }

    #[test]
    fn key_is_persisted_per_data_dir() {
        let dir = crate::test_support::TempDir::new("token-key");
        let a = SessionTokenIssuer::load_or_generate(dir.path(), "inst").unwrap();
        let b = SessionTokenIssuer::load_or_generate(dir.path(), "inst").unwrap();
        assert_eq!(a.node_id(), b.node_id());
        let token = a.issue_default(&scope("s1"), 1_000).unwrap();
        assert!(b.verifier().verify(&token, "s1", 1_100).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "host-token.key 必须创建即 0600，实际 {mode:o}");
        }
    }

    #[test]
    fn concurrent_key_generation_agrees_on_one_key() {
        let dir = crate::test_support::TempDir::new("token-key-race");
        let mut handles = Vec::new();
        for _ in 0..8 {
            let path = dir.path().to_path_buf();
            handles.push(std::thread::spawn(move || {
                SessionTokenIssuer::load_or_generate(&path, "inst")
                    .unwrap()
                    .node_id()
            }));
        }
        let ids: Vec<NodeId> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(
            ids.windows(2).all(|w| w[0] == w[1]),
            "并发首次启动必须读到同一把密钥"
        );
    }

    #[test]
    fn oversized_tokens_are_rejected_before_decoding() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        let huge = format!("v1.{}.{}", "A".repeat(10_000), "B".repeat(10));
        assert_eq!(
            verifier.verify(&huge, "s1", 1_000).unwrap_err(),
            TokenError::Malformed
        );
        assert_eq!(
            verifier.peek_session_id(&huge).unwrap_err(),
            TokenError::Malformed
        );
        assert_eq!(
            verifier
                .verify_webproxy(&huge, HostPermission::WebProxy, 1_000)
                .unwrap_err(),
            TokenError::Malformed
        );
    }

    #[test]
    fn bound_token_rejects_missing_or_mismatched_device() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        let mut bound = scope("s1");
        bound.device_id = Some("dev-a".into());
        let token = issuer.issue_default(&bound, 1_000).unwrap();
        // Phase 2：绑定设备后，调用方不提供实际设备（None）也必须拒绝，不能绕过绑定。
        assert_eq!(
            verifier
                .verify_for_device(&token, "s1", None, 1_000)
                .unwrap_err(),
            TokenError::WrongDevice
        );
        assert_eq!(
            verifier
                .verify_for_device(&token, "s1", Some("dev-b"), 1_000)
                .unwrap_err(),
            TokenError::WrongDevice
        );
        let claims = verifier
            .verify_for_device(&token, "s1", Some("dev-a"), 1_000)
            .unwrap();
        assert_eq!(claims.device_id.as_deref(), Some("dev-a"));
    }

    #[test]
    fn revoked_tokens_are_rejected_and_never_resurrect() {
        let issuer = issuer();
        let verifier = issuer.verifier();
        let token1 = issuer.issue_default(&scope("s1"), 1_000).unwrap();
        issuer.revoke_session("s1");
        assert_eq!(
            verifier.verify(&token1, "s1", 1_000).unwrap_err(),
            TokenError::Revoked
        );
        assert!(issuer.issue_default(&scope("s1"), 1_000).is_err());
        // 解除会话撤销后旧 token 仍然无效（已逐个撤销），但允许签发新 token。
        assert!(issuer.revocations().unrevoke_session("s1"));
        assert_eq!(
            verifier.verify(&token1, "s1", 1_000).unwrap_err(),
            TokenError::Revoked
        );
        let token2 = issuer.issue_default(&scope("s1"), 1_000).unwrap();
        let claims = verifier.verify(&token2, "s1", 1_000).unwrap();
        issuer.revoke_nonce(&claims.nonce);
        assert_eq!(
            verifier.verify(&token2, "s1", 1_000).unwrap_err(),
            TokenError::Revoked
        );
        assert_eq!(
            verifier.verify_claims_live(&claims, 1_000).unwrap_err(),
            TokenError::Revoked
        );
    }
}
