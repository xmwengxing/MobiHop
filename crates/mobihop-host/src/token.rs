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
use std::sync::{Arc, Mutex};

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

/// 撤销表全局 nonce 条目硬上限（防御按 nonce 撤销接口被刷爆内存）。
const MAX_REVOCATION_NONCES: usize = 100_000;
/// 撤销表跟踪的会话 ID 上限。
const MAX_REVOCATION_SESSIONS: usize = 16_384;

#[derive(Debug, Default)]
struct RevocationState {
    revoked_sessions: HashSet<String>,
    /// nonce -> 原 token 过期时间（expires_at_ms）。token 自然过期后 verify 在过期分支即拒绝，
    /// 无需再在撤销表保留其 nonce，因此到期即可安全遗忘。
    revoked_nonces: HashMap<String, u64>,
    /// 每个会话已签发的 nonce 集合（nonce -> expires_at_ms）：整会话撤销时逐个搬进
    /// `revoked_nonces`，解除会话撤销后旧 token 也不会复活。
    session_nonces: HashMap<String, HashMap<String, u64>>,
    /// 见过的最大业务时间戳：作为惰性清理基准（与测试传入的固定时间轴兼容）。
    max_now_ms: u64,
    /// 上次全量清理已过期 nonce 时的 `max_now_ms`（避免每次签发都做 O(n) 全表扫描）。
    last_prune_ms: u64,
}

impl RevocationState {
    fn observe_time(&mut self, now_ms: u64) {
        if now_ms > self.max_now_ms {
            self.max_now_ms = now_ms;
        }
    }

    fn prune_expired_nonces(&mut self) {
        let now = self.max_now_ms;
        self.revoked_nonces.retain(|_, exp| *exp > now);
        self.session_nonces.retain(|_, nonces| {
            nonces.retain(|_, exp| *exp > now);
            !nonces.is_empty()
        });
    }

    fn enforce_caps(&mut self) {
        let total_nonces = self.revoked_nonces.len()
            + self
                .session_nonces
                .values()
                .map(HashMap::len)
                .sum::<usize>();
        if self.max_now_ms.saturating_sub(self.last_prune_ms) >= 10_000
            || total_nonces > MAX_REVOCATION_NONCES
        {
            self.prune_expired_nonces();
            self.last_prune_ms = self.max_now_ms;
        }
        let total_nonces = self.revoked_nonces.len()
            + self
                .session_nonces
                .values()
                .map(HashMap::len)
                .sum::<usize>();
        if total_nonces > MAX_REVOCATION_NONCES {
            // 收集所有 nonce 的过期时间并只保留最晚到期的一部分。
            let mut all: Vec<(String, u64)> = self
                .revoked_nonces
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            for nonces in self.session_nonces.values() {
                for (k, v) in nonces {
                    all.push((k.clone(), *v));
                }
            }
            all.sort_unstable_by_key(|(_, exp)| *exp);
            let keep_from = all.len().saturating_sub(MAX_REVOCATION_NONCES / 2);
            let keep: HashSet<&str> = all[keep_from..]
                .iter()
                .map(|(nonce, _)| nonce.as_str())
                .collect();
            self.revoked_nonces.retain(|k, _| keep.contains(k.as_str()));
            for nonces in self.session_nonces.values_mut() {
                nonces.retain(|k, _| keep.contains(k.as_str()));
            }
            self.session_nonces.retain(|_, nonces| !nonces.is_empty());
        }
        if self.revoked_sessions.len() > MAX_REVOCATION_SESSIONS {
            while self.revoked_sessions.len() > MAX_REVOCATION_SESSIONS {
                let Some(first) = self.revoked_sessions.iter().next().cloned() else {
                    break;
                };
                self.revoked_sessions.remove(&first);
            }
        }
    }
}

/// Phase 2：进程内共享的 token 撤销表（按整会话与按 nonce）。
///
/// 只存在内存中；节点重启后旧 token 仍受短 TTL 上限约束（≤60 分钟）。
/// nonce 记录携带原 token 过期时间并惰性清理，不随续签无限增长。
#[derive(Debug, Default)]
pub struct TokenRevocationStore {
    inner: Mutex<RevocationState>,
}

impl TokenRevocationStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RevocationState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn register_issued(&self, claims: &SessionTokenClaims) {
        if claims.session_id.is_empty() || claims.nonce.is_empty() {
            return;
        }
        let mut state = self.lock();
        state.observe_time(claims.issued_at_ms);
        state
            .session_nonces
            .entry(claims.session_id.clone())
            .or_default()
            .insert(claims.nonce.clone(), claims.expires_at_ms);
        state.enforce_caps();
    }

    /// 撤销某个会话的全部 Session Token。
    pub fn revoke_session(&self, session_id: &str) {
        if session_id.is_empty() {
            return;
        }
        let mut state = self.lock();
        state.revoked_sessions.insert(session_id.to_string());
        if let Some(nonces) = state.session_nonces.remove(session_id) {
            state.revoked_nonces.extend(nonces);
        }
        state.enforce_caps();
    }

    /// 解除会话撤销（旧 token 已逐个撤销，不会复活；允许重新签发新 token）。
    pub fn unrevoke_session(&self, session_id: &str) -> bool {
        self.lock().revoked_sessions.remove(session_id)
    }

    /// 会话是否处于撤销态（新签发应被拒绝）。
    pub fn is_session_revoked(&self, session_id: &str) -> bool {
        self.lock().revoked_sessions.contains(session_id)
    }

    /// 按 token 的 nonce 精确撤销单个 token（保留上限为最大 token 寿命）。
    pub fn revoke_nonce(&self, nonce: &str) {
        if nonce.is_empty() {
            return;
        }
        let mut state = self.lock();
        // 本签发器签出的任何 token 都满足 `issued_at <= max_now_ms`，故其过期时间
        // 不超过 `max_now_ms + MAX_TTL_MS`；用同一时间轴计算保留期，既不误清未过期
        // token 的撤销记录，也能在到期后安全遗忘。
        let base = if state.max_now_ms == 0 {
            crate::error::now_ms()
        } else {
            state.max_now_ms
        };
        let exp = base.saturating_add(MAX_TTL_MS);
        state.revoked_nonces.insert(nonce.to_string(), exp);
        state.enforce_caps();
    }

    /// 按已知过期时间撤销 nonce（供内部精确撤销已签发 token 使用）。
    pub fn revoke_nonce_until(&self, nonce: &str, expires_at_ms: u64) {
        if nonce.is_empty() {
            return;
        }
        let mut state = self.lock();
        if expires_at_ms > state.max_now_ms {
            state
                .revoked_nonces
                .insert(nonce.to_string(), expires_at_ms);
        }
        state.enforce_caps();
    }

    pub fn is_nonce_revoked(&self, nonce: &str) -> bool {
        self.lock().revoked_nonces.contains_key(nonce)
    }

    pub fn is_revoked(&self, claims: &SessionTokenClaims) -> bool {
        self.is_revoked_at(claims, claims.issued_at_ms)
    }

    fn is_revoked_at(&self, claims: &SessionTokenClaims, now_ms: u64) -> bool {
        let mut state = self.lock();
        state.observe_time(now_ms.max(claims.issued_at_ms));
        // 惰性清理仅在写锁内顺带执行，避免每次 verify 都做全表扫描。
        if state.revoked_nonces.len() > 4096 || state.session_nonces.len() > 1024 {
            state.prune_expired_nonces();
        }
        state.revoked_sessions.contains(&claims.session_id)
            || state.revoked_nonces.contains_key(&claims.nonce)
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
        self.revocations.register_issued(&claims);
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

    /// 按 token 中的过期时间精确撤销单个 token（避免无差别延长 nonce 驻留）。
    pub fn revoke_claims_token(&self, claims: &SessionTokenClaims) {
        self.revocations
            .revoke_nonce_until(&claims.nonce, claims.expires_at_ms);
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
        if self.revocations.is_revoked_at(&claims, now_ms) {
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
        if self.revocations.is_revoked_at(claims, now_ms) {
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
        // 旧版本生成的 host-token.key 在 Windows 上可能仍是继承的宽松 DACL：
        // 每次加载都做一次幂等收紧（尽力而为，失败降级告警不阻断启动）。
        tighten_key_permissions(&path);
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
    drop(file);
    // 在硬链接发布前收紧临时文件 ACL：NTFS 硬链接共享同一安全描述符，
    // 因此最终路径从出现的第一刻起就是收紧后的权限，不存在可读窗口。
    tighten_key_permissions(tmp_path);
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
            drop(file);
            tighten_key_permissions(path);
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

/// 收紧 `host-token.key` 文件权限：Unix `0600`；Windows 去继承并仅授
/// 当前进程用户 SID（完全控制）+ Administrators（完全控制）+ SYSTEM（读）。
///
/// 与 `mobihop-node/src/keystore.rs` 同一纪律：必须按 SID（而非用户名）授权，
/// 避免服务账户下 `%USERNAME%` 是 `HOST$` 机器账户导致 icacls 解析失败；
/// 收紧失败只降级告警，不阻断节点启动。
fn tighten_key_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(path = %path.display(), error = %err, "收紧 host-token.key 0600 权限失败");
        }
    }
    #[cfg(windows)]
    {
        if let Err(err) = restrict_windows_key_acl(path) {
            tracing::warn!(path = %path.display(), error = %err, "icacls 收紧 host-token.key ACL 失败（保留现有权限）");
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
}

#[cfg(windows)]
fn windows_system_tool(name: &str) -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let abs = PathBuf::from(root).join("System32").join(name);
    if abs.is_file() {
        abs
    } else {
        PathBuf::from(name)
    }
}

#[cfg(windows)]
fn current_process_user_sid() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new(windows_system_tool("whoami.exe"))
        .arg("/user")
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.split_whitespace()
        .find(|t| t.starts_with("S-1-"))
        .map(str::to_string)
}

#[cfg(windows)]
fn restrict_windows_key_acl(path: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // SID 形式不受系统显示语言影响：S-1-5-32-544 = Administrators，S-1-5-18 = LocalSystem。
    const ADMINISTRATORS_SID: &str = "*S-1-5-32-544:F";
    const SYSTEM_READ_SID: &str = "*S-1-5-18:R";

    let mut attempts: Vec<Vec<String>> = Vec::new();
    if let Some(sid) = current_process_user_sid() {
        attempts.push(vec![
            "/inheritance:r".into(),
            "/grant:r".into(),
            format!("*{sid}:F"),
            ADMINISTRATORS_SID.into(),
            SYSTEM_READ_SID.into(),
        ]);
        // SYSTEM 完全控制兜底（当本进程非交互管理员运行时也能保证服务后续可读写替换）。
        attempts.push(vec![
            "/inheritance:r".into(),
            "/grant:r".into(),
            format!("*{sid}:F"),
            ADMINISTRATORS_SID.into(),
            "*S-1-5-18:F".into(),
        ]);
    }
    // 无法解析当前用户 SID 时：保留继承同时至少不缩小现有属主权限，补 SYSTEM/Administrators。
    attempts.push(vec![
        "/grant".into(),
        "*S-1-5-18:R".into(),
        ADMINISTRATORS_SID.into(),
    ]);

    let icacls = windows_system_tool("icacls.exe");
    let mut last_err = String::new();
    for args in &attempts {
        match std::process::Command::new(&icacls)
            .arg(path)
            .args(args)
            .stdin(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => {
                last_err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            }
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(last_err)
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

    #[test]
    fn revocation_store_prunes_expired_nonces_and_caps_explicit_revoke() {
        let issuer = issuer();
        let verifier = issuer.verifier();

        // 短 TTL token：签发后撤销会话，解除会话撤销后旧 token 依然因 nonce 撤销被拒。
        let short = issuer.issue(&scope("s-short"), 500, 1_000).unwrap();
        issuer.revoke_session("s-short");
        assert!(issuer.revocations().unrevoke_session("s-short"));
        assert_eq!(
            verifier.verify(&short, "s-short", 1_100).unwrap_err(),
            TokenError::Revoked
        );
        assert_eq!(
            issuer
                .revocations()
                .inner
                .lock()
                .unwrap()
                .revoked_nonces
                .len(),
            1
        );

        // 时间推进超过该 token 的过期时间（1_500ms）并再触发新签发：过期 nonce 被惰性清理。
        let _ = issuer.issue(&scope("s-later"), 500, 20_000).unwrap();
        let revocations = issuer.revocations();
        let state = revocations.inner.lock().unwrap();
        assert!(
            state.revoked_nonces.is_empty(),
            "已过期 token 的撤销 nonce 应被清理，实际 {} 条",
            state.revoked_nonces.len()
        );
        drop(state);

        // 直接按字符串撤销的 nonce 也有过期上限，推进时间后会被清除而非永久驻留。
        issuer.revoke_nonce("manual-nonce");
        assert!(issuer.revocations().is_nonce_revoked("manual-nonce"));
        let _ = issuer
            .issue(&scope("s-future"), 500, 20_000 + MAX_TTL_MS + 60_000)
            .unwrap();
        assert!(
            !issuer.revocations().is_nonce_revoked("manual-nonce"),
            "超出最大保留窗口的手动撤销 nonce 必须被清理"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_key_file_acl_excludes_broad_inherited_access() {
        let dir = crate::test_support::TempDir::new("token-acl-win");
        let a = SessionTokenIssuer::load_or_generate(dir.path(), "inst-acl").unwrap();
        let path = dir.path().join(KEY_FILE);
        // 加载已存在密钥也应保持可读并幂等收紧 ACL。
        let b = SessionTokenIssuer::load_or_generate(dir.path(), "inst-acl").unwrap();
        assert_eq!(a.node_id(), b.node_id());

        let output = std::process::Command::new(super::windows_system_tool("icacls.exe"))
            .arg(&path)
            .output()
            .expect("运行 icacls 查询 ACL");
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        // 收紧后不应再保留 BUILTIN\Users 或 Everyone 的继承 ACE。
        assert!(!text.contains("Everyone:"), "ACL 不应包含 Everyone: {text}");
        assert!(
            !text.contains("BUILTIN\\Users:"),
            "ACL 不应包含 Users: {text}"
        );
    }
}
