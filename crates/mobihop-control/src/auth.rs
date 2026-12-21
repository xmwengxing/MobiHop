//! 迭代 5：云控制台认证、RBAC、会话与登录限速。
//!
//! 设计要点（对应开发计划 §3.5）：
//!
//! - **Argon2id** 口令哈希（`argon2` crate，PHC 字符串自带 salt 与参数）；
//! - 会话令牌：32 字节 CSPRNG → 只把 **BLAKE3 摘要**存库；Cookie 为
//!   `HttpOnly; Secure; SameSite=Strict; Path=/`（开发期回环地址允许非 Secure，
//!   由 `cookie_secure` 开关控制，**默认开启**）；
//! - **CSRF**：双提交式一次性 token 存库，`X-CSRF-Token` 必须与会话绑定一致；
//! - **登录限速**：按用户名 + IP 各自计数窗口（5 分钟 10 次），超限返回 429；
//! - **首启引导**：数据库无管理员时生成一次性口令（只写 `bootstrap-admin.txt`，0600，
//!   只含口令不含其它信息），首次登录**强制改密**后才能执行写操作；
//! - RBAC：`viewer` < `operator` < `admin`，服务端逐请求校验（**不依赖前端隐藏**）。
//!
//! 绝不把口令 / 会话令牌 / 明文 token 写入日志或审计 detail。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::db::read_user_row as read_user;
use crate::store::{StoreError, UserRecord};

/// 会话有效期（12 小时，滑动续期但不超过 `ABSOLUTE_SESSION_MS`）。
pub const SESSION_TTL_MS: u64 = 12 * 3600 * 1000;
/// 会话绝对上限（7 天，即使持续活跃也必须重新登录）。
pub const ABSOLUTE_SESSION_MS: u64 = 7 * 24 * 3600 * 1000;
/// 登录失败窗口。
pub const LOGIN_WINDOW_MS: u64 = 5 * 60 * 1000;
/// 窗口内最多失败次数。
pub const LOGIN_MAX_ATTEMPTS: usize = 10;

/// RBAC 角色。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer = 0,
    Operator = 1,
    Admin = 2,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

/// 认证 / 授权错误。
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("未登录")]
    Unauthenticated,
    #[error("会话已过期")]
    Expired,
    #[error("权限不足（需要 {required}）")]
    Forbidden { required: &'static str },
    #[error("CSRF 校验失败")]
    Csrf,
    #[error("登录尝试过于频繁，请稍后再试")]
    RateLimited,
    #[error("用户名或口令错误")]
    BadCredentials,
    #[error("必须先修改初始口令")]
    MustChangePassword,
    #[error("账号已禁用")]
    Disabled,
    #[error("{0}")]
    BadRequest(String),
    #[error("存储错误：{0}")]
    Store(String),
}

impl From<StoreError> for AuthError {
    fn from(e: StoreError) -> Self {
        Self::Store(e.to_string())
    }
}

impl From<rusqlite::Error> for AuthError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(format!("sqlite: {e}"))
    }
}

/// 当前请求的调用者（由中间件注入 `Extension`）。
#[derive(Clone, Debug)]
pub struct Principal {
    pub user_id: String,
    pub username: String,
    pub role: Role,
    pub must_change: bool,
    pub csrf_token: String,
    pub session_digest: String,
}

impl Principal {
    pub fn require(&self, role: Role) -> Result<(), AuthError> {
        if self.role >= role {
            Ok(())
        } else {
            Err(AuthError::Forbidden {
                required: role.as_str(),
            })
        }
    }

    /// 写操作前置条件：必须已完成改密。
    pub fn require_writable(&self) -> Result<(), AuthError> {
        if self.must_change {
            Err(AuthError::MustChangePassword)
        } else {
            Ok(())
        }
    }
}

/// 认证配置。
#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// 生产部署（HTTPS）下必须在 Cookie 上置 `Secure`；回环 HTTP 调试可关闭。
    pub cookie_secure: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            cookie_secure: true,
        }
    }
}

/// 认证持久层 + 限速器。
pub struct AuthStore {
    conn: Mutex<rusqlite::Connection>,
    config: AuthConfig,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 32 字节随机 → 十六进制（会话令牌 / CSRF / 一次性口令载体）。
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// 令牌摘要：**只存摘要**，明文只在创建时返回一次。
pub fn token_digest(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

/// 口令哈希（Argon2id，默认参数：m=19MiB, t=2, p=1）。
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    if password.chars().count() < 8 {
        return Err(AuthError::BadRequest("口令至少 8 个字符".into()));
    }
    let salt = SaltString::generate(&mut rand::thread_rng());
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::BadRequest(format!("口令哈希失败: {e}")))
}

/// 用户不存在时的占位哈希：首次使用时用真实参数现算一次，保证是合法的 Argon2id PHC
/// 字符串，`verify_password` 会真正跑完整 Argon2 校验而不是在解析失败处立刻返回。
fn dummy_password_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("mobihop-dummy-password-for-timing-equalization").unwrap_or_else(|_| {
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$8sJ0YQ0mBz0G7HcJ0oP0m0k0n0Q0"
                .into()
        })
    })
}

/// 口令校验（恒定时间比较由 `argon2` 内部完成；解析失败按「不匹配」处理）。
pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

impl AuthStore {
    /// 打开（复用控制面的同一个数据库连接文件；独立连接以隔离锁竞争）。
    pub fn open(db_path: &Path, config: AuthConfig) -> Result<Arc<Self>, AuthError> {
        let conn = rusqlite::Connection::open(db_path)?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            config,
        }))
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// 用户数（首启引导判据）。
    pub fn user_count(&self) -> Result<usize, AuthError> {
        let conn = lock(&self.conn);
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(n.max(0) as usize)
    }

    /// 创建用户（管理员建号 / 首启引导）。
    pub fn create_user(
        &self,
        username: &str,
        password: &str,
        role: Role,
        must_change: bool,
    ) -> Result<UserRecord, AuthError> {
        let name = username.trim();
        if name.chars().count() < 3 || name.chars().count() > 64 {
            return Err(AuthError::BadRequest("用户名长度需为 3–64 个字符".into()));
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        {
            return Err(AuthError::BadRequest(
                "用户名只允许字母、数字与 . _ - @".into(),
            ));
        }
        let hash = hash_password(password)?;
        let rec = UserRecord {
            id: random_hex(8),
            username: name.to_string(),
            role: role.as_str().to_string(),
            password_hash: hash,
            created_at_ms: now_ms(),
            disabled: false,
            must_change,
        };
        let conn = lock(&self.conn);
        conn.execute(
            "INSERT INTO users (id, username, role, password_hash, created_at_ms, disabled, must_change) \
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                rec.id,
                rec.username,
                rec.role,
                rec.password_hash,
                rec.created_at_ms as i64,
                i64::from(must_change)
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                AuthError::BadRequest(format!("用户名已存在: {name}"))
            }
            other => AuthError::Store(other.to_string()),
        })?;
        Ok(rec)
    }

    pub fn list_users(&self) -> Result<Vec<UserRecord>, AuthError> {
        let conn = lock(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, username, role, password_hash, created_at_ms, disabled, must_change \
             FROM users ORDER BY username",
        )?;
        let rows = stmt.query_map([], read_user)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn user_by_name(&self, username: &str) -> Result<Option<UserRecord>, AuthError> {
        let conn = lock(&self.conn);
        let user = conn
            .query_row(
                "SELECT id, username, role, password_hash, created_at_ms, disabled, must_change \
                 FROM users WHERE username = ?1",
                params![username],
                read_user,
            )
            .optional()?;
        Ok(user)
    }

    fn user_by_id(&self, id: &str) -> Result<Option<UserRecord>, AuthError> {
        let conn = lock(&self.conn);
        Ok(conn
            .query_row(
                "SELECT id, username, role, password_hash, created_at_ms, disabled, must_change \
                 FROM users WHERE id = ?1",
                params![id],
                read_user,
            )
            .optional()?)
    }

    /// 记录一次登录尝试（成功与失败都记，用于限速与告警排查；不含口令）。
    fn record_attempt(&self, username: &str, ok: bool, ip: &str) -> Result<(), AuthError> {
        let conn = lock(&self.conn);
        conn.execute(
            "INSERT INTO login_attempts (at_ms, username, ok, ip) VALUES (?1, ?2, ?3, ?4)",
            params![now_ms() as i64, username, i64::from(ok), ip],
        )?;
        Ok(())
    }

    /// 窗口内的失败次数（按用户名 + 按 IP 取较大者）。
    pub fn recent_failures(&self, username: &str, ip: &str) -> Result<(usize, usize), AuthError> {
        let since = now_ms().saturating_sub(LOGIN_WINDOW_MS) as i64;
        let conn = lock(&self.conn);
        let by_user: i64 = conn.query_row(
            "SELECT COUNT(*) FROM login_attempts WHERE ok = 0 AND at_ms >= ?1 AND username = ?2",
            params![since, username],
            |r| r.get(0),
        )?;
        let by_ip: i64 = conn.query_row(
            "SELECT COUNT(*) FROM login_attempts WHERE ok = 0 AND at_ms >= ?1 AND ip = ?2",
            params![since, ip],
            |r| r.get(0),
        )?;
        Ok((by_user.max(0) as usize, by_ip.max(0) as usize))
    }

    /// 登录：限速检查 → 口令校验 → 建会话（返回明文会话令牌 + CSRF token）。
    ///
    /// 返回的明文令牌**只在这一刻存在于内存**，随后只以摘要入库。
    pub fn login(
        &self,
        username: &str,
        password: &str,
        ip: &str,
        user_agent: &str,
    ) -> Result<(String, String, Principal), AuthError> {
        let name = username.trim();
        let (by_user, by_ip) = self.recent_failures(name, ip)?;
        if by_user >= LOGIN_MAX_ATTEMPTS || by_ip >= LOGIN_MAX_ATTEMPTS {
            return Err(AuthError::RateLimited);
        }
        let Some(user) = self.user_by_name(name)? else {
            // 用户不存在也走一次真实哈希，避免按响应时间枚举账号。
            let _ = verify_password(dummy_password_hash(), password);
            self.record_attempt(name, false, ip)?;
            return Err(AuthError::BadCredentials);
        };
        // 先验密再判断账号是否停用：口令错误时与「账号不存在」返回完全一致的结果，
        // 避免未认证调用方通过 Disabled / BadCredentials 的差异探测账号状态。
        if !verify_password(&user.password_hash, password) {
            self.record_attempt(name, false, ip)?;
            return Err(AuthError::BadCredentials);
        }
        if user.disabled {
            self.record_attempt(name, false, ip)?;
            return Err(AuthError::Disabled);
        }
        self.record_attempt(name, true, ip)?;

        let role = Role::parse(&user.role).unwrap_or(Role::Viewer);
        let session_token = random_hex(32);
        let session_digest = token_digest(&session_token);
        let csrf_token = random_hex(24);
        let now = now_ms();
        {
            let conn = lock(&self.conn);
            conn.execute(
                "INSERT INTO sessions (token_digest, user_id, created_at_ms, last_seen_ms, \
                     expires_at_ms, user_agent, ip) VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6)",
                params![
                    &session_digest,
                    user.id,
                    now as i64,
                    (now + SESSION_TTL_MS) as i64,
                    truncate(user_agent, 160),
                    truncate(ip, 64)
                ],
            )?;
            // CSRF token 与摘要一起放在 settings 表（按会话摘要索引），避免新增列迁移。
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
                params![format!("csrf:{session_digest}"), csrf_token],
            )?;
        }
        let principal = Principal {
            user_id: user.id,
            username: user.username,
            role,
            must_change: user.must_change,
            csrf_token: csrf_token.clone(),
            session_digest,
        };
        Ok((session_token, csrf_token, principal))
    }

    /// 校验会话（滑动续期；过期返回 `Expired`）。
    pub fn authenticate(&self, session_token: &str) -> Result<Principal, AuthError> {
        let digest = token_digest(session_token);
        let now = now_ms();
        let conn = lock(&self.conn);
        let row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT user_id, created_at_ms, expires_at_ms FROM sessions \
                 WHERE token_digest = ?1",
                params![digest],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((user_id, created, expires)) = row else {
            return Err(AuthError::Unauthenticated);
        };
        if (now as i64) >= expires
            || now.saturating_sub(created.max(0) as u64) > ABSOLUTE_SESSION_MS
        {
            conn.execute(
                "DELETE FROM sessions WHERE token_digest = ?1",
                params![digest],
            )?;
            conn.execute(
                "DELETE FROM settings WHERE key = ?1",
                params![format!("csrf:{digest}")],
            )?;
            return Err(AuthError::Expired);
        }
        let csrf: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![format!("csrf:{digest}")],
                |r| r.get(0),
            )
            .optional()?;
        // 滑动续期：最长到「创建 + 绝对上限」。
        let renewed = ((now + SESSION_TTL_MS) as i64).min(created + ABSOLUTE_SESSION_MS as i64);
        conn.execute(
            "UPDATE sessions SET last_seen_ms = ?1, expires_at_ms = ?2 WHERE token_digest = ?3",
            params![now as i64, renewed, digest],
        )?;
        drop(conn);

        let Some(user) = self.user_by_id(&user_id)? else {
            return Err(AuthError::Unauthenticated);
        };
        if user.disabled {
            return Err(AuthError::Disabled);
        }
        Ok(Principal {
            user_id: user.id,
            username: user.username,
            role: Role::parse(&user.role).unwrap_or(Role::Viewer),
            must_change: user.must_change,
            csrf_token: csrf.unwrap_or_default(),
            session_digest: digest,
        })
    }

    /// 注销：删除会话与 CSRF token。
    pub fn logout(&self, session_token: &str) -> Result<(), AuthError> {
        let digest = token_digest(session_token);
        let conn = lock(&self.conn);
        conn.execute(
            "DELETE FROM sessions WHERE token_digest = ?1",
            params![digest],
        )?;
        conn.execute(
            "DELETE FROM settings WHERE key = ?1",
            params![format!("csrf:{digest}")],
        )?;
        Ok(())
    }

    /// 改密（旧口令必须正确；成功后清除 `must_change` 并**吊销其它会话**）。
    pub fn change_password(
        &self,
        user_id: &str,
        old_password: &str,
        new_password: &str,
        keep_digest: &str,
    ) -> Result<(), AuthError> {
        let Some(user) = self.user_by_id(user_id)? else {
            return Err(AuthError::Unauthenticated);
        };
        if !verify_password(&user.password_hash, old_password) {
            return Err(AuthError::BadCredentials);
        }
        if new_password == old_password {
            return Err(AuthError::BadRequest("新口令不能与旧口令相同".into()));
        }
        let hash = hash_password(new_password)?;
        let conn = lock(&self.conn);
        conn.execute(
            "UPDATE users SET password_hash = ?1, must_change = 0 WHERE id = ?2",
            params![hash, user_id],
        )?;
        // 改密后其它会话失效（保留当前会话，避免把自己踢下线），同步清理其 CSRF 记录。
        conn.execute(
            "DELETE FROM settings WHERE key IN (\
                 SELECT 'csrf:' || token_digest FROM sessions \
                 WHERE user_id = ?1 AND token_digest != ?2\
             )",
            params![user_id, keep_digest],
        )?;
        conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token_digest != ?2",
            params![user_id, keep_digest],
        )?;
        Ok(())
    }

    /// 启用 / 禁用账号（禁止禁用最后一个可用管理员）。
    pub fn set_disabled(&self, user_id: &str, disabled: bool) -> Result<(), AuthError> {
        let conn = lock(&self.conn);
        if disabled {
            let admins: i64 = conn.query_row(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?1",
                params![user_id],
                |r| r.get(0),
            )?;
            if admins == 0 {
                return Err(AuthError::BadRequest("至少需要保留一个启用的管理员".into()));
            }
        }
        let changed = conn.execute(
            "UPDATE users SET disabled = ?1 WHERE id = ?2",
            params![i64::from(disabled), user_id],
        )?;
        if changed == 0 {
            return Err(AuthError::BadRequest("用户不存在".into()));
        }
        if disabled {
            conn.execute(
                "DELETE FROM settings WHERE key IN (\
                     SELECT 'csrf:' || token_digest FROM sessions WHERE user_id = ?1\
                 )",
                params![user_id],
            )?;
            conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        }
        Ok(())
    }

    /// 清理过期会话、孤儿 CSRF 与陈旧登录记录（由心跳巡检调用）。
    pub fn prune(&self) -> Result<usize, AuthError> {
        let now = now_ms() as i64;
        let conn = lock(&self.conn);
        let sessions = conn.execute(
            "DELETE FROM sessions WHERE expires_at_ms <= ?1",
            params![now],
        )?;
        conn.execute(
            "DELETE FROM settings WHERE key LIKE 'csrf:%' \
             AND substr(key, 6) NOT IN (SELECT token_digest FROM sessions)",
            [],
        )?;
        let since = now - 7 * 24 * 3600 * 1000;
        conn.execute(
            "DELETE FROM login_attempts WHERE at_ms < ?1",
            params![since],
        )?;
        Ok(sessions)
    }

    /// 是否仍处于首启引导状态（无任何用户，或尚无完成首次改密的启用账号）。
    pub fn bootstrap_required(&self) -> Result<bool, AuthError> {
        let conn = lock(&self.conn);
        let ready: i64 = conn.query_row(
            "SELECT COUNT(*) FROM users WHERE disabled = 0 AND must_change = 0",
            [],
            |r| r.get(0),
        )?;
        Ok(ready == 0)
    }

    /// 会话数（总览页展示）。
    pub fn active_sessions(&self) -> Result<usize, AuthError> {
        let conn = lock(&self.conn);
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE expires_at_ms > ?1",
            params![now_ms() as i64],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as usize)
    }
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// 首启引导：库为空时创建管理员，把**一次性口令**写入 `data_dir/bootstrap-admin.txt`（0600）。
///
/// 返回 `Some((username, path))` 表示本次生成了引导凭据；口令明文**不进日志**。
pub fn bootstrap_admin(
    auth: &AuthStore,
    data_dir: &Path,
) -> Result<Option<(String, PathBuf)>, AuthError> {
    if auth.user_count()? > 0 {
        return Ok(None);
    }
    let path = data_dir.join("bootstrap-admin.txt");
    // 已存在则沿用（避免重启生成第二份、也避免覆盖用户已改过的记录）。
    if path.exists() {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let username = text
            .lines()
            .find_map(|l| l.strip_prefix("username=").map(str::to_string))
            .unwrap_or_else(|| "admin".to_string());
        let password = text
            .lines()
            .find_map(|l| l.strip_prefix("password=").map(str::to_string))
            .unwrap_or_default();
        if !password.is_empty() {
            // 库为空但文件存在（上次启动未提交）：按文件重建账号（传播错误，避免静默无管理员）。
            auth.create_user(&username, &password, Role::Admin, true)?;
            return Ok(Some((username, path)));
        }
    }
    let password = generate_passphrase();
    let username = "admin".to_string();
    auth.create_user(&username, &password, Role::Admin, true)?;
    let body = format!(
        "# MobiHop 云控制台首启凭据（首次登录后**必须**改密）\n\
         # 本文件含一次性口令，改密成功后请删除。\n\
         url=/\nusername={username}\npassword={password}\n"
    );
    write_private(&path, &body)?;
    Ok(Some((username, path)))
}

/// 生成 4 组 4 字符口令（31 字符字母表，避开易混淆字符；熵约 79 bit）。
pub fn generate_passphrase() -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    let len = ALPHABET.len() as u32;
    // 拒绝采样消除取模偏差：只接受落在 31 的整数倍区间内的随机值。
    let zone = u32::MAX - (u32::MAX % len);
    let mut next_idx = || loop {
        let v = rng.next_u32();
        if v < zone {
            break (v % len) as usize;
        }
    };
    let mut groups = Vec::new();
    for _ in 0..4 {
        let mut g = String::new();
        for _ in 0..4 {
            g.push(ALPHABET[next_idx()] as char);
        }
        groups.push(g);
    }
    groups.join("-")
}

/// 以 0600 权限写敏感文本文件。
pub fn write_private(path: &Path, body: &str) -> Result<(), AuthError> {
    write_private_bytes(path, body.as_bytes())
}

/// 以 0600 权限写敏感字节文件（Unix 创建即 0600，消除先写 0644 再 chmod 的竞态窗口）。
pub fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| AuthError::Store(format!("创建目录失败: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| AuthError::Store(format!("打开私有文件失败: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| AuthError::Store(format!("写私有文件失败: {e}")))?;
        file.sync_all()
            .map_err(|e| AuthError::Store(format!("刷盘私有文件失败: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).map_err(|e| AuthError::Store(format!("写文件失败: {e}")))?;
    }
    restrict_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<(), AuthError> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .map_err(|e| AuthError::Store(e.to_string()))?
        .permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms).map_err(|e| AuthError::Store(e.to_string()))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<(), AuthError> {
    // Windows：目录本身位于 `data_dir`（受 ACL 保护）；此处不做额外 ACL 改写，
    // 避免在无管理员权限时调用 icacls 失败阻断启动。文档中明确该文件的敏感性。
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Arc<AuthStore> {
        let dir =
            std::env::temp_dir().join(format!("mh-auth-{}-{}", std::process::id(), random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("control.db");
        let s = crate::db::SqliteStore::open(&db).unwrap();
        drop(s);
        AuthStore::open(&db, AuthConfig::default()).unwrap()
    }

    #[test]
    fn argon2id_hash_roundtrip_and_rejects_wrong_password() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"), "必须是 Argon2id: {h}");
        assert!(verify_password(&h, "correct horse battery"));
        assert!(!verify_password(&h, "wrong password"));
        assert!(!verify_password("not-a-hash", "x"));
        assert!(hash_password("short").is_err(), "口令长度必须校验");
    }

    #[test]
    fn login_creates_session_and_csrf_bound_to_it() {
        let s = store();
        s.create_user("admin", "init-pass-123", Role::Admin, false)
            .unwrap();
        let (token, csrf, p) = s
            .login("admin", "init-pass-123", "127.0.0.1", "ua")
            .unwrap();
        assert_eq!(p.role, Role::Admin);
        assert_eq!(p.username, "admin");
        assert!(!csrf.is_empty());
        let authed = s.authenticate(&token).unwrap();
        assert_eq!(authed.csrf_token, csrf);
        assert_eq!(s.active_sessions().unwrap(), 1);
        s.logout(&token).unwrap();
        assert!(matches!(
            s.authenticate(&token),
            Err(AuthError::Unauthenticated)
        ));
    }

    #[test]
    fn wrong_password_is_counted_and_rate_limited() {
        let s = store();
        s.create_user("bob", "pass-for-bob", Role::Viewer, false)
            .unwrap();
        for _ in 0..LOGIN_MAX_ATTEMPTS {
            assert!(matches!(
                s.login("bob", "nope", "10.0.0.1", "ua"),
                Err(AuthError::BadCredentials)
            ));
        }
        // 即使口令正确，超限后也必须拒绝。
        assert!(matches!(
            s.login("bob", "pass-for-bob", "10.0.0.1", "ua"),
            Err(AuthError::RateLimited)
        ));
    }

    #[test]
    fn unknown_user_does_not_leak_existence() {
        let s = store();
        let err = s.login("ghost", "whatever", "10.0.0.2", "ua").unwrap_err();
        assert!(matches!(err, AuthError::BadCredentials));
    }

    #[test]
    fn role_ordering_matches_rbac_matrix() {
        assert!(Role::Admin > Role::Operator);
        assert!(Role::Operator > Role::Viewer);
        assert_eq!(Role::parse("ADMIN"), Some(Role::Admin));
        assert_eq!(Role::parse("root"), None);
    }

    #[test]
    fn change_password_revokes_other_sessions_and_clears_must_change() {
        let s = store();
        let u = s
            .create_user("carol", "initial-pass", Role::Admin, true)
            .unwrap();
        let (t1, _, p1) = s.login("carol", "initial-pass", "127.0.0.1", "ua").unwrap();
        assert!(p1.must_change);
        assert!(matches!(
            p1.require_writable(),
            Err(AuthError::MustChangePassword)
        ));
        let (t2, _, _) = s.login("carol", "initial-pass", "127.0.0.1", "ua").unwrap();
        s.change_password(&u.id, "initial-pass", "brand-new-pass", &token_digest(&t1))
            .unwrap();
        assert!(s.authenticate(&t1).unwrap().require_writable().is_ok());
        assert!(matches!(
            s.authenticate(&t2),
            Err(AuthError::Unauthenticated)
        ));
        // 旧口令失效。
        assert!(matches!(
            s.login("carol", "initial-pass", "127.0.0.1", "ua"),
            Err(AuthError::BadCredentials)
        ));
    }

    #[test]
    fn cannot_disable_last_admin() {
        let s = store();
        let a = s
            .create_user("root", "root-pass-1", Role::Admin, false)
            .unwrap();
        assert!(s.set_disabled(&a.id, true).is_err());
        assert!(s.set_disabled(&a.id, false).is_ok());
        s.create_user("root2", "root-pass-2", Role::Admin, false)
            .unwrap();
        assert!(s.set_disabled(&a.id, true).is_ok());
    }

    #[test]
    fn bootstrap_creates_admin_once_with_private_file() {
        let dir =
            std::env::temp_dir().join(format!("mh-boot-{}-{}", std::process::id(), random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("control.db");
        drop(crate::db::SqliteStore::open(&db).unwrap());
        let auth = AuthStore::open(&db, AuthConfig::default()).unwrap();
        let first = bootstrap_admin(&auth, &dir).unwrap().expect("首次应生成");
        assert_eq!(first.0, "admin");
        let text = std::fs::read_to_string(&first.1).unwrap();
        let password = text
            .lines()
            .find_map(|l| l.strip_prefix("password="))
            .unwrap()
            .to_string();
        assert!(password.split('-').count() >= 4);
        // 能用该口令登录，且被要求改密。
        let (_, _, p) = auth.login("admin", &password, "127.0.0.1", "ua").unwrap();
        assert!(p.must_change);
        assert_eq!(p.role, Role::Admin);
        // 再次调用不重建、不覆盖（文件仍在，内容不变）。
        assert!(bootstrap_admin(&auth, &dir).unwrap().is_none());
        assert!(std::fs::read_to_string(&first.1)
            .unwrap()
            .contains(&password));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_pruning_removes_expired_rows() {
        let s = store();
        s.create_user("dave", "dave-pass-1", Role::Viewer, false)
            .unwrap();
        let (token, _, _) = s.login("dave", "dave-pass-1", "127.0.0.1", "ua").unwrap();
        {
            let conn = lock(&s.conn);
            conn.execute(
                "UPDATE sessions SET expires_at_ms = 1 WHERE token_digest = ?1",
                params![token_digest(&token)],
            )
            .unwrap();
        }
        assert_eq!(s.prune().unwrap(), 1);
        assert!(matches!(
            s.authenticate(&token),
            Err(AuthError::Unauthenticated) | Err(AuthError::Expired)
        ));
    }
}

/* ------------------------------------------------------------------ */
/* 迭代 6：全局请求限速（内存滑动窗口）                                   */
/* ------------------------------------------------------------------ */

/// 通用内存滑动窗口限速器（按字符串键计数；线程安全）。
///
/// 用途：云控制台**所有**已认证 API 请求按会话摘要限速，防止
/// 凭据Stuffing / 脚本刷接口 / 暴力探测。键用会话摘要而非 IP
/// （反向代理后 IP 不可靠且可伪造）；未登录请求由登录限速单独覆盖。
///
/// 设计：
/// - 固定窗口（window_ms）计数，超限返回 false；
/// - 窗口滚动时自动重置（惰性：下次请求发现过期即清空）；
/// - 内存上限：超过 `MAX_TRACKED_KEYS` 时清理最旧条目，防内存无限增长。
#[derive(Debug)]
pub struct RateLimiter {
    window_ms: u64,
    max: usize,
    entries: Mutex<std::collections::HashMap<String, (u64, usize)>>,
}

const MAX_TRACKED_KEYS: usize = 4096;

impl RateLimiter {
    pub fn new(window_ms: u64, max: usize) -> Self {
        Self {
            window_ms,
            max,
            entries: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// 记录一次请求；返回 `true` 表示允许，`false` 表示超限（429）。
    pub fn allow(&self, key: &str) -> bool {
        let now = now_ms();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get_mut(key);
        let allowed = match entry {
            Some((start, count)) if now.saturating_sub(*start) < self.window_ms => {
                if *count >= self.max {
                    false
                } else {
                    *count += 1;
                    true
                }
            }
            _ => {
                map.insert(key.to_string(), (now, 1));
                true
            }
        };
        // 内存上限：超限时清掉所有已过期窗口，仍超限则清空全部（保守放行一次好过 OOM）。
        if map.len() > MAX_TRACKED_KEYS {
            map.retain(|_, (start, _)| now.saturating_sub(*start) < self.window_ms);
            if map.len() > MAX_TRACKED_KEYS {
                map.clear();
            }
        }
        allowed
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;

    #[test]
    fn allows_up_to_max_then_rejects() {
        let l = RateLimiter::new(60_000, 3);
        assert!(l.allow("s1"));
        assert!(l.allow("s1"));
        assert!(l.allow("s1"));
        assert!(!l.allow("s1"), "第 4 次应被拒");
        assert!(l.allow("s2"), "不同键不受影响");
    }

    #[test]
    fn window_expiry_resets_counter() {
        // 窗口取 5s、等待 5.1s：全量 `cargo test` 并行且机器高负载时，两次调用之间的
        // 调度抖动可能达到数百毫秒；200ms 窗口曾让「窗口内应拒绝」随机变成
        // 「窗口早已过期」。窗口必须显著大于测试进程的最大调度停顿。
        let l = RateLimiter::new(5_000, 1);
        assert!(l.allow("k"));
        assert!(!l.allow("k"), "窗口内应拒绝");
        std::thread::sleep(std::time::Duration::from_millis(5_100));
        assert!(l.allow("k"), "窗口过期后应重置");
    }

    #[test]
    fn tracked_keys_are_bounded() {
        let l = RateLimiter::new(60_000, 1);
        for i in 0..(MAX_TRACKED_KEYS + 100) {
            l.allow(&format!("k{i}"));
        }
        assert!(l.len() <= MAX_TRACKED_KEYS, "跟踪键数必须有上限");
    }

    /// 不存在的账号走的占位哈希必须是合法 Argon2id PHC 字符串：
    /// 旧实现写死了截断的摘要，`PasswordHash::new` 直接报错返回，时序等化形同虚设。
    #[test]
    fn dummy_password_hash_is_a_valid_argon2id_phc() {
        let dummy = dummy_password_hash();
        let parsed = PasswordHash::new(dummy).expect("占位哈希必须可解析");
        assert_eq!(parsed.algorithm.as_str(), "argon2id");
        assert!(!verify_password(dummy, "anything"));
        // 同一进程内必须稳定复用同一份哈希（不能每次请求重新派生）。
        assert_eq!(dummy.as_ptr(), dummy_password_hash().as_ptr());
    }

    #[test]
    fn passphrase_shape_is_four_groups_of_four() {
        let pass = generate_passphrase();
        let groups: Vec<&str> = pass.split('-').collect();
        assert_eq!(groups.len(), 4, "{pass}");
        assert!(groups.iter().all(|g| g.len() == 4), "{pass}");
        assert!(
            pass.chars()
                .all(|c| c == '-' || c.is_ascii_lowercase() || c.is_ascii_digit()),
            "{pass}"
        );
        assert_ne!(generate_passphrase(), generate_passphrase());
    }
}
