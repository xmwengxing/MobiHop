//! M8 本地控制 API 的 Bearer Token 鉴权。
//!
//! 规范：本地控制服务器默认监听 `127.0.0.1:19900`，通过**本地自动生成的
//! Bearer Token** 鉴权。Token 由 `data_dir/mhop-rpc.token` 持久化（原子写；
//! macOS/Linux 上按设计设为 0644 供同机桌面托盘读取，其他 Unix 为 0600），
//! 重启保持不变；文件权限不足时降级为尽力设置。
//!
//! **热重载（撤销语义）**：Token 来自文件时，每次校验都会重新读取该文件，
//! 因此运维把 `mhop-rpc.token` 换成新值即刻生效，**旧 Token 立即失效**
//! （无需重启节点）。这让「泄露后轮换」成为可用的撤销手段。
//!
//! 安全纪律：
//! - Token **绝不**写日志、绝不进 API 响应体、绝不进 URL（除 WebSocket 的
//!   `?token=` 备选，因为浏览器 WS 无法自定义请求头）；
//! - 比较使用**常量时间**（避免时序侧信道）；
//! - 服务**默认只监听回环地址**，非回环监听需显式配置。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rand::RngCore;
use sha2::{Digest, Sha256};

/// Token 文件名（放在节点 data_dir 下）。
pub const TOKEN_FILE: &str = "mhop-rpc.token";

/// 本地控制 API 鉴权错误。
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("missing bearer token")]
    Missing,
    #[error("invalid bearer token")]
    Invalid,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// 常量时间比较（长度不同直接拒绝，长度相同逐字节 OR 累积，不短路）。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 生成新 Token（32 字节随机 → hex）。
pub fn generate_token() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex(&buf)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Token 摘要（用于 WebSocket 查询参数等需要短值的场景）。
pub fn token_digest(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    hex(&h.finalize())
}

/// 本地控制 API 的鉴权器。
#[derive(Clone, Debug)]
pub struct TokenAuth {
    token: String,
    /// Token 文件来源（`load_or_generate` 时有值；`new` 为 None ⇒ 静态 Token）。
    ///
    /// 有值时每次校验都会重新读取文件，使「替换 token 文件」成为即时撤销手段。
    source: Option<Arc<TokenSource>>,
}

/// 文件来源的 Token（进程内共享缓存，供 `TokenAuth` 的各个克隆共用）。
#[derive(Debug)]
struct TokenSource {
    path: PathBuf,
    /// 最近一次成功读到的 Token（文件被删/写空/读失败时的兜底）。
    cached: Mutex<Option<String>>,
}

impl TokenAuth {
    /// 从已有 Token 构造。
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            source: None,
        }
    }

    /// 加载或生成 Token（持久化到 `data_dir`）。
    ///
    /// P0-7：Unix 上 Token 文件默认 `0600`（仅属主可读）；若显式设置
    /// `MOBIHOP_RPC_ACCESS_GROUP`（专用访问组）则 `0640` + 组属主，供同组桌面托盘读取。
    /// 不再默认 `0644` 让任意本机用户读取。
    pub fn load_or_generate(data_dir: &Path) -> Result<Self, AuthError> {
        let path = token_path(data_dir);
        if path.exists() {
            harden_token_file(&path);
            let token = std::fs::read_to_string(&path)?.trim().to_string();
            if !token.is_empty() {
                return Ok(Self {
                    token,
                    source: Some(Arc::new(TokenSource {
                        path,
                        cached: Mutex::new(None),
                    })),
                });
            }
        }
        let token = generate_token();
        // 原子写：避免并发启动或中途崩溃留下半截 Token 文件。
        crate::fsutil::atomic_write(&path, token.as_bytes())?;
        harden_token_file(&path);
        Ok(Self {
            token,
            source: Some(Arc::new(TokenSource {
                path,
                cached: Mutex::new(None),
            })),
        })
    }

    /// Token 路径（供 UI 首次配置时取用）。
    pub fn path(data_dir: &Path) -> PathBuf {
        token_path(data_dir)
    }

    /// 校验 Bearer Token（常量时间）。
    pub fn verify(&self, presented: &str) -> Result<(), AuthError> {
        if presented.is_empty() {
            return Err(AuthError::Missing);
        }
        let current = self.current_token();
        if constant_time_eq(presented.as_bytes(), current.as_bytes()) {
            Ok(())
        } else {
            Err(AuthError::Invalid)
        }
    }

    /// 从 `Authorization: Bearer xxx` 头解析并校验。
    pub fn verify_header(&self, header: Option<&str>) -> Result<(), AuthError> {
        let raw = header.ok_or(AuthError::Missing)?;
        let token = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))
            .ok_or(AuthError::Missing)?
            .trim();
        self.verify(token)
    }

    /// 校验 Token 摘要（WebSocket `?token=` 路径用；避免明文 Token 进 URL）。
    pub fn verify_digest(&self, digest: &str) -> Result<(), AuthError> {
        if digest.is_empty() {
            return Err(AuthError::Missing);
        }
        let current = self.current_token();
        if constant_time_eq(digest.as_bytes(), token_digest(&current).as_bytes()) {
            Ok(())
        } else {
            Err(AuthError::Invalid)
        }
    }

    /// Token 的 SHA-256 摘要（供 WS 查询参数比对，避免明文进 URL 日志）。
    pub fn digest(&self) -> String {
        token_digest(&self.current_token())
    }

    /// 当前生效的 Token。
    ///
    /// 有文件来源时**每次都重新读取**（文件很小，开销可忽略），从而让运维
    /// 替换 `mhop-rpc.token` 立即生效、旧 Token 立刻失效（撤销语义）。
    /// 读取失败或内容为空时退回最近一次成功读到的值（避免轮换过程中的
    /// 瞬时空读导致误拒），再退回构造时的 Token。
    fn current_token(&self) -> String {
        let Some(source) = self.source.as_ref() else {
            return self.token.clone();
        };
        if let Ok(raw) = std::fs::read_to_string(&source.path) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                let mut guard = source.cached.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(trimmed.clone());
                return trimmed;
            }
        }
        let guard = source.cached.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone().unwrap_or_else(|| self.token.clone())
    }
}

fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(TOKEN_FILE)
}

/// P0-7：专用访问组名（由 `MOBIHOP_RPC_ACCESS_GROUP` 指定；未配置返回 None）。
pub fn access_group_name() -> Option<String> {
    let name = std::env::var("MOBIHOP_RPC_ACCESS_GROUP").ok()?;
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// 收紧 Token 文件权限：Unix 默认 0600；配置访问组时 `chgrp` 后 0640；Windows 显式 DACL。
fn harden_token_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut mode = 0o600;
        if let Some(group) = access_group_name() {
            // 用系统 chgrp（不引入额外 crate 依赖）；失败则保持 0600 fail-closed。
            if std::process::Command::new("chgrp")
                .arg(&group)
                .arg(path)
                .status()
                .is_ok_and(|s| s.success())
            {
                mode = 0o640;
            }
        }
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(windows)]
    {
        // SYSTEM + Administrators + 当前登录用户 SID 的显式 DACL（移除继承）。
        let sid = std::process::Command::new("whoami")
            .arg("/user")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .find(|t| t.starts_with("S-1-"))
                    .map(str::to_string)
            });
        let Some(sid) = sid else {
            return;
        };
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("*{sid}:F"))
            .arg("*S-1-5-32-544:F")
            .arg("*S-1-5-18:F")
            .output();
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare_is_exact() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn generated_tokens_are_unique_and_hex() {
        let a = generate_token();
        let b = generate_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn verify_accepts_correct_and_rejects_wrong() {
        let auth = TokenAuth::new("secret-token");
        assert!(auth.verify("secret-token").is_ok());
        assert!(auth.verify("wrong-token").is_err());
        assert!(auth.verify("").is_err());
    }

    #[test]
    fn bearer_header_parsing() {
        let auth = TokenAuth::new("tok");
        assert!(auth.verify_header(Some("Bearer tok")).is_ok());
        assert!(auth.verify_header(Some("bearer tok")).is_ok());
        assert!(auth.verify_header(Some("tok")).is_err());
        assert!(auth.verify_header(None).is_err());
    }

    #[test]
    fn digest_is_stable_and_not_the_token() {
        let auth = TokenAuth::new("tok");
        let d = auth.digest();
        assert_eq!(d, auth.digest());
        assert_ne!(d, "tok");
        assert_eq!(d.len(), 64);
    }

    /// 撤销语义：轮换 token 文件后，旧 Token 立即失效、新 Token 立即生效。
    #[test]
    fn rotating_token_file_invalidates_old_token() {
        let dir = std::env::temp_dir().join(format!("mhop-auth-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(TOKEN_FILE);
        std::fs::write(&path, "token-old").unwrap();

        let auth = TokenAuth::load_or_generate(&dir).unwrap();
        assert!(auth.verify("token-old").is_ok());
        assert!(auth.verify("token-new").is_err());

        // 运维轮换：直接替换 token 文件，无需重启节点。
        std::fs::write(&path, "token-new").unwrap();
        assert!(auth.verify("token-old").is_err(), "旧 Token 必须立即失效");
        assert!(auth.verify("token-new").is_ok(), "新 Token 必须立即生效");

        // 摘要路径（WebSocket ?token=）跟随同一份当前 Token。
        let old_digest = token_digest("token-old");
        assert!(auth.verify_digest(&old_digest).is_err());
        assert!(auth.verify_digest(&token_digest("token-new")).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 文件被删除或写空时退回最近一次成功读到的 Token（不因轮换瞬时空读误拒）。
    #[test]
    fn token_file_removed_keeps_last_known_token() {
        let dir = std::env::temp_dir().join(format!("mhop-auth-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(TOKEN_FILE);
        std::fs::write(&path, "token-keep").unwrap();

        let auth = TokenAuth::load_or_generate(&dir).unwrap();
        assert!(auth.verify("token-keep").is_ok());

        std::fs::remove_file(&path).unwrap();
        assert!(auth.verify("token-keep").is_ok());

        std::fs::write(&path, "   \n").unwrap();
        assert!(auth.verify("token-keep").is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P0-7：Token 文件默认不得对同机其他用户可读（Unix 0600）。
    #[cfg(unix)]
    #[test]
    fn token_file_is_owner_only_by_default() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mhop-auth-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _ = TokenAuth::load_or_generate(&dir).unwrap();
        let mode = std::fs::metadata(dir.join(TOKEN_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "token 文件必须仅属主可读");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
