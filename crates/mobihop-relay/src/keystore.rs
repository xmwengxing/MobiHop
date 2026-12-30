//! 中继身份 / 隧道密钥持久化（`data_dir/identity.key`、`data_dir/tunnel.key`）。
//!
//! 首次启动生成并落盘，之后重启从文件恢复，保证 `NodeId` 不变（Gossip 拓扑与
//! 节点侧 seed 配置都钉住该标识）。密钥文件损坏时**报错而不是静默重生成**，
//! 否则会造成身份漂移、让已钉住信任锚的对端把本机判为冒充。
//!
//! 纪律：私钥明文只写这两个文件、绝不进日志/错误；`Display` 里只有文件名与原因。
//! 权限：Unix 下文件为 `0600`；Windows 下用显式 DACL 限制为当前用户 / Administrators /
//! SYSTEM（收紧失败降级为告警，不阻断启动）。

use std::path::Path;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};

use crate::error::RelayError;

/// 身份私钥文件名（32B）。
pub const IDENTITY_FILE: &str = "identity.key";
/// 隧道静态私钥文件名（32B）。
pub const TUNNEL_FILE: &str = "tunnel.key";

fn to_array(bytes: Vec<u8>, label: &str) -> Result<[u8; 32], RelayError> {
    bytes
        .try_into()
        .map_err(|_| RelayError::KeyStore(format!("{label} 必须为 32 字节，文件疑似损坏")))
}

/// 把密钥文件权限收紧（best-effort）：Unix 为 `0600`；Windows 用 `icacls` 设置显式 DACL。
#[cfg(unix)]
fn harden(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(windows)]
fn harden(path: &Path) {
    // 与节点 keystore 同一策略：SYSTEM 只读 + Administrators / 当前用户完全控制。
    let mut attempts: Vec<Vec<String>> = Vec::new();
    if let Some(sid) = current_user_sid() {
        attempts.push(vec![
            "/inheritance:r".into(),
            "/grant:r".into(),
            format!("*{sid}:F"),
            "*S-1-5-32-544:F".into(),
            "*S-1-5-18:R".into(),
        ]);
    }
    if let Ok(user) = std::env::var("USERNAME") {
        if !user.is_empty() {
            attempts.push(vec![
                "/inheritance:r".into(),
                "/grant:r".into(),
                format!("{user}:F"),
                "*S-1-5-32-544:F".into(),
                "*S-1-5-18:R".into(),
            ]);
        }
    }
    attempts.push(vec![
        "/inheritance:r".into(),
        "/grant".into(),
        "*S-1-5-18:R".into(),
        "*S-1-5-32-544:F".into(),
    ]);
    let mut last_error = String::new();
    for args in attempts {
        match std::process::Command::new("icacls")
            .arg(path)
            .args(&args)
            .output()
        {
            Ok(output) if output.status.success() => return,
            Ok(output) => {
                last_error = String::from_utf8_lossy(&output.stderr).trim().to_string();
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    tracing::warn!(
        path = %path.display(),
        error = %last_error,
        "icacls 收紧中继密钥 ACL 失败（已降级，请检查部署目录权限）"
    );
}

#[cfg(windows)]
fn current_user_sid() -> Option<String> {
    let output = std::process::Command::new("whoami")
        .arg("/user")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .find(|t| t.starts_with("S-1-"))
        .map(str::to_string)
}

#[cfg(not(any(unix, windows)))]
fn harden(_path: &Path) {}

/// 首次落盘密钥：Unix 下**创建时即 0600**（不经过「先按 umask 创建再 chmod」的可读窗口），
/// 写完 `sync_all` 落盘；并发 `--init` 抢先生成时直接沿用并校验已有文件，绝不覆盖已有身份。
fn write_new(path: &Path, bytes: [u8; 32], label: &str) -> Result<[u8; 32], RelayError> {
    use std::io::Write;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = std::fs::read(path)
                .map_err(|e| RelayError::KeyStore(format!("读取 {label} 失败: {e}")))?;
            return to_array(existing, label);
        }
        Err(e) => return Err(RelayError::KeyStore(format!("写入 {label} 失败: {e}"))),
    };
    file.write_all(&bytes)
        .map_err(|e| RelayError::KeyStore(format!("写入 {label} 失败: {e}")))?;
    file.sync_all()
        .map_err(|e| RelayError::KeyStore(format!("写入 {label} 失败: {e}")))?;
    harden(path);
    Ok(bytes)
}

/// 读取一个已存在的 32 字节密钥文件；不存在时报「先 --init」，**绝不生成**。
fn read_key_file(path: &Path, label: &str) -> Result<[u8; 32], RelayError> {
    match std::fs::read(path) {
        Ok(bytes) => to_array(bytes, label),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(RelayError::KeyStore(format!(
            "{label} 不存在（{}）：先运行 `mobihop-relay --init`",
            path.display()
        ))),
        Err(e) => Err(RelayError::KeyStore(format!("读取 {label} 失败: {e}"))),
    }
}

/// **只加载**已存在的身份与隧道密钥，任一缺失即报错（不生成、不写盘）。
///
/// 只读命令（`--print-node-id`）必须用它：用 [`load_or_generate_keys`] 读一下
/// NodeId 就会凭空造出一个新身份，运维按旧 NodeId 配好的节点/种子全部认不出来。
pub fn load_keys(data_dir: &Path) -> Result<(IdentityKey, TunnelKey), RelayError> {
    let identity = IdentityKey::from_bytes(&read_key_file(
        &data_dir.join(IDENTITY_FILE),
        IDENTITY_FILE,
    )?);
    let tunnel = TunnelKey::from_bytes(read_key_file(&data_dir.join(TUNNEL_FILE), TUNNEL_FILE)?);
    Ok((identity, tunnel))
}

/// 加载（不存在则生成）身份与隧道密钥，返回 `(IdentityKey, TunnelKey)`。
pub fn load_or_generate_keys(data_dir: &Path) -> Result<(IdentityKey, TunnelKey), RelayError> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| RelayError::KeyStore(format!("创建 data_dir 失败: {e}")))?;
    let id_path = data_dir.join(IDENTITY_FILE);
    let tun_path = data_dir.join(TUNNEL_FILE);

    let identity = match std::fs::read(&id_path) {
        Ok(bytes) => {
            // 旧版本遗留的宽权限文件在加载时就地收紧（Unix best-effort）。
            harden(&id_path);
            IdentityKey::from_bytes(&to_array(bytes, IDENTITY_FILE)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = IdentityKey::generate();
            let persisted = write_new(&id_path, key.to_bytes(), IDENTITY_FILE)?;
            IdentityKey::from_bytes(&persisted)
        }
        Err(e) => {
            return Err(RelayError::KeyStore(format!(
                "读取 {IDENTITY_FILE} 失败: {e}"
            )))
        }
    };

    let tunnel = match std::fs::read(&tun_path) {
        Ok(bytes) => {
            harden(&tun_path);
            TunnelKey::from_bytes(to_array(bytes, TUNNEL_FILE)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = TunnelKey::generate();
            let persisted = write_new(&tun_path, key.to_bytes(), TUNNEL_FILE)?;
            TunnelKey::from_bytes(persisted)
        }
        Err(e) => {
            return Err(RelayError::KeyStore(format!(
                "读取 {TUNNEL_FILE} 失败: {e}"
            )))
        }
    };

    Ok((identity, tunnel))
}
