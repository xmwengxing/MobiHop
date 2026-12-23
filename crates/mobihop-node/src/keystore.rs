//! 身份/隧道密钥安全存储（SECURITY_DESIGN §3）。
//!
//! 私钥以 32B 原始格式落盘：Unix 权限 `0600`；Windows 经 `icacls` 移除继承并仅授当前用户。
//! 私钥绝不写入日志（[`mobihop_crypto`] 私钥类型 Debug 已脱敏）。密钥四类分离：
//! 身份密钥（Ed25519）≠ 隧道密钥（X25519）。

use std::fs;
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;

const IDENTITY_FILE: &str = "identity.key";
const TUNNEL_FILE: &str = "tunnel.key";

/// 加载已有密钥；缺失则生成并安全落盘（重启配置恢复的基础）。
pub fn load_or_generate(data_dir: &Path) -> Result<(IdentityKey, TunnelKey)> {
    fs::create_dir_all(data_dir)
        .with_context(|| format!("create data_dir {}", data_dir.display()))?;
    let identity_bytes = load_or_create(&data_dir.join(IDENTITY_FILE), || {
        IdentityKey::generate().to_bytes()
    })?;
    let tunnel_bytes = load_or_create(&data_dir.join(TUNNEL_FILE), || {
        TunnelKey::generate().to_bytes()
    })?;
    Ok((
        IdentityKey::from_bytes(&identity_bytes),
        TunnelKey::from_bytes(tunnel_bytes),
    ))
}

fn load_or_create(path: &Path, generate: impl FnOnce() -> [u8; 32]) -> Result<[u8; 32]> {
    if path.exists() {
        let bytes = fs::read(path).with_context(|| format!("read key {}", path.display()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("key {} 长度非法（须 32 字节）", path.display()))?;
        warn_if_loose_permissions(path);
        return Ok(arr);
    }
    let secret = generate();
    write_secret(path, &secret)?;
    Ok(secret)
}

fn write_secret(path: &Path, bytes: &[u8; 32]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("create key {}", path.display()))?;
        file.write_all(bytes)?;
    }

    #[cfg(windows)]
    {
        fs::write(path, bytes).with_context(|| format!("create key {}", path.display()))?;
        restrict_secret_acl(path)?;
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, bytes);
        anyhow::bail!("unsupported platform for key storage");
    }

    Ok(())
}

#[cfg(unix)]
fn warn_if_loose_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        if meta.permissions().mode() & 0o077 != 0 {
            tracing::warn!(
                key = %path.display(),
                "密钥文件权限宽于 0600，建议收紧（chmod 600）"
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_loose_permissions(_path: &Path) {}

/// 服务化（P5.3）：LocalSystem 必须能读私钥，否则以 Windows 服务启动时直接
/// `read key ... 拒绝访问 (os error 5)`。
///
/// 因此 ACL 固定为「当前用户完全控制 + SYSTEM 只读」：
/// - 只授当前用户 ⇒ 服务（SYSTEM）读不到；
/// - 授 SYSTEM 完全控制 ⇒ 多余的写权限，没必要。
#[cfg(windows)]
const SERVICE_ACCOUNT_ACE: &str = "SYSTEM:R";

/// 提权管理员（前台节点）也必须能读私钥。
///
/// 服务先落盘时会以「只授 SYSTEM」收紧 ACL；随后用户从托盘切换回前台节点，
/// 提权进程虽是 High IL 管理员，却仍会被拒绝访问 `identity.key`（真机实测
/// `read key ... 拒绝访问 (os error 5)`）。管理员本就能接管文件所有权，显式
/// 授予不降低安全边界，反而避免服务与前台两种所有权无法互换。用 SID 形式，
/// 不受系统语言影响。
#[cfg(windows)]
const ADMINISTRATORS_ACE: &str = "*S-1-5-32-544:F";
/// 需要补授 ACL 的密钥文件：identity/tunnel 之外，issuer.key、host-token.key
/// 也会被前台节点读取；只补前两个会让“服务切回前台”在提权进程里失败。
#[cfg(windows)]
fn key_acl_paths(data_dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = key_paths(data_dir).into_iter().collect();
    if let Ok(entries) = fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("key") {
                paths.push(path);
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// 已存在的私钥补授服务账户读权限（安装服务时调用；非 Windows 空实现）。
pub fn grant_service_read(data_dir: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        for path in key_acl_paths(data_dir) {
            if !path.exists() {
                continue;
            }
            // 优先用户名形式，失败再退 SID 形式（`*S-1-5-18` 恒可解析）。
            // 服务账户与管理员都补授：前者保证服务能读，后者保证托盘切回
            // 前台节点时提权进程能读（见 ADMINISTRATORS_ACE）。
            let attempts = [
                ("SYSTEM:R", "*S-1-5-18:R"),
                (ADMINISTRATORS_ACE, ADMINISTRATORS_ACE),
            ];
            let mut all_ok = true;
            let mut last_err = String::new();
            for variants in attempts {
                let mut granted = false;
                for ace in [variants.0, variants.1] {
                    let output = std::process::Command::new("icacls")
                        .arg(&path)
                        .arg("/grant")
                        .arg(ace)
                        .output()
                        .context("icacls spawn")?;
                    if output.status.success() {
                        granted = true;
                        break;
                    }
                    last_err = String::from_utf8_lossy(&output.stderr).trim().to_string();
                }
                // 两组独立尝试：即使服务账户那组失败，管理员那组仍要补授。
                all_ok &= granted;
            }
            if !all_ok {
                // 安装阶段：不中断安装，但明确报警（服务启动时会再尝试一次）。
                tracing::warn!(
                    path = %path.display(),
                    error = %last_err,
                    "补授服务账户/管理员读权限失败（服务启动时会重试）"
                );
            }
        }
    }
    #[cfg(not(windows))]
    let _ = data_dir;
    Ok(())
}

/// 解析当前进程的用户 SID（`whoami /user`）。
///
/// **为什么不用 `%USERNAME%`**：服务以 LocalSystem 运行时 `USERNAME` 是
/// `TESTHOST$`（机器账户）之类，`icacls <name>:F` 会因账户名无法解析而失败，
/// 导致节点**启动即失败**（真机实测：`icacls 收紧 ACL 失败: HOST\user: ...`）。
/// SID 是唯一且总能被 `icacls` 解析的标识（支持 `*S-1-...` 形式）。
#[cfg(windows)]
pub(crate) fn current_user_sid() -> Option<String> {
    let output = std::process::Command::new("whoami")
        .arg("/user")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // 输出形如 `USER INFORMATION` 两行，SID 在最后一列：`... S-1-5-18`
    text.split_whitespace()
        .find(|t| t.starts_with("S-1-"))
        .map(str::to_string)
}

/// 枚举 `HKEY_USERS` 下已加载的用户配置单元 SID（`S-1-5-21-*`），用于服务以 SYSTEM
/// 运行时仍允许当前交互式登录用户连接 Named Pipe（避免 DACL 只放 SYSTEM 导致桌面端拒绝访问）。
#[cfg(windows)]
pub(crate) fn interactive_user_sid() -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegEnumKeyExW, HKEY_USERS};
    unsafe {
        for index in 0u32..256 {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            let rc = RegEnumKeyExW(
                HKEY_USERS,
                index,
                buf.as_mut_ptr(),
                &mut len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if rc != 0 {
                // ERROR_NO_MORE_ITEMS (259) 或权限错误均停止枚举。
                break;
            }
            let name = String::from_utf16_lossy(&buf[..len as usize]);
            if name.starts_with("S-1-5-21-") && !name.ends_with("_Classes") {
                return Some(name);
            }
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn restrict_secret_acl(path: &Path) -> Result<()> {
    // 首选按 SID 授予（任何账户上下文都能解析）；退化为用户名；再退化为不指定用户
    // （仅保留 SYSTEM 读）。**收紧失败只降级为告警**：密钥文件已经以 32B 原文落盘且
    // 目录本身在受 ACL 保护的 ProgramData 下，不应因为「收不紧」而让节点起不来。
    let mut attempts: Vec<Vec<String>> = Vec::new();
    if let Some(sid) = current_user_sid() {
        attempts.push(vec![
            "/inheritance:r".into(),
            "/grant:r".into(),
            format!("*{sid}:F"),
            ADMINISTRATORS_ACE.into(),
            SERVICE_ACCOUNT_ACE.into(),
        ]);
    }
    if let Ok(user) = std::env::var("USERNAME") {
        if !user.is_empty() {
            attempts.push(vec![
                "/inheritance:r".into(),
                "/grant:r".into(),
                format!("{user}:F"),
                ADMINISTRATORS_ACE.into(),
                SERVICE_ACCOUNT_ACE.into(),
            ]);
        }
    }
    // 最后兜底：也必须移除继承，避免恢复父目录宽松 ACE 覆盖已收紧的 token/密钥 DACL。
    attempts.push(vec![
        "/inheritance:r".into(),
        "/grant".into(),
        SERVICE_ACCOUNT_ACE.into(),
        ADMINISTRATORS_ACE.into(),
    ]);

    let mut last_err = String::new();
    for args in &attempts {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .context("icacls spawn")?;
        if output.status.success() {
            return Ok(());
        }
        last_err = String::from_utf8_lossy(&output.stderr).trim().to_string();
    }
    // 全部失败：记录告警但**不阻断启动**（否则服务反复崩溃重启）。
    tracing::warn!(
        path = %path.display(),
        error = %last_err,
        "icacls 收紧密钥 ACL 失败（已降级：保留继承权限并尝试补授 SYSTEM 读）"
    );
    Ok(())
}

/// NodeId 冲突自动重生（确保节点 ID 唯一）。
///
/// 背景：`NodeId = BLAKE3(身份公钥)[0..8]`（64 bit）。克隆 identity 文件 /
/// 虚拟机快照复制会让两台机器得到相同 NodeId，此时握手双方 `self_id < peer_id`
/// 双向为 false，双方都不发起 → 永久死锁。
///
/// 本函数在读取身份后检测：若 `peer_ids` 中任一与本机 NodeId 相等，则删除
/// `identity.key` 并重新生成 Ed25519 身份密钥（隧道密钥保持不变），持久化后
/// 返回新身份；未冲突时原样返回。返回值第三项表示是否发生了重生。
///
/// 调用时机：`Node::start` 读配置后、建链前调用一次（传入 `seeds` 的 NodeId 列表）。
/// 运行期没有第二处检测点，也不会比对 relays 或已学邻居（见外部归档 `架构与安全文档` §6）。
/// 注意：重生后身份公钥变化，种子里钉扎的 `identity_pubkey` 需同步更新，
/// 否则对端验签仍会失败；本函数只负责本地 keystore，不触碰配置。
pub fn ensure_distinct(
    data_dir: &Path,
    peer_ids: &[NodeId],
) -> Result<(IdentityKey, TunnelKey, bool)> {
    fs::create_dir_all(data_dir)
        .with_context(|| format!("create data_dir {}", data_dir.display()))?;
    let (identity, tunnel) = load_or_generate(data_dir)?;
    let self_id = identity.node_id();
    if !peer_ids.contains(&self_id) {
        return Ok((identity, tunnel, false));
    }
    tracing::warn!(
        self_id = %self_id,
        "检测到 NodeId 与对端冲突，自动重生身份密钥"
    );
    // 删除旧身份密钥并重新生成（隧道密钥保持不变）。
    let identity_path = data_dir.join(IDENTITY_FILE);
    let _ = fs::remove_file(&identity_path);
    let new_secret = IdentityKey::generate().to_bytes();
    write_secret(&identity_path, &new_secret)?;
    let new_identity = IdentityKey::from_bytes(&new_secret);
    Ok((new_identity, tunnel, true))
}

/// 数据目录下的密钥文件路径（诊断用，不读取内容）。
pub fn key_paths(data_dir: &Path) -> [PathBuf; 2] {
    [data_dir.join(IDENTITY_FILE), data_dir.join(TUNNEL_FILE)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// 每次运行都用唯一目录；ACL 测试会把旧目录收紧到当前用户，
    /// 固定 PID 名在重跑时可能留下无法删除、也无法重建的残留。
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            // 不用 %TEMP%：部分 Windows 主机对未签名测试进程写入用户
            // Temp 直接返回 ACCESS_DENIED（真机复验遇到）。target/ 一定可写。
            let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
            let path = base.join(format!(
                "mobihop-keystore-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn generates_then_reloads_same_keys() {
        let dir = TestDir::new("reload");
        let dir = dir.path();
        let (id1, tun1) = load_or_generate(dir).unwrap();
        let (id2, tun2) = load_or_generate(dir).unwrap();
        assert_eq!(id1.node_id(), id2.node_id());
        assert_eq!(id1.to_bytes(), id2.to_bytes());
        assert_eq!(tun1.to_bytes(), tun2.to_bytes());
    }

    #[test]
    fn ensure_distinct_regenerates_on_conflict() {
        let dir = TestDir::new("distinct");
        let dir = dir.path();
        let (id0, _) = load_or_generate(dir).unwrap();
        let self_id = id0.node_id();
        // 无冲突：不重生。
        let (id1, _, regenerated) = ensure_distinct(dir, &[]).unwrap();
        assert!(!regenerated);
        assert_eq!(id1.node_id(), self_id);
        // 有冲突：重生，NodeId 变化。
        let (id2, _, regenerated) = ensure_distinct(dir, &[self_id]).unwrap();
        assert!(regenerated);
        assert_ne!(id2.node_id(), self_id);
        // 持久化：重载后为新身份。
        let (id3, _) = load_or_generate(dir).unwrap();
        assert_eq!(id3.node_id(), id2.node_id());
    }

    #[test]
    fn rejects_corrupt_key_length() {
        let dir = TestDir::new("bad");
        let dir = dir.path();
        fs::write(dir.join(IDENTITY_FILE), b"too-short").unwrap();
        assert!(load_or_generate(dir).is_err());
    }

    /// 服务以 LocalSystem 运行时 `%USERNAME%` 不可靠，必须能解析出 SID；
    /// 解析不到时 ACL 收紧必须降级（否则节点启动即失败、SCM 反复重启）。
    #[cfg(windows)]
    #[test]
    fn sid_is_resolvable_and_acl_failure_degrades() {
        let sid = current_user_sid();
        assert!(
            sid.as_deref().is_some_and(|s| s.starts_with("S-1-")),
            "whoami /user 应解析出 SID，实际 {sid:?}"
        );
        // 对临时文件收紧 ACL：即使某条 icacls 形式失败，也不得返回 Err。
        let dir = TestDir::new("acl");
        let f = dir.path().join("dummy.key");
        fs::write(&f, b"x").unwrap();
        restrict_secret_acl(&f).expect("ACL 收紧必须降级为告警，不得阻断启动");
    }

    /// 服务安装时补授 ACL 必须覆盖 issuer / host-token，否则切回前台会读不到。
    #[cfg(windows)]
    #[test]
    fn acl_paths_include_all_key_files() {
        let dir = TestDir::new("acl-paths");
        for name in ["identity.key", "tunnel.key", "issuer.key", "host-token.key"] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        let paths = key_acl_paths(dir.path());
        let names: Vec<_> = paths
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()))
            .collect();
        assert_eq!(names.len(), 4, "实际: {names:?}");
        for expected in ["identity.key", "tunnel.key", "issuer.key", "host-token.key"] {
            assert!(names.contains(&expected), "缺少 {expected}: {names:?}");
        }
    }
}
