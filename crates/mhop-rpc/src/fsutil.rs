//! 控制面内部共用的文件原子写工具。
//!
//! 与 `mobihop-node::config_store::atomic_write` 保持同一纪律：唯一临时名（PID + 序号，
//! 不含不可控路径字符）、0600 创建、写入后 `sync_all`、同目录原子替换、Unix 额外 fsync
//! 父目录；失败时清理临时文件。用于保存包含 Token/密钥/策略的控制面文件，替代散落的
//! `fs::write(path.with_extension("tmp")) + fs::rename` 写法。

use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// 原子写入 `path`（自动创建父目录；Unix 结果文件权限为 0600）。
///
/// 调用方若需要更宽松的权限（例如 `mhop-rpc.token` 在 Linux/macOS 上按设计对同机用户
/// 只读），必须在写成功后显式 `set_permissions`。
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let result = (|| -> io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        // Rust 的 `fs::rename` 在 Windows 使用 MoveFileExW(MOVEFILE_REPLACE_EXISTING)，
        // 可覆盖旧文件；临时文件与目标同目录，保证同卷原子替换。
        std::fs::rename(&tmp, path)?;
        #[cfg(not(windows))]
        {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
