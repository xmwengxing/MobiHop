//! RD9 安全文件互传引擎：路径穿越防御、分块上传（支持断点续传 + SHA-256 校验）与受控目录下载。
//!
//! 安全边界：
//! - 仅读写单一安全收件箱目录（默认 `<Desktop|Downloads>/MobiHop-Inbox`），绝不允许 `..`、路径分隔符或绝对路径；
//! - 单文件上限 512 MiB，单分块 48 KiB；
//! - 上传先写 `<name>.part`，SHA-256 校验通过后原子重命名；取消或异常退出清理临时状态。

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 单次分块大小（48 KiB 原始字节 → base64 约 64 KiB，适配控制流与 WS 帧）。
pub const FILE_CHUNK_BYTES: usize = 48 * 1024;
/// 单文件上限（2 GiB）。
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// 收件箱总容量配额（8 GiB，含进行中上传的已声明大小）。
pub const MAX_INBOX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// 最多同时进行的上传任务数。
pub const MAX_CONCURRENT_UPLOADS: usize = 4;

/// 判断路径是否符号链接或 Windows Reparse Point（含目录联接 / 挂载点）。
pub fn path_is_link_or_reparse(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let is_symlink = meta.file_type().is_symlink();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        is_symlink || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        is_symlink
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    pub modified_ms: u64,
}

/// 严格校验单层文件名，防御路径穿越与 Windows 保留设备名。
pub fn sanitize_filename(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 180 {
        return Err("filename must be 1..=180 bytes".into());
    }
    if name == "." || name == ".." || name.contains("..") || name.ends_with('.') {
        return Err("path traversal is not allowed".into());
    }
    if name.chars().any(|c| {
        matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control()
    }) {
        return Err("filename contains forbidden characters".into());
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err("reserved Windows device name is not allowed".into());
    }
    Ok(name.to_string())
}

/// 默认安全收件箱目录：优先当前交互用户桌面 `MobiHop-Inbox`，服务账户回退当前用户
/// 私有目录（`%LOCALAPPDATA%\MobiHop\Inbox`），否则临时目录。
///
/// P0-3：绝不回退到全体用户可写的 `%PUBLIC%\Downloads`，避免本地低权用户预置
/// Junction / Symlink 诱导高完整性进程读写任意文件。
pub fn default_inbox_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let lower = profile.to_ascii_lowercase();
            if !lower.contains("systemprofile") {
                return PathBuf::from(profile).join("Desktop").join("MobiHop-Inbox");
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("MobiHop").join("Inbox");
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join("Downloads").join("MobiHop-Inbox");
        }
    }
    std::env::temp_dir().join(format!("MobiHop-Inbox-{}", std::process::id()))
}

struct ActiveUpload {
    safe_name: String,
    part_path: PathBuf,
    total_bytes: u64,
    written_bytes: u64,
    file: File,
}

pub struct FileTransferManager {
    root: PathBuf,
    uploads: HashMap<String, ActiveUpload>,
}

impl Drop for FileTransferManager {
    fn drop(&mut self) {
        // P1-13：断线/析构时清理所有未完成上传的 `.part` 文件。
        for (_, up) in self.uploads.drain() {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
        }
    }
}

impl FileTransferManager {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            uploads: HashMap::new(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 创建并校验收件箱根目录：拒绝符号链接 / Reparse Point，返回规范化后的真实路径。
    fn ensure_root(&self) -> Result<PathBuf, String> {
        fs::create_dir_all(&self.root).map_err(|e| format!("create inbox dir failed: {e}"))?;
        if path_is_link_or_reparse(&self.root) {
            return Err("inbox dir must not be a symlink/reparse point".into());
        }
        let canonical =
            fs::canonicalize(&self.root).map_err(|e| format!("canonicalize inbox dir: {e}"))?;
        Ok(canonical)
    }

    fn root_file_path(&self, raw_name: &str) -> Result<(PathBuf, String), String> {
        let canonical = self.ensure_root()?;
        let safe_name = sanitize_filename(raw_name)?;
        let path = canonical.join(&safe_name);
        if path.parent() != Some(canonical.as_path()) {
            return Err("resolved path escapes inbox dir".into());
        }
        if path_is_link_or_reparse(&path) {
            return Err("target path is a symlink/reparse point".into());
        }
        Ok((path, safe_name))
    }

    fn existing_inbox_bytes(&self) -> u64 {
        let mut total = 0u64;
        if let Ok(rd) = fs::read_dir(&self.root) {
            for entry in rd.flatten() {
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        total = total.saturating_add(meta.len());
                    }
                }
            }
        }
        for up in self.uploads.values() {
            total = total.saturating_add(up.total_bytes);
        }
        total
    }

    /// 列出安全收件箱目录内的普通文件（跳过 `.part` 临时文件与子目录）。
    pub fn list_files(&self) -> Result<Vec<FileEntry>, String> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let rd = fs::read_dir(&self.root).map_err(|e| format!("read inbox dir failed: {e}"))?;
        for entry in rd.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".part") {
                continue;
            }
            let modified_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            out.push(FileEntry {
                name,
                size: meta.len(),
                modified_ms,
            });
        }
        out.sort_by(|a, b| b.modified_ms.cmp(&a.modified_ms).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    /// 开始或断点续传一个上传任务，返回服务端实际接受的续传偏移量。
    pub fn begin_upload(
        &mut self,
        transfer_id: String,
        raw_name: &str,
        total_bytes: u64,
        resume: bool,
    ) -> Result<u64, String> {
        if self.uploads.len() >= MAX_CONCURRENT_UPLOADS {
            return Err("too many concurrent file uploads".into());
        }
        if self.uploads.contains_key(&transfer_id) {
            return Err("duplicate transfer_id".into());
        }
        if total_bytes > MAX_FILE_BYTES {
            return Err(format!(
                "file exceeds {} MiB limit",
                MAX_FILE_BYTES / (1024 * 1024)
            ));
        }
        let safe_name = sanitize_filename(raw_name)?;
        let root = self.ensure_root()?;
        if self.existing_inbox_bytes().saturating_add(total_bytes) > MAX_INBOX_BYTES {
            return Err("inbox storage quota exceeded".into());
        }
        // 同名并发上传禁止同时进行，避免互相踩踏同一 `<name>.part`；断线后新 transfer_id
        // 仍可凭 `resume=true` 续传同一 `.part`。
        if self.uploads.values().any(|u| u.safe_name == safe_name) {
            return Err("another upload with the same filename is in progress".into());
        }
        let part_path = root.join(format!("{safe_name}.part"));
        if part_path.parent() != Some(root.as_path()) || path_is_link_or_reparse(&part_path) {
            return Err("invalid part path".into());
        }

        let (mut file, written_bytes) = if resume && part_path.exists() {
            let mut part_opts = OpenOptions::new();
            part_opts.read(true).write(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                part_opts.custom_flags(libc::O_NOFOLLOW);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                part_opts.custom_flags(0x0020_0000);
            }
            let f = part_opts
                .truncate(false)
                .open(&part_path)
                .map_err(|e| format!("open part file failed: {e}"))?;
            let existing = f.metadata().map(|m| m.len()).unwrap_or(0);
            let offset = existing.min(total_bytes);
            (f, offset)
        } else {
            let mut part_opts = OpenOptions::new();
            part_opts.read(true).write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                part_opts.custom_flags(libc::O_NOFOLLOW);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                part_opts.custom_flags(0x0020_0000);
            }
            let f = part_opts
                .open(&part_path)
                .map_err(|e| format!("create part file failed: {e}"))?;
            (f, 0)
        };

        file.set_len(written_bytes)
            .map_err(|e| format!("set part len failed: {e}"))?;
        file.seek(SeekFrom::Start(written_bytes))
            .map_err(|e| format!("seek part failed: {e}"))?;

        self.uploads.insert(
            transfer_id,
            ActiveUpload {
                safe_name,
                part_path,
                total_bytes,
                written_bytes,
                file,
            },
        );
        Ok(written_bytes)
    }

    /// 写入一块上传数据，返回当前已写入总字节数。
    pub fn write_chunk(
        &mut self,
        transfer_id: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, String> {
        let up = self
            .uploads
            .get_mut(transfer_id)
            .ok_or_else(|| "unknown upload transfer_id".to_string())?;
        if offset != up.written_bytes {
            return Err(format!(
                "unexpected chunk offset {offset}, expected {}",
                up.written_bytes
            ));
        }
        if up.written_bytes.saturating_add(data.len() as u64) > up.total_bytes {
            return Err("upload chunk exceeds declared total_bytes".into());
        }
        up.file
            .write_all(data)
            .map_err(|e| format!("write part failed: {e}"))?;
        up.written_bytes += data.len() as u64;
        Ok(up.written_bytes)
    }

    /// 结束上传：校验长度与可选 SHA-256，并将 `.part` 原子重命名为最终文件。
    pub fn finish_upload(
        &mut self,
        transfer_id: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(String, u64, String), String> {
        let mut up = self
            .uploads
            .remove(transfer_id)
            .ok_or_else(|| "unknown upload transfer_id".to_string())?;
        if up.written_bytes != up.total_bytes {
            let _ = fs::remove_file(&up.part_path);
            return Err(format!(
                "incomplete upload: got {} of {} bytes",
                up.written_bytes, up.total_bytes
            ));
        }
        up.file
            .flush()
            .map_err(|e| format!("flush part failed: {e}"))?;
        let actual_sha = sha256_file(&mut up.file)?;
        drop(up.file);

        if let Some(exp) = expected_sha256 {
            if !exp.is_empty() && !exp.eq_ignore_ascii_case(&actual_sha) {
                let _ = fs::remove_file(&up.part_path);
                return Err("sha256 mismatch: file corrupted during transfer".into());
            }
        }

        let final_name = unique_filename(&self.root, &up.safe_name)?;
        let (final_path, _) = self.root_file_path(&final_name)?;
        if final_path.exists() {
            let _ = fs::remove_file(&up.part_path);
            return Err("target file already exists".into());
        }
        fs::rename(&up.part_path, &final_path)
            .map_err(|e| format!("finalize file rename failed: {e}"))?;
        Ok((final_name, up.total_bytes, actual_sha))
    }

    /// 取消所有进行中的上传并清理 `.part` 临时文件（权限收回 / 会话结束时调用）。
    pub fn cancel_all_uploads(&mut self) {
        for (_, up) in self.uploads.drain() {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
        }
    }

    /// 取消上传并删除 `.part` 临时文件。
    pub fn cancel_upload(&mut self, transfer_id: &str) -> bool {
        if let Some(up) = self.uploads.remove(transfer_id) {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
            true
        } else {
            false
        }
    }

    /// 打开收件箱中的文件供下载，返回 `(File, total_bytes, sha256_hex)`。
    pub fn open_download(&self, raw_name: &str) -> Result<(File, u64, String), String> {
        let (path, _) = self.root_file_path(raw_name)?;
        let mut file =
            open_read_nofollow(&path).map_err(|e| format!("open download file failed: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat download file failed: {e}"))?;
        if !meta.is_file() {
            return Err("not a regular file".into());
        }
        if path_is_link_or_reparse(&path) {
            return Err("download path is a symlink/reparse point".into());
        }
        let total = meta.len();
        if total > MAX_FILE_BYTES {
            return Err("file exceeds download size limit".into());
        }
        let sha = sha256_file(&mut file)?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("rewind download file failed: {e}"))?;
        Ok((file, total, sha))
    }

    /// 将被控端剪贴板中的普通文件安全复制到收件箱目录（过滤目录、超限文件与非法文件名），
    /// 返回本次可直接供主控端下载的文件名列表。若文件已在收件箱内则直接复用，不重复复制。
    pub fn stage_clipboard_files(&self, paths: &[PathBuf]) -> Result<Vec<String>, String> {
        let canonical_root = self.ensure_root()?;
        let mut staged = Vec::new();
        for src in paths.iter().take(crate::clipboard::MAX_CLIPBOARD_FILES) {
            // 拒绝符号链接 / Reparse Point 源文件，防止被诱导读取任意文件。
            if path_is_link_or_reparse(src) {
                continue;
            }
            let Ok(meta) = fs::metadata(src) else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FILE_BYTES {
                continue;
            }
            let Some(raw_name) = src.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(safe_name) = sanitize_filename(raw_name) else {
                continue;
            };
            // 若该文件已在收件箱根目录内，直接复用，避免重复复制生成 (1)/(2) 副本
            if let Ok(canon_src) = fs::canonicalize(src) {
                if canon_src.parent() == Some(canonical_root.as_path()) {
                    staged.push(safe_name);
                    continue;
                }
            }
            if self.existing_inbox_bytes().saturating_add(meta.len()) > MAX_INBOX_BYTES {
                continue;
            }
            let target_name = unique_filename(&self.root, &safe_name)?;
            let dst = canonical_root.join(&target_name);
            if dst.parent() != Some(canonical_root.as_path()) || path_is_link_or_reparse(&dst) {
                continue;
            }
            let Ok(mut out) = OpenOptions::new().write(true).create_new(true).open(&dst) else {
                continue;
            };
            let mut src_file = match open_read_nofollow(src) {
                Ok(f) => f,
                Err(_) => {
                    let _ = fs::remove_file(&dst);
                    continue;
                }
            };
            if std::io::copy(&mut src_file, &mut out).is_ok() {
                staged.push(target_name);
            } else {
                let _ = fs::remove_file(&dst);
            }
        }
        Ok(staged)
    }
}

/// 以不可跟随符号链接/重解析点的方式只读打开文件。
pub fn open_read_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

fn sha256_file(file: &mut File) -> Result<String, String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek for sha256 failed: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read for sha256 failed: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn unique_filename(dir: &Path, safe_name: &str) -> Result<String, String> {
    if !dir.join(safe_name).exists() {
        return Ok(safe_name.to_string());
    }
    let (stem, ext) = match safe_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (safe_name, String::new()),
    };
    for i in 1..=999 {
        let candidate = format!("{stem} ({i}){ext}");
        if !dir.join(&candidate).exists() {
            return Ok(candidate);
        }
    }
    Err("too many duplicate filenames in inbox".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_inbox(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mrd-rd9-{tag}-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn sanitize_rejects_traversal_and_reserved_names() {
        for bad in [
            "",
            ".",
            "..",
            "../secret.txt",
            "sub/file.txt",
            "sub\\file.txt",
            "C:\\Windows\\win.ini",
            "CON",
            "nul.txt",
            "a:b",
        ] {
            assert!(sanitize_filename(bad).is_err(), "must reject {bad:?}");
        }
        assert_eq!(
            sanitize_filename("report-2026.pdf").unwrap(),
            "report-2026.pdf"
        );
    }

    #[test]
    fn chunked_upload_resume_sha256_and_download_roundtrip() {
        let dir = temp_inbox("roundtrip");
        let mut mgr = FileTransferManager::new(dir.clone());
        let payload = b"MobiHop RD9 chunked file transfer payload 0123456789!".to_vec();
        let expected_sha = {
            let d = Sha256::digest(&payload);
            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };

        // 1) 写入前半段后模拟断线重连断点续传
        let off0 = mgr
            .begin_upload("t1".into(), "demo.txt", payload.len() as u64, false)
            .unwrap();
        assert_eq!(off0, 0);
        mgr.write_chunk("t1", 0, &payload[..20]).unwrap();
        // 丢弃内存句柄模拟连接中断，重新创建管理器并 resume=true
        let mut mgr2 = FileTransferManager::new(dir.clone());
        let off1 = mgr2
            .begin_upload("t2".into(), "demo.txt", payload.len() as u64, true)
            .unwrap();
        assert_eq!(off1, 20);
        mgr2.write_chunk("t2", 20, &payload[20..]).unwrap();

        let (saved, size, sha) = mgr2.finish_upload("t2", Some(&expected_sha)).unwrap();
        assert_eq!(saved, "demo.txt");
        assert_eq!(size, payload.len() as u64);
        assert_eq!(sha, expected_sha);

        // 2) 列表与下载校验
        let list = mgr2.list_files().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "demo.txt");
        let (mut f, dl_len, dl_sha) = mgr2.open_download("demo.txt").unwrap();
        assert_eq!(dl_len, payload.len() as u64);
        assert_eq!(dl_sha, expected_sha);
        let mut back = Vec::new();
        f.read_to_end(&mut back).unwrap();
        assert_eq!(back, payload);

        // 3) SHA-256 不匹配必须拒绝并清理 .part
        mgr2.begin_upload("t3".into(), "bad.txt", 4, false).unwrap();
        mgr2.write_chunk("t3", 0, b"1234").unwrap();
        assert!(mgr2
            .finish_upload(
                "t3",
                Some("0000000000000000000000000000000000000000000000000000000000000000")
            )
            .is_err());
        assert!(!dir.join("bad.txt").exists());
        assert!(!dir.join("bad.txt.part").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_clipboard_files_copies_regular_files_and_skips_duplicates_or_dirs() {
        let dir = temp_inbox("clip-stage");
        let src_dir = temp_inbox("clip-src");
        fs::create_dir_all(&src_dir).unwrap();
        let src_file = src_dir.join("notes.txt");
        fs::write(&src_file, b"hello clipboard file").unwrap();
        let sub_dir = src_dir.join("folder");
        fs::create_dir_all(&sub_dir).unwrap();

        let mgr = FileTransferManager::new(dir.clone());
        let staged = mgr
            .stage_clipboard_files(&[
                src_file.clone(),
                sub_dir.clone(),
                src_dir.join("missing.bin"),
            ])
            .unwrap();
        assert_eq!(staged, vec!["notes.txt".to_string()]);
        assert_eq!(
            fs::read(dir.join("notes.txt")).unwrap(),
            b"hello clipboard file"
        );

        // 已在收件箱内的文件再次拉取时直接复用，不重复生成副本
        let staged_again = mgr.stage_clipboard_files(&[dir.join("notes.txt")]).unwrap();
        assert_eq!(staged_again, vec!["notes.txt".to_string()]);
        assert_eq!(mgr.list_files().unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&src_dir);
    }
}
