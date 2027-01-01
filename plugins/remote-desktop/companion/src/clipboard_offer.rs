//! Phase 3：延迟拉取式剪贴板文件/文件夹清单与本地安全读取。
//!
//! 复制（Ctrl+C）时只扫描元数据并发送 [`ClipboardOffer`]，真正粘贴或显式拉取时才按块
//! 传输内容。清单只包含不透明 `entry_id` 与经过严格校验的相对路径；宿主读取时通过
//! 会话内保存的 `entry_id -> PathBuf` 映射取文件，绝不接受对端传入任意路径。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 单次剪贴板清单最多条目数（文件 + 目录）。
pub const MAX_CLIPBOARD_ENTRIES: usize = 2048;
/// 剪贴板流式分块原始字节数（24 KiB → base64 约 32 KiB，供旧版 JSON/Base64 回退路径使用）。
pub const CLIPBOARD_CHUNK_BYTES: usize = 24 * 1024;
/// BLK2 零 Base64 二进制分块原始字节数（64 KiB，直接裸字节发送）。
pub const CLIPBOARD_BINARY_CHUNK_BYTES: usize = 64 * 1024;
/// 热预传（CF_HDROP）自动同步上限（2 MiB）：≤2 MiB 全应用即刻可用，>2 MiB 走延迟渲染虚拟剪贴板按需拉取。
pub const EAGER_CLIPBOARD_MAX_BYTES: u64 = 2 * 1024 * 1024;
/// 清单最大目录深度。
pub const MAX_CLIPBOARD_DEPTH: usize = 16;
/// 单次清单总字节上限（与收件箱单文件上限一致：2 GiB）。
pub const MAX_CLIPBOARD_OFFER_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// 剪贴板图片上限（DIB/原始 RGBA 字节）。
pub const MAX_CLIPBOARD_IMAGE_BYTES: usize = 32 * 1024 * 1024;

/// 清单中的单个文件或目录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardFileEntry {
    pub entry_id: String,
    /// 相对路径，统一使用 `/` 分隔，不允许 `..` 或绝对路径。
    pub rel_path: String,
    pub size: u64,
    pub is_dir: bool,
}

/// 剪贴板图片元数据（实际字节在拉取时传输）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardImageMeta {
    /// `image/bmp`（DIB/BMP 字节）或 `raw_rgba`。
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub size: u64,
}

/// 剪贴板文件/图片清单（仅元数据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardOffer {
    pub offer_id: String,
    #[serde(default)]
    pub files: Vec<ClipboardFileEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ClipboardImageMeta>,
    pub total_bytes: u64,
}

impl ClipboardOffer {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.image.is_none()
    }

    pub fn file_count(&self) -> usize {
        self.files.iter().filter(|e| !e.is_dir).count()
    }
}

/// 实际图片负载（DIB 或 raw RGBA）。
#[derive(Debug, Clone)]
pub struct ClipboardImageData {
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

impl ClipboardImageData {
    pub fn meta(&self) -> ClipboardImageMeta {
        ClipboardImageMeta {
            mime: self.mime.clone(),
            width: self.width,
            height: self.height,
            size: self.data.len() as u64,
        }
    }
}

/// 本地清单：wire 元数据 + 仅保留在本进程内存中的真实路径/图片字节。
pub struct LocalClipboardOffer {
    pub offer: ClipboardOffer,
    paths: HashMap<String, PathBuf>,
    image: Option<ClipboardImageData>,
}

impl LocalClipboardOffer {
    pub fn path_for(&self, entry_id: &str) -> Option<&Path> {
        self.paths.get(entry_id).map(PathBuf::as_path)
    }

    pub fn image(&self) -> Option<&ClipboardImageData> {
        self.image.as_ref()
    }

    /// 读取清单条目内容并返回 `(bytes, sha256)`；只允许读取清单中登记且仍为普通文件的路径。
    pub fn read_entry(&self, entry_id: &str) -> Result<(Vec<u8>, String), String> {
        let entry = self
            .offer
            .files
            .iter()
            .find(|e| e.entry_id == entry_id)
            .ok_or_else(|| "unknown clipboard entry_id".to_string())?;
        if entry.is_dir {
            return Err("clipboard entry is a directory".into());
        }
        let path = self
            .path_for(entry_id)
            .ok_or_else(|| "clipboard entry path missing".to_string())?;
        if crate::file_transfer::path_is_link_or_reparse(path) {
            return Err("clipboard source is a symlink/reparse point".into());
        }
        let meta = fs::metadata(path).map_err(|e| format!("stat clipboard source: {e}"))?;
        if !meta.is_file() || meta.len() != entry.size {
            return Err("clipboard source changed since copy".into());
        }
        let bytes = fs::read(path).map_err(|e| format!("read clipboard source: {e}"))?;
        let sha = sha256_hex(&bytes);
        Ok((bytes, sha))
    }

    pub fn image_bytes(&self) -> Option<&ClipboardImageData> {
        self.image.as_ref()
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// 校验并规范化 64 位十六进制 SHA-256；空值/非法长度一律拒绝。
pub fn parse_sha256_hex(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("sha256 must be a 64-character hex digest".into());
    }
    Ok(s.to_ascii_lowercase())
}

/// 校验并规范化相对路径；拒绝绝对路径、`..`、空段、Windows 保留名与非法字符。
pub fn sanitize_rel_path(raw: &str) -> Result<String, String> {
    let normalized = raw.replace('\\', "/");
    if raw.starts_with('/') || raw.starts_with('\\') || normalized.as_bytes().get(1) == Some(&b':')
    {
        return Err("absolute paths are not allowed".into());
    }
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("relative path must be 1..=1024 bytes".into());
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() > MAX_CLIPBOARD_DEPTH + 1 {
        return Err("relative path is too deep".into());
    }
    for part in &parts {
        crate::file_transfer::sanitize_filename(part)?;
    }
    Ok(parts.join("/"))
}

fn safe_component(raw: &str) -> Result<String, String> {
    crate::file_transfer::sanitize_filename(raw)
}

fn walk_entry(
    path: &Path,
    rel_prefix: &str,
    depth: usize,
    entries: &mut Vec<ClipboardFileEntry>,
    paths: &mut HashMap<String, PathBuf>,
    visited: &mut HashSet<PathBuf>,
) -> Result<u64, String> {
    if entries.len() >= MAX_CLIPBOARD_ENTRIES {
        return Err(format!(
            "clipboard offer exceeds {MAX_CLIPBOARD_ENTRIES} entries"
        ));
    }
    if depth > MAX_CLIPBOARD_DEPTH {
        return Err("clipboard folder exceeds maximum depth".into());
    }
    if crate::file_transfer::path_is_link_or_reparse(path) {
        return Err("clipboard source contains a symlink/reparse point".into());
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat clipboard source: {e}"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "clipboard source has non-UTF-8 name".to_string())?;
    let safe = safe_component(name)?;
    let rel = if rel_prefix.is_empty() {
        safe
    } else {
        format!("{rel_prefix}/{safe}")
    };
    let id = format!("e{}", entries.len());
    if meta.is_dir() {
        let canonical = fs::canonicalize(path).map_err(|e| format!("canonicalize folder: {e}"))?;
        if !visited.insert(canonical) {
            return Err("clipboard folder contains a cycle".into());
        }
        entries.push(ClipboardFileEntry {
            entry_id: id,
            rel_path: rel.clone(),
            size: 0,
            is_dir: true,
        });
        let mut total = 0u64;
        let rd = fs::read_dir(path).map_err(|e| format!("read clipboard folder: {e}"))?;
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        for child in children {
            total = total.saturating_add(walk_entry(
                &child,
                &rel,
                depth + 1,
                entries,
                paths,
                visited,
            )?);
        }
        Ok(total)
    } else if meta.is_file() {
        let len = meta.len();
        if entries.iter().any(|e| !e.is_dir && e.rel_path == rel) {
            return Err("duplicate clipboard path".into());
        }
        entries.push(ClipboardFileEntry {
            entry_id: id.clone(),
            rel_path: rel,
            size: len,
            is_dir: false,
        });
        paths.insert(id, path.to_path_buf());
        Ok(len)
    } else {
        Err("clipboard source is not a regular file or directory".into())
    }
}

/// 从本地剪贴板路径与可选图片构建延迟拉取清单。
///
/// 不可访问的条目、符号链接/Reparse Point 与非法文件名会被跳过；若全部无效且无图片则返回
/// 错误。超过条目数/字节/深度限制时返回错误，避免把有歧义的半份清单发给对端。
pub fn build_local_offer(
    offer_id: String,
    source_paths: &[PathBuf],
    image: Option<ClipboardImageData>,
) -> Result<LocalClipboardOffer, String> {
    if let Some(img) = &image {
        if img.data.is_empty() || img.data.len() > MAX_CLIPBOARD_IMAGE_BYTES {
            return Err("clipboard image is empty or exceeds size limit".into());
        }
    }
    let mut entries = Vec::new();
    let mut paths = HashMap::new();
    let mut visited = HashSet::new();
    let mut total_bytes = 0u64;
    for src in source_paths
        .iter()
        .take(crate::clipboard::MAX_CLIPBOARD_FILES)
    {
        if crate::file_transfer::path_is_link_or_reparse(src) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(src) else {
            continue;
        };
        if !meta.is_file() && !meta.is_dir() {
            continue;
        }
        match walk_entry(src, "", 0, &mut entries, &mut paths, &mut visited) {
            Ok(bytes) => {
                total_bytes = total_bytes.saturating_add(bytes);
                if total_bytes > MAX_CLIPBOARD_OFFER_BYTES {
                    return Err("clipboard offer exceeds total size limit".into());
                }
            }
            Err(_) => {
                // 单个非法/不可读条目跳过；若本轮已部分加入该条目的子项，保守放弃整份清单
                // 以保证清单与路径映射一致。
                return Err("clipboard source contains unsafe or unsupported entries".into());
            }
        }
    }
    let image_meta = image.as_ref().map(ClipboardImageData::meta);
    if entries.is_empty() && image_meta.is_none() {
        return Err("clipboard contains no transferable files or image".into());
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let _ = now_ms;
    let offer = ClipboardOffer {
        offer_id,
        total_bytes: total_bytes.saturating_add(image_meta.as_ref().map_or(0, |m| m.size)),
        files: entries,
        image: image_meta,
    };
    Ok(LocalClipboardOffer {
        offer,
        paths,
        image,
    })
}

/// 离线/单测用途：仅校验清单 JSON 是否在安全边界内。
pub fn validate_offer(offer: &ClipboardOffer) -> Result<(), String> {
    if offer.offer_id.is_empty() || offer.offer_id.len() > 128 {
        return Err("invalid offer_id".into());
    }
    if offer.files.len() > MAX_CLIPBOARD_ENTRIES {
        return Err("too many clipboard entries".into());
    }
    let mut seen_ids = HashSet::new();
    let mut seen_paths = HashSet::new();
    let mut total = 0u64;
    for e in &offer.files {
        if !seen_ids.insert(e.entry_id.clone()) {
            return Err("duplicate entry_id".into());
        }
        let norm = sanitize_rel_path(&e.rel_path)?;
        if norm != e.rel_path {
            return Err("non-normalized clipboard rel_path".into());
        }
        if !seen_paths.insert(e.rel_path.clone()) {
            return Err("duplicate clipboard rel_path".into());
        }
        if e.is_dir && e.size != 0 {
            return Err("directory entry must have zero size".into());
        }
        total = total.saturating_add(e.size);
    }
    if let Some(img) = &offer.image {
        if img.width == 0 || img.height == 0 || img.width > 16384 || img.height > 16384 {
            return Err("invalid clipboard image dimensions".into());
        }
        if !matches!(img.mime.as_str(), "image/bmp" | "raw_rgba" | "image/png") {
            return Err("unsupported clipboard image mime".into());
        }
        if img.size == 0 || img.size > MAX_CLIPBOARD_IMAGE_BYTES as u64 {
            return Err("invalid clipboard image size".into());
        }
        total = total.saturating_add(img.size);
    }
    if total > MAX_CLIPBOARD_OFFER_BYTES {
        return Err("clipboard offer exceeds total size limit".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "mrd-clipoffer-{tag}-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rel_path_rejects_traversal_and_normalizes_separators() {
        assert_eq!(sanitize_rel_path("docs\\a.txt").unwrap(), "docs/a.txt");
        for bad in ["", "../x", "a/../../b", "/abs", "C:/x", "a//b", "con"] {
            assert!(sanitize_rel_path(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn build_offer_walks_nested_folder_and_reads_entries() {
        let dir = tmp("nested");
        fs::create_dir_all(dir.join("folder/sub")).unwrap();
        fs::write(dir.join("root.txt"), b"root").unwrap();
        fs::write(dir.join("folder/inner.txt"), b"inner").unwrap();
        fs::write(dir.join("folder/sub/deep.txt"), b"deep").unwrap();
        let local = build_local_offer(
            "offer-1".into(),
            &[dir.join("root.txt"), dir.join("folder")],
            None,
        )
        .unwrap();
        assert_eq!(local.offer.file_count(), 3);
        assert!(local
            .offer
            .files
            .iter()
            .any(|e| e.is_dir && e.rel_path == "folder/sub"));
        let inner = local
            .offer
            .files
            .iter()
            .find(|e| e.rel_path == "folder/inner.txt")
            .unwrap();
        let (bytes, sha) = local.read_entry(&inner.entry_id).unwrap();
        assert_eq!(bytes, b"inner");
        assert_eq!(sha, sha256_hex(b"inner"));
        assert!(validate_offer(&local.offer).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn offer_validation_rejects_bad_paths_and_missing_image_size() {
        let mut offer = ClipboardOffer {
            offer_id: "o".into(),
            files: vec![ClipboardFileEntry {
                entry_id: "e0".into(),
                rel_path: "../escape".into(),
                size: 1,
                is_dir: false,
            }],
            image: None,
            total_bytes: 1,
        };
        assert!(validate_offer(&offer).is_err());
        offer.files[0].rel_path = "ok.txt".into();
        assert!(validate_offer(&offer).is_ok());
        offer.image = Some(ClipboardImageMeta {
            mime: "image/bmp".into(),
            width: 1,
            height: 1,
            size: 0,
        });
        assert!(validate_offer(&offer).is_err());
    }
}
