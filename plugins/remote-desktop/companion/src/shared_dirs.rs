//! Phase 3：按设备授权的只读受控共享目录。
//!
//! 授权在 Host 启动配置中显式声明（`name=path@device1,device2`），目录仅对匹配
//! Viewer 设备名或来源地址的会话可见；任何时候都不接受对端传入的绝对路径或 `..`，
//! 也不跟随符号链接/Reparse Point。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const MAX_SHARED_DIR_ENTRIES: usize = 4096;
pub const MAX_SHARED_DIR_DEPTH: usize = 12;
pub const MAX_SHARED_FILE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedDirEntry {
    pub rel_path: String,
    pub size: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedDirSummary {
    pub id: String,
    pub name: String,
    pub entries: Vec<SharedDirEntry>,
}

#[derive(Debug, Clone)]
pub struct SharedDirGrant {
    pub id: String,
    pub name: String,
    pub root: PathBuf,
    /// 允许访问的设备名或来源 IP；`*` 表示任意已认证 Viewer（仍需显式授权）。
    pub allowed_devices: Vec<String>,
}

fn peer_ip_matches(peer_ip: &str, allowed: &str) -> bool {
    let allowed = allowed.trim().trim_matches(['[', ']']);
    if let Ok(ip) = allowed.parse::<std::net::IpAddr>() {
        let peer = peer_ip
            .trim()
            .parse::<std::net::SocketAddr>()
            .map(|a| a.ip())
            .ok()
            .or_else(|| peer_ip.trim().trim_matches(['[', ']']).parse().ok());
        return peer == Some(ip);
    }
    false
}

impl SharedDirGrant {
    /// 只按经过网络连接确认的对端 IP 或通配符授权；不接受对端自报的 viewer_name。
    pub fn allows(&self, _viewer_name: &str, peer_ip: &str) -> bool {
        if self.allowed_devices.is_empty() {
            return false;
        }
        self.allowed_devices.iter().any(|dev| {
            let d = dev.trim();
            d == "*" || peer_ip_matches(peer_ip, d)
        })
    }
}

/// 解析 `name=path@device1,device2`（路径中可包含 `=`，以最后一个 `@` 分割设备列表）。
pub fn parse_share_dir_spec(index: usize, spec: &str) -> Result<SharedDirGrant, String> {
    let (name_path, devices) = spec
        .rsplit_once('@')
        .ok_or_else(|| "share dir spec must be name=path@device[,device]".to_string())?;
    let (name, path) = name_path
        .split_once('=')
        .ok_or_else(|| "share dir spec must be name=path@device[,device]".to_string())?;
    let name = name.trim();
    let path = path.trim();
    if name.is_empty() || path.is_empty() {
        return Err("share dir name/path must not be empty".into());
    }
    crate::file_transfer::sanitize_filename(name)?;
    let allowed_devices: Vec<String> = devices
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed_devices.is_empty() {
        return Err("share dir requires at least one authorized device".into());
    }
    let root = fs::canonicalize(path).map_err(|e| format!("share dir path invalid: {e}"))?;
    if !root.is_dir() {
        return Err("share dir path is not a directory".into());
    }
    Ok(SharedDirGrant {
        id: format!("sd{}", index + 1),
        name: name.to_string(),
        root,
        allowed_devices,
    })
}

/// 规范化并校验共享目录内相对路径。
pub fn sanitize_shared_rel_path(raw: &str) -> Result<String, String> {
    let normalized = raw.replace('\\', "/");
    if raw.starts_with('/') || raw.starts_with('\\') || normalized.as_bytes().get(1) == Some(&b':')
    {
        return Err("absolute shared paths are not allowed".into());
    }
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("shared path must be 1..=1024 bytes".into());
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() > MAX_SHARED_DIR_DEPTH + 1 {
        return Err("shared path is too deep".into());
    }
    for part in &parts {
        crate::file_transfer::sanitize_filename(part)?;
    }
    Ok(parts.join("/"))
}

/// 授权目录集合（Host 端保存，按会话过滤）。
#[derive(Debug, Clone, Default)]
pub struct SharedDirSet {
    grants: Vec<SharedDirGrant>,
}

impl SharedDirSet {
    pub fn new(grants: Vec<SharedDirGrant>) -> Self {
        Self { grants }
    }

    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    pub fn grants_for(&self, viewer_name: &str, peer_ip: &str) -> Vec<&SharedDirGrant> {
        self.grants
            .iter()
            .filter(|g| g.allows(viewer_name, peer_ip))
            .collect()
    }

    pub fn list_for(&self, viewer_name: &str, peer_ip: &str) -> Vec<SharedDirSummary> {
        self.grants_for(viewer_name, peer_ip)
            .into_iter()
            .map(list_grant)
            .collect()
    }

    pub fn find_authorized(
        &self,
        dir_id: &str,
        viewer_name: &str,
        peer_ip: &str,
    ) -> Option<&SharedDirGrant> {
        self.grants
            .iter()
            .find(|g| g.id == dir_id && g.allows(viewer_name, peer_ip))
    }
}

fn list_grant(grant: &SharedDirGrant) -> SharedDirSummary {
    let mut entries = Vec::new();
    let mut visited = HashSet::new();
    let _ = walk_dir(&grant.root, "", 0, &mut entries, &mut visited);
    SharedDirSummary {
        id: grant.id.clone(),
        name: grant.name.clone(),
        entries,
    }
}

fn walk_dir(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    out: &mut Vec<SharedDirEntry>,
    visited: &mut HashSet<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_SHARED_DIR_DEPTH || out.len() >= MAX_SHARED_DIR_ENTRIES {
        return Ok(());
    }
    let canonical = fs::canonicalize(dir).map_err(|e| format!("canonicalize shared dir: {e}"))?;
    if !visited.insert(canonical) {
        return Ok(());
    }
    let rd = fs::read_dir(dir).map_err(|e| format!("read shared dir: {e}"))?;
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for path in children {
        if out.len() >= MAX_SHARED_DIR_ENTRIES {
            break;
        }
        if crate::file_transfer::path_is_link_or_reparse(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(safe) = crate::file_transfer::sanitize_filename(name) else {
            continue;
        };
        let rel = if rel_prefix.is_empty() {
            safe
        } else {
            format!("{rel_prefix}/{safe}")
        };
        if meta.is_dir() {
            out.push(SharedDirEntry {
                rel_path: rel.clone(),
                size: 0,
                is_dir: true,
            });
            let _ = walk_dir(&path, &rel, depth + 1, out, visited);
        } else if meta.is_file() {
            out.push(SharedDirEntry {
                rel_path: rel,
                size: meta.len(),
                is_dir: false,
            });
        }
    }
    Ok(())
}

/// 安全打开授权目录内单个文件（不跟随链接，返回有界 reader）。
pub fn open_shared_file(grant: &SharedDirGrant, rel_path: &str) -> Result<(fs::File, u64), String> {
    let norm = sanitize_shared_rel_path(rel_path)?;
    let candidate = grant
        .root
        .join(norm.replace('/', std::path::MAIN_SEPARATOR_STR));
    let file = crate::file_transfer::open_read_nofollow(&candidate)
        .map_err(|e| format!("open shared file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat shared file: {e}"))?;
    if !meta.is_file() {
        return Err("shared path is not a regular file".into());
    }
    if meta.len() > MAX_SHARED_FILE_BYTES {
        return Err("shared file exceeds size limit".into());
    }
    let canonical =
        fs::canonicalize(&candidate).map_err(|e| format!("canonicalize shared file: {e}"))?;
    if !canonical.starts_with(&grant.root) {
        return Err("shared path escapes authorized root".into());
    }
    Ok((file, meta.len()))
}

/// 安全读取授权目录内单个文件，返回 `(bytes, sha256)`。
pub fn read_shared_file(
    grant: &SharedDirGrant,
    rel_path: &str,
) -> Result<(Vec<u8>, String), String> {
    use std::io::Read;
    let (file, len) = open_shared_file(grant, rel_path)?;
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(MAX_SHARED_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read shared file: {e}"))?;
    if bytes.len() as u64 > MAX_SHARED_FILE_BYTES {
        return Err("shared file exceeds size limit".into());
    }
    let sha = crate::clipboard_offer::sha256_hex(&bytes);
    Ok((bytes, sha))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "mrd-shared-{tag}-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn parses_spec_and_enforces_ip_authorization() {
        let dir = tmp("auth");
        let spec = format!("docs={}@10.0.0.2,fd7a:115c::1", dir.display());
        let grant = parse_share_dir_spec(0, &spec).unwrap();
        assert!(grant.allows("Alice", "10.0.0.2:5000"));
        assert!(grant.allows("other", "[fd7a:115c::1]:5000"));
        assert!(!grant.allows("10.0.0.2", "10.0.0.4"));
        assert!(!grant.allows("other", "10.0.0.3"));
        assert!(parse_share_dir_spec(1, &format!("docs={}", dir.display())).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lists_and_reads_within_root_only() {
        let dir = tmp("list");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/a.txt"), b"hello").unwrap();
        let grant = parse_share_dir_spec(0, &format!("work={}@*", dir.display())).unwrap();
        let set = SharedDirSet::new(vec![grant]);
        let list = set.list_for("v", "127.0.0.1");
        assert_eq!(list.len(), 1);
        assert!(list[0]
            .entries
            .iter()
            .any(|e| e.rel_path == "sub/a.txt" && e.size == 5));
        let grant = set.find_authorized("sd1", "v", "127.0.0.1").unwrap();
        let (bytes, sha) = read_shared_file(grant, "sub/a.txt").unwrap();
        assert_eq!(bytes, b"hello");
        assert_eq!(sha, crate::clipboard_offer::sha256_hex(b"hello"));
        assert!(read_shared_file(grant, "../escape").is_err());
        assert!(read_shared_file(grant, "sub/a.txt/x").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
