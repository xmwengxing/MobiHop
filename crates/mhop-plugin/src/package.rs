//! 插件包内容哈希与签名验证接口（MEP Phase 3）。
//!
//! 哈希覆盖“Manifest 的规范化内容（不含 `[signature]`）+ 其余包文件”，
//! 这样 Manifest 自己可以携带对包的签名/哈希，而不会产生自引用。
//! 文件名使用 `/` 分隔并按字典序排序，保证 Windows/Linux 对同一逻辑包得到
//! 相同结果。

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde_json;
use sha2::{Digest, Sha256};

use crate::error::PluginError;
use crate::manifest::{PluginManifest, MANIFEST_FILE};

/// 单个插件包解码后的总字节上限。
pub const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
/// 单个插件包的文件/目录条目上限。
pub const MAX_PACKAGE_ENTRIES: usize = 4096;
const HASH_DOMAIN: &[u8] = b"mhop-package-v1\0";

/// 包哈希算法：SHA-256，输出 64 位小写十六进制。
pub fn package_hash(root: &Path) -> Result<String, PluginError> {
    let manifest = read_and_validate_manifest(root)?;
    let manifest_bytes = canonical_manifest_bytes(&manifest)?;

    let mut files = Vec::new();
    let mut total = 0u64;
    let mut entries = 0usize;
    collect_files(root, root, &mut files, &mut total, &mut entries)?;
    files.sort_by(|left, right| left.0.cmp(&right.0));

    let mut hasher = Sha256::new();
    hasher.update(HASH_DOMAIN);
    hasher.update((manifest_bytes.len() as u64).to_le_bytes());
    hasher.update(&manifest_bytes);
    for (relative, path) in files {
        let metadata = std::fs::metadata(&path).map_err(|e| PluginError::io(path.clone(), e))?;
        hasher.update((relative.len() as u64).to_le_bytes());
        hasher.update(relative.as_bytes());
        hasher.update(metadata.len().to_le_bytes());
        let mut file = std::fs::File::open(&path).map_err(|e| PluginError::io(path.clone(), e))?;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(|e| PluginError::io(path.clone(), e))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// 如果 Manifest 声明了 `signature.hash`，要求它与实际包哈希一致。
/// Phase 3 只校验哈希；签名本身由 [`crate::signature::SignatureVerifier`] 负责。
pub fn verify_manifest_hash(
    manifest: &PluginManifest,
    actual_hash: &str,
) -> Result<(), PluginError> {
    let Some(expected) = manifest
        .signature
        .as_ref()
        .and_then(|signature| signature.hash.as_deref())
        .map(str::trim)
        .filter(|hash| !hash.is_empty())
    else {
        return Ok(());
    };
    let expected = expected.strip_prefix("sha256:").unwrap_or(expected);
    if !actual_hash.eq_ignore_ascii_case(expected) {
        return Err(PluginError::HashMismatch {
            expected: expected.to_string(),
            actual: actual_hash.to_string(),
        });
    }
    Ok(())
}

fn read_and_validate_manifest(root: &Path) -> Result<PluginManifest, PluginError> {
    let path = root.join(MANIFEST_FILE);
    let metadata =
        std::fs::symlink_metadata(&path).map_err(|e| PluginError::io(path.clone(), e))?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::UnsafePath(path.display().to_string()));
    }
    if !metadata.is_file() {
        return Err(PluginError::PackageInvalid(format!(
            "{MANIFEST_FILE} is not a regular file"
        )));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| PluginError::io(path, e))?;
    PluginManifest::from_toml_str(&text)
}

fn canonical_manifest_bytes(manifest: &PluginManifest) -> Result<Vec<u8>, PluginError> {
    let mut unsigned = manifest.clone();
    // 签名块不能参与自身哈希；其余 Manifest 字段（包括权限）都必须被覆盖。
    unsigned.signature = None;
    serde_json::to_vec(&unsigned)
        .map_err(|e| PluginError::PackageInvalid(format!("manifest canonicalization failed: {e}")))
}

fn collect_files(
    root: &Path,
    dir: &Path,
    files: &mut Vec<(String, PathBuf)>,
    total: &mut u64,
    entries: &mut usize,
) -> Result<(), PluginError> {
    let metadata =
        std::fs::symlink_metadata(dir).map_err(|e| PluginError::io(dir.to_path_buf(), e))?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::UnsafePath(dir.display().to_string()));
    }
    *entries += 1;
    if *entries > MAX_PACKAGE_ENTRIES {
        return Err(PluginError::TooManyEntries(MAX_PACKAGE_ENTRIES));
    }
    if metadata.is_dir() {
        let mut children = std::fs::read_dir(dir)
            .map_err(|e| PluginError::io(dir.to_path_buf(), e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PluginError::io(dir.to_path_buf(), e))?;
        children.sort_by_key(|entry| entry.file_name());
        for entry in children {
            collect_files(root, &entry.path(), files, total, entries)?;
        }
        return Ok(());
    }
    if !metadata.is_file() {
        return Err(PluginError::UnsafePath(format!(
            "unsupported package entry: {}",
            dir.display()
        )));
    }

    let relative = dir
        .strip_prefix(root)
        .map_err(|_| PluginError::PackageInvalid("package file escaped its root".into()))?;
    // 根 Manifest 用规范化 JSON 参与哈希，避免 `[signature]` 自引用。
    if relative == Path::new(MANIFEST_FILE) {
        return Ok(());
    }
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(PluginError::PackageInvalid(format!(
            "unsupported package path: {}",
            relative.display()
        )));
    }
    let relative = relative
        .to_str()
        .ok_or_else(|| PluginError::PackageInvalid("package path is not UTF-8".into()))?
        .replace('\\', "/");

    *total = total
        .checked_add(metadata.len())
        .ok_or(PluginError::PackageTooLarge(MAX_PACKAGE_BYTES))?;
    if *total > MAX_PACKAGE_BYTES {
        return Err(PluginError::PackageTooLarge(MAX_PACKAGE_BYTES));
    }
    files.push((relative, dir.to_path_buf()));
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::PluginManifest;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mhop-plugin-package-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_package(root: &Path) {
        std::fs::create_dir_all(root.join("ui")).unwrap();
        std::fs::write(
            root.join(MANIFEST_FILE),
            "manifest_version = 1\nid = \"com.example.hash\"\nname = \"Hash Test\"\nversion = \"1.0.0\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\nnetwork_read = true\n",
        )
        .unwrap();
        std::fs::write(root.join("plugin.wasm"), b"\0asm").unwrap();
        std::fs::write(root.join("ui/index.html"), b"<html></html>").unwrap();
    }

    #[test]
    fn hash_is_stable_and_changes_with_package_content() {
        let dir = temp_dir("stable");
        write_package(&dir);
        let first = package_hash(&dir).unwrap();
        assert_eq!(first, package_hash(&dir).unwrap());
        assert_eq!(first.len(), 64);

        std::fs::write(dir.join("plugin.wasm"), b"\0asm-updated").unwrap();
        let second = package_hash(&dir).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn hash_ignores_signature_block_but_covers_permissions() {
        let dir = temp_dir("signature");
        write_package(&dir);
        let before = package_hash(&dir).unwrap();

        let manifest_path = dir.join(MANIFEST_FILE);
        let mut text = std::fs::read_to_string(&manifest_path).unwrap();
        text.push_str("\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"key\"\nsignature = \"sig\"\nhash = \"deadbeef\"\n");
        std::fs::write(&manifest_path, text).unwrap();
        assert_eq!(before, package_hash(&dir).unwrap());

        let manifest =
            PluginManifest::from_toml_str(&std::fs::read_to_string(&manifest_path).unwrap())
                .unwrap();
        assert!(matches!(
            verify_manifest_hash(&manifest, &before),
            Err(PluginError::HashMismatch { .. })
        ));

        let mut changed = std::fs::read_to_string(&manifest_path).unwrap();
        changed = changed.replace("network_read = true", "network_read = false");
        std::fs::write(&manifest_path, changed).unwrap();
        assert_ne!(before, package_hash(&dir).unwrap());
    }
}
