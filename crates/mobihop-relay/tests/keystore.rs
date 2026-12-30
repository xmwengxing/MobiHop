//! M6 生产接线：密钥持久化往返与损坏拒绝。
//!
//! 测试目录固定放在 workspace 的 `target/` 下（不依赖系统 `%TEMP%`），
//! 避免 Windows 沙箱对 `%TEMP%` 的写入限制。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mobihop_relay::{load_or_generate_keys, RelayError, IDENTITY_FILE, TUNNEL_FILE};

fn tmp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/mh-relay-tests")
        .join(format!("{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn keys_persist_and_reload_with_same_node_id() {
    let dir = tmp_dir("persist");
    let (id1, tun1) = load_or_generate_keys(&dir).unwrap();
    let (id2, tun2) = load_or_generate_keys(&dir).unwrap();
    assert_eq!(id1.node_id(), id2.node_id(), "重启必须恢复同一 NodeId");
    assert_eq!(id1.to_bytes(), id2.to_bytes());
    assert_eq!(tun1.to_bytes(), tun2.to_bytes());

    assert_eq!(std::fs::read(dir.join(IDENTITY_FILE)).unwrap().len(), 32);
    assert_eq!(std::fs::read(dir.join(TUNNEL_FILE)).unwrap().len(), 32);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_identity_key_is_rejected() {
    let dir = tmp_dir("bad-id");
    load_or_generate_keys(&dir).unwrap();
    std::fs::write(dir.join(IDENTITY_FILE), b"too-short").unwrap();
    assert!(matches!(
        load_or_generate_keys(&dir),
        Err(RelayError::KeyStore(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_tunnel_key_is_rejected() {
    let dir = tmp_dir("bad-tun");
    load_or_generate_keys(&dir).unwrap();
    std::fs::write(dir.join(TUNNEL_FILE), b"too-short").unwrap();
    assert!(matches!(
        load_or_generate_keys(&dir),
        Err(RelayError::KeyStore(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn different_data_dirs_produce_different_node_ids() {
    let a = tmp_dir("dir-a");
    let b = tmp_dir("dir-b");
    let (id_a, _) = load_or_generate_keys(&a).unwrap();
    let (id_b, _) = load_or_generate_keys(&b).unwrap();
    assert_ne!(id_a.node_id(), id_b.node_id());
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

#[cfg(windows)]
#[test]
fn windows_key_files_have_restricted_dacl() {
    let dir = tmp_dir("win-acl");
    load_or_generate_keys(&dir).unwrap();
    for name in [IDENTITY_FILE, TUNNEL_FILE] {
        let path = dir.join(name);
        let out = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .expect("icacls");
        assert!(out.status.success(), "icacls 查询失败：{out:?}");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let explicit: Vec<&str> = text.lines().filter(|line| line.contains(":(")).collect();
        assert_eq!(explicit.len(), 3, "{name} 应仅有三个显式 ACE：{text}");
        assert!(
            !explicit.iter().any(|line| line.contains("(I)")),
            "{name} 不应保留继承 ACE：{text}"
        );
        assert_eq!(
            explicit.iter().filter(|line| line.contains(":(F)")).count(),
            2,
            "{name} 应仅当前用户与 Administrators 具有 Full：{text}"
        );
        assert_eq!(
            explicit.iter().filter(|line| line.contains(":(R)")).count(),
            1,
            "{name} 应仅 SYSTEM 具有 Read：{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
