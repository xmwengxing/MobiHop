//! Phase B-1/B-4：真实 ed25519 验证、可信公钥库、撤销名单与存储一致性。

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use mhop_plugin::package::{package_hash, MAX_PACKAGE_BYTES};
use mhop_plugin::signature::{
    encode_public_key, encode_signature_record, parse_public_key, parse_signature_record,
};
use mhop_plugin::{
    LifecycleOutcome, PluginError, PluginLifecycle, PluginState, PluginStore, TrustLevel,
    TrustStore, MANIFEST_FILE,
};

const KEY_ID: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn write_package(dir: &Path, subdir: &str, id: &str, version: &str) -> PathBuf {
    let root = dir.join(subdir);
    std::fs::create_dir_all(&root).unwrap();
    let manifest = format!(
        "manifest_version = 1\nid = \"{id}\"\nname = \"Signed Demo\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\nnetwork_read = true\n"
    );
    std::fs::write(root.join(MANIFEST_FILE), manifest).unwrap();
    std::fs::write(root.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
    root
}

/// 用给定密钥给包签名：签名消息 = 包哈希的小写十六进制 ASCII。
fn sign_package(root: &Path, key: &SigningKey, key_id: [u8; 8], prehashed: bool) -> String {
    let hash = package_hash(root).unwrap();
    let signature = if prehashed {
        let digest = mhop_plugin::signature::prehash(hash.as_bytes());
        key.sign(&digest)
    } else {
        key.sign(hash.as_bytes())
    };
    let public_key = encode_public_key(&key_id, &key.verifying_key().to_bytes());
    let record = encode_signature_record(&key_id, &signature.to_bytes(), prehashed);
    let manifest_path = root.join(MANIFEST_FILE);
    let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
    manifest.push_str(&format!(
        "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{public_key}\"\nsignature = \"{record}\"\nhash = \"{hash}\"\n"
    ));
    std::fs::write(&manifest_path, manifest).unwrap();
    // 签名块不参与包哈希：写入后哈希必须保持不变，否则签名自我失效。
    assert_eq!(package_hash(root).unwrap(), hash);
    hash
}

fn trust_with_key(data_dir: &Path, key: &SigningKey, key_id: [u8; 8]) -> TrustStore {
    let trust = TrustStore::new(data_dir);
    let encoded = encode_public_key(&key_id, &key.verifying_key().to_bytes());
    trust.add_key(&encoded, "dev").unwrap();
    trust
}

fn install_and_enable(
    data_dir: &Path,
    source: &Path,
    id: &str,
) -> (PluginLifecycle, LifecycleOutcome) {
    let lifecycle = PluginLifecycle::new(data_dir);
    lifecycle.install_path(source).unwrap();
    let outcome = lifecycle.enable(id, true, &[], false).unwrap();
    (lifecycle, outcome)
}

#[test]
fn signed_package_installs_as_signed_and_enables_without_flag() {
    let dir = tempfile::tempdir().unwrap();
    let key = signing_key(7);
    let source = write_package(dir.path(), "src", "com.example.signed", "1.0.0");
    sign_package(&source, &key, KEY_ID, false);
    trust_with_key(dir.path(), &key, KEY_ID);

    let lifecycle = PluginLifecycle::new(dir.path());
    let installed = lifecycle.install_path(&source).unwrap();
    assert_eq!(installed.plugin.trust, TrustLevel::Signed);
    assert!(installed
        .warnings
        .iter()
        .any(|line| line.contains("签名已验证")));

    let enabled = lifecycle
        .enable("com.example.signed", true, &[], false)
        .unwrap();
    assert_eq!(enabled.plugin.state, PluginState::Enabled);
    assert!(enabled.plugin.granted.network_read);
}

#[test]
fn prehashed_minisign_records_are_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let key = signing_key(9);
    let source = write_package(dir.path(), "src", "com.example.prehash", "1.0.0");
    sign_package(&source, &key, KEY_ID, true);
    trust_with_key(dir.path(), &key, KEY_ID);
    let installed = PluginLifecycle::new(dir.path())
        .install_path(&source)
        .unwrap();
    assert_eq!(installed.plugin.trust, TrustLevel::Signed);
}

#[test]
fn forged_signature_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let honest = signing_key(3);
    let attacker = signing_key(4);
    let source = write_package(dir.path(), "src", "com.example.forged", "1.0.0");
    // 攻击者用自己的钥匙签，但把受害者的公钥写进 Manifest。
    let hash = package_hash(&source).unwrap();
    let signature = attacker.sign(hash.as_bytes());
    let public_key = encode_public_key(&KEY_ID, &honest.verifying_key().to_bytes());
    let record = encode_signature_record(&KEY_ID, &signature.to_bytes(), false);
    let manifest_path = source.join(MANIFEST_FILE);
    let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
    manifest.push_str(&format!(
        "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{public_key}\"\nsignature = \"{record}\"\nhash = \"{hash}\"\n"
    ));
    std::fs::write(&manifest_path, manifest).unwrap();
    trust_with_key(dir.path(), &honest, KEY_ID);

    let error = PluginLifecycle::new(dir.path())
        .install_path(&source)
        .unwrap_err();
    assert!(
        matches!(error, PluginError::SignatureInvalid(_)),
        "unexpected: {error}"
    );
    assert!(PluginStore::new(dir.path()).list().unwrap().is_empty());
}

#[test]
fn untrusted_key_and_partial_block_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let key = signing_key(5);
    let source = write_package(dir.path(), "src", "com.example.untrusted", "1.0.0");
    sign_package(&source, &key, KEY_ID, false);
    // 可信库为空：签名本身有效，但 key 不可信。
    let error = PluginLifecycle::new(dir.path())
        .install_path(&source)
        .unwrap_err();
    assert!(matches!(error, PluginError::UntrustedKey(_)), "{error}");

    // 只写了一半的签名块同样拒绝（不能当成“未签名”混过去）。
    let partial = write_package(dir.path(), "partial", "com.example.partial", "1.0.0");
    let manifest_path = partial.join(MANIFEST_FILE);
    let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
    manifest.push_str("\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"abc\"\n");
    std::fs::write(&manifest_path, manifest).unwrap();
    let error = PluginLifecycle::new(dir.path())
        .install_path(&partial)
        .unwrap_err();
    assert!(matches!(error, PluginError::SignatureInvalid(_)), "{error}");
}

#[test]
fn revoking_the_key_revokes_the_plugin_and_blocks_enable() {
    let dir = tempfile::tempdir().unwrap();
    let key = signing_key(11);
    let source = write_package(dir.path(), "src", "com.example.revoke", "1.0.0");
    sign_package(&source, &key, KEY_ID, false);
    let trust = trust_with_key(dir.path(), &key, KEY_ID);
    let (lifecycle, enabled) = install_and_enable(dir.path(), &source, "com.example.revoke");
    assert_eq!(enabled.plugin.state, PluginState::Enabled);

    trust.revoke_key(&mhop_plugin::key_id_hex(&KEY_ID)).unwrap();
    let report = lifecycle.enforce_revocations().unwrap();
    assert_eq!(report.revoked, vec!["com.example.revoke".to_string()]);

    let stored = lifecycle
        .store()
        .get("com.example.revoke")
        .unwrap()
        .unwrap();
    assert_eq!(stored.state, PluginState::Revoked);
    assert!(!stored.granted.network_read, "撤销必须清空授权");
    assert!(matches!(
        lifecycle.enable("com.example.revoke", true, &[], true),
        Err(PluginError::InvalidState { .. })
    ));
}

#[test]
fn revoked_package_hash_is_rejected_even_when_unsigned() {
    let dir = tempfile::tempdir().unwrap();
    let source = write_package(dir.path(), "src", "com.example.badbuild", "1.0.0");
    let hash = package_hash(&source).unwrap();
    TrustStore::new(dir.path())
        .revoke_package(&hash, "supply chain incident")
        .unwrap();
    let error = PluginLifecycle::new(dir.path())
        .install_path(&source)
        .unwrap_err();
    assert!(matches!(error, PluginError::RevokedPackage(_)), "{error}");
}

#[test]
fn remove_commits_registry_before_deleting_files() {
    let dir = tempfile::tempdir().unwrap();
    let source = write_package(dir.path(), "src", "com.example.remove", "1.0.0");
    let lifecycle = PluginLifecycle::new(dir.path());
    lifecycle.install_path(&source).unwrap();
    let store = lifecycle.store();

    // 用同名文件替代版本目录，让 remove_dir_all 必然失败。
    let version_dir = store
        .packages_dir()
        .join("com.example.remove")
        .join("1.0.0");
    std::fs::remove_dir_all(&version_dir).unwrap();
    std::fs::write(&version_dir, b"not a directory").unwrap();

    let error = lifecycle.remove("com.example.remove").unwrap_err();
    assert!(
        error.to_string().contains("removed from the registry"),
        "{error}"
    );
    // registry 已提交：没有“列出插件但文件不存在”的脏状态。
    assert!(store.get("com.example.remove").unwrap().is_none());
    assert!(store.list().unwrap().is_empty());
    std::fs::remove_file(&version_dir).unwrap();
}

#[test]
fn upload_rejects_traversal_and_oversize() {
    let dir = tempfile::tempdir().unwrap();
    let lifecycle = PluginLifecycle::new(dir.path());
    let files = vec![("../escape.toml".to_string(), b"x".to_vec())];
    assert!(matches!(
        lifecycle.install_upload(&files),
        Err(PluginError::UnsafePath(_))
    ));

    let files = vec![(
        MANIFEST_FILE.to_string(),
        vec![b'a'; (MAX_PACKAGE_BYTES + 1) as usize],
    )];
    assert!(matches!(
        lifecycle.install_upload(&files),
        Err(PluginError::PackageTooLarge(_))
    ));
}

#[test]
fn concurrent_installs_are_serialized_by_the_registry_lock() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().to_path_buf();
    let mut handles = Vec::new();
    for index in 0..4 {
        let data = data.clone();
        let source_dir = dir.path().join(format!("src-{index}"));
        let source = write_package(
            &source_dir,
            "pkg",
            &format!("com.example.parallel{index}"),
            "1.0.0",
        );
        handles.push(std::thread::spawn(move || {
            PluginLifecycle::new(&data).install_path(&source).unwrap();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let plugins = PluginStore::new(dir.path()).list().unwrap();
    assert_eq!(plugins.len(), 4, "锁失效会丢失并发写入");
}

#[test]
fn minisign_records_round_trip() {
    let key = signing_key(1);
    let record = encode_public_key(&KEY_ID, &key.verifying_key().to_bytes());
    let parsed = parse_public_key(&record).unwrap();
    assert_eq!(parsed.key_id, KEY_ID);
    assert_eq!(parsed.public_key, key.verifying_key().to_bytes());

    // .pub 文件文本（注释 + base64）也能解析。
    let file = format!("untrusted comment: minisign public key\n{record}\n");
    assert_eq!(parse_public_key(&file).unwrap().key_id, KEY_ID);

    let signature = encode_signature_record(&KEY_ID, &[0u8; 64], true);
    let parsed = parse_signature_record(&signature).unwrap();
    assert!(parsed.prehashed);
    assert_eq!(parsed.key_id, KEY_ID);
}
