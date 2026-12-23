#![cfg(feature = "agent")]
//! P5.2：审计导出的签名与验签（`audit_export`）。

use mobihop_agent::audit::{AuditEntry, AuditLog};
use mobihop_crypto::identity::IdentityKey;
use mobihop_node::audit_export::{export_signed, read_manifest, verify_export};

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("mobihop-audit-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn export_is_verifiable_and_detects_tampering() {
    let dir = tmpdir("ok");
    let audit = dir.join("agent-audit.jsonl");
    let log = AuditLog::new(&audit);
    for tool in ["fs.read", "net.ping"] {
        log.record(AuditEntry {
            at_ms: 1_700_000_000_000,
            caller_node_id: "0ad166dd28e151e0".into(),
            caller_alias: "win11".into(),
            tool_name: tool.into(),
            args_summary: "path=<redacted>".into(),
            outcome: "done".into(),
            ..Default::default()
        });
    }
    let out = dir.join("export.jsonl");
    let identity = IdentityKey::generate();

    export_signed(&audit, &out, &identity).expect("导出应成功");
    let manifest = read_manifest(&out).expect("清单应可读");
    verify_export(&out, &manifest).expect("原始导出让验签通过");

    // 篡改一个字节 ⇒ 必须验签失败（不是静默放过）。
    let mut bytes = std::fs::read(&out).unwrap();
    let last = bytes.len() - 2;
    bytes[last] ^= 0x01;
    std::fs::write(&out, &bytes).unwrap();
    let err = verify_export(&out, &manifest).unwrap_err();
    assert!(
        err.contains("验签失败") || err.contains("长度"),
        "错误信息应指明根因：{err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn chained_export_reports_and_rejects_tampering() {
    let dir = tmpdir("chained");
    let audit = dir.join("agent-audit.jsonl");
    let log = AuditLog::new(&audit);
    for tool in [
        "host.session.create",
        "host.session.claim",
        "host.session.end",
    ] {
        log.record(AuditEntry {
            at_ms: 1_700_000_000_000,
            caller_node_id: "0ad166dd28e151e0".into(),
            caller_alias: "win11".into(),
            tool_name: tool.into(),
            args_summary: "session=<redacted>".into(),
            outcome: "done".into(),
            ..Default::default()
        });
    }
    let out = dir.join("export.jsonl");
    let identity = IdentityKey::generate();
    export_signed(&audit, &out, &identity).expect("链完整时应可导出");
    let manifest = read_manifest(&out).expect("清单应可读");
    let chain = manifest.chain.as_ref().expect("清单应记录链状态");
    assert!(chain.ok);
    assert_eq!(chain.chained, 3);
    verify_export(&out, &manifest).expect("导出应可验签且链完整");

    // 导出前篡改：哈希链校验必须在导出阶段就拒绝。
    let text = std::fs::read_to_string(&audit)
        .unwrap()
        .replace("host.session.end", "host.session.end_x");
    std::fs::write(&audit, text).unwrap();
    let err = export_signed(&audit, &dir.join("tampered.jsonl"), &identity).unwrap_err();
    assert!(
        err.to_string().contains("哈希链"),
        "应明确报告链断裂: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn empty_audit_is_refused() {
    let dir = tmpdir("empty");
    let audit = dir.join("agent-audit.jsonl");
    std::fs::write(&audit, "").unwrap();
    let err = export_signed(&audit, &dir.join("e.jsonl"), &IdentityKey::generate()).unwrap_err();
    assert!(err.to_string().contains("为空"), "空日志应明确拒绝：{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// P0-6：导出清单必须携带并匹配哈希链状态；支持可信公钥钉扎。
#[test]
fn p06_export_requires_manifest_chain_and_supports_pinning() {
    use mobihop_node::audit_export::verify_export_pinned;

    let dir = tmpdir("p06");
    let audit = dir.join("agent-audit.jsonl");
    let log = AuditLog::new(&audit);
    log.record(AuditEntry {
        at_ms: 1_700_000_000_000,
        caller_node_id: "0ad166dd28e151e0".into(),
        caller_alias: "win11".into(),
        tool_name: "fs_read".into(),
        args_summary: "path=<redacted>".into(),
        outcome: "done".into(),
        ..Default::default()
    });
    let out = dir.join("export.jsonl");
    let identity = IdentityKey::generate();
    export_signed(&audit, &out, &identity).expect("导出应成功");
    let mut manifest = read_manifest(&out).expect("清单应可读");

    verify_export_pinned(&out, &manifest, &identity.public()).expect("可信公钥应通过");
    let other = IdentityKey::generate();
    let err = verify_export_pinned(&out, &manifest, &other.public()).unwrap_err();
    assert!(err.contains("钉扎"), "错误应指明公钥不匹配：{err}");

    // 去掉 manifest.chain ⇒ 必须拒绝。
    let saved = manifest.chain.take();
    let err = verify_export(&out, &manifest).unwrap_err();
    assert!(err.contains("chain") || err.contains("哈希链"), "{err}");
    // 伪造 manifest.chain.head ⇒ 必须拒绝。
    let mut forged = saved.unwrap();
    forged.head = "00".repeat(32);
    manifest.chain = Some(forged);
    let err = verify_export(&out, &manifest).unwrap_err();
    assert!(err.contains("不一致"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}
