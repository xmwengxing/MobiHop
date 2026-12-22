//! P5.2：Agent 审计日志的**可验证导出**。
//!
//! 问题：审计日志本身落盘为 JSONL（`AuditLog`），谁都能改，导出后无法证明「没被篡改」。
//! 做法：导出时用**节点身份私钥**（Ed25519，即隧道身份）对整个文件字节签名，
//! 生成一个旁路清单（`<out>.manifest.json`）记录 `node_id` / 公钥 / 长度 / 签名。
//! 校验方只需清单里的公钥即可验签，无需信任导出方。
//!
//! Phase C 起，审计文件是 **SHA-256 哈希链**（见 `mobihop_agent::audit`）。
//! 导出时先校验链、再签名，清单同时记录链头与已链接条目数；验签方除了
//! 校验签名与长度，还会在导出文件上重算一遍链 —— 导出**之前**的改写因此可被发现。
//! 升级前的旧行没有 `hash`，计入 `legacy` 并在清单中如实标出。

use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey};
use serde::{Deserialize, Serialize};

use crate::config::hex_encode;

/// 导出清单（与审计文件同目录，`<out>.manifest.json`）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportManifest {
    /// 签名者 NodeId（16 位十六进制）。
    pub node_id: String,
    /// 签名者 Ed25519 公钥（hex）。
    pub public_key_hex: String,
    /// 被签名的审计文件字节数。
    pub bytes: u64,
    /// Ed25519 签名（hex，64B）。
    pub signature_hex: String,
    /// 导出时间（Unix 毫秒）。
    pub exported_at_ms: u64,
    /// 审计哈希链校验结果（旧版清单缺省为 None）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<mobihop_agent::audit::AuditChainReport>,
}

fn manifest_path(out: &Path) -> PathBuf {
    let mut name = out.as_os_str().to_owned();
    name.push(".manifest.json");
    PathBuf::from(name)
}

/// 导出并签名：把 `audit_path` 的内容原样写到 `out`，再写旁路清单。
pub fn export_signed(
    audit_path: &Path,
    out: &Path,
    identity: &IdentityKey,
) -> anyhow::Result<PathBuf> {
    let bytes = std::fs::read(audit_path)
        .with_context(|| format!("读取审计日志失败：{}", audit_path.display()))?;
    if bytes.is_empty() {
        bail!("审计日志为空，拒绝产出无意义签名");
    }
    let chain = mobihop_agent::audit::verify_file(audit_path)
        .with_context(|| format!("校验审计哈希链失败：{}", audit_path.display()))?;
    if !chain.ok {
        bail!(
            "审计哈希链校验失败，拒绝导出：{}",
            chain.error.as_deref().unwrap_or("未知断点")
        );
    }
    let sig = identity.sign(&bytes);
    let manifest = ExportManifest {
        node_id: format!("{}", identity.node_id()),
        public_key_hex: hex_encode(&identity.public().to_bytes()),
        bytes: bytes.len() as u64,
        signature_hex: hex_encode(&sig.to_bytes()),
        exported_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        chain: Some(chain),
    };
    std::fs::write(out, &bytes).with_context(|| format!("写出导出失败：{}", out.display()))?;
    let mpath = manifest_path(out);
    std::fs::write(&mpath, serde_json::to_vec_pretty(&manifest)?)
        .with_context(|| format!("写出清单失败：{}", mpath.display()))?;
    Ok(mpath)
}

/// Phase 4：控制 API 的审计签名导出后端（节点侧持有审计路径与身份私钥）。
pub struct NodeAuditExportControl {
    audit_path: PathBuf,
    export_dir: PathBuf,
    identity: std::sync::Arc<IdentityKey>,
}

impl NodeAuditExportControl {
    pub fn new(
        audit_path: PathBuf,
        export_dir: PathBuf,
        identity: std::sync::Arc<IdentityKey>,
    ) -> Self {
        Self {
            audit_path,
            export_dir,
            identity,
        }
    }
}

#[async_trait::async_trait]
impl mhop_rpc::audit_control::AuditExportControl for NodeAuditExportControl {
    async fn export_signed(&self) -> Result<mhop_rpc::audit_control::AuditExportBundle, String> {
        let audit_path = self.audit_path.clone();
        let export_dir = self.export_dir.clone();
        let identity = self.identity.clone();
        tokio::task::spawn_blocking(move || -> Result<_, String> {
            std::fs::create_dir_all(&export_dir)
                .map_err(|e| format!("创建审计导出目录失败：{e}"))?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let stem = format!("agent-audit-{}-{stamp}", std::process::id());
            let out = export_dir.join(format!("{stem}.jsonl"));
            let manifest_path = export_signed(&audit_path, &out, &identity)
                .map_err(|e| format!("审计签名导出失败：{e:#}"))?;
            let audit_bytes = std::fs::read(&out).map_err(|e| format!("读取导出文件失败：{e}"))?;
            let manifest_bytes =
                std::fs::read(&manifest_path).map_err(|e| format!("读取导出清单失败：{e}"))?;
            let _ = std::fs::remove_file(&out);
            let _ = std::fs::remove_file(&manifest_path);
            let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
                .map_err(|e| format!("解析导出清单失败：{e}"))?;
            Ok(mhop_rpc::audit_control::AuditExportBundle {
                filename: format!("{stem}.bundle.json"),
                audit_log: String::from_utf8_lossy(&audit_bytes).into_owned(),
                manifest,
            })
        })
        .await
        .map_err(|e| format!("审计导出任务失败：{e}"))?
    }
}

/// 校验一份导出：验签 + 公钥与 `node_id` 绑定 + 长度一致 + 清单链状态核对 + 重算哈希链。
pub fn verify_export(out: &Path, manifest: &ExportManifest) -> Result<(), String> {
    let bytes = std::fs::read(out).map_err(|e| format!("读取导出失败：{e}"))?;
    if bytes.len() as u64 != manifest.bytes {
        return Err(format!(
            "长度不一致（文件 {} vs 清单 {}）",
            bytes.len(),
            manifest.bytes
        ));
    }
    let pubkey: [u8; 32] = hex_decode(&manifest.public_key_hex)?
        .try_into()
        .map_err(|_| "公钥长度应为 32B".to_string())?;
    let sig_bytes = hex_decode(&manifest.signature_hex)?;
    let key = IdentityPublicKey::from_bytes(&pubkey).map_err(|e| format!("公钥非法：{e:?}"))?;
    if format!("{}", key.node_id()) != manifest.node_id {
        return Err("公钥派生 NodeId 与清单不一致".into());
    }
    let sig = ed25519_signature(&sig_bytes)?;
    key.verify(&bytes, &sig)
        .map_err(|e| format!("验签失败：{e:?}"))?;
    // P0-6：清单必须携带哈希链状态，且必须与重算结果一致（防止伪造清单绕过）。
    let Some(manifest_chain) = manifest.chain.as_ref() else {
        return Err("清单缺少哈希链状态（manifest.chain），拒绝验签通过".into());
    };
    if !manifest_chain.ok || manifest_chain.error.is_some() {
        return Err(format!(
            "清单记录的审计哈希链不完整：{}",
            manifest_chain.error.as_deref().unwrap_or("ok=false")
        ));
    }
    // 签名只证明「导出后未改」；再重算哈希链，覆盖「导出前被改写」。
    let chain = mobihop_agent::audit::verify_file(out)
        .map_err(|e| format!("读取导出内容校验哈希链失败：{e}"))?;
    if !chain.ok {
        return Err(format!(
            "审计哈希链校验失败：{}",
            chain.error.as_deref().unwrap_or("未知断点")
        ));
    }
    let same = chain.entries == manifest_chain.entries
        && chain.chained == manifest_chain.chained
        && chain.legacy == manifest_chain.legacy
        && chain.head == manifest_chain.head;
    if !same {
        return Err(format!(
            "清单哈希链状态与文件重算不一致（清单 entries={} chained={} legacy={} head={}；重算 entries={} chained={} legacy={} head={}）",
            manifest_chain.entries,
            manifest_chain.chained,
            manifest_chain.legacy,
            manifest_chain.head,
            chain.entries,
            chain.chained,
            chain.legacy,
            chain.head
        ));
    }
    Ok(())
}

/// P0-6：在 [`verify_export`] 基础上钉扎可信签名者公钥（常量时间比对）。
/// 用于调用方已持有该节点可信公钥（如设备凭据/控制面锚点）时，拒绝任意其它密钥签出的导出。
pub fn verify_export_pinned(
    out: &Path,
    manifest: &ExportManifest,
    expected_signer: &IdentityPublicKey,
) -> Result<(), String> {
    let actual: [u8; 32] = hex_decode(&manifest.public_key_hex)?
        .try_into()
        .map_err(|_| "公钥长度应为 32B".to_string())?;
    if !ct_eq(&actual, &expected_signer.to_bytes()) {
        return Err("导出签名者公钥与钉扎的可信公钥不一致".into());
    }
    verify_export(out, manifest)
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err("hex 长度非法".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("hex 解析失败：{e}"))?);
    }
    Ok(out)
}

fn ed25519_signature(bytes: &[u8]) -> Result<mobihop_crypto::identity::Signature, String> {
    let arr: [u8; 64] = bytes.try_into().map_err(|_| "签名长度应为 64B")?;
    Ok(mobihop_crypto::identity::Signature::from_bytes(arr))
}

/// 读取 `<out>.manifest.json`。
pub fn read_manifest(out: &Path) -> anyhow::Result<ExportManifest> {
    let mpath = manifest_path(out);
    let bytes =
        std::fs::read(&mpath).with_context(|| format!("读取清单失败：{}", mpath.display()))?;
    Ok(serde_json::from_slice(&bytes)?)
}
