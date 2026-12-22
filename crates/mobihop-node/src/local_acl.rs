//! Phase 2：本机数据面 ACL 控制（纯 P2P 可写；接入控制面后只读）。
//!
//! 纯 P2P 部署没有控制面签发者，节点使用**自己的 Ed25519 身份密钥**签发 ACL，
//! 落盘到 `<data_dir>/local-acl.json` 并立即安装到数据面（验签锚点临时切到自身
//! 公钥）。接入控制面后拒绝本机写入，读视图直接来自数据面当前已安装策略。

use std::path::PathBuf;
use std::sync::Mutex;

use async_trait::async_trait;
use mhop_rpc::acl_control::{parse_rules, AclControl, LocalAclUpdateRequest, LocalAclView};
use mobihop_crypto::acl::{sign_acl, verify_acl_self_issued};
use mobihop_crypto::identity::IdentityKey;
use mobihop_dataplane::acl::AclCeiling;
use mobihop_dataplane::SessionManager;
use mobihop_proto::SignedAcl;

/// 本机 ACL 文件名。
pub const LOCAL_ACL_FILE: &str = "local-acl.json";

pub struct LocalAclControl {
    sessions: SessionManager,
    /// 节点身份私钥字节（更新时用来重建 `IdentityKey` 签名）。
    identity_bytes: Vec<u8>,
    network_id: [u8; 32],
    path: PathBuf,
    control_managed: bool,
    ceiling: AclCeiling,
    current: Mutex<Option<SignedAcl>>,
}

impl LocalAclControl {
    pub fn new(
        sessions: SessionManager,
        identity_bytes: [u8; 32],
        network_id: [u8; 32],
        data_dir: PathBuf,
        control_managed: bool,
        ceiling: AclCeiling,
    ) -> Self {
        let path = data_dir.join(LOCAL_ACL_FILE);
        let this = Self {
            sessions,
            identity_bytes: identity_bytes.to_vec(),
            network_id,
            path,
            control_managed,
            ceiling,
            current: Mutex::new(None),
        };
        if !control_managed {
            if let Err(err) = this.restore() {
                tracing::warn!(error = %err, "本机 ACL 恢复失败（继续使用数据面当前状态）");
            }
        }
        this
    }

    fn identity(&self) -> Result<IdentityKey, String> {
        let bytes: [u8; 32] = self
            .identity_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "节点身份密钥长度非法".to_string())?;
        Ok(IdentityKey::from_bytes(&bytes))
    }

    fn load_from_disk(&self) -> Result<Option<SignedAcl>, String> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("读取本机 ACL 文件失败: {err}")),
        };
        let acl: SignedAcl =
            serde_json::from_slice(&bytes).map_err(|e| format!("本机 ACL 文件格式非法: {e}"))?;
        let identity = self.identity()?;
        verify_acl_self_issued(&acl).map_err(|e| format!("本机 ACL 自签验签失败: {e}"))?;
        if acl.issuer_pubkey != identity.public().to_bytes() {
            return Err("本机 ACL 签发者不是当前节点身份".into());
        }
        if acl.network_id != self.network_id {
            return Err("本机 ACL 的 network_id 与当前网络不一致".into());
        }
        self.ceiling
            .check(&acl)
            .map_err(|e| format!("本机 ACL 超过授权上限: {e}"))?;
        Ok(Some(acl))
    }

    fn restore(&self) -> Result<(), String> {
        let Some(acl) = self.load_from_disk()? else {
            return Ok(());
        };
        let identity = self.identity()?;
        self.sessions
            .set_acl_expected_issuer(identity.public().to_bytes());
        self.sessions
            .install_acl_authoritative(acl.clone())
            .map_err(|e| format!("安装本机 ACL 失败: {e}"))?;
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = Some(acl);
        Ok(())
    }

    fn persist(&self, acl: &SignedAcl) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建数据目录失败: {e}"))?;
        }
        let bytes =
            serde_json::to_vec_pretty(acl).map_err(|e| format!("序列化本机 ACL 失败: {e}"))?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("写入本机 ACL 临时文件失败: {e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("替换本机 ACL 文件失败: {e}")
        })
    }

    fn reject_if_control_managed(&self) -> Result<(), String> {
        if self.control_managed {
            return Err(
                "当前节点已接入控制面，ACL 为只读（请由控制面统一下发，本机仍保留授权上限）".into(),
            );
        }
        Ok(())
    }
}

#[async_trait]
impl AclControl for LocalAclControl {
    fn view(&self) -> LocalAclView {
        if self.control_managed {
            let acl = self.sessions.acl_snapshot();
            return LocalAclView::from_parts(acl.as_ref(), "control", true, self.ceiling);
        }
        let acl = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| self.sessions.acl_snapshot());
        LocalAclView::from_parts(acl.as_ref(), "local", false, self.ceiling)
    }

    async fn update_local(&self, req: LocalAclUpdateRequest) -> Result<LocalAclView, String> {
        self.reject_if_control_managed()?;
        let (default_action, rules) = parse_rules(&req)?;
        let current_version = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|a| a.version)
            .into_iter()
            .chain(self.sessions.acl_version())
            .max()
            .unwrap_or(0);
        let mut acl = SignedAcl {
            version: current_version.saturating_add(1),
            network_id: self.network_id,
            issued_at_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            default_action,
            rules,
            peer_tags: Vec::new(),
            issuer_pubkey: [0u8; 32],
            sig_version: None,
            raw_signed_bytes: None,
            signature: Vec::new(),
        };
        let identity = self.identity()?;
        sign_acl(&identity, &mut acl).map_err(|e| format!("签发本机 ACL 失败: {e}"))?;
        self.ceiling
            .check(&acl)
            .map_err(|e| format!("ACL 超过本机授权上限: {e}"))?;
        self.sessions
            .set_acl_expected_issuer(identity.public().to_bytes());
        self.sessions
            .install_acl_authoritative(acl.clone())
            .map_err(|e| format!("安装本机 ACL 失败: {e}"))?;
        self.persist(&acl)?;
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = Some(acl);
        Ok(self.view())
    }

    async fn clear_local(&self) -> Result<LocalAclView, String> {
        self.reject_if_control_managed()?;
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("移除本机 ACL 文件失败: {err}")),
        }
        self.sessions.clear_acl();
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(self.view())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mhop_rpc::acl_control::LocalAclRuleInput;
    use mobihop_crypto::identity::{IdentityKey, TunnelKey};
    use mobihop_dataplane::SessionManager;
    use mobihop_routing::Router;

    fn session_manager(network_id: [u8; 32]) -> SessionManager {
        let (router, _data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        SessionManager::spawn(router, TunnelKey::generate(), network_id, [7u8; 32], tx)
    }

    #[tokio::test]
    async fn local_acl_roundtrip_and_restore() {
        let dir = mobihop_host::test_support::TempDir::new("local-acl");
        let identity = IdentityKey::generate();
        let network_id = [3u8; 32];
        let sessions = session_manager(network_id);
        let ctl = LocalAclControl::new(
            sessions.clone(),
            identity.to_bytes(),
            network_id,
            dir.path().to_path_buf(),
            false,
            AclCeiling::RECOMMENDED,
        );
        let view = ctl
            .update_local(LocalAclUpdateRequest {
                default_action: "deny".into(),
                rules: vec![LocalAclRuleInput {
                    priority: 10,
                    action: "allow".into(),
                    src: Some("any".into()),
                    dst: Some("10.0.0.0/24".into()),
                    protocol: "tcp".into(),
                    dst_port: Some(443),
                    src_tags: vec![],
                }],
            })
            .await
            .unwrap();
        assert!(view.installed);
        assert_eq!(view.source, "local");
        assert_eq!(view.version, Some(1));
        assert!(sessions.acl_snapshot().is_some());

        // 重新构造（模拟重启）应从本地文件恢复并安装同一策略。
        let sessions2 = session_manager(network_id);
        let ctl2 = LocalAclControl::new(
            sessions2.clone(),
            identity.to_bytes(),
            network_id,
            dir.path().to_path_buf(),
            false,
            AclCeiling::RECOMMENDED,
        );
        assert_eq!(ctl2.view().version, Some(1));
        assert!(sessions2.acl_snapshot().is_some());

        // 清空后数据面恢复直通。
        let cleared = ctl2.clear_local().await.unwrap();
        assert!(!cleared.installed);
        assert!(sessions2.acl_snapshot().is_none());
    }

    #[tokio::test]
    async fn control_managed_rejects_local_write() {
        let dir = mobihop_host::test_support::TempDir::new("local-acl-ctl");
        let identity = IdentityKey::generate();
        let sessions = session_manager([4u8; 32]);
        let ctl = LocalAclControl::new(
            sessions,
            identity.to_bytes(),
            [4u8; 32],
            dir.path().to_path_buf(),
            true,
            AclCeiling::RECOMMENDED,
        );
        assert!(!ctl.view().editable);
        let err = ctl
            .update_local(LocalAclUpdateRequest {
                default_action: "deny".into(),
                rules: vec![],
            })
            .await
            .unwrap_err();
        assert!(err.contains("只读"), "{err}");
    }
}
