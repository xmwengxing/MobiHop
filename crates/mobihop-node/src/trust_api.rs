//! Phase 2：三档组网信任模式的节点侧实现（热更新 + 写回 `node.toml`）。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use mhop_rpc::trust_control::{default_mode_options, TrustControl, TrustUpdateRequest, TrustView};
use mobihop_agent::audit::{AuditEntry, AuditLog};
use mobihop_agent::authorization::ApprovalRuntime;
use mobihop_agent::identity::Principal;
use mobihop_agent::trust::{MeshTrustMode, TrustSettings, TrustState};

pub struct NodeTrustControl {
    state: Arc<TrustState>,
    config_path: PathBuf,
    update_lock: tokio::sync::Mutex<()>,
    approval_runtime: Option<Arc<ApprovalRuntime>>,
    audit: Option<Arc<AuditLog>>,
}

impl NodeTrustControl {
    pub fn new(state: Arc<TrustState>, config_path: PathBuf) -> Self {
        Self {
            state,
            config_path,
            update_lock: tokio::sync::Mutex::new(()),
            approval_runtime: None,
            audit: None,
        }
    }

    /// 注入统一审批运行时：同步严格零信任「禁止持久租约」开关，模式切换时联动更新。
    pub fn with_approval_runtime(
        mut self,
        runtime: std::sync::Arc<mobihop_agent::authorization::ApprovalRuntime>,
    ) -> Self {
        runtime.set_forbid_persistent_leases(self.state.mode() == MeshTrustMode::StrictZeroTrust);
        self.approval_runtime = Some(runtime);
        self
    }

    /// 注入统一哈希链审计日志，信任模式变更写入防篡改审计。
    pub fn with_audit_log(mut self, audit: std::sync::Arc<mobihop_agent::audit::AuditLog>) -> Self {
        self.audit = Some(audit);
        self
    }

    fn render(settings: &TrustSettings) -> TrustView {
        let mode = settings.mode;
        let mut note = if settings.migrated_from_legacy {
            "已由旧配置自动迁移（保留原有白名单边界，不静默放宽）。".to_string()
        } else {
            "切换档位立即生效，无需重启；显式白名单仍可在「安全 → 沙箱」维护。".to_string()
        };
        if mode == MeshTrustMode::StrictZeroTrust && !settings.has_control_anchor {
            note.push_str(" 当前未配置控制面/签发者信任锚，建议配置 control_issuer_pubkey。");
        }
        TrustView {
            mode: mode.as_str().to_string(),
            label: mode.label().to_string(),
            description: mode.description().to_string(),
            modes: default_mode_options(),
            trusted_devices: settings.trusted_devices.clone(),
            explicit_allowlist: settings.explicit_allowlist.clone(),
            migrated_from_legacy: settings.migrated_from_legacy,
            has_control_anchor: settings.has_control_anchor,
            editable: true,
            note,
        }
    }

    fn persist(&self, settings: &TrustSettings) -> Result<(), String> {
        use std::io::Write;
        let text = match std::fs::read_to_string(&self.config_path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("读取节点配置失败: {e}")),
        };
        let mut table: toml::Table = if text.trim().is_empty() {
            toml::Table::new()
        } else {
            toml::from_str(&text).map_err(|e| format!("节点配置格式非法: {e}"))?
        };
        table.insert(
            "mesh_trust_mode".into(),
            toml::Value::String(settings.mode.as_str().into()),
        );
        table.insert(
            "agent_trusted_devices".into(),
            toml::Value::Array(
                settings
                    .trusted_devices
                    .iter()
                    .map(|d| toml::Value::String(d.clone()))
                    .collect(),
            ),
        );
        table.insert(
            "agent_allowed_callers".into(),
            toml::Value::Array(
                settings
                    .explicit_allowlist
                    .iter()
                    .map(|d| toml::Value::String(d.clone()))
                    .collect(),
            ),
        );
        let rendered =
            toml::to_string_pretty(&table).map_err(|e| format!("序列化节点配置失败: {e}"))?;
        if let Some(parent) = self.config_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
            }
        }
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp = self.config_path.with_extension(format!(
            "toml.tmp-trust-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| -> std::io::Result<()> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(rendered.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            // node.toml 含明文 PSK / enrollment token，rename 前强制收紧为 0600。
            #[cfg(unix)]
            std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            std::fs::rename(&tmp, &self.config_path)?;
            #[cfg(unix)]
            std::fs::set_permissions(
                &self.config_path,
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            )?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("原子替换节点配置失败: {e}"));
        }
        Ok(())
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn normalize_devices(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in raw {
        let s = item.trim().to_ascii_lowercase();
        if s.len() != 16 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("设备 NodeId 非法（需 16 位十六进制）：{item}"));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

#[async_trait]
impl TrustControl for NodeTrustControl {
    fn view(&self) -> TrustView {
        Self::render(&self.state.settings())
    }

    async fn update(&self, req: TrustUpdateRequest) -> Result<TrustView, String> {
        let _guard = self.update_lock.lock().await;
        let mode = MeshTrustMode::parse(&req.mode)
            .ok_or_else(|| format!("信任模式不存在：{}", req.mode))?;
        let previous = self.state.settings();
        let mut next = previous.clone();
        next.mode = mode;
        next.migrated_from_legacy = false;
        if let Some(devices) = &req.trusted_devices {
            next.trusted_devices = normalize_devices(devices)?;
        }
        if let Some(allow) = &req.explicit_allowlist {
            next.explicit_allowlist = normalize_devices(allow)?;
        }
        // 切换到团队模式且未提供可信名单时沿用当前显式白名单，避免出现“空名单全拒”的意外。
        if mode == MeshTrustMode::TeamGoverned
            && req.trusted_devices.is_none()
            && next.trusted_devices.is_empty()
        {
            next.trusted_devices = next.explicit_allowlist.clone();
        }
        // 先持久化成功，再替换内存状态：无需失败回滚，不会覆盖并发请求已生效的新状态。
        self.persist(&next)?;
        self.state.replace(next.clone());
        if let Some(rt) = &self.approval_runtime {
            rt.set_forbid_persistent_leases(mode == MeshTrustMode::StrictZeroTrust);
        }
        if let Some(audit) = &self.audit {
            audit.record(AuditEntry {
                at_ms: now_ms(),
                caller_node_id: "local".into(),
                caller_alias: "local-console".into(),
                tool_name: "trust.update".into(),
                args_summary: format!(
                    "mode={}->{}; trustedDevices={}; explicitAllowlist={}",
                    previous.mode.as_str(),
                    mode.as_str(),
                    next.trusted_devices.len(),
                    next.explicit_allowlist.len()
                ),
                outcome: "done".into(),
                reason: None,
                call_id: None,
                session_id: None,
                principal: Some(Principal::local_token("local-console")),
                ..Default::default()
            });
        }
        Ok(Self::render(&next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_agent::trust::trust_settings_from_config;

    #[tokio::test]
    async fn update_hot_switches_and_persists_without_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, "network_name = \"demo\"\nlisten_port = 0\n").unwrap();
        let state = Arc::new(TrustState::new(trust_settings_from_config(
            None,
            &[],
            &[],
            false,
            false,
        )));
        assert_eq!(state.mode(), MeshTrustMode::PersonalMutual);
        let ctl = NodeTrustControl::new(state.clone(), path.clone());
        let view = ctl
            .update(TrustUpdateRequest {
                mode: "team_governed".into(),
                trusted_devices: Some(vec!["0011223344556677".into()]),
                explicit_allowlist: None,
            })
            .await
            .unwrap();
        assert_eq!(view.mode, "team_governed");
        // 热生效：立即裁决，不需重启。
        assert!(matches!(
            state.check(
                "8899aabbccddeeff",
                mobihop_agent::trust::TrustClass::Discover
            ),
            mobihop_agent::trust::TrustGate::Deny(_)
        ));
        assert_eq!(
            state.check(
                "0011223344556677",
                mobihop_agent::trust::TrustClass::Discover
            ),
            mobihop_agent::trust::TrustGate::Allow
        );
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("mesh_trust_mode = \"team_governed\""));
        assert!(written.contains("agent_trusted_devices"));
        // 显式配置（空白名单 + team）不再被自动迁移覆盖。
        let reloaded = trust_settings_from_config(
            Some("team_governed"),
            &["0011223344556677".into()],
            &[],
            false,
            false,
        );
        assert_eq!(reloaded.mode, MeshTrustMode::TeamGoverned);
        assert!(!reloaded.migrated_from_legacy);
    }

    #[tokio::test]
    async fn rejects_unknown_mode_and_invalid_device() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, "network_name = \"demo\"\n").unwrap();
        let state = Arc::new(TrustState::new(TrustSettings::default()));
        let ctl = NodeTrustControl::new(state.clone(), path);
        assert!(ctl
            .update(TrustUpdateRequest {
                mode: "unknown".into(),
                trusted_devices: None,
                explicit_allowlist: None,
            })
            .await
            .is_err());
        assert!(ctl
            .update(TrustUpdateRequest {
                mode: "team_governed".into(),
                trusted_devices: Some(vec!["not-hex".into()]),
                explicit_allowlist: None,
            })
            .await
            .is_err());
        assert_eq!(state.mode(), MeshTrustMode::PersonalMutual);
    }

    #[tokio::test]
    async fn concurrent_updates_keep_memory_and_disk_consistent_and_sync_lease_switch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, "network_name = \"demo\"\n").unwrap();
        let state = Arc::new(TrustState::new(TrustSettings::default()));
        let rt = Arc::new(ApprovalRuntime::new(
            mobihop_agent::authorization::AuthorizationPolicy::default(),
        ));
        let audit = Arc::new(AuditLog::new(dir.path().join("audit.jsonl")));
        let ctl = Arc::new(
            NodeTrustControl::new(state.clone(), path.clone())
                .with_approval_runtime(rt.clone())
                .with_audit_log(audit.clone()),
        );
        assert!(!rt.forbid_persistent_leases());

        let c1 = ctl.clone();
        let c2 = ctl.clone();
        let (r1, r2) = tokio::join!(
            c1.update(TrustUpdateRequest {
                mode: "strict_zero_trust".into(),
                trusted_devices: None,
                explicit_allowlist: Some(vec!["0011223344556677".into()]),
            }),
            c2.update(TrustUpdateRequest {
                mode: "team_governed".into(),
                trusted_devices: Some(vec!["aabbccddeeff0011".into()]),
                explicit_allowlist: None,
            })
        );
        r1.unwrap();
        r2.unwrap();

        let disk: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let disk_mode = disk
            .get("mesh_trust_mode")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        assert_eq!(
            state.mode().as_str(),
            disk_mode,
            "内存与磁盘信任模式必须一致"
        );
        assert_eq!(
            rt.forbid_persistent_leases(),
            state.mode() == MeshTrustMode::StrictZeroTrust
        );

        // 严格零信任切换会立即同步禁止租约开关，并写入哈希链审计。
        ctl.update(TrustUpdateRequest {
            mode: "strict_zero_trust".into(),
            trusted_devices: None,
            explicit_allowlist: None,
        })
        .await
        .unwrap();
        assert!(rt.forbid_persistent_leases());
        assert!(audit.verify().unwrap().ok);
        let (entries, _) = audit.read_tail(20);
        assert!(entries.iter().any(|e| e.tool_name == "trust.update"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "node.toml 权限必须为 0600，实际 {mode:o}"
            );
        }
    }
}
