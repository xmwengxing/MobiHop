//! Phase 2：三档组网信任模式的节点侧实现（热更新 + 写回 `node.toml`）。

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use mhop_rpc::trust_control::{default_mode_options, TrustControl, TrustUpdateRequest, TrustView};
use mobihop_agent::trust::{MeshTrustMode, TrustSettings, TrustState};

pub struct NodeTrustControl {
    state: Arc<TrustState>,
    config_path: PathBuf,
}

impl NodeTrustControl {
    pub fn new(state: Arc<TrustState>, config_path: PathBuf) -> Self {
        Self { state, config_path }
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
            std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
        }
        let tmp = self
            .config_path
            .with_extension(format!("toml.tmp-trust-{}", std::process::id()));
        std::fs::write(&tmp, rendered).map_err(|e| format!("写入临时配置失败: {e}"))?;
        std::fs::rename(&tmp, &self.config_path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("替换节点配置失败: {e}")
        })
    }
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
        self.state.replace(next.clone());
        if let Err(err) = self.persist(&next) {
            // 写盘失败回滚内存状态，保持内存与磁盘一致。
            self.state.replace(previous);
            return Err(format!("信任模式热更新失败（已回滚）：{err}"));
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
}
