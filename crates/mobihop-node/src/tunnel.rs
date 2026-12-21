//! Phase G2：统一隧道 / 出口路由的节点侧实现（审计落盘 + 控制 API 后端）。
//!
//! 两块东西：
//! - [`ExitAuditLog`]：出口授权、准入拒绝、fail-closed / fail-open 事件落 `exit-audit.jsonl`
//!   （与 Agent 审计同纪律：只记 NodeId、能力与原因，不记包内容）。
//! - [`LocalTunnel`]：`/api/v1/tunnel/*` 的后端，读的是数据面正在用的同一份
//!   [`Dispatcher`] / [`ExitNodeRouter`]（不是另建一份视图，所以计数与授权即时生效）。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mhop_rpc::tunnel::{
    ExitGrantRequest, ExitGrantView, ExitStatusView, TunnelBackend, TunnelStatusView,
};
use mobihop_dataplane::{
    DispatchPolicy, Dispatcher, ExitAudit, ExitAuditEvent, ExitCapability, ExitGrant,
    ExitNodeRouter, ExitStatus,
};

/// 出口审计日志（JSONL，追加写；写失败只告警，不影响数据面）。
pub struct ExitAuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl ExitAuditLog {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("exit-audit.jsonl"),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ExitAudit for ExitAuditLog {
    fn record(&self, event: &ExitAuditEvent) {
        let Ok(line) = serde_json::to_string(&serde_json::json!({
            "at_ms": event.at_ms,
            "kind": event.kind,
            "node": event.node.map(|n| n.to_string()),
            "detail": event.detail,
        })) else {
            return;
        };
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let result = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| writeln!(file, "{line}"));
        if let Err(err) = result {
            tracing::warn!(path = %self.path.display(), error = %err, "出口审计写盘失败");
        }
    }
}

/// 控制 API 后端：读数据面正在使用的分流器与出口路由。
pub struct LocalTunnel {
    dispatcher: Option<Arc<Dispatcher>>,
    exit: Option<Arc<ExitNodeRouter>>,
    /// 当前生效的远端出口节点。
    ///
    /// P0-6：与 `NodeLiveConfig` 共享同一句柄 —— 配置保存后热切换出口时，
    /// 状态页立即反映新值（此前是启动快照，会与数据面不一致）。
    exit_node: Arc<Mutex<Option<String>>>,
    instance_id: String,
}

impl LocalTunnel {
    pub fn new(
        dispatcher: Option<Arc<Dispatcher>>,
        exit: Option<Arc<ExitNodeRouter>>,
        exit_node: Arc<Mutex<Option<String>>>,
        instance_id: String,
    ) -> Self {
        Self {
            dispatcher,
            exit,
            exit_node,
            instance_id,
        }
    }
}

fn grant_view(grant: ExitGrant) -> ExitGrantView {
    ExitGrantView {
        node: grant.node.to_string(),
        instance_id: grant.instance_id,
        capability: grant.capability.as_str().to_string(),
        bytes_limit: grant.bytes_limit,
        flows_limit: grant.flows_limit,
        granted_at_ms: grant.granted_at_ms,
        expires_at_ms: grant.expires_at_ms,
        used_bytes: grant.used_bytes,
        used_flows: grant.used_flows,
    }
}

fn exit_view(status: ExitStatus) -> ExitStatusView {
    ExitStatusView {
        instance_id: status.instance_id,
        capability: status.capability.to_string(),
        fail_mode: status.fail_mode.to_string(),
        proxy_endpoint: status.proxy_endpoint,
        proxy_healthy: status.proxy_healthy,
        grants: status.grants.into_iter().map(grant_view).collect(),
        allowed_packets: status.allowed_packets,
        denied_packets: status.denied_packets,
        bytes_served: status.bytes_served,
    }
}

fn default_policy_status(instance_id: &str) -> TunnelStatusView {
    let policy = DispatchPolicy {
        instance_id: instance_id.to_string(),
        ..Default::default()
    };
    TunnelStatusView {
        unified: false,
        instance_id: instance_id.to_string(),
        mesh_cidrs: Vec::new(),
        bypass_cidrs: Vec::new(),
        local_cidrs: Vec::new(),
        proxy_cidrs: Vec::new(),
        authorized_subnets: Vec::new(),
        exit_node: None,
        dns_egress: policy.dns_egress.as_str().to_string(),
        mtu: policy.mtu,
        mss: policy.mss(),
        classes: Default::default(),
        drops: Default::default(),
        exit: None,
        proxy_bridge: None,
    }
}

impl TunnelBackend for LocalTunnel {
    fn status(&self) -> TunnelStatusView {
        let mut view = default_policy_status(&self.instance_id);
        view.exit_node = self
            .exit_node
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(dispatcher) = &self.dispatcher {
            let policy = dispatcher.policy();
            let snapshot = dispatcher.snapshot();
            view.unified = true;
            view.instance_id = policy.instance_id.clone();
            view.mesh_cidrs = policy.mesh_cidrs.iter().map(|n| n.to_string()).collect();
            view.bypass_cidrs = policy.bypass_cidrs.iter().map(|n| n.to_string()).collect();
            view.local_cidrs = policy.local_cidrs.iter().map(|n| n.to_string()).collect();
            view.proxy_cidrs = policy.proxy_cidrs.iter().map(|n| n.to_string()).collect();
            view.authorized_subnets = policy
                .authorized_subnets
                .iter()
                .map(|n| n.to_string())
                .collect();
            view.dns_egress = policy.dns_egress.as_str().to_string();
            view.mtu = policy.mtu;
            view.mss = policy.mss();
            view.classes = snapshot
                .classes
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect();
            view.drops = snapshot
                .drops
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect();
        }
        if let Some(exit) = &self.exit {
            view.exit = Some(exit_view(exit.status()));
        }
        view
    }

    fn authorize_exit(&self, request: ExitGrantRequest) -> Result<ExitGrantView, String> {
        let exit = self
            .exit
            .as_ref()
            .ok_or_else(|| "本节点未启用出口能力（exit_capability = off）".to_string())?;
        let node =
            crate::config::parse_node_id(&request.node).map_err(|e| format!("node 非法: {e}"))?;
        let policy = exit.policy();
        let capability = match request.capability.as_deref() {
            Some(raw) => ExitCapability::parse(raw)
                .ok_or_else(|| format!("capability 非法: {raw}（可用 direct / proxy）"))?,
            None => policy.capability,
        };
        let bytes_limit = request.bytes_limit.unwrap_or(policy.default_quota_bytes);
        let flows_limit = request.flows_limit.unwrap_or(policy.default_quota_flows);
        exit.authorize(node, capability, bytes_limit, flows_limit, request.ttl_secs)
            .map(grant_view)
            .map_err(|e| e.to_string())
    }

    fn revoke_exit(&self, node: &str) -> Result<bool, String> {
        let exit = self
            .exit
            .as_ref()
            .ok_or_else(|| "本节点未启用出口能力（exit_capability = off）".to_string())?;
        let node = crate::config::parse_node_id(node).map_err(|e| format!("node 非法: {e}"))?;
        Ok(exit.revoke(node))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_dataplane::{
        DispatchPolicy, Dispatcher, ExitCapability, ExitNodeRouter, ExitPolicy,
    };

    fn router() -> Arc<ExitNodeRouter> {
        Arc::new(ExitNodeRouter::new(ExitPolicy {
            instance_id: "default".into(),
            capability: ExitCapability::Direct,
            default_quota_bytes: 1024,
            default_quota_flows: 4,
            ..Default::default()
        }))
    }

    #[test]
    fn status_without_dispatcher_reports_disabled() {
        let backend = LocalTunnel::new(None, None, Arc::new(Mutex::new(None)), "default".into());
        let status = backend.status();
        assert!(!status.unified);
        assert!(status.exit.is_none());
        assert!(status.exit_node.is_none());
    }

    #[test]
    fn status_reflects_dispatcher_and_exit() {
        let dispatcher = Arc::new(Dispatcher::new(DispatchPolicy {
            mesh_cidrs: vec!["10.127.0.0/16".parse().unwrap()],
            exit: Some(mobihop_proto::NodeId([7; 8])),
            instance_id: "default".into(),
            mtu: 1384,
            ..Default::default()
        }));
        let backend = LocalTunnel::new(
            Some(dispatcher),
            Some(router()),
            Arc::new(Mutex::new(Some("0707070707070707".into()))),
            "default".into(),
        );
        let status = backend.status();
        assert!(status.unified);
        assert_eq!(status.mss, 1344);
        assert_eq!(status.mesh_cidrs, vec!["10.127.0.0/16".to_string()]);
        assert_eq!(status.exit.as_ref().unwrap().capability, "direct");
        assert_eq!(status.exit_node.as_deref(), Some("0707070707070707"));
    }

    #[test]
    fn authorize_uses_policy_defaults_and_rejects_bad_input() {
        let backend = LocalTunnel::new(
            None,
            Some(router()),
            Arc::new(Mutex::new(None)),
            "default".into(),
        );
        let grant = backend
            .authorize_exit(ExitGrantRequest {
                node: "0102030405060708".into(),
                capability: None,
                bytes_limit: None,
                flows_limit: None,
                ttl_secs: Some(60),
            })
            .unwrap();
        assert_eq!(grant.bytes_limit, 1024);
        assert_eq!(grant.flows_limit, 4);
        assert!(grant.expires_at_ms.is_some());

        let err = backend
            .authorize_exit(ExitGrantRequest {
                node: "zz".into(),
                ..Default::default()
            })
            .unwrap_err();
        assert!(err.contains("node 非法"), "{err}");

        let err = backend
            .authorize_exit(ExitGrantRequest {
                node: "0102030405060708".into(),
                capability: Some("nope".into()),
                ..Default::default()
            })
            .unwrap_err();
        assert!(err.contains("capability 非法"), "{err}");
    }

    #[test]
    fn revoke_reports_missing_and_existing_grants() {
        let backend = LocalTunnel::new(
            None,
            Some(router()),
            Arc::new(Mutex::new(None)),
            "default".into(),
        );
        backend
            .authorize_exit(ExitGrantRequest {
                node: "0102030405060708".into(),
                ..Default::default()
            })
            .unwrap();
        assert!(backend.revoke_exit("0102030405060708").unwrap());
        assert!(!backend.revoke_exit("0102030405060708").unwrap());
    }

    #[test]
    fn audit_log_appends_jsonl() {
        let dir = std::env::temp_dir().join(format!("mh-exit-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = ExitAuditLog::new(&dir);
        log.record(&ExitAuditEvent {
            at_ms: 1,
            kind: "grant",
            node: Some(mobihop_proto::NodeId([1; 8])),
            detail: "capability=direct".into(),
        });
        log.record(&ExitAuditEvent {
            at_ms: 2,
            kind: "deny",
            node: None,
            detail: "no-grant".into(),
        });
        let content = std::fs::read_to_string(log.path()).unwrap();
        assert_eq!(content.lines().count(), 2);
        assert!(content.contains("\"kind\":\"grant\""));
        assert!(content.contains("\"node\":null"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
