#![cfg(feature = "plugin-wasm")]

use std::sync::{Arc, Mutex};

use mhop_plugin::Permissions;
use mhop_plugin_host::{
    HostAuditEvent, HostPolicy, HostServices, HOST_STATUS_BACKEND_ERROR, HOST_STATUS_DENIED,
    HOST_STATUS_INVALID_ARGUMENT, HOST_STATUS_OK,
};

#[derive(Default)]
struct RecordingServices {
    calls: Mutex<Vec<String>>,
    audits: Mutex<Vec<HostAuditEvent>>,
    fail_actions: bool,
}

impl HostServices for RecordingServices {
    fn log(&self, level: &str, message: &str) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("log:{level}:{message}"));
    }

    fn register_udp_hook(&self, plugin_id: &str, port: u16) -> Result<(), String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("udp:{plugin_id}:{port}"));
        Ok(())
    }

    fn update_node_meta(&self, plugin_id: &str, key: &str, value: &str) -> Result<(), String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("meta:{plugin_id}:{key}={value}"));
        Ok(())
    }

    fn subscribe_event(&self, plugin_id: &str, topic: &str) -> Result<(), String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("subscribe:{plugin_id}:{topic}"));
        Ok(())
    }

    fn unsubscribe_event(&self, plugin_id: &str, topic: &str) -> Result<(), String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("unsubscribe:{plugin_id}:{topic}"));
        Ok(())
    }

    fn send_peer_packet(
        &self,
        plugin_id: &str,
        peer_id: &str,
        subtype: u16,
        payload: &[u8],
    ) -> Result<(), String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls.lock().unwrap().push(format!(
            "send:{plugin_id}:{peer_id}:{subtype}:{}",
            payload.len()
        ));
        Ok(())
    }

    fn list_agent_tools(&self, plugin_id: &str, agent_id: &str) -> Result<String, String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("agent:{plugin_id}:{agent_id}"));
        Ok("[]".into())
    }

    fn read_workspace_file(&self, plugin_id: &str, path: &str) -> Result<Vec<u8>, String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("read:{plugin_id}:{path}"));
        Ok(b"content".to_vec())
    }

    fn write_workspace_file(&self, plugin_id: &str, path: &str, data: &[u8]) -> Result<(), String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("write:{plugin_id}:{path}:{}", data.len()));
        Ok(())
    }

    fn git_status(&self, plugin_id: &str, repo: &str) -> Result<String, String> {
        if self.fail_actions {
            return Err("backend unavailable".into());
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("git:{plugin_id}:{repo}"));
        Ok("{}".into())
    }

    fn audit(&self, event: &HostAuditEvent) {
        self.audits.lock().unwrap().push(event.clone());
    }
}

fn granted() -> Permissions {
    Permissions {
        network_udp_hook_ports: vec![25565],
        network_send: true,
        packet_subtypes: vec![0x10],
        agent_read: true,
        workspace_files_read: vec!["/allowed".into()],
        workspace_files_write: vec!["/allowed".into()],
        workspace_git: true,
        gossip_meta_keys: vec!["region".into()],
        events_subscribe: vec!["peer.up".into()],
        ..Permissions::default()
    }
}

fn policy_with(permissions: Permissions, services: Arc<RecordingServices>) -> HostPolicy {
    HostPolicy::new("com.example.host-test", permissions, services)
}

#[test]
fn denied_port_and_key_do_not_reach_backend() {
    let services = Arc::new(RecordingServices::default());
    let policy = policy_with(granted(), services.clone());

    assert_eq!(policy.register_udp_hook(25566), HOST_STATUS_DENIED);
    assert_eq!(
        policy.update_node_meta("other-key", "eu"),
        HOST_STATUS_DENIED
    );
    assert!(services.calls.lock().unwrap().is_empty());
}

#[test]
fn allowed_calls_reach_backend() {
    let services = Arc::new(RecordingServices::default());
    let policy = policy_with(granted(), services.clone());

    assert_eq!(policy.register_udp_hook(25565), HOST_STATUS_OK);
    assert_eq!(policy.update_node_meta("region", "eu"), HOST_STATUS_OK);
    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        [
            "udp:com.example.host-test:25565",
            "meta:com.example.host-test:region=eu"
        ]
    );
}

#[test]
fn invalid_arguments_and_backend_errors_are_distinct() {
    let services = Arc::new(RecordingServices::default());
    let policy = policy_with(granted(), services);

    assert_eq!(policy.register_udp_hook(0), HOST_STATUS_INVALID_ARGUMENT);
    assert_eq!(
        policy.update_node_meta("region", &"x".repeat(257)),
        HOST_STATUS_INVALID_ARGUMENT
    );

    let failing = Arc::new(RecordingServices {
        fail_actions: true,
        ..RecordingServices::default()
    });
    let policy = policy_with(granted(), failing);
    assert_eq!(policy.register_udp_hook(25565), HOST_STATUS_BACKEND_ERROR);
    assert_eq!(
        policy.update_node_meta("region", "eu"),
        HOST_STATUS_BACKEND_ERROR
    );
}

#[test]
fn event_subscription_requires_topic_grant() {
    let services = Arc::new(RecordingServices::default());
    let policy = policy_with(granted(), services.clone());

    assert!(!policy.is_subscribed("peer.up"));
    assert!(!policy.allows_event("peer-down"));
    assert!(!policy.allows_event(""));
    assert!(policy.allows_event("peer.up"));
    assert_eq!(policy.subscribe_event("peer-down"), HOST_STATUS_DENIED);
    assert_eq!(policy.unsubscribe_event("peer-down"), HOST_STATUS_DENIED);
    assert!(services.calls.lock().unwrap().is_empty());

    assert_eq!(policy.subscribe_event("peer.up"), HOST_STATUS_OK);
    assert!(policy.is_subscribed("peer.up"));
    assert_eq!(policy.subscribed_topics(), ["peer.up".to_string()]);
    assert_eq!(policy.unsubscribe_event("peer.up"), HOST_STATUS_OK);
    assert!(!policy.is_subscribed("peer.up"));
    assert!(policy.subscribed_topics().is_empty());
    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        [
            "subscribe:com.example.host-test:peer.up",
            "unsubscribe:com.example.host-test:peer.up"
        ]
    );
    assert_eq!(policy.subscribe_event(""), HOST_STATUS_INVALID_ARGUMENT);
}

#[test]
fn log_is_unprivileged_but_bounded() {
    let services = Arc::new(RecordingServices::default());
    let policy = policy_with(Permissions::default(), services.clone());
    let long_message = "x".repeat(2048);

    policy.log("info", &long_message);
    let calls = services.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].starts_with("log:info:x"));
    assert!(calls[0].len() <= "log:info:".len() + 1024);
}

#[test]
fn domain_boundaries_are_enforced() {
    let services = Arc::new(RecordingServices::default());
    let empty = policy_with(Permissions::default(), services.clone());
    assert_eq!(
        empty.send_peer_packet("peer", 0x10, b"x"),
        HOST_STATUS_DENIED
    );
    assert_eq!(empty.list_agent_tools("agent"), Err(HOST_STATUS_DENIED));
    assert_eq!(
        empty.read_workspace_file("/allowed/file"),
        Err(HOST_STATUS_DENIED)
    );
    assert_eq!(
        empty.write_workspace_file("/allowed/file", b"x"),
        HOST_STATUS_DENIED
    );
    assert_eq!(empty.git_status("/allowed/repo"), Err(HOST_STATUS_DENIED));
    assert!(services.calls.lock().unwrap().is_empty());

    let policy = policy_with(granted(), services.clone());
    assert_eq!(policy.send_peer_packet("peer", 0x10, b"x"), HOST_STATUS_OK);
    assert_eq!(
        policy.send_peer_packet("peer", 0x11, b"x"),
        HOST_STATUS_DENIED
    );
    assert_eq!(
        policy.send_peer_packet("peer", 0x10, &[0u8; 1369]),
        HOST_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(policy.list_agent_tools("agent-1"), Ok("[]".into()));
    assert_eq!(
        policy.read_workspace_file("/allowed/file"),
        Ok(b"content".to_vec())
    );
    assert_eq!(
        policy.read_workspace_file("/other/file"),
        Err(HOST_STATUS_DENIED)
    );
    assert_eq!(
        policy.read_workspace_file("/allowed/../secret"),
        Err(HOST_STATUS_DENIED)
    );
    assert_eq!(
        policy.write_workspace_file("/allowed/file", b"data"),
        HOST_STATUS_OK
    );
    assert_eq!(
        policy.write_workspace_file("/other/file", b"data"),
        HOST_STATUS_DENIED
    );
    assert_eq!(policy.git_status("/allowed/repo"), Ok("{}".into()));
    assert_eq!(policy.git_status("/other/repo"), Err(HOST_STATUS_DENIED));
    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        [
            "send:com.example.host-test:peer:16:1",
            "agent:com.example.host-test:agent-1",
            "read:com.example.host-test:/allowed/file",
            "write:com.example.host-test:/allowed/file:4",
            "git:com.example.host-test:/allowed/repo"
        ]
    );
    let audits = services.audits.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|event| event.action == "network.send" && event.outcome == "ok"),
        "{audits:?}"
    );
    assert!(
        audits
            .iter()
            .any(|event| event.action == "workspace.read" && event.outcome == "ok"),
        "{audits:?}"
    );
}
