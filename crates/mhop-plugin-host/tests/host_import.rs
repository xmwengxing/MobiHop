#![cfg(feature = "plugin-wasm")]

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use mhop_plugin::PluginStore;
use mhop_plugin_host::{
    HostAuditEvent, HostConfig, HostServices, WasmPluginHost, HOST_STATUS_DENIED, HOST_STATUS_OK,
};

const ID: &str = "com.example.host-import-test";
const GUEST: &str = include_str!("fixtures/guest-host-register.wat");
const GUEST_EVENT: &str = include_str!("fixtures/guest-host-event.wat");

const MANIFEST_DENIED: &str = r#"
manifest_version = 1
id = "com.example.host-import-test"
name = "Host Import Test"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"
"#;

const MANIFEST_ALLOW_REGISTER: &str = r#"
manifest_version = 1
id = "com.example.host-import-test"
name = "Host Import Test"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"

[permissions]
network_udp_hook_ports = [25565]
"#;

const MANIFEST_ALLOW_EVENTS: &str = r#"
manifest_version = 1
id = "com.example.host-import-test"
name = "Host Import Test"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"

[permissions]
events_subscribe = ["peer.up"]
"#;

const ID_B: &str = "com.example.host-import-test-b";

/// 第二个插件：Manifest 除 id 外与 A 一致，用于验证受众过滤。
const MANIFEST_ALLOW_EVENTS_B: &str = r#"
manifest_version = 1
id = "com.example.host-import-test-b"
name = "Host Import Test B"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"

[permissions]
events_subscribe = ["peer.up"]
"#;

#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<String>>,
    audits: Mutex<Vec<HostAuditEvent>>,
}

impl HostServices for Recording {
    fn log(&self, _level: &str, _message: &str) {}

    fn register_udp_hook(&self, plugin_id: &str, port: u16) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{plugin_id}:{port}"));
        Ok(())
    }

    fn update_node_meta(&self, _plugin_id: &str, _key: &str, _value: &str) -> Result<(), String> {
        Ok(())
    }

    fn subscribe_event(&self, plugin_id: &str, topic: &str) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("subscribe:{plugin_id}:{topic}"));
        Ok(())
    }

    fn unsubscribe_event(&self, plugin_id: &str, topic: &str) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("unsubscribe:{plugin_id}:{topic}"));
        Ok(())
    }

    fn audit(&self, event: &HostAuditEvent) {
        self.audits.lock().unwrap().push(event.clone());
    }
}

fn installed_store(root: &Path, manifest: &str, guest: &str) -> PluginStore {
    installed_store_for(root, ID, manifest, guest)
}

fn installed_store_for(root: &Path, id: &str, manifest: &str, guest: &str) -> PluginStore {
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("mhop-plugin.toml"), manifest).unwrap();
    fs::write(source.join("plugin.wasm"), wat::parse_str(guest).unwrap()).unwrap();

    let store = PluginStore::new(root.join("data"));
    store.install(&source).unwrap();
    store.enable(id, true, &[], true).unwrap();
    store
}

/// Phase 7：会话事件只投递给归属插件——受众过滤在订阅与 topic 白名单之上再收窄。
#[test]
fn audience_filter_limits_event_delivery() {
    let temp = tempfile::tempdir().unwrap();
    let store_a = installed_store_for(
        &temp.path().join("a"),
        ID,
        MANIFEST_ALLOW_EVENTS,
        GUEST_EVENT,
    );
    let store_b = installed_store_for(
        &temp.path().join("b"),
        ID_B,
        MANIFEST_ALLOW_EVENTS_B,
        GUEST_EVENT,
    );
    let config = HostConfig {
        auto_subscribe_events: true,
        ..HostConfig::default()
    };
    let mut host = WasmPluginHost::with_services(config, Arc::new(Recording::default())).unwrap();
    host.load(&store_a, ID).unwrap();
    host.load(&store_b, ID_B).unwrap();

    let report = host
        .dispatch_event_to("peer.up", "{}", |id| id == ID)
        .unwrap();
    assert_eq!(report.delivered, 1, "只应投给受众插件: {report:?}");

    // 无受众限制时两个订阅者都收到，说明上一条不是「只有一个能收」。
    let report = host.dispatch_event("peer.up", "{}").unwrap();
    assert_eq!(report.delivered, 2, "不过滤时应全部投递: {report:?}");
}

#[test]
fn guest_host_call_is_granted_and_reaches_backend() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_ALLOW_REGISTER, GUEST);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 0, 0).unwrap(), HOST_STATUS_OK);
    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        ["com.example.host-import-test:25565"]
    );
}

#[test]
fn guest_host_call_is_denied_without_manifest_permission() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_DENIED, GUEST);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 0, 0).unwrap(), HOST_STATUS_DENIED);
    assert!(services.calls.lock().unwrap().is_empty());
}

#[test]
fn event_dispatch_respects_subscribe_and_unsubscribe() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_ALLOW_EVENTS, GUEST_EVENT);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();

    // Not subscribed yet: no guest on-event call.
    let report = host.dispatch_event("peer.up", "{}").unwrap();
    assert_eq!(report.delivered, 0);
    assert!(report.failures.is_empty());
    let report = host.dispatch_event("peer.down", "{}").unwrap();
    assert_eq!(report.delivered, 0);

    // `add` subscribes to peer.up; the next event reaches guest on-event.
    assert_eq!(host.call_add(ID, 0, 0).unwrap(), HOST_STATUS_OK);
    let report = host.dispatch_event("peer.up", "{\"peer\":\"a\"}").unwrap();
    assert_eq!(report.delivered, 1);
    assert!(report.failures.is_empty());

    // `ping` unsubscribes; delivery must stop.
    host.call_ping(ID).unwrap();
    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        [
            "subscribe:com.example.host-import-test:peer.up",
            "unsubscribe:com.example.host-import-test:peer.up"
        ]
    );
    let report = host.dispatch_event("peer.up", "{}").unwrap();
    assert_eq!(report.delivered, 0);
    assert!(report.failures.is_empty());

    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        [
            "subscribe:com.example.host-import-test:peer.up",
            "unsubscribe:com.example.host-import-test:peer.up"
        ]
    );
}

#[test]
fn auto_subscribe_delivers_core_events_without_guest_call() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_ALLOW_EVENTS, GUEST_EVENT);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(
        HostConfig {
            auto_subscribe_events: true,
            ..HostConfig::default()
        },
        services.clone(),
    )
    .unwrap();

    host.load(&store, ID).unwrap();
    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        ["subscribe:com.example.host-import-test:peer.up"]
    );

    let report = host.dispatch_event("peer.up", "{}").unwrap();
    assert_eq!(report.delivered, 1);
    assert!(report.failures.is_empty());
}

#[test]
fn event_payload_cap_rejects_oversized_broadcast() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_ALLOW_EVENTS, GUEST_EVENT);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(
        HostConfig {
            auto_subscribe_events: true,
            max_event_payload_bytes: 8,
            ..HostConfig::default()
        },
        services.clone(),
    )
    .unwrap();

    host.load(&store, ID).unwrap();
    assert!(matches!(
        host.dispatch_event("peer.up", "123456789"),
        Err(mhop_plugin_host::HostError::EventPayloadTooLarge { .. })
    ));
    assert_eq!(
        host.dispatch_event("peer.up", "12345678")
            .unwrap()
            .delivered,
        1
    );
    assert!(
        services
            .audits
            .lock()
            .unwrap()
            .iter()
            .any(|event| event.action == "dispatch" && event.outcome == "rejected"),
        "oversized payload must be audited"
    );
}

#[test]
fn lifecycle_and_actions_are_audited() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_ALLOW_EVENTS, GUEST_EVENT);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();
    host.call_add(ID, 0, 0).unwrap();
    host.unload(ID).unwrap();

    let audits = services.audits.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|event| event.action == "load" && event.outcome == "ok"),
        "{audits:?}"
    );
    assert!(
        audits
            .iter()
            .any(|event| event.action == "events.subscribe" && event.outcome == "ok"),
        "{audits:?}"
    );
    assert!(
        audits
            .iter()
            .any(|event| event.action == "call.add" && event.outcome == "ok"),
        "{audits:?}"
    );
    assert!(
        audits
            .iter()
            .any(|event| event.action == "unload" && event.outcome == "ok"),
        "{audits:?}"
    );
}

#[test]
fn guest_event_subscription_is_granted_and_reaches_backend() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_ALLOW_EVENTS, GUEST_EVENT);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 0, 0).unwrap(), HOST_STATUS_OK);
    assert_eq!(
        services.calls.lock().unwrap().as_slice(),
        ["subscribe:com.example.host-import-test:peer.up"]
    );
}

#[test]
fn guest_event_subscription_is_denied_without_topic_grant() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), MANIFEST_DENIED, GUEST_EVENT);
    let services = Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 0, 0).unwrap(), HOST_STATUS_DENIED);
    assert!(services.calls.lock().unwrap().is_empty());

    // A denied subscription must not subscribe the plugin or receive delivery.
    let report = host.dispatch_event("peer.up", "{}").unwrap();
    assert_eq!(report.delivered, 0);
    assert!(report.failures.is_empty());
}
