#![cfg(feature = "plugin-wasm")]

//! A1：`agent-plugin` world 的正向覆盖。
//!
//! `plugins/remote-agent` 已并入核心并删除，仓库里不再有导出 `agent-request` 的产品插件；
//! 但该 world 仍是文档化的第三方扩展点（`插件 Host API 说明` §3.1），因此这里用
//! 一个手写 WAT 组件（`fixtures/guest-agent-plugin.wat`）保住 `call_agent_request`
//! 的成功臂 / 失败臂与审计覆盖。

use std::fs;
use std::path::Path;

use mhop_plugin::PluginStore;
use mhop_plugin_host::{HostAuditEvent, HostConfig, HostError, HostServices, WasmPluginHost};

const ID: &str = "com.example.agent-plugin-fixture";

const GUEST: &str = include_str!("fixtures/guest-agent-plugin.wat");

const MANIFEST: &str = r#"
manifest_version = 1
id = "com.example.agent-plugin-fixture"
name = "Agent Plugin Fixture"
version = "1.0.0"
plugin_type = "agent-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"
"#;

#[derive(Default)]
struct Recording {
    audits: std::sync::Mutex<Vec<HostAuditEvent>>,
}

impl HostServices for Recording {
    fn log(&self, _level: &str, _message: &str) {}

    fn register_udp_hook(&self, _plugin_id: &str, _port: u16) -> Result<(), String> {
        Err("not used in this test".into())
    }

    fn update_node_meta(&self, _plugin_id: &str, _key: &str, _value: &str) -> Result<(), String> {
        Err("not used in this test".into())
    }

    fn subscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Ok(())
    }

    fn unsubscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Ok(())
    }

    fn audit(&self, event: &HostAuditEvent) {
        self.audits.lock().unwrap().push(event.clone());
    }
}

fn installed_store(root: &Path) -> PluginStore {
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("mhop-plugin.toml"), MANIFEST).unwrap();
    fs::write(
        source.join("plugin.wasm"),
        wat::parse_str(GUEST).expect("fixture WAT 必须可解析"),
    )
    .unwrap();
    let store = PluginStore::new(root.join("data"));
    store.install(&source).unwrap();
    store.enable(ID, true, &[], true).unwrap();
    store
}

/// 成功臂：组件返回 `ok("{}")`。
#[test]
fn agent_request_success_arm_returns_the_component_payload() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path());
    let services = std::sync::Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();
    host.load(&store, ID).unwrap();

    let payload = host
        .call_agent_request(ID, "ping", "{}")
        .expect("agent-request 应可用");
    assert_eq!(payload, "{}");

    let audits = services.audits.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|event| event.action == "call.agent-request" && event.outcome == "ok"),
        "成功调用必须留审计: {audits:?}"
    );
}

/// 失败臂：组件返回 `err(-3)`，宿主必须翻成明确错误而不是假装成功。
#[test]
fn agent_request_error_arm_surfaces_as_a_host_error() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path());
    let services = std::sync::Arc::new(Recording::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();
    host.load(&store, ID).unwrap();

    match host.call_agent_request(ID, "unknown", "{}") {
        Err(HostError::Call { message, .. }) => {
            assert!(message.contains("-3"), "错误信息应带状态码: {message}");
        }
        other => panic!("expected an explicit call error, got {other:?}"),
    }
    let audits = services.audits.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|event| event.action == "call.agent-request" && event.outcome == "error"),
        "失败调用必须留 error 审计: {audits:?}"
    );
}

/// 该 world 的其余导出仍可用（ping / add / 事件投递）。
#[test]
fn agent_plugin_world_keeps_the_lifecycle_exports() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path());
    let mut host = WasmPluginHost::new(HostConfig::default()).unwrap();
    host.load(&store, ID).unwrap();

    host.call_ping(ID).unwrap();
    assert_eq!(host.call_add(ID, 2, 3).unwrap(), 0);
    // 未订阅任何 topic ⇒ 事件不会被投递（默认拒绝），但调用本身不应报错。
    let report = host.dispatch_event("test.topic", "{}").unwrap();
    assert_eq!(report.delivered, 0, "未订阅的插件不得收到事件");
}
