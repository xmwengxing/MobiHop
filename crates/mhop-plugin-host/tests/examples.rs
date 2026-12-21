#![cfg(feature = "plugin-wasm")]

//! 示例插件必须能被真实 Wasm Host 加载、调用并由包哈希校验，而不是只“编译通过”。

use std::path::{Path, PathBuf};

use mhop_plugin::PluginStore;
use mhop_plugin_host::{HostConfig, HostServices, WasmPluginHost};

/// 接受 Manifest 中所有已声明 topic 的最小事件后端；默认后端没有事件服务。
struct EventServices;

impl HostServices for EventServices {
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
}

const HELLO_ID: &str = "com.example.hello-ui";
const COUNTER_ID: &str = "com.example.event-counter";

fn example_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/plugins")
        .join(name)
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn install_and_load(source: &Path, id: &str) -> (tempfile::TempDir, PluginStore, WasmPluginHost) {
    let temp = tempfile::tempdir().unwrap();
    let staged = temp.path().join("staged");
    std::fs::create_dir_all(&staged).unwrap();
    if source.join("ui").is_dir() {
        copy_tree(&source.join("ui"), &staged.join("ui"));
    }
    std::fs::copy(
        source.join("mhop-plugin.toml"),
        staged.join("mhop-plugin.toml"),
    )
    .unwrap();
    let manifest = PluginStore::inspect(source).unwrap();
    let entrypoint = manifest.entrypoint.expect("Manifest 必须有 entrypoint");
    let target = staged.join(&entrypoint);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::copy(source.join(&entrypoint), target).unwrap();
    let store = PluginStore::new(temp.path().join("data"));
    store.install(&staged).unwrap();
    store.enable(id, true, &[], true).unwrap();
    let mut host = WasmPluginHost::with_services(
        HostConfig {
            auto_subscribe_events: true,
            ..HostConfig::default()
        },
        std::sync::Arc::new(EventServices),
    )
    .unwrap();
    host.load(&store, id).unwrap();
    (temp, store, host)
}

#[test]
fn committed_examples_load_and_answer_smoke_calls() {
    for (source, id) in [
        (example_dir("hello-ui"), HELLO_ID),
        (example_dir("event-counter"), COUNTER_ID),
    ] {
        let (temp, store, mut host) = install_and_load(&source, id);
        assert_eq!(host.call_add(id, 20, 22).unwrap(), 42, "{id} add");
        host.call_ping(id).unwrap();
        assert_eq!(host.loaded_ids(), vec![id.to_string()]);
        host.unload(id).unwrap();
        assert!(!host.is_loaded(id));
        drop(store);
        drop(temp);
    }
}
