#![cfg(feature = "plugin-wasm")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mhop_plugin::PluginStore;
use mhop_plugin_host::{HostAuditEvent, HostConfig, HostError, HostServices, WasmPluginHost};

const ID: &str = "com.example.host-test";
const VERSION: &str = "1.0.0";

const GUEST: &str = include_str!("fixtures/guest.wat");
const GUEST_SPIN: &str = include_str!("fixtures/guest-spin.wat");
const GUEST_SPIN_EVENT: &str = include_str!("fixtures/guest-spin-event.wat");
const GUEST_GROW: &str = include_str!("fixtures/guest-grow.wat");
const GUEST_PANIC: &str = include_str!("fixtures/guest-panic.wat");
const GUEST_SHUTDOWN_TRAP: &str = include_str!("fixtures/guest-shutdown-trap.wat");

const MANIFEST: &str = r#"
manifest_version = 1
id = "com.example.host-test"
name = "Host Test"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"
"#;

const EVENT_MANIFEST: &str = r#"
manifest_version = 1
id = "com.example.host-test"
name = "Host Test"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"

[permissions]
events_subscribe = ["test.topic"]
"#;

/// 允许订阅事件的后端（默认后端不提供事件服务）。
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

/// 记录审计事件的服务后端（用于断言卸载时的 guest shutdown 结果）。
#[derive(Default)]
struct AuditServices {
    events: std::sync::Mutex<Vec<HostAuditEvent>>,
}

impl HostServices for AuditServices {
    fn log(&self, _level: &str, _message: &str) {}

    fn register_udp_hook(&self, _plugin_id: &str, _port: u16) -> Result<(), String> {
        Err("not used in this test".into())
    }

    fn update_node_meta(&self, _plugin_id: &str, _key: &str, _value: &str) -> Result<(), String> {
        Err("not used in this test".into())
    }

    fn audit(&self, event: &HostAuditEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

impl AuditServices {
    fn unload_events(&self) -> Vec<HostAuditEvent> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.action == "unload")
            .cloned()
            .collect()
    }
}

fn installed_store(root: &Path, guest: &str) -> PluginStore {
    installed_store_with(root, guest, MANIFEST)
}

fn installed_store_with(root: &Path, guest: &str, manifest: &str) -> PluginStore {
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("mhop-plugin.toml"), manifest).unwrap();
    let wasm = wat::parse_str(guest).unwrap();
    fs::write(source.join("plugin.wasm"), wasm).unwrap();

    let store = PluginStore::new(root.join("data"));
    store.install(&source).unwrap();
    store.enable(ID, true, &[], true).unwrap();
    store
}

fn host(config: HostConfig) -> WasmPluginHost {
    WasmPluginHost::new(config).unwrap()
}

#[test]
fn lifecycle_only_component_has_no_agent_request_export() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let mut host = host(HostConfig::default());
    host.load(&store, ID).unwrap();

    match host.call_agent_request(ID, "providers", "{}") {
        Err(HostError::Call { message, .. }) => {
            assert!(
                message.contains("agent-request"),
                "unexpected error: {message}"
            );
        }
        other => panic!("expected an explicit agent-request error, got {other:?}"),
    }
    assert_eq!(host.call_add(ID, 1, 2).unwrap(), 3);
}

#[test]
fn load_call_and_unload() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let mut host = host(HostConfig::default());

    let info = host.load(&store, ID).unwrap();
    assert_eq!(info.id, ID);
    assert_eq!(info.version, VERSION);
    assert!(info.component_bytes > 0);
    assert!(host.is_loaded(ID));
    assert!(matches!(
        host.load(&store, ID),
        Err(HostError::AlreadyLoaded { .. })
    ));

    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);
    host.call_ping(ID).unwrap();
    assert_eq!(host.loaded_ids(), vec![ID.to_string()]);

    host.unload(ID).unwrap();
    assert!(!host.is_loaded(ID));
    assert!(matches!(host.unload(ID), Err(HostError::NotLoaded { .. })));
    assert!(matches!(
        host.call_ping(ID),
        Err(HostError::NotLoaded { .. })
    ));
}

#[test]
fn refuses_disabled_plugin() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    store.disable(ID).unwrap();
    let mut host = host(HostConfig::default());

    assert!(matches!(
        host.load(&store, ID),
        Err(HostError::NotEnabled { .. })
    ));
}

#[test]
fn refuses_package_tampering() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let path = store
        .packages_dir()
        .join(ID)
        .join(VERSION)
        .join("plugin.wasm");
    fs::write(&path, wat::parse_str(GUEST_SPIN).unwrap()).unwrap();

    let mut host = host(HostConfig::default());
    assert!(matches!(
        host.load(&store, ID),
        Err(HostError::Integrity { .. })
    ));
}

#[test]
fn fuel_limit_stops_runaway_guest() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST_SPIN);
    let mut host = host(HostConfig {
        fuel_per_call: 10_000,
        ..HostConfig::default()
    });

    host.load(&store, ID).unwrap();
    assert!(matches!(host.call_ping(ID), Err(HostError::Call { .. })));
}

#[test]
fn memory_limit_stops_growth() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST_GROW);
    let mut host = host(HostConfig {
        max_memory_bytes: 1024 * 1024,
        ..HostConfig::default()
    });

    host.load(&store, ID).unwrap();
    assert!(matches!(host.call_ping(ID), Err(HostError::Call { .. })));
    assert!(host.is_loaded(ID));
    host.unload(ID).unwrap();
    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);
}

#[test]
fn wall_clock_timeout_stops_spin_and_host_survives() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST_SPIN);
    let mut host = host(HostConfig {
        fuel_per_call: u64::MAX,
        call_timeout_ms: 50,
        ..HostConfig::default()
    });

    host.load(&store, ID).unwrap();
    let started = Instant::now();
    let error = host.call_ping(ID).unwrap_err();
    assert!(matches!(error, HostError::Timeout { .. }), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout must be bounded by wall clock: {:?}",
        started.elapsed()
    );
    assert!(
        host.is_loaded(ID),
        "a timed-out guest must not poison the host"
    );
    // Wasmtime 的组件实例在 trap 后不可重入；宿主仍可用，重新加载即可继续。
    host.unload(ID).unwrap();
    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);
}

#[test]
fn guest_trap_is_isolated_from_other_calls() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST_PANIC);
    let mut host = host(HostConfig::default());

    host.load(&store, ID).unwrap();
    assert!(matches!(host.call_ping(ID), Err(HostError::Call { .. })));
    assert!(host.is_loaded(ID));
    // 与超时相同：trap 只隔离当前实例，宿主可卸载后重新加载。
    host.unload(ID).unwrap();
    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 1, 2).unwrap(), 3);
}

#[test]
fn invalid_config_is_rejected() {
    let result = WasmPluginHost::new(HostConfig {
        max_memory_bytes: 0,
        ..HostConfig::default()
    });
    assert!(matches!(result, Err(HostError::InvalidConfig(_))));

    let result = WasmPluginHost::new(HostConfig {
        call_timeout_ms: 0,
        ..HostConfig::default()
    });
    assert!(matches!(result, Err(HostError::InvalidConfig(_))));

    let result = WasmPluginHost::new(HostConfig {
        max_event_payload_bytes: 0,
        ..HostConfig::default()
    });
    assert!(matches!(result, Err(HostError::InvalidConfig(_))));
}

/// 事件投递超时必须走宿主自己的 epoch 回调，而不是覆盖成默认 trap。
///
/// 覆盖成默认 trap 后，gstore 里安装的 `timed_out` 标记永久失效，超时诊断与
/// 分类都退化成“未知 trap”。
#[test]
fn event_dispatch_timeout_uses_the_host_epoch_callback() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store_with(temp.path(), GUEST_SPIN_EVENT, EVENT_MANIFEST);
    let mut host = WasmPluginHost::with_services(
        HostConfig {
            fuel_per_call: u64::MAX,
            call_timeout_ms: 50,
            auto_subscribe_events: true,
            ..HostConfig::default()
        },
        std::sync::Arc::new(EventServices),
    )
    .unwrap();

    host.load(&store, ID).unwrap();
    let report = host.dispatch_event("test.topic", "{}").unwrap();
    assert_eq!(report.delivered, 0, "自旋的 guest 不应投递成功");
    assert_eq!(report.failures.len(), 1);
    assert!(
        report.failures[0].message.contains("wall-clock budget"),
        "事件超时必须由宿主 epoch 回调报告，实际: {}",
        report.failures[0].message
    );

    // 超时后宿主仍可继续工作：卸载并重新加载后调用正常。
    host.unload(ID).unwrap();
    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);
}

/// 撤销/停用必须**立即生效**：已加载实例的下一次调用要被拒绝。
#[test]
fn revoked_plugin_is_refused_immediately() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let mut host = host(HostConfig::default());

    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);

    store.revoke(ID).unwrap();
    assert!(
        matches!(host.call_ping(ID), Err(HostError::NotEnabled { .. })),
        "撤销后不得继续调用已加载实例"
    );
    assert!(
        matches!(host.call_add(ID, 1, 2), Err(HostError::NotEnabled { .. })),
        "撤销后不得继续调用已加载实例"
    );
}

/// 被拒绝的调用（撤销/停用/未加载）同样必须落审计。
///
/// 过去 `call_*` 里 `?` 直接提前返回，复核失败的调用在审计里完全不可见，
/// 只剩成功与 guest 内部 trap 的记录。
#[test]
fn refused_calls_are_audited() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let services = std::sync::Arc::new(AuditServices::default());
    let mut host = WasmPluginHost::with_services(
        HostConfig::default(),
        services.clone() as std::sync::Arc<dyn HostServices>,
    )
    .unwrap();

    // 未加载实例的调用也要有审计记录。
    assert!(matches!(
        host.call_ping(ID),
        Err(HostError::NotLoaded { .. })
    ));
    assert!(
        services.events.lock().unwrap().iter().any(|event| {
            event.action == "call.ping" && event.outcome == "error" && event.plugin_id == ID
        }),
        "未加载实例的调用必须落审计"
    );

    host.load(&store, ID).unwrap();
    store.revoke(ID).unwrap();
    assert!(matches!(
        host.call_ping(ID),
        Err(HostError::NotEnabled { .. })
    ));
    assert!(matches!(
        host.call_add(ID, 1, 2),
        Err(HostError::NotEnabled { .. })
    ));
    let events = services.events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.action == "call.ping" && event.outcome == "error"),
        "撤销后的 call_ping 必须落 error 审计: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| event.action == "call.add" && event.outcome == "error"),
        "撤销后的 call_add 必须落 error 审计"
    );
}

/// 停用同样必须立即生效（与撤销区别只在 registry 状态）。
#[test]
fn disabled_plugin_is_refused_immediately() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let mut host = host(HostConfig::default());

    host.load(&store, ID).unwrap();
    store.disable(ID).unwrap();
    assert!(matches!(
        host.call_ping(ID),
        Err(HostError::NotEnabled { .. })
    ));
}

/// 写一个指定版本的插件源目录（安装前的包）。
fn write_source(root: &Path, name: &str, version: &str, guest: &str) -> PathBuf {
    let source = root.join(name);
    fs::create_dir_all(&source).unwrap();
    let manifest = MANIFEST.replace("version = \"1.0.0\"", &format!("version = \"{version}\""));
    fs::write(source.join("mhop-plugin.toml"), manifest).unwrap();
    fs::write(source.join("plugin.wasm"), wat::parse_str(guest).unwrap()).unwrap();
    source
}

/// 升级后，已加载的旧实例必须被拒绝：它加载的不是当前安装的包。
///
/// 升级把插件降回 `installed` 并清空授权，重新启用后状态又回到 `Enabled`；
/// 如果不复核包身份，旧版本代码会带着旧的行为继续对外服务。
#[test]
fn upgraded_plugin_instance_is_refused_and_reload_picks_the_new_package() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let mut host = host(HostConfig::default());

    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);

    let v2 = write_source(temp.path(), "v2", "1.1.0", GUEST);
    let upgraded = store.upgrade(&v2).unwrap();
    assert_eq!(upgraded.manifest.version, "1.1.0");
    store.enable(ID, true, &[], true).unwrap();

    // 旧实例：包身份已过期，同步拒绝。
    assert!(
        matches!(host.call_ping(ID), Err(HostError::StaleInstance { .. })),
        "升级后旧实例不得继续提供服务"
    );
    assert!(matches!(
        host.call_add(ID, 1, 2),
        Err(HostError::StaleInstance { .. })
    ));
    assert!(host.is_loaded(ID), "旧实例仍在宿主里，但已不可用");

    // 重载：卸载旧实例并加载新包。
    let info = host.reload(&store, ID).unwrap();
    assert_eq!(info.version, "1.1.0");
    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);
}

/// 卸载（remove）插件后，已加载实例不得再提供服务。
#[test]
fn uninstalled_plugin_is_refused_immediately() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let mut host = host(HostConfig::default());

    host.load(&store, ID).unwrap();
    assert_eq!(host.call_add(ID, 20, 22).unwrap(), 42);

    store.remove(ID).unwrap();
    assert!(
        matches!(host.call_ping(ID), Err(HostError::NotLoaded { .. })),
        "卸载后不得继续调用已加载实例"
    );
}

/// 卸载必须调用 guest 的 `shutdown`，并把结果记入审计。
#[test]
fn unload_calls_guest_shutdown_and_reclaims_the_instance() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST);
    let services = std::sync::Arc::new(AuditServices::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();
    host.unload(ID).unwrap();
    assert!(!host.is_loaded(ID));

    let events = services.unload_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, "ok");
    assert!(
        events[0].detail.contains("guest shutdown completed"),
        "卸载必须调用 guest shutdown: {:?}",
        events[0]
    );
}

/// 停用后只回收资源，不再执行旧 guest 的 shutdown。
#[test]
fn disabled_guest_is_reclaimed_without_a_shutdown_call() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST_SHUTDOWN_TRAP);
    let services = std::sync::Arc::new(AuditServices::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();
    host.load(&store, ID).unwrap();
    store.disable(ID).unwrap();
    host.unload(ID).unwrap();
    assert!(!host.is_loaded(ID));
    assert_eq!(services.unload_events()[0].outcome, "skipped");
}

/// 仍获授权的 guest 可以接到 shutdown 通知；其失败不影响实例回收。
///
/// 否则一个不配合的 guest 就能把实例（及其 store）永远留在宿主里。
#[test]
fn unload_reclaims_the_instance_even_when_guest_shutdown_traps() {
    let temp = tempfile::tempdir().unwrap();
    let store = installed_store(temp.path(), GUEST_SHUTDOWN_TRAP);
    let services = std::sync::Arc::new(AuditServices::default());
    let mut host = WasmPluginHost::with_services(HostConfig::default(), services.clone()).unwrap();

    host.load(&store, ID).unwrap();
    host.unload(ID).unwrap();
    assert!(!host.is_loaded(ID), "实例必须被回收");

    let events = services.unload_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, "error");
    assert!(
        events[0].detail.contains("guest shutdown failed"),
        "guest shutdown 的失败必须可见: {:?}",
        events[0]
    );
}
