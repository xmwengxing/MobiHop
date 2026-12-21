//! Wasmtime-backed implementation. Compiled only with `plugin-wasm`.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use mhop_plugin::manifest::Runtime;
use mhop_plugin::package;
use mhop_plugin::{PluginIdentity, PluginState, PluginStore};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::{
    EventDeliveryFailure, EventDispatchReport, HostAuditEvent, HostConfig, HostError, HostPolicy,
    HostServices, LoadedPluginInfo, UnavailableHostServices,
};

const EPOCH_TICK_MS: u64 = 10;

mod current_api {
    wasmtime::component::bindgen!({
        path: "wit/plugin.wit",
        world: "plugin",
    });
}

mod agent_api {
    wasmtime::component::bindgen!({
        path: "wit/plugin.wit",
        world: "agent-plugin",
    });
}

/// E-4：向 mesh 贡献工具的组件契约。
mod tool_api {
    wasmtime::component::bindgen!({
        path: "wit/plugin.wit",
        world: "tool-plugin",
    });
}

mod legacy_api {
    wasmtime::component::bindgen!({
        path: "wit/plugin-1.0.0.wit",
        world: "plugin",
    });
}

/// The WIT package version a component was built against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WitVersion {
    /// Current package `mhop:plugin@1.1.0`.
    Current,
    /// Previous package `mhop:plugin@1.0.0`, kept loadable for one release.
    Legacy,
}

impl WitVersion {
    fn as_str(self) -> &'static str {
        match self {
            Self::Current => "1.1.0",
            Self::Legacy => "1.0.0",
        }
    }
}

fn detect_wit_version(component: &Component, engine: &Engine) -> Result<WitVersion, HostError> {
    let mut current = false;
    let mut legacy = false;
    for (import, _) in component.component_type().imports(engine) {
        if import.contains("mhop:plugin/host@1.1.0") {
            current = true;
        } else if import.contains("mhop:plugin/host@1.0.0") {
            legacy = true;
        }
    }
    match (current, legacy) {
        (true, false) => Ok(WitVersion::Current),
        (false, true) => Ok(WitVersion::Legacy),
        (true, true) => Err(HostError::Instantiate {
            id: "<component>".into(),
            message: "component imports both WIT 1.0.0 and 1.1.0 host interfaces".into(),
        }),
        // 只导出、不 import Host Function 的组件无法从 imports 判版本；
        // 兼容测试夹具，按当前 linker 尝试（真正调用 Host API 的组件仍会带版本 import）。
        (false, false) => Ok(WitVersion::Current),
    }
}

struct StoreData {
    limits: StoreLimits,
    policy: HostPolicy,
    timed_out: bool,
    wasi: WasiCtx,
    table: ResourceTable,
}

impl WasiView for StoreData {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

enum PluginInstance {
    Current(current_api::Plugin),
    /// P2-1 ①: 1.1.0 component that additionally exports `agent-request`.
    CurrentAgent(agent_api::AgentPlugin),
    /// E-4: 1.1.0 component that exports `declare-tools` / `handle-call`.
    CurrentTool(tool_api::ToolPlugin),
    Legacy(legacy_api::Plugin),
}

impl PluginInstance {
    fn call_ping(&self, store: &mut Store<StoreData>) -> wasmtime::Result<()> {
        match self {
            Self::Current(plugin) => plugin.call_ping(store),
            Self::CurrentAgent(plugin) => plugin.call_ping(store),
            Self::CurrentTool(plugin) => plugin.call_ping(store),
            Self::Legacy(plugin) => plugin.call_ping(store),
        }
    }

    fn call_add(&self, store: &mut Store<StoreData>, a: i32, b: i32) -> wasmtime::Result<i32> {
        match self {
            Self::Current(plugin) => plugin.call_add(store, a, b),
            Self::CurrentAgent(plugin) => plugin.call_add(store, a, b),
            Self::CurrentTool(plugin) => plugin.call_add(store, a, b),
            Self::Legacy(plugin) => plugin.call_add(store, a, b),
        }
    }

    fn call_shutdown(&self, store: &mut Store<StoreData>) -> wasmtime::Result<()> {
        match self {
            Self::Current(plugin) => plugin.call_shutdown(store),
            Self::CurrentAgent(plugin) => plugin.call_shutdown(store),
            Self::CurrentTool(plugin) => plugin.call_shutdown(store),
            Self::Legacy(plugin) => plugin.call_shutdown(store),
        }
    }

    fn call_on_event(
        &self,
        store: &mut Store<StoreData>,
        topic: &str,
        payload: &str,
    ) -> wasmtime::Result<()> {
        match self {
            Self::Current(plugin) => plugin.call_on_event(store, topic, payload),
            Self::CurrentAgent(plugin) => plugin.call_on_event(store, topic, payload),
            Self::CurrentTool(plugin) => plugin.call_on_event(store, topic, payload),
            Self::Legacy(plugin) => plugin.call_on_event(store, topic, payload),
        }
    }

    fn call_agent_request(
        &self,
        store: &mut Store<StoreData>,
        method: &str,
        args_json: &str,
    ) -> wasmtime::Result<Option<Result<String, i32>>> {
        match self {
            Self::CurrentAgent(plugin) => plugin
                .call_agent_request(store, method, args_json)
                .map(Some),
            _ => Ok(None),
        }
    }

    /// E-4：声明组件提供的工具（只有 tool-plugin world 有该入口）。
    fn call_declare_tools(
        &self,
        store: &mut Store<StoreData>,
    ) -> wasmtime::Result<Option<Result<String, i32>>> {
        match self {
            Self::CurrentTool(plugin) => plugin.call_declare_tools(store).map(Some),
            _ => Ok(None),
        }
    }

    /// E-4：执行一次组件工具调用。
    fn call_handle_call(
        &self,
        store: &mut Store<StoreData>,
        name: &str,
        args_json: &str,
    ) -> wasmtime::Result<Option<Result<String, i32>>> {
        match self {
            Self::CurrentTool(plugin) => plugin.call_handle_call(store, name, args_json).map(Some),
            _ => Ok(None),
        }
    }
}

struct LoadedPlugin {
    /// 加载时的插件仓库；每次调用前用它复核授权，实现“撤销立即生效”。
    registry: PluginStore,
    store: Store<StoreData>,
    plugin: PluginInstance,
    /// 加载瞬间的包身份；升级（或换包）后用于识别“过期实例”。
    identity: PluginIdentity,
}

/// 独立线程推进 Wasmtime epoch；store 的 deadline 用 tick 数表达。
struct EpochTicker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engine: Engine) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let worker = stop.clone();
        let thread = thread::spawn(move || {
            while !worker.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(EPOCH_TICK_MS));
                if !worker.load(Ordering::Relaxed) {
                    engine.increment_epoch();
                }
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl current_api::mhop::plugin::host::Host for StoreData {
    fn log(&mut self, level: String, message: String) {
        self.policy.log(&level, &message);
    }

    fn get_time(&mut self) -> u64 {
        self.policy.now_ms()
    }

    fn register_udp_hook(&mut self, port: u16) -> i32 {
        self.policy.register_udp_hook(port)
    }

    fn update_node_meta(&mut self, key: String, value: String) -> i32 {
        self.policy.update_node_meta(&key, &value)
    }

    fn subscribe_event(&mut self, topic: String) -> i32 {
        self.policy.subscribe_event(&topic)
    }

    fn unsubscribe_event(&mut self, topic: String) -> i32 {
        self.policy.unsubscribe_event(&topic)
    }

    fn send_peer_packet(&mut self, peer_id: String, sub_type: u16, payload: Vec<u8>) -> i32 {
        self.policy.send_peer_packet(&peer_id, sub_type, &payload)
    }

    fn list_agent_tools(&mut self, agent_id: String) -> Result<String, i32> {
        self.policy.list_agent_tools(&agent_id)
    }

    fn read_workspace_file(&mut self, path: String) -> Result<Vec<u8>, i32> {
        self.policy.read_workspace_file(&path)
    }

    fn write_workspace_file(&mut self, path: String, data: Vec<u8>) -> i32 {
        self.policy.write_workspace_file(&path, &data)
    }

    fn git_status(&mut self, repo_path: String) -> Result<String, i32> {
        self.policy.git_status(&repo_path)
    }

    fn host_sessions(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_sessions(&method, &args_json)
    }

    fn host_terminal(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_terminal(&method, &args_json)
    }

    fn host_webproxy(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_webproxy(&method, &args_json)
    }

    fn http_request(&mut self, request_json: String) -> Result<String, i32> {
        self.policy.http_request(&request_json)
    }
}

impl agent_api::mhop::plugin::host::Host for StoreData {
    fn log(&mut self, level: String, message: String) {
        self.policy.log(&level, &message);
    }

    fn get_time(&mut self) -> u64 {
        self.policy.now_ms()
    }

    fn register_udp_hook(&mut self, port: u16) -> i32 {
        self.policy.register_udp_hook(port)
    }

    fn update_node_meta(&mut self, key: String, value: String) -> i32 {
        self.policy.update_node_meta(&key, &value)
    }

    fn subscribe_event(&mut self, topic: String) -> i32 {
        self.policy.subscribe_event(&topic)
    }

    fn unsubscribe_event(&mut self, topic: String) -> i32 {
        self.policy.unsubscribe_event(&topic)
    }

    fn send_peer_packet(&mut self, peer_id: String, sub_type: u16, payload: Vec<u8>) -> i32 {
        self.policy.send_peer_packet(&peer_id, sub_type, &payload)
    }

    fn list_agent_tools(&mut self, agent_id: String) -> Result<String, i32> {
        self.policy.list_agent_tools(&agent_id)
    }

    fn read_workspace_file(&mut self, path: String) -> Result<Vec<u8>, i32> {
        self.policy.read_workspace_file(&path)
    }

    fn write_workspace_file(&mut self, path: String, data: Vec<u8>) -> i32 {
        self.policy.write_workspace_file(&path, &data)
    }

    fn git_status(&mut self, repo_path: String) -> Result<String, i32> {
        self.policy.git_status(&repo_path)
    }

    fn host_sessions(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_sessions(&method, &args_json)
    }

    fn host_terminal(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_terminal(&method, &args_json)
    }

    fn host_webproxy(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_webproxy(&method, &args_json)
    }

    fn http_request(&mut self, request_json: String) -> Result<String, i32> {
        self.policy.http_request(&request_json)
    }
}

impl tool_api::mhop::plugin::host::Host for StoreData {
    fn log(&mut self, level: String, message: String) {
        self.policy.log(&level, &message);
    }

    fn get_time(&mut self) -> u64 {
        self.policy.now_ms()
    }

    fn register_udp_hook(&mut self, port: u16) -> i32 {
        self.policy.register_udp_hook(port)
    }

    fn update_node_meta(&mut self, key: String, value: String) -> i32 {
        self.policy.update_node_meta(&key, &value)
    }

    fn subscribe_event(&mut self, topic: String) -> i32 {
        self.policy.subscribe_event(&topic)
    }

    fn unsubscribe_event(&mut self, topic: String) -> i32 {
        self.policy.unsubscribe_event(&topic)
    }

    fn send_peer_packet(&mut self, peer_id: String, sub_type: u16, payload: Vec<u8>) -> i32 {
        self.policy.send_peer_packet(&peer_id, sub_type, &payload)
    }

    fn list_agent_tools(&mut self, agent_id: String) -> Result<String, i32> {
        self.policy.list_agent_tools(&agent_id)
    }

    fn read_workspace_file(&mut self, path: String) -> Result<Vec<u8>, i32> {
        self.policy.read_workspace_file(&path)
    }

    fn write_workspace_file(&mut self, path: String, data: Vec<u8>) -> i32 {
        self.policy.write_workspace_file(&path, &data)
    }

    fn git_status(&mut self, repo_path: String) -> Result<String, i32> {
        self.policy.git_status(&repo_path)
    }

    fn host_sessions(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_sessions(&method, &args_json)
    }

    fn host_terminal(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_terminal(&method, &args_json)
    }

    fn host_webproxy(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_webproxy(&method, &args_json)
    }

    fn http_request(&mut self, request_json: String) -> Result<String, i32> {
        self.policy.http_request(&request_json)
    }
}

impl legacy_api::mhop::plugin::host::Host for StoreData {
    fn log(&mut self, level: String, message: String) {
        self.policy.log(&level, &message);
    }

    fn get_time(&mut self) -> u64 {
        self.policy.now_ms()
    }

    fn register_udp_hook(&mut self, port: u16) -> i32 {
        self.policy.register_udp_hook(port)
    }

    fn update_node_meta(&mut self, key: String, value: String) -> i32 {
        self.policy.update_node_meta(&key, &value)
    }

    fn subscribe_event(&mut self, topic: String) -> i32 {
        self.policy.subscribe_event(&topic)
    }

    fn unsubscribe_event(&mut self, topic: String) -> i32 {
        self.policy.unsubscribe_event(&topic)
    }

    fn send_peer_packet(&mut self, peer_id: String, sub_type: u16, payload: Vec<u8>) -> i32 {
        self.policy.send_peer_packet(&peer_id, sub_type, &payload)
    }

    fn list_agent_tools(&mut self, agent_id: String) -> Result<String, i32> {
        self.policy.list_agent_tools(&agent_id)
    }

    fn read_workspace_file(&mut self, path: String) -> Result<Vec<u8>, i32> {
        self.policy.read_workspace_file(&path)
    }

    fn write_workspace_file(&mut self, path: String, data: Vec<u8>) -> i32 {
        self.policy.write_workspace_file(&path, &data)
    }

    fn git_status(&mut self, repo_path: String) -> Result<String, i32> {
        self.policy.git_status(&repo_path)
    }

    fn host_sessions(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_sessions(&method, &args_json)
    }

    fn host_terminal(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_terminal(&method, &args_json)
    }

    fn host_webproxy(&mut self, method: String, args_json: String) -> Result<String, i32> {
        self.policy.host_webproxy(&method, &args_json)
    }
}

/// 单线程的 Wasm Component 插件宿主。
///
/// 每个插件有独立的 `Store`、内存上限和 fuel 预算；宿主在 `load` 时完成
/// 包完整性检查，在 `unload` 时调用 `shutdown` 并丢弃实例。
pub struct WasmPluginHost {
    engine: Engine,
    linker: Linker<StoreData>,
    config: HostConfig,
    services: Arc<dyn HostServices>,
    loaded: BTreeMap<String, LoadedPlugin>,
    _epoch: EpochTicker,
    deadline_ticks: u64,
}

impl WasmPluginHost {
    pub fn new(config: HostConfig) -> Result<Self, HostError> {
        Self::with_services(config, Arc::new(UnavailableHostServices))
    }

    /// 使用 Core 提供的受控后端创建宿主；未配置时使用默认拒绝后端。
    pub fn with_services(
        config: HostConfig,
        services: Arc<dyn HostServices>,
    ) -> Result<Self, HostError> {
        config.validate()?;
        let mut wasm_config = Config::new();
        wasm_config.wasm_component_model(true);
        wasm_config.consume_fuel(true);
        wasm_config.epoch_interruption(true);
        let engine = Engine::new(&wasm_config).map_err(|e| HostError::Instantiate {
            id: "<engine>".into(),
            message: e.to_string(),
        })?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker).map_err(|e| HostError::Instantiate {
            id: "<wasi-linker>".into(),
            message: e.to_string(),
        })?;
        // Both current worlds import the same `host` interface. Registering it
        // once through the richer world keeps existing 1.1.0 components loadable.
        agent_api::AgentPlugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |data| data).map_err(
            |e| HostError::Instantiate {
                id: "<linker>".into(),
                message: e.to_string(),
            },
        )?;
        legacy_api::Plugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |data| data).map_err(
            |e| HostError::Instantiate {
                id: "<linker>".into(),
                message: e.to_string(),
            },
        )?;
        // E-4：tool-plugin world 导入**同一个** `host` 接口（mhop:plugin/host@1.1.0），
        // 上面 `AgentPlugin::add_to_linker` 已经注册过；再注册一次会让 linker 报
        // 「map entry `log` defined twice」，因此这里**不**重复注册，直接复用。
        let deadline_ticks = config.call_timeout_ms.div_ceil(EPOCH_TICK_MS).max(1);
        let epoch = EpochTicker::start(engine.clone());
        Ok(Self {
            engine,
            linker,
            config,
            services,
            loaded: BTreeMap::new(),
            _epoch: epoch,
            deadline_ticks,
        })
    }

    /// 从已安装仓库加载一个 `enabled` 的 Wasm Component。
    ///
    /// 加载前重新校验状态、权限、runtime、包哈希和入口路径；任何一项不满足
    /// 都拒绝加载，不把“安装过”当作“可以执行”。
    pub fn load(&mut self, store: &PluginStore, id: &str) -> Result<LoadedPluginInfo, HostError> {
        if self.loaded.contains_key(id) {
            return Err(HostError::AlreadyLoaded { id: id.into() });
        }

        let installed = store
            .get(id)?
            .ok_or_else(|| HostError::Store(mhop_plugin::PluginError::NotFound(id.into())))?;
        if installed.state != PluginState::Enabled {
            return Err(HostError::NotEnabled {
                id: id.into(),
                state: installed.state.as_str(),
            });
        }
        if installed.manifest.runtime != Runtime::WasmComponent {
            return Err(HostError::UnsupportedRuntime { id: id.into() });
        }
        if !installed.granted.covers(&installed.manifest.permissions) {
            return Err(HostError::PermissionsNotGranted { id: id.into() });
        }

        let manifest = &installed.manifest;
        store.check_dependencies(manifest)?;
        let entrypoint = manifest
            .entrypoint
            .as_deref()
            .ok_or_else(|| HostError::Integrity {
                id: id.into(),
                message: "wasm-component plugin has no entrypoint".into(),
            })?;

        let raw_package_root = store
            .packages_dir()
            .join(&manifest.id)
            .join(&manifest.version);
        let packages_root = fs::canonicalize(store.packages_dir()).map_err(|e| io_error(id, e))?;
        let package_root = fs::canonicalize(&raw_package_root).map_err(|e| io_error(id, e))?;
        if !package_root.starts_with(&packages_root) {
            return Err(HostError::Integrity {
                id: id.into(),
                message: "package directory escapes the plugin store".into(),
            });
        }
        let actual_hash = package::package_hash(&package_root)?;
        package::verify_manifest_hash(manifest, &actual_hash)?;
        if installed.package_hash.is_empty() {
            return Err(HostError::Integrity {
                id: id.into(),
                message: "installed package has no recorded hash".into(),
            });
        }
        if installed.package_hash != actual_hash {
            return Err(HostError::Integrity {
                id: id.into(),
                message: "package hash changed since install".into(),
            });
        }

        let component_path = safe_entrypoint(&package_root, entrypoint, id)?;
        let size = fs::metadata(&component_path)
            .map_err(|e| io_error(id, e))?
            .len();
        if size > self.config.max_component_bytes {
            return Err(HostError::ComponentTooLarge {
                id: id.into(),
                size,
                limit: self.config.max_component_bytes,
            });
        }
        let bytes = fs::read(&component_path).map_err(|e| io_error(id, e))?;
        let component = Component::new(&self.engine, &bytes).map_err(|e| HostError::Compile {
            id: id.into(),
            message: e.to_string(),
        })?;

        let policy = HostPolicy::new(
            manifest.id.clone(),
            installed.granted.clone(),
            self.services.clone(),
        );
        let wit_version = detect_wit_version(&component, &self.engine)?;
        let exports_agent_request = component
            .component_type()
            .exports(&self.engine)
            .any(|(name, _)| name == "agent-request");
        // E-4：导出 declare-tools 的组件按 tool-plugin world 实例化。
        let exports_tools = component
            .component_type()
            .exports(&self.engine)
            .any(|(name, _)| name == "declare-tools");
        let mut wasm_store = self.new_store(id, policy)?;
        let plugin = match wit_version {
            WitVersion::Current if exports_tools => {
                tool_api::ToolPlugin::instantiate(&mut wasm_store, &component, &self.linker)
                    .map(PluginInstance::CurrentTool)
                    .map_err(|e| {
                        instantiate_error(
                            id,
                            e,
                            self.config.call_timeout_ms,
                            wasm_store.data().timed_out,
                        )
                    })?
            }
            WitVersion::Current if exports_agent_request => {
                agent_api::AgentPlugin::instantiate(&mut wasm_store, &component, &self.linker)
                    .map(PluginInstance::CurrentAgent)
                    .map_err(|e| {
                        instantiate_error(
                            id,
                            e,
                            self.config.call_timeout_ms,
                            wasm_store.data().timed_out,
                        )
                    })?
            }
            WitVersion::Current => {
                current_api::Plugin::instantiate(&mut wasm_store, &component, &self.linker)
                    .map(PluginInstance::Current)
                    .map_err(|e| {
                        instantiate_error(
                            id,
                            e,
                            self.config.call_timeout_ms,
                            wasm_store.data().timed_out,
                        )
                    })?
            }
            WitVersion::Legacy => {
                legacy_api::Plugin::instantiate(&mut wasm_store, &component, &self.linker)
                    .map(PluginInstance::Legacy)
                    .map_err(|e| {
                        instantiate_error(
                            id,
                            e,
                            self.config.call_timeout_ms,
                            wasm_store.data().timed_out,
                        )
                    })?
            }
        };
        // 自动订阅放在实例化成功之后：订阅会向事件后端登记 topic→插件的绑定，
        // 若先订阅再因组件编译/实例化失败返回错误，后端就会留下一个没有对应
        // 实例的订阅。实例化后、入表前订阅，语义不变且不存在半成品状态。
        if self.config.auto_subscribe_events {
            for topic in &manifest.permissions.events_subscribe {
                let status = wasm_store.data().policy.subscribe_event(topic);
                if status != crate::HOST_STATUS_OK {
                    return Err(HostError::Call {
                        id: id.into(),
                        message: format!("auto-subscribe {topic:?} failed with status {status}"),
                    });
                }
            }
        }
        let info = LoadedPluginInfo {
            id: manifest.id.clone(),
            version: manifest.version.clone(),
            component_bytes: bytes.len(),
        };
        self.loaded.insert(
            id.to_string(),
            LoadedPlugin {
                registry: store.clone(),
                store: wasm_store,
                plugin,
                identity: PluginIdentity::of(&installed),
            },
        );
        self.audit(
            &manifest.id,
            "load",
            "ok",
            &format!(
                "{} bytes, WIT {}",
                info.component_bytes,
                wit_version.as_str()
            ),
        );
        Ok(info)
    }

    /// 卸载插件：先调用 guest 的 `shutdown`，无论成功与否都移除实例。
    ///
    /// 插件不能在 `shutdown` 中阻塞宿主；fuel 已重置，但仍建议宿主在更外层
    /// 用线程/进程级 watchdog 兜底墙钟超时。
    ///
    /// **回收语义**：实例本身（store / guest 状态）一定会被释放；guest 的
    /// `shutdown` 只是一次通知，它失败（trap/超时）只记入审计，不阻止实例
    /// 被丢弃——否则一个不配合的 guest 就能把实例永远留在宿主里。
    pub fn unload(&mut self, id: &str) -> Result<(), HostError> {
        let mut loaded = self
            .loaded
            .remove(id)
            .ok_or_else(|| HostError::NotLoaded { id: id.into() })?;
        // 卸载总是归还实例，但撤销、卸载或升级后的旧包不能再执行 guest 回调。
        if let Err(error) = Self::revalidate(id, &mut loaded) {
            self.audit(
                id,
                "unload",
                "skipped",
                &format!("guest shutdown not authorized: {error}"),
            );
            return Ok(());
        }
        arm_store(&mut loaded.store, self.deadline_ticks);
        if let Err(error) = loaded.store.set_fuel(self.config.fuel_per_call) {
            self.audit(
                id,
                "unload",
                "error",
                &format!("could not arm shutdown fuel: {error}"),
            );
            return Ok(());
        }
        let shutdown = loaded.plugin.call_shutdown(&mut loaded.store);
        match &shutdown {
            Ok(()) => self.audit(id, "unload", "ok", "guest shutdown completed"),
            Err(error) => {
                let timed_out = loaded.store.data().timed_out;
                let message = if timed_out {
                    format!(
                        "guest shutdown exceeded wall-clock budget ({}ms): {error}",
                        self.config.call_timeout_ms
                    )
                } else {
                    format!("guest shutdown failed: {error}")
                };
                self.audit(id, "unload", "error", &message);
            }
        }
        drop(loaded);
        Ok(())
    }

    /// 卸载并重新加载：用于插件升级后换上新版本的实例。
    ///
    /// 旧实例在升级后就已经“过期”（包身份不一致），调用会被拒绝；重载是
    /// 宿主把旧实例换成新包实例的显式动作。
    pub fn reload(&mut self, store: &PluginStore, id: &str) -> Result<LoadedPluginInfo, HostError> {
        if self.loaded.contains_key(id) {
            self.unload(id)?;
        }
        self.load(store, id)
    }

    pub fn call_ping(&mut self, id: &str) -> Result<(), HostError> {
        let fuel = self.config.fuel_per_call;
        let timeout_ms = self.config.call_timeout_ms;
        // 用闭包包住整个调用：实例不存在 / 复核拒绝 / 武装失败都必须落到下面
        // 的审计分支。过去这些 `?` 直接在函数里提前返回，审计里看不到被拒绝的调用。
        let result = (|| -> Result<(), HostError> {
            let loaded = self
                .loaded
                .get_mut(id)
                .ok_or_else(|| HostError::NotLoaded { id: id.into() })?;
            Self::revalidate(id, loaded)?;
            arm_store(&mut loaded.store, self.deadline_ticks);
            loaded
                .store
                .set_fuel(fuel)
                .map_err(|e| call_error(id, e, timeout_ms, false))?;
            loaded
                .plugin
                .call_ping(&mut loaded.store)
                .map_err(|e| call_error(id, e, timeout_ms, loaded.store.data().timed_out))
        })();
        match &result {
            Ok(()) => self.audit(id, "call.ping", "ok", "completed"),
            Err(e) => self.audit(id, "call.ping", "error", &e.to_string()),
        }
        result
    }

    pub fn call_add(&mut self, id: &str, a: i32, b: i32) -> Result<i32, HostError> {
        let fuel = self.config.fuel_per_call;
        let timeout_ms = self.config.call_timeout_ms;
        let result = (|| -> Result<i32, HostError> {
            let loaded = self
                .loaded
                .get_mut(id)
                .ok_or_else(|| HostError::NotLoaded { id: id.into() })?;
            Self::revalidate(id, loaded)?;
            arm_store(&mut loaded.store, self.deadline_ticks);
            loaded
                .store
                .set_fuel(fuel)
                .map_err(|e| call_error(id, e, timeout_ms, false))?;
            loaded
                .plugin
                .call_add(&mut loaded.store, a, b)
                .map_err(|e| call_error(id, e, timeout_ms, loaded.store.data().timed_out))
        })();
        match &result {
            Ok(value) => self.audit(id, "call.add", "ok", &format!("result={value}")),
            Err(e) => self.audit(id, "call.add", "error", &e.to_string()),
        }
        result
    }

    /// P2-1 ①：调用组件的 agent-request 业务入口。
    ///
    /// 只有声明了 agent-plugin world（导出 agent-request）的组件才有该入口；
    /// 旧 1.1.0 组件返回明确的调用错误，不会被当成成功或静默忽略。
    pub fn call_agent_request(
        &mut self,
        id: &str,
        method: &str,
        args_json: &str,
    ) -> Result<String, HostError> {
        let fuel = self.config.fuel_per_call;
        let timeout_ms = self.config.call_timeout_ms;
        let result = (|| -> Result<String, HostError> {
            let loaded = self
                .loaded
                .get_mut(id)
                .ok_or_else(|| HostError::NotLoaded { id: id.into() })?;
            Self::revalidate(id, loaded)?;
            arm_store(&mut loaded.store, self.deadline_ticks);
            loaded
                .store
                .set_fuel(fuel)
                .map_err(|e| call_error(id, e, timeout_ms, false))?;
            match loaded
                .plugin
                .call_agent_request(&mut loaded.store, method, args_json)
                .map_err(|e| call_error(id, e, timeout_ms, loaded.store.data().timed_out))?
            {
                Some(Ok(value)) => Ok(value),
                Some(Err(status)) => Err(HostError::Call {
                    id: id.into(),
                    message: format!("agent-request {method:?} failed with status {status}"),
                }),
                None => Err(HostError::Call {
                    id: id.into(),
                    message: "component does not export agent-request".into(),
                }),
            }
        })();
        match &result {
            Ok(value) => self.audit(
                id,
                "call.agent-request",
                "ok",
                &format!("{method} result={} bytes", value.len()),
            ),
            Err(error) => self.audit(id, "call.agent-request", "error", &error.to_string()),
        }
        result
    }

    /// E-4：读取组件声明的工具（原始 JSON 文本；由调用方解析与校验）。
    ///
    /// 只有导出 `declare-tools` 的组件有该入口；其他组件返回明确错误。
    pub fn list_plugin_tools(&mut self, id: &str) -> Result<String, HostError> {
        let fuel = self.config.fuel_per_call;
        let timeout_ms = self.config.call_timeout_ms;
        let result = (|| -> Result<String, HostError> {
            let loaded = self
                .loaded
                .get_mut(id)
                .ok_or_else(|| HostError::NotLoaded { id: id.into() })?;
            Self::revalidate(id, loaded)?;
            arm_store(&mut loaded.store, self.deadline_ticks);
            loaded
                .store
                .set_fuel(fuel)
                .map_err(|e| call_error(id, e, timeout_ms, false))?;
            match loaded
                .plugin
                .call_declare_tools(&mut loaded.store)
                .map_err(|e| call_error(id, e, timeout_ms, loaded.store.data().timed_out))?
            {
                Some(Ok(value)) => Ok(value),
                Some(Err(status)) => Err(HostError::Call {
                    id: id.into(),
                    message: format!("declare-tools failed with status {status}"),
                }),
                None => Err(HostError::Call {
                    id: id.into(),
                    message: "component does not export declare-tools".into(),
                }),
            }
        })();
        match &result {
            Ok(value) => self.audit(
                id,
                "call.declare-tools",
                "ok",
                &format!("{} bytes", value.len()),
            ),
            Err(error) => self.audit(id, "call.declare-tools", "error", &error.to_string()),
        }
        result
    }

    /// E-4：执行一次组件工具调用（`args_json` 是 JSON 对象文本）。
    pub fn call_plugin_tool(
        &mut self,
        id: &str,
        name: &str,
        args_json: &str,
    ) -> Result<String, HostError> {
        let fuel = self.config.fuel_per_call;
        let timeout_ms = self.config.call_timeout_ms;
        let result = (|| -> Result<String, HostError> {
            let loaded = self
                .loaded
                .get_mut(id)
                .ok_or_else(|| HostError::NotLoaded { id: id.into() })?;
            Self::revalidate(id, loaded)?;
            arm_store(&mut loaded.store, self.deadline_ticks);
            loaded
                .store
                .set_fuel(fuel)
                .map_err(|e| call_error(id, e, timeout_ms, false))?;
            match loaded
                .plugin
                .call_handle_call(&mut loaded.store, name, args_json)
                .map_err(|e| call_error(id, e, timeout_ms, loaded.store.data().timed_out))?
            {
                Some(Ok(value)) => Ok(value),
                Some(Err(status)) => Err(HostError::Call {
                    id: id.into(),
                    message: format!("handle-call {name:?} failed with status {status}"),
                }),
                None => Err(HostError::Call {
                    id: id.into(),
                    message: "component does not export handle-call".into(),
                }),
            }
        })();
        match &result {
            Ok(value) => self.audit(
                id,
                "call.handle-call",
                "ok",
                &format!("{name} result={} bytes", value.len()),
            ),
            Err(error) => self.audit(id, "call.handle-call", "error", &error.to_string()),
        }
        result
    }

    /// 广播一个事件给所有已订阅的已加载插件。
    ///
    /// 订阅权限在 `subscribe-event`（或 `auto_subscribe_events` 加载时）已检查；
    /// 这里只向 `HostPolicy` 记录了该 topic 的插件调用 `on-event`。单个插件
    /// trap/缺 fuel 会记入 failures，不会阻止其他插件收到事件。
    pub fn dispatch_event(
        &mut self,
        topic: &str,
        payload: &str,
    ) -> Result<EventDispatchReport, HostError> {
        self.dispatch_event_to(topic, payload, |_| true)
    }

    /// 只向 `audience` 允许的插件投递事件。
    ///
    /// Phase 7 的 `session.output` / `session.exit` 用它把事件限定给**会话归属插件**：
    /// 订阅了同一主题的其他插件不会收到别人会话的终端内容。订阅与 topic 白名单
    /// 仍然逐插件校验（`is_subscribed` + `allows_event`），`audience` 只在之上再收窄。
    pub fn dispatch_event_to<F>(
        &mut self,
        topic: &str,
        payload: &str,
        audience: F,
    ) -> Result<EventDispatchReport, HostError>
    where
        F: Fn(&str) -> bool,
    {
        if payload.len() > self.config.max_event_payload_bytes {
            let error = HostError::EventPayloadTooLarge {
                topic: topic.to_string(),
                size: payload.len(),
                limit: self.config.max_event_payload_bytes,
            };
            self.audit("<event-bus>", "dispatch", "rejected", &error.to_string());
            return Err(error);
        }
        let fuel = self.config.fuel_per_call;
        let mut report = EventDispatchReport::default();
        for (plugin_id, loaded) in self.loaded.iter_mut() {
            if !audience(plugin_id) {
                continue;
            }
            let policy = &loaded.store.data().policy;
            if !policy.is_subscribed(topic) || !policy.allows_event(topic) {
                continue;
            }
            // 撤销/停用后不再投递事件（授权复核）。
            if let Err(e) = Self::revalidate(plugin_id, loaded) {
                report.failures.push(EventDeliveryFailure {
                    plugin_id: plugin_id.clone(),
                    message: e.to_string(),
                });
                continue;
            }
            // 不能用 `epoch_deadline_trap()`：它会覆盖掉 `new_store` 安装的自定义
            // epoch 回调（超时标记 `timed_out`），导致后续调用的超时分类永久失真。
            // `arm_store` 只重置超时标记并重新设定 deadline，保留自定义回调。
            arm_store(&mut loaded.store, self.deadline_ticks);
            if let Err(e) = loaded.store.set_fuel(fuel) {
                report.failures.push(EventDeliveryFailure {
                    plugin_id: plugin_id.clone(),
                    message: e.to_string(),
                });
                continue;
            }
            match loaded
                .plugin
                .call_on_event(&mut loaded.store, topic, payload)
            {
                Ok(()) => report.delivered += 1,
                Err(e) => {
                    // 超时由宿主自己的 epoch 回调标记（`timed_out`）；直接透传
                    // wasmtime 的 trap 文本会丢掉“墙钟超时”这个关键信息。
                    let message = if loaded.store.data().timed_out {
                        format!(
                            "plugin call exceeded wall-clock budget ({}ms): {e}",
                            self.config.call_timeout_ms
                        )
                    } else {
                        e.to_string()
                    };
                    report.failures.push(EventDeliveryFailure {
                        plugin_id: plugin_id.clone(),
                        message,
                    });
                }
            }
        }
        let outcome = if report.failures.is_empty() {
            "ok"
        } else {
            "partial"
        };
        self.audit(
            "<event-bus>",
            "dispatch",
            outcome,
            &format!(
                "topic={topic} delivered={} failed={}",
                report.delivered,
                report.failures.len()
            ),
        );
        Ok(report)
    }

    pub fn is_loaded(&self, id: &str) -> bool {
        self.loaded.contains_key(id)
    }

    pub fn loaded_ids(&self) -> Vec<String> {
        self.loaded.keys().cloned().collect()
    }

    /// 复核已加载插件的当前授权与**包身份**。
    ///
    /// 加载时快照的 `granted` 会随用户撤销/停用而过期；每次调用与每次事件
    /// 投递前都重新读取 Registry，状态不是 `Enabled` 或授权不再覆盖 Manifest
    /// 时直接拒绝，并同步收窄实例内的权限快照。
    ///
    /// 升级（或包被替换）后，旧实例虽然还在宿主里，但它加载的已经不是当前
    /// 安装的包：此时必须拒绝调用（同步拒绝），否则旧版本代码会带着旧的
    /// 授权继续对外服务。
    fn revalidate(id: &str, loaded: &mut LoadedPlugin) -> Result<(), HostError> {
        let installed = loaded
            .registry
            .get(id)?
            .ok_or_else(|| HostError::NotLoaded { id: id.into() })?;
        if installed.state != PluginState::Enabled {
            // 撤销后彻底清空实例内的权限快照，避免已加载实例继续使用旧授权。
            loaded
                .store
                .data_mut()
                .policy
                .replace_granted(mhop_plugin::Permissions::default());
            return Err(HostError::NotEnabled {
                id: id.into(),
                state: installed.state.as_str(),
            });
        }
        if !loaded.identity.matches(&installed) {
            loaded
                .store
                .data_mut()
                .policy
                .replace_granted(mhop_plugin::Permissions::default());
            return Err(HostError::StaleInstance {
                id: id.into(),
                loaded_version: loaded.identity.version.clone(),
                current_version: installed.manifest.version.clone(),
            });
        }
        if !installed.granted.covers(&installed.manifest.permissions) {
            loaded
                .store
                .data_mut()
                .policy
                .replace_granted(mhop_plugin::Permissions::default());
            return Err(HostError::PermissionsNotGranted { id: id.into() });
        }
        loaded
            .store
            .data_mut()
            .policy
            .replace_granted(installed.granted.clone());
        // 依赖失效（被卸载/撤销/版本变化）同样不得继续运行。
        loaded.registry.check_dependencies(&installed.manifest)?;
        Ok(())
    }

    fn new_store(&self, id: &str, policy: HostPolicy) -> Result<Store<StoreData>, HostError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.config.max_memory_bytes)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(
            &self.engine,
            StoreData {
                limits,
                policy,
                timed_out: false,
                wasi: WasiCtxBuilder::new().build(),
                table: ResourceTable::new(),
            },
        );
        store.limiter(|data| &mut data.limits);
        store.epoch_deadline_callback(|mut context| {
            context.data_mut().timed_out = true;
            Err(wasmtime::Error::msg(
                "plugin call exceeded wall-clock budget",
            ))
        });
        arm_store(&mut store, self.deadline_ticks);
        store
            .set_fuel(self.config.fuel_per_call)
            .map_err(|e| HostError::Instantiate {
                id: id.into(),
                message: format!("set fuel: {e}"),
            })?;
        Ok(store)
    }

    fn audit(&self, plugin_id: &str, action: &str, outcome: &str, detail: &str) {
        let detail: String = detail.chars().take(256).collect();
        self.services.audit(&HostAuditEvent {
            plugin_id: plugin_id.to_string(),
            action: action.to_string(),
            outcome: outcome.to_string(),
            detail,
            session_id: None,
            at_ms: self.services.now_ms(),
        });
    }
}

fn arm_store(store: &mut Store<StoreData>, deadline_ticks: u64) {
    store.data_mut().timed_out = false;
    store.set_epoch_deadline(deadline_ticks);
}

fn safe_entrypoint(
    package_root: &std::path::Path,
    entrypoint: &str,
    id: &str,
) -> Result<PathBuf, HostError> {
    let canonical_root = fs::canonicalize(package_root).map_err(|e| io_error(id, e))?;
    let candidate = canonical_root.join(entrypoint);
    let canonical = fs::canonicalize(&candidate).map_err(|e| io_error(id, e))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(HostError::Integrity {
            id: id.into(),
            message: "entrypoint escapes the package directory".into(),
        });
    }
    Ok(canonical)
}

fn io_error(id: &str, error: std::io::Error) -> HostError {
    HostError::Io {
        id: id.into(),
        message: error.to_string(),
    }
}

fn is_timeout(message: &str) -> bool {
    message.contains("epoch") || message.contains("deadline") || message.contains("interrupt")
}

fn call_error(id: &str, error: impl Display, timeout_ms: u64, timed_out: bool) -> HostError {
    let message = error.to_string();
    if timed_out || is_timeout(&message) {
        HostError::Timeout {
            id: id.into(),
            timeout_ms,
        }
    } else {
        HostError::Call {
            id: id.into(),
            message,
        }
    }
}

fn instantiate_error(id: &str, error: impl Display, timeout_ms: u64, timed_out: bool) -> HostError {
    let message = error.to_string();
    if timed_out || is_timeout(&message) {
        HostError::Timeout {
            id: id.into(),
            timeout_ms,
        }
    } else {
        HostError::Instantiate {
            id: id.into(),
            message,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HOST_STATUS_DENIED, HOST_STATUS_OK};
    use mhop_plugin::Permissions;

    struct AllowServices;

    impl HostServices for AllowServices {
        fn log(&self, _level: &str, _message: &str) {}

        fn register_udp_hook(&self, _plugin_id: &str, _port: u16) -> Result<(), String> {
            Ok(())
        }

        fn update_node_meta(
            &self,
            _plugin_id: &str,
            _key: &str,
            _value: &str,
        ) -> Result<(), String> {
            Ok(())
        }
    }

    fn store_data(permissions: Permissions) -> StoreData {
        StoreData {
            limits: StoreLimitsBuilder::new().build(),
            policy: HostPolicy::new(
                "com.example.host-test",
                permissions,
                Arc::new(AllowServices),
            ),
            timed_out: false,
            wasi: WasiCtxBuilder::new().build(),
            table: ResourceTable::new(),
        }
    }

    #[test]
    fn generated_host_bridge_enforces_policy() {
        let mut data = store_data(Permissions::default());
        assert_eq!(
            <StoreData as current_api::mhop::plugin::host::Host>::register_udp_hook(
                &mut data, 25565
            ),
            HOST_STATUS_DENIED
        );
        assert_eq!(
            <StoreData as current_api::mhop::plugin::host::Host>::update_node_meta(
                &mut data,
                "region".into(),
                "eu".into()
            ),
            HOST_STATUS_DENIED
        );

        let permissions = Permissions {
            network_udp_hook_ports: vec![25565],
            ..Permissions::default()
        };
        let mut data = store_data(permissions);
        assert_eq!(
            <StoreData as current_api::mhop::plugin::host::Host>::register_udp_hook(
                &mut data, 25565
            ),
            HOST_STATUS_OK
        );
    }
}
#[cfg(test)]
mod wit_version_tests {
    use super::*;

    #[test]
    fn committed_examples_cover_current_and_previous_wit() {
        let mut config = Config::new();
        config.wasm_component_model(true);
        let engine = Engine::new(&config).unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (path, expected) in [
            ("examples/plugins/hello-ui/plugin.wasm", WitVersion::Current),
            (
                "examples/plugins/event-counter/plugin.wasm",
                WitVersion::Legacy,
            ),
        ] {
            let component = Component::from_file(&engine, root.join(path)).unwrap();
            assert_eq!(
                detect_wit_version(&component, &engine).unwrap(),
                expected,
                "{path}"
            );
        }
    }
}
