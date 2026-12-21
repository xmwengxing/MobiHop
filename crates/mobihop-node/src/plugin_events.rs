//! Core → 插件事件桥。
//!
//! Core 只在**真实状态跃迁**时调用本模块：链路表（Router）的 peer 上下线、
//! PathManager 的选路切换、节点内部服务的启停。事件负载固定为 JSON 字符串，
//! 主题保持 Host API 契约中的 `peer.up` / `peer.down` / `path.changed` /
//! `service.up` / `service.down`。
//!
//! 默认构建不依赖插件宿主；启用 `plugin-wasm` 后，[`automatic_sink`] 会打开
//! 数据目录下的 `PluginStore`，加载所有已启用且通过完整性/权限检查的插件，
//! 再把事件交给 `WasmPluginHost::dispatch_event`。宿主内部的订阅与权限过滤仍是
//! 唯一投递判据，Core 不直接调用 guest。

use std::collections::BTreeSet;
use std::sync::Arc;

use mobihop_proto::NodeId;

use crate::path::{PathId, SwitchRecord};

#[cfg(feature = "plugin-wasm")]
use mhop_plugin_host::HostServices;

/// 一个 Core 事件。字段保持稳定，供插件按 JSON 解析。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginEvent {
    PeerUp {
        peer_id: NodeId,
    },
    PeerDown {
        peer_id: NodeId,
    },
    PathChanged {
        peer_id: NodeId,
        from: Option<PathId>,
        to: PathId,
        reason: String,
    },
    ServiceUp {
        service_id: String,
        peer_id: NodeId,
    },
    ServiceDown {
        service_id: String,
        peer_id: NodeId,
    },
}

impl PluginEvent {
    /// Host API 事件主题。
    pub fn topic(&self) -> &'static str {
        match self {
            Self::PeerUp { .. } => "peer.up",
            Self::PeerDown { .. } => "peer.down",
            Self::PathChanged { .. } => "path.changed",
            Self::ServiceUp { .. } => "service.up",
            Self::ServiceDown { .. } => "service.down",
        }
    }

    /// 投递给 guest 的 JSON 负载。
    pub fn payload(&self) -> String {
        match self {
            Self::PeerUp { peer_id } | Self::PeerDown { peer_id } => {
                serde_json::json!({ "peer_id": peer_id.to_string() }).to_string()
            }
            Self::PathChanged {
                peer_id,
                from,
                to,
                reason,
            } => serde_json::json!({
                "peer_id": peer_id.to_string(),
                "from": from.map(path_label),
                "to": path_label(*to),
                "reason": reason,
            })
            .to_string(),
            Self::ServiceUp {
                service_id,
                peer_id,
            }
            | Self::ServiceDown {
                service_id,
                peer_id,
            } => serde_json::json!({
                "service_id": service_id,
                "peer_id": peer_id.to_string(),
            })
            .to_string(),
        }
    }
}

fn path_label(path: PathId) -> String {
    match path {
        PathId::Direct(id) => format!("direct:{id}"),
        PathId::Relay(id) => format!("relay:{id}"),
    }
}

/// Core 事件接收端。实现者负责把事件送到插件宿主；Core 不持有 guest 实例。
pub trait PluginEventSink: Send + Sync {
    fn dispatch(&self, event: &PluginEvent);

    /// 当前已加载实例的插件 id（Phase 2 健康查询；默认空，Wasm 宿主覆盖）。
    fn loaded_plugin_ids(&self) -> Vec<String> {
        Vec::new()
    }

    /// E-4：Wasm 宿主句柄（节点据此构造插件工具注册器；默认无）。
    #[cfg(all(feature = "agent", feature = "plugin-wasm"))]
    fn wasm_host(&self) -> Option<Arc<std::sync::Mutex<mhop_plugin_host::WasmPluginHost>>> {
        None
    }

    /// E-4：回填插件工具注册入口（桥接器就绪后由节点调用；默认无）。
    #[cfg(all(feature = "agent", feature = "plugin-wasm"))]
    fn set_tool_registrar(&self, _registrar: Arc<dyn PluginToolRegistrar>) {}
}

/// 记录当前已知链路，产出真实的上下线跃迁。
#[derive(Default)]
pub struct LinkEventTracker {
    known: BTreeSet<NodeId>,
}

impl LinkEventTracker {
    /// 用一次链路快照推进状态机；只有新增/消失的链路产生事件。
    pub fn observe(&mut self, current: impl IntoIterator<Item = NodeId>) -> Vec<PluginEvent> {
        let current: BTreeSet<NodeId> = current.into_iter().collect();
        let mut events = Vec::new();
        for peer_id in self.known.difference(&current) {
            events.push(PluginEvent::PeerDown { peer_id: *peer_id });
        }
        for peer_id in current.difference(&self.known) {
            events.push(PluginEvent::PeerUp { peer_id: *peer_id });
        }
        self.known = current;
        events
    }
}

/// 把 PathManager 的切换记录转换为 `path.changed`。
pub fn path_event(record: &SwitchRecord) -> Option<PluginEvent> {
    let to = record.to?;
    Some(PluginEvent::PathChanged {
        peer_id: record.dst,
        from: record.from,
        to,
        reason: record.reason.to_string(),
    })
}

/// 服务启停事件。
pub fn service_event(service_id: &str, peer_id: NodeId, up: bool) -> PluginEvent {
    if up {
        PluginEvent::ServiceUp {
            service_id: service_id.to_string(),
            peer_id,
        }
    } else {
        PluginEvent::ServiceDown {
            service_id: service_id.to_string(),
            peer_id,
        }
    }
}

/// 向可选的接收端投递事件；Core 事件循环从不因插件投递失败而中断。
pub fn dispatch(sink: &Option<Arc<dyn PluginEventSink>>, event: PluginEvent) {
    if let Some(sink) = sink {
        sink.dispatch(&event);
    }
}

/// Host 运行时句柄。
///
/// `agent` feature 关闭时退化为 `()`：只用于保持 [`automatic_sink`] 的调用形状一致，
/// 调用方不需要为最小构建写第二套分支。
pub type HostRuntimeSlot = HostRuntimeSlotInner;

#[cfg(feature = "agent")]
type HostRuntimeSlotInner = Arc<mobihop_host::HostRuntime>;
#[cfg(not(feature = "agent"))]
type HostRuntimeSlotInner = ();

/// 自动创建 Core 事件接收端。
///
/// 未启用 `plugin-wasm` 时返回 `None`，Core 保持零 Wasmtime 依赖。
#[cfg(feature = "plugin-wasm")]
pub fn automatic_sink(
    data_dir: &std::path::Path,
    host: Option<HostRuntimeSlot>,
    approval: Option<Arc<dyn mhop_plugin_host::HostOperationApproval>>,
    audit: Option<Arc<dyn mhop_plugin_host::HostAuditSink>>,
) -> Option<Arc<dyn PluginEventSink>> {
    // Phase 7：有 Host 运行时时，插件 Host Function（host-sessions / host-terminal /
    // host-webproxy）走真实会话/PTY/反代；没有时保持只读事件宿主，调用返回 backend error。
    let has_host = host.is_some();
    let bridge = host
        .and_then(mhop_plugin_host::MobiHopHostServices::from_current)
        .map(|services| {
            let services = match approval {
                Some(gate) => services.with_approval(gate),
                None => services,
            };
            let services = match audit {
                Some(sink) => services.with_audit_sink(sink),
                None => services,
            };
            Arc::new(services)
        });
    if has_host && bridge.is_none() {
        tracing::warn!("插件宿主不在 tokio 运行时内，Host Function 与会话事件不可用");
    }
    let services: Arc<dyn HostServices> = match &bridge {
        Some(bridge) => {
            let services: Arc<dyn HostServices> = bridge.clone();
            services
        }
        None => Arc::new(CoreHostServices),
    };
    let sink = automatic_sink_with_services(data_dir, services)?;
    // 会话事件出口要拿到宿主，所以只能在宿主建好后回填（两者存在构造循环）。
    // 用**弱引用**回填：桥只借用事件出口，不阻止节点释放 sink（无强引用环）。
    if let Some(bridge) = bridge {
        let events: Arc<dyn mhop_plugin_host::SessionEventSink> = sink.clone();
        bridge.set_weak_event_sink(Arc::downgrade(&events));
    }
    Some(sink)
}

#[cfg(feature = "plugin-wasm")]
struct CoreHostServices;

#[cfg(feature = "plugin-wasm")]
impl HostServices for CoreHostServices {
    fn log(&self, level: &str, message: &str) {
        match level {
            "error" => tracing::error!(target: "plugin", "{message}"),
            "warn" => tracing::warn!(target: "plugin", "{message}"),
            "debug" => tracing::debug!(target: "plugin", "{message}"),
            _ => tracing::info!(target: "plugin", "{message}"),
        }
    }

    fn register_udp_hook(&self, _plugin_id: &str, _port: u16) -> Result<(), String> {
        Err("UDP hook backend is not wired yet".into())
    }

    fn update_node_meta(&self, _plugin_id: &str, _key: &str, _value: &str) -> Result<(), String> {
        Err("node metadata backend is not wired yet".into())
    }

    fn subscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Ok(())
    }

    fn unsubscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
        Ok(())
    }

    /// ISS-P2-07（node 部分）：能力声明与宿主桥接层保持一致 —— 本后端只实现了
    /// log / 事件订阅 / audit；`register_udp_hook` / `update_node_meta` 未实现，
    /// 显式声明为 `Unsupported`，让 guest 拿到 `HOST_STATUS_UNSUPPORTED (-4)`，
    /// 而不是把「本平台未实现」报成 backend error（-2）或假成功。
    fn host_capability_support(
        &self,
        capability: mhop_plugin_host::HostCapability,
    ) -> mhop_plugin_host::HostCapabilitySupport {
        use mhop_plugin_host::{HostCapability, HostCapabilitySupport};
        match capability {
            HostCapability::RegisterUdpHook | HostCapability::UpdateNodeMeta => {
                HostCapabilitySupport::Unsupported
            }
            HostCapability::SubscribeEvent
            | HostCapability::UnsubscribeEvent
            | HostCapability::Log
            | HostCapability::GetTime => HostCapabilitySupport::Supported,
            _ => HostCapabilitySupport::Unsupported,
        }
    }

    fn audit(&self, event: &mhop_plugin_host::HostAuditEvent) {
        tracing::info!(
            target: "plugin-audit",
            plugin = %event.plugin_id,
            action = %event.action,
            outcome = %event.outcome,
            detail = %event.detail,
            at_ms = event.at_ms,
            "插件审计"
        );
    }
}

#[cfg(feature = "plugin-wasm")]
pub struct PluginHostEventSink {
    /// E-4：改成共享句柄 —— 工具调用处理器也要锁同一份宿主。
    host: Arc<std::sync::Mutex<mhop_plugin_host::WasmPluginHost>>,
    /// 已加载实例的**包身份**（加载时记录；registry 对账时对比是否升级）。
    /// 复用 [`mhop_plugin::PluginIdentity`]（id + version + package_hash），
    /// 与宿主/运行时的旧实例判定同一口径。
    loaded_identities:
        std::sync::Mutex<std::collections::HashMap<String, mhop_plugin::PluginIdentity>>,
    /// 事件宿主自己的仓库视图（registry 对账数据源）。
    store: mhop_plugin::PluginStore,
    /// E-4：插件工具注册入口（桥接器创建后由节点回填；未回填时只记日志）。
    tools: Arc<std::sync::Mutex<Option<Arc<dyn PluginToolRegistrar>>>>,
    /// E-4：已注册的插件工具（plugin → 工具名），卸载时据此回收。
    registered_tools: std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
}

/// E-4：插件声明的工具（宿主解析后的安全视图）。
#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
#[derive(Clone, Debug, PartialEq)]
pub struct DeclaredTool {
    pub name: String,
    pub description: String,
    pub permission: mobihop_proto::ToolPermission,
    pub input_schema: serde_json::Value,
}

/// E-4：把插件工具注册到本机 MCP 桥 + 签名描述符的入口。
///
/// 由节点在桥接器就绪后回填（桥接器创建晚于事件接收端，二者存在构造循环）。
#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
pub trait PluginToolRegistrar: Send + Sync {
    /// 注册某插件的工具（已由宿主校验过名称与描述）。
    fn register(&self, plugin_id: &str, tools: &[DeclaredTool]);
    /// 回收某插件的工具。
    fn unregister(&self, plugin_id: &str);
}

/// 一次 registry 对账的结果（诊断 / 测试用）。
#[cfg(feature = "plugin-wasm")]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RegistrySyncReport {
    /// 卸载的实例数（停用 / 删除 / 升级旧包）。
    pub unloaded: usize,
    /// 新加载 / 重载的实例数。
    pub loaded: usize,
    /// 对账失败的操作数（unload/load 报错；下轮重试）。
    pub failed: usize,
}

#[cfg(feature = "plugin-wasm")]
impl PluginHostEventSink {
    /// E-4：回填插件工具注册入口（节点在桥接器就绪后调用）。
    pub fn set_tool_registrar(&self, registrar: Arc<dyn PluginToolRegistrar>) {
        *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = Some(registrar);
    }

    /// E-4：读取并校验插件声明的工具。
    fn declared_tools(
        &self,
        host: &mut mhop_plugin_host::WasmPluginHost,
        id: &str,
    ) -> Vec<DeclaredTool> {
        let Ok(text) = host.list_plugin_tools(id) else {
            // 未导出 declare-tools 的组件返回错误：不是缺陷，静默跳过。
            return Vec::new();
        };
        let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(&text)
        else {
            tracing::warn!(plugin = %id, "declare-tools 返回的不是 JSON 数组");
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in items {
            let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            // 名称必须过 MCP 字符白名单（否则进不了聚合表，还可能造成路由歧义）。
            if mobihop_proto::agent::sanitize_component(name).is_none() {
                tracing::warn!(plugin = %id, tool = %name, "插件工具名非法，已忽略");
                continue;
            }
            let description = item
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("插件提供的工具")
                .to_string();
            let permission = match item.get("permission").and_then(|v| v.as_str()) {
                Some("read") => mobihop_proto::ToolPermission::Read,
                Some("write") => mobihop_proto::ToolPermission::Write,
                Some("dangerous") => mobihop_proto::ToolPermission::Dangerous,
                _ => mobihop_proto::ToolPermission::Execute,
            };
            let input_schema = item
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({ "type": "object" }));
            out.push(DeclaredTool {
                name: name.to_string(),
                description,
                permission,
                input_schema,
            });
        }
        out
    }

    /// E-4：把某插件的工具同步到桥接器（加载 / 升级后调用）。
    fn sync_plugin_tools(&self, host: &mut mhop_plugin_host::WasmPluginHost, id: &str) {
        let registrar = self.tools.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(registrar) = registrar else {
            return;
        };
        let declared = self.declared_tools(host, id);
        if declared.is_empty() {
            return;
        }
        let names: Vec<String> = declared.iter().map(|tool| tool.name.clone()).collect();
        registrar.register(id, &declared);
        tracing::info!(plugin = %id, tools = ?names, "插件工具已注册到 MCP 桥与能力宣告");
        self.registered_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), names);
    }

    /// E-4：回收某插件的工具（卸载 / 停用时调用）。
    fn drop_plugin_tools(&self, id: &str) {
        let registrar = self.tools.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let names = self
            .registered_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if names.is_some() {
            if let Some(registrar) = registrar {
                registrar.unregister(id);
            }
        }
    }

    /// 与插件 registry 对账（W1-B2 交接：节点域感知 registry 变化）。
    ///
    /// - registry 中已删除 / 停用的插件 ⇒ `unload`（释放实例、监听端口与子进程）;
    /// - 包内容变化（升级）⇒ 卸载旧实例后 `reload` 新包；
    /// - 新启用的插件 ⇒ `load`；已在运行且包未变化的插件不动（不重复加载）。
    ///
    /// 宿主本身已在每次调用 / 每次事件投递前复核授权（W1-B2），所以被停用插件
    /// 在对账前不会被再次调用；本方法负责**释放**它的实例与资源。
    pub fn sync_with_registry(&self) -> RegistrySyncReport {
        use std::collections::HashMap;
        let mut report = RegistrySyncReport::default();
        let installed = match self.store.list() {
            Ok(list) => list,
            Err(e) => {
                tracing::debug!(error = %e, "插件仓库不可读，本轮对账跳过");
                return report;
            }
        };
        // 只跟踪 Wasm 类别：事件宿主只承载 `wasm-component` 运行时；
        // declarative / native-companion / external-service 由各自运行时域负责。
        let enabled: HashMap<String, mhop_plugin::InstalledPlugin> = installed
            .into_iter()
            .filter(|(_, p)| {
                p.state == mhop_plugin::PluginState::Enabled
                    && p.manifest.runtime == mhop_plugin::Runtime::WasmComponent
            })
            .collect();
        let mut host = match self.host.lock() {
            Ok(host) => host,
            Err(poisoned) => poisoned.into_inner(),
        };
        // 1) 卸载：registry 已删除 / 停用，或包身份已变化（升级旧包必须释放）。
        let mut to_reload = Vec::new();
        for id in host.loaded_ids() {
            let current = enabled.get(&id).map(mhop_plugin::PluginIdentity::of);
            let stale = match &current {
                None => true,
                Some(identity) => {
                    let loaded = self
                        .loaded_identities
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&id)
                        .cloned();
                    loaded.as_ref() != Some(identity)
                }
            };
            if !stale {
                continue;
            }
            match host.unload(&id) {
                Ok(()) => {
                    self.loaded_identities
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                    self.drop_plugin_tools(&id);
                    report.unloaded += 1;
                    tracing::info!(plugin = %id, "插件已停用/升级：旧实例已卸载");
                    if current.is_some() {
                        to_reload.push(id);
                    }
                }
                Err(e) => {
                    report.failed += 1;
                    tracing::warn!(plugin = %id, error = %e, "插件实例卸载失败（下轮对账重试）");
                }
            }
        }
        // 2) 加载：新启用的插件 + 刚升级的插件。
        for id in to_reload.iter().cloned().chain(enabled.keys().cloned()) {
            if host.is_loaded(&id) {
                continue;
            }
            match host.load(&self.store, &id) {
                Ok(info) => {
                    let identity = enabled
                        .get(&id)
                        .map(mhop_plugin::PluginIdentity::of)
                        .expect("enabled map 内必有条目");
                    self.loaded_identities
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(id.clone(), identity);
                    report.loaded += 1;
                    tracing::info!(plugin = %info.id, version = %info.version, "插件已加载（registry 对账）");
                    // E-4：加载成功后同步它声明的工具。
                    self.sync_plugin_tools(&mut host, &id);
                }
                Err(e) => {
                    report.failed += 1;
                    tracing::warn!(plugin = %id, error = %e, "插件加载失败（下轮对账重试）");
                }
            }
        }
        report
    }
}

#[cfg(feature = "plugin-wasm")]
impl PluginEventSink for PluginHostEventSink {
    fn dispatch(&self, event: &PluginEvent) {
        let mut host = match self.host.lock() {
            Ok(host) => host,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Err(e) = host.dispatch_event(event.topic(), &event.payload()) {
            tracing::warn!(topic = event.topic(), error = %e, "插件事件投递失败");
        }
    }

    fn loaded_plugin_ids(&self) -> Vec<String> {
        self.loaded_identities
            .lock()
            .map(|ids| ids.keys().cloned().collect())
            .unwrap_or_default()
    }

    #[cfg(all(feature = "agent", feature = "plugin-wasm"))]
    fn wasm_host(&self) -> Option<Arc<std::sync::Mutex<mhop_plugin_host::WasmPluginHost>>> {
        Some(self.host.clone())
    }

    #[cfg(all(feature = "agent", feature = "plugin-wasm"))]
    fn set_tool_registrar(&self, registrar: Arc<dyn PluginToolRegistrar>) {
        self.set_tool_registrar(registrar);
    }
}

/// Phase 7：会话输出与退出的出口。
///
/// `audience` 限定为**会话归属插件**：同主题的其他订阅者收不到别人会话的终端内容。
#[cfg(feature = "plugin-wasm")]
impl mhop_plugin_host::SessionEventSink for PluginHostEventSink {
    fn publish(&self, plugin_id: &str, topic: &str, payload: &str) {
        let mut host = match self.host.lock() {
            Ok(host) => host,
            Err(poisoned) => poisoned.into_inner(),
        };
        match host.dispatch_event_to(topic, payload, |id| id == plugin_id) {
            Ok(report) => {
                for failure in report.failures {
                    tracing::warn!(
                        plugin = %failure.plugin_id,
                        topic,
                        error = %failure.message,
                        "会话事件投递失败"
                    );
                }
            }
            Err(e) => tracing::warn!(topic, error = %e, "会话事件投递失败"),
        }
    }
}

#[cfg(feature = "plugin-wasm")]
fn automatic_sink_with_services(
    data_dir: &std::path::Path,
    services: Arc<dyn HostServices>,
) -> Option<Arc<PluginHostEventSink>> {
    use mhop_plugin::{PluginState, PluginStore};
    use mhop_plugin_host::{HostConfig, WasmPluginHost};

    let store = PluginStore::new(data_dir);
    // Phase B-3：先做一次撤销收敛，避免把「可信公钥/包哈希已被撤销」的插件加载进来。
    if let Err(error) = mhop_plugin::PluginLifecycle::new(data_dir).enforce_revocations() {
        tracing::warn!(%error, "插件撤销收敛失败（下一轮对账重试）");
    }
    // 启动时 0 个插件也要创建接收端：否则首次安装的插件要等重启才能被加载。
    //（对账 tick 会在启动后的下一个周期把新启用的插件补进来。）
    let config = HostConfig {
        // Core 没有额外的插件生命周期入口；把 Manifest 已授权主题作为
        // 加载后的活动订阅，guest 仍可通过 unsubscribe-event 取消。
        auto_subscribe_events: true,
        ..HostConfig::default()
    };
    let mut host = match WasmPluginHost::with_services(config, services) {
        Ok(host) => host,
        Err(e) => {
            tracing::warn!(error = %e, "创建插件宿主失败，插件事件接收端不启用");
            return None;
        }
    };

    // 启动即加载已启用的插件；只跟踪 Wasm 类别（registry 对账同口径）。
    let mut loaded_identities = std::collections::HashMap::new();
    let installed = store.list().unwrap_or_default();
    for (id, plugin) in installed {
        if plugin.state != PluginState::Enabled
            || plugin.manifest.runtime != mhop_plugin::Runtime::WasmComponent
        {
            continue;
        }
        match host.load(&store, &id) {
            Ok(info) => {
                loaded_identities.insert(id.clone(), mhop_plugin::PluginIdentity::of(&plugin));
                tracing::info!(plugin = %info.id, version = %info.version, "插件已加载（事件投递）");
            }
            Err(e) => tracing::warn!(plugin = %id, error = %e, "插件加载失败，跳过"),
        }
    }
    let sink = Arc::new(PluginHostEventSink {
        host: Arc::new(std::sync::Mutex::new(host)),
        loaded_identities: std::sync::Mutex::new(loaded_identities),
        store: store.clone(),
        tools: Arc::new(std::sync::Mutex::new(None)),
        registered_tools: std::sync::Mutex::new(std::collections::HashMap::new()),
    });
    // E-4：启动即加载的插件也要同步工具（此时注册入口可能尚未回填，下一轮对账会补）。
    {
        let ids: Vec<String> = sink
            .loaded_identities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        let mut host = sink.host.lock().unwrap_or_else(|e| e.into_inner());
        for id in ids {
            sink.sync_plugin_tools(&mut host, &id);
        }
    }
    // W1-B2 交接：轻量 registry 监管 —— 每 10s 对账一次，停用/删除/升级的插件
    // 实例被释放，新启用的插件被加载；对账失败只记日志，下轮重试。
    // tick 只持 Weak：调用方（节点）释放接收端后 tick 自动退出，不阻止释放。
    tokio::spawn(registry_sync_loop(
        Arc::downgrade(&sink),
        std::time::Duration::from_secs(10),
    ));
    Some(sink)
}

#[cfg(feature = "plugin-wasm")]
async fn registry_sync_loop(
    sync_sink: std::sync::Weak<PluginHostEventSink>,
    interval: std::time::Duration,
) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // 跳过立即首触发
    loop {
        tick.tick().await;
        let Some(sink) = sync_sink.upgrade() else {
            tracing::debug!("事件接收端已释放，registry 对账 tick 退出");
            break;
        };
        let report = sink.sync_with_registry();
        drop(sink);
        if (report.unloaded, report.loaded, report.failed) != (0, 0, 0) {
            tracing::debug!(
                unloaded = report.unloaded,
                loaded = report.loaded,
                failed = report.failed,
                "插件 registry 对账完成"
            );
        }
    }
}

#[cfg(not(feature = "plugin-wasm"))]
pub fn automatic_sink(
    _data_dir: &std::path::Path,
    _host: Option<HostRuntimeSlot>,
) -> Option<Arc<dyn PluginEventSink>> {
    None
}

/// C-2：把插件的 Host 高危操作映射到统一审批运行时。
///
/// 插件运行在本机，主体记为 `plugin:<id>`，设备取承载它的节点 NodeId
/// （策略规则仍可用 `callerDevice: "*"` 匹配）；动作按 `admin` 处理，因此配置了
/// 策略时默认需要人工审批，`allowAdminWithoutApproval` 才能关闭该保护。
#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
pub struct PluginHostApproval {
    runtime: Arc<mobihop_agent::authorization::ApprovalRuntime>,
    node_id: NodeId,
}

#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
impl PluginHostApproval {
    pub fn new(
        runtime: Arc<mobihop_agent::authorization::ApprovalRuntime>,
        node_id: NodeId,
    ) -> Self {
        Self { runtime, node_id }
    }
}

/// C-1：插件 Host 操作写入与 Agent 调用同一份带哈希链的审计。
#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
pub struct PluginAuditSink {
    log: Arc<mobihop_agent::audit::AuditLog>,
    node_id: NodeId,
    seq: std::sync::atomic::AtomicU64,
}

#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
impl PluginAuditSink {
    pub fn new(log: Arc<mobihop_agent::audit::AuditLog>, node_id: NodeId) -> Self {
        Self {
            log,
            node_id,
            seq: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
impl mhop_plugin_host::HostAuditSink for PluginAuditSink {
    fn record(&self, event: &mhop_plugin_host::HostAuditEvent) {
        use std::sync::atomic::Ordering;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        self.log.record(mobihop_agent::audit::AuditEntry {
            at_ms: event.at_ms,
            caller_node_id: event.plugin_id.clone(),
            caller_alias: "plugin".into(),
            tool_name: event.action.clone(),
            args_summary: event.detail.clone(),
            outcome: event.outcome.clone(),
            call_id: Some(format!("plugin-{}-{seq}", event.at_ms)),
            session_id: event.session_id.clone(),
            principal: Some(mobihop_agent::identity::Principal::agent(
                &mobihop_agent::identity::AgentPrincipal::new(
                    format!("plugin:{}", event.plugin_id),
                    self.node_id,
                ),
            )),
            ..Default::default()
        });
    }
}

#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
impl mhop_plugin_host::HostOperationApproval for PluginHostApproval {
    fn authorize(
        &self,
        plugin_id: &str,
        operation: &str,
    ) -> mhop_plugin_host::HostApprovalDecision {
        use mobihop_agent::authorization::{AuthAction, AuthorizationContext, RuntimeDecision};
        use mobihop_agent::identity::{AgentPrincipal, ResourcePrincipal};

        let ctx = AuthorizationContext {
            caller: AgentPrincipal::new(format!("plugin:{plugin_id}"), self.node_id),
            target: ResourcePrincipal::new(operation, "host"),
            action: AuthAction::Admin,
            now_ms: mobihop_host::error::now_ms(),
            params: None,
        };
        match self.runtime.authorize_gated_operation(
            &ctx,
            "插件请求启动厂商进程 / 开启反向代理，需要在本机人工审批",
        ) {
            RuntimeDecision::Allow => mhop_plugin_host::HostApprovalDecision::Allow,
            RuntimeDecision::Deny { reason } => {
                mhop_plugin_host::HostApprovalDecision::Deny(reason)
            }
            RuntimeDecision::Pending { approval_id } => {
                mhop_plugin_host::HostApprovalDecision::Pending(approval_id)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "plugin-wasm")]
    #[derive(Default)]
    struct Recording {
        events: std::sync::Mutex<Vec<(String, String)>>,
    }

    #[cfg(feature = "plugin-wasm")]
    impl HostServices for Recording {
        fn log(&self, level: &str, message: &str) {
            self.events
                .lock()
                .unwrap()
                .push((level.to_string(), message.to_string()));
        }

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

        fn subscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
            Ok(())
        }

        fn unsubscribe_event(&self, _plugin_id: &str, _topic: &str) -> Result<(), String> {
            Ok(())
        }
    }

    fn nid(v: u8) -> NodeId {
        NodeId([v; 8])
    }

    #[test]
    fn link_tracker_emits_only_transitions() {
        let mut tracker = LinkEventTracker::default();
        assert_eq!(
            tracker.observe([nid(1), nid(2)]),
            [
                PluginEvent::PeerUp { peer_id: nid(1) },
                PluginEvent::PeerUp { peer_id: nid(2) }
            ]
        );
        // 同一快照不重复发事件。
        assert!(tracker.observe([nid(1), nid(2)]).is_empty());
        // 只发消失的那个。
        assert_eq!(
            tracker.observe([nid(1), nid(3)]),
            [
                PluginEvent::PeerDown { peer_id: nid(2) },
                PluginEvent::PeerUp { peer_id: nid(3) }
            ]
        );
    }

    #[test]
    fn event_topics_and_payloads_are_stable() {
        let event = PluginEvent::PeerUp { peer_id: nid(7) };
        assert_eq!(event.topic(), "peer.up");
        assert_eq!(event.payload(), r#"{"peer_id":"0707070707070707"}"#);

        let changed = PluginEvent::PathChanged {
            peer_id: nid(7),
            from: Some(PathId::Direct(nid(7))),
            to: PathId::Relay(nid(9)),
            reason: "中继故障".into(),
        };
        assert_eq!(changed.topic(), "path.changed");
        assert_eq!(
            changed.payload(),
            r#"{"from":"direct:0707070707070707","peer_id":"0707070707070707","reason":"中继故障","to":"relay:0909090909090909"}"#
        );

        let up = service_event("dns", nid(7), true);
        assert_eq!(up.topic(), "service.up");
        assert_eq!(
            up.payload(),
            r#"{"peer_id":"0707070707070707","service_id":"dns"}"#
        );
    }

    #[test]
    fn switch_record_conversion_keeps_paths_and_reason() {
        let record = SwitchRecord {
            at_ms: 1,
            dst: nid(1),
            from: Some(PathId::Direct(nid(1))),
            to: Some(PathId::Relay(nid(9))),
            reason: "中继故障",
        };
        assert_eq!(
            path_event(&record),
            Some(PluginEvent::PathChanged {
                peer_id: nid(1),
                from: Some(PathId::Direct(nid(1))),
                to: PathId::Relay(nid(9)),
                reason: "中继故障".into(),
            })
        );
    }

    #[test]
    fn switch_record_without_target_is_not_an_event() {
        let record = SwitchRecord {
            at_ms: 1,
            dst: nid(1),
            from: Some(PathId::Direct(nid(1))),
            to: None,
            reason: "removed",
        };
        assert!(path_event(&record).is_none());
    }

    #[cfg(feature = "plugin-wasm")]
    #[tokio::test]
    async fn automatic_sink_loads_plugin_from_disk_and_delivers_peer_path_events() {
        use std::fs;

        use mhop_plugin::PluginStore;

        const ID: &str = "com.example.auto-events";
        const MANIFEST: &str = r#"
manifest_version = 1
id = "com.example.auto-events"
name = "Auto Events"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"

[permissions]
events_subscribe = ["peer.up", "peer.down", "path.changed"]
"#;

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("mhop-plugin.toml"), MANIFEST).unwrap();
        fs::write(
            source.join("plugin.wasm"),
            wat::parse_str(include_str!("../tests/fixtures/guest-host-event-log.wat")).unwrap(),
        )
        .unwrap();

        let data = temp.path().join("data");
        let store = PluginStore::new(&data);
        store.install(&source).unwrap();
        store.enable(ID, true, &[], true).unwrap();

        let services = Arc::new(Recording::default());
        let sink = automatic_sink_with_services(&data, services.clone())
            .expect("enabled plugin should create an event sink");
        let peer = nid(1);
        sink.dispatch(&PluginEvent::PeerUp { peer_id: peer });
        sink.dispatch(&PluginEvent::PeerDown { peer_id: peer });
        sink.dispatch(&PluginEvent::PathChanged {
            peer_id: peer,
            from: Some(PathId::Direct(peer)),
            to: PathId::Relay(nid(2)),
            reason: "中继故障".into(),
        });

        let events = services.events.lock().unwrap();
        assert_eq!(
            events.len(),
            3,
            "guest should receive every event: {events:?}"
        );
        assert_eq!(
            events[0],
            ("peer.up".into(), r#"{"peer_id":"0101010101010101"}"#.into())
        );
        assert_eq!(
            events[1],
            (
                "peer.down".into(),
                r#"{"peer_id":"0101010101010101"}"#.into()
            )
        );
        assert_eq!(
            events[2],
            (
                "path.changed".into(),
                r#"{"from":"direct:0101010101010101","peer_id":"0101010101010101","reason":"中继故障","to":"relay:0202020202020202"}"#.into()
            )
        );
    }

    /// 空仓库也要创建接收端：首次安装的插件必须能由 registry 对账加载（Lead 交接①）。
    #[cfg(feature = "plugin-wasm")]
    #[tokio::test]
    async fn empty_store_still_creates_sink_and_sync_loads_first_plugin() {
        use mhop_plugin::PluginStore;
        use std::fs;

        const ID: &str = "com.example.late-install";
        const MANIFEST: &str = r#"
manifest_version = 1
id = "com.example.late-install"
name = "Late Install"
version = "1.0.0"
plugin_type = "network-connector"
runtime = "wasm-component"
entrypoint = "plugin.wasm"

[permissions]
events_subscribe = ["peer.up"]
"#;

        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        fs::create_dir_all(&data).unwrap();

        let services = Arc::new(Recording::default());
        // 空仓库：仍返回接收端（不再直接 None）。
        let sink = automatic_sink_with_services(&data, services.clone())
            .expect("空仓库也必须创建接收端，否则首次安装漏加载");
        assert_eq!(sink.sync_with_registry(), RegistrySyncReport::default());

        // 首次安装 + 启用 → 对账加载。
        let source = temp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("mhop-plugin.toml"), MANIFEST).unwrap();
        fs::write(
            source.join("plugin.wasm"),
            wat::parse_str(include_str!("../tests/fixtures/guest-host-event-log.wat")).unwrap(),
        )
        .unwrap();
        let store = PluginStore::new(&data);
        store.install(&source).unwrap();
        store.enable(ID, true, &[], true).unwrap();
        let report = sink.sync_with_registry();
        assert_eq!(report.loaded, 1, "新启用插件应由对账加载");
        assert_eq!(report.unloaded, 0);

        let before = services.events.lock().unwrap().len();
        sink.dispatch(&PluginEvent::PeerUp { peer_id: nid(9) });
        assert!(
            services.events.lock().unwrap().len() > before,
            "加载后的插件应收到事件"
        );

        // 停用 → 对账卸载：实例与事件投递同时停止。
        store.disable(ID).unwrap();
        let report = sink.sync_with_registry();
        assert_eq!(report.unloaded, 1, "停用插件应由对账卸载");
        let before = services.events.lock().unwrap().len();
        sink.dispatch(&PluginEvent::PeerUp { peer_id: nid(10) });
        assert_eq!(
            services.events.lock().unwrap().len(),
            before,
            "停用后 guest 不得再收到事件"
        );

        // 重复对账幂等：不重复加载、不重复卸载。
        assert_eq!(sink.sync_with_registry(), RegistrySyncReport::default());
    }

    /// Lead 交接冒烟：对账 tick 只持 Weak —— 最后一份外部 Arc 释放后 tick 停止，
    /// 不阻止节点释放接收端（完整强环 bridge.rs 侧由 Lead 处理）。
    #[cfg(feature = "plugin-wasm")]
    #[tokio::test]
    async fn registry_sync_tick_stops_after_last_sink_reference_dropped() {
        let data = tempfile::tempdir().unwrap();
        let services = Arc::new(Recording::default());
        let sink = automatic_sink_with_services(data.path(), services).unwrap();
        let weak = Arc::downgrade(&sink);
        let task = tokio::spawn(registry_sync_loop(
            weak.clone(),
            std::time::Duration::from_millis(5),
        ));
        tokio::task::yield_now().await;
        drop(sink);
        assert!(weak.upgrade().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(feature = "plugin-wasm")]
    #[tokio::test]
    async fn plugin_approval_uses_the_same_queue_as_agent_calls() {
        use mhop_plugin_host::HostOperationApproval;
        use mhop_rpc::approvals::ApprovalControl;

        let rt = Arc::new(mobihop_agent::authorization::ApprovalRuntime::new(
            mobihop_agent::authorization::AuthorizationPolicy::default(),
        ));
        let gate = PluginHostApproval::new(rt.clone(), nid(7));
        let pending = match gate.authorize("com.example.agent", "host.session.create") {
            mhop_plugin_host::HostApprovalDecision::Pending(id) => id,
            other => panic!("插件操作应入队审批，实际 {other:?}"),
        };

        let queue = crate::approvals::LocalApprovalControl::new(rt.clone());
        let list = queue.approvals(10);
        assert_eq!(list.pending, 1, "同一队列应看到插件挂起项");
        queue
            .decide(&pending, true, "tester")
            .expect("批准插件挂起项");
        assert_eq!(
            gate.authorize("com.example.agent", "host.session.create"),
            mhop_plugin_host::HostApprovalDecision::Allow,
            "批准后重试应放行"
        );
    }

    #[cfg(feature = "plugin-wasm")]
    #[tokio::test]
    async fn actual_host_bridge_does_not_own_its_node_event_sink() {
        let data = tempfile::tempdir().unwrap();
        let runtime = Arc::new(
            mobihop_host::HostRuntime::new(mobihop_host::HostConfig::new("test", data.path()))
                .unwrap(),
        );
        let sink = automatic_sink(data.path(), Some(runtime.clone()), None, None).unwrap();
        let weak = Arc::downgrade(&sink);
        drop(sink);
        assert!(
            weak.upgrade().is_none(),
            "真实 Host 仍存活时也必须能释放节点事件接收端"
        );
        drop(runtime);
    }
}
