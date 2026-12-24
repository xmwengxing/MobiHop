//! Phase 5 运行时集合 + Phase B-3 热对账。
//!
//! 用于 `mobihop mcp-bridge`：声明式服务随桥接进程启动；External MCP/A2A
//! 与 Native Companion 的工具注册进同一个 [`McpBridge`]。
//!
//! 单个插件失败只记录警告并继续，避免一个坏包阻断其余工具；但加载门禁
//! （状态、授权、入口/配置）仍然对每个插件独立执行。
//!
//! ## 对账（Phase B-3）
//!
//! [`PluginRuntimeSet::reconcile`] 以 registry 为唯一事实源，每轮做三件事：
//! 1. 已加载但**不再期望**（停用 / 卸载 / 包身份变化）的插件 → 注销工具 + 停服务；
//! 2. 期望但未加载的插件 → 过加载门禁并启动；
//! 3. 每轮开始先做一次**撤销收敛**（可信公钥/包哈希被撤销 ⇒ 插件转 revoked）。
//!
//! ## 停止语义
//!
//! - **同步拒绝**：`LoadedPlugin::revalidate` 在撤销/停用/升级后立即失败，
//!   各运行时的下一次调用被拒绝。
//! - **异步回收**：监听端口、已打开连接与子进程由 [`PluginRuntimeSet::shutdown`]
//!   主动回收；`Drop` 是兜底。MCP 桥接器会持有 Companion 的 `Arc`，所以
//!   仅靠 `Arc` 计数无法结束子进程，必须显式 `stop()`。
//! - **工具回收**：卸载插件时把它注册过的工具名从桥接器移除，避免“插件已卸载
//!   但 tools/list 里还挂着它的工具”。只删除**本插件注册成功**的名字。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mhop_plugin::{PluginLifecycle, PluginState, Runtime};
use mobihop_agent::McpBridge;
use tracing::{info, warn};

use crate::declarative::DeclarativeRuntime;
use crate::error::RuntimeError;
use crate::external::{register_external_tools, ExternalService};
use crate::loaded::LoadedPlugin;
use crate::native::{register_native_tools, NativeCompanion};

/// 一个已加载插件的运行时句柄与它注册过的工具名。
struct LoadedEntry {
    id: String,
    version: String,
    package_hash: String,
    /// 注册成功的工具名（卸载时只删这些，绝不按前缀批量删）。
    tools: Vec<String>,
    declarative: Option<DeclarativeRuntime>,
    companion: Option<Arc<std::sync::Mutex<NativeCompanion>>>,
}

/// 一轮对账结果（诊断 / 日志用）。
#[derive(Debug, Default, Clone)]
pub struct ReconcileReport {
    /// 本轮新加载的插件。
    pub loaded: Vec<String>,
    /// 本轮卸载的插件（停用 / 卸载 / 升级 / 撤销）。
    pub unloaded: Vec<String>,
    /// 加载失败（下轮重试）。
    pub failed: Vec<(String, String)>,
    /// 本轮被撤销收敛改状态的插件。
    pub revoked: Vec<String>,
}

impl ReconcileReport {
    /// 本轮是否有任何变化（用于日志降噪）。
    pub fn is_empty(&self) -> bool {
        self.loaded.is_empty()
            && self.unloaded.is_empty()
            && self.failed.is_empty()
            && self.revoked.is_empty()
    }
}

/// 保持声明式服务与 Companion 进程存活；Drop 时停止。
pub struct PluginRuntimeSet {
    data_dir: PathBuf,
    entries: Vec<LoadedEntry>,
}

impl PluginRuntimeSet {
    /// 空的运行时集合（尚未加载任何插件）。
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            entries: Vec::new(),
        }
    }

    /// 扫描 `<data_dir>/plugins`，加载所有 Enabled 的 Phase 5 插件。
    ///
    /// 等价于 `new(data_dir)` + 一次 [`Self::reconcile`]，保留给旧调用点与测试。
    pub async fn load(
        data_dir: impl AsRef<Path>,
        bridge: &McpBridge,
    ) -> Result<Self, RuntimeError> {
        let mut set = Self::new(data_dir.as_ref());
        set.reconcile(bridge).await?;
        Ok(set)
    }

    /// 与插件 registry 对账（Phase B-3：声明式 / External / Native 同一条路径）。
    pub async fn reconcile(&mut self, bridge: &McpBridge) -> Result<ReconcileReport, RuntimeError> {
        let mut report = ReconcileReport::default();
        let lifecycle = PluginLifecycle::new(&self.data_dir);
        // 0) 撤销收敛：可信公钥或包哈希被撤销后，插件在下一轮就不再是 Enabled。
        match lifecycle.enforce_revocations() {
            Ok(revoked) => report.revoked = revoked.revoked,
            Err(error) => warn!(%error, "插件撤销收敛失败（下轮重试）"),
        }
        let desired: Vec<(String, mhop_plugin::InstalledPlugin)> = lifecycle
            .store()
            .list()?
            .into_iter()
            .filter(|(_, plugin)| plugin.state == PluginState::Enabled)
            .collect();

        // 1) 卸载不再期望的（停用 / 卸载 / 升级 / 包被替换 / 撤销）。
        let previous = std::mem::take(&mut self.entries);
        for entry in previous {
            let current = desired.iter().find(|(id, _)| id == &entry.id);
            let unchanged = current.is_some_and(|(_, plugin)| {
                plugin.manifest.version == entry.version
                    && plugin
                        .package_hash
                        .eq_ignore_ascii_case(&entry.package_hash)
            });
            if unchanged {
                self.entries.push(entry);
            } else {
                let id = entry.id.clone();
                unload(entry, bridge).await;
                report.unloaded.push(id);
            }
        }

        // 2) 加载新增的。
        for (id, plugin) in desired {
            if self.entries.iter().any(|entry| entry.id == id) {
                continue;
            }
            match load_one(&self.data_dir, &id, &plugin, bridge).await {
                Ok(Some(entry)) => {
                    info!(plugin = %id, version = %entry.version, "插件运行时已加载");
                    report.loaded.push(id);
                    self.entries.push(entry);
                }
                Ok(None) => {}
                Err(error) => {
                    warn!(plugin = %id, %error, "插件运行时加载失败（下轮重试）");
                    report.failed.push((id, error.to_string()));
                }
            }
        }
        Ok(report)
    }

    /// 已加载的 Companion 句柄（诊断与测试用）。
    ///
    /// MCP 桥接器也会持有这些句柄的 `Arc`，所以子进程的生命周期由运行时
    /// 集合显式管理，而不是靠引用计数。
    pub fn companions(&self) -> Vec<Arc<std::sync::Mutex<NativeCompanion>>> {
        self.entries
            .iter()
            .filter_map(|entry| entry.companion.clone())
            .collect()
    }

    /// 已加载插件 ID（诊断与测试用）。
    pub fn loaded_ids(&self) -> Vec<String> {
        self.entries.iter().map(|entry| entry.id.clone()).collect()
    }

    /// 停止全部运行时并等待资源回收：端口释放、连接关闭、Companion 子进程退出。
    pub async fn shutdown(mut self) {
        for entry in std::mem::take(&mut self.entries) {
            stop_entry(entry).await;
        }
    }
}

impl Drop for PluginRuntimeSet {
    fn drop(&mut self) {
        for entry in self.entries.drain(..) {
            if let Some(companion) = entry.companion {
                companion.lock().unwrap_or_else(|e| e.into_inner()).stop();
            }
        }
    }
}

/// 加载单个插件；返回 `None` 表示该运行时类别不由本集合承载（Wasm）。
async fn load_one(
    data_dir: &Path,
    id: &str,
    plugin: &mhop_plugin::InstalledPlugin,
    bridge: &McpBridge,
) -> Result<Option<LoadedEntry>, RuntimeError> {
    if plugin.manifest.runtime == Runtime::WasmComponent {
        // Wasm 宿主是独立的 feature-gated 路径，不在本运行时集合里加载。
        return Ok(None);
    }
    let loaded = LoadedPlugin::load(data_dir, id)?;
    let mut entry = LoadedEntry {
        id: id.to_string(),
        version: plugin.manifest.version.clone(),
        package_hash: plugin.package_hash.clone(),
        tools: Vec::new(),
        declarative: None,
        companion: None,
    };
    match plugin.manifest.runtime {
        Runtime::Declarative => {
            entry.declarative = Some(DeclarativeRuntime::start(&loaded).await?);
        }
        Runtime::ExternalService => {
            let service = Arc::new(ExternalService::new(&loaded)?);
            let tools = register_external_tools(bridge, service).await?;
            entry.tools = tools.into_iter().map(|tool| tool.name).collect();
        }
        Runtime::NativeCompanion => {
            if !plugin.manifest.exposes_to_agent() {
                info!(
                    plugin = %id,
                    "native companion skipped for agent bridge (expose_to_agent = false)"
                );
                return Ok(None);
            }
            let companion = Arc::new(std::sync::Mutex::new(NativeCompanion::start(&loaded)?));
            match register_native_tools(bridge, companion.clone()) {
                Ok(tools) => {
                    entry.tools = tools.into_iter().map(|tool| tool.name).collect();
                    entry.companion = Some(companion);
                }
                Err(error) => {
                    companion.lock().unwrap_or_else(|e| e.into_inner()).stop();
                    return Err(error);
                }
            }
        }
        Runtime::WasmComponent => unreachable!("handled above"),
    }
    Ok(Some(entry))
}

async fn unload(entry: LoadedEntry, bridge: &McpBridge) {
    for tool in &entry.tools {
        bridge.unregister_tool(tool);
    }
    info!(plugin = %entry.id, tools = entry.tools.len(), "插件运行时已卸载");
    stop_entry(entry).await;
}

async fn stop_entry(entry: LoadedEntry) {
    if let Some(runtime) = entry.declarative {
        runtime.shutdown().await;
    }
    if let Some(companion) = entry.companion {
        companion.lock().unwrap_or_else(|e| e.into_inner()).stop();
    }
}

/// 启动后台对账任务：立即对账一次，之后每 `interval` 一次。
///
/// 返回的 `JoinHandle` 被丢弃时任务继续运行；进程退出即结束。调用方若要在
/// 退出前回收端口/子进程，应 `abort()` 它（abort 会 drop 集合，触发 `Drop`）。
pub fn spawn_reconciler(
    set: PluginRuntimeSet,
    bridge: Arc<McpBridge>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut set = set;
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match set.reconcile(&bridge).await {
                Ok(report) if !report.is_empty() => info!(
                    loaded = report.loaded.len(),
                    unloaded = report.unloaded.len(),
                    failed = report.failed.len(),
                    revoked = report.revoked.len(),
                    "插件运行时对账完成"
                ),
                Ok(_) => {}
                Err(error) => warn!(%error, "插件运行时对账失败（下轮重试）"),
            }
        }
    })
}
