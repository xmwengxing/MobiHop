//! RD5：`NativeCompanionManager` —— 按需启停、单实例串行、工具白名单、崩溃退避上限与清场。
//!
//! 复用于桌面端 / 节点控制面处理插件 UI 的 `native.call`：
//! - **按需启动**：首次 `call` 时才启动已启用且授予 `native.rpc` 的 `native-companion` 插件；
//! - **单实例串行**：同一 `plugin_id` 共享一把互斥锁，并发调用串行排队，不交叉 stdin/stdout；
//! - **工具白名单**：仅允许调用 Companion `tools/list` 声明的工具名；
//! - **有限崩溃重启**：崩溃后最多自动重启 `MAX_AUTO_RESTARTS`（5）次，退避 300ms / 1s，
//!   超限标记失败并报错，绝不无限重启；稳定运行超过 15 秒后清零计数；
//! - **干净退出**：`stop_plugin` / `stop_all` / `Drop` 均停止子进程，不留孤儿进程。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mhop_plugin::{PluginIdentity, Runtime};
use serde_json::Value;
use tracing::{info, warn};

use crate::error::RuntimeError;
use crate::loaded::LoadedPlugin;
use crate::native::NativeCompanion;

const MAX_AUTO_RESTARTS: u32 = 5;
/// Companion 稳定运行超过该时长后发生异常退出时，清零重启计数，避免长期使用后被永久锁死。
const RESTART_COUNTER_RESET_AFTER: Duration = Duration::from_secs(15);

fn should_count_restart(exited_cleanly: bool) -> bool {
    !exited_cleanly
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionStatus {
    Stopped,
    Running,
    Failed,
}

struct ManagedSlot {
    companion: Option<NativeCompanion>,
    identity: Option<PluginIdentity>,
    tools: HashSet<String>,
    restarts: u32,
    last_started_at: Option<Instant>,
    status: CompanionStatus,
}

impl ManagedSlot {
    fn new() -> Self {
        Self {
            companion: None,
            identity: None,
            tools: HashSet::new(),
            restarts: 0,
            last_started_at: None,
            status: CompanionStatus::Stopped,
        }
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.companion.take() {
            c.stop();
        }
        self.identity = None;
        self.tools.clear();
        self.restarts = 0;
        self.last_started_at = None;
        self.status = CompanionStatus::Stopped;
    }
}

impl Drop for ManagedSlot {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 按工具名选 companion 请求超时：建连/开窗类给足对端握手时间，其余保持短超时。
fn companion_tool_timeout(tool: &str) -> Duration {
    match tool {
        "desktop_viewer_connect"
        | "desktop_viewer_open"
        | "desktop_power_action"
        | "desktop_host_start"
        | "open_ui"
        | "open_panel" => Duration::from_secs(30),
        // cf_plan 预检需串行做若干只读 API 查询（zone/域/D1/脚本/版本），给 30s 余量避免预检超时杀进程。
        "cf_plan" => Duration::from_secs(30),
        // shutdown 可能还要等待后台 daemon 优雅退出，给比默认 5s 更宽的余量。
        "shutdown" => Duration::from_secs(10),
        _ => Duration::from_secs(5),
    }
}

/// 节点 / 桌面端共享的 Native Companion 生命周期管理器。
pub struct NativeCompanionManager {
    data_dir: PathBuf,
    slots: Mutex<HashMap<String, Arc<Mutex<ManagedSlot>>>>,
}

impl NativeCompanionManager {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            slots: Mutex::new(HashMap::new()),
        }
    }

    fn slot_for(&self, plugin_id: &str) -> Arc<Mutex<ManagedSlot>> {
        let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(plugin_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(ManagedSlot::new())))
            .clone()
    }

    /// 查询插件 Companion 当前状态（只读）。
    pub fn status(&self, plugin_id: &str) -> CompanionStatus {
        let slot = {
            let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            map.get(plugin_id).cloned()
        };
        let Some(slot) = slot else {
            return CompanionStatus::Stopped;
        };
        // 只读状态查询绝不能等正在进行的调用：调用全程持有槽位锁（启动/握手/工具调用，
        // 最长可达数十秒）。这里用 try_lock —— 拿不到锁说明有调用在途，Companion 正在
        // 启动或工作中，直接报 Running。旧实现同步等锁时，控制面的插件列表请求会被
        // 卡死在等待中，叠加前端轮询后把整个控制面拖成假离线（真机症状）。
        let mut guard = match slot.try_lock() {
            Ok(guard) => guard,
            Err(_) => return CompanionStatus::Running,
        };
        if let Some(comp) = guard.companion.as_mut() {
            if comp.is_running() {
                return CompanionStatus::Running;
            }
            let exit_info = comp.last_exit_summary();
            warn!(
                plugin_id,
                exit = %exit_info,
                "native companion exited unexpectedly (detected on status check)"
            );
            guard.companion = None;
            guard.status = CompanionStatus::Failed;
        }
        guard.status
    }

    /// 按需启动并调用指定插件自己的 Native Companion 工具。
    pub fn call(
        &self,
        plugin_id: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<Value, RuntimeError> {
        // 每次调用前都从 Registry 校验状态、包完整性、运行时与权限：停用/卸载/撤权立即生效。
        let loaded = LoadedPlugin::load(&self.data_dir, plugin_id)?;
        loaded.require_runtime(Runtime::NativeCompanion)?;
        loaded.require("native.rpc")?;

        let slot = self.slot_for(plugin_id);
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());

        // 若进程意外退出或磁盘上的插件包版本/哈希已变更（升级/回滚），重启为最新包。
        let needs_start = match guard.companion.as_mut() {
            Some(comp) => {
                if comp.is_running() {
                    if comp.session_drifted() {
                        info!(
                            plugin_id,
                            "desktop session changed; restarting companion without counting crash"
                        );
                        guard.stop();
                        true
                    } else if guard
                        .identity
                        .as_ref()
                        .is_some_and(|id| id.matches(&loaded.plugin))
                    {
                        false
                    } else {
                        info!(
                            plugin_id,
                            old_version = guard
                                .identity
                                .as_ref()
                                .map(|id| id.version.as_str())
                                .unwrap_or("unknown"),
                            new_version = loaded.manifest().version.as_str(),
                            "plugin package identity changed; restarting native companion"
                        );
                        guard.stop();
                        true
                    }
                } else {
                    let clean_exit = comp.exited_cleanly();
                    let exit_info = comp.last_exit_summary();
                    guard.companion = None;
                    guard.identity = None;
                    guard.tools.clear();
                    if !should_count_restart(clean_exit) {
                        guard.restarts = 0;
                        info!(
                            plugin_id,
                            tool,
                            exit = %exit_info,
                            "native companion exited cleanly (session handoff); restarting immediately"
                        );
                        true
                    } else {
                        if guard
                            .last_started_at
                            .is_some_and(|t| t.elapsed() >= RESTART_COUNTER_RESET_AFTER)
                        {
                            guard.restarts = 0;
                        }
                        if guard.restarts >= MAX_AUTO_RESTARTS {
                            tracing::error!(
                                plugin_id,
                                tool,
                                exit = %exit_info,
                                max_restarts = MAX_AUTO_RESTARTS,
                                "native companion crashed repeatedly; giving up auto-restart"
                            );
                            guard.status = CompanionStatus::Failed;
                            return Err(RuntimeError::Backend(format!(
                                "companion for {plugin_id} crashed repeatedly ({MAX_AUTO_RESTARTS} restarts); stop/re-enable plugin to retry"
                            )));
                        }
                        guard.restarts += 1;
                        let backoff = if guard.restarts == 1 {
                            Duration::from_millis(300)
                        } else {
                            Duration::from_secs(1)
                        };
                        warn!(
                            plugin_id,
                            tool,
                            attempt = guard.restarts,
                            backoff_ms = backoff.as_millis() as u64,
                            exit = %exit_info,
                            "native companion exited unexpectedly; scheduling auto-restart"
                        );
                        std::thread::sleep(backoff);
                        true
                    }
                }
            }
            None => {
                // 上次崩溃后已过去较长时间，允许按需重新拉起而不是永久锁死。
                if guard
                    .last_started_at
                    .is_some_and(|t| t.elapsed() >= RESTART_COUNTER_RESET_AFTER)
                {
                    guard.restarts = 0;
                }
                true
            }
        };

        if needs_start {
            let mut comp = match NativeCompanion::start(&loaded) {
                Ok(c) => c,
                Err(err) => {
                    guard.status = CompanionStatus::Failed;
                    guard.last_started_at = Some(Instant::now());
                    return Err(err);
                }
            };
            let listed = match comp.list_tools() {
                Ok(t) => t,
                Err(err) => {
                    comp.stop();
                    guard.status = CompanionStatus::Failed;
                    guard.last_started_at = Some(Instant::now());
                    return Err(err);
                }
            };
            guard.tools = listed.into_iter().map(|t| t.name).collect();
            guard.companion = Some(comp);
            guard.identity = Some(loaded.identity().clone());
            guard.last_started_at = Some(Instant::now());
            guard.status = CompanionStatus::Running;
        }

        if !guard.tools.contains(tool) {
            return Err(RuntimeError::Protocol(format!(
                "unknown companion tool: {tool}"
            )));
        }

        let comp = guard.companion.as_mut().expect("companion started above");
        // 按工具设超时：建连类工具（对端握手、拉起窗口）允许慢网络下用满上界，
        // 其余工具维持短超时快速失败。默认 5s 对连通性尝试太短——超时即被
        // NativeCompanion 杀进程，插件宿主会被反复重启拖入「永久连接中」。
        let call_started = Instant::now();
        comp.set_timeout(companion_tool_timeout(tool));
        match comp.call_tool(tool, &arguments) {
            Ok(val) => Ok(val),
            Err(err) => {
                let still_running = comp.is_running();
                let exit_info = if still_running {
                    String::new()
                } else {
                    comp.last_exit_summary()
                };
                warn!(
                    plugin_id,
                    tool,
                    elapsed_ms = call_started.elapsed().as_millis() as u64,
                    still_running,
                    exit = %exit_info,
                    error = %err,
                    "native companion tool call failed"
                );
                if !still_running {
                    guard.companion = None;
                    guard.status = CompanionStatus::Failed;
                }
                Err(err)
            }
        }
    }

    /// 预启动指定插件的 Native Companion 进程（开机加载用）：完成进程启动与工具握手，
    /// 不调用任何业务工具。已运行且包身份一致时直接返回。
    pub fn prestart(&self, plugin_id: &str) -> Result<(), RuntimeError> {
        let loaded = LoadedPlugin::load(&self.data_dir, plugin_id)?;
        loaded.require_runtime(Runtime::NativeCompanion)?;
        loaded.require("native.rpc")?;

        let slot = self.slot_for(plugin_id);
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(comp) = guard.companion.as_mut() {
            if comp.is_running()
                && guard
                    .identity
                    .as_ref()
                    .is_some_and(|id| id.matches(&loaded.plugin))
            {
                return Ok(());
            }
            guard.stop();
        }
        let mut comp = match NativeCompanion::start(&loaded) {
            Ok(c) => c,
            Err(err) => {
                guard.status = CompanionStatus::Failed;
                guard.last_started_at = Some(Instant::now());
                return Err(err);
            }
        };
        let listed = match comp.list_tools() {
            Ok(t) => t,
            Err(err) => {
                comp.stop();
                guard.status = CompanionStatus::Failed;
                guard.last_started_at = Some(Instant::now());
                return Err(err);
            }
        };
        guard.tools = listed.into_iter().map(|t| t.name).collect();
        guard.companion = Some(comp);
        guard.identity = Some(loaded.identity().clone());
        guard.last_started_at = Some(Instant::now());
        guard.status = CompanionStatus::Running;
        Ok(())
    }

    /// 停止指定插件的 Companion（停用/卸载时调用，幂等）。
    pub fn stop_plugin(&self, plugin_id: &str) {
        let slot = {
            let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(plugin_id)
        };
        if let Some(slot) = slot {
            // 同样不能同步等调用结束：停用请求本身跑在控制面线程上，等锁会把停用
            // 操作拖成数十秒甚至更久。槽位已从表里摘除，在途调用结束后其 Arc 引用
            // 落完即触发 ManagedSlot::drop 回收子进程，不会泄漏，只是晚几秒。
            match slot.try_lock() {
                Ok(mut guard) => {
                    // H-5：停用/卸载前先给 Companion 一次清理机会（例如文件传输插件
                    // 借此请求 detached daemon 优雅退出）。只对显式声明 `shutdown`
                    // 工具、且进程仍存活的 Companion 调用，其余插件行为不变。
                    if guard.tools.iter().any(|tool| tool == "shutdown") {
                        let should_shutdown = guard
                            .companion
                            .as_mut()
                            .map(|comp| comp.is_running())
                            .unwrap_or(false);
                        if should_shutdown {
                            if let Some(comp) = guard.companion.as_mut() {
                                comp.set_timeout(companion_tool_timeout("shutdown"));
                                if let Err(error) =
                                    comp.call_tool("shutdown", &serde_json::json!({}))
                                {
                                    warn!(
                                        plugin_id,
                                        error = %error,
                                        "companion shutdown hook failed; stopping process anyway"
                                    );
                                }
                            }
                        }
                    }
                    guard.stop();
                }
                Err(_) => warn!(
                    plugin_id,
                    "companion has a call in flight; stop deferred until it returns"
                ),
            }
        }
    }

    /// 停止全部已启动的 Companion（退出时调用）。
    pub fn stop_all(&self) {
        let all: Vec<Arc<Mutex<ManagedSlot>>> = {
            let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, v)| v).collect()
        };
        for (idx, slot) in all.into_iter().enumerate() {
            match slot.try_lock() {
                Ok(mut guard) => {
                    // 进程退出前同样给显式声明 `shutdown` 工具的 Companion 一次有界收敛机会
                    // （例如 relay-deploy 在安全点停止在途部署并落盘非秘密作业状态）。
                    // 单个 Companion 最多等 3s（比停用单插件的 10s 短，避免多插件退出无限拉长）。
                    if guard.tools.iter().any(|tool| tool == "shutdown")
                        && guard
                            .companion
                            .as_mut()
                            .map(|comp| comp.is_running())
                            .unwrap_or(false)
                    {
                        if let Some(comp) = guard.companion.as_mut() {
                            comp.set_timeout(Duration::from_secs(3));
                            if let Err(error) = comp.call_tool("shutdown", &serde_json::json!({})) {
                                warn!(
                                    slot_index = idx,
                                    error = %error,
                                    "companion shutdown hook during stop_all failed; stopping anyway"
                                );
                            }
                        }
                    }
                    guard.stop();
                }
                Err(_) => warn!("companion has a call in flight; stop deferred until it returns"),
            }
        }
    }
}

impl Drop for NativeCompanionManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mhop_plugin::PluginStore;

    /// 建连类工具走宽限长超时（30s），其余维持 5s 快失败——5s 超时即杀 companion
    /// 进程的旧行为会把慢握手误杀成「插件永久卡连接中」。
    #[test]
    fn companion_tool_timeout_gives_connect_tools_room() {
        for tool in [
            "desktop_viewer_connect",
            "desktop_viewer_open",
            "desktop_power_action",
            "desktop_host_start",
            "open_ui",
            "open_panel",
        ] {
            assert_eq!(
                companion_tool_timeout(tool),
                Duration::from_secs(30),
                "{tool}"
            );
        }
        for tool in [
            "desktop_status",
            "desktop_session_stop",
            "desktop_host_invite",
        ] {
            assert_eq!(
                companion_tool_timeout(tool),
                Duration::from_secs(5),
                "{tool}"
            );
        }
    }

    #[test]
    fn manager_rejects_uninstalled_and_disabled_plugins_and_stops_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = NativeCompanionManager::new(dir.path());
        assert_eq!(mgr.status("com.mobihop.none"), CompanionStatus::Stopped);
        let err = mgr
            .call("com.mobihop.none", "desktop_status", Value::Null)
            .unwrap_err();
        assert!(!err.to_string().is_empty());

        // 安装但不启用：必须拒绝，绝不自动启用或启动进程
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(pkg.join("bin")).unwrap();
        std::fs::write(pkg.join("bin/c.bin"), b"x").unwrap();
        std::fs::write(
            pkg.join("mhop-plugin.toml"),
            r#"manifest_version = 1
id = "com.mobihop.disabled-native"
name = "Disabled Native"
version = "0.1.0"
author = "test"
license = "Apache-2.0"
plugin_type = "application-adapter"
runtime = "native-companion"
entrypoint = "bin/c.bin"
supported_os = ["windows", "linux", "macos"]

[permissions]
native_rpc = true
"#,
        )
        .unwrap();
        let store = PluginStore::new(dir.path());
        store.install(&pkg).unwrap();

        let err = mgr
            .call("com.mobihop.disabled-native", "desktop_status", Value::Null)
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(
            mgr.status("com.mobihop.disabled-native"),
            CompanionStatus::Stopped
        );
        mgr.stop_plugin("com.mobihop.disabled-native");
        mgr.stop_all();
    }

    #[test]
    fn clean_exit_does_not_consume_auto_restart_budget() {
        assert!(!should_count_restart(true));
        assert!(should_count_restart(false));
    }
}
