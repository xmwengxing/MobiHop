//! H1-3：长任务监督与健康分级。
//!
//! - `TaskHealth`：进程级 degraded/restarts/runs/exits（**按任务名记账**）。
//! - `TaskGuard`：监督一个可重复构造的 future 工厂，支持外部 `abort()` 注入，
//!   重启恢复与超限 degraded。
//!
//! 降级记账语义（ISS-P1-09 修复）：全局降级不再是单个布尔位，而是
//! 「任务名 → 原因」的映射。任务 A 因超过重启上限置降级后，任务 B 恢复
//! 只清除 B 自己的条目，A 的降级对监控始终可见。

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct TaskHealth {
    /// 降级记账：任务名 → 原因（多个任务同时降级互不覆盖）。
    degraded: Arc<Mutex<BTreeMap<String, String>>>,
    runs: Arc<AtomicU64>,
    exits: Arc<AtomicU64>,
    restarts: Arc<AtomicU64>,
}

impl Default for TaskHealth {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskHealth {
    pub fn new() -> Self {
        Self {
            degraded: Arc::new(Mutex::new(BTreeMap::new())),
            runs: Arc::new(AtomicU64::new(0)),
            exits: Arc::new(AtomicU64::new(0)),
            restarts: Arc::new(AtomicU64::new(0)),
        }
    }

    /// 任意任务降级即为降级。
    pub fn is_degraded(&self) -> bool {
        !self
            .degraded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// 降级原因：多个任务同时降级时按任务名排序拼接，输出确定。
    pub fn reason(&self) -> Option<String> {
        let map = self.degraded.lock().unwrap_or_else(|e| e.into_inner());
        if map.is_empty() {
            return None;
        }
        Some(
            map.iter()
                .map(|(task, reason)| format!("{task}: {reason}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }

    pub fn exits(&self) -> u64 {
        self.exits.load(Ordering::Relaxed)
    }

    pub fn restarts(&self) -> u64 {
        self.restarts.load(Ordering::Relaxed)
    }

    /// 记录某任务的降级：只写自己的条目，不影响其它任务的降级。
    pub fn set_degraded(&self, task: &str, reason: impl Into<String>) {
        self.degraded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(task.to_string(), reason.into());
    }

    /// 清除某任务的降级：只移除同名条目（其它任务的降级保持可见）。
    pub fn clear_degraded(&self, task: &str) {
        self.degraded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(task);
    }

    pub fn record_run(&self) {
        self.runs.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_exit(&self) {
        self.exits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_restart(&self) {
        self.restarts.fetch_add(1, Ordering::Relaxed);
    }
}

pub struct TaskHandle {
    #[allow(dead_code)]
    supervisor: tokio::task::JoinHandle<()>,
    current: Arc<Mutex<Option<tokio::task::AbortHandle>>>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
    stop_notify: Arc<tokio::sync::Notify>,
    health: TaskHealth,
    name: String,
}

impl TaskHandle {
    /// 外部主动停止：标记为有意停止并中止当前运行，监督器**不再重启**。
    pub fn abort(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // 立即唤醒可能正处于退避 sleep 的监督器，不必等退避结束才退出。
        self.stop_notify.notify_one();
        self.health.clear_degraded(&self.name);
        if let Some(handle) = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn health(&self) -> TaskHealth {
        self.health.clone()
    }
}

pub struct TaskGuard {
    name: String,
    health: TaskHealth,
    max_restarts: u32,
}

impl TaskGuard {
    pub fn new(name: impl Into<String>, health: TaskHealth) -> Self {
        Self {
            name: name.into(),
            health,
            max_restarts: 5,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn health(&self) -> TaskHealth {
        self.health.clone()
    }

    #[allow(clippy::type_complexity)]
    pub fn spawn<F, Fut>(&self, mut factory: F) -> TaskHandle
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let name = self.name.clone();
        let health = self.health.clone();
        let max = self.max_restarts;
        let current: Arc<Mutex<Option<tokio::task::AbortHandle>>> = Arc::new(Mutex::new(None));
        let current_for_task = current.clone();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped_for_task = stopped.clone();
        let stop_notify = Arc::new(tokio::sync::Notify::new());
        let stop_notify_for_task = stop_notify.clone();

        let supervisor = tokio::spawn(async move {
            let mut attempts = 0u32;
            loop {
                if stopped_for_task.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                attempts += 1;
                health.record_run();
                let fut = factory();
                let mut inner = tokio::spawn(fut);
                *current_for_task.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(inner.abort_handle());
                // 2 秒稳定期：稳定后清降级并把重启计数归零，避免长期运行后一次抖动
                // 就耗尽历史累计的重启上限。
                let mut stable = false;
                tokio::select! {
                    _ = &mut inner => {},
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        stable = true;
                        health.clear_degraded(&name);
                        let _ = inner.await;
                    }
                }
                *current_for_task.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if stopped_for_task.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                health.record_exit();
                if stable {
                    attempts = 0;
                }

                health.set_degraded(&name, format!("exited (attempt {})", attempts));
                health.record_restart();
                if attempts >= max {
                    health.set_degraded(&name, format!("exceeded restart limit ({})", max));
                    break;
                }

                let base = 100u64.saturating_mul(1u64 << attempts.min(6));
                let jitter = (attempts as u64 * 37) % 75;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(base + jitter)) => {},
                    _ = stop_notify_for_task.notified() => { break; }
                }
            }
        });

        TaskHandle {
            supervisor,
            current,
            stopped,
            stop_notify,
            health: self.health.clone(),
            name: self.name.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn task_guard_sets_degraded_after_limit() {
        let health = TaskHealth::new();
        let guard = TaskGuard::new("test-task", health.clone());
        let _handle = guard.spawn(|| async {});
        tokio::time::sleep(Duration::from_millis(5000)).await;
        assert!(health.is_degraded());
        assert!(health.restarts() >= 5);
        assert!(
            health.reason().unwrap().contains("test-task"),
            "降级原因必须点名任务: {:?}",
            health.reason()
        );
    }

    #[tokio::test]
    async fn task_handle_abort_is_intentional_and_does_not_restart() {
        let health = TaskHealth::new();
        let guard = TaskGuard::new("abort-task", health.clone());
        let handle = guard.spawn(|| async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        handle.abort();
        tokio::time::sleep(Duration::from_millis(800)).await;
        // Phase 3：外部主动 abort 必须彻底停止，不得被监督器当成异常退出重启。
        assert_eq!(health.restarts(), 0);
        assert!(
            !health.is_degraded(),
            "主动停止不应置降级: {:?}",
            health.reason()
        );
    }

    /// ISS-P1-09 回归：任务 A 超过重启上限永久死亡置降级后，任务 B 偶发重启
    /// 并在宽限期后恢复 —— B 的恢复**不得**清除 A 的降级记录。
    #[tokio::test]
    async fn recovery_of_one_task_does_not_whitewash_another() {
        let health = TaskHealth::new();
        // A：立即退出 ⇒ 1 次后超限，degraded 记在 "task-a" 名下。
        let mut guard_a = TaskGuard::new("task-a", health.clone());
        guard_a.max_restarts = 1;
        let _handle_a = guard_a.spawn(|| async {});
        // B：第一次立即退出（触发降级 + 计划重启），第二次长跑 ⇒ 2s 稳定期后恢复。
        let guard_b = TaskGuard::new("task-b", health.clone());
        let runs = Arc::new(AtomicUsize::new(1));
        let runs_for_task = runs.clone();
        let handle_b = guard_b.spawn(move || {
            let runs = runs_for_task.clone();
            async move {
                if runs.fetch_add(1, Ordering::SeqCst) == 1 {
                    return;
                }
                std::future::pending::<()>().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(8), async {
            while health.reason().as_deref() != Some("task-a: exceeded restart limit (1)") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("B 恢复后必须只剩 A 的降级记录");
        handle_b.abort();
    }

    #[test]
    fn degraded_reasons_are_sorted_and_independent() {
        let health = TaskHealth::new();
        health.set_degraded("b-task", "原因B");
        health.set_degraded("a-task", "原因A");
        assert!(health.is_degraded());
        assert_eq!(
            health.reason().as_deref(),
            Some("a-task: 原因A; b-task: 原因B")
        );

        // 清除一个任务不影响另一个。
        health.clear_degraded("a-task");
        assert_eq!(health.reason().as_deref(), Some("b-task: 原因B"));
        health.clear_degraded("b-task");
        assert!(!health.is_degraded());
        assert_eq!(health.reason(), None);
    }

    #[test]
    fn clear_unknown_task_is_noop() {
        let health = TaskHealth::new();
        health.clear_degraded("ghost");
        assert!(!health.is_degraded());
        assert_eq!(health.reason(), None);
    }

    #[tokio::test]
    async fn abort_wakes_backoff_immediately_and_clears_degraded() {
        let health = TaskHealth::new();
        let guard = TaskGuard::new("backoff-task", health.clone());
        let handle = guard.spawn(|| async {});
        tokio::time::timeout(Duration::from_secs(2), async {
            while !health.is_degraded() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("立即退出的任务应进入降级退避");
        let restarts_at_abort = health.restarts();
        handle.abort();
        assert!(!health.is_degraded(), "主动停止必须清除本任务残留降级");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            health.restarts(),
            restarts_at_abort,
            "abort 唤醒退避后监督器不得再重启任务"
        );
    }
}
