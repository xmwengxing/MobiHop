//! Phase 3：统一的本地出站调用保护（MCP 桥接与调度任务共用）。
//!
//! 四件事：并发上限（背压，槽位不提前占速率窗口）、每分钟速率窗口、日预算（MCP 入口扣减）、
//! 按目标的熔断冷却（冷却结束后重新给满额失败次数）。
//! 所有跨网工具调用（MCP `tools/call` 与调度器任务）都必须先拿到许可再发帧，
//! 避免 UI/定时任务绕过各自的限制把数据面打满。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_CIRCUITS: usize = 1024;

pub struct OutboundGuard {
    inner: Arc<GuardInner>,
}

struct GuardInner {
    config: Mutex<GuardConfig>,
    state: Mutex<GuardState>,
    circuit: Mutex<HashMap<String, CircuitEntry>>,
    notify: tokio::sync::Notify,
}

#[derive(Clone)]
struct GuardConfig {
    max_concurrent: usize,
    rate_limit_per_min: u32,
    /// 0 = 不在 `check_daily_budget` 中强制限制（未配置策略时的默认 guard）。
    daily_budget: u32,
    failure_threshold: u32,
    cooldown: Duration,
}

struct GuardState {
    active: usize,
    window: VecDeque<Instant>,
    day_index: u64,
    used_today: u32,
}

struct CircuitEntry {
    failures: u32,
    open_until: Option<Instant>,
}

/// RAII 并发许可：drop 时自动归还并发槽位并唤醒排队者。
pub struct OutboundPermit {
    inner: Arc<GuardInner>,
}

impl Drop for OutboundPermit {
    fn drop(&mut self) {
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.active = state.active.saturating_sub(1);
        }
        self.inner.notify.notify_waiters();
    }
}

fn unix_day_index() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

impl OutboundGuard {
    fn build(config: GuardConfig) -> Self {
        Self {
            inner: Arc::new(GuardInner {
                config: Mutex::new(config),
                state: Mutex::new(GuardState {
                    active: 0,
                    window: VecDeque::new(),
                    day_index: unix_day_index(),
                    used_today: 0,
                }),
                circuit: Mutex::new(HashMap::new()),
                notify: tokio::sync::Notify::new(),
            }),
        }
    }

    /// 默认保护：最多 8 个并发跨网调用、每分钟 120 次、连续失败 5 次熔断 30 秒。
    pub fn new() -> Arc<Self> {
        Self::with_limits(8, 120, 5, Duration::from_secs(30))
    }

    pub fn with_limits(
        max_concurrent: usize,
        rate_limit_per_min: u32,
        failure_threshold: u32,
        cooldown: Duration,
    ) -> Arc<Self> {
        Arc::new(Self::build(GuardConfig {
            max_concurrent: max_concurrent.max(1),
            rate_limit_per_min: rate_limit_per_min.max(1),
            daily_budget: 0,
            failure_threshold: failure_threshold.max(1),
            cooldown,
        }))
    }

    /// 热更新并发、每分钟速率与日预算阈值（`daily_budget == 0` 表示不启用 guard 日预算）。
    pub fn update_limits(&self, max_concurrent: usize, rate_limit_per_min: u32, daily_budget: u32) {
        {
            let mut config = self.inner.config.lock().unwrap_or_else(|e| e.into_inner());
            config.max_concurrent = max_concurrent.max(1);
            config.rate_limit_per_min = rate_limit_per_min.max(1);
            config.daily_budget = daily_budget;
        }
        self.inner.notify.notify_waiters();
    }

    /// MCP 入口专用日预算检查并记账（按 UTC 日滚动；调度器入口用自身持久化日预算避免双扣）。
    pub fn check_daily_budget(&self) -> Result<(), String> {
        let limit = self
            .inner
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .daily_budget;
        if limit == 0 {
            return Ok(());
        }
        let today = unix_day_index();
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.day_index != today {
            state.day_index = today;
            state.used_today = 0;
        }
        if state.used_today >= limit {
            return Err(format!(
                "已达到今日 MCP 出站调用预算（{limit}），请调整出站保护日预算后重试"
            ));
        }
        state.used_today = state.used_today.saturating_add(1);
        Ok(())
    }

    /// 申请一次出站许可；目标处于熔断冷却期、超过速率窗口或并发排队超时都会失败。
    pub async fn acquire(&self, target: &str) -> Result<OutboundPermit, String> {
        loop {
            let now = Instant::now();
            {
                let mut circuit = self.inner.circuit.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = circuit.get_mut(target) {
                    if let Some(until) = entry.open_until {
                        if until > now {
                            return Err("目标近期连续调用失败，出站保护熔断中，请稍后重试".into());
                        }
                        // 冷却结束进入半开：清零历史失败，给满额失败机会。
                        entry.open_until = None;
                        entry.failures = 0;
                    }
                }
            }

            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let rate_limit = {
                let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                let config = self.inner.config.lock().unwrap_or_else(|e| e.into_inner());
                while state
                    .window
                    .front()
                    .is_some_and(|at| now.duration_since(*at) >= RATE_WINDOW)
                {
                    state.window.pop_front();
                }
                if state.active < config.max_concurrent {
                    if state.window.len() >= config.rate_limit_per_min as usize {
                        return Err(format!(
                            "本地出站调用超过每分钟上限（{}），请稍后重试",
                            config.rate_limit_per_min
                        ));
                    }
                    state.active += 1;
                    state.window.push_back(now);
                    return Ok(OutboundPermit {
                        inner: self.inner.clone(),
                    });
                }
                config.max_concurrent
            };

            if tokio::time::timeout(Duration::from_secs(30), notified)
                .await
                .is_err()
            {
                return Err(format!("本地出站并发已满（上限 {rate_limit}）"));
            }
        }
    }

    pub fn record_success(&self, target: &str) {
        let mut circuit = self.inner.circuit.lock().unwrap_or_else(|e| e.into_inner());
        circuit.remove(target);
        prune_circuit(&mut circuit);
    }

    pub fn record_failure(&self, target: &str) {
        let (threshold, cooldown) = {
            let config = self.inner.config.lock().unwrap_or_else(|e| e.into_inner());
            (config.failure_threshold, config.cooldown)
        };
        let now = Instant::now();
        let mut circuit = self.inner.circuit.lock().unwrap_or_else(|e| e.into_inner());
        let entry = circuit.entry(target.to_string()).or_insert(CircuitEntry {
            failures: 0,
            open_until: None,
        });
        if entry.open_until.is_some_and(|until| until <= now) {
            entry.failures = 0;
            entry.open_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= threshold {
            entry.open_until = Some(now + cooldown);
        }
        prune_circuit(&mut circuit);
    }

    pub fn max_concurrent(&self) -> usize {
        self.inner
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_concurrent
    }

    pub fn rate_limit_per_min(&self) -> u32 {
        self.inner
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rate_limit_per_min
    }
}

fn prune_circuit(circuit: &mut HashMap<String, CircuitEntry>) {
    if circuit.len() < MAX_TRACKED_CIRCUITS {
        return;
    }
    let now = Instant::now();
    circuit
        .retain(|_, entry| entry.open_until.is_some_and(|until| until > now) || entry.failures > 0);
    if circuit.len() > MAX_TRACKED_CIRCUITS {
        circuit.retain(|_, entry| entry.open_until.is_some_and(|until| until > now));
    }
}

impl Default for OutboundGuard {
    fn default() -> Self {
        Self::build(GuardConfig {
            max_concurrent: 8,
            rate_limit_per_min: 120,
            daily_budget: 0,
            failure_threshold: 5,
            cooldown: Duration::from_secs(30),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rate_limit_and_circuit_open_are_enforced() {
        let guard = OutboundGuard::with_limits(2, 3, 2, Duration::from_secs(60));
        for _ in 0..3 {
            let permit = guard.acquire("node-a").await.unwrap();
            drop(permit);
        }
        assert!(guard.acquire("node-a").await.is_err());
        let other = OutboundGuard::with_limits(2, 10, 2, Duration::from_secs(60));
        other.record_failure("node-b");
        other.record_failure("node-b");
        assert!(other.acquire("node-b").await.is_err());
        assert!(other.acquire("node-c").await.is_ok());
        other.record_success("node-b");
        assert!(other.acquire("node-b").await.is_ok());
    }

    #[tokio::test]
    async fn daily_budget_enforced_and_rolls_by_day() {
        let guard = OutboundGuard::with_limits(8, 120, 5, Duration::from_secs(30));
        guard.update_limits(8, 120, 2);
        assert!(guard.check_daily_budget().is_ok());
        assert!(guard.check_daily_budget().is_ok());
        assert!(guard.check_daily_budget().is_err());
        // 日滚动后重新计数。
        {
            let mut state = guard.inner.state.lock().unwrap();
            state.day_index = state.day_index.saturating_sub(1);
        }
        assert!(guard.check_daily_budget().is_ok());
    }

    #[tokio::test]
    async fn window_not_polluted_when_rate_rejected_and_concurrency_recovers() {
        let guard = OutboundGuard::with_limits(1, 10, 5, Duration::from_secs(30));
        let held = guard.acquire("node-a").await.unwrap();
        // 第二把许可拿不到，但由于是并发满而非速率满，不应写入速率窗口；
        // 用短超时验证不会占用槽位。
        let retry = tokio::time::timeout(Duration::from_millis(50), guard.acquire("node-b")).await;
        assert!(retry.is_err(), "外层短超时内应仍在排队");
        drop(held);
        let next = tokio::time::timeout(Duration::from_secs(1), guard.acquire("node-b"))
            .await
            .expect("释放后应立即拿到许可")
            .unwrap();
        assert_eq!(guard.inner.state.lock().unwrap().window.len(), 2);
        drop(next);
        assert_eq!(guard.inner.state.lock().unwrap().active, 0);
    }

    #[tokio::test]
    async fn cooldown_expiry_resets_failure_budget_and_update_limits_applies() {
        let guard = OutboundGuard::with_limits(1, 100, 2, Duration::from_millis(10));
        guard.record_failure("node-x");
        guard.record_failure("node-x");
        assert!(guard.acquire("node-x").await.is_err());
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(guard.acquire("node-x").await.is_ok());
        // 冷却后只失败 1 次（< threshold=2）不应立刻再熔断。
        guard.record_failure("node-x");
        assert!(guard.acquire("node-x").await.is_ok());
        guard.record_failure("node-x");
        assert!(guard.acquire("node-x").await.is_err());

        guard.update_limits(3, 55, 9);
        assert_eq!(guard.max_concurrent(), 3);
        assert_eq!(guard.rate_limit_per_min(), 55);
        guard.update_limits(1, 55, 0);
    }
}
