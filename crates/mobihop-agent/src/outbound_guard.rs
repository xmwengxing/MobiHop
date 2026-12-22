//! Phase 3：统一的本地出站调用保护（MCP 桥接与调度任务共用）。
//!
//! 三件事：并发上限（背压）、每分钟速率窗口、按目标的熔断冷却。
//! 所有跨网工具调用（MCP `tools/call` 与调度器任务）都必须先拿到许可再发帧，
//! 避免 UI/定时任务绕过各自的限制把数据面打满。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const RATE_WINDOW: Duration = Duration::from_secs(60);

pub struct OutboundGuard {
    max_concurrent: usize,
    rate_limit_per_min: u32,
    failure_threshold: u32,
    cooldown: Duration,
    sem: Arc<Semaphore>,
    window: Mutex<VecDeque<Instant>>,
    failures: AtomicU32,
    circuit: Mutex<HashMap<String, (u32, Option<Instant>)>>,
}

/// RAII 并发许可：drop 时由内部 permit 自动归还信号量。
pub struct OutboundPermit {
    _permit: OwnedSemaphorePermit,
}

impl OutboundGuard {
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
        let max_concurrent = max_concurrent.max(1);
        Arc::new(Self {
            max_concurrent,
            rate_limit_per_min: rate_limit_per_min.max(1),
            failure_threshold: failure_threshold.max(1),
            cooldown,
            sem: Arc::new(Semaphore::new(max_concurrent)),
            window: Mutex::new(VecDeque::new()),
            failures: AtomicU32::new(0),
            circuit: Mutex::new(HashMap::new()),
        })
    }

    /// 申请一次出站许可；目标处于熔断冷却期、超过速率窗口或并发排队超时都会失败。
    pub async fn acquire(&self, target: &str) -> Result<OutboundPermit, String> {
        let now = Instant::now();
        {
            let circuit = self.circuit.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, Some(until))) = circuit.get(target) {
                if *until > now {
                    return Err("目标近期连续调用失败，出站保护熔断中，请稍后重试".into());
                }
            }
        }
        {
            let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
            while window
                .front()
                .is_some_and(|at| now.duration_since(*at) >= RATE_WINDOW)
            {
                window.pop_front();
            }
            if window.len() >= self.rate_limit_per_min as usize {
                return Err(format!(
                    "本地出站调用超过每分钟上限（{}），请稍后重试",
                    self.rate_limit_per_min
                ));
            }
            window.push_back(now);
        }
        let permit =
            tokio::time::timeout(Duration::from_secs(30), self.sem.clone().acquire_owned())
                .await
                .map_err(|_| format!("本地出站并发已满（上限 {}）", self.max_concurrent))?
                .map_err(|_| "出站保护器已关闭".to_string())?;
        Ok(OutboundPermit { _permit: permit })
    }

    pub fn record_success(&self, target: &str) {
        self.failures.store(0, Ordering::Relaxed);
        self.circuit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(target);
    }

    pub fn record_failure(&self, target: &str) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        let mut circuit = self.circuit.lock().unwrap_or_else(|e| e.into_inner());
        let entry = circuit.entry(target.to_string()).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= self.failure_threshold {
            entry.1 = Some(Instant::now() + self.cooldown);
        }
    }

    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    pub fn rate_limit_per_min(&self) -> u32 {
        self.rate_limit_per_min
    }
}

impl Default for OutboundGuard {
    fn default() -> Self {
        Self {
            max_concurrent: 8,
            rate_limit_per_min: 120,
            failure_threshold: 5,
            cooldown: Duration::from_secs(30),
            sem: Arc::new(Semaphore::new(8)),
            window: Mutex::new(VecDeque::new()),
            failures: AtomicU32::new(0),
            circuit: Mutex::new(HashMap::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rate_limit_and_circuit_open_are_enforced() {
        let guard = OutboundGuard::with_limits(2, 3, 2, Duration::from_secs(60));
        for _ in 0..3 {
            let _permit = guard.acquire("node-a").await.unwrap();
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
}
