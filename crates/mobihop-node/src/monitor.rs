//! 云监测台：节点向免费 Worker 上报心跳（默认关闭）。
//!
//! 设计：
//! - 仅在配置了 `monitoring_endpoint` + `monitoring_token` 时启用；
//! - 后台任务按 `monitoring_interval_ms`（默认 30s，最低 5s）周期 POST `/heartbeat`；
//! - 失败只记日志，不阻断组网；token 不进日志；
//! - 遥测从只读 `NodeView` 快照取值，绝不额外探测/写数据面。

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use mhop_rpc::model::MonitoringStatusSnapshot;
use mhop_rpc::server::NodeView;
use serde::Serialize;
use tokio::time;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Serialize)]
struct Heartbeat<'a> {
    node_id: &'a str,
    alias: Option<&'a str>,
    virtual_ipv4: Option<String>,
    version: &'static str,
    online: bool,
    path_tier: &'static str,
    relay_connected: bool,
    direct_peers: usize,
    relay_peers: usize,
    total_peers: usize,
    tx_bytes: u64,
    rx_bytes: u64,
    avg_rtt_ms: Option<u64>,
    p95_rtt_ms: Option<u64>,
    uptime_s: u64,
}

/// 由下一跳判定对端路径档位；与 RPC 状态页的“实测/推导”口径保持一致。
pub fn classify_peer(view: &dyn NodeView, peer: mobihop_proto::NodeId) -> Option<&'static str> {
    let next = view.next_hop(peer)?;
    if next == peer {
        Some("direct")
    } else {
        Some("relay")
    }
}

/// 失败后的重试间隔：指数退避，封顶 5 分钟；成功立即复位。
pub fn backoff_delay(base: Duration, failures: u32) -> Duration {
    let cap = Duration::from_secs(300);
    let factor = 1u32 << failures.min(4);
    base.saturating_mul(factor).min(cap)
}

pub fn tier_for(direct: usize, relay: usize) -> &'static str {
    match (direct > 0, relay > 0) {
        (true, false) => "direct",
        (false, true) => "relay",
        (true, true) => "mixed",
        (false, false) => "unknown",
    }
}

async fn telemetry(
    view: &dyn NodeView,
) -> (usize, usize, u64, u64, (Option<u64>, Option<u64>), u64) {
    let descriptors = view.descriptors().await;
    let (mut direct, mut relay) = (0usize, 0usize);
    for desc in descriptors {
        if desc.node_id == view.node_id() {
            continue;
        }
        match classify_peer(view, desc.node_id) {
            Some("direct") => direct += 1,
            Some(_) => relay += 1,
            None => {}
        }
    }
    let (tx, rx) = view.traffic();
    let rtt = match view.monitor_rtt().await {
        Some((avg, p95)) if avg > 0.0 || p95 > 0.0 => {
            (Some(avg.round() as u64), Some(p95.round() as u64))
        }
        _ => (None, None),
    };
    (direct, relay, tx, rx, rtt, view.uptime_secs())
}

pub fn spawn(
    endpoint: String,
    token: String,
    interval_ms: u64,
    node_id: String,
    alias: Option<String>,
    virtual_ipv4: Option<String>,
    view: Arc<dyn NodeView>,
) -> MonitorHandle {
    let status = Arc::new(Mutex::new(MonitoringStatusSnapshot {
        enabled: true,
        endpoint: Some(endpoint.clone()),
        interval_secs: (interval_ms / 1000).clamp(5, 3600),
        last_ok_ms: None,
        last_error: None,
        consecutive_failures: 0,
    }));
    spawn_with_status(
        tokio::runtime::Handle::current(),
        endpoint,
        token,
        interval_ms,
        node_id,
        alias,
        virtual_ipv4,
        view,
        status,
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_with_status(
    runtime: tokio::runtime::Handle,
    endpoint: String,
    token: String,
    interval_ms: u64,
    node_id: String,
    alias: Option<String>,
    virtual_ipv4: Option<String>,
    view: Arc<dyn NodeView>,
    status: Arc<Mutex<MonitoringStatusSnapshot>>,
) -> MonitorHandle {
    let interval = Duration::from_millis(interval_ms.max(5000));
    // `Notify::notify_one` 在没有等待者时保留一个许可，因此「先停机再进循环」也不会丢信号。
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let handle = MonitorHandle {
        shutdown: shutdown.clone(),
    };
    runtime.spawn(async move {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "monitor: http client init failed");
                if let Ok(mut s) = status.lock() {
                    s.last_error = Some(format!("HTTP 客户端初始化失败：{e}"));
                }
                return;
            }
        };
        let url = format!("{}/heartbeat", endpoint.trim_end_matches('/'));
        let mut tick = time::interval(interval);
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut failures: u32 = 0;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                // 停机：跳出循环，走一次「离线」上报。
                _ = shutdown.notified() => {
                    report_offline(&client, &url, &token, &node_id).await;
                    return;
                }
            }
            let (direct, relay, tx, rx, (avg_rtt, p95_rtt), uptime) =
                telemetry(view.as_ref()).await;
            let hb = Heartbeat {
                node_id: &node_id,
                alias: alias.as_deref(),
                virtual_ipv4: virtual_ipv4.clone(),
                version: env!("CARGO_PKG_VERSION"),
                online: true,
                path_tier: tier_for(direct, relay),
                relay_connected: relay > 0,
                direct_peers: direct,
                relay_peers: relay,
                total_peers: direct + relay,
                tx_bytes: tx,
                rx_bytes: rx,
                avg_rtt_ms: avg_rtt,
                p95_rtt_ms: p95_rtt,
                uptime_s: uptime,
            };
            match client
                .post(&url)
                .header("X-Monitor-Token", &token)
                .json(&hb)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    failures = 0;
                    if let Ok(mut s) = status.lock() {
                        s.last_ok_ms = Some(now_ms());
                        s.last_error = None;
                        s.consecutive_failures = 0;
                    }
                    tracing::debug!(node_id = %node_id, "monitor heartbeat ok");
                }
                Ok(resp) => {
                    failures = failures.saturating_add(1);
                    let msg = format!("云监测台拒绝上报（HTTP {}）", resp.status().as_u16());
                    if let Ok(mut s) = status.lock() {
                        s.last_error = Some(msg);
                        s.consecutive_failures = failures;
                    }
                    tracing::warn!(status = %resp.status(), "monitor heartbeat rejected");
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let msg = format!("云监测上报失败：{e}");
                    if let Ok(mut s) = status.lock() {
                        s.last_error = Some(msg);
                        s.consecutive_failures = failures;
                    }
                    tracing::warn!(error = %e, "monitor heartbeat failed");
                }
            }
            if failures > 0 {
                // 401/429/断网都不刷屏：退避后重试，恢复即回到正常周期。
                let delay = backoff_delay(interval, failures);
                tracing::warn!(
                    seconds = delay.as_secs(),
                    failures,
                    "monitor heartbeat retry delayed"
                );
                tokio::select! {
                    _ = time::sleep(delay) => {}
                    _ = shutdown.notified() => {
                        report_offline(&client, &url, &token, &node_id).await;
                        return;
                    }
                }
            }
        }
    });
    handle
}

/// 可热启停、可观测运行态的云监测管理器（供节点启动与配置热加载共用）。
#[derive(Clone)]
pub struct MonitorManager {
    runtime: tokio::runtime::Handle,
    node_id: String,
    alias: Option<String>,
    virtual_ipv4: Option<String>,
    view: Arc<dyn NodeView>,
    active: Arc<Mutex<Option<MonitorHandle>>>,
    status: Arc<Mutex<MonitoringStatusSnapshot>>,
}

impl MonitorManager {
    pub fn new(
        config: &crate::config::Config,
        node_id: String,
        alias: Option<String>,
        virtual_ipv4: Option<String>,
        view: Arc<dyn NodeView>,
    ) -> Self {
        let mgr = Self {
            runtime: tokio::runtime::Handle::current(),
            node_id,
            alias,
            virtual_ipv4,
            view,
            active: Arc::new(Mutex::new(None)),
            status: Arc::new(Mutex::new(MonitoringStatusSnapshot {
                enabled: false,
                endpoint: config.monitoring_endpoint.clone(),
                interval_secs: config.monitoring_interval_secs(),
                last_ok_ms: None,
                last_error: None,
                consecutive_failures: 0,
            })),
        };
        mgr.apply_config(config);
        mgr
    }

    /// 热应用新的云监测配置（无需重启节点）。
    pub fn apply_config(&self, config: &crate::config::Config) {
        if let Some(old) = self.active.lock().unwrap_or_else(|e| e.into_inner()).take() {
            old.shutdown();
        }
        let interval_secs = config.monitoring_interval_secs();
        let endpoint = config
            .monitoring_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let token = config
            .monitoring_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let enabled = config.monitoring_effective_enabled();
        {
            let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
            s.enabled = enabled;
            s.endpoint = endpoint.clone();
            s.interval_secs = interval_secs;
            s.last_error = None;
            s.consecutive_failures = 0;
            if !enabled {
                s.last_ok_ms = None;
            }
        }
        if enabled {
            if let (Some(ep), Some(tok)) = (endpoint, token) {
                let handle = spawn_with_status(
                    self.runtime.clone(),
                    ep,
                    tok,
                    interval_secs * 1000,
                    self.node_id.clone(),
                    self.alias.clone(),
                    self.virtual_ipv4.clone(),
                    self.view.clone(),
                    self.status.clone(),
                );
                *self.active.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
                tracing::info!(interval_secs, "云监测自动上报已热启用");
            }
        } else {
            tracing::info!("云监测自动上报已停用");
        }
    }

    pub fn snapshot(&self) -> MonitoringStatusSnapshot {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn shutdown(&self) {
        if let Some(old) = self.active.lock().unwrap_or_else(|e| e.into_inner()).take() {
            old.shutdown();
        }
    }
}

/// 优雅停机句柄：调用 `shutdown()` 会让心跳任务停止并补发一次 `online=false`。
#[derive(Clone)]
pub struct MonitorHandle {
    shutdown: Arc<tokio::sync::Notify>,
}

impl MonitorHandle {
    /// 触发停机；`Notify` 只保留一个许可，重复调用不会重复发离线心跳。
    pub fn shutdown(&self) -> bool {
        self.shutdown.notify_one();
        true
    }
}

/// 停机时补发一次 `online=false`，让面板立刻把设备标为离线（不等 90 s 超时）。
async fn report_offline(client: &reqwest::Client, url: &str, token: &str, node_id: &str) {
    let body = serde_json::json!({
        "node_id": node_id,
        "version": env!("CARGO_PKG_VERSION"),
        "online": false,
    });
    match client
        .post(url)
        .header("X-Monitor-Token", token)
        .json(&body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            tracing::info!(node_id = %node_id, "monitor 已上报离线");
        }
        Ok(resp) => {
            tracing::warn!(status = %resp.status(), "monitor 离线上报被拒绝");
        }
        Err(e) => {
            tracing::warn!(error = %e, "monitor 离线上报失败");
        }
    }
}

pub fn maybe_spawn(
    config: &crate::config::Config,
    node_id: String,
    alias: Option<String>,
    virtual_ipv4: Option<String>,
    view: Arc<dyn NodeView>,
) -> Option<MonitorHandle> {
    if !config.monitoring_effective_enabled() {
        return None;
    }
    let endpoint = match config.monitoring_endpoint.as_ref() {
        Some(e) if !e.trim().is_empty() => e.clone(),
        _ => return None,
    };
    let token = match config.monitoring_token.as_ref() {
        Some(t) if !t.trim().is_empty() => t.clone(),
        _ => {
            tracing::warn!("monitoring_endpoint set but monitoring_token missing; disabled");
            return None;
        }
    };
    let interval = config.monitoring_interval_ms.unwrap_or(30_000);
    let handle = spawn(
        endpoint,
        token,
        interval,
        node_id,
        alias,
        virtual_ipv4,
        view,
    );
    tracing::info!("云监测上报已启用");
    Some(handle)
}

#[allow(dead_code)]
pub fn _ensure_result(_: Result<()>) {}

#[cfg(test)]
mod tests {
    use super::{backoff_delay, tier_for, MonitorHandle};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn backoff_is_exponential_and_capped() {
        let base = Duration::from_secs(30);
        assert_eq!(backoff_delay(base, 0), base);
        assert_eq!(backoff_delay(base, 1), Duration::from_secs(60));
        assert_eq!(backoff_delay(base, 3), Duration::from_secs(240));
        assert_eq!(backoff_delay(base, 9), Duration::from_secs(300));
    }

    #[test]
    fn tier_is_derived_from_peer_mix() {
        assert_eq!(tier_for(0, 0), "unknown");
        assert_eq!(tier_for(2, 0), "direct");
        assert_eq!(tier_for(0, 2), "relay");
        assert_eq!(tier_for(1, 1), "mixed");
    }

    #[tokio::test]
    async fn shutdown_handle_notifies_once() {
        let handle = MonitorHandle {
            shutdown: Arc::new(tokio::sync::Notify::new()),
        };
        // 停机信号必须能被等待方收到（Notify 在无等待者时保留许可）。
        let notified = handle.shutdown.clone().notified_owned();
        assert!(handle.shutdown());
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("shutdown notification should be delivered");
    }
}
