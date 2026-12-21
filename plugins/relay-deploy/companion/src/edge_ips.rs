//! Cloudflare 边缘优选 IP 引擎（Phase 2）。
//!
//! 职责：
//! 1. 内置来自 内置清单（`sources-builtin.json`）的候选来源清单（IP / 域名 / API 源），
//!    同时支持用户自定义候选 IP 列表与自定义 HTTPS 来源 URL（均受 SSRF 与公网 IP 校验保护）；
//! 2. 分阶段真连接探测：
//!    - 阶段一：并发 TCP 握手初筛，快速淘汰不可达或高延迟 IP；
//!    - 阶段二：携带真实边缘中继域名做 TLS(SNI) + HTTP `GET /health` 实连验证，
//!      提取 `cf-ray` 机房代码（如 `HKG` / `SIN` / `NRT` / `LAX`），确保选出的 IP
//!      真能路由到用户的 MobiHop 盲中继 Worker（而非租户专用或风控失效 IP）；
//! 3. 将优选结果持久化到 `<data_dir>/edge-preferred-ips.json`，支持上限（1–200）与三种覆盖规则
//!    （`mergeFastest` / `replace` / `appendKeepPinned`）以及手工置顶与增删，供「网络管理 →
//!    WSS 边缘房间 → 固定连接 IP」直接下拉选择。

// 与 Core 共享的引擎实现；插件只用其中一部分导出函数。允许未使用的导出，
// 保持与 Core 逐字对齐，降低两边漂移风险。
#![allow(dead_code)]
// 与 Core 一致使用 rustls ring provider（该函数在当前 rustls 版本被标记 deprecated）。
#![allow(deprecated)]

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mhop_relay_contract::{
    EdgeIpSourceInfo, EdgePreferredIpClearRequest, EdgePreferredIpEntry,
    EdgePreferredIpEntryUpsertRequest, EdgePreferredIpPolicy, EdgePreferredIpPolicyUpdateRequest,
    EdgePreferredIpProbeRequest, EdgePreferredIpProbeResult, EdgePreferredIpStoreSnapshot,
    EdgePreferredOverwriteRule, RelayDeployError, DEFAULT_EDGE_IP_MAX_ENTRIES,
    MAX_EDGE_IP_MAX_ENTRIES, MIN_EDGE_IP_MAX_ENTRIES,
};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

const BUILTIN_SOURCES_JSON: &str = include_str!("../assets/edge-sources-builtin.json");

/// 竞速阶段的并发候选上限：主链接 + 显式备用镜像优先入围，其余顺序兜底
/// 。
const SOURCE_RACE_MAX: usize = 4;

const GITHUB_MIRRORS: &[&str] = &[
    "https://ghfast.top/",
    "https://ghproxy.net/",
    "https://gh-proxy.com/",
];

const SOURCE_MAX_BYTES: usize = 2 * 1024 * 1024;
const SOURCE_TIMEOUT_SECS: u64 = 10;
const DEFAULT_PORT: u16 = 443;
const DEFAULT_MAX_CANDIDATES: usize = 120;
const HARD_MAX_CANDIDATES: usize = 400;
const DEFAULT_CONCURRENCY: usize = 24;
const MAX_CONCURRENCY: usize = 64;
const DEFAULT_TCP_TIMEOUT_MS: u64 = 1_500;
const DEFAULT_HTTP_TIMEOUT_MS: u64 = 3_500;
const MAX_DOMAIN_RESOLVE_COUNT: usize = 24;
const MAX_IPS_PER_DOMAIN: usize = 6;

const DEFAULT_SPEED_TEST_URL: &str = "https://speed.cloudflare.com/__down?bytes=5242880";
const DEFAULT_SPEED_TOP_N: usize = 6;
const MAX_SPEED_TOP_N: usize = 20;
const DEFAULT_SPEED_CONNECTIONS: usize = 4;
const MAX_SPEED_CONNECTIONS: usize = 8;
const DEFAULT_SPEED_DURATION_MS: u64 = 5_000;
const MIN_SPEED_DURATION_MS: u64 = 2_000;
const MAX_SPEED_DURATION_MS: u64 = 10_000;
const SPEED_WARMUP_MS: u64 = 1_000;
const SPEED_WINDOW_MS: u64 = 400;
const SPEED_MIN_BYTES: u64 = 32 * 1024;

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
     (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

#[derive(Deserialize)]
struct BuiltinSourcesFile {
    // 行格式 [id, 名称, 主链接, 运营商?, 备用镜像?]；
    // 运营商列（index 3）本引擎不消费，只透传 mirrors（index 4）。
    sources: Vec<Vec<serde_json::Value>>,
}

fn builtin_row_parts(row: &[serde_json::Value]) -> Option<(String, String, String, Vec<String>)> {
    let id = row.first()?.as_str()?.to_string();
    let name = row.get(1)?.as_str()?.to_string();
    let url = row.get(2)?.as_str()?.to_string();
    let mirrors = match row.get(4) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    Some((id, name, url, mirrors))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedEdgeIpStore {
    #[serde(default = "default_store_version")]
    version: u32,
    #[serde(default)]
    updated_at_ms: u64,
    #[serde(default)]
    policy: EdgePreferredIpPolicy,
    #[serde(default)]
    entries: Vec<EdgePreferredIpEntry>,
}

fn default_store_version() -> u32 {
    1
}

impl Default for PersistedEdgeIpStore {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at_ms: 0,
            policy: EdgePreferredIpPolicy::default(),
            entries: Vec::new(),
        }
    }
}

impl From<PersistedEdgeIpStore> for EdgePreferredIpStoreSnapshot {
    fn from(value: PersistedEdgeIpStore) -> Self {
        Self {
            updated_at_ms: value.updated_at_ms,
            policy: value.policy,
            entries: value.entries,
        }
    }
}

/// 返回全部内置数据源清单（条数以资产文件为准）。
pub fn builtin_edge_ip_sources() -> &'static [EdgeIpSourceInfo] {
    static CACHE: OnceLock<Vec<EdgeIpSourceInfo>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let parsed: BuiltinSourcesFile = serde_json::from_str(BUILTIN_SOURCES_JSON)
            .expect("embedded edge-sources-builtin.json must be valid JSON");
        parsed
            .sources
            .iter()
            .filter_map(|row| builtin_row_parts(row))
            .map(|(id, name, url, mirrors)| {
                let category = if name.starts_with("域名·") {
                    "domain"
                } else if name.starts_with("API·") {
                    "api"
                } else {
                    "ip"
                }
                .to_string();
                EdgeIpSourceInfo {
                    id,
                    name,
                    url,
                    category,
                    mirrors,
                }
            })
            .collect()
    })
}

/// 边缘优选 IP 管理器（与 [`crate::relay_deploy::RelayDeployer`] 共享 `<data_dir>`）。
#[derive(Debug)]
pub struct EdgePreferredIpManager {
    data_dir: PathBuf,
    store_lock: Arc<Mutex<()>>,
    fetch_client: reqwest::Client,
}

impl EdgePreferredIpManager {
    pub fn new(data_dir: PathBuf) -> Result<Self, RelayDeployError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fetch_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(SOURCE_TIMEOUT_SECS))
            .redirect(RedirectPolicy::limited(3))
            .user_agent(BROWSER_USER_AGENT)
            .build()
            .map_err(|e| {
                RelayDeployError::Internal(format!("初始化优选源 HTTP 客户端失败: {e}"))
            })?;
        Ok(Self {
            data_dir,
            store_lock: Arc::new(Mutex::new(())),
            fetch_client,
        })
    }

    pub fn list_sources(&self) -> Vec<EdgeIpSourceInfo> {
        builtin_edge_ip_sources().to_vec()
    }

    pub fn get_store(&self) -> EdgePreferredIpStoreSnapshot {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_store_unlocked().into()
    }

    pub fn update_policy(
        &self,
        request: EdgePreferredIpPolicyUpdateRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "修改优选 IP 清单策略请显式传 confirm=true".into(),
            ));
        }
        let max_entries = validate_max_entries(request.max_entries)?;
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = self.load_store_unlocked();
        store.policy = EdgePreferredIpPolicy {
            max_entries,
            overwrite_rule: request.overwrite_rule,
        };
        store.entries = trim_entries(store.entries, max_entries);
        store.updated_at_ms = now_ms();
        self.save_store_unlocked(&store)?;
        Ok(store.into())
    }

    pub fn upsert_entry(
        &self,
        request: EdgePreferredIpEntryUpsertRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "修改优选 IP 清单请显式传 confirm=true".into(),
            ));
        }
        let parsed_ip: IpAddr = request.ip.trim().parse().map_err(|_| {
            RelayDeployError::BadRequest(format!("不是合法的 IP 地址：{}", request.ip.trim()))
        })?;
        if !is_public_ip(parsed_ip) {
            return Err(RelayDeployError::BadRequest(format!(
                "不允许添加内网或保留 IP：{parsed_ip}"
            )));
        }
        let ip = parsed_ip.to_string();
        let port = request.port.unwrap_or(DEFAULT_PORT);
        if port == 0 {
            return Err(RelayDeployError::BadRequest(
                "端口号必须在 1–65535 之间".into(),
            ));
        }
        let has_note = request.note.is_some();
        let note = request
            .note
            .map(|n| n.trim().chars().take(64).collect::<String>())
            .filter(|n| !n.is_empty());

        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = self.load_store_unlocked();
        let now = now_ms();
        if let Some(existing) = store.entries.iter_mut().find(|e| e.ip == ip) {
            if let Some(p) = request.port {
                existing.port = p;
            }
            if has_note {
                existing.note = note;
            }
            if let Some(pinned) = request.pinned {
                existing.pinned = pinned;
            }
            if existing.tested_at_ms == 0 {
                existing.tested_at_ms = now;
            }
        } else {
            store.entries.push(EdgePreferredIpEntry {
                ip,
                port,
                colo: None,
                tcp_ms: None,
                http_ms: None,
                steady_mbps: None,
                peak_mbps: None,
                speed_bytes: None,
                target_domain: None,
                source: "manual".into(),
                note,
                pinned: request.pinned.unwrap_or(true),
                tested_at_ms: now,
            });
        }
        store.entries = trim_entries(store.entries, store.policy.max_entries);
        store.updated_at_ms = now;
        self.save_store_unlocked(&store)?;
        Ok(store.into())
    }

    pub fn delete_entry(&self, ip: &str) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        let target = ip.trim();
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = self.load_store_unlocked();
        let before = store.entries.len();
        store.entries.retain(|e| e.ip != target);
        if store.entries.len() == before {
            return Err(RelayDeployError::BadRequest(format!(
                "未找到优选 IP 条目：{target}"
            )));
        }
        store.updated_at_ms = now_ms();
        self.save_store_unlocked(&store)?;
        Ok(store.into())
    }

    pub fn clear_entries(
        &self,
        request: EdgePreferredIpClearRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "清空优选 IP 清单请显式传 confirm=true".into(),
            ));
        }
        let keep_pinned = request.keep_pinned.unwrap_or(true);
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = self.load_store_unlocked();
        if keep_pinned {
            store.entries.retain(|e| e.pinned);
        } else {
            store.entries.clear();
        }
        store.updated_at_ms = now_ms();
        self.save_store_unlocked(&store)?;
        Ok(store.into())
    }

    /// 执行一次完整的边缘优选 IP 采集与分阶段真连接探测。
    pub async fn probe(
        &self,
        request: EdgePreferredIpProbeRequest,
    ) -> Result<EdgePreferredIpProbeResult, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "开始优选 IP 探测会发起外部网络请求，请显式传 confirm=true".into(),
            ));
        }
        let started = Instant::now();
        let target_domain = normalize_target_domain(&request.target_domain)?;
        let port = request.port.unwrap_or(DEFAULT_PORT);
        if port == 0 {
            return Err(RelayDeployError::BadRequest(
                "端口号必须在 1–65535 之间".into(),
            ));
        }
        let max_candidates = request
            .max_candidates
            .unwrap_or(DEFAULT_MAX_CANDIDATES)
            .clamp(1, HARD_MAX_CANDIDATES);
        let concurrency = request
            .concurrency
            .unwrap_or(DEFAULT_CONCURRENCY)
            .clamp(1, MAX_CONCURRENCY);
        let tcp_timeout = Duration::from_millis(
            request
                .tcp_timeout_ms
                .unwrap_or(DEFAULT_TCP_TIMEOUT_MS)
                .clamp(300, 10_000),
        );
        let http_timeout = Duration::from_millis(
            request
                .http_timeout_ms
                .unwrap_or(DEFAULT_HTTP_TIMEOUT_MS)
                .clamp(500, 15_000),
        );
        let should_save = request.save.unwrap_or(true);

        let override_max = match request.max_entries {
            Some(v) => Some(validate_max_entries(v)?),
            None => None,
        };

        let mut warnings: Vec<String> = Vec::new();
        let mut candidates: Vec<RawCandidate> = Vec::new();
        let mut domain_candidates: Vec<(String, String)> = Vec::new();

        // 1) 解析自定义候选 IP / 域名文本。
        if !request.custom_candidates.trim().is_empty() {
            let parsed = parse_candidates_text(&request.custom_candidates, "custom", port);
            candidates.extend(parsed.ips);
            domain_candidates.extend(parsed.domains);
        }

        // 2) 组装待拉取的外部源列表（内置选中源 + 自定义 HTTPS 源）。
        let builtin_map: HashMap<&str, &EdgeIpSourceInfo> = builtin_edge_ip_sources()
            .iter()
            .map(|s| (s.id.as_str(), s))
            .collect();

        // 待拉取目标：(源 ID, 主链接（日志/去重）, 候选链接集)。无默认推荐勾选，
        // 必须显式选中内置源或填写自定义源/候选（全空时下方按既有语义报错）。
        let mut fetch_targets: Vec<(String, String, Vec<String>)> = Vec::new();
        let mut seen_urls: HashSet<String> = HashSet::new();

        for id in &request.source_ids {
            if let Some(src) = builtin_map.get(id.trim()) {
                if seen_urls.insert(src.url.clone()) {
                    fetch_targets.push((
                        src.id.clone(),
                        src.url.clone(),
                        source_candidates(&src.url, &src.mirrors),
                    ));
                }
            } else {
                warnings.push(format!("已忽略未知的内置数据源 ID：{id}"));
            }
        }

        for raw_url in &request.custom_source_urls {
            let trimmed = raw_url.trim();
            if trimmed.is_empty() {
                continue;
            }
            match validate_source_url(trimmed) {
                Ok(clean) => {
                    if seen_urls.insert(clean.clone()) {
                        fetch_targets.push((
                            "custom-url".into(),
                            clean.clone(),
                            source_candidates(&clean, &[]),
                        ));
                    }
                }
                Err(msg) => {
                    warnings.push(format!("已拒绝自定义来源 URL（{trimmed}）：{msg}"));
                }
            }
        }

        // 3) 并发拉取外部来源清单（信号量限源级并发；单源失败只记警告，不中断整体优选）。
        let mut sources_fetched = 0usize;
        let mut sources_failed = 0usize;
        if !fetch_targets.is_empty() {
            let sem = Arc::new(Semaphore::new(6));
            let mut handles = Vec::with_capacity(fetch_targets.len());
            for (src_id, url, candidates) in fetch_targets {
                let client = self.fetch_client.clone();
                let sem = Arc::clone(&sem);
                handles.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await.ok()?;
                    let res = fetch_source_text(&client, &candidates).await;
                    Some((src_id, url, res))
                }));
            }
            for h in handles {
                if let Ok(Some((src_id, url, res))) = h.await {
                    match res {
                        Ok(text) => {
                            sources_fetched += 1;
                            let parsed = parse_candidates_text(&text, &src_id, port);
                            candidates.extend(parsed.ips);
                            domain_candidates.extend(parsed.domains);
                        }
                        Err(err) => {
                            sources_failed += 1;
                            warnings.push(format!(
                                "拉取数据源 {src_id}（{}）失败：{err}",
                                sanitize_url_for_log(&url)
                            ));
                        }
                    }
                }
            }
        }

        // 4) 解析域名型源产出的域名（带上限，防止 DNS 风暴）。
        if !domain_candidates.is_empty() && candidates.len() < max_candidates {
            let mut seen_domains = HashSet::new();
            let unique_domains: Vec<(String, String)> = domain_candidates
                .into_iter()
                .filter(|(d, _)| seen_domains.insert(d.clone()))
                .take(MAX_DOMAIN_RESOLVE_COUNT)
                .collect();
            let sem = Arc::new(Semaphore::new(8));
            let mut handles = Vec::with_capacity(unique_domains.len());
            for (domain, src_id) in unique_domains {
                let sem = Arc::clone(&sem);
                handles.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await.ok()?;
                    let addrs = tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::lookup_host((domain.as_str(), port)),
                    )
                    .await
                    .ok()?
                    .ok()?;
                    let resolved: Vec<RawCandidate> = addrs
                        .map(|sa| sa.ip())
                        .filter(|ip| is_public_ip(*ip))
                        .take(MAX_IPS_PER_DOMAIN)
                        .map(|ip| RawCandidate {
                            ip,
                            port,
                            source: src_id.clone(),
                            note: Some(domain.clone()),
                        })
                        .collect();
                    Some(resolved)
                }));
            }
            for h in handles {
                if let Ok(Some(list)) = h.await {
                    candidates.extend(list);
                }
            }
        }

        // 5) 按 IP 去重并截断至 max_candidates。
        let mut deduped: Vec<RawCandidate> = Vec::new();
        let mut seen_ips: HashSet<IpAddr> = HashSet::new();
        for c in candidates {
            if is_public_ip(c.ip) && seen_ips.insert(c.ip) {
                deduped.push(c);
            }
        }
        let raw_candidates = deduped.len();
        if raw_candidates == 0 {
            let store = self.get_store();
            return Err(RelayDeployError::BadRequest(if sources_failed > 0 {
                format!(
                    "未能从选中的数据源获取到任何有效公网候选 IP（{sources_failed} 个源拉取失败）。请尝试勾选其他数据源或填写自定义候选 IP。"
                )
            } else {
                let _ = store;
                "未提供有效公网候选 IP（请勾选至少一条数据源，或在自定义候选列表中粘贴公网 IP）。"
                    .into()
            }));
        }
        if deduped.len() > max_candidates {
            warnings.push(format!(
                "共去重收集 {raw_candidates} 个候选 IP，本次按上限截取前 {max_candidates} 个参与探测。"
            ));
            deduped.truncate(max_candidates);
        }

        // 6) 阶段一：并发 TCP 握手初筛。
        let tcp_sem = Arc::new(Semaphore::new(concurrency));
        let mut tcp_handles = Vec::with_capacity(deduped.len());
        for cand in deduped {
            let sem = Arc::clone(&tcp_sem);
            tcp_handles.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let t0 = Instant::now();
                let addr = SocketAddr::new(cand.ip, cand.port);
                let ok = tokio::time::timeout(tcp_timeout, tokio::net::TcpStream::connect(addr))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .is_some();
                if ok {
                    let tcp_ms = t0.elapsed().as_millis().max(1) as u64;
                    Some((cand, tcp_ms))
                } else {
                    None
                }
            }));
        }

        let mut tcp_survivors: Vec<(RawCandidate, u64)> = Vec::new();
        for h in tcp_handles {
            if let Ok(Some(item)) = h.await {
                tcp_survivors.push(item);
            }
        }
        tcp_survivors.sort_by_key(|(_, ms)| *ms);
        let tcp_passed = tcp_survivors.len();

        // 7) 阶段二：带目标域名 SNI 的真实 TLS + HTTP `/health` 验证。
        let current_max = override_max.unwrap_or_else(|| self.get_store().policy.max_entries);
        let stage2_limit = (current_max.saturating_mul(3)).clamp(16, 48);
        tcp_survivors.truncate(stage2_limit);

        let http_sem = Arc::new(Semaphore::new(concurrency.min(16)));
        let mut http_handles = Vec::with_capacity(tcp_survivors.len());
        for (cand, tcp_ms) in tcp_survivors {
            let sem = Arc::clone(&http_sem);
            let domain = target_domain.clone();
            http_handles.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                probe_http_health(cand, tcp_ms, &domain, http_timeout).await
            }));
        }

        let mut results: Vec<EdgePreferredIpEntry> = Vec::new();
        for h in http_handles {
            if let Ok(Some(entry)) = h.await {
                results.push(entry);
            }
        }
        results.sort_by_key(|e| {
            (
                e.http_ms.unwrap_or(u64::MAX),
                e.tcp_ms.unwrap_or(u64::MAX),
                e.ip.clone(),
            )
        });
        let http_passed = results.len();
        if http_passed == 0 {
            warnings.push(format!(
                "TCP 阶段通过 {tcp_passed} 个候选，但均未通过 https://{target_domain}/health 的 TLS(SNI) 实连验证；请确认验证域名指向正常运行的 Cloudflare 盲中继或换一批数据源重试。"
            ));
        }

        // 7.5) 可选阶段三：仅对通过阶段二 `/health` 校验的前 N 个候选逐个执行多流下行带宽压测
        // （串行跑每个 IP、单 IP 内并发多连接，避免多 IP 互相抢占本机下行带宽导致测速失真）。
        let mut speed_tested = 0usize;
        let mut speed_passed = 0usize;
        if request.speed_test && !results.is_empty() {
            let raw_speed_url = request
                .speed_test_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_SPEED_TEST_URL);
            let speed_url = validate_source_url(raw_speed_url).map_err(|msg| {
                RelayDeployError::BadRequest(format!(
                    "下行压测 URL 不合法（{raw_speed_url}）：{msg}"
                ))
            })?;
            let speed_host = reqwest::Url::parse(&speed_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .ok_or_else(|| RelayDeployError::BadRequest("下行压测 URL 缺少主机名".into()))?;
            let speed_top_n = request
                .speed_top_n
                .unwrap_or(DEFAULT_SPEED_TOP_N)
                .clamp(1, MAX_SPEED_TOP_N)
                .min(results.len());
            let speed_conns = request
                .speed_connections
                .unwrap_or(DEFAULT_SPEED_CONNECTIONS)
                .clamp(1, MAX_SPEED_CONNECTIONS);
            let speed_duration = Duration::from_millis(
                request
                    .speed_duration_ms
                    .unwrap_or(DEFAULT_SPEED_DURATION_MS)
                    .clamp(MIN_SPEED_DURATION_MS, MAX_SPEED_DURATION_MS),
            );

            for entry in results.iter_mut().take(speed_top_n) {
                let Ok(ip) = entry.ip.parse::<IpAddr>() else {
                    continue;
                };
                speed_tested += 1;
                if let Some((steady, peak, bytes)) = measure_ip_throughput(
                    ip,
                    entry.port,
                    &speed_url,
                    &speed_host,
                    speed_conns,
                    speed_duration,
                )
                .await
                {
                    entry.steady_mbps = Some(steady);
                    entry.peak_mbps = Some(peak);
                    entry.speed_bytes = Some(bytes);
                    entry.tested_at_ms = now_ms();
                    speed_passed += 1;
                }
            }

            if speed_passed == 0 {
                warnings.push(format!(
                    "阶段三多流下行压测了 {speed_tested} 个候选，但未获取到有效稳态速度（可能被链路限速或压测端点不可达）；已保留阶段二延迟排序结果。"
                ));
            }

            results.sort_by(compare_entries_for_rank);
        }

        // 8) 按上限与覆盖规则持久化到本地优选清单。
        let store_snapshot = if should_save {
            let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut store = self.load_store_unlocked();
            if let Some(m) = override_max {
                store.policy.max_entries = m;
            }
            if let Some(rule) = request.overwrite_rule {
                store.policy.overwrite_rule = rule;
            }
            if !results.is_empty() {
                store.entries = merge_preferred_entries(store.entries, &results, &store.policy);
                store.updated_at_ms = now_ms();
            } else if override_max.is_some() || request.overwrite_rule.is_some() {
                store.entries = trim_entries(store.entries, store.policy.max_entries);
                store.updated_at_ms = now_ms();
            }
            self.save_store_unlocked(&store)?;
            store.into()
        } else {
            self.get_store()
        };

        Ok(EdgePreferredIpProbeResult {
            ok: true,
            target_domain,
            port,
            sources_fetched,
            sources_failed,
            raw_candidates,
            tcp_passed,
            http_passed,
            speed_tested,
            speed_passed,
            duration_ms: started.elapsed().as_millis() as u64,
            results,
            store: store_snapshot,
            warnings,
        })
    }

    fn store_path(&self) -> PathBuf {
        self.data_dir.join("edge-preferred-ips.json")
    }

    fn load_store_unlocked(&self) -> PersistedEdgeIpStore {
        let path = self.store_path();
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return PersistedEdgeIpStore::default();
        };
        let mut parsed: PersistedEdgeIpStore = serde_json::from_str(&raw).unwrap_or_default();
        parsed.policy.max_entries = parsed
            .policy
            .max_entries
            .clamp(MIN_EDGE_IP_MAX_ENTRIES, MAX_EDGE_IP_MAX_ENTRIES);
        parsed
    }

    fn save_store_unlocked(&self, store: &PersistedEdgeIpStore) -> Result<(), RelayDeployError> {
        std::fs::create_dir_all(&self.data_dir)
            .map_err(|e| RelayDeployError::Internal(format!("创建优选 IP 目录失败: {e}")))?;
        let path = self.store_path();
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(store)
            .map_err(|e| RelayDeployError::Internal(format!("序列化优选 IP 清单失败: {e}")))?;
        std::fs::write(&tmp, data)
            .map_err(|e| RelayDeployError::Internal(format!("写入优选 IP 清单失败: {e}")))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| RelayDeployError::Internal(format!("替换优选 IP 清单失败: {e}")))?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawCandidate {
    ip: IpAddr,
    port: u16,
    source: String,
    note: Option<String>,
}

#[derive(Default)]
struct ParsedCandidates {
    ips: Vec<RawCandidate>,
    domains: Vec<(String, String)>,
}

async fn probe_http_health(
    cand: RawCandidate,
    tcp_ms: u64,
    target_domain: &str,
    timeout: Duration,
) -> Option<EdgePreferredIpEntry> {
    let client = reqwest::Client::builder()
        .resolve(target_domain, SocketAddr::new(cand.ip, cand.port))
        .redirect(RedirectPolicy::none())
        .timeout(timeout)
        .user_agent(BROWSER_USER_AGENT)
        .build()
        .ok()?;

    let url = if cand.port == 443 {
        format!("https://{target_domain}/health")
    } else {
        format!("https://{target_domain}:{}/health", cand.port)
    };

    let t0 = Instant::now();
    let resp = client.get(&url).send().await.ok()?;
    let http_ms = t0.elapsed().as_millis().max(1) as u64;
    if !resp.status().is_success() {
        return None;
    }
    let colo = resp
        .headers()
        .get("cf-ray")
        .and_then(|v| v.to_str().ok())
        .and_then(extract_cf_colo);

    Some(EdgePreferredIpEntry {
        ip: cand.ip.to_string(),
        port: cand.port,
        colo,
        tcp_ms: Some(tcp_ms),
        http_ms: Some(http_ms),
        steady_mbps: None,
        peak_mbps: None,
        speed_bytes: None,
        target_domain: Some(target_domain.to_string()),
        source: cand.source,
        note: cand.note,
        pinned: false,
        tested_at_ms: now_ms(),
    })
}

/// 滑动窗口吞吐计量器：
/// - 丢弃前 `warmup`（默认 1000ms）TCP 慢启动样本，对外输出**稳态均值**（MB/s）；
/// - 空窗不计时，跨预热边界窗口按边界之后时长等比折算；
/// - 若整段传输在预热期内即完成，退回峰值避免误报 0。
struct WindowMeter {
    started_at: Instant,
    warmup: Duration,
    window_start: Instant,
    window_bytes: u64,
    total_bytes: u64,
    peak_mbps: f64,
    steady_bytes: f64,
    steady_seconds: f64,
}

impl WindowMeter {
    fn new(started_at: Instant, warmup: Duration) -> Self {
        Self {
            started_at,
            warmup,
            window_start: started_at,
            window_bytes: 0,
            total_bytes: 0,
            peak_mbps: 0.0,
            steady_bytes: 0.0,
            steady_seconds: 0.0,
        }
    }

    fn add(&mut self, bytes: u64) {
        self.window_bytes = self.window_bytes.saturating_add(bytes);
        self.total_bytes = self.total_bytes.saturating_add(bytes);
    }

    fn settle(&mut self, now: Instant) {
        let dt = now
            .saturating_duration_since(self.window_start)
            .as_secs_f64();
        if dt <= 0.0 {
            return;
        }
        let n = self.window_bytes;
        let window_start = self.window_start;
        self.window_bytes = 0;
        self.window_start = now;
        if n == 0 {
            return;
        }
        let warmup_end = self.started_at + self.warmup;
        let effective_start = if window_start < warmup_end {
            warmup_end
        } else {
            window_start
        };
        if now <= effective_start {
            return;
        }
        let effective_secs = now.saturating_duration_since(effective_start).as_secs_f64();
        if effective_secs <= 0.0 {
            return;
        }
        let share = (effective_secs / dt).clamp(0.0, 1.0);
        self.steady_bytes += (n as f64) * share;
        self.steady_seconds += effective_secs;
        // 忽略不足 50ms 的收尾碎片窗，避免单块缓冲瞬间到达把诊断峰值拉成假高值。
        if dt >= 0.05 {
            let speed = (n as f64) / (1024.0 * 1024.0) / dt;
            if speed > self.peak_mbps {
                self.peak_mbps = speed;
            }
        }
    }

    fn finish(&mut self, now: Instant) -> (u64, f64, f64) {
        self.settle(now);
        let elapsed = now.saturating_duration_since(self.started_at).as_secs_f64();
        if self.peak_mbps == 0.0 && self.total_bytes > 0 && elapsed > 0.0 {
            self.peak_mbps = (self.total_bytes as f64) / (1024.0 * 1024.0) / elapsed;
        }
        let steady = if self.steady_seconds > 0.0 {
            self.steady_bytes / (1024.0 * 1024.0) / self.steady_seconds
        } else {
            self.peak_mbps
        };
        (self.total_bytes, steady, self.peak_mbps)
    }
}

fn round2(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}

/// 阶段三：对单个已通过阶段二校验的 IP 启动 `connections` 条并行下行流测稳态吞吐。
async fn measure_ip_throughput(
    ip: IpAddr,
    port: u16,
    speed_url: &str,
    speed_host: &str,
    connections: usize,
    duration: Duration,
) -> Option<(f64, f64, u64)> {
    let overall_budget = duration + Duration::from_secs(3);
    let client = reqwest::Client::builder()
        .resolve(speed_host, SocketAddr::new(ip, port))
        .redirect(RedirectPolicy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(overall_budget)
        .user_agent(BROWSER_USER_AGENT)
        .build()
        .ok()?;

    let started = Instant::now();
    let deadline = started + duration;
    let meter = Arc::new(Mutex::new(WindowMeter::new(
        started,
        Duration::from_millis(SPEED_WARMUP_MS),
    )));

    // 400ms 滑动窗口定时结算任务。
    let tick_meter = Arc::clone(&meter);
    let ticker = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(SPEED_WINDOW_MS));
        interval.tick().await;
        while Instant::now() < deadline {
            interval.tick().await;
            if let Ok(mut m) = tick_meter.lock() {
                m.settle(Instant::now());
            }
        }
    });

    // 多流并行拉取，每条流在 deadline 内持续读取分块并在完成后立即续拉。
    let mut workers = Vec::with_capacity(connections);
    for _ in 0..connections {
        let client = client.clone();
        let url = speed_url.to_string();
        let m = Arc::clone(&meter);
        workers.push(tokio::spawn(async move {
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let Ok(Ok(mut resp)) = tokio::time::timeout(
                    remaining,
                    client
                        .get(&url)
                        .header("Accept-Encoding", "identity")
                        .send(),
                )
                .await
                else {
                    break;
                };
                if !resp.status().is_success() {
                    break;
                }
                while Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, resp.chunk()).await {
                        Ok(Ok(Some(chunk))) => {
                            if !chunk.is_empty() {
                                if let Ok(mut guard) = m.lock() {
                                    guard.add(chunk.len() as u64);
                                }
                            }
                        }
                        Ok(Ok(None)) => break,
                        _ => return,
                    }
                }
            }
        }));
    }

    let _ = tokio::time::timeout(overall_budget, async {
        for w in &mut workers {
            let _ = w.await;
        }
    })
    .await;
    for w in workers {
        w.abort();
    }
    ticker.abort();

    let (total_bytes, steady, peak) = {
        let mut guard = meter.lock().unwrap_or_else(|e| e.into_inner());
        guard.finish(Instant::now())
    };
    if total_bytes < SPEED_MIN_BYTES || steady <= 0.0 {
        return None;
    }
    Some((round2(steady), round2(peak), total_bytes))
}

fn extract_cf_colo(cf_ray: &str) -> Option<String> {
    let suffix = cf_ray.trim().rsplit('-').next()?;
    if suffix.len() == 3 && suffix.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(suffix.to_ascii_uppercase())
    } else {
        None
    }
}

/// GitHub raw → jsDelivr 镜像派生：
/// `raw.githubusercontent.com/<owner>/<repo>/<branch>/<path>`
/// → `cdn.jsdelivr.net/gh/<owner>/<repo>@<branch>/<path>`（含 `refs/heads/` 归一）。
/// 派生不出（非 raw 链接）返回 None。
fn jsdelivr_mirror_url(raw: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(raw).ok()?;
    if !parsed
        .host_str()
        .is_some_and(|h| h.eq_ignore_ascii_case("raw.githubusercontent.com"))
    {
        return None;
    }
    let parts: Vec<&str> = parsed.path().split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() < 4 {
        return None;
    }
    let (owner, repo) = (parts[0], parts[1]);
    let mut rest = &parts[2..];
    if rest.len() > 3 && rest[0] == "refs" && rest[1] == "heads" {
        rest = &rest[2..];
    }
    if rest.len() < 2 {
        return None;
    }
    Some(format!(
        "https://cdn.jsdelivr.net/gh/{owner}/{repo}@{}",
        rest.join("/")
    ))
}

/// 按「主链接 → 显式镜像 → jsDelivr 派生 → 前缀镜像」构造候选并去重保序
/// （前缀镜像仅对 raw 候选派生）。
fn source_candidates(url: &str, mirrors: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec![url.to_string()];
    out.extend(mirrors.iter().cloned());
    let raw_inputs: Vec<&str> = std::iter::once(url)
        .chain(mirrors.iter().map(String::as_str))
        .collect();
    for raw in &raw_inputs {
        if let Some(derived) = jsdelivr_mirror_url(raw) {
            out.push(derived);
        }
    }
    for raw in &raw_inputs {
        if raw.starts_with("https://raw.githubusercontent.com/") {
            for mirror in GITHUB_MIRRORS {
                out.push(format!("{mirror}{raw}"));
            }
        }
    }
    let mut seen = HashSet::new();
    out.retain(|u| seen.insert(u.clone()));
    out
}

/// 拉取一个数据源：前 SOURCE_RACE_MAX 个候选并发竞速（首个完整成功胜出，
/// 其余任务中止），竞速全败后剩余候选顺序兜底；全部共享同一总预算
/// （`SOURCE_TIMEOUT_SECS` 秒），最坏耗时不随候选数量叠加。
async fn fetch_source_text(
    client: &reqwest::Client,
    candidates: &[String],
) -> Result<String, String> {
    if candidates.is_empty() {
        return Err("数据源没有可用链接".into());
    }
    let deadline = Instant::now() + Duration::from_secs(SOURCE_TIMEOUT_SECS);
    let remaining = || deadline.saturating_duration_since(Instant::now());

    let race_n = SOURCE_RACE_MAX.min(candidates.len());
    let mut race_set = tokio::task::JoinSet::new();
    for cand in candidates.iter().take(race_n) {
        let client = client.clone();
        let url = cand.clone();
        let budget = remaining();
        race_set.spawn(async move {
            match tokio::time::timeout(budget, fetch_single_url(&client, &url)).await {
                Ok(res) => res,
                Err(_) => Err("拉取超时".into()),
            }
        });
    }
    let mut errors: Vec<String> = Vec::new();
    while let Some(joined) = race_set.join_next().await {
        match joined {
            Ok(Ok(text)) => {
                race_set.abort_all();
                return Ok(text);
            }
            Ok(Err(err)) => errors.push(err),
            Err(join_err) => errors.push(format!("拉取任务失败: {join_err}")),
        }
    }

    for cand in candidates.iter().skip(race_n) {
        let budget = remaining();
        if budget.is_zero() {
            break;
        }
        match tokio::time::timeout(budget, fetch_single_url(client, cand)).await {
            Ok(Ok(text)) => return Ok(text),
            Ok(Err(err)) => errors.push(err),
            Err(_) => errors.push("拉取超时".into()),
        }
    }
    Err(errors.join("；"))
}

async fn fetch_single_url(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读取响应体失败: {e}"))?;
    if bytes.len() > SOURCE_MAX_BYTES {
        return Err(format!("响应体积超过 {} 字节上限", SOURCE_MAX_BYTES));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn validate_max_entries(v: usize) -> Result<usize, RelayDeployError> {
    if !(MIN_EDGE_IP_MAX_ENTRIES..=MAX_EDGE_IP_MAX_ENTRIES).contains(&v) {
        return Err(RelayDeployError::BadRequest(format!(
            "优选 IP 保存上限必须在 {MIN_EDGE_IP_MAX_ENTRIES}–{MAX_EDGE_IP_MAX_ENTRIES} 之间"
        )));
    }
    Ok(v)
}

fn normalize_target_domain(raw: &str) -> Result<String, RelayDeployError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RelayDeployError::BadRequest(
            "请先填写或选择一个 Cloudflare 盲中继验证域名（用于 TLS SNI 与 /health 实连探测）"
                .into(),
        ));
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("wss://"))
        .or_else(|| trimmed.strip_prefix("ws://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if host.is_empty()
        || !host.contains('.')
        || host.len() > 253
        || host.parse::<IpAddr>().is_ok()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(RelayDeployError::BadRequest(format!(
            "验证域名不合法（应为已绑定 Cloudflare 的域名，如 relay.example.com）：{raw}"
        )));
    }
    if is_blocked_host(&host) {
        return Err(RelayDeployError::BadRequest(format!(
            "验证域名不能指向本机或内网：{host}"
        )));
    }
    Ok(host)
}

/// 校验外部数据源 URL（严格 SSRF 防护，仅允许公网 HTTPS）。
pub fn validate_source_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| "不是合法的 URL".to_string())?;
    if parsed.scheme() != "https" {
        return Err(format!("仅允许 HTTPS 数据源，当前是 {}:", parsed.scheme()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("不允许携带用户名或密码".into());
    }
    let Some(host) = parsed.host_str() else {
        return Err("缺少主机名".into());
    };
    let host_clean = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if is_blocked_host(&host_clean) {
        return Err(format!("不允许指向本机或内网域名：{host_clean}"));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(format!("不允许指向私网或保留 IP：{ip}"));
        }
    }
    Ok(parsed.to_string())
}

fn sanitize_url_for_log(raw: &str) -> String {
    if let Ok(mut u) = reqwest::Url::parse(raw) {
        u.set_query(None);
        u.set_fragment(None);
        u.to_string()
    } else {
        raw.to_string()
    }
}

fn is_blocked_host(host: &str) -> bool {
    matches!(
        host,
        "localhost" | "metadata" | "metadata.google.internal" | "instance-data"
    ) || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
}

/// 判断一个 IP 是否为可安全探测的公网单播地址（拒绝私网 / 回环 / 保留 / 组播）。
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false; // CGNAT 100.64.0.0/10
    }
    if a == 169 && b == 254 {
        return false; // link-local
    }
    if a == 172 && (16..=31).contains(&b) {
        return false; // RFC1918
    }
    if a == 192 && (b == 168 || b == 0) {
        return false; // RFC1918 & 192.0.0.0/16
    }
    if a == 198 && (b == 18 || b == 19) {
        return false; // benchmarking
    }
    if (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) {
        return false; // TEST-NET
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let seg0 = v6.segments()[0];
    // fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10 (deprecated site-local)
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xffc0) == 0xfec0 {
        return false;
    }
    // 2001:db8::/32 documentation
    if seg0 == 0x2001 && v6.segments()[1] == 0x0db8 {
        return false;
    }
    true
}

/// 解析多格式候选文本（JSON 数组 / CSV / `IP:端口#备注` / 裸 IP / 域名）。
fn parse_candidates_text(raw: &str, source: &str, default_port: u16) -> ParsedCandidates {
    let mut out = ParsedCandidates::default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return out;
    }

    // 尝试 JSON 数组格式。
    if trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
            for item in arr {
                match item {
                    serde_json::Value::String(s) => {
                        parse_single_token(&s, source, default_port, None, &mut out);
                    }
                    serde_json::Value::Object(map) => {
                        let raw_ip = map
                            .get("ip")
                            .or_else(|| map.get("address"))
                            .or_else(|| map.get("host"))
                            .and_then(serde_json::Value::as_str);
                        let port = map
                            .get("port")
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok())
                            .filter(|p| *p > 0)
                            .unwrap_or(default_port);
                        let note = map
                            .get("note")
                            .or_else(|| map.get("colo"))
                            .or_else(|| map.get("name"))
                            .and_then(serde_json::Value::as_str)
                            .map(|s| s.trim().chars().take(48).collect::<String>())
                            .filter(|s| !s.is_empty());
                        if let Some(token) = raw_ip {
                            parse_single_token(token, source, port, note, &mut out);
                        }
                    }
                    _ => {}
                }
            }
            return out;
        }
    }

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        // 拆分行内 `#备注`
        let (body, line_note) = match line.split_once('#') {
            Some((left, right)) => {
                let n = right.trim().chars().take(48).collect::<String>();
                (left.trim(), (!n.is_empty()).then_some(n))
            }
            None => (line, None),
        };
        if body.is_empty() {
            continue;
        }

        // CSV 风格：`104.16.1.1,443,HKG` 或 `104.16.1.1,104.16.2.2`
        if body.contains(',') {
            let cols: Vec<&str> = body
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if cols.is_empty() {
                continue;
            }
            let first = cols[0];
            if parse_ip_and_port(first, default_port).is_some() {
                // 检查是不是多个逗号分隔的 IP（例如用户输入 `1.1.1.1, 1.0.0.1`）
                let all_ips = cols.len() > 1
                    && cols
                        .iter()
                        .all(|c| parse_ip_and_port(c, default_port).is_some());
                if all_ips {
                    for c in cols {
                        parse_single_token(c, source, default_port, line_note.clone(), &mut out);
                    }
                } else {
                    let port = cols
                        .get(1)
                        .and_then(|s| s.parse::<u16>().ok())
                        .filter(|p| *p > 0)
                        .unwrap_or(default_port);
                    let note = line_note.or_else(|| {
                        cols.get(2)
                            .map(|s| s.chars().take(48).collect::<String>())
                            .filter(|s| !s.is_empty())
                    });
                    parse_single_token(first, source, port, note, &mut out);
                }
                continue;
            }
        }

        // 空白分隔（支持粘贴多列或空格分隔多个 IP）
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() > 1
            && tokens
                .iter()
                .all(|t| parse_ip_and_port(t, default_port).is_some())
        {
            for tok in tokens {
                parse_single_token(tok, source, default_port, line_note.clone(), &mut out);
            }
        } else if let Some(first) = tokens.first() {
            let note = line_note.or_else(|| {
                if tokens.len() > 1 {
                    let rest = tokens[1..].join(" ").chars().take(48).collect::<String>();
                    (!rest.is_empty()).then_some(rest)
                } else {
                    None
                }
            });
            parse_single_token(first, source, default_port, note, &mut out);
        }
    }

    out
}

fn parse_single_token(
    token: &str,
    source: &str,
    default_port: u16,
    note: Option<String>,
    out: &mut ParsedCandidates,
) {
    let cleaned = token
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ';');
    if cleaned.is_empty() {
        return;
    }
    if let Some((ip, port)) = parse_ip_and_port(cleaned, default_port) {
        if is_public_ip(ip) {
            out.ips.push(RawCandidate {
                ip,
                port,
                source: source.to_string(),
                note,
            });
        }
        return;
    }
    // 支持域名源（如 `cf.example.com` 或 `cf.example.com:443`）
    let host = cleaned
        .strip_prefix("https://")
        .or_else(|| cleaned.strip_prefix("http://"))
        .unwrap_or(cleaned)
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if looks_like_public_domain(&host) {
        out.domains.push((host, source.to_string()));
    }
}

fn parse_ip_and_port(token: &str, default_port: u16) -> Option<(IpAddr, u16)> {
    // 1) `[ipv6]:port` 或 `ipv4:port`
    if let Ok(sa) = token.parse::<SocketAddr>() {
        if sa.port() > 0 {
            return Some((sa.ip(), sa.port()));
        }
    }
    // 2) `[ipv6]`
    let bare = token.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some((ip, default_port));
    }
    // 3) `ipv4:invalid_port` 兜底忽略非端口尾巴
    None
}

fn looks_like_public_domain(host: &str) -> bool {
    if host.len() < 4 || host.len() > 253 || !host.contains('.') || is_blocked_host(host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// 按覆盖规则与上限合并新旧优选 IP 清单。
pub fn merge_preferred_entries(
    existing: Vec<EdgePreferredIpEntry>,
    fresh: &[EdgePreferredIpEntry],
    policy: &EdgePreferredIpPolicy,
) -> Vec<EdgePreferredIpEntry> {
    let max_entries = policy
        .max_entries
        .clamp(MIN_EDGE_IP_MAX_ENTRIES, MAX_EDGE_IP_MAX_ENTRIES);

    let mut by_ip: HashMap<String, EdgePreferredIpEntry> = HashMap::new();
    match policy.overwrite_rule {
        EdgePreferredOverwriteRule::Replace => {
            // 保留已有置顶项，其余非置顶项全部用本次结果替换。
            for item in existing.into_iter().filter(|e| e.pinned) {
                by_ip.insert(item.ip.clone(), item);
            }
            for item in fresh {
                if let Some(prev) = by_ip.get_mut(&item.ip) {
                    let keep_note = prev.note.clone();
                    *prev = item.clone();
                    prev.pinned = true;
                    if prev.note.is_none() {
                        prev.note = keep_note;
                    }
                } else {
                    by_ip.insert(item.ip.clone(), item.clone());
                }
            }
        }
        EdgePreferredOverwriteRule::MergeFastest => {
            for item in existing {
                by_ip.insert(item.ip.clone(), item);
            }
            for item in fresh {
                if let Some(prev) = by_ip.get_mut(&item.ip) {
                    let pinned = prev.pinned;
                    let keep_note = prev.note.clone();
                    let prev_ms = prev.http_ms.unwrap_or(u64::MAX);
                    let new_ms = item.http_ms.unwrap_or(u64::MAX);
                    let better_speed = match (item.steady_mbps, prev.steady_mbps) {
                        (Some(ns), Some(ps)) => ns >= ps,
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => new_ms <= prev_ms || prev.http_ms.is_none(),
                    };
                    if better_speed {
                        let prev_steady = prev.steady_mbps;
                        let prev_peak = prev.peak_mbps;
                        let prev_bytes = prev.speed_bytes;
                        *prev = item.clone();
                        if prev.steady_mbps.is_none() {
                            prev.steady_mbps = prev_steady;
                            prev.peak_mbps = prev_peak;
                            prev.speed_bytes = prev_bytes;
                        }
                    } else {
                        prev.tested_at_ms = item.tested_at_ms;
                    }
                    prev.pinned = pinned;
                    if prev.note.is_none() {
                        prev.note = keep_note;
                    }
                } else {
                    by_ip.insert(item.ip.clone(), item.clone());
                }
            }
        }
        EdgePreferredOverwriteRule::AppendKeepPinned => {
            for item in existing {
                by_ip.insert(item.ip.clone(), item);
            }
            for item in fresh {
                by_ip.entry(item.ip.clone()).or_insert_with(|| item.clone());
            }
        }
    }

    trim_entries(by_ip.into_values().collect(), max_entries)
}

fn compare_entries_for_rank(
    a: &EdgePreferredIpEntry,
    b: &EdgePreferredIpEntry,
) -> std::cmp::Ordering {
    b.pinned
        .cmp(&a.pinned)
        .then_with(|| b.steady_mbps.is_some().cmp(&a.steady_mbps.is_some()))
        .then_with(|| {
            b.steady_mbps
                .unwrap_or(0.0)
                .total_cmp(&a.steady_mbps.unwrap_or(0.0))
        })
        .then_with(|| {
            a.http_ms
                .unwrap_or(u64::MAX)
                .cmp(&b.http_ms.unwrap_or(u64::MAX))
        })
        .then_with(|| {
            a.tcp_ms
                .unwrap_or(u64::MAX)
                .cmp(&b.tcp_ms.unwrap_or(u64::MAX))
        })
        .then_with(|| b.tested_at_ms.cmp(&a.tested_at_ms))
        .then_with(|| a.ip.cmp(&b.ip))
}

/// 置顶项优先、有阶段三稳态下行速度者按速度降序优先、随后按 `http_ms` → `tcp_ms` → IP 升序排序并按上限裁剪。
pub fn trim_entries(
    mut entries: Vec<EdgePreferredIpEntry>,
    max_entries: usize,
) -> Vec<EdgePreferredIpEntry> {
    let cap = max_entries.clamp(MIN_EDGE_IP_MAX_ENTRIES, MAX_EDGE_IP_MAX_ENTRIES);
    entries.sort_by(compare_entries_for_rank);
    entries.truncate(cap);
    entries
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// 默认最大保留条目数重导出，便于测试断言。
pub const DEFAULT_MAX_ENTRIES: usize = DEFAULT_EDGE_IP_MAX_ENTRIES;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_sources_has_exact_80_cfpilot_entries() {
        let sources = builtin_edge_ip_sources();
        assert_eq!(
            sources.len(),
            80,
            "应内置全部 80 条来源清单"
        );
        let ids: HashSet<&str> = sources.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids.len(), 80, "所有来源 ID 必须唯一");
        assert!(sources.iter().any(|s| s.category == "domain"));
        assert!(sources.iter().any(|s| s.category == "ip"));
        // 已删除的上游失效条目不得回潮。
        for gone in [
            "bestcf-api-all",
            "bestcf-senflare-ip",
            "bestcf-lancelot-collected",
        ] {
            assert!(!ids.contains(gone), "已删除条目不得出现在内置清单：{gone}");
        }
        // 换到 raw 的条目必须自带 Pages 备用镜像；天诚2 无源地区仅保留 Pages 主链接。
        let gslege = sources
            .iter()
            .find(|s| s.id == "bestcf-gslege-all")
            .expect("gslege 条目存在");
        assert!(gslege
            .url
            .starts_with("https://raw.githubusercontent.com/gslege/"));
        assert!(gslege
            .mirrors
            .iter()
            .any(|m| m.contains("bestcf.pages.dev/gslege/")));
        let tc2_tw = sources
            .iter()
            .find(|s| s.id == "bestcf-tc2-tw")
            .expect("tc2-tw 条目存在");
        assert!(tc2_tw
            .url
            .starts_with("https://bestcf.pages.dev/tiancheng2/tw.txt"));
        for s in sources {
            assert!(
                validate_source_url(&s.url).is_ok(),
                "内置来源 URL 必须通过 HTTPS SSRF 校验：{}",
                s.url
            );
            for m in &s.mirrors {
                assert!(
                    validate_source_url(m).is_ok(),
                    "内置来源备用镜像必须通过 HTTPS SSRF 校验：{m}"
                );
            }
        }
    }

    #[test]
    fn jsdelivr_derivation_and_candidate_order() {
        assert_eq!(
            jsdelivr_mirror_url("https://raw.githubusercontent.com/o/r/refs/heads/main/a/b.txt")
                .as_deref(),
            Some("https://cdn.jsdelivr.net/gh/o/r@main/a/b.txt")
        );
        assert_eq!(
            jsdelivr_mirror_url("https://raw.githubusercontent.com/o/r/main/a.txt").as_deref(),
            Some("https://cdn.jsdelivr.net/gh/o/r@main/a.txt")
        );
        assert_eq!(jsdelivr_mirror_url("https://example.com/a.txt"), None);
        let cands = source_candidates(
            "https://raw.githubusercontent.com/o/r/refs/heads/main/ips.txt",
            &["https://bestcf.pages.dev/ips.txt".to_string()],
        );
        assert_eq!(
            cands[0],
            "https://raw.githubusercontent.com/o/r/refs/heads/main/ips.txt"
        );
        assert_eq!(cands[1], "https://bestcf.pages.dev/ips.txt");
        assert_eq!(cands[2], "https://cdn.jsdelivr.net/gh/o/r@main/ips.txt");
        assert!(cands.iter().any(|u| u.contains("ghfast.top")));
    }

    #[tokio::test]
    async fn fetch_source_text_race_mirror_wins_over_hanging_primary() {
        // 主链接挂起（等取消），镜像立即回正文：竞速应由镜像胜出，不等主链接超时。
        let hang = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hang_addr = hang.local_addr().unwrap();
        let hang_task = tokio::spawn(async move {
            let (_sock, _) = hang.accept().await.unwrap();
            // 挂着不回，直到测试结束被 abort。
            std::future::pending::<()>().await
        });
        let fast = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast.local_addr().unwrap();
        let fast_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = fast.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "104.16.0.1\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::new();
        let candidates = vec![
            format!("http://{hang_addr}/ips.txt"),
            format!("http://{fast_addr}/ips.txt"),
        ];
        let started = Instant::now();
        let text = fetch_source_text(&client, &candidates)
            .await
            .expect("镜像竞速应胜出");
        assert!(text.contains("104.16.0.1"));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "竞速耗时过长：{:?}",
            started.elapsed()
        );
        hang_task.abort();
        fast_task.abort();
    }

    #[test]
    fn ssrf_guard_rejects_private_http_and_local_hosts() {
        assert!(validate_source_url("https://bestcf.pages.dev/wetest/ipv4.txt").is_ok());
        assert!(validate_source_url("http://bestcf.pages.dev/wetest/ipv4.txt").is_err());
        assert!(validate_source_url("https://localhost/list.txt").is_err());
        assert!(validate_source_url("https://127.0.0.1/list.txt").is_err());
        assert!(validate_source_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_source_url("https://10.0.0.1/list.txt").is_err());
        assert!(validate_source_url("https://user:pass@example.com/list.txt").is_err());
        assert!(validate_source_url("https://host.internal/list.txt").is_err());
    }

    #[test]
    fn parses_txt_csv_json_remarks_ports_and_filters_private_ips() {
        let txt = r#"
# 注释行
104.16.132.229#香港优选
104.16.133.229:8443#新加坡
172.67.1.1,2053,日本东京
10.0.0.1#私网应被过滤
127.0.0.1
162.159.19.1, 162.159.19.2
[2606:4700::1111]:443#IPv6
cf.example.com
"#;
        let parsed = parse_candidates_text(txt, "custom", 443);
        let ips: Vec<(String, u16, Option<String>)> = parsed
            .ips
            .iter()
            .map(|c| (c.ip.to_string(), c.port, c.note.clone()))
            .collect();
        assert_eq!(ips.len(), 6);
        assert!(ips.contains(&("104.16.132.229".into(), 443, Some("香港优选".into()))));
        assert!(ips.contains(&("104.16.133.229".into(), 8443, Some("新加坡".into()))));
        assert!(ips.contains(&("172.67.1.1".into(), 2053, Some("日本东京".into()))));
        assert!(ips.contains(&("162.159.19.1".into(), 443, None)));
        assert!(ips.contains(&("162.159.19.2".into(), 443, None)));
        assert!(ips.contains(&("2606:4700::1111".into(), 443, Some("IPv6".into()))));
        assert_eq!(
            parsed.domains,
            vec![("cf.example.com".into(), "custom".into())]
        );

        let json_raw =
            r#"["104.16.1.1", {"ip":"104.16.1.2","port":2096,"colo":"HKG"}, "192.168.1.1"]"#;
        let parsed_json = parse_candidates_text(json_raw, "api", 443);
        assert_eq!(parsed_json.ips.len(), 2);
        assert_eq!(parsed_json.ips[1].port, 2096);
        assert_eq!(parsed_json.ips[1].note.as_deref(), Some("HKG"));
    }

    #[test]
    fn merge_rules_and_limit_respect_pinned_entries() {
        let mk = |ip: &str, http_ms: u64, pinned: bool| EdgePreferredIpEntry {
            ip: ip.into(),
            port: 443,
            colo: Some("HKG".into()),
            tcp_ms: Some(http_ms / 2),
            http_ms: Some(http_ms),
            steady_mbps: None,
            peak_mbps: None,
            speed_bytes: None,
            target_domain: Some("relay.example.com".into()),
            source: "test".into(),
            note: None,
            pinned,
            tested_at_ms: 1000,
        };

        let existing = vec![mk("104.16.0.1", 80, true), mk("104.16.0.2", 50, false)];
        let fresh = vec![mk("104.16.0.3", 30, false), mk("104.16.0.4", 40, false)];

        // 1) Replace: 保留置顶 0.1，覆盖非置顶 0.2，上限 2 ⇒ 保留 0.1(置顶) + 0.3(30ms)
        let rep = merge_preferred_entries(
            existing.clone(),
            &fresh,
            &EdgePreferredIpPolicy {
                max_entries: 2,
                overwrite_rule: EdgePreferredOverwriteRule::Replace,
            },
        );
        let rep_ips: Vec<&str> = rep.iter().map(|e| e.ip.as_str()).collect();
        assert_eq!(rep_ips, vec!["104.16.0.1", "104.16.0.3"]);

        // 2) MergeFastest: 上限 3 ⇒ 0.1(置顶) + 0.3(30ms) + 0.4(40ms)
        let mf = merge_preferred_entries(
            existing.clone(),
            &fresh,
            &EdgePreferredIpPolicy {
                max_entries: 3,
                overwrite_rule: EdgePreferredOverwriteRule::MergeFastest,
            },
        );
        let mf_ips: Vec<&str> = mf.iter().map(|e| e.ip.as_str()).collect();
        assert_eq!(mf_ips, vec!["104.16.0.1", "104.16.0.3", "104.16.0.4"]);

        // 3) AppendKeepPinned: 已有 0.2(50ms) 不被覆盖，合并后上限 4 保留全部
        let ap = merge_preferred_entries(
            existing,
            &[mk("104.16.0.2", 12, false), mk("104.16.0.5", 60, false)],
            &EdgePreferredIpPolicy {
                max_entries: 4,
                overwrite_rule: EdgePreferredOverwriteRule::AppendKeepPinned,
            },
        );
        let kept_02 = ap.iter().find(|e| e.ip == "104.16.0.2").unwrap();
        assert_eq!(kept_02.http_ms, Some(50));
    }

    #[test]
    fn store_persistence_roundtrip_and_manual_crud() {
        let dir = std::env::temp_dir().join(format!("mhop-edge-ip-store-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        let mgr = EdgePreferredIpManager::new(dir.clone()).unwrap();

        assert_eq!(mgr.get_store().policy.max_entries, DEFAULT_MAX_ENTRIES);
        let updated = mgr
            .upsert_entry(EdgePreferredIpEntryUpsertRequest {
                confirm: true,
                ip: "104.16.132.229".into(),
                port: Some(443),
                note: Some("手工置顶".into()),
                pinned: Some(true),
            })
            .unwrap();
        assert_eq!(updated.entries.len(), 1);
        assert!(updated.entries[0].pinned);

        let policy_res = mgr
            .update_policy(EdgePreferredIpPolicyUpdateRequest {
                confirm: true,
                max_entries: 10,
                overwrite_rule: EdgePreferredOverwriteRule::Replace,
            })
            .unwrap();
        assert_eq!(policy_res.policy.max_entries, 10);
        assert_eq!(
            policy_res.policy.overwrite_rule,
            EdgePreferredOverwriteRule::Replace
        );

        let cleared_keep = mgr
            .clear_entries(EdgePreferredIpClearRequest {
                confirm: true,
                keep_pinned: Some(true),
            })
            .unwrap();
        assert_eq!(cleared_keep.entries.len(), 1);

        let deleted = mgr.delete_entry("104.16.132.229").unwrap();
        assert!(deleted.entries.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_cf_colo_parses_ray_header() {
        assert_eq!(extract_cf_colo("a6611702e98dda3a-LAX"), Some("LAX".into()));
        assert_eq!(extract_cf_colo("8f1234567890abcd-hkg"), Some("HKG".into()));
        assert_eq!(extract_cf_colo("invalid"), None);
    }

    #[test]
    fn window_meter_discards_warmup_and_computes_steady_speed() {
        let t0 = Instant::now();
        let mut m = WindowMeter::new(t0, Duration::from_secs(1));
        // 预热期 0..1s 慢启动：0.2 MB/s，应被丢弃不计入稳态。
        m.add(200 * 1024);
        m.settle(t0 + Duration::from_millis(500));
        m.add(200 * 1024);
        m.settle(t0 + Duration::from_secs(1));
        assert_eq!(m.steady_seconds, 0.0);
        // 稳态期 1..2s：2 MB/s（1048576 字节 / 0.5s）。
        m.add(1024 * 1024);
        m.settle(t0 + Duration::from_millis(1500));
        m.add(2 * 1024 * 1024);
        let (total, steady, peak) = m.finish(t0 + Duration::from_secs(2));
        assert_eq!(total, 400 * 1024 + 3 * 1024 * 1024);
        assert!(
            (steady - 3.0).abs() < 0.05,
            "稳态速度应约为 3.0 MB/s，实际 {steady}"
        );
        assert!(
            (peak - 4.0).abs() < 0.05,
            "峰值应约为 4.0 MB/s，实际 {peak}"
        );
    }

    #[test]
    fn trim_entries_ranks_stage3_steady_speed_above_untested() {
        let slow_speed = EdgePreferredIpEntry {
            ip: "104.16.0.10".into(),
            port: 443,
            http_ms: Some(30),
            steady_mbps: Some(1.2),
            ..Default::default()
        };
        let fast_speed = EdgePreferredIpEntry {
            ip: "104.16.0.11".into(),
            port: 443,
            http_ms: Some(90),
            steady_mbps: Some(5.6),
            ..Default::default()
        };
        let no_speed = EdgePreferredIpEntry {
            ip: "104.16.0.12".into(),
            port: 443,
            http_ms: Some(20),
            steady_mbps: None,
            ..Default::default()
        };
        let sorted = trim_entries(vec![no_speed, slow_speed, fast_speed], 10);
        let ips: Vec<&str> = sorted.iter().map(|e| e.ip.as_str()).collect();
        assert_eq!(ips, vec!["104.16.0.11", "104.16.0.10", "104.16.0.12"]);
    }

    /// 真实网络优选探测冒烟（含可选阶段三多流下行带宽压测，针对权威盲中继 `relay.example.com`，默认忽略）。
    #[tokio::test]
    #[ignore = "calls live internet Cloudflare edge IPs against relay.example.com"]
    async fn live_probe_against_authoritative_edge_relay() {
        let dir = std::env::temp_dir().join(format!("mhop-edge-ip-live-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        let mgr = EdgePreferredIpManager::new(dir.clone()).unwrap();

        let res = mgr
            .probe(EdgePreferredIpProbeRequest {
                confirm: true,
                target_domain: "relay.example.com".into(),
                port: Some(443),
                source_ids: vec!["bestcf-wetest-ipv4".into(), "bestcf-tc1-mini".into()],
                custom_source_urls: Vec::new(),
                custom_candidates:
                    "104.16.132.229#CF常见\n104.16.133.229#CF常见2\n104.21.12.189#CF边缘".into(),
                max_candidates: Some(30),
                concurrency: Some(16),
                tcp_timeout_ms: Some(1500),
                http_timeout_ms: Some(4000),
                save: Some(true),
                max_entries: Some(10),
                overwrite_rule: Some(EdgePreferredOverwriteRule::MergeFastest),
                speed_test: true,
                speed_top_n: Some(4),
                speed_connections: Some(4),
                speed_duration_ms: Some(4000),
                speed_test_url: None,
            })
            .await
            .expect("live edge IP probe should succeed");
        println!(
            "PROBE domain={} sources_ok={} sources_fail={} raw={} tcp_ok={} http_ok={} speed_tested={} speed_ok={} duration={}ms",
            res.target_domain,
            res.sources_fetched,
            res.sources_failed,
            res.raw_candidates,
            res.tcp_passed,
            res.http_passed,
            res.speed_tested,
            res.speed_passed,
            res.duration_ms
        );
        for item in res.results.iter().take(6) {
            println!(
                "  PREFERRED {} port={} colo={:?} tcp={:?}ms http={:?}ms steady={:?}MB/s peak={:?}MB/s bytes={:?} src={}",
                item.ip,
                item.port,
                item.colo,
                item.tcp_ms,
                item.http_ms,
                item.steady_mbps,
                item.peak_mbps,
                item.speed_bytes,
                item.source
            );
        }
        assert!(
            res.http_passed > 0,
            "应至少有一个公网 CF IP 通过 /health 真连接校验"
        );
        assert!(
            res.speed_passed > 0,
            "阶段三多流下行压测应至少测出 1 个有效稳态吞吐 IP"
        );
        assert_eq!(mgr.get_store().entries.len(), res.store.entries.len());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
