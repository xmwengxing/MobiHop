//! 边缘优选 IP 引擎（运行在 relay-deploy Companion 内）。
//!
//! 职责：
//! 1. 内置来自资产清单（`assets/edge-sources-builtin.json`）的候选来源（IP / 域名 / API 源，
//!    含运营商标签与少量默认推荐源），
//!    同时支持用户自定义候选 IP 列表与自定义 HTTPS 来源 URL（均受 SSRF 与公网 IP 校验保护）；
//! 2. 分阶段真连接探测：
//!    - 阶段一：并发 TCP 握手初筛，快速淘汰不可达或高延迟 IP；
//!    - 阶段二：携带目标域名做 TLS(SNI) + HTTP `GET /health` 实连验证并核对服务身份
//!      （`service == "mobihop-edge-relay"` 记 verified；旧版缺该字段记 unknown 提示；其它服务淘汰），
//!      提取 `cf-ray` 机房代码（如 `HKG` / `SIN`）；
//!    - 可选阶段三：串行多流下行吞吐测试（丢弃慢启动预热，吞吐单位为 **MiB/s**，字段 `steadyMiBPerSec`）；
//! 3. 将优选结果持久化到 `<data_dir>/edge-preferred-ips.json`：按 `(targetDomain, port)` 分区独立合并与裁剪
//!    （联合键 `targetDomain + port + ip`），保留运营商字段；公共公网 IP 过滤与全项目共享
//!    `mhop_relay_contract::validate::is_public_ip` 同一实现。

// 与 Core 一致使用 rustls ring provider（该函数在当前 rustls 版本被标记 deprecated）。
#![allow(deprecated)]

use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::relay_deploy::{cancelled_checkpoint, report_stage, RunFailure};
use mhop_relay_contract::store;
use mhop_relay_contract::{
    EdgeIpSourceInfo, EdgePreferredIpClearRequest, EdgePreferredIpEntry,
    EdgePreferredIpEntryUpsertRequest, EdgePreferredIpPolicy, EdgePreferredIpPolicyUpdateRequest,
    EdgePreferredIpProbeRequest, EdgePreferredIpProbeResult, EdgePreferredIpStoreSnapshot,
    EdgePreferredOverwriteRule, RelayDeployError, DEFAULT_EDGE_IP_MAX_ENTRIES,
    MAX_EDGE_IP_MAX_ENTRIES, MIN_EDGE_IP_MAX_ENTRIES,
};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::Deserialize;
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
    // 运营商列（index 3：ct/cu/cm）映射为运营商标签，mirrors（index 4）透传。
    sources: Vec<Vec<serde_json::Value>>,
}

fn normalize_operator_label(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ct" | "chinatelecom" | "telecom" => Some("电信".into()),
        "cu" | "chinaunicom" | "unicom" => Some("联通".into()),
        "cm" | "cmcc" | "chinamobile" => Some("移动".into()),
        other if !other.is_empty() => Some(raw.trim().chars().take(24).collect()),
        _ => None,
    }
}

fn infer_operator_from_text(text: &str) -> Option<String> {
    if text.contains("三网") {
        return Some("三网通用".into());
    }
    if text.contains("电信") {
        return Some("电信".into());
    }
    if text.contains("联通") {
        return Some("联通".into());
    }
    if text.contains("移动") {
        return Some("移动".into());
    }
    None
}

type BuiltinRowParts = (String, String, String, Option<String>, Vec<String>);

fn builtin_row_parts(row: &[serde_json::Value]) -> Option<BuiltinRowParts> {
    let id = row.first()?.as_str()?.to_string();
    let name = row.get(1)?.as_str()?.to_string();
    let url = row.get(2)?.as_str()?.to_string();
    // index 3 为资产内置的运营商列（ct/cu/cm），缺失时从名称（电信/联通/移动/三网）推断。
    let operator = row
        .get(3)
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_operator_label)
        .or_else(|| infer_operator_from_text(&name));
    let mirrors = match row.get(4) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    Some((id, name, url, operator, mirrors))
}

fn map_store_err(e: String) -> RelayDeployError {
    if let Some(msg) = e.strip_prefix("__BAD_REQUEST__:") {
        RelayDeployError::BadRequest(msg.to_string())
    } else {
        RelayDeployError::Internal(e)
    }
}

/// 返回全部内置数据源清单（条数以资产文件为准，当前资产为 80 条，不硬编码写死文案数字）。
pub fn builtin_edge_ip_sources() -> &'static [EdgeIpSourceInfo] {
    static CACHE: OnceLock<Vec<EdgeIpSourceInfo>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let parsed: BuiltinSourcesFile = serde_json::from_str(BUILTIN_SOURCES_JSON)
            .expect("embedded edge-sources-builtin.json must be valid JSON");
        parsed
            .sources
            .iter()
            .filter_map(|row| builtin_row_parts(row))
            .map(|(id, name, url, operator, mirrors)| {
                let category = if name.starts_with("域名·") {
                    "domain"
                } else if name.starts_with("API·") {
                    "api"
                } else {
                    "ip"
                }
                .to_string();
                let recommended = matches!(
                    id.as_str(),
                    "bestcf-gslege-all" | "bestcf-tc2-tw" | "bestcf-wetest-ipv4"
                );
                EdgeIpSourceInfo {
                    id,
                    name,
                    url,
                    category,
                    mirrors,
                    operator,
                    recommended,
                }
            })
            .collect()
    })
}

/// 默认推荐源 ID 列表（测试断言辅助；生产界面直接读取源元数据里的 recommended 字段）。
#[cfg(test)]
pub fn default_recommended_source_ids() -> Vec<String> {
    builtin_edge_ip_sources()
        .iter()
        .filter(|s| s.recommended)
        .map(|s| s.id.clone())
        .collect()
}

/// 边缘优选 IP 管理器（与 [`crate::relay_deploy::RelayDeployer`] 共享 `<data_dir>`）。
#[derive(Debug)]
pub struct EdgePreferredIpManager {
    data_dir: PathBuf,
    /// 按 `(target_domain, ip, port, timeout)` 缓存已固定目标 IP 的 HTTP 客户端，
    /// 避免每次探测为同一候选反复重建 TLS 上下文；不同 IP 的 SNI/Host 仍严格隔离。
    health_clients: std::sync::Arc<std::sync::Mutex<HashMap<String, reqwest::Client>>>,
}

impl EdgePreferredIpManager {
    pub fn new(data_dir: PathBuf) -> Result<Self, RelayDeployError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Ok(Self {
            data_dir,
            health_clients: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
        })
    }

    pub fn list_sources(&self) -> Vec<EdgeIpSourceInfo> {
        builtin_edge_ip_sources().to_vec()
    }

    pub fn get_store(&self) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        store::read_edge_store(&self.store_path())
            .map(|s| s.to_snapshot())
            .map_err(map_store_err)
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
        store::update_edge_store(&self.store_path(), |store| {
            store.policy = EdgePreferredIpPolicy {
                max_entries,
                overwrite_rule: request.overwrite_rule,
            };
            store.entries =
                trim_entries_per_partition(std::mem::take(&mut store.entries), max_entries);
            store.updated_at_ms = now_ms();
            Ok(())
        })
        .map(|s| s.to_snapshot())
        .map_err(map_store_err)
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
        let target_domain = match request.target_domain.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(normalize_target_domain(raw)?),
            _ => None,
        };
        let has_note = request.note.is_some();
        let note = request
            .note
            .map(|n| n.trim().chars().take(64).collect::<String>())
            .filter(|n| !n.is_empty());
        let has_op = request.operator.is_some();
        let operator = request
            .operator
            .as_deref()
            .and_then(normalize_operator_label)
            .or_else(|| note.as_deref().and_then(infer_operator_from_text));

        store::update_edge_store(&self.store_path(), |store| {
            let now = now_ms();
            if let Some(existing) = store
                .entries
                .iter_mut()
                .find(|e| e.ip == ip && e.port == port && e.target_domain == target_domain)
            {
                if has_note {
                    existing.note = note.clone();
                }
                if let Some(pinned) = request.pinned {
                    existing.pinned = pinned;
                }
                if has_op || operator.is_some() {
                    existing.operator = operator.clone();
                }
                if existing.tested_at_ms == 0 {
                    existing.tested_at_ms = now;
                }
            } else {
                store.entries.push(EdgePreferredIpEntry {
                    ip: ip.clone(),
                    port,
                    target_domain: target_domain.clone(),
                    operator: operator.clone(),
                    note: note.clone(),
                    source: "manual".into(),
                    pinned: request.pinned.unwrap_or(true),
                    tested_at_ms: now,
                    ..Default::default()
                });
            }
            store.entries = trim_entries_per_partition(
                std::mem::take(&mut store.entries),
                store.policy.max_entries,
            );
            store.updated_at_ms = now;
            Ok(())
        })
        .map(|s| s.to_snapshot())
        .map_err(map_store_err)
    }

    pub fn delete_entry(
        &self,
        ip: &str,
        target_domain: Option<&str>,
        port: Option<u16>,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        let target = ip.trim();
        let td_filter = match target_domain.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(normalize_target_domain(raw)?),
            None => None,
        };
        if matches!(port, Some(0)) {
            return Err(RelayDeployError::BadRequest(
                "端口号必须在 1–65535 之间".into(),
            ));
        }
        store::update_edge_store(&self.store_path(), |store| {
            let before = store.entries.len();
            store.entries.retain(|e| {
                let ip_match = e.ip != target;
                let td_match = match &td_filter {
                    Some(td) => e.target_domain.as_deref() != Some(td.as_str()),
                    None => false,
                };
                let port_match = match port {
                    Some(p) => e.port != p,
                    None => false,
                };
                ip_match || td_match || port_match
            });
            if store.entries.len() == before {
                return Err(format!("__BAD_REQUEST__:未找到优选 IP 条目：{target}"));
            }
            store.updated_at_ms = now_ms();
            Ok(())
        })
        .map(|s| s.to_snapshot())
        .map_err(map_store_err)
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
        store::update_edge_store(&self.store_path(), |store| {
            if keep_pinned {
                store.entries.retain(|e| e.pinned);
            } else {
                store.entries.clear();
            }
            store.updated_at_ms = now_ms();
            Ok(())
        })
        .map(|s| s.to_snapshot())
        .map_err(map_store_err)
    }

    /// 执行一次完整的边缘优选 IP 采集与分阶段真连接探测。
    pub async fn probe(
        &self,
        request: EdgePreferredIpProbeRequest,
    ) -> Result<EdgePreferredIpProbeResult, RelayDeployError> {
        self.probe_observed(request, None)
            .await
            .map_err(RelayDeployError::from)
    }

    /// 带阶段进度回调与阶段边界合作式取消的优选探测。
    pub async fn probe_observed(
        &self,
        request: EdgePreferredIpProbeRequest,
        obs: Option<&dyn crate::relay_deploy::DeployJobObserver>,
    ) -> Result<EdgePreferredIpProbeResult, RunFailure> {
        if !request.confirm {
            return Err(RunFailure::Engine(RelayDeployError::BadRequest(
                "开始优选 IP 探测会发起外部网络请求，请显式传 confirm=true".into(),
            )));
        }
        let started = Instant::now();
        let target_domain = normalize_target_domain(&request.target_domain)?;
        let port = request.port.unwrap_or(DEFAULT_PORT);
        if port == 0 {
            return Err(RunFailure::Engine(RelayDeployError::BadRequest(
                "端口号必须在 1–65535 之间".into(),
            )));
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
        let source_operators: HashMap<String, Option<String>> = builtin_edge_ip_sources()
            .iter()
            .map(|s| (s.id.clone(), s.operator.clone()))
            .collect();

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
                let sem = Arc::clone(&sem);
                handles.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await.ok()?;
                    let res = fetch_source_text(&candidates).await;
                    Some((src_id, url, res))
                }));
            }
            for h in handles {
                if let Ok(Some((src_id, url, res))) = h.await {
                    match res {
                        Ok(text) => {
                            sources_fetched += 1;
                            let parsed = parse_candidates_text(&text, &src_id, port);
                            for mut cand in parsed.ips {
                                if cand.operator.is_none() {
                                    cand.operator =
                                        source_operators.get(&src_id).cloned().flatten();
                                }
                                candidates.push(cand);
                            }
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
                let cand_op = source_operators.get(&src_id).cloned().flatten();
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
                            operator: cand_op.clone(),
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
            return Err(RunFailure::Engine(RelayDeployError::BadRequest(
                if sources_failed > 0 {
                    format!(
                    "未能从选中的数据源获取到任何有效公网候选 IP（{sources_failed} 个源拉取失败）。请尝试勾选其他数据源或填写自定义候选 IP。"
                )
                } else {
                    "未提供有效公网候选 IP（请勾选至少一条数据源，或在自定义候选列表中粘贴公网 IP）。"
                    .into()
                },
            )));
        }
        if deduped.len() > max_candidates {
            warnings.push(format!(
                "共去重收集 {raw_candidates} 个候选 IP，本次按上限截取前 {max_candidates} 个参与探测。"
            ));
            deduped.truncate(max_candidates);
        }

        report_stage(obs, "stage1_tcp", 15, "阶段一：并发 TCP 握手初筛");
        if cancelled_checkpoint(obs) {
            return Err(RunFailure::Cancelled {
                partial_changes: Vec::new(),
                compensation: vec!["TCP 初筛前取消：未修改本地优选清单".into()],
            });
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

        report_stage(
            obs,
            "stage2_http",
            45,
            "阶段二：TLS(SNI) 与 /health 实连验证",
        );
        if cancelled_checkpoint(obs) {
            return Err(RunFailure::Cancelled {
                partial_changes: Vec::new(),
                compensation: vec!["阶段二前取消：未写入优选清单（保留原结果）".into()],
            });
        }

        // 7) 阶段二：带目标域名 SNI 的真实 TLS + HTTP `/health` 验证。
        let current_max = override_max.unwrap_or_else(|| {
            self.get_store()
                .map(|s| s.policy.max_entries)
                .unwrap_or(DEFAULT_MAX_ENTRIES)
        });
        let stage2_limit = (current_max.saturating_mul(3)).clamp(16, 48);
        tcp_survivors.truncate(stage2_limit);

        let http_sem = Arc::new(Semaphore::new(concurrency.min(16)));
        let health_cache = std::sync::Arc::clone(&self.health_clients);
        let mut http_handles = Vec::with_capacity(tcp_survivors.len());
        for (cand, tcp_ms) in tcp_survivors {
            let sem = Arc::clone(&http_sem);
            let domain = target_domain.clone();
            let cache = std::sync::Arc::clone(&health_cache);
            http_handles.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                probe_http_health(cache, cand, tcp_ms, &domain, http_timeout).await
            }));
        }

        let mut results: Vec<EdgePreferredIpEntry> = Vec::new();
        let mut unknown_identity = 0usize;
        for h in http_handles {
            if let Ok(Some((entry, is_unknown))) = h.await {
                if is_unknown {
                    unknown_identity += 1;
                }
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
                "TCP 阶段通过 {tcp_passed} 个候选，但均未通过 https://{target_domain}/health 的 TLS(SNI) 实连与 MobiHop 服务身份验证（非 MobiHop 服务或连接失败会被剔除）；请确认验证域名指向正常运行的中继或换一批数据源重试。"
            ));
        } else if unknown_identity > 0 {
            warnings.push(format!(
                "有 {unknown_identity} 个候选返回 HTTP 2xx 但未包含可确认的 `service=\"mobihop-edge-relay\"`（或 apiVersion 异常），已兼容记录为 identity=unknown（服务身份未确认）。"
            ));
        }

        report_stage(obs, "stage3_speed", 70, "阶段三：多流下行带宽压测");
        if cancelled_checkpoint(obs) {
            return Err(RunFailure::Cancelled {
                partial_changes: Vec::new(),
                compensation: vec!["压测前取消：未写入优选清单（保留原结果）".into()],
            });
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
                // 压测目标 URL 也必须做公网解析校验并绑定到当前候选 IP（固定 SocketAddr，禁自动重定向）。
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
                    entry.steady_mib_per_sec = Some(steady);
                    entry.peak_mib_per_sec = Some(peak);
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

        report_stage(obs, "persist", 92, "保存优选 IP 清单");
        if cancelled_checkpoint(obs) {
            return Err(RunFailure::Cancelled {
                partial_changes: Vec::new(),
                compensation: vec!["写入清单前取消：已保留原有优选清单不变".into()],
            });
        }

        // 8) 按上限与覆盖规则持久化到本地优选清单。
        let store_snapshot = if should_save {
            store::update_edge_store(&self.store_path(), |store| {
                if let Some(m) = override_max {
                    store.policy.max_entries = m;
                }
                if let Some(rule) = request.overwrite_rule {
                    store.policy.overwrite_rule = rule;
                }
                if !results.is_empty() {
                    store.entries = merge_preferred_entries(
                        std::mem::take(&mut store.entries),
                        &results,
                        &store.policy,
                    );
                    store.updated_at_ms = now_ms();
                } else if override_max.is_some() || request.overwrite_rule.is_some() {
                    store.entries =
                        trim_entries(std::mem::take(&mut store.entries), store.policy.max_entries);
                    store.updated_at_ms = now_ms();
                }
                Ok(())
            })
            .map(|s| s.to_snapshot())
            .map_err(map_store_err)?
        } else {
            self.get_store()?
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawCandidate {
    ip: IpAddr,
    port: u16,
    source: String,
    note: Option<String>,
    operator: Option<String>,
}

#[derive(Default)]
struct ParsedCandidates {
    ips: Vec<RawCandidate>,
    domains: Vec<(String, String)>,
}

pub fn classify_health_identity(json: &Value) -> Option<(&'static str, bool)> {
    let api_version_ok = match json.get("apiVersion") {
        None | Some(Value::Null) => true,
        Some(Value::Number(n)) => n.as_u64().is_some_and(|v| v >= 1),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok().is_some_and(|v| v >= 1),
        _ => false,
    };
    match json.get("service") {
        Some(Value::String(s)) if s == "mobihop-edge-relay" && api_version_ok => {
            Some(("verified", false))
        }
        Some(Value::String(s)) if s == "mobihop-edge-relay" => Some(("unknown", true)),
        None | Some(Value::Null) => Some(("unknown", true)),
        _ => None,
    }
}

async fn probe_http_health(
    cache: std::sync::Arc<std::sync::Mutex<HashMap<String, reqwest::Client>>>,
    cand: RawCandidate,
    tcp_ms: u64,
    target_domain: &str,
    timeout: Duration,
) -> Option<(EdgePreferredIpEntry, bool)> {
    let key = format!(
        "{target_domain}|{}|{}|{}",
        cand.ip,
        cand.port,
        timeout.as_millis()
    );
    let client = {
        let cached = cache.lock().ok()?.get(&key).cloned();
        match cached {
            Some(c) => c,
            None => {
                let built = reqwest::Client::builder()
                    .resolve(target_domain, SocketAddr::new(cand.ip, cand.port))
                    .redirect(RedirectPolicy::none())
                    .timeout(timeout)
                    .user_agent(BROWSER_USER_AGENT)
                    .build()
                    .ok()?;
                if let Ok(mut map) = cache.lock() {
                    if map.len() >= 512 {
                        map.clear();
                    }
                    map.insert(key, built.clone());
                }
                built
            }
        }
    };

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

    // 有界读取 /health JSON（≤32 KiB）校验服务身份：非 MobiHop 服务明确剔除；缺字段兼容标 unknown。
    let mut resp = resp;
    let mut body: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if body.len().saturating_add(chunk.len()) > 32 * 1024 {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let json: Value = serde_json::from_slice(&body).ok()?;
    let (identity, is_unknown) = classify_health_identity(&json)?;

    Some((
        EdgePreferredIpEntry {
            ip: cand.ip.to_string(),
            port: cand.port,
            colo,
            tcp_ms: Some(tcp_ms),
            http_ms: Some(http_ms),
            target_domain: Some(target_domain.to_string()),
            source: cand.source,
            note: cand.note,
            operator: cand.operator,
            service_identity: Some(identity.to_string()),
            ..Default::default()
        },
        is_unknown,
    ))
}

/// 滑动窗口吞吐计量器：
/// - 丢弃前 `warmup`（默认 1000ms）TCP 慢启动样本，对外输出**稳态均值**（MiB/s）；
/// - 空窗不计时，跨预热边界窗口按边界之后时长等比折算；
/// - 若整段传输在预热期内即完成，退回峰值避免误报 0。
struct WindowMeter {
    started_at: Instant,
    warmup: Duration,
    window_start: Instant,
    window_bytes: u64,
    total_bytes: u64,
    peak_mib_per_sec: f64,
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
            peak_mib_per_sec: 0.0,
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
            if speed > self.peak_mib_per_sec {
                self.peak_mib_per_sec = speed;
            }
        }
    }

    fn finish(&mut self, now: Instant) -> (u64, f64, f64) {
        self.settle(now);
        let elapsed = now.saturating_duration_since(self.started_at).as_secs_f64();
        if self.peak_mib_per_sec == 0.0 && self.total_bytes > 0 && elapsed > 0.0 {
            self.peak_mib_per_sec = (self.total_bytes as f64) / (1024.0 * 1024.0) / elapsed;
        }
        let steady = if self.steady_seconds > 0.0 {
            self.steady_bytes / (1024.0 * 1024.0) / self.steady_seconds
        } else {
            self.peak_mib_per_sec
        };
        (self.total_bytes, steady, self.peak_mib_per_sec)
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

/// 拉取一个数据源：前 SOURCE_RACE_MAX 个候选并发竞速（首个完整成功胜出，其余任务中止），
/// 竞速全败后剩余候选顺序兜底；所有候选都必须通过完整 SSRF 校验（HTTPS + 全公网 DNS + 禁降级重定向）。
async fn fetch_source_text(candidates: &[String]) -> Result<String, String> {
    race_source_fetch(
        |url| async move { fetch_single_url(&url).await },
        candidates,
    )
    .await
}

async fn race_source_fetch<F, Fut>(fetcher: F, candidates: &[String]) -> Result<String, String>
where
    F: Fn(String) -> Fut + Send + Sync + Clone + 'static,
    Fut: std::future::Future<Output = Result<String, String>> + Send + 'static,
{
    if candidates.is_empty() {
        return Err("数据源没有可用链接".into());
    }
    let deadline = Instant::now() + Duration::from_secs(SOURCE_TIMEOUT_SECS);
    let remaining = || deadline.saturating_duration_since(Instant::now());

    let race_n = SOURCE_RACE_MAX.min(candidates.len());
    let mut race_set = tokio::task::JoinSet::new();
    for cand in candidates.iter().take(race_n) {
        let fetcher = fetcher.clone();
        let url = cand.clone();
        let budget = remaining();
        race_set.spawn(async move {
            match tokio::time::timeout(budget, fetcher(url)).await {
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
        match tokio::time::timeout(budget, fetcher(cand.clone())).await {
            Ok(Ok(text)) => return Ok(text),
            Ok(Err(err)) => errors.push(err),
            Err(_) => errors.push("拉取超时".into()),
        }
    }
    Err(errors.join("；"))
}

/// 校验一批解析出的 IP 全部属于公网单播（空列表或非公网一律拒绝，防 DNS rebinding 混入内网地址）。
pub fn ensure_all_public_ips(ips: &[IpAddr]) -> Result<(), String> {
    if ips.is_empty() {
        return Err("域名未解析到任何 IP 地址".into());
    }
    if let Some(bad) = ips.iter().find(|ip| !is_public_ip(**ip)) {
        return Err(format!(
            "域名解析结果包含非公网地址 {bad}（已拦截 DNS rebinding / 内网指向）"
        ));
    }
    Ok(())
}

/// 逐跳安全解析重定向目标：只允许 HTTPS（禁止 https->http 降级）、无凭据、非本地/内网 Host、字面 IP 必须公网。
/// 对非字面域名会在发起下一跳请求前再次执行 DNS 全公网解析（见 `fetch_single_url` 循环）。
pub fn resolve_safe_redirect(prev: &reqwest::Url, location: &str) -> Result<String, String> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("重定向 Location 为空或含控制字符".into());
    }
    let next = prev
        .join(trimmed)
        .map_err(|e| format!("重定向 Location 非法：{e}"))?;
    validate_source_url(next.as_str())
}

async fn resolve_public_https_host(
    parsed: &reqwest::Url,
) -> Result<(String, u16, Vec<IpAddr>), String> {
    let port = parsed.port_or_known_default().unwrap_or(443);
    if port == 0 {
        return Err("目标端口不能为 0".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL 缺少主机名".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        ensure_all_public_ips(&[ip])?;
        return Ok((host, port, vec![ip]));
    }
    if is_blocked_host(&host) {
        return Err(format!("不允许本机或内网域名：{host}"));
    }
    let resolved = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| format!("解析域名 {host} DNS 超时"))?
    .map_err(|e| format!("解析域名 {host} DNS 失败：{e}"))?;
    let mut ips: Vec<IpAddr> = Vec::new();
    for sa in resolved {
        if !ips.contains(&sa.ip()) {
            ips.push(sa.ip());
        }
    }
    // 严格要求全部解析 IP 为公网（混合 127.0.0.1 / 10.x 的响应直接整批拒绝，绝不挑选公网那条去连）。
    ensure_all_public_ips(&ips)?;
    Ok((host, port, ips))
}

async fn fetch_single_url(raw_url: &str) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(SOURCE_TIMEOUT_SECS);
    const MAX_HOPS: usize = 3;
    let mut current = validate_source_url(raw_url)?;

    for hop in 0..=MAX_HOPS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("拉取超时".into());
        }
        // 每一跳都重新执行 scheme/凭据/Host/字面 IP 校验 + 域名 DNS 全公网解析，并用 .resolve 固定连接 IP。
        let clean = validate_source_url(&current)?;
        let parsed = reqwest::Url::parse(&clean).map_err(|e| format!("URL 解析失败：{e}"))?;
        let (host, port, ips) = resolve_public_https_host(&parsed).await?;
        let chosen_ip = *ips.first().ok_or_else(|| "没有可用公网 IP".to_string())?;
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Err("拉取超时".into());
        }
        let client = reqwest::Client::builder()
            .resolve(&host, SocketAddr::new(chosen_ip, port))
            .redirect(RedirectPolicy::none())
            .timeout(budget)
            .user_agent(BROWSER_USER_AGENT)
            .build()
            .map_err(|e| format!("构建受限 HTTP 客户端失败：{e}"))?;
        let mut resp = client
            .get(&clean)
            .send()
            .await
            .map_err(|e| format!("网络请求失败：{e}"))?;
        let status = resp.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_HOPS {
                return Err(format!("重定向超过 {MAX_HOPS} 次上限"));
            }
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("HTTP {} 重定向缺少 Location", status.as_u16()))?;
            current = resolve_safe_redirect(&parsed, location)?;
            continue;
        }
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        let mut body: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len().saturating_add(chunk.len()) > SOURCE_MAX_BYTES {
                        return Err(format!("响应体积超过 {} 字节上限", SOURCE_MAX_BYTES));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => return Err(format!("读取响应体失败：{e}")),
            }
        }
        return Ok(String::from_utf8_lossy(&body).into_owned());
    }
    Err("重定向处理异常退出".into())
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

pub use mhop_relay_contract::validate::is_public_ip;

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
                            let before_len = out.ips.len();
                            parse_single_token(token, source, port, note, &mut out);
                            if out.ips.len() > before_len {
                                if let Some(op) = map
                                    .get("operator")
                                    .and_then(serde_json::Value::as_str)
                                    .and_then(normalize_operator_label)
                                {
                                    if let Some(last) = out.ips.last_mut() {
                                        last.operator = Some(op);
                                    }
                                }
                            }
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
            let op = note.as_deref().and_then(infer_operator_from_text);
            out.ips.push(RawCandidate {
                ip,
                port,
                source: source.to_string(),
                note,
                operator: op,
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

fn normalized_entry_target_key(entry: &EdgePreferredIpEntry) -> (String, u16) {
    let td = entry
        .target_domain
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    (td, entry.port)
}

fn entry_identity_key(entry: &EdgePreferredIpEntry) -> String {
    let (td, port) = normalized_entry_target_key(entry);
    format!("{td}|{port}|{}", entry.ip)
}

/// 在每个独立的 `(targetDomain, port)` 分区内分别按策略裁剪到 `max_entries`（绝不让 A 域挤掉 B 域）。
pub fn trim_entries_per_partition(
    entries: Vec<EdgePreferredIpEntry>,
    max_entries: usize,
) -> Vec<EdgePreferredIpEntry> {
    let mut order: Vec<(String, u16)> = Vec::new();
    let mut groups: HashMap<(String, u16), Vec<EdgePreferredIpEntry>> = HashMap::new();
    for entry in entries {
        let key = normalized_entry_target_key(&entry);
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(entry);
    }
    let mut out = Vec::new();
    for key in order {
        if let Some(group) = groups.remove(&key) {
            out.extend(trim_entries(group, max_entries));
        }
    }
    out
}

/// 按覆盖规则与上限合并新旧优选 IP 清单（**按 `(targetDomain, port)` 分区独立合并**）：
/// - 本次探测未涉及的其它域名/端口分区原样保留并按各自分区上限裁剪，绝不跨域覆盖；
/// - 分区内部联合键为 `(targetDomain, port, ip)`，保留运营商字段与置顶/备注属性。
pub fn merge_preferred_entries(
    existing: Vec<EdgePreferredIpEntry>,
    fresh: &[EdgePreferredIpEntry],
    policy: &EdgePreferredIpPolicy,
) -> Vec<EdgePreferredIpEntry> {
    let max_entries = policy
        .max_entries
        .clamp(MIN_EDGE_IP_MAX_ENTRIES, MAX_EDGE_IP_MAX_ENTRIES);
    let fresh_targets: HashSet<(String, u16)> =
        fresh.iter().map(normalized_entry_target_key).collect();
    if fresh_targets.is_empty() {
        return trim_entries_per_partition(existing, max_entries);
    }

    let mut other_partition: Vec<EdgePreferredIpEntry> = Vec::new();
    let mut in_scope_existing: Vec<EdgePreferredIpEntry> = Vec::new();
    for item in existing {
        if fresh_targets.contains(&normalized_entry_target_key(&item)) {
            in_scope_existing.push(item);
        } else {
            other_partition.push(item);
        }
    }
    let other_kept = trim_entries_per_partition(other_partition, max_entries);

    let mut by_key: HashMap<String, EdgePreferredIpEntry> = HashMap::new();
    match policy.overwrite_rule {
        EdgePreferredOverwriteRule::Replace => {
            for item in in_scope_existing.into_iter().filter(|e| e.pinned) {
                by_key.insert(entry_identity_key(&item), item);
            }
            for item in fresh {
                let k = entry_identity_key(item);
                if let Some(prev) = by_key.get_mut(&k) {
                    let keep_note = prev.note.clone();
                    let keep_op = prev.operator.clone();
                    *prev = item.clone();
                    prev.pinned = true;
                    if prev.note.is_none() {
                        prev.note = keep_note;
                    }
                    if prev.operator.is_none() {
                        prev.operator = keep_op;
                    }
                } else {
                    by_key.insert(k, item.clone());
                }
            }
        }
        EdgePreferredOverwriteRule::MergeFastest => {
            for item in in_scope_existing {
                by_key.insert(entry_identity_key(&item), item);
            }
            for item in fresh {
                let k = entry_identity_key(item);
                if let Some(prev) = by_key.get_mut(&k) {
                    let pinned = prev.pinned;
                    let keep_note = prev.note.clone();
                    let keep_op = prev.operator.clone();
                    let prev_ms = prev.http_ms.unwrap_or(u64::MAX);
                    let new_ms = item.http_ms.unwrap_or(u64::MAX);
                    let better_speed = match (item.steady_mib_per_sec, prev.steady_mib_per_sec) {
                        (Some(ns), Some(ps)) => ns >= ps,
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => new_ms <= prev_ms || prev.http_ms.is_none(),
                    };
                    if better_speed {
                        let prev_steady = prev.steady_mib_per_sec;
                        let prev_peak = prev.peak_mib_per_sec;
                        let prev_bytes = prev.speed_bytes;
                        let prev_ident = prev.service_identity.clone();
                        *prev = item.clone();
                        if prev.steady_mib_per_sec.is_none() {
                            prev.steady_mib_per_sec = prev_steady;
                            prev.peak_mib_per_sec = prev_peak;
                            prev.speed_bytes = prev_bytes;
                        }
                        if prev.service_identity.is_none() {
                            prev.service_identity = prev_ident;
                        }
                    } else {
                        prev.tested_at_ms = item.tested_at_ms;
                    }
                    prev.pinned = pinned;
                    if prev.note.is_none() {
                        prev.note = keep_note;
                    }
                    if prev.operator.is_none() {
                        prev.operator = keep_op;
                    }
                } else {
                    by_key.insert(k, item.clone());
                }
            }
        }
        EdgePreferredOverwriteRule::AppendKeepPinned => {
            for item in in_scope_existing {
                by_key.insert(entry_identity_key(&item), item);
            }
            for item in fresh {
                by_key
                    .entry(entry_identity_key(item))
                    .or_insert_with(|| item.clone());
            }
        }
    }

    let mut merged = other_kept;
    merged.extend(trim_entries_per_partition(
        by_key.into_values().collect(),
        max_entries,
    ));
    merged
}

fn compare_entries_for_rank(
    a: &EdgePreferredIpEntry,
    b: &EdgePreferredIpEntry,
) -> std::cmp::Ordering {
    b.pinned
        .cmp(&a.pinned)
        .then_with(|| {
            b.steady_mib_per_sec
                .is_some()
                .cmp(&a.steady_mib_per_sec.is_some())
        })
        .then_with(|| {
            b.steady_mib_per_sec
                .unwrap_or(0.0)
                .total_cmp(&a.steady_mib_per_sec.unwrap_or(0.0))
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
        assert_eq!(sources.len(), 80, "应内置全部 80 条来源清单");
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
        // 用纯内存假 fetcher 测竞速编排（零网络访问）：主源挂起，镜像立即成功 -> 镜像胜出。
        let fetcher = |url: String| async move {
            if url.contains("slow") {
                std::future::pending::<Result<String, String>>().await
            } else {
                Ok("104.16.0.1\n".to_string())
            }
        };
        let candidates = vec![
            "https://slow.example/ips.txt".to_string(),
            "https://fast.example/ips.txt".to_string(),
        ];
        let started = Instant::now();
        let text = race_source_fetch(fetcher, &candidates)
            .await
            .expect("镜像竞速应胜出");
        assert!(text.contains("104.16.0.1"));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "竞速耗时过长：{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn ssrf_localhost_http_never_connects_and_redirect_guards_hold() {
        // 本机 127.0.0.1 监听端口：传入 http://127.0.0.1 与 https://127.0.0.1 必须在 TCP 连接前就被拒绝。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            tokio::select! {
                _ = listener.accept() => { let _ = tx.send(()); }
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            }
        });
        let r1 = fetch_single_url(&format!("http://127.0.0.1:{port}/ips.txt")).await;
        let r2 = fetch_single_url(&format!("https://127.0.0.1:{port}/ips.txt")).await;
        assert!(r1.is_err() && r2.is_err(), "本机回环 URL 必须被拒绝");
        tokio::time::sleep(Duration::from_millis(80)).await;
        let connected = tokio::time::timeout(Duration::from_millis(10), &mut rx)
            .await
            .is_ok();
        srv.abort();
        assert!(!connected, "SSRF 校验失败前绝不能对本机端口建立 TCP 连接");

        // 每跳重定向校验：禁 https->http 降级、禁跳转到私网/回环 IP、禁用户凭据；同源/跨主机 HTTPS 公网目标放行。
        let prev = reqwest::Url::parse("https://public.example.com/a/list.txt").unwrap();
        assert!(resolve_safe_redirect(&prev, "https://public.example.com/b/list.txt").is_ok());
        assert!(resolve_safe_redirect(&prev, "../next.txt").is_ok());
        assert!(resolve_safe_redirect(&prev, "https://cdn.example.org/ok.txt").is_ok());
        assert!(
            resolve_safe_redirect(&prev, "http://public.example.com/down.txt").is_err(),
            "https->http 降级必须拒绝"
        );
        assert!(
            resolve_safe_redirect(&prev, "//127.0.0.1/x").is_err(),
            "跳转到 127.0.0.1 必须拒绝"
        );
        assert!(
            resolve_safe_redirect(&prev, "https://169.254.169.254/meta").is_err(),
            "跳转到云元数据 IP 必须拒绝"
        );
        assert!(resolve_safe_redirect(&prev, "https://user:pw@public.example.com/x").is_err());
        assert!(resolve_safe_redirect(&prev, "https://evil.internal/x").is_err());
    }

    #[test]
    fn dns_rebinding_mixed_or_private_answers_rejected_and_is_public_ip_shared() {
        // 公网域名若解析到 127.0.0.1 或 10.x（哪怕同时混有公网 IP）必须整批拒绝。
        let mixed_loopback: Vec<IpAddr> =
            vec!["104.16.1.1".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        let mixed_private: Vec<IpAddr> =
            vec!["10.0.0.8".parse().unwrap(), "1.1.1.1".parse().unwrap()];
        let public_only: Vec<IpAddr> = vec![
            "104.16.1.1".parse().unwrap(),
            "2606:4700::1".parse().unwrap(),
        ];
        assert!(ensure_all_public_ips(&mixed_loopback).is_err());
        assert!(ensure_all_public_ips(&mixed_private).is_err());
        assert!(ensure_all_public_ips(&[]).is_err());
        assert!(ensure_all_public_ips(&public_only).is_ok());
        // 共享单一 is_public_ip 实现：192.0.1.5 不误杀、192.0.0.1 / ::10.0.0.1 / 2001:db8::1 拒绝。
        assert!(is_public_ip("192.0.1.5".parse().unwrap()));
        assert!(!is_public_ip("192.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("::10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn health_identity_classifier_distinguishes_verified_unknown_and_non_mobihop() {
        assert_eq!(
            classify_health_identity(
                &serde_json::json!({"service":"mobihop-edge-relay","apiVersion":1})
            ),
            Some(("verified", false))
        );
        assert_eq!(
            classify_health_identity(&serde_json::json!({"ok":true,"apiVersion":1})),
            Some(("unknown", true)),
            "老版本无 service 字段应兼容记 unknown"
        );
        assert_eq!(
            classify_health_identity(
                &serde_json::json!({"service":"mobihop-edge-relay","apiVersion":0})
            ),
            Some(("unknown", true)),
            "apiVersion 异常记 unknown 并提示"
        );
        assert_eq!(
            classify_health_identity(&serde_json::json!({"service":"nginx-other","apiVersion":1})),
            None,
            "明确其它 service 的非 MobiHop HTTP 服务必须淘汰"
        );
    }

    #[test]
    fn preferred_store_partitions_merge_crud_and_legacy_migration_stay_isolated() {
        let mk_for = |td: &str, ip: &str, http_ms: u64, pinned: bool| EdgePreferredIpEntry {
            ip: ip.into(),
            port: 443,
            http_ms: Some(http_ms),
            target_domain: if td.is_empty() { None } else { Some(td.into()) },
            operator: Some("电信".into()),
            pinned,
            tested_at_ms: 100,
            ..Default::default()
        };
        let pol = EdgePreferredIpPolicy {
            max_entries: 1,
            overwrite_rule: EdgePreferredOverwriteRule::Replace,
        };

        // 域 A 用 replace 规则合并上限 1，绝不影响域 B 的优选条目。
        let existing = vec![
            mk_for("a.example.com", "104.16.0.1", 10, false),
            mk_for("b.example.com", "104.16.0.2", 20, false),
        ];
        let fresh_a = vec![mk_for("a.example.com", "104.16.0.9", 5, false)];
        let merged = merge_preferred_entries(existing, &fresh_a, &pol);
        assert_eq!(merged.len(), 2, "跨域条目必须保留且各分区按各自上限裁剪");
        assert!(merged
            .iter()
            .any(|e| e.target_domain.as_deref() == Some("b.example.com") && e.ip == "104.16.0.2"));
        assert!(merged
            .iter()
            .any(|e| e.target_domain.as_deref() == Some("a.example.com") && e.ip == "104.16.0.9"));

        // 同一 IP 在域 A 与域 B 同时存在：按目标删除只删对应分区。
        let dir = std::env::temp_dir().join(format!("mhop-edge-part-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 写入旧版 snake_case `steady_mbps` 且无 targetDomain 的旧格式文件 -> 读取迁移保留并隔离。
        let legacy_path = dir.join("edge-preferred-ips.json");
        std::fs::write(&legacy_path, r#"{"version":1,"updated_at_ms":7,"policy":{"maxEntries":20,"overwriteRule":"mergeFastest"},"entries":[{"ip":"104.16.5.1","port":443,"httpMs":30,"steady_mbps":4.5,"operator":"联通","source":"old"}]}"#).unwrap();
        let mgr = EdgePreferredIpManager::new(dir.clone()).unwrap();
        let migrated = mgr.get_store().unwrap();
        assert_eq!(migrated.entries.len(), 1);
        assert_eq!(migrated.entries[0].target_domain, None);
        assert_eq!(
            migrated.entries[0].steady_mib_per_sec,
            Some(4.5),
            "旧 steady_mbps 必须兼容读入"
        );
        assert_eq!(
            migrated.entries[0].operator.as_deref(),
            Some("联通"),
            "运营商字段必须保留"
        );
        assert!(migrated.entries[0].service_identity.as_deref() == Some("unknown"));

        // 第一次写入触发原子替换并生成迁移前备份 .bak（原文件有效 JSON 保留）。
        mgr.upsert_entry(EdgePreferredIpEntryUpsertRequest {
            confirm: true,
            ip: "104.16.5.1".into(),
            port: Some(443),
            target_domain: Some("a.example.com".into()),
            operator: Some("电信".into()),
            note: None,
            pinned: Some(false),
        })
        .unwrap();
        mgr.upsert_entry(EdgePreferredIpEntryUpsertRequest {
            confirm: true,
            ip: "104.16.5.1".into(),
            port: Some(443),
            target_domain: Some("b.example.com".into()),
            operator: None,
            note: None,
            pinned: Some(false),
        })
        .unwrap();
        let after = mgr.get_store().unwrap();
        assert!(after
            .entries
            .iter()
            .any(|e| e.target_domain.as_deref() == Some("a.example.com")));
        assert!(after
            .entries
            .iter()
            .any(|e| e.target_domain.as_deref() == Some("b.example.com")));
        assert!(
            dir.join("edge-preferred-ips.json.bak").exists(),
            "写入后必须保留迁移前 .bak 备份"
        );

        // 只删域 A 的该 IP：域 B 的同 IP 不受影响，未绑定旧条目也不受影响。
        let after_del = mgr
            .delete_entry("104.16.5.1", Some("a.example.com"), Some(443))
            .unwrap();
        assert!(!after_del
            .entries
            .iter()
            .any(|e| e.target_domain.as_deref() == Some("a.example.com")));
        assert!(after_del
            .entries
            .iter()
            .any(|e| e.target_domain.as_deref() == Some("b.example.com")));
        assert!(after_del.entries.iter().any(|e| e.target_domain.is_none()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recommended_sources_are_few_and_operator_metadata_preserved() {
        let sources = builtin_edge_ip_sources();
        let rec = default_recommended_source_ids();
        assert!(
            !rec.is_empty() && rec.len() <= 3,
            "默认推荐源应为 1–3 个，实际 {}",
            rec.len()
        );
        assert_eq!(rec.len(), sources.iter().filter(|s| s.recommended).count());
        assert!(sources
            .iter()
            .any(|s| s.operator.as_deref() == Some("电信")));
        assert!(sources
            .iter()
            .any(|s| s.operator.as_deref() == Some("联通")));
        assert!(sources
            .iter()
            .any(|s| s.operator.as_deref() == Some("移动")));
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
            steady_mib_per_sec: None,
            peak_mib_per_sec: None,
            speed_bytes: None,
            target_domain: Some("relay.example.com".into()),
            operator: None,
            service_identity: None,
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

        assert_eq!(
            mgr.get_store().unwrap().policy.max_entries,
            DEFAULT_MAX_ENTRIES
        );
        let updated = mgr
            .upsert_entry(EdgePreferredIpEntryUpsertRequest {
                confirm: true,
                ip: "104.16.132.229".into(),
                port: Some(443),
                target_domain: None,
                operator: None,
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

        let deleted = mgr.delete_entry("104.16.132.229", None, None).unwrap();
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
        // 预热期 0..1s 慢启动：0.2 MiB/s，应被丢弃不计入稳态。
        m.add(200 * 1024);
        m.settle(t0 + Duration::from_millis(500));
        m.add(200 * 1024);
        m.settle(t0 + Duration::from_secs(1));
        assert_eq!(m.steady_seconds, 0.0);
        // 稳态期 1..2s：2 MiB/s（1048576 字节 / 0.5s）。
        m.add(1024 * 1024);
        m.settle(t0 + Duration::from_millis(1500));
        m.add(2 * 1024 * 1024);
        let (total, steady, peak) = m.finish(t0 + Duration::from_secs(2));
        assert_eq!(total, 400 * 1024 + 3 * 1024 * 1024);
        assert!(
            (steady - 3.0).abs() < 0.05,
            "稳态速度应约为 3.0 MiB/s，实际 {steady}"
        );
        assert!(
            (peak - 4.0).abs() < 0.05,
            "峰值应约为 4.0 MiB/s，实际 {peak}"
        );
    }

    #[test]
    fn trim_entries_ranks_stage3_steady_speed_above_untested() {
        let slow_speed = EdgePreferredIpEntry {
            ip: "104.16.0.10".into(),
            port: 443,
            http_ms: Some(30),
            steady_mib_per_sec: Some(1.2),
            ..Default::default()
        };
        let fast_speed = EdgePreferredIpEntry {
            ip: "104.16.0.11".into(),
            port: 443,
            http_ms: Some(90),
            steady_mib_per_sec: Some(5.6),
            ..Default::default()
        };
        let no_speed = EdgePreferredIpEntry {
            ip: "104.16.0.12".into(),
            port: 443,
            http_ms: Some(20),
            steady_mib_per_sec: None,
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
                "  PREFERRED {} port={} colo={:?} tcp={:?}ms http={:?}ms steady={:?}MiB/s peak={:?}MiB/s bytes={:?} src={}",
                item.ip,
                item.port,
                item.colo,
                item.tcp_ms,
                item.http_ms,
                item.steady_mib_per_sec,
                item.peak_mib_per_sec,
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
        assert_eq!(
            mgr.get_store().unwrap().entries.len(),
            res.store.entries.len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
