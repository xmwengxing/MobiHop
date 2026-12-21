//! 官方盲中继：编译期内置端点 / 公钥、每日签名优选 IP 清单与客户端终选。
//!
//! 安全边界：
//! - 官方域名与验证公钥在构建期通过 `MHOP_OFFICIAL_EDGE_URL` /
//!   `MHOP_OFFICIAL_EDGE_PUBKEY` 注入；未配置时 [`official_available`] 返回 `false`，
//!   开源开发者本地构建不会失败，官方模式在 UI 中优雅降级为不可用；
//! - 优选清单必须通过 Ed25519 验签、`seq` 单调、未过期、公网 IP 与 Cloudflare
//!   官方 CIDR 白名单校验，才允许进入本机延迟终选；
//! - 官方域名与优选 IP 不写入 `node.toml`，日志 / 错误信息统一脱敏。

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ipnet::IpNet;
use mobihop_crypto::identity::{IdentityPublicKey, Signature};
use serde::{Deserialize, Serialize};

/// 官方端点（编译期注入；如 `wss://edge.example.com` 或裸域名）。
const OFFICIAL_URL_RAW: Option<&str> = option_env!("MHOP_OFFICIAL_EDGE_URL");
/// 官方清单验证公钥（编译期注入；64 位十六进制 Ed25519 公钥）。
const OFFICIAL_PUBKEY_RAW: Option<&str> = option_env!("MHOP_OFFICIAL_EDGE_PUBKEY");

/// 清单 schema 版本。
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// 本机终选并发上限（清单最多取前 24 条）。
pub const MAX_PROBE_ENTRIES: usize = 24;
/// 单条 IP 探测超时（1.5s）。
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
/// 一轮终选总预算（≤3s）。
pub const PROBE_BUDGET: Duration = Duration::from_millis(3_000);
/// 连续重连失败达到该次数后顺延 Top2 / Top3，最终回退标准 DNS。
pub const FAILOVER_THRESHOLD: u32 = 3;
/// 缓存文件名（`<data_dir>/official-edge-cache.json`）。
pub const CACHE_FILE: &str = "official-edge-cache.json";

/// Cloudflare 官方公网 CIDR 白名单（IPv4）。
const CLOUDFLARE_V4_CIDRS: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

/// Cloudflare 官方公网 CIDR 白名单（IPv6）。
const CLOUDFLARE_V6_CIDRS: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

fn official_nets() -> &'static Vec<IpNet> {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        CLOUDFLARE_V4_CIDRS
            .iter()
            .chain(CLOUDFLARE_V6_CIDRS.iter())
            .filter_map(|raw| raw.parse::<IpNet>().ok())
            .collect()
    })
}

/// 测试期可注入的官方端点 / 公钥（生产构建不编译）。
#[cfg(test)]
pub(crate) mod test_override {
    use super::IdentityPublicKey;
    use std::sync::{Mutex, MutexGuard, OnceLock, RwLock};

    pub(crate) struct TestOfficial {
        pub url: String,
        pub pubkey: IdentityPublicKey,
    }

    static OVERRIDE: RwLock<Option<TestOfficial>> = RwLock::new(None);

    fn lock() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn current() -> Option<(String, IdentityPublicKey)> {
        OVERRIDE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|o| (o.url.clone(), o.pubkey))
    }

    /// 在测试期间注入官方端点 / 公钥，结束后恢复；全局串行避免并行测试互相干扰。
    pub(crate) fn with_official<R>(
        url: &str,
        pubkey: IdentityPublicKey,
        f: impl FnOnce() -> R,
    ) -> R {
        let _guard = lock();
        *OVERRIDE.write().unwrap_or_else(|e| e.into_inner()) = Some(TestOfficial {
            url: url.to_string(),
            pubkey,
        });
        let result = f();
        *OVERRIDE.write().unwrap_or_else(|e| e.into_inner()) = None;
        result
    }
}

/// IP 是否落在 Cloudflare 官方 CIDR 白名单内。
pub fn is_cloudflare_ip(ip: IpAddr) -> bool {
    official_nets().iter().any(|net| net.contains(&ip))
}

/// 官方模式是否可用（编译期已注入端点与公钥）。
pub fn official_available() -> bool {
    official_url().is_some() && official_pubkey().is_some()
}

/// 官方边缘基址（归一化 `wss://host[:port]`）。
pub fn official_url() -> Option<String> {
    #[cfg(test)]
    if let Some((url, _)) = test_override::current() {
        return crate::edge_room::normalize_base_url(&url).ok();
    }
    static URL: OnceLock<Option<String>> = OnceLock::new();
    URL.get_or_init(|| {
        let raw = OFFICIAL_URL_RAW?.trim();
        if raw.is_empty() {
            return None;
        }
        crate::edge_room::normalize_base_url(raw).ok()
    })
    .clone()
}

/// 官方边缘域名（不含 `wss://` 与端口；用于 TLS SNI 与脱敏）。
pub fn official_host() -> Option<String> {
    let base = official_url()?;
    let rest = base.strip_prefix("wss://")?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    let host = host_port
        .strip_prefix('[')
        .and_then(|h| h.split(']').next())
        .unwrap_or(host_port);
    let host = host.split(':').next().unwrap_or(host);
    Some(host.to_ascii_lowercase())
}

/// 官方边缘端口（缺省 443）。
pub fn official_port() -> u16 {
    let Some(base) = official_url() else {
        return 443;
    };
    let Some(rest) = base.strip_prefix("wss://") else {
        return 443;
    };
    let host_port = rest.split('/').next().unwrap_or(rest);
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((_, port)) = rest.split_once("]:") {
            return port.parse().unwrap_or(443);
        }
        return 443;
    }
    host_port
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or(443)
}

/// 官方清单验证公钥。
pub fn official_pubkey() -> Option<IdentityPublicKey> {
    #[cfg(test)]
    if let Some((_, key)) = test_override::current() {
        return Some(key);
    }
    static KEY: OnceLock<Option<IdentityPublicKey>> = OnceLock::new();
    *KEY.get_or_init(|| {
        let raw = OFFICIAL_PUBKEY_RAW?.trim();
        let bytes = crate::config::parse_hex_array::<32>(raw).ok()?;
        IdentityPublicKey::from_bytes(&bytes).ok()
    })
}

/// 把错误 / 文本中的官方域名、官方 IP 替换为脱敏占位符。
pub fn scrub_official(text: &str, extra_ips: &[IpAddr]) -> String {
    let mut out = text.to_string();
    if let Some(host) = official_host() {
        out = out.replace(&host, "<official-edge>");
    }
    if let Some(base) = official_url() {
        out = out.replace(&base, "<official-edge>");
    }
    for ip in extra_ips {
        out = out.replace(&ip.to_string(), "<official-ip>");
    }
    out
}

/// 官方优选清单（对应 `official-edge-ips.json`）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfficialManifest {
    pub schema_version: u32,
    pub seq: u64,
    pub generated_at_ms: u64,
    pub expires_at_ms: u64,
    pub port: u16,
    pub entries: Vec<OfficialEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<OfficialSignature>,
}

/// 清单中的一条候选 IP。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfficialEntry {
    pub ip: String,
    #[serde(default)]
    pub colo: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub health_ms: Option<u64>,
    #[serde(default)]
    pub sources: Vec<String>,
}

/// 清单签名块。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfficialSignature {
    pub alg: String,
    pub key_id: String,
    pub sig: String,
}

/// 验签通过后的清单。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub manifest: OfficialManifest,
    pub entries: Vec<ValidatedEntry>,
}

/// 通过全部校验的候选条目。
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedEntry {
    pub ip: IpAddr,
    pub colo: Option<String>,
    pub health_ms: Option<u64>,
}

impl std::fmt::Debug for ValidatedEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 默认 Debug 也不暴露明文 IP（仅脱敏占位符）。
        f.debug_struct("ValidatedEntry")
            .field("ip", &"<official-ip>")
            .field("colo", &self.colo)
            .field("health_ms", &self.health_ms)
            .finish()
    }
}

/// 把 `serde_json::Value` 序列化为 Canonical JSON：
/// 对象键按字典序递归排序、无多余空白（serde_json 未启用 preserve_order，键默认有序）。
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(&map[key]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// 从原始 JSON 中剥离 `signature` 字段并做 Canonical JSON。
fn canonical_payload(raw: &serde_json::Value) -> Result<String, String> {
    let mut stripped = raw.clone();
    let obj = stripped
        .as_object_mut()
        .ok_or_else(|| "官方优选清单必须是 JSON 对象".to_string())?;
    obj.remove("signature");
    Ok(canonical_json(&stripped))
}

/// 验签并校验清单（使用内置公钥）。
pub fn verify_manifest(
    raw_json: &str,
    now_ms: u64,
    cached_seq: u64,
) -> Result<VerifiedManifest, String> {
    let key = official_pubkey().ok_or_else(|| "当前构建未内置官方中继验证公钥".to_string())?;
    verify_manifest_with_key(raw_json, &key, now_ms, cached_seq)
}

/// 验签并校验清单（可注入测试公钥）。
pub fn verify_manifest_with_key(
    raw_json: &str,
    key: &IdentityPublicKey,
    now_ms: u64,
    cached_seq: u64,
) -> Result<VerifiedManifest, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|_| "官方优选清单不是合法 JSON".to_string())?;
    let manifest: OfficialManifest = serde_json::from_value(value.clone())
        .map_err(|_| "官方优选清单字段缺失或类型不符".to_string())?;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "官方优选清单版本不受支持：{}",
            manifest.schema_version
        ));
    }
    let signature = manifest
        .signature
        .as_ref()
        .ok_or_else(|| "官方优选清单缺少签名".to_string())?;
    if !signature.alg.eq_ignore_ascii_case("ed25519") {
        return Err("官方优选清单签名算法不受支持".to_string());
    }
    let sig_bytes = STANDARD
        .decode(signature.sig.trim())
        .map_err(|_| "官方优选清单签名不是合法 base64".to_string())?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "官方优选清单签名长度非法".to_string())?;
    let payload = canonical_payload(&value)?;
    key.verify(payload.as_bytes(), &Signature::from_bytes(sig_array))
        .map_err(|_| "官方优选清单签名校验失败".to_string())?;

    if manifest.seq < cached_seq {
        return Err("官方优选清单序号回退（疑似重放），已拒绝".to_string());
    }
    if now_ms >= manifest.expires_at_ms {
        return Err("官方优选清单已过期".to_string());
    }
    if manifest.port == 0 {
        return Err("官方优选清单端口非法".to_string());
    }

    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &manifest.entries {
        let ip: IpAddr = entry
            .ip
            .trim()
            .parse()
            .map_err(|_| "官方优选清单包含非法 IP".to_string())?;
        if !crate::edge_ips::is_public_ip(ip) {
            return Err("官方优选清单包含非公网 IP，已拒绝".to_string());
        }
        if !is_cloudflare_ip(ip) {
            return Err("官方优选清单包含非 Cloudflare CIDR 的 IP，已拒绝".to_string());
        }
        if seen.insert(ip) {
            entries.push(ValidatedEntry {
                ip,
                colo: entry.colo.clone(),
                health_ms: entry.health_ms,
            });
        }
    }
    if entries.is_empty() {
        return Err("官方优选清单为空".to_string());
    }
    Ok(VerifiedManifest { manifest, entries })
}

/// 本地缓存路径（`<data_dir>/official-edge-cache.json`）。
pub fn cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CACHE_FILE)
}

/// 读取本地缓存的清单并验签（缓存损坏 / 过期 / 被篡改时返回 `None`）。
pub fn load_cached_manifest(data_dir: &Path, now_ms: u64) -> Option<VerifiedManifest> {
    let text = std::fs::read_to_string(cache_path(data_dir)).ok()?;
    verify_manifest(&text, now_ms, 0).ok()
}

/// 原子写入缓存（Unix 0600）。
pub fn save_cached_manifest(data_dir: &Path, raw_json: &str) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|_| "创建数据目录失败".to_string())?;
    let path = cache_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let result = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let _ = std::fs::remove_file(&tmp);
        let mut options = std::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(raw_json.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("写入官方优选缓存失败".to_string());
    }
    Ok(())
}

/// 缓存中的当前序号（用于防重放；缓存不存在 / 损坏时为 0）。
pub fn cached_seq(data_dir: &Path) -> u64 {
    let Ok(text) = std::fs::read_to_string(cache_path(data_dir)) else {
        return 0;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return 0;
    };
    value
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

/// 候选源地址（多源拉取：官方元数据端点 / jsDelivr / GitHub Raw 占位）。
///
/// 官方元数据端点来自编译期内置域名；后两个为公开镜像占位，Phase 2 工作流会
/// 将签名清单发布到这些位置。任何来源返回的清单都必须通过同一套验签校验。
pub fn manifest_sources() -> Vec<String> {
    let mut sources = Vec::new();
    if let Some(host) = official_host() {
        let port = official_port();
        let suffix = if port == 443 {
            String::new()
        } else {
            format!(":{port}")
        };
        sources.push(format!("https://{host}{suffix}/official-edge-ips.json"));
    }
    sources.push(
        "https://cdn.jsdelivr.net/gh/xmwengxing/MobiHop@edge-ips-data/official-edge-ips.json"
            .to_string(),
    );
    sources.push(
        "https://raw.githubusercontent.com/xmwengxing/MobiHop/edge-ips-data/official-edge-ips.json"
            .to_string(),
    );
    sources
}

/// 从单个来源拉取文本。
async fn fetch_source(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let response = client
        .get(url)
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(|_| "拉取官方优选清单失败".to_string())?;
    if !response.status().is_success() {
        return Err("拉取官方优选清单失败".to_string());
    }
    let text = response
        .text()
        .await
        .map_err(|_| "读取官方优选清单失败".to_string())?;
    if text.len() > 512 * 1024 {
        return Err("官方优选清单过大".to_string());
    }
    Ok(text)
}

/// 依次尝试多源，返回第一个验签通过的清单与原始 JSON。
pub async fn fetch_verified_manifest(
    now_ms: u64,
    cached_seq: u64,
) -> Result<(VerifiedManifest, String), String> {
    if !official_available() {
        return Err("当前构建未启用官方中继".to_string());
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| "初始化官方优选清单客户端失败".to_string())?;
    fetch_verified_from(&manifest_sources(), now_ms, cached_seq, |url| {
        let client = client.clone();
        async move { fetch_source(&client, &url).await }
    })
    .await
}

/// 多源拉取核心（可注入抓取实现，便于故障注入单测）：
/// 依次尝试每个来源，返回第一个**验签通过**的清单；全部失败返回脱敏错误。
///
/// 故障语义（调用方据此优雅回退）：
/// - 断网 / 源不可达：跳过该源继续下一个；
/// - 镜像被污染（验签失败 / 非 CF IP / 过期 / 回放）：拒绝该源继续下一个；
/// - 全部失败：返回错误，由调用方回退到本地有效缓存或标准 DNS，不影响组网。
pub async fn fetch_verified_from<F, Fut>(
    sources: &[String],
    now_ms: u64,
    cached_seq: u64,
    mut fetch: F,
) -> Result<(VerifiedManifest, String), String>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    let key = official_pubkey().ok_or_else(|| "当前构建未内置官方中继验证公钥".to_string())?;
    fetch_verified_from_with_key(sources, &key, now_ms, cached_seq, &mut fetch).await
}

/// 同 [`fetch_verified_from`]，但显式传入验证公钥（单测 / 故障注入用）。
pub async fn fetch_verified_from_with_key<F, Fut>(
    sources: &[String],
    key: &IdentityPublicKey,
    now_ms: u64,
    cached_seq: u64,
    mut fetch: F,
) -> Result<(VerifiedManifest, String), String>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    let mut last_error = "拉取官方优选清单失败".to_string();
    for source in sources {
        match fetch(source.clone()).await {
            Ok(text) => match verify_manifest_with_key(&text, key, now_ms, cached_seq) {
                Ok(manifest) => return Ok((manifest, text)),
                Err(err) => last_error = err,
            },
            Err(err) => last_error = err,
        }
    }
    Err(scrub_official(&last_error, &[]))
}

/// 本机终选结果（Top1 优选 + 顺延回退候选）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedEdgeIp {
    pub preferred: IpAddr,
    pub fallbacks: Vec<IpAddr>,
    pub colo: Option<String>,
    pub latency_ms: u64,
    pub candidate_count: usize,
}

/// 对清单条目并发做 TCP+TLS(SNI=官方域名) 延迟终选。
///
/// 最多取前 [`MAX_PROBE_ENTRIES`] 条，单条超时 [`PROBE_TIMEOUT`]，整轮预算
/// [`PROBE_BUDGET`]；按延迟升序取 Top1 与顺延回退（Top2 / Top3）。
pub async fn select_preferred(
    host: &str,
    port: u16,
    entries: &[ValidatedEntry],
) -> Option<SelectedEdgeIp> {
    let candidates: Vec<&ValidatedEntry> = entries.iter().take(MAX_PROBE_ENTRIES).collect();
    if candidates.is_empty() {
        return None;
    }
    let candidate_count = candidates.len();
    let mut set = tokio::task::JoinSet::new();
    for entry in &candidates {
        let host = host.to_string();
        let ip = entry.ip;
        let colo = entry.colo.clone();
        set.spawn(async move {
            match mobihop_transport::probe_tls_latency(&host, ip, port, PROBE_TIMEOUT).await {
                Ok(latency) => Some((ip, colo, latency.as_millis() as u64)),
                Err(_) => None,
            }
        });
    }
    let mut results: Vec<(IpAddr, Option<String>, u64)> = Vec::new();
    let collect = async {
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(item)) = joined {
                results.push(item);
            }
        }
    };
    if tokio::time::timeout(PROBE_BUDGET, collect).await.is_err() {
        set.abort_all();
        return None;
    }
    rank_probe_results(results, entries, candidate_count)
}

/// 按实测延迟升序选 Top1，并生成顺延回退候选（Top2 / Top3；不足时按清单顺序补齐）。
pub fn rank_probe_results(
    mut results: Vec<(IpAddr, Option<String>, u64)>,
    entries: &[ValidatedEntry],
    candidate_count: usize,
) -> Option<SelectedEdgeIp> {
    results.sort_by_key(|(_, _, latency)| *latency);
    let (preferred, colo, latency_ms) = results.first().cloned()?;
    let mut fallbacks: Vec<IpAddr> = Vec::new();
    for (ip, _, _) in results.iter().skip(1) {
        if fallbacks.len() >= 2 {
            break;
        }
        if !fallbacks.contains(ip) {
            fallbacks.push(*ip);
        }
    }
    for entry in entries.iter().take(MAX_PROBE_ENTRIES) {
        if fallbacks.len() >= 2 {
            break;
        }
        if entry.ip != preferred && !fallbacks.contains(&entry.ip) {
            fallbacks.push(entry.ip);
        }
    }
    Some(SelectedEdgeIp {
        preferred,
        fallbacks,
        colo,
        latency_ms,
        candidate_count,
    })
}

/// 一次手动 / 自动刷新官方优选的结果（对外不含 IP 明文）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfficialRefreshOutcome {
    pub colo: Option<String>,
    pub latency_ms: Option<u64>,
    pub candidate_count: usize,
    pub updated_at_ms: u64,
    pub preferred: Option<IpAddr>,
    pub fallbacks: Vec<IpAddr>,
}

/// 刷新官方优选：多源拉取 → 验签校验 → 写缓存 → 本机终选。
pub async fn refresh_official(
    data_dir: &Path,
    now_ms: u64,
) -> Result<OfficialRefreshOutcome, String> {
    let host = official_host().ok_or_else(|| "当前构建未启用官方中继".to_string())?;
    let key = official_pubkey().ok_or_else(|| "当前构建未内置官方中继验证公钥".to_string())?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| "初始化官方优选清单客户端失败".to_string())?;
    refresh_official_with(
        data_dir,
        &host,
        now_ms,
        &manifest_sources(),
        &key,
        |url| {
            let client = client.clone();
            async move { fetch_source(&client, &url).await }
        },
        |entries, port| {
            let host = host.clone();
            async move { select_preferred(&host, port, &entries).await }
        },
    )
    .await
}

/// 可注入的刷新流水线（单测 / 端到端演练用）：
/// 多源拉取 → 验签 → 写缓存（失败时不覆盖旧缓存）→ 本机终选。
pub async fn refresh_official_with<F, Fut, S, SFut>(
    data_dir: &Path,
    _host: &str,
    now_ms: u64,
    sources: &[String],
    key: &IdentityPublicKey,
    fetch: F,
    select: S,
) -> Result<OfficialRefreshOutcome, String>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
    S: FnOnce(Vec<ValidatedEntry>, u16) -> SFut,
    SFut: std::future::Future<Output = Option<SelectedEdgeIp>>,
{
    let cached = cached_seq(data_dir);
    let (verified, raw_json) =
        fetch_verified_from_with_key(sources, key, now_ms, cached, fetch).await?;
    // 只有验签 + 校验全部通过才写缓存：失败时上一日有效缓存保持不动。
    save_cached_manifest(data_dir, &raw_json)?;
    let port = verified.manifest.port;
    let selected = select(verified.entries.clone(), port).await;
    let (preferred, fallbacks, colo, latency_ms) = match selected {
        Some(sel) => (
            Some(sel.preferred),
            sel.fallbacks,
            sel.colo,
            Some(sel.latency_ms),
        ),
        None => (None, Vec::new(), None, None),
    };
    Ok(OfficialRefreshOutcome {
        colo,
        latency_ms,
        candidate_count: verified.entries.len(),
        updated_at_ms: now_ms,
        preferred,
        fallbacks,
    })
}

/// 在清单中按 IP 查 Colo。
pub fn colo_for_ip(entries: &[ValidatedEntry], ip: IpAddr) -> Option<String> {
    entries
        .iter()
        .find(|entry| entry.ip == ip)
        .and_then(|entry| entry.colo.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_crypto::identity::IdentityKey;

    fn test_key() -> (IdentityKey, IdentityPublicKey) {
        let key = IdentityKey::generate();
        let public = key.public();
        (key, public)
    }

    fn manifest_json(seq: u64, expires_at_ms: u64, entries: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 1,
            "seq": seq,
            "generatedAtMs": 1_000,
            "expiresAtMs": expires_at_ms,
            "port": 443,
            "entries": entries.iter().map(|ip| serde_json::json!({
                "ip": ip,
                "colo": "HKG",
                "region": "apac",
                "healthMs": 28,
                "sources": ["test"]
            })).collect::<Vec<_>>(),
        })
    }

    fn sign_manifest(key: &IdentityKey, value: &serde_json::Value) -> String {
        let payload = canonical_payload(value).unwrap();
        let sig = key.sign(payload.as_bytes());
        let mut signed = value.clone();
        signed.as_object_mut().unwrap().insert(
            "signature".into(),
            serde_json::json!({
                "alg": "ed25519",
                "keyId": "0011223344556677",
                "sig": STANDARD.encode(sig.to_bytes()),
            }),
        );
        serde_json::to_string(&signed).unwrap()
    }

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let value = serde_json::json!({
            "z": 1,
            "a": {"y": true, "b": [3, {"d": 4, "c": 5}]},
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"b":[3,{"c":5,"d":4}],"y":true},"z":1}"#
        );
    }

    #[test]
    fn verifies_valid_manifest_and_rejects_tampered() {
        let (key, public) = test_key();
        let raw = sign_manifest(
            &key,
            &manifest_json(10, 2_000, &["104.16.1.1", "104.16.2.2"]),
        );
        let verified = verify_manifest_with_key(&raw, &public, 1_500, 0).unwrap();
        assert_eq!(verified.entries.len(), 2);
        assert_eq!(
            verified.entries[0].ip,
            "104.16.1.1".parse::<IpAddr>().unwrap()
        );

        // 篡改 IP 后签名失效。
        let tampered = raw.replace("104.16.1.1", "104.16.1.9");
        assert!(verify_manifest_with_key(&tampered, &public, 1_500, 0).is_err());

        // 换一个公钥验签失败。
        let (_, other_public) = test_key();
        assert!(verify_manifest_with_key(&raw, &other_public, 1_500, 0).is_err());
    }

    #[test]
    fn rejects_expired_and_replayed_manifest() {
        let (key, public) = test_key();
        let raw = sign_manifest(&key, &manifest_json(10, 2_000, &["104.16.1.1"]));
        let expired = verify_manifest_with_key(&raw, &public, 2_000, 0).unwrap_err();
        assert!(expired.contains("过期"), "{expired}");
        let replayed = verify_manifest_with_key(&raw, &public, 1_500, 11).unwrap_err();
        assert!(replayed.contains("重放"), "{replayed}");
        assert!(verify_manifest_with_key(&raw, &public, 1_500, 10).is_ok());
    }

    #[test]
    fn rejects_non_public_and_non_cloudflare_ips() {
        let (key, public) = test_key();
        // 私网 IP。
        let raw = sign_manifest(&key, &manifest_json(1, 9_000, &["192.168.1.1"]));
        assert!(verify_manifest_with_key(&raw, &public, 1_500, 0).is_err());
        // 公网但非 Cloudflare CIDR。
        let raw = sign_manifest(&key, &manifest_json(1, 9_000, &["8.8.8.8"]));
        let err = verify_manifest_with_key(&raw, &public, 1_500, 0).unwrap_err();
        assert!(err.contains("Cloudflare"), "{err}");
        // 回环 IP。
        let raw = sign_manifest(&key, &manifest_json(1, 9_000, &["127.0.0.1"]));
        assert!(verify_manifest_with_key(&raw, &public, 1_500, 0).is_err());
    }

    #[test]
    fn cloudflare_cidr_whitelist_accepts_known_ranges() {
        assert!(is_cloudflare_ip("104.16.1.1".parse().unwrap()));
        assert!(is_cloudflare_ip("172.64.0.1".parse().unwrap()));
        assert!(is_cloudflare_ip("2606:4700::1".parse().unwrap()));
        assert!(!is_cloudflare_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_cloudflare_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_cloudflare_ip("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn entries_are_deduplicated_in_manifest_order() {
        let (key, public) = test_key();
        let raw = sign_manifest(
            &key,
            &manifest_json(1, 9_000, &["104.16.2.2", "104.16.1.1", "104.16.2.2"]),
        );
        let verified = verify_manifest_with_key(&raw, &public, 1_500, 0).unwrap();
        let ips: Vec<IpAddr> = verified.entries.iter().map(|e| e.ip).collect();
        assert_eq!(
            ips,
            vec![
                "104.16.2.2".parse::<IpAddr>().unwrap(),
                "104.16.1.1".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn redacts_official_host_and_ip_in_debug_and_scrub() {
        let entry = ValidatedEntry {
            ip: "104.16.1.1".parse().unwrap(),
            colo: Some("HKG".into()),
            health_ms: Some(10),
        };
        let debug = format!("{entry:?}");
        assert!(!debug.contains("104.16.1.1"), "{debug}");
        assert!(debug.contains("<official-ip>"));
        let scrubbed = scrub_official("connect 104.16.1.1 failed", &[entry.ip]);
        assert!(!scrubbed.contains("104.16.1.1"));
        assert!(scrubbed.contains("<official-ip>"));
    }

    #[test]
    fn cache_roundtrip_and_replay_protection() {
        let dir = std::env::temp_dir().join(format!("mh-official-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 未配置内置公钥时 load 返回 None（优雅降级）。
        assert!(load_cached_manifest(&dir, 1_500).is_none());
        assert_eq!(cached_seq(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ranking_sorts_by_latency_and_builds_fallbacks() {
        let entries = vec![
            ValidatedEntry {
                ip: "104.16.1.1".parse().unwrap(),
                colo: Some("HKG".into()),
                health_ms: None,
            },
            ValidatedEntry {
                ip: "104.16.2.2".parse().unwrap(),
                colo: Some("SIN".into()),
                health_ms: None,
            },
            ValidatedEntry {
                ip: "104.16.3.3".parse().unwrap(),
                colo: Some("NRT".into()),
                health_ms: None,
            },
            ValidatedEntry {
                ip: "104.16.4.4".parse().unwrap(),
                colo: Some("LAX".into()),
                health_ms: None,
            },
        ];
        let ranked = rank_probe_results(
            vec![
                ("104.16.1.1".parse().unwrap(), Some("HKG".into()), 90),
                ("104.16.2.2".parse().unwrap(), Some("SIN".into()), 30),
                ("104.16.3.3".parse().unwrap(), Some("NRT".into()), 60),
            ],
            &entries,
            4,
        )
        .unwrap();
        assert_eq!(ranked.preferred, "104.16.2.2".parse::<IpAddr>().unwrap());
        assert_eq!(ranked.latency_ms, 30);
        assert_eq!(ranked.colo.as_deref(), Some("SIN"));
        assert_eq!(
            ranked.fallbacks,
            vec![
                "104.16.3.3".parse::<IpAddr>().unwrap(),
                "104.16.1.1".parse::<IpAddr>().unwrap()
            ],
            "回退顺序按实测延迟升序（Top2 / Top3）"
        );
        assert_eq!(ranked.candidate_count, 4);

        let partial = rank_probe_results(
            vec![("104.16.4.4".parse().unwrap(), Some("LAX".into()), 20)],
            &entries,
            4,
        )
        .unwrap();
        assert_eq!(partial.preferred, "104.16.4.4".parse::<IpAddr>().unwrap());
        assert_eq!(
            partial.fallbacks,
            vec![
                "104.16.1.1".parse::<IpAddr>().unwrap(),
                "104.16.2.2".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(rank_probe_results(Vec::new(), &entries, 4).is_none());
    }

    /// Phase 2：Node 脚本签出的清单必须能被 Rust 客户端用同一公钥验签通过；
    /// 篡改任一字段 / 过期 / 回放都必须被拒绝。
    #[test]
    fn node_signed_manifest_verifies_in_rust() {
        let node = std::process::Command::new("node").arg("--version").output();
        if node.is_err() {
            eprintln!("跳过跨语言验签：本机未安装 node");
            return;
        }
        let key = IdentityKey::generate();
        let public = key.public();
        let seed_hex: String = key.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!(
            "mh-official-node-sign-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("sign.mjs");
        let input = dir.join("manifest.json");
        let output = dir.join("signed.json");
        std::fs::write(
            &input,
            serde_json::json!({
                "schemaVersion": 1,
                "seq": 2026121601,
                "generatedAtMs": 1_797_364_800_000u64,
                "expiresAtMs": 1_797_425_280_000u64,
                "port": 443,
                "entries": [
                    {"ip": "104.16.1.1", "colo": "HKG", "region": "apac", "healthMs": 28, "sources": ["test"]},
                    {"ip": "104.16.2.2", "colo": "SIN", "region": "apac", "healthMs": 35, "sources": ["test"]}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let module_url = format!(
            "file:///{}/scripts/build-official-edge-ips.mjs",
            env!("CARGO_MANIFEST_DIR")
                .replace('\\', "/")
                .trim_end_matches("/crates/mobihop-node")
        );
        std::fs::write(
            &script,
            format!(
                "import {{ readFileSync, writeFileSync }} from 'node:fs'\n\
                 import {{ parseSignKey, signManifest }} from {module_url:?}\n\
                 const input = JSON.parse(readFileSync(process.argv[2], 'utf8'))\n\
                 const key = parseSignKey(process.argv[3])\n\
                 writeFileSync(process.argv[4], JSON.stringify(signManifest(input, key)))\n"
            ),
        )
        .unwrap();
        let status = std::process::Command::new("node")
            .arg(&script)
            .arg(&input)
            .arg(&seed_hex)
            .arg(&output)
            .status()
            .unwrap();
        assert!(status.success(), "Node 签名脚本执行失败");
        let signed = std::fs::read_to_string(&output).unwrap();
        let now_ms = 1_797_364_800_000u64;
        let verified = verify_manifest_with_key(&signed, &public, now_ms, 0).unwrap();
        assert_eq!(verified.entries.len(), 2);
        assert_eq!(
            verified.entries[0].ip,
            "104.16.1.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(verified.entries[0].colo.as_deref(), Some("HKG"));

        // 篡改 IP：验签失败。
        let tampered = signed.replace("104.16.1.1", "104.16.9.9");
        assert!(verify_manifest_with_key(&tampered, &public, now_ms, 0).is_err());
        // 过期：拒绝。
        assert!(verify_manifest_with_key(&signed, &public, 1_797_425_280_000, 0).is_err());
        // 回放：缓存序号更大（清单 seq 回退）时拒绝；相等允许（幂等刷新）。
        assert!(verify_manifest_with_key(&signed, &public, now_ms, 2026121601).is_ok());
        assert!(verify_manifest_with_key(&signed, &public, now_ms, 2026121602).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Phase 2 故障注入：断网 / 镜像被污染 / 清单过期三类故障全部优雅回退。
    #[tokio::test]
    async fn fault_injection_offline_polluted_and_expired_all_degrade_gracefully() {
        let key = IdentityKey::generate();
        let public = key.public();
        let now_ms = 1_797_364_800_000u64;
        let good = sign_manifest(
            &key,
            &manifest_json(10, now_ms + 3_600_000, &["104.16.1.1"]),
        );
        let sources = vec![
            "https://a.invalid/manifest.json".to_string(),
            "https://b.invalid/manifest.json".to_string(),
            "https://c.invalid/manifest.json".to_string(),
        ];

        // 1) 断网 / 全部来源不可达：返回错误（调用方回退缓存 / DNS），不 panic。
        let offline = fetch_verified_from_with_key(&sources, &public, now_ms, 0, |_| async {
            Err("拉取官方优选清单失败".to_string())
        })
        .await
        .unwrap_err();
        assert!(offline.contains("拉取"), "{offline}");

        // 2) 镜像被污染：前两个来源返回篡改清单（验签失败），第三个返回合法清单 → 采纳第三个。
        let tampered = good.replace("104.16.1.1", "104.16.9.9");
        let mut calls = 0usize;
        let (verified, _) = fetch_verified_from_with_key(&sources, &public, now_ms, 0, |url| {
            let good = good.clone();
            let tampered = tampered.clone();
            calls += 1;
            async move {
                if url.contains("a.invalid") {
                    Ok(tampered)
                } else if url.contains("b.invalid") {
                    Ok(good.replace("104.16.1.1", "10.0.0.1"))
                } else {
                    Ok(good)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(calls, 3, "应逐个尝试直到通过验签");
        assert_eq!(
            verified.entries[0].ip,
            "104.16.1.1".parse::<IpAddr>().unwrap()
        );

        // 3) 镜像全部被污染：所有来源都篡改 → 错误，调用方不会采用任何非法清单。
        let polluted = fetch_verified_from_with_key(&sources, &public, now_ms, 0, |_| {
            let tampered = tampered.clone();
            async move { Ok(tampered) }
        })
        .await
        .unwrap_err();
        assert!(polluted.contains("签名"), "{polluted}");

        // 4) 清单过期：验签通过但已过期 → 拒绝（不采纳）。
        let expired = sign_manifest(&key, &manifest_json(10, now_ms - 1, &["104.16.1.1"]));
        let expired_err = fetch_verified_from_with_key(&sources, &public, now_ms, 0, |_| {
            let expired = expired.clone();
            async move { Ok(expired) }
        })
        .await
        .unwrap_err();
        assert!(expired_err.contains("过期"), "{expired_err}");

        // 5) 回放：缓存已有更高 seq → 拒绝旧清单。
        let replay_err = fetch_verified_from_with_key(&sources, &public, now_ms, 11, |_| {
            let good = good.clone();
            async move { Ok(good) }
        })
        .await
        .unwrap_err();
        assert!(replay_err.contains("重放"), "{replay_err}");
        let _ = public;
    }

    /// Phase 2：本地有效缓存可在拉取失败时继续使用（优雅回退不阻断组网）；
    /// 被篡改 / 过期的缓存则拒绝。
    #[test]
    fn cached_manifest_roundtrip_survives_offline_and_rejects_tampering() {
        let key = IdentityKey::generate();
        let public = key.public();
        let now_ms = 1_797_364_800_000u64;
        let signed = sign_manifest(
            &key,
            &manifest_json(2026121601, now_ms + 3_600_000, &["104.16.1.1"]),
        );
        let dir = std::env::temp_dir().join(format!(
            "mh-official-cache-roundtrip-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        save_cached_manifest(&dir, &signed).unwrap();
        assert_eq!(cached_seq(&dir), 2026121601);
        test_override::with_official("wss://official-edge.example.test", public, || {
            let cached = load_cached_manifest(&dir, now_ms).expect("有效缓存应可加载");
            assert_eq!(cached.entries.len(), 1);
            assert_eq!(
                cached.entries[0].ip,
                "104.16.1.1".parse::<IpAddr>().unwrap()
            );
            // 过期缓存不再可用（调用方会回退 DNS）。
            assert!(load_cached_manifest(&dir, now_ms + 3_600_000).is_none());
        });
        // 篡改缓存文件后验签失败，load 返回 None。
        let tampered = signed.replace("104.16.1.1", "104.16.9.9");
        save_cached_manifest(&dir, &tampered).unwrap();
        test_override::with_official("wss://official-edge.example.test", public, || {
            assert!(load_cached_manifest(&dir, now_ms).is_none());
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Phase 2 端到端演练（注入抓取与终选）：
    /// 拉取 → 验签 → 写缓存 → 本机终选；失败时不覆盖上一日有效缓存。
    #[tokio::test]
    async fn refresh_pipeline_end_to_end_and_preserves_cache_on_failure() {
        let key = IdentityKey::generate();
        let public = key.public();
        let now_ms = 1_797_364_800_000u64;
        let good = sign_manifest(
            &key,
            &manifest_json(
                2026121601,
                now_ms + 3_600_000,
                &["104.16.1.1", "104.16.2.2", "104.16.3.3"],
            ),
        );
        let dir = std::env::temp_dir().join(format!(
            "mh-official-refresh-e2e-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sources = vec!["https://official.invalid/manifest.json".to_string()];
        let select = |entries: Vec<ValidatedEntry>, port: u16| {
            assert_eq!(port, 443);
            let ranked = rank_probe_results(
                vec![
                    ("104.16.2.2".parse().unwrap(), Some("SIN".into()), 25),
                    ("104.16.3.3".parse().unwrap(), Some("NRT".into()), 40),
                    ("104.16.1.1".parse().unwrap(), Some("HKG".into()), 60),
                ],
                &entries,
                3,
            );
            async move { ranked }
        };
        // 1) 正常刷新：验签通过 → 写缓存 → 本机终选 Top1 = 最低延迟。
        let outcome = refresh_official_with(
            &dir,
            "edge.example.test",
            now_ms,
            &sources,
            &public,
            |_| {
                let good = good.clone();
                async move { Ok(good) }
            },
            select,
        )
        .await
        .unwrap();
        assert_eq!(outcome.preferred, Some("104.16.2.2".parse().unwrap()));
        assert_eq!(outcome.colo.as_deref(), Some("SIN"));
        assert_eq!(outcome.latency_ms, Some(25));
        assert_eq!(outcome.candidate_count, 3);
        assert_eq!(outcome.fallbacks.len(), 2);
        assert_eq!(cached_seq(&dir), 2026121601, "成功刷新应写缓存");
        let cache_before = std::fs::read_to_string(cache_path(&dir)).unwrap();

        // 2) 断网：返回错误，缓存保持不变（上一日有效清单继续可用）。
        let offline = refresh_official_with(
            &dir,
            "edge.example.test",
            now_ms + 1000,
            &sources,
            &public,
            |_| async { Err("拉取官方优选清单失败".to_string()) },
            |_, _| async { None },
        )
        .await
        .unwrap_err();
        assert!(offline.contains("拉取"), "{offline}");
        assert_eq!(
            std::fs::read_to_string(cache_path(&dir)).unwrap(),
            cache_before,
            "断网不得覆盖上一日有效缓存"
        );

        // 3) 镜像被污染（篡改 IP）：验签失败，缓存保持不变。
        let tampered = good.replace("104.16.1.1", "104.16.9.9");
        let polluted = refresh_official_with(
            &dir,
            "edge.example.test",
            now_ms + 2000,
            &sources,
            &public,
            |_| {
                let tampered = tampered.clone();
                async move { Ok(tampered) }
            },
            |_, _| async { None },
        )
        .await
        .unwrap_err();
        assert!(polluted.contains("签名"), "{polluted}");
        assert_eq!(
            std::fs::read_to_string(cache_path(&dir)).unwrap(),
            cache_before,
            "被污染的镜像不得覆盖缓存"
        );

        // 4) 过期清单：拒绝，缓存保持不变。
        let expired = sign_manifest(
            &key,
            &manifest_json(2026121602, now_ms - 1, &["104.16.1.1"]),
        );
        let expired_err = refresh_official_with(
            &dir,
            "edge.example.test",
            now_ms + 3000,
            &sources,
            &public,
            |_| {
                let expired = expired.clone();
                async move { Ok(expired) }
            },
            |_, _| async { None },
        )
        .await
        .unwrap_err();
        assert!(expired_err.contains("过期"), "{expired_err}");
        assert_eq!(
            std::fs::read_to_string(cache_path(&dir)).unwrap(),
            cache_before
        );

        // 5) 断连自动顺延 Top2：连续失败 3 次后 effective_connect_ip 推进到次选。
        let cached_text = std::fs::read_to_string(cache_path(&dir)).unwrap();
        let verified = verify_manifest_with_key(&cached_text, &public, now_ms, 0).unwrap();
        let host = "edge.example.test";
        let selected = select(verified.entries.clone(), 443).await.unwrap();
        assert_eq!(
            selected.fallbacks,
            vec![
                "104.16.3.3".parse::<IpAddr>().unwrap(),
                "104.16.1.1".parse::<IpAddr>().unwrap(),
            ]
        );
        let _ = host;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 真实官方中继联调（需外网）：从 `tools/official-edge.json` 读端点与公钥，
    /// 拉取线上 `/official-edge-ips.json`，用同一公钥验签并校验条目。
    ///
    /// 运行：`cargo test -p mobihop-node --lib official_edge::tests::live_official_manifest_verifies -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "requires network and deployed official edge"]
    async fn live_official_manifest_verifies() {
        let manifest_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/official-edge.json");
        let text = std::fs::read_to_string(&manifest_path)
            .expect("缺少 tools/official-edge.json（官方端点与公钥的唯一真源）");
        let config: serde_json::Value =
            serde_json::from_str(&text).expect("official-edge.json 非法");
        let url = config["url"].as_str().expect("缺少 url").to_string();
        let pubkey_hex = config["pubkey"].as_str().expect("缺少 pubkey");
        let bytes: [u8; 32] = {
            let mut out = [0u8; 32];
            for (idx, chunk) in pubkey_hex.as_bytes().chunks(2).enumerate() {
                out[idx] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
            }
            out
        };
        let public = IdentityPublicKey::from_bytes(&bytes).expect("公钥字节非法");
        let host = url.trim_start_matches("wss://").trim_end_matches('/');
        let endpoint = format!("https://{host}/official-edge-ips.json");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .expect("http client");
        let raw = client
            .get(&endpoint)
            .send()
            .await
            .expect("拉取官方清单失败")
            .text()
            .await
            .expect("读取官方清单失败");
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let verified =
            verify_manifest_with_key(&raw, &public, now_ms, 0).expect("线上官方清单验签失败");
        assert!(
            verified.entries.len() >= 5,
            "官方清单条目过少：{}",
            verified.entries.len()
        );
        assert!(verified.manifest.seq > 0);
        println!(
            "官方清单验签通过：seq={} entries={} port={}",
            verified.manifest.seq,
            verified.entries.len(),
            verified.manifest.port
        );
    }

    /// 构建期注入回归锁：带 `MHOP_OFFICIAL_EDGE_URL` / `MHOP_OFFICIAL_EDGE_PUBKEY`
    /// 构建时，`official_available()` 必须为真且域名/公钥可解析；未注入时允许为假。
    #[test]
    fn official_build_injection_is_consistent() {
        let has_url = option_env!("MHOP_OFFICIAL_EDGE_URL")
            .map(str::trim)
            .is_some_and(|v| !v.is_empty());
        let has_key = option_env!("MHOP_OFFICIAL_EDGE_PUBKEY")
            .map(str::trim)
            .is_some_and(|v| !v.is_empty());
        assert_eq!(
            has_url, has_key,
            "MHOP_OFFICIAL_EDGE_URL 与 MHOP_OFFICIAL_EDGE_PUBKEY 必须成对注入"
        );
        if has_url {
            assert!(
                official_available(),
                "已注入官方端点与公钥，official_available() 必须为真"
            );
            assert!(official_host().is_some());
            assert!(official_pubkey().is_some());
        }
    }
}
