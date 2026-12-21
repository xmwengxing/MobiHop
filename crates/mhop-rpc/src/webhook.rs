//! P1-5：事件推送出口（Webhook）。
//!
//! 补齐此前「有结构化事件环形日志 + `/api/v1/events`，但无对外 Webhook」的缺口
//! （矩阵 I6 = 1）。
//!
//! 四条纪律：
//! 1. **投递绝不阻塞事件写入**：[`crate::events::EventLog::push`] 是同步且**在环锁内**
//!    执行的，任何网络 I/O 都不能发生在那里。本模块只在 `push` 末尾做一次
//!    **无阻塞入队**（`try_send`），真正的 HTTP 由独立 tokio 任务完成；队列满时
//!    **丢弃并计数**，绝不反压事件日志（事件日志是排障基座，Webhook 是可选出口）。
//! 2. **签名可验证**：每个请求带 `X-MobiHop-Signature: sha256=<hex>`，
//!    计算对象是 `"{timestamp}.{body}"`（与 Stripe / GitHub 同源的做法）。
//!    接收方必须**同时校验时间戳**（防重放）—— 只验签名不验时间戳等于没防重放。
//! 3. **失败重试与退避**：5xx / 429 / 网络错误按指数退避重试（带上限）；
//!    4xx（除 429）视为**配置错误**，立即放弃 —— 对一个永远不会成功的端点
//!    重试只是浪费连接。
//! 4. **secret 不回显**：写入后任何读接口都只返回掩码，`GET` 不含明文。
//!
//! 安全边界：
//! - 端点必须是 `https`（`http` 仅允许回环，便于本机自测）；
//! - **拒绝**解析到回环 / 私网 / 链路本地 / 未指定 / 组播地址的**主机名**
//!   （DNS rebinding 仍需接收方侧配合，这里只挡明显的 SSRF 目标）；
//! - 投递**不带**任何节点凭据（Authorization / Cookie 一律不加），只带签名。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::events::{Event, EventKind, Severity};

/// 配置文件名（相对数据目录的 `observability/`）。
pub const WEBHOOKS_FILE: &str = "webhooks.json";

/// 单个端点最多重试次数（不含首次投递）。
pub const MAX_ATTEMPTS: u32 = 5;
/// 首次退避基数；第 n 次重试等待 `BASE * 2^(n-1)`，上限 [`MAX_BACKOFF`].
pub const BASE_BACKOFF_MS: u64 = 1_000;
/// 退避上限（避免端点长时间不可用时无限拉长等待）。
pub const MAX_BACKOFF_MS: u64 = 60_000;
/// 单次投递超时。
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);
/// 内存队列上限；超过即丢弃并计数（绝不反压事件日志）。
pub const QUEUE_CAPACITY: usize = 1024;
/// 端点数量上限（防止配置被写爆）。
pub const MAX_ENDPOINTS: usize = 16;

/// 一个 Webhook 端点。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookEndpoint {
    /// 稳定 ID（十六进制随机；用于增删改，不依赖 URL）。
    pub id: String,
    /// 人类可读名称。
    pub name: String,
    /// 目标 URL。
    pub url: String,
    /// 订阅的事件类别（空 = 全部类别）。
    #[serde(default)]
    pub kinds: Vec<EventKind>,
    /// 最低级别（只推送不低于该级别的事件；缺省 `info` = 全推）。
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    /// 是否启用。
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// HMAC 密钥（**只写**：读接口一律掩码，绝不回显）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

fn default_min_severity() -> Severity {
    Severity::Info
}

fn default_true() -> bool {
    true
}

/// 对外视图（secret 已掩码）。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookEndpointView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kinds: Vec<EventKind>,
    pub min_severity: Severity,
    pub enabled: bool,
    /// 是否已配置密钥（**不含明文**）。
    pub secret_configured: bool,
    /// 密钥掩码（只显示前 4 位，其余以 `…` 代替；未配置为 `null`）。
    pub secret_masked: Option<String>,
}

/// 局部更新补丁（字段缺省 = 不改；`secret = Some("")` 表示清空密钥）。
///
/// 用结构体而不是一串 `Option` 参数：7 个同类型 `Option` 极易传错位置，
/// 且 clippy 的 `too_many_arguments` 也会拦。
#[derive(Clone, Debug, Default)]
pub struct WebhookPatch {
    pub name: Option<String>,
    pub url: Option<String>,
    pub kinds: Option<Vec<EventKind>>,
    pub min_severity: Option<Severity>,
    pub enabled: Option<bool>,
    pub secret: Option<String>,
}

impl From<&WebhookEndpoint> for WebhookEndpointView {
    fn from(ep: &WebhookEndpoint) -> Self {
        Self {
            id: ep.id.clone(),
            name: ep.name.clone(),
            url: ep.url.clone(),
            kinds: ep.kinds.clone(),
            min_severity: ep.min_severity,
            enabled: ep.enabled,
            secret_configured: ep.secret.as_deref().is_some_and(|s| !s.is_empty()),
            secret_masked: ep
                .secret
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(mask_secret),
        }
    }
}

/// 密钥掩码：只保留前 4 个字符（不足 4 个则全部替换为 `…`）。
fn mask_secret(secret: &str) -> String {
    let head: String = secret.chars().take(4).collect();
    if secret.chars().count() <= 4 {
        "…".into()
    } else {
        format!("{head}…")
    }
}

/// 级别序（用于 `min_severity` 比较）。
fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Warn => 1,
        Severity::Error => 2,
    }
}

/// 端点是否订阅该事件（类别 + 级别双重过滤）。
pub fn endpoint_matches(ep: &WebhookEndpoint, event: &Event) -> bool {
    if !ep.enabled {
        return false;
    }
    if !ep.kinds.is_empty() && !ep.kinds.contains(&event.kind) {
        return false;
    }
    severity_rank(event.severity) >= severity_rank(ep.min_severity)
}

/// 签名：`sha256=hex(HMAC-SHA256(secret, "{timestamp}.{body}"))`。
///
/// 为什么把时间戳放进签名体：只签 body 时，攻击者可以**原样重放**一个旧的合法
/// 请求（签名依然有效）。把时间戳纳入签名并要求接收方校验窗口，才真正防重放。
pub fn sign(secret: &str, timestamp: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new(secret.as_bytes());
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex(&mac.finalize()))
}

/// 常量时间比较（避免按字节提前返回带来的时序侧信道）。
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 极简 HMAC-SHA256（RFC 2104）。
///
/// 不引入 `hmac` crate：工作区只有 `sha2`，而 HMAC 只是「两次哈希 + 异或ipad/opad」，
/// 手写 20 行且可被单测用 RFC 4231 官方向量校验（见测试）。
struct HmacSha256 {
    inner: Sha256,
    opad: [u8; 64],
}

impl HmacSha256 {
    const BLOCK: usize = 64;

    fn new(key: &[u8]) -> Self {
        let mut block = [0u8; Self::BLOCK];
        if key.len() > Self::BLOCK {
            let digest = Sha256::digest(key);
            block[..digest.len()].copy_from_slice(&digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; Self::BLOCK];
        let mut opad = [0x5cu8; Self::BLOCK];
        for i in 0..Self::BLOCK {
            ipad[i] ^= block[i];
            opad[i] ^= block[i];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        Self { inner, opad }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finalize(self) -> Vec<u8> {
        let inner = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(self.opad);
        outer.update(inner);
        outer.finalize().to_vec()
    }
}

/// 端点 URL 校验。
///
/// 返回 `Err(原因)` 时**不得**写入配置。
pub fn validate_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL 不能为空".into());
    }
    let url = reqwest::Url::parse(trimmed).map_err(|e| format!("URL 无法解析: {e}"))?;
    let scheme = url.scheme();
    // `host_str()` 对 IPv6 返回**带方括号**的形式（`[::1]`），直接 `parse::<IpAddr>()`
    // 会失败并让下面的 SSRF 判定整段失效；因此主机统一从 `host()` 枚举取。
    let host = url.host_str().ok_or_else(|| "URL 缺少主机名".to_string())?;
    // `url` 是 reqwest 的传递依赖、不是本 crate 的直接依赖，因此不引 `url::Host`：
    // 剥掉 IPv6 字面量的方括号后直接解析即可。
    let host_ip = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<std::net::IpAddr>()
        .ok();

    let is_loopback_host =
        host.eq_ignore_ascii_case("localhost") || host_ip.is_some_and(|ip| ip.is_loopback());

    match scheme {
        "https" => {
            if is_loopback_host {
                return Err(
                    "https 不允许指向回环地址（https://localhost / 127.0.0.1 / ::1）；本地自测请使用 http".into(),
                );
            }
        }
        // http 只放行回环：自测场景（本地起一个接收端）需要它，
        // 但公网明文传输会把事件内容与签名一起暴露。
        "http" if is_loopback_host => {}
        "http" => {
            return Err(
                "http 仅允许回环地址（localhost / 127.0.0.1 / ::1）；公网端点必须用 https".into(),
            )
        }
        other => return Err(format!("不支持的协议 {other}（只支持 https / 回环 http）")),
    }

    // 回环只对上面放行的 `http` 例外：`https://[::1]` / `https://127.0.0.1` 已在上面拒绝
    // 或在此被 `is_blocked_ip` 拦住 —— 云主机上常有只监听回环的元数据 / 管理服务，
    // https 指向回环同样能被打穿，而自测场景（本地起接收端）用 http 已经够用。
    //
    // 字面量 IP 直接判定；主机名无法在此静态判定（DNS 可能指向内网），
    // 交由投递侧在**解析后**再挡一次（见 `check_delivery_target` / `is_blocked_ip`）。
    let allow_loopback = scheme == "http" && is_loopback_host;
    if let Some(ip) = host_ip {
        if !allow_loopback && is_blocked_ip(ip) {
            return Err(format!("拒绝指向内网 / 回环 / 保留地址的端点：{ip}"));
        }
    }
    Ok(())
}

/// 是否为**不应作为 Webhook 目标**的地址（SSRF 防护）。
pub fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            // 回环地址同样不应作为对外端点（http 回环自测在调用方显式豁免）。
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 0
                // RFC 6598 CGNAT：运营商内网，同样不是公网目标。
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
                // 169.254.169.254 属 link-local，已被上面覆盖；此处显式列出云元数据地址，
                // 防止未来实现改动时漏掉这条最危险的 SSRF 目标。
                || v4 == std::net::Ipv4Addr::new(169, 254, 169, 254)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                // IPv4 映射地址按 v4 规则再判一次（否则 ::ffff:169.254.169.254 会漏）。
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    is_blocked_ip(std::net::IpAddr::V4(v4))
                })
        }
    }
}

/// 投递请求体（接收方拿到的 JSON）。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookPayload {
    /// 固定标识，便于接收方区分来源。
    pub source: &'static str,
    /// 端点 ID（便于接收方排障；不含密钥）。
    pub endpoint_id: String,
    /// 事件本体（与 `/api/v1/events` 同一形状）。
    pub event: Event,
    /// 投递尝试序号（从 1 开始）。
    pub attempt: u32,
}

/// 单个端点的投递统计（`GET /api/v1/webhooks` 展示）。
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryStats {
    pub delivered: u64,
    pub failed: u64,
    pub dropped_queue_full: u64,
    pub last_error: Option<String>,
    pub last_status: Option<u16>,
    pub last_attempt_ms: Option<u64>,
}

/// 是否值得重试。
///
/// - 2xx / 3xx：成功。
/// - 408 / 429 / 5xx：可重试（限流与上游故障都是暂时的）。
/// - 其它 4xx：配置错误（URL 错、签名不被接受、端点拒绝），重试无意义。
pub fn should_retry(status: u16) -> bool {
    status == 408 || status == 429 || (500..600).contains(&status)
}

/// 第 `attempt` 次（从 1 开始）失败后的等待时长。
pub fn backoff_ms(attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(16);
    BASE_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_MS)
}

/// 端点集合 + 投递运行时。
pub struct WebhookHub {
    endpoints: Mutex<Vec<WebhookEndpoint>>,
    stats: Mutex<std::collections::HashMap<String, DeliveryStats>>,
    /// 待投递队列（有界；满即丢弃并计数）。
    queue: Mutex<VecDeque<(String, Event)>>,
    /// 累计因队列满而丢弃的事件数。
    dropped: AtomicU64,
    file: Option<std::path::PathBuf>,
}

impl WebhookHub {
    /// 纯内存（测试 / 未配置数据目录）。
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            endpoints: Mutex::new(Vec::new()),
            stats: Mutex::new(Default::default()),
            queue: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            file: None,
        })
    }

    /// 从 `<data_dir>/observability/webhooks.json` 加载。
    ///
    /// 文件不存在视为「未配置任何端点」（不是错误）；解析失败则**不静默清空**
    /// （保留空集合但记 warn，避免把用户配置悄悄丢掉）。
    pub fn with_file(data_dir: impl AsRef<std::path::Path>) -> Arc<Self> {
        let dir = data_dir.as_ref().join(crate::events::EVENTS_DIR);
        let path = dir.join(WEBHOOKS_FILE);
        let endpoints = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<Vec<WebhookEndpoint>>(&text) {
                Ok(list) => list,
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "Webhook 配置解析失败，按未配置处理");
                    Vec::new()
                }
            },
            Err(_) => Vec::new(),
        };
        let _ = std::fs::create_dir_all(&dir);
        Arc::new(Self {
            endpoints: Mutex::new(endpoints),
            stats: Mutex::new(Default::default()),
            queue: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            file: Some(path),
        })
    }

    /// 全部端点（脱敏视图）。
    pub fn views(&self) -> Vec<WebhookEndpointView> {
        let guard = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().map(WebhookEndpointView::from).collect()
    }

    /// 全部端点（含 secret，仅供投递使用，**不得**用于响应）。
    pub fn endpoints(&self) -> Vec<WebhookEndpoint> {
        self.endpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 统计快照。
    pub fn stats(&self, id: &str) -> DeliveryStats {
        self.stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
            .unwrap_or_default()
    }

    /// 累计因队列满丢弃的事件数。
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 队列长度（诊断用）。
    pub fn queued(&self) -> usize {
        self.queue.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 新增端点；返回脱敏视图。
    pub fn add(&self, mut ep: WebhookEndpoint) -> Result<WebhookEndpointView, String> {
        validate_url(&ep.url)?;
        if ep.name.trim().is_empty() {
            return Err("名称不能为空".into());
        }
        let mut guard = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_ENDPOINTS {
            return Err(format!("端点数量已达上限 {MAX_ENDPOINTS}"));
        }
        if guard.iter().any(|e| e.id == ep.id) {
            return Err(format!("端点 ID 已存在：{}", ep.id));
        }
        if ep.id.trim().is_empty() {
            ep.id = new_endpoint_id();
        }
        let view = WebhookEndpointView::from(&ep);
        guard.push(ep);
        // 持锁落盘：串行化并发 add/update/remove 的写盘顺序，避免旧快照后写覆盖新配置。
        self.persist_locked(&guard);
        drop(guard);
        Ok(view)
    }

    /// 删除端点。
    pub fn remove(&self, id: &str) -> Result<(), String> {
        let mut guard = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|e| e.id != id);
        if guard.len() == before {
            return Err(format!("端点不存在：{id}"));
        }
        self.persist_locked(&guard);
        drop(guard);
        Ok(())
    }

    /// 局部更新（`None` 表示不改；`secret = Some("")` 表示清空密钥）。
    pub fn update(&self, id: &str, patch: WebhookPatch) -> Result<WebhookEndpointView, String> {
        if let Some(u) = &patch.url {
            validate_url(u)?;
        }
        let mut guard = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
        let ep = guard
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| format!("端点不存在：{id}"))?;
        if let Some(n) = patch.name {
            if n.trim().is_empty() {
                return Err("名称不能为空".into());
            }
            ep.name = n;
        }
        if let Some(u) = patch.url {
            ep.url = u;
        }
        if let Some(k) = patch.kinds {
            ep.kinds = k;
        }
        if let Some(s) = patch.min_severity {
            ep.min_severity = s;
        }
        if let Some(e) = patch.enabled {
            ep.enabled = e;
        }
        if let Some(s) = patch.secret {
            ep.secret = if s.is_empty() { None } else { Some(s) };
        }
        let view = WebhookEndpointView::from(&*ep);
        self.persist_locked(&guard);
        drop(guard);
        Ok(view)
    }

    /// 落盘（best-effort；失败只记 warn，不影响内存态）。
    ///
    /// 调用方必须**持有 `endpoints` 锁**，以保证并发修改按内存态顺序写入；
    /// 文件含 HMAC 密钥，走共享原子写（唯一临时名 + 0600 + fsync + 原子替换）。
    fn persist_locked(&self, list: &[WebhookEndpoint]) {
        let Some(path) = &self.file else { return };
        let Ok(text) = serde_json::to_string_pretty(list) else {
            return;
        };
        if let Err(e) = crate::fsutil::atomic_write(path, text.as_bytes()) {
            tracing::warn!(path = %path.display(), error = %e, "Webhook 配置写盘失败（内存态仍生效）");
        }
    }

    /// 把事件入队（**无阻塞**；队列满则丢弃并计数）。
    ///
    /// 这是唯一会在 `EventLog::push` 里被调用的入口 —— 因此绝不能做任何 I/O。
    pub fn enqueue(&self, event: &Event) {
        let endpoints = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
        let mut targets = Vec::new();
        for ep in endpoints.iter() {
            if endpoint_matches(ep, event) {
                targets.push(ep.id.clone());
            }
        }
        drop(endpoints);
        if targets.is_empty() {
            return;
        }
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        for id in targets {
            if queue.len() >= QUEUE_CAPACITY {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                stats.entry(id).or_default().dropped_queue_full += 1;
                continue;
            }
            queue.push_back((id, event.clone()));
        }
    }

    /// 取出一批待投递项（投递循环调用）。
    pub fn take_batch(&self, max: usize) -> Vec<(WebhookEndpoint, Event)> {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        while out.len() < max {
            let Some((id, event)) = queue.pop_front() else {
                break;
            };
            let endpoints = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ep) = endpoints.iter().find(|e| e.id == id) {
                out.push((ep.clone(), event));
            }
            // 端点已被删除：直接丢弃（用户显式删除，不该继续投递）。
        }
        out
    }

    /// 记录一次投递结果。
    pub fn record_result(&self, id: &str, ok: bool, status: Option<u16>, error: Option<String>) {
        let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        let entry = stats.entry(id.to_string()).or_default();
        if ok {
            entry.delivered += 1;
            entry.last_error = None;
        } else {
            entry.failed += 1;
            entry.last_error = error;
        }
        entry.last_status = status;
        entry.last_attempt_ms = Some(now_ms());
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 生成端点 ID（16 个十六进制字符）。
pub fn new_endpoint_id() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut buf);
    hex(&buf)
}

/// 同时进行中的投递任务上限：慢/挂起的端点不会让重试任务无限堆积。
const MAX_INFLIGHT_DELIVERIES: usize = 32;

/// 投递前目标地址准入结果（DNS 解析后再次执行 SSRF 判定）。
enum DeliveryTargetCheck {
    Allowed,
    Blocked(String),
    ResolveFailed(String),
}

/// 投递侧目标校验：阻止主机名解析到内网 / 回环 / 云元数据地址。
///
/// `http` 回环（本地自测接收端）显式放行；`https` 回环一律拒绝。
/// 注意普通 DNS 校验与 reqwest 真正建连之间仍有极小的重解析窗口，这里按项目
/// 既有边界挡住明显 SSRF 目标，不宣称防御高级 DNS rebinding。
async fn check_delivery_target(raw: &str) -> DeliveryTargetCheck {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return DeliveryTargetCheck::Blocked("URL 无法解析".into());
    };
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return DeliveryTargetCheck::Blocked(format!("不支持的协议 {scheme}"));
    }
    let Some(host) = url.host_str() else {
        return DeliveryTargetCheck::Blocked("URL 缺少主机名".into());
    };
    let bare_host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let Some(port) = url.port_or_known_default() else {
        return DeliveryTargetCheck::Blocked("URL 缺少端口".into());
    };
    let addrs: Vec<std::net::IpAddr> = if let Ok(ip) = bare_host.parse::<std::net::IpAddr>() {
        vec![ip]
    } else {
        let lookup = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((bare_host, port)),
        )
        .await;
        match lookup {
            Ok(Ok(iter)) => iter.map(|addr| addr.ip()).collect(),
            Ok(Err(e)) => return DeliveryTargetCheck::ResolveFailed(format!("DNS 解析失败: {e}")),
            Err(_) => return DeliveryTargetCheck::ResolveFailed("DNS 解析超时".into()),
        }
    };
    if addrs.is_empty() {
        return DeliveryTargetCheck::ResolveFailed("DNS 未返回任何地址".into());
    }
    for ip in addrs {
        if ip.is_loopback() {
            if scheme != "http" {
                return DeliveryTargetCheck::Blocked(format!(
                    "拒绝将事件投递到回环地址（https）：{ip}"
                ));
            }
            continue;
        }
        if is_blocked_ip(ip) {
            return DeliveryTargetCheck::Blocked(format!("拒绝将事件投递到内网 / 保留地址：{ip}"));
        }
    }
    DeliveryTargetCheck::Allowed
}

/// 投递循环：把队列里的事件送到各端点（带签名 + 重试 + 退避）。
///
/// 在独立 tokio 任务里跑；队列为空时短暂 sleep，避免空转。
pub async fn delivery_loop(hub: Arc<WebhookHub>) {
    // 与 `plugin_index::fetch_limited` 同一纪律：工作区的 reqwest 用
    // `rustls-no-provider`，构造 Client 前必须显式装 ring provider，
    // 否则**第一次发请求**就 panic（不是编译期错误，极易漏到线上）。
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = match reqwest::Client::builder()
        .timeout(DELIVERY_TIMEOUT)
        // 不跟随重定向：签名绑定的是**我们发出的** body 与时间戳，
        // 重定向到别处既无法重签，也可能把事件送到非预期目标。
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "Webhook HTTP client 构造失败，事件推送不可用");
            return;
        }
    };
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_DELIVERIES));
    loop {
        let batch = hub.take_batch(32);
        if batch.is_empty() {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        }
        for (ep, event) in batch {
            // 满额时在此等待：事件仍留在有界队列里，端点长时间故障时队列按上限丢弃并计数，
            // 而不是无限派生伴随重试的异步任务。
            let Ok(permit) = permits.clone().acquire_owned().await else {
                return;
            };
            let hub = hub.clone();
            let client = client.clone();
            // 每个端点并发投递：慢端点不拖住其它端点。
            tokio::spawn(async move {
                let _permit = permit;
                deliver_with_retry(&hub, &client, &ep, &event).await;
            });
        }
    }
}

/// 带重试与退避的投递。
pub async fn deliver_with_retry(
    hub: &WebhookHub,
    client: &reqwest::Client,
    ep: &WebhookEndpoint,
    event: &Event,
) {
    for attempt in 1..=MAX_ATTEMPTS {
        match check_delivery_target(&ep.url).await {
            DeliveryTargetCheck::Allowed => {}
            DeliveryTargetCheck::Blocked(reason) => {
                // 配置 / 安全拒绝：重试不会改变结论。
                hub.record_result(&ep.id, false, None, Some(reason));
                return;
            }
            DeliveryTargetCheck::ResolveFailed(reason) => {
                hub.record_result(&ep.id, false, None, Some(reason));
                if attempt == MAX_ATTEMPTS {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
                continue;
            }
        }
        let timestamp = (now_ms() / 1000).to_string();
        let payload = WebhookPayload {
            source: "mobihop",
            endpoint_id: ep.id.clone(),
            event: event.clone(),
            attempt,
        };
        let Ok(body) = serde_json::to_vec(&payload) else {
            hub.record_result(&ep.id, false, None, Some("事件序列化失败".into()));
            return;
        };
        let signature = ep
            .secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|secret| sign(secret, &timestamp, &body));

        let mut req = client
            .post(&ep.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("X-MobiHop-Timestamp", &timestamp)
            .header("X-MobiHop-Event", event.kind.as_str())
            .header("X-MobiHop-Attempt", attempt.to_string())
            .body(body.clone());
        if let Some(sig) = &signature {
            req = req.header("X-MobiHop-Signature", sig);
        }

        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if (200..400).contains(&status) {
                    hub.record_result(&ep.id, true, Some(status), None);
                    return;
                }
                let retryable = should_retry(status);
                hub.record_result(&ep.id, false, Some(status), Some(format!("HTTP {status}")));
                if !retryable || attempt == MAX_ATTEMPTS {
                    return;
                }
            }
            Err(e) => {
                hub.record_result(&ep.id, false, None, Some(e.to_string()));
                if attempt == MAX_ATTEMPTS {
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
    }
}

// ---------------------------------------------------------------------------
// 控制 API 端点
// ---------------------------------------------------------------------------

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};

use crate::server::{authorize, ApiError, ApiState};

/// 新增端点请求（`secret` 只写，永不回显）。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookCreateRequest {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub kinds: Vec<EventKind>,
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub secret: Option<String>,
}

/// 局部更新请求（字段缺省 = 不改；`secret` 传空串 = 清空）。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookUpdateRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub kinds: Option<Vec<EventKind>>,
    #[serde(default)]
    pub min_severity: Option<Severity>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub secret: Option<String>,
}

/// 端点列表响应。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookListResponse {
    pub endpoints: Vec<WebhookEndpointView>,
    /// 每个端点的投递统计（按 ID）。
    pub stats: std::collections::HashMap<String, DeliveryStats>,
    /// 累计因队列满丢弃的事件数。
    pub dropped: u64,
    /// 当前待投递队列长度。
    pub queued: usize,
    /// 队列上限（让前端能显示「已丢弃 N 条」而不是只给一个数字）。
    pub queue_capacity: usize,
}

/// 取 Webhook hub（未接入 ⇒ 503，**不伪造空列表**）。
fn webhook_hub(state: &ApiState) -> Result<Arc<WebhookHub>, ApiError> {
    state
        .event_log()
        .and_then(|log| log.webhook())
        .ok_or_else(|| ApiError::Unavailable("当前节点未接入事件推送出口（Webhook 未启用）".into()))
}

/// 端点路由（挂到控制 API 上）。
pub fn router() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/api/v1/webhooks", get(list_webhooks).post(create_webhook))
        .route(
            "/api/v1/webhooks/{id}",
            get(get_webhook)
                .patch(update_webhook)
                .delete(delete_webhook),
        )
        .route("/api/v1/webhooks/{id}/test", post(test_webhook))
}

async fn list_webhooks(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<WebhookListResponse>, ApiError> {
    authorize(&state, &headers, None)?;
    let hub = webhook_hub(&state)?;
    let endpoints = hub.views();
    let mut stats = std::collections::HashMap::new();
    for ep in &endpoints {
        stats.insert(ep.id.clone(), hub.stats(&ep.id));
    }
    Ok(Json(WebhookListResponse {
        endpoints,
        stats,
        dropped: hub.dropped(),
        queued: hub.queued(),
        queue_capacity: QUEUE_CAPACITY,
    }))
}

async fn get_webhook(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<WebhookEndpointView>, ApiError> {
    authorize(&state, &headers, None)?;
    let hub = webhook_hub(&state)?;

    hub.views()
        .into_iter()
        .find(|e| e.id == id)
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("端点不存在：{id}")))
}

async fn create_webhook(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    // 不用 `Json<T>` 提取器：它会在 handler 运行**之前**解析 body，
    // 导致未带 Token 的请求先拿到 422（Unprocessable Entity）而不是 401 ——
    // 把「没鉴权」误报成「请求体格式错」。改为先鉴权再手工解析。
    body: axum::body::Bytes,
) -> Result<Json<WebhookEndpointView>, ApiError> {
    authorize(&state, &headers, None)?;
    let hub = webhook_hub(&state)?;

    let req: WebhookCreateRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("请求体解析失败: {e}")))?;

    let view = hub
        .add(WebhookEndpoint {
            id: new_endpoint_id(),
            name: req.name,
            url: req.url,
            kinds: req.kinds,
            min_severity: req.min_severity,
            enabled: req.enabled,
            secret: req.secret,
        })
        .map_err(ApiError::BadRequest)?;
    state.record_event(
        EventKind::Config,
        Severity::Info,
        format!("已新增事件推送端点 {}（{}）", view.name, view.url),
        Some(serde_json::json!({ "endpointId": view.id }).to_string()),
    );
    Ok(Json(view))
}

async fn update_webhook(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    // 同 `create_webhook`：先鉴权再解析 body。
    body: axum::body::Bytes,
) -> Result<Json<WebhookEndpointView>, ApiError> {
    authorize(&state, &headers, None)?;
    let hub = webhook_hub(&state)?;

    let req: WebhookUpdateRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("请求体解析失败: {e}")))?;

    let view = hub
        .update(
            &id,
            WebhookPatch {
                name: req.name,
                url: req.url,
                kinds: req.kinds,
                min_severity: req.min_severity,
                enabled: req.enabled,
                secret: req.secret,
            },
        )
        .map_err(|e| {
            if e.contains("不存在") {
                ApiError::NotFound(e)
            } else {
                ApiError::BadRequest(e)
            }
        })?;
    state.record_event(
        EventKind::Config,
        Severity::Info,
        format!("已更新事件推送端点 {}", view.name),
        Some(serde_json::json!({ "endpointId": view.id }).to_string()),
    );
    Ok(Json(view))
}

async fn delete_webhook(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let hub = webhook_hub(&state)?;

    hub.remove(&id).map_err(ApiError::NotFound)?;
    state.record_event(
        EventKind::Config,
        Severity::Info,
        format!("已删除事件推送端点 {id}"),
        None,
    );
    Ok(Json(serde_json::json!({ "deleted": true, "id": id })))
}

/// 手动触发一次投递（用一条合成事件），便于用户验证端点与签名是否正确。
///
/// **不等待结果**：投递走异步循环，这里只入队并立即返回 —— 端点不可达时
/// 不该让控制 API 请求挂住（重试 + 退避最长可达分钟级）。
async fn test_webhook(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, None)?;
    let hub = webhook_hub(&state)?;

    let exists = hub.endpoints().iter().any(|e| e.id == id);
    if !exists {
        return Err(ApiError::NotFound(format!("端点不存在：{id}")));
    }
    let event = Event {
        seq: 0,
        ts_ms: now_ms(),
        kind: EventKind::Node,
        severity: Severity::Info,
        peer: None,
        instance_id: state.instance_scope().map(|scope| scope.id.clone()),
        message: "Webhook 连通性测试（手动触发，非真实事件）".into(),
        detail: Some(serde_json::json!({ "manual": true, "endpointId": id }).to_string()),
    };
    hub.enqueue(&event);
    Ok(Json(serde_json::json!({ "queued": true, "id": id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: EventKind, severity: Severity) -> Event {
        Event {
            seq: 1,
            ts_ms: 1_700_000_000_000,
            kind,
            severity,
            peer: None,
            instance_id: None,
            message: "测试事件".into(),
            detail: None,
        }
    }

    fn endpoint(kinds: Vec<EventKind>, min_severity: Severity) -> WebhookEndpoint {
        WebhookEndpoint {
            id: "ep1".into(),
            name: "测试".into(),
            url: "https://example.invalid/hook".into(),
            kinds,
            min_severity,
            enabled: true,
            secret: Some("s3cr3t".into()),
        }
    }

    #[test]
    fn hmac_matches_rfc4231_vector() {
        // RFC 4231 Test Case 2：key = "Jefe"，data = "what do ya want for nothing?"
        // 期望 HMAC-SHA256 = 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
        let mut mac = HmacSha256::new(b"Jefe");
        mac.update(b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac.finalize()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_handles_key_longer_than_block() {
        // RFC 4231 Test Case 6：131 字节 key（超过 64 字节块，需先哈希）。
        let key = vec![0xaa_u8; 131];
        let mut mac = HmacSha256::new(&key);
        mac.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            hex(&mac.finalize()),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn signature_is_deterministic_and_binds_timestamp() {
        let a = sign("s3cr3t", "1700000000", b"{\"x\":1}");
        let b = sign("s3cr3t", "1700000000", b"{\"x\":1}");
        assert_eq!(a, b, "同一输入必须得到同一签名");
        assert!(a.starts_with("sha256="));
        // 时间戳变化必须改变签名（防重放的关键）。
        let c = sign("s3cr3t", "1700000001", b"{\"x\":1}");
        assert_ne!(a, c, "签名必须绑定时间戳");
        // body 变化必须改变签名。
        let d = sign("s3cr3t", "1700000000", b"{\"x\":2}");
        assert_ne!(a, d, "签名必须绑定 body");
        // 密钥变化必须改变签名。
        let e = sign("other", "1700000000", b"{\"x\":1}");
        assert_ne!(a, e, "签名必须绑定密钥");
    }

    #[test]
    fn constant_time_eq_compares_content_not_prefix() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(!constant_time_eq("", "a"));
    }

    #[test]
    fn kind_filter_selects_only_subscribed_events() {
        let ep = endpoint(vec![EventKind::PeerUp], Severity::Info);
        assert!(endpoint_matches(
            &ep,
            &event(EventKind::PeerUp, Severity::Info)
        ));
        assert!(!endpoint_matches(
            &ep,
            &event(EventKind::PeerDown, Severity::Info)
        ));
        // 空 kinds = 全部类别。
        let all = endpoint(vec![], Severity::Info);
        assert!(endpoint_matches(
            &all,
            &event(EventKind::Doctor, Severity::Info)
        ));
    }

    #[test]
    fn severity_filter_drops_below_threshold() {
        let ep = endpoint(vec![], Severity::Warn);
        assert!(!endpoint_matches(
            &ep,
            &event(EventKind::Node, Severity::Info)
        ));
        assert!(endpoint_matches(
            &ep,
            &event(EventKind::Node, Severity::Warn)
        ));
        assert!(endpoint_matches(
            &ep,
            &event(EventKind::Node, Severity::Error)
        ));
    }

    #[test]
    fn disabled_endpoint_never_matches() {
        let mut ep = endpoint(vec![], Severity::Info);
        ep.enabled = false;
        assert!(!endpoint_matches(
            &ep,
            &event(EventKind::Node, Severity::Error)
        ));
    }

    #[test]
    fn secret_is_never_echoed_in_view() {
        let ep = endpoint(vec![], Severity::Info);
        let view = WebhookEndpointView::from(&ep);
        assert!(view.secret_configured);
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("s3cr3t"), "视图绝不能回显密钥明文");
        assert!(view.secret_masked.as_deref().unwrap().starts_with("s3cr"));
    }

    #[test]
    fn masked_secret_hides_short_secrets_entirely() {
        assert_eq!(mask_secret("abc"), "…");
        assert_eq!(mask_secret("abcdefgh"), "abcd…");
    }

    #[test]
    fn url_validation_requires_https_except_loopback() {
        assert!(validate_url("https://example.com/hook").is_ok());
        assert!(validate_url("http://127.0.0.1:8080/hook").is_ok());
        assert!(validate_url("http://localhost:8080/hook").is_ok());
        // http 回环 IPv6 也在放行范围内（旧实现被 is_blocked_ip 误拦）。
        assert!(validate_url("http://[::1]:8080/hook").is_ok());
        assert!(
            validate_url("http://example.com/hook").is_err(),
            "公网 http 必须拒绝"
        );
        assert!(validate_url("ftp://example.com").is_err());
        assert!(validate_url("").is_err());
        assert!(validate_url("不是 URL").is_err());
    }

    #[test]
    fn url_validation_rejects_private_and_metadata_targets() {
        for bad in [
            "https://10.0.0.1/hook",
            "https://192.168.1.1/hook",
            "https://172.16.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/hook",
            "https://0.0.0.0/hook",
            // IPv4 回环与主机名 localhost 的 https 同样必须拒绝（旧实现漏掉）。
            "https://127.0.0.1/hook",
            "https://localhost/hook",
            "https://[::1]/hook",
            "https://[fe80::1]/hook",
            "https://[fc00::1]/hook",
            "https://[::ffff:169.254.169.254]/hook",
        ] {
            assert!(validate_url(bad).is_err(), "必须拒绝 SSRF 目标：{bad}");
        }
    }

    #[tokio::test]
    async fn delivery_preflight_blocks_private_and_https_loopback_targets() {
        assert!(matches!(
            check_delivery_target("http://127.0.0.1:9/hook").await,
            DeliveryTargetCheck::Allowed
        ));
        assert!(matches!(
            check_delivery_target("http://localhost:9/hook").await,
            DeliveryTargetCheck::Allowed
        ));
        for blocked in [
            "https://127.0.0.1/hook",
            "https://10.0.0.1/hook",
            "https://192.168.1.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/hook",
        ] {
            assert!(
                matches!(
                    check_delivery_target(blocked).await,
                    DeliveryTargetCheck::Blocked(_)
                ),
                "投递前解析校验必须拦住：{blocked}"
            );
        }
    }

    #[test]
    fn retry_policy_separates_transient_from_permanent() {
        assert!(should_retry(500));
        assert!(should_retry(502));
        assert!(should_retry(503));
        assert!(should_retry(429));
        assert!(should_retry(408));
        // 4xx 配置错误：重试无意义。
        assert!(!should_retry(400));
        assert!(!should_retry(401));
        assert!(!should_retry(404));
        assert!(!should_retry(422));
    }

    #[test]
    fn backoff_grows_exponentially_and_is_capped() {
        assert_eq!(backoff_ms(1), BASE_BACKOFF_MS);
        assert_eq!(backoff_ms(2), BASE_BACKOFF_MS * 2);
        assert_eq!(backoff_ms(3), BASE_BACKOFF_MS * 4);
        assert_eq!(backoff_ms(4), BASE_BACKOFF_MS * 8);
        assert!(backoff_ms(20) <= MAX_BACKOFF_MS, "退避必须有上限");
        assert_eq!(backoff_ms(20), MAX_BACKOFF_MS);
    }

    #[test]
    fn queue_full_drops_and_counts_instead_of_blocking() {
        let hub = WebhookHub::new();
        hub.add(endpoint(vec![], Severity::Info)).unwrap();
        for _ in 0..(QUEUE_CAPACITY + 10) {
            hub.enqueue(&event(EventKind::Node, Severity::Info));
        }
        assert_eq!(hub.queued(), QUEUE_CAPACITY, "队列不得超过上限");
        assert_eq!(hub.dropped(), 10, "超出部分必须丢弃并计数");
        assert_eq!(hub.stats("ep1").dropped_queue_full, 10);
    }

    #[test]
    fn enqueue_skips_endpoints_that_do_not_subscribe() {
        let hub = WebhookHub::new();
        hub.add(endpoint(vec![EventKind::PeerUp], Severity::Info))
            .unwrap();
        hub.enqueue(&event(EventKind::Doctor, Severity::Info));
        assert_eq!(hub.queued(), 0, "未订阅的事件不该入队");
        hub.enqueue(&event(EventKind::PeerUp, Severity::Info));
        assert_eq!(hub.queued(), 1);
    }

    /// H-7：高危调用挂起审批的事件必须能推到订阅了 agent/warn 的端点，
    /// 且载荷里带审批 id 与可执行的审批指引。
    #[test]
    fn pending_approval_event_reaches_agent_warn_subscribers() {
        let hub = WebhookHub::new();
        hub.add(endpoint(vec![EventKind::Agent], Severity::Warn))
            .unwrap();
        let mut approval = event(EventKind::Agent, Severity::Warn);
        approval.message = "审批请求已挂起：node-a__fs_write（write）".into();
        approval.detail = Some(
            serde_json::json!({
                "approvalId": "appr-codex-home-42",
                "state": "pending",
                "action": "write",
                "target": "node-a__fs_write",
                "approveHint": "POST /api/v1/agent/approvals/{approvalId} {\"approve\":true}",
            })
            .to_string(),
        );
        hub.enqueue(&approval);
        let batch = hub.take_batch(10);
        assert_eq!(batch.len(), 1, "订阅 agent/warn 的端点必须收到挂起审批");
        let (endpoint, delivered) = &batch[0];
        assert_eq!(endpoint.id, "ep1");
        let detail = delivered.detail.as_deref().unwrap_or_default();
        assert!(detail.contains("appr-codex-home-42"), "{detail}");
        assert!(detail.contains("approveHint"), "{detail}");
        // 批准 / 拒绝是 info 级 ⇒ 不该推给只收 warn 的端点（避免噪音）。
        hub.enqueue(&event(EventKind::Agent, Severity::Info));
        assert_eq!(hub.queued(), 0, "info 级事件不得推给 warn 阈值端点");
    }

    #[test]
    fn removed_endpoint_is_not_delivered() {
        let hub = WebhookHub::new();
        let view = hub.add(endpoint(vec![], Severity::Info)).unwrap();
        hub.enqueue(&event(EventKind::Node, Severity::Info));
        hub.remove(&view.id).unwrap();
        assert!(hub.take_batch(10).is_empty(), "已删除端点不得继续投递");
    }

    #[test]
    fn update_can_clear_secret_and_toggle_enabled() {
        let hub = WebhookHub::new();
        let view = hub.add(endpoint(vec![], Severity::Info)).unwrap();
        let updated = hub
            .update(
                &view.id,
                WebhookPatch {
                    enabled: Some(false),
                    secret: Some(String::new()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!updated.enabled);
        assert!(!updated.secret_configured, "空字符串应清空密钥");
        assert!(updated.secret_masked.is_none());
    }

    #[test]
    fn add_rejects_invalid_url_and_duplicate_id() {
        let hub = WebhookHub::new();
        let mut bad = endpoint(vec![], Severity::Info);
        bad.url = "http://example.com/hook".into();
        assert!(hub.add(bad).is_err(), "非法 URL 必须拒绝写入");

        hub.add(endpoint(vec![], Severity::Info)).unwrap();
        assert!(
            hub.add(endpoint(vec![], Severity::Info)).is_err(),
            "重复 ID 必须拒绝"
        );
    }

    #[test]
    fn endpoint_id_is_hex_and_unique() {
        let a = new_endpoint_id();
        let b = new_endpoint_id();
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn config_round_trips_through_file() {
        let dir =
            std::env::temp_dir().join(format!("mh-webhook-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let hub = WebhookHub::with_file(&dir);
        hub.add(endpoint(vec![EventKind::Doctor], Severity::Warn))
            .unwrap();

        let reopened = WebhookHub::with_file(&dir);
        let views = reopened.views();
        assert_eq!(views.len(), 1, "端点必须落盘并在重启后可见");
        // 原子写完成后不应残留临时文件。
        let leftovers: Vec<String> = std::fs::read_dir(dir.join(crate::events::EVENTS_DIR))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "不应残留临时文件：{leftovers:?}");
        assert_eq!(views[0].kinds, vec![EventKind::Doctor]);
        assert!(
            views[0].secret_configured,
            "密钥必须一并落盘（读接口仍掩码）"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
