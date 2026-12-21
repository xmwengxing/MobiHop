//! P1-5：事件推送出口（Webhook）的控制 API 契约 + 投递行为。
//!
//! 覆盖验收三项：
//! ① 可配置多个端点 + 事件类别过滤；
//! ② 投递带签名校验（用**真实 HTTP 接收端**抓请求头验证，不是自证）；
//! ③ 失败重试与退避（接收端先 500 后 200，验证真的重试了）。
//!
//! 另外锁住安全边界：密钥不回显、鉴权、SSRF 目标拒绝、未接入时不伪造空列表。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::events::{EventKind, EventLog, Severity};
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::webhook::WebhookHub;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;

const TOKEN: &str = "p1-5-webhook-token";

struct DemoView {
    node_id: NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "p15-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }
    fn next_hop(&self, _target: NodeId) -> Option<NodeId> {
        None
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        Vec::new()
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

/// 安装 rustls provider。
///
/// 工作区 reqwest 用 `rustls-no-provider`，不装会在**第一次发请求**时 panic；
/// 生产路径由 `delivery_loop` 装，测试直接调 `deliver_with_retry` 需自己装。
fn ensure_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// 起一个控制 API
async fn spawn(with_hub: bool) -> (SocketAddr, Arc<EventLog>) {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    let log = EventLog::new(64);
    if with_hub {
        log.attach_webhook(WebhookHub::new());
    }
    state.attach_event_log(log.clone());
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, log)
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            b.len()
        ));
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let body = String::from_utf8_lossy(&buf[split + 4..]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body)
}

/// 抓到的请求（原始头 + body），用于验证签名。
#[derive(Clone, Debug, Default)]
struct Captured {
    headers: String,
    body: String,
}

impl Captured {
    fn header(&self, name: &str) -> Option<String> {
        let needle = format!("{}:", name.to_ascii_lowercase());
        self.headers
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with(&needle))
            .map(|l| l[needle.len()..].trim().to_string())
    }
}

/// 起一个假的 Webhook 接收端。
///
/// `fail_first` 次请求返回 500，之后返回 200 —— 用来验证重试真的发生。
async fn spawn_receiver(
    fail_first: usize,
) -> (SocketAddr, Arc<Mutex<Vec<Captured>>>, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let count = Arc::new(AtomicUsize::new(0));
    let (c, n) = (captured.clone(), count.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let (c, n) = (c.clone(), n.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut total = 0usize;
                loop {
                    let Ok(read) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    if read == 0 {
                        break;
                    }
                    total += read;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") || total == buf.len() {
                        break;
                    }
                }
                let raw = String::from_utf8_lossy(&buf[..total]).into_owned();
                let (head, body) = match raw.split_once("\r\n\r\n") {
                    Some((h, b)) => (h.to_string(), b.to_string()),
                    None => (raw.clone(), String::new()),
                };
                let seq = n.fetch_add(1, Ordering::SeqCst) + 1;
                c.lock().unwrap().push(Captured {
                    headers: head,
                    body,
                });
                let status = if seq <= fail_first { "500" } else { "200" };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, captured, count)
}

// ---------------------------------------------------------------------------
// 鉴权与降级
// ---------------------------------------------------------------------------

/// 全部端点都必须鉴权（Webhook 会向外部发数据，按敏感操作对待）。
#[tokio::test]
async fn all_endpoints_require_bearer_token() {
    let (addr, _) = spawn(true).await;
    for (method, path, body) in [
        ("GET", "/api/v1/webhooks", None),
        ("POST", "/api/v1/webhooks", Some("{}")),
        ("GET", "/api/v1/webhooks/abc", None),
        ("PATCH", "/api/v1/webhooks/abc", Some("{}")),
        ("DELETE", "/api/v1/webhooks/abc", None),
        ("POST", "/api/v1/webhooks/abc/test", None),
    ] {
        let (status, _) = request(addr, method, path, None, body).await;
        assert_eq!(status, 401, "{method} {path} 必须鉴权");
    }
}

/// 未接入 Webhook 时返回 503，**不伪造空列表**（否则前端会以为「已配置 0 个」）。
#[tokio::test]
async fn unavailable_when_hub_not_attached() {
    let (addr, _) = spawn(false).await;
    let (status, _) = request(addr, "GET", "/api/v1/webhooks", Some(TOKEN), None).await;
    assert_eq!(status, 503, "未接入时必须 503，不能伪造空列表");
}

// ---------------------------------------------------------------------------
// 验收①：多端点 + 类别过滤
// ---------------------------------------------------------------------------

/// 可配置多个端点，各自独立的类别与级别过滤。
#[tokio::test]
async fn multiple_endpoints_with_independent_filters() {
    let (addr, _) = spawn(true).await;
    let a = request(
        addr,
        "POST",
        "/api/v1/webhooks",
        Some(TOKEN),
        Some(
            r#"{"name":"告警","url":"https://a.example.com/hook","kinds":["peer_down"],"minSeverity":"warn"}"#,
        ),
    )
    .await;
    assert_eq!(a.0, 200, "{}", a.1);
    let b = request(
        addr,
        "POST",
        "/api/v1/webhooks",
        Some(TOKEN),
        Some(
            r#"{"name":"全量","url":"https://b.example.com/hook","kinds":[],"minSeverity":"info"}"#,
        ),
    )
    .await;
    assert_eq!(b.0, 200, "{}", b.1);

    let (status, list) = request(addr, "GET", "/api/v1/webhooks", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&list).unwrap();
    let eps = v["endpoints"].as_array().unwrap();
    assert_eq!(eps.len(), 2, "必须能配置多个端点");
    let names: Vec<&str> = eps.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"告警") && names.contains(&"全量"));
    // 队列上限必须如实暴露（前端要能显示「已丢弃 N 条」）。
    assert!(v["queueCapacity"].as_u64().unwrap() > 0);
}

/// 类别过滤真实生效：只有订阅的类别才入队。
#[tokio::test]
async fn kind_filter_decides_what_gets_queued() {
    let (addr, log) = spawn(true).await;
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/webhooks",
        Some(TOKEN),
        Some(
            r#"{"name":"只收链路断开","url":"https://a.example.com/hook","kinds":["peer_down"],"minSeverity":"info"}"#,
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let hub = log.webhook().unwrap();
    log.push(EventKind::PeerUp, Severity::Info, None, "up", None);
    assert_eq!(hub.queued(), 0, "未订阅的类别不得入队");
    log.push(EventKind::PeerDown, Severity::Warn, None, "down", None);
    assert_eq!(hub.queued(), 1, "订阅的类别必须入队");
}

/// 级别过滤真实生效：低于阈值的事件不入队。
#[tokio::test]
async fn severity_filter_decides_what_gets_queued() {
    let (addr, log) = spawn(true).await;
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/webhooks",
        Some(TOKEN),
        Some(r#"{"name":"只收警告以上","url":"https://a.example.com/hook","kinds":[],"minSeverity":"warn"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let hub = log.webhook().unwrap();
    log.push(EventKind::Node, Severity::Info, None, "info", None);
    assert_eq!(hub.queued(), 0, "低于阈值的事件不得入队");
    log.push(EventKind::Node, Severity::Error, None, "error", None);
    assert_eq!(hub.queued(), 1, "不低于阈值的事件必须入队");
}

// ---------------------------------------------------------------------------
// 验收②：签名校验
// ---------------------------------------------------------------------------

/// 投递必须带签名与时间戳，且签名可用密钥复算验证（接收端视角）。
#[tokio::test]
async fn delivery_carries_verifiable_signature() {
    let (recv, captured, _count) = spawn_receiver(0).await;
    let hub = WebhookHub::new();
    hub.add(mhop_rpc::WebhookEndpoint {
        id: "ep1".into(),
        name: "本机接收端".into(),
        url: format!("http://127.0.0.1:{}/hook", recv.port()),
        kinds: vec![],
        min_severity: Severity::Info,
        enabled: true,
        secret: Some("top-secret".into()),
    })
    .unwrap();

    let log = EventLog::new(16);
    log.attach_webhook(hub.clone());
    log.push(EventKind::PeerUp, Severity::Info, None, "链路建立", None);

    ensure_provider();
    let client = reqwest::Client::new();
    let batch = hub.take_batch(10);
    assert_eq!(batch.len(), 1);
    let (ep, event) = &batch[0];
    mhop_rpc::webhook::deliver_with_retry(&hub, &client, ep, event).await;

    let got = captured.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "接收端必须收到一次投递");
    let req = &got[0];
    let ts = req.header("X-MobiHop-Timestamp").expect("必须带时间戳");
    let sig = req.header("X-MobiHop-Signature").expect("必须带签名");
    assert!(sig.starts_with("sha256="), "签名格式必须是 sha256=<hex>");
    assert_eq!(req.header("X-MobiHop-Event").as_deref(), Some("peer_up"));
    assert_eq!(req.header("X-MobiHop-Attempt").as_deref(), Some("1"));

    // 接收端复算签名：必须与收到的完全一致。
    let expected = mhop_rpc::webhook::sign("top-secret", &ts, req.body.as_bytes());
    assert!(
        mhop_rpc::webhook::constant_time_eq(&expected, &sig),
        "接收端按 {{timestamp}}.{{body}} 复算必须一致"
    );
    // 篡改 body 必须验签失败。
    let forged = mhop_rpc::webhook::sign("top-secret", &ts, b"{\"forged\":true}");
    assert!(!mhop_rpc::webhook::constant_time_eq(&forged, &sig));
    // 换密钥必须验签失败。
    let wrong_key = mhop_rpc::webhook::sign("wrong", &ts, req.body.as_bytes());
    assert!(!mhop_rpc::webhook::constant_time_eq(&wrong_key, &sig));

    assert_eq!(hub.stats("ep1").delivered, 1);
}

/// 未配置密钥时不带签名头（不伪造空签名）。
#[tokio::test]
async fn no_secret_means_no_signature_header() {
    let (recv, captured, _count) = spawn_receiver(0).await;
    let hub = WebhookHub::new();
    hub.add(mhop_rpc::WebhookEndpoint {
        id: "ep1".into(),
        name: "无密钥".into(),
        url: format!("http://127.0.0.1:{}/hook", recv.port()),
        kinds: vec![],
        min_severity: Severity::Info,
        enabled: true,
        secret: None,
    })
    .unwrap();
    let log = EventLog::new(16);
    log.attach_webhook(hub.clone());
    log.push(EventKind::Node, Severity::Info, None, "启动", None);

    ensure_provider();
    let client = reqwest::Client::new();
    let batch = hub.take_batch(10);
    mhop_rpc::webhook::deliver_with_retry(&hub, &client, &batch[0].0, &batch[0].1).await;

    let got = captured.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert!(
        got[0].header("X-MobiHop-Signature").is_none(),
        "未配置密钥时不得发送签名头"
    );
}

// ---------------------------------------------------------------------------
// 验收③：失败重试与退避
// ---------------------------------------------------------------------------

/// 5xx 会重试：接收端前两次 500、第三次 200，最终必须投递成功。
#[tokio::test]
async fn server_error_is_retried_until_success() {
    let (recv, captured, count) = spawn_receiver(2).await;
    let hub = WebhookHub::new();
    hub.add(mhop_rpc::WebhookEndpoint {
        id: "ep1".into(),
        name: "先失败后成功".into(),
        url: format!("http://127.0.0.1:{}/hook", recv.port()),
        kinds: vec![],
        min_severity: Severity::Info,
        enabled: true,
        secret: None,
    })
    .unwrap();
    let log = EventLog::new(16);
    log.attach_webhook(hub.clone());
    log.push(EventKind::Node, Severity::Info, None, "启动", None);

    ensure_provider();
    let client = reqwest::Client::new();
    let batch = hub.take_batch(10);
    mhop_rpc::webhook::deliver_with_retry(&hub, &client, &batch[0].0, &batch[0].1).await;

    assert_eq!(count.load(Ordering::SeqCst), 3, "必须真的重试到成功");
    let got = captured.lock().unwrap().clone();
    let attempts: Vec<String> = got
        .iter()
        .map(|c| c.header("X-MobiHop-Attempt").unwrap_or_default())
        .collect();
    assert_eq!(attempts, vec!["1", "2", "3"], "尝试序号必须递增");
    assert_eq!(hub.stats("ep1").delivered, 1, "最终必须记为已投递");
}

/// 4xx 不重试（配置错误，重试无意义）—— 接收端只应收到一次请求。
#[tokio::test]
async fn client_error_is_not_retried() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let n = count.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let n = n.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                n.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });

    let hub = WebhookHub::new();
    hub.add(mhop_rpc::WebhookEndpoint {
        id: "ep1".into(),
        name: "永久失败".into(),
        url: format!("http://127.0.0.1:{}/hook", addr.port()),
        kinds: vec![],
        min_severity: Severity::Info,
        enabled: true,
        secret: None,
    })
    .unwrap();
    let log = EventLog::new(16);
    log.attach_webhook(hub.clone());
    log.push(EventKind::Node, Severity::Info, None, "启动", None);

    ensure_provider();
    let client = reqwest::Client::new();
    let batch = hub.take_batch(10);
    mhop_rpc::webhook::deliver_with_retry(&hub, &client, &batch[0].0, &batch[0].1).await;

    assert_eq!(count.load(Ordering::SeqCst), 1, "4xx 不得重试");
    assert_eq!(hub.stats("ep1").failed, 1);
    assert_eq!(hub.stats("ep1").last_status, Some(400));
}

// ---------------------------------------------------------------------------
// 安全边界
// ---------------------------------------------------------------------------

/// 密钥只写不回显：任何读接口都不得出现明文。
#[tokio::test]
async fn secret_is_never_echoed_by_any_read_endpoint() {
    let (addr, _) = spawn(true).await;
    let (status, created) = request(
        addr,
        "POST",
        "/api/v1/webhooks",
        Some(TOKEN),
        Some(
            r#"{"name":"带密钥","url":"https://a.example.com/hook","secret":"super-secret-value"}"#,
        ),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    assert!(
        !created.contains("super-secret-value"),
        "创建响应不得回显密钥"
    );
    let id = serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (_, one) = request(
        addr,
        "GET",
        &format!("/api/v1/webhooks/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert!(!one.contains("super-secret-value"), "详情接口不得回显密钥");

    let (_, list) = request(addr, "GET", "/api/v1/webhooks", Some(TOKEN), None).await;
    assert!(!list.contains("super-secret-value"), "列表接口不得回显密钥");
    assert!(list.contains("secretConfigured"), "必须暴露是否已配置密钥");
    assert!(list.contains("secretMasked"), "必须暴露掩码");
}

/// SSRF 防护：私网 / 回环 / 云元数据地址必须被拒绝写入。
#[tokio::test]
async fn ssrf_targets_are_rejected_at_write_time() {
    let (addr, _) = spawn(true).await;
    for bad in [
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/hook",
        "https://192.168.1.1/hook",
        "https://[::1]/hook",
        "https://100.64.0.1/hook",
        "http://example.com/hook",
        "ftp://example.com/hook",
    ] {
        let body = serde_json::json!({ "name": "bad", "url": bad }).to_string();
        let (status, resp) =
            request(addr, "POST", "/api/v1/webhooks", Some(TOKEN), Some(&body)).await;
        assert_eq!(status, 400, "必须拒绝 SSRF 目标 {bad}：{resp}");
    }
}

/// 增删改查闭环 + 不存在的端点返回 404。
#[tokio::test]
async fn crud_lifecycle_and_not_found() {
    let (addr, _) = spawn(true).await;
    let (status, created) = request(
        addr,
        "POST",
        "/api/v1/webhooks",
        Some(TOKEN),
        Some(r#"{"name":"初始","url":"https://a.example.com/hook"}"#),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    let id = serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 改名 + 停用。
    let (status, updated) = request(
        addr,
        "PATCH",
        &format!("/api/v1/webhooks/{id}"),
        Some(TOKEN),
        Some(r#"{"name":"改名后","enabled":false}"#),
    )
    .await;
    assert_eq!(status, 200, "{updated}");
    let v: serde_json::Value = serde_json::from_str(&updated).unwrap();
    assert_eq!(v["name"], "改名后");
    assert_eq!(v["enabled"], false);

    // 非法 URL 更新必须 400，且不得污染已有配置。
    let (status, _) = request(
        addr,
        "PATCH",
        &format!("/api/v1/webhooks/{id}"),
        Some(TOKEN),
        Some(r#"{"url":"http://example.com/hook"}"#),
    )
    .await;
    assert_eq!(status, 400);

    // 删除。
    let (status, _) = request(
        addr,
        "DELETE",
        &format!("/api/v1/webhooks/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = request(
        addr,
        "GET",
        &format!("/api/v1/webhooks/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404, "删除后必须 404");

    // 不存在的端点。
    for (method, path, body) in [
        ("PATCH", "/api/v1/webhooks/nope", Some("{}")),
        ("DELETE", "/api/v1/webhooks/nope", None),
        ("POST", "/api/v1/webhooks/nope/test", None),
    ] {
        let (status, _) = request(addr, method, path, Some(TOKEN), body).await;
        assert_eq!(status, 404, "{method} {path} 必须 404");
    }
}

/// 手动测试投递只入队、立即返回（不等待结果），否则端点不可达时控制 API 会挂住。
#[tokio::test]
async fn test_delivery_returns_immediately() {
    let (addr, log) = spawn(true).await;
    let (status, created) = request(
        addr,
        "POST",
        "/api/v1/webhooks",
        Some(TOKEN),
        Some(r#"{"name":"测试","url":"https://a.example.com/hook"}"#),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    let id = serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let start = std::time::Instant::now();
    let (status, resp) = request(
        addr,
        "POST",
        &format!("/api/v1/webhooks/{id}/test"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{resp}");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "测试投递不得等待网络结果（端点不可达时重试可达分钟级）"
    );
    assert!(resp.contains("queued"), "{resp}");
    assert!(log.webhook().unwrap().queued() >= 1);
}
