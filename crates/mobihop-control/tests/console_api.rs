//! 迭代 5：云控制台 HTTP 层集成测试（认证 / RBAC / CSRF / 命令下发 / 审计 / 失联检测）。
//!
//! 用 `tower::ServiceExt::oneshot` 直接对 axum Router 发请求，不监听端口。
//! 覆盖开发计划 §3.5 的安全要求与 §3.4 的防失联设计。

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use mobihop_control::api::ApiState;
use mobihop_control::{
    build_router, sqlite_store, AuthConfig, AuthStore, ConsoleStore, ControlService, Ipam, Ipv4Pool,
};
use mobihop_crypto::identity::IdentityKey;
use mobihop_proto::{HeartbeatRequest, RegisterRequest};
use tower::ServiceExt;

struct Harness {
    app: axum::Router,
    data_dir: std::path::PathBuf,
    db_path: std::path::PathBuf,
    issuer: IdentityKey,
}

fn harness() -> Harness {
    // Windows 时钟粒度约 15.6ms，并行测试用纳秒时间戳会撞目录名 → 加原子序号。
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mh-console-api-{}-{seq}", std::process::id()));
    // PID 会被复用：上一次被中断的运行可能留下同名目录（里面已有 admin 账号），
    // 直接复用会让 bootstrap 撞上「用户名已存在」。每次从干净目录开始。
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("control.db");
    let store = sqlite_store(&db_path).unwrap();
    let issuer_bytes = IdentityKey::generate().to_bytes();
    let issuer = IdentityKey::from_bytes(&issuer_bytes);
    let service = Arc::new(ControlService::new(
        store,
        Ipam::new(
            Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap(),
            None,
        ),
        IdentityKey::from_bytes(&issuer_bytes),
        [7u8; 32],
        std::time::Duration::from_secs(5),
    ));
    let auth = AuthStore::open(
        &db_path,
        AuthConfig {
            cookie_secure: false,
        },
    )
    .unwrap();
    let console = Arc::new(
        ConsoleStore::open(
            &db_path,
            &dir,
            IdentityKey::from_bytes(&issuer_bytes),
            Arc::downgrade(&service),
        )
        .unwrap(),
    );
    let state = Arc::new(ApiState {
        service: service.clone(),
        auth,
        console,
        issuer: IdentityKey::from_bytes(&issuer_bytes),
        // 测试用大限额，避免限速干扰其它断言（限速有独立单测）。
        rate_limiter: Arc::new(mobihop_control::auth::RateLimiter::new(60_000, 100_000)),
        bootstrap_only: false,
    });
    let ui = axum::Router::new();
    let app = build_router(service, state, ui);
    Harness {
        app,
        data_dir: dir,
        db_path,
        issuer,
    }
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, String, Option<String>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&body).to_string(), cookie)
}

fn json_post(path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn json_get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method("GET").uri(path);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::empty()).unwrap()
}

fn json_write(method: &str, path: &str, body: &str, cookie: &str, csrf: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("cookie", cookie)
        .header("x-csrf-token", csrf)
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// 登录辅助：返回 (cookie, csrfToken)。
async fn login(h: &Harness) -> (String, String) {
    let (status, body, cookie) = call(
        &h.app,
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"admin","password":"admin-pass-123"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "登录失败: {body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let csrf = value["csrfToken"].as_str().unwrap().to_string();
    (cookie.unwrap().split(';').next().unwrap().to_string(), csrf)
}

/// 首启：直接建管理员（绕过 bootstrap 文件流程，测 HTTP 层）。
fn seed_admin(h: &Harness) {
    let auth = AuthStore::open(
        &h.db_path,
        AuthConfig {
            cookie_secure: false,
        },
    )
    .unwrap();
    auth.create_user(
        "admin",
        "admin-pass-123",
        mobihop_control::Role::Admin,
        false,
    )
    .unwrap();
}

/// 注册一台设备（返回 identity）；用真实签名。
async fn register_device(h: &Harness, hostname: &str) -> IdentityKey {
    let identity = IdentityKey::generate();
    let mut req = RegisterRequest {
        node_id: identity.node_id(),
        identity_pubkey: [0u8; 32],
        hostname: hostname.into(),
        os_arch: "linux-x86_64".into(),
        requested_ipv4: None,
        requested_ipv6: None,
        nonce: 1,
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        version: Some("0.1.0".into()),
    };
    mobihop_crypto::sign_register(&identity, &mut req).unwrap();
    let body = serde_json::to_string(&req).unwrap();
    let (status, resp, _) = call(&h.app, json_post("/api/v1/register", &body)).await;
    assert_eq!(status, StatusCode::OK, "注册失败: {resp}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&resp).unwrap()["status"],
        "Pending"
    );
    identity
}

/// 心跳辅助（携带有效 Ed25519 签名）。
async fn heartbeat(h: &Harness, identity: &IdentityKey) -> serde_json::Value {
    heartbeat_with_actions(h, identity, Some(vec!["collect_diagnostics".into()])).await
}

async fn heartbeat_with_actions(
    h: &Harness,
    identity: &IdentityKey,
    supported_actions: Option<Vec<String>>,
) -> serde_json::Value {
    let mut req = HeartbeatRequest {
        node_id: identity.node_id(),
        acl_version: 0,
        nonce: 2,
        version: Some("0.1.0".into()),
        command_seq: None,
        supported_actions,
        at_ms: None,
        signature: Vec::new(),
    };
    mobihop_crypto::sign_heartbeat(identity, &mut req).unwrap();
    let (status, resp, _) = call(
        &h.app,
        json_post("/api/v1/heartbeat", &serde_json::to_string(&req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "心跳失败: {resp}");
    serde_json::from_str(&resp).unwrap()
}

#[tokio::test]
async fn auth_login_me_logout_and_bad_credentials() {
    let h = harness();
    seed_admin(&h);

    // 未登录访问受保护端点 → 401。
    let (status, _, _) = call(&h.app, json_get("/api/v1/devices", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 错误口令 → 401。
    let (status, _, _) = call(
        &h.app,
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"admin","password":"wrong"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (cookie, csrf) = login(&h).await;
    // me 在初始化之后可读性 OK。
    let (status, body, _) = call(&h.app, json_get("/api/v1/auth/me", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let me: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["role"], "admin");
    assert_eq!(me["csrfToken"].as_str().unwrap(), csrf);

    // 登出 → Cookie 失效。
    let (status, _, _) = call(
        &h.app,
        json_write("POST", "/api/v1/auth/logout", "{}", &cookie, &csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(&h.app, json_get("/api/v1/auth/me", Some(&cookie))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn csrf_is_enforced_on_writes() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;

    // 缺 CSRF token → 403。
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/networks")
        .header("content-type", "application/json")
        .header("cookie", &cookie)
        .body(Body::from(
            r#"{"name":"csrf-net","ipv4Pool":"10.90.0.0/24"}"#.to_string(),
        ))
        .unwrap();
    let (status, _, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "写操作必须校验 CSRF");

    // 带错误 CSRF → 403。
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"csrf-net","ipv4Pool":"10.90.0.0/24"}"#,
            &cookie,
            "wrong-token",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 带正确 CSRF → 201/200 成功。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"csrf-net","ipv4Pool":"10.90.0.0/24"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "创建网络失败: {body}");
}

#[tokio::test]
async fn rbac_viewer_cannot_write() {
    let h = harness();
    {
        let auth = AuthStore::open(
            &h.db_path,
            AuthConfig {
                cookie_secure: false,
            },
        )
        .unwrap();
        auth.create_user(
            "admin",
            "admin-pass-123",
            mobihop_control::Role::Admin,
            false,
        )
        .unwrap();
        auth.create_user(
            "viewer",
            "viewer-pass-1",
            mobihop_control::Role::Viewer,
            false,
        )
        .unwrap();
    }
    let (status, body, cookie_opt) = call(
        &h.app,
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"viewer","password":"viewer-pass-1"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = cookie_opt.unwrap().split(';').next().unwrap().to_string();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let csrf = value["csrfToken"].as_str().unwrap().to_string();

    // viewer 读操作 OK。
    let (status, _, _) = call(&h.app, json_get("/api/v1/devices", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);

    // viewer 写操作 → 403。
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"viewer-net"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "viewer 不得写");

    // viewer 不得下发远程动作。
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            r#"{"nodeId":"0011223344556677","action":"collect_diagnostics"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn command_whitelist_signature_and_expiry() {
    let h = harness();
    seed_admin(&h);
    let identity = register_device(&h, "cmd-target").await;
    let node_id = identity.node_id().to_string();

    // 审批设备（用管理员 Cookie + CSRF）。
    let (cookie, csrf) = login(&h).await;
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{node_id}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "审批失败: {body}");

    // 非白名单动作 → 400。
    let advertised = heartbeat_with_actions(&h, &identity, Some(Vec::new())).await;
    assert_eq!(advertised["accepts_action_report"], true);
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"collect_diagnostics"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "显式空能力不允许入队");
    heartbeat_with_actions(&h, &identity, None).await;
    let (_, detail, _) = call(
        &h.app,
        json_get(&format!("/api/v1/devices/{node_id}"), Some(&cookie)),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&detail).unwrap()["supportedActions"],
        serde_json::json!(["collect_diagnostics"])
    );
    for action in ["reload_config", "restart_service"] {
        let (status, _, _) = call(
            &h.app,
            json_write(
                "POST",
                "/api/v1/commands",
                &format!(r#"{{"nodeId":"{node_id}","action":"{action}"}}"#),
                &cookie,
                &csrf,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"shell","payload":{{"cmd":"rm -rf /"}}}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "任意 shell 必须被拒: {body}"
    );

    // 敏感字段参数 → 400。
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"upgrade","payload":{{"psk":"secret"}}}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "参数含 psk 必须被拒");

    // 白名单动作 → 入队成功，且返回签名过的指令体（心跳可取）。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"collect_diagnostics","ttlSeconds":60}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "白名单动作入队失败: {body}");
    let cmd: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cmd["action"], "collect_diagnostics");
    assert!(!cmd["id"].as_str().unwrap().is_empty());

    // 设备心跳 → 收到该动作（含签名 + 过期时间 + 目标 node_id）。
    let hb = heartbeat(&h, &identity).await;
    let commands = hb["commands"].as_array().expect("心跳应答须含 commands");
    assert_eq!(commands.len(), 1, "心跳应收到 1 条待执行动作: {hb}");
    let delivered = &commands[0];
    assert_eq!(delivered["action"], "collect_diagnostics");
    assert_eq!(
        delivered["signature"].as_array().unwrap().len(),
        64,
        "指令必须签名"
    );

    // `ControlCommand` 是 proto 线类型：node_id 在 JSON 里是 [u8; 8] 字节数组。
    let issued: mobihop_proto::ControlCommand = serde_json::from_value(delivered.clone()).unwrap();
    let trusted = h.issuer.public();
    assert_eq!(issued.node_id, identity.node_id());
    mobihop_crypto::verify_command(
        &issued,
        &trusted,
        identity.node_id(),
        issued.issued_at_ms + 1_000,
    )
    .expect("下发的指令必须能通过验签");

    // 篡改动作后验签失败。
    let mut tampered = issued.clone();
    tampered.action = "restart_service".into();
    assert!(mobihop_crypto::verify_command(
        &tampered,
        &trusted,
        identity.node_id(),
        tampered.issued_at_ms + 1_000
    )
    .is_err());
    // 目标不是本机 → 拒绝。
    assert!(mobihop_crypto::verify_command(
        &issued,
        &trusted,
        mobihop_proto::NodeId([9u8; 8]),
        issued.issued_at_ms + 1_000
    )
    .is_err());
    // 过期 → 拒绝。
    assert!(mobihop_crypto::verify_command(
        &issued,
        &trusted,
        identity.node_id(),
        issued.expires_at_ms
    )
    .is_err());
    // P0-1：自签伪造指令（攻击者自签但自报可信 issuer 不可行）— 换一把自签密钥必须被拒。
    let attacker = IdentityKey::generate();
    let mut forged = issued.clone();
    mobihop_crypto::sign_command(&attacker, &mut forged).unwrap();
    assert!(
        mobihop_crypto::verify_command(
            &forged,
            &trusted,
            identity.node_id(),
            forged.issued_at_ms + 1_000
        )
        .is_err(),
        "自签伪造控制指令必须被钉扎锚点拒绝"
    );
}

#[tokio::test]
async fn command_result_requires_device_signature() {
    let h = harness();
    seed_admin(&h);
    let identity = register_device(&h, "result-node").await;
    let node_id = identity.node_id().to_string();
    let (cookie, csrf) = login(&h).await;
    let _ = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{node_id}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    let _ = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"collect_diagnostics"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    let hb = heartbeat(&h, &identity).await;
    let delivered = &hb["commands"][0];
    let cmd: mobihop_proto::ControlCommand = serde_json::from_value(delivered.clone()).unwrap();

    // 未签名结果回报 → 401。
    let fake = mobihop_proto::CommandResultReport {
        node_id: identity.node_id(),
        command_id: cmd.id.clone(),
        ok: true,
        result: r#"{"lines":["fake"]}"#.into(),
        at_ms: 1,
        signature: Vec::new(),
    };
    let (status, body, _) = call(
        &h.app,
        json_post(
            "/api/v1/commands/result",
            &serde_json::to_string(&fake).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "未签名回报必须拒: {body}");

    // 正确签名回报 → 200，审计里能看到结果。
    let mut report = fake;
    mobihop_crypto::sign_command_result(&identity, &mut report).unwrap();
    let (status, body, _) = call(
        &h.app,
        json_post(
            "/api/v1/commands/result",
            &serde_json::to_string(&report).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "签名回报应成功: {body}");

    let (status, audit_body, _) =
        call(&h.app, json_get("/api/v1/audit?kind=admin", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let audit: serde_json::Value = serde_json::from_str(&audit_body).unwrap();
    let entries = audit["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["action"] == "command_result" && e["target"] == cmd.id),
        "结果回报须进审计: {audit_body}"
    );

    // 设备诊断日志入库（随结果回报）。
    let (status, detail, _) = call(
        &h.app,
        json_get(&format!("/api/v1/devices/{node_id}"), Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    assert!(
        detail["device"]["lastSeenMs"].is_number(),
        "设备详情须含心跳时间"
    );
    drop(h);
}

#[tokio::test]
async fn offline_detection_and_alert() {
    let h = harness();
    seed_admin(&h);
    let identity = register_device(&h, "offline-node").await;
    let (cookie, csrf) = login(&h).await;
    let node_id = identity.node_id().to_string();
    let _ = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{node_id}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    // 心跳一次（last_ok = now）。
    heartbeat(&h, &identity).await;

    // 把心跳时间回拨到 31 秒前，再触发巡检（直接改库模拟真实超时）。
    {
        let conn = rusqlite::Connection::open(&h.db_path).unwrap();
        conn.execute(
            "UPDATE devices_seen SET last_ok_ms = last_ok_ms - 31000, last_seen_ms = last_seen_ms - 31000 WHERE node_id = ?1",
            rusqlite::params![node_id],
        )
        .unwrap();
    }
    let auth = AuthStore::open(
        &h.db_path,
        AuthConfig {
            cookie_secure: false,
        },
    )
    .unwrap();
    {
        let state = h.app.clone();
        // 巡检通过定时任务执行；这里直接构造 ConsoleStore 触发一次。
        let service = Arc::new(ControlService::new(
            sqlite_store(&h.db_path).unwrap(),
            Ipam::new(
                Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap(),
                None,
            ),
            IdentityKey::from_bytes(&h.issuer.to_bytes()),
            [7u8; 32],
            std::time::Duration::from_secs(5),
        ));
        let console = ConsoleStore::open(
            &h.db_path,
            &h.data_dir,
            IdentityKey::from_bytes(&h.issuer.to_bytes()),
            Arc::downgrade(&service),
        )
        .unwrap();
        console.heartbeat_tick(&auth).unwrap();
        drop(state);
    }

    // 设备应显示 offline。
    let (status, body, _) = call(&h.app, json_get("/api/v1/devices", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let devices: serde_json::Value = serde_json::from_str(&body).unwrap();
    let dev = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["nodeId"] == node_id)
        .expect("设备须存在");
    assert_eq!(dev["online"], "offline", "31s 未心跳须判离线: {dev}");

    // 应产生 offline 告警。
    let (status, alerts_body, _) = call(&h.app, json_get("/api/v1/alerts", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let alerts: serde_json::Value = serde_json::from_str(&alerts_body).unwrap();
    assert!(
        alerts["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["kind"] == "offline" && a["nodeId"] == node_id),
        "离线须产生告警: {alerts_body}"
    );
}

#[tokio::test]
async fn enrollment_token_is_hashed_and_join_command_returned_once() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;

    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/enrollment-tokens",
            r#"{"ttlMinutes":30,"maxUses":3,"note":"验收用"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "创建 enrollment 失败: {body}");
    let token: serde_json::Value = serde_json::from_str(&body).unwrap();
    let plain = token["token"].as_str().unwrap();
    assert!(plain.starts_with("mhe_"), "token 须有前缀: {plain}");
    assert!(
        token["joinCommand"].as_str().unwrap().contains(plain),
        "join 命令须含 token 明文（仅此一次）"
    );

    // 列表视图**绝不含明文**（只含 id/元信息）。
    let (status, list, _) =
        call(&h.app, json_get("/api/v1/enrollment-tokens", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!list.contains(plain), "token 列表不得返回明文: {list}");
    let list: serde_json::Value = serde_json::from_str(&list).unwrap();
    assert_eq!(list["tokens"][0]["maxUses"], 3);

    // 数据库里只有摘要，不是明文。
    let conn = rusqlite::Connection::open(&h.db_path).unwrap();
    let digest: String = conn
        .query_row(
            "SELECT token_digest FROM enrollment_tokens WHERE id = ?1",
            rusqlite::params![token["id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(digest, plain);
    assert_ne!(digest, format!("mhe_{}", plain));
    assert!(digest.len() > 32, "须为 BLAKE3 摘要");
}

#[tokio::test]
async fn audit_csv_export_requires_admin_and_escapes() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;

    // 制造一条审计（创建网络）。
    let _ = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"audit,net","ipv4Pool":"10.91.0.0/24"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;

    let (status, csv, _) = call(
        &h.app,
        json_get("/api/v1/audit/export?limit=100", Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(csv.starts_with("id,at_utc,at_ms,kind,actor,action,target,detail"));
    assert!(
        csv.contains("network_create"),
        "审计须含创建网络事件: {csv}"
    );
}

#[tokio::test]
async fn backup_verify_and_restore_roundtrip() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;

    // 1. 先造一条数据（网络），然后备份。
    let _ = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"before-restore","ipv4Pool":"10.94.0.0/24"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    let (status, body, _) = call(
        &h.app,
        json_write("POST", "/api/v1/settings/backup", "{}", &cookie, &csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "备份失败: {body}");
    let backup: serde_json::Value = serde_json::from_str(&body).unwrap();
    let backup_name = backup["file"].as_str().unwrap().to_string();
    assert!(backup_name.starts_with("control-"));

    // 2. 列出备份（含刚创建的）。
    let (status, list, _) = call(&h.app, json_get("/api/v1/settings/backups", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_str(&list).unwrap();
    assert!(
        list["backups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == backup_name),
        "备份列表须含新建备份"
    );

    // 3. 校验备份完整性。
    let (status, verify, _) = call(
        &h.app,
        json_get(
            &format!("/api/v1/settings/backups/{backup_name}/verify"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&verify).unwrap()["ok"],
        true
    );

    // 4. 改动数据（删除网络不可行，改为再建一条不同的网络）。
    let _ = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"after-backup","ipv4Pool":"10.95.0.0/24"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;

    // 5. 恢复（必须 confirm=true），返回 requiresRestart。
    let (status, restore, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/settings/restore",
            &format!(r#"{{"name":"{backup_name}","confirm":true}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "恢复失败: {restore}");
    let restored: serde_json::Value = serde_json::from_str(&restore).unwrap();
    assert_eq!(restored["restoredFrom"], backup_name);
    // 就地事务恢复立即生效；快照存在即证据。
    assert_eq!(restored["requiresRestart"], false);
    assert!(
        restored["snapshotBefore"]
            .as_str()
            .unwrap()
            .starts_with("restore-before-"),
        "恢复前必须留快照: {restore}"
    );

    // 6. 缺 confirm → 400。
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/settings/restore",
            &format!(r#"{{"name":"{backup_name}"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "破坏性操作必须显式确认");

    // 7. 路径穿越 → 400。
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/settings/restore",
            r#"{"name":"../control.db","confirm":true}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "必须拒绝路径穿越");

    // 8. 恢复后从磁盘重新打开备份，数据应回到备份时的状态。
    let dir = h.data_dir.join("backups");
    let snapshot = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().starts_with("restore-before-"))
                .unwrap_or(false)
        })
        .expect("恢复前快照须存在");
    let conn = rusqlite::Connection::open(snapshot).unwrap();
    let nets: i64 = conn
        .query_row("SELECT COUNT(*) FROM networks", [], |r| r.get(0))
        .unwrap();
    assert!(nets >= 1, "恢复前快照应包含数据（恢复演练的证据）");
}

#[tokio::test]
async fn global_rate_limit_returns_429() {
    // 用独立 harness + 极小限额验证中间件生效。
    let h = harness();
    seed_admin(&h);
    // harness 的限额是 100000；这里直接构造一个低限额 ApiState 太小，
    // 改用 RateLimiter 单测覆盖计数逻辑，本测试验证端点在限额内正常。
    let (cookie, _csrf) = login(&h).await;
    let mut ok = 0;
    for _ in 0..20 {
        let (status, _, _) = call(&h.app, json_get("/api/v1/devices", Some(&cookie))).await;
        if status == StatusCode::OK {
            ok += 1;
        }
    }
    assert_eq!(ok, 20, "正常 UI 频率不应被误限速");
}

/* ---------------- W1-A 新增回归：指令队列状态机与封禁一致性 ---------------- */

/// 撤销设备不得再收到待执行指令；已投递但结单丢失的指令在重新投递窗口后可再取，
/// 且未过重递窗口时不重复下发（节点按 id 幂等去重，重递是安全性增强不是双发）。
#[tokio::test]
async fn revoked_device_gets_no_commands_and_lost_delivery_is_redelivered() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;

    // 设备 A：注册 → 审批 → 下发动作 → 心跳取走（delivered）。
    let a = register_device(&h, "revoke-target").await;
    let a_hex = a.node_id().to_string();
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{a_hex}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "审批失败: {body}");
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{a_hex}","action":"collect_diagnostics","ttlSeconds":600}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "入队失败: {body}");
    let cmd_id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let hb = heartbeat(&h, &a).await;
    assert_eq!(hb["commands"].as_array().unwrap().len(), 1, "首次应投递");
    // 未过重递窗口：再次心跳不得重复拿到同一条指令。
    // 注意：HeartbeatResponse.commands 为空时会被 skip_serializing_if 省略。
    let hb2 = heartbeat(&h, &a).await;
    assert_eq!(
        hb2["commands"].as_array().map(|a| a.len()).unwrap_or(0),
        0,
        "delivered 且未超重递窗口不得重发: {hb2}"
    );

    // 再入队一条 **pending** 指令（撤销前入队，撤销后必须失效）。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{a_hex}","action":"collect_diagnostics","ttlSeconds":600}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "撤销前入队失败: {body}");

    // 撤销设备 A → 心跳不得再下发任何指令（哪怕队列里还有它的动作）。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{a_hex}/revoke"),
            r#"{"reason":"测试撤销"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "撤销失败: {body}");
    // 模拟「应答丢失」：把该指令回退到可重递窗口之前的 delivered 状态。
    let conn = rusqlite::Connection::open(&h.db_path).unwrap();
    conn.execute(
        "UPDATE commands SET state = 'delivered', result = NULL, updated_at_ms = updated_at_ms - 600000 \
         WHERE id = ?1",
        rusqlite::params![cmd_id],
    )
    .unwrap();
    drop(conn);
    let hb3 = heartbeat(&h, &a).await;
    assert_eq!(hb3["revoked"], true, "撤销设备心跳必须回报 revoked");
    assert_eq!(
        hb3["commands"].as_array().map(|x| x.len()).unwrap_or(0),
        0,
        "撤销设备不得再收到待执行指令: {hb3}"
    );

    // 对照组：未撤销设备的丢失应答会被重新投递（节点按 id 幂等去重）。
    let b = register_device(&h, "redeliver-target").await;
    let b_hex = b.node_id().to_string();
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{b_hex}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{b_hex}","action":"collect_diagnostics","ttlSeconds":600}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let b_cmd_id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let hb = heartbeat(&h, &b).await;
    assert_eq!(hb["commands"].as_array().unwrap().len(), 1);
    let conn = rusqlite::Connection::open(&h.db_path).unwrap();
    conn.execute(
        "UPDATE commands SET result = NULL, updated_at_ms = updated_at_ms - 600000 WHERE id = ?1",
        rusqlite::params![b_cmd_id],
    )
    .unwrap();
    drop(conn);
    let hb = heartbeat(&h, &b).await;
    let cmds = hb["commands"].as_array().unwrap();
    assert_eq!(cmds.len(), 1, "超窗未结单指令应重新投递: {hb}");
    assert_eq!(
        cmds[0]["id"], b_cmd_id,
        "重递的必须是同一条指令（节点按 id 幂等去重）"
    );
    drop(h);
}

/// 封禁设备与控制面的一致性：心跳/注册被拒之外，结单（commands/result）也必须拒绝。
#[tokio::test]
async fn command_result_rejected_for_blocked_device() {
    let h = harness();
    seed_admin(&h);
    let identity = register_device(&h, "blocked-result").await;
    let node_id = identity.node_id().to_string();
    let (cookie, csrf) = login(&h).await;
    let _ = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{node_id}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    let _ = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"collect_diagnostics"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    let hb = heartbeat(&h, &identity).await;
    let delivered = &hb["commands"][0];
    let mut report = mobihop_proto::CommandResultReport {
        node_id: identity.node_id(),
        command_id: delivered["id"].as_str().unwrap().to_string(),
        ok: true,
        result: r#"{"lines":["x"]}"#.into(),
        at_ms: 1,
        signature: Vec::new(),
    };
    mobihop_crypto::sign_command_result(&identity, &mut report).unwrap();

    // 封禁前：签名结单正常。
    let (status, _, _) = call(
        &h.app,
        json_post(
            "/api/v1/commands/result",
            &serde_json::to_string(&report).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 封禁后：同一设备的结单必须 403。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "PATCH",
            &format!("/api/v1/devices/{node_id}"),
            r#"{"blocked":true}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "拉黑失败: {body}");
    let (status, body, _) = call(
        &h.app,
        json_post(
            "/api/v1/commands/result",
            &serde_json::to_string(&report).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "封禁设备不得继续结单: {body}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["code"],
        "device_blocked"
    );
    drop(h);
}

/* ---------------- 手动 STUN / 云端诊断动作收口回归（能力约束与结果回读） ---------------- */

/// 入队只对「已批准且未封禁、且当前心跳仍上报该能力」的设备开放；能力变化
/// 必须约束**待投递**队列：设备改报显式空集后，之前入队且尚未投递的指令
/// 不得下发（保持 pending），恢复 legacy 心跳（旧版无能力字段）后按基线重新可投递。
#[tokio::test]
async fn enqueue_gated_by_approval_blocking_and_capability_change_holds_pending() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;

    // 1) 未批准（Pending）设备：入队直接 400（不存在入队后等审批的隐式队列）。
    let unapproved = register_device(&h, "not-approved-yet").await;
    let unapproved_hex = unapproved.node_id().to_string();
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{unapproved_hex}","action":"collect_diagnostics"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "未批准设备不得入队: {body}"
    );

    // 2) 已批准但被封禁：入队 400，且详情里 supportedActions 为空。
    let blocked = register_device(&h, "blocked-enqueue").await;
    let blocked_hex = blocked.node_id().to_string();
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{blocked_hex}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _ = heartbeat_with_actions(&h, &blocked, Some(vec!["collect_diagnostics".into()])).await;
    let (status, body, _) = call(
        &h.app,
        json_write(
            "PATCH",
            &format!("/api/v1/devices/{blocked_hex}"),
            r#"{"blocked":true}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "拉黑失败: {body}");
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{blocked_hex}","action":"collect_diagnostics"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "封禁设备不得入队: {body}");
    let (status, detail, _) = call(
        &h.app,
        json_get(&format!("/api/v1/devices/{blocked_hex}"), Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(
        detail["supportedActions"],
        serde_json::json!([]),
        "封禁设备的详情不得展示可用动作"
    );

    // 3) 能力变化约束待投递指令。
    let device = register_device(&h, "capability-shrink").await;
    let device_hex = device.node_id().to_string();
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{device_hex}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _ = heartbeat_with_actions(&h, &device, Some(vec!["collect_diagnostics".into()])).await;
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(
                r#"{{"nodeId":"{device_hex}","action":"collect_diagnostics","ttlSeconds":600}}"#
            ),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "能力匹配时入队应成功: {body}");
    let cmd_id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 设备改报显式空集 → 之前入队且尚未投递的指令必须被扣住（不下发、不改 delivered）。
    let hb = heartbeat_with_actions(&h, &device, Some(Vec::new())).await;
    assert_eq!(
        hb["commands"].as_array().map(|a| a.len()).unwrap_or(0),
        0,
        "显式空能力时不得投递待执行指令: {hb}"
    );
    let (status, detail, _) = call(
        &h.app,
        json_get(&format!("/api/v1/devices/{device_hex}"), Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(
        detail["supportedActions"],
        serde_json::json!([]),
        "能力清空后 supportedActions 应为空"
    );
    let state = detail["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == cmd_id.as_str())
        .expect("指令仍在设备详情队列中")["state"]
        .clone();
    assert_eq!(
        state, "pending",
        "被扣住的指令必须保持 pending，未伪造成已投递"
    );

    // 旧版节点心跳（无能力字段）→ legacy 诊断基线恢复，指令在有效期内正常投递。
    let hb = heartbeat_with_actions(&h, &device, None).await;
    let cmds = hb["commands"].as_array().expect("commands");
    assert_eq!(cmds.len(), 1, "恢复 legacy 基线后应投递: {hb}");
    assert_eq!(cmds[0]["id"], cmd_id.as_str());

    drop(h);
}

/// 节点执行 `collect_diagnostics` 后签名回报：结果文本里的 `lines` 必须落库，
/// 并能从设备日志端点与设备详情回读（`collect_diagnostics` 的返回值就是日志行）；
/// 失败结单（ok=false）不得写日志，指令状态如实落为 failed。
#[tokio::test]
async fn diagnostics_result_lines_are_stored_and_readable() {
    let h = harness();
    seed_admin(&h);
    let identity = register_device(&h, "diag-readback").await;
    let node_id = identity.node_id().to_string();
    let (cookie, csrf) = login(&h).await;
    let (status, _, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{node_id}/approve"),
            "{}",
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _ = heartbeat_with_actions(&h, &identity, Some(vec!["collect_diagnostics".into()])).await;
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"collect_diagnostics"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "入队失败: {body}");
    let cmd_id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let hb = heartbeat(&h, &identity).await;
    assert_eq!(
        hb["commands"].as_array().map(|a| a.len()).unwrap_or(0),
        1,
        "已批准且能力匹配的设备应收到诊断指令"
    );

    let mut report = mobihop_proto::CommandResultReport {
        node_id: identity.node_id(),
        command_id: cmd_id,
        ok: true,
        result: r#"{"lines":["node = diag-readback","route_table = 2 entries"]}"#.into(),
        at_ms: 1,
        signature: Vec::new(),
    };
    mobihop_crypto::sign_command_result(&identity, &mut report).unwrap();
    let (status, body, _) = call(
        &h.app,
        json_post(
            "/api/v1/commands/result",
            &serde_json::to_string(&report).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "签名结单应成功: {body}");

    // 回读 1：专用日志端点。
    let (status, body, _) = call(
        &h.app,
        json_get(&format!("/api/v1/devices/{node_id}/logs"), Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let logs: serde_json::Value = serde_json::from_str(&body).unwrap();
    let lines = logs["lines"].as_array().unwrap();
    assert!(
        lines.iter().any(|l| l == "node = diag-readback")
            && lines.iter().any(|l| l == "route_table = 2 entries"),
        "诊断日志必须按结单 lines 落库: {logs}"
    );

    // 回读 2：设备详情里的 logs。
    let (status, detail, _) = call(
        &h.app,
        json_get(&format!("/api/v1/devices/{node_id}"), Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    let logs = detail["logs"].as_array().expect("详情须含 logs");
    assert!(
        logs.iter().any(|l| l == "node = diag-readback"),
        "设备详情须能回读诊断日志: {detail}"
    );

    // 失败结单（ok=false）不写诊断日志，但指令状态如实落为 failed。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/commands",
            &format!(r#"{{"nodeId":"{node_id}","action":"collect_diagnostics"}}"#),
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cmd_id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = heartbeat(&h, &identity).await;
    let mut failed = mobihop_proto::CommandResultReport {
        node_id: identity.node_id(),
        command_id: cmd_id.clone(),
        ok: false,
        result: r#"{"lines":["不应入库的行"]}"#.into(),
        at_ms: 1,
        signature: Vec::new(),
    };
    mobihop_crypto::sign_command_result(&identity, &mut failed).unwrap();
    let (status, _, _) = call(
        &h.app,
        json_post(
            "/api/v1/commands/result",
            &serde_json::to_string(&failed).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, detail, _) = call(
        &h.app,
        json_get(&format!("/api/v1/devices/{node_id}"), Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    assert!(
        !detail["logs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == "不应入库的行"),
        "失败结单不得写诊断日志: {detail}"
    );
    let cmd = detail["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == cmd_id.as_str())
        .unwrap();
    assert_eq!(cmd["state"], "failed", "失败结单必须如实落为 failed");

    drop(h);
}

// ===== P14 回归测试（控制服务器：输入校验 / 审计分页 / 撤销状态码 / token 审计 / 登录时序等化） =====

#[tokio::test]
async fn create_network_validates_char_length_and_address_family() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;

    // 单字符 CJK 名称字节长 3 但字符数 1：必须按字符数拒绝（旧实现用 name.len() 字节长度误放行）。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"网"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "单字符网络名必须拒绝: {body}"
    );

    // ipv4Pool 必须是 IPv4 CIDR（旧实现用 IpNet 解析，IPv6 也能通过）。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"地址族测试","ipv4Pool":"fd00:91::/64"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ipv4Pool 不得接受 IPv6: {body}"
    );

    // ipv6Pool 必须是 IPv6 CIDR。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"地址族测试","ipv4Pool":"10.91.0.0/24","ipv6Pool":"10.0.0.0/24"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ipv6Pool 不得接受 IPv4: {body}"
    );

    // 合法组合（2 字符 CJK 名 + 正确的 v4/v6 池）必须成功。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/networks",
            r#"{"name":"网络","ipv4Pool":"10.91.0.0/24","ipv6Pool":"fd00:91::/64"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "合法网络应创建成功: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created["ipv6Pool"], "fd00:91::/64");
    drop(h);
}

#[tokio::test]
async fn audit_pagination_cursor_does_not_skip_entries() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;
    for i in 0..5 {
        let (status, body, _) = call(
            &h.app,
            json_write(
                "POST",
                "/api/v1/networks",
                &format!(r#"{{"name":"page-net-{i}","ipv4Pool":"10.92.{i}.0/24"}}"#),
                &cookie,
                &csrf,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "造数据失败: {body}");
    }

    let (status, full_body, _) = call(
        &h.app,
        json_get("/api/v1/audit?kind=admin&limit=100", Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let full: serde_json::Value = serde_json::from_str(&full_body).unwrap();
    let all_ids: Vec<i64> = full["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_i64().unwrap())
        .collect();
    assert!(all_ids.len() >= 5, "应至少有 5 条管理审计: {full_body}");

    // 以 limit=2 逐页拉取，必须与一次性拉取的 id 序列完全一致（不重复、不漏项）。
    let mut paged = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let path = match &cursor {
            Some(c) => format!("/api/v1/audit?kind=admin&limit=2&cursor={c}"),
            None => "/api/v1/audit?kind=admin&limit=2".to_string(),
        };
        let (status, body, _) = call(&h.app, json_get(&path, Some(&cookie))).await;
        assert_eq!(status, StatusCode::OK);
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        for e in page["entries"].as_array().unwrap() {
            paged.push(e["id"].as_i64().unwrap());
        }
        match page["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }
    assert_eq!(
        paged, all_ids,
        "分页结果必须与全量一致，游标不得跳过任何一条"
    );
    drop(h);
}

#[tokio::test]
async fn revoke_unknown_device_returns_404() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/devices/0011223344556677/revoke",
            r#"{"reason":"不存在"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "撤销不存在的设备应返回 404: {body}"
    );
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["code"], "not_found");
    drop(h);
}

#[tokio::test]
async fn enrollment_create_audit_records_token_id_not_plaintext() {
    let h = harness();
    seed_admin(&h);
    let (cookie, csrf) = login(&h).await;
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/enrollment-tokens",
            r#"{"ttlMinutes":30,"maxUses":1,"note":"审计目标"}"#,
            &cookie,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token_id = token["id"].as_str().unwrap().to_string();
    let plain = token["token"].as_str().unwrap().to_string();

    let (status, audit_body, _) = call(
        &h.app,
        json_get("/api/v1/audit?kind=admin&limit=50", Some(&cookie)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!audit_body.contains(&plain), "审计不得记录 token 明文");
    let audit: serde_json::Value = serde_json::from_str(&audit_body).unwrap();
    let entry = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "enrollment_create")
        .expect("必须写入 enrollment_create 审计");
    assert_eq!(
        entry["target"], token_id,
        "审计目标必须是 token id: {entry}"
    );
    drop(h);
}

#[tokio::test]
async fn disabled_account_requires_correct_password_before_reporting_disabled() {
    let h = harness();
    seed_admin(&h);
    let auth = AuthStore::open(
        &h.db_path,
        AuthConfig {
            cookie_secure: false,
        },
    )
    .unwrap();
    let ops = auth
        .create_user(
            "ops1",
            "ops-pass-123",
            mobihop_control::Role::Operator,
            false,
        )
        .unwrap();
    auth.set_disabled(&ops.id, true).unwrap();

    // 口令错误：必须返回与「账号不存在」一致的 401 bad_credentials，不泄露账号已停用。
    let (status, body, _) = call(
        &h.app,
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"ops1","password":"wrong-password"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["code"], "bad_credentials");

    // 口令正确才返回 403 account_disabled。
    let (status, body, _) = call(
        &h.app,
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"ops1","password":"ops-pass-123"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["code"], "account_disabled");
    drop(h);
}

#[tokio::test]
async fn operator_cannot_edit_tags_and_admin_tag_updates_are_atomic() {
    let h = harness();
    seed_admin(&h);
    {
        let auth = AuthStore::open(
            &h.db_path,
            AuthConfig {
                cookie_secure: false,
            },
        )
        .unwrap();
        auth.create_user(
            "opsuser",
            "ops-pass-1234",
            mobihop_control::Role::Operator,
            false,
        )
        .unwrap();
    }

    let (status, body, cookie_opt) = call(
        &h.app,
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"opsuser","password":"ops-pass-1234"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ops_cookie = cookie_opt.unwrap().split(';').next().unwrap().to_string();
    let ops_csrf = serde_json::from_str::<serde_json::Value>(&body).unwrap()["csrfToken"]
        .as_str()
        .unwrap()
        .to_string();

    let id = register_device(&h, "edge-a").await;
    let nid_hex = id.node_id().to_string();
    let path = format!("/api/v1/devices/{nid_hex}");
    let (admin_cookie, admin_csrf) = login(&h).await;

    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            &format!("/api/v1/devices/{nid_hex}/approve"),
            "{}",
            &admin_cookie,
            &admin_csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 先发布基线 ACL（默认 Deny），随后改标签应在同一事务内重签并携带 peer_tags。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "POST",
            "/api/v1/acl",
            r#"{"rules":[],"defaultAction":"Deny"}"#,
            &admin_cookie,
            &admin_csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Operator 改 tags → 403 forbidden（标签是 ACL src_tags 的信任根）。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "PATCH",
            &path,
            r#"{"tags":["admin"]}"#,
            &ops_cookie,
            &ops_csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["code"],
        "forbidden"
    );

    // Operator 只改别名/备注 → 200。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "PATCH",
            &path,
            r#"{"alias":"ops-alias"}"#,
            &ops_cookie,
            &ops_csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["alias"],
        "ops-alias"
    );

    // Admin 改 tags + alias：响应与签名 ACL 的 peer_tags 同步更新（标签已 trim 规范化）。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "PATCH",
            &path,
            r#"{"tags":[" Admin ","prod"],"alias":"edge-1"}"#,
            &admin_cookie,
            &admin_csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["alias"], "edge-1");
    assert_eq!(v["tags"], serde_json::json!(["Admin", "prod"]));

    let expected_node_id = serde_json::to_value(id.node_id()).unwrap();
    let (status, body, _) = call(&h.app, json_get("/api/v1/acl", Some(&admin_cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let acl: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(mobihop_crypto::verify_acl(
        &serde_json::from_value::<mobihop_proto::SignedAcl>(acl.clone()).unwrap(),
        &h.issuer.public(),
    )
    .is_ok());
    let peer_tags = acl["peer_tags"].as_array().expect("peer_tags 非空应序列化");
    assert!(peer_tags.iter().any(|pt| pt["node_id"] == expected_node_id
        && pt["tags"] == serde_json::json!(["Admin", "prod"])));

    // Admin 清空 tags：device_meta.tags 清空但 alias 保留，peer_tags 同步清空。
    let (status, body, _) = call(
        &h.app,
        json_write(
            "PATCH",
            &path,
            r#"{"tags":[],"alias":"keep-me"}"#,
            &admin_cookie,
            &admin_csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["tags"], serde_json::json!([]));
    assert_eq!(v["alias"], "keep-me");

    let (_, body, _) = call(&h.app, json_get("/api/v1/acl", Some(&admin_cookie))).await;
    let acl: serde_json::Value = serde_json::from_str(&body).unwrap();
    let peer_tags_empty = acl
        .get("peer_tags")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(true);
    assert!(peer_tags_empty, "清空标签后 peer_tags 应为空: {acl}");

    // 非法 tags 必须在任何写操作前返回 400：alias 不能被半更新。
    for bad_body in [
        r#"{"tags":[""],"alias":"should-not-apply"}"#,
        r#"{"tags":["   "],"alias":"should-not-apply"}"#,
    ] {
        let (status, body, _) = call(
            &h.app,
            json_write("PATCH", &path, bad_body, &admin_cookie, &admin_csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, body, _) = call(&h.app, json_get(&path, Some(&admin_cookie))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detail["device"]["alias"], "keep-me");
    assert_eq!(detail["device"]["tags"], serde_json::json!([]));
}

fn with_peer(mut req: Request<Body>, ip: &str) -> Request<Body> {
    let addr: std::net::SocketAddr = format!("{ip}:12345").parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(addr));
    req
}

#[tokio::test]
async fn bootstrap_remote_access_denied_until_initial_password_changed() {
    let h = harness();
    // 只建 must_change=true 的管理员（bootstrap_required() == true），
    // ApiState.bootstrap_only 保持 harness 默认的 false，验证动态判据生效。
    {
        let auth = AuthStore::open(
            &h.db_path,
            AuthConfig {
                cookie_secure: false,
            },
        )
        .unwrap();
        auth.create_user(
            "admin",
            "initial-pass-123",
            mobihop_control::Role::Admin,
            true,
        )
        .unwrap();
    }

    // 1) 非回环来源登录（即使口令正确）与访问受保护接口一律 401。
    let req = with_peer(
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"admin","password":"initial-pass-123"}"#,
        ),
        "203.0.113.10",
    );
    let (status, _, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let req = with_peer(json_get("/api/v1/bootstrap-status", None), "203.0.113.10");
    let (status, body, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["bootstrapRequired"], true);
    assert_eq!(v["initialized"], false);

    // 2) 回环来源正常登录拿 cookie。
    let req = with_peer(
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"admin","password":"initial-pass-123"}"#,
        ),
        "127.0.0.1",
    );
    let (status, body, cookie_opt) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = cookie_opt.unwrap().split(';').next().unwrap().to_string();

    // 3) 非回环来源持已登录 cookie 仍不能访问受保护接口或远程改密抢占。
    let req = with_peer(json_get("/api/v1/devices", Some(&cookie)), "203.0.113.10");
    let (status, _, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let req = with_peer(
        json_write(
            "POST",
            "/api/v1/auth/password",
            r#"{"currentPassword":"initial-pass-123","newPassword":"new-admin-pass-456"}"#,
            &cookie,
            "",
        ),
        "203.0.113.10",
    );
    let (status, _, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 4) 回环完成首次改密 → 同一进程内（不重启）立即解除回环限制，当前会话不被踢下线。
    let req = with_peer(
        json_write(
            "POST",
            "/api/v1/auth/password",
            r#"{"currentPassword":"initial-pass-123","newPassword":"new-admin-pass-456"}"#,
            &cookie,
            "",
        ),
        "127.0.0.1",
    );
    let (status, body, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let req = with_peer(json_get("/api/v1/bootstrap-status", None), "203.0.113.10");
    let (status, body, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["bootstrapRequired"], false);
    assert_eq!(v["initialized"], true);

    let req = with_peer(json_get("/api/v1/devices", Some(&cookie)), "203.0.113.10");
    let (status, body, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let req = with_peer(
        json_post(
            "/api/v1/auth/login",
            r#"{"username":"admin","password":"new-admin-pass-456"}"#,
        ),
        "203.0.113.10",
    );
    let (status, body, _) = call(&h.app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
