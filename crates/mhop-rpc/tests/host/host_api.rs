//! Phase G1：智能体 Host 端点集成测试（真实 axum + 真实 PTY/进程 + 真实 WS 握手）。
//!
//! 覆盖 ROADMAP §7.2 验收面中可自动化的部分：
//! - `/host/*` 需要控制 API Bearer；
//! - 会话创建 / 列表 / 查询 / 终止 / 删除；
//! - Session Token 绑定会话与过期：跨会话、伪造、过期全部拒绝并写 `agent` 事件；
//! - 单写者：观察者写终端 403，控制权可转移；
//! - Web 反代启动 / 列表 / 转发 / 停止；
//! - 未注入 Host 运行时 → 503（不伪造能力）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_agent::audit::AuditLog;
use mobihop_agent::mcp::{AgentTransport, BoxFuture, McpBridge, RpcResponse};
use mobihop_agent::sandbox::SandboxPolicy;
use mobihop_host::{HostConfig, HostRuntime, PtyFrame};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct MockView {
    self_id: NodeId,
}

/// 只用于读取审计的桥接器：本测试不发起任何远端 RPC。
struct NoTransport;

impl AgentTransport for NoTransport {
    fn call_remote<'a>(
        &'a self,
        _target_node_id: &'a str,
        _caller_node_id: &'a str,
        _tool_name: &'a str,
        _args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<RpcResponse, String>> {
        Box::pin(async { Err("host_api 测试不发起远端 RPC".into()) })
    }
}

#[async_trait::async_trait]
impl NodeView for MockView {
    fn node_id(&self) -> NodeId {
        self.self_id
    }

    fn network_name(&self) -> String {
        "host-test".into()
    }

    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }

    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        Vec::new()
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

const TOKEN: &str = "host-test-token";

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "mhop-host-api-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn state_with_host(dir: &std::path::Path) -> Arc<ApiState> {
    state_with_host_config(dir, HostConfig::new("default", dir))
}

fn state_with_host_config(dir: &std::path::Path, config: HostConfig) -> Arc<ApiState> {
    let view = Arc::new(MockView {
        self_id: NodeId([3u8; 8]),
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_event_log(mhop_rpc::EventLog::with_file(256, dir));
    state.attach_host_runtime(Arc::new(HostRuntime::new(config).unwrap()));
    state
}

async fn spawn_server(state: Arc<ApiState>) -> SocketAddr {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = token {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(body) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(body) = body {
        req.push_str(body);
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    (status, body)
}

fn session_body(provider: &str, argv: &[&str], interaction: &str) -> String {
    serde_json::json!({
        "provider": provider,
        "interaction": interaction,
        "argv": argv,
        "cols": 80,
        "rows": 24,
    })
    .to_string()
}

/// D-P1-02：带 `stdinMode` 的建会话请求体。
fn session_body_with_stdin(
    provider: &str,
    argv: &[&str],
    interaction: &str,
    stdin: &str,
) -> String {
    serde_json::json!({
        "provider": provider,
        "interaction": interaction,
        "argv": argv,
        "stdinMode": stdin,
        "cols": 80,
        "rows": 24,
    })
    .to_string()
}

#[cfg(windows)]
fn long_running() -> Vec<&'static str> {
    vec!["cmd", "/C", "ping", "-n", "30", "127.0.0.1"]
}

#[cfg(not(windows))]
fn long_running() -> Vec<&'static str> {
    vec!["sleep", "30"]
}

/// 读 stdin 直到 EOF 的命令（用来验证 EOF 投递）。
#[cfg(windows)]
fn stdin_eof_command() -> Vec<&'static str> {
    vec!["cmd", "/C", "more"]
}

#[cfg(not(windows))]
fn stdin_eof_command() -> Vec<&'static str> {
    vec!["cat"]
}

/// 带失联策略 / 最大运行时长的建会话请求体（任务书 §5.1）。
#[cfg_attr(not(windows), allow(dead_code))]
fn session_body_with_policy(
    provider: &str,
    argv: &[&str],
    interaction: &str,
    disconnect_policy: &str,
    max_runtime_ms: Option<u64>,
) -> String {
    serde_json::json!({
        "provider": provider,
        "interaction": interaction,
        "argv": argv,
        "cols": 80,
        "rows": 24,
        "disconnectPolicy": disconnect_policy,
        "maxRuntimeMs": max_runtime_ms,
    })
    .to_string()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn audit_tool_names(dir: &std::path::Path) -> Vec<String> {
    let text = std::fs::read_to_string(dir.join("agent-audit.jsonl")).unwrap();
    text.lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|entry| entry["toolName"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// 断言 `tool` 在审计里出现，且顺序满足 `before -> ... -> tool`。
#[cfg_attr(not(windows), allow(dead_code))]
fn assert_audit_order(entries: &[String], before: &[&str], tool: &str) {
    let tool_at = entries
        .iter()
        .position(|name| name == tool)
        .unwrap_or_else(|| panic!("缺少审计 {tool}: {entries:?}"));
    let mut cursor = 0;
    for name in before {
        let at = entries
            .iter()
            .skip(cursor)
            .position(|entry| entry == name)
            .map(|offset| offset + cursor)
            .unwrap_or_else(|| panic!("审计顺序错误，缺少 {name}: {entries:?}"));
        assert!(
            at < tool_at,
            "审计顺序错误：{name} 应在 {tool} 之前: {entries:?}"
        );
        cursor = at + 1;
    }
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    let output = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
        .expect("运行 tasklist");
    String::from_utf8_lossy(&output.stdout).contains(&pid.to_string())
}

#[cfg_attr(not(windows), allow(dead_code))]
async fn wait_session_state(
    addr: SocketAddr,
    id: &str,
    want: &str,
    timeout: Duration,
) -> serde_json::Value {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let (status, body) = http(
            addr,
            "GET",
            &format!("/api/v1/host/sessions/{id}"),
            Some(TOKEN),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let view: serde_json::Value = serde_json::from_str(&body).unwrap();
        if view["state"].as_str() == Some(want) {
            return view;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "等待会话进入 {want} 超时，实际 {view}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn create_session(addr: SocketAddr, provider: &str, argv: &[&str], mode: &str) -> String {
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body(provider, argv, mode)),
    )
    .await;
    assert_eq!(status, 200, "创建会话失败: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    json["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn host_endpoints_require_bearer_and_runtime() {
    let dir = temp_dir("auth");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "GET", "/api/v1/host/sessions", None, None).await;
    assert_eq!(status, 401, "缺少 Bearer 必须 401");

    // 未注入运行时 → 503（不伪造空列表）。
    let view = Arc::new(MockView {
        self_id: NodeId([4u8; 8]),
    });
    let empty = ApiState::new(view, TokenAuth::new(TOKEN));
    let empty_addr = spawn_server(empty).await;
    let (status, body) = http(
        empty_addr,
        "GET",
        "/api/v1/host/sessions",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 503, "未接入 Host 运行时必须 503: {body}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn session_lifecycle_over_http() {
    let dir = temp_dir("lifecycle");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    // 非法 argv → 400，且不留记录。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body("shell", &[], "headless")),
    )
    .await;
    assert_eq!(status, 400, "空 argv 必须 400: {body}");

    // C-7：provider 不在白名单 → 400（与插件路径同一套约束）。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body("evil-provider", &long_running(), "headless")),
    )
    .await;
    assert_eq!(status, 400, "未知 provider 必须 400: {body}");

    let id = create_session(addr, "shell", &long_running(), "headless").await;
    assert!(
        id.starts_with("default:ses-"),
        "会话 ID 必须带实例前缀: {id}"
    );

    let (status, body) = http(addr, "GET", "/api/v1/host/sessions", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list["sessions"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(list["sessions"][0]["state"], "running");
    assert!(list["sessions"][0]["lease"].is_object());
    // A1：会话列表必须带厂商目录与允许的 cwd 根目录（前端据此渲染与校验）。
    let providers = list["providers"].as_array().expect("必须返回 providers");
    assert!(!providers.is_empty(), "{body}");
    assert!(providers
        .iter()
        .any(|p| p["id"] == "shell" && p["allowed"] == true));
    assert!(list["workspaceRoots"].is_array(), "{body}");

    let (status, body) = http(
        addr,
        "GET",
        &format!("/api/v1/host/sessions/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(list["maxSessions"].as_u64().unwrap() > 0);

    // D-P1-04：运行中的会话删除 = 先终止再清理记录（不再 409）。
    let (status, body) = http(
        addr,
        "DELETE",
        &format!("/api/v1/host/sessions/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "运行中删除应先终止再删除: {body}");
    let (status, body) = http(
        addr,
        "GET",
        &format!("/api/v1/host/sessions/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404, "删除后不应再能查到: {body}");

    // 重新建一个会话用于后续 terminate 用例。
    let id = create_session(addr, "shell", &long_running(), "headless").await;

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/terminate"),
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"],
        "terminated"
    );

    let (status, _) = http(
        addr,
        "DELETE",
        &format!("/api/v1/host/sessions/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "终态记录应可删除");

    let _ = std::fs::remove_dir_all(dir);
}

async fn issue_token(addr: SocketAddr, session_id: &str, ttl_ms: Option<u64>) -> String {
    let body = serde_json::json!({
        "sessionId": session_id,
        "deviceId": "device-a",
        "permissions": ["terminal_read", "terminal_write"],
        "ttlMs": ttl_ms,
    })
    .to_string();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/tokens",
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "签发 token 失败: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    json["token"].as_str().unwrap().to_string()
}

async fn terminal_handshake(addr: SocketAddr, session_id: &str, session_token: &str) -> String {
    let digest = TokenAuth::new(TOKEN).digest();
    handshake_raw(
        addr,
        &format!(
            "/api/v1/host/sessions/{session_id}/terminal?token={digest}&sessionToken={session_token}"
        ),
    )
    .await
}

/// C-6：只带 Session Token、不带全域 Bearer / token 摘要。
async fn terminal_handshake_session_only(
    addr: SocketAddr,
    session_id: &str,
    session_token: &str,
) -> String {
    handshake_raw(
        addr,
        &format!("/api/v1/host/sessions/{session_id}/terminal?sessionToken={session_token}"),
    )
    .await
}

async fn handshake_raw(addr: SocketAddr, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let mut text = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                text.push_str(&String::from_utf8_lossy(&buf[..n]));
                if text.contains("\r\n\r\n") {
                    break;
                }
            }
            _ => break,
        }
    }
    text
}

#[tokio::test]
async fn session_token_is_bound_to_session_and_expiry() {
    let dir = temp_dir("token");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    let a = create_session(addr, "shell", &long_running(), "headless").await;
    let b = create_session(addr, "shell", &long_running(), "headless").await;

    // 为不存在的会话签发 → 404。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/host/tokens",
        Some(TOKEN),
        Some(&serde_json::json!({"sessionId": "default:ses-missing", "permissions": ["terminal_read"]}).to_string()),
    )
    .await;
    assert_eq!(status, 404, "不存在会话不得签发 token");

    let token = issue_token(addr, &a, None).await;
    let head = terminal_handshake(addr, &a, &token).await;
    assert!(head.contains("101"), "正确 token 应升级: {head}");

    // C-6：不交 Bearer / token 摘要，仅 Session Token 也能接管这一个会话。
    let head = terminal_handshake_session_only(addr, &a, &token).await;
    assert!(head.contains("101"), "仅 Session Token 应升级: {head}");
    // 但同一 token 不能跨到另一个会话。
    let head = terminal_handshake_session_only(addr, &b, &token).await;
    assert!(
        head.contains("401"),
        "仅 Session Token 也不得跨会话: {head}"
    );

    // 跨会话复用 → 401。
    let head = terminal_handshake(addr, &b, &token).await;
    assert!(head.contains("401"), "跨会话 token 必须拒绝: {head}");

    // 篡改 → 401。
    let mut tampered = token.clone();
    tampered.push('A');
    let head = terminal_handshake(addr, &a, &tampered).await;
    assert!(head.contains("401"), "伪造 token 必须拒绝: {head}");

    // 过期 → 401。
    let short = issue_token(addr, &a, Some(1)).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let head = terminal_handshake(addr, &a, &short).await;
    assert!(head.contains("401"), "过期 token 必须拒绝: {head}");

    // 拒绝要留审计（事件时间线可回查稳定错误码）。
    let (status, body) = http(addr, "GET", "/api/v1/events?kind=agent", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    assert!(
        body.contains("token_wrong_session") || body.contains("token_expired"),
        "拒绝原因必须进 agent 事件: {body}"
    );

    for id in [a, b] {
        let _ = http(
            addr,
            "POST",
            &format!("/api/v1/host/sessions/{id}/actions/terminate"),
            Some(TOKEN),
            Some("{}"),
        )
        .await;
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn observer_cannot_write_and_control_can_be_transferred() {
    let dir = temp_dir("lease");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;
    let id = create_session(addr, "shell", &long_running(), "headless").await;

    let claim = |holder: &'static str| {
        let body = serde_json::json!({ "holder": holder }).to_string();
        let id = id.clone();
        async move {
            let (status, body) = http(
                addr,
                "POST",
                &format!("/api/v1/host/sessions/{id}/actions/claim"),
                Some(TOKEN),
                Some(&body),
            )
            .await;
            (status, body)
        }
    };
    let (status, body) = claim("device-a").await;
    assert_eq!(status, 200, "{body}");

    let input = |holder: &'static str| {
        let payload = serde_json::json!({
            "holder": holder,
            "data": match PtyFrame::data(b"x\n") {
                PtyFrame::Data { data, .. } => data,
                _ => unreachable!(),
            },
        })
        .to_string();
        let id = id.clone();
        async move {
            http(
                addr,
                "POST",
                &format!("/api/v1/host/sessions/{id}/input"),
                Some(TOKEN),
                Some(&payload),
            )
            .await
        }
    };

    let (status, body) = input("device-b").await;
    assert_eq!(status, 403, "观察者写终端必须 403: {body}");
    let (status, body) = input("device-a").await;
    assert_eq!(status, 200, "控制器写终端应成功: {body}");

    // device-b 请求控制权 → device-a 授予 → 权限对调。
    let (status, _) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/request-control"),
        Some(TOKEN),
        Some(&serde_json::json!({"holder": "device-b"}).to_string()),
    )
    .await;
    assert_eq!(status, 200);
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/grant-control"),
        Some(TOKEN),
        Some(&serde_json::json!({"holder": "device-a", "to": "device-b"}).to_string()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["lease"]["controller"],
        "device-b"
    );

    let (status, _) = input("device-a").await;
    assert_eq!(status, 403, "原控制器降级后不得再写");
    let (status, _) = input("device-b").await;
    assert_eq!(status, 200, "新控制器应可写");

    let _ = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/terminate"),
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    let _ = std::fs::remove_dir_all(dir);
}

/// 极简本地 HTTP 目标（供反代转发用）。
async fn spawn_target() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nproxy-ok!",
                    )
                    .await;
            });
        }
    });
    port
}

#[tokio::test]
async fn webproxy_lifecycle_and_forwarding() {
    let dir = temp_dir("webproxy");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;
    let target_port = spawn_target().await;

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/webproxies",
        Some(TOKEN),
        Some(&serde_json::json!({"target": format!("http://127.0.0.1:{target_port}"), "label": "dev"}).to_string()),
    )
    .await;
    assert_eq!(status, 200, "启动反代失败: {body}");
    let view: serde_json::Value = serde_json::from_str(&body).unwrap();
    let port = view["port"].as_u64().unwrap() as u16;
    let prefix = view["pathPrefix"].as_str().unwrap().to_string();
    let id = view["id"].as_str().unwrap().to_string();

    // 真实转发（能力前缀必填）。
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream
        .write_all(
            format!(
                "GET {prefix}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200"), "反代响应: {text}");
    assert!(text.contains("proxy-ok!"), "反代未返回目标内容: {text}");

    let (status, body) = http(addr, "GET", "/api/v1/host/webproxies", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    assert!(body.contains(&id), "列表应包含服务: {body}");

    let (status, _) = http(
        addr,
        "DELETE",
        &format!("/api/v1/host/webproxies/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, body) = http(addr, "GET", "/api/v1/host/webproxies", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    assert!(!body.contains(&id), "停止后应从列表移除: {body}");

    let _ = std::fs::remove_dir_all(dir);
}

/// C-1：Host 操作写入与智能体调用同一份带哈希链的审计，字段可追溯。
#[tokio::test]
async fn host_operations_write_chained_audit() {
    let dir = temp_dir("audit");
    let state = state_with_host(&dir);
    let log = Arc::new(AuditLog::new(dir.join("agent-audit.jsonl")));
    state.attach_audit_log(log.clone());
    // 同一份 AuditLog 注入桥接器：验证 GET /api/v1/agent/audit 的字段映射，
    // 而不是只读 JSONL 文件。NoTransport 保证本测试不发远端 RPC。
    state
        .mcp_bridge
        .set(Arc::new(McpBridge::new(
            "0011223344556677",
            "host-test",
            SandboxPolicy::default(),
            log.clone(),
            Arc::new(NoTransport),
        )))
        .ok()
        .expect("测试进程内桥接槽只设置一次");
    let addr = spawn_server(state).await;

    let id = create_session(addr, "shell", &long_running(), "headless").await;
    let token = issue_token(addr, &id, None).await;
    // C-6：只持 Session Token 接管该会话，审计也要能串起来。
    assert!(
        terminal_handshake_session_only(addr, &id, &token)
            .await
            .starts_with("HTTP/1.1 101"),
        "Session Token 单独应可接管终端"
    );
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/terminate"),
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200, "终止会话失败: {body}");

    let report = log.verify().expect("读取审计链");
    assert!(report.ok, "审计链必须完整: {report:?}");
    assert!(
        report.chained >= 4,
        "至少应记录建会话/签发/终端接管/终止: {report:?}"
    );
    let text = std::fs::read_to_string(dir.join("agent-audit.jsonl")).unwrap();
    let entries: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for tool in [
        "host.session.create",
        "host.session.token.issue",
        "host.session.terminal",
        "host.session.terminate",
    ] {
        let entry = entries
            .iter()
            .find(|entry| entry["toolName"] == tool)
            .unwrap_or_else(|| panic!("缺少审计 {tool}: {text}"));
        assert_eq!(entry["outcome"], "done", "{tool} 应记录 done");
        assert!(
            entry["principal"]["id"].as_str().is_some(),
            "{tool} 缺统一 principal: {entry}"
        );
        assert_eq!(entry["sessionId"], id.as_str(), "{tool} 缺会话关联");
        assert!(
            entry["callId"]
                .as_str()
                .is_some_and(|call| call.starts_with("host-")),
            "{tool} 缺调用链 ID: {entry}"
        );
        assert!(
            entry["durationMs"].as_u64().is_some(),
            "{tool} 缺耗时: {entry}"
        );
    }

    // 端到端核对桥接映射：前端 HostCallAuditCard 依赖这些 camelCase 字段。
    let (status, body) = http(addr, "GET", "/api/v1/agent/audit", Some(TOKEN), None).await;
    assert_eq!(status, 200, "读取审计失败: {body}");
    let payload: serde_json::Value = serde_json::from_str(&body).unwrap();
    let array = payload["entries"].as_array().expect("entries 应为数组");
    let created = array
        .iter()
        .find(|entry| entry["toolName"] == "host.session.create")
        .unwrap_or_else(|| panic!("接口未返回建会话审计: {body}"));
    assert_eq!(created["sessionId"], id.as_str());
    assert!(created["callId"]
        .as_str()
        .is_some_and(|call| call.starts_with("host-")));
    assert!(created["durationMs"].as_u64().is_some());
    assert_eq!(created["callerNodeId"], "local");

    let _ = std::fs::remove_dir_all(dir);
}

/// D-P1-02：REST 建会话支持 `stdinMode`，`close-stdin` 动作投递 EOF。
///
/// 一次性 Agent CLI（`opencode run --auto "..."`）在 stdin 是永不关闭的管道时
/// 会一直等输入；`stdinMode = null` 或显式 `close-stdin` 是两条解法。
#[tokio::test]
async fn session_stdin_mode_and_close_stdin_action() {
    let dir = temp_dir("stdin-mode");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    // stdinMode=null 的会话：子进程立刻读到 EOF 并退出。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body_with_stdin(
            "shell",
            &stdin_eof_command(),
            "headless",
            "null",
        )),
    )
    .await;
    assert_eq!(status, 200, "创建失败: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = json["id"].as_str().unwrap().to_string();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (status, body) = http(
            addr,
            "GET",
            &format!("/api/v1/host/sessions/{id}"),
            Some(TOKEN),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let state = serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string();
        if state == "exited" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "stdinMode=null 的会话应退出，实际状态 {state}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 默认（piped）的会话靠 close-stdin 动作拿 EOF。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body_with_stdin(
            "shell",
            &stdin_eof_command(),
            "headless",
            "piped",
        )),
    )
    .await;
    assert_eq!(status, 200, "创建失败: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = json["id"].as_str().unwrap().to_string();

    // 未持有控制权 → 拒绝。
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/close-stdin"),
        Some(TOKEN),
        Some(&serde_json::json!({"holder": "nobody"}).to_string()),
    )
    .await;
    assert_eq!(status, 403, "无控制权必须拒绝: {body}");

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/claim"),
        Some(TOKEN),
        Some(&serde_json::json!({"holder": "tester"}).to_string()),
    )
    .await;
    assert_eq!(status, 200, "抢占控制权失败: {body}");

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/close-stdin"),
        Some(TOKEN),
        Some(&serde_json::json!({"holder": "tester"}).to_string()),
    )
    .await;
    assert_eq!(status, 200, "close-stdin 失败: {body}");

    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (status, body) = http(
            addr,
            "GET",
            &format!("/api/v1/host/sessions/{id}"),
            Some(TOKEN),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let state = serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string();
        if state == "exited" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "close-stdin 后应退出，实际状态 {state}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = std::fs::remove_dir_all(dir);
}

/// 任务书 §5.1 / D-P2-02：`LEASE_BOUND` 失联后由远端 Host 独立执行
/// 停输入 → cancel → 宽限期 → 终止进程树，审计必须逐项区分。
#[cfg(windows)]
#[tokio::test]
async fn lease_bound_expiry_terminates_tree_with_split_audit() {
    let dir = temp_dir("lease-bound");
    let mut config = HostConfig::new("default", dir.clone());
    config.lease_ttl_ms = 300;
    config.cancel_grace_ms = 300;
    let state = state_with_host_config(&dir, config);
    let log = Arc::new(mobihop_agent::audit::AuditLog::new(
        dir.join("agent-audit.jsonl"),
    ));
    state.attach_audit_log(log.clone());
    state.start_lease_watchdog();
    assert!(state.lease_watchdog_started());
    let addr = spawn_server(state).await;

    let id = create_session(addr, "shell", &long_running(), "headless").await;
    let (status, body) = http(
        addr,
        "GET",
        &format!("/api/v1/host/sessions/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let pid = serde_json::from_str::<serde_json::Value>(&body).unwrap()["pid"]
        .as_u64()
        .expect("运行中会话应有 pid") as u32;
    assert!(pid_alive(pid), "会话进程应在运行: {pid}");

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/claim"),
        Some(TOKEN),
        Some(&serde_json::json!({ "holder": "ctrl-a" }).to_string()),
    )
    .await;
    assert_eq!(status, 200, "申请控制权失败: {body}");

    // 停止续租：TTL 到期后新的远程控制必须立即被拒，不能把「请求已发出」当成功。
    tokio::time::sleep(Duration::from_millis(450)).await;
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/input"),
        Some(TOKEN),
        Some(&serde_json::json!({ "holder": "ctrl-a", "data": "cGluZw==" }).to_string()),
    )
    .await;
    assert_ne!(status, 200, "租约过期后新输入必须被拒绝: {body}");

    wait_session_state(addr, &id, "expired", Duration::from_secs(20)).await;
    assert!(
        !pid_alive(pid),
        "宽限期后受控进程树必须终止（pid {pid} 仍存活）"
    );

    let entries = audit_tool_names(&dir);
    assert_audit_order(
        &entries,
        &["host.session.create", "host.session.claim"],
        "host.session.lease_expired",
    );
    assert_audit_order(
        &entries,
        &["host.session.lease_expired"],
        "host.session.suspended",
    );
    assert_audit_order(
        &entries,
        &["host.session.suspended"],
        "host.session.cancel_requested",
    );
    // 管道会话没有取消通道：必须如实记录 cancel_failed，而不是 cancel_acknowledged。
    assert_audit_order(
        &entries,
        &["host.session.cancel_requested"],
        "host.session.cancel_failed",
    );
    // 请求已发送 ≠ 进程已退出：最终必须有 process_terminated 单独一行。
    assert_audit_order(
        &entries,
        &["host.session.cancel_failed"],
        "host.session.process_terminated",
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| *entry == "host.session.cancel_requested")
            .count(),
        1,
        "取消请求只应记录一次: {entries:?}"
    );
    let report = log.verify().expect("读取审计链");
    assert!(report.ok, "审计链必须完整: {report:?}");

    let _ = std::fs::remove_dir_all(dir);
}

/// 任务书 §5.1：`SAFE_DETACHED` 失联后保留进程、禁止新远程控制，
/// 等待重新接管；未接管则达到最大运行时长后终止。
#[cfg(windows)]
#[tokio::test]
async fn safe_detached_survives_lease_expiry_until_max_runtime() {
    let dir = temp_dir("safe-detached");
    let mut config = HostConfig::new("default", dir.clone());
    config.lease_ttl_ms = 250;
    config.cancel_grace_ms = 250;
    let state = state_with_host_config(&dir, config);
    let log = Arc::new(mobihop_agent::audit::AuditLog::new(
        dir.join("agent-audit.jsonl"),
    ));
    state.attach_audit_log(log.clone());
    state.start_lease_watchdog();
    let addr = spawn_server(state).await;

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body_with_policy(
            "shell",
            &long_running(),
            "headless",
            "SAFE_DETACHED",
            Some(3_000),
        )),
    )
    .await;
    assert_eq!(status, 200, "创建 SAFE_DETACHED 会话失败: {body}");
    let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = http(
        addr,
        "GET",
        &format!("/api/v1/host/sessions/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let pid = serde_json::from_str::<serde_json::Value>(&body).unwrap()["pid"]
        .as_u64()
        .expect("运行中会话应有 pid") as u32;
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/claim"),
        Some(TOKEN),
        Some(&serde_json::json!({ "holder": "ctrl-a" }).to_string()),
    )
    .await;
    assert_eq!(status, 200, "申请控制权失败: {body}");

    // 租约过期：只挂起、保留进程，**不**发 cancel。
    wait_session_state(addr, &id, "suspended", Duration::from_secs(5)).await;
    assert!(pid_alive(pid), "SAFE_DETACHED 失联后进程必须保留: {pid}");
    let entries = audit_tool_names(&dir);
    assert!(
        !entries
            .iter()
            .any(|entry| entry == "host.session.cancel_requested"),
        "SAFE_DETACHED 在租约过期阶段不应发 cancel: {entries:?}"
    );

    // 重新接管 → 恢复运行。
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/actions/claim"),
        Some(TOKEN),
        Some(&serde_json::json!({ "holder": "ctrl-b" }).to_string()),
    )
    .await;
    assert_eq!(status, 200, "重新接管失败: {body}");
    let view = wait_session_state(addr, &id, "running", Duration::from_secs(5)).await;
    assert_eq!(view["state"].as_str(), Some("running"));
    assert!(pid_alive(pid), "重新接管后进程应仍在: {pid}");

    // 再次失联且不接管：到达 maxRuntimeMs 后必须终止。
    wait_session_state(addr, &id, "expired", Duration::from_secs(20)).await;
    assert!(!pid_alive(pid), "达到最大运行时长后进程树必须终止: {pid}");
    let entries = audit_tool_names(&dir);
    assert_audit_order(
        &entries,
        &["host.session.lease_expired", "host.session.resumed"],
        "host.session.max_runtime_exceeded",
    );
    assert_audit_order(
        &entries,
        &["host.session.max_runtime_exceeded"],
        "host.session.cancel_requested",
    );
    assert_audit_order(
        &entries,
        &["host.session.cancel_requested"],
        "host.session.process_terminated",
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| *entry == "host.session.cancel_requested")
            .count(),
        1,
        "只有最大运行时长路径应发 cancel: {entries:?}"
    );
    let report = log.verify().expect("读取审计链");
    assert!(report.ok, "审计链必须完整: {report:?}");

    let _ = std::fs::remove_dir_all(dir);
}

/// D-P2-02 真机实测回归：控制权在宽限期内被**持续续租**（在线 Agent 心跳），
/// 最大运行时长仍必须是硬上限，不允许「挂起 → cancel → 宽限期内 resume」无限循环。
#[cfg(windows)]
#[tokio::test]
async fn safe_detached_max_runtime_terminates_even_with_live_controller() {
    let dir = temp_dir("safe-detached-cap");
    let mut config = HostConfig::new("default", dir.clone());
    config.lease_ttl_ms = 250;
    config.cancel_grace_ms = 250;
    let state = state_with_host_config(&dir, config);
    let log = Arc::new(mobihop_agent::audit::AuditLog::new(
        dir.join("agent-audit.jsonl"),
    ));
    state.attach_audit_log(log.clone());
    state.start_lease_watchdog();
    let addr = spawn_server(state).await;

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body_with_policy(
            "shell",
            &long_running(),
            "headless",
            "SAFE_DETACHED",
            // 留出并行测试负载下的 shell 启动时间；轮询上限仍远小于 20s 截止。
            Some(5_000),
        )),
    )
    .await;
    assert_eq!(status, 200, "创建 SAFE_DETACHED 会话失败: {body}");
    let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = http(
        addr,
        "GET",
        &format!("/api/v1/host/sessions/{id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let pid = serde_json::from_str::<serde_json::Value>(&body).unwrap()["pid"]
        .as_u64()
        .expect("运行中会话应有 pid") as u32;

    // 在线控制器心跳续租：每 100 ms claim 一次，租约始终有效。
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut saw_running = false;
    loop {
        let _claim = http(
            addr,
            "POST",
            &format!("/api/v1/host/sessions/{id}/actions/claim"),
            Some(TOKEN),
            Some(&serde_json::json!({ "holder": "ctrl-live" }).to_string()),
        )
        .await;
        let (status, body) = http(
            addr,
            "GET",
            &format!("/api/v1/host/sessions/{id}"),
            Some(TOKEN),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let state = serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string();
        if state == "running" {
            saw_running = true;
        }
        if state == "expired" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "最大运行时长必须终止会话（在线控制权不能无限续命），实际状态 {state}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(saw_running, "心跳续租期间会话应能恢复 running");
    assert!(!pid_alive(pid), "达到最大运行时长后进程树必须终止: {pid}");

    let entries = audit_tool_names(&dir);
    assert_audit_order(
        &entries,
        &["host.session.max_runtime_exceeded"],
        "host.session.cancel_requested",
    );
    assert_audit_order(
        &entries,
        &["host.session.cancel_requested"],
        "host.session.process_terminated",
    );
    let report = log.verify().expect("读取审计链");
    assert!(report.ok, "审计链必须完整: {report:?}");

    let _ = std::fs::remove_dir_all(dir);
}

/// E-5 补：未启用策略时，控制台可以**创建首份策略**（只写盘 + 明确要求重启），
/// 绝不出现"控制台有策略、远端调用却不设闸门"的假安全感。
#[tokio::test]
async fn first_authorization_policy_can_be_created_and_requires_restart() {
    let dir = temp_dir("policy-create");
    let state = state_with_host(&dir);
    let policy_path = dir.join("agent-policy.json");
    state.attach_agent_policy_path(policy_path.clone());
    let addr = spawn_server(state).await;

    // GET：未启用 ⇒ 200 + 起始策略 + creatable/restartRequired（如实，不 503）。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/agent/authorization-policy",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let view: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(view["enabled"], false, "{body}");
    assert_eq!(view["creatable"], true, "{body}");
    assert_eq!(view["restartRequired"], true, "{body}");
    assert_eq!(view["policy"]["default_action"], "deny", "{body}");
    assert!(
        view["policy"]["rules"].as_array().unwrap().is_empty(),
        "{body}"
    );

    // PUT：camelCase 也接受（外部调用者只看得到控制 API 的 camelCase 约定）。
    let policy = serde_json::json!({
        "policy": {
            "name": "first-policy",
            "version": 1,
            "defaultAction": "deny",
            "requireDualSignature": false,
            "allowAdminWithoutApproval": false,
            "rules": [{
                "id": "read-allowed",
                "callerAgent": null,
                "callerDevice": null,
                "target": "*",
                "action": "read",
                "effect": "allow",
                "requiresApproval": false,
                "requiredTags": [],
                "priority": 10
            }]
        },
        "confirm": true
    })
    .to_string();
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/agent/authorization-policy",
        Some(TOKEN),
        Some(&policy),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let saved: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(saved["created"], true, "{body}");
    assert_eq!(saved["restartRequired"], true, "{body}");
    // 落盘必须是 snake_case（磁盘格式不变）。
    let on_disk = std::fs::read_to_string(&policy_path).unwrap();
    assert!(on_disk.contains("\"default_action\""), "{on_disk}");
    assert!(on_disk.contains("\"requires_approval\""), "{on_disk}");
    assert!(!on_disk.contains("defaultAction"), "{on_disk}");

    // 未确认 ⇒ 400（不写盘）。
    let unconfirmed = policy.replace("\"confirm\":true", "\"confirm\":false");
    let (status, _body) = http(
        addr,
        "PUT",
        "/api/v1/agent/authorization-policy",
        Some(TOKEN),
        Some(&unconfirmed),
    )
    .await;
    assert_eq!(status, 400);

    // 非法策略 ⇒ 400（不写盘）。
    let invalid = serde_json::json!({
        "policy": {
            "name": "",
            "version": 1,
            "default_action": "deny",
            "rules": [],
            "require_dual_signature": false,
            "allow_admin_without_approval": false
        },
        "confirm": true
    })
    .to_string();
    let (status, _body) = http(
        addr,
        "PUT",
        "/api/v1/agent/authorization-policy",
        Some(TOKEN),
        Some(&invalid),
    )
    .await;
    assert_eq!(status, 400);

    let _ = std::fs::remove_dir_all(dir);
}

/// E-5 补：策略**已启用**时 PUT 仍是热加载（`created=false / restartRequired=false`）。
#[tokio::test]
async fn existing_policy_update_is_hot_loaded() {
    let dir = temp_dir("policy-hot");
    let state = state_with_host(&dir);
    let control = Arc::new(HotControl::default());
    state.attach_approvals(control.clone());
    let addr = spawn_server(state).await;

    let body = serde_json::json!({
        "policy": {
            "name": "hot",
            "version": 2,
            "default_action": "deny",
            "rules": [{
                "id": "r1",
                "caller_agent": null,
                "caller_device": null,
                "target": "*",
                "action": "read",
                "effect": "allow",
                "requires_approval": false,
                "required_tags": [],
                "priority": 0
            }],
            "require_dual_signature": false,
            "allow_admin_without_approval": false
        },
        "confirm": true
    })
    .to_string();
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/agent/authorization-policy",
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let saved: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(saved["created"], false, "{body}");
    assert_eq!(saved["restartRequired"], false, "{body}");
    // 热替换确实生效（控制后端里的策略已是新版本）。
    let hot =
        mhop_rpc::approvals::ApprovalControl::policy(control.as_ref()).expect("热更新后必须有策略");
    assert_eq!(hot.version, 2);
    assert_eq!(hot.rules.len(), 1);

    let _ = std::fs::remove_dir_all(dir);
}

/// 模拟「策略已启用」的控制后端：`update_policy` 直接热替换（与节点实现同语义）。
#[derive(Default)]
struct HotControl {
    policy: std::sync::Mutex<Option<mobihop_agent::authorization::AuthorizationPolicy>>,
}

#[async_trait::async_trait]
impl mhop_rpc::approvals::ApprovalControl for HotControl {
    fn approvals(&self, _limit: usize) -> mhop_rpc::approvals::ApprovalList {
        mhop_rpc::approvals::ApprovalList {
            pending: 0,
            total: 0,
            approvals: Vec::new(),
            leases: Vec::new(),
            policy_active: true,
            note: "test".into(),
        }
    }

    fn decide(
        &self,
        _id: &str,
        _approve: bool,
        _by: &str,
    ) -> Result<mhop_rpc::approvals::ApprovalView, mhop_rpc::approvals::ApprovalError> {
        Err(mhop_rpc::approvals::ApprovalError::NotFound("test".into()))
    }

    fn policy(&self) -> Option<mobihop_agent::authorization::AuthorizationPolicy> {
        self.policy.lock().unwrap().clone()
    }

    fn update_policy(
        &self,
        policy: mobihop_agent::authorization::AuthorizationPolicy,
    ) -> Result<mobihop_agent::authorization::AuthorizationPolicy, mhop_rpc::approvals::ApprovalError>
    {
        *self.policy.lock().unwrap() = Some(policy.clone());
        Ok(policy)
    }
}

/// G-5：MCP 客户端面板（只读）。
#[tokio::test]
async fn mcp_clients_endpoint_is_empty_without_a_bridge() {
    // 没有桥接器 ⇒ 客户端列表如实为空（不伪造）。
    let dir = temp_dir("mcp-clients");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "GET", "/api/v1/agent/mcp/clients", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["clients"].as_array().unwrap().len(), 0, "{body}");
    assert!(value["note"].as_str().unwrap().contains("只读"), "{body}");

    let _ = std::fs::remove_dir_all(dir);
}

/// F-1 / F-2 / F-6 / F-4：智能体协同排障端点（只读）。
#[tokio::test]
async fn agent_ops_endpoints_are_read_only_and_honest() {
    let dir = temp_dir("agent-ops");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    // F-1：未注入体检后端 ⇒ 503（不伪造"一切正常"）。
    let (status, body) = http(addr, "GET", "/api/v1/agent/health", Some(TOKEN), None).await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("未接入"), "{body}");

    // F-6：没有桥接器 / 调度器 ⇒ 统计如实为空，不伪造数据。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/agent/stats?window=24h",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let stats: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stats["totals"]["calls"], 0, "{body}");
    assert_eq!(stats["matched"], 0, "{body}");
    assert_eq!(stats["truncated"], false, "{body}");

    // 非法窗口必须被拒（不静默回退到默认窗口）。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/agent/stats?window=30d",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // F-4：没有记录 ⇒ 空时间线；给了 remote 但没有调度后端 ⇒ 如实带 remoteError。
    let (status, body) = http(addr, "GET", "/api/v1/agent/calls/mh-1", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let timeline: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(timeline["steps"].as_array().unwrap().len(), 0, "{body}");
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/agent/calls/mh-1?remote=node-a",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let timeline: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(timeline["remoteIncluded"], false, "{body}");
    assert!(
        timeline["remoteError"].as_str().unwrap().contains("未接入"),
        "{body}"
    );

    // F-2：未启用策略 ⇒ 如实说明按白名单口径，不伪造规则命中。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/agent/authorization-policy/simulate",
        Some(TOKEN),
        Some(
            &serde_json::json!({
                "callerDevice": "aabbccddeeff0011",
                "target": "node-a__fs_read",
                "action": "read"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let sim: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sim["policyActive"], false, "{body}");
    assert!(sim["matchedRule"].is_null(), "{body}");

    // 非法 NodeId 必须被拒（400），不静默按 0 处理。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/agent/authorization-policy/simulate",
        Some(TOKEN),
        Some(
            &serde_json::json!({
                "callerDevice": "nope",
                "target": "node-a__fs_read",
                "action": "read"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let _ = std::fs::remove_dir_all(dir);
}

/// F-2：启用策略后模拟必须走与运行时同一套匹配（命中规则 + 候选数如实返回）。
#[tokio::test]
async fn agent_policy_simulate_reports_matched_rule_when_policy_active() {
    let dir = temp_dir("agent-sim");
    let state = state_with_host(&dir);
    state.attach_approvals(Arc::new(PolicyGate));
    let addr = spawn_server(state).await;

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/agent/authorization-policy/simulate",
        Some(TOKEN),
        Some(
            &serde_json::json!({
                "callerDevice": "aabbccddeeff0011",
                "callerAgent": "codex-home",
                "target": "node-a__fs_write",
                "action": "write"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let sim: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sim["policyActive"], true, "{body}");
    assert_eq!(sim["decision"], "require-approval", "{body}");
    assert_eq!(sim["matchedRule"]["id"], "write-needs-approval", "{body}");
    assert_eq!(sim["comparedRules"], 1, "{body}");

    let _ = std::fs::remove_dir_all(dir);
}

/// 带一条「写操作需审批」规则的策略后端（模拟器测试用）。
struct PolicyGate;

#[async_trait::async_trait]
impl mhop_rpc::approvals::ApprovalControl for PolicyGate {
    fn approvals(&self, _limit: usize) -> mhop_rpc::approvals::ApprovalList {
        mhop_rpc::approvals::ApprovalList {
            pending: 0,
            total: 0,
            approvals: Vec::new(),
            leases: Vec::new(),
            policy_active: true,
            note: "test".into(),
        }
    }

    fn decide(
        &self,
        _id: &str,
        _approve: bool,
        _by: &str,
    ) -> Result<mhop_rpc::approvals::ApprovalView, mhop_rpc::approvals::ApprovalError> {
        Err(mhop_rpc::approvals::ApprovalError::NotFound("test".into()))
    }

    fn policy(&self) -> Option<mobihop_agent::authorization::AuthorizationPolicy> {
        Some(mobihop_agent::authorization::AuthorizationPolicy {
            name: "sim-test".into(),
            version: 1,
            default_action: mobihop_agent::authorization::DefaultAction::Deny,
            rules: vec![mobihop_agent::authorization::PolicyRule {
                id: "write-needs-approval".into(),
                caller_agent: None,
                caller_device: None,
                target: "*".into(),
                action: mobihop_agent::authorization::AuthAction::Write,
                effect: mobihop_agent::authorization::Effect::Allow,
                requires_approval: true,
                required_tags: vec![],
                priority: 0,
            }],
            require_dual_signature: false,
            allow_admin_without_approval: false,
        })
    }
}

/// C-7（决策 D2）：配置了授权策略后，REST 建会话 / 开反代必须走审批闸门（与插件桥同口径）。
struct PendingGate;

#[async_trait::async_trait]
impl mhop_rpc::approvals::ApprovalControl for PendingGate {
    fn approvals(&self, _limit: usize) -> mhop_rpc::approvals::ApprovalList {
        mhop_rpc::approvals::ApprovalList {
            pending: 1,
            total: 0,
            approvals: Vec::new(),
            leases: Vec::new(),
            policy_active: true,
            note: "test".into(),
        }
    }

    fn decide(
        &self,
        _id: &str,
        _approve: bool,
        _by: &str,
    ) -> Result<mhop_rpc::approvals::ApprovalView, mhop_rpc::approvals::ApprovalError> {
        Err(mhop_rpc::approvals::ApprovalError::NotFound("test".into()))
    }

    fn policy(&self) -> Option<mobihop_agent::authorization::AuthorizationPolicy> {
        Some(mobihop_agent::authorization::AuthorizationPolicy::default())
    }

    fn authorize_gated(
        &self,
        operation: &str,
        _detail: &str,
    ) -> Result<(), mhop_rpc::approvals::ApprovalError> {
        Err(mhop_rpc::approvals::ApprovalError::Conflict(format!(
            "需要人工审批：appr-test（{operation}）"
        )))
    }
}

#[tokio::test]
async fn rest_session_create_is_gated_when_policy_is_active() {
    let dir = temp_dir("gate-create");
    let state = state_with_host(&dir);
    state.attach_approvals(Arc::new(PendingGate));
    let addr = spawn_server(state).await;

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body(
            "shell",
            &["cmd", "/C", "echo", "hi"],
            "headless",
        )),
    )
    .await;
    assert_eq!(status, 403, "挂起审批时必须拒绝执行: {body}");
    assert!(body.contains("需要人工审批"), "{body}");

    // 会话不得被创建（闸门在启动进程之前）。
    let (status, list) = http(addr, "GET", "/api/v1/host/sessions", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{list}");
    assert!(list.contains("\"sessions\":[]"), "{list}");

    let _ = std::fs::remove_dir_all(dir);
}

/// A1：`GET /api/v1/host/providers` 返回厂商目录与允许的 cwd 根目录；
/// `probe=true` 时才跑安装探测（并发、各 5s 超时）。
#[tokio::test]
async fn provider_directory_lists_catalog_and_workspace_roots() {
    let dir = temp_dir("providers");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    let (status, body) = http(addr, "GET", "/api/v1/host/providers", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let providers = value["providers"].as_array().expect("必须返回 providers");
    assert!(!providers.is_empty(), "{body}");
    // 能力位如实：Pi 无原生 Web UI、ACP 需要调用方给 argv。
    let pi = providers
        .iter()
        .find(|p| p["id"] == "pi")
        .expect("目录应含 pi");
    assert_eq!(pi["capabilities"]["nativeWebUi"], false, "{body}");
    let acp = providers
        .iter()
        .find(|p| p["id"] == "acp")
        .expect("目录应含 acp");
    assert_eq!(acp["requiresExplicitArgv"], true, "{body}");
    assert!(value["workspaceRoots"].is_array(), "{body}");
    // 不带 probe ⇒ 不跑探测（不返回 installations）。
    assert!(value.get("installations").is_none(), "{body}");

    // 带 probe ⇒ 至少给 shell 一条如实结果（装了 / 没装都要有原因）。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/host/providers?probe=true",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let installations = value["installations"]
        .as_array()
        .expect("probe 必须返回结果");
    for item in installations {
        if item["installed"] == false {
            assert!(
                item["error"]
                    .as_str()
                    .map(|e| !e.is_empty())
                    .unwrap_or(false),
                "未安装必须给原因: {item}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn rest_webproxy_start_is_gated_when_policy_is_active() {
    let dir = temp_dir("gate-proxy");
    let state = state_with_host(&dir);
    state.attach_approvals(Arc::new(PendingGate));
    let addr = spawn_server(state).await;

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/webproxies",
        Some(TOKEN),
        Some(&serde_json::json!({ "target": "http://127.0.0.1:9/" }).to_string()),
    )
    .await;
    assert_eq!(status, 403, "挂起审批时必须拒绝开反代: {body}");
    assert!(body.contains("host.webproxy.start"), "{body}");

    let (_, list) = http(addr, "GET", "/api/v1/host/webproxies", Some(TOKEN), None).await;
    assert!(list.contains("\"proxies\":[]"), "{list}");

    let _ = std::fs::remove_dir_all(dir);
}

/// E-3：非 ACP 会话调用 prompt 必须如实拒绝（不退化成往终端塞字节）。
#[tokio::test]
async fn prompt_on_non_acp_session_is_rejected() {
    let dir = temp_dir("acp-non-acp");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body(
            "shell",
            &["cmd", "/C", "echo", "hi"],
            "headless",
        )),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/prompt"),
        Some(TOKEN),
        Some(&serde_json::json!({ "text": "hello" }).to_string()),
    )
    .await;
    assert_eq!(status, 409, "非 ACP 会话必须拒绝: {body}");
    assert!(body.contains("provider=acp"), "{body}");
    let _ = std::fs::remove_dir_all(dir);
}

/// E-3：`provider = "acp"` 的会话走真实 ACP 握手 + prompt（假 Agent 用脚本应答）。
#[cfg(windows)]
#[tokio::test]
async fn acp_session_handshakes_and_prompts() {
    let dir = temp_dir("acp-prompt");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    // 假 ACP Agent：从 stdin 读 JSON-RPC 行，按方法回响应。
    let script = r#"$ErrorActionPreference='SilentlyContinue'
while (($line = [Console]::In.ReadLine()) -ne $null) {
  $req = $line | ConvertFrom-Json
  switch ($req.method) {
    'initialize' { '{"jsonrpc":"2.0","id":' + $req.id + ',"result":{"protocolVersion":1,"agentCapabilities":{}}}' }
    'session/new' { '{"jsonrpc":"2.0","id":' + $req.id + ',"result":{"sessionId":"acp-s1"}}' }
    'session/prompt' {
      '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"content":{"text":"hi-from-agent"}}}}'
      '{"jsonrpc":"2.0","id":' + $req.id + ',"result":{"stopReason":"end_turn"}}'
    }
    default { '{"jsonrpc":"2.0","id":' + $req.id + ',"result":{}}' }
  }
}"#;
    let script_path = dir.join("fake-acp.ps1");
    std::fs::write(&script_path, script).unwrap();
    let argv = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        script_path.to_str().unwrap(),
    ];
    let body = serde_json::json!({
        "provider": "acp",
        "interaction": "headless",
        "argv": argv,
        "stdinMode": "piped",
        "cwd": dir.to_string_lossy(),
    })
    .to_string();
    let (status, created) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    let id = serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, reply) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/prompt"),
        Some(TOKEN),
        Some(&serde_json::json!({ "text": "ping" }).to_string()),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["acpSessionId"], "acp-s1");
    assert_eq!(value["stopReason"], "end_turn");
    assert!(
        value["transcript"]
            .as_array()
            .map(|items| items.iter().any(|item| item == "hi-from-agent"))
            .unwrap_or(false),
        "{reply}"
    );

    let _ = std::fs::remove_dir_all(dir);
}

/// E-3（Unix）：同上，用 POSIX shell 假 Agent。
#[cfg(not(windows))]
#[tokio::test]
async fn acp_session_handshakes_and_prompts() {
    let dir = temp_dir("acp-prompt");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;
    let script = r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{}}}\n' "$id" ;;
    *'"method":"session/new"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"acp-s1"}}\n' "$id" ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"content":{"text":"hi-from-agent"}}}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id" ;;
    *) printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id" ;;
  esac
done
"#;
    let script_path = dir.join("fake-acp.sh");
    std::fs::write(&script_path, script).unwrap();
    let body = serde_json::json!({
        "provider": "acp",
        "interaction": "headless",
        "argv": ["sh", script_path.to_str().unwrap()],
        "stdinMode": "piped",
        "cwd": dir.to_string_lossy(),
    })
    .to_string();
    let (status, created) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    let id = serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, reply) = http(
        addr,
        "POST",
        &format!("/api/v1/host/sessions/{id}/prompt"),
        Some(TOKEN),
        Some(&serde_json::json!({ "text": "ping" }).to_string()),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["acpSessionId"], "acp-s1");
    assert_eq!(value["stopReason"], "end_turn");
    let _ = std::fs::remove_dir_all(dir);
}

/// 未注入审批运行时（= 节点没有 `agent-policy.json`）时不得设闸门，保持既有行为。
#[tokio::test]
async fn rest_session_create_is_not_gated_without_policy() {
    let dir = temp_dir("gate-none");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body(
            "shell",
            &["cmd", "/C", "echo", "hi"],
            "headless",
        )),
    )
    .await;
    assert_eq!(status, 200, "未配置授权策略时不应被闸门拦住: {body}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Phase R-1：`/api/v1/host/harnesses` 目录、扫描、自定义增删改与自定义 Harness 建会话。
#[tokio::test]
async fn harness_directory_crud_scan_and_custom_session_launch() {
    let dir = temp_dir("harnesses");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    // 未鉴权必须 401。
    let (status, _) = http(addr, "GET", "/api/v1/host/harnesses", None, None).await;
    assert_eq!(status, 401);

    // 列出内置目录：含第一轮 8 款主流 + acp + shell，且默认全为 local_only。
    let (status, body) = http(addr, "GET", "/api/v1/host/harnesses", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let harnesses = v["harnesses"].as_array().expect("harnesses 数组");
    for id in [
        "opencode",
        "deepseek-harness",
        "claude-code",
        "codex",
        "gemini-cli",
        "pi",
        "qwen-code",
        "cursor-agent",
        "acp",
        "shell",
    ] {
        let item = harnesses
            .iter()
            .find(|h| h["id"] == id)
            .unwrap_or_else(|| panic!("应包含内置 Harness {id}: {body}"));
        assert_eq!(item["shareScope"], "local_only", "默认零信任不共享: {id}");
    }

    // 启一个本地回环端口，登记为外部 WebUI 并验证扫描能发现其监听端口。
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = listener.local_addr().unwrap().port();
    let ext_body = serde_json::json!({
        "id": "ext-dsh-live",
        "kind": "external_web",
        "label": "运行中的 DSH",
        "shareScope": "mesh_shared",
        "externalWeb": {
            "url": format!("http://127.0.0.1:{web_port}"),
            "accessMode": "tunnel",
            "launchPath": "/"
        }
    })
    .to_string();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/harnesses",
        Some(TOKEN),
        Some(&ext_body),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // 触发扫描：外部 WebUI 端口应被探测到。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/harnesses/scan",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let scanned: serde_json::Value = serde_json::from_str(&body).unwrap();
    let ext = scanned["harnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == "ext-dsh-live")
        .expect("应返回已登记的外部 WebUI");
    assert_eq!(ext["scan"]["installed"], true, "{ext}");
    assert!(
        ext["scan"]["detectedWebPorts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_u64() == Some(web_port as u64)),
        "应探测到监听端口 {web_port}: {ext}"
    );
    drop(listener);

    // 修改内置 opencode 共享范围；内置项拒绝删除。
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/host/harnesses/opencode",
        Some(TOKEN),
        Some(&serde_json::json!({ "shareScope": "mesh_shared" }).to_string()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["shareScope"],
        "mesh_shared"
    );
    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/host/harnesses/opencode",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 400, "内置 Harness 不得删除");

    // 创建自定义 CLI Harness 并用其直接创建 Host 会话。
    let custom_argv: Vec<&str> = if cfg!(windows) {
        vec!["cmd", "/C", "echo", "custom-ok"]
    } else {
        vec!["/bin/sh", "-c", "echo custom-ok"]
    };
    let custom_body = serde_json::json!({
        "id": "custom-echo",
        "kind": "custom_cli",
        "label": "Custom Echo",
        "tuiArgv": custom_argv,
        "shareScope": "local_only"
    })
    .to_string();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/harnesses",
        Some(TOKEN),
        Some(&custom_body),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body("custom-echo", &custom_argv, "headless")),
    )
    .await;
    assert_eq!(status, 200, "已启用的自定义 Harness 应允许建会话: {body}");

    // 删除自定义项后 GET 404。
    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/host/harnesses/custom-echo",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = http(
        addr,
        "GET",
        "/api/v1/host/harnesses/custom-echo",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404);

    let _ = std::fs::remove_dir_all(dir);
}

/// Phase R-1：MCP 客户端发现与注入扩容（OpenCode / Codex TOML / Gemini / Qwen）且优先采用 Host 家目录。
#[tokio::test]
async fn mcp_clients_expanded_discovery_snippet_and_inject_use_host_home() {
    let dir = temp_dir("mcp-r1");
    let fake_home = dir.join("user-home");
    std::fs::create_dir_all(fake_home.join(".config").join("opencode")).unwrap();
    std::fs::create_dir_all(fake_home.join(".codex")).unwrap();
    std::fs::create_dir_all(fake_home.join(".gemini")).unwrap();
    std::fs::create_dir_all(fake_home.join(".qwen")).unwrap();

    std::fs::write(
        fake_home
            .join(".config")
            .join("opencode")
            .join("opencode.json"),
        r#"{"theme":"dark"}"#,
    )
    .unwrap();
    std::fs::write(
        fake_home.join(".codex").join("config.toml"),
        "# keep comment\nmodel = \"o3\"\n",
    )
    .unwrap();
    std::fs::write(fake_home.join(".gemini").join("settings.json"), r#"{}"#).unwrap();
    std::fs::write(fake_home.join(".qwen").join("settings.json"), r#"{}"#).unwrap();

    let cfg = HostConfig::new("default", &dir)
        .with_session_env("HOME", fake_home.display().to_string())
        .with_session_env("USERPROFILE", fake_home.display().to_string());
    let state = state_with_host_config(&dir, cfg);
    let addr = spawn_server(state).await;

    // 1) API 片段生成在测试宿主（无 system config_path 且 exe 非 mobihop CLI）失败关闭返回 409；
    //    片段渲染器本身对 Codex 返回 TOML、OpenCode 返回 mcp.mobihop JSON。
    let args = vec![
        "mcp-bridge".to_string(),
        "--config".to_string(),
        "C:/mock/node.toml".to_string(),
    ];
    for client in ["codex", "opencode"] {
        let (status, _) = http(
            addr,
            "GET",
            &format!("/api/v1/agent/mcp-config?client={client}"),
            Some(TOKEN),
            None,
        )
        .await;
        assert_eq!(status, 409, "不满足桥命令条件时 API 失败关闭: {client}");
    }
    let (codex_cfg, _) =
        mhop_rpc::mcp_clients::render_snippet("codex", "C:/mock/mobihop.exe", &args).unwrap();
    assert!(codex_cfg.contains("[mcp_servers.mobihop]"), "{codex_cfg}");
    let (oc_cfg, _) =
        mhop_rpc::mcp_clients::render_snippet("opencode", "C:/mock/mobihop.exe", &args).unwrap();
    assert!(oc_cfg.contains("\"type\": \"local\""), "{oc_cfg}");

    // 2) 发现接口应使用 Host 注入的 fake_home，识别到 4 个已存在配置文件。
    let (status, body) = http(addr, "GET", "/api/v1/agent/mcp-clients", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["home"], fake_home.display().to_string());
    let clients = v["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 8);
    for id in ["opencode", "codex", "gemini-cli", "qwen-code"] {
        let item = clients.iter().find(|c| c["id"] == id).unwrap();
        assert_eq!(item["exists"], true, "{item}");
        assert_eq!(item["configured"], false, "{item}");
    }

    // 3) HTTP 注入在不满足桥命令条件时失败关闭（409），且绝不落盘改写用户配置。
    for id in ["opencode", "codex", "gemini-cli", "qwen-code"] {
        let (status, _) = http(
            addr,
            "POST",
            &format!("/api/v1/agent/mcp-clients/{id}/inject"),
            Some(TOKEN),
            Some(r#"{"confirm":true}"#),
        )
        .await;
        assert_eq!(status, 409, "不满足条件时注入应 409: {id}");
    }
    // 底层注入器在合法桥命令下完成写入：验证格式、备份、原注释保留与重新发现 configured=true。
    let entry = serde_json::json!({
        "command": "C:/mock/mobihop.exe",
        "args": ["mcp-bridge", "--config", "C:/mock/node.toml"],
    });
    for id in ["opencode", "codex", "gemini-cli", "qwen-code"] {
        let outcome = mhop_rpc::mcp_clients::inject(&fake_home, id, &entry)
            .unwrap_or_else(|e| panic!("inject {id}: {e}"));
        let res = serde_json::to_value(&outcome).unwrap();
        assert_eq!(res["outcome"], "created", "{res}");
        assert!(res["backup"].as_str().is_some(), "{res}");
    }

    // 验证 Codex 注释未丢失且重新发现均标记 configured=true。
    let codex_toml = std::fs::read_to_string(fake_home.join(".codex").join("config.toml")).unwrap();
    assert!(codex_toml.contains("# keep comment"), "{codex_toml}");
    assert!(codex_toml.contains("[mcp_servers.mobihop]"), "{codex_toml}");

    let (status, body) = http(addr, "GET", "/api/v1/agent/mcp-clients", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    for id in ["opencode", "codex", "gemini-cli", "qwen-code"] {
        let item = v["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap();
        assert_eq!(item["configured"], true, "{item}");
    }

    let _ = std::fs::remove_dir_all(dir);
}

/// Phase R-2（ADR-0025 D4）：交互式 TUI 会话默认断线保活（safe_detached + 12h 上限），
/// 非交互（headless）仍维持 lease_bound。
#[tokio::test]
async fn interactive_tui_defaults_to_safe_detached_keep_alive() {
    let dir = temp_dir("tui-keepalive");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    let cmd: Vec<&str> = if cfg!(windows) {
        vec!["cmd", "/C", "echo", "tui-ok"]
    } else {
        vec!["/bin/sh", "-c", "echo tui-ok"]
    };
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body("shell", &cmd, "interactive")),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["disconnectPolicy"], "safe_detached", "{v}");
    assert_eq!(
        v["maxRuntimeMs"].as_u64(),
        Some(mobihop_host::DEFAULT_TUI_MAX_RUNTIME_MS),
        "{v}"
    );

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/sessions",
        Some(TOKEN),
        Some(&session_body("shell", &cmd, "headless")),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["disconnectPolicy"], "lease_bound", "{v}");

    let _ = std::fs::remove_dir_all(dir);
}

/// Phase R-2（ADR-0025）：被控端 Mesh Session 网关 + 控制端 Local Mesh Bridge 端到端闭环：
/// 发现对端共享 Harness → 远程创建交互式 PTY → 经本机 WS 桥接连对端 Mesh 网关收发字节
/// → 断线重连拿回回放 → 网关零管理 API 暴露 & 拒绝伪造令牌 → 远程终止会话。
#[tokio::test]
async fn mesh_session_gateway_and_local_bridge_e2e_tui_and_replay() {
    use futures_util::{SinkExt, StreamExt};
    use mhop_rpc::host_mesh::{
        start_mesh_session_gateway, MeshSessionGatewayState, RemoteGatewayTarget,
        RemoteHostBackend, RemotePeerHarnesses, RemotePeerView,
    };
    use mobihop_agent::remote::{
        RemoteCreatedSession, RemoteHarnessDirectory, RemoteHarnessSummary,
        RemoteSessionActionParams, RemoteSessionCreateParams, RemoteSessionSummary,
    };

    let target_dir = temp_dir("r2-target");
    let target_host = Arc::new(HostRuntime::new(HostConfig::new("default", &target_dir)).unwrap());
    // 只把 shell 设为 MeshShared，验证其他未共享项不泄露。
    target_host
        .harnesses()
        .update(
            "shell",
            mobihop_host::HarnessUpdateInput {
                share_scope: Some(mobihop_host::ShareScope::MeshShared),
                ..Default::default()
            },
            target_host.config().workspace_roots.as_slice(),
        )
        .unwrap();

    // 在回环地址模拟被控端 Mesh 虚拟 IP 启动独立 Mesh Session 网关。
    let gw_state = Arc::new(
        MeshSessionGatewayState::new(target_host.clone(), None, None).with_peer_resolver(Arc::new(
            |ip| ip.is_loopback().then(|| "controller-laptop".to_string()),
        )),
    );
    let gw_handle = start_mesh_session_gateway(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        0,
        gw_state,
    )
    .await
    .unwrap();
    let gw_port = gw_handle.port();

    // 安全验证 1：Mesh Session 网关绝不暴露 `/api/v1/*` 管理端点（返回 404）。
    let (status, _) = http(gw_handle.addr(), "GET", "/api/v1/status", Some(TOKEN), None).await;
    assert_eq!(status, 404, "Mesh Session 网关不得暴露管理 API");

    // 安全验证 2：Mesh Session 网关拒绝缺令牌 / 伪造令牌。
    let raw = handshake_raw(
        gw_handle.addr(),
        "/mesh/sessions/default:ses-fake/terminal?sessionToken=forged-token",
    )
    .await;
    assert!(raw.contains("401"), "伪造令牌必须 401: {raw}");

    // 控制端桥接后端（直连 target_host + 真实 Mesh Session 网关）。
    struct LoopbackRemoteBackend {
        target_host: Arc<HostRuntime>,
        gw_port: u16,
    }

    #[async_trait::async_trait]
    impl RemoteHostBackend for LoopbackRemoteBackend {
        async fn list_peers(&self) -> Vec<RemotePeerView> {
            let harnesses = self
                .target_host
                .harnesses()
                .list_shared(self.target_host.config().allowed_providers.as_slice())
                .into_iter()
                .map(|h| RemoteHarnessSummary {
                    id: h.id,
                    label: h.label,
                    kind: "builtin".into(),
                    tui: h.capabilities.tui,
                    web_ui: h.capabilities.native_web_ui,
                    web_access_mode: None,
                    web_port: None,
                    launch_path: None,
                    default_workspace: h.default_workspace,
                    installed: Some(true),
                    version: None,
                    detected_web_ports: Vec::new(),
                    note: h.note,
                })
                .collect();
            let sessions = self
                .target_host
                .sessions()
                .list()
                .into_iter()
                .map(|s| RemoteSessionSummary {
                    id: s.id,
                    provider: s.provider,
                    state: s.state.as_str().into(),
                    interaction: "interactive".into(),
                    workspace: s.workspace,
                    created_at_ms: s.created_at_ms,
                    attachable: s.state.is_active(),
                })
                .collect();
            vec![RemotePeerView {
                node_id: "0102030405060708".into(),
                alias: Some("ubuntu-home".into()),
                virtual_ipv4: Some("127.0.0.1".into()),
                online: true,
                path_tier: Some("direct".into()),
                rtt_ms: Some(1),
                mesh_gateway_port: Some(self.gw_port),
                harnesses,
                sessions,
                error: None,
            }]
        }

        async fn peer_harnesses(&self, _peer: &str) -> Result<RemotePeerHarnesses, String> {
            let peers = self.list_peers().await;
            let p = peers.into_iter().next().unwrap();
            Ok(RemotePeerHarnesses {
                node_id: p.node_id,
                alias: p.alias,
                virtual_ipv4: p.virtual_ipv4,
                directory: RemoteHarnessDirectory {
                    harnesses: p.harnesses,
                    mesh_gateway_port: Some(self.gw_port),
                },
            })
        }

        async fn create_remote_session(
            &self,
            _peer: &str,
            params: RemoteSessionCreateParams,
        ) -> Result<RemoteCreatedSession, String> {
            let argv = mobihop_host::providers::default_argv(&params.harness_id)
                .ok_or_else(|| "未知 harness".to_string())?;
            let spec = mobihop_host::SessionSpec {
                provider: params.harness_id,
                install_dir: None,
                workspace: None,
                interaction: mobihop_host::InteractionMode::Interactive,
                command: mobihop_host::ProcessSpec {
                    argv,
                    cwd: None,
                    env: Default::default(),
                    stdin_mode: mobihop_host::StdinMode::Piped,
                },
                cols: Some(80),
                rows: Some(24),
                disconnect_policy: mobihop_host::DisconnectPolicy::SafeDetached,
                max_runtime_ms: Some(mobihop_host::DEFAULT_TUI_MAX_RUNTIME_MS),
            };
            let view = self
                .target_host
                .sessions()
                .create(&spec)
                .map_err(|e| e.to_string())?;
            Ok(RemoteCreatedSession {
                session: RemoteSessionSummary {
                    id: view.id,
                    provider: view.provider,
                    state: view.state.as_str().into(),
                    interaction: "interactive".into(),
                    workspace: view.workspace,
                    created_at_ms: view.created_at_ms,
                    attachable: view.state.is_active(),
                },
                mesh_gateway_port: Some(self.gw_port),
                proxy_id: None,
                launch_path: None,
                session_token: None,
                session_token_expires_in_ms: None,
            })
        }

        async fn act_remote_session(
            &self,
            _peer: &str,
            params: RemoteSessionActionParams,
        ) -> Result<RemoteSessionSummary, String> {
            let view = match params.action.as_str() {
                "terminate" => self
                    .target_host
                    .sessions()
                    .terminate(&params.session_id)
                    .map_err(|e| e.to_string())?,
                other => return Err(format!("不支持 {other}")),
            };
            Ok(RemoteSessionSummary {
                id: view.id,
                provider: view.provider,
                state: view.state.as_str().into(),
                interaction: "interactive".into(),
                workspace: view.workspace,
                created_at_ms: view.created_at_ms,
                attachable: view.state.is_active(),
            })
        }

        async fn connect_target(
            &self,
            _peer: &str,
            session_id: &str,
            permissions: &[String],
        ) -> Result<RemoteGatewayTarget, String> {
            let parsed = permissions
                .iter()
                .filter_map(|p| match p.as_str() {
                    "terminal_read" => Some(mobihop_host::HostPermission::TerminalRead),
                    "terminal_write" => Some(mobihop_host::HostPermission::TerminalWrite),
                    _ => None,
                })
                .collect();
            let token = self
                .target_host
                .issue_token(&mobihop_host::SessionScope {
                    session_id: session_id.to_string(),
                    device_id: Some("controller-laptop".into()),
                    permissions: parsed,
                })
                .map_err(|e| e.to_string())?;
            Ok(RemoteGatewayTarget {
                node_id: "0102030405060708".into(),
                alias: Some("ubuntu-home".into()),
                virtual_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                mesh_gateway_port: self.gw_port,
                session_token: token,
            })
        }
    }

    let ctrl_dir = temp_dir("r2-ctrl");
    let ctrl_state = state_with_host(&ctrl_dir);
    ctrl_state.attach_remote_host(Arc::new(LoopbackRemoteBackend {
        target_host: target_host.clone(),
        gw_port,
    }));
    let ctrl_addr = spawn_server(ctrl_state).await;

    // 1) 发现对端共享 Harness（只看到 shell，不含未共享的 opencode）。
    let (status, body) = http(
        ctrl_addr,
        "GET",
        "/api/v1/host/remote/peers",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let peers: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(peers["peers"][0]["alias"], "ubuntu-home");
    let harnesses = peers["peers"][0]["harnesses"].as_array().unwrap();
    assert_eq!(harnesses.len(), 1);
    assert_eq!(harnesses[0]["id"], "shell");

    // 2) 在对端创建交互式 PTY 会话。
    let (status, body) = http(
        ctrl_addr,
        "POST",
        "/api/v1/host/remote/ubuntu-home/sessions",
        Some(TOKEN),
        Some(r#"{"harnessId":"shell","mode":"tui"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let session_id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["session"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3) 经控制端本地 WS 桥接连接对端 Mesh Session 网关，发送命令并验证真实回显。
    let digest = TokenAuth::new(TOKEN).digest();
    let encoded_id =
        percent_encoding::utf8_percent_encode(&session_id, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    let ws_url = format!(
        "ws://{ctrl_addr}/api/v1/host/remote/ubuntu-home/sessions/{encoded_id}/terminal?token={digest}"
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    // 首帧必为 open。
    let first = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_text = first.into_text().unwrap();
    assert!(first_text.contains("\"type\":\"open\""), "{first_text}");

    // 发送命令并等待包含 R2_MESH_ECHO 的输出。ConPTY 在 shell 完成初始化前可能丢弃极早期输入，
    // 因此在 10s 窗口内每隔 ~600ms 重发一次只读无副作用的 `echo`，直到收到回显（不打断回放断言）。
    let marker = "R2_MESH_ECHO_OK";
    let input_frame = PtyFrame::Input {
        data: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("echo {marker}\r\n").as_bytes(),
        ),
    }
    .to_json();

    let mut seen_marker = false;
    let mut samples: Vec<String> = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut last_sent: Option<std::time::Instant> = None;
    while std::time::Instant::now() < deadline {
        if last_sent.is_none_or(|t| t.elapsed() >= Duration::from_millis(600)) {
            ws.send(tokio_tungstenite::tungstenite::Message::Text(
                input_frame.clone().into(),
            ))
            .await
            .unwrap();
            last_sent = Some(std::time::Instant::now());
        }
        if let Ok(Some(Ok(msg))) = tokio::time::timeout(Duration::from_millis(300), ws.next()).await
        {
            if let Ok(text) = msg.into_text() {
                if samples.len() < 24 {
                    let short: String = text.chars().take(180).collect();
                    samples.push(short);
                }
                if let Ok(PtyFrame::Data { data, .. }) = PtyFrame::from_json(&text) {
                    if let Ok(bytes) = PtyFrame::decode_payload(&data) {
                        if String::from_utf8_lossy(&bytes).contains(marker) {
                            seen_marker = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    assert!(
        seen_marker,
        "未在远程终端桥接中收到回显标记 {marker}；收到帧样本: {samples:?}"
    );

    // 4) 断开 WS（不杀进程）并重新连接，验证拿到历史回放缓冲中的标记。
    drop(ws);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (mut ws2, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let mut replayed = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_millis(400), ws2.next()).await
        {
            if let Ok(text) = msg.into_text() {
                if let Ok(PtyFrame::Data { data, .. }) = PtyFrame::from_json(&text) {
                    if let Ok(bytes) = PtyFrame::decode_payload(&data) {
                        if String::from_utf8_lossy(&bytes).contains(marker) {
                            replayed = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    assert!(replayed, "重连远程终端应拿到包含 {marker} 的回放缓冲");
    drop(ws2);

    // 5) 远程终止会话。
    let (status, body) = http(
        ctrl_addr,
        "POST",
        &format!("/api/v1/host/remote/ubuntu-home/sessions/{encoded_id}/actions/terminate"),
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"],
        "terminated"
    );

    gw_handle.shutdown();
    let _ = std::fs::remove_dir_all(target_dir);
    let _ = std::fs::remove_dir_all(ctrl_dir);
}

/// Phase R-3（ADR-0025 D3）：远程 WebUI 双模式（`rh-*.localhost` 独立子域 host-only Cookie 隔离
/// + DSH token→Cookie 鉴权流 + SSE 撤销即断流 + 安全负例 + Mesh 虚拟 IP 直连）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_web_bridge_cookie_isolation_dsh_flow_and_revocation() {
    use mhop_rpc::host_mesh::{
        start_mesh_session_gateway, MeshSessionGatewayState, RemoteGatewayTarget,
        RemoteHostBackend, RemotePeerHarnesses, RemotePeerView, RemoteWebOpenResolved,
    };
    use mobihop_agent::remote::{
        RemoteCreatedSession, RemoteSessionActionParams, RemoteSessionCreateParams,
        RemoteSessionSummary, RemoteWebOpenParams,
    };

    // 1) 启动模拟 DeepSeek Harness 上游服务（仅监听 127.0.0.1）：
    //    - `/?token=dsh-one-time` 下发带 Domain/Secure 的 Set-Cookie；
    //    - `/api/whoami` 核对收到 Cookie 且不含任何网关凭据；
    //    - `/events` 持续推送 SSE 事件供撤销断流验收。
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = text.lines().next().unwrap_or_default().to_string();
                let target_path = first_line.split_whitespace().nth(1).unwrap_or("/");

                if target_path.starts_with("/?token=dsh-one-time") {
                    let body = "dsh-login-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\n\
                         Content-Type: text/plain\r\n\
                         Set-Cookie: dsh_sid=live-42; Domain=.localhost; Path=/app; HttpOnly; Secure; SameSite=Lax\r\n\
                         Cache-Control: max-age=3600\r\n\
                         Service-Worker-Allowed: /\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if target_path.starts_with("/api/whoami") {
                    let has_cookie = text
                        .to_ascii_lowercase()
                        .contains("cookie: dsh_sid=live-42");
                    let leaked_token = text.contains("sessionToken")
                        || text.to_ascii_lowercase().contains("authorization:");
                    let body = format!("cookie={has_cookie};leaked={leaked_token}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if target_path.starts_with("/events") {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                    if stream.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for i in 0..100 {
                        let ev = format!("data: tick-{i}\n\n");
                        if stream.write_all(ev.as_bytes()).await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });

    // 2) 启动被控端 HostRuntime + 反代 + Mesh Session 网关。
    let target_dir = temp_dir("r3-target");
    let target_host = Arc::new(HostRuntime::new(HostConfig::new("default", &target_dir)).unwrap());
    let owner_session = "extweb:deepseek-harness";
    let proxy = target_host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{up_addr}"),
                label: Some("DeepSeek Harness".into()),
            },
            Some(owner_session),
        )
        .await
        .unwrap();

    let gw_state = Arc::new(
        MeshSessionGatewayState::new(target_host.clone(), None, None).with_peer_resolver(Arc::new(
            |ip| ip.is_loopback().then(|| "controller-laptop".to_string()),
        )),
    );
    let gw_handle = start_mesh_session_gateway(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        0,
        gw_state,
    )
    .await
    .unwrap();
    let gw_port = gw_handle.port();

    struct WebRemoteBackend {
        target_host: Arc<HostRuntime>,
        proxy_id: String,
        owner_session: String,
        gw_port: u16,
    }

    #[async_trait::async_trait]
    impl RemoteHostBackend for WebRemoteBackend {
        async fn list_peers(&self) -> Vec<RemotePeerView> {
            Vec::new()
        }
        async fn peer_harnesses(&self, _peer: &str) -> Result<RemotePeerHarnesses, String> {
            Err("unused".into())
        }
        async fn create_remote_session(
            &self,
            _peer: &str,
            _params: RemoteSessionCreateParams,
        ) -> Result<RemoteCreatedSession, String> {
            Err("unused".into())
        }
        async fn act_remote_session(
            &self,
            _peer: &str,
            _params: RemoteSessionActionParams,
        ) -> Result<RemoteSessionSummary, String> {
            Err("unused".into())
        }
        async fn connect_target(
            &self,
            _peer: &str,
            _session_id: &str,
            _permissions: &[String],
        ) -> Result<RemoteGatewayTarget, String> {
            Err("unused".into())
        }
        async fn open_remote_web(
            &self,
            _peer: &str,
            params: RemoteWebOpenParams,
        ) -> Result<RemoteWebOpenResolved, String> {
            if params.harness_id == "lan-opencode" {
                return Ok(RemoteWebOpenResolved::MeshDirect {
                    node_id: "0102030405060708".into(),
                    alias: Some("ubuntu-home".into()),
                    harness_id: params.harness_id,
                    url: "http://10.127.0.2:4096/".into(),
                    direct_port: 4096,
                });
            }
            let token = self
                .target_host
                .issue_token(&mobihop_host::SessionScope {
                    session_id: self.owner_session.clone(),
                    device_id: Some("controller-laptop".into()),
                    permissions: vec![mobihop_host::HostPermission::WebProxy],
                })
                .map_err(|e| e.to_string())?;
            Ok(RemoteWebOpenResolved::Tunnel {
                node_id: "0102030405060708".into(),
                alias: Some("ubuntu-home".into()),
                harness_id: params.harness_id,
                session_id: self.owner_session.clone(),
                proxy_id: self.proxy_id.clone(),
                virtual_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                mesh_gateway_port: self.gw_port,
                session_token: token,
                expires_at_ms: mobihop_host::error::now_ms() + 600_000,
                launch_path: "/?token=dsh-one-time".into(),
                cookie_isolated: true,
            })
        }
    }

    let ctrl_dir = temp_dir("r3-ctrl");
    let ctrl_state = state_with_host(&ctrl_dir);
    ctrl_state.attach_remote_host(Arc::new(WebRemoteBackend {
        target_host: target_host.clone(),
        proxy_id: proxy.id.clone(),
        owner_session: owner_session.to_string(),
        gw_port,
    }));
    let ctrl_addr = spawn_server(ctrl_state).await;

    // 3) 申请隧道模式 WebUI 授权（DeepSeek Harness）。
    let (status, body) = http(
        ctrl_addr,
        "POST",
        "/api/v1/host/remote/ubuntu-home/web-sessions",
        Some(TOKEN),
        Some(r#"{"harnessId":"deepseek-harness"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let grant: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(grant["accessMode"], "tunnel");
    assert_eq!(grant["cookieIsolated"], true);
    let grant_id = grant["grantId"].as_str().unwrap().to_string();
    let origin = grant["origin"].as_str().unwrap().to_string();
    let url = grant["url"].as_str().unwrap().to_string();
    assert!(
        origin.starts_with("http://rh-") && origin.contains(".localhost:"),
        "{origin}"
    );
    assert!(
        !url.contains("sessionToken"),
        "浏览器 URL 不得含 sessionToken: {url}"
    );
    let host_hdr = origin.trim_start_matches("http://");
    let bridge_port: u16 = host_hdr.rsplit_once(':').unwrap().1.parse().unwrap();
    let bridge_addr = SocketAddr::from(([127, 0, 0, 1], bridge_port));

    // 辅助函数：直连本地桥接端口并发送带指定 Host/附加头的 HTTP/1.1 请求。
    async fn bridge_raw(addr: SocketAddr, raw_req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    }

    // 4) 首次访问 DSH 启动 URL：Set-Cookie 必须剥离 Domain/Secure 变为 host-only 且强制 no-store。
    let resp = bridge_raw(
        bridge_addr,
        &format!(
            "GET /?token=dsh-one-time HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("dsh-login-ok"), "{resp}");
    let resp_lc = resp.to_ascii_lowercase();
    assert!(resp_lc.contains("set-cookie: dsh_sid=live-42;"), "{resp}");
    assert!(
        !resp_lc.contains("domain="),
        "必须剥离 Domain 实现 host-only 隔离: {resp}"
    );
    assert!(!resp_lc.contains("service-worker-allowed"), "{resp}");
    assert!(resp_lc.contains("cache-control: no-store"), "{resp}");
    assert!(resp_lc.contains("referrer-policy: no-referrer"), "{resp}");
    assert!(
        resp_lc.contains("cross-origin-opener-policy: same-origin"),
        "{resp}"
    );

    // 5) 携带独立子域 Cookie 访问 `/api/whoami`：上游收到 Cookie 且未收到任何网关凭据。
    let resp = bridge_raw(
        bridge_addr,
        &format!(
            "GET /api/whoami HTTP/1.1\r\nHost: {host_hdr}\r\nCookie: dsh_sid=live-42\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(resp.contains("cookie=true;leaked=false"), "{resp}");

    // 6) 安全负例：Service-Worker 拒绝 403、跨源 Origin 拒绝 403。
    let sw_resp = bridge_raw(
        bridge_addr,
        &format!(
            "GET /sw.js HTTP/1.1\r\nHost: {host_hdr}\r\nService-Worker: script\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(sw_resp.starts_with("HTTP/1.1 403"), "{sw_resp}");

    let cors_resp = bridge_raw(
        bridge_addr,
        &format!(
            "POST /api/whoami HTTP/1.1\r\nHost: {host_hdr}\r\nOrigin: http://evil.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(cors_resp.starts_with("HTTP/1.1 403"), "{cors_resp}");

    // 7) SSE 持久流撤销立即截断 + 后续请求返回 410 Gone。
    let mut sse_sock = tokio::net::TcpStream::connect(bridge_addr).await.unwrap();
    sse_sock
        .write_all(
            format!("GET /events HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut first_buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(3), sse_sock.read(&mut first_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&first_buf[..n]).contains("200"),
        "SSE 应先连通"
    );

    let (status, _) = http(
        ctrl_addr,
        "DELETE",
        &format!("/api/v1/host/remote/web-sessions/{grant_id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);

    // 撤销后 SSE 连接必须在短时间内被服务端截断（EOF/错误，而非等到 100 帧结束）。
    let mut rest = Vec::new();
    let cut = tokio::time::timeout(Duration::from_secs(2), sse_sock.read_to_end(&mut rest)).await;
    assert!(cut.is_ok(), "撤销授权后 SSE 流应立即被服务端截断");

    let gone_resp = bridge_raw(
        bridge_addr,
        &format!("GET /api/whoami HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        gone_resp.starts_with("HTTP/1.1 410"),
        "撤销后应返回 410: {gone_resp}"
    );

    // 8) 验证 Mesh 虚拟 IP 直连模式（兼容已开放 0.0.0.0 / 远程控制插件）。
    let (status, body) = http(
        ctrl_addr,
        "POST",
        "/api/v1/host/remote/ubuntu-home/web-sessions",
        Some(TOKEN),
        Some(r#"{"harnessId":"lan-opencode"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let direct: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(direct["accessMode"], "mesh_direct");
    assert_eq!(direct["url"], "http://10.127.0.2:4096/");

    gw_handle.shutdown();
    let _ = std::fs::remove_dir_all(target_dir);
    let _ = std::fs::remove_dir_all(ctrl_dir);
}

/// Phase R-3：本机 Harness 一键打开 WebUI（`POST /api/v1/host/harnesses/{id}/web-sessions`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_harness_web_session_opens_external_loopback_with_cookie_isolation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=local-ok; Domain=localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\nlocal-ui",
                )
                .await;
        }
    });

    let dir = temp_dir("r3-local-web");
    let state = state_with_host(&dir);
    let addr = spawn_server(state).await;

    let ext = serde_json::json!({
        "id": "local-dsh",
        "kind": "external_web",
        "label": "本机 DSH",
        "externalWeb": {
            "url": format!("http://{up_addr}"),
            "accessMode": "tunnel",
            "launchPath": "/"
        }
    })
    .to_string();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/harnesses",
        Some(TOKEN),
        Some(&ext),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/host/harnesses/local-dsh/web-sessions",
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let grant: serde_json::Value = serde_json::from_str(&body).unwrap();
    let origin = grant["origin"].as_str().unwrap();
    let host_hdr = origin.trim_start_matches("http://");
    let port: u16 = host_hdr.rsplit_once(':').unwrap().1.parse().unwrap();

    let mut s = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    s.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("local-ui"), "{text}");
    assert!(
        text.to_ascii_lowercase()
            .contains("set-cookie: sid=local-ok; path=/"),
        "{text}"
    );

    let _ = std::fs::remove_dir_all(dir);
}
