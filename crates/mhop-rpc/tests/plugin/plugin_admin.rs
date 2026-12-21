//! Phase 3：插件详情 / 回滚 / 撤销 / 收敛 / 审计的真实 axum 集成测试。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mhop_plugin::PluginStore;
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::IdentityKey;
use mobihop_proto::NodeId;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "phase3-admin-test-token";
const PLUGIN: &str = "com.mobihop.test-admin";

struct DemoView {
    node_id: NodeId,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "phase3-admin".into()
    }
    fn nat_type(&self) -> Option<String> {
        None
    }
    async fn descriptors(&self) -> Vec<mobihop_routing::descriptor::NodeDescriptor> {
        Vec::new()
    }
    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        (target != self.node_id).then_some(target)
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        Vec::new()
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mh-rpc-admin-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_package(root: &Path, version: &str) {
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(
        root.join("mhop-plugin.toml"),
        format!(
            "manifest_version = 1\nid = \"{PLUGIN}\"\nname = \"Admin Test\"\nversion = \"{version}\"\n\
             plugin_type = \"application-adapter\"\nruntime = \"native-companion\"\n\
             entrypoint = \"bin/demo.exe\"\nsupported_os = [\"windows\", \"linux\", \"macos\"]\n\
             \n[permissions]\nnative_rpc = true\n"
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("bin/demo.exe"),
        format!("demo-{version}").as_bytes(),
    )
    .unwrap();
}

fn state_for(data_dir: &Path) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_plugins(data_dir);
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
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[tokio::test]
async fn detail_returns_history_and_requires_auth() {
    let data = unique_dir("detail");
    let v1 = data.join("v1");
    let v2 = data.join("v2");
    write_package(&v1, "1.0.0");
    write_package(&v2, "2.0.0");
    let store = PluginStore::new(&data);
    store.install(&v1).unwrap();
    store.upgrade(&v2).unwrap();

    let addr = spawn_server(state_for(&data)).await;
    let (status, _) = http(
        addr,
        "GET",
        &format!("/api/v1/plugins/{PLUGIN}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, 401);

    let (status, body) = http(
        addr,
        "GET",
        &format!("/api/v1/plugins/{PLUGIN}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["plugin"]["version"], "2.0.0");
    assert_eq!(json["entrypoint"], "bin/demo.exe");
    assert!(json["packageHash"].as_str().unwrap().len() == 64);
    let history = json["history"].as_array().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["version"], "1.0.0");
    // 详情不得泄露包路径。
    assert!(!body.contains("mh-rpc-admin"));

    let (status, _) = http(
        addr,
        "GET",
        "/api/v1/plugins/com.mobihop.nope",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn rollback_requires_confirm_and_restores_previous_version() {
    let data = unique_dir("rollback");
    let v1 = data.join("v1");
    let v2 = data.join("v2");
    write_package(&v1, "1.0.0");
    write_package(&v2, "2.0.0");
    let store = PluginStore::new(&data);
    store.install(&v1).unwrap();
    store.upgrade(&v2).unwrap();

    let addr = spawn_server(state_for(&data)).await;
    let path = format!("/api/v1/plugins/{PLUGIN}/rollback");
    let (status, _) = http(addr, "POST", &path, Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 400, "rollback 必须 confirm");

    let (status, body) = http(
        addr,
        "POST",
        &path,
        Some(TOKEN),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["plugin"]["version"], "1.0.0");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn revoke_requires_confirm_and_blocks_enable() {
    let data = unique_dir("revoke");
    let v1 = data.join("v1");
    write_package(&v1, "1.0.0");
    let store = PluginStore::new(&data);
    store.install(&v1).unwrap();

    let addr = spawn_server(state_for(&data)).await;
    let path = format!("/api/v1/plugins/{PLUGIN}/revoke");
    let (status, _) = http(addr, "POST", &path, Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 400);

    let (status, body) = http(
        addr,
        "POST",
        &path,
        Some(TOKEN),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["plugin"]["state"], "revoked");

    // 撤销后不能启用。
    let (status, _) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{PLUGIN}/enable"),
        Some(TOKEN),
        Some(r#"{"grantAll":true,"allowUnsigned":true}"#),
    )
    .await;
    assert_eq!(status, 409);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn enforce_reports_and_audit_lists_newest_first() {
    let data = unique_dir("enforce-audit");
    let v1 = data.join("v1");
    write_package(&v1, "1.0.0");
    let store = PluginStore::new(&data);
    store.install(&v1).unwrap();
    store.enable(PLUGIN, true, &[], true).unwrap();

    let addr = spawn_server(state_for(&data)).await;
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/plugins/enforce",
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["revoked"].as_array().unwrap().len(), 0);

    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/plugins/audit?limit=10",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    let entries = json["entries"].as_array().unwrap();
    assert!(entries.len() >= 2, "install + enable 至少两条审计");
    // 新→旧：第一条是 enable。
    assert_eq!(entries[0]["event"], "enable");
    assert!(json["total"].as_u64().unwrap() >= 2);
    let _ = std::fs::remove_dir_all(&data);
}

struct CountingNativeAdmin {
    stopped: std::sync::atomic::AtomicUsize,
}

impl mhop_rpc::NativeCallHandler for CountingNativeAdmin {
    fn call_native(
        &self,
        _plugin_id: &str,
        _tool: &str,
        _arguments: Value,
    ) -> Result<Value, mhop_rpc::NativeCallError> {
        Ok(serde_json::json!({ "ok": true }))
    }
    fn stop_plugin(&self, _plugin_id: &str) {
        self.stopped
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn stop_all(&self) {}
    fn companion_status(&self, _plugin_id: &str) -> u8 {
        1
    }
}

#[tokio::test]
async fn failed_rollback_and_revoke_do_not_stop_running_companion() {
    let data = unique_dir("failed-mutation");
    let v1 = data.join("v1");
    write_package(&v1, "1.0.0");
    let store = PluginStore::new(&data);
    store.install(&v1).unwrap();
    store.enable(PLUGIN, true, &[], true).unwrap();

    let state = state_for(&data);
    let native = Arc::new(CountingNativeAdmin {
        stopped: std::sync::atomic::AtomicUsize::new(0),
    });
    state.attach_native_handler(native.clone());
    let addr = spawn_server(state).await;

    // 1) 没有历史版本可回滚 → 409；不能先把正在服务的 Companion 杀掉。
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{PLUGIN}/rollback"),
        Some(TOKEN),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 409, "无历史版本回滚应 409: {body}");
    assert_eq!(
        native.stopped.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "回滚失败不得停掉正在运行的 Companion"
    );

    // 2) 撤销未安装插件 → 404；同样不得触碰 Companion。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/plugins/com.mobihop.not-installed/revoke",
        Some(TOKEN),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 404, "撤销未知插件应 404: {body}");
    assert_eq!(native.stopped.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 3) 正常撤销 → 停 Companion 一次；响应带补全后的运行时字段（revoked 视为 stopped）。
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{PLUGIN}/revoke"),
        Some(TOKEN),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(native.stopped.load(std::sync::atomic::Ordering::SeqCst), 1);
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["plugin"]["state"], "revoked");
    assert_eq!(json["plugin"]["runtimeAttached"], true, "{json}");
    assert_eq!(json["plugin"]["runtimeState"], "stopped", "{json}");
    let _ = std::fs::remove_dir_all(&data);
}
