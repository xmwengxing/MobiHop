//! Phase 6：插件中心 / 沙箱 UI 的真实 axum 集成测试。
//!
//! 覆盖：鉴权、插件列表、UI session capability、静态资源路径穿越、
//! JSON-RPC 权限拒绝、跨插件 session 拒绝、停用后立即失效。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mhop_plugin::PluginStore;
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::system::{
    NodeRuntimeStatus, NodeSystemControl, RuntimeAction, ServiceActionResult, SystemError,
    SystemInfo,
};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "phase6-ui-test-token";
const PLUGIN: &str = "com.example.ui-alpha";
const PLUGIN_B: &str = "com.example.ui-beta";
const PLUGIN_C: &str = "com.example.ui-gamma";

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
        "phase6-net".into()
    }

    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }

    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }

    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        (target != self.node_id).then_some(target)
    }

    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        vec![("10.77.0.1/32".parse().unwrap(), self.node_id)]
    }

    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

/// Host API 运行态测试用：只实现启停状态，其余系统能力明确不可用。
struct TestSystem {
    enabled: std::sync::atomic::AtomicBool,
}

impl TestSystem {
    fn running() -> Self {
        Self {
            enabled: std::sync::atomic::AtomicBool::new(true),
        }
    }

    fn status(&self) -> NodeRuntimeStatus {
        if self.enabled.load(std::sync::atomic::Ordering::SeqCst) {
            NodeRuntimeStatus::running(true)
        } else {
            NodeRuntimeStatus::paused(true)
        }
    }
}

impl NodeSystemControl for TestSystem {
    fn runtime_status(&self) -> NodeRuntimeStatus {
        self.status()
    }

    fn runtime_action(&self, action: RuntimeAction) -> Result<NodeRuntimeStatus, SystemError> {
        self.enabled.store(
            matches!(action, RuntimeAction::Start),
            std::sync::atomic::Ordering::SeqCst,
        );
        Ok(self.status())
    }

    fn system_info(&self) -> Result<SystemInfo, SystemError> {
        Err(SystemError::Unsupported(
            "not used in plugin UI test".into(),
        ))
    }

    fn service_action(
        &self,
        _action: mhop_rpc::system::ServiceAction,
    ) -> Result<ServiceActionResult, SystemError> {
        Err(SystemError::Unsupported(
            "not used in plugin UI test".into(),
        ))
    }
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mh-rpc-plugin-ui-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn write_plugin(source: &Path, id: &str, permissions: &[&str]) {
    std::fs::create_dir_all(source.join("ui")).unwrap();
    let permissions = format!("[permissions]\n{}\n", permissions.join("\n"));
    std::fs::write(
        source.join("mhop-plugin.toml"),
        format!(
            "manifest_version = 1\n\
             id = \"{id}\"\n\
             name = \"UI Test\"\n\
             version = \"1.0.0\"\n\
             plugin_type = \"ui-extension\"\n\
             runtime = \"wasm-component\"\n\
             entrypoint = \"plugin.wasm\"\n\
             \n\
             [ui]\n\
             index = \"ui/index.html\"\n\
             title = \"UI Test Panel\"\n\
             \n\
             {permissions}"
        ),
    )
    .unwrap();
    std::fs::write(source.join("plugin.wasm"), b"\0asm").unwrap();
    std::fs::write(
        source.join("ui/index.html"),
        "<!doctype html><html><body><script src=\"./app.js\"></script></body></html>",
    )
    .unwrap();
    std::fs::write(source.join("ui/app.js"), "console.log('plugin ui');").unwrap();
}

fn test_state(data_dir: &Path) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    desc.alias = Some("self-alpha".into());
    // 第二台设备：用于 `network.node_discovery.*` 的真实返回。
    let peer_identity = IdentityKey::generate();
    let peer_tunnel = TunnelKey::generate();
    let mut peer = NodeDescriptor::new(&peer_identity, &peer_tunnel);
    peer.alias = Some("peer-alpha".into());
    peer.virtual_ipv4 = Some("10.77.0.2".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc, peer],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_plugins(data_dir);
    state.attach_system_control(Arc::new(TestSystem::running()));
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
) -> (u16, String, String) {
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
    (status, head.to_string(), body.to_string())
}

async fn create_session(addr: SocketAddr, id: &str) -> Value {
    let (status, _, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{id}/ui-session"),
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200, "session response: {body}");
    serde_json::from_str(&body).unwrap()
}

async fn rpc(addr: SocketAddr, plugin: &str, session: &str, api: &str, args: Value) -> Value {
    let body = serde_json::json!({
        "session": session,
        "request": {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "host.call",
            "params": { "api": api, "args": args }
        }
    })
    .to_string();
    let (status, _, response) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{plugin}/ui/rpc"),
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    serde_json::from_str(&response).unwrap()
}

async fn install_plugin(data: &Path, id: &str, network_read: bool) -> PluginStore {
    let permissions: &[&str] = if network_read {
        &["network_read = true"]
    } else {
        &["agent_read = true"]
    };
    install_plugin_with(data, id, permissions).await
}

async fn install_plugin_with(data: &Path, id: &str, permissions: &[&str]) -> PluginStore {
    let source = data.join(format!("source-{id}"));
    write_plugin(&source, id, permissions);
    let store = PluginStore::new(data);
    store.install(&source).unwrap();
    store.enable(id, true, &[], true).unwrap();
    store
}

#[tokio::test]
async fn host_api_hides_virtual_ip_when_node_is_paused() {
    let data = unique_dir("paused-node");
    install_plugin_with(
        &data,
        PLUGIN,
        &["network_read = true", "device_read = true"],
    )
    .await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;
    let session = create_session(addr, PLUGIN).await;
    let token = session["session"].as_str().unwrap();

    let before = rpc(
        addr,
        PLUGIN,
        token,
        "device.identity.get_virtual_ip",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(before["result"]["active"], true, "{before}");
    assert_eq!(before["result"]["virtualIp"], "10.77.0.1");

    let stop = serde_json::json!({ "action": "stop", "confirm": true }).to_string();
    let (status, _, body) = http(
        addr,
        "POST",
        "/api/v1/node/runtime",
        Some(TOKEN),
        Some(&stop),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let after = rpc(
        addr,
        PLUGIN,
        token,
        "device.identity.get_virtual_ip",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(after["result"]["active"], false);
    assert_eq!(after["result"]["virtualIp"], Value::Null);

    let connection = rpc(
        addr,
        PLUGIN,
        token,
        "network.connection_status.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(connection["result"]["nodeRunning"], false);
    assert_eq!(connection["result"]["nodeState"], "paused");
    let _ = std::fs::remove_dir_all(&data);
}

/// Phase 3：`relay.endpoint.apply` / `relay.edge_ip.apply` 必须由宿主 UI 弹原生
/// 确认框后调用 Core 唯一写路径；插件即使持有 `relay.apply` 权限，直接经
/// `host.call` 调用也必须被拒绝（单写原则，防止绕过确认）。
#[tokio::test]
async fn relay_apply_host_apis_are_rejected_without_host_confirmation() {
    let data = unique_dir("relay-apply");
    install_plugin_with(
        &data,
        PLUGIN,
        &["relay_apply = true", "network_read = true"],
    )
    .await;
    let addr = spawn_server(test_state(&data)).await;
    let session = create_session(addr, PLUGIN).await;
    let token = session["session"].as_str().unwrap();

    for api in ["relay.endpoint.apply", "relay.edge_ip.apply"] {
        let response = rpc(
            addr,
            PLUGIN,
            token,
            api,
            serde_json::json!({ "kind": "cloudflareEdgeRoom", "addr": "relay.example.com", "ip": "104.16.1.1" }),
        )
        .await;
        assert_eq!(
            response["error"]["code"], -32001,
            "{api} 必须由宿主确认后走 Core 写路径：{response}"
        );
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("host UI"),
            "{response}"
        );
    }

    // 未授予 relay.apply 权限时同样拒绝（先权限后确认，均不放行）。
    install_plugin_with(&data, PLUGIN_B, &["network_read = true"]).await;
    let other = create_session(addr, PLUGIN_B).await;
    let other_token = other["session"].as_str().unwrap();
    let denied = rpc(
        addr,
        PLUGIN_B,
        other_token,
        "relay.endpoint.apply",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(denied["error"]["code"], -32003, "{denied}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn plugin_center_lists_plugins_and_requires_auth() {
    let data = unique_dir("list");
    install_plugin(&data, PLUGIN, true).await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;

    let (status, _, _) = http(addr, "GET", "/api/v1/plugins", None, None).await;
    assert_eq!(status, 401);

    let (status, _, body) = http(addr, "GET", "/api/v1/plugins", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["storeAvailable"], true);
    let plugins = json["plugins"].as_array().unwrap();
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0]["id"], PLUGIN);
    assert_eq!(plugins[0]["hasConfig"], false);
    assert_eq!(plugins[0]["hasUi"], true);
    assert_eq!(plugins[0]["uiTitle"], "UI Test Panel");
    assert_eq!(plugins[0]["state"], "enabled");
    assert!(
        !body.contains("mhop-rpc.token"),
        "插件中心不得泄露控制面 Token"
    );
    let _ = std::fs::remove_dir_all(&data);
}

/// Phase 2：列表暴露运行健康/平台/入口字段；默认构建无 Wasm 宿主时 wasm 如实标"不可用"。
#[tokio::test]
async fn list_reports_runtime_health_fields() {
    let data = unique_dir("health");
    install_plugin(&data, PLUGIN, true).await; // wasm-component，已启用
    let state = test_state(&data);
    let addr = spawn_server(state).await;
    let (status, _, body) = http(addr, "GET", "/api/v1/plugins", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    let p = &json["plugins"][0];
    assert_eq!(p["platformSupported"], true);
    assert_eq!(p["entrypointPresent"], true);
    // 未注入健康提供者且无 native 后端：wasm 在默认构建下如实标"未承载"。
    assert_eq!(p["runtimeAttached"], false);
    assert_eq!(p["runtimeState"], "unsupported");
    assert!(p["runtimeDetail"].as_str().unwrap().contains("plugin-wasm"));
    assert!(p["installedAtMs"].as_u64().unwrap() > 0);
    let _ = std::fs::remove_dir_all(&data);
}

/// Phase 2：native-companion 插件的健康由注入的调用后端查询（running/stopped）。
#[tokio::test]
async fn list_reports_native_companion_health() {
    use mhop_rpc::{NativeCallError, NativeCallHandler};
    struct RunningNative;
    impl NativeCallHandler for RunningNative {
        fn call_native(&self, _: &str, _: &str, _: Value) -> Result<Value, NativeCallError> {
            Ok(serde_json::json!({}))
        }
        fn stop_plugin(&self, _: &str) {}
        fn stop_all(&self) {}
        fn companion_status(&self, _: &str) -> u8 {
            1 // running
        }
    }

    let data = unique_dir("native-health");
    let pkg = data.join("pkg-native-health");
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::write(pkg.join("bin/companion.bin"), b"dummy").unwrap();
    std::fs::write(
        pkg.join("mhop-plugin.toml"),
        format!(
            "manifest_version = 1\nid = \"{PLUGIN}\"\nname = \"Native Health\"\nversion = \"0.1.0\"\n\
             plugin_type = \"application-adapter\"\nruntime = \"native-companion\"\n\
             entrypoint = \"bin/companion.bin\"\nsupported_os = [\"windows\", \"linux\", \"macos\"]\n\
             \n[permissions]\nnative_rpc = true\n"
        ),
    )
    .unwrap();
    let store = PluginStore::new(&data);
    store.install(&pkg).unwrap();
    store.enable(PLUGIN, true, &[], true).unwrap();

    let state = test_state(&data);
    state.attach_native_handler(Arc::new(RunningNative));
    let addr = spawn_server(state).await;
    let (status, _, body) = http(addr, "GET", "/api/v1/plugins", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    let p = &json["plugins"][0];
    assert_eq!(p["entrypointPresent"], true);
    assert_eq!(p["runtimeAttached"], true);
    assert_eq!(p["runtimeState"], "running");
    let _ = std::fs::remove_dir_all(&data);
}

/// 插件 UI 通过 Host API 读取自己的配置；未声明 `[config]` 时明确失败。
#[tokio::test]
async fn plugin_config_host_api_returns_effective_values() {
    let data = unique_dir("config-host");
    let id = "com.example.ui-config";
    let source = data.join(format!("source-{id}"));
    write_plugin(&source, id, &[]);
    let mut manifest = std::fs::read_to_string(source.join("mhop-plugin.toml")).unwrap();
    manifest.push_str(
        "\n[config]\nschema_version = 1\n\n[[config.items]]\nkey = \"mode\"\ntype = \"enum\"\noptions = [\"fast\", \"safe\"]\ndefault = \"fast\"\n",
    );
    std::fs::write(source.join("mhop-plugin.toml"), manifest).unwrap();
    let store = PluginStore::new(&data);
    store.install(&source).unwrap();
    store.enable(id, true, &[], true).unwrap();
    let addr = spawn_server(test_state(&data)).await;
    let session = create_session(addr, id).await;
    let token = session["session"].as_str().unwrap();

    let response = rpc(addr, id, token, "plugin.config.get", serde_json::json!({})).await;
    assert!(response.get("error").is_none(), "{response}");
    assert_eq!(response["result"]["values"]["mode"], "fast");
    assert_eq!(response["result"]["items"][0]["type"], "enum");

    let mut values = std::collections::BTreeMap::new();
    values.insert("mode".to_string(), serde_json::json!("safe"));
    store.write_config(id, &values).unwrap();
    let response = rpc(addr, id, token, "plugin.config.get", serde_json::json!({})).await;
    assert_eq!(response["result"]["values"]["mode"], "safe");

    // RD21：插件经 Host API 写自己的配置（沙箱 iframe 无 Bearer，只能走这条）；
    // 合法值落盘并可读回，越界值与缺参整体拒绝且不污染已落盘的值。
    let response = rpc(
        addr,
        id,
        token,
        "plugin.config.set",
        serde_json::json!({ "values": { "mode": "fast" } }),
    )
    .await;
    assert!(response.get("error").is_none(), "{response}");
    assert_eq!(response["result"]["values"]["mode"], "fast");

    let response = rpc(
        addr,
        id,
        token,
        "plugin.config.set",
        serde_json::json!({ "values": { "mode": "turbo" } }),
    )
    .await;
    assert_eq!(response["error"]["code"], -32603, "{response}");

    let response = rpc(addr, id, token, "plugin.config.set", serde_json::json!({})).await;
    assert_eq!(response["error"]["code"], -32602, "{response}");

    let response = rpc(addr, id, token, "plugin.config.get", serde_json::json!({})).await;
    assert_eq!(response["result"]["values"]["mode"], "fast");

    // 旧插件没有配置：返回错误而不是伪造空配置。
    let plain = install_plugin(&data, PLUGIN, true).await;
    let _ = plain;
    let plain_session = create_session(addr, PLUGIN).await;
    let plain_token = plain_session["session"].as_str().unwrap();
    let response = rpc(
        addr,
        PLUGIN,
        plain_token,
        "plugin.config.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(response["error"]["code"], -32603);
    assert!(response["error"]["message"]
        .as_str()
        .unwrap()
        .contains("config"));
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn ui_session_serves_only_its_own_assets_and_rejects_traversal() {
    let data = unique_dir("assets");
    let store = install_plugin(&data, PLUGIN, true).await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;
    let session = create_session(addr, PLUGIN).await;
    let url = session["url"].as_str().unwrap();
    assert!(url.contains(&session["session"].as_str().unwrap().to_string()));

    let (status, headers, body) = http(addr, "GET", url, None, None).await;
    assert_eq!(status, 200, "{body}");
    assert!(headers
        .to_ascii_lowercase()
        .contains("content-security-policy"));
    // Phase B-5：只允许同源与回环地址把插件 UI 放进 iframe（Vite 开发态、桌面壳），
    // 并且不再叠加 `X-Frame-Options`（它会和 CSP 一起把开发态直接拒掉）。
    let lower = headers.to_ascii_lowercase();
    assert!(
        lower.contains(&format!(
            "script-src 'self' http://{addr}/api/v1/plugins/{plugin}/ui/{session}/",
            plugin = PLUGIN,
            session = session["session"].as_str().unwrap(),
        )),
        "script-src 必须显式放行当前插件 session 前缀（兼容 WebKitGTK/WKWebView sandbox opaque origin）：{lower}"
    );
    assert!(
        lower.contains("frame-ancestors 'self' http://localhost:* http://127.0.0.1:*"),
        "frame-ancestors 必须放行本机开发控制台：{lower}"
    );
    // 远程桌面桌面墙：插件面板要能内嵌本机回环的 Viewer 页面；只放行回环来源。
    assert!(
        lower.contains("frame-src http://127.0.0.1:* http://localhost:*"),
        "frame-src 必须放行本机回环的查看器页面：{lower}"
    );
    assert!(
        !lower.contains("x-frame-options"),
        "不再发 X-Frame-Options：它无法表达回环白名单，会盖掉 CSP 的放行"
    );
    assert!(body.contains("app.js"));

    let asset = url.replace("index.html", "app.js");
    let (status, _, asset_body) = http(addr, "GET", &asset, None, None).await;
    assert_eq!(status, 200, "{asset_body}");
    assert!(asset_body.contains("plugin ui"));

    // 不存在的 session 不能读取任何包文件。
    let bad = url.replace(
        session["session"].as_str().unwrap(),
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    let (status, _, _) = http(addr, "GET", &bad, None, None).await;
    assert_eq!(status, 404);

    // 路径穿越（URL 编码）必须拒绝。
    let traversal = format!("{}/%2e%2e/%2e%2e/mhop-rpc.token", url.trim_end_matches('/'));
    let (status, _, _) = http(addr, "GET", &traversal, None, None).await;
    assert!(status == 404 || status == 400, "traversal status={status}");

    // session 有效期内包被篡改：下一次资源读取必须 403，而不是继续提供被替换的 UI。
    let root = store.installed_root(PLUGIN).unwrap();
    std::fs::write(root.join("ui/app.js"), "console.log('tampered');").unwrap();
    let (status, _, _) = http(addr, "GET", &asset, None, None).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn ui_rpc_enforces_permissions_without_leaking_data() {
    let data = unique_dir("permissions");
    install_plugin(&data, PLUGIN, true).await;
    install_plugin(&data, PLUGIN_B, false).await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;

    let session = create_session(addr, PLUGIN).await;
    let token = session["session"].as_str().unwrap();
    let body = serde_json::json!({
        "session": token,
        "request": {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "host.call",
            "params": { "api": "network.connection_status.get", "args": {} }
        }
    })
    .to_string();
    let (status, _, response) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{PLUGIN}/ui/rpc"),
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    let json: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(json["result"]["networkName"], "phase6-net");
    assert!(json["result"]["nodeId"].as_str().is_some());

    // 没有 network.read 的插件只能得到权限错误，不能得到 nodeId/networkName。
    let beta = create_session(addr, PLUGIN_B).await;
    let beta_token = beta["session"].as_str().unwrap();
    let denied_body = serde_json::json!({
        "session": beta_token,
        "request": {
            "jsonrpc": "2.0",
            "id": "denied",
            "method": "host.call",
            "params": { "api": "network.connection_status.get", "args": {} }
        }
    })
    .to_string();
    let (status, _, denied) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{PLUGIN_B}/ui/rpc"),
        Some(TOKEN),
        Some(&denied_body),
    )
    .await;
    assert_eq!(status, 200, "{denied}");
    let denied: Value = serde_json::from_str(&denied).unwrap();
    assert_eq!(denied["error"]["code"], -32003);
    assert!(!denied.to_string().contains("phase6-net"));
    assert!(!denied.to_string().contains("nodeId"));

    // 无权限的插件仍可读取自己的公开元数据（不涉及 Host 数据）。
    let self_body = serde_json::json!({
        "session": beta_token,
        "request": {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "host.call",
            "params": { "api": "plugin.self.get", "args": {} }
        }
    })
    .to_string();
    let (status, _, self_response) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{PLUGIN_B}/ui/rpc"),
        Some(TOKEN),
        Some(&self_body),
    )
    .await;
    assert_eq!(status, 200, "{self_response}");
    let self_json: Value = serde_json::from_str(&self_response).unwrap();
    assert_eq!(self_json["result"]["id"], PLUGIN_B);
    let _ = std::fs::remove_dir_all(&data);
}

// ---------------------------------------------------------------------------
// P2-3：GET /api/v1/plugins/trust 信任链只读展示。
// ---------------------------------------------------------------------------

/// 未接入插件仓库的控制面（不调用 `attach_plugins`）。
fn unattached_state() -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    desc.alias = Some("self-alpha".into());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    ApiState::new(view, TokenAuth::new(TOKEN))
}

const TRUST_PATH: &str = "/api/v1/plugins/trust";

/// 未认证 401；写方法一律不允许（只读端点，不新增任何信任写路由）。
#[tokio::test]
async fn trust_endpoint_requires_auth_and_is_read_only() {
    let data = unique_dir("trust-auth");
    let addr = spawn_server(test_state(&data)).await;

    let (status, _, _) = http(addr, "GET", TRUST_PATH, None, None).await;
    assert_eq!(status, 401, "信任链端点必须要求控制面 Token");

    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let (status, _, body) = http(addr, method, TRUST_PATH, Some(TOKEN), Some("{}")).await;
        assert_eq!(status, 405, "{method} 必须被拒绝: {body}");
    }

    // 只读 GET 本身仍然可用。
    let (status, _, body) = http(addr, "GET", TRUST_PATH, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let _ = std::fs::remove_dir_all(&data);
}

/// 未 attach 插件仓库：200 + storeAvailable=false + 空数组 + note。
#[tokio::test]
async fn trust_endpoint_reports_unattached_store() {
    let addr = spawn_server(unattached_state()).await;
    let (status, _, body) = http(addr, "GET", TRUST_PATH, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["storeAvailable"], false);
    assert_eq!(json["keys"].as_array().unwrap().len(), 0);
    assert_eq!(json["revokedPackages"].as_array().unwrap().len(), 0);
    assert!(
        json["note"].as_str().is_some_and(|note| !note.is_empty()),
        "未接入时必须给 note 说明：{body}"
    );
    assert!(!body.contains(TOKEN), "不得泄露控制面 Token");
}

/// 空信任库：200 + storeAvailable=true + 空数组（与“未接入”语义不同）。
#[tokio::test]
async fn trust_endpoint_reports_empty_store_as_available() {
    let data = unique_dir("trust-empty");
    let addr = spawn_server(test_state(&data)).await;
    let (status, _, body) = http(addr, "GET", TRUST_PATH, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["storeAvailable"], true);
    assert_eq!(json["keys"].as_array().unwrap().len(), 0);
    assert_eq!(json["revokedPackages"].as_array().unwrap().len(), 0);
    assert!(
        json.get("note").is_none() || json["note"].is_null(),
        "空库不应误报未接入：{body}"
    );
    let _ = std::fs::remove_dir_all(&data);
}

/// 有活动 / 已撤销 key 与撤销包：字段名与语义必须精确。
#[tokio::test]
async fn trust_endpoint_lists_active_and_revoked_entries() {
    use mhop_plugin::signature::encode_public_key;
    use mhop_plugin::TrustStore;

    let data = unique_dir("trust-entries");
    let trust = TrustStore::new(&data);
    let active_id = [0xA1; 8];
    let revoked_id = [0xB2; 8];
    let active_key = encode_public_key(&active_id, &[1u8; 32]);
    let revoked_key = encode_public_key(&revoked_id, &[2u8; 32]);
    trust.add_key(&active_key, "active-dev").unwrap();
    trust.add_key(&revoked_key, "revoked-dev").unwrap();
    trust.revoke_key("revoked-dev").unwrap();
    let package_hash = "ab".repeat(32);
    trust.revoke_package(&package_hash, "leaked build").unwrap();

    let addr = spawn_server(test_state(&data)).await;
    let (status, _, body) = http(addr, "GET", TRUST_PATH, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["storeAvailable"], true);

    let keys = json["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "{body}");
    let active = keys
        .iter()
        .find(|key| key["keyId"] == mhop_plugin::key_id_hex(&active_id))
        .expect("活动 key 必须出现");
    assert_eq!(active["publicKey"], active_key.as_str());
    assert_eq!(active["name"], "active-dev");
    assert_eq!(active["revoked"], false);
    assert_eq!(active["revokedAtMs"], 0);
    assert!(active["addedAtMs"].as_u64().unwrap() > 0);

    let revoked = keys
        .iter()
        .find(|key| key["keyId"] == mhop_plugin::key_id_hex(&revoked_id))
        .expect("已撤销 key 必须出现");
    assert_eq!(revoked["name"], "revoked-dev");
    assert_eq!(revoked["revoked"], true);
    assert!(revoked["revokedAtMs"].as_u64().unwrap() > 0);

    let packages = json["revokedPackages"].as_array().unwrap();
    assert_eq!(packages.len(), 1, "{body}");
    assert_eq!(packages[0]["packageHash"], package_hash.as_str());
    assert_eq!(packages[0]["reason"], "leaked build");
    assert!(packages[0]["revokedAtMs"].as_u64().unwrap() > 0);

    // 不含本地路径 / Token。
    assert!(!body.contains(TOKEN), "不得泄露控制面 Token");
    assert!(
        !body.contains(&data.to_string_lossy().into_owned()),
        "不得泄露信任库路径：{body}"
    );
    assert!(!body.contains("trusted-keys.json"), "不得泄露信任库文件名");
    let _ = std::fs::remove_dir_all(&data);
}

/// 信任库损坏 / 版本不支持：503，绝不伪装成空库。
#[tokio::test]
async fn trust_endpoint_returns_503_for_corrupt_store() {
    let data = unique_dir("trust-corrupt");
    let trust_dir = data.join("plugins").join("trust");
    std::fs::create_dir_all(&trust_dir).unwrap();
    std::fs::write(trust_dir.join("trusted-keys.json"), b"{ not json").unwrap();

    let addr = spawn_server(test_state(&data)).await;
    let (status, _, body) = http(addr, "GET", TRUST_PATH, Some(TOKEN), None).await;
    assert_eq!(status, 503, "{body}");
    assert!(
        !body.contains("storeAvailable"),
        "损坏库不得伪装成空库：{body}"
    );
    assert!(!body.contains(&data.to_string_lossy().into_owned()));
    assert!(!body.contains("trusted-keys.json"), "错误响应不得泄露路径");

    // 版本不支持同样按损坏处理。
    std::fs::write(
        trust_dir.join("trusted-keys.json"),
        br#"{"version":99,"keys":[],"revoked_packages":[]}"#,
    )
    .unwrap();
    let (status, _, body) = http(addr, "GET", TRUST_PATH, Some(TOKEN), None).await;
    assert_eq!(status, 503, "{body}");
    assert!(!body.contains("storeAvailable"), "{body}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn session_is_bound_to_plugin_and_revoked_by_disable() {
    let data = unique_dir("session");
    let store = install_plugin(&data, PLUGIN, true).await;
    install_plugin(&data, PLUGIN_B, true).await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;
    let session = create_session(addr, PLUGIN).await;
    let url = session["url"].as_str().unwrap();

    // 同一个 session 不能跨插件使用。
    let wrong = url.replace(&format!("/{PLUGIN}/"), &format!("/{PLUGIN_B}/"));
    let (status, _, _) = http(addr, "GET", &wrong, None, None).await;
    assert!(
        status == 404 || status == 403,
        "cross-plugin status={status}"
    );

    // 停用后，session 立即被拒绝（不等待 TTL）。
    store.disable(PLUGIN).unwrap();
    let (status, _, _) = http(addr, "GET", url, None, None).await;
    assert_eq!(status, 403);

    // 重新启用后旧 session 仍然绑定原插件，但可再次使用；然后撤销必须再次拒绝。
    store.enable(PLUGIN, true, &[], true).unwrap();
    let (status, _, _) = http(addr, "GET", url, None, None).await;
    assert_eq!(status, 200);
    store.revoke(PLUGIN).unwrap();
    let (status, _, _) = http(addr, "GET", url, None, None).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn disabled_plugin_cannot_get_ui_session() {
    let data = unique_dir("disabled");
    let store = install_plugin(&data, PLUGIN, true).await;
    store.disable(PLUGIN).unwrap();
    let state = test_state(&data);
    let addr = spawn_server(state).await;
    let (status, _, _) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/{PLUGIN}/ui-session"),
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn ui_rpc_serves_read_only_host_apis_with_permissions() {
    let data = unique_dir("readonly");
    install_plugin(&data, PLUGIN, true).await;
    install_plugin(&data, PLUGIN_B, false).await;
    install_plugin_with(
        &data,
        PLUGIN_C,
        &["network_read = true", "device_read = true"],
    )
    .await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;

    let session = create_session(addr, PLUGIN).await;
    let token = session["session"].as_str().unwrap();
    let peers = rpc(
        addr,
        PLUGIN,
        token,
        "network.node_discovery.list_peers",
        serde_json::json!({}),
    )
    .await;
    let list = peers["result"]["peers"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{peers}");
    let peer = list
        .iter()
        .find(|peer| peer["alias"] == "peer-alpha")
        .expect("peer-alpha 必须出现在对端列表里");
    assert_eq!(peer["virtualIpv4"], "10.77.0.2");
    assert_eq!(peer["isSelf"], false);
    assert!(!peers.to_string().contains(TOKEN), "不得泄露控制面 Token");

    let found = rpc(
        addr,
        PLUGIN,
        token,
        "network.node_discovery.get_peer",
        serde_json::json!({ "peerId": peer["nodeId"] }),
    )
    .await;
    assert_eq!(found["result"]["alias"], "peer-alpha");
    let peer_status = rpc(
        addr,
        PLUGIN,
        token,
        "network.connection_status.get_peer",
        serde_json::json!({ "peerId": peer["nodeId"] }),
    )
    .await;
    assert_eq!(peer_status["result"]["nodeId"], peer["nodeId"]);
    assert!(peer_status["result"]["rttMs"].is_number() || peer_status["result"]["rttMs"].is_null());

    let missing_arg = rpc(
        addr,
        PLUGIN,
        token,
        "network.node_discovery.get_peer",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(missing_arg["error"]["code"], -32602);
    let unknown_peer = rpc(
        addr,
        PLUGIN,
        token,
        "network.node_discovery.get_peer",
        serde_json::json!({ "peerId": "0000000000000000" }),
    )
    .await;
    assert_eq!(unknown_peer["error"]["code"], -32004);

    // 身份 API 需要 device.read：network.read 插件只能拿到 -32003，且不泄露值。
    let denied_identity = rpc(
        addr,
        PLUGIN,
        token,
        "device.identity.get_node_id",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(denied_identity["error"]["code"], -32003);
    assert!(!denied_identity.to_string().contains("nodeId"));

    // self-only 权限自检不需要额外权限。
    let allowed = rpc(
        addr,
        PLUGIN,
        token,
        "device.authorization.check",
        serde_json::json!({ "permission": "network.read" }),
    )
    .await;
    assert_eq!(allowed["result"]["granted"], true);
    assert_eq!(allowed["result"]["known"], true);
    let unknown_key = rpc(
        addr,
        PLUGIN,
        token,
        "device.authorization.check",
        serde_json::json!({ "permission": "no.such.permission" }),
    )
    .await;
    assert_eq!(unknown_key["result"]["granted"], false);
    assert_eq!(unknown_key["result"]["known"], false);

    let manifest = rpc(
        addr,
        PLUGIN,
        token,
        "plugin.manifest.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(manifest["result"]["id"], PLUGIN);

    let unknown_api = rpc(
        addr,
        PLUGIN,
        token,
        "network.peer.evil",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(unknown_api["error"]["code"], -32601);

    // device.read 插件拿到真实身份；虚拟 IP 来自描述符而不是猜测。
    let gamma = create_session(addr, PLUGIN_C).await;
    let gamma_token = gamma["session"].as_str().unwrap();
    let node_id = rpc(
        addr,
        PLUGIN_C,
        gamma_token,
        "device.identity.get_node_id",
        serde_json::json!({}),
    )
    .await;
    assert!(node_id["result"]["nodeId"].as_str().is_some());
    let alias = rpc(
        addr,
        PLUGIN_C,
        gamma_token,
        "device.identity.get_alias",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(alias["result"]["alias"], "self-alpha");
    let virtual_ip = rpc(
        addr,
        PLUGIN_C,
        gamma_token,
        "device.identity.get_virtual_ip",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(virtual_ip["result"]["virtualIp"], "10.77.0.1");
    assert_eq!(virtual_ip["result"]["active"], true);
    let connection = rpc(
        addr,
        PLUGIN_C,
        gamma_token,
        "network.connection_status.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(connection["result"]["nodeRunning"], true, "{connection}");
    assert_eq!(connection["result"]["nodeState"], "running");

    // agent.read 插件只能读 agent 域；没有桥接器时返回空数组，不伪造。
    let beta = create_session(addr, PLUGIN_B).await;
    let beta_token = beta["session"].as_str().unwrap();
    let agents = rpc(
        addr,
        PLUGIN_B,
        beta_token,
        "agent.discovery.list_agents",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(agents["result"]["agents"], serde_json::json!([]));
    let tools = rpc(
        addr,
        PLUGIN_B,
        beta_token,
        "agent.discovery.get_tools",
        serde_json::json!({ "agentId": "peer-alpha" }),
    )
    .await;
    assert_eq!(tools["result"]["tools"], serde_json::json!([]));
    let denied_peers = rpc(
        addr,
        PLUGIN_B,
        beta_token,
        "network.node_discovery.list_peers",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(denied_peers["error"]["code"], -32003);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn ui_rpc_budget_limits_flood_per_session() {
    let data = unique_dir("rate");
    install_plugin(&data, PLUGIN, true).await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;
    let session = create_session(addr, PLUGIN).await;
    let token = session["session"].as_str().unwrap();

    let first = rpc(
        addr,
        PLUGIN,
        token,
        "plugin.self.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(first["result"]["id"], PLUGIN);

    let mut limited = 0;
    for _ in 0..80 {
        let response = rpc(
            addr,
            PLUGIN,
            token,
            "plugin.self.get",
            serde_json::json!({}),
        )
        .await;
        if response["error"]["code"] == -32005 {
            assert!(response["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("rate limit"));
            limited += 1;
        }
    }
    assert!(limited > 0, "连续 80 次调用必须触发令牌桶限制");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn ui_session_can_be_closed_by_control_plane() {
    let data = unique_dir("close");
    install_plugin(&data, PLUGIN, true).await;
    let state = test_state(&data);
    let addr = spawn_server(state).await;
    let session = create_session(addr, PLUGIN).await;
    let token = session["session"].as_str().unwrap();
    let url = session["url"].as_str().unwrap();
    let close_path = format!("/api/v1/plugins/{PLUGIN}/ui-session/{token}/close");

    let (status, _, _) = http(addr, "POST", &close_path, None, Some("{}")).await;
    assert_eq!(status, 401, "关闭 session 必须要求控制面 Token");
    let (status, _, body) = http(addr, "POST", &close_path, Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 200, "{body}");
    let closed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(closed["closed"], true);
    let (status, _, _) = http(addr, "GET", url, None, None).await;
    assert_eq!(status, 404, "吊销后静态资源必须立即失效");
    let (status, _, _) = http(addr, "POST", &close_path, Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 404, "重复吊销按无效 session 处理");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn ui_rpc_native_call_enforces_permission_runtime_caps_and_sanitized_audit() {
    use mhop_plugin::PluginStore;
    use mhop_rpc::{NativeCallError, NativeCallHandler};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct FakeNative {
        calls: Mutex<Vec<(String, String)>>,
        stopped: AtomicUsize,
    }
    impl NativeCallHandler for FakeNative {
        fn call_native(
            &self,
            plugin_id: &str,
            tool: &str,
            _arguments: Value,
        ) -> Result<Value, NativeCallError> {
            self.calls
                .lock()
                .unwrap()
                .push((plugin_id.to_string(), tool.to_string()));
            if tool == "huge_result" {
                return Ok(serde_json::json!({ "blob": "x".repeat(300 * 1024) }));
            }
            if tool == "fail_tool" {
                return Err(NativeCallError::new("companion_error", "boom"));
            }
            Ok(serde_json::json!({ "ok": true, "tool": tool }))
        }
        fn stop_plugin(&self, _plugin_id: &str) {
            self.stopped.fetch_add(1, Ordering::SeqCst);
        }
        fn stop_all(&self) {}
    }

    let data = unique_dir("native-call");
    // 1) 安装一个带 UI 的 native-companion 插件
    let pkg = data.join("pkg-native");
    std::fs::create_dir_all(pkg.join("ui")).unwrap();
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::write(pkg.join("bin/companion.bin"), b"dummy").unwrap();
    std::fs::write(pkg.join("ui/index.html"), "<html>native</html>").unwrap();
    std::fs::write(
        pkg.join("mhop-plugin.toml"),
        r#"manifest_version = 1
id = "com.mobihop.native-test"
name = "Native Test"
version = "0.1.0"
author = "test"
license = "Apache-2.0"
plugin_type = "application-adapter"
runtime = "native-companion"
entrypoint = "bin/companion.bin"
supported_os = ["windows", "linux", "macos"]

[ui]
index = "ui/index.html"
title = "Native"

[permissions]
native_rpc = true
"#,
    )
    .unwrap();
    let store = PluginStore::new(&data);
    store.install(&pkg).unwrap();
    store
        .enable("com.mobihop.native-test", true, &[], true)
        .unwrap();

    // 再安装一个无 native.rpc 权限的普通插件
    install_plugin(&data, PLUGIN, true).await;

    let state = test_state(&data);
    let fake = Arc::new(FakeNative {
        calls: Mutex::new(Vec::new()),
        stopped: AtomicUsize::new(0),
    });
    state.attach_native_handler(fake.clone());
    let addr = spawn_server(state).await;

    // 2) 未授予 native.rpc 的插件调 native.call 必须 -32003 含权限名
    let s_no_perm = create_session(addr, PLUGIN).await;
    let tok_no_perm = s_no_perm["session"].as_str().unwrap();
    let res = rpc(
        addr,
        PLUGIN,
        tok_no_perm,
        "native.call",
        serde_json::json!({ "tool": "desktop_status", "arguments": {} }),
    )
    .await;
    assert_eq!(res["error"]["code"], -32003);
    assert!(res["error"]["message"]
        .as_str()
        .unwrap()
        .contains("native.rpc"));

    // 3) 合法 native-companion 插件调用成功，不回显/不泄露参数
    let s_ok = create_session(addr, "com.mobihop.native-test").await;
    let tok_ok = s_ok["session"].as_str().unwrap();
    let res = rpc(
        addr,
        "com.mobihop.native-test",
        tok_ok,
        "native.call",
        serde_json::json!({ "tool": "desktop_status", "arguments": { "invite": "mrd1.secret-should-not-log" } }),
    )
    .await;
    assert_eq!(res["result"]["ok"], true);
    assert_eq!(res["result"]["tool"], "desktop_status");
    assert_eq!(fake.calls.lock().unwrap().len(), 1);

    // 4) 非法 tool 名必须 -32602 拒绝，不触达 handler
    let bad_tool = rpc(
        addr,
        "com.mobihop.native-test",
        tok_ok,
        "native.call",
        serde_json::json!({ "tool": "bad;rm -rf", "arguments": {} }),
    )
    .await;
    assert_eq!(bad_tool["error"]["code"], -32602);
    assert_eq!(fake.calls.lock().unwrap().len(), 1);

    // 5) 超过 256 KiB 的结果必须 -32005 拒绝
    let huge = rpc(
        addr,
        "com.mobihop.native-test",
        tok_ok,
        "native.call",
        serde_json::json!({ "tool": "huge_result", "arguments": {} }),
    )
    .await;
    assert_eq!(huge["error"]["code"], -32005);

    // 6) Companion 错误透传结构化错误码
    let err_res = rpc(
        addr,
        "com.mobihop.native-test",
        tok_ok,
        "native.call",
        serde_json::json!({ "tool": "fail_tool", "arguments": {} }),
    )
    .await;
    assert_eq!(err_res["error"]["code"], -32002);
    assert!(err_res["error"]["message"]
        .as_str()
        .unwrap()
        .contains("companion_error"));

    // 7) 停用插件必须触发 stop_plugin 清理 Companion
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/plugins/com.mobihop.native-test/disable",
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(fake.stopped.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&data);
}

/// RD18-fix：Companion 的**工具级失败**（`ok:false`）绝不能在审计里被记成 "ok"。
///
/// 「开启本机被控」失败是最典型的场景：控制面把 `ok:false` 原样透给面板，
/// 审计也必须如实记成失败，否则日志会显示成功而实际没开起来。
#[tokio::test]
async fn ui_rpc_native_call_tool_failure_is_not_audited_as_success() {
    use mhop_rpc::events::EventLog;
    use mhop_rpc::{NativeCallError, NativeCallHandler};

    struct FailingNative;
    impl NativeCallHandler for FailingNative {
        fn call_native(
            &self,
            _plugin_id: &str,
            tool: &str,
            _arguments: Value,
        ) -> Result<Value, NativeCallError> {
            if tool == "desktop_host_start" {
                return Ok(serde_json::json!({
                    "ok": false,
                    "code": "not_interactive_session",
                    "message": "session 0 采集不可用",
                }));
            }
            Ok(serde_json::json!({ "ok": true, "tool": tool }))
        }
        fn stop_plugin(&self, _plugin_id: &str) {}
        fn stop_all(&self) {}
    }

    let data = unique_dir("native-call-audit");
    let pkg = data.join("pkg-native-audit");
    std::fs::create_dir_all(pkg.join("ui")).unwrap();
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::write(pkg.join("bin/companion.bin"), b"dummy").unwrap();
    std::fs::write(pkg.join("ui/index.html"), "<html>native</html>").unwrap();
    std::fs::write(
        pkg.join("mhop-plugin.toml"),
        r#"manifest_version = 1
id = "com.mobihop.native-audit"
name = "Native Audit"
version = "0.1.0"
author = "test"
license = "Apache-2.0"
plugin_type = "application-adapter"
runtime = "native-companion"
entrypoint = "bin/companion.bin"
supported_os = ["windows", "linux", "macos"]

[ui]
index = "ui/index.html"
title = "Native"

[permissions]
native_rpc = true
"#,
    )
    .unwrap();
    let store = PluginStore::new(&data);
    store.install(&pkg).unwrap();
    store
        .enable("com.mobihop.native-audit", true, &[], true)
        .unwrap();

    let state = test_state(&data);
    let log = EventLog::new(256);
    state.attach_event_log(log.clone());
    state.attach_native_handler(Arc::new(FailingNative));
    let addr = spawn_server(state).await;

    let session = create_session(addr, "com.mobihop.native-audit").await;
    let token = session["session"].as_str().unwrap();
    let res = rpc(
        addr,
        "com.mobihop.native-audit",
        token,
        "native.call",
        serde_json::json!({ "tool": "desktop_host_start", "arguments": {} }),
    )
    .await;

    // 1) 面板拿到的必须是失败本身（ok:false + 稳定错误码），不是成功。
    assert_eq!(res["result"]["ok"], false, "{res}");
    assert_eq!(res["result"]["code"], "not_interactive_session", "{res}");

    // 2) 审计里不得出现 "ok"，必须出现失败记录。
    let events = log.snapshot(64, None, &[]);
    let messages: Vec<String> = events
        .iter()
        .map(|event| event.message.clone())
        .filter(|message| message.contains("native.call"))
        .collect();
    assert!(
        !messages.iter().any(|message| message.contains(" ok (")),
        "工具级失败不得被审计成成功：{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("failed in tool: not_interactive_session")),
        "审计必须如实记录失败与错误码：{messages:?}"
    );

    let _ = std::fs::remove_dir_all(&data);
}

struct StaticEdgeConfigStore {
    snap: mhop_rpc::config::NodeConfigSnapshot,
}

impl mhop_rpc::config::NodeConfigStore for StaticEdgeConfigStore {
    fn read(
        &self,
    ) -> Result<mhop_rpc::config::NodeConfigSnapshot, mhop_rpc::config::ConfigStoreError> {
        Ok(self.snap.clone())
    }
    fn validate(
        &self,
        _update: &mhop_rpc::config::NodeConfigUpdate,
    ) -> Result<mhop_rpc::config::NodeConfigValidation, mhop_rpc::config::ConfigStoreError> {
        Ok(mhop_rpc::config::NodeConfigValidation {
            valid: true,
            errors: Vec::new(),
        })
    }
    fn apply(
        &self,
        _update: mhop_rpc::config::NodeConfigUpdate,
        _expected_revision: &str,
    ) -> Result<mhop_rpc::config::NodeConfigSnapshot, mhop_rpc::config::ConfigStoreError> {
        Ok(self.snap.clone())
    }
    fn rollback(
        &self,
        _expected_revision: &str,
    ) -> Result<mhop_rpc::config::NodeConfigSnapshot, mhop_rpc::config::ConfigStoreError> {
        Ok(self.snap.clone())
    }
}

fn edge_test_snapshot(
    mode: &str,
    url: Option<&str>,
    ip: Option<&str>,
) -> mhop_rpc::config::NodeConfigSnapshot {
    mhop_rpc::config::NodeConfigSnapshot {
        revision: "rev-1".into(),
        network_name: "test-net".into(),
        node_alias: None,
        listen: "0.0.0.0:51820".into(),
        tcp_listen: None,
        virtual_ipv4: Some("10.77.0.1/24".into()),
        virtual_ipv6: None,
        virtual_ipv4_auto: false,
        seeds: Vec::new(),
        relays: Vec::new(),
        psk_configured: true,
        relay_token_configured: false,
        updated_at_ms: Some(1),
        rollback_available: false,
        live_apply: None,
        mtu: 1384,
        port_mapping: "off".into(),
        port_mapping_lease_secs: None,
        port_mapping_gateway: None,
        unified_tunnel: false,
        exit_capability: None,
        exit_fail_mode: None,
        exit_proxy_endpoint: None,
        exit_quota_bytes: None,
        exit_quota_flows: None,
        exit_node: None,
        control_endpoint: None,
        control_enrollment_configured: false,
        edge_url: url.map(str::to_string),
        edge_connect_ip: ip.map(str::to_string),
        edge_mode: Some(mode.into()),
        edge_connect_ip_mode: Some("autoDns".into()),
        edge_official_available: false,
        monitoring_enabled: false,
        monitoring_endpoint: None,
        monitoring_token_configured: false,
        monitoring_interval_secs: 30,
        static_routes: Vec::new(),
        advertise_subnets: Vec::new(),
        gateway_mode: None,
        gateway_lan_ip: None,
        gateway_lan_interface: None,
        dns_upstreams: Vec::new(),
    }
}

#[tokio::test]
async fn relay_edge_config_get_requires_network_read_and_never_leaks_official_domain() {
    let data = unique_dir("edge-config-get");
    install_plugin(&data, PLUGIN, false).await;
    install_plugin_with(&data, PLUGIN_C, &["network_read = true"]).await;

    let custom_snap = edge_test_snapshot(
        "custom",
        Some("wss://my-relay.example.com:8443"),
        Some("104.16.8.8"),
    );
    let state = test_state(&data);
    state.attach_config_store(Arc::new(StaticEdgeConfigStore { snap: custom_snap }));
    let addr = spawn_server(state.clone()).await;

    // PLUGIN 无 network.read -> -32003。
    let s_a = create_session(addr, PLUGIN).await;
    let ta = s_a["session"].as_str().unwrap();
    let denied = rpc(
        addr,
        PLUGIN,
        ta,
        "relay.edge_config.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(denied["error"]["code"], -32003, "{denied}");

    // PLUGIN_C 有 network.read -> custom 模式回传自建域名/固定 IP/目标端口供优选页预填。
    let s_c = create_session(addr, PLUGIN_C).await;
    let tc = s_c["session"].as_str().unwrap();
    let got = rpc(
        addr,
        PLUGIN_C,
        tc,
        "relay.edge_config.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(got["result"]["isCustom"], true, "{got}");
    assert_eq!(got["result"]["targetDomain"], "my-relay.example.com");
    assert_eq!(got["result"]["port"], 8443);
    assert_eq!(got["result"]["edgeConnectIp"], "104.16.8.8");

    // 切到官方模式（并故意残留毒化 url/ip 字段）：Host API 绝不回传官方域名或 IP。
    let official_snap = edge_test_snapshot(
        "official",
        Some("wss://official-poison-domain.example"),
        Some("104.77.77.77"),
    );
    let state_off = test_state(&data);
    state_off.attach_config_store(Arc::new(StaticEdgeConfigStore {
        snap: official_snap,
    }));
    let addr_off = spawn_server(state_off).await;
    let s_off = create_session(addr_off, PLUGIN_C).await;
    let t_off = s_off["session"].as_str().unwrap();
    let got_off = rpc(
        addr_off,
        PLUGIN_C,
        t_off,
        "relay.edge_config.get",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(got_off["result"]["mode"], "official", "{got_off}");
    assert_eq!(got_off["result"]["isCustom"], false);
    assert!(got_off["result"]["edgeUrl"].is_null());
    assert!(got_off["result"]["edgeConnectIp"].is_null());
    assert!(got_off["result"]["targetDomain"].is_null());
    let raw_text = got_off.to_string();
    assert!(
        !raw_text.contains("official-poison-domain"),
        "官方域名不得泄露：{raw_text}"
    );
    assert!(
        !raw_text.contains("104.77.77.77"),
        "官方 IP 不得泄露：{raw_text}"
    );

    let _ = std::fs::remove_dir_all(&data);
}
