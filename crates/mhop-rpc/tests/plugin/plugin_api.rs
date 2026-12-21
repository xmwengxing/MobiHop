//! Phase B-2：插件生命周期写入 API 的真实 axum 集成测试。
//!
//! 覆盖：鉴权、路径/上传两种安装来源、启用授权的 fail-closed、授权更新、
//! 停用、卸载确认、UI session 续期，以及安装成功后广播 `plugin` WebSocket 事件。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mhop_plugin::signature::{encode_public_key, encode_signature_record};
use mhop_plugin::{package_hash, TrustStore};
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::model::WsEvent;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "phase-b2-api-token";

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
        "phase-b-net".into()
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
        vec![("10.78.0.1/32".parse().unwrap(), self.node_id)]
    }

    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

fn unique_dir(label: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("mh-rpc-plugin-api-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn manifest(id: &str, version: &str) -> String {
    format!(
        "manifest_version = 1\nid = \"{id}\"\nname = \"API Test\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\nnetwork_read = true\n"
    )
}

fn write_package(dir: &Path, id: &str) -> PathBuf {
    let root = dir.join(format!("src-{id}"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("mhop-plugin.toml"), manifest(id, "1.0.0")).unwrap();
    std::fs::write(root.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
    root
}

fn test_state(data_dir: &Path) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.78.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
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

fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|error| panic!("invalid json {body}: {error}"))
}

async fn post(addr: SocketAddr, path: &str, body: &str) -> (u16, Value) {
    let (status, _, text) = http(addr, "POST", path, Some(TOKEN), Some(body)).await;
    (status, json(&text))
}

#[tokio::test]
async fn lifecycle_routes_require_bearer_token() {
    let data = unique_dir("auth");
    let addr = spawn_server(test_state(&data)).await;
    let source = write_package(&data, "com.example.auth");
    let body = serde_json::json!({ "path": source.to_string_lossy() }).to_string();

    for (method, path) in [
        ("POST", "/api/v1/plugins".to_string()),
        ("POST", "/api/v1/plugins/x/enable".to_string()),
        ("POST", "/api/v1/plugins/x/disable".to_string()),
        ("PUT", "/api/v1/plugins/x/grants".to_string()),
        // P14：boot-load 也必须先鉴权再解析请求体（旧实现在 Json 提取阶段就返回 422）。
        ("PUT", "/api/v1/plugins/x/boot-load".to_string()),
        ("GET", "/api/v1/plugins/x/config".to_string()),
        ("PUT", "/api/v1/plugins/x/config".to_string()),
        ("DELETE", "/api/v1/plugins/x?confirm=true".to_string()),
        ("POST", "/api/v1/plugins/x/ui-session/abc/renew".to_string()),
    ] {
        let (status, _, _) = http(addr, method, &path, None, Some(&body)).await;
        assert_eq!(status, 401, "{method} {path} must require auth");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn install_enable_grants_disable_remove_roundtrip() {
    let data = unique_dir("roundtrip");
    let source = write_package(&data, "com.example.lifecycle");
    let state = test_state(&data);
    let mut events = state.events.subscribe();
    let addr = spawn_server(state).await;

    let body = serde_json::json!({ "path": source.to_string_lossy() }).to_string();
    let (status, installed) = post(addr, "/api/v1/plugins", &body).await;
    assert_eq!(status, 200, "{installed}");
    assert_eq!(installed["plugin"]["id"], "com.example.lifecycle");
    assert_eq!(installed["plugin"]["state"], "installed");
    assert_eq!(installed["plugin"]["trust"], "unverified");
    assert!(installed["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line.as_str().unwrap_or_default().contains("未签名")));

    let event = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv())
        .await
        .expect("install must broadcast a plugin event")
        .unwrap();
    assert!(matches!(
        event,
        WsEvent::Plugin { ref action, ref plugin_id, .. }
        if action == "install" && plugin_id == "com.example.lifecycle"
    ));

    // 未签名包不允许直接启用，也不能用“少授权”偷偷放行。
    let (status, error) = post(
        addr,
        "/api/v1/plugins/com.example.lifecycle/enable",
        r#"{"grantAll":true}"#,
    )
    .await;
    assert_eq!(status, 403, "{error}");
    let (status, error) = post(
        addr,
        "/api/v1/plugins/com.example.lifecycle/enable",
        r#"{"grants":["network.read"],"allowUnsigned":true}"#,
    )
    .await;
    assert_eq!(status, 200, "{error}");
    assert_eq!(error["plugin"]["state"], "enabled");

    // 显式撤销授权后再启用必须失败（fail closed）。
    let (status, _, text) = http(
        addr,
        "PUT",
        "/api/v1/plugins/com.example.lifecycle/grants",
        Some(TOKEN),
        Some(r#"{"grants":[],"allowUnsigned":true}"#),
    )
    .await;
    assert_eq!(status, 400, "{text}");

    let (status, _, text) = http(
        addr,
        "POST",
        "/api/v1/plugins/com.example.lifecycle/disable",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(json(&text)["plugin"]["state"], "disabled");

    // 卸载必须显式确认。
    let (status, _, _) = http(
        addr,
        "DELETE",
        "/api/v1/plugins/com.example.lifecycle",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _, text) = http(
        addr,
        "DELETE",
        "/api/v1/plugins/com.example.lifecycle?confirm=true",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{text}");
    assert!(!data.join("plugins/packages/com.example.lifecycle").exists());
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn plugin_config_route_reads_writes_and_rejects_invalid_values() {
    let data = unique_dir("config");
    let source = write_package(&data, "com.example.config-api");
    let mut manifest = manifest("com.example.config-api", "1.0.0");
    manifest.push_str(
        "\n[config]\nschema_version = 1\n\n[[config.items]]\nkey = \"mode\"\ntype = \"enum\"\noptions = [\"fast\", \"safe\"]\ndefault = \"fast\"\n\n[[config.items]]\nkey = \"limit\"\ntype = \"number\"\nmin = 1\nmax = 100\ndefault = 10\n",
    );
    std::fs::write(source.join("mhop-plugin.toml"), manifest).unwrap();
    let addr = spawn_server(test_state(&data)).await;

    // 未安装时读取配置返回 404，不能返回伪造默认值。
    let (status, _, _) = http(
        addr,
        "GET",
        "/api/v1/plugins/com.example.config-api/config",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404);

    let body = serde_json::json!({ "path": source.to_string_lossy() }).to_string();
    let (status, installed) = post(addr, "/api/v1/plugins", &body).await;
    assert_eq!(status, 200, "{installed}");
    assert_eq!(installed["plugin"]["hasConfig"], true);

    let (status, _, text) = http(
        addr,
        "GET",
        "/api/v1/plugins/com.example.config-api/config",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{text}");
    let read = json(&text);
    assert_eq!(read["schemaVersion"], 1);
    assert_eq!(read["items"].as_array().unwrap().len(), 2);
    assert_eq!(read["values"]["mode"], "fast");
    assert_eq!(read["values"]["limit"], 10);

    let (status, _, text) = http(
        addr,
        "PUT",
        "/api/v1/plugins/com.example.config-api/config",
        Some(TOKEN),
        Some(r#"{"values":{"mode":"safe","limit":42}}"#),
    )
    .await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(json(&text)["values"]["mode"], "safe");
    let config_path = data.join("plugins/config/com.example.config-api.json");
    let before = std::fs::read(&config_path).unwrap();

    // 类型/范围错误整体拒绝，磁盘不变。
    for invalid in [
        r#"{"values":{"mode":"turbo"}}"#,
        r#"{"values":{"limit":101}}"#,
        r#"{"values":{"unknown":true}}"#,
    ] {
        let (status, _, text) = http(
            addr,
            "PUT",
            "/api/v1/plugins/com.example.config-api/config",
            Some(TOKEN),
            Some(invalid),
        )
        .await;
        assert_eq!(status, 400, "{invalid}: {text}");
        assert_eq!(std::fs::read(&config_path).unwrap(), before);
    }

    // 不允许把服务端未声明的字段塞进请求体。
    let (status, _, _) = http(
        addr,
        "PUT",
        "/api/v1/plugins/com.example.config-api/config",
        Some(TOKEN),
        Some(r#"{"values":{},"secret":"x"}"#),
    )
    .await;
    assert_eq!(status, 400);

    // 没有 [config] 的插件不提供配置端点。
    let plain = write_package(&data, "com.example.no-config");
    let body = serde_json::json!({ "path": plain.to_string_lossy() }).to_string();
    let (status, _) = post(addr, "/api/v1/plugins", &body).await;
    assert_eq!(status, 200);
    let (status, _, _) = http(
        addr,
        "GET",
        "/api/v1/plugins/com.example.no-config/config",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn upload_path_installs_and_signed_packages_need_no_override() {
    let data = unique_dir("upload");
    let source = write_package(&data, "com.example.upload");

    // 先按“浏览器上传”的方式计算包哈希并签名（与 CLI/桌面端同一套 minisign 记录）。
    let key = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let key_id = [0xAB; 8];
    let hash = package_hash(&source).unwrap();
    let signature = {
        use ed25519_dalek::Signer;
        key.sign(hash.as_bytes())
    };
    let public_key = encode_public_key(&key_id, &key.verifying_key().to_bytes());
    let record = encode_signature_record(&key_id, &signature.to_bytes(), false);
    let mut manifest = manifest("com.example.upload", "1.0.0");
    manifest.push_str(&format!(
        "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{public_key}\"\nsignature = \"{record}\"\nhash = \"{hash}\"\n"
    ));
    TrustStore::new(&data).add_key(&public_key, "ci").unwrap();

    let files = serde_json::json!({
        "files": [
            {
                "path": "mhop-plugin.toml",
                "contentBase64": STANDARD.encode(manifest.as_bytes()),
            },
            {
                "path": "plugin.wasm",
                "contentBase64": STANDARD.encode(b"\0asm\x01\0\0\0"),
            }
        ]
    })
    .to_string();

    let addr = spawn_server(test_state(&data)).await;
    let (status, installed) = post(addr, "/api/v1/plugins", &files).await;
    assert_eq!(status, 200, "{installed}");
    assert_eq!(installed["plugin"]["trust"], "signed");
    assert_eq!(
        installed["plugin"]["signatureKeyId"].as_str().unwrap(),
        mhop_plugin::key_id_hex(&key_id)
    );

    let (status, enabled) = post(
        addr,
        "/api/v1/plugins/com.example.upload/enable",
        r#"{"grantAll":true}"#,
    )
    .await;
    assert_eq!(status, 200, "{enabled}");
    assert_eq!(enabled["plugin"]["state"], "enabled");
    assert!(enabled["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line.as_str().unwrap_or_default().contains("签名已验证")));

    // 上传路径穿越必须被拒绝，且不能留下任何插件。
    let evil = serde_json::json!({
        "files": [
            { "path": "../escape.toml", "contentBase64": STANDARD.encode(b"x") },
        ]
    })
    .to_string();
    let (status, error) = post(addr, "/api/v1/plugins", &evil).await;
    assert_eq!(status, 403, "{error}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn install_rejects_missing_or_relative_source() {
    let data = unique_dir("source");
    let addr = spawn_server(test_state(&data)).await;
    let (status, error) = post(addr, "/api/v1/plugins", "{}").await;
    assert_eq!(status, 400, "{error}");
    let (status, error) = post(addr, "/api/v1/plugins", r#"{"path":"examples/plugins"}"#).await;
    assert_eq!(status, 400, "{error}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn ui_session_renewal_extends_and_tracks_plugin_state() {
    let data = unique_dir("renew");
    let source = write_package(&data, "com.example.renew");
    std::fs::create_dir_all(source.join("ui")).unwrap();
    let mut manifest = manifest("com.example.renew", "1.0.0");
    manifest.push_str("\n[ui]\nindex = \"ui/index.html\"\ntitle = \"Renew\"\n");
    std::fs::write(source.join("mhop-plugin.toml"), manifest).unwrap();
    std::fs::write(source.join("ui/index.html"), "<!doctype html><html></html>").unwrap();

    let addr = spawn_server(test_state(&data)).await;
    let body = serde_json::json!({ "path": source.to_string_lossy() }).to_string();
    let (status, error) = post(addr, "/api/v1/plugins", &body).await;
    assert_eq!(status, 200, "{error}");
    let (status, error) = post(
        addr,
        "/api/v1/plugins/com.example.renew/enable",
        r#"{"grantAll":true,"allowUnsigned":true}"#,
    )
    .await;
    assert_eq!(status, 200, "{error}");

    let (status, _, text) = http(
        addr,
        "POST",
        "/api/v1/plugins/com.example.renew/ui-session",
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200, "{text}");
    let session = json(&text);
    let token = session["session"].as_str().unwrap().to_string();
    let before = session["expiresAtMs"].as_u64().unwrap();

    let renew_path = format!("/api/v1/plugins/com.example.renew/ui-session/{token}/renew");
    let (status, _, text) = http(addr, "POST", &renew_path, Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 200, "{text}");
    let renewed = json(&text);
    assert!(renewed["expiresAtMs"].as_u64().unwrap() >= before);

    // 停用后不能续期；重新启用后同一个 session 仍绑定原插件。
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/plugins/com.example.renew/disable",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, _) = http(addr, "POST", &renew_path, Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 403);

    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/plugins/com.example.renew/enable",
        Some(TOKEN),
        Some(r#"{"grantAll":true,"allowUnsigned":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, text) = http(addr, "POST", &renew_path, Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 200, "{text}");
    let _ = std::fs::remove_dir_all(&data);
}

// ===== P14 回归测试（插件生命周期：升级 id 校验 / 变更响应补全 / 升级停旧 Companion） =====

fn write_companion_package(dir: &Path, version: &str) -> PathBuf {
    let root = dir.join(format!("native-{version}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(
        root.join("mhop-plugin.toml"),
        format!(
            "manifest_version = 1\nid = \"com.example.native-upgrade\"\nname = \"Native Upgrade\"\n\
             version = \"{version}\"\nplugin_type = \"application-adapter\"\n\
             runtime = \"native-companion\"\nentrypoint = \"bin/demo.exe\"\n\
             supported_os = [\"windows\", \"linux\", \"macos\"]\n\n[permissions]\nnative_rpc = true\n"
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("bin/demo.exe"),
        format!("demo-{version}").as_bytes(),
    )
    .unwrap();
    root
}

struct ToggleNative {
    running: std::sync::atomic::AtomicBool,
    stopped: std::sync::atomic::AtomicUsize,
}

impl mhop_rpc::NativeCallHandler for ToggleNative {
    fn call_native(
        &self,
        _plugin_id: &str,
        _tool: &str,
        _arguments: serde_json::Value,
    ) -> Result<serde_json::Value, mhop_rpc::NativeCallError> {
        Ok(serde_json::json!({ "ok": true }))
    }
    fn stop_plugin(&self, _plugin_id: &str) {
        self.running
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.stopped
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn stop_all(&self) {}
    fn companion_status(&self, _plugin_id: &str) -> u8 {
        if self.running.load(std::sync::atomic::Ordering::SeqCst) {
            1
        } else {
            0
        }
    }
}

#[tokio::test]
async fn upgrade_rejects_package_id_mismatch_before_mutating() {
    let data = unique_dir("upgrade-mismatch");
    let a_v1 = write_package(&data, "com.example.alpha");
    let b_v1 = write_package(&data, "com.example.beta");
    let addr = spawn_server(test_state(&data)).await;
    for pkg in [&a_v1, &b_v1] {
        let body = serde_json::json!({ "path": pkg.to_string_lossy() }).to_string();
        let (status, installed) = post(addr, "/api/v1/plugins", &body).await;
        assert_eq!(status, 200, "{installed}");
    }
    // 准备一个 beta 2.0.0 包，却通过 alpha 的路径提交升级。
    let b_v2 = data.join("beta-v2");
    std::fs::create_dir_all(&b_v2).unwrap();
    std::fs::write(
        b_v2.join("mhop-plugin.toml"),
        manifest("com.example.beta", "2.0.0"),
    )
    .unwrap();
    std::fs::write(b_v2.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();

    let body = serde_json::json!({ "path": b_v2.to_string_lossy() }).to_string();
    let (status, error) = post(addr, "/api/v1/plugins/com.example.alpha/upgrade", &body).await;
    assert_eq!(status, 400, "包 id 与路径 id 不一致必须 400: {error}");
    assert!(error["message"]
        .as_str()
        .unwrap_or_default()
        .contains("does not match"));

    // 关键回归：beta 不能被「先升级再报错」——旧实现会在校验前把 beta 升到 2.0.0。
    let (status, _, detail) = http(
        addr,
        "GET",
        "/api/v1/plugins/com.example.beta",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(
        json(&detail)["plugin"]["version"],
        "1.0.0",
        "id 不匹配的升级请求不得改动任何插件"
    );
    let (status, _, alpha) = http(
        addr,
        "GET",
        "/api/v1/plugins/com.example.alpha",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{alpha}");
    assert_eq!(json(&alpha)["plugin"]["version"], "1.0.0");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn mutation_responses_are_enriched_and_upgrade_stops_old_companion() {
    let data = unique_dir("native-upgrade");
    let v1 = write_companion_package(&data, "1.0.0");
    let state = test_state(&data);
    let native = Arc::new(ToggleNative {
        running: std::sync::atomic::AtomicBool::new(true),
        stopped: std::sync::atomic::AtomicUsize::new(0),
    });
    state.attach_native_handler(native.clone());
    let addr = spawn_server(state).await;

    let body = serde_json::json!({ "path": v1.to_string_lossy() }).to_string();
    let (status, installed) = post(addr, "/api/v1/plugins", &body).await;
    assert_eq!(status, 200, "{installed}");
    let (status, enabled) = post(
        addr,
        "/api/v1/plugins/com.example.native-upgrade/enable",
        r#"{"grantAll":true,"allowUnsigned":true}"#,
    )
    .await;
    assert_eq!(status, 200, "{enabled}");
    // 旧实现 mutation 用 PluginSummary::from_installed：runtimeAttached=false、runtimeState="unknown"。
    assert_eq!(enabled["plugin"]["runtimeAttached"], true, "{enabled}");
    assert_eq!(enabled["plugin"]["runtimeState"], "running", "{enabled}");
    assert_eq!(enabled["plugin"]["entrypointPresent"], true, "{enabled}");
    assert_eq!(native.stopped.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 升级到 2.0.0：必须停旧 Companion 一次，响应仍带补全后的运行时字段。
    let v2 = write_companion_package(&data, "2.0.0");
    let body = serde_json::json!({ "path": v2.to_string_lossy() }).to_string();
    let (status, upgraded) = post(
        addr,
        "/api/v1/plugins/com.example.native-upgrade/upgrade",
        &body,
    )
    .await;
    assert_eq!(status, 200, "{upgraded}");
    assert_eq!(upgraded["plugin"]["version"], "2.0.0");
    assert_eq!(native.stopped.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(upgraded["plugin"]["runtimeAttached"], true, "{upgraded}");
    assert_eq!(upgraded["plugin"]["runtimeState"], "stopped", "{upgraded}");
    let _ = std::fs::remove_dir_all(&data);
}
