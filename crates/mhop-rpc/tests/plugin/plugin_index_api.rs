//! Phase E-2: static index -> signed bundle -> install/upgrade over the real HTTP API.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mhop_plugin::signature::{encode_public_key, encode_signature_record};
use mhop_plugin::{package_hash, TrustStore};
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::model::WsEvent;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::{NativeCallError, NativeCallHandler};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "phase-e2-index-token";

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
        "phase-e2".into()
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
        vec![("10.79.0.1/32".parse().unwrap(), self.node_id)]
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mh-e2-index-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn manifest(id: &str, version: &str, signature: &str) -> String {
    format!(
        "manifest_version = 1\nid = \"{id}\"\nname = \"Index Demo\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\n\n[permissions]\nnetwork_read = true\n{signature}"
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Build one signed release and return `(bundle JSON bytes, bundle SHA-256)`.
fn signed_release(
    data: &Path,
    id: &str,
    version: &str,
    key: &ed25519_dalek::SigningKey,
    key_id: &[u8; 8],
    public_key: &str,
) -> (Vec<u8>, String) {
    let root = data.join(format!("release-{id}-{version}"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("mhop-plugin.toml"), manifest(id, version, "")).unwrap();
    std::fs::write(root.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
    let hash = package_hash(&root).unwrap();
    let signature = {
        use ed25519_dalek::Signer;
        key.sign(hash.as_bytes())
    };
    let record = encode_signature_record(key_id, &signature.to_bytes(), false);
    let signature_block = format!(
        "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{public_key}\"\nsignature = \"{record}\"\nhash = \"{hash}\"\n"
    );
    let manifest = manifest(id, version, &signature_block);
    std::fs::write(root.join("mhop-plugin.toml"), manifest.as_bytes()).unwrap();

    let files = vec![
        ("mhop-plugin.toml".to_string(), manifest.as_bytes().to_vec()),
        ("plugin.wasm".to_string(), b"\0asm\x01\0\0\0".to_vec()),
    ];
    let files: Vec<Value> = files
        .into_iter()
        .map(|(path, bytes)| {
            json!({
                "path": path,
                "contentBase64": STANDARD.encode(&bytes),
                "sha256": sha256_hex(&bytes),
            })
        })
        .collect();
    let bundle = json!({
        "schemaVersion": 1,
        "id": id,
        "version": version,
        "files": files,
    });
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let hash = sha256_hex(&bytes);
    (bytes, hash)
}

fn index(entries: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "name": "MobiHop Test Plugins",
        "plugins": entries,
    }))
    .unwrap()
}

fn entry(id: &str, version: &str, hash: &str, file: &str) -> Value {
    json!({
        "id": id,
        "name": "Index Demo",
        "version": version,
        "description": "indexed test plugin",
        "publisher": "ci",
        "permissions": ["network.read"],
        "packageUrl": file,
        "packageSha256": hash,
    })
}

#[tokio::test]
async fn bundled_only_plugin_is_filtered_and_remote_install_is_blocked() {
    let data = unique_dir("bundled-only");
    let relay_id = "com.mobihop.relay-deploy";
    let relay_hash = sha256_hex(b"relay-package-placeholder");
    let other_hash = sha256_hex(b"other-package-placeholder");
    let files = Arc::new(Mutex::new(HashMap::from([(
        "/index.json".to_string(),
        index(vec![
            entry(relay_id, "0.1.0", &relay_hash, "relay.json"),
            entry("com.example.other", "1.0.0", &other_hash, "other.json"),
        ]),
    )])));
    let static_addr = spawn_static(files).await;
    let state = test_state(&data);
    let api = spawn_api(state).await;
    let source = format!("http://{static_addr}/index.json");
    let query = format!("/api/v1/plugin-index?url={}", urlencoding(&source));

    let (status, catalog) = http(api, "GET", &query, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{catalog}");
    let ids: Vec<&str> = catalog["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["com.example.other"],
        "内置专属插件不得作为同名市场条目展示：{catalog}"
    );

    // 即便旧索引残留且指定不存在的包哈希，也应在拉 npm / 下载前直接明确拒绝。
    let install = json!({
        "sourceUrl": source,
        "pluginId": relay_id,
        "expectedPackageSha256": relay_hash,
    });
    let (status, body) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-index",
        Some(TOKEN),
        Some(&install.to_string()),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("内置目录"),
        "错误信息应指引使用内置目录卡片：{body}"
    );
}

type StaticFiles = Arc<Mutex<HashMap<String, Vec<u8>>>>;

async fn spawn_static(files: StaticFiles) -> SocketAddr {
    async fn serve(State(files): State<StaticFiles>, uri: Uri) -> Response {
        match files.lock().unwrap().get(uri.path()) {
            Some(bytes) => {
                ([(header::CONTENT_TYPE, "application/json")], bytes.clone()).into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }
    let app = axum::Router::new().fallback(serve).with_state(files);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn test_state(data_dir: &Path) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.79.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_plugins(data_dir);
    state
}

async fn spawn_api(state: Arc<ApiState>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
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
) -> (u16, Value) {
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
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

struct CountingNative {
    stopped: AtomicUsize,
}

impl NativeCallHandler for CountingNative {
    fn call_native(
        &self,
        _plugin_id: &str,
        _tool: &str,
        _arguments: Value,
    ) -> Result<Value, NativeCallError> {
        Ok(json!({ "ok": true }))
    }
    fn stop_plugin(&self, _plugin_id: &str) {
        self.stopped.fetch_add(1, Ordering::SeqCst);
    }
    fn stop_all(&self) {}
}

#[tokio::test]
async fn index_installs_then_upgrades_signed_release() {
    let data = unique_dir("roundtrip");
    let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
    let key_id = [0x42; 8];
    let public_key = encode_public_key(&key_id, &key.verifying_key().to_bytes());
    TrustStore::new(&data).add_key(&public_key, "ci").unwrap();
    let (bundle_v1, hash_v1) = signed_release(
        &data,
        "com.example.indexed",
        "1.0.0",
        &key,
        &key_id,
        &public_key,
    );
    let (bundle_v2, hash_v2) = signed_release(
        &data,
        "com.example.indexed",
        "1.1.0",
        &key,
        &key_id,
        &public_key,
    );
    let files = Arc::new(Mutex::new(HashMap::from([
        (
            "/index.json".to_string(),
            index(vec![entry(
                "com.example.indexed",
                "1.0.0",
                &hash_v1,
                "demo-1.0.0.json",
            )]),
        ),
        ("/demo-1.0.0.json".to_string(), bundle_v1),
        ("/demo-1.1.0.json".to_string(), bundle_v2),
    ])));
    let static_addr = spawn_static(files.clone()).await;
    let state = test_state(&data);
    let native = Arc::new(CountingNative {
        stopped: AtomicUsize::new(0),
    });
    state.attach_native_handler(native.clone());
    let mut events = state.events.subscribe();
    let api = spawn_api(state).await;
    let source = format!("http://{static_addr}/index.json");
    let query = format!("/api/v1/plugin-index?url={}", urlencoding(&source));

    let (status, unauthorized) = http(api, "GET", &query, None, None).await;
    assert_eq!(status, 401, "{unauthorized}");

    let (status, catalog) = http(api, "GET", &query, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{catalog}");
    assert_eq!(catalog["plugins"][0]["action"], "install");

    let install = json!({
        "sourceUrl": source,
        "pluginId": "com.example.indexed",
        "expectedPackageSha256": hash_v1,
    });
    let (status, installed) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-index",
        Some(TOKEN),
        Some(&install.to_string()),
    )
    .await;
    assert_eq!(status, 200, "{installed}");
    assert_eq!(installed["plugin"]["version"], "1.0.0");
    assert_eq!(installed["plugin"]["trust"], "signed");
    // P14：mutation 响应必须与 GET /api/v1/plugins 同口径补全运行时字段（不再出现 "unknown"）。
    assert_eq!(
        installed["plugin"]["runtimeState"], "unsupported",
        "{installed}"
    );
    // P14：一次 index 安装只能广播一条事件（旧实现 announce 后又 mutation，重复两条）。
    let mut install_events = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let WsEvent::Plugin {
            action, plugin_id, ..
        } = event
        {
            install_events.push((action, plugin_id));
        }
    }
    assert_eq!(
        install_events,
        vec![(
            "index-install".to_string(),
            "com.example.indexed".to_string()
        )],
        "index 安装必须只广播一条 plugin 事件"
    );
    assert_eq!(
        native.stopped.load(Ordering::SeqCst),
        0,
        "首次安装不得停 Companion"
    );

    // Publish 1.1.0 and verify the catalog reports an upgrade.
    files.lock().unwrap().insert(
        "/index.json".to_string(),
        index(vec![entry(
            "com.example.indexed",
            "1.1.0",
            &hash_v2,
            "demo-1.1.0.json",
        )]),
    );
    let (status, catalog) = http(api, "GET", &query, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{catalog}");
    assert_eq!(catalog["plugins"][0]["action"], "upgrade");
    assert_eq!(catalog["plugins"][0]["installedVersion"], "1.0.0");
    let upgrade = json!({
        "sourceUrl": source,
        "pluginId": "com.example.indexed",
        "expectedPackageSha256": hash_v2,
    });
    let (status, upgraded) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-index",
        Some(TOKEN),
        Some(&upgrade.to_string()),
    )
    .await;
    assert_eq!(status, 200, "{upgraded}");
    assert_eq!(upgraded["plugin"]["version"], "1.1.0");
    assert_eq!(upgraded["plugin"]["trust"], "signed");
    assert_eq!(
        upgraded["plugin"]["runtimeState"], "unsupported",
        "{upgraded}"
    );
    // P14：index 升级与 /upgrade 一致，必须停掉旧 Companion 并只广播一条 index-upgrade。
    assert_eq!(
        native.stopped.load(Ordering::SeqCst),
        1,
        "index 升级必须停旧 Companion 一次"
    );
    let mut upgrade_events = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let WsEvent::Plugin {
            action, plugin_id, ..
        } = event
        {
            upgrade_events.push((action, plugin_id));
        }
    }
    assert_eq!(
        upgrade_events,
        vec![(
            "index-upgrade".to_string(),
            "com.example.indexed".to_string()
        )],
        "index 升级必须只广播一条 plugin 事件"
    );

    // A tampered bundle is rejected before the lifecycle sees it.
    files.lock().unwrap().insert(
        "/demo-1.1.0.json".to_string(),
        b"{\"schemaVersion\":1,\"id\":\"com.example.indexed\",\"version\":\"1.1.0\",\"files\":[]}"
            .to_vec(),
    );
    files.lock().unwrap().insert(
        "/index.json".to_string(),
        index(vec![entry(
            "com.example.indexed",
            "1.2.0",
            &hash_v2,
            "demo-1.1.0.json",
        )]),
    );
    let (status, rejected) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-index",
        Some(TOKEN),
        Some(&upgrade.to_string()),
    )
    .await;
    assert_eq!(status, 403, "{rejected}");
    let _ = std::fs::remove_dir_all(&data);
}

fn urlencoding(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('/', "%2F")
        .replace(':', "%3A")
        .replace('?', "%3F")
        .replace('&', "%26")
        .replace('=', "%3D")
}
