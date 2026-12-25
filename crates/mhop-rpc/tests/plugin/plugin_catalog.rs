//! Phase 1：内置插件目录的真实 axum 集成测试。
//!
//! 覆盖：未携带目录、目录读取、平台过滤、哈希不符拒绝、安装后 `installed` +
//! `origin=official`、重复安装 409。安装/升级本身仍走 `PluginLifecycle`。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mhop_plugin::package_hash;
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::IdentityKey;
use mobihop_proto::NodeId;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "phase1-catalog-test-token";
const PLUGIN: &str = "com.mobihop.test-catalog";

struct DemoView {
    node_id: NodeId,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn network_name(&self) -> String {
        "phase1-catalog".into()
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
    let dir = std::env::temp_dir().join(format!("mh-rpc-catalog-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_package(root: &Path, supported_os: &str) {
    let package = root.join("pkg");
    std::fs::create_dir_all(package.join("bin")).unwrap();
    std::fs::write(
        package.join("mhop-plugin.toml"),
        format!(
            "manifest_version = 1\n\
             id = \"{PLUGIN}\"\n\
             name = \"Catalog Test\"\n\
             version = \"1.0.0\"\n\
             description = \"Phase 1 catalog test\"\n\
             plugin_type = \"application-adapter\"\n\
             runtime = \"native-companion\"\n\
             entrypoint = \"bin/demo.exe\"\n\
             supported_os = [\"{supported_os}\"]\n\
             \n\
             [permissions]\n\
             native_rpc = true\n"
        ),
    )
    .unwrap();
    std::fs::write(package.join("bin/demo.exe"), b"\0demo").unwrap();
}

fn write_catalog(root: &Path, platform: &str, hash: Option<&str>) {
    let sha = hash
        .map(|hash| format!(r#","sha256":"{hash}""#))
        .unwrap_or_default();
    let body = format!(
        r#"{{"schemaVersion":1,"entries":[{{"id":"{PLUGIN}","version":"1.0.0","platforms":{{"{platform}":{{"path":"pkg"{sha}}}}}}}]}}"#
    );
    std::fs::write(root.join("catalog.json"), body).unwrap();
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

async fn http(addr: SocketAddr, method: &str, path: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = token {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    req.push_str("\r\n");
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

fn state_for(data_dir: &Path, bundled: Option<&Path>) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_plugins(data_dir);
    if let Some(bundled) = bundled {
        let catalog = mhop_rpc::BundledCatalog::load(bundled)
            .unwrap()
            .expect("catalog should exist");
        state.attach_bundled_catalog(Arc::new(catalog));
    }
    state
}

async fn list_catalog(addr: SocketAddr) -> Value {
    let (status, body) = http(addr, "GET", "/api/v1/plugins/catalog", Some(TOKEN)).await;
    assert_eq!(status, 200, "catalog response: {body}");
    serde_json::from_str(&body).unwrap()
}

#[tokio::test]
async fn catalog_is_unavailable_without_bundled_dir() {
    let data = unique_dir("no-bundled");
    let state = state_for(&data, None);
    let addr = spawn_server(state).await;
    let value = list_catalog(addr).await;
    assert_eq!(value["catalogAvailable"], false);
    assert_eq!(value["entries"].as_array().unwrap().len(), 0);
    assert!(value["note"].as_str().unwrap().contains("未携带"));
}

#[tokio::test]
async fn installs_bundled_package_and_marks_origin_official() {
    let data = unique_dir("install");
    let bundled = unique_dir("install-bundled");
    write_package(&bundled, std::env::consts::OS);
    let hash = package_hash(&bundled.join("pkg")).unwrap();
    write_catalog(&bundled, std::env::consts::OS, Some(&hash));

    let state = state_for(&data, Some(&bundled));
    let addr = spawn_server(state).await;

    let before = list_catalog(addr).await;
    assert_eq!(before["catalogAvailable"], true);
    assert_eq!(before["entries"][0]["action"], "install");
    assert_eq!(before["entries"][0]["platformSupported"], true);
    let (plugin_status, plugin_body) = http(addr, "GET", "/api/v1/plugins", Some(TOKEN)).await;
    assert_eq!(plugin_status, 200);
    let plugins: Value = serde_json::from_str(&plugin_body).unwrap();
    assert_eq!(plugins["plugins"].as_array().unwrap().len(), 0);

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, 200, "install response: {body}");
    let installed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(installed["plugin"]["state"], "installed");
    assert_eq!(installed["plugin"]["origin"], "official");

    let (_, plugin_body) = http(addr, "GET", "/api/v1/plugins", Some(TOKEN)).await;
    let plugins: Value = serde_json::from_str(&plugin_body).unwrap();
    assert_eq!(plugins["plugins"][0]["state"], "installed");
    assert_eq!(plugins["plugins"][0]["origin"], "official");

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, 409, "second install should conflict: {body}");
}

#[tokio::test]
async fn tampered_bundled_package_is_rejected() {
    let data = unique_dir("tampered");
    let bundled = unique_dir("tampered-bundled");
    write_package(&bundled, std::env::consts::OS);
    let hash = package_hash(&bundled.join("pkg")).unwrap();
    write_catalog(&bundled, std::env::consts::OS, Some(&hash));
    // 目录被替换：哈希与 catalog 不一致，安装必须拒绝。
    std::fs::write(bundled.join("pkg/bin/demo.exe"), b"\0tampered").unwrap();

    let state = state_for(&data, Some(&bundled));
    let addr = spawn_server(state).await;
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, 403, "tampered package: {body}");
}

#[tokio::test]
async fn unsupported_platform_is_not_installable() {
    let data = unique_dir("platform");
    let bundled = unique_dir("platform-bundled");
    let other = if std::env::consts::OS == "windows" {
        "linux"
    } else {
        "windows"
    };
    write_package(&bundled, other);
    let hash = package_hash(&bundled.join("pkg")).unwrap();
    write_catalog(&bundled, other, Some(&hash));

    let state = state_for(&data, Some(&bundled));
    let addr = spawn_server(state).await;
    let catalog = list_catalog(addr).await;
    assert_eq!(catalog["entries"][0]["platformSupported"], false);
    assert_eq!(catalog["entries"][0]["action"], "unsupported");

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, 409, "unsupported platform: {body}");
}

/// Phase 5（D4-B）：给目录包就地写入 [signature]（与 `plugin sign` 同一套编码）。
fn sign_package(pkg: &Path, seed: &[u8; 32]) -> String {
    use ed25519_dalek::{Signer, SigningKey};
    use mhop_plugin::signature::{encode_public_key, encode_signature_record, signature_message};
    let hash = package_hash(pkg).unwrap();
    let key = SigningKey::from_bytes(seed);
    let public = key.verifying_key().to_bytes();
    let key_id = [
        public[0], public[1], public[2], public[3], public[4], public[5], public[6], public[7],
    ];
    let message = signature_message(&hash).unwrap();
    let sig = key.sign(message.as_bytes());
    let manifest_path = pkg.join("mhop-plugin.toml");
    let mut text = std::fs::read_to_string(&manifest_path).unwrap();
    text.push_str(&format!(
        "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{}\"\nsignature = \"{}\"\nhash = \"{hash}\"\n",
        encode_public_key(&key_id, &public),
        encode_signature_record(&key_id, &sig.to_bytes(), false),
    ));
    std::fs::write(&manifest_path, text).unwrap();
    encode_public_key(&key_id, &public)
}

#[tokio::test]
async fn signed_builtin_installs_as_signed_only_after_trusting_key() {
    let seed = [9u8; 32];
    // 未信任公钥：签名包安装被拒（403），信任写入口只在 CLI。
    let data_untrusted = unique_dir("signed-untrusted");
    let bundled = unique_dir("signed-bundled");
    write_package(&bundled, std::env::consts::OS);
    let public = sign_package(&bundled.join("pkg"), &seed);
    let hash = package_hash(&bundled.join("pkg")).unwrap();
    write_catalog(&bundled, std::env::consts::OS, Some(&hash));

    let addr = spawn_server(state_for(&data_untrusted, Some(&bundled))).await;
    let catalog = list_catalog(addr).await;
    assert_eq!(catalog["entries"][0]["unsigned"], false);
    assert!(catalog["entries"][0]["signatureKeyId"].as_str().is_some());
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, 403, "untrusted signed key must be rejected: {body}");

    // 先用 CLI 同款 TrustStore 信任公钥，再安装 → trust=signed。
    let data_trusted = unique_dir("signed-trusted");
    mhop_plugin::TrustStore::new(&data_trusted)
        .add_key(&public, "Phase5 测试发布者")
        .unwrap();
    let addr = spawn_server(state_for(&data_trusted, Some(&bundled))).await;
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["plugin"]["trust"], "signed");
    assert_eq!(json["plugin"]["origin"], "official");
    let _ = std::fs::remove_dir_all(&data_untrusted);
    let _ = std::fs::remove_dir_all(&data_trusted);
    let _ = std::fs::remove_dir_all(&bundled);
}

/// 回归：打包脚本写出的 catalog.json 条目字段是驼峰 `signatureKeyId`（不是 snake_case），
/// 读取端曾因 `CatalogEntryFile` 漏 `rename_all` 在 `deny_unknown_fields` 下解析失败，
/// 导致节点日志「内置插件目录不可用」、用户装完看不到内置插件。
#[tokio::test]
async fn staging_style_camel_case_key_id_catalog_loads_lists_and_installs() {
    let seed = [42u8; 32];
    let data = unique_dir("camel-keyid-data");
    let bundled = unique_dir("camel-keyid-bundled");
    write_package(&bundled, std::env::consts::OS);
    let public = sign_package(&bundled.join("pkg"), &seed);
    let hash = package_hash(&bundled.join("pkg")).unwrap();
    let record = mhop_plugin::parse_public_key(&public).unwrap();
    let key_id = mhop_plugin::key_id_hex(&record.key_id);

    // 与 stage-bundled-plugins.ps1 生成的 JSON 键名逐项一致（camelCase signatureKeyId）。
    let body = format!(
        r#"{{
  "schemaVersion": 1,
  "name": "MobiHop 官方内置插件",
  "entries": [{{
    "id": "{PLUGIN}",
    "version": "1.0.0",
    "description": "MobiHop 官方内置插件",
    "publisher": "MobiHop",
    "platforms": {{ "{}": {{ "path": "pkg", "sha256": "{hash}" }} }},
    "signatureKeyId": "{key_id}"
  }}]
}}"#,
        std::env::consts::OS,
    );
    std::fs::write(bundled.join("catalog.json"), body).unwrap();

    // 直接调用与节点启动完全相同的目录加载器。
    let loaded = mhop_rpc::BundledCatalog::load(&bundled)
        .expect("staging 格式 catalog.json 必须能被 BundledCatalog::load 加载")
        .expect("catalog.json 存在");
    assert_eq!(loaded.entries().len(), 1);
    assert_eq!(
        loaded.entries()[0].signature_key_id.as_deref(),
        Some(key_id.as_str())
    );

    // 信任公钥后走 HTTP 目录列表与安装链路（与安装包内首次信任 + 点安装一致）。
    mhop_plugin::TrustStore::new(&data)
        .add_key(&public, "MobiHop Bundled Release")
        .unwrap();
    let addr = spawn_server(state_for(&data, Some(&bundled))).await;
    let catalog = list_catalog(addr).await;
    assert_eq!(catalog["catalogAvailable"], true, "目录必须可用: {catalog}");
    assert_eq!(catalog["source"], "bundled");
    assert_eq!(catalog["entries"].as_array().unwrap().len(), 1);
    assert_eq!(catalog["entries"][0]["signatureKeyId"], key_id.as_str());

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, 200, "信任后安装内置包必须成功: {body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["plugin"]["trust"], "signed");
    assert_eq!(json["plugin"]["origin"], "official");

    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&bundled);
}

/// 边界测试：非钉死官方公钥签名的包即使已在 bundled 目录中，处于 `revoked` 状态时
/// 也不得触发自动恢复（保持原状态机拒绝行为）。
#[tokio::test]
async fn revoked_non_official_key_package_is_not_auto_recovered() {
    let seed = [77u8; 32];
    let data = unique_dir("non-official-revoked-data");
    let bundled = unique_dir("non-official-revoked-bundled");
    write_package(&bundled, std::env::consts::OS);
    let public = sign_package(&bundled.join("pkg"), &seed);
    let hash = package_hash(&bundled.join("pkg")).unwrap();
    write_catalog(&bundled, std::env::consts::OS, Some(&hash));

    mhop_plugin::TrustStore::new(&data)
        .add_key(&public, "Third Party Dev Key")
        .unwrap();
    let addr = spawn_server(state_for(&data, Some(&bundled))).await;
    let (s1, b1) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(s1, 200, "trusted non-official key installs normally: {b1}");

    let lifecycle = mhop_plugin::PluginLifecycle::new(&data);
    lifecycle.store().revoke(PLUGIN).unwrap();

    // 即使签名 key 仍在信任库中，非钉死官方公钥包也不得自动解除 revoked。
    let (s2, b2) = http(
        addr,
        "POST",
        &format!("/api/v1/plugins/catalog/{PLUGIN}/install"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(s2, 409, "非钉死官方公钥包不得自动恢复 revoked: {b2}");

    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&bundled);
}
