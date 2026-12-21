//! Phase 3: npm registry resolve / install API with strict Ed25519 signatures.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use mhop_plugin::npm::sha512_sri;
use mhop_plugin::signature::{encode_public_key, encode_signature_record};
use mhop_plugin::{package_hash, TrustStore};
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "phase3-npm-token";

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
        "phase3-npm".into()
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
        vec![("10.83.0.1/32".parse().unwrap(), self.node_id)]
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mh-npm-api-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn manifest(id: &str, version: &str, signature: &str) -> String {
    format!(
        "manifest_version = 1\nid = \"{id}\"\nname = \"Npm Demo\"\nversion = \"{version}\"\nplugin_type = \"network-connector\"\nruntime = \"wasm-component\"\nentrypoint = \"plugin.wasm\"\nsupported_os = [\"windows\", \"linux\", \"macos\"]\n\n[permissions]\nnetwork_read = true\n{signature}"
    )
}

type TestKey<'a> = (&'a ed25519_dalek::SigningKey, &'a [u8; 8], &'a str);

/// Build a `.tgz` whose `package/mhop-plugin.toml` has `[signature]` when `key` is given.
fn npm_tarball(
    data: &Path,
    package_name: &str,
    id: &str,
    version: &str,
    key: Option<TestKey<'_>>,
) -> (Vec<u8>, String) {
    let root = data.join(format!("npm-release-{version}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("mhop-plugin.toml"), manifest(id, version, "")).unwrap();
    std::fs::write(root.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
    let hash = package_hash(&root).unwrap();
    let manifest_text = if let Some((signing_key, key_id, public_key)) = key {
        use ed25519_dalek::Signer;
        let signature = signing_key.sign(hash.as_bytes());
        let record = encode_signature_record(key_id, &signature.to_bytes(), false);
        manifest(
            id,
            version,
            &format!(
                "\n[signature]\nalgorithm = \"ed25519\"\npublic_key = \"{public_key}\"\nsignature = \"{record}\"\nhash = \"{hash}\"\n"
            ),
        )
    } else {
        manifest(id, version, "")
    };
    std::fs::write(root.join("mhop-plugin.toml"), manifest_text.as_bytes()).unwrap();

    let package_json = json!({
        "name": package_name,
        "version": version,
        "mobihop": { "pluginRoot": "plugin" },
    })
    .to_string();
    let entries: Vec<(String, Vec<u8>)> = vec![
        (
            "package/package.json".to_string(),
            package_json.into_bytes(),
        ),
        (
            "package/plugin/mhop-plugin.toml".to_string(),
            manifest_text.into_bytes(),
        ),
        (
            "package/plugin/plugin.wasm".to_string(),
            b"\0asm\x01\0\0\0".to_vec(),
        ),
    ];
    let mut tar = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar);
        for (path, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, bytes.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, &tar).unwrap();
    let tgz = gz.finish().unwrap();
    let integrity = sha512_sri(&tgz);
    (tgz, integrity)
}

struct RegistryFixture {
    packument: Vec<u8>,
    tarball: Vec<u8>,
}

async fn spawn_registry(
    package_name: &str,
    version: &str,
    tgz: Vec<u8>,
    integrity: &str,
) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let packument = serde_json::to_vec(&json!({
        "name": package_name,
        "dist-tags": { "latest": version },
        "versions": {
            version: {
                "version": version,
                "dist": {
                    "tarball": format!("http://{addr}/demo.tgz"),
                    "integrity": integrity,
                }
            }
        }
    }))
    .unwrap();
    async fn serve(State(fixture): State<Arc<RegistryFixture>>, uri: Uri) -> Response {
        if uri.path().ends_with("plugin-demo") {
            (
                [(header::CONTENT_TYPE, "application/json")],
                fixture.packument.clone(),
            )
                .into_response()
        } else if uri.path() == "/demo.tgz" {
            (
                [(header::CONTENT_TYPE, "application/octet-stream")],
                fixture.tarball.clone(),
            )
                .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        }
    }
    let app = axum::Router::new()
        .fallback(serve)
        .with_state(Arc::new(RegistryFixture {
            packument,
            tarball: tgz,
        }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn test_state(data_dir: &Path) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.83.0.1".parse().unwrap());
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

fn urlencoding(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('/', "%2F")
        .replace(':', "%3A")
        .replace('?', "%3F")
        .replace('&', "%26")
        .replace('=', "%3D")
}

#[tokio::test]
async fn npm_resolve_previews_and_strict_signed_install_records_origin() {
    let data = unique_dir("signed");
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let key_id = [0x77; 8];
    let public_key = encode_public_key(&key_id, &key.verifying_key().to_bytes());
    TrustStore::new(&data).add_key(&public_key, "ci").unwrap();
    let (tgz, integrity) = npm_tarball(
        &data,
        "@mihop/plugin-demo",
        "com.mihop.npmdemo",
        "1.0.0",
        Some((&key, &key_id, &public_key)),
    );
    let registry_addr = spawn_registry("@mihop/plugin-demo", "1.0.0", tgz, &integrity).await;
    let registry = format!("http://{registry_addr}");
    let state = test_state(&data);
    let api = spawn_api(state).await;
    let resolve_path = format!(
        "/api/v1/plugins/npm/resolve?spec={}&registry={}",
        urlencoding("npm:@mihop/plugin-demo@1.0.0"),
        urlencoding(&registry)
    );

    let (status, unauthorized) = http(api, "GET", &resolve_path, None, None).await;
    assert_eq!(status, 401, "{unauthorized}");

    let (status, preview) = http(api, "GET", &resolve_path, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["package"], "@mihop/plugin-demo");
    assert_eq!(preview["version"], "1.0.0");
    assert_eq!(preview["integrity"], integrity);
    assert_eq!(preview["trust"], "signed");
    assert_eq!(preview["signatureKeyId"], "7777777777777777");
    assert_eq!(preview["action"], "install");
    assert_eq!(preview["platformSupported"], true);
    assert_eq!(preview["compatible"], true);
    assert_eq!(preview["permissions"], json!(["network.read"]));

    // Preview must not install anything.
    let (status, list) = http(api, "GET", "/api/v1/plugins", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["plugins"].as_array().unwrap().len(), 0);

    let bad = json!({
        "spec": "npm:@mihop/plugin-demo@1.0.0",
        "registry": registry,
        "expectedIntegrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
    });
    let (status, conflict) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-npm",
        Some(TOKEN),
        Some(&bad.to_string()),
    )
    .await;
    assert_eq!(status, 409, "{conflict}");

    let install = json!({
        "spec": "npm:@mihop/plugin-demo@1.0.0",
        "registry": registry,
        "expectedIntegrity": integrity,
    });
    let (status, installed) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-npm",
        Some(TOKEN),
        Some(&install.to_string()),
    )
    .await;
    assert_eq!(status, 200, "{installed}");
    assert_eq!(installed["plugin"]["id"], "com.mihop.npmdemo");
    assert_eq!(installed["plugin"]["version"], "1.0.0");
    assert_eq!(installed["plugin"]["origin"], "npm");
    assert_eq!(installed["plugin"]["trust"], "signed");
    assert_eq!(installed["plugin"]["state"], "installed");

    // Resolve now reports current; installing again is rejected (no-op/409).
    let (status, current) = http(api, "GET", &resolve_path, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{current}");
    assert_eq!(current["action"], "current");
    let (status, again) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-npm",
        Some(TOKEN),
        Some(&install.to_string()),
    )
    .await;
    assert_eq!(status, 409, "{again}");

    // Registry metadata on disk records origin=npm + npm_source integrity.
    let registry_json: Value =
        serde_json::from_slice(&std::fs::read(data.join("plugins").join("registry.json")).unwrap())
            .unwrap();
    let stored = &registry_json["plugins"]["com.mihop.npmdemo"];
    assert_eq!(stored["origin"], "npm", "{registry_json}");
    assert_eq!(stored["npm_source"]["package"], "@mihop/plugin-demo");
    assert_eq!(stored["npm_source"]["version"], "1.0.0");
    assert_eq!(stored["npm_source"]["integrity"], integrity);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn npm_install_rejects_unsigned_untrusted_and_invalid_specs() {
    let data = unique_dir("rejects");
    let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let key_id = [0x99; 8];
    let public_key = encode_public_key(&key_id, &key.verifying_key().to_bytes());

    // Trusted signer is absent: resolve must report untrusted-key and install must 403.
    let (tgz, integrity) = npm_tarball(
        &data,
        "@mihop/plugin-demo",
        "com.mihop.npmuntrusted",
        "1.0.0",
        Some((&key, &key_id, &public_key)),
    );
    let registry_addr = spawn_registry("@mihop/plugin-demo", "1.0.0", tgz, &integrity).await;
    let registry = format!("http://{registry_addr}");
    let api = spawn_api(test_state(&data)).await;
    let resolve_path = format!(
        "/api/v1/plugins/npm/resolve?spec={}&registry={}",
        urlencoding("npm:@mihop/plugin-demo@1.0.0"),
        urlencoding(&registry)
    );
    let (status, preview) = http(api, "GET", &resolve_path, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["trust"], "untrusted-key", "{preview}");
    assert_eq!(preview["signatureKeyId"], "9999999999999999");
    let body = json!({
        "spec": "npm:@mihop/plugin-demo@1.0.0",
        "registry": registry,
        "expectedIntegrity": integrity,
    });
    let (status, rejected) = http(
        api,
        "POST",
        "/api/v1/plugins/install-from-npm",
        Some(TOKEN),
        Some(&body.to_string()),
    )
    .await;
    assert_eq!(status, 403, "{rejected}");

    // Invalid spec is a 400 before any network access.
    let (status, invalid) = http(
        api,
        "GET",
        "/api/v1/plugins/npm/resolve?spec=npm%3A..%2Fevil",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 400, "{invalid}");

    // Unsigned package in a fresh data dir: resolve=unsigned, install=403.
    let unsigned_data = unique_dir("unsigned");
    let (unsigned_tgz, unsigned_integrity) = npm_tarball(
        &unsigned_data,
        "@mihop/plugin-demo",
        "com.mihop.npmunsigned",
        "1.0.0",
        None,
    );
    let unsigned_registry = spawn_registry(
        "@mihop/plugin-demo",
        "1.0.0",
        unsigned_tgz,
        &unsigned_integrity,
    )
    .await;
    let unsigned_registry_url = format!("http://{unsigned_registry}");
    let unsigned_api = spawn_api(test_state(&unsigned_data)).await;
    let unsigned_resolve = format!(
        "/api/v1/plugins/npm/resolve?spec={}&registry={}",
        urlencoding("npm:@mihop/plugin-demo@1.0.0"),
        urlencoding(&unsigned_registry_url)
    );
    let (status, preview) = http(unsigned_api, "GET", &unsigned_resolve, Some(TOKEN), None).await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["trust"], "unsigned", "{preview}");
    let unsigned_body = json!({
        "spec": "npm:@mihop/plugin-demo@1.0.0",
        "registry": unsigned_registry_url,
        "expectedIntegrity": unsigned_integrity,
    });
    let (status, rejected) = http(
        unsigned_api,
        "POST",
        "/api/v1/plugins/install-from-npm",
        Some(TOKEN),
        Some(&unsigned_body.to_string()),
    )
    .await;
    assert_eq!(status, 403, "{rejected}");

    let mut stored = BTreeMap::new();
    stored.insert("untrusted", data.clone());
    stored.insert("unsigned", unsigned_data.clone());
    for dir in stored.values() {
        let _ = std::fs::remove_dir_all(dir);
    }
}
