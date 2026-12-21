//! P1-3：诊断包导出端点的控制 API 契约。
//!
//! 覆盖：鉴权、附件头、`no-store`、未接入后端时的降级、以及
//! 「不上传任何端点」这条纪律在响应里的体现。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::diag::DiagSection;
use mhop_rpc::diag_export::DiagBackend;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;

const TOKEN: &str = "p1-3-diag-export-token";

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
        "p13-net".into()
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

struct DemoDiag {
    dir: PathBuf,
    config: Option<PathBuf>,
}

impl DiagBackend for DemoDiag {
    fn node_id(&self) -> Option<String> {
        Some("aabbccddeeff0011".into())
    }
    fn network_name(&self) -> Option<String> {
        Some("home".into())
    }
    fn snapshots(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<DiagSection>> + Send + '_>> {
        Box::pin(async {
            vec![DiagSection::json("status.json", &serde_json::json!({"nodeId":"aa"})).unwrap()]
        })
    }
    fn data_dir(&self) -> PathBuf {
        self.dir.clone()
    }
    fn config_path(&self) -> Option<PathBuf> {
        self.config.clone()
    }
}

async fn spawn(diag: Option<Arc<dyn DiagBackend>>) -> SocketAddr {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    if let Some(diag) = diag {
        state.attach_diag(diag);
    }
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, Vec<u8>) {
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
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // 响应体可能是 chunked（tar 较大时），这里只做包含性断言，不做完整解码。
    (status, head, buf[split + 4..].to_vec())
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("mhop-diag-api-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// 导出端点必须鉴权（诊断包含配置与日志，按本机敏感信息对待）。
#[tokio::test]
async fn export_requires_bearer_token() {
    let addr = spawn(None).await;
    let (status, _, _) = request(addr, "POST", "/api/v1/diag/export", None, Some("{}")).await;
    assert_eq!(status, 401, "导出诊断包必须鉴权");
}

/// 正常导出：200 + tar 附件 + `no-store`，包内含 manifest 且不含明文秘密。
#[tokio::test]
async fn export_returns_tar_attachment_without_secrets() {
    let dir = scratch("happy");
    std::fs::create_dir_all(dir.join("observability")).unwrap();
    std::fs::write(dir.join("observability/events.jsonl"), "{\"seq\":1}\n").unwrap();
    let config = dir.join("mobihop.toml");
    std::fs::write(&config, "network_name = \"home\"\npsk = \"deadbeef\"\n").unwrap();
    std::fs::write(dir.join("service.log"), "boot\n").unwrap();

    let addr = spawn(Some(Arc::new(DemoDiag {
        dir: dir.clone(),
        config: Some(config),
    })))
    .await;
    let (status, head, body) =
        request(addr, "POST", "/api/v1/diag/export", Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 200, "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/x-tar"), "{head}");
    assert!(
        lower.contains("content-disposition: attachment"),
        "必须作为附件下载：{head}"
    );
    assert!(
        lower.contains("filename=\"mobihop-diag-aabbccddeeff0011-"),
        "文件名应含节点 ID：{head}"
    );
    assert!(
        lower.contains("cache-control: no-store"),
        "禁止缓存：{head}"
    );

    let raw = String::from_utf8_lossy(&body);
    assert!(raw.contains("manifest.json"), "包内应有 manifest");
    assert!(raw.contains("events.jsonl"), "包内应有事件流水");
    assert!(raw.contains("status.json"), "包内应有运行中快照");
    assert!(!raw.contains("deadbeef"), "PSK 必须脱敏");
    assert!(raw.contains("\"uploaded\": false"), "必须声明未上传");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 未接入后端时仍可导出（离线排障最常见的场景），且不伪造运行中快照。
#[tokio::test]
async fn export_without_backend_still_works_and_fakes_nothing() {
    let addr = spawn(None).await;
    let (status, head, body) =
        request(addr, "POST", "/api/v1/diag/export", Some(TOKEN), Some("{}")).await;
    assert_eq!(status, 200);
    let raw = String::from_utf8_lossy(&body);
    assert!(raw.contains("manifest.json"));
    // 文件名在响应头里（附件名），不在 tar 体内。
    assert!(
        head.to_ascii_lowercase()
            .contains("filename=\"mobihop-diag-offline-"),
        "离线包文件名应在 Content-Disposition：{head}"
    );
    assert!(!raw.contains("status.json"), "没有后端时不得伪造运行中快照");
}

/// 请求体为空（无 JSON）也应按默认值导出，不报 400。
#[tokio::test]
async fn export_accepts_empty_body_with_defaults() {
    let addr = spawn(None).await;
    let (status, _head, _body) =
        request(addr, "POST", "/api/v1/diag/export", Some(TOKEN), None).await;
    assert_eq!(status, 200, "空请求体应走默认值");
}

/// 行数上限可调；非法（0 / 超大）值被夹到合法范围，不整读文件。
#[tokio::test]
async fn export_clamps_line_limits() {
    let dir = scratch("clamp");
    let config = dir.join("mobihop.toml");
    std::fs::write(&config, "network_name = \"home\"\n").unwrap();
    std::fs::write(dir.join("service.log"), "a\nb\nc\n").unwrap();
    let addr = spawn(Some(Arc::new(DemoDiag {
        dir: dir.clone(),
        config: Some(config),
    })))
    .await;
    for body in [
        r#"{"logLines":0,"eventLines":0}"#,
        r#"{"logLines":999999999}"#,
    ] {
        let (status, head, _) =
            request(addr, "POST", "/api/v1/diag/export", Some(TOKEN), Some(body)).await;
        assert_eq!(status, 200, "{body} → {head}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
