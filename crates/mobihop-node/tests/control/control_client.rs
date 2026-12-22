//! M7 节点侧控制客户端测试：缓存落盘 / HTTP 客户端 / 离线降级恢复。

use std::path::PathBuf;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::sign_acl;
use mobihop_dataplane::SessionManager;
use mobihop_node::control_client::{health, spawn, CachedControlState, ControlClientConfig};
use mobihop_proto::{AclAction, DeviceStatus, SignedAcl};
use mobihop_routing::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn tmp_dir(name: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("mobihop-control-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_acl(issuer: &IdentityKey, network_id: [u8; 32], version: u64) -> SignedAcl {
    let mut acl = SignedAcl {
        version,
        network_id,
        issued_at_ms: 1_000,
        default_action: AclAction::Deny,
        rules: vec![],
        issuer_pubkey: [0u8; 32],
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        peer_tags: Vec::new(),
    };
    sign_acl(issuer, &mut acl).unwrap();
    acl
}

#[test]
fn cached_state_save_load_roundtrip() {
    let dir = tmp_dir("roundtrip");
    let issuer = IdentityKey::generate();
    let state = CachedControlState {
        acl: Some(sample_acl(&issuer, [7u8; 32], 9)),
        virtual_ipv4: Some("10.77.0.5".parse().unwrap()),
        virtual_ipv6: None,
        status: Some(DeviceStatus::Approved),
        acl_version: 9,
        revoked: false,
        command_seq: 0,
        executed_commands: Vec::new(),
        last_command: None,
        trusted_control_issuer: Some(issuer.public().to_bytes()),
    };
    state.save(&dir).unwrap();
    assert_eq!(CachedControlState::load(&dir), state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_or_corrupt_cache_returns_default() {
    let dir = tmp_dir("corrupt");
    assert_eq!(
        CachedControlState::load(&dir),
        CachedControlState::default()
    );
    std::fs::write(dir.join("control-state.json"), "not json {{{").unwrap();
    assert_eq!(
        CachedControlState::load(&dir),
        CachedControlState::default(),
        "损坏缓存不得阻断启动"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn endpoint_scheme_selection() {
    use mobihop_node::control_client::ControlTransport;
    // 裸地址与 http:// 都走明文；https:// 必须 TLS，不能静默降级。
    match ControlTransport::build("127.0.0.1:8181").unwrap() {
        ControlTransport::Plain { addr } => assert_eq!(addr, "127.0.0.1:8181"),
        _ => panic!("裸地址应走明文"),
    }
    match ControlTransport::build("http://10.0.0.1:8181/").unwrap() {
        ControlTransport::Plain { addr } => assert_eq!(addr, "10.0.0.1:8181"),
        _ => panic!("http:// 应走明文"),
    }
    match ControlTransport::build("HTTPS://ctrl.example:9443/").unwrap() {
        ControlTransport::Tls { base, .. } => assert_eq!(base, "https://ctrl.example:9443"),
        _ => panic!("https:// 必须走 TLS"),
    }
    assert!(ControlTransport::build("ftp://x").is_err());
    assert!(ControlTransport::build("").is_err());
    for url in [
        "https://user:fixture-secret@localhost",
        "http://localhost?fixture-secret",
        "localhost:80/fixture-secret",
    ] {
        let err = ControlTransport::build(url).unwrap_err();
        assert!(!format!("{err:?}: {err}").contains("fixture-secret"));
    }
}

/// HTTPS 到**明文**端口：TLS 握手必然失败，且**绝不**降级为明文拿到响应。
#[tokio::test]
async fn https_never_falls_back_to_plaintext() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut first = [0; 1];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], 0x16, "first connection must start as TLS");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        drop(stream);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "no retry on a plaintext connection"
        );
    });
    let err = health(&format!("https://{addr}")).await.unwrap_err();
    assert!(
        matches!(err, mobihop_node::control_client::ClientError::Transport(_)),
        "TLS 失败必须是 transport 错误，实际: {err}"
    );
    assert!(
        !format!("{err}").contains("\"ok\":true"),
        "不得把明文响应当作 TLS 成功回退"
    );
    server.await.unwrap();
}

/// 启动一个最小 HTTP/1.1 mock server，返回固定响应。
async fn mock_server(response: &'static str, expected_method_path: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(req.starts_with(expected_method_path), "请求行不符: {req}");
        assert!(
            req.contains("Content-Type: application/json")
                || expected_method_path.starts_with("GET")
        );
        assert!(req.contains("Connection: close"));
        sock.write_all(response.as_bytes()).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn health_parses_json_response() {
    let addr = mock_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":true,\"acl_version\":7,\"devices\":2}",
        "GET /api/v1/health HTTP/1.1",
    )
    .await;
    let v = health(&addr).await.unwrap();
    assert_eq!(v["acl_version"], 7);
    assert_eq!(v["devices"], 2);
}

#[tokio::test]
async fn health_rejects_non_2xx() {
    let addr = mock_server(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"error\":\"db down\"}",
        "GET /api/v1/health HTTP/1.1",
    )
    .await;
    let err = health(&addr).await.unwrap_err();
    assert!(err.to_string().contains("503"), "实际: {err}");
}

#[tokio::test]
async fn already_registered_device_falls_back_to_heartbeat() {
    // 真机发现：设备重启后重连时，控制面返回「already exists」；
    // 客户端必须把它当成正常状态（转入心跳），而不是持续报错、永远拿不到 ACL。
    let dir = tmp_dir("already");
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, _data_rx) = Router::new(
        IdentityKey::from_bytes(&identity.to_bytes()),
        TunnelKey::from_bytes(tunnel.to_bytes()),
    )
    .unwrap();
    let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(16);
    let sessions = SessionManager::spawn(router, tunnel, [7u8; 32], [9u8; 32], tun_tx);

    // 极简 mock：第一次 register 返回 400 already_exists，之后 heartbeat 返回 revoked=true。
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        // 持续服务：第一次 register 返回 400 already_exists，之后心跳返回 revoked=true。
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = if req.starts_with("POST /api/v1/register") {
                "{\"code\":\"already_exists\",\"message\":\"device already registered\"}"
            } else {
                "{\"acl\":null,\"revoked\":true,\"heartbeat_interval_ms\":10000}"
            };
            // register 用 400（模拟控制面「已存在」），心跳用 200。
            let status = if req.starts_with("POST /api/v1/register") {
                "400 Bad Request"
            } else {
                "200 OK"
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let cfg = ControlClientConfig {
        endpoint: format!("http://{addr}"),
        data_dir: dir.clone(),
        network_id: [7u8; 32],
        heartbeat_interval: std::time::Duration::from_millis(200),
        hostname: "test-host".into(),
        os_arch: "linux-x86_64".into(),
        requested_ipv4: None,
        requested_ipv6: None,
        acl_ceiling: mobihop_dataplane::AclCeiling::PERMISSIVE,
        enrollment_token: None,
        diagnostics: None,
        control_issuer_pubkey: None,
    };
    let handle = spawn(cfg, identity, sessions);

    // 等待客户端完成「already_exists → 心跳」转换。
    let mut saw_revoked = false;
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if handle.snapshot().revoked {
            saw_revoked = true;
            break;
        }
    }
    assert!(
        saw_revoked,
        "已注册设备应转入心跳并读到撤销状态（实际 last_error: {}）",
        handle.last_error()
    );
    assert!(
        handle.last_error().is_empty(),
        "already_exists 不应被当作错误"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn offline_start_restores_cached_acl_and_never_blocks_data_plane() {
    let dir = tmp_dir("offline");
    let issuer = IdentityKey::generate();
    let network_id = [7u8; 32];
    let acl = sample_acl(&issuer, network_id, 5);
    let cached = CachedControlState {
        acl: Some(acl.clone()),
        virtual_ipv4: Some("10.77.0.9".parse().unwrap()),
        status: Some(DeviceStatus::Approved),
        acl_version: 5,
        ..Default::default()
    };
    cached.save(&dir).unwrap();

    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, _data_rx) = Router::new(
        IdentityKey::from_bytes(&identity.to_bytes()),
        TunnelKey::from_bytes(tunnel.to_bytes()),
    )
    .unwrap();
    let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(16);
    let sessions = SessionManager::spawn(router, tunnel, network_id, [9u8; 32], tun_tx);

    // endpoint 指向一个必然不可达的本地端口：控制面「停机」。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);

    let cfg = ControlClientConfig {
        endpoint: format!("127.0.0.1:{dead_port}"),
        data_dir: dir.clone(),
        network_id,
        heartbeat_interval: std::time::Duration::from_secs(30),
        hostname: "test-host".into(),
        os_arch: "linux-x86_64".into(),
        requested_ipv4: None,
        requested_ipv6: None,
        acl_ceiling: mobihop_dataplane::AclCeiling::PERMISSIVE,
        enrollment_token: None,
        diagnostics: None,
        control_issuer_pubkey: None,
    };
    let handle = spawn(cfg, identity, sessions.clone());

    // 启动时立即从缓存恢复 ACL —— 不需要控制面可达。
    assert_eq!(sessions.acl_version(), Some(5), "离线也必须恢复缓存 ACL");
    assert!(!handle.is_reachable(), "控制面不可达应如实标记");
    let snap = handle.snapshot();
    assert_eq!(snap.acl_version, 5);
    assert_eq!(snap.status, Some(DeviceStatus::Approved));

    // 数据面仍可用：未安装 ACL 时直通；这里安装的是 Deny 默认策略，
    // 但 install_acl 本身不阻塞、不关闭隧道。
    assert!(sessions.acl_stats().is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// AUD-CTL-05：HTTPS 生产路径 —— 本地 TLS 测试服务（自签 CA + 真实校验）
// ---------------------------------------------------------------------------

/// 本地 TLS 测试服务：自签 CA + 叶子证书（SAN = 127.0.0.1），返回
/// `(ca_pem, server_cert_pem, server_key_pem)`。仅测试期生成。
fn generate_test_certs() -> (String, String, String) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    (ca_cert.pem(), server_cert.pem(), server_key.serialize_pem())
}

/// 启动本地 TLS HTTP 服务：对每个连接执行 TLS 握手后返回固定 JSON 响应。
async fn tls_mock_server(
    cert_pem: &str,
    key_pem: &str,
) -> (std::net::SocketAddr, std::net::SocketAddr) {
    tls_mock_reply(cert_pem,key_pem,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":true,\"tls\":true}".into()).await
}

async fn tls_mock_reply(
    cert_pem: &str,
    key_pem: &str,
    response: String,
) -> (std::net::SocketAddr, std::net::SocketAddr) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs = rustls_pem_parse_certs(cert_pem);
    let key = rustls_pem_parse_key(key_pem);
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // 第二个监听器：接受 TCP 但**不做 TLS 握手**（模拟挂死 / 中间层损坏）。
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                r = listener.accept() => {
                    let Ok((stream, _)) = r else { break };
                    let acceptor = acceptor.clone();
                    let response = response.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else { return };
                        let mut buf = [0u8; 4096];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls.write_all(response.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
                r = stall_listener.accept() => {
                    let Ok((stream, _)) = r else { break };
                    // 接受连接后故意不握手：验证请求截止时间会兜底。
                    tokio::spawn(async move {
                        let _open_socket = stream;
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    });
                }
            }
        }
    });
    (addr, stall_addr)
}

fn rustls_pem_parse_certs(pem: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(idx) = rest.find("-----END CERTIFICATE-----") {
        let end = idx + "-----END CERTIFICATE-----".len();
        let block = &rest[..end];
        if let Ok(cert) = rustls::pki_types::CertificateDer::from_pem_slice(block.as_bytes()) {
            out.push(cert);
        }
        rest = &rest[end..];
    }
    out
}

fn rustls_pem_parse_key(pem: &str) -> rustls::pki_types::PrivateKeyDer<'static> {
    // rcgen `serialize_pem()` 输出 PKCS#8 PEM（BEGIN PRIVATE KEY）。
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap()
}

/// HTTPS 成功路径：注入自签 CA 作为受信任根后，请求真实校验通过并返回 JSON。
#[tokio::test]
async fn https_with_test_ca_roundtrips() {
    let (ca_pem, cert_pem, key_pem) = generate_test_certs();
    let (addr, _stall) = tls_mock_server(&cert_pem, &key_pem).await;
    // 注入自签 CA 的 DER（webpki 严格校验，与生产平台校验器同级纪律）。
    let ca_der = rustls_pem_parse_certs(&ca_pem).remove(0);
    let v = mobihop_node::control_client::health_with_trusted_roots(
        &format!("https://{addr}"),
        &[ca_der.as_ref()],
    )
    .await
    .unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["tls"], true);
    assert!(
        health(&format!("https://{addr}")).await.is_err(),
        "生产校验器不应信任临时 CA"
    );
    let wrong_name = format!("https://localhost:{}", addr.port());
    assert!(
        mobihop_node::control_client::health_with_trusted_roots(&wrong_name, &[ca_der.as_ref()])
            .await
            .is_err(),
        "证书仅含 IP SAN，不匹配 localhost"
    );
}

/// HTTPS 证书校验真实生效：服务端证书不在受信任根内 ⇒ 拒绝，不降级。
#[tokio::test]
async fn tls_redirect_is_returned_without_contacting_its_destination() {
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let response = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",other.local_addr().unwrap());
    let (ca, cert, key) = generate_test_certs();
    let (addr, _) = tls_mock_reply(&cert, &key, response).await;
    let certs = rustls_pem_parse_certs(&ca);
    let error = mobihop_node::control_client::health_with_trusted_roots(
        &format!("https://{addr}"),
        &[certs[0].as_ref()],
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        mobihop_node::control_client::ClientError::Http(307, _)
    ));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), other.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn https_rejects_untrusted_certificate() {
    let (ca_pem, _unused, _unused2) = generate_test_certs();
    // 服务端用另一把自签证书（不同 CA），客户端只信任第一把 CA 的根。
    let (_other_ca, other_cert, other_key) = generate_test_certs();
    let (addr, _stall) = tls_mock_server(&other_cert, &other_key).await;
    let ca_der = rustls_pem_parse_certs(&ca_pem).remove(0);
    let err = mobihop_node::control_client::health_with_trusted_roots(
        &format!("https://{addr}"),
        &[ca_der.as_ref()],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, mobihop_node::control_client::ClientError::Transport(_)),
        "不受信任证书必须是 transport 错误，实际: {err}"
    );
}

/// HTTPS 请求截止时间：服务端接受 TCP 但不完成 TLS 握手 ⇒ 有限时间内失败，
/// 绝不无限挂起（心跳循环按周期继续用缓存策略运行）。
#[tokio::test]
async fn https_deadline_bounds_a_stalled_handshake() {
    let (_ca, cert_pem, key_pem) = generate_test_certs();
    let (_addr, stall) = tls_mock_server(&cert_pem, &key_pem).await;
    let started = std::time::Instant::now();
    let result = health(&format!("https://{stall}")).await;
    let elapsed = started.elapsed();
    assert!(result.is_err(), "挂死的 TLS 服务必须失败");
    assert!(
        elapsed >= std::time::Duration::from_secs(4)
            && elapsed < std::time::Duration::from_secs(15),
        "请求截止时间应在可控范围内（实际 {elapsed:?}）"
    );
}
