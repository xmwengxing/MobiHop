//! P4.1 遗留：中继 **WSS 入站** 端到端测试。
//!
//! 覆盖：真实 TLS + WebSocket 握手 → 首帧取 `NodeId` → `Register` 经 WSS 到达
//! `RelayMgmt` 状态机 → `AuthAccept` 沿**同一条 WSS 链路**回帧；错误令牌得到
//! `AuthReject`；盲中继 / 缺证书在配置阶段 fail-closed。
//!
//! 证书为**测试专用**自签证书（`tests/data/localhost.{cert,key}.pem`，CN=localhost，
//! 有效期 10 年），客户端用 `insecure_skip_verify` 连接；生产必须 pinning。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage,
    HEADER_LEN,
};
use mobihop_relay::{
    load_or_generate_keys, token_fingerprint, RelayConfig, RelayServer, RelayServerConfig,
    RelayWsListen,
};
use mobihop_transport::ws::ClientWsLink;
use mobihop_transport::PeerLink;

const TOKEN: &str = "relay-wss-token-2026";

fn data_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn tmp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/mh-relay-wss-tests")
        .join(format!("{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config_with_ws(dir: PathBuf) -> RelayServerConfig {
    RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        seeds: Vec::new(),
        admission: RelayConfig::new(TOKEN),
        tcp_listen: None,
        ws_listen: vec![RelayWsListen::new(
            "127.0.0.1:0".parse().unwrap(),
            data_file("localhost.cert.pem"),
            data_file("localhost.key.pem"),
        )],
    }
}

fn register_frame(src: NodeId, dst: NodeId, token: &str) -> Bytes {
    let msg = RelayMessage::Register {
        node_id: src,
        token_hash: token_fingerprint(token).to_vec(),
        requested_kbps: 0,
        room_tag: None,
    };
    let payload = encode_msg(&msg).unwrap();
    let header = Header::new(MessageType::RelayMgmt, src, dst, 1, payload.len() as u16);
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    encode_frame(&header, &payload, &mut out).unwrap();
    Bytes::from(out)
}

/// 跳过 Gossip / Ping 等控制帧，等一条 RelayMgmt 回帧。
async fn recv_mgmt(link: &ClientWsLink) -> RelayMessage {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = link.recv().await.expect("WSS 链路不应提前关闭");
            let Ok((header, payload)) = decode_frame(&frame) else {
                continue;
            };
            if header.msg_type != MessageType::RelayMgmt {
                continue;
            }
            if let Ok(msg) = decode_msg::<RelayMessage>(payload) {
                return msg;
            }
        }
    })
    .await
    .expect("5s 内未收到 RelayMgmt 回帧")
}

#[tokio::test]
async fn wss_register_returns_auth_accept_over_tls() {
    let dir = tmp_dir("wss-register");
    let (identity, _) = load_or_generate_keys(&dir).unwrap();
    let relay_id = identity.node_id();

    let server = RelayServer::start(config_with_ws(dir.clone()))
        .await
        .unwrap();
    let ws = server.ws_addrs().to_vec();
    assert_eq!(ws.len(), 1, "必须真的绑定到一个 WSS 端口");
    let url = format!("wss://localhost:{}/", ws[0].port());

    let client_id = NodeId([0x41; 8]);
    let link = ClientWsLink::connect(&url, None, true)
        .await
        .expect("WSS 握手应成功");
    link.send(register_frame(client_id, relay_id, TOKEN))
        .await
        .expect("Register 应能发出");

    match recv_mgmt(&link).await {
        RelayMessage::AuthAccept {
            node_id,
            heartbeat_interval_ms,
            ..
        } => {
            assert_eq!(node_id, client_id, "回帧必须发给 WSS 入站的那个节点");
            assert!(heartbeat_interval_ms > 0);
        }
        other => panic!("期望 AuthAccept，收到 {other:?}"),
    }
    // 会话确实建立（说明 WSS 首帧没被「取 NodeId」吞掉，而是进了 RelayMgmt 状态机）。
    assert_eq!(server.snapshot().active_sessions, 1);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn wss_register_with_wrong_token_is_rejected() {
    let dir = tmp_dir("wss-bad-token");
    let (identity, _) = load_or_generate_keys(&dir).unwrap();
    let relay_id = identity.node_id();
    let server = RelayServer::start(config_with_ws(dir.clone()))
        .await
        .unwrap();
    let port = server.ws_addrs()[0].port();

    let client_id = NodeId([0x42; 8]);
    let link = ClientWsLink::connect(&format!("wss://localhost:{port}/"), None, true)
        .await
        .unwrap();
    link.send(register_frame(client_id, relay_id, "wrong-token-value"))
        .await
        .unwrap();

    match recv_mgmt(&link).await {
        RelayMessage::AuthReject { node_id, .. } => assert_eq!(node_id, client_id),
        other => panic!("错误令牌必须被拒，收到 {other:?}"),
    }
    assert_eq!(
        server.snapshot().active_sessions,
        0,
        "被拒的注册不得建立会话"
    );

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blind_relay_rejects_wss_listen() {
    let dir = tmp_dir("wss-blind");
    let mut config = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), dir.clone(), "x");
    config.admission = RelayConfig::blind();
    config.ws_listen.push(RelayWsListen::new(
        "127.0.0.1:0".parse().unwrap(),
        data_file("localhost.cert.pem"),
        data_file("localhost.key.pem"),
    ));
    let err = config.validate().expect_err("盲中继不支持 WSS 入站");
    assert!(err.to_string().contains("WSS"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wss_listen_requires_cert_and_key() {
    let dir = tmp_dir("wss-no-cert");
    let mut config = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), dir.clone(), TOKEN);
    config
        .ws_listen
        .push(RelayWsListen::new("127.0.0.1:0".parse().unwrap(), "", ""));
    assert!(config.validate().is_err(), "缺证书/私钥必须 fail-closed");
    let _ = std::fs::remove_dir_all(&dir);
}
