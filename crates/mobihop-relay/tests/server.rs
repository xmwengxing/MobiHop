//! M6 生产接线：**真实 UDP 起服**端到端测试。
//!
//! 覆盖：Register 回帧、错误令牌拒绝、未认证业务帧被入站钩子丢弃、
//! Router 本地描述符发布 CAP_RELAY、重启恢复 NodeId、`run_relay` 响应停机 future。
//! 测试目录固定在 workspace `target/` 下，不依赖系统 `%TEMP%`。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage,
    RelayReason, HEADER_LEN,
};
use mobihop_relay::{
    load_or_generate_keys, run_relay, token_fingerprint, RelayConfig, RelaySeed, RelayServer,
    RelayServerConfig,
};
use mobihop_routing::CAP_RELAY;
use tokio::net::UdpSocket;

const TOKEN: &str = "relay-supersecret-token-2026";

fn tmp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/mh-relay-tests")
        .join(format!("{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: PathBuf) -> RelayServerConfig {
    RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        seeds: Vec::new(),
        admission: RelayConfig::new(TOKEN),
        tcp_listen: None,
        ws_listen: Vec::new(),
    }
}

fn frame(src: NodeId, dst: NodeId, msg_type: MessageType, payload_len: usize) -> Vec<u8> {
    let header = Header::new(msg_type, src, dst, 1, payload_len as u16);
    let mut out = Vec::with_capacity(HEADER_LEN + payload_len);
    out.resize(HEADER_LEN, 0u8);
    header.encode(&mut out).unwrap();
    out.resize(HEADER_LEN + payload_len, 0xA5);
    out
}

fn mgmt_frame(src: NodeId, dst: NodeId, msg: &RelayMessage) -> Vec<u8> {
    let payload = encode_msg(msg).unwrap();
    let header = Header::new(MessageType::RelayMgmt, src, dst, 1, payload.len() as u16);
    let mut out = Vec::new();
    encode_frame(&header, &payload, &mut out).unwrap();
    out
}

fn register(node_id: NodeId, token: &str) -> RelayMessage {
    RelayMessage::Register {
        node_id,
        token_hash: token_fingerprint(token).to_vec(),
        requested_kbps: 0,
        room_tag: None,
    }
}

/// 跳过 Gossip / Ping 等控制帧，只等一条 RelayMgmt 回帧。
async fn recv_mgmt(sock: &UdpSocket) -> RelayMessage {
    let mut buf = [0u8; 2048];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = sock.recv_from(&mut buf).await.expect("recv_from");
            let Ok((header, payload)) = decode_frame(&buf[..n]) else {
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
async fn real_udp_register_returns_auth_accept() {
    let dir = tmp_dir("register");
    let (identity, _) = load_or_generate_keys(&dir).unwrap();
    let relay_id = identity.node_id();
    let server = RelayServer::start(config(dir.clone())).await.unwrap();
    assert_eq!(server.node_id(), relay_id);

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_id = NodeId([0x31; 8]);
    let wire = mgmt_frame(client_id, relay_id, &register(client_id, TOKEN));
    client.send_to(&wire, server.local_addr()).await.unwrap();

    let client_addr = client.local_addr().unwrap();
    match recv_mgmt(&client).await {
        RelayMessage::AuthAccept {
            node_id,
            session_id,
            heartbeat_interval_ms,
            room_limit: None,
            observed_addr,
        } => {
            assert_eq!(node_id, client_id);
            assert_eq!(session_id, 1);
            assert!(heartbeat_interval_ms > 0);
            assert_eq!(
                observed_addr.map(std::net::SocketAddr::from),
                Some(client_addr),
                "UDP 令牌中继 AuthAccept 应回传中继观察到的真实客户端源地址"
            );
        }
        other => panic!("期望 AuthAccept，收到 {other:?}"),
    }
    assert_eq!(server.snapshot().active_sessions, 1);
    let listen = server.local_addr();
    let diagnostic = server.router().clone();
    server.shutdown().await;
    assert_eq!(diagnostic.link_count().await, 0);
    let _rebound = UdpSocket::bind(listen)
        .await
        .expect("活跃注册关停后，即使保留诊断句柄也应能复用端口");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn real_udp_wrong_token_returns_auth_reject() {
    let dir = tmp_dir("bad-token");
    let (identity, _) = load_or_generate_keys(&dir).unwrap();
    let relay_id = identity.node_id();
    let server = RelayServer::start(config(dir.clone())).await.unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_id = NodeId([0x32; 8]);
    let wire = mgmt_frame(
        client_id,
        relay_id,
        &register(client_id, "wrong-token-12345678"),
    );
    client.send_to(&wire, server.local_addr()).await.unwrap();

    assert_eq!(
        recv_mgmt(&client).await,
        RelayMessage::AuthReject {
            node_id: client_id,
            reason: RelayReason::AuthFailed,
        }
    );
    assert_eq!(server.snapshot().active_sessions, 0);
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn real_udp_unauthenticated_data_is_dropped_by_ingress() {
    let dir = tmp_dir("data-drop");
    let server = RelayServer::start(config(dir.clone())).await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_id = NodeId([0x41; 8]);
    let data = frame(client_id, server.node_id(), MessageType::Data, 16);
    client.send_to(&data, server.local_addr()).await.unwrap();

    for _ in 0..50 {
        if server.router().ingress_dropped() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        server.router().ingress_dropped() >= 1,
        "未认证业务帧必须在 Router 处理前被丢弃"
    );
    assert_eq!(server.snapshot().rejected_packets, 1);
    assert_eq!(server.snapshot().active_sessions, 0);
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn real_server_publishes_cap_relay_in_local_descriptor() {
    let dir = tmp_dir("caps");
    let server = RelayServer::start(config(dir.clone())).await.unwrap();
    let descriptor = server
        .router()
        .descriptor(server.node_id())
        .await
        .expect("本地描述符应存在");
    assert_ne!(descriptor.capabilities & CAP_RELAY, 0);
    descriptor.verify().unwrap();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn restart_keeps_node_id() {
    let dir = tmp_dir("restart");
    let first = RelayServer::start(config(dir.clone())).await.unwrap();
    let id1 = first.node_id();
    let addr = first.local_addr();
    let old_router = first.router().clone();
    first.shutdown().await;

    assert!(old_router.is_shutdown(), "外部留有 router 句柄也必须停机");
    let mut cfg = config(dir.clone());
    cfg.listen = addr;
    let second = RelayServer::start(cfg)
        .await
        .expect("同一个 UDP 端口应能立即重启");
    assert_eq!(second.node_id(), id1, "重启必须恢复同一 NodeId");
    second.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn run_relay_exits_when_shutdown_future_completes() {
    let dir = tmp_dir("shutdown");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let cfg = config(dir.clone());
    let task = tokio::spawn(async move {
        run_relay(cfg, async {
            let _ = rx.await;
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    tx.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("run_relay 应在 3s 内返回")
        .expect("任务不应 panic");
    assert!(result.is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn seed_parsing_and_server_config_validation() {
    let seed = RelaySeed::parse("127.0.0.1:51820=0102030405060708").unwrap();
    assert_eq!(seed.node_id, NodeId([1, 2, 3, 4, 5, 6, 7, 8]));
    assert_eq!(seed.addr.port(), 51820);
    assert!(RelaySeed::parse("127.0.0.1:51820").is_err());
    assert!(RelaySeed::parse("127.0.0.1:51820=zzz").is_err());
    assert!(RelaySeed::parse("not-an-addr=0102030405060708").is_err());
    assert!(RelaySeed::parse("127.0.0.1:51820=010203040506070").is_err());

    let mut cfg = config(tmp_dir("cfg"));
    assert!(cfg.validate().is_ok());
    cfg.data_dir = PathBuf::new();
    assert!(cfg.validate().is_err());
    let mut cfg2 = config(tmp_dir("cfg2"));
    cfg2.admission = RelayConfig::new("short");
    assert!(cfg2.validate().is_err());
}
