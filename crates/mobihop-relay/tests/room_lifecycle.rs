//! ISS-P2-09 / AUD-REL-01：盲中继房间的 `Router` 生命周期（不得泄漏维护协程）。
//!
//! 背景：盲中继按房间各建一套 `Router`（ADR-0009）。此前 `Router` 没有停机出口，
//! 房间被驱逐时只是丢弃句柄，routing 层的 200ms tick 维护任务**继续永久空转**
//! —— 每驱逐一个房间泄漏一个协程，长跑公共中继会持续堆积。
//!
//! 现在 routing 侧补了 `Router::shutdown()`，房间销毁与中继停机都会调用它；
//! 且维护任务只持 `Weak<Inner>`，最后一个句柄消失即退出。
//!
//! 验证范围：真实 UDP 回环 + 真实盲中继装配（不触公网、不改宿主网络）。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage,
};
use mobihop_relay::{RelayConfig, RelayServer, RelayServerConfig, RoomTag};
use mobihop_routing::Router;
use tokio::net::UdpSocket;

fn tmp_dir(tag_name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/mh-relay-room-tests")
        .join(format!("{tag_name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn blind_config(dir: PathBuf) -> RelayServerConfig {
    RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        seeds: Vec::new(),
        admission: RelayConfig::blind(),
        tcp_listen: None,
        ws_listen: Vec::new(),
    }
}

async fn register(sock: &UdpSocket, server: SocketAddr, node: NodeId, room: RoomTag) {
    let msg = RelayMessage::Register {
        node_id: node,
        token_hash: Vec::new(),
        requested_kbps: 0,
        room_tag: Some(room),
    };
    let payload = encode_msg(&msg).unwrap();
    let header = Header::new(
        MessageType::RelayMgmt,
        node,
        NodeId([0xEE; 8]),
        1,
        payload.len() as u16,
    );
    let mut out = Vec::new();
    encode_frame(&header, &payload, &mut out).unwrap();
    sock.send_to(&out, server).await.unwrap();

    let mut buf = [0u8; 4096];
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = sock.recv_from(&mut buf).await.expect("recv_from");
            let Ok((h, p)) = decode_frame(&buf[..n]) else {
                continue;
            };
            if h.msg_type != MessageType::RelayMgmt {
                continue;
            }
            if let Ok(m) = decode_msg::<RelayMessage>(p) {
                return m;
            }
        }
    })
    .await
    .expect("5s 内未收到 RelayMgmt 回帧");
    match reply {
        RelayMessage::AuthAccept { node_id, .. } => assert_eq!(node_id, node),
        other => panic!("期望 AuthAccept，收到 {other:?}"),
    }
}

/// 盲中继停机后，房间 Router 的维护任务必须全部回收（不得泄漏协程）。
#[tokio::test]
async fn blind_relay_shutdown_releases_room_routers() {
    let before = Router::live_maintenance_tasks();

    let server = RelayServer::start(blind_config(tmp_dir("room-shutdown")))
        .await
        .unwrap();
    assert!(server.is_blind());
    let listen = server.local_addr();

    // 建一个房间（房间 Router 会额外启动一个维护任务）。
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let node = NodeId([0xA1; 8]);
    register(&sock, listen, node, [0x11; 8]).await;
    assert_eq!(server.room_count(), 1, "注册后必须有一个房间");
    assert!(
        Router::live_maintenance_tasks() >= before + 2,
        "中继自身 + 房间 Router 各对应一个维护任务（实际 {}）",
        Router::live_maintenance_tasks()
    );

    server.shutdown().await;

    // 中止是异步生效的：给运行时一点时间回收。
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        Router::live_maintenance_tasks(),
        before,
        "停机后不得残留房间 Router 的维护任务（每房间泄漏一个协程）"
    );
}
