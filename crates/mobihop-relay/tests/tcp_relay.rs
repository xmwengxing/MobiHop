//! Phase 3 端到端集成测试：自建中继 TCP 支持（令牌模式 + 零知识盲中继 + TCP↔UDP 同房互通）。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage,
};
use mobihop_relay::{token_fingerprint, RelayConfig, RelayServer, RelayServerConfig};
use mobihop_transport::{PeerLink, TcpLink};
use tokio::net::UdpSocket;

const TOKEN: &str = "phase3-tcp-relay-token";

fn tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir()
        .join("mobihop-tcp-relay-tests")
        .join(format!("{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn mgmt_wire(src: NodeId, dst: NodeId, msg: &RelayMessage) -> Bytes {
    let payload = encode_msg(msg).unwrap();
    let header = Header::new(MessageType::RelayMgmt, src, dst, 1, payload.len() as u16);
    let mut out = Vec::new();
    encode_frame(&header, &payload, &mut out).unwrap();
    Bytes::from(out)
}

fn data_wire(src: NodeId, dst: NodeId, body: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, body.len() as u16);
    let mut out = Vec::new();
    encode_frame(&header, body, &mut out).unwrap();
    Bytes::from(out)
}

async fn recv_mgmt(link: &TcpLink) -> RelayMessage {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = link.recv().await.expect("tcp recv");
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
    .expect("5s 内未收到 TCP RelayMgmt 应答")
}

#[tokio::test]
async fn token_relay_accepts_tcp_register_and_forwards_between_tcp_peers() {
    let dir = tmp_dir("token-tcp");
    let server = RelayServer::start(RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        seeds: Vec::new(),
        admission: RelayConfig::new(TOKEN),
        tcp_listen: Some("127.0.0.1:0".parse().unwrap()),
        ws_listen: Vec::new(),
    })
    .await
    .unwrap();
    let tcp_addr = server.tcp_addr().expect("TCP 监听应就绪");
    let relay_id = server.node_id();

    let a_id = NodeId([0x11; 8]);
    let b_id = NodeId([0x22; 8]);
    let a = TcpLink::connect_timeout(tcp_addr, Duration::from_secs(3))
        .await
        .unwrap();
    let b = TcpLink::connect_timeout(tcp_addr, Duration::from_secs(3))
        .await
        .unwrap();

    for (id, link) in [(a_id, &a), (b_id, &b)] {
        let reg = RelayMessage::Register {
            node_id: id,
            token_hash: token_fingerprint(TOKEN).to_vec(),
            requested_kbps: 0,
            room_tag: None,
        };
        link.send(mgmt_wire(id, relay_id, &reg)).await.unwrap();
        let reply = recv_mgmt(link).await;
        assert!(
            matches!(reply, RelayMessage::AuthAccept { node_id, .. } if node_id == id),
            "TCP 令牌注册应成功: {reply:?}"
        );
    }

    // A 通过 TCP 发业务帧给 B，应经中继转发到达 B 的 TCP 连接。
    a.send(data_wire(a_id, b_id, b"hello-via-token-tcp"))
        .await
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = b.recv().await.unwrap();
            let Ok((hdr, payload)) = decode_frame(&frame) else {
                continue;
            };
            if hdr.msg_type == MessageType::Data {
                return (hdr.src, payload.to_vec());
            }
        }
    })
    .await
    .expect("B 应在 5s 内收到经 TCP 令牌中继转发的业务帧");
    assert_eq!(received.0, a_id);
    assert_eq!(received.1, b"hello-via-token-tcp");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn blind_relay_tcp_discover_register_and_tcp_udp_room_interop() {
    let dir = tmp_dir("blind-tcp-interop");
    let server = RelayServer::start(RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        seeds: Vec::new(),
        admission: RelayConfig::blind(),
        tcp_listen: Some("127.0.0.1:0".parse().unwrap()),
        ws_listen: Vec::new(),
    })
    .await
    .unwrap();
    let udp_addr = server.local_addr();
    let tcp_addr = server.tcp_addr().expect("盲中继 TCP 监听应就绪");
    let relay_id = server.node_id();
    let room = [0xAB; 8];

    // 1) TCP Discover 自动识别中继 NodeId
    let probe = TcpLink::connect_timeout(tcp_addr, Duration::from_secs(3))
        .await
        .unwrap();
    let probe_id = NodeId([0x01; 8]);
    probe
        .send(mgmt_wire(
            probe_id,
            NodeId([0u8; 8]),
            &RelayMessage::Discover {
                node_id: probe_id,
                version: 1,
                room_tag: Some(room),
            },
        ))
        .await
        .unwrap();
    let disc = recv_mgmt(&probe).await;
    assert!(
        matches!(disc, RelayMessage::DiscoverReply { node_id, .. } if node_id == relay_id),
        "TCP Discover 必须返回真实中继 NodeId: {disc:?}"
    );
    drop(probe);

    // 2) TCP 客户端 A 与 UDP 客户端 B 加入同一盲中继房间
    let a_id = NodeId([0xA1; 8]);
    let b_id = NodeId([0xB2; 8]);

    let a_tcp = TcpLink::connect_timeout(tcp_addr, Duration::from_secs(3))
        .await
        .unwrap();
    a_tcp
        .send(mgmt_wire(
            a_id,
            relay_id,
            &RelayMessage::Register {
                node_id: a_id,
                token_hash: Vec::new(),
                requested_kbps: 0,
                room_tag: Some(room),
            },
        ))
        .await
        .unwrap();
    let accept_a = recv_mgmt(&a_tcp).await;
    assert!(matches!(accept_a, RelayMessage::AuthAccept { node_id, .. } if node_id == a_id));

    let b_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    b_udp
        .send_to(
            &mgmt_wire(
                b_id,
                relay_id,
                &RelayMessage::Register {
                    node_id: b_id,
                    token_hash: Vec::new(),
                    requested_kbps: 0,
                    room_tag: Some(room),
                },
            ),
            udp_addr,
        )
        .await
        .unwrap();
    let mut ubuf = [0u8; 2048];
    let accept_b = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = b_udp.recv_from(&mut ubuf).await.unwrap();
            let Ok((hdr, payload)) = decode_frame(&ubuf[..n]) else {
                continue;
            };
            if hdr.msg_type == MessageType::RelayMgmt {
                if let Ok(msg) = decode_msg::<RelayMessage>(payload) {
                    return msg;
                }
            }
        }
    })
    .await
    .expect("UDP 客户端注册超时");
    assert!(matches!(accept_b, RelayMessage::AuthAccept { node_id, .. } if node_id == b_id));

    // 3) TCP 客户端 A → UDP 客户端 B 单播转发
    a_tcp
        .send(data_wire(a_id, b_id, b"tcp-to-udp-blind"))
        .await
        .unwrap();
    let got_on_udp = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = b_udp.recv_from(&mut ubuf).await.unwrap();
            let Ok((hdr, payload)) = decode_frame(&ubuf[..n]) else {
                continue;
            };
            if hdr.msg_type == MessageType::Data {
                return (hdr.src, payload.to_vec());
            }
        }
    })
    .await
    .expect("UDP 客户端未收到 TCP 成员发来的单播帧");
    assert_eq!(got_on_udp.0, a_id);
    assert_eq!(got_on_udp.1, b"tcp-to-udp-blind");

    // 4) UDP 客户端 B → TCP 客户端 A 单播转发
    b_udp
        .send_to(&data_wire(b_id, a_id, b"udp-to-tcp-blind"), udp_addr)
        .await
        .unwrap();
    let got_on_tcp = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = a_tcp.recv().await.unwrap();
            let Ok((hdr, payload)) = decode_frame(&frame) else {
                continue;
            };
            if hdr.msg_type == MessageType::Data {
                return (hdr.src, payload.to_vec());
            }
        }
    })
    .await
    .expect("TCP 客户端未收到 UDP 成员发来的单播帧");
    assert_eq!(got_on_tcp.0, b_id);
    assert_eq!(got_on_tcp.1, b"udp-to-tcp-blind");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// P10-03：同一条 TCP 连接换房重新注册后，数据通道必须仍然可用
/// （此前 `data_rx` 一次性 take，旧链路被摘除后接收端析构、新房间数据面静默丢帧）。
#[tokio::test]
async fn blind_tcp_same_connection_room_switch_keeps_data_channel() {
    let dir = tmp_dir("blind-tcp-room-switch");
    let server = RelayServer::start(RelayServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        seeds: Vec::new(),
        admission: RelayConfig::blind(),
        tcp_listen: Some("127.0.0.1:0".parse().unwrap()),
        ws_listen: Vec::new(),
    })
    .await
    .unwrap();
    let udp_addr = server.local_addr();
    let tcp_addr = server.tcp_addr().expect("盲中继 TCP 监听应就绪");
    let relay_id = server.node_id();
    let room1 = [0xCD; 8];
    let room2 = [0xCE; 8];
    let a_id = NodeId([0xA3; 8]);
    let b_id = NodeId([0xB4; 8]);

    let a_tcp = TcpLink::connect_timeout(tcp_addr, Duration::from_secs(3))
        .await
        .unwrap();
    let b_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut ubuf = [0u8; 2048];

    let register_a = |room: [u8; 8]| {
        mgmt_wire(
            a_id,
            relay_id,
            &RelayMessage::Register {
                node_id: a_id,
                token_hash: Vec::new(),
                requested_kbps: 0,
                room_tag: Some(room),
            },
        )
    };
    let register_b = |room: [u8; 8]| {
        mgmt_wire(
            b_id,
            relay_id,
            &RelayMessage::Register {
                node_id: b_id,
                token_hash: Vec::new(),
                requested_kbps: 0,
                room_tag: Some(room),
            },
        )
    };

    // 双方先在 room1 注册。
    a_tcp.send(register_a(room1)).await.unwrap();
    assert!(
        matches!(recv_mgmt(&a_tcp).await, RelayMessage::AuthAccept { node_id, .. } if node_id == a_id)
    );
    b_udp.send_to(&register_b(room1), udp_addr).await.unwrap();
    let mut got = None;
    for _ in 0..10 {
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), b_udp.recv_from(&mut ubuf))
            .await
            .expect("UDP 注册应答超时")
            .unwrap();
        if let Ok((hdr, payload)) = decode_frame(&ubuf[..n]) {
            if hdr.msg_type == MessageType::RelayMgmt {
                if let Ok(msg) = decode_msg::<RelayMessage>(payload) {
                    got = Some(msg);
                    break;
                }
            }
        }
    }
    assert!(matches!(got, Some(RelayMessage::AuthAccept { node_id, .. }) if node_id == b_id));

    // A 在同一条 TCP 连接上换到 room2，B 从同一 UDP socket 也换到 room2。
    a_tcp.send(register_a(room2)).await.unwrap();
    assert!(
        matches!(recv_mgmt(&a_tcp).await, RelayMessage::AuthAccept { node_id, .. } if node_id == a_id),
        "同一 TCP 连接换房重新注册应成功"
    );
    b_udp.send_to(&register_b(room2), udp_addr).await.unwrap();
    let mut got = None;
    for _ in 0..10 {
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), b_udp.recv_from(&mut ubuf))
            .await
            .expect("UDP 换房应答超时")
            .unwrap();
        if let Ok((hdr, payload)) = decode_frame(&ubuf[..n]) {
            if hdr.msg_type == MessageType::RelayMgmt {
                if let Ok(msg) = decode_msg::<RelayMessage>(payload) {
                    got = Some(msg);
                    break;
                }
            }
        }
    }
    assert!(matches!(got, Some(RelayMessage::AuthAccept { node_id, .. }) if node_id == b_id));

    // 换房后 A → B 数据帧仍须经同一条 TCP 连接进入新房间并送达 B。
    a_tcp
        .send(data_wire(a_id, b_id, b"tcp-room-switch-data"))
        .await
        .unwrap();
    let payload = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, _) = b_udp.recv_from(&mut ubuf).await.unwrap();
            let Ok((hdr, payload)) = decode_frame(&ubuf[..n]) else {
                continue;
            };
            if hdr.msg_type == MessageType::Data && hdr.src == a_id {
                return payload.to_vec();
            }
        }
    })
    .await
    .expect("换房后 B 应在 5s 内收到 A 经 TCP 转发的数据帧");
    assert_eq!(payload, b"tcp-room-switch-data");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
