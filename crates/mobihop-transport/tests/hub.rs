//! UdpHub 单 socket 多路分解回环测试。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::{PeerLink, UdpHub};

#[tokio::test]
async fn dropping_idle_hub_stops_discovery_and_releases_its_port() {
    let (hub, mut discoveries) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = hub.local_addr().unwrap();
    drop(hub);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), discoveries.recv())
            .await
            .expect("空闲 demux 必须在最后一个 Hub 释放时退出")
            .is_none()
    );
    let _rebound = tokio::net::UdpSocket::bind(addr)
        .await
        .expect("demux 不应继续持有监听端口");
}

#[tokio::test]
async fn active_link_owns_demux_until_its_last_receive_handle_is_dropped() {
    let (hub, mut discoveries) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = hub.local_addr().unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let leg = hub.link_to(peer.local_addr().unwrap()).await;
    drop(hub);
    let msg = frame(NodeId([1; 8]), NodeId([2; 8]), b"still live");
    peer.send_to(&msg, addr).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), leg.recv())
            .await
            .unwrap()
            .unwrap(),
        msg
    );
    drop(leg);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), discoveries.recv())
            .await
            .unwrap()
            .is_none()
    );
    let _rebound = tokio::net::UdpSocket::bind(addr).await.unwrap();
}

fn frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 0, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

#[tokio::test]
async fn hub_demux_and_inbound_discovery() {
    let (hub_a, mut incoming_a) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (hub_b, mut incoming_b) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr_b = hub_b.local_addr().unwrap();

    let id_a = NodeId([1; 8]);
    let id_b = NodeId([2; 8]);

    // A 出站链路到 B；B 尚无 A 的链路。
    let link_a = hub_a.link_to(addr_b).await;
    link_a.send(frame(id_a, id_b, b"hello")).await.unwrap();

    // B 从首帧发现 A 的 NodeId 与链路。
    let (discovered_id, link_b) = tokio::time::timeout(Duration::from_secs(2), incoming_b.recv())
        .await
        .expect("incoming timeout")
        .expect("incoming closed");
    assert_eq!(discovered_id, id_a);
    let got = link_b.recv().await.unwrap();
    assert_eq!(&got[32..], b"hello");

    // B 经发现链路回包 → A 的出站链路收到。
    link_b.send(frame(id_b, id_a, b"world")).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), link_a.recv())
        .await
        .expect("reply timeout")
        .unwrap();
    assert_eq!(&reply[32..], b"world");

    // A 侧不应产生重复入站发现（addr 已注册）。
    assert!(incoming_a.try_recv().is_err());
}

/// P4.4：UdpHub 的 IPv6 数据面必须与 IPv4 同语义（首帧发现、回包、无重复发现）。
#[tokio::test]
async fn hub_ipv6_demux_and_reply() {
    let (hub_a, mut incoming_a) = UdpHub::bind("[::1]:0".parse().unwrap()).await.unwrap();
    let (hub_b, mut incoming_b) = UdpHub::bind("[::1]:0".parse().unwrap()).await.unwrap();
    let addr_b = hub_b.local_addr().unwrap();
    assert!(addr_b.is_ipv6());

    let id_a = NodeId([5; 8]);
    let id_b = NodeId([6; 8]);
    let link_a = hub_a.link_to(addr_b).await;
    link_a.send(frame(id_a, id_b, b"v6 hello")).await.unwrap();

    let (discovered_id, link_b) = tokio::time::timeout(Duration::from_secs(2), incoming_b.recv())
        .await
        .expect("v6 incoming timeout")
        .expect("v6 incoming closed");
    assert_eq!(discovered_id, id_a);
    assert_eq!(&link_b.recv().await.unwrap()[32..], b"v6 hello");

    link_b.send(frame(id_b, id_a, b"v6 world")).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), link_a.recv())
        .await
        .expect("v6 reply timeout")
        .unwrap();
    assert_eq!(&reply[32..], b"v6 world");
    assert!(incoming_a.try_recv().is_err(), "v6 侧不得重复发现");
}

#[tokio::test]
async fn hub_link_to_shares_inbound_channel() {
    let (hub_a, _incoming_a) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (hub_b, mut incoming_b) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr_a = hub_a.local_addr().unwrap();
    let addr_b = hub_b.local_addr().unwrap();
    let id_a = NodeId([3; 8]);
    let id_b = NodeId([4; 8]);

    // B 先收到 A 的帧（入站发现），随后 B 也 link_to(A)：共享同一接收通道。
    let seed = hub_a.link_to(addr_b).await;
    seed.send(frame(id_a, id_b, b"first")).await.unwrap();
    let (_, link_b) = incoming_b.recv().await.unwrap();
    let outbound = hub_b.link_to(addr_a).await;

    // 两个 HubLink 共享通道：帧只被消费一次。
    let got = link_b.recv().await.unwrap();
    assert_eq!(&got[32..], b"first");

    // 经任一链路回包，A 都能收到。
    outbound.send(frame(id_b, id_a, b"second")).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), seed.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[32..], b"second");
}

#[tokio::test]
async fn hub_drops_garbage_and_unknown_overflow() {
    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = hub.local_addr().unwrap();
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // 垃圾数据报（非法头部）不应产生入站链路。
    sock.send_to(b"not a mobihop frame", addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(incoming.try_recv().is_err());

    // 合法帧正常发现。
    let id = NodeId([5; 8]);
    sock.send_to(&frame(id, NodeId([6; 8]), b"ok"), addr)
        .await
        .unwrap();
    let (discovered, link) = tokio::time::timeout(Duration::from_secs(2), incoming.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(discovered, id);
    let link = Arc::new(link);
    assert_eq!(&link.recv().await.unwrap()[32..], b"ok");
}
