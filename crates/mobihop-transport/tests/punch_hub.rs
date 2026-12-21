//! M4 打洞基础设施测试：UdpHub 同 socket 探测发送与入站源地址观察。

use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::UdpHub;
use tokio::time::timeout;

fn probe_frame() -> Bytes {
    let header = Header::new(MessageType::HolePunch, NodeId([1; 8]), NodeId([2; 8]), 0, 0);
    let mut buf = Vec::new();
    encode_frame(&header, &[], &mut buf).unwrap();
    Bytes::from(buf)
}

#[tokio::test]
async fn send_probe_to_reaches_arbitrary_address_without_registering_peer() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let frame = probe_frame();

    hub.send_probe_to(peer_addr, frame.clone()).await.unwrap();

    let mut buf = [0u8; 64];
    let (n, from) = timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
        .await
        .expect("探测应到达目标地址")
        .unwrap();
    assert_eq!(&buf[..n], &frame[..]);
    assert_eq!(from, hub.local_addr().unwrap(), "必须复用同一 socket/端口");
}

#[tokio::test]
async fn observe_incoming_reports_real_source_address() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut obs = hub.observe_incoming();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let frame = probe_frame();

    sender
        .send_to(&frame, hub.local_addr().unwrap())
        .await
        .unwrap();

    let (src, got) = timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("观察者应收到帧")
        .expect("观察通道不应关闭");
    assert_eq!(src, sender.local_addr().unwrap(), "源地址必须是真实 UDP 源");
    assert_eq!(&got[..], &frame[..]);
}

#[tokio::test]
async fn link_for_direct_can_send_and_receive_like_link_to() {
    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let link = hub.link_for_direct(peer_addr).await;
    let frame = probe_frame();

    // send 走 HubLink::send（PeerLink trait）。
    use mobihop_transport::PeerLink;
    link.send(frame.clone()).await.unwrap();

    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
        .await
        .expect("直连链路应能发出帧")
        .unwrap();
    assert_eq!(&buf[..n], &frame[..]);
    // 未注册 observer 时 incoming 不应因为 link_for_direct 而误报。
    assert!(timeout(Duration::from_millis(100), incoming.recv())
        .await
        .is_err());
}
