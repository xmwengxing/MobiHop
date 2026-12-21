//! 双栈 UDP 监听（`[::]` + `IPV6_V6ONLY=0`）：一个 socket 同时收 IPv4 与 IPv6。
//!
//! 这是「公网 IPv6 免端口映射直连」的接线基础：监听必须在 v6 socket 上接受
//! v4-mapped 的 IPv4 帧，否则同一个节点要么只有 v4、要么只有 v6。
//!
//! 两个断言：
//! 1. 入站 v4 源地址被还原成普通 IPv4（否则 peers / 中继路由里会出现两种表示，
//!    直连地址永远“匹配不上”）；
//! 2. 双栈 socket 能直接向 IPv4 目的发包（出站必须写成 v4-mapped）。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use mobihop_transport::hub::canonical_peer;
use mobihop_transport::UdpHub;

fn dual_bind() -> SocketAddr {
    "[::]:0".parse().expect("dual bind addr")
}

#[tokio::test]
async fn dual_stack_hub_receives_ipv4_and_canonicalizes_source() {
    let (hub, _incoming) = UdpHub::bind(dual_bind()).await.expect("bind dual stack");
    let port = hub.local_addr().expect("local addr").port();
    let mut observer = hub.observe_incoming();

    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind v4 sender");
    sender
        .send_to(b"hello", SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .expect("send v4 -> dual socket");

    let (src, frame) = tokio::time::timeout(Duration::from_secs(3), observer.recv())
        .await
        .expect("观察者必须收到帧（超时）")
        .expect("通道关闭");
    assert_eq!(&frame[..], b"hello");
    assert!(src.is_ipv4(), "v4-mapped 源地址必须还原成 IPv4，实际 {src}");

    assert_eq!(
        canonical_peer("[::ffff:127.0.0.1]:1234".parse().expect("mapped")),
        "127.0.0.1:1234".parse::<SocketAddr>().expect("v4")
    );
    // 纯 IPv6 源地址不得被改写。
    let v6: SocketAddr = "[240e::1]:9".parse().expect("v6");
    assert_eq!(canonical_peer(v6), v6);
}

#[tokio::test]
async fn dual_stack_hub_sends_to_ipv4_destination() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind v4 receiver");
    let dst = receiver.local_addr().expect("receiver addr");

    let (hub, _incoming) = UdpHub::bind(dual_bind()).await.expect("bind dual stack");
    hub.send_probe_to(dst, Bytes::from_static(b"ping"))
        .await
        .expect("双栈 socket 必须能向 IPv4 目的发包");

    let mut buf = [0u8; 32];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), receiver.recv_from(&mut buf))
        .await
        .expect("IPv4 对端必须收到（超时）")
        .expect("recv");
    assert_eq!(&buf[..n], b"ping");
}
