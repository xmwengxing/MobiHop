//! UDP 链路 loopback 互通测试。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use mobihop_transport::{PeerLink, UdpLink};

#[tokio::test]
async fn udp_loopback_roundtrip() {
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let a = UdpLink::bind(loopback).await.unwrap();
    let b = UdpLink::bind(loopback).await.unwrap();
    a.connect(b.local_addr().unwrap()).await.unwrap();
    b.connect(a.local_addr().unwrap()).await.unwrap();

    let frame = Bytes::from_static(b"mobihop udp frame");
    a.send(frame.clone()).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, frame);

    b.send(Bytes::from_static(b"reply")).await.unwrap();
    let got2 = tokio::time::timeout(Duration::from_secs(2), a.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got2.as_ref(), b"reply");
}
