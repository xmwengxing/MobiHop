//! P1.2 回归：observer 上报语义**未被收窄**（按 A/B 证据回退）+ P2.1 裸 STUN 帧通道完好。
//!
//! 本测试固定「每个入站帧都上报 observer」的既有语义：`0x04 Data` / `0x05 HolePunch`
//! / 裸 STUN 回包都应带真实源地址到达观察者。P1.2 曾尝试把 observer 收窄为
//! 「裸 STUN 或 HolePunch」，A/B 无可复现收益，故已回退；若将来有人再次收窄，
//! 此测试会强制其显式保留 P2.1 公共 STUN 所需的裸帧通道与 HolePunch 通道。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{decode_frame, encode_frame, Header, MessageType, NodeId};
use mobihop_transport::{stun::looks_like_stun, UdpHub};
use tokio::time::timeout;

fn mh_frame(msg_type: MessageType) -> Bytes {
    let header = Header::new(msg_type, NodeId([1; 8]), NodeId([2; 8]), 0, 0);
    let mut buf = Vec::new();
    encode_frame(&header, &[], &mut buf).expect("encode_frame");
    Bytes::from(buf)
}

/// RFC 5389 Binding Success Response 头部（20B：类型 + 长度 + magic cookie + 12B txid）。
fn raw_stun_frame() -> Bytes {
    let mut b = vec![0x01u8, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42];
    b.extend_from_slice(&[0xAAu8; 12]);
    let f = Bytes::from(b);
    assert!(looks_like_stun(&f), "构造的必须是疑似 STUN 帧");
    assert!(
        decode_frame(&f).is_err(),
        "裸 STUN 回包不能解码为 MobiHop 帧"
    );
    f
}

#[tokio::test]
async fn observer_reports_data_holepunch_and_raw_stun_with_real_source() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind hub");
    let mut obs = hub.observe_incoming();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = hub.local_addr().unwrap();
    let src = sender.local_addr().unwrap();

    let frames = [
        mh_frame(MessageType::Data),
        mh_frame(MessageType::HolePunch),
        raw_stun_frame(),
    ];
    for f in frames {
        sender.send_to(&f[..], dst).await.unwrap();
        let (got_src, got) = timeout(Duration::from_secs(2), obs.recv())
            .await
            .expect("observer 应收到帧")
            .expect("观察通道不应关闭");
        assert_eq!(got_src, src, "必须带真实 UDP 源地址");
        assert_eq!(&got[..], &f[..], "观察者应收到完整帧副本");
    }
}
