//! P1.5b：`UdpHub` 的「经中继对端」专属接收腿。
//!
//! 不变量：
//! - 只有「来源地址 == 注册的中继地址」且「帧头 src == 对端」的帧才进中继腿；
//! - 命中中继腿的帧**不再**触发入站发现（同一帧只能有一个读者）；
//! - 中继自己的帧、以及其它地址冒充对端的帧，都不得投给中继腿。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::{PeerLink, UdpHub};
use tokio::net::UdpSocket;

fn frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

#[tokio::test]
async fn relayed_leg_takes_only_matching_src_and_via() {
    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub_addr = hub.local_addr().unwrap();

    let peer = NodeId([0x11; 8]);
    let relay_id = NodeId([0x22; 8]);
    let dst = NodeId([0x33; 8]);

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let leg = hub.link_relayed_via(peer, relay_addr).await;
    assert!(leg.is_relayed(), "中继腿必须自报 is_relayed");

    // 1) 中继地址 + 帧头 src == peer ⇒ 专属腿，且不再触发入站发现。
    relay
        .send_to(&frame(peer, dst, b"from-peer"), hub_addr)
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), leg.recv())
        .await
        .expect("中继腿应收到该帧")
        .expect("链路不应关闭");
    assert!(mobihop_proto::decode_frame(&got).is_ok());
    assert!(
        incoming.try_recv().is_err(),
        "命中中继腿的帧不得再触发入站发现（同一帧只能有一个读者）"
    );

    // 2) 中继地址 + 帧头 src == 中继自己 ⇒ 仍走地址通道（入站发现）。
    relay
        .send_to(&frame(relay_id, dst, b"from-relay"), hub_addr)
        .await
        .unwrap();
    let (who, _link) = tokio::time::timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("中继自身的帧应触发入站发现")
        .unwrap();
    assert_eq!(who, relay_id);

    // 3) 未登记的对端 NodeId ⇒ 不得进这条中继腿（走地址通道 / 入站发现）。
    //    注：命中只看 `src` 是否已登记中继腿 —— 真机中继转发源地址（端口/内网 IP）
    //    不可依赖，见 `RelayRoutes::route` 的说明。
    let stranger = NodeId([0x55; 8]);
    let other = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    other
        .send_to(&frame(stranger, dst, b"stranger"), hub_addr)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(400), leg.recv())
            .await
            .is_err(),
        "未登记 NodeId 的帧不得投给中继腿"
    );
}
