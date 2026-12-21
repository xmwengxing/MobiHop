//! P4.1 修复回归：**WSS 降级期的 UDP 探针必须进探针通道，而不是被当成新邻居**。
//!
//! 真机根因（`可观测性说明` §8.3）：降级到 WSS 后节点会 `forget(对端udp地址)`，
//! 对端发来的 UDP 探针在 hub 里没有 peers 条目，于是落进“未知来源”分支，被塞进一条
//! 没人读取的链路 —— 应答永远不发，探针丢包恒为 1.0，回切判据永远不满足。
//!
//! 本测试直接打到 hub 收包路径：先让探针来源地址变成“未知来源”，再断言
//! ① 它出现在探针通道；② 不会被当成入站邻居（`incoming` 无事件）。

use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, encode_msg, Flags, Header, MessageType, NodeId, Ping};
use mobihop_transport::{PeerLink, UdpHub};

fn probe_frame(src: NodeId, dst: NodeId) -> Bytes {
    let payload = encode_msg(&Ping {
        timestamp_ms: 42,
        nonce: 7,
    })
    .unwrap();
    let header = Header::new(MessageType::UdpProbe, src, dst, 0, payload.len() as u16)
        .with_flags(Flags::default().with_ack_req(true));
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).unwrap();
    Bytes::from(buf)
}

#[tokio::test]
async fn unknown_src_udp_probe_reaches_probe_channel_without_creating_a_link() {
    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut probes = hub.observe_probes();

    let id_a = NodeId([9; 8]);
    let id_b = NodeId([8; 8]);
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender
        .send_to(&probe_frame(id_a, id_b), hub.local_addr().unwrap())
        .await
        .unwrap();

    let (addr, frame) = tokio::time::timeout(Duration::from_secs(2), probes.recv())
        .await
        .expect("探针未进入探针通道（回切将永远不可达）")
        .expect("探针通道已关闭");
    assert_eq!(addr, sender.local_addr().unwrap());
    let (header, payload) = mobihop_proto::decode_frame(&frame).expect("探针帧应可解码");
    assert_eq!(header.msg_type, MessageType::UdpProbe);
    assert!(header.flags.ack_req());
    assert_eq!(mobihop_proto::decode_msg::<Ping>(payload).unwrap().nonce, 7);

    // 关键：探针不是邻居发现帧，不得创建入站链路。
    assert!(
        tokio::time::timeout(Duration::from_millis(300), incoming.recv())
            .await
            .is_err(),
        "探针不应触发入站邻居发现"
    );
}

#[tokio::test]
async fn probe_from_known_addr_is_reported_on_the_probe_channel_and_delivered_to_the_link() {
    // 已登记地址的探针：既给探针通道（保证 WSS 期一定有应答），也照常投递给链路
    // （UDP 期路由层照旧处理）。两者同时发生，不影响丢包窗口口径。
    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut probes = hub.observe_probes();
    let id_a = NodeId([3; 8]);
    let id_b = NodeId([4; 8]);

    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let data_header = Header::new(MessageType::Data, id_a, id_b, 0, 2);
    let mut buf = Vec::new();
    encode_frame(&data_header, b"hi", &mut buf).unwrap();
    sender
        .send_to(&buf, hub.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer, link) = tokio::time::timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("首次数据帧应触发入站发现")
        .expect("incoming closed");
    // 先取走触发发现的那帧数据，避免与探针混淆。
    link.recv().await.unwrap();

    sender
        .send_to(&probe_frame(id_a, id_b), hub.local_addr().unwrap())
        .await
        .unwrap();

    let (addr, _frame) = tokio::time::timeout(Duration::from_secs(2), probes.recv())
        .await
        .expect("已登记地址的探针同样必须进入探针通道")
        .expect("probe channel closed");
    assert_eq!(addr, sender.local_addr().unwrap());

    let delivered = tokio::time::timeout(Duration::from_secs(2), link.recv())
        .await
        .expect("探针仍应投递给已登记链路")
        .expect("link closed");
    assert_eq!(&delivered[32..], &probe_frame(id_a, id_b)[32..]);
}
