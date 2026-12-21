//! ISS-P2-08 / ISS-P2-09：入站观察通道的**有界**语义与出口计数口径。
//!
//! 1. ISS-P2-08：盲中继对「未知包」逐包观测，历史 API 是**无界**通道 —
//!    入站洪泛时队列长度没有上界。现在提供有界变体，满则丢帧并计数；
//!    并支持按帧类型过滤，避免无关业务帧占满队列把管理帧挤掉。
//! 2. ISS-P2-09：出口三桶此前在**发送之前**自增 —— 自愈探测（直连不新鲜时
//!    强行往直连地址发）一旦发送失败，`egress_direct` 仍然 +1，
//!    「自愈中的中继回退」被误记成直连出口。现在只统计**真正发出去**的帧。

use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::{PeerLink, UdpHub};
use tokio::time::timeout;

fn frame(msg_type: MessageType, counter: u64) -> Bytes {
    let header = Header::new(msg_type, NodeId([1; 8]), NodeId([2; 8]), counter, 0);
    let mut buf = Vec::new();
    encode_frame(&header, &[], &mut buf).unwrap();
    Bytes::from(buf)
}

async fn send_n(sock: &tokio::net::UdpSocket, to: std::net::SocketAddr, n: u64, msg: MessageType) {
    for i in 0..n {
        sock.send_to(&frame(msg, i), to).await.unwrap();
        // 让 demux 有机会逐帧处理（否则内核缓冲可能批量合并，计数仍然正确）。
        if i % 64 == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// 有界观察通道：不消费时队列封顶，丢弃被计数（内存不再无上限增长）。
#[tokio::test]
async fn bounded_observer_caps_the_queue_and_counts_drops() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut obs = hub.observe_incoming_bounded();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub.local_addr().unwrap();

    let drops_before = UdpHub::observer_drops();
    let total = (mobihop_transport::OBSERVER_CAP as u64) + 512;
    send_n(&sender, hub_addr, total, MessageType::HolePunch).await;

    // 队列封顶：消费端不取时，待处理帧堆积在**有界**队列里，多余的被丢弃。
    let mut received = 0usize;
    while let Ok(Some(_)) = timeout(Duration::from_millis(200), obs.recv()).await {
        received += 1;
    }
    assert!(
        UdpHub::observer_drops() > drops_before,
        "被丢弃的帧副本必须计数（洪泛下内存不得无上限增长）"
    );
    assert!(
        received < total as usize,
        "有界队列下收到的副本必须少于发送总数（收到 {received} / 发送 {total}）"
    );
}

/// 帧类型过滤：只复制关心的帧（洪泛的无关帧不得挤占管理帧的队列）。
#[tokio::test]
async fn bounded_observer_filters_by_frame_type() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut obs = hub.observe_incoming_bounded_filtered(|header| {
        header
            .map(|h| h.msg_type == MessageType::RelayMgmt)
            .unwrap_or(false)
    });
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub.local_addr().unwrap();

    // 大量业务帧：不得进入观察队列。
    send_n(&sender, hub_addr, 64, MessageType::Data).await;
    assert!(
        timeout(Duration::from_millis(300), obs.recv())
            .await
            .is_err(),
        "被过滤掉的帧类型不得进入观察队列"
    );

    // 管理帧必须到达。
    sender
        .send_to(&frame(MessageType::RelayMgmt, 1), hub_addr)
        .await
        .unwrap();
    let (_src, got) = timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("过滤后的管理帧必须送达观察者")
        .expect("观察通道不应关闭");
    assert!(!got.is_empty());
}

/// 裸 STUN 回包（非 MobiHop 线速帧）必须能到达有界观察者。
///
/// 节点侧打洞状态机消费的是**原始 STUN 数据报**（不是 32B 头帧），
/// 因此「全量有界观察者」不能把无法解码的帧过滤掉。
#[tokio::test]
async fn bounded_observer_delivers_raw_stun_replies() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    // 全量观察者（节点侧打洞用）：放行一切，包括无法解码的裸 STUN。
    let mut obs = hub.observe_incoming_bounded();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub.local_addr().unwrap();

    // 本地 STUN fixture：一个 Binding Success Response（裸 STUN，不是 MobiHop 帧）。
    let request = mobihop_transport::stun::BindingRequest::new();
    let stun_bytes = request.encode();
    assert!(
        mobihop_transport::stun::looks_like_stun(&stun_bytes),
        "fixture 必须是合法 STUN 报文"
    );
    assert!(
        mobihop_proto::decode_frame_exact(&stun_bytes).is_err(),
        "fixture 不得是 MobiHop 线速帧（否则本用例失去意义）"
    );

    sender.send_to(&stun_bytes, hub_addr).await.unwrap();

    let (_src, got) = timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("裸 STUN 回包必须送达观察者（打洞状态机依赖它）")
        .expect("观察通道不应关闭");
    assert_eq!(&got[..], &stun_bytes[..], "必须是原始字节");
}

/// 出口计数只在**发送成功**后自增（自愈探测发不出去时不得虚增 `egress_direct`）。
#[tokio::test]
async fn failed_sends_do_not_inflate_the_egress_buckets() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    // IPv4 socket 上发往 IPv6 目的地必定失败（地址族不匹配）。
    let link = hub.link_to("[::1]:9".parse().unwrap()).await;

    let (direct_before, relay_before) = UdpHub::egress_counts();
    let errors_before = UdpHub::egress_send_errors();

    let err = link.send(frame(MessageType::Data, 1)).await;
    assert!(err.is_err(), "发往非法端口必须失败");

    let (direct_after, relay_after) = UdpHub::egress_counts();
    assert_eq!(
        direct_after - direct_before,
        0,
        "发送失败不得计入 egress_direct（自愈探测会虚增直连出口）"
    );
    assert_eq!(
        relay_after - relay_before,
        0,
        "发送失败不得计入 egress_relay"
    );
    assert_eq!(
        UdpHub::egress_send_errors() - errors_before,
        1,
        "发送失败必须单独计数"
    );
}
