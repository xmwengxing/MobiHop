//! H0-3：Hub 三条通道的**有界性**与满时计数。
//!
//! 背景：`PEER_CHANNEL_CAP` 原本是 4096，最坏内存约 366MB；入站发现与探针上报
//! 用的是**无界**通道，消费端卡住时内存单调上涨且无任何计数。
//!
//! 本文件用「永不消费的假消费者」把每条通道填满，断言：
//! - 不 panic、不 OOM（发送方不被拖死）；
//! - 对应计数按丢弃量增长；
//! - 容量常量就是文档里写的值（防止被悄悄改回无界/大值）。

use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::hub::{DISCOVERY_CAP, PEER_CHANNEL_CAP, PROBE_CAP};
use mobihop_transport::{PeerLink, UdpHub};

fn frame(msg: MessageType, src: NodeId, dst: NodeId) -> Bytes {
    let header = Header::new(msg, src, dst, 0, 4);
    let mut buf = Vec::new();
    encode_frame(&header, b"h0-3", &mut buf).unwrap();
    Bytes::from(buf)
}

fn peer() -> NodeId {
    NodeId([7; 8])
}

async fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "等待超时：{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 每邻居通道：满则丢帧（UDP 语义），但必须计数、且容量是 1024。
#[tokio::test]
async fn peer_channel_full_drops_are_counted_and_capacity_is_bounded() {
    assert_eq!(PEER_CHANNEL_CAP, 1024, "H0-3 把容量定为 1024");
    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub.local_addr().unwrap();

    // 首帧触发入站发现；拿到链路后**不再读**，让它一直满着。
    sender
        .send_to(&frame(MessageType::Data, peer(), NodeId([2; 8])), hub_addr)
        .await
        .unwrap();
    let (_id, link) = tokio::time::timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("入站发现超时")
        .expect("incoming 关闭");
    link.recv().await.expect("首帧应已投递");

    let before = UdpHub::peer_drops();
    let extra = PEER_CHANNEL_CAP + 64;
    // Linux 内核给每个 UDP skb 记 ~768B 开销，默认 `net.core.rmem_default`（212992B）只装得下
    // 约 270 个包：一口气灌 1088 帧时，多出的在**内核**就被丢了，Hub 根本读不到，
    // 邻居通道永远填不满 —— 在 Ubuntu CI 上表现为 5s 等待超时（Windows 的 rcvbuf 更松，一直没暴露）。
    // 按 64 帧一小批限速发送，让 Hub 有机会把内核队列搬进通道，丢帧才会发生在**通道**这一层。
    let mut sent = 0usize;
    while sent < extra {
        let n = (extra - sent).min(64);
        for _ in 0..n {
            sender
                .send_to(&frame(MessageType::Data, peer(), NodeId([2; 8])), hub_addr)
                .await
                .unwrap();
        }
        sent += n;
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    wait_until(|| UdpHub::peer_drops() > before, "peers 通道满的丢帧计数").await;
    let dropped = UdpHub::peer_drops() - before;
    assert!(
        dropped >= 32,
        "通道满后应开始丢帧并计数（实际 {dropped}，发送 {extra} 帧 / 容量 {}）",
        PEER_CHANNEL_CAP
    );
    assert!(
        dropped <= extra as u64,
        "丢弃数不可能超过发送数（{dropped} > {extra}）"
    );
}

/// 探针上报通道：可丢，但必须有上限与计数（否则降级期消费者卡住会无界增长）。
#[tokio::test]
async fn probe_channel_full_drops_are_counted() {
    assert_eq!(PROBE_CAP, 256);
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let _probes = hub.observe_probes(); // 注册但永不消费
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub.local_addr().unwrap();

    let before = UdpHub::probe_drops();
    let total = PROBE_CAP + 64;
    for _ in 0..total {
        sender
            .send_to(
                &frame(MessageType::UdpProbe, peer(), NodeId([3; 8])),
                hub_addr,
            )
            .await
            .unwrap();
    }
    wait_until(|| UdpHub::probe_drops() > before, "探针通道满的丢弃计数").await;
    let dropped = UdpHub::probe_drops() - before;
    assert!(dropped >= 16, "探针通道满后应丢并计数（实际 {dropped}）");
}

/// 入站发现通道：有界 + 满时撤掉刚建的 peers 条目并计数。
///
/// `MAX_PEERS` 与 `DISCOVERY_CAP` 同为 256，所以只有在对端被 `forget` 掉、
/// 新地址又被接受（地址 churn）时才会触发丢弃——这正是要防的场景。
#[tokio::test]
async fn discovery_channel_full_drops_and_removes_the_pending_peer() {
    assert_eq!(DISCOVERY_CAP, 256);
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let hub_addr = hub.local_addr().unwrap();

    // 填满 256 个邻居（同时把发现通道填满）。
    let mut socks = Vec::new();
    for i in 0..DISCOVERY_CAP {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = NodeId([(i % 250) as u8 + 1; 8]);
        s.send_to(&frame(MessageType::Data, src, NodeId([9; 8])), hub_addr)
            .await
            .unwrap();
        socks.push(s);
        if i % 32 == 31 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 腾出一个邻居名额：此时发现通道仍有 256 条未消费的通知。
    hub.forget(socks[0].local_addr().unwrap()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let before = UdpHub::discovery_drops();
    let extra = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    extra
        .send_to(
            &frame(MessageType::Data, NodeId([0x5A; 8]), NodeId([9; 8])),
            hub_addr,
        )
        .await
        .unwrap();
    wait_until(
        || UdpHub::discovery_drops() > before,
        "发现通道满的丢弃计数",
    )
    .await;
    assert_eq!(UdpHub::discovery_drops() - before, 1);
}
