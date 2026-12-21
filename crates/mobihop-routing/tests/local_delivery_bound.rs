//! H0-3：Router → 数据面「本地投递」通道有界。
//!
//! 原本是 `mpsc::unbounded_channel`：数据面处理慢于入站时内存无上限增长。
//! 现在满则丢帧（不阻塞收包/转发）+ 计 `local_drops`，容量 1024。

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_routing::router::LOCAL_DELIVERY_CAP;
use mobihop_routing::Router;

fn to_self_frame(me: NodeId) -> Bytes {
    let header = Header::new(MessageType::Data, NodeId([1; 8]), me, 0, 4);
    let mut buf = Vec::new();
    encode_frame(&header, b"h0-3", &mut buf).unwrap();
    Bytes::from(buf)
}

#[tokio::test]
async fn local_delivery_channel_is_bounded_and_counts_drops() {
    assert_eq!(LOCAL_DELIVERY_CAP, 1024, "H0-3 容量口径");

    let (router, mut data_rx) =
        Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let frame = to_self_frame(router.self_id());
    let before = router.local_drops();
    let extra = 100;

    // 永不读 `data_rx`：第 1025 帧起必须被丢并计数，且 `send_frame` 不得阻塞。
    let started = std::time::Instant::now();
    for _ in 0..(LOCAL_DELIVERY_CAP + extra) {
        router.send_frame(frame.clone()).await.unwrap();
    }
    let elapsed = started.elapsed();

    assert_eq!(
        router.local_drops() - before,
        extra as u64,
        "超出容量的帧必须被丢弃并计数（多丢/少丢都说明通道不是有界的）"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "本地投递不得阻塞转发循环（耗时 {elapsed:?}）"
    );

    // 通道本身不超容量：读干净后应正好拿到 1024 帧。
    let mut got = 0usize;
    while data_rx.try_recv().is_ok() {
        got += 1;
    }
    assert_eq!(got, LOCAL_DELIVERY_CAP);
}

#[tokio::test]
async fn local_delivery_resumes_after_the_consumer_drains() {
    let (router, mut data_rx) =
        Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let frame = to_self_frame(router.self_id());
    for _ in 0..LOCAL_DELIVERY_CAP {
        router.send_frame(frame.clone()).await.unwrap();
    }
    assert!(data_rx.try_recv().is_ok(), "容量内必须全部入队");
    let before = router.local_drops();
    router.send_frame(frame).await.unwrap();
    assert_eq!(router.local_drops(), before, "腾出空间后不应再丢");
    assert_eq!(data_rx.len(), LOCAL_DELIVERY_CAP - 1 + 1);
}
