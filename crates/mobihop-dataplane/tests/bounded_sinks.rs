//! ISS-P2-08：数据面**有界投递端**（控制帧 /智能体通道）。
//!
//! 背景：节点控制帧（`0x06`）与跨网智能体通道（`0x07`）此前直接用
//! `mpsc::UnboundedSender` —— 消费端卡住时队列长度没有上界，洪泛下内存无限增长。
//!
//! 现在：新增 [`mobihop_dataplane::engine::spawn_bounded`] 装配入口，
//! 有界通道满时**丢帧 + 计数**（[`mobihop_dataplane::sink_drop_counters`]），
//! 绝不阻塞数据面。
//!
//! 用例：把路由层本地交付的控制帧灌进**容量 1、且无人消费**的控制通道，
//! 断言多出来的帧被丢弃并计数（而不是无限堆积或阻塞流水线）。

use std::sync::Arc;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::engine::spawn_bounded;
use mobihop_dataplane::error::DataPlaneError;
use mobihop_dataplane::sink::{sink_drop_counters, SinkKind};
use mobihop_dataplane::tun::TunDevice;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_routing::Router;
use mobihop_transport::BoxFuture;
use tokio::sync::mpsc;

/// 不做任何事的 TUN（只用于装配数据面流水线）。
struct NullTun;

impl TunDevice for NullTun {
    fn name(&self) -> &str {
        "null0"
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async {
            // 永不返回：本用例不关心读侧。
            std::future::pending().await
        })
    }

    fn send(&self, _packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn bounded_control_sink_drops_and_counts_instead_of_blocking() {
    let (router, data_rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let (control_tx, mut control_rx) = mpsc::channel::<Bytes>(1);

    let _sessions = spawn_bounded(
        Arc::new(NullTun),
        router.clone(),
        data_rx,
        TunnelKey::generate(),
        [0u8; 32],
        [0u8; 32],
        Some(control_tx),
        None,
        None,
        None,
    );

    let before = sink_drop_counters()[SinkKind::Control as usize];

    // 连续投递 4 个控制帧（0x06 RelayMgmt）：容量 1 且无人消费 ⇒ 多余的被丢弃。
    for counter in 0..4u64 {
        let header = Header::new(
            MessageType::RelayMgmt,
            NodeId([1; 8]),
            router.self_id(),
            counter,
            0,
        );
        let mut buf = Vec::new();
        encode_frame(&header, &[], &mut buf).unwrap();
        router
            .send_frame(Bytes::from(buf))
            .await
            .expect("本地交付帧应被接受");
    }

    // 给流水线一点时间消费。
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let delivered = timeout_recv(&mut control_rx).await;
    assert_eq!(delivered, 1, "有界通道最多只能保留 1 帧");
    assert!(
        sink_drop_counters()[SinkKind::Control as usize] > before,
        "被丢弃的控制帧必须计数（否则洪泛下内存无上限增长）"
    );
}

async fn timeout_recv(rx: &mut mpsc::Receiver<Bytes>) -> usize {
    let mut n = 0usize;
    while tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
        .await
        .ok()
        .flatten()
        .is_some()
    {
        n += 1;
    }
    n
}
