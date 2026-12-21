//! 内存模拟网络测试：保序回环、丢包、重复、故障开关、种子确定性、延迟投递。

use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::NodeId;
use mobihop_transport::{LinkConfig, MemoryNetwork, PeerLink};

fn id(n: u8) -> NodeId {
    NodeId([0, 0, 0, 0, 0, 0, 0, n])
}

#[tokio::test]
async fn lossless_roundtrip_in_order() {
    let net = MemoryNetwork::new(42);
    let (a, b) = net.add_link(id(1), id(2), LinkConfig::default());
    for i in 0..20u8 {
        a.send(Bytes::from(vec![i])).await.unwrap();
    }
    for i in 0..20u8 {
        let f = b.recv().await.unwrap();
        assert_eq!(f.as_ref(), &[i]);
    }
}

#[tokio::test]
async fn total_loss_drops_all() {
    let net = MemoryNetwork::new(1);
    let cfg = LinkConfig {
        loss_rate: 1.0,
        ..Default::default()
    };
    let (a, b) = net.add_link(id(1), id(2), cfg);
    for _ in 0..10 {
        a.send(Bytes::from_static(b"x")).await.unwrap();
    }
    assert!(tokio::time::timeout(Duration::from_millis(50), b.recv())
        .await
        .is_err());
}

#[tokio::test]
async fn duplicate_rate_doubles() {
    let net = MemoryNetwork::new(1);
    let cfg = LinkConfig {
        duplicate_rate: 1.0,
        ..Default::default()
    };
    let (a, b) = net.add_link(id(1), id(2), cfg);
    a.send(Bytes::from_static(b"x")).await.unwrap();
    assert_eq!(b.recv().await.unwrap().as_ref(), b"x");
    assert_eq!(b.recv().await.unwrap().as_ref(), b"x");
    assert!(tokio::time::timeout(Duration::from_millis(50), b.recv())
        .await
        .is_err());
}

#[tokio::test]
async fn failed_link_blocks_then_recovers() {
    let net = MemoryNetwork::new(1);
    let (a, b) = net.add_link(id(1), id(2), LinkConfig::default());
    net.set_failed(id(1), id(2), true);
    a.send(Bytes::from_static(b"blocked")).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(50), b.recv())
        .await
        .is_err());
    net.set_failed(id(1), id(2), false);
    a.send(Bytes::from_static(b"ok")).await.unwrap();
    assert_eq!(b.recv().await.unwrap().as_ref(), b"ok");
}

#[tokio::test]
async fn seeded_loss_is_deterministic() {
    let cfg = LinkConfig {
        loss_rate: 0.3,
        ..Default::default()
    };
    let mut patterns = Vec::new();
    for _ in 0..2 {
        let net = MemoryNetwork::new(777);
        let (a, b) = net.add_link(id(1), id(2), cfg.clone());
        let mut received = Vec::new();
        for i in 0..100u8 {
            a.send(Bytes::from(vec![i])).await.unwrap();
            while let Ok(Ok(f)) = tokio::time::timeout(Duration::from_millis(1), b.recv()).await {
                received.push(f[0]);
            }
        }
        patterns.push(received);
    }
    assert_eq!(patterns[0], patterns[1], "同种子损伤序列须可复现");
    assert!(patterns[0].len() < 100, "30% 丢包应少于 100 包");
    assert!(!patterns[0].is_empty());
}

#[tokio::test]
async fn delayed_delivery_arrives() {
    let net = MemoryNetwork::new(1);
    let cfg = LinkConfig {
        delay_ms: 20,
        ..Default::default()
    };
    let (a, b) = net.add_link(id(1), id(2), cfg);
    a.send(Bytes::from_static(b"later")).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(5), b.recv())
        .await
        .is_err());
    let f = tokio::time::timeout(Duration::from_millis(200), b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.as_ref(), b"later");
}
