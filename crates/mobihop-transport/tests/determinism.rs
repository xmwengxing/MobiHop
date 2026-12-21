//! M7 跨平台确定性回归：内存损伤网络的丢包序列与任务调度无关。
//!
//! M2 遗留的 `ten_node_loss20_converge_under_5s` 在 Linux 稳定失败、Windows 通过：
//! 根因是 `MemoryNetwork` 用**全局共享 RNG** 推进丢包判定，RNG 推进顺序取决于
//! **任务调度顺序** → 同一 seed 在不同平台产生不同丢包序列。
//! 修复：每条有向链路用 `(seed, src, dst)` 派生**独立 RNG**，丢包序列只取决于
//! 该链路自己的帧序，与全局调度无关。
//!
//! 本测试直接观测「每条链路独立推进的丢包判定」：对同一条链路连续发帧，
//! 送达序列在两个独立网络实例（相同 seed）之间必须逐项一致，且不同链路之间
//! 互相独立（改一条链路的发送量不影响另一条）。

use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::NodeId;
use mobihop_transport::{LinkConfig, MemoryNetwork, PeerLink};

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn lossy() -> LinkConfig {
    LinkConfig {
        loss_rate: 0.35,
        ..Default::default()
    }
}

/// 同一条链路、相同 seed、相同帧序 → 丢包序列逐项一致。
#[tokio::test]
async fn same_link_same_seed_yields_same_loss_sequence() {
    let a = nid(1);
    let b = nid(2);

    let run = || {
        let net = MemoryNetwork::new(20240811);
        let (link_a, link_b) = net.add_link(a, b, lossy());
        async move {
            let mut got = Vec::new();
            for i in 0..120 {
                link_a
                    .send(Bytes::from((i as u32).to_be_bytes().to_vec()))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
                match tokio::time::timeout(Duration::from_millis(0), link_b.recv()).await {
                    Ok(Ok(_)) => got.push(true),
                    _ => got.push(false),
                }
            }
            got
        }
    };

    let seq1 = run().await;
    let seq2 = run().await;
    assert_eq!(seq1, seq2, "相同 seed 的链路必须产生相同丢包序列");
    assert_eq!(seq1.len(), 120);
    // 序列非平凡：既有丢包也有送达（若全丢/全达，说明丢包判定没生效）。
    assert!(seq1.iter().any(|d| *d), "应出现送达");
    assert!(seq1.iter().any(|d| !*d), "应出现丢包");
}

/// 不同链路互相独立：在无关链路上多发帧不会改变目标链路的丢包序列。
#[tokio::test]
async fn distinct_links_have_independent_sequences() {
    let run = |extra_on_other: usize| {
        let net = MemoryNetwork::new(4242);
        let (other_a, _other_b) = net.add_link(nid(1), nid(2), lossy());
        let (link_c, link_d) = net.add_link(nid(3), nid(4), lossy());
        async move {
            // 在无关链路上多发若干帧（扰动全局调度与 RNG 推进顺序）。
            for i in 0..extra_on_other {
                other_a
                    .send(Bytes::from((i as u32).to_be_bytes().to_vec()))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // 观测目标链路的送达序列。
            let mut got = Vec::new();
            for i in 0..120 {
                link_c
                    .send(Bytes::from((i as u32).to_be_bytes().to_vec()))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
                match tokio::time::timeout(Duration::from_millis(0), link_d.recv()).await {
                    Ok(Ok(_)) => got.push(true),
                    _ => got.push(false),
                }
            }
            got
        }
    };

    let quiet = run(0).await;
    let noisy = run(37).await;
    assert_eq!(
        quiet, noisy,
        "其它链路的发送量不得改变本链路的丢包序列（独立 RNG）"
    );
    assert!(quiet.iter().any(|d| *d));
    assert!(quiet.iter().any(|d| !*d));
}

/// 相同 seed 的内存网络整体行为可复现（连续多次运行不 panic 且结果一致）。
#[tokio::test]
async fn same_seed_same_network_behavior_across_instances() {
    let run = || {
        let net = MemoryNetwork::new(31337);
        let (la, lb) = net.add_link(nid(5), nid(6), lossy());
        async move {
            let mut got = Vec::new();
            for i in 0..100 {
                la.send(Bytes::from((i as u32).to_be_bytes().to_vec()))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
                match tokio::time::timeout(Duration::from_millis(0), lb.recv()).await {
                    Ok(Ok(_)) => got.push(true),
                    _ => got.push(false),
                }
            }
            got
        }
    };
    let first = run().await;
    let second = run().await;
    assert_eq!(first, second);
}
