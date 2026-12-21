//! ISS-P2-09 / AUD-REL-01：`Router` 后台维护任务的生命周期。
//!
//! 背景：维护任务（200ms tick）此前持有 `Arc<Inner>`，因此
//! - Router 句柄全部丢弃后任务仍**永久空转**（盲中继每驱逐一个房间就泄漏一个协程）；
//! - `Router` 没有停机出口，已停机的对象仍可发帧。
//!
//! 现在：维护任务只持有 `Weak<Inner>`（最后一个句柄消失即退出），
//! 并新增 [`Router::shutdown`] 显式中止 + 停机后拒绝发送。
//!
//! 本文件的两个用例共享进程级计数器，因此串行执行（见 `SERIAL`）。

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::{Router, RoutingError};
use mobihop_transport::memory::{LinkConfig, MemoryNetwork};
use tokio::sync::{Mutex, MutexGuard};

async fn serial() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().await
}

/// 等待计数**稳定**（连续两次读数相同），返回稳定值。
///
/// 维护 tick 是 200ms：上一条用例遗留的任务可能在本用例中途退出，
/// 因此基线必须取「稳定值」而不是「瞬时值」。
async fn settled_maintenance_tasks() -> usize {
    loop {
        let a = Router::live_maintenance_tasks();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b = Router::live_maintenance_tasks();
        if a == b {
            return b;
        }
    }
}

/// 同上，用于收包循环。
async fn settled_receive_loops() -> usize {
    loop {
        let a = Router::live_receive_loops();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b = Router::live_receive_loops();
        if a == b {
            return b;
        }
    }
}

/// 轮询等待条件成立（最多 2s）。
async fn wait_until<F: Fn() -> bool>(cond: F) -> bool {
    for _ in 0..200 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}

/// 停机后维护任务必须消失，且不再接受发送。
#[tokio::test]
async fn shutdown_stops_maintenance_and_rejects_sending() {
    let _guard = serial().await;
    let before = settled_maintenance_tasks().await;

    let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    assert_eq!(
        Router::live_maintenance_tasks(),
        before + 1,
        "新建 Router 必须恰好对应一个维护任务"
    );
    assert!(!router.is_shutdown());

    router.shutdown();
    assert!(router.is_shutdown(), "shutdown 后必须标记为已停机");

    // 中止是异步生效的：给运行时一点时间回收任务。
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        Router::live_maintenance_tasks(),
        before,
        "停机后维护任务必须被回收（不得泄漏协程）"
    );

    // 停机后不得再发帧（否则房间回收后仍会发出幽灵帧）。
    let mut buf = Vec::new();
    let frame = mobihop_proto::encode_frame(
        &mobihop_proto::Header::new(
            mobihop_proto::MessageType::Ping,
            router.self_id(),
            mobihop_proto::NodeId([1; 8]),
            1,
            0,
        ),
        &[],
        &mut buf,
    )
    .map(|()| bytes::Bytes::from(buf))
    .unwrap();
    match router.send_frame(frame).await {
        Err(RoutingError::Closed) => {}
        other => panic!("已停机的 Router 不得继续发帧，实际 {other:?}"),
    }

    // 幂等：重复停机不 panic。
    router.shutdown();
}

/// 最后一个 Router 句柄被丢弃后，维护任务必须自行退出（弱引用语义）。
#[tokio::test]
async fn dropping_the_router_releases_the_maintenance_task() {
    let _guard = serial().await;
    let before = settled_maintenance_tasks().await;
    {
        let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        assert_eq!(Router::live_maintenance_tasks(), before + 1);
        let _ = router;
    }
    // 维护 tick 周期 200ms：等它醒一次并发现弱引用失效。
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        Router::live_maintenance_tasks(),
        before,
        "Router 丢弃后维护任务必须退出（否则每房间泄漏一个协程）"
    );
}

/// 换链时，**空闲**（不再发帧）的旧链路的收包循环必须被释放，
/// 且旧循环退出**不得误删**刚装上的新链路。
#[tokio::test]
async fn replacing_an_idle_link_releases_the_old_receive_loop() {
    let _guard = serial().await;
    let before = settled_receive_loops().await;

    let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let peer = NodeId([9; 8]);
    let net = MemoryNetwork::new(7);

    let (link_a, _link_b) = net.add_link(router.self_id(), peer, LinkConfig::default());
    router.add_link(peer, Arc::new(link_a)).await.unwrap();
    assert!(
        wait_until(|| Router::live_receive_loops() == before + 1).await,
        "建链后应恰好有一个收包循环"
    );

    // 换成另一条同样空闲的链路：旧循环必须立刻退出（否则它会一直阻塞在
    // 旧链路的 recv() 上并持有 Arc<Inner>）。
    let (link_a2, _link_b2) = net.add_link(router.self_id(), peer, LinkConfig::default());
    router.replace_link(peer, Arc::new(link_a2)).await.unwrap();
    assert!(
        wait_until(|| Router::live_receive_loops() == before + 1).await,
        "旧收包循环必须被释放（空闲链路不换帧也要退出），当前 {}",
        Router::live_receive_loops()
    );
    assert!(
        router.has_link(peer).await,
        "旧循环退出不得误删刚装上的新链路"
    );
}

/// 停机必须打断阻塞在收包上的循环（否则停机后资源并未真正释放）。
#[tokio::test]
async fn shutdown_releases_blocked_receive_loops() {
    let _guard = serial().await;
    let before = settled_receive_loops().await;

    let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let peer = NodeId([8; 8]);
    let net = MemoryNetwork::new(11);
    let (link_a, _link_b) = net.add_link(router.self_id(), peer, LinkConfig::default());
    router.add_link(peer, Arc::new(link_a)).await.unwrap();
    assert!(wait_until(|| Router::live_receive_loops() == before + 1).await);

    router.shutdown();
    assert!(
        wait_until(|| Router::live_receive_loops() == before).await,
        "停机必须打断阻塞的收包循环（维护任务归零 ≠ 资源全部回收），当前 {}",
        Router::live_receive_loops()
    );
}

/// 停机后不得再建立新链路（否则又会留下一个永不退出的收包循环）。
#[tokio::test]
async fn add_link_after_shutdown_is_rejected() {
    let _guard = serial().await;
    let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let peer = NodeId([7; 8]);
    let net = MemoryNetwork::new(13);
    let (link_a, _link_b) = net.add_link(router.self_id(), peer, LinkConfig::default());

    router.shutdown();
    match router.add_link(peer, Arc::new(link_a)).await {
        Err(RoutingError::Closed) => {}
        other => panic!("停机后建链必须被拒绝，实际 {other:?}"),
    }
}

/// 原子「仅当不存在时建链」：已有链路时**不得**替换（入站 WSS 不抢占 UDP 链路）。
#[tokio::test]
async fn try_add_link_does_not_replace_an_existing_link() {
    let _guard = serial().await;
    let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let peer = NodeId([6; 8]);
    let net = MemoryNetwork::new(17);

    let (first, _first_b) = net.add_link(router.self_id(), peer, LinkConfig::default());
    assert!(
        router.try_add_link(peer, Arc::new(first)).await.unwrap(),
        "首次建链必须成功"
    );

    let (second, _second_b) = net.add_link(router.self_id(), peer, LinkConfig::default());
    assert!(
        !router.try_add_link(peer, Arc::new(second)).await.unwrap(),
        "已有链路时不得替换（否则会顶掉既有链路）"
    );
    assert!(router.has_link(peer).await, "既有链路必须仍在");
}

/// 丢弃**带链路**的最后一个 Router 句柄后，收包循环必须被释放。
///
/// 此前：收包循环持有 `Arc<Inner>` 且阻塞在 `link.recv()` 上，
/// 「丢掉 Router」并不等于资源释放（维护任务也因 Inner 未释放而继续空转）。
#[tokio::test]
async fn dropping_a_router_with_links_releases_receive_loops() {
    let _guard = serial().await;
    let before = settled_receive_loops().await;
    {
        let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let peer = NodeId([5; 8]);
        let net = MemoryNetwork::new(23);
        let (link, _peer_side) = net.add_link(router.self_id(), peer, LinkConfig::default());
        router.add_link(peer, Arc::new(link)).await.unwrap();
        assert!(wait_until(|| Router::live_receive_loops() == before + 1).await);
    }
    assert!(
        wait_until(|| Router::live_receive_loops() == before).await,
        "最后一个 Router 句柄丢弃后，收包循环必须被释放（当前 {}）",
        Router::live_receive_loops()
    );
}
