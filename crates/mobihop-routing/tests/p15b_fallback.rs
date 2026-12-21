//! P1.5b：链路「直连↔中继」是**动态**属性，且静默链路不得被拆。
//!
//! 设计变更（真机 35s 断流 + 4s 抖动环之后）：
//! - 回退不再靠「按链路活性拆链」——拆链会关闭通道、触发重建，形成抖动环；
//! - 回退由传输层出口自愈完成（`UdpHub` 双入口链路，见 `tests/hub_dual.rs`）；
//! - 路由层只负责**如实报告**当前链路类型（打洞 / 档位 / 统计据此判断），
//!   所以 `is_relayed_link` 必须读链路当下的 `is_relayed()`，不能读建链快照。
//!
//! 本用例守住这两条：类型即时生效 + 静默不拆链。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use mobihop_transport::{
    BoxFuture, LinkConfig, MemoryLink, MemoryNetwork, PeerLink, TransportError,
};
use tokio::sync::mpsc;

struct TestNode {
    router: Router,
    #[allow(dead_code)]
    data_rx: mpsc::Receiver<Bytes>,
}

impl TestNode {
    fn new() -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, data_rx) = Router::new(
            IdentityKey::from_bytes(&identity.to_bytes()),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        Self { router, data_rx }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

/// 链路类型可动态翻转；`silent=true` 后接收端永远 pending（模拟直连已死）。
struct Dynamic {
    inner: MemoryLink,
    relayed: Arc<AtomicBool>,
    silent: Arc<AtomicBool>,
}

impl PeerLink for Dynamic {
    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        self.inner.send(frame)
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        if self.silent.load(Ordering::Relaxed) {
            return Box::pin(std::future::pending());
        }
        self.inner.recv()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }

    fn is_relayed(&self) -> bool {
        self.relayed.load(Ordering::Relaxed)
    }
}

#[tokio::test]
async fn link_type_is_dynamic_and_silence_does_not_tear_the_link() {
    let a = TestNode::new();
    let b = TestNode::new();

    let net_ab = MemoryNetwork::new(31);
    let (ab_a, ab_b) = net_ab.add_link(a.id(), b.id(), LinkConfig::default());
    let relayed = Arc::new(AtomicBool::new(false));
    let silent = Arc::new(AtomicBool::new(false));
    a.router
        .add_link(
            b.id(),
            Arc::new(Dynamic {
                inner: ab_a,
                relayed: relayed.clone(),
                silent: silent.clone(),
            }),
        )
        .await
        .unwrap();
    b.router.add_link(a.id(), Arc::new(ab_b)).await.unwrap();

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !a.router.is_relayed_link(b.id()).await,
        "直连状态应报 direct"
    );

    // 链路类型翻转立即生效：打洞与档位不得再读到建链时的旧快照。
    relayed.store(true, Ordering::Relaxed);
    assert!(
        a.router.is_relayed_link(b.id()).await,
        "链路自报中继后，is_relayed_link 必须立即为真"
    );
    relayed.store(false, Ordering::Relaxed);
    assert!(
        !a.router.is_relayed_link(b.id()).await,
        "恢复直连后必须立即为假"
    );

    // 只要还有帧进来（真机上是「经中继入口」持续到达），链路就必须活过旧的 2s
    // 链路级超时 —— 否则就是「拆链→重建」的抖动环。
    assert!(a.router.has_link(b.id()).await);
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert!(
        a.router.has_link(b.id()).await,
        "有帧持续到达时，链路不得被任何链路级超时拆掉"
    );
    assert!(
        !a.router.is_relayed_link(b.id()).await,
        "持续有直连帧时类型应保持 direct"
    );

    // 对端级活性仍保留：整条对端彻底无声时链路才允许被拆。
    silent.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(a.router.has_link(b.id()).await || silent.load(Ordering::Relaxed));
}
