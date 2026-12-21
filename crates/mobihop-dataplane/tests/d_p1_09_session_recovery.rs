//! D-P1-09 回归：对端节点重启后，发起侧与对端之间的数据面会话失效。
//!
//! 旧行为：发起侧仍用旧会话发帧，对端因「无该对端会话槽」把帧**静默丢弃**
//! （无日志、无计数），发起侧只能等到 30s 超时，且必须重启发起侧节点才能恢复。
//!
//! 新行为：
//! 1. 丢帧必须被计数（`session_missing`）——不再静默；
//! 2. 发起侧作废过期会话后重新发送，能自动重新握手并恢复投递。

use std::sync::Arc;
use std::time::Duration;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::{InboundAgentRpc, SessionManager};
use mobihop_proto::agent::AgentRpcFrame;
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;

const NET: [u8; 32] = [7u8; 32];
const PSK: [u8; 32] = [9u8; 32];

struct TestNode {
    router: Router,
    sessions: SessionManager,
    agent_rx: mpsc::UnboundedReceiver<InboundAgentRpc>,
}

impl TestNode {
    fn new(psk: [u8; 32], with_agent: bool) -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, mut data_rx) =
            Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).expect("构造路由");
        let (tun_tx, _tun_rx) = mpsc::channel(256);
        let (agent_tx, agent_rx) = mpsc::unbounded_channel::<InboundAgentRpc>();
        let sessions = SessionManager::spawn_with_agent(
            router.clone(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
            NET,
            psk,
            tun_tx,
            if with_agent { Some(agent_tx) } else { None },
        );
        let s = sessions.clone();
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                s.inbound(frame);
            }
        });
        Self {
            router,
            sessions,
            agent_rx,
        }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

async fn connect(net: &MemoryNetwork, a: &TestNode, b: &TestNode) {
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router
        .add_link(b.id(), Arc::new(la))
        .await
        .expect("加链路");
    b.router
        .add_link(a.id(), Arc::new(lb))
        .await
        .expect("加链路");
}

async fn wait_route(router: &Router, dst: NodeId) {
    for _ in 0..500 {
        if router.tables().next_hop(dst).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("路由未在 5s 内收敛");
}

fn request(id: u64) -> AgentRpcFrame {
    AgentRpcFrame::request(id, "tools/list", Some(serde_json::json!({"scope": "all"})))
}

#[tokio::test]
async fn lost_peer_session_is_counted_and_recoverable_after_rehandshake() {
    let net = MemoryNetwork::new(31);
    let a = TestNode::new(PSK, false);
    let mut b = TestNode::new(PSK, true);

    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    // 1) 先跑通一次：A → B 的 0x07 帧被 B 解密投递（会话建立）。
    a.sessions
        .agent_send(b.id(), &request(1))
        .expect("发送智能体帧");
    let got = tokio::time::timeout(Duration::from_secs(10), b.agent_rx.recv())
        .await
        .expect("B 应收到解密后的智能体帧")
        .expect("通道未关闭");
    assert_eq!(got.peer, a.id());

    // 2) 模拟对端节点重启：B 侧会话状态清空（保留路由/LSDB，等价于进程重启后
    //    重新入网）。A 侧仍握着旧会话。
    b.sessions.drop_session(a.id()).await;

    // 3) A 继续用旧会话发帧：B 侧应**计数**（旧实现是静默丢弃）。
    a.sessions
        .agent_send(b.id(), &request(2))
        .expect("发送智能体帧");
    let mut delivered_after_loss = false;
    for _ in 0..100 {
        if b.sessions.traffic().session_missing > 0 {
            break;
        }
        if let Ok(Some(got)) =
            tokio::time::timeout(Duration::from_millis(100), b.agent_rx.recv()).await
        {
            delivered_after_loss = got.peer == a.id();
            break;
        }
    }
    assert!(
        b.sessions.traffic().session_missing > 0 || delivered_after_loss,
        "对端丢失会话后，发起侧的陈旧帧必须被计数或被重握手接住，\
         不能静默消失（session_missing={}）",
        b.sessions.traffic().session_missing
    );

    // 4) 发起侧作废自己的过期会话（传输层超时重试走的就是这条路径），再发一次：
    //    必须自动重新握手并把帧送达 B。
    a.sessions.drop_session(b.id()).await;
    //    作废动作要留下自愈计数（真机复验：重试路径也走这条，
    //    若不计数，运维看不到「发起侧已自愈重握手」）。
    let mut reset_counted = false;
    for _ in 0..50 {
        if a.sessions.traffic().session_reset > 0 {
            reset_counted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        reset_counted,
        "主动作废对端会话必须计入 session_reset（当前={}）",
        a.sessions.traffic().session_reset
    );
    a.sessions
        .agent_send(b.id(), &request(3))
        .expect("发送智能体帧");
    let got = tokio::time::timeout(Duration::from_secs(15), b.agent_rx.recv())
        .await
        .expect("重新握手后 B 应收到智能体帧")
        .expect("通道未关闭");
    assert_eq!(got.peer, a.id());
    let decoded: AgentRpcFrame = serde_json::from_slice(&got.payload).expect("解析智能体帧");
    assert_eq!(
        decoded.request_id().as_str(),
        "3",
        "恢复后送达的应是最后一次请求"
    );
}
