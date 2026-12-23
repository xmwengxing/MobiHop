//! P1-1 / D-P1-09 回归：普通工具 RPC 超时不盲目重发、不粗暴 `drop_session`。
//!
//! 单次 RPC 超时直接 `drop_session` 会误杀同一对端共享的 Noise/TUN 会话，打断无关并发调用；
//! 而对非幂等工具盲目重发会造成「首次仍在执行、第二次并发双执行」。修复后超时只结束本次调用，
//! 保留共享会话，后续新请求仍可正常经该链路发送。显式幂等重试仍可由调用方带 `mh_retry` 发起。

use std::sync::Arc;
use std::time::Duration;

use mobihop_agent::transport::{DataPlaneTransport, FrameRouter};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::sink::{FrameSink, SinkKind};
use mobihop_dataplane::{InboundAgentRpc, SessionManager};
use mobihop_proto::agent::AgentRpcFrame;
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;

const NET: [u8; 32] = [7u8; 32];
const PSK: [u8; 32] = [9u8; 32];

/// 一个最小节点：路由 + 数据面会话，外加一个智能体帧收发通道。
struct MiniNode {
    router: Router,
    sessions: SessionManager,
    id: NodeId,
}

impl MiniNode {
    /// `agent_requests`：本节点收到的**请求**帧通道（远端侧用）。
    /// `agent_responses`：本节点收到的**响应**帧通道（发起侧用）。
    fn new(
        agent_requests: Option<mpsc::Sender<InboundAgentRpc>>,
        agent_responses: Option<mpsc::Sender<InboundAgentRpc>>,
    ) -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, mut data_rx) =
            Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).expect("构造路由");
        let (tun_tx, _tun_rx) = mpsc::channel(256);
        let sessions = SessionManager::spawn_with_agent_sinks(
            router.clone(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
            NET,
            PSK,
            tun_tx,
            agent_requests.map(|tx| FrameSink::bounded(tx, SinkKind::AgentRequest)),
            agent_responses.map(|tx| FrameSink::bounded(tx, SinkKind::AgentResponse)),
        );
        let s = sessions.clone();
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                s.inbound(frame);
            }
        });
        let id = router.self_id();
        Self {
            router,
            sessions,
            id,
        }
    }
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

fn request_id_of(inbound: &InboundAgentRpc) -> String {
    let frame: AgentRpcFrame = serde_json::from_slice(&inbound.payload).expect("解析智能体帧");
    frame.request_id().as_str()
}

#[tokio::test]
async fn timed_out_call_does_not_replay_or_drop_shared_session() {
    let net = MemoryNetwork::new(41);

    // 远端：只收请求，永不回包 ⇒ 发起侧必然超时。
    let (req_tx, mut req_rx) = mpsc::channel::<InboundAgentRpc>(64);
    let remote = MiniNode::new(Some(req_tx), None);

    // 发起侧：响应通道接到 FrameRouter（传输层在这里等回包）。
    let (resp_tx, resp_rx) = mpsc::channel::<InboundAgentRpc>(64);
    let local = MiniNode::new(None, Some(resp_tx));

    let (la, lb) = net.add_link(local.id, remote.id, LinkConfig::default());
    local
        .router
        .add_link(remote.id, Arc::new(la))
        .await
        .expect("加链路");
    remote
        .router
        .add_link(local.id, Arc::new(lb))
        .await
        .expect("加链路");
    wait_route(&local.router, remote.id).await;
    wait_route(&remote.router, local.id).await;

    let transport = DataPlaneTransport::with_router(
        local.sessions.clone(),
        FrameRouter::new(resp_rx),
        local.id,
    )
    .with_timeout(Duration::from_millis(300));

    // 远端不回包 ⇒ 本次调用在 300ms 后超时返回 Err。
    let result = transport
        .call_remote_async(
            &remote.id.to_string(),
            &local.id.to_string(),
            "tools/list",
            &serde_json::json!({}),
        )
        .await;
    assert!(result.is_err(), "远端不回包时调用必须失败");

    // 超时后不应盲目重发同一请求（800ms 观察窗内远端总共只收到 1 次）。
    let mut seen: Vec<String> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
    while let Ok(Some(inbound)) = tokio::time::timeout_at(deadline, req_rx.recv()).await {
        seen.push(request_id_of(&inbound));
    }
    assert_eq!(seen.len(), 1, "超时后不得盲目重发请求，实际收到 {seen:?}");

    // 共享会话未被超时 drop 误杀：紧接着的新调用（新 request_id）仍能经同一路由送达对端。
    let handle = tokio::spawn(async move {
        transport
            .call_remote_async(
                &remote.id.to_string(),
                &local.id.to_string(),
                "tools/list",
                &serde_json::json!({}),
            )
            .await
    });
    let second = tokio::time::timeout(Duration::from_secs(5), req_rx.recv())
        .await
        .expect("第二次调用应送达远端（共享会话仍可用）")
        .expect("请求通道不应关闭");
    assert_ne!(request_id_of(&second), seen[0], "新调用使用新 request_id");
    let _ = handle.await;
}
