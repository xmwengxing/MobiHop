//! D-P1-09 回归：远端节点重启后，传输层超时必须**用同一个 request_id 重试一次**。
//!
//! 背景：远端节点重启会清空它的会话状态，而发起侧仍握着旧会话 ⇒ 旧帧在对端
//! 被丢弃 ⇒ 发起侧只能等到超时。修复后传输层在超时时会作废本地旧会话
//! （触发重新握手）并用**同一个 request_id** 重发，远端因此可以用幂等缓存
//! 识别出「重试」而不是「第二次独立调用」。
//!
//! 本测试用一个**永不回包**的远端节点制造超时，断言远端最终收到两次请求，
//! 且两次的 request_id 完全相同。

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
async fn timed_out_call_is_retried_once_with_the_same_request_id() {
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

    // 远端不回包 ⇒ 第一次超时 → 作废旧会话 → 同 request_id 重发 → 再次超时。
    let result = transport
        .call_remote_async(
            &remote.id.to_string(),
            &local.id.to_string(),
            "tools/list",
            &serde_json::json!({}),
        )
        .await;
    assert!(result.is_err(), "远端不回包时调用必须失败");

    // 远端应当收到两次请求：首发 + 重试，request_id 必须相同。
    let mut seen: Vec<String> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while seen.len() < 2 && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), req_rx.recv()).await {
            Ok(Some(inbound)) => seen.push(request_id_of(&inbound)),
            _ => break,
        }
    }
    assert_eq!(
        seen.len(),
        2,
        "远端应收到首发 + 重试两次请求，实际收到 {seen:?}"
    );
    assert_eq!(
        seen[0], seen[1],
        "重试必须沿用同一个 request_id（远端据此识别幂等），实际 {seen:?}"
    );
}
