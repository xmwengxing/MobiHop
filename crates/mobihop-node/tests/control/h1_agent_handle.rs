//! Harmony H1：节点侧 Agent 运行句柄测试。
//!
//! 验证**跨机智能体调用的关键前提**：MCP 桥接（stdio 子进程）与**数据面**
//! 在**同一进程**内时，桥接能拿到会话管理器 ⇒ 能发送 `0x07` 帧。
//!
//! 这是 H1 真机验收（§7 第 2 层）的基础：若桥接拿不到数据面，
//! `tools/call` 的远端调用根本无法发起。

// 整份用例只验证 Agent 句柄/端点：`agent` feature 关闭时（最小构建）不参与编译。
#![cfg(feature = "agent")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::{InboundAgentRpc, SessionManager};
use mobihop_node::{AgentContext, AgentHandle};
use mobihop_proto::{AgentRpcFrame, NodeId};
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;

const NET: [u8; 32] = [7u8; 32];
const PSK: [u8; 32] = [9u8; 32];

/// 最小节点：只有 Router + SessionManager（不建 TUN）。
struct MiniNode {
    router: Router,
    sessions: SessionManager,
}

impl MiniNode {
    fn new(psk: [u8; 32], agent_tx: Option<mpsc::Sender<InboundAgentRpc>>) -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, mut data_rx) =
            Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
        let (tun_tx, _tun_rx) = mpsc::channel(256);
        let sessions = SessionManager::spawn_with_agent_sinks(
            router.clone(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
            NET,
            psk,
            tun_tx,
            agent_tx.map(|tx| {
                mobihop_dataplane::sink::FrameSink::bounded(
                    tx,
                    mobihop_dataplane::sink::SinkKind::AgentRequest,
                )
            }),
            None,
        );
        let s = sessions.clone();
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                s.inbound(frame);
            }
        });
        Self { router, sessions }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

#[tokio::test]
async fn agent_handle_exposes_tx_and_context_slot() {
    // 创建句柄 ⇒ 拿到投递端与接收端。
    let handle = AgentHandle::new();
    // 未就绪时 context() 返回 None（节点还没起来）。
    assert!(handle.context().await.is_none());
    // 投递端可克隆（数据面与句柄各持一份）。
    let _tx = handle.tx();
}

#[tokio::test]
async fn agent_handle_publishes_context_after_data_plane_ready() {
    // 模拟「节点装配数据面 ⇒ publish 上下文」。
    let handle = AgentHandle::new();
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, mut data_rx) =
        Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
    let (tun_tx, _tun_rx) = mpsc::channel(256);
    let sessions = SessionManager::spawn_with_agent_sinks(
        router.clone(),
        TunnelKey::from_bytes(tunnel.to_bytes()),
        NET,
        PSK,
        tun_tx,
        Some(mobihop_dataplane::sink::FrameSink::bounded(
            handle.tx(),
            mobihop_dataplane::sink::SinkKind::AgentRequest,
        )),
        None,
    );
    let s = sessions.clone();
    tokio::spawn(async move {
        while let Some(frame) = data_rx.recv().await {
            s.inbound(frame);
        }
    });

    handle.publish(AgentContext {
        sessions: sessions.clone(),
        router: router.clone(),
        self_id: router.self_id(),
        audit: Arc::new(mobihop_agent::audit::AuditLog::new(
            std::env::temp_dir().join(format!("h1-audit-{}.jsonl", router.self_id())),
        )),
        sandbox: mobihop_agent::remote::LiveSandbox::new(Default::default()),
    });

    // 调用方现在能拿到上下文 ⇒ **同进程内**可发 0x07 帧。
    let ctx = handle.context().await.expect("上下文应已就绪");
    assert_eq!(ctx.self_id, router.self_id());
    // 上下文里的会话管理器可用（能发帧）。
    let frame = AgentRpcFrame::request(1u64, "tools/list", None);
    ctx.sessions
        .agent_send(ctx.self_id, &frame)
        .expect("序列化智能体帧");
}

#[tokio::test]
async fn agent_context_can_drive_cross_node_agent_call() {
    // **这是跨机智能体调用的端到端证明**：
    // 调用方（= 同进程内的 MCP 桥接）用 `AgentContext.sessions` 发 `0x07` 帧，
    // 远端节点在**解密后**收到 ⇒ MCP 桥接与数据面同进程时，跨机调用成立。
    let net = MemoryNetwork::new(21);

    // 远端节点：提供智能体端点。
    let (agent_tx, mut agent_rx) = mpsc::channel::<InboundAgentRpc>(512);
    let remote = MiniNode::new(PSK, Some(agent_tx));

    // 调用方节点：自己的数据面 + 句柄（模拟「节点进程内的 MCP 桥接」）。
    let handle = AgentHandle::new();
    let local = MiniNode::new(PSK, Some(handle.tx()));

    // 建立链路。
    let (la, lb) = net.add_link(local.id(), remote.id(), LinkConfig::default());
    local
        .router
        .add_link(remote.id(), Arc::new(la))
        .await
        .unwrap();
    remote
        .router
        .add_link(local.id(), Arc::new(lb))
        .await
        .unwrap();

    // 等路由收敛。
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && local.router.tables().next_hop(remote.id()).is_none() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        local.router.tables().next_hop(remote.id()).is_some(),
        "路由应已收敛"
    );

    // 模拟节点装配完数据面 ⇒ publish 上下文。
    handle.publish(AgentContext {
        sessions: local.sessions.clone(),
        router: local.router.clone(),
        self_id: local.id(),
        audit: Arc::new(mobihop_agent::audit::AuditLog::new(
            std::env::temp_dir().join(format!("h1-audit-{}.jsonl", local.id())),
        )),
        sandbox: mobihop_agent::remote::LiveSandbox::new(Default::default()),
    });
    let ctx = handle.context().await.expect("上下文应就绪");

    // 桥接发起远端调用。
    let req = AgentRpcFrame::request(
        "mh-1".to_string(),
        "tools/call",
        Some(serde_json::json!({"name": "fs_read", "arguments": {}})),
    );
    ctx.sessions.agent_send(remote.id(), &req).expect("序列化");

    // 远端在**解密后**收到明文。
    let got = tokio::time::timeout(Duration::from_secs(5), agent_rx.recv())
        .await
        .expect("5s 内应收到")
        .expect("通道不应关闭");
    let decoded: AgentRpcFrame = serde_json::from_slice(&got.payload).expect("解析");
    assert_eq!(decoded.request_id().as_str(), "mh-1");
    let AgentRpcFrame::Request(r) = &decoded else {
        panic!("应是请求帧");
    };
    assert_eq!(r.method, "tools/call");
}
