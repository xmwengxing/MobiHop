//! Harmony H1：智能体 RPC 协议层与数据面测试。
//!
//! 覆盖：
//! 1. **协议层**：`0x07` 取值断言；智能体 RPC 帧编解码 round-trip；
//!    能力宣告编解码 round-trip；JSON-RPC 2.0 形状；
//! 2. **AAD 归一化**：`0x07` 帧的 AAD 与 `0x04` 同样把 TTL / Relayed 归零
//!    （中继可零拷贝改头而不破坏 E2E 解密）；
//! 3. **端到端**：两个真实节点经 E2E 会话互发 `0x07`，对端在**解密后**收到明文；
//! 4. **中继不可解密**：过境中继只见到密文，绝不拿到智能体 RPC 明文。

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::{InboundAgentRpc, SessionManager};
use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, AgentCapabilityDescriptor, AgentRpcChunk,
    AgentRpcError, AgentRpcFrame, AgentRpcRequest, AgentRpcResponse, ExposedTool, Flags, Header,
    MessageType, NodeId, StringOrNumber, ToolPermission, HEADER_LEN, MAX_FRAME,
};
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;

const NET: [u8; 32] = [7u8; 32];
const PSK: [u8; 32] = [9u8; 32];

// ---------------------------------------------------------------------------
// 1. 协议层
// ---------------------------------------------------------------------------

#[test]
fn agent_rpc_stream_message_type_value_is_0x07() {
    // ADR-0008 裁决 #4：`0x07` = AgentRpcStream；`0x06` 保持 RelayMgmt 不变。
    assert_eq!(MessageType::AgentRpcStream.as_u8(), 0x07);
    assert_eq!(MessageType::RelayMgmt.as_u8(), 0x06);
    // 既有变体编号**不得**改变。
    assert_eq!(MessageType::Handshake.as_u8(), 0x01);
    assert_eq!(MessageType::Gossip.as_u8(), 0x02);
    assert_eq!(MessageType::Ping.as_u8(), 0x03);
    assert_eq!(MessageType::Data.as_u8(), 0x04);
    assert_eq!(MessageType::HolePunch.as_u8(), 0x05);
    // 往返编解码。
    assert_eq!(
        MessageType::try_from(0x07).unwrap(),
        MessageType::AgentRpcStream
    );
    // ADR-0022 起 `0x09` / `0x0A` 已被正式占用（设备凭据 / 吊销列表），
    // 因此「未占用」的探针改用 `0x0B`（仍无变体，未来分配时需同步更新本断言）。
    assert!(MessageType::try_from(0x0B).is_err());
    // 新占用的编号必须往返一致（防止后续改动悄悄挪动既有变体）。
    assert_eq!(MessageType::DeviceCredential.as_u8(), 0x09);
    assert_eq!(MessageType::Revocation.as_u8(), 0x0A);
    assert_eq!(
        MessageType::try_from(0x09).unwrap(),
        MessageType::DeviceCredential
    );
    assert_eq!(
        MessageType::try_from(0x0A).unwrap(),
        MessageType::Revocation
    );
}

#[test]
fn agent_rpc_stream_is_e2e_routed() {
    // `0x07` 与 `0x04` 同属端到端路由类（可多跳、中继零拷贝转发）。
    assert!(MessageType::AgentRpcStream.is_e2e_routed());
    assert!(MessageType::Data.is_e2e_routed());
    assert!(MessageType::Handshake.is_e2e_routed());
    assert!(!MessageType::Gossip.is_e2e_routed());
    assert!(!MessageType::Ping.is_e2e_routed());
}

#[test]
fn agent_rpc_frame_roundtrip_all_variants() {
    let frames = vec![
        AgentRpcFrame::request(1, "tools/list", Some(serde_json::json!({"cursor": null}))),
        AgentRpcFrame::response(1, serde_json::json!({"tools": ["fs_read"]})),
        AgentRpcFrame::chunk(1, 0, false, serde_json::json!("chunk-0")),
        AgentRpcFrame::chunk(1, 1, true, serde_json::json!("chunk-1")),
        AgentRpcFrame::error(1, AgentRpcError::PERMISSION_DENIED, "拒绝"),
    ];
    for frame in frames {
        let bytes = serde_json::to_vec(&frame).expect("序列化");
        let decoded: AgentRpcFrame = serde_json::from_slice(&bytes).expect("反序列化");
        assert_eq!(decoded, frame);
    }
}

#[test]
fn agent_rpc_frame_variant_is_discriminable() {
    // 「可辨识的帧类型」：不靠 JSON 内容猜，靠枚举变体。
    let req = AgentRpcFrame::request(7, "tools/call", None);
    let resp = AgentRpcFrame::response(7, serde_json::json!("ok"));
    let chunk = AgentRpcFrame::chunk(7, 0, true, serde_json::json!("x"));
    let err = AgentRpcFrame::error(7, -32601, "no such method");

    assert!(req.is_request() && !req.is_chunk() && !req.is_response());
    assert!(resp.is_response() && !resp.is_chunk() && !resp.is_request());
    assert!(chunk.is_chunk() && !chunk.is_request() && !chunk.is_response());
    assert!(err.is_response() && err.error_code() == Some(-32601));

    // 请求 ID 一致，便于响应匹配 / 分块归组。
    assert_eq!(req.request_id(), &StringOrNumber::Num(7));
    assert_eq!(resp.request_id(), &StringOrNumber::Num(7));
    assert_eq!(chunk.request_id(), &StringOrNumber::Num(7));
    assert_eq!(err.request_id(), &StringOrNumber::Num(7));
}

#[test]
fn agent_rpc_frame_json_shape_is_jsonrpc2_compatible() {
    // 载荷形状须与 JSON-RPC 2.0 兼容（id / method / params / result / error）。
    let req = AgentRpcFrame::request(
        42,
        "tools/call",
        Some(serde_json::json!({"name": "fs_read"})),
    );
    let v = serde_json::to_value(&req).expect("序列化");
    // 枚举变体以 newtype 形式落在 "Request" 键下。
    let inner = &v["Request"];
    assert_eq!(inner["id"], 42);
    assert_eq!(inner["method"], "tools/call");
    assert_eq!(inner["params"]["name"], "fs_read");

    let resp = AgentRpcFrame::response(42, serde_json::json!({"content": []}));
    let v = serde_json::to_value(&resp).expect("序列化");
    assert_eq!(v["Response"]["id"], 42);
    assert!(v["Response"]["result"].is_object());

    let err = AgentRpcFrame::error(42, AgentRpcError::METHOD_NOT_FOUND, "missing");
    let v = serde_json::to_value(&err).expect("序列化");
    assert_eq!(v["Error"]["id"], 42);
    assert_eq!(v["Error"]["code"], -32601);
}

#[test]
fn agent_capability_descriptor_roundtrip() {
    let caps = AgentCapabilityDescriptor::new("home-win11", "windows-x86_64")
        .with_tool(ExposedTool::new(
            "fs_read",
            "读取文件",
            ToolPermission::Read,
        ))
        .with_tool(ExposedTool::new(
            "shell_exec",
            "执行命令",
            ToolPermission::Execute,
        ))
        .with_a2a_endpoint(Some("http://127.0.0.1:9100".into()));

    let bytes = serde_json::to_vec(&caps).expect("序列化");
    let decoded: AgentCapabilityDescriptor = serde_json::from_slice(&bytes).expect("反序列化");
    assert_eq!(decoded, caps);
    assert_eq!(decoded.exposed_tools.len(), 2);
    assert_eq!(decoded.exposed_tools[0].permission, ToolPermission::Read);
    assert_eq!(decoded.exposed_tools[1].permission, ToolPermission::Execute);
}

#[test]
fn agent_rpc_frame_messagepack_roundtrip() {
    // 协议层同时支持 MessagePack（既有控制面风格）与 JSON（MCP 形状）。
    let frame = AgentRpcFrame::request(5, "tools/list", None);
    let bytes = encode_msg(&frame).expect("MessagePack 编码");
    let decoded: AgentRpcFrame = decode_msg(&bytes).expect("MessagePack 解码");
    assert_eq!(decoded, frame);
}

// ---------------------------------------------------------------------------
// 2. AAD 归一化 —— `0x07` 与 `0x04` 同规则
// ---------------------------------------------------------------------------

#[test]
fn aad_normalization_applies_to_agent_rpc_stream() {
    let src = NodeId([1; 8]);
    let dst = NodeId([2; 8]);

    // 原始帧：TTL 非零 + Relayed 置位。
    let original = Header::new(MessageType::AgentRpcStream, src, dst, 42, 100)
        .with_ttl(17)
        .with_flags(Flags::empty().with_encrypted(true).with_relayed(true));
    // 中继改头后：TTL 递减 + Relayed 保持。
    let after_relay = Header::new(MessageType::AgentRpcStream, src, dst, 42, 100)
        .with_ttl(16)
        .with_flags(Flags::empty().with_encrypted(true).with_relayed(true));

    let a1 = original.aad_bytes().expect("AAD");
    let a2 = after_relay.aad_bytes().expect("AAD");
    assert_eq!(
        a1, a2,
        "AAD 归一化：TTL / Relayed 变化不得影响 E2E 解密（0x07 同样适用）"
    );

    // 归一化后的 AAD 里 TTL 必须是 0。
    assert_eq!(a1[4], 0, "AAD 中 TTL 必须归零");

    // 与 `0x04 Data` 的归一化规则一致（同样只归零 TTL / Relayed）。
    let data = Header::new(MessageType::Data, src, dst, 42, 100)
        .with_ttl(17)
        .with_flags(Flags::empty().with_encrypted(true).with_relayed(true));
    let data_after = Header::new(MessageType::Data, src, dst, 42, 100)
        .with_ttl(16)
        .with_flags(Flags::empty().with_encrypted(true).with_relayed(true));
    assert_eq!(data.aad_bytes().unwrap(), data_after.aad_bytes().unwrap());
    // 类型字节位置一致（头部布局 = magic(0) version(1) type(2) flags(3) ttl(4) ...），
    // 但**取值不同** ⇒ 密文不可跨类型重放。
    assert_eq!(a1[2], MessageType::AgentRpcStream.as_u8());
    assert_eq!(data.aad_bytes().unwrap()[2], MessageType::Data.as_u8());
    assert_ne!(a1[2], data.aad_bytes().unwrap()[2]);
}

#[test]
fn agent_rpc_stream_aad_differs_from_data_aad() {
    // 类型字节纳入认证 ⇒ `0x07` 帧的密文不能当 `0x04` 用（防跨类型重放）。
    let src = NodeId([3; 8]);
    let dst = NodeId([4; 8]);
    let agent = Header::new(MessageType::AgentRpcStream, src, dst, 1, 10)
        .with_flags(Flags::empty().with_encrypted(true));
    let data = Header::new(MessageType::Data, src, dst, 1, 10)
        .with_flags(Flags::empty().with_encrypted(true));
    assert_ne!(agent.aad_bytes().unwrap(), data.aad_bytes().unwrap());
}

// ---------------------------------------------------------------------------
// 3. 端到端：两个真实节点经 E2E 会话互发 `0x07`
// ---------------------------------------------------------------------------

struct TestNode {
    router: Router,
    sessions: SessionManager,
    /// 解密后写入 TUN 的 IP 包（用于断言「不该写 TUN」）。
    tun_rx: mpsc::Receiver<Bytes>,
}

impl TestNode {
    fn new(psk: [u8; 32], agent_tx: Option<mpsc::UnboundedSender<InboundAgentRpc>>) -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, mut data_rx) =
            Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
        let (tun_tx, tun_rx) = mpsc::channel(256);
        let sessions = SessionManager::spawn_with_agent(
            router.clone(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
            NET,
            psk,
            tun_tx,
            agent_tx,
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
            tun_rx,
        }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

async fn connect(net: &MemoryNetwork, a: &TestNode, b: &TestNode) {
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();
}

async fn wait_route(router: &Router, dst: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if router.tables().next_hop(dst).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("路由未在 5s 内收敛");
}

#[tokio::test]
async fn agent_rpc_stream_roundtrip_between_two_nodes() {
    let net = MemoryNetwork::new(11);

    // B 侧提供智能体端点（接收解密后的明文）。
    let (agent_tx, mut agent_rx) = mpsc::unbounded_channel::<InboundAgentRpc>();
    let a = TestNode::new(PSK, None);
    let mut b = TestNode::new(PSK, Some(agent_tx));

    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    // A → B 发一个智能体 RPC 请求。
    let req = AgentRpcFrame::request(
        1001,
        "tools/list",
        Some(serde_json::json!({"scope": "all"})),
    );
    a.sessions
        .agent_send(b.id(), &req)
        .expect("序列化智能体 RPC");

    // B 侧在**解密后**收到明文。
    let got = tokio::time::timeout(Duration::from_secs(5), agent_rx.recv())
        .await
        .expect("5s 内应收到智能体 RPC")
        .expect("通道不应关闭");
    assert_eq!(got.peer, a.id());
    assert_eq!(got.self_id, b.id());

    let decoded: AgentRpcFrame = serde_json::from_slice(&got.payload).expect("解析明文");
    assert_eq!(decoded.request_id(), &StringOrNumber::Num(1001));
    assert!(decoded.is_request());
    let AgentRpcFrame::Request(r) = &decoded else {
        panic!("应是请求帧");
    };
    assert_eq!(r.method, "tools/list");
    assert_eq!(r.params.as_ref().unwrap()["scope"], "all");

    //智能体 RPC **不得**被写进 TUN（否则会污染协议栈）。
    assert!(b.tun_rx.try_recv().is_err(), "智能体 RPC 载荷不得写入 TUN");
}

#[tokio::test]
async fn node_without_agent_endpoint_discards_agent_frames() {
    let net = MemoryNetwork::new(12);
    // A、B 都**不**提供智能体端点。
    let a = TestNode::new(PSK, None);
    let mut b = TestNode::new(PSK, None);

    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    // A 发一个智能体 RPC —— B 无端点 ⇒ 帧被丢弃，**不得**写进 TUN。
    let req = AgentRpcFrame::request(1, "tools/list", None);
    a.sessions.agent_send(b.id(), &req).expect("序列化");

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        b.tun_rx.try_recv().is_err(),
        "无智能体端点的节点不得把 0x07 载荷写进 TUN"
    );
    // 会话仍健康（能建立 E2E 会话）。
    assert!(
        !b.sessions.query().await.is_empty(),
        "会话应已建立（说明 0x07 帧走了正常会话路径）"
    );
}

// ---------------------------------------------------------------------------
// 4. 中继不可解密
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relay_cannot_decrypt_agent_rpc_stream() {
    let net = MemoryNetwork::new(13);
    let (agent_tx, mut agent_rx) = mpsc::unbounded_channel::<InboundAgentRpc>();
    let a = TestNode::new(PSK, None);
    let mut relay = TestNode::new(PSK, None);
    let b = TestNode::new(PSK, Some(agent_tx));

    // A —— 中继 —— B 三跳。
    connect(&net, &a, &relay).await;
    connect(&net, &relay, &b).await;
    wait_route(&a.router, relay.id()).await;
    wait_route(&relay.router, b.id()).await;
    wait_route(&relay.router, a.id()).await;
    wait_route(&b.router, relay.id()).await;

    // A 侧向 B 发帧 —— A 与 B 之间无直连链路，帧经中继转发。
    let req = AgentRpcFrame::request(55, "tools/call", Some(serde_json::json!({"x": 1})));
    a.sessions.agent_send(b.id(), &req).expect("序列化");

    // B 侧最终收到（证明中继确实转发了密文）。
    let got = tokio::time::timeout(Duration::from_secs(5), agent_rx.recv())
        .await
        .expect("5s 内应收到（经中继转发）")
        .expect("通道不应关闭");
    let decoded: AgentRpcFrame = serde_json::from_slice(&got.payload).expect("解析");
    assert_eq!(decoded.request_id(), &StringOrNumber::Num(55));

    // 中继侧**拿不到明文**：
    // ① 中继没有 A/B 之间的 E2E 会话（它只是把密文转发过去）；
    // ② 中继的 TUN 里没有任何交付（载荷对它是不透明的）。
    assert!(
        relay.tun_rx.try_recv().is_err(),
        "中继不得解密过境的 0x07 载荷"
    );
    let relay_sessions = relay.sessions.query().await;
    assert!(
        !relay_sessions.iter().any(|s| s.node_id == b.id()),
        "中继不应与 B 建立 E2E 会话（中继只转发密文）"
    );
}

// ---------------------------------------------------------------------------
// 5. 帧编码约束
// ---------------------------------------------------------------------------

#[test]
fn agent_rpc_frame_payload_must_fit_max_frame() {
    // `0x07` 载荷同样受 MAX_FRAME 限制（隧道 MTU 约束）。
    let big = AgentRpcFrame::request(
        1,
        "tools/call",
        Some(serde_json::json!({"blob": "x".repeat(MAX_FRAME * 2)})),
    );
    let payload = serde_json::to_vec(&big).expect("序列化");
    assert!(
        payload.len() > MAX_FRAME,
        "超长载荷应超出单帧上限（会话层会丢弃）"
    );

    // 正常大小的载荷可编码成合法帧。
    let ok = AgentRpcFrame::request(1, "tools/list", None);
    let payload = serde_json::to_vec(&ok).expect("序列化");
    assert!(payload.len() < MAX_FRAME);
    let header = Header::new(
        MessageType::AgentRpcStream,
        NodeId([1; 8]),
        NodeId([2; 8]),
        0,
        payload.len() as u16,
    );
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).expect("编码帧");
    assert_eq!(buf.len(), HEADER_LEN + payload.len());
    let (h, p) = decode_frame(&buf).expect("解码帧");
    assert_eq!(h.msg_type, MessageType::AgentRpcStream);
    assert_eq!(p, payload.as_slice());
}

#[test]
fn agent_rpc_chunk_preserves_ordering_metadata() {
    // 流式分块必须自带序号与结束标志（调用方据此重组）。
    let c0 = AgentRpcFrame::chunk(9, 0, false, serde_json::json!("a"));
    let c1 = AgentRpcFrame::chunk(9, 1, true, serde_json::json!("b"));
    let AgentRpcFrame::StreamChunk(AgentRpcChunk { id, seq, done, .. }) = &c0 else {
        panic!("应是分块帧");
    };
    assert_eq!(*id, 9);
    assert_eq!(*seq, 0);
    assert!(!*done);
    let AgentRpcFrame::StreamChunk(AgentRpcChunk { seq, done, .. }) = &c1 else {
        panic!("应是分块帧");
    };
    assert_eq!(*seq, 1);
    assert!(*done);
}

#[test]
fn agent_rpc_request_response_structs_roundtrip() {
    let req = AgentRpcRequest {
        id: 77u64.into(),
        method: "tools/call".into(),
        params: Some(serde_json::json!({"name": "fs_read"})),
    };
    let bytes = serde_json::to_vec(&req).expect("序列化");
    assert_eq!(
        serde_json::from_slice::<AgentRpcRequest>(&bytes).unwrap(),
        req
    );

    let resp = AgentRpcResponse {
        id: 77u64.into(),
        result: Some(serde_json::json!({"ok": true})),
    };
    let bytes = serde_json::to_vec(&resp).expect("序列化");
    assert_eq!(
        serde_json::from_slice::<AgentRpcResponse>(&bytes).unwrap(),
        resp
    );
}

#[tokio::test]
async fn agent_send_oversized_returns_agent_payload_too_large() {
    let net = MemoryNetwork::new(99);
    let a = TestNode::new(PSK, None);
    let _b = TestNode::new(PSK, None);
    let _ = &net;
    let big = AgentRpcFrame::request(
        1,
        "tools/call",
        Some(serde_json::json!({"blob": "x".repeat(mobihop_dataplane::MAX_PLAINTEXT * 2)})),
    );
    let err = a.sessions.agent_send(a.id(), &big).unwrap_err();
    assert_eq!(err, "agent_payload_too_large");
}

#[tokio::test]
async fn agent_rpc_64kib_payload_reassembles() {
    let net = MemoryNetwork::new(123);
    let (agent_tx, mut agent_rx) = mpsc::unbounded_channel::<InboundAgentRpc>();
    let a = TestNode::new(PSK, None);

    let b_identity = IdentityKey::generate();
    let b_tunnel = TunnelKey::generate();
    let (b_router, mut b_data_rx) =
        Router::new(b_identity, TunnelKey::from_bytes(b_tunnel.to_bytes())).unwrap();
    let (b_tun_tx, _b_tun_rx) = mpsc::channel(256);
    let b_sessions = SessionManager::spawn_with_agent_channels(
        b_router.clone(),
        TunnelKey::from_bytes(b_tunnel.to_bytes()),
        NET,
        PSK,
        b_tun_tx,
        None,
        Some(agent_tx),
    );
    let b_clone = b_sessions.clone();
    tokio::spawn(async move {
        while let Some(frame) = b_data_rx.recv().await {
            b_clone.inbound(frame);
        }
    });

    let (la, lb) = net.add_link(a.id(), b_router.self_id(), LinkConfig::default());
    a.router
        .add_link(b_router.self_id(), Arc::new(la))
        .await
        .unwrap();
    b_router.add_link(a.id(), Arc::new(lb)).await.unwrap();
    wait_route(&a.router, b_router.self_id()).await;
    wait_route(&b_router, a.id()).await;

    let payload = "x".repeat(64 * 1024);
    let chunk_size = 1024;
    let bytes = payload.as_bytes();
    let chunks: Vec<&[u8]> = bytes.chunks(chunk_size).collect();
    let id = 7001u64;
    for (i, chunk) in chunks.iter().enumerate() {
        let done = i == chunks.len() - 1;
        let frame = AgentRpcFrame::chunk(
            id,
            i as u64,
            done,
            serde_json::json!(String::from_utf8_lossy(chunk).to_string()),
        );
        a.sessions
            .agent_send(b_router.self_id(), &frame)
            .expect("chunk send should succeed");
    }

    let mut received: Vec<(u64, String)> = Vec::new();
    let mut done = false;
    while !done {
        let got = tokio::time::timeout(Duration::from_secs(10), agent_rx.recv())
            .await
            .expect("should receive chunk within 10s")
            .expect("channel should stay open");
        let decoded: AgentRpcFrame =
            serde_json::from_slice(&got.payload).expect("decode plaintext");
        if let AgentRpcFrame::StreamChunk(c) = decoded {
            if c.id.as_str() == id.to_string() {
                let s = c.data.as_str().unwrap_or("").to_string();
                done = c.done;
                received.push((c.seq, s));
            }
        }
        if received.len() >= chunks.len() {
            done = true;
        }
    }
    received.sort_by_key(|(s, _)| *s);
    let reassembled: String = received.into_iter().map(|(_, s)| s).collect();
    assert_eq!(reassembled.len(), 64 * 1024);
    assert_eq!(reassembled, payload);
}
