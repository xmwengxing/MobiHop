//! M8 性能基准：本地控制 API（`mhop-rpc`）。
//!
//! 覆盖的真实热点：
//! - **REST 路由解析**：axum 的路径匹配 + 提取器（每个 API 请求一次）；
//! - **JSON 序列化 / 反序列化**：节点列表、沙箱配置、审计日志等响应体；
//! - **WebSocket 帧编解码**：`WsEvent` 的 serde 序列化（1 秒粒度 + 实时事件）；
//! - **鉴权**：Bearer Token 解析 + 常量时间比较（每个请求一次）。
//!
//! 说明：这里测的是**控制面**（管理 API）的开销，与业务隧道流量无关 ——
//! 控制面按设计**不承载隧道数据**。

use std::hint::black_box;
use std::sync::Arc;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::model::{PeerInfo, SandboxConfig, SandboxDir, WsEvent};
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_routing::descriptor::NodeDescriptor;

/// Mock 节点视图（1 个本机节点 + 1 个对端）。
struct DemoView {
    node_id: mobihop_proto::header::NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> mobihop_proto::header::NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "perf-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }
    fn next_hop(
        &self,
        target: mobihop_proto::header::NodeId,
    ) -> Option<mobihop_proto::header::NodeId> {
        (target != self.node_id).then_some(target)
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, mobihop_proto::header::NodeId)> {
        vec![("10.77.0.1/32".parse().expect("cidr"), self.node_id)]
    }
    fn traffic(&self) -> (u64, u64) {
        (1024, 2048)
    }
}

fn bench_rpc(c: &mut Criterion) {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().expect("ip"));
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let token = "perf-token-0123456789";
    // 构造一份 ApiState（供路由构建基准复用）。
    let state = ApiState::new(view.clone(), TokenAuth::new(token));

    // ---- 1. JSON 序列化（响应体）----
    let mut g = c.benchmark_group("rpc/json_serialize");
    g.measurement_time(std::time::Duration::from_secs(3));
    for n in [1usize, 10, 100] {
        let peers: Vec<PeerInfo> = (0..n)
            .map(|i| PeerInfo {
                node_id: format!("{:016x}", i),
                hostname: format!("node-{i}"),
                alias: None,
                profile_icon: Some("laptop".into()),
                profile_color: Some("#22d3ee".into()),
                alias_conflict: false,
                os_arch: "linux-x86_64".into(),
                virtual_ipv4: Some(format!("10.77.0.{}", i + 1)),
                virtual_ipv6: None,
                subnet_mismatch: false,
                next_hop: Some(format!("{:016x}", i + 1)),
                direct: i % 2 == 0,
                direct_egress_ratio: 0.75,
                last_direct_tx_at_ms: Some(1_700_000_000_000),
                rtt_ms: Some(12),
                loss_rate: Some(0.01),
                path_tier: Some("direct".into()),
                agent_path_tier: None,
                direct_mode: Some("UDP".into()),
                is_gateway: false,
                agent_tools: vec![],
                nat_type: Some("cone".into()),
                up: true,
                tx_bps: Some(1024),
                rx_bps: Some(2048),
            })
            .collect();
        g.throughput(Throughput::Elements(n as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("peers_{n}")),
            &n,
            |b, _| {
                b.iter(|| {
                    let v = serde_json::json!({ "peers": black_box(&peers) });
                    black_box(v.to_string().len())
                })
            },
        );
    }
    // 沙箱配置序列化（智能体协同中心的白名单）。
    let sandbox = SandboxConfig {
        allowed_dirs: vec![SandboxDir {
            path: "/home/user/project".into(),
            mode: "read-write".into(),
        }],
        blocked_commands: vec!["rm -rf /".into(), "shutdown".into()],
        ..Default::default()
    };
    g.bench_function("sandbox_config", |b| {
        b.iter(|| black_box(serde_json::to_string(black_box(&sandbox)).expect("to_string")))
    });
    g.finish();

    // ---- 2. JSON 反序列化（请求体）----
    let mut g = c.benchmark_group("rpc/json_deserialize");
    g.measurement_time(std::time::Duration::from_secs(3));
    let peers_json = serde_json::json!({
        "peers": [{
            "nodeId": "0ad166dd28e151e0",
            "hostname": "win11-desktop",
            "osArch": "windows-x86_64",
            "virtualIpv4": "10.77.0.1",
            "virtualIpv6": null,
            "nextHop": null,
            "direct": true,
            "rttMs": 8,
            "lossRate": 0.0,
            "isGateway": false,
            "agentTools": [],
            "natType": "restricted",
            "up": true,
            "txBps": 1024,
            "rxBps": 2048
        }]
    })
    .to_string();
    g.bench_function("peers_response", |b| {
        b.iter(|| {
            let v: serde_json::Value = serde_json::from_str(black_box(&peers_json)).expect("parse");
            black_box(v)
        })
    });
    g.finish();

    // ---- 3. WebSocket 事件帧编解码 ----
    let mut g = c.benchmark_group("rpc/ws_frame");
    g.measurement_time(std::time::Duration::from_secs(3));
    let stats = WsEvent::Stats {
        tx_bps: 184_320,
        rx_bps: 2_411_520,
        peers_up: 8,
        peers_down: 1,
        nat_type_detected: Some("NAT1(FullCone)".into()),
        nat_type_declared: Some("cone".into()),
        path_tier: Some("direct".into()),
        rtt_ms: Some(12.5),
        loss_rate: Some(0.0),
        relay_name: None,
        relay_limit_mbps: Some(8.388608),
        peer_rates: None,
    };
    let call = WsEvent::AgentCall {
        node_alias: "home_win11".into(),
        tool_name: "fs_read".into(),
        args_summary: "args#48".into(),
        at_ms: 1_794_386_981_514,
        state: "done".into(),
    };
    g.bench_function("encode_stats", |b| {
        b.iter(|| black_box(serde_json::to_string(black_box(&stats)).expect("to_string")))
    });
    g.bench_function("encode_agent_call", |b| {
        b.iter(|| black_box(serde_json::to_string(black_box(&call)).expect("to_string")))
    });
    let stats_json = serde_json::to_string(&stats).expect("to_string");
    g.bench_function("decode_stats", |b| {
        b.iter(|| {
            let v: WsEvent = serde_json::from_str(black_box(&stats_json)).expect("parse");
            black_box(v)
        })
    });
    g.finish();

    // ---- 4. 鉴权（Bearer 解析 + 常量时间比较）----
    let mut g = c.benchmark_group("rpc/auth");
    g.measurement_time(std::time::Duration::from_secs(3));
    let auth = TokenAuth::new(token);
    let header = format!("Bearer {token}");
    g.bench_function("verify_bearer_header", |b| {
        b.iter(|| black_box(auth.verify_header(Some(black_box(&header)))))
    });
    g.bench_function("verify_digest_ws", |b| {
        let digest = auth.digest();
        b.iter(|| black_box(auth.verify_digest(black_box(&digest))))
    });
    g.finish();

    // ---- 5. 路由构建（启动时一次性）----
    let mut g = c.benchmark_group("rpc/router_build");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("build_router", |b| {
        b.iter(|| {
            let v = view.clone();
            let a = TokenAuth::new(token);
            let s = ApiState::new(v, a);
            black_box(build_router(s))
        })
    });
    // 复用同一份 ApiState 克隆的路由构建（状态共享，不重复建 view）。
    g.bench_function("build_router_shared_state", |b| {
        b.iter(|| {
            let s = state.clone();
            black_box(build_router(s))
        })
    });
    g.finish();
}

criterion_group!(benches, bench_rpc);
criterion_main!(benches);
