//! M3 门控端到端测试（需显式 `MOBIHOP_E2E=1` 启用，`--ignored` 运行）。
//!
//! - [`two_node_real_udp_session_delivery`]：真实 UDP 回环 + 真实 Noise/AEAD 会话，
//!   验证握手、加密交付、Gossip 收敛与虚拟 IP 解析（无需管理员）。
//! - [`two_node_real_tun_lifecycle_rpc_restart`]：真实 TUN + 平台 IP 配置 + 本地 RPC +
//!   停机/重启恢复（需管理员/root）。每节点独占运行时（与 CLI 一致），停机即清理。
//!
//! 跨机虚拟 IP ping/iperf3 吞吐属于多机联调场景，不在单机测试内虚构。

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::kdf;
use mobihop_dataplane::SessionManager;
use mobihop_node::config::{hex_encode, Config};
use mobihop_node::rpc::{self, RpcRequest, RpcResponse};
use mobihop_node::{keystore, node};
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use mobihop_transport::UdpHub;
use tokio::sync::mpsc;

fn e2e_enabled() -> bool {
    if std::env::var("MOBIHOP_E2E").ok().as_deref() == Some("1") {
        return true;
    }
    eprintln!("跳过：设置 MOBIHOP_E2E=1 并按需以管理员/root 运行");
    false
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mobihop-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// 构造合法 IPv4 + UDP 包（校验和置 0，仅用于数据面 opaque 往返）。
fn ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut p = Vec::with_capacity(total);
    p.push(0x45);
    p.push(0x00);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.push(64);
    p.push(17);
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&1234u16.to_be_bytes());
    p.extend_from_slice(&5678u16.to_be_bytes());
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

struct TestNode {
    router: Router,
    sessions: SessionManager,
    tun_rx: mpsc::Receiver<Bytes>,
    hub: UdpHub,
    id: NodeId,
    addr: SocketAddr,
}

async fn build_node(v4: Ipv4Addr) -> TestNode {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let id = identity.node_id();
    let (router, data_rx) =
        Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
    router.set_virtual_ips(Some(v4), None).await.unwrap();

    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = hub.local_addr().unwrap();
    {
        let router = router.clone();
        tokio::spawn(async move {
            while let Some((peer, link)) = incoming.recv().await {
                if !router.has_link(peer).await {
                    let _ = router.add_link(peer, Arc::new(link)).await;
                }
            }
        });
    }

    let (tun_tx, tun_rx) = mpsc::channel(64);
    let net = kdf::network_id("e2e-net");
    let psk = kdf::psk("e2e-net", "e2e-secret");
    let sessions = SessionManager::spawn(router.clone(), tunnel, net, psk, tun_tx);
    {
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let mut data_rx = data_rx;
            while let Some(frame) = data_rx.recv().await {
                sessions.inbound(frame);
            }
        });
    }

    TestNode {
        router,
        sessions,
        tun_rx,
        hub,
        id,
        addr,
    }
}

#[tokio::test]
#[ignore = "MOBIHOP_E2E=1 显式启用（真实 UDP 回环）"]
async fn two_node_real_udp_session_delivery() {
    if !e2e_enabled() {
        return;
    }
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();

    let mut a = build_node(Ipv4Addr::new(10, 77, 0, 1)).await;
    let mut b = build_node(Ipv4Addr::new(10, 77, 0, 2)).await;

    a.router
        .add_link(b.id, Arc::new(a.hub.link_to(b.addr).await))
        .await
        .unwrap();
    b.router
        .add_link(a.id, Arc::new(b.hub.link_to(a.addr).await))
        .await
        .unwrap();

    // Gossip 收敛 + 虚拟 IP 解析就绪。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let converged = a.router.descriptor(b.id).await.is_some()
            && b.router.descriptor(a.id).await.is_some()
            && a.router
                .tables()
                .resolve_ip(Ipv4Addr::new(10, 77, 0, 2).into())
                .is_some();
        if converged {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "5s 内 Gossip 未收敛"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A → B：真实 UDP 承载的 Noise 握手 + AEAD 加密交付。
    let pkt = ipv4_udp_packet([10, 77, 0, 1], [10, 77, 0, 2], b"mobihop-e2e");
    a.sessions.outbound(b.id, Bytes::from(pkt.clone())).await;
    let got = tokio::time::timeout(Duration::from_secs(5), b.tun_rx.recv())
        .await
        .expect("B 入站超时")
        .expect("B 入站通道关闭");
    assert_eq!(got.as_ref(), pkt.as_slice(), "A→B 载荷往返不符");

    // B → A 反向。
    let reply = ipv4_udp_packet([10, 77, 0, 2], [10, 77, 0, 1], b"reply");
    b.sessions.outbound(a.id, Bytes::from(reply.clone())).await;
    let got2 = tokio::time::timeout(Duration::from_secs(5), a.tun_rx.recv())
        .await
        .expect("A 入站超时")
        .expect("A 入站通道关闭");
    assert_eq!(got2.as_ref(), reply.as_slice(), "B→A 载荷往返不符");

    // 双向会话已建立。
    assert!(a.sessions.query().await.iter().any(|s| s.node_id == b.id));
    assert!(b.sessions.query().await.iter().any(|s| s.node_id == a.id));
}

/// 在独立线程 + 独占运行时中运行节点（与 CLI 一致：停机即释放运行时，派生任务全中止）。
fn spawn_node_thread(
    config: Config,
) -> (
    std::thread::JoinHandle<anyhow::Result<()>>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("build runtime");
        rt.block_on(node::run_with_shutdown(config, async {
            let _ = rx.await;
        }))
    });
    (handle, tx)
}

fn node_toml(
    data_dir: &std::path::Path,
    interface: &str,
    listen: &str,
    virtual_ipv4: &str,
    seed_addr: &str,
    seed_id: NodeId,
    seed_pin: &str,
) -> String {
    format!(
        r#"network_name = "e2e-tun"
psk = "e2e-secret"
listen = "{listen}"
virtual_ipv4 = "{virtual_ipv4}"
data_dir = '{data_dir}'
interface_name = "{interface}"

[[seeds]]
addr = "{seed_addr}"
node_id = "{seed_id}"
identity_pubkey = "{seed_pin}"
"#,
        data_dir = data_dir.display(),
    )
}

#[tokio::test]
#[ignore = "MOBIHOP_E2E=1 且需管理员/root（真实 TUN）"]
async fn two_node_real_tun_lifecycle_rpc_restart() {
    if !e2e_enabled() {
        return;
    }
    let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();

    let dir_a = temp_dir("tun-a");
    let dir_b = temp_dir("tun-b");
    let (id_a, _) = keystore::load_or_generate(&dir_a).unwrap();
    let (id_b, _) = keystore::load_or_generate(&dir_b).unwrap();
    let nid_a = id_a.node_id();
    let nid_b = id_b.node_id();
    let pin_a = hex_encode(&id_a.public().to_bytes());
    let pin_b = hex_encode(&id_b.public().to_bytes());

    let cfg_a: Config = toml::from_str(&node_toml(
        &dir_a,
        "mh-e2e-a",
        "127.0.0.1:47811",
        "10.77.0.1/24",
        "127.0.0.1:47812",
        nid_b,
        &pin_b,
    ))
    .unwrap();
    let cfg_b: Config = toml::from_str(&node_toml(
        &dir_b,
        "mh-e2e-b",
        "127.0.0.1:47812",
        "10.77.0.2/24",
        "127.0.0.1:47811",
        nid_a,
        &pin_a,
    ))
    .unwrap();
    cfg_a.validate().unwrap();
    cfg_b.validate().unwrap();

    let ep_a = rpc::endpoint(&dir_a);
    let ep_b = rpc::endpoint(&dir_b);

    let (handle_a, tx_a) = spawn_node_thread(cfg_a.clone());
    let (handle_b, tx_b) = spawn_node_thread(cfg_b.clone());

    // 等待两端 RPC 就绪（Windows 首次创建 Wintun 适配器可能较慢）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let status_a = loop {
        if let Ok(RpcResponse::Status(s)) = rpc::request(&ep_a, RpcRequest::Status).await {
            break s;
        }
        if handle_a.is_finished() {
            panic!(
                "节点 A 提前退出: {:?}",
                handle_a.join().expect("线程 A panic")
            );
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "节点 A RPC 未在 60s 内就绪（TUN 创建需管理员/root？）"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let status_b = loop {
        if let Ok(RpcResponse::Status(s)) = rpc::request(&ep_b, RpcRequest::Status).await {
            break s;
        }
        if handle_b.is_finished() {
            panic!(
                "节点 B 提前退出: {:?}",
                handle_b.join().expect("线程 B panic")
            );
        }
        assert!(tokio::time::Instant::now() < deadline, "节点 B RPC 未就绪");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(status_a.node_id, nid_a.to_string());
    assert_eq!(status_b.node_id, nid_b.to_string());
    assert_eq!(status_a.virtual_ipv4.as_deref(), Some("10.77.0.1/24"));
    assert!(!status_a.interface.is_empty(), "TUN 接口名不应为空");

    // Gossip 经真实 UDP 收敛：A 的 peers 含 B。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(RpcResponse::Peers(peers)) = rpc::request(&ep_a, RpcRequest::Peers).await {
            if peers.iter().any(|p| p.node_id == nid_b.to_string()) {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "A 未在 10s 内发现 B"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // 停机 A（外部信号）→ 运行时释放 → 重启恢复同一 NodeId。
    tx_a.send(()).unwrap();
    handle_a
        .join()
        .expect("线程 A panic")
        .expect("节点 A 运行错误");
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (handle_a2, tx_a2) = spawn_node_thread(cfg_a.clone());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let restarted = loop {
        if let Ok(RpcResponse::Status(s)) = rpc::request(&ep_a, RpcRequest::Status).await {
            break s;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "重启后 A RPC 未就绪"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(
        restarted.node_id,
        nid_a.to_string(),
        "重启后 NodeId 应恢复一致"
    );

    // RPC Down 路径停机 A2，外部信号停机 B。
    let _ = rpc::request(&ep_a, RpcRequest::Down).await;
    handle_a2
        .join()
        .expect("线程 A2 panic")
        .expect("节点 A2 运行错误");
    drop(tx_a2);
    tx_b.send(()).unwrap();
    handle_b
        .join()
        .expect("线程 B panic")
        .expect("节点 B 运行错误");

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
