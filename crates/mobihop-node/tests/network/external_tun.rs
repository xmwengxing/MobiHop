//! A0：外部注入 TUN（`NodeLaunchOptions::external_tun` + `SwappableTun`）双节点互通集成测试。
//!
//! 无需管理员 / root / Wintun / tappers：用内存 `ChannelTun`（Unix 上另附 `FdTun`
//! socketpair 用例）把两个完整 `mobihop-node` 实例连成真实 UDP + Noise + Gossip 网格，
//! 验证就绪地址回传、控制 API 鉴权访问、双向 IP 包往返以及 `SwappableTun::replace` 热切换。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_dataplane::{DataPlaneError, SwappableTun, TunDevice};
use mobihop_node::config::{hex_encode, Config};
use mobihop_node::{keystore, node, NodeLaunchOptions};
use mobihop_transport::BoxFuture;
use tokio::sync::{mpsc, Mutex};

struct ChannelTun {
    name: String,
    outbound_rx: Mutex<mpsc::Receiver<Bytes>>,
    inbound_tx: mpsc::Sender<Bytes>,
}

impl ChannelTun {
    fn pair(name: &str) -> (Arc<Self>, mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) {
        let (out_tx, out_rx) = mpsc::channel(32);
        let (in_tx, in_rx) = mpsc::channel(32);
        let tun = Arc::new(Self {
            name: name.to_string(),
            outbound_rx: Mutex::new(out_rx),
            inbound_tx: in_tx,
        });
        (tun, out_tx, in_rx)
    }
}

impl TunDevice for ChannelTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            self.outbound_rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| DataPlaneError::Tun("channel tun closed".into()))
        })
    }

    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            self.inbound_tx
                .send(packet)
                .await
                .map_err(|_| DataPlaneError::Tun("channel tun closed".into()))
        })
    }
}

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
    p.extend_from_slice(&40001u16.to_be_bytes());
    p.extend_from_slice(&40002u16.to_be_bytes());
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

fn base_config(
    data_dir: &Path,
    virtual_ipv4: &str,
    seed: Option<(SocketAddr, &str, &str)>,
) -> Config {
    let seed_toml = match seed {
        Some((addr, id, pin)) => format!(
            r#"[[seeds]]
addr = "{addr}"
node_id = "{id}"
identity_pubkey = "{pin}"
"#
        ),
        None => String::new(),
    };
    let raw = format!(
        r#"network_name = "ext-tun-net"
psk = "ext-tun-secret-0123456789"
listen = "127.0.0.1:0"
listen_dual = false
virtual_ipv4 = "{virtual_ipv4}"
data_dir = '{data_dir}'
interface_name = "ext-tun"
local_api_listen = "127.0.0.1:0"
{seed_toml}"#,
        data_dir = data_dir.display()
    );
    toml::from_str(&raw).expect("parse external tun test config")
}

async fn spawn_node(
    config: Config,
    tun: Arc<SwappableTun>,
) -> (
    node::NodeReadyInfo,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (down_tx, down_rx) = tokio::sync::oneshot::channel();
    let options = NodeLaunchOptions {
        external_tun: Some(tun),
        skip_platform_configure: true,
        ready_tx: Some(ready_tx),
        ..Default::default()
    };
    let handle = tokio::spawn(async move {
        node::run_with_options(
            config,
            None,
            async move {
                let _ = down_rx.await;
            },
            options,
        )
        .await
    });
    let ready = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("node ready timeout")
        .expect("node exited before ready");
    (ready, down_tx, handle)
}

#[tokio::test]
async fn two_nodes_exchange_packets_and_swap_external_tun() {
    let dir_b = tempfile::tempdir().unwrap();
    let dir_a = tempfile::tempdir().unwrap();

    let (id_b, _) = keystore::load_or_generate(dir_b.path()).unwrap();
    let pin_b = hex_encode(&id_b.public().to_bytes());
    let nid_b = id_b.node_id().to_string();

    let (tun_b_raw, tx_from_b_app, mut rx_to_b_app) = ChannelTun::pair("ext-b");
    let swappable_b = Arc::new(SwappableTun::new(Some(tun_b_raw), "ext-b"));
    let cfg_b = base_config(dir_b.path(), "10.88.0.2/24", None);
    let (ready_b, down_b, handle_b) = spawn_node(cfg_b, swappable_b.clone()).await;
    let api_b = ready_b.api_addr.expect("node B local_api_listen");

    // A 延迟挂载 TUN（先起控制 API，再通过 SwappableTun::replace 挂载），模拟 Android 启动顺序。
    let swappable_a = Arc::new(SwappableTun::new(None, "ext-a"));
    let cfg_a = base_config(
        dir_a.path(),
        "10.88.0.1/24",
        Some((ready_b.udp_addr, &nid_b, &pin_b)),
    );
    let (ready_a, down_a, handle_a) = spawn_node(cfg_a, swappable_a.clone()).await;
    let api_a = ready_a.api_addr.expect("node A local_api_listen");

    // 校验控制 API 带 Bearer token 可正常查询运行态。
    let token_a = std::fs::read_to_string(dir_a.path().join("mhop-rpc.token"))
        .unwrap()
        .trim()
        .to_string();
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{api_a}/api/v1/status"))
        .bearer_auth(&token_a)
        .send()
        .await
        .expect("query node A status");
    assert!(resp.status().is_success(), "status={}", resp.status());
    let status_json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(status_json["networkName"], "ext-tun-net");

    // B 的状态接口也正常响应。
    let token_b = std::fs::read_to_string(dir_b.path().join("mhop-rpc.token"))
        .unwrap()
        .trim()
        .to_string();
    let resp_b = client
        .get(format!("http://{api_b}/api/v1/status"))
        .bearer_auth(&token_b)
        .send()
        .await
        .expect("query node B status");
    assert!(resp_b.status().is_success());

    // 延迟挂载 A 的第一份 TUN。
    let (tun_a1, tx_from_a1, mut rx_to_a1) = ChannelTun::pair("ext-a-1");
    swappable_a.replace(Some(tun_a1));

    // A → B（含 Noise 握手 + Gossip 收敛重试，直到 B 收到第一包）。
    let pkt1 = ipv4_udp_packet([10, 88, 0, 1], [10, 88, 0, 2], b"hello-from-a1");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        tx_from_a1.send(Bytes::from(pkt1.clone())).await.unwrap();
        if let Ok(Some(got)) =
            tokio::time::timeout(Duration::from_millis(250), rx_to_b_app.recv()).await
        {
            assert_eq!(got.as_ref(), pkt1.as_slice());
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "10s 内 A→B 未通过外部注入 TUN 互通"
        );
    }

    // B → A 反向互通。
    let pkt2 = ipv4_udp_packet([10, 88, 0, 2], [10, 88, 0, 1], b"reply-to-a1");
    tx_from_b_app.send(Bytes::from(pkt2.clone())).await.unwrap();
    let got_a1 = tokio::time::timeout(Duration::from_secs(5), rx_to_a1.recv())
        .await
        .expect("B→A 入站超时")
        .expect("tun a1 关闭");
    assert_eq!(got_a1.as_ref(), pkt2.as_slice());

    // 热替换 A 的 TUN（模拟 Android VpnService 重建），数据包改由新 TUN 收发。
    let (tun_a2, tx_from_a2, mut rx_to_a2) = ChannelTun::pair("ext-a-2");
    swappable_a.replace(Some(tun_a2));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let pkt3 = ipv4_udp_packet([10, 88, 0, 1], [10, 88, 0, 2], b"hello-from-a2");
    tx_from_a2.send(Bytes::from(pkt3.clone())).await.unwrap();
    let got_b2 = tokio::time::timeout(Duration::from_secs(5), rx_to_b_app.recv())
        .await
        .expect("替换后 A→B 超时")
        .expect("tun b 关闭");
    assert_eq!(got_b2.as_ref(), pkt3.as_slice());

    let pkt4 = ipv4_udp_packet([10, 88, 0, 2], [10, 88, 0, 1], b"reply-to-a2");
    tx_from_b_app.send(Bytes::from(pkt4.clone())).await.unwrap();
    let got_a2 = tokio::time::timeout(Duration::from_secs(5), rx_to_a2.recv())
        .await
        .expect("替换后 B→A 超时")
        .expect("tun a2 关闭");
    assert_eq!(got_a2.as_ref(), pkt4.as_slice());
    assert!(
        rx_to_a1.try_recv().is_err(),
        "旧 TUN 不应再收到替换后的入站包"
    );

    let _ = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1));
    swappable_a.close();
    swappable_b.close();
    let _ = down_a.send(());
    let _ = down_b.send(());
    handle_a.await.unwrap().unwrap();
    handle_b.await.unwrap().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn two_nodes_exchange_packets_over_fdtun_socketpair() {
    use mobihop_dataplane::FdTun;
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixDatagram;

    let dir_b = tempfile::tempdir().unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let (id_b, _) = keystore::load_or_generate(dir_b.path()).unwrap();
    let pin_b = hex_encode(&id_b.public().to_bytes());
    let nid_b = id_b.node_id().to_string();

    let (app_a, core_a) = UnixDatagram::pair().unwrap();
    let (app_b, core_b) = UnixDatagram::pair().unwrap();
    app_a.set_nonblocking(true).unwrap();
    app_b.set_nonblocking(true).unwrap();
    let app_a = tokio::net::UnixDatagram::from_std(app_a).unwrap();
    let app_b = tokio::net::UnixDatagram::from_std(app_b).unwrap();

    let fd_a = unsafe { FdTun::new(core_a.into_raw_fd(), "fd-a", 1400) }.unwrap();
    let fd_b = unsafe { FdTun::new(core_b.into_raw_fd(), "fd-b", 1400) }.unwrap();
    let swappable_a = Arc::new(SwappableTun::new(Some(Arc::new(fd_a)), "fd-a"));
    let swappable_b = Arc::new(SwappableTun::new(Some(Arc::new(fd_b)), "fd-b"));

    let cfg_b = base_config(dir_b.path(), "10.89.0.2/24", None);
    let (ready_b, down_b, handle_b) = spawn_node(cfg_b, swappable_b.clone()).await;
    let cfg_a = base_config(
        dir_a.path(),
        "10.89.0.1/24",
        Some((ready_b.udp_addr, &nid_b, &pin_b)),
    );
    let (_ready_a, down_a, handle_a) = spawn_node(cfg_a, swappable_a.clone()).await;

    let pkt = ipv4_udp_packet([10, 89, 0, 1], [10, 89, 0, 2], b"fdtun-e2e");
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        app_a.send(&pkt).await.unwrap();
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(250), app_b.recv(&mut buf)).await
        {
            assert_eq!(&buf[..n], pkt.as_slice());
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "FdTun 10s 内未互通");
    }

    swappable_a.close();
    swappable_b.close();
    let _ = down_a.send(());
    let _ = down_b.send(());
    handle_a.await.unwrap().unwrap();
    handle_b.await.unwrap().unwrap();
}
