//! N6：Cloudflare 边缘房间双节点实测（默认 `#[ignore]`，需要真实 CF Worker）。
//!
//! 运行：
//! `MH_EDGE_TEST_URL=edge.example.com cargo test -p mobihop-node --test edge_room_cf -- --ignored --nocapture`

use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_node::config::Config;
use mobihop_node::edge_room::EdgeRoomHandle;
use mobihop_proto::{decode_frame_exact, encode_frame, Header, MessageType, NodeId};
use mobihop_routing::Router;
use tokio::time::timeout;

fn edge_config(url: &str, network: &str, psk: &str) -> Config {
    let text = format!(
        "network_name = \"{network}\"\n\
         psk = \"{psk}\"\n\
         listen = \"127.0.0.1:51820\"\n\
         [edge]\n\
         url = \"{url}\"\n"
    );
    toml::from_str(&text).unwrap()
}

fn data_frame(src: mobihop_proto::NodeId, dst: mobihop_proto::NodeId, body: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 7, body.len() as u16);
    let mut buf = Vec::with_capacity(mobihop_proto::HEADER_LEN + body.len());
    encode_frame(&header, body, &mut buf).unwrap();
    Bytes::from(buf)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "需要真实 Cloudflare 边缘房间"]
async fn cf_edge_room_links_two_nodes_and_carries_data() {
    let url = std::env::var("MH_EDGE_TEST_URL")
        .expect("设置 MH_EDGE_TEST_URL（例如 edge.example.com）后再运行");
    let network = format!(
        "n6-edge-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );
    let psk = "n6-edge-test-psk-not-a-secret";
    let config_a = edge_config(&url, &network, psk);
    let config_b = edge_config(&url, &network, psk);
    let (router_a, mut data_rx_a) =
        Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let (router_b, mut data_rx_b) =
        Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let a_id = router_a.self_id();
    let b_id = router_b.self_id();
    let edge_a = EdgeRoomHandle::spawn(router_a.clone(), a_id, &config_a);
    let edge_b = EdgeRoomHandle::spawn(router_b.clone(), b_id, &config_b);

    let link_ok = timeout(Duration::from_secs(45), async {
        loop {
            if router_a.has_link(b_id).await && router_b.has_link(a_id).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
    let snap_a = edge_a.snapshot();
    let snap_b = edge_b.snapshot();
    eprintln!("edge A: {snap_a:?}");
    eprintln!("edge B: {snap_b:?}");
    assert!(link_ok.is_ok(), "45 秒内未完成边缘房间互发现");
    assert!(
        snap_a.connected && snap_b.connected,
        "{snap_a:?} / {snap_b:?}"
    );
    assert!(
        snap_a.peers >= 1 && snap_b.peers >= 1,
        "{snap_a:?} / {snap_b:?}"
    );

    // 数据帧走共享 WSS，到对端后由 Router 本地交付。
    let frame_ab = data_frame(a_id, b_id, b"n6-edge-a-to-b");
    router_a.send_frame(frame_ab.clone()).await.unwrap();
    let got_b = timeout(Duration::from_secs(10), data_rx_b.recv())
        .await
        .expect("B 未在 10 秒内收到 A 的数据帧")
        .expect("B 数据通道已关闭");
    let (h_b, p_b) = decode_frame_exact(&got_b).expect("B 收到畸形帧");
    assert_eq!(h_b.src, a_id);
    assert_eq!(h_b.dst, b_id);
    assert_eq!(h_b.msg_type, MessageType::Data);
    assert_eq!(p_b, b"n6-edge-a-to-b");

    let frame_ba = data_frame(b_id, a_id, b"n6-edge-b-to-a");
    router_b.send_frame(frame_ba.clone()).await.unwrap();
    let got_a = timeout(Duration::from_secs(10), data_rx_a.recv())
        .await
        .expect("A 未在 10 秒内收到 B 的数据帧")
        .expect("A 数据通道已关闭");
    let (h_a, p_a) = decode_frame_exact(&got_a).expect("A 收到畸形帧");
    assert_eq!(h_a.src, b_id);
    assert_eq!(h_a.dst, a_id);
    assert_eq!(h_a.msg_type, MessageType::Data);
    assert_eq!(p_a, b"n6-edge-b-to-a");

    // 伪造第三方的源地址：客户端必须丢弃，不能让 CF Worker 断连或让 B 收到。
    let forged = data_frame(NodeId([0xC3; 8]), b_id, b"n6-edge-forged-src");
    assert!(
        router_a.send_frame(forged).await.is_err(),
        "边缘链路必须拒绝伪造源地址（不能假装发送成功）"
    );
    assert!(
        timeout(Duration::from_millis(1200), data_rx_b.recv())
            .await
            .is_err(),
        "B 不应收到伪造源地址的帧"
    );

    drop(edge_a);
    drop(edge_b);
}
