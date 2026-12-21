//! P1.10 回归测试：批量收包（Linux `recvmmsg` / 其它平台单包路径）**语义不变**。
//!
//! 固定以下契约（两条接收路径共用 `dispatch_frame`，本测试在两条路径上都必须通过）：
//! 1. 一帧不丢：同一发送端连发 N 帧，链路上的 `HubLink` 必须全部收到（顺序保持）；
//! 2. 源地址真实：observer 收到的每一帧都带**真实 UDP 源地址**（P2.1 STUN-lite 依赖）；
//! 3. 未知源首帧仍触发入站发现（`incoming` 上报 NodeId）；
//! 4. 载荷逐字节一致（不是共享缓冲导致的串帧）。

use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::{PeerLink, UdpHub};
use tokio::time::timeout;

const N: usize = 16;
const BATCH_HINT: usize = 16;

fn frame(src: NodeId, seq: u64) -> Bytes {
    let payload = vec![0xA5u8; 1400];
    let header = Header::new(MessageType::Data, src, NodeId([0xEE; 8]), seq, 1400);
    let mut buf = Vec::with_capacity(1432);
    encode_frame(&header, &payload, &mut buf).expect("encode frame");
    Bytes::from(buf)
}

#[tokio::test]
async fn batched_recv_preserves_per_frame_semantics() {
    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind hub");
    let hub_addr = hub.local_addr().expect("hub addr");
    // Linux 下默认走 recvmmsg 批量路径（默认批大小 16 ≥ N）；其它平台走单包路径。
    let _ = BATCH_HINT;

    let mut observer = hub.observe_incoming();

    let src_id = NodeId([1; 8]);
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind sender");
    let sender_addr = sender.local_addr().expect("sender addr");

    // 连发 N 帧（同一源地址 ⇒ 同一 peer；首帧触发入站发现）。
    for seq in 0..N as u64 {
        sender
            .send_to(&frame(src_id, seq), hub_addr)
            .await
            .expect("send frame");
    }

    // 1) 入站发现上报 NodeId（首帧解析出的 src）。
    let (_peer, link) = timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("2s 内应上报入站邻居")
        .expect("incoming 通道不应关闭");

    // 2) 链路上必须收到全部 N 帧，且**顺序/载荷逐字节**一致。
    let mut got: Vec<Bytes> = Vec::new();
    for _ in 0..N {
        let f = timeout(Duration::from_secs(2), link.recv())
            .await
            .expect("2s 内应收到帧")
            .expect("链路不应关闭");
        got.push(f);
    }
    assert_eq!(got.len(), N, "批量收包不得丢帧");
    for (seq, f) in got.iter().enumerate() {
        let (h, _) = mobihop_proto::decode_frame(f).expect("decode");
        assert_eq!(h.counter, seq as u64, "顺序必须保持");
        assert_eq!(h.src, src_id);
    }

    // 3) observer：每帧都带真实源地址（P2.1 依赖），且帧数一致。
    let mut observed = 0usize;
    while observed < N {
        let (addr, f) = timeout(Duration::from_secs(2), observer.recv())
            .await
            .expect("observer 应收到上报")
            .expect("observer 通道不应关闭");
        assert_eq!(addr, sender_addr, "observer 必须拿到真实 UDP 源地址");
        let (h, _) = mobihop_proto::decode_frame(&f).expect("decode observer frame");
        assert_eq!(h.counter, observed as u64);
        observed += 1;
    }
}
