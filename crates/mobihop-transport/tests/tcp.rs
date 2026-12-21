//! M4：TcpLink 分帧与回环测试（真实 TCP loopback，非模拟）。

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId, HEADER_LEN, MAX_FRAME};
use mobihop_transport::{PeerLink, TcpLink, TransportError};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

fn frame(msg_type: MessageType, payload: &[u8], counter: u64) -> Bytes {
    let header = Header::new(
        msg_type,
        NodeId([1; 8]),
        NodeId([2; 8]),
        counter,
        payload.len() as u16,
    );
    let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

/// 监听并返回 (本地地址, accept 后的服务端流)。
async fn listener() -> (std::net::SocketAddr, TcpListener) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    (addr, l)
}

#[tokio::test]
async fn tcp_single_frame_roundtrip() {
    let (addr, l) = listener().await;
    let client = TcpLink::connect(addr).await.unwrap();
    let (server_stream, _) = l.accept().await.unwrap();
    let server = TcpLink::from_stream(server_stream).unwrap();

    let sent = frame(MessageType::Data, b"hello mobihop over tcp", 1);
    client.send(sent.clone()).await.unwrap();
    let got = server.recv().await.unwrap();
    assert_eq!(got, sent);
}

/// 连续多帧（含空载荷与不同长度）验证分帧不串位、不粘包。
#[tokio::test]
async fn tcp_multiple_frames_no_desync() {
    let (addr, l) = listener().await;
    let client = TcpLink::connect(addr).await.unwrap();
    let (server_stream, _) = l.accept().await.unwrap();
    let server = TcpLink::from_stream(server_stream).unwrap();

    let payloads: Vec<Vec<u8>> = vec![vec![], vec![b'a'], vec![7u8; 300], vec![9u8; MAX_FRAME - 1]];
    let frames: Vec<Bytes> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| frame(MessageType::Data, p, i as u64))
        .collect();

    for f in &frames {
        client.send(f.clone()).await.unwrap();
    }
    for expected in &frames {
        let got = server.recv().await.unwrap();
        assert_eq!(&got, expected);
    }
}

#[tokio::test]
async fn tcp_rejects_oversized_send() {
    let (addr, l) = listener().await;
    let client = TcpLink::connect(addr).await.unwrap();
    let _server_stream = l.accept().await.unwrap();

    let oversized = Bytes::from(vec![0u8; HEADER_LEN + MAX_FRAME + 1]);
    let err = client.send(oversized).await.unwrap_err();
    assert!(matches!(err, TransportError::FrameTooLarge(_)));
}

#[tokio::test]
async fn tcp_eof_maps_to_closed() {
    let (addr, l) = listener().await;
    let client = TcpLink::connect(addr).await.unwrap();
    let (mut server_stream, _) = l.accept().await.unwrap();
    // 服务端主动关闭写半部 → 客户端 read_exact 收到 EOF。
    server_stream.shutdown().await.unwrap();
    let err = client.recv().await.unwrap_err();
    assert!(matches!(err, TransportError::Closed), "实际: {err:?}");
}

#[tokio::test]
async fn tcp_rejects_malformed_header() {
    let (addr, l) = listener().await;
    let client = TcpLink::connect(addr).await.unwrap();
    let (mut server_stream, _) = l.accept().await.unwrap();
    // 32B 全 0 → BadMagic，应映射为 InvalidFrame 而不是 panic 或静默吞掉。
    server_stream.write_all(&[0u8; HEADER_LEN]).await.unwrap();
    let err = client.recv().await.unwrap_err();
    assert!(
        matches!(err, TransportError::InvalidFrame(_)),
        "实际: {err:?}"
    );
}
