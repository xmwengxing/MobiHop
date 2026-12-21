//! M4：TCP 链路（`PeerLink` 的流式传输实现）。
//!
//! TCP 是字节流，需要显式分帧。本实现直接复用既有 32B 线速头：先 `read_exact` 读满
//! 32B 头并 `Header::decode` 校验（Magic/Version/Type/Flags/TTL/payload_len），
//! 再按 `payload_len` 读满载荷，拼回一个完整帧（`Bytes`）。**不引入额外私有分帧协议**，
//! 与 UDP / Memory / Hub 链路的帧语义完全一致，路由层可无差别持有 `Arc<dyn PeerLink>`。
//!
//! `send` / `recv` 均为 `&self`，故读写半部各用一把 `tokio::sync::Mutex` 提供内部可变性；
//! 半连接（half-close）与 EOF 统一映射为 `TransportError::Closed`。

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{Header, HEADER_LEN, MAX_FRAME};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::error::TransportError;
use crate::link::{BoxFuture, LinkTransportKind, PeerLink};

/// 单帧上限（32B 头 + 载荷）。
const MAX_WIRE_FRAME: usize = HEADER_LEN + MAX_FRAME;

/// 到固定对端的 TCP 链路。
pub struct TcpLink {
    read: Mutex<OwnedReadHalf>,
    write: Mutex<OwnedWriteHalf>,
    peer: SocketAddr,
    /// 入站首帧窥探后放回队首（与 `ServerWsLink::push_back` 同纪律），确保首帧不丢失。
    pending: StdMutex<VecDeque<Bytes>>,
}

impl TcpLink {
    /// 主动连接到对端。
    pub async fn connect(peer: SocketAddr) -> Result<Self, TransportError> {
        let stream = crate::protect::connect_tcp_addr(peer).await?;
        Self::from_stream(stream)
    }

    /// 带连接超时的主动拨号（避免不可达目标触发操作系统默认 21s 阻塞）。
    pub async fn connect_timeout(
        peer: SocketAddr,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        let stream = tokio::time::timeout(timeout, crate::protect::connect_tcp_addr(peer))
            .await
            .map_err(|_| {
                TransportError::Io(std::io::Error::new(
                    ErrorKind::TimedOut,
                    format!("TCP 连接 {peer} 超时（{}ms）", timeout.as_millis()),
                ))
            })??;
        Self::from_stream(stream)
    }

    /// 由已接受的 `TcpStream` 构造（监听侧）。
    pub fn from_stream(stream: TcpStream) -> Result<Self, TransportError> {
        // 隧道帧多为小包/交互包，关闭 Nagle 算法避免 40ms 攒包延迟。
        let _ = stream.set_nodelay(true);
        let peer = stream.peer_addr()?;
        let (read, write) = stream.into_split();
        Ok(Self {
            read: Mutex::new(read),
            write: Mutex::new(write),
            peer,
            pending: StdMutex::new(VecDeque::new()),
        })
    }

    /// 把已读出的首帧放回接收队首，供后续 `recv()` 消费。
    pub fn push_back(&self, frame: Bytes) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_front(frame);
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl PeerLink for TcpLink {
    fn transport_kind(&self) -> LinkTransportKind {
        LinkTransportKind::Tcp
    }

    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            if frame.len() > MAX_WIRE_FRAME {
                return Err(TransportError::FrameTooLarge(frame.len()));
            }
            let mut w = self.write.lock().await;
            // `write_all` 直接写进内核发送缓冲（tokio TcpStream 无用户态写缓冲），无需再 flush。
            w.write_all(&frame).await?;
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            if let Some(frame) = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
            {
                return Ok(frame);
            }
            let mut r = self.read.lock().await;
            let mut header = [0u8; HEADER_LEN];
            match r.read_exact(&mut header).await {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    return Err(TransportError::Closed);
                }
                Err(e) => return Err(TransportError::Io(e)),
            }
            let parsed =
                Header::decode(&header).map_err(|e| TransportError::InvalidFrame(e.to_string()))?;
            let payload_len = parsed.payload_len as usize;
            let mut buf = vec![0u8; HEADER_LEN + payload_len];
            buf[..HEADER_LEN].copy_from_slice(&header);
            if payload_len > 0 {
                match r.read_exact(&mut buf[HEADER_LEN..]).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        return Err(TransportError::Closed);
                    }
                    Err(e) => return Err(TransportError::Io(e)),
                }
            }
            Ok(Bytes::from(buf))
        })
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::{encode_frame, MessageType, NodeId};
    use tokio::net::TcpListener;

    fn make_frame(src: u8, payload: &[u8]) -> Bytes {
        let header = Header::new(
            MessageType::Ping,
            NodeId([src; 8]),
            NodeId([0xee; 8]),
            1,
            payload.len() as u16,
        );
        let mut wire = Vec::with_capacity(HEADER_LEN + payload.len());
        encode_frame(&header, payload, &mut wire).unwrap();
        Bytes::from(wire)
    }

    #[tokio::test]
    async fn tcp_link_roundtrip_and_push_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            TcpLink::from_stream(stream).unwrap()
        });

        let client = TcpLink::connect_timeout(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let server = accept.await.unwrap();
        assert_eq!(PeerLink::peer_addr(&client), Some(addr));

        let f1 = make_frame(1, b"hello-tcp");
        let f2 = make_frame(2, b"second-frame");
        client.send(f1.clone()).await.unwrap();
        client.send(f2.clone()).await.unwrap();

        // 模拟入站首帧窥探 + push_back
        let peeked = server.recv().await.unwrap();
        assert_eq!(peeked, f1);
        server.push_back(peeked);

        assert_eq!(server.recv().await.unwrap(), f1);
        assert_eq!(server.recv().await.unwrap(), f2);

        drop(client);
        assert!(matches!(server.recv().await, Err(TransportError::Closed)));
    }
}
