//! UDP 链路（`PeerLink` 的真实网络实现，M2 回环验证；M3 节点守护进程复用）。
//!
//! 采用「bind 本地 + connect 对端」的已连接（connected）UDP socket：每个链路绑定一个对端地址，
//! `recv` 仅收该对端数据报。节点级单 socket 多路分解见 [`crate::hub::UdpHub`]。

use std::net::SocketAddr;

use bytes::Bytes;
use tokio::net::UdpSocket;

use crate::error::TransportError;
use crate::link::{BoxFuture, LinkTransportKind, PeerLink};

/// 接收缓冲上限（UDP 数据报最大 65535）。
const RECV_BUF: usize = 65535;

/// 到固定对端的 UDP 链路。
pub struct UdpLink {
    socket: UdpSocket,
    /// 复用接收缓冲，避免每收一包就分配 64 KiB。
    recv_buf: tokio::sync::Mutex<Vec<u8>>,
}

impl UdpLink {
    /// 绑定本地地址（端口 0 表示 ephemeral）。
    pub async fn bind(local: SocketAddr) -> Result<Self, TransportError> {
        Ok(Self {
            socket: UdpSocket::bind(local).await?,
            recv_buf: tokio::sync::Mutex::new(vec![0u8; RECV_BUF]),
        })
    }

    /// 连接到对端地址（此后仅收发该对端数据报）。
    pub async fn connect(&self, peer: SocketAddr) -> Result<(), TransportError> {
        self.socket.connect(peer).await?;
        Ok(())
    }

    /// 本地绑定地址（供对端 connect）。
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.socket.local_addr()?)
    }
}

impl PeerLink for UdpLink {
    fn transport_kind(&self) -> LinkTransportKind {
        LinkTransportKind::Udp
    }

    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            self.socket.send(&frame).await?;
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            let mut buf = self.recv_buf.lock().await;
            let n = self.socket.recv(&mut buf[..]).await?;
            if n == 0 {
                return Err(TransportError::Closed);
            }
            Ok(Bytes::copy_from_slice(&buf[..n]))
        })
    }
}
