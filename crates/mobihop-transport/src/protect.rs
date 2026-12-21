//! Android `VpnService.protect(fd)` 回调注册与 socket 保护钩子。
//!
//! 启用全量路由 / 出口节点时，节点自己发往公网的 UDP / TCP / WSS / STUN 套接字
//! 必须绕过 VPN TUN 物理接口直出，否则出站包会再度落进 TUN 形成环回死锁。
//! 宿主（`mhop-android`）在 `NodeVpnService` 启动时注入回调，停机时清除；未注入
//! （桌面端 / 单元测试）时全部退化为零开销空操作。

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use tokio::net::{TcpStream, UdpSocket};

/// 接收底层 Unix 文件描述符并返回保护是否成功。
pub type SocketProtector = Arc<dyn Fn(i32) -> bool + Send + Sync>;

static PROTECTOR: RwLock<Option<SocketProtector>> = RwLock::new(None);

/// 注册进程级 socket 保护回调（由 Android `NodeVpnService` 启动时设置）。
pub fn set_android_socket_protector(protector: SocketProtector) {
    *PROTECTOR.write().unwrap_or_else(|e| e.into_inner()) = Some(protector);
}

/// 清除已注册的 socket 保护回调（VPN 服务停机时调用）。
pub fn clear_android_socket_protector() {
    *PROTECTOR.write().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 若已注册保护回调则保护指定 fd；未注册时直接返回 `true`。
pub fn protect_raw_fd(fd: i32) -> bool {
    let guard = PROTECTOR.read().unwrap_or_else(|e| e.into_inner());
    let Some(protector) = guard.as_ref().cloned() else {
        return true;
    };
    drop(guard);
    let ok = protector(fd);
    if !ok {
        tracing::warn!(
            fd,
            "VpnService.protect 返回 false（出站 socket 可能绕不过 VPN）"
        );
    }
    ok
}

pub(crate) fn protect_tokio_udp(socket: &UdpSocket) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        protect_raw_fd(socket.as_raw_fd());
    }
    #[cfg(not(unix))]
    let _ = socket;
}

#[cfg(unix)]
fn protect_tokio_tcp(socket: &tokio::net::TcpSocket) {
    use std::os::unix::io::AsRawFd;
    protect_raw_fd(socket.as_raw_fd());
}

/// 建立出站 TCP 连接；Unix 上在 `connect` 前先经 [`protect_raw_fd`] 绕过 VPN。
pub(crate) async fn connect_tcp_addr(peer: SocketAddr) -> std::io::Result<TcpStream> {
    #[cfg(unix)]
    {
        let sock = if peer.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        protect_tokio_tcp(&sock);
        sock.connect(peer).await
    }
    #[cfg(not(unix))]
    {
        TcpStream::connect(peer).await
    }
}

/// 解析主机并建立出站 TCP 连接；每个候选 socket 在 `connect` 前先经 [`protect_raw_fd`]。
pub(crate) async fn connect_tcp_host(host: &str, port: u16) -> std::io::Result<TcpStream> {
    #[cfg(unix)]
    {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
        let mut last_err = None;
        for addr in addrs {
            match connect_tcp_addr(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("无法解析主机地址: {host}:{port}"),
            )
        }))
    }
    #[cfg(not(unix))]
    {
        TcpStream::connect((host, port)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn protector_receives_fd_and_clears_cleanly() {
        let saw_42 = Arc::new(AtomicBool::new(false));
        let saw_99 = Arc::new(AtomicBool::new(false));
        let saw_42_cb = saw_42.clone();
        let saw_99_cb = saw_99.clone();
        set_android_socket_protector(Arc::new(move |fd| {
            // 并行单测可能同时创建真实 socket 并触发回调；仅记录本测试的哨兵 fd。
            if fd == 42 {
                saw_42_cb.store(true, Ordering::SeqCst);
            } else if fd == 99 {
                saw_99_cb.store(true, Ordering::SeqCst);
            }
            true
        }));
        assert!(protect_raw_fd(42));
        assert!(saw_42.load(Ordering::SeqCst));
        clear_android_socket_protector();
        assert!(protect_raw_fd(99));
        assert!(!saw_99.load(Ordering::SeqCst));
    }
}
