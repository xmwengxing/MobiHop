//! fd 版 TUN 设备：接管一个**已经建立**的 TUN 文件描述符（Android `VpnService.Builder.establish().detachFd()`、
//! 或其它平台 handing over a ready fd），设置 `O_NONBLOCK` 后用 tokio `AsyncFd` 读写。
//!
//! 与 [`crate::tun::TappersTun`] 的区别：后者自己创建并命名接口；本模块只接管 fd，
//! 不触碰接口配置（地址/路由/MTU 由调用方或 OS 工具下发）。

use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

use bytes::Bytes;
use mobihop_transport::BoxFuture;

use crate::error::DataPlaneError;
use crate::tun::TunDevice;

/// TUN 读缓冲上限（覆盖以太网 MTU + IPv6 头余量）。
const RECV_BUF: usize = 4096;

/// fd 版 TUN 设备。
pub struct FdTun {
    name: String,
    inner: tokio::io::unix::AsyncFd<OwnedFd>,
}

impl FdTun {
    /// 接管一个 TUN fd。
    ///
    /// `fd` 的所有权移交本函数：成功/失败时均由本层关闭，调用方不应再使用该 fd。
    ///
    /// # Safety
    ///
    /// `fd` 必须是刚从 `ParcelFileDescriptor.detachFd()`（或等价 API）取得、
    /// 未被他人持有或关闭的有效描述符。
    pub unsafe fn new(fd: i32, name: impl Into<String>, mtu: u16) -> Result<Self, DataPlaneError> {
        if fd < 0 {
            return Err(DataPlaneError::Tun(format!("非法 TUN 描述符: {fd}")));
        }
        // SAFETY: 由调用方保证 fd 的所有权已移交（见函数文档）。
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        set_nonblocking(&owned)?;
        // SAFETY: `owned` 独占该 fd 且所有权移交给 AsyncFd（二者寿命一致，见函数文档）。
        // tokio 1.54 起 `AsyncFd::new` 因缺少 I/O safety 被标记弃用（会触发 CI 的 `-D warnings`），
        // 改用同样接收所有权的 `register`。
        let async_fd = match unsafe { tokio::io::unix::AsyncFd::register(owned) } {
            Ok(a) => a,
            Err(e) => {
                return Err(DataPlaneError::Tun(format!("AsyncFd::register 失败: {e}")));
            }
        };

        let name = name.into();
        let _ = mtu;
        Ok(Self {
            name,
            inner: async_fd,
        })
    }
}

impl TunDevice for FdTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            let mut buf = [0u8; RECV_BUF];
            loop {
                let mut guard = self
                    .inner
                    .readable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                match guard.try_io(|inner| {
                    // SAFETY: 缓冲区大小即读取上限，描述符由 AsyncFd 独占持有。
                    let n = unsafe {
                        libc::read(
                            inner.as_raw_fd(),
                            buf.as_mut_ptr().cast::<libc::c_void>(),
                            buf.len(),
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(0)) => continue,
                    Ok(Ok(n)) => return Ok(Bytes::copy_from_slice(&buf[..n])),
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(err)) => return Err(DataPlaneError::Tun(err.to_string())),
                    Err(_would_block) => continue,
                }
            }
        })
    }

    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            let mut offset = 0usize;
            while offset < packet.len() {
                let mut guard = self
                    .inner
                    .writable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                match guard.try_io(|inner| {
                    // SAFETY: 描述符由 AsyncFd 独占且在写入前已确认可写；
                    // 指针/长度来自同一分组的有效切片，写入期间分组被借用不变。
                    let n = unsafe {
                        libc::write(
                            inner.as_raw_fd(),
                            packet[offset..].as_ptr().cast::<libc::c_void>(),
                            packet.len() - offset,
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(0)) => return Err(DataPlaneError::Tun("写入返回 0".to_string())),
                    Ok(Ok(n)) => offset += n,
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(err)) => return Err(DataPlaneError::Tun(err.to_string())),
                    Err(_would_block) => continue,
                }
            }
            Ok(())
        })
    }

    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, DataPlaneError>> {
        Box::pin(async move {
            let max = max.max(1);
            let mut out = Vec::with_capacity(max.min(32));
            loop {
                let mut guard = self
                    .inner
                    .readable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                let outcome = guard.try_io(|inner| {
                    let mut buf = [0u8; RECV_BUF];
                    while out.len() < max {
                        // SAFETY: 描述符有效且缓冲区长度与读取上限一致。
                        let n = unsafe {
                            libc::read(
                                inner.as_raw_fd(),
                                buf.as_mut_ptr().cast::<libc::c_void>(),
                                buf.len(),
                            )
                        };
                        if n < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if n == 0 {
                            break;
                        }
                        out.push(Bytes::copy_from_slice(&buf[..n as usize]));
                    }
                    Ok(())
                });
                match outcome {
                    Ok(Ok(())) => {
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => {
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                    Ok(Err(err)) => return Err(DataPlaneError::Tun(err.to_string())),
                    Err(_would_block) => {
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                }
            }
        })
    }

    fn send_batch(&self, packets: Vec<Bytes>) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            if packets.is_empty() {
                return Ok(());
            }
            let mut pending: std::collections::VecDeque<Bytes> = packets.into();
            let mut offset = 0usize;
            loop {
                if pending.is_empty() {
                    return Ok(());
                }
                let mut guard = self
                    .inner
                    .writable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                let outcome = guard.try_io(|inner| {
                    while let Some(front) = pending.front() {
                        if offset >= front.len() {
                            pending.pop_front();
                            offset = 0;
                            continue;
                        }
                        // SAFETY: 描述符有效，切片来自存活中的 Bytes。
                        let n = unsafe {
                            libc::write(
                                inner.as_raw_fd(),
                                front[offset..].as_ptr().cast::<libc::c_void>(),
                                front.len() - offset,
                            )
                        };
                        if n < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if n == 0 {
                            return Err(io::Error::new(io::ErrorKind::WriteZero, "写入返回 0"));
                        }
                        offset += n as usize;
                        if offset >= front.len() {
                            pending.pop_front();
                            offset = 0;
                        }
                    }
                    Ok(())
                });
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(err)) => return Err(DataPlaneError::Tun(err.to_string())),
                    Err(_would_block) => continue,
                }
            }
        })
    }
}

fn set_nonblocking(fd: &OwnedFd) -> Result<(), DataPlaneError> {
    let raw = fd.as_raw_fd();
    // SAFETY: fd 有效且由本函数独占；fcntl 只读写该描述符的文件状态标志。
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(DataPlaneError::Tun(format!(
            "fcntl(F_GETFL) 失败: {}",
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(DataPlaneError::Tun(format!(
            "fcntl(F_SETFL, O_NONBLOCK) 失败: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}
