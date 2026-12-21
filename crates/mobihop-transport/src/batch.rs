//! P1.10b：Linux 批量收包（`recvmmsg`）。
//!
//! 为什么重做：P1.10 的原型在真机上**忙转 99.8% CPU 且零吞吐**，根因是缺少错误退避：
//! `readable()` 一直 Ready、`recvmmsg` 失败就 `break`，于是空转。另外它手写 `mmsghdr`
//! 布局（ABI 猜错就 `EINVAL`），错误码又是 `debug` 级日志，导致原因一直没被看到。
//!
//! 本轮的三条硬约束（对应 P1.10 报告 §7 的前提）：
//! 1. **用 `libc` 的结构体**，不手写 ABI；
//! 2. **错误必须可回退**：`recv_frames` 只有 `WouldBlock` 才等待，其它错误直接上抛，
//!    调用方降级回单包路径并记一次 `warn`（最差也不坏于现状）；
//! 3. 默认 16（Linux 用 `recvmmsg`，其它平台用非阻塞排空循环）；`MH_UDP_BATCH=1`
//!    退回单包路径；P1.10b/c 实测：直连 +6.5%、relay 三轮均值 −0.8% 属噪声。

use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use tokio::net::UdpSocket;

/// 单个数据报的接收缓冲上限（UDP 最大 65535）。
pub const RECV_BUF: usize = 65535;
/// 批大小硬上界：再大只是多占内存（每槽 64 KiB），收益已饱和。
pub const MAX_BATCH: usize = 64;
/// Linux 默认批大小：b16 在直连上 +6.5%、relay 无回归（三轮均值 −0.8%，噪声内）；
/// b32 再多要 1 MiB 缓冲且 relay 略差，故取 16。
pub const DEFAULT_BATCH: usize = 16;

/// 从 `MH_UDP_BATCH` 读取批大小；1 表示关闭批量（单包 `recv_from`）。
///
/// 默认 **16**，非法值回落到默认；`MH_UDP_BATCH=1` 可关掉。
/// 两个平台实现方式不同、批大小口径一致：
/// - Linux：`recvmmsg` 一次系统调用收一批（P1.10b/c 实测：直连 +6.5%、relay 噪声内）；
/// - 其它平台：首次阻塞 `recv_from` 后做非阻塞 `try_recv_from` 排空循环
///   （K3 扫描 1/8/16/32：16 在 4 个指标里 3 个最好，与 Linux 默认一致）。
pub fn batch_size() -> usize {
    let from_env = std::env::var("MH_UDP_BATCH")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_BATCH));
    from_env.unwrap_or(DEFAULT_BATCH)
}

/// 批量接收器：预分配 `n` 个 64 KiB 缓冲与对应的 `iovec` / `mmsghdr` / `sockaddr_storage`。
///
/// 全程**零每包分配**（帧内容仍要拷进 `Bytes`，与单包路径一致）。
#[cfg(target_os = "linux")]
pub struct BatchRecv {
    n: usize,
    bufs: Vec<Vec<u8>>,
    iovs: Vec<libc::iovec>,
    hdrs: Vec<libc::mmsghdr>,
    names: Vec<libc::sockaddr_storage>,
    /// 单包路径复用的缓冲（避免每帧分配 64 KiB）。
    single: Vec<u8>,
    /// 是否已在该 socket 上成功启用 `UDP_GRO`（默认 `false`，受 `MH_UDP_GRO=1` 控制）。
    gro_enabled: bool,
    /// `UDP_GRO` 控制消息缓冲区。
    gro_cbuf: [u8; 128],
}

// SAFETY：`iovec` / `mmsghdr` 里的裸指针都指向 `self` 自有的缓冲，随 `self` 一起
// 移动与释放；`BatchRecv` 不共享内部状态（调用方只能通过 `&mut` 使用），
// 因此跨线程移动（tokio 任务搬迁）是安全的。不加这个，整个 demux future 就不是 Send。
#[cfg(target_os = "linux")]
unsafe impl Send for BatchRecv {}

#[cfg(target_os = "linux")]
impl BatchRecv {
    /// 创建批量接收器（`n` 会被钳到 `1..=MAX_BATCH`）。
    pub fn new(n: usize) -> Self {
        let n = n.clamp(1, MAX_BATCH);
        // SAFETY：`mmsghdr` / `sockaddr_storage` 都是 POD，全零是合法初值
        // （随后每次调用前都会重填所有用到的字段）。
        let hdrs = vec![unsafe { std::mem::zeroed::<libc::mmsghdr>() }; n];
        let names = vec![unsafe { std::mem::zeroed::<libc::sockaddr_storage>() }; n];
        let iovs = vec![
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            };
            n
        ];
        Self {
            n,
            bufs: vec![vec![0u8; RECV_BUF]; n],
            iovs,
            hdrs,
            names,
            single: vec![0u8; RECV_BUF],
            gro_enabled: false,
            gro_cbuf: [0u8; 128],
        }
    }

    /// 一次 `recvmmsg` 能收的最大帧数。
    pub fn capacity(&self) -> usize {
        self.n
    }

    /// 若显式设置了 `MH_UDP_GRO=1`，尝试在指定 socket 上启用 `UDP_GRO`。
    pub fn enable_gro(&mut self, fd: std::os::fd::RawFd) -> bool {
        self.gro_enabled = crate::offload_linux::enable_gro_if_requested(fd);
        self.gro_enabled
    }

    /// 当前是否处于 `UDP_GRO` 接收模式。
    pub fn is_gro_enabled(&self) -> bool {
        self.gro_enabled
    }

    /// 执行一次 `recvmmsg`（非阻塞）。
    ///
    /// 返回收到的帧（可能为空）；`EAGAIN` 以 `WouldBlock` 上抛，由调用方的
    /// `try_io` 语义清除 readiness —— **绝不在这里吞掉错误空转**。
    pub fn recv(&mut self, fd: std::os::fd::RawFd) -> io::Result<Vec<(SocketAddr, Bytes)>> {
        let name_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for i in 0..self.n {
            self.iovs[i].iov_base = self.bufs[i].as_mut_ptr() as *mut libc::c_void;
            self.iovs[i].iov_len = RECV_BUF;
            let hdr = &mut self.hdrs[i];
            hdr.msg_hdr.msg_name = &mut self.names[i] as *mut _ as *mut libc::c_void;
            hdr.msg_hdr.msg_namelen = name_len;
            hdr.msg_hdr.msg_iov = &mut self.iovs[i];
            hdr.msg_hdr.msg_iovlen = 1;
            hdr.msg_hdr.msg_control = std::ptr::null_mut();
            hdr.msg_hdr.msg_controllen = 0;
            hdr.msg_hdr.msg_flags = 0;
            hdr.msg_len = 0;
        }
        // SAFETY：hdr 数组、iov 与缓冲都在 self 内且长度固定；内核只做写入。
        let ret = unsafe {
            libc::recvmmsg(
                fd,
                self.hdrs.as_mut_ptr(),
                self.n as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::with_capacity(ret as usize);
        for i in 0..ret as usize {
            let len = self.hdrs[i].msg_len as usize;
            let namelen = self.hdrs[i].msg_hdr.msg_namelen;
            // SAFETY：内核已填好 names[i]（AF_INET/AF_INET6）。
            let addr = unsafe { sockaddr_to_socket_addr(&self.names[i], namelen) };
            let Some(addr) = addr else {
                continue;
            };
            out.push((addr, Bytes::copy_from_slice(&self.bufs[i][..len])));
        }
        Ok(out)
    }
}

/// `sockaddr_storage` → `SocketAddr`（仅 AF_INET / AF_INET6）。
///
/// # Safety
/// `storage` 必须由内核按 `len` 填充过。
#[cfg(target_os = "linux")]
unsafe fn sockaddr_to_socket_addr(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    match storage.ss_family as libc::c_int {
        libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY：family 已确认，且长度足够容纳 sockaddr_in。
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sin.sin_port),
            )))
        }
        libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY：同上。
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                u32::from_be(sin6.sin6_flowinfo),
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// 非 Linux：只有单包路径，`BatchRecv` 仅承载复用缓冲。
#[cfg(not(target_os = "linux"))]
pub struct BatchRecv {
    single: Vec<u8>,
    /// 一次唤醒最多处理多少包（排空循环上限）。
    n: usize,
}

#[cfg(not(target_os = "linux"))]
impl BatchRecv {
    /// 创建接收器。`n` 决定排空循环的上限（1 = 完全退回旧的单包行为）。
    pub fn new(n: usize) -> Self {
        Self {
            single: vec![0u8; RECV_BUF],
            n: n.clamp(1, MAX_BATCH),
        }
    }

    /// 排空循环上限（`1` = 单包，与旧行为一致）。
    pub fn capacity(&self) -> usize {
        self.n
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::BatchRecv;
    use std::io::ErrorKind;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    /// P1.10b 核心契约：一次 `recvmmsg` 能收满 N 帧，源地址/长度/内容都对；
    /// 队列空时必须返回 `WouldBlock`（不能返回 Ok(0) 让调用方忙转）。
    ///
    /// 这也是 P1.10 缺失的那一步：先隔离验证 ABI，再接进 demux。
    #[test]
    fn recvmmsg_receives_batch_and_reports_would_block() {
        const N: usize = 8;
        let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
        rx.set_nonblocking(true).expect("nonblocking");
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        let tx_addr = tx.local_addr().expect("tx addr");
        let dst = rx.local_addr().expect("rx addr");

        for i in 0..N {
            tx.send_to(&vec![i as u8; 100 + i], dst).expect("send");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));

        let mut batch = BatchRecv::new(N);
        let frames = batch.recv(rx.as_raw_fd()).expect("recvmmsg 应成功");
        assert_eq!(frames.len(), N, "一次应收满 {N} 帧");
        for (i, (addr, f)) in frames.iter().enumerate() {
            assert_eq!(*addr, tx_addr, "源地址必须真实");
            assert_eq!(f.len(), 100 + i, "长度必须逐帧对应");
            assert!(f.iter().all(|b| *b == i as u8), "载荷不得串帧");
        }

        match batch.recv(rx.as_raw_fd()) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            other => panic!("空队列必须返回 WouldBlock（否则会忙转），实际 {other:?}"),
        }
    }
}

/// 收一批帧：Linux 且 `capacity() > 1` 走 `recvmmsg`，否则单包 `recv_from`。
///
/// `WouldBlock` 由 tokio 的 `try_io` 清除 readiness 后重试，**不会忙转**；
/// 其它错误直接上抛，由调用方降级（见 [`crate::hub`]）。
pub async fn recv_frames(
    sock: &UdpSocket,
    batch: &mut BatchRecv,
) -> io::Result<Vec<(SocketAddr, Bytes)>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        if batch.gro_enabled {
            loop {
                match sock.try_io(tokio::io::Interest::READABLE, || {
                    crate::offload_linux::recv_gro_once(
                        sock.as_raw_fd(),
                        &mut batch.single,
                        &mut batch.gro_cbuf,
                    )
                }) {
                    Ok(frames) if !frames.is_empty() => return Ok(frames),
                    Ok(_) => return Ok(Vec::new()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        sock.readable().await?;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "UDP_GRO 收包异常，自动回退 recvmmsg");
                        batch.gro_enabled = false;
                        break;
                    }
                }
            }
        }
        if batch.capacity() > 1 {
            loop {
                match sock.try_io(tokio::io::Interest::READABLE, || {
                    batch.recv(sock.as_raw_fd())
                }) {
                    Ok(frames) if !frames.is_empty() => return Ok(frames),
                    // 理论上 recvmmsg 至少返回 1 或错误；防御性返回空批。
                    Ok(_) => return Ok(Vec::new()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // try_io 已清除 readiness：等下一次可读，绝不忙轮询。
                        sock.readable().await?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let (n, addr) = sock.recv_from(&mut batch.single).await?;
        // Linux 分支是函数体的尾表达式：这里**不要**写 `return`（clippy::needless_return，
        // CI 的 ubuntu job 会因此变红；Windows 编译不到这段 cfg，本地门禁看不出来）。
        Ok(vec![(addr, Bytes::copy_from_slice(&batch.single[..n]))])
    }
    #[cfg(not(target_os = "linux"))]
    {
        // 首次读**阻塞等待**可读（保留 tokio 的唤醒语义），之后只做非阻塞排空：
        // 一次就绪唤醒尽量把已排队的包都取走，减少每包一次的 reactor 往返。
        let cap = batch.capacity();
        let (len, addr) = sock.recv_from(&mut batch.single).await?;
        let mut out = Vec::with_capacity(cap.min(16));
        out.push((addr, Bytes::copy_from_slice(&batch.single[..len])));
        while out.len() < cap {
            match sock.try_recv_from(&mut batch.single) {
                Ok((len, addr)) => out.push((addr, Bytes::copy_from_slice(&batch.single[..len]))),
                // 排空了（或瞬时错误）：本轮结束，下一次由 `recv_from` 重新等可读。
                Err(_) => break,
            }
        }
        Ok(out)
    }
}
