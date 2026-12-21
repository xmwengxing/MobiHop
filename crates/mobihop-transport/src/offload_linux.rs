//! Phase 4：Linux `UDP_SEGMENT` (GSO) / `UDP_GRO` 内核卸载原型（默认关闭，需显式启用）。
//!
//! - 环境变量开关：`MH_UDP_GSO=1`、`MH_UDP_GRO=1`（默认均为关闭，避免在未达
//!   Go/No-Go 门槛的低速 WAN / relay 路径上引入回归）。
//! - 自动探测内核能力；不支持时无感回退至 `sendmmsg` / `recvmmsg`。
//! - 严守单已绑定端口 NAT 映射连续性，不启用破坏映射的 `SO_REUSEPORT` 分片。

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    use bytes::Bytes;
    use mobihop_proto::MAX_FRAME;

    /// Linux `SOL_UDP` socket option constants (stable UAPI).
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;
    /// 运行期遇到内核不支持/不可恢复错误时锁存关闭 GSO，避免反复失败回退。
    static GSO_DISABLED: AtomicBool = AtomicBool::new(false);
    /// 单次 GSO 聚合最大帧数（对齐 `sendmmsg` 64 槽上限）。
    const MAX_GSO_FRAMES: usize = 64;
    /// 单次 GSO 聚合最大载荷字节数（留足 IPv4/IPv6 + UDP 头空间，避免超过 65507 触发 `EMSGSIZE`）。
    const MAX_GSO_BYTES: usize = 65_000;

    /// 按环境变量判断是否显式启用了 `UDP_SEGMENT` (GSO)。
    pub fn gso_requested() -> bool {
        matches!(
            std::env::var("MH_UDP_GSO").ok().as_deref(),
            Some("1" | "true" | "yes")
        )
    }

    /// 按环境变量判断是否显式启用了 `UDP_GRO`。
    pub fn gro_requested() -> bool {
        matches!(
            std::env::var("MH_UDP_GRO").ok().as_deref(),
            Some("1" | "true" | "yes")
        )
    }

    /// 探测当前内核是否支持 `UDP_SEGMENT` / `UDP_GRO`。
    pub fn probe_capabilities() -> (bool, bool) {
        static CAPS: OnceLock<(bool, bool)> = OnceLock::new();
        *CAPS.get_or_init(|| {
            let Ok(sock) = std::net::UdpSocket::bind("127.0.0.1:0") else {
                return (false, false);
            };
            use std::os::fd::AsRawFd;
            let fd = sock.as_raw_fd();
            let gso = try_enable_udp_gro_check(fd, UDP_SEGMENT, 0);
            let gro = try_enable_udp_gro_check(fd, UDP_GRO, 1);
            (gso, gro)
        })
    }

    fn try_enable_udp_gro_check(fd: RawFd, opt: libc::c_int, val: libc::c_int) -> bool {
        // SAFETY：fd 为本函数创建的有效 UDP socket，val 为栈上 c_int。
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_UDP,
                opt,
                &val as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        }
    }

    /// 尝试在指定 socket 上启用 `UDP_GRO`；仅在显式开启且内核支持时生效。
    pub fn enable_gro_if_requested(fd: RawFd) -> bool {
        if !gro_requested() {
            return false;
        }
        try_enable_udp_gro_check(fd, UDP_GRO, 1)
    }

    /// 校验一组待发帧是否满足 `UDP_SEGMENT` (GSO) 聚合条件：
    /// - 至少 2 帧；
    /// - 除最后一帧外，前面所有帧长度完全相等且 `<= min(pmtu_cap, MAX_FRAME + 32)`；
    /// - 最后一帧长度 `1..=seg_size`。
    ///
    /// 返回合法的 `segment_size`；不满足则返回 `None`（调用方回退 `sendmmsg`）。
    pub fn validate_gso_batch(lens: &[usize], pmtu_cap: usize) -> Option<u16> {
        if lens.len() < 2 {
            return None;
        }
        let seg = lens[0];
        let hard_cap = pmtu_cap.min(MAX_FRAME + 32);
        if seg == 0 || seg > hard_cap || seg > u16::MAX as usize {
            return None;
        }
        for &l in &lens[1..lens.len() - 1] {
            if l != seg {
                return None;
            }
        }
        let last = *lens.last()?;
        if last == 0 || last > seg {
            return None;
        }
        Some(seg as u16)
    }

    /// 从 `recvmsg` 的 `cmsg` 缓冲区安全解析 `UDP_GRO` segment size。
    ///
    /// # Safety
    /// 调用方必须保证 `msg` 刚被内核 `recvmsg` 填充且 `msg_control`/`msg_controllen` 有效。
    pub unsafe fn parse_gro_segment_size(msg: &libc::msghdr) -> Option<usize> {
        let mut cmsg = libc::CMSG_FIRSTHDR(msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_UDP && (*cmsg).cmsg_type == UDP_GRO {
                let data_ptr = libc::CMSG_DATA(cmsg) as *const u16;
                let seg = std::ptr::read_unaligned(data_ptr) as usize;
                return (seg > 0).then_some(seg);
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
        None
    }

    /// 使用 `UDP_SEGMENT` 拆分已校验的连续 GSO 缓冲区时的切分 helper（收侧 GRO 同理）。
    pub fn split_gro_payload(buf: &[u8], seg_size: usize) -> io::Result<Vec<&[u8]>> {
        if seg_size == 0 || seg_size > MAX_FRAME + 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid GRO segment size",
            ));
        }
        let mut parts = Vec::with_capacity(buf.len().div_ceil(seg_size));
        for chunk in buf.chunks(seg_size) {
            parts.push(chunk);
        }
        Ok(parts)
    }

    fn fill_sockaddr(storage: &mut libc::sockaddr_storage, dst: SocketAddr) -> libc::socklen_t {
        match dst {
            SocketAddr::V4(a) => {
                // SAFETY：storage 空间 >= sockaddr_in，且按 AF_INET 初始化。
                let sin = unsafe { &mut *(storage as *mut _ as *mut libc::sockaddr_in) };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = a.port().to_be();
                sin.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(a) => {
                // SAFETY：storage 空间 >= sockaddr_in6，且按 AF_INET6 初始化。
                let sin6 = unsafe { &mut *(storage as *mut _ as *mut libc::sockaddr_in6) };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = a.port().to_be();
                sin6.sin6_addr.s6_addr = a.ip().octets();
                sin6.sin6_scope_id = a.scope_id();
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    unsafe fn storage_to_addr(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> Option<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
                let sin = &*(storage as *const _ as *const libc::sockaddr_in);
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
                let sin6 = &*(storage as *const _ as *const libc::sockaddr_in6);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    u32::from_be(sin6.sin6_flowinfo),
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// 尝试以 `UDP_SEGMENT` (GSO) 聚合发送一批同目的帧（兼容 IPv4/IPv6 与双栈 v4-mapped）。
    ///
    /// 返回：
    /// - `None`：未启用 / 已锁存禁用 / 当前批次不满足等长前缀聚合条件，调用方直接走 `sendmmsg`；
    /// - `Some(Ok(count))`：成功发送了 `count` 帧；
    /// - `Some(Err(err))`：仅 `WouldBlock` 留给调用方重试，其余内核不支持错误已锁存禁用并返回。
    pub fn send_gso_once(
        fd: RawFd,
        frames: &[Bytes],
        dst: SocketAddr,
    ) -> Option<io::Result<usize>> {
        if !gso_requested() || GSO_DISABLED.load(Ordering::Relaxed) || frames.len() < 2 {
            return None;
        }
        let n = frames.len().min(MAX_GSO_FRAMES);
        // 尽量取满足等长前缀规则的最大连续前缀（最后一帧可 <= seg_size）。
        let seg = frames[0].len();
        let hard_cap = MAX_FRAME + 32;
        if seg == 0 || seg > hard_cap {
            return None;
        }
        let mut count = 1usize;
        let mut total_len = seg;
        for f in &frames[1..n] {
            let l = f.len();
            if total_len + l > MAX_GSO_BYTES {
                break;
            }
            if l == seg {
                count += 1;
                total_len += l;
            } else if l > 0 && l < seg {
                count += 1;
                total_len += l;
                break;
            } else {
                break;
            }
        }
        if count < 2 {
            return None;
        }
        let mut payload = Vec::with_capacity(total_len);
        for f in &frames[..count] {
            payload.extend_from_slice(f);
        }
        let seg_size = seg as u16;
        // SAFETY：sockaddr_storage、iovec、cmsg 均在当前栈帧内有效。
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let addr_len = fill_sockaddr(&mut storage, dst);
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) as usize };
        let mut cbuf = [0u8; 32];
        debug_assert!(cmsg_space <= cbuf.len());
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut storage as *mut _ as *mut libc::c_void;
        msg.msg_namelen = addr_len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_space as _;
        let ret = unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_UDP;
            (*cmsg).cmsg_type = UDP_SEGMENT;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut u16, seg_size);
            libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT)
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EIO | libc::EINVAL)
            ) {
                if !GSO_DISABLED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(error = %err, "内核/网卡拒绝 UDP_SEGMENT (GSO)，已自动回退 sendmmsg");
                }
                return None;
            }
            return Some(Err(err));
        }
        Some(Ok(count))
    }

    /// 非阻塞 `recvmsg` + `UDP_GRO` 解包：严格校验 `cmsg` 段大小与帧界，兼容 IPv4/IPv6。
    pub fn recv_gro_once(
        fd: RawFd,
        buf: &mut [u8],
        cbuf: &mut [u8],
    ) -> io::Result<Vec<(SocketAddr, Bytes)>> {
        // SAFETY：buf、cbuf、src 在本次系统调用期间有效。
        let mut src: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut src as *mut _ as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cbuf.len() as _;
        let ret = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = ret as usize;
        if n == 0 {
            return Ok(Vec::new());
        }
        let addr = unsafe { storage_to_addr(&src, msg.msg_namelen) };
        let Some(addr) = addr else {
            return Ok(Vec::new());
        };
        let seg = unsafe { parse_gro_segment_size(&msg) };
        if let Some(seg_size) = seg {
            let parts = split_gro_payload(&buf[..n], seg_size)?;
            let mut out = Vec::with_capacity(parts.len());
            for part in parts {
                out.push((addr, Bytes::copy_from_slice(part)));
            }
            return Ok(out);
        }
        Ok(vec![(addr, Bytes::copy_from_slice(&buf[..n]))])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn gso_batch_validation_enforces_equal_prefix_and_pmtu() {
            assert_eq!(validate_gso_batch(&[1200, 1200, 500], 1384), Some(1200));
            assert_eq!(validate_gso_batch(&[1200], 1384), None);
            assert_eq!(validate_gso_batch(&[1200, 1100, 500], 1384), None);
            assert_eq!(validate_gso_batch(&[1200, 1200, 1300], 1384), None);
            assert_eq!(validate_gso_batch(&[1400, 1400], 1280), None);
        }

        #[test]
        fn gro_split_rejects_oversized_or_zero_segment() {
            let buf = vec![0xAA; 2500];
            let parts = split_gro_payload(&buf, 1200).unwrap();
            assert_eq!(parts.len(), 3);
            assert_eq!(parts[0].len(), 1200);
            assert_eq!(parts[2].len(), 100);
            assert!(split_gro_payload(&buf, 0).is_err());
            assert!(split_gro_payload(&buf, MAX_FRAME + 128).is_err());
        }

        #[test]
        fn gso_send_and_gro_recv_roundtrip_when_supported() {
            let (gso_ok, gro_ok) = probe_capabilities();
            if !gso_ok || !gro_ok {
                return;
            }
            use std::os::fd::AsRawFd;
            let rx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind rx");
            rx.set_nonblocking(true).expect("nb rx");
            let dst = rx.local_addr().unwrap();
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind tx");
            tx.set_nonblocking(true).expect("nb tx");
            let _ = try_enable_udp_gro_check(rx.as_raw_fd(), UDP_GRO, 1);

            std::env::set_var("MH_UDP_GSO", "1");
            let frames: Vec<Bytes> = (0..4u8).map(|i| Bytes::from(vec![i + 1; 1200])).collect();
            let sent = send_gso_once(tx.as_raw_fd(), &frames, dst)
                .expect("should attempt GSO")
                .expect("GSO send should succeed");
            assert_eq!(sent, 4);

            std::thread::sleep(std::time::Duration::from_millis(20));
            let mut buf = vec![0u8; 65535];
            let mut cbuf = [0u8; 128];
            let mut received = Vec::new();
            for _ in 0..8 {
                match recv_gro_once(rx.as_raw_fd(), &mut buf, &mut cbuf) {
                    Ok(batch) => received.extend(batch),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("recv_gro_once failed: {e}"),
                }
            }
            assert_eq!(received.len(), 4);
            for (i, (_, frame)) in received.iter().enumerate() {
                assert_eq!(frame.len(), 1200);
                assert!(frame.iter().all(|&b| b == (i as u8) + 1));
            }
            std::env::remove_var("MH_UDP_GSO");
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::*;

#[cfg(not(target_os = "linux"))]
pub fn gso_requested() -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn gro_requested() -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn probe_capabilities() -> (bool, bool) {
    (false, false)
}

#[cfg(not(target_os = "linux"))]
pub fn validate_gso_batch(_lens: &[usize], _pmtu_cap: usize) -> Option<u16> {
    None
}
