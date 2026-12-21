//! Phase 4：Linux `UDP_SEGMENT` (GSO) / `UDP_GRO` 内核卸载原型（默认关闭，需显式启用）。
//!
//! - 环境变量开关：`MH_UDP_GSO=1`、`MH_UDP_GRO=1`（默认均为关闭，避免在未达
//!   Go/No-Go 门槛的低速 WAN / relay 路径上引入回归）。
//! - 自动探测内核能力；不支持时无感回退至 `sendmmsg` / `recvmmsg`。
//! - 严守单已绑定端口 NAT 映射连续性，不启用破坏映射的 `SO_REUSEPORT` 分片。

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::io;
    use std::os::fd::RawFd;
    use std::sync::OnceLock;

    use mobihop_proto::MAX_FRAME;

    /// Linux `SOL_UDP` socket option constants (stable UAPI).
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;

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
