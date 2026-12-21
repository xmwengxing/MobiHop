//! macOS utun 设备（`AF_SYSTEM` / `PF_SYSTEM` 套接字）。
//!
//! macOS 的 TUN 不是 `/dev/net/tun` 字符设备，而是一个**套接字**：
//! `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` + `connect()` 到
//! `struct sockaddr_ctl`（`sc_id` 由 `UTUN_CONTROL_NAME` 解析），之后对该 fd 做
//! `read`/`write` 就是收发 IP 包。
//!
//! **与 Android 的关键共性**：两者都是「fd 由我们建立后交给 `FdTun` 接管」，
//! 而不是像 Windows/Linux 那样经 tappers 创建命名接口 ⇒ 复用
//! [`crate::fdtun::FdTun`] 的非阻塞 + `AsyncFd` 读写路径，不引入第二套 I/O 实现。
//!
//! **utun 的包格式**：读到的每个包**前 4 字节是协议族**（`AF_INET = 2` /
//! `AF_INET6 = 30`，**网络字节序 / 大端**，`htonl(AF_INET)` = `[0, 0, 0, 2]`），之后才是 IP 头。写出时同样要加这 4 字节前缀。
//! 本模块在 `FdTun` 之上做一层**透明的加/去前缀**，使上层看到的仍是「纯 IP 包」，
//! 与 Windows/Linux 完全一致。
//!
//! 权限：创建 utun 需要 root（`sudo`）。设备名由内核分配（`utun0` / `utun1` …），
//! **不能指定** —— 因此配置里的 `interface_name` 在 macOS 上只是「期望前缀」，
//! 真实名字要在创建后读回（见 [`UtunDevice::name`]）。

use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

use bytes::{BufMut, Bytes, BytesMut};
use mobihop_transport::BoxFuture;

use crate::error::DataPlaneError;
use crate::fdtun::FdTun;
use crate::tun::TunDevice;

/// utun 设备名的内核前缀（`utunN`）。
pub const UTUN_NAME_PREFIX: &str = "utun";
/// utun 接口名缓冲区长度（`UTUN_OPT_IFNAME` 读回的 `IFNAMSIZ` 上限）。
const UTUN_NAME_LEN: usize = 16;

// ---- macOS 常量（`sys/socket.h` / `sys/sys_domain.h` / `net/if_utun.h`） ----
/// `PF_SYSTEM`（`AF_SYSTEM` 同值）。
const PF_SYSTEM: libc::c_int = 32;
/// `SYSPROTO_CONTROL`。
const SYSPROTO_CONTROL: libc::c_int = 2;
/// `UTUN_CONTROL_NAME` = `"com.apple.net.utun_control"`。
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
/// `AF_INET`（utun 4 字节协议族头为**网络字节序 / 大端**，`htonl(AF_INET)`）。
const AF_INET: u32 = 2;
/// `AF_INET6`。
const AF_INET6: u32 = 30;
/// utun 协议族前缀长度。
const FAMILY_PREFIX_LEN: usize = 4;
/// `CTLIOCGINFO` = `_IOWR('N', 3, struct ctl_info)`（macOS 64 位）。
const CTLIOCGINFO: libc::c_ulong = 0xC064_4E03;
/// `UTUN_OPT_IFNAME`。
const UTUN_OPT_IFNAME: libc::c_int = 2;

/// `struct ctl_info`（`<sys/kern_control.h>`）。
#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

/// `struct sockaddr_ctl`（`<sys/kern_control.h>`）。
///
/// 布局**必须与内核逐字节一致**（macOS 26 实测 `sizeof = 32`）：`sc_reserved` 是
/// `u32[5]`（20 字节），不是 16 字节的字节数组 —— 早期把它写成 `[u8; 16]` 会让整个
/// 结构体只有 28 字节，内核在 `connect()` 时直接返回 `EINVAL`。
#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// 内核 `struct sockaddr_ctl` 的权威尺寸（macOS 实测 32）。
const SOCKADDR_CTL_LEN: usize = 32;

/// 一个 macOS utun 设备。
pub struct UtunDevice {
    /// 内核分配的真实接口名（`utunN`）。
    name: String,
    inner: FdTun,
}

impl UtunDevice {
    /// 创建并接管一个 utun 设备（**需要 root**）。
    ///
    /// `unit` 为 `None` 时由内核分配第一个空闲号（推荐）；`Some(n)` 强制 `utunN`
    /// （已被占用时内核返回 `EBUSY`）。
    pub fn create(unit: Option<u32>) -> Result<Self, DataPlaneError> {
        // SAFETY: 标准套接字创建；失败返回 -1 且 errno 已设置，后续分支逐个处理。
        let raw = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if raw < 0 {
            return Err(DataPlaneError::Tun(format!(
                "创建 utun 套接字失败: {}",
                std::io::Error::last_os_error()
            )));
        }
        // 立即纳入 RAII：此后任何 `?` 早退都会 close，不会泄漏 fd。
        // SAFETY: `raw` 刚由 socket() 返回且为非负独占描述符。
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };

        let ctl_id = control_id()?;

        let mut addr = SockaddrCtl {
            sc_len: SOCKADDR_CTL_LEN as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: ctl_id,
            // sc_unit = 0 表示「由内核分配第一个空闲 utun」。
            sc_unit: unit.unwrap_or(0),
            sc_reserved: [0; 5],
        };
        // SAFETY: addr 是栈上对齐的 SockaddrCtl，长度与结构体一致；owned 独占该 fd。
        let rc = unsafe {
            libc::connect(
                owned.as_raw_fd(),
                (&mut addr as *mut SockaddrCtl).cast::<libc::sockaddr>(),
                SOCKADDR_CTL_LEN as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(DataPlaneError::Tun(format!(
                "连接 utun 控制套接字失败: {}",
                std::io::Error::last_os_error()
            )));
        }

        let name = read_ifname(&owned)?;
        // SAFETY: `owned` 独占该 fd 且所有权移交给 FdTun（后者负责关闭）。
        let inner = unsafe { FdTun::new(owned.into_raw_fd(), name.clone(), 0) }?;
        Ok(Self { name, inner })
    }

    /// 内核分配的真实接口名（`utunN`）。
    pub fn interface_name(&self) -> &str {
        &self.name
    }
}

/// `ioctl(CTLIOCGINFO)` 取 utun 控制器的 `ctl_id`。
fn control_id() -> Result<u32, DataPlaneError> {
    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    let copy = UTUN_CONTROL_NAME.len().min(info.ctl_name.len() - 1);
    info.ctl_name[..copy].copy_from_slice(&UTUN_CONTROL_NAME[..copy]);

    // SAFETY: 临时套接字仅用于取 id；失败返回 -1 且 errno 已设置。
    let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(DataPlaneError::Tun(format!(
            "创建控制套接字失败: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: info 指向栈上合法对齐的 CtlInfo；ioctl 只写该结构体。
    let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) };
    // SAFETY: fd 由本函数创建且未被其他代码持有。
    unsafe { libc::close(fd) };
    if rc < 0 {
        return Err(DataPlaneError::Tun(format!(
            "ioctl(CTLIOCGINFO) 失败（utun 控制 socket 不可用）: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(info.ctl_id)
}

/// `getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME)` 读回内核分配的接口名。
fn read_ifname(fd: &OwnedFd) -> Result<String, DataPlaneError> {
    let mut buf = [0u8; UTUN_NAME_LEN];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: buf/len 指向本函数栈上的有效缓冲区；getsockopt 只写入不超过 len 字节。
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(DataPlaneError::Tun(format!(
            "读取 utun 接口名失败: {}",
            std::io::Error::last_os_error()
        )));
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(len as usize);
    Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// 去掉 utun 的 4 字节协议族前缀，返回纯 IP 包。
fn strip_family_prefix(frame: Bytes) -> Result<Bytes, DataPlaneError> {
    if frame.len() < FAMILY_PREFIX_LEN {
        return Err(DataPlaneError::Tun(format!(
            "utun 帧过短（{} 字节），缺少协议族前缀",
            frame.len()
        )));
    }
    Ok(frame.slice(FAMILY_PREFIX_LEN..))
}

/// 按 IP 版本号加回 4 字节协议族前缀（网络字节序 / 大端）。
fn add_family_prefix(packet: Bytes) -> Result<Bytes, DataPlaneError> {
    let family = match packet.first().map(|b| b >> 4) {
        Some(4) => AF_INET,
        Some(6) => AF_INET6,
        other => {
            return Err(DataPlaneError::Tun(format!(
                "无法识别的 IP 版本（首字节 {other:?}），拒绝写入 utun"
            )))
        }
    };
    let mut out = BytesMut::with_capacity(FAMILY_PREFIX_LEN + packet.len());
    // XNU `bsd/net/if_utun.c`（`utun_ctl_send`）对前 4 字节执行 `ntohl()` 解析协议族：
    // 必须用网络字节序（大端 `put_u32`，IPv4 = `[0, 0, 0, 2]`、IPv6 = `[0, 0, 0, 30]`）。
    // 真机 `tcpdump -i utun5 -xx` 实证：写小端 `put_u32_ne` 会被内核
    // 解成 `0x02000000` 并静默丢弃 100% 入站 IP 包（ICMP/TCP/UDP 全部不通）。
    out.put_u32(family);
    out.extend_from_slice(&packet);
    Ok(out.freeze())
}

impl TunDevice for UtunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            let frame = self.inner.recv().await?;
            strip_family_prefix(frame)
        })
    }

    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, DataPlaneError>> {
        Box::pin(async move {
            let frames = self.inner.recv_batch(max).await?;
            let mut out = Vec::with_capacity(frames.len());
            for frame in frames {
                out.push(strip_family_prefix(frame)?);
            }
            Ok(out)
        })
    }

    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            let framed = add_family_prefix(packet)?;
            self.inner.send(framed).await
        })
    }

    fn send_batch(&self, packets: Vec<Bytes>) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            if packets.is_empty() {
                return Ok(());
            }
            let mut framed = Vec::with_capacity(packets.len());
            for packet in packets {
                framed.push(add_family_prefix(packet)?);
            }
            self.inner.send_batch(framed).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回归：早期把 `sc_reserved` 写成 `[u8; 16]`，结构体只有 28 字节，
    /// 内核 `connect()` 直接 `EINVAL`（macOS 26 实测 `sizeof(sockaddr_ctl) = 32`）。
    #[test]
    fn sockaddr_ctl_matches_the_kernel_layout() {
        assert_eq!(std::mem::size_of::<SockaddrCtl>(), SOCKADDR_CTL_LEN);
        assert_eq!(std::mem::size_of::<CtlInfo>(), 100);
    }

    #[test]
    fn strips_the_four_byte_family_prefix() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&AF_INET.to_be_bytes());
        raw.extend_from_slice(&[0x45, 0, 0, 20]);
        let out = strip_family_prefix(Bytes::from(raw)).unwrap();
        assert_eq!(out.as_ref(), &[0x45, 0, 0, 20]);
    }

    #[test]
    fn rejects_frames_shorter_than_the_prefix() {
        assert!(strip_family_prefix(Bytes::from_static(&[0, 1, 2])).is_err());
    }

    #[test]
    fn adds_ipv4_family_prefix_in_network_order() {
        let framed = add_family_prefix(Bytes::from_static(&[0x45, 0, 0, 20])).unwrap();
        assert_eq!(&framed[..4], &[0, 0, 0, 2]);
        assert_eq!(&framed[4..], &[0x45, 0, 0, 20]);
    }

    #[test]
    fn adds_ipv6_family_prefix_in_network_order() {
        let framed = add_family_prefix(Bytes::from_static(&[0x60, 0, 0, 0])).unwrap();
        assert_eq!(&framed[..4], &[0, 0, 0, 30]);
    }

    #[test]
    fn rejects_packets_with_unknown_ip_version() {
        assert!(add_family_prefix(Bytes::from_static(&[0x00])).is_err());
        assert!(add_family_prefix(Bytes::from_static(&[])).is_err());
    }

    #[test]
    fn prefix_roundtrip_is_lossless() {
        let packet = Bytes::from_static(&[0x45, 1, 2, 3, 4, 5]);
        let framed = add_family_prefix(packet.clone()).unwrap();
        assert_eq!(strip_family_prefix(framed).unwrap(), packet);
    }
}
