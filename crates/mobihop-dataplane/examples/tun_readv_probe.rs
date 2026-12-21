//! P1.10c：**TUN 能不能批量读**（`readv`）——决定 P1.10 §7 第 4 条（TUN 批量 syscall）是否值得做。
//!
//! 背景：P1.9 测得 TUN `read()` 2.179 µs/包、`write()` 1.10–1.21 µs/包，占每包 18–19 µs 的 ~18%。
//! 直觉上「`readv` 一次读多个包」能摊薄它；但 TUN 是**数据报设备**，内核每次只交出一个包。
//! 本探针用真实 TUN fd 验证这一点，而不是靠猜。
//!
//! 用法（需要 root 建 netns 与 TUN）：
//! ```bash
//! ip netns exec p10t <本 example> p10t0
//! ```
//!
//! 判据：`readv(8 iovec)` 的返回值 ≈ 一个包长 ⇒ **不能批量**，
//! 后续该做的是「减少 syscall 次数」的其他方向（例如把 TUN 收包与 UDP 发送合并成一次循环），
//! 而不是继续在 `readv` 上投入。

fn main() {
    #[cfg(not(target_os = "linux"))]
    {
        println!("TUN readv 探针仅 Linux 支持");
    }
    #[cfg(target_os = "linux")]
    {
        imp::run();
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    use tappers::{Interface, Tun};

    /// 完整 IP 包长（20B IPv4 + 8B UDP + 1356B 负载），与生产 MTU 同口径。
    const PKT: usize = 1384;
    /// 一次 readv 提交的 iovec 数。
    const IOV: usize = 8;

    pub fn run() {
        let name = std::env::args().nth(1).unwrap_or_else(|| "p10t0".into());
        let mut tun = Tun::new_named(Interface::new(&name).expect("接口名非法")).expect("打开 TUN");
        tun.set_nonblocking(true).expect("set_nonblocking");

        // 用 UDP 灌包：目的地址落在该 TUN 的路由网段 ⇒ 内核把包交给 TUN ⇒ 读侧可取。
        let local = Ipv4Addr::new(10, 99, 10, 1);
        let sock = UdpSocket::bind((local, 0)).expect("bind 10.99.10.1:0");
        let payload = vec![0u8; PKT - 28];
        let dst = (Ipv4Addr::new(10, 99, 10, 99), 9u16);
        for _ in 0..IOV {
            let _ = sock.send_to(&payload, dst);
        }
        std::thread::sleep(Duration::from_millis(100));

        let fd = tun.as_raw_fd();
        let mut bufs = vec![vec![0u8; 2048]; IOV];
        let mut iovs: Vec<libc::iovec> = bufs
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr() as *mut libc::c_void,
                iov_len: b.len(),
            })
            .collect();

        // SAFETY：iovec 数组与缓冲均在本函数内有效，长度固定。
        let n = unsafe { libc::readv(fd, iovs.as_mut_ptr(), IOV as libc::c_int) };
        if n < 0 {
            println!(
                "readv({IOV} iovec) 失败: {} —— 说明该实现不接受多 iovec",
                std::io::Error::last_os_error()
            );
        } else {
            let bytes = n as usize;
            let pkts = bytes.div_ceil(PKT);
            println!("readv({IOV} iovec) 返回 {bytes} 字节 ≈ {pkts} 个包（单包 {PKT}B）");
            if pkts <= 1 {
                println!(
                    "结论：**TUN 一次 readv 只取回 1 个包** ⇒ readv 不能批量收包，\
                     无法摊薄 TUN read syscall（该方向到此关闭）"
                );
            } else {
                println!("结论：readv 批量有效，可继续按此方向实现");
            }
        }

        // 对照：队列里还剩几个包（单包 read 逐个取，验证灌入确实成功）。
        let mut buf = vec![0u8; 2048];
        let mut rest = 0usize;
        while rest < 64 {
            match tun.recv(&mut buf) {
                Ok(n) if n > 0 => rest += 1,
                _ => break,
            }
        }
        println!("随后单包 read 又取回 {rest} 个包（证明队列里确实有多个包可读）");
    }
}
