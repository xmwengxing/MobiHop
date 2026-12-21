//! P1.9：**真实 TUN fd** 的单包 syscall 成本（Linux 单线程最小装置）。
//!
//! 目的：把「真实节点 ≈18–19 µs/包」拆出「TUN `read()`/`write()` 每包成本」这一块。
//! 不启动整个节点、不加密、不路由 —— 只有 `Tun::send` / `Tun::recv` 两个 syscall。
//!
//! 前置（需要 root，示例脚本见报告 §7）：
//! ```bash
//! ip netns add p9-tun
//! ip netns exec p9-tun sysctl -q -w net.ipv4.ip_forward=1
//! ip netns exec p9-tun ip tuntap add p9t0 mode tun
//! ip netns exec p9-tun ip addr add 10.99.0.1 peer 10.99.0.2 dev p9t0
//! ip netns exec p9-tun ip link set p9t0 up
//! ip netns exec p9-tun <本 example> p9t0 2000
//! ```
//!
//! 三个阶段：
//! 1. **write-only**（目的地址 = 本机 TUN IP ⇒ 内核本地交付，不产生回读）：
//!    纯 `write()` syscall 成本。
//! 2. **write→read**（目的地址 = peer `10.99.0.2` ⇒ 内核转发回本 TUN，可读）：
//!    分别给出 `write` 与 `read` 的单包成本（read 用非阻塞批量，避免挂死）。
//! 3. **UDP 回环对照**：同一进程内 `send_to` / `recv_from` 每包成本（软件栈基线）。

#[cfg(target_os = "linux")]
mod imp {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::{Duration, Instant};

    use tappers::{Interface, Tun};

    /// 完整 IP 包（20B IPv4 + 8B UDP + 负载），与生产 MTU 同口径。
    const PAYLOAD: usize = 1356;

    fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let udp_len = 8 + PAYLOAD;
        let total = 20 + udp_len;
        let mut p = Vec::with_capacity(total);
        p.push(0x45);
        p.push(0x00);
        p.extend_from_slice(&(total as u16).to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.push(64);
        p.push(17);
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&1234u16.to_be_bytes());
        p.extend_from_slice(&5678u16.to_be_bytes());
        p.extend_from_slice(&(udp_len as u16).to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&vec![0x5Au8; PAYLOAD]);
        p
    }

    fn batch_write(tun: &Tun, pkt: &[u8], iters: usize) -> f64 {
        // 预热
        for _ in 0..16 {
            let _ = tun.send(pkt);
        }
        let start = Instant::now();
        let mut ok = 0usize;
        for _ in 0..iters {
            if tun.send(pkt).is_ok() {
                ok += 1;
            }
        }
        let ns = start.elapsed().as_nanos() as f64;
        if ok == 0 {
            return f64::NAN;
        }
        ns / ok as f64 / 1000.0
    }

    pub fn run(name: &str, iters: usize) {
        let mut tun = Tun::new_named(Interface::new(name).expect("接口名非法")).expect("打开 TUN");
        tun.set_nonblocking(true).expect("set_nonblocking");
        println!("TUN 设备: {name}  mtu={:?}", tun.mtu().ok());

        let local = Ipv4Addr::new(10, 99, 0, 1);
        let peer = Ipv4Addr::new(10, 99, 0, 2);
        let mut buf = vec![0u8; 2048];

        // ---- UDP 灌入 → 内核路由到 TUN → 读（干净测 read syscall；不需要 ip_forward/转发）----
        // A 由 shell 配好 `10.99.10.1/24`（自动生成 10.99.10.0/24 路由）；UDP 发到 10.99.10.99
        // 会被内核路由到该 TUN ⇒ 出现在读侧。先预填队列，再计时批量 read ⇒ 队列非空 = 纯 syscall。
        if std::env::var("P9_READ_SRC").is_ok() {
            let src_ip = Ipv4Addr::new(10, 99, 10, 1);
            let dst = (Ipv4Addr::new(10, 99, 10, 99), 9u16);
            let sock = UdpSocket::bind((src_ip, 0)).expect("bind 10.99.10.1:0");
            let payload = vec![0u8; PAYLOAD];
            let prefill = 400usize.min(iters);
            let mut sent = 0usize;
            for _ in 0..prefill {
                if sock.send_to(&payload, dst).is_ok() {
                    sent += 1;
                }
            }
            std::thread::sleep(Duration::from_millis(2));
            let start = Instant::now();
            let mut got = 0usize;
            let mut blocked = 0usize;
            while got < sent {
                match tun.recv(&mut buf) {
                    Ok(_) => got += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        blocked += 1;
                        if blocked > 5000 {
                            break;
                        }
                        std::thread::yield_now();
                    }
                    Err(_) => break,
                }
            }
            if got > 0 {
                println!(
                    "TUN read（UDP 灌入→内核→TUN，预填 {sent} 包）: {:.3} µs/包  （{got} 包，空转 {blocked} 次）",
                    start.elapsed().as_nanos() as f64 / got as f64 / 1000.0
                );
            } else {
                println!("TUN read 未打通（UDP 发送未流入该 TUN）");
            }
            return;
        }

        // ---- 只读模式：外部已用 `ping -f` 灌入（内核经路由把包发到 TUN）----
        if std::env::var("P9_READ_ONLY").is_ok() {
            let mut n = 0usize;
            let start = Instant::now();
            while n < iters && start.elapsed() < Duration::from_secs(10) {
                match tun.recv(&mut buf) {
                    Ok(_) => n += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::yield_now();
                    }
                    Err(_) => break,
                }
            }
            if n > 0 {
                println!(
                    "TUN read（外部 ping -f 灌入）   : {:.3} µs/包  （{n} 次成功）",
                    start.elapsed().as_nanos() as f64 / n as f64 / 1000.0
                );
            } else {
                println!("TUN read：10 s 内未收到任何包（检查路由/ping）");
            }
            return;
        }

        // ---- 阶段 1：write-only（本地交付，无回读）----
        let pkt_local = ipv4_udp(peer, local);
        let w_local = batch_write(&tun, &pkt_local, iters);
        println!("阶段1 TUN write（本地交付）      : {w_local:.3} µs/包  （{iters} 次）");

        // ---- 阶段 2：write → 内核转发 → read ----
        let pkt_fwd = ipv4_udp(local, peer);
        let batch = 64usize;
        let rounds = iters / batch;
        let mut write_ns = 0u128;
        let mut read_ns = 0u128;
        let mut reads = 0usize;
        let mut would_block = 0usize;
        for _ in 0..rounds {
            let t0 = Instant::now();
            for _ in 0..batch {
                let _ = tun.send(&pkt_fwd);
            }
            write_ns += t0.elapsed().as_nanos();

            let t1 = Instant::now();
            let deadline = Instant::now() + Duration::from_millis(200);
            let mut got = 0usize;
            while got < batch && Instant::now() < deadline {
                match tun.recv(&mut buf) {
                    Ok(_) => {
                        got += 1;
                        reads += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        would_block += 1;
                        std::thread::yield_now();
                    }
                    Err(_) => break,
                }
            }
            read_ns += t1.elapsed().as_nanos();
            if got < batch {
                // 内核没有把包转发回来（ip_forward=0 或路由未就绪）⇒ 读路径不可测。
                break;
            }
        }
        if reads > 0 {
            println!(
                "阶段2 TUN write（转发到 peer）   : {:.3} µs/包  （{} 次）",
                write_ns as f64 / (rounds * batch) as f64 / 1000.0,
                rounds * batch
            );
            println!(
                "阶段2 TUN read（转发回本机）     : {:.3} µs/包  （{reads} 次成功，WouldBlock {would_block} 次）",
                read_ns as f64 / reads as f64 / 1000.0
            );
            println!(
                "阶段2 write+read 合计（同包往返）: {:.3} µs/包",
                (write_ns + read_ns) as f64 / reads as f64 / 1000.0
            );
        } else {
            println!(
                "阶段2 TUN read **未打通**（内核未转发回本 TUN；检查 ip_forward=1 / peer 地址）"
            );
        }

        // ---- 阶段 3：UDP 回环对照（软件栈 syscall 基线）----
        let recv_sock = UdpSocket::bind("127.0.0.1:0").expect("bind recv");
        let dst = recv_sock.local_addr().expect("addr");
        recv_sock
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok();
        let send_sock = UdpSocket::bind("127.0.0.1:0").expect("bind send");
        let frame = vec![0u8; 1416];
        for _ in 0..16 {
            let _ = send_sock.send_to(&frame, dst);
            let _ = recv_sock.recv_from(&mut buf);
        }
        let start = Instant::now();
        for _ in 0..iters {
            let _ = send_sock.send_to(&frame, dst);
        }
        let send_ns = start.elapsed().as_nanos() as f64 / iters as f64;
        let start = Instant::now();
        let mut got = 0usize;
        for _ in 0..iters {
            if recv_sock.recv_from(&mut buf).is_ok() {
                got += 1;
            }
        }
        let recv_ns = start.elapsed().as_nanos() as f64 / got.max(1) as f64;
        println!(
            "阶段3 UDP send_to(1416B) 对照    : {:.3} µs/包",
            send_ns / 1000.0
        );
        println!(
            "阶段3 UDP recv_from(1416B) 对照  : {:.3} µs/包（{got} 次）",
            recv_ns / 1000.0
        );
    }
}

#[cfg(target_os = "linux")]
fn main() {
    let name = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "p9t0".to_string());
    let iters: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    imp::run(&name, iters);
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("TUN fd 成本测量仅 Linux 可做（Windows 未测）");
}
