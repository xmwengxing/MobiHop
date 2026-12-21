//! P1.10b 隔离验证：`recvmmsg` 在真机上到底返回什么（P1.10 没拿到的那个错误码）。
//!
//! ```bash
//! cargo run --release -p mobihop-transport --example recvmmsg_probe -- 16
//! ```
//!
//! 输出：容量、一次收到几帧、前几帧的源地址与长度、以及**空队列时的返回值**。
//! 最后一项是「不忙转」的关键契约：内核队列空时必须返回 `WouldBlock`，
//! 否则调用方会在 `readable()` 恒 Ready 的情况下空转一整个核（P1.10 的现场）。

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);

    #[cfg(not(target_os = "linux"))]
    {
        println!("recvmmsg 是 Linux 专有调用，当前平台跳过（n={n}）");
    }
    #[cfg(target_os = "linux")]
    {
        run(n);
    }
}

#[cfg(target_os = "linux")]
fn run(n: usize) {
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    use mobihop_transport::batch::BatchRecv;

    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_nonblocking(true).expect("nonblocking");
    let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
    let dst = rx.local_addr().expect("addr");

    for i in 0..n {
        tx.send_to(&vec![b'x'; 200 + i], dst).expect("send");
    }
    std::thread::sleep(std::time::Duration::from_millis(50));

    let mut batch = BatchRecv::new(n);
    println!("capacity={}", batch.capacity());
    match batch.recv(rx.as_raw_fd()) {
        Ok(frames) => {
            println!("recvmmsg ok: {} 帧", frames.len());
            for (addr, f) in frames.iter().take(3) {
                println!("  ← {addr} len={}", f.len());
            }
            if frames.len() != n {
                println!("!! 期望一次收到 {n} 帧，实际 {}", frames.len());
                std::process::exit(1);
            }
        }
        Err(e) => {
            println!(
                "recvmmsg 失败: {e} (kind={:?}, raw={:?})",
                e.kind(),
                e.raw_os_error()
            );
            std::process::exit(1);
        }
    }

    match batch.recv(rx.as_raw_fd()) {
        Ok(f) => {
            println!("空队列返回 Ok({}) —— 不符合预期（会导致忙转）", f.len());
            std::process::exit(1);
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => println!("空队列返回 WouldBlock ✓"),
        Err(e) => {
            println!("空队列返回其他错误: {e} (kind={:?})", e.kind());
            std::process::exit(1);
        }
    }
}
