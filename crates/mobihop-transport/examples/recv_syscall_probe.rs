//! P1.10b：量化「每包 syscall 次数」——同一二进制，只切 `MH_UDP_BATCH`。
//!
//! ```bash
//! MH_UDP_BATCH=1  cargo run --release -p mobihop-transport --example recv_syscall_probe -- 20000
//! MH_UDP_BATCH=16 cargo run --release -p mobihop-transport --example recv_syscall_probe -- 20000
//! ```
//!
//! 输出 `frames / calls = 每次调用平均收到几帧`：批量开得对，这个数应明显 > 1；
//! 若恒为 1，说明内核队列里根本没有积压（批处理收益有限），而不是调用失败。

fn main() {
    let frames: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let batch_n = mobihop_transport::batch::batch_size();
    println!("MH_UDP_BATCH={batch_n} frames={frames}");

    #[cfg(not(target_os = "linux"))]
    {
        println!("recvmmsg 仅 Linux 支持，跳过");
    }
    #[cfg(target_os = "linux")]
    {
        run(frames, batch_n);
    }
}

#[cfg(target_os = "linux")]
fn run(frames: usize, batch_n: usize) {
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use mobihop_transport::batch::BatchRecv;

    const PAYLOAD: usize = 1384; // MTU 1384（与隧道一致）

    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_nonblocking(true).expect("nonblocking");
    let dst = rx.local_addr().expect("addr");

    let done = Arc::new(AtomicBool::new(false));
    let tx_done = done.clone();
    let sender = std::thread::spawn(move || {
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        let payload = vec![0x5Au8; PAYLOAD];
        for _ in 0..frames {
            let _ = tx.send_to(&payload, dst);
        }
        tx_done.store(true, Ordering::Relaxed);
    });

    let mut batch = BatchRecv::new(batch_n);
    let mut got = 0usize;
    let mut calls = 0usize;
    let mut idle_since: Option<std::time::Instant> = None;
    let start = std::time::Instant::now();

    loop {
        calls += 1;
        match batch.recv(rx.as_raw_fd()) {
            Ok(v) if !v.is_empty() => {
                got += v.len();
                idle_since = None;
                if got >= frames {
                    break;
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // 队列空：吃满一个调度时片再试（等价于 demux 的 readiness 等待）。
                let idle = *idle_since.get_or_insert_with(std::time::Instant::now);
                if done.load(Ordering::Relaxed) && idle.elapsed().as_millis() > 500 {
                    break;
                }
                if start.elapsed().as_secs() > 30 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
            Err(e) => {
                println!("recv 失败: {e} (kind={:?})", e.kind());
                break;
            }
        }
        if start.elapsed().as_secs() > 30 {
            break;
        }
    }
    let _ = sender.join();

    let ratio = got as f64 / calls.max(1) as f64;
    println!(
        "frames={got}/{frames} calls={calls} frames_per_call={ratio:.2} elapsed_ms={}",
        start.elapsed().as_millis()
    );
    if got < frames {
        println!(
            "!! 丢帧 {}（回环 + 内核缓冲上限所致，比较两档时看 frames_per_call）",
            frames - got
        );
    }
}
