//! P1.7 隔离测量：**共享 UDP socket / 单 demux 任务** 的吞吐上限，以及
//! `SO_REUSEPORT` 多 socket 分片的可行性与 NAT 打洞兼容性。
//!
//! 只走 `UdpHub` 的 demux（**不进会话、不加密、不路由**），用真实 UDP socket 回环灌包，
//! 因此测到的是「内核收包 + 单 demux 任务」这条共享路径的上限，而不是整条数据面。
//!
//! 子命令：
//! ```bash
//! cargo run --release -p mobihop-transport --example demux_capacity -- hub       [秒数] [发送端数]
//! cargo run --release -p mobihop-transport --example demux_capacity -- reuseport [秒数] [socket 数]
//! cargo run --release -p mobihop-transport --example demux_capacity -- compat
//! ```
//!
//! 判读：
//! - `hub`：给出 **demux 消费 kpps / Gbps**、内核 `Udp.InErrors`（= RcvbufErrors）增量、
//!   `UdpHub::peer_drops()` 增量（channel 满丢帧）、以及发送端 WouldBlock 次数。
//!   在「丢包 = 0」的最高 offered 速率即 demux 的**无丢包上限下界**。
//! - `reuseport`：N 个同端口 socket（各自独立 RCVBUF + 各自 recv 任务）的聚合 kpps，
//!   与 1 个 socket 对照，看内核是否真的并行。
//! - `compat`：**打洞关键问题** —— 出站从 socket i 发出，对端回包是否还回到 socket i？
//!   （同端口组的入站分片由内核按 4 元组哈希决定，与「谁发的」无关。）
//!
//! 纪律：只读测量，无任何生产代码改动；Linux 专属能力（`/proc/net/snmp`、SO_REUSEPORT）
//! 在非 Unix 平台自动降级/跳过，并在输出里注明「未测」。

#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::{PeerLink, UdpHub};
use tokio::net::UdpSocket;
#[cfg(target_os = "linux")]
use tokio::sync::mpsc;

/// 单包负载（与生产 MTU 同口径：完整 IP 包 1384B）。
const PAYLOAD: usize = 1384;

fn now_ns() -> u64 {
    static CLOCK: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    CLOCK.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// 构造一条合法的 `0x04 Data` 线速帧（32B 头 + 载荷），供 demux 解析与分片使用。
fn data_frame(src: u8, seq: u64) -> Bytes {
    let header = Header::new(
        MessageType::Data,
        NodeId([src; 8]),
        NodeId([0xEE; 8]),
        seq,
        PAYLOAD as u16,
    );
    let mut buf = Vec::with_capacity(PAYLOAD + 32);
    encode_frame(&header, &vec![0x5Au8; PAYLOAD], &mut buf).expect("encode frame");
    Bytes::from(buf)
}

/// `/proc/net/snmp` 的 `Udp:` 行按**字段名**取值（避免内核字段顺序变化）。
/// 返回 `(InDatagrams, InErrors)`；非 Unix 或无该文件时返回 `None`（标记未测）。
fn udp_snmp() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("Udp:") {
            continue;
        }
        if names.is_empty() {
            names = it.map(|s| s.to_string()).collect();
            continue;
        }
        let vals: Vec<u64> = it.map(|s| s.parse().unwrap_or(0)).collect();
        let get = |n: &str| -> Option<u64> {
            names
                .iter()
                .position(|x| x == n)
                .and_then(|i| vals.get(i).copied())
        };
        return Some((get("InDatagrams")?, get("InErrors")?));
    }
    None
}

fn sysctl_u64(path: &str) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// 一条发送端：独立 UDP socket，尽力灌包，统计成功/被阻塞次数。
struct Sender {
    sock: UdpSocket,
    ok: Arc<AtomicU64>,
    would_block: Arc<AtomicU64>,
}

impl Sender {
    async fn bind() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");
        Self {
            sock,
            ok: Arc::new(AtomicU64::new(0)),
            would_block: Arc::new(AtomicU64::new(0)),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.sock.local_addr().expect("sender addr")
    }

    /// 灌包 `until` 秒（后台任务）；`try_send_to` 避免被发送缓冲阻塞。
    fn spawn_blast(self: Arc<Self>, dst: SocketAddr, run: Arc<AtomicBool>, tag: u8) {
        tokio::spawn(async move {
            let frame = data_frame(tag, 0);
            let mut seq = 0u64;
            while run.load(Ordering::Relaxed) {
                match self.sock.try_send_to(&frame, dst) {
                    Ok(_) => {
                        self.ok.fetch_add(1, Ordering::Relaxed);
                        seq = seq.wrapping_add(1);
                        // 每 4096 包重编码一次，避免计数器被常量折叠（不影响帧合法性）。
                        if seq.is_multiple_of(4096) {
                            let _ = data_frame(tag, seq);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        self.would_block.fetch_add(1, Ordering::Relaxed);
                        // 发送缓冲已满：**让出真实时间片**而不是 busy-yield（否则多发送端
                        // 会把 tokio 定时器/接收任务饿死，形成活锁，实验永不结束）。
                        tokio::time::sleep(Duration::from_micros(200)).await;
                    }
                    Err(_) => break,
                }
            }
        });
    }
}

/// 消费端计数（每 peer 一个任务，用 `HubLink::recv` 排空，等价 router 的 recv_loop）。
#[derive(Default)]
struct SinkStats {
    frames: AtomicU64,
    bytes: AtomicU64,
    max_gap_ns: AtomicU64,
    /// P1.7：排空间隔样本（纳秒），用于给出停顿分布 P50/P95/P99（而非只有 max）。
    gaps: std::sync::Mutex<Vec<u32>>,
}

impl SinkStats {
    fn record(&self, len: usize, gap_ns: u64) {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(len as u64, Ordering::Relaxed);
        if gap_ns > self.max_gap_ns.load(Ordering::Relaxed) {
            self.max_gap_ns.store(gap_ns, Ordering::Relaxed);
        }
        let mut g = self.gaps.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() < 2_000_000 {
            g.push(gap_ns.min(u64::from(u32::MAX)) as u32);
        }
    }

    fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.frames.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
            self.max_gap_ns.load(Ordering::Relaxed),
        )
    }
}

fn report(title: &str, secs: f64, frames: u64, bytes: u64, extra: &str) {
    let pps = frames as f64 / secs;
    let mbps = bytes as f64 * 8.0 / secs / 1e6;
    println!(
        "{title}: 消费 {frames} 帧 / {secs:.1}s ⇒ {:.1} kpps, {mbps:.0} Mbps{}",
        pps / 1000.0,
        extra
    );
}

/// 样本与最大值均来自 `now_ns`；显示前只在这里转换量纲。
fn gap_ms(ns: u64) -> f64 {
    ns as f64 / 1_000_000.0
}

// ---------------------------------------------------------------------------
// 子命令 hub：单 socket + 单 demux 任务
// ---------------------------------------------------------------------------
async fn run_hub(secs: f64, n_senders: usize) {
    let rmem_max = sysctl_u64("/proc/sys/net/core/rmem_max");
    println!(
        "== hub（单 UDP socket + 单 demux 任务）==\n\
         SO_RCVBUF 环境配置 MH_UDP_RCVBUF={:?}  net.core.rmem_max={:?}",
        std::env::var("MH_UDP_RCVBUF").ok(),
        rmem_max
    );

    let (hub, mut incoming) = UdpHub::bind("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind hub");
    let hub_addr = hub.local_addr().expect("hub addr");

    // 发送端（各自独立 socket ⇒ 各自独立源地址 ⇒ demux 中各为一个 peer）。
    let mut senders = Vec::new();
    for i in 0..n_senders {
        let s = Arc::new(Sender::bind().await);
        let stats = Arc::new(SinkStats::default());
        let link = hub.link_to(s.addr()).await;
        let st = stats.clone();
        tokio::spawn(async move {
            let mut last = now_ns();
            while let Ok(f) = link.recv().await {
                let t = now_ns();
                st.record(f.len(), t.saturating_sub(last));
                last = t;
            }
        });
        senders.push((s, stats, i as u8));
    }
    // incoming 通道必须存活：未知源地址的首帧会尝试入站发现。
    tokio::spawn(async move { while incoming.recv().await.is_some() {} });

    let before = udp_snmp();
    let drops_before = UdpHub::peer_drops();

    let run = Arc::new(AtomicBool::new(true));
    let started = Instant::now();
    for (s, _stats, tag) in &senders {
        s.clone().spawn_blast(hub_addr, run.clone(), *tag);
    }
    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
    run.store(false, Ordering::Relaxed);
    let send_seconds = started.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let after = udp_snmp();
    let drops_after = UdpHub::peer_drops();

    let frames: u64 = senders.iter().map(|(_, st, _)| st.snapshot().0).sum();
    let bytes: u64 = senders.iter().map(|(_, st, _)| st.snapshot().1).sum();
    let max_gap: u64 = senders
        .iter()
        .map(|(_, st, _)| st.snapshot().2)
        .max()
        .unwrap_or(0);
    // 停顿分布：把所有发送端消费端的排空间隔合并求分位数（比只看 max 更有信息量）。
    let mut all_gaps: Vec<u32> = Vec::new();
    for (_, st, _) in &senders {
        let g = st.gaps.lock().unwrap_or_else(|e| e.into_inner());
        all_gaps.extend_from_slice(&g);
    }
    all_gaps.sort_unstable();
    let gap_pct = |q: f64| -> f64 {
        if all_gaps.is_empty() {
            0.0
        } else {
            gap_ms(u64::from(
                all_gaps[((all_gaps.len() - 1) as f64 * q) as usize],
            ))
        }
    };
    let sent: u64 = senders
        .iter()
        .map(|(s, _, _)| s.ok.load(Ordering::Relaxed))
        .sum();
    let wb: u64 = senders
        .iter()
        .map(|(s, _, _)| s.would_block.load(Ordering::Relaxed))
        .sum();
    let rcvbuf_err = match (before, after) {
        (Some((_, e0)), Some((_, e1))) => e1.saturating_sub(e0).to_string(),
        _ => "未测（非 Unix / 无 /proc/net/snmp）".to_string(),
    };
    let peer_drops = drops_after.saturating_sub(drops_before);

    println!("发送端 {} 个（各自独立源地址 ⇒ 独立 peer）", senders.len());
    println!("发送成功 {sent} 次，WouldBlock {wb} 次（发送端自身节流）");
    report(
        "demux",
        send_seconds,
        frames,
        bytes,
        &format!(
            "\n  内核 Udp.InErrors(=RcvbufErrors) 增量: {rcvbuf_err}\n  \
             UdpHub::peer_drops()（channel 满丢帧）增量: {peer_drops}\n  \
             消费端排空间隔 P50/P95/P99/max: {:.6}/{:.6}/{:.6}/{:.6} ms",
            gap_pct(0.50),
            gap_pct(0.95),
            gap_pct(0.99),
            gap_ms(max_gap)
        ),
    );
    if frames == 0 {
        println!("无任何帧被消费 —— 请检查发送端/IPv4 回环。");
    }
}

// ---------------------------------------------------------------------------
// 子命令 reuseport：N 个同端口 socket 并行（Linux 专属）
//
// 注意：`socket2` 的 `set_reuse_port` 需要它的 `all` feature，而本 crate 的
// `Cargo.toml` 不在本任务写盘范围（不得新增/修改依赖）⇒ 这里直接调内核
// `setsockopt(SOL_SOCKET, SO_REUSEPORT)`（Linux 常量 1/15）。纯测量用，仅 Linux。
// ---------------------------------------------------------------------------
#[cfg(target_os = "linux")]
mod reuseport_opt {
    use std::ffi::c_void;
    use std::os::unix::io::RawFd;

    pub const SOL_SOCKET: i32 = 1;
    pub const SO_REUSEPORT: i32 = 15;
    pub const SO_RCVBUF: i32 = 8;

    extern "C" {
        fn setsockopt(
            fd: RawFd,
            level: i32,
            optname: i32,
            optval: *const c_void,
            optlen: u32,
        ) -> i32;
    }

    /// 在 `bind` **之前**设置给定的 SOL_SOCKET 布尔/整型选项。
    pub fn set_int(fd: RawFd, optname: i32, value: i32) -> std::io::Result<()> {
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                optname,
                std::ptr::from_ref(&value).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(target_os = "linux")]
fn bind_reuseport(count: usize, rcvbuf: Option<usize>) -> Vec<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::unix::io::AsRawFd;
    // 先占一个端口，再在同一端口上建 count 个 SO_REUSEPORT socket。
    let port = {
        let probe = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("probe");
        let zero: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let zero_sa: socket2::SockAddr = zero.into();
        probe.bind(&zero_sa).expect("probe bind");
        probe
            .local_addr()
            .expect("probe addr")
            .as_socket()
            .expect("sockaddr")
            .port()
    };
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();
    let mut socks = Vec::new();
    for _ in 0..count {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("sock");
        reuseport_opt::set_int(s.as_raw_fd(), reuseport_opt::SO_REUSEPORT, 1)
            .expect("SO_REUSEPORT");
        if let Some(n) = rcvbuf {
            reuseport_opt::set_int(s.as_raw_fd(), reuseport_opt::SO_RCVBUF, n as i32)
                .expect("SO_RCVBUF");
        }
        let sa: socket2::SockAddr = addr.into();
        s.bind(&sa).expect("bind reuseport");
        s.set_nonblocking(true).expect("nonblocking");
        socks.push(UdpSocket::from_std(s.into()).expect("tokio from_std"));
    }
    println!("SO_REUSEPORT: {count} 个 socket 绑定同一 {addr}");
    socks
}

#[cfg(target_os = "linux")]
async fn run_reuseport(secs: f64, count: usize) {
    println!("== reuseport（同端口 {count} socket 并行）==");
    let rmem_max = sysctl_u64("/proc/sys/net/core/rmem_max");
    println!(
        "SO_RCVBUF 环境 MH_UDP_RCVBUF={:?}  rmem_max={rmem_max:?}",
        std::env::var("MH_UDP_RCVBUF").ok()
    );
    let rcvbuf = std::env::var("MH_UDP_RCVBUF")
        .ok()
        .and_then(|s| s.parse::<usize>().ok());
    let socks = bind_reuseport(count, rcvbuf);
    let addr = socks[0].local_addr().expect("addr");

    // 每个 socket 一个 recv 任务，统计各自收到的帧数（同时暴露内核哈希分布）。
    let per_sock: Vec<Arc<SinkStats>> =
        (0..count).map(|_| Arc::new(SinkStats::default())).collect();
    for (i, sock) in socks.into_iter().enumerate() {
        let st = per_sock[i].clone();
        let sock = Arc::new(sock);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, _)) = sock.recv_from(&mut buf).await {
                st.record(n, 0);
            }
        });
    }

    let before = udp_snmp();
    let run = Arc::new(AtomicBool::new(true));
    // 发送端数 = socket 数（模拟多邻居），同时避免发送端成为瓶颈。
    let mut senders = Vec::new();
    for i in 0..count {
        let s = Arc::new(Sender::bind().await);
        s.clone().spawn_blast(addr, run.clone(), i as u8);
        senders.push(s);
    }
    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
    run.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let after = udp_snmp();

    let frames: u64 = per_sock.iter().map(|s| s.snapshot().0).sum();
    let bytes: u64 = per_sock.iter().map(|s| s.snapshot().1).sum();
    let distribution: Vec<u64> = per_sock.iter().map(|s| s.snapshot().0).collect();
    let sent: u64 = senders.iter().map(|s| s.ok.load(Ordering::Relaxed)).sum();
    let rcvbuf_err = match (before, after) {
        (Some((_, e0)), Some((_, e1))) => e1.saturating_sub(e0).to_string(),
        _ => "未测".to_string(),
    };
    report(
        "reuseport",
        secs,
        frames,
        bytes,
        &format!("\n  各 socket 收帧数: {distribution:?}\n  发送成功 {sent}，内核 RcvbufErrors 增量 {rcvbuf_err}"),
    );
}

#[cfg(not(target_os = "linux"))]
async fn run_reuseport(_secs: f64, _count: usize) {
    println!("SO_REUSEPORT 在非 Unix 平台不可用（Windows 未测）——本项标记「未测」。");
}

// ---------------------------------------------------------------------------
// 子命令 compat：打洞端口复用与 SO_REUSEPORT 的兼容性
// ---------------------------------------------------------------------------
#[cfg(target_os = "linux")]
async fn run_compat() {
    println!("== compat（SO_REUSEPORT 与 NAT 打洞端口复用兼容性）==");
    const N: usize = 4;
    let socks = bind_reuseport(N, None);
    let group_addr = socks[0].local_addr().expect("addr");
    let socks: Vec<Arc<UdpSocket>> = socks.into_iter().map(Arc::new).collect();

    // 每个 socket 一个接收任务，回报 (socket 序号, 源地址)。
    let (tx, mut rx) = mpsc::unbounded_channel::<(usize, SocketAddr)>();
    for (i, sock) in socks.iter().enumerate() {
        let sock = sock.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 256];
            while let Ok((_, src)) = sock.recv_from(&mut buf).await {
                let _ = tx.send((i, src));
            }
        });
    }

    // --- 实验 A：同一个对端反复发包，入站是否总落在同一个 socket（4 元组哈希确定性）---
    let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer");
    let peer_addr = peer.local_addr().expect("peer addr");
    let mut landed = std::collections::BTreeMap::<usize, usize>::new();
    for _ in 0..40 {
        peer.send_to(&[0u8; 64], group_addr)
            .await
            .expect("peer send");
        if let Ok(Some((i, src))) =
            tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
        {
            assert_eq!(src, peer_addr, "源地址必须是真实对端");
            *landed.entry(i).or_default() += 1;
        }
    }
    println!(
        "A) 同一对端 40 包 ⇒ 入站落地 socket 分布: {:?}（唯一 socket 数 {}）",
        landed,
        landed.len()
    );

    // --- 实验 B：从 socket i 出站，对端回包是否回到 socket i？---
    println!("B) 「出站 socket」与「入站 socket」是否一致（打洞端口复用的关键）：");
    let mut same = 0;
    for (i, sock) in socks.iter().enumerate() {
        // 清空可能残留的回包。
        while rx.try_recv().is_ok() {}
        sock.send_to(b"probe", peer_addr).await.expect("probe send");
        // 对端收到后**回包到它看到的源地址**（= 组端口）。
        let mut buf = [0u8; 64];
        let (_n, seen_src) =
            tokio::time::timeout(Duration::from_millis(300), peer.recv_from(&mut buf))
                .await
                .expect("对端未收到探测")
                .expect("peer recv");
        peer.send_to(b"reply", seen_src).await.expect("reply");
        let arrived = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
        match arrived {
            Ok(Some((j, _))) => {
                let eq = i == j;
                if eq {
                    same += 1;
                }
                println!(
                    "   socket {i} 出站 → 回包落在 socket {j}  {}",
                    if eq { "（同）" } else { "（**不同**）" }
                );
            }
            _ => println!("   socket {i} 出站 → 回包**丢失**（无 socket 收到）"),
        }
    }
    println!("   一致 {same}/{N}");

    // --- 实验 C：不同对端（不同源端口）是否被哈希分片到不同 socket ---
    let mut per_peer = std::collections::BTreeMap::<u16, usize>::new();
    for _ in 0..3u16 {
        let p = UdpSocket::bind("127.0.0.1:0").await.expect("peer k");
        let paddr = p.local_addr().expect("peer k addr");
        for _ in 0..10 {
            p.send_to(&[0u8; 64], group_addr)
                .await
                .expect("peer k send");
            if let Ok(Some((i, _))) =
                tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
            {
                per_peer.insert(paddr.port(), i);
            }
        }
    }
    println!("C) 3 个不同对端（源端口）⇒ 各自固定落在哪个 socket: {per_peer:?}");

    println!(
        "\n判读要点：\n\
         - A/B 若「出站 socket ≠ 入站 socket」，则**任何「socket 拥有 peer」的设计都会丢帧**；\n\
         - 但入站由 4 元组哈希**确定性**决定，所以只要所有 socket 共享同一套 demux 状态\n\
         （peers 表 + 每 peer channel + observer），回包仍能被正确归属到 peer；\n\
         - C 说明多对端会被分片到不同 socket ⇒ 分片确实能分散负载。\n\
         - Windows 无 SO_REUSEPORT（等价能力需 SO_REUSEPORT_LB/eBPF），跨平台不可用。"
    );
}

#[cfg(not(target_os = "linux"))]
async fn run_compat() {
    println!("SO_REUSEPORT 兼容性实验仅 Unix 可做（Windows 未测）。");
}

/// 子命令 wake：量化「VM 调度 / 定时器唤醒」抖动。
///
/// N 次 `sleep(1ms)`，记录**实际间隔**的 P50/P95/P99/max —— 用来判断
/// 「2–8 ms 排空间隔」是 VM 特有停顿，还是 4 vCPU 上的常态。
async fn run_wake(iters: usize) {
    println!("== wake（sleep(1ms) 的实际间隔分布，{iters} 次）==");
    let mut prev = Instant::now();
    let mut gaps: Vec<u32> = Vec::with_capacity(iters);
    for _ in 0..iters {
        tokio::time::sleep(Duration::from_millis(1)).await;
        let now = Instant::now();
        gaps.push((now - prev).as_micros().min(u128::from(u32::MAX)) as u32);
        prev = now;
    }
    gaps.sort_unstable();
    let p = |q: f64| -> f64 { gaps[((gaps.len() - 1) as f64 * q) as usize] as f64 };
    println!(
        "间隔 µs: P50={:.0} P95={:.0} P99={:.0} max={}（目标 1000 µs）",
        p(0.50),
        p(0.95),
        p(0.99),
        gaps.last().copied().unwrap_or(0)
    );
    let over_2ms = gaps.iter().filter(|g| **g > 2000).count();
    println!(
        ">2 ms 的间隔 {} 次（{:.1}%）；>8 ms {} 次",
        over_2ms,
        over_2ms as f64 / gaps.len() as f64 * 100.0,
        gaps.iter().filter(|g| **g > 8000).count()
    );
}

#[tokio::main]
async fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "hub".to_string());
    let secs: f64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5.0);
    let n: usize = std::env::args()
        .nth(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);

    match mode.as_str() {
        "hub" => run_hub(secs, n).await,
        "reuseport" => run_reuseport(secs, n).await,
        "compat" => run_compat().await,
        "wake" => {
            let iters = std::env::args()
                .nth(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(200);
            run_wake(iters).await
        }
        other => {
            eprintln!("未知子命令 {other}；可用: hub | reuseport | compat | wake");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gap_percentiles_and_max_use_milliseconds() {
        assert_eq!(gap_ms(20_300), 0.0203);
        assert_eq!(gap_ms(2_270_000), 2.27);
    }
}
