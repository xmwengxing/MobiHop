//! P1 性能专项：数据面**分段计时**装置（in-memory fake TUN + 真实 UDP socket 回环）。
//!
//! 组装**真实**的生产流水线（`engine` / `SessionManager` / `Router` / `UdpHub`），只把
//! TUN 换成内存实现，从而在同一进程内对每个 IP 包逐段计时：
//!
//! ```text
//!   TUN 读 → LPM 解析 → 出站 channel → 会话 actor 唤醒 → AEAD 加密 → 32B 帧编码
//!        → Router 转发表(下一跳) → UDP sendto   →   UDP recv → demux → 会话查找
//!        → AEAD 解密 → TUN 写
//! ```
//!
//! 分段边界（4 段，合计≈单程端到端）：
//! - **S1 out_prep**：注入 → `PeerLink::send` 被调用。覆盖 TUN 读 + IP 头解析 + LPM +
//!   出站 channel + 会话 actor 唤醒 + AEAD 加密 + 帧编码 + Router 下一跳 + 链路查找。
//! - **S2 udp_send**：`send` → `send_to` 返回（UDP syscall）。
//! - **S3 demux_recv**：UDP 发完 → 对端 `PeerLink::recv` 返回。覆盖内核回环 + hub demux
//!   + observer 副本 + peers 锁 + 每邻居 channel + `recv_loop` 唤醒。
//! - **S4 in_post**：`recv` 返回 → 对端 TUN 写完成。覆盖准入 + last_seen + Router 交付
//!   + 会话 actor 唤醒 + AEAD 解密 + ACL + TUN 写 channel + TUN 写。
//!
//! 另有「隔离微成本」表：把各段内的**单个热点操作**（decode_frame / AEAD / LPM /
//! `Bytes` 拷贝 / tokio Mutex / 跨任务唤醒 / UDP sendto）单独计时，用于把 S1/S4 的
//! 残余归因到调度与锁（分段计时本身不改变任何生产代码路径）。
//!
//! 用法：
//! ```bash
//! cargo run --release --example perf_segments            # 默认 300 次采样
//! cargo run --release --example perf_segments -- 500     # 自定义采样次数
//! ```
//!
//! 纪律：所有数字为**真实测量**；未测项不写。装置不改变生产代码路径。

use std::future::Future;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::kdf;
use mobihop_crypto::session::establish_session;
use mobihop_dataplane::engine;
use mobihop_dataplane::{DataPlaneError, SessionManager, TunDevice};
use mobihop_proto::{decode_frame, encode_frame, Header, MessageType, NodeId, HEADER_LEN};
use mobihop_routing::Router;
use mobihop_transport::{BoxFuture, HubLink, PeerLink, TransportError, UdpHub};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// 隧道单包明文上限 = 完整 IP 包长度（= `MAX_PLAINTEXT` = `MAX_FRAME` - 16B 标签 = 1384）。
/// 注意：**这是整个 IP 包**（20B IPv4 + 8B UDP + 1356B 负载），不是 UDP 负载 ——
/// 与 iperf3 TCP_INFO 观测到的 `pmtu=1384` 同口径。
const PLAINTEXT: usize = 1384;
const PACKET: usize = PLAINTEXT;
/// 隧道帧长度：32B 头 + 密文(1384) + 16B 标签。
const MTU_FRAME: usize = HEADER_LEN + PLAINTEXT + 16;

const A_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);

// ---------------------------------------------------------------------------
// 单调时钟（跨任务共享：所有时间戳统一取「进程启动以来的纳秒」）
// ---------------------------------------------------------------------------
fn now_ns() -> u64 {
    static CLOCK: OnceLock<Instant> = OnceLock::new();
    CLOCK.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

// ---------------------------------------------------------------------------
// 分段时间戳（由 TimedLink 在真实 PeerLink 边界上打点）
// ---------------------------------------------------------------------------
#[derive(Default)]
struct LinkStats {
    /// Router→链路 `send` 被调用的时刻（S1 结束点）。
    tx_enter: AtomicU64,
    /// `send_to` 返回的时刻（S2 结束点）。
    tx_done: AtomicU64,
    /// 链路 `recv` 返回一帧的时刻（S3 结束点）。
    rx_enter: AtomicU64,
    /// 全类型帧计数（诊断用）。
    tx_all: AtomicU64,
    rx_all: AtomicU64,
}

/// 带时间戳的 `PeerLink` 包装：**只对 `0x04 Data` 帧打点**，
/// 避免 Gossip / Ping 等控制帧污染分段时间戳。
struct TimedLink {
    inner: HubLink,
    stats: Arc<LinkStats>,
}

impl TimedLink {
    fn new(inner: HubLink, stats: Arc<LinkStats>) -> Self {
        Self { inner, stats }
    }
}

fn is_data_frame(frame: &[u8]) -> bool {
    decode_frame(frame)
        .map(|(h, _)| h.msg_type == MessageType::Data)
        .unwrap_or(false)
}

impl PeerLink for TimedLink {
    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            self.stats.tx_all.fetch_add(1, Ordering::Relaxed);

            let data = is_data_frame(&frame);
            if data {
                self.stats.tx_enter.store(now_ns(), Ordering::Relaxed);
            }
            let r = self.inner.send(frame).await;
            if data {
                self.stats.tx_done.store(now_ns(), Ordering::Relaxed);
            }
            r
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            let frame = self.inner.recv().await;
            if let Ok(f) = &frame {
                self.stats.rx_all.fetch_add(1, Ordering::Relaxed);

                if is_data_frame(f) {
                    self.stats.rx_enter.store(now_ns(), Ordering::Relaxed);
                }
            }
            frame
        })
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }
}

// ---------------------------------------------------------------------------
// 内存 TUN（可选回声：收到目的为本机虚拟 IP 的包就交换源/目的后回灌，模拟对端协议栈应答）
// ---------------------------------------------------------------------------
struct FakeTun {
    name: String,
    feed: tokio::sync::Mutex<mpsc::UnboundedReceiver<Bytes>>,
    feed_tx: mpsc::UnboundedSender<Bytes>,
    sink: mpsc::UnboundedSender<Bytes>,
    /// 最近一次「写入 TUN」的时刻（S4 结束点）。
    sink_at: Arc<AtomicU64>,
    echo: Arc<AtomicBool>,
    own_ip: Ipv4Addr,
    reads: Arc<AtomicU64>,
}

fn swap_ips(packet: &[u8]) -> Option<Bytes> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let s: [u8; 4] = packet[12..16].try_into().ok()?;
    let d: [u8; 4] = packet[16..20].try_into().ok()?;
    let mut out = packet.to_vec();
    out[12..16].copy_from_slice(&d);
    out[16..20].copy_from_slice(&s);
    Some(Bytes::from(out))
}

impl TunDevice for FakeTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            let mut guard = self.feed.lock().await;
            let p = guard
                .recv()
                .await
                .ok_or_else(|| DataPlaneError::Tun("fake tun 已关闭".into()))?;
            self.reads.fetch_add(1, Ordering::Relaxed);
            Ok(p)
        })
    }

    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            self.sink_at.store(now_ns(), Ordering::Relaxed);
            if self.echo.load(Ordering::Relaxed) && packet[16..20] == self.own_ip.octets() {
                if let Some(back) = swap_ips(&packet) {
                    let _ = self.feed_tx.send(back);
                }
            }
            let _ = self.sink.send(packet);
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// 双节点装置
// ---------------------------------------------------------------------------
struct TestNode {
    router: Router,
    sessions: SessionManager,
    id: NodeId,
    addr: std::net::SocketAddr,
    hub: UdpHub,
    /// 把 IP 包灌进本节点 TUN（即「本机协议栈发出的包」）。
    feed_tx: mpsc::UnboundedSender<Bytes>,
    /// 本节点 TUN 写出的（已解密的）包在这里被装置收走。
    sink_rx: mpsc::UnboundedReceiver<Bytes>,
    sink_at: Arc<AtomicU64>,
    echo: Arc<AtomicBool>,
    reads: Arc<AtomicU64>,
    link_stats: Arc<LinkStats>,
    /// 入站邻居发现通道：必须保持存活，否则 demux 循环在遇到未知源地址时退出。
    _incoming: mpsc::Receiver<(NodeId, HubLink)>,
}

async fn build_node(own_ip: Ipv4Addr, echo: bool) -> TestNode {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let id = identity.node_id();
    let (router, data_rx) =
        Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).expect("router");
    router
        .set_virtual_ips(Some(own_ip), None)
        .await
        .expect("set virtual ip");

    let (feed_tx, feed_rx) = mpsc::unbounded_channel::<Bytes>();
    let (sink, sink_rx) = mpsc::unbounded_channel::<Bytes>();
    let sink_at = Arc::new(AtomicU64::new(0));
    let reads = Arc::new(AtomicU64::new(0));
    let echo = Arc::new(AtomicBool::new(echo));
    let tun = Arc::new(FakeTun {
        name: format!("faketun-{own_ip}"),
        feed: tokio::sync::Mutex::new(feed_rx),
        feed_tx: feed_tx.clone(),
        sink,
        sink_at: sink_at.clone(),
        echo: echo.clone(),
        own_ip,
        reads: reads.clone(),
    });

    let network_id = kdf::network_id("p1-net");
    let psk = kdf::psk("p1-net", "p1-secret");
    let sessions = engine::spawn_with_control_and_agent(
        tun,
        router.clone(),
        data_rx,
        tunnel,
        network_id,
        psk,
        None,
        None,
        None,
    );

    let (hub, incoming) = UdpHub::bind("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind hub");
    let addr = hub.local_addr().expect("local addr");

    TestNode {
        router,
        sessions,
        id,
        addr,
        hub,
        feed_tx,
        sink_rx,
        sink_at,
        echo,
        reads,
        link_stats: Arc::new(LinkStats::default()),
        _incoming: incoming,
    }
}

/// 构造合法 IPv4/UDP 包（仅供数据面 opaque 往返；路由只看目的地址）。
fn ipv4_udp_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Bytes {
    let payload_len = PLAINTEXT - 28; // 28B = 20B IPv4 + 8B UDP
    let udp_len = 8 + payload_len;
    let total = PACKET;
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
    p.extend_from_slice(&vec![0x5Au8; payload_len]);
    Bytes::from(p)
}

#[derive(Clone, Copy, Default)]
struct Sample {
    out_prep: f64,
    udp_send: f64,
    demux_recv: f64,
    in_post: f64,
    one_way: f64,
    rtt: f64,
}

fn median(mut v: Vec<f64>) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    v[v.len() / 2]
}

fn pct(part: f64, total: f64) -> f64 {
    if total <= 0.0 {
        0.0
    } else {
        part / total * 100.0
    }
}

/// 逐包探测：一次只放一个包，保证时间戳归属唯一（含回声 ⇒ 同一次探测给出 RTT）。
async fn probe(a: &mut TestNode, b: &mut TestNode, pkt: &Bytes) -> Sample {
    let t0 = now_ns();
    a.feed_tx.send(pkt.clone()).expect("feed");
    tokio::time::timeout(Duration::from_secs(3), b.sink_rx.recv())
        .await
        .expect("B 侧 TUN 未收到包")
        .expect("B 侧 TUN 通道关闭");
    let t_arrive = b.sink_at.load(Ordering::Relaxed);
    let tx_enter = a.link_stats.tx_enter.load(Ordering::Relaxed);
    let tx_done = a.link_stats.tx_done.load(Ordering::Relaxed);
    let rx_enter_b = b.link_stats.rx_enter.load(Ordering::Relaxed);
    // 回声（B 的 fake TUN 已把包换向回灌）→ 等它回到 A。
    tokio::time::timeout(Duration::from_secs(3), a.sink_rx.recv())
        .await
        .expect("A 侧未收到回声")
        .expect("A 侧 TUN 通道关闭");
    let t_return = now_ns();
    Sample {
        out_prep: tx_enter.saturating_sub(t0) as f64,
        udp_send: tx_done.saturating_sub(tx_enter) as f64,
        demux_recv: rx_enter_b.saturating_sub(tx_done) as f64,
        in_post: t_arrive.saturating_sub(rx_enter_b) as f64,
        one_way: t_arrive.saturating_sub(t0) as f64,
        rtt: t_return.saturating_sub(t0) as f64,
    }
}

/// 等 Gossip 收敛（描述符 + LPM 路由就绪）。会话要等第一个包触发握手后才存在。
async fn wait_ready(a: &TestNode, b: &TestNode) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if a.router.descriptor(b.id).await.is_some()
            && b.router.descriptor(a.id).await.is_some()
            && a.router.tables().resolve_ip(B_IP.into()).is_some()
        {
            return;
        }
        assert!(Instant::now() < deadline, "15s 内 Gossip 未收敛");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 预热：反复注入，直到对端收到（第一包会触发 Noise 握手并把包排队，握手完成后补发）。
async fn warmup(a: &mut TestNode, b: &mut TestNode, pkt: &Bytes) {
    for _ in 0..60 {
        a.feed_tx.send(pkt.clone()).expect("feed");
        if let Ok(Some(_)) =
            tokio::time::timeout(Duration::from_millis(300), b.sink_rx.recv()).await
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // 握手期间排队的包会在会话建立后被补发 → 清空预热残留，避免污染统计。
    while a.sink_rx.try_recv().is_ok() {}
    while b.sink_rx.try_recv().is_ok() {}
    tokio::time::sleep(Duration::from_millis(20)).await;
    while a.sink_rx.try_recv().is_ok() {}
    while b.sink_rx.try_recv().is_ok() {}
}

// ---------------------------------------------------------------------------
// 隔离微成本
// ---------------------------------------------------------------------------
fn bench_sync<F: FnMut()>(iters: u64, mut f: F) -> f64 {
    for _ in 0..10 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

/// 跨任务唤醒：主 → 子任务 → 主（每轮 2 次唤醒），返回**单次唤醒**的纳秒数。
async fn bench_task_hop(iters: u64) -> f64 {
    let (tx1, mut rx1) = mpsc::unbounded_channel::<Bytes>();
    let (tx2, mut rx2) = mpsc::unbounded_channel::<Bytes>();
    tokio::spawn(async move {
        while let Some(b) = rx1.recv().await {
            if tx2.send(b).is_err() {
                break;
            }
        }
    });
    let payload = Bytes::from(vec![0u8; MTU_FRAME]);
    for _ in 0..20 {
        tx1.send(payload.clone()).expect("send");
        rx2.recv().await.expect("recv");
    }
    let start = Instant::now();
    for _ in 0..iters {
        tx1.send(payload.clone()).expect("send");
        rx2.recv().await.expect("recv");
    }
    start.elapsed().as_nanos() as f64 / iters as f64 / 2.0
}

/// tokio 异步 Mutex 的「无争用 lock + drop」成本（生产热路径里每包一次的那种锁）。
async fn bench_async_mutex(iters: u64) -> f64 {
    let m = tokio::sync::Mutex::new(0u64);
    for _ in 0..10 {
        let _g = m.lock().await;
    }
    let start = Instant::now();
    for _ in 0..iters {
        let _g = m.lock().await;
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

/// 真实 UDP socket 的 `send_to`（1416B 帧，回环，带接收端排空任务）。
async fn bench_udp_send(iters: u64) -> f64 {
    let recv = UdpSocket::bind("127.0.0.1:0").await.expect("bind recv");
    let send = UdpSocket::bind("127.0.0.1:0").await.expect("bind send");
    let dst = recv.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while recv.recv_from(&mut buf).await.is_ok() {}
    });
    let pkt = Bytes::from(vec![0u8; MTU_FRAME]);
    for _ in 0..50 {
        let _ = send.send_to(&pkt, dst).await;
    }
    let start = Instant::now();
    for _ in 0..iters {
        let _ = send.send_to(&pkt, dst).await.expect("send_to");
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

/// P1.2 批处理唤醒证据：包一层 Future，统计 `Poll::Pending` 次数。
/// 每次 `Pending` 都意味着「本任务挂起、由生产者再次唤醒」⇒ 即一次跨任务唤醒。
struct CountPending<F> {
    inner: Pin<Box<F>>,
    pending: Arc<AtomicU64>,
}

impl<F: Future> Future for CountPending<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.inner.as_mut().poll(cx) {
            Poll::Pending => {
                self.pending.fetch_add(1, Ordering::Relaxed);
                Poll::Pending
            }
            ready => ready,
        }
    }
}

/// 对 N 个逐条到达的事件，分别用「逐条 `recv()`」与「`recv_many()`」排空，
/// 实测消费者的**挂起（唤醒）次数**与**出队循环次数**。
///
/// 生产者在每条之间 `yield_now()`，消费者在处理完一个事件/一批后也 `yield_now()`
/// （模拟真实 actor 的 AEAD + `send_frame().await` 让出）。通道语义与生产
/// `SessionManager` actor 完全一致（`mpsc::UnboundedReceiver`），故该数字可直接
/// 回答「批处理是否把 N 次唤醒压成 N/批 次」。
async fn bench_batch_wakeups(n: usize) -> (u64, u64, u64, u64) {
    async fn drain(n: usize, batched: bool) -> (u64, u64) {
        let (tx, mut rx) = mpsc::unbounded_channel::<u32>();
        let pending = Arc::new(AtomicU64::new(0));
        let cycles = Arc::new(AtomicU64::new(0));
        let p = pending.clone();
        let c = cycles.clone();
        let consumer = tokio::spawn(async move {
            loop {
                let got: usize = if batched {
                    let mut buf = Vec::with_capacity(64);
                    let fut = CountPending {
                        inner: Box::pin(rx.recv_many(&mut buf, 64)),
                        pending: p.clone(),
                    };
                    let k = fut.await;
                    buf.clear();
                    k
                } else {
                    let fut = CountPending {
                        inner: Box::pin(rx.recv()),
                        pending: p.clone(),
                    };
                    if fut.await.is_some() {
                        1
                    } else {
                        0
                    }
                };
                if got == 0 {
                    break; // 通道关闭且排空
                }
                c.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
        for i in 0..n {
            if tx.send(i as u32).is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        drop(tx);
        consumer.await.expect("consumer");
        (
            cycles.load(Ordering::Relaxed),
            pending.load(Ordering::Relaxed),
        )
    }
    let (c1, p1) = drain(n, false).await;
    let (c2, p2) = drain(n, true).await;
    (c1, p1, c2, p2)
}

#[tokio::main]
async fn main() {
    let iters: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);

    println!("== MobiHop P1 数据面分段计时（in-memory TUN + 真实 UDP 回环）==");
    println!("采样次数: {iters}   负载: {PLAINTEXT}B/包   帧长: {MTU_FRAME}B\n");

    let mut a = build_node(A_IP, false).await;
    let mut b = build_node(B_IP, true).await;

    // 真实链路（TimedLink 包住真实 HubLink：真实 UDP socket + 真实 demux）。
    let l_ab = TimedLink::new(a.hub.link_to(b.addr).await, a.link_stats.clone());
    a.router
        .add_link(b.id, Arc::new(l_ab))
        .await
        .expect("add link a->b");
    let l_ba = TimedLink::new(b.hub.link_to(a.addr).await, b.link_stats.clone());
    b.router
        .add_link(a.id, Arc::new(l_ba))
        .await
        .expect("add link b->a");

    // 说明：真实节点还会注册 `UdpHub::observe_incoming` 的 punch observer。本装置**不注册**，
    // 以便把「流水线本身」与「observer 副本/唤醒开销」分开：后者在报告 §4.3 用测得的分量合成。

    wait_ready(&a, &b).await;
    println!(
        "[诊断] 收敛后: A链路={} B链路={} A描述符含B={} B描述符含A={} A路由={} B路由={}",
        a.router.link_count().await,
        b.router.link_count().await,
        a.router.descriptor(b.id).await.is_some(),
        b.router.descriptor(a.id).await.is_some(),
        a.router.routes().len(),
        b.router.routes().len(),
    );
    let pkt = ipv4_udp_packet(A_IP, B_IP);
    warmup(&mut a, &mut b, &pkt).await;
    println!(
        "[诊断] 预热后: A会话={} B会话={} A流量={:?} B流量={:?} A读TUN={} B读TUN={} A链路tx/rx={}/{} B链路tx/rx={}/{} 路由={:?}",
        a.sessions.query().await.len(),
        b.sessions.query().await.len(),
        a.sessions.traffic(),
        b.sessions.traffic(),
        a.reads.load(Ordering::Relaxed),
        b.reads.load(Ordering::Relaxed),
        a.link_stats.tx_all.load(Ordering::Relaxed),
        a.link_stats.rx_all.load(Ordering::Relaxed),
        b.link_stats.tx_all.load(Ordering::Relaxed),
        b.link_stats.rx_all.load(Ordering::Relaxed),
        a.router.routes(),
    );
    // 会话已建立（双向）。
    assert!(
        !a.sessions.query().await.is_empty() && !b.sessions.query().await.is_empty(),
        "预热后仍无 E2E 会话"
    );

    // ---- 阶段 1：逐包单程 + RTT ----
    let mut s1 = Vec::new();
    let mut s2 = Vec::new();
    let mut s3 = Vec::new();
    let mut s4 = Vec::new();
    let mut ow = Vec::new();
    let mut rt = Vec::new();
    for _ in 0..iters {
        let s = probe(&mut a, &mut b, &pkt).await;
        s1.push(s.out_prep);
        s2.push(s.udp_send);
        s3.push(s.demux_recv);
        s4.push(s.in_post);
        ow.push(s.one_way);
        rt.push(s.rtt);
    }
    let (m1, m2, m3, m4) = (median(s1), median(s2), median(s3), median(s4));
    let mow = median(ow);
    let mrt = median(rt);
    let sum = m1 + m2 + m3 + m4;

    println!("--- 分段计时（中位数，单程 µs）---");
    println!("{:<26}{:>10}{:>10}{:>10}", "段", "µs/包", "占比%", "说明");
    println!(
        "{:<26}{:>10.2}{:>9.1}%  TUN读+LPM+出站channel+会话唤醒+AEAD+帧编码+下一跳",
        "S1 TUN读→send 调用前",
        m1 / 1000.0,
        pct(m1, sum)
    );
    println!(
        "{:<26}{:>10.2}{:>9.1}%  UDP syscall",
        "S2 UDP sendto",
        m2 / 1000.0,
        pct(m2, sum)
    );
    println!(
        "{:<26}{:>10.2}{:>9.1}%  内核回环+demux+observer+peers锁+channel+唤醒",
        "S3 UDP recv→demux→recv",
        m3 / 1000.0,
        pct(m3, sum)
    );
    println!(
        "{:<26}{:>10.2}{:>9.1}%  Router交付+会话唤醒+AEAD解密+ACL+TUN写",
        "S4 交付→ decrypt→TUN写",
        m4 / 1000.0,
        pct(m4, sum)
    );
    println!("{:<26}{:>10.2}{:>9.1}%", "四段合计", sum / 1000.0, 100.0);
    println!("{:<26}{:>10.2}", "单程端到端(实测)", mow / 1000.0);
    println!("{:<26}{:>10.2}", "未归因残差(单程)", (mow - sum) / 1000.0);
    println!("{:<26}{:>10.2}", "RTT(实测, 含回声)", mrt / 1000.0);
    println!(
        "  → stop-and-wait 串行节奏（含两侧空闲唤醒，非吞吐上限）: {:.0} 包/s",
        1e6 / mow
    );

    // ---- 阶段 2：突发（stop-and-wait 之外的真实排队形态）----
    // P1.2：不再因部分丢包而 panic —— 记录「到达/丢失」本身就是 socket 缓冲瓶颈的
    // 直接证据（默认 SO_RCVBUF≈208KB，200×1432B≈286KB 会溢出）。
    b.echo.store(false, Ordering::Relaxed);
    const BURST: usize = 200;
    let t0 = Instant::now();
    for _ in 0..BURST {
        a.feed_tx.send(pkt.clone()).expect("feed");
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut arrived = 0usize;
    for _ in 0..BURST {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, b.sink_rx.recv()).await {
            Ok(Some(_)) => arrived += 1,
            _ => break,
        }
    }
    let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
    println!("\n--- 突发（{BURST} 包背靠背注入，无回声，5s 窗口）---");
    println!("{:<26}{:>12}", "到达/注入", format!("{arrived}/{BURST}"));
    println!("{:<26}{:>12}", "突发丢失", BURST - arrived);
    println!("{:<26}{:>12.2}", "窗口总耗时 ms", elapsed_us / 1000.0);
    if arrived > 0 {
        println!(
            "{:<26}{:>12.2}",
            "每包平均完成时间 µs",
            elapsed_us / arrived as f64
        );
        println!(
            "  → 有效突发吞吐 {:.1} Mbps ({:.1} 包/s)",
            PLAINTEXT as f64 * 8.0 / (elapsed_us / arrived as f64),
            1e6 * arrived as f64 / elapsed_us
        );
    }
    b.echo.store(true, Ordering::Relaxed);

    // ---- 阶段 3：隔离微成本（同一进程、真实类型/真实函数）----
    println!("\n--- 隔离微成本（真实函数，同进程）---");
    println!("{:<44}{:>12}", "操作", "耗时");

    let frame = {
        let header = Header::new(MessageType::Data, a.id, b.id, 7, PLAINTEXT as u16);
        let mut buf = Vec::with_capacity(MTU_FRAME);
        encode_frame(&header, &vec![0u8; PLAINTEXT], &mut buf).expect("encode");
        Bytes::from(buf)
    };
    let ns = bench_sync(2000, || {
        let _ = black_box(decode_frame(&frame));
    });
    println!("{:<44}{:>12.1} ns", "decode_frame(32B头+载荷)", ns);

    let ns = bench_sync(2000, || {
        let mut buf = Vec::with_capacity(MTU_FRAME);
        let header = Header::new(MessageType::Data, a.id, b.id, 7, PLAINTEXT as u16);
        let _ = black_box(encode_frame(&header, &vec![0u8; PLAINTEXT], &mut buf));
    });
    println!("{:<44}{:>12.1} ns", "encode_frame(1384B 载荷)", ns);

    let header = Header::new(MessageType::Data, a.id, b.id, 7, PLAINTEXT as u16);
    let ns = bench_sync(5000, || {
        let _ = black_box(header.aad_bytes());
    });
    println!("{:<44}{:>12.0} ns", "Header::aad_bytes (AAD 归一化)", ns);

    let ip: std::net::IpAddr = B_IP.into();
    let ns = bench_sync(5000, || {
        let _ = black_box(a.router.tables().resolve_ip(ip));
    });
    println!("{:<44}{:>12.0} ns", "VirtualIpTable::resolve_ip (LPM)", ns);

    let payload = vec![0x5Au8; PACKET];
    let ns = bench_sync(2000, || {
        let _ = black_box(Bytes::copy_from_slice(&payload));
    });
    println!(
        "{:<44}{:>12.0} ns",
        "Bytes::copy_from_slice(1412B)（demux 每包一次）", ns
    );
    let ns = bench_sync(5000, || {
        let _ = black_box(frame.clone());
    });
    println!("{:<44}{:>12.0} ns", "Bytes::clone（observer 副本）", ns);

    let ns = bench_sync(5000, || {
        let _ = black_box(Instant::now());
    });
    println!(
        "{:<44}{:>12.1} ns",
        "Instant::now()（last_seen 每包一次）", ns
    );

    let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
    let p = Bytes::from(vec![0u8; MTU_FRAME]);
    let ns = bench_sync(5000, || {
        let _ = black_box(tx.send(p.clone()));
    });
    let _ = rx.try_recv();
    println!("{:<44}{:>12.1} ns", "unbounded channel send（不唤醒）", ns);

    let hop = bench_task_hop(500).await;
    println!("{:<44}{:>12.0} ns", "跨任务唤醒（单次 hop）", hop);
    let mt = bench_async_mutex(2000).await;
    println!("{:<44}{:>12.0} ns", "tokio::Mutex 无争用 lock+drop", mt);

    // P1.2：批处理唤醒次数证据（合成通道，与生产 actor 同构）。
    let (c1, p1, c2, p2) = bench_batch_wakeups(1000).await;
    println!("\n--- 批处理唤醒次数（1000 事件，合成 UnboundedReceiver）---");
    println!("{:<44}{:>12}{:>16}", "策略", "出队循环", "队列空挂起");
    println!("{:<44}{:>12}{:>16}", "逐条 recv()（改动前）", c1, p1);
    println!("{:<44}{:>12}{:>16}", "recv_many(64)（改动后）", c2, p2);
    println!(
        "  → 出队循环下降 {:.1}×（{:.1} 事件/次出队）",
        if c2 == 0 {
            f64::INFINITY
        } else {
            c1 as f64 / c2 as f64
        },
        if c2 == 0 {
            f64::INFINITY
        } else {
            1000.0 / c2 as f64
        }
    );
    println!("  注：本合成调度里队列始终非空 ⇒ 「队列空挂起」为 0，出队走 tokio 快速路径；");
    println!(
        "      stop-and-wait（单包在途、队列空）时每次出队循环即一次真实唤醒 ⇒ 该情形下降同倍数。"
    );
    println!("      这也解释了为何饱和 bulk 吞吐下批唤醒改动收益有限。");

    // AEAD（真实 Session 对）
    let network_id = kdf::network_id("p1-net");
    let psk = kdf::psk("p1-net", "p1-secret");
    let ta = TunnelKey::generate();
    let tb = TunnelKey::generate();
    let (mut init, mut resp) =
        establish_session(&network_id, &psk, &psk, &ta, &tb).expect("session");
    let aad = header.aad_bytes().expect("aad");
    let pt = vec![0x5Au8; PLAINTEXT];
    let n_enc = 500u64;
    let start = Instant::now();
    for _ in 0..n_enc {
        let _ = init.encrypt(&aad, &pt);
    }
    let enc = start.elapsed().as_nanos() as f64 / n_enc as f64;
    println!(
        "{:<44}{:>12.2} µs",
        "Session::encrypt(1384B)（含 counter/nonce）",
        enc / 1000.0
    );
    // 每个 (counter, 密文) 成对留好，供解密侧以**同一 counter** 解开（防重放窗口单调）。
    let mut sealed: Vec<(u64, Vec<u8>)> = Vec::new();
    for _ in 0..n_enc {
        let (c, v) = init.encrypt(&aad, &pt).expect("encrypt");
        sealed.push((c, v));
    }
    let start = Instant::now();
    let mut last = Vec::new();
    for (c, ct) in &sealed {
        last = resp.decrypt(*c, &aad, ct).expect("decrypt");
    }
    let dec = start.elapsed().as_nanos() as f64 / n_enc as f64;
    let _ = black_box(last);
    println!(
        "{:<44}{:>12.2} µs",
        "Session::decrypt(1384B)（含防重放窗口）",
        dec / 1000.0
    );

    let udp = bench_udp_send(300).await;
    println!(
        "{:<44}{:>12.2} µs",
        "UDP send_to(1416B, 真实回环 socket)",
        udp / 1000.0
    );

    println!("\n完成。");
}
