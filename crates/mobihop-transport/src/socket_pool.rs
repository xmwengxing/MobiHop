//! Phase B：多 socket 生日悖论打洞池（`UdpSocketPool`）与获胜 socket 专用直连链路（`DedicatedUdpLink`）。
//!
//! **洁净室**：仅基于标准 UDP 套接字与生日悖论概率模型实现，不依赖第三方实现细节。
//!
//! ## 设计要点
//!
//! - **多 socket 池（`UdpSocketPool`）**：对称 NAT（尤其是电信/移动多核多池 CGNAT）下，
//!   单 socket 仅打开 1 个外部端口映射；开 `K` 个临时 IPv4 UDP socket（如 32/64 个）向对端发送
//!   探测，即可在 NAT 表上同时打开 `K` 个独立映射，与对端限速洗牌扫描形成生日悖论碰撞。
//! - **零泄露生命周期**：每个 socket 的收包任务托管在 `JoinSet` 中；`UdpSocketPool` 释放时
//!   自动中止所有未获胜 socket 的接收任务并关闭底层文件描述符。
//! - **无损移交（`DedicatedUdpLink`）**：首个收到合法打洞响应的 socket 退出池循环并封装为
//!   实现 [`PeerLink`] 的专用链路，直接经 `Router::replace_link` 接入路由层，同时维持与
//!   `UdpHub` 一致的直连收发分账统计。

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use mobihop_proto::HEADER_LEN;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::error::TransportError;
use crate::hub::{record_dedicated_direct_rx, record_dedicated_direct_tx};
use crate::link::{BoxFuture, LinkTransportKind, PeerLink};

/// 多 socket 池硬上限，防止单节点耗尽系统临时端口或压爆家用路由器 NAT 表。
pub const MAX_POOL_SOCKETS: usize = 84;
/// `Sym ↔ Cone` 场景建议 socket 数量。
pub const DEFAULT_SYM_TO_CONE_SOCKETS: usize = 32;
/// `Sym ↔ Sym` 场景建议 socket 数量。
pub const DEFAULT_BOTH_SYM_SOCKETS: usize = 16;
/// 单数据报最大接收缓冲区（与 `UdpHub` / `UdpLink` 保持一致）。
const MAX_DATAGRAM: usize = 65_535;

/// 打洞池中首个命中对端探测/Ack 的获胜 socket。
#[derive(Debug)]
pub struct PunchedSocket {
    /// 获胜的已绑定 UDP socket（已脱离池接收循环，可直接交由 [`DedicatedUdpLink`] 独占收发）。
    pub socket: Arc<UdpSocket>,
    /// 本端临时监听地址。
    pub local_addr: SocketAddr,
    /// 对端真实直连源地址。
    pub remote_addr: SocketAddr,
    /// 触发命中的首包完整字节（供调用方解析 `PunchProbe` / `PunchAck`）。
    pub payload: Bytes,
}

/// 临时多 IPv4 UDP socket 池（生日悖论打洞用）。
///
/// 持有池期间后台任务并发监听每个 socket 的入站包；任一 socket 命中 `matcher` 即退出自身
/// 监听并把 `(socket, remote_addr, payload)` 投递给调用方。池对象 `Drop` 时自动中止剩余所有
/// 监听任务并关闭未获胜 socket。
pub struct UdpSocketPool {
    sockets: Vec<(SocketAddr, Arc<UdpSocket>)>,
    tasks: JoinSet<()>,
    hits_rx: mpsc::Receiver<PunchedSocket>,
}

impl UdpSocketPool {
    /// 绑定 `count` 个临时 IPv4 UDP socket（`0.0.0.0:0`，钳位到 `1..=MAX_POOL_SOCKETS`），
    /// 并为每个 socket 启动监听任务；首个满足 `matcher(src, payload)` 的数据报会触发移交。
    pub async fn bind_v4<F>(count: usize, matcher: F) -> std::io::Result<Self>
    where
        F: Fn(SocketAddr, &[u8]) -> bool + Send + Sync + 'static,
    {
        let target = count.clamp(1, MAX_POOL_SOCKETS);
        let matcher = Arc::new(matcher);
        let (hits_tx, hits_rx) = mpsc::channel::<PunchedSocket>(16);
        let mut sockets = Vec::with_capacity(target);
        let mut tasks = JoinSet::new();

        for _ in 0..target {
            let sock = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => {
                    crate::protect::protect_tokio_udp(&s);
                    Arc::new(s)
                }
                Err(e) if !sockets.is_empty() => {
                    tracing::debug!(
                        bound = sockets.len(),
                        requested = target,
                        error = %e,
                        "临时打洞 socket 池达到系统限制，按已绑定数量继续"
                    );
                    break;
                }
                Err(e) => return Err(e),
            };
            let local_addr = sock.local_addr()?;
            sockets.push((local_addr, sock.clone()));

            let tx = hits_tx.clone();
            let check = matcher.clone();
            tasks.spawn(async move {
                let mut buf = vec![0u8; 2048];
                loop {
                    let Ok((len, src)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    if len == 0 {
                        continue;
                    }
                    if check(src, &buf[..len]) {
                        let payload = Bytes::copy_from_slice(&buf[..len]);
                        let _ = tx
                            .send(PunchedSocket {
                                socket: sock,
                                local_addr,
                                remote_addr: src,
                                payload,
                            })
                            .await;
                        // 退出监听循环，把 socket 读权完整让给获胜链路。
                        break;
                    }
                }
            });
        }

        Ok(Self {
            sockets,
            tasks,
            hits_rx,
        })
    }

    /// 池内实际绑定的 socket 数。
    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    /// 池是否为空。
    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    /// 池内所有本地监听地址（测试/观测用）。
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.sockets.iter().map(|(addr, _)| *addr).collect()
    }

    /// 从池内每个 socket 向 `targets` 中的每个 IPv4 目标限速发送 `payload`，严格受 `max_packets` 约束。
    ///
    /// 每发送 `pace_batch` 包让出 `pace_delay`，避免微秒级突发压爆家用路由器或触发宽带 UDP 整形。
    pub async fn send_paced_to(
        &self,
        payload: &[u8],
        targets: &[SocketAddr],
        max_packets: usize,
        pace_batch: usize,
        pace_delay: std::time::Duration,
    ) -> usize {
        if max_packets == 0 {
            return 0;
        }
        let mut sent = 0usize;
        for target in targets.iter().copied().filter(|a| a.is_ipv4()) {
            for (_, sock) in &self.sockets {
                if sent >= max_packets {
                    return sent;
                }
                if sock.send_to(payload, target).await.is_ok() {
                    sent += 1;
                    if pace_batch > 0
                        && !pace_delay.is_zero()
                        && sent < max_packets
                        && sent.is_multiple_of(pace_batch)
                    {
                        tokio::time::sleep(pace_delay).await;
                    }
                }
            }
        }
        sent
    }

    /// 从池内每个 socket 向 `targets` 中的每个 IPv4 目标发送 `payload`（返回成功发送包数）。
    ///
    /// 默认按 8 包 / 2ms 平滑发送，避免瞬时洪泛触发家用路由器/CGNAT 限速。
    pub async fn send_all_to(&self, payload: &[u8], targets: &[SocketAddr]) -> usize {
        self.send_paced_to(
            payload,
            targets,
            usize::MAX,
            8,
            std::time::Duration::from_millis(2),
        )
        .await
    }

    /// 等待下一个命中对端的获胜 socket（非阻塞尝试）。
    pub fn try_recv_hit(&mut self) -> Option<PunchedSocket> {
        self.hits_rx.try_recv().ok()
    }

    /// 异步等待下一个命中对端的获胜 socket。
    pub async fn recv_hit(&mut self) -> Option<PunchedSocket> {
        self.hits_rx.recv().await
    }

    /// 显式中止池内所有后台接收任务。
    pub fn shutdown(&mut self) {
        self.tasks.abort_all();
    }
}

impl Drop for UdpSocketPool {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

/// 获胜临时 UDP socket 封装成的点对点直连 [`PeerLink`]。
///
/// 仅接受来自已验证 `remote` 地址且满足最小帧头的入站数据报，防止其它来源干扰；
/// 发送/接收均同步计入 `UdpHub` 共享的直连分账指标（`directRx` / `directTx` / `egressDirect`）。
///
/// Phase 2：支持可选 `fallback`（原中继腿）双入口热备模式，共享与 `HubLink` 相同的
/// [`crate::hub::DIRECT_LIVENESS`]（2s）活性窗口与 `send_probe` 破冰自愈能力。
#[derive(Clone)]
pub struct DedicatedUdpLink {
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    /// 复用接收缓冲：若每包现场分配 64 KiB，直连每帧都要多一次大块堆分配。
    recv_buf: Arc<tokio::sync::Mutex<Vec<u8>>>,
    /// 可选中继回退腿（Phase 2 双入口统一承载）。
    fallback: Option<Arc<dyn PeerLink>>,
    /// 最近一次直连入站时刻（无锁原子量，用于 2s 自动回退）。
    direct_seen: Arc<crate::hub::DirectSeen>,
    /// 最近一帧的入口路径（true = 直连，false = 中继回退）。
    ingress_direct: Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for DedicatedUdpLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DedicatedUdpLink")
            .field("remote", &self.remote)
            .field("has_fallback", &self.fallback.is_some())
            .finish()
    }
}

impl DedicatedUdpLink {
    /// 由获胜 socket 与对端已验证直连地址构造专用链路（无回退腿）。
    pub fn new(socket: Arc<UdpSocket>, remote: SocketAddr) -> Self {
        Self::new_inner(socket, remote, None)
    }

    /// 由获胜 socket、对端直连地址与原中继回退腿构造**双入口热备**链路。
    pub fn with_fallback(
        socket: Arc<UdpSocket>,
        remote: SocketAddr,
        fallback: Arc<dyn PeerLink>,
    ) -> Self {
        Self::new_inner(socket, remote, Some(fallback))
    }

    fn new_inner(
        socket: Arc<UdpSocket>,
        remote: SocketAddr,
        fallback: Option<Arc<dyn PeerLink>>,
    ) -> Self {
        Self {
            socket,
            remote,
            recv_buf: Arc::new(tokio::sync::Mutex::new(vec![0u8; MAX_DATAGRAM])),
            fallback,
            direct_seen: Arc::new(crate::hub::DirectSeen::new()),
            ingress_direct: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    /// 直连是否仍在 2s 活性窗口内（无回退腿时恒视为可用）。
    #[inline]
    fn is_direct_fresh(&self) -> bool {
        if self.fallback.is_none() {
            return true;
        }
        self.direct_seen
            .is_fresh(std::time::Instant::now(), crate::hub::DIRECT_LIVENESS)
    }

    /// 本端绑定地址。
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// 对端直连地址。
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }
}

impl PeerLink for DedicatedUdpLink {
    fn transport_kind(&self) -> LinkTransportKind {
        LinkTransportKind::Udp
    }

    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            if self.is_direct_fresh() {
                // 与 `HubLink::send` 同一快路径：先 `try_send_to`，只有 WouldBlock 才等可写。
                crate::hub::send_frame_to(&self.socket, &frame, self.remote).await?;
                record_dedicated_direct_tx(self.remote);
                return Ok(());
            }
            if let Some(fb) = &self.fallback {
                return fb.send(frame).await;
            }
            crate::hub::send_frame_to(&self.socket, &frame, self.remote).await?;
            record_dedicated_direct_tx(self.remote);
            Ok(())
        })
    }

    fn send_batch(&self, frames: Vec<Bytes>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move { self.send_batch_ref(&frames).await })
    }

    fn send_batch_ref<'a>(
        &'a self,
        frames: &'a [Bytes],
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            if frames.is_empty() {
                return Ok(());
            }
            if self.is_direct_fresh() {
                crate::hub::send_frames_to(&self.socket, frames, self.remote).await?;
                for _ in frames {
                    record_dedicated_direct_tx(self.remote);
                }
                return Ok(());
            }
            if let Some(fb) = &self.fallback {
                return fb.send_batch_ref(frames).await;
            }
            crate::hub::send_frames_to(&self.socket, frames, self.remote).await?;
            for _ in frames {
                record_dedicated_direct_tx(self.remote);
            }
            Ok(())
        })
    }

    fn send_probe(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            // 探测始终走直连 socket，保证直连闪断回退中继后仍能破冰自愈。
            crate::hub::send_frame_to(&self.socket, &frame, self.remote).await?;
            record_dedicated_direct_tx(self.remote);
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            let mut buf = self.recv_buf.lock().await;
            if let Some(fb) = &self.fallback {
                loop {
                    tokio::select! {
                        r = self.socket.recv_from(&mut buf[..]) => {
                            let (len, src) = r?;
                            if src != self.remote || len < HEADER_LEN {
                                continue;
                            }
                            self.direct_seen.mark(std::time::Instant::now());
                            self.ingress_direct.store(true, std::sync::atomic::Ordering::Relaxed);
                            record_dedicated_direct_rx(src);
                            return Ok(Bytes::copy_from_slice(&buf[..len]));
                        }
                        r = fb.recv() => {
                            let frame = r?;
                            self.ingress_direct.store(false, std::sync::atomic::Ordering::Relaxed);
                            return Ok(frame);
                        }
                    }
                }
            }
            loop {
                let (len, src) = self.socket.recv_from(&mut buf[..]).await?;
                if src != self.remote || len < HEADER_LEN {
                    continue;
                }
                self.direct_seen.mark(std::time::Instant::now());
                self.ingress_direct
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                record_dedicated_direct_rx(src);
                return Ok(Bytes::copy_from_slice(&buf[..len]));
            }
        })
    }

    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, TransportError>> {
        Box::pin(async move {
            let max = max.max(1);
            let mut buf = self.recv_buf.lock().await;
            let mut out = Vec::with_capacity(max.min(16));
            if let Some(fb) = &self.fallback {
                loop {
                    tokio::select! {
                        r = self.socket.recv_from(&mut buf[..]) => {
                            let (len, src) = r?;
                            if src != self.remote || len < HEADER_LEN {
                                continue;
                            }
                            self.direct_seen.mark(std::time::Instant::now());
                            self.ingress_direct.store(true, std::sync::atomic::Ordering::Relaxed);
                            record_dedicated_direct_rx(src);
                            out.push(Bytes::copy_from_slice(&buf[..len]));
                            break;
                        }
                        r = fb.recv_batch(max) => {
                            let frames = r?;
                            self.ingress_direct.store(false, std::sync::atomic::Ordering::Relaxed);
                            return Ok(frames);
                        }
                    }
                }
            } else {
                // 首次阻塞等待至少一个有效帧，随后非阻塞排空同源有效帧，减少唤醒与锁往返。
                loop {
                    let (len, src) = self.socket.recv_from(&mut buf[..]).await?;
                    if src != self.remote || len < HEADER_LEN {
                        continue;
                    }
                    self.direct_seen.mark(std::time::Instant::now());
                    self.ingress_direct
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    record_dedicated_direct_rx(src);
                    out.push(Bytes::copy_from_slice(&buf[..len]));
                    break;
                }
            }
            while out.len() < max {
                match self.socket.try_recv_from(&mut buf[..]) {
                    Ok((len, src)) => {
                        if src != self.remote || len < HEADER_LEN {
                            continue;
                        }
                        self.direct_seen.mark(std::time::Instant::now());
                        self.ingress_direct
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                        record_dedicated_direct_rx(src);
                        out.push(Bytes::copy_from_slice(&buf[..len]));
                    }
                    Err(_) => break,
                }
            }
            Ok(out)
        })
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }

    fn is_relayed(&self) -> bool {
        self.fallback.is_some() && !self.is_direct_fresh()
    }

    fn has_fallback(&self) -> bool {
        self.fallback.is_some()
    }

    fn last_ingress_direct(&self) -> bool {
        self.ingress_direct
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn demote_direct(&self) -> bool {
        if self.fallback.is_none() {
            return false;
        }
        self.direct_seen.clear();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
    use std::time::Duration;

    #[tokio::test]
    async fn pool_captures_winning_socket_and_hands_off_to_dedicated_link() {
        // 模拟 Cone 对端单 socket。
        let cone = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cone_addr = cone.local_addr().unwrap();

        // 对称侧绑定 12 个临时 IPv4 socket。
        let magic = b"MHOP_PUNCH_HIT";
        let mut pool = UdpSocketPool::bind_v4(12, move |src, data| {
            src == cone_addr && data == magic.as_slice()
        })
        .await
        .unwrap();
        assert_eq!(pool.len(), 12);

        // 12 个 socket 全部向 Cone 发送探测。
        let sent = pool.send_all_to(b"PROBE_FROM_POOL", &[cone_addr]).await;
        assert_eq!(sent, 12);

        // Cone 随机挑选第 7 个到达的源端口回包。
        let mut seen = Vec::new();
        let mut buf = [0u8; 64];
        for _ in 0..12 {
            let (len, src) = tokio::time::timeout(Duration::from_secs(2), cone.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len], b"PROBE_FROM_POOL");
            seen.push(src);
        }
        let chosen = seen[6];
        cone.send_to(magic, chosen).await.unwrap();

        // 池必须准确返回该获胜 socket。
        let hit = tokio::time::timeout(Duration::from_secs(2), pool.recv_hit())
            .await
            .unwrap()
            .expect("必须收到获胜 socket");
        assert_eq!(hit.local_addr.port(), chosen.port());
        assert_eq!(hit.remote_addr, cone_addr);
        assert_eq!(&hit.payload[..], magic);

        // 销毁池（关闭其余 11 个 socket），获胜 socket 移交 DedicatedUdpLink 继续收发业务帧。
        drop(pool);
        let link = DedicatedUdpLink::new(hit.socket, hit.remote_addr);
        assert_eq!(link.peer_addr(), Some(cone_addr));
        assert!(!link.is_relayed());
        assert!(link.last_ingress_direct());

        // 构造合法 MobiHop 帧验证双向收发，且其它来源包被过滤。
        let stray = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"hello-dedicated";
        let header = Header::new(
            MessageType::Ping,
            NodeId([1; 8]),
            NodeId([2; 8]),
            1,
            payload.len() as u16,
        );
        let mut wire = Vec::new();
        encode_frame(&header, payload, &mut wire).unwrap();
        let wire = Bytes::from(wire);

        // 从非对端地址发来的伪造包必须被忽略。
        stray.send_to(&wire, chosen).await.unwrap();
        // 从真实对端发来的合法帧必须收到。
        cone.send_to(&wire, chosen).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), link.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, wire);

        // 反向发送：DedicatedUdpLink → Cone。
        link.send(wire.clone()).await.unwrap();
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), cone.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from.port(), chosen.port());
        assert_eq!(&buf[..len], &wire[..]);
    }

    #[tokio::test]
    async fn dedicated_udp_link_batch_send_and_recv_roundtrip() {
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let link_a = DedicatedUdpLink::new(sock_a, addr_b);
        let link_b = DedicatedUdpLink::new(sock_b, addr_a);

        let frames: Vec<Bytes> = (0u64..4)
            .map(|seq| {
                let payload = format!("batch-{seq}");
                let header = Header::new(
                    MessageType::Ping,
                    NodeId([1; 8]),
                    NodeId([2; 8]),
                    seq,
                    payload.len() as u16,
                );
                let mut wire = Vec::new();
                encode_frame(&header, payload.as_bytes(), &mut wire).unwrap();
                Bytes::from(wire)
            })
            .collect();

        link_a.send_batch_ref(&frames).await.unwrap();

        let mut received = Vec::new();
        while received.len() < frames.len() {
            let chunk = tokio::time::timeout(Duration::from_secs(2), link_b.recv_batch(8))
                .await
                .unwrap()
                .unwrap();
            received.extend(chunk);
        }
        assert_eq!(received, frames);
    }

    #[tokio::test]
    async fn dedicated_udp_link_with_fallback_demotes_to_relay_and_probes_direct() {
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_b = sock_b.local_addr().unwrap();

        let (fb_a, fb_b) = crate::memory::MemoryNetwork::new(0).add_link(
            NodeId([1; 8]),
            NodeId([2; 8]),
            crate::memory::LinkConfig::default(),
        );
        let link = DedicatedUdpLink::with_fallback(sock_a, addr_b, Arc::new(fb_a));
        assert!(link.has_fallback());

        let frame = Bytes::from_static(&[0x4d; HEADER_LEN]);
        // 初始未收到直连入站时直接走中继回退腿。
        link.send(frame.clone()).await.unwrap();
        let via_fb = tokio::time::timeout(Duration::from_secs(1), fb_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(via_fb, frame);

        // 破冰探测必须仍走直连 socket。
        link.send_probe(frame.clone()).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), sock_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &frame[..]);

        // 对端经直连回帧后切回直连模式，demote_direct 立即回退中继。
        sock_b
            .send_to(&frame, link.local_addr().unwrap())
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), link.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, frame);
        assert!(link.last_ingress_direct());
        assert!(!link.is_relayed());

        assert!(link.demote_direct());
        assert!(link.is_relayed());
    }

    #[tokio::test]
    async fn send_paced_to_respects_max_packets() {
        let target = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let target_addr = target.local_addr().unwrap();
        let pool = UdpSocketPool::bind_v4(6, |_, _| false).await.unwrap();
        let sent = pool
            .send_paced_to(
                b"probe",
                &[target_addr, target_addr],
                4,
                2,
                Duration::from_millis(1),
            )
            .await;
        assert_eq!(sent, 4);
        assert_eq!(
            pool.send_paced_to(b"probe", &[target_addr], 0, 2, Duration::ZERO)
                .await,
            0
        );
    }
}
