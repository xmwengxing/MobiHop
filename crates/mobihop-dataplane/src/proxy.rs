//! Phase G2：Proxy Flow Bridge —— TCP/UDP 流交接接口 + SOCKS5 参考实现。
//!
//! 插件（`mobihop-proxy` 等）**不得自建 TUN**；它们只能通过本接口接收
//! 「已被分流器判定为代理流」的连接，并把字节流交回来。真正的字节搬运由
//! [`ProxyFlowBridge`] 的实现负责，本模块提供两样东西：
//!
//! 1. **接口**：[`FlowRequest`] / [`Flow`] / [`ProxyFlowBridge`]。`Flow` 是双向字节通道，
//!    入口实现只关心「把 to_proxy 的字节送到代理、把代理回来的字节放进 from_proxy」，
//!    不接触 IP 包与 TUN。
//! 2. **参考实现**：`Socks5Bridge` 对接本机 mixed inbound（SOCKS5，无认证）：
//!    TCP 走 `CONNECT`，UDP 走 `UDP ASSOCIATE` + 本地 UDP 中继。
//!
//! 分流器只做**分类**（[`crate::dispatch::TrafficClass::ProxyFlow`]）：从 TUN 的原始 IP 包
//! 还原出 TCP 流需要用户态协议栈（本轮不引入），因此本模块交付的是**接口与客户端**，
//! 由持有协议栈的一方（插件或后续 G2.x）把流喂进来 —— 与 ROADMAP §7.3「Proxy Flow
//! Bridge：TCP/UDP 流转交接口，不含任何厂商内核、插件不得自建 TUN」一致。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use mobihop_transport::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// 单流字节通道容量（背压上限）。
const FLOW_CHANNEL: usize = 64;

/// 流的传输层。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

impl FlowProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// 交给 Proxy Flow Bridge 的一次流请求。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowRequest {
    /// 发起方（mesh 内的源地址；测试里可用任意地址）。
    pub src: Ipv4Addr,
    pub src_port: u16,
    pub dst: SocketAddr,
    pub protocol: FlowProtocol,
}

/// 流建立错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowError {
    /// 未配置代理入口。
    NotConfigured,
    /// 代理不支持该请求（协议/地址族）。
    Unsupported(String),
    /// 连接或读写失败。
    Io(String),
    /// SOCKS5 握手/应答失败。
    Handshake(String),
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConfigured => write!(f, "未配置代理入口"),
            Self::Unsupported(what) => write!(f, "代理不支持: {what}"),
            Self::Io(err) => write!(f, "代理 IO 失败: {err}"),
            Self::Handshake(err) => write!(f, "SOCKS5 握手失败: {err}"),
        }
    }
}

impl std::error::Error for FlowError {}

/// 一条已建立的流：双向字节通道 + 标识。
///
/// 关闭返回端时停止双向搬运并释放关联；保留公开的三字段接口供其它桥实现。
#[derive(Debug)]
pub struct Flow {
    pub id: u64,
    /// 应用 → 代理（实现方读取）。
    pub to_proxy: mpsc::Sender<Bytes>,
    /// 代理 → 应用（实现方写入）。
    pub from_proxy: mpsc::Receiver<Bytes>,
}

/// 活动流计数守护：任务结束（含被 abort）时递减，保证计数与任务同生命周期。
struct ActiveGuard {
    active: std::sync::Arc<AtomicU64>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 两个方向都归同一任务所有，不派生游离的 writer。正常半关闭发送端后仍可收尾包。
async fn drive_flow(
    replies: &mpsc::Sender<Bytes>,
    inbound: impl std::future::Future<Output = ()>,
    outbound: impl std::future::Future<Output = std::io::Result<()>>,
) {
    tokio::pin!(inbound);
    tokio::select! {
        _ = replies.closed() => {},
        _ = async {
            tokio::select! {
                _ = &mut inbound => {},
                result = outbound => { if result.is_ok() { inbound.await; } }
            }
        } => {}
    }
}

/// Proxy Flow Bridge 接口：只做逻辑处理，不接触 TUN / 不改路由。
pub trait ProxyFlowBridge: Send + Sync {
    /// 实现名（状态页展示）。
    fn name(&self) -> &'static str;
    /// 打开一条流（异步：SOCKS5 握手需要往返）。
    fn open<'a>(&'a self, req: FlowRequest) -> BoxFuture<'a, Result<Flow, FlowError>>;
    /// 当前活动流数（观测）。
    fn active_flows(&self) -> u64;
}

/// SOCKS5 客户端桥（对接本机 mixed inbound / 任意 SOCKS5 服务，无认证）。
pub struct Socks5Bridge {
    endpoint: SocketAddr,
    timeout: Duration,
    next_id: AtomicU64,
    /// 活动流数：任务在结束时递减，故用 `Arc` 共享。
    active: std::sync::Arc<AtomicU64>,
}

impl Socks5Bridge {
    pub fn new(endpoint: SocketAddr) -> Self {
        Self {
            endpoint,
            timeout: Duration::from_secs(10),
            next_id: AtomicU64::new(1),
            active: std::sync::Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
}

impl ProxyFlowBridge for Socks5Bridge {
    fn name(&self) -> &'static str {
        "socks5"
    }

    fn open<'a>(&'a self, req: FlowRequest) -> BoxFuture<'a, Result<Flow, FlowError>> {
        Box::pin(async move {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let stream = tokio::time::timeout(self.timeout, TcpStream::connect(self.endpoint))
                .await
                .map_err(|_| FlowError::Io("连接代理超时".into()))?
                .map_err(|e| FlowError::Io(format!("连接代理失败: {e}")))?;
            stream
                .set_nodelay(true)
                .map_err(|e| FlowError::Io(e.to_string()))?;
            match req.protocol {
                FlowProtocol::Tcp => self.start_tcp(id, stream, req).await,
                FlowProtocol::Udp => self.start_udp(id, stream, req).await,
            }
        })
    }

    fn active_flows(&self) -> u64 {
        self.active.load(Ordering::Relaxed)
    }
}

impl Socks5Bridge {
    /// 协商 + 拿到应答头（调用方自行消费绑定地址）。
    async fn negotiate(
        stream: &mut TcpStream,
        command: u8,
        dst: SocketAddr,
    ) -> Result<u8, FlowError> {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| FlowError::Io(e.to_string()))?;
        let mut chosen = [0u8; 2];
        stream
            .read_exact(&mut chosen)
            .await
            .map_err(|e| FlowError::Handshake(format!("读取方法协商失败: {e}")))?;
        if chosen != [0x05, 0x00] {
            return Err(FlowError::Handshake(format!(
                "代理要求不支持的认证方式: {:02x?}",
                chosen
            )));
        }
        let mut request = vec![0x05, command, 0x00];
        match dst.ip() {
            std::net::IpAddr::V4(v4) => {
                request.push(0x01);
                request.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                request.push(0x04);
                request.extend_from_slice(&v6.octets());
            }
        }
        request.extend_from_slice(&dst.port().to_be_bytes());
        stream
            .write_all(&request)
            .await
            .map_err(|e| FlowError::Io(e.to_string()))?;
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| FlowError::Handshake(format!("读取应答失败: {e}")))?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(FlowError::Handshake(format!(
                "代理拒绝请求: 版本 {} 应答码 {}",
                head[0], head[1]
            )));
        }
        Ok(head[3])
    }

    async fn start_tcp(
        &self,
        id: u64,
        mut stream: TcpStream,
        req: FlowRequest,
    ) -> Result<Flow, FlowError> {
        let atyp = Self::negotiate(&mut stream, 0x01, req.dst).await?;
        skip_bound_address(&mut stream, atyp).await?;
        let (to_proxy_tx, mut to_proxy_rx) = mpsc::channel::<Bytes>(FLOW_CHANNEL);
        let (from_proxy_tx, from_proxy_rx) = mpsc::channel::<Bytes>(FLOW_CHANNEL);
        self.active.fetch_add(1, Ordering::Relaxed);
        let guard = ActiveGuard {
            active: self.active.clone(),
        };
        tokio::spawn(async move {
            let _guard = guard;
            let (mut read_half, mut write_half) = stream.into_split();
            let writer = async {
                while let Some(chunk) = to_proxy_rx.recv().await {
                    write_half.write_all(&chunk).await?;
                }
                write_half.shutdown().await
            };
            let reader = async {
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n) = read_half.read(&mut buf).await {
                    if n == 0
                        || from_proxy_tx
                            .send(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            };
            drive_flow(&from_proxy_tx, reader, writer).await;
        });
        Ok(Flow {
            id,
            to_proxy: to_proxy_tx,
            from_proxy: from_proxy_rx,
        })
    }

    async fn start_udp(
        &self,
        id: u64,
        mut stream: TcpStream,
        req: FlowRequest,
    ) -> Result<Flow, FlowError> {
        // UDP ASSOCIATE 的 DST 用于告诉代理「谁会发 UDP」，填 0.0.0.0:0 表示任意。
        let wildcard: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let atyp = Self::negotiate(&mut stream, 0x03, wildcard).await?;
        let reply = read_bound_address(&mut stream, atyp).await?;
        // 单一中继端点：先规范化（通配应答 → 控制连接对端 IP），再校验可用性。
        // 收与发都只用这个端点（ISS-P1-10：RFC 1928 §7 源校验）。
        let relay = udp_relay_endpoint(reply, stream.peer_addr().ok())?;
        // 中继 socket 地址族跟随规范化端点（IPv6 代理回 [::] 时同样可用）。
        let local = if relay.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(local)
            .await
            .map_err(|e| FlowError::Io(format!("绑定本地 UDP 失败: {e}")))?;
        let target = req.dst;
        let (to_proxy_tx, mut to_proxy_rx) = mpsc::channel::<Bytes>(FLOW_CHANNEL);
        let (from_proxy_tx, from_proxy_rx) = mpsc::channel::<Bytes>(FLOW_CHANNEL);
        self.active.fetch_add(1, Ordering::Relaxed);
        let guard = ActiveGuard {
            active: self.active.clone(),
        };
        tokio::spawn(async move {
            let _guard = guard;
            // 应用 → 代理：加 SOCKS5 UDP 头后转发。
            let out = async {
                while let Some(chunk) = to_proxy_rx.recv().await {
                    let mut datagram = vec![0x00, 0x00, 0x00];
                    match target {
                        SocketAddr::V4(v4) => {
                            datagram.push(0x01);
                            datagram.extend_from_slice(&v4.ip().octets());
                            datagram.extend_from_slice(&v4.port().to_be_bytes());
                        }
                        SocketAddr::V6(v6) => {
                            datagram.push(0x04);
                            datagram.extend_from_slice(&v6.ip().octets());
                            datagram.extend_from_slice(&v6.port().to_be_bytes());
                        }
                    }
                    datagram.extend_from_slice(&chunk);
                    socket.send_to(&datagram, relay).await?;
                }
                Ok(())
            };
            // 代理 → 应用：剥掉 SOCKS5 UDP 头；**只接受来自 ASSOCIATE 中继地址**的报文。
            let inbound = async {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let (n, from) = match socket.recv_from(&mut buf).await {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    if !udp_source_matches(from, relay) {
                        // 源地址不符：丢弃（可能是另一端口/另一主机的伪造报文）。
                        continue;
                    }
                    let payload = match strip_udp_header(&buf[..n]) {
                        Some(payload) => payload,
                        None => continue,
                    };
                    if from_proxy_tx
                        .send(Bytes::copy_from_slice(payload))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = drive_flow(&from_proxy_tx, inbound, out) => {},
                _ = stream.read_u8() => {} // 控制连接关闭即结束关联。
            }
        });
        Ok(Flow {
            id,
            to_proxy: to_proxy_tx,
            from_proxy: from_proxy_rx,
        })
    }
}

/// 计算 UDP ASSOCIATE 应答的期望报文源（RFC 1928 §7）。
///
/// 部分代理在应答里回 `0.0.0.0`（或 `::`）表示「与 TCP 控制连接同一对端 IP」；
/// 此时用控制连接的远端 IP 替代。端口按应答值；应答端口为 0 时用实际报文源端口
/// 不受限制（仅 IP 校验）。
fn expected_udp_source(relay: SocketAddr, tcp_peer: Option<SocketAddr>) -> SocketAddr {
    let unspecified = match relay {
        SocketAddr::V4(v4) => v4.ip().is_unspecified(),
        SocketAddr::V6(v6) => v6.ip().is_unspecified(),
    };
    if !unspecified {
        return relay;
    }
    match (tcp_peer, relay) {
        (Some(peer), SocketAddr::V4(relay)) if peer.is_ipv4() => {
            let peer_ip = peer.ip();
            let peer_ip = match peer_ip {
                std::net::IpAddr::V4(ip) => ip,
                // 地址族不一致：保持原应答，交给运行时校验失败。
                std::net::IpAddr::V6(_) => return SocketAddr::V4(relay),
            };
            SocketAddr::from((peer_ip, relay.port()))
        }
        (Some(peer), SocketAddr::V6(relay)) if peer.is_ipv6() => {
            let peer_ip = peer.ip();
            let peer_ip = match peer_ip {
                std::net::IpAddr::V6(ip) => ip,
                std::net::IpAddr::V4(_) => return SocketAddr::V6(relay),
            };
            SocketAddr::from((peer_ip, relay.port()))
        }
        _ => relay,
    }
}

/// 把 UDP ASSOCIATE 应答规范化为**单一中继端点**并校验其可用性。
///
/// 通配应答（`0.0.0.0` / `::`）用 TCP 控制连接对端 IP 替代（RFC 1928 §7）；
/// 规范化后端口为 0（代理未给出可用中继端口）或地址仍为通配（无对端可解析、
/// 或应答地址族与控制连接不一致）⇒ 拒绝建立 UDP 流。收与发只用返回的端点。
fn udp_relay_endpoint(
    reply: SocketAddr,
    tcp_peer: Option<SocketAddr>,
) -> Result<SocketAddr, FlowError> {
    let relay = expected_udp_source(reply, tcp_peer);
    if relay.port() == 0 {
        return Err(FlowError::Handshake(
            "UDP ASSOCIATE 应答未提供可用中继端口".into(),
        ));
    }
    if relay.ip().is_unspecified() {
        return Err(FlowError::Handshake(
            "UDP ASSOCIATE 应答的中继地址不可用（通配且无法由控制连接对端解析）".into(),
        ));
    }
    Ok(relay)
}

/// 校验 UDP 报文源是否与期望的 ASSOCIATE 中继一致。
///
/// IP 必须相等；应答端口为 0 时不校验端口（部分代理从临时端口发送应答），
/// 否则端口也必须相等。
fn udp_source_matches(from: SocketAddr, expected: SocketAddr) -> bool {
    if from.ip() != expected.ip() {
        return false;
    }
    expected.port() == 0 || from.port() == expected.port()
}

async fn skip_bound_address(stream: &mut TcpStream, atyp: u8) -> Result<(), FlowError> {
    match atyp {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| FlowError::Handshake(e.to_string()))?;
            Ok(())
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| FlowError::Handshake(e.to_string()))?;
            Ok(())
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| FlowError::Handshake(e.to_string()))?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| FlowError::Handshake(e.to_string()))?;
            Ok(())
        }
        other => Err(FlowError::Handshake(format!("未知地址类型 {other:#x}"))),
    }
}

async fn read_bound_address(stream: &mut TcpStream, atyp: u8) -> Result<SocketAddr, FlowError> {
    match atyp {
        0x01 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| FlowError::Handshake(e.to_string()))?;
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(SocketAddr::from((
                Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]),
                port,
            )))
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| FlowError::Handshake(e.to_string()))?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&rest[..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(SocketAddr::from((std::net::Ipv6Addr::from(ip), port)))
        }
        other => Err(FlowError::Handshake(format!(
            "UDP ASSOCIATE 返回未知地址类型 {other:#x}"
        ))),
    }
}

/// 剥掉 SOCKS5 UDP 请求头（RSV RSV FRAG ATYP ADDR PORT）。
pub(crate) fn strip_udp_header(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() < 4 {
        return None;
    }
    let atyp = buf[3];
    let offset = match atyp {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => 4 + 1 + usize::from(*buf.get(4)?) + 2,
        _ => return None,
    };
    buf.get(offset..)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// mock 的 UDP ASSOCIATE 应答变体（考验客户端的规范化/拒绝逻辑）。
    #[derive(Clone, Copy, Default)]
    struct MockUdpReply {
        /// 应答地址族与 listener/中继都在 IPv6（[::1]）上。
        v6: bool,
        /// 应答 IP 用通配（0.0.0.0 / ::）代替真实中继 IP（端口仍为真实端口）。
        wildcard_ip: bool,
        /// 应答端口填 0（无可用中继端口，客户端必须拒绝）。
        port_zero: bool,
        /// 回包从中继端口之外的另一个 socket 发出（伪造源注入）。
        spoof: bool,
    }

    /// 极简 SOCKS5 服务端：无认证 + CONNECT 回显 + UDP ASSOCIATE 回显。
    async fn mock_socks5() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        mock_socks5_cfg(MockUdpReply::default()).await
    }

    async fn mock_socks5_cfg(reply: MockUdpReply) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(if reply.v6 { "[::1]:0" } else { "127.0.0.1:0" })
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                let reply = reply;
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if client.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; usize::from(head[1])];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 4];
                    if client.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let command = req[1];
                    let atyp = req[3];
                    let addr_len = match atyp {
                        0x01 => 4,
                        0x04 => 16,
                        0x03 => {
                            let mut l = [0u8; 1];
                            if client.read_exact(&mut l).await.is_err() {
                                return;
                            }
                            usize::from(l[0])
                        }
                        _ => return,
                    };
                    let mut rest = vec![0u8; addr_len + 2];
                    if client.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    if command == 0x01 {
                        // CONNECT：回 0.0.0.0:0，随后把收到的字节日志成回显。
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        let mut buf = vec![0u8; 4096];
                        loop {
                            match client.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if client.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    } else if command == 0x03 {
                        // UDP ASSOCIATE：回本地 UDP 中继地址（可按配置换成通配 IP /
                        // 0 端口 / IPv6 应答，考验客户端的规范化与拒绝逻辑）。
                        let relay =
                            UdpSocket::bind(if reply.v6 { "[::1]:0" } else { "127.0.0.1:0" })
                                .await
                                .unwrap();
                        let relay_addr = relay.local_addr().unwrap();
                        let (atyp, ip_bytes): (u8, Vec<u8>) = match (reply.v6, relay_addr) {
                            (true, SocketAddr::V6(v6)) => (
                                0x04,
                                if reply.wildcard_ip {
                                    vec![0u8; 16]
                                } else {
                                    v6.ip().octets().to_vec()
                                },
                            ),
                            (false, SocketAddr::V4(v4)) => (
                                0x01,
                                if reply.wildcard_ip {
                                    vec![0u8; 4]
                                } else {
                                    v4.ip().octets().to_vec()
                                },
                            ),
                            _ => return,
                        };
                        let port = if reply.port_zero {
                            0
                        } else {
                            relay_addr.port()
                        };
                        let mut reply_bytes = vec![0x05, 0x00, 0x00, atyp];
                        reply_bytes.extend_from_slice(&ip_bytes);
                        reply_bytes.extend_from_slice(&port.to_be_bytes());
                        let _ = client.write_all(&reply_bytes).await;
                        // spoof 模式：回包改从另一个临时端口发出（源与 ASSOCIATE
                        // 应答不符 ⇒ 桥接侧必须丢弃）。
                        let out = if reply.spoof {
                            Some(UdpSocket::bind("127.0.0.1:0").await.unwrap())
                        } else {
                            None
                        };
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            let Ok((n, from)) = relay.recv_from(&mut buf).await else {
                                break;
                            };
                            match &out {
                                Some(spoofer) => {
                                    let _ = spoofer.send_to(&buf[..n], from).await;
                                }
                                // 原样回给发送方（含 SOCKS5 UDP 头，客户端会剥掉）。
                                None => {
                                    if relay.send_to(&buf[..n], from).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    fn request(dst: SocketAddr, protocol: FlowProtocol) -> FlowRequest {
        FlowRequest {
            src: Ipv4Addr::new(10, 127, 0, 2),
            src_port: 40000,
            dst,
            protocol,
        }
    }

    #[tokio::test]
    async fn tcp_flow_round_trips_through_socks5() {
        let (addr, _server) = mock_socks5().await;
        let bridge = Socks5Bridge::new(addr);
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let mut flow = bridge.open(request(dst, FlowProtocol::Tcp)).await.unwrap();
        flow.to_proxy
            .send(Bytes::from_static(b"hello"))
            .await
            .unwrap();
        let echo = tokio::time::timeout(Duration::from_secs(3), flow.from_proxy.recv())
            .await
            .expect("echo timed out")
            .expect("channel closed");
        assert_eq!(&echo[..], b"hello");
        assert_eq!(bridge.active_flows(), 1);
        drop(flow);
    }

    #[tokio::test]
    async fn udp_flow_round_trips_through_socks5() {
        let (addr, _server) = mock_socks5().await;
        let bridge = Socks5Bridge::new(addr);
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut flow = bridge.open(request(dst, FlowProtocol::Udp)).await.unwrap();
        flow.to_proxy
            .send(Bytes::from_static(b"dns"))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), flow.from_proxy.recv())
            .await
            .expect("udp reply timed out")
            .expect("channel closed");
        assert_eq!(&reply[..], b"dns");
    }

    #[tokio::test]
    async fn unreachable_proxy_reports_io_error() {
        // 端口 1 基本不会有人监听。
        let bridge = Socks5Bridge::new("127.0.0.1:1".parse().unwrap())
            .with_timeout(Duration::from_millis(500));
        let err = bridge
            .open(request("1.1.1.1:80".parse().unwrap(), FlowProtocol::Tcp))
            .await
            .unwrap_err();
        assert!(matches!(err, FlowError::Io(_)), "got {err:?}");
    }

    #[test]
    fn expected_udp_source_resolves_wildcard_via_tcp_peer() {
        let tcp_peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        // 代理应答 0.0.0.0:1080 ⇒ 期望源应为 TCP 对端 IP + 应答端口。
        let expected = expected_udp_source("0.0.0.0:1080".parse().unwrap(), Some(tcp_peer));
        assert_eq!(expected, "127.0.0.1:1080".parse().unwrap());
        // 代理应答明确地址 ⇒ 原样使用。
        let expected = expected_udp_source("192.168.1.9:1080".parse().unwrap(), Some(tcp_peer));
        assert_eq!(expected, "192.168.1.9:1080".parse().unwrap());
        // TCP 对端不可得且应答为通配 ⇒ 退回应答值（仅端口/族校验）。
        let expected = expected_udp_source("0.0.0.0:0".parse().unwrap(), None);
        assert_eq!(expected, "0.0.0.0:0".parse().unwrap());
    }

    #[test]
    fn udp_source_matches_rejects_foreign_sources() {
        let expected: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        assert!(udp_source_matches(
            "127.0.0.1:1080".parse().unwrap(),
            expected
        ));
        // 端口不同 ⇒ 拒绝。
        assert!(!udp_source_matches(
            "127.0.0.1:9999".parse().unwrap(),
            expected
        ));
        // IP 不同 ⇒ 拒绝（局域网另一台主机注入）。
        assert!(!udp_source_matches(
            "192.168.1.50:1080".parse().unwrap(),
            expected
        ));
        // 应答端口为 0 ⇒ 仅 IP 校验。
        let expected: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert!(udp_source_matches(
            "127.0.0.1:55555".parse().unwrap(),
            expected
        ));
        assert!(!udp_source_matches(
            "127.0.0.2:55555".parse().unwrap(),
            expected
        ));
    }

    /// ISS-P1-10 回归：来自**非 ASSOCIATE 中继地址**的 UDP 报文必须被丢弃，
    /// 合法中继报文正常送达。
    #[tokio::test]
    async fn udp_flow_drops_spoofed_source() {
        // "spoof" 模式：UDP ASSOCIATE 应答一个中继地址，但回包从一个**不同端口**的
        // socket 发出 ⇒ 模拟未经校验的注入源。
        let (addr, _server) = mock_socks5_cfg(MockUdpReply {
            spoof: true,
            ..MockUdpReply::default()
        })
        .await;
        let bridge = Socks5Bridge::new(addr);
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut flow = bridge.open(request(dst, FlowProtocol::Udp)).await.unwrap();
        flow.to_proxy
            .send(Bytes::from_static(b"spoofed"))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_millis(800), flow.from_proxy.recv()).await;
        assert!(
            reply.is_err() || reply.unwrap().is_none(),
            "伪造源的 UDP 报文不得进入转发通道"
        );
    }

    /// 单一中继端点：通配应答规范化 + 无可用端口 / 不可解析通配拒绝。
    #[test]
    fn udp_relay_endpoint_normalizes_wildcards_and_rejects_unusable() {
        let peer4: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let peer6: SocketAddr = "[::1]:50000".parse().unwrap();
        // 通配 v4 + 对端 → 对端 IP + 应答端口。
        assert_eq!(
            udp_relay_endpoint("0.0.0.0:1080".parse().unwrap(), Some(peer4)).unwrap(),
            "127.0.0.1:1080".parse::<SocketAddr>().unwrap()
        );
        // 通配 v6 + v6 对端 → 同理。
        assert_eq!(
            udp_relay_endpoint("[::]:1080".parse().unwrap(), Some(peer6)).unwrap(),
            "[::1]:1080".parse::<SocketAddr>().unwrap()
        );
        // 明确应答原样可用。
        assert_eq!(
            udp_relay_endpoint("192.168.1.9:1080".parse().unwrap(), Some(peer4)).unwrap(),
            "192.168.1.9:1080".parse::<SocketAddr>().unwrap()
        );
        // 端口 0 → 拒绝（无可用中继端口）。
        assert!(udp_relay_endpoint("0.0.0.0:0".parse().unwrap(), Some(peer4)).is_err());
        assert!(udp_relay_endpoint("127.0.0.1:0".parse().unwrap(), Some(peer4)).is_err());
        // 通配且无对端可解析 → 拒绝。
        assert!(udp_relay_endpoint("0.0.0.0:1080".parse().unwrap(), None).is_err());
        // 地址族不一致（应答与控制连接族不同）→ 拒绝。
        assert!(udp_relay_endpoint("[::]:1080".parse().unwrap(), Some(peer4)).is_err());
        assert!(udp_relay_endpoint("0.0.0.0:1080".parse().unwrap(), Some(peer6)).is_err());
    }

    /// 通配应答（0.0.0.0:<真实端口>）经规范化后必须同样能完成收发回环。
    #[tokio::test]
    async fn udp_flow_normalizes_wildcard_v4_reply() {
        let (addr, _server) = mock_socks5_cfg(MockUdpReply {
            wildcard_ip: true,
            ..MockUdpReply::default()
        })
        .await;
        let bridge = Socks5Bridge::new(addr);
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut flow = bridge.open(request(dst, FlowProtocol::Udp)).await.unwrap();
        flow.to_proxy
            .send(Bytes::from_static(b"wild"))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), flow.from_proxy.recv())
            .await
            .expect("udp reply timed out")
            .expect("channel closed");
        assert_eq!(&reply[..], b"wild");
    }

    /// IPv6 通配应答（[::]:<真实端口>，控制连接在 [::1] 上）同样兼容。
    #[tokio::test]
    async fn udp_flow_round_trips_via_ipv6_wildcard_reply() {
        let (addr, _server) = mock_socks5_cfg(MockUdpReply {
            v6: true,
            wildcard_ip: true,
            ..MockUdpReply::default()
        })
        .await;
        let bridge = Socks5Bridge::new(addr);
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut flow = bridge.open(request(dst, FlowProtocol::Udp)).await.unwrap();
        flow.to_proxy
            .send(Bytes::from_static(b"wild6"))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), flow.from_proxy.recv())
            .await
            .expect("udp reply timed out")
            .expect("channel closed");
        assert_eq!(&reply[..], b"wild6");
    }

    /// 应答端口为 0（无可用中继端口）⇒ open 必须拒绝，不建立半可用流。
    #[tokio::test]
    async fn udp_associate_reply_without_usable_port_is_rejected() {
        let (addr, _server) = mock_socks5_cfg(MockUdpReply {
            port_zero: true,
            ..MockUdpReply::default()
        })
        .await;
        let bridge = Socks5Bridge::new(addr);
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let err = bridge
            .open(request(dst, FlowProtocol::Udp))
            .await
            .unwrap_err();
        assert!(matches!(err, FlowError::Handshake(_)), "got {err:?}");
    }

    async fn wait_active_zero(bridge: &Socks5Bridge) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while bridge.active_flows() != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "drop 后 active 计数未归零"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 关闭 flow 必须中止搬运任务、释放控制连接 / 中继 socket 并递减 active 计数。
    #[tokio::test]
    async fn dropping_flow_releases_task_and_active_count() {
        let (addr, _server) = mock_socks5().await;
        let bridge = Socks5Bridge::new(addr);
        let tcp: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let flow = bridge.open(request(tcp, FlowProtocol::Tcp)).await.unwrap();
        assert_eq!(bridge.active_flows(), 1);
        drop(flow);
        wait_active_zero(&bridge).await;

        let udp: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let flow = bridge.open(request(udp, FlowProtocol::Udp)).await.unwrap();
        assert_eq!(bridge.active_flows(), 1);
        drop(flow);
        wait_active_zero(&bridge).await;
    }

    #[test]
    fn udp_header_is_stripped_for_all_address_types() {
        let ipv4 = [0, 0, 0, 1, 1, 1, 1, 1, 0, 53, b'x'];
        assert_eq!(strip_udp_header(&ipv4), Some(&b"x"[..]));
        let mut ipv6 = vec![0, 0, 0, 4];
        ipv6.extend_from_slice(&[0u8; 16]);
        ipv6.extend_from_slice(&53u16.to_be_bytes());
        ipv6.push(b'y');
        assert_eq!(strip_udp_header(&ipv6), Some(&b"y"[..]));
        let domain = [0, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80, b'z'];
        assert_eq!(strip_udp_header(&domain), Some(&b"z"[..]));
        assert_eq!(strip_udp_header(&[0, 0]), None);
    }
}
