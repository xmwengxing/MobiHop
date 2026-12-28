//! RD2 传输层：QUIC（`quinn` + `rustls/ring` + SPKI pin）与 TCP+TLS 回退。
//!
//! - QUIC 模式：
//!   - 双向可靠控制流（长度前缀 JSON，上限 64 KiB）；
//!   - 视频帧优先走 QUIC datagram（`frag::fragment`，单包 ≤ 1200B，无队头阻塞）；
//!   - 超大关键帧（超过 `frag::max_frame_bytes()` ≈ 75 KiB）自动走独立单向流，避免首帧 IDR 被丢弃。
//! - TCP+TLS 模式：
//!   - 复用同一每会话证书与 SPKI pin，单流按 `chan(1) | len(4) | payload` 复用控制与视频。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig, VarInt};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroize;

use crate::frag::Reassembler;
use crate::session::{
    format_spki_pin, ControlMsg, EphemeralCert, SpkiPinVerifier, TofuCertVerifier, ALPN_MRD1,
    MAX_CONTROL_MSG_BYTES,
};

/// 传输模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    Quic,
    Tcp,
}

impl TransportMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TransportMode::Quic => "quic",
            TransportMode::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "quic" => Some(Self::Quic),
            "tcp" => Some(Self::Tcp),
            _ => None,
        }
    }
}

/// 在线传输的视频帧（重组后的完整 Annex-B 帧）。
#[derive(Debug, Clone)]
pub struct WireVideoFrame {
    pub frame_id: u32,
    pub keyframe: bool,
    pub pts_us: u64,
    /// RD21.20：宿主 sink 入队时刻（epoch ms），写端据此量队列等待延迟喂 ABR；0=未标注。
    pub enqueued_ms: u64,
    pub data: Vec<u8>,
}

/// epoch 毫秒（供 sink 打入队戳 / 写端量队列延迟）。
pub(crate) fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const CHAN_CONTROL: u8 = 1;
const CHAN_VIDEO: u8 = 2;
const MAX_VIDEO_FRAME_BYTES: usize = 4 * 1024 * 1024; // 4 MiB 安全上限
/// `queue_delay_ms` 尚未采集到任何样本时的哨兵值（区分真实 `0 ms` 局域网延迟与无样本）。
pub const QUEUE_DELAY_UNSET: u32 = u32::MAX;

fn update_queue_delay_ema(slot: &AtomicU32, wait_ms: u32) {
    let wait = wait_ms.min(QUEUE_DELAY_UNSET - 1);
    let cur = slot.load(Ordering::Relaxed);
    let next = if cur == QUEUE_DELAY_UNSET {
        wait
    } else {
        (cur.saturating_mul(7).saturating_add(wait).saturating_add(4)) / 8
    };
    slot.store(next.min(QUEUE_DELAY_UNSET - 1), Ordering::Relaxed);
}

#[allow(deprecated)]
pub fn server_tls_config(cert: &EphemeralCert) -> Result<rustls::ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls13 server builder: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der.clone()], cert.private_key())
        .map_err(|e| format!("server cert: {e}"))?;
    cfg.alpn_protocols = vec![ALPN_MRD1.to_vec()];
    Ok(cfg)
}

#[allow(deprecated)]
pub fn client_tls_config(expected_spki: [u8; 32]) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls13 client builder: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(SpkiPinVerifier::new(expected_spki))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_MRD1.to_vec()];
    Ok(cfg)
}

#[allow(clippy::type_complexity, deprecated)]
pub fn client_tls_config_tofu() -> Result<
    (
        rustls::ClientConfig,
        Arc<std::sync::Mutex<Option<[u8; 32]>>>,
    ),
    String,
> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (verifier, captured) = TofuCertVerifier::new();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls13 client builder: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_MRD1.to_vec()];
    Ok((cfg, captured))
}

fn quic_transport_config() -> Arc<TransportConfig> {
    let mut tc = TransportConfig::default();
    tc.keep_alive_interval(Some(Duration::from_secs(5)));
    tc.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .expect("valid idle timeout"),
    ));
    // 低延迟流控调优（避免单向流大窗口造成数秒缓冲膨胀同时掩盖 Ping 6ms）：
    // - 32 Mbps @ 6ms RTT BDP 仅 24 KB，100 Mbps @ 20ms RTT BDP 为 250 KB；
    // - 将单流接收窗口收紧到 256 KiB、发送窗口 512 KiB、总接收窗口 1 MiB，
    //   在保障高码率吞吐的同时将最坏单流队列积压压低 4×–8×；
    // - datagram 收发缓冲维持 4 MiB，供显式 Datagram 实验模式承受大关键帧突发。
    tc.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    tc.datagram_send_buffer_size(4 * 1024 * 1024);
    tc.max_concurrent_uni_streams(VarInt::from_u32(128));
    tc.receive_window(VarInt::from_u32(1024 * 1024));
    tc.stream_receive_window(VarInt::from_u32(256 * 1024));
    tc.send_window(512 * 1024);
    Arc::new(tc)
}

/// 长度前缀 JSON 写入（可靠控制流）。
pub async fn write_control<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &ControlMsg,
) -> Result<(), String> {
    let bytes = zeroize::Zeroizing::new(
        serde_json::to_vec(msg).map_err(|e| format!("encode control: {e}"))?,
    );
    if bytes.len() > MAX_CONTROL_MSG_BYTES {
        return Err("control message exceeds 64 KiB".into());
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|e| format!("write control len: {e}"))?;
    w.write_all(bytes.as_slice())
        .await
        .map_err(|e| format!("write control body: {e}"))?;
    w.flush().await.map_err(|e| format!("flush control: {e}"))?;
    Ok(())
}

/// 长度前缀 JSON 读取（可靠控制流）。
pub async fn read_control<R: AsyncRead + Unpin>(r: &mut R) -> Result<ControlMsg, String> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("read control len: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_MSG_BYTES {
        return Err(format!("invalid control length: {len}"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| format!("read control body: {e}"))?;
    let parsed = serde_json::from_slice(&buf).map_err(|e| format!("decode control: {e}"));
    // RD20：控制帧里可能带凭据（访问密码 / 操作系统账号口令）——解析完立刻清零原始缓冲，
    // 避免明文口令滞留在堆内存里等被复用。
    buf.zeroize();
    parsed
}

/// 已建立连接后的统一双向通道（Host 与 Viewer 共用）。
pub struct PeerChannel {
    pub ctrl_tx: mpsc::Sender<ControlMsg>,
    pub ctrl_rx: mpsc::Receiver<ControlMsg>,
    pub video_tx: mpsc::Sender<WireVideoFrame>,
    pub video_rx: mpsc::Receiver<WireVideoFrame>,
    /// 当接收端因 datagram 丢片丢弃帧时触发（供 Viewer 自动请求关键帧）。
    pub lost_rx: mpsc::Receiver<u64>,
    /// RD18：视频发送侧的错误计数（datagram `TooLarge` / 不支持等触发回落单向流）。
    /// Host 侧据此强制关键帧并纳入拥塞判据——以前这类失败是**完全静默**的。
    pub video_send_errors: Arc<AtomicU64>,
    /// RD21.13：发送整形码率（bps，0=不整形）。Host 侧与 ABR 控制对象共享同一 Arc，
    /// datagram 发送任务按 2.5× 目标码率令牌桶限速，避免整帧分片瞬间齐发冲垮
    /// QUIC/TUN 队列造成丢片马赛克。
    pub video_bitrate_bps: Arc<AtomicU32>,
    /// Wave 4：传输整形使用的「总预算码率」（含 FEC 冗余）。
    /// 与 `video_bitrate_bps`（扣除 FEC 后的编码器净媒体码率）分离，避免对已扣减的净码率再次扣减。
    pub transport_bitrate_bps: Arc<AtomicU32>,
    /// Phase 2：动态 RS FEC 每 8 分片块校验片数（0/1/2），由 Host FEC 控制器更新。
    pub fec_parity: Arc<AtomicU32>,
    /// RD21.15：诊断计数——成功发出的数据报数（TCP 模式计视频帧）。
    pub datagrams_sent: Arc<AtomicU64>,
    /// RD21.15：诊断计数——收到的数据报数（TCP 模式计视频帧）。
    pub datagrams_received: Arc<AtomicU64>,
    /// RD21.20：写端队列等待延迟 EMA（ms，TCP 模式恒 0）；ABR 队列延迟探针信号源。
    pub queue_delay_ms: Arc<AtomicU32>,
    pub peer_addr: SocketAddr,
    pub mode: TransportMode,
}

/// Host 侧监听器（QUIC 或 TCP+TLS）。
pub enum Listener {
    Quic {
        endpoint: Endpoint,
        local_addr: SocketAddr,
        /// 由常驻接受任务投递已握手的连接；调用方取消 `accept()` 不会打断进行中的 QUIC 握手。
        accepted_rx: tokio::sync::Mutex<mpsc::Receiver<Result<PeerChannel, String>>>,
        accept_loop: tokio::task::AbortHandle,
    },
    Tcp {
        local_addr: SocketAddr,
        /// 由后台常驻 accept 任务完成 TLS 握手后投递；调用方 250ms 轮询取消不会打断握手。
        accepted_rx: tokio::sync::Mutex<mpsc::Receiver<Result<PeerChannel, String>>>,
        accept_loop: tokio::task::AbortHandle,
    },
}

impl Drop for Listener {
    fn drop(&mut self) {
        match self {
            Listener::Quic {
                endpoint,
                accept_loop,
                ..
            } => {
                accept_loop.abort();
                endpoint.close(VarInt::from_u32(0), b"host_stopped");
            }
            Listener::Tcp { accept_loop, .. } => {
                accept_loop.abort();
            }
        }
    }
}

impl Listener {
    pub async fn bind(
        mode: TransportMode,
        bind_addr: SocketAddr,
        cert: &EphemeralCert,
    ) -> Result<Self, String> {
        let tls = server_tls_config(cert)?;
        match mode {
            TransportMode::Quic => {
                let quic_crypto = QuicServerConfig::try_from(tls)
                    .map_err(|e| format!("quic server config: {e}"))?;
                let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
                server_cfg.transport_config(quic_transport_config());
                let endpoint = Endpoint::server(server_cfg, bind_addr)
                    .map_err(|e| format!("bind quic {bind_addr}: {e}"))?;
                let local_addr = endpoint
                    .local_addr()
                    .map_err(|e| format!("quic local_addr: {e}"))?;
                let (accepted_tx, accepted_rx) = mpsc::channel::<Result<PeerChannel, String>>(4);
                let accept_endpoint = endpoint.clone();
                let accept_loop = tokio::spawn(async move {
                    let handshake_slots = Arc::new(tokio::sync::Semaphore::new(16));
                    while let Some(incoming) = accept_endpoint.accept().await {
                        let Ok(permit) = handshake_slots.clone().acquire_owned().await else {
                            break;
                        };
                        let tx = accepted_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let result = match tokio::time::timeout(Duration::from_secs(5), async {
                                let conn = incoming
                                    .await
                                    .map_err(|e| format!("quic accept handshake: {e}"))?;
                                let peer_addr = conn.remote_address();
                                let (send, recv) = conn
                                    .accept_bi()
                                    .await
                                    .map_err(|e| format!("quic accept control bi: {e}"))?;
                                Ok(spawn_quic_pumps(conn, send, recv, peer_addr))
                            })
                            .await
                            {
                                Ok(r) => r,
                                Err(_) => Err("quic accept handshake timeout".to_string()),
                            };
                            let _ = tx.send(result).await;
                        });
                    }
                })
                .abort_handle();
                Ok(Listener::Quic {
                    endpoint,
                    local_addr,
                    accepted_rx: tokio::sync::Mutex::new(accepted_rx),
                    accept_loop,
                })
            }
            TransportMode::Tcp => {
                let listener = TcpListener::bind(bind_addr)
                    .await
                    .map_err(|e| format!("bind tcp {bind_addr}: {e}"))?;
                let local_addr = listener
                    .local_addr()
                    .map_err(|e| format!("tcp local_addr: {e}"))?;
                let acceptor = TlsAcceptor::from(Arc::new(tls));
                let (accepted_tx, accepted_rx) = mpsc::channel::<Result<PeerChannel, String>>(4);
                let handshake_slots = Arc::new(tokio::sync::Semaphore::new(16));
                let accept_loop = tokio::spawn(async move {
                    loop {
                        let Ok((stream, peer_addr)) = listener.accept().await else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        let Ok(permit) = handshake_slots.clone().acquire_owned().await else {
                            break;
                        };
                        let acceptor = acceptor.clone();
                        let tx = accepted_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let result = match tokio::time::timeout(
                                Duration::from_secs(5),
                                acceptor.accept(stream),
                            )
                            .await
                            {
                                Ok(Ok(tls_stream)) => Ok(spawn_tcp_pumps(tls_stream, peer_addr)),
                                Ok(Err(e)) => Err(format!("tcp tls accept: {e}")),
                                Err(_) => Err("tcp tls accept timeout".to_string()),
                            };
                            let _ = tx.send(result).await;
                        });
                    }
                })
                .abort_handle();
                Ok(Listener::Tcp {
                    local_addr,
                    accepted_rx: tokio::sync::Mutex::new(accepted_rx),
                    accept_loop,
                })
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        match self {
            Listener::Quic { local_addr, .. } | Listener::Tcp { local_addr, .. } => *local_addr,
        }
    }

    pub fn mode(&self) -> TransportMode {
        match self {
            Listener::Quic { .. } => TransportMode::Quic,
            Listener::Tcp { .. } => TransportMode::Tcp,
        }
    }

    /// 接受一个入站连接并建立控制+视频通道。
    pub async fn accept(&self) -> Result<PeerChannel, String> {
        match self {
            Listener::Quic { accepted_rx, .. } | Listener::Tcp { accepted_rx, .. } => {
                let mut rx = accepted_rx.lock().await;
                rx.recv()
                    .await
                    .ok_or_else(|| "accept loop closed".to_string())?
            }
        }
    }
}

/// Viewer 侧连接到 Host（自动校验 SPKI pin，不匹配立即断开，绝不发送 token）。
pub async fn connect(
    mode: TransportMode,
    addr: SocketAddr,
    expected_spki: [u8; 32],
) -> Result<PeerChannel, String> {
    let (ch, _) = connect_direct(mode, addr, Some(expected_spki)).await?;
    Ok(ch)
}

/// RD14：支持 SPKI Pin（邀请串模式）或 TOFU（同网直连 + 密码模式）的连接入口，同时返回对端 SPKI 指纹。
pub async fn connect_direct(
    mode: TransportMode,
    addr: SocketAddr,
    expected_spki: Option<[u8; 32]>,
) -> Result<(PeerChannel, String), String> {
    let (tls, captured) = match expected_spki {
        Some(pin) => (client_tls_config(pin)?, None),
        None => {
            let (cfg, cap) = client_tls_config_tofu()?;
            (cfg, Some(cap))
        }
    };
    // 整体连接硬超时：对端未开被控 / 不可达时 QUIC 会黑洞重试（idle 30s），
    // 而调用方（companion 单线程 RPC）不能无限堵——8 秒给出明确失败。
    let channel = tokio::time::timeout(Duration::from_secs(8), async {
        match mode {
            TransportMode::Quic => {
                let bind_ip = if addr.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                let mut endpoint = Endpoint::client(bind_ip.parse().unwrap())
                    .map_err(|e| format!("quic client endpoint: {e}"))?;
                let quic_crypto = QuicClientConfig::try_from(tls)
                    .map_err(|e| format!("quic client config: {e}"))?;
                let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
                client_cfg.transport_config(quic_transport_config());
                endpoint.set_default_client_config(client_cfg);

                let conn = endpoint
                    .connect(addr, "mobihop-rd.local")
                    .map_err(|e| format!("quic connect init: {e}"))?
                    .await
                    .map_err(|e| format!("quic connect/tls: {e}"))?;
                let (send, recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| format!("quic open control bi: {e}"))?;
                Ok::<PeerChannel, String>(spawn_quic_pumps(conn, send, recv, addr))
            }
            TransportMode::Tcp => {
                let stream = TcpStream::connect(addr)
                    .await
                    .map_err(|e| format!("tcp connect {addr}: {e}"))?;
                let _ = stream.set_nodelay(true);
                let connector = TlsConnector::from(Arc::new(tls));
                let sni = ServerName::try_from("mobihop-rd.local").unwrap();
                let tls_stream = connector
                    .connect(sni, stream)
                    .await
                    .map_err(|e| format!("tcp tls connect: {e}"))?;
                Ok::<PeerChannel, String>(spawn_tcp_pumps(tls_stream, addr))
            }
        }
    })
    .await
    .map_err(|_| {
        "connect_failed: timed out after 8s (peer unreachable or RD host not running)".to_string()
    })??;
    let fp = if let Some(pin) = expected_spki {
        format_spki_pin(&pin)
    } else if let Some(cap) = captured {
        cap.lock()
            .unwrap()
            .map(|d| format_spki_pin(&d))
            .unwrap_or_default()
    } else {
        String::new()
    };
    Ok((channel, fp))
}

fn is_pure_mouse_move(msg: &ControlMsg) -> bool {
    matches!(
        msg,
        ControlMsg::Input { events }
            if events.len() == 1 && matches!(events[0], crate::input::InputEvent::MouseMove { .. })
    )
}

fn pure_mouse_move_rel(msg: &ControlMsg) -> Option<(i32, i32)> {
    match msg {
        ControlMsg::Input { events } if events.len() == 1 => match events[0] {
            crate::input::InputEvent::MouseMoveRel { dx, dy } => Some((dx, dy)),
            _ => None,
        },
        _ => None,
    }
}

fn control_msg_priority(msg: &ControlMsg) -> u8 {
    match msg {
        ControlMsg::Input { .. } | ControlMsg::ReleaseAll => 0,
        ControlMsg::CursorShape { .. } | ControlMsg::Ping { .. } | ControlMsg::Pong { .. } => 1,
        ControlMsg::FileUploadBegin { .. }
        | ControlMsg::FileUploadChunk { .. }
        | ControlMsg::FileUploadFinish { .. }
        | ControlMsg::FileTransferCancel { .. }
        | ControlMsg::FileDownloadRequest { .. }
        | ControlMsg::FileDownloadChunk { .. } => 3,
        _ => 2,
    }
}

/// 批量重排并合并待发控制消息：输入/光标优先于大块文件传输与音频，同时合并连续纯 MouseMove 仅保留最新坐标，
/// 并把连续纯 MouseMoveRel 按轴求和（单轴超出 ±2000 时另起一条，与宿主注入端 clamp(-2000, 2000) 保持一致）。
fn prioritize_and_coalesce_controls(batch: Vec<ControlMsg>) -> Vec<ControlMsg> {
    if batch.len() <= 1 {
        return batch;
    }
    let mut coalesced: Vec<ControlMsg> = Vec::with_capacity(batch.len());
    for msg in batch {
        if is_pure_mouse_move(&msg) && coalesced.last().is_some_and(is_pure_mouse_move) {
            *coalesced.last_mut().unwrap() = msg;
        } else if let (Some((pdx, pdy)), Some((dx, dy))) = (
            coalesced.last().and_then(pure_mouse_move_rel),
            pure_mouse_move_rel(&msg),
        ) {
            let sx = pdx.saturating_add(dx);
            let sy = pdy.saturating_add(dy);
            if sx.unsigned_abs() <= 2000 && sy.unsigned_abs() <= 2000 {
                *coalesced.last_mut().unwrap() = ControlMsg::Input {
                    events: vec![crate::input::InputEvent::MouseMoveRel { dx: sx, dy: sy }],
                };
            } else {
                coalesced.push(msg);
            }
        } else {
            coalesced.push(msg);
        }
    }
    // 稳定排序保持同类消息严格有序（如按键按下/抬起、文件分块顺序），同时让输入插队至大块文件之前。
    coalesced.sort_by_key(control_msg_priority);
    coalesced
}

fn spawn_quic_pumps(
    conn: quinn::Connection,
    mut ctrl_send: quinn::SendStream,
    mut ctrl_recv: quinn::RecvStream,
    peer_addr: SocketAddr,
) -> PeerChannel {
    let (ctrl_tx, mut ctrl_out_rx) = mpsc::channel::<ControlMsg>(256);
    let (ctrl_in_tx, ctrl_rx) = mpsc::channel::<ControlMsg>(256);
    let (video_tx, mut video_out_rx) = mpsc::channel::<WireVideoFrame>(16);
    let (video_in_tx, video_rx) = mpsc::channel::<WireVideoFrame>(8);
    let (lost_tx, lost_rx) = mpsc::channel::<u64>(8);
    let video_send_errors = Arc::new(AtomicU64::new(0));
    let fec_parity = Arc::new(AtomicU32::new(0));
    let fec_parity_send = fec_parity.clone();

    // 控制流设为最高 QUIC 调度优先级（10 > 视频流默认 0），保证键鼠输入与光标形状绝不被大关键帧堵住。
    let _ = ctrl_send.set_priority(10);

    // 控制发送（带输入优先调度 + 纯 MouseMove 最新坐标合并）
    tokio::spawn(async move {
        'ctrl_send: while let Some(first) = ctrl_out_rx.recv().await {
            let mut batch = vec![first];
            while batch.len() < 32 {
                match ctrl_out_rx.try_recv() {
                    Ok(next) => batch.push(next),
                    Err(_) => break,
                }
            }
            for msg in prioritize_and_coalesce_controls(batch) {
                if !matches!(
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        write_control(&mut ctrl_send, &msg)
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    break 'ctrl_send;
                }
            }
        }
        // 接收任务已可提前退出；保留最后一个连接引用，直到拒绝/停止消息获确认。
        if ctrl_send.finish().is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(2), ctrl_send.stopped()).await;
        }
    });

    // 控制接收
    tokio::spawn(async move {
        while let Ok(msg) = tokio::select! {
            _ = ctrl_in_tx.closed() => return,
            msg = read_control(&mut ctrl_recv) => msg,
        } {
            if ctrl_in_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    // 视频发送（RD21.16 止损线方案）：全可靠单向流顺序写。
    // 实测组网隧道数据报丢失随速率升至 13-47%，datagram+FEC 在运动期不可用；
    // 可靠流靠重传+拥塞控制适配路径——完整帧按序到达，代价是延迟随丢包上升。
    // 写超时/出错 → 关流重开并丢弃本帧（接收端按 frame_id 跳号触发关键帧恢复）。
    let conn_send = conn.clone();
    let send_errors = video_send_errors.clone();
    let qmode = QuicVideoMode::from_env();
    let video_bitrate_bps = Arc::new(AtomicU32::new(0));
    let transport_bitrate_bps = Arc::new(AtomicU32::new(0));
    let transport_bitrate_task = transport_bitrate_bps.clone();
    let datagrams_sent = Arc::new(AtomicU64::new(0));
    let datagrams_sent_task = datagrams_sent.clone();
    let datagrams_received = Arc::new(AtomicU64::new(0));
    let queue_delay_ms = Arc::new(AtomicU32::new(QUEUE_DELAY_UNSET));
    let queue_delay_task = queue_delay_ms.clone();
    tokio::spawn(async move {
        let mut uni: Option<quinn::SendStream> = None;
        let budget_ms = video_latency_budget_ms();
        let mut awaiting_keyframe = false;
        let mut next_pace_at = tokio::time::Instant::now();
        let mut last_slow_log_ms = 0u64;
        while let Some(first) = video_out_rx.recv().await {
            let mut batch: Vec<WireVideoFrame> = vec![first];
            while batch.len() <= 16 {
                match video_out_rx.try_recv() {
                    Ok(next) => batch.push(next),
                    Err(_) => break,
                }
            }
            if awaiting_keyframe {
                if let Some(pos) = batch.iter().rposition(|f| f.keyframe) {
                    if pos > 0 {
                        send_errors.fetch_add(pos as u64, Ordering::Relaxed);
                        batch.drain(..pos);
                    }
                    awaiting_keyframe = false;
                } else {
                    send_errors.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    continue;
                }
            }
            let pruned = prune_expired_frames(&mut batch, now_epoch_ms(), budget_ms);
            if pruned > 0 {
                send_errors.fetch_add(pruned, Ordering::Relaxed);
                let now_log = now_epoch_ms();
                if now_log.saturating_sub(last_slow_log_ms) >= 2000 {
                    last_slow_log_ms = now_log;
                    crate::log_diag(&format!(
                        "[rd-transport] pruned {pruned} expired video frame(s) budget_ms={budget_ms} qd_ms={}",
                        queue_delay_task.load(Ordering::Relaxed)
                    ));
                }
                if batch.is_empty() {
                    // 整段过期 P 帧链已清空，跨批阻断同 GOP 后续孤立 P 帧，直至新关键帧到达。
                    awaiting_keyframe = true;
                    continue;
                }
            }
            for frame in batch {
                if awaiting_keyframe {
                    if !frame.keyframe {
                        send_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    awaiting_keyframe = false;
                }
                // 先记录写前排队耗时；发送完成后再用「入队 → 写入完成」总驻留耗时覆盖 EMA，
                // 把 QUIC 流控/拥塞反压阻塞时间也纳入 ABR 信号（避免 write_all 卡数秒而 qd 报 0ms）。
                let pre_wait_ms = if frame.enqueued_ms > 0 {
                    now_epoch_ms().saturating_sub(frame.enqueued_ms) as u32
                } else {
                    0
                };
                if qmode != QuicVideoMode::SingleUniStream && frame.enqueued_ms > 0 {
                    update_queue_delay_ema(&queue_delay_task, pre_wait_ms);
                }
                // Phase 4：大帧微突发平滑 Pacing（按 2.2× 总预算码率，仅对 >24 KiB 大关键帧/大运动帧生效，
                // 上限 35ms，防止单帧突发打爆 TUN/Wi-Fi 发送队列；普通小 P 帧零等待直发）。
                let rate_bps = transport_bitrate_task.load(Ordering::Relaxed);
                if rate_bps > 0 && frame.data.len() > 24 * 1024 {
                    let now_t = tokio::time::Instant::now();
                    if next_pace_at > now_t {
                        tokio::time::sleep_until(next_pace_at).await;
                    }
                    let pace_secs =
                        ((frame.data.len() as f64 * 8.0) / (rate_bps as f64 * 2.2)).min(0.035);
                    next_pace_at = tokio::time::Instant::now() + Duration::from_secs_f64(pace_secs);
                }
                let mut hdr = [0u8; 17];
                hdr[0] = u8::from(frame.keyframe);
                hdr[1..5].copy_from_slice(&frame.frame_id.to_be_bytes());
                hdr[5..13].copy_from_slice(&frame.pts_us.to_be_bytes());
                hdr[13..17].copy_from_slice(&(frame.data.len() as u32).to_be_bytes());

                match qmode {
                    QuicVideoMode::PerFrameCancelableStream => {
                        let Ok(Ok(mut stream)) =
                            tokio::time::timeout(Duration::from_secs(2), conn_send.open_uni())
                                .await
                        else {
                            send_errors.fetch_add(1, Ordering::Relaxed);
                            awaiting_keyframe = true;
                            break;
                        };
                        let frame_budget = if frame.keyframe {
                            Duration::from_secs(3)
                        } else {
                            Duration::from_millis((budget_ms * 2).clamp(200, 1500))
                        };
                        let write_res = tokio::time::timeout(frame_budget, async {
                            stream.write_all(&hdr).await?;
                            stream.write_all(&frame.data).await?;
                            let _ = stream.finish();
                            Ok::<(), quinn::WriteError>(())
                        })
                        .await;
                        match write_res {
                            Ok(Ok(())) => {
                                datagrams_sent_task.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {
                                let _ = stream.reset(0u32.into());
                                send_errors.fetch_add(1, Ordering::Relaxed);
                                awaiting_keyframe = true;
                            }
                        }
                    }
                    QuicVideoMode::Datagram => {
                        let mtu = conn_send
                            .max_datagram_size()
                            .unwrap_or(crate::frag::MAX_DATAGRAM);
                        let qd = queue_delay_task.load(Ordering::Relaxed);
                        let congested = qd != QUEUE_DELAY_UNSET && qd >= 80;
                        // Wave 4：FEC 单一真源 = Host 侧 DynamicFecController（`fec_parity`）。
                        // 这里只做拥塞期闸门（拥塞时关闭冗余防排队雪崩），不再维护另一套本地
                        // loss 统计/decide_fec 启发式与控制器互相打架。
                        let configured_parity = fec_parity_send
                            .load(Ordering::Relaxed)
                            .min(crate::frag::FEC_PARITY as u32)
                            as usize;
                        let parity = if congested { 0 } else { configured_parity };
                        // 发送前先检查 MTU 帧预算：超出可靠流可承载上限的大帧直接走单向流，
                        // 避免先发一半 datagram 失败后再回退造成残留分片/重复。
                        if frame.data.len() <= crate::frag::max_frame_bytes_for(mtu) {
                            if let Ok(parts) = crate::frag::fragment_with_fec_parity(
                                frame.frame_id,
                                frame.keyframe,
                                &frame.data,
                                mtu,
                                parity,
                            ) {
                                let mut all_ok = true;
                                for p in parts {
                                    if conn_send.send_datagram(p.into()).is_err() {
                                        all_ok = false;
                                        break;
                                    }
                                    datagrams_sent_task.fetch_add(1, Ordering::Relaxed);
                                }
                                if all_ok {
                                    continue;
                                }
                            }
                        }
                        // 超限或发送失败回落单向流（接收端经共享 Reassembler::push_external 同步水位）
                        if let Ok(Ok(mut stream)) =
                            tokio::time::timeout(Duration::from_secs(2), conn_send.open_uni()).await
                        {
                            let ok = tokio::time::timeout(Duration::from_secs(3), async {
                                stream.write_all(&hdr).await?;
                                stream.write_all(&frame.data).await?;
                                let _ = stream.finish();
                                Ok::<(), quinn::WriteError>(())
                            })
                            .await;
                            if matches!(ok, Ok(Ok(()))) {
                                datagrams_sent_task.fetch_add(1, Ordering::Relaxed);
                            } else {
                                let _ = stream.reset(0u32.into());
                                send_errors.fetch_add(1, Ordering::Relaxed);
                            }
                        } else {
                            send_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    QuicVideoMode::SingleUniStream => {
                        if uni.is_none() {
                            match tokio::time::timeout(Duration::from_secs(3), conn_send.open_uni())
                                .await
                            {
                                Ok(Ok(s)) => uni = Some(s),
                                _ => {
                                    send_errors.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                        let stream = uni.as_mut().expect("stream just opened");
                        // 写超时按帧大小收紧到 0.6s..2.0s：在 2 Mbps 下 150KB 关键帧仍可完成，
                        // 同时避免链路拥塞或对端解码反压时单次写卡死 2–8s。
                        let budget_secs = ((frame.data.len() as f64) / 250_000.0).clamp(0.6, 2.0);
                        let write_started = std::time::Instant::now();
                        let write_res =
                            tokio::time::timeout(Duration::from_secs_f64(budget_secs), async {
                                stream.write_all(&hdr).await?;
                                stream.write_all(&frame.data).await
                            })
                            .await;
                        let write_ms = write_started.elapsed().as_millis() as u32;
                        let total_wait_ms = if frame.enqueued_ms > 0 {
                            now_epoch_ms().saturating_sub(frame.enqueued_ms) as u32
                        } else {
                            write_ms
                        };
                        update_queue_delay_ema(&queue_delay_task, total_wait_ms);
                        if write_ms >= 100 || !matches!(write_res, Ok(Ok(()))) {
                            let now_log = now_epoch_ms();
                            if now_log.saturating_sub(last_slow_log_ms) >= 2000 {
                                last_slow_log_ms = now_log;
                                crate::log_diag(&format!(
                                    "[rd-transport] slow_video_write ok={} kf={} bytes={} pre_ms={} write_ms={} total_ms={} qd_ema_ms={} rate_kbps={}",
                                    matches!(write_res, Ok(Ok(()))),
                                    frame.keyframe,
                                    frame.data.len(),
                                    pre_wait_ms,
                                    write_ms,
                                    total_wait_ms,
                                    queue_delay_task.load(Ordering::Relaxed),
                                    rate_bps / 1000
                                ));
                            }
                        }
                        match write_res {
                            Ok(Ok(())) => {
                                datagrams_sent_task.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {
                                // 显式 reset 丢弃坏流并等下一个关键帧重建，避免半截帧污染流。
                                let _ = stream.reset(0u32.into());
                                uni = None;
                                send_errors.fetch_add(1, Ordering::Relaxed);
                                awaiting_keyframe = true;
                                continue;
                            }
                        }
                    }
                }
            }
        }
    });

    // 视频接收（datagram 重组）。Reassembler 在 datagram 接收任务与 uni-stream 回退读取任务之间共享，
    // 使 datagram 失败回退到可靠流的帧也能同步推进 next_deliver 并排空 ready。
    let reassembler = Arc::new(std::sync::Mutex::new(Reassembler::new(16)));
    let dgram_reassembler = reassembler.clone();
    let uni_reassembler = if qmode == QuicVideoMode::Datagram {
        Some(reassembler.clone())
    } else {
        None
    };
    let conn_dgram = conn.clone();
    let vtx_dgram = video_in_tx.clone();
    let datagrams_received_task = datagrams_received.clone();
    let lost_uni = lost_tx.clone();
    let received_uni = datagrams_received.clone();
    let fec_report_tx = ctrl_tx.clone();
    tokio::spawn(async move {
        // RD18：重组窗口 4 → 16 帧。120fps 下 4 帧只有 33ms，抖动/乱序会误丢整帧。
        let mut last_dropped = 0u64;
        let mut fec_seq = 0u32;
        let mut fec_tick = tokio::time::interval(Duration::from_secs(1));
        fec_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        fec_tick.tick().await;
        loop {
            let dgram = tokio::select! {
                _ = vtx_dgram.closed() => return,
                _ = fec_tick.tick() => {
                    let w = {
                        let mut guard = dgram_reassembler
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.take_fec_window()
                    };
                    // 空闲会话不发送全零摘要，避免污染控制面与测试中的响应顺序。
                    if w.data_shards > 0 || w.missing_shards > 0 || w.recovered_shards > 0 {
                        let _ = fec_report_tx.try_send(ControlMsg::FecSummary {
                            seq: fec_seq,
                            data_shards: w.data_shards,
                            missing_shards: w.missing_shards,
                            recovered_shards: w.recovered_shards,
                        });
                        fec_seq = fec_seq.wrapping_add(1);
                    }
                    continue;
                }
                d = conn_dgram.read_datagram() => d,
            };
            let Ok(dgram) = dgram else { break };
            datagrams_received_task.fetch_add(1, Ordering::Relaxed);
            let (delivered, dropped_frames) = {
                let mut guard = dgram_reassembler
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let delivered = guard.push_at(&dgram, now_epoch_ms()).unwrap_or_default();
                (delivered, guard.dropped_frames)
            };
            let mut closed = false;
            for done in delivered {
                let frame = WireVideoFrame {
                    frame_id: done.frame_id,
                    keyframe: done.keyframe,
                    pts_us: 0,
                    enqueued_ms: 0,
                    data: done.data,
                };
                match vtx_dgram.try_send(frame) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        last_dropped += 1;
                        let _ = lost_tx.try_send(last_dropped);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        closed = true;
                        break;
                    }
                }
            }
            if closed {
                break;
            }
            if dropped_frames > last_dropped {
                last_dropped = dropped_frames;
                let _ = lost_tx.try_send(last_dropped);
            }
        }
    });

    // 视频接收（RD21.16 + P1-8：每个单向流独立并发读取、有界 4 路、单次读 3s 超时，
    // 防止慢流/假 4 MiB 头长期卡死其他流或阻塞控制通道）。
    {
        let lost_tx = lost_uni;
        let datagrams_received_task = received_uni;
        tokio::spawn(async move {
            let slots = Arc::new(tokio::sync::Semaphore::new(4));
            loop {
                let accepted = tokio::select! {
                    _ = video_in_tx.closed() => return,
                    s = conn.accept_uni() => s,
                };
                let Ok(uni) = accepted else {
                    break;
                };
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    break;
                };
                let tx = video_in_tx.clone();
                let lost = lost_tx.clone();
                let received = datagrams_received_task.clone();
                let fallback_reassembler = uni_reassembler.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut uni = uni;
                    let mut last_dropped = 0u64;
                    loop {
                        let mut hdr = [0u8; 17];
                        let read_hdr = tokio::select! {
                            _ = tx.closed() => return,
                            r = tokio::time::timeout(Duration::from_secs(3), uni.read_exact(&mut hdr)) => r,
                        };
                        match read_hdr {
                            Ok(Ok(_)) => {}
                            _ => {
                                let _ = uni.stop(0u32.into());
                                break;
                            }
                        }
                        let keyframe = hdr[0] & 1 != 0;
                        let frame_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                        let pts_us = u64::from_be_bytes([
                            hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11], hdr[12],
                        ]);
                        let len = u32::from_be_bytes([hdr[13], hdr[14], hdr[15], hdr[16]]) as usize;
                        if len == 0 || len > MAX_VIDEO_FRAME_BYTES {
                            let _ = uni.stop(0u32.into());
                            break;
                        }
                        let mut data = vec![0u8; len];
                        let read_body = tokio::select! {
                            _ = tx.closed() => return,
                            r = tokio::time::timeout(Duration::from_secs(3), uni.read_exact(&mut data)) => r,
                        };
                        if !matches!(read_body, Ok(Ok(_))) {
                            let _ = uni.stop(0u32.into());
                            break;
                        }
                        received.fetch_add(1, Ordering::Relaxed);
                        // Datagram 模式下 uni-stream 是回退路径：用共享重组器同步交付水位，
                        // 并带回此前滞留 ready 的后续连续就绪帧；其余模式按原有顺序直发。
                        let delivered: Vec<WireVideoFrame> = match fallback_reassembler.as_ref() {
                            Some(shared) => {
                                let delivered = {
                                    let mut guard = shared
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    guard.push_external(crate::frag::Reassembled {
                                        frame_id,
                                        keyframe,
                                        data,
                                    })
                                };
                                delivered
                                    .into_iter()
                                    .map(|done| WireVideoFrame {
                                        frame_id: done.frame_id,
                                        keyframe: done.keyframe,
                                        pts_us: if done.frame_id == frame_id { pts_us } else { 0 },
                                        enqueued_ms: 0,
                                        data: done.data,
                                    })
                                    .collect()
                            }
                            None => vec![WireVideoFrame {
                                frame_id,
                                keyframe,
                                pts_us,
                                enqueued_ms: 0,
                                data,
                            }],
                        };
                        for frame in delivered {
                            match tx.try_send(frame) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    last_dropped += 1;
                                    let _ = lost.try_send(last_dropped);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => return,
                            }
                        }
                    }
                });
            }
        });
    }

    PeerChannel {
        ctrl_tx,
        ctrl_rx,
        video_tx,
        video_rx,
        lost_rx,
        video_send_errors,
        video_bitrate_bps,
        transport_bitrate_bps,
        fec_parity,
        datagrams_sent,
        datagrams_received,
        queue_delay_ms,
        peer_addr,
        mode: TransportMode::Quic,
    }
}

/// Phase D：QUIC 视频发送模式（默认保持经实测稳定的 `SingleUniStream` 兼容底线；
/// 可通过 `MRD_QUIC_VIDEO_MODE=per_frame|datagram` 开启对照实验，证实弱网尾延迟改善才开启）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicVideoMode {
    /// 默认兼容底线：单条可靠单向流顺序写。
    SingleUniStream,
    /// 按帧可取消 QUIC 单向流：单帧超期直接 `reset(0)`，避免旧帧队头阻塞后续同步帧。
    PerFrameCancelableStream,
    /// MTU 感知 QUIC Datagram（拥塞期关闭 FEC，超限帧回落单向流）。
    Datagram,
}

impl QuicVideoMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "per_frame" | "per-frame" | "cancelable" => Self::PerFrameCancelableStream,
            "datagram" | "dgram" => Self::Datagram,
            _ => Self::SingleUniStream,
        }
    }

    pub fn from_env() -> Self {
        std::env::var("MRD_QUIC_VIDEO_MODE")
            .map(|v| Self::parse(&v))
            .unwrap_or(Self::SingleUniStream)
    }
}

/// Phase B：默认发送端视频延迟预算（毫秒），按毫秒而非固定帧数淘汰过时积压。
pub const DEFAULT_VIDEO_LATENCY_BUDGET_MS: u64 = 180;

pub fn video_latency_budget_ms() -> u64 {
    std::env::var("MRD_VIDEO_LATENCY_BUDGET_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| ms.clamp(60, 2000))
        .unwrap_or(DEFAULT_VIDEO_LATENCY_BUDGET_MS)
}

#[cfg(test)]
fn retain_decodable_tail(batch: &mut Vec<WireVideoFrame>) {
    if batch.len() > 2 {
        if let Some(start) = batch.iter().rposition(|f| f.keyframe) {
            batch.drain(..start);
        }
    }
}

/// Phase B：按毫秒延迟预算淘汰过期视频帧，同时严格保护 H.264 参考链完整性：
/// - 批内存在更新的关键帧时，直接丢弃它之前的全部旧帧；
/// - 若队首是非关键帧且排队时间超过 `budget_ms`，丢弃该段已过期的增量链（不留下不可解码的孤立 P 帧），
///   由上层 `video_send_errors` 驱动 ABR 降码并补发关键帧。
fn prune_expired_frames(batch: &mut Vec<WireVideoFrame>, now_ms: u64, budget_ms: u64) -> u64 {
    let mut dropped = 0u64;
    if batch.len() > 1 {
        if let Some(last_kf) = batch.iter().rposition(|f| f.keyframe) {
            if last_kf > 0 {
                let oldest_expired = batch[0].enqueued_ms > 0
                    && now_ms.saturating_sub(batch[0].enqueued_ms) > budget_ms;
                if batch.len() > 2 || oldest_expired {
                    dropped += last_kf as u64;
                    batch.drain(..last_kf);
                }
            }
        }
    }
    if let Some(first) = batch.first() {
        let expired = first.enqueued_ms > 0 && now_ms.saturating_sub(first.enqueued_ms) > budget_ms;
        if expired && !first.keyframe {
            // 队首增量帧已超时，后面同 GOP 的增量帧依赖它，整段淘汰避免解码器收到断链 P 帧
            dropped += batch.len() as u64;
            batch.clear();
        }
    }
    dropped
}

async fn write_tcp_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &[u8],
    data: &[u8],
) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(8), async {
            writer.write_all(header).await?;
            writer.write_all(data).await?;
            writer.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

fn spawn_tcp_pumps<S>(stream: S, peer_addr: SocketAddr) -> PeerChannel
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (ctrl_tx, mut ctrl_out_rx) = mpsc::channel::<ControlMsg>(256);
    let (ctrl_in_tx, ctrl_rx) = mpsc::channel::<ControlMsg>(256);
    let (video_tx, mut video_out_rx) = mpsc::channel::<WireVideoFrame>(16);
    let (video_in_tx, video_rx) = mpsc::channel::<WireVideoFrame>(8);
    let (lost_tx, lost_rx) = mpsc::channel::<u64>(4);
    let video_send_errors = Arc::new(AtomicU64::new(0));
    let video_bitrate_bps = Arc::new(AtomicU32::new(0));
    let transport_bitrate_bps = Arc::new(AtomicU32::new(0));
    let transport_bitrate_task = transport_bitrate_bps.clone();
    let datagrams_sent = Arc::new(AtomicU64::new(0));
    let datagrams_sent_task = datagrams_sent.clone();
    let datagrams_received = Arc::new(AtomicU64::new(0));
    let datagrams_received_task = datagrams_received.clone();
    let queue_delay_ms = Arc::new(AtomicU32::new(QUEUE_DELAY_UNSET));
    let queue_delay_task = queue_delay_ms.clone();
    let send_errors_task = video_send_errors.clone();

    // 复用发送：优先控制消息，其次视频帧
    tokio::spawn(async move {
        let mut pending = None;
        let mut deadline = tokio::time::Instant::now();
        let budget_ms = video_latency_budget_ms();
        let mut awaiting_keyframe = false;
        loop {
            tokio::select! {
                biased;
                Some(msg) = ctrl_out_rx.recv() => {
                    let Ok(bytes) = serde_json::to_vec(&msg) else { continue; };
                    let bytes = zeroize::Zeroizing::new(bytes);
                    if bytes.len() > MAX_CONTROL_MSG_BYTES { continue; }
                    let mut hdr = [0u8; 5];
                    hdr[0] = CHAN_CONTROL;
                    hdr[1..5].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                    if !write_tcp_packet(&mut writer,&hdr,&bytes).await {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(deadline), if pending.is_some() => {
                    let frame: WireVideoFrame = pending.take().unwrap();
                    if frame.enqueued_ms > 0 {
                        let wait = now_epoch_ms().saturating_sub(frame.enqueued_ms) as u32;
                        update_queue_delay_ema(&queue_delay_task, wait);
                    }
                    let payload_len = 13 + frame.data.len();
                    let mut hdr = [0u8; 18];
                    hdr[0] = CHAN_VIDEO;
                    hdr[1..5].copy_from_slice(&(payload_len as u32).to_be_bytes());
                    hdr[5] = u8::from(frame.keyframe);
                    hdr[6..10].copy_from_slice(&frame.frame_id.to_be_bytes());
                    hdr[10..18].copy_from_slice(&frame.pts_us.to_be_bytes());
                    if !write_tcp_packet(&mut writer,&hdr,&frame.data).await {break;}
                    datagrams_sent_task.fetch_add(1, Ordering::Relaxed);
                }
                Some(frame) = video_out_rx.recv(), if pending.is_none() => {
                    let payload_len = 13 + frame.data.len();
                    if payload_len > MAX_VIDEO_FRAME_BYTES { continue; }
                    if awaiting_keyframe {
                        if !frame.keyframe {
                            send_errors_task.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        awaiting_keyframe = false;
                    }
                    // Phase B：毫秒延迟预算淘汰过期非关键帧，避免 TCP 队头阻塞放大延迟；
                    // 淘汰后跨帧阻断同 GOP 后续 P 帧直至新关键帧到达。
                    if !frame.keyframe
                        && frame.enqueued_ms > 0
                        && now_epoch_ms().saturating_sub(frame.enqueued_ms) > budget_ms
                    {
                        send_errors_task.fetch_add(1, Ordering::Relaxed);
                        awaiting_keyframe = true;
                        continue;
                    }
                    // RD21.13：TCP 按帧整形（RATE>0 时按帧长/码率先睡再写，把突发摊进帧间隔）；使用含 FEC 的总预算码率。
                    let rate_bps = transport_bitrate_task.load(Ordering::Relaxed) as f64;
                    deadline = tokio::time::Instant::now();
                    if rate_bps > 0.0 {
                        let wait_secs =
                            ((frame.data.len() as f64 * 8.0) / (rate_bps * 2.5)).min(0.25);
                        deadline += Duration::from_secs_f64(wait_secs);
                    }
                    pending = Some(frame);
                }
                else => break,
            }
        }
    });

    // 复用接收
    let tcp_lost_tx = lost_tx.clone();
    tokio::spawn(async move {
        let mut dropped = 0u64;
        let mut hdr = [0u8; 5];
        while tokio::select! {
            biased;
            _ = ctrl_in_tx.closed() => return,
            result = reader.read_exact(&mut hdr) => result,
        }
        .is_ok()
        {
            let chan = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            match chan {
                CHAN_CONTROL => {
                    if len == 0 || len > MAX_CONTROL_MSG_BYTES {
                        break;
                    }
                    let mut buf = vec![0u8; len];
                    if tokio::select! { _ = ctrl_in_tx.closed() => return, r = reader.read_exact(&mut buf) => r }.is_err() {
                        break;
                    }
                    let parsed = serde_json::from_slice::<ControlMsg>(&buf);
                    buf.zeroize();
                    if let Ok(msg) = parsed {
                        if ctrl_in_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                }
                CHAN_VIDEO => {
                    if len <= 13 || len > MAX_VIDEO_FRAME_BYTES {
                        break;
                    }
                    let mut vhdr = [0u8; 13];
                    if tokio::select! { _ = ctrl_in_tx.closed() => return, r = reader.read_exact(&mut vhdr) => r }.is_err() {
                        break;
                    }
                    let mut data = vec![0u8; len - 13];
                    if tokio::select! { _ = ctrl_in_tx.closed() => return, r = reader.read_exact(&mut data) => r }.is_err() {
                        break;
                    }
                    datagrams_received_task.fetch_add(1, Ordering::Relaxed);
                    let frame = WireVideoFrame {
                        keyframe: vhdr[0] & 1 != 0,
                        frame_id: u32::from_be_bytes([vhdr[1], vhdr[2], vhdr[3], vhdr[4]]),
                        pts_us: u64::from_be_bytes([
                            vhdr[5], vhdr[6], vhdr[7], vhdr[8], vhdr[9], vhdr[10], vhdr[11],
                            vhdr[12],
                        ]),
                        enqueued_ms: 0,
                        data,
                    };
                    // P1-8：视频接收改非阻塞入队，慢消费时丢帧并请求关键帧，绝不阻塞同一 TCP 上的
                    // CHAN_CONTROL 心跳与输入读取。
                    match video_in_tx.try_send(frame) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            dropped += 1;
                            let _ = tcp_lost_tx.try_send(dropped);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                _ => break,
            }
        }
    });

    PeerChannel {
        ctrl_tx,
        ctrl_rx,
        video_tx,
        video_rx,
        lost_rx,
        video_send_errors,
        video_bitrate_bps,
        transport_bitrate_bps,
        fec_parity: Arc::new(AtomicU32::new(0)),
        datagrams_sent,
        datagrams_received,
        queue_delay_ms,
        peer_addr,
        mode: TransportMode::Tcp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_frame(id: u32, keyframe: bool) -> WireVideoFrame {
        WireVideoFrame {
            frame_id: id,
            keyframe,
            pts_us: 0,
            enqueued_ms: 0,
            data: vec![1; 64],
        }
    }

    #[test]
    fn batch_only_trims_at_new_sync_frame() {
        let mut batch = vec![
            test_frame(1, true),
            test_frame(2, false),
            test_frame(3, false),
        ];
        retain_decodable_tail(&mut batch);
        assert_eq!(batch.len(), 3);
        batch.extend([test_frame(4, true), test_frame(5, false)]);
        retain_decodable_tail(&mut batch);
        assert_eq!(batch.iter().map(|f| f.frame_id).collect::<Vec<_>>(), [4, 5]);
    }

    #[tokio::test]
    async fn tcp_control_overtakes_pacing_not_payload() {
        let (stream, mut wire) = tokio::io::duplex(4096);
        let ch = spawn_tcp_pumps(stream, "127.0.0.1:1".parse().unwrap());
        ch.transport_bitrate_bps.store(1, Ordering::Relaxed);
        ch.video_bitrate_bps.store(1, Ordering::Relaxed);
        ch.video_tx.send(test_frame(1, true)).await.unwrap();
        tokio::task::yield_now().await;
        ch.ctrl_tx.send(ControlMsg::ReleaseAll).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(wire.read_u8().await.unwrap(), CHAN_CONTROL);
            let size = wire.read_u32().await.unwrap();
            wire.read_exact(&mut vec![0; size as usize]).await.unwrap();
            assert_eq!(wire.read_u8().await.unwrap(), CHAN_VIDEO);
            assert_eq!(wire.read_u32().await.unwrap(), 77);
        })
        .await
        .unwrap();
    }

    async fn roundtrip(mode: TransportMode) {
        let cert = EphemeralCert::generate().unwrap();
        let listener = Listener::bind(mode, "127.0.0.1:0".parse().unwrap(), &cert)
            .await
            .unwrap();
        let addr = listener.local_addr();
        let expected_spki = cert.spki_sha256;

        let server = tokio::spawn(async move {
            let mut ch = listener.accept().await.unwrap();
            let msg = ch.ctrl_rx.recv().await.unwrap();
            assert!(matches!(msg, ControlMsg::Ping { seq: 42, .. }));
            ch.ctrl_tx
                .send(ControlMsg::Pong {
                    seq: 42,
                    sent_ms: 100,
                })
                .await
                .unwrap();
            // 发送一帧常规视频 + 一帧超大关键帧（>75 KiB）
            ch.video_tx
                .send(WireVideoFrame {
                    frame_id: 1,
                    keyframe: true,
                    pts_us: 1000,
                    enqueued_ms: 0,
                    data: vec![0x65; 4096],
                })
                .await
                .unwrap();
            ch.video_tx
                .send(WireVideoFrame {
                    frame_id: 2,
                    keyframe: true,
                    pts_us: 2000,
                    enqueued_ms: 0,
                    data: vec![0x67; 90_000],
                })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let mut client = connect(mode, addr, expected_spki).await.unwrap();
        client
            .ctrl_tx
            .send(ControlMsg::Ping {
                seq: 42,
                sent_ms: 100,
            })
            .await
            .unwrap();
        let pong = client.ctrl_rx.recv().await.unwrap();
        assert!(matches!(pong, ControlMsg::Pong { seq: 42, .. }));

        let mut got = Vec::new();
        for _ in 0..2 {
            let f = tokio::time::timeout(Duration::from_secs(3), client.video_rx.recv())
                .await
                .unwrap()
                .unwrap();
            got.push((f.frame_id, f.data.len()));
        }
        got.sort();
        assert_eq!(got, vec![(1, 4096), (2, 90_000)]);
        server.await.unwrap();
    }

    /// RD21.1 回归：对端不可达时连接必须在硬超时内以明确错误返回，
    /// 绝不能像旧实现那样黑洞重试拖死 companion 单线程 RPC（30s idle）。
    #[tokio::test]
    async fn connect_to_unreachable_peer_times_out_with_clear_error() {
        let addr: SocketAddr = "10.255.255.1:47900".parse().unwrap();
        let started = std::time::Instant::now();
        let err = match connect_direct(TransportMode::Quic, addr, None).await {
            Ok(_) => panic!("unreachable peer must not connect"),
            Err(e) => e,
        };
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(15), "took {elapsed:?}: {err}");
        assert!(
            err.contains("timed out"),
            "expected timeout error, got: {err}"
        );
    }

    #[test]
    fn prune_expired_frames_enforces_ms_budget_without_orphaning_deltas() {
        let mk = |id: u32, keyframe: bool, enqueued_ms: u64| WireVideoFrame {
            frame_id: id,
            keyframe,
            pts_us: id as u64 * 16_666,
            enqueued_ms,
            data: vec![0x41; 8],
        };
        let now = 10_000u64;
        // 1) 过期增量链 + 新关键帧 → 丢旧留新（可完整解码）
        let mut b1 = vec![
            mk(1, false, now - 300),
            mk(2, true, now - 20),
            mk(3, false, now - 5),
        ];
        assert_eq!(prune_expired_frames(&mut b1, now, 180), 1);
        assert_eq!(
            b1.iter().map(|f| f.frame_id).collect::<Vec<_>>(),
            vec![2, 3]
        );

        // 2) 全为过期增量帧（无新关键帧）→ 整段淘汰，绝不留下孤立断链 P 帧
        let mut b2 = vec![mk(4, false, now - 260), mk(5, false, now - 100)];
        assert_eq!(prune_expired_frames(&mut b2, now, 180), 2);
        assert!(b2.is_empty());

        // 3) 都在预算内 → 全部保留
        let mut b3 = vec![mk(6, false, now - 80), mk(7, false, now - 40)];
        assert_eq!(prune_expired_frames(&mut b3, now, 180), 0);
        assert_eq!(b3.len(), 2);
    }

    #[test]
    fn phase_d_quic_video_mode_parses_defaults_to_reliable_baseline() {
        assert_eq!(QuicVideoMode::parse(""), QuicVideoMode::SingleUniStream);
        assert_eq!(
            QuicVideoMode::parse("per_frame"),
            QuicVideoMode::PerFrameCancelableStream
        );
        assert_eq!(
            QuicVideoMode::parse("cancelable"),
            QuicVideoMode::PerFrameCancelableStream
        );
        assert_eq!(QuicVideoMode::parse("datagram"), QuicVideoMode::Datagram);
        assert_eq!(
            QuicVideoMode::parse("unknown"),
            QuicVideoMode::SingleUniStream
        );
    }

    #[tokio::test]
    async fn quic_and_tcp_roundtrip_control_and_video() {
        roundtrip(TransportMode::Quic).await;
        roundtrip(TransportMode::Tcp).await;
    }

    /// 回归：Host 主循环每 250ms 取消一次 `accept()` 以检查停机/邀请过期。
    /// QUIC 旧实现把握手 future 直接放在 `accept()` 里，取消会打断握手并让对端收到
    /// `aborted by peer ... during the handshake`；监听器改用常驻接受任务后必须不受影响。
    #[tokio::test]
    async fn quic_accept_survives_cancelled_polling() {
        let cert = EphemeralCert::generate().unwrap();
        let listener = Listener::bind(TransportMode::Quic, "127.0.0.1:0".parse().unwrap(), &cert)
            .await
            .unwrap();
        let addr = listener.local_addr();
        let expected_spki = cert.spki_sha256;
        let client = tokio::spawn(async move {
            let ch = connect(TransportMode::Quic, addr, expected_spki).await?;
            // QUIC 只有在流上写出首帧后对端才会 accept_bi；真实客户端连接后立即发 Hello。
            ch.ctrl_tx
                .send(ControlMsg::Ping { seq: 1, sent_ms: 0 })
                .await
                .map_err(|_| "send ping failed".to_string())?;
            Ok::<PeerChannel, String>(ch)
        });
        // 模拟 host.rs 的 250ms 轮询（这里用 1ms 放大取消窗口）。
        // 若某次轮询恰好拿到连接则直接保留，不能丢弃成功结果。
        let mut accepted = None;
        for _ in 0..50 {
            match tokio::time::timeout(Duration::from_millis(1), listener.accept()).await {
                Ok(Ok(ch)) => {
                    accepted = Some(ch);
                    break;
                }
                Ok(Err(e)) => panic!("accept failed: {e}"),
                Err(_) => {}
            }
        }
        let ch = match accepted {
            Some(ch) => ch,
            None => tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("cancelled accept must not abort an in-flight QUIC handshake")
                .unwrap(),
        };
        drop(ch);
        let client_ch = client
            .await
            .unwrap()
            .expect("client handshake must succeed");
        drop(client_ch);
    }

    #[tokio::test]
    async fn wrong_spki_pin_is_rejected_before_any_control_message() {
        for mode in [TransportMode::Quic, TransportMode::Tcp] {
            let cert = EphemeralCert::generate().unwrap();
            let listener = Listener::bind(mode, "127.0.0.1:0".parse().unwrap(), &cert)
                .await
                .unwrap();
            let addr = listener.local_addr();
            let _srv = tokio::spawn(async move {
                let _ = listener.accept().await;
            });
            let bad_pin = [0xAAu8; 32];
            let err = connect(mode, addr, bad_pin).await;
            assert!(err.is_err(), "{mode:?} must reject mismatched SPKI pin");
        }
    }

    #[test]
    fn control_batch_prioritizes_input_and_coalesces_mouse_moves() {
        let batch = vec![
            ControlMsg::FileUploadChunk {
                transfer_id: "t1".into(),
                offset: 0,
                data_b64: "AAAA".into(),
            },
            ControlMsg::Input {
                events: vec![crate::input::InputEvent::MouseMove { x: 0.1, y: 0.1 }],
            },
            ControlMsg::Input {
                events: vec![crate::input::InputEvent::MouseMove { x: 0.2, y: 0.2 }],
            },
            ControlMsg::Input {
                events: vec![crate::input::InputEvent::MouseMove { x: 0.8, y: 0.9 }],
            },
            ControlMsg::CursorShape {
                visible: true,
                shape_hash: 42,
                width: 32,
                height: 32,
                hotspot_x: 0,
                hotspot_y: 0,
                rgba_b64: None,
            },
        ];
        let out = prioritize_and_coalesce_controls(batch);
        assert_eq!(
            out.len(),
            3,
            "3 consecutive mouse moves must coalesce into 1"
        );
        assert!(matches!(
            &out[0],
            ControlMsg::Input { events }
                if matches!(events.first(), Some(crate::input::InputEvent::MouseMove { x, y }) if (*x - 0.8).abs() < 1e-6 && (*y - 0.9).abs() < 1e-6)
        ));
        assert!(matches!(&out[1], ControlMsg::CursorShape { .. }));
        assert!(matches!(&out[2], ControlMsg::FileUploadChunk { .. }));
    }

    #[test]
    fn control_batch_coalesces_relative_mouse_moves_by_summing_axes() {
        let rel = |dx, dy| ControlMsg::Input {
            events: vec![crate::input::InputEvent::MouseMoveRel { dx, dy }],
        };
        let key = |code: &str, down| ControlMsg::Input {
            events: vec![crate::input::InputEvent::Key {
                code: code.into(),
                down,
            }],
        };

        // 连续相对位移求和，中间隔了非位移事件则不得跨过去合并。
        let out = prioritize_and_coalesce_controls(vec![
            rel(10, -3),
            rel(5, 8),
            key("KeyW", true),
            rel(1, 1),
            rel(2, 2),
        ]);
        assert_eq!(out.len(), 3);
        assert!(matches!(
            &out[0],
            ControlMsg::Input { events }
                if matches!(events.as_slice(), [crate::input::InputEvent::MouseMoveRel { dx: 15, dy: 5 }])
        ));
        assert!(matches!(&out[1], ControlMsg::Input { .. }));
        assert!(matches!(
            &out[2],
            ControlMsg::Input { events }
                if matches!(events.as_slice(), [crate::input::InputEvent::MouseMoveRel { dx: 3, dy: 3 }])
        ));
        let out = prioritize_and_coalesce_controls(vec![rel(1500, 0), rel(1500, 0)]);
        assert_eq!(out.len(), 2);
        assert!(matches!(
            &out[0],
            ControlMsg::Input { events }
                if matches!(events.as_slice(), [crate::input::InputEvent::MouseMoveRel { dx: 1500, dy: 0 }])
        ));
        assert!(matches!(
            &out[1],
            ControlMsg::Input { events }
                if matches!(events.as_slice(), [crate::input::InputEvent::MouseMoveRel { dx: 1500, dy: 0 }])
        ));
    }
}
