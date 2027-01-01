//! RD2 传输层：QUIC（`quinn` + `rustls/ring` + SPKI pin）与 TCP+TLS 回退。
//!
//! - QUIC 模式：
//!   - 双向可靠控制流（长度前缀 JSON，上限 64 KiB）；
//!   - 视频帧优先走 QUIC datagram（`frag::fragment`，单包 ≤ 1200B，无队头阻塞）；
//!   - 超大关键帧（超过 `frag::max_frame_bytes()` ≈ 75 KiB）自动走独立单向流，避免首帧 IDR 被丢弃。
//! - TCP+TLS 模式：
//!   - 复用同一每会话证书与 SPKI pin，单流按 `chan(1) | len(4) | payload` 复用控制与视频。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    congestion, ClientConfig, Endpoint, MtuDiscoveryConfig, ServerConfig, TransportConfig, VarInt,
};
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

fn update_queue_delay_ema(slot: &AtomicU32, seq: &AtomicU64, wait_ms: u32) {
    let wait = wait_ms.min(QUEUE_DELAY_UNSET - 1);
    let cur = slot.load(Ordering::Relaxed);
    let next = if cur == QUEUE_DELAY_UNSET {
        wait
    } else {
        // 3/4 EMA 权重：比旧 7/8 更快衰减历史突发尖峰，避免单次大帧拖累多个 ABR 窗口。
        (cur.saturating_mul(3).saturating_add(wait).saturating_add(2)) / 4
    };
    slot.store(next.min(QUEUE_DELAY_UNSET - 1), Ordering::Relaxed);
    seq.fetch_add(1, Ordering::Release);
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

/// 依据真实 MobiHop UDP6 直连隧道（MTU=1384, RTT 3-12ms）A/B 压测结果定型：
/// - 默认拥塞控制切为 BBR（`MRD_QUIC_CC=cubic` 一键回退），20 Mbps 下丢包/拥塞事件较 Cubic 减半；
/// - PMTUD 上限钳制至 1300（`MRD_QUIC_MAX_MTU` 覆盖），较 1326 丢包降低 2.4×；
/// - 默认关闭 UDP GSO（`MRD_QUIC_GSO=1` 覆盖），20 Mbps BBR 下丢包降低 6×、60 Mbps 尾延迟更低；
/// - `initial_rtt=20ms` 加速首秒收敛；流控窗口维持 2M/1M/512K，防止 BBR 探测时打爆 TUN 队列。
fn quic_transport_config() -> Arc<TransportConfig> {
    let mut tc = TransportConfig::default();
    tc.keep_alive_interval(Some(Duration::from_secs(5)));
    tc.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .expect("valid idle timeout"),
    ));
    tc.initial_rtt(Duration::from_millis(20));

    let max_mtu = std::env::var("MRD_QUIC_MAX_MTU")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .map(|m| m.clamp(1200, 1452))
        .unwrap_or(1300);
    tc.initial_mtu(1200);
    if max_mtu <= 1200 {
        tc.mtu_discovery_config(None);
    } else {
        let mut mtu_cfg = MtuDiscoveryConfig::default();
        mtu_cfg.upper_bound(max_mtu);
        tc.mtu_discovery_config(Some(mtu_cfg));
    }

    let gso_enabled = std::env::var("MRD_QUIC_GSO")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);
    tc.enable_segmentation_offload(gso_enabled);

    let use_cubic = std::env::var("MRD_QUIC_CC")
        .map(|v| v.trim().eq_ignore_ascii_case("cubic"))
        .unwrap_or(false);
    if use_cubic {
        tc.congestion_controller_factory(Arc::new(congestion::CubicConfig::default()));
    } else {
        tc.congestion_controller_factory(Arc::new(congestion::BbrConfig::default()));
    }

    tc.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    tc.datagram_send_buffer_size(4 * 1024 * 1024);
    tc.max_concurrent_uni_streams(VarInt::from_u32(128));
    tc.receive_window(VarInt::from_u32(2 * 1024 * 1024));
    tc.stream_receive_window(VarInt::from_u32(1024 * 1024));
    tc.send_window(1024 * 1024);
    Arc::new(tc)
}

/// 长度前缀 JSON 写入（可靠控制流），返回实际写入的线上字节数（含 4 字节头）。
pub async fn write_control_len<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &ControlMsg,
) -> Result<usize, String> {
    let bytes = zeroize::Zeroizing::new(
        serde_json::to_vec(msg).map_err(|e| format!("encode control: {e}"))?,
    );
    if bytes.len() > MAX_CONTROL_MSG_BYTES {
        return Err(format!(
            "control message exceeds {} B",
            MAX_CONTROL_MSG_BYTES
        ));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|e| format!("write control len: {e}"))?;
    w.write_all(bytes.as_slice())
        .await
        .map_err(|e| format!("write control body: {e}"))?;
    w.flush().await.map_err(|e| format!("flush control: {e}"))?;
    Ok(4 + bytes.len())
}

/// 长度前缀 JSON 写入（可靠控制流）。
pub async fn write_control<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &ControlMsg,
) -> Result<(), String> {
    write_control_len(w, msg).await.map(|_| ())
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

/// 低优先级大块通道消息（BLK2 传输原始二进制零 Base64；BLK1/控制流回退时自动切片为 24 KiB Base64 JSON）。
#[derive(Debug, Clone)]
pub enum BulkMsg {
    Control(ControlMsg),
    FileChunk {
        offer_id: String,
        entry_id: String,
        rel_path: String,
        offset: u64,
        total_bytes: u64,
        data: Vec<u8>,
        eof: bool,
        sha256: Option<String>,
    },
    UploadChunk {
        transfer_id: String,
        offset: u64,
        data: Vec<u8>,
    },
    ImageChunk {
        offer_id: String,
        offset: u64,
        total_bytes: u64,
        width: u32,
        height: u32,
        mime: String,
        data: Vec<u8>,
        eof: bool,
        sha256: Option<String>,
    },
}

const MAX_BULK_FRAME_BYTES: usize = 512 * 1024;
const BULK_TAG_CONTROL: u8 = 0;
const BULK_TAG_FILE_CHUNK: u8 = 1;
const BULK_TAG_UPLOAD_CHUNK: u8 = 2;
const BULK_TAG_IMAGE_CHUNK: u8 = 3;

impl BulkMsg {
    /// 供旧版 BLK1 / 控制流回退路径转换：自动按 24 KiB 原始字节切片保证单条 JSON < 64 KiB。
    pub fn into_control_chunks(self) -> Vec<ControlMsg> {
        use base64::Engine as _;
        let step = crate::clipboard_offer::CLIPBOARD_CHUNK_BYTES;
        match self {
            BulkMsg::Control(msg) => vec![msg],
            BulkMsg::FileChunk {
                offer_id,
                entry_id,
                rel_path,
                offset,
                total_bytes,
                data,
                eof,
                sha256,
            } => {
                if data.is_empty() {
                    return vec![ControlMsg::ClipboardFileChunk {
                        offer_id,
                        entry_id,
                        rel_path,
                        offset,
                        total_bytes,
                        data_b64: String::new(),
                        eof,
                        sha256,
                    }];
                }
                let count = data.len().div_ceil(step);
                let mut out = Vec::with_capacity(count);
                let mut pos = 0usize;
                for i in 0..count {
                    let end = (pos + step).min(data.len());
                    let is_last = i + 1 == count;
                    out.push(ControlMsg::ClipboardFileChunk {
                        offer_id: offer_id.clone(),
                        entry_id: entry_id.clone(),
                        rel_path: rel_path.clone(),
                        offset: offset + pos as u64,
                        total_bytes,
                        data_b64: base64::engine::general_purpose::STANDARD.encode(&data[pos..end]),
                        eof: eof && is_last,
                        sha256: if eof && is_last { sha256.clone() } else { None },
                    });
                    pos = end;
                }
                out
            }
            BulkMsg::UploadChunk {
                transfer_id,
                offset,
                data,
            } => {
                if data.is_empty() {
                    return vec![ControlMsg::ClipboardUploadChunk {
                        transfer_id,
                        offset,
                        data_b64: String::new(),
                    }];
                }
                let count = data.len().div_ceil(step);
                let mut out = Vec::with_capacity(count);
                let mut pos = 0usize;
                for _ in 0..count {
                    let end = (pos + step).min(data.len());
                    out.push(ControlMsg::ClipboardUploadChunk {
                        transfer_id: transfer_id.clone(),
                        offset: offset + pos as u64,
                        data_b64: base64::engine::general_purpose::STANDARD.encode(&data[pos..end]),
                    });
                    pos = end;
                }
                out
            }
            BulkMsg::ImageChunk {
                offer_id,
                offset,
                total_bytes,
                width,
                height,
                mime,
                data,
                eof,
                sha256,
            } => {
                if data.is_empty() {
                    return vec![ControlMsg::ClipboardImageChunk {
                        offer_id,
                        offset,
                        total_bytes,
                        width,
                        height,
                        mime,
                        data_b64: String::new(),
                        eof,
                        sha256,
                    }];
                }
                let count = data.len().div_ceil(step);
                let mut out = Vec::with_capacity(count);
                let mut pos = 0usize;
                for i in 0..count {
                    let end = (pos + step).min(data.len());
                    let is_last = i + 1 == count;
                    out.push(ControlMsg::ClipboardImageChunk {
                        offer_id: offer_id.clone(),
                        offset: offset + pos as u64,
                        total_bytes,
                        width,
                        height,
                        mime: mime.clone(),
                        data_b64: base64::engine::general_purpose::STANDARD.encode(&data[pos..end]),
                        eof: eof && is_last,
                        sha256: if eof && is_last { sha256.clone() } else { None },
                    });
                    pos = end;
                }
                out
            }
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    let len = u16::try_from(b.len()).map_err(|_| "bulk string field too long".to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn read_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    if buf.len().saturating_sub(*pos) < 2 {
        return Err("bulk string header truncated".into());
    }
    let len = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) as usize;
    *pos += 2;
    if buf.len().saturating_sub(*pos) < len {
        return Err("bulk string body truncated".into());
    }
    let s = std::str::from_utf8(&buf[*pos..*pos + len])
        .map_err(|e| format!("bulk string utf8: {e}"))?
        .to_string();
    *pos += len;
    Ok(s)
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    if buf.len().saturating_sub(*pos) < 8 {
        return Err("bulk u64 truncated".into());
    }
    let v = u64::from_be_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, String> {
    if buf.len().saturating_sub(*pos) < 4 {
        return Err("bulk u32 truncated".into());
    }
    let v = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, String> {
    if buf.len().saturating_sub(*pos) < 1 {
        return Err("bulk u8 truncated".into());
    }
    let v = buf[*pos];
    *pos += 1;
    Ok(v)
}

fn read_bytes(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    let len = read_u32(buf, pos)? as usize;
    if len > MAX_BULK_FRAME_BYTES || buf.len().saturating_sub(*pos) < len {
        return Err("bulk raw bytes truncated or oversized".into());
    }
    let v = buf[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(v)
}

/// 编码 BLK2 二进制帧（`[1B tag][4B len][payload]`），返回实际写入的线上字节数。
pub async fn write_bulk_v2<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &BulkMsg,
) -> Result<usize, String> {
    let (tag, payload): (u8, Vec<u8>) = match msg {
        BulkMsg::Control(ctrl) => {
            let bytes = serde_json::to_vec(ctrl).map_err(|e| format!("encode bulk ctrl: {e}"))?;
            if bytes.len() > MAX_CONTROL_MSG_BYTES {
                return Err(format!(
                    "control message exceeds {} B",
                    MAX_CONTROL_MSG_BYTES
                ));
            }
            (BULK_TAG_CONTROL, bytes)
        }
        BulkMsg::FileChunk {
            offer_id,
            entry_id,
            rel_path,
            offset,
            total_bytes,
            data,
            eof,
            sha256,
        } => {
            let mut p = Vec::with_capacity(64 + offer_id.len() + rel_path.len() + data.len());
            push_str(&mut p, offer_id)?;
            push_str(&mut p, entry_id)?;
            push_str(&mut p, rel_path)?;
            p.extend_from_slice(&offset.to_be_bytes());
            p.extend_from_slice(&total_bytes.to_be_bytes());
            let flags = u8::from(*eof) | (u8::from(sha256.is_some()) << 1);
            p.push(flags);
            if let Some(s) = sha256 {
                push_str(&mut p, s)?;
            }
            let len = u32::try_from(data.len()).map_err(|_| "bulk chunk too large".to_string())?;
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(data);
            (BULK_TAG_FILE_CHUNK, p)
        }
        BulkMsg::UploadChunk {
            transfer_id,
            offset,
            data,
        } => {
            let mut p = Vec::with_capacity(16 + transfer_id.len() + data.len());
            push_str(&mut p, transfer_id)?;
            p.extend_from_slice(&offset.to_be_bytes());
            let len = u32::try_from(data.len()).map_err(|_| "bulk chunk too large".to_string())?;
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(data);
            (BULK_TAG_UPLOAD_CHUNK, p)
        }
        BulkMsg::ImageChunk {
            offer_id,
            offset,
            total_bytes,
            width,
            height,
            mime,
            data,
            eof,
            sha256,
        } => {
            let mut p = Vec::with_capacity(48 + offer_id.len() + mime.len() + data.len());
            push_str(&mut p, offer_id)?;
            p.extend_from_slice(&offset.to_be_bytes());
            p.extend_from_slice(&total_bytes.to_be_bytes());
            p.extend_from_slice(&width.to_be_bytes());
            p.extend_from_slice(&height.to_be_bytes());
            push_str(&mut p, mime)?;
            let flags = u8::from(*eof) | (u8::from(sha256.is_some()) << 1);
            p.push(flags);
            if let Some(s) = sha256 {
                push_str(&mut p, s)?;
            }
            let len = u32::try_from(data.len()).map_err(|_| "bulk chunk too large".to_string())?;
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(data);
            (BULK_TAG_IMAGE_CHUNK, p)
        }
    };
    if payload.len() > MAX_BULK_FRAME_BYTES {
        return Err(format!("bulk frame exceeds {MAX_BULK_FRAME_BYTES} B"));
    }
    let mut hdr = [0u8; 5];
    hdr[0] = tag;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&hdr)
        .await
        .map_err(|e| format!("write bulk hdr: {e}"))?;
    w.write_all(&payload)
        .await
        .map_err(|e| format!("write bulk body: {e}"))?;
    Ok(5 + payload.len())
}

/// 解码 BLK2 二进制帧。
pub async fn read_bulk_v2<R: AsyncRead + Unpin>(r: &mut R) -> Result<BulkMsg, String> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("read bulk hdr: {e}"))?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len == 0 || len > MAX_BULK_FRAME_BYTES {
        return Err(format!("invalid bulk frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| format!("read bulk body: {e}"))?;
    let mut pos = 0usize;
    let res = match tag {
        BULK_TAG_CONTROL => {
            if len > MAX_CONTROL_MSG_BYTES {
                Err("bulk control exceeds limit".into())
            } else {
                let parsed = serde_json::from_slice::<ControlMsg>(&buf)
                    .map_err(|e| format!("decode bulk ctrl: {e}"));
                buf.zeroize();
                return parsed.map(BulkMsg::Control);
            }
        }
        BULK_TAG_FILE_CHUNK => {
            let offer_id = read_str(&buf, &mut pos)?;
            let entry_id = read_str(&buf, &mut pos)?;
            let rel_path = read_str(&buf, &mut pos)?;
            let offset = read_u64(&buf, &mut pos)?;
            let total_bytes = read_u64(&buf, &mut pos)?;
            let flags = read_u8(&buf, &mut pos)?;
            let eof = (flags & 1) != 0;
            let sha256 = if (flags & 2) != 0 {
                Some(read_str(&buf, &mut pos)?)
            } else {
                None
            };
            let data = read_bytes(&buf, &mut pos)?;
            Ok(BulkMsg::FileChunk {
                offer_id,
                entry_id,
                rel_path,
                offset,
                total_bytes,
                data,
                eof,
                sha256,
            })
        }
        BULK_TAG_UPLOAD_CHUNK => {
            let transfer_id = read_str(&buf, &mut pos)?;
            let offset = read_u64(&buf, &mut pos)?;
            let data = read_bytes(&buf, &mut pos)?;
            Ok(BulkMsg::UploadChunk {
                transfer_id,
                offset,
                data,
            })
        }
        BULK_TAG_IMAGE_CHUNK => {
            let offer_id = read_str(&buf, &mut pos)?;
            let offset = read_u64(&buf, &mut pos)?;
            let total_bytes = read_u64(&buf, &mut pos)?;
            let width = read_u32(&buf, &mut pos)?;
            let height = read_u32(&buf, &mut pos)?;
            let mime = read_str(&buf, &mut pos)?;
            let flags = read_u8(&buf, &mut pos)?;
            let eof = (flags & 1) != 0;
            let sha256 = if (flags & 2) != 0 {
                Some(read_str(&buf, &mut pos)?)
            } else {
                None
            };
            let data = read_bytes(&buf, &mut pos)?;
            Ok(BulkMsg::ImageChunk {
                offer_id,
                offset,
                total_bytes,
                width,
                height,
                mime,
                data,
                eof,
                sha256,
            })
        }
        other => Err(format!("unknown bulk frame tag: {other}")),
    };
    if res.is_ok() && pos != buf.len() {
        return Err("bulk frame has trailing bytes".into());
    }
    res
}

/// 已建立连接后的统一双向通道（Host 与 Viewer 共用）。
pub struct PeerChannel {
    pub ctrl_tx: mpsc::Sender<ControlMsg>,
    pub ctrl_rx: mpsc::Receiver<ControlMsg>,
    /// 专用低优先级大块数据通道（剪贴板文件/文件夹/图片分块），与交互控制流物理隔离。
    pub bulk_tx: mpsc::Sender<BulkMsg>,
    /// BLK2 零 Base64 二进制分块接收通道（旧版 BLK1/控制流回退消息仍走 `ctrl_rx`）。
    pub bulk_rx: mpsc::Receiver<BulkMsg>,
    /// 当前连接是否成功协商零 Base64 二进制 `BLK2` 通道。
    pub bulk_proto_v2: Arc<AtomicBool>,
    /// 最近一次发送大块数据后的保护窗口截止时间戳（epoch ms），供 Host ABR 区分视频拥塞与 bulk 探测。
    pub bulk_active_until_ms: Arc<AtomicU64>,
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
    /// 每次写入真实 `queue_delay_ms` 样本时递增，供 ABR 判断队列延迟是否为新样本。
    pub queue_delay_sample_seq: Arc<AtomicU64>,
    /// QUIC 传输层实时 RTT（ms，200ms 刷新；无样本时为 `QUEUE_DELAY_UNSET`）。
    pub transport_rtt_ms: Arc<AtomicU32>,
    /// QUIC 拥塞窗口字节数（诊断与遥测）。
    pub transport_cwnd_bytes: Arc<AtomicU64>,
    /// QUIC 累计丢包数。
    pub transport_lost_packets: Arc<AtomicU64>,
    /// QUIC 累计拥塞事件数。
    pub transport_congestion_events: Arc<AtomicU64>,
    /// 滑窗/EWMA 估算的真实净交付速率（bps，0=尚无有效样本）。
    pub transport_acked_bps: Arc<AtomicU64>,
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
                                Ok(spawn_quic_pumps(conn, send, recv, peer_addr, false))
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
                Ok::<PeerChannel, String>(spawn_quic_pumps(conn, send, recv, addr, true))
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
        ControlMsg::AudioFrame { .. } => 3,
        ControlMsg::FileUploadBegin { .. }
        | ControlMsg::FileUploadChunk { .. }
        | ControlMsg::FileUploadFinish { .. }
        | ControlMsg::FileTransferCancel { .. }
        | ControlMsg::FileDownloadRequest { .. }
        | ControlMsg::FileDownloadChunk { .. }
        | ControlMsg::ClipboardUploadBegin { .. }
        | ControlMsg::ClipboardUploadChunk { .. }
        | ControlMsg::ClipboardUploadFinish { .. }
        | ControlMsg::ClipboardStageDirs { .. }
        | ControlMsg::ClipboardFileChunk { .. }
        | ControlMsg::ClipboardImageChunk { .. }
        | ControlMsg::SharedDirChunk { .. } => 4,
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

const BULK_STREAM_MAGIC_V2: &[u8; 4] = b"BLK2";
const BULK_STREAM_MAGIC_V1: &[u8; 4] = b"BLK1";
const BULK_MIN_BPS: u64 = 2_000_000;
const BULK_INITIAL_BPS: u64 = 12_000_000;
const BULK_DEFAULT_MAX_BPS: u64 = 100_000_000;
const BULK_RAMP_STEP_BPS: u64 = 4_000_000;
const BULK_SLEEP_QUANTUM: Duration = Duration::from_millis(16);

fn bulk_max_bps_from_env() -> u64 {
    std::env::var("MRD_BULK_MAX_MBPS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|mbps| mbps.clamp(1, 500) * 1_000_000)
        .unwrap_or(BULK_DEFAULT_MAX_BPS)
}

/// 专用 Bulk 流方向感知 Deficit 令牌桶限速器：
/// - 无视频发送方向（如 Viewer → Host）：不人为限速，交给 QUIC 拥塞控制与流优先级跑满真实带宽；
/// - 有视频发送方向（如 Host → Viewer）：仅在真实视频排队延迟升高时退避，避免误杀大文件吞吐；
/// - 累加 `next_send_at` 且仅当超前 >16ms 才休眠，彻底消除 Windows 15.6ms 定时器量化上限。
#[derive(Debug, Clone)]
pub(crate) struct BulkPacer {
    min_bps: u64,
    max_bps: u64,
    rate_bps: u64,
    last_lost: u64,
    last_cong: u64,
    last_ramp_at: tokio::time::Instant,
    next_send_at: tokio::time::Instant,
}

impl BulkPacer {
    pub(crate) fn new(max_bps: u64, now: tokio::time::Instant) -> Self {
        let max_bps = max_bps.max(BULK_MIN_BPS);
        Self {
            min_bps: BULK_MIN_BPS,
            max_bps,
            rate_bps: BULK_INITIAL_BPS.clamp(BULK_MIN_BPS, max_bps),
            last_lost: 0,
            last_cong: 0,
            last_ramp_at: now,
            next_send_at: now,
        }
    }

    #[cfg(test)]
    pub(crate) fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    /// 结合当前传输遥测与本端是否有视频发送更新速率；返回需要额外让路给视频流的休眠时长。
    pub(crate) fn observe(
        &mut self,
        now: tokio::time::Instant,
        has_video: bool,
        qd_ms: u32,
        lost: u64,
        cong: u64,
    ) -> Duration {
        let d_lost = lost.saturating_sub(self.last_lost);
        let _d_cong = cong.saturating_sub(self.last_cong);
        self.last_lost = lost;
        self.last_cong = cong;

        if !has_video {
            self.next_send_at = now;
            return Duration::ZERO;
        }

        let qd_known = qd_ms != QUEUE_DELAY_UNSET;
        let video_under_pressure =
            (qd_known && qd_ms >= 35) || (d_lost >= 20 && qd_known && qd_ms >= 20);
        if video_under_pressure {
            self.rate_bps = ((self.rate_bps as f64) * 0.6).round() as u64;
            if self.rate_bps < self.min_bps {
                self.rate_bps = self.min_bps;
            }
            self.last_ramp_at = now;
        } else if now.duration_since(self.last_ramp_at) >= Duration::from_millis(200)
            && (!qd_known || qd_ms < 25)
        {
            self.rate_bps = self
                .rate_bps
                .saturating_add(BULK_RAMP_STEP_BPS)
                .min(self.max_bps);
            self.last_ramp_at = now;
        }

        if qd_known && qd_ms >= 60 {
            Duration::from_millis(40)
        } else {
            Duration::ZERO
        }
    }

    /// 记账 `wire_bytes`；只有累计赤字超前 `now` 超过 16ms 时才返回需 `sleep_until` 的时间点，
    /// 消除每小块都 `sleep()` 导致的 Windows 15.6ms 量化天花板。
    pub(crate) fn charge_deficit(
        &mut self,
        now: tokio::time::Instant,
        has_video: bool,
        wire_bytes: usize,
    ) -> Option<tokio::time::Instant> {
        if !has_video {
            self.next_send_at = now;
            return None;
        }
        let rate = self.rate_bps.max(self.min_bps) as f64;
        let secs = ((wire_bytes as f64 * 8.0) / rate).min(0.5);
        let base = if self.next_send_at > now {
            self.next_send_at
        } else {
            now
        };
        self.next_send_at = base + Duration::from_secs_f64(secs);
        if self.next_send_at.saturating_duration_since(now) > BULK_SLEEP_QUANTUM {
            Some(self.next_send_at)
        } else {
            None
        }
    }
}

fn spawn_quic_pumps(
    conn: quinn::Connection,
    mut ctrl_send: quinn::SendStream,
    mut ctrl_recv: quinn::RecvStream,
    peer_addr: SocketAddr,
    is_client: bool,
) -> PeerChannel {
    let (ctrl_tx, mut ctrl_out_rx) = mpsc::channel::<ControlMsg>(256);
    let (ctrl_in_tx, ctrl_rx) = mpsc::channel::<ControlMsg>(256);
    let (bulk_tx, mut bulk_out_rx) = mpsc::channel::<BulkMsg>(32);
    let (bulk_in_tx, bulk_rx) = mpsc::channel::<BulkMsg>(32);
    let (bulk_fallback_tx, mut bulk_fallback_rx) = mpsc::channel::<ControlMsg>(8);
    let bulk_proto_v2 = Arc::new(AtomicBool::new(false));
    let bulk_active_until_ms = Arc::new(AtomicU64::new(0));
    let bulk_bytes_written = Arc::new(AtomicU64::new(0));
    let (video_tx, mut video_out_rx) = mpsc::channel::<WireVideoFrame>(16);
    let (video_in_tx, video_rx) = mpsc::channel::<WireVideoFrame>(8);
    let (lost_tx, lost_rx) = mpsc::channel::<u64>(8);
    let video_send_errors = Arc::new(AtomicU64::new(0));
    let fec_parity = Arc::new(AtomicU32::new(0));
    let fec_parity_send = fec_parity.clone();

    // 控制流设为最高 QUIC 调度优先级（10 > 视频流默认 0 > bulk 流 -10），
    // 保证键鼠输入与光标形状绝不被大关键帧或剪贴板大文件堵住。
    let _ = ctrl_send.set_priority(10);

    // 控制发送（带输入优先调度 + 纯 MouseMove 最新坐标合并；兼容旧对端时仅在空闲穿插 bulk 回退）。
    tokio::spawn(async move {
        let mut fallback_open = true;
        'ctrl_send: loop {
            let first = tokio::select! {
                biased;
                msg = ctrl_out_rx.recv() => match msg {
                    Some(m) => m,
                    None => break 'ctrl_send,
                },
                msg = bulk_fallback_rx.recv(), if fallback_open => match msg {
                    Some(m) => m,
                    None => {
                        fallback_open = false;
                        continue 'ctrl_send;
                    }
                },
            };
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

    // 控制接收（主控制流是会话生命线：一旦 EOF/出错/下游关闭，立即广播 ctrl_closed，
    // 驱动低优先级 bulk 任务与 bulk_recv 立刻退出并释放 ctrl_in_tx，避免会话滞留在 StreamingControl）。
    let (ctrl_closed_tx, ctrl_closed_rx) = tokio::sync::watch::channel(false);
    let ctrl_in_tx_main = ctrl_in_tx.clone();
    tokio::spawn(async move {
        while let Ok(msg) = tokio::select! {
            _ = ctrl_in_tx_main.closed() => {
                let _ = ctrl_closed_tx.send(true);
                return;
            }
            msg = read_control(&mut ctrl_recv) => msg,
        } {
            if ctrl_in_tx_main.send(msg).await.is_err() {
                break;
            }
        }
        let _ = ctrl_closed_tx.send(true);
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
    let queue_delay_sample_seq = Arc::new(AtomicU64::new(0));
    let queue_delay_seq_task = queue_delay_sample_seq.clone();
    let transport_rtt_ms = Arc::new(AtomicU32::new(QUEUE_DELAY_UNSET));
    let transport_cwnd_bytes = Arc::new(AtomicU64::new(0));
    let transport_lost_packets = Arc::new(AtomicU64::new(0));
    let transport_congestion_events = Arc::new(AtomicU64::new(0));
    let transport_acked_bps = Arc::new(AtomicU64::new(0));
    let video_bytes_written = Arc::new(AtomicU64::new(0));
    let video_bytes_written_task = video_bytes_written.clone();

    // 专用低优先级 QUIC 双向 Bulk 流（优先协商 BLK2 零 Base64 二进制帧，向后兼容 BLK1 JSON 帧，
    // priority=-10 < 视频 0 < 控制 10）；旧对端不支持时自动回退至 ctrl_send 空闲穿插 + 24 KiB Base64 切片。
    {
        let conn_bulk = conn.clone();
        let ctrl_in_tx_bulk = ctrl_in_tx;
        let bulk_in_tx_task = bulk_in_tx;
        let mut closed_rx = ctrl_closed_rx.clone();
        let mut closed_recv_rx = ctrl_closed_rx;
        let qd_bulk = queue_delay_ms.clone();
        let lost_bulk = transport_lost_packets.clone();
        let cong_bulk = transport_congestion_events.clone();
        let vwritten_bulk = video_bytes_written.clone();
        let bwritten_bulk = bulk_bytes_written.clone();
        let bactive_bulk = bulk_active_until_ms.clone();
        let bproto_bulk = bulk_proto_v2.clone();
        tokio::spawn(async move {
            #[derive(Clone, Copy, PartialEq, Eq)]
            enum BulkProto {
                V2,
                V1,
            }
            let handshake = tokio::select! {
                _ = closed_rx.wait_for(|&c| c) => return,
                _ = ctrl_in_tx_bulk.closed() => return,
                res = tokio::time::timeout(Duration::from_secs(3), async {
                    if !is_client {
                        let (mut s, mut r) = conn_bulk.open_bi().await.ok()?;
                        let _ = s.set_priority(-10);
                        s.write_all(BULK_STREAM_MAGIC_V2).await.ok()?;
                        let mut ack = [0u8; 4];
                        r.read_exact(&mut ack).await.ok()?;
                        let proto = if &ack == BULK_STREAM_MAGIC_V2 {
                            BulkProto::V2
                        } else if &ack == BULK_STREAM_MAGIC_V1 {
                            BulkProto::V1
                        } else {
                            return None;
                        };
                        Some((s, r, proto))
                    } else {
                        let (mut s, mut r) = conn_bulk.accept_bi().await.ok()?;
                        let _ = s.set_priority(-10);
                        let mut magic = [0u8; 4];
                        r.read_exact(&mut magic).await.ok()?;
                        let proto = if &magic == BULK_STREAM_MAGIC_V2 {
                            s.write_all(BULK_STREAM_MAGIC_V2).await.ok()?;
                            BulkProto::V2
                        } else if &magic == BULK_STREAM_MAGIC_V1 {
                            s.write_all(BULK_STREAM_MAGIC_V1).await.ok()?;
                            BulkProto::V1
                        } else {
                            return None;
                        };
                        Some((s, r, proto))
                    }
                }) => res,
            };

            let mut pacer = BulkPacer::new(bulk_max_bps_from_env(), tokio::time::Instant::now());
            if let Ok(Some((mut bulk_send, mut bulk_recv, proto))) = handshake {
                drop(bulk_fallback_tx);
                if proto == BulkProto::V2 {
                    bproto_bulk.store(true, Ordering::Release);
                    crate::log_diag("[rd-transport] bulk stream BLK2 binary ready (priority=-10)");
                } else {
                    crate::log_diag("[rd-transport] bulk stream BLK1 json ready (priority=-10)");
                }
                let ctrl_tx_in = ctrl_in_tx_bulk.clone();
                let bulk_tx_in = bulk_in_tx_task;
                tokio::spawn(async move {
                    match proto {
                        BulkProto::V2 => {
                            while let Ok(msg) = tokio::select! {
                                _ = closed_recv_rx.wait_for(|&c| c) => return,
                                _ = ctrl_tx_in.closed() => return,
                                msg = read_bulk_v2(&mut bulk_recv) => msg,
                            } {
                                match msg {
                                    BulkMsg::Control(c) => {
                                        if ctrl_tx_in.send(c).await.is_err() {
                                            break;
                                        }
                                    }
                                    chunk => {
                                        if bulk_tx_in.send(chunk).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        BulkProto::V1 => {
                            while let Ok(msg) = tokio::select! {
                                _ = closed_recv_rx.wait_for(|&c| c) => return,
                                _ = ctrl_tx_in.closed() => return,
                                msg = read_control(&mut bulk_recv) => msg,
                            } {
                                if ctrl_tx_in.send(msg).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
                while let Some(msg) = tokio::select! {
                    _ = closed_rx.wait_for(|&c| c) => None,
                    _ = ctrl_in_tx_bulk.closed() => None,
                    m = bulk_out_rx.recv() => m,
                } {
                    let has_video = vwritten_bulk.load(Ordering::Relaxed) > 0;
                    let extra_wait = pacer.observe(
                        tokio::time::Instant::now(),
                        has_video,
                        qd_bulk.load(Ordering::Relaxed),
                        lost_bulk.load(Ordering::Relaxed),
                        cong_bulk.load(Ordering::Relaxed),
                    );
                    if !extra_wait.is_zero() {
                        tokio::select! {
                            _ = closed_rx.wait_for(|&c| c) => break,
                            _ = tokio::time::sleep(extra_wait) => {}
                        }
                    }
                    bactive_bulk.store(now_epoch_ms().saturating_add(1500), Ordering::Relaxed);
                    match proto {
                        BulkProto::V2 => {
                            let write_res = tokio::select! {
                                _ = closed_rx.wait_for(|&c| c) => break,
                                res = tokio::time::timeout(
                                    Duration::from_secs(30),
                                    write_bulk_v2(&mut bulk_send, &msg),
                                ) => res,
                            };
                            match write_res {
                                Ok(Ok(wire_bytes)) => {
                                    bwritten_bulk.fetch_add(wire_bytes as u64, Ordering::Relaxed);
                                    bactive_bulk.store(
                                        now_epoch_ms().saturating_add(1500),
                                        Ordering::Relaxed,
                                    );
                                    if let Some(until) = pacer.charge_deficit(
                                        tokio::time::Instant::now(),
                                        has_video,
                                        wire_bytes,
                                    ) {
                                        tokio::select! {
                                            _ = closed_rx.wait_for(|&c| c) => break,
                                            _ = tokio::time::sleep_until(until) => {}
                                        }
                                    }
                                }
                                _ => {
                                    crate::log_diag("[rd-transport] bulk stream BLK2 write closed");
                                    break;
                                }
                            }
                        }
                        BulkProto::V1 => {
                            let mut closed_now = false;
                            for cmsg in msg.into_control_chunks() {
                                let write_res = tokio::select! {
                                    _ = closed_rx.wait_for(|&c| c) => { closed_now = true; break; },
                                    res = tokio::time::timeout(
                                        Duration::from_secs(30),
                                        write_control_len(&mut bulk_send, &cmsg),
                                    ) => res,
                                };
                                match write_res {
                                    Ok(Ok(wire_bytes)) => {
                                        bwritten_bulk
                                            .fetch_add(wire_bytes as u64, Ordering::Relaxed);
                                        bactive_bulk.store(
                                            now_epoch_ms().saturating_add(1500),
                                            Ordering::Relaxed,
                                        );
                                        if let Some(until) = pacer.charge_deficit(
                                            tokio::time::Instant::now(),
                                            has_video,
                                            wire_bytes,
                                        ) {
                                            tokio::select! {
                                                _ = closed_rx.wait_for(|&c| c) => { closed_now = true; break; },
                                                _ = tokio::time::sleep_until(until) => {}
                                            }
                                        }
                                    }
                                    _ => {
                                        crate::log_diag(
                                            "[rd-transport] bulk stream BLK1 write closed",
                                        );
                                        closed_now = true;
                                        break;
                                    }
                                }
                            }
                            if closed_now {
                                break;
                            }
                        }
                    }
                }
                let _ = bulk_send.finish();
            } else {
                drop(bulk_in_tx_task);
                crate::log_diag("[rd-transport] bulk stream unavailable, using paced fallback");
                while let Some(msg) = tokio::select! {
                    _ = closed_rx.wait_for(|&c| c) => None,
                    _ = ctrl_in_tx_bulk.closed() => None,
                    m = bulk_out_rx.recv() => m,
                } {
                    let has_video = vwritten_bulk.load(Ordering::Relaxed) > 0;
                    let mut closed_now = false;
                    for cmsg in msg.into_control_chunks() {
                        let extra_wait = pacer.observe(
                            tokio::time::Instant::now(),
                            has_video,
                            qd_bulk.load(Ordering::Relaxed),
                            lost_bulk.load(Ordering::Relaxed),
                            cong_bulk.load(Ordering::Relaxed),
                        );
                        if !extra_wait.is_zero() {
                            tokio::select! {
                                _ = closed_rx.wait_for(|&c| c) => { closed_now = true; break; },
                                _ = tokio::time::sleep(extra_wait) => {}
                            }
                        }
                        let wire_bytes = serde_json::to_vec(&cmsg)
                            .map(|v| v.len() + 4)
                            .unwrap_or(256);
                        bactive_bulk.store(now_epoch_ms().saturating_add(1500), Ordering::Relaxed);
                        if bulk_fallback_tx.send(cmsg).await.is_err() {
                            closed_now = true;
                            break;
                        }
                        bwritten_bulk.fetch_add(wire_bytes as u64, Ordering::Relaxed);
                        if let Some(until) =
                            pacer.charge_deficit(tokio::time::Instant::now(), has_video, wire_bytes)
                        {
                            tokio::select! {
                                _ = closed_rx.wait_for(|&c| c) => { closed_now = true; break; },
                                _ = tokio::time::sleep_until(until) => {}
                            }
                        }
                    }
                    if closed_now {
                        break;
                    }
                }
            }
        });
    }

    // 200ms 周期采样 QUIC 传输层真实 RTT / cwnd / 丢包 / 拥塞事件 / 净交付速率，供 ABR 即时消费。
    {
        let conn_stats = conn.clone();
        let rtt_slot = transport_rtt_ms.clone();
        let cwnd_slot = transport_cwnd_bytes.clone();
        let lost_slot = transport_lost_packets.clone();
        let cong_slot = transport_congestion_events.clone();
        let acked_bps_slot = transport_acked_bps.clone();
        let written_slot = video_bytes_written.clone();
        let bulk_written_slot = bulk_bytes_written.clone();
        let alive_tx = video_in_tx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(200));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_at = std::time::Instant::now();
            let mut last_written = 0u64;
            let mut last_lost_bytes = 0u64;
            loop {
                tokio::select! {
                    _ = alive_tx.closed() => break,
                    _ = tick.tick() => {}
                }
                let st = conn_stats.stats();
                let rtt_ms = st.path.rtt.as_millis().min((QUEUE_DELAY_UNSET - 1) as u128) as u32;
                rtt_slot.store(rtt_ms, Ordering::Relaxed);
                cwnd_slot.store(st.path.cwnd, Ordering::Relaxed);
                lost_slot.store(st.path.lost_packets, Ordering::Relaxed);
                cong_slot.store(st.path.congestion_events, Ordering::Relaxed);

                let now_t = std::time::Instant::now();
                let dt = now_t.saturating_duration_since(last_at).as_secs_f64();
                if dt >= 0.15 {
                    // 同时计入 video 与 bulk 已发送字节，避免 bulk 并发时 `st.path.lost_bytes`
                    // 只从视频字节里扣减造成虚假极低 `delivered_kbps`。
                    let cur_written = written_slot
                        .load(Ordering::Relaxed)
                        .saturating_add(bulk_written_slot.load(Ordering::Relaxed));
                    let d_written = cur_written.saturating_sub(last_written);
                    let d_lost = st.path.lost_bytes.saturating_sub(last_lost_bytes);
                    // 仅在窗口内确实有数据发出时更新交付速率 EWMA，避免静止桌面把估计拉成 0。
                    if d_written >= 16 * 1024 {
                        let delivered = d_written.saturating_sub(d_lost);
                        let inst_bps = (delivered as f64 * 8.0 / dt) as u64;
                        let prev = acked_bps_slot.load(Ordering::Relaxed);
                        let next = if prev == 0 {
                            inst_bps
                        } else {
                            (prev.saturating_mul(3).saturating_add(inst_bps)) / 4
                        };
                        acked_bps_slot.store(next, Ordering::Relaxed);
                    }
                    last_at = now_t;
                    last_written = cur_written;
                    last_lost_bytes = st.path.lost_bytes;
                }
            }
        });
    }
    let conn_diag = conn_send.clone();
    let acked_bps_diag = transport_acked_bps.clone();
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
                    update_queue_delay_ema(&queue_delay_task, &queue_delay_seq_task, pre_wait_ms);
                }
                // Phase 4：大帧微突发平滑 Pacing（按 1.8× 总预算码率，仅对 >16 KiB 帧生效，
                // 上限 20ms，防止单帧突发打爆 TUN 发送队列；普通小 P 帧零等待直发）。
                let rate_bps = transport_bitrate_task.load(Ordering::Relaxed);
                if rate_bps > 0 && frame.data.len() > 16 * 1024 {
                    let now_t = tokio::time::Instant::now();
                    if next_pace_at > now_t {
                        tokio::time::sleep_until(next_pace_at).await;
                    }
                    let pace_secs =
                        ((frame.data.len() as f64 * 8.0) / (rate_bps as f64 * 1.8)).min(0.020);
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
                                Ok(Ok(s)) => {
                                    // 视频流显式低优先级（0 < 控制流 10），保证输入与心跳优先调度。
                                    let _ = s.set_priority(0);
                                    uni = Some(s);
                                }
                                _ => {
                                    send_errors.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                        let stream = uni.as_mut().expect("stream just opened");
                        // 写超时放宽到 1.2s..3.0s：避免显示切换/短暂抖动误重置单向流引发黑屏断链。
                        let budget_secs = ((frame.data.len() as f64) / 250_000.0).clamp(1.2, 3.0);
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
                        update_queue_delay_ema(
                            &queue_delay_task,
                            &queue_delay_seq_task,
                            total_wait_ms,
                        );
                        if write_ms >= 100 || !matches!(write_res, Ok(Ok(()))) {
                            let now_log = now_epoch_ms();
                            if now_log.saturating_sub(last_slow_log_ms) >= 2000 {
                                last_slow_log_ms = now_log;
                                let pst = conn_diag.stats().path;
                                crate::log_diag(&format!(
                                    "[rd-transport] slow_video_write ok={} kf={} bytes={} pre_ms={} write_ms={} total_ms={} qd_ema_ms={} rate_kbps={} cwnd={} lost={} mtu={} delivered_kbps={}",
                                    matches!(write_res, Ok(Ok(()))),
                                    frame.keyframe,
                                    frame.data.len(),
                                    pre_wait_ms,
                                    write_ms,
                                    total_wait_ms,
                                    queue_delay_task.load(Ordering::Relaxed),
                                    rate_bps / 1000,
                                    pst.cwnd,
                                    pst.lost_packets,
                                    pst.current_mtu,
                                    acked_bps_diag.load(Ordering::Relaxed) / 1000
                                ));
                            }
                        }
                        match write_res {
                            Ok(Ok(())) => {
                                video_bytes_written_task.fetch_add(
                                    (hdr.len() + frame.data.len()) as u64,
                                    Ordering::Relaxed,
                                );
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
                    let hdr_timeout = if fallback_reassembler.is_none() {
                        Duration::from_secs(30)
                    } else {
                        Duration::from_secs(3)
                    };
                    loop {
                        let mut hdr = [0u8; 17];
                        let read_hdr = tokio::select! {
                            _ = tx.closed() => return,
                            r = tokio::time::timeout(hdr_timeout, uni.read_exact(&mut hdr)) => r,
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
                            r = tokio::time::timeout(Duration::from_secs(5), uni.read_exact(&mut data)) => r,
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
        bulk_tx,
        bulk_rx,
        bulk_proto_v2,
        bulk_active_until_ms,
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
        queue_delay_sample_seq,
        transport_rtt_ms,
        transport_cwnd_bytes,
        transport_lost_packets,
        transport_congestion_events,
        transport_acked_bps,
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
    let (bulk_tx, mut bulk_out_rx) = mpsc::channel::<BulkMsg>(32);
    let (_bulk_in_tx, bulk_rx) = mpsc::channel::<BulkMsg>(32);
    let bulk_proto_v2 = Arc::new(AtomicBool::new(false));
    let bulk_active_until_ms = Arc::new(AtomicU64::new(0));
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
    let queue_delay_sample_seq = Arc::new(AtomicU64::new(0));
    let queue_delay_seq_task = queue_delay_sample_seq.clone();
    let send_errors_task = video_send_errors.clone();

    // 复用发送：严格优先控制消息，其次视频帧，最后经 BulkPacer 限速穿插大块消息。
    let qd_tcp_bulk = queue_delay_ms.clone();
    tokio::spawn(async move {
        let mut pending = None;
        let mut deadline = tokio::time::Instant::now();
        let mut bulk_next_at = tokio::time::Instant::now();
        let mut pacer = BulkPacer::new(bulk_max_bps_from_env(), tokio::time::Instant::now());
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
                        update_queue_delay_ema(&queue_delay_task, &queue_delay_seq_task, wait);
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
                Some(msg) = bulk_out_rx.recv(), if pending.is_none() => {
                    let has_video = datagrams_sent_task.load(Ordering::Relaxed) > 0;
                    for cmsg in msg.into_control_chunks() {
                        let now = tokio::time::Instant::now();
                        if bulk_next_at > now {
                            tokio::time::sleep_until(bulk_next_at).await;
                        }
                        let extra = pacer.observe(
                            tokio::time::Instant::now(),
                            has_video,
                            qd_tcp_bulk.load(Ordering::Relaxed),
                            0,
                            0,
                        );
                        if !extra.is_zero() {
                            tokio::time::sleep(extra).await;
                        }
                        let Ok(bytes) = serde_json::to_vec(&cmsg) else { continue; };
                        let bytes = zeroize::Zeroizing::new(bytes);
                        if bytes.len() > MAX_CONTROL_MSG_BYTES { continue; }
                        let mut hdr = [0u8; 5];
                        hdr[0] = CHAN_CONTROL;
                        hdr[1..5].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                        if !write_tcp_packet(&mut writer, &hdr, &bytes).await {
                            return;
                        }
                        if let Some(until) = pacer.charge_deficit(
                            tokio::time::Instant::now(),
                            has_video,
                            5 + bytes.len(),
                        ) {
                            bulk_next_at = until;
                        } else {
                            bulk_next_at = tokio::time::Instant::now();
                        }
                    }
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
        bulk_tx,
        bulk_rx,
        bulk_proto_v2,
        bulk_active_until_ms,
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
        queue_delay_sample_seq,
        transport_rtt_ms: Arc::new(AtomicU32::new(QUEUE_DELAY_UNSET)),
        transport_cwnd_bytes: Arc::new(AtomicU64::new(0)),
        transport_lost_packets: Arc::new(AtomicU64::new(0)),
        transport_congestion_events: Arc::new(AtomicU64::new(0)),
        transport_acked_bps: Arc::new(AtomicU64::new(0)),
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

    #[test]
    fn control_priority_places_input_above_audio_and_bulk() {
        let input = ControlMsg::Input {
            events: vec![crate::input::InputEvent::Key {
                code: "KeyA".into(),
                down: true,
            }],
        };
        let ping = ControlMsg::Ping { seq: 1, sent_ms: 0 };
        let audio = ControlMsg::AudioFrame {
            seq: 1,
            sample_rate: 48_000,
            channels: 2,
            codec: "opus".into(),
            data_b64: String::new(),
        };
        let chunk = ControlMsg::FileUploadChunk {
            transfer_id: "t".into(),
            offset: 0,
            data_b64: "AA==".into(),
        };
        assert!(control_msg_priority(&input) < control_msg_priority(&ping));
        assert!(control_msg_priority(&ping) < control_msg_priority(&audio));
        assert!(control_msg_priority(&audio) < control_msg_priority(&chunk));
    }

    #[test]
    fn queue_delay_ema_updates_seq_and_decays_faster() {
        let slot = AtomicU32::new(QUEUE_DELAY_UNSET);
        let seq = AtomicU64::new(0);
        update_queue_delay_ema(&slot, &seq, 400);
        assert_eq!(slot.load(Ordering::Relaxed), 400);
        assert_eq!(seq.load(Ordering::Relaxed), 1);
        update_queue_delay_ema(&slot, &seq, 0);
        // 3/4 * 400 = 300 (faster decay than old 7/8 = 350)
        assert_eq!(slot.load(Ordering::Relaxed), 300);
        assert_eq!(seq.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn bulk_pacer_backs_off_on_loss_and_ramps_up_when_clean() {
        let base = tokio::time::Instant::now();
        let mut pacer = BulkPacer::new(100_000_000, base);
        assert_eq!(pacer.rate_bps(), BULK_INITIAL_BPS);

        // No video on this direction -> zero pacing delay regardless of loss/qd
        let y = pacer.observe(base + Duration::from_millis(100), false, 90, 500, 10);
        assert!(y.is_zero());
        assert!(pacer.charge_deficit(base, false, 64 * 1024).is_none());

        // With video: clean after 250ms -> additive increase +4 Mbps
        let y = pacer.observe(base + Duration::from_millis(250), true, 5, 500, 10);
        assert!(y.is_zero());
        assert_eq!(pacer.rate_bps(), BULK_INITIAL_BPS + BULK_RAMP_STEP_BPS);

        // Small loss burst with low queue delay (qd=2ms) must NOT choke bulk
        let y = pacer.observe(base + Duration::from_millis(300), true, 2, 510, 11);
        assert!(y.is_zero());
        assert_eq!(pacer.rate_bps(), BULK_INITIAL_BPS + BULK_RAMP_STEP_BPS);

        // Real video queue pressure (qd=40ms) -> multiplicative backoff x0.6
        let y = pacer.observe(base + Duration::from_millis(350), true, 40, 510, 11);
        assert!(y.is_zero());
        assert_eq!(
            pacer.rate_bps(),
            (((BULK_INITIAL_BPS + BULK_RAMP_STEP_BPS) as f64) * 0.6).round() as u64
        );

        // High queue delay >=60ms -> backoff + 40ms yield
        let y = pacer.observe(base + Duration::from_millis(400), true, 80, 510, 11);
        assert_eq!(y, Duration::from_millis(40));

        // Clamped at min 2 Mbps
        for i in 1..=8u64 {
            let _ = pacer.observe(
                base + Duration::from_millis(400 + i * 50),
                true,
                40,
                510,
                11,
            );
        }
        assert_eq!(pacer.rate_bps(), BULK_MIN_BPS);

        // Deficit token bucket avoids sleeping for tiny individual chunks
        let mut dp = BulkPacer::new(100_000_000, base);
        // At 12 Mbps, 4 KiB = 2.7ms -> below 16ms quantum, returns None
        assert!(dp.charge_deficit(base, true, 4 * 1024).is_none());
        // Enough chunks to exceed 16ms deficit -> returns Some(until)
        let mut woke = false;
        for _ in 0..10 {
            if dp.charge_deficit(base, true, 4 * 1024).is_some() {
                woke = true;
                break;
            }
        }
        assert!(woke, "deficit token bucket should sleep once >16ms ahead");
    }

    #[tokio::test]
    async fn quic_bulk_channel_delivers_large_payload_without_blocking_control_ping() {
        let cert = crate::session::EphemeralCert::generate().unwrap();
        let spki = cert.spki_sha256;
        let listener = Listener::bind(TransportMode::Quic, "127.0.0.1:0".parse().unwrap(), &cert)
            .await
            .unwrap();
        let addr = listener.local_addr();

        let server_task = tokio::spawn(async move {
            let mut ch = listener.accept().await.unwrap();
            let mut got_ping = false;
            let mut got_chunks = 0usize;
            let mut got_bytes = 0usize;
            while !(got_ping && got_chunks == 4) {
                tokio::select! {
                    msg = tokio::time::timeout(Duration::from_secs(5), ch.ctrl_rx.recv()) => {
                        let msg = msg.expect("server ctrl timeout").expect("server ctrl_rx closed");
                        if let ControlMsg::Ping { seq, sent_ms } = msg {
                            got_ping = true;
                            ch.ctrl_tx.send(ControlMsg::Pong { seq, sent_ms }).await.unwrap();
                        }
                    }
                    bmsg = tokio::time::timeout(Duration::from_secs(5), ch.bulk_rx.recv()) => {
                        let bmsg = bmsg.expect("server bulk timeout").expect("server bulk_rx closed");
                        if let BulkMsg::FileChunk { data, .. } = bmsg {
                            got_chunks += 1;
                            got_bytes += data.len();
                        }
                    }
                }
            }
            assert!(
                ch.bulk_proto_v2.load(Ordering::Acquire),
                "BLK2 must negotiate"
            );
            assert!(got_ping, "ping must arrive over priority control stream");
            assert_eq!(
                got_chunks, 4,
                "all binary bulk chunks must arrive over BLK2"
            );
            assert_eq!(got_bytes, 4 * 64 * 1024);
        });

        let mut client = connect(TransportMode::Quic, addr, spki).await.unwrap();
        client
            .ctrl_tx
            .send(ControlMsg::Ping {
                seq: 1,
                sent_ms: 42,
            })
            .await
            .unwrap();
        let chunk_data = vec![0x5Au8; 64 * 1024];
        for i in 0..4u64 {
            client
                .bulk_tx
                .send(BulkMsg::FileChunk {
                    offer_id: "bulk-v2-test".into(),
                    entry_id: "e0".into(),
                    rel_path: "big.bin".into(),
                    offset: i * 64 * 1024,
                    total_bytes: 4 * 64 * 1024,
                    data: chunk_data.clone(),
                    eof: i == 3,
                    sha256: (i == 3).then(|| "0".repeat(64)),
                })
                .await
                .unwrap();
        }
        let pong = tokio::time::timeout(Duration::from_secs(5), client.ctrl_rx.recv())
            .await
            .expect("client pong timeout")
            .expect("client ctrl_rx closed");
        assert!(matches!(
            pong,
            ControlMsg::Pong {
                seq: 1,
                sent_ms: 42
            }
        ));
        server_task.await.unwrap();
        assert!(client.bulk_proto_v2.load(Ordering::Acquire));
    }
}
