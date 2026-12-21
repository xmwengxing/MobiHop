//! Android 远程桌面 QUIC 客户端（`quinn` + `rustls/ring` + SPKI pin / TOFU）。
//!
//! 与 `plugins/remote-desktop/companion/src/transport.rs::spawn_quic_pumps` 对齐：
//! - 客户端开启一条双向控制流（4 字节大端长度 + UTF-8 JSON，上限 256 KiB）；
//! - Host 开启单条可靠单向视频流（17 字节帧头：keyframe/frame_id/pts_us/len + Annex-B），
//!   流结束/重置后继续 `accept_uni` 接收新流；
//! - ALPN `mrd/1`，TLS 1.3；邀请码模式严格校验 SPKI SHA-256，直连模式 TOFU 并返回首次指纹；
//! - Android 上 UDP socket 在发送前调用 `VpnService.protect(fd)` 绕过 MobiHop VPN TUN。
//!
//! JNI 返回约定：`nativeConnect` 返回 JSON `{"ok":true,"handle":...,"fingerprint":"sha256:..."}`
//! 或 `{"ok":false,"error":"..."}`；读取失败抛 `java.io.IOException`；所有调用 `catch_unwind`。

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring};
use jni::JNIEnv;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, RecvStream, SendStream, TransportConfig,
    VarInt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ALPN_MRD1: &[u8] = b"mrd/1";
const MAX_CONTROL_BYTES: usize = 256 * 1024;
const MAX_VIDEO_BYTES: usize = 4 * 1024 * 1024;
const SERVER_NAME: &str = "mobihop-rd.local";

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static SESSIONS: OnceLock<Mutex<HashMap<u64, Arc<QuicSession>>>> = OnceLock::new();

fn runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .thread_name("mrd-quic")
        .build()
        .map_err(|e| format!("创建 QUIC 运行时失败: {e}"))?;
    let _ = RUNTIME.set(rt);
    RUNTIME
        .get()
        .ok_or_else(|| "QUIC 运行时未初始化".to_string())
}

fn sessions() -> &'static Mutex<HashMap<u64, Arc<QuicSession>>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

// ───────────────────────────── SPKI / TLS ─────────────────────────────

fn format_spki_pin(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in digest {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn parse_pin_hex(raw: &str) -> Result<[u8; 32], String> {
    let hex = raw.trim().trim_start_matches("sha256:");
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("证书指纹格式不合法".to_string());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "证书指纹格式不合法".to_string())?;
    }
    Ok(out)
}

/// 从 X.509 DER 证书中提取 SubjectPublicKeyInfo（SPKI）的完整 TLV 并计算 SHA-256。
/// 与 `plugins/remote-desktop/companion/src/session.rs::cert_spki_sha256` 逐字节一致。
fn cert_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let (_, cert_body) = der_tlv(cert_der, 0x30)?;
    let (_, tbs_body) = der_tlv(cert_body, 0x30)?;
    let mut rest = tbs_body;
    if rest.first().copied() == Some(0xA0) {
        let (_, _, after) = der_next(rest)?;
        rest = after;
    }
    for _ in 0..5 {
        let (_, _, after) = der_next(rest)?;
        rest = after;
    }
    let (tag, spki_tlv, _) = der_next(rest)?;
    if tag != 0x30 {
        return None;
    }
    let digest = Sha256::digest(spki_tlv);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

fn der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (tag, full, _) = der_next(input)?;
    if tag != expected_tag {
        return None;
    }
    let hdr_len = der_header_len(input)?;
    Some((full, &full[hdr_len..]))
}

fn der_header_len(input: &[u8]) -> Option<usize> {
    let b = *input.get(1)?;
    if b & 0x80 == 0 {
        Some(2)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        Some(2 + n)
    }
}

fn der_next(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let b = *input.get(1)?;
    let (hdr, len) = if b & 0x80 == 0 {
        (2usize, b as usize)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &byte in &input[2..2 + n] {
            len = (len << 8) | byte as usize;
        }
        (2 + n, len)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[end..]))
}

/// 严格 SPKI Pin 校验器：不依赖系统 CA，只接受 SPKI SHA-256 精确匹配的证书。
#[derive(Debug)]
struct SpkiPinVerifier {
    expected_spki: [u8; 32],
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl SpkiPinVerifier {
    fn new(expected_spki: [u8; 32]) -> Arc<Self> {
        let provider = rustls::crypto::ring::default_provider();
        Arc::new(Self {
            expected_spki,
            supported: provider.signature_verification_algorithms,
        })
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = cert_spki_sha256(end_entity.as_ref())
            .ok_or_else(|| TlsError::General("server certificate SPKI parse failed".into()))?;
        if actual != self.expected_spki {
            return Err(TlsError::General("server SPKI pin mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

type CapturedSpki = Arc<Mutex<Option<[u8; 32]>>>;

/// 直连 TOFU 校验器：完成签名校验并捕获首次看到的 SPKI SHA-256。
#[derive(Debug)]
struct TofuCertVerifier {
    captured_spki: CapturedSpki,
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl TofuCertVerifier {
    fn new() -> (Arc<Self>, CapturedSpki) {
        let provider = rustls::crypto::ring::default_provider();
        let captured = Arc::new(Mutex::new(None));
        (
            Arc::new(Self {
                captured_spki: captured.clone(),
                supported: provider.signature_verification_algorithms,
            }),
            captured,
        )
    }
}

impl ServerCertVerifier for TofuCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = cert_spki_sha256(end_entity.as_ref())
            .ok_or_else(|| TlsError::General("server certificate SPKI parse failed".into()))?;
        *self.captured_spki.lock().unwrap_or_else(|e| e.into_inner()) = Some(actual);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

fn build_client_tls(
    pin: Option<[u8; 32]>,
) -> Result<(rustls::ClientConfig, Option<CapturedSpki>), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (verifier, captured): (Arc<dyn ServerCertVerifier>, Option<CapturedSpki>) = match pin {
        Some(expected) => (SpkiPinVerifier::new(expected), None),
        None => {
            let (verifier, captured) = TofuCertVerifier::new();
            (verifier, Some(captured))
        }
    };
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 配置失败: {e}"))?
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
    tc.max_concurrent_uni_streams(VarInt::from_u32(128));
    tc.receive_window(VarInt::from_u32(4 * 1024 * 1024));
    tc.stream_receive_window(VarInt::from_u32(1024 * 1024));
    tc.send_window(4 * 1024 * 1024);
    Arc::new(tc)
}

// ───────────────────────────── 会话 ─────────────────────────────

struct QuicSession {
    endpoint: Endpoint,
    conn: Connection,
    send: Mutex<SendStream>,
    recv: Mutex<RecvStream>,
    video: Mutex<Option<RecvStream>>,
    closed: AtomicBool,
}

impl QuicSession {
    fn send_control(&self, json: &str) -> Result<(), String> {
        if self.closed.load(Ordering::SeqCst) {
            return Err("连接已关闭".to_string());
        }
        let bytes = json.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_BYTES {
            return Err("控制消息长度非法".to_string());
        }
        let rt = runtime()?;
        let mut stream = self.send.lock().unwrap_or_else(|e| e.into_inner());
        rt.block_on(async {
            let write_fut = async {
                stream
                    .write_all(&(bytes.len() as u32).to_be_bytes())
                    .await?;
                stream.write_all(bytes).await?;
                Ok::<(), quinn::WriteError>(())
            };
            match tokio::time::timeout(Duration::from_secs(5), write_fut).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(format!("QUIC 发送失败: {e}")),
                Err(_) => Err("QUIC 发送超时".to_string()),
            }
        })
    }

    fn read_control(&self) -> Result<String, String> {
        if self.closed.load(Ordering::SeqCst) {
            return Err("连接已关闭".to_string());
        }
        let rt = runtime()?;
        let mut recv = self.recv.lock().unwrap_or_else(|e| e.into_inner());
        let result = rt.block_on(async {
            let mut len_buf = [0u8; 4];
            recv.read_exact(&mut len_buf)
                .await
                .map_err(|e| format!("QUIC 控制流读取失败: {e}"))?;
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_CONTROL_BYTES {
                return Err(format!("控制帧长度非法: {len}"));
            }
            let mut body = vec![0u8; len];
            recv.read_exact(&mut body)
                .await
                .map_err(|e| format!("QUIC 控制流读取失败: {e}"))?;
            String::from_utf8(body).map_err(|_| "控制消息不是合法 UTF-8".to_string())
        });
        result
    }

    fn read_video(&self) -> Result<Vec<u8>, String> {
        let rt = runtime()?;
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err("连接已关闭".to_string());
            }
            let stream_opt = self.video.lock().unwrap_or_else(|e| e.into_inner()).take();
            let mut stream = match stream_opt {
                Some(stream) => stream,
                None => rt
                    .block_on(self.conn.accept_uni())
                    .map_err(|e| format!("QUIC 接收视频流失败: {e}"))?,
            };
            let one = rt.block_on(async {
                let mut hdr = [0u8; 17];
                if let Err(_e) = stream.read_exact(&mut hdr).await {
                    return ReadOne::StreamEnd;
                }
                let len = u32::from_be_bytes([hdr[13], hdr[14], hdr[15], hdr[16]]) as usize;
                if len == 0 || len > MAX_VIDEO_BYTES {
                    return ReadOne::ProtocolError(format!("视频帧长度非法: {len}"));
                }
                let mut data = vec![0u8; len];
                if let Err(_e) = stream.read_exact(&mut data).await {
                    return ReadOne::StreamEnd;
                }
                let mut out = Vec::with_capacity(13 + len);
                out.extend_from_slice(&hdr[0..13]);
                out.extend_from_slice(&data);
                ReadOne::Frame(out)
            });
            match one {
                ReadOne::Frame(frame) => {
                    // Host 默认整个会话复用同一条单向视频流；读完一帧后必须把流放回，
                    // 否则下一次调用会等 accept_uni()，Host 只能频繁重开流（实测掉到 ~6fps）。
                    *self.video.lock().unwrap_or_else(|e| e.into_inner()) = Some(stream);
                    return Ok(frame);
                }
                ReadOne::StreamEnd => {
                    // Host 在写超时/出错后会关闭旧单向流并重开新流；继续 accept_uni。
                    if self.closed.load(Ordering::SeqCst) {
                        return Err("连接已关闭".to_string());
                    }
                    continue;
                }
                ReadOne::ProtocolError(reason) => return Err(reason),
            }
        }
    }
}

enum ReadOne {
    Frame(Vec<u8>),
    StreamEnd,
    ProtocolError(String),
}

fn close_session(handle: u64) {
    let session = sessions()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&handle);
    if let Some(session) = session {
        session.closed.store(true, Ordering::SeqCst);
        session
            .conn
            .close(VarInt::from_u32(0), b"client_disconnect");
        session
            .endpoint
            .close(VarInt::from_u32(0), b"client_disconnect");
    }
}

// ───────────────────────────── JNI 桥 ─────────────────────────────

fn read_string(env: &mut JNIEnv, value: &JString) -> Result<String, String> {
    env.get_string(value)
        .map(|s| s.to_string_lossy().into_owned())
        .map_err(|e| format!("读取 Java 字符串失败: {e}"))
}

fn read_optional_string(env: &mut JNIEnv, value: &JString) -> Result<Option<String>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let s = read_string(env, value)?;
    if s.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(s))
    }
}

fn respond_json(env: &mut JNIEnv, body: Value) -> jstring {
    match env.new_string(body.to_string()) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn respond_connect(host: String, port: u16, pin_hex: Option<String>, timeout_ms: u64) -> Value {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        connect_session(host, port, pin_hex, timeout_ms)
    }));
    match result {
        Ok(Ok((handle, fingerprint))) => {
            json!({"ok": true, "handle": handle, "fingerprint": fingerprint})
        }
        Ok(Err(error)) => json!({"ok": false, "error": normalize_connect_error(&error)}),
        Err(panic_payload) => {
            let detail = panic_payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic_payload.downcast_ref::<String>().map(|s| s.as_str()))
                .unwrap_or("未知原生 panic");
            json!({"ok": false, "error": format!("原生层 panic: {detail}")})
        }
    }
}

fn normalize_connect_error(error: &str) -> String {
    let lower = error.to_ascii_lowercase();
    if lower.contains("spki pin mismatch") || lower.contains("pin mismatch") {
        "远端证书指纹不匹配，已拒绝连接".to_string()
    } else {
        error.to_string()
    }
}

fn connect_session(
    host: String,
    port: u16,
    pin_hex: Option<String>,
    timeout_ms: u64,
) -> Result<(u64, String), String> {
    let pin = match pin_hex {
        Some(raw) => Some(parse_pin_hex(&raw)?),
        None => None,
    };
    let rt = runtime()?;
    let timeout = Duration::from_millis(timeout_ms.clamp(500, 30_000));
    let established = rt
        .block_on(async { tokio::time::timeout(timeout, establish(host, port, pin)).await })
        .map_err(|_| "连接超时（QUIC 握手未完成）".to_string())??;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let session = Arc::new(QuicSession {
        endpoint: established.endpoint,
        conn: established.conn,
        send: Mutex::new(established.send),
        recv: Mutex::new(established.recv),
        video: Mutex::new(None),
        closed: AtomicBool::new(false),
    });
    sessions()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, session);
    Ok((id, established.fingerprint))
}

struct Established {
    endpoint: Endpoint,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    fingerprint: String,
}

async fn establish(host: String, port: u16, pin: Option<[u8; 32]>) -> Result<Established, String> {
    let addr = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("解析主机失败: {e}"))?
        .next()
        .ok_or_else(|| "找不到主机地址".to_string())?;
    let (tls, captured) = build_client_tls(pin)?;
    let quic_crypto =
        QuicClientConfig::try_from(tls).map_err(|e| format!("QUIC TLS 配置失败: {e}"))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(quic_transport_config());

    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp = UdpSocket::bind(bind_addr).map_err(|e| format!("绑定 UDP 失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if !mobihop_transport::protect_raw_fd(udp.as_raw_fd()) {
            return Err("VpnService.protect 失败，UDP socket 无法绕过 VPN".to_string());
        }
    }
    udp.set_nonblocking(true)
        .map_err(|e| format!("设置 UDP 非阻塞失败: {e}"))?;
    let mut endpoint = Endpoint::new(
        EndpointConfig::default(),
        None,
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| format!("创建 QUIC endpoint 失败: {e}"))?;
    endpoint.set_default_client_config(client_cfg);
    let connecting = endpoint
        .connect(addr, SERVER_NAME)
        .map_err(|e| format!("QUIC 发起连接失败: {e}"))?;
    let conn = connecting
        .await
        .map_err(|e| format!("QUIC 握手失败: {e}"))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("QUIC 打开控制流失败: {e}"))?;
    let fingerprint = match pin {
        Some(p) => format_spki_pin(&p),
        None => captured
            .and_then(|slot| *slot.lock().unwrap_or_else(|e| e.into_inner()))
            .map(|digest| format_spki_pin(&digest))
            .unwrap_or_default(),
    };
    if fingerprint.is_empty() {
        return Err("未能读取远端证书指纹".to_string());
    }
    Ok(Established {
        endpoint,
        conn,
        send,
        recv,
        fingerprint,
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mobihop_android_remotedesktop_session_QuicNative_nativeConnect<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    host: JString<'local>,
    port: jint,
    pin_hex: JString<'local>,
    timeout_ms: jint,
) -> jstring {
    let host = match read_string(&mut env, &host) {
        Ok(v) => v,
        Err(err) => return respond_json(&mut env, json!({"ok": false, "error": err})),
    };
    let pin = match read_optional_string(&mut env, &pin_hex) {
        Ok(v) => v,
        Err(err) => return respond_json(&mut env, json!({"ok": false, "error": err})),
    };
    if !(1..=65535).contains(&port) {
        return respond_json(
            &mut env,
            json!({"ok": false, "error": "端口不合法（1–65535）"}),
        );
    }
    let timeout = if timeout_ms <= 0 {
        8000
    } else {
        timeout_ms as u64
    };
    let body = respond_connect(host, port as u16, pin, timeout);
    respond_json(&mut env, body)
}

#[no_mangle]
pub extern "system" fn Java_com_mobihop_android_remotedesktop_session_QuicNative_nativeSendControl<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    json_text: JString<'local>,
) -> jboolean {
    let text = match read_string(&mut env, &json_text) {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = sessions()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(handle as u64))
            .cloned()
            .ok_or_else(|| "会话不存在".to_string())?;
        session.send_control(&text)
    }));
    match result {
        Ok(Ok(())) => 1,
        _ => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mobihop_android_remotedesktop_session_QuicNative_nativeReadControl<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = sessions()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(handle as u64))
            .cloned()
            .ok_or_else(|| "会话不存在".to_string())?;
        session.read_control()
    }));
    match result {
        Ok(Ok(text)) => match env.new_string(text) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Ok(Err(err)) => {
            let _ = env.throw_new("java/io/IOException", err);
            std::ptr::null_mut()
        }
        Err(_) => {
            let _ = env.throw_new("java/io/IOException", "原生层 panic");
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mobihop_android_remotedesktop_session_QuicNative_nativeReadVideo<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jbyteArray {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = sessions()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(handle as u64))
            .cloned()
            .ok_or_else(|| "会话不存在".to_string())?;
        session.read_video()
    }));
    match result {
        Ok(Ok(frame)) => match env.byte_array_from_slice(&frame) {
            Ok(arr) => arr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Ok(Err(err)) => {
            let _ = env.throw_new("java/io/IOException", err);
            std::ptr::null_mut()
        }
        Err(_) => {
            let _ = env.throw_new("java/io/IOException", "原生层 panic");
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mobihop_android_remotedesktop_session_QuicNative_nativeClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        close_session(handle as u64);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_hex_validation_and_formatting_roundtrip() {
        let raw = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let bytes = parse_pin_hex(&format!("sha256:{raw}")).unwrap();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[31], 0xef);
        assert_eq!(format_spki_pin(&bytes), format!("sha256:{raw}"));
        assert!(parse_pin_hex("sha256:abcd").is_err());
        assert!(parse_pin_hex(&"g".repeat(64)).is_err());
    }

    #[test]
    fn spki_parser_rejects_truncated_der() {
        assert!(cert_spki_sha256(&[0x30, 0x00]).is_none());
        assert!(cert_spki_sha256(&[]).is_none());
    }
}
