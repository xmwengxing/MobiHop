//! P4.1：WSS（WebSocket over TLS）传输 —— 链路级「伪装层」实现。
//!
//! ## 安全边界（必须先读）
//!
//! **仅有 TLS 不足以认证邻居。** 普通节点在装链前还必须完成 ADR-0019；业务身份由 Noise IKpsk2 握手 +
//! 端到端 AEAD（`mobihop-dataplane::session`）保证：即使 TLS 被中间人终结/重放，
//! 没有 PSK 也无法通过 Noise 握手或伪造 Data 帧。TLS 的作用是让流量看起来像普通
//! HTTPS，从而穿过「UDP 被限速/掐断」的网络。
//!
//! - 客户端默认 **证书指纹 pinning**（配置 `ws_fingerprint` = 叶子证书 SHA-256）；
//!   **校验失败 = 拒绝连接**（`TransportError`，绝不静默降级到明文/跳过校验）。
//! - 仅供开发的 `insecure_skip_verify` 必须由配置显式开启，构建客户端时会打 WARN；
//!   此时仍走 TLS（加密），只是不校验服务端证书。
//! - 服务端不要求客户端证书；`[[ws_listen]]` 的 cert/key 由用户自备，
//!   **程序不自动生成证书**（避免把自签私钥写进部署目录）。
//!
//! ## 分帧
//!
//! 复用既有 32B 线速头：**一个 WS 二进制消息 = 一个完整 MobiHop 帧**
//! （32B 头 + 载荷，≤ [`MAX_WIRE_FRAME`]）。接收侧严格校验长度/头部：
//! 超长或畸形一律返回错误（由路由层 `recv_loop` 摘除链路），**不截断、不猜测**。
//! 这样 UDP/TCP/Memory/Hub/WSS 五种链路对路由层完全等价（`Arc<dyn PeerLink>`）。

use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use mobihop_proto::{Header, HEADER_LEN, MAX_FRAME};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
#[cfg(test)]
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::WebSocketStream;

use crate::error::TransportError;
use crate::link::{BoxFuture, LinkTransportKind, PeerLink};

/// 单帧线速上限（32B 头 + [`MAX_FRAME`] 载荷）。WSS 消息与 UDP 帧同口径。
pub const MAX_WIRE_FRAME: usize = HEADER_LEN + MAX_FRAME;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// PLAT-3：单次 WSS 发送（含等锁、写帧与 flush）的上限。链路静默死亡时对端
/// TCP 接收窗口不再前进，底层写可能永久挂起；有界等待可避免持锁发送把心跳
/// 与路由维护任务一起拖死（对端失联应由心跳/活性超时摘除，而不是无限阻塞）。
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// 心跳 WS Ping 发送超时（比普通数据帧更短，保证心跳任务能按时做活性判断）。
const WS_PING_TIMEOUT: Duration = Duration::from_secs(3);
/// 关闭帧发送超时（尽力而为，对端已失联时不能阻塞摘除流程）。
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// 客户端链路的 TLS 流类型别名。
pub type ClientTlsStream = tokio_rustls::client::TlsStream<TcpStream>;
/// 服务端链路的 TLS 流类型别名。
pub type ServerTlsStream = tokio_rustls::server::TlsStream<TcpStream>;
/// 出站 WSS 链路。
pub type ClientWsLink = WsLink<ClientTlsStream>;
/// 入站（监听侧）WSS 链路。
pub type ServerWsLink = WsLink<ServerTlsStream>;

fn invalid(msg: impl Into<String>) -> TransportError {
    TransportError::InvalidFrame(msg.into())
}

fn tls_io(msg: impl fmt::Display) -> TransportError {
    TransportError::Io(std::io::Error::new(
        ErrorKind::InvalidData,
        format!("tls: {msg}"),
    ))
}

fn map_ws_err(err: WsError) -> TransportError {
    match err {
        WsError::ConnectionClosed | WsError::AlreadyClosed => TransportError::Closed,
        WsError::Io(e) => TransportError::Io(e),
        WsError::Capacity(_) => TransportError::FrameTooLarge(MAX_WIRE_FRAME + 1),
        other => invalid(format!("ws: {other}")),
    }
}

/// WSS 端点 URL（仅 `wss://`；解析结果用于 TCP 连接 + TLS SNI + HTTP 握手）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsUrl {
    /// 主机名或 IP（IPv6 去方括号）。
    pub host: String,
    /// TCP 端口（缺省 443）。
    pub port: u16,
    /// 请求路径（缺省 `/`）。
    pub path: String,
    /// 归一化后的完整 URL（传给 WebSocket 客户端握手）。
    pub url: String,
    /// P4.2：可选的**实际 TCP 连接 IP**（Cloudflare 优选 IP 等）。
    ///
    /// `Some(ip)` 时 TCP 连到 `(ip, port)`，但 **TLS SNI / HTTP `Host` / WebSocket 握手
    /// URL 仍使用原 [`WsUrl::host`]**（证书按原域名校验、路由按原域名解析）。
    /// `None`（默认）时行为与 P4.1 完全一致。
    pub connect_ip: Option<IpAddr>,
}

impl WsUrl {
    /// 解析 `wss://host[:port][/path]`。**拒绝 `ws://` 与空主机**。
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        let trimmed = raw.trim();
        let Some(rest) = trimmed.strip_prefix("wss://") else {
            return Err(invalid("WSS 端点必须为 wss://（不提供明文 ws://）"));
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(invalid("WSS URL 缺少主机名"));
        }
        let (host, port) = parse_authority(authority)?;
        let path = if path.is_empty() { "/" } else { path };
        // IPv6 在 URL 中必须加方括号，否则 `http::Uri` 判为 InvalidAuthority。
        let host_port = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut url = format!("wss://{host_port}");
        if path != "/" {
            url.push_str(path);
        } else {
            url.push('/');
        }
        Ok(Self {
            host,
            port,
            path: path.to_string(),
            url,
            connect_ip: None,
        })
    }

    /// P4.2：设置实际 TCP 连接 IP（CF 优选 IP）。**不改变** SNI / `Host` / 握手 URL。
    ///
    /// 纯配置变换，不做 I/O；`None` 表示使用 `host` 做 DNS 解析（P4.1 行为）。
    pub fn with_connect_ip(mut self, connect_ip: Option<IpAddr>) -> Self {
        self.connect_ip = connect_ip;
        self
    }

    /// 实际 TCP 建连目标：有 `connect_ip` 时用 `(ip, port)`，否则用 `(host, port)`。
    ///
    /// 单独抽成可测函数，保证「优选 IP 只影响 TCP 目标、不影响 TLS SNI / Host」。
    pub fn tcp_target(&self) -> (String, u16) {
        match self.connect_ip {
            Some(ip) => (ip.to_string(), self.port),
            None => (self.host.clone(), self.port),
        }
    }

    /// TLS SNI / 证书校验使用的服务器名（始终是 URL 原始 host，与 `connect_ip` 无关）。
    pub fn server_name(&self) -> &str {
        &self.host
    }

    /// HTTP `Host` 头取值（IPv6 加方括号）。当前握手由 `url` 字段承担，此方法供测试断言。
    #[allow(dead_code)]
    fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}
fn parse_authority(authority: &str) -> Result<(String, u16), TransportError> {
    if let Some(rest) = authority.strip_prefix('[') {
        // IPv6：`[::1]:8443`
        let Some(end) = rest.find(']') else {
            return Err(invalid("WSS IPv6 地址缺少 ]"));
        };
        let host = rest[..end].to_string();
        if host.is_empty() {
            return Err(invalid("WSS URL 缺少主机名"));
        }
        let port = match rest[end + 1..].strip_prefix(':') {
            Some(p) if !p.is_empty() => {
                p.parse::<u16>().map_err(|_| invalid("WSS URL 端口非法"))?
            }
            _ => 443,
        };
        if port == 0 {
            return Err(invalid("WSS URL 端口不能为 0"));
        }
        return Ok((host, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() => {
            let port = p.parse::<u16>().map_err(|_| invalid("WSS URL 端口非法"))?;
            (h, port)
        }
        _ => (authority, 443),
    };
    if host.is_empty() {
        return Err(invalid("WSS URL 缺少主机名"));
    }
    if port == 0 {
        return Err(invalid("WSS URL 端口不能为 0"));
    }
    Ok((host.to_string(), port))
}

/// 解析证书 SHA-256 指纹：接受 `sha256:<64hex>` / `AA:BB:...` / 裸 64 hex。
pub fn parse_sha256_fingerprint(raw: &str) -> Result<[u8; 32], TransportError> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let cleaned: String = hex
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
        .collect();
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid(
            "证书指纹格式非法（期望 sha256:<64 hex> 或 AA:BB:... 形式的 SHA-256）",
        ));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap_or("00"), 16)
            .map_err(|_| invalid("证书指纹 hex 解码失败"))?;
    }
    Ok(out)
}

fn sha256_hex_of(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 严格校验一个 WS 二进制消息是否为合法 MobiHop 线速帧。
pub fn validate_wire_frame(frame: &[u8]) -> Result<(), TransportError> {
    if frame.len() > MAX_WIRE_FRAME {
        return Err(TransportError::FrameTooLarge(frame.len()));
    }
    if frame.len() < HEADER_LEN {
        return Err(invalid(format!("短于 32B 头：{} 字节", frame.len())));
    }
    let header = Header::decode(frame).map_err(|e| invalid(format!("畸形帧头: {e}")))?;
    let expected = HEADER_LEN + header.payload_len as usize;
    if frame.len() != expected {
        return Err(invalid(format!(
            "帧长与头部声明不符：实际 {}，声明 {}",
            frame.len(),
            expected
        )));
    }
    Ok(())
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 证书指纹 pinning 校验器：只信任「叶子证书 SHA-256 = 期望值」。
#[derive(Debug)]
struct PinnedCertVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let got = Sha256::digest(end_entity.as_ref());
        if got[..] == self.expected[..] {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "WSS 证书指纹不匹配（期望 {}，实际 {}）—— 拒绝连接",
                sha256_hex_of(&self.expected),
                sha256_hex_of(&got)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// **仅开发**：接受任意服务端证书（仍走 TLS 加密）。生产禁用。
#[derive(Debug)]
struct NoVerify {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 构造客户端 TLS 配置：默认 pinning；`insecure_skip_verify` 必须显式开启并打 WARN。
pub fn client_tls_config(
    expected_sha256: Option<[u8; 32]>,
    insecure_skip_verify: bool,
) -> Result<rustls::ClientConfig, TransportError> {
    let provider = provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(tls_io)?;
    if insecure_skip_verify {
        tracing::warn!(
            "WSS 客户端已启用 insecure_skip_verify：不校验服务端证书，仅限开发/实验室，生产必须 pinning"
        );
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify { provider }))
            .with_no_client_auth());
    }
    let expected = expected_sha256.ok_or_else(|| {
        invalid("WSS 客户端缺少证书指纹（请配置 ws_fingerprint；开发可显式 insecure_skip_verify）")
    })?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected, provider }))
        .with_no_client_auth())
}

/// 构造使用**系统根证书**的客户端 TLS 配置（公共 WSS / Cloudflare 边缘）。
///
/// 公网端点证书会轮换，不能要求用户维护叶子指纹；这里按平台信任库 + URL 域名
/// （SNI / SAN）校验。自建端点仍应使用 [`client_tls_config`] 的 pinning。
pub fn client_tls_config_system_roots() -> Result<rustls::ClientConfig, TransportError> {
    let builder = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_io)?;

    #[cfg(not(target_os = "android"))]
    {
        use rustls_platform_verifier::BuilderVerifierExt;
        Ok(builder
            .with_platform_verifier()
            .map_err(|e| invalid(format!("初始化操作系统证书校验器失败: {e}")))?
            .with_no_client_auth())
    }

    #[cfg(target_os = "android")]
    {
        // Android 上 `rustls-platform-verifier` 需要额外绑定 Maven AAR 并在 JNI 侧显式初始化；
        // 直接读取 Android 系统根证书目录（Android 14+ Conscrypt APEX 优先，回退传统 /system 目录），
        // 零额外 AAR/依赖即可用系统 CA 校验 Cloudflare 等公网端点。
        let roots = load_pem_roots_from_dirs(&[
            Path::new("/apex/com.android.conscrypt/cacerts"),
            Path::new("/system/etc/security/cacerts"),
        ])?;
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
    }
}

/// 从一个或多个包含 PEM 证书文件的目录加载系统根证书集合（供 Android 系统 CA 目录与单测共用）。
#[cfg(any(target_os = "android", test))]
fn load_pem_roots_from_dirs(dirs: &[&Path]) -> Result<rustls::RootCertStore, TransportError> {
    let mut roots = rustls::RootCertStore::empty();
    let mut loaded = 0usize;
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(iter) = CertificateDer::pem_file_iter(&path) else {
                continue;
            };
            for cert in iter.flatten() {
                if roots.add(cert).is_ok() {
                    loaded += 1;
                }
            }
        }
    }
    if loaded == 0 {
        return Err(invalid(
            "未能从系统 CA 目录加载到任何有效根证书（无法校验公网 TLS）",
        ));
    }
    Ok(roots)
}

fn ws_config() -> WebSocketConfig {
    // 严格上限：任何超过单帧线速上限的消息都会在 WS 层被拒（随后由我们的校验再兜一层）。
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WIRE_FRAME))
        .max_frame_size(Some(MAX_WIRE_FRAME))
}

fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<rustls::ServerConfig, TransportError> {
    let certs = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| invalid(format!("读取 WSS 证书 {} 失败: {e}", cert_path.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(format!("解析 WSS 证书 {} 失败: {e}", cert_path.display())))?;
    if certs.is_empty() {
        return Err(invalid(format!(
            "WSS 证书 {} 不含任何证书",
            cert_path.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| {
        invalid(format!(
            "读取/解析 WSS 私钥 {} 失败: {e}",
            key_path.display()
        ))
    })?;
    rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_io)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(tls_io)
}

/// WSS 链路（`S` = 已完成 TLS 的底层流）。一个 WS 二进制消息 = 一个完整帧。
pub struct WsLink<S> {
    tx: Mutex<SplitSink<WebSocketStream<S>, Message>>,
    rx: Mutex<SplitStream<WebSocketStream<S>>>,
    /// 入站发现用：监听侧先读一帧拿 NodeId，再把该帧「放回」队首。
    prefetched: std::sync::Mutex<Option<Bytes>>,
    /// ADR-0019：TLS exporter（RFC 5705，label=`mobihop/node-wss-link/v1`，32B）。
    /// 在 TLS 握手完成时一次性导出，供链路认证做通道绑定。
    exporter: Option<[u8; 32]>,
    /// PLAT-3：链路创建时刻与最近一次收到任意 WS 消息（含 Ping/Pong）的毫秒偏移。
    started: Instant,
    last_rx_ms: AtomicU64,
}

impl<S> WsLink<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn from_websocket(ws: WebSocketStream<S>) -> Self {
        let (tx, rx) = ws.split();
        Self {
            tx: Mutex::new(tx),
            rx: Mutex::new(rx),
            prefetched: std::sync::Mutex::new(None),
            exporter: None,
            started: Instant::now(),
            last_rx_ms: AtomicU64::new(0),
        }
    }

    /// 记录一次入站 WS 消息（含 Ping/Pong），供心跳超时判断。
    fn touch_rx(&self) {
        let ms = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        self.last_rx_ms.store(ms, Ordering::Relaxed);
    }

    /// 距离最近一次收到 WS 消息已过去的时间。
    pub fn last_rx_elapsed(&self) -> Duration {
        let last = self.last_rx_ms.load(Ordering::Relaxed);
        self.started
            .elapsed()
            .saturating_sub(Duration::from_millis(last))
    }

    /// 带超时发送一条 WS 消息（同一时刻只允许一个写者）。
    async fn send_msg_with_timeout(
        &self,
        msg: Message,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        tokio::time::timeout(timeout, async {
            let mut tx = self.tx.lock().await;
            // `SinkExt::send` = feed + flush：一帧只 flush 一次（旧实现 send 后又手动 flush，
            // 每帧多轮询一次底层 Sink 的 flush）。
            tx.send(msg).await.map_err(map_ws_err)
        })
        .await
        .map_err(|_| {
            TransportError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "WSS 发送超时（底层写阻塞/对端失联）",
            ))
        })?
    }

    /// PLAT-3：发送一个 WebSocket 协议层 Ping（空载荷）。
    pub async fn send_ping(&self) -> Result<(), TransportError> {
        self.send_msg_with_timeout(Message::Ping(Bytes::new()), WS_PING_TIMEOUT)
            .await
    }

    /// ADR-0019：记录 TLS exporter（握手完成后、装链前调用一次）。
    fn with_exporter(mut self, exporter: [u8; 32]) -> Self {
        self.exporter = Some(exporter);
        self
    }

    /// ADR-0019：TLS exporter（RFC 5705 通道绑定；直连 TLS 两端一致）。
    pub fn tls_exporter(&self) -> Option<[u8; 32]> {
        self.exporter
    }

    /// ADR-0019：发送原始二进制消息（**仅供链路认证用**，绕过线速帧校验）。
    /// 认证完成后绝不允许再调用（未认证杂流会污染路由层）。
    pub async fn send_raw(&self, msg: Bytes) -> Result<(), TransportError> {
        // 认证阶段外层已有总时限；这里仍用统一发送超时，避免异常流阻塞握手任务。
        self.send_msg_with_timeout(Message::Binary(msg), WS_SEND_TIMEOUT)
            .await
    }

    /// ADR-0019：接收原始二进制消息（**仅供链路认证用**，不校验线速帧）。
    /// Ping/Pong 照常透传；Close/断开按 `Closed` 报错。
    pub async fn recv_raw(&self) -> Result<Bytes, TransportError> {
        let mut rx = self.rx.lock().await;
        loop {
            let msg = match rx.next().await {
                Some(Ok(msg)) => {
                    self.touch_rx();
                    msg
                }
                Some(Err(e)) => return Err(map_ws_err(e)),
                None => return Err(TransportError::Closed),
            };
            match msg {
                Message::Binary(data) => return Ok(data),
                Message::Close(_) => return Err(TransportError::Closed),
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                Message::Text(_) => {
                    return Err(invalid("WSS 收到文本消息（协议只接受二进制帧）"));
                }
            }
        }
    }

    /// 入站发现：把已读出的首帧放回接收队列（下一次 `recv` 先返回它）。
    pub fn push_back(&self, frame: Bytes) {
        *self.prefetched.lock().unwrap_or_else(|e| e.into_inner()) = Some(frame);
    }

    /// 主动关闭 WebSocket（发送 Close 帧；后续清理由对端/路由层完成）。
    pub async fn close(&self) {
        // 尽力关闭：对端失联时写 Close 也可能阻塞，必须有界，后续由路由层摘除。
        let _ = self
            .send_msg_with_timeout(Message::Close(None), WS_CLOSE_TIMEOUT)
            .await;
    }

    /// 构造一个「已绑定的底层流」链路（测试用；生产走 [`WsLink::connect`] 或 [`WsListener::accept`]）。
    #[cfg(test)]
    async fn from_raw(stream: S, role: Role, config: Option<WebSocketConfig>) -> Self {
        Self::from_websocket(WebSocketStream::from_raw_socket(stream, role, config).await)
    }
}

impl ClientWsLink {
    /// 连接 `wss://` 端点：TCP → TLS（pinning/insecure）→ WebSocket 握手。
    ///
    /// P4.1 既有入口保持不变（`connect_ip = None`）。
    pub async fn connect(
        url: &str,
        expected_sha256: Option<[u8; 32]>,
        insecure_skip_verify: bool,
    ) -> Result<Self, TransportError> {
        Self::connect_with_ip(url, None, expected_sha256, insecure_skip_verify).await
    }

    /// P4.2：连接 `wss://` 端点，但 **TCP 可连到指定 IP**（CF 优选 IP），
    /// TLS SNI / HTTP `Host` / 握手 URL 仍使用 URL 里的原域名。
    ///
    /// 安全语义与 [`Self::connect`] 完全一致：只是换了 TCP 目标；证书仍按原域名校验
    /// （pinning 指纹也不变），因此中间人不能因优选 IP 而降级。
    pub async fn connect_with_ip(
        url: &str,
        connect_ip: Option<IpAddr>,
        expected_sha256: Option<[u8; 32]>,
        insecure_skip_verify: bool,
    ) -> Result<Self, TransportError> {
        Self::connect_with_deadline(
            url,
            connect_ip,
            expected_sha256,
            insecure_skip_verify,
            CONNECT_TIMEOUT,
        )
        .await
    }

    /// PLAT-3：与 [`Self::connect_with_ip`] 相同，但 TCP/TLS/WS 握手使用调用方
    /// 指定的总时限（高 RTT/丢包链路可调大，与节点认证时限配套）。
    pub async fn connect_with_ip_timeout(
        url: &str,
        connect_ip: Option<IpAddr>,
        expected_sha256: Option<[u8; 32]>,
        insecure_skip_verify: bool,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        Self::connect_with_deadline(
            url,
            connect_ip,
            expected_sha256,
            insecure_skip_verify,
            timeout,
        )
        .await
    }

    /// 连接公共 WSS 端点：证书按**系统根证书 + URL 域名**校验。
    ///
    /// 用于 Cloudflare 边缘等证书自动轮换的公共端点；自建端点请继续用 `connect`
    /// 的指纹 pinning。`connect_ip` 只改 TCP 目标，SNI / Host 仍用 URL 域名。
    pub async fn connect_system_roots(
        url: &str,
        connect_ip: Option<IpAddr>,
    ) -> Result<Self, TransportError> {
        Self::connect_with_deadline_and_config(
            url,
            connect_ip,
            client_tls_config_system_roots()?,
            CONNECT_TIMEOUT,
        )
        .await
    }

    async fn connect_with_deadline(
        url: &str,
        connect_ip: Option<IpAddr>,
        expected_sha256: Option<[u8; 32]>,
        insecure_skip_verify: bool,
        deadline: Duration,
    ) -> Result<Self, TransportError> {
        let cfg = client_tls_config(expected_sha256, insecure_skip_verify)?;
        Self::connect_with_deadline_and_config(url, connect_ip, cfg, deadline).await
    }

    async fn connect_with_deadline_and_config(
        url: &str,
        connect_ip: Option<IpAddr>,
        cfg: rustls::ClientConfig,
        deadline: Duration,
    ) -> Result<Self, TransportError> {
        let parsed = WsUrl::parse(url)?.with_connect_ip(connect_ip);
        let server_name = ServerName::try_from(parsed.server_name().to_string())
            .map_err(|e| invalid(format!("WSS 服务器名非法: {e}")))?;
        let request = parsed
            .url
            .clone()
            .into_client_request()
            .map_err(|e| invalid(format!("WSS 握手请求构造失败（{}）: {e}", parsed.url)))?;
        tokio::time::timeout(deadline, async {
            let tcp = connect_tcp(&parsed).await?;
            let tls = TlsConnector::from(Arc::new(cfg))
                .connect(server_name, tcp)
                .await
                .map_err(tls_io)?;
            // ADR-0019：TLS 握手完成后导出 exporter（通道绑定用；失败则不装链，
            // 不允许「无 exporter 的认证」降级）。
            let exporter = tls
                .get_ref()
                .1
                .export_keying_material([0u8; 32], mobihop_crypto::link_auth::EXPORTER_LABEL, None)
                .map_err(tls_io)?;
            let (ws, _resp) =
                tokio_tungstenite::client_async_with_config(request, tls, Some(ws_config()))
                    .await
                    .map_err(map_ws_err)?;
            Ok(Self::from_websocket(ws).with_exporter(exporter))
        })
        .await
        .map_err(|_| {
            TransportError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "WSS 连接超时（DNS/TCP/TLS/HTTP 握手）",
            ))
        })?
    }
}

/// 探测某个 IP 上指定 SNI 的 **TCP + TLS 握手**延迟（官方优选 IP 终选用）。
///
/// 只做 TCP 建连与 TLS 握手，不发送 HTTP/WebSocket 请求；证书仍按 `host`
/// 与系统根证书校验，失败返回错误（调用方把该 IP 视为不可用）。
pub async fn probe_tls_latency(
    host: &str,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
) -> Result<Duration, TransportError> {
    let cfg = client_tls_config_system_roots()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| invalid(format!("TLS 服务器名非法: {e}")))?;
    tokio::time::timeout(timeout, async {
        let started = std::time::Instant::now();
        let tcp = crate::protect::connect_tcp_addr(SocketAddr::new(ip, port))
            .await
            .map_err(TransportError::Io)?;
        let _tls = TlsConnector::from(Arc::new(cfg))
            .connect(server_name, tcp)
            .await
            .map_err(tls_io)?;
        Ok(started.elapsed())
    })
    .await
    .map_err(|_| TransportError::Io(std::io::Error::new(ErrorKind::TimedOut, "TLS 探测超时")))?
}

/// 按 [`WsUrl`] 的 `tcp_target` 建立 TCP（独立函数便于单测：不触发 TLS/WS 握手）。
async fn connect_tcp(parsed: &WsUrl) -> Result<TcpStream, TransportError> {
    let (host, port) = parsed.tcp_target();
    let tcp = crate::protect::connect_tcp_host(host.as_str(), port).await?;
    Ok(tcp)
}

impl<S> fmt::Debug for WsLink<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WsLink")
    }
}

impl<S> PeerLink for WsLink<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    fn transport_kind(&self) -> LinkTransportKind {
        LinkTransportKind::Ws
    }

    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            if frame.len() > MAX_WIRE_FRAME {
                return Err(TransportError::FrameTooLarge(frame.len()));
            }
            self.send_msg_with_timeout(Message::Binary(frame), WS_SEND_TIMEOUT)
                .await
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(async move {
            if let Some(frame) = self
                .prefetched
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                self.touch_rx();
                validate_wire_frame(&frame)?;
                return Ok(frame);
            }
            let mut rx = self.rx.lock().await;
            loop {
                let msg = match rx.next().await {
                    Some(Ok(msg)) => {
                        self.touch_rx();
                        msg
                    }
                    Some(Err(e)) => return Err(map_ws_err(e)),
                    None => return Err(TransportError::Closed),
                };
                match msg {
                    Message::Binary(data) => {
                        validate_wire_frame(&data)?;
                        return Ok(data);
                    }
                    Message::Close(_) => return Err(TransportError::Closed),
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                    Message::Text(_) => {
                        return Err(invalid("WSS 收到文本消息（协议只接受二进制帧）"));
                    }
                }
            }
        })
    }
}

/// WSS 监听器（独立 TCP 端口；不与 UDP 共用端口，不改 `UdpHub`）。
pub struct WsListener {
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    local: SocketAddr,
}

impl WsListener {
    /// 绑定地址并加载 cert/key（PEM）。证书由用户提供，程序不自动生成。
    pub async fn bind(
        addr: SocketAddr,
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self, TransportError> {
        let server_config = load_server_config(cert_path.as_ref(), key_path.as_ref())?;
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        Ok(Self {
            listener,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server_config)),
            local,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// 接受一个 WSS 连接（TLS 握手 + WebSocket 握手）。
    pub async fn accept(&self) -> Result<ServerWsLink, TransportError> {
        let pending = self.accept_tcp().await?;
        tokio::time::timeout(CONNECT_TIMEOUT, pending.handshake())
            .await
            .map_err(|_| {
                TransportError::Io(std::io::Error::new(ErrorKind::TimedOut, "WSS 入站握手超时"))
            })?
    }

    /// 分开 TCP accept 与协议握手，让节点在创建握手任务前实施总并发上限。
    pub async fn accept_tcp(&self) -> Result<PendingWs, TransportError> {
        let (stream, _) = self.listener.accept().await?;
        Ok(PendingWs {
            stream,
            acceptor: self.acceptor.clone(),
        })
    }
}

pub struct PendingWs {
    stream: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl PendingWs {
    pub async fn handshake(self) -> Result<ServerWsLink, TransportError> {
        let stream = self.stream;
        let tls = self.acceptor.accept(stream).await.map_err(tls_io)?;
        // ADR-0019：导出 TLS exporter（与客户端同一 label；直连两端一致）。
        let exporter = tls
            .get_ref()
            .1
            .export_keying_material([0u8; 32], mobihop_crypto::link_auth::EXPORTER_LABEL, None)
            .map_err(tls_io)?;
        let ws = tokio_tungstenite::accept_async_with_config(tls, Some(ws_config()))
            .await
            .map_err(map_ws_err)?;
        Ok(WsLink::from_websocket(ws).with_exporter(exporter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::SinkExt;
    use mobihop_proto::{MessageType, NodeId};

    fn frame_of(payload_len: usize) -> Bytes {
        let src = NodeId([1, 2, 3, 4, 5, 6, 7, 8]);
        let dst = NodeId([9, 10, 11, 12, 13, 14, 15, 16]);
        let mut header = [0u8; HEADER_LEN];
        Header::new(MessageType::Data, src, dst, 1, payload_len as u16)
            .encode(&mut header)
            .unwrap();
        let mut frame = Vec::with_capacity(HEADER_LEN + payload_len);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&vec![0xABu8; payload_len]);
        Bytes::from(frame)
    }

    #[tokio::test]
    async fn connect_ip_only_changes_tcp_target_not_sni_or_host() {
        // 原域名故意不可解析：若实现误用 connect_ip 改写了 SNI / Host / URL，会暴露；
        // 若误把 host 当 TCP 目标，则连接会失败（DNS 解析不了）。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let parsed = WsUrl::parse(&format!("wss://cf-edge.invalid:{port}/mesh/abc?peer_id=01"))
            .unwrap()
            .with_connect_ip(Some("127.0.0.2".parse::<IpAddr>().unwrap()));
        // SNI / Host / 握手 URL 仍是原域名。
        assert_eq!(parsed.server_name(), "cf-edge.invalid");
        assert_eq!(
            parsed.host_header(),
            format!("cf-edge.invalid:{port}"),
            "Host 头不得被优选 IP 改写"
        );
        assert!(parsed.url.starts_with("wss://cf-edge.invalid:"));

        // 优选 IP 指向 127.0.0.1（可达），TCP 目标应是它而非不可解析的域名。
        let parsed = parsed.with_connect_ip(Some("127.0.0.1".parse().unwrap()));
        assert_eq!(parsed.tcp_target(), ("127.0.0.1".to_string(), port));
        let client = connect_tcp(&parsed).await.expect("必须按 connect_ip 建连");
        let (server, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        drop(client);
        drop(server);

        // 未设置 connect_ip 时回退到 host（P4.1 行为）。
        let plain = WsUrl::parse(&format!("wss://cf-edge.invalid:{port}/mesh")).unwrap();
        assert_eq!(plain.tcp_target(), ("cf-edge.invalid".to_string(), port));
        assert_eq!(plain.connect_ip, None);
    }

    #[tokio::test]
    async fn connect_deadline_includes_a_stalled_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("wss://{}/mesh", listener.local_addr().unwrap());
        let keep_socket_open = async {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        };
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = ClientWsLink::connect_with_deadline(
                    &url, None, Some([0; 32]), false, Duration::from_millis(150)
                ) => result,
                () = keep_socket_open => unreachable!(),
            }
        })
        .await
        .expect("TLS stall must not hang WSS dialing");
        assert!(matches!(result, Err(TransportError::Io(e)) if e.kind() == ErrorKind::TimedOut));
    }

    #[test]
    fn wss_url_keeps_path_and_query_for_edge_relay() {
        // P4.2 CF 边缘：`/mesh/<room>?peer_id=<hex>` 必须原样进入握手 URL。
        let u =
            WsUrl::parse("wss://edge.example.com/mesh/abc123?peer_id=0011223344556677").unwrap();
        assert_eq!(u.host, "edge.example.com");
        assert_eq!(u.path, "/mesh/abc123?peer_id=0011223344556677");
        assert_eq!(u.connect_ip, None);
        assert!(u.url.contains("/mesh/abc123?peer_id=0011223344556677"));
        let req = u.url.clone().into_client_request().unwrap();
        assert_eq!(
            req.uri().path_and_query().unwrap().as_str(),
            "/mesh/abc123?peer_id=0011223344556677"
        );
    }

    #[test]
    fn url_parse_accepts_hosts_and_paths() {
        let u = WsUrl::parse("wss://example.com:8443/mesh").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path, "/mesh");
        let u = WsUrl::parse("wss://192.168.1.10:9443").unwrap();
        assert_eq!(u.port, 9443);
        assert_eq!(u.path, "/");
        let u = WsUrl::parse("wss://[::1]:8443/mesh").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.host_header(), "[::1]:8443");
        // 拒绝明文 ws 与坏端口。
        assert!(WsUrl::parse("ws://example.com:80/mesh").is_err());
        assert!(WsUrl::parse("wss://example.com:0").is_err());
        assert!(WsUrl::parse("wss://:8443").is_err());
    }

    #[test]
    fn wss_url_builds_websocket_client_request() {
        let u = WsUrl::parse("wss://10.0.0.2:8443/mesh").unwrap();
        let req = u.url.clone().into_client_request().unwrap();
        assert_eq!(req.uri().host(), Some("10.0.0.2"));
        assert_eq!(req.uri().port_u16(), Some(8443));
        let u = WsUrl::parse("wss://[::1]:8443/mesh").unwrap();
        let req = u.url.clone().into_client_request().unwrap();
        assert_eq!(req.uri().host(), Some("[::1]"));
    }
    #[test]
    fn fingerprint_parse_accepts_common_forms() {
        let hex = "ab".repeat(32);
        assert_eq!(parse_sha256_fingerprint(&hex).unwrap(), [0xab; 32]);
        assert_eq!(
            parse_sha256_fingerprint(&format!("sha256:{hex}")).unwrap(),
            [0xab; 32]
        );
        let colon = hex
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(parse_sha256_fingerprint(&colon).unwrap(), [0xab; 32]);
        assert!(parse_sha256_fingerprint("deadbeef").is_err());
        assert!(parse_sha256_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn client_config_is_fail_closed_without_pin() {
        assert!(
            client_tls_config(None, false).is_err(),
            "未 pinning 且未显式 insecure 必须拒绝"
        );
        assert!(client_tls_config(None, true).is_ok());
        assert!(client_tls_config(Some([7u8; 32]), false).is_ok());
    }

    #[test]
    fn validate_wire_frame_rejects_oversize_and_malformed() {
        assert!(validate_wire_frame(&frame_of(0)).is_ok());
        assert!(validate_wire_frame(&frame_of(MAX_FRAME)).is_ok());
        // 超长（> 32B + MAX_FRAME）
        let mut too_long = frame_of(MAX_FRAME).to_vec();
        too_long.extend_from_slice(&[0u8; 8]);
        assert!(matches!(
            validate_wire_frame(&too_long),
            Err(TransportError::FrameTooLarge(_))
        ));
        // 截断 / 长度与头不符 / 垃圾
        assert!(validate_wire_frame(&[0u8; 10]).is_err());
        let mut mismatch = frame_of(4).to_vec();
        mismatch.push(9);
        assert!(validate_wire_frame(&mismatch).is_err());
        assert!(validate_wire_frame(b"not-a-frame").is_err());
    }

    #[tokio::test]
    async fn ws_binary_frame_roundtrip() {
        let (a, b) = tokio::io::duplex(8192);
        let client = WsLink::from_raw(a, Role::Client, Some(WebSocketConfig::default())).await;
        let server = WsLink::from_raw(b, Role::Server, Some(WebSocketConfig::default())).await;
        let frame = frame_of(16);
        client.send(frame.clone()).await.unwrap();
        assert_eq!(server.recv().await.unwrap(), frame);
        let reply = frame_of(3);
        server.send(reply.clone()).await.unwrap();
        assert_eq!(client.recv().await.unwrap(), reply);
    }

    #[tokio::test]
    async fn ws_ping_heartbeat_and_receive_activity() {
        let (a, b) = tokio::io::duplex(8192);
        let client = WsLink::from_raw(a, Role::Client, Some(WebSocketConfig::default())).await;
        let server = WsLink::from_raw(b, Role::Server, Some(WebSocketConfig::default())).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            client.last_rx_elapsed() >= Duration::from_millis(20),
            "空闲时最近收包时间应持续增长"
        );
        client.send_ping().await.unwrap();
        // 服务端读到 Ping 后自动排队 Pong；再用一个业务帧确保 Pong/业务帧都被刷新。
        let frame = frame_of(2);
        client.send(frame.clone()).await.unwrap();
        // server 需要先消费掉 Ping 才会返回业务帧。
        let mut got = None;
        for _ in 0..3 {
            let f = server.recv().await.unwrap();
            if f == frame {
                got = Some(f);
                break;
            }
        }
        assert_eq!(got, Some(frame));
        let reply = frame_of(3);
        server.send(reply.clone()).await.unwrap();
        assert_eq!(client.recv().await.unwrap(), reply);
        assert!(
            client.last_rx_elapsed() < Duration::from_millis(200),
            "收到消息后最近收包时间应刷新"
        );
    }

    #[tokio::test]
    async fn ws_send_times_out_when_peer_stalls() {
        // 对端不读：duplex 缓冲填满后底层写阻塞，发送必须在给定超时内返回错误
        // 并释放 tx 锁，不能把后续心跳/关闭（以及路由维护）一起永久挂住。
        let (a, _b) = tokio::io::duplex(128);
        let client = WsLink::from_raw(a, Role::Client, Some(WebSocketConfig::default())).await;
        let frame = frame_of(512);
        let err = client
            .send_msg_with_timeout(Message::Binary(frame), Duration::from_millis(40))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, TransportError::Io(e) if e.kind() == ErrorKind::TimedOut),
            "应为发送超时，实际 {err:?}"
        );
        // 超时取消会释放锁；再发关闭帧也应在自己的短超时内结束，而不是继续挂住。
        let close = client
            .send_msg_with_timeout(Message::Close(None), Duration::from_millis(40))
            .await;
        assert!(close.is_err());
    }

    #[tokio::test]
    async fn ws_rejects_oversize_send_and_text_message() {
        let (a, b) = tokio::io::duplex(8192);
        let client = WsLink::from_raw(a, Role::Client, Some(WebSocketConfig::default())).await;
        let mut raw_server =
            WebSocketStream::from_raw_socket(b, Role::Server, Some(WebSocketConfig::default()))
                .await;
        // 发送侧超长：直接拒绝（不截断）。
        let mut huge = vec![0u8; MAX_WIRE_FRAME + 1];
        let e = client.send(Bytes::from(huge.clone())).await.unwrap_err();
        assert!(matches!(e, TransportError::FrameTooLarge(_)));
        // 文本消息：协议不接受。
        raw_server
            .send(Message::Text("hello".into()))
            .await
            .unwrap();
        assert!(matches!(
            client.recv().await,
            Err(TransportError::InvalidFrame(_))
        ));
        // 超长「合法头 + 超长载荷」：即使 WS 层允许，帧校验也必须拒绝。
        huge.truncate(HEADER_LEN + MAX_FRAME + 1);
        let mut header = [0u8; HEADER_LEN];
        Header::new(
            MessageType::Data,
            NodeId([1; 8]),
            NodeId([2; 8]),
            1,
            MAX_FRAME as u16,
        )
        .encode(&mut header)
        .unwrap();
        huge[..HEADER_LEN].copy_from_slice(&header);
        raw_server
            .send(Message::Binary(Bytes::from(huge)))
            .await
            .unwrap();
        assert!(matches!(
            client.recv().await,
            Err(TransportError::FrameTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn push_back_delivers_prefetched_frame_first() {
        let (a, b) = tokio::io::duplex(8192);
        let client = WsLink::from_raw(a, Role::Client, Some(WebSocketConfig::default())).await;
        let server = WsLink::from_raw(b, Role::Server, Some(WebSocketConfig::default())).await;
        let first = client.recv();
        let sent = frame_of(4);
        server.send(sent.clone()).await.unwrap();
        let fetched = first.await.unwrap();
        server.push_back(fetched.clone());
        assert_eq!(server.recv().await.unwrap(), fetched);
        // 队列清空后继续从 WS 读。
        let next = frame_of(2);
        client.send(next.clone()).await.unwrap();
        assert_eq!(server.recv().await.unwrap(), next);
    }

    #[test]
    fn pem_roots_loader_reads_directory_certs_and_rejects_empty() {
        let dir = std::env::temp_dir().join(format!(
            "mhop-ws-roots-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            load_pem_roots_from_dirs(&[dir.as_path()]).is_err(),
            "空目录不得返回空 RootCertStore"
        );
        // 写入一个无效文本文件，仍应拒绝。
        std::fs::write(dir.join("not-a-cert.txt"), b"hello").unwrap();
        assert!(load_pem_roots_from_dirs(&[dir.as_path()]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
