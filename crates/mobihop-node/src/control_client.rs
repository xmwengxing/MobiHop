//! M7 节点侧控制面客户端（独立 tokio 任务，数据面绝不阻塞于控制 RPC）。
//!
//! 综合计划 §3.7 / §5.4 纪律：
//! - 控制客户端是**独立任务**，数据面流水线不等待任何控制面往返；
//! - 最后有效配置 / ACL / 设备状态**落盘**到 `data_dir/control-state.json`；
//! - 控制面 + 数据库停机时继续使用缓存策略，**绝不主动关闭已建立的隧道**；
//!   新注册 / 策略变更允许暂不可用；
//! - 心跳周期 ≤ 10s，保证撤销 30s 内生效。
//!
//! HTTPS 使用 reqwest/rustls 校验对端，无重定向；显式 HTTP 与旧版裸地址保留明文兼容。

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::{sign_command_result, sign_register, verify_command};
use mobihop_dataplane::SessionManager;
use mobihop_proto::{
    CommandResultReport, ControlCommand, DeviceStatus, HeartbeatRequest, HeartbeatResponse, NodeId,
    RegisterRequest, RegisterResponse, SignedAcl,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const STATE_FILE: &str = "control-state.json";

/// 控制客户端配置。
#[derive(Clone)]
pub struct ControlClientConfig {
    /// 控制面 HTTP 地址：`http://host:port`（明文，仅开发/回环）或
    /// `https://host:port`（生产；rustls + 平台证书库真实校验，不可关闭，
    /// 失败**绝不**降级为明文，AUD-CTL-05）。
    pub endpoint: String,
    /// 缓存落盘目录（一般与节点 data_dir 相同）。
    pub data_dir: PathBuf,
    /// 绑定 ACL 的 network_id（防跨网策略重放）。
    pub network_id: [u8; 32],
    /// P5.1：本机 ACL 授权上限（超出即拒绝安装并保留上一版）。
    pub acl_ceiling: mobihop_dataplane::AclCeiling,
    /// 心跳周期（建议 ≤ 10s，保证撤销 30s 内生效）。
    pub heartbeat_interval: Duration,
    pub hostname: String,
    pub os_arch: String,
    pub requested_ipv4: Option<Ipv4Addr>,
    pub requested_ipv6: Option<Ipv6Addr>,
    /// 迭代 5：enrollment token（控制台签发，注册时经 `X-Enrollment-Token` 发送）。
    ///
    /// 明文只在配置里出现，**不写日志、不落缓存**；控制面只存摘要。
    pub enrollment_token: Option<String>,
    /// 迭代 5：诊断信息提供者（远程动作 `collect_diagnostics` 用）。
    pub diagnostics: Option<Arc<dyn DiagnosticsProvider>>,
    /// P0-1：钉扎的控制面签名公钥（配置或 TOFU 持久化）。
    ///
    /// `None` 时走 TOFU：首次收到签名自洽的 ACL / 控制指令后把其 `issuer_pubkey`
    /// 钉扎并写入 `control-state.json`，此后所有验签强制与该锚点比对。
    pub control_issuer_pubkey: Option<[u8; 32]>,
}

/// 手写 `Debug`：`enrollment_token` 明文与诊断提供者都不进输出（安全纪律）。
impl std::fmt::Debug for ControlClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlClientConfig")
            .field("endpoint", &"<已配置>")
            .field("data_dir", &self.data_dir)
            .field("network_id", &self.network_id)
            .field("acl_ceiling", &self.acl_ceiling)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("hostname", &self.hostname)
            .field("os_arch", &self.os_arch)
            .field("requested_ipv4", &self.requested_ipv4)
            .field("requested_ipv6", &self.requested_ipv6)
            .field(
                "enrollment_token",
                &self.enrollment_token.as_ref().map(|_| "<已配置>"),
            )
            .field(
                "diagnostics",
                &self.diagnostics.as_ref().map(|_| "<已注入>"),
            )
            .finish()
    }
}

/// 诊断信息提供者（由 `node.rs` 注入，读取真实路由/会话状态）。
#[async_trait::async_trait]
pub trait DiagnosticsProvider: Send + Sync {
    /// 返回诊断行（每行一条，控制台会展示并落库）。
    async fn collect(&self) -> Vec<String>;
}

/// 最后有效控制面状态（落盘，控制面停机时继续使用）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedControlState {
    pub acl: Option<SignedAcl>,
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub virtual_ipv6: Option<Ipv6Addr>,
    pub status: Option<DeviceStatus>,
    pub acl_version: u64,
    pub revoked: bool,
    /// 迭代 5：已执行的远程动作序号（下一轮心跳回报给控制面）。
    #[serde(default)]
    pub command_seq: u64,
    /// 迭代 5：已执行过的动作 id（幂等去重；保留最近 64 条）。
    #[serde(default)]
    pub executed_commands: Vec<String>,
    /// 迭代 5：最近一次动作执行结果（供 `status` 面板展示）。
    #[serde(default)]
    pub last_command: Option<String>,
    /// P0-1：TOFU 持久化的控制面签名公钥锚点（首次接受签名自洽的 ACL/指令后写入）。
    #[serde(default)]
    pub trusted_control_issuer: Option<[u8; 32]>,
}

impl CachedControlState {
    fn state_path(data_dir: &Path) -> PathBuf {
        data_dir.join(STATE_FILE)
    }

    /// 当前 ACL 版本（None = 未安装/未获策略）。
    pub fn acl_version_opt(&self) -> Option<u64> {
        if self.acl.is_some() {
            Some(self.acl_version)
        } else {
            None
        }
    }

    /// 缓存状态落盘（缺失/损坏一律返回默认，不阻断启动）。
    pub fn load(data_dir: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(Self::state_path(data_dir)) else {
            return Self::default();
        };
        serde_json::from_str(&text).unwrap_or_default()
    }

    /// 原子写入（tmp + rename），避免半写文件。
    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let path = Self::state_path(data_dir);
        let text = serde_json::to_string(self).map_err(std::io::Error::other)?;
        crate::config_store::atomic_write(&path, text.as_bytes())
    }
}

/// 控制客户端句柄（供 RPC 状态面板读取，不阻塞数据面）。
#[derive(Clone)]
pub struct ControlClientHandle {
    state: Arc<RwLock<CachedControlState>>,
    reachable: Arc<AtomicBool>,
    last_error: Arc<RwLock<String>>,
}

impl ControlClientHandle {
    pub fn snapshot(&self) -> CachedControlState {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn is_reachable(&self) -> bool {
        self.reachable.load(Ordering::Relaxed)
    }

    pub fn last_error(&self) -> String {
        self.last_error
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// 控制客户端错误（供诊断/状态面板展示，不含任何私钥或令牌）。
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport: {0}")]
    /// TLS / 连接层错误（含证书校验失败；**绝不**因此降级为明文重试）。
    Transport(String),
    #[error("http status {0}")]
    Http(u16, String),
    #[error("bad response: {0}")]
    BadResponse(String),
    #[error("json: {0}")]
    Json(String),
}

/// TLS 连接建立限时（AUD-CTL-05：请求必须有限时，不得无限挂起）。
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// 单个控制面请求的总限时（含 TLS 握手 + 请求/响应）。
const CONTROL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONTROL_RESPONSE: usize = 4 * 1024 * 1024;

/// 控制面传输端点（AUD-CTL-05）。
///
/// `https://` 端点走 reqwest + rustls（`rustls-platform-verifier`：操作系统
/// 证书库**真实校验**证书链与主机名，无任何跳过校验的入口）；TLS 失败以错误
/// 结束当轮心跳并继续用缓存策略运行，**绝不**降级为明文重试。
/// `http://` / 裸 `host:port` 保持原有手写明文客户端（仅限开发 / 回环）。
#[derive(Debug, Clone)]
pub enum ControlTransport {
    /// 明文 HTTP/1.1（开发 / 回环）。
    Plain { addr: String },
    /// 生产 TLS（证书校验不可关闭）。
    Tls {
        client: reqwest::Client,
        base: String,
    },
}

impl ControlTransport {
    /// 解析 endpoint 并构建传输。无法识别的 scheme 直接报错。
    pub fn build(endpoint: &str) -> Result<Self, ClientError> {
        let (scheme, authority) = endpoint
            .trim()
            .split_once("://")
            .unwrap_or(("http", endpoint.trim()));
        let invalid = || {
            ClientError::BadResponse(
                "控制面端点应为 HTTP(S) 主机与端口，不接受凭据、路径或查询参数".into(),
            )
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        if authority.is_empty()
            || authority.contains(['/', '@', '?', '#', '\\'])
            || authority.chars().any(char::is_whitespace)
            || authority.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        let url = reqwest::Url::parse(&format!("{scheme}://{authority}")).map_err(|_| invalid())?;
        let host = url.host_str().ok_or_else(invalid)?;
        match url.scheme() {
            "https" => Ok(Self::Tls {
                client: build_tls_client()?,
                base: url.origin().ascii_serialization(),
            }),
            "http" => Ok(Self::Plain {
                addr: format!(
                    "{host}:{}",
                    url.port_or_known_default().ok_or_else(invalid)?
                ),
            }),
            _ => Err(invalid()),
        }
    }

    /// 端点描述（诊断用；不含任何凭据）。
    fn scheme(&self) -> &'static str {
        match self {
            Self::Plain { .. } => "http",
            Self::Tls { .. } => "https",
        }
    }
}

fn tls_builder() -> reqwest::ClientBuilder {
    // 与 monitor.rs 同一纪律：ring provider 进程内安装（幂等）。
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .https_only(true)
        // AUD-CTL-05：限时 —— 连接（含 TLS 握手）与单次请求分别限时。
        .connect_timeout(CONTROL_CONNECT_TIMEOUT)
        .timeout(CONTROL_REQUEST_TIMEOUT)
        // 注册/结单携带签名凭据头：禁止跟随重定向（避免凭据被带到其它 origin）。
        .redirect(reqwest::redirect::Policy::none())
}

/// 系统受信根与主机名校验。测试的自定义根不在此路径。
fn build_tls_client() -> Result<reqwest::Client, ClientError> {
    tls_builder()
        .build()
        .map_err(|e| ClientError::Transport(format!("TLS 客户端初始化失败: {e}")))
}

/// 构建以**给定 DER 受信根**做严格 webpki 校验的 TLS 客户端（仅测试注入）。
///
/// 生产默认走平台校验器（reqwest 的 `rustls-platform-verifier`：只认操作系统
/// 证书库）；reqwest 的 `add_root_certificate` 对平台校验器不生效，所以测试
/// 注入自签 CA 必须换用预配置的 rustls 配置 —— 证书链 / 主机名仍**真实校验**，
/// 没有任何跳过校验的入口。
#[doc(hidden)]
fn build_tls_client_with_roots(roots_der: &[&[u8]]) -> Result<reqwest::Client, ClientError> {
    use rustls::pki_types::CertificateDer;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for der in roots_der {
        roots
            .add(CertificateDer::from_slice(der))
            .map_err(|e| ClientError::Transport(format!("受信根证书解析失败: {e}")))?;
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        std::sync::Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| ClientError::Transport(format!("TLS 校验器初始化失败: {e}")))?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ClientError::Transport(format!("TLS 配置初始化失败: {e}")))?
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    tls_builder()
        .tls_backend_preconfigured(config)
        .build()
        .map_err(|e| ClientError::Transport(format!("TLS 客户端初始化失败: {e}")))
}

/// TLS 路径的 JSON 请求（reqwest；状态码语义与明文路径一致）。
async fn tls_json(
    client: &reqwest::Client,
    base: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<String, ClientError> {
    let url = format!("{base}{path}");
    let mut req = match method {
        "GET" => client.get(&url),
        _ => client.post(&url),
    };
    if let Some(payload) = body {
        req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
        req = req.body(payload.to_string());
    }
    for (name, value) in extra_headers {
        req = req.header(*name, *value);
    }
    let mut resp = req
        .send()
        .await
        .map_err(|e| ClientError::Transport(format!("TLS 请求失败: {}", e.without_url())))?;
    let status = resp.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| ClientError::Transport("TLS 响应读取失败".into()))?
    {
        if chunk.len() > MAX_CONTROL_RESPONSE - body.len() {
            return Err(ClientError::BadResponse("控制面响应过大".into()));
        }
        body.extend_from_slice(&chunk);
    }
    let text =
        String::from_utf8(body).map_err(|_| ClientError::BadResponse("响应非 UTF-8".into()))?;
    if !(200..300).contains(&status) {
        return Err(http_error(status, &text));
    }
    Ok(text)
}

// 旧控制面通过 400 + code=already_exists 表示重复注册。只保留这个机器码，
// 不把服务端的任意响应体带入诊断、Debug 或日志。
fn http_error(status: u16, body: &str) -> ClientError {
    let tag = status == 400
        && serde_json::from_str::<serde_json::Value>(body)
            .is_ok_and(|v| v["code"] == "already_exists");
    ClientError::Http(
        status,
        if tag {
            "already_exists".into()
        } else {
            String::new()
        },
    )
}

/// 明文路径的最小 HTTP/1.1 请求（JSON，Connection: close，读到 EOF）。
///
/// 与 TLS 路径一样带请求截止时间（Lead 交接②：所有请求含 HTTP 兼容分支限时）。
async fn plain_json(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<String, ClientError> {
    tokio::time::timeout(
        CONTROL_REQUEST_TIMEOUT,
        plain_json_once(addr, method, path, body, extra_headers),
    )
    .await
    .map_err(|_| ClientError::Transport(format!("明文请求超时（{CONTROL_REQUEST_TIMEOUT:?}）")))?
}

async fn plain_json_once(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<String, ClientError> {
    let mut stream = TcpStream::connect(addr).await?;
    let payload = body.unwrap_or("");
    let mut extra = String::new();
    for (name, value) in extra_headers {
        if reqwest::header::HeaderValue::from_str(value).is_err() {
            return Err(ClientError::BadResponse("控制面请求头含无效字符".into()));
        }
        extra.push_str(&format!("{name}: {value}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    stream
        .take(MAX_CONTROL_RESPONSE as u64 + 1)
        .read_to_end(&mut buf)
        .await?;
    if buf.len() > MAX_CONTROL_RESPONSE {
        return Err(ClientError::BadResponse("控制面响应过大".into()));
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status_line = text.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ClientError::BadResponse("HTTP 状态行无效".into()))?;
    let body_text = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    if !(200..300).contains(&code) {
        return Err(http_error(code, &body_text));
    }
    Ok(body_text)
}

async fn post_with_headers<T: Serialize, R: serde::de::DeserializeOwned>(
    transport: &ControlTransport,
    path: &str,
    body: &T,
    headers: &[(&str, &str)],
) -> Result<R, ClientError> {
    let json = serde_json::to_string(body).map_err(|e| ClientError::Json(e.to_string()))?;
    let resp = http_json(transport, "POST", path, Some(&json), headers).await?;
    decode_response(&resp)
}

async fn post<T: Serialize, R: serde::de::DeserializeOwned>(
    transport: &ControlTransport,
    path: &str,
    body: &T,
) -> Result<R, ClientError> {
    post_with_headers(transport, path, body, &[]).await
}

async fn get<R: serde::de::DeserializeOwned>(
    transport: &ControlTransport,
    path: &str,
) -> Result<R, ClientError> {
    let resp = http_json(transport, "GET", path, None, &[]).await?;
    decode_response(&resp)
}

fn decode_response<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, ClientError> {
    serde_json::from_str(text).map_err(|e| {
        ClientError::Json(format!(
            "控制面响应格式错误（行 {}，列 {}）",
            e.line(),
            e.column()
        ))
    })
}

/// 分发请求到对应传输端点。
async fn http_json(
    transport: &ControlTransport,
    method: &str,
    path: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<String, ClientError> {
    match transport {
        ControlTransport::Plain { addr } => {
            plain_json(addr, method, path, body, extra_headers).await
        }
        ControlTransport::Tls { client, base } => {
            tls_json(client, base, method, path, body, extra_headers).await
        }
    }
}

/// 启动控制客户端（独立任务），返回观测句柄。
///
/// 启动时先从缓存恢复最后有效 ACL（若有），再由后台任务注册/心跳；
/// 数据面自始至终不等待控制面。
pub fn spawn(
    cfg: ControlClientConfig,
    identity: IdentityKey,
    sessions: SessionManager,
) -> ControlClientHandle {
    // P5.1：把本机授权上限交给会话管理器（缓存恢复与后续下发都受它约束）。
    sessions.set_acl_ceiling(cfg.acl_ceiling);
    let mut cached = CachedControlState::load(&cfg.data_dir);
    // P0-1：确定本机钉扎的控制面签发公钥锚点（显式配置优先，其次 TOFU 缓存）。
    let mut anchor = cfg.control_issuer_pubkey.or(cached.trusted_control_issuer);
    if let Some(pk) = cfg.control_issuer_pubkey {
        if cached.trusted_control_issuer.is_some_and(|old| old != pk) {
            tracing::warn!(
                "control_issuer_pubkey 配置与 TOFU 缓存不一致：以显式配置为权威并更新锚点"
            );
        }
    }
    // 恢复最后有效策略：即使控制面停机，缓存 ACL 仍真实生效。
    // 首次恢复若尚无锚点，则对缓存 ACL 做自洽验签后 TOFU 钉扎（仅发生一次并落盘）。
    if let Some(acl) = &cached.acl {
        if anchor.is_none() {
            if tofu_forbidden(&cfg) {
                tracing::error!(
                    "P0-1：非回环明文 HTTP 控制端点禁止 TOFU，跳过缓存 ACL 锚点建立；请配置 control_issuer_pubkey 或改用 HTTPS/回环地址"
                );
            } else if let Err(e) = precheck_tofu_acl(acl, &cfg) {
                tracing::warn!(error = %e, "缓存 ACL 预检失败，忽略（不建立信任锚）");
            } else {
                sessions.set_acl_expected_issuer(acl.issuer_pubkey);
                match sessions.install_acl(acl.clone()) {
                    Ok(v) => {
                        anchor = Some(acl.issuer_pubkey);
                        cached.trusted_control_issuer = anchor;
                        if let Err(err) = cached.save(&cfg.data_dir) {
                            tracing::warn!(error = %err, "P0-1：TOFU 锚点落盘失败（仅保留本次进程内生效）");
                        }
                        tracing::warn!(
                            issuer = %hex_short(&acl.issuer_pubkey),
                            version = v,
                            "P0-1：首次从本地缓存 TOFU 钉扎控制面签发公钥"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "缓存 ACL 无效，忽略（不建立信任锚）");
                    }
                }
            }
        } else if let Some(pk) = anchor {
            sessions.set_acl_expected_issuer(pk);
            match sessions.install_acl(acl.clone()) {
                Ok(v) => tracing::info!(version = v, "启动时从缓存恢复 ACL"),
                Err(e) => tracing::warn!(error = %e, "缓存 ACL 无效，忽略（不阻断启动）"),
            }
        }
    } else if let Some(pk) = anchor {
        sessions.set_acl_expected_issuer(pk);
    }

    let handle = ControlClientHandle {
        state: Arc::new(RwLock::new(cached)),
        reachable: Arc::new(AtomicBool::new(false)),
        last_error: Arc::new(RwLock::new(String::new())),
    };

    let h = handle.clone();
    tokio::spawn(async move {
        run_loop(cfg, identity, sessions, h).await;
    });
    handle
}

async fn run_loop(
    cfg: ControlClientConfig,
    identity: IdentityKey,
    sessions: SessionManager,
    handle: ControlClientHandle,
) {
    // AUD-CTL-05：启动时解析一次端点 scheme。`https://` 的 TLS 客户端构建失败
    // 是持久性配置错误（不降级、不重试明文）；此时节点继续用缓存策略运行，
    // 每 round 只记录错误。
    let transport = match ControlTransport::build(&cfg.endpoint) {
        Ok(transport) => transport,
        Err(e) => {
            handle.reachable.store(false, Ordering::Relaxed);
            *handle.last_error.write().unwrap_or_else(|e| e.into_inner()) = e.to_string();
            tracing::error!(error = %e, "控制面端点不可用（不降级为明文），使用缓存策略运行");
            return;
        }
    };
    tracing::info!(scheme = transport.scheme(), "控制面客户端已就绪");
    let mut progress = ControlProgress {
        registered: handle.snapshot().status == Some(DeviceStatus::Approved),
        nonce: 1,
        report_actions: false,
    };

    loop {
        match control_round(
            &transport,
            &cfg,
            &identity,
            &sessions,
            &handle,
            &mut progress,
        )
        .await
        {
            Ok(()) => {
                handle.reachable.store(true, Ordering::Relaxed);
                *handle.last_error.write().unwrap_or_else(|e| e.into_inner()) = String::new();
            }
            Err(e) => {
                // 离线降级：只记状态，绝不动隧道 / 不清空缓存 / 不关闭 ACL。
                handle.reachable.store(false, Ordering::Relaxed);
                *handle.last_error.write().unwrap_or_else(|e| e.into_inner()) = e.to_string();
                tracing::warn!(error = %e, "控制面不可达，使用缓存策略继续运行");
            }
        }
        tokio::time::sleep(cfg.heartbeat_interval).await;
    }
}

struct ControlProgress {
    registered: bool,
    nonce: u64,
    report_actions: bool,
}

async fn control_round(
    transport: &ControlTransport,
    cfg: &ControlClientConfig,
    identity: &IdentityKey,
    sessions: &SessionManager,
    handle: &ControlClientHandle,
    progress: &mut ControlProgress,
) -> Result<(), ClientError> {
    if !progress.registered {
        let mut req = RegisterRequest {
            node_id: identity.node_id(),
            identity_pubkey: [0u8; 32],
            hostname: cfg.hostname.clone(),
            os_arch: cfg.os_arch.clone(),
            requested_ipv4: cfg.requested_ipv4,
            requested_ipv6: cfg.requested_ipv6,
            nonce: progress.nonce,
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
        };
        sign_register(identity, &mut req).map_err(|e| ClientError::Json(e.to_string()))?;
        progress.nonce = progress.nonce.wrapping_add(1);
        // 迭代 5：enrollment token 走请求头（不写日志、不落盘）。
        let token = cfg.enrollment_token.clone().unwrap_or_default();
        let headers: Vec<(&str, &str)> = if token.is_empty() {
            Vec::new()
        } else {
            vec![("X-Enrollment-Token", token.as_str())]
        };
        let resp: RegisterResponse =
            match post_with_headers(transport, "/api/v1/register", &req, &headers).await {
                Ok(r) => r,
                Err(ClientError::Http(code, body))
                    if code == 409 || body.contains("already_exists") =>
                {
                    // 控制面已存在该设备（重启后重连的常见情形）：不视为错误，
                    // 直接转入心跳流程，由心跳返回当前状态与增量 ACL。
                    tracing::info!(node = %req.node_id, "控制面已存在本设备，转入心跳");
                    progress.registered = true;
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
        apply_response(&resp, sessions, handle, cfg)?;
        // 已注册（无论 Pending 还是 Approved）：后续走心跳，不再重复注册。
        progress.registered = true;
        if resp.status == DeviceStatus::Approved {
            tracing::info!(node = %resp.node_id, "控制面注册完成");
        } else {
            tracing::info!(status = ?resp.status, "已注册，等待管理员授权");
        }
        return Ok(());
    }

    let current_version = sessions.acl_version().unwrap_or(0);
    let pending_seq = handle.snapshot().command_seq;
    let mut req = HeartbeatRequest {
        node_id: identity.node_id(),
        acl_version: current_version,
        nonce: progress.nonce,
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        command_seq: Some(pending_seq),
        supported_actions: progress.report_actions.then(|| {
            ControlCommand::IMPLEMENTED
                .iter()
                .map(|s| (*s).into())
                .collect()
        }),
        at_ms: None,
        signature: Vec::new(),
    };
    mobihop_crypto::sign_heartbeat(identity, &mut req)
        .map_err(|e| ClientError::Json(format!("心跳签名失败: {e}")))?;
    progress.nonce = progress.nonce.wrapping_add(1);
    let resp: HeartbeatResponse = match post(transport, "/api/v1/heartbeat", &req).await {
        Ok(r) => r,
        Err(e) => {
            if matches!(e, ClientError::Http(401, _)) {
                progress.report_actions = false;
            }
            return Err(e);
        }
    };
    progress.report_actions = resp.accepts_action_report;

    let mut state = handle.snapshot();
    if resp.revoked {
        state.revoked = true;
        state.status = Some(DeviceStatus::Revoked);
        tracing::warn!("控制面已撤销本设备");
    }
    if let Some(acl) = resp.acl {
        install_and_cache(&acl, sessions, &mut state, cfg)?;
    }
    // 迭代 5：执行控制面下发的白名单远程动作（**钉扎验签 + 过期 + 目标校验**后执行）。
    for cmd in resp.commands {
        // P0-1：尚无锚点时，对首个签名自洽的指令做一次 TOFU 钉扎并落盘。
        if !tofu_forbidden(cfg)
            && cfg.control_issuer_pubkey.is_none()
            && state.trusted_control_issuer.is_none()
            && mobihop_crypto::verify_command_self_issued(&cmd, identity.node_id(), now_ms())
                .is_ok()
        {
            let mut next = state.clone();
            next.trusted_control_issuer = Some(cmd.issuer_pubkey);
            match next.save(&cfg.data_dir) {
                Ok(()) => {
                    state.trusted_control_issuer = Some(cmd.issuer_pubkey);
                    sessions.set_acl_expected_issuer(cmd.issuer_pubkey);
                    tracing::warn!(
                        issuer = %hex_short(&cmd.issuer_pubkey),
                        "P0-1：首次收到控制面指令，TOFU 钉扎控制面签发公钥"
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, "P0-1：TOFU 锚点落盘失败，本轮不建立锚点（拒绝执行未持久化锚点的指令）");
                }
            }
        }
        let outcome = execute_command(&cmd, identity.node_id(), cfg, &state).await;
        let report = match outcome {
            Ok((ok, result)) => (ok, result),
            Err(reason) => (false, reason),
        };
        state.command_seq = state.command_seq.wrapping_add(1);
        state.executed_commands.push(cmd.id.clone());
        if state.executed_commands.len() > 64 {
            let excess = state.executed_commands.len() - 64;
            state.executed_commands.drain(0..excess);
        }
        state.last_command = Some(format!(
            "{} {}：{}",
            cmd.action,
            if report.0 { "成功" } else { "失败" },
            report.1.chars().take(200).collect::<String>()
        ));
        report_command_result(transport, identity, &cmd.id, report.0, &report.1).await;
    }
    *handle.state.write().unwrap_or_else(|e| e.into_inner()) = state.clone();
    let _ = state.save(&cfg.data_dir);
    Ok(())
}

/// 执行一条远程动作（返回 `Ok((ok, result))`；`Err` 表示拒绝执行的原因）。
///
/// **安全纪律**：验签失败 / 动作不在白名单 / 目标不是本机 / 已过期 / 重复投递
/// 一律拒绝执行，并把拒绝原因如实回报给控制面（不静默丢弃）。
async fn execute_command(
    cmd: &ControlCommand,
    local: NodeId,
    cfg: &ControlClientConfig,
    state: &CachedControlState,
) -> Result<(bool, String), String> {
    if state.executed_commands.iter().any(|id| id == &cmd.id) {
        return Err("重复投递，已忽略（幂等）".to_string());
    }
    let now = now_ms();
    let Some(anchor) = cfg.control_issuer_pubkey.or(state.trusted_control_issuer) else {
        return Err("指令校验失败，拒绝执行：尚未建立控制面签名公钥信任锚".to_string());
    };
    let expected_issuer = match mobihop_crypto::identity::IdentityPublicKey::from_bytes(&anchor) {
        Ok(pk) => pk,
        Err(_) => return Err("指令校验失败，拒绝执行：控制面签名公钥锚点非法".to_string()),
    };
    if let Err(e) = verify_command(cmd, &expected_issuer, local, now) {
        return Err(format!("指令校验失败，拒绝执行：{e}"));
    }
    match cmd.action.as_str() {
        "collect_diagnostics" => {
            let mut lines = vec![
                format!("node = {local}"),
                format!("hostname = {}", cfg.hostname),
                format!("os_arch = {}", cfg.os_arch),
                format!("version = {}", env!("CARGO_PKG_VERSION")),
                format!("acl_version = {}", state.acl_version),
                format!("control_status = {:?}", state.status),
                format!("revoked = {}", state.revoked),
                format!(
                    "last_command = {}",
                    state.last_command.clone().unwrap_or_default()
                ),
                format!("collected_at_ms = {now}"),
            ];
            match &cfg.diagnostics {
                Some(provider) => lines.extend(provider.collect().await),
                None => lines.push("diagnostics = 未注入（节点未启动数据面）".to_string()),
            }
            let payload = serde_json::json!({ "lines": lines }).to_string();
            Ok((true, payload))
        }
        // 以下动作**不伪造执行**：当前节点没有可安全到达的『重新加载配置 / 重启服务』
        // 内部接口（进程内重启会切断数据面且无法自恢复），因此如实回报「不支持」。
        // 这比"假装成功"诚实，也让控制台能给出正确的下一步（手动操作 / 升级包）。
        "reload_config" => Ok((
            false,
            "本节点版本不支持进程内重载配置：请用系统服务重启（systemctl / SCM）".to_string(),
        )),
        "restart_service" => Ok((
            false,
            "未启用自重启：请由 systemd/SCM 重启服务（避免数据面突然中断）".to_string(),
        )),
        "rotate_enrollment" => Ok((
            false,
            "enrollment 由控制台重新签发：本节点不支持自轮换".to_string(),
        )),
        "upgrade" => Ok((
            false,
            "未收到可验证的签名升级包：请通过发布流程升级".to_string(),
        )),
        other => Err(format!("未知动作：{other}")),
    }
}

/// 回报动作执行结果（签名后 POST；失败只记日志，不阻断循环）。
async fn report_command_result(
    transport: &ControlTransport,
    identity: &IdentityKey,
    command_id: &str,
    ok: bool,
    result: &str,
) {
    let mut report = CommandResultReport {
        node_id: identity.node_id(),
        command_id: command_id.to_string(),
        ok,
        result: result.chars().take(2000).collect(),
        at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        signature: Vec::new(),
    };
    if sign_command_result(identity, &mut report).is_err() {
        tracing::warn!(command = %command_id, "动作结果签名失败，无法回报");
        return;
    }
    if let Err(e) =
        post::<_, serde_json::Value>(transport, "/api/v1/commands/result", &report).await
    {
        tracing::warn!(error = %e, command = %command_id, "动作结果回报失败");
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 日志里只显示签发公钥前 8 个十六进制字符（足够排障，不输出完整密钥材料）。
fn hex_short(pubkey: &[u8; 32]) -> String {
    pubkey[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

/// 判断端点是否为「非回环明文 HTTP」（与 [`ControlTransport::build`] 同样缺省 `http` scheme）。
///
/// 非回环明文 HTTP 可被链路上任意中间人篡改，**禁止**在其上建立 TOFU 信任锚。
fn plain_non_loopback_http(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    let (scheme, authority) = trimmed.split_once("://").unwrap_or(("http", trimmed));
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let Ok(url) = reqwest::Url::parse(&format!("http://{authority}")) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => true,
    }
}

fn tofu_forbidden(cfg: &ControlClientConfig) -> bool {
    cfg.control_issuer_pubkey.is_none() && plain_non_loopback_http(&cfg.endpoint)
}

/// TOFU 预检：在改动 `SessionManager` 全局锚点或落盘之前，离线校验候选 ACL 的
/// 签名、`issuer_pubkey` 一致性、`network_id` 绑定与本机 `acl_ceiling`。
fn precheck_tofu_acl(acl: &SignedAcl, cfg: &ControlClientConfig) -> Result<(), ClientError> {
    let pk = mobihop_crypto::identity::IdentityPublicKey::from_bytes(&acl.issuer_pubkey)
        .map_err(|_| ClientError::Json("候选控制面签发公钥非法，拒绝 TOFU 钉扎".into()))?;
    mobihop_crypto::verify_acl(acl, &pk)
        .map_err(|_| ClientError::Json("ACL 签名无效（无法建立信任锚）".into()))?;
    if acl.network_id != cfg.network_id {
        return Err(ClientError::Json(
            "ACL network_id 与本机配置不符，拒绝 TOFU 钉扎".into(),
        ));
    }
    cfg.acl_ceiling
        .check(acl)
        .map_err(|e| ClientError::Json(format!("ACL 超过本机授权上限，拒绝 TOFU 钉扎: {e}")))?;
    Ok(())
}

/// P0-1：安装 ACL；仅在「离线预检 → 安装成功 → 锚点落盘成功」全部通过后才提交新 TOFU 锚点。
///
/// 任一步失败都不会污染 `state.trusted_control_issuer` 或 `control-state.json`。
fn install_acl_with_tofu(
    acl: &SignedAcl,
    sessions: &SessionManager,
    state: &mut CachedControlState,
    cfg: &ControlClientConfig,
    authoritative: bool,
    what: &str,
) -> Result<u64, ClientError> {
    let is_new_tofu = cfg.control_issuer_pubkey.is_none() && state.trusted_control_issuer.is_none();
    if is_new_tofu {
        if tofu_forbidden(cfg) {
            return Err(ClientError::Json(
                "非回环明文 HTTP 控制端点禁止 TOFU 钉扎，请配置 control_issuer_pubkey 或改用 HTTPS/回环地址"
                    .into(),
            ));
        }
        precheck_tofu_acl(acl, cfg)?;
    }
    let candidate = cfg
        .control_issuer_pubkey
        .or(state.trusted_control_issuer)
        .unwrap_or(acl.issuer_pubkey);
    let prev_state_anchor = state.trusted_control_issuer;
    let prev_session_anchor = sessions.acl_expected_issuer();
    sessions.set_acl_expected_issuer(candidate);
    let installed = if authoritative {
        sessions.install_acl_authoritative(acl.clone())
    } else {
        sessions.install_acl(acl.clone())
    };
    let version = match installed {
        Ok(v) => v,
        Err(e) => {
            sessions.set_acl_expected_issuer_opt(prev_session_anchor);
            return Err(ClientError::Json(e.to_string()));
        }
    };
    if is_new_tofu {
        state.trusted_control_issuer = Some(candidate);
    }
    state.acl = Some(acl.clone());
    state.acl_version = version;
    if let Err(e) = state.save(&cfg.data_dir) {
        if is_new_tofu {
            state.trusted_control_issuer = prev_state_anchor;
            sessions.set_acl_expected_issuer_opt(prev_session_anchor);
            return Err(ClientError::Io(e));
        }
        tracing::warn!(error = %e, "控制面 ACL 缓存落盘失败（本次内存安装已生效）");
    }
    if is_new_tofu {
        tracing::warn!(
            issuer = %hex_short(&candidate),
            "P0-1：{what} 首次信任（TOFU）钉扎控制面签发公钥并已落盘"
        );
    }
    Ok(version)
}

fn apply_response(
    resp: &RegisterResponse,
    sessions: &SessionManager,
    handle: &ControlClientHandle,
    cfg: &ControlClientConfig,
) -> Result<(), ClientError> {
    let mut state = handle.snapshot();
    state.status = Some(resp.status);
    state.virtual_ipv4 = resp.virtual_ipv4;
    state.virtual_ipv6 = resp.virtual_ipv6;
    if let Some(acl) = &resp.acl {
        // 注册应答里的 ACL 走钉扎验签 + 版本检查；TOFU 先预检安装成功再提交锚点。
        install_acl_with_tofu(acl, sessions, &mut state, cfg, false, "注册应答")?;
    }
    *handle.state.write().unwrap_or_else(|e| e.into_inner()) = state;
    Ok(())
}

fn install_and_cache(
    acl: &SignedAcl,
    sessions: &SessionManager,
    state: &mut CachedControlState,
    cfg: &ControlClientConfig,
) -> Result<(), ClientError> {
    // network_id 绑定由 SessionManager::install_acl 内部校验。
    //
    // **版本回退处理**：控制面数据目录重建 / 回滚后版本号可能从头开始，
    // 此时控制面下发的版本低于本地缓存。若仍按「严格递增」比较，节点会
    // **永久停留在旧策略**（真机实测发现）。因此：以控制面为权威 —
    // 下发版本与本地不同时一律采纳（仍强制钉扎验签 + network_id 绑定）。
    let local = state.acl_version;
    let is_new_tofu = cfg.control_issuer_pubkey.is_none() && state.trusted_control_issuer.is_none();
    // 同版本且无新锚点：幂等跳过（控制面在节点版本落后时才下发，正常路径不会命中）。
    let version = if acl.version == local && !is_new_tofu {
        local
    } else {
        install_acl_with_tofu(acl, sessions, state, cfg, true, "心跳应答")?
    };
    if version != local {
        tracing::info!(version, previous = local, "已安装控制面下发的新 ACL");
    }
    Ok(())
}

/// 健康检查（供 CLI / 诊断使用）。
pub async fn health(endpoint: &str) -> Result<serde_json::Value, ClientError> {
    let transport = ControlTransport::build(endpoint)?;
    get(&transport, "/api/v1/health").await
}

/// R8：对**节点本地控制 API 的 HTTP 地址**发一次带鉴权的 POST，返回 JSON。
///
/// 与 [`health`] 的区别：那个走的是节点 RPC 端点（Unix socket / 命名管道），
/// 这个走 `local_api_listen` 的 TCP 端口 —— 只有后者才挂着 Cloudflare 部署后端。
///
/// `base_url` 形如 `http://127.0.0.1:19900`；`path` 形如 `/api/v1/relay/deploy/parse`。
pub async fn http_post_json(
    base_url: &str,
    path: &str,
    bearer: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, ClientError> {
    let (host, port) = split_http_host_port(base_url)?;
    let payload = serde_json::to_string(body).map_err(|e| ClientError::Json(e.to_string()))?;
    let resp = plain_json_once(
        &format!("{host}:{port}"),
        "POST",
        path,
        Some(&payload),
        &[("Authorization", &format!("Bearer {bearer}"))],
    )
    .await?;
    serde_json::from_str(&resp).map_err(|e| ClientError::Json(format!("解析响应失败: {e}")))
}

/// 从 `http://host:port` 里拆出 host 与 port。
fn split_http_host_port(url: &str) -> Result<(String, u16), ClientError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| ClientError::BadResponse("只支持 http:// 地址".into()))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| ClientError::BadResponse("端口非法".into()))?,
        ),
        None => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return Err(ClientError::BadResponse("主机名为空".into()));
    }
    Ok((host, port))
}

/// `health` 的测试变体：允许注入额外受信任根（本地测试服务自签 CA）。
///
/// **生产路径不走此函数**（[`health`] 只信操作系统证书库）；发布签名、
/// 部署校验均不使用本入口，不得用于跳过或替换真实校验。
#[doc(hidden)]
pub async fn health_with_trusted_roots(
    endpoint: &str,
    roots_der: &[&[u8]],
) -> Result<serde_json::Value, ClientError> {
    let transport = match ControlTransport::build(endpoint)? {
        ControlTransport::Tls { client: _, base } => ControlTransport::Tls {
            client: build_tls_client_with_roots(roots_der)?,
            base,
        },
        ControlTransport::Plain { .. } => {
            return Err(ClientError::BadResponse("受信根只适用于 HTTPS".into()))
        }
    };
    get(&transport, "/api/v1/health").await
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_crypto::identity::TunnelKey;
    use mobihop_routing::Router;

    fn test_cfg() -> ControlClientConfig {
        ControlClientConfig {
            endpoint: "127.0.0.1:1".into(),
            data_dir: std::env::temp_dir(),
            network_id: [7u8; 32],
            acl_ceiling: mobihop_dataplane::AclCeiling::PERMISSIVE,
            heartbeat_interval: Duration::from_secs(1),
            hostname: "test".into(),
            os_arch: "linux-x86_64".into(),
            requested_ipv4: None,
            requested_ipv6: None,
            enrollment_token: None,
            diagnostics: None,
            control_issuer_pubkey: None,
        }
    }

    fn signed_cmd(issuer: &IdentityKey, target: NodeId, action: &str) -> ControlCommand {
        let mut cmd = ControlCommand {
            id: "cmd-001".into(),
            node_id: target,
            action: action.into(),
            payload: "{}".into(),
            issued_at_ms: 1_000,
            expires_at_ms: u64::MAX / 2,
            issuer_pubkey: [0u8; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
        };
        mobihop_crypto::sign_command(issuer, &mut cmd).unwrap();
        cmd
    }

    #[tokio::test]
    async fn forged_command_is_rejected() {
        let identity = IdentityKey::generate();
        let issuer = IdentityKey::generate();
        let forger = IdentityKey::generate();
        let mut cfg = test_cfg();
        cfg.control_issuer_pubkey = Some(issuer.public().to_bytes());
        let state = CachedControlState::default();

        // 伪造：保留已知控制面公钥，但用攻击者密钥签名（冒充控制面）。
        let mut forged = signed_cmd(&issuer, identity.node_id(), "collect_diagnostics");
        let forger_sig = {
            forged.signature.clear();
            let bytes = forged.signing_bytes().unwrap();
            forger.sign(&bytes).to_bytes().to_vec()
        };
        forged.signature = forger_sig;
        // issuer_pubkey 仍是真控制面的 → 验签必须失败。
        let result = execute_command(&forged, identity.node_id(), &cfg, &state).await;
        assert!(result.is_err(), "伪造签名必须拒绝执行");
        assert!(result.unwrap_err().contains("校验失败"));
    }

    #[tokio::test]
    async fn wrong_target_is_rejected() {
        let identity = IdentityKey::generate();
        let issuer = IdentityKey::generate();
        let mut cfg = test_cfg();
        cfg.control_issuer_pubkey = Some(issuer.public().to_bytes());
        let state = CachedControlState::default();

        let cmd = signed_cmd(&issuer, NodeId([9u8; 8]), "collect_diagnostics");
        let result = execute_command(&cmd, identity.node_id(), &cfg, &state).await;
        assert!(result.is_err(), "目标不是本机必须拒绝");
    }

    #[tokio::test]
    async fn replayed_command_is_rejected() {
        let identity = IdentityKey::generate();
        let issuer = IdentityKey::generate();
        let mut cfg = test_cfg();
        cfg.control_issuer_pubkey = Some(issuer.public().to_bytes());
        let cmd = signed_cmd(&issuer, identity.node_id(), "collect_diagnostics");

        let mut state = CachedControlState::default();
        state.executed_commands.push(cmd.id.clone());
        let result = execute_command(&cmd, identity.node_id(), &cfg, &state).await;
        assert!(result.is_err(), "重复投递必须被幂等拒绝");
        assert!(result.unwrap_err().contains("幂等"));
    }

    #[tokio::test]
    async fn collect_diagnostics_returns_real_data() {
        let identity = IdentityKey::generate();
        let issuer = IdentityKey::generate();
        let mut cfg = test_cfg();
        cfg.control_issuer_pubkey = Some(issuer.public().to_bytes());
        let cmd = signed_cmd(&issuer, identity.node_id(), "collect_diagnostics");
        let state = CachedControlState::default();

        let (ok, result) = execute_command(&cmd, identity.node_id(), &cfg, &state)
            .await
            .expect("合法诊断动作应执行");
        assert!(ok);
        let value: serde_json::Value = serde_json::from_str(&result).unwrap();
        let lines = value["lines"].as_array().unwrap();
        assert!(lines.iter().any(|l| l.as_str().unwrap().contains("node =")));
        assert!(lines
            .iter()
            .any(|l| l.as_str().unwrap().contains("os_arch")));
    }

    /// 真实诊断提供者（验证 `collect_diagnostics` 走的是注入的数据源，不是假文案）。
    struct RecordingProvider {
        line: &'static str,
    }

    #[async_trait::async_trait]
    impl DiagnosticsProvider for RecordingProvider {
        async fn collect(&self) -> Vec<String> {
            vec![self.line.to_string()]
        }
    }

    /// 读取一个完整 HTTP 请求（头 + Content-Length 界定的体）。
    async fn read_request(sock: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let done = std::str::from_utf8(&buf).ok().and_then(|text| {
                let end = text.find("\r\n\r\n")?;
                let len = text[..end]
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().ok())
                    })
                    .flatten()
                    .unwrap_or(0);
                Some(buf.len() >= end + 4 + len)
            });
            if done == Some(true) || buf.len() > 65536 {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn body_of(req: &str) -> String {
        req.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
    }

    /// 心跳能力协商全链路：
    /// - 服务端未声明 `accepts_action_report` 前，节点**不上报** `supported_actions`；
    /// - 声明后上报；服务端下发签名诊断指令 → 节点用注入的真实提供者执行；
    /// - 结果签名回报 POST 回 `/api/v1/commands/result`，且 `lines` 含提供者的真实输出。
    #[tokio::test]
    async fn heartbeat_negotiation_gates_action_reporting_and_reports_result() {
        let identity = IdentityKey::generate();
        let issuer = IdentityKey::generate();
        let node_id = identity.node_id();
        let issuer_bytes = issuer.to_bytes();
        let tunnel = TunnelKey::generate();
        let (router, _data_rx) = Router::new(
            IdentityKey::from_bytes(&identity.to_bytes()),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(16);
        let sessions = SessionManager::spawn(router, tunnel, [7u8; 32], [9u8; 32], tun_tx);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let bodies: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let bodies_cl = bodies.clone();
        tokio::spawn(async move {
            let mut round = 0u32;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let req = read_request(&mut sock).await;
                let body = body_of(&req);
                bodies_cl
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(body);
                round += 1;
                let (status, resp) = if req.starts_with("POST /api/v1/heartbeat") {
                    if round == 1 {
                        (
                            "200 OK",
                            r#"{"acl":null,"revoked":false,"heartbeat_interval_ms":1000,"accepts_action_report":true}"#.to_string(),
                        )
                    } else {
                        // 第 2 轮心跳：下发签名诊断指令（真实控制面密钥签名）。
                        let issuer = IdentityKey::from_bytes(&issuer_bytes);
                        let mut cmd = ControlCommand {
                            id: "cmd-negot-1".into(),
                            node_id,
                            action: "collect_diagnostics".into(),
                            payload: "{}".into(),
                            issued_at_ms: 1_000,
                            expires_at_ms: u64::MAX / 2,
                            issuer_pubkey: [0u8; 32],
                            signature: Vec::new(),
                            sig_version: None,
                            raw_signed_bytes: None,
                        };
                        mobihop_crypto::sign_command(&issuer, &mut cmd).unwrap();
                        let cmd_json = serde_json::to_string(&cmd).unwrap();
                        (
                            "200 OK",
                            format!(
                                r#"{{"acl":null,"revoked":false,"heartbeat_interval_ms":1000,"accepts_action_report":true,"commands":[{cmd_json}]}}"#
                            ),
                        )
                    }
                } else {
                    // POST /api/v1/commands/result → 控制面接受结单。
                    ("200 OK", "{}".to_string())
                };
                let resp_frame = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = sock.write_all(resp_frame.as_bytes()).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg = ControlClientConfig {
            endpoint: format!("http://{addr}"),
            data_dir: dir.path().to_path_buf(),
            network_id: [7u8; 32],
            acl_ceiling: mobihop_dataplane::AclCeiling::PERMISSIVE,
            heartbeat_interval: Duration::from_secs(1),
            hostname: "negot-host".into(),
            os_arch: "linux-x86_64".into(),
            requested_ipv4: None,
            requested_ipv6: None,
            enrollment_token: None,
            diagnostics: Some(Arc::new(RecordingProvider {
                line: "provider = real-lines",
            })),
            control_issuer_pubkey: Some(issuer.public().to_bytes()),
        };
        let transport = ControlTransport::build(&cfg.endpoint).unwrap();
        let handle = ControlClientHandle {
            state: Arc::new(RwLock::new(CachedControlState::default())),
            reachable: Arc::new(AtomicBool::new(false)),
            last_error: Arc::new(RwLock::new(String::new())),
        };
        let mut progress = ControlProgress {
            registered: true,
            nonce: 1,
            report_actions: false,
        };

        // 第 1 轮：服务端已声明接受（应答里 accepts_action_report=true），
        // 但本端**第一次**心跳仍不得上报能力（协商从无到有）。
        control_round(
            &transport,
            &cfg,
            &identity,
            &sessions,
            &handle,
            &mut progress,
        )
        .await
        .unwrap();
        {
            let bodies = bodies.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !bodies[0].contains("supported_actions"),
                "服务端声明前不得上报能力: {}",
                bodies[0]
            );
        }
        assert!(progress.report_actions, "应答声明接受后开启上报");

        // 第 2 轮：上报能力 + 收到签名指令 → 执行 → 结单含真实提供者输出。
        control_round(
            &transport,
            &cfg,
            &identity,
            &sessions,
            &handle,
            &mut progress,
        )
        .await
        .unwrap();
        {
            let bodies = bodies.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                bodies[1].contains("supported_actions"),
                "声明后必须上报能力: {}",
                bodies[1]
            );
            assert!(bodies[1].contains("collect_diagnostics"), "{}", bodies[1]);
            assert!(
                bodies[2].contains("\"ok\":true") && bodies[2].contains("provider = real-lines"),
                "结单必须携带真实诊断输出: {}",
                bodies[2]
            );
        }
        let snap = handle.snapshot();
        assert_eq!(snap.command_seq, 1, "执行过 1 条指令");
        assert!(
            snap.last_command
                .as_deref()
                .unwrap_or("")
                .contains("collect_diagnostics"),
            "last_command 应反映本次执行: {:?}",
            snap.last_command
        );
    }

    /// 401（签名/时间窗失效）必须把能力上报打回协商起点：后续心跳不再携带
    /// `supported_actions`，直到重新收到服务端声明，避免旧验签实现对扩展字段报错。
    #[tokio::test]
    async fn heartbeat_401_resets_action_reporting() {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, _data_rx) = Router::new(
            IdentityKey::from_bytes(&identity.to_bytes()),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(16);
        let sessions = SessionManager::spawn(router, tunnel, [7u8; 32], [9u8; 32], tun_tx);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let bodies: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let bodies_cl = bodies.clone();
        tokio::spawn(async move {
            let mut round = 0u32;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let req = read_request(&mut sock).await;
                bodies_cl
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(body_of(&req));
                round += 1;
                // 第 1 轮接受并声明；第 2 轮 401 模拟签名失效；第 3 轮恢复。
                let (status, resp) = match round {
                    1 => (
                        "200 OK",
                        r#"{"acl":null,"revoked":false,"heartbeat_interval_ms":1000,"accepts_action_report":true}"#.to_string(),
                    ),
                    2 => (
                        "401 Unauthorized",
                        r#"{"code":"bad_signature","message":"心跳签名无效或时间戳超出允许窗口"}"#.to_string(),
                    ),
                    _ => (
                        "200 OK",
                        r#"{"acl":null,"revoked":false,"heartbeat_interval_ms":1000,"accepts_action_report":true}"#.to_string(),
                    ),
                };
                let resp_frame = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = sock.write_all(resp_frame.as_bytes()).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg = ControlClientConfig {
            endpoint: format!("http://{addr}"),
            data_dir: dir.path().to_path_buf(),
            network_id: [7u8; 32],
            acl_ceiling: mobihop_dataplane::AclCeiling::PERMISSIVE,
            heartbeat_interval: Duration::from_secs(1),
            hostname: "reset-host".into(),
            os_arch: "linux-x86_64".into(),
            requested_ipv4: None,
            requested_ipv6: None,
            enrollment_token: None,
            diagnostics: None,
            control_issuer_pubkey: None,
        };
        let transport = ControlTransport::build(&cfg.endpoint).unwrap();
        let handle = ControlClientHandle {
            state: Arc::new(RwLock::new(CachedControlState::default())),
            reachable: Arc::new(AtomicBool::new(false)),
            last_error: Arc::new(RwLock::new(String::new())),
        };
        let mut progress = ControlProgress {
            registered: true,
            nonce: 1,
            report_actions: false,
        };

        control_round(
            &transport,
            &cfg,
            &identity,
            &sessions,
            &handle,
            &mut progress,
        )
        .await
        .unwrap();
        assert!(progress.report_actions);

        let err = control_round(
            &transport,
            &cfg,
            &identity,
            &sessions,
            &handle,
            &mut progress,
        )
        .await
        .expect_err("401 必须以错误返回");
        assert!(matches!(err, ClientError::Http(401, _)), "{err:?}");
        assert!(!progress.report_actions, "401 必须重置能力上报");

        control_round(
            &transport,
            &cfg,
            &identity,
            &sessions,
            &handle,
            &mut progress,
        )
        .await
        .unwrap();
        {
            let bodies = bodies.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !bodies[0].contains("supported_actions"),
                "初始心跳不得上报能力"
            );
            assert!(
                bodies[1].contains("supported_actions"),
                "声明后的心跳应上报能力"
            );
            assert!(
                !bodies[2].contains("supported_actions"),
                "401 后的心跳必须回到不上报状态: {}",
                bodies[2]
            );
        }
        assert!(progress.report_actions, "恢复应答后重新开启上报");
    }

    #[tokio::test]
    async fn unsupported_actions_are_honestly_reported() {
        let identity = IdentityKey::generate();
        let issuer = IdentityKey::generate();
        let mut cfg = test_cfg();
        cfg.control_issuer_pubkey = Some(issuer.public().to_bytes());
        let state = CachedControlState::default();

        for action in [
            "reload_config",
            "restart_service",
            "rotate_enrollment",
            "upgrade",
        ] {
            let cmd = signed_cmd(&issuer, identity.node_id(), action);
            let (ok, result) = execute_command(&cmd, identity.node_id(), &cfg, &state)
                .await
                .expect("白名单动作都应被处理");
            assert!(!ok, "{action} 未实现不得伪报成功");
            assert!(!result.is_empty(), "{action} 须给出明确原因");
        }
    }

    #[test]
    fn non_loopback_plain_http_detection() {
        assert!(plain_non_loopback_http("http://203.0.113.10:8080"));
        assert!(plain_non_loopback_http("203.0.113.10:8080"));
        assert!(plain_non_loopback_http("http://control.example.com:8080"));
        assert!(!plain_non_loopback_http("http://127.0.0.1:8080"));
        assert!(!plain_non_loopback_http("http://localhost:8080"));
        assert!(!plain_non_loopback_http("http://[::1]:8080"));
        assert!(!plain_non_loopback_http("https://example.com"));
    }

    fn test_acl(issuer: &IdentityKey, network_id: [u8; 32], version: u64) -> SignedAcl {
        let mut acl = SignedAcl {
            version,
            network_id,
            issued_at_ms: 1_700_000_000_000,
            default_action: mobihop_proto::AclAction::Allow,
            rules: Vec::new(),
            peer_tags: Vec::new(),
            issuer_pubkey: [0u8; 32],
            sig_version: None,
            raw_signed_bytes: None,
            signature: Vec::new(),
        };
        mobihop_crypto::sign_acl(issuer, &mut acl).unwrap();
        acl
    }

    fn loopback_sessions(network_id: [u8; 32]) -> SessionManager {
        let tunnel = TunnelKey::generate();
        let (router, _data_rx) = Router::new(
            IdentityKey::generate(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(4);
        SessionManager::spawn(router, tunnel, network_id, [9u8; 32], tun_tx)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tofu_refuses_non_loopback_plain_http() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = IdentityKey::generate();
        let sessions = loopback_sessions([7u8; 32]);
        let mut cfg = test_cfg();
        cfg.endpoint = "http://203.0.113.10:8080".into();
        cfg.data_dir = dir.path().to_path_buf();
        let acl = test_acl(&issuer, [7u8; 32], 1);
        let mut state = CachedControlState::default();

        let err = install_and_cache(&acl, &sessions, &mut state, &cfg).unwrap_err();
        assert!(err.to_string().contains("非回环明文 HTTP"), "{err}");
        assert!(state.trusted_control_issuer.is_none());
        assert!(sessions.acl_expected_issuer().is_none());
        assert!(sessions.acl_snapshot().is_none());
        assert!(!dir.path().join(STATE_FILE).exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tofu_rejects_wrong_network_without_polluting_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = IdentityKey::generate();
        let sessions = loopback_sessions([7u8; 32]);
        let mut cfg = test_cfg();
        cfg.endpoint = "http://127.0.0.1:19999".into();
        cfg.data_dir = dir.path().to_path_buf();
        // 签名自洽但 network_id 是另一个网络的 ACL。
        let bad_acl = test_acl(&issuer, [8u8; 32], 1);
        let mut state = CachedControlState::default();

        assert!(install_and_cache(&bad_acl, &sessions, &mut state, &cfg).is_err());
        assert!(state.trusted_control_issuer.is_none());
        assert!(sessions.acl_expected_issuer().is_none());
        assert!(!dir.path().join(STATE_FILE).exists());

        // 随后正确的 ACL 仍可正常 TOFU 钉扎并持久化。
        let good_acl = test_acl(&issuer, [7u8; 32], 2);
        install_and_cache(&good_acl, &sessions, &mut state, &cfg).unwrap();
        assert_eq!(
            state.trusted_control_issuer,
            Some(issuer.public().to_bytes())
        );
        assert_eq!(
            sessions.acl_expected_issuer(),
            Some(issuer.public().to_bytes())
        );
        assert_eq!(sessions.acl_version(), Some(2));
        let persisted = CachedControlState::load(dir.path());
        assert_eq!(
            persisted.trusted_control_issuer,
            Some(issuer.public().to_bytes())
        );
    }
}
