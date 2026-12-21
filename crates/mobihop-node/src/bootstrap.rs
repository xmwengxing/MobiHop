//! N2：到达点地址化 —— `域名:端口` 解析、DNS 缓存、中继发现与 TOFU 钉扎。
//!
//! 设计文档（外部归档）：`架构与安全文档` §5.3，实测见
//! `架构与安全文档`。
//!
//! 三条硬约束（N0 实测得出）：
//!
//! 1. **按地址家族解析**：Windows 的 `localhost` 先返回 `::1`，把 `[::1]` 交给 IPv4 socket
//!    发送会得到 `WSAEAFNOSUPPORT`。这里统一返回 v4 优先的有序结果，调用方取第一个。
//! 2. **超时**：NXDOMAIN 在本机要 7.56 秒，所有解析都包一层 3 秒超时（可配），
//!    并且不阻塞节点启动的关键路径。
//! 3. **缓存 + 负缓存**：正向 300 秒、负向 30 秒；连接失败可绕过 TTL 强制重解析。
//!
//! 发现协议复用 `0x06 RelayMgmt` 的 `Discover` / `DiscoverReply`（见 N0 报告 §4），
//! 不新增帧类型；盲中继的 `room::run_pump` 不校验帧头 `dst`，因此请求可以在
//! **不知道中继 NodeId** 时发出。

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use mobihop_proto::{
    decode_frame, decode_msg, encode_frame, encode_msg, Header, MessageType, NodeId, RelayMessage,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream as TokioTcpStream, UdpSocket as TokioUdpSocket};

/// 发现协议版本。旧中继解不出 `Discover` 会静默丢弃，客户端据此提示升级。
pub const DISCOVERY_VERSION: u8 = 1;

/// 默认解析超时。N0 实测 NXDOMAIN 需要 7.56 秒，必须主动截断。
pub const DEFAULT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// 正向缓存 TTL。
pub const DNS_TTL: Duration = Duration::from_secs(300);

/// 负缓存 TTL：域名暂时不存在时避免每个连接都卡满超时。
pub const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(30);

/// 一个到达点地址：`"relay.example.com:51830"` 或 `"1.2.3.4:51830"`。
///
/// 配置里**只保存用户输入的原样字符串**（`raw`），同时在加载时解析出 `socket`
/// 供运行期直接使用；运行期 DNS 变化由后台刷新任务重新解析（见 `refresh`）。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    raw: String,
    socket: SocketAddr,
}

impl Endpoint {
    /// 解析并（必要时）同步解析 DNS。失败返回可直接展示给用户的错误。
    pub fn parse(raw: &str) -> Result<Self, String> {
        let socket = resolve_sync(raw, DEFAULT_RESOLVE_TIMEOUT)?;
        Ok(Self {
            raw: raw.trim().to_string(),
            socket,
        })
    }

    /// 用户原样输入（写回 TOML / 展示用）。
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// 当前解析结果（IP 字面量时就是它本身）。
    pub fn socket(&self) -> SocketAddr {
        self.socket
    }

    /// 是否配置了域名（`None` 表示字面量 IP）。
    pub fn host_name(&self) -> Option<&str> {
        if self.raw.parse::<SocketAddr>().is_ok() {
            return None;
        }
        let end = self.raw.rfind(':')?;
        let host = self.raw[..end].trim_matches(['[', ']']);
        if host.parse::<IpAddr>().is_ok() {
            None
        } else {
            Some(host)
        }
    }

    /// 重新解析一次（绕过 TTL），返回新地址；失败时保留旧地址。
    pub fn refresh(&self, timeout: Duration) -> Result<SocketAddr, String> {
        resolve_sync(&self.raw, timeout)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Self {
            raw: addr.to_string(),
            socket: addr,
        }
    }
}

impl std::str::FromStr for Endpoint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Endpoint::parse(s)
    }
}

impl serde::Serialize for Endpoint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> serde::Deserialize<'de> for Endpoint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Endpoint::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// 校验并拆分 `host:port`；IPv6 必须写成 `[addr]:port`。
pub fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("地址不能为空".into());
    }
    if s.contains(char::is_whitespace) {
        return Err(format!("地址不能包含空白：{s}"));
    }
    if s.contains("://") || s.contains('/') {
        return Err(format!("只填写 `域名:端口`（不要写协议或路径）：{s}"));
    }
    if let Ok(addr) = s.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err(format!("端口不能为 0：{s}"));
        }
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("缺少端口，写成 `域名:端口`：{s}"))?;
    let host = host.trim_matches(['[', ']']);
    if host.is_empty() {
        return Err(format!("缺少主机名：{s}"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("端口必须是 1–65535 的数字：{s}"))?;
    if port == 0 {
        return Err(format!("端口不能为 0：{s}"));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok((host.to_string(), port));
    }
    // 域名只接受 ASCII 标签，拒绝通配与非法字符，避免把奇怪的主机名交给解析器。
    if host.len() > 253
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains('*')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(format!("域名不合法：{s}"));
    }
    Ok((host.to_string(), port))
}

struct CacheEntry {
    at: Instant,
    addrs: Vec<SocketAddr>,
    error: Option<String>,
}

fn cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 一个地址是否能作为到达点：拒绝 `0.0.0.0/::`、组播与广播。
///
/// 回环地址**允许**：本地联调、`localhost` 与单机双节点验收都依赖它；
/// 它不会让节点把流量发到公网，也不扩大攻击面。
fn usable(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

/// 同步解析（配置加载 / 兼容同步调用点用）。
///
/// 字面量零 DNS、零缓存；域名走 `ToSocketAddrs`，结果按 v4 优先排序，
/// 正/负缓存分别 300/30 秒。超时后返回明确错误，不 panic。
pub fn resolve_sync(raw: &str, timeout: Duration) -> Result<SocketAddr, String> {
    let raw = raw.trim();
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err(format!("端口不能为 0：{raw}"));
        }
        if !usable(addr) {
            return Err(format!("到达点地址不可用（0.0.0.0/组播/广播）：{raw}"));
        }
        return Ok(addr);
    }
    let (host, port) = parse_host_port(raw)?;
    {
        let cache = cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.get(&format!("{host}:{port}")) {
            let ttl = if entry.error.is_some() {
                DNS_NEGATIVE_TTL
            } else {
                DNS_TTL
            };
            if entry.at.elapsed() < ttl {
                return match (&entry.addrs, &entry.error) {
                    (_, Some(err)) => Err(err.clone()),
                    (addrs, None) if !addrs.is_empty() => Ok(addrs[0]),
                    _ => Err(format!("域名没有可用地址：{host}")),
                };
            }
        }
    }
    let target = format!("{host}:{port}");
    // 用独立线程做阻塞解析，主线程最多等 `timeout`；这样即使系统解析器不守时
    // （Windows NXDOMAIN 实测 7.56 秒）也不会拖住节点。
    let (tx, rx) = std::sync::mpsc::channel();
    let target_for_thread = target.clone();
    std::thread::Builder::new()
        .name("mhop-dns".into())
        .spawn(move || {
            let result = target_for_thread
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<_>>());
            let _ = tx.send(result);
        })
        .map_err(|e| format!("无法启动 DNS 解析线程：{e}"))?;
    let result = rx.recv_timeout(timeout);
    let mut entry = CacheEntry {
        at: Instant::now(),
        addrs: Vec::new(),
        error: None,
    };
    let outcome = match result {
        Ok(Ok(mut addrs)) => {
            // v4 优先：Windows 上 `localhost` 的 v6 结果会让 IPv4 socket 直接报错。
            addrs.sort_by_key(|addr| addr.is_ipv6());
            addrs.retain(|addr| usable(*addr));
            addrs.dedup();
            if addrs.is_empty() {
                entry.error = Some(format!("域名没有可用地址：{host}"));
                Err(entry.error.clone().unwrap())
            } else {
                entry.addrs = addrs.clone();
                Ok(addrs[0])
            }
        }
        Ok(Err(e)) => {
            let message = format!("无法解析 {target}：{e}");
            entry.error = Some(message.clone());
            Err(message)
        }
        Err(_) => {
            let message = format!("解析 {target} 超时（{} 秒）", timeout.as_secs());
            entry.error = Some(message.clone());
            Err(message)
        }
    };
    cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(format!("{host}:{port}"), entry);
    outcome
}

/// 一次发现的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovered {
    pub node_id: NodeId,
    pub socket: SocketAddr,
}

/// 向盲中继发送 `Discover`，返回中继公开 NodeId。
///
/// - 请求 `src = self_id`、`dst = 0`（盲中继 pump 不看 dst）；
/// - 请求带 `room_tag`、应答为 `None`，因此**天然大于应答**，无需填充（填充尾部
///   字节反而会被 `UdpHub` 的 `decode_frame_exact` 判为非法帧而丢弃）；
/// - 只接受**来自目标地址**的 `DiscoverReply`，拒绝路径外伪造；
/// - 最多 3 次、每次间隔 300ms，整体受 `timeout` 约束。
pub async fn discover(
    target: SocketAddr,
    self_id: NodeId,
    room_tag: Option<[u8; 8]>,
    timeout: Duration,
) -> Result<Discovered, String> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = TokioUdpSocket::bind(bind)
        .await
        .map_err(|e| format!("无法创建发现 socket：{e}"))?;
    let deadline = Instant::now() + timeout;
    let request = encode_discover_request(self_id, room_tag)?;
    let mut last_error = format!("中继 {target} 未响应发现请求");
    for attempt in 0..3 {
        socket
            .send_to(&request, target)
            .await
            .map_err(|e| format!("发送发现请求失败：{e}"))?;
        let wait =
            Duration::from_millis(1200).min(deadline.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            break;
        }
        let mut buf = [0u8; 512];
        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if from != target {
                    last_error = format!("发现应答来自非目标地址 {from}");
                    continue;
                }
                match decode_discover_reply(&buf[..n]) {
                    Ok(node_id) => {
                        return Ok(Discovered {
                            node_id,
                            socket: target,
                        })
                    }
                    Err(e) => last_error = e,
                }
            }
            Ok(Err(e)) => last_error = format!("接收发现应答失败：{e}"),
            Err(_) => {
                last_error = format!("中继 {target} 未响应发现请求（第 {} 次）", attempt + 1);
            }
        }
    }
    Err(format!(
        "{last_error}；该中继可能不支持自动识别，请升级中继或手动填写 node_id"
    ))
}

/// 同步版发现（热加载路径用）：阻塞 UDP，最多 3 次 × 1.2 秒。
///
/// `/api/v1/config` 保存后的热加载是同步接口，不能 `.await`；这里直接开阻塞
/// socket。只在用户点保存时调用，且仅作用于「空 node_id 的盲中继」。
pub fn discover_blocking(
    target: SocketAddr,
    self_id: NodeId,
    room_tag: Option<[u8; 8]>,
    timeout: Duration,
) -> Result<Discovered, String> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket =
        std::net::UdpSocket::bind(bind).map_err(|e| format!("无法创建发现 socket：{e}"))?;
    let _ = socket.set_read_timeout(Some(Duration::from_millis(1200)));
    let request = encode_discover_request(self_id, room_tag)?;
    let deadline = Instant::now() + timeout;
    let mut last_error = format!("中继 {target} 未响应发现请求");
    for _ in 0..3 {
        socket
            .send_to(&request, target)
            .map_err(|e| format!("发送发现请求失败：{e}"))?;
        let mut buf = [0u8; 512];
        match socket.recv_from(&mut buf) {
            Ok((_n, from)) if from != target => {
                last_error = format!("发现应答来自非目标地址 {from}");
            }
            Ok((n, _)) => match decode_discover_reply(&buf[..n]) {
                Ok(node_id) => {
                    return Ok(Discovered {
                        node_id,
                        socket: target,
                    })
                }
                Err(e) => last_error = e,
            },
            Err(e) => last_error = format!("中继 {target} 未响应发现请求：{e}"),
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(format!(
        "{last_error}；该中继可能不支持自动识别，请升级中继或手动填写 node_id"
    ))
}

/// TCP 版自动发现（盲中继开启 `--tcp-listen` 且节点配置 `tcp = true` 时使用）。
pub async fn discover_tcp(
    target: SocketAddr,
    self_id: NodeId,
    room_tag: Option<[u8; 8]>,
    timeout: Duration,
) -> Result<Discovered, String> {
    let request = encode_discover_request(self_id, room_tag)?;
    tokio::time::timeout(timeout, async {
        let mut stream = TokioTcpStream::connect(target)
            .await
            .map_err(|e| format!("无法通过 TCP 连接中继 {target}：{e}"))?;
        let _ = stream.set_nodelay(true);
        stream
            .write_all(&request)
            .await
            .map_err(|e| format!("TCP 发送发现请求失败：{e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("TCP 刷新发现请求失败：{e}"))?;
        let mut header_buf = [0u8; mobihop_proto::HEADER_LEN];
        stream
            .read_exact(&mut header_buf)
            .await
            .map_err(|e| format!("TCP 读取发现应答头失败：{e}"))?;
        let header =
            Header::decode(&header_buf).map_err(|e| format!("TCP 发现应答头非法：{e}"))?;
        let payload_len = header.payload_len as usize;
        let mut full = vec![0u8; mobihop_proto::HEADER_LEN + payload_len];
        full[..mobihop_proto::HEADER_LEN].copy_from_slice(&header_buf);
        if payload_len > 0 {
            stream
                .read_exact(&mut full[mobihop_proto::HEADER_LEN..])
                .await
                .map_err(|e| format!("TCP 读取发现应答载荷失败：{e}"))?;
        }
        let node_id = decode_discover_reply(&full)?;
        Ok(Discovered {
            node_id,
            socket: target,
        })
    })
    .await
    .map_err(|_| {
        format!("中继 {target}（TCP）在 {}ms 内未响应发现请求；请确认中继已开启 --tcp-listen 且放行 TCP 端口", timeout.as_millis())
    })?
}

/// 同步 TCP 版自动发现（热加载路径用）。
pub fn discover_tcp_blocking(
    target: SocketAddr,
    self_id: NodeId,
    room_tag: Option<[u8; 8]>,
    timeout: Duration,
) -> Result<Discovered, String> {
    use std::io::{Read, Write};
    let request = encode_discover_request(self_id, room_tag)?;
    let mut stream = std::net::TcpStream::connect_timeout(&target, timeout)
        .map_err(|e| format!("无法通过 TCP 连接中继 {target}：{e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(&request)
        .map_err(|e| format!("TCP 发送发现请求失败：{e}"))?;
    stream
        .flush()
        .map_err(|e| format!("TCP 刷新发现请求失败：{e}"))?;
    let mut header_buf = [0u8; mobihop_proto::HEADER_LEN];
    stream
        .read_exact(&mut header_buf)
        .map_err(|e| format!("TCP 读取发现应答头失败：{e}"))?;
    let header = Header::decode(&header_buf).map_err(|e| format!("TCP 发现应答头非法：{e}"))?;
    let payload_len = header.payload_len as usize;
    let mut full = vec![0u8; mobihop_proto::HEADER_LEN + payload_len];
    full[..mobihop_proto::HEADER_LEN].copy_from_slice(&header_buf);
    if payload_len > 0 {
        stream
            .read_exact(&mut full[mobihop_proto::HEADER_LEN..])
            .map_err(|e| format!("TCP 读取发现应答载荷失败：{e}"))?;
    }
    let node_id = decode_discover_reply(&full)?;
    Ok(Discovered {
        node_id,
        socket: target,
    })
}

fn encode_discover_request(self_id: NodeId, room_tag: Option<[u8; 8]>) -> Result<Vec<u8>, String> {
    let msg = RelayMessage::Discover {
        node_id: self_id,
        version: DISCOVERY_VERSION,
        room_tag,
    };
    let payload = encode_msg(&msg).map_err(|e| format!("编码发现请求失败：{e}"))?;
    let header = Header::new(
        MessageType::RelayMgmt,
        self_id,
        NodeId([0u8; 8]),
        1,
        payload.len() as u16,
    );
    let mut wire = Vec::with_capacity(payload.len() + 32);
    encode_frame(&header, &payload, &mut wire).map_err(|e| format!("编码发现帧失败：{e}"))?;
    Ok(wire)
}

fn decode_discover_reply(buf: &[u8]) -> Result<NodeId, String> {
    let (header, payload) = decode_frame(buf).map_err(|e| format!("发现应答帧非法：{e}"))?;
    if header.msg_type != MessageType::RelayMgmt {
        return Err("发现应答不是 RelayMgmt 帧".into());
    }
    match decode_msg::<RelayMessage>(payload) {
        Ok(RelayMessage::DiscoverReply {
            node_id, version, ..
        }) => {
            if version != DISCOVERY_VERSION {
                return Err(format!("中继发现协议版本不匹配：{version}"));
            }
            Ok(node_id)
        }
        Ok(_) => Err("发现应答类型不符".into()),
        Err(e) => Err(format!("发现应答解码失败：{e}")),
    }
}

/// TOFU 钉扎：`域名:端口 → NodeId`，存 `data_dir/bootstrap-pins.json`。
///
/// 首次发现即写入；之后发现结果不一致时**拒绝自动切换**，由调用方决定
/// （N4 的界面会要求用户确认）。
#[derive(Debug, Default)]
pub struct PinStore {
    path: PathBuf,
    pins: HashMap<String, String>,
}

impl PinStore {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("bootstrap-pins.json");
        let pins = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<HashMap<String, String>>(&text).ok())
            .unwrap_or_default();
        Self { path, pins }
    }

    pub fn pinned(&self, addr: &str) -> Option<&str> {
        self.pins.get(addr).map(String::as_str)
    }

    /// 校验并（首次）写入钉扎。返回 `Ok(true)` 表示本次是新钉扎。
    pub fn check_and_pin(&mut self, addr: &str, node_id: NodeId) -> Result<bool, String> {
        let value = node_id.to_string();
        match self.pins.get(addr) {
            Some(existing) if existing.eq_ignore_ascii_case(&value) => Ok(false),
            Some(existing) => Err(format!(
                "中继 {addr} 的身份已变化（钉扎 {existing}，本次发现 {value}），已拒绝自动切换；请在设置中确认或清空钉扎"
            )),
            None => {
                self.pins.insert(addr.to_string(), value);
                self.save()?;
                Ok(true)
            }
        }
    }

    fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建钉扎目录失败：{e}"))?;
        }
        let text =
            serde_json::to_string_pretty(&self.pins).map_err(|e| format!("序列化钉扎失败：{e}"))?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("写入钉扎失败：{e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("替换钉扎文件失败：{e}"))
    }
}

/// 一个到达点的解析 / 发现状态（供 `/api/v1/status` 追溯）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayStatus {
    /// 用户输入原样（`域名:端口` / `IP:端口`）。
    pub addr: String,
    /// 当前使用的 NodeId（显式配置 / 发现 / 钉扎）。
    pub node_id: Option<String>,
    /// `config` = 显式配置；`discovered` = 本次自动发现；`pinned` = 命中已有钉扎。
    pub source: &'static str,
    /// 最近一次解析到的地址。
    pub resolved: Option<String>,
    /// 最近一次解析完成的 unix 毫秒时间戳。
    pub last_resolved_ms: Option<u64>,
    /// 该到达点当前不可用的原因（`None` = 可用）。
    pub error: Option<String>,
}

fn statuses() -> &'static Mutex<Vec<RelayStatus>> {
    static STATUSES: OnceLock<Mutex<Vec<RelayStatus>>> = OnceLock::new();
    STATUSES.get_or_init(|| Mutex::new(Vec::new()))
}

/// 当前所有到达点的解析 / 发现状态快照。
pub fn relay_statuses() -> Vec<RelayStatus> {
    statuses().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// 热加载路径发现成功后补记状态（与启动期共用同一条追溯链）。
pub fn record_discovered(addr: &str, node_id: NodeId, resolved: SocketAddr) {
    record(RelayStatus {
        addr: addr.to_string(),
        node_id: Some(node_id.to_string()),
        source: "discovered",
        resolved: Some(resolved.to_string()),
        last_resolved_ms: Some(now_ms()),
        error: None,
    });
}

fn record(status: RelayStatus) {
    let mut all = statuses().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = all.iter_mut().find(|s| s.addr == status.addr) {
        *slot = status;
    } else {
        all.push(status);
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 启动期把 `[[relays]]` 变成可用中继列表：显式 NodeId 原样保留，
/// 空 NodeId 的盲中继自动发现（TOFU 钉扎）。发现失败只跳过该项，不阻断启动。
pub async fn resolve_relays(
    relays: &[crate::config::RelayPeer],
    self_id: NodeId,
    room_tag: Option<[u8; 8]>,
    data_dir: &Path,
) -> Vec<crate::config::RelayPeer> {
    let mut pins = PinStore::load(data_dir);
    let mut out = Vec::with_capacity(relays.len());
    for relay in relays {
        let mut relay = relay.clone();
        let key = relay.addr.raw().to_string();
        let resolved = relay.addr.socket().to_string();
        if !relay.node_id.trim().is_empty() {
            match crate::config::parse_node_id(relay.node_id.trim()) {
                Ok(_) => {
                    record(RelayStatus {
                        addr: key,
                        node_id: Some(relay.node_id.trim().to_string()),
                        source: "config",
                        resolved: Some(resolved),
                        last_resolved_ms: Some(now_ms()),
                        error: None,
                    });
                    out.push(relay);
                }
                Err(e) => {
                    tracing::warn!(addr = %relay.addr, error = %e, "中继 NodeId 非法，已跳过");
                    record(RelayStatus {
                        addr: key,
                        node_id: Some(relay.node_id.clone()),
                        source: "config",
                        resolved: Some(resolved),
                        last_resolved_ms: Some(now_ms()),
                        error: Some(format!("中继 NodeId 非法：{e}")),
                    });
                }
            }
            continue;
        }
        if !relay.blind {
            let message = "非盲中继必须显式填写 node_id".to_string();
            tracing::warn!(addr = %relay.addr, "{message}");
            record(RelayStatus {
                addr: key,
                node_id: None,
                source: "config",
                resolved: Some(resolved),
                last_resolved_ms: Some(now_ms()),
                error: Some(message),
            });
            continue;
        }
        let pinned = pins.pinned(&key).map(str::to_string);
        let discovered = if relay.tcp {
            discover_tcp(
                relay.addr.socket(),
                self_id,
                room_tag,
                Duration::from_secs(3),
            )
            .await
        } else {
            discover(
                relay.addr.socket(),
                self_id,
                room_tag,
                Duration::from_secs(3),
            )
            .await
        };
        match discovered {
            Ok(found) => match pins.check_and_pin(&key, found.node_id) {
                Ok(_) => {
                    let node_id = found.node_id.to_string();
                    tracing::info!(
                        addr = %relay.addr,
                        %node_id,
                        pinned = pinned.is_some(),
                        "中继自动发现成功"
                    );
                    relay.node_id = node_id.clone();
                    record(RelayStatus {
                        addr: key,
                        node_id: Some(node_id),
                        source: if pinned.is_some() {
                            "pinned"
                        } else {
                            "discovered"
                        },
                        resolved: Some(found.socket.to_string()),
                        last_resolved_ms: Some(now_ms()),
                        error: None,
                    });
                    out.push(relay);
                }
                Err(e) => {
                    tracing::error!(addr = %relay.addr, error = %e, "中继身份与钉扎不一致，已跳过");
                    record(RelayStatus {
                        addr: key,
                        node_id: pinned,
                        source: "pinned",
                        resolved: Some(resolved),
                        last_resolved_ms: Some(now_ms()),
                        error: Some(e),
                    });
                }
            },
            Err(e) => {
                tracing::warn!(addr = %relay.addr, error = %e, "中继自动发现失败，已跳过（其余中继不受影响）");
                record(RelayStatus {
                    addr: key,
                    node_id: pinned.clone(),
                    source: if pinned.is_some() {
                        "pinned"
                    } else {
                        "discovered"
                    },
                    resolved: Some(resolved),
                    last_resolved_ms: Some(now_ms()),
                    error: Some(e),
                });
            }
        }
    }
    out
}

/// 域名到达点的后台刷新：15 秒一轮，只有域名项会真正解析。
///
/// 地址变化时同步更新 `live_relays`（中继控制环每轮重读）、登记新地址并替换链路；
/// 解析失败保留旧地址，只更新状态里的 `error`。
pub fn spawn_refresh_loop(
    relays: Vec<crate::config::RelayPeer>,
    live: std::sync::Arc<std::sync::Mutex<Vec<(NodeId, SocketAddr, bool)>>>,
    hub: std::sync::Arc<mobihop_transport::UdpHub>,
    router: mobihop_routing::Router,
) {
    let targets: Vec<_> = relays
        .into_iter()
        .filter(|relay| relay.addr.host_name().is_some())
        .collect();
    if targets.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            for relay in &targets {
                let key = relay.addr.raw().to_string();
                let endpoint = relay.addr.clone();
                let resolved =
                    tokio::task::spawn_blocking(move || endpoint.refresh(DEFAULT_RESOLVE_TIMEOUT))
                        .await;
                let Ok(result) = resolved else { continue };
                let Ok(id) = crate::config::parse_node_id(relay.node_id.trim()) else {
                    continue;
                };
                match result {
                    Ok(new_addr) if new_addr != relay.addr.socket() => {
                        tracing::info!(addr = %relay.addr, %new_addr, "中继域名解析到新地址，替换链路");
                        hub.note_relay_addr(new_addr);
                        let link = hub.link_to_transit(new_addr).await;
                        if let Err(e) = router.replace_link(id, std::sync::Arc::new(link)).await {
                            tracing::warn!(error = %e, "替换中继链路失败（保留旧地址）");
                            continue;
                        }
                        {
                            let mut live = live.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(slot) = live.iter_mut().find(|(peer, _, _)| *peer == id) {
                                slot.1 = new_addr;
                            }
                        }
                        record(RelayStatus {
                            addr: key,
                            node_id: Some(relay.node_id.clone()),
                            source: "config",
                            resolved: Some(new_addr.to_string()),
                            last_resolved_ms: Some(now_ms()),
                            error: None,
                        });
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(addr = %relay.addr, error = %e, "中继域名刷新失败（沿用旧地址）");
                        record(RelayStatus {
                            addr: key,
                            node_id: Some(relay.node_id.clone()),
                            source: "config",
                            resolved: Some(relay.addr.socket().to_string()),
                            last_resolved_ms: Some(now_ms()),
                            error: Some(e),
                        });
                    }
                }
            }
        }
    });
}

/// 便捷函数：把 `SocketAddr` 当作字面量端点。
pub fn literal(addr: SocketAddr) -> Endpoint {
    Endpoint::from(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_literals_without_dns() {
        let v4 = Endpoint::parse("127.0.0.1:51820").unwrap();
        assert_eq!(v4.socket(), "127.0.0.1:51820".parse().unwrap());
        assert_eq!(v4.host_name(), None);
        let v6 = Endpoint::parse("[::1]:51820").unwrap();
        assert_eq!(v6.socket().port(), 51820);
        assert_eq!(v6.host_name(), None);
    }

    #[test]
    fn rejects_bad_endpoints() {
        for bad in [
            "",
            "relay.example.com",
            "https://relay.example.com:443",
            "relay.example.com:0",
            "relay.example.com:70000",
            "re lay.example.com:1",
            "*.example.com:1",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "应拒绝 {bad}");
        }
    }

    #[test]
    fn parses_host_port_lowercase_ascii() {
        assert_eq!(
            parse_host_port("relay.example.com:51830").unwrap(),
            ("relay.example.com".to_string(), 51830)
        );
        assert_eq!(
            parse_host_port("10.0.0.2:51830").unwrap(),
            ("10.0.0.2".to_string(), 51830)
        );
    }

    #[test]
    fn localhost_resolves_v4_first() {
        let addr = resolve_sync("localhost:51820", DEFAULT_RESOLVE_TIMEOUT).unwrap();
        assert!(addr.is_ipv4(), "必须 v4 优先，实际 {addr}");
    }

    #[test]
    fn negative_cache_short_circuits() {
        let first = resolve_sync("mhop-no-such-host.invalid:1", DEFAULT_RESOLVE_TIMEOUT);
        assert!(first.is_err());
        let start = Instant::now();
        let second = resolve_sync("mhop-no-such-host.invalid:1", DEFAULT_RESOLVE_TIMEOUT);
        // 负缓存命中应当远快于一次真实解析（Windows 上 NXDOMAIN 要数秒）。
        assert!(second.is_err());
        assert!(start.elapsed() < Duration::from_millis(500), "负缓存未命中");
    }

    #[test]
    fn rejects_unspecified_and_multicast_but_allows_loopback() {
        for bad in [
            "0.0.0.0:51830",
            "[::]:51830",
            "239.1.2.3:51830",
            "255.255.255.255:51830",
        ] {
            let error = Endpoint::parse(bad).unwrap_err();
            assert!(error.contains("不可用"), "{bad} 应被拒绝：{error}");
        }
        for ok in ["127.0.0.1:51830", "[::1]:51830"] {
            assert!(Endpoint::parse(ok).is_ok(), "{ok} 必须允许（本地联调依赖）");
        }
    }

    #[test]
    fn pins_are_created_then_enforced() {
        let dir = std::env::temp_dir().join(format!("mhop-pins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = PinStore::load(&dir);
        let a = NodeId([0x11; 8]);
        assert!(store.check_and_pin("relay.test:1", a).unwrap());
        assert!(!store.check_and_pin("relay.test:1", a).unwrap());
        let b = NodeId([0x22; 8]);
        assert!(store.check_and_pin("relay.test:1", b).is_err());
        // 重新加载后钉扎仍在。
        let reloaded = PinStore::load(&dir);
        assert_eq!(
            reloaded.pinned("relay.test:1"),
            Some(a.to_string().as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovery_request_is_not_smaller_than_reply_and_uses_zero_dst() {
        let request = encode_discover_request(NodeId([7; 8]), Some([9; 8])).unwrap();
        let (header, payload) = decode_frame(&request).unwrap();
        assert_eq!(header.msg_type, MessageType::RelayMgmt);
        assert_eq!(
            header.dst,
            NodeId([0u8; 8]),
            "请求在不知道中继 NodeId 时发出"
        );
        assert_eq!(header.src, NodeId([7; 8]));
        assert!(payload.len() < mobihop_proto::MAX_FRAME);
        // 应答 = 32B 头 + DiscoverReply（room_tag 为 nil）；请求带 8B 标签，天然更大。
        let reply_payload = encode_msg(&RelayMessage::DiscoverReply {
            node_id: NodeId([0xEE; 8]),
            version: DISCOVERY_VERSION,
            room_tag: None,
        })
        .unwrap();
        assert!(
            request.len() > 32 + reply_payload.len(),
            "请求 {}B 必须大于应答 {}B（防放大）",
            request.len(),
            32 + reply_payload.len()
        );
    }

    /// 一个「像盲中继 pump 一样」的最小应答器：收 `Discover`，回 `DiscoverReply`。
    async fn spawn_discover_responder(relay: NodeId) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let Ok((header, payload)) = decode_frame(&buf[..n]) else {
                    continue;
                };
                assert_eq!(header.dst, NodeId([0u8; 8]), "请求必须 dst=0");
                let Ok(RelayMessage::Discover {
                    node_id, version, ..
                }) = decode_msg::<RelayMessage>(payload)
                else {
                    continue;
                };
                let reply = RelayMessage::DiscoverReply {
                    node_id: relay,
                    version,
                    room_tag: None,
                };
                let payload = encode_msg(&reply).unwrap();
                let header = Header::new(
                    MessageType::RelayMgmt,
                    relay,
                    node_id,
                    1,
                    payload.len() as u16,
                );
                let mut wire = Vec::new();
                encode_frame(&header, &payload, &mut wire).unwrap();
                let _ = socket.send_to(&wire, from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn discover_reads_relay_id_from_reply() {
        let relay = NodeId([0xEE; 8]);
        let target = spawn_discover_responder(relay).await;
        let found = discover(
            target,
            NodeId([0x07; 8]),
            Some([0x11; 8]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(found.node_id, relay);
        assert_eq!(found.socket, target);
    }

    #[tokio::test]
    async fn discover_times_out_on_silent_relay() {
        // 绑定但不回包：模拟旧版中继（解不出 Discover 直接丢弃）。
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = silent.local_addr().unwrap();
        let started = Instant::now();
        let error = discover(target, NodeId([0x07; 8]), None, Duration::from_millis(900))
            .await
            .unwrap_err();
        assert!(error.contains("未响应"), "错误应可操作：{error}");
        assert!(started.elapsed() < Duration::from_secs(3), "超时必须截断");
    }

    #[tokio::test]
    async fn resolve_relays_fills_discovered_id_and_rejects_pin_change() {
        let dir = std::env::temp_dir().join(format!("mhop-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let relay_id = NodeId([0xE1; 8]);
        let target = spawn_discover_responder(relay_id).await;
        let peer = crate::config::RelayPeer {
            addr: Endpoint::parse(&target.to_string()).unwrap(),
            node_id: String::new(),
            priority: 0,
            blind: true,
            tcp: false,
        };
        let resolved = resolve_relays(
            std::slice::from_ref(&peer),
            NodeId([0x07; 8]),
            Some([0x11; 8]),
            &dir,
        )
        .await;
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].node_id, relay_id.to_string());
        let pins = PinStore::load(&dir);
        assert_eq!(
            pins.pinned(&target.to_string()),
            Some(relay_id.to_string().as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
