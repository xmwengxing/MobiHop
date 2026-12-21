//! 远程开机（Wake-on-LAN）节点侧实现。
//!
//! 组成：
//! - sidecar 存储 `<data_dir>/wol.json`（原子写、0600 / Windows ACL 收紧、损坏时失败关闭）；
//! - 本机网卡枚举与 WoL 能力探测（Windows 走 PowerShell / powercfg / 注册表只读命令）；
//! - 魔术包构造与发送（UDP 9/7，三轮，共 6 个逻辑魔术包）；
//! - 目标 / 辅助设备 / 控制器三方的登记、授权、限流与审计；
//! - 控制 API 后端 [`WolControl`] 与 0x07 辅助设备服务 [`LocalWol::handle_wol_rpc`]；
//! - 控制器侧经加密 0x07 通道调用辅助设备（[`WolControllerClient`]）。
//!
//! 安全边界：
//! - 辅助设备只按 `targetNodeId` 查表取 MAC，**不接受远程请求里的任意 MAC**；
//! - 辅助设备只保存 `BLAKE3(grantSecret)`，不保存明文 secret；
//! - `wol/*` 走独立授权域，不复用 `agent_allowed_callers`（见 `mobihop-agent::remote`）；
//! - 日志 / 事件 / API 响应不包含 secret / hash，MAC 一律脱敏为 `AA:BB:**:**:EE:FF`。

// Linux/macOS 接口枚举在 Windows 上不参与运行，但保留编译以便跨平台解析器单测。
#[cfg_attr(windows, allow(dead_code))]
mod platform_unix;
#[cfg(windows)]
mod platform_windows;

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use ipnet::Ipv4Net;
use mhop_rpc::events::{EventKind, Severity};
use mhop_rpc::server::NodeView;
use mhop_rpc::wol::{
    rpc_codes, WolAttempt, WolAttemptsResponse, WolCheck, WolControl, WolError, WolGrantResponse,
    WolGuideCommands, WolHelperConfigRequest, WolHelperRegistrationView, WolHelperState,
    WolImportTargetRequest, WolInterface, WolOverall, WolOverview, WolProbeRequest, WolProbeResult,
    WolProbeSummary, WolTargetEnableRequest, WolTargetState, WolTargetView, WolTestSendRequest,
    WolTestSendResponse, WolWakeRequest, WolWakeResponse, WAKE_LINK_MAX_LEN, WAKE_LINK_PREFIX,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use mobihop_proto::header::NodeId;

/// sidecar 文件名（位于 `<data_dir>`）。
pub const WOL_STORE_FILE: &str = "wol.json";
/// 同一目标两次唤醒的最小间隔（毫秒）。
pub const TARGET_RATE_WINDOW_MS: u64 = 10_000;
/// 同一调用方一分钟内允许的唤醒次数。
pub const CALLER_RATE_LIMIT: usize = 10;
/// 同一调用方的速率窗口（毫秒）。
pub const CALLER_RATE_WINDOW_MS: u64 = 60_000;
/// 保留的最近尝试条数。
pub const MAX_ATTEMPTS: usize = 50;
/// 默认等待目标上线时长（秒）。
pub const DEFAULT_WAKE_TIMEOUT_SECS: u64 = 180;
/// 默认轮询间隔（毫秒）。
pub const DEFAULT_WAKE_POLL_MS: u64 = 2_000;
/// 默认三轮之间的间隔（毫秒）。
pub const DEFAULT_ROUND_DELAY_MS: u64 = 200;

// ---------------------------------------------------------------------------
// 纯函数：MAC / 魔术包 / 广播 / 开机信息链接
// ---------------------------------------------------------------------------

/// 解析并规范化 MAC 地址：接受 `AA:BB:CC:DD:EE:FF`、`aa-bb-...` 与 12 位无分隔十六进制。
///
/// 拒绝组播地址（首字节最低位为 1）、全零、广播地址与非法长度。
pub fn normalize_mac(raw: &str) -> Result<String, String> {
    let compact: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-' && *c != ' ')
        .collect();
    if compact.len() != 12 || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("MAC 地址格式非法：{raw}（应为 6 组十六进制字节）"));
    }
    let mut bytes = [0u8; 6];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("MAC 地址格式非法：{raw}"))?;
    }
    if bytes == [0u8; 6] {
        return Err("MAC 地址不能全为零".into());
    }
    if bytes == [0xFFu8; 6] {
        return Err("MAC 地址不能是广播地址".into());
    }
    if bytes[0] & 0x01 != 0 {
        return Err("MAC 地址不能是组播地址（首字节最低位必须为 0）".into());
    }
    Ok(bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

/// 脱敏显示 MAC：`AA:BB:**:**:EE:FF`。
pub fn mask_mac(mac: &str) -> String {
    match normalize_mac(mac) {
        Ok(canon) => {
            let parts: Vec<&str> = canon.split(':').collect();
            if parts.len() == 6 {
                format!("{}:{}:**:**:{}:{}", parts[0], parts[1], parts[4], parts[5])
            } else {
                "**".into()
            }
        }
        Err(_) => "**".into(),
    }
}

/// 构造 WoL 魔术包：6 字节 `0xFF` + 16 次 6 字节 MAC，共 102 字节。
pub fn build_magic_packet(mac: &str) -> Result<[u8; 102], String> {
    let canon = normalize_mac(mac)?;
    let bytes: Vec<u8> = canon
        .split(':')
        .map(|p| u8::from_str_radix(p, 16).map_err(|_| "MAC 地址格式非法".to_string()))
        .collect::<Result<_, _>>()?;
    if bytes.len() != 6 {
        return Err("MAC 地址格式非法".into());
    }
    let mut packet = [0u8; 102];
    packet[..6].fill(0xFF);
    for i in 0..16 {
        let start = 6 + i * 6;
        packet[start..start + 6].copy_from_slice(&bytes);
    }
    Ok(packet)
}

/// 计算子网定向广播地址；`/31`、`/32` 没有传统广播地址，回退 `255.255.255.255`。
pub fn subnet_broadcast(ip: Ipv4Addr, prefix: u8) -> Result<Ipv4Addr, String> {
    if prefix > 32 {
        return Err(format!("前缀长度非法：/{prefix}（应在 0–32）"));
    }
    if prefix >= 31 {
        return Ok(Ipv4Addr::BROADCAST);
    }
    let net = Ipv4Net::new(ip, prefix).map_err(|e| format!("子网计算失败：{e}"))?;
    Ok(net.broadcast())
}

/// 开机信息链接载荷（`mobihop://wake/v1/<base64url(JSON)>`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WakeLinkPayload {
    pub v: u32,
    pub target_node_id: String,
    pub target_alias: String,
    pub mac: String,
    pub helper_node_id: String,
    pub grant_id: String,
    pub grant_secret: String,
}

fn is_hex_node_id(s: &str) -> bool {
    s.len() == 16 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn parse_node_id_hex(s: &str) -> Option<NodeId> {
    if !is_hex_node_id(s) {
        return None;
    }
    let mut bytes = [0u8; 8];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(NodeId(bytes))
}

/// 编码开机信息链接。
pub fn encode_wake_link(payload: &WakeLinkPayload) -> Result<String, String> {
    let body = serde_json::to_vec(payload).map_err(|e| format!("开机信息编码失败：{e}"))?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body);
    let link = format!("{WAKE_LINK_PREFIX}{encoded}");
    if link.len() > WAKE_LINK_MAX_LEN {
        return Err("开机信息链接超过长度上限".into());
    }
    Ok(link)
}

/// 严格解析开机信息链接（长度、字符集、字段、版本、MAC、secret 长度全部校验）。
pub fn decode_wake_link(link: &str) -> Result<WakeLinkPayload, String> {
    let link = link.trim();
    if link.len() > WAKE_LINK_MAX_LEN {
        return Err("开机信息链接过长（上限 4 KB）".into());
    }
    let body = link
        .strip_prefix(WAKE_LINK_PREFIX)
        .ok_or_else(|| "不是 MobiHop 开机信息链接（应以 mobihop://wake/v1/ 开头）".to_string())?;
    if body.is_empty() {
        return Err("开机信息链接为空".into());
    }
    if !body
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("开机信息链接包含非法字符".into());
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| "开机信息链接编码无效".to_string())?;
    let payload: WakeLinkPayload =
        serde_json::from_slice(&bytes).map_err(|_| "开机信息内容无法解析".to_string())?;
    if payload.v != 1 {
        return Err(format!("不支持的开机信息版本：{}", payload.v));
    }
    if !is_hex_node_id(&payload.target_node_id) {
        return Err("开机信息中的目标节点 ID 非法".into());
    }
    if !is_hex_node_id(&payload.helper_node_id) {
        return Err("开机信息中的辅助设备节点 ID 非法".into());
    }
    if payload.target_node_id == payload.helper_node_id {
        return Err("开机信息中的目标与辅助设备不能是同一节点".into());
    }
    let canonical = normalize_mac(&payload.mac)?;
    if canonical != payload.mac {
        return Err("开机信息中的 MAC 地址不是规范格式".into());
    }
    if payload.target_alias.chars().count() > 128 {
        return Err("开机信息中的设备名过长".into());
    }
    if payload.grant_id.is_empty()
        || payload.grant_id.len() > 128
        || !payload
            .grant_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("开机信息中的凭据 ID 非法".into());
    }
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.grant_secret.as_str())
        .map_err(|_| "开机信息中的凭据无效".to_string())?;
    if secret.len() != 32 {
        return Err("开机信息中的凭据长度非法".into());
    }
    Ok(payload)
}

fn grant_hash(secret_b64: &str) -> Result<String, String> {
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(secret_b64)
        .map_err(|_| "凭据编码无效".to_string())?;
    if secret.len() != 32 {
        return Err("凭据长度非法".into());
    }
    Ok(blake3::hash(&secret).to_hex().to_string())
}

fn random_b64(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn random_grant_id() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let hex = buf.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!("wake-grant-{hex}")
}

// ---------------------------------------------------------------------------
// 平台抽象
// ---------------------------------------------------------------------------

/// 本机枚举出的网络接口（平台无关）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalInterface {
    pub id: String,
    pub name: String,
    pub mac: String,
    pub ipv4: Option<Ipv4Addr>,
    pub prefix: u8,
    pub up: bool,
    pub wired: bool,
    pub gateway: bool,
}

impl LocalInterface {
    fn broadcast(&self) -> Ipv4Addr {
        self.ipv4
            .and_then(|ip| subnet_broadcast(ip, self.prefix).ok())
            .unwrap_or(Ipv4Addr::BROADCAST)
    }
}

/// 平台探测结果（纯数据）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawProbe {
    pub magic_packet: WolCheck,
    pub wake_armed: WolCheck,
    pub fast_startup_disabled: WolCheck,
    pub overall: WolOverall,
    pub sleep_states: Vec<String>,
    pub notes: Vec<String>,
}

/// 平台能力（枚举 + 探测）。
pub trait WolPlatform: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn can_probe(&self) -> bool;
    fn interfaces(&self) -> Result<Vec<LocalInterface>, String>;
    fn probe(&self, interface: &LocalInterface) -> RawProbe;
}

/// 默认平台实现。
pub fn default_platform() -> Arc<dyn WolPlatform> {
    #[cfg(windows)]
    {
        Arc::new(platform_windows::WindowsPlatform)
    }
    #[cfg(not(windows))]
    {
        Arc::new(platform_unix::UnixPlatform)
    }
}

/// 魔术包发送接口（单测可注入替身）。
pub trait PacketSender: Send + Sync {
    fn send(
        &self,
        bind_ip: Ipv4Addr,
        dest: Ipv4Addr,
        port: u16,
        payload: &[u8],
    ) -> std::io::Result<()>;
}

/// 默认 UDP 广播发送器：`bind((helper_ip, 0))` + `set_broadcast(true)`。
pub struct UdpPacketSender;

impl PacketSender for UdpPacketSender {
    fn send(
        &self,
        bind_ip: Ipv4Addr,
        dest: Ipv4Addr,
        port: u16,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let socket = std::net::UdpSocket::bind((bind_ip, 0))?;
        socket.set_broadcast(true)?;
        socket.send_to(payload, (dest, port))?;
        Ok(())
    }
}

/// 发送三轮魔术包（每轮 UDP 9 / 7 各一个逻辑包，共 6 个）：每轮先发子网广播；
/// 仅当 `allow_global` 为 true 且子网广播不是 `255.255.255.255` 时，追加一次全局广播
/// （全局广播失败不覆盖子网广播的成功结果）。返回逻辑包数（6）。
pub fn send_magic_packets(
    sender: &dyn PacketSender,
    bind_ip: Ipv4Addr,
    subnet_broadcast_addr: Ipv4Addr,
    mac: &str,
    allow_global: bool,
    round_delay: Duration,
) -> Result<u32, String> {
    let packet = build_magic_packet(mac)?;
    let mut logical = 0u32;
    for round in 0..3 {
        for port in [9u16, 7u16] {
            sender
                .send(bind_ip, subnet_broadcast_addr, port, &packet)
                .map_err(|e| format!("发送魔术包到 {subnet_broadcast_addr}:{port} 失败：{e}"))?;
            if allow_global && subnet_broadcast_addr != Ipv4Addr::BROADCAST {
                // 全局广播是可选补充；失败不覆盖子网广播的成功结果。
                let _ = sender.send(bind_ip, Ipv4Addr::BROADCAST, port, &packet);
            }
            logical += 1;
        }
        if round < 2 && !round_delay.is_zero() {
            std::thread::sleep(round_delay);
        }
    }
    Ok(logical)
}

// ---------------------------------------------------------------------------
// Sidecar 存储
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct TargetConfig {
    enabled: bool,
    interface_id: String,
    interface_name: String,
    mac: String,
    ipv4: String,
    prefix: u8,
    broadcast: String,
    helper_node_id: String,
    grant_id: String,
    grant_secret: String,
    alias: String,
    verified_at_ms: Option<u64>,
    created_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct HelperRegistration {
    target_node_id: String,
    alias: String,
    mac: String,
    target_ipv4: String,
    target_prefix: u8,
    grant_id: String,
    grant_hash: String,
    enabled: bool,
    allowed_controllers: Vec<String>,
    created_at_ms: u64,
    last_wake_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct HelperConfig {
    enabled: bool,
    interface_name: Option<String>,
    allow_global_broadcast: bool,
    registrations: Vec<HelperRegistration>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct ControllerTarget {
    target_node_id: String,
    alias: String,
    mac: String,
    helper_node_id: String,
    grant_id: String,
    grant_secret: String,
    created_at_ms: u64,
    verified_at_ms: Option<u64>,
    last_attempt: Option<WolAttempt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct WolStore {
    version: u32,
    target: Option<TargetConfig>,
    helper: HelperConfig,
    targets: Vec<ControllerTarget>,
    attempts: Vec<WolAttempt>,
}

impl Default for WolStore {
    fn default() -> Self {
        Self {
            version: 1,
            target: None,
            helper: HelperConfig::default(),
            targets: Vec::new(),
            attempts: Vec::new(),
        }
    }
}

struct Inner {
    store: WolStore,
    corrupt: bool,
    probes: HashMap<String, RawProbe>,
    rate_target: HashMap<String, u64>,
    rate_caller: HashMap<String, VecDeque<u64>>,
}

fn load_store(path: &Path) -> (WolStore, bool) {
    match std::fs::read(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (WolStore::default(), false),
        Err(e) => {
            tracing::warn!(error = %e, "读取 WoL 授权存储失败，按失败关闭处理");
            (WolStore::default(), true)
        }
        Ok(bytes) => match serde_json::from_slice::<WolStore>(&bytes) {
            Ok(mut store) => {
                if store.version == 0 {
                    store.version = 1;
                }
                (store, false)
            }
            Err(e) => {
                // 损坏文件改名备份，内存回退空存储，但标记 corrupt 以失败关闭（不放行 / 不发送）。
                let backup = path.with_extension("json.corrupt");
                let _ = std::fs::rename(path, &backup);
                tracing::warn!(error = %e, backup = %backup.display(), "WoL 授权存储损坏，已停止放行");
                (WolStore::default(), true)
            }
        },
    }
}

fn save_store(path: &Path, store: &WolStore) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(store).map_err(|e| format!("序列化 WoL 存储失败：{e}"))?;
    // 共享原子写：唯一临时名 + sync + 目录 fsync / Windows 原子替换（Unix 0600）。
    crate::config_store::atomic_write(path, &bytes)
        .map_err(|e| format!("写入 WoL 存储失败：{e}"))?;
    #[cfg(windows)]
    {
        // 收紧为当前用户 / SYSTEM（失败降级为告警，不阻断保存）。
        let _ = crate::keystore::restrict_secret_acl(path);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 控制器侧调用接口
// ---------------------------------------------------------------------------

/// 跨设备 0x07 调用错误（保留错误码，便于区分旧版本 / 未授权 / 限流）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WolRpcError {
    pub code: i64,
    pub message: String,
}

impl WolRpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(rpc_codes::STORE_CORRUPT, message)
    }
}

/// 控制器侧调用辅助设备的接口（由节点用 `DataPlaneTransport` 实现）。
#[async_trait]
pub trait WolControllerClient: Send + Sync {
    async fn wol_call(
        &self,
        helper_node_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, WolRpcError>;
}

// ---------------------------------------------------------------------------
// LocalWol：节点侧服务
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 节点侧远程开机服务（同时实现本机控制 API 后端与 0x07 辅助设备服务）。
pub struct LocalWol {
    node_id: String,
    alias: String,
    store_path: PathBuf,
    inner: Arc<Mutex<Inner>>,
    event_log: Option<Arc<mhop_rpc::EventLog>>,
    peers: Arc<OnceLock<Arc<dyn NodeView>>>,
    controller: Arc<OnceLock<Arc<dyn WolControllerClient>>>,
    platform: Arc<dyn WolPlatform>,
    sender: Arc<dyn PacketSender>,
    wake_timeout_ms: AtomicU64,
    wake_poll_ms: AtomicU64,
    round_delay_ms: AtomicU64,
}

impl LocalWol {
    /// 生产构造：默认平台 + UDP 发送器 + 180s / 2s / 200ms 计时。
    pub fn new(
        node_id: impl Into<String>,
        alias: impl Into<String>,
        data_dir: impl AsRef<Path>,
        event_log: Option<Arc<mhop_rpc::EventLog>>,
    ) -> Arc<Self> {
        Self::with_platform(
            node_id,
            alias,
            data_dir,
            event_log,
            default_platform(),
            Arc::new(UdpPacketSender),
        )
    }

    /// 可注入平台与发送器的构造（测试用）。
    pub fn with_platform(
        node_id: impl Into<String>,
        alias: impl Into<String>,
        data_dir: impl AsRef<Path>,
        event_log: Option<Arc<mhop_rpc::EventLog>>,
        platform: Arc<dyn WolPlatform>,
        sender: Arc<dyn PacketSender>,
    ) -> Arc<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let store_path = data_dir.join(WOL_STORE_FILE);
        let (store, corrupt) = load_store(&store_path);
        if corrupt {
            tracing::warn!(path = %store_path.display(), "WoL 授权存储不可用，已按失败关闭处理");
        }
        Arc::new(Self {
            node_id: node_id.into(),
            alias: alias.into(),
            store_path,
            inner: Arc::new(Mutex::new(Inner {
                store,
                corrupt,
                probes: HashMap::new(),
                rate_target: HashMap::new(),
                rate_caller: HashMap::new(),
            })),
            event_log,
            peers: Arc::new(OnceLock::new()),
            controller: Arc::new(OnceLock::new()),
            platform,
            sender,
            wake_timeout_ms: AtomicU64::new(DEFAULT_WAKE_TIMEOUT_SECS * 1000),
            wake_poll_ms: AtomicU64::new(DEFAULT_WAKE_POLL_MS),
            round_delay_ms: AtomicU64::new(DEFAULT_ROUND_DELAY_MS),
        })
    }

    /// 注入在线状态 / 别名目录（节点启动后调用一次）。
    pub fn set_peer_directory(&self, view: Arc<dyn NodeView>) {
        let _ = self.peers.set(view);
    }

    /// 注入控制器侧 0x07 调用通道（`remote-client` 装配后调用一次）。
    pub fn set_controller(&self, client: Arc<dyn WolControllerClient>) {
        let _ = self.controller.set(client);
    }

    /// 调整唤醒等待时长与轮询间隔（测试用）。
    pub fn set_wake_timing(&self, timeout: Duration, poll: Duration) {
        self.wake_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
        self.wake_poll_ms
            .store(poll.as_millis().max(1) as u64, Ordering::Relaxed);
    }

    /// 调整三轮魔术包之间的间隔（测试用）。
    pub fn set_round_delay(&self, delay: Duration) {
        self.round_delay_ms
            .store(delay.as_millis() as u64, Ordering::Relaxed);
    }

    fn round_delay(&self) -> Duration {
        Duration::from_millis(self.round_delay_ms.load(Ordering::Relaxed))
    }

    fn emit(&self, severity: Severity, message: impl Into<String>, detail: Option<Value>) {
        if let Some(log) = &self.event_log {
            log.push(
                EventKind::Wake,
                severity,
                None,
                message,
                detail.map(|v| v.to_string()),
            );
        }
    }

    async fn peer_online(&self, node_id: &str) -> bool {
        let Some(view) = self.peers.get() else {
            return false;
        };
        let Some(id) = parse_node_id_hex(node_id) else {
            return false;
        };
        view.is_peer_online(id).await
    }

    async fn peer_alias(&self, node_id: &str) -> Option<String> {
        let view = self.peers.get()?;
        let id = parse_node_id_hex(node_id)?;
        view.descriptors()
            .await
            .into_iter()
            .find(|d| d.node_id == id)
            .and_then(|d| d.alias)
    }

    fn has_peer_directory(&self) -> bool {
        self.peers.get().is_some()
    }

    fn interfaces(&self) -> Result<Vec<LocalInterface>, WolError> {
        self.platform
            .interfaces()
            .map_err(|e| WolError::Internal(format!("枚举本机网卡失败：{e}")))
    }

    fn find_interface(&self, id: &str) -> Result<LocalInterface, WolError> {
        self.interfaces()?
            .into_iter()
            .find(|i| i.id == id)
            .ok_or_else(|| WolError::NotFound(format!("未找到网卡：{id}")))
    }

    fn mutate<T>(
        &self,
        f: impl FnOnce(&mut WolStore) -> Result<T, WolError>,
    ) -> Result<T, WolError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = inner.store.clone();
        let out = f(&mut next)?;
        save_store(&self.store_path, &next).map_err(WolError::Internal)?;
        next.version = 1;
        inner.store = next;
        inner.corrupt = false;
        Ok(out)
    }

    fn mutate_rpc<T>(
        &self,
        f: impl FnOnce(&mut WolStore) -> Result<T, (i64, String)>,
    ) -> Result<T, (i64, String)> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = inner.store.clone();
        let out = f(&mut next)?;
        save_store(&self.store_path, &next).map_err(|e| (rpc_codes::INTERNAL_ERROR, e))?;
        next.version = 1;
        inner.store = next;
        inner.corrupt = false;
        Ok(out)
    }

    fn snapshot_store(&self) -> (WolStore, bool, HashMap<String, RawProbe>) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (inner.store.clone(), inner.corrupt, inner.probes.clone())
    }

    fn map_rpc_error(err: WolRpcError) -> WolError {
        match err.code {
            rpc_codes::METHOD_NOT_FOUND => WolError::BadGateway(
                "辅助设备版本过旧，不支持远程开机（wol/*），请升级辅助设备".into(),
            ),
            rpc_codes::PERMISSION_DENIED => {
                WolError::Forbidden(format!("辅助设备拒绝：{}", err.message))
            }
            rpc_codes::RATE_LIMITED => WolError::RateLimited(format!(
                "唤醒过于频繁：{}",
                if err.message.is_empty() {
                    "同一目标 10 秒内只能唤醒一次"
                } else {
                    err.message.as_str()
                }
            )),
            rpc_codes::HELPER_DISABLED => WolError::Conflict("辅助设备未允许发送唤醒包".into()),
            rpc_codes::SUBNET_REQUIRED => {
                WolError::Conflict("辅助设备没有与目标同网段的接口（需要同一广播域）".into())
            }
            rpc_codes::UNKNOWN_TARGET => {
                WolError::NotFound("辅助设备上没有该目标的登记（可能已被撤销）".into())
            }
            rpc_codes::STORE_CORRUPT => {
                WolError::BadGateway("辅助设备的 WoL 授权存储不可用，已停止放行".into())
            }
            rpc_codes::INVALID_PARAMS => WolError::BadRequest(err.message),
            _ => WolError::BadGateway(format!("辅助设备拒绝：{}", err.message)),
        }
    }

    fn controller(&self) -> Result<Arc<dyn WolControllerClient>, WolError> {
        self.controller.get().cloned().ok_or_else(|| {
            WolError::BadGateway(
                "本机未接入跨设备 0x07 调用通道（remote-client 未启用或节点尚未就绪）".into(),
            )
        })
    }

    async fn call_helper(
        &self,
        helper_node_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, WolError> {
        let client = self.controller()?;
        client
            .wol_call(helper_node_id, method, params)
            .await
            .map_err(Self::map_rpc_error)
    }

    fn guide_commands(interface_name: &str) -> WolGuideCommands {
        let escaped = interface_name.replace('\'', "''");
        let inspect = format!(
            "# 1. 查看物理网卡\nGet-NetAdapter -Physical | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MacAddress\n\n# 2. 查看网卡电源管理\nGet-NetAdapterPowerManagement -Name '{escaped}' | Format-List *\n\n# 3. 查看唤醒相关高级属性\nGet-NetAdapterAdvancedProperty -Name '{escaped}' | Where-Object {{ $_.DisplayName -match 'Wake|唤醒|Magic|PME|Shutdown' -or $_.RegistryKeyword -match 'Wake|PME|Magic' }} | Select-Object DisplayName, DisplayValue, RegistryKeyword\n\n# 4. 查看哪些设备被允许唤醒\npowercfg /devicequery wake_armed\npowercfg /devicequery wake_programmable\npowercfg /a\n\n# 5. 查看快速启动是否开启（0 = 关闭）\nGet-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' -Name HiberbootEnabled"
        );
        let fix_powercfg = format!("powercfg /deviceenablewake \"{interface_name}\"");
        let fix_magic_packet = format!(
            "# 属性名因驱动而异，请先执行检测命令确认 DisplayName\nSet-NetAdapterAdvancedProperty -Name '{escaped}' -DisplayName 'Wake on Magic Packet' -DisplayValue 'Enabled'"
        );
        let fix_fast_startup = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\" /v HiberbootEnabled /t REG_DWORD /d 0 /f".to_string();
        WolGuideCommands {
            inspect,
            fix_powercfg,
            fix_magic_packet,
            fix_fast_startup,
        }
    }

    fn probe_result(&self, iface: &LocalInterface, raw: &RawProbe) -> WolProbeResult {
        WolProbeResult {
            interface_id: iface.id.clone(),
            interface_name: iface.name.clone(),
            checked_at_ms: now_ms(),
            magic_packet: raw.magic_packet.clone(),
            wake_armed: raw.wake_armed.clone(),
            fast_startup_disabled: raw.fast_startup_disabled.clone(),
            overall: raw.overall,
            sleep_states: raw.sleep_states.clone(),
            notes: raw.notes.clone(),
            commands: Self::guide_commands(&iface.name),
        }
    }

    /// 辅助设备选路：优先同网段 UP 有线接口，其次配置接口，其次默认路由接口。
    fn choose_helper_interface<'a>(
        interfaces: &'a [LocalInterface],
        target_ipv4: Ipv4Addr,
        target_prefix: u8,
        configured_name: Option<&str>,
    ) -> Option<(&'a LocalInterface, bool)> {
        let target_net = Ipv4Net::new(target_ipv4, target_prefix).ok();
        let same_subnet = |i: &&LocalInterface| {
            i.ipv4.is_some_and(|ip| {
                target_net
                    .as_ref()
                    .is_some_and(|net| net.contains(&ip) && i.prefix == target_prefix)
            })
        };
        if let Some(found) = interfaces
            .iter()
            .filter(|i| i.up && i.ipv4.is_some() && same_subnet(i))
            .max_by_key(|i| (i.wired, i.gateway))
        {
            return Some((found, true));
        }
        if let Some(name) = configured_name.filter(|n| !n.trim().is_empty()) {
            if let Some(found) = interfaces
                .iter()
                .find(|i| i.name.eq_ignore_ascii_case(name.trim()))
            {
                let same = target_net
                    .as_ref()
                    .is_some_and(|net| found.ipv4.is_some_and(|ip| net.contains(&ip)));
                return Some((found, same));
            }
        }
        if let Some(found) = interfaces
            .iter()
            .filter(|i| i.up && i.ipv4.is_some())
            .max_by_key(|i| (i.gateway, i.wired))
        {
            return Some((found, false));
        }
        None
    }

    // -- 0x07 辅助设备服务（RPC 方法） ---------------------------------------

    /// 处理 `wol/*` 0x07 请求。`caller` 来自传输层认证身份，**不取自 payload**。
    pub fn handle_wol_rpc(
        &self,
        method: &str,
        caller: &str,
        params: &Value,
    ) -> Result<Value, (i64, String)> {
        match method {
            "wol/register" => self.rpc_register(caller, params),
            "wol/register-controller" => self.rpc_register_controller(caller, params),
            "wol/wake" => self.rpc_wake(caller, params),
            "wol/status" => self.rpc_status(caller, params),
            "wol/unregister" => self.rpc_unregister(caller, params),
            other => Err((
                rpc_codes::METHOD_NOT_FOUND,
                format!("未知的远程开机方法：{other}"),
            )),
        }
    }

    fn rpc_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, (i64, String)> {
        params
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| (rpc_codes::INVALID_PARAMS, format!("缺少参数 {key}")))
    }

    fn rpc_register(&self, caller: &str, params: &Value) -> Result<Value, (i64, String)> {
        let target_node_id = Self::rpc_str(params, "targetNodeId")?;
        if caller != target_node_id {
            return Err((
                rpc_codes::PERMISSION_DENIED,
                "调用方身份与 targetNodeId 不一致".into(),
            ));
        }
        if target_node_id == self.node_id {
            return Err((
                rpc_codes::INVALID_PARAMS,
                "辅助设备不能登记自己为目标".into(),
            ));
        }
        if !is_hex_node_id(target_node_id) {
            return Err((rpc_codes::INVALID_PARAMS, "targetNodeId 非法".into()));
        }
        let mac = normalize_mac(Self::rpc_str(params, "mac")?)
            .map_err(|e| (rpc_codes::INVALID_PARAMS, e))?;
        let grant_id = Self::rpc_str(params, "grantId")?.to_string();
        if grant_id.len() > 128 {
            return Err((rpc_codes::INVALID_PARAMS, "grantId 过长".into()));
        }
        let grant_hash_raw = Self::rpc_str(params, "grantHash")?.to_ascii_lowercase();
        if grant_hash_raw.len() != 64 || !grant_hash_raw.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err((rpc_codes::INVALID_PARAMS, "grantHash 格式非法".into()));
        }
        let ipv4: Ipv4Addr = Self::rpc_str(params, "ipv4")?
            .parse()
            .map_err(|_| (rpc_codes::INVALID_PARAMS, "ipv4 非法".to_string()))?;
        let prefix = params
            .get("prefix")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| (rpc_codes::INVALID_PARAMS, "缺少参数 prefix".to_string()))?;
        if prefix > 32 {
            return Err((rpc_codes::INVALID_PARAMS, "prefix 必须在 0–32".into()));
        }
        let prefix = prefix as u8;
        let alias = params
            .get("alias")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(target_node_id)
            .chars()
            .take(64)
            .collect::<String>();

        let interfaces = self.platform.interfaces().unwrap_or_default();
        let target_net = Ipv4Net::new(ipv4, prefix).ok();
        let helper_interfaces: Vec<Value> = interfaces
            .iter()
            .filter_map(|i| {
                let ip = i.ipv4?;
                let same = target_net.as_ref().is_some_and(|net| net.contains(&ip));
                Some(json!({
                    "name": i.name,
                    "ipv4": ip.to_string(),
                    "prefix": i.prefix,
                    "recommended": same && i.up && i.wired,
                }))
            })
            .collect();
        let same_subnet = interfaces.iter().any(|i| {
            i.ipv4
                .is_some_and(|ip| target_net.as_ref().is_some_and(|net| net.contains(&ip)))
        });

        {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.corrupt {
                return Err((
                    rpc_codes::STORE_CORRUPT,
                    "辅助设备的 WoL 授权存储损坏，已停止放行".into(),
                ));
            }
        }
        let created = self.mutate_rpc(|store| {
            let now = now_ms();
            if let Some(reg) = store
                .helper
                .registrations
                .iter_mut()
                .find(|r| r.target_node_id == target_node_id)
            {
                // 重新生成 grant 后旧凭据与旧控制器授权一并失效。
                if reg.grant_id != grant_id {
                    reg.allowed_controllers.clear();
                }
                reg.alias = alias.clone();
                reg.mac = mac.clone();
                reg.target_ipv4 = ipv4.to_string();
                reg.target_prefix = prefix;
                reg.grant_id = grant_id.clone();
                reg.grant_hash = grant_hash_raw.clone();
                reg.enabled = true;
            } else {
                store.helper.registrations.push(HelperRegistration {
                    target_node_id: target_node_id.to_string(),
                    alias: alias.clone(),
                    mac: mac.clone(),
                    target_ipv4: ipv4.to_string(),
                    target_prefix: prefix,
                    grant_id: grant_id.clone(),
                    grant_hash: grant_hash_raw.clone(),
                    enabled: true,
                    allowed_controllers: Vec::new(),
                    created_at_ms: now,
                    last_wake_at_ms: None,
                });
            }
            Ok(())
        });
        created?;
        self.emit(
            Severity::Info,
            format!("辅助设备已登记目标 {}（{}）", alias, mask_mac(&mac)),
            Some(json!({
                "targetNodeId": target_node_id,
                "sameSubnet": same_subnet,
                "grantId": grant_id,
            })),
        );
        Ok(json!({
            "registered": true,
            "sameSubnet": same_subnet,
            "helperInterfaces": helper_interfaces,
        }))
    }

    fn rpc_register_controller(
        &self,
        caller: &str,
        params: &Value,
    ) -> Result<Value, (i64, String)> {
        let target_node_id = Self::rpc_str(params, "targetNodeId")?.to_string();
        let grant_id = Self::rpc_str(params, "grantId")?.to_string();
        let grant_secret = Self::rpc_str(params, "grantSecret")?.to_string();
        {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.corrupt {
                return Err((
                    rpc_codes::STORE_CORRUPT,
                    "辅助设备的 WoL 授权存储损坏，已停止放行".into(),
                ));
            }
        }
        let (alias, mac) = self.mutate_rpc(|store| {
            let reg = store
                .helper
                .registrations
                .iter_mut()
                .find(|r| r.target_node_id == target_node_id && r.enabled)
                .ok_or_else(|| (rpc_codes::UNKNOWN_TARGET, "目标未登记或已停用".to_string()))?;
            if reg.grant_id != grant_id {
                return Err((rpc_codes::PERMISSION_DENIED, "开机凭据已失效".to_string()));
            }
            let hash = grant_hash(&grant_secret).map_err(|e| (rpc_codes::INVALID_PARAMS, e))?;
            if hash != reg.grant_hash {
                return Err((rpc_codes::PERMISSION_DENIED, "开机凭据无效".to_string()));
            }
            if !reg.allowed_controllers.iter().any(|c| c == caller) {
                reg.allowed_controllers.push(caller.to_string());
            }
            Ok((reg.alias.clone(), reg.mac.clone()))
        })?;
        self.emit(
            Severity::Info,
            format!("已授权控制器 {caller} 唤醒目标 {alias}"),
            Some(json!({
                "targetNodeId": target_node_id,
                "controller": caller,
                "grantId": grant_id,
            })),
        );
        Ok(json!({
            "approved": true,
            "target": {
                "targetNodeId": target_node_id,
                "alias": alias,
                "macMasked": mask_mac(&mac),
            }
        }))
    }

    fn rpc_wake(&self, caller: &str, params: &Value) -> Result<Value, (i64, String)> {
        let target_node_id = Self::rpc_str(params, "targetNodeId")?.to_string();
        let request_id = params
            .get("requestId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(64)
            .collect::<String>();

        // 1) 授权 / 限流 / 选路数据准备（持锁）。
        let prepared = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.corrupt {
                return Err((
                    rpc_codes::STORE_CORRUPT,
                    "辅助设备的 WoL 授权存储损坏，已停止放行".into(),
                ));
            }
            if !inner.store.helper.enabled {
                return Err((
                    rpc_codes::HELPER_DISABLED,
                    "本机未允许作为辅助设备发送唤醒包".into(),
                ));
            }
            let configured_interface = inner.store.helper.interface_name.clone();
            let allow_global = inner.store.helper.allow_global_broadcast;
            let (alias, mac, target_ipv4_raw, target_prefix) = {
                let reg = inner
                    .store
                    .helper
                    .registrations
                    .iter()
                    .find(|r| r.target_node_id == target_node_id && r.enabled)
                    .ok_or_else(|| (rpc_codes::UNKNOWN_TARGET, "目标未登记或已停用".to_string()))?;
                if !reg.allowed_controllers.iter().any(|c| c == caller) {
                    return Err((
                        rpc_codes::PERMISSION_DENIED,
                        "调用方未获该目标的唤醒授权".into(),
                    ));
                }
                (
                    reg.alias.clone(),
                    reg.mac.clone(),
                    reg.target_ipv4.clone(),
                    reg.target_prefix,
                )
            };
            let now = now_ms();
            if let Some(last) = inner.rate_target.get(&target_node_id) {
                if now.saturating_sub(*last) < TARGET_RATE_WINDOW_MS {
                    return Err((
                        rpc_codes::RATE_LIMITED,
                        "同一目标 10 秒内只能唤醒一次".into(),
                    ));
                }
            }
            let caller_times = inner.rate_caller.entry(caller.to_string()).or_default();
            while let Some(front) = caller_times.front() {
                if now.saturating_sub(*front) >= CALLER_RATE_WINDOW_MS {
                    caller_times.pop_front();
                } else {
                    break;
                }
            }
            if caller_times.len() >= CALLER_RATE_LIMIT {
                return Err((
                    rpc_codes::RATE_LIMITED,
                    "调用方一分钟内唤醒次数已达上限".into(),
                ));
            }
            // 先占位再发包，避免并发请求绕过限流。
            inner.rate_target.insert(target_node_id.clone(), now);
            inner
                .rate_caller
                .entry(caller.to_string())
                .or_default()
                .push_back(now);
            (
                alias,
                mac,
                target_ipv4_raw.parse::<Ipv4Addr>().ok(),
                target_prefix,
                configured_interface,
                allow_global,
            )
        };
        let (alias, mac, target_ipv4, target_prefix, configured_interface, allow_global) = prepared;
        let Some(target_ipv4) = target_ipv4 else {
            return Err((rpc_codes::INVALID_PARAMS, "登记的目标 IPv4 非法".into()));
        };
        let interfaces = self.platform.interfaces().map_err(|e| {
            (
                rpc_codes::INTERNAL_ERROR,
                format!("辅助设备枚举网卡失败：{e}"),
            )
        })?;
        let Some((iface, same_subnet)) = Self::choose_helper_interface(
            &interfaces,
            target_ipv4,
            target_prefix,
            configured_interface.as_deref(),
        ) else {
            return Err((
                rpc_codes::SUBNET_REQUIRED,
                "辅助设备没有可用的网络接口（需要与目标同一广播域）".into(),
            ));
        };
        let bind_ip = iface.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let broadcast = subnet_broadcast(target_ipv4, target_prefix)
            .map_err(|e| (rpc_codes::INVALID_PARAMS, e))?;
        let packets = send_magic_packets(
            self.sender.as_ref(),
            bind_ip,
            broadcast,
            &mac,
            allow_global,
            self.round_delay(),
        )
        .map_err(|e| (rpc_codes::INTERNAL_ERROR, e))?;
        let at_ms = now_ms();
        self.mutate_rpc(|store| {
            if let Some(reg) = store
                .helper
                .registrations
                .iter_mut()
                .find(|r| r.target_node_id == target_node_id)
            {
                reg.last_wake_at_ms = Some(at_ms);
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!(
                "辅助设备已发送唤醒包：目标 {alias}（{}），接口 {}，广播 {broadcast}，{packets} 个包",
                mask_mac(&mac),
                iface.name
            ),
            Some(json!({
                "targetNodeId": target_node_id,
                "caller": caller,
                "requestId": request_id,
                "packets": packets,
                "interface": iface.name,
                "sameSubnet": same_subnet,
            })),
        );
        let warning = if same_subnet {
            None
        } else {
            Some("辅助设备与目标不在同一网段，魔术包可能到不了（请确认处于同一广播域）")
        };
        Ok(json!({
            "sent": true,
            "packets": packets,
            "interface": iface.name,
            "broadcast": broadcast.to_string(),
            "macMasked": mask_mac(&mac),
            "atMs": at_ms,
            "sameSubnet": same_subnet,
            "warning": warning,
        }))
    }

    fn rpc_status(&self, caller: &str, params: &Value) -> Result<Value, (i64, String)> {
        let filter = params
            .get("targetNodeId")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut items = Vec::new();
        for reg in &inner.store.helper.registrations {
            if let Some(target) = &filter {
                if &reg.target_node_id != target {
                    continue;
                }
            }
            // 目标本人可查询自己的登记；控制器只能看到已授权给自己的登记。
            let visible =
                caller == reg.target_node_id || reg.allowed_controllers.iter().any(|c| c == caller);
            if !visible {
                continue;
            }
            items.push(json!({
                "targetNodeId": reg.target_node_id,
                "alias": reg.alias,
                "macMasked": mask_mac(&reg.mac),
                "enabled": reg.enabled,
                "lastWakeAtMs": reg.last_wake_at_ms,
                "authorized": reg.allowed_controllers.iter().any(|c| c == caller),
            }));
        }
        Ok(json!({ "targets": items }))
    }

    fn rpc_unregister(&self, caller: &str, params: &Value) -> Result<Value, (i64, String)> {
        let target_node_id = Self::rpc_str(params, "targetNodeId")?.to_string();
        let removed = self.mutate_rpc(|store| {
            if caller == target_node_id {
                let before = store.helper.registrations.len();
                store
                    .helper
                    .registrations
                    .retain(|r| r.target_node_id != target_node_id);
                return Ok(store.helper.registrations.len() != before);
            }
            let mut changed = false;
            if let Some(reg) = store
                .helper
                .registrations
                .iter_mut()
                .find(|r| r.target_node_id == target_node_id)
            {
                let before = reg.allowed_controllers.len();
                reg.allowed_controllers.retain(|c| c != caller);
                changed = reg.allowed_controllers.len() != before;
            }
            Ok(changed)
        })?;
        if removed {
            self.emit(
                Severity::Info,
                format!("已撤销远程开机授权（目标 {target_node_id}，调用方 {caller}）"),
                Some(json!({ "targetNodeId": target_node_id, "caller": caller })),
            );
        }
        Ok(json!({ "unregistered": true, "removed": removed }))
    }
}

// ---------------------------------------------------------------------------
// 控制 API 后端实现
// ---------------------------------------------------------------------------

#[async_trait]
impl WolControl for LocalWol {
    async fn overview(&self) -> Result<WolOverview, WolError> {
        let (store, corrupt, probes) = self.snapshot_store();
        let platform_name = self.platform.platform_name().to_string();
        let can_probe = self.platform.can_probe();
        let raw_interfaces = self.platform.interfaces().unwrap_or_default();
        let interfaces: Vec<WolInterface> = raw_interfaces
            .iter()
            .map(|i| WolInterface {
                id: i.id.clone(),
                name: i.name.clone(),
                mac: i.mac.clone(),
                ipv4: i.ipv4.map(|ip| ip.to_string()),
                prefix: i.prefix,
                broadcast: i.broadcast().to_string(),
                up: i.up,
                wired: i.wired,
                gateway: i.gateway,
                wol: probes.get(&i.id).map(|p| WolProbeSummary {
                    magic_packet: p.magic_packet.state,
                    wake_armed: p.wake_armed.state,
                    fast_startup_disabled: p.fast_startup_disabled.state,
                    overall: p.overall,
                }),
            })
            .collect();

        let target = store.target.as_ref().map(|t| WolTargetState {
            enabled: t.enabled,
            interface_id: t.interface_id.clone(),
            interface_name: t.interface_name.clone(),
            mac_masked: mask_mac(&t.mac),
            helper_node_id: t.helper_node_id.clone(),
            grant_id: (!t.grant_id.is_empty()).then(|| t.grant_id.clone()),
            has_grant: !t.grant_secret.is_empty(),
            verified_at_ms: t.verified_at_ms,
            created_at_ms: t.created_at_ms,
        });

        let helper = WolHelperState {
            enabled: store.helper.enabled,
            interface_name: store.helper.interface_name.clone(),
            allow_global_broadcast: store.helper.allow_global_broadcast,
            registrations: store
                .helper
                .registrations
                .iter()
                .map(|r| {
                    let same_subnet = r
                        .target_ipv4
                        .parse::<Ipv4Addr>()
                        .ok()
                        .and_then(|ip| Ipv4Net::new(ip, r.target_prefix).ok())
                        .is_some_and(|net| {
                            raw_interfaces
                                .iter()
                                .any(|i| i.ipv4.is_some_and(|lip| net.contains(&lip)))
                        });
                    WolHelperRegistrationView {
                        target_node_id: r.target_node_id.clone(),
                        alias: r.alias.clone(),
                        mac_masked: mask_mac(&r.mac),
                        same_subnet,
                        enabled: r.enabled,
                        allowed_controllers: r.allowed_controllers.clone(),
                        created_at_ms: r.created_at_ms,
                        last_wake_at_ms: r.last_wake_at_ms,
                    }
                })
                .collect(),
        };

        let mut targets = Vec::new();
        for t in &store.targets {
            let online = self.peer_online(&t.target_node_id).await;
            let helper_online = self.peer_online(&t.helper_node_id).await;
            let helper_alias = self.peer_alias(&t.helper_node_id).await;
            targets.push(WolTargetView {
                target_node_id: t.target_node_id.clone(),
                alias: t.alias.clone(),
                mac_masked: mask_mac(&t.mac),
                helper_node_id: t.helper_node_id.clone(),
                helper_alias,
                helper_online,
                online,
                verified: t.verified_at_ms.is_some(),
                verified_at_ms: t.verified_at_ms,
                last_attempt: t.last_attempt.clone(),
                created_at_ms: t.created_at_ms,
            });
        }

        let mut notes = Vec::new();
        if platform_name != "windows" {
            notes.push("第一版被控端仅支持 Windows；本机可作为辅助设备或控制器。".to_string());
        }
        if corrupt {
            notes.push(
                "WoL 授权存储损坏或不可读，已停止放行；重新保存配置后将重写存储。".to_string(),
            );
        }
        Ok(WolOverview {
            platform: platform_name,
            can_probe,
            can_send: true,
            interfaces,
            target,
            helper,
            targets,
            attempts: store.attempts.clone(),
            platform_note: (!notes.is_empty()).then(|| notes.join(" ")),
        })
    }

    async fn probe(&self, request: WolProbeRequest) -> Result<WolProbeResult, WolError> {
        if !self.platform.can_probe() {
            return Err(WolError::BadRequest(
                "第一版仅支持 Windows 被控端检测；本机可作为辅助设备或控制器".into(),
            ));
        }
        let iface = self.find_interface(&request.interface_id)?;
        let raw = self.platform.probe(&iface);
        let result = self.probe_result(&iface, &raw);
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.probes.insert(iface.id.clone(), raw);
        }
        self.emit(
            if result.overall == WolOverall::Ready {
                Severity::Info
            } else {
                Severity::Warn
            },
            format!(
                "WoL 能力检测完成：{}（{}）",
                iface.name,
                result.overall.as_str()
            ),
            Some(json!({
                "interfaceId": iface.id,
                "overall": result.overall.as_str(),
                "magicPacket": result.magic_packet.state.as_str(),
                "wakeArmed": result.wake_armed.state.as_str(),
                "fastStartupDisabled": result.fast_startup_disabled.state.as_str(),
            })),
        );
        Ok(result)
    }

    async fn target_enable(
        &self,
        request: WolTargetEnableRequest,
    ) -> Result<WolOverview, WolError> {
        if self.platform.platform_name() != "windows" {
            return Err(WolError::BadRequest(
                "第一版仅支持 Windows 作为被控端（检测 + 引导）".into(),
            ));
        }
        let iface = self.find_interface(&request.interface_id)?;
        let Some(ipv4) = iface.ipv4 else {
            return Err(WolError::BadRequest(
                "所选网卡没有 IPv4 地址，不能作为 WoL 目标（魔术包是 IPv4 广播）".into(),
            ));
        };
        let broadcast = subnet_broadcast(ipv4, iface.prefix).map_err(WolError::BadRequest)?;
        let helper_node_id = request.helper_node_id.trim().to_ascii_lowercase();
        if !is_hex_node_id(&helper_node_id) {
            return Err(WolError::BadRequest("辅助设备节点 ID 非法".into()));
        }
        if helper_node_id == self.node_id {
            return Err(WolError::BadRequest("辅助设备不能是本机".into()));
        }
        // 硬件确认：用户勾选确认，或本次真实探测全部通过。
        let ready = {
            let raw = self.platform.probe(&iface);
            let ready = raw.overall == WolOverall::Ready;
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.probes.insert(iface.id.clone(), raw);
            ready
        };
        if !request.hardware_confirmed && !ready {
            return Err(WolError::BadRequest(
                "硬件配置尚未确认：请先完成检测并处理未开启项，或勾选「我确认已完成硬件配置」"
                    .into(),
            ));
        }
        let alias = request
            .alias
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.alias.clone());
        let grant_id = random_grant_id();
        let grant_secret = random_b64(32);
        let hash = grant_hash(&grant_secret).map_err(WolError::Internal)?;
        let response = self
            .call_helper(
                &helper_node_id,
                "wol/register",
                json!({
                    "targetNodeId": self.node_id,
                    "alias": alias,
                    "mac": iface.mac,
                    "ipv4": ipv4.to_string(),
                    "prefix": iface.prefix,
                    "grantId": grant_id,
                    "grantHash": hash,
                    "serviceAutoStart": true,
                }),
            )
            .await?;
        let same_subnet = response
            .get("sameSubnet")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let now = now_ms();
        let config = TargetConfig {
            enabled: true,
            interface_id: iface.id.clone(),
            interface_name: iface.name.clone(),
            mac: iface.mac.clone(),
            ipv4: ipv4.to_string(),
            prefix: iface.prefix,
            broadcast: broadcast.to_string(),
            helper_node_id: helper_node_id.clone(),
            grant_id: grant_id.clone(),
            grant_secret,
            alias: alias.clone(),
            verified_at_ms: None,
            created_at_ms: now,
        };
        self.mutate(|store| {
            store.target = Some(config);
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!(
                "已允许通过远程开机启动：{}（{}），辅助设备 {helper_node_id}",
                iface.name,
                mask_mac(&iface.mac)
            ),
            Some(json!({
                "targetNodeId": self.node_id,
                "helperNodeId": helper_node_id,
                "grantId": grant_id,
                "sameSubnet": same_subnet,
            })),
        );
        let mut overview = self.overview().await?;
        if !same_subnet {
            let note = "辅助设备与目标不在同一网段，魔术包可能到不了（请确认同一广播域）。";
            overview.platform_note = Some(match overview.platform_note {
                Some(existing) => format!("{existing} {note}"),
                None => note.to_string(),
            });
        }
        Ok(overview)
    }

    async fn target_disable(&self) -> Result<WolOverview, WolError> {
        let helper = {
            let (store, _, _) = self.snapshot_store();
            let Some(target) = store.target else {
                return Err(WolError::NotFound("尚未配置远程开机目标".into()));
            };
            if target.helper_node_id.is_empty() {
                None
            } else {
                Some(target.helper_node_id)
            }
        };
        if let Some(helper_node_id) = helper {
            // 通知辅助设备撤销登记（辅助设备离线不阻断本机关闭）。
            let _ = self
                .call_helper(
                    &helper_node_id,
                    "wol/unregister",
                    json!({ "targetNodeId": self.node_id }),
                )
                .await;
        }
        self.mutate(|store| {
            if let Some(target) = store.target.as_mut() {
                target.enabled = false;
                target.grant_id.clear();
                target.grant_secret.clear();
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            "已关闭「允许通过远程开机启动」并撤销辅助设备登记",
            Some(json!({ "targetNodeId": self.node_id })),
        );
        self.overview().await
    }

    async fn create_grant(&self) -> Result<WolGrantResponse, WolError> {
        let (store, _, _) = self.snapshot_store();
        let Some(target) = store.target else {
            return Err(WolError::NotFound("尚未配置远程开机目标".into()));
        };
        if !target.enabled {
            return Err(WolError::Conflict(
                "请先开启「允许通过远程开机启动」".into(),
            ));
        }
        if target.helper_node_id.is_empty() {
            return Err(WolError::Conflict("尚未选择辅助设备".into()));
        }
        let grant_id = random_grant_id();
        let grant_secret = random_b64(32);
        let hash = grant_hash(&grant_secret).map_err(WolError::Internal)?;
        self.call_helper(
            &target.helper_node_id,
            "wol/register",
            json!({
                "targetNodeId": self.node_id,
                "alias": target.alias,
                "mac": target.mac,
                "ipv4": target.ipv4,
                "prefix": target.prefix,
                "grantId": grant_id,
                "grantHash": hash,
                "serviceAutoStart": true,
            }),
        )
        .await?;
        let payload = WakeLinkPayload {
            v: 1,
            target_node_id: self.node_id.clone(),
            target_alias: target.alias.clone(),
            mac: target.mac.clone(),
            helper_node_id: target.helper_node_id.clone(),
            grant_id: grant_id.clone(),
            grant_secret: grant_secret.clone(),
        };
        let link = encode_wake_link(&payload).map_err(WolError::Internal)?;
        let created_at_ms = now_ms();
        self.mutate(|store| {
            if let Some(t) = store.target.as_mut() {
                t.grant_id = grant_id.clone();
                t.grant_secret = grant_secret.clone();
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!("已生成开机信息链接（{}）", mask_mac(&target.mac)),
            Some(json!({
                "targetNodeId": self.node_id,
                "helperNodeId": target.helper_node_id,
                "grantId": grant_id,
            })),
        );
        Ok(WolGrantResponse {
            grant_id,
            link,
            created_at_ms,
        })
    }

    async fn revoke_grant(&self, id: &str) -> Result<WolOverview, WolError> {
        let helper = {
            let (store, _, _) = self.snapshot_store();
            let Some(target) = store.target else {
                return Err(WolError::NotFound("尚未配置远程开机目标".into()));
            };
            if target.grant_id != id {
                return Err(WolError::NotFound("开机凭据不存在或已失效".into()));
            }
            Some(target.helper_node_id)
        };
        if let Some(helper_node_id) = helper.filter(|h| !h.is_empty()) {
            let _ = self
                .call_helper(
                    &helper_node_id,
                    "wol/unregister",
                    json!({ "targetNodeId": self.node_id }),
                )
                .await;
        }
        self.mutate(|store| {
            if let Some(target) = store.target.as_mut() {
                target.enabled = false;
                target.grant_id.clear();
                target.grant_secret.clear();
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            "已撤销开机凭据并使旧链接失效",
            Some(json!({ "targetNodeId": self.node_id, "grantId": id })),
        );
        self.overview().await
    }

    async fn import_target(
        &self,
        request: WolImportTargetRequest,
    ) -> Result<WolOverview, WolError> {
        let payload = decode_wake_link(&request.link).map_err(WolError::BadRequest)?;
        if payload.target_node_id == self.node_id {
            return Err(WolError::BadRequest("不能把本机添加为可开机设备".into()));
        }
        if payload.helper_node_id == self.node_id {
            return Err(WolError::BadRequest(
                "开机信息中的辅助设备是本机；请把链接导入到控制器设备".into(),
            ));
        }
        {
            let (store, _, _) = self.snapshot_store();
            if store
                .targets
                .iter()
                .any(|t| t.target_node_id == payload.target_node_id)
            {
                return Err(WolError::Conflict(
                    "该设备已登记为可开机设备（如需更新请先移除）".into(),
                ));
            }
        }
        let response = self
            .call_helper(
                &payload.helper_node_id,
                "wol/register-controller",
                json!({
                    "targetNodeId": payload.target_node_id,
                    "grantId": payload.grant_id,
                    "grantSecret": payload.grant_secret,
                }),
            )
            .await?;
        let approved = response
            .get("approved")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !approved {
            return Err(WolError::Forbidden(
                "辅助设备未批准本次登记（开机信息可能已失效）".into(),
            ));
        }
        let alias = response
            .get("target")
            .and_then(|t| t.get("alias"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if payload.target_alias.is_empty() {
                    payload.target_node_id.clone()
                } else {
                    payload.target_alias.clone()
                }
            });
        let now = now_ms();
        let entry = ControllerTarget {
            target_node_id: payload.target_node_id.clone(),
            alias: alias.clone(),
            mac: payload.mac.clone(),
            helper_node_id: payload.helper_node_id.clone(),
            grant_id: payload.grant_id.clone(),
            grant_secret: payload.grant_secret.clone(),
            created_at_ms: now,
            verified_at_ms: None,
            last_attempt: None,
        };
        self.mutate(|store| {
            if store
                .targets
                .iter()
                .any(|t| t.target_node_id == entry.target_node_id)
            {
                return Err(WolError::Conflict("该设备已登记为可开机设备".into()));
            }
            store.targets.push(entry.clone());
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!(
                "已导入可开机设备：{alias}（{}），辅助设备 {}",
                mask_mac(&payload.mac),
                payload.helper_node_id
            ),
            Some(json!({
                "targetNodeId": payload.target_node_id,
                "helperNodeId": payload.helper_node_id,
                "grantId": payload.grant_id,
            })),
        );
        self.overview().await
    }

    async fn remove_target(&self, node_id: &str) -> Result<WolOverview, WolError> {
        let helper = {
            let (store, _, _) = self.snapshot_store();
            let target = store
                .targets
                .iter()
                .find(|t| t.target_node_id == node_id)
                .ok_or_else(|| WolError::NotFound(format!("未找到可开机设备：{node_id}")))?;
            target.helper_node_id.clone()
        };
        if !helper.is_empty() {
            let _ = self
                .call_helper(
                    &helper,
                    "wol/unregister",
                    json!({ "targetNodeId": node_id }),
                )
                .await;
        }
        self.mutate(|store| {
            store.targets.retain(|t| t.target_node_id != node_id);
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!("已移除可开机设备 {node_id} 并撤销辅助设备授权"),
            Some(json!({ "targetNodeId": node_id })),
        );
        self.overview().await
    }

    async fn wake(
        &self,
        node_id: &str,
        request: WolWakeRequest,
    ) -> Result<WolWakeResponse, WolError> {
        let target = {
            let (store, _, _) = self.snapshot_store();
            store
                .targets
                .iter()
                .find(|t| t.target_node_id == node_id)
                .cloned()
                .ok_or_else(|| WolError::NotFound(format!("未找到可开机设备：{node_id}")))?
        };
        if self.has_peer_directory() {
            if self.peer_online(node_id).await {
                return Err(WolError::Conflict("目标已在线，无需唤醒".into()));
            }
            if !self.peer_online(&target.helper_node_id).await {
                return Err(WolError::BadGateway(
                    "辅助设备离线，无法发送唤醒包（请检查辅助设备是否常开且节点在线）".into(),
                ));
            }
        }
        let request_id = format!("wake-{}", now_ms());
        let response = self
            .call_helper(
                &target.helper_node_id,
                "wol/wake",
                json!({
                    "targetNodeId": node_id,
                    "requestId": request_id,
                }),
            )
            .await?;
        let packets = response
            .get("packets")
            .and_then(|v| v.as_u64())
            .unwrap_or(6) as u32;
        let warning = response
            .get("warning")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let at_ms = now_ms();
        let attempt = WolAttempt {
            at_ms,
            target_node_id: node_id.to_string(),
            helper_node_id: Some(target.helper_node_id.clone()),
            request_id: Some(request_id.clone()),
            result: "waiting".into(),
            detail: Some(
                warning
                    .clone()
                    .unwrap_or_else(|| "已发送唤醒包，等待目标上线".into()),
            ),
            test: request.test,
        };
        self.mutate(|store| {
            store.attempts.push(attempt.clone());
            if store.attempts.len() > MAX_ATTEMPTS {
                let excess = store.attempts.len() - MAX_ATTEMPTS;
                store.attempts.drain(..excess);
            }
            if let Some(t) = store
                .targets
                .iter_mut()
                .find(|t| t.target_node_id == node_id)
            {
                t.last_attempt = Some(attempt.clone());
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!(
                "已通过辅助设备 {} 向 {} 发送唤醒包（{packets} 个），等待目标上线",
                target.helper_node_id, target.alias
            ),
            Some(json!({
                "targetNodeId": node_id,
                "helperNodeId": target.helper_node_id,
                "requestId": request_id,
                "packets": packets,
                "test": request.test,
            })),
        );
        // 后台观察目标是否重新上线（不阻塞 HTTP 响应）。
        let timeout = Duration::from_millis(self.wake_timeout_ms.load(Ordering::Relaxed));
        let poll = Duration::from_millis(self.wake_poll_ms.load(Ordering::Relaxed).max(1));
        let inner = self.inner.clone();
        let store_path = self.store_path.clone();
        let peers = self.peers.clone();
        let event_log = self.event_log.clone();
        let watch_node = node_id.to_string();
        let watch_helper = target.helper_node_id.clone();
        let watch_alias = target.alias.clone();
        let watch_request = request_id.clone();
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            loop {
                tokio::time::sleep(poll).await;
                let mut online = false;
                if let (Some(view), Some(id)) = (peers.get(), parse_node_id_hex(&watch_node)) {
                    online = view.is_peer_online(id).await;
                }
                if online {
                    finish_attempt(
                        &inner,
                        &store_path,
                        event_log.as_ref(),
                        &watch_node,
                        &watch_helper,
                        &watch_alias,
                        &watch_request,
                        "online",
                        &format!(
                            "目标已上线（等待 {} 秒）",
                            started.elapsed().as_secs().max(1)
                        ),
                        true,
                    );
                    return;
                }
                if started.elapsed() >= timeout {
                    finish_attempt(
                        &inner,
                        &store_path,
                        event_log.as_ref(),
                        &watch_node,
                        &watch_helper,
                        &watch_alias,
                        &watch_request,
                        "timeout",
                        &format!(
                            "{} 秒内未观察到目标上线；这不等于开机失败，请按排查清单逐项检查",
                            timeout.as_secs()
                        ),
                        false,
                    );
                    return;
                }
            }
        });
        Ok(WolWakeResponse {
            accepted: true,
            target_node_id: node_id.to_string(),
            helper_node_id: target.helper_node_id,
            request_id,
            packets,
            message: Some("已发送唤醒包，目标尚未上线；这不等于开机成功。".into()),
        })
    }

    async fn attempts(&self) -> Result<WolAttemptsResponse, WolError> {
        let (store, _, _) = self.snapshot_store();
        Ok(WolAttemptsResponse {
            attempts: store.attempts,
        })
    }

    async fn test_send(
        &self,
        request: WolTestSendRequest,
    ) -> Result<WolTestSendResponse, WolError> {
        let mac = normalize_mac(&request.mac).map_err(WolError::BadRequest)?;
        let interfaces = self.interfaces()?;
        let iface = match request
            .interface_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(id) => interfaces
                .iter()
                .find(|i| i.id == id)
                .cloned()
                .ok_or_else(|| WolError::NotFound(format!("未找到网卡：{id}")))?,
            None => interfaces
                .iter()
                .filter(|i| i.up && i.ipv4.is_some())
                .max_by_key(|i| (i.wired, i.gateway))
                .cloned()
                .ok_or_else(|| WolError::Conflict("没有可用的本机网卡用于发送测试包".into()))?,
        };
        let bind_ip = iface.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let broadcast = iface.broadcast();
        // 本机自测同时验证子网广播与全局广播两条路。
        let packets = send_magic_packets(
            self.sender.as_ref(),
            bind_ip,
            broadcast,
            &mac,
            true,
            self.round_delay(),
        )
        .map_err(WolError::Internal)?;
        self.emit(
            Severity::Info,
            format!(
                "本机已向 {} 发送测试魔术包（{} 个，接口 {}）",
                mask_mac(&mac),
                packets,
                iface.name
            ),
            Some(json!({
                "interfaceId": iface.id,
                "broadcast": broadcast.to_string(),
                "packets": packets,
                "localTest": true,
            })),
        );
        Ok(WolTestSendResponse {
            sent: true,
            packets,
            interface: iface.name,
            broadcast: broadcast.to_string(),
            mac_masked: mask_mac(&mac),
        })
    }

    async fn helper_config(
        &self,
        request: WolHelperConfigRequest,
    ) -> Result<WolOverview, WolError> {
        if let Some(name) = request
            .interface_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let interfaces = self.interfaces()?;
            if !interfaces.iter().any(|i| i.name.eq_ignore_ascii_case(name)) {
                return Err(WolError::BadRequest(format!("未找到网卡：{name}")));
            }
        }
        let interface_name = request
            .interface_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.mutate(|store| {
            store.helper.enabled = request.enabled;
            store.helper.interface_name = interface_name;
            if let Some(allow) = request.allow_global_broadcast {
                store.helper.allow_global_broadcast = allow;
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            if request.enabled {
                "已允许本机作为远程开机辅助设备"
            } else {
                "已关闭本机作为远程开机辅助设备"
            },
            Some(json!({ "enabled": request.enabled })),
        );
        self.overview().await
    }

    async fn remove_helper_target(&self, node_id: &str) -> Result<WolOverview, WolError> {
        self.mutate(|store| {
            let before = store.helper.registrations.len();
            store
                .helper
                .registrations
                .retain(|r| r.target_node_id != node_id);
            if store.helper.registrations.len() == before {
                return Err(WolError::NotFound(format!("未找到登记的目标：{node_id}")));
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!("辅助设备已移除目标 {node_id}（所有控制器授权一并失效）"),
            Some(json!({ "targetNodeId": node_id })),
        );
        self.overview().await
    }

    async fn remove_helper_controller(
        &self,
        target_node_id: Option<&str>,
        controller_node_id: &str,
    ) -> Result<WolOverview, WolError> {
        self.mutate(|store| {
            let mut removed = false;
            let mut target_found = target_node_id.is_none();
            for reg in &mut store.helper.registrations {
                if let Some(target) = target_node_id {
                    if reg.target_node_id != target {
                        continue;
                    }
                    target_found = true;
                }
                let before = reg.allowed_controllers.len();
                reg.allowed_controllers.retain(|c| c != controller_node_id);
                if reg.allowed_controllers.len() != before {
                    removed = true;
                }
            }
            if !target_found {
                return Err(WolError::NotFound(format!(
                    "未找到登记的目标：{}",
                    target_node_id.unwrap_or_default()
                )));
            }
            if !removed {
                return Err(WolError::NotFound(format!(
                    "未找到控制器授权：{controller_node_id}"
                )));
            }
            Ok(())
        })?;
        self.emit(
            Severity::Info,
            format!("辅助设备已撤销控制器 {controller_node_id} 的唤醒授权"),
            Some(json!({
                "targetNodeId": target_node_id,
                "controller": controller_node_id,
            })),
        );
        self.overview().await
    }
}

/// 后台等待任务收尾：更新尝试结果、目标实测时间与事件。
#[allow(clippy::too_many_arguments)]
fn finish_attempt(
    inner: &Arc<Mutex<Inner>>,
    store_path: &Path,
    event_log: Option<&Arc<mhop_rpc::EventLog>>,
    node_id: &str,
    helper_node_id: &str,
    alias: &str,
    request_id: &str,
    result: &str,
    detail: &str,
    online: bool,
) {
    let now = now_ms();
    let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
    let mut next = guard.store.clone();
    let mut matched = false;
    for attempt in next.attempts.iter_mut().rev() {
        if attempt.request_id.as_deref() == Some(request_id) {
            attempt.result = result.to_string();
            attempt.detail = Some(detail.to_string());
            matched = true;
            break;
        }
    }
    if let Some(target) = next
        .targets
        .iter_mut()
        .find(|t| t.target_node_id == node_id)
    {
        if let Some(last) = target.last_attempt.as_mut() {
            if last.request_id.as_deref() == Some(request_id) {
                last.result = result.to_string();
                last.detail = Some(detail.to_string());
                matched = true;
            }
        }
        if online {
            target.verified_at_ms = Some(now);
        }
    }
    if !matched {
        return;
    }
    if let Err(e) = save_store(store_path, &next) {
        tracing::warn!(error = %e, "写入 WoL 尝试结果失败");
    } else {
        guard.store = next;
    }
    drop(guard);
    if let Some(log) = event_log {
        log.push(
            EventKind::Wake,
            if online {
                Severity::Info
            } else {
                Severity::Warn
            },
            None,
            if online {
                format!("目标 {alias} 已上线（远程开机实测通过）")
            } else {
                format!("目标 {alias} 在等待窗口内未上线")
            },
            Some(
                json!({
                    "targetNodeId": node_id,
                    "helperNodeId": helper_node_id,
                    "requestId": request_id,
                    "result": result,
                })
                .to_string(),
            ),
        );
    }
}

#[cfg(feature = "agent")]
impl mobihop_agent::remote::WakeHost for LocalWol {
    fn handle(
        &self,
        method: &str,
        caller: &NodeId,
        params: &Value,
    ) -> Result<Value, (i64, String)> {
        self.handle_wol_rpc(method, &caller.to_string(), params)
    }
}

#[cfg(feature = "remote-client")]
mod transport_client {
    use super::{WolControllerClient, WolRpcError};
    use async_trait::async_trait;
    use mobihop_agent::transport::DataPlaneTransport;
    use serde_json::Value;

    /// 用 `DataPlaneTransport` 的 0x07 通道调用辅助设备。
    pub struct TransportWolClient {
        transport: DataPlaneTransport,
    }

    impl TransportWolClient {
        pub fn new(transport: DataPlaneTransport) -> Self {
            Self { transport }
        }
    }

    #[async_trait]
    impl WolControllerClient for TransportWolClient {
        async fn wol_call(
            &self,
            helper_node_id: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, WolRpcError> {
            self.transport
                .wol_call_async(helper_node_id, method, params)
                .await
                .map_err(|e| WolRpcError::new(e.code, e.message))
        }
    }
}

#[cfg(feature = "remote-client")]
pub use transport_client::TransportWolClient;

#[cfg(test)]
mod tests {
    use super::*;
    use mhop_rpc::wol::{
        WolCheckState, WolHelperConfigRequest, WolImportTargetRequest, WolProbeRequest,
        WolTargetEnableRequest, WolTestSendRequest, WolWakeRequest,
    };
    use std::collections::HashSet;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mh-wol-{tag}-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct FakePlatform {
        name: &'static str,
        can_probe: bool,
        ifaces: Vec<LocalInterface>,
        probe: RawProbe,
    }

    impl WolPlatform for FakePlatform {
        fn platform_name(&self) -> &'static str {
            self.name
        }
        fn can_probe(&self) -> bool {
            self.can_probe
        }
        fn interfaces(&self) -> Result<Vec<LocalInterface>, String> {
            Ok(self.ifaces.clone())
        }
        fn probe(&self, _interface: &LocalInterface) -> RawProbe {
            self.probe.clone()
        }
    }

    fn ready_probe() -> RawProbe {
        RawProbe {
            magic_packet: WolCheck::new(WolCheckState::Enabled, "enabled"),
            wake_armed: WolCheck::new(WolCheckState::Enabled, "enabled"),
            fast_startup_disabled: WolCheck::new(WolCheckState::Enabled, "enabled"),
            overall: WolOverall::Ready,
            sleep_states: vec!["S3".into()],
            notes: Vec::new(),
        }
    }

    fn unknown_probe() -> RawProbe {
        RawProbe {
            magic_packet: WolCheck::unknown("n/a"),
            wake_armed: WolCheck::unknown("n/a"),
            fast_startup_disabled: WolCheck::unknown("n/a"),
            overall: WolOverall::Unknown,
            sleep_states: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn iface(name: &str, mac: &str, ip: &str, prefix: u8, wired: bool) -> LocalInterface {
        LocalInterface {
            id: name.to_string(),
            name: name.to_string(),
            mac: mac.to_string(),
            ipv4: Some(ip.parse().unwrap()),
            prefix,
            up: true,
            wired,
            gateway: true,
        }
    }

    fn target_platform() -> Arc<dyn WolPlatform> {
        Arc::new(FakePlatform {
            name: "windows",
            can_probe: true,
            ifaces: vec![iface(
                "Ethernet",
                "AA:BB:CC:DD:EE:FF",
                "192.168.1.10",
                24,
                true,
            )],
            probe: ready_probe(),
        })
    }

    fn helper_platform() -> Arc<dyn WolPlatform> {
        Arc::new(FakePlatform {
            name: "linux",
            can_probe: false,
            ifaces: vec![iface("eth0", "00:11:22:33:44:55", "192.168.1.2", 24, true)],
            probe: unknown_probe(),
        })
    }

    fn controller_platform() -> Arc<dyn WolPlatform> {
        Arc::new(FakePlatform {
            name: "linux",
            can_probe: false,
            ifaces: vec![iface("eth0", "00:11:22:33:44:66", "192.168.1.3", 24, true)],
            probe: unknown_probe(),
        })
    }

    #[derive(Default)]
    struct RecordingSender {
        sent: Mutex<Vec<SentRecord>>,
    }

    type SentRecord = (Ipv4Addr, Ipv4Addr, u16, Vec<u8>);

    impl PacketSender for RecordingSender {
        fn send(
            &self,
            bind_ip: Ipv4Addr,
            dest: Ipv4Addr,
            port: u16,
            payload: &[u8],
        ) -> std::io::Result<()> {
            self.sent
                .lock()
                .unwrap()
                .push((bind_ip, dest, port, payload.to_vec()));
            Ok(())
        }
    }

    struct FakeControllerClient {
        helper: Arc<LocalWol>,
        caller: String,
    }

    #[async_trait]
    impl WolControllerClient for FakeControllerClient {
        async fn wol_call(
            &self,
            _helper_node_id: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, WolRpcError> {
            self.helper
                .handle_wol_rpc(method, &self.caller, &params)
                .map_err(|(code, message)| WolRpcError::new(code, message))
        }
    }

    struct FakePeers {
        online: Mutex<HashSet<String>>,
    }

    #[async_trait]
    impl NodeView for FakePeers {
        fn node_id(&self) -> NodeId {
            NodeId([0u8; 8])
        }
        fn network_name(&self) -> String {
            "wol-test".into()
        }
        fn nat_type(&self) -> Option<String> {
            None
        }
        async fn descriptors(&self) -> Vec<mobihop_routing::descriptor::NodeDescriptor> {
            Vec::new()
        }
        fn next_hop(&self, _target: NodeId) -> Option<NodeId> {
            None
        }
        fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
            Vec::new()
        }
        fn traffic(&self) -> (u64, u64) {
            (0, 0)
        }
        async fn is_peer_online(&self, node: NodeId) -> bool {
            self.online.lock().unwrap().contains(&node.to_string())
        }
    }

    const HELPER_ID: &str = "1111111111111111";
    const TARGET_ID: &str = "2222222222222222";
    const CONTROLLER_ID: &str = "3333333333333333";

    fn build_nodes() -> (
        Arc<LocalWol>,
        Arc<LocalWol>,
        Arc<RecordingSender>,
        PathBuf,
        PathBuf,
        PathBuf,
    ) {
        let target_dir = temp_dir("target");
        let helper_dir = temp_dir("helper");
        let ctrl_dir = temp_dir("ctrl");
        let helper_sender = Arc::new(RecordingSender::default());
        let helper = LocalWol::with_platform(
            HELPER_ID,
            "nas",
            &helper_dir,
            None,
            helper_platform(),
            helper_sender.clone(),
        );
        helper.set_round_delay(Duration::from_millis(0));
        let target = LocalWol::with_platform(
            TARGET_ID,
            "home-win11",
            &target_dir,
            None,
            target_platform(),
            Arc::new(RecordingSender::default()),
        );
        target.set_controller(Arc::new(FakeControllerClient {
            helper: helper.clone(),
            caller: TARGET_ID.to_string(),
        }));
        let ctrl = LocalWol::with_platform(
            CONTROLLER_ID,
            "laptop",
            &ctrl_dir,
            None,
            controller_platform(),
            Arc::new(RecordingSender::default()),
        );
        ctrl.set_controller(Arc::new(FakeControllerClient {
            helper: helper.clone(),
            caller: CONTROLLER_ID.to_string(),
        }));
        (
            target,
            helper,
            helper_sender,
            target_dir,
            helper_dir,
            ctrl_dir,
        )
    }

    #[tokio::test]
    async fn full_target_helper_controller_flow() {
        let (target, helper, helper_sender, _td, _hd, _cd) = build_nodes();
        helper
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: Some(true),
            })
            .await
            .unwrap();

        let overview = target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        assert!(overview.target.as_ref().unwrap().enabled);
        assert_eq!(
            overview.target.as_ref().unwrap().mac_masked,
            "AA:BB:**:**:EE:FF"
        );

        let grant = target.create_grant().await.unwrap();
        assert!(grant.link.starts_with(WAKE_LINK_PREFIX));
        let payload = decode_wake_link(&grant.link).unwrap();
        assert_eq!(payload.target_node_id, TARGET_ID);
        assert_eq!(payload.helper_node_id, HELPER_ID);
        assert_eq!(payload.mac, "AA:BB:CC:DD:EE:FF");
        // overview 绝不能泄露 secret。
        let overview_json = serde_json::to_string(&target.overview().await.unwrap()).unwrap();
        assert!(!overview_json.contains(&payload.grant_secret));
        // 链接本身是能力凭据：不得写进事件日志。
        let events = std::fs::read_to_string(_td.join("observability").join("events.jsonl"))
            .unwrap_or_default();
        assert!(
            !events.contains(&payload.grant_secret),
            "secret 不得进事件日志"
        );

        // 控制器导入链接 → 辅助设备自动授权。
        let ctrl_dir = temp_dir("ctrl2");
        let ctrl = LocalWol::with_platform(
            CONTROLLER_ID,
            "laptop",
            &ctrl_dir,
            None,
            controller_platform(),
            Arc::new(RecordingSender::default()),
        );
        ctrl.set_controller(Arc::new(FakeControllerClient {
            helper: helper.clone(),
            caller: CONTROLLER_ID.to_string(),
        }));
        ctrl.set_wake_timing(Duration::from_millis(60), Duration::from_millis(10));
        let ctrl_overview = ctrl
            .import_target(WolImportTargetRequest {
                link: grant.link.clone(),
            })
            .await
            .unwrap();
        assert_eq!(ctrl_overview.targets.len(), 1);
        assert_eq!(ctrl_overview.targets[0].alias, "home-win11");

        let helper_overview = helper.overview().await.unwrap();
        assert_eq!(helper_overview.helper.registrations.len(), 1);
        let reg = &helper_overview.helper.registrations[0];
        assert_eq!(reg.mac_masked, "AA:BB:**:**:EE:FF");
        assert_eq!(reg.allowed_controllers, vec![CONTROLLER_ID.to_string()]);
        assert!(reg.same_subnet);
        let helper_json = serde_json::to_string(&helper_overview).unwrap();
        assert!(!helper_json.contains(&payload.grant_secret));
        assert!(
            !helper_json.contains(&payload.grant_id),
            "overview 不应暴露 grantHash 等内部凭据"
        );

        // 唤醒：6 个逻辑包（每轮 9/7 各一次，子网广播 + 全局广播各发一次 → 12 次 send 调用）。
        let wake = ctrl
            .wake(TARGET_ID, WolWakeRequest { test: false })
            .await
            .unwrap();
        assert!(wake.accepted);
        assert_eq!(wake.packets, 6);
        assert_eq!(wake.helper_node_id, HELPER_ID);
        {
            let sent = helper_sender.sent.lock().unwrap();
            assert_eq!(sent.len(), 12, "6 个逻辑包 × (子网广播 + 全局广播)");
            for (bind, dest, port, payload) in sent.iter() {
                assert_eq!(*bind, Ipv4Addr::new(192, 168, 1, 2));
                assert!(port == &9 || port == &7);
                assert!(dest == &Ipv4Addr::new(192, 168, 1, 255) || *dest == Ipv4Addr::BROADCAST);
                assert_eq!(payload.len(), 102);
                assert_eq!(&payload[..6], &[0xFF; 6]);
                assert_eq!(&payload[6..12], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
            }
        }
        // 同一目标 10 秒内第二次 → 限流。
        let again = ctrl.wake(TARGET_ID, WolWakeRequest { test: false }).await;
        assert!(matches!(again, Err(WolError::RateLimited(_))), "{again:?}");

        // 等待窗口结束后尝试结果应为 timeout（不伪造成功）。
        tokio::time::sleep(Duration::from_millis(150)).await;
        let attempts = ctrl.attempts().await.unwrap();
        assert_eq!(attempts.attempts.last().unwrap().result, "timeout");
        assert!(ctrl.overview().await.unwrap().targets[0]
            .verified_at_ms
            .is_none());

        // 撤销控制器 → 立即拒绝。
        helper
            .remove_helper_controller(Some(TARGET_ID), CONTROLLER_ID)
            .await
            .unwrap();
        let revoked = helper.handle_wol_rpc(
            "wol/wake",
            CONTROLLER_ID,
            &json!({ "targetNodeId": TARGET_ID, "requestId": "wake-after-revoke" }),
        );
        assert_eq!(revoked.unwrap_err().0, rpc_codes::PERMISSION_DENIED);
    }

    /// 默认 `allow_global_broadcast=false` 时辅助设备只能发子网广播；
    /// 只有显式开启才追加 `255.255.255.255`，避免默认把魔术包发到全物理网段。
    #[tokio::test]
    async fn helper_wake_honors_allow_global_broadcast_flag() {
        let (target, helper, sender, _td, _hd, _cd) = build_nodes();
        helper
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: None,
            })
            .await
            .unwrap();
        target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        let grant = target.create_grant().await.unwrap();
        let payload = decode_wake_link(&grant.link).unwrap();
        helper
            .handle_wol_rpc(
                "wol/register-controller",
                CONTROLLER_ID,
                &json!({
                    "targetNodeId": TARGET_ID,
                    "grantId": payload.grant_id,
                    "grantSecret": payload.grant_secret,
                }),
            )
            .unwrap();
        let wake = helper
            .handle_wol_rpc(
                "wol/wake",
                CONTROLLER_ID,
                &json!({ "targetNodeId": TARGET_ID, "requestId": "wake-default-no-global" }),
            )
            .unwrap();
        assert_eq!(wake["packets"], 6);
        {
            let sent = sender.sent.lock().unwrap();
            assert_eq!(sent.len(), 6, "默认关闭全局广播时每轮只发子网广播");
            for (_, dest, _, _) in sent.iter() {
                assert_eq!(
                    *dest,
                    Ipv4Addr::new(192, 168, 1, 255),
                    "默认不得发送到 255.255.255.255"
                );
            }
        }
        // 直接验证发包函数的开关语义（true → 每轮子网 + 全局各一次）。
        let direct = RecordingSender::default();
        let packets = send_magic_packets(
            &direct,
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(192, 168, 1, 255),
            "AA:BB:CC:DD:EE:FF",
            true,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(packets, 6);
        let sent = direct.sent.lock().unwrap();
        assert_eq!(sent.len(), 12);
        assert_eq!(
            sent.iter()
                .filter(|(_, dest, _, _)| *dest == Ipv4Addr::BROADCAST)
                .count(),
            6
        );
    }

    #[tokio::test]
    async fn wake_marks_online_when_peer_directory_observes_target() {
        let (target, helper, _sender, _td, _hd, _cd) = build_nodes();
        helper
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: None,
            })
            .await
            .unwrap();
        target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        let grant = target.create_grant().await.unwrap();
        let ctrl_dir = temp_dir("ctrl-online");
        let ctrl = LocalWol::with_platform(
            CONTROLLER_ID,
            "laptop",
            &ctrl_dir,
            None,
            controller_platform(),
            Arc::new(RecordingSender::default()),
        );
        ctrl.set_controller(Arc::new(FakeControllerClient {
            helper: helper.clone(),
            caller: CONTROLLER_ID.to_string(),
        }));
        let peers = Arc::new(FakePeers {
            online: Mutex::new(HashSet::from([HELPER_ID.to_string()])),
        });
        ctrl.set_peer_directory(peers.clone());
        ctrl.set_wake_timing(Duration::from_millis(200), Duration::from_millis(10));
        ctrl.import_target(WolImportTargetRequest { link: grant.link })
            .await
            .unwrap();
        let wake = ctrl
            .wake(TARGET_ID, WolWakeRequest { test: true })
            .await
            .unwrap();
        assert!(wake.accepted);
        // 模拟目标重新上线。
        peers.online.lock().unwrap().insert(TARGET_ID.to_string());
        tokio::time::sleep(Duration::from_millis(80)).await;
        let overview = ctrl.overview().await.unwrap();
        assert!(overview.targets[0].verified);
        assert!(overview.targets[0].verified_at_ms.is_some());
        assert_eq!(
            overview.targets[0].last_attempt.as_ref().unwrap().result,
            "online"
        );
    }

    #[tokio::test]
    async fn helper_offline_and_target_online_block_wake() {
        let (target, helper, _sender, _td, _hd, _cd) = build_nodes();
        helper
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: None,
            })
            .await
            .unwrap();
        target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        let grant = target.create_grant().await.unwrap();
        let ctrl_dir = temp_dir("ctrl-offline");
        let ctrl = LocalWol::with_platform(
            CONTROLLER_ID,
            "laptop",
            &ctrl_dir,
            None,
            controller_platform(),
            Arc::new(RecordingSender::default()),
        );
        ctrl.set_controller(Arc::new(FakeControllerClient {
            helper: helper.clone(),
            caller: CONTROLLER_ID.to_string(),
        }));
        ctrl.import_target(WolImportTargetRequest { link: grant.link })
            .await
            .unwrap();
        let peers = Arc::new(FakePeers {
            online: Mutex::new(HashSet::new()),
        });
        ctrl.set_peer_directory(peers.clone());
        let offline = ctrl.wake(TARGET_ID, WolWakeRequest::default()).await;
        assert!(
            matches!(offline, Err(WolError::BadGateway(_))),
            "{offline:?}"
        );
        peers.online.lock().unwrap().insert(TARGET_ID.to_string());
        let online = ctrl.wake(TARGET_ID, WolWakeRequest::default()).await;
        assert!(matches!(online, Err(WolError::Conflict(_))), "{online:?}");
    }

    #[tokio::test]
    async fn wrong_secret_and_mismatched_caller_are_rejected() {
        let (target, helper, _sender, _td, _hd, _cd) = build_nodes();
        helper
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: None,
            })
            .await
            .unwrap();
        target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        let grant = target.create_grant().await.unwrap();
        let mut payload = decode_wake_link(&grant.link).unwrap();
        payload.grant_secret = random_b64(32);
        let bad_link = encode_wake_link(&payload).unwrap();
        let ctrl_dir = temp_dir("ctrl-bad");
        let ctrl = LocalWol::with_platform(
            CONTROLLER_ID,
            "laptop",
            &ctrl_dir,
            None,
            controller_platform(),
            Arc::new(RecordingSender::default()),
        );
        ctrl.set_controller(Arc::new(FakeControllerClient {
            helper: helper.clone(),
            caller: CONTROLLER_ID.to_string(),
        }));
        let bad = ctrl
            .import_target(WolImportTargetRequest { link: bad_link })
            .await;
        assert!(matches!(bad, Err(WolError::Forbidden(_))), "{bad:?}");

        // 目标自报 NodeId 与传输层调用方不一致 → 拒绝。
        let spoof = helper.handle_wol_rpc(
            "wol/register",
            "9999999999999999",
            &json!({
                "targetNodeId": TARGET_ID,
                "alias": "x",
                "mac": "AA:BB:CC:DD:EE:FF",
                "ipv4": "192.168.1.10",
                "prefix": 24,
                "grantId": "wake-grant-spoof",
                "grantHash": "a".repeat(64),
            }),
        );
        assert_eq!(spoof.unwrap_err().0, rpc_codes::PERMISSION_DENIED);
        // 旧凭据（重新生成后）立即失效。
        let old_payload = decode_wake_link(&grant.link).unwrap();
        let _new_grant = target.create_grant().await.unwrap();
        let old = helper.handle_wol_rpc(
            "wol/register-controller",
            CONTROLLER_ID,
            &json!({
                "targetNodeId": TARGET_ID,
                "grantId": old_payload.grant_id,
                "grantSecret": old_payload.grant_secret,
            }),
        );
        assert_eq!(old.unwrap_err().0, rpc_codes::PERMISSION_DENIED);
    }

    #[tokio::test]
    async fn corrupt_store_fails_closed() {
        let helper_dir = temp_dir("helper-corrupt");
        std::fs::write(helper_dir.join(WOL_STORE_FILE), b"{not-json").unwrap();
        let helper = LocalWol::with_platform(
            HELPER_ID,
            "nas",
            &helper_dir,
            None,
            helper_platform(),
            Arc::new(RecordingSender::default()),
        );
        assert!(
            helper_dir.join("wol.json.corrupt").exists(),
            "损坏文件应改名备份"
        );
        let overview = helper.overview().await.unwrap();
        assert!(overview
            .platform_note
            .as_deref()
            .unwrap_or_default()
            .contains("损坏"));
        let wake = helper.handle_wol_rpc(
            "wol/wake",
            CONTROLLER_ID,
            &json!({ "targetNodeId": TARGET_ID }),
        );
        assert_eq!(wake.unwrap_err().0, rpc_codes::STORE_CORRUPT);
        let reg = helper.handle_wol_rpc(
            "wol/register-controller",
            CONTROLLER_ID,
            &json!({ "targetNodeId": TARGET_ID, "grantId": "g", "grantSecret": random_b64(32) }),
        );
        assert_eq!(reg.unwrap_err().0, rpc_codes::STORE_CORRUPT);
    }

    #[tokio::test]
    async fn same_subnet_false_warns_and_no_interface_rejects() {
        let (target, helper, sender, _td, _hd, _cd) = build_nodes();
        helper
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: None,
            })
            .await
            .unwrap();
        target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        let grant = target.create_grant().await.unwrap();
        let payload = decode_wake_link(&grant.link).unwrap();
        let reg = helper
            .handle_wol_rpc(
                "wol/register-controller",
                CONTROLLER_ID,
                &json!({
                    "targetNodeId": TARGET_ID,
                    "grantId": payload.grant_id,
                    "grantSecret": payload.grant_secret,
                }),
            )
            .unwrap();
        assert_eq!(reg["approved"], true);
        // 登记的目标位于不同网段 → register 返回 sameSubnet=false。
        let remote_reg = helper
            .handle_wol_rpc(
                "wol/register",
                TARGET_ID,
                &json!({
                    "targetNodeId": TARGET_ID,
                    "alias": "far",
                    "mac": "AA:BB:CC:DD:EE:FF",
                    "ipv4": "10.9.9.10",
                    "prefix": 24,
                    "grantId": "wake-grant-far",
                    "grantHash": "b".repeat(64),
                }),
            )
            .unwrap();
        assert_eq!(remote_reg["sameSubnet"], false);

        // 没有任何接口的辅助设备 → same_subnet_required。
        let no_if_dir = temp_dir("helper-noif");
        let no_if = LocalWol::with_platform(
            HELPER_ID,
            "nas",
            &no_if_dir,
            None,
            Arc::new(FakePlatform {
                name: "linux",
                can_probe: false,
                ifaces: Vec::new(),
                probe: unknown_probe(),
            }),
            Arc::new(RecordingSender::default()),
        );
        no_if
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: None,
            })
            .await
            .unwrap();
        let secret = random_b64(32);
        let hash = grant_hash(&secret).unwrap();
        no_if
            .handle_wol_rpc(
                "wol/register",
                TARGET_ID,
                &json!({
                    "targetNodeId": TARGET_ID,
                    "alias": "x",
                    "mac": "AA:BB:CC:DD:EE:FF",
                    "ipv4": "192.168.1.10",
                    "prefix": 24,
                    "grantId": "wake-grant-noif",
                    "grantHash": hash,
                }),
            )
            .unwrap();
        no_if
            .handle_wol_rpc(
                "wol/register-controller",
                CONTROLLER_ID,
                &json!({
                    "targetNodeId": TARGET_ID,
                    "grantId": "wake-grant-noif",
                    "grantSecret": secret,
                }),
            )
            .unwrap();
        let err = no_if
            .handle_wol_rpc(
                "wol/wake",
                CONTROLLER_ID,
                &json!({ "targetNodeId": TARGET_ID }),
            )
            .unwrap_err();
        assert_eq!(err.0, rpc_codes::SUBNET_REQUIRED);
        assert!(sender.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn helper_disabled_and_local_test_send() {
        let (target, helper, _sender, _td, _hd, _cd) = build_nodes();
        target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        let grant = target.create_grant().await.unwrap();
        let payload = decode_wake_link(&grant.link).unwrap();
        helper
            .handle_wol_rpc(
                "wol/register-controller",
                CONTROLLER_ID,
                &json!({
                    "targetNodeId": TARGET_ID,
                    "grantId": payload.grant_id,
                    "grantSecret": payload.grant_secret,
                }),
            )
            .unwrap();
        let disabled = helper
            .handle_wol_rpc(
                "wol/wake",
                CONTROLLER_ID,
                &json!({ "targetNodeId": TARGET_ID }),
            )
            .unwrap_err();
        assert_eq!(disabled.0, rpc_codes::HELPER_DISABLED);

        let target_sender = Arc::new(RecordingSender::default());
        let local_dir = temp_dir("local-send");
        let local = LocalWol::with_platform(
            TARGET_ID,
            "home-win11",
            &local_dir,
            None,
            target_platform(),
            target_sender.clone(),
        );
        local.set_round_delay(Duration::from_millis(0));
        let resp = local
            .test_send(WolTestSendRequest {
                interface_id: Some("Ethernet".into()),
                mac: "aa-bb-cc-dd-ee-ff".into(),
            })
            .await
            .unwrap();
        assert!(resp.sent);
        assert_eq!(resp.packets, 6);
        assert_eq!(resp.mac_masked, "AA:BB:**:**:EE:FF");
        assert_eq!(resp.broadcast, "192.168.1.255");
        assert_eq!(target_sender.sent.lock().unwrap().len(), 12);
        // 非法 MAC 拒绝。
        let bad = local
            .test_send(WolTestSendRequest {
                interface_id: None,
                mac: "01:00:5E:00:00:01".into(),
            })
            .await;
        assert!(matches!(bad, Err(WolError::BadRequest(_))));
    }

    #[tokio::test]
    async fn target_enable_requires_hardware_confirmation_when_probe_unknown() {
        let dir = temp_dir("unknown-probe");
        let node = LocalWol::with_platform(
            TARGET_ID,
            "home-win11",
            &dir,
            None,
            Arc::new(FakePlatform {
                name: "windows",
                can_probe: true,
                ifaces: vec![iface(
                    "Ethernet",
                    "AA:BB:CC:DD:EE:FF",
                    "192.168.1.10",
                    24,
                    true,
                )],
                probe: unknown_probe(),
            }),
            Arc::new(RecordingSender::default()),
        );
        let err = node
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: false,
                alias: None,
            })
            .await;
        assert!(matches!(err, Err(WolError::BadRequest(_))), "{err:?}");
        // 非 Windows 被控端直接拒绝。
        let dir2 = temp_dir("linux-target");
        let linux = LocalWol::with_platform(
            TARGET_ID,
            "linux-box",
            &dir2,
            None,
            helper_platform(),
            Arc::new(RecordingSender::default()),
        );
        let err = linux
            .target_enable(WolTargetEnableRequest {
                interface_id: "eth0".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await;
        assert!(matches!(err, Err(WolError::BadRequest(_))), "{err:?}");
    }

    #[tokio::test]
    async fn probe_records_unknown_without_counting_as_pass() {
        let dir = temp_dir("probe");
        let node = LocalWol::with_platform(
            TARGET_ID,
            "home-win11",
            &dir,
            None,
            Arc::new(FakePlatform {
                name: "windows",
                can_probe: true,
                ifaces: vec![iface(
                    "Ethernet",
                    "AA:BB:CC:DD:EE:FF",
                    "192.168.1.10",
                    24,
                    true,
                )],
                probe: unknown_probe(),
            }),
            Arc::new(RecordingSender::default()),
        );
        let result = node
            .probe(WolProbeRequest {
                interface_id: "Ethernet".into(),
            })
            .await
            .unwrap();
        assert_eq!(result.overall, WolOverall::Unknown);
        assert_eq!(result.magic_packet.state, WolCheckState::Unknown);
        assert!(result
            .commands
            .fix_powercfg
            .contains("powercfg /deviceenablewake"));
        let overview = node.overview().await.unwrap();
        assert_eq!(
            overview.interfaces[0].wol.as_ref().unwrap().overall,
            WolOverall::Unknown
        );
    }

    #[test]
    fn mac_normalization_and_validation() {
        assert_eq!(
            normalize_mac("AA:BB:CC:DD:EE:FF").unwrap(),
            "AA:BB:CC:DD:EE:FF"
        );
        assert_eq!(
            normalize_mac("aa-bb-cc-dd-ee-ff").unwrap(),
            "AA:BB:CC:DD:EE:FF"
        );
        assert_eq!(normalize_mac("aabbccddeeff").unwrap(), "AA:BB:CC:DD:EE:FF");
        assert!(
            normalize_mac("01:00:5E:00:00:01").is_err(),
            "组播地址必须拒绝"
        );
        assert!(normalize_mac("00:00:00:00:00:00").is_err(), "全零必须拒绝");
        assert!(
            normalize_mac("FF:FF:FF:FF:FF:FF").is_err(),
            "广播地址必须拒绝"
        );
        assert!(normalize_mac("AA:BB:CC:DD:EE").is_err());
        assert!(normalize_mac("GG:BB:CC:DD:EE:FF").is_err());
        assert_eq!(mask_mac("AA:BB:CC:DD:EE:FF"), "AA:BB:**:**:EE:FF");
    }

    #[test]
    fn magic_packet_layout() {
        let packet = build_magic_packet("AA:BB:CC:DD:EE:FF").unwrap();
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(
                &packet[6 + i * 6..6 + (i + 1) * 6],
                &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
            );
        }
        assert!(build_magic_packet("not-a-mac").is_err());
    }

    #[test]
    fn broadcast_calculation() {
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(192, 168, 1, 10), 24).unwrap(),
            Ipv4Addr::new(192, 168, 1, 255)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 1, 2, 3), 16).unwrap(),
            Ipv4Addr::new(10, 1, 255, 255)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(192, 168, 1, 10), 31).unwrap(),
            Ipv4Addr::BROADCAST
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(192, 168, 1, 10), 32).unwrap(),
            Ipv4Addr::BROADCAST
        );
        assert!(subnet_broadcast(Ipv4Addr::new(192, 168, 1, 10), 33).is_err());
    }

    #[test]
    fn wake_link_round_trip_and_strict_parsing() {
        let payload = WakeLinkPayload {
            v: 1,
            target_node_id: TARGET_ID.into(),
            target_alias: "home-win11".into(),
            mac: "AA:BB:CC:DD:EE:FF".into(),
            helper_node_id: HELPER_ID.into(),
            grant_id: "wake-grant-abc".into(),
            grant_secret: random_b64(32),
        };
        let link = encode_wake_link(&payload).unwrap();
        assert_eq!(decode_wake_link(&link).unwrap(), payload);
        // 旧入网链接前缀必须拒绝。
        assert!(decode_wake_link("mobihop://join/v1/AAAA").is_err());
        assert!(decode_wake_link(&format!("{WAKE_LINK_PREFIX}not base64!")).is_err());
        assert!(decode_wake_link(&format!("{WAKE_LINK_PREFIX}{}", "A".repeat(5000))).is_err());
        let mut wrong_version = payload.clone();
        wrong_version.v = 2;
        let link = encode_wake_link(&wrong_version).unwrap();
        assert!(decode_wake_link(&link).unwrap_err().contains("版本"));
        let mut multicast = payload.clone();
        multicast.mac = "01:BB:CC:DD:EE:FF".into();
        let link = encode_wake_link(&multicast).unwrap();
        assert!(decode_wake_link(&link).is_err());
        let mut self_helper = payload.clone();
        self_helper.helper_node_id = TARGET_ID.into();
        let link = encode_wake_link(&self_helper).unwrap();
        assert!(decode_wake_link(&link).is_err());
        let mut short_secret = payload.clone();
        short_secret.grant_secret = random_b64(16);
        let link = encode_wake_link(&short_secret).unwrap();
        assert!(decode_wake_link(&link).is_err());
    }

    #[tokio::test]
    async fn store_is_atomic_and_never_exposes_secret_in_overview() {
        let (target, helper, _sender, td, hd, _cd) = build_nodes();
        helper
            .helper_config(WolHelperConfigRequest {
                enabled: true,
                interface_name: None,
                allow_global_broadcast: None,
            })
            .await
            .unwrap();
        target
            .target_enable(WolTargetEnableRequest {
                interface_id: "Ethernet".into(),
                helper_node_id: HELPER_ID.into(),
                hardware_confirmed: true,
                alias: None,
            })
            .await
            .unwrap();
        let _grant = target.create_grant().await.unwrap();
        let store_path = td.join(WOL_STORE_FILE);
        let stored: Value = serde_json::from_slice(&std::fs::read(&store_path).unwrap()).unwrap();
        assert_eq!(stored["version"], 1);
        let secret = stored["target"]["grantSecret"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!secret.is_empty());
        let overview_json = serde_json::to_string(&target.overview().await.unwrap()).unwrap();
        assert!(!overview_json.contains(&secret));
        // 辅助设备存储只有 hash，没有 secret。
        let helper_store = std::fs::read_to_string(hd.join(WOL_STORE_FILE)).unwrap();
        assert!(!helper_store.contains(&secret));
        assert!(helper_store.contains("grantHash"));
        // 临时文件已被替换，不留 .tmp-*。
        let leftovers: Vec<_> = std::fs::read_dir(&td)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn method_not_found_maps_to_old_helper_message() {
        let err = LocalWol::map_rpc_error(WolRpcError::new(
            rpc_codes::METHOD_NOT_FOUND,
            "method not found",
        ));
        assert!(matches!(err, WolError::BadGateway(_)));
        assert!(err.to_string().contains("版本过旧"));
        let rate = LocalWol::map_rpc_error(WolRpcError::new(rpc_codes::RATE_LIMITED, "x"));
        assert!(matches!(rate, WolError::RateLimited(_)));
    }
}
