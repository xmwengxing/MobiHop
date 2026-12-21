//! 由当前节点配置生成 `mobihop://join/v1/...` 邀请链接。
//!
//! 这里的载荷格式必须与 `mobihop-cli/src/join.rs` 保持一致；GUI 只负责触发
//! 生成与展示，不能在前端自己拼接一个看似可用的假链接。
//!
//! **安全边界**：join URI 内含网络 PSK，等价于入网凭据。生成接口必须显式确认，
//! 返回值不得缓存，也不得写入日志 / 审计。
//!
//! **单机也能生成邀请**：新装机器的配置里没有任何 Seed / 盲中继，原实现会直接报错
//! “配置中没有可分享的盲中继或 Seed”，于是「两台设备组网」连第一步都走不通。
//! 现在没有引导节点时把**本机**写成唯一的 Seed（真实监听地址 + 本机 NodeId +
//! 身份公钥），被邀请方直连本机建立加密链路；同时给出一个不冲突的虚拟 IPv4 建议
//! （邀请者 .1 → 建议 .2），避免两台机器都用同一个 `10.77.0.1`。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use mhop_rpc::config::NodeInvite;
use serde::{Deserialize, Serialize};

use crate::config::Config;

const JOIN_URI_PREFIX: &str = "mobihop://join/v1/";
const JOIN_VERSION: u8 = 1;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// 默认有效期（命令行 / 未接入会话账本时沿用 24 小时）。
pub(crate) const INVITE_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct InvitePayload {
    v: u8,
    network_name: String,
    psk: String,
    relays: Vec<InviteRelay>,
    seeds: Vec<InviteSeed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suggested_ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exp: Option<u64>,
    /// N3：邀请会话 id（8 位 hex）。旧链接没有该字段，仍可正常入网。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
    /// ADR-0022：本网络签发者公钥（十六进制，64 字符）。
    ///
    /// **入网信任锚**：被邀请方据此验收设备凭据与吊销列表。
    /// `skip_serializing_if` 保证旧链接（无该键）**逐字节不变**，仍可正常入网 ——
    /// 那种情况下按「纯 PSK」处理（无按设备吊销能力）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    /// R8-P1：可选 Cloudflare 边缘房间基址（仅公开域名，绝不含监测令牌）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edge_url: Option<String>,
    /// D5：官方默认盲中继模式标记（`"official"`）。旧节点不识别该字段，提示升级；
    /// 官方模式下**不写** `edge_url`，邀请链接零明文域名泄露。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edge_mode: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct InviteRelay {
    addr: String,
    node_id: String,
    blind: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct InviteSeed {
    addr: String,
    node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_pubkey: Option<String>,
}

/// 解析后的邀请链接（不含 CLI 的 UI 字段，只保留入网所需内容）。
///
/// **安全边界**：`psk` 是凭据本体，只在内存中使用，不写日志、不回显。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinLink {
    pub network_name: String,
    pub psk: String,
    pub seeds: Vec<JoinLinkSeed>,
    pub relays: Vec<JoinLinkRelay>,
    pub suggested_ipv4: Option<String>,
    pub expires_at_ms: Option<u64>,
    /// 生成该链接的邀请会话 id（用于「断开邀请」的会话归属；旧链接为 `None`）。
    pub session_id: Option<String>,
    /// ADR-0022：本网络签发者公钥（十六进制）；旧链接为 `None`（按纯 PSK 处理）。
    pub issuer_pubkey: Option<String>,
    /// R8-P1：可选 Cloudflare 边缘房间基址（不含监测令牌）。
    pub edge_url: Option<String>,
    /// D5：官方默认盲中继模式标记（`"official"`）；未知值在解码时提示升级。
    pub edge_mode: Option<String>,
}

/// 邀请里的一个 Seed（信任锚）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinLinkSeed {
    pub addr: String,
    pub node_id: String,
    pub identity_pubkey: Option<String>,
}

/// 邀请里的一个盲中继。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinLinkRelay {
    pub addr: String,
    pub node_id: String,
    pub blind: bool,
}

// 解码限制：与 CLI `join.rs` 保持一致（抵御畸形 / 超大载荷 DoS）。
const MAX_URI_CHARS: usize = 8192;
const MAX_DECODED_BYTES: usize = 16 * 1024;
const MAX_NETWORK_NAME: usize = 128;
const MAX_PSK: usize = 1024;
const MAX_ADDR: usize = 128;
const MAX_NODE_ID: usize = 64;
const MAX_PUBKEY: usize = 256;
const MAX_GUIDES: usize = 16;

/// 解码 `mobihop://join/v1/...`（与 CLI `mobihop join` 完全同一格式）。
pub fn decode_join_uri(uri: &str) -> Result<JoinLink, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    decode_join_uri_at(uri, now)
}

/// 按给定时间解码邀请链接（便于确定性单测）。
pub fn decode_join_uri_at(uri: &str, now_secs: u64) -> Result<JoinLink, String> {
    let uri = uri.trim();
    if !uri.starts_with(JOIN_URI_PREFIX) {
        return Err("邀请链接格式不正确：应以 mobihop://join/v1/ 开头".into());
    }
    if uri.len() > MAX_URI_CHARS {
        return Err(format!(
            "邀请链接过长（{} > {MAX_URI_CHARS}），已拒绝",
            uri.len()
        ));
    }
    let encoded = &uri[JOIN_URI_PREFIX.len()..];
    if encoded.is_empty() {
        return Err("邀请链接载荷为空".into());
    }
    let json = b64url_decode(encoded).map_err(|e| format!("邀请链接解码失败：{e}"))?;
    if json.len() > MAX_DECODED_BYTES {
        return Err("邀请载荷过大，已拒绝".into());
    }
    let payload: InvitePayload =
        serde_json::from_slice(&json).map_err(|_| "邀请载荷解析失败（字段缺失或类型不符）")?;
    if payload.v != JOIN_VERSION {
        return Err(format!(
            "邀请链接版本不符：期望 v{JOIN_VERSION}，实际 v{}",
            payload.v
        ));
    }
    if payload.network_name.trim().is_empty() {
        return Err("邀请里的网络名为空".into());
    }
    if payload.network_name.len() > MAX_NETWORK_NAME {
        return Err("邀请里的网络名过长".into());
    }
    if payload.psk.is_empty() {
        return Err("邀请里的入网凭据为空".into());
    }
    if payload.psk.len() > MAX_PSK {
        return Err("邀请里的入网凭据过长".into());
    }
    if payload.relays.len() > MAX_GUIDES || payload.seeds.len() > MAX_GUIDES {
        return Err("邀请里的 Seed / 中继数量超过上限".into());
    }
    // D5：只认识 `official`；未知模式提示升级（不能静默忽略，否则对端会以为已启用官方中继）。
    let edge_mode = match payload.edge_mode.as_deref().map(str::trim) {
        None | Some("") => None,
        Some("official") => Some("official".to_string()),
        Some("custom") => Some("custom".to_string()),
        Some(other) => {
            return Err(format!(
                "邀请链接使用了当前版本不支持的边缘模式「{other}」，请升级 MobiHop 后再入网"
            ))
        }
    };
    let has_edge_guide = payload
        .edge_url
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || edge_mode.is_some();
    if payload.relays.is_empty() && payload.seeds.is_empty() && !has_edge_guide {
        return Err("邀请链接缺少引导节点：至少需要 1 个 Seed、盲中继或边缘房间地址".into());
    }
    if let Some(exp) = payload.exp {
        if now_secs >= exp {
            return Err("邀请链接已过期；请在原设备重新生成".into());
        }
    }
    if let Some(ip) = &payload.suggested_ipv4 {
        ip.parse::<ipnet::IpNet>()
            .map_err(|_| format!("邀请里的虚拟 IPv4 不合法：{ip}"))?;
    }

    let mut seeds = Vec::with_capacity(payload.seeds.len());
    for seed in payload.seeds {
        if seed.addr.len() > MAX_ADDR || seed.node_id.len() > MAX_NODE_ID {
            return Err("邀请里的 Seed 字段过长".into());
        }
        seed.addr
            .parse::<SocketAddr>()
            .map_err(|_| format!("邀请里的 Seed 地址不合法：{}", seed.addr))?;
        crate::config::parse_node_id(&seed.node_id)
            .map_err(|e| format!("邀请里的 Seed 节点 ID 不合法：{e}"))?;
        if let Some(pk) = &seed.identity_pubkey {
            if pk.len() > MAX_PUBKEY {
                return Err("邀请里的身份公钥过长".into());
            }
            crate::config::parse_hex_array::<32>(pk)
                .map_err(|e| format!("邀请里的身份公钥不合法：{e}"))?;
        }
        seeds.push(JoinLinkSeed {
            addr: seed.addr,
            node_id: seed.node_id,
            identity_pubkey: seed.identity_pubkey,
        });
    }
    let mut relays = Vec::with_capacity(payload.relays.len());
    for relay in payload.relays {
        if relay.addr.len() > MAX_ADDR || relay.node_id.len() > MAX_NODE_ID {
            return Err("邀请里的中继字段过长".into());
        }
        // N2：`域名:端口` 合法；空的 node_id 表示由接收方自动发现（盲中继）。
        crate::bootstrap::parse_host_port(&relay.addr)
            .map_err(|e| format!("邀请里的中继地址不合法（{}）：{e}", relay.addr))?;
        if relay.node_id.trim().is_empty() {
            if !relay.blind {
                return Err("邀请里的非盲中继必须带节点 ID".into());
            }
        } else {
            crate::config::parse_node_id(&relay.node_id)
                .map_err(|e| format!("邀请里的中继节点 ID 不合法：{e}"))?;
        }
        relays.push(JoinLinkRelay {
            addr: relay.addr,
            node_id: relay.node_id,
            blind: relay.blind,
        });
    }

    if let Some(sid) = &payload.sid {
        if sid.is_empty() || sid.len() > 32 || !sid.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("邀请里的会话 id 不合法".into());
        }
    }

    if let Some(issuer) = &payload.issuer {
        if issuer.len() > MAX_PUBKEY {
            return Err("邀请里的签发者公钥过长".into());
        }
        crate::config::parse_hex_array::<32>(issuer)
            .map_err(|e| format!("邀请里的签发者公钥不合法：{e}"))?;
    }

    let edge_url = match payload.edge_url {
        Some(raw) if !raw.trim().is_empty() => {
            if raw.len() > MAX_ADDR {
                return Err("邀请里的边缘房间地址过长".into());
            }
            let normalized = crate::edge_room::normalize_base_url(raw.trim())
                .map_err(|e| format!("邀请里的边缘房间地址不合法：{e}"))?;
            Some(normalized)
        }
        _ => None,
    };
    if edge_mode.as_deref() == Some("custom") && edge_url.is_none() {
        return Err("邀请链接声明了自定义边缘模式，但缺少边缘房间地址".into());
    }

    Ok(JoinLink {
        network_name: payload.network_name,
        psk: payload.psk,
        seeds,
        relays,
        suggested_ipv4: payload.suggested_ipv4,
        expires_at_ms: payload.exp.map(|s| s.saturating_mul(1000)),
        session_id: payload.sid,
        issuer_pubkey: payload.issuer,
        edge_url,
        edge_mode,
    })
}

/// base64url（无 `=` 填充）解码；拒绝填充与非字母表字符。
fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err("长度非法（mod 4 == 1）".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in bytes {
        let v = val(c).ok_or_else(|| "含非法字符或填充".to_string())?;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("非规范编码（尾部残留位非零）".into());
    }
    Ok(out)
}

/// 生成与 CLI `mobihop invite` 兼容的邀请链接。
pub fn build_node_invite(config: &Config) -> Result<NodeInvite, String> {
    build_node_invite_with_used(config, &[])
}

/// 同 [`build_node_invite`]，但会把**已知已占用的虚拟 IP** 传给地址分配器。
///
/// `used_virtual_ips` 来自运行中的节点（控制 API 的邻居视图），因此从同一台设备
/// 邀请第 3、4 台时不会重复建议 `.2`。
pub fn build_node_invite_with_used(
    config: &Config,
    used_virtual_ips: &[String],
) -> Result<NodeInvite, String> {
    build_node_invite_with_options(config, used_virtual_ips, None, INVITE_TTL_SECS)
}

/// N3：带**邀请会话 id** 与自定义有效期的邀请链接。
///
/// `session_id` 会写进载荷的 `sid`，接收方入网时把它记进临时档案，邀请者据此
/// 把「后来出现的那台设备」归到这次临时协助里。`ttl_secs = 0` 表示**永久有效**；
/// 其它值夹到 [5 分钟, 24 小时]。
pub fn build_node_invite_with_options(
    config: &Config,
    used_virtual_ips: &[String],
    session_id: Option<&str>,
    ttl_secs: u64,
) -> Result<NodeInvite, String> {
    if let Some(sid) = session_id {
        if sid.is_empty() || sid.len() > 32 || !sid.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("邀请会话 id 不合法（只允许字母数字，最多 32 字符）".into());
        }
    }
    if config.network_name.trim().is_empty() {
        return Err("配置 network_name 为空，无法生成邀请链接".into());
    }
    if config.psk.is_empty() {
        return Err("配置 psk 为空，无法生成邀请链接".into());
    }

    let mut seen_relays = HashSet::new();
    let mut relays = Vec::new();
    for relay in &config.relays {
        if !relay.blind {
            continue;
        }
        let key = (relay.addr.to_string(), relay.node_id.clone());
        if seen_relays.insert(key.clone()) {
            relays.push(InviteRelay {
                addr: key.0,
                node_id: key.1,
                blind: true,
            });
        }
    }

    let mut seen_seeds = HashSet::new();
    let mut seeds = Vec::new();
    for seed in &config.seeds {
        let key = (seed.addr.to_string(), seed.node_id.clone());
        if seen_seeds.insert(key.clone()) {
            seeds.push(InviteSeed {
                addr: key.0,
                node_id: key.1,
                identity_pubkey: seed.identity_pubkey.clone(),
            });
        }
    }

    // 仅当既无 UDP 中继、又无 Seed、又无 WSS 边缘房间时，才把本机作为默认 Seed（同局域网直连入网）。
    // 已配置 WSS 边缘房间时不再强行塞入本机局域网 Seed，避免前端误显为「1 Seed / 0 盲中继」。
    let edge_mode = config.edge.as_ref().map(|e| e.edge_mode());
    let edge_url = config
        .edge
        .as_ref()
        .filter(|e| e.edge_mode() == crate::config::EdgeMode::Custom)
        .map(|e| e.url.clone());
    // custom 保持旧载荷（不写 edge_mode，保证旧链接逐字节兼容）；官方模式只写模式标记。
    let edge_payload_mode = edge_mode
        .filter(|mode| *mode == crate::config::EdgeMode::Official)
        .map(|mode| mode.as_str().to_string());
    if relays.is_empty() && seeds.is_empty() && edge_mode.is_none() && edge_url.is_none() {
        seeds.push(self_seed(config)?);
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let exp = if ttl_secs == 0 {
        None
    } else {
        Some(now.saturating_add(ttl_secs.clamp(300, 24 * 60 * 60)))
    };
    let payload = InvitePayload {
        v: JOIN_VERSION,
        network_name: config.network_name.clone(),
        psk: config.psk.clone(),
        relays,
        seeds,
        // 不复用邀请者或已知节点的虚拟 IP：在同一子网里挑最小的空闲主机号。
        // 必须是 CIDR（`10.77.0.2/24`）：join 端直接把它写进 virtual_ipv4。
        suggested_ipv4: suggest_ipv4(config, used_virtual_ips),
        exp,
        sid: session_id.map(str::to_string),
        // ADR-0022：签发者公钥（入网信任锚）。**只读、不生成** —— 邀请是只读动作，
        // 不该在源码树 / 任意 `data_dir` 留下密钥文件（实测：测试用相对
        // `data_dir` 时曾把 `issuer.key` 写进 `crates/`）。节点启动装配时才生成签发者密钥。
        // 没有密钥时退化为「纯 PSK 链接」（旧行为，仍可组网，只是没有按设备吊销能力）。
        issuer: crate::device_admission::load_issuer(&config.data_dir).map(|k| {
            k.public()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }),
        edge_url,
        edge_mode: edge_payload_mode,
    };
    let json = serde_json::to_vec(&payload).map_err(|e| format!("序列化邀请载荷失败: {e}"))?;
    Ok(NodeInvite {
        uri: format!("{JOIN_URI_PREFIX}{}", b64url_encode(&json)),
        network_name: config.network_name.clone(),
        blind_relay_count: payload.relays.len(),
        seed_count: payload.seeds.len(),
        edge_room_count: usize::from(
            payload.edge_url.is_some() || payload.edge_mode.as_deref() == Some("official"),
        ),
        edge_url: payload.edge_url.clone(),
        edge_mode: payload.edge_mode.clone(),
        expires_at_ms: exp.map(|seconds| seconds.saturating_mul(1000)),
        session_id: session_id.map(str::to_string),
        warning: "邀请链接内含网络 PSK，等价于入网凭据；仅通过端到端加密的安全渠道传递，泄露后需轮换 PSK。".into(),
    })
}

/// 构造「本机作为 Seed」的邀请条目。
///
/// 优先使用明确配置的 IPv4；通配监听时从可用网卡中选择，并保留实际监听端口。
fn self_seed(config: &Config) -> Result<InviteSeed, String> {
    // 先校验监听地址（错误信息比“身份未生成”更贴近用户要改的配置项）。
    let addr = SocketAddr::new(local_reachable_ipv4(config)?, config.listen.port());
    let paths = crate::keystore::key_paths(&config.data_dir);
    if !paths[0].exists() {
        return Err(format!(
            "节点身份尚未生成（{}）；请先启动一次服务再生成邀请",
            paths[0].display()
        ));
    }
    let (identity, _) = crate::keystore::load_or_generate(&config.data_dir)
        .map_err(|e| format!("读取本机身份失败: {e}"))?;
    Ok(InviteSeed {
        addr: addr.to_string(),
        node_id: identity.node_id().to_string(),
        identity_pubkey: Some(
            identity
                .public()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        ),
    })
}

/// N3：邀请链接里实际携带的引导地址（WSS 边缘房间 → 首个 UDP 中继 → 首个 Seed → 本机）。
///
/// 只用于控制面回显「邀请发往哪里」，不是秘密；失败原因与生成邀请一致。
pub fn invite_guide_addr(config: &Config) -> Result<String, String> {
    if let Some(edge) = config.edge.as_ref() {
        if edge.edge_mode() == crate::config::EdgeMode::Official {
            // 官方模式不暴露域名。
            return Ok("official".to_string());
        }
        let trimmed = edge.url.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(relay) = config.relays.first() {
        return Ok(relay.addr.raw().to_string());
    }
    if let Some(seed) = config.seeds.first() {
        return Ok(seed.addr.raw().to_string());
    }
    Ok(self_seed(config)?.addr)
}

/// 本机可被对端访问的 IPv4。
fn local_reachable_ipv4(config: &Config) -> Result<IpAddr, String> {
    let listen = config.listen.ip();
    match listen {
        ip if ip.is_loopback() => {
            return Err(format!(
                "listen 绑定在回环地址 ({ip})：其他设备无法连接；请把 node.toml 的 listen 改为 0.0.0.0:{}",
                config.listen.port()
            ));
        }
        IpAddr::V4(ip) if !ip.is_unspecified() => return Ok(ip.into()),
        IpAddr::V6(ip) if !ip.is_unspecified() => {
            return Err(format!(
                "listen 只绑定在 IPv6 ({ip})：请把 listen 改为 0.0.0.0:{} 后再生成邀请",
                config.listen.port()
            ));
        }
        _ => {}
    }
    let snapshot = crate::network::host_network_snapshot();
    let preferred = crate::network::route_source_ip(SocketAddr::from(([203, 0, 113, 1], 9)));
    crate::network::reachable_interface_ips(&snapshot, &config.interface_name, preferred)
        .into_iter()
        .find(IpAddr::is_ipv4)
        .ok_or_else(|| "无法确定本机可被访问的 IPv4：请把 listen 写成具体的局域网地址（如 192.168.1.10:52018）后再生成邀请".into())
}

/// 建议给被邀请方的虚拟 IPv4：同一子网里取最小的**未被占用**主机号。
///
/// - `used` 里的项可以是 `10.77.0.3` 或 `10.77.0.3/24`（CIDR 形式统一忽略前缀）；
/// - 本机地址永远算占用；
/// - 扫描上限 254 个候选，避免对 `/8` 之类的巨大子网做无界循环；
/// - 没有 IPv4 配置时返回 `None`（IPv6-only 网络不猜地址）。
fn suggest_ipv4(config: &Config, used: &[String]) -> Option<String> {
    let net = config.virtual_ipv4?;
    let net = match net {
        ipnet::IpNet::V4(net) => net,
        ipnet::IpNet::V6(_) => return None,
    };
    let prefix = net.prefix_len();
    // /31、/32 没有可分配的主机号。
    if prefix >= 31 {
        return None;
    }
    let local = u32::from(net.addr());
    let mask = u32::MAX << (32 - prefix);
    let base = local & mask;
    let mut taken: HashSet<u32> = HashSet::new();
    taken.insert(local);
    for entry in used {
        let raw = entry.split('/').next().unwrap_or(entry).trim();
        if let Ok(ip) = raw.parse::<Ipv4Addr>() {
            if net.contains(&ip) {
                taken.insert(u32::from(ip));
            }
        }
    }
    let hosts = (1u64 << (32 - prefix)).saturating_sub(2).min(254) as u32;
    for offset in 1..=hosts {
        let candidate = base.saturating_add(offset);
        if !taken.contains(&candidate) {
            return Some(format!("{}/{}", Ipv4Addr::from(candidate), prefix));
        }
    }
    None
}

/// base64url（无 `=` 填充），与 CLI 编码器一致。
fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        out.push(B64[((n >> 6) & 63) as usize] as char);
        out.push(B64[(n & 63) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(B64[((n >> 18) & 63) as usize] as char);
            out.push(B64[((n >> 12) & 63) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(B64[((n >> 18) & 63) as usize] as char);
            out.push(B64[((n >> 12) & 63) as usize] as char);
            out.push(B64[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PSK_MARKER: &str = "INVITE-PSK-MARKER";

    fn config() -> Config {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mobihop.toml");
        fs::write(
            &path,
            format!(
                r#"network_name = "invite-net"
psk = "{PSK_MARKER}"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.0.1/24"
data_dir = "{}"

[[seeds]]
addr = "203.0.113.10:51820"
node_id = "aabbccddeeff0011"
identity_pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
                dir.path().display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        Config::load(&path).unwrap()
    }

    #[test]
    fn invite_uses_real_join_scheme_and_bootstrap_set() {
        let config = config();
        let invite = build_node_invite(&config).unwrap();
        assert!(invite.uri.starts_with(JOIN_URI_PREFIX));
        assert_eq!(invite.network_name, "invite-net");
        assert_eq!(invite.blind_relay_count, 0);
        assert_eq!(invite.seed_count, 1);
        assert!(invite.expires_at_ms.unwrap() > 0);
        assert!(invite.warning.contains("PSK"));
        assert!(!invite.uri.contains(PSK_MARKER), "PSK 不应以明文出现在 URI");
    }

    #[test]
    fn payload_roundtrips_and_carries_psk_for_join() {
        let config = config();
        let invite = build_node_invite(&config).unwrap();
        let encoded = invite.uri.trim_start_matches(JOIN_URI_PREFIX);
        let json = b64url_decode(encoded).unwrap();
        let payload: InvitePayload = serde_json::from_slice(&json).unwrap();
        assert_eq!(payload.v, JOIN_VERSION);
        assert_eq!(payload.network_name, "invite-net");
        assert_eq!(payload.psk, PSK_MARKER);
        assert_eq!(payload.seeds.len(), 1);
        assert_eq!(payload.seeds[0].node_id, "aabbccddeeff0011");
        assert!(payload.exp.is_some());
    }

    #[test]
    fn single_node_invite_uses_itself_as_seed_and_suggests_next_ip() {
        let mut config = config();
        config.seeds.clear();
        // 真实身份（运行中的节点必有），但只写临时数据目录。
        crate::keystore::load_or_generate(&config.data_dir).unwrap();
        // 固定一个非回环监听地址，避免单测依赖本机网络环境。
        config.listen = "192.0.2.10:51820".parse().unwrap();
        let invite = build_node_invite(&config).expect("单机也必须能生成邀请");
        assert_eq!(invite.seed_count, 1, "应把本机写成唯一 Seed");

        let encoded = invite.uri.trim_start_matches(JOIN_URI_PREFIX);
        let payload: InvitePayload =
            serde_json::from_slice(&b64url_decode(encoded).unwrap()).unwrap();
        assert_eq!(payload.seeds[0].addr, "192.0.2.10:51820");
        assert!(payload.seeds[0]
            .identity_pubkey
            .as_deref()
            .is_some_and(|p| p.len() == 64));
        // 邀请者 10.77.0.1 → 建议 10.77.0.2（CIDR，join 直接采用）；同一网络名 / PSK。
        assert_eq!(payload.suggested_ipv4.as_deref(), Some("10.77.0.2/24"));
        assert_eq!(payload.psk, PSK_MARKER);
        assert_eq!(payload.network_name, "invite-net");
    }

    #[test]
    fn session_id_and_ttl_roundtrip_and_clamp() {
        let config = config();
        let invite = build_node_invite_with_options(&config, &[], Some("a1b2c3d4"), 60).unwrap();
        assert_eq!(invite.session_id.as_deref(), Some("a1b2c3d4"));
        let link = decode_join_uri(&invite.uri).unwrap();
        assert_eq!(link.session_id.as_deref(), Some("a1b2c3d4"));
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ttl_ms = link.expires_at_ms.unwrap().saturating_sub(now_ms);
        // 60s 被夹到 5 分钟下限。
        assert!(
            (240_000..=305_000).contains(&ttl_ms),
            "TTL 应夹到 5 分钟下限，实际 {ttl_ms}ms"
        );

        let err = build_node_invite_with_options(&config, &[], Some("bad id"), 300).unwrap_err();
        assert!(err.contains("会话 id"), "{err}");
    }

    #[test]
    fn permanent_invite_has_no_expiry_in_payload() {
        let config = config();
        let invite = build_node_invite_with_options(&config, &[], Some("deadbeef"), 0).unwrap();
        assert!(invite.expires_at_ms.is_none(), "永久邀请不应返回过期时间");
        let link = decode_join_uri(&invite.uri).unwrap();
        assert!(link.expires_at_ms.is_none(), "永久邀请的载荷不应写 exp");
        let encoded = invite.uri.trim_start_matches(JOIN_URI_PREFIX);
        let payload: InvitePayload =
            serde_json::from_slice(&b64url_decode(encoded).unwrap()).unwrap();
        assert!(payload.exp.is_none(), "永久邀请的载荷不应带 exp 字段");
        assert_eq!(payload.sid.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn legacy_invite_without_sid_still_decodes() {
        let config = config();
        let invite = build_node_invite(&config).unwrap();
        assert!(invite.session_id.is_none());
        let link = decode_join_uri(&invite.uri).unwrap();
        assert!(link.session_id.is_none(), "旧链接没有 sid 也必须可用");
    }

    #[test]
    fn invite_guide_addr_prefers_relay_then_seed() {
        let mut config = config();
        assert!(invite_guide_addr(&config).unwrap().contains(":"));
        config.relays.push(crate::config::RelayPeer {
            addr: "203.0.113.7:443".parse().unwrap(),
            node_id: String::new(),
            priority: 0,
            blind: true,
            tcp: false,
        });
        assert_eq!(invite_guide_addr(&config).unwrap(), "203.0.113.7:443");
    }

    #[test]
    fn invite_skips_already_used_virtual_ips() {
        let config = config();
        let used = vec!["10.77.0.2".to_string(), "10.77.0.3/24".to_string()];
        let invite = build_node_invite_with_used(&config, &used).unwrap();
        let encoded = invite.uri.trim_start_matches(JOIN_URI_PREFIX);
        let payload: InvitePayload =
            serde_json::from_slice(&b64url_decode(encoded).unwrap()).unwrap();
        assert_eq!(payload.suggested_ipv4.as_deref(), Some("10.77.0.4/24"));
    }

    #[test]
    fn decode_join_uri_roundtrips_and_rejects_expired() {
        let config = config();
        let invite = build_node_invite(&config).unwrap();
        let link = decode_join_uri(&invite.uri).unwrap();
        assert_eq!(link.network_name, "invite-net");
        assert_eq!(link.psk, PSK_MARKER);
        assert_eq!(link.seeds.len(), 1);
        assert_eq!(link.seeds[0].node_id, "aabbccddeeff0011");
        assert!(link.suggested_ipv4.is_some());

        let exp_secs = link.expires_at_ms.unwrap() / 1000;
        let err = decode_join_uri_at(&invite.uri, exp_secs + 1).unwrap_err();
        assert!(err.contains("过期"), "{err}");
        let err = decode_join_uri("https://example.com").unwrap_err();
        assert!(err.contains("mobihop://join/v1/"), "{err}");
    }

    #[test]
    fn loopback_listen_is_an_explicit_error() {
        let mut config = config();
        config.seeds.clear();
        for listen in ["127.0.0.1:51820", "[::1]:51820"] {
            config.listen = listen.parse().unwrap();
            let err = build_node_invite(&config).unwrap_err();
            assert!(err.contains("回环地址"), "{err}");
        }
    }

    #[test]
    fn edge_room_only_invite_reports_edge_count_without_fake_self_seed() {
        let mut config = config();
        config.seeds.clear();
        config.relays.clear();
        config.edge = Some(crate::config::EdgeRoomConfig {
            mode: None,
            url: "wss://relay.example.com".into(),
            connect_ip_mode: None,
            connect_ip: None,
            insecure_skip_verify: false,
        });
        let invite = build_node_invite(&config).unwrap();
        assert_eq!(invite.edge_room_count, 1);
        assert_eq!(invite.edge_url.as_deref(), Some("wss://relay.example.com"));
        assert_eq!(
            invite.seed_count, 0,
            "已有 WSS 边缘房间时不应强塞局域网 self_seed"
        );
        assert_eq!(invite.blind_relay_count, 0);
        assert_eq!(
            invite_guide_addr(&config).unwrap(),
            "wss://relay.example.com"
        );
    }

    #[test]
    fn official_edge_invite_writes_only_mode_marker_without_url() {
        let mut config = config();
        config.seeds.clear();
        config.relays.clear();
        config.edge = Some(crate::config::EdgeRoomConfig {
            mode: Some("official".into()),
            url: String::new(),
            connect_ip_mode: Some("official_auto".into()),
            connect_ip: None,
            insecure_skip_verify: false,
        });
        let invite = build_node_invite(&config).unwrap();
        assert_eq!(invite.edge_room_count, 1);
        assert!(invite.edge_url.is_none(), "官方邀请不得携带明文域名");
        assert_eq!(invite.edge_mode.as_deref(), Some("official"));
        assert_eq!(invite.seed_count, 0, "官方模式不应强塞局域网 self_seed");
        assert_eq!(invite_guide_addr(&config).unwrap(), "official");

        let encoded = invite.uri.trim_start_matches(JOIN_URI_PREFIX);
        let payload: InvitePayload =
            serde_json::from_slice(&b64url_decode(encoded).unwrap()).unwrap();
        assert_eq!(payload.edge_mode.as_deref(), Some("official"));
        assert!(payload.edge_url.is_none());
        let link = decode_join_uri(&invite.uri).unwrap();
        assert_eq!(link.edge_mode.as_deref(), Some("official"));
        assert!(link.edge_url.is_none());
    }

    #[test]
    fn unknown_edge_mode_in_invite_prompts_upgrade() {
        let mut config = config();
        config.edge = Some(crate::config::EdgeRoomConfig {
            mode: Some("official".into()),
            url: String::new(),
            connect_ip_mode: None,
            connect_ip: None,
            insecure_skip_verify: false,
        });
        let invite = build_node_invite(&config).unwrap();
        let encoded = invite.uri.trim_start_matches(JOIN_URI_PREFIX);
        let mut payload: serde_json::Value =
            serde_json::from_slice(&b64url_decode(encoded).unwrap()).unwrap();
        payload["edge_mode"] = serde_json::Value::String("future-mode".into());
        let raw = serde_json::to_vec(&payload).unwrap();
        let uri = format!("{JOIN_URI_PREFIX}{}", b64url_encode(&raw));
        let err = decode_join_uri(&uri).unwrap_err();
        assert!(err.contains("升级"), "{err}");
    }

    #[test]
    fn official_edge_invite_is_accepted_as_guide() {
        // 只有 edge_mode=official、没有 Seed/中继/域名时也必须被接受为合法引导。
        let payload = serde_json::json!({
            "v": 1,
            "network_name": "official-net",
            "psk": PSK_MARKER,
            "relays": [],
            "seeds": [],
            "edge_mode": "official",
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let uri = format!("{JOIN_URI_PREFIX}{}", b64url_encode(&raw));
        let link = decode_join_uri(&uri).unwrap();
        assert_eq!(link.edge_mode.as_deref(), Some("official"));
        assert!(link.edge_url.is_none());
    }

    fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
        fn val(c: u8) -> Option<u32> {
            match c {
                b'A'..=b'Z' => Some((c - b'A') as u32),
                b'a'..=b'z' => Some((c - b'a' + 26) as u32),
                b'0'..=b'9' => Some((c - b'0' + 52) as u32),
                b'-' => Some(62),
                b'_' => Some(63),
                _ => None,
            }
        }
        if input.len() % 4 == 1 {
            return Err("invalid base64url length".into());
        }
        let mut out = Vec::with_capacity(input.len() / 4 * 3);
        for chunk in input.as_bytes().chunks(4) {
            let mut n = 0u32;
            for (i, c) in chunk.iter().enumerate() {
                n |= val(*c).ok_or_else(|| "invalid base64url".to_string())? << (18 - i * 6);
            }
            out.push((n >> 16) as u8);
            if chunk.len() >= 3 {
                out.push((n >> 8) as u8);
            }
            if chunk.len() == 4 {
                out.push(n as u8);
            }
        }
        Ok(out)
    }
}
