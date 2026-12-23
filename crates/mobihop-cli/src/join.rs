//! P3.1 一键入网：`mobihop invite` / `mobihop join <URI>`。
//!
//! 把「网络名 + PSK + 引导节点（盲中继 / seed）」打包成一条
//! `mobihop://join/v1/<base64url(紧凑 JSON)>` 邀请链接；新设备用 `join` 一条命令
//! 生成可运行配置（含身份生成、原子写、0600）。
//!
//! ## 安全模型
//! - **join URI 等价于入网凭据**：载荷内含 `psk`（全网共享密钥）。
//!   泄露 = 任何持有者可未授权加入该网络（ADR-0004 下只能全网轮换 PSK）。
//! - 因此：① `invite` 打印前给出醒目安全提示（仅经端到端加密安全渠道点对点传递，
//!   不贴进公开日志 / issue）；② `--dry-run` 与任何 tracing 日志**绝不**出现完整 URI，
//!   只显示脱敏值（前 4 字符 + 长度）；③ 生成的 TOML 同样含 PSK，Unix 下 0600。
//! - 盲中继（P2.2 / ADR-0009）：`[[relays]] blind=true` 时只写地址 / node_id /
//!   `blind`，**绝不写 `relay_token`**（盲中继由 PSK 派生 room_tag，无需令牌）。
//!
//! ## 无新增外部依赖
//! base64url 编解码手写（见 [`b64url_encode`] / [`b64url_decode`]）；JSON 用
//! 已有的 `serde_json`；TOML 解析用已有的 `toml`。「压缩」= `serde_json::to_vec`
//! 的**紧凑序列化**（无空白），未引入 DEFLATE/zlib（避免新增依赖），未来如需真
//! 压缩可升 `v2`。所有校验均带**长度上限**以抵御畸形 / 超大载荷 DoS。

use std::collections::HashSet;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use mobihop_node::config::{parse_hex_array, parse_node_id};
use mobihop_node::keystore;

/// 协议 magic / scheme（`mobihop://join/`），decode 时首先校验。
const JOIN_MAGIC: &str = "mobihop://join/";
/// 版本段（encode 用；decode 会与载荷内 `v` 双重校验）。
const VERSION_SEG: &str = "v1";
/// 载荷版本（JSON 字段 `v`）。
const JOIN_VERSION: u8 = 1;
/// encode / 脱敏展示用的完整前缀。
const JOIN_URI_PREFIX: &str = "mobihop://join/v1/";
/// base64url 字母表（URL 安全、无 `=` 填充）。
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// ---- 长度 / 数量上限（防 DoS）----
const MAX_URI_CHARS: usize = 8192;
const MAX_DECODED_BYTES: usize = 16 * 1024;
const MAX_NETWORK_NAME: usize = 128;
const MAX_PSK: usize = 1024;
const MAX_ALIAS: usize = 128;
const MAX_ADDR: usize = 128;
const MAX_NODE_ID: usize = 64;
const MAX_PUBKEY: usize = 256;
const MAX_IPV4_CIDR: usize = 64;
const MAX_RELAYS: usize = 16;
const MAX_SEEDS: usize = 16;

/// 未指定建议 IP 时的兜底（**可能与现有节点冲突**，文档建议显式 `--virtual-ipv4`）。
const DEFAULT_VIRTUAL_IPV4: &str = "10.77.0.2/24";
/// 未指定监听地址时的兜底（端口 0 = 系统分配临时端口，避免同机端口冲突）。
const DEFAULT_LISTEN: &str = "0.0.0.0:0";

/* ------------------------------------------------------------------ */
/* 载荷结构（字段名 = URI JSON 字段名，snake_case）                      */
/* ------------------------------------------------------------------ */

/// join URI 解码后的载荷。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinPayload {
    /// 版本（必须为 1）。
    pub v: u8,
    /// 网络名。
    pub network_name: String,
    /// 全网共享密钥（**凭据本体**）。
    pub psk: String,
    /// 引导盲中继（可为空，但需与 `seeds` 至少有一个）。
    #[serde(default)]
    pub relays: Vec<JoinRelay>,
    /// 引导 seed（可为空）。
    #[serde(default)]
    pub seeds: Vec<JoinSeed>,
    /// 给新节点建议的虚拟 IPv4（CIDR）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_ipv4: Option<String>,
    /// 过期 unix 秒（None / 缺省 = 永久）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    /// 可选网络别名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// ADR-0022：网络签发者公钥（load-bearing 入网信任锚，十六进制 64 字符）。
    #[serde(default, rename = "issuer", skip_serializing_if = "Option::is_none")]
    pub issuer_pubkey: Option<String>,
    /// D5：官方默认盲中继模式标记（`"official"`）；未知模式提示升级。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_mode: Option<String>,
    /// 可选 WSS 边缘房间地址（自定义模式；官方模式不写）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_url: Option<String>,
}

/// 一个盲中继引导项。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinRelay {
    pub addr: String,
    pub node_id: String,
    /// 是否零知识盲中继（P2.2）。invite 只产出 `true`。
    pub blind: bool,
}

/// 一个 seed 信任锚引导项。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinSeed {
    pub addr: String,
    pub node_id: String,
    /// 钉住的身份公钥（64 位十六进制，可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_pubkey: Option<String>,
}

/// 读取既有 `node.toml` 时只关心的字段（其余配置键由 serde 忽略，不触发
/// `Config::validate` 的全局副作用）。
#[derive(Deserialize)]
struct InviteSource {
    network_name: String,
    psk: String,
    #[serde(default)]
    seeds: Vec<SourceSeed>,
    #[serde(default)]
    data_dir: Option<String>,
    #[serde(default)]
    trusted_issuer_pubkey: Option<String>,
    #[serde(default)]
    relays: Vec<SourceRelay>,
    #[serde(default)]
    edge: Option<SourceEdge>,
}

#[derive(Deserialize)]
struct SourceEdge {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct SourceSeed {
    addr: String,
    node_id: String,
    #[serde(default)]
    identity_pubkey: Option<String>,
}

#[derive(Deserialize)]
struct SourceRelay {
    addr: String,
    node_id: String,
    #[serde(default)]
    blind: bool,
}

/* ------------------------------------------------------------------ */
/* CLI 参数（由 main.rs 填好默认值后传入）                               */
/* ------------------------------------------------------------------ */

/// `mobihop invite` 的已解析参数。
pub struct InviteOpts {
    pub config: PathBuf,
    /// 原始 `--blind-relay <ADDR>=<NODE_ID>`（可重复）。
    pub blind_relays: Vec<String>,
    /// 原始 `--seed <ADDR>=<NODE_ID>=<PUBKEY_HEX>`（可重复）。
    pub seeds: Vec<String>,
    pub ttl_seconds: u64,
    pub virtual_ipv4: Option<String>,
    pub alias: Option<String>,
    pub dry_run: bool,
}

/// `mobihop join` 的已解析参数（路径均已在 main.rs 解析为具体值）。
pub struct JoinOpts {
    pub uri: String,
    pub data_dir: PathBuf,
    pub config: PathBuf,
    pub virtual_ipv4: Option<String>,
    pub node_alias: Option<String>,
    pub listen: Option<String>,
    pub dry_run: bool,
    pub force: bool,
}

/// `join` 执行结果（供单测断言，无需捕获 stdout）。
pub struct JoinReport {
    /// NodeId（dry-run 且身份不存在时为 `None`）。
    pub node_id: Option<String>,
    pub config_path: PathBuf,
    /// 是否真正写盘。
    pub written: bool,
}

/* ------------------------------------------------------------------ */
/* base64url（手写，无填充，严格拒绝非法字符 / 非规范编码）             */
/* ------------------------------------------------------------------ */

/// base64url 编码（无 `=` 填充）。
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

/// base64url 解码：拒绝 `=`、`+`、`/` 及任何非字母表字符（即损坏输入）。
fn b64url_decode(input: &str) -> Result<Vec<u8>> {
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
    // 长度 mod 4 == 1 不可能是合法 base64（无填充）。
    if bytes.len() % 4 == 1 {
        bail!("base64url 长度非法（mod 4 == 1）");
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in bytes {
        let v = val(c).ok_or_else(|| anyhow::anyhow!("base64url 含非法字符 / 填充"))?;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // 尾部剩余位必须为 0（规范编码），否则拒绝损坏 / 篡改输入。
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        bail!("base64url 非规范编码（尾部残留位非零）");
    }
    Ok(out)
}

/* ------------------------------------------------------------------ */
/* 脱敏                                                                */
/* ------------------------------------------------------------------ */

/// 敏感串脱敏：仅显示前 4 字符 + 长度（字节）。**绝不返回原文**。
pub fn redact_secret(s: &str) -> String {
    let prefix: String = s.chars().take(4).collect();
    format!("{prefix}…(len={})", s.len())
}

/// URI 脱敏：保留可识别的协议头，base64 载荷只显示前 4 字符 + 长度。
pub fn redact_uri(uri: &str) -> String {
    if let Some(rest) = uri.strip_prefix(JOIN_URI_PREFIX) {
        let prefix: String = rest.chars().take(4).collect();
        format!(
            "{JOIN_URI_PREFIX}{prefix}…(payload len={})",
            rest.chars().count()
        )
    } else {
        redact_secret(uri)
    }
}

/* ------------------------------------------------------------------ */
/* 编解码 + 严格校验                                                    */
/* ------------------------------------------------------------------ */

/// 当前 unix 秒。
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 编码载荷为完整 join URI（紧凑 JSON → base64url）。
pub fn encode_uri(p: &JoinPayload) -> String {
    let json = serde_json::to_vec(p).expect("JoinPayload 应可序列化");
    format!("{JOIN_URI_PREFIX}{}", b64url_encode(&json))
}

/// 解码并按当前时间校验过期。
pub fn decode_uri(uri: &str) -> Result<JoinPayload> {
    decode_uri_at(uri, now_secs())
}

/// 解码并按给定 `now` 校验过期（便于确定性单测）。
pub fn decode_uri_at(uri: &str, now: u64) -> Result<JoinPayload> {
    // ① magic / scheme
    if !uri.starts_with(JOIN_MAGIC) {
        bail!("join URI magic/scheme 不符：期望以 {JOIN_MAGIC} 开头");
    }
    // ② URI 总长上限（防 DoS）
    let uri_len = uri.len();
    let uri_max = MAX_URI_CHARS;
    if uri_len > uri_max {
        bail!("join URI 过长（{uri_len} > {uri_max}），拒绝以防 DoS");
    }
    // ③ 版本段（与载荷内 `v` 双重校验）
    let rest = &uri[JOIN_MAGIC.len()..];
    let (ver, payload) = rest
        .split_once('/')
        .context("join URI 缺少 `<version>/<payload>` 分隔")?;
    if ver != VERSION_SEG {
        bail!("join URI 版本不符：期望 {VERSION_SEG}，实际 {ver}");
    }
    if payload.is_empty() {
        bail!("join URI 载荷为空");
    }
    // ④ base64url 解码（损坏 / 填充 / 非法字符均拒绝）
    let json = b64url_decode(payload).context("base64url 解码失败")?;
    let decoded_len = json.len();
    let decoded_max = MAX_DECODED_BYTES;
    if decoded_len > decoded_max {
        bail!("解码后 JSON 过大（{decoded_len} > {decoded_max}），拒绝以防 DoS");
    }
    // ⑤ JSON 反序列化（字段缺失 / 类型错误均拒绝）
    let p: JoinPayload = serde_json::from_slice(&json).context("JSON 解析 / 字段完整性校验失败")?;
    // ⑥ 结构 + 版本 + 过期校验
    validate_payload(&p, now)?;
    Ok(p)
}

/// 结构 / 字段 / 长度 / 版本校验（不含时间；`build_invite_payload` 自校验用）。
fn validate_structure(p: &JoinPayload) -> Result<()> {
    if p.v != JOIN_VERSION {
        bail!("join URI 版本不符：期望 v{JOIN_VERSION}，实际 v{}", p.v);
    }
    if p.network_name.is_empty() {
        bail!("network_name 不能为空");
    }
    if p.psk.is_empty() {
        bail!("psk 不能为空");
    }
    check_len("network_name", &p.network_name, MAX_NETWORK_NAME)?;
    check_len("psk", &p.psk, MAX_PSK)?;
    if let Some(a) = &p.alias {
        check_len("alias", a, MAX_ALIAS)?;
    }
    if let Some(ip) = &p.suggested_ipv4 {
        check_len("suggested_ipv4", ip, MAX_IPV4_CIDR)?;
        validate_ipv4_cidr(ip)?;
    }
    let relay_len = p.relays.len();
    let seed_len = p.seeds.len();
    if relay_len > MAX_RELAYS || seed_len > MAX_SEEDS {
        bail!("relays/seeds 数量超过上限（{MAX_RELAYS}/{MAX_SEEDS}）");
    }
    if let Some(pk) = &p.issuer_pubkey {
        check_len("issuer", pk, MAX_PUBKEY)?;
        parse_hex_array::<32>(pk).map_err(|e| anyhow::anyhow!("issuer 公钥非法：{e}"))?;
    }
    if let Some(mode) = p.edge_mode.as_deref() {
        if mode != "official" && mode != "custom" {
            bail!("join URI 使用了当前版本不支持的边缘模式「{mode}」，请升级 MobiHop 后再入网");
        }
    }
    let has_edge_guide = p
        .edge_url
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty())
        || p.edge_mode.as_deref() == Some("official");
    if p.edge_mode.as_deref() == Some("custom")
        && !p
            .edge_url
            .as_deref()
            .is_some_and(|url| !url.trim().is_empty())
    {
        bail!("join URI 声明了自定义边缘模式，但缺少边缘房间地址");
    }
    if relay_len == 0 && seed_len == 0 && !has_edge_guide {
        bail!("join URI 缺少引导信息：至少需要 1 个 blind relay、1 个 seed 或官方/自定义边缘房间");
    }
    for r in &p.relays {
        check_len("relay.addr", &r.addr, MAX_ADDR)?;
        check_len("relay.node_id", &r.node_id, MAX_NODE_ID)?;
        r.addr
            .parse::<SocketAddr>()
            .with_context(|| format!("relay.addr 非法：{}", r.addr))?;
        parse_node_id(&r.node_id).map_err(|e| anyhow::anyhow!("relay.node_id 非法：{e}"))?;
    }
    for s in &p.seeds {
        check_len("seed.addr", &s.addr, MAX_ADDR)?;
        check_len("seed.node_id", &s.node_id, MAX_NODE_ID)?;
        s.addr
            .parse::<SocketAddr>()
            .with_context(|| format!("seed.addr 非法：{}", s.addr))?;
        parse_node_id(&s.node_id).map_err(|e| anyhow::anyhow!("seed.node_id 非法：{e}"))?;
        if let Some(pk) = &s.identity_pubkey {
            check_len("seed.identity_pubkey", pk, MAX_PUBKEY)?;
            parse_hex_array::<32>(pk)
                .map_err(|e| anyhow::anyhow!("seed.identity_pubkey 非法：{e}"))?;
        }
    }
    Ok(())
}

/// 完整校验（结构 + 过期）。
fn validate_payload(p: &JoinPayload, now: u64) -> Result<()> {
    validate_structure(p)?;
    if let Some(exp) = p.exp {
        if now >= exp {
            bail!("join URI 已过期（exp={exp}，now={now}）");
        }
    }
    Ok(())
}

fn check_len(name: &str, s: &str, max: usize) -> Result<()> {
    let len = s.len();
    if len > max {
        bail!("{name} 超长（{len} > {max}），拒绝以防 DoS");
    }
    Ok(())
}

/// 校验 `IP/CIDR` 形式的 IPv4（仅用 std，避免新增 ipnet 依赖）。
fn validate_ipv4_cidr(s: &str) -> Result<()> {
    let (ip, prefix) = s
        .split_once('/')
        .with_context(|| format!("virtual_ipv4 需为 IP/CIDR 形式：{s}"))?;
    ip.parse::<std::net::Ipv4Addr>()
        .with_context(|| format!("非法 IPv4 地址：{ip}"))?;
    let p: u8 = prefix
        .parse()
        .with_context(|| format!("非法前缀长度：{prefix}"))?;
    if p > 32 {
        bail!("IPv4 前缀长度须 ≤ 32，实际 {p}");
    }
    Ok(())
}

/* ------------------------------------------------------------------ */
/* invite：由既有配置 + CLI 覆盖项构造载荷                              */
/* ------------------------------------------------------------------ */

fn load_invite_source(config: &Path) -> Result<InviteSource> {
    let text = fs::read_to_string(config)
        .with_context(|| format!("读取配置 {} 失败", config.display()))?;
    let src: InviteSource = toml::from_str(&text).with_context(|| {
        format!(
            "解析配置 {} 失败（需含 network_name / psk）",
            config.display()
        )
    })?;
    Ok(src)
}

/// 从既有配置 + 显式 `--blind-relay` / `--seed` 构造载荷。
///
/// - `--config` 提供 `network_name` / `psk`（凭据本体）；
/// - 显式给了任一 `--blind-relay` / `--seed` 时，以它们为唯一引导集**（覆盖配置中的
///   relays / seeds 引导节点；配置里的 edge 仍保留）；这在新节点与邀请者处于不同网段、
///   需要用可达的中继地址时至关重要；
/// - 未给显式项时，沿用配置里 `blind=true` 的中继与全部 seed（令牌中继需
///   `relay_token`，属密钥，绝不会写入 URI）；
/// - 显式项以 `(addr, node_id)` 去重；
/// - 至少需要一个引导项，否则报错（无引导 = 新节点无法发现任何对端）。
pub fn build_invite_payload(opts: &InviteOpts) -> Result<JoinPayload> {
    let src = load_invite_source(&opts.config)?;
    if src.network_name.is_empty() {
        bail!("配置 network_name 为空");
    }
    if src.psk.is_empty() {
        bail!("配置 psk 为空");
    }

    let mut relays: Vec<JoinRelay> = Vec::new();
    let mut seeds: Vec<JoinSeed> = Vec::new();
    let mut seen_r: HashSet<(String, String)> = HashSet::new();
    let mut seen_s: HashSet<(String, String)> = HashSet::new();
    let explicit = !opts.blind_relays.is_empty() || !opts.seeds.is_empty();

    if !explicit {
        for r in &src.relays {
            if r.blind && seen_r.insert((r.addr.clone(), r.node_id.clone())) {
                relays.push(JoinRelay {
                    addr: r.addr.clone(),
                    node_id: r.node_id.clone(),
                    blind: true,
                });
            }
        }
        for s in &src.seeds {
            if seen_s.insert((s.addr.clone(), s.node_id.clone())) {
                seeds.push(JoinSeed {
                    addr: s.addr.clone(),
                    node_id: s.node_id.clone(),
                    identity_pubkey: s.identity_pubkey.clone(),
                });
            }
        }
    }

    for raw in &opts.blind_relays {
        let parts: Vec<&str> = raw.split('=').collect();
        if parts.len() != 2 || parts.iter().any(|p| p.is_empty()) {
            bail!("--blind-relay 格式应为 <ADDR>=<NODE_ID>：{raw}");
        }
        let key = (parts[0].to_string(), parts[1].to_string());
        if seen_r.insert(key.clone()) {
            relays.push(JoinRelay {
                addr: key.0,
                node_id: key.1,
                blind: true,
            });
        }
    }
    for raw in &opts.seeds {
        let parts: Vec<&str> = raw.split('=').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            bail!("--seed 格式应为 <ADDR>=<NODE_ID>=<IDENTITY_PUBKEY_HEX>：{raw}");
        }
        let key = (parts[0].to_string(), parts[1].to_string());
        if seen_s.insert(key.clone()) {
            seeds.push(JoinSeed {
                addr: key.0,
                node_id: key.1,
                identity_pubkey: Some(parts[2].to_string()),
            });
        }
    }

    let edge_mode = src
        .edge
        .as_ref()
        .and_then(|edge| edge.mode.as_deref())
        .filter(|mode| *mode == "official" || *mode == "custom")
        .map(str::to_string);
    let edge_url = src
        .edge
        .as_ref()
        .filter(|edge| edge.mode.as_deref() != Some("official"))
        .and_then(|edge| edge.url.as_deref())
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_string);
    if relays.is_empty()
        && seeds.is_empty()
        && edge_mode.as_deref() != Some("official")
        && edge_url.is_none()
    {
        bail!("邀请链接缺少引导信息：配置中无盲中继 / seed，且未给 --blind-relay / --seed");
    }

    let exp = if opts.ttl_seconds == 0 {
        None
    } else {
        Some(now_secs().saturating_add(opts.ttl_seconds))
    };
    // 签发者锚点优先级：配置里显式持久化的信任锚点 > 本地 issuer.key。
    // dry-run 只读不生成 issuer.key，避免预览命令在磁盘留下密钥副作用。
    let explicit_issuer = src
        .trusted_issuer_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|s| mobihop_node::config::parse_issuer_pubkey_hex(s).is_some())
        .map(str::to_ascii_lowercase);
    let key_issuer = src
        .data_dir
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .and_then(|dir| {
            let path = Path::new(dir);
            mobihop_node::device_admission::load_issuer(path).or_else(|| {
                if !opts.dry_run {
                    mobihop_node::device_admission::load_or_generate_issuer(path).ok()
                } else {
                    None
                }
            })
        })
        .map(|key| {
            key.public()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        });
    let issuer_pubkey = explicit_issuer.or(key_issuer);
    let p = JoinPayload {
        v: JOIN_VERSION,
        network_name: src.network_name,
        psk: src.psk,
        relays,
        seeds,
        suggested_ipv4: opts.virtual_ipv4.clone(),
        exp,
        alias: opts.alias.clone(),
        issuer_pubkey,
        edge_mode,
        edge_url,
    };
    // 自校验：保证生成的 URI 一定能被 decode 接受（结构部分；exp 恒大于 0，now=0 永不过期）。
    validate_structure(&p)?;
    Ok(p)
}

/// 醒目安全提示（**只走 stderr**，避免污染可重定向的 stdout URI）。
fn print_security_banner() {
    eprintln!("╔══════════════════════════════════════════════════════════════════════╗");
    eprintln!("║ ⚠  安全提示：这条 join URI 内含网络 PSK，等价于入网凭据本身          ║");
    eprintln!("║   • 仅通过端到端加密的安全渠道（私信 / 口令管理器）点对点传递        ║");
    eprintln!("║   • 切勿贴进公开日志、聊天群、GitHub issue / PR、CI 输出             ║");
    eprintln!("║   • 一旦泄露 = 任何持有者可未授权加入本网络（需全网轮换 PSK）        ║");
    eprintln!("╚══════════════════════════════════════════════════════════════════════╝");
}

/// 摘要里的单行文本：把换行/控制字符替换成空格，避免终端转义或摘要错行。
fn single_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// 执行 `mobihop invite`：安全提示 + 摘要走 **stderr**；完整 URI 单独一行走 **stdout**。
///
/// **流约定（重要）**：stdout 只承载 URI（便于 `mobihop invite > uri.txt` 直接得到干净文件），
/// 人类可读的安全提示与脱敏摘要一律走 stderr —— 两条流混在一起时输出会交错乱序
/// （Windows 实测），且 URI 无法被机器直接消费。
///
/// 返回完整 URI 供调用方 / 单测使用（**返回≠打印，绝不会进 tracing 日志**）。
pub fn run_invite(opts: &InviteOpts) -> Result<String> {
    let payload = build_invite_payload(opts)?;
    let uri = encode_uri(&payload);

    print_security_banner();
    if opts.dry_run {
        eprintln!("（--dry-run：仅显示脱敏预览，不输出完整 URI）");
        eprintln!("URI（脱敏）：{}", redact_uri(&uri));
    } else {
        // stdout 只有这一行：完整 URI。
        println!("{uri}");
    }

    eprintln!("--- 邀请摘要（脱敏）---");
    eprintln!("network_name : {}", single_line(&payload.network_name));
    eprintln!("psk          : {}", redact_secret(&payload.psk));
    eprintln!("blind relays : {}", payload.relays.len());
    eprintln!("seeds        : {}", payload.seeds.len());
    eprintln!(
        "suggested_ip : {}",
        payload
            .suggested_ipv4
            .as_deref()
            .map(single_line)
            .as_deref()
            .unwrap_or("（未指定）")
    );
    eprintln!(
        "alias        : {}",
        payload
            .alias
            .as_deref()
            .map(single_line)
            .as_deref()
            .unwrap_or("（未指定）")
    );
    eprintln!(
        "exp          : {}",
        payload
            .exp
            .map(|e| format!("unix {e}"))
            .unwrap_or_else(|| "永久（0）".into())
    );
    Ok(uri)
}

/* ------------------------------------------------------------------ */
/* join：生成 TOML + 身份 + 原子写                                      */
/* ------------------------------------------------------------------ */

/// TOML 基本字符串转义（含 `data_dir` 在 Windows 下的反斜杠）。
fn toml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 由载荷 + 解析后的参数生成 `mobihop.toml` 文本。
///
/// - `psk_display`：真实 PSK 或脱敏值（dry-run 传脱敏值）；
/// - 所有标量键在前、`[[seeds]]` / `[[relays]]` 表在后（符合 TOML 规范）；
/// - 盲中继**只写** `addr/node_id/blind`，**绝不写 `relay_token`**。
pub fn build_config_toml(
    p: &JoinPayload,
    virtual_ipv4: &str,
    listen: &str,
    data_dir: &Path,
    node_alias: Option<&str>,
    psk_display: &str,
) -> String {
    let mut s = String::new();
    s.push_str("# 由 `mobihop join` 生成；含网络 PSK，请限制文件权限（Unix 0600）。\n");
    if let Some(alias) = node_alias {
        if !alias.is_empty() {
            s.push_str(&format!("node_alias = {}\n", toml_quote(alias)));
        }
    }
    if let Some(a) = &p.alias {
        if !a.is_empty() {
            s.push_str(&format!(
                "# network-alias: {}\n",
                a.replace(['\r', '\n'], " ")
            ));
        }
    }
    s.push_str(&format!("network_name = {}\n", toml_quote(&p.network_name)));
    s.push_str(&format!("psk = {}\n", toml_quote(psk_display)));
    s.push_str(&format!("listen = {}\n", toml_quote(listen)));
    s.push_str(&format!("virtual_ipv4 = {}\n", toml_quote(virtual_ipv4)));
    s.push_str(&format!(
        "data_dir = {}\n",
        toml_quote(&data_dir.display().to_string())
    ));
    if let Some(issuer) = p.issuer_pubkey.as_deref() {
        s.push_str(&format!("trusted_issuer_pubkey = {}\n", toml_quote(issuer)));
    }
    if p.edge_mode.as_deref() == Some("official") {
        s.push_str("\n[edge]\nmode = \"official\"\nconnect_ip_mode = \"official_auto\"\n");
    } else if let Some(url) = p.edge_url.as_deref() {
        s.push_str(&format!(
            "\n[edge]\nmode = \"custom\"\nurl = {}\n",
            toml_quote(url)
        ));
    }

    for seed in &p.seeds {
        s.push_str("\n[[seeds]]\n");
        s.push_str(&format!("addr = {}\n", toml_quote(&seed.addr)));
        s.push_str(&format!("node_id = {}\n", toml_quote(&seed.node_id)));
        if let Some(pk) = &seed.identity_pubkey {
            s.push_str(&format!("identity_pubkey = {}\n", toml_quote(pk)));
        }
    }
    for relay in &p.relays {
        s.push_str("\n[[relays]]\n");
        s.push_str(&format!("addr = {}\n", toml_quote(&relay.addr)));
        s.push_str(&format!("node_id = {}\n", toml_quote(&relay.node_id)));
        s.push_str(&format!("blind = {}\n", relay.blind));
    }
    s
}

/// 与服务端 `config_store::derive_virtual_ipv4` 同源的派生：kdf(网络名, PSK) + NodeId。
/// 邀请无建议地址时，加入方靠它落进与邀请方相同的 /24（第二段只依赖网络身份）。
fn derive_join_ipv4(payload: &JoinPayload, node_id_hex: Option<&str>) -> Option<String> {
    let hex = node_id_hex?;
    if hex.len() != 16 {
        return None;
    }
    let mut bytes = [0u8; 8];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    let key = mobihop_crypto::kdf::psk(&payload.network_name, &payload.psk);
    Some(mobihop_node::vnet::derive_virtual_ipv4(&key, &mobihop_proto::NodeId(bytes)).to_string())
}

/// 身份解析：复用 `keystore::load_or_generate`（**不另写一套 keygen 语义**）。
/// - 已存在身份 → 复用（NodeId 稳定）；
/// - dry-run → 不写盘；仅在身份已存在时纯读取以展示 NodeId，否则返回 `None`。
fn resolve_node_id(data_dir: &Path, dry_run: bool) -> Result<Option<String>> {
    if dry_run {
        let paths = keystore::key_paths(data_dir);
        if data_dir.exists() && paths.iter().all(|p| p.exists()) {
            let (identity, _) = keystore::load_or_generate(data_dir)?;
            return Ok(Some(identity.node_id().to_string()));
        }
        return Ok(None);
    }
    let (identity, _) = keystore::load_or_generate(data_dir)?;
    Ok(Some(identity.node_id().to_string()))
}

/// 原子写：同目录唯一临时文件（create_new + 0600）→ 写入并 sync → 同卷 rename 替换。
///
/// 不再在 `force` 时先删旧目标：那样会在 rename 失败时把唯一一份配置丢掉，
/// 中间也存在“配置文件不存在”的窗口；`std::fs::rename` 在 Unix/Windows 都是原子替换。
fn atomic_write(path: &Path, content: &str, force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("创建配置目录 {} 失败", parent.display()))?;
        }
    }
    if path.exists() && !force {
        bail!(
            "配置文件已存在：{}（默认拒绝覆盖，使用 --force 覆盖）",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("mobihop.toml");
    let tmp = parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("创建临时文件 {} 失败", tmp.display()))?;
        file.write_all(content.as_bytes())
            .with_context(|| format!("写临时文件 {} 失败", tmp.display()))?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path).with_context(|| format!("原子替换配置 {} 失败", path.display()))?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        adopt_dir_owner(path, true);
    }
    Ok(())
}

/// 以 root 执行 `join` 时，把写入文件的属组对齐到**目录属组**（通常是服务账号
/// `mobihop`）并给组读权限。
///
/// 否则真实链路是：安装包用 `mobihop` 账号跑服务，而 `sudo mobihop join` 以 root
/// 写 0600 的 `/etc/mobihop/node.toml`，服务重启后直接 `Permission denied` 起不来
/// （ubuntu 真机实测）。非 root 调用时 chown 会失败并被忽略，行为不变。
#[cfg(unix)]
fn adopt_dir_owner(file: &Path, group_readable: bool) {
    use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
    let Some(dir) = file.parent() else { return };
    let Ok(md) = fs::metadata(dir) else { return };
    let (uid, gid) = (md.uid(), md.gid());
    if uid == 0 && gid == 0 {
        return; // 目录本身属 root：保持 0600，root 服务不受影响
    }
    if chown(file, Some(uid), Some(gid)).is_err() {
        return;
    }
    if group_readable {
        if let Ok(md) = fs::metadata(file) {
            let mut perms = md.permissions();
            perms.set_mode(0o640);
            let _ = fs::set_permissions(file, perms);
        }
    }
}

/// 执行 `mobihop join <URI>`：严格校验 → 身份 → 生成 TOML → 原子写 → 打印下一步。
pub fn run_join(opts: &JoinOpts) -> Result<JoinReport> {
    // ① 严格校验 URI（magic / 版本 / base64url / JSON / 字段 / 长度 / 过期）。
    let payload = decode_uri(&opts.uri)?;

    // ② 已存在 config 默认拒绝覆盖（fail-fast，避免先 keygen 再失败）。
    if opts.config.exists() && !opts.force {
        bail!(
            "配置文件已存在：{}（默认拒绝覆盖，使用 --force 覆盖）",
            opts.config.display()
        );
    }

    // ③ 身份：复用既有（NodeId 稳定）；dry-run 不写盘、不 keygen。
    //    提前到选址之前：无建议地址时要靠 NodeId 派生（与服务端 derive 同源）。
    let node_id = resolve_node_id(&opts.data_dir, opts.dry_run)?;

    // ④ 虚拟 IP / 监听地址：显式覆盖 > 邀请建议 > 按网络身份派生 > 默认值。
    //    旧实现无建议时直接套 DEFAULT_VIRTUAL_IPV4，与邀请方实际网段无关、必然不同网段。
    let virtual_ipv4 = opts
        .virtual_ipv4
        .clone()
        .or_else(|| payload.suggested_ipv4.clone())
        .or_else(|| derive_join_ipv4(&payload, node_id.as_deref()))
        .unwrap_or_else(|| DEFAULT_VIRTUAL_IPV4.to_string());
    validate_ipv4_cidr(&virtual_ipv4)?;
    let listen = opts
        .listen
        .clone()
        .unwrap_or_else(|| DEFAULT_LISTEN.to_string());
    listen
        .parse::<SocketAddr>()
        .with_context(|| format!("--listen 非法：{listen}"))?;

    // ⑤ 生成 TOML（dry-run 用脱敏 PSK）。
    let psk_display = if opts.dry_run {
        redact_secret(&payload.psk)
    } else {
        payload.psk.clone()
    };
    let toml_text = build_config_toml(
        &payload,
        &virtual_ipv4,
        &listen,
        &opts.data_dir,
        opts.node_alias.as_deref(),
        &psk_display,
    );

    if opts.dry_run {
        println!("=== mobihop join --dry-run（脱敏 TOML 预览；不写盘、不生成身份）===");
        println!("{toml_text}");
        println!("-- 预览中的 psk 已脱敏；正式执行将写入真实 PSK（Unix 0600）。");
        return Ok(JoinReport {
            node_id,
            config_path: opts.config.clone(),
            written: false,
        });
    }

    // ⑥ 原子写（tmp + rename；Unix 0600）。最终摘要由 main.rs 依据本返回值打印，
    //    这样 JoinReport 各字段在正式二进制中也被真实消费（非仅测试可读）。
    atomic_write(&opts.config, &toml_text, opts.force)?;
    // 身份/状态文件同理：服务账号需要能读写 data_dir。
    #[cfg(unix)]
    if let Ok(entries) = fs::read_dir(&opts.data_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                adopt_dir_owner(&p, false);
            }
        }
    }
    Ok(JoinReport {
        node_id,
        config_path: opts.config.clone(),
        written: true,
    })
}

/// 打印 `join` 的最终摘要（下一步 / NodeId / 写盘状态）。
/// 单独成函数，确保 `JoinReport` 三个字段在生产二进制里都被使用。
pub fn print_join_summary(report: &JoinReport) {
    if report.written {
        println!("已写入配置：{}", report.config_path.display());
        println!("⚠ 该 TOML 含网络 PSK，已按 0600 写入；请勿提交到版本库 / 贴入公开日志。");
    } else {
        println!("（--dry-run：未写盘、未生成身份）");
    }
    println!(
        "本机 NodeId：{}",
        report
            .node_id
            .as_deref()
            .unwrap_or("（dry-run 未生成，正式执行后显示）")
    );
    println!(
        "下一步：mobihop up --config {}",
        report.config_path.display()
    );
}

/* ------------------------------------------------------------------ */
/* 单测（确定性、不触网）                                              */
/* ------------------------------------------------------------------ */
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    /// 唯一临时目录（测试并行安全）。
    fn tmp_dir(label: &str) -> PathBuf {
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mobihop-join-{}-{}-{n}", label, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_payload() -> JoinPayload {
        JoinPayload {
            v: JOIN_VERSION,
            network_name: "p31-net".into(),
            psk: "super-secret-psk-value".into(),
            relays: vec![JoinRelay {
                addr: "10.71.1.1:51920".into(),
                node_id: "aabbccddeeff0011".into(),
                blind: true,
            }],
            seeds: vec![],
            suggested_ipv4: Some("10.91.0.3/24".into()),
            exp: None,
            alias: Some("lab".into()),
            issuer_pubkey: None,
            edge_mode: None,
            edge_url: None,
        }
    }

    // ---- base64url ----
    #[test]
    fn b64url_roundtrip() {
        for data in [
            &b""[..],
            &b"f"[..],
            &b"fo"[..],
            &b"foo"[..],
            &b"foob"[..],
            &b"fooba"[..],
            &b"foobar"[..],
            &[0u8, 1, 2, 3, 254, 255][..],
        ] {
            let enc = b64url_encode(data);
            assert!(!enc.contains('='), "不得含填充：{enc}");
            assert!(
                !enc.contains('+') && !enc.contains('/'),
                "须 URL 安全：{enc}"
            );
            assert_eq!(b64url_decode(&enc).unwrap(), data, "round-trip 失败：{enc}");
        }
    }

    #[test]
    fn b64url_rejects_padding_and_bad_chars_and_bad_length() {
        assert!(b64url_decode("YQ==").is_err(), "填充必须被拒");
        assert!(b64url_decode("YQ+").is_err(), "标准 base64 '+' 必须被拒");
        assert!(b64url_decode("YQ/").is_err(), "标准 base64 '/' 必须被拒");
        assert!(b64url_decode("A").is_err(), "mod4==1 长度必须被拒");
        assert!(b64url_decode("!!!!").is_err(), "非法字符必须被拒");
    }

    // ---- URI 编解码 ----
    #[test]
    fn uri_roundtrip() {
        let p = sample_payload();
        let uri = encode_uri(&p);
        assert!(uri.starts_with(JOIN_URI_PREFIX));
        let got = decode_uri_at(&uri, 1_700_000_000).unwrap();
        assert_eq!(got.v, 1);
        assert_eq!(got.network_name, p.network_name);
        assert_eq!(got.psk, p.psk);
        assert_eq!(got.relays.len(), 1);
        assert!(got.relays[0].blind);
        assert_eq!(got.suggested_ipv4.as_deref(), Some("10.91.0.3/24"));
        assert_eq!(got.alias.as_deref(), Some("lab"));
        assert!(got.exp.is_none());
    }

    #[test]
    fn rejects_wrong_uri_version_segment() {
        let p = sample_payload();
        let uri = encode_uri(&p);
        let v2 = uri.replacen("/v1/", "/v2/", 1);
        assert!(decode_uri_at(&v2, 1_700_000_000).is_err());
    }

    #[test]
    fn rejects_wrong_json_version() {
        let mut p = sample_payload();
        p.v = 2;
        let uri = encode_uri(&p);
        let err = decode_uri_at(&uri, 1_700_000_000).unwrap_err().to_string();
        assert!(err.contains("版本"), "应给出版本错误：{err}");
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(decode_uri_at("http://join/v1/AAAA", 0).is_err());
        assert!(decode_uri_at("mobihop://bad/v1/AAAA", 0).is_err());
    }

    #[test]
    fn rejects_corrupt_base64() {
        assert!(decode_uri_at("mobihop://join/v1/!!!!not_base64!!!!", 0).is_err());
        assert!(decode_uri_at("mobihop://join/v1/", 0).is_err());
    }

    #[test]
    fn rejects_missing_required_field() {
        // 手工构造：去掉 psk。
        let json = br#"{"v":1,"network_name":"n","relays":[{"addr":"1.2.3.4:1","node_id":"aabbccddeeff0011","blind":true}]}"#;
        let uri = format!("{JOIN_URI_PREFIX}{}", b64url_encode(json));
        assert!(decode_uri_at(&uri, 0).is_err(), "缺 psk 必须被拒");
    }

    #[test]
    fn rejects_oversized_field() {
        let mut p = sample_payload();
        p.network_name = "x".repeat(MAX_NETWORK_NAME + 1);
        let uri = encode_uri(&p);
        let err = decode_uri_at(&uri, 0).unwrap_err().to_string();
        assert!(err.contains("超长"), "应触发长度上限：{err}");
    }

    #[test]
    fn rejects_oversized_uri() {
        let uri = format!("{JOIN_URI_PREFIX}{}", "A".repeat(MAX_URI_CHARS));
        assert!(decode_uri_at(&uri, 0).is_err());
    }

    #[test]
    fn rejects_no_bootstrap() {
        let mut p = sample_payload();
        p.relays.clear();
        p.seeds.clear();
        let uri = encode_uri(&p);
        assert!(decode_uri_at(&uri, 0).is_err());
    }

    #[test]
    fn rejects_expired() {
        let mut p = sample_payload();
        p.exp = Some(1000);
        let uri = encode_uri(&p);
        let err = decode_uri_at(&uri, 1000).unwrap_err().to_string();
        assert!(err.contains("过期"), "过期必须被拒：{err}");
        assert!(decode_uri_at(&uri, 999).is_ok(), "未过期应通过");
    }

    #[test]
    fn rejects_bad_node_id_and_pubkey() {
        let mut p = sample_payload();
        p.relays[0].node_id = "zz".into();
        let uri = encode_uri(&p);
        assert!(decode_uri_at(&uri, 0).is_err());
        let mut p2 = sample_payload();
        p2.seeds.push(JoinSeed {
            addr: "1.2.3.4:1".into(),
            node_id: "aabbccddeeff0011".into(),
            identity_pubkey: Some("nothex".into()),
        });
        let uri2 = encode_uri(&p2);
        assert!(decode_uri_at(&uri2, 0).is_err());
    }

    // ---- 脱敏 ----
    #[test]
    fn redaction_never_leaks_full_psk_or_uri() {
        let psk = "super-secret-psk-value";
        let r = redact_secret(psk);
        assert!(!r.contains(psk), "脱敏串不得含完整 PSK：{r}");
        assert!(r.starts_with("supe"), "应显示前 4 字符：{r}");
        assert!(r.contains("len="), "应显示长度：{r}");

        let uri = encode_uri(&sample_payload());
        let rr = redact_uri(&uri);
        assert!(
            !rr.contains(&uri[JOIN_URI_PREFIX.len()..]),
            "脱敏 URI 不得含完整载荷"
        );
        assert!(rr.contains("payload len="));
        assert!(rr.starts_with(JOIN_URI_PREFIX));
    }

    // ---- TOML 生成 ----
    #[test]
    fn blind_toml_has_no_relay_token_and_no_seeds() {
        let p = sample_payload();
        let toml_text = build_config_toml(
            &p,
            "10.91.0.3/24",
            "0.0.0.0:0",
            Path::new("/tmp/jo-c"),
            Some("jo-c"),
            &p.psk,
        );
        assert!(toml_text.contains("[[relays]]"));
        assert!(toml_text.contains("blind = true"));
        assert!(
            !toml_text.contains("relay_token"),
            "盲中继绝不写 relay_token"
        );
        assert!(
            !toml_text.contains("[[seeds]]"),
            "URI 无 seed 时不写 seed 表"
        );
        assert!(toml_text.contains("network_name = \"p31-net\""));
        assert!(toml_text.contains("virtual_ipv4 = \"10.91.0.3/24\""));
        assert!(toml_text.contains("data_dir = \"/tmp/jo-c\""));
        // 可被 toml 解析回 Config 形状（至少 parse 不报错）。
        let _: toml::Value = toml::from_str(&toml_text).unwrap();
    }

    #[test]
    fn seed_toml_writes_pubkey_and_escapes_backslash() {
        let p = JoinPayload {
            v: 1,
            network_name: "n".into(),
            psk: "psk".into(),
            relays: vec![],
            seeds: vec![JoinSeed {
                addr: "1.2.3.4:51820".into(),
                node_id: "0102030405060708".into(),
                identity_pubkey: Some("ab".repeat(32)),
            }],
            suggested_ipv4: None,
            exp: None,
            alias: None,
            issuer_pubkey: None,
            edge_mode: None,
            edge_url: None,
        };
        let toml_text = build_config_toml(
            &p,
            "10.77.0.5/24",
            "0.0.0.0:51820",
            Path::new("C:\\Users\\jo"),
            None,
            &p.psk,
        );
        assert!(toml_text.contains("[[seeds]]"));
        assert!(toml_text.contains("identity_pubkey ="));
        assert!(toml_text.contains("C:\\\\Users\\\\jo"), "反斜杠须转义");
        assert!(!toml_text.contains("relay_token"));
    }

    #[test]
    fn dry_run_preview_redacts_psk() {
        let p = sample_payload();
        let preview = build_config_toml(
            &p,
            "10.91.0.3/24",
            "0.0.0.0:0",
            Path::new("/tmp/jo-c"),
            None,
            &redact_secret(&p.psk),
        );
        assert!(!preview.contains(&p.psk), "dry-run 预览不得含完整 PSK");
        assert!(preview.contains("len="), "dry-run 预览应含脱敏标记");
    }

    // ---- invite 往返 ----
    #[test]
    fn invite_roundtrip_from_config() {
        let dir = tmp_dir("invite");
        let cfg = dir.join("node.toml");
        fs::write(
            &cfg,
            r#"network_name = "p22-shared"
psk = "p22-shared-psk"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.91.0.1/24"

[[relays]]
addr = "10.71.1.1:51920"
node_id = "aabbccddeeff0011"
blind = true
"#,
        )
        .unwrap();
        let opts = InviteOpts {
            config: cfg.clone(),
            blind_relays: vec![],
            seeds: vec![],
            ttl_seconds: 3600,
            virtual_ipv4: Some("10.91.0.3/24".into()),
            alias: Some("lab-net".into()),
            dry_run: true,
        };
        let payload = build_invite_payload(&opts).unwrap();
        assert_eq!(payload.network_name, "p22-shared");
        assert_eq!(payload.psk, "p22-shared-psk");
        assert_eq!(payload.relays.len(), 1);
        assert!(payload.relays[0].blind);
        assert_eq!(payload.suggested_ipv4.as_deref(), Some("10.91.0.3/24"));
        assert_eq!(payload.alias.as_deref(), Some("lab-net"));
        assert!(payload.exp.is_some());
        // encode → decode 往返一致。
        let uri = encode_uri(&payload);
        let got = decode_uri_at(&uri, payload.exp.unwrap() - 1).unwrap();
        assert_eq!(got.network_name, payload.network_name);
        assert_eq!(got.relays.len(), 1);

        // dry-run 不向 stdout 泄漏完整 URI（返回给调用方是内存值，非打印）。
        let full = run_invite(&opts).unwrap();
        assert!(full.starts_with(JOIN_URI_PREFIX));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_flags_override_config_bootstraps() {
        let dir = tmp_dir("invite-override");
        let cfg = dir.join("node.toml");
        fs::write(
            &cfg,
            r#"network_name = "n"
psk = "p"
listen = "0.0.0.0:1"
virtual_ipv4 = "10.0.0.1/24"

[[relays]]
addr = "1.1.1.1:1"
node_id = "aabbccddeeff0011"
blind = true

[[seeds]]
addr = "9.9.9.9:1"
node_id = "0102030405060708"
"#,
        )
        .unwrap();
        // 显式 --blind-relay：覆盖配置里的中继与 seed（新节点在另一网段，需用可达地址）。
        let opts = InviteOpts {
            config: cfg.clone(),
            blind_relays: vec!["10.71.3.1:51920=e6a786729ac47efd".into()],
            seeds: vec![],
            ttl_seconds: 0,
            virtual_ipv4: None,
            alias: None,
            dry_run: true,
        };
        let payload = build_invite_payload(&opts).unwrap();
        assert_eq!(payload.relays.len(), 1, "显式项应覆盖配置中继");
        assert_eq!(payload.relays[0].addr, "10.71.3.1:51920");
        assert!(payload.relays[0].blind);
        assert!(
            payload.seeds.is_empty(),
            "显式项给了中继时配置 seed 应被覆盖"
        );
        assert!(payload.exp.is_none(), "ttl=0 → 永久");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_generated_invite_is_accepted_by_join_decoder() {
        let dir = tmp_dir("node-invite");
        let cfg = dir.join("node.toml");
        fs::write(
            &cfg,
            r#"network_name = "node-invite-net"
psk = "node-invite-psk"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.91.0.1/24"
data_dir = "data"

[[seeds]]
addr = "203.0.113.10:51820"
node_id = "aabbccddeeff0011"
identity_pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
        )
        .unwrap();
        let config = mobihop_node::Config::load(&cfg).unwrap();
        let invite = mobihop_node::build_node_invite(&config).unwrap();
        let payload = decode_uri(&invite.uri).unwrap();
        assert_eq!(payload.network_name, "node-invite-net");
        assert_eq!(payload.psk, "node-invite-psk");
        assert_eq!(payload.seeds.len(), 1);
        assert_eq!(payload.seeds[0].node_id, "aabbccddeeff0011");
        assert!(payload.exp.is_some(), "GUI 邀请链接应带 24h 过期时间");
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- join 文件行为 ----
    #[test]
    fn dry_run_does_not_write_disk() {
        let dir = tmp_dir("dryrun");
        let uri = encode_uri(&sample_payload());
        let opts = JoinOpts {
            uri,
            data_dir: dir.clone(),
            config: dir.join("mobihop.toml"),
            virtual_ipv4: None,
            node_alias: None,
            listen: None,
            dry_run: true,
            force: false,
        };
        let report = run_join(&opts).unwrap();
        assert!(!report.written);
        assert!(!opts.config.exists(), "dry-run 不得写配置");
        for p in keystore::key_paths(&dir) {
            assert!(!p.exists(), "dry-run 不得生成身份：{}", p.display());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_config_rejected_without_force_overwritten_with_force() {
        let dir = tmp_dir("overwrite");
        let cfg = dir.join("mobihop.toml");
        fs::write(&cfg, "sentinel = 1\n").unwrap();
        let uri = encode_uri(&sample_payload());
        let mk = |force| JoinOpts {
            uri: uri.clone(),
            data_dir: dir.clone(),
            config: cfg.clone(),
            virtual_ipv4: None,
            node_alias: None,
            listen: None,
            dry_run: false,
            force,
        };
        // 默认拒绝，且内容不变、不生成身份。
        assert!(run_join(&mk(false)).is_err());
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "sentinel = 1\n");
        for p in keystore::key_paths(&dir) {
            assert!(!p.exists());
        }
        // --force 覆盖成功。
        let report = run_join(&mk(true)).unwrap();
        assert!(report.written);
        assert_eq!(report.config_path, cfg);
        let text = fs::read_to_string(&cfg).unwrap();
        assert!(text.contains("network_name = \"p31-net\""));
        assert!(text.contains("blind = true"));
        assert!(!text.contains("relay_token"));
        assert!(report.node_id.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_id_is_stable_across_rejoin() {
        let dir = tmp_dir("stable");
        let uri = encode_uri(&sample_payload());
        let mk = |force| JoinOpts {
            uri: uri.clone(),
            data_dir: dir.clone(),
            config: dir.join("mobihop.toml"),
            virtual_ipv4: None,
            node_alias: None,
            listen: None,
            dry_run: false,
            force,
        };
        let first = run_join(&mk(false)).unwrap();
        let second = run_join(&mk(true)).unwrap();
        assert_eq!(
            first.node_id, second.node_id,
            "已有身份必须复用，NodeId 稳定"
        );
        assert!(first.node_id.as_deref().unwrap().len() >= 16);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generated_toml_loads_as_config_shape() {
        let dir = tmp_dir("tomlshape");
        let uri = encode_uri(&sample_payload());
        let opts = JoinOpts {
            uri,
            data_dir: dir.clone(),
            config: dir.join("mobihop.toml"),
            virtual_ipv4: None,
            node_alias: None,
            listen: None,
            dry_run: false,
            force: false,
        };
        run_join(&opts).unwrap();
        let text = fs::read_to_string(&opts.config).unwrap();
        // 用 mobihop_node::Config 反序列化（不调 validate，避免全局副作用）。
        let parsed: mobihop_node::config::Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.network_name, "p31-net");
        assert_eq!(parsed.psk, "super-secret-psk-value");
        assert_eq!(parsed.relays.len(), 1);
        assert!(parsed.relays[0].blind);
        assert!(parsed.seeds.is_empty());
        assert_eq!(parsed.virtual_ipv4.unwrap().to_string(), "10.91.0.3/24");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_replaces_without_leaving_temp_files() {
        let dir = tmp_dir("atomic");
        let path = dir.join("mobihop.toml");
        fs::write(&path, "old = 1\n").unwrap();
        // 默认拒绝覆盖：内容不变，也不留下临时文件。
        assert!(atomic_write(&path, "new = 2\n", false).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old = 1\n");
        // --force：原子替换成功，旧临时文件命名不残留。
        atomic_write(&path, "new = 2\n", true).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new = 2\n");
        assert!(!fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp-")));

        // 替换失败（目标是目录）时清理临时文件，不破坏已存在内容。
        let blocked = dir.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        fs::write(blocked.join("keep"), b"keep").unwrap();
        assert!(atomic_write(&blocked, "data", true).is_err());
        assert!(blocked.join("keep").is_file());
        assert!(!fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp-")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_line_replaces_control_characters() {
        assert_eq!(single_line("a\nb\r\u{1b}[31m"), "a b  [31m");
        assert_eq!(single_line("normal 名"), "normal 名");
    }
}
