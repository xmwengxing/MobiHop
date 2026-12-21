//! M8：内置 DNS —— 把 mesh 内虚拟 IP 解析为可读主机名。
//!
//! 设计（依据综合计划 §M8「DNS（hickory-dns，含退出恢复机制）」）：
//!
//! - **只解析 mesh 内的名字**：`*.mesh.<network_name>` 形式的查询，答案来自
//!   本节点的 LSDB（签名描述符）—— 虚拟 IPv4/IPv6 → 主机名。
//! - **绝不递归到公网**：未知名字直接 `NXDOMAIN`，避免把 mesh 查询泄露到上游，
//!   也避免本机 DNS 被用作放大器。
//! - **上游转发默认关闭**（`upstream = None`）：开启后，**mesh 域之外的查询**才会
//!   按 `nameservers` / `split_dns` 转发；mesh 域内的名字**永远**由本表应答，
//!   绝不外泄（这是「开启转发」与「泄露 mesh 名字」之间的硬边界）。
//! - **split DNS**：按域名后缀匹配专用 nameserver（最长后缀优先）；未命中任何规则
//!   且未配默认 nameserver 时返回 `NXDOMAIN`（不猜系统 DNS，避免意外递归）。
//! - **退出恢复机制**：DNS 服务器随节点启停；节点退出时**撤销本机对系统 DNS 的
//!   修改**（Windows: 恢复原 DNS 设置；Linux: 移除本地解析器配置），
//!   避免系统 DNS 指向一个已不存在的 127.0.0.1 端口导致全机断网。
//! - 默认**不启用**：需在配置中显式开启（`dns_listen`），且默认只监听回环。
//!
//!
//! ## 上游转发的安全边界（不得违反）
//!
//! 1. mesh 域查询**永不**转发 —— 无论 upstream 是否开启。
//! 2. 转发**只**发往显式配置的 nameserver；不读系统 `/etc/resolv.conf`、
//!    不读 Windows 网卡 DNS（避免把「没配」误当成「可以递归」）。
//! 3. 转发用**独立 socket**、**不携带 EDNS 客户端子网**、**超时即失败**，
//!    且响应必须按 `query.id` 与 `query.name` 匹配回原查询（防串包 / 防投毒）。
//! 4. 上游不可达时返回 `SERVFAIL`（不是 `NXDOMAIN`）—— 让客户端重试其它解析器，
//!    而不是把「暂时连不上」缓存成「这个名字不存在」。
//!
//! 许可证：hickory-dns = MIT OR Apache-2.0（在主项目白名单内，见 deny.toml）。

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{MessageType, OpCode, ResponseCode};
use hickory_proto::rr::RecordType;
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::{alias_conflict_winner, NodeDescriptor};

/// 上游转发单次查询超时（超时即 SERVFAIL，不无限等）。
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// 上游响应最大字节数（够用且不成为放大面）。
const MAX_UPSTREAM_PACKET: usize = 4096;

/// DNS 名字与虚拟 IP 的映射项。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    /// 完整 FQDN（如 `node-a.mesh.test-net`）。
    pub name: String,
    /// 虚拟 IPv4。
    pub ipv4: Option<std::net::Ipv4Addr>,
    /// 虚拟 IPv6。
    pub ipv6: Option<std::net::Ipv6Addr>,
}

/// P3.2：由描述符生成 DNS 名字（纯函数）。
///
/// - 有 `alias` → `<alias>.mesh.<network>`；
/// - 无 `alias` → 回退 `<node_id 前 8 位>.mesh.<network>`。
///
/// 两条路径都保留 `.mesh.<network>` 后缀 —— `DnsHandle::lookup()` 只解析该
/// mesh 域内的名字（绝不递归公网），去掉 `.mesh` 会让回退记录永远查不到。
pub fn dns_name(alias: Option<&str>, node_id: NodeId, network_name: &str) -> String {
    match alias {
        Some(a) if !a.is_empty() => format!("{a}.mesh.{network_name}"),
        _ => {
            let id = node_id.to_string();
            let short = &id[..8.min(id.len())];
            format!("{short}.mesh.{network_name}")
        }
    }
}

/// P3.2：由 LSDB 描述符快照生成 DNS 记录表（**纯函数**，确定性单测用）。
///
/// - 过滤无虚拟 IP 的描述符；
/// - 名字走 [`dns_name`]；
/// - **同别名冲突**：不强制唯一性，按 `node_id` 字典序小者胜出
///   （[`alias_conflict_winner`]），另一者丢弃并 `tracing::warn` 告警；
///   结果与 Gossip 到达顺序无关。
///
/// 不改变 `DnsHandle` 的 `upsert/remove/sync/lookup` 语义，也不触碰
/// DNS 监听与系统 DNS 配置逻辑。
pub fn dns_records_from_descriptors(
    descriptors: &[NodeDescriptor],
    network_name: &str,
) -> Vec<DnsRecord> {
    let mut winners: BTreeMap<String, (NodeId, DnsRecord)> = BTreeMap::new();
    for d in descriptors {
        let ipv4 = d.virtual_ipv4;
        let ipv6 = d.virtual_ipv6;
        if ipv4.is_none() && ipv6.is_none() {
            continue;
        }
        let name = dns_name(d.alias.as_deref(), d.node_id, network_name).to_lowercase();
        let record = DnsRecord {
            name: name.clone(),
            ipv4,
            ipv6,
        };
        match winners.get(&name) {
            Some((current_id, _)) => {
                let winner = alias_conflict_winner(*current_id, d.node_id);
                if winner == d.node_id {
                    tracing::warn!(
                        name = %name,
                        kept_node = %d.node_id,
                        dropped_node = %current_id,
                        "P3.2 设备名冲突：node_id 字典序小者保留"
                    );
                    winners.insert(name, (d.node_id, record));
                } else {
                    tracing::warn!(
                        name = %name,
                        kept_node = %current_id,
                        dropped_node = %d.node_id,
                        "P3.2 设备名冲突：丢弃重复名字（node_id 字典序较大）"
                    );
                }
            }
            None => {
                winners.insert(name, (d.node_id, record));
            }
        }
    }
    winners.into_values().map(|(_, r)| r).collect()
}

/// split DNS 规则：域名后缀 → 专用 nameserver。
///
/// 匹配按**最长后缀优先**（`a.b.example.com` 同时命中 `b.example.com` 与
/// `example.com` 时取前者），保证规则可叠加且结果确定。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitDnsRule {
    /// 域名后缀（不含前导点；大小写不敏感；匹配时按 label 边界对齐）。
    pub suffix: String,
    /// 命中该后缀时使用的 nameserver（`IP:端口`）。
    pub nameserver: SocketAddr,
}

impl SplitDnsRule {
    /// 归一化后缀（小写、去尾点、去前导点）。
    pub fn normalized_suffix(&self) -> String {
        self.suffix
            .trim()
            .trim_end_matches('.')
            .trim_start_matches('.')
            .to_lowercase()
    }

    /// 是否命中（按 label 边界：`example.com` 不匹配 `notexample.com`）。
    pub fn matches(&self, qname: &str) -> bool {
        let suffix = self.normalized_suffix();
        if suffix.is_empty() {
            return false;
        }
        let q = qname.trim_end_matches('.').to_lowercase();
        q == suffix || q.ends_with(&format!(".{suffix}"))
    }
}

/// 上游转发配置（`None` = 完全不转发，域外一律 NXDOMAIN）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpstreamConfig {
    /// 默认 nameserver（split DNS 规则都没命中时使用；空 = 不转发）。
    pub nameservers: Vec<SocketAddr>,
    /// split DNS 规则（最长后缀优先于默认 nameserver）。
    pub split: Vec<SplitDnsRule>,
}

impl UpstreamConfig {
    /// 是否配置了任何可转发的 nameserver。
    pub fn is_enabled(&self) -> bool {
        !self.nameservers.is_empty() || !self.split.is_empty()
    }

    /// 为查询名挑选 nameserver：split 规则（最长后缀）→ 默认 → `None`（不转发）。
    ///
    /// 纯函数（不触碰网络），便于单测固化「最长后缀优先」与「不猜系统 DNS」。
    pub fn resolve_nameserver(&self, qname: &str) -> Option<SocketAddr> {
        let mut best: Option<(usize, SocketAddr)> = None;
        for rule in &self.split {
            if rule.matches(qname) {
                let len = rule.normalized_suffix().len();
                if best.map(|(l, _)| len > l).unwrap_or(true) {
                    best = Some((len, rule.nameserver));
                }
            }
        }
        if let Some((_, addr)) = best {
            return Some(addr);
        }
        self.nameservers.first().copied()
    }
}

/// 内置 DNS 的配置。
#[derive(Clone, Debug)]
pub struct DnsConfig {
    /// 监听地址（默认只监听回环）。
    pub listen: SocketAddr,
    /// 网络名（用于构造 `<host>.mesh.<network>` 后缀）。
    pub network_name: String,
    /// 是否把本机 DNS 指向该监听器（退出时恢复）。
    pub configure_system_dns: bool,
    /// 上游转发配置（None = 域外一律 NXDOMAIN，绝不递归公网）。
    pub upstream: Option<UpstreamConfig>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:15353".parse().expect("默认 DNS 监听地址应合法"),
            network_name: "mesh".into(),
            upstream: None,
            configure_system_dns: false,
        }
    }
}

/// 把一个**域外**查询转发到上游 nameserver，返回可直接回给客户端的响应。
///
/// 安全约束（见模块文档「上游转发的安全边界」）：
/// - 只发往 [`UpstreamConfig::resolve_nameserver`] 选出的**显式配置**地址；
/// - **不**附带 EDNS 客户端子网（不把内网拓扑泄露给上游）；
/// - 响应必须 `id` 与 `query.name` 都匹配才采纳（防串包 / 防投毒）；
/// - 超时或任何失败都返回 `None`（调用方回 SERVFAIL）。
async fn forward_upstream(
    upstream: &UpstreamConfig,
    request: &hickory_proto::op::Message,
    query: &hickory_proto::op::Query,
) -> Option<hickory_proto::op::Message> {
    let qname = query.name().to_string();
    let target = upstream.resolve_nameserver(&qname)?;
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let bytes = request.to_vec().ok()?;
    socket.send_to(&bytes, target).await.ok()?;
    let mut buf = vec![0u8; MAX_UPSTREAM_PACKET];
    let fut = async {
        loop {
            let (len, from) = socket.recv_from(&mut buf).await.ok()?;
            if from != target {
                // 非请求目标发来的包一律丢弃（防投毒）。
                continue;
            }
            let msg = hickory_proto::op::Message::from_vec(&buf[..len]).ok()?;
            if msg.metadata.id != request.metadata.id {
                continue;
            }
            if msg.queries.first().map(|q| q.name()) != Some(query.name()) {
                continue;
            }
            return Some(msg);
        }
    };
    match tokio::time::timeout(UPSTREAM_TIMEOUT, fut).await {
        Ok(Some(msg)) => Some(msg),
        Ok(None) => None,
        Err(_) => {
            tracing::debug!(%qname, %target, "上游 DNS 转发超时");
            None
        }
    }
}

/// 内置 DNS 服务循环（UDP）。
///
/// mesh 域内查询由本表应答；域外查询仅在显式配置了上游时才转发，
/// 否则一律 NXDOMAIN。单个畸形包只记 DEBUG 后丢弃，不向发送方反射错误
/// （避免成为放大器）。
pub async fn serve(handle: DnsHandle, socket: tokio::net::UdpSocket) {
    const MAX_DNS_PACKET: usize = 4096;
    let mut buf = vec![0u8; MAX_DNS_PACKET];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "内置 DNS recv_from 失败");
                continue;
            }
        };
        let msg = match hickory_proto::op::Message::from_vec(&buf[..len]) {
            Ok(m) => m,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "内置 DNS 收到无法解码的报文");
                continue;
            }
        };
        if msg.metadata.message_type != MessageType::Query || msg.metadata.op_code != OpCode::Query
        {
            continue;
        }
        let Some(query) = msg.queries.first().cloned() else {
            continue;
        };
        let answers: Vec<DnsRecord> = handle
            .lookup(&query.name().to_string())
            .into_iter()
            .collect();
        let response = if !answers.is_empty() {
            DnsHandle::build_response(msg.metadata.id, &query, &answers)
        } else if handle.is_mesh_name(&query.name().to_string()) {
            // mesh 域内但未命中：**绝不**转发（防 mesh 名字外泄）。
            DnsHandle::build_nxdomain(msg.metadata.id, &query)
        } else {
            match handle.upstream() {
                Some(upstream) if upstream.is_enabled() => {
                    match forward_upstream(&upstream, &msg, &query).await {
                        Some(upstream_msg) => upstream_msg,
                        None => {
                            tracing::debug!(peer = %peer, "上游转发失败，回 SERVFAIL");
                            DnsHandle::build_servfail(msg.metadata.id, &query)
                        }
                    }
                }
                _ => DnsHandle::build_nxdomain(msg.metadata.id, &query),
            }
        };
        match response.to_vec() {
            Ok(bytes) => {
                if let Err(e) = socket.send_to(&bytes, peer).await {
                    tracing::debug!(%peer, error = %e, "内置 DNS send_to 失败");
                }
            }
            Err(e) => tracing::debug!(%peer, error = %e, "内置 DNS 响应编码失败"),
        }
    }
}

pub struct DnsState {
    /// 名字 → 虚拟 IP。
    records: Mutex<HashMap<String, DnsRecord>>,
    /// 已做的系统 DNS 修改（用于退出恢复）。
    restore: Mutex<Option<SystemDnsRestore>>,
    config: DnsConfig,
}

/// 系统 DNS 的恢复动作（平台相关，退出时执行）。
#[derive(Debug, Default)]
pub struct SystemDnsRestore {
    /// 恢复前的原始 DNS 设置（Windows 为主）。
    pub previous: Vec<String>,
    /// 是否已修改系统 DNS。
    pub modified: bool,
}

/// 内置 DNS 句柄。
#[derive(Clone)]
pub struct DnsHandle {
    state: Arc<DnsState>,
}

impl DnsHandle {
    /// 创建（不启动）。
    pub fn new(config: DnsConfig) -> Self {
        Self {
            state: Arc::new(DnsState {
                records: Mutex::new(HashMap::new()),
                restore: Mutex::new(None),
                config,
            }),
        }
    }

    /// 后缀（`<host>.mesh.<network>`）。
    pub fn suffix(&self) -> String {
        format!(".mesh.{}", self.state.config.network_name)
    }

    /// 注册一条记录。
    pub fn upsert(&self, record: DnsRecord) {
        let mut map = self.state.records.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(record.name.to_lowercase(), record);
    }

    /// 移除一条记录。
    pub fn remove(&self, name: &str) {
        let mut map = self.state.records.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&name.to_lowercase());
    }

    /// 同步整个记录表（以 LSDB 为准；被移除的记录会从表中消失）。
    pub fn sync(&self, records: Vec<DnsRecord>) {
        let mut map = self.state.records.lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
        for r in records {
            map.insert(r.name.to_lowercase(), r);
        }
    }

    /// 查询（仅 mesh 域内；域外一律不解析）。
    /// 名字是否落在 mesh 域内（**转发决策的关键判据**）。
    ///
    /// mesh 域内的未命中查询**绝不**转发上游 —— 这是「开启转发」与
    /// 「泄露 mesh 内部名字」之间的硬边界。
    pub fn is_mesh_name(&self, qname: &str) -> bool {
        let q = qname.trim_end_matches('.').to_lowercase();
        q.ends_with(&self.suffix().to_lowercase())
    }

    /// 上游转发配置（`None` = 不转发）。
    pub fn upstream(&self) -> Option<UpstreamConfig> {
        self.state.config.upstream.clone()
    }

    pub fn lookup(&self, qname: &str) -> Option<DnsRecord> {
        let q = qname.trim_end_matches('.').to_lowercase();
        // 只有以 mesh 后缀结尾的查询才在本表内解析。
        if !q.ends_with(&self.suffix().to_lowercase()) {
            return None;
        }
        self.state
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&q)
            .cloned()
    }

    /// 记录总数（观测用）。
    pub fn record_count(&self) -> usize {
        self.state
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// 退出恢复：撤销对系统 DNS 的修改。
    ///
    /// **幂等**：可重复调用；已恢复则直接返回。
    pub fn restore_system_dns(&self) {
        let restore = self
            .state
            .restore
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(restore) = restore else { return };
        if !restore.modified {
            return;
        }
        platform::restore_system_dns(&restore);
    }

    /// 把系统 DNS 指向本机 DNS（需显式开启）。
    pub fn configure_system_dns(&self) -> Result<(), DnsError> {
        if !self.state.config.configure_system_dns {
            return Ok(());
        }
        let previous = platform::read_system_dns();
        platform::set_system_dns(&self.state.config.listen)?;
        let mut slot = self.state.restore.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(SystemDnsRestore {
            previous,
            modified: true,
        });
        Ok(())
    }

    /// 构造一个响应消息（给定查询 ID 与答案）。
    pub fn build_response(
        id: u16,
        query: &hickory_proto::op::Query,
        answers: &[DnsRecord],
    ) -> hickory_proto::op::Message {
        let mut msg = hickory_proto::op::Message::new(id, MessageType::Response, OpCode::Query);
        msg.metadata.recursion_desired = false;
        msg.metadata.recursion_available = false;
        msg.metadata.authoritative = true;
        msg.metadata.response_code = ResponseCode::NoError;
        msg.queries.push(query.clone());
        let qtype = query.query_type();
        let want_a = matches!(qtype, RecordType::A | RecordType::ANY);
        let want_aaaa = matches!(qtype, RecordType::AAAA | RecordType::ANY);
        for record in answers {
            if want_a {
                if let Some(ipv4) = record.ipv4 {
                    msg.add_answer(hickory_proto::rr::Record::from_rdata(
                        query.name().clone(),
                        60,
                        hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(ipv4)),
                    ));
                }
            }
            if want_aaaa {
                if let Some(ipv6) = record.ipv6 {
                    msg.add_answer(hickory_proto::rr::Record::from_rdata(
                        query.name().clone(),
                        60,
                        hickory_proto::rr::RData::AAAA(hickory_proto::rr::rdata::AAAA(ipv6)),
                    ));
                }
            }
        }
        msg
    }

    /// 构造 NXDOMAIN 响应（域外或未命中）。
    /// 构造 SERVFAIL 响应（上游不可达 / 超时 / 响应不匹配）。
    ///
    /// **刻意不用 NXDOMAIN**：NXDOMAIN 会被客户端当作「这个名字不存在」并缓存，
    /// 把「上游暂时连不上」变成持久故障；SERVFAIL 让客户端换解析器重试。
    pub fn build_servfail(id: u16, query: &hickory_proto::op::Query) -> hickory_proto::op::Message {
        let mut msg = hickory_proto::op::Message::new(id, MessageType::Response, OpCode::Query);
        msg.metadata.recursion_desired = false;
        msg.metadata.recursion_available = false;
        msg.metadata.authoritative = true;
        msg.metadata.response_code = ResponseCode::ServFail;
        msg.queries.push(query.clone());
        msg
    }

    pub fn build_nxdomain(id: u16, query: &hickory_proto::op::Query) -> hickory_proto::op::Message {
        let mut msg = hickory_proto::op::Message::new(id, MessageType::Response, OpCode::Query);
        msg.metadata.recursion_desired = false;
        msg.metadata.recursion_available = false;
        msg.metadata.authoritative = true;
        msg.metadata.response_code = ResponseCode::NXDomain;
        msg.queries.push(query.clone());
        msg
    }
}

/// 内置 DNS 错误。
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("DNS 服务器启动失败: {0}")]
    Start(String),
    #[error("平台不支持该操作: {0}")]
    Unsupported(String),
}

/// 平台相关的系统 DNS 操作。
#[cfg(target_os = "windows")]
mod platform {
    use super::{DnsError, SystemDnsRestore};
    use std::net::SocketAddr;

    /// 读取当前系统 DNS（Windows: 通过 `netsh`）。
    pub fn read_system_dns() -> Vec<String> {
        let out = std::process::Command::new("netsh")
            .args(["interface", "ip", "show", "dns"])
            .output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|l| {
                    l.split_whitespace()
                        .last()
                        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
                        .map(|s| s.to_string())
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// 把系统 DNS 指向本机 DNS。
    ///
    /// **注意**：Windows 上修改网卡 DNS 需要管理员权限；失败时**如实返回错误**，
    /// 不静默忽略（避免用户以为已生效）。
    pub fn set_system_dns(listen: &SocketAddr) -> Result<(), DnsError> {
        let ip = listen.ip();
        let status = std::process::Command::new("netsh")
            .args([
                "interface",
                "ip",
                "set",
                "dns",
                "name=*",
                &format!("addr={ip}"),
                "static",
            ])
            .status();
        match status {
            Ok(s) if s.success() => Ok(()),
            Ok(s) => Err(DnsError::Start(format!(
                "netsh 设置系统 DNS 失败（退出码 {}）；需管理员权限",
                s.code().unwrap_or(-1)
            ))),
            Err(e) => Err(DnsError::Start(format!("netsh 不可用: {e}"))),
        }
    }

    /// 恢复系统 DNS。
    pub fn restore_system_dns(restore: &SystemDnsRestore) {
        // 优先恢复原始 DNS；无原始值则回到 DHCP 自动获取。
        if restore.previous.is_empty() {
            let _ = std::process::Command::new("netsh")
                .args(["interface", "ip", "set", "dns", "name=*", "dhcp"])
                .status();
            return;
        }
        for dns in &restore.previous {
            let _ = std::process::Command::new("netsh")
                .args([
                    "interface",
                    "ip",
                    "set",
                    "dns",
                    "name=*",
                    &format!("addr={dns}"),
                    "static",
                ])
                .status();
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod platform {
    use super::{DnsError, SystemDnsRestore};
    use std::net::SocketAddr;

    /// 读取当前系统 DNS（Linux: 解析 `/etc/resolv.conf`）。
    pub fn read_system_dns() -> Vec<String> {
        std::fs::read_to_string("/etc/resolv.conf")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                l.split_whitespace()
                    .find_map(|w| w.strip_prefix("nameserver"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .collect()
    }

    /// 把系统 DNS 指向本机 DNS（Linux: 写 `/etc/resolv.conf`）。
    pub fn set_system_dns(listen: &SocketAddr) -> Result<(), DnsError> {
        let ip = listen.ip();
        let content = format!("# MobiHop 内置 DNS（退出时自动恢复）\nnameserver {ip}\n");
        std::fs::write("/etc/resolv.conf", content).map_err(|e| {
            DnsError::Start(format!(
                "写入 /etc/resolv.conf 失败: {e}（需 root，且文件可能为只读 bind-mount）"
            ))
        })
    }

    /// 恢复系统 DNS。
    pub fn restore_system_dns(restore: &SystemDnsRestore) {
        if restore.previous.is_empty() {
            let _ = std::fs::write("/etc/resolv.conf", "nameserver 1.1.1.1\n");
            return;
        }
        let mut content = String::from("# MobiHop 内置 DNS（已恢复）\n");
        for dns in &restore.previous {
            content.push_str(&format!("nameserver {dns}\n"));
        }
        let _ = std::fs::write("/etc/resolv.conf", content);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::Name;

    fn handle() -> DnsHandle {
        DnsHandle::new(DnsConfig {
            listen: "127.0.0.1:15353".parse().unwrap(),
            network_name: "test-net".into(),
            configure_system_dns: false,
            upstream: None,
        })
    }

    #[test]
    fn suffix_is_mesh_scoped() {
        assert_eq!(handle().suffix(), ".mesh.test-net");
    }

    #[test]
    fn lookup_only_resolves_inside_mesh_suffix() {
        let h = handle();
        h.upsert(DnsRecord {
            name: "node-a.mesh.test-net".into(),
            ipv4: Some("10.77.0.2".parse().unwrap()),
            ipv6: None,
        });
        // 命中（大小写不敏感 + 尾点容忍）。
        assert!(h.lookup("node-a.mesh.test-net").is_some());
        assert!(h.lookup("NODE-A.MESH.TEST-NET.").is_some());
        // 域外不解析（绝不递归公网）。
        assert!(h.lookup("example.com").is_none());
        assert!(h.lookup("node-a.other-net").is_none());
    }

    #[test]
    fn sync_replaces_entire_table() {
        let h = handle();
        h.upsert(DnsRecord {
            name: "a.mesh.test-net".into(),
            ipv4: Some("10.77.0.1".parse().unwrap()),
            ipv6: None,
        });
        assert_eq!(h.record_count(), 1);
        h.sync(vec![DnsRecord {
            name: "b.mesh.test-net".into(),
            ipv4: Some("10.77.0.2".parse().unwrap()),
            ipv6: None,
        }]);
        assert_eq!(h.record_count(), 1);
        assert!(h.lookup("a.mesh.test-net").is_none());
        assert!(h.lookup("b.mesh.test-net").is_some());
    }

    #[test]
    fn remove_deletes_record() {
        let h = handle();
        h.upsert(DnsRecord {
            name: "a.mesh.test-net".into(),
            ipv4: Some("10.77.0.1".parse().unwrap()),
            ipv6: None,
        });
        h.remove("a.mesh.test-net");
        assert_eq!(h.record_count(), 0);
    }

    #[test]
    fn restore_system_dns_is_idempotent_and_safe_when_disabled() {
        let h = handle();
        // 未开启系统 DNS 修改时，恢复是安全的空操作。
        h.restore_system_dns();
        h.restore_system_dns();
    }

    #[test]
    fn configure_system_dns_is_noop_when_disabled() {
        let h = handle();
        // 默认关闭 → 不触碰系统设置，直接成功。
        assert!(h.configure_system_dns().is_ok());
    }

    #[tokio::test]
    async fn udp_server_answers_mesh_a_and_nxdomain_outside() {
        let h = handle();
        h.sync(vec![DnsRecord {
            name: "node-a.mesh.test-net".into(),
            ipv4: Some("10.77.0.2".parse().unwrap()),
            ipv6: None,
        }]);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        tokio::spawn(serve(h, socket));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Message::new(0x1234, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("node-a.mesh.test-net.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&query.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("DNS 查询应收到响应")
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.iter().any(|r| matches!(
            r.data,
            hickory_proto::rr::RData::A(a) if a.0 == std::net::Ipv4Addr::new(10, 77, 0, 2)
        )));

        let mut outside = Message::new(0x5678, MessageType::Query, OpCode::Query);
        outside.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&outside.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("域外查询也应收到 NXDOMAIN")
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    }
    // -----------------------------------------------------------------------
    // P1-1：上游转发与 split DNS
    // -----------------------------------------------------------------------

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn rule(suffix: &str, ns: &str) -> SplitDnsRule {
        SplitDnsRule {
            suffix: suffix.into(),
            nameserver: addr(ns),
        }
    }

    #[test]
    fn upstream_disabled_by_default_never_forwards() {
        // 默认配置 = 不转发：域外没有 nameserver 可选。
        assert!(handle().upstream().is_none());
        let empty = UpstreamConfig::default();
        assert!(!empty.is_enabled());
        assert_eq!(empty.resolve_nameserver("example.com"), None);
    }

    #[test]
    fn split_dns_prefers_longest_suffix() {
        let up = UpstreamConfig {
            nameservers: vec![addr("9.9.9.9:53")],
            split: vec![
                rule("example.com", "1.1.1.1:53"),
                rule("corp.example.com", "2.2.2.2:53"),
            ],
        };
        // 最长后缀优先。
        assert_eq!(
            up.resolve_nameserver("db.corp.example.com"),
            Some(addr("2.2.2.2:53"))
        );
        assert_eq!(
            up.resolve_nameserver("www.example.com"),
            Some(addr("1.1.1.1:53"))
        );
        // 未命中任何规则 → 默认 nameserver。
        assert_eq!(
            up.resolve_nameserver("example.org"),
            Some(addr("9.9.9.9:53"))
        );
    }

    #[test]
    fn split_dns_matches_on_label_boundary_only() {
        let up = UpstreamConfig {
            nameservers: vec![],
            split: vec![rule("example.com", "1.1.1.1:53")],
        };
        assert_eq!(
            up.resolve_nameserver("a.example.com"),
            Some(addr("1.1.1.1:53"))
        );
        assert_eq!(
            up.resolve_nameserver("example.com"),
            Some(addr("1.1.1.1:53"))
        );
        // 后缀相同但不是 label 边界 ⇒ 不匹配（否则会把 notexample.com 误判）。
        assert_eq!(up.resolve_nameserver("notexample.com"), None);
    }

    #[test]
    fn split_dns_suffix_is_case_and_dot_insensitive() {
        let up = UpstreamConfig {
            nameservers: vec![],
            split: vec![rule(".Example.COM.", "1.1.1.1:53")],
        };
        assert_eq!(
            up.resolve_nameserver("A.EXAMPLE.com."),
            Some(addr("1.1.1.1:53"))
        );
    }

    #[test]
    fn mesh_names_are_never_forwarded() {
        // 这是「开启转发」与「泄露 mesh 内部名字」之间的硬边界：
        // mesh 域内查询永远走本表 / NXDOMAIN，绝不进 forward_upstream。
        let h = handle();
        assert!(h.is_mesh_name("node-a.mesh.test-net"));
        assert!(h.is_mesh_name("NODE-A.MESH.TEST-NET."));
        assert!(!h.is_mesh_name("example.com"));
        // 即使配了上游，mesh 域内未命中也必须是 NXDOMAIN（由 serve 分支保证）。
        assert!(h.lookup("missing.mesh.test-net").is_none());
    }

    #[tokio::test]
    async fn upstream_unreachable_yields_servfail_not_nxdomain() {
        // 上游指向一个必然没人监听的端口 ⇒ 必须 SERVFAIL（不是 NXDOMAIN），
        // 否则客户端会把「暂时连不上」缓存成「这个名字不存在」。
        let h = DnsHandle::new(DnsConfig {
            listen: "127.0.0.1:15353".parse().unwrap(),
            network_name: "test-net".into(),
            configure_system_dns: false,
            upstream: Some(UpstreamConfig {
                nameservers: vec![addr("127.0.0.1:1")],
                split: vec![],
            }),
        });
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        tokio::spawn(serve(h, socket));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Message::new(0xABCD, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&query.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            client.recv_from(&mut buf),
        )
        .await
        .expect("应收到 SERVFAIL 响应")
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn upstream_forwards_outside_mesh_and_answers_from_upstream() {
        // 起一个假上游：只回固定 A 记录，验证转发链路真的把查询送到了上游。
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (len, from) = upstream.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..len]).unwrap();
            let q = req.queries.first().cloned().unwrap();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.response_code = ResponseCode::NoError;
            resp.queries.push(q.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                q.name().clone(),
                60,
                hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(
                    203, 0, 113, 7,
                ))),
            ));
            upstream
                .send_to(&resp.to_vec().unwrap(), from)
                .await
                .unwrap();
        });

        let h = DnsHandle::new(DnsConfig {
            listen: "127.0.0.1:15353".parse().unwrap(),
            network_name: "test-net".into(),
            configure_system_dns: false,
            upstream: Some(UpstreamConfig {
                nameservers: vec![upstream_addr],
                split: vec![],
            }),
        });
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        tokio::spawn(serve(h, socket));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Message::new(0x4321, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&query.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            client.recv_from(&mut buf),
        )
        .await
        .expect("应收到上游答案")
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.id, 0x4321);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.iter().any(|r| matches!(
            r.data,
            hickory_proto::rr::RData::A(a) if a.0 == std::net::Ipv4Addr::new(203, 0, 113, 7)
        )));
    }

    #[tokio::test]
    async fn mesh_name_is_not_forwarded_even_when_upstream_configured() {
        // 配了上游也不许把 mesh 域内的未命中名字送出去。
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_clone = hit.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // 只等一次：若 mesh 名字被转发，这里会被唤醒。
            if tokio::time::timeout(
                std::time::Duration::from_secs(2),
                upstream.recv_from(&mut buf),
            )
            .await
            .is_ok()
            {
                hit_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let h = DnsHandle::new(DnsConfig {
            listen: "127.0.0.1:15353".parse().unwrap(),
            network_name: "test-net".into(),
            configure_system_dns: false,
            upstream: Some(UpstreamConfig {
                nameservers: vec![upstream_addr],
                split: vec![],
            }),
        });
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        tokio::spawn(serve(h, socket));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Message::new(0x7777, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("secret-box.mesh.test-net.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&query.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.recv_from(&mut buf),
        )
        .await
        .expect("mesh 域内未命中应回 NXDOMAIN")
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
        // 给上游一点时间确认它没收到任何包。
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !hit.load(std::sync::atomic::Ordering::SeqCst),
            "mesh 域内的名字绝不能被转发到上游"
        );
    }
    #[tokio::test]
    async fn split_dns_rule_routes_to_its_own_upstream() {
        // split DNS 的**真实链路**验证：同一服务里两个后缀各走自己的上游。
        let corp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let corp_addr = corp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (len, from) = corp.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..len]).unwrap();
            let q = req.queries.first().cloned().unwrap();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.response_code = ResponseCode::NoError;
            resp.queries.push(q.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                q.name().clone(),
                60,
                hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(
                    10, 0, 0, 42,
                ))),
            ));
            corp.send_to(&resp.to_vec().unwrap(), from).await.unwrap();
        });

        let h = DnsHandle::new(DnsConfig {
            listen: "127.0.0.1:15353".parse().unwrap(),
            network_name: "test-net".into(),
            configure_system_dns: false,
            upstream: Some(UpstreamConfig {
                // 默认 nameserver 指向必然失败的端口：若 split 没生效会拿到 SERVFAIL。
                nameservers: vec![addr("127.0.0.1:1")],
                split: vec![rule("corp.example.com", &corp_addr.to_string())],
            }),
        });
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        tokio::spawn(serve(h, socket));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Message::new(0x1111, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("db.corp.example.com.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&query.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            client.recv_from(&mut buf),
        )
        .await
        .expect("split 规则应命中专用上游")
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.iter().any(|r| matches!(
            r.data,
            hickory_proto::rr::RData::A(a) if a.0 == std::net::Ipv4Addr::new(10, 0, 0, 42)
        )));
    }

    #[tokio::test]
    async fn non_matching_suffix_falls_back_to_default_nameserver() {
        // 未命中 split 规则时必须走默认 nameserver（不是 NXDOMAIN）。
        let default_ns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let default_addr = default_ns.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (len, from) = default_ns.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..len]).unwrap();
            let q = req.queries.first().cloned().unwrap();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.response_code = ResponseCode::NoError;
            resp.queries.push(q.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                q.name().clone(),
                60,
                hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(
                    198, 51, 100, 9,
                ))),
            ));
            default_ns
                .send_to(&resp.to_vec().unwrap(), from)
                .await
                .unwrap();
        });

        let h = DnsHandle::new(DnsConfig {
            listen: "127.0.0.1:15353".parse().unwrap(),
            network_name: "test-net".into(),
            configure_system_dns: false,
            upstream: Some(UpstreamConfig {
                nameservers: vec![default_addr],
                split: vec![rule("corp.example.com", "127.0.0.1:1")],
            }),
        });
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        tokio::spawn(serve(h, socket));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Message::new(0x2222, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("other.example.org.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&query.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            client.recv_from(&mut buf),
        )
        .await
        .expect("未命中 split 应回落到默认 nameserver")
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.iter().any(|r| matches!(
            r.data,
            hickory_proto::rr::RData::A(a) if a.0 == std::net::Ipv4Addr::new(198, 51, 100, 9)
        )));
    }
}
