//! M5 子网代理网关：双模式 NAT44 与平台抽象。
//!
//! 综合计划 §7 M5 要求网关转发双模式：
//! - [`GatewayMode::KernelNat`]（Linux 快路径）：`ip_forward` + nftables `masquerade`，
//!   由 [`crate::platform`] 命令式下发，需 `CAP_NET_ADMIN`。
//! - [`GatewayMode::UserNat`]（跨平台，Windows 默认）：用户态 NAT44 转换核心
//!   [`Nat44Translator`]——用 `smoltcp::wire` 校验/解析 IPv4 头，自研 Internet 校验和
//!   重算，维护双向端口映射；纯内存、无需特权、可确定性单测。
//!
//! **物理 LAN 出口（P2.5 新增，Linux）**：[`UserNatLan`] 把用户态 NAT44 接到真实协议栈：
//! 网关**自建一个 LAN 侧 TUN**（不做 raw socket，避免 `CAP_NET_RAW` 面），用
//! `ip rule iif <mesh_tun> table <id>` 把「从 mesh 收到的、去往本网关 LAN 子网」的包
//! 路由到该 TUN；本进程读 TUN → [`Nat44Translator`] SNAT → 写回 TUN 由内核转发到物理
//! LAN（回程相反：物理 LAN 发往 NAT 源地址的包由内核按 `nat_ip/32 dev lan_tun` 路由进
//! TUN → DNAT → 写回 mesh TUN）。NAT 源地址取子网内次高可用地址，并由
//! `proxy_arp` 代答 ARP。Windows 无此路径（`user-nat` 仅剩包级核心）。
//!
//! `Nat44Translator` 同时支持 TCP / UDP / **ICMP echo**（echo identifier 视作端口映射）。
//!
//! 洁净室：NAT44 端口映射与校验和重算为通用算法自研；仅用 smoltcp wire 层做包头
//! 合法性校验（0BSD，见 ADR/deny.toml 白名单），不复制任何第三方组网实现。

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ipnet::{IpNet, Ipv4Net};
use smoltcp::wire::{IpProtocol, Ipv4Packet};

use crate::error::DataPlaneError;
use crate::platform;
#[cfg(all(target_os = "linux", feature = "tappers"))]
use crate::tun::TunDevice;

/// NAT 会话默认空闲超时。
pub const NAT_SESSION_TTL: Duration = Duration::from_secs(300);
/// 内核 NAT 使用的 nft 表名（reconcile 据此删除整张表）。
pub const KERNEL_NAT_TABLE: &str = "mobihop";
/// 用户态端口池起点（避开知名端口）。
const PORT_POOL_START: u16 = 32768;

/// 网关工作模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GatewayMode {
    /// 跨平台用户态 NAT44（默认）。
    #[default]
    UserNat,
    /// Linux 内核 NAT（ip_forward + nftables masquerade）。
    KernelNat,
}

impl GatewayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserNat => "user-nat",
            Self::KernelNat => "kernel-nat",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "user-nat" | "usernat" | "user" => Some(Self::UserNat),
            "kernel-nat" | "kernelnat" | "kernel" => Some(Self::KernelNat),
            _ => None,
        }
    }
}

/// 网关配置（由 node 配置层装配）。
#[derive(Clone, Debug, Default)]
pub struct GatewayConfig {
    pub mode: GatewayMode,
    /// UserNat 的 SNAT 源地址（网关在物理 LAN 上的 IPv4）。
    pub lan_ip: Option<Ipv4Addr>,
    /// KernelNat 的出接口（物理 LAN 网卡名）。
    pub lan_interface: Option<String>,
    /// 本机宣告的代理子网。
    pub subnets: Vec<IpNet>,
    /// 对端子网（= 节点配置 `routes` 中的 peer LAN CIDR）。
    ///
    /// user-nat 用它：① 捕获 LAN→mesh 的出站流量做 SNAT；② 识别「对端网关 NAT 源地址」
    /// （子网内次高地址）的回程包，避免二次 NAT。kernel-nat 不使用。
    pub peer_subnets: Vec<IpNet>,
    /// mesh TUN 的 MTU（user-nat 把 LAN 回程包写回 mesh 时按此分片；0 = 用 1500）。
    pub mtu: u16,
}

// ---------------------------------------------------------------------------
// 用户态 NAT44 转换核心（纯内存、可测）
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum L4 {
    Tcp,
    Udp,
    /// ICMP echo（request/reply）；identifier 复用「端口映射」语义。
    Icmp,
}

impl L4 {
    fn ip_protocol(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
        }
    }

    /// L4 头内校验和字段偏移。
    fn checksum_offset(self) -> usize {
        match self {
            Self::Tcp => 16,
            Self::Udp => 6,
            Self::Icmp => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    proto: L4,
}

struct Binding {
    key: FlowKey,
    last_seen: Instant,
}

struct Parsed {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    /// TCP/UDP 源端口；ICMP echo 下为 identifier（映射语义同端口）。
    src_port: u16,
    dst_port: u16,
    proto: L4,
    /// ICMP 类型（仅 proto = Icmp 时有意义；8=request, 0=reply）。
    icmp_type: u8,
    header_len: usize,
    total_len: usize,
}

/// IPv4/TCP/UDP NAT44 转换器（出站 SNAT、入站 DNAT，双向端口映射）。
pub struct Nat44Translator {
    external_ip: Ipv4Addr,
    next_port: u16,
    outbound: HashMap<FlowKey, u16>,
    inbound: HashMap<u16, Binding>,
    ttl: Duration,
    /// TCP SYN/SYN-ACK 的 MSS 上限（避免 LAN 侧 1500B 报文落到 mesh MTU 以下的分片）。
    mss_clamp: Option<u16>,
}

impl Nat44Translator {
    pub fn new(external_ip: Ipv4Addr) -> Self {
        Self {
            external_ip,
            next_port: PORT_POOL_START,
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            ttl: NAT_SESSION_TTL,
            mss_clamp: None,
        }
    }

    /// 覆盖会话空闲超时（测试用可控时长；生产用 [`NAT_SESSION_TTL`]）。
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// 设置 TCP SYN/SYN-ACK 的 MSS 上限（NAT 侧 MSS clamping；0 = 关闭）。
    pub fn with_mss_clamp(mut self, mss: u16) -> Self {
        self.mss_clamp = (mss > 0).then_some(mss);
        self
    }

    pub fn external_ip(&self) -> Ipv4Addr {
        self.external_ip
    }

    pub fn session_count(&self) -> usize {
        self.outbound.len()
    }

    /// 出站：把内网虚拟源 IP:端口 SNAT 成网关 `external_ip:分配端口`。
    /// 返回重写后的完整 IPv4 包（校验和已重算）；非法/非 TCP-UDP/无端口可用返回 None。
    pub fn translate_outbound(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let parsed = parse_packet(packet)?;
        // ICMP 只映射 echo request；其余类型（不可达/超时）没有端口映射语义。
        if parsed.proto == L4::Icmp && parsed.icmp_type != 8 {
            return None;
        }
        let key = FlowKey {
            src: parsed.src,
            src_port: parsed.src_port,
            dst: parsed.dst,
            dst_port: parsed.dst_port,
            proto: parsed.proto,
        };
        let port = if let Some(&existing) = self.outbound.get(&key) {
            self.touch(existing);
            existing
        } else {
            let allocated = self.allocate_port()?;
            self.outbound.insert(key, allocated);
            self.inbound.insert(
                allocated,
                Binding {
                    key,
                    last_seen: Instant::now(),
                },
            );
            allocated
        };
        rewrite(
            packet,
            &parsed,
            self.external_ip,
            port,
            parsed.dst,
            parsed.dst_port,
            self.mss_clamp,
        )
    }

    /// 入站：把回到 `external_ip:分配端口` 的响应 DNAT 回原内网 `ip:port`。
    /// 校验回包源与绑定流一致，防误映射/端口猜测注入。
    pub fn translate_inbound(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let parsed = parse_packet(packet)?;
        if parsed.proto == L4::Icmp && parsed.icmp_type != 0 {
            return None;
        }
        // TCP/UDP 用目的端口查映射；ICMP echo reply 的 identifier 已改写成分配端口。
        let lookup_port = match parsed.proto {
            L4::Icmp => parsed.src_port,
            L4::Tcp | L4::Udp => parsed.dst_port,
        };
        let binding = self.inbound.get(&lookup_port)?;
        if binding.key.dst != parsed.src || binding.key.proto != parsed.proto {
            return None;
        }
        if parsed.proto != L4::Icmp && binding.key.dst_port != parsed.src_port {
            return None;
        }
        let (inner_ip, inner_port) = (binding.key.src, binding.key.src_port);
        // ICMP 回包要把 identifier 改回内网原始值；TCP/UDP 保持服务端源端口。
        let (new_src_port, new_dst_port) = match parsed.proto {
            L4::Icmp => (inner_port, 0),
            L4::Tcp | L4::Udp => (parsed.src_port, inner_port),
        };
        self.touch(lookup_port);
        rewrite(
            packet,
            &parsed,
            parsed.src,
            new_src_port,
            inner_ip,
            new_dst_port,
            self.mss_clamp,
        )
    }

    /// 摘除空闲超时会话，返回清理条数。
    pub fn expire(&mut self) -> usize {
        let now = Instant::now();
        let dead: Vec<u16> = self
            .inbound
            .iter()
            .filter(|(_, b)| now.duration_since(b.last_seen) > self.ttl)
            .map(|(port, _)| *port)
            .collect();
        for port in &dead {
            if let Some(binding) = self.inbound.remove(port) {
                self.outbound.remove(&binding.key);
            }
        }
        dead.len()
    }

    /// 清空全部映射（网关停用 / reconcile）。
    pub fn reset(&mut self) {
        self.outbound.clear();
        self.inbound.clear();
        self.next_port = PORT_POOL_START;
    }

    fn touch(&mut self, port: u16) {
        if let Some(b) = self.inbound.get_mut(&port) {
            b.last_seen = Instant::now();
        }
    }

    fn allocate_port(&mut self) -> Option<u16> {
        for _ in 0..(u16::MAX - 1024) {
            let port = self.next_port;
            self.next_port = if self.next_port == u16::MAX {
                1024
            } else {
                self.next_port + 1
            };
            if !self.inbound.contains_key(&port) {
                return Some(port);
            }
        }
        None
    }
}

/// 把 IPv4 包按 MTU 分片（LAN 回程包写回 mesh TUN 时用；LAN 侧 MTU 1500 > mesh MTU）。
///
/// 分片规则同 RFC 791：除最后一片外置 MF，偏移以 8 字节为单位，各片重算 IPv4 头校验和；
/// L4 校验和只存在于首片、原样保留（重组后仍然有效）。分片长度按 `mtu` 取 8 的整数倍。
///
/// 说明：NAT 网关对设置了 DF 的上游报文也可能分片（本实现无 ICMP frag-needed 发回能力），
/// 这是 NAT 行为的常见取舍；TCP 端到端仍由 H1 的系统栈重组，不需改端口/序列号。
pub fn fragment_ipv4(packet: &[u8], mtu: u16) -> Vec<Vec<u8>> {
    if packet.len() < 20 || mtu < 68 {
        return Vec::new();
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl {
        return Vec::new();
    }
    let total = (u16::from_be_bytes([packet[2], packet[3]]) as usize).min(packet.len());
    let mtu = mtu as usize;
    if total <= mtu || ihl + 8 > mtu {
        return vec![packet[..total].to_vec()];
    }
    let max_data = ((mtu - ihl) / 8) * 8;
    let payload_len = total - ihl;
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < payload_len {
        let chunk = max_data.min(payload_len - offset);
        let mut frag = Vec::with_capacity(ihl + chunk);
        frag.extend_from_slice(&packet[..ihl]);
        frag[2..4].copy_from_slice(&((ihl + chunk) as u16).to_be_bytes());
        // 清 DF 等标志，保留 MF + 片偏移。
        let more = offset + chunk < payload_len;
        let mut flags_offset = (offset / 8) as u16;
        if more {
            flags_offset |= 0x2000;
        }
        frag[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        frag[10..12].copy_from_slice(&[0, 0]);
        let checksum = internet_checksum(&frag[..ihl]);
        frag[10..12].copy_from_slice(&checksum.to_be_bytes());
        frag.extend_from_slice(&packet[ihl + offset..ihl + offset + chunk]);
        out.push(frag);
        offset += chunk;
    }
    out
}

/// 用 smoltcp wire 层校验/解析 IPv4 包（版本、IHL、总长、头校验和）。
fn parse_packet(packet: &[u8]) -> Option<Parsed> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    let proto = match ip.next_header() {
        IpProtocol::Tcp => L4::Tcp,
        IpProtocol::Udp => L4::Udp,
        IpProtocol::Icmp => L4::Icmp,
        _ => return None,
    };
    let header_len = ip.header_len() as usize;
    let total_len = ip.total_len() as usize;
    let l4 = ip.payload();
    let min_l4 = if proto == L4::Icmp { 8 } else { 4 };
    if l4.len() < min_l4 || total_len < header_len + min_l4 || packet.len() < total_len {
        return None;
    }
    let (src_port, dst_port, icmp_type) = match proto {
        L4::Tcp | L4::Udp => (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
            0,
        ),
        L4::Icmp => {
            // 仅 echo request(8)/reply(0)；其 identifier 在 ICMP 头偏移 4。
            let ty = l4[0];
            if ty != 8 && ty != 0 {
                return None;
            }
            (u16::from_be_bytes([l4[4], l4[5]]), 0, ty)
        }
    };
    Some(Parsed {
        src: ip.src_addr(),
        dst: ip.dst_addr(),
        src_port,
        dst_port,
        proto,
        icmp_type,
        header_len,
        total_len,
    })
}

/// 重写 src/dst IP 与端口，并重算 IPv4 头 + L4（伪首部）校验和。
#[allow(clippy::too_many_arguments)]
fn rewrite(
    packet: &[u8],
    parsed: &Parsed,
    new_src: Ipv4Addr,
    new_src_port: u16,
    new_dst: Ipv4Addr,
    new_dst_port: u16,
    mss_clamp: Option<u16>,
) -> Option<Vec<u8>> {
    let mut buf = packet[..parsed.total_len].to_vec();

    buf[12..16].copy_from_slice(&new_src.octets());
    buf[16..20].copy_from_slice(&new_dst.octets());
    buf[10..12].copy_from_slice(&[0, 0]);
    let ip_checksum = internet_checksum(&buf[..parsed.header_len]);
    buf[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let off = parsed.header_len;
    if parsed.proto == L4::Icmp {
        // ICMP 头里没有端口：只改 identifier（偏移 4），校验和只覆盖 ICMP 自身（无伪首部）。
        if off + 8 > buf.len() {
            return None;
        }
        buf[off + 4..off + 6].copy_from_slice(&new_src_port.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&[0, 0]);
        let checksum = internet_checksum(&buf[off..]);
        buf[off + 2..off + 4].copy_from_slice(&checksum.to_be_bytes());
        return Some(buf);
    }

    buf[off..off + 2].copy_from_slice(&new_src_port.to_be_bytes());
    buf[off + 2..off + 4].copy_from_slice(&new_dst_port.to_be_bytes());

    // TCP SYN/SYN-ACK 的 MSS clamping：把 LAN 侧 1500B 段压到 mesh MTU 以下，
    // 避免回程大包在用户态 NAT 前被内核分片（DNAT 无法逐片做）。
    if let (L4::Tcp, Some(max_mss)) = (parsed.proto, mss_clamp) {
        clamp_tcp_mss(&mut buf[off..], max_mss);
    }

    let cksum_off = off + parsed.proto.checksum_offset();
    if cksum_off + 2 > buf.len() {
        return None;
    }
    buf[cksum_off..cksum_off + 2].copy_from_slice(&[0, 0]);
    let mut checksum = l4_checksum(
        &new_src.octets(),
        &new_dst.octets(),
        parsed.proto.ip_protocol(),
        &buf[off..],
    );
    // IPv4 UDP：校验和 0 保留为「未计算」，改写为 0xFFFF。
    if parsed.proto == L4::Udp && checksum == 0 {
        checksum = 0xFFFF;
    }
    buf[cksum_off..cksum_off + 2].copy_from_slice(&checksum.to_be_bytes());
    Some(buf)
}

/// 把 TCP SYN 的 MSS 选项下调到 `max_mss`（只降不升；非 SYN 返回 None）。
fn clamp_tcp_mss(l4: &mut [u8], max_mss: u16) -> Option<u16> {
    if l4.len() < 20 || l4[13] & 0x02 == 0 {
        return None;
    }
    let hlen = usize::from(l4[12] >> 4) * 4;
    if hlen < 20 || hlen > l4.len() {
        return None;
    }
    let mut i = 20;
    while i < hlen {
        let kind = l4[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= hlen {
            break;
        }
        let len = usize::from(l4[i + 1]);
        if len < 2 || i + len > hlen {
            break;
        }
        if kind == 2 && len == 4 {
            let mss = u16::from_be_bytes([l4[i + 2], l4[i + 3]]);
            if mss > max_mss {
                l4[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                return Some(max_mss);
            }
            return None;
        }
        i += len;
    }
    None
}

/// L4 校验和 = 伪首部 + L4 头（校验和字段已置零）+ 载荷。
fn l4_checksum(src: &[u8; 4], dst: &[u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(12 + l4.len());
    data.extend_from_slice(src);
    data.extend_from_slice(dst);
    data.push(0);
    data.push(proto);
    data.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    data.extend_from_slice(l4);
    internet_checksum(&data)
}

/// RFC 1071 互联网校验和（ones-complement sum）。
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

// ---------------------------------------------------------------------------
// 平台网关抽象
// ---------------------------------------------------------------------------

/// 平台网关（命令式、阻塞；调用方置于 `spawn_blocking`）。
pub trait SubnetGateway: Send + Sync {
    fn mode(&self) -> GatewayMode;
    /// 启用网关（内核模式下发规则；用户态模式为无操作）。
    fn enable(&self, cfg: &GatewayConfig) -> Result<(), DataPlaneError>;
    /// 停用并清理（reconcile 调用）。
    fn disable(&self) -> Result<(), DataPlaneError>;
}

/// Linux 内核 NAT 网关。
pub struct KernelNatGateway {
    pub table: String,
}

impl Default for KernelNatGateway {
    fn default() -> Self {
        Self {
            table: KERNEL_NAT_TABLE.to_string(),
        }
    }
}

impl SubnetGateway for KernelNatGateway {
    fn mode(&self) -> GatewayMode {
        GatewayMode::KernelNat
    }

    fn enable(&self, cfg: &GatewayConfig) -> Result<(), DataPlaneError> {
        platform::enable_kernel_nat(&self.table, cfg.lan_interface.as_deref())
    }

    fn disable(&self) -> Result<(), DataPlaneError> {
        platform::disable_kernel_nat(&self.table)
    }
}

/// 跨平台用户态 NAT44 网关（纯内存，无特权）。
pub struct UserNatGateway {
    translator: Mutex<Nat44Translator>,
}

impl UserNatGateway {
    pub fn new(external_ip: Ipv4Addr) -> Self {
        Self {
            translator: Mutex::new(Nat44Translator::new(external_ip)),
        }
    }

    pub fn translate_outbound(&self, packet: &[u8]) -> Option<Vec<u8>> {
        self.translator.lock().ok()?.translate_outbound(packet)
    }

    pub fn translate_inbound(&self, packet: &[u8]) -> Option<Vec<u8>> {
        self.translator.lock().ok()?.translate_inbound(packet)
    }

    pub fn session_count(&self) -> usize {
        self.translator
            .lock()
            .map(|t| t.session_count())
            .unwrap_or(0)
    }

    pub fn expire(&self) -> usize {
        self.translator.lock().map(|mut t| t.expire()).unwrap_or(0)
    }
}

impl SubnetGateway for UserNatGateway {
    fn mode(&self) -> GatewayMode {
        GatewayMode::UserNat
    }

    fn enable(&self, _cfg: &GatewayConfig) -> Result<(), DataPlaneError> {
        // user-nat 的 LAN→mesh 入口（内网主机 → 网关 TUN）与 mesh→LAN 出口都依赖内核
        // 转发；物理 LAN 出口的 TUN/路由/proxy_arp 由 [`UserNatLan`] 另行下发（Linux）。
        platform::set_ip_forward(true)
    }

    fn disable(&self) -> Result<(), DataPlaneError> {
        if let Ok(mut t) = self.translator.lock() {
            t.reset();
        }
        Ok(())
    }
}

/// 按配置构造网关实例。
pub fn build_gateway(cfg: &GatewayConfig) -> Result<Box<dyn SubnetGateway>, DataPlaneError> {
    match cfg.mode {
        GatewayMode::KernelNat => {
            if cfg!(not(target_os = "linux")) {
                return Err(DataPlaneError::Platform(
                    "kernel-nat 仅支持 Linux；Windows 请使用 user-nat".into(),
                ));
            }
            if cfg.lan_interface.is_none() {
                return Err(DataPlaneError::Platform(
                    "kernel-nat 需要配置 gateway_lan_interface".into(),
                ));
            }
            Ok(Box::new(KernelNatGateway::default()))
        }
        GatewayMode::UserNat => {
            let ip = cfg.lan_ip.ok_or_else(|| {
                DataPlaneError::Platform("user-nat 需要配置 gateway_lan_ip".into())
            })?;
            Ok(Box::new(UserNatGateway::new(ip)))
        }
    }
}
// ---------------------------------------------------------------------------
// 用户态网关的物理 LAN 出口（Linux）
// ---------------------------------------------------------------------------

/// user-nat 的 SNAT 源地址约定：**宣告子网内次高可用地址**（/24 → 254）。
///
/// 为什么不能用网关自身 LAN IP：发往本机地址的回程包会被内核**本地交付**，用户态拿不到
/// （除非 raw socket / netfilter，均被本实现刻意避开）。次高地址由 `proxy_arp` 代答 ARP，
/// 回程包才能经 `<nat_ip>/32 dev lan_tun` 路由进用户态。
///
/// **跨网关联动**：地址只由子网决定（不依赖各网关自己的 `gateway_lan_ip`），所以对端网关
/// 可用同一函数算出「对端 NAT 源地址」，据此识别回程包、避免二次 NAT。
/// `/31`、`/32` 无可用地址返回 None；若与 LAN 上真实主机冲突需回收该地址。
pub fn user_nat_address(subnet: &Ipv4Net) -> Option<Ipv4Addr> {
    if subnet.prefix_len() >= 31 {
        return None;
    }
    let network = u32::from(subnet.network());
    let broadcast = u32::from(subnet.broadcast());
    let cand = broadcast.checked_sub(1)?;
    (cand > network).then(|| Ipv4Addr::from(cand))
}

/// 由 mesh TUN 名派生 LAN 侧 TUN 名（Linux `IFNAMSIZ` 上限 15 字符）。
pub fn lan_tun_name(mesh_tun: &str) -> String {
    const SUFFIX: &str = "-lan";
    const MAX: usize = 15;
    let keep: usize = MAX - SUFFIX.len();
    let base: String = mesh_tun.chars().take(keep).collect();
    let base = if base.is_empty() {
        "mh".to_string()
    } else {
        base
    };
    format!("{base}{SUFFIX}")
}

/// LAN TUN 上读到的包应发往哪个方向。
#[cfg(all(target_os = "linux", feature = "tappers"))]
enum LanDirection {
    /// 写回 mesh TUN（交给数据面送往对端节点）。
    ToMesh,
    /// 写回 LAN TUN（由内核转发到物理 LAN）。
    ToLan,
}

#[cfg(all(target_os = "linux", feature = "tappers"))]
struct NatSide {
    subnet: Ipv4Net,
    nat_ip: Ipv4Addr,
    translator: Nat44Translator,
}

/// 对端 LAN 子网与其网关的 NAT 源地址（同 [`user_nat_address`] 约定）。
#[cfg(all(target_os = "linux", feature = "tappers"))]
struct PeerSubnet {
    subnet: Ipv4Net,
    nat_ip: Ipv4Addr,
}

/// user-nat 的物理 LAN 出口：LAN 侧 TUN + 每子网独立 NAT44 映射（Linux，需 root）。
///
/// **NAT 模型（源侧 NAT，与内核 conntrack 语义一致）**：
/// 1. 本 LAN 主机发往**对端子网**的包：内核按 `iif <lan_iface> table 51820` 改路由到 LAN TUN，
///    本结构读出 → SNAT 成 `<自己的 nat_ip>:端口` → 写回 LAN TUN → 内核按 main 表送进 mesh TUN；
/// 2. 对端主机发往**本 LAN** 的包：内核由 mesh TUN 直接转发到物理 LAN（不经用户态、不再 NAT）；
/// 3. 回程：对端主机发往本网关 nat_ip 的包经 mesh 到达，内核按 `<nat_ip>/32 dev lan_tun`
///    路由进 LAN TUN → DNAT 回内网源 → 写回 LAN TUN → 内核转发给内网主机；
/// 4. 对端网关已 SNAT 过的回程（目的地址 = **对端子网的 nat_ip**）不再翻译，直接写回 mesh TUN。
///
/// 全程不用 raw socket / nft；需要 `ip_forward=1`、物理 LAN 接口 `proxy_arp=1`（platform 下发）。
#[cfg(all(target_os = "linux", feature = "tappers"))]
pub struct UserNatLan {
    sides: Mutex<Vec<NatSide>>,
    peers: Vec<PeerSubnet>,
    lan_tun: crate::tun::TappersTun,
    lan_tun_name: String,
    lan_iface: String,
    proxy_arp_original: Option<String>,
    /// mesh TUN 的 MTU（回程包写回 mesh 前按此分片）。
    mesh_mtu: u16,
}

#[cfg(all(target_os = "linux", feature = "tappers"))]
impl UserNatLan {
    /// 创建 LAN 侧 TUN 并下发策略路由 / proxy_arp（阻塞，调用方置于 `spawn_blocking`）。
    pub fn create(cfg: &GatewayConfig, mesh_tun: &str) -> Result<Self, DataPlaneError> {
        let lan_ip = cfg
            .lan_ip
            .ok_or_else(|| DataPlaneError::Platform("user-nat 需要 gateway_lan_ip".into()))?;
        let v4 = |nets: &[IpNet]| -> Vec<Ipv4Net> {
            nets.iter()
                .filter_map(|net| match net {
                    IpNet::V4(v4) => Some(*v4),
                    IpNet::V6(_) => None,
                })
                .collect()
        };
        let subnets = v4(&cfg.subnets);
        if subnets.is_empty() {
            return Err(DataPlaneError::Platform(
                "user-nat 需要至少一个 IPv4 宣告子网".into(),
            ));
        }
        let mesh_mtu = if cfg.mtu >= 68 { cfg.mtu } else { 1500 };
        // MSS = mesh MTU - IPv4 头(20) - TCP 头(20)；把 LAN 侧 1500B 段压到 mesh 可承载范围。
        let mss_clamp = mesh_mtu.saturating_sub(40).max(536);
        let mut sides = Vec::with_capacity(subnets.len());
        for subnet in &subnets {
            let nat_ip = user_nat_address(subnet).ok_or_else(|| {
                DataPlaneError::Platform(format!(
                    "子网 {subnet} 无法推导 user-nat 源地址（前缀过短或地址耗尽）"
                ))
            })?;
            if nat_ip == lan_ip {
                return Err(DataPlaneError::Platform(format!(
                    "网关 LAN IP {lan_ip} 与 NAT 源地址冲突：请把网关地址改到子网其他地址"
                )));
            }
            sides.push(NatSide {
                subnet: *subnet,
                nat_ip,
                translator: Nat44Translator::new(nat_ip).with_mss_clamp(mss_clamp),
            });
        }
        let peers: Vec<PeerSubnet> = v4(&cfg.peer_subnets)
            .into_iter()
            .filter(|p| !sides.iter().any(|s| s.subnet == *p))
            .filter_map(|subnet| {
                user_nat_address(&subnet).map(|nat_ip| PeerSubnet { subnet, nat_ip })
            })
            .collect();
        let peer_subnets: Vec<Ipv4Net> = peers.iter().map(|p| p.subnet).collect();
        let lan_tun_name = lan_tun_name(mesh_tun);
        let lan_tun = crate::tun::TappersTun::create(&lan_tun_name)?;
        let lan_iface = cfg
            .lan_interface
            .clone()
            .or_else(|| platform::lan_interface_for_ip(lan_ip))
            .ok_or_else(|| {
                DataPlaneError::Platform(format!(
                    "无法确定 {lan_ip} 所在物理 LAN 接口（请配置 gateway_lan_interface）"
                ))
            })?;
        let nat_ips: Vec<Ipv4Addr> = sides.iter().map(|s| s.nat_ip).collect();
        let proxy_arp_original = platform::enable_user_nat_lan(
            mesh_tun,
            &lan_tun_name,
            &lan_iface,
            &peer_subnets,
            &nat_ips,
        )?;
        Ok(Self {
            sides: Mutex::new(sides),
            peers,
            lan_tun,
            lan_tun_name,
            lan_iface,
            proxy_arp_original,
            mesh_mtu,
        })
    }

    /// 收发循环：LAN TUN 读 → NAT 分类/转换 → mesh TUN / LAN TUN 写；周期清理过期会话。
    pub async fn run(&self, mesh: std::sync::Arc<dyn crate::tun::TunDevice>) {
        let mut ticker = tokio::time::interval(NAT_SESSION_TTL / 10);
        loop {
            tokio::select! {
                packet = self.lan_tun.recv() => {
                    let Ok(packet) = packet else {
                        break;
                    };
                    let Some(dst) = crate::ip::dst_addr(&packet) else {
                        continue;
                    };
                    let dst = match dst {
                        std::net::IpAddr::V4(v4) => v4,
                        std::net::IpAddr::V6(_) => continue,
                    };
                    match self.translate(&packet, dst) {
                        Some((LanDirection::ToMesh, out)) => {
                            // LAN 回程包可能 1500B > mesh MTU（默认 1384）：先分片，
                            // 否则写 mesh TUN 会 EMTU 失败并造成 TCP 黑洞。
                            for frag in fragment_ipv4(&out, self.mesh_mtu) {
                                let _ = mesh.send(frag.into()).await;
                            }
                        }
                        Some((LanDirection::ToLan, out)) => {
                            let _ = self.lan_tun.send(out.into()).await;
                        }
                        None => continue,
                    }
                }
                _ = ticker.tick() => {
                    if let Ok(mut sides) = self.sides.lock() {
                        for side in sides.iter_mut() {
                            side.translator.expire();
                        }
                    }
                }
            }
        }
    }

    /// 分类与转换（见类型文档的四条规则）。None = 不属于网关流量（丢弃）。
    fn translate(&self, packet: &[u8], dst: Ipv4Addr) -> Option<(LanDirection, Vec<u8>)> {
        let src = match crate::ip::src_addr(packet)? {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(_) => return None,
        };
        let mut sides = self.sides.lock().ok()?;
        // 规则 3：回程目的地址 = 本网关 NAT 源地址 → DNAT 回内网源，交回 LAN。
        if let Some(side) = sides.iter_mut().find(|s| s.nat_ip == dst) {
            return side
                .translator
                .translate_inbound(packet)
                .map(|out| (LanDirection::ToLan, out));
        }
        // 本 LAN 内部的流量不归网关处理（正常不会捕获）。
        if sides.iter().any(|s| s.subnet.contains(&dst)) {
            return None;
        }
        // 规则 4：对端网关已 SNAT 的回程流量 → 不再 NAT，直接交给 mesh。
        if self
            .peers
            .iter()
            .any(|p| p.subnet.contains(&dst) && p.nat_ip == dst)
        {
            return Some((LanDirection::ToMesh, packet[..].to_vec()));
        }
        // 规则 1：本 LAN 主机发往对端子网 → 按源地址所属子网做 SNAT，交回 LAN。
        let side = sides.iter_mut().find(|s| s.subnet.contains(&src))?;
        side.translator
            .translate_outbound(packet)
            .map(|out| (LanDirection::ToLan, out))
    }

    /// 本网关使用的 NAT 源地址（每个 IPv4 宣告子网一个）。
    pub fn nat_ips(&self) -> Vec<Ipv4Addr> {
        self.sides
            .lock()
            .map(|sides| sides.iter().map(|s| s.nat_ip).collect())
            .unwrap_or_default()
    }

    pub fn lan_tun_name(&self) -> &str {
        &self.lan_tun_name
    }

    pub fn lan_interface(&self) -> &str {
        &self.lan_iface
    }

    /// 启用前的 `proxy_arp` 原值（供 reconcile 恢复；读不到为 None）。
    pub fn proxy_arp_original(&self) -> Option<&str> {
        self.proxy_arp_original.as_deref()
    }

    /// 全网关 NAT 会话数（观测用）。
    pub fn session_count(&self) -> usize {
        self.sides
            .lock()
            .map(|sides| sides.iter().map(|s| s.translator.session_count()).sum())
            .unwrap_or(0)
    }
}
