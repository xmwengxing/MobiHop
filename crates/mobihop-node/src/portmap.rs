//! P4.4：端口映射（UPnP IGD / NAT-PMP / PCP）。
//!
//! 目标不是替代打洞，而是在 NAT 允许时**提前拿到一个稳定的公网映射**：
//! - UPnP IGD：SSDP 发现 + `WANIPConnection`/`WANPPPConnection` SOAP；
//! - NAT-PMP：网关 UDP/5351 的 MAP 请求；
//! - PCP：网关 UDP/5351 的 MAP 请求（RFC 6887）。
//!
//! 设计约束：
//! - **零新增依赖**：只用 `std` 的 UDP/TCP，便于通过许可证门禁与跨平台构建；
//! - 所有网络操作都是阻塞的，由节点用 `spawn_blocking` 调用；
//! - 只映射 IPv4。IPv6 没有端口映射语义，P4.4 的 IPv6 走候选/打洞路径；
//! - 失败一律返回错误，由调用方决定是否继续（组网绝不因映射失败而失败）。

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 映射协议选择。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Off,
    Auto,
    Upnp,
    NatPmp,
    Pcp,
}

impl Provider {
    /// 解析配置值（大小写不敏感）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Some(Self::Off),
            "auto" => Some(Self::Auto),
            "upnp" | "upnp-igd" => Some(Self::Upnp),
            "natpmp" | "nat-pmp" => Some(Self::NatPmp),
            "pcp" => Some(Self::Pcp),
            _ => None,
        }
    }
}

/// 一次映射请求。
#[derive(Clone, Debug)]
pub struct PortMapRequest {
    /// 本机监听地址（可为 `0.0.0.0:port`；模块会探测实际内网 IPv4）。
    pub listen: SocketAddr,
    /// 指定协议；`Auto` 按 UPnP → NAT-PMP → PCP 顺序尝试。
    pub provider: Provider,
    /// 网关地址（NAT-PMP/PCP 必需；UPnP 不需要）。
    pub gateway: Option<IpAddr>,
    /// 租约秒数（默认建议 3600；0 会被提升为 1，因为 NAT-PMP 的 0 表示删除）。
    pub lease_secs: u32,
}

/// 已建立的映射。`Drop` 不删除（避免阻塞）；节点停机时显式调用 [`Self::remove`]。
#[derive(Clone, Debug)]
pub struct PortMap {
    kind: MapKind,
    /// 内网地址（本机 IPv4 + 监听端口）。
    pub internal: SocketAddr,
    /// 外网地址（公网 IP 可能仍是私网/运营商 NAT 地址）。
    pub external: SocketAddr,
    /// 租约秒数。
    pub lease_secs: u32,
}

#[derive(Clone, Debug)]
enum MapKind {
    Upnp {
        control_url: String,
        service: String,
        external_port: u16,
    },
    NatPmp {
        gateway: Ipv4Addr,
        external_port: u16,
    },
    Pcp {
        gateway: IpAddr,
        external_port: u16,
    },
}

impl PortMap {
    /// 协议短名（日志/状态用）。
    pub fn provider(&self) -> &'static str {
        match self.kind {
            MapKind::Upnp { .. } => "upnp",
            MapKind::NatPmp { .. } => "natpmp",
            MapKind::Pcp { .. } => "pcp",
        }
    }

    /// 外网地址是否真的是公网单播（排除私网/CGNAT/回环/链路本地）。
    pub fn external_is_public(&self) -> bool {
        is_public_ip(self.external.ip())
    }

    /// 删除映射（best-effort，阻塞）。
    pub fn remove(&self) -> Result<(), PortMapError> {
        match &self.kind {
            MapKind::Upnp {
                control_url,
                service,
                external_port,
            } => {
                let args = format!(
                    "<NewRemoteHost></NewRemoteHost>\
                     <NewExternalPort>{external_port}</NewExternalPort>\
                     <NewProtocol>UDP</NewProtocol>"
                );
                soap_call(control_url, service, "DeletePortMapping", &args)?;
                Ok(())
            }
            MapKind::NatPmp {
                gateway,
                external_port,
            } => {
                natpmp_map(*gateway, self.internal.port(), *external_port, 0)?;
                Ok(())
            }
            MapKind::Pcp {
                gateway,
                external_port,
            } => {
                pcp_map(*gateway, self.internal, *external_port, 0)?;
                Ok(())
            }
        }
    }
}

/// 错误。
#[derive(Debug, thiserror::Error)]
pub enum PortMapError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("协议错误: {0}")]
    Protocol(String),
    #[error("没有可用的端口映射协议")]
    Unavailable,
    #[error("仅支持 IPv4 端口映射")]
    NotIpv4,
}

/// 建立映射。返回 `Ok(None)` 表示配置为 off 或本机监听不是 IPv4。
pub fn negotiate(req: &PortMapRequest) -> Result<Option<PortMap>, PortMapError> {
    if req.provider == Provider::Off {
        return Ok(None);
    }
    let internal_ip = internal_ipv4(req.listen)?;
    let internal = SocketAddr::new(IpAddr::V4(internal_ip), req.listen.port());
    let lease = req.lease_secs.max(1);

    match req.provider {
        Provider::Off => Ok(None),
        Provider::Upnp => upnp_map(internal, lease).map(Some),
        Provider::NatPmp => {
            let gateway = req.gateway.ok_or(PortMapError::Unavailable)?;
            natpmp_map_addr(gateway, internal, lease).map(Some)
        }
        Provider::Pcp => {
            let gateway = req.gateway.ok_or(PortMapError::Unavailable)?;
            pcp_map_addr(gateway, internal, lease).map(Some)
        }
        Provider::Auto => {
            if let Ok(map) = upnp_map(internal, lease) {
                return Ok(Some(map));
            }
            if let Some(gateway) = req.gateway {
                if let Ok(map) = natpmp_map_addr(gateway, internal, lease) {
                    return Ok(Some(map));
                }
                if let Ok(map) = pcp_map_addr(gateway, internal, lease) {
                    return Ok(Some(map));
                }
            }
            Err(PortMapError::Unavailable)
        }
    }
}

/// 选出实际内网 IPv4：监听地址明确时直接用；`0.0.0.0` 时通过 UDP connect 探路。
fn internal_ipv4(listen: SocketAddr) -> Result<Ipv4Addr, PortMapError> {
    match listen.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Ok(ip),
        IpAddr::V4(_) => {
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            // UDP connect 不发送包，只让内核选路并给出源地址。
            if socket.connect("1.1.1.1:53").is_err() {
                return Err(PortMapError::Unavailable);
            }
            match socket.local_addr()?.ip() {
                IpAddr::V4(ip) if !ip.is_unspecified() => Ok(ip),
                _ => Err(PortMapError::Unavailable),
            }
        }
        IpAddr::V6(_) => Err(PortMapError::NotIpv4),
    }
}

/// 公网地址判定（含 CGNAT `100.64.0.0/10`）。
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || cgnat(ip))
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast())
        }
    }
}

fn cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// 是否是运营商级 NAT（RFC 6598 `100.64.0.0/10`）地址。
///
/// 用来把「内网私有地址」和「运营商 CGNAT 地址」区分开：前者是家里双 NAT（映射做在内层
/// 路由器上还有救），后者是**运营商在 NAT**，用户在自己设备上做任何端口映射都不会有效。
/// 2026-11-26 U-2 现场即此情形：光猫 WAN = `100.64.0.1`，公网 `8.8.4.4` 属运营商池。
pub fn is_cgnat(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => cgnat(ip),
        IpAddr::V6(_) => false,
    }
}

// ---------------------------------------------------------------------------
// UPnP IGD
// ---------------------------------------------------------------------------

fn upnp_map(internal: SocketAddr, lease: u32) -> Result<PortMap, PortMapError> {
    let igd = discover_igd()?;
    let external_ip: Ipv4Addr = {
        let body = soap_call(&igd.control_url, &igd.service, "GetExternalIPAddress", "")?;
        xml_value(&body, "NewExternalIPAddress")
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| PortMapError::Protocol("缺少 NewExternalIPAddress".into()))?
    };
    if external_ip.is_unspecified() {
        return Err(PortMapError::Protocol("IGD 未返回外网 IP".into()));
    }
    let internal_ip = match internal.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => return Err(PortMapError::NotIpv4),
    };
    let external_port = internal.port();
    let args = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{}</NewInternalPort>\
         <NewInternalClient>{internal_ip}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>MobiHop P4.4</NewPortMappingDescription>\
         <NewLeaseDuration>{lease}</NewLeaseDuration>",
        internal.port()
    );
    soap_call(&igd.control_url, &igd.service, "AddPortMapping", &args)?;
    Ok(PortMap {
        kind: MapKind::Upnp {
            control_url: igd.control_url,
            service: igd.service,
            external_port,
        },
        internal,
        external: SocketAddr::new(IpAddr::V4(external_ip), external_port),
        lease_secs: lease,
    })
}

struct Igd {
    control_url: String,
    service: String,
}

/// 只读探测局域网 UPnP IGD 网关并读取其外网 IP（绝不添加/修改任何端口映射）。
///
/// 用于网络体检精准区分：
/// - IGD 外网 IP == STUN 公网 IP ⇒ 真单层 NAT（公网 IPv4，UPnP/手动转发直接有效）；
/// - IGD 外网 IP 属于 RFC 6598 `100.64.0.0/10` ⇒ 实锤运营商 CGNAT；
/// - IGD 外网 IP 是私网段（如 `192.168.1.x`）而 STUN 是公网 ⇒ 实锤光猫路由 + 二级路由双层 NAT。
pub fn probe_igd_external_ip() -> Option<Ipv4Addr> {
    let igd = discover_igd_with_timeout(Duration::from_millis(800)).ok()?;
    let body = soap_call(&igd.control_url, &igd.service, "GetExternalIPAddress", "").ok()?;
    let ip: Ipv4Addr =
        xml_value(&body, "NewExternalIPAddress").and_then(|s| s.trim().parse().ok())?;
    (!ip.is_unspecified()).then_some(ip)
}

fn discover_igd() -> Result<Igd, PortMapError> {
    discover_igd_with_timeout(Duration::from_secs(2))
}

fn discover_igd_with_timeout(window: Duration) -> Result<Igd, PortMapError> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(300)))?;
    let _ = socket.set_multicast_ttl_v4(2);
    let request = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 1\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    for _ in 0..2 {
        let _ = socket.send_to(request, "239.255.255.250:1900");
    }

    let deadline = Instant::now() + window;
    let mut buf = [0u8; 4096];
    let mut locations: Vec<String> = Vec::new();
    while Instant::now() < deadline {
        let Ok((n, _src)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        if let Some(location) = header_value(&text, "location") {
            let location = location.trim().to_string();
            if !location.is_empty() && !locations.contains(&location) {
                locations.push(location);
            }
        }
    }
    for location in locations {
        let Ok(root) = http_request(&location, "GET", None, &[]) else {
            continue;
        };
        if let Some(igd) = parse_igd_root(&root, &location) {
            return Ok(igd);
        }
    }
    Err(PortMapError::Unavailable)
}

fn parse_igd_root(xml: &str, root_url: &str) -> Option<Igd> {
    let mut pos = 0usize;
    while let Some(start) = xml[pos..].find("<service>") {
        let start = pos + start + "<service>".len();
        let end = xml[start..].find("</service>")? + start;
        let block = &xml[start..end];
        let service = xml_value(block, "serviceType")?.trim();
        if service.contains("WANIPConnection:1") || service.contains("WANPPPConnection:1") {
            let control = xml_value(block, "controlURL")?.trim();
            if !control.is_empty() {
                return Some(Igd {
                    control_url: join_url(root_url, control),
                    service: service.to_string(),
                });
            }
        }
        pos = end + "</service>".len();
    }
    None
}

fn join_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    let (scheme, rest) = base.split_once("://").unwrap_or(("http", base));
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let dir = if rest[authority_end..].is_empty() {
        "/"
    } else {
        &rest[authority_end..]
    };
    let dir = dir.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    if path.starts_with('/') {
        format!("{scheme}://{authority}{path}")
    } else {
        format!("{scheme}://{authority}{dir}/{path}")
    }
}

fn soap_call(
    control_url: &str,
    service: &str,
    action: &str,
    args: &str,
) -> Result<String, PortMapError> {
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>"
    );
    let soap_action = format!("\"{service}#{action}\"");
    let headers = [
        ("Content-Type", "text/xml; charset=\"utf-8\""),
        ("SOAPAction", soap_action.as_str()),
    ];
    http_request(control_url, "POST", Some(&body), &headers)
}

fn header_value(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

fn xml_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

/// 极简 HTTP/1.1 客户端（仅 `http://`；IGD 在本机 LAN，不应走 TLS）。
fn http_request(
    url: &str,
    method: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> Result<String, PortMapError> {
    let (host, port, path) = parse_http_url(url)?;
    // IPv6 字面量在 URL/ToSocketAddrs 中必须带方括号；Host 头同理。
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let socket_addr = authority
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| PortMapError::Protocol(format!("无法解析 {authority}")))?;
    let mut stream = TcpStream::connect_timeout(&socket_addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    let body = body.unwrap_or("");
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if method == "POST" {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes())?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| PortMapError::Protocol("HTTP 响应不完整".into()))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| PortMapError::Protocol("HTTP 状态行无效".into()))?;
    if !(200..300).contains(&status) {
        return Err(PortMapError::Protocol(format!("HTTP {status}")));
    }
    Ok(body.to_string())
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), PortMapError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| PortMapError::Protocol(format!("不支持的 URL: {url}")))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, tail) = inner
            .split_once(']')
            .ok_or_else(|| PortMapError::Protocol("IPv6 URL 缺少 ]".into()))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(80);
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (
            host.to_string(),
            port.parse()
                .map_err(|_| PortMapError::Protocol("端口无效".into()))?,
        )
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, path.to_string()))
}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886)
// ---------------------------------------------------------------------------

fn natpmp_map_addr(
    gateway: IpAddr,
    internal: SocketAddr,
    lease: u32,
) -> Result<PortMap, PortMapError> {
    let IpAddr::V4(gateway4) = gateway else {
        return Err(PortMapError::Unavailable);
    };
    let external_port = natpmp_map(gateway4, internal.port(), internal.port(), lease)?;
    let external_ip = natpmp_external_ip(gateway4).unwrap_or(Ipv4Addr::UNSPECIFIED);
    Ok(PortMap {
        kind: MapKind::NatPmp {
            gateway: gateway4,
            external_port,
        },
        internal,
        external: SocketAddr::new(IpAddr::V4(external_ip), external_port),
        lease_secs: lease,
    })
}

fn natpmp_socket(gateway: Ipv4Addr) -> Result<UdpSocket, PortMapError> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    socket.connect(SocketAddr::new(IpAddr::V4(gateway), 5351))?;
    Ok(socket)
}

fn natpmp_map(
    gateway: Ipv4Addr,
    internal_port: u16,
    requested_external: u16,
    lifetime: u32,
) -> Result<u16, PortMapError> {
    let socket = natpmp_socket(gateway)?;
    let mut request = [0u8; 12];
    request[1] = 0; // opcode 0 = UDP
    request[4..6].copy_from_slice(&internal_port.to_be_bytes());
    request[6..8].copy_from_slice(&requested_external.to_be_bytes());
    request[8..12].copy_from_slice(&lifetime.to_be_bytes());
    socket.send(&request)?;
    let mut response = [0u8; 16];
    let n = socket.recv(&mut response)?;
    parse_natpmp_map_response(&response[..n])
}

fn parse_natpmp_map_response(buf: &[u8]) -> Result<u16, PortMapError> {
    if buf.len() < 16 || buf[0] != 0 || buf[1] != 128 {
        return Err(PortMapError::Protocol("NAT-PMP 映射响应无效".into()));
    }
    if u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return Err(PortMapError::Protocol(format!(
            "NAT-PMP 结果码 {}",
            u16::from_be_bytes([buf[2], buf[3]])
        )));
    }
    Ok(u16::from_be_bytes([buf[10], buf[11]]))
}

fn natpmp_external_ip(gateway: Ipv4Addr) -> Result<Ipv4Addr, PortMapError> {
    let socket = natpmp_socket(gateway)?;
    socket.send(&[0u8, 0u8])?;
    let mut response = [0u8; 12];
    let n = socket.recv(&mut response)?;
    parse_natpmp_external_ip_response(&response[..n])
}

fn parse_natpmp_external_ip_response(buf: &[u8]) -> Result<Ipv4Addr, PortMapError> {
    if buf.len() < 12 || buf[0] != 0 || buf[1] != 128 {
        return Err(PortMapError::Protocol("NAT-PMP 外网 IP 响应无效".into()));
    }
    if u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return Err(PortMapError::Protocol("NAT-PMP 外网 IP 查询失败".into()));
    }
    Ok(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]))
}

// ---------------------------------------------------------------------------
// PCP (RFC 6887)
// ---------------------------------------------------------------------------

fn pcp_map_addr(
    gateway: IpAddr,
    internal: SocketAddr,
    lease: u32,
) -> Result<PortMap, PortMapError> {
    let (external_port, external_ip) = pcp_map(gateway, internal, internal.port(), lease)?;
    Ok(PortMap {
        kind: MapKind::Pcp {
            gateway,
            external_port,
        },
        internal,
        external: SocketAddr::new(external_ip, external_port),
        lease_secs: lease,
    })
}

fn pcp_map(
    gateway: IpAddr,
    internal: SocketAddr,
    requested_external: u16,
    lifetime: u32,
) -> Result<(u16, IpAddr), PortMapError> {
    let socket = UdpSocket::bind(match gateway {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    })?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    socket.connect(SocketAddr::new(gateway, 5351))?;

    let client_ip = match internal.ip() {
        IpAddr::V4(ip) => ipv4_mapped(ip),
        IpAddr::V6(ip) => ip.octets(),
    };
    let nonce = nonce();
    let request = build_pcp_map_request(
        lifetime,
        client_ip,
        nonce,
        internal.port(),
        requested_external,
    );
    socket.send(&request)?;
    let mut response = [0u8; 60];
    let n = socket.recv(&mut response)?;
    parse_pcp_map_response(&response[..n], &nonce)
}

fn build_pcp_map_request(
    lifetime: u32,
    client_ip: [u8; 16],
    nonce: [u8; 12],
    internal_port: u16,
    suggested_external_port: u16,
) -> [u8; 60] {
    let mut out = [0u8; 60];
    out[0] = 2;
    out[1] = 1; // MAP
    out[4..8].copy_from_slice(&lifetime.to_be_bytes());
    out[8..24].copy_from_slice(&client_ip);
    out[24..36].copy_from_slice(&nonce);
    out[36] = 1; // UDP
    out[40..42].copy_from_slice(&internal_port.to_be_bytes());
    out[42..44].copy_from_slice(&suggested_external_port.to_be_bytes());
    out
}

fn parse_pcp_map_response(buf: &[u8], nonce: &[u8; 12]) -> Result<(u16, IpAddr), PortMapError> {
    if buf.len() < 60 || buf[0] != 2 || buf[1] != 0x81 {
        return Err(PortMapError::Protocol("PCP 映射响应无效".into()));
    }
    if buf[3] != 0 {
        return Err(PortMapError::Protocol(format!("PCP 结果码 {}", buf[3])));
    }
    if &buf[24..36] != nonce {
        return Err(PortMapError::Protocol("PCP nonce 不匹配".into()));
    }
    let port = u16::from_be_bytes([buf[42], buf[43]]);
    let ip = if buf[44..54].iter().all(|b| *b == 0) && buf[54] == 0xff && buf[55] == 0xff {
        IpAddr::V4(Ipv4Addr::new(buf[56], buf[57], buf[58], buf[59]))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&buf[44..60]);
        IpAddr::V6(octets.into())
    };
    Ok((port, ip))
}

fn ipv4_mapped(ip: Ipv4Addr) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[10] = 0xff;
    out[11] = 0xff;
    out[12..].copy_from_slice(&ip.octets());
    out
}

fn nonce() -> [u8; 12] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = u64::from(std::process::id());
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&nanos.to_be_bytes());
    out[8..].copy_from_slice(&pid.to_be_bytes()[..4]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r#"<?xml version="1.0"?>
<root><device><deviceList><device>
<serviceList>
<service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
</serviceList>
</device></deviceList></device></root>"#;

    #[test]
    fn parses_wanipconnection_control_url() {
        let igd = parse_igd_root(ROOT, "http://192.168.77.1:5351/rootDesc.xml").unwrap();
        assert_eq!(
            igd.service,
            "urn:schemas-upnp-org:service:WANIPConnection:1"
        );
        assert_eq!(igd.control_url, "http://192.168.77.1:5351/ctl/IPConn");
    }

    #[test]
    fn joins_relative_and_absolute_urls() {
        assert_eq!(
            join_url("http://192.168.77.1:5351/rootDesc.xml", "ctl/IPConn"),
            "http://192.168.77.1:5351/ctl/IPConn"
        );
        assert_eq!(
            join_url("http://192.168.77.1:5351/a/b.xml", "/ctl/IPConn"),
            "http://192.168.77.1:5351/ctl/IPConn"
        );
        assert_eq!(
            join_url("http://192.168.77.1:5351/a/b.xml", "http://x/y"),
            "http://x/y"
        );
    }

    #[test]
    fn parses_http_urls() {
        assert_eq!(
            parse_http_url("http://192.168.77.1:5351/rootDesc.xml").unwrap(),
            (
                "192.168.77.1".to_string(),
                5351,
                "/rootDesc.xml".to_string()
            )
        );
        assert_eq!(
            parse_http_url("http://[240e::1]:5351/ctl/IPConn").unwrap(),
            ("240e::1".to_string(), 5351, "/ctl/IPConn".to_string())
        );
        assert!(parse_http_url("https://x/y").is_err());
    }

    /// CGNAT 边界：`100.63.255.255` 是公网，`100.64.0.0`–`100.127.255.255` 是运营商内网，
    /// `100.128.0.0` 又回到公网（RFC 6598 §7 只划走了这 2^22 个地址）。
    #[test]
    fn cgnat_range_matches_rfc6598_boundaries() {
        use super::is_cgnat;
        assert!(!is_cgnat("100.63.255.255".parse().unwrap()));
        assert!(is_cgnat("100.64.0.0".parse().unwrap()));
        assert!(is_cgnat("100.64.0.1".parse().unwrap()));
        assert!(is_cgnat("100.127.255.255".parse().unwrap()));
        assert!(!is_cgnat("100.128.0.0".parse().unwrap()));
        assert!(!is_cgnat("8.8.4.4".parse().unwrap()));
        assert!(!is_cgnat(
            "240e:378:1c03:d70e:52e2:4eff:fe4b:5da3".parse().unwrap()
        ));
    }

    #[test]
    fn public_ip_excludes_private_and_cgnat() {
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_public_ip("192.168.1.3".parse().unwrap()));
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("::1".parse().unwrap()));
        assert!(!is_public_ip("fd00::1".parse().unwrap()));
    }

    #[test]
    fn natpmp_response_parses_external_port() {
        let mut buf = [0u8; 16];
        buf[1] = 128;
        buf[10..12].copy_from_slice(&52371u16.to_be_bytes());
        assert_eq!(parse_natpmp_map_response(&buf).unwrap(), 52371);
        buf[2] = 0;
        buf[3] = 2;
        assert!(parse_natpmp_map_response(&buf).is_err());
    }

    #[test]
    fn pcp_request_and_response_round_trip() {
        let nonce = nonce();
        let req = build_pcp_map_request(
            3600,
            ipv4_mapped(Ipv4Addr::new(192, 168, 31, 19)),
            nonce,
            52371,
            52371,
        );
        assert_eq!(req[0], 2);
        assert_eq!(req[1], 1);
        assert_eq!(&req[24..36], &nonce);
        let mut resp = [0u8; 60];
        resp[0] = 2;
        resp[1] = 0x81;
        resp[24..36].copy_from_slice(&nonce);
        resp[42..44].copy_from_slice(&52371u16.to_be_bytes());
        resp[54] = 0xff;
        resp[55] = 0xff;
        resp[56..60].copy_from_slice(&[203, 0, 113, 9]);
        assert_eq!(
            parse_pcp_map_response(&resp, &nonce).unwrap(),
            (52371, "203.0.113.9".parse().unwrap())
        );
        resp[3] = 8;
        assert!(parse_pcp_map_response(&resp, &nonce).is_err());
    }

    #[test]
    fn provider_parses() {
        assert_eq!(Provider::parse("AUTO"), Some(Provider::Auto));
        assert_eq!(Provider::parse("nat-pmp"), Some(Provider::NatPmp));
        assert_eq!(Provider::parse("pcp"), Some(Provider::Pcp));
        assert_eq!(Provider::parse("off"), Some(Provider::Off));
        assert_eq!(Provider::parse("bad"), None);
    }
}
