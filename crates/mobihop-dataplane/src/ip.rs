//! 极简 IP 头解析（仅取源/目的地址与基本合法性，不做完整协议栈）。
//!
//! 数据面只需目的地址做 LPM 路由；源地址供 M7 ACL 钩子。非法/截断包返回 `None` 丢弃。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 解析目的地址（IPv4 偏移 16，IPv6 偏移 24）。
pub fn dst_addr(packet: &[u8]) -> Option<IpAddr> {
    addr_at(packet, 16, 24)
}

/// 解析源地址（IPv4 偏移 12，IPv6 偏移 8）。
pub fn src_addr(packet: &[u8]) -> Option<IpAddr> {
    addr_at(packet, 12, 8)
}

/// L4 协议号与端口（Phase G2 分流器判断 DNS / 代理流用）。
///
/// 返回 `(协议号, 端口)`：TCP/UDP 给出 `(源, 目的)`；ICMP 等无端口协议给出 `None`。
/// 只读头部，不做完整性校验（花费在热路径上不值得，非法包由后续会话层丢弃）。
pub fn l4(packet: &[u8]) -> Option<(u8, Option<(u16, u16)>)> {
    let version = packet.first()? >> 4;
    let (proto, l4_off, end) = match version {
        4 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            (*packet.get(9)?, ihl, total.min(packet.len()))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            (*packet.get(6)?, 40, (40 + payload).min(packet.len()))
        }
        _ => return None,
    };
    // IPv6 扩展头暂不跟随（数据面只关心 TCP/UDP 首部端口）。
    match proto {
        6 | 17 if end >= l4_off + 4 => Some((
            proto,
            Some((
                u16::from_be_bytes([packet[l4_off], packet[l4_off + 1]]),
                u16::from_be_bytes([packet[l4_off + 2], packet[l4_off + 3]]),
            )),
        )),
        _ => Some((proto, None)),
    }
}

fn addr_at(packet: &[u8], v4_off: usize, v6_off: usize) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < 20 {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < ihl || packet.len() < total {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::new(
                packet[v4_off],
                packet[v4_off + 1],
                packet[v4_off + 2],
                packet[v4_off + 3],
            )))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[v6_off..v6_off + 16]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // version 4, IHL 5
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    #[test]
    fn parses_ipv4_addresses() {
        let p = v4_packet([10, 0, 0, 1], [10, 0, 0, 2]);
        assert_eq!(dst_addr(&p), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
        assert_eq!(src_addr(&p), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    }

    #[test]
    fn parses_ipv6_addresses() {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload length
        p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(
            dst_addr(&p),
            Some(IpAddr::V6("2001:db8::2".parse().unwrap()))
        );
        assert_eq!(
            src_addr(&p),
            Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
        );
    }

    #[test]
    fn parses_l4_protocol_and_ports() {
        // 20 字节 IPv4 头 + 4 字节端口（TCP 头的前 4 字节）。
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&[10, 127, 0, 2]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        p[20..22].copy_from_slice(&443u16.to_be_bytes());
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        assert_eq!(l4(&p), Some((6, Some((443, 53)))));

        // ICMP：有协议号，无端口。
        let mut icmp = v4_packet([10, 127, 0, 2], [8, 8, 8, 8]);
        icmp[9] = 1;
        assert_eq!(l4(&icmp), Some((1, None)));
        assert_eq!(l4(&[0x45; 10]), None);
    }

    #[test]
    fn rejects_garbage_and_truncated() {
        assert_eq!(dst_addr(&[]), None);
        assert_eq!(dst_addr(&[0x00]), None);
        assert_eq!(dst_addr(&[0x45; 10]), None); // 截断
        let mut short = v4_packet([1, 1, 1, 1], [2, 2, 2, 2]);
        short[2..4].copy_from_slice(&100u16.to_be_bytes()); // total length 超出实际
        assert_eq!(dst_addr(&short), None);
        assert_eq!(dst_addr(&[0x60; 30]), None); // IPv6 截断
    }
}
