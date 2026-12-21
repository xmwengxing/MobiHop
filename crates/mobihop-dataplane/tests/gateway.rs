//! M5 网关 / NAT44 转换核心测试。
//!
//! 校验和计算在测试内**独立实现**（不复用被测代码），用于验证重写后包的
//! IPv4 头校验和与 TCP/UDP 伪首部校验和确实有效。全部为内存包级测试，
//! 不涉及真实网卡。

use std::net::Ipv4Addr;
use std::time::Duration;

use mobihop_dataplane::gateway::{
    fragment_ipv4, internet_checksum, lan_tun_name, user_nat_address, Nat44Translator,
};
use mobihop_dataplane::{build_gateway, GatewayConfig, GatewayMode, SubnetGateway, UserNatGateway};
use smoltcp::wire::Ipv4Packet;

/// 是否允许执行需要 root 的**真实平台下发**（sysctl / ip rule / proxy_arp / nft）。
///
/// 普通单测必须保持"无特权、不触碰宿主网络"，否则 CI / 容器 / 普通开发机上
/// `cargo test --workspace` 会失败（Linux 真机回归实测：非 root 时 `sysctl` 不可用）。
/// 真机验收时设 `MOBIHOP_E2E=1` 才走真实下发路径。
fn privileged_platform_apply() -> bool {
    std::env::var_os("MOBIHOP_E2E").is_some()
}

// --- 独立的校验和参考实现（验证用） ---

fn ref_checksum(data: &[u8]) -> u16 {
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

fn ref_l4_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut tmp = l4.to_vec();
    let off = if proto == 6 { 16 } else { 6 };
    tmp[off] = 0;
    tmp[off + 1] = 0;
    let mut data = Vec::with_capacity(12 + tmp.len());
    data.extend_from_slice(&src);
    data.extend_from_slice(&dst);
    data.push(0);
    data.push(proto);
    data.extend_from_slice(&(tmp.len() as u16).to_be_bytes());
    data.extend_from_slice(&tmp);
    ref_checksum(&data)
}

// --- 造包 ---

fn make_packet(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    tcp: bool,
    payload: &[u8],
) -> Vec<u8> {
    let l4_len = if tcp { 20 } else { 8 };
    let total = 20 + l4_len + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = if tcp { 6 } else { 17 };
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let ip_cksum = ref_checksum(&p[..20]);
    p[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    let off = 20;
    p[off..off + 2].copy_from_slice(&sport.to_be_bytes());
    p[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
    if tcp {
        p[off + 4..off + 8].copy_from_slice(&1u32.to_be_bytes());
        p[off + 8..off + 12].copy_from_slice(&1u32.to_be_bytes());
        p[off + 12] = 0x50;
        p[off + 13] = 0x18;
        p[off + 14..off + 16].copy_from_slice(&8192u16.to_be_bytes());
    } else {
        p[off + 4..off + 6].copy_from_slice(&((l4_len + payload.len()) as u16).to_be_bytes());
    }
    p[off + l4_len..].copy_from_slice(payload);

    let cksum_off = off + if tcp { 16 } else { 6 };
    let mut ck = ref_l4_checksum(src, dst, p[9], &p[off..]);
    if !tcp && ck == 0 {
        ck = 0xFFFF;
    }
    p[cksum_off..cksum_off + 2].copy_from_slice(&ck.to_be_bytes());
    p
}

/// 验证一个包：smoltcp 能解析、IPv4 头校验和自洽、L4 校验和自洽。
fn assert_valid(buf: &[u8]) {
    let ip = Ipv4Packet::new_checked(buf).expect("smoltcp 应能解析重写后的 IPv4 包");
    let hdr_len = ip.header_len() as usize;
    let src = ip.src_addr().octets();
    let dst = ip.dst_addr().octets();
    assert_eq!(ref_checksum(&buf[..hdr_len]), 0, "IPv4 头校验和无效");
    let l4 = &buf[hdr_len..];
    if ip.next_header() == smoltcp::wire::IpProtocol::Icmp {
        // ICMP 校验和只覆盖 ICMP 自身（无伪首部）。
        assert_eq!(ref_checksum(l4), 0, "ICMP 校验和无效");
        return;
    }
    let off = if ip.next_header() == smoltcp::wire::IpProtocol::Tcp {
        16
    } else {
        6
    };
    let expected = ref_l4_checksum(src, dst, buf[9], l4);
    let actual = u16::from_be_bytes([l4[off], l4[off + 1]]);
    assert!(
        actual == expected || (actual == 0xFFFF && expected == 0),
        "L4 校验和无效: 包内 {actual:#06x} 期望 {expected:#06x}"
    );
}

// --- ICMP echo 造包 / 观测 ---

fn make_icmp_packet(
    src: [u8; 4],
    dst: [u8; 4],
    icmp_type: u8,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 1; // ICMP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let ip_cksum = ref_checksum(&p[..20]);
    p[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    p[20] = icmp_type;
    p[24..26].copy_from_slice(&ident.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p[28..].copy_from_slice(payload);
    let ck = ref_checksum(&p[20..]);
    p[22..24].copy_from_slice(&ck.to_be_bytes());
    p
}

fn icmp_ident(buf: &[u8]) -> u16 {
    u16::from_be_bytes([buf[24], buf[25]])
}

fn src_ip(buf: &[u8]) -> [u8; 4] {
    buf[12..16].try_into().unwrap()
}
fn dst_ip(buf: &[u8]) -> [u8; 4] {
    buf[16..20].try_into().unwrap()
}
fn ports(buf: &[u8]) -> (u16, u16) {
    (
        u16::from_be_bytes([buf[20], buf[21]]),
        u16::from_be_bytes([buf[22], buf[23]]),
    )
}

const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
const INNER: [u8; 4] = [10, 88, 0, 1];
const REMOTE: [u8; 4] = [192, 168, 1, 55];

#[test]
fn checksum_reference_matches_library() {
    assert_eq!(internet_checksum(&[0, 0]), ref_checksum(&[0, 0]));
    for sample in [
        &[][..],
        &[0x45, 0x00, 0x00, 0x28][..],
        &[1, 2, 3, 4, 5, 6, 7][..],
        &[0xff; 33][..],
    ] {
        assert_eq!(internet_checksum(sample), ref_checksum(sample));
    }
}

#[test]
fn udp_outbound_snat_rewrites_ip_and_port_with_valid_checksums() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let packet = make_packet(INNER, REMOTE, 40000, 8080, false, b"ping");
    let out = nat.translate_outbound(&packet).unwrap();

    assert_eq!(src_ip(&out), GATEWAY_IP.octets());
    assert_eq!(dst_ip(&out), REMOTE);
    let (sport, dport) = ports(&out);
    assert!(sport >= 32768, "应使用端口池端口，实际 {sport}");
    assert_eq!(dport, 8080);
    assert_valid(&out);
    assert_eq!(nat.session_count(), 1);
}

#[test]
fn tcp_outbound_snat_rewrites_with_valid_checksums() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let packet = make_packet(INNER, REMOTE, 50000, 443, true, b"GET /");
    let out = nat.translate_outbound(&packet).unwrap();
    assert_eq!(src_ip(&out), GATEWAY_IP.octets());
    assert_valid(&out);
}

#[test]
fn same_flow_reuses_port_distinct_flows_get_distinct_ports() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let p1 = make_packet(INNER, REMOTE, 40000, 8080, false, b"a");
    let p2 = make_packet(INNER, REMOTE, 40001, 8080, false, b"b");
    let p3 = make_packet(INNER, [192, 168, 1, 56], 40000, 8080, false, b"c");

    let o1 = nat.translate_outbound(&p1).unwrap();
    let o1b = nat.translate_outbound(&p1).unwrap();
    let o2 = nat.translate_outbound(&p2).unwrap();
    let o3 = nat.translate_outbound(&p3).unwrap();

    assert_eq!(ports(&o1).0, ports(&o1b).0, "同一流应复用映射");
    assert_ne!(ports(&o1).0, ports(&o2).0);
    assert_ne!(ports(&o1).0, ports(&o3).0);
    assert_eq!(nat.session_count(), 3);
}

#[test]
fn udp_roundtrip_restores_original_flow() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let packet = make_packet(INNER, REMOTE, 40000, 8080, false, b"request");
    let out = nat.translate_outbound(&packet).unwrap();
    let ext_port = ports(&out).0;

    // 模拟物理 LAN 回来的响应：源=远端服务，目的=网关:external_port。
    let reply = make_packet(
        REMOTE,
        GATEWAY_IP.octets(),
        8080,
        ext_port,
        false,
        b"response",
    );
    let back = nat.translate_inbound(&reply).unwrap();

    assert_eq!(src_ip(&back), REMOTE);
    assert_eq!(dst_ip(&back), INNER);
    assert_eq!(ports(&back), (8080, 40000));
    assert_valid(&back);
}

#[test]
fn tcp_roundtrip_restores_original_flow() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let packet = make_packet(INNER, REMOTE, 50000, 443, true, b"req");
    let out = nat.translate_outbound(&packet).unwrap();
    let ext_port = ports(&out).0;
    let reply = make_packet(REMOTE, GATEWAY_IP.octets(), 443, ext_port, true, b"resp");
    let back = nat.translate_inbound(&reply).unwrap();
    assert_eq!(dst_ip(&back), INNER);
    assert_eq!(ports(&back), (443, 50000));
    assert_valid(&back);
}

#[test]
fn unmapped_inbound_port_is_dropped() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let packet = make_packet(INNER, REMOTE, 40000, 8080, false, b"x");
    nat.translate_outbound(&packet).unwrap();
    let reply = make_packet(REMOTE, GATEWAY_IP.octets(), 8080, 32767, false, b"y");
    assert!(nat.translate_inbound(&reply).is_none(), "未映射端口应丢弃");
}

#[test]
fn forged_reply_source_is_dropped() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let packet = make_packet(INNER, REMOTE, 40000, 8080, false, b"x");
    let out = nat.translate_outbound(&packet).unwrap();
    let ext_port = ports(&out).0;
    // 源 IP 与绑定流不符（端口猜测/伪造注入）。
    let forged = make_packet(
        [203, 0, 113, 9],
        GATEWAY_IP.octets(),
        8080,
        ext_port,
        false,
        b"y",
    );
    assert!(nat.translate_inbound(&forged).is_none());
    // 源端口不符同样丢弃。
    let wrong_port = make_packet(REMOTE, GATEWAY_IP.octets(), 9999, ext_port, false, b"y");
    assert!(nat.translate_inbound(&wrong_port).is_none());
}

#[test]
fn non_tcp_udp_protocols_and_garbage_packets_are_rejected() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    assert!(nat.translate_outbound(&[]).is_none());
    assert!(nat.translate_outbound(&[0x45; 8]).is_none());
    // 非 echo 的 ICMP（如目的不可达 type=3）没有端口映射语义，必须拒绝。
    let mut icmp = make_icmp_packet(INNER, REMOTE, 3, 0x1234, 1, b"x");
    icmp[22..24].copy_from_slice(&[0, 0]);
    let ck = ref_checksum(&icmp[20..]);
    icmp[22..24].copy_from_slice(&ck.to_be_bytes());
    assert!(nat.translate_outbound(&icmp).is_none());
    // TCP/UDP 以外的 IP 协议（proto=132 SCTP）拒绝。
    let mut sctp = make_packet(INNER, REMOTE, 40000, 8080, false, b"x");
    sctp[9] = 132;
    sctp[10..12].copy_from_slice(&[0, 0]);
    let ip_cksum = ref_checksum(&sctp[..20]);
    sctp[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    assert!(nat.translate_outbound(&sctp).is_none());
    assert_eq!(nat.session_count(), 0);
}

#[test]
fn expire_removes_idle_sessions_and_reset_clears_all() {
    let mut nat = Nat44Translator::new(GATEWAY_IP).with_ttl(Duration::from_millis(1));
    let p1 = make_packet(INNER, REMOTE, 40000, 8080, false, b"a");
    let p2 = make_packet(INNER, REMOTE, 40001, 8080, false, b"b");
    nat.translate_outbound(&p1).unwrap();
    nat.translate_outbound(&p2).unwrap();
    assert_eq!(nat.session_count(), 2);

    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(nat.expire(), 2);
    assert_eq!(nat.session_count(), 0);

    nat.translate_outbound(&p1).unwrap();
    assert_eq!(nat.session_count(), 1);
    nat.reset();
    assert_eq!(nat.session_count(), 0);
}

#[test]
fn gateway_mode_parse_and_default() {
    assert_eq!(GatewayMode::default(), GatewayMode::UserNat);
    assert_eq!(GatewayMode::parse("User-NAT"), Some(GatewayMode::UserNat));
    assert_eq!(GatewayMode::parse("kernel"), Some(GatewayMode::KernelNat));
    assert_eq!(GatewayMode::parse("bogus"), None);
    assert_eq!(GatewayMode::UserNat.as_str(), "user-nat");
}

#[test]
fn build_gateway_mode_validation() {
    // user-nat 必须给 lan_ip。
    let bad = GatewayConfig::default();
    assert!(build_gateway(&bad).is_err());
    let good = GatewayConfig {
        mode: GatewayMode::UserNat,
        lan_ip: Some(GATEWAY_IP),
        ..Default::default()
    };
    let gw = build_gateway(&good).unwrap();
    assert_eq!(gw.mode(), GatewayMode::UserNat);
    // 真实平台下发需要 root 权限与宿主网络工具（Linux：sysctl / ip rule / proxy_arp）：
    // 非 root 或缺少 sysctl 的环境（CI、容器、普通开发者机器）会失败。
    // 由 Linux 真机回归暴露 —— 特权路径一律走 `MOBIHOP_E2E=1` 门控，普通单测不触碰宿主网络。
    if privileged_platform_apply() {
        gw.enable(&good).unwrap();
        gw.disable().unwrap();
    }

    // kernel-nat 在非 Linux 被拒绝；在 Linux 则因缺少 lan_interface 被拒绝。
    let kernel = GatewayConfig {
        mode: GatewayMode::KernelNat,
        ..Default::default()
    };
    assert!(build_gateway(&kernel).is_err());
}

#[test]
fn user_nat_gateway_delegates_translation_and_disable_resets() {
    let gw = UserNatGateway::new(GATEWAY_IP);
    let packet = make_packet(INNER, REMOTE, 40000, 8080, false, b"x");
    let out = gw.translate_outbound(&packet).unwrap();
    let ext_port = ports(&out).0;
    assert_eq!(gw.session_count(), 1);

    let reply = make_packet(REMOTE, GATEWAY_IP.octets(), 8080, ext_port, false, b"y");
    assert!(gw.translate_inbound(&reply).is_some());
    gw.disable().unwrap();
    assert_eq!(gw.session_count(), 0);
    assert!(gw.translate_inbound(&reply).is_none());
}

#[test]
fn icmp_echo_roundtrip_maps_identifier_and_checksums() {
    // P2.5：ping 经用户态网关要能过 —— echo identifier 复用端口映射语义。
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let request = make_icmp_packet(INNER, REMOTE, 8, 0x1234, 7, b"ping-payload");
    let out = nat.translate_outbound(&request).unwrap();

    assert_eq!(src_ip(&out), GATEWAY_IP.octets());
    assert_eq!(dst_ip(&out), REMOTE);
    assert_eq!(out[20], 8, "ICMP type 必须保持 echo request");
    assert_ne!(icmp_ident(&out), 0x1234, "identifier 必须改写成分配端口");
    let ext_id = icmp_ident(&out);
    assert!(ext_id >= 32768, "应使用端口池，实际 {ext_id}");
    assert_valid(&out);
    assert_eq!(nat.session_count(), 1);

    let reply = make_icmp_packet(REMOTE, GATEWAY_IP.octets(), 0, ext_id, 7, b"ping-payload");
    let back = nat.translate_inbound(&reply).unwrap();
    assert_eq!(src_ip(&back), REMOTE);
    assert_eq!(dst_ip(&back), INNER);
    assert_eq!(back[20], 0, "回包必须保持 echo reply");
    assert_eq!(icmp_ident(&back), 0x1234, "identifier 还原为内网原始值");
    assert_valid(&back);
}

#[test]
fn forged_or_unsolicited_icmp_reply_is_dropped() {
    let mut nat = Nat44Translator::new(GATEWAY_IP);
    let request = make_icmp_packet(INNER, REMOTE, 8, 0x1234, 1, b"x");
    let out = nat.translate_outbound(&request).unwrap();
    let ext_id = icmp_ident(&out);

    // 源地址不对（伪造）。
    let forged = make_icmp_packet([203, 0, 113, 9], GATEWAY_IP.octets(), 0, ext_id, 1, b"x");
    assert!(nat.translate_inbound(&forged).is_none());
    // 未映射 identifier。
    let unsolicited = make_icmp_packet(REMOTE, GATEWAY_IP.octets(), 0, 0x4321, 1, b"x");
    assert!(nat.translate_inbound(&unsolicited).is_none());
}

#[test]
fn user_nat_address_is_deterministic_subnet_convention() {
    // 约定：子网内次高可用地址（只由子网决定，不依赖各网关自己的 LAN IP），
    // 这样对端网关能算出同一个地址来识别回程包。
    let subnet: ipnet::Ipv4Net = "192.168.60.0/24".parse().unwrap();
    assert_eq!(
        user_nat_address(&subnet),
        Some(Ipv4Addr::new(192, 168, 60, 254))
    );
    assert_eq!(
        user_nat_address(&"192.168.60.0/30".parse().unwrap()),
        Some(Ipv4Addr::new(192, 168, 60, 2))
    );
    assert_eq!(
        user_nat_address(&"192.168.60.0/29".parse().unwrap()),
        Some(Ipv4Addr::new(192, 168, 60, 6))
    );
    // /31、/32 无「非广播」可用地址。
    assert_eq!(user_nat_address(&"192.168.60.0/31".parse().unwrap()), None);
    assert_eq!(user_nat_address(&"192.168.60.1/32".parse().unwrap()), None);
}

#[test]
fn lan_tun_name_fits_linux_ifnamsiz() {
    assert_eq!(lan_tun_name("mobihop0"), "mobihop0-lan");
    let long = "abcdefghijklmnop"; // 16 字符，超过 IFNAMSIZ-1
    let name = lan_tun_name(long);
    assert!(name.len() <= 15, "TUN 名不得超过 15 字符: {name}");
    assert!(name.ends_with("-lan"));
}

#[test]
fn fragment_ipv4_splits_oversized_packets_with_valid_headers() {
    // P2.5：LAN 回程包可能 1500B > mesh MTU（1384），必须分片后才能写入 mesh TUN。
    let payload = vec![0xABu8; 2000];
    let packet = make_packet(INNER, REMOTE, 40000, 8080, false, &payload);
    assert!(packet.len() > 1384);
    let frags = fragment_ipv4(&packet, 1384);
    assert_eq!(frags.len(), 2, "2000 字节载荷按 1360/片应分 2 片");

    let mut reassembled = Vec::new();
    for (idx, frag) in frags.iter().enumerate() {
        assert!(frag.len() <= 1384, "分片不得超过 MTU: {}", frag.len());
        assert_eq!(ref_checksum(&frag[..20]), 0, "分片 IPv4 头校验和必须自洽");
        let ip = Ipv4Packet::new_checked(frag).unwrap();
        assert_eq!(ip.src_addr().octets(), INNER);
        assert_eq!(ip.dst_addr().octets(), REMOTE);
        let flags_offset = u16::from_be_bytes([frag[6], frag[7]]);
        let more = flags_offset & 0x2000 != 0;
        assert_eq!(more, idx + 1 < frags.len(), "MF 只应出现在非末片");
        assert_eq!(
            (flags_offset & 0x1FFF) as usize * 8,
            reassembled.len(),
            "片偏移必须连续"
        );
        reassembled.extend_from_slice(&frag[20..]);
    }
    assert_eq!(
        &reassembled[..],
        &packet[20..],
        "重组载荷必须与原始 L4 段一致"
    );
}

#[test]
fn fragment_ipv4_keeps_small_packets_whole() {
    let packet = make_packet(INNER, REMOTE, 40000, 8080, false, b"small");
    let frags = fragment_ipv4(&packet, 1384);
    assert_eq!(frags.len(), 1);
    assert_eq!(frags[0], packet);
    // 非法/过小 MTU 不分片。
    assert!(fragment_ipv4(&packet, 40).is_empty());
}

/// 造带 MSS 选项的 TCP SYN / SYN-ACK 包（用于 MSS clamping 测试）。
fn make_syn(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    mss: u16,
    syn_ack: bool,
) -> Vec<u8> {
    let l4_len = 24; // 20B TCP 头 + 4B MSS 选项
    let total = 20 + l4_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let ip_cksum = ref_checksum(&p[..20]);
    p[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    let off = 20;
    p[off..off + 2].copy_from_slice(&sport.to_be_bytes());
    p[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
    p[off + 4..off + 8].copy_from_slice(&7u32.to_be_bytes()); // seq
    p[off + 8..off + 12].copy_from_slice(&0u32.to_be_bytes()); // ack
    p[off + 12] = 0x60; // data offset 6（24B）
    p[off + 13] = if syn_ack { 0x12 } else { 0x02 };
    p[off + 14..off + 16].copy_from_slice(&64240u16.to_be_bytes());
    p[off + 20] = 2; // MSS option
    p[off + 21] = 4;
    p[off + 22..off + 24].copy_from_slice(&mss.to_be_bytes());
    let ck = ref_l4_checksum(src, dst, 6, &p[off..]);
    p[off + 16..off + 18].copy_from_slice(&ck.to_be_bytes());
    p
}

fn syn_mss(buf: &[u8]) -> u16 {
    // MSS 选项：IP 头 20 + TCP 头 20 + 选项 kind/len 2 字节之后。
    u16::from_be_bytes([buf[42], buf[43]])
}

#[test]
fn tcp_syn_mss_is_clamped_in_both_directions() {
    // P2.5：mesh MTU 1384 ⇒ MSS 上限 1344；否则 LAN 侧 1500B 段会在用户态 NAT 前被分片。
    let mut nat = Nat44Translator::new(GATEWAY_IP).with_mss_clamp(1344);
    let syn = make_syn(INNER, REMOTE, 40000, 8080, 1460, false);
    let out = nat.translate_outbound(&syn).unwrap();
    assert_eq!(syn_mss(&out), 1344, "出站 SYN 的 MSS 应被压低");
    assert_valid(&out);
    let ext_port = ports(&out).0;

    // 回程 SYN-ACK 的 MSS 同样压低（H1 据此决定自己的发送段长）。
    let synack = make_syn(REMOTE, GATEWAY_IP.octets(), 8080, ext_port, 1460, true);
    let back = nat.translate_inbound(&synack).unwrap();
    assert_eq!(syn_mss(&back), 1344, "入站 SYN-ACK 的 MSS 应被压低");
    assert_valid(&back);

    // 已低于上限的 MSS 不改写；非 SYN 包不改写。
    let low = make_syn(INNER, REMOTE, 40001, 8080, 1000, false);
    assert_eq!(syn_mss(&nat.translate_outbound(&low).unwrap()), 1000);
    let plain = make_packet(INNER, REMOTE, 40002, 8080, true, b"data");
    assert_eq!(nat.translate_outbound(&plain).unwrap().len(), plain.len());
}
