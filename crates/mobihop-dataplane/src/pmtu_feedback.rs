//! Phase 1：每路径 PMTU 超限双保险反馈（ICMPv4/v6 Packet Too Big + TCP MSS Clamping）。
//!
//! 关键原则：
//! - **不修改全局 TUN MTU**：单节点 TUN 接口保持统一配置值；
//! - **主策略 — 本机 TUN 回注 ICMP PTB**：出站内层包超过对端 `effective_mtu` 时，
//!   - IPv4（DF=1）构造 ICMPv4 Type 3 Code 4（Fragmentation Needed，含 `next_hop_mtu`）；
//!   - IPv6 构造 ICMPv6 Type 2 Code 0（Packet Too Big，含 IPv6 伪首部校验和）；
//!     并施以 per-peer 速率限制防止 PTB 风暴；
//! - **副策略 — 可选 TCP MSS Clamping（RFC 1624 增量校验和）**：
//!   在出站 `SYN` / 入站 `SYN-ACK` 上按 `effective_mtu` 钳制 MSS，兜底忽略 PTB 的协议栈/中间盒。

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_proto::NodeId;
use mobihop_transport::pmtu::PmtuTable;

use crate::gateway::internet_checksum;

/// IPv6 最小包长度（RFC 4443 §3.2 规定 ICMPv6 PTB 报文总长不得超过 1280B）。
const IPV6_MIN_MTU: usize = 1280;
/// per-peer PTB 突发额度。
const PTB_BURST: f64 = 4.0;
/// per-peer PTB 补充速率（包/秒）。
const PTB_REFILL_PER_SEC: f64 = 10.0;
/// PTB 限速器最大追踪对端数。
const PTB_MAX_PEERS: usize = 1_024;

#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(now: Instant) -> Self {
        Self {
            tokens: PTB_BURST,
            last: now,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * PTB_REFILL_PER_SEC).min(PTB_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// per-peer ICMP PTB 生成速率限制器。
#[derive(Default)]
pub struct PtbRateLimiter {
    peers: HashMap<NodeId, TokenBucket>,
}

impl PtbRateLimiter {
    pub fn allow(&mut self, peer: NodeId, now: Instant) -> bool {
        if !self.peers.contains_key(&peer) && self.peers.len() >= PTB_MAX_PEERS {
            let cutoff = now.checked_sub(Duration::from_secs(60));
            if let Some(c) = cutoff {
                self.peers.retain(|_, b| b.last >= c);
            }
            if self.peers.len() >= PTB_MAX_PEERS {
                if let Some(oldest) = self
                    .peers
                    .iter()
                    .min_by_key(|(_, b)| b.last)
                    .map(|(k, _)| *k)
                {
                    self.peers.remove(&oldest);
                }
            }
        }
        self.peers
            .entry(peer)
            .or_insert_with(|| TokenBucket::new(now))
            .allow(now)
    }
}

/// 数据面 PMTU 反馈句柄（出站循环与入站写循环共享）。
pub struct PmtuFeedbackHandle {
    table: Arc<PmtuTable>,
    mss_clamp_enabled: bool,
    limiter: StdMutex<PtbRateLimiter>,
}

impl PmtuFeedbackHandle {
    pub fn new(table: Arc<PmtuTable>, mss_clamp_enabled: bool) -> Self {
        Self {
            table,
            mss_clamp_enabled,
            limiter: StdMutex::new(PtbRateLimiter::default()),
        }
    }

    pub fn table(&self) -> &Arc<PmtuTable> {
        &self.table
    }

    pub fn mss_clamp_enabled(&self) -> bool {
        self.mss_clamp_enabled
    }

    #[inline]
    pub fn effective_mtu(&self, peer: NodeId) -> u16 {
        self.table.effective_mtu(peer)
    }

    /// 尝试构造并限速放行一条回注给本机 TUN 的 ICMP PTB 报文。
    pub fn build_ptb_if_allowed(
        &self,
        peer: NodeId,
        orig_packet: &[u8],
        effective_mtu: u16,
    ) -> Option<Bytes> {
        let ptb = build_icmp_ptb(orig_packet, effective_mtu)?;
        let allowed = self
            .limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow(peer, Instant::now());
        if !allowed {
            return None;
        }
        self.table.record_ptb_injected();
        Some(ptb)
    }

    /// 若开启 TCP MSS Clamping 且包为 MSS 超限的 TCP SYN/SYN-ACK，则返回钳制后的新包。
    ///
    /// 普通数据包仅做 4 字节头部判断即快速返回 `None`（零堆分配、零拷贝）。
    #[inline]
    pub fn clamp_mss_if_needed(&self, packet: &[u8], effective_mtu: u16) -> Option<Bytes> {
        if !self.mss_clamp_enabled || !is_tcp_syn_fast(packet) {
            return None;
        }
        let mut owned = packet.to_vec();
        if clamp_tcp_mss(&mut owned, effective_mtu) {
            self.table.record_mss_clamped();
            Some(Bytes::from(owned))
        } else {
            None
        }
    }
}

/// 构造回注本机 TUN 的标准 ICMPv4 Type 3 Code 4 或 ICMPv6 Type 2 Code 0 报文。
///
/// 返回 `None` 的情况：
/// - 报文非法/截断；
/// - IPv4 未置位 DF 标志（允许中间栈分片，按 RFC 1191 不发 PTB）；
/// - 目的/源地址异常。
pub fn build_icmp_ptb(orig: &[u8], effective_mtu: u16) -> Option<Bytes> {
    let version = orig.first()? >> 4;
    match version {
        4 => build_icmpv4_ptb(orig, effective_mtu),
        6 => build_icmpv6_ptb(orig, effective_mtu),
        _ => None,
    }
}

fn build_icmpv4_ptb(orig: &[u8], effective_mtu: u16) -> Option<Bytes> {
    if orig.len() < 20 {
        return None;
    }
    let ihl = ((orig[0] & 0x0f) as usize) * 4;
    if ihl < 20 || orig.len() < ihl {
        return None;
    }
    // 仅对 DF=1 的 IPv4 包发送 Fragmentation Needed（RFC 1191）。
    if (orig[6] & 0x40) == 0 {
        return None;
    }
    // 避免对 ICMP 错误报文再回注 ICMP（RFC 792）。
    if orig[9] == 1 {
        return None;
    }
    let quote_len = (ihl + 8).min(orig.len());
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv4 外层头：交换 src/dst，使本机内核精确匹配该目的路由的 PMTU 缓存。
    pkt[0] = 0x45; // v4, IHL=5
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&orig[16..20]); // src = orig.dst
    pkt[16..20].copy_from_slice(&orig[12..16]); // dst = orig.src
    let ip_cksum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // ICMPv4 Type 3 Code 4 (Fragmentation Needed & DF set)
    pkt[20] = 3;
    pkt[21] = 4;
    // bytes 22..24 checksum, 24..26 unused (0)
    pkt[26..28].copy_from_slice(&effective_mtu.to_be_bytes());
    pkt[28..28 + quote_len].copy_from_slice(&orig[..quote_len]);
    let icmp_cksum = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());

    Some(Bytes::from(pkt))
}

fn build_icmpv6_ptb(orig: &[u8], effective_mtu: u16) -> Option<Bytes> {
    if orig.len() < 40 {
        return None;
    }
    // 避免对 ICMPv6 Packet Too Big 自身递归回注。
    if orig[6] == 58 && orig.len() >= 41 && orig[40] == 2 {
        return None;
    }
    let max_quote = IPV6_MIN_MTU - 40 - 8;
    let quote_len = orig.len().min(max_quote);
    let icmp_len = 8 + quote_len;
    let total_len = 40 + icmp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv6 外层头
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    pkt[6] = 58; // Next Header = ICMPv6
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&orig[24..40]); // src = orig.dst
    pkt[24..40].copy_from_slice(&orig[8..24]); // dst = orig.src

    // ICMPv6 Type 2 Code 0 (Packet Too Big)
    pkt[40] = 2;
    pkt[41] = 0;
    // bytes 42..44 checksum
    pkt[44..48].copy_from_slice(&(effective_mtu as u32).to_be_bytes());
    pkt[48..48 + quote_len].copy_from_slice(&orig[..quote_len]);

    let cksum = icmpv6_checksum(&pkt[8..24], &pkt[24..40], &pkt[40..]);
    pkt[42..44].copy_from_slice(&cksum.to_be_bytes());

    Some(Bytes::from(pkt))
}

/// 计算带 IPv6 伪首部的 ICMPv6 校验和（RFC 4443 §2.3 / RFC 8200 §8.1）。
pub fn icmpv6_checksum(src: &[u8], dst: &[u8], icmp_payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let add_slice = |s: &[u8], acc: &mut u32| {
        let mut i = 0;
        while i + 1 < s.len() {
            *acc += u32::from(u16::from_be_bytes([s[i], s[i + 1]]));
            i += 2;
        }
        if i < s.len() {
            *acc += u32::from(s[i]) << 8;
        }
    };
    add_slice(src, &mut sum);
    add_slice(dst, &mut sum);
    let len_bytes = (icmp_payload.len() as u32).to_be_bytes();
    add_slice(&len_bytes, &mut sum);
    sum += 58u32; // Next Header = ICMPv6
    add_slice(icmp_payload, &mut sum);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 快速判断报文是否为 TCP `SYN` / `SYN-ACK`（热路径零拷贝守卫）。
#[inline]
pub fn is_tcp_syn_fast(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    let (proto, l4_off) = match first >> 4 {
        4 => {
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 20 {
                return false;
            }
            (packet[9], ihl)
        }
        6 => {
            if packet.len() < 60 {
                return false;
            }
            (packet[6], 40)
        }
        _ => return false,
    };
    proto == 6 && (packet[l4_off + 13] & 0x02) != 0
}

/// 原地钳制 TCP `SYN` / `SYN-ACK` 的 MSS Option，并使用 RFC 1624 增量更新 TCP 校验和。
///
/// 返回 `true` 表示确实改写了 MSS。
pub fn clamp_tcp_mss(packet: &mut [u8], effective_mtu: u16) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    let (proto, l4_off) = match first >> 4 {
        4 => {
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 20 {
                return false;
            }
            // 仅处理非分片或首分片（fragment offset == 0）。
            let frag_off = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            if frag_off != 0 {
                return false;
            }
            (packet[9], ihl)
        }
        6 => {
            if packet.len() < 60 {
                return false;
            }
            (packet[6], 40)
        }
        _ => return false,
    };
    if proto != 6 {
        return false;
    }
    let tcp_hdr_len = ((packet[l4_off + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || packet.len() < l4_off + tcp_hdr_len {
        return false;
    }
    // 仅处理 SYN / SYN-ACK
    if (packet[l4_off + 13] & 0x02) == 0 {
        return false;
    }
    // RFC 879 / RFC 6691：MSS = effective_mtu - IP_HDR - 20(base TCP header)
    let max_mss = effective_mtu.saturating_sub(l4_off as u16 + 20).max(64);

    let opts_start = l4_off + 20;
    let opts_end = l4_off + tcp_hdr_len;
    let mut i = opts_start;
    while i < opts_end {
        let kind = packet[i];
        if kind == 0 {
            // EOL
            break;
        }
        if kind == 1 {
            // NOP
            i += 1;
            continue;
        }
        if i + 1 >= opts_end {
            break;
        }
        let len = packet[i + 1] as usize;
        if len < 2 || i + len > opts_end {
            break;
        }
        if kind == 2 && len == 4 {
            let old_mss = u16::from_be_bytes([packet[i + 2], packet[i + 3]]);
            if old_mss > max_mss {
                packet[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                let old_cksum = u16::from_be_bytes([packet[l4_off + 16], packet[l4_off + 17]]);
                let new_cksum = rfc1624_update_u16(old_cksum, old_mss, max_mss);
                packet[l4_off + 16..l4_off + 18].copy_from_slice(&new_cksum.to_be_bytes());
                return true;
            }
            return false;
        }
        i += len;
    }
    false
}

/// RFC 1624 增量校验和更新：`HC' = ~(~HC + ~m + m')`（按 16-bit 补码折叠）。
#[inline]
pub fn rfc1624_update_u16(old_cksum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = (!old_cksum) as u32 + (!old_val) as u32 + new_val as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp_syn(src: [u8; 4], dst: [u8; 4], mss: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 44]; // 20 IPv4 + 24 TCP (4B MSS opt)
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[6] = 0x40; // DF
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let ip_ck = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

        // TCP
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 6 << 4; // data offset = 24B
        pkt[33] = 0x02; // SYN
        pkt[40] = 2; // MSS kind
        pkt[41] = 4; // MSS len
        pkt[42..44].copy_from_slice(&mss.to_be_bytes());
        let tcp_ck = tcp_checksum_v4(&pkt[12..16], &pkt[16..20], &pkt[20..]);
        pkt[36..38].copy_from_slice(&tcp_ck.to_be_bytes());
        pkt
    }

    fn tcp_checksum_v4(src: &[u8], dst: &[u8], tcp: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let add = |s: &[u8], acc: &mut u32| {
            let mut i = 0;
            while i + 1 < s.len() {
                *acc += u32::from(u16::from_be_bytes([s[i], s[i + 1]]));
                i += 2;
            }
            if i < s.len() {
                *acc += u32::from(s[i]) << 8;
            }
        };
        add(src, &mut sum);
        add(dst, &mut sum);
        sum += 6u32;
        sum += tcp.len() as u32;
        add(tcp, &mut sum);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn tcp_checksum_v6(src: &[u8], dst: &[u8], tcp: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let add = |s: &[u8], acc: &mut u32| {
            let mut i = 0;
            while i + 1 < s.len() {
                *acc += u32::from(u16::from_be_bytes([s[i], s[i + 1]]));
                i += 2;
            }
            if i < s.len() {
                *acc += u32::from(s[i]) << 8;
            }
        };
        add(src, &mut sum);
        add(dst, &mut sum);
        add(&(tcp.len() as u32).to_be_bytes(), &mut sum);
        sum += 6u32;
        add(tcp, &mut sum);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn icmpv4_ptb_validates_df_and_checksum() {
        let mut orig = vec![0u8; 1380];
        orig[0] = 0x45;
        orig[2..4].copy_from_slice(&1380u16.to_be_bytes());
        orig[6] = 0x00; // DF = 0
        orig[9] = 17;
        orig[12..16].copy_from_slice(&[10, 77, 0, 1]);
        orig[16..20].copy_from_slice(&[10, 77, 0, 2]);
        assert!(build_icmp_ptb(&orig, 1240).is_none(), "DF=0 不应生成 PTB");

        orig[6] = 0x40; // DF = 1
        let ptb = build_icmp_ptb(&orig, 1240).expect("DF=1 必须生成 ICMPv4 PTB");
        assert_eq!(&ptb[12..16], &[10, 77, 0, 2]);
        assert_eq!(&ptb[16..20], &[10, 77, 0, 1]);
        assert_eq!(ptb[20], 3);
        assert_eq!(ptb[21], 4);
        assert_eq!(u16::from_be_bytes([ptb[26], ptb[27]]), 1240);
        // 校验 IPv4 头与 ICMP 校验和均为 0（合法）
        assert_eq!(internet_checksum(&ptb[..20]), 0);
        assert_eq!(internet_checksum(&ptb[20..]), 0);
    }

    #[test]
    fn icmpv6_ptb_respects_1280_cap_and_checksum() {
        let mut orig = vec![0u8; 1384];
        orig[0] = 0x60;
        orig[4..6].copy_from_slice(&1344u16.to_be_bytes());
        orig[6] = 17; // UDP
        orig[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        orig[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

        let ptb = build_icmp_ptb(&orig, 1200).expect("IPv6 超限必须生成 ICMPv6 PTB");
        assert_eq!(ptb.len(), IPV6_MIN_MTU);
        assert_eq!(ptb[40], 2);
        assert_eq!(ptb[41], 0);
        assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1200);
        assert_eq!(icmpv6_checksum(&ptb[8..24], &ptb[24..40], &ptb[40..]), 0);
    }

    #[test]
    fn clamp_tcp_mss_v4_and_v6_preserve_checksum() {
        let mut v4 = build_ipv4_tcp_syn([10, 77, 0, 1], [10, 77, 0, 2], 1460);
        assert!(is_tcp_syn_fast(&v4));
        assert!(clamp_tcp_mss(&mut v4, 1240));
        assert_eq!(u16::from_be_bytes([v4[42], v4[43]]), 1200);
        assert_eq!(tcp_checksum_v4(&v4[12..16], &v4[16..20], &v4[20..]), 0);
        // 再次钳制幂等
        assert!(!clamp_tcp_mss(&mut v4, 1240));

        let mut v6 = vec![0u8; 64];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&24u16.to_be_bytes());
        v6[6] = 6; // TCP
        v6[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6[52] = 6 << 4;
        v6[53] = 0x12; // SYN+ACK
        v6[60] = 2;
        v6[61] = 4;
        v6[62..64].copy_from_slice(&1440u16.to_be_bytes());
        let ck = tcp_checksum_v6(&v6[8..24], &v6[24..40], &v6[40..]);
        v6[56..58].copy_from_slice(&ck.to_be_bytes());

        assert!(is_tcp_syn_fast(&v6));
        assert!(clamp_tcp_mss(&mut v6, 1200));
        assert_eq!(u16::from_be_bytes([v6[62], v6[63]]), 1140);
        assert_eq!(tcp_checksum_v6(&v6[8..24], &v6[24..40], &v6[40..]), 0);
    }

    #[test]
    fn ptb_rate_limiter_enforces_burst_then_throttles() {
        let mut limiter = PtbRateLimiter::default();
        let peer = NodeId([9; 8]);
        let t0 = Instant::now();
        for _ in 0..4 {
            assert!(limiter.allow(peer, t0));
        }
        assert!(!limiter.allow(peer, t0), "超出突发额度应立即限速");
        assert!(
            limiter.allow(peer, t0 + Duration::from_millis(120)),
            "令牌补充后应恢复放行"
        );
    }

    #[test]
    fn feedback_handle_tracks_ptb_and_mss_counters() {
        let key = mobihop_transport::pmtu::derive_pmtu_probe_key(&[1; 32], &[2; 32]);
        let table = Arc::new(PmtuTable::new(Default::default(), key));
        let handle = PmtuFeedbackHandle::new(table.clone(), true);
        let peer = NodeId([0x44; 8]);

        let mut big = vec![0u8; 1380];
        big[0] = 0x45;
        big[2..4].copy_from_slice(&1380u16.to_be_bytes());
        big[6] = 0x40;
        big[9] = 17;
        big[12..16].copy_from_slice(&[10, 77, 0, 1]);
        big[16..20].copy_from_slice(&[10, 77, 0, 2]);
        assert!(handle.build_ptb_if_allowed(peer, &big, 1240).is_some());
        assert_eq!(table.ptb_injected(), 1);

        let syn = build_ipv4_tcp_syn([10, 77, 0, 1], [10, 77, 0, 2], 1460);
        let clamped = handle.clamp_mss_if_needed(&syn, 1240).expect("应钳制 MSS");
        assert_eq!(u16::from_be_bytes([clamped[42], clamped[43]]), 1200);
        assert_eq!(table.mss_clamped(), 1);

        // 非 SYN 包快速返回 None
        let mut non_syn = syn;
        non_syn[33] = 0x10;
        assert!(handle.clamp_mss_if_needed(&non_syn, 1240).is_none());
    }
}
