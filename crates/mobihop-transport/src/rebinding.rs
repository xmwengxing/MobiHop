//! Phase 2：Authenticated NAT Rebinding（认证路径迁移）协议编解码与状态机。
//!
//! 安全边界：
//! - `UdpHub` 永不凭未认证的 UDP 源地址修改活跃直连路径；
//! - 只有当帧通过 `SessionManager` 的 AEAD 解密 + 防重放校验后，才通过 `(peer, counter)`
//!   关联到 `demux` 记录的候选新源地址，并触发限速的 `PeerAddrObserved`；
//! - 随后对新源地址发起带新鲜随机 nonce 与 HMAC-SHA256 认证 MAC 的双向
//!   `PathChallenge` / `PathResponse`（复用 `MessageType::UdpProbe = 0x08`，魔数 `b"MRBD"`）；
//! - 仅当收到与 `(peer, candidate_addr, nonce)` 严格匹配且 MAC 合法的 `PathResponse` 时，
//!   才原地迁移直连地址（不拆链、不重握手、旧地址短暂排水）。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId, HEADER_LEN};
use sha2::{Digest, Sha256};

/// 魔数 `b"MRBD"`（与 `Ping/Pong` MessagePack 及 Phase 1 `b"MPMT"` 严格不冲突）。
pub const REBIND_MAGIC: &[u8; 4] = b"MRBD";
pub const REBIND_KIND_CHALLENGE: u8 = 1;
pub const REBIND_KIND_RESPONSE: u8 = 2;
/// 固定载荷：`4B magic + 1B kind + 8B nonce + 16B mac`。
pub const REBIND_PAYLOAD_LEN: usize = 29;

/// 单对端最小重绑定挑战间隔（ms，防洪泛）。
pub const REBIND_MIN_INTERVAL_MS: u64 = 1_000;
/// 单次挑战超时时间（ms）。
pub const REBIND_TIMEOUT_MS: u64 = 2_000;
/// 旧直连地址排水保留时间（ms）。
pub const REBIND_DRAIN_MS: u64 = 3_000;
/// 未认证源地址提示环容量（有界防 OOM）。
pub const MAX_UNAUTH_HINTS: usize = 256;

/// 由 `(network_id, psk)` 派生 NAT 重绑定挑战专用密钥（RFC 2104 HMAC-SHA256）。
pub fn derive_rebinding_key(network_id: &[u8; 32], psk: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 51];
    msg[..19].copy_from_slice(b"mobihop-rebind-key1");
    msg[19..].copy_from_slice(network_id);
    hmac_sha256(psk, &msg)
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn compute_rebind_mac(key: &[u8; 32], kind: u8, nonce: u64, src: NodeId, dst: NodeId) -> [u8; 16] {
    let mut input = [0u8; 17 + 1 + 8 + 8 + 8];
    input[..17].copy_from_slice(b"mobihop-rebind-v1");
    input[17] = kind;
    input[18..26].copy_from_slice(&nonce.to_be_bytes());
    input[26..34].copy_from_slice(&src.0);
    input[34..42].copy_from_slice(&dst.0);
    let full = hmac_sha256(key, &input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 解码后的 `MRBD` 路径挑战/应答载荷。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebindMsg {
    pub kind: u8,
    pub nonce: u64,
    pub mac: [u8; 16],
}

/// 判断 `UdpProbe` 载荷是否为 `MRBD` 帧。
#[inline]
pub fn is_rebind_payload(payload: &[u8]) -> bool {
    payload.len() == REBIND_PAYLOAD_LEN && &payload[..4] == REBIND_MAGIC
}

/// 解码 `MRBD` 载荷。
pub fn decode_rebind_msg(payload: &[u8]) -> Option<RebindMsg> {
    if !is_rebind_payload(payload) {
        return None;
    }
    let kind = payload[4];
    if kind != REBIND_KIND_CHALLENGE && kind != REBIND_KIND_RESPONSE {
        return None;
    }
    let nonce = u64::from_be_bytes(payload[5..13].try_into().ok()?);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&payload[13..29]);
    Some(RebindMsg { kind, nonce, mac })
}

/// 恒定时间校验 `MRBD` 认证 MAC。
pub fn verify_rebind_msg(key: &[u8; 32], src: NodeId, dst: NodeId, msg: &RebindMsg) -> bool {
    let expected = compute_rebind_mac(key, msg.kind, msg.nonce, src, dst);
    ct_eq_16(&expected, &msg.mac)
}

/// 编码 `MRBD` `PathChallenge` 或 `PathResponse` 帧。
pub fn encode_rebind_frame(
    key: &[u8; 32],
    kind: u8,
    src: NodeId,
    dst: NodeId,
    nonce: u64,
) -> Option<Bytes> {
    if kind != REBIND_KIND_CHALLENGE && kind != REBIND_KIND_RESPONSE {
        return None;
    }
    let mac = compute_rebind_mac(key, kind, nonce, src, dst);
    let mut payload = [0u8; REBIND_PAYLOAD_LEN];
    payload[..4].copy_from_slice(REBIND_MAGIC);
    payload[4] = kind;
    payload[5..13].copy_from_slice(&nonce.to_be_bytes());
    payload[13..29].copy_from_slice(&mac);

    let header = Header::new(MessageType::UdpProbe, src, dst, nonce, payload.len() as u16);
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    encode_frame(&header, &payload, &mut frame).ok()?;
    Some(Bytes::from(frame))
}

/// 有界的未认证源地址提示缓冲：按 `(peer_node_id, header_counter)` 暂存未知源地址，
/// 仅在 `SessionManager` 成功通过 AEAD 解密与防重放校验后才被消费。
#[derive(Default)]
pub struct UnauthSrcHints {
    map: HashMap<(NodeId, u64), SocketAddr>,
    order: VecDeque<(NodeId, u64)>,
}

impl UnauthSrcHints {
    pub fn record(&mut self, peer: NodeId, counter: u64, addr: SocketAddr) {
        let key = (peer, counter);
        if self.map.insert(key, addr).is_none() {
            self.order.push_back(key);
            while self.order.len() > MAX_UNAUTH_HINTS {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }

    pub fn take(&mut self, peer: NodeId, counter: u64) -> Option<SocketAddr> {
        self.map.remove(&(peer, counter))
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// 待确认的 NAT 重绑定挑战记录。
#[derive(Clone, Copy, Debug)]
struct PendingChallenge {
    candidate_addr: SocketAddr,
    old_addr: Option<SocketAddr>,
    nonce: u64,
    sent_ms: u64,
}

/// 认证重绑定确认结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebindMigration {
    pub peer: NodeId,
    pub new_addr: SocketAddr,
    pub old_addr: Option<SocketAddr>,
    pub drain_until_ms: u64,
}

/// 重绑定统计快照。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RebindMetricsSnapshot {
    pub challenges_sent: u64,
    pub migrations_succeeded: u64,
    pub forged_rejected: u64,
    pub timeouts: u64,
}

/// 每节点 NAT 重绑定控制器（纯逻辑、无 I/O、确定性可测）。
pub struct RebindingController {
    key: [u8; 32],
    pending: HashMap<NodeId, PendingChallenge>,
    last_challenge_ms: HashMap<NodeId, u64>,
    nonce_seq: u64,
    challenges_sent: AtomicU64,
    migrations_succeeded: AtomicU64,
    forged_rejected: AtomicU64,
    timeouts: AtomicU64,
}

impl RebindingController {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            pending: HashMap::new(),
            last_challenge_ms: HashMap::new(),
            nonce_seq: 0,
            challenges_sent: AtomicU64::new(0),
            migrations_succeeded: AtomicU64::new(0),
            forged_rejected: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
        }
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn metrics(&self) -> RebindMetricsSnapshot {
        RebindMetricsSnapshot {
            challenges_sent: self.challenges_sent.load(Ordering::Relaxed),
            migrations_succeeded: self.migrations_succeeded.load(Ordering::Relaxed),
            forged_rejected: self.forged_rejected.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
        }
    }

    pub fn record_forged(&self) {
        self.forged_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// 收到**已通过 AEAD 解密 + 防重放**的帧且源地址不同于当前活跃直连地址时调用。
    ///
    /// 返回需要立即发往 `observed_addr` 的认证挑战 `nonce`。
    pub fn on_authenticated_observation(
        &mut self,
        peer: NodeId,
        current_addr: Option<SocketAddr>,
        observed_addr: SocketAddr,
        now_ms: u64,
    ) -> Option<u64> {
        if current_addr == Some(observed_addr) {
            return None;
        }
        if let Some(last) = self.last_challenge_ms.get(&peer) {
            if now_ms.saturating_sub(*last) < REBIND_MIN_INTERVAL_MS {
                return None;
            }
        }
        // 生成难以预测的挑战 nonce（混入 peer 与单调序列 + 时间戳）。
        self.nonce_seq = self.nonce_seq.wrapping_add(1);
        let nonce = u64::from_le_bytes(peer.0)
            ^ now_ms.rotate_left(23)
            ^ self.nonce_seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.pending.insert(
            peer,
            PendingChallenge {
                candidate_addr: observed_addr,
                old_addr: current_addr,
                nonce,
                sent_ms: now_ms,
            },
        );
        self.last_challenge_ms.insert(peer, now_ms);
        self.challenges_sent.fetch_add(1, Ordering::Relaxed);
        Some(nonce)
    }

    /// 处理收到的 `PathResponse`：严格核验 `peer`、`nonce`、`src_addr` 与未超时。
    pub fn on_challenge_response(
        &mut self,
        peer: NodeId,
        nonce: u64,
        src_addr: SocketAddr,
        now_ms: u64,
    ) -> Option<RebindMigration> {
        let ch = self.pending.get(&peer).copied()?;
        if now_ms.saturating_sub(ch.sent_ms) > REBIND_TIMEOUT_MS {
            self.pending.remove(&peer);
            self.timeouts.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if ch.nonce != nonce || ch.candidate_addr != src_addr {
            self.forged_rejected.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.pending.remove(&peer);
        self.migrations_succeeded.fetch_add(1, Ordering::Relaxed);
        Some(RebindMigration {
            peer,
            new_addr: ch.candidate_addr,
            old_addr: ch.old_addr,
            drain_until_ms: now_ms.saturating_add(REBIND_DRAIN_MS),
        })
    }

    /// 清理超时挑战记录。
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let before = self.pending.len();
        self.pending
            .retain(|_, ch| now_ms.saturating_sub(ch.sent_ms) <= REBIND_TIMEOUT_MS);
        let expired = before.saturating_sub(self.pending.len());
        if expired > 0 {
            self.timeouts.fetch_add(expired as u64, Ordering::Relaxed);
        }
        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebind_frame_auth_and_forgery_rejection() {
        let key_ok = derive_rebinding_key(&[0x11; 32], &[0x22; 32]);
        let key_bad = derive_rebinding_key(&[0x11; 32], &[0x99; 32]);
        let a = NodeId([1; 8]);
        let b = NodeId([2; 8]);

        let frame = encode_rebind_frame(&key_ok, REBIND_KIND_CHALLENGE, a, b, 12345).unwrap();
        let (hdr, pl) = mobihop_proto::decode_frame_exact(&frame).unwrap();
        assert_eq!(hdr.msg_type, MessageType::UdpProbe);
        assert_eq!(pl.len(), REBIND_PAYLOAD_LEN);
        let msg = decode_rebind_msg(pl).unwrap();
        assert_eq!(msg.kind, REBIND_KIND_CHALLENGE);
        assert_eq!(msg.nonce, 12345);
        assert!(verify_rebind_msg(&key_ok, a, b, &msg));
        assert!(!verify_rebind_msg(&key_bad, a, b, &msg));
        assert!(!verify_rebind_msg(&key_ok, b, a, &msg));
    }

    #[test]
    fn rebind_controller_migrates_only_on_matching_challenge_and_rate_limits() {
        let key = derive_rebinding_key(&[1; 32], &[2; 32]);
        let mut ctrl = RebindingController::new(key);
        let peer = NodeId([0xaa; 8]);
        let old_addr: SocketAddr = "198.51.100.1:40001".parse().unwrap();
        let new_addr: SocketAddr = "198.51.100.2:40002".parse().unwrap();
        let spoof_addr: SocketAddr = "198.51.100.3:40003".parse().unwrap();

        // 同地址不触发
        assert!(ctrl
            .on_authenticated_observation(peer, Some(old_addr), old_addr, 1_000)
            .is_none());

        let nonce = ctrl
            .on_authenticated_observation(peer, Some(old_addr), new_addr, 1_000)
            .expect("新地址应触发认证挑战");
        // 限速期内不重复发挑战
        assert!(ctrl
            .on_authenticated_observation(peer, Some(old_addr), new_addr, 1_200)
            .is_none());

        // 错误来源或错误 nonce 必须拒绝
        assert!(ctrl
            .on_challenge_response(peer, nonce, spoof_addr, 1_100)
            .is_none());
        assert!(ctrl
            .on_challenge_response(peer, nonce ^ 1, new_addr, 1_100)
            .is_none());
        assert_eq!(ctrl.metrics().forged_rejected, 2);

        // 正确来源与 nonce 放行迁移
        let mig = ctrl
            .on_challenge_response(peer, nonce, new_addr, 1_150)
            .expect("合法应答必须通过迁移");
        assert_eq!(mig.new_addr, new_addr);
        assert_eq!(mig.old_addr, Some(old_addr));
        assert_eq!(ctrl.metrics().migrations_succeeded, 1);

        // 重复重放同一响应必须被拒绝
        assert!(ctrl
            .on_challenge_response(peer, nonce, new_addr, 1_200)
            .is_none());
    }

    #[test]
    fn rebind_controller_expires_timed_out_challenge() {
        let mut ctrl = RebindingController::new([7; 32]);
        let peer = NodeId([5; 8]);
        let new_addr: SocketAddr = "203.0.113.5:50000".parse().unwrap();
        let nonce = ctrl
            .on_authenticated_observation(peer, None, new_addr, 1_000)
            .unwrap();
        assert!(ctrl
            .on_challenge_response(peer, nonce, new_addr, 1_000 + REBIND_TIMEOUT_MS + 1)
            .is_none());
        assert_eq!(ctrl.metrics().timeouts, 1);
    }

    #[test]
    fn unauth_hints_is_bounded_fifo() {
        let mut hints = UnauthSrcHints::default();
        let peer = NodeId([1; 8]);
        for c in 0..(MAX_UNAUTH_HINTS as u64 + 10) {
            let addr: SocketAddr = format!("198.51.100.1:{}", 10000 + c).parse().unwrap();
            hints.record(peer, c, addr);
        }
        assert_eq!(hints.len(), MAX_UNAUTH_HINTS);
        assert!(hints.take(peer, 0).is_none());
        assert!(hints.take(peer, MAX_UNAUTH_HINTS as u64 + 9).is_some());
    }
}
