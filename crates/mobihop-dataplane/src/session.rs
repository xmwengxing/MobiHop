//! E2E 会话管理 actor（PROTOCOL_DESIGN §3.5）。
//!
//! 单任务拥有全部会话状态（无锁竞争），经事件通道驱动：
//! - `Outbound`：TUN 出站包 → 查/建会话 → AEAD 加密 → Data 帧经 Router 发送；无会话则发起握手并排队。
//! - `Inbound`：Router 本地交付帧 → Data 解密（防重放 + 排水期旧会话）写 TUN；Handshake 推进状态机。
//! - `Tick`：握手超时重试/放弃、排水期清理。
//!
//! 安全纪律：
//! - 响应方校验 Noise 认证的远端静态密钥 == 描述符 `tunnel_pubkey`（防身份冒充）。
//! - 双向同时发起以 NodeId 较小者为发起方破对称（败方让位并保留排队包）。
//! - rekey 新会话替换旧会话，旧会话保留 [`REKEY_DRAIN`] 仅用于解密排水。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use mobihop_crypto::identity::{TunnelKey, TunnelPublicKey};
use mobihop_crypto::pq::PqDecapsulationKey;
use mobihop_crypto::session::{
    initiator_key_material_hybrid, initiator_key_material_with_confirm,
    responder_from_key_material_hybrid, responder_from_key_material_with_confirm,
    HandshakeInitiator, HandshakeResponder, NoiseTransport, Session, REKEY_DRAIN,
};
use mobihop_crypto::CryptoError;
use mobihop_proto::{
    classify_ip_qos, decode_frame_exact, decode_msg, encode_frame, encode_msg, AgentRpcFrame,
    Flags, HandshakeMsg, Header, MessageType, NodeId, SignedAcl, HEADER_LEN, MAX_FRAME,
    QOS_CLASS_INTERACTIVE,
};
use mobihop_routing::Router;
use tokio::sync::{mpsc, oneshot};

use crate::acl::{AclCeiling, AclDecision, AclEngine, AclError};
use crate::sink::{FrameSink, SinkKind};

/// 维护 tick 周期。
const TICK: Duration = Duration::from_millis(500);
/// 发起方握手重试间隔。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// 发起方最大尝试次数（含首次）。
const HANDSHAKE_MAX_ATTEMPTS: u32 = 4;
/// 响应方等待 KeyMaterial 超时。
const RESPONDER_TIMEOUT: Duration = Duration::from_secs(15);
/// P2.9：发起方握手的**绝对上限** —— 超过即放弃（防止路由长期缺失时 pending 无界停留）。
///
/// 取 60s：路由抖动实测周期 16–36s，留足恢复窗口，同时不让半开握手拖太久。
const HANDSHAKE_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
/// 每对端排队包上限（满则丢最旧）。
const QUEUE_CAP: usize = 64;
/// H0-3：会话事件队列容量（TUN→Session / Router 本地投递共用）。
///
/// 出站满时**阻塞**（TUN 读循环本就该被背压），入站满时丢弃并计数：
/// 入站背压已经在 Router 侧有界通道上做过一次，这里不再阻塞解密循环。
pub const EVENT_QUEUE_CAP: usize = 1024;
/// AEAD 标签长度（ChaCha20-Poly1305）。
const TAG_LEN: usize = 16;
/// 单包明文上限（密文 = 明文 + 标签 ≤ MAX_FRAME）。
pub const MAX_PLAINTEXT: usize = MAX_FRAME - TAG_LEN;

/// 会话观测信息（CLI status/peers）。
#[derive(Clone, Debug)]
pub struct PeerSessionInfo {
    pub node_id: NodeId,
    pub epoch_id: u32,
    pub send_counter: u64,
}

/// 数据面流量计数快照（M5 状态面板，原子读、无锁）。
///
/// **握手观测字段（P2.6b 排障所需）**：出站链路「有路由但会话没建」时，`tx` 计数不会增长，
/// 仅凭流量无法区分「没发包」与「握手未完成」。这里补齐：
/// - `pending_handshakes`：当前处于握手中的对端数；
/// - `handshake_timeouts`：累计放弃的握手（发起方 4 次重试后 / 响应方超时）；
/// - `handshake_ok`：累计建成的会话数；
/// - `handshake_init_received`：入站 `HandshakeMsg::Init` 次数（区分「握手帧没到」与「到了」）；
/// - `handshake_parse_failed`：Handshake 类型帧载荷解析失败次数（区分「到了但解不开」）；
/// - `handshake_responder_started`：成功创建 `Pending::Responder` 次数（响应方真正开跑）；
/// - `handshake_rejected`：身份/描述符/Noise 校验失败而拒绝的次数（不打印载荷/密钥）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    /// 当前 pending（握手中）的对端数。
    pub pending_handshakes: u64,
    /// 累计握手超时/放弃次数。
    pub handshake_timeouts: u64,
    /// 累计握手成功次数。
    pub handshake_ok: u64,
    /// P2.9：握手帧因无路由未发出的次数（区分「路由抖动」与「对端没回」）。
    pub handshake_send_no_route: u64,
    /// H0-3：事件队列满导致的阻塞次数（出站被背压，**未丢包**）。
    pub queue_blocked: u64,
    /// H0-3：事件队列满/已关闭而丢弃的帧数（入站 / Agent 出站）。
    pub queue_dropped: u64,
    /// H0-4：发送计数器到顶（`CryptoError::KeyExhausted`）而**强制 rekey** 的次数。
    ///
    /// 非 0 只说明旧会话包数用尽（≈ 2³² 包），不是异常；该帧会被重发（见下两行）。
    pub rekey_exhausted: u64,
    /// H0-4：因描述符未收敛 / 无法起握手而**正在保帧队列里等待**的帧数（每 tick 刷新）。
    pub rekey_deferred: u64,
    /// H0-4：保帧队列溢出而丢弃的帧数（每对端上限 `QUEUE_CAP`，这是本路径唯一的丢失）。
    pub rekey_deferred_dropped: u64,
    /// 入站 `HandshakeMsg::Init` 次数。
    pub handshake_init_received: u64,
    /// Handshake 类型帧载荷解析失败次数。
    pub handshake_parse_failed: u64,
    /// 成功创建 `Pending::Responder` 的次数。
    pub handshake_responder_started: u64,
    /// 握手被拒（描述符缺失/身份不符/Noise 失败等）次数。
    pub handshake_rejected: u64,
    /// Noise 认证失败（Decrypt/握手消息解不开）次数 —— 在真实场景里几乎等价于
    /// **PSK 或网络名不一致**（两边派生出的密钥不同），用于把「连不上」
    /// 区分为「对端根本没响应」与「有响应但凭据不一致」。
    pub handshake_noise_failed: u64,
    /// H2：入站 AEAD 解密尝试次数。健康时 ≈ `rx_packets`（slot 命中即一次成功）。
    pub decrypt_attempts: u64,
    /// H2-2：收到并验过的 `Reply2` 密钥确认数（与 `handshake_ok` 同步才健康）。
    pub handshake_key_confirmed: u64,
    /// H2-2：`Reply2` 密钥确认不匹配次数（> 0 ⇒ 两端密钥派生不一致/握手被换）。
    pub handshake_key_mismatch: u64,
    /// D7：成功安装的混合握手（X25519 + ML-KEM-768）会话数。
    pub handshake_pq_ok: u64,
    /// D7：发起方宣告了 PQ 但响应方不支持、回退到纯 X25519 的次数。
    pub handshake_pq_fallback: u64,
    /// D7：PQ 协商/解封装/密钥确认失败而拒绝的次数（fail-closed）。
    pub handshake_pq_failed: u64,
    /// D-P1-09：收到对端加密帧（`0x04` 数据 / `0x07` Agent）但**本端没有该对端
    /// 的会话槽**的次数。
    ///
    /// 旧实现这里是**静默丢弃**（`sessions.get_mut(&header.src)` 为 `None` 直接
    /// `return`），没有任何日志与计数 ⇒ 真机排障时完全看不出「远端节点重启后
    /// 会话已失效」。> 0 基本等价于「对端重启过，本端还拿着旧会话」。
    pub session_missing: u64,
    /// D-P1-09：入站加密帧**解密失败**的次数。
    ///
    /// 旧实现同样静默（`decrypt_with_slots` 返回 `None` 直接丢弃）。> 0 表示
    /// 两端会话密钥已经不一致（对端重启换了密钥材料），需要重建会话。
    pub decrypt_failures: u64,
    /// D-P1-09：因会话失效而**主动丢弃本地旧会话并重新握手**的次数。
    ///
    /// 这是自愈动作的计数：丢弃后双方重新协商会话密钥，使恢复**不依赖重启
    /// 发起侧节点**。
    pub session_reset: u64,
}

/// 单对端数据面字节计数器（T1：用于按设备拆分上行/下行速率，热路径读锁原子加）。
#[derive(Default)]
struct PeerTrafficCounter {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

impl PeerTrafficCounter {
    #[inline]
    fn add_tx(&self, len: usize) {
        self.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    #[inline]
    fn add_rx(&self, len: usize) {
        self.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }
}

/// 数据面流量计数器（在会话 actor 内累加，供 RPC 状态面板读取）。
#[derive(Default)]
pub struct TrafficCounters {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    /// T1：按对端 NodeId 分桶的累计 `(tx_bytes, rx_bytes)`。
    per_peer: std::sync::RwLock<HashMap<NodeId, Arc<PeerTrafficCounter>>>,
    /// 当前处于「握手中」的对端数（pending 表长度快照，由 actor 在 tick 时写入）。
    pending_handshakes: AtomicU64,
    /// 累计放弃的握手次数（发起方重试 4 次仍失败 / 响应方超时）。
    handshake_timeouts: AtomicU64,
    /// 累计握手成功次数（会话建立）。
    handshake_ok: AtomicU64,
    /// 入站 Init 次数。
    handshake_init_received: AtomicU64,
    /// 入站 Handshake 帧解析失败次数。
    handshake_parse_failed: AtomicU64,
    /// 响应方开始（Pending::Responder 创建成功）次数。
    handshake_responder_started: AtomicU64,
    /// 握手被拒次数。
    handshake_rejected: AtomicU64,
    handshake_noise_failed: AtomicU64,
    /// P2.9：握手帧无路由（未发出）。
    handshake_send_no_route: AtomicU64,
    /// H0-3：事件队列满导致阻塞发送的次数。
    queue_blocked: AtomicU64,
    /// H0-3：事件队列满/已关闭而丢弃的帧数（入站 / Agent 出站）。
    queue_dropped: AtomicU64,
    /// H0-4：密钥耗尽强制 rekey 的次数。
    rekey_exhausted: AtomicU64,
    /// H0-4：保帧队列当前帧数（每 tick 重写）。
    rekey_deferred: AtomicU64,
    /// H0-4：保帧队列溢出丢弃数。
    rekey_deferred_dropped: AtomicU64,
    /// H2：入站 AEAD 解密尝试次数（含槽位 O(1) 命中与回退扫描）。
    /// 健康时 ≈ `rx_packets`（每帧只试一次）。
    decrypt_attempts: AtomicU64,
    /// H2-2：`Reply2` 校验通过次数。
    handshake_key_confirmed: AtomicU64,
    /// H2-2：`Reply2` 校验失败次数。
    handshake_key_mismatch: AtomicU64,
    /// D7：混合握手成功安装次数。
    handshake_pq_ok: AtomicU64,
    /// D7：对端不支持 PQ 而回退旧握手的次数。
    handshake_pq_fallback: AtomicU64,
    /// D7：PQ 协商/解封装/确认失败次数。
    handshake_pq_failed: AtomicU64,
    /// D-P1-09：收到加密帧但本端无对端会话槽。
    session_missing: AtomicU64,
    /// D-P1-09：加密帧解密失败。
    decrypt_failures: AtomicU64,
    /// D-P1-09：主动丢弃对端会话以触发重新握手。
    session_reset: AtomicU64,
}

impl TrafficCounters {
    fn peer_counter(&self, peer: NodeId) -> Arc<PeerTrafficCounter> {
        if let Some(c) = self
            .per_peer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
        {
            return Arc::clone(c);
        }
        let mut map = self.per_peer.write().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(peer)
                .or_insert_with(|| Arc::new(PeerTrafficCounter::default())),
        )
    }

    /// 已持有对端计数桶时的记账入口（会话 actor 本地缓存桶，避免每包对共享表取锁）。
    #[inline]
    fn record_tx_with(&self, counter: &PeerTrafficCounter, len: usize) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        counter.add_tx(len);
    }

    #[inline]
    fn record_rx_with(&self, counter: &PeerTrafficCounter, len: usize) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        counter.add_rx(len);
    }

    /// T1：读取当前所有已知对端的累计 `(tx_bytes, rx_bytes)` 快照。
    pub fn per_peer_traffic(&self) -> HashMap<NodeId, (u64, u64)> {
        let map = self.per_peer.read().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .map(|(&peer, counter)| {
                (
                    peer,
                    (
                        counter.tx_bytes.load(Ordering::Relaxed),
                        counter.rx_bytes.load(Ordering::Relaxed),
                    ),
                )
            })
            .collect()
    }

    /// 握手观测（P2.6b 排障所需：区分「有路由但会话没建」的四种情形）。
    fn record_pending(&self, count: usize) {
        self.pending_handshakes
            .store(count as u64, Ordering::Relaxed);
    }

    fn record_handshake_timeout(&self) {
        self.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    fn record_handshake_ok(&self) {
        self.handshake_ok.fetch_add(1, Ordering::Relaxed);
    }

    /// P2.9：握手帧无路由（未发出）。
    fn record_handshake_send_no_route(&self) {
        self.handshake_send_no_route.fetch_add(1, Ordering::Relaxed);
    }

    fn record_handshake_init_received(&self) {
        self.handshake_init_received.fetch_add(1, Ordering::Relaxed);
    }

    fn record_handshake_parse_failed(&self) {
        self.handshake_parse_failed.fetch_add(1, Ordering::Relaxed);
    }

    fn record_handshake_responder_started(&self) {
        self.handshake_responder_started
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_handshake_rejected(&self) {
        self.handshake_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// H0-4：发送计数器到顶，强制 rekey（该包会排队到新会话重发，不丢）。
    fn record_rekey_exhausted(&self) {
        self.rekey_exhausted.fetch_add(1, Ordering::Relaxed);
    }

    /// H0-4：当前保帧队列深度（绝对值，不是累加）。
    fn record_rekey_deferred(&self, count: usize) {
        self.rekey_deferred.store(count as u64, Ordering::Relaxed);
    }

    /// H0-4：保帧队列溢出丢弃一帧（本路径唯一的丢失，必须计数）。
    fn record_rekey_deferred_drop(&self) {
        self.rekey_deferred_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录 Noise 层失败（PSK / 网络名不一致的主要信号）。
    fn record_handshake_noise_failed(&self) {
        self.handshake_rejected.fetch_add(1, Ordering::Relaxed);
        self.handshake_noise_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// H2-2：`Reply2` 密钥确认校验结果。
    fn record_key_confirmation(&self, confirmed: bool) {
        if confirmed {
            self.handshake_key_confirmed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.handshake_key_mismatch.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// D-P1-09：收到加密帧但本端没有该对端的会话槽（对端很可能重启过）。
    fn record_session_missing(&self) {
        self.session_missing.fetch_add(1, Ordering::Relaxed);
    }

    /// D-P1-09：加密帧解密失败（两端会话密钥不一致）。
    fn record_decrypt_failure(&self) {
        self.decrypt_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// D-P1-09：主动丢弃对端会话以触发重新握手（自愈）。
    fn record_session_reset(&self) {
        self.session_reset.fetch_add(1, Ordering::Relaxed);
    }

    /// D7：混合握手成功安装。
    fn record_handshake_pq_ok(&self) {
        self.handshake_pq_ok.fetch_add(1, Ordering::Relaxed);
    }

    /// D7：对端不支持 PQ，显式回退到纯 X25519。
    fn record_handshake_pq_fallback(&self) {
        self.handshake_pq_fallback.fetch_add(1, Ordering::Relaxed);
    }

    /// D7：PQ 参数/密文/确认失败（拒绝而不是降级）。
    fn record_handshake_pq_failed(&self) {
        self.handshake_pq_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            pending_handshakes: self.pending_handshakes.load(Ordering::Relaxed),
            handshake_timeouts: self.handshake_timeouts.load(Ordering::Relaxed),
            handshake_ok: self.handshake_ok.load(Ordering::Relaxed),
            handshake_send_no_route: self.handshake_send_no_route.load(Ordering::Relaxed),
            queue_blocked: self.queue_blocked.load(Ordering::Relaxed),
            queue_dropped: self.queue_dropped.load(Ordering::Relaxed),
            rekey_exhausted: self.rekey_exhausted.load(Ordering::Relaxed),
            rekey_deferred: self.rekey_deferred.load(Ordering::Relaxed),
            rekey_deferred_dropped: self.rekey_deferred_dropped.load(Ordering::Relaxed),
            handshake_init_received: self.handshake_init_received.load(Ordering::Relaxed),
            handshake_parse_failed: self.handshake_parse_failed.load(Ordering::Relaxed),
            handshake_responder_started: self.handshake_responder_started.load(Ordering::Relaxed),
            handshake_rejected: self.handshake_rejected.load(Ordering::Relaxed),
            handshake_noise_failed: self.handshake_noise_failed.load(Ordering::Relaxed),
            decrypt_attempts: self.decrypt_attempts.load(Ordering::Relaxed),
            handshake_key_confirmed: self.handshake_key_confirmed.load(Ordering::Relaxed),
            handshake_key_mismatch: self.handshake_key_mismatch.load(Ordering::Relaxed),
            handshake_pq_ok: self.handshake_pq_ok.load(Ordering::Relaxed),
            handshake_pq_fallback: self.handshake_pq_fallback.load(Ordering::Relaxed),
            handshake_pq_failed: self.handshake_pq_failed.load(Ordering::Relaxed),
            session_missing: self.session_missing.load(Ordering::Relaxed),
            decrypt_failures: self.decrypt_failures.load(Ordering::Relaxed),
            session_reset: self.session_reset.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod keys_tests {
    use super::*;

    #[test]
    fn rotate_swaps_values_and_advances_generation() {
        let keys = SessionKeys::new([1u8; 32], [2u8; 32]);
        assert_eq!(keys.network_id(), [1u8; 32]);
        assert_eq!(keys.psk(), [2u8; 32]);
        assert_eq!(keys.generation(), 0);

        let generation = keys.rotate([3u8; 32], [4u8; 32]);
        assert_eq!(generation, 1);
        assert_eq!(keys.generation(), generation);
        assert_eq!(keys.network_id(), [3u8; 32]);
        assert_eq!(keys.psk(), [4u8; 32]);

        // 代次单调递增：actor 据此判断是否需要丢弃旧会话。
        assert_eq!(keys.rotate([5u8; 32], [6u8; 32]), 2);
    }
}

enum Event {
    Outbound {
        dst: NodeId,
        packet: Bytes,
    },
    /// PLAT-3：一批出站 IP 包（同一目的节点优先合并加密/发送）。
    OutboundBatch {
        items: Vec<(NodeId, Bytes)>,
    },
    Inbound {
        frame: Bytes,
    },
    /// PLAT-3：一批 Router 本地交付帧。
    InboundBatch {
        frames: Vec<Bytes>,
    },
    /// Harmony H1：出站智能体 RPC 帧（目标节点 + 已编码的 JSON 载荷）。
    AgentOutbound {
        dst: NodeId,
        payload: Bytes,
    },
    Tick,
    Query {
        reply: oneshot::Sender<Vec<PeerSessionInfo>>,
    },
    /// N3：只丢弃与某对端的端到端会话（含半开握手与排队载荷），
    /// 不影响其它对端，也不改动网络密钥。用于「临时协助结束后只断这一台」。
    DropSession {
        peer: NodeId,
    },
}

/// 排队中的出站载荷（**记住帧类型**）。
///
/// 握手未完成时，出站载荷需排队等待。`0x04 Data`（IP 包）与
/// `0x07 AgentRpcStream`（智能体 RPC）的**帧类型不同**，必须在队列里保留，
/// 否则握手完成后会被统一按 `0x04` 发出 —— 对端会把智能体 RPC 载荷当成
/// IP 包写进 TUN（协议损坏）。
#[derive(Clone, Debug)]
enum QueuedPayload {
    /// `0x04 Data`：原始 IP 包。
    Data(Bytes),
    /// `0x07 AgentRpcStream`：已编码的智能体 RPC JSON 载荷。
    Agent(Bytes),
}

/// H0-4：出站加密封装的失败分类。
///
/// 只有 [`SealError::KeyExhausted`] 需要 rekey；其余两种都是「这一帧发不了」
/// （不应该把密钥耗尽也当成普通丢包处理）。
#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    /// 载荷 + 标签超过 `MAX_FRAME`，本帧丢弃。
    TooLarge,
    /// AAD / 帧编码失败，本帧丢弃（会话不变）。
    Failed,
    /// 发送密钥到顶（`CryptoError::KeyExhausted`）：必须 rekey 后重发。
    KeyExhausted,
}

impl From<CryptoError> for SealError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::KeyExhausted => SealError::KeyExhausted,
            _ => SealError::Failed,
        }
    }
}

/// Harmony H1：一条入站智能体 RPC 帧（**已解密**的明文载荷）。
///
/// 由会话层在解密成功后产出 —— 中继只见密文，永远拿不到这个结构。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundAgentRpc {
    /// 来源节点（发起 RPC 调用的对端）。
    pub peer: NodeId,
    /// 本地节点标识（便于调用方回包时定位）。
    pub self_id: NodeId,
    /// 解密后的 JSON 载荷（`AgentRpcFrame` 的 JSON 形状）。
    pub payload: Bytes,
}

/// 判断载荷是否为「响应类」帧（`Response` / `StreamChunk` / `Error`）。
///
/// `AgentRpcFrame` 是**枚举**（`{"Request": {...}}` / `{"Response": {...}}` …），
/// 故按**变体名**判定即可 —— **不靠 JSON 内容猜**（协议层刻意如此设计）。
///
/// 本函数在 dataplane 内**自行实现**（不依赖 agent crate）⇒ 避免依赖环。
pub fn agent_frame_is_response(payload: &[u8]) -> bool {
    // 变体名在 JSON 对象的**第一个键**（`serde` 对外部标记枚举的默认形状）。
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let Some(obj) = v.as_object() else {
        return false;
    };
    let key = obj.keys().next().map(String::as_str);
    // 0x07 请求分片伪装成 StreamChunk，但属于请求方向，必须投递到入站请求通道。
    if key == Some("StreamChunk") {
        if let Some(data) = v
            .get("StreamChunk")
            .and_then(|c| c.get("data"))
            .and_then(|d| d.as_object())
        {
            if data.contains_key("mhReqFrag") {
                return false;
            }
        }
    }
    matches!(key, Some("Response") | Some("StreamChunk") | Some("Error"))
}

/// Phase G2：入站准入钩子（解密、ACL 之后，**写 TUN 之前**）。
///
/// 出口节点用它实现「按设备授权 + 配额 + fail-closed」：目的不在虚拟段的入站包必须
/// 先过这道门才能写回 TUN（出口节点上的 TUN 就是它的出网口）。
/// 返回 `false` 表示丢弃；实现方负责计数与审计。
pub trait InboundGate: Send + Sync {
    fn admit(&self, peer: NodeId, packet: &[u8]) -> bool;
}

/// 运行时可轮换的网络密钥（网络名 → `network_id` / PSK 派生物）。
///
/// 控制 API 保存配置后直接调用 [`SessionManager::apply_network_keys`]，无需重启进程：
/// actor 在下一 tick 发现代次变化，丢弃旧会话并用新密钥重新握手。
pub struct SessionKeys {
    network_id: RwLock<[u8; 32]>,
    psk: RwLock<[u8; 32]>,
    generation: AtomicU64,
}

impl SessionKeys {
    fn new(network_id: [u8; 32], psk: [u8; 32]) -> Self {
        Self {
            network_id: RwLock::new(network_id),
            psk: RwLock::new(psk),
            generation: AtomicU64::new(0),
        }
    }

    fn network_id(&self) -> [u8; 32] {
        *self.network_id.read().unwrap_or_else(|e| e.into_inner())
    }

    fn psk(&self) -> [u8; 32] {
        *self.psk.read().unwrap_or_else(|e| e.into_inner())
    }

    fn rotate(&self, network_id: [u8; 32], psk: [u8; 32]) -> u64 {
        *self.network_id.write().unwrap_or_else(|e| e.into_inner()) = network_id;
        *self.psk.write().unwrap_or_else(|e| e.into_inner()) = psk;
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
}

/// Phase 2：已通过 AEAD 解密 + 防重放校验的入站帧回调（携带 `(peer, header_counter)`）。
pub type AuthRxObserver = Arc<dyn Fn(NodeId, u64) + Send + Sync>;

/// Phase 4：每对端并发 AEAD 快速通道条目（单一真源：`Actor` 与 `SessionManager` 共享同一 `Arc`）。
///
/// 不同对端持有独立 `StdMutex<PeerSession>`，可在多核上真正并行执行 AEAD 加解密，
/// 无需全部排队在单个 Actor 任务中；nonce 单调性、重放窗口与 rekey 槽位仍严格受该锁保护。
struct FastPeerEntry {
    session: StdMutex<PeerSession>,
    version: AtomicU8,
}

/// 会话管理句柄（克隆共享同一 actor）。
#[derive(Clone)]
pub struct SessionManager {
    self_id: NodeId,
    tx: mpsc::Sender<Event>,
    tun_tx: mpsc::Sender<Bytes>,
    router: Router,
    counters: Arc<TrafficCounters>,
    /// Phase 4：已建立会话的并发分片表（`dst/src -> Arc<FastPeerEntry>`）。
    fast_sessions: Arc<RwLock<HashMap<NodeId, Arc<FastPeerEntry>>>>,
    /// M7：已安装并验签的 ACL 执行引擎（None = 未配置，直通以兼容 M0–M6）。
    acl: Arc<RwLock<Option<AclEngine>>>,
    /// 绑定 ACL 的 `network_id`（防跨网策略重放）；与 actor 共享，可热轮换。
    keys: Arc<SessionKeys>,
    /// P5.1：本机 ACL 授权上限（默认 `PERMISSIVE` 保持既有行为；节点启动时按配置覆盖）。
    acl_ceiling: Arc<std::sync::RwLock<AclCeiling>>,
    /// P0-1：本机钉扎的控制面签发公钥（验证 ACL 用；未设置时拒绝安装任何 ACL）。
    acl_expected_issuer: Arc<std::sync::RwLock<Option<[u8; 32]>>>,
    /// Phase G2：入站准入钩子（None = 不启用；出口节点侧装配）。
    gate: Arc<RwLock<Option<Arc<dyn InboundGate>>>>,
    /// Phase 2：认证入站观察者（仅在 AEAD 解密 + 防重放通过后触发，用于 NAT 重绑定挑战）。
    auth_rx_observer: Arc<RwLock<Option<AuthRxObserver>>>,
}

impl SessionManager {
    /// 启动会话 actor 与 tick 任务。`tun_tx` 接收解密后的入站 IP 包。
    pub fn spawn(
        router: Router,
        tunnel: TunnelKey,
        network_id: [u8; 32],
        psk: [u8; 32],
        tun_tx: mpsc::Sender<Bytes>,
    ) -> Self {
        Self::spawn_with_agent(router, tunnel, network_id, psk, tun_tx, None)
    }

    /// 启动会话 actor，**并**接入 Harmony H1 的智能体 RPC 请求通道。
    ///
    /// `agent_rx` 是入站智能体 RPC **请求**帧的接收端（**解密后**的明文载荷）。
    /// 传入 `None` 表示本节点不提供智能体端点 —— 此时 `0x07` 入站帧被**丢弃**
    /// （不会误投给 TUN 流水线）。
    ///
    /// 需要同时接收请求与响应两条通道时用 [`Self::spawn_with_agent_channels`]。
    pub fn spawn_with_agent(
        router: Router,
        tunnel: TunnelKey,
        network_id: [u8; 32],
        psk: [u8; 32],
        tun_tx: mpsc::Sender<Bytes>,
        agent_rx: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    ) -> Self {
        Self::spawn_with_agent_channels(router, tunnel, network_id, psk, tun_tx, agent_rx, None)
    }

    /// 启动会话 actor，**并**接入 Harmony H1 的智能体 RPC 通道（**双通道**）。
    ///
    /// - `agent_requests`：入站**请求**帧的投递端（被调用方消费）；
    /// - `agent_responses`：入站**响应**帧的投递端（调用方消费）。
    ///
    /// 两者皆 `None` ⇒ 本节点不接入智能体端点（`0x07` 入站帧被丢弃）。
    pub fn spawn_with_agent_channels(
        router: Router,
        tunnel: TunnelKey,
        network_id: [u8; 32],
        psk: [u8; 32],
        tun_tx: mpsc::Sender<Bytes>,
        agent_requests: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
        agent_responses: Option<mpsc::UnboundedSender<InboundAgentRpc>>,
    ) -> Self {
        // 兼容入口：无界投递端换成统一的 [`FrameSink`]（行为与旧版一致）。
        Self::spawn_with_agent_sinks(
            router,
            tunnel,
            network_id,
            psk,
            tun_tx,
            agent_requests.map(|tx| FrameSink::unbounded(tx, SinkKind::AgentRequest)),
            agent_responses.map(|tx| FrameSink::unbounded(tx, SinkKind::AgentResponse)),
        )
    }

    /// ISS-P2-08：智能体通道用**有界**投递端的装配入口。
    ///
    /// 与 [`Self::spawn_with_agent_channels`] 的唯一区别是投递端类型：
    /// 有界通道满时**丢帧 + 计数**，绝不阻塞数据面（等待空位等于把消费端的慢
    /// 传导成整条数据面停顿）。
    pub fn spawn_with_agent_sinks(
        router: Router,
        tunnel: TunnelKey,
        network_id: [u8; 32],
        psk: [u8; 32],
        tun_tx: mpsc::Sender<Bytes>,
        agent_requests: Option<FrameSink<InboundAgentRpc>>,
        agent_responses: Option<FrameSink<InboundAgentRpc>>,
    ) -> Self {
        let self_id = router.self_id();
        let (tx, rx) = mpsc::channel(EVENT_QUEUE_CAP);
        let counters = Arc::new(TrafficCounters::default());
        let acl = Arc::new(RwLock::new(None));
        let keys = Arc::new(SessionKeys::new(network_id, psk));
        let gate: Arc<RwLock<Option<Arc<dyn InboundGate>>>> = Arc::new(RwLock::new(None));
        let auth_rx_observer: Arc<RwLock<Option<AuthRxObserver>>> = Arc::new(RwLock::new(None));
        let fast_sessions: Arc<RwLock<HashMap<NodeId, Arc<FastPeerEntry>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let actor = Actor {
            self_id,
            tunnel,
            keys: keys.clone(),
            seen_generation: keys.generation(),
            router: router.clone(),
            tun_tx: tun_tx.clone(),
            sessions: HashMap::new(),
            fast_sessions: fast_sessions.clone(),
            pending: HashMap::new(),
            deferred: HashMap::new(),
            deferred_confirm: HashMap::new(),
            peer_version: HashMap::new(),
            counters: counters.clone(),
            peer_counters: HashMap::new(),
            acl: acl.clone(),
            gate: gate.clone(),
            auth_rx_observer: auth_rx_observer.clone(),
            agent_rx: agent_requests.clone(),
            agent_responses: agent_responses.clone(),
        };
        tokio::spawn(actor.run(rx));
        let tick_tx = tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(TICK);
            loop {
                interval.tick().await;
                if tick_tx.send(Event::Tick).await.is_err() {
                    break;
                }
            }
        });
        Self {
            self_id,
            tx,
            tun_tx,
            router,
            counters,
            fast_sessions,
            acl,
            keys,
            gate,
            auth_rx_observer,
            // 默认 PERMISSIVE（不改变既有调用方语义）；节点侧启动时用 `set_acl_ceiling` 覆盖。
            acl_ceiling: Arc::new(std::sync::RwLock::new(AclCeiling::PERMISSIVE)),
            acl_expected_issuer: Arc::new(std::sync::RwLock::new(None)),
        }
    }

    /// 热轮换网络密钥（配置保存后调用；不重启进程）。
    ///
    /// actor 在下一 tick（≤ 500ms）发现代次变化后丢弃全部会话与半开握手，
    /// 后续出站用新密钥重新握手。密钥本身**不记日志**。
    pub fn apply_network_keys(&self, network_id: [u8; 32], psk: [u8; 32]) -> u64 {
        self.keys.rotate(network_id, psk)
    }

    /// 当前网络密钥代次（诊断 / 回归断言用；不含密钥本身）。
    pub fn network_keys_generation(&self) -> u64 {
        self.keys.generation()
    }

    /// N3：只丢弃与某对端的端到端会话与半开握手（不轮换密钥、不影响其它对端）。
    ///
    /// 这是**本机策略**的一部分：调用方应同时让 Router 拒绝该对端，否则下一帧
    /// 出站会立刻重新握手。actor 已退出时静默忽略（节点正在停机）。
    pub async fn drop_session(&self, peer: NodeId) {
        let _ = self.tx.send(Event::DropSession { peer }).await;
    }

    /// Phase G2：装配入站准入钩子（出口节点）：解密 + ACL 通过后再过出口授权，
    /// 拒绝的包不会写回 TUN。
    pub fn set_inbound_gate(&self, gate: Arc<dyn InboundGate>) {
        *self.gate.write().unwrap_or_else(|e| e.into_inner()) = Some(gate);
    }

    /// Phase 2：装配认证入站观察者（仅在 AEAD 解密与防重放校验通过后回调 `(peer, counter)`）。
    pub fn set_auth_rx_observer(&self, observer: AuthRxObserver) {
        *self
            .auth_rx_observer
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(observer);
    }

    /// P5.1：设置本机 ACL 授权上限（控制面签名有效 ≠ 本机必须接受该策略）。
    ///
    /// 应在启动时调用一次；之后所有 `install_acl*` 都会先过这条本地底线，
    /// 超限时**保留上一版**策略（不会因控制面被攻陷而变成全放行）。
    pub fn set_acl_ceiling(&self, ceiling: AclCeiling) {
        *self.acl_ceiling.write().unwrap_or_else(|e| e.into_inner()) = ceiling;
    }

    /// 当前本机 ACL 授权上限。
    pub fn acl_ceiling(&self) -> AclCeiling {
        *self.acl_ceiling.read().unwrap_or_else(|e| e.into_inner())
    }

    /// P0-1：设置本机钉扎的控制面 ACL 签发公钥。
    ///
    /// 未设置时 `install_acl*` 一律拒绝（fail-closed）：绝不按消息自报 `issuer_pubkey` 验签。
    pub fn set_acl_expected_issuer(&self, issuer_pubkey: [u8; 32]) {
        self.set_acl_expected_issuer_opt(Some(issuer_pubkey));
    }

    /// 将钉扎签发者锚点恢复为可选值（TOFU / 本机 ACL 安装回滚到原本无锚点 `None` 时使用）。
    pub fn set_acl_expected_issuer_opt(&self, issuer_pubkey: Option<[u8; 32]>) {
        *self
            .acl_expected_issuer
            .write()
            .unwrap_or_else(|e| e.into_inner()) = issuer_pubkey;
    }

    /// P0-1：当前钉扎的控制面签发公钥（None = 尚未建立信任锚）。
    pub fn acl_expected_issuer(&self) -> Option<[u8; 32]> {
        *self
            .acl_expected_issuer
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn required_acl_issuer(&self) -> Result<mobihop_crypto::identity::IdentityPublicKey, AclError> {
        let bytes = self
            .acl_expected_issuer()
            .ok_or(AclError::UntrustedIssuer)?;
        mobihop_crypto::identity::IdentityPublicKey::from_bytes(&bytes)
            .map_err(|_| AclError::UntrustedIssuer)
    }

    /// 数据面流量计数快照（M5 状态面板）。
    pub fn traffic(&self) -> TrafficSnapshot {
        self.counters.snapshot()
    }

    /// T1：按对端 NodeId 统计的累计 `(tx_bytes, rx_bytes)`（用于拓扑逐设备速率展示）。
    pub fn peer_traffic(&self) -> HashMap<NodeId, (u64, u64)> {
        self.counters.per_peer_traffic()
    }

    /// H0-3：事件队列当前长度（诊断/回归用）；生产观测看 `queue_dropped`。
    ///
    /// 因为有界，该值**永远不会超过** [`EVENT_QUEUE_CAP`]。
    pub fn queue_len(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }

    /// M7：安装/更新版本化签名 ACL（验签 + network_id 绑定 + version 严格递增）。
    /// 返回已安装的版本号；失败不改变现有策略。
    pub fn install_acl(&self, acl: SignedAcl) -> Result<u64, AclError> {
        let current = self
            .acl
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.version());
        let ceiling = self.acl_ceiling();
        let network_id = self.keys.network_id();
        let issuer = self.required_acl_issuer()?;
        let engine = AclEngine::install_with_ceiling(acl, &issuer, &network_id, current, ceiling)?;
        let version = engine.version();
        *self.acl.write().unwrap_or_else(|e| e.into_inner()) = Some(engine);
        Ok(version)
    }

    /// M7：**以控制面为权威**安装 ACL（忽略本地版本比较）。
    ///
    /// 用于控制面版本回退（数据目录重建 / 回滚）时重新同步策略：此时控制面下发的
    /// 版本号可能低于本地缓存，若仍按「严格递增」比较，节点会永久停留在旧策略。
    /// 仍强制验签 + network_id 绑定。
    pub fn install_acl_authoritative(&self, acl: SignedAcl) -> Result<u64, AclError> {
        let ceiling = self.acl_ceiling();
        let network_id = self.keys.network_id();
        let issuer = self.required_acl_issuer()?;
        let engine =
            AclEngine::install_authoritative_with_ceiling(acl, &issuer, &network_id, ceiling)?;
        let version = engine.version();
        *self.acl.write().unwrap_or_else(|e| e.into_inner()) = Some(engine);
        Ok(version)
    }

    /// 当前 ACL 版本（None = 未安装，数据面直通）。
    pub fn acl_version(&self) -> Option<u64> {
        self.acl
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.version())
    }

    /// Phase 2：移除已安装 ACL（纯 P2P 模式清空本机策略后恢复直通）。
    pub fn clear_acl(&self) {
        *self.acl.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// 已安装 ACL 的**只读副本**（Phase D：策略模拟器用）。
    ///
    /// 只克隆策略（规则 + 版本 + 默认动作），不暴露引擎内部状态；未安装时 `None`。
    pub fn acl_snapshot(&self) -> Option<SignedAcl> {
        self.acl
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.policy().clone())
    }

    /// ACL 允许/拒绝包计数（供状态面板）。
    pub fn acl_stats(&self) -> Option<(u64, u64)> {
        self.acl
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.stats())
    }

    /// Phase 4：尝试在调用线程直接持每对端独立锁加密出站帧（零 Actor 队列跳）。
    ///
    /// 仅当会话已建立且不需要 rekey 时返回 `Some(frame)`；其余情况返回 `None`，
    /// 由调用方回落 Actor 慢路径（握手 / rekey / 保帧 / 限长告警）。
    fn try_fast_seal_data(&self, dst: NodeId, packet: &[u8]) -> Option<Bytes> {
        if packet.len() > MAX_PLAINTEXT {
            return None;
        }
        let entry = self
            .fast_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&dst)?
            .clone();
        let version = entry.version.load(Ordering::Relaxed);
        let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
        if ps.current().needs_rekey() {
            return None;
        }
        Actor::seal_outbound(
            &mut ps,
            version,
            MessageType::Data,
            self.self_id,
            dst,
            packet,
        )
        .ok()
    }

    /// Phase 4：尝试在调用线程直接持每对端独立锁解密并交付常规加密 `Data` 帧。
    ///
    /// 解密失败、无会话、非 Data 帧或 `tun_tx` 满时返回 `false`，交回 Actor 慢路径处理。
    fn try_fast_inbound_data(&self, frame: &Bytes) -> bool {
        if self.tun_tx.capacity() == 0 {
            return false;
        }
        let Ok((header, ciphertext)) = decode_frame_exact(frame) else {
            return false;
        };
        if header.msg_type != MessageType::Data || !header.flags.encrypted() {
            return false;
        }
        let peer = header.src;
        let Some(entry) = self
            .fast_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .cloned()
        else {
            return false;
        };
        let Ok(aad) = header.aad_bytes() else {
            return false;
        };
        let plaintext = {
            let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
            decrypt_with_slots(
                &mut ps,
                &header,
                &aad,
                ciphertext,
                &self.counters.decrypt_attempts,
            )
        };
        let Some(packet) = plaintext else {
            return false;
        };
        if header.version == mobihop_proto::VERSION
            || header.version == mobihop_proto::LEGACY_VERSION
        {
            entry.version.store(header.version, Ordering::Relaxed);
        }
        let bucket = self.counters.peer_counter(peer);
        self.counters.record_rx_with(&bucket, packet.len());
        if let Some(cb) = self
            .auth_rx_observer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
        {
            cb(peer, header.counter);
        }
        let decision = {
            let acl_guard = self.acl.read().unwrap_or_else(|e| e.into_inner());
            acl_guard.as_ref().map(|engine| {
                // P0-5：ACL `src_tags` 只看控制面在签名 ACL 中背书的 PeerTags
                // （`engine.check` 内部读取）；对端自报的描述符标签不参与裁决。
                engine.check(&packet, peer, self.self_id)
            })
        };
        if decision == Some(AclDecision::Deny) {
            return true;
        }
        {
            let gate_guard = self.gate.read().unwrap_or_else(|e| e.into_inner());
            if let Some(gate) = gate_guard.as_ref() {
                if !gate.admit(peer, &packet) {
                    return true;
                }
            }
        }
        match self.tun_tx.try_send(packet) {
            Ok(()) => true,
            Err(_) => {
                // 前序已通过 AEAD + 防重放，不可回退 Actor 重复解密；直接计丢包。
                self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }

    /// 提交一个出站 IP 包（目的节点已解析）。
    ///
    /// H0-3：事件队列**有界**。满时计 `queue_blocked` 并阻塞等待（`send().await`），
    /// 背压顺着 TUN 读循环向上传——丢包不在这一层发生。
    pub async fn outbound(&self, dst: NodeId, packet: Bytes) {
        if let Some(frame) = self.try_fast_seal_data(dst, &packet) {
            let _ = self.router.send_frame(frame).await;
            let bucket = self.counters.peer_counter(dst);
            self.counters.record_tx_with(&bucket, packet.len());
            return;
        }
        match self.tx.try_send(Event::Outbound { dst, packet }) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(ev)) => {
                self.counters.queue_blocked.fetch_add(1, Ordering::Relaxed);
                // 队列满 = 数据面处理不过来，这里必须等（背压），不能静默丢。
                let _ = self.tx.send(ev).await;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// PLAT-3：批量提交出站包。满队列时整批等待一次，保持背压且减少唤醒。
    pub async fn outbound_batch(&self, items: Vec<(NodeId, Bytes)>) {
        if items.is_empty() {
            return;
        }
        let mut fallback = Vec::new();
        let mut batch_dst: Option<NodeId> = None;
        let mut batch_frames: Vec<Bytes> = Vec::new();
        let mut batch_bytes = 0usize;
        let mut batch_pkts = 0usize;
        for (dst, packet) in items {
            if let Some(frame) = self.try_fast_seal_data(dst, &packet) {
                if batch_dst.is_some_and(|cur| cur != dst) {
                    let prev = batch_dst.unwrap();
                    let _ = self
                        .router
                        .send_frames(std::mem::take(&mut batch_frames))
                        .await;
                    let bucket = self.counters.peer_counter(prev);
                    self.counters
                        .tx_packets
                        .fetch_add(batch_pkts as u64, Ordering::Relaxed);
                    self.counters
                        .tx_bytes
                        .fetch_add(batch_bytes as u64, Ordering::Relaxed);
                    bucket
                        .tx_bytes
                        .fetch_add(batch_bytes as u64, Ordering::Relaxed);
                    batch_bytes = 0;
                    batch_pkts = 0;
                }
                batch_dst = Some(dst);
                batch_bytes += packet.len();
                batch_pkts += 1;
                batch_frames.push(frame);
            } else {
                fallback.push((dst, packet));
            }
        }
        if let Some(dst) = batch_dst {
            if !batch_frames.is_empty() {
                let _ = self.router.send_frames(batch_frames).await;
                let bucket = self.counters.peer_counter(dst);
                self.counters
                    .tx_packets
                    .fetch_add(batch_pkts as u64, Ordering::Relaxed);
                self.counters
                    .tx_bytes
                    .fetch_add(batch_bytes as u64, Ordering::Relaxed);
                bucket
                    .tx_bytes
                    .fetch_add(batch_bytes as u64, Ordering::Relaxed);
            }
        }
        if fallback.is_empty() {
            return;
        }
        let n = fallback.len() as u64;
        let ev = Event::OutboundBatch { items: fallback };
        match self.tx.try_send(ev) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(ev)) => {
                self.counters.queue_blocked.fetch_add(1, Ordering::Relaxed);
                let _ = self.tx.send(ev).await;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.counters.queue_dropped.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    /// 非阻塞出站（同步调用方 / 基准用）：满时计 `queue_dropped` 并返回 `false`。
    pub fn try_outbound(&self, dst: NodeId, packet: Bytes) -> bool {
        match self.tx.try_send(Event::Outbound { dst, packet }) {
            Ok(()) => true,
            Err(_) => {
                self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Harmony H1：向目标节点发送一帧智能体 RPC（**E2E 加密**）。
    ///
    /// `frame` 是已编码的 `AgentRpcFrame` JSON 载荷（调用方用 `serde_json` 序列化）。
    /// 载荷超过单帧上限时**静默丢弃**（与 `outbound` 的超长包处理一致）。
    ///
    /// **这是 agent crate 的主要出站接缝**：跨节点调用时，先按
    /// `lsdb.agent_capabilities(dst)` 确认目标节点确实宣告了智能体能力，
    /// 再用本方法发帧。
    pub fn agent_outbound(&self, dst: NodeId, payload: Bytes) {
        // H0-3：有界队列，满则计 `queue_dropped`（智能体 RPC 不阻塞 TUN 热路径）。
        if self
            .tx
            .try_send(Event::AgentOutbound { dst, payload })
            .is_err()
        {
            self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(dst = %dst, "智能体出站事件队列满/已关闭，丢弃一帧");
        }
    }

    /// Harmony H1：发送一帧已构造好的智能体 RPC（自动 JSON 序列化）。
    ///
    /// 序列化失败（如含非有限浮点）时返回 `Err`。
    pub fn agent_send(&self, dst: NodeId, frame: &AgentRpcFrame) -> Result<(), String> {
        let payload = serde_json::to_vec(frame).map_err(|e| e.to_string())?;
        self.agent_send_raw(dst, Bytes::from(payload))
    }

    /// 发送一条已编码的 0x07 载荷（供请求分片等上层复用）。
    pub fn agent_send_raw(&self, dst: NodeId, payload: Bytes) -> Result<(), String> {
        if payload.len() > MAX_PLAINTEXT {
            tracing::warn!(
                dst = %dst,
                payload_len = payload.len(),
                max = MAX_PLAINTEXT,
                "agent payload too large (agent_payload_too_large)"
            );
            return Err("agent_payload_too_large".to_string());
        }
        // 修复：此前经 `agent_outbound` 调 `try_send` 满队列静默丢片却返回 Ok(())，
        // 上层分片重组因此永久卡住直到超时。这里直接入队并如实回报失败。
        match self.tx.try_send(Event::AgentOutbound { dst, payload }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
                Err("0x07 出站事件队列已满（背压丢帧）".to_string())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
                Err("0x07 会话事件队列已关闭".to_string())
            }
        }
    }

    /// 发送一条已编码的 `0x07` 载荷并在有界事件队列上施加**背压**（不静默丢帧）。
    ///
    /// - 载荷超过单帧上限立即返回 `agent_payload_too_large`（不等待队列）；
    /// - 队列满时异步等待空位，最长等待 `timeout_ms`（最小按 1ms 计）；
    /// - 超时计 `queue_blocked` 并返回 `Err`；事件循环已退出返回队列关闭错误。
    pub async fn agent_send_raw_reliable(
        &self,
        dst: NodeId,
        payload: Vec<u8>,
        timeout_ms: u64,
    ) -> Result<(), String> {
        if payload.len() > MAX_PLAINTEXT {
            return Err("agent_payload_too_large".to_string());
        }
        let send = self.tx.send(Event::AgentOutbound {
            dst,
            payload: Bytes::from(payload),
        });
        match tokio::time::timeout(Duration::from_millis(timeout_ms.max(1)), send).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("0x07 会话事件队列已关闭".to_string()),
            Err(_) => {
                self.counters.queue_blocked.fetch_add(1, Ordering::Relaxed);
                Err("0x07 出站入队超时（队列背压）".to_string())
            }
        }
    }

    /// D-P2-06：记录一次跨设备智能体 RPC 超时 / 数据流退化事件。
    pub fn record_agent_timeout(&self, peer: NodeId, reason: impl Into<String>) {
        self.router.record_agent_timeout(peer, reason);
    }

    /// D-P2-06：记录一次跨设备智能体 RPC 调用成功（解除退化态）。
    pub fn record_agent_success(&self, peer: NodeId) {
        self.router.record_agent_success(peer);
    }

    /// D-P2-06：读取智能体通道独立路径遥测快照。
    pub fn agent_path_snapshot(&self) -> mobihop_routing::router::AgentPathSnapshot {
        self.router.agent_path_snapshot()
    }

    /// 提交一个 Router 本地交付帧。
    ///
    /// H0-3：满时丢弃并计 `queue_dropped`（Router 侧已有 1024 帧有界队列作第一道背压，
    /// 这里不再阻塞解密循环）。
    pub fn inbound(&self, frame: Bytes) {
        if self.try_fast_inbound_data(&frame) {
            return;
        }
        if self.tx.try_send(Event::Inbound { frame }).is_err() {
            self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// PLAT-3：批量提交 Router 本地交付帧。
    pub fn inbound_batch(&self, frames: Vec<Bytes>) {
        if frames.is_empty() {
            return;
        }
        let mut slow = Vec::new();
        for frame in frames {
            if !self.try_fast_inbound_data(&frame) {
                slow.push(frame);
            }
        }
        if slow.is_empty() {
            return;
        }
        let n = slow.len() as u64;
        if self
            .tx
            .try_send(Event::InboundBatch { frames: slow })
            .is_err()
        {
            self.counters.queue_dropped.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// 查询当前会话列表。
    pub async fn query(&self) -> Vec<PeerSessionInfo> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Event::Query { reply }).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }
}

/// P2.9：发起方握手的 tick 决策（纯函数，便于确定性单测）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitiatorTick {
    /// 还没到重试节拍，什么都不做。
    Wait,
    /// 到重试节拍且还有尝试额度 ⇒ 重发 Init。
    Retry,
    /// 达到绝对上限 / 有效尝试耗尽 ⇒ 放弃。
    Abandon,
}

/// 判定发起方握手在 tick 时该做什么（**不含 I/O**）。
///
/// `attempts` 只统计**真正发出去**的 Init（P2.9：路由缺失时 `send_frame` 返回 `NoRoute`，
/// 那次尝试无效，不得消耗额度，否则路由抖动 16–36s 就能耗尽 4 次重试 ⇒ 必然超时）。
pub fn initiator_tick(
    since_last: Duration,
    since_created: Duration,
    attempts: u32,
) -> InitiatorTick {
    // 绝对上限：路由长期缺失时不能让 pending 无界停留。
    if since_created >= HANDSHAKE_TOTAL_TIMEOUT {
        return InitiatorTick::Abandon;
    }
    if since_last < HANDSHAKE_TIMEOUT {
        return InitiatorTick::Wait;
    }
    // 到重试节拍：额度耗尽则放弃（等完最后一次应答窗口），否则重发。
    if attempts >= HANDSHAKE_MAX_ATTEMPTS {
        InitiatorTick::Abandon
    } else {
        InitiatorTick::Retry
    }
}

pub struct PeerSession {
    /// H2：16 槽环形会话表；`current_slot` 指向当前发送所用槽位，
    /// 收包按 `header.key_slot()` O(1) 命中，未命中再回退扫描。
    slots: [Option<(Session, Instant)>; 16],
    current_slot: u8,
}

impl PeerSession {
    /// 当前发送会话。
    pub fn current(&self) -> &Session {
        &self.slots[self.current_slot as usize]
            .as_ref()
            .expect("current slot must be occupied")
            .0
    }
    pub fn current_mut(&mut self) -> &mut Session {
        &mut self.slots[self.current_slot as usize]
            .as_mut()
            .expect("current slot must be occupied")
            .0
    }
    /// H2：按 slot 取会话（O(1)）。
    pub fn slot(&self, slot: u8) -> Option<&Session> {
        self.slots
            .get(slot as usize)
            .and_then(|s| s.as_ref())
            .map(|(session, _)| session)
    }
    pub fn slot_mut(&mut self, slot: u8) -> Option<&mut Session> {
        self.slots
            .get_mut(slot as usize)
            .and_then(|s| s.as_mut())
            .map(|(session, _)| session)
    }
    /// H2：排水——清掉除当前槽外超过 [`REKEY_DRAIN`] 的旧会话。
    pub fn drain_expired(&mut self, now: Instant) {
        for i in 0..16usize {
            if i == self.current_slot as usize {
                continue;
            }
            if let Some((_, at)) = &self.slots[i] {
                if now.duration_since(*at) >= REKEY_DRAIN {
                    self.slots[i] = None;
                }
            }
        }
    }
}

enum Pending {
    Initiator {
        state: Box<HandshakeInitiator>,
        msg1: Vec<u8>,
        queued: VecDeque<QueuedPayload>,
        /// **已成功发出的 Init 次数**（因无路由而没发出去的不计入 —— P2.9）。
        attempts: u32,
        last: Instant,
        /// 握手开始时间（绝对上限用：防止路由长期缺失导致 pending 无界停留）。
        created: Instant,
    },
    Responder {
        transport: NoiseTransport,
        queued: VecDeque<QueuedPayload>,
        started: Instant,
        /// D7：若本次握手协商出 ML-KEM-768，响应方在此保存一次性解封装密钥，
        /// 直到收到 `KeyMaterial` 并解出会话密钥；旧协议为 `None`。
        pq_decap: Option<PqDecapsulationKey>,
    },
}

struct Actor {
    self_id: NodeId,
    tunnel: TunnelKey,
    /// 与 [`SessionManager`] 共享的网络密钥；代次变化时丢弃旧会话。
    keys: Arc<SessionKeys>,
    /// 已应用的密钥代次（初值 = 启动时的代次）。
    seen_generation: u64,
    router: Router,
    tun_tx: mpsc::Sender<Bytes>,
    sessions: HashMap<NodeId, Arc<FastPeerEntry>>,
    fast_sessions: Arc<RwLock<HashMap<NodeId, Arc<FastPeerEntry>>>>,
    pending: HashMap<NodeId, Pending>,
    /// H0-4：密钥耗尽但因**描述符/握手条件不满足**暂时发不出去的帧。
    ///
    /// 等 tick 重试（描述符收敛后自动转成握手并重发），**不丢**；
    /// 只有每对端 `QUEUE_CAP` 溢出时才丢，且计 `rekey_deferred_dropped`。
    deferred: HashMap<NodeId, VecDeque<QueuedPayload>>,
    /// H2-2：响应方刚刚建好、等 `Reply2` 确认的对端 → 本端算出的密钥确认标签。
    /// 每对端最多一条（新的 `KeyMaterial` 覆盖旧的）；无匹配时 `Reply2` 只计数。
    deferred_confirm: HashMap<NodeId, [u8; 32]>,
    /// H2（ADR-0016，策略 A）：每对端**已观测到**的线速版本。
    ///
    /// - 收到对端任一帧即记录其版本（对端实际在说的是哪个版本，以它为准）；
    /// - 发帧时按该版本发：`0x02` ⇒ 带 `key_meta` 槽位；`0x01` ⇒ 降级到单槽；
    /// - 无记录时先试 `0x02`；若握手重试一轮仍**没收到过对端任何帧**，
    ///   就把该对端降级为 `0x01`（旧节点会丢弃无法识别的版本，只能靠重试回落）。
    peer_version: HashMap<NodeId, u8>,
    counters: Arc<TrafficCounters>,
    /// 每对端流量计数桶的本地缓存：actor 单线程持有，热路径只做一次 `HashMap` 查找，
    /// 免去每包对共享表取读锁 + `Arc` 克隆/释放的原子开销。
    peer_counters: HashMap<NodeId, Arc<PeerTrafficCounter>>,
    /// M7：与 `SessionManager` 共享的 ACL 执行引擎。
    acl: Arc<RwLock<Option<AclEngine>>>,
    /// Phase G2：入站准入钩子（与 `SessionManager` 共享）。
    gate: Arc<RwLock<Option<Arc<dyn InboundGate>>>>,
    /// Phase 2：认证入站观察者（与 `SessionManager` 共享）。
    auth_rx_observer: Arc<RwLock<Option<AuthRxObserver>>>,
    /// Harmony H1：入站智能体 RPC **请求**帧的交付通道（解密后投递）。
    agent_rx: Option<FrameSink<InboundAgentRpc>>,
    /// Harmony H1：入站智能体 RPC **响应**帧的交付通道（解密后投递）。
    agent_responses: Option<FrameSink<InboundAgentRpc>>,
}

impl Actor {
    /// Phase 2：在 AEAD 解密 + 防重放通过后通知认证入站观察者。
    #[inline]
    fn notify_auth_rx(&self, peer: NodeId, counter: u64) {
        if let Some(cb) = self
            .auth_rx_observer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
        {
            cb(peer, counter);
        }
    }

    /// 记账一次出站（使用本地缓存的计数桶，热路径不碰共享表锁）。
    fn record_tx(&mut self, peer: NodeId, len: usize) {
        let counters = &self.counters;
        let counter = self
            .peer_counters
            .entry(peer)
            .or_insert_with(|| counters.peer_counter(peer));
        counters.record_tx_with(counter, len);
    }

    /// 记账一次入站。
    fn record_rx(&mut self, peer: NodeId, len: usize) {
        let counters = &self.counters;
        let counter = self
            .peer_counters
            .entry(peer)
            .or_insert_with(|| counters.peer_counter(peer));
        counters.record_rx_with(counter, len);
    }

    async fn run(mut self, mut rx: mpsc::Receiver<Event>) {
        while let Some(event) = rx.recv().await {
            match event {
                Event::Outbound { dst, packet } => self.on_outbound(dst, packet).await,
                Event::OutboundBatch { items } => self.on_outbound_batch(items).await,
                Event::Inbound { frame } => self.on_inbound(frame).await,
                Event::InboundBatch { frames } => {
                    for frame in frames {
                        self.on_inbound(frame).await;
                    }
                }
                Event::AgentOutbound { dst, payload } => self.on_agent_outbound(dst, payload).await,
                Event::Tick => self.on_tick().await,
                Event::Query { reply } => {
                    let _ = reply.send(self.session_infos());
                }
                Event::DropSession { peer } => {
                    // D-P1-09：主动作废对端会话（传输层超时自愈会走这条路），
                    // 记一次自愈计数，让「恢复不依赖重启发起侧节点」在指标上可见。
                    if self.sessions.contains_key(&peer) {
                        self.counters.record_session_reset();
                    }
                    self.drop_session(peer);
                }
            }
        }
    }

    /// Harmony H1：出站智能体 RPC 帧。
    ///
    /// 与 `0x04 Data` **同纪律**：
    /// - 走**同一条 E2E 会话**（同一 Noise 密钥、同一 AEAD、同一防重放计数器），
    ///   因此中继**只转发密文**、永远拿不到明文；
    /// - 帧类型为 `0x07 AgentRpcStream`，AAD 归一化规则与 `0x04` 一致
    ///   （TTL / Relayed 归零 ⇒ 中继可零拷贝改头而不破坏 E2E 解密）。
    ///
    /// 载荷是**已编码**的 JSON（`AgentRpcFrame` 的 JSON 形状），由调用方
    /// （agent crate）用 `serde_json` 序列化。
    async fn on_agent_outbound(&mut self, dst: NodeId, payload: Bytes) {
        if payload.len() > MAX_PLAINTEXT {
            // H0-5：不得静默丢；超限帧交由调用方分片（agent_payload_too_large）。
            tracing::warn!(
                dst = %dst,
                payload_len = payload.len(),
                max = MAX_PLAINTEXT,
                "agent payload too large (agent_payload_too_large), dropped at ingress"
            );
            return;
        }
        if self.sessions.contains_key(&dst) {
            let rekey = self.sessions[&dst]
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .current()
                .needs_rekey()
                && !self.pending.contains_key(&dst);
            if rekey {
                if let Some(back) = self
                    .start_initiator(dst, VecDeque::from([QueuedPayload::Agent(payload)]))
                    .await
                {
                    // H0-4：起不了握手（描述符缺失等）时保帧，等描述符收敛后重发。
                    self.park_deferred(dst, back);
                }
            } else {
                self.encrypt_send_agent(dst, payload).await;
            }
            return;
        }
        match self.pending.get_mut(&dst) {
            Some(Pending::Initiator { queued, .. }) | Some(Pending::Responder { queued, .. }) => {
                push_bounded(queued, QueuedPayload::Agent(payload));
            }
            None => {
                if let Some(back) = self
                    .start_initiator(dst, VecDeque::from([QueuedPayload::Agent(payload)]))
                    .await
                {
                    self.park_deferred(dst, back);
                }
            }
        }
    }

    /// 加密并发送一帧 `0x07 AgentRpcStream`。
    ///
    /// 与 [`Self::encrypt_send`] 的唯一差别是**帧类型**（`0x07` vs `0x04`）；
    /// 加密、AAD、计数器语义完全一致。
    async fn encrypt_send_agent(&mut self, dst: NodeId, payload: Bytes) {
        let version = self.outbound_version(dst);
        let sealed = match self.sessions.get(&dst) {
            Some(entry) => {
                let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
                Self::seal_outbound(
                    &mut ps,
                    version,
                    MessageType::AgentRpcStream,
                    self.self_id,
                    dst,
                    &payload,
                )
            }
            None => return,
        };
        match sealed {
            Ok(frame) => {
                let _ = self.router.send_frame(frame).await;
                self.record_tx(dst, payload.len());
            }
            Err(SealError::KeyExhausted) => {
                // H0-4：密钥到顶，必须 rekey；该帧必须被重发（绝不静默丢）。
                self.counters.record_rekey_exhausted();
                self.rekey_or_defer(dst, QueuedPayload::Agent(payload))
                    .await;
            }
            Err(SealError::TooLarge) => {
                crate::engine::record_drop(crate::engine::DropReason::SessionRejected);
                tracing::warn!(dst = %dst, len = payload.len(), max = MAX_PLAINTEXT, "agent frame too large for single frame (agent_payload_too_large)");
            }
            Err(SealError::Failed) => {}
        }
    }

    /// H0-4：把「加密 + 编码成一帧」抽成无副作用步骤，让调用方能把
    /// [`CryptoError::KeyExhausted`] 与其它失败分开处理（前者必须 rekey）。
    fn seal_outbound(
        ps: &mut PeerSession,
        version: u8,
        msg_type: MessageType,
        self_id: NodeId,
        dst: NodeId,
        payload: &[u8],
    ) -> Result<Bytes, SealError> {
        let ct_len = payload.len() + TAG_LEN;
        if ct_len > MAX_FRAME {
            return Err(SealError::TooLarge);
        }
        let counter = ps.current().send_counter();
        // H2 + Phase 4：向旧对端（v1）不写 key_meta；v2 高 4 位写入 key_slot、低 4 位写入 qos_class。
        let key_meta = if version == mobihop_proto::VERSION {
            let qos = match msg_type {
                MessageType::AgentRpcStream => QOS_CLASS_INTERACTIVE,
                MessageType::Data => classify_ip_qos(payload),
                _ => 0,
            };
            (ps.current_slot << 4) | (qos & 0x0F)
        } else {
            0
        };
        let header = Header::new(msg_type, self_id, dst, counter, ct_len as u16)
            .with_flags(Flags::empty().with_encrypted(true))
            .with_version(version)
            .with_key_meta(key_meta);
        let Ok(aad) = header.aad_bytes() else {
            return Err(SealError::Failed);
        };
        // 原地 AEAD：单次分配，头 + 明文 + 标签。
        let mut buf = BytesMut::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
        buf.resize(HEADER_LEN, 0);
        header
            .encode(&mut buf[..HEADER_LEN])
            .map_err(|_| SealError::Failed)?;
        buf.extend_from_slice(payload);
        ps.current_mut()
            .encrypt_into(&aad, &mut buf)
            .map_err(|e| match e {
                CryptoError::KeyExhausted => SealError::KeyExhausted,
                _ => SealError::Failed,
            })?;
        Ok(Bytes::from(buf))
    }

    async fn on_outbound(&mut self, dst: NodeId, packet: Bytes) {
        if packet.len() > MAX_PLAINTEXT {
            crate::engine::record_drop(crate::engine::DropReason::SessionRejected);
            return;
        }
        if self.sessions.contains_key(&dst) {
            let rekey = self.sessions[&dst]
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .current()
                .needs_rekey()
                && !self.pending.contains_key(&dst);
            if rekey {
                if let Some(back) = self
                    .start_initiator(dst, VecDeque::from([QueuedPayload::Data(packet)]))
                    .await
                {
                    self.park_deferred(dst, back);
                }
            } else {
                self.encrypt_send(dst, packet).await;
            }
            return;
        }
        match self.pending.get_mut(&dst) {
            Some(Pending::Initiator { queued, .. }) | Some(Pending::Responder { queued, .. }) => {
                push_bounded(queued, QueuedPayload::Data(packet));
            }
            None => {
                if let Some(back) = self
                    .start_initiator(dst, VecDeque::from([QueuedPayload::Data(packet)]))
                    .await
                {
                    self.park_deferred(dst, back);
                }
            }
        }
    }

    async fn encrypt_send(&mut self, dst: NodeId, packet: Bytes) {
        let version = self.outbound_version(dst);
        let sealed = match self.sessions.get(&dst) {
            Some(entry) => {
                let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
                Self::seal_outbound(
                    &mut ps,
                    version,
                    MessageType::Data,
                    self.self_id,
                    dst,
                    &packet,
                )
            }
            None => return,
        };
        match sealed {
            Ok(frame) => {
                let _ = self.router.send_frame(frame).await;
                self.record_tx(dst, packet.len());
            }
            Err(SealError::KeyExhausted) => {
                // H0-4：硬门禁 —— 同一密钥继续发会复用 nonce。计数并立即 rekey，
                // 该包必须被重发（不静默丢包）。
                self.counters.record_rekey_exhausted();
                self.rekey_or_defer(dst, QueuedPayload::Data(packet)).await;
            }
            Err(SealError::TooLarge) => {
                crate::engine::record_drop(crate::engine::DropReason::SessionRejected);
                tracing::warn!(dst = %dst, len = packet.len(), max = MAX_PLAINTEXT, "data frame too large for single frame");
            }
            Err(SealError::Failed) => {}
        }
    }

    /// PLAT-3：批量出站。正常数据面热路径（会话已建立、无需 rekey）把整批
    /// 密文帧交给 `Router::send_frames` 一次发出；握手/重协商等慢路径逐包复用既有逻辑。
    async fn on_outbound_batch(&mut self, items: Vec<(NodeId, Bytes)>) {
        let mut batch_dst: Option<NodeId> = None;
        let mut frames: Vec<Bytes> = Vec::with_capacity(items.len());
        let mut payload_lens: Vec<usize> = Vec::with_capacity(items.len());
        for (dst, packet) in items {
            if packet.len() > MAX_PLAINTEXT {
                crate::engine::record_drop(crate::engine::DropReason::SessionRejected);
                continue;
            }
            let ready = self.sessions.get(&dst).is_some_and(|entry| {
                !(entry
                    .session
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .current()
                    .needs_rekey()
                    && !self.pending.contains_key(&dst))
            });
            if !ready {
                self.flush_encrypted_batch(&mut batch_dst, &mut frames, &mut payload_lens)
                    .await;
                self.on_outbound(dst, packet).await;
                continue;
            }
            if batch_dst.is_some_and(|current| current != dst) {
                self.flush_encrypted_batch(&mut batch_dst, &mut frames, &mut payload_lens)
                    .await;
            }
            let version = self.outbound_version(dst);
            let sealed = match self.sessions.get(&dst) {
                Some(entry) => {
                    let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
                    Self::seal_outbound(
                        &mut ps,
                        version,
                        MessageType::Data,
                        self.self_id,
                        dst,
                        &packet,
                    )
                }
                None => continue,
            };
            match sealed {
                Ok(frame) => {
                    batch_dst = Some(dst);
                    frames.push(frame);
                    payload_lens.push(packet.len());
                }
                Err(SealError::KeyExhausted) => {
                    self.flush_encrypted_batch(&mut batch_dst, &mut frames, &mut payload_lens)
                        .await;
                    self.counters.record_rekey_exhausted();
                    self.rekey_or_defer(dst, QueuedPayload::Data(packet)).await;
                }
                Err(SealError::TooLarge) => {
                    crate::engine::record_drop(crate::engine::DropReason::SessionRejected);
                    tracing::warn!(
                        dst = %dst,
                        len = packet.len(),
                        max = MAX_PLAINTEXT,
                        "data frame too large for single frame"
                    );
                }
                Err(SealError::Failed) => {}
            }
        }
        self.flush_encrypted_batch(&mut batch_dst, &mut frames, &mut payload_lens)
            .await;
    }

    async fn flush_encrypted_batch(
        &mut self,
        batch_dst: &mut Option<NodeId>,
        frames: &mut Vec<Bytes>,
        payload_lens: &mut Vec<usize>,
    ) {
        let Some(dst) = batch_dst.take() else {
            frames.clear();
            payload_lens.clear();
            return;
        };
        if frames.is_empty() {
            payload_lens.clear();
            return;
        }
        let outgoing = std::mem::take(frames);
        let _ = self.router.send_frames(outgoing).await;
        for len in payload_lens.drain(..) {
            self.record_tx(dst, len);
        }
    }

    /// 发起握手。
    ///
    /// 返回值：`None` = 已起（`queued` 已交给 `pending`）；`Some(queued)` = **未能发起**
    /// （描述符缺失 / 密钥材料构造失败 / msg1 失败），调用方决定是否保留（H0-4 保帧）。
    async fn start_initiator(
        &mut self,
        dst: NodeId,
        queued: VecDeque<QueuedPayload>,
    ) -> Option<VecDeque<QueuedPayload>> {
        // 描述符未收敛则发起不了；隧道公钥取自签名描述符。
        let Some(desc) = self.router.descriptor(dst).await else {
            return Some(queued);
        };
        let remote = TunnelPublicKey::from_bytes(desc.tunnel_pubkey);
        let network_id = self.keys.network_id();
        let psk = self.keys.psk();
        let Ok(mut initiator) = HandshakeInitiator::new(&network_id, &psk, &self.tunnel, &remote)
        else {
            return Some(queued);
        };
        // D7：新节点主动在 Noise 认证载荷里宣告 ML-KEM-768；旧响应方会忽略
        // 该载荷并回空载荷，`on_reply` 的 `finish_pq` 据此回退到纯 X25519。
        let Ok(msg1) = initiator.message1_pq() else {
            return Some(queued);
        };
        // P2.9：首次 Init 若因**无路由**没发出去，attempts 记 0（这次不算有效尝试）。
        let sent = self
            .send_handshake(
                dst,
                HandshakeMsg::Init {
                    noise: msg1.clone(),
                },
            )
            .await;
        let now = Instant::now();
        self.pending.insert(
            dst,
            Pending::Initiator {
                state: Box::new(initiator),
                msg1,
                queued,
                attempts: u32::from(sent),
                last: now,
                created: now,
            },
        );
        None
    }

    /// 发送一帧握手消息；**返回是否真的发出去了**（P2.9）。
    ///
    /// 为什么要返回值：路由抖动期间 `send_frame` 会返回 `NoRoute`，此时握手帧
    /// 根本没上线；旧实现忽略该错误，导致「重试 4 次」被**无效尝试**耗尽后必然超时。
    async fn send_handshake(&self, dst: NodeId, msg: HandshakeMsg) -> bool {
        let Ok(payload) = encode_msg(&msg) else {
            return false;
        };
        if payload.len() > MAX_FRAME {
            return false;
        }
        let header = Header::new(
            MessageType::Handshake,
            self.self_id,
            dst,
            0,
            payload.len() as u16,
        )
        .with_version(self.outbound_version(dst));
        let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
        if encode_frame(&header, &payload, &mut buf).is_err() {
            return false;
        }
        match self.router.send_frame(Bytes::from(buf)).await {
            Ok(()) => true,
            Err(mobihop_routing::RoutingError::NoRoute) => {
                self.counters.record_handshake_send_no_route();
                false
            }
            Err(_) => false,
        }
    }

    async fn on_inbound(&mut self, frame: Bytes) {
        let Ok((header, payload)) = decode_frame_exact(&frame) else {
            return;
        };
        // H2：控制面帧（Gossip/Ping/Pong）不过会话层，但它的头部版本同样是对端版本的
        // 可靠证据；只从**能解码**的帧学习（v1 头部此时已过保留字节校验）。伪造 v1 帧
        // 只能让本机把该对端的出站降级到单槽 v1，不影响机密性/认证。
        self.learn_peer_version(&header);
        match header.msg_type {
            MessageType::Data => self.on_data(&header, payload).await,
            // Harmony H1：`0x07 AgentRpcStream` 与 `0x04 Data` 同纪律 ——
            // **在会话层解密**（中继永远只见密文），解密后投递给本机智能体端点。
            MessageType::AgentRpcStream => self.on_agent_rpc(&header, payload).await,
            MessageType::Handshake => {
                let Ok(msg) = decode_msg::<HandshakeMsg>(payload) else {
                    self.counters.record_handshake_parse_failed();
                    return;
                };
                // H2：能解析出握手消息才算真的收到对端（伪造/坏帧不参与降级判断）。
                self.learn_peer_version(&header);
                match msg {
                    HandshakeMsg::Init { noise } => {
                        self.counters.record_handshake_init_received();
                        self.on_init(header.src, noise).await;
                    }
                    HandshakeMsg::Reply { noise } | HandshakeMsg::PqReply { noise } => {
                        self.on_reply(header.src, noise).await
                    }
                    HandshakeMsg::KeyMaterial {
                        wire,
                        pq_ciphertext,
                    } => self.on_key_material(header.src, wire, pq_ciphertext).await,
                    HandshakeMsg::Reply2 { key_confirm } => self.on_reply2(header.src, key_confirm),
                }
            }
            _ => {}
        }
    }

    /// Harmony H1：入站 `0x07 AgentRpcStream` 帧 —— **在会话层解密**。
    ///
    /// 与 [`Self::on_data`] 的解密路径**完全一致**（同一会话、同一 AEAD、
    /// 同一防重放计数器、同一 AAD 归一化规则），只是**解密后不写 TUN**，
    /// 而是投递给本机的智能体端点通道。
    ///
    /// 若本节点未接入智能体端点（两条通道皆 `None`）⇒ 帧被**丢弃**
    /// （绝不误投给 TUN 流水线 —— 那会把智能体 RPC 载荷当成 IP 包写进协议栈）。
    ///
    /// **按帧类型分流**（Harmony H1）：`Request` ⇒ 请求通道（被调用方执行并回包）；
    /// `Response` / `StreamChunk` / `Error` ⇒ 响应通道（调用方收取答复）。
    async fn on_agent_rpc(&mut self, header: &Header, ciphertext: &[u8]) {
        if !header.flags.encrypted() {
            return;
        }
        if self.agent_rx.is_none() && self.agent_responses.is_none() {
            tracing::debug!(peer = %header.src, "本节点未接入智能体端点，0x07 帧丢弃");
            return;
        }
        let Ok(aad) = header.aad_bytes() else {
            return;
        };
        let peer = header.src;
        // D-P1-09：原先「本端没有该对端会话槽」是**静默 return**（无日志、无计数），
        // 真机上表现为「远端节点重启后跨设备调用永久 30s 超时且毫无线索」。
        // 现在计数 + WARN，并作废本地可能已过期的会话，让下一帧出站自动重新握手。
        let plaintext = {
            let Some(entry) = self.sessions.get(&peer) else {
                self.counters.record_session_missing();
                tracing::warn!(
                    peer = %peer,
                    "收到加密智能体帧但本端无该对端会话（对端可能已重启/会话已失效），帧已丢弃并主动重新握手"
                );
                // 对端可能刚重启/重新建链，本端还没有会话槽；只丢帧不会自愈（本端若
                // 没有后续出站，对端会持续把帧丢进「无会话」黑洞）。这里主动发起一次
                // 握手，让双方会话重新对齐。
                self.invalidate_stale_session(peer);
                if !self.pending.contains_key(&peer) {
                    if let Some(back) = self.start_initiator(peer, VecDeque::new()).await {
                        self.park_deferred(peer, back);
                    }
                }
                return;
            };
            let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
            decrypt_with_slots(
                &mut ps,
                header,
                &aad,
                ciphertext,
                &self.counters.decrypt_attempts,
            )
        };
        let Some(payload) = plaintext else {
            // D-P1-09：解密失败原先也是**静默丢弃**（远端已执行、回包丢失的现场）。
            self.counters.record_decrypt_failure();
            tracing::warn!(
                peer = %peer,
                "加密智能体帧解密失败（会话密钥与对端不一致），帧已丢弃并作废本地旧会话"
            );
            self.invalidate_stale_session(peer);
            return;
        };
        self.learn_peer_version(header);
        self.record_rx(peer, payload.len());
        self.notify_auth_rx(peer, header.counter);
        // 节点级 ACL（吊销产生的全协议无端口 Deny）同样约束 0x07 AgentRpcStream：
        // L3/L4 管 0x04，0x07 额外受节点级 Deny 与 PeerAdmissionGuard 约束。
        // 放在 AEAD 解密成功之后判定，避免无会话/伪造帧刷 ACL 拒绝计数；
        // `allows_agent_rpc` 内部已累加引擎 `denied` 计数，此处不重复计流量丢包指标。
        let agent_rpc_allowed = {
            let acl_guard = self.acl.read().unwrap_or_else(|e| e.into_inner());
            acl_guard
                .as_ref()
                .map(|engine| engine.allows_agent_rpc(peer, self.self_id))
                .unwrap_or(true)
        };
        if !agent_rpc_allowed {
            tracing::warn!(peer = %peer, "节点级 ACL 拒绝入站 0x07 智能体 RPC，帧已丢弃");
            return;
        }
        let item = InboundAgentRpc {
            peer,
            self_id: self.self_id,
            payload,
        };
        // 按帧类型分流：请求 → 被调用方；响应 → 调用方。
        let is_response = agent_frame_is_response(&item.payload);
        if is_response {
            if let Some(tx) = self.agent_responses.clone() {
                let _ = tx.try_deliver(item);
            }
        } else if let Some(tx) = self.agent_rx.clone() {
            let _ = tx.try_deliver(item);
        }
    }

    async fn on_data(&mut self, header: &Header, ciphertext: &[u8]) {
        if !header.flags.encrypted() {
            return;
        }
        let Ok(aad) = header.aad_bytes() else {
            return;
        };
        let peer = header.src;
        // D-P1-09：与 `on_agent_rpc` 同因同治——「无会话槽」与「解密失败」不再静默。
        let plaintext = {
            let Some(entry) = self.sessions.get(&peer) else {
                self.counters.record_session_missing();
                tracing::warn!(
                    peer = %peer,
                    "收到加密数据帧但本端无该对端会话（对端可能已重启/会话已失效），帧已丢弃并主动重新握手"
                );
                self.invalidate_stale_session(peer);
                if !self.pending.contains_key(&peer) {
                    if let Some(back) = self.start_initiator(peer, VecDeque::new()).await {
                        self.park_deferred(peer, back);
                    }
                }
                return;
            };
            let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
            decrypt_with_slots(
                &mut ps,
                header,
                &aad,
                ciphertext,
                &self.counters.decrypt_attempts,
            )
        };
        let Some(packet) = plaintext else {
            self.counters.record_decrypt_failure();
            tracing::warn!(
                peer = %peer,
                "加密数据帧解密失败（会话密钥与对端不一致），帧已丢弃并作废本地旧会话"
            );
            self.invalidate_stale_session(peer);
            return;
        };
        {
            self.learn_peer_version(header);
            self.record_rx(peer, packet.len());
            self.notify_auth_rx(peer, header.counter);
            // M7：版本化签名 ACL 在数据面真实执行（解密后、写 TUN 前）。
            // 未安装 ACL 时直通以兼容 M0–M6；安装后 Deny 包被真实丢弃并计数，
            // 绝不是「只在界面展示」。中继节点不解密，故 ACL 只在隧道两端执行。
            //
            // 热路径：直接在读锁保护下裁决，不克隆对端标签（`Vec<String>`）；
            // 未安装 ACL 时连标签表的读锁都不取。
            let decision = {
                let acl_guard = self.acl.read().unwrap_or_else(|e| e.into_inner());
                match acl_guard.as_ref() {
                    None => None,
                    // P0-5：仅采信签名 ACL 中背书的 PeerTags。
                    Some(engine) => Some(engine.check(&packet, peer, self.self_id)),
                }
            };
            if decision == Some(AclDecision::Deny) {
                tracing::debug!(peer = %peer, "ACL 拒绝入站包，已丢弃");
                return;
            }
        }
        // Phase G2：出口准入（出口节点才装配；mesh 内流量由实现直接放行）。
        // 读锁守卫在 `await` 之前释放（`RwLockReadGuard` 不能跨 `await` 持有可能导致 future 非 Send）。
        {
            let gate_guard = self.gate.read().unwrap_or_else(|e| e.into_inner());
            if let Some(gate) = gate_guard.as_ref() {
                if !gate.admit(peer, &packet) {
                    // 原因与计数由实现（ExitNodeRouter）负责；这里不再重复记日志。
                    return;
                }
            }
        }
        let _ = self.tun_tx.send(packet).await;
    }

    /// D-P1-09 自愈：作废本地与对端已经不一致的会话。
    ///
    /// 对端节点重启后会话状态清零，而本地仍握着旧会话 ⇒ 双方密钥材料不再匹配，
    /// 后续帧全部解密失败（原先静默丢弃 ⇒ 调用方只能等到 30s 超时，且必须重启
    /// 发起侧节点才能恢复）。这里删掉本地旧会话：**下一帧出站时**
    /// `on_agent_outbound` / `on_outbound` 会发现「无会话」，从而自动发起一次
    /// 新的握手（`start_initiator`），双方重新协商密钥后即可互通。
    ///
    /// 只删会话、不动 `pending`（正在进行的握手要让它跑完）与 `deferred`
    /// （排队帧不能丢）。
    fn invalidate_stale_session(&mut self, peer: NodeId) {
        if self.sessions.remove(&peer).is_some() {
            self.fast_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&peer);
            self.counters.record_session_reset();
            tracing::warn!(peer = %peer, "已作废本地过期会话，下一帧出站将自动重新握手（D-P1-09 自愈）");
        }
    }

    async fn on_init(&mut self, from: NodeId, noise: Vec<u8>) {
        // 破对称：双方同时发起时 NodeId 较小者保留发起方角色，较大者让位。
        if matches!(self.pending.get(&from), Some(Pending::Initiator { .. })) && self.self_id < from
        {
            return;
        }
        let Some(desc) = self.router.descriptor(from).await else {
            self.counters.record_handshake_rejected();
            tracing::debug!(peer = %from, reason = "descriptor-missing", "握手 Init 被拒");
            return;
        };
        let network_id = self.keys.network_id();
        let psk = self.keys.psk();
        let Ok(responder) = HandshakeResponder::new(&network_id, &psk, &self.tunnel) else {
            self.counters.record_handshake_rejected();
            tracing::debug!(peer = %from, reason = "responder-init-failed", "握手 Init 被拒");
            return;
        };
        // D7：响应方总是用 PQ 感知入口；发起方未宣告 PQ 时它等价于旧行为，
        // 不生成 ML-KEM 密钥、也不改变 Reply 的线上形状。
        let (msg2, transport, pq_decap) = match responder.respond_pq(&noise) {
            Ok(value) => value,
            Err(CryptoError::PostQuantum(reason)) => {
                self.counters.record_handshake_pq_failed();
                tracing::debug!(peer = %from, reason = %reason, "D7 PQ 载荷被拒");
                return;
            }
            Err(_) => {
                self.counters.record_handshake_noise_failed();
                tracing::debug!(peer = %from, reason = "noise-respond-failed", "握手 Init 被拒");
                return;
            }
        };
        // 身份绑定：Noise 认证的远端静态密钥须等于描述符隧道公钥，否则为冒充。
        if transport.remote_static() != Some(desc.tunnel_pubkey) {
            self.counters.record_handshake_rejected();
            tracing::debug!(peer = %from, reason = "identity-mismatch", "握手 Init 被拒");
            return;
        }
        // 保留我方让位前排队的出站包。
        let queued = match self.pending.remove(&from) {
            Some(Pending::Initiator { queued, .. }) => queued,
            _ => VecDeque::new(),
        };
        // 协商出 PQ 时用 `PqReply`：其 `noise` 字段走 MessagePack bin 编码，
        // 否则 1184B 的 ML-KEM 公钥按整数数组编码会超过 MAX_FRAME。
        let reply = if pq_decap.is_some() {
            HandshakeMsg::PqReply { noise: msg2 }
        } else {
            HandshakeMsg::Reply { noise: msg2 }
        };
        self.send_handshake(from, reply).await;
        self.pending.insert(
            from,
            Pending::Responder {
                transport,
                queued,
                started: Instant::now(),
                pq_decap,
            },
        );
        self.counters.record_handshake_responder_started();
    }

    async fn on_reply(&mut self, from: NodeId, noise: Vec<u8>) {
        if !matches!(self.pending.get(&from), Some(Pending::Initiator { .. })) {
            return;
        }
        let Some(Pending::Initiator { state, queued, .. }) = self.pending.remove(&from) else {
            return;
        };
        let (mut transport, kem_public) = match (*state).finish_pq(&noise) {
            Ok(value) => value,
            Err(CryptoError::PostQuantum(reason)) => {
                self.counters.record_handshake_pq_failed();
                tracing::debug!(peer = %from, reason = %reason, "D7 PQ 载荷被拒");
                self.park_deferred(from, queued);
                return;
            }
            Err(_) => {
                self.counters.record_handshake_noise_failed();
                tracing::debug!(peer = %from, reason = "noise-finish-failed", "握手 Reply 被拒");
                self.park_deferred(from, queued);
                return;
            }
        };
        let Some(desc) = self.router.descriptor(from).await else {
            self.counters.record_handshake_rejected();
            tracing::debug!(peer = %from, reason = "descriptor-missing", "握手 Reply 被拒");
            self.park_deferred(from, queued);
            return;
        };
        if transport.remote_static() != Some(desc.tunnel_pubkey) {
            self.counters.record_handshake_rejected();
            tracing::debug!(peer = %from, reason = "identity-mismatch", "握手 Reply 被拒");
            self.park_deferred(from, queued);
            return;
        }
        let network_id = self.keys.network_id();
        let offered_pq = kem_public.is_some();
        let material = if let Some(ek) = kem_public {
            // D7：对端接受了 PQ，必须走混合派生；任何失败都不得退回纯 X25519。
            initiator_key_material_hybrid(&mut transport, &ek, &network_id, self.self_id, from).map(
                |material| {
                    (
                        material.wire,
                        Some(material.ciphertext),
                        material.session,
                        material.key_confirm,
                    )
                },
            )
        } else {
            initiator_key_material_with_confirm(&mut transport)
                .map(|(wire, session, confirm)| (wire, None, session, confirm))
        };
        let Ok((wire, pq_ciphertext, session, key_confirm)) = material else {
            if offered_pq {
                self.counters.record_handshake_pq_failed();
            } else {
                self.counters.record_handshake_rejected();
            }
            tracing::debug!(peer = %from, reason = "key-material-failed", "握手 Reply 被拒");
            self.park_deferred(from, queued);
            return;
        };
        let hybrid = pq_ciphertext.is_some();
        self.send_handshake(
            from,
            HandshakeMsg::KeyMaterial {
                wire,
                pq_ciphertext,
            },
        )
        .await;
        // H2-2：紧跟着发密钥确认；旧节点的 `HandshakeMsg` 枚举里没有本变体，
        // 解码失败后丢帧即可 —— 会话此时已由 `KeyMaterial` 建好，互通不受影响。
        self.send_handshake(from, HandshakeMsg::Reply2 { key_confirm })
            .await;
        self.install_session(from, session);
        if hybrid {
            self.counters.record_handshake_pq_ok();
            tracing::debug!(peer = %from, "D7 混合握手完成（X25519 + ML-KEM-768）");
        } else {
            self.counters.record_handshake_pq_fallback();
        }
        self.flush_queue(from, queued).await;
    }

    /// H2-2：响应方校验 `Reply2`（本端已由 `KeyMaterial` 算出期望标签）。
    fn on_reply2(&mut self, from: NodeId, key_confirm: [u8; 32]) {
        let Some(expected) = self.deferred_confirm.remove(&from) else {
            // 没有对应的待确认握手（重放 / 旧节点 / 迟到）：只计数，不改会话。
            self.counters.record_key_confirmation(false);
            return;
        };
        // 标签本身是 BLAKE3 输出（不是密钥），并且需要与本地值逐字节等价才能通过；
        // 注意这里 *不能* 用普通 `==` 提前返回以外的语义差异 —— 比对失败不影响会话。
        let ok = expected == key_confirm;
        self.counters.record_key_confirmation(ok);
        if !ok {
            tracing::warn!(peer = %from, "H2-2 密钥确认不匹配：两端会话密钥派生不一致");
        }
    }

    async fn on_key_material(
        &mut self,
        from: NodeId,
        wire: Vec<u8>,
        pq_ciphertext: Option<Vec<u8>>,
    ) {
        if !matches!(self.pending.get(&from), Some(Pending::Responder { .. })) {
            return;
        }
        let Some(Pending::Responder {
            mut transport,
            queued,
            pq_decap,
            ..
        }) = self.pending.remove(&from)
        else {
            return;
        };
        let network_id = self.keys.network_id();
        let hybrid = pq_ciphertext.is_some();
        let negotiated = hybrid || pq_decap.is_some();
        let material = match (pq_ciphertext, pq_decap) {
            (Some(ct), Some(decap)) => responder_from_key_material_hybrid(
                &mut transport,
                &wire,
                &ct,
                &decap,
                &network_id,
                from,
                self.self_id,
            ),
            // 已协商 PQ 却收到旧格式：不能静默降级，否则主动剥离字段即可
            // 把会话拉回纯 X25519。
            (None, Some(_)) => {
                self.counters.record_handshake_pq_failed();
                tracing::warn!(peer = %from, "D7 已协商 PQ 但 KeyMaterial 缺少 ML-KEM 密文");
                self.park_deferred(from, queued);
                return;
            }
            // 未协商 PQ 却带密文：同样拒绝，防止双方状态机分叉。
            (Some(_), None) => {
                self.counters.record_handshake_pq_failed();
                tracing::warn!(peer = %from, "D7 未协商 PQ 却收到 ML-KEM 密文");
                self.park_deferred(from, queued);
                return;
            }
            (None, None) => responder_from_key_material_with_confirm(&mut transport, &wire),
        };
        let Ok((session, expected_confirm)) = material else {
            if negotiated {
                self.counters.record_handshake_pq_failed();
            } else {
                self.counters.record_handshake_rejected();
            }
            self.park_deferred(from, queued);
            return;
        };
        self.deferred_confirm.insert(from, expected_confirm);
        self.install_session(from, session);
        if hybrid {
            self.counters.record_handshake_pq_ok();
            tracing::debug!(peer = %from, "D7 混合握手完成（X25519 + ML-KEM-768）");
        } else {
            self.counters.record_handshake_pq_fallback();
        }
        self.flush_queue(from, queued).await;
    }

    fn install_session(&mut self, peer: NodeId, session: Session) {
        // 握手成功计数（P2.6b 观测：区分「握手未完成」与「没发包」）。
        self.counters.record_handshake_ok();
        let version = self.outbound_version(peer);
        if let Some(entry) = self.sessions.get(&peer) {
            // H2：分配新 slot（环形），保留旧会话在原槽位以便乱序帧解密。
            let mut ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
            let new_slot = (ps.current_slot + 1) % 16;
            ps.slots[new_slot as usize] = Some((session, Instant::now()));
            ps.current_slot = new_slot;
            entry.version.store(version, Ordering::Relaxed);
        } else {
            let mut slots: [Option<(mobihop_crypto::session::Session, Instant)>; 16] =
                std::array::from_fn(|_| None);
            slots[0] = Some((session, Instant::now()));
            let entry = Arc::new(FastPeerEntry {
                session: StdMutex::new(PeerSession {
                    slots,
                    current_slot: 0,
                }),
                version: AtomicU8::new(version),
            });
            self.sessions.insert(peer, entry.clone());
            self.fast_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(peer, entry);
        }
    }

    async fn flush_queue(&mut self, dst: NodeId, queued: VecDeque<QueuedPayload>) {
        for item in queued {
            match item {
                QueuedPayload::Data(packet) => self.encrypt_send(dst, packet).await,
                QueuedPayload::Agent(payload) => self.encrypt_send_agent(dst, payload).await,
            }
        }
    }

    /// N3：摘除单个对端的会话状态（会话、半开握手、排队载荷、线速记录）。
    fn drop_session(&mut self, peer: NodeId) {
        self.sessions.remove(&peer);
        self.fast_sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&peer);
        self.pending.remove(&peer);
        self.deferred.remove(&peer);
        self.deferred_confirm.remove(&peer);
        self.peer_version.remove(&peer);
    }

    async fn on_tick(&mut self) {
        // 配置热加载：网络名 / 入网凭据变化后代次递增，旧会话与半开握手全部失效，
        // 下一帧出站会按新密钥重新握手（不重启进程、不重置路由链路）。
        let generation = self.keys.generation();
        if generation != self.seen_generation {
            self.seen_generation = generation;
            self.sessions.clear();
            self.fast_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.pending.clear();
            self.deferred.clear();
            self.deferred_confirm.clear();
            tracing::info!(generation, "网络密钥已更新：旧会话已清理，将重新握手");
        }
        let now = Instant::now();
        let mut retries: Vec<(NodeId, Vec<u8>)> = Vec::new();
        let mut abandoned: Vec<NodeId> = Vec::new();
        for (peer, pending) in self.pending.iter_mut() {
            match pending {
                Pending::Initiator {
                    msg1,
                    attempts,
                    last,
                    created,
                    ..
                } => {
                    match initiator_tick(
                        now.duration_since(*last),
                        now.duration_since(*created),
                        *attempts,
                    ) {
                        InitiatorTick::Wait => {}
                        InitiatorTick::Abandon => abandoned.push(*peer),
                        InitiatorTick::Retry => {
                            // 只推进节拍；**attempts 在真的发出去之后才自增**
                            // （无路由的无效尝试不得消耗额度 —— P2.9）。
                            *last = now;
                            retries.push((*peer, msg1.clone()));
                        }
                    }
                }
                Pending::Responder { started, .. } => {
                    if now.duration_since(*started) >= RESPONDER_TIMEOUT {
                        abandoned.push(*peer);
                    }
                }
            }
        }
        for (peer, msg1) in retries {
            // H2（ADR-0016 策略 A 的回落）：第一次 Init 用 v2 发，重试时如果**从没收到
            // 过该对端的任何帧**，说明对面很可能是尚未升级的旧节点（它会在头部版本
            // 校验处丢掉 v2 帧，连负载都不解析），这轮改成 v1 发。
            self.peer_version
                .entry(peer)
                .or_insert(mobihop_proto::LEGACY_VERSION);
            let sent = self
                .send_handshake(peer, HandshakeMsg::Init { noise: msg1 })
                .await;
            if sent {
                if let Some(Pending::Initiator { attempts, .. }) = self.pending.get_mut(&peer) {
                    *attempts = attempts.saturating_add(1);
                }
            }
        }
        for peer in abandoned {
            // H0-4：握手放弃（重试耗尽 / 响应方超时）时，**pending 队列里的帧不能随
            // pending.remove 一起消失**（那会是静默丢包）。把它们转入保帧队列，
            // 由 `retry_deferred` 每 tick 重试；只有溢出才丢并计 `rekey_deferred_dropped`。
            if let Some(pending) = self.pending.remove(&peer) {
                let queued = match pending {
                    Pending::Initiator { queued, .. } => queued,
                    Pending::Responder { queued, .. } => queued,
                };
                self.park_deferred(peer, queued);
            }
            // 放弃一次握手（重试耗尽 / 响应方超时）——计数供排障
            // 「有路由但会话没建」时区分「握手未完成」与「根本没发包」。
            self.counters.record_handshake_timeout();
        }
        // H0-4：保帧队列重试（描述符收敛后自动转成握手，不丢帧）。
        self.retry_deferred().await;
        // 当前 pending 深度快照（每 tick 刷新一次，代价一次原子 store）。
        self.counters.record_pending(self.pending.len());
        for entry in self.sessions.values() {
            entry
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain_expired(now);
        }
    }

    /// H0-4：密钥耗尽后的处置 —— **绝不静默丢帧**。
    ///
    /// 三条分支：
    /// 1. 已有握手在飞（旧会话仍在服务）⇒ 排进它的队列，握手完成后按新会话重发；
    /// 2. 能起握手 ⇒ 立即起，帧随初始队列走；
    /// 3. 起不了（描述符未收敛 / 密钥材料构造失败）⇒ 进**保帧队列**，每 tick 重试。
    ///
    /// 唯一可能丢的地方是队列溢出（每对端 `QUEUE_CAP`），那时计
    /// `rekey_deferred_dropped`，不会静默。
    async fn rekey_or_defer(&mut self, dst: NodeId, payload: QueuedPayload) {
        if let Some(Pending::Initiator { queued, .. }) | Some(Pending::Responder { queued, .. }) =
            self.pending.get_mut(&dst)
        {
            Self::push_or_count_drop(queued, payload, &self.counters);
            return;
        }
        if let Some(back) = self.start_initiator(dst, VecDeque::from([payload])).await {
            self.park_deferred(dst, back);
        }
    }

    /// 把暂时发不出去的帧放进保帧队列（每对端上限 `QUEUE_CAP`）并刷新计数。
    fn park_deferred(&mut self, dst: NodeId, mut queued: VecDeque<QueuedPayload>) {
        let entry = self.deferred.entry(dst).or_default();
        for payload in queued.drain(..) {
            Self::push_or_count_drop(entry, payload, &self.counters);
        }
        self.refresh_deferred_gauge();
    }

    /// 有界入队：满了丢最旧的一帧并**计数**（与 `push_bounded` 的静默丢区别在此）。
    fn push_or_count_drop(
        queue: &mut VecDeque<QueuedPayload>,
        payload: QueuedPayload,
        counters: &TrafficCounters,
    ) {
        if queue.len() >= QUEUE_CAP {
            queue.pop_front();
            counters.record_rekey_deferred_drop();
        }
        queue.push_back(payload);
    }

    fn refresh_deferred_gauge(&self) {
        let parked: usize = self.deferred.values().map(VecDeque::len).sum();
        self.counters.record_rekey_deferred(parked);
    }

    /// H0-4：每个 tick 重试保帧队列；仍发不出去就原样留着（不丢）。
    async fn retry_deferred(&mut self) {
        if self.deferred.is_empty() {
            return;
        }
        let ids: Vec<NodeId> = self.deferred.keys().copied().collect();
        for dst in ids {
            // 已有握手在飞：它的队列会带着帧走，这里不要抢。
            if self.pending.contains_key(&dst) {
                continue;
            }
            let Some(queued) = self.deferred.remove(&dst) else {
                continue;
            };
            if let Some(back) = self.start_initiator(dst, queued).await {
                self.deferred.insert(dst, back);
            }
        }
        self.refresh_deferred_gauge();
    }

    /// H2（ADR-0016）：向该对端发帧时使用的线速版本。
    ///
    /// 已知对端版本就以它为准；未知则先试当前版本（`0x02`）。
    fn outbound_version(&self, dst: NodeId) -> u8 {
        self.peer_version
            .get(&dst)
            .copied()
            .unwrap_or(mobihop_proto::VERSION)
    }

    /// H2：从**通过认证/成功解析**的入站帧学习对端版本。
    ///
    /// 只在帧真的被接受时调用：伪造帧不能把通信降级到 v1。
    fn learn_peer_version(&mut self, header: &Header) {
        if header.version == mobihop_proto::VERSION
            || header.version == mobihop_proto::LEGACY_VERSION
        {
            self.peer_version.insert(header.src, header.version);
            if let Some(entry) = self.sessions.get(&header.src) {
                entry.version.store(header.version, Ordering::Relaxed);
            }
        }
    }

    fn session_infos(&self) -> Vec<PeerSessionInfo> {
        self.sessions
            .iter()
            .map(|(id, entry)| {
                let ps = entry.session.lock().unwrap_or_else(|e| e.into_inner());
                PeerSessionInfo {
                    node_id: *id,
                    epoch_id: ps.current().epoch_id(),
                    send_counter: ps.current().send_counter(),
                }
            })
            .collect()
    }
}

/// H2：按 `header.key_slot()` 命中会话槽位解密。
///
/// 顺序：
/// - v2 帧（`header.version == VERSION`）：① `header.key_slot()` 指向的槽（O(1)，
///   双方槽位同步时一帧一次尝试）→ ② 当前槽 → ③ 剩余槽位扫描；
/// - v1 帧（降级对端，`key_meta` 恒为 0）：① 当前槽 → ② `key_slot` → ③ 扫描，
///   否则「永远指向槽 0」会让跨槽会话的每帧白试一次 AEAD。
///
/// 每次真正的 AEAD 解密都会让 `attempts` +1，因此 `attempts ≈ rx_packets`
/// 就是「槽位命中正常」的机器可验证判据（H2-1 验收）。
///
/// 返回 `Bytes`：原地解密后直接 `freeze`（零拷贝）交给 TUN / 智能体通道；
/// 旧实现 `BytesMut::from(ciphertext)` 再 `to_vec()` 再 `Bytes::from`，每包要拷贝两次。
fn decrypt_with_slots(
    ps: &mut PeerSession,
    header: &Header,
    aad: &[u8],
    ciphertext: &[u8],
    attempts: &AtomicU64,
) -> Option<Bytes> {
    let try_slot = |session: &mut Session, attempts: &AtomicU64| -> Option<Bytes> {
        attempts.fetch_add(1, Ordering::Relaxed);
        let mut buf = BytesMut::from(ciphertext);
        session.decrypt_into(header.counter, aad, &mut buf).ok()?;
        // `decrypt_into` 已把 `buf` 截断为明文；`freeze` 复用同一块内存，不再拷贝。
        Some(buf.freeze())
    };

    let wanted = header.key_slot();
    // v2 先按头里的槽位命中；v1 对端的头里恒为 0，先试当前槽才不浪费一次尝试。
    if header.version == mobihop_proto::VERSION {
        if let Some(session) = ps.slot_mut(wanted) {
            if let Some(out) = try_slot(session, attempts) {
                return Some(out);
            }
        }
        if wanted != ps.current_slot {
            if let Some(out) = try_slot(ps.current_mut(), attempts) {
                return Some(out);
            }
        }
    } else {
        if let Some(out) = try_slot(ps.current_mut(), attempts) {
            return Some(out);
        }
        if wanted != ps.current_slot {
            if let Some(session) = ps.slot_mut(wanted) {
                if let Some(out) = try_slot(session, attempts) {
                    return Some(out);
                }
            }
        }
    }
    // ③ 最后扫描剩余槽位（排水期乱序帧）。
    for i in 0..16usize {
        if i == ps.current_slot as usize || i == wanted as usize {
            continue;
        }
        if let Some(session) = ps.slot_mut(i as u8) {
            if let Some(out) = try_slot(session, attempts) {
                return Some(out);
            }
        }
    }
    None
}

fn push_bounded(queue: &mut VecDeque<QueuedPayload>, payload: QueuedPayload) {
    if queue.len() >= QUEUE_CAP {
        queue.pop_front();
    }
    queue.push_back(payload);
}

#[cfg(test)]
mod h0_4_tests {
    //! H0-4：密钥耗尽必须被单独识别（→ rekey），不能混进普通丢包。
    //!
    //! 端到端「计数到顶 → 强制 rekey」需要把某个会话的计数器推到 2³²，
    //! 那是 crypto crate 的 `#[cfg(test)]` 注入口（跨 crate 不可见）；
    //! 这里锁定数据面这一侧的契约：分类映射与计数上报。

    use super::*;

    #[test]
    fn crypto_exhaustion_is_classified_separately_from_other_failures() {
        assert_eq!(
            SealError::from(CryptoError::KeyExhausted),
            SealError::KeyExhausted,
            "密钥耗尽必须映射为 KeyExhausted（调用方据此触发 rekey）"
        );
        for other in [
            CryptoError::Encrypt,
            CryptoError::Decrypt,
            CryptoError::Replay,
            CryptoError::Signature,
            CryptoError::NotEstablished,
            CryptoError::PeerMismatch,
            CryptoError::KeyLength(16),
            CryptoError::Handshake("x".into()),
        ] {
            assert_eq!(
                SealError::from(other),
                SealError::Failed,
                "其它加密错误不得被当成密钥耗尽"
            );
        }
    }

    /// H2-2：`Reply2` 密钥确认的三种结果（命中 / 不匹配 / 无对应握手）。
    #[tokio::test]
    async fn reply2_confirmation_is_verified_and_counted() {
        let mut actor = test_actor().await;
        let peer = NodeId([0x11; 8]);
        let expected = mobihop_crypto::session::key_confirmation(&[7u8; 32]);

        // 不匹配：让人不放心的值必须被判为失败（且不改会话）。
        actor.deferred_confirm.insert(peer, expected);
        actor.on_reply2(peer, [0u8; 32]);
        assert_eq!(actor.counters.snapshot().handshake_key_mismatch, 1);
        assert_eq!(actor.counters.snapshot().handshake_key_confirmed, 0);
        assert!(
            !actor.deferred_confirm.contains_key(&peer),
            "确认只消费一次，无论结果"
        );

        // 命中：同一 data_key 的标签必须被接受。
        actor.deferred_confirm.insert(peer, expected);
        actor.on_reply2(peer, expected);
        assert_eq!(actor.counters.snapshot().handshake_key_confirmed, 1);
        assert_eq!(actor.counters.snapshot().handshake_key_mismatch, 1);

        // 无对应握手（旧节点 / 重放 / 迟到）：只计数，不 panic、不改会话。
        actor.on_reply2(peer, expected);
        assert_eq!(actor.counters.snapshot().handshake_key_mismatch, 2);
    }

    /// H2：对端版本以「已接受的入站帧」为准，并直接决定出站帧的线速版本。
    #[tokio::test]
    async fn peer_version_is_learned_from_accepted_frames() {
        let mut actor = test_actor().await;
        let peer = NodeId([0x33; 8]);
        assert_eq!(
            actor.outbound_version(peer),
            mobihop_proto::VERSION,
            "未知对端先试 v2（新节点占多数，且重试会回落）"
        );
        let header = Header::new(MessageType::Data, peer, actor.self_id, 0, 0)
            .with_version(mobihop_proto::LEGACY_VERSION);
        actor.learn_peer_version(&header);
        assert_eq!(
            actor.outbound_version(peer),
            mobihop_proto::LEGACY_VERSION,
            "旧对端只能收 v1（它会在头部版本校验处丢掉 v2）"
        );

        // 对端升级后（开始发 v2）立即跟随，不再需要重试回落。
        let header = Header::new(MessageType::Data, peer, actor.self_id, 0, 0);
        actor.learn_peer_version(&header);
        assert_eq!(actor.outbound_version(peer), mobihop_proto::VERSION);
    }

    /// H0-4：描述符缺失时帧进保帧队列，tick 重试也**不会**丢；只有溢出才丢且计数。
    #[tokio::test]
    async fn key_exhausted_frames_are_kept_until_a_descriptor_arrives() {
        let mut actor = test_actor().await;
        let dst = NodeId([0x42; 8]);
        let frame = |tag: u8| QueuedPayload::Data(Bytes::from(vec![tag; 8]));

        actor.park_deferred(dst, VecDeque::from([frame(1)]));
        assert_eq!(actor.deferred[&dst].len(), 1);
        assert_eq!(actor.counters.snapshot().rekey_deferred, 1);

        // 未经描述符：重试后帧仍在（不静默丢）。
        actor.retry_deferred().await;
        assert_eq!(actor.deferred[&dst].len(), 1, "描述符缺失时必须保帧");
        assert_eq!(actor.counters.snapshot().rekey_deferred, 1);
        assert_eq!(
            actor.counters.snapshot().rekey_deferred_dropped,
            0,
            "保帧不得被计入丢弃"
        );

        // 溢出：每对端上限 QUEUE_CAP，多余的最旧帧被丢且计数。
        actor.park_deferred(dst, VecDeque::from([frame(2), frame(3)]));
        assert_eq!(actor.deferred[&dst].len(), 3);
        let overflow = 5;
        let mut more = VecDeque::new();
        for i in 0..(QUEUE_CAP + overflow) {
            more.push_back(frame(i as u8));
        }
        actor.park_deferred(dst, more);
        assert_eq!(actor.deferred[&dst].len(), QUEUE_CAP, "保帧队列必须封顶");
        // 原有 3 帧 + 新塞 69 帧，容量 64 ⇒ 丢最旧的 8 帧。
        assert_eq!(
            actor.counters.snapshot().rekey_deferred_dropped,
            (overflow + 3) as u64,
            "溢出必须逐帧计数（这是本路径唯一的丢失）"
        );
    }

    /// 构造一个最小 Actor（无会话、无 pending、无描述符），用于保帧队列测试。
    pub(super) async fn test_actor() -> Actor {
        let (router, _data_rx) = Router::new(
            mobihop_crypto::identity::IdentityKey::generate(),
            TunnelKey::generate(),
        )
        .unwrap();
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let keys = Arc::new(SessionKeys::new([1u8; 32], [2u8; 32]));
        Actor {
            self_id: NodeId([0xEE; 8]),
            tunnel: TunnelKey::generate(),
            keys,
            seen_generation: 0,
            router,
            tun_tx,
            sessions: HashMap::new(),
            fast_sessions: Arc::new(RwLock::new(HashMap::new())),
            pending: HashMap::new(),
            deferred: HashMap::new(),
            deferred_confirm: HashMap::new(),
            peer_version: HashMap::new(),
            counters: Arc::new(TrafficCounters::default()),
            peer_counters: HashMap::new(),
            acl: Arc::new(RwLock::new(None)),
            gate: Arc::new(RwLock::new(None)),
            auth_rx_observer: Arc::new(RwLock::new(None)),
            agent_rx: None,
            agent_responses: None,
        }
    }

    #[test]
    fn forced_rekey_is_counted_in_the_traffic_snapshot() {
        let counters = TrafficCounters::default();
        assert_eq!(counters.snapshot().rekey_exhausted, 0);
        counters.record_rekey_exhausted();
        counters.record_rekey_exhausted();
        assert_eq!(counters.snapshot().rekey_exhausted, 2);
        assert_eq!(
            counters.snapshot().queue_dropped,
            0,
            "强制 rekey 不得被记成丢包"
        );
    }
}

/// H2-1：槽位命中 / 排水兼容的单测（同 crate 可见，无需公开可注入入口）。
#[cfg(test)]
mod h2_slots_tests {
    use super::*;
    use mobihop_crypto::session::{Role, Session};

    fn key(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn peer_session() -> PeerSession {
        let mut slots: [Option<(Session, Instant)>; 16] = std::array::from_fn(|_| None);
        slots[0] = Some((
            Session::from_data_key(&key(0), 0, Role::Responder),
            Instant::now(),
        ));
        PeerSession {
            slots,
            current_slot: 0,
        }
    }

    /// 发送方：用 `key_meta` 对应的 data_key 加密一帧（`key_meta = slot << 4`）。
    fn seal(key_meta: u8, epoch: u32, n: u8, payload: &[u8]) -> (Header, Vec<u8>) {
        seal_ver(mobihop_proto::VERSION, key_meta, epoch, n, payload)
    }

    fn seal_ver(version: u8, key_meta: u8, epoch: u32, n: u8, payload: &[u8]) -> (Header, Vec<u8>) {
        let mut s = Session::from_data_key(&key(n), epoch, Role::Initiator);
        let counter = s.send_counter();
        let ct_len = payload.len() + 16;
        let header = Header::new(
            MessageType::Data,
            NodeId([2; 8]),
            NodeId([1; 8]),
            counter,
            ct_len as u16,
        )
        .with_flags(Flags::empty().with_encrypted(true))
        .with_version(version)
        .with_key_meta(key_meta);
        let aad = header.aad_bytes().unwrap();
        let (_, ct) = s.encrypt(&aad, payload).unwrap();
        (header, ct)
    }

    #[test]
    fn five_rekeys_out_of_order_decrypt_with_one_attempt_per_frame() {
        let mut ps = peer_session();
        // 5 次 rekey：槽 1..=5，各自不同 data_key / epoch。
        for n in 1..=5u8 {
            let new_slot = (ps.current_slot + 1) % 16;
            ps.slots[new_slot as usize] = Some((
                Session::from_data_key(&key(n), n as u32, Role::Responder),
                Instant::now(),
            ));
            ps.current_slot = new_slot;
        }
        assert_eq!(ps.current_slot, 5);

        // 乱序：先旧槽再新槽，故意全部逆序。
        let frames: Vec<_> = (0..=5u8)
            .rev()
            .map(|n| seal(n << 4, n as u32, n, b"h2"))
            .collect();
        let attempts = AtomicU64::new(0);
        for (header, ct) in &frames {
            let aad = header.aad_bytes().unwrap();
            let got = decrypt_with_slots(&mut ps, header, &aad, ct, &attempts);
            assert_eq!(
                got.as_deref(),
                Some(b"h2".as_slice()),
                "槽 {} 必须能解密",
                header.key_slot()
            );
        }
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            frames.len() as u64,
            "槽位命中时每帧只能尝试一次 AEAD"
        );
    }

    #[test]
    fn wrong_slot_falls_back_to_full_scan() {
        // 旧对端不写 key_meta（slot=0）但实际用槽 3 的会话加密 ⇒ 回退扫描仍能解开。
        let mut ps = peer_session();
        ps.slots[3] = Some((
            Session::from_data_key(&key(9), 9, Role::Responder),
            Instant::now(),
        ));
        ps.current_slot = 3;
        // 模拟 v1 对端：头里不写槽位（`key_meta = 0`），AAD 也按 0 计算。
        let (header, ct) = seal_ver(mobihop_proto::LEGACY_VERSION, 0, 9, 9, b"legacy");
        let aad = header.aad_bytes().unwrap();
        let attempts = AtomicU64::new(0);
        let got = decrypt_with_slots(&mut ps, &header, &aad, &ct, &attempts);
        assert_eq!(got.as_deref(), Some(b"legacy".as_slice()));
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            1,
            "v1 帧必须先在当前槽命中（头里的槽位恒为 0，先试它等于白费一次 AEAD）"
        );
    }

    #[test]
    fn outbound_version_downgrades_for_v1_peers() {
        // 向已确认为 v1 的对端发帧：版本 0x01、buf[5]=0（旧节点才解码得开）。
        let mut ps = peer_session();
        ps.current_slot = 3;
        ps.slots[3] = Some((
            Session::from_data_key(&key(5), 5, Role::Initiator),
            Instant::now(),
        ));
        let frame = Actor::seal_outbound(
            &mut ps,
            mobihop_proto::LEGACY_VERSION,
            MessageType::Data,
            NodeId([1; 8]),
            NodeId([2; 8]),
            b"legacy",
        )
        .unwrap();
        let (header, _) = mobihop_proto::decode_frame(&frame).unwrap();
        assert_eq!(header.version, mobihop_proto::LEGACY_VERSION);
        assert_eq!(header.key_meta, 0, "v1 对端必须看到 key_meta = 0");

        // 向 v2 对端：带上当前槽位，供对端 O(1) 命中。
        let frame = Actor::seal_outbound(
            &mut ps,
            mobihop_proto::VERSION,
            MessageType::Data,
            NodeId([1; 8]),
            NodeId([2; 8]),
            b"v2",
        )
        .unwrap();
        let (header, _) = mobihop_proto::decode_frame(&frame).unwrap();
        assert_eq!(header.version, mobihop_proto::VERSION);
        assert_eq!(header.key_slot(), 3, "v2 必须带上真实槽位");
    }

    #[test]
    fn drain_expired_keeps_current_slot() {
        let mut ps = peer_session();
        // 把槽 1 的时间回拨到 REKEY_DRAIN 之前。
        ps.slots[1] = Some((
            Session::from_data_key(&key(1), 1, Role::Initiator),
            Instant::now(),
        ));
        let later = Instant::now() + REKEY_DRAIN;
        ps.drain_expired(later);
        assert!(ps.slot(0).is_some(), "当前槽永不排水");
        assert!(ps.slot(1).is_none(), "超时槽必须被清掉");
    }
}

#[doc(hidden)]
pub fn make_peer_session_for_test() -> PeerSession {
    let data_key = [0x42u8; 32];
    let mut slots: [Option<(mobihop_crypto::session::Session, std::time::Instant)>; 16] =
        std::array::from_fn(|_| None);
    slots[0] = Some((
        mobihop_crypto::session::Session::from_data_key(
            &data_key,
            0,
            mobihop_crypto::session::Role::Initiator,
        ),
        std::time::Instant::now(),
    ));
    PeerSession {
        slots,
        current_slot: 0,
    }
}

#[doc(hidden)]
/// 供集成测试（分配回归）直接调用入站槽位解密路径。
pub fn decrypt_inbound_for_test(
    ps: &mut PeerSession,
    header: &Header,
    aad: &[u8],
    ciphertext: &[u8],
    attempts: &AtomicU64,
) -> Option<Bytes> {
    decrypt_with_slots(ps, header, aad, ciphertext, attempts)
}

#[doc(hidden)]
pub fn seal_outbound_for_test(
    ps: &mut PeerSession,
    msg_type: MessageType,
    self_id: NodeId,
    dst: NodeId,
    payload: &[u8],
) -> Result<Bytes, SealError> {
    Actor::seal_outbound(ps, mobihop_proto::VERSION, msg_type, self_id, dst, payload)
}

#[doc(hidden)]
pub fn seal_outbound_old_for_test(
    ps: &mut PeerSession,
    msg_type: MessageType,
    self_id: NodeId,
    dst: NodeId,
    payload: &[u8],
) -> Result<Bytes, SealError> {
    let ct_len = payload.len() + 16;
    if ct_len > MAX_FRAME {
        return Err(SealError::TooLarge);
    }
    let counter = ps.current().send_counter();
    let key_meta = ps.current_slot << 4;
    let header = Header::new(msg_type, self_id, dst, counter, ct_len as u16)
        .with_flags(Flags::empty().with_encrypted(true))
        .with_key_meta(key_meta);
    let aad = header.aad_bytes().map_err(|_| SealError::Failed)?;
    let (_, ciphertext) = ps
        .current_mut()
        .encrypt(&aad, payload)
        .map_err(|e| match e {
            mobihop_crypto::CryptoError::KeyExhausted => SealError::KeyExhausted,
            _ => SealError::Failed,
        })?;
    let mut buf = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    encode_frame(&header, &ciphertext, &mut buf).map_err(|_| SealError::Failed)?;
    Ok(Bytes::from(buf))
}

#[cfg(test)]
mod per_peer_traffic_tests {
    use super::*;

    #[test]
    fn traffic_counters_track_per_peer_and_global_consistently() {
        let counters = TrafficCounters::default();
        let a = NodeId([0x0a; 8]);
        let b = NodeId([0x0b; 8]);
        let ca = counters.peer_counter(a);
        let cb = counters.peer_counter(b);
        counters.record_tx_with(&ca, 1200);
        counters.record_rx_with(&ca, 400);
        counters.record_tx_with(&cb, 800);
        counters.record_rx_with(&cb, 1600);

        let snap = counters.snapshot();
        assert_eq!(snap.tx_bytes, 2000);
        assert_eq!(snap.rx_bytes, 2000);
        assert_eq!(snap.tx_packets, 2);
        assert_eq!(snap.rx_packets, 2);

        let per = counters.per_peer_traffic();
        assert_eq!(per.get(&a), Some(&(1200, 400)));
        assert_eq!(per.get(&b), Some(&(800, 1600)));
    }

    #[tokio::test]
    async fn oversized_outbound_packet_records_session_rejected_drop() {
        let idx = crate::engine::DropReason::SessionRejected as usize;
        let before = crate::engine::drop_counters()[idx];
        let (router, _) = mobihop_routing::router::Router::new(
            mobihop_crypto::identity::IdentityKey::generate(),
            mobihop_crypto::identity::TunnelKey::generate(),
        )
        .unwrap();
        let (tun_tx, _tun_rx) = mpsc::channel(4);
        let mgr = SessionManager::spawn(
            router,
            mobihop_crypto::identity::TunnelKey::generate(),
            [0u8; 32],
            [0u8; 32],
            tun_tx,
        );
        let oversized = Bytes::from(vec![0x45u8; MAX_PLAINTEXT + 1]);
        mgr.outbound(NodeId([0x02; 8]), oversized.clone()).await;
        let mut after_single = before;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            after_single = crate::engine::drop_counters()[idx];
            if after_single > before {
                break;
            }
        }
        assert!(after_single > before, "单包超长必须计入 session_rejected");

        mgr.outbound_batch(vec![(NodeId([0x02; 8]), oversized)])
            .await;
        let mut after_batch = after_single;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            after_batch = crate::engine::drop_counters()[idx];
            if after_batch > after_single {
                break;
            }
        }
        assert!(
            after_batch > after_single,
            "批量超长包必须计入 session_rejected"
        );
    }
}

#[cfg(test)]
mod agent_backpressure_and_acl_tests {
    use super::*;
    use mobihop_crypto::identity::IdentityKey;
    use mobihop_crypto::session::Role;
    use mobihop_crypto::sign_acl;
    use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule};

    fn bare_manager(cap: usize) -> (SessionManager, mpsc::Receiver<Event>) {
        let (router, _data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let (tx, rx) = mpsc::channel(cap);
        let (tun_tx, _tun_rx) = mpsc::channel(4);
        let mgr = SessionManager {
            self_id: router.self_id(),
            tx,
            tun_tx,
            router,
            counters: Arc::new(TrafficCounters::default()),
            fast_sessions: Arc::new(RwLock::new(HashMap::new())),
            acl: Arc::new(RwLock::new(None)),
            keys: Arc::new(SessionKeys::new([1u8; 32], [2u8; 32])),
            acl_ceiling: Arc::new(RwLock::new(AclCeiling::PERMISSIVE)),
            acl_expected_issuer: Arc::new(RwLock::new(None)),
            gate: Arc::new(RwLock::new(None)),
            auth_rx_observer: Arc::new(RwLock::new(None)),
        };
        (mgr, rx)
    }

    #[tokio::test]
    async fn agent_send_raw_reports_queue_full_closed_and_oversize() {
        let (mgr, mut rx) = bare_manager(1);
        let dst = NodeId([0x11; 8]);
        assert!(mgr
            .agent_send_raw(dst, Bytes::from_static(b"first"))
            .is_ok());

        let before = mgr.counters.snapshot().queue_dropped;
        let err = mgr
            .agent_send_raw(dst, Bytes::from_static(b"second"))
            .expect_err("队列满时必须返回 Err 而不是假成功");
        assert!(err.contains("满"), "错误原因应说明队列满: {err}");
        assert_eq!(mgr.counters.snapshot().queue_dropped, before + 1);

        let oversize = Bytes::from(vec![0u8; MAX_PLAINTEXT + 1]);
        assert_eq!(
            mgr.agent_send_raw(dst, oversize).unwrap_err(),
            "agent_payload_too_large"
        );
        assert_eq!(mgr.counters.snapshot().queue_dropped, before + 1);

        assert!(rx.try_recv().is_ok(), "预填帧仍在队列中");
        drop(rx);
        let err_closed = mgr
            .agent_send_raw(dst, Bytes::from_static(b"after-close"))
            .expect_err("事件循环关闭后必须返回 Err");
        assert!(err_closed.contains("关闭"), "{err_closed}");
    }

    #[tokio::test]
    async fn agent_send_raw_reliable_times_out_then_delivers_after_space_frees() {
        let (mgr, mut rx) = bare_manager(1);
        let dst = NodeId([0x12; 8]);
        assert!(mgr
            .agent_send_raw_reliable(dst, b"first".to_vec(), 100)
            .await
            .is_ok());

        let before_blocked = mgr.counters.snapshot().queue_blocked;
        let err = mgr
            .agent_send_raw_reliable(dst, b"second".to_vec(), 25)
            .await
            .expect_err("满队列且无人消费必须在超时后报错");
        assert!(err.contains("超时"), "{err}");
        assert_eq!(mgr.counters.snapshot().queue_blocked, before_blocked + 1);

        // 腾出一个空位后，背压发送应成功且载荷不丢。
        assert!(rx.recv().await.is_some());
        mgr.agent_send_raw_reliable(dst, b"after-space".to_vec(), 1_000)
            .await
            .expect("腾出空位后应入队成功");
        match rx.recv().await {
            Some(Event::AgentOutbound {
                dst: got_dst,
                payload,
            }) => {
                assert_eq!(got_dst, dst);
                assert_eq!(payload.as_ref(), b"after-space");
            }
            _ => panic!("应收到 AgentOutbound 事件"),
        }

        let before = mgr.counters.snapshot().queue_blocked;
        assert_eq!(
            mgr.agent_send_raw_reliable(dst, vec![0u8; MAX_PLAINTEXT + 1], 1_000)
                .await
                .unwrap_err(),
            "agent_payload_too_large"
        );
        assert_eq!(mgr.counters.snapshot().queue_blocked, before);

        drop(rx);
        assert!(mgr
            .agent_send_raw_reliable(dst, b"closed".to_vec(), 100)
            .await
            .is_err());
    }

    fn signed_acl(issuer: &IdentityKey, rules: Vec<AclRule>) -> SignedAcl {
        let mut acl = SignedAcl {
            version: 1,
            network_id: [7u8; 32],
            issued_at_ms: 1_000,
            default_action: AclAction::Deny,
            rules,
            peer_tags: Vec::new(),
            issuer_pubkey: [0u8; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
        };
        sign_acl(issuer, &mut acl).unwrap();
        acl
    }

    fn rule(src: AclEndpoint, protocol: AclProtocol, dst_port: Option<u16>) -> AclRule {
        AclRule {
            priority: 0,
            action: AclAction::Deny,
            src,
            dst: AclEndpoint::Any,
            protocol,
            dst_port,
            src_tags: Vec::new(),
        }
    }

    fn seal_agent(
        session: &mut Session,
        src: NodeId,
        dst: NodeId,
        payload: &[u8],
    ) -> (Header, Vec<u8>) {
        let counter = session.send_counter();
        let ct_len = (payload.len() + TAG_LEN) as u16;
        let header = Header::new(MessageType::AgentRpcStream, src, dst, counter, ct_len)
            .with_flags(Flags::empty().with_encrypted(true))
            .with_version(mobihop_proto::VERSION);
        let aad = header.aad_bytes().unwrap();
        let (_, ct) = session.encrypt(&aad, payload).unwrap();
        (header, ct)
    }

    #[tokio::test]
    async fn inbound_agent_rpc_is_blocked_by_revocation_any_deny_not_port_deny() {
        let mut actor = super::h0_4_tests::test_actor().await;
        let issuer = IdentityKey::generate();
        let peer = NodeId([0x21; 8]);
        let self_id = actor.self_id;
        let key = [0x42u8; 32];
        let mut tx_session = Session::from_data_key(&key, 0, Role::Initiator);
        let mut slots: [Option<(Session, Instant)>; 16] = std::array::from_fn(|_| None);
        slots[0] = Some((
            Session::from_data_key(&key, 0, Role::Responder),
            Instant::now(),
        ));
        actor.sessions.insert(
            peer,
            Arc::new(FastPeerEntry {
                session: StdMutex::new(PeerSession {
                    slots,
                    current_slot: 0,
                }),
                version: AtomicU8::new(mobihop_proto::VERSION),
            }),
        );
        let (agent_tx, mut agent_rx) = mpsc::channel(4);
        actor.agent_rx = Some(FrameSink::bounded(agent_tx, SinkKind::AgentRequest));

        // 只有 Deny TCP:22 且 default Deny：不应误伤 0x07。
        let port_only = signed_acl(
            &issuer,
            vec![rule(AclEndpoint::Any, AclProtocol::Tcp, Some(22))],
        );
        let engine = AclEngine::install(port_only, &issuer.public(), &[7u8; 32], None).unwrap();
        *actor.acl.write().unwrap_or_else(|e| e.into_inner()) = Some(engine);

        let body = br#"{"Request":{"id":1}}"#;
        let (h1, c1) = seal_agent(&mut tx_session, peer, self_id, body);
        actor.on_agent_rpc(&h1, &c1).await;
        let delivered = agent_rx.recv().await.expect("端口级 Deny 不得拦截 0x07");
        assert_eq!(delivered.peer, peer);
        assert_eq!(delivered.payload.as_ref(), &body[..]);

        // 吊销式节点级 Any Deny（src = Node(peer)）：0x07 必须被拒且不投递到 agent 端点。
        let revoked_acl = signed_acl(
            &issuer,
            vec![rule(AclEndpoint::Node(peer), AclProtocol::Any, None)],
        );
        let engine = AclEngine::install(revoked_acl, &issuer.public(), &[7u8; 32], None).unwrap();
        *actor.acl.write().unwrap_or_else(|e| e.into_inner()) = Some(engine);

        let (h2, c2) = seal_agent(&mut tx_session, peer, self_id, body);
        actor.on_agent_rpc(&h2, &c2).await;
        assert!(agent_rx.try_recv().is_err(), "被吊销节点不得投递 0x07");
        let acl_guard = actor.acl.read().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            acl_guard.as_ref().unwrap().stats().1,
            1,
            "应计一次 ACL Deny"
        );
    }
}
