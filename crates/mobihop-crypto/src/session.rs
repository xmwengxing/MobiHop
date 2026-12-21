//! Noise_IKpsk2 握手与 E2E 会话（PROTOCOL_DESIGN §3）。
//!
//! 流程：
//! 1. 双方以 X25519 隧道密钥跑 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`，
//!    PSK 在 index 2 混入，prologue 绑定 `network_id`（防跨网重放）。
//! 2. 握手建立认证通道后，发起方生成随机 32B 会话主密钥 `data_key`，
//!    经 snow 传输态加密输送给响应方（snow 不暴露传输密钥，故显式输送）。
//! 3. 数据面直接用 `chacha20poly1305`：方向密钥 `BLAKE3(data_key||label)`，
//!    nonce = `epoch_id(u32)||counter(u64)`，AAD = 32B 报文头，2048 位防重放。
//! 4. rekey 重跑握手 → 新 `data_key` → 新 `epoch_id`（由 data_key 派生）+ counter 归零，
//!    杜绝 nonce 复用；触发阈值 `min(2³² - 2²⁰ 包, 600s)`（H0-4 提前量），
//!    旧会话保留 30s 排水期（M3 落地）。
//!
//! H0-4：计数器到 `REKEY_PACKET_LIMIT` 后 `encrypt` 返回 [`CryptoError::KeyExhausted`]，
//! **不再前进**（旧实现用 `+= 1` 会在 u64 边界回绕、复用 nonce）。

use std::time::Instant;

use bytes::BytesMut;
use mobihop_proto::NodeId;
use rand::RngCore;
use snow::{Builder, HandshakeState, TransportState};

use crate::aead::{derive_directional_key, Aead, KEY_LEN};
use crate::error::CryptoError;
use crate::identity::{TunnelKey, TunnelPublicKey};
use crate::pq::{self, PqDecapsulationKey};
use crate::replay::ReplayWindow;

/// Noise 模式（洁净室选用规范模式，snow 实现）。
pub const NOISE_PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// D7：Noise 握手载荷里的混合握手能力/套件字节（FIPS 203 ML-KEM-768）。
///
/// 该字节位于 Noise IK 的认证载荷中，不是明文旁路字段：中间人删改它会让
/// Noise 解密/认证失败，因此不能靠剥离它做降级。
pub const PQ_SUITE_MLKEM768: u8 = 0x01;
/// rekey 包数硬阈值（2³²）：到达即拒绝再加密，必须 rekey。
pub const REKEY_PACKET_LIMIT: u64 = 1 << 32;
/// rekey 包数**软**阈值（硬阈值前 2²⁰ 包）：`needs_rekey()` 从此处开始为真，
/// 让握手能在密钥真正耗尽前完成（握手本身也要时间与帧预算）。
pub const REKEY_SOFT_LIMIT: u64 = REKEY_PACKET_LIMIT - (1 << 20);
/// rekey 时间阈值。
pub const REKEY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);
/// 旧会话排水期（M3 数据面落地）。
pub const REKEY_DRAIN: std::time::Duration = std::time::Duration::from_secs(30);

/// 会话角色（决定方向密钥的收发分配）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

fn params() -> snow::params::NoiseParams {
    NOISE_PATTERN.parse().expect("valid noise params")
}

fn hs_err(e: snow::Error) -> CryptoError {
    CryptoError::Handshake(e.to_string())
}

/// 解析响应方第二条 Noise 消息里的 PQ 载荷。
///
/// 空载荷 = 对端未接受/未实现混合握手，退回旧协议；非空但套件未知或公钥
/// 长度不符 = 对端宣称了 PQ 却给了畸形数据，必须失败而不是静默降级。
fn parse_pq_payload(payload: &[u8]) -> Result<Option<Vec<u8>>, CryptoError> {
    match payload.split_first() {
        None => Ok(None),
        Some((&PQ_SUITE_MLKEM768, ek)) if ek.len() == pq::ML_KEM_768_ENCAPSULATION_KEY_LEN => {
            Ok(Some(ek.to_vec()))
        }
        Some((&PQ_SUITE_MLKEM768, _)) => Err(CryptoError::PostQuantum(
            "bad ML-KEM-768 encapsulation key length".into(),
        )),
        Some((suite, _)) => Err(CryptoError::PostQuantum(format!(
            "unsupported post-quantum suite 0x{suite:02x}"
        ))),
    }
}

/// snow 传输态封装（仅用于握手后安全输送会话主密钥）。
pub struct NoiseTransport {
    state: TransportState,
}

impl NoiseTransport {
    /// 加密（握手通道内）。
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut buf = vec![0u8; plaintext.len() + 64];
        let len = self
            .state
            .write_message(plaintext, &mut buf)
            .map_err(hs_err)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// 解密（握手通道内）。
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut buf = vec![0u8; ciphertext.len() + 64];
        let len = self
            .state
            .read_message(ciphertext, &mut buf)
            .map_err(hs_err)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// 握手认证的对端静态公钥（X25519，32B）。
    ///
    /// 响应方据此校验发起方隧道密钥与描述符 `tunnel_pubkey` 绑定（防身份冒充）。
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        let bytes = self.state.get_remote_static()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(arr)
    }
}

/// 发起方握手驱动（IK：须预先持有响应方隧道公钥）。
pub struct HandshakeInitiator {
    state: HandshakeState,
}

impl HandshakeInitiator {
    /// 构造发起方握手。
    pub fn new(
        network_id: &[u8],
        psk: &[u8; 32],
        local: &TunnelKey,
        remote_pub: &TunnelPublicKey,
    ) -> Result<Self, CryptoError> {
        // snow 0.10 起 builder 各步骤返回 Result（参数在构造期校验）。
        let state = Builder::new(params())
            .prologue(network_id)
            .map_err(hs_err)?
            .local_private_key(&local.to_bytes())
            .map_err(hs_err)?
            .remote_public_key(remote_pub.as_bytes())
            .map_err(hs_err)?
            .psk(2, psk)
            .map_err(hs_err)?
            .build_initiator()
            .map_err(hs_err)?;
        Ok(Self { state })
    }

    /// 产生第一条握手消息（`-> e, es, s, ss`），**不**宣告后量子能力（旧协议）。
    pub fn message1(&mut self) -> Result<Vec<u8>, CryptoError> {
        self.message1_inner(false)
    }

    /// 产生第一条握手消息，并在 Noise 认证载荷中宣告 ML-KEM-768 混合握手能力。
    ///
    /// 旧响应方会忽略该载荷并回一条空载荷消息；新发起方据此回退到纯 X25519
    /// （见 [`Self::finish_pq`] 返回的 `None`），不破坏旧节点互通。
    pub fn message1_pq(&mut self) -> Result<Vec<u8>, CryptoError> {
        self.message1_inner(true)
    }

    fn message1_inner(&mut self, offer_pq: bool) -> Result<Vec<u8>, CryptoError> {
        let mut buf = vec![0u8; 1024];
        let payload: &[u8] = if offer_pq { &[PQ_SUITE_MLKEM768] } else { &[] };
        let len = self
            .state
            .write_message(payload, &mut buf)
            .map_err(hs_err)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// 处理响应方第二条消息（`<- e, ee, se, psk`），完成握手并进入传输态。
    ///
    /// 该入口**不**解析后量子载荷，保持既有调用方语义；需要混合握手时用
    /// [`Self::finish_pq`]。
    pub fn finish(self, message2: &[u8]) -> Result<NoiseTransport, CryptoError> {
        Ok(self.finish_inner(message2, false)?.0)
    }

    /// 完成握手，并解析响应方的 ML-KEM-768 封装公钥。
    ///
    /// 返回 `Ok((transport, None))` 表示对端未接受/未实现混合握手，调用方必须
    /// 回退到旧 `KeyMaterial`；返回 `Some(ek)` 表示本次会话使用混合密钥派生。
    /// 对端宣告了 PQ 但载荷畸形时返回错误（fail-closed，不静默降级）。
    pub fn finish_pq(
        self,
        message2: &[u8],
    ) -> Result<(NoiseTransport, Option<Vec<u8>>), CryptoError> {
        self.finish_inner(message2, true)
    }

    fn finish_inner(
        mut self,
        message2: &[u8],
        accept_pq: bool,
    ) -> Result<(NoiseTransport, Option<Vec<u8>>), CryptoError> {
        let mut buf = vec![0u8; 2048];
        let len = self
            .state
            .read_message(message2, &mut buf)
            .map_err(hs_err)?;
        buf.truncate(len);
        let pq = if accept_pq {
            parse_pq_payload(&buf)?
        } else {
            None
        };
        Ok((
            NoiseTransport {
                state: self.state.into_transport_mode().map_err(hs_err)?,
            },
            pq,
        ))
    }
}

/// 响应方握手驱动。
pub struct HandshakeResponder {
    state: HandshakeState,
}

impl HandshakeResponder {
    /// 构造响应方握手。
    pub fn new(network_id: &[u8], psk: &[u8; 32], local: &TunnelKey) -> Result<Self, CryptoError> {
        let state = Builder::new(params())
            .prologue(network_id)
            .map_err(hs_err)?
            .local_private_key(&local.to_bytes())
            .map_err(hs_err)?
            .psk(2, psk)
            .map_err(hs_err)?
            .build_responder()
            .map_err(hs_err)?;
        Ok(Self { state })
    }

    /// 处理发起方第一条消息并产生第二条消息（`<- e, ee, se, psk`），进入传输态。
    ///
    /// 该入口不启用后量子协商（保持旧协议行为）；需要混合握手时用
    /// [`Self::respond_pq`]。
    pub fn respond(self, message1: &[u8]) -> Result<(Vec<u8>, NoiseTransport), CryptoError> {
        let (out, transport, _) = self.respond_inner(message1, false)?;
        Ok((out, transport))
    }

    /// 处理发起方第一条消息，若其宣告 ML-KEM-768 能力则生成一次性密钥对，
    /// 把封装公钥写入第二条 Noise 消息的认证载荷。
    ///
    /// 返回的 [`PqDecapsulationKey`] 必须由调用方保存到收到 `KeyMaterial` 为止；
    /// 它不实现 `Clone`，也不进日志。旧发起方（空载荷）得到 `None`，仍走旧流程。
    pub fn respond_pq(
        self,
        message1: &[u8],
    ) -> Result<(Vec<u8>, NoiseTransport, Option<PqDecapsulationKey>), CryptoError> {
        self.respond_inner(message1, true)
    }

    fn respond_inner(
        mut self,
        message1: &[u8],
        enable_pq: bool,
    ) -> Result<(Vec<u8>, NoiseTransport, Option<PqDecapsulationKey>), CryptoError> {
        let mut buf = vec![0u8; 1024];
        let len = self
            .state
            .read_message(message1, &mut buf)
            .map_err(hs_err)?;
        buf.truncate(len);
        let offered = match buf.as_slice() {
            [] => false,
            [PQ_SUITE_MLKEM768] => true,
            _ => {
                return Err(CryptoError::PostQuantum(
                    "unknown post-quantum handshake offer".into(),
                ))
            }
        };
        let pq = if enable_pq && offered {
            Some(PqDecapsulationKey::generate())
        } else {
            None
        };
        let mut payload = Vec::with_capacity(1 + pq::ML_KEM_768_ENCAPSULATION_KEY_LEN);
        if let Some(decap) = &pq {
            payload.push(PQ_SUITE_MLKEM768);
            payload.extend_from_slice(&decap.encapsulation_key_bytes());
        }
        let mut out = vec![0u8; 2048];
        let len = self
            .state
            .write_message(&payload, &mut out)
            .map_err(hs_err)?;
        out.truncate(len);
        Ok((
            out,
            NoiseTransport {
                state: self.state.into_transport_mode().map_err(hs_err)?,
            },
            pq,
        ))
    }
}

#[cfg(test)]
mod pq_handshake_tests {
    use super::*;

    fn pair() -> (HandshakeInitiator, HandshakeResponder, NodeId, NodeId) {
        let init_tunnel = TunnelKey::generate();
        let resp_tunnel = TunnelKey::generate();
        let initiator =
            HandshakeInitiator::new(b"net-pq", &[7u8; 32], &init_tunnel, &resp_tunnel.public())
                .unwrap();
        let responder = HandshakeResponder::new(b"net-pq", &[7u8; 32], &resp_tunnel).unwrap();
        (initiator, responder, NodeId([0x11; 8]), NodeId([0x22; 8]))
    }

    #[test]
    fn hybrid_handshake_derives_matching_sessions_and_key_confirmation() {
        let (mut initiator, responder, init_id, resp_id) = pair();
        let msg1 = initiator.message1_pq().unwrap();
        let (msg2, mut resp_transport, decap) = responder.respond_pq(&msg1).unwrap();
        let decap = decap.expect("发起方宣告 PQ 后响应方必须给出解封装密钥");
        let (mut init_transport, ek) = initiator.finish_pq(&msg2).unwrap();
        let ek = ek.expect("响应方必须在 Noise 载荷里给出 ML-KEM 封装公钥");
        assert_eq!(ek.len(), pq::ML_KEM_768_ENCAPSULATION_KEY_LEN);

        let material =
            initiator_key_material_hybrid(&mut init_transport, &ek, b"net-pq", init_id, resp_id)
                .unwrap();
        let wire = material.wire;
        let ct = material.ciphertext;
        let mut init_session = material.session;
        let init_confirm = material.key_confirm;
        assert_eq!(ct.len(), pq::ML_KEM_768_CIPHERTEXT_LEN);
        let (mut resp_session, resp_confirm) = responder_from_key_material_hybrid(
            &mut resp_transport,
            &wire,
            &ct,
            &decap,
            b"net-pq",
            init_id,
            resp_id,
        )
        .unwrap();
        assert_eq!(init_confirm, resp_confirm);
        assert_eq!(init_session.epoch_id(), resp_session.epoch_id());

        let (counter, ciphertext) = init_session.encrypt(b"pq", b"hello").unwrap();
        assert_eq!(
            resp_session.decrypt(counter, b"pq", &ciphertext).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn legacy_responder_falls_back_to_x25519() {
        let (mut initiator, responder, _, _) = pair();
        let msg1 = initiator.message1_pq().unwrap();
        let (msg2, mut resp_transport) = responder.respond(&msg1).unwrap();
        let (mut init_transport, ek) = initiator.finish_pq(&msg2).unwrap();
        assert!(ek.is_none(), "旧响应方回空载荷，必须显式回退而非假装 PQ");
        let (wire, init_session) = initiator_key_material(&mut init_transport).unwrap();
        let resp_session = responder_from_key_material(&mut resp_transport, &wire).unwrap();
        assert_eq!(init_session.epoch_id(), resp_session.epoch_id());
    }

    #[test]
    fn legacy_initiator_never_triggers_pq_on_new_responder() {
        let (mut initiator, responder, _, _) = pair();
        let msg1 = initiator.message1().unwrap();
        let (msg2, mut resp_transport, decap) = responder.respond_pq(&msg1).unwrap();
        assert!(decap.is_none());
        let (mut init_transport, ek) = initiator.finish_pq(&msg2).unwrap();
        assert!(ek.is_none());
        let (wire, init_session) = initiator_key_material(&mut init_transport).unwrap();
        let resp_session = responder_from_key_material(&mut resp_transport, &wire).unwrap();
        assert_eq!(init_session.epoch_id(), resp_session.epoch_id());
    }

    #[test]
    fn tampered_ciphertext_fails_key_confirmation_before_install() {
        let (mut initiator, responder, init_id, resp_id) = pair();
        let msg1 = initiator.message1_pq().unwrap();
        let (msg2, mut resp_transport, decap) = responder.respond_pq(&msg1).unwrap();
        let decap = decap.unwrap();
        let (mut init_transport, ek) = initiator.finish_pq(&msg2).unwrap();
        let material = initiator_key_material_hybrid(
            &mut init_transport,
            &ek.unwrap(),
            b"net-pq",
            init_id,
            resp_id,
        )
        .unwrap();
        let wire = material.wire;
        let mut ct = material.ciphertext;
        ct[0] ^= 1;
        assert!(matches!(
            responder_from_key_material_hybrid(
                &mut resp_transport,
                &wire,
                &ct,
                &decap,
                b"net-pq",
                init_id,
                resp_id,
            ),
            Err(CryptoError::Handshake(_))
        ));
    }

    #[test]
    fn ciphertext_encapsulated_to_another_key_is_rejected() {
        let (mut initiator, responder, init_id, resp_id) = pair();
        let msg1 = initiator.message1_pq().unwrap();
        let (msg2, mut resp_transport, decap) = responder.respond_pq(&msg1).unwrap();
        let decap = decap.unwrap();
        let (mut init_transport, _) = initiator.finish_pq(&msg2).unwrap();
        let other = PqDecapsulationKey::generate();
        let material = initiator_key_material_hybrid(
            &mut init_transport,
            &other.encapsulation_key_bytes(),
            b"net-pq",
            init_id,
            resp_id,
        )
        .unwrap();
        let wire = material.wire;
        let ct = material.ciphertext;
        assert!(matches!(
            responder_from_key_material_hybrid(
                &mut resp_transport,
                &wire,
                &ct,
                &decap,
                b"net-pq",
                init_id,
                resp_id,
            ),
            Err(CryptoError::Handshake(_))
        ));
    }
}
#[cfg(test)]
mod h2_confirm_tests {
    use super::*;

    /// H2-2：两端从同一材料派生的密钥确认标签必须一致；不同密钥必须区分。
    #[test]
    fn key_confirmation_agrees_across_both_sides() {
        let (a, b) = establish_session(
            b"net-confirm",
            &[1u8; 32],
            &[1u8; 32],
            &TunnelKey::generate(),
            &TunnelKey::generate(),
        )
        .unwrap();
        assert_eq!(
            a.epoch_id(),
            b.epoch_id(),
            "同一 data_key 的 epoch 必须一致"
        );
        let tag = key_confirmation(&[9u8; 32]);
        assert_eq!(tag, key_confirmation(&[9u8; 32]), "标签必须确定性");
        assert_ne!(tag, key_confirmation(&[8u8; 32]), "不同密钥必须不同标签");
    }

    #[test]
    fn initiator_and_responder_derive_the_same_confirmation() {
        let resp_key = TunnelKey::generate();
        let init_key = TunnelKey::generate();
        let mut init =
            HandshakeInitiator::new(b"net-confirm", &[3u8; 32], &init_key, &resp_key.public())
                .unwrap();
        let responder = HandshakeResponder::new(b"net-confirm", &[3u8; 32], &resp_key).unwrap();
        let msg1 = init.message1().unwrap();
        let (msg2, mut resp_transport) = responder.respond(&msg1).unwrap();
        let mut init_transport = init.finish(&msg2).unwrap();
        let (wire, session, init_confirm) =
            initiator_key_material_with_confirm(&mut init_transport).unwrap();
        let (resp_session, resp_confirm) =
            responder_from_key_material_with_confirm(&mut resp_transport, &wire).unwrap();
        assert_eq!(init_confirm, resp_confirm, "两端确认标签必须一致");
        assert_eq!(session.epoch_id(), resp_session.epoch_id());
    }
}

/// 由 `data_key` 派生 epoch_id（每次 rekey 新 data_key → 新 epoch，杜绝 nonce 复用）。
fn derive_epoch_id(data_key: &[u8; KEY_LEN]) -> u32 {
    let hash = blake3::hash(data_key);
    u32::from_be_bytes(hash.as_bytes()[..4].try_into().unwrap())
}

/// 已建立的 E2E 数据面会话。
pub struct Session {
    send: Aead,
    recv: Aead,
    epoch_id: u32,
    send_counter: u64,
    recv_window: ReplayWindow,
    established_at: Instant,
}

impl Session {
    /// 由会话主密钥与角色构造（双方各自从输送的 data_key 建立）。
    pub fn from_data_key(data_key: &[u8; KEY_LEN], epoch_id: u32, role: Role) -> Self {
        let i2r = derive_directional_key(data_key, b"mobihop/i2r");
        let r2i = derive_directional_key(data_key, b"mobihop/r2i");
        let (send, recv) = match role {
            Role::Initiator => (Aead::new(&i2r), Aead::new(&r2i)),
            Role::Responder => (Aead::new(&r2i), Aead::new(&i2r)),
        };
        Self {
            send,
            recv,
            epoch_id,
            send_counter: 0,
            recv_window: ReplayWindow::new(),
            established_at: Instant::now(),
        }
    }

    /// 当前 epoch_id（nonce 高 32 位）。
    pub fn epoch_id(&self) -> u32 {
        self.epoch_id
    }

    /// 下一个发送 counter（供调用方构造报文头/AAD）。
    pub fn send_counter(&self) -> u64 {
        self.send_counter
    }

    /// 加密数据载荷，返回 `(counter, 密文+标签)`。
    ///
    /// 数据面（M3）调用方应以返回 counter 填入 32B 报文头，并将该头编码作为 `aad`，
    /// 使头部关键字段纳入 AEAD 认证。M1 单测以固定 AAD 验证绑定语义。
    pub fn encrypt(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        // H0-4 硬门禁：到顶必须 rekey，绝不带着同一密钥继续发（nonce 复用 = 灾难）。
        if self.send_counter >= REKEY_PACKET_LIMIT {
            return Err(CryptoError::KeyExhausted);
        }
        let counter = self.send_counter;
        let ciphertext = self.send.seal(self.epoch_id, counter, aad, plaintext)?;
        // `checked_add` 保留为第二道防线（理论上不可达：上面已卡在 LIMIT 之前）。
        self.send_counter = counter.checked_add(1).ok_or(CryptoError::KeyExhausted)?;
        Ok((counter, ciphertext))
    }

    /// 解密并防重放：先 AEAD 校验（失败直接丢弃，不污染窗口），再查滑动窗口。
    pub fn decrypt(
        &mut self,
        counter: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let plaintext = self.recv.open(self.epoch_id, counter, aad, ciphertext)?;
        if !self.recv_window.check_and_update(counter) {
            return Err(CryptoError::Replay);
        }
        Ok(plaintext)
    }

    /// 原地加密：`buf` 布局为 `HEADER_LEN` 头 + 明文，容量需额外容纳 `TAG_LEN`。
    /// 加密后 `buf` 变为头 + 密文 + 标签；返回使用的 counter。
    pub fn encrypt_into(&mut self, aad: &[u8], buf: &mut BytesMut) -> Result<u64, CryptoError> {
        if self.send_counter >= REKEY_PACKET_LIMIT {
            return Err(CryptoError::KeyExhausted);
        }
        let counter = self.send_counter;
        self.send.seal_in_place(self.epoch_id, counter, aad, buf)?;
        self.send_counter = counter.checked_add(1).ok_or(CryptoError::KeyExhausted)?;
        Ok(counter)
    }

    /// 原地解密：`buf` 布局为密文 + 标签。
    /// 解密成功后 `buf` 截断为明文，返回明文长度。
    pub fn decrypt_into(
        &mut self,
        counter: u64,
        aad: &[u8],
        buf: &mut BytesMut,
    ) -> Result<usize, CryptoError> {
        let plaintext_len = self.recv.open_in_place(self.epoch_id, counter, aad, buf)?;
        if !self.recv_window.check_and_update(counter) {
            return Err(CryptoError::Replay);
        }
        Ok(plaintext_len)
    }

    /// 是否触发 rekey：`min(2³² - 2²⁰ 包, 600s)`（包数用软阈值提前发起）。
    pub fn needs_rekey(&self) -> bool {
        self.send_counter >= REKEY_SOFT_LIMIT || self.established_at.elapsed() >= REKEY_INTERVAL
    }

    /// H0-4 测试注入口：把发送计数器推到任意位置，用于验证硬门禁。
    ///
    /// `#[cfg(test)]` 是**有意**的：生产代码没有、也不应有「伪造已发包数」的入口。
    /// 代价是集成测试 crate（`tests/`）看不到它，因此门禁单测放在本文件的
    /// `mod exhausted_tests` 内（同 crate 可见）。
    #[cfg(test)]
    pub(crate) fn set_send_counter(&mut self, counter: u64) {
        self.send_counter = counter;
    }
}

/// 发起方：生成随机 data_key 并由其派生 epoch，经握手传输态加密为待发送密钥材料，返回会话。
pub fn initiator_key_material(
    transport: &mut NoiseTransport,
) -> Result<(Vec<u8>, Session), CryptoError> {
    let (wire, session, _) = initiator_key_material_with_confirm(transport)?;
    Ok((wire, session))
}

/// H2-2：密钥确认标签。
///
/// 双方对**同一个** `data_key` 算出同一标签；任一方收到不匹配的标签即说明
/// 会话密钥派生不一致（或中间人换入了自己的密钥材料）—— 把「沉默的丢包」
/// 变成一条可观测、可断言的事件。标签单向（BLAKE3），不泄露 `data_key`。
pub fn key_confirmation(data_key: &[u8; KEY_LEN]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data_key);
    hasher.update(b"mobihop/key-confirm/v2");
    *hasher.finalize().as_bytes()
}

/// 同 [`initiator_key_material`]，额外返回本次 `data_key` 的密钥确认标签（H2-2 `Reply2`）。
pub fn initiator_key_material_with_confirm(
    transport: &mut NoiseTransport,
) -> Result<(Vec<u8>, Session, [u8; 32]), CryptoError> {
    let mut data_key = [0u8; KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut data_key);
    let epoch_id = derive_epoch_id(&data_key);
    let mut material = data_key.to_vec();
    material.extend_from_slice(&epoch_id.to_be_bytes());
    let wire = transport.encrypt(&material)?;
    Ok((
        wire,
        Session::from_data_key(&data_key, epoch_id, Role::Initiator),
        key_confirmation(&data_key),
    ))
}

/// 响应方：从密钥材料密文恢复 data_key + epoch，建立会话。
pub fn responder_from_key_material(
    transport: &mut NoiseTransport,
    wire: &[u8],
) -> Result<Session, CryptoError> {
    let (session, _) = responder_from_key_material_with_confirm(transport, wire)?;
    Ok(session)
}

/// 同 [`responder_from_key_material`]，额外返回本端算出的密钥确认标签（H2-2 `Reply2`）。
pub fn responder_from_key_material_with_confirm(
    transport: &mut NoiseTransport,
    wire: &[u8],
) -> Result<(Session, [u8; 32]), CryptoError> {
    let material = transport.decrypt(wire)?;
    if material.len() != KEY_LEN + 4 {
        return Err(CryptoError::Handshake("bad key material length".into()));
    }
    let data_key: [u8; KEY_LEN] = material[..KEY_LEN].try_into().unwrap();
    let epoch_id = u32::from_be_bytes(material[KEY_LEN..].try_into().unwrap());
    Ok((
        Session::from_data_key(&data_key, epoch_id, Role::Responder),
        key_confirmation(&data_key),
    ))
}

/// D7：混合握手产出的密钥材料（[`initiator_key_material_hybrid`] 的返回值）。
pub struct HybridKeyMaterial {
    /// 经 Noise 传输态加密的 `rand || key_confirm`。
    pub wire: Vec<u8>,
    /// ML-KEM-768 密文（1088B）。
    pub ciphertext: Vec<u8>,
    /// 发起方会话。
    pub session: Session,
    /// 密钥确认标签，随 `wire` 一起送给响应方。
    pub key_confirm: [u8; 32],
}

/// D7：发起方混合密钥材料。
///
/// 从响应方在 Noise 第二条消息里给出的**一次性** ML-KEM-768 封装公钥封装出
/// 共享密钥，再与随机 `rand`、密文、网络 ID、双方 NodeId 一起派生 `data_key`。
/// `wire` 走现有 Noise 传输态，`ciphertext` 由调用方放进
/// `HandshakeMsg::KeyMaterial::pq_ciphertext`。
pub fn initiator_key_material_hybrid(
    transport: &mut NoiseTransport,
    encapsulation_key: &[u8],
    network_id: &[u8],
    initiator: NodeId,
    responder: NodeId,
) -> Result<HybridKeyMaterial, CryptoError> {
    let (ciphertext, shared_secret) = pq::encapsulate(encapsulation_key)?;
    let mut rand = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut rand);
    let data_key = pq::derive_hybrid_data_key(
        &rand,
        &shared_secret,
        &ciphertext,
        network_id,
        &initiator.0,
        &responder.0,
    );
    let epoch_id = derive_epoch_id(&data_key);
    let confirm = key_confirmation(&data_key);
    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(&rand);
    material.extend_from_slice(&confirm);
    let wire = transport.encrypt(&material)?;
    Ok(HybridKeyMaterial {
        wire,
        ciphertext,
        session: Session::from_data_key(&data_key, epoch_id, Role::Initiator),
        key_confirm: confirm,
    })
}

/// D7：响应方从混合 `KeyMaterial` 恢复会话并校验内嵌的密钥确认标签。
///
/// 解封装失败、密文长度非法、确认标签不匹配都返回错误：响应方不会安装一个
/// 只有一半密钥材料正确的会话。
pub fn responder_from_key_material_hybrid(
    transport: &mut NoiseTransport,
    wire: &[u8],
    ciphertext: &[u8],
    decapsulation_key: &PqDecapsulationKey,
    network_id: &[u8],
    initiator: NodeId,
    responder: NodeId,
) -> Result<(Session, [u8; 32]), CryptoError> {
    let material = transport.decrypt(wire)?;
    if material.len() != 64 {
        return Err(CryptoError::Handshake(
            "bad hybrid key material length".into(),
        ));
    }
    let rand: [u8; 32] = material[..32].try_into().unwrap();
    let shared_secret = decapsulation_key.decapsulate(ciphertext)?;
    let data_key = pq::derive_hybrid_data_key(
        &rand,
        &shared_secret,
        ciphertext,
        network_id,
        &initiator.0,
        &responder.0,
    );
    let confirm = key_confirmation(&data_key);
    if confirm.as_slice() != &material[32..] {
        return Err(CryptoError::Handshake(
            "hybrid key confirmation mismatch".into(),
        ));
    }
    let epoch_id = derive_epoch_id(&data_key);
    Ok((
        Session::from_data_key(&data_key, epoch_id, Role::Responder),
        confirm,
    ))
}

/// 内存回环完成完整握手 + 会话建立（测试与 M3 流水线骨架用）。
///
/// 返回 `(发起方会话, 响应方会话)`。错误 PSK / 错误 network_id 在此返回 Err。
pub fn establish_session(
    network_id: &[u8],
    init_psk: &[u8; 32],
    resp_psk: &[u8; 32],
    initiator_tunnel: &TunnelKey,
    responder_tunnel: &TunnelKey,
) -> Result<(Session, Session), CryptoError> {
    let mut initiator = HandshakeInitiator::new(
        network_id,
        init_psk,
        initiator_tunnel,
        &responder_tunnel.public(),
    )?;
    let responder = HandshakeResponder::new(network_id, resp_psk, responder_tunnel)?;

    let msg1 = initiator.message1()?;
    let (msg2, mut resp_transport) = responder.respond(&msg1)?;
    let mut init_transport = initiator.finish(&msg2)?;

    let (wire, init_session) = initiator_key_material(&mut init_transport)?;
    let resp_session = responder_from_key_material(&mut resp_transport, &wire)?;
    Ok((init_session, resp_session))
}

#[cfg(test)]
mod exhausted_tests {
    //! H0-4：发送计数器硬门禁（`CryptoError::KeyExhausted`）。
    //!
    //! 这些用例必须和 `Session` 同 crate（见 `set_send_counter` 的注释）。

    use super::*;

    fn session() -> Session {
        Session::from_data_key(&[7u8; KEY_LEN], 0x1234_5678, Role::Initiator)
    }

    /// 到顶后拒绝再加密，且计数器**不前进**（重复调用结果一致）。
    #[test]
    fn hard_limit_rejects_without_advancing_the_counter() {
        let mut s = session();
        s.set_send_counter(REKEY_PACKET_LIMIT);
        for _ in 0..3 {
            assert!(
                matches!(s.encrypt(&[], b"nope"), Err(CryptoError::KeyExhausted)),
                "到达 REKEY_PACKET_LIMIT 后必须返回 KeyExhausted"
            );
            assert_eq!(
                s.send_counter(),
                REKEY_PACKET_LIMIT,
                "被拒绝的加密不得推进计数器"
            );
        }
    }

    /// 最后一包仍可发；发完即到顶，下一包必须拒绝。
    #[test]
    fn last_packet_before_limit_succeeds_then_gate_closes() {
        let mut s = session();
        s.set_send_counter(REKEY_PACKET_LIMIT - 1);
        let (counter, _ct) = s.encrypt(&[], b"last").expect("最后一包应允许");
        assert_eq!(counter, REKEY_PACKET_LIMIT - 1);
        assert_eq!(s.send_counter(), REKEY_PACKET_LIMIT);
        assert!(s.needs_rekey(), "到顶必然 needs_rekey");
        assert!(matches!(
            s.encrypt(&[], b"overflow"),
            Err(CryptoError::KeyExhausted)
        ));
    }

    /// 软阈值提前 2²⁰ 包为真，但此时加密仍可用（只是该发起 rekey 了）。
    #[test]
    fn soft_limit_signals_rekey_before_the_hard_gate() {
        assert_eq!(REKEY_SOFT_LIMIT, REKEY_PACKET_LIMIT - (1 << 20));
        let mut s = session();
        s.set_send_counter(REKEY_SOFT_LIMIT - 1);
        assert!(!s.needs_rekey(), "软阈值前不应触发 rekey");
        s.set_send_counter(REKEY_SOFT_LIMIT);
        assert!(s.needs_rekey(), "软阈值处必须触发 rekey");
        assert!(
            s.encrypt(&[], b"still fine").is_ok(),
            "软阈值只提前发起 rekey，不阻塞发送"
        );
    }

    /// rekey 后（新 data_key → 新 epoch，计数器归零）恢复可用，且 nonce 与旧会话不同。
    #[test]
    fn rekey_restores_usability_with_a_fresh_epoch_and_counter() {
        let mut old = session();
        old.set_send_counter(REKEY_PACKET_LIMIT);
        let old_epoch = old.epoch_id();
        assert!(matches!(
            old.encrypt(&[], b"x"),
            Err(CryptoError::KeyExhausted)
        ));

        let mut fresh = Session::from_data_key(&[8u8; KEY_LEN], 0x8765_4321, Role::Initiator);
        let (counter, ct) = fresh.encrypt(&[], b"x").expect("rekey 后应恢复可用");
        assert_eq!(counter, 0, "rekey 后计数器归零");
        assert_ne!(fresh.epoch_id(), old_epoch, "rekey 必须换 epoch");
        assert_ne!(
            crate::aead::make_nonce(fresh.epoch_id(), counter),
            crate::aead::make_nonce(old_epoch, REKEY_PACKET_LIMIT),
            "新旧会话的 nonce 不得相同"
        );
        assert!(!ct.is_empty());
    }
}
