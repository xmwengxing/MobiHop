//! ADR-0019：节点间 WSS 链路的连接级认证材料（纯函数，无 I/O）。
//!
//! 受信根 = 既有两样东西，不引入新信任锚：
//! - **节点身份密钥**（Ed25519，`NodeId = BLAKE3(pk)[0..8]`）：
//!   `sig` 证明「我真是这个 NodeId」；
//! - **网络入网凭据**（`network_name + psk` 派生，ADR-0004）：
//!   `net_proof` 证明「我获准进入这张网」——对转录本做
//!   使用从 PSK 单独派生的 WSS 密钥做 BLAKE3 MAC，**PSK 与派生密钥都不上线**。
//!
//! 转录本包含：领域分隔、`network_id`（目的网络绑定）、**角色标签**
//! （listener/dialer，双向角色分离——任何一侧的签名都不能挪到对侧重放）、
//! 双方 NodeId、双方 nonce（每连接一次性，随机新鲜性 + 连接绑定）、
//! TLS exporter（RFC 5705 通道绑定）。见 ADR-0019 §3.2。

use crate::error::CryptoError;
use crate::identity::{IdentityKey, IdentityPublicKey, Signature};
use crate::kdf;
use mobihop_proto::NodeId;

/// 转录本领域分隔串（purpose 绑定）。
pub const TRANSCRIPT_DOMAIN: &[u8] = b"mobihop/node-wss-link-auth/v1";
/// TLS exporter 导出标签（transport 层 `export_keying_material` 使用，须一致）。
pub const EXPORTER_LABEL: &[u8] = b"mobihop/node-wss-link/v1";
/// 监听方（被拨号一方）的角色标签。
pub const ROLE_LISTENER: &[u8] = b"listener";
/// 拨号方（主动连接一方）的角色标签。
pub const ROLE_DIALER: &[u8] = b"dialer";
/// nonce / exporter / 网络凭证 MAC 的字节数。
pub const NONCE_LEN: usize = 32;

/// 网络入网凭据的派生快照（换网络名/PSK 后重建即全网旧凭据失效）。
#[derive(Clone)]
pub struct NetCredential {
    /// `BLAKE3(network_name)`（公开值，只做目的网络绑定，不承载机密）。
    pub network_id: [u8; 32],
    /// 从网络 PSK 按 WSS 用途再派生（机密，仅作为 MAC 密钥使用，绝不输出）。
    net_key: [u8; 32],
}

impl NetCredential {
    pub fn new(network_name: &str, psk: &str) -> Self {
        Self {
            network_id: kdf::network_id(network_name),
            net_key: blake3::derive_key(
                "mobihop/node-wss-auth-key/v1",
                &kdf::psk(network_name, psk),
            ),
        }
    }

    /// 对转录本计算网络凭证 MAC（证明持有入网凭据，不泄露 PSK）。
    pub fn network_proof(&self, transcript: &[u8]) -> [u8; NONCE_LEN] {
        *blake3::keyed_hash(&self.net_key, transcript).as_bytes()
    }

    /// 校验网络凭证 MAC（常数时间比较）。
    pub fn verify_network_proof(&self, transcript: &[u8], proof: &[u8; NONCE_LEN]) -> bool {
        // blake3::Hash 的 PartialEq 使用恒时比较。
        blake3::keyed_hash(&self.net_key, transcript) == blake3::Hash::from_bytes(*proof)
    }
}

/// 认证转录本（ADR-0019 §3.2）。
///
/// `role` 必须是 [`ROLE_LISTENER`]（监听方签名）或 [`ROLE_DIALER`]（拨号方签名）；
/// 两侧对同一连接各签各的角色标签，不可互换重放。
#[allow(clippy::too_many_arguments)]
pub fn transcript(
    role: &[u8],
    network_id: &[u8; 32],
    server_id: NodeId,
    client_id: NodeId,
    server_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
    tls_exporter: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(TRANSCRIPT_DOMAIN.len() + role.len() + 32 + 8 + 8 + NONCE_LEN * 3);
    buf.extend_from_slice(TRANSCRIPT_DOMAIN);
    buf.extend_from_slice(role);
    buf.extend_from_slice(network_id);
    buf.extend_from_slice(server_id.as_bytes());
    buf.extend_from_slice(client_id.as_bytes());
    buf.extend_from_slice(server_nonce);
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(tls_exporter);
    buf
}

/// 每连接一次性 nonce（系统 CSPRNG）。
pub fn fresh_nonce() -> [u8; NONCE_LEN] {
    use rand::RngCore;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

/// 验证「声明 NodeId ↔ 公钥 ↔ 签名」三者一致（杜绝可搬运的签名描述符：
/// 转录本含本连接 nonce/exporter，离开本连接即失效）。
pub fn verify_identity(
    claimed_node_id: NodeId,
    identity_pubkey: &[u8; 32],
    transcript: &[u8],
    sig: &[u8; 64],
) -> Result<(), CryptoError> {
    let pk = IdentityPublicKey::from_bytes(identity_pubkey)?;
    if pk.node_id() != claimed_node_id {
        return Err(CryptoError::Signature);
    }
    pk.verify_strict(transcript, &Signature::from_bytes(*sig))
}

/// 便捷：监听方/拨号方各用自己的身份私钥签转录本。
pub fn sign(identity: &IdentityKey, transcript: &[u8]) -> [u8; 64] {
    identity.sign(transcript).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INPUTS: [[u8; 32]; 4] = [[7; 32], [1; 32], [2; 32], [3; 32]];

    #[test]
    fn verify_identity_roundtrip() {
        let dialer = IdentityKey::generate();
        let [net, sn, cn, ex] = INPUTS;
        let id = dialer.node_id();
        let t = transcript(ROLE_DIALER, &net, NodeId([9; 8]), id, &sn, &cn, &ex);
        let sig = sign(&dialer, &t);
        assert!(verify_identity(id, &dialer.public().to_bytes(), &t, &sig).is_ok());
    }

    #[test]
    fn role_tags_are_not_interchangeable() {
        let dialer = IdentityKey::generate();
        let [net, sn, cn, ex] = INPUTS;
        let id = dialer.node_id();
        let t_dialer = transcript(ROLE_DIALER, &net, NodeId([9; 8]), id, &sn, &cn, &ex);
        let t_listener = transcript(ROLE_LISTENER, &net, NodeId([9; 8]), id, &sn, &cn, &ex);
        let sig = sign(&dialer, &t_dialer);
        // 拨号方签名挪到监听方角色 ⇒ 拒绝（双向角色分离）。
        assert!(verify_identity(id, &dialer.public().to_bytes(), &t_listener, &sig).is_err());
    }

    #[test]
    fn pubkey_must_derive_claimed_node_id() {
        let dialer = IdentityKey::generate();
        let [net, sn, cn, ex] = INPUTS;
        let t = transcript(
            ROLE_DIALER,
            &net,
            NodeId([9; 8]),
            dialer.node_id(),
            &sn,
            &cn,
            &ex,
        );
        let sig = sign(&dialer, &t);
        // 声明成别人的 NodeId ⇒ 拒绝。
        assert!(verify_identity(NodeId([0xEE; 8]), &dialer.public().to_bytes(), &t, &sig).is_err());
    }

    #[test]
    fn transcript_binds_nonce_and_exporter() {
        let [net, sn, cn, ex] = INPUTS;
        let base = transcript(
            ROLE_DIALER,
            &net,
            NodeId([9; 8]),
            NodeId([1; 8]),
            &sn,
            &cn,
            &ex,
        );
        let mut other_sn = sn;
        other_sn[0] ^= 1;
        let mut other_ex = ex;
        other_ex[0] ^= 1;
        assert_ne!(
            base,
            transcript(
                ROLE_DIALER,
                &net,
                NodeId([9; 8]),
                NodeId([1; 8]),
                &other_sn,
                &cn,
                &ex
            )
        );
        assert_ne!(
            base,
            transcript(
                ROLE_DIALER,
                &net,
                NodeId([9; 8]),
                NodeId([1; 8]),
                &sn,
                &cn,
                &other_ex
            )
        );
    }

    #[test]
    fn network_proof_rejects_wrong_credential() {
        let cred = NetCredential::new("net-a", "secret-a");
        let cred_b = NetCredential::new("net-a", "secret-b");
        let cred_other = NetCredential::new("net-b", "secret-a");
        let t = transcript(
            ROLE_DIALER,
            &cred.network_id,
            NodeId([9; 8]),
            NodeId([1; 8]),
            &[0; 32],
            &[0; 32],
            &[0; 32],
        );
        let proof = cred.network_proof(&t);
        assert!(cred.verify_network_proof(&t, &proof));
        // 换 PSK / 换网络名 ⇒ 旧凭据失效（换凭据后授权立即收回）。
        assert!(!cred_b.verify_network_proof(&t, &proof));
        assert!(!cred_other.verify_network_proof(&t, &proof));
    }

    #[test]
    fn fresh_nonce_is_unique() {
        assert_ne!(fresh_nonce(), fresh_nonce());
    }
}
