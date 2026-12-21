//! ADR-0022：设备凭据与吊销列表的签发 / 验签。
//!
//! 纪律（与 [`crate::acl`] 的控制面签名同一范式）：
//! - **网络签发者密钥**（Ed25519）签发，与设备身份密钥 / 隧道密钥 / 会话密钥严格分离；
//! - 接收方只接受「验签通过 + `issuer_pubkey` 命中本网络信任锚 + `network_id` 匹配 +
//!   未过期」的凭据；任一不满足即**拒绝**（fail-closed）；
//! - `node_id` 必须等于 `BLAKE3(identity_pubkey)[0..8]` —— 设备**不能自称**身份。

use mobihop_proto::{DeviceCredential, NodeId, RevocationList};

use crate::error::CryptoError;
use crate::identity::{IdentityKey, IdentityPublicKey, Signature};

fn sig_array(sig: &[u8]) -> Result<[u8; 64], CryptoError> {
    sig.try_into().map_err(|_| CryptoError::Signature)
}

/// 签发者为一台设备签发入网凭据（写入 `issuer_pubkey` 与 `signature`）。
pub fn sign_device_credential(
    issuer: &IdentityKey,
    cred: &mut DeviceCredential,
) -> Result<(), CryptoError> {
    cred.issuer_pubkey = issuer.public().to_bytes();
    cred.signature.clear();
    let bytes = cred.signing_bytes().map_err(|_| CryptoError::Signature)?;
    cred.signature = issuer.sign(&bytes).to_bytes().to_vec();
    Ok(())
}

/// 验签一份设备凭据（不检查有效期 / 信任锚 / network_id —— 那些属策略层）。
///
/// 校验：签名有效 + `node_id` 与 `identity_pubkey` 派生一致（防自称）。
pub fn verify_device_credential(cred: &DeviceCredential) -> Result<(), CryptoError> {
    let sig = sig_array(&cred.signature)?;
    let issuer = IdentityPublicKey::from_bytes(&cred.issuer_pubkey)?;
    let device = IdentityPublicKey::from_bytes(&cred.identity_pubkey)?;
    if device.node_id() != cred.node_id {
        return Err(CryptoError::PeerMismatch);
    }
    let bytes = cred.signing_bytes().map_err(|_| CryptoError::Signature)?;
    issuer.verify(&bytes, &Signature::from_bytes(sig))
}

/// 完整验收一份设备凭据：验签 + 信任锚 + 网络绑定 + 有效期 + 目标身份。
///
/// **任一条件不满足都必须拒绝**（fail-closed）。`expected_issuer` 是本网络的签发者公钥
/// （来自邀请链接 / 本机签发者密钥），`expected_network_id` 防跨网重放。
pub fn accept_device_credential(
    cred: &DeviceCredential,
    expected_issuer: &[u8; 32],
    expected_network_id: &[u8; 32],
    expected_node: NodeId,
    now_ms: u64,
) -> Result<(), CryptoError> {
    // 先做廉价判定，再付验签代价。
    if &cred.issuer_pubkey != expected_issuer {
        return Err(CryptoError::Signature);
    }
    if &cred.network_id != expected_network_id {
        return Err(CryptoError::Signature);
    }
    if cred.node_id != expected_node {
        return Err(CryptoError::PeerMismatch);
    }
    if cred.is_expired(now_ms) {
        return Err(CryptoError::Signature);
    }
    verify_device_credential(cred)
}

/// 签发者签发一份吊销列表（写入 `issuer_pubkey` 与 `signature`）。
pub fn sign_revocation_list(
    issuer: &IdentityKey,
    list: &mut RevocationList,
) -> Result<(), CryptoError> {
    list.issuer_pubkey = issuer.public().to_bytes();
    // 先规范化，保证签出去的基线与接收方重算的基线逐字节一致。
    list.revoked.sort();
    list.revoked.dedup();
    list.signature.clear();
    let bytes = list.signing_bytes().map_err(|_| CryptoError::Signature)?;
    list.signature = issuer.sign(&bytes).to_bytes().to_vec();
    Ok(())
}

/// 验签一份吊销列表（不检查 version / 信任锚 / network_id —— 那些属策略层）。
pub fn verify_revocation_list(list: &RevocationList) -> Result<(), CryptoError> {
    let sig = sig_array(&list.signature)?;
    let issuer = IdentityPublicKey::from_bytes(&list.issuer_pubkey)?;
    let bytes = list.signing_bytes().map_err(|_| CryptoError::Signature)?;
    issuer.verify(&bytes, &Signature::from_bytes(sig))
}

/// 完整验收一份吊销列表：验签 + 信任锚 + 网络绑定。
///
/// **版本单调性由调用方负责**（只接受比本地更高 `version` 的列表，防回滚）；
/// 本函数只管「这份列表本身是否由本网络签发者签发、且属于本网络」。
pub fn accept_revocation_list(
    list: &RevocationList,
    expected_issuer: &[u8; 32],
    expected_network_id: &[u8; 32],
) -> Result<(), CryptoError> {
    if &list.issuer_pubkey != expected_issuer {
        return Err(CryptoError::Signature);
    }
    if &list.network_id != expected_network_id {
        return Err(CryptoError::Signature);
    }
    verify_revocation_list(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf;

    const NET: &str = "cred-net";
    const NOW: u64 = 10_000;

    fn issue(issuer: &IdentityKey, device: &IdentityKey, expires_at_ms: u64) -> DeviceCredential {
        let mut cred = DeviceCredential {
            network_id: kdf::network_id(NET),
            node_id: device.node_id(),
            identity_pubkey: device.public().to_bytes(),
            issued_at_ms: NOW,
            expires_at_ms,
            issuer_pubkey: [0; 32],
            signature: Vec::new(),
        };
        sign_device_credential(issuer, &mut cred).unwrap();
        cred
    }

    #[test]
    fn roundtrip_accepts_valid_credential() {
        let issuer = IdentityKey::generate();
        let device = IdentityKey::generate();
        let cred = issue(&issuer, &device, 0);
        accept_device_credential(
            &cred,
            &issuer.public().to_bytes(),
            &kdf::network_id(NET),
            device.node_id(),
            NOW,
        )
        .unwrap();
    }

    #[test]
    fn other_issuer_cannot_mint_a_credential() {
        // 攻击者用自己的密钥签发，声称由真签发者授权 ⇒ 必须拒绝。
        let real = IdentityKey::generate();
        let attacker = IdentityKey::generate();
        let device = IdentityKey::generate();
        let mut forged = issue(&attacker, &device, 0);
        forged.issuer_pubkey = real.public().to_bytes();
        assert!(accept_device_credential(
            &forged,
            &real.public().to_bytes(),
            &kdf::network_id(NET),
            device.node_id(),
            NOW
        )
        .is_err());
    }

    #[test]
    fn device_cannot_claim_another_node_id() {
        let issuer = IdentityKey::generate();
        let device = IdentityKey::generate();
        let other = IdentityKey::generate();
        let mut cred = issue(&issuer, &device, 0);
        cred.node_id = other.node_id();
        // 重新签也救不回来：node_id 绑定在验签里被强制校验。
        sign_device_credential(&issuer, &mut cred).unwrap();
        assert!(verify_device_credential(&cred).is_err());
    }

    #[test]
    fn tampered_expiry_is_rejected() {
        let issuer = IdentityKey::generate();
        let device = IdentityKey::generate();
        let mut cred = issue(&issuer, &device, 0);
        cred.expires_at_ms = NOW + 1;
        assert!(accept_device_credential(
            &cred,
            &issuer.public().to_bytes(),
            &kdf::network_id(NET),
            device.node_id(),
            NOW
        )
        .is_err());
    }

    #[test]
    fn expired_credential_is_rejected() {
        let issuer = IdentityKey::generate();
        let device = IdentityKey::generate();
        let cred = issue(&issuer, &device, NOW);
        assert!(accept_device_credential(
            &cred,
            &issuer.public().to_bytes(),
            &kdf::network_id(NET),
            device.node_id(),
            NOW
        )
        .is_err());
    }

    #[test]
    fn credential_from_another_network_is_rejected() {
        let issuer = IdentityKey::generate();
        let device = IdentityKey::generate();
        let cred = issue(&issuer, &device, 0);
        assert!(accept_device_credential(
            &cred,
            &issuer.public().to_bytes(),
            &kdf::network_id("other-net"),
            device.node_id(),
            NOW
        )
        .is_err());
    }

    #[test]
    fn credential_for_another_device_is_rejected() {
        let issuer = IdentityKey::generate();
        let device = IdentityKey::generate();
        let other = IdentityKey::generate();
        let cred = issue(&issuer, &device, 0);
        assert!(accept_device_credential(
            &cred,
            &issuer.public().to_bytes(),
            &kdf::network_id(NET),
            other.node_id(),
            NOW
        )
        .is_err());
    }

    fn list(issuer: &IdentityKey, revoked: Vec<NodeId>, version: u64) -> RevocationList {
        let mut l = RevocationList {
            version,
            network_id: kdf::network_id(NET),
            issued_at_ms: NOW,
            revoked,
            issuer_pubkey: [0; 32],
            signature: Vec::new(),
        };
        sign_revocation_list(issuer, &mut l).unwrap();
        l
    }

    #[test]
    fn revocation_roundtrip_and_order_insensitivity() {
        let issuer = IdentityKey::generate();
        let a = NodeId([1; 8]);
        let b = NodeId([2; 8]);
        let l1 = list(&issuer, vec![b, a], 3);
        let l2 = list(&issuer, vec![a, b], 3);
        assert_eq!(l1.signature, l2.signature, "同一集合必须得到同一签名");
        accept_revocation_list(&l1, &issuer.public().to_bytes(), &kdf::network_id(NET)).unwrap();
        assert!(l1.contains(a) && l1.contains(b));
    }

    #[test]
    fn revocation_from_other_issuer_is_rejected() {
        let real = IdentityKey::generate();
        let attacker = IdentityKey::generate();
        let mut forged = list(&attacker, vec![NodeId([9; 8])], 9);
        forged.issuer_pubkey = real.public().to_bytes();
        assert!(
            accept_revocation_list(&forged, &real.public().to_bytes(), &kdf::network_id(NET))
                .is_err()
        );
    }

    #[test]
    fn revocation_tampered_version_is_rejected() {
        let issuer = IdentityKey::generate();
        let mut l = list(&issuer, vec![NodeId([1; 8])], 1);
        l.version = 99;
        assert!(
            accept_revocation_list(&l, &issuer.public().to_bytes(), &kdf::network_id(NET)).is_err()
        );
    }
}
