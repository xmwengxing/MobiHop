//! D7：FIPS 203 ML-KEM-768 封装/解封装与混合会话密钥派生。
//!
//! 只做算法封装，不自研格密码：底层为 RustCrypto `ml-kem`（Apache-2.0 OR MIT）。
//! 密钥协商流程（见 ADR-0024）：
//! 1. 发起方在 Noise IK 首条消息的**认证载荷**里放 1 字节 PQ 能力位；
//! 2. 响应方同意后生成一次性 ML-KEM-768 密钥对，把封装公钥放进 Noise 第二条
//!    消息的认证载荷（与 Noise 握手哈希绑定）；
//! 3. 发起方封装出共享密钥，把密文放进经 Noise 传输态加密的 `KeyMaterial`；
//! 4. 双方把 ML-KEM 共享密钥与随机 `rand`、密文、网络 ID、双方 NodeId 一起
//!    经 BLAKE3 derive_key 派生 `data_key` —— X25519 或 ML-KEM 任一不被攻破，
//!    会话密钥就仍然保密。

use ml_kem::kem::{Ciphertext, Decapsulate, EncapsulationKey, Key, KeyExport};
use ml_kem::{MlKem768, Seed, B32};
use rand::RngCore;

use crate::error::CryptoError;

/// ML-KEM-768 封装公钥长度（FIPS 203）。
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;
/// ML-KEM-768 密文长度（FIPS 203）。
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM-768 共享密钥长度。
pub const ML_KEM_768_SHARED_SECRET_LEN: usize = 32;
/// 一次性解封装密钥的种子长度（FIPS 203 `d || z`）。
pub const ML_KEM_768_SEED_LEN: usize = 64;

type MlKemEk = EncapsulationKey<MlKem768>;
type MlKemCt = Ciphertext<MlKem768>;

/// 握手期持有的 ML-KEM-768 解封装密钥。
///
/// 不实现 `Clone`：一次性密钥只应存在于单个待完成握手中；`Debug` 不输出任何
/// 密钥材料。`ml-kem` 的 `zeroize` feature 负责 Drop 时擦除。
pub struct PqDecapsulationKey(ml_kem::DecapsulationKey<MlKem768>);

impl PqDecapsulationKey {
    /// 用系统 CSPRNG 生成一次性密钥对。
    pub fn generate() -> Self {
        let mut seed = [0u8; ML_KEM_768_SEED_LEN];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    /// 由 64 字节种子恢复（仅供测试/确定性向量使用）。
    pub fn from_seed(seed: [u8; ML_KEM_768_SEED_LEN]) -> Self {
        let seed = Seed::try_from(&seed[..]).expect("64-byte ML-KEM seed");
        Self(ml_kem::DecapsulationKey::from_seed(seed))
    }

    /// 导出封装公钥（1184B），放进 Noise 第二条消息的认证载荷。
    pub fn encapsulation_key_bytes(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    /// 解封装：密文长度/编码非法或密钥不匹配都返回错误（不 Panic）。
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32], CryptoError> {
        if ciphertext.len() != ML_KEM_768_CIPHERTEXT_LEN {
            return Err(CryptoError::KeyLength(ciphertext.len()));
        }
        let ct = MlKemCt::try_from(ciphertext)
            .map_err(|_| CryptoError::PostQuantum("malformed ML-KEM ciphertext".into()))?;
        let shared = self.0.decapsulate(&ct);
        let mut out = [0u8; ML_KEM_768_SHARED_SECRET_LEN];
        out.copy_from_slice(shared.as_ref());
        Ok(out)
    }
}

impl std::fmt::Debug for PqDecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PqDecapsulationKey(<redacted>)")
    }
}

/// 向一次性封装公钥封装共享密钥；返回 `(密文 1088B, 共享密钥 32B)`。
pub fn encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, [u8; 32]), CryptoError> {
    if encapsulation_key.len() != ML_KEM_768_ENCAPSULATION_KEY_LEN {
        return Err(CryptoError::KeyLength(encapsulation_key.len()));
    }
    let ek = Key::<MlKemEk>::try_from(encapsulation_key)
        .map_err(|_| CryptoError::PostQuantum("malformed ML-KEM encapsulation key".into()))?;
    let ek = MlKemEk::new(&ek)
        .map_err(|_| CryptoError::PostQuantum("invalid ML-KEM encapsulation key".into()))?;
    let mut m = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut m);
    let m = B32::try_from(&m[..]).map_err(|_| CryptoError::PostQuantum("ML-KEM RNG".into()))?;
    let (ct, shared): (MlKemCt, B32) = ek.encapsulate_deterministic(&m);
    let mut ss = [0u8; ML_KEM_768_SHARED_SECRET_LEN];
    ss.copy_from_slice(shared.as_ref());
    let ct_bytes: &[u8] = ct.as_ref();
    Ok((ct_bytes.to_vec(), ss))
}

/// 派生混合 `data_key`：`BLAKE3("mobihop/data-key/pq-hybrid/v1", rand || ss || ct || network_id || init_id || resp_id)`.
///
/// 全部输入都参与绑定：密文参与防止同共享密钥的跨会话复用；网络 ID 与双方
/// NodeId 参与防止跨网/跨身份拼接。
pub fn derive_hybrid_data_key(
    rand: &[u8; 32],
    shared_secret: &[u8; 32],
    ciphertext: &[u8],
    network_id: &[u8],
    initiator: &[u8; 8],
    responder: &[u8; 8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("mobihop/data-key/pq-hybrid/v1");
    hasher.update(rand);
    hasher.update(shared_secret);
    hasher.update(&(ciphertext.len() as u32).to_be_bytes());
    hasher.update(ciphertext);
    hasher.update(&(network_id.len() as u32).to_be_bytes());
    hasher.update(network_id);
    hasher.update(initiator);
    hasher.update(responder);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_768_roundtrip_and_sizes() {
        let decap = PqDecapsulationKey::generate();
        let ek = decap.encapsulation_key_bytes();
        assert_eq!(ek.len(), ML_KEM_768_ENCAPSULATION_KEY_LEN);
        let (ct, ss1) = encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), ML_KEM_768_CIPHERTEXT_LEN);
        let ss2 = decap.decapsulate(&ct).unwrap();
        assert_eq!(ss1, ss2, "ML-KEM 共享密钥必须两端一致");
        assert_ne!(ss1, [0u8; 32]);
    }

    #[test]
    fn tampered_ciphertext_never_matches_sender_secret() {
        let decap = PqDecapsulationKey::generate();
        let (mut ct, ss1) = encapsulate(&decap.encapsulation_key_bytes()).unwrap();
        ct[0] ^= 1;
        let ss2 = decap.decapsulate(&ct).unwrap();
        assert_ne!(ss1, ss2, "ML-KEM 隐式拒绝：篡改后必须得到不同共享密钥");
    }

    #[test]
    fn malformed_lengths_are_rejected() {
        let decap = PqDecapsulationKey::generate();
        assert!(decap.decapsulate(&[0u8; 10]).is_err());
        assert!(encapsulate(&[0u8; 10]).is_err());
    }

    #[test]
    fn hybrid_key_binds_every_input() {
        let rand = [1u8; 32];
        let ss = [2u8; 32];
        let ct = [3u8; 1088];
        let base = derive_hybrid_data_key(&rand, &ss, &ct, b"net", &[4u8; 8], &[5u8; 8]);
        let mut rand2 = rand;
        rand2[0] ^= 1;
        assert_ne!(
            base,
            derive_hybrid_data_key(&rand2, &ss, &ct, b"net", &[4u8; 8], &[5u8; 8])
        );
        let mut ss2 = ss;
        ss2[0] ^= 1;
        assert_ne!(
            base,
            derive_hybrid_data_key(&rand, &ss2, &ct, b"net", &[4u8; 8], &[5u8; 8])
        );
        let mut ct2 = ct;
        ct2[0] ^= 1;
        assert_ne!(
            base,
            derive_hybrid_data_key(&rand, &ss, &ct2, b"net", &[4u8; 8], &[5u8; 8])
        );
        assert_ne!(
            base,
            derive_hybrid_data_key(&rand, &ss, &ct, b"net2", &[4u8; 8], &[5u8; 8])
        );
        assert_ne!(
            base,
            derive_hybrid_data_key(&rand, &ss, &ct, b"net", &[9u8; 8], &[5u8; 8])
        );
        assert_ne!(
            base,
            derive_hybrid_data_key(&rand, &ss, &ct, b"net", &[4u8; 8], &[9u8; 8])
        );
    }
}
