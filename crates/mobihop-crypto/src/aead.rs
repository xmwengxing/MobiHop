//! ChaCha20-Poly1305 AEAD 封装（RFC 8439）。
//!
//! 数据面 nonce = `epoch_id(u32 BE) || counter(u64 BE)`（12 字节），
//! `epoch_id` 由 `data_key` 经 BLAKE3 派生（见 `session::derive_epoch_id`）；rekey 换新 `data_key`
//! 即换新 epoch，杜绝 counter 重置导致 nonce 复用。
//! 方向性密钥由会话主密钥经 BLAKE3 派生（i2r / r2i 分离），AAD 绑定 32B 报文头。
//! 仅使用已审计库，不自研加密算法（SECURITY_DESIGN §4）。
//!
//! **P1.6**：实现由 RustCrypto `chacha20poly1305` 换成 `ring::aead`
//! （算法与 nonce 纪律完全不变，改动只在实现层）。依据是本机实测：
//! 同一算法 `ring` 在 64B 上快 8.2×、在 1384B（MTU 满包）上快 3.0×，
//! 且 `ring` 原本就经 rustls 在依赖树中（不新增 crate、许可证不变）。
//! 详见外部归档：`架构与安全文档` 与 ADR-0014。

use bytes::BytesMut;
use mobihop_proto::HEADER_LEN;
use ring::aead::{Aad, LessSafeKey, Nonce as RingNonce, UnboundKey, CHACHA20_POLY1305};

use crate::error::CryptoError;

/// AEAD 密钥字节数。
pub const KEY_LEN: usize = 32;
/// AEAD nonce 字节数（epoch_id 4 + counter 8）。
pub const NONCE_LEN: usize = 12;
/// Poly1305 认证标签字节数。
pub const TAG_LEN: usize = 16;

/// 由 `epoch_id` 与 `counter` 构造 12 字节 nonce（Big-Endian）。
pub fn make_nonce(epoch_id: u32, counter: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..4].copy_from_slice(&epoch_id.to_be_bytes());
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// 由会话主密钥派生方向性密钥：`BLAKE3(data_key || label)`。
pub fn derive_directional_key(data_key: &[u8; KEY_LEN], label: &[u8]) -> [u8; KEY_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data_key);
    hasher.update(label);
    *hasher.finalize().as_bytes()
}

/// 单个方向（固定密钥）的 AEAD 句柄。
pub struct Aead {
    key: LessSafeKey,
}

impl Aead {
    /// 用 32 字节密钥构造。
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, key).expect("ChaCha20-Poly1305 只接受 32 字节密钥");
        Self {
            key: LessSafeKey::new(unbound),
        }
    }

    /// 以 `epoch_id||counter` 为 nonce 加密，返回密文 + 16B 标签。
    pub fn seal(
        &self,
        epoch_id: u32,
        counter: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.seal_with_nonce(&make_nonce(epoch_id, counter), aad, plaintext)
    }

    /// 以 `epoch_id||counter` 为 nonce 解密并校验标签。
    pub fn open(
        &self,
        epoch_id: u32,
        counter: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.open_with_nonce(&make_nonce(epoch_id, counter), aad, ciphertext)
    }

    /// 以原始 12 字节 nonce 加密（供已知答案向量测试）。
    ///
    /// `nonce` 的唯一性由调用方保证（即协议侧的 `epoch||counter` 纪律）。
    pub fn seal_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut out,
            )
            .map_err(|_| CryptoError::Encrypt)?;
        Ok(out)
    }

    /// 以原始 12 字节 nonce 解密（供已知答案向量测试）。
    pub fn open_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut out = ciphertext.to_vec();
        let len = self
            .key
            .open_in_place(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut out,
            )
            .map_err(|_| CryptoError::Decrypt)?
            .len();
        out.truncate(len);
        Ok(out)
    }

    /// 原地加密：`buf` 布局为 `HEADER_LEN` 字节头 + 明文，容量需额外容纳 `TAG_LEN`。
    /// 加密后 `buf` 变为头 + 密文 + 标签，不新增堆分配（容量由调用方预留）。
    pub fn seal_in_place(
        &self,
        epoch_id: u32,
        counter: u64,
        aad: &[u8],
        buf: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        self.seal_in_place_with_nonce(&make_nonce(epoch_id, counter), aad, buf)
    }

    /// 原地加密（原始 nonce）。
    pub fn seal_in_place_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        if buf.len() < HEADER_LEN {
            return Err(CryptoError::Encrypt);
        }
        let tag = self
            .key
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut buf[HEADER_LEN..],
            )
            .map_err(|_| CryptoError::Encrypt)?;
        buf.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// 原地解密：`buf` 布局为密文 + 标签。
    /// 解密成功后 `buf` 截断为明文，返回明文长度。
    pub fn open_in_place(
        &self,
        epoch_id: u32,
        counter: u64,
        aad: &[u8],
        buf: &mut BytesMut,
    ) -> Result<usize, CryptoError> {
        self.open_in_place_with_nonce(&make_nonce(epoch_id, counter), aad, buf)
    }

    /// 原地解密（原始 nonce）。
    pub fn open_in_place_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut BytesMut,
    ) -> Result<usize, CryptoError> {
        if buf.len() < TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        let plaintext_len = self
            .key
            .open_in_place(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                buf.as_mut(),
            )
            .map_err(|_| CryptoError::Decrypt)?
            .len();
        buf.truncate(plaintext_len);
        Ok(plaintext_len)
    }
}
