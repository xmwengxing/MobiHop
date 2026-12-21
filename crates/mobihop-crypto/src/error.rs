//! 加密层统一错误类型。

/// 加密层错误。
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// AEAD 加密失败（库内部错误，正常路径不应触发）。
    #[error("aead encryption failed")]
    Encrypt,
    /// AEAD 认证/解密失败（密钥错误、密文篡改或 nonce 不匹配）。
    #[error("aead authentication failed")]
    Decrypt,
    /// 密钥长度非法。
    #[error("invalid key length: {0}")]
    KeyLength(usize),
    /// 命中防重放窗口（重复或过旧 counter）。
    #[error("replay rejected")]
    Replay,
    /// Noise 握手失败。
    #[error("handshake failed: {0}")]
    Handshake(String),
    /// 签名校验失败。
    #[error("invalid signature")]
    Signature,
    /// 会话尚未建立。
    #[error("session not established")]
    NotEstablished,
    /// 对端身份与预期不符。
    #[error("peer identity mismatch")]
    PeerMismatch,
    /// 后量子（ML-KEM）参数/密文/握手载荷非法。
    #[error("post-quantum error: {0}")]
    PostQuantum(String),
    /// 发送计数器到达 `REKEY_PACKET_LIMIT`（H0-4 硬门禁）。
    ///
    /// 继续用同一密钥发会复用 nonce，必须 rekey。文案不含任何密钥信息。
    #[error("send key exhausted (rekey required)")]
    KeyExhausted,
}
