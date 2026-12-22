//! MobiHop 加密层：Ed25519 身份密钥、X25519 隧道密钥、Noise_IKpsk2 握手、
//! ChaCha20-Poly1305 会话与防重放窗口。
//!
//! 仅使用已审计库（snow / RustCrypto / dalek / blake3），不自研加密算法。
//! 密钥四类分离：身份密钥 ≠ 隧道密钥 ≠ 会话密钥 ≠ 控制面 TLS 凭据（SECURITY_DESIGN §3）。

pub mod acl;
pub mod aead;
pub mod device_credential;
pub mod error;
pub mod identity;
pub mod kdf;
pub mod link_auth;
pub mod pq;
pub mod replay;
pub mod session;

pub use acl::{
    sign_acl, sign_command, sign_command_result, sign_heartbeat, sign_register, verify_acl,
    verify_acl_self_issued, verify_command, verify_command_result, verify_command_self_issued,
    verify_heartbeat, verify_register, HEARTBEAT_MAX_SKEW_MS,
};
pub use device_credential::{
    accept_device_credential, accept_revocation_list, sign_device_credential, sign_revocation_list,
    verify_device_credential, verify_revocation_list,
};
/// Ed25519 签名类型（导出/审计等需要“离线验签”的场景用）。
pub use ed25519_dalek::Signature;
pub use error::CryptoError;
