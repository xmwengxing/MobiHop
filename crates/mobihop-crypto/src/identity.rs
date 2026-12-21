//! 节点身份密钥（Ed25519）与隧道静态密钥（X25519），四类密钥分离（SECURITY_DESIGN §3）。
//!
//! - 身份密钥：描述符/配置签名，[`NodeId`] = `BLAKE3(身份公钥)[0..8]`。
//! - 隧道密钥：Noise 握手静态密钥，派生 E2E 会话；**不得与身份密钥复用**。
//!
//! 私钥类型不提供 `Debug` 明文输出（自定义脱敏），禁止经日志泄露。

use std::fmt;

use ed25519_dalek::{Signature as DalekSignature, Signer, SigningKey, Verifier, VerifyingKey};
use mobihop_proto::NodeId;
use rand::rngs::OsRng;
use rand::RngCore;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

use crate::error::CryptoError;

/// Ed25519 签名（64 字节）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(pub [u8; 64]);

impl Signature {
    /// 从 64 字节构造。
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// 导出 64 字节。
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", blake3::hash(&self.0).to_hex())
    }
}

/// Ed25519 身份签名密钥（私钥）。
pub struct IdentityKey {
    signing: SigningKey,
}

impl IdentityKey {
    /// 用系统 CSPRNG 生成新身份密钥。
    ///
    /// ed25519-dalek 3.0 的 `generate` 要求 rand_core 0.9 的 RNG，而本项目仍用 rand 0.8；
    /// 直接取 32 字节均匀随机数再 `from_bytes`，与 `generate` 同义（ed25519 私钥即 32 字节种子）。
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// 从 32 字节私钥恢复。
    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(secret),
        }
    }

    /// 导出 32 字节私钥（调用方须安全存储，禁止明文落日志）。
    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// 对应公钥。
    pub fn public(&self) -> IdentityPublicKey {
        IdentityPublicKey {
            verifying: self.signing.verifying_key(),
        }
    }

    /// 对消息签名。
    pub fn sign(&self, msg: &[u8]) -> Signature {
        Signature(self.signing.sign(msg).to_bytes())
    }

    /// 由身份公钥派生的节点标识。
    pub fn node_id(&self) -> NodeId {
        self.public().node_id()
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 仅暴露公钥指纹，绝不输出私钥。
        write!(f, "IdentityKey {{ node_id: {} }}", self.node_id())
    }
}

/// Ed25519 身份公钥。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityPublicKey {
    verifying: VerifyingKey,
}

impl IdentityPublicKey {
    /// 从 32 字节压缩公钥构造（非法点拒绝）。
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        VerifyingKey::from_bytes(bytes)
            .map(|verifying| Self { verifying })
            .map_err(|_| CryptoError::Signature)
    }

    /// 导出 32 字节压缩公钥。
    pub fn to_bytes(&self) -> [u8; 32] {
        self.verifying.to_bytes()
    }

    /// 校验签名。
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        let sig = DalekSignature::from_bytes(&sig.0);
        self.verifying
            .verify(msg, &sig)
            .map_err(|_| CryptoError::Signature)
    }

    /// 链路持钥证明使用严格校验（含弱公钥检查）。
    pub(crate) fn verify_strict(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        self.verifying
            .verify_strict(msg, &DalekSignature::from_bytes(&sig.0))
            .map_err(|_| CryptoError::Signature)
    }

    /// `NodeId = BLAKE3(公钥)[0..8]`。
    pub fn node_id(&self) -> NodeId {
        let hash = blake3::hash(&self.to_bytes());
        let mut id = [0u8; 8];
        id.copy_from_slice(&hash.as_bytes()[..8]);
        NodeId(id)
    }
}

impl fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityPublicKey({})", self.node_id())
    }
}

/// X25519 隧道静态密钥（私钥），用于 Noise 握手。
pub struct TunnelKey {
    secret: StaticSecret,
}

impl TunnelKey {
    /// 用系统 CSPRNG 生成新隧道密钥。
    ///
    /// 同 [`IdentityKey::generate`]：x25519-dalek 3.0 的随机接口依赖 rand_core 0.9，
    /// 这里直接取 32 字节均匀随机数再 `from`。
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        Self {
            secret: StaticSecret::from(secret),
        }
    }

    /// 从 32 字节私钥恢复。
    pub fn from_bytes(secret: [u8; 32]) -> Self {
        Self {
            secret: StaticSecret::from(secret),
        }
    }

    /// 导出 32 字节私钥（供 Noise 握手内部使用，调用方须保护）。
    pub fn to_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    /// 对应公钥。
    pub fn public(&self) -> TunnelPublicKey {
        TunnelPublicKey {
            public: X25519Public::from(&self.secret),
        }
    }
}

impl fmt::Debug for TunnelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TunnelKey {{ public: {:?} }}", self.public())
    }
}

/// X25519 隧道公钥。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TunnelPublicKey {
    public: X25519Public,
}

impl TunnelPublicKey {
    /// 从 32 字节构造。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            public: X25519Public::from(bytes),
        }
    }

    /// 导出 32 字节。
    pub fn to_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    /// 借用 32 字节。
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.public.as_bytes()
    }
}

impl fmt::Debug for TunnelPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TunnelPublicKey({})",
            blake3::hash(self.as_bytes()).to_hex()
        )
    }
}
