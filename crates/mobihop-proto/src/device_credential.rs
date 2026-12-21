//! ADR-0022：按设备凭据与签名吊销列表（线类型，节点侧与签发方共用）。
//!
//! 信任模型（与 `SignedAcl` 同一范式）：**网络签发者密钥**（Ed25519）签发，
//! 与设备身份密钥 / 隧道密钥 / 会话密钥严格分离。接收方只接受
//! 「验签通过 + `issuer_pubkey` 在本网络信任锚内 + `network_id` 匹配」的凭据。
//!
//! **PSK 仍是第一道准入**（ADR-0004）：本模块是叠加在其上的第二道，
//! 旧节点完全感知不到它（独立消息类型，旧节点 `TryFrom<u8>` 解不出即忽略）。

use serde::{Deserialize, Serialize};

use crate::header::NodeId;
use crate::ProtoError;

/// 设备凭据：签发者对「该 `node_id` 获准进入本网络」的不可伪造声明。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCredential {
    /// 绑定目的网络（`BLAKE3(network_name)`），防跨网重放。
    pub network_id: [u8; 32],
    /// 被授权设备；**必须等于 `BLAKE3(identity_pubkey)[0..8]`**（设备不能自称）。
    pub node_id: NodeId,
    /// 设备身份公钥（与 `NodeDescriptor` 同一把，不可换）。
    pub identity_pubkey: [u8; 32],
    /// 签发时刻（毫秒）。
    pub issued_at_ms: u64,
    /// 过期时刻（毫秒）；`0` = 不过期。
    pub expires_at_ms: u64,
    /// 签发者 Ed25519 公钥。
    pub issuer_pubkey: [u8; 32],
    /// 签发者对 [`Self::signing_bytes`] 的 64 字节签名。
    pub signature: Vec<u8>,
}

impl DeviceCredential {
    /// 签名基线：`signature` 清空后的 MessagePack named 编码（与控制面其它签名体一致）。
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let mut copy = self.clone();
        copy.signature.clear();
        rmp_serde::to_vec_named(&copy).map_err(|e| ProtoError::Serialization(e.to_string()))
    }

    /// 是否已过期（`expires_at_ms == 0` 视为永不过期）。
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms != 0 && now_ms >= self.expires_at_ms
    }
}

/// 签名吊销列表：定点止血，**不需全网轮换 PSK**。
///
/// `version` 单调递增 —— 接收方只接受更高版本，因此旧列表**无法回滚**重新生效。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    /// 单调递增版本号；接收方只接受更高版本（防回滚）。
    pub version: u64,
    /// 绑定目的网络，防跨网重放。
    pub network_id: [u8; 32],
    /// 签发时刻（毫秒）。
    pub issued_at_ms: u64,
    /// 被吊销的设备（升序去重由签发方保证；接收方按集合语义使用）。
    pub revoked: Vec<NodeId>,
    /// 签发者 Ed25519 公钥。
    pub issuer_pubkey: [u8; 32],
    /// 签发者对 [`Self::signing_bytes`] 的 64 字节签名。
    pub signature: Vec<u8>,
}

impl RevocationList {
    /// 签名基线：`signature` 清空后的 MessagePack named 编码。
    ///
    /// ⚠️ `revoked` **先排序去重再编码**：签发方与接收方必须对「同一份列表」
    /// 得到逐字节相同的签名基线，否则验签会因为顺序差异而失败。
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let mut copy = self.clone();
        copy.signature.clear();
        copy.revoked.sort();
        copy.revoked.dedup();
        rmp_serde::to_vec_named(&copy).map_err(|e| ProtoError::Serialization(e.to_string()))
    }

    /// 某设备是否在吊销名单里（线性查表；名单规模是「被踢掉的设备数」，极小）。
    pub fn contains(&self, id: NodeId) -> bool {
        self.revoked.contains(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred() -> DeviceCredential {
        DeviceCredential {
            network_id: [7; 32],
            node_id: NodeId([1; 8]),
            identity_pubkey: [2; 32],
            issued_at_ms: 1_000,
            expires_at_ms: 0,
            issuer_pubkey: [3; 32],
            signature: vec![9; 64],
        }
    }

    #[test]
    fn signing_bytes_excludes_signature() {
        let mut c = cred();
        let with_sig = c.signing_bytes().unwrap();
        c.signature.clear();
        let without = c.signing_bytes().unwrap();
        assert_eq!(with_sig, without, "签名基线必须与 signature 字段无关");
    }

    #[test]
    fn expiry_sentinel_zero_never_expires() {
        let c = cred();
        assert!(!c.is_expired(u64::MAX), "expires_at_ms=0 表示永不过期");
        let mut expiring = c.clone();
        expiring.expires_at_ms = 5_000;
        assert!(!expiring.is_expired(4_999));
        assert!(expiring.is_expired(5_000), "到期时刻本身即视为过期");
    }

    #[test]
    fn revocation_signing_bytes_is_order_insensitive() {
        let a = RevocationList {
            version: 1,
            network_id: [0; 32],
            issued_at_ms: 0,
            revoked: vec![NodeId([3; 8]), NodeId([1; 8]), NodeId([3; 8])],
            issuer_pubkey: [0; 32],
            signature: vec![],
        };
        let mut b = a.clone();
        b.revoked = vec![NodeId([1; 8]), NodeId([3; 8])];
        assert_eq!(
            a.signing_bytes().unwrap(),
            b.signing_bytes().unwrap(),
            "同一集合的不同顺序/重复必须得到同一签名基线"
        );
    }

    #[test]
    fn revocation_contains_uses_set_semantics() {
        let list = RevocationList {
            version: 2,
            network_id: [0; 32],
            issued_at_ms: 0,
            revoked: vec![NodeId([1; 8]), NodeId([2; 8])],
            issuer_pubkey: [0; 32],
            signature: vec![],
        };
        assert!(list.contains(NodeId([1; 8])));
        assert!(!list.contains(NodeId([9; 8])));
    }
}
