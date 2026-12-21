//! E-8：多 Agent 身份签名 —— 设备为 Agent 签发**短期 Ed25519 证书**。
//!
//! 背景：`caller_agent` 维度原先由调用方**自报**（`params.agent`），任何设备都能
//! 声称自己是 `codex-home`；授权策略里按智能体名写的规则因此不可信。
//!
//! 做法：调用方设备用**自己的身份密钥**（与节点描述符签名同一把）签一张证书，
//! 内容绑定 `(agent_id, device_id, 签发/过期时间, nonce)`；调用时随 `tools/call`
//! 一起带上。被调方校验：
//! 1. 证书里的 `device_id` 必须等于**已认证对端**的 NodeId（不能拿别人的证书）；
//! 2. 签名必须能用**该对端的身份公钥**验过（公钥来自签名描述符）；
//! 3. 未过期（容忍 30s 时钟偏移）。
//!
//! 三者都过 ⇒ `caller_agent` 不可伪造。缺证书时行为不变（向后兼容），除非节点显式
//! 要求证书（[`RemoteAgentEndpoint::with_required_agent_cert`]）。

use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey, Signature};
use mobihop_proto::NodeId;
use serde::{Deserialize, Serialize};

/// 证书默认有效期（10 分钟；短有效期是「短期证书」的本意）。
pub const AGENT_CERT_DEFAULT_TTL_MS: u64 = 10 * 60 * 1000;
/// 允许的时钟偏移（避免刚签发的证书因抖动被判为「未来」）。
pub const AGENT_CERT_CLOCK_SKEW_MS: u64 = 30_000;
/// 签名域分隔前缀（防止把别的用途的签名当成证书）。
const SIGN_PREFIX: &str = "mobihop/agent-cert/v1|";

/// Agent 身份证书（随 `tools/call` 的 `params.agentCert` 传输）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCertificate {
    /// Agent 标识（与授权策略的 `caller_agent` 维度对应）。
    pub agent_id: String,
    /// 签发设备 NodeId（十六进制）。
    pub device_id: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// 随机 nonce（防重放；同一证书在有效期内可重复使用）。
    pub nonce: String,
    /// 设备身份密钥对上述字段的签名（hex）。
    pub signature: String,
}

impl AgentCertificate {
    /// 被签名的规范化载荷（字段顺序固定，跨进程稳定）。
    fn signing_payload(&self) -> Vec<u8> {
        format!(
            "{SIGN_PREFIX}{}|{}|{}|{}|{}",
            self.agent_id, self.device_id, self.issued_at_ms, self.expires_at_ms, self.nonce
        )
        .into_bytes()
    }

    /// 用设备身份密钥签发一张证书。
    pub fn issue(
        identity: &IdentityKey,
        agent_id: impl Into<String>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Self {
        let agent_id = agent_id.into();
        let mut nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let mut cert = Self {
            agent_id,
            device_id: identity.node_id().to_string(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            nonce: nonce.iter().map(|b| format!("{b:02x}")).collect(),
            signature: String::new(),
        };
        let signature = identity.sign(&cert.signing_payload());
        cert.signature = signature
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        cert
    }

    /// 校验证书：设备绑定 + 签名 + 有效期。
    pub fn verify(
        &self,
        peer: &NodeId,
        peer_public_key: &IdentityPublicKey,
        now_ms: u64,
    ) -> Result<(), String> {
        if self.device_id != peer.to_string() {
            return Err(format!(
                "证书设备 {} 与已认证对端 {} 不符",
                self.device_id, peer
            ));
        }
        if self.agent_id.trim().is_empty()
            || self.agent_id.len() > 64
            || self.agent_id != self.agent_id.trim()
            || self.agent_id.chars().any(char::is_control)
        {
            return Err("证书 agentId 非法".into());
        }
        if now_ms.saturating_add(AGENT_CERT_CLOCK_SKEW_MS) < self.issued_at_ms {
            return Err("证书尚未生效（时钟偏移）".into());
        }
        if now_ms > self.expires_at_ms.saturating_add(AGENT_CERT_CLOCK_SKEW_MS) {
            return Err("证书已过期".into());
        }
        let signature =
            decode_hex(&self.signature).ok_or_else(|| "证书签名不是合法十六进制".to_string())?;
        let signature = Signature::from_bytes(signature);
        peer_public_key
            .verify(&self.signing_payload(), &signature)
            .map_err(|_| "证书签名校验失败".to_string())
    }
}

/// 被调方提供的「对端身份公钥」查询（由节点用路由表 / 描述符实现）。
pub trait PeerKeyResolver: Send + Sync {
    /// 返回该对端的身份公钥；未知对端返回 `None`（⇒ 证书不可验证）。
    fn peer_public_key(&self, peer: &NodeId) -> Option<IdentityPublicKey>;
}

fn decode_hex(text: &str) -> Option<[u8; 64]> {
    if text.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk).ok()?;
        out[index] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> IdentityKey {
        IdentityKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn issued_certificate_verifies_for_its_own_device() {
        let identity = key();
        let peer = identity.node_id();
        let cert =
            AgentCertificate::issue(&identity, "codex-home", 1_000, AGENT_CERT_DEFAULT_TTL_MS);
        assert_eq!(cert.device_id, peer.to_string());
        cert.verify(&peer, &identity.public(), 2_000).unwrap();
    }

    #[test]
    fn certificate_from_another_device_is_rejected() {
        let identity = key();
        let other = IdentityKey::from_bytes(&[9u8; 32]);
        let cert = AgentCertificate::issue(&identity, "codex-home", 1_000, 60_000);
        // 拿别人的证书冒充：设备不匹配 / 公钥验不过。
        let err = cert
            .verify(&other.node_id(), &other.public(), 2_000)
            .unwrap_err();
        assert!(err.contains("不符") || err.contains("签名"), "{err}");
    }

    #[test]
    fn tampered_agent_id_breaks_the_signature() {
        let identity = key();
        let peer = identity.node_id();
        let mut cert = AgentCertificate::issue(&identity, "codex-home", 1_000, 60_000);
        cert.agent_id = "root".into();
        let err = cert.verify(&peer, &identity.public(), 2_000).unwrap_err();
        assert!(err.contains("签名"), "{err}");
    }

    #[test]
    fn expired_certificate_is_rejected() {
        let identity = key();
        let peer = identity.node_id();
        let cert = AgentCertificate::issue(&identity, "codex-home", 1_000, 1_000);
        let err = cert
            .verify(&peer, &identity.public(), 1_000_000)
            .unwrap_err();
        assert!(err.contains("过期"), "{err}");
    }

    #[test]
    fn certificate_round_trips_through_json() {
        let identity = key();
        let cert = AgentCertificate::issue(&identity, "codex-home", 1_000, 60_000);
        let text = serde_json::to_string(&cert).unwrap();
        let back: AgentCertificate = serde_json::from_str(&text).unwrap();
        assert_eq!(back, cert);
        back.verify(&identity.node_id(), &identity.public(), 2_000)
            .unwrap();
    }
}
