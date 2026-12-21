//! P1-2：入网审批端点的控制 API 契约。
//!
//! 覆盖：鉴权、非签发者拒绝、策略切换、批准 / 拒绝、身份公钥与 node_id 绑定校验，
//! 以及**默认策略为 `auto`** 这条不能被破坏的回归锁。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::config::{
    ApprovalInfo, ApprovalPolicyResult, ConfigStoreError, DeviceApproveResult, DeviceRevokeResult,
    NodeDeviceAdmission, RevocationInfo,
};
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;

const TOKEN: &str = "p1-2-approval-token";

struct DemoView {
    node_id: NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "p12-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }
    fn next_hop(&self, _target: NodeId) -> Option<NodeId> {
        None
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        Vec::new()
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

/// 最小可用的准入后端（只验证控制面契约，不接真实 Router）。
struct DemoAdmission {
    is_issuer: bool,
    policy: Mutex<String>,
    /// 记录批准调用，便于断言「身份公钥与 node_id 不匹配」被拒。
    approved: Mutex<Vec<(String, String)>>,
}

impl DemoAdmission {
    fn issuer() -> Self {
        Self {
            is_issuer: true,
            policy: Mutex::new("auto".into()),
            approved: Mutex::new(Vec::new()),
        }
    }
    fn non_issuer() -> Self {
        Self {
            is_issuer: false,
            policy: Mutex::new("auto".into()),
            approved: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl NodeDeviceAdmission for DemoAdmission {
    async fn revocations(&self) -> Result<RevocationInfo, ConfigStoreError> {
        Ok(RevocationInfo {
            version: 0,
            issuer_pubkey: "ab".repeat(32),
            revoked: Vec::new(),
            is_issuer: self.is_issuer,
        })
    }
    async fn revoke_device(&self, node_id: &str) -> Result<DeviceRevokeResult, ConfigStoreError> {
        Ok(DeviceRevokeResult {
            node_id: node_id.to_string(),
            version: 1,
            enforced: true,
            message: "demo".into(),
        })
    }
    async fn approvals(&self) -> Result<ApprovalInfo, ConfigStoreError> {
        let policy = self.policy.lock().unwrap().clone();
        Ok(ApprovalInfo {
            policy,
            entries: Vec::new(),
            pending: 0,
            is_issuer: self.is_issuer,
        })
    }
    async fn approve_device(
        &self,
        node_id: &str,
        identity_pubkey: &str,
    ) -> Result<DeviceApproveResult, ConfigStoreError> {
        if !self.is_issuer {
            return Err(ConfigStoreError::Invalid(
                "本机不是本网络的签发者，无法批准设备".into(),
            ));
        }
        // node_id 必须是 BLAKE3(identity_pubkey)[0..8]：设备不能自称。
        let pk = parse_pubkey(identity_pubkey)
            .map_err(|e| ConfigStoreError::Invalid(format!("身份公钥不合法：{e}")))?;
        let derived = IdentityKey::from_bytes(&[0u8; 32]).public().to_bytes();
        let _ = derived;
        let device = mobihop_crypto::identity::IdentityPublicKey::from_bytes(&pk)
            .map_err(|e| ConfigStoreError::Invalid(format!("身份公钥不合法：{e}")))?;
        if device.node_id().to_string() != node_id.trim() {
            return Err(ConfigStoreError::Invalid(
                "身份公钥与设备 id 不匹配（node_id 必须是 BLAKE3(identity_pubkey)[0..8]）".into(),
            ));
        }
        self.approved
            .lock()
            .unwrap()
            .push((node_id.to_string(), identity_pubkey.to_string()));
        Ok(DeviceApproveResult {
            node_id: node_id.to_string(),
            changed: true,
            enforced: true,
            credential_sent: true,
            message: "demo".into(),
        })
    }
    async fn reject_device(&self, _node_id: &str) -> Result<bool, ConfigStoreError> {
        if !self.is_issuer {
            return Err(ConfigStoreError::Invalid(
                "本机不是本网络的签发者，无法拒绝设备".into(),
            ));
        }
        Ok(true)
    }
    async fn set_approval_policy(
        &self,
        policy: &str,
    ) -> Result<ApprovalPolicyResult, ConfigStoreError> {
        if !self.is_issuer {
            return Err(ConfigStoreError::Invalid(
                "本机不是本网络的签发者，无法切换审批策略".into(),
            ));
        }
        let normalized = match policy.trim().to_ascii_lowercase().as_str() {
            "auto" => "auto",
            "manual" => "manual",
            other => {
                return Err(ConfigStoreError::Invalid(format!(
                    "未知审批策略 {other}（只接受 auto / manual）"
                )))
            }
        };
        *self.policy.lock().unwrap() = normalized.to_string();
        Ok(ApprovalPolicyResult {
            policy: normalized.to_string(),
            message: "demo".into(),
        })
    }
}

fn parse_pubkey(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err(format!("长度须为 64，实际 {}", text.len()));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in text.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        out[i] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn spawn(admission: Arc<dyn NodeDeviceAdmission>) -> SocketAddr {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_device_admission(admission);
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            b.len()
        ));
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (
        status,
        String::from_utf8_lossy(&buf[split + 4..]).into_owned(),
    )
}

/// 审批端点必须鉴权（设备准入是安全边界）。
#[tokio::test]
async fn approval_endpoints_require_bearer_token() {
    let addr = spawn(Arc::new(DemoAdmission::issuer())).await;
    for (method, path, body) in [
        ("GET", "/api/v1/node/devices/approvals", None),
        (
            "POST",
            "/api/v1/node/devices/approve",
            Some(r#"{"nodeId":"aa","identityPubkey":"ab"}"#),
        ),
        (
            "POST",
            "/api/v1/node/devices/reject",
            Some(r#"{"nodeId":"aa","confirm":true}"#),
        ),
        (
            "POST",
            "/api/v1/node/devices/approval-policy",
            Some(r#"{"policy":"manual"}"#),
        ),
    ] {
        let (status, _) = request(addr, method, path, None, body).await;
        assert_eq!(status, 401, "{method} {path} 必须鉴权");
    }
}

/// **回归锁**：默认策略必须是 `auto` —— 否则「两台设备 3 分钟互通」被闸门打断。
#[tokio::test]
async fn default_policy_is_auto() {
    let addr = spawn(Arc::new(DemoAdmission::issuer())).await;
    let (status, body) = request(
        addr,
        "GET",
        "/api/v1/node/devices/approvals",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"policy\":\"auto\""),
        "默认策略必须是 auto：{body}"
    );
}

/// 策略切换只接受 `auto` / `manual`，其它值必须 400。
#[tokio::test]
async fn policy_switch_rejects_unknown_values() {
    let addr = spawn(Arc::new(DemoAdmission::issuer())).await;
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/node/devices/approval-policy",
        Some(TOKEN),
        Some(r#"{"policy":"yolo"}"#),
    )
    .await;
    assert_eq!(status, 400, "未知策略必须被拒：{body}");
}

/// 非签发者不能批准 / 拒绝 / 切策略（只有创建网络的设备有签发权）。
#[tokio::test]
async fn non_issuer_cannot_approve_or_switch_policy() {
    let addr = spawn(Arc::new(DemoAdmission::non_issuer())).await;
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/node/devices/approval-policy",
        Some(TOKEN),
        Some(r#"{"policy":"manual"}"#),
    )
    .await;
    assert_eq!(status, 400, "非签发者不得切策略：{body}");
    assert!(body.contains("签发者"), "{body}");
}

/// 批准时身份公钥必须与 node_id 绑定（设备不能自称身份）。
#[tokio::test]
async fn approve_rejects_pubkey_node_id_mismatch() {
    let addr = spawn(Arc::new(DemoAdmission::issuer())).await;
    let device = IdentityKey::generate();
    let other = IdentityKey::generate();
    let body = format!(
        r#"{{"nodeId":"{}","identityPubkey":"{}"}}"#,
        device.node_id(),
        hex(&other.public().to_bytes())
    );
    let (status, resp) = request(
        addr,
        "POST",
        "/api/v1/node/devices/approve",
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 400, "公钥与 node_id 不匹配必须被拒：{resp}");
    assert!(resp.contains("不匹配"), "{resp}");
}

/// 正常批准：匹配的身份公钥 + 正确的 node_id → 200 且已下发凭据。
#[tokio::test]
async fn approve_succeeds_with_matching_identity() {
    let addr = spawn(Arc::new(DemoAdmission::issuer())).await;
    let device = IdentityKey::generate();
    let body = format!(
        r#"{{"nodeId":"{}","identityPubkey":"{}"}}"#,
        device.node_id(),
        hex(&device.public().to_bytes())
    );
    let (status, resp) = request(
        addr,
        "POST",
        "/api/v1/node/devices/approve",
        Some(TOKEN),
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "{resp}");
    assert!(resp.contains("\"credentialSent\":true"), "{resp}");
    assert!(resp.contains("\"enforced\":true"), "{resp}");
}
