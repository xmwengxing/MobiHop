//! `/api/v1/wol/*` 控制 API 契约测试：鉴权、未注入 503、错误码映射、no-store、不泄露 secret。

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::wol::{
    WolAttemptsResponse, WolControl, WolError, WolGrantResponse, WolHelperConfigRequest,
    WolHelperState, WolImportTargetRequest, WolInterface, WolOverview, WolProbeRequest,
    WolProbeResult, WolTargetEnableRequest, WolTargetState, WolTargetView, WolTestSendRequest,
    WolTestSendResponse, WolWakeRequest, WolWakeResponse,
};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "wol-api-test-token-1234567890";

struct EmptyView {
    self_id: NodeId,
}

#[async_trait]
impl NodeView for EmptyView {
    fn node_id(&self) -> NodeId {
        self.self_id
    }
    fn network_name(&self) -> String {
        "wol-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        None
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        Vec::new()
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

fn state(attach: Option<Arc<dyn WolControl>>) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let _tunnel = TunnelKey::generate();
    let view = Arc::new(EmptyView {
        self_id: identity.node_id(),
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    if let Some(backend) = attach {
        state.attach_wol(backend);
    }
    state
}

async fn spawn_server(state: Arc<ApiState>) -> SocketAddr {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// 返回 (状态码, 响应头, 响应体)。
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
        req.push_str("\r\n");
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .map(|(h, b)| (h.to_string(), b.to_string()))
        .unwrap_or_default();
    (status, headers, body)
}

/// 可控 Mock 后端：按目标节点名触发不同错误。
struct MockWol;

const MOCK_SECRET: &str = "mock-grant-secret-never-in-overview";

#[async_trait]
impl WolControl for MockWol {
    async fn overview(&self) -> Result<WolOverview, WolError> {
        Ok(WolOverview {
            platform: "windows".into(),
            can_probe: true,
            can_send: true,
            interfaces: vec![WolInterface {
                id: "ethernet-1".into(),
                name: "Ethernet".into(),
                mac: "AA:BB:CC:DD:EE:FF".into(),
                ipv4: Some("192.168.1.10".into()),
                prefix: 24,
                broadcast: "192.168.1.255".into(),
                up: true,
                wired: true,
                gateway: true,
                wol: None,
            }],
            target: Some(WolTargetState {
                enabled: true,
                interface_id: "ethernet-1".into(),
                interface_name: "Ethernet".into(),
                mac_masked: "AA:BB:**:**:EE:FF".into(),
                helper_node_id: "1111111111111111".into(),
                grant_id: Some("wake-grant-mock".into()),
                has_grant: true,
                verified_at_ms: None,
                created_at_ms: 1,
            }),
            helper: WolHelperState::default(),
            targets: vec![WolTargetView {
                target_node_id: "2222222222222222".into(),
                alias: "home-win11".into(),
                mac_masked: "AA:BB:**:**:EE:FF".into(),
                helper_node_id: "1111111111111111".into(),
                helper_alias: Some("nas".into()),
                helper_online: true,
                online: false,
                verified: false,
                verified_at_ms: None,
                last_attempt: None,
                created_at_ms: 1,
            }],
            attempts: Vec::new(),
            platform_note: None,
        })
    }

    async fn probe(&self, request: WolProbeRequest) -> Result<WolProbeResult, WolError> {
        if request.interface_id == "missing" {
            return Err(WolError::NotFound("未找到网卡".into()));
        }
        Err(WolError::BadRequest("mock probe 仅用于错误映射".into()))
    }

    async fn target_enable(
        &self,
        _request: WolTargetEnableRequest,
    ) -> Result<WolOverview, WolError> {
        Err(WolError::Conflict("已登记".into()))
    }

    async fn target_disable(&self) -> Result<WolOverview, WolError> {
        Err(WolError::Forbidden("mock forbidden".into()))
    }

    async fn create_grant(&self) -> Result<WolGrantResponse, WolError> {
        Ok(WolGrantResponse {
            grant_id: "wake-grant-mock".into(),
            link: "mobihop://wake/v1/bW9jaw".into(),
            created_at_ms: 1,
        })
    }

    async fn revoke_grant(&self, id: &str) -> Result<WolOverview, WolError> {
        if id == "wake-grant-mock" {
            self.overview().await
        } else {
            Err(WolError::NotFound("开机凭据不存在".into()))
        }
    }

    async fn import_target(
        &self,
        request: WolImportTargetRequest,
    ) -> Result<WolOverview, WolError> {
        if request.link.contains("bad") {
            return Err(WolError::BadRequest("链接非法".into()));
        }
        if request.link.contains("denied") {
            return Err(WolError::Forbidden("辅助设备拒绝".into()));
        }
        if request.link.contains("old") {
            return Err(WolError::BadGateway("辅助设备版本过旧".into()));
        }
        self.overview().await
    }

    async fn remove_target(&self, node_id: &str) -> Result<WolOverview, WolError> {
        if node_id == "2222222222222222" {
            self.overview().await
        } else {
            Err(WolError::NotFound("未找到".into()))
        }
    }

    async fn wake(
        &self,
        node_id: &str,
        request: WolWakeRequest,
    ) -> Result<WolWakeResponse, WolError> {
        match node_id {
            "2222222222222222" => Ok(WolWakeResponse {
                accepted: true,
                target_node_id: node_id.into(),
                helper_node_id: "1111111111111111".into(),
                request_id: "wake-1".into(),
                packets: 6,
                message: Some(if request.test {
                    "test".into()
                } else {
                    "已发送唤醒包，目标尚未上线；这不等于开机成功。".into()
                }),
            }),
            "rate" => Err(WolError::RateLimited("10 秒内只能唤醒一次".into())),
            "old" => Err(WolError::BadGateway("辅助设备版本过旧".into())),
            _ => Err(WolError::NotFound("未找到可开机设备".into())),
        }
    }

    async fn attempts(&self) -> Result<WolAttemptsResponse, WolError> {
        Ok(WolAttemptsResponse::default())
    }

    async fn test_send(
        &self,
        _request: WolTestSendRequest,
    ) -> Result<WolTestSendResponse, WolError> {
        Err(WolError::Unavailable("mock".into()))
    }

    async fn helper_config(
        &self,
        _request: WolHelperConfigRequest,
    ) -> Result<WolOverview, WolError> {
        self.overview().await
    }

    async fn remove_helper_target(&self, node_id: &str) -> Result<WolOverview, WolError> {
        if node_id == "2222222222222222" {
            self.overview().await
        } else {
            Err(WolError::NotFound("未找到登记".into()))
        }
    }

    async fn remove_helper_controller(
        &self,
        target_node_id: Option<&str>,
        controller_node_id: &str,
    ) -> Result<WolOverview, WolError> {
        if target_node_id.is_some() && controller_node_id == "3333333333333333" {
            self.overview().await
        } else {
            Err(WolError::NotFound("未找到控制器授权".into()))
        }
    }
}

#[tokio::test]
async fn all_wol_endpoints_require_bearer_token() {
    let addr = spawn_server(state(Some(Arc::new(MockWol)))).await;
    let routes = [
        ("GET", "/api/v1/wol/overview", None),
        ("POST", "/api/v1/wol/probe", Some("{}")),
        ("POST", "/api/v1/wol/target/enable", Some("{}")),
        ("POST", "/api/v1/wol/target/disable", None),
        ("POST", "/api/v1/wol/grants", None),
        ("DELETE", "/api/v1/wol/grants/wake-grant-mock", None),
        ("POST", "/api/v1/wol/targets", Some("{}")),
        ("DELETE", "/api/v1/wol/targets/2222222222222222", None),
        (
            "POST",
            "/api/v1/wol/targets/2222222222222222/wake",
            Some("{}"),
        ),
        ("GET", "/api/v1/wol/attempts", None),
        ("POST", "/api/v1/wol/test-send", Some("{}")),
        ("POST", "/api/v1/wol/helper/config", Some("{}")),
        (
            "DELETE",
            "/api/v1/wol/helper/targets/2222222222222222",
            None,
        ),
        (
            "DELETE",
            "/api/v1/wol/helper/controllers/3333333333333333",
            None,
        ),
        (
            "DELETE",
            "/api/v1/wol/helper/targets/2222222222222222/controllers/3333333333333333",
            None,
        ),
    ];
    for (method, path, body) in routes {
        let (status, _, _) = http(addr, method, path, None, body).await;
        assert_eq!(status, 401, "{method} {path} 未带 Bearer 必须 401");
        let (status, _, _) = http(addr, method, path, Some("wrong"), body).await;
        assert_eq!(status, 401, "{method} {path} 错误 Token 必须 401");
    }
}

#[tokio::test]
async fn unauthenticated_request_is_401_before_body_validation() {
    // 先鉴权再解析 body：无 Token 且 body 非法时也必须是 401，而不是 400。
    let addr = spawn_server(state(Some(Arc::new(MockWol)))).await;
    let (status, _, _) = http(addr, "POST", "/api/v1/wol/targets", None, Some("{not-json")).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn without_backend_wol_endpoints_return_503() {
    let addr = spawn_server(state(None)).await;
    let (status, _, body) = http(addr, "GET", "/api/v1/wol/overview", Some(TOKEN), None).await;
    assert_eq!(status, 503);
    assert!(body.contains("未接入远程开机后端"), "{body}");
    let (status, _, _) = http(addr, "POST", "/api/v1/wol/grants", Some(TOKEN), None).await;
    assert_eq!(status, 503);
}

#[tokio::test]
async fn overview_grants_and_no_store_headers() {
    let addr = spawn_server(state(Some(Arc::new(MockWol)))).await;
    let (status, _, body) = http(addr, "GET", "/api/v1/wol/overview", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["platform"], "windows");
    assert_eq!(parsed["interfaces"][0]["mac"], "AA:BB:CC:DD:EE:FF");
    assert_eq!(parsed["target"]["macMasked"], "AA:BB:**:**:EE:FF");
    assert!(!body.contains(MOCK_SECRET), "overview 不得包含 secret");

    // 创建开机信息：返回链接且 Cache-Control: no-store。
    let (status, headers, body) = http(addr, "POST", "/api/v1/wol/grants", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "创建开机信息必须 no-store：{headers}"
    );
    assert!(body.contains("mobihop://wake/v1/"));

    // 导入开机信息：同样 no-store。
    let (status, headers, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets",
        Some(TOKEN),
        Some(r#"{"link":"mobihop://wake/v1/good"}"#),
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "导入开机信息必须 no-store：{headers}"
    );

    // 空 body 的 wake 也允许（默认 test=false）。
    let (status, _, body) = http(
        addr,
        "POST",
        "/api/v1/wol/targets/2222222222222222/wake",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("\"accepted\":true"));
    assert!(body.contains("这不等于开机成功"), "不得伪造成功：{body}");
}

#[tokio::test]
async fn error_status_mapping_follows_contract() {
    let addr = spawn_server(state(Some(Arc::new(MockWol)))).await;
    // 400 非法链接 / 请求体
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets",
        Some(TOKEN),
        Some(r#"{"link":"bad-link"}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets",
        Some(TOKEN),
        Some("{oops"),
    )
    .await;
    assert_eq!(status, 400);
    // 403 未授权 / secret 错误
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets",
        Some(TOKEN),
        Some(r#"{"link":"denied"}"#),
    )
    .await;
    assert_eq!(status, 403);
    // 404 目标不存在
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets/9999999999999999/wake",
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 404);
    let (status, _, _) = http(
        addr,
        "DELETE",
        "/api/v1/wol/targets/9999999999999999",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404);
    // 409 状态冲突
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/target/enable",
        Some(TOKEN),
        Some(
            r#"{"interfaceId":"ethernet-1","helperNodeId":"1111111111111111","hardwareConfirmed":true}"#,
        ),
    )
    .await;
    assert_eq!(status, 409);
    // 429 限流
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets/rate/wake",
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 429);
    // 502 辅助设备拒绝 / 版本过旧
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets/old/wake",
        Some(TOKEN),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 502);
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/v1/wol/targets",
        Some(TOKEN),
        Some(r#"{"link":"old"}"#),
    )
    .await;
    assert_eq!(status, 502);
    // DELETE helper controller 嵌套路由与扁平路由
    let (status, _, _) = http(
        addr,
        "DELETE",
        "/api/v1/wol/helper/targets/2222222222222222/controllers/3333333333333333",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, _) = http(
        addr,
        "DELETE",
        "/api/v1/wol/helper/controllers/3333333333333333?target=2222222222222222",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, _) = http(
        addr,
        "DELETE",
        "/api/v1/wol/helper/controllers/3333333333333333",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404, "缺少 target 且无匹配授权 → 404");
}
