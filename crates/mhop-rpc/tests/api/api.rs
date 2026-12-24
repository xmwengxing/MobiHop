//! M8 本地控制 API 集成测试（真实 axum 服务 + 真实 HTTP/WS 请求）。
//!
//! 覆盖：Bearer 鉴权、REST 契约、WebSocket 事件流。
//! 用 mock 的 `NodeView` 实现（`mhop-rpc` 不反向依赖 node，避免循环依赖）。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::config::{
    ConfigStoreError, EndTemporaryResult, InviteGuestInfo, InviteGuestResult, InviteList,
    InviteSessionInfo, NetworkRotateKeyResult, NodeConfigApplyInfo, NodeConfigSnapshot,
    NodeConfigStore, NodeConfigUpdate, NodeConfigValidation, NodeInvite, NodeInviteControl,
    NodeJoinRequest, NodeJoinResult,
};
use mhop_rpc::multi::{
    MultiAddRequest, MultiControl, MultiControlError, MultiInstanceStatus, MultiManagerState,
    MultiRemoveRequest, MultiStatus, MultiView,
};
use mhop_rpc::profiles::{
    NetworkProfile, NetworkProfileActivateRequest, NetworkProfileActivateResult,
    NetworkProfileCatalog, OccupiedCidr, ProfileScenario,
};
use mhop_rpc::relay_deploy::{
    CloudflareAccountSummary, CloudflareZoneSummary, EdgePreferredIpEntry,
    EdgePreferredIpStoreSnapshot, RelayDeployControl, RelayDeployError, SavedRelayRecord,
};
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::system::{
    NodeRuntimeStatus, NodeSystemControl, RuntimeAction, ServiceAction, ServiceActionResult,
    ServiceStatus, SystemError, SystemInfo,
};
use mhop_rpc::WsEvent;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// D8-P1：多网络只读视图的最小 Mock（只验证端点契约，不启动真实实例）。
struct MockMultiView {
    status: Option<MultiStatus>,
}

impl MultiView for MockMultiView {
    fn snapshot(&self) -> Option<MultiStatus> {
        self.status.clone()
    }
}

/// D8-P2：写端点 Mock，记录请求并返回可控状态。
struct MockMultiWrite {
    status: Mutex<MultiStatus>,
    adds: Mutex<Vec<MultiAddRequest>>,
    removes: Mutex<Vec<String>>,
    callers: Mutex<Vec<Option<String>>>,
}

impl MultiView for MockMultiWrite {
    fn snapshot(&self) -> Option<MultiStatus> {
        Some(self.status.lock().unwrap().clone())
    }
}

#[async_trait::async_trait]
impl MultiControl for MockMultiWrite {
    async fn add_instance(
        &self,
        request: MultiAddRequest,
    ) -> Result<MultiStatus, MultiControlError> {
        self.adds.lock().unwrap().push(request);
        Ok(self.status.lock().unwrap().clone())
    }

    async fn remove_instance(
        &self,
        id: &str,
        _request: MultiRemoveRequest,
        _caller_instance: Option<&str>,
    ) -> Result<MultiStatus, MultiControlError> {
        self.callers
            .lock()
            .unwrap()
            .push(_caller_instance.map(str::to_string));
        let mut status = self.status.lock().unwrap();
        if status.instances.iter().all(|instance| instance.id != id) {
            return Err(MultiControlError::NotFound(format!("实例 {id} 不存在")));
        }
        self.removes.lock().unwrap().push(id.to_string());
        status.instances.retain(|instance| instance.id != id);
        Ok(status.clone())
    }
}

#[async_trait::async_trait]
impl MultiControl for MockMultiView {
    async fn add_instance(
        &self,
        _request: MultiAddRequest,
    ) -> Result<MultiStatus, MultiControlError> {
        Err(MultiControlError::Unavailable("mock 不执行热添加".into()))
    }

    async fn remove_instance(
        &self,
        _id: &str,
        _request: MultiRemoveRequest,
        _caller_instance: Option<&str>,
    ) -> Result<MultiStatus, MultiControlError> {
        Err(MultiControlError::Unavailable("mock 不执行热移除".into()))
    }
}

/// Mock 节点视图（1 个本机节点 + 1 个对端节点）。
struct MockView {
    self_id: NodeId,
    descriptors: Vec<NodeDescriptor>,
    bytes: Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl NodeView for MockView {
    fn node_id(&self) -> NodeId {
        self.self_id
    }

    fn network_name(&self) -> String {
        "test-net".into()
    }

    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }

    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }

    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        // 除自己外都直连（便于断言 direct 字段）。
        if target == self.self_id {
            None
        } else {
            Some(target)
        }
    }

    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        vec![
            ("10.77.0.1/32".parse().unwrap(), self.self_id),
            ("10.77.0.2/32".parse().unwrap(), NodeId([9u8; 8])),
        ]
    }

    fn traffic(&self) -> (u64, u64) {
        let tx = self.bytes.load(Ordering::Relaxed);
        (tx, tx * 2)
    }

    /// K0：分账残差必须为 0 的合成样本（验证指标名与减法口径）。
    fn path_accounting(&self) -> Option<mhop_rpc::server::PathAccounting> {
        Some(mhop_rpc::server::PathAccounting {
            rx_total: 1000,
            direct_rx: 695,
            relay_rx: 200,
            // 40 是 relay_rx 的子集（K24 起单独可读），不得重复计入残差。
            relay_via_rx: 40,
            plain_rx: 90,
            unknown_rx: 10,
            leg_missing_rx: 0,
            probe_rx: 3,
            undecodable_rx: 2,
            direct_tx: 650,
            egress_direct: 640,
            egress_relay: 120,
            egress_transit: 33,
            egress_ws_relay: 17,
            direct_route_bypass: 3,
            direct_candidate_hits: 5,
            relay_forwarded: 7,
            egress_emsgsize_errors: 0,
            queue_high_water_packets: 0,
            queue_high_water_bytes: 0,
        })
    }

    /// U-26：盲中继房间容量镜像（验证 status 的 camelCase 与换算口径）。
    fn relay_limit(&self) -> Option<mhop_rpc::RelayLimitSnapshot> {
        Some(mhop_rpc::RelayLimitSnapshot {
            max_bytes_per_window: 6_250_000,
            max_packets_per_window: 1024,
            window_ms: 1000,
            max_bps: 50_000_000,
            rejected_packets: 12,
        })
    }
}

/// 配置存储 mock：记录秘密值但只通过安全视图返回。
const CONFIG_PSK: &str = "config-test-psk-never-returned";

struct MockConfigStore {
    inner: Mutex<MockConfigInner>,
    sandbox: Mutex<mhop_rpc::SandboxConfig>,
}

struct MockConfigInner {
    snapshot: NodeConfigSnapshot,
    previous: Option<NodeConfigSnapshot>,
    #[allow(dead_code)]
    psk: String,
    seq: u64,
}

impl MockConfigStore {
    fn set_edge_for_test(&self, mode: &str, url: Option<&str>, ip: Option<&str>, ip_mode: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.snapshot.edge_mode = Some(mode.to_string());
        inner.snapshot.edge_url = url.map(str::to_string);
        inner.snapshot.edge_connect_ip = ip.map(str::to_string);
        inner.snapshot.edge_connect_ip_mode = Some(ip_mode.to_string());
    }
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sandbox: Mutex::default(),
            inner: Mutex::new(MockConfigInner {
                snapshot: NodeConfigSnapshot {
                    revision: "rev-1".into(),
                    network_name: "test-net".into(),
                    node_alias: Some("node-a".into()),
                    listen: "0.0.0.0:51820".into(),
                    tcp_listen: None,
                    virtual_ipv4: Some("10.77.0.1/24".into()),
                    virtual_ipv6: None,
                    virtual_ipv4_auto: false,
                    seeds: Vec::new(),
                    relays: Vec::new(),
                    psk_configured: true,
                    relay_token_configured: false,
                    updated_at_ms: Some(1),
                    rollback_available: false,
                    live_apply: None,
                    mtu: 1384,
                    port_mapping: "off".into(),
                    port_mapping_lease_secs: None,
                    port_mapping_gateway: None,
                    unified_tunnel: false,
                    exit_capability: None,
                    exit_fail_mode: None,
                    exit_proxy_endpoint: None,
                    exit_quota_bytes: None,
                    exit_quota_flows: None,
                    exit_node: None,
                    control_endpoint: None,
                    control_enrollment_configured: false,
                    edge_url: None,
                    edge_connect_ip: None,
                    edge_mode: Some("off".into()),
                    edge_connect_ip_mode: Some("autoDns".into()),
                    edge_official_available: false,
                    monitoring_enabled: false,
                    monitoring_endpoint: None,
                    monitoring_token_configured: false,
                    monitoring_interval_secs: 30,
                    static_routes: Vec::new(),
                    advertise_subnets: Vec::new(),
                    gateway_mode: None,
                    gateway_lan_ip: None,
                    gateway_lan_interface: None,
                    dns_upstreams: Vec::new(),
                },
                previous: None,
                psk: CONFIG_PSK.into(),
                seq: 1,
            }),
        })
    }
}

impl NodeConfigStore for MockConfigStore {
    fn sandbox(&self) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        Ok(self.sandbox.lock().unwrap().clone())
    }
    fn set_sandbox(
        &self,
        cfg: mhop_rpc::SandboxConfig,
    ) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        *self.sandbox.lock().unwrap() = cfg.clone();
        Ok(cfg)
    }
    fn read(&self) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        Ok(self.inner.lock().unwrap().snapshot.clone())
    }

    fn validate(
        &self,
        update: &NodeConfigUpdate,
    ) -> Result<NodeConfigValidation, ConfigStoreError> {
        if update.network_name.trim().is_empty() {
            return Ok(NodeConfigValidation {
                valid: false,
                errors: Vec::new(),
            });
        }
        Ok(NodeConfigValidation {
            valid: true,
            errors: Vec::new(),
        })
    }

    fn apply(
        &self,
        update: NodeConfigUpdate,
        expected_revision: &str,
    ) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        if !update.confirm {
            return Err(ConfigStoreError::Invalid("confirm required".into()));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.snapshot.revision != expected_revision {
            return Err(ConfigStoreError::Conflict("stale revision".into()));
        }
        inner.previous = Some(inner.snapshot.clone());
        inner.seq += 1;
        inner.snapshot = NodeConfigSnapshot {
            revision: format!("rev-{}", inner.seq),
            network_name: update.network_name,
            node_alias: update.node_alias,
            listen: update.listen,
            tcp_listen: update.tcp_listen,
            virtual_ipv4: update.virtual_ipv4,
            virtual_ipv6: update.virtual_ipv6,
            virtual_ipv4_auto: update.virtual_ipv4_auto.unwrap_or(false),
            seeds: update.seeds,
            relays: update.relays.unwrap_or_default(),
            psk_configured: true,
            relay_token_configured: false,
            updated_at_ms: Some(inner.seq),
            rollback_available: true,
            live_apply: None,
            mtu: 1384,
            port_mapping: "off".into(),
            port_mapping_lease_secs: None,
            port_mapping_gateway: None,
            unified_tunnel: false,
            exit_capability: None,
            exit_fail_mode: update.exit_fail_mode,
            exit_proxy_endpoint: update.exit_proxy_endpoint,
            exit_quota_bytes: update.exit_quota_bytes,
            exit_quota_flows: update.exit_quota_flows,
            exit_node: None,
            control_endpoint: None,
            control_enrollment_configured: false,
            edge_url: update.edge_url,
            edge_connect_ip: update.edge_connect_ip,
            edge_mode: update.edge_mode,
            edge_connect_ip_mode: update.edge_connect_ip_mode,
            edge_official_available: false,
            monitoring_enabled: update.monitoring_enabled.unwrap_or(false),
            monitoring_endpoint: update.monitoring_endpoint,
            monitoring_token_configured: update.monitoring_token.is_some(),
            monitoring_interval_secs: update.monitoring_interval_secs.unwrap_or(30),
            static_routes: update.static_routes.unwrap_or_default(),
            advertise_subnets: update.advertise_subnets.unwrap_or_default(),
            gateway_mode: update.gateway_mode,
            gateway_lan_ip: update.gateway_lan_ip,
            gateway_lan_interface: update.gateway_lan_interface,
            dns_upstreams: Vec::new(),
        };
        Ok(inner.snapshot.clone())
    }

    fn rollback(&self, expected_revision: &str) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        let mut inner = self.inner.lock().unwrap();
        if inner.snapshot.revision != expected_revision {
            return Err(ConfigStoreError::Conflict("stale revision".into()));
        }
        let previous = inner
            .previous
            .take()
            .ok_or_else(|| ConfigStoreError::NotFound("no snapshot".into()))?;
        inner.seq += 1;
        inner.snapshot = NodeConfigSnapshot {
            revision: format!("rev-{}", inner.seq),
            rollback_available: false,
            ..previous
        };
        Ok(inner.snapshot.clone())
    }

    fn join(&self, request: &NodeJoinRequest) -> Result<NodeJoinResult, ConfigStoreError> {
        if !request.confirm {
            return Err(ConfigStoreError::Invalid("confirm required".into()));
        }
        let mut inner = self.inner.lock().unwrap();
        inner.previous = Some(inner.snapshot.clone());
        inner.seq += 1;
        inner.snapshot = NodeConfigSnapshot {
            revision: format!("rev-{}", inner.seq),
            network_name: "joined-net".into(),
            node_alias: inner.snapshot.node_alias.clone(),
            listen: inner.snapshot.listen.clone(),
            tcp_listen: inner.snapshot.tcp_listen.clone(),
            virtual_ipv4: Some("10.77.0.2/24".into()),
            virtual_ipv6: None,
            virtual_ipv4_auto: false,
            seeds: Vec::new(),
            relays: Vec::new(),
            psk_configured: true,
            relay_token_configured: false,
            updated_at_ms: Some(inner.seq),
            rollback_available: true,
            live_apply: Some(mock_apply_info()),
            mtu: 1384,
            port_mapping: "off".into(),
            port_mapping_lease_secs: None,
            port_mapping_gateway: None,
            unified_tunnel: false,
            exit_capability: None,
            exit_fail_mode: None,
            exit_proxy_endpoint: None,
            exit_quota_bytes: None,
            exit_quota_flows: None,
            exit_node: None,
            control_endpoint: None,
            control_enrollment_configured: false,
            edge_url: None,
            edge_connect_ip: None,
            edge_mode: Some("off".into()),
            edge_connect_ip_mode: Some("autoDns".into()),
            edge_official_available: false,
            monitoring_enabled: false,
            monitoring_endpoint: None,
            monitoring_token_configured: false,
            monitoring_interval_secs: 30,
            static_routes: Vec::new(),
            advertise_subnets: Vec::new(),
            gateway_mode: None,
            gateway_lan_ip: None,
            gateway_lan_interface: None,
            dns_upstreams: Vec::new(),
        };
        Ok(NodeJoinResult {
            snapshot: inner.snapshot.clone(),
            apply: mock_apply_info(),
            network_name: "joined-net".into(),
            seed_count: 1,
            relay_count: 0,
            edge_room_count: 0,
        })
    }

    fn invite(&self, _ttl_secs: Option<u64>) -> Result<NodeInvite, ConfigStoreError> {
        Ok(NodeInvite {
            uri: "mobihop://join/v1/mock-invite".into(),
            network_name: "test-net".into(),
            blind_relay_count: 0,
            seed_count: 1,
            edge_room_count: 0,
            edge_url: None,
            edge_mode: None,
            expires_at_ms: Some(1),
            session_id: None,
            warning: "mock".into(),
        })
    }

    fn profiles(&self) -> Result<NetworkProfileCatalog, ConfigStoreError> {
        Ok(mock_profile_catalog())
    }

    fn create_profile(
        &self,
        request: &mhop_rpc::profiles::NetworkProfileCreateRequest,
    ) -> Result<NetworkProfile, ConfigStoreError> {
        if !request.confirm {
            return Err(ConfigStoreError::Invalid(
                "创建网络配置档案必须显式确认".into(),
            ));
        }
        if request.name.trim().is_empty() {
            return Err(ConfigStoreError::Invalid("档案名称不能为空".into()));
        }
        Ok(NetworkProfile {
            id: PROFILE_ID.into(),
            name: request.name.clone(),
            scenario: request.scenario.clone().unwrap_or_else(|| "default".into()),
            icon: "laptop".into(),
            color: "#22d3ee".into(),
            network_name: "mobi-deadbeef".into(),
            virtual_ipv4: "10.77.7.1/24".into(),
            virtual_ipv4_auto: true,
            psk_configured: true,
            seed_count: 0,
            relay_count: 0,
            relays: Vec::new(),
            seeds: Vec::new(),
            edge_url: request.edge_url.clone(),
            edge_mode: request.edge_mode.clone(),
            edge_connect_ip_mode: request.edge_connect_ip_mode.clone(),
            edge_connect_ip: request.edge_connect_ip.clone(),
            listen_port: request.listen_port,
            active: false,
            conflict: None,
            temporary: false,
            joined_from_invite: false,
            expires_at_ms: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        })
    }

    fn delete_profile(&self, id: &str) -> Result<NetworkProfileCatalog, ConfigStoreError> {
        if id != PROFILE_ID {
            return Err(ConfigStoreError::NotFound(format!("档案 {id} 不存在")));
        }
        Ok(NetworkProfileCatalog {
            profiles: Vec::new(),
            ..mock_profile_catalog()
        })
    }

    fn deactivate_profile(&self, id: &str) -> Result<NetworkProfileCatalog, ConfigStoreError> {
        if id != PROFILE_ID {
            return Err(ConfigStoreError::NotFound(format!("档案 {id} 不存在")));
        }
        Ok(mock_profile_catalog())
    }

    fn update_profile(
        &self,
        id: &str,
        request: &mhop_rpc::profiles::NetworkProfileUpdateRequest,
    ) -> Result<mhop_rpc::profiles::NetworkProfileUpdateResult, ConfigStoreError> {
        if !request.confirm {
            return Err(ConfigStoreError::Invalid(
                "更新网络配置档案必须显式确认".into(),
            ));
        }
        if id != PROFILE_ID {
            return Err(ConfigStoreError::NotFound(format!("档案 {id} 不存在")));
        }
        let mut catalog = mock_profile_catalog();
        if let Some(name) = &request.name {
            catalog.profiles[0].name = name.clone();
        }
        Ok(mhop_rpc::profiles::NetworkProfileUpdateResult {
            profile: catalog.profiles[0].clone(),
            catalog,
            apply: None,
            snapshot: None,
        })
    }

    fn activate_profile(
        &self,
        id: &str,
        request: &NetworkProfileActivateRequest,
    ) -> Result<NetworkProfileActivateResult, ConfigStoreError> {
        if !request.confirm {
            return Err(ConfigStoreError::Invalid(
                "激活网络配置档案必须显式确认".into(),
            ));
        }
        if id != PROFILE_ID {
            return Err(ConfigStoreError::NotFound(format!("档案 {id} 不存在")));
        }
        Ok(NetworkProfileActivateResult {
            catalog: mock_profile_catalog(),
            snapshot: self.read()?,
            apply: mock_apply_info(),
        })
    }
}

const PROFILE_ID: &str = "0123456789abcdef";

fn mock_profile_catalog() -> NetworkProfileCatalog {
    NetworkProfileCatalog {
        profiles: vec![NetworkProfile {
            id: PROFILE_ID.into(),
            name: "家庭网络".into(),
            scenario: "home-remote".into(),
            icon: "home".into(),
            color: "#22d3ee".into(),
            network_name: "mobi-deadbeef".into(),
            virtual_ipv4: "10.77.7.1/24".into(),
            virtual_ipv4_auto: true,
            psk_configured: true,
            seed_count: 0,
            relay_count: 0,
            relays: Vec::new(),
            seeds: Vec::new(),
            edge_url: None,
            edge_mode: None,
            edge_connect_ip_mode: None,
            edge_connect_ip: None,
            listen_port: None,
            active: false,
            conflict: None,
            temporary: false,
            joined_from_invite: false,
            expires_at_ms: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        }],
        active_id: None,
        current_network_name: Some("test-net".into()),
        suggested_virtual_ipv4: "10.77.8.1/24".into(),
        occupied: vec![OccupiedCidr {
            cidr: "10.77.7.0/24".into(),
            source: "profile".into(),
            label: "家庭网络".into(),
        }],
        scenarios: vec![ProfileScenario {
            id: "default".into(),
            name: "默认配置".into(),
            hint: "不套用任何场景配方".into(),
            icon: "laptop".into(),
        }],
    }
}

fn mock_apply_info() -> NodeConfigApplyInfo {
    NodeConfigApplyInfo {
        applied_live: true,
        requires_restart: false,
        live_fields: vec!["networkName".into(), "psk".into()],
        restart_fields: Vec::new(),
        note: "mock: 已立即生效".into(),
    }
}

/// Phase 1：官方模式的 NodeView（不泄露官方域名 / IP，只给非敏感观测字段）。
struct OfficialView {
    self_id: NodeId,
}

#[async_trait::async_trait]
impl NodeView for OfficialView {
    fn node_id(&self) -> NodeId {
        self.self_id
    }
    fn network_name(&self) -> String {
        "official-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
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
    fn edge_room(&self) -> Option<mhop_rpc::model::EdgeRoomSnapshot> {
        Some(mhop_rpc::model::EdgeRoomSnapshot {
            configured: true,
            mode: "official".into(),
            endpoint: Some("official".into()),
            connect_ip_mode: "officialAuto".into(),
            colo: Some("HKG".into()),
            latency_ms: Some(28),
            preferred_updated_at_ms: Some(1_700_000_000_000),
            connected: true,
            peers: 1,
            last_error: None,
            last_connected_ms: Some(1_700_000_000_000),
            reconnects: 2,
        })
    }
    async fn refresh_official_edge(
        &self,
    ) -> Result<mhop_rpc::model::OfficialEdgeRefreshResult, String> {
        Ok(mhop_rpc::model::OfficialEdgeRefreshResult {
            ok: true,
            colo: Some("HKG".into()),
            latency_ms: Some(28),
            candidate_count: 24,
            updated_at_ms: 1_700_000_000_000,
        })
    }
}

/// 官方模式的配置存储：快照 / 邀请都不含官方域名与 IP。
struct OfficialConfigStore(Arc<MockConfigStore>);

impl NodeConfigStore for OfficialConfigStore {
    fn read(&self) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        let mut snapshot = self.0.read()?;
        snapshot.edge_mode = Some("official".into());
        snapshot.edge_url = None;
        snapshot.edge_connect_ip = None;
        snapshot.edge_connect_ip_mode = Some("officialAuto".into());
        Ok(snapshot)
    }

    fn validate(
        &self,
        update: &NodeConfigUpdate,
    ) -> Result<NodeConfigValidation, ConfigStoreError> {
        self.0.validate(update)
    }

    fn apply(
        &self,
        update: NodeConfigUpdate,
        expected_revision: &str,
    ) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        self.0.apply(update, expected_revision)
    }

    fn rollback(&self, expected_revision: &str) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        self.0.rollback(expected_revision)
    }

    fn invite(&self, ttl_secs: Option<u64>) -> Result<NodeInvite, ConfigStoreError> {
        let mut invite = self.0.invite(ttl_secs)?;
        invite.edge_room_count = 1;
        invite.edge_url = None;
        invite.edge_mode = Some("official".into());
        Ok(invite)
    }
}

/// Phase 1 全链路脱敏契约：official 模式下配置 / 状态 / 邀请 / 注册表 / 诊断 JSON
/// 均零出现官方明文域名与官方 IP。
#[tokio::test]
async fn official_edge_mode_never_leaks_domain_or_ip_across_rpc_surfaces() {
    const OFFICIAL_DOMAIN: &str = "official-edge.example.test";
    const OFFICIAL_IP: &str = "104.16.1.1";

    let view = Arc::new(OfficialView {
        self_id: NodeId([5; 8]),
    });
    let state = ApiState::new(view, TokenAuth::new("test-token"));
    state.attach_config_store(Arc::new(OfficialConfigStore(MockConfigStore::new())));
    let addr = spawn_server(state).await;

    // 配置 API：official 模式固定回 null，不暴露官方域名/IP。
    let (status, body) = http(addr, "GET", "/api/v1/node/config", Some("test-token"), None).await;
    assert_eq!(status, 200, "{body}");
    let cfg: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cfg["edgeMode"], "official");
    assert_eq!(cfg["edgeConnectIpMode"], "officialAuto");
    assert!(cfg["edgeUrl"].is_null(), "{body}");
    assert!(cfg["edgeConnectIp"].is_null(), "{body}");
    assert!(
        !body.contains(OFFICIAL_DOMAIN) && !body.contains(OFFICIAL_IP),
        "{body}"
    );

    // 状态 API：endpoint 固定 "official"，只给非敏感观测字段。
    let (status, body) = http(addr, "GET", "/api/v1/status", Some("test-token"), None).await;
    assert_eq!(status, 200, "{body}");
    let snap: serde_json::Value = serde_json::from_str(&body).unwrap();
    let edge = &snap["edgeRoom"];
    assert_eq!(edge["mode"], "official");
    assert_eq!(edge["endpoint"], "official");
    assert_eq!(edge["connectIpMode"], "officialAuto");
    assert_eq!(edge["colo"], "HKG");
    assert_eq!(edge["latencyMs"], 28);
    assert_eq!(edge["preferredUpdatedAtMs"], 1_700_000_000_000u64);
    assert!(
        !body.contains(OFFICIAL_DOMAIN) && !body.contains(OFFICIAL_IP),
        "{body}"
    );

    // 诊断包里的 status.json 结构化节同样不含官方域名 / IP。
    let section = mhop_rpc::diag::DiagSection::json("status.json", &snap).unwrap();
    let diag_text = String::from_utf8_lossy(&section.bytes);
    assert!(
        !diag_text.contains(OFFICIAL_DOMAIN) && !diag_text.contains(OFFICIAL_IP),
        "{diag_text}"
    );

    // 邀请 API：只写 edgeMode=official，edgeUrl 为 null。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/invite",
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let invite: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(invite["edgeRoomCount"], 1);
    assert_eq!(invite["edgeMode"], "official");
    assert!(invite["edgeUrl"].is_null(), "{body}");
    assert!(
        !body.contains(OFFICIAL_DOMAIN) && !body.contains(OFFICIAL_IP),
        "{body}"
    );

    // 中继注册表：当前官方模式没有自定义 edgeUrl，不应出现官方域名/IP。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/relay/registry",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        !body.contains(OFFICIAL_DOMAIN) && !body.contains(OFFICIAL_IP),
        "{body}"
    );
}

/// Phase 1：官方优选刷新端点必须鉴权，响应只含非敏感字段、不含 IP。
#[tokio::test]
async fn edge_official_refresh_requires_auth_and_returns_no_ip() {
    let view = Arc::new(OfficialView {
        self_id: NodeId([6; 8]),
    });
    let state = ApiState::new(view, TokenAuth::new("test-token"));
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "POST", "/api/v1/edge/official/refresh", None, None).await;
    assert_eq!(status, 401, "刷新官方优选必须鉴权");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/edge/official/refresh",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["colo"], "HKG");
    assert_eq!(v["latencyMs"], 28);
    assert_eq!(v["candidateCount"], 24);
    assert_eq!(v["updatedAtMs"], 1_700_000_000_000u64);
    assert!(
        v.get("ip").is_none() && v.get("preferred").is_none(),
        "{body}"
    );
}

fn config_test_state() -> Arc<ApiState> {
    let state = test_state();
    state.attach_config_store(MockConfigStore::new());
    state
}

/// N3 mock：记录断开 / 轮换 / 结束临时协助的调用，验证 HTTP 契约。
struct MockInviteControl {
    calls: Mutex<Vec<String>>,
}

impl MockInviteControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
        })
    }

    fn session(&self) -> InviteSessionInfo {
        InviteSessionInfo {
            id: "s1".into(),
            network_name: "test-net".into(),
            seed_addr: "203.0.113.7:443".into(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_007_200_000,
            revoked: false,
            active: true,
            guests: vec![InviteGuestInfo {
                node_id: "aabbccddeeff0011".into(),
                alias: "guest-one".into(),
                virtual_ipv4: "10.77.0.2".into(),
                first_seen_ms: 1_700_000_000_000,
                last_seen_ms: 1_700_000_060_000,
                online: true,
                blocked: false,
            }],
        }
    }
}

#[async_trait::async_trait]
impl NodeInviteControl for MockInviteControl {
    async fn list(&self) -> Result<InviteList, ConfigStoreError> {
        Ok(InviteList {
            sessions: vec![self.session()],
        })
    }

    async fn revoke(&self, id: &str) -> Result<InviteSessionInfo, ConfigStoreError> {
        if id != "s1" {
            return Err(ConfigStoreError::NotFound(format!("会话 {id} 不存在")));
        }
        self.calls.lock().unwrap().push(format!("revoke:{id}"));
        let mut s = self.session();
        s.revoked = true;
        s.active = false;
        Ok(s)
    }

    async fn disconnect(
        &self,
        id: &str,
        node_id: &str,
    ) -> Result<InviteGuestResult, ConfigStoreError> {
        if id != "s1" {
            return Err(ConfigStoreError::NotFound(format!("会话 {id} 不存在")));
        }
        if node_id != "aabbccddeeff0011" {
            return Err(ConfigStoreError::NotFound(format!(
                "设备 {node_id} 不在会话里"
            )));
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("disconnect:{node_id}"));
        let mut s = self.session();
        s.guests[0].blocked = true;
        Ok(InviteGuestResult {
            session: s,
            node_id: node_id.into(),
            blocked: true,
            message: "已断开".into(),
        })
    }

    async fn unblock(
        &self,
        id: &str,
        node_id: &str,
    ) -> Result<InviteGuestResult, ConfigStoreError> {
        if id != "s1" {
            return Err(ConfigStoreError::NotFound(format!("会话 {id} 不存在")));
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("unblock:{node_id}"));
        Ok(InviteGuestResult {
            session: self.session(),
            node_id: node_id.into(),
            blocked: false,
            message: "已允许重连".into(),
        })
    }

    async fn rotate_key(&self) -> Result<NetworkRotateKeyResult, ConfigStoreError> {
        self.calls.lock().unwrap().push("rotate".into());
        Ok(NetworkRotateKeyResult {
            network_name: "test-net".into(),
            revoked_sessions: 2,
            applied: true,
            message: "已更换密钥".into(),
        })
    }

    async fn end_temporary(&self) -> Result<EndTemporaryResult, ConfigStoreError> {
        self.calls.lock().unwrap().push("end-temporary".into());
        Ok(EndTemporaryResult {
            session_id: Some("s1".into()),
            disconnected: 1,
            restored_profile_id: Some("p1".into()),
            restored_profile_name: Some("家庭网络".into()),
            message: "已回滚".into(),
        })
    }
}

/// 系统控制 mock：不拉起真实进程/服务，只验证契约、确认与状态转换。
struct MockSystem {
    enabled: Mutex<bool>,
    restarting: AtomicBool,
    last_service_action: Mutex<Option<ServiceAction>>,
    shutdown_called: AtomicBool,
}

impl MockSystem {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            enabled: Mutex::new(true),
            restarting: AtomicBool::new(false),
            last_service_action: Mutex::new(None),
            shutdown_called: AtomicBool::new(false),
        })
    }

    fn status(&self) -> NodeRuntimeStatus {
        if self.restarting.load(Ordering::SeqCst) {
            return NodeRuntimeStatus::restarting();
        }
        if *self.enabled.lock().unwrap() {
            NodeRuntimeStatus::running(true)
        } else {
            NodeRuntimeStatus::paused(true)
        }
    }

    fn service(&self) -> ServiceStatus {
        ServiceStatus {
            supported: true,
            installed: true,
            running: true,
            mode: "foreground".into(),
            name: "MobiHop".into(),
            auto_start: false,
            detail: Some("mock".into()),
        }
    }
}

impl NodeSystemControl for MockSystem {
    fn runtime_status(&self) -> NodeRuntimeStatus {
        self.status()
    }

    fn runtime_action(&self, action: RuntimeAction) -> Result<NodeRuntimeStatus, SystemError> {
        match action {
            RuntimeAction::Start => {
                *self.enabled.lock().unwrap() = true;
                self.restarting.store(false, Ordering::SeqCst);
                Ok(self.status())
            }
            RuntimeAction::Stop => {
                *self.enabled.lock().unwrap() = false;
                self.restarting.store(false, Ordering::SeqCst);
                Ok(self.status())
            }
            RuntimeAction::Restart => {
                *self.enabled.lock().unwrap() = false;
                self.restarting.store(true, Ordering::SeqCst);
                Ok(self.status())
            }
        }
    }

    fn system_info(&self) -> Result<SystemInfo, SystemError> {
        Ok(SystemInfo {
            version: "test".into(),
            config_path: Some("C:/mock/node.toml".into()),
            data_dir: Some("C:/mock".into()),
            token_path: Some("C:/mock/api-token".into()),
            log_path: Some("C:/mock/service.log".into()),
            runtime: self.status(),
            service: self.service(),
        })
    }

    fn service_action(&self, action: ServiceAction) -> Result<ServiceActionResult, SystemError> {
        *self.last_service_action.lock().unwrap() = Some(action);
        Ok(ServiceActionResult {
            accepted: true,
            message: "queued".into(),
            state: self.service(),
        })
    }

    fn shutdown(&self) -> Result<(), SystemError> {
        self.shutdown_called.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn log_tail(&self, limit: usize) -> Result<mhop_rpc::logs::LogTail, SystemError> {
        // 模拟节点侧：先截断成有界窗口，再逐行脱敏。
        let raw = [
            "2026-11-28T10:00:00Z INFO node ready".to_string(),
            "2026-11-28T10:00:01Z DEBUG Authorization: Bearer test-token".to_string(),
            r#"2026-11-28T10:00:02Z DEBUG cfg new_psk="shared-psk-secret" loaded"#.to_string(),
            "2026-11-28T10:00:03Z DEBUG peer joined mobihop://join/abc#psk".to_string(),
        ];
        let lines: Vec<String> = raw
            .iter()
            .map(|line| mhop_rpc::logs::redact_line(line))
            .collect();
        let lines = if limit == 0 || limit >= lines.len() {
            lines
        } else {
            lines[lines.len() - limit..].to_vec()
        };
        Ok(mhop_rpc::logs::LogTail {
            path: Some("C:/mock/service.log".into()),
            line_count: lines.len(),
            truncated: limit != 0 && raw.len() > lines.len(),
            lines,
            size_bytes: 4096,
            updated_at_ms: Some(1_800_000_000_000),
            note: "mock tail".into(),
        })
    }

    fn log_level(&self) -> mhop_rpc::logs::LogLevelView {
        mhop_rpc::logs::LogLevelView {
            level: Some("info".into()),
            writable: true,
            note: "mock: 运行时可切换".into(),
        }
    }

    fn set_log_level(&self, level: &str) -> Result<mhop_rpc::logs::LogLevelView, SystemError> {
        let normalized = level.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(SystemError::Unsupported("日志级别不能为空".into()));
        }
        Ok(mhop_rpc::logs::LogLevelView {
            level: Some(normalized),
            writable: true,
            note: "mock: 已立即生效".into(),
        })
    }
}

fn system_test_state() -> Arc<ApiState> {
    let state = test_state();
    state.attach_system_control(MockSystem::new());
    state
}

/// 构造 mock 状态。
fn test_state() -> Arc<ApiState> {
    state_with_bytes(Arc::new(AtomicU64::new(1024)))
}

fn state_with_bytes(bytes: Arc<AtomicU64>) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let self_id = identity.node_id();
    let mut local = NodeDescriptor::new(&identity, &tunnel);
    local.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());

    let peer_identity = IdentityKey::generate();
    let peer_tunnel = TunnelKey::generate();
    let mut peer = NodeDescriptor::new(&peer_identity, &peer_tunnel);
    peer.virtual_ipv4 = Some("10.77.0.2".parse().unwrap());

    let view = Arc::new(MockView {
        self_id,
        descriptors: vec![local, peer],
        bytes,
    });
    ApiState::new(view, TokenAuth::new("test-token"))
}

/// 启动临时控制服务器。
async fn spawn_server(state: Arc<ApiState>) -> SocketAddr {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// 极简 HTTP 客户端（避免引入 reqwest）。
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    http_with_headers(addr, method, path, token, body, &[]).await
}

/// 只取状态码与 `Location` 头（重定向断言用；其余用例用 `http`）。
async fn http_location(addr: SocketAddr, path: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1
Host: {addr}
Connection: close

"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buffer = Vec::new();
    stream.read_to_end(&mut buffer).await.unwrap();
    let text = String::from_utf8_lossy(&buffer).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let location = text
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("location:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default();
    (status, location)
}

async fn http_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (name, value) in extra_headers {
        req.push_str(&format!("{name}: {value}\r\n"));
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
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn rejects_missing_and_wrong_token() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "GET", "/api/v1/peers", None, None).await;
    assert_eq!(status, 401, "缺少 Token 必须 401");

    let (status, _) = http(addr, "GET", "/api/v1/peers", Some("wrong"), None).await;
    assert_eq!(status, 401, "错误 Token 必须 401");

    let (status, _) = http(addr, "GET", "/api/v1/peers", Some("test-token"), None).await;
    assert_eq!(status, 200, "正确 Token 应 200");
}

#[tokio::test]
async fn multi_instances_requires_auth_and_reports_unavailable_or_snapshot() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "GET", "/api/v1/multi/instances", None, None).await;
    assert_eq!(status, 401, "多网络状态也不得绕过 Bearer 鉴权");

    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/multi/instances",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 503, "未以清单启动时必须 503，不能用空列表伪造");
    assert!(
        body.contains("multi"),
        "503 文案应说明 multi 未启用: {body}"
    );

    let state = test_state();
    state.attach_multi(Arc::new(MockMultiView {
        status: Some(MultiStatus {
            schema: mhop_rpc::MULTI_STATUS_SCHEMA,
            manifest: "E:\\\\lab\\\\multi-instance.toml".into(),
            manager_pid: 4321,
            manager_state: MultiManagerState::Running,
            started_at_ms: 1,
            updated_at_ms: 2,
            instances: vec![MultiInstanceStatus {
                id: "home".into(),
                label: "家庭".into(),
                config_path: "E:\\\\lab\\\\home.toml".into(),
                network_name: "mobi-home".into(),
                virtual_ipv4: Some("10.88.1.1/24".into()),
                state: mhop_rpc::MultiInstanceState::Running,
                pid: Some(4321),
                error: None,
                started_at_ms: Some(1),
                stopped_at_ms: None,
            }],
            reload_error: None,
        }),
    }));
    let addr = spawn_server(state).await;
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/multi/instances",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let parsed: MultiStatus = serde_json::from_str(&body).expect("MultiStatus JSON");
    assert_eq!(parsed.instances.len(), 1);
    assert_eq!(
        parsed.instances[0].state,
        mhop_rpc::MultiInstanceState::Running
    );
    assert!(body.contains("virtualIpv4"), "字段必须 camelCase: {body}");
    assert!(!body.contains("psk"), "状态响应不得出现凭据字段");
}
#[tokio::test]
async fn multi_instances_write_requires_confirm_and_maps_errors() {
    let state = test_state();
    let view = Arc::new(MockMultiWrite {
        status: Mutex::new(MultiStatus {
            schema: mhop_rpc::MULTI_STATUS_SCHEMA,
            manifest: "multi.toml".into(),
            manager_pid: 1,
            manager_state: MultiManagerState::Running,
            started_at_ms: 1,
            updated_at_ms: 2,
            instances: vec![
                MultiInstanceStatus {
                    id: "home".into(),
                    label: "Home".into(),
                    config_path: "home.toml".into(),
                    network_name: "net-home".into(),
                    virtual_ipv4: Some("10.1.1.1/24".into()),
                    state: mhop_rpc::MultiInstanceState::Running,
                    pid: Some(1),
                    error: None,
                    started_at_ms: Some(1),
                    stopped_at_ms: None,
                },
                MultiInstanceStatus {
                    id: "office".into(),
                    label: "Office".into(),
                    config_path: "office.toml".into(),
                    network_name: "net-office".into(),
                    virtual_ipv4: Some("10.2.1.1/24".into()),
                    state: mhop_rpc::MultiInstanceState::Running,
                    pid: Some(2),
                    error: None,
                    started_at_ms: Some(1),
                    stopped_at_ms: None,
                },
            ],
            reload_error: None,
        }),
        adds: Mutex::new(Vec::new()),
        removes: Mutex::new(Vec::new()),
        callers: Mutex::new(Vec::new()),
    });
    state.attach_multi(view.clone());
    // D8-P3：控制 API 把自己的实例作用域交给控制层，而不是从请求体读取。
    state.attach_instance_scope(mhop_rpc::InstanceScope::new("home", "Home"));
    let addr = spawn_server(state).await;

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/multi/instances",
        None,
        Some(r#"{"id":"lab","config":"lab.toml","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 401, "写端点不得绕过鉴权");

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/multi/instances",
        Some("test-token"),
        Some(r#"{"id":"lab","config":"lab.toml"}"#),
    )
    .await;
    assert_eq!(status, 400, "缺少 confirm 必须 400");
    assert!(view.adds.lock().unwrap().is_empty());

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/multi/instances",
        Some("test-token"),
        Some(r#"{"id":"lab","config":"lab.toml","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "确认后应进入控制层: {body}");
    assert_eq!(view.adds.lock().unwrap().len(), 1);

    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/multi/instances/home",
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400, "移除缺少 confirm 必须 400");
    assert!(view.removes.lock().unwrap().is_empty());

    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/multi/instances/missing",
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 404, "未知实例必须 404");

    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/multi/instances/home",
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        view.removes.lock().unwrap().as_slice(),
        &["home".to_string()]
    );
    assert_eq!(
        view.callers.lock().unwrap().as_slice(),
        &[Some("home".to_string()), Some("home".to_string())],
        "每次进入控制层的移除都必须带上服务端自己的实例 id"
    );
}

#[tokio::test]
async fn multi_setup_requires_auth_and_confirm_before_touching_store() {
    let state = test_state();
    state.attach_config_store(MockConfigStore::new());
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "GET", "/api/v1/multi/setup", None, None).await;
    assert_eq!(status, 401, "多网并发初始化配置不得绕过鉴权");

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/multi/setup",
        Some("test-token"),
        Some(r#"{"profileId":"office"}"#),
    )
    .await;
    assert_eq!(status, 400, "启用多网并发缺少 confirm 必须 400");

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/multi/setup/disable",
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400, "退出多网并发缺少 confirm 必须 400");

    // 默认测试存储未实现多网并发初始化，应明确 503 而不是伪造成功。
    let (status, body) = http(addr, "GET", "/api/v1/multi/setup", Some("test-token"), None).await;
    assert_eq!(status, 503, "未接入存储时必须 503: {body}");
    assert!(body.contains("多网并发"), "{body}");
}

#[tokio::test]
async fn peers_returns_expected_shape() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "GET", "/api/v1/peers", Some("test-token"), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let peers = v["peers"].as_array().expect("peers 数组");
    assert_eq!(peers.len(), 2, "应有本机 + 对端两个节点");
    let p = &peers[0];
    // camelCase 字段契约（与前端 types.ts 对齐）。
    assert!(p.get("nodeId").is_some(), "应有 nodeId");
    assert!(p.get("virtualIpv4").is_some(), "应有 virtualIpv4");
    assert!(p.get("isGateway").is_some(), "应有 isGateway");
    assert!(p.get("agentTools").is_some(), "应有 agentTools");
    assert!(p.get("direct").is_some(), "应有 direct");
    assert!(p.get("natType").is_some(), "应有 natType");
}

#[tokio::test]
async fn sandbox_roundtrip_and_validation() {
    let state = config_test_state();
    let addr = spawn_server(state).await;

    // 非法 mode → 400。
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/agent/sandbox",
        Some("test-token"),
        Some(r#"{"allowedDirs":[{"path":"/tmp","mode":"write"}],"blockedCommands":[]}"#),
    )
    .await;
    assert_eq!(status, 400, "非法 mode 应 400");

    // 合法写入 → 200，再读回一致。
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/agent/sandbox",
        Some("test-token"),
        Some(
            r#"{"allowedDirs":[{"path":"/tmp/x","mode":"read-only"}],"blockedCommands":["rm -rf"]}"#,
        ),
    )
    .await;
    assert_eq!(status, 200);
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/agent/sandbox",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["allowedDirs"][0]["path"], "/tmp/x");
    assert_eq!(v["allowedDirs"][0]["mode"], "read-only");
    assert_eq!(v["blockedCommands"][0], "rm -rf");
}

const CONFIG_UPDATE: &str = r#"{"networkName":"renamed-net","nodeAlias":"node-b","listen":"0.0.0.0:51821","virtualIpv4":"10.77.0.2/24","seeds":[],"confirm":true,"newPsk":null}"#;

#[tokio::test]
async fn node_config_read_never_leaks_secrets_and_validation_is_explicit() {
    let state = config_test_state();
    let addr = spawn_server(state).await;

    let (status, body) = http(addr, "GET", "/api/v1/node/config", Some("test-token"), None).await;
    assert_eq!(status, 200);
    assert!(!body.contains(CONFIG_PSK), "配置 API 泄露了 PSK：{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["revision"], "rev-1");
    assert_eq!(v["pskConfigured"], true);
    assert!(v.get("psk").is_none(), "不得返回 psk 字段");
    assert!(v.get("relayToken").is_none(), "不得返回 relayToken 字段");

    let bad = r#"{"networkName":" ","nodeAlias":null,"listen":"0.0.0.0:51820","virtualIpv4":null,"virtualIpv6":null,"seeds":[],"confirm":true,"newPsk":null}"#;
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/config/validate",
        Some("test-token"),
        Some(bad),
    )
    .await;
    assert_eq!(status, 200, "无效候选配置应返回校验结果而非 500");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["valid"], false);
}

#[tokio::test]
async fn node_config_write_requires_if_match_confirmation_and_rolls_back() {
    let state = config_test_state();
    let addr = spawn_server(state).await;

    // 缺少 If-Match：拒绝写入（428）。
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/node/config",
        Some("test-token"),
        Some(CONFIG_UPDATE),
    )
    .await;
    assert_eq!(status, 428);

    // 显式确认是必需字段。
    let no_confirm = CONFIG_UPDATE.replace("\"confirm\":true", "\"confirm\":false");
    let (status, _) = http_with_headers(
        addr,
        "PUT",
        "/api/v1/node/config",
        Some("test-token"),
        Some(&no_confirm),
        &[("If-Match", "\"rev-1\"")],
    )
    .await;
    assert_eq!(status, 400);

    // 正常写入。
    let (status, body) = http_with_headers(
        addr,
        "PUT",
        "/api/v1/node/config",
        Some("test-token"),
        Some(CONFIG_UPDATE),
        &[("If-Match", "\"rev-1\"")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(!body.contains(CONFIG_PSK));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["networkName"], "renamed-net");
    assert_eq!(v["rollbackAvailable"], true);
    let revision = v["revision"].as_str().unwrap().to_string();

    // 旧 revision 再写：409，而不是静默覆盖。
    let (status, _) = http_with_headers(
        addr,
        "PUT",
        "/api/v1/node/config",
        Some("test-token"),
        Some(CONFIG_UPDATE),
        &[("If-Match", "\"rev-1\"")],
    )
    .await;
    assert_eq!(status, 409);

    // 回滚需要当前 revision，并恢复上一版。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/config/rollback",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 428);
    let (status, body) = http_with_headers(
        addr,
        "POST",
        "/api/v1/node/config/rollback",
        Some("test-token"),
        None,
        &[("If-Match", &format!("\"{revision}\""))],
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["networkName"], "test-net");
    assert_eq!(v["rollbackAvailable"], false);

    // 快照已消费：再次回滚是 404（如实说明没有可回滚版本）。
    let restored_revision = v["revision"].as_str().unwrap().to_string();
    let (status, _) = http_with_headers(
        addr,
        "POST",
        "/api/v1/node/config/rollback",
        Some("test-token"),
        None,
        &[("If-Match", &format!("\"{restored_revision}\""))],
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn invite_requires_confirmation_and_returns_join_uri() {
    let state = config_test_state();
    let addr = spawn_server(state).await;

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/invite",
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400, "未确认时不得生成凭据链接");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/invite",
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["uri"].as_str().unwrap().starts_with("mobihop://join/v1/"));
    assert_eq!(v["networkName"], "test-net");
    assert_eq!(v["seedCount"], 1);
    assert!(v.get("psk").is_none(), "邀请响应只应通过 URI 携带凭据");
}

#[tokio::test]
async fn join_requires_confirmation_and_never_returns_psk() {
    let state = config_test_state();
    let addr = spawn_server(state).await;

    // 未确认：拒绝（400）。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/join",
        Some("test-token"),
        Some(r#"{"link":"mobihop://join/v1/x","confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400, "join 未确认时必须拒绝");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/join",
        Some("test-token"),
        Some(r#"{"link":"mobihop://join/v1/x","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["networkName"], "joined-net");
    assert_eq!(v["seedCount"], 1);
    assert!(v.get("link").is_none(), "入网响应不得回显邀请链接");
}

#[tokio::test]
async fn node_config_endpoint_without_store_is_unavailable_not_fake_data() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "GET", "/api/v1/node/config", Some("test-token"), None).await;
    assert_eq!(status, 503);
    assert!(body.contains("未暴露配置文件路径"));
}

#[tokio::test]
async fn node_runtime_and_system_info_are_authenticated_confirmed_and_secret_free() {
    let state = system_test_state();
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "GET", "/api/v1/node/runtime", None, None).await;
    assert_eq!(status, 401);
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/node/runtime",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["enabled"], true);
    assert_eq!(v["state"], "running");

    // 未确认 → 400；必须显式确认。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/runtime",
        Some("test-token"),
        Some(r#"{"action":"stop","confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/runtime",
        Some("test-token"),
        Some(r#"{"action":"stop","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["enabled"], false);
    assert_eq!(v["state"], "paused");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/runtime",
        Some("test-token"),
        Some(r#"{"action":"start","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"],
        "running"
    );

    let (status, body) = http(addr, "GET", "/api/v1/system", Some("test-token"), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["configPath"], "C:/mock/node.toml");
    assert_eq!(v["tokenPath"], "C:/mock/api-token");
    assert_eq!(v["logPath"], "C:/mock/service.log");
    assert_eq!(v["service"]["installed"], true);
    assert!(!body.contains("test-token"), "系统页不得回显 Token：{body}");

    // 服务动作同样要求确认；错误动作由反序列化拒绝。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/system/service",
        Some("test-token"),
        Some(r#"{"action":"install","confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/system/service",
        Some("test-token"),
        Some(r#"{"action":"restart","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["accepted"], true);

    // 前台节点退出端点：必须走同一授权，并真正请求停机。
    let (status, _) = http(addr, "POST", "/api/v1/system/shutdown", None, None).await;
    assert_eq!(status, 401);
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/system/shutdown",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn system_endpoints_without_control_are_unavailable_not_fake_data() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/node/runtime",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 503);
    assert!(body.contains("未接入系统控制接口"));
}

#[tokio::test]
async fn logs_endpoints_are_bounded_redacted_and_require_confirmation() {
    let state = system_test_state();
    let addr = spawn_server(state).await;

    // 未带 Token → 401。
    let (status, _) = http(addr, "GET", "/api/v1/logs", None, None).await;
    assert_eq!(status, 401);

    // 有界窗口：limit=2 只回最后两行，并标记 truncated。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/logs?limit=2",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["path"], "C:/mock/service.log");
    assert_eq!(v["lineCount"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["lines"].as_array().unwrap().len(), 2);
    // 脱敏：Token / PSK / 邀请链接都不得出现在响应里。
    assert!(!body.contains("test-token"), "日志回显了 Token：{body}");
    assert!(
        !body.contains("shared-psk-secret"),
        "日志回显了 PSK：{body}"
    );
    assert!(
        !body.contains("mobihop://join/"),
        "日志回显了邀请链接：{body}"
    );

    // 级别读取。
    let (status, body) = http(addr, "GET", "/api/v1/logs/level", Some("test-token"), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["level"], "info");
    assert_eq!(v["writable"], true);

    // 未确认 → 400，且不改变当前级别。
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/logs/level",
        Some("test-token"),
        Some(r#"{"level":"debug","confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);

    // 确认后立即生效。
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/logs/level",
        Some("test-token"),
        Some(r#"{"level":"Debug","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["level"], "debug");
}

#[tokio::test]
async fn logs_endpoints_without_control_are_unavailable_not_fake_data() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "GET", "/api/v1/logs", Some("test-token"), None).await;
    assert_eq!(status, 503);
    assert!(body.contains("未接入系统控制接口"), "{body}");
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/logs/level",
        Some("test-token"),
        Some(r#"{"level":"debug","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 503);
}

#[tokio::test]
async fn mcp_config_for_each_client() {
    let state = test_state();
    let addr = spawn_server(state).await;
    // 未接入系统控制（无 config_path）时失败关闭返回 409：绝不生成缺少 --config、无数据面的桥命令。
    for client in ["claude-code", "cursor", "windsurf", "cline"] {
        let (status, _) = http(
            addr,
            "GET",
            &format!("/api/v1/agent/mcp-config?client={client}"),
            Some("test-token"),
            None,
        )
        .await;
        assert_eq!(status, 409, "缺 --config 时必须失败关闭: client={client}");
    }
    // 片段渲染器本身仍产出合法 mcpServers + --config 且不携带 token。
    let args = vec![
        "mcp-bridge".to_string(),
        "--config".to_string(),
        "/etc/mobihop/node.toml".to_string(),
    ];
    for client in ["claude-code", "cursor", "windsurf"] {
        let (cfg, _) = mhop_rpc::mcp_clients::render_snippet(client, "/usr/bin/mobihop", &args)
            .unwrap_or_else(|e| panic!("render {client}: {e}"));
        assert!(cfg.contains("mcpServers"), "client={client}");
        assert!(cfg.contains("--config"), "client={client}");
        assert!(!cfg.contains("test-token"), "client={client}");
    }
    // 未知客户端 → 400（客户端白名单先于 --config 校验）。
    let (status, _) = http(
        addr,
        "GET",
        "/api/v1/agent/mcp-config?client=unknown",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 400);
}

/// A-3：接入系统控制后片段含 --config 且不含明文令牌；非 mobihop CLI 宿主通过 API 失败关闭返回 409。
#[tokio::test]
async fn mcp_config_carries_config_path_and_no_token() {
    let state = system_test_state();
    let addr = spawn_server(state).await;
    let args = vec![
        "mcp-bridge".to_string(),
        "--config".to_string(),
        "C:/mock/node.toml".to_string(),
    ];
    for client in ["claude-code", "cursor", "windsurf", "cline"] {
        // 测试进程可执行文件是 api-<hash>.exe 而非 mobihop CLI，API 必须失败关闭不给出会失效的 exe 路径。
        let (status, _) = http(
            addr,
            "GET",
            &format!("/api/v1/agent/mcp-config?client={client}"),
            Some("test-token"),
            None,
        )
        .await;
        assert_eq!(status, 409, "非 mobihop 宿主应失败关闭: client={client}");

        let (cfg, _) = mhop_rpc::mcp_clients::render_snippet(client, "C:/mock/mobihop.exe", &args)
            .unwrap_or_else(|e| panic!("render {client}: {e}"));
        assert!(cfg.contains("C:/mock/node.toml"), "client={client}");
        assert!(cfg.contains("mcp-bridge"), "client={client}");
        assert!(!cfg.contains("test-token"), "片段不得含明文令牌");
        if client != "cline" {
            let parsed: serde_json::Value = serde_json::from_str(&cfg).expect("JSON 片段");
            let parsed_args = &parsed["mcpServers"]["mobihop"]["args"];
            assert_eq!(parsed_args[0], "mcp-bridge");
            assert_eq!(parsed_args[1], "--config");
            assert_eq!(parsed_args[2], "C:/mock/node.toml");
        }
    }
}

#[tokio::test]
async fn routes_without_store_are_read_only() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/routes",
        Some("test-token"),
        Some(r#"{"prefix":"not-a-cidr","nodeId":"0011223344556677"}"#),
    )
    .await;
    assert_eq!(status, 400, "非法 CIDR 应 400");

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/routes",
        Some("test-token"),
        Some(r#"{"prefix":"192.168.9.0/24","nodeId":"0011223344556677"}"#),
    )
    .await;
    assert_eq!(status, 503, "无执行和持久化后端不得确认添加");

    let (status, body) = http(addr, "GET", "/api/v1/routes", Some("test-token"), None).await;
    assert_eq!(status, 200);
    assert!(!body.contains("192.168.9.0/24"));
    assert!(body.contains("10.77.0.1/32"), "应含本机转发表条目");

    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/routes/192.168.9.0%2F24",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 503);
    let (_, body) = http(addr, "GET", "/api/v1/routes", Some("test-token"), None).await;
    assert!(!body.contains("192.168.9.0/24"), "删除后不应再含该路由");
}

#[test]
fn ui_dist_is_embedded_in_binary() {
    // `ui/dist` 必须被内嵌进二进制 —— 否则无桌面环境的
    // Linux 服务器 / 路由器无法通过浏览器访问控制台。
    //
    // 该测试同时守住一个真实缺陷：`include_dir!` 宏不生成 `rerun-if-changed`，
    // 「前端产物晚于 Rust 首次编译」时会展开出不完整目录（assets/ 缺失）。
    // 现由 build.rs 递归收集 + 显式 rerun-if-changed 保证。
    let files: Vec<&str> = mhop_rpc::UI_ASSETS.iter().map(|(name, _)| *name).collect();
    assert!(
        files.contains(&"index.html"),
        "index.html 未内嵌，实际内嵌：{files:?}"
    );
    assert!(
        files.contains(&"gui.html"),
        "gui.html 未内嵌（双界面构建是否只生成了单页？）实际内嵌：{files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with(".js")),
        "前端 JS 未内嵌（assets/ 子目录是否被递归收集？）实际内嵌：{files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with(".css")),
        "前端 CSS 未内嵌，实际内嵌：{files:?}"
    );
    // JS 总体积应合理（防止内嵌到空壳/占位文件）。
    //
    // 双入口后 Vite 会拆出多个 chunk（WebUI / GUI / 共享 vendor），
    // 单个 chunk 可能远小于 50 KB，因此按总校验，而不是取“第一个 JS”。
    let js_total: usize = mhop_rpc::UI_ASSETS
        .iter()
        .filter(|(name, _)| name.ends_with(".js"))
        .map(|(_, bytes)| bytes.len())
        .sum();
    assert!(
        js_total > 100_000,
        "内嵌 JS 总体积异常小（{js_total} B），可能内嵌了占位产物"
    );
    // GUI 入口自身的 chunk 可能只含路由壳（共享组件被 Vite 拆进公共 chunk），
    // 所以按「从 gui.html 出发可达的整条 chunk 链」求和，而不是只看名字里带 gui- 的文件。
    // 这样既守住「产物不是占位空壳」，也不会因为合理的代码分割误报。
    let gui_js_total = reachable_js_bytes("gui.html");
    assert!(
        gui_js_total > 20_000,
        "GUI 入口可达 JS 体积异常小（{gui_js_total} B），可能内嵌了占位产物"
    );
}

/// 从 HTML 入口出发，沿 chunk 间的相对 import 递归求和（JS 字节数）。
fn reachable_js_bytes(entry: &str) -> usize {
    use std::collections::BTreeSet;

    let assets: std::collections::BTreeMap<&str, &[u8]> =
        mhop_rpc::UI_ASSETS.iter().copied().collect();
    let text = |name: &str| {
        assets
            .get(name)
            .map(|b| String::from_utf8_lossy(b).into_owned())
    };

    let Some(html) = text(entry) else { return 0 };
    let mut queue: Vec<String> = Vec::new();
    // HTML 里的 <script src="assets/xxx.js"> 与模块 preload 都算入口。
    for part in html.split('"').chain(html.split('\'')) {
        if part.ends_with(".js") {
            queue.push(part.trim_start_matches("./").to_string());
        }
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    while let Some(name) = queue.pop() {
        let name = name.trim_start_matches('/').to_string();
        if !seen.insert(name.clone()) {
            continue;
        }
        let key = if assets.contains_key(name.as_str()) {
            name.clone()
        } else if assets.contains_key(format!("assets/{name}").as_str()) {
            format!("assets/{name}")
        } else {
            continue;
        };
        let Some(body) = text(&key) else { continue };
        // chunk 之间的静态 / 动态 import 都写作 "./<file>.js"。
        for (idx, _) in body.match_indices("./") {
            let rest = &body[idx + 2..];
            if let Some(end) = rest.find(".js") {
                let spec = &rest[..end + 3];
                if !spec.contains(['"', '\'', '\n', ' ']) {
                    queue.push(spec.to_string());
                }
            }
        }
    }

    seen.iter()
        .filter_map(|name| assets.get(name.as_str()).map(|b| b.len()))
        .sum()
}

#[tokio::test]
async fn capabilities_contract_is_stable_and_conservative() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "GET", "/api/v1/capabilities", None, None).await;
    assert_eq!(status, 401, "能力目录与其他控制端点一样必须鉴权");

    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/capabilities",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(v["api"], "mhop-rpc/1");
    assert_eq!(v["schemaVersion"], 1);
    assert!(v["version"].is_string(), "应带控制面版本");

    let features = v["features"].as_object().expect("features 对象");
    assert_eq!(features["topology.live"]["status"], "supported");
    assert_eq!(features["presets.apply"]["status"], "supported");
    assert_eq!(features["presets.apply"]["writable"], true);
    assert_eq!(features["presets.preview"]["status"], "supported");
    assert_eq!(features["encryption.disable"]["status"], "unsupported");
    assert_eq!(features["encryption.disable"]["writable"], false);
    assert_eq!(features["compat.matrix"]["status"], "supported");
    assert_eq!(features["compat.matrix"]["writable"], false);
    assert_eq!(features["plugins.center"]["writable"], true);
    assert_eq!(features["plugin.config"]["writable"], true);
    assert_eq!(
        features["plugin.config"]["surfaces"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(features["node.config.write"]["status"], "supported");
    assert_eq!(features["node.config.write"]["writable"], true);
    assert_eq!(features["node.identity.write"]["writable"], true);
    assert_eq!(features["node.config.write"]["surfaces"][0], "webui");
    assert_eq!(features["node.start_stop"]["status"], "supported");
    assert_eq!(features["node.start_stop"]["writable"], true);
    assert_eq!(features["service.control"]["status"], "supported");
    assert_eq!(features["logs.read"]["status"], "supported");
    assert_eq!(features["config.import_export"]["status"], "supported");
    assert_eq!(features["presets.apply"]["surfaces"][1], "gui");
    assert_eq!(features["plugins.center"]["surfaces"][0], "webui");
    assert_eq!(
        features["plugins.center"]["surfaces"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        features["encryption.disable"]["surfaces"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 界面过滤：GUI 只看到自己的精简能力，不看到完整插件中心/兼容项；WebUI 可以看到。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/capabilities?surface=gui",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let gui: serde_json::Value = serde_json::from_str(&body).unwrap();
    let gui_features = gui["features"].as_object().unwrap();
    assert!(gui_features.contains_key("presets.apply"));
    assert!(gui_features.contains_key("plugin.config"));
    assert!(!gui_features.contains_key("plugins.center"));
    assert!(!gui_features.contains_key("compat.matrix"));

    let (status, _) = http(
        addr,
        "GET",
        "/api/v1/capabilities?surface=unknown",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 400, "未知界面应拒绝");

    for (id, feature) in features {
        let status = feature["status"].as_str().unwrap_or("");
        assert!(
            ["supported", "partial", "planned", "unsupported", "verify"].contains(&status),
            "{id} 的状态非法：{status}"
        );
        assert!(feature["label"].is_string(), "{id} 缺 label");
        assert!(feature["summary"].is_string(), "{id} 缺 summary");
        assert!(feature["writable"].is_boolean(), "{id} 缺 writable");
    }
}

#[tokio::test]
async fn gui_route_serves_fast_panel_and_normalizes_trailing_slash() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let (status, body) = http(addr, "GET", "/gui", None, None).await;
    assert_eq!(status, 200, "GUI 入口应可直接访问");
    assert!(
        body.contains("MobiHop 快速面板"),
        "/gui 未返回 gui.html：{body}"
    );

    let (status, _) = http(addr, "GET", "/gui/", None, None).await;
    assert_eq!(
        status, 307,
        "`/gui/` 应重定向到 `/gui`，避免相对资源路径失效"
    );

    // 原型设计里的语义入口：`/mini` → `/gui`，`/full` → `/`。
    for (from, to) in [
        ("/mini", "/gui"),
        ("/mini/", "/gui"),
        ("/full", "/"),
        ("/full/", "/"),
    ] {
        let (status, location) = http_location(addr, from).await;
        assert_eq!(status, 307, "{from} 应临时重定向");
        assert_eq!(location, to, "{from} 应重定向到 {to}");
    }
}

#[tokio::test]
async fn console_html_denies_framing_so_plugins_cannot_clickjack_it() {
    // 插件 UI 获准内嵌本机回环页面（远程桌面桌面墙的缩略格子）之后，控制台页面必须自己
    // 声明不可被内嵌，否则恶意插件可以反过来把控制台塞进 iframe 做点击劫持。
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state = test_state();
    let addr = spawn_server(state).await;
    for path in ["/", "/gui"] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 200"), "{path} 应可访问：{text}");
        assert!(
            text.contains("frame-ancestors 'none'"),
            "{path} 必须带 frame-ancestors 'none'，否则插件面板能把它嵌进去做点击劫持"
        );
    }
}

#[tokio::test]
async fn health_requires_token_and_accepts_valid_one() {
    // 真机联调发现的真实缺陷：health 端点曾传空 HeaderMap，导致恒 401，
    // 前端的后端探测因此永远失败。
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, _) = http(addr, "GET", "/api/v1/health", None, None).await;
    assert_eq!(status, 401, "缺少 Token 必须 401");
    let (status, body) = http(addr, "GET", "/api/v1/health", Some("test-token"), None).await;
    assert_eq!(status, 200, "正确 Token 应 200");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["api"], "mhop-rpc/1");
}

#[tokio::test]
async fn ws_events_use_camel_case_fields() {
    // 真机联调发现的契约不一致：REST 用 camelCase 而 WS 内部字段是 snake_case。
    // 现已统一为 camelCase（rename_all_fields）。
    let stats = WsEvent::Stats {
        tx_bps: 1,
        rx_bps: 2,
        peers_up: 3,
        peers_down: 4,
        nat_type_detected: None,
        nat_type_declared: None,
        path_tier: None,
        rtt_ms: None,
        loss_rate: None,
        relay_name: None,
        relay_limit_mbps: None,
        peer_rates: None,
    };
    let text = serde_json::to_string(&stats).unwrap();
    assert!(text.contains("\"txBps\""), "应为 camelCase：{text}");
    assert!(text.contains("\"rxBps\""));
    assert!(text.contains("\"peersUp\""));
    assert!(text.contains("\"peersDown\""));
    assert!(!text.contains("tx_bps"), "不应再有 snake_case：{text}");

    let call = WsEvent::AgentCall {
        node_alias: "n".into(),
        tool_name: "t".into(),
        args_summary: "a".into(),
        at_ms: 1,
        state: "running".into(),
    };
    let text = serde_json::to_string(&call).unwrap();
    assert!(text.contains("\"nodeAlias\""), "{text}");
    assert!(text.contains("\"toolName\""), "{text}");
    assert!(text.contains("\"atMs\""), "{text}");
    assert!(text.contains("\"type\":\"agentCall\""), "{text}");
}

#[tokio::test]
async fn audit_endpoint_returns_entries_array() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "GET", "/api/v1/agent/audit", Some("test-token"), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["entries"].is_array(), "entries 应为数组");
}

#[tokio::test]
async fn fuse_endpoint_is_idempotent() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "POST", "/api/v1/agent/fuse", Some("test-token"), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["aborted"], 0, "H1 前无真实任务执行器，应如实为 0");
}

#[tokio::test]
async fn unsupported_global_transport_changes_leave_view_intact() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "GET", "/api/v1/transport", Some("test-token"), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["udp"], true);
    assert_eq!(v["quic"], false);
    assert_eq!(v["ws"], false);

    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/transport",
        Some("test-token"),
        Some(r#"{"udp":false,"quic":true,"ws":true}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (_, body) = http(addr, "GET", "/api/v1/transport", Some("test-token"), None).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["udp"], true);
    assert_eq!(v["quic"], false);
    assert_eq!(v["ws"], false);
}

#[tokio::test]
async fn stun_probe_does_not_fabricate_reflected_address() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "POST", "/api/v1/stun/probe", Some("test-token"), None).await;
    assert_eq!(status, 503);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "unavailable", "未接 STUN 不能声称已发起测量");
    assert!(v["reflectedAddr"].is_null(), "不得伪造反射地址：{body}");
}

#[tokio::test]
async fn agent_tools_returns_list_shape() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "GET", "/api/v1/agent/tools", Some("test-token"), None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["tools"].is_array(), "tools 应为数组");
}

#[tokio::test]
async fn websocket_streams_stats_events() {
    let state = test_state();
    let addr = spawn_server(state.clone()).await;

    // 握手：浏览器 WS 不能自定义头，这里用 query token 摘要路径。
    let digest = mhop_rpc::auth::token_digest("test-token");
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /api/v1/ws?token={digest} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(head.contains("101"), "WS 握手应返回 101：{head}");

    // 推送一个事件，节点应收到。
    mhop_rpc::publish(
        &state,
        WsEvent::Approval {
            request_id: "r-1".into(),
            node_alias: "node-a".into(),
            command: "rm -rf /".into(),
            at_ms: 42,
            state: "pending".into(),
            caller_device: None,
            caller_agent: None,
            target: None,
            expires_at_ms: None,
        },
    );

    // 读取若干帧，找 approval 事件（跳过统计帧）。
    let mut found = false;
    let mut acc: Vec<u8> = Vec::new();
    for _ in 0..40 {
        let Ok(n) = stream.read(&mut buf).await else {
            break;
        };
        if n == 0 {
            break;
        }
        acc.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&acc).into_owned();
        if text.contains("approval") && text.contains("r-1") {
            found = true;
            break;
        }
    }
    assert!(found, "应收到 approval 事件");
}

#[tokio::test]
async fn two_websockets_keep_their_rate_windows_across_rest_reads() {
    use futures_util::StreamExt;
    let bytes = Arc::new(AtomicU64::new(1_000));
    let addr = spawn_server(state_with_bytes(bytes.clone())).await;
    let url = format!(
        "ws://{addr}/api/v1/ws?token={}",
        mhop_rpc::auth::token_digest("test-token")
    );
    let ((mut a, _), (mut b, _)) = tokio::try_join!(
        tokio_tungstenite::connect_async(&url),
        tokio_tungstenite::connect_async(&url)
    )
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let stats = |frame: tokio_tungstenite::tungstenite::Message| {
            serde_json::from_str::<serde_json::Value>(frame.to_text().unwrap()).unwrap()
        };
        let (fa, fb) = tokio::join!(a.next(), b.next());
        for frame in [fa, fb] {
            assert_eq!(stats(frame.unwrap().unwrap())["txBps"], 0);
        }
        bytes.fetch_add(1000, Ordering::Relaxed);
        for _ in 0..2 {
            assert_eq!(
                http(addr, "GET", "/api/v1/peers", Some("test-token"), None)
                    .await
                    .0,
                200
            );
        }
        let (fa, fb) = tokio::join!(a.next(), b.next());
        for frame in [fa, fb] {
            let sample = stats(frame.unwrap().unwrap());
            assert!(sample["txBps"].as_u64().unwrap() > 0);
            assert!(
                sample["rxBps"]
                    .as_u64()
                    .unwrap()
                    .abs_diff(2 * sample["txBps"].as_u64().unwrap())
                    <= 1
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn websocket_rejects_bad_token() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /api/v1/ws?token=deadbeef HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).await.unwrap_or(0);
    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(head.contains("401"), "错误 Token 的 WS 握手应 401：{head}");
}

/// Phase B：`/api/v1/events` 与 `/metrics` 的鉴权 + 契约（camelCase、过滤、Prometheus 文本）。
#[tokio::test]
async fn events_and_metrics_are_authenticated_and_well_formed() {
    let state = test_state();
    let log = mhop_rpc::EventLog::new(16);
    log.push(
        mhop_rpc::EventKind::PeerUp,
        mhop_rpc::Severity::Info,
        Some("0011223344556677".into()),
        "邻居链路已建立",
        None,
    );
    log.push(
        mhop_rpc::EventKind::Doctor,
        mhop_rpc::Severity::Warn,
        None,
        "网络体检完成：88 分",
        Some("{\"score\":88}".into()),
    );
    state.attach_event_log(log);
    let addr = spawn_server(state).await;

    // 鉴权：两个端点都不接受匿名访问（指标里也可能含拓扑信息）。
    let (status, _) = http(addr, "GET", "/api/v1/events", None, None).await;
    assert_eq!(status, 401, "events 必须鉴权");
    let (status, _) = http(addr, "GET", "/metrics", None, None).await;
    assert_eq!(status, 401, "metrics 必须鉴权");

    // 事件：camelCase 字段 + limit 取最新 + 无未知类别时不出现 unknownKinds。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/events?limit=1",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["events"].as_array().unwrap().len(), 1, "limit 必须生效");
    assert_eq!(v["total"], 2);
    assert_eq!(v["capacity"], 16);
    assert!(body.contains("\"tsMs\""), "事件字段应为 camelCase：{body}");
    assert!(!body.contains("unknownKinds"));

    // 类别过滤 + sinceSeq 增量 + 未知类别显式回报。
    let (_, body) = http(
        addr,
        "GET",
        "/api/v1/events?kind=doctor",
        Some("test-token"),
        None,
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let events = v["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["kind"], "doctor");

    let (_, body) = http(
        addr,
        "GET",
        "/api/v1/events?kind=doctor,bogus&sinceSeq=1",
        Some("test-token"),
        None,
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["events"].as_array().unwrap()[0]["seq"], 2);
    assert_eq!(v["unknownKinds"][0], "bogus", "拼错类别必须显式回报");

    // 指标：Prometheus 文本 0.0.4，包含身份/时长/事件计数。
    let (status, body) = http(addr, "GET", "/metrics", Some("test-token"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("mobihop_info{"), "缺少 mobihop_info：{body}");
    assert!(body.contains("network=\"test-net\""), "标签应带网络名");
    assert!(body.contains("mobihop_uptime_seconds "));
    // 真机验收发现的度量缺陷：`peers_up` 曾把本机条目算进去（真机显示 2）。
    assert!(
        body.contains("mobihop_peers_up 1"),
        "peers_up 只能算邻居：{body}"
    );
    assert!(body.contains("mobihop_peers_down 0"));
    assert!(
        !body.contains("tier=\"unknown\""),
        "不应出现本机条目（tier unknown）：{body}"
    );
    assert!(body.contains("mobihop_traffic_tx_bytes_total 1024"));
    assert!(body.contains("mobihop_events_total{kind=\"doctor\"} 1"));
    assert!(body.contains("mobihop_events_recorded_total 2"));
    assert!(body.contains("mobihop_events_dropped_total 0"));
    assert!(
        body.contains("# TYPE mobihop_info gauge"),
        "必须有 HELP/TYPE 注释，Prometheus 才完整解析"
    );

    // K0：直连真实性的分账指标（口径见 `可观测性说明` §10）。
    assert!(body.contains("mobihop_udp_rx_total 1000"), "缺少分账分母");
    for (class, value) in [
        ("direct", 695),
        ("relay", 200),
        ("relay_via", 40),
        ("plain", 90),
        ("unknown", 10),
        ("leg_missing", 0),
        ("probe", 3),
        ("undecodable", 2),
    ] {
        assert!(
            body.contains(&format!(
                "mobihop_udp_rx_classified_total{{class=\"{class}\"}} {value}"
            )),
            "缺少 {class} 入口计数：{body}"
        );
    }
    // 695+200+90+10+0+3+2 == 1000 ⇒ 残差 0（K1 起七类闭合；有帧被无计数吞掉时会变成非 0）。
    assert!(
        body.contains("mobihop_udp_rx_unexplained 0"),
        "分账应闭合：{body}"
    );
    assert!(body.contains("mobihop_udp_egress_total{path=\"direct\"} 640"));
    assert!(body.contains("mobihop_udp_egress_total{path=\"relay\"} 120"));
    // K1：经中继节点代转的帧自成一桶，不再算进 direct（否则 relay 组会看起来像直连）。
    assert!(body.contains("mobihop_udp_egress_total{path=\"transit\"} 33"));
    // WSS 边缘房间出口单列一桶（此前不在任何桶里，真机「中继帧没反应」）。
    assert!(body.contains("mobihop_edge_relay_egress_total {} 17"));
    assert!(body.contains("mobihop_udp_relay_forwarded_total 7"));
    assert!(body.contains("# TYPE mobihop_udp_rx_total counter"));
}

/// Phase C：传输策略快照（只读）与受控调参（护栏 + 代次）。
#[tokio::test]
async fn transport_policy_reports_live_state_and_guards_tuning() {
    let state = test_state();
    // 节点侧每 tick 写入的真实档位：降级中的邻居 + 一次带证据的切换。
    let switch = mhop_rpc::TransportSwitch {
        at_ms: 1_794_900_000_000,
        from: "udp".into(),
        to: "wss".into(),
        code: "policy_degrade".into(),
        detail: "UDP 连续 3 窗判差（末窗丢包 31.0% > 20%）".into(),
        loss: Some(0.31),
        samples: 20,
        rtt_ms: Some(1),
        bad_windows: 3,
        good_windows: 0,
        cooldown_ticks: 10,
        generation: 0,
        thresholds: mhop_rpc::TransportThresholds::default(),
        elapsed_ms: Some(12),
    };
    state.policy().record_peer(mhop_rpc::PeerTransport {
        peer: "0011223344556677".into(),
        transport: "wss".into(),
        reason: Some(switch.detail.clone()),
        since_ms: Some(switch.at_ms),
        loss: Some(0.0),
        samples: 20,
        rtt_ms: Some(1),
        bad_windows: 0,
        good_windows: 2,
        cooldown_ticks: 0,
        link_missing: false,
        last_switch: Some(switch.clone()),
        switch_history: vec![switch.clone()],
        last_error: None,
        last_error_at_ms: None,
    });
    state.policy().record_path_decision(mhop_rpc::PathDecision {
        at_ms: 1_794_900_000_500,
        peer: "0011223344556677".into(),
        from: "direct".into(),
        to: "relay".into(),
        code: "direct_link_lost".into(),
        detail: "直连失效：已回退中继腿".into(),
        evidence: mhop_rpc::PathEvidence {
            relay: Some("203.0.113.7:41651".into()),
            addr: Some("198.51.100.9:51820".into()),
            has_descriptor: Some(true),
            configured_peer: Some(false),
            ..Default::default()
        },
    });
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "GET", "/api/v1/transport/policy", None, None).await;
    assert_eq!(status, 401, "策略快照必须鉴权（含邻居拓扑与实测质量）");

    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/transport/policy",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        body.contains("\"defaults\":true"),
        "初始应为默认阈值: {body}"
    );
    assert!(body.contains("\"observeIntervalMs\":1000"));
    assert!(body.contains("\"generation\":0"));
    assert!(
        body.contains("阈值为默认值，不是承诺"),
        "必须带口径声明: {body}"
    );
    assert!(body.contains("\"transport\":\"wss\""));
    assert!(body.contains("UDP 连续 3 窗判差（末窗丢包 31.0% > 20%）"));
    assert!(body.contains("\"goodWindows\":2"));
    assert!(body.contains("\"rttMs\":1"));
    assert!(body.contains("\"linkMissing\":false"));
    assert!(body.contains("\"lastSwitch\""));
    assert!(body.contains("\"switchHistory\""));
    assert!(
        body.contains("\"badWindows\":3"),
        "切换证据必须是判定前的计数: {body}"
    );
    assert!(body.contains("\"elapsedMs\":12"));
    assert!(body.contains("\"pathDecisions\""));
    assert!(body.contains("\"direct_link_lost\""));
    assert!(body.contains("203.0.113.7:41651"));

    // 非法调参：好阈值必须严格优于差阈值（否则会抖）。
    let bad = r#"{"thresholds":{"lossBad":0.05,"rttBadMs":300,"lossGood":0.10,"rttGoodMs":150,"consecutiveBad":3,"consecutiveGood":3,"cooldownTicks":10}}"#;
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/transport/policy",
        Some("test-token"),
        Some(bad),
    )
    .await;
    assert_eq!(status, 400, "越界调参应被拒绝: {body}");
    assert!(body.contains("lossGood"), "{body}");

    // 未知字段直接拒绝：不接受前端悄悄塞入未实现的开关。
    let unknown = r#"{"thresholds":{"lossBad":0.2,"rttBadMs":300,"lossGood":0.05,"rttGoodMs":150,"consecutiveBad":3,"consecutiveGood":3,"cooldownTicks":10},"mode":"udp"}"#;
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/transport/policy",
        Some("test-token"),
        Some(unknown),
    )
    .await;
    assert!(
        status == 400 || status == 422,
        "未知字段必须被拒绝，实际 {status}"
    );

    // 合法调参：代次 +1、defaults=false、阈值回显。
    let ok = r#"{"thresholds":{"lossBad":0.4,"rttBadMs":500,"lossGood":0.02,"rttGoodMs":100,"consecutiveBad":4,"consecutiveGood":2,"cooldownTicks":20}}"#;
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/transport/policy",
        Some("test-token"),
        Some(ok),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"generation\":1"));
    assert!(body.contains("\"defaults\":false"));
    assert!(body.contains("\"lossBad\":0.4"));
    assert!(body.contains("\"cooldownTicks\":20"));

    // 恢复默认：代次再 +1，defaults 回到 true。
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/transport/policy",
        Some("test-token"),
        Some(r#"{"reset":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"generation\":2"));
    assert!(body.contains("\"defaults\":true"));
    assert!(body.contains("\"lossBad\":0.2"));
}
/// Phase D：ACL 模拟器与审批队列（鉴权 + 如实回答 + 一次性批准）。
#[tokio::test]
async fn acl_simulation_and_approval_queue_are_authenticated_and_truthful() {
    use mhop_rpc::acl_sim::AclSimulator;
    use mhop_rpc::approvals::{ApprovalControl, ApprovalError, ApprovalList, ApprovalView};
    use mobihop_agent::authorization::{
        ApprovalRuntime, AuthAction, AuthorizationContext, AuthorizationPolicy, Effect,
        PolicyError, PolicyRule,
    };
    use mobihop_agent::identity::{AgentPrincipal, ResourcePrincipal};
    use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, SignedAcl};

    struct TestAcl(Option<SignedAcl>);
    #[async_trait::async_trait]
    impl AclSimulator for TestAcl {
        fn acl(&self) -> Option<SignedAcl> {
            self.0.clone()
        }
    }

    struct TestApprovals(Arc<ApprovalRuntime>);
    #[async_trait::async_trait]
    impl ApprovalControl for TestApprovals {
        fn approvals(&self, limit: usize) -> ApprovalList {
            let records = self.0.records(limit);
            ApprovalList {
                pending: self.0.pending_count(),
                total: records.len(),
                approvals: records.iter().map(ApprovalView::from).collect(),
                leases: vec![],
                policy_active: true,
                note: mhop_rpc::approvals::APPROVAL_NOTE.into(),
            }
        }
        fn decide(&self, id: &str, approve: bool, by: &str) -> Result<ApprovalView, ApprovalError> {
            self.0
                .decide(id, approve, by, now_ms())
                .map(|r| ApprovalView::from(&r))
                .map_err(|e| match e {
                    PolicyError::NotFound(m) => ApprovalError::NotFound(m),
                    PolicyError::NotPending(m) => ApprovalError::Conflict(m),
                    other => ApprovalError::Invalid(other.to_string()),
                })
        }
        fn policy(&self) -> Option<AuthorizationPolicy> {
            Some(self.0.policy())
        }
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    let state = test_state();
    let sim_req = r#"{"sourceIp":"10.77.0.2","destIp":"10.77.0.1","protocol":"tcp","destPort":22}"#;

    // ---- ACL 模拟：鉴权 + 未安装策略时直通 ----
    let addr = spawn_server(state.clone()).await;

    let (status, body) = http(addr, "POST", "/api/v1/acl/simulate", None, Some(sim_req)).await;
    assert_eq!(status, 401, "模拟器必须鉴权（含策略内容与拓扑）: {body}");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/acl/simulate",
        Some("test-token"),
        Some(sim_req),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"installed\":false"), "{body}");
    assert!(body.contains("\"action\":\"allow\""), "{body}");
    assert!(body.contains("直通"), "未安装策略必须如实说明: {body}");

    // ---- 安装策略后：命中的是更早的 Deny 规则 ----
    let acl = SignedAcl {
        version: 3,
        network_id: [0; 32],
        issued_at_ms: 0,
        default_action: AclAction::Deny,
        rules: vec![
            AclRule {
                priority: 0,
                action: AclAction::Deny,
                src: AclEndpoint::Any,
                dst: AclEndpoint::Any,
                protocol: AclProtocol::Tcp,
                dst_port: Some(22),
                src_tags: Vec::new(),
            },
            AclRule {
                priority: 10,
                action: AclAction::Allow,
                src: AclEndpoint::Any,
                dst: AclEndpoint::Any,
                protocol: AclProtocol::Tcp,
                dst_port: None,
                src_tags: Vec::new(),
            },
        ],
        issuer_pubkey: [0; 32],
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        peer_tags: Vec::new(),
    };
    state.attach_acl_simulator(Arc::new(TestAcl(Some(acl))));
    // 服务的路由持有同一个 `Arc<ApiState>`，注入后立即生效（OnceLock 首次写入）。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/acl/simulate",
        Some("test-token"),
        Some(sim_req),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"installed\":true"), "{body}");
    assert!(body.contains("\"action\":\"deny\""), "{body}");
    assert!(body.contains("\"aclVersion\":3"), "{body}");
    assert!(body.contains("\"priority\":0"), "{body}");
    assert!(body.contains("\"evaluatedRules\":1"), "{body}");
    assert!(body.contains("\"totalRules\":2"), "{body}");

    // 非法输入：协议名与端口组合必须被拒绝。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/acl/simulate",
        Some("test-token"),
        Some(r#"{"sourceIp":"10.77.0.2","destIp":"10.77.0.1","protocol":"sctp"}"#),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // ---- 审批队列：未注入 ⇒ 503（不伪造空队列） ----
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/agent/approvals",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("授权策略"), "{body}");

    // ---- 注入审批运行时：列出 + 批准 + 再次决定冲突 ----
    let mut policy = AuthorizationPolicy::default();
    policy.rules.push(PolicyRule {
        id: "allow-admin".into(),
        caller_agent: Some("codex".into()),
        caller_device: Some(NodeId([9u8; 8]).to_string()),
        target: "win11__shell_exec".into(),
        action: AuthAction::Admin,
        effect: Effect::Allow,
        requires_approval: false,
        required_tags: vec![],
        priority: 0,
    });
    let rt = Arc::new(ApprovalRuntime::new(policy));
    let ctx = AuthorizationContext {
        caller: AgentPrincipal::new("codex", NodeId([9u8; 8])),
        target: ResourcePrincipal::new("win11__shell_exec", "tool"),
        action: AuthAction::Admin,
        now_ms: now_ms(),
        params: None,
    };
    let pending_id = match rt.authorize(&ctx) {
        mobihop_agent::authorization::RuntimeDecision::Pending { approval_id } => approval_id,
        other => panic!("高危动作应挂起审批，实际 {other:?}"),
    };
    state.attach_approvals(Arc::new(TestApprovals(rt.clone())));

    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/agent/approvals",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"pending\":1"), "{body}");
    assert!(body.contains("\"policyActive\":true"), "{body}");
    assert!(body.contains("\"callerAgent\":\"codex\""), "{body}");

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/agent/approvals/{pending_id}"),
        Some("test-token"),
        Some(r#"{"approve":true,"by":"ops"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"state\":\"approved\""), "{body}");
    assert!(body.contains("\"decidedBy\":\"ops\""), "{body}");

    // 批准只放行一次。
    assert_eq!(
        rt.authorize(&ctx),
        mobihop_agent::authorization::RuntimeDecision::Allow
    );

    // 重复决定：已不是挂起 ⇒ 409。
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/agent/approvals/{pending_id}"),
        Some("test-token"),
        Some(r#"{"approve":false}"#),
    )
    .await;
    assert_eq!(status, 409, "{body}");

    // 未知 id ⇒ 404；未鉴权 ⇒ 401。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/agent/approvals/appr-missing",
        Some("test-token"),
        Some(r#"{"approve":true}"#),
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = http(
        addr,
        "POST",
        &format!("/api/v1/agent/approvals/{pending_id}"),
        None,
        Some(r#"{"approve":true}"#),
    )
    .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn network_profiles_are_authenticated_confirmed_and_never_echo_psk() {
    let state = config_test_state();
    let addr = spawn_server(state).await;

    // 未鉴权 ⇒ 401。
    let (status, _) = http(addr, "GET", "/api/v1/node/profiles", None, None).await;
    assert_eq!(status, 401);

    // 目录：含场景、建议网段与已占用网段，且不含任何凭据字段。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/node/profiles",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["suggestedVirtualIpv4"], "10.77.8.1/24");
    assert_eq!(v["profiles"][0]["name"], "家庭网络");
    assert_eq!(v["scenarios"][0]["id"], "default");
    assert_eq!(v["occupied"][0]["source"], "profile");
    assert!(v["profiles"][0].get("psk").is_none(), "不得返回 psk");
    assert_eq!(v["profiles"][0]["pskConfigured"], true);

    // 创建：缺确认 ⇒ 400；名称非法 ⇒ 400；正常 ⇒ 200。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/profiles",
        Some("test-token"),
        Some(r#"{"name":"办公室","confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/profiles",
        Some("test-token"),
        Some(r#"{"name":"  ","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 400);

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/profiles",
        Some("test-token"),
        Some(r#"{"name":"办公室","scenario":"office-branch","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created["scenario"], "office-branch");
    assert_eq!(created["id"], PROFILE_ID);

    // 激活：缺确认 ⇒ 400；未知 id ⇒ 404；正常 ⇒ 200 且带 apply 说明。
    let (status, _) = http(
        addr,
        "POST",
        &format!("/api/v1/node/profiles/{PROFILE_ID}/activate"),
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/profiles/ffffffffffffffff/activate",
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 404);

    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/node/profiles/{PROFILE_ID}/activate"),
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let activated: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(activated["apply"]["note"].as_str().is_some());
    assert!(!body.contains("psk\":"), "激活响应不得回显凭据：{body}");

    // 编辑档案：未激活档案同样可编辑（PUT 改名）；缺确认 ⇒ 400；未知 id ⇒ 404。
    let (status, _) = http(
        addr,
        "PUT",
        &format!("/api/v1/node/profiles/{PROFILE_ID}"),
        Some("test-token"),
        Some(r#"{"name":"家庭网络·新","confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/node/profiles/ffffffffffffffff",
        Some("test-token"),
        Some(r#"{"name":"x","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 404);
    let (status, body) = http(
        addr,
        "PUT",
        &format!("/api/v1/node/profiles/{PROFILE_ID}"),
        Some("test-token"),
        Some(r#"{"name":"家庭网络·新","confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let updated: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(updated["profile"]["name"], "家庭网络·新");
    assert!(!body.contains("psk\":"), "更新响应不得回显凭据：{body}");

    // 禁用网络：缺确认 ⇒ 400；正常 ⇒ 200 且档案仍在列表里（只是不再激活）。
    let (status, _) = http(
        addr,
        "POST",
        &format!("/api/v1/node/profiles/{PROFILE_ID}/deactivate"),
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = http(
        addr,
        "POST",
        &format!("/api/v1/node/profiles/{PROFILE_ID}/deactivate"),
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let deactivated: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(deactivated["profiles"][0]["id"], PROFILE_ID);

    // 删除：未知 id ⇒ 404；正常 ⇒ 200 且列表清空。
    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/node/profiles/ffffffffffffffff",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 404);

    let (status, body) = http(
        addr,
        "DELETE",
        &format!("/api/v1/node/profiles/{PROFILE_ID}"),
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["profiles"].as_array().unwrap().is_empty());

    // 清理未归档网络端点必须显式 confirm=true
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/profiles/clear-orphan",
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn invite_control_is_authenticated_confirmed_and_scoped() {
    // 未接入控制面 ⇒ 503（不伪造成功）。
    let bare = test_state();
    let bare_addr = spawn_server(bare).await;
    let (status, _) = http(
        bare_addr,
        "GET",
        "/api/v1/node/invites",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 503);

    let state = config_test_state();
    let control = MockInviteControl::new();
    state.attach_invite_control(control.clone());
    let addr = spawn_server(state).await;

    // 未鉴权 ⇒ 401。
    let (status, _) = http(addr, "GET", "/api/v1/node/invites", None, None).await;
    assert_eq!(status, 401);

    // 列表：camelCase、包含受邀设备、绝不出现 psk。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/node/invites",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["sessions"][0]["id"], "s1");
    assert_eq!(v["sessions"][0]["guests"][0]["nodeId"], "aabbccddeeff0011");
    assert_eq!(v["sessions"][0]["guests"][0]["blocked"], false);
    assert!(!body.contains("psk"), "不得返回任何凭据：{body}");

    // 只断开这一台：未知设备 ⇒ 404；正常 ⇒ 200 且只记录该设备。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/invites/s1/disconnect",
        Some("test-token"),
        Some(r#"{"nodeId":"ffffffffffffffff"}"#),
    )
    .await;
    assert_eq!(status, 404);

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/invites/s1/disconnect",
        Some("test-token"),
        Some(r#"{"nodeId":"aabbccddeeff0011"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["blocked"], true);
    assert_eq!(v["session"]["guests"][0]["blocked"], true);

    // 解除断开。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/invites/s1/unblock",
        Some("test-token"),
        Some(r#"{"nodeId":"aabbccddeeff0011"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["blocked"], false);

    // 撤销邀请：未知 id ⇒ 404，正常 ⇒ 200 且 revoked。
    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/node/invites/nope",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 404);
    let (status, body) = http(
        addr,
        "DELETE",
        "/api/v1/node/invites/s1",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["revoked"], true);

    // 轮换密钥 / 结束临时协助都必须二次确认。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/network/rotate-key",
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/network/rotate-key",
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["revokedSessions"], 2);
    assert!(v.get("psk").is_none());

    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/network/end-temporary",
        Some("test-token"),
        Some(r#"{"confirm":false}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/network/end-temporary",
        Some("test-token"),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["restoredProfileName"], "家庭网络");

    let calls = control.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            "disconnect:aabbccddeeff0011",
            "unblock:aabbccddeeff0011",
            "revoke:s1",
            "rotate",
            "end-temporary",
        ]
    );
}

/// Phase 4：重型中继部署端点已迁移到官方内置插件 `com.mobihop.relay-deploy`。
///
/// 契约：
/// - 未鉴权 ⇒ 401（鉴权先于业务）；
/// - 正确 Token ⇒ 410 Gone，响应含插件 ID 与安装引导；
/// - 不落到 404/500，也不伪造成功。
#[tokio::test]
async fn relay_deploy_heavy_endpoints_return_gone_with_plugin_hint() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let heavy = [
        ("POST", "/api/v1/relay/deploy/cloudflare"),
        ("POST", "/api/v1/relay/deploy/self-hosted"),
        ("POST", "/api/v1/relay/deploy/parse"),
        ("POST", "/api/v1/relay/deploy/instances"),
        ("POST", "/api/v1/relay/deploy/rollback"),
        ("POST", "/api/v1/relay/deploy/delete"),
        ("POST", "/api/v1/relay/monitor-secret"),
        ("GET", "/api/v1/relay/accounts"),
        ("POST", "/api/v1/relay/accounts"),
        ("POST", "/api/v1/relay/accounts/cf-1/sync"),
        ("DELETE", "/api/v1/relay/accounts/cf-1"),
        ("POST", "/api/v1/relay/registry/self-hosted"),
        ("DELETE", "/api/v1/relay/registry/rec-1"),
        ("GET", "/api/v1/relay/edge-ips/sources"),
        ("POST", "/api/v1/relay/edge-ips/probe"),
        ("PUT", "/api/v1/relay/edge-ips/policy"),
        ("POST", "/api/v1/relay/edge-ips/entries"),
        ("DELETE", "/api/v1/relay/edge-ips/entries/104.16.1.1"),
        ("POST", "/api/v1/relay/edge-ips/clear"),
    ];
    for (method, path) in heavy {
        let (status, _) = http(addr, method, path, None, None).await;
        assert_eq!(status, 401, "{method} {path} 未鉴权应 401");
        let body = if method == "POST" || method == "PUT" {
            Some("{}")
        } else {
            None
        };
        let (status, resp) = http(addr, method, path, Some("test-token"), body).await;
        assert_eq!(status, 410, "{method} {path} 应 410 Gone：{resp}");
        assert!(
            resp.contains("com.mobihop.relay-deploy"),
            "{method} {path} 缺插件引导：{resp}"
        );
        assert!(
            resp.contains("gone"),
            "{method} {path} 错误码应为 gone：{resp}"
        );
    }
}

/// Phase 4：轻量只读视图仍保留——`GET /api/v1/relay/registry` 与
/// `GET /api/v1/relay/edge-ips` 读取本机 `relay-secrets/` 的只读快照，
/// 供「网络管理」下拉与 Gossip 摘要复用。
struct MockLightRelayView;

#[async_trait::async_trait]
impl RelayDeployControl for MockLightRelayView {
    async fn deploy_cloudflare(
        &self,
        _request: mhop_rpc::relay_deploy::CloudflareDeployRequest,
    ) -> Result<mhop_rpc::relay_deploy::CloudflareDeployResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "已迁移到插件 com.mobihop.relay-deploy".into(),
        ))
    }

    async fn prepare_self_hosted(
        &self,
        _request: mhop_rpc::relay_deploy::SelfHostedDeployRequest,
    ) -> Result<mhop_rpc::relay_deploy::SelfHostedDeployResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "已迁移到插件 com.mobihop.relay-deploy".into(),
        ))
    }

    async fn rollback_cloudflare(
        &self,
        _request: mhop_rpc::relay_deploy::CloudflareRollbackRequest,
    ) -> Result<mhop_rpc::relay_deploy::CloudflareRollbackResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "已迁移到插件 com.mobihop.relay-deploy".into(),
        ))
    }

    async fn list_cloudflare_instances(
        &self,
        _request: mhop_rpc::relay_deploy::RelayInstancesRequest,
    ) -> Result<mhop_rpc::relay_deploy::RelayInstancesResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(
            "已迁移到插件 com.mobihop.relay-deploy".into(),
        ))
    }

    fn parse_deploy_output(&self, _output: &str) -> mhop_rpc::relay_deploy::RelayDeployParseResult {
        mhop_rpc::relay_deploy::RelayDeployParseResult {
            ok: false,
            node_id: None,
            addr: None,
            blind: false,
            relay_token: None,
            tcp: None,
            config_snippet: String::new(),
            message: "已迁移到插件 com.mobihop.relay-deploy".into(),
        }
    }

    async fn list_cloudflare_accounts(
        &self,
    ) -> Result<Vec<CloudflareAccountSummary>, RelayDeployError> {
        Ok(vec![CloudflareAccountSummary {
            id: "cf-0123456789ab".into(),
            label: "老账号".into(),
            account_id: "0123456789abcdef0123456789abcdef".into(),
            account_masked: "0123…cdef（32 位）".into(),
            token_masked: "cfat…cdef（21 位）".into(),
            zones: vec![CloudflareZoneSummary {
                id: "z1".into(),
                name: "example.com".into(),
            }],
            last_synced_at_ms: 1_700_000_000_000,
        }])
    }

    async fn list_saved_relays(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        Ok(vec![SavedRelayRecord {
            id: "vps-203.0.113.10_52018".into(),
            kind: "selfHosted".into(),
            name: "老 VPS".into(),
            addr: "203.0.113.10:52018".into(),
            blind: true,
            node_id: Some("12dbe03aa9b73434".into()),
            account_ref: None,
            account_id: None,
            worker_name: None,
            domains: Vec::new(),
            has_monitor_db: false,
            dashboard_url: None,
            monitor_secret_available: false,
            note: None,
            managed_by_plugin: false,
            verified_relay: false,
            orphaned: false,
            updated_at_ms: 1_700_000_000_000,
        }])
    }

    async fn get_edge_preferred_ips(
        &self,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Ok(EdgePreferredIpStoreSnapshot {
            updated_at_ms: 1_700_000_000_000,
            policy: Default::default(),
            entries: vec![EdgePreferredIpEntry {
                ip: "104.16.1.1".into(),
                port: 443,
                colo: Some("HKG".into()),
                tcp_ms: Some(20),
                http_ms: Some(30),
                source: "manual".into(),
                pinned: true,
                tested_at_ms: 1_700_000_000_000,
                ..Default::default()
            }],
        })
    }
}

#[tokio::test]
async fn relay_light_read_endpoints_return_saved_snapshot() {
    let state = test_state();
    state.attach_relay_deploy(std::sync::Arc::new(MockLightRelayView));
    let addr = spawn_server(state).await;

    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/relay/registry",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["records"][0]["addr"], "203.0.113.10:52018");
    assert_eq!(v["accounts"][0]["tokenMasked"], "cfat…cdef（21 位）");
    assert!(!body.contains("cfat_secret"), "不得回显令牌明文：{body}");

    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/relay/edge-ips",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["entries"][0]["ip"], "104.16.1.1");
    assert_eq!(v["entries"][0]["colo"], "HKG");
    assert_eq!(v["policy"]["maxEntries"], 20);
}

/// Phase 4：`POST /api/v1/relay/deploy/apply` 仍是 Core 唯一配置写路径（插件经宿主二次确认
/// 后调用它）；契约保持不变：缺 confirm 400、revision 冲突 409、CF 写 edgeUrl、自建写 relays。
#[tokio::test]
async fn relay_endpoint_apply_still_writes_through_config_store() {
    let state = test_state();
    let store = MockConfigStore::new();
    state.attach_config_store(store.clone());
    let addr = spawn_server(state).await;

    // 未授权 → 401。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/relay/deploy/apply",
        None,
        Some(r#"{"confirm":true,"kind":"selfHosted","addr":"1.2.3.4:51820"}"#),
    )
    .await;
    assert_eq!(status, 401);

    // 缺 confirm → 400。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/relay/deploy/apply",
        Some("test-token"),
        Some(r#"{"kind":"selfHosted","addr":"1.2.3.4:51820"}"#),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // revision 不匹配 → 409（不覆盖别人的修改）。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/relay/deploy/apply",
        Some("test-token"),
        Some(
            r#"{"confirm":true,"kind":"selfHosted","addr":"1.2.3.4:51820","expectedRevision":"stale"}"#,
        ),
    )
    .await;
    assert_eq!(status, 409, "{body}");

    // 自建中继 → 写 relays（UDP），盲中继可只填地址。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/relay/deploy/apply",
        Some("test-token"),
        Some(
            r#"{"confirm":true,"kind":"selfHosted","addr":"1.2.3.4:51820","blind":true,"expectedRevision":"rev-1"}"#,
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["appliedFields"][0], "relays");
    assert_eq!(v["config"]["relays"][0]["addr"], "1.2.3.4:51820");
    assert_eq!(v["config"]["relays"][0]["blind"], true);
    assert_eq!(v["config"]["relays"][0]["nodeId"], "");
    assert!(v["requiresRestart"] == false, "{body}");

    // CF 边缘房间 → 写 edgeUrl（WSS），**不能**写进 relays。
    let revision = v["config"]["revision"].as_str().unwrap().to_string();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/relay/deploy/apply",
        Some("test-token"),
        Some(&format!(
            r#"{{"confirm":true,"kind":"cloudflareEdgeRoom","addr":"relay.example.com","expectedRevision":"{revision}"}}"#
        )),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["appliedFields"][0], "edgeUrl");
    assert_eq!(v["config"]["edgeUrl"], "relay.example.com");
    let relays = v["config"]["relays"].as_array().unwrap();
    assert_eq!(
        relays.len(),
        1,
        "CF 边缘房间不应新增 relays（那是 UDP 中继）：{body}"
    );
    assert_eq!(relays[0]["addr"], "1.2.3.4:51820");

    // 未知类型 → 400。
    let revision = v["config"]["revision"].as_str().unwrap().to_string();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/relay/deploy/apply",
        Some("test-token"),
        Some(&format!(
            r#"{{"confirm":true,"kind":"nonsense","addr":"x","expectedRevision":"{revision}"}}"#
        )),
    )
    .await;
    assert_eq!(status, 400, "{body}");
}

/// P2-2：界面所读的 `/api/v1/status` 必须同时给出中继上限与三桶分账，
/// 且三桶数字与同一节点的 `/metrics` **逐项相等**（禁止第二个真相源）。
#[tokio::test]
async fn status_exposes_relay_capacity_and_path_accounting_consistent_with_metrics() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let (code, _) = http(addr, "GET", "/api/v1/status", None, None).await;
    assert_eq!(code, 401, "status 必须鉴权");

    let (code, status_body) = http(addr, "GET", "/api/v1/status", Some("test-token"), None).await;
    assert_eq!(code, 200, "{status_body}");
    let s: serde_json::Value = serde_json::from_str(&status_body).unwrap();

    // U-26：房间容量是“中继自己公布的上限”，字段必须 camelCase 且不伪造缺省值。
    let limit = &s["relayLimit"];
    assert_eq!(limit["maxBytesPerWindow"], 6_250_000);
    assert_eq!(limit["maxPacketsPerWindow"], 1024);
    assert_eq!(limit["windowMs"], 1000);
    assert_eq!(limit["maxBps"], 50_000_000);
    assert_eq!(limit["rejectedPackets"], 12);

    // K0/K1：七类入站 + UDP 三桶出站 + WSS 边缘房间单列桶；relayViaRx 是 relayRx 的子集。
    let a = &s["pathAccounting"];
    assert_eq!(a["egressWsRelay"], 17);
    assert_eq!(a["rxTotal"], 1000);
    assert_eq!(a["relayViaRx"], 40);
    assert_eq!(a["relayRx"], 200);

    let (code, metrics) = http(addr, "GET", "/metrics", Some("test-token"), None).await;
    assert_eq!(code, 200);
    for (path, field) in [
        ("direct", "egressDirect"),
        ("relay", "egressRelay"),
        ("transit", "egressTransit"),
    ] {
        let prefix = format!("mobihop_udp_egress_total{{path=\"{path}\"}}");
        let line = metrics
            .lines()
            .find(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("metrics 缺少 {prefix}：{metrics}"));
        let metric_value: u64 = line.rsplit(' ').next().unwrap().parse().unwrap();
        assert_eq!(
            a[field].as_u64().unwrap(),
            metric_value,
            "status.{field} 必须与 /metrics 的 {prefix} 一致"
        );
    }
}

#[tokio::test]
async fn relay_edge_ip_apply_enforces_bearer_target_match_and_public_ip() {
    let store = MockConfigStore::new();
    store.set_edge_for_test("custom", Some("wss://a.example.com"), None, "autoDns");
    let state = test_state();
    state.attach_config_store(store.clone());
    let addr = spawn_server(state).await;
    let url = "/api/v1/relay/edge-ips/apply";

    // 无 Bearer -> 401。
    let body = serde_json::json!({"confirm":true,"ip":"104.16.1.1","targetDomain":"a.example.com","port":443}).to_string();
    let (s401, _) = http(addr, "POST", url, None, Some(&body)).await;
    assert_eq!(s401, 401);

    // confirm=false -> 400。
    let body_no_confirm = serde_json::json!({"confirm":false,"ip":"104.16.1.1","targetDomain":"a.example.com","port":443}).to_string();
    let (sc, _) = http(
        addr,
        "POST",
        url,
        Some("test-token"),
        Some(&body_no_confirm),
    )
    .await;
    assert_eq!(sc, 400);

    // 非公网 / 特殊用途 IP -> 400。
    for bad_ip in ["10.0.0.1", "192.0.0.5", "192.168.1.1"] {
        let b = serde_json::json!({"confirm":true,"ip":bad_ip,"targetDomain":"a.example.com","port":443}).to_string();
        let (sb, _) = http(addr, "POST", url, Some("test-token"), Some(&b)).await;
        assert_eq!(sb, 400, "非公网 {bad_ip} 必须 400");
    }

    // 跨域误套（为 b.example.com 测的 IP 套到当前 a.example.com）-> 400 且配置不变。
    let cross = serde_json::json!({"confirm":true,"ip":"104.16.1.1","targetDomain":"b.example.com","port":443}).to_string();
    let (sx, bx) = http(addr, "POST", url, Some("test-token"), Some(&cross)).await;
    assert_eq!(sx, 400, "{bx}");
    assert!(bx.contains("不能直接套到当前"), "{bx}");
    assert_eq!(store.read().unwrap().edge_connect_ip, None);

    // 跨端口误套 -> 400。
    let cross_port = serde_json::json!({"confirm":true,"ip":"104.16.1.1","targetDomain":"a.example.com","port":8443}).to_string();
    let (sp, _) = http(addr, "POST", url, Some("test-token"), Some(&cross_port)).await;
    assert_eq!(sp, 400);

    // 目标域与端口一致 -> 200 且写入唯一配置存储路径（edgeConnectIp / edgeConnectIpMode=custom）。
    let ok = serde_json::json!({"confirm":true,"ip":"104.16.1.1","targetDomain":"a.example.com","port":443}).to_string();
    let (sok, bok) = http(addr, "POST", url, Some("test-token"), Some(&ok)).await;
    assert_eq!(sok, 200, "{bok}");
    let v: serde_json::Value = serde_json::from_str(&bok).unwrap();
    assert_eq!(
        v["config"]["edgeConnectIp"],
        serde_json::json!("104.16.1.1")
    );
    assert_eq!(
        v["config"]["edgeConnectIpMode"],
        serde_json::json!("custom")
    );

    // 非 443 端口 custom 边缘 URL：必须严格匹配端口。
    store.set_edge_for_test("custom", Some("wss://p.example.com:8443"), None, "autoDns");
    let p443 = serde_json::json!({"confirm":true,"ip":"104.16.1.2","targetDomain":"p.example.com","port":443}).to_string();
    let (sp443, _) = http(addr, "POST", url, Some("test-token"), Some(&p443)).await;
    assert_eq!(sp443, 400);
    let p8443 = serde_json::json!({"confirm":true,"ip":"104.16.1.2","targetDomain":"p.example.com","port":8443}).to_string();
    let (sp8443, _) = http(addr, "POST", url, Some("test-token"), Some(&p8443)).await;
    assert_eq!(sp8443, 200);

    // 官方模式拒绝固定连接 IP（不能借插件覆盖官方优选）。
    store.set_edge_for_test("official", None, None, "officialAuto");
    let official = serde_json::json!({"confirm":true,"ip":"104.16.1.2","targetDomain":"p.example.com","port":8443}).to_string();
    let (soff, _) = http(addr, "POST", url, Some("test-token"), Some(&official)).await;
    assert_eq!(soff, 400);
}
