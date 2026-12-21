//! 迭代 3：体检 API 的真实 HTTP + 真实 `FileConfigStore` + 真实报告落盘集成测试。
//!
//! 覆盖：运行 → 最新 → 历史 → 确认缺失被拒 → 低风险修复 → 自动复测与对比 →
//! 配置真的写盘且秘密保留 → 旧 revision 冲突 → 未知动作 404 → 报告不泄露 PSK。

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{ApiState, NodeView};
use mobihop_crypto::identity::IdentityKey;
use mobihop_node::config::Config;
use mobihop_node::doctor::LocalDoctor;
use mobihop_node::FileConfigStore;
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "doctor-http-test-token";
const PSK: &str = "DOCTOR-HTTP-PSK-NEVER-LEAK";

struct View {
    node_id: NodeId,
}

#[async_trait::async_trait]
impl NodeView for View {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn network_name(&self) -> String {
        "doctor-http-net".into()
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

fn config_text(data_dir: &str) -> String {
    // Windows 路径用正斜杠：TOML 把反斜杠当转义符。
    let data_dir = data_dir.replace('\\', "/");
    format!(
        r#"network_name = "doctor-http-net"
psk = "{PSK}"
listen = "127.0.0.1:51840"
virtual_ipv4 = "10.66.0.1/24"
data_dir = "{data_dir}"
node_alias = "doctor-node"
mtu = 1200
stun_servers = []

acl_require_default_deny = false
agent_read_only_commands = false
"#
    )
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    req.push_str(&format!("Authorization: Bearer {TOKEN}\r\n"));
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
        req.push_str("\r\n");
        req.push_str(body);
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
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn doctor_report_roundtrips_and_applies_only_low_risk_fix() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_string_lossy().into_owned();
    let path = dir.path().join("mobihop.toml");
    std::fs::write(&path, config_text(&data_dir)).unwrap();
    let config: Config = toml::from_str(&config_text(&data_dir)).unwrap();
    let identity = IdentityKey::generate();

    let state = ApiState::new(
        Arc::new(View {
            node_id: identity.node_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    let store: Arc<dyn mhop_rpc::NodeConfigStore> =
        Arc::new(FileConfigStore::new(&path).with_audit_log(dir.path()));
    state.attach_config_store(store.clone());
    state.attach_doctor(LocalDoctor::new(
        Arc::new(config),
        path.clone(),
        store,
        "mobihop-doctor-test".into(),
        identity.node_id().to_string(),
        mobihop_node::punch_runtime::new_stun_status_handle(),
    ));
    let (addr, _server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // 从未运行时 latest 为 404，不是伪造报告。
    let (status, _) = http(addr, "GET", "/api/v1/doctor/latest", None, &[]).await;
    assert_eq!(status, 404);

    // RUN：真实探测 + 报告落盘。
    let (status, body) = http(addr, "POST", "/api/v1/doctor/run", Some("{}"), &[]).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(PSK), "体检报告泄露 PSK：{body}");
    let report: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(report["score"].as_u64().is_some());
    let checks = report["checks"].as_array().unwrap();
    assert!(checks.len() >= 9, "检查项过少：{checks:?}");
    let ids: Vec<&str> = checks.iter().map(|c| c["id"].as_str().unwrap()).collect();
    for expected in [
        "permission",
        "tun",
        "address-overlap",
        "route-default",
        "dns",
        "udp-outbound",
        "nat-type",
        "mtu",
        "firewall",
        "security-posture",
        "clock",
    ] {
        assert!(ids.contains(&expected), "缺少检查项 {expected}: {ids:?}");
    }
    let mtu = checks.iter().find(|c| c["id"] == "mtu").unwrap();
    assert_eq!(mtu["severity"], "warning");
    assert!(
        mtu["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap().contains("未做路径 MTU")),
        "MTU 证据必须说明未做路径探测"
    );
    let clock = checks.iter().find(|c| c["id"] == "clock").unwrap();
    assert_eq!(clock["severity"], "info", "时钟偏差不得伪造通过");
    // 未启用 STUN：明确写未探测，不能写“通过”。
    let udp = checks.iter().find(|c| c["id"] == "udp-outbound").unwrap();
    assert_eq!(udp["severity"], "info");
    assert!(udp["summary"]
        .as_str()
        .unwrap()
        .contains("未做 UDP 出站探测"));
    let report_id = report["id"].as_str().unwrap().to_string();
    assert!(
        dir.path().join("doctor").is_dir(),
        "报告必须落盘到 data_dir/doctor"
    );

    // LATEST + HISTORY。
    let (status, body) = http(addr, "GET", "/api/v1/doctor/latest", None, &[]).await;
    assert_eq!(status, 200);
    let latest: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(latest["id"], report_id.as_str());
    let (status, body) = http(addr, "GET", "/api/v1/doctor/history?limit=5", None, &[]).await;
    assert_eq!(status, 200);
    let history: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(history["reports"].as_array().unwrap().len(), 1);

    // 修复必须显式确认。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/apply-fix",
        Some(&format!(
            r#"{{"reportId":"{report_id}","actionId":"mtu-1380","confirm":false}}"#
        )),
        &[],
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // 未知动作 → 404（不猜测）。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/doctor/apply-fix",
        Some(&format!(
            r#"{{"reportId":"{report_id}","actionId":"nope","confirm":true}}"#
        )),
        &[],
    )
    .await;
    assert_eq!(status, 404);

    // 低风险修复：应用 → 自动复测 → 对比。
    let (status, body) = http(addr, "GET", "/api/v1/node/config", None, &[]).await;
    assert_eq!(status, 200);
    let revision = serde_json::from_str::<serde_json::Value>(&body).unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/apply-fix",
        Some(&format!(
            r#"{{"reportId":"{report_id}","actionId":"mtu-1380","confirm":true,"expectedRevision":"{revision}"}}"#
        )),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(PSK));
    let fixed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(fixed["applied"], true);
    assert_eq!(fixed["requiresRestart"], true);
    assert_eq!(fixed["action"]["risk"], "low");
    let comparison = &fixed["comparison"];
    assert_eq!(comparison["beforeReportId"], report_id.as_str());
    let before_score = comparison["beforeScore"].as_i64().unwrap();
    let after_score = comparison["afterScore"].as_i64().unwrap();
    assert!(
        after_score > before_score,
        "修复后分数应提升：{before_score} -> {after_score}"
    );
    let after_report = &fixed["report"];
    assert_eq!(after_report["appliedAction"]["actionId"], "mtu-1380");
    assert_eq!(after_report["comparison"]["beforeScore"], before_score);
    let mtu_after = after_report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "mtu")
        .unwrap()
        .clone();
    assert_eq!(mtu_after["severity"], "ok");
    assert_eq!(mtu_after["actions"].as_array().unwrap().len(), 0);

    // 磁盘配置真的变成 1380，PSK 保留。
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains("mtu = 1380"), "{written}");
    assert!(written.contains(PSK), "写配方不得丢失 PSK");
    let (status, body) = http(addr, "GET", "/api/v1/doctor/history", None, &[]).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["reports"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 旧 revision 再修复 → 409。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/doctor/apply-fix",
        Some(&format!(
            r#"{{"reportId":"{report_id}","actionId":"mtu-1380","confirm":true,"expectedRevision":"{revision}"}}"#
        )),
        &[],
    )
    .await;
    assert_eq!(status, 409);

    // 已满足目标状态时不得重复“修复”（明确 400 而不是静默成功）。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/apply-fix",
        Some(&format!(
            r#"{{"reportId":"{report_id}","actionId":"mtu-1380","confirm":true}}"#
        )),
        &[],
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("无需再次修复"), "{body}");
}

#[tokio::test]
async fn doctor_optimize_batches_low_risk_fixes_and_returns_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_string_lossy().into_owned();
    let path = dir.path().join("mobihop.toml");
    // 同时触发两个低风险项：mtu=1200（mtu-1380）+ stun_servers=[]（restore-default-stun）
    std::fs::write(&path, config_text(&data_dir)).unwrap();
    let config: Config = toml::from_str(&config_text(&data_dir)).unwrap();
    let identity = IdentityKey::generate();

    let state = ApiState::new(
        Arc::new(View {
            node_id: identity.node_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    let store: Arc<dyn mhop_rpc::NodeConfigStore> =
        Arc::new(FileConfigStore::new(&path).with_audit_log(dir.path()));
    state.attach_config_store(store.clone());
    state.attach_doctor(LocalDoctor::new(
        Arc::new(config),
        path.clone(),
        store,
        "mobihop-doctor-opt".into(),
        identity.node_id().to_string(),
        mobihop_node::punch_runtime::new_stun_status_handle(),
    ));
    let (addr, _server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // 1. 先体检：应包含 access-link / ipv6-readiness / live-path 以及 manualRecommendations 字段。
    let (status, body) = http(addr, "POST", "/api/v1/doctor/run", Some("{}"), &[]).await;
    assert_eq!(status, 200, "{body}");
    let report: serde_json::Value = serde_json::from_str(&body).unwrap();
    let report_id = report["id"].as_str().unwrap().to_string();
    assert!(report["manualRecommendations"].is_array());
    let ids: Vec<&str> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    for expected in [
        "access-link",
        "ipv6-readiness",
        "live-path",
        "mtu",
        "udp-outbound",
    ] {
        assert!(ids.contains(&expected), "缺少检查项 {expected}: {ids:?}");
    }

    // 2. confirm=false 必须拒绝（400）。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/optimize",
        Some(&format!(r#"{{"reportId":"{report_id}","confirm":false}}"#)),
        &[],
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // 3. 过期 revision 必须返回 409。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/doctor/optimize",
        Some(&format!(
            r#"{{"reportId":"{report_id}","confirm":true,"expectedRevision":"stale-rev"}}"#
        )),
        &[],
    )
    .await;
    assert_eq!(status, 409);

    // 4. confirm=true：批量执行全部低风险优化并自动复测。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/optimize",
        Some(&format!(r#"{{"reportId":"{report_id}","confirm":true}}"#)),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(PSK), "优化响应不得泄露 PSK");
    let res: serde_json::Value = serde_json::from_str(&body).unwrap();
    let applied_ids: Vec<&str> = res["applied"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert!(
        applied_ids.contains(&"mtu-1380"),
        "应批量应用 mtu-1380: {applied_ids:?}"
    );
    assert!(
        applied_ids.contains(&"restore-default-stun"),
        "应批量应用 restore-default-stun: {applied_ids:?}"
    );
    assert_eq!(res["requiresRestart"], true);
    assert!(
        res["comparison"]["afterScore"].as_i64().unwrap()
            > res["comparison"]["beforeScore"].as_i64().unwrap(),
        "优化后分数应提升"
    );
    // 磁盘配置已同时更新 mtu = 1380 且移除了 stun_servers = []，PSK 完好保留。
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains("mtu = 1380"), "{written}");
    assert!(!written.contains("stun_servers = []"), "{written}");
    assert!(written.contains(PSK), "批量优化不得丢失 PSK");
}

#[tokio::test]
async fn doctor_optimization_profiles_crud_apply_and_security_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_string_lossy().into_owned();
    let path = dir.path().join("mobihop.toml");
    std::fs::write(&path, config_text(&data_dir)).unwrap();
    let config: Config = toml::from_str(&config_text(&data_dir)).unwrap();
    let identity = IdentityKey::generate();

    let state = ApiState::new(
        Arc::new(View {
            node_id: identity.node_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    let store: Arc<dyn mhop_rpc::NodeConfigStore> =
        Arc::new(FileConfigStore::new(&path).with_audit_log(dir.path()));
    state.attach_config_store(store.clone());
    state.attach_doctor(LocalDoctor::new(
        Arc::new(config),
        path.clone(),
        store,
        "mobihop-opt-profiles".into(),
        identity.node_id().to_string(),
        mobihop_node::punch_runtime::new_stun_status_handle(),
    ));
    let (addr, _server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // 先跑一次体检以便后续应用方案产出 comparison。
    let (status, _) = http(addr, "POST", "/api/v1/doctor/run", Some("{}"), &[]).await;
    assert_eq!(status, 200);

    // 1. GET /api/v1/doctor/profiles：返回 4 套内置预设 + currentPatch，不含 PSK。
    let (status, body) = http(addr, "GET", "/api/v1/doctor/profiles", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(PSK));
    let catalog: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(catalog["profiles"].as_array().unwrap().len(), 4);
    assert_eq!(catalog["currentPatch"]["mtu"], 1200);

    // 2. 应用内置「弱网 / 热点抗抖动」方案：confirm=false 被拒，confirm=true 生效并自动复测。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/doctor/profiles/builtin-weak-network/apply",
        Some(r#"{"confirm":false}"#),
        &[],
    )
    .await;
    assert_eq!(status, 400);

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/profiles/builtin-weak-network/apply",
        Some(r#"{"confirm":true}"#),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(PSK));
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(applied["profile"]["id"], "builtin-weak-network");
    assert_eq!(applied["profile"]["active"], true);
    assert!(applied["comparison"].is_object());
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains("mtu = 1320"), "{written}");
    assert!(written.contains("path_hysteresis_ms = 15.0"), "{written}");
    assert!(written.contains(PSK));

    // 3. 将当前生效的调优参数保存为自定义方案（无需手填 patch，服务端直接抓取白名单字段）。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/profiles",
        Some(r#"{"name":"出差热点方案","scenario":"高铁/热点","confirm":true}"#),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(PSK));
    let saved: serde_json::Value = serde_json::from_str(&body).unwrap();
    let custom_id = saved["id"].as_str().unwrap().to_string();
    assert_eq!(saved["kind"], "custom");
    assert_eq!(saved["active"], true);
    assert_eq!(saved["patch"]["mtu"], 1320);

    // 4. 禁止删除内置方案（400），允许删除自定义方案（200）。
    let (status, _) = http(
        addr,
        "DELETE",
        "/api/v1/doctor/profiles/builtin-weak-network",
        None,
        &[],
    )
    .await;
    assert_eq!(status, 400);

    let (status, body) = http(
        addr,
        "DELETE",
        &format!("/api/v1/doctor/profiles/{custom_id}"),
        None,
        &[],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let after_del: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(after_del["profiles"].as_array().unwrap().len(), 4);

    // 5. 内置中风险「生产节点安全加固」方案也可通过同一端点预览/应用并复测。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/profiles/builtin-safe-hardening/apply",
        Some(r#"{"confirm":true}"#),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let hardened = std::fs::read_to_string(&path).unwrap();
    assert!(
        hardened.contains("acl_require_default_deny = true"),
        "{hardened}"
    );
    assert!(hardened.contains(PSK));
}

/// 真实宿主非回环探测冒烟（需本机网络环境，默认 ignore，手动 `-- --ignored --nocapture` 执行）。
#[tokio::test]
#[ignore = "real host network probe smoke test"]
async fn doctor_live_host_probe_smoke() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_string_lossy().replace('\\', "/");
    let path = dir.path().join("mobihop.toml");
    let cfg_text = format!(
        r#"network_name = "doctor-live-smoke"
psk = "{PSK}"
listen = "0.0.0.0:51842"
virtual_ipv4 = "10.66.99.1/24"
data_dir = "{data_dir}"
mtu = 1200
stun_servers = []
"#
    );
    std::fs::write(&path, &cfg_text).unwrap();
    let config: Config = toml::from_str(&cfg_text).unwrap();
    let identity = IdentityKey::generate();

    let state = ApiState::new(
        Arc::new(View {
            node_id: identity.node_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    let store: Arc<dyn mhop_rpc::NodeConfigStore> =
        Arc::new(FileConfigStore::new(&path).with_audit_log(dir.path()));
    state.attach_config_store(store.clone());
    state.attach_doctor(LocalDoctor::new(
        Arc::new(config),
        path.clone(),
        store,
        "mobihop-live-smoke".into(),
        identity.node_id().to_string(),
        mobihop_node::punch_runtime::new_stun_status_handle(),
    ));
    let (addr, _server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let (status, body) = http(addr, "POST", "/api/v1/doctor/run", Some("{}"), &[]).await;
    assert_eq!(status, 200, "{body}");
    let report: serde_json::Value = serde_json::from_str(&body).unwrap();
    println!(
        "=== LIVE DOCTOR REPORT (score={}, duration={}ms) ===",
        report["score"], report["durationMs"]
    );
    for c in report["checks"].as_array().unwrap() {
        if matches!(
            c["id"].as_str().unwrap_or(""),
            "access-link" | "ipv6-readiness" | "nat-topology" | "mtu" | "firewall" | "live-path"
        ) {
            println!(
                "[{}][{}] {} => evidence={:?}",
                c["id"].as_str().unwrap(),
                c["severity"].as_str().unwrap(),
                c["summary"].as_str().unwrap(),
                c["evidence"]
            );
        }
    }
    println!(
        "=== MANUAL RECOMMENDATIONS ({}) ===",
        report["manualRecommendations"].as_array().unwrap().len()
    );
    for r in report["manualRecommendations"].as_array().unwrap() {
        println!(
            "- [{}][{}] {}: evidence={:?}",
            r["category"].as_str().unwrap(),
            r["priority"].as_str().unwrap(),
            r["title"].as_str().unwrap(),
            r["evidence"]
        );
    }

    let report_id = report["id"].as_str().unwrap();
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/doctor/optimize",
        Some(&format!(r#"{{"reportId":"{report_id}","confirm":true}}"#)),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let opt: serde_json::Value = serde_json::from_str(&body).unwrap();
    println!(
        "=== LIVE OPTIMIZE RESULT: {} (score {} -> {}) ===",
        opt["message"].as_str().unwrap(),
        opt["comparison"]["beforeScore"],
        opt["comparison"]["afterScore"]
    );
}
