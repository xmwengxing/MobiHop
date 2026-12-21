//! 迭代 1：真实 HTTP 路由 + 真实文件存储的集成测试。
//!
//! 不启动 TUN / 数据面，只验证控制 API 到 `FileConfigStore` 的完整链路：
//! 读取脱敏 → 字段校验 → If-Match 原子写 → 旧秘密保留 → 快照回滚。

// 整份用例覆盖智能体沙箱 HTTP 端点：`agent` feature 关闭时（最小构建）不参与编译。
#![cfg(feature = "agent")]

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{ApiState, NodeView};
use mobihop_crypto::identity::IdentityKey;
use mobihop_node::config_store::FileConfigStore;
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "config-http-test-token";
const PSK: &str = "HTTP-TEST-PSK-NEVER-LEAK";
const RELAY_TOKEN: &str = "HTTP-TEST-RELAY-TOKEN-NEVER-LEAK";

fn inbound_agent(
    cfg: &mobihop_node::Config,
    audit_dir: &std::path::Path,
) -> mobihop_agent::remote::RemoteAgentEndpoint {
    use mobihop_agent::{
        audit::AuditLog, registry::ToolRegistry, remote::RemoteAgentEndpoint,
        sandbox::ToolPermission,
    };
    let mut registry = ToolRegistry::new();
    registry.register("fs_write", "fixture write", ToolPermission::Write);
    registry.register("fs_read", "fixture read", ToolPermission::Read);
    RemoteAgentEndpoint::new(
        mobihop_node::config_store::sandbox_policy(cfg),
        registry,
        Arc::new(AuditLog::new(audit_dir.join("audit.jsonl"))),
        vec![NodeId([8; 8])],
    )
}

fn call_file(
    ep: &mobihop_agent::remote::RemoteAgentEndpoint,
    path: &std::path::Path,
    tool: &str,
    content: &str,
) -> serde_json::Value {
    let request = serde_json::json!({"Request":{"id":12,"method":"tools/call","params":{"name":tool,"arguments":{"path":path,"content":content}}}});
    let frame = mobihop_dataplane::session::InboundAgentRpc {
        peer: NodeId([8; 8]),
        self_id: NodeId([7; 8]),
        payload: serde_json::to_vec(&request).unwrap().into(),
    };
    let mut response = None;
    ep.handle(&frame, |f| {
        if let mobihop_proto::agent::AgentRpcFrame::Response(r) = f {
            response = r.result;
        }
    });
    response.expect("authorized fixture caller receives a tool result")
}

#[tokio::test]
async fn http_sandbox_controls_real_file_calls_and_survives_reopening_the_config() {
    use mhop_rpc::NodeConfigStore;
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let file = workspace.join("allowed.txt");
    let path = dir.path().join("node.toml");
    let raw = format!(
        "agent_allowed_dirs = [{}]\n{}",
        toml::Value::String(workspace.to_str().unwrap().into()),
        config_text()
    );
    std::fs::write(&path, &raw).unwrap();
    let ep = inbound_agent(&toml::from_str(&raw).unwrap(), dir.path());
    assert_eq!(call_file(&ep, &file, "fs_write", "original")["ok"], true);
    let state = ApiState::new(
        Arc::new(View {
            node_id: NodeId([7; 8]),
        }),
        TokenAuth::new(TOKEN),
    );
    let store = Arc::new(FileConfigStore::new(&path).with_sandbox(Some(ep.sandbox())));
    state.attach_config_store(store.clone());
    let (addr, server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let body = serde_json::json!({"allowedDirs":[{"path":workspace,"mode":"read-only"}],"blockedCommands":["echo"]}).to_string();
    let (status, reply) = http(addr, "PUT", "/api/v1/agent/sandbox", Some(&body), &[]).await;
    assert_eq!(status, 200, "{reply}");
    let (_, readback) = http(addr, "GET", "/api/v1/agent/sandbox", None, &[]).await;
    let readback: serde_json::Value = serde_json::from_str(&readback).unwrap();
    let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
    // 写入的目录与黑名单必须原样回显（响应体比请求体多出只读回显字段）。
    assert_eq!(readback["allowedDirs"], sent["allowedDirs"], "{readback}");
    assert_eq!(
        readback["blockedCommands"], sent["blockedCommands"],
        "{readback}"
    );
    // B-5 / B-6 / B-7：命令策略、调用方白名单与宣告如实回显（未传 = 保持当前值）。
    assert_eq!(readback["commandReadOnly"], serde_json::json!(true));
    assert_eq!(readback["commandAllowList"], serde_json::json!([]));
    assert_eq!(readback["allowedCallers"], serde_json::json!([]));
    assert!(readback["selfAlias"].is_string(), "{readback}");
    assert_eq!(readback["advertisedTools"].as_array().unwrap().len(), 4);
    assert_eq!(readback["capabilitiesExplicit"], serde_json::json!(false));
    assert_eq!(call_file(&ep, &file, "fs_write", "late")["ok"], false);
    // D-P1-01：fs_read 输出首行是状态头，第二行起才是文件内容。
    let read_output = call_file(&ep, &file, "fs_read", "")["output"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        read_output.starts_with("[fs_read] "),
        "首行必须是状态头: {read_output}"
    );
    assert_eq!(
        read_output.split_once('\n').unwrap().1,
        "original",
        "正文必须是原文件内容"
    );
    assert!(ep
        .sandbox()
        .policy()
        .check_command_argv("echo hello")
        .is_err());
    let saved = std::fs::read_to_string(&path).unwrap();
    let config: mobihop_node::Config = toml::from_str(&saved).unwrap();
    assert_eq!(config.psk, PSK);
    let fresh = inbound_agent(&config, dir.path());
    assert_eq!(
        call_file(&fresh, &file, "fs_write", "new instance")["ok"],
        false
    );
    assert!(fresh
        .sandbox()
        .policy()
        .command_filter
        .deny_list
        .contains(&"rm".to_owned()));
    // A failed replacement must not widen the live policy or overwrite damaged input.
    std::fs::write(&path, "broken [").unwrap();
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/agent/sandbox",
        Some(&body.replace("read-only", "read-write")),
        &[],
    )
    .await;
    assert_eq!(status, 503);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "broken [");
    assert_eq!(
        call_file(&ep, &file, "fs_write", "failed update")["ok"],
        false
    );
    std::fs::write(&path, saved).unwrap();
    store.rollback(&store.read().unwrap().revision).unwrap();
    assert_eq!(call_file(&ep, &file, "fs_write", "restored")["ok"], true);
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn http_route_transactions_merge_apply_restore_and_preserve_invalid_files() {
    use mobihop_crypto::identity::TunnelKey;
    use mobihop_node::dynamic_routes::FileDynRouteStore;
    use mobihop_routing::Router;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic-routes.json");
    let system = dir.path().join("node.toml");
    let original = config_text();
    std::fs::write(&system, &original).unwrap();
    // Entries saved by the old console never changed forwarding; no implicit migration.
    std::fs::write(
        &path,
        r#"[{"prefix":"192.0.2.0/24","nodeId":"aa","nextHop":null,"kind":"subnet"}]"#,
    )
    .unwrap();
    let (r, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let store = Arc::new(FileDynRouteStore::new(dir.path(), r.clone()));
    store.restore().unwrap();
    let dst = "192.0.2.10".parse().unwrap();
    assert_eq!(r.tables().resolve_ip(dst), None);
    let state = ApiState::new(
        Arc::new(View {
            node_id: r.self_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    state.attach_dynamic_routes(store);
    let (addr, server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let url = "/api/v1/routes";
    // 禁止 /0：默认出网必须走出口节点，避免手工路由抢先命中。
    let (s0, _) = http(
        addr,
        "POST",
        url,
        Some(r#"{"prefix":"0.0.0.0/0","nodeId":"0101010101010101"}"#),
        &[],
    )
    .await;
    assert_eq!(s0, 400, "/0 手工路由必须被拒绝");
    let v4 = r#"{"prefix":"192.0.2.5/24","nodeId":"0101010101010101"}"#;
    let v6 = r#"{"prefix":"2001:db8:1::/64","nodeId":"0202020202020202"}"#;
    let ((s4, b4), (s6, _)) = tokio::join!(
        http(addr, "POST", url, Some(v4), &[]),
        http(addr, "POST", url, Some(v6), &[])
    );
    assert_eq!((s4, s6), (200, 200));
    let parsed = serde_json::from_str::<serde_json::Value>(&b4).unwrap();
    assert_eq!(parsed["applied"], true);
    assert_eq!(parsed["effective"], true);
    assert_eq!(r.tables().resolve_ip(dst), Some(NodeId([1; 8])));
    let dst6 = "2001:db8:1::3".parse().unwrap();
    assert_eq!(r.tables().resolve_ip(dst6), Some(NodeId([2; 8])));
    let (fresh, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let reopened = FileDynRouteStore::new(dir.path(), fresh.clone());
    reopened.restore().unwrap();
    assert_eq!(fresh.tables().resolve_ip(dst), Some(NodeId([1; 8])));
    assert_eq!(fresh.tables().resolve_ip(dst6), Some(NodeId([2; 8])));
    let (s, body) = http(addr, "GET", url, None, &[]).await;
    assert_eq!(s, 200);
    let routes_json = serde_json::from_str::<serde_json::Value>(&body).unwrap();
    assert_eq!(routes_json["routes"].as_array().unwrap().len(), 2);
    assert!(
        routes_json["routes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["source"] == "local" && r["effective"] == true),
        "正常动态路由应标记为已生效：{routes_json}"
    );
    let del = "/api/v1/routes/192.0.2.0%2F24";
    assert_eq!(http(addr, "DELETE", del, None, &[]).await.0, 200);
    assert_eq!(http(addr, "DELETE", del, None, &[]).await.0, 404);
    assert_eq!(r.tables().resolve_ip(dst), None);
    reopened.restore().unwrap();
    assert_eq!(fresh.tables().resolve_ip(dst), None);
    std::fs::write(&path, "broken [").unwrap();
    assert_eq!(http(addr, "POST", url, Some(v4), &[]).await.0, 503);
    // GET 必须降级返回 200 + 警告，而不是因动态路由文件损坏把学习路由一起打成 503。
    let (s_broken, broken_body) = http(addr, "GET", url, None, &[]).await;
    assert_eq!(
        s_broken, 200,
        "动态路由文件损坏时 GET 应降级：{broken_body}"
    );
    let broken_json = serde_json::from_str::<serde_json::Value>(&broken_body).unwrap();
    assert!(
        broken_json["warnings"]
            .as_array()
            .is_some_and(|w| !w.is_empty()),
        "降级响应应带 warnings：{broken_json}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "broken [");
    assert_eq!(r.tables().resolve_ip(dst6), Some(NodeId([2; 8])));
    assert_eq!(r.tables().resolve_ip(dst), None);
    assert_eq!(std::fs::read_to_string(system).unwrap(), original);
    server.abort();
    let _ = server.await;
}

struct View {
    node_id: NodeId,
}

#[async_trait::async_trait]
impl NodeView for View {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn network_name(&self) -> String {
        "http-test-net".into()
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

fn config_text() -> String {
    format!(
        r#"network_name = "http-net"
psk = "{PSK}"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.0.1/24"
data_dir = "."
node_alias = "http-node"
relay_token = "{RELAY_TOKEN}"

[[seeds]]
addr = "10.0.0.2:51820"
node_id = "aabbccddeeff0011"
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
async fn real_config_store_roundtrips_through_http_without_leaking_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mobihop.toml");
    let original = config_text();
    std::fs::write(&path, &original).unwrap();

    let identity = IdentityKey::generate();
    let state = ApiState::new(
        Arc::new(View {
            node_id: identity.node_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    state.attach_config_store(Arc::new(
        FileConfigStore::new(&path).with_audit_log(dir.path()),
    ));
    let (addr, _server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // READ：返回 revision，但绝不出秘密。
    let (status, body) = http(addr, "GET", "/api/v1/node/config", None, &[]).await;
    assert_eq!(status, 200);
    assert!(!body.contains(PSK), "读取泄露 PSK：{body}");
    assert!(!body.contains(RELAY_TOKEN), "读取泄露中继令牌：{body}");
    let snapshot: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(snapshot["pskConfigured"], true);
    let revision = snapshot["revision"].as_str().unwrap().to_string();

    // VALIDATE：真实 TOML 校验返回字段级错误，不写盘。
    let invalid = r#"{"networkName":"http-net","nodeAlias":null,"listen":"bad","virtualIpv4":"10.77.0.1/24","virtualIpv6":null,"seeds":[],"confirm":true,"newPsk":null}"#;
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/config/validate",
        Some(invalid),
        &[],
    )
    .await;
    assert_eq!(status, 200);
    let validation: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(validation["valid"], false);
    assert!(validation["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["field"] == "listen"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    // WRITE：携带正确 revision 才允许原子替换。
    let update = r#"{"networkName":"http-net-renamed","nodeAlias":"http-node-2","listen":"0.0.0.0:51821","virtualIpv4":"10.77.0.2/24","virtualIpv6":null,"seeds":[{"addr":"10.0.0.2:51820","nodeId":"aabbccddeeff0011"}],"confirm":true,"newPsk":null}"#;
    let (status, body) = http(
        addr,
        "PUT",
        "/api/v1/node/config",
        Some(update),
        &[("If-Match", &format!("\"{revision}\""))],
    )
    .await;
    assert_eq!(status, 200, "保存失败：{body}");
    assert!(!body.contains(PSK));
    let saved: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(saved["networkName"], "http-net-renamed");
    assert_eq!(saved["rollbackAvailable"], true);
    let saved_revision = saved["revision"].as_str().unwrap().to_string();

    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains(PSK), "未修改 PSK 时不得丢失原值");
    assert!(written.contains(RELAY_TOKEN), "未修改中继令牌时不得丢失");
    assert!(written.contains("network_name = \"http-net-renamed\""));

    // 旧 revision 再写：409。
    let (status, _) = http(
        addr,
        "PUT",
        "/api/v1/node/config",
        Some(update),
        &[("If-Match", &format!("\"{revision}\""))],
    )
    .await;
    assert_eq!(status, 409);

    // ROLLBACK：恢复原始字节。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/config/rollback",
        None,
        &[("If-Match", &format!("\"{saved_revision}\""))],
    )
    .await;
    assert_eq!(status, 200, "回滚失败：{body}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    let restored: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(restored["networkName"], "http-net");
    assert_eq!(restored["rollbackAvailable"], false);

    // 迭代 2：目录 → 预览 → 确认应用 → 回滚，全程真实 HTTP + 真实 TOML。
    let restored_revision = restored["revision"].as_str().unwrap().to_string();
    let (status, body) = http(addr, "GET", "/api/v1/node/presets", None, &[]).await;
    assert_eq!(status, 200);
    let catalog: serde_json::Value = serde_json::from_str(&body).unwrap();
    let presets = catalog["presets"].as_array().unwrap();
    assert!(presets
        .iter()
        .any(|p| p["id"] == "safe-hardening" && p["status"] == "supported"));
    assert!(presets
        .iter()
        .any(|p| p["id"] == "home-remote" && p["status"] == "planned"));

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/presets/preview",
        Some(r#"{"presetId":"safe-hardening"}"#),
        &[],
    )
    .await;
    assert_eq!(status, 200, "预览失败：{body}");
    assert!(!body.contains(PSK), "预览泄露 PSK：{body}");
    assert!(!body.contains(RELAY_TOKEN));
    let preview: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(preview["valid"], true);
    assert_eq!(preview["requiresRestart"], true);
    assert!(preview["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["field"] == "acl_require_default_deny"));

    // 应用必须确认；未确认时不触碰文件。
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/node/presets/apply",
        Some(r#"{"presetId":"safe-hardening","confirm":false}"#),
        &[("If-Match", &format!("\"{restored_revision}\""))],
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/presets/apply",
        Some(r#"{"presetId":"safe-hardening","confirm":true}"#),
        &[("If-Match", &format!("\"{restored_revision}\""))],
    )
    .await;
    assert_eq!(status, 200, "配方应用失败：{body}");
    assert!(!body.contains(PSK), "应用结果泄露 PSK：{body}");
    assert!(!body.contains(RELAY_TOKEN));
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(applied["requiresRestart"], true);
    assert_eq!(applied["snapshot"]["rollbackAvailable"], true);
    let applied_revision = applied["snapshot"]["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let hardened = std::fs::read_to_string(&path).unwrap();
    assert!(hardened.contains("acl_require_default_deny = true"));
    assert!(hardened.contains(PSK), "配方不得丢弃未修改的 PSK");

    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/node/config/rollback",
        None,
        &[("If-Match", &format!("\"{applied_revision}\""))],
    )
    .await;
    assert_eq!(status, 200, "配方回滚失败：{body}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    let audit = std::fs::read_to_string(dir.path().join("config-audit.jsonl")).unwrap();
    assert!(audit.contains("\"action\":\"apply\""));
    assert!(audit.contains("\"action\":\"rollback\""));
    assert!(audit.contains("preset:safe-hardening"));
    assert!(!audit.contains(PSK));
}

/// 日志读取端到端：真实 `service.log` → 有界尾部 + 脱敏 → HTTP（不 mock 文件系统）。
#[tokio::test]
async fn http_logs_stream_real_service_log_bounded_and_redacted() {
    use mobihop_crypto::identity::TunnelKey;
    use mobihop_node::system_control::LocalSystemControl;
    use mobihop_routing::Router;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    std::fs::write(&path, config_text()).unwrap();
    // 节点把服务日志写在配置文件同目录的 service.log。
    let log_path = dir.path().join("service.log");
    let mut content = String::from("2026-11-28T09:00:00Z INFO boot done\n");
    for i in 0..500 {
        content.push_str(&format!(
            "2026-11-28T09:00:{:02}Z DEBUG forward psk={} Authorization: Bearer {} mobihop://join/abc123\n",
            i % 60,
            PSK,
            TOKEN
        ));
    }
    content.push_str("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n");
    std::fs::write(&log_path, content).unwrap();

    let config: mobihop_node::Config = toml::from_str(&config_text()).unwrap();
    let (router, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let (down_tx, _down_rx) = tokio::sync::mpsc::channel(1);
    let control = LocalSystemControl::new(router.clone(), config, Some(path.clone()), down_tx);
    let state = ApiState::new(
        Arc::new(View {
            node_id: router.self_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    state.attach_system_control(control);
    let (addr, server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // 有界窗口：limit 只保留最近几行，并标记 truncated。
    let (status, body) = http(addr, "GET", "/api/v1/logs?limit=4", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["lineCount"], 4);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["path"].as_str().unwrap(), log_path.display().to_string());
    assert_eq!(v["lines"].as_array().unwrap().len(), 4);
    assert!(v["sizeBytes"].as_u64().unwrap() > 0);

    // 脱敏：凭据、Bearer、邀请链接与私钥材料都不得出现在响应里。
    assert!(!body.contains(PSK), "日志回显了 PSK：{body}");
    assert!(!body.contains(TOKEN), "日志回显了 Token：{body}");
    assert!(
        !body.contains("mobihop://join/"),
        "日志回显了邀请链接：{body}"
    );
    assert!(
        !body.contains("MIIEvQIBADANBgkq"),
        "日志回显了私钥材料：{body}"
    );
    assert!(body.contains("<redacted>"), "缺少脱敏标记：{body}");

    // 大窗口时私钥块整行替换为说明，不保留任何片段。
    let (status, body) = http(addr, "GET", "/api/v1/logs?limit=1000", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<redacted private key material>"), "{body}");

    // 日志文件缺失时返回明确空态，而不是编造内容。
    std::fs::remove_file(&log_path).unwrap();
    let (status, body) = http(addr, "GET", "/api/v1/logs", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["lineCount"], 0);
    assert!(v["path"].is_null());
    assert!(
        v["note"].as_str().unwrap().contains("未发现服务日志文件"),
        "{body}"
    );

    // 本测试进程未装配 tracing 重载句柄 ⇒ 级别如实报告不可写，不伪造成功。
    let (status, body) = http(addr, "GET", "/api/v1/logs/level", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["writable"], mhop_rpc::logs::available());

    server.abort();
    let _ = server.await;
}
