//! `/api/v1/relay-deploy/jobs*` 本地 Bearer 作业代理集成测试（FakeNative 在内存模拟 Companion，绝不外连）。

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mhop_plugin::PluginStore;
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::{NativeCallError, NativeCallHandler};
use mobihop_crypto::identity::IdentityKey;
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "relay-jobs-api-test-token-123456";
const RELAY_ID: &str = "com.mobihop.relay-deploy";

struct DemoView {
    node_id: NodeId,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "relay-jobs-test".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        Vec::new()
    }
    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        (target != self.node_id).then_some(target)
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        vec![("10.77.0.1/32".parse().unwrap(), self.node_id)]
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

#[derive(Default)]
struct FakeNative {
    calls: Mutex<Vec<(String, String, Value)>>,
    script: Mutex<VecDeque<Result<Value, NativeCallError>>>,
}

impl FakeNative {
    fn push_ok(&self, v: Value) {
        self.script.lock().unwrap().push_back(Ok(v));
    }
    fn push_err(&self, code: &str, msg: &str) {
        self.script
            .lock()
            .unwrap()
            .push_back(Err(NativeCallError::new(code, msg)));
    }
}

impl NativeCallHandler for FakeNative {
    fn call_native(
        &self,
        plugin_id: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<Value, NativeCallError> {
        self.calls
            .lock()
            .unwrap()
            .push((plugin_id.to_string(), tool.to_string(), arguments));
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Ok(json!({ "ok": true })))
    }
    fn stop_plugin(&self, _plugin_id: &str) {}
    fn stop_all(&self) {}
}

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mhop-rpc-relay-jobs-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// 安装一个 native-companion 测试插件（id 固定为 relay-deploy 便于走真实代理路径）。
fn install_relay_plugin(data: &Path, with_rpc: bool, with_data_dir: bool, enable: bool) {
    let pkg = data.join("pkg-relay");
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::write(pkg.join("bin/companion.bin"), b"dummy").unwrap();
    std::fs::create_dir_all(pkg.join("ui")).unwrap();
    std::fs::write(
        pkg.join("ui/index.html"),
        b"<!doctype html><html><body>relay</body></html>",
    )
    .unwrap();
    let mut perms = String::from("[permissions]\n");
    if with_rpc {
        perms.push_str("native_rpc = true\n");
    }
    if with_data_dir {
        perms.push_str("native_data_dir = true\n");
    }
    std::fs::write(
        pkg.join("mhop-plugin.toml"),
        format!(
            "manifest_version = 1\n\
             id = \"{RELAY_ID}\"\n\
             name = \"Relay Deploy Proxy Test\"\n\
             version = \"0.2.0\"\n\
             author = \"test\"\n\
             license = \"Apache-2.0\"\n\
             plugin_type = \"application-adapter\"\n\
             runtime = \"native-companion\"\n\
             entrypoint = \"bin/companion.bin\"\n\
             supported_os = [\"windows\", \"linux\", \"macos\"]\n\
             expose_to_agent = false\n\n\
             {perms}\n\
             [ui]\n\
             index = \"ui/index.html\"\n\
             title = \"Relay\"\n"
        ),
    )
    .unwrap();
    let store = PluginStore::new(data);
    store.install(&pkg).unwrap();
    if enable {
        store.enable(RELAY_ID, true, &[], true).unwrap();
    }
}

async fn spawn_server(data: &Path, fake: Arc<FakeNative>, attach_native: bool) -> SocketAddr {
    let identity = IdentityKey::generate();
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_plugins(data);
    if attach_native {
        state.attach_native_handler(fake);
    }
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_str.len()
    );
    if let Some(t) = token {
        head.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    head.push_str("\r\n");
    head.push_str(&body_str);
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head_part, body_part) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head_part
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let v = serde_json::from_str::<Value>(body_part).unwrap_or(Value::Null);
    (status, v)
}

async fn create_ui_session_token(addr: SocketAddr) -> String {
    let (status, body) = req(
        addr,
        "POST",
        &format!("/api/v1/plugins/{RELAY_ID}/ui-session"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "create ui session failed: {body}");
    body.get("session")
        .and_then(Value::as_str)
        .expect("session token field")
        .to_string()
}

async fn call_ui_native(addr: SocketAddr, session: &str, tool: &str, args: Value) -> Value {
    let envelope = json!({
        "session": session,
        "request": {
            "jsonrpc": "2.0",
            "id": format!("req-{tool}"),
            "method": "host.call",
            "params": { "api": "native.call", "args": { "tool": tool, "arguments": args } }
        }
    });
    let (status, body) = req(
        addr,
        "POST",
        &format!("/api/v1/plugins/{RELAY_ID}/ui/rpc"),
        Some(TOKEN),
        Some(envelope),
    )
    .await;
    assert_eq!(status, 200, "ui/rpc HTTP status must be 200: {body}");
    body
}

#[tokio::test]
async fn ui_rpc_relay_non_read_requires_valid_single_use_server_ticket() {
    let data = unique_dir("ui-rpc-ticket-gate");
    install_relay_plugin(&data, true, true, true);
    let fake = Arc::new(FakeNative::default());
    let addr = spawn_server(&data, fake.clone(), true).await;
    let session = create_ui_session_token(addr).await;

    fake.push_ok(json!({"ok": true, "parsed": 1}));
    let ro = call_ui_native(
        addr,
        &session,
        "job_start",
        json!({"kind":"parse_output","payload":{"output":"x"}}),
    )
    .await;
    assert!(ro.get("result").is_some(), "只读作业应直通: {ro}");
    assert_eq!(fake.calls.lock().unwrap().len(), 1);

    let no_ticket = call_ui_native(
        addr,
        &session,
        "job_start",
        json!({"kind":"cf_deploy","payload":{"domain":"relay.example.com","confirm":true}}),
    )
    .await;
    assert_eq!(no_ticket["error"]["code"], json!(-32006), "{no_ticket}");
    assert_eq!(fake.calls.lock().unwrap().len(), 1);

    let forged = call_ui_native(
        addr,
        &session,
        "job_start",
        json!({"kind":"cf_deploy","approvalId":"forged","payload":{"domain":"relay.example.com"}}),
    )
    .await;
    assert_eq!(forged["error"]["code"], json!(-32003));
    assert_eq!(fake.calls.lock().unwrap().len(), 1);

    let (s401, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/approvals",
        None,
        Some(
            json!({"tool":"job_start","arguments":{"kind":"cf_deploy","payload":{"domain":"relay.example.com"}}}),
        ),
    )
    .await;
    assert_eq!(s401, 401);
    let (s400, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/approvals",
        Some(TOKEN),
        Some(json!({"tool":"job_start","arguments":{"kind":"parse_output","payload":{}}})),
    )
    .await;
    assert_eq!(s400, 400, "只读作业不得铸造票据");
    let (s400b, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/approvals",
        Some(TOKEN),
        Some(json!({"tool":"secret_reveal","arguments":{"handle":"h"}})),
    )
    .await;
    assert_eq!(s400b, 400, "secret_reveal 禁止铸造票据");

    let target_args = json!({"kind":"cf_deploy","payload":{"domain":"relay.example.com"}});
    let (s, mint_body) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/approvals",
        Some(TOKEN),
        Some(json!({"tool":"job_start","arguments": target_args})),
    )
    .await;
    assert_eq!(s, 200, "{mint_body}");
    let ticket1 = mint_body["approvalId"].as_str().unwrap().to_string();

    let mut tampered = json!({"kind":"cf_deploy","payload":{"domain":"evil.example.com"}});
    tampered["approvalId"] = json!(ticket1);
    let r_tamper = call_ui_native(addr, &session, "job_start", tampered).await;
    assert_eq!(r_tamper["error"]["code"], json!(-32003), "{r_tamper}");

    let mut original_with_burned = target_args.clone();
    original_with_burned["approvalId"] = json!(ticket1);
    let r_after_tamper = call_ui_native(addr, &session, "job_start", original_with_burned).await;
    assert_eq!(
        r_after_tamper["error"]["code"],
        json!(-32003),
        "篡改尝试后原票据必须已作废"
    );
    assert_eq!(
        fake.calls.lock().unwrap().len(),
        1,
        "篡改请求绝不能到达 Companion"
    );

    let exact_args =
        json!({"kind":"cf_deploy","payload":{"domain":"relay.example.com","confirm":false}});
    let (s, mint2) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/approvals",
        Some(TOKEN),
        Some(json!({"tool":"job_start","arguments": exact_args})),
    )
    .await;
    assert_eq!(s, 200);
    let ticket2 = mint2["approvalId"].as_str().unwrap().to_string();
    fake.push_ok(json!({"jobId":"job-approved-1","state":"queued"}));
    let mut good_call = exact_args.clone();
    good_call["approvalId"] = json!(ticket2);
    let ok_resp = call_ui_native(addr, &session, "job_start", good_call.clone()).await;
    assert!(
        ok_resp.get("result").is_some(),
        "合法票据必须放行: {ok_resp}"
    );
    assert_eq!(ok_resp["result"]["jobId"], json!("job-approved-1"));
    {
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        let (pid, tname, fwd_args) = &calls[1];
        assert_eq!(pid, RELAY_ID);
        assert_eq!(tname, "job_start");
        assert!(
            fwd_args.get("approvalId").is_none(),
            "approvalId 必须在宿主剥离后再给 Companion"
        );
        assert_eq!(
            fwd_args["payload"]["confirm"],
            json!(true),
            "服务端审批通过后盖章 confirm=true"
        );
    }

    good_call["payload"]["confirm"] = json!(true);
    let replay = call_ui_native(addr, &session, "job_start", good_call).await;
    assert_eq!(replay["error"]["code"], json!(-32003));

    let plan_no_ticket = call_ui_native(
        addr,
        &session,
        "job_start",
        json!({"kind":"plan_execute","payload":{"planId":"plan-1"}}),
    )
    .await;
    assert_eq!(plan_no_ticket["error"]["code"], json!(-32006));
    let direct_plan_exec =
        call_ui_native(addr, &session, "plan_execute", json!({"planId":"plan-1"})).await;
    assert_eq!(direct_plan_exec["error"]["code"], json!(-32006));

    let before = fake.calls.lock().unwrap().len();
    for (t, expect_code) in [
        ("secret_reveal", -32003),
        ("monitor_export_handle", -32003),
        ("shutdown", -32602),
    ] {
        let r = call_ui_native(addr, &session, t, json!({"handle":"h"})).await;
        assert_eq!(
            r["error"]["code"],
            json!(expect_code),
            "tool {t} blocked: {r}"
        );
    }
    assert_eq!(
        fake.calls.lock().unwrap().len(),
        before,
        "被拦截的宿主专用工具绝不能触达 Companion"
    );

    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn host_bearer_secret_endpoints_and_local_api_internal_approval() {
    let data = unique_dir("bearer-secrets");
    install_relay_plugin(&data, true, true, true);
    let fake = Arc::new(FakeNative::default());
    let addr = spawn_server(&data, fake.clone(), true).await;

    let (s401, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/secrets/reveal",
        None,
        Some(json!({"handle":"h-1"})),
    )
    .await;
    assert_eq!(s401, 401);

    fake.push_ok(json!({"ok":true,"kind":"monitor_password","secret":"once-revealed-pw"}));
    let (s200, body) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/secrets/reveal",
        Some(TOKEN),
        Some(json!({"handle":"h-1"})),
    )
    .await;
    assert_eq!(s200, 200, "{body}");
    assert_eq!(body["secret"], json!("once-revealed-pw"));
    {
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "secret_reveal");
        assert_eq!(calls[0].2["handle"], json!("h-1"));
    }

    fake.push_ok(json!({"secretHandle":"sh-1","expiresAtMs":12345,"domain":"d.example.com"}));
    let (sm, bm) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/monitor-export",
        Some(TOKEN),
        Some(json!({"domain":"d.example.com"})),
    )
    .await;
    assert_eq!(sm, 200, "{bm}");
    assert_eq!(bm["secretHandle"], json!("sh-1"));
    let (sbad, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/monitor-export",
        Some(TOKEN),
        Some(json!({"domain":"not a domain"})),
    )
    .await;
    assert_eq!(sbad, 400);
    assert_eq!(fake.calls.lock().unwrap().len(), 2);

    fake.push_ok(json!({"jobId":"job-bearer-1","state":"queued"}));
    let (sj, bj) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"cf_deploy","payload":{"domain":"local.example.com","confirm":false}})),
    )
    .await;
    assert_eq!(sj, 200, "{bj}");
    assert_eq!(bj["jobId"], json!("job-bearer-1"));
    {
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2].1, "job_start");
        assert_eq!(calls[2].2["payload"]["confirm"], json!(true));
        assert!(calls[2].2.get("approvalId").is_none());
    }

    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn unauthenticated_and_bad_token_requests_never_touch_companion() {
    let data = unique_dir("auth401");
    install_relay_plugin(&data, true, true, true);
    let fake = Arc::new(FakeNative::default());
    let addr = spawn_server(&data, fake.clone(), true).await;

    for (method, path, body) in [
        (
            "POST",
            "/api/v1/relay-deploy/jobs",
            Some(json!({"kind":"parse_output","payload":{"output":"x"}})),
        ),
        ("GET", "/api/v1/relay-deploy/jobs", None),
        ("GET", "/api/v1/relay-deploy/jobs/job-1", None),
        (
            "POST",
            "/api/v1/relay-deploy/jobs/batch-status",
            Some(json!({"jobIds":["job-1"]})),
        ),
        (
            "POST",
            "/api/v1/relay-deploy/jobs/job-1/cancel",
            Some(json!({})),
        ),
    ] {
        let (s1, _) = req(addr, method, path, None, body.clone()).await;
        assert_eq!(s1, 401, "{method} {path} 无 token 必须 401");
        let (s2, _) = req(addr, method, path, Some("wrong-token"), body).await;
        assert_eq!(s2, 401, "{method} {path} 错 token 必须 401");
    }
    assert!(
        fake.calls.lock().unwrap().is_empty(),
        "401 请求绝不能触发任何 Companion 调用"
    );
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn plugin_state_and_permission_gates_enforced_before_calling() {
    // 1) 未安装插件 -> 404 plugin_not_installed。
    let d1 = unique_dir("not-installed");
    let f1 = Arc::new(FakeNative::default());
    let a1 = spawn_server(&d1, f1.clone(), true).await;
    let (s, b) = req(
        a1,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"registry_list","payload":{}})),
    )
    .await;
    assert_eq!(s, 404, "{b}");
    assert_eq!(b["code"], json!("plugin_not_installed"));

    // 2) 已安装但未启用 -> 403 plugin_disabled。
    let d2 = unique_dir("disabled");
    install_relay_plugin(&d2, true, true, false);
    let f2 = Arc::new(FakeNative::default());
    let a2 = spawn_server(&d2, f2.clone(), true).await;
    let (s, b) = req(
        a2,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"registry_list","payload":{}})),
    )
    .await;
    assert_eq!(s, 403, "{b}");
    assert_eq!(b["code"], json!("plugin_disabled"));

    // 3) 启用但缺 native.rpc -> 403 permission_denied。
    let d3 = unique_dir("no-rpc");
    install_relay_plugin(&d3, false, true, true);
    let f3 = Arc::new(FakeNative::default());
    let a3 = spawn_server(&d3, f3.clone(), true).await;
    let (s, b) = req(
        a3,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"registry_list","payload":{}})),
    )
    .await;
    assert_eq!(s, 403, "{b}");
    assert_eq!(b["code"], json!("permission_denied"));

    // 4) 启用但缺 native.data_dir -> 403 permission_denied。
    let d4 = unique_dir("no-datadir");
    install_relay_plugin(&d4, true, false, true);
    let f4 = Arc::new(FakeNative::default());
    let a4 = spawn_server(&d4, f4.clone(), true).await;
    let (s, b) = req(
        a4,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"registry_list","payload":{}})),
    )
    .await;
    assert_eq!(s, 403, "{b}");
    assert_eq!(b["code"], json!("permission_denied"));

    assert!(f1.calls.lock().unwrap().is_empty());
    assert!(f2.calls.lock().unwrap().is_empty());
    assert!(f3.calls.lock().unwrap().is_empty());
    assert!(f4.calls.lock().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&d1);
    let _ = std::fs::remove_dir_all(&d2);
    let _ = std::fs::remove_dir_all(&d3);
    let _ = std::fs::remove_dir_all(&d4);
}

#[tokio::test]
async fn job_endpoints_route_to_job_tools_and_map_busy_to_429_code_busy() {
    let data = unique_dir("lifecycle");
    install_relay_plugin(&data, true, true, true);
    let fake = Arc::new(FakeNative::default());
    let addr = spawn_server(&data, fake.clone(), true).await;

    // job_start 成功 + idempotencyKey 透传。
    fake.push_ok(json!({"jobId":"job-101","state":"queued","deduplicated":false}));
    let (s, b) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({
            "kind": "parse_output",
            "payload": {"output": "MOBIHOP_RELAY_ADDR=203.0.113.10:52018"},
            "idempotencyKey": "user-key-1"
        })),
    )
    .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["jobId"], json!("job-101"));

    // 队列满 -> Companion 返回 "busy: ..." 错误字符串 -> API 429 + code="busy"。
    fake.push_err(
        "companion_protocol",
        "busy: 作业队列已满（4 并发 + 16 排队）",
    );
    let (s_busy, b_busy) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"parse_output","payload":{"output":"x"}})),
    )
    .await;
    assert_eq!(s_busy, 429, "{b_busy}");
    assert_eq!(b_busy["code"], json!("busy"));
    assert_eq!(b_busy["busy"], json!(true));
    assert!(b_busy["message"].as_str().unwrap().contains("队列已满"));

    // bad_request 前缀 -> 400。
    fake.push_err("companion_protocol", "bad_request: 未知作业类型：bad");
    let (s_bad, b_bad) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"parse_output","payload":{"output":"x"}})),
    )
    .await;
    assert_eq!(s_bad, 400, "{b_bad}");
    assert_eq!(b_bad["code"], json!("bad_request"));

    // job_status / not_found 映射。
    fake.push_ok(json!({"jobId":"job-101","state":"succeeded","progress":"done"}));
    let (s_st, b_st) = req(
        addr,
        "GET",
        "/api/v1/relay-deploy/jobs/job-101",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(s_st, 200);
    assert_eq!(b_st["state"], json!("succeeded"));

    fake.push_err("companion_protocol", "not_found: 作业不存在：nope-1");
    let (s_nf, b_nf) = req(
        addr,
        "GET",
        "/api/v1/relay-deploy/jobs/nope-1",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(s_nf, 404, "{b_nf}");
    assert_eq!(b_nf["code"], json!("not_found"));

    // batch_status、cancel、list。
    fake.push_ok(json!({"jobs":[{"jobId":"job-101","state":"succeeded"}],"missing":["nope-1"]}));
    let (s_b, b_b) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs/batch-status",
        Some(TOKEN),
        Some(json!({"jobIds":["job-101","nope-1"]})),
    )
    .await;
    assert_eq!(s_b, 200);
    assert_eq!(b_b["missing"][0], json!("nope-1"));

    fake.push_ok(json!({"jobId":"job-101","cancelled":true}));
    let (s_c, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs/job-101/cancel",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s_c, 200);

    fake.push_ok(json!({"jobs":[{"jobId":"job-101","state":"cancelled"}]}));
    let (s_l, b_l) = req(addr, "GET", "/api/v1/relay-deploy/jobs", Some(TOKEN), None).await;
    assert_eq!(s_l, 200);
    assert_eq!(b_l["jobs"][0]["jobId"], json!("job-101"));

    // 参数防护：禁止测试 job kind、非法 jobId、超长 batch。
    let (s_tk, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs",
        Some(TOKEN),
        Some(json!({"kind":"test_sleep","payload":{"ms":10}})),
    )
    .await;
    assert_eq!(s_tk, 400, "test_sleep 不允许从 API 提交");

    let (s_bad_ids, _) = req(
        addr,
        "POST",
        "/api/v1/relay-deploy/jobs/batch-status",
        Some(TOKEN),
        Some(json!({"jobIds":["has space"]})),
    )
    .await;
    assert_eq!(s_bad_ids, 400);

    // 核对 FakeNative 收到的工具名与参数映射精确。
    let calls = fake.calls.lock().unwrap();
    let tools: Vec<&str> = calls.iter().map(|(_, t, _)| t.as_str()).collect();
    assert_eq!(
        tools,
        vec![
            "job_start",
            "job_start",
            "job_start",
            "job_status",
            "job_status",
            "job_batch_status",
            "job_cancel",
            "job_list"
        ],
        "只允许代理调用 job_* 工具，调用序列：{tools:?}"
    );
    assert!(calls.iter().all(|(pid, _, _)| pid == RELAY_ID));
    assert_eq!(calls[0].2["idempotencyKey"], json!("user-key-1"));
    assert_eq!(calls[0].2["kind"], json!("parse_output"));
    assert_eq!(calls[3].2["jobId"], json!("job-101"));
    assert_eq!(calls[6].2["jobId"], json!("job-101"));

    let _ = std::fs::remove_dir_all(&data);
}
