use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use mhop_plugin::{PluginStore, Runtime};
use mhop_plugin_runtime::{
    register_external_tools, register_native_tools, DeclarativeRuntime, ExternalService,
    LoadedPlugin, NativeCompanion, PluginRuntimeSet,
};
use mobihop_agent::audit::AuditLog;
use mobihop_agent::mcp::{AgentTransport, BoxFuture, McpBridge, RpcRequest, RpcResponse};
use mobihop_agent::SandboxPolicy;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn plugin_source(dir: &Path, name: &str, manifest: &str) -> PathBuf {
    let root = dir.join(name);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("mhop-plugin.toml"), manifest).unwrap();
    root
}

fn install_enabled(source: &Path, dir: &Path, id: &str) -> (PluginStore, PathBuf) {
    let store = PluginStore::new(dir);
    store.install(source).unwrap();
    store.enable(id, true, &[], true).unwrap();
    let root = store.installed_root(id).unwrap();
    (store, root)
}

fn base_manifest(id: &str, runtime: &str, entrypoint: Option<&str>, perms: &str) -> String {
    let entry = entrypoint
        .map(|value| format!("entrypoint = \"{value}\"\n"))
        .unwrap_or_default();
    format!(
        "manifest_version = 1\nid = \"{id}\"\nname = \"Runtime Test\"\nversion = \"1.0.0\"\nplugin_type = \"network-connector\"\nruntime = \"{runtime}\"\n{entry}\n[permissions]\n{perms}\n"
    )
}

struct NoTransport;

impl AgentTransport for NoTransport {
    fn call_remote<'a>(
        &'a self,
        _target_node_id: &'a str,
        _caller_node_id: &'a str,
        _tool_name: &'a str,
        _args: &'a Value,
    ) -> BoxFuture<'a, Result<RpcResponse, String>> {
        Box::pin(async { Err("no transport in runtime test".into()) })
    }
}

fn bridge(dir: &Path) -> McpBridge {
    McpBridge::new(
        "0011223344556677",
        "runtime-test",
        SandboxPolicy::default(),
        Arc::new(AuditLog::new(dir.join("audit.jsonl"))),
        Arc::new(NoTransport),
    )
}

#[tokio::test]
async fn declarative_tcp_service_forwards_and_respects_permissions() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative";
    let manifest = format!(
        "{}\n[declarative]\nservices = [{{ name = \"echo\", protocol = \"tcp\", listen_port = {listen_port}, target_host = \"127.0.0.1\", target_port = {target_port} }}]\n",
        base_manifest(
            id,
            "declarative",
            None,
            "network_service_register = true\nnetwork_connect = true\n"
        )
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();

    let runtime = DeclarativeRuntime::start(&loaded).await.unwrap();
    assert_eq!(runtime.service_count(), 1);
    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello");
    drop(stream);
    drop(runtime);
}

#[tokio::test]
async fn declarative_requires_both_permissions() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative-denied";
    let manifest = format!(
        "{}\n[declarative]\nservices = [{{ name = \"echo\", protocol = \"tcp\", listen_port = 18081, target_host = \"127.0.0.1\", target_port = 8080 }}]\n",
        base_manifest(id, "declarative", None, "network_service_register = true\n")
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (store, _root) = install_enabled(&source, dir.path(), id);
    // Manifest 只请求了 service.register，所以 enable 授权后仍缺 connect；
    // 运行时必须再次检查，而不能只看状态是 Enabled。
    assert!(store.get(id).unwrap().is_some());
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let err = match DeclarativeRuntime::start(&loaded).await {
        Ok(_) => panic!("missing network.connect must be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        err,
        mhop_plugin_runtime::RuntimeError::PermissionDenied(_, _)
    ));
}

#[tokio::test]
async fn declarative_udp_service_forwards_datagrams() {
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            let Ok((n, peer)) = target.recv_from(&mut buf).await else {
                return;
            };
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });

    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative-udp";
    let manifest = format!(
        "{}\n[declarative]\nservices = [{{ name = \"echo\", protocol = \"udp\", listen_port = {listen_port}, target_host = \"127.0.0.1\", target_port = {target_port} }}]\n",
        base_manifest(
            id,
            "declarative",
            None,
            "network_service_register = true\nnetwork_connect = true\n"
        )
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let runtime = DeclarativeRuntime::start(&loaded).await.unwrap();

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(b"udp-hello", ("127.0.0.1", listen_port))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-hello");
    drop(runtime);
}

/// UDP 停用同样必须生效：复核节拍从“每个数据报一次”收敛到 200ms 巡检后，
/// 仍要在可接受时间内停止转发并释放监听端口。
#[tokio::test]
async fn declarative_udp_disable_stops_the_running_instance() {
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            let Ok((n, peer)) = target.recv_from(&mut buf).await else {
                return;
            };
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative-udp-disable";
    let manifest = format!(
        "{}\n[declarative]\nservices = [{{ name = \"echo\", protocol = \"udp\", listen_port = {listen_port}, target_host = \"127.0.0.1\", target_port = {target_port} }}]\n",
        base_manifest(
            id,
            "declarative",
            None,
            "network_service_register = true\nnetwork_connect = true\n"
        )
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let _runtime = DeclarativeRuntime::start(&loaded).await.unwrap();

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(b"udp-hello", ("127.0.0.1", listen_port))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-hello");

    store.disable(id).unwrap();
    tokio::time::timeout(Duration::from_secs(5), wait_udp_port_released(listen_port))
        .await
        .expect("停用后 UDP 监听端口必须在数秒内释放");
}

#[derive(Clone)]
struct McpState {
    calls: Arc<Mutex<Vec<String>>>,
    session_headers: Arc<Mutex<Vec<Option<String>>>>,
    protocol_headers: Arc<Mutex<Vec<Option<String>>>>,
}

async fn mcp_handler(
    State(state): State<McpState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    state.calls.lock().unwrap().push(method.to_string());
    state.session_headers.lock().unwrap().push(
        headers
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
    );
    state.protocol_headers.lock().unwrap().push(
        headers
            .get("mcp-protocol-version")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
    );
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "fake-mcp", "version": "1.0.0" }
        }),
        "tools/list" => {
            if body.pointer("/params/cursor").and_then(Value::as_str) == Some("page-2") {
                json!({
                    "tools": [{
                        "name": "remote_second",
                        "description": "second page",
                        "inputSchema": { "type": "object", "properties": {} }
                    }]
                })
            } else {
                json!({
                    "tools": [{
                        "name": "remote_echo",
                        "description": "echo from fake MCP",
                        "inputSchema": {
                            "type": "object",
                            "properties": { "text": { "type": "string" } },
                            "required": ["text"]
                        }
                    }, {
                        "name": "bad/name",
                        "description": "must be filtered"
                    }],
                    "nextCursor": "page-2"
                })
            }
        }
        "tools/call" => json!({
            "content": [{ "type": "text", "text": "remote-ok" }],
            "isError": false,
            "echo": body.pointer("/params/arguments/text").cloned().unwrap_or(Value::Null)
        }),
        "message/send" => json!({
            "parts": [{ "kind": "text", "text": "a2a-ok" }]
        }),
        _ => json!({}),
    };
    let payload = json!({ "jsonrpc": "2.0", "id": id, "result": result });
    let mut response = if method == "tools/list" {
        // 故意用多行 SSE 返回 tools/list，覆盖 Streamable HTTP 的 event-stream 分支。
        let mut body = String::from("event: message\n");
        for line in serde_json::to_string_pretty(&payload).unwrap().lines() {
            body.push_str("data: ");
            body.push_str(line);
            body.push('\n');
        }
        body.push('\n');
        (
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            body,
        )
            .into_response()
    } else {
        Json(payload).into_response()
    };
    if method == "initialize" {
        response
            .headers_mut()
            .insert("mcp-session-id", HeaderValue::from_static("test-session"));
    }
    response
}

async fn a2a_card() -> Json<Value> {
    Json(json!({
        "name": "fake-a2a",
        "skills": [{
            "id": "summarize",
            "name": "Summarize",
            "description": "Summarize text"
        }]
    }))
}

async fn spawn_http(state: McpState) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/", post(mcp_handler))
        .route("/mcp", post(mcp_handler))
        .route("/a2a", post(mcp_handler))
        .route("/.well-known/agent-card.json", get(a2a_card))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), task)
}

#[tokio::test]
async fn external_mcp_lists_and_calls_tool_through_bridge() {
    let state = McpState {
        calls: Arc::new(Mutex::new(Vec::new())),
        session_headers: Arc::new(Mutex::new(Vec::new())),
        protocol_headers: Arc::new(Mutex::new(Vec::new())),
    };
    let (base, server) = spawn_http(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let id = "com.example.external-mcp";
    let manifest = base_manifest(
        id,
        "external-service",
        Some(&format!("{base}/mcp")),
        "agent_read = true\nagent_task = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let service = Arc::new(ExternalService::new(&loaded).unwrap());

    let tools = service.list_tools().await.unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, "remote_echo");
    assert_eq!(tools[1].name, "remote_second");
    // 第二次刷新不应重复 initialize。
    assert_eq!(service.list_tools().await.unwrap().len(), 2);
    let call = service
        .call_tool("remote_echo", &json!({ "text": "hello" }))
        .await
        .unwrap();
    assert!(!call.is_error);
    assert_eq!(
        call.value.get("echo").and_then(Value::as_str),
        Some("hello")
    );

    let bridge = bridge(dir.path());
    register_external_tools(&bridge, service).await.unwrap();
    let list = bridge
        .handle_request(&RpcRequest {
            jsonrpc: "2.0".into(),
            id: mobihop_agent::RpcId::Num(1),
            method: "tools/list".into(),
            params: json!({}),
        })
        .await;
    let names: Vec<String> = list
        .result
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_string))
        .collect();
    assert!(names.iter().any(|name| name == "remote_echo"));
    assert!(!names.iter().any(|name| name == "bad/name"));

    let response = bridge
        .handle_request(&RpcRequest {
            jsonrpc: "2.0".into(),
            id: mobihop_agent::RpcId::Num(2),
            method: "tools/call".into(),
            params: json!({ "name": "remote_echo", "arguments": { "text": "bridge" } }),
        })
        .await;
    assert_eq!(
        response
            .result
            .as_ref()
            .and_then(|value| value.get("ok"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(state
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|method| method == "tools/call"));
    assert!(state
        .session_headers
        .lock()
        .unwrap()
        .iter()
        .any(|session| session.as_deref() == Some("test-session")));
    let calls = state.calls.lock().unwrap().clone();
    assert!(calls
        .iter()
        .any(|method| method == "notifications/initialized"));
    assert_eq!(
        calls
            .iter()
            .filter(|method| *method == "initialize")
            .count(),
        1,
        "已初始化后重复 list_tools 不应再次握手"
    );
    assert_eq!(
        calls
            .iter()
            .filter(|method| *method == "tools/list")
            .count(),
        6,
        "两次刷新 + 一次桥接注册 × 两页"
    );
    // initialize 之后（含通知与 tools/*）必须把协商版本回传为 MCP-Protocol-Version。
    let protocol_headers = state.protocol_headers.lock().unwrap().clone();
    assert_eq!(protocol_headers.first().and_then(Option::as_deref), None);
    assert!(protocol_headers
        .iter()
        .skip(1)
        .all(|version| version.as_deref() == Some("2025-06-18")));
    server.abort();
}

#[tokio::test]
async fn external_a2a_discovers_skill_and_calls_message_send() {
    let state = McpState {
        calls: Arc::new(Mutex::new(Vec::new())),
        session_headers: Arc::new(Mutex::new(Vec::new())),
        protocol_headers: Arc::new(Mutex::new(Vec::new())),
    };
    let (base, server) = spawn_http(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let id = "com.example.external-a2a";
    let manifest = format!(
        "{}\n[external]\nprotocol = \"a2a\"\n",
        base_manifest(
            id,
            "external-service",
            Some(&base),
            "agent_read = true\nagent_task = true\n"
        )
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let service = ExternalService::new(&loaded).unwrap();

    let tools = service.list_tools().await.unwrap();
    assert_eq!(tools[0].name, "summarize");
    let call = service
        .call_tool("summarize", &json!({ "message": "hello a2a" }))
        .await
        .unwrap();
    assert_eq!(call.value, json!("a2a-ok"));
    assert!(state
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|method| method == "message/send"));
    server.abort();
}

#[tokio::test]
async fn native_companion_starts_process_lists_and_calls_tool() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();

    let mut companion = NativeCompanion::start(&loaded).unwrap();
    let tools = companion.list_tools().unwrap();
    assert_eq!(tools[0].name, "companion_echo");
    let result = companion
        .call_tool("companion_echo", &json!({ "value": "native" }))
        .unwrap();
    assert_eq!(result.get("echo").and_then(Value::as_str), Some("native"));
    assert!(result.get("pid").and_then(Value::as_u64).is_some());
    companion.set_timeout(Duration::from_millis(20));
    assert!(matches!(
        companion.call_tool("companion_slow", &json!({})),
        Err(mhop_plugin_runtime::RuntimeError::Timeout)
    ));
    // 超时后子进程必须被终止回收，不能留在后台驻留。
    assert!(!companion.is_running(), "超时后 Companion 进程必须已经退出");
    companion.stop();

    let companion = Arc::new(Mutex::new(NativeCompanion::start(&loaded).unwrap()));
    let bridge = bridge(dir.path());
    let tools = register_native_tools(&bridge, companion.clone()).unwrap();
    assert_eq!(tools[0].name, "companion_echo");
    let response = bridge
        .handle_request(&RpcRequest {
            jsonrpc: "2.0".into(),
            id: mobihop_agent::RpcId::Num(3),
            method: "tools/call".into(),
            params: json!({ "name": "companion_echo", "arguments": { "value": "bridge-native" } }),
        })
        .await;
    let output = response
        .result
        .as_ref()
        .and_then(|value| value.get("output"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(output.contains("bridge-native"), "{output}");
    companion.lock().unwrap().stop();
}

/// Companion 输出非法 JSON 时属于协议损坏：宿主必须把进程终止并回收，
/// 不能只把它标成不可用、让子进程以孤儿身份留在后台直到插件被卸载。
#[tokio::test]
async fn native_companion_protocol_error_terminates_process() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native-garbage";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();

    let mut companion = NativeCompanion::start(&loaded).unwrap();
    assert!(companion
        .list_tools()
        .unwrap()
        .iter()
        .any(|tool| tool.name == "companion_garbage"));
    assert!(
        matches!(
            companion.call_tool("companion_garbage", &json!({})),
            Err(mhop_plugin_runtime::RuntimeError::Protocol(_))
        ),
        "非法 JSON 必须报协议错误"
    );
    assert!(
        !companion.is_running(),
        "协议错误后 Companion 进程必须已经被终止回收"
    );
    assert!(
        matches!(
            companion.call_tool("companion_echo", &json!({ "value": "x" })),
            Err(mhop_plugin_runtime::RuntimeError::ProcessExited)
        ),
        "已终止的 Companion 后续调用必须报 ProcessExited"
    );
    companion.stop();
}

/// Phase 3：只有显式声明并获批 `native.data_dir` 的插件才会收到 `MHOP_DATA_DIR`；
/// 未声明 / 未获批的插件仍保持 env_clear（环境变量不可被任意读取）。
#[tokio::test]
async fn native_data_dir_env_is_only_injected_when_permission_granted() {
    let dir = TempDir::new().unwrap();
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);

    // 声明 + 获批：注入宿主数据目录。
    let granted_id = "com.example.native-datadir";
    let granted_manifest = base_manifest(
        granted_id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\nnative_data_dir = true\n",
    );
    let source = plugin_source(dir.path(), "source-granted", &granted_manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let store = PluginStore::new(dir.path());
    store.install(&source).unwrap();
    store
        .enable(
            granted_id,
            false,
            &["native.rpc".into(), "native.data_dir".into()],
            true,
        )
        .unwrap();
    let loaded = LoadedPlugin::load(dir.path(), granted_id).unwrap();
    let mut companion = NativeCompanion::start(&loaded).unwrap();
    let result = companion
        .call_tool("companion_data_dir", &json!({}))
        .unwrap();
    let injected = result
        .get("dataDir")
        .and_then(Value::as_str)
        .expect("获批 native.data_dir 时必须注入 MHOP_DATA_DIR");
    assert_eq!(
        std::fs::canonicalize(injected).unwrap(),
        std::fs::canonicalize(dir.path()).unwrap()
    );
    companion.stop();

    // 未声明：不注入。
    let plain_id = "com.example.native-no-datadir";
    let plain_manifest = base_manifest(
        plain_id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let plain_source = plugin_source(dir.path(), "source-plain", &plain_manifest);
    std::fs::copy(
        env!("CARGO_BIN_EXE_companion-echo"),
        plain_source.join(&exe_name),
    )
    .unwrap();
    store.install(&plain_source).unwrap();
    store.enable(plain_id, true, &[], true).unwrap();
    let loaded = LoadedPlugin::load(dir.path(), plain_id).unwrap();
    let mut companion = NativeCompanion::start(&loaded).unwrap();
    let result = companion
        .call_tool("companion_data_dir", &json!({}))
        .unwrap();
    assert!(
        result.get("dataDir").map(Value::is_null).unwrap_or(true),
        "未声明 native.data_dir 时不得注入 MHOP_DATA_DIR：{result}"
    );
    companion.stop();
}

#[tokio::test]
async fn disabled_or_wrong_runtime_is_rejected() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.disabled";
    let manifest = base_manifest(id, "wasm-component", Some("plugin.wasm"), "");
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::write(source.join("plugin.wasm"), b"\0asm").unwrap();
    let store = PluginStore::new(dir.path());
    store.install(&source).unwrap();
    assert!(matches!(
        LoadedPlugin::load(dir.path(), id),
        Err(mhop_plugin_runtime::RuntimeError::NotEnabled(_))
    ));

    let id = "com.example.wrong-runtime";
    let manifest = base_manifest(id, "wasm-component", Some("plugin.wasm"), "");
    let source = plugin_source(dir.path(), "wrong", &manifest);
    std::fs::write(source.join("plugin.wasm"), b"\0asm").unwrap();
    store.install(&source).unwrap();
    store.enable(id, true, &[], true).unwrap();
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    assert!(matches!(
        loaded.require_runtime(Runtime::Declarative),
        Err(mhop_plugin_runtime::RuntimeError::WrongRuntime { .. })
    ));
}

#[tokio::test]
async fn native_missing_permission_is_rejected() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native-denied";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(id, "native-companion", Some(&exe_name), "");
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    assert!(matches!(
        NativeCompanion::start(&loaded),
        Err(mhop_plugin_runtime::RuntimeError::PermissionDenied(_, _))
    ));
}

/// RD18-fix：宿主解析的 Companion 入口路径必须与**实际安装布局**一致：
/// `<data_dir>/plugins/packages/<id>/<version>/<manifest.entrypoint>`。
///
/// 现场事故的排查起点就是这条路径（装好了、版本对，但进程没起来），
/// 因此把路径契约锁成单测：入口必须落在版本目录内，且指向真实存在的文件。
#[tokio::test]
async fn native_entrypoint_resolves_inside_the_installed_version_directory() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native-path";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let (store, installed_root) = install_enabled(&source, dir.path(), id);

    // 安装布局：<data_dir>/plugins/packages/<id>/<version>/
    let expected_root = dir
        .path()
        .join("plugins")
        .join("packages")
        .join(id)
        .join("1.0.0");
    assert_eq!(
        installed_root, expected_root,
        "安装根目录必须是 packages/<id>/<version>"
    );

    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let entrypoint = loaded.entrypoint().unwrap();
    assert_eq!(entrypoint, expected_root.join(&exe_name));
    assert!(entrypoint.is_file(), "入口必须真实存在");
    // 入口不得逃出包目录。
    assert!(
        entrypoint.starts_with(&expected_root),
        "入口必须落在包目录内：{}",
        entrypoint.display()
    );

    // 入口文件缺失/被替换 ⇒ 包哈希变化 ⇒ 加载门禁必须拒绝（不得继续 spawn）。
    std::fs::remove_file(&entrypoint).unwrap();
    let loaded = LoadedPlugin::load(dir.path(), id);
    assert!(
        loaded.is_err(),
        "入口文件被改动后必须拒绝加载，不能继续 spawn"
    );
    drop(store);
}

/// RD18-fix：入口二进制**不是可执行文件**时，spawn 必须失败并把错误报出去，
/// 绝不允许「没起来」被当成「已启动」。
#[tokio::test]
async fn native_companion_start_fails_when_entrypoint_is_not_executable() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native-not-executable";
    let exe_name = format!("companion-not-executable{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    // 纯文本文件：入口校验通过（是普通文件），但 spawn 必然失败。
    std::fs::write(source.join(&exe_name), b"this is not an executable").unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();

    let error = match NativeCompanion::start(&loaded) {
        Ok(_) => panic!("spawn 失败必须返回错误，绝不能返回成功"),
        Err(error) => error,
    };
    let text = error.to_string();
    assert!(
        text.contains("cannot start native companion"),
        "错误必须说明是 companion 起不来：{text}"
    );
}

/// RD18-fix：Companion 进程**启动后立刻退出**时，必须失败即失败，
/// 而且错误里要带上退出码与 stderr（宿主以前把 stderr 直接丢掉了）。
#[tokio::test]
async fn native_companion_start_fails_when_process_exits_immediately() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native-broken";
    let exe_name = format!("companion-broken{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(
        env!("CARGO_BIN_EXE_companion-broken"),
        source.join(&exe_name),
    )
    .unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();

    let error = match NativeCompanion::start(&loaded) {
        Ok(_) => panic!("进程起不来必须返回错误，绝不能返回成功"),
        Err(error) => error,
    };
    let text = error.to_string();
    assert!(
        text.contains("failed to start"),
        "错误必须说明握手失败：{text}"
    );
    assert!(
        text.contains("simulated startup failure"),
        "子进程 stderr 必须被带出来（不能被吞掉）：{text}"
    );
    assert!(
        text.contains("exit code: 3"),
        "子进程退出码必须被带出来：{text}"
    );
}

/// RD18-fix：管理器层同样不许吞——启动失败必须报错，并把槽位标成 failed。
#[tokio::test]
async fn companion_manager_reports_start_failure_instead_of_success() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native-manager-broken";
    let exe_name = format!("companion-broken{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(
        env!("CARGO_BIN_EXE_companion-broken"),
        source.join(&exe_name),
    )
    .unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);

    let manager = mhop_plugin_runtime::NativeCompanionManager::new(dir.path());
    let error = match manager.call(id, "companion_echo", json!({})) {
        Ok(_) => panic!("companion 起不来时必须报错，绝不能返回成功"),
        Err(error) => error,
    };
    let text = error.to_string();
    assert!(text.contains("failed to start"), "错误必须如实上报：{text}");
    assert_eq!(
        manager.status(id),
        mhop_plugin_runtime::CompanionStatus::Failed,
        "启动失败的插件必须标记为 failed，不能显示成 stopped/正常"
    );
    manager.stop_all();
}

#[tokio::test]
async fn load_rejects_tampered_package() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.tampered";
    let manifest = format!(
        "{}\n[declarative]\nservices = [{{ name = \"echo\", protocol = \"tcp\", listen_port = 18083, target_host = \"127.0.0.1\", target_port = 8080 }}]\n",
        base_manifest(
            id,
            "declarative",
            None,
            "network_service_register = true\nnetwork_connect = true\n"
        )
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (_store, root) = install_enabled(&source, dir.path(), id);
    std::fs::write(root.join("mhop-plugin.toml"), b"tampered").unwrap();
    assert!(matches!(
        LoadedPlugin::load(dir.path(), id),
        Err(mhop_plugin_runtime::RuntimeError::Integrity(_))
            | Err(mhop_plugin_runtime::RuntimeError::Plugin(_))
    ));
}

#[tokio::test]
async fn runtime_set_registers_enabled_native_plugin() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.runtime-set";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);

    let bridge = bridge(dir.path());
    let runtimes = mhop_plugin_runtime::PluginRuntimeSet::load(dir.path(), &bridge)
        .await
        .unwrap();
    let list = bridge
        .handle_request(&RpcRequest {
            jsonrpc: "2.0".into(),
            id: mobihop_agent::RpcId::Num(4),
            method: "tools/list".into(),
            params: json!({}),
        })
        .await;
    let names = serde_json::to_string(&list.result.unwrap()).unwrap();
    assert!(names.contains("companion_echo"), "{names}");
    drop(runtimes);
}

#[tokio::test]
async fn runtime_set_skips_companion_when_expose_to_agent_false() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.no-agent-native";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    )
    .replacen(
        "[permissions]",
        "expose_to_agent = false\n\n[permissions]",
        1,
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);

    let bridge = bridge(dir.path());
    let runtimes = PluginRuntimeSet::load(dir.path(), &bridge).await.unwrap();
    assert!(
        runtimes.companions().is_empty(),
        "expose_to_agent=false 时 mcp-bridge 运行时不得拉起 Companion 子进程"
    );
    assert!(
        runtimes.loaded_ids().is_empty(),
        "未注册工具的插件不应进入已加载运行时清单"
    );
    assert!(
        !bridge.tool_names().contains(&"companion_echo".to_string()),
        "expose_to_agent=false 时不得向 McpBridge 注册工具"
    );
}

#[test]
fn runtime_tool_is_serializable() {
    let tool = mhop_plugin_runtime::RuntimeTool {
        name: "x".into(),
        description: "d".into(),
        input_schema: json!({ "type": "object" }),
    };
    let text = serde_json::to_string(&tool).unwrap();
    assert!(text.contains("inputSchema"));
}

/// UDP 转发必须按客户端分流：用单个 `last_peer` 会把不同客户端的报文串流。
#[tokio::test]
async fn declarative_udp_service_keeps_clients_separated() {
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            let Ok((n, peer)) = target.recv_from(&mut buf).await else {
                return;
            };
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });

    let dir = TempDir::new().unwrap();
    let (runtime, listen_port) = start_udp_declarative(
        dir.path(),
        "com.example.declarative-udp-multi",
        target_port,
        39010,
    )
    .await;

    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    first
        .send_to(b"from-first", ("127.0.0.1", listen_port))
        .await
        .unwrap();
    second
        .send_to(b"from-second", ("127.0.0.1", listen_port))
        .await
        .unwrap();

    let mut buf = [0u8; 64];
    let (n, peer) = tokio::time::timeout(Duration::from_secs(2), first.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"from-first");
    assert_eq!(peer.port(), listen_port, "回包必须来自声明的本地监听端口");

    let (n, peer) = tokio::time::timeout(Duration::from_secs(2), second.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"from-second");
    assert_eq!(peer.port(), listen_port, "回包必须来自声明的本地监听端口");
    drop(runtime);
}

/// Phase 7 的四个 `agent.*` 权限必须在 `require` 里有对应项，
/// 否则「已授权」与「未授权」都落到同一条分支。
#[tokio::test]
async fn require_covers_the_phase7_agent_permissions() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.agent-permissions";
    let manifest = base_manifest(
        id,
        "wasm-component",
        Some("plugin.wasm"),
        "agent_process = true\nagent_pty = true\nagent_session_control = true\nagent_web_proxy = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::write(source.join("plugin.wasm"), b"\0asm").unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();

    for key in [
        "agent.process",
        "agent.pty",
        "agent.session.control",
        "agent.web_proxy",
    ] {
        assert!(loaded.require(key).is_ok(), "已授权的 {key} 必须放行");
    }

    let denied_id = "com.example.agent-permissions-denied";
    let denied_manifest = base_manifest(denied_id, "wasm-component", Some("plugin.wasm"), "");
    let denied_source = plugin_source(dir.path(), "denied", &denied_manifest);
    std::fs::write(denied_source.join("plugin.wasm"), b"\0asm").unwrap();
    let (_store, _root) = install_enabled(&denied_source, dir.path(), denied_id);
    let denied = LoadedPlugin::load(dir.path(), denied_id).unwrap();
    for key in [
        "agent.process",
        "agent.pty",
        "agent.session.control",
        "agent.web_proxy",
    ] {
        assert!(
            matches!(
                denied.require(key),
                Err(mhop_plugin_runtime::RuntimeError::PermissionDenied(_, _))
            ),
            "未授权的 {key} 必须拒绝"
        );
    }
}

/// A2A 的 agent card 是远端不可信数据：它给出的 `url` 不能把请求改指到别的源。
#[tokio::test]
async fn external_a2a_ignores_cross_origin_card_url() {
    let state = McpState {
        calls: Arc::new(Mutex::new(Vec::new())),
        session_headers: Arc::new(Mutex::new(Vec::new())),
        protocol_headers: Arc::new(Mutex::new(Vec::new())),
    };
    let other_state = McpState {
        calls: Arc::new(Mutex::new(Vec::new())),
        session_headers: Arc::new(Mutex::new(Vec::new())),
        protocol_headers: Arc::new(Mutex::new(Vec::new())),
    };

    // 被指向的“其他源”：一张 agent card 完全可以让请求改指到这里。
    let other_app = Router::new()
        .route("/", post(mcp_handler))
        .with_state(other_state.clone());
    let other_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_addr = other_listener.local_addr().unwrap();
    let other_base = format!("http://{other_addr}");
    let other_server = tokio::spawn(async move {
        let _ = axum::serve(other_listener, other_app).await;
    });

    // 主服务：agent card 里的 url 指向另一个源。
    let card_url = format!("{other_base}/");
    let app = Router::new()
        .route("/", post(mcp_handler))
        .route(
            "/.well-known/agent-card.json",
            get(move || {
                let card_url = card_url.clone();
                async move {
                    Json(json!({
                        "name": "fake-a2a",
                        "url": card_url,
                        "skills": [{ "id": "summarize", "description": "Summarize text" }]
                    }))
                }
            }),
        )
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let id = "com.example.external-a2a-redirect";
    let manifest = format!(
        "{}
[external]
protocol = \"a2a\"
",
        base_manifest(
            id,
            "external-service",
            Some(&base),
            "agent_read = true
agent_task = true
"
        )
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let service = ExternalService::new(&loaded).unwrap();

    let tools = service.list_tools().await.unwrap();
    assert_eq!(tools[0].name, "summarize");
    let call = service
        .call_tool("summarize", &json!({ "message": "hello a2a" }))
        .await
        .unwrap();
    assert_eq!(call.value, json!("a2a-ok"));

    assert!(
        state
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|method| method == "message/send"),
        "请求必须仍然发给配置的 entrypoint"
    );
    assert!(
        other_state.calls.lock().unwrap().is_empty(),
        "agent card 不得把请求改指到别的源"
    );
    server.abort();
    other_server.abort();
}

/// external-service 不跟随重定向：3xx 必须按 HTTP 状态错误暴露，且目标源不得收到请求。
///
/// reqwest 默认最多跟随 10 跳，跨源时会保留自定义头（`Mcp-Session-Id`），
/// 307/308 还会原样重放 POST 正文（工具调用参数）——等于绕过 A2A card 的同源约束。
#[tokio::test]
async fn external_service_does_not_follow_redirects() {
    let other_state = McpState {
        calls: Arc::new(Mutex::new(Vec::new())),
        session_headers: Arc::new(Mutex::new(Vec::new())),
        protocol_headers: Arc::new(Mutex::new(Vec::new())),
    };
    let other_app = Router::new()
        .route("/", post(mcp_handler))
        .with_state(other_state.clone());
    let other_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_base = format!("http://{}", other_listener.local_addr().unwrap());
    let other_server = tokio::spawn(async move {
        let _ = axum::serve(other_listener, other_app).await;
    });

    let redirect_target = other_base.clone();
    let app = Router::new().route(
        "/",
        post(move || {
            let redirect_target = redirect_target.clone();
            async move { axum::response::Redirect::temporary(&redirect_target) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let id = "com.example.external-redirect";
    let manifest = base_manifest(
        id,
        "external-service",
        Some(&base),
        "agent_read = true\nagent_task = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let service = ExternalService::new(&loaded).unwrap();

    let error = service.list_tools().await.unwrap_err();
    assert!(
        matches!(
            error,
            mhop_plugin_runtime::RuntimeError::HttpStatus { status: 307, .. }
        ),
        "3xx 必须作为 HTTP 状态错误返回，实际: {error:?}"
    );
    assert!(
        other_state.calls.lock().unwrap().is_empty(),
        "重定向目标不得收到任何请求"
    );
    server.abort();
    other_server.abort();
}

/// 等待某个 TCP 监听端口被释放（可重新绑定）。
async fn wait_tcp_port_released(port: u16) {
    for _ in 0..80 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            drop(listener);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("TCP port {port} was not released");
}

/// 等待某个 UDP 监听端口被释放（可重新绑定）。
///
/// 这同时验证了 UDP 回包泵没有把本地监听 socket 拖住：泵任务独占着客户端
/// 的上游 socket，但它不得再持有本地 socket 的引用。
async fn wait_udp_port_released(port: u16) {
    for _ in 0..80 {
        if let Ok(socket) = tokio::net::UdpSocket::bind(("127.0.0.1", port)).await {
            drop(socket);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("UDP port {port} was not released");
}

fn declarative_manifest(id: &str, protocol: &str, listen_port: u16, target_port: u16) -> String {
    format!(
        "{}\n[declarative]\nservices = [{{ name = \"echo\", protocol = \"{protocol}\", listen_port = {listen_port}, target_host = \"127.0.0.1\", target_port = {target_port} }}]\n",
        base_manifest(
            id,
            "declarative",
            None,
            "network_service_register = true\nnetwork_connect = true\n"
        )
    )
}

/// 挑一个**非临时端口段**内的可用端口。
///
/// 原来用「bind(:0) 拿到端口再释放」挑端口：Windows 的临时端口段
/// （49152-65535）会被系统随时回收再分配给别的连接，于是并行跑测试时
/// 刚挑中的端口在真正 bind 前就被抢走 ⇒ 用例随机失败。
/// 这里改从固定低位端口段里挑（不会被系统动态分配），失败再顺延。
async fn pick_listen_port(start: u16) -> Option<u16> {
    for port in start..start.saturating_add(128) {
        if let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            let bound = listener.local_addr().unwrap().port();
            drop(listener);
            return Some(bound);
        }
    }
    None
}

/// 起一个 UDP 声明式运行时，返回 (运行时, 实际监听端口)。
///
/// 端口被并发用例抢走时换一个端口重试（最多 16 次）：保证「端口挑选用例」
/// 测的是 UDP 转发语义，而不是操作系统端口分配的时序。
async fn start_udp_declarative(
    dir: &Path,
    id_prefix: &str,
    target_port: u16,
    port_base: u16,
) -> (DeclarativeRuntime, u16) {
    for attempt in 0..16u16 {
        let Some(listen_port) = pick_listen_port(port_base + attempt).await else {
            continue;
        };
        let id = format!("{id_prefix}-{attempt}");
        let manifest = declarative_manifest(&id, "udp", listen_port, target_port);
        let source = plugin_source(dir, &format!("source-{attempt}"), &manifest);
        let (_store, _root) = install_enabled(&source, dir, &id);
        let loaded = LoadedPlugin::load(dir, &id).unwrap();
        match DeclarativeRuntime::start(&loaded).await {
            Ok(runtime) => return (runtime, listen_port),
            // 端口在 bind 的瞬间被抢走：换端口重试。
            Err(_) => continue,
        }
    }
    panic!("no free UDP listen port for {id_prefix}");
}

/// 升级后旧实例必须停止服务。
///
/// 升级把插件降回 `installed` 并清空授权，但**已经加载的实例**仍在运行：
/// 如果不复核包身份，旧版本代码会带着旧配置继续对外提供能力。
/// 预期：复核失败（同步拒绝）+ 监听端口被回收（异步回收）。
#[tokio::test]
async fn declarative_upgrade_stops_the_previous_instance() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative-upgrade";
    let v1 = plugin_source(
        dir.path(),
        "v1",
        &declarative_manifest(id, "tcp", listen_port, target_port),
    );
    let (store, _root) = install_enabled(&v1, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let runtime = DeclarativeRuntime::start(&loaded).await.unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello");
    drop(stream);

    // 升级到新版本并重新授权。
    let v2_manifest = declarative_manifest(id, "tcp", listen_port, target_port)
        .replace("version = \"1.0.0\"", "version = \"1.1.0\"");
    let v2 = plugin_source(dir.path(), "v2", &v2_manifest);
    let upgraded = store.upgrade(&v2).unwrap();
    assert_eq!(upgraded.manifest.version, "1.1.0");
    store.enable(id, true, &[], true).unwrap();

    // 旧实例的包身份已经过期：复核必须失败。
    assert!(
        matches!(
            loaded.revalidate(),
            Err(mhop_plugin_runtime::RuntimeError::StaleInstance { .. })
        ),
        "升级后旧实例必须被识别为过期实例"
    );

    // 运行中的旧实例必须停止接受新连接，并释放监听端口。
    wait_tcp_port_released(listen_port).await;

    // 新版本的实例可以正常接管同一个端口。
    let fresh = LoadedPlugin::load(dir.path(), id).unwrap();
    let fresh_runtime = DeclarativeRuntime::start(&fresh).await.unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"world").await.unwrap();
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"world");
    drop(stream);
    fresh_runtime.shutdown().await;
    drop(runtime);
}

/// 停用（disable）同样必须让运行中的实例停止服务并释放端口。
#[tokio::test]
async fn declarative_disable_stops_the_running_instance() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative-disable";
    let source = plugin_source(
        dir.path(),
        "source",
        &declarative_manifest(id, "tcp", listen_port, target_port),
    );
    let (store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let runtime = DeclarativeRuntime::start(&loaded).await.unwrap();

    // 先连一次，确认 accept 循环已经在跑（而不是还没被调度）。
    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello");

    store.disable(id).unwrap();
    assert!(matches!(
        loaded.revalidate(),
        Err(mhop_plugin_runtime::RuntimeError::NotEnabled(_))
    ));
    wait_tcp_port_released(listen_port).await;
    drop(stream);
    drop(runtime);
}

/// 卸载（remove）后，运行中的实例同样必须停止并释放端口。
#[tokio::test]
async fn declarative_uninstall_stops_the_running_instance() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative-uninstall";
    let source = plugin_source(
        dir.path(),
        "source",
        &declarative_manifest(id, "tcp", listen_port, target_port),
    );
    let (store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let runtime = DeclarativeRuntime::start(&loaded).await.unwrap();

    // 先连一次，确认 accept 循环已经在跑。
    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello");

    store.remove(id).unwrap();
    assert!(matches!(
        loaded.revalidate(),
        Err(mhop_plugin_runtime::RuntimeError::NotEnabled(_))
    ));
    wait_tcp_port_released(listen_port).await;
    drop(stream);
    drop(runtime);
}

/// 停止运行时必须回收**已打开的连接**与监听端口。
///
/// 只取消 accept 主循环是不够的：连接任务是独立 spawn 的，不被跟踪就会在
/// 插件停止后继续持有 socket。
#[tokio::test]
async fn declarative_shutdown_releases_ports_and_open_connections() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.declarative-shutdown";
    let source = plugin_source(
        dir.path(),
        "source",
        &declarative_manifest(id, "tcp", listen_port, target_port),
    );
    let (_store, _root) = install_enabled(&source, dir.path(), id);
    let loaded = LoadedPlugin::load(dir.path(), id).unwrap();
    let runtime = DeclarativeRuntime::start(&loaded).await.unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello");

    runtime.shutdown().await;

    // 已打开的连接必须被关闭（读到 EOF 或报错）。
    let mut buf = [0u8; 8];
    let closed = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
    match closed {
        Ok(Ok(0)) => {}
        Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("连接未关闭，仍读到 {n} 字节"),
        Err(_) => panic!("连接未关闭：停止后仍处于阻塞读取"),
    }
    drop(stream);

    wait_tcp_port_released(listen_port).await;
}

/// UDP 停止后必须释放监听端口：回包泵不得再持有本地 socket。
#[tokio::test]
async fn declarative_udp_shutdown_releases_the_listen_port() {
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            let Ok((n, peer)) = target.recv_from(&mut buf).await else {
                return;
            };
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });

    let dir = TempDir::new().unwrap();
    let (runtime, listen_port) = start_udp_declarative(
        dir.path(),
        "com.example.declarative-udp-shutdown",
        target_port,
        39100,
    )
    .await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(b"udp-hello", ("127.0.0.1", listen_port))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-hello");

    runtime.shutdown().await;
    wait_udp_port_released(listen_port).await;
    drop(client);
}

/// 卸载/停止运行时集合时，Companion 子进程必须被终止。
///
/// MCP 桥接器持有 Companion 的 `Arc`，所以进程存活不能靠引用计数判断。
#[tokio::test]
async fn runtime_set_stops_companion_processes() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.native-lifecycle";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let (_store, _root) = install_enabled(&source, dir.path(), id);

    let bridge = bridge(dir.path());
    let set = PluginRuntimeSet::load(dir.path(), &bridge).await.unwrap();
    let companions = set.companions();
    assert_eq!(companions.len(), 1, "companion 必须已启动");
    {
        let mut guard = companions[0].lock().unwrap();
        assert!(guard.is_running(), "companion 进程应在运行");
    }

    set.shutdown().await;
    let mut guard = companions[0].lock().unwrap();
    assert!(
        !guard.is_running(),
        "停止运行时集合后 companion 进程必须已经退出"
    );
}
/// B-3 统一对账：新启用 → 注册工具；停用 → 注销工具并停掉 Companion 进程。
#[tokio::test]
async fn reconcile_loads_and_unloads_native_tools_on_state_change() {
    let dir = TempDir::new().unwrap();
    let id = "com.example.reconcile-native";
    let exe_name = format!("companion-echo{}", std::env::consts::EXE_SUFFIX);
    let manifest = base_manifest(
        id,
        "native-companion",
        Some(&exe_name),
        "native_rpc = true\n",
    );
    let source = plugin_source(dir.path(), "source", &manifest);
    std::fs::copy(env!("CARGO_BIN_EXE_companion-echo"), source.join(&exe_name)).unwrap();
    let store = PluginStore::new(dir.path());
    store.install(&source).unwrap();

    let bridge = bridge(dir.path());
    let mut set = PluginRuntimeSet::load(dir.path(), &bridge).await.unwrap();
    assert!(
        set.loaded_ids().is_empty(),
        "未启用的插件不能被加载进运行时集合"
    );
    assert!(bridge.tool_names().is_empty());

    // 启用后下一轮对账自动上线（不需要重启桥接进程）。
    store.enable(id, true, &[], true).unwrap();
    let report = set.reconcile(&bridge).await.unwrap();
    assert_eq!(report.loaded, vec![id.to_string()]);
    assert!(bridge.tool_names().contains(&"companion_echo".to_string()));
    assert_eq!(set.companions().len(), 1);

    // 再次对账：身份未变 ⇒ 不重复加载（不能把同一个 Companion 起两份）。
    let report = set.reconcile(&bridge).await.unwrap();
    assert!(report.is_empty(), "{report:?}");
    assert_eq!(set.companions().len(), 1);

    // 停用后下一轮对账回收工具与子进程。
    let companion = set.companions()[0].clone();
    store.disable(id).unwrap();
    let report = set.reconcile(&bridge).await.unwrap();
    assert_eq!(report.unloaded, vec![id.to_string()]);
    assert!(
        bridge.tool_names().is_empty(),
        "插件卸载后 tools/list 里不能再挂着它的工具"
    );
    assert!(
        !companion.lock().unwrap().is_running(),
        "停用后 Companion 子进程必须已经退出"
    );
    assert!(set.loaded_ids().is_empty());
}

/// B-3 统一对账：撤销（revoked）与卸载都必须停止声明式服务并释放端口。
#[tokio::test]
async fn reconcile_stops_declarative_service_after_revoke_or_remove() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = TempDir::new().unwrap();
    let id = "com.example.reconcile-declarative";
    let source = plugin_source(
        dir.path(),
        "source",
        &declarative_manifest(id, "tcp", listen_port, target_port),
    );
    let (store, _root) = install_enabled(&source, dir.path(), id);

    let bridge = bridge(dir.path());
    let mut set = PluginRuntimeSet::load(dir.path(), &bridge).await.unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"up").await.unwrap();
    let mut echoed = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"up");

    // 卸载后下一轮对账必须停掉声明式服务并释放端口。
    store.remove(id).unwrap();
    let report = set.reconcile(&bridge).await.unwrap();
    assert_eq!(report.unloaded, vec![id.to_string()]);
    wait_tcp_port_released(listen_port).await;
    drop(stream);
    assert!(set.loaded_ids().is_empty());

    // 重新安装启用后再次对账可以恢复；随后被撤销也必须立即停服务。
    store.install(&source).unwrap();
    store.enable(id, true, &[], true).unwrap();
    let report = set.reconcile(&bridge).await.unwrap();
    assert_eq!(report.loaded, vec![id.to_string()]);
    TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .expect("重新启用后服务应监听原端口");
    store.revoke(id).unwrap();
    let report = set.reconcile(&bridge).await.unwrap();
    assert_eq!(report.unloaded, vec![id.to_string()]);
    wait_tcp_port_released(listen_port).await;
}
