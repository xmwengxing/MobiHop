//! Phase 7 Host Function 的策略层回归：权限、方法白名单、参数上限、审计与状态码。
//!
//! 这一层不依赖 Wasmtime，也不需要真实 Host 运行时：用记录型后端断言
//! **哪些调用被放行、哪些在到达后端之前就被拒绝**。

use std::sync::{Arc, Mutex};

use mhop_plugin::Permissions;
use mhop_plugin_host::{
    HostAuditEvent, HostCapability, HostCapabilitySupport, HostHttpRequest, HostHttpResponse,
    HostPolicy, HostServices, HOST_CAPABILITIES, HOST_STATUS_BACKEND_ERROR, HOST_STATUS_DENIED,
    HOST_STATUS_INVALID_ARGUMENT, HOST_STATUS_UNSUPPORTED,
};

const WIT: &str = include_str!("../wit/plugin.wit");

#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<String>>,
    audits: Mutex<Vec<HostAuditEvent>>,
    http_requests: Mutex<Vec<HostHttpRequest>>,
    fail: bool,
    http_ok: bool,
    unsupported: Vec<HostCapability>,
}

impl Recording {
    fn failing() -> Self {
        Self {
            fail: true,
            ..Self::default()
        }
    }

    fn with_unsupported(capability: HostCapability) -> Self {
        Self {
            unsupported: vec![capability],
            ..Self::default()
        }
    }

    fn with_http() -> Self {
        Self {
            http_ok: true,
            ..Self::default()
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn denied_audits(&self) -> usize {
        self.audits
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.outcome == "denied")
            .count()
    }

    fn record(
        &self,
        domain: &str,
        plugin_id: &str,
        method: &str,
        args: &str,
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{domain}:{plugin_id}:{method}:{args}"));
        if self.fail {
            return Err("backend unavailable".into());
        }
        Ok(format!("{{\"domain\":\"{domain}\"}}"))
    }
}

impl HostServices for Recording {
    fn log(&self, _level: &str, _message: &str) {}

    fn register_udp_hook(&self, _plugin_id: &str, _port: u16) -> Result<(), String> {
        Err("not used in this test".into())
    }

    fn update_node_meta(&self, _plugin_id: &str, _key: &str, _value: &str) -> Result<(), String> {
        Err("not used in this test".into())
    }

    fn host_sessions(&self, plugin_id: &str, method: &str, args: &str) -> Result<String, String> {
        self.record("sessions", plugin_id, method, args)
    }

    fn host_terminal(&self, plugin_id: &str, method: &str, args: &str) -> Result<String, String> {
        self.record("terminal", plugin_id, method, args)
    }

    fn host_webproxy(&self, plugin_id: &str, method: &str, args: &str) -> Result<String, String> {
        self.record("webproxy", plugin_id, method, args)
    }

    fn http_request(
        &self,
        plugin_id: &str,
        request: &HostHttpRequest,
    ) -> Result<HostHttpResponse, String> {
        self.calls.lock().unwrap().push(format!(
            "http:{plugin_id}:{}:{}:{}",
            request.method,
            request.url,
            request.body.len()
        ));
        self.http_requests.lock().unwrap().push(request.clone());
        if !self.http_ok {
            return Err("http backend unavailable".into());
        }
        Ok(HostHttpResponse {
            status: 200,
            headers: [("content-type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            body: br#"{"ok":true}"#.to_vec(),
        })
    }

    fn audit(&self, event: &HostAuditEvent) {
        self.audits.lock().unwrap().push(event.clone());
    }

    fn host_capability_support(&self, capability: HostCapability) -> HostCapabilitySupport {
        if self.unsupported.contains(&capability) {
            HostCapabilitySupport::Unsupported
        } else {
            HostCapabilitySupport::Delegated
        }
    }
}

fn policy(permissions: Permissions, services: Arc<Recording>) -> HostPolicy {
    HostPolicy::new("com.example.host-call", permissions, services)
}

fn all_host_permissions() -> Permissions {
    Permissions {
        agent_session_control: true,
        agent_process: true,
        agent_pty: true,
        agent_web_proxy: true,
        ..Permissions::default()
    }
}

#[test]
fn denies_every_domain_without_permissions_and_audits_it() {
    let services = Arc::new(Recording::default());
    let policy = policy(Permissions::default(), services.clone());

    assert_eq!(policy.host_sessions("list", "{}"), Err(HOST_STATUS_DENIED));
    assert_eq!(
        policy.host_terminal("write", r#"{"sessionId":"x","data":""}"#),
        Err(HOST_STATUS_DENIED)
    );
    assert_eq!(policy.host_webproxy("list", "{}"), Err(HOST_STATUS_DENIED));

    // 拒绝必须发生在后端之前：未授权的调用不得到达会话管理器。
    assert!(services.calls().is_empty(), "未授权调用不得触达后端");
    assert_eq!(services.denied_audits(), 3, "每次拒绝都要留审计");
}

#[test]
fn creating_a_session_also_requires_agent_process() {
    let services = Arc::new(Recording::default());
    let policy = policy(
        Permissions {
            agent_session_control: true,
            ..Permissions::default()
        },
        services.clone(),
    );

    // 管理已有会话可以，启动新进程不行。
    assert_eq!(
        policy.host_sessions("list", "{}"),
        Ok("{\"domain\":\"sessions\"}".into())
    );
    assert_eq!(
        policy.host_sessions("create", r#"{"provider":"shell","argv":["/bin/sh"]}"#),
        Err(HOST_STATUS_DENIED)
    );
    assert_eq!(
        services.calls(),
        vec!["sessions:com.example.host-call:list:{}".to_string()]
    );
}

#[test]
fn unknown_methods_are_rejected_before_the_permission_check() {
    let services = Arc::new(Recording::default());
    let policy = policy(all_host_permissions(), services.clone());

    // 未登记的方法即使有全部权限也只是参数错误，不暴露权限模型。
    assert_eq!(
        policy.host_sessions("exec-shell", "{}"),
        Err(HOST_STATUS_INVALID_ARGUMENT)
    );
    assert_eq!(
        policy.host_terminal("attach-raw", "{}"),
        Err(HOST_STATUS_INVALID_ARGUMENT)
    );
    assert!(services.calls().is_empty());
    assert_eq!(services.denied_audits(), 0, "这不是权限拒绝");
}

#[test]
fn oversized_or_empty_args_are_rejected() {
    let services = Arc::new(Recording::default());
    let policy = policy(all_host_permissions(), services.clone());

    assert_eq!(
        policy.host_sessions("list", ""),
        Err(HOST_STATUS_INVALID_ARGUMENT)
    );
    let huge = format!("{{\"blob\":\"{}\"}}", "x".repeat(128 * 1024));
    assert_eq!(
        policy.host_sessions("list", &huge),
        Err(HOST_STATUS_INVALID_ARGUMENT)
    );
    assert!(services.calls().is_empty());
}

#[test]
fn backend_failure_is_reported_as_backend_error_not_permission_denied() {
    let services = Arc::new(Recording::failing());
    let policy = policy(all_host_permissions(), services.clone());

    assert_eq!(
        policy.host_sessions("list", "{}"),
        Err(HOST_STATUS_BACKEND_ERROR)
    );
    let audits = services.audits.lock().unwrap().clone();
    assert!(
        audits.iter().any(|a| a.outcome == "backend_error"),
        "后端失败要有独立审计结果: {audits:?}"
    );
}

#[test]
fn terminal_and_webproxy_permissions_are_independent() {
    let services = Arc::new(Recording::default());
    let policy = policy(
        Permissions {
            agent_pty: true,
            ..Permissions::default()
        },
        services.clone(),
    );

    assert_eq!(
        policy.host_terminal("resize", r#"{"sessionId":"s","cols":80,"rows":24}"#),
        Ok("{\"domain\":\"terminal\"}".into())
    );
    assert_eq!(
        policy.host_webproxy("start", r#"{"target":"http://127.0.0.1:9"}"#),
        Err(HOST_STATUS_DENIED)
    );
}

#[test]
fn plugin_id_method_and_args_are_forwarded_untouched() {
    let services = Arc::new(Recording::default());
    let policy = policy(all_host_permissions(), services.clone());

    let args = r#"{"sessionId":"default:ses-1","data":"aGk="}"#;
    assert_eq!(
        policy.host_terminal("write", args),
        Ok("{\"domain\":\"terminal\"}".into())
    );
    assert_eq!(
        services.calls(),
        vec![format!("terminal:com.example.host-call:write:{args}")]
    );
}

/// 每项权限在 Host API 上的强制点必须是“声明即生效”。
#[test]
fn declared_permissions_are_enforced_per_capability() {
    let services = Arc::new(Recording::default());

    // 一项权限都不给：所有受控能力都必须拒绝。
    let denied = policy(Permissions::default(), services.clone());
    assert_eq!(denied.register_udp_hook(25565), HOST_STATUS_DENIED);
    assert_eq!(denied.update_node_meta("region", "eu"), HOST_STATUS_DENIED);
    assert_eq!(denied.subscribe_event("topic"), HOST_STATUS_DENIED);
    assert_eq!(denied.unsubscribe_event("topic"), HOST_STATUS_DENIED);
    assert_eq!(
        denied.send_peer_packet("peer", 0x10, b"payload"),
        HOST_STATUS_DENIED
    );
    assert_eq!(
        denied.write_workspace_file("ws/a", b"x"),
        HOST_STATUS_DENIED
    );
    assert_eq!(denied.read_workspace_file("ws/a"), Err(HOST_STATUS_DENIED));
    assert_eq!(denied.git_status("ws"), Err(HOST_STATUS_DENIED));
    assert_eq!(denied.list_agent_tools("agent"), Err(HOST_STATUS_DENIED));
    assert_eq!(denied.host_sessions("list", "{}"), Err(HOST_STATUS_DENIED));
    assert_eq!(denied.host_terminal("read", "{}"), Err(HOST_STATUS_DENIED));
    assert_eq!(denied.host_webproxy("list", "{}"), Err(HOST_STATUS_DENIED));
    assert!(services.calls().is_empty(), "未授权调用一律不得触达后端");

    // 授予对应权限：不再因权限被拒（后端未实现时是 backend error）。
    let granted = policy(
        Permissions {
            network_send: true,
            packet_subtypes: vec![0x10],
            gossip_meta_keys: vec!["region".into()],
            events_subscribe: vec!["topic".into()],
            workspace_files_read: vec!["ws".into()],
            workspace_files_write: vec!["ws".into()],
            workspace_git: true,
            agent_read: true,
            network_udp_hook_ports: vec![25565],
            ..Permissions::default()
        },
        services.clone(),
    );
    for denied_status in [
        granted.register_udp_hook(25565),
        granted.update_node_meta("region", "eu"),
        granted.subscribe_event("topic"),
        granted.unsubscribe_event("topic"),
        granted.send_peer_packet("peer", 0x10, b"payload"),
        granted.write_workspace_file("ws/a", b"x"),
    ] {
        assert_ne!(denied_status, HOST_STATUS_DENIED, "已授权能力不应被拒绝");
    }
    assert_ne!(granted.read_workspace_file("ws/a"), Err(HOST_STATUS_DENIED));
    assert_ne!(granted.git_status("ws"), Err(HOST_STATUS_DENIED));
    assert_ne!(granted.list_agent_tools("agent"), Err(HOST_STATUS_DENIED));

    // 白名单仍然生效：未声明的端口 / 键 / subtype / 路径 一律拒绝。
    assert_eq!(granted.register_udp_hook(1234), HOST_STATUS_DENIED);
    assert_eq!(granted.update_node_meta("other", "eu"), HOST_STATUS_DENIED);
    assert_eq!(granted.subscribe_event("other"), HOST_STATUS_DENIED);
    assert_eq!(
        granted.send_peer_packet("peer", 0x11, b"payload"),
        HOST_STATUS_DENIED
    );
    assert_eq!(
        granted.write_workspace_file("other/a", b"x"),
        HOST_STATUS_DENIED
    );
    assert_eq!(
        granted.read_workspace_file("other/a"),
        Err(HOST_STATUS_DENIED)
    );
}

/// 能力声明必须与 WIT 接口一一对应：新增 WIT 函数却漏登记，
/// 插件侧就无法知道该能力是“未实现”还是“调用失败”。
#[test]
fn wit_capabilities_are_declared() {
    let mut declared: Vec<String> = Vec::new();
    let mut inside = false;
    for line in WIT.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("interface host") {
            inside = true;
            continue;
        }
        if inside && trimmed.starts_with('}') {
            break;
        }
        if !inside {
            continue;
        }
        let normalized = trimmed.replace(": ", ":");
        if let Some((name, _)) = normalized.split_once(":func") {
            let name = name.trim();
            if !name.is_empty() {
                declared.push(name.to_string());
            }
        }
    }
    assert!(declared.len() >= 14, "WIT host 接口解析异常: {declared:?}");
    for name in declared {
        assert!(
            HOST_CAPABILITIES
                .iter()
                .any(|capability| capability.as_str() == name),
            "WIT 函数 {name} 没有登记在 HOST_CAPABILITIES 里"
        );
    }
    for capability in HOST_CAPABILITIES {
        assert_eq!(
            HostCapability::from_wit_name(capability.as_str()),
            Some(*capability),
            "能力名不可逆: {}",
            capability.as_str()
        );
    }
}

/// 后端声明“未实现”的能力必须返回明确的 unsupported，不能退化成假成功，
/// 也不能和“后端暂时出错”混为一谈。
#[test]
fn unsupported_capability_has_its_own_status() {
    let services = Arc::new(Recording::with_unsupported(HostCapability::RegisterUdpHook));
    let policy = policy(
        Permissions {
            network_udp_hook_ports: vec![25565],
            ..Permissions::default()
        },
        services.clone(),
    );

    assert_eq!(policy.register_udp_hook(25565), HOST_STATUS_UNSUPPORTED);
    let audits = services.audits.lock().unwrap().clone();
    assert!(
        audits.iter().any(|audit| audit.outcome == "unsupported"),
        "不支持的能力要留下独立审计: {audits:?}"
    );
}

/// `create` 的工作目录必须落在插件已授权的 workspace 内，
/// 否则 `agent.process` 实际等于“任意目录执行任意程序”。
#[test]
fn session_create_scope_must_be_inside_granted_workspace() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    let services = Arc::new(Recording::default());
    let policy = policy(
        Permissions {
            agent_session_control: true,
            agent_process: true,
            workspace_files_read: vec![workspace.to_string_lossy().into_owned()],
            ..Permissions::default()
        },
        services.clone(),
    );

    let inside = format!(
        r#"{{"provider":"shell","argv":["/bin/sh"],"cwd":{}}}"#,
        serde_json::to_string(&workspace.to_string_lossy()).unwrap()
    );
    assert_eq!(
        policy.host_sessions("create", &inside),
        Ok("{\"domain\":\"sessions\"}".into())
    );

    let escaping = format!(
        r#"{{"provider":"shell","argv":["/bin/sh"],"cwd":{}}}"#,
        serde_json::to_string(&outside.to_string_lossy()).unwrap()
    );
    assert_eq!(
        policy.host_sessions("create", &escaping),
        Err(HOST_STATUS_DENIED),
        "工作目录超出授权 workspace 时必须拒绝"
    );

    let relative = r#"{"provider":"shell","argv":["/bin/sh"],"cwd":"workspace"}"#;
    assert_eq!(
        policy.host_sessions("create", relative),
        Err(HOST_STATUS_DENIED),
        "相对路径无法判定归属，必须拒绝"
    );

    // 被拒绝的调用不得触达后端。
    assert_eq!(services.calls().len(), 1, "只有放行的那次调用能到达后端");
}

/// HTTP import 只允许字面 loopback，且没有 http.loopback 时必须在后端之前拒绝。
#[test]
fn http_request_requires_permission_and_loopback() {
    let services = Arc::new(Recording::with_http());
    let denied = policy(Permissions::default(), services.clone());
    assert_eq!(
        denied.http_request(
            r#"{"method":"GET","url":"http://127.0.0.1:4096/api/info","headers":{},"bodyBase64":""}"#
        ),
        Err(HOST_STATUS_DENIED)
    );
    assert!(services.calls().is_empty(), "未授权不得触达 HTTP 后端");

    let granted = policy(
        Permissions {
            http_loopback: true,
            ..Permissions::default()
        },
        services.clone(),
    );
    assert_eq!(
        granted.http_request(
            r#"{"method":"GET","url":"http://example.com/","headers":{},"bodyBase64":""}"#
        ),
        Err(HOST_STATUS_INVALID_ARGUMENT)
    );
    assert_eq!(
        granted.http_request(
            r#"{"method":"GET","url":"http://127.0.0.1:4096/","headers":{"Host":"evil"},"bodyBase64":""}"#
        ),
        Err(HOST_STATUS_INVALID_ARGUMENT)
    );
    assert!(services.calls().is_empty(), "非法请求不得触达 HTTP 后端");

    let response = granted
        .http_request(
            r#"{"method":"POST","url":"http://127.0.0.1:4096/api/session","headers":{"Accept":"application/json"},"bodyBase64":"aGk="}"#,
        )
        .expect("合法 loopback 请求应放行");
    let value: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(value["status"], 200);
    assert_eq!(value["headers"]["content-type"], "application/json");
    assert_eq!(value["bodyBase64"], "eyJvayI6dHJ1ZX0=");

    let requests = services.http_requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].url, "http://127.0.0.1:4096/api/session");
    assert_eq!(requests[0].headers["accept"], "application/json");
    assert_eq!(requests[0].body, b"hi");
    assert!(services
        .audits
        .lock()
        .unwrap()
        .iter()
        .any(|audit| audit.action == "http.request" && audit.outcome == "ok"));
}

#[test]
fn http_request_unsupported_and_backend_failure_are_distinct() {
    let unsupported = Arc::new(Recording::with_unsupported(HostCapability::HttpRequest));
    let unsupported_policy = policy(
        Permissions {
            http_loopback: true,
            ..Permissions::default()
        },
        unsupported,
    );
    assert_eq!(
        unsupported_policy.http_request(
            r#"{"method":"GET","url":"http://127.0.0.1:4096/","headers":{},"bodyBase64":""}"#
        ),
        Err(HOST_STATUS_UNSUPPORTED)
    );

    let failing = Arc::new(Recording::default());
    let policy = policy(
        Permissions {
            http_loopback: true,
            ..Permissions::default()
        },
        failing.clone(),
    );
    assert_eq!(
        policy.http_request(
            r#"{"method":"GET","url":"http://127.0.0.1:4096/","headers":{},"bodyBase64":""}"#
        ),
        Err(HOST_STATUS_BACKEND_ERROR)
    );
    assert!(failing
        .audits
        .lock()
        .unwrap()
        .iter()
        .any(|audit| audit.action == "http.request" && audit.outcome == "backend_error"));
}
