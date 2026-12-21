//! 迭代 4：智能体调度 HTTP 契约测试。
//!
//! 用**确定性内存后端**验证：鉴权 → 确认要求 → 策略校验 → 任务创建 / 动作语义 →
//! 熔断 → 不泄露参数原文。真实跨机执行由 `mobihop-node` 的 `agent_schedule` 单测
//! 与真机验收覆盖。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use mhop_rpc::agent::{
    AgentControl, AgentControlError, AgentDevice, AgentFuseResult, AgentInventory, AgentPolicy,
    AgentTask, AgentTaskAction, AgentTaskList, AgentTaskRequest, AgentTaskState, AgentToolInfo,
};
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{ApiState, NodeView};
use mobihop_crypto::identity::IdentityKey;
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "agent-api-test-token";
const SECRET_ARG: &str = "TOP-SECRET-ARGUMENT-VALUE";

/// 记录的调度桩：内存任务表 + 可观察调用。
#[derive(Default)]
struct RecordingControl {
    policy: Mutex<AgentPolicy>,
    tasks: Mutex<Vec<AgentTask>>,
    last_create: Mutex<Option<AgentTaskRequest>>,
}

#[async_trait::async_trait]
impl AgentControl for RecordingControl {
    async fn inventory(&self) -> Result<AgentInventory, AgentControlError> {
        Ok(AgentInventory {
            self_alias: "self".into(),
            self_node_id: "0099887766554433".into(),
            generated_at_ms: 1,
            devices: vec![AgentDevice {
                node_id: "aabbccddeeff0011".into(),
                alias: Some("remote".into()),
                virtual_ipv4: Some("10.99.0.2".into()),
                online: true,
                path_tier: Some("direct".into()),
                rtt_ms: Some(2),
                tools: vec![AgentToolInfo {
                    name: "fs_read".into(),
                    description: "读文件".into(),
                    permission: "read".into(),
                    requires_approval: false,
                }],
                callable: true,
                reason: None,
                running: 0,
                queued: 0,
                last_failure: None,
                remote_sessions: Vec::new(),
            }],
            online_devices: 1,
            callable_devices: 1,
            tool_count: 1,
            policy: self.policy(),
            note: "测试桩".into(),
        })
    }

    fn policy(&self) -> AgentPolicy {
        self.policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn update_policy(&self, policy: AgentPolicy) -> Result<AgentPolicy, AgentControlError> {
        mhop_rpc::agent::validate_policy(&policy).map_err(AgentControlError::Invalid)?;
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = policy.clone();
        Ok(policy)
    }

    fn tasks(&self, limit: usize) -> Result<AgentTaskList, AgentControlError> {
        let tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect();
        Ok(AgentTaskList {
            tasks,
            used_today: 3,
            daily_budget: self.policy().daily_budget,
            note: "测试桩".into(),
        })
    }

    async fn create_task(&self, request: AgentTaskRequest) -> Result<AgentTask, AgentControlError> {
        *self.last_create.lock().unwrap_or_else(|e| e.into_inner()) = Some(request.clone());
        // 桩：写工具进入待审批，读工具直接排队（与真实调度器同语义）。
        let state = if request.tool == "fs_write" {
            AgentTaskState::AwaitingApproval
        } else {
            AgentTaskState::Queued
        };
        let task = AgentTask {
            id: "t-1".into(),
            target_alias: "remote".into(),
            target_node_id: "aabbccddeeff0011".into(),
            tool: request.tool.clone(),
            permission: "read".into(),
            args_summary: mhop_rpc::agent::summarize_task_args(&request.arguments),
            state,
            created_at_ms: 2,
            started_at_ms: None,
            finished_at_ms: None,
            timeout_ms: 30_000,
            attempts: 0,
            requires_approval: state == AgentTaskState::AwaitingApproval,
            result_summary: None,
            error: None,
        };
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(task.clone());
        Ok(task)
    }

    async fn task_action(
        &self,
        task_id: &str,
        action: AgentTaskAction,
        expected_state: Option<AgentTaskState>,
    ) -> Result<AgentTask, AgentControlError> {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let Some(index) = tasks.iter().position(|t| t.id == task_id) else {
            return Err(AgentControlError::NotFound(format!(
                "任务不存在: {task_id}"
            )));
        };
        let current = tasks[index].clone();
        if let Some(expected) = expected_state {
            if current.state != expected {
                return Err(AgentControlError::Conflict("状态已变化".into()));
            }
        }
        let (state, error) = match action {
            AgentTaskAction::Approve => (AgentTaskState::Queued, None),
            AgentTaskAction::Deny => (AgentTaskState::Denied, Some("用户拒绝执行".to_string())),
            AgentTaskAction::Cancel => (AgentTaskState::Cancelled, Some("用户取消".to_string())),
        };
        tasks[index].state = state;
        tasks[index].error = error;
        Ok(tasks[index].clone())
    }

    fn fuse(&self) -> Result<AgentFuseResult, AgentControlError> {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let mut aborted = 0usize;
        for task in tasks.iter_mut() {
            if !task.state.is_terminal() {
                task.state = AgentTaskState::Cancelled;
                task.error = Some("一键熔断：任务被中止".into());
                aborted += 1;
            }
        }
        Ok(AgentFuseResult { ok: true, aborted })
    }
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
        "agent-api-net".into()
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

async fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    req.push_str(&format!("Authorization: Bearer {TOKEN}\r\n"));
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
async fn agent_scheduling_contract_is_explicit_and_secret_free() {
    let identity = IdentityKey::generate();
    let state = ApiState::new(
        Arc::new(View {
            node_id: identity.node_id(),
        }),
        TokenAuth::new(TOKEN),
    );
    state.attach_agent_control(Arc::new(RecordingControl::default()));
    let (addr, _server) = mhop_rpc::serve(state, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // 目录 / 策略 / 任务列表可读。
    let (status, body) = http(addr, "GET", "/api/v1/agent/inventory", None).await;
    assert_eq!(status, 200, "{body}");
    let inventory: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(inventory["onlineDevices"], 1);
    assert_eq!(inventory["callableDevices"], 1);
    assert_eq!(inventory["devices"][0]["tools"][0]["name"], "fs_read");

    let (status, body) = http(addr, "GET", "/api/v1/agent/policies", None).await;
    assert_eq!(status, 200);
    let policy: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(policy["maxConcurrent"], 2);
    assert!(policy["requireApprovalFor"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("write")));

    let (status, body) = http(addr, "GET", "/api/v1/agent/tasks?limit=5", None).await;
    assert_eq!(status, 200);
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list["usedToday"], 3);

    // 策略写入必须确认；越界必须 400（不静默裁剪）。
    let policy_body = r#"{"policy":{"maxConcurrent":2,"timeoutMs":30000,"retries":0,"rateLimitPerMin":30,"dailyBudget":200,"requireApprovalFor":["write"],"retention":200,"allowedTools":[],"deniedTools":[]},"confirm":false}"#;
    let (status, body) = http(addr, "PUT", "/api/v1/agent/policies", Some(policy_body)).await;
    assert_eq!(status, 400, "{body}");
    let bad = r#"{"policy":{"maxConcurrent":0,"timeoutMs":30000,"retries":0,"rateLimitPerMin":30,"dailyBudget":200,"requireApprovalFor":[],"retention":200,"allowedTools":[],"deniedTools":[]},"confirm":true}"#;
    let (status, body) = http(addr, "PUT", "/api/v1/agent/policies", Some(bad)).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("maxConcurrent"), "{body}");
    let good = r#"{"policy":{"maxConcurrent":3,"timeoutMs":15000,"retries":1,"rateLimitPerMin":60,"dailyBudget":500,"requireApprovalFor":["write","execute"],"retention":300,"allowedTools":["fs_read"],"deniedTools":["shell_exec"]},"confirm":true}"#;
    let (status, body) = http(addr, "PUT", "/api/v1/agent/policies", Some(good)).await;
    assert_eq!(status, 200, "{body}");
    let saved: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(saved["maxConcurrent"], 3);
    assert_eq!(saved["allowedTools"][0], "fs_read");

    // 创建任务必须确认；参数原文不得出现在响应里。
    let request = format!(
        r#"{{"target":"remote","tool":"fs_read","arguments":{{"path":"{SECRET_ARG}"}},"confirm":false}}"#
    );
    let (status, body) = http(addr, "POST", "/api/v1/agent/tasks", Some(&request)).await;
    assert_eq!(status, 400, "{body}");
    let request = format!(
        r#"{{"target":"remote","tool":"fs_read","arguments":{{"path":"{SECRET_ARG}"}},"confirm":true}}"#
    );
    let (status, body) = http(addr, "POST", "/api/v1/agent/tasks", Some(&request)).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(SECRET_ARG), "任务响应泄露参数原文：{body}");
    let task: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(task["state"], "queued");
    assert_eq!(task["id"], "t-1");

    // 写工具进入待审批；审批 / 拒绝 / 取消都必须显式确认。
    let write = r#"{"target":"remote","tool":"fs_write","arguments":{},"confirm":true}"#;
    let (status, body) = http(addr, "POST", "/api/v1/agent/tasks", Some(write)).await;
    assert_eq!(status, 200);
    let write_task: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(write_task["state"], "awaiting_approval");
    assert_eq!(write_task["id"], "t-1");
    let no_confirm = r#"{"confirm":false}"#;
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/agent/tasks/t-1/approve",
        Some(no_confirm),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let confirm = r#"{"confirm":true}"#;
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/agent/tasks/t-1/approve",
        Some(confirm),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"],
        "queued"
    );

    // 未知动作 → 400；未知任务 → 404（不猜测）。
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/agent/tasks/t-1/explode",
        Some(confirm),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (status, _) = http(
        addr,
        "POST",
        "/api/v1/agent/tasks/missing/cancel",
        Some(confirm),
    )
    .await;
    assert_eq!(status, 404);

    // 熔断返回真实被中止数量。
    let (status, body) = http(addr, "POST", "/api/v1/agent/fuse", Some(confirm)).await;
    assert_eq!(status, 200);
    let fuse: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(fuse["ok"], true);
    assert!(fuse["aborted"].as_u64().unwrap() >= 1, "{body}");
}
