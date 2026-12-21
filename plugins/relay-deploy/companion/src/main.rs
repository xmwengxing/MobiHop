//! MobiHop 官方中继部署插件 Companion（Phase 3）。
//!
//! 独立子进程，stdin/stdout 逐行 JSON-RPC（宿主 `mhop-plugin-runtime` 的
//! Native Companion 协议）。把 `relay_deploy.rs` + `edge_ips.rs` 的重型能力
//! 做成**异步作业**，规避宿主单次 `tools/call` 的 5 秒超时：
//!
//! - `job_start`：毫秒级返回 `jobId`，作业在后台 tokio 任务执行；
//! - `job_status`：轮询状态 / 进度 / 结果；
//! - `job_cancel`：取消运行中的作业（丢弃 future，尽快停止网络等待）；
//! - `job_list`：列出最近的作业。
//!
//! 数据目录：宿主仅在插件声明并获批 `native.data_dir` 权限时注入
//! `MHOP_DATA_DIR`（即节点 `<data_dir>`）。本插件兼容读取老用户的
//! `<data_dir>/relay-secrets/`（`relay-accounts.json` / `relay-registry.json` /
//! `edge-preferred-ips.json` / `*.secret`），绝不静默清空。
//!
//! 安全纪律：Cloudflare 令牌与监测凭据只进不出（响应仅掩码）；`confirm`
//! 由作业载荷原样传给引擎校验；本进程不打印任何凭据。

mod edge_ips;
mod relay_deploy;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use mhop_relay_contract::{
    CloudflareDeleteWorkerRequest, CloudflareDeployRequest, CloudflareRollbackRequest,
    EdgePreferredIpClearRequest, EdgePreferredIpEntryUpsertRequest,
    EdgePreferredIpPolicyUpdateRequest, EdgePreferredIpProbeRequest, RelayDeployControl,
    RelayInstancesRequest, SaveCloudflareAccountRequest, SaveSelfHostedRelayRequest,
    SelfHostedDeployRequest,
};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Mutex, Semaphore};

use crate::relay_deploy::RelayDeployer;

const MAX_JOBS: usize = 64;
const MAX_CONCURRENT_JOBS: usize = 4;
const JOB_TTL_MS: u64 = 60 * 60 * 1000;
const MAX_LINE_BYTES: usize = 1024 * 1024;

const JOB_KINDS: &[&str] = &[
    "cf_deploy",
    "cf_rollback",
    "cf_instances",
    "cf_accounts_list",
    "cf_account_save",
    "cf_account_sync",
    "cf_account_delete",
    "cf_worker_delete",
    "self_hosted_prepare",
    "parse_output",
    "registry_list",
    "registry_save_self_hosted",
    "registry_delete",
    "edge_sources",
    "edge_get",
    "edge_probe",
    "edge_policy_update",
    "edge_upsert",
    "edge_delete",
    "edge_clear",
];

/// 仅测试用：验证「耗时远超 5 秒的作业不阻塞单次 RPC」的异步引擎行为。
#[cfg(test)]
const TEST_SLEEP_JOB: &str = "test_sleep";

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobState {
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

struct JobRecord {
    id: String,
    kind: String,
    state: JobState,
    progress: String,
    result: Option<Value>,
    error: Option<Value>,
    created_at_ms: u64,
    updated_at_ms: u64,
    cancel: Option<watch::Sender<bool>>,
}

impl JobRecord {
    fn summary(&self) -> Value {
        json!({
            "jobId": self.id,
            "kind": self.kind,
            "state": self.state.as_str(),
            "progress": self.progress,
            "createdAtMs": self.created_at_ms,
            "updatedAtMs": self.updated_at_ms,
        })
    }

    fn detail(&self) -> Value {
        json!({
            "jobId": self.id,
            "kind": self.kind,
            "state": self.state.as_str(),
            "progress": self.progress,
            "result": self.result,
            "error": self.error,
            "createdAtMs": self.created_at_ms,
            "updatedAtMs": self.updated_at_ms,
        })
    }
}

struct JobStore {
    jobs: HashMap<String, JobRecord>,
    order: VecDeque<String>,
}

/// 引擎持有者：数据目录 + 共享的 RelayDeployer（含 EdgePreferredIpManager），
/// 保证同一进程内多个作业共享存储锁与 HTTP 客户端。
struct Engine {
    data_dir: Option<PathBuf>,
    deployer: OnceLock<Result<Arc<RelayDeployer>, String>>,
}

impl Engine {
    fn new(data_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            deployer: OnceLock::new(),
        }
    }

    /// 兼容老用户数据：`<data_dir>/relay-secrets/`。
    fn deployer(&self) -> Result<Arc<RelayDeployer>, String> {
        let Some(data_dir) = self.data_dir.as_ref() else {
            return Err(
                "宿主未注入数据目录（MHOP_DATA_DIR）；请确认插件已获授 native.data_dir 权限"
                    .to_string(),
            );
        };
        let cell = self.deployer.get_or_init(|| {
            RelayDeployer::new(data_dir.join("relay-secrets"))
                .map(Arc::new)
                .map_err(|e| e.to_string())
        });
        cell.clone()
    }
}

struct Jobs {
    store: Mutex<JobStore>,
    engine: Arc<Engine>,
    gate: Arc<Semaphore>,
    counter: AtomicU64,
}

impl Jobs {
    fn new(engine: Arc<Engine>) -> Arc<Self> {
        Arc::new(Self {
            store: Mutex::new(JobStore {
                jobs: HashMap::new(),
                order: VecDeque::new(),
            }),
            engine,
            gate: Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)),
            counter: AtomicU64::new(1),
        })
    }

    fn next_id(&self) -> String {
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        format!("job-{}-{seq}", now_ms())
    }

    fn prune(store: &mut JobStore) {
        let now = now_ms();
        let expired: Vec<String> = store
            .jobs
            .iter()
            .filter(|(_, job)| {
                job.state != JobState::Running && now.saturating_sub(job.updated_at_ms) > JOB_TTL_MS
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            store.jobs.remove(&id);
            store.order.retain(|item| item != &id);
        }
        while store.order.len() > MAX_JOBS {
            let Some(oldest) = store.order.pop_front() else {
                break;
            };
            if store
                .jobs
                .get(&oldest)
                .is_some_and(|job| job.state == JobState::Running)
            {
                store.order.push_back(oldest);
                break;
            }
            store.jobs.remove(&oldest);
        }
    }

    async fn start(self: &Arc<Self>, kind: String, payload: Value) -> Result<Value, String> {
        #[cfg(test)]
        let is_test_job = kind == TEST_SLEEP_JOB;
        #[cfg(not(test))]
        let is_test_job = false;
        if !JOB_KINDS.contains(&kind.as_str()) && !is_test_job {
            return Err(format!("未知作业类型：{kind}"));
        }
        if !payload.is_object() {
            return Err("payload 必须是 JSON 对象".into());
        }
        let id = self.next_id();
        let now = now_ms();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut store = self.store.lock().await;
            Self::prune(&mut store);
            store.jobs.insert(
                id.clone(),
                JobRecord {
                    id: id.clone(),
                    kind: kind.clone(),
                    state: JobState::Running,
                    progress: "queued".into(),
                    result: None,
                    error: None,
                    created_at_ms: now,
                    updated_at_ms: now,
                    cancel: Some(cancel_tx),
                },
            );
            store.order.push_back(id.clone());
        }
        let jobs = self.clone();
        let job_id = id.clone();
        let job_kind = kind.clone();
        tokio::spawn(async move {
            jobs.run(job_id, job_kind, payload, cancel_rx).await;
        });
        Ok(json!({ "jobId": id, "kind": kind, "state": "running" }))
    }

    async fn run(
        self: Arc<Self>,
        id: String,
        kind: String,
        payload: Value,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        // 并发闸门：等许可时也可被取消。
        let permit = tokio::select! {
            permit = self.gate.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => {
                    self.finish(&id, JobState::Failed, None, Some(json!({"code":"internal","message":"作业闸门已关闭"}))).await;
                    return;
                }
            },
            _ = wait_cancel(&mut cancel_rx) => {
                self.finish(&id, JobState::Cancelled, None, None).await;
                return;
            }
        };
        self.set_progress(&id, "running").await;
        let fut = execute_job(&self.engine, &kind, payload, &self, &id);
        tokio::select! {
            outcome = fut => match outcome {
                Ok(result) => self.finish(&id, JobState::Succeeded, Some(result), None).await,
                Err((code, message)) => self.finish(&id, JobState::Failed, None, Some(json!({"code": code, "message": message}))).await,
            },
            _ = wait_cancel(&mut cancel_rx) => {
                self.finish(&id, JobState::Cancelled, None, None).await;
            }
        }
        drop(permit);
    }

    async fn set_progress(&self, id: &str, progress: &str) {
        let mut store = self.store.lock().await;
        if let Some(job) = store.jobs.get_mut(id) {
            job.progress = progress.to_string();
            job.updated_at_ms = now_ms();
        }
    }

    async fn finish(&self, id: &str, state: JobState, result: Option<Value>, error: Option<Value>) {
        let mut store = self.store.lock().await;
        if let Some(job) = store.jobs.get_mut(id) {
            job.state = state;
            job.result = result;
            job.error = error;
            job.cancel = None;
            job.progress = match state {
                JobState::Succeeded => "done".into(),
                JobState::Failed => "failed".into(),
                JobState::Cancelled => "cancelled".into(),
                JobState::Running => "running".into(),
            };
            job.updated_at_ms = now_ms();
        }
        Self::prune(&mut store);
    }

    async fn status(&self, id: &str) -> Option<Value> {
        let store = self.store.lock().await;
        store.jobs.get(id).map(JobRecord::detail)
    }

    async fn cancel(&self, id: &str) -> Value {
        let mut store = self.store.lock().await;
        let Some(job) = store.jobs.get_mut(id) else {
            return json!({ "jobId": id, "cancelled": false, "reason": "not_found" });
        };
        if job.state != JobState::Running {
            return json!({
                "jobId": id,
                "cancelled": false,
                "state": job.state.as_str(),
                "reason": "not_running",
            });
        }
        if let Some(tx) = job.cancel.as_ref() {
            let _ = tx.send(true);
        }
        job.progress = "cancelling".into();
        job.updated_at_ms = now_ms();
        json!({ "jobId": id, "cancelled": true, "state": "running" })
    }

    async fn list(&self) -> Value {
        let store = self.store.lock().await;
        let jobs: Vec<Value> = store
            .order
            .iter()
            .rev()
            .filter_map(|id| store.jobs.get(id).map(JobRecord::summary))
            .take(32)
            .collect();
        json!({ "jobs": jobs })
    }
}

/// 等待取消信号；通道关闭（作业已结束）时也返回。
async fn wait_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

type JobError = (String, String);

fn bad_request(message: impl Into<String>) -> JobError {
    ("bad_request".to_string(), message.into())
}

fn internal(message: impl Into<String>) -> JobError {
    ("internal".to_string(), message.into())
}

fn engine_error(err: mhop_relay_contract::RelayDeployError) -> JobError {
    use mhop_relay_contract::RelayDeployError as E;
    match err {
        E::BadRequest(m) => ("bad_request".into(), m),
        E::Upstream(m) => ("upstream".into(), m),
        E::Unavailable(m) => ("unavailable".into(), m),
        E::Internal(m) => ("internal".into(), m),
    }
}

fn parse_payload<T: serde::de::DeserializeOwned>(payload: &Value) -> Result<T, JobError> {
    serde_json::from_value(payload.clone())
        .map_err(|e| bad_request(format!("payload 字段非法：{e}")))
}

fn require_str(payload: &Value, key: &str) -> Result<String, JobError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .ok_or_else(|| bad_request(format!("缺少必填字段 {key}")))
}

async fn execute_job(
    engine: &Arc<Engine>,
    kind: &str,
    payload: Value,
    jobs: &Arc<Jobs>,
    id: &str,
) -> Result<Value, JobError> {
    #[cfg(test)]
    if kind == TEST_SLEEP_JOB {
        let ms = payload.get("ms").and_then(Value::as_u64).unwrap_or(1000);
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        return Ok(json!({ "sleptMs": ms }));
    }
    match kind {
        "parse_output" => {
            let output = require_str(&payload, "output")?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            let parsed = deployer.parse_deploy_output(&output);
            serde_json::to_value(parsed).map_err(|e| internal(e.to_string()))
        }
        "self_hosted_prepare" => {
            jobs.set_progress(id, "generating command").await;
            let request: SelfHostedDeployRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .prepare_self_hosted(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "cf_deploy" => {
            jobs.set_progress(id, "deploying cloudflare relay").await;
            let request: CloudflareDeployRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .deploy_cloudflare(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "cf_rollback" => {
            jobs.set_progress(id, "rolling back worker").await;
            let request: CloudflareRollbackRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .rollback_cloudflare(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "cf_instances" => {
            let request: RelayInstancesRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .list_cloudflare_instances(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "cf_accounts_list" => {
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .list_cloudflare_accounts()
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "cf_account_save" => {
            jobs.set_progress(id, "validating cloudflare account").await;
            let request: SaveCloudflareAccountRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .save_cloudflare_account(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "cf_account_sync" => {
            let account_ref = require_str(&payload, "accountRef")?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .sync_cloudflare_account(&account_ref)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "cf_account_delete" => {
            let account_ref = require_str(&payload, "accountRef")?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .delete_cloudflare_account(&account_ref)
                .await
                .map_err(engine_error)
                .map(|_| json!({ "ok": true }))
        }
        "cf_worker_delete" => {
            jobs.set_progress(id, "deleting worker").await;
            let request: CloudflareDeleteWorkerRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .delete_cloudflare_worker(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "registry_list" => {
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .list_saved_relays()
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "registry_save_self_hosted" => {
            let request: SaveSelfHostedRelayRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .save_self_hosted_relay(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "registry_delete" => {
            let record_id = require_str(&payload, "recordId")?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .delete_saved_relay(&record_id)
                .await
                .map_err(engine_error)
                .map(|_| json!({ "ok": true }))
        }
        "edge_sources" => {
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            let sources = deployer.list_edge_ip_sources();
            serde_json::to_value(sources).map_err(|e| internal(e.to_string()))
        }
        "edge_get" => {
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .get_edge_preferred_ips()
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "edge_probe" => {
            jobs.set_progress(id, "probing edge ips").await;
            let request: EdgePreferredIpProbeRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .probe_edge_preferred_ips(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "edge_policy_update" => {
            let request: EdgePreferredIpPolicyUpdateRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .update_edge_preferred_ip_policy(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "edge_upsert" => {
            let request: EdgePreferredIpEntryUpsertRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .upsert_edge_preferred_ip_entry(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "edge_delete" => {
            let ip = require_str(&payload, "ip")?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .delete_edge_preferred_ip_entry(&ip)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        "edge_clear" => {
            let request: EdgePreferredIpClearRequest = parse_payload(&payload)?;
            let deployer = engine.deployer().map_err(|m| ("unavailable".into(), m))?;
            deployer
                .clear_edge_preferred_ips(request)
                .await
                .map_err(engine_error)
                .and_then(|v| serde_json::to_value(v).map_err(|e| internal(e.to_string())))
        }
        other => Err(bad_request(format!("未知作业类型：{other}"))),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "job_start",
                "description": "启动异步作业（Cloudflare 部署/回滚/实例/账号、VPS 命令、注册表、88 源优选探测与压测）；毫秒级返回 jobId",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": JOB_KINDS },
                        "payload": { "type": "object" }
                    },
                    "required": ["kind"]
                }
            },
            {
                "name": "job_status",
                "description": "查询作业状态、进度与结果",
                "inputSchema": {
                    "type": "object",
                    "properties": { "jobId": { "type": "string" } },
                    "required": ["jobId"]
                }
            },
            {
                "name": "job_cancel",
                "description": "取消运行中的作业",
                "inputSchema": {
                    "type": "object",
                    "properties": { "jobId": { "type": "string" } },
                    "required": ["jobId"]
                }
            },
            {
                "name": "job_list",
                "description": "列出最近的作业摘要",
                "inputSchema": { "type": "object", "properties": {} }
            }
        ]
    })
}

async fn handle_tools_call(
    jobs: &Arc<Jobs>,
    name: &str,
    arguments: &Value,
) -> Result<Value, String> {
    let args = if arguments.is_object() {
        arguments.clone()
    } else {
        json!({})
    };
    match name {
        "job_start" => {
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "job_start 缺少 kind".to_string())?;
            let payload = args.get("payload").cloned().unwrap_or_else(|| json!({}));
            jobs.start(kind.to_string(), payload).await
        }
        "job_status" => {
            let id = args
                .get("jobId")
                .and_then(Value::as_str)
                .ok_or_else(|| "job_status 缺少 jobId".to_string())?;
            jobs.status(id)
                .await
                .ok_or_else(|| format!("作业不存在：{id}"))
        }
        "job_cancel" => {
            let id = args
                .get("jobId")
                .and_then(Value::as_str)
                .ok_or_else(|| "job_cancel 缺少 jobId".to_string())?;
            Ok(jobs.cancel(id).await)
        }
        "job_list" => Ok(jobs.list().await),
        other => Err(format!("未知工具：{other}")),
    }
}

fn respond(id: &Value, outcome: Result<Value, String>) -> Value {
    match outcome {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(message) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": message }
        }),
    }
}

async fn run_native() -> Result<(), String> {
    let data_dir = std::env::var("MHOP_DATA_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let engine = Arc::new(Engine::new(data_dir));
    let jobs = Jobs::new(engine);

    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut stdout = tokio::io::stdout();
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(id) = request.get("id").cloned() else {
            continue;
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        let response = match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                if requested != 1 {
                    respond(
                        &id,
                        Err(format!(
                            "unsupported protocolVersion {requested}; host expects 1"
                        )),
                    )
                } else {
                    respond(
                        &id,
                        Ok(json!({
                            "protocolVersion": 1,
                            "serverInfo": {
                                "name": "mobihop-relay-deploy",
                                "version": env!("CARGO_PKG_VERSION")
                            },
                            "capabilities": { "tools": true, "asyncJobs": true }
                        })),
                    )
                }
            }
            "ping" => respond(&id, Ok(json!({ "ok": true }))),
            "tools/list" => respond(&id, Ok(tools_list())),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let outcome = handle_tools_call(&jobs, &name, &arguments).await;
                respond(&id, outcome)
            }
            _ => respond(&id, Err(format!("未知方法：{method}"))),
        };
        let mut text = serde_json::to_string(&response).map_err(|e| e.to_string())?;
        text.push('\n');
        stdout
            .write_all(text.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stdout.flush().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run_native().await {
        eprintln!("mobihop-relay-deploy companion fatal: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn job_start_returns_fast_and_status_polls_to_completion() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started = jobs
            .start(
                "parse_output".into(),
                json!({ "output": "MOBIHOP_RELAY_ADDR=203.0.113.10:52018" }),
            )
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        assert_eq!(started["state"], "running");
        let mut last = Value::Null;
        for _ in 0..200 {
            last = jobs.status(&id).await.unwrap();
            if last["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // 无数据目录时 parse_output 依赖 deployer → 明确失败（不伪造成功）。
        assert_eq!(last["state"], "failed", "{last}");
        assert_eq!(last["error"]["code"], "unavailable", "{last}");
    }

    #[tokio::test]
    async fn unknown_job_kind_and_missing_fields_are_rejected() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        assert!(jobs.start("nope".into(), json!({})).await.is_err());
        assert!(jobs.start("cf_deploy".into(), json!([1, 2])).await.is_err());
        let started = jobs.start("edge_probe".into(), json!({})).await.unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        let mut last = Value::Null;
        for _ in 0..200 {
            last = jobs.status(&id).await.unwrap();
            if last["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(last["state"], "failed");
        assert_eq!(last["error"]["code"], "unavailable");
    }

    #[tokio::test]
    async fn cancel_marks_running_job_cancelled_and_keeps_finished_jobs() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started = jobs
            .start("edge_probe".into(), json!({ "confirm": true }))
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        let cancelled = jobs.cancel(&id).await;
        assert_eq!(cancelled["jobId"], id.as_str());
        let mut last = Value::Null;
        for _ in 0..200 {
            last = jobs.status(&id).await.unwrap();
            if last["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            matches!(last["state"].as_str(), Some("cancelled") | Some("failed")),
            "{last}"
        );
        // 已结束的作业不可再取消。
        let again = jobs.cancel(&id).await;
        assert_eq!(again["cancelled"], false);
    }

    /// 老用户 `<data_dir>/relay-secrets/` 必须平滑可读：Companion 从
    /// `MHOP_DATA_DIR`（宿主注入）推导出 relay-secrets，读回既有账号、注册表与优选清单。
    #[tokio::test]
    async fn legacy_relay_secrets_data_is_readable_via_data_dir() {
        let dir = std::env::temp_dir().join(format!(
            "mh-relay-deploy-legacy-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let secrets = dir.join("relay-secrets");
        std::fs::create_dir_all(&secrets).unwrap();
        std::fs::write(
            secrets.join("relay-accounts.json"),
            json!([{
                "id": "cf-0123456789ab",
                "label": "老账号",
                "account_id": "0123456789abcdef0123456789abcdef",
                "api_token": "legacy-secret-token",
                "zones": [{"id": "z1", "name": "example.com"}],
                "last_synced_at_ms": 1_700_000_000_000u64
            }])
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            secrets.join("relay-registry.json"),
            json!([{
                "id": "rec-1",
                "kind": "selfHosted",
                "name": "老 VPS",
                "addr": "203.0.113.10:52018",
                "blind": true,
                "node_id": "12dbe03aa9b73434",
                "domains": [],
                "has_monitor_db": false,
                "monitor_secret_available": false,
                "updated_at_ms": 1_700_000_000_000u64
            }])
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            secrets.join("edge-preferred-ips.json"),
            json!({
                "version": 1,
                "updated_at_ms": 1_700_000_000_000u64,
                "policy": {"max_entries": 20, "overwrite_rule": "mergeFastest"},
                "entries": [{
                    "ip": "104.16.1.1",
                    "port": 443,
                    "colo": "HKG",
                    "tcp_ms": 20,
                    "http_ms": 30,
                    "source": "manual",
                    "pinned": true,
                    "tested_at_ms": 1_700_000_000_000u64
                }]
            })
            .to_string(),
        )
        .unwrap();

        let engine = Arc::new(Engine::new(Some(dir.clone())));
        let deployer = engine.deployer().expect("应能从数据目录初始化部署器");
        let accounts = deployer.list_cloudflare_accounts().await.unwrap();
        assert_eq!(accounts.len(), 1, "老账号必须可读");
        assert_eq!(accounts[0].label, "老账号");
        assert_eq!(accounts[0].zones[0].name, "example.com");
        // 令牌不回显：摘要里的 token 字段是掩码，不含明文。
        let summary = serde_json::to_string(&accounts[0]).unwrap();
        assert!(!summary.contains("legacy-secret-token"), "{summary}");

        let records = deployer.list_saved_relays().await.unwrap();
        assert_eq!(records.len(), 1, "老注册表必须可读");
        assert_eq!(records[0].name, "老 VPS");
        assert_eq!(records[0].addr, "203.0.113.10:52018");

        let store = deployer.get_edge_preferred_ips().await.unwrap();
        assert_eq!(store.entries.len(), 1, "老优选清单必须可读");
        assert_eq!(store.entries[0].ip, "104.16.1.1");
        assert!(store.entries[0].pinned);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 未注入数据目录（未获授 native.data_dir）时，部署类作业必须明确失败，不伪造成功。
    #[tokio::test]
    async fn jobs_fail_clearly_without_data_dir() {
        let engine = Arc::new(Engine::new(None));
        assert!(engine.deployer().is_err());
        let jobs = Jobs::new(engine);
        let started = jobs
            .start("cf_accounts_list".into(), json!({}))
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        let mut last = Value::Null;
        for _ in 0..200 {
            last = jobs.status(&id).await.unwrap();
            if last["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(last["state"], "failed", "{last}");
        assert_eq!(last["error"]["code"], "unavailable", "{last}");
        assert!(last["result"].is_null());
    }

    /// Phase 3 验收：耗时远超宿主 5 秒超时的作业，启动必须毫秒级返回，且后续 RPC 不被阻塞；
    /// 轮询到完成能拿到结果（对应「30s+ 的部署与测速不触发 Companion 5s 超时断连」）。
    #[tokio::test]
    async fn long_running_job_does_not_block_rpc_or_time_out() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started = std::time::Instant::now();
        let started_job = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 1200 }))
            .await
            .unwrap();
        let start_elapsed = started.elapsed();
        assert!(
            start_elapsed < std::time::Duration::from_millis(500),
            "job_start 必须立即返回（实际 {start_elapsed:?}），不能等作业完成"
        );
        let id = started_job["jobId"].as_str().unwrap().to_string();

        // 作业运行期间，其它 RPC（job_list / job_status）必须立即响应，不被长作业阻塞。
        let probe = std::time::Instant::now();
        let list = jobs.list().await;
        assert!(probe.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(list["jobs"].as_array().unwrap().len(), 1);
        let mid = jobs.status(&id).await.unwrap();
        assert_eq!(mid["state"], "running", "{mid}");

        let mut last = Value::Null;
        for _ in 0..400 {
            last = jobs.status(&id).await.unwrap();
            if last["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(last["state"], "succeeded", "{last}");
        assert_eq!(last["result"]["sleptMs"], 1200);
        assert!(started.elapsed() >= std::time::Duration::from_millis(1000));
    }

    /// 取消运行中的长作业：不等待作业自然结束，状态尽快收敛为 cancelled。
    #[tokio::test]
    async fn cancelling_long_job_returns_quickly() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 5000 }))
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let cancel_at = std::time::Instant::now();
        let cancelled = jobs.cancel(&id).await;
        assert_eq!(cancelled["cancelled"], true);
        let mut last = Value::Null;
        for _ in 0..300 {
            last = jobs.status(&id).await.unwrap();
            if last["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(last["state"], "cancelled", "{last}");
        assert!(
            cancel_at.elapsed() < std::time::Duration::from_millis(1500),
            "取消必须尽快生效（实际 {:?}）",
            cancel_at.elapsed()
        );
    }

    /// Phase 3 验收（真实越过宿主 5 秒超时）：单次作业耗时 5.5 秒，`job_start` 仍毫秒级返回，
    /// 期间其它 RPC 不被阻塞，轮询最终拿到成功结果——对应「30s+ 的部署与测速不触发 5s 断连」。
    #[tokio::test]
    async fn job_exceeding_host_five_second_timeout_still_succeeds() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started_at = std::time::Instant::now();
        let started = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 5500 }))
            .await
            .unwrap();
        assert!(
            started_at.elapsed() < std::time::Duration::from_millis(500),
            "job_start 必须立即返回（宿主 5s 超时只约束单次 RPC）"
        );
        let id = started["jobId"].as_str().unwrap().to_string();
        // 跨过 5 秒门槛后，作业仍在运行且其它 RPC 正常响应。
        tokio::time::sleep(std::time::Duration::from_millis(5100)).await;
        let mid = jobs.status(&id).await.unwrap();
        assert_eq!(mid["state"], "running", "{mid}");
        let list = jobs.list().await;
        assert_eq!(list["jobs"][0]["jobId"], id.as_str());

        let mut last = Value::Null;
        for _ in 0..400 {
            last = jobs.status(&id).await.unwrap();
            if last["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(last["state"], "succeeded", "{last}");
        assert_eq!(last["result"]["sleptMs"], 5500);
    }
}
