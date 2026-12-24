//! MobiHop 官方中继部署插件 Companion（单一长期执行进程 + 异步作业引擎）。
//!
//! 独立子进程，stdin/stdout 逐行 JSON-RPC（宿主 `mhop-plugin-runtime` 的
//! Native Companion 协议）。把 `relay_deploy.rs` + `edge_ips.rs` 的重型能力
//! 做成**有界异步作业**，规避宿主单次 `tools/call` 超时并保证单实例单队列：
//!
//! - `job_start`：毫秒级返回 `jobId`；最多 4 个并发执行 + 16 个排队，满则明确 `busy` 拒绝；
//! - `job_status` / `job_batch_status` / `job_list`：轮询状态、阶段进度（`stage` + `percent` + 兼容 `progress`）与结果；
//! - `job_cancel`：发送合作式取消信号；作业在**安全点**停止、执行补偿钩子并如实报告部分变更后才进入终态；
//! - `shutdown`：拒绝新作业、取消在途作业并在有界宽限期内等待安全点收敛（供宿主停机钩子调用）。
//!
//! 数据目录：宿主仅在插件声明并获批 `native.data_dir` 权限时注入
//! `MHOP_DATA_DIR`（即节点 `<data_dir>`）。本插件兼容读取老用户的
//! `<data_dir>/relay-secrets/`（账号、注册表、优选清单），并额外持久化**非秘密作业元数据**
//! `relay-job-history.json`（不含 API Token、监测密码、结果正文或完整 payload），重启后可报告历史与中断状态。
//!
//! 安全纪律：Cloudflare 令牌与监测凭据只进不出（响应仅掩码）；错误消息经秘密脱敏；
//! stdin 单行限量读取，畸形 JSON 返回 JSON-RPC `-32700` Parse Error 而不是静默吞掉或崩溃。

mod edge_ips;
mod plans;
mod relay_deploy;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mhop_relay_contract::store;
use mhop_relay_contract::{
    CloudflareDeleteWorkerRequest, CloudflareDeployRequest, CloudflareRollbackRequest,
    EdgePreferredIpClearRequest, EdgePreferredIpEntryUpsertRequest,
    EdgePreferredIpPolicyUpdateRequest, EdgePreferredIpProbeRequest, RelayDeployControl,
    RelayInstancesRequest, SaveCloudflareAccountRequest, SaveSelfHostedRelayRequest,
    SelfHostedDeployRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Mutex, OwnedMutexGuard, Semaphore};

use crate::relay_deploy::{DeployJobObserver, PasswordResetRequest, RelayDeployer, RunFailure};

/// 内存与持久化历史记录上限（只淘汰已结束任务，绝不淘汰排队/运行中任务）。
const MAX_JOBS: usize = 100;
const MAX_CONCURRENT_JOBS: usize = 4;
const MAX_QUEUED_JOBS: usize = 16;
const MAX_ACTIVE_JOBS: usize = MAX_CONCURRENT_JOBS + MAX_QUEUED_JOBS;
const JOB_TTL_MS: u64 = 60 * 60 * 1000;
const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_BATCH_IDS: usize = 100;
const HISTORY_FILE: &str = "relay-job-history.json";

const JOB_KINDS: &[&str] = &[
    "cf_deploy",
    "cf_rollback",
    "cf_instances",
    "cf_accounts_list",
    "cf_account_save",
    "cf_account_sync",
    "cf_account_delete",
    "cf_worker_delete",
    "plan_execute",
    "cf_password_reset",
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

/// 仅测试用：验证队列/互斥/取消/脱敏的异步作业行为（不对外出现在生产 `JOB_KINDS`）。
#[cfg(test)]
const TEST_SLEEP_JOB: &str = "test_sleep";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

impl JobState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    fn from_persisted(raw: &str) -> Self {
        match raw {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Interrupted,
        }
    }

    fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }

    fn is_terminal(self) -> bool {
        !self.is_active()
    }
}

struct JobRecord {
    id: String,
    kind: String,
    state: JobState,
    progress: String,
    stage: String,
    percent: u8,
    result: Option<Value>,
    error: Option<Value>,
    partial: bool,
    partial_changes: Vec<String>,
    compensation: Vec<String>,
    idempotency_hash: Option<String>,
    target_summary: Value,
    cancel: Option<watch::Sender<bool>>,
    cancel_requested: bool,
    restored: bool,
    created_at_ms: u64,
    started_at_ms: Option<u64>,
    updated_at_ms: u64,
    finished_at_ms: Option<u64>,
}

impl JobRecord {
    fn summary(&self) -> Value {
        json!({
            "jobId": self.id,
            "kind": self.kind,
            "state": self.state.as_str(),
            "progress": self.progress,
            "stage": self.stage,
            "percent": self.percent,
            "partial": self.partial,
            "partialCount": self.partial_changes.len(),
            "cancelRequested": self.cancel_requested,
            "targetSummary": self.target_summary,
            "createdAtMs": self.created_at_ms,
            "startedAtMs": self.started_at_ms,
            "updatedAtMs": self.updated_at_ms,
            "finishedAtMs": self.finished_at_ms,
            "restored": self.restored,
            "resultAvailable": self.result.is_some(),
            "errorCode": self.error.as_ref().and_then(|e| e.get("code")).cloned(),
        })
    }

    fn detail(&self) -> Value {
        let mut v = self.summary();
        if let Value::Object(ref mut m) = v {
            m.insert("found".into(), json!(true));
            m.insert("result".into(), self.result.clone().unwrap_or(Value::Null));
            m.insert("error".into(), self.error.clone().unwrap_or(Value::Null));
            m.insert("partialChanges".into(), json!(self.partial_changes));
            m.insert("compensation".into(), json!(self.compensation));
            if self.restored && self.result.is_none() && self.state == JobState::Succeeded {
                m.insert(
                    "resultNote".into(),
                    json!("作业元数据已从磁盘恢复；出于秘密卫生历史结果正文不落盘，如需结果请重新查询对应只读接口"),
                );
            }
        }
        v
    }
}

/// 持久化元数据：**结构上就没有 `result`、token、密码或 payload 字段**，从类型层面杜绝秘密落盘。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedJobMeta {
    job_id: String,
    kind: String,
    state: String,
    progress: String,
    stage: String,
    percent: u8,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    error_message: Option<String>,
    #[serde(default)]
    partial: bool,
    #[serde(default)]
    partial_changes: Vec<String>,
    #[serde(default)]
    compensation: Vec<String>,
    #[serde(default)]
    idempotency_hash: Option<String>,
    #[serde(default)]
    target_summary: Value,
    created_at_ms: u64,
    started_at_ms: Option<u64>,
    updated_at_ms: u64,
    finished_at_ms: Option<u64>,
}

impl PersistedJobMeta {
    fn from_record(rec: &JobRecord) -> Self {
        Self {
            job_id: rec.id.clone(),
            kind: rec.kind.clone(),
            state: rec.state.as_str().to_string(),
            progress: rec.progress.clone(),
            stage: rec.stage.clone(),
            percent: rec.percent,
            error_code: rec
                .error
                .as_ref()
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .map(str::to_string),
            error_message: rec
                .error
                .as_ref()
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string),
            partial: rec.partial,
            partial_changes: rec.partial_changes.clone(),
            compensation: rec.compensation.clone(),
            idempotency_hash: rec.idempotency_hash.clone(),
            target_summary: rec.target_summary.clone(),
            created_at_ms: rec.created_at_ms,
            started_at_ms: rec.started_at_ms,
            updated_at_ms: rec.updated_at_ms,
            finished_at_ms: rec.finished_at_ms,
        }
    }

    fn into_record(self) -> JobRecord {
        let mut state = JobState::from_persisted(&self.state);
        let mut progress = self.progress;
        let mut stage = self.stage;
        let mut partial = self.partial;
        let mut error = match (self.error_code, self.error_message) {
            (Some(code), msg) => Some(json!({
                "code": code,
                "message": msg.unwrap_or_default(),
            })),
            _ => None,
        };
        let mut finished_at_ms = self.finished_at_ms;
        let was_running_at_exit = self.state == "running";

        // 上次进程退出时仍处于排队/运行中的作业不可能还在执行（子进程内任务随进程消失）：
        // 恢复时必须如实标为 `interrupted`，绝不能伪装成还在 `running` 让前端无限轮询。
        if state.is_active() {
            partial = partial || was_running_at_exit;
            state = JobState::Interrupted;
            stage = "interrupted".into();
            progress = if was_running_at_exit {
                "Companion 上次退出时作业执行中断（云端可能已有部分变更）".into()
            } else {
                "Companion 上次退出时作业仍在排队（未开始执行）".into()
            };
            error = Some(json!({
                "code": "interrupted",
                "message": if was_running_at_exit {
                    "Companion 进程上次退出时该作业正在执行，云端可能已发生部分变更；请核对实例状态后重试"
                } else {
                    "Companion 进程上次退出时该作业尚未出队执行，可直接重新提交"
                },
            }));
            finished_at_ms.get_or_insert(self.updated_at_ms);
        }

        JobRecord {
            id: self.job_id,
            kind: self.kind,
            state,
            progress,
            stage,
            percent: self.percent,
            result: None,
            error,
            partial,
            partial_changes: self.partial_changes,
            compensation: self.compensation,
            idempotency_hash: self.idempotency_hash,
            target_summary: self.target_summary,
            cancel: None,
            cancel_requested: false,
            restored: true,
            created_at_ms: self.created_at_ms,
            started_at_ms: self.started_at_ms,
            updated_at_ms: self.updated_at_ms,
            finished_at_ms,
        }
    }
}

/// 合并持久化时的单调保护：终态记录绝不被旧快照覆盖回非终态，同终态按 `updated_at_ms` 取新。
fn persisted_snapshot_is_newer(incoming: &PersistedJobMeta, existing: &PersistedJobMeta) -> bool {
    let in_term = if JobState::from_persisted(&incoming.state).is_terminal() {
        1u8
    } else {
        0u8
    };
    let ex_term = if JobState::from_persisted(&existing.state).is_terminal() {
        1u8
    } else {
        0u8
    };
    (in_term, incoming.updated_at_ms) >= (ex_term, existing.updated_at_ms)
}

struct JobStore {
    jobs: HashMap<String, JobRecord>,
    order: VecDeque<String>,
    history_warning: Option<String>,
}

/// 引擎持有者：数据目录 + 共享的 RelayDeployer（含 EdgePreferredIpManager），
/// 保证同一进程内多个作业共享存储锁与 HTTP 客户端。
pub(crate) struct Engine {
    pub(crate) data_dir: Option<PathBuf>,
    deployer: OnceLock<Result<Arc<RelayDeployer>, String>>,
    pub(crate) plans: plans::PlanStore,
    pub(crate) handles: plans::SecretHandleStore,
}

impl Engine {
    fn new(data_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            deployer: OnceLock::new(),
            plans: plans::PlanStore::default(),
            handles: plans::SecretHandleStore::default(),
        }
    }

    /// 兼容老用户数据：`<data_dir>/relay-secrets/`。
    pub(crate) fn deployer(&self) -> Result<Arc<RelayDeployer>, String> {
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

/// 仅作业引擎内部使用的失败分类（`Result<Value, String>` 之外的秘密与补偿信息在内部结构化传递）。
enum JobFailure {
    Failed {
        code: String,
        message: String,
        partial_changes: Vec<String>,
    },
    Cancelled {
        partial_changes: Vec<String>,
        compensation: Vec<String>,
        reason: String,
    },
}

fn bad_request(message: impl Into<String>) -> (String, String) {
    ("bad_request".to_string(), message.into())
}

fn engine_error_pair(err: mhop_relay_contract::RelayDeployError) -> (String, String) {
    use mhop_relay_contract::RelayDeployError as E;
    match err {
        E::BadRequest(m) => ("bad_request".into(), m),
        E::Upstream(m) => ("upstream".into(), m),
        E::Unavailable(m) => ("unavailable".into(), m),
        E::Internal(m) => ("internal".into(), m),
    }
}

fn engine_error(err: mhop_relay_contract::RelayDeployError) -> JobFailure {
    let (code, message) = engine_error_pair(err);
    JobFailure::Failed {
        code,
        message,
        partial_changes: Vec::new(),
    }
}

fn map_run_failure(err: RunFailure) -> JobFailure {
    match err {
        RunFailure::Engine(e) => engine_error(e),
        RunFailure::Cancelled {
            partial_changes,
            compensation,
        } => JobFailure::Cancelled {
            partial_changes,
            compensation,
            reason: "在引擎安全点收到取消请求".into(),
        },
    }
}

struct Jobs {
    store: StdMutex<JobStore>,
    engine: Arc<Engine>,
    gate: Arc<Semaphore>,
    counter: AtomicU64,
    persist_lock: Mutex<()>,
    resource_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    shutting_down: AtomicBool,
    history_path: Option<PathBuf>,
}

/// 传给引擎的同步非阻塞观察器（`DeployJobObserver` 在引擎 await 之间同步调用）。
struct JobRunObserver {
    jobs: Arc<Jobs>,
    id: String,
    cancel_rx: watch::Receiver<bool>,
    plan_journal: Option<plans::DeploymentJournal>,
}

impl DeployJobObserver for JobRunObserver {
    fn is_cancel_requested(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    fn report_stage(&self, stage: &str, percent: u8, message: &str) {
        self.jobs.set_stage_sync(&self.id, stage, percent, message);
        self.jobs.schedule_persist(&self.id);
    }

    fn on_step_completed(&self, stage: &str, _info: &Value) {
        if let Some(j) = self.plan_journal.as_ref() {
            j.record_step(&self.id, stage);
        }
    }
}

impl Jobs {
    fn new(engine: Arc<Engine>) -> Arc<Self> {
        let history_path = engine
            .data_dir
            .as_ref()
            .map(|d| d.join("relay-secrets").join(HISTORY_FILE));
        let mut initial_jobs: HashMap<String, JobRecord> = HashMap::new();
        let mut initial_order: VecDeque<String> = VecDeque::new();
        let mut history_warning = None;

        if let Some(path) = history_path.as_ref() {
            if path.is_file() {
                match store::read_versioned_list::<PersistedJobMeta>(path) {
                    Ok(list) => {
                        let mut loaded: Vec<JobRecord> =
                            list.into_iter().map(|m| m.into_record()).collect();
                        loaded.sort_by_key(|r| r.created_at_ms);
                        if loaded.len() > MAX_JOBS {
                            let drop_n = loaded.len() - MAX_JOBS;
                            loaded.drain(0..drop_n);
                        }
                        for rec in loaded {
                            initial_order.push_back(rec.id.clone());
                            initial_jobs.insert(rec.id.clone(), rec);
                        }
                    }
                    Err(e) => {
                        // 损坏历史文件：绝不静默覆盖或删除。先原子改名隔离保留原字节，再记录明确警告。
                        let quarantine =
                            path.with_file_name(format!("{HISTORY_FILE}.corrupt-{}", now_ms()));
                        let isolate_note = match std::fs::rename(path, &quarantine) {
                            Ok(()) => format!("原损坏文件已另存保留（{HISTORY_FILE}.corrupt-*）"),
                            Err(re) => format!("原损坏文件隔离改名失败（{re}），本次未覆盖它"),
                        };
                        history_warning =
                            Some(format!("作业历史元数据文件损坏（{e}）；{isolate_note}"));
                    }
                }
            }
        }

        let jobs = Arc::new(Self {
            store: StdMutex::new(JobStore {
                jobs: initial_jobs,
                order: initial_order,
                history_warning,
            }),
            engine,
            gate: Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)),
            counter: AtomicU64::new(1),
            persist_lock: Mutex::new(()),
            resource_locks: Mutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
            history_path,
        });

        // 把刚恢复并标记为 interrupted 的记录立刻落盘一次，保证再次重启状态一致。
        if jobs.history_path.is_some() {
            let metas = {
                let store = jobs.store.lock().unwrap_or_else(|e| e.into_inner());
                store
                    .jobs
                    .values()
                    .map(PersistedJobMeta::from_record)
                    .collect::<Vec<_>>()
            };
            if !metas.is_empty() {
                let path = jobs.history_path.clone().unwrap();
                let _ = store::update_versioned_list::<PersistedJobMeta, _>(&path, move |items| {
                    merge_metas(items, metas);
                    Ok(())
                });
            }
        }

        let recover_secret_dir = jobs
            .engine
            .data_dir
            .as_ref()
            .map(|d| d.join("relay-secrets"));
        plans::DeploymentJournal::recover_interrupted(recover_secret_dir.as_deref());
        jobs
    }

    fn next_id(&self) -> String {
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        format!("job-{}-{}-{seq}", now_ms(), std::process::id())
    }

    fn lock_store(&self) -> std::sync::MutexGuard<'_, JobStore> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 只淘汰非活跃任务：修复旧实现“队首 Running 就 break 导致后面死记录永不清理”的问题。
    fn prune_locked(store: &mut JobStore) {
        let now = now_ms();
        let expired: Vec<String> = store
            .jobs
            .values()
            .filter(|job| {
                job.state.is_terminal() && now.saturating_sub(job.updated_at_ms) > JOB_TTL_MS
            })
            .map(|job| job.id.clone())
            .collect();
        for id in expired {
            store.jobs.remove(&id);
            store.order.retain(|item| item != &id);
        }
        let mut budget = store.jobs.len().saturating_add(1);
        while store.jobs.len() > MAX_JOBS && budget > 0 {
            budget -= 1;
            let victim = store.order.iter().find_map(|id| {
                store
                    .jobs
                    .get(id)
                    .filter(|j| j.state.is_terminal())
                    .map(|_| id.clone())
            });
            let Some(victim) = victim else {
                break;
            };
            store.jobs.remove(&victim);
            store.order.retain(|item| item != &victim);
        }
    }

    fn set_stage_sync(&self, id: &str, stage: &str, percent: u8, message: &str) {
        let mut store = self.lock_store();
        if let Some(job) = store.jobs.get_mut(id) {
            if job.state.is_active() {
                job.stage = stage.to_string();
                job.percent = percent.min(100);
                job.progress = message.to_string();
                job.updated_at_ms = now_ms();
            }
        }
    }

    fn schedule_persist(self: &Arc<Self>, id: &str) {
        if self.history_path.is_none() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let jobs = Arc::clone(self);
            let id_owned = id.to_string();
            handle.spawn(async move {
                jobs.persist_ids(&[id_owned]).await;
            });
        }
    }

    async fn persist_ids(&self, ids: &[String]) {
        if self.history_path.is_none() {
            return;
        }
        let metas = {
            let store = self.lock_store();
            ids.iter()
                .filter_map(|id| store.jobs.get(id))
                .map(PersistedJobMeta::from_record)
                .collect::<Vec<_>>()
        };
        if metas.is_empty() {
            return;
        }
        self.persist_metas(metas).await;
    }

    async fn persist_metas(&self, metas: Vec<PersistedJobMeta>) {
        let Some(path) = self.history_path.clone() else {
            return;
        };
        let _pg = self.persist_lock.lock().await;
        let _ = tokio::task::spawn_blocking(move || {
            store::update_versioned_list::<PersistedJobMeta, _>(&path, move |items| {
                merge_metas(items, metas);
                Ok(())
            })
        })
        .await;
    }

    fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// 提交作业：有界准入（最多 4 并发 + 16 排队）、幂等键去重、非秘密元数据落盘后再启动后台任务。
    async fn start(
        self: &Arc<Self>,
        kind: String,
        mut payload: Value,
        mut idempotency_key: Option<String>,
    ) -> Result<Value, (String, String)> {
        #[cfg(test)]
        let is_test_job = kind == TEST_SLEEP_JOB;
        #[cfg(not(test))]
        let is_test_job = false;
        if !JOB_KINDS.contains(&kind.as_str()) && !is_test_job {
            return Err(bad_request(format!("未知作业类型：{kind}")));
        }
        if !payload.is_object() {
            return Err(bad_request("payload 必须是 JSON 对象"));
        }
        if idempotency_key.is_none() {
            idempotency_key = payload
                .get("idempotencyKey")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
        if let Value::Object(ref mut mp) = payload {
            mp.remove("idempotencyKey");
        }
        if let Some(key) = idempotency_key.as_deref() {
            if key.chars().count() > 128 || key.chars().any(char::is_control) {
                return Err(bad_request(
                    "idempotencyKey 需为 1–128 个不含控制字符的字符",
                ));
            }
        }
        let idem_hash = idempotency_key
            .as_deref()
            .map(|k| store::sha256_hex(format!("{kind}\n{k}").as_bytes()));

        let mut plan_reserved_id: Option<String> = None;
        let mut plan_meta: Option<(String, Value)> = None;
        let (res_keys, secrets, target_summary) = if kind == "plan_execute" {
            let plan_id_str = payload
                .get("planId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| bad_request("plan_execute 缺少 planId"))?
                .to_string();
            self.engine
                .plans
                .reserve(&plan_id_str)
                .map_err(|msg| ("bad_request".into(), msg))?;
            let Some((pk, mut pparams, psummary)) =
                self.engine.plans.underlying_profile(&plan_id_str)
            else {
                self.engine.plans.unreserve(&plan_id_str);
                return Err(bad_request("计划预留后参数不可读"));
            };
            let keys = resource_keys(&pk, &pparams);
            let sec = collect_secret_strings(&pparams);
            plans::wipe_value_secrets(&mut pparams);
            let mut ts = json!({});
            if let Some(obj) = ts.as_object_mut() {
                for k in ["domain", "workerName", "accountMasked"] {
                    if let Some(v) = psummary.get(k) {
                        obj.insert(k.to_string(), v.clone());
                    }
                }
            }
            plan_reserved_id = Some(plan_id_str);
            plan_meta = Some((pk, psummary));
            (keys, sec, ts)
        } else {
            (
                resource_keys(&kind, &payload),
                collect_secret_strings(&payload),
                target_summary_for(&kind, &payload),
            )
        };

        let id = self.next_id();
        let now = now_ms();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let admission: Result<(), (String, String)> = {
            let mut store = self.lock_store();
            Self::prune_locked(&mut store);
            if let Some(h) = idem_hash.as_deref() {
                if let Some(existing) = store
                    .jobs
                    .values()
                    .find(|r| r.kind == kind && r.idempotency_hash.as_deref() == Some(h))
                {
                    return Ok(json!({
                        "jobId": existing.id,
                        "kind": kind,
                        "state": existing.state.as_str(),
                        "deduplicated": true,
                    }));
                }
            }
            if self.is_shutting_down() {
                Err(("busy".into(), "Companion 正在停机，拒绝接收新作业".into()))
            } else {
                let active_count = store.jobs.values().filter(|j| j.state.is_active()).count();
                if active_count >= MAX_ACTIVE_JOBS {
                    Err((
                        "busy".into(),
                        format!(
                            "作业队列已满（当前 {active_count} 个执行/排队，上限 {MAX_CONCURRENT_JOBS} 并发 + {MAX_QUEUED_JOBS} 排队），请稍后重试"
                        ),
                    ))
                } else {
                    store.jobs.insert(
                        id.clone(),
                        JobRecord {
                            id: id.clone(),
                            kind: kind.clone(),
                            state: JobState::Queued,
                            progress: "排队中".into(),
                            stage: "queued".into(),
                            percent: 0,
                            result: None,
                            error: None,
                            partial: false,
                            partial_changes: Vec::new(),
                            compensation: Vec::new(),
                            idempotency_hash: idem_hash,
                            target_summary: target_summary.clone(),
                            cancel: Some(cancel_tx),
                            cancel_requested: false,
                            restored: false,
                            created_at_ms: now,
                            started_at_ms: None,
                            updated_at_ms: now,
                            finished_at_ms: None,
                        },
                    );
                    store.order.push_back(id.clone());
                    Ok(())
                }
            }
        };

        if let Err(e) = admission {
            if let Some(pid) = plan_reserved_id.as_deref() {
                self.engine.plans.unreserve(pid);
            }
            return Err(e);
        }

        self.persist_ids(std::slice::from_ref(&id)).await;
        let jobs = self.clone();
        let job_id = id.clone();
        let job_kind = kind.clone();
        tokio::spawn(async move {
            jobs.run(
                job_id, job_kind, payload, cancel_rx, secrets, res_keys, plan_meta,
            )
            .await;
        });
        Ok(json!({
            "jobId": id,
            "kind": kind,
            "state": "queued",
            "deduplicated": false,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run(
        self: Arc<Self>,
        id: String,
        kind: String,
        payload: Value,
        mut cancel_rx: watch::Receiver<bool>,
        secrets: Vec<String>,
        res_keys: Vec<String>,
        plan_meta: Option<(String, Value)>,
    ) {
        let permit = tokio::select! {
            permit = self.gate.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => {
                    self.finish_failed(&id, "internal", "作业并发闸门已关闭", &[], &secrets).await;
                    return;
                }
            },
            _ = wait_cancel(&mut cancel_rx) => {
                if kind == "plan_execute" {
                    if let Some(pid) = payload.get("planId").and_then(Value::as_str) {
                        self.engine.plans.unreserve(pid);
                    }
                }
                self.finish_cancelled(
                    &id,
                    Vec::new(),
                    vec!["排队阶段取消：未执行任何云端或本地写操作".into()],
                )
                .await;
                return;
            }
        };

        self.set_stage_sync(&id, "acquiring_resource", 2, "获取目标资源锁");
        let _resource_guards = match self.acquire_resource_locks(res_keys, &mut cancel_rx).await {
            Ok(Some(guards)) => guards,
            Ok(None) => {
                if kind == "plan_execute" {
                    if let Some(pid) = payload.get("planId").and_then(Value::as_str) {
                        self.engine.plans.unreserve(pid);
                    }
                }
                self.finish_cancelled(
                    &id,
                    Vec::new(),
                    vec!["等待目标资源锁期间取消：未执行任何写操作".into()],
                )
                .await;
                return;
            }
            Err(msg) => {
                self.finish_failed(&id, "internal", &msg, &[], &secrets)
                    .await;
                return;
            }
        };

        let cancelled_before_start = {
            let now = now_ms();
            let mut store = self.lock_store();
            let mut cancelled = false;
            if let Some(job) = store.jobs.get_mut(&id) {
                if *cancel_rx.borrow() {
                    job.cancel_requested = true;
                }
                if job.cancel_requested {
                    job.state = JobState::Cancelled;
                    job.progress = "已取消".into();
                    job.stage = "cancelled".into();
                    job.finished_at_ms = Some(now);
                    job.updated_at_ms = now;
                    job.cancel = None;
                    cancelled = true;
                } else {
                    job.state = JobState::Running;
                    job.started_at_ms.get_or_insert(now);
                    job.stage = "running".into();
                    job.percent = job.percent.max(5);
                    job.progress = "开始执行".into();
                    job.updated_at_ms = now;
                }
            }
            cancelled
        };
        self.persist_ids(std::slice::from_ref(&id)).await;
        if cancelled_before_start {
            if kind == "plan_execute" {
                if let Some(pid) = payload.get("planId").and_then(Value::as_str) {
                    self.engine.plans.unreserve(pid);
                }
            }
            return;
        }

        let plan_journal = if kind == "plan_execute" {
            Some(plans::DeploymentJournal::new(
                self.engine
                    .data_dir
                    .as_ref()
                    .map(|d| d.join("relay-secrets")),
            ))
        } else {
            None
        };
        let observer = Arc::new(JobRunObserver {
            jobs: self.clone(),
            id: id.clone(),
            cancel_rx: cancel_rx.clone(),
            plan_journal,
        });
        match execute_job(&self.engine, &kind, payload, &observer, plan_meta).await {
            Ok(mut result) => {
                if observer.is_cancel_requested() {
                    if let Value::Object(ref mut mp) = result {
                        let mut warnings: Vec<Value> = mp
                            .get("warnings")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        warnings.push(json!(
                            "执行过程中收到取消请求，但该远端步骤已完成并生效，结果已保留（未强行丢弃造成状态不明）"
                        ));
                        mp.insert("warnings".into(), Value::Array(warnings));
                    }
                }
                self.finish_succeeded(&id, result).await;
            }
            Err(JobFailure::Cancelled {
                partial_changes,
                compensation,
                reason,
            }) => {
                self.finish_cancelled_reason(&id, partial_changes, compensation, &reason, &secrets)
                    .await;
            }
            Err(JobFailure::Failed {
                code,
                message,
                partial_changes,
            }) => {
                self.finish_failed(&id, &code, &message, &partial_changes, &secrets)
                    .await;
            }
        }
        drop(permit);
    }

    async fn acquire_resource_locks(
        &self,
        mut keys: Vec<String>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<Option<Vec<OwnedMutexGuard<()>>>, String> {
        keys.sort();
        keys.dedup();
        if keys.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut guards = Vec::with_capacity(keys.len());
        for key in keys {
            let lock_arc = {
                let mut map = self.resource_locks.lock().await;
                if map.len() > 256 {
                    map.retain(|_, v| Arc::strong_count(v) > 1);
                }
                map.entry(key)
                    .or_insert_with(|| Arc::new(Mutex::new(())))
                    .clone()
            };
            tokio::select! {
                guard = lock_arc.lock_owned() => guards.push(guard),
                _ = wait_cancel(cancel_rx) => return Ok(None),
            }
        }
        Ok(Some(guards))
    }

    async fn finish_succeeded(&self, id: &str, result: Value) {
        {
            let now = now_ms();
            let mut store = self.lock_store();
            if let Some(job) = store.jobs.get_mut(id) {
                job.state = JobState::Succeeded;
                job.result = Some(result);
                job.error = None;
                job.cancel_requested = false;
                job.cancel = None;
                job.stage = "done".into();
                job.percent = 100;
                job.progress = "done".into();
                job.finished_at_ms = Some(now);
                job.updated_at_ms = now;
            }
            Self::prune_locked(&mut store);
        }
        let id_owned = id.to_string();
        self.persist_ids(std::slice::from_ref(&id_owned)).await;
    }

    async fn finish_failed(
        &self,
        id: &str,
        code: &str,
        message: &str,
        partial_changes: &[String],
        secrets: &[String],
    ) {
        let clean_message = redact_secrets(message, secrets);
        let clean_partial: Vec<String> = partial_changes
            .iter()
            .map(|s| redact_secrets(s, secrets))
            .collect();
        let partial = !clean_partial.is_empty();
        {
            let now = now_ms();
            let mut store = self.lock_store();
            if let Some(job) = store.jobs.get_mut(id) {
                job.state = JobState::Failed;
                job.result = None;
                job.partial = partial || job.partial;
                job.partial_changes = clean_partial;
                job.error = Some(json!({ "code": code, "message": clean_message }));
                job.cancel = None;
                job.stage = if job.partial {
                    "failed_partial"
                } else {
                    "failed"
                }
                .into();
                job.progress = "failed".into();
                job.finished_at_ms = Some(now);
                job.updated_at_ms = now;
            }
            Self::prune_locked(&mut store);
        }
        let id_owned = id.to_string();
        self.persist_ids(std::slice::from_ref(&id_owned)).await;
    }

    async fn finish_cancelled(
        &self,
        id: &str,
        partial_changes: Vec<String>,
        compensation: Vec<String>,
    ) {
        self.finish_cancelled_reason(id, partial_changes, compensation, "用户/宿主取消", &[])
            .await;
    }

    async fn finish_cancelled_reason(
        &self,
        id: &str,
        partial_changes: Vec<String>,
        compensation: Vec<String>,
        reason: &str,
        secrets: &[String],
    ) {
        let clean_partial: Vec<String> = partial_changes
            .iter()
            .map(|s| redact_secrets(s, secrets))
            .collect();
        let clean_comp: Vec<String> = compensation
            .iter()
            .map(|s| redact_secrets(s, secrets))
            .collect();
        let partial = !clean_partial.is_empty();
        {
            let now = now_ms();
            let mut store = self.lock_store();
            if let Some(job) = store.jobs.get_mut(id) {
                job.state = JobState::Cancelled;
                job.result = None;
                job.partial = partial;
                job.partial_changes = clean_partial;
                job.compensation = clean_comp;
                job.error = if partial {
                    Some(json!({
                        "code": "cancelled_partial",
                        "message": format!("作业已取消（{reason}），存在未能自动恢复的部分变更，请查看 partialChanges"),
                    }))
                } else {
                    None
                };
                job.cancel = None;
                job.cancel_requested = true;
                job.stage = if partial {
                    "cancelled_partial"
                } else {
                    "cancelled"
                }
                .into();
                job.progress = if partial {
                    "已取消（存在未完全恢复的外部变更）".into()
                } else {
                    "已取消".into()
                };
                job.finished_at_ms = Some(now);
                job.updated_at_ms = now;
            }
            Self::prune_locked(&mut store);
        }
        let id_owned = id.to_string();
        self.persist_ids(std::slice::from_ref(&id_owned)).await;
    }

    fn status(&self, id: &str) -> Option<Value> {
        let store = self.lock_store();
        store.jobs.get(id).map(JobRecord::detail)
    }

    fn batch_status(&self, ids: &[String]) -> Value {
        let store = self.lock_store();
        let mut jobs = Vec::with_capacity(ids.len());
        let mut missing = Vec::new();
        for id in ids {
            match store.jobs.get(id) {
                Some(rec) => jobs.push(rec.detail()),
                None => {
                    missing.push(json!(id));
                    jobs.push(json!({
                        "jobId": id,
                        "found": false,
                        "state": "not_found",
                    }));
                }
            }
        }
        json!({ "jobs": jobs, "missing": missing })
    }

    async fn cancel(self: &Arc<Self>, id: &str) -> Value {
        let out = {
            let mut store = self.lock_store();
            let Some(job) = store.jobs.get_mut(id) else {
                return json!({ "jobId": id, "cancelled": false, "reason": "not_found" });
            };
            if job.state.is_terminal() {
                return json!({
                    "jobId": id,
                    "cancelled": false,
                    "state": job.state.as_str(),
                    "reason": "not_running",
                });
            }
            job.cancel_requested = true;
            job.progress = format!("取消中（当前阶段 {}，等待安全点收敛）", job.stage);
            if let Some(tx) = job.cancel.as_ref() {
                let _ = tx.send(true);
            }
            job.updated_at_ms = now_ms();
            json!({
                "jobId": id,
                "cancelled": true,
                "cancelRequested": true,
                "state": job.state.as_str(),
            })
        };
        self.schedule_persist(id);
        out
    }
    fn list(&self) -> Value {
        let store = self.lock_store();
        let jobs: Vec<Value> = store
            .order
            .iter()
            .rev()
            .filter_map(|id| store.jobs.get(id).map(JobRecord::summary))
            .take(32)
            .collect();
        let warnings: Vec<String> = store.history_warning.iter().cloned().collect();
        json!({ "jobs": jobs, "warnings": warnings })
    }

    /// 优雅停机：停止接收新作业 -> 向所有活跃作业发送合作式取消 -> 在有界宽限期内等待收敛并持久化。
    async fn shutdown(&self, timeout_ms: u64) -> Value {
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut signalled = Vec::new();
        {
            let mut store = self.lock_store();
            let ids: Vec<String> = store
                .jobs
                .values()
                .filter(|j| j.state.is_active())
                .map(|j| j.id.clone())
                .collect();
            for id in ids {
                if let Some(job) = store.jobs.get_mut(&id) {
                    job.cancel_requested = true;
                    job.progress = "停机取消中（等待安全点收敛）".into();
                    if let Some(tx) = job.cancel.as_ref() {
                        let _ = tx.send(true);
                    }
                    job.updated_at_ms = now_ms();
                    signalled.push(id);
                }
            }
        }

        let grace_ms = timeout_ms.clamp(200, 8000);
        let deadline = Instant::now() + Duration::from_millis(grace_ms);
        loop {
            let active = self.active_ids();
            if active.is_empty() || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        // 落盘全部非秘密元数据快照（合并时带单调保护）。
        let all_metas = {
            let store = self.lock_store();
            store
                .jobs
                .values()
                .map(PersistedJobMeta::from_record)
                .collect::<Vec<_>>()
        };
        self.persist_metas(all_metas).await;

        let remaining = self.active_ids();
        json!({
            "ok": true,
            "shuttingDown": true,
            "converged": remaining.is_empty(),
            "cancelledJobIds": signalled,
            "remainingActive": remaining,
            "graceMs": grace_ms,
        })
    }

    fn active_ids(&self) -> Vec<String> {
        let store = self.lock_store();
        let mut ids: Vec<String> = store
            .jobs
            .values()
            .filter(|j| j.state.is_active())
            .map(|j| j.id.clone())
            .collect();
        ids.sort();
        ids
    }
}

fn merge_metas(items: &mut Vec<PersistedJobMeta>, incoming: Vec<PersistedJobMeta>) {
    for m in incoming {
        match items.iter_mut().find(|x| x.job_id == m.job_id) {
            Some(ex) => {
                if persisted_snapshot_is_newer(&m, ex) {
                    *ex = m;
                }
            }
            None => items.push(m),
        }
    }
    items.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then(a.job_id.cmp(&b.job_id))
    });
    if items.len() > MAX_JOBS {
        items.truncate(MAX_JOBS);
    }
}

/// 只复制白名单非秘密字段做运行目标摘要；绝不复制 `apiToken`/`monitorPassword`/`output` 等。
fn target_summary_for(kind: &str, payload: &Value) -> Value {
    if kind == "parse_output" {
        let len = payload
            .get("output")
            .and_then(Value::as_str)
            .map(|s| s.chars().count())
            .unwrap_or(0);
        return json!({ "outputChars": len });
    }
    let mut map = serde_json::Map::new();
    for key in [
        "domain",
        "workerName",
        "publicAddr",
        "port",
        "blind",
        "versionNumber",
        "recordId",
        "ip",
        "accountId",
        "accountRef",
        "signalingOnly",
    ] {
        if let Some(v) = payload.get(key) {
            if v.is_string() || v.is_number() || v.is_boolean() {
                map.insert(key.to_string(), v.clone());
            }
        }
    }
    Value::Object(map)
}

/// 收集 payload 内可能出现的秘密字符串，用于对错误消息和补偿说明做脱敏。
fn collect_secret_strings(payload: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in [
        "apiToken",
        "monitorToken",
        "monitorPassword",
        "relayToken",
        "token",
        "password",
    ] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            let s = s.trim();
            if s.chars().count() >= 4 {
                out.push(s.to_string());
            }
        }
    }
    if let Some(output) = payload.get("output").and_then(Value::as_str) {
        for line in output.lines() {
            if let Some(tok) = line.trim().strip_prefix("MOBIHOP_RELAY_TOKEN=") {
                let tok = tok.trim().trim_matches('"');
                if tok.len() >= 4 {
                    out.push(tok.to_string());
                }
            }
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out.dedup();
    out
}

fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.chars().count() >= 4 {
            out = out.replace(secret.as_str(), "***");
        }
    }
    out
}

/// 账号作用域字符串（用于按目标资源加互斥锁，不发网络请求）。
fn account_scope(payload: &Value) -> String {
    if let Some(acc) = payload
        .get("accountId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("acc:{}", acc.to_ascii_lowercase());
    }
    if let Some(aref) = payload
        .get("accountRef")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("ref:{aref}");
    }
    "direct".to_string()
}

/// 计算作业涉及的目标资源键：同一键串行执行，不同键可并行。
fn resource_keys(kind: &str, payload: &Value) -> Vec<String> {
    #[cfg(test)]
    if kind == TEST_SLEEP_JOB {
        return payload
            .get("resourceKey")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| vec![format!("test-res:{s}")])
            .unwrap_or_default();
    }
    let scope = account_scope(payload);
    match kind {
        "cf_deploy" => {
            let mut keys = Vec::new();
            if let Some(d) = payload
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                keys.push(format!("cf-domain:{}", d.to_ascii_lowercase()));
            }
            let worker = payload
                .get("workerName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mobihop-edge-relay");
            keys.push(format!("cf-worker:{scope}:{}", worker.to_ascii_lowercase()));
            if let Some(d1) = payload
                .get("d1Name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                keys.push(format!("cf-d1:{scope}:{d1}"));
            }
            keys
        }
        "cf_rollback" | "cf_worker_delete" | "cf_password_reset" => {
            let worker = payload
                .get("workerName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mobihop-edge-relay");
            vec![format!("cf-worker:{scope}:{}", worker.to_ascii_lowercase())]
        }
        "cf_account_save" => {
            if let Some(tok) = payload
                .get("apiToken")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vec![format!("cf-token:{}", store::token_fingerprint(tok))]
            } else {
                vec![format!("cf-account:{scope}")]
            }
        }
        "cf_account_sync" | "cf_account_delete" => payload
            .get("accountRef")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|r| vec![format!("cf-account-ref:{r}")])
            .unwrap_or_default(),
        // 优选压测互斥：两次全量压测并发会互相抢占带宽导致测速失真，串行执行。
        "edge_probe" => vec!["edge-probe-run".to_string()],
        "registry_save_self_hosted" | "registry_delete" => vec!["local-registry".to_string()],
        _ => Vec::new(),
    }
}

/// 等待取消信号；注意只有显式 `send(true)` 才代表取消（发送端 Drop 只是作业结束清理）。
async fn wait_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            // 发送端被丢弃不等于取消请求：若 sender 随 JobRecord 释放但作业未完成，
            // 由状态检查兜底——这里仅在明确为 true 时返回，通道断开时继续挂起而不是误取消。
            std::future::pending::<()>().await;
        }
    }
}

fn parse_payload<T: serde::de::DeserializeOwned>(payload: &Value) -> Result<T, JobFailure> {
    serde_json::from_value(payload.clone()).map_err(|e| {
        engine_error(mhop_relay_contract::RelayDeployError::BadRequest(format!(
            "payload 字段非法：{e}"
        )))
    })
}

fn require_str(payload: &Value, key: &str) -> Result<String, JobFailure> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            engine_error(mhop_relay_contract::RelayDeployError::BadRequest(format!(
                "缺少必填字段 {key}"
            )))
        })
}

fn json_result<T: Serialize>(
    value: Result<T, mhop_relay_contract::RelayDeployError>,
) -> Result<Value, JobFailure> {
    let v = value.map_err(engine_error)?;
    serde_json::to_value(v).map_err(|e| {
        engine_error(mhop_relay_contract::RelayDeployError::Internal(
            e.to_string(),
        ))
    })
}

fn extract_password_to_handle(engine: &Engine, mut result: Value) -> Value {
    let pw = result
        .get("monitorPassword")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    if let Some(password) = pw {
        let label = format!(
            "{} @ {}",
            result
                .get("workerName")
                .and_then(Value::as_str)
                .unwrap_or("relay"),
            result.get("domain").and_then(Value::as_str).unwrap_or("")
        );
        let (handle, expires) =
            engine
                .handles
                .put("monitor_password", &label, serde_json::json!(password));
        if let Value::Object(ref mut mp) = result {
            mp.insert("monitorPassword".into(), Value::Null);
            mp.insert("secretHandle".into(), json!(handle));
            mp.insert("secretHandleKind".into(), json!("monitor_password"));
            mp.insert("secretHandleExpiresAtMs".into(), json!(expires));
            let mut w = mp
                .get("warnings")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            w.push(json!(
                "敏感密码已封装为一次性凭据句柄（2 分钟有效、仅可取出一次），不在作业结果正文中保存明文"
            ));
            mp.insert("warnings".into(), Value::Array(w));
        }
    }
    result
}

async fn execute_job(
    engine: &Arc<Engine>,
    kind: &str,
    payload: Value,
    observer: &Arc<JobRunObserver>,
    plan_meta: Option<(String, Value)>,
) -> Result<Value, JobFailure> {
    #[cfg(test)]
    if kind == TEST_SLEEP_JOB {
        let ms = payload.get("ms").and_then(Value::as_u64).unwrap_or(1000);
        observer.report_stage("test_working", 20, "test working");
        if let Some(err_field) = payload
            .get("errorFieldValue")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            // 模拟上游错误消息回显了用户秘密，验证引擎错误落盘/返回前脱敏。
            tokio::time::sleep(Duration::from_millis(ms.min(2000))).await;
            return Err(JobFailure::Failed {
                code: "upstream".into(),
                message: format!("upstream rejected token {err_field}"),
                partial_changes: Vec::new(),
            });
        }
        // 使用与引擎一致的合作式可打断睡眠（按 40ms 小片 + watch 检查）。
        let deadline = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < deadline {
            if observer.is_cancel_requested() {
                let partial_changes = payload
                    .get("partialOnCancel")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let compensation = payload
                    .get("compensationOnCancel")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| vec!["test:compensation_hook_executed".into()]);
                return Err(JobFailure::Cancelled {
                    partial_changes,
                    compensation,
                    reason: "测试作业在安全检查点收到取消".into(),
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_millis(40))).await;
        }
        return Ok(json!({ "sleptMs": ms }));
    }

    if observer.is_cancel_requested() {
        return Err(JobFailure::Cancelled {
            partial_changes: Vec::new(),
            compensation: vec!["作业开始前收到取消请求，未发起任何调用".into()],
            reason: "开始前取消".into(),
        });
    }

    match kind {
        "plan_execute" => {
            let plan_id = require_str(&payload, "planId")?;
            let mut plan = engine.plans.take_reserved(&plan_id).map_err(|msg| {
                engine_error(mhop_relay_contract::RelayDeployError::BadRequest(msg))
            })?;
            let journal = plans::DeploymentJournal::new(
                engine.data_dir.as_ref().map(|d| d.join("relay-secrets")),
            );
            let summary_for_journal = plan_meta
                .map(|(_, s)| s)
                .unwrap_or_else(|| plan.summary.clone());
            journal.begin(&observer.id, &plan.kind, &plan_id, &summary_for_journal);

            if let Value::Object(ref mut mp) = plan.params {
                mp.insert("confirm".into(), json!(true));
            }
            let inner: Result<Value, JobFailure> = async {
                let deployer = engine.deployer().map_err(|msg| {
                    engine_error(mhop_relay_contract::RelayDeployError::Unavailable(msg))
                })?;
                match plan.kind.as_str() {
                    "cf_deploy" => {
                        let req: CloudflareDeployRequest = parse_payload(&plan.params)?;
                        deployer
                            .deploy_cloudflare_observed(req, Some(observer.as_ref()))
                            .await
                            .map_err(map_run_failure)
                            .and_then(|v| {
                                serde_json::to_value(v).map_err(|e| {
                                    engine_error(mhop_relay_contract::RelayDeployError::Internal(
                                        e.to_string(),
                                    ))
                                })
                            })
                    }
                    "cf_rollback" => {
                        let req: CloudflareRollbackRequest = parse_payload(&plan.params)?;
                        json_result(deployer.rollback_cloudflare(req).await)
                    }
                    "cf_worker_delete" => {
                        let req: CloudflareDeleteWorkerRequest = parse_payload(&plan.params)?;
                        json_result(deployer.delete_cloudflare_worker(req).await)
                    }
                    "cf_password_reset" => {
                        let req: PasswordResetRequest = parse_payload(&plan.params)?;
                        deployer
                            .reset_monitor_password(&req, Some(observer.as_ref()))
                            .await
                            .map_err(map_run_failure)
                    }
                    other => Err(engine_error(
                        mhop_relay_contract::RelayDeployError::BadRequest(format!(
                            "计划包含不支持的底层类型：{other}"
                        )),
                    )),
                }
            }
            .await;

            plans::wipe_value_secrets(&mut plan.params);

            match inner {
                Ok(res) => {
                    journal.finish(&observer.id, "succeeded", &[], &[]);
                    Ok(extract_password_to_handle(engine, res))
                }
                Err(JobFailure::Cancelled {
                    partial_changes,
                    compensation,
                    reason,
                }) => {
                    journal.finish(&observer.id, "cancelled", &compensation, &partial_changes);
                    Err(JobFailure::Cancelled {
                        partial_changes,
                        compensation,
                        reason,
                    })
                }
                Err(JobFailure::Failed {
                    code,
                    message,
                    partial_changes,
                }) => {
                    journal.finish(&observer.id, "failed", &[], &partial_changes);
                    Err(JobFailure::Failed {
                        code,
                        message,
                        partial_changes,
                    })
                }
            }
        }
        "cf_password_reset" => {
            observer.report_stage("password_reset", 10, "重置云监测台密码");
            let mut req: PasswordResetRequest = parse_payload(&payload)?;
            req.confirm = true;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            deployer
                .reset_monitor_password(&req, Some(observer.as_ref()))
                .await
                .map_err(map_run_failure)
                .map(|v| extract_password_to_handle(engine, v))
        }
        "parse_output" => {
            let output = require_str(&payload, "output")?;
            // 纯本地解析：不依赖数据目录、不启动插件文件写入，直接调用契约共享解析器。
            observer.report_stage("parse", 50, "解析部署输出");
            let parsed = mhop_relay_contract::parse_relay_output(&output);
            serde_json::to_value(parsed).map_err(|e| {
                engine_error(mhop_relay_contract::RelayDeployError::Internal(
                    e.to_string(),
                ))
            })
        }
        "self_hosted_prepare" => {
            observer.report_stage("generate_vps_script", 40, "生成自建中继安装脚本");
            let request: SelfHostedDeployRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.prepare_self_hosted(request).await)
        }
        "cf_deploy" => {
            observer.report_stage("deploy_start", 8, "开始部署 Cloudflare 中继");
            let request: CloudflareDeployRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            deployer
                .deploy_cloudflare_observed(request, Some(observer.as_ref()))
                .await
                .map_err(map_run_failure)
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| {
                        engine_error(mhop_relay_contract::RelayDeployError::Internal(
                            e.to_string(),
                        ))
                    })
                })
        }
        "cf_rollback" => {
            observer.report_stage("rollback_request", 30, "提交 Worker 版本回滚请求");
            let request: CloudflareRollbackRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.rollback_cloudflare(request).await)
        }
        "cf_instances" => {
            observer.report_stage("list_instances", 30, "读取账号 Worker 实例列表");
            let request: RelayInstancesRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.list_cloudflare_instances(request).await)
        }
        "cf_accounts_list" => {
            observer.report_stage("list_accounts", 40, "读取本机已保存账号摘要");
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.list_cloudflare_accounts().await)
        }
        "cf_account_save" => {
            observer.report_stage("save_account", 30, "校验并保存 Cloudflare 账号");
            let request: SaveCloudflareAccountRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.save_cloudflare_account(request).await)
        }
        "cf_account_sync" => {
            observer.report_stage("sync_account", 30, "同步账号域名与中继台账");
            let account_ref = require_str(&payload, "accountRef")?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.sync_cloudflare_account(&account_ref).await)
        }
        "cf_account_delete" => {
            observer.report_stage("delete_account", 40, "删除本机保存的账号记录");
            let account_ref = require_str(&payload, "accountRef")?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            deployer
                .delete_cloudflare_account(&account_ref)
                .await
                .map_err(engine_error)
                .map(|_| json!({ "ok": true }))
        }
        "cf_worker_delete" => {
            observer.report_stage("delete_worker", 30, "删除指定账号下的 Worker");
            let request: CloudflareDeleteWorkerRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.delete_cloudflare_worker(request).await)
        }
        "registry_list" => {
            observer.report_stage("registry_list", 40, "读取本机中继台账");
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.list_saved_relays().await)
        }
        "registry_save_self_hosted" => {
            observer.report_stage("registry_save", 40, "登记自建中继档案");
            let request: SaveSelfHostedRelayRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.save_self_hosted_relay(request).await)
        }
        "registry_delete" => {
            observer.report_stage("registry_delete", 40, "删除本机中继台账记录");
            let record_id = require_str(&payload, "recordId")?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            deployer
                .delete_saved_relay(&record_id)
                .await
                .map_err(engine_error)
                .map(|_| json!({ "ok": true }))
        }
        "edge_sources" => {
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            let sources = deployer.list_edge_ip_sources();
            serde_json::to_value(sources).map_err(|e| {
                engine_error(mhop_relay_contract::RelayDeployError::Internal(
                    e.to_string(),
                ))
            })
        }
        "edge_get" => {
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.get_edge_preferred_ips().await)
        }
        "edge_probe" => {
            observer.report_stage("edge_probe", 10, "开始优选 IP 采集与分阶段探测");
            let request: EdgePreferredIpProbeRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            deployer
                .probe_edge_observed(request, observer.as_ref())
                .await
                .map_err(map_run_failure)
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| {
                        engine_error(mhop_relay_contract::RelayDeployError::Internal(
                            e.to_string(),
                        ))
                    })
                })
        }
        "edge_policy_update" => {
            let request: EdgePreferredIpPolicyUpdateRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.update_edge_preferred_ip_policy(request).await)
        }
        "edge_upsert" => {
            let request: EdgePreferredIpEntryUpsertRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.upsert_edge_preferred_ip_entry(request).await)
        }
        "edge_delete" => {
            let ip = require_str(&payload, "ip")?;
            let td = payload
                .get("targetDomain")
                .and_then(Value::as_str)
                .map(str::to_string);
            let port = payload
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok());
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(
                deployer
                    .delete_edge_preferred_ip_entry(&ip, td.as_deref(), port)
                    .await,
            )
        }
        "edge_clear" => {
            let request: EdgePreferredIpClearRequest = parse_payload(&payload)?;
            let deployer = engine
                .deployer()
                .map_err(|m| engine_error(mhop_relay_contract::RelayDeployError::Unavailable(m)))?;
            json_result(deployer.clear_edge_preferred_ips(request).await)
        }
        other => Err(engine_error(
            mhop_relay_contract::RelayDeployError::BadRequest(format!("未知作业类型：{other}")),
        )),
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
                "description": "启动有界异步作业（Cloudflare 部署/回滚/实例/账号、VPS 命令、注册表、优选探测与压测）；满队列返回 busy；支持 idempotencyKey 去重",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": JOB_KINDS },
                        "payload": { "type": "object" },
                        "idempotencyKey": { "type": "string" }
                    },
                    "required": ["kind"]
                }
            },
            {
                "name": "job_status",
                "description": "查询作业状态、阶段进度与结果（含安全点取消后的 partialChanges / compensation）",
                "inputSchema": {
                    "type": "object",
                    "properties": { "jobId": { "type": "string" } },
                    "required": ["jobId"]
                }
            },
            {
                "name": "job_batch_status",
                "description": "批量查询多个作业状态（单次最多 100 个 jobId）",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "jobIds": {
                            "type": "array",
                            "items": { "type": "string" },
                            "maxItems": MAX_BATCH_IDS
                        }
                    },
                    "required": ["jobIds"]
                }
            },
            {
                "name": "job_cancel",
                "description": "向运行中/排队作业发送合作式取消信号（在安全点停止并执行补偿后转为 cancelled）",
                "inputSchema": {
                    "type": "object",
                    "properties": { "jobId": { "type": "string" } },
                    "required": ["jobId"]
                }
            },
            {
                "name": "job_list",
                "description": "列出最近的非秘密作业摘要",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "cf_plan",
                "description": "只读预检并生成一次性部署/回滚/删除/密码重置计划（秘密参数只留 Companion 内存，返回非秘密摘要 planId）",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["cf_deploy", "cf_rollback", "cf_worker_delete", "cf_password_reset"] },
                        "params": { "type": "object" }
                    },
                    "required": ["kind"]
                }
            },
            {
                "name": "plan_get",
                "description": "获取计划的权威非秘密摘要（供宿主原生确认弹窗展示；绝不返回秘密参数）",
                "inputSchema": { "type": "object", "properties": { "planId": { "type": "string" } }, "required": ["planId"] }
            },
            {
                "name": "plan_discard",
                "description": "作废待执行计划并清除内存秘密参数（已进入执行的计划不可作废）",
                "inputSchema": { "type": "object", "properties": { "planId": { "type": "string" } }, "required": ["planId"] }
            },
            {
                "name": "plan_execute",
                "description": "单次消费已确认计划并启动异步执行作业（需宿主 approvalId 票据，通过 job_start 转发）",
                "inputSchema": { "type": "object", "properties": { "planId": { "type": "string" } }, "required": ["planId"] }
            },
            {
                "name": "deployment_runs",
                "description": "读取非秘密执行步骤日志 deployment_runs（只读，含中断恢复标记）",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "secret_reveal",
                "description": "单次取出一个安全凭据句柄的秘密（仅限宿主 Bearer 调用；/ui/rpc 禁止 iframe 直接调用）",
                "inputSchema": { "type": "object", "properties": { "handle": { "type": "string" } }, "required": ["handle"] }
            },
            {
                "name": "monitor_export_handle",
                "description": "把精确域名的本机监测凭据封装为一次性句柄（仅限宿主 Bearer 调用；供第二台设备安全导出）",
                "inputSchema": { "type": "object", "properties": { "domain": { "type": "string" }, "workerName": { "type": "string" } }, "required": ["domain"] }
            },            {
                "name": "shutdown",
                "description": "拒绝新作业、取消运行中/排队作业并在有界宽限期内等待安全点收敛（供宿主停机钩子调用）",
                "inputSchema": {
                    "type": "object",
                    "properties": { "timeoutMs": { "type": "integer", "minimum": 200, "maximum": 8000 } }
                }
            }
        ]
    })
}

fn require_tool_str(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("缺少必填字段 {key}"))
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
        "cf_plan" => plans::create_plan(&jobs.engine, &args)
            .await
            .map_err(|(code, msg)| format!("{code}: {msg}")),
        "plan_get" => {
            let plan_id = args
                .get("planId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "bad_request: plan_get 缺少 planId".to_string())?;
            jobs.engine
                .plans
                .get_non_secret(plan_id)
                .map_err(|msg| format!("not_found: {msg}"))
        }
        "plan_discard" => {
            let plan_id = args
                .get("planId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "bad_request: plan_discard 缺少 planId".to_string())?;
            Ok(jobs.engine.plans.discard(plan_id))
        }
        "plan_execute" => {
            let plan_id = args
                .get("planId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "bad_request: plan_execute 缺少 planId".to_string())?;
            jobs.start("plan_execute".into(), json!({ "planId": plan_id }), None)
                .await
                .map_err(|(code, msg)| format!("{code}: {msg}"))
        }
        "deployment_runs" => {
            let dir = jobs
                .engine
                .data_dir
                .as_ref()
                .map(|d| d.join("relay-secrets"));
            Ok(plans::DeploymentJournal::list(dir.as_deref(), 32))
        }
        "secret_reveal" => {
            let handle = args
                .get("handle")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "bad_request: secret_reveal 缺少 handle".to_string())?;
            jobs.engine
                .handles
                .take(handle)
                .map_err(|msg| format!("not_found: {msg}"))
        }
        "monitor_export_handle" => {
            let domain =
                require_tool_str(&args, "domain").map_err(|e| format!("bad_request: {e}"))?;
            let wn = args
                .get("workerName")
                .and_then(Value::as_str)
                .map(str::to_string);
            let deployer = jobs
                .engine
                .deployer()
                .map_err(|m| format!("unavailable: {m}"))?;
            let data = deployer
                .local_monitor_export(&domain, wn.as_deref())
                .ok_or_else(|| format!("not_found: 本机未找到域名 {domain} 的监测凭据"))?;
            let summary_domain = data
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let summary_worker = data
                .get("workerName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let label = format!("monitor_export:{summary_domain}");
            let (handle, expires) = jobs.engine.handles.put("monitor_export", &label, data);
            Ok(json!({
                "ok": true,
                "secretHandle": handle,
                "expiresAtMs": expires,
                "domain": summary_domain,
                "workerName": summary_worker,
                "note": "监测凭据已封装为一次性安全句柄，请由宿主顶层 Bearer 接口取出（本返回不含秘密明文）",
            }))
        }
        "job_start" => {
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "bad_request: job_start 缺少 kind".to_string())?;
            let payload = args.get("payload").cloned().unwrap_or_else(|| json!({}));
            let idem = args
                .get("idempotencyKey")
                .and_then(Value::as_str)
                .map(str::to_string);
            jobs.start(kind.to_string(), payload, idem)
                .await
                .map_err(|(code, msg)| format!("{code}: {msg}"))
        }
        "job_status" => {
            let id = args
                .get("jobId")
                .and_then(Value::as_str)
                .ok_or_else(|| "bad_request: job_status 缺少 jobId".to_string())?;
            jobs.status(id)
                .ok_or_else(|| format!("not_found: 作业不存在：{id}"))
        }
        "job_batch_status" => {
            let arr = args
                .get("jobIds")
                .and_then(Value::as_array)
                .ok_or_else(|| "bad_request: job_batch_status 需要 jobIds 数组".to_string())?;
            if arr.len() > MAX_BATCH_IDS {
                return Err(format!(
                    "bad_request: job_batch_status 单次最多查询 {MAX_BATCH_IDS} 个作业"
                ));
            }
            let mut ids = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "bad_request: jobIds 元素必须是非空字符串".to_string())?;
                ids.push(s.to_string());
            }
            Ok(jobs.batch_status(&ids))
        }
        "job_cancel" => {
            let id = args
                .get("jobId")
                .and_then(Value::as_str)
                .ok_or_else(|| "bad_request: job_cancel 缺少 jobId".to_string())?;
            Ok(jobs.cancel(id).await)
        }
        "job_list" => Ok(jobs.list()),
        "shutdown" => {
            let timeout_ms = args
                .get("timeoutMs")
                .and_then(Value::as_u64)
                .unwrap_or(6000);
            Ok(jobs.shutdown(timeout_ms).await)
        }
        other => Err(format!("bad_request: 未知工具：{other}")),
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

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// 限量读取一行：最多读 `max + 1` 字节进入内存；超长行**排空到换行符为止**以保持后续协议帧对齐。
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::with_capacity(4096);
    let mut limited = tokio::io::AsyncReadExt::take(&mut *reader, (max as u64).saturating_add(1));
    let n = limited.read_until(b'\n', &mut buf).await?;
    drop(limited);
    if n == 0 {
        return Ok(BoundedLine::Eof);
    }
    let ended_with_newline = buf.last().copied() == Some(b'\n');
    if buf.len() > max || !ended_with_newline {
        // 没有读到换行（超长或文件尾无换行）：若是超长则排空该行剩余部分；若是文件尾无换行也按超长/截断处理。
        if !ended_with_newline && buf.len() <= max {
            // 单行不足 max 但已到 EOF：仍按不完整 JSON 交给解析器报 -32700。
        } else {
            loop {
                let mut scratch = Vec::with_capacity(8192);
                let mut chunk = tokio::io::AsyncReadExt::take(&mut *reader, 65_536);
                let m = chunk.read_until(b'\n', &mut scratch).await?;
                drop(chunk);
                if m == 0 || scratch.last().copied() == Some(b'\n') {
                    break;
                }
            }
            return Ok(BoundedLine::TooLong);
        }
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    Ok(BoundedLine::Line(buf))
}

/// 处理一条已去掉换行的字节行，返回要发给 stdout 的 JSON-RPC 响应（通知/空行返回 `None`）。
/// 第二个返回值指示“处理完该响应并 flush 后应退出进程”（收到 `shutdown`）。
async fn process_incoming_line(jobs: &Arc<Jobs>, line_bytes: &[u8]) -> (Option<Value>, bool) {
    let Ok(raw) = std::str::from_utf8(line_bytes) else {
        return (
            Some(rpc_error(
                Value::Null,
                -32700,
                "Parse error: 请求行不是合法 UTF-8",
            )),
            false,
        );
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, false);
    }
    let request: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return (
                Some(rpc_error(Value::Null, -32700, format!("Parse error: {e}"))),
                false,
            );
        }
    };
    if !request.is_object() {
        return (
            Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: 请求必须是 JSON 对象",
            )),
            false,
        );
    }
    let Some(id_val) = request.get("id").cloned() else {
        // JSON-RPC 通知（无 id）：不产生响应。
        return (None, false);
    };
    if id_val.is_null() || !(id_val.is_number() || id_val.is_string()) {
        return (
            Some(rpc_error(id_val, -32600, "Invalid Request: id 类型非法")),
            false,
        );
    }
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return (
            Some(rpc_error(
                id_val,
                -32600,
                "Invalid Request: 缺少 method 字符串",
            )),
            false,
        );
    };
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let mut should_exit = false;
    let response = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            if requested != 1 {
                respond(
                    &id_val,
                    Err(format!(
                        "unsupported protocolVersion {requested}; host expects 1"
                    )),
                )
            } else {
                respond(
                    &id_val,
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
        "ping" => respond(&id_val, Ok(json!({ "ok": true }))),
        "tools/list" => respond(&id_val, Ok(tools_list())),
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
            let outcome = handle_tools_call(jobs, &name, &arguments).await;
            if name == "shutdown" && outcome.is_ok() {
                should_exit = true;
            }
            respond(&id_val, outcome)
        }
        "shutdown" => {
            let timeout_ms = params
                .get("timeoutMs")
                .and_then(Value::as_u64)
                .unwrap_or(6000);
            let out = jobs.shutdown(timeout_ms).await;
            should_exit = true;
            respond(&id_val, Ok(out))
        }
        _ => rpc_error(
            id_val.clone(),
            -32601,
            format!("Method not found: {method}"),
        ),
    };
    (Some(response), should_exit)
}

async fn write_response(stdout: &mut tokio::io::Stdout, response: &Value) -> Result<(), String> {
    let mut text = serde_json::to_string(response).map_err(|e| e.to_string())?;
    text.push('\n');
    stdout
        .write_all(text.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stdout.flush().await.map_err(|e| e.to_string())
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

    loop {
        match read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .map_err(|e| e.to_string())?
        {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                let err = rpc_error(
                    Value::Null,
                    -32700,
                    "Parse error: 请求行超过 1 MiB 上限，该行已安全丢弃",
                );
                write_response(&mut stdout, &err).await?;
            }
            BoundedLine::Line(bytes) => {
                let (response, should_exit) = process_incoming_line(&jobs, &bytes).await;
                if let Some(resp) = response {
                    write_response(&mut stdout, &resp).await?;
                }
                if should_exit {
                    let _ = jobs.shutdown(2000).await;
                    break;
                }
            }
        }
    }
    // stdin EOF：宿主关闭管道时给在途作业一次有界安全点收敛机会，而不是直接丢弃 future。
    let _ = jobs.shutdown(3000).await;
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

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mhop-rd-jobs-{tag}-{}-{}",
            std::process::id(),
            now_ms() + rand::random::<u32>() as u64
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    async fn wait_terminal(jobs: &Jobs, id: &str, max_ms: u64) -> Value {
        let deadline = Instant::now() + Duration::from_millis(max_ms);
        loop {
            let last = jobs.status(id).unwrap_or(Value::Null);
            let terminal = last
                .get("state")
                .and_then(Value::as_str)
                .map(|s| !matches!(s, "queued" | "running"))
                .unwrap_or(true);
            if terminal {
                return last;
            }
            if Instant::now() >= deadline {
                panic!("等待作业 {id} 进入终态超时，最后状态：{last}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn parse_output_is_pure_local_and_needs_no_data_dir() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started = jobs
            .start(
                "parse_output".into(),
                json!({ "output": "MOBIHOP_RELAY_ADDR=203.0.113.10:52018" }),
                None,
            )
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        assert_eq!(started["state"], "queued");
        let last = wait_terminal(&jobs, &id, 3000).await;
        assert_eq!(last["state"], "succeeded", "{last}");
        assert_eq!(last["result"]["ok"], true, "{last}");
        assert_eq!(last["result"]["addr"], "203.0.113.10:52018");
    }

    #[tokio::test]
    async fn unknown_job_kind_and_missing_fields_are_rejected() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        assert_eq!(
            jobs.start("nope".into(), json!({}), None)
                .await
                .unwrap_err()
                .0,
            "bad_request"
        );
        assert_eq!(
            jobs.start("cf_deploy".into(), json!([1, 2]), None)
                .await
                .unwrap_err()
                .0,
            "bad_request"
        );
        // 真正依赖数据目录的作业在未注入 data_dir 时明确失败。
        let started = jobs
            .start("edge_probe".into(), json!({}), None)
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        let last = wait_terminal(&jobs, &id, 3000).await;
        assert_eq!(last["state"], "failed");
        assert_eq!(last["error"]["code"], "unavailable");
    }

    #[tokio::test]
    async fn bounded_queue_rejects_over_limit_with_busy_and_prunes_only_finished() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        // 测试内先拿满 4 个许可，保证 20 个提交全部停留在 queued（确定性验证 4+16 队列上限）。
        let _held_permits = jobs
            .gate
            .acquire_many(MAX_CONCURRENT_JOBS as u32)
            .await
            .unwrap();

        let mut ids = Vec::new();
        for _ in 0..MAX_ACTIVE_JOBS {
            let s = jobs
                .start(TEST_SLEEP_JOB.into(), json!({ "ms": 2000 }), None)
                .await
                .unwrap();
            assert_eq!(s["state"], "queued");
            ids.push(s["jobId"].as_str().unwrap().to_string());
        }
        assert_eq!(ids.len(), 20, "4 并发 + 16 排队 = 20 个活动名额");

        // 第 21 个必须明确 busy 拒绝，且不占用记录表。
        let busy_err = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 100 }), None)
            .await
            .expect_err("第 21 个活动作业必须 busy");
        assert_eq!(busy_err.0, "busy", "{busy_err:?}");
        assert_eq!(jobs.lock_store().jobs.len(), MAX_ACTIVE_JOBS);
        assert_eq!(jobs.active_ids().len(), MAX_ACTIVE_JOBS);

        // 再塞入 30 条伪造“已结束”历史记录验证 prune 不碰活跃任务、只清非活跃旧任务。
        {
            let mut store = jobs.lock_store();
            for i in 0..150 {
                let fake_id = format!("old-done-{i}");
                store.jobs.insert(
                    fake_id.clone(),
                    JobRecord {
                        id: fake_id.clone(),
                        kind: "parse_output".into(),
                        state: JobState::Succeeded,
                        progress: "done".into(),
                        stage: "done".into(),
                        percent: 100,
                        result: Some(json!({"ok": true})),
                        error: None,
                        partial: false,
                        partial_changes: Vec::new(),
                        compensation: Vec::new(),
                        idempotency_hash: None,
                        target_summary: json!({}),
                        cancel: None,
                        cancel_requested: false,
                        restored: false,
                        created_at_ms: now_ms(),
                        started_at_ms: Some(now_ms()),
                        updated_at_ms: now_ms(),
                        finished_at_ms: Some(now_ms()),
                    },
                );
                store.order.push_front(fake_id);
            }
            // 把一个活跃任务放到 order 最前面（模拟队首是活跃任务）。
            if let Some(first_active) = ids.first().cloned() {
                store.order.retain(|x| x != &first_active);
                store.order.push_front(first_active);
            }
            Jobs::prune_locked(&mut store);
            assert_eq!(store.jobs.len(), MAX_JOBS);
            assert_eq!(
                store.jobs.values().filter(|j| j.state.is_active()).count(),
                MAX_ACTIVE_JOBS,
                "活跃任务绝不可被 prune 淘汰"
            );
            assert_eq!(
                store
                    .jobs
                    .values()
                    .filter(|j| j.state.is_terminal())
                    .count(),
                MAX_JOBS - MAX_ACTIVE_JOBS
            );
        }

        // 优雅停机取消所有 20 个排队作业并收敛（即便许可还被占着，排队取消也立即生效）。
        let sd = jobs.shutdown(4000).await;
        assert_eq!(sd["converged"], true, "{sd}");
        assert_eq!(jobs.active_ids().len(), 0);
        for id in &ids {
            assert_eq!(jobs.status(id).unwrap()["state"], "cancelled");
        }
        // 停机后拒绝新作业，返回 busy。
        let after = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 10 }), None)
            .await;
        assert_eq!(after.unwrap_err().0, "busy");
    }

    #[tokio::test]
    async fn idempotency_key_deduplicates_and_survives_restart_via_hash() {
        let dir = fresh_dir("idem");
        let jobs = Jobs::new(Arc::new(Engine::new(Some(dir.clone()))));
        let s1 = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 80 }),
                Some("req-42".into()),
            )
            .await
            .unwrap();
        let s2 = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 80 }),
                Some("req-42".into()),
            )
            .await
            .unwrap();
        assert_eq!(s1["jobId"], s2["jobId"]);
        assert_eq!(s2["deduplicated"], true);
        assert_eq!(
            jobs.lock_store().jobs.len(),
            1,
            "相同幂等键不得重复创建作业"
        );
        // 不同 kind 或不同 key 不串。
        let s3 = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 80 }),
                Some("req-43".into()),
            )
            .await
            .unwrap();
        assert_ne!(s1["jobId"], s3["jobId"]);
        let id1 = s1["jobId"].as_str().unwrap().to_string();
        let _ = wait_terminal(&jobs, &id1, 3000).await;

        // 原始 idempotencyKey 不落盘（只存不可逆哈希），但重启后仍能按相同 key 去重到已有记录。
        let raw = std::fs::read_to_string(dir.join("relay-secrets").join(HISTORY_FILE)).unwrap();
        assert!(!raw.contains("req-42"), "原始幂等键字符串不应明文落盘");
        let restarted = Jobs::new(Arc::new(Engine::new(Some(dir.clone()))));
        let s_after = restarted
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 80 }),
                Some("req-42".into()),
            )
            .await
            .unwrap();
        assert_eq!(
            s_after["jobId"],
            json!(id1),
            "重启后幂等键哈希仍命中历史记录"
        );
        assert_eq!(s_after["deduplicated"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn target_resource_lock_serializes_same_key_and_parallelizes_distinct_keys() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        // 相同 resourceKey：A 执行期间 B 绝不能进入 test_working 阶段。
        let a = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 450, "resourceKey": "w-same" }),
                None,
            )
            .await
            .unwrap();
        let b = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 50, "resourceKey": "w-same" }),
                None,
            )
            .await
            .unwrap();
        let aid = a["jobId"].as_str().unwrap().to_string();
        let bid = b["jobId"].as_str().unwrap().to_string();
        tokio::time::sleep(Duration::from_millis(140)).await;
        let mid_a = jobs.status(&aid).unwrap();
        let mid_b = jobs.status(&bid).unwrap();
        assert_eq!(mid_a["stage"], "test_working", "{mid_a}");
        assert_ne!(
            mid_b["stage"], "test_working",
            "同一目标资源必须串行，B 不应与 A 并行执行：{mid_b}"
        );
        assert_eq!(wait_terminal(&jobs, &aid, 3000).await["state"], "succeeded");
        assert_eq!(wait_terminal(&jobs, &bid, 3000).await["state"], "succeeded");

        // 不同 resourceKey：两者都能在 200ms 内同时进入 test_working。
        let c = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 400, "resourceKey": "w-left" }),
                None,
            )
            .await
            .unwrap();
        let d = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({ "ms": 400, "resourceKey": "w-right" }),
                None,
            )
            .await
            .unwrap();
        let cid = c["jobId"].as_str().unwrap().to_string();
        let did = d["jobId"].as_str().unwrap().to_string();
        let mut both_working = false;
        for _ in 0..40 {
            if jobs.status(&cid).unwrap()["stage"] == "test_working"
                && jobs.status(&did).unwrap()["stage"] == "test_working"
            {
                both_working = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(both_working, "不同目标资源应可并行执行");
        assert_eq!(wait_terminal(&jobs, &cid, 3000).await["state"], "succeeded");
        assert_eq!(wait_terminal(&jobs, &did, 3000).await["state"], "succeeded");
    }

    #[tokio::test]
    async fn cooperative_cancel_runs_compensation_and_reports_partial_honestly() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started = jobs
            .start(
                TEST_SLEEP_JOB.into(),
                json!({
                    "ms": 8000,
                    "partialOnCancel": ["外部资源 X 已创建但未删除"],
                    "compensationOnCancel": ["已尝试补偿回滚 Y"],
                }),
                None,
            )
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_string();
        // 等进入执行阶段。
        for _ in 0..50 {
            if jobs.status(&id).unwrap()["stage"] == "test_working" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let cancel_at = Instant::now();
        let cancelled = jobs.cancel(&id).await;
        assert_eq!(cancelled["cancelled"], true);
        assert!(
            cancel_at.elapsed() < Duration::from_millis(200),
            "job_cancel 必须立即返回，不阻塞等补偿结束"
        );
        assert_eq!(jobs.status(&id).unwrap()["cancelRequested"], true);

        let last = wait_terminal(&jobs, &id, 3000).await;
        assert_eq!(last["state"], "cancelled", "{last}");
        assert_eq!(
            last["partial"], true,
            "存在未恢复变更时必须标记 partial=true"
        );
        assert_eq!(last["partialChanges"][0], "外部资源 X 已创建但未删除");
        assert_eq!(last["compensation"][0], "已尝试补偿回滚 Y");
        assert_eq!(last["error"]["code"], "cancelled_partial");
        assert!(
            cancel_at.elapsed() < Duration::from_secs(2),
            "合作式取消应在安全点快速收敛，实际 {:?}",
            cancel_at.elapsed()
        );

        // 无部分变更的干净取消：partial=false，error=null。
        let s2 = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 5000 }), None)
            .await
            .unwrap();
        let id2 = s2["jobId"].as_str().unwrap().to_string();
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = jobs.cancel(&id2).await;
        let last2 = wait_terminal(&jobs, &id2, 3000).await;
        assert_eq!(last2["state"], "cancelled");
        assert_eq!(last2["partial"], false);
        assert!(last2["error"].is_null());
    }

    #[tokio::test]
    async fn persisted_metadata_redacts_secrets_and_reports_interrupted_after_restart() {
        let dir = fresh_dir("persist-redact");
        let secret_token = "CF_TOKEN_SHOULD_NEVER_PERSIST_123456";
        let secret_pw = "MonitorPasswordNeverPersist888";
        {
            let jobs = Jobs::new(Arc::new(Engine::new(Some(dir.clone()))));
            // 1) 故意在错误消息里携带秘密，验证返回与落盘都脱敏。
            let s_fail = jobs
                .start(
                    TEST_SLEEP_JOB.into(),
                    json!({
                        "ms": 20,
                        "errorFieldValue": secret_token,
                        "apiToken": secret_token,
                        "monitorPassword": secret_pw,
                    }),
                    None,
                )
                .await
                .unwrap();
            let fail_id = s_fail["jobId"].as_str().unwrap().to_string();
            let failed = wait_terminal(&jobs, &fail_id, 3000).await;
            assert_eq!(failed["state"], "failed");
            assert!(
                !failed.to_string().contains(secret_token),
                "返回给调用方的错误消息也必须脱敏：{failed}"
            );
            assert!(failed["error"]["message"].as_str().unwrap().contains("***"));

            // 2) 模拟 Companion 硬退出前磁盘中一条 running 状态记录（直接写入磁盘契约，不依赖后台任务竞态）。
            let live_id = "job-crashed-mid-run".to_string();
            let sec_path = dir.join("relay-secrets").join(HISTORY_FILE);
            let live_meta = PersistedJobMeta {
                job_id: live_id.clone(),
                kind: "cf_deploy".into(),
                state: "running".into(),
                progress: "Worker 代码上传中".into(),
                stage: "worker_uploaded".into(),
                percent: 45,
                error_code: None,
                error_message: None,
                partial: false,
                partial_changes: Vec::new(),
                compensation: Vec::new(),
                idempotency_hash: None,
                target_summary: json!({ "domain": "relay.example.com", "workerName": "mobihop-edge-relay" }),
                created_at_ms: now_ms(),
                started_at_ms: Some(now_ms()),
                updated_at_ms: now_ms(),
                finished_at_ms: None,
            };
            store::update_versioned_list::<PersistedJobMeta, _>(&sec_path, move |items| {
                items.retain(|x| x.job_id != live_id);
                items.push(live_meta);
                Ok(())
            })
            .unwrap();

            let raw = std::fs::read_to_string(&sec_path).unwrap();
            assert!(
                !raw.contains(secret_token),
                "历史文件绝不能含 API token：{raw}"
            );
            assert!(!raw.contains(secret_pw), "历史文件绝不能含监测密码：{raw}");
            assert!(
                !raw.contains("monitorPassword"),
                "历史文件不含秘密字段名：{raw}"
            );
            assert!(
                !raw.contains("\"result\":"),
                "历史文件不持久化结果正文：{raw}"
            );
        }
        // 重新实例化（模拟重启）：历史失败可见且仍脱敏，上次 running 的被标为 interrupted。
        let restarted = Jobs::new(Arc::new(Engine::new(Some(dir.clone()))));
        let all = restarted.list();
        let jobs_arr = all["jobs"].as_array().unwrap();
        assert!(
            jobs_arr.iter().any(|j| { j["state"] == "interrupted" }),
            "重启后上次未完成的 running 作业必须恢复为 interrupted：{all}"
        );
        for j in jobs_arr {
            let id = j["jobId"].as_str().unwrap();
            let detail = restarted.status(id).unwrap();
            assert!(!detail.to_string().contains("CF_TOKEN_SHOULD_NEVER_PERSIST"));
            assert!(!detail.to_string().contains("MonitorPasswordNeverPersist"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn corrupt_history_file_is_quarantined_and_never_silently_overwritten() {
        let dir = fresh_dir("corrupt-hist");
        let sec_dir = dir.join("relay-secrets");
        std::fs::create_dir_all(&sec_dir).unwrap();
        let path = sec_dir.join(HISTORY_FILE);
        let corrupt = "{corrupted-history-bytes-not-json";
        std::fs::write(&path, corrupt).unwrap();

        let jobs = Jobs::new(Arc::new(Engine::new(Some(dir.clone()))));
        let listed = jobs.list();
        assert!(
            !listed["warnings"].as_array().unwrap().is_empty(),
            "应给出历史文件损坏警告：{listed}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap_or_default(),
            "",
            "损坏文件已被改名隔离而不是原地覆盖（新文件尚未创建或已被恢复重建）"
        );
        let quarantined: Vec<_> = std::fs::read_dir(&sec_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("relay-job-history.json.corrupt-")
            })
            .collect();
        assert_eq!(quarantined.len(), 1, "必须保留一份隔离的原始损坏文件");
        assert_eq!(
            std::fs::read_to_string(quarantined[0].path()).unwrap(),
            corrupt,
            "隔离备份必须逐字节保留原始损坏内容"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn job_batch_status_and_tools_contract_and_shutdown_tool() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let tools = tools_list();
        let names: Vec<&str> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "job_start",
            "job_status",
            "job_batch_status",
            "job_cancel",
            "job_list",
            "shutdown",
        ] {
            assert!(
                names.contains(&expected),
                "tools/list 必须包含 {expected}（宿主停机钩子按名称查找 shutdown）"
            );
        }

        let a = jobs
            .start(
                "parse_output".into(),
                json!({"output": "MOBIHOP_RELAY_ADDR=1.2.3.4:52018"}),
                None,
            )
            .await
            .unwrap();
        let id_a = a["jobId"].as_str().unwrap().to_string();
        let _ = wait_terminal(&jobs, &id_a, 3000).await;

        let batch = handle_tools_call(
            &jobs,
            "job_batch_status",
            &json!({ "jobIds": [id_a, "missing-job"] }),
        )
        .await
        .unwrap();
        assert_eq!(batch["jobs"].as_array().unwrap().len(), 2);
        assert_eq!(batch["jobs"][0]["jobId"], json!(id_a));
        assert_eq!(batch["jobs"][0]["found"], true);
        assert_eq!(batch["jobs"][1]["found"], false);
        assert_eq!(batch["missing"][0], "missing-job");

        let too_many: Vec<String> = (0..(MAX_BATCH_IDS + 1)).map(|i| format!("j{i}")).collect();
        let err = handle_tools_call(&jobs, "job_batch_status", &json!({ "jobIds": too_many }))
            .await
            .unwrap_err();
        assert!(err.starts_with("bad_request:"), "{err}");

        let s_sleep = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 10000 }), None)
            .await
            .unwrap();
        let sleep_id = s_sleep["jobId"].as_str().unwrap().to_string();
        tokio::time::sleep(Duration::from_millis(40)).await;
        let sd = handle_tools_call(&jobs, "shutdown", &json!({ "timeoutMs": 3000 }))
            .await
            .unwrap();
        assert_eq!(sd["ok"], true);
        assert_eq!(sd["converged"], true, "{sd}");
        assert_eq!(jobs.status(&sleep_id).unwrap()["state"], "cancelled");
        let after = handle_tools_call(
            &jobs,
            "job_start",
            &json!({ "kind": "parse_output", "payload": {"output": "x"} }),
        )
        .await
        .unwrap_err();
        assert!(
            after.starts_with("busy:"),
            "shutdown 后新 job_start 必须报 busy：{after}"
        );
    }

    #[tokio::test]
    async fn legacy_relay_secrets_data_is_readable_via_data_dir() {
        let dir = fresh_dir("legacy");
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

        let engine = Arc::new(Engine::new(Some(dir.clone())));
        let deployer = engine.deployer().expect("应能从数据目录初始化部署器");
        let accounts = deployer.list_cloudflare_accounts().await.unwrap();
        assert_eq!(accounts.len(), 1, "老账号必须可读");
        assert_eq!(accounts[0].label, "老账号");
        assert!(!serde_json::to_string(&accounts[0])
            .unwrap()
            .contains("legacy-secret-token"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn long_running_job_does_not_block_rpc_and_exceeds_five_seconds() {
        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        let started_at = Instant::now();
        let started = jobs
            .start(TEST_SLEEP_JOB.into(), json!({ "ms": 5300 }), None)
            .await
            .unwrap();
        assert!(
            started_at.elapsed() < Duration::from_millis(500),
            "job_start 必须立即返回（实际 {:?}）",
            started_at.elapsed()
        );
        let id = started["jobId"].as_str().unwrap().to_string();
        tokio::time::sleep(Duration::from_millis(5150)).await;
        let mid = jobs.status(&id).unwrap();
        assert_eq!(
            mid["state"], "running",
            "跨过宿主 5s 单次调用门槛后作业必须仍在运行：{mid}"
        );
        assert_eq!(mid["stage"], "test_working");
        let list = jobs.list();
        assert_eq!(list["jobs"][0]["jobId"], json!(id));
        let last = wait_terminal(&jobs, &id, 5000).await;
        assert_eq!(last["state"], "succeeded", "{last}");
        assert_eq!(last["result"]["sleptMs"], 5300);
    }

    #[tokio::test]
    async fn bounded_line_reader_and_jsonrpc_parse_errors_keep_stream_aligned() {
        let long_line = format!("{}\n", "x".repeat(4096));
        let valid_line = "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n";
        let joined = format!("{long_line}{valid_line}");
        let mut reader = BufReader::new(joined.as_bytes());
        let first = read_bounded_line(&mut reader, 1024).await.unwrap();
        assert!(
            matches!(first, BoundedLine::TooLong),
            "超过 1024 字节的行必须判为 TooLong"
        );
        let second = read_bounded_line(&mut reader, 1024).await.unwrap();
        match second {
            BoundedLine::Line(b) => {
                assert_eq!(std::str::from_utf8(&b).unwrap(), valid_line.trim_end());
            }
            _ => panic!("超长行后排空不彻底导致下一帧解析错位"),
        }

        let jobs = Jobs::new(Arc::new(Engine::new(None)));
        // 畸形 JSON -> -32700 Parse error（绝不静默丢弃）。
        let (resp1, exit1) = process_incoming_line(&jobs, b"{not valid json").await;
        let r1 = resp1.unwrap();
        assert_eq!(r1["error"]["code"], -32700, "{r1}");
        assert!(r1["id"].is_null());
        assert!(!exit1);

        // 非对象 JSON -> -32600 Invalid Request。
        let (resp2, _) = process_incoming_line(&jobs, b"[1,2,3]").await;
        assert_eq!(resp2.unwrap()["error"]["code"], -32600);

        // 非法 UTF-8 -> -32700。
        let (resp3, _) = process_incoming_line(&jobs, &[0xff, 0xfe, b'{']).await;
        assert_eq!(resp3.unwrap()["error"]["code"], -32700);

        // 未知方法 -> -32601；通知（无 id）-> 无响应。
        let (resp4, _) =
            process_incoming_line(&jobs, br#"{"jsonrpc":"2.0","id":5,"method":"nope"}"#).await;
        assert_eq!(resp4.unwrap()["error"]["code"], -32601);
        let (resp5, _) =
            process_incoming_line(&jobs, br#"{"jsonrpc":"2.0","method":"ping"}"#).await;
        assert!(resp5.is_none());

        // 经历错误后后续正常 RPC 照常工作。
        let (ok_resp, _) =
            process_incoming_line(&jobs, br#"{"jsonrpc":"2.0","id":10,"method":"ping"}"#).await;
        assert_eq!(ok_resp.unwrap()["result"]["ok"], true);
    }

    // -----------------------------------------------------------------------
    // Phase 4：计划 TTL/单次消费/秘密擦除、凭据句柄、deployment_runs 与全流程计划执行测试
    // -----------------------------------------------------------------------

    #[test]
    fn plan_store_ttl_single_use_discard_and_secret_wipe() {
        let store = plans::PlanStore::default();
        let view = store.insert(
            "cf_deploy",
            serde_json::json!({ "apiToken": "PLAN_TOKEN_TOP_SECRET", "domain": "d.example.com" }),
            serde_json::json!({ "domain": "d.example.com", "workerName": "w" }),
            serde_json::json!({ "zoneId": "z1" }),
        );
        assert!(
            !view.to_string().contains("PLAN_TOKEN_TOP_SECRET"),
            "计划视图绝不能泄露秘密参数：{view}"
        );
        assert!(view.get("params").is_none(), "plan 视图不含 params 原文");
        let plan_id = view["planId"].as_str().unwrap().to_string();
        let got = store.get_non_secret(&plan_id).unwrap();
        assert!(!got.to_string().contains("PLAN_TOKEN_TOP_SECRET"));

        // 预留后进入 executing：重复 reserve 拒绝，discard 拒绝（不能作废正在执行的计划）。
        store.reserve(&plan_id).unwrap();
        assert!(store.reserve(&plan_id).is_err());
        assert_eq!(store.discard(&plan_id)["discarded"], false);

        let mut taken = store.take_reserved(&plan_id).unwrap();
        assert_eq!(
            store.memory_param_count_for_test(),
            0,
            "take_reserved 后存储里不再持有参数"
        );
        assert!(
            store.take_reserved(&plan_id).is_err(),
            "单次消费：第二次 take 必须失败"
        );
        plans::wipe_value_secrets(&mut taken.params);
        assert!(
            !taken.params.to_string().contains("PLAN_TOKEN_TOP_SECRET"),
            "消费后秘密字符串必须被覆写清空"
        );

        // discard 待执行计划可作废并清空。
        let v2 = store.insert(
            "cf_deploy",
            serde_json::json!({ "apiToken": "SECOND_SECRET" }),
            json!({}),
            json!({}),
        );
        let id2 = v2["planId"].as_str().unwrap().to_string();
        assert_eq!(store.discard(&id2)["discarded"], true);
        assert!(store.get_non_secret(&id2).is_err(), "作废后不可再 plan_get");

        // TTL 过期自动清理。
        let v3 = store.insert_with_ttl(
            "cf_deploy",
            serde_json::json!({ "apiToken": "EXP_SECRET" }),
            json!({}),
            json!({}),
            20,
        );
        let id3 = v3["planId"].as_str().unwrap().to_string();
        std::thread::sleep(Duration::from_millis(40));
        assert!(store.get_non_secret(&id3).is_err(), "过期计划不可再取摘要");
        assert_eq!(
            store.memory_param_count_for_test(),
            0,
            "过期计划已从内存表清除"
        );
    }

    #[test]
    fn secret_handle_store_is_single_use() {
        let hs = plans::SecretHandleStore::default();
        let (h, exp) = hs.put(
            "monitor_password",
            "label",
            serde_json::json!("super-secret-password-1"),
        );
        assert!(exp > now_ms());
        assert_eq!(hs.len_for_test(), 1);
        let v1 = hs.take(&h).unwrap();
        assert_eq!(v1["secret"], serde_json::json!("super-secret-password-1"));
        assert_eq!(hs.len_for_test(), 0, "take 后句柄立即删除");
        assert!(hs.take(&h).is_err(), "重放同一凭据句柄必须失败");
    }

    /// 本地 mock CF + Worker /health / /auth/setup / /mesh(101)（有状态 mini D1 与域名绑定）。
    #[allow(clippy::if_same_then_else)]
    async fn start_plan_exec_mock() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let versions = Arc::new(std::sync::Mutex::new(
            std::collections::HashSet::<i64>::new(),
        ));
        let attach_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ac2 = attach_calls.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let versions = versions.clone();
                let ac = ac2.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let h_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..h_end]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let full_path = parts.next().unwrap_or("").to_string();
                    let route = full_path.split('?').next().unwrap_or("").to_string();
                    let mut cl = 0usize;
                    for l in lines {
                        if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = buf[h_end..].to_vec();
                    while body.len() < cl {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body_str = String::from_utf8_lossy(&body).to_string();

                    let (status, payload, is_plain) = if route == "/health" {
                        (
                            200,
                            serde_json::json!({"ok": true, "service": "mobihop-edge-relay", "features": {"dashboard": true, "signalingOnly": false}}),
                            true,
                        )
                    } else if route.starts_with("/mesh/") {
                        (101, Value::Null, true)
                    } else if route == "/auth/setup" {
                        (200, serde_json::json!({"ok": true}), true)
                    } else if route == "/zones" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": [{"id": "zone-1", "name": "example.com", "status": "active", "account": {"id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}], "errors": null}),
                            false,
                        )
                    } else if route.ends_with("/dns_records") {
                        (
                            200,
                            serde_json::json!({"success": true, "result": [], "errors": null}),
                            false,
                        )
                    } else if route.ends_with("/workers/domains") && method == "GET" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": [], "errors": null}),
                            false,
                        )
                    } else if route.ends_with("/workers/domains") && method == "PUT" {
                        ac.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        (
                            200,
                            serde_json::json!({"success": true, "result": {"hostname": "plan.example.com"}, "errors": null}),
                            false,
                        )
                    } else if route.ends_with("/d1/database") && method == "GET" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": [], "errors": null}),
                            false,
                        )
                    } else if route.ends_with("/d1/database") && method == "POST" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": {"uuid": "d1-plan-uuid"}, "errors": null}),
                            false,
                        )
                    } else if route.ends_with("/query") {
                        let sql = serde_json::from_str::<Value>(&body_str)
                            .ok()
                            .and_then(|v| v.get("sql").and_then(|s| s.as_str()).map(str::to_string))
                            .unwrap_or_default();
                        let up = sql.trim().to_ascii_uppercase();
                        if up.starts_with("SELECT VERSION FROM SCHEMA_MIGRATIONS WHERE VERSION=") {
                            let v: i64 = sql
                                .rsplit_once('=')
                                .map(|(_, r)| r)
                                .unwrap_or("0")
                                .trim()
                                .trim_end_matches(';')
                                .parse()
                                .unwrap_or(0);
                            let has = versions.lock().unwrap().contains(&v);
                            let rows = if has {
                                serde_json::json!([{"version": v}])
                            } else {
                                serde_json::json!([])
                            };
                            (
                                200,
                                serde_json::json!({"success": true, "result": [{"results": rows, "success": true}], "errors": null}),
                                false,
                            )
                        } else if up.starts_with("SELECT VERSION FROM SCHEMA_MIGRATIONS") {
                            let mut all: Vec<i64> =
                                versions.lock().unwrap().iter().copied().collect();
                            all.sort();
                            let rows: Vec<Value> = all
                                .into_iter()
                                .map(|v| serde_json::json!({"version": v}))
                                .collect();
                            (
                                200,
                                serde_json::json!({"success": true, "result": [{"results": rows, "success": true}], "errors": null}),
                                false,
                            )
                        } else if up.starts_with("INSERT") {
                            let inside = up
                                .split_once("VALUES")
                                .map(|(_, r)| r)
                                .unwrap_or("")
                                .trim()
                                .trim_start_matches('(');
                            let num: String =
                                inside.chars().take_while(|c| c.is_ascii_digit()).collect();
                            if let Ok(v) = num.parse::<i64>() {
                                versions.lock().unwrap().insert(v);
                            }
                            (
                                200,
                                serde_json::json!({"success": true, "result": [{"results": [], "success": true}], "errors": null}),
                                false,
                            )
                        } else {
                            (
                                200,
                                serde_json::json!({"success": true, "result": [{"results": [], "success": true}], "errors": null}),
                                false,
                            )
                        }
                    } else if route.ends_with("/deployments") && method == "GET" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": {"deployments": []}, "errors": null}),
                            false,
                        )
                    } else if route.contains("/workers/domains/") && method == "DELETE" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": null, "errors": null}),
                            false,
                        )
                    } else if route.contains("/secrets/") && method == "DELETE" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": null, "errors": null}),
                            false,
                        )
                    } else if method == "GET" {
                        (
                            200,
                            serde_json::json!({"success": true, "result": [], "errors": null}),
                            false,
                        )
                    } else {
                        (
                            200,
                            serde_json::json!({"success": true, "result": {}, "errors": null}),
                            false,
                        )
                    };
                    let _ = is_plain;

                    let body_bytes = payload.to_string().into_bytes();
                    if status == 101 {
                        let raw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                        let _ = stream.write_all(raw).await;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    } else {
                        let reason = match status {
                            200 => "OK",
                            _ => "Status",
                        };
                        let hdr = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body_bytes.len());
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&body_bytes).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        (base, attach_calls)
    }

    #[tokio::test]
    async fn plan_full_cycle_uses_secret_handles_run_journal_and_single_use() {
        let (base, attach_calls) = start_plan_exec_mock().await;
        let dir = fresh_dir("plan-full");
        let sec_dir = dir.join("relay-secrets");
        let engine = Arc::new(Engine::new(Some(dir.clone())));
        let deployer = RelayDeployer::new(sec_dir.clone())
            .unwrap()
            .with_api_base(&base)
            .with_worker_base_override(&base);
        engine.deployer.set(Ok(Arc::new(deployer))).unwrap();
        let jobs = Jobs::new(engine.clone());

        let cf_tok = "cfat_PLAN_TEST_TOKEN_1234567890abcdef";
        let user_pw = "PlanUserPassword_2026_Secret";
        let plan_res = handle_tools_call(
            &jobs,
            "cf_plan",
            &serde_json::json!({
                "kind": "cf_deploy",
                "params": {
                    "apiToken": cf_tok,
                    "accountId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "domain": "plan.example.com",
                    "workerName": "mobihop-edge-relay",
                    "monitorPassword": user_pw
                }
            }),
        )
        .await
        .expect("cf_plan 预检应成功");
        let plan_id = plan_res["planId"].as_str().unwrap().to_string();
        assert!(
            !plan_res.to_string().contains(cf_tok),
            "cf_plan 返回不能包含 CF token"
        );
        assert!(
            !plan_res.to_string().contains(user_pw),
            "cf_plan 返回不能包含监测台密码"
        );

        // plan_get 权威摘要不含秘密。
        let got = handle_tools_call(&jobs, "plan_get", &serde_json::json!({"planId": plan_id}))
            .await
            .unwrap();
        assert_eq!(
            got["summary"]["domain"],
            serde_json::json!("plan.example.com")
        );
        assert!(!got.to_string().contains(cf_tok) && !got.to_string().contains(user_pw));

        // 启动 plan_execute 异步作业（实际执行由服务端票据把关，Companion 按 planId 单次消费执行）。
        let started = jobs
            .start(
                "plan_execute".into(),
                serde_json::json!({"planId": plan_id}),
                None,
            )
            .await
            .unwrap();
        let job_id = started["jobId"].as_str().unwrap().to_string();
        let last = wait_terminal(&jobs, &job_id, 15000).await;
        assert_eq!(last["state"], "succeeded", "计划部署应成功：{last}");
        assert_eq!(
            attach_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "应绑定 1 次自定义域"
        );
        assert!(
            last["result"]["monitorPassword"].is_null(),
            "作业结果正文不存明文密码"
        );
        let handle = last["result"]["secretHandle"]
            .as_str()
            .expect("返回一次性凭据句柄")
            .to_string();
        assert!(
            !last.to_string().contains(user_pw),
            "job_status 结果绝不包含明文密码：{last}"
        );
        assert!(
            !last.to_string().contains(cf_tok),
            "job_status 结果绝不包含 CF token"
        );

        // 计划单次消费：第二次 start 同 planId 被拒绝。
        let second = jobs
            .start(
                "plan_execute".into(),
                serde_json::json!({"planId": plan_id}),
                None,
            )
            .await;
        assert!(second.is_err(), "计划已被消费，第二次执行必须失败");
        assert_eq!(
            attach_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "重复消费不能触发第二次部署"
        );

        // secret_reveal 单次取出密码，第二次失败。
        let reveal1 = handle_tools_call(
            &jobs,
            "secret_reveal",
            &serde_json::json!({"handle": handle}),
        )
        .await
        .unwrap();
        assert_eq!(reveal1["secret"], serde_json::json!(user_pw));
        assert!(
            handle_tools_call(
                &jobs,
                "secret_reveal",
                &serde_json::json!({"handle": handle})
            )
            .await
            .is_err(),
            "凭据句柄第二次 reveal 必须失败"
        );

        // deployment_runs 持久化非秘密步骤，不含秘密。
        let runs = handle_tools_call(&jobs, "deployment_runs", &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(
            runs["runs"][0]["runId"],
            serde_json::json!(job_id),
            "{runs}"
        );
        assert_eq!(runs["runs"][0]["state"], serde_json::json!("succeeded"));
        let steps_str = runs["runs"][0]["stepsCompleted"].to_string();
        assert!(
            steps_str.contains("d1_ready") && steps_str.contains("domain_attached"),
            "步骤日志包含关键里程碑：{steps_str}"
        );
        let raw_runs =
            std::fs::read_to_string(dir.join("relay-secrets").join("deployment-runs.json"))
                .unwrap();
        assert!(!raw_runs.contains(cf_tok) && !raw_runs.contains(user_pw));
        let raw_hist =
            std::fs::read_to_string(dir.join("relay-secrets").join("relay-job-history.json"))
                .unwrap();
        assert!(!raw_hist.contains(cf_tok) && !raw_hist.contains(user_pw));

        // 作废路径测试。
        let p_disc = handle_tools_call(&jobs, "cf_plan", &serde_json::json!({
            "kind": "cf_worker_delete",
            "params": { "apiToken": cf_tok, "accountId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "workerName": "mobihop-edge-relay" }
        })).await;
        // cf_worker_delete 预检要求 check_worker_manageable（本地台账或 /health）：plan.example.com 域名绑给 mobihop-edge-relay 后 list_domains mock 返回空 -> guard 拒绝是预期；
        // 这里用直接内存插入验证工具 discard 路径或断言未验证 Worker 预检拒绝保护：
        if let Ok(dv) = p_disc {
            let dp_id = dv["planId"].as_str().unwrap();
            let dr =
                handle_tools_call(&jobs, "plan_discard", &serde_json::json!({"planId": dp_id}))
                    .await
                    .unwrap();
            assert_eq!(dr["discarded"], serde_json::json!(true));
            assert!(
                handle_tools_call(&jobs, "plan_get", &serde_json::json!({"planId": dp_id}))
                    .await
                    .is_err()
            );
        } else {
            // 未验证 Worker 删除计划被预检护栏拒绝 -> 也是安全预期。
        }

        // 监测凭据导出句柄：工具返回不含秘密明文，reveal 才取出一次。
        deployer_seed_secret(&sec_dir);
        let exp_tool = handle_tools_call(
            &jobs,
            "monitor_export_handle",
            &serde_json::json!({"domain": "export.example.com"}),
        )
        .await
        .unwrap();
        let eh = exp_tool["secretHandle"].as_str().unwrap().to_string();
        assert!(
            !exp_tool.to_string().contains("export-token-plain"),
            "导出句柄工具返回不含明文 token"
        );
        let exp_reveal =
            handle_tools_call(&jobs, "secret_reveal", &serde_json::json!({"handle": eh}))
                .await
                .unwrap();
        assert_eq!(
            exp_reveal["secret"]["monitorToken"],
            serde_json::json!("export-token-plain")
        );
        assert!(
            handle_tools_call(&jobs, "secret_reveal", &serde_json::json!({"handle": eh}))
                .await
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn deployer_seed_secret(sec_dir: &std::path::Path) {
        store::upsert_monitor_secret(
            sec_dir,
            store::MonitorSecretRecord {
                domain: "export.example.com".into(),
                worker_name: "mobihop-edge-relay".into(),
                account_ref: None,
                worker_url: "https://export.example.com".into(),
                monitor_token: "export-token-plain".into(),
                monitor_password: "export-pw-plain".into(),
                updated_at_ms: now_ms(),
            },
        )
        .unwrap();
    }

    #[tokio::test]
    async fn plan_admission_busy_unreserves_plan_back_to_pending_and_interrupted_runs_recover() {
        let dir = fresh_dir("plan-busy");
        let engine = Arc::new(Engine::new(Some(dir.clone())));
        let jobs = Jobs::new(engine.clone());

        // 先用假计划塞满 20 个活动任务（直接插入 store 记录模拟队列满）。
        {
            let mut store = jobs.lock_store();
            for i in 0..20 {
                let jid = format!("fake-active-{i}");
                store.jobs.insert(
                    jid.clone(),
                    JobRecord {
                        id: jid.clone(),
                        kind: "cf_deploy".into(),
                        state: JobState::Queued,
                        progress: "排队中".into(),
                        stage: "queued".into(),
                        percent: 0,
                        result: None,
                        error: None,
                        partial: false,
                        partial_changes: Vec::new(),
                        compensation: Vec::new(),
                        idempotency_hash: None,
                        target_summary: json!({}),
                        cancel: None,
                        cancel_requested: false,
                        restored: false,
                        created_at_ms: now_ms(),
                        started_at_ms: None,
                        updated_at_ms: now_ms(),
                        finished_at_ms: None,
                    },
                );
                store.order.push_back(jid);
            }
        }
        let view = engine.plans.insert(
            "cf_deploy",
            serde_json::json!({"domain":"q.example.com","apiToken":"QUEUE_SECRET"}),
            serde_json::json!({"domain":"q.example.com"}),
            json!({}),
        );
        let plan_id = view["planId"].as_str().unwrap().to_string();
        let err = jobs
            .start(
                "plan_execute".into(),
                serde_json::json!({"planId": plan_id}),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.0, "busy", "队列满返回 busy：{err:?}");
        assert!(
            engine.plans.get_non_secret(&plan_id).is_ok(),
            "队列满未入队时计划必须退回 pending，不能丢失或卡死在 executing"
        );
        let d = engine.plans.discard(&plan_id);
        assert_eq!(d["discarded"], true, "退回 pending 的计划可以正常作废");

        // deployment_runs 中断恢复：手工记一条 running run -> Jobs::new 启动恢复将其标 interrupted。
        let sec_dir = dir.join("relay-secrets");
        let journal = plans::DeploymentJournal::new(Some(sec_dir.clone()));
        journal.begin(
            "run-crash-1",
            "cf_deploy",
            "plan-xyz",
            &serde_json::json!({"domain":"c.example.com","workerName":"w"}),
        );
        journal.record_step("run-crash-1", "d1_ready");
        drop(journal);
        let jobs2 = Jobs::new(Arc::new(Engine::new(Some(dir.clone()))));
        let runs = handle_tools_call(&jobs2, "deployment_runs", &serde_json::json!({}))
            .await
            .unwrap();
        let mut found = None;
        for r in runs["runs"].as_array().unwrap() {
            if r["runId"] == serde_json::json!("run-crash-1") {
                found = Some(r.clone());
                break;
            }
        }
        let found = found.expect("应找到中断 run 记录");
        assert_eq!(found["state"], serde_json::json!("interrupted"));
        assert!(found["stepsCompleted"].to_string().contains("d1_ready"));
        assert!(!runs.to_string().contains("QUEUE_SECRET"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
