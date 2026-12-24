//! Phase 4：Cloudflare 计划（`cf_plan` / `plan_get` / `plan_discard` / `plan_execute`）保管、
//! `deployment_runs` 非秘密步骤日志，以及一次性安全凭据句柄存储。
//!
//! 安全原则：
//! - **秘密只活在 Companion 内存**：`plan_get` 返回的摘要/预检字段绝不包含 `apiToken`、
//!   `monitorPassword` 等秘密；参数明文仅存于 `PlanStore` 内存，消费后从内存移除并覆写清空字符串缓冲区；
//! - **TTL + 单次消费**：计划默认 10 分钟过期；进入执行即原子地从待执行表转移到执行中表，重复执行直接拒绝；
//!   若因队列满/停机未成功入队，会退回待执行表避免丢计划；
//! - **凭据句柄单次取出**：密码等敏感结果写入 `SecretHandleStore`（默认 2 分钟 TTL），只把不透明句柄放进
//!   `job_status.result`；`secret_reveal` 取出时立即删除句柄（防重放、防 iframe 轮询偷读）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use mhop_relay_contract::{
    CloudflareDeleteWorkerRequest, CloudflareDeployRequest, CloudflareRollbackRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::relay_deploy::{mask_secret, PasswordResetRequest, RelayDeployer};
use crate::Engine;
use mhop_relay_contract::store;

pub(crate) const PLAN_TTL_MS: u64 = 10 * 60 * 1000;
pub(crate) const SECRET_HANDLE_TTL_MS: u64 = 120 * 1000;

pub(crate) const PLAN_KINDS: &[&str] = &[
    "cf_deploy",
    "cf_rollback",
    "cf_worker_delete",
    "cf_password_reset",
];

pub(crate) struct StoredPlan {
    pub(crate) plan_id: String,
    pub(crate) kind: String,
    pub(crate) params: Value,
    pub(crate) summary: Value,
    pub(crate) preflight: Value,
    pub(crate) created_at_ms: u64,
    pub(crate) expires_at_ms: u64,
}

#[derive(Default)]
struct PlanMaps {
    pending: HashMap<String, StoredPlan>,
    executing: HashMap<String, StoredPlan>,
}

#[derive(Default)]
pub(crate) struct PlanStore {
    inner: StdMutex<PlanMaps>,
}

impl PlanStore {
    fn prune_expired_locked(maps: &mut PlanMaps) {
        let now = now_ms();
        maps.pending.retain(|_, p| {
            if p.expires_at_ms <= now {
                wipe_value_secrets(&mut p.params);
                false
            } else {
                true
            }
        });
        if maps.pending.len() > 64 {
            // 超容量时按创建时间丢弃最旧的待执行计划并清秘密。
            let mut ids: Vec<(String, u64)> = maps
                .pending
                .iter()
                .map(|(k, p)| (k.clone(), p.created_at_ms))
                .collect();
            ids.sort_by_key(|(_, ts)| *ts);
            let excess = maps.pending.len() - 64;
            for (id, _) in ids.into_iter().take(excess) {
                if let Some(mut old) = maps.pending.remove(&id) {
                    wipe_value_secrets(&mut old.params);
                }
            }
        }
    }

    pub(crate) fn insert(
        &self,
        kind: &str,
        params: Value,
        summary: Value,
        preflight: Value,
    ) -> Value {
        self.insert_with_ttl(kind, params, summary, preflight, PLAN_TTL_MS)
    }

    pub(crate) fn insert_with_ttl(
        &self,
        kind: &str,
        params: Value,
        summary: Value,
        preflight: Value,
        ttl_ms: u64,
    ) -> Value {
        let plan_id = format!("plan-{}-{}", now_ms(), random_hex_short(12));
        let now = now_ms();
        let expires_at_ms = now + ttl_ms;
        let plan = StoredPlan {
            plan_id: plan_id.clone(),
            kind: kind.to_string(),
            params,
            summary,
            preflight,
            created_at_ms: now,
            expires_at_ms,
        };
        let view = plan_to_view(&plan, false);
        let mut maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut maps);
        maps.pending.insert(plan_id, plan);
        view
    }

    pub(crate) fn get_non_secret(&self, plan_id: &str) -> Result<Value, String> {
        let mut maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut maps);
        if let Some(p) = maps.pending.get(plan_id) {
            return Ok(plan_to_view(p, false));
        }
        if let Some(p) = maps.executing.get(plan_id) {
            return Ok(plan_to_view(p, true));
        }
        Err("计划不存在、已过期或已被消费".to_string())
    }

    pub(crate) fn reserve(&self, plan_id: &str) -> Result<(), String> {
        let mut maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut maps);
        if maps.executing.contains_key(plan_id) {
            return Err("计划正在执行中，不能重复执行".into());
        }
        let plan = maps
            .pending
            .remove(plan_id)
            .ok_or_else(|| "计划不存在、已过期或已被消费".to_string())?;
        if plan.expires_at_ms <= now_ms() {
            let mut p = plan;
            wipe_value_secrets(&mut p.params);
            return Err("计划已过期，请重新生成计划".into());
        }
        maps.executing.insert(plan_id.to_string(), plan);
        Ok(())
    }

    pub(crate) fn unreserve(&self, plan_id: &str) {
        let mut maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(plan) = maps.executing.remove(plan_id) {
            if plan.expires_at_ms > now_ms() {
                maps.pending.insert(plan_id.to_string(), plan);
            } else {
                let mut p = plan;
                wipe_value_secrets(&mut p.params);
            }
        }
    }

    pub(crate) fn take_reserved(&self, plan_id: &str) -> Result<StoredPlan, String> {
        let mut maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        maps.executing
            .remove(plan_id)
            .ok_or_else(|| "计划未处于可执行状态（可能已被并发消费）".to_string())
    }

    pub(crate) fn discard(&self, plan_id: &str) -> Value {
        let mut maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut maps);
        if maps.executing.contains_key(plan_id) {
            return json!({
                "ok": false,
                "discarded": false,
                "reason": "plan_already_executing",
                "message": "计划已进入执行，不可再作废（如需停止请取消对应作业）",
            });
        }
        if let Some(mut old) = maps.pending.remove(plan_id) {
            wipe_value_secrets(&mut old.params);
            return json!({ "ok": true, "discarded": true, "planId": plan_id });
        }
        json!({ "ok": true, "discarded": false, "reason": "plan_not_found" })
    }

    /// 作业准入时读取底层 kind 与参数（短暂克隆用于计算资源键与秘密脱敏表，用完立即覆写清空）。
    pub(crate) fn underlying_profile(&self, plan_id: &str) -> Option<(String, Value, Value)> {
        let mut maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut maps);
        let p = maps
            .executing
            .get(plan_id)
            .or_else(|| maps.pending.get(plan_id))?;
        Some((p.kind.clone(), p.params.clone(), p.summary.clone()))
    }

    #[cfg(test)]
    pub(crate) fn memory_param_count_for_test(&self) -> usize {
        let maps = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        maps.pending.len() + maps.executing.len()
    }
}

fn plan_to_view(p: &StoredPlan, executing: bool) -> Value {
    json!({
        "planId": p.plan_id,
        "kind": p.kind,
        "summary": p.summary,
        "preflight": p.preflight,
        "createdAtMs": p.created_at_ms,
        "expiresAtMs": p.expires_at_ms,
        "executing": executing,
    })
}

/// 安全 Rust 覆写字符串堆缓冲区后清空（best-effort 内存秘密擦除，不引入新依赖、不用 unsafe）。
fn wipe_string(s: &mut String) {
    let cap = s.capacity();
    s.clear();
    if cap > 0 {
        s.extend(std::iter::repeat_n('0', cap));
        s.clear();
    }
}

/// 覆写并清空 `Value` 中所有字符串（消费/作废计划后调用）。
pub(crate) fn wipe_value_secrets(v: &mut Value) {
    match v {
        Value::String(s) => wipe_string(s),
        Value::Array(arr) => {
            for item in arr {
                wipe_value_secrets(item);
            }
        }
        Value::Object(map) => {
            for (_, item) in map.iter_mut() {
                wipe_value_secrets(item);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// 一次性安全凭据句柄（密码 / 监测凭据导出，单次取出）
// ---------------------------------------------------------------------------

struct HandleEntry {
    kind: String,
    label: String,
    payload: Value,
    expires_at_ms: u64,
}

#[derive(Default)]
pub(crate) struct SecretHandleStore {
    inner: StdMutex<HashMap<String, HandleEntry>>,
}

impl SecretHandleStore {
    pub(crate) fn put(&self, kind: &str, label: &str, mut payload: Value) -> (String, u64) {
        let handle = format!("sh-{}", random_hex_short(20));
        let now = now_ms();
        let expires_at_ms = now + SECRET_HANDLE_TTL_MS;
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, e| e.expires_at_ms > now);
        map.insert(
            handle.clone(),
            HandleEntry {
                kind: kind.to_string(),
                label: label.to_string(),
                payload: payload.take(),
                expires_at_ms,
            },
        );
        (handle, expires_at_ms)
    }

    /// 单次取出：在锁内立即删除句柄（无论后续是否展示，再次调用永远取不到）。
    pub(crate) fn take(&self, handle: &str) -> Result<Value, String> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_ms();
        map.retain(|_, e| e.expires_at_ms > now);
        let entry = map
            .remove(handle.trim())
            .ok_or_else(|| "凭据句柄不存在、已过期或已被取出".to_string())?;
        Ok(json!({
            "ok": true,
            "kind": entry.kind,
            "label": entry.label,
            "secret": entry.payload,
            "consumed": true,
            "warning": "此凭据句柄已失效（单次使用）；请立即复制并妥善保存，请勿粘贴到公开渠道",
        }))
    }

    #[cfg(test)]
    pub(crate) fn len_for_test(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

fn random_hex_short(nbytes: usize) -> String {
    store::sha256_hex(format!("{}:{}", now_ms(), rand::random::<u64>()).as_bytes())[..nbytes * 2]
        .to_string()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// `deployment_runs` 非秘密执行步骤日志（持久化在受限秘密目录）
// ---------------------------------------------------------------------------

const RUNS_FILE: &str = "deployment-runs.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DeploymentRunRecord {
    pub run_id: String,
    pub kind: String,
    pub plan_id_hash: Option<String>,
    pub domain: Option<String>,
    pub worker_name: Option<String>,
    pub account_masked: Option<String>,
    pub state: String,
    #[serde(default)]
    pub steps_completed: Vec<String>,
    #[serde(default)]
    pub compensation: Vec<String>,
    #[serde(default)]
    pub residuals: Vec<String>,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Default)]
pub(crate) struct DeploymentJournal {
    secret_dir: Option<PathBuf>,
}

impl DeploymentJournal {
    pub(crate) fn new(secret_dir: Option<PathBuf>) -> Self {
        Self { secret_dir }
    }

    fn path(&self) -> Option<PathBuf> {
        self.secret_dir.as_ref().map(|d| d.join(RUNS_FILE))
    }

    pub(crate) fn begin(&self, run_id: &str, kind: &str, plan_id: &str, summary: &Value) {
        let Some(path) = self.path() else { return };
        let run_id_c = run_id.to_string();
        let kind_c = kind.to_string();
        let plan_hash = store::sha256_hex(plan_id.as_bytes())[..16].to_string();
        let domain = summary
            .get("domain")
            .and_then(Value::as_str)
            .map(str::to_string);
        let worker_name = summary
            .get("workerName")
            .and_then(Value::as_str)
            .map(str::to_string);
        let account_masked = summary
            .get("accountMasked")
            .and_then(Value::as_str)
            .map(str::to_string);
        let _ = store::update_versioned_list::<DeploymentRunRecord, _>(&path, move |items| {
            items.retain(|r| r.run_id != run_id_c);
            let now = now_ms();
            items.push(DeploymentRunRecord {
                run_id: run_id_c.clone(),
                kind: kind_c,
                plan_id_hash: Some(plan_hash),
                domain,
                worker_name,
                account_masked,
                state: "running".into(),
                steps_completed: Vec::new(),
                compensation: Vec::new(),
                residuals: Vec::new(),
                started_at_ms: now,
                updated_at_ms: now,
            });
            trim_runs(items);
            Ok(())
        });
    }

    pub(crate) fn record_step(&self, run_id: &str, step: &str) {
        let Some(path) = self.path() else { return };
        if !is_known_step(step) {
            return;
        }
        let run_id_c = run_id.to_string();
        let step_c = step.to_string();
        let _ = store::update_versioned_list::<DeploymentRunRecord, _>(&path, move |items| {
            if let Some(r) = items.iter_mut().find(|r| r.run_id == run_id_c) {
                if r.steps_completed.last() != Some(&step_c) {
                    r.steps_completed.push(step_c);
                    if r.steps_completed.len() > 40 {
                        let drop_n = r.steps_completed.len() - 40;
                        r.steps_completed.drain(0..drop_n);
                    }
                }
                r.updated_at_ms = now_ms();
            }
            Ok(())
        });
    }

    pub(crate) fn finish(
        &self,
        run_id: &str,
        state: &str,
        compensation: &[String],
        residuals: &[String],
    ) {
        let Some(path) = self.path() else { return };
        let run_id_c = run_id.to_string();
        let state_c = state.to_string();
        let comp_c = compensation.to_vec();
        let res_c = residuals.to_vec();
        let _ = store::update_versioned_list::<DeploymentRunRecord, _>(&path, move |items| {
            if let Some(r) = items.iter_mut().find(|r| r.run_id == run_id_c) {
                r.state = state_c;
                r.compensation = comp_c;
                r.residuals = res_c;
                r.updated_at_ms = now_ms();
            }
            trim_runs(items);
            Ok(())
        });
    }

    pub(crate) fn list(secret_dir: Option<&Path>, limit: usize) -> Value {
        let Some(dir) = secret_dir else {
            return json!({ "runs": [], "note": "未注入数据目录" });
        };
        let path = dir.join(RUNS_FILE);
        if !path.is_file() {
            return json!({ "runs": [] });
        }
        match store::read_versioned_list::<DeploymentRunRecord>(&path) {
            Ok(mut items) => {
                items.sort_by_key(|a| std::cmp::Reverse(a.updated_at_ms));
                let take_n = limit.min(items.len());
                let rows: Vec<Value> = items
                    .into_iter()
                    .take(take_n)
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                    .collect();
                json!({ "runs": rows })
            }
            Err(e) => json!({
                "runs": [],
                "warnings": [format!("读取 deployment_runs 失败（原文件未改动）：{e}")]
            }),
        }
    }

    /// 启动恢复：上次进程退出时仍处于 `running` 的执行记录标为 `interrupted` 并写明已完成步骤可供核对。
    pub(crate) fn recover_interrupted(secret_dir: Option<&Path>) {
        let Some(dir) = secret_dir else { return };
        let path = dir.join(RUNS_FILE);
        if !path.is_file() {
            return;
        }
        let _ = store::update_versioned_list::<DeploymentRunRecord, _>(&path, |items| {
            for r in items.iter_mut() {
                if r.state == "running" {
                    r.state = "interrupted".into();
                    r.residuals.push(
                        "Companion 上次退出时执行未完成；请对照 stepsCompleted 核对云端实际状态后决定是否重试"
                            .into(),
                    );
                    r.updated_at_ms = now_ms();
                }
            }
            Ok(())
        });
    }
}

fn trim_runs(items: &mut Vec<DeploymentRunRecord>) {
    items.sort_by_key(|a| std::cmp::Reverse(a.updated_at_ms));
    if items.len() > 80 {
        items.truncate(80);
    }
}

fn is_known_step(step: &str) -> bool {
    matches!(
        step,
        "deploy_start"
            | "preflight"
            | "d1_ready"
            | "worker_uploaded"
            | "attach_domain"
            | "domain_attached"
            | "monitor_password"
            | "reset_precheck"
            | "reset_secret_put"
            | "auth_reset"
            | "reset_cleanup"
            | "reset_save_local"
            | "verify"
            | "finalize"
    )
}

// ---------------------------------------------------------------------------
// 计划预检（只读网络调用 + 严格本地参数校验；绝不修改云端资源）
// ---------------------------------------------------------------------------

pub(crate) async fn create_plan(
    engine: &Arc<Engine>,
    args: &Value,
) -> Result<Value, (String, String)> {
    let kind = args
        .get("kind")
        .or_else(|| args.get("operation"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !PLAN_KINDS.contains(&kind) {
        return Err((
            "bad_request".into(),
            format!(
                "不支持的计划类型 kind={kind:?}（支持：{}）",
                PLAN_KINDS.join(", ")
            ),
        ));
    }
    let params = args
        .get("params")
        .or_else(|| args.get("payload"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !params.is_object() {
        return Err(("bad_request".into(), "params 必须是 JSON 对象".into()));
    }
    let deployer = engine
        .deployer()
        .map_err(|m| ("unavailable".to_string(), m))?;

    // 预检放在有界超时内（宿主 cf_plan 工具超时配置为 30s，预检内部上限 22s 留出余量）。
    let fut = deployer.preflight_plan(kind, params);
    let (mut plan_params, summary, preflight) =
        match tokio::time::timeout(Duration::from_secs(22), fut).await {
            Ok(Ok(v)) => v,
            Ok(Err((code, msg))) => return Err((code, msg)),
            Err(_) => {
                return Err((
                    "upstream".into(),
                    "计划预检超时（22 秒未完成只读查询），请检查网络与 Cloudflare API 状态后重试"
                        .into(),
                ))
            }
        };
    // 标记内部 confirm 由批准后的计划执行路径控制（不依赖调用方传 confirm）。
    if let Value::Object(ref mut m) = plan_params {
        m.insert("confirm".into(), Value::Bool(true));
    }
    Ok(engine.plans.insert(kind, plan_params, summary, preflight))
}

impl RelayDeployer {
    async fn preflight_plan(
        &self,
        kind: &str,
        mut params: Value,
    ) -> Result<(Value, Value, Value), (String, String)> {
        match kind {
            "cf_deploy" => self.preflight_cf_deploy(&mut params).await,
            "cf_rollback" => self.preflight_cf_rollback(&mut params).await,
            "cf_worker_delete" => self.preflight_cf_delete(&mut params).await,
            "cf_password_reset" => self.preflight_cf_password_reset(&mut params).await,
            other => Err(("bad_request".into(), format!("不支持的计划类型 {other}"))),
        }
    }

    async fn preflight_cf_deploy(
        &self,
        params: &mut Value,
    ) -> Result<(Value, Value, Value), (String, String)> {
        let mut req: CloudflareDeployRequest = serde_json::from_value(params.clone())
            .map_err(|e| ("bad_request".into(), format!("部署参数格式非法：{e}")))?;
        let (domain, worker_name, d1_name, _user_pw, _explicit_tok) =
            super::relay_deploy::validate_cloudflare_deploy_input(&req)
                .map_err(|e| ("bad_request".into(), e.to_string()))?;
        req.confirm = true;

        let (token_owned, account_id, resolved_account_ref) = self
            .resolve_cf_credentials(req.account_ref.as_deref(), &req.api_token, &req.account_id)
            .await
            .map_err(|e| ("bad_request".into(), e.to_string()))?;
        let token = token_owned.as_str();

        let zones = self
            .list_active_zones(token, &account_id)
            .await
            .map_err(|e| ("upstream".into(), format!("读取托管 zone 失败：{e}")))?;
        let zone = zones
            .iter()
            .filter(|z| {
                let zn = z.name.to_ascii_lowercase();
                domain == zn || domain.ends_with(&format!(".{zn}"))
            })
            .max_by_key(|z| z.name.len())
            .cloned()
            .ok_or_else(|| {
                (
                    "bad_request".into(),
                    format!("目标账号下没有可用于 {domain} 的 active zone（需 Zone Read）"),
                )
            })?;

        let bindings = self
            .list_domain_bindings(token, &account_id)
            .await
            .map_err(|e| ("upstream".into(), format!("读取自定义域绑定失败：{e}")))?;
        let existing_other = bindings
            .iter()
            .find(|b| b.hostname.eq_ignore_ascii_case(&domain) && b.service != worker_name);
        let domain_already_on_same = bindings
            .iter()
            .any(|b| b.hostname.eq_ignore_ascii_case(&domain) && b.service == worker_name);
        let override_flag = req.override_existing_origin == Some(true);
        let mut warnings = Vec::new();
        let mut domain_move_from = Value::Null;
        if let Some(other) = existing_other {
            if !override_flag {
                return Err((
                    "bad_request".into(),
                    format!(
                        "域名 {domain} 当前已绑定到 Worker「{}」：如确认要迁移该域名（会影响原 Worker 服务），请在计划参数显式设置 overrideExistingOrigin=true",
                        other.service
                    ),
                ));
            }
            domain_move_from = json!(other.service);
            warnings.push(format!(
                "高风险确认：将把自定义域 {domain} 从原 Worker「{}」改绑到新 Worker {worker_name}（失败或取消时将尽力恢复原归属）",
                other.service
            ));
        }

        let dns_records = self
            .dns_records_for_domain(token, &zone.id, &domain)
            .await
            .unwrap_or_default();
        let dns_summary: Vec<String> = dns_records
            .iter()
            .take(5)
            .map(|(t, c, p)| format!("{t} -> {c} (proxied={p})"))
            .collect();

        let d1_reused = self
            .find_d1(token, &account_id, &d1_name)
            .await
            .map_err(|e| ("upstream".into(), format!("查询 D1 失败：{e}")))?
            .is_some();
        let scripts = self
            .list_scripts(token, &account_id)
            .await
            .unwrap_or_default();
        let worker_exists = scripts.iter().any(|s| s == &worker_name);
        let prev_version = self
            .current_version_id(token, &account_id, &worker_name)
            .await
            .ok()
            .flatten();
        let will_reuse_token = req
            .monitor_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
            && self
                .find_monitor_secret_unlocked(&domain, None)
                .map(|(_, t)| !t.is_empty())
                .unwrap_or(false);
        let will_keep_pw = req
            .monitor_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
            && self
                .existing_monitor_password(&domain, &worker_name)
                .is_some();
        let signaling_only = req.signaling_only.unwrap_or(false);
        let account_masked = mask_secret(&account_id);

        if will_reuse_token {
            warnings
                .push("重部署将复用本机保存的该域名原 MONITOR_TOKEN，已有上报节点不会失效".into());
        }
        if will_keep_pw {
            warnings.push(
                "本机已保存该域名有效密码：未显式指定新密码时将保留原密码，不返回新密码".into(),
            );
        }
        if domain_already_on_same {
            warnings.push("该域名已绑定在同一 Worker 上：本次为原地更新代码与配置".into());
        }

        // 锁定执行参数到预检确认的值（防止预检后换参数执行）。
        let p = params.as_object_mut().expect("params object");
        p.insert("accountId".into(), json!(account_id));
        if req.account_ref.is_none() || req.api_token.trim().is_empty() {
            // account_ref 来源时保留 accountRef 供 resolve 取原 token。
        }
        p.insert("domain".into(), json!(domain));
        p.insert("workerName".into(), json!(worker_name));
        p.insert("d1Name".into(), json!(d1_name));

        let summary = json!({
            "kind": "cf_deploy",
            "title": if override_flag && existing_other.is_some() { "部署 Cloudflare 中继（含显式域名改绑）" } else { "部署 Cloudflare 边缘中继" },
            "domain": domain,
            "workerName": worker_name,
            "d1Name": d1_name,
            "signalingOnly": signaling_only,
            "overrideExistingOrigin": override_flag && existing_other.is_some(),
            "domainMoveFrom": domain_move_from,
            "accountId": account_id,
            "accountMasked": account_masked,
            "accountRef": resolved_account_ref,
            "warnings": warnings,
            "estimatedChanges": [
                format!("{} D1 数据库 {d1_name} 并执行可重入 schema 迁移", if d1_reused { "复用并升级" } else { "新建" }),
                format!("{} Worker {worker_name} 脚本", if worker_exists { "更新（上传新版本）" } else { "新建" }),
                format!("绑定自定义域 {domain} 并配置 Cron 保留策略"),
                "写入本机受限监测秘密库并在完成后清理 Worker 临时 MONITOR_SETUP_TOKEN",
                "执行部署后 /health 模式核验与 WSS 101 握手验证"
            ]
        });
        let preflight = json!({
            "zoneId": zone.id,
            "zoneName": zone.name,
            "d1WillBeReused": d1_reused,
            "workerAlreadyExists": worker_exists,
            "hasPreviousVersion": prev_version.is_some(),
            "willReuseMonitorToken": will_reuse_token,
            "willKeepExistingPassword": will_keep_pw,
            "domainAlreadyOnSameWorker": domain_already_on_same,
            "dnsRecordsPreview": dns_summary,
        });
        Ok((params.clone(), summary, preflight))
    }

    async fn preflight_cf_rollback(
        &self,
        params: &mut Value,
    ) -> Result<(Value, Value, Value), (String, String)> {
        let req: CloudflareRollbackRequest = serde_json::from_value(params.clone())
            .map_err(|e| ("bad_request".into(), format!("回滚参数格式非法：{e}")))?;
        let worker_name = if req.worker_name.trim().is_empty() {
            "mobihop-edge-relay".to_string()
        } else {
            mhop_relay_contract::validate::validate_worker_name(&req.worker_name)
                .map_err(|e| ("bad_request".into(), e))?
        };
        let (token_owned, account_id, _) = self
            .resolve_cf_credentials(req.account_ref.as_deref(), &req.api_token, &req.account_id)
            .await
            .map_err(|e| ("bad_request".into(), e.to_string()))?;
        let token = token_owned.as_str();
        if !self
            .check_worker_manageable(token, &account_id, &worker_name)
            .await
            .map_err(|e| ("upstream".into(), e.to_string()))?
        {
            return Err((
                "bad_request".into(),
                format!("Worker {worker_name} 未确认是 MobiHop 中继（本地台账与 /health 均未确认），拒绝计划回滚"),
            ));
        }
        let versions = self
            .list_versions(token, &account_id, &worker_name)
            .await
            .map_err(|e| ("upstream".into(), format!("拉取版本列表失败：{e}")))?;
        if versions.is_empty() {
            return Err((
                "bad_request".into(),
                format!("Worker {worker_name} 没有历史版本"),
            ));
        }
        let active_id = self
            .current_version_id(token, &account_id, &worker_name)
            .await
            .ok()
            .flatten();
        let target = match req.version_number {
            Some(number) => versions
                .iter()
                .find(|v| v.number == number)
                .ok_or_else(|| ("bad_request".into(), format!("没有版本号 {number}")))?,
            None => {
                let cur_num = versions
                    .iter()
                    .find(|v| Some(&v.id) == active_id.as_ref())
                    .map(|v| v.number);
                versions
                    .iter()
                    .find(|v| Some(v.number) != cur_num)
                    .ok_or_else(|| {
                        (
                            "bad_request".into(),
                            "只有一个版本，没有上一版本可回滚".into(),
                        )
                    })?
            }
        };
        let cur_num = versions
            .iter()
            .find(|v| Some(&v.id) == active_id.as_ref())
            .map(|v| v.number);

        let p = params.as_object_mut().expect("params object");
        p.insert("accountId".into(), json!(account_id));
        p.insert("workerName".into(), json!(worker_name));
        p.insert("versionNumber".into(), json!(target.number));

        let summary = json!({
            "kind": "cf_rollback",
            "title": "回滚 Cloudflare Worker 代码版本",
            "workerName": worker_name,
            "accountMasked": mask_secret(&account_id),
            "currentVersionNumber": cur_num,
            "targetVersionNumber": target.number,
            "targetVersionId": target.id,
            "versionsCount": versions.len(),
            "warnings": [
                format!("将回滚 Worker {worker_name} 代码到版本 {}（预检时共 {} 个版本，已锁定目标版本号）", target.number, versions.len()),
                "D1 数据库 schema、自定义域绑定与本机秘密不会随代码版本回滚"
            ]
        });
        let preflight = json!({
            "availableVersions": versions.iter().take(20).map(|v| json!({ "number": v.number, "id": v.id, "active": Some(&v.id) == active_id.as_ref() })).collect::<Vec<_>>(),
        });
        Ok((params.clone(), summary, preflight))
    }

    async fn preflight_cf_delete(
        &self,
        params: &mut Value,
    ) -> Result<(Value, Value, Value), (String, String)> {
        let req: CloudflareDeleteWorkerRequest = serde_json::from_value(params.clone())
            .map_err(|e| ("bad_request".into(), format!("删除参数格式非法：{e}")))?;
        if req.worker_name.trim().is_empty() {
            return Err(("bad_request".into(), "请提供要删除的 Worker 名称".into()));
        }
        let worker_name = mhop_relay_contract::validate::validate_worker_name(&req.worker_name)
            .map_err(|e| ("bad_request".into(), e))?;
        let (token_owned, account_id, _) = self
            .resolve_cf_credentials(req.account_ref.as_deref(), &req.api_token, &req.account_id)
            .await
            .map_err(|e| ("bad_request".into(), e.to_string()))?;
        if !self
            .check_worker_manageable(&token_owned, &account_id, &worker_name)
            .await
            .map_err(|e| ("upstream".into(), e.to_string()))?
        {
            return Err((
                "bad_request".into(),
                format!("Worker {worker_name} 未确认是 MobiHop 中继（防误删其它业务 Worker），拒绝计划删除"),
            ));
        }
        let bindings = self
            .list_domain_bindings(&token_owned, &account_id)
            .await
            .unwrap_or_default();
        let domains: Vec<String> = bindings
            .into_iter()
            .filter(|b| b.service == worker_name)
            .map(|b| b.hostname)
            .collect();
        let p = params.as_object_mut().expect("params object");
        p.insert("accountId".into(), json!(account_id));
        p.insert("workerName".into(), json!(worker_name));
        let summary = json!({
            "kind": "cf_worker_delete",
            "title": "删除 Cloudflare Worker",
            "workerName": worker_name,
            "domains": domains,
            "accountMasked": mask_secret(&account_id),
            "warnings": [
                "删除后立即中断所有正在使用该中继的 MobiHop 设备",
                "关联 D1 监控库不会自动销毁（数据保留）",
                "成功后仅清理本机该实例记录与对应域名监测秘密，并提示检查节点监测上报配置"
            ]
        });
        let preflight = json!({ "domainCount": domains.len(), "domains": domains });
        Ok((params.clone(), summary, preflight))
    }

    async fn preflight_cf_password_reset(
        &self,
        params: &mut Value,
    ) -> Result<(Value, Value, Value), (String, String)> {
        let mut req: PasswordResetRequest = serde_json::from_value(params.clone())
            .map_err(|e| ("bad_request".into(), format!("密码重置参数非法：{e}")))?;
        req.confirm = true;
        let preflight = self
            .preflight_password_reset(&req)
            .await
            .map_err(|e| ("bad_request".into(), e.to_string()))?;
        let domain = preflight
            .get("domain")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let worker_name = preflight
            .get("workerName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let account_id = preflight
            .get("accountId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let p = params.as_object_mut().expect("params object");
        p.insert("accountId".into(), json!(account_id));
        p.insert("domain".into(), json!(domain));
        p.insert("workerName".into(), json!(worker_name));

        let summary = json!({
            "kind": "cf_password_reset",
            "title": "重置云监测台密码",
            "workerName": worker_name,
            "domain": domain,
            "accountMasked": preflight.get("accountMasked").cloned().unwrap_or(Value::Null),
            "warnings": [
                "旧监测台密码与所有已登录会话将立即失效",
                "执行时临时写入一次性 MONITOR_SETUP_TOKEN，调用 /auth/reset 后无论成败都会删除该临时 secret",
                "新密码只会生成一次性凭据句柄供宿主顶层弹窗展示一次，不写入作业状态结果正文"
            ]
        });
        Ok((params.clone(), summary, preflight))
    }
}
