//! R8：中继部署执行器。
//!
//! 两条到达点路径：
//! - **Cloudflare 盲中继**：直接调 Cloudflare API 部署 Worker + Durable Object +
//!   D1 + 自定义域 + Cron 触发器；部署完产出可回填的 WSS 边缘域名与端点对象。
//! - **云服务器自建中继**：生成自包含安装脚本（编译期内嵌 systemd unit；不代跑，避免要用户交出服务器凭据）。
//!
//! 设计约束（与 N0–N6 一致）：
//! - **Worker 产物是上游权威**（`edge/cf-worker-relay/`），本模块只负责**搬运**，
//!   不重新实现协议；产物由构建期内嵌（见 `build.rs`）。
//! - Cloudflare 令牌**只进不回**；响应里只出现掩码。
//! - 写操作要求 `confirm: true`：宿主插件界面的非只读操作先经计划确认与服务端 `approvalId` 票据审批，
//!   由服务端在审批通过后盖章 `confirm`；本地 Bearer 控制 API 同样经服务端内部票据审批后盖章。
//! - 监测密码等敏感结果经一次性凭据句柄交接，由宿主顶层窗口展示。

// rustls 0.23 的 ring provider 在当前版本被标记 deprecated（建议改用带 PQ 的
// provider），但官方中继既有实现统一使用 ring；与 Core 保持一致并显式放行。
#![allow(deprecated)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use mhop_relay_contract::store::{self, StoredCfAccount};
use mhop_relay_contract::validate::{
    is_valid_node_id, normalize_relay_addr, validate_account_id_hex, validate_custom_domain,
    validate_worker_name,
};
use mhop_relay_contract::{
    CloudflareAccountSummary, CloudflareDeleteWorkerRequest, CloudflareDeleteWorkerResult,
    CloudflareDeployRequest, CloudflareDeployResult, CloudflareRollbackRequest,
    CloudflareRollbackResult, CloudflareZoneSummary, RelayDeployControl, RelayDeployError,
    RelayDeployParseResult, RelayDeployVerification, RelayEndpoint, RelayInstance,
    RelayInstancesRequest, RelayInstancesResult, RelayWorkerVersion, SaveCloudflareAccountRequest,
    SaveCloudflareAccountResult, SaveSelfHostedRelayRequest, SavedRelayRecord,
    SelfHostedDeployRequest, SelfHostedDeployResult,
};
use serde::Deserialize;
use serde_json::Value;

/// Worker / D1 产物的编译期内嵌（由 `build.rs` 生成）。
///
/// 缺失时部署能力**降级为不可用**，而不是让节点起不来。
mod assets {
    include!(concat!(env!("OUT_DIR"), "/edge_assets.rs"));
}

/// Cloudflare API 的超时预算。
const CF_TIMEOUT: Duration = Duration::from_secs(45);
/// 单条 SQL 的重试次数（D1 刚建好时可能短暂不可用）。
const D1_QUERY_ATTEMPTS: u32 = 6;
/// D1 迁移的版本表名。
const MIGRATIONS_TABLE: &str = "schema_migrations";
/// Worker 的兼容日期（与上游 `wrangler.toml` 一致）。
const EDGE_COMPATIBILITY_DATE: &str = "2026-01-01";
/// Worker 保留策略的 Cron（与上游 `wrangler.toml` 一致）。
const EDGE_CRONS: &[&str] = &["17 3 * * *"];
/// 官方优选清单 KV 命名空间标题（账号内存在时自动绑定到 Worker `OFFICIAL_MANIFEST`）。
const OFFICIAL_MANIFEST_KV_TITLE: &str = "mobihop-official-manifest";
/// 自定义域刚绑定后，DNS 记录需要传播；监测台密码的设置要等域名可达。
///
/// 实测：绑定完立刻调 `/auth/setup` 会因 DNS 未生效而失败。
const DNS_PROPAGATION_ATTEMPTS: u32 = 6;
/// DNS 传播等待的初始间隔（指数退避）。
const DNS_PROPAGATION_INITIAL_DELAY: Duration = Duration::from_secs(2);

/// Cloudflare API 端点。
const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Worker 的一个历史版本（回滚锚点）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorkerVersion {
    /// 版本 UUID（`POST /deployments` 用它做 `version_id`）。
    pub(crate) id: String,
    /// 版本号（越大越新）。
    pub(crate) number: u64,
}

/// 自定义域完整绑定记录（id/hostname/service/zone_id，供改绑恢复补偿使用）。
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct DomainBinding {
    #[serde(default)]
    pub(crate) id: String,
    pub(crate) hostname: String,
    #[serde(default)]
    pub(crate) service: String,
}
/// VPS 自包含脚本内嵌的 systemd unit：编译期直接取自仓库 `deploy/mobihop-relay.service` 真源。
const RELAY_SERVICE_UNIT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../deploy/mobihop-relay.service"
));

/// 部署器的可写目录（放秘密文件、本地账号库、中继注册表与边缘优选 IP 清单）。
#[derive(Clone, Debug)]
pub struct RelayDeployer {
    client: reqwest::Client,
    /// 秘密文件目录（监测台密码 / 上报令牌 / 账号库 / 中继注册表的落盘位置）。
    secret_dir: std::path::PathBuf,
    /// Cloudflare API 根地址（生产固定常量；单测注入本机 mock 服务，绝不来自用户请求参数）。
    api_base: String,
    /// 测试专用域名可达性基址覆盖（生产恒为 None，即 https://<domain>；防止单测访问公网）。
    worker_base_override: Option<String>,
    edge_ips: Arc<crate::edge_ips::EdgePreferredIpManager>,
}

impl RelayDeployer {
    /// 创建部署器。
    pub fn new(secret_dir: std::path::PathBuf) -> anyhow::Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(CF_TIMEOUT)
            .user_agent(concat!("MobiHop/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("构建 Cloudflare HTTP 客户端失败")?;
        let edge_ips = Arc::new(
            crate::edge_ips::EdgePreferredIpManager::new(secret_dir.clone())
                .map_err(|e| anyhow::anyhow!("{e}"))?,
        );
        Ok(Self {
            client,
            secret_dir,
            api_base: CF_API_BASE.to_string(),
            worker_base_override: None,
            edge_ips,
        })
    }

    fn worker_base_url(&self, domain: &str) -> String {
        match self
            .worker_base_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(base) => base.trim_end_matches('/').to_string(),
            None => format!("https://{domain}"),
        }
    }

    #[cfg(test)]
    pub fn with_worker_base_override(mut self, base: &str) -> Self {
        self.worker_base_override = Some(base.trim_end_matches('/').to_string());
        self
    }
    #[cfg(test)]
    pub fn with_api_base(mut self, api_base: &str) -> Self {
        self.api_base = api_base.trim_end_matches('/').to_string();
        self
    }

    fn load_accounts(&self) -> Result<Vec<StoredCfAccount>, RelayDeployError> {
        store::read_accounts(&self.secret_dir)
            .map_err(|e| RelayDeployError::Internal(format!("读取账号库失败：{e}")))
    }

    fn load_registry_records(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        store::load_registry(&self.secret_dir)
            .map_err(|e| RelayDeployError::Internal(format!("读取中继注册表失败：{e}")))
    }

    /// 按 token 去重、同账号多 token 并存地原子 upsert 账号记录（跨进程锁内读改写）。
    fn upsert_account_local(
        &self,
        token: &str,
        account_id: &str,
        label: &str,
        zones: Vec<CloudflareZoneSummary>,
    ) -> Result<StoredCfAccount, RelayDeployError> {
        let fp = store::token_fingerprint(token);
        let now = now_ms();
        let mut saved_id = String::new();
        let token_owned = token.to_string();
        let acc_id = account_id.to_string();
        let label_owned = label.to_string();
        let accounts = store::update_accounts(&self.secret_dir, |items| {
            for a in items.iter_mut() {
                if a.token_fingerprint.is_empty() {
                    a.token_fingerprint = store::token_fingerprint(&a.api_token);
                }
            }
            if let Some(existing) = items.iter_mut().find(|a| a.api_token == token_owned) {
                if !label_owned.trim().is_empty() {
                    existing.label = label_owned.clone();
                }
                existing.zones = zones.clone();
                existing.last_synced_at_ms = now;
                existing.token_fingerprint = fp.clone();
                saved_id = existing.id.clone();
            } else {
                let base = store::derive_account_store_id(&acc_id, &token_owned);
                let mut candidate = base.clone();
                while items.iter().any(|a| a.id == candidate) {
                    candidate = format!("{base}-{}", random_hex(3));
                }
                saved_id = candidate.clone();
                items.push(StoredCfAccount {
                    id: candidate,
                    label: if label_owned.trim().is_empty() {
                        format!("Cloudflare ({})", &acc_id[..acc_id.len().min(8)])
                    } else {
                        label_owned.clone()
                    },
                    account_id: acc_id.clone(),
                    api_token: token_owned.clone(),
                    token_fingerprint: fp.clone(),
                    zones: zones.clone(),
                    last_synced_at_ms: now,
                });
            }
            Ok(())
        })
        .map_err(|e| RelayDeployError::Internal(format!("保存 Cloudflare 账号失败：{e}")))?;
        accounts
            .into_iter()
            .find(|a| a.id == saved_id)
            .ok_or_else(|| RelayDeployError::Internal("账号保存后未能回读记录".into()))
    }

    fn save_monitor_secret_local(
        &self,
        worker_name: &str,
        domain: &str,
        worker_url: &str,
        monitor_token: &str,
        monitor_password: &str,
        account_ref: Option<&str>,
    ) -> Result<(), RelayDeployError> {
        store::upsert_monitor_secret(
            &self.secret_dir,
            store::MonitorSecretRecord {
                domain: domain.to_string(),
                worker_name: worker_name.to_string(),
                account_ref: account_ref.map(str::to_string),
                worker_url: worker_url.to_string(),
                monitor_token: monitor_token.to_string(),
                monitor_password: monitor_password.to_string(),
                updated_at_ms: now_ms(),
            },
        )
        .map_err(|e| RelayDeployError::Internal(format!("保存云监测秘密失败：{e}")))
    }

    pub(crate) fn existing_monitor_password(
        &self,
        domain: &str,
        worker_name: &str,
    ) -> Option<String> {
        store::find_monitor_secret_record(&self.secret_dir, domain, Some(worker_name)).and_then(
            |r| {
                if r.monitor_password.is_empty() {
                    None
                } else {
                    Some(r.monitor_password)
                }
            },
        )
    }

    fn upsert_registry_record(&self, record: SavedRelayRecord) -> Result<(), RelayDeployError> {
        store::update_registry(&self.secret_dir, |records| {
            if let Some(existing) = records.iter_mut().find(|r| r.id == record.id) {
                *existing = record;
            } else {
                records.push(record);
            }
            records.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms).then(a.id.cmp(&b.id)));
            Ok(())
        })
        .map(|_| ())
        .map_err(|e| RelayDeployError::Internal(format!("更新中继注册表失败：{e}")))
    }

    fn sync_cf_instances_into_registry(
        &self,
        account_id: &str,
        account_ref: Option<&str>,
        instances: &[RelayInstance],
    ) -> Result<usize, RelayDeployError> {
        let accounts = self.load_accounts().unwrap_or_default();
        let account_id_owned = account_id.to_string();
        let account_ref_owned = account_ref.map(str::to_string);
        let list = instances.to_vec();
        let mut skipped_no_domain = 0usize;
        let now = now_ms();
        store::update_registry(&self.secret_dir, |records| {
            let mut live_ids = std::collections::HashSet::new();
            for inst in &list {
                let primary_domain = inst.domains.first().cloned().unwrap_or_default();
                if primary_domain.trim().is_empty() {
                    skipped_no_domain += 1;
                    continue;
                }
                let id = store::cf_registry_record_id(&account_id_owned, &inst.worker_name);
                live_ids.insert(id.clone());
                let secret_ok = store::has_monitor_secret(
                    &self.secret_dir,
                    &primary_domain,
                    Some(&inst.worker_name),
                );
                let dashboard_url = Some(format!("https://{primary_domain}"));
                let existing_pos = records.iter().position(|r| {
                    r.id == id
                        || (store::record_belongs_to_account(r, &account_id_owned, &accounts)
                            && r.worker_name.as_deref() == Some(inst.worker_name.as_str()))
                });
                if let Some(idx) = existing_pos {
                    let existing = &mut records[idx];
                    existing.id = id;
                    existing.kind = "cloudflareEdgeRoom".into();
                    existing.name = inst.worker_name.clone();
                    existing.addr = primary_domain.clone();
                    existing.domains = inst.domains.clone();
                    existing.has_monitor_db = inst.has_monitor_db;
                    existing.dashboard_url = dashboard_url;
                    existing.monitor_secret_available = secret_ok;
                    existing.account_id = Some(account_id_owned.clone());
                    if account_ref_owned.is_some() {
                        existing.account_ref = account_ref_owned.clone();
                    }
                    existing.verified_relay = existing.verified_relay || inst.verified_relay;
                    existing.orphaned = false;
                    existing.updated_at_ms = now;
                } else {
                    records.push(SavedRelayRecord {
                        id,
                        kind: "cloudflareEdgeRoom".to_string(),
                        name: inst.worker_name.clone(),
                        addr: primary_domain,
                        blind: true,
                        node_id: None,
                        account_ref: account_ref_owned.clone(),
                        account_id: Some(account_id_owned.clone()),
                        worker_name: Some(inst.worker_name.clone()),
                        domains: inst.domains.clone(),
                        has_monitor_db: inst.has_monitor_db,
                        dashboard_url,
                        monitor_secret_available: secret_ok,
                        note: None,
                        managed_by_plugin: false,
                        verified_relay: inst.verified_relay,
                        orphaned: false,
                        updated_at_ms: now,
                    });
                }
            }
            for rec in records.iter_mut() {
                if rec.kind == "cloudflareEdgeRoom"
                    && rec.worker_name.is_some()
                    && (rec.managed_by_plugin || rec.verified_relay)
                    && store::record_belongs_to_account(rec, &account_id_owned, &accounts)
                    && !live_ids.contains(&rec.id)
                {
                    rec.orphaned = true;
                }
            }
            records.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms).then(a.id.cmp(&b.id)));
            Ok(())
        })
        .map_err(|e| RelayDeployError::Internal(format!("同步中继注册表失败：{e}")))?;
        Ok(skipped_no_domain)
    }

    async fn api_delete<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
    ) -> Result<T, RelayDeployError> {
        let url = format!("{}{path}", self.api_base);
        let resp = self
            .client
            .delete(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("请求 Cloudflare 失败: {e}")))?;
        // 部分 DELETE 接口成功时 `result` 为 null 或省略：容忍 `result: null`。
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(RelayDeployError::Upstream(format!(
                "Cloudflare 返回 HTTP {}：{}",
                status.as_u16(),
                truncate(&text, 300)
            )));
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| {
            RelayDeployError::Upstream(format!("解析 Cloudflare DELETE 响应失败: {e}"))
        })?;
        if v.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(RelayDeployError::Upstream(format!(
                "Cloudflare 拒绝了删除请求：{}",
                v.get("errors").map(|e| e.to_string()).unwrap_or_default()
            )));
        }
        serde_json::from_value(v.get("result").cloned().unwrap_or(Value::Null))
            .map_err(|e| RelayDeployError::Upstream(format!("解析 DELETE result 失败: {e}")))
    }

    /// 用 API Token 完整分页列出可访问的 Cloudflare 账号。
    async fn list_cf_accounts(
        &self,
        token: &str,
    ) -> Result<Vec<(String, String)>, RelayDeployError> {
        #[derive(Deserialize)]
        struct Account {
            id: String,
            #[serde(default)]
            name: String,
        }
        let list: Vec<Account> = self.api_get_paginated(token, "/accounts").await?;
        Ok(list.into_iter().map(|a| (a.id, a.name)).collect())
    }

    /// 按标题查找账号内的 KV 命名空间（官方优选清单 `mobihop-official-manifest`）。
    ///
    /// 找不到 / 无权限都返回 `None`：不阻断部署，只是不绑定清单端点。
    async fn find_kv_namespace(
        &self,
        token: &str,
        account_id: &str,
        title: &str,
    ) -> Option<String> {
        #[derive(Deserialize)]
        struct KvNamespace {
            id: String,
            #[serde(default)]
            title: String,
        }
        let list: Vec<KvNamespace> = self
            .api_get_paginated(
                token,
                &format!("/accounts/{account_id}/storage/kv/namespaces"),
            )
            .await
            .ok()?;
        list.into_iter()
            .find(|kv| kv.title == title)
            .map(|kv| kv.id)
    }

    /// 列出账号下全部 active 托管根域名。
    /// 完整分页列出目标账号下的 active 托管根域名（严格校验 zone 归属账号，不跨账号混入）。
    pub(crate) async fn list_active_zones(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<Vec<CloudflareZoneSummary>, RelayDeployError> {
        #[derive(Deserialize)]
        struct ZoneAccount {
            #[serde(default)]
            id: String,
        }
        #[derive(Deserialize)]
        struct Zone {
            id: String,
            name: String,
            #[serde(default)]
            status: String,
            #[serde(default)]
            account: Option<ZoneAccount>,
        }
        let zones: Vec<Zone> = self
            .api_get_paginated(token, "/zones?status=active")
            .await?;
        let target_acc = account_id.trim().to_ascii_lowercase();
        let mut out: Vec<CloudflareZoneSummary> = zones
            .into_iter()
            .filter(|z| z.status == "active" || z.status.is_empty())
            .filter(|z| {
                if target_acc.is_empty() {
                    return true;
                }
                z.account
                    .as_ref()
                    .map(|a| !a.id.is_empty() && a.id.eq_ignore_ascii_case(&target_acc))
                    .unwrap_or(false)
            })
            .map(|z| CloudflareZoneSummary {
                id: z.id,
                name: z.name,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// 统一解析 Cloudflare 凭据：支持 `account_ref` 引用已保存账号，或直接用 `api_token`（可自动探测 Account ID）。
    pub(crate) async fn resolve_cf_credentials(
        &self,
        account_ref: Option<&str>,
        raw_token: &str,
        raw_account_id: &str,
    ) -> Result<(String, String, Option<String>), RelayDeployError> {
        if let Some(ref_id) = account_ref.map(str::trim).filter(|s| !s.is_empty()) {
            let found = self.load_accounts()?.into_iter().find(|a| a.id == ref_id);
            let acc = found.ok_or_else(|| {
                RelayDeployError::BadRequest(format!("未找到已保存的 Cloudflare 账号：{ref_id}"))
            })?;
            return Ok((acc.api_token, acc.account_id, Some(acc.id)));
        }
        let token = validate_cf_token(raw_token)?;
        let raw_acc = raw_account_id.trim();
        if !raw_acc.is_empty() {
            let account_id =
                validate_account_id_hex(raw_acc).map_err(RelayDeployError::BadRequest)?;
            return Ok((token, account_id, None));
        }
        let accounts = self.list_cf_accounts(&token).await.map_err(|e| {
            RelayDeployError::BadRequest(cf_list_accounts_error_guidance(&token, &e.to_string()))
        })?;
        let (acc_id, _) = accounts.into_iter().next().ok_or_else(|| {
            RelayDeployError::BadRequest(cf_list_accounts_error_guidance(
                &token,
                "接口返回空账号列表",
            ))
        })?;
        Ok((token, acc_id.to_ascii_lowercase(), None))
    }

    pub(crate) fn find_monitor_secret_unlocked(
        &self,
        domain: &str,
        worker_name: Option<&str>,
    ) -> Option<(String, String)> {
        store::find_monitor_secret_in_dir(&self.secret_dir, domain, worker_name)
    }

    /// 上游产物是否可用（编译期内嵌成功）。
    pub fn assets_available() -> bool {
        assets::WORKER_JS.len() > 2000 && !assets::SCHEMA_SQL.is_empty()
    }

    /// 完整分页拉取列表接口：兼容 `result` 为数组或 `result.items` 数组（Versions API）。
    /// 依据 `result_info.total_pages` 或“本页不足 50 条”停止；超过 200 页安全上限直接报错而不是返回半份数据。
    async fn api_get_paginated<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        base_path: &str,
    ) -> Result<Vec<T>, RelayDeployError> {
        const PER_PAGE: usize = 50;
        const MAX_PAGES: u32 = 200;
        let sep = if base_path.contains('?') { '&' } else { '?' };
        let mut all: Vec<T> = Vec::new();
        for page in 1..=MAX_PAGES {
            let path = format!("{base_path}{sep}page={page}&per_page={PER_PAGE}");
            let url = format!("{}{path}", self.api_base);
            let resp = self
                .client
                .get(&url)
                .header("Authorization", format!("Bearer {token}"))
                .send()
                .await
                .map_err(|e| {
                    RelayDeployError::Upstream(format!("请求 Cloudflare 分页失败: {e}"))
                })?;
            let (mut batch, total_pages): (Vec<T>, Option<u64>) =
                read_cf_page_response(resp).await?;
            let batch_len = batch.len() as u64;
            all.append(&mut batch);
            let last_by_info = total_pages.map(|tp| u64::from(page) >= tp).unwrap_or(false);
            if batch_len == 0 || batch_len < PER_PAGE as u64 || last_by_info {
                return Ok(all);
            }
        }
        Err(RelayDeployError::Upstream(
            "Cloudflare 列表分页超过 200 页安全上限，已中止而不是返回不完整结果".into(),
        ))
    }

    async fn api_post<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T, RelayDeployError> {
        let url = format!("{}{path}", self.api_base);
        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {token}"))
            .json(body)
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("请求 Cloudflare 失败: {e}")))?;
        read_cf_response(resp).await
    }

    /// 在指定账号下找 `domain` 所属的最长匹配 active zone（严格按账号过滤 + 完整分页）。
    async fn find_zone(
        &self,
        token: &str,
        account_id: &str,
        domain: &str,
    ) -> Result<String, RelayDeployError> {
        let zones = self.list_active_zones(token, account_id).await?;
        let target = domain.trim().to_ascii_lowercase();
        zones
            .iter()
            .filter(|z| {
                let zn = z.name.to_ascii_lowercase();
                target == zn || target.ends_with(&format!(".{zn}"))
            })
            .max_by_key(|z| z.name.len())
            .map(|z| z.id.clone())
            .ok_or_else(|| {
                RelayDeployError::BadRequest(format!(
                    "目标账号下没有可用于 {domain} 的 active zone（请确认域名已托管且令牌含 Zone Read 权限）"
                ))
            })
    }

    /// 列出账号下的 D1，找同名库。
    /// 列出账号下的 D1，找同名库（完整分页）。
    pub(crate) async fn find_d1(
        &self,
        token: &str,
        account_id: &str,
        name: &str,
    ) -> Result<Option<(String, String)>, RelayDeployError> {
        #[derive(Deserialize)]
        struct D1 {
            name: String,
            uuid: String,
        }
        let list: Vec<D1> = self
            .api_get_paginated(token, &format!("/accounts/{account_id}/d1/database"))
            .await?;
        Ok(list
            .into_iter()
            .find(|d| d.name == name)
            .map(|d| (d.uuid, d.name)))
    }

    /// 列出账号下所有 D1 库名（完整分页）。
    async fn find_d1_names(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<Vec<String>, RelayDeployError> {
        #[derive(Deserialize)]
        struct D1 {
            name: String,
        }
        let list: Vec<D1> = self
            .api_get_paginated(token, &format!("/accounts/{account_id}/d1/database"))
            .await?;
        Ok(list.into_iter().map(|d| d.name).collect())
    }

    /// 创建 D1 库。
    async fn create_d1(
        &self,
        token: &str,
        account_id: &str,
        name: &str,
    ) -> Result<String, RelayDeployError> {
        #[derive(Deserialize)]
        struct Created {
            uuid: String,
        }
        let created: Created = self
            .api_post(
                token,
                &format!("/accounts/{account_id}/d1/database"),
                &serde_json::json!({ "name": name }),
            )
            .await?;
        Ok(created.uuid)
    }

    /// 执行一条 D1 SQL（带重试；D1 刚建好时可能短暂不可用）。
    /// D1 `/query` 单次尝试（保留 HTTP 状态与错误体用于**按错误类型决定是否重试**）。
    async fn d1_query_once(
        &self,
        token: &str,
        account_id: &str,
        db_id: &str,
        sql: &str,
    ) -> Result<Value, (bool, String)> {
        let api_base = self.api_base.as_str();
        let url = format!("{api_base}/accounts/{account_id}/d1/database/{db_id}/query");
        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({ "sql": sql }))
            .send()
            .await
            .map_err(|e| (true, format!("请求 D1 网络失败: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            let lower = text.to_ascii_lowercase();
            let retryable = status == 429
                || (500..600).contains(&status)
                || lower.contains("locked")
                || lower.contains("network connection");
            return Err((
                retryable,
                format!("HTTP {status}：{}", truncate(&text, 300)),
            ));
        }
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => {
                if v.get("success").and_then(Value::as_bool) == Some(false) {
                    let detail = v
                        .get("errors")
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| text.clone());
                    let lower = detail.to_ascii_lowercase();
                    let non_retry = is_non_retryable_d1_error(&lower);
                    let retryable = !non_retry
                        && (lower.contains("locked")
                            || lower.contains("timeout")
                            || lower.contains("timed out")
                            || lower.contains("network")
                            || lower.contains("internal")
                            || lower.contains("temporarily")
                            || lower.contains("unavailable")
                            || lower.contains("d1_error"));
                    return Err((retryable, truncate(&detail, 300)));
                }
                Ok(v.get("result").cloned().unwrap_or(Value::Null))
            }
            Err(e) => Err((false, format!("D1 响应非合法 JSON：{e}"))),
        }
    }

    /// 执行 D1 SQL：传输错误 / 429 / 5xx / 锁竞争 / 临时内部错误按指数退避重试；
    /// SQL 语法错误、表/列不存在、权限拒绝等**立即失败不重试**；退避可被取消打断。
    async fn d1_query(
        &self,
        token: &str,
        account_id: &str,
        db_id: &str,
        sql: &str,
        obs: Option<&dyn DeployJobObserver>,
    ) -> Result<Value, RelayDeployError> {
        let mut delay = if cfg!(test) {
            Duration::from_millis(40)
        } else {
            Duration::from_millis(500)
        };
        let max_delay = if cfg!(test) {
            Duration::from_millis(120)
        } else {
            Duration::from_secs(5)
        };
        let mut last = String::new();
        for attempt in 1..=D1_QUERY_ATTEMPTS {
            match self.d1_query_once(token, account_id, db_id, sql).await {
                Ok(v) => return Ok(v),
                Err((retryable, msg)) => {
                    last = msg;
                    if !retryable {
                        return Err(RelayDeployError::Upstream(format!(
                            "D1 查询被拒绝（不可重试错误，已停止重试）：{last}"
                        )));
                    }
                    if attempt < D1_QUERY_ATTEMPTS {
                        if sleep_or_cancel(obs, delay).await {
                            return Err(RelayDeployError::Upstream(format!(
                                "D1 重试退避被取消（最后一次错误：{last}）"
                            )));
                        }
                        delay = (delay * 2).min(max_delay);
                    }
                }
            }
        }
        Err(RelayDeployError::Upstream(format!(
            "D1 查询重试 {D1_QUERY_ATTEMPTS} 次仍失败：{last}"
        )))
    }

    /// 读取当前 `schema_migrations` 已应用版本集合（自省已应用记录，不凭猜测重复执行）。
    async fn d1_applied_versions(
        &self,
        token: &str,
        account_id: &str,
        db_id: &str,
        obs: Option<&dyn DeployJobObserver>,
    ) -> Result<std::collections::HashSet<i64>, RelayDeployError> {
        let check = self
            .d1_query(
                token,
                account_id,
                db_id,
                &format!("SELECT version FROM {MIGRATIONS_TABLE}"),
                obs,
            )
            .await?;
        let mut set = std::collections::HashSet::new();
        for row in d1_result_rows(&check) {
            if let Some(v) = row.get("version").and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            }) {
                set.insert(v);
            }
        }
        Ok(set)
    }

    /// 可重入、自省的 D1 迁移：
    /// - `schema_migrations` 记录已应用版本集合；已存在的版本直接跳过（断点恢复不会重复执行）；
    /// - 上次部分执行遗留下的 `already exists` / `duplicate column name` DDL 视为已存在并继续补齐剩余语句；
    /// - 版本登记使用 `INSERT OR IGNORE` 并在写后回读确认，绝不因 UNIQUE 冲突把已成功的版本误判为失败。
    async fn migrate_d1(
        &self,
        token: &str,
        account_id: &str,
        db_id: &str,
        obs: Option<&dyn DeployJobObserver>,
    ) -> Result<usize, RelayDeployError> {
        self.d1_query(
            token,
            account_id,
            db_id,
            &format!(
                "CREATE TABLE IF NOT EXISTS {MIGRATIONS_TABLE} (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL)"
            ),
            obs,
        )
        .await?;
        let mut applied_set = self
            .d1_applied_versions(token, account_id, db_id, obs)
            .await?;
        let mut applied = 0usize;
        for (idx, sql) in assets::MIGRATIONS.iter().enumerate() {
            let version = (idx + 1) as i64;
            if applied_set.contains(&version) {
                continue;
            }
            for stmt in split_sql_statements(sql) {
                match self.d1_query(token, account_id, db_id, &stmt, obs).await {
                    Ok(_) => {}
                    Err(RelayDeployError::Upstream(msg))
                        if is_partial_ddl_already_applied(&stmt, &msg) =>
                    {
                        // 上次中断时已执行成功的 DDL，跳过并继续剩余语句（可重入恢复）。
                    }
                    Err(e) => return Err(e),
                }
            }
            self.d1_query(
                token,
                account_id,
                db_id,
                &format!(
                    "INSERT OR IGNORE INTO {MIGRATIONS_TABLE} (version, applied_at_ms) VALUES ({version}, {})",
                    now_ms()
                ),
                obs,
            )
            .await?;
            let verify = self
                .d1_query(
                    token,
                    account_id,
                    db_id,
                    &format!("SELECT version FROM {MIGRATIONS_TABLE} WHERE version={version}"),
                    obs,
                )
                .await?;
            if d1_rows(&verify) == 0 {
                return Err(RelayDeployError::Internal(format!(
                    "D1 migration v{version} 已执行但版本表未回读到记录（可能数据库写入延迟），下次重试可安全重入"
                )));
            }
            applied_set.insert(version);
            applied += 1;
        }
        Ok(applied)
    }

    /// 上传 Worker 脚本 + 绑定（D1 / DO / secret / vars）。
    #[allow(clippy::too_many_arguments)]
    async fn upload_worker(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        d1_uuid: &str,
        monitor_token: &str,
        monitor_setup_token: &str,
        signaling_only: bool,
        official_manifest_kv: Option<&str>,
    ) -> Result<(), RelayDeployError> {
        let api_base = self.api_base.as_str();
        let url = format!("{api_base}/accounts/{account_id}/workers/scripts/{worker_name}");
        let metadata = worker_upload_metadata(
            d1_uuid,
            monitor_token,
            monitor_setup_token,
            signaling_only,
            official_manifest_kv,
        );

        let form = reqwest::multipart::Form::new()
            .part(
                "metadata",
                reqwest::multipart::Part::text(metadata.to_string())
                    .file_name("metadata.json")
                    .mime_str("application/json")
                    .map_err(|e| RelayDeployError::Internal(format!("构造 multipart 失败: {e}")))?,
            )
            .part(
                "worker.js",
                // **必须带 filename=worker.js**：Cloudflare 按 multipart 的 filename
                // 找入口模块，缺了会报 "No such module: worker.js"。
                reqwest::multipart::Part::text(assets::WORKER_JS)
                    .file_name("worker.js")
                    .mime_str("application/javascript+module")
                    .map_err(|e| RelayDeployError::Internal(format!("构造 multipart 失败: {e}")))?,
            );
        let resp = self
            .client
            .put(&url)
            .header("Authorization", format!("Bearer {token}"))
            .multipart(form)
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("上传 Worker 失败: {e}")))?;
        read_cf_response::<serde_json::Value>(resp)
            .await
            .map(|_| ())
    }

    /// 绑定自定义域。
    ///
    /// **必须是 PUT**：`POST /workers/domains` 返回 405
    /// （"Method not allowed for this authentication scheme"）。
    async fn attach_domain(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        domain: &str,
        zone_id: &str,
    ) -> Result<(), RelayDeployError> {
        let api_base = self.api_base.as_str();
        #[derive(Deserialize)]
        struct Domain {
            /// 只用于确认绑定成功；Cloudflare 会在 result 里回显 hostname。
            #[serde(default)]
            #[allow(dead_code)]
            hostname: String,
        }
        let resp = self
            .client
            .put(format!("{api_base}/accounts/{account_id}/workers/domains"))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({
                "hostname": domain,
                "service": worker_name,
                "zone_id": zone_id,
            }))
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("绑定自定义域失败: {e}")))?;
        let _: Domain = read_cf_response(resp).await?;
        Ok(())
    }

    /// 写入 Cron 触发器（保留策略）。
    ///
    /// **必须是 PUT + 数组体**：`[{cron}]`。用 POST 或 `{crons:[...]}` 都会被拒。
    async fn put_crons(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
    ) -> Result<(), RelayDeployError> {
        let api_base = self.api_base.as_str();
        let body = serde_json::Value::Array(
            EDGE_CRONS
                .iter()
                .map(|cron| serde_json::json!({ "cron": cron }))
                .collect(),
        );
        let resp = self
            .client
            .put(format!(
                "{api_base}/accounts/{account_id}/workers/scripts/{worker_name}/schedules"
            ))
            .header("Authorization", format!("Bearer {token}"))
            .json(&body)
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("设置 Cron 触发器失败: {e}")))?;
        read_cf_response::<serde_json::Value>(resp)
            .await
            .map(|_| ())
    }

    /// 列出账号下的 Worker 脚本（用于部署前的重复实例检查）。
    pub(crate) async fn list_scripts(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<Vec<String>, RelayDeployError> {
        #[derive(Deserialize)]
        struct Script {
            id: String,
        }
        let list: Vec<Script> = self
            .api_get_paginated(token, &format!("/accounts/{account_id}/workers/scripts"))
            .await?;
        Ok(list.into_iter().map(|s| s.id).collect())
    }

    /// 完整分页列出账号下的自定义域绑定（`api_get_paginated` 兼容 `result` 数组 / `result_info`）。
    pub(crate) async fn list_domain_bindings(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<Vec<DomainBinding>, RelayDeployError> {
        self.api_get_paginated(token, &format!("/accounts/{account_id}/workers/domains"))
            .await
    }

    async fn list_worker_domains(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<Vec<(String, String)>, RelayDeployError> {
        Ok(self
            .list_domain_bindings(token, account_id)
            .await?
            .into_iter()
            .map(|d| (d.hostname, d.service))
            .collect())
    }

    /// 解除指定自定义域绑定（按绑定 ID；ID 为空时回退用域名作为路径段前先严格校验）。
    async fn delete_domain_binding(
        &self,
        token: &str,
        account_id: &str,
        binding: &DomainBinding,
    ) -> Result<(), RelayDeployError> {
        let key = if !binding.id.trim().is_empty() {
            binding.id.trim().to_string()
        } else {
            validate_custom_domain(&binding.hostname).map_err(RelayDeployError::BadRequest)?
        };
        if !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(RelayDeployError::BadRequest(
                "自定义域绑定 ID 含非法字符".into(),
            ));
        }
        let _: Value = self
            .api_delete(
                token,
                &format!("/accounts/{account_id}/workers/domains/{key}"),
            )
            .await?;
        Ok(())
    }

    /// 预检目标 hostname 的现有 DNS 记录（`(type, content, proxied)`，完整分页）。
    pub(crate) async fn dns_records_for_domain(
        &self,
        token: &str,
        zone_id: &str,
        domain: &str,
    ) -> Result<Vec<(String, String, bool)>, RelayDeployError> {
        #[derive(Deserialize)]
        struct DnsRec {
            #[serde(rename = "type")]
            rec_type: String,
            #[serde(default)]
            content: String,
            #[serde(default)]
            proxied: bool,
        }
        let list: Vec<DnsRec> = self
            .api_get_paginated(
                token,
                &format!("/zones/{zone_id}/dns_records?name={domain}"),
            )
            .await?;
        Ok(list
            .into_iter()
            .map(|r| (r.rec_type, r.content, r.proxied))
            .collect())
    }

    /// 通过 Workers Secrets API 写入/更新一个 secret_text 绑定（如临时 MONITOR_SETUP_TOKEN）。
    async fn put_worker_secret(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        name: &str,
        secret_text: &str,
    ) -> Result<(), RelayDeployError> {
        if !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(RelayDeployError::BadRequest("secret 名称不合法".into()));
        }
        let _: Value = self
            .api_post(
                token,
                &format!("/accounts/{account_id}/workers/scripts/{worker_name}/secrets"),
                &serde_json::json!({ "name": name, "text": secret_text, "type": "secret_text" }),
            )
            .await?;
        Ok(())
    }

    /// 删除 Worker 上的指定 secret 绑定（清理临时 setup secret；404 视为已不存在即成功）。
    async fn delete_worker_secret(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        name: &str,
    ) -> Result<(), RelayDeployError> {
        let res: Result<Value, RelayDeployError> = self
            .api_delete(
                token,
                &format!("/accounts/{account_id}/workers/scripts/{worker_name}/secrets/{name}"),
            )
            .await;
        match res {
            Ok(_) => Ok(()),
            Err(RelayDeployError::Upstream(m)) if m.contains("HTTP 404") => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// 部署前的**重复实例检查**。
    ///
    /// 真实风险：同一个 Worker 名 / 同一个域名在**不同账号**下各部署了一份，
    /// 用户不知道哪份才是自己在用的，排查起来极难。
    /// 所以这里把「本账号已存在什么」如实报出来，让人能看见重复。
    async fn check_duplicates(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        domain: &str,
    ) -> Vec<String> {
        let mut notes: Vec<String> = Vec::new();
        if let Ok(scripts) = self.list_scripts(token, account_id).await {
            if scripts.iter().any(|s| s == worker_name) {
                notes.push(format!(
                    "账号里已存在 Worker {worker_name}：本次会**覆盖**它的代码与绑定（版本历史仍可回滚）"
                ));
            }
        }
        if let Ok(domains) = self.list_worker_domains(token, account_id).await {
            for (hostname, service) in &domains {
                if hostname == domain {
                    notes.push(format!(
                        "域名 {domain} 已绑定到 Worker {service}：本次会改绑到 {worker_name}"
                    ));
                }
            }
        }
        notes
    }

    /// 读取 Worker 当前部署的版本 ID（回滚锚点）。
    ///
    /// **为什么用 Versions API 而不是读旧代码**：
    /// `GET /workers/scripts/{name}/content` 返回 **405**（读不回旧代码），
    /// 但 `GET /workers/scripts/{name}/versions` 与 `.../deployments` **可用**，
    /// 能拿到版本号与版本 ID；再 `POST /deployments` 指定旧版本即可回滚。
    ///
    /// 所以回滚**不需要**旧代码，只需要**旧版本 ID**。
    ///
    /// **响应形状**：`result` 是**对象** `{"deployments":[...]}`，不是数组 ——
    /// 按数组解析会静默失败（错误被 `.unwrap_or(None)` 吞掉），
    /// 导致「当前生效版本」算错、回滚目标选成当前版本（等于没回滚）。
    pub(crate) async fn current_version_id(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
    ) -> Result<Option<String>, RelayDeployError> {
        let api_base = self.api_base.as_str();
        #[derive(Deserialize)]
        struct DeploymentsEnvelope {
            #[serde(default)]
            deployments: Vec<Deployment>,
        }
        #[derive(Deserialize)]
        struct Deployment {
            #[serde(default)]
            versions: Vec<DeploymentVersion>,
        }
        #[derive(Deserialize)]
        struct DeploymentVersion {
            version_id: String,
            #[serde(default)]
            percentage: u32,
        }
        let url =
            format!("{api_base}/accounts/{account_id}/workers/scripts/{worker_name}/deployments");
        let resp = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("读取部署历史失败: {e}")))?;
        let envelope: DeploymentsEnvelope = read_cf_response(resp).await?;
        // 第一个 deployment 是最新的一次；取其中生效比例 > 0 的版本。
        Ok(envelope
            .deployments
            .first()
            .and_then(|d| d.versions.first())
            .filter(|v| v.percentage > 0)
            .map(|v| v.version_id.clone()))
    }

    /// 回滚到指定版本（`POST /deployments`）。
    ///
    /// 实测：`POST /workers/scripts/{name}/versions/{id}/deploy` 返回 **405**；
    /// 正确写法是 `POST /workers/scripts/{name}/deployments`，体为
    /// `{"versions":[{"version_id":"...","percentage":100}]}`。
    async fn rollback_to_version(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        version_id: &str,
    ) -> Result<(), RelayDeployError> {
        let api_base = self.api_base.as_str();
        let url =
            format!("{api_base}/accounts/{account_id}/workers/scripts/{worker_name}/deployments");
        let body = serde_json::json!({
            "versions": [{ "version_id": version_id, "percentage": 100 }]
        });
        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {token}"))
            .json(&body)
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("回滚部署失败: {e}")))?;
        read_cf_response::<serde_json::Value>(resp)
            .await
            .map(|_| ())
    }

    /// 列出 Worker 的历史版本（完整分页并显式按版本号倒序，不依赖接口默认顺序）。
    pub(crate) async fn list_versions(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
    ) -> Result<Vec<WorkerVersion>, RelayDeployError> {
        #[derive(Deserialize)]
        struct VersionItem {
            id: String,
            number: u64,
        }
        let items: Vec<VersionItem> = self
            .api_get_paginated(
                token,
                &format!("/accounts/{account_id}/workers/scripts/{worker_name}/versions"),
            )
            .await?;
        let mut versions: Vec<WorkerVersion> = items
            .into_iter()
            .map(|item| WorkerVersion {
                id: item.id,
                number: item.number,
            })
            .collect();
        versions.sort_by_key(|a| std::cmp::Reverse(a.number));
        Ok(versions)
    }

    async fn wait_for_domain(&self, worker_url: &str) -> Result<(), RelayDeployError> {
        let mut delay = DNS_PROPAGATION_INITIAL_DELAY;
        let mut last = String::new();
        for attempt in 1..=DNS_PROPAGATION_ATTEMPTS {
            match self.probe_health(worker_url).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last = e;
                    if attempt < DNS_PROPAGATION_ATTEMPTS {
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(15));
                    }
                }
            }
        }
        Err(RelayDeployError::Upstream(format!(
            "自定义域 {worker_url} 在 {DNS_PROPAGATION_ATTEMPTS} 次重试后仍不可达：{last}"
        )))
    }

    /// 探测 Worker 的 `/health`（免鉴权）。
    async fn probe_health(&self, worker_url: &str) -> Result<(), String> {
        let resp = self
            .client
            .get(format!("{worker_url}/health"))
            .send()
            .await
            .map_err(|e| format!("请求失败：{e}"))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        Err(format!("HTTP {}", status.as_u16()))
    }

    /// 严格校验目标 URL 的 `/health` 是否为 MobiHop 边缘中继（`ok == true && service == "mobihop-edge-relay"`）。
    async fn probe_worker_identity_url(&self, base_url: &str) -> bool {
        let url = format!("{}/health", base_url.trim_end_matches('/'));
        let fut = async {
            let resp = self.client.get(&url).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let v: Value = resp.json().await.ok()?;
            Some(
                v.get("ok").and_then(Value::as_bool) == Some(true)
                    && v.get("service").and_then(Value::as_str) == Some("mobihop-edge-relay"),
            )
        };
        matches!(
            tokio::time::timeout(Duration::from_secs(6), fut).await,
            Ok(Some(true))
        )
    }

    /// 回滚 / 删除前的防误伤护栏：只有本地可信台账命中或已绑定域名 `/health` 确认为 MobiHop 中继才放行。
    /// 避免用户误把账号里其它名字含 `relay` 的生产业务 Worker 回滚或删除。
    pub(crate) async fn check_worker_manageable(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
    ) -> Result<bool, RelayDeployError> {
        let accounts = self.load_accounts().unwrap_or_default();
        let records = self.load_registry_records()?;
        let mut domains: Vec<String> = Vec::new();
        for rec in &records {
            if rec.kind != "cloudflareEdgeRoom"
                || rec.worker_name.as_deref() != Some(worker_name)
                || !store::record_belongs_to_account(rec, account_id, &accounts)
            {
                continue;
            }
            if (rec.managed_by_plugin || rec.verified_relay) && !rec.orphaned {
                return Ok(true);
            }
            for d in &rec.domains {
                domains.push(d.clone());
            }
            if !rec.addr.trim().is_empty() {
                domains.push(rec.addr.clone());
            }
        }
        if let Ok(cf_domains) = self.list_worker_domains(token, account_id).await {
            for (host, svc) in cf_domains {
                if svc == worker_name {
                    domains.push(host);
                }
            }
        }
        domains.sort();
        domains.dedup();
        for d in domains.into_iter().take(3) {
            let base = if d.starts_with("http://") || d.starts_with("https://") {
                d
            } else {
                format!("https://{d}")
            };
            if self.probe_worker_identity_url(&base).await {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 设置监测台密码（`/auth/setup` 一次性）。
    ///
    /// 自定义域刚绑定时 DNS 还没传播完，所以这里**先等域名可达再重试**：
    /// 第一次失败若像是「域名不可达」，会等 DNS 生效后重试若干次；
    /// 已经是「已有密码」（409）则立刻返回，不做无谓等待。
    async fn setup_monitor_password_observed(
        &self,
        worker_url: &str,
        password: &str,
        setup_token: &str,
        obs: Option<&dyn DeployJobObserver>,
    ) -> Result<(), RunFailure> {
        let mut last_error = String::new();
        let mut delay = DNS_PROPAGATION_INITIAL_DELAY;
        for attempt in 1..=DNS_PROPAGATION_ATTEMPTS {
            if cancelled_checkpoint(obs) {
                return Err(cancelled_simple("密码设置开始前收到取消请求"));
            }
            match self
                .setup_monitor_password_once(worker_url, password, setup_token)
                .await
            {
                Ok(()) => return Ok(()),
                Err(SetupOutcome::Conflict(message)) => {
                    return Err(RunFailure::Engine(RelayDeployError::Upstream(message)));
                }
                Err(SetupOutcome::Retryable(message)) => {
                    last_error = message;
                    if attempt < DNS_PROPAGATION_ATTEMPTS {
                        tokio::select! {
                            r = self.wait_for_domain(worker_url) => {
                                if let Err(e) = r {
                                    last_error = e.to_string();
                                }
                            },
                            _ = poll_cancel_future(obs) => {
                                return Err(cancelled_simple("等待域名可达期间收到取消请求"));
                            }
                        }
                        if sleep_or_cancel(obs, delay).await {
                            return Err(cancelled_simple("密码重试退避期间收到取消请求"));
                        }
                        delay = (delay * 2).min(Duration::from_secs(15));
                    }
                }
            }
        }
        Err(RunFailure::Engine(RelayDeployError::Upstream(format!(
            "设置监测台密码重试 {DNS_PROPAGATION_ATTEMPTS} 次仍失败：{last_error}"
        ))))
    }

    /// 单次设置监测台密码。
    async fn setup_monitor_password_once(
        &self,
        worker_url: &str,
        password: &str,
        setup_token: &str,
    ) -> Result<(), SetupOutcome> {
        let resp = self
            .client
            .post(format!("{worker_url}/auth/setup"))
            .header("X-Setup-Token", setup_token)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await
            .map_err(|e| SetupOutcome::Retryable(format!("请求失败：{e}")))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.is_success() {
            return Ok(());
        }
        // 409 = 已有密码（不算失败，但要如实告知）：不重试。
        if status.as_u16() == 409 {
            return Err(SetupOutcome::Conflict(
                "监测台已有密码，本次未修改（如需重置请用 --reset-password 等价流程）".into(),
            ));
        }
        // 5xx / 404 / 429 是「暂时不可达」：DNS 未传播时最常见，可重试。
        // 401 / 400 是请求本身的问题（token 或密码），重试没有意义。
        let message = format!("HTTP {}：{}", status.as_u16(), truncate(&body, 200));
        if is_retryable_setup_status(status.as_u16()) {
            Err(SetupOutcome::Retryable(message))
        } else {
            Err(SetupOutcome::Conflict(message))
        }
    }
}

/// 作业观察器：在**阶段边界**报告非秘密进度，并供引擎查询是否收到合作式取消请求。
/// 实现必须是同步非阻塞短临界区（不得跨 `.await` 持锁）。
/// 密码重置请求（临时 secret 与密码只进内存与受限秘密库，不进计划摘要或 `deployment_runs`）。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordResetRequest {
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub account_ref: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    pub worker_name: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub new_password: Option<String>,
}

fn base64_16_bytes() -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let raw: [u8; 16] = rand::random::<[u8; 16]>();
    let mut out = String::with_capacity(24);
    let mut i = 0;
    while i + 3 <= raw.len() {
        let n = ((raw[i] as u32) << 16) | ((raw[i + 1] as u32) << 8) | (raw[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let last = raw[15] as u32;
    out.push(TABLE[((last >> 2) & 63) as usize] as char);
    out.push(TABLE[((last & 3) << 4) as usize] as char);
    out.push('=');
    out.push('=');
    out
}
/// 预网络本地输入校验（直接部署与计划预检共用唯一实现）。
/// 返回 `(domain, worker_name, d1_name, user_password, explicit_monitor_token)`。
#[allow(clippy::type_complexity)]
pub fn validate_cloudflare_deploy_input(
    request: &CloudflareDeployRequest,
) -> Result<(String, String, String, Option<String>, Option<String>), RelayDeployError> {
    let domain = validate_custom_domain(&request.domain).map_err(RelayDeployError::BadRequest)?;
    let raw_worker = if request.worker_name.trim().is_empty() {
        "mobihop-edge-relay"
    } else {
        request.worker_name.trim()
    };
    let worker_name = validate_worker_name(raw_worker).map_err(RelayDeployError::BadRequest)?;
    let d1_name = if request.d1_name.trim().is_empty() {
        format!("{worker_name}-monitor")
    } else {
        request.d1_name.trim().to_string()
    };
    if d1_name.is_empty()
        || d1_name.len() > 63
        || !d1_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(RelayDeployError::BadRequest(
            "D1 数据库名只能包含字母、数字、短横线和下划线（1–63 字符）".into(),
        ));
    }
    let user_password = request
        .monitor_password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(pw) = user_password.as_deref() {
        let count = pw.chars().count();
        if !(8..=256).contains(&count) || pw.chars().any(|c| c.is_control()) {
            return Err(RelayDeployError::BadRequest(
                "监测台密码需为 8–256 个字符，且不能包含换行或控制字符".into(),
            ));
        }
    }
    let explicit_monitor_token = request
        .monitor_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(mt) = explicit_monitor_token.as_deref() {
        if !(16..=256).contains(&mt.len()) || !mt.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(RelayDeployError::BadRequest(
                "自定义 MONITOR_TOKEN 需为 16–256 位不含空白的可打印 ASCII 字符串".into(),
            ));
        }
    }
    Ok((
        domain,
        worker_name,
        d1_name,
        user_password,
        explicit_monitor_token,
    ))
}
pub trait DeployJobObserver: Send + Sync {
    fn is_cancel_requested(&self) -> bool;
    fn report_stage(&self, stage: &str, percent: u8, message: &str);
    fn on_step_completed(&self, _stage: &str, _info: &Value) {}
}

/// 带观察器的引擎执行错误：区分普通失败与「已在安全点主动停止（含补偿与部分变更说明）」。
#[derive(Debug, thiserror::Error)]
pub enum RunFailure {
    #[error(transparent)]
    Engine(#[from] RelayDeployError),
    #[error("作业已取消")]
    Cancelled {
        partial_changes: Vec<String>,
        compensation: Vec<String>,
    },
}

impl From<RunFailure> for RelayDeployError {
    fn from(value: RunFailure) -> Self {
        match value {
            RunFailure::Engine(e) => e,
            RunFailure::Cancelled { .. } => {
                RelayDeployError::Internal("无取消观察器的调用路径不应返回取消".into())
            }
        }
    }
}

pub(crate) fn report_stage(
    obs: Option<&dyn DeployJobObserver>,
    stage: &str,
    percent: u8,
    message: &str,
) {
    if let Some(o) = obs {
        o.report_stage(stage, percent.min(100), message);
        o.on_step_completed(stage, &serde_json::json!({ "percent": percent.min(100) }));
    }
}

pub(crate) fn cancelled_checkpoint(obs: Option<&dyn DeployJobObserver>) -> bool {
    obs.map(|o| o.is_cancel_requested()).unwrap_or(false)
}

fn cancelled_simple(note: &str) -> RunFailure {
    RunFailure::Cancelled {
        partial_changes: Vec::new(),
        compensation: vec![note.to_string()],
    }
}

async fn poll_cancel_future(obs: Option<&dyn DeployJobObserver>) {
    match obs {
        None => std::future::pending::<()>().await,
        Some(o) => {
            while !o.is_cancel_requested() {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }
    }
}

/// 可被取消打断的退避睡眠；返回 `true` 表示睡眠期间收到取消请求。
pub(crate) async fn sleep_or_cancel(obs: Option<&dyn DeployJobObserver>, total: Duration) -> bool {
    if obs.is_none() {
        tokio::time::sleep(total).await;
        return false;
    }
    tokio::select! {
        _ = tokio::time::sleep(total) => false,
        _ = poll_cancel_future(obs) => true,
    }
}
/// 监测台密码设置失败时，该不该重试。
///
/// - **可重试**：`404`（自定义域路由还没生效）/ `429`（限流）/ `5xx`（临时故障）——
///   实测绑定自定义域后立刻调 `/auth/setup` 就会命中，因为 DNS 还没传播。
/// - **不可重试**：`400` / `401` / `403`（请求本身有问题）与 `409`（已有密码）——
///   等再久也一样。
fn is_retryable_setup_status(status: u16) -> bool {
    status == 404 || status == 429 || (500..600).contains(&status)
}

/// 设置监测台密码的单次结果。
enum SetupOutcome {
    /// 可重试（DNS 未传播 / 5xx / 限流）。
    Retryable(String),
    /// 不可重试（已有密码 / 请求非法）。
    Conflict(String),
}

#[async_trait::async_trait]
impl RelayDeployControl for RelayDeployer {
    async fn deploy_cloudflare(
        &self,
        request: CloudflareDeployRequest,
    ) -> Result<CloudflareDeployResult, RelayDeployError> {
        self.deploy_cloudflare_observed(request, None)
            .await
            .map_err(RelayDeployError::from)
    }
    async fn prepare_self_hosted(
        &self,
        request: SelfHostedDeployRequest,
    ) -> Result<SelfHostedDeployResult, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "会生成部署命令，请显式传 confirm=true".into(),
            ));
        }
        let port = request.port.unwrap_or(52018);
        if port == 0 {
            return Err(RelayDeployError::BadRequest(
                "中继端口必须是 1..65535".into(),
            ));
        }
        let blind = request.blind.unwrap_or(true);
        let full_addr = normalize_relay_addr(&request.public_addr, port)
            .map_err(RelayDeployError::BadRequest)?;

        let mode_flag = if blind { " --relay-only" } else { "" };
        let relay_mode_flag = if blind { " --relay-only" } else { "" };
        let blind_toml = if blind { "true" } else { "false" };
        let result_json_echo = if blind {
            format!("printf '%s\\n' 'MOBIHOP_RELAY_RESULT_JSON={{\"addr\":\"{full_addr}\",\"nodeId\":\"'$NODE_ID_VAL'\",\"blind\":true,\"tcp\":true}}'")
        } else {
            format!("printf '%s\\n' 'MOBIHOP_RELAY_RESULT_JSON={{\"addr\":\"{full_addr}\",\"nodeId\":\"'$NODE_ID_VAL'\",\"blind\":false,\"tcp\":true,\"token\":\"'$TOKEN_VAL'\"}}'")
        };
        let service_unit = RELAY_SERVICE_UNIT.trim();
        // 自包含脚本：内嵌 systemd unit 与 EnvironmentFile，不依赖服务器上存在仓库 deploy/ 目录。
        // 地址已通过严格白名单校验（仅字母数字 . - : [ ]），并用单引号包裹，无 shell 注入面。
        let install_command = format!(
            r#"# MobiHop 自建中继自包含安装脚本（Linux + systemd，内嵌 unit，无需克隆仓库）
# 前置：已下载与服务器架构匹配的 mobihop-relay 二进制到当前目录（或设 MOBIHOP_RELAY_BIN 指向二进制路径）
#      或显式设 MOBIHOP_RELAY_BUILD_FROM_SOURCE=1 从公开仓库源码构建
set -eu
BIN="${{MOBIHOP_RELAY_BIN:-./mobihop-relay}}"
PORT="{port}"
LISTEN="0.0.0.0:$PORT"
TCP_LISTEN="0.0.0.0:$PORT"
DATA_DIR="/var/lib/mobihop-relay"
if [ ! -f "$BIN" ]; then
  if [ "${{MOBIHOP_RELAY_BUILD_FROM_SOURCE:-0}}" = "1" ]; then
    echo "本机未找到二进制，按 MOBIHOP_RELAY_BUILD_FROM_SOURCE=1 从公开仓库源码构建 mobihop-relay..."
    command -v git >/dev/null 2>&1 || {{ echo "缺少 git，无法从源码构建" >&2; exit 1; }}
    command -v cargo >/dev/null 2>&1 || {{ echo "缺少 cargo（Rust 工具链），无法从源码构建" >&2; exit 1; }}
    BUILD_ROOT="$(mktemp -d)"
    git clone --depth 1 https://github.com/xmwengxing/MobiHop.git "$BUILD_ROOT/src"
    (cd "$BUILD_ROOT/src" && cargo build --release -p mobihop-relay)
    BIN="$BUILD_ROOT/src/target/release/mobihop-relay"
  else
    echo "未找到 mobihop-relay 二进制：请先从 https://github.com/xmwengxing/MobiHop/releases 下载后放入当前目录，或设 MOBIHOP_RELAY_BIN 指向二进制；也可显式设 MOBIHOP_RELAY_BUILD_FROM_SOURCE=1 从源码构建" >&2
    exit 1
  fi
fi
sudo install -m 0755 "$BIN" /usr/local/bin/mobihop-relay
sudo install -d -m 0700 "$DATA_DIR"
INIT_OUT="$(sudo /usr/local/bin/mobihop-relay --init{mode_flag} --listen "$LISTEN" --public-addr '{full_addr}' --data-dir "$DATA_DIR")"
printf '%s\n' "$INIT_OUT"
NODE_ID_VAL="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^MOBIHOP_RELAY_NODE_ID=//p' | head -n 1)"
TOKEN_VAL="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^MOBIHOP_RELAY_TOKEN=//p' | head -n 1)"
RELAY_ARGS="--listen $LISTEN --tcp-listen $TCP_LISTEN --data-dir $DATA_DIR{relay_mode_flag}"
if [ -n "$TOKEN_VAL" ]; then
  RELAY_ARGS="$RELAY_ARGS --token $TOKEN_VAL"
fi
sudo install -m 0600 /dev/null /etc/default/mobihop-relay
printf 'RELAY_ARGS="%s"\n' "$RELAY_ARGS" | sudo tee /etc/default/mobihop-relay >/dev/null
sudo tee /etc/systemd/system/mobihop-relay.service >/dev/null <<'MOBIHOP_UNIT_EOF'
{service_unit}
MOBIHOP_UNIT_EOF
sudo systemctl daemon-reload
sudo systemctl enable mobihop-relay >/dev/null 2>&1 || true
sudo systemctl restart mobihop-relay
echo ""
echo "================ 请复制以下行回填插件 ================"
echo "MOBIHOP_RELAY_NODE_ID=$NODE_ID_VAL"
echo "MOBIHOP_RELAY_ADDR={full_addr}"
{result_json_echo}
echo "======================================================"
echo "提示：请确认云厂商安全组与主机防火墙已放行入站 UDP/TCP $PORT"
"#
        );

        let token_note = if blind {
            String::new()
        } else {
            "\n# 非盲令牌中继：粘贴脚本末尾 MOBIHOP_RELAY_RESULT_JSON 或 MOBIHOP_RELAY_TOKEN 行即可自动只写回填准入令牌（无需手动抄进片段）".to_string()
        };
        let config_snippet = format!(
            "[[relays]]\naddr = \"{full_addr}\"\nnode_id = \"{}\"\nblind = {blind_toml}\ntcp = true{token_note}",
            if blind { "" } else { "<粘贴脚本输出的 NodeId 自动回填>" }
        );

        let endpoint = RelayEndpoint {
            kind: "selfHosted".to_string(),
            addr: full_addr.clone(),
            blind,
            node_id: None,
            config_snippet,
            note: if blind {
                "自建零知识盲中继（UDP + TCP）：把脚本末尾输出整段粘回即可自动识别地址".to_string()
            } else {
                "自建令牌中继（UDP + TCP）：需回填真实 NodeId 与准入令牌（准入令牌走只写配置字段，修改后需重启节点生效）".to_string()
            },
        };

        Ok(SelfHostedDeployResult {
            ok: true,
            install_command,
            paste_hint: "执行完脚本后，把终端末尾「请复制以下行回填插件」区域的全部行粘贴回来即可自动识别（非盲模式含准入令牌，会走只写回填）。"
                .to_string(),
            endpoint,
            warnings: vec![
                "自建中继需要你手动在服务器上执行命令（节点不会接触你的服务器 SSH 凭据）；脚本内嵌 systemd unit，无需服务器上有仓库 deploy/ 目录".to_string(),
                "需先将对应平台架构的 mobihop-relay 二进制放到当前目录或设置 MOBIHOP_RELAY_BIN；脚本不会联网猜测下载版本".to_string(),
            ],
        })
    }

    async fn rollback_cloudflare(
        &self,
        request: CloudflareRollbackRequest,
    ) -> Result<CloudflareRollbackResult, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "会改变线上 Worker 的生效版本，请显式传 confirm=true".into(),
            ));
        }
        let raw_worker = if request.worker_name.trim().is_empty() {
            "mobihop-edge-relay"
        } else {
            request.worker_name.trim()
        };
        let worker_name = validate_worker_name(raw_worker).map_err(RelayDeployError::BadRequest)?;

        let (token_owned, account_id, _) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;
        let token = token_owned.as_str();

        if !self
            .check_worker_manageable(token, &account_id, &worker_name)
            .await?
        {
            return Err(RelayDeployError::BadRequest(format!(
                "拒绝回滚 {worker_name}：本地可信台账无此实例记录，且其绑定域名的 /health 未确认是 MobiHop 中继（service=mobihop-edge-relay）。为保护账号内其它业务 Worker 已中止操作"
            )));
        }

        let versions = self.list_versions(token, &account_id, &worker_name).await?;
        if versions.is_empty() {
            return Err(RelayDeployError::Upstream(format!(
                "Worker {worker_name} 没有可回滚的历史版本"
            )));
        }
        let active_id = self
            .current_version_id(token, &account_id, &worker_name)
            .await
            .unwrap_or(None);

        let target = match request.version_number {
            Some(number) => versions
                .iter()
                .find(|v| v.number == number)
                .cloned()
                .ok_or_else(|| {
                    RelayDeployError::BadRequest(format!(
                        "Worker {worker_name} 没有版本号 {number}（现有：{:?}）",
                        versions.iter().map(|v| v.number).collect::<Vec<_>>()
                    ))
                })?,
            None => {
                let current_number = versions
                    .iter()
                    .find(|v| Some(&v.id) == active_id.as_ref())
                    .map(|v| v.number);
                versions
                    .iter()
                    .find(|v| Some(v.number) != current_number)
                    .cloned()
                    .ok_or_else(|| {
                        RelayDeployError::BadRequest(format!(
                            "Worker {worker_name} 只有一个版本，没有可回滚的上一个版本"
                        ))
                    })?
            }
        };

        self.rollback_to_version(token, &account_id, &worker_name, &target.id)
            .await?;

        // 回滚后重新读取当前生效版本，不能用回滚前的 active_id 标注版本列表。
        let post_active_id = self
            .current_version_id(token, &account_id, &worker_name)
            .await
            .ok()
            .flatten()
            .or_else(|| Some(target.id.clone()));

        let mut warnings = Vec::new();
        if Some(&target.id) == active_id.as_ref() {
            warnings.push("目标版本就是当前生效版本，回滚没有实际改变".into());
        }
        warnings.push(
            "回滚仅切换 Worker 代码版本；D1 数据库 schema 与自定义域名绑定不随版本回滚，请确认数据库结构与新版本兼容"
                .into(),
        );

        Ok(CloudflareRollbackResult {
            ok: true,
            worker_name,
            rolled_back_to: target.number,
            version_id: target.id.clone(),
            versions: versions
                .into_iter()
                .map(|v| RelayWorkerVersion {
                    active: Some(&v.id) == post_active_id.as_ref(),
                    id: v.id,
                    number: v.number,
                })
                .collect(),
            warnings,
        })
    }

    async fn list_cloudflare_instances(
        &self,
        request: RelayInstancesRequest,
    ) -> Result<RelayInstancesResult, RelayDeployError> {
        let (token_owned, account_id, _resolved_account_ref) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;
        let token = token_owned.as_str();

        let scripts = self.list_scripts(token, &account_id).await?;
        let domains = self.list_worker_domains(token, &account_id).await?;
        let mut warnings = Vec::new();
        let d1_names: Vec<String> = match self.find_d1_names(token, &account_id).await {
            Ok(names) => names,
            Err(e) => {
                warnings.push(format!(
                    "读取账号 D1 数据库列表失败（判断监测库归属可能不完整）：{e}"
                ));
                Vec::new()
            }
        };

        let accounts = self.load_accounts().unwrap_or_default();
        let records = self.load_registry_records()?;
        let mut known_local_workers = std::collections::HashSet::new();
        let mut trusted_local_workers = std::collections::HashSet::new();
        for r in &records {
            if r.kind != "cloudflareEdgeRoom"
                || !store::record_belongs_to_account(r, &account_id, &accounts)
            {
                continue;
            }
            if let Some(wn) = r.worker_name.as_deref() {
                known_local_workers.insert(wn.to_string());
                if (r.managed_by_plugin || r.verified_relay) && !r.orphaned {
                    trusted_local_workers.insert(wn.to_string());
                }
            }
        }

        // 只列出看起来像中继的 Worker；精确账号隔离（不把其它账号同名记录算作本账号已验证）。
        // 纯读接口：不在这里写注册表（写台账只在显式保存/同步账号时进行）。
        let mut instances: Vec<RelayInstance> = Vec::new();
        for worker_name in &scripts {
            let worker_domains: Vec<String> = domains
                .iter()
                .filter(|(_, service)| service == worker_name)
                .map(|(hostname, _)| hostname.clone())
                .collect();
            let has_monitor_db = d1_names
                .iter()
                .any(|n| n == worker_name || n == &format!("{worker_name}-monitor"));
            let worker_lower = worker_name.to_ascii_lowercase();
            let looks_like_relay = worker_lower.contains("mobihop")
                || worker_lower.contains("relay")
                || worker_lower.contains("mhop")
                || has_monitor_db
                || known_local_workers.contains(worker_name)
                || worker_domains.iter().any(|d| {
                    let dl = d.to_ascii_lowercase();
                    dl.contains("mobihop") || dl.contains("relay") || dl.contains("mhop")
                });
            if !looks_like_relay {
                continue;
            }
            let verified_relay = trusted_local_workers.contains(worker_name);
            instances.push(RelayInstance {
                worker_name: worker_name.clone(),
                domains: worker_domains,
                has_monitor_db,
                verified_relay,
            });
        }

        // 对未命中本地可信台账的候选实例做 /health 服务身份核验（并发上限 8，单请求 6 秒超时）。
        let mut verified_map = std::collections::HashMap::new();
        {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
            let mut set = tokio::task::JoinSet::new();
            for inst in &instances {
                if inst.verified_relay || inst.domains.is_empty() {
                    continue;
                }
                let self_c = self.clone();
                let sem_c = std::sync::Arc::clone(&sem);
                let wn = inst.worker_name.clone();
                let doms: Vec<String> = inst.domains.iter().take(2).cloned().collect();
                set.spawn(async move {
                    let _permit = sem_c.acquire_owned().await.ok()?;
                    for d in doms {
                        let base = if d.starts_with("http://") || d.starts_with("https://") {
                            d
                        } else {
                            format!("https://{d}")
                        };
                        if self_c.probe_worker_identity_url(&base).await {
                            return Some((wn, true));
                        }
                    }
                    Some((wn, false))
                });
            }
            while let Some(Ok(Some((wn, ok)))) = set.join_next().await {
                if ok {
                    verified_map.insert(wn, true);
                }
            }
        }
        for inst in &mut instances {
            if !inst.verified_relay {
                inst.verified_relay = verified_map
                    .get(&inst.worker_name)
                    .copied()
                    .unwrap_or(false);
            }
        }
        instances.sort_by(|a, b| a.worker_name.cmp(&b.worker_name));

        if instances.len() > 1 {
            warnings.push(format!(
                "该账号里有 {} 个候选中继实例：{}。请确认自己在用的是哪一个。",
                instances.len(),
                instances
                    .iter()
                    .map(|i| i.worker_name.as_str())
                    .collect::<Vec<_>>()
                    .join("、")
            ));
        }
        let unverified = instances.iter().filter(|i| !i.verified_relay).count();
        if unverified > 0 {
            warnings.push(format!(
                "其中 {unverified} 个候选 Worker 仅名称/域名像中继，未能通过本地可信台账或 /health 确认服务身份：已标记「未确认」，不提供一键回滚/删除以防误删业务 Worker"
            ));
        }

        Ok(RelayInstancesResult {
            ok: true,
            account_masked: mask_secret(&account_id),
            instances,
            warnings,
        })
    }

    fn parse_deploy_output(&self, output: &str) -> RelayDeployParseResult {
        mhop_relay_contract::parse_relay_output(output)
    }

    async fn list_cloudflare_accounts(
        &self,
    ) -> Result<Vec<CloudflareAccountSummary>, RelayDeployError> {
        self.load_accounts()
            .map(|list| list.into_iter().map(|a| a.to_summary()).collect())
    }

    async fn save_cloudflare_account(
        &self,
        request: SaveCloudflareAccountRequest,
    ) -> Result<SaveCloudflareAccountResult, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "保存 Cloudflare 账号令牌到本地受限文件，请显式传 confirm=true".into(),
            ));
        }
        let token = validate_cf_token(&request.api_token)?;
        // 显式给出 32 位账号 ID 时不调用 /accounts 列表接口（令牌只需 Zone/Workers 权限，无 Account Settings Read 也可保存）。
        let explicit_acc = request
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| validate_account_id_hex(raw).map_err(RelayDeployError::BadRequest))
            .transpose()?;

        let mut warnings = Vec::new();
        let (account_id, cf_name) = match explicit_acc {
            Some(acc) => (acc, String::new()),
            None => {
                let cf_accounts = self.list_cf_accounts(&token).await.map_err(|e| {
                    RelayDeployError::BadRequest(cf_list_accounts_error_guidance(
                        &token,
                        &e.to_string(),
                    ))
                })?;
                let first = cf_accounts.into_iter().next().ok_or_else(|| {
                    RelayDeployError::BadRequest(
                        "该令牌未返回任何可访问的 Cloudflare 账号（自动识别需 Account Settings Read 权限）；若令牌只含 Workers/D1/Zone 权限，请手动填写 32 位账号 ID".into(),
                    )
                })?;
                (first.0.to_ascii_lowercase(), first.1)
            }
        };
        let zones = match self.list_active_zones(&token, &account_id).await {
            Ok(z) => z,
            Err(e) => {
                warnings.push(format!(
                    "账号已保存，但读取托管域名列表失败（请确认令牌含 Zone Read 权限）：{e}"
                ));
                Vec::new()
            }
        };
        let label = request
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if !cf_name.trim().is_empty() {
                    cf_name
                } else {
                    format!("Cloudflare ({})", &account_id[..account_id.len().min(8)])
                }
            });
        let stored = self.upsert_account_local(&token, &account_id, &label, zones)?;

        // 显式保存/同步时才写入本机中继台账（list_cloudflare_instances 保持纯读）。
        let mut instances = Vec::new();
        match self
            .list_cloudflare_instances(RelayInstancesRequest {
                account_ref: Some(stored.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
            })
            .await
        {
            Ok(res) => {
                warnings.extend(res.warnings);
                match self.sync_cf_instances_into_registry(
                    &stored.account_id,
                    Some(&stored.id),
                    &res.instances,
                ) {
                    Ok(skipped) if skipped > 0 => warnings.push(format!(
                        "有 {skipped} 个未绑定自定义域名的实例仅在 Worker 列表显示，未写入中继注册表（注册表条目需绑定到达域名）"
                    )),
                    Ok(_) => {}
                    Err(e) => warnings.push(format!("同步本机中继注册表失败：{e}")),
                }
                instances = res.instances;
            }
            Err(e) => {
                warnings.push(format!("账号已保存，但拉取现存 Worker 列表失败：{e}"));
            }
        }

        Ok(SaveCloudflareAccountResult {
            ok: true,
            account: stored.to_summary(),
            instances,
            warnings,
        })
    }

    async fn sync_cloudflare_account(
        &self,
        account_ref: &str,
    ) -> Result<SaveCloudflareAccountResult, RelayDeployError> {
        let mut stored = self
            .load_accounts()?
            .into_iter()
            .find(|a| a.id == account_ref.trim())
            .ok_or_else(|| {
                RelayDeployError::BadRequest(format!(
                    "未找到已保存的 Cloudflare 账号：{account_ref}"
                ))
            })?;

        let mut warnings = Vec::new();
        match self
            .list_active_zones(&stored.api_token, &stored.account_id)
            .await
        {
            Ok(z) => stored.zones = z,
            Err(e) => warnings.push(format!("刷新托管域名列表失败（保留原缓存域名）：{e}")),
        }
        stored.last_synced_at_ms = now_ms();
        let updated = store::update_accounts(&self.secret_dir, |items| {
            if let Some(existing) = items.iter_mut().find(|a| a.id == stored.id) {
                *existing = stored.clone();
            }
            Ok(())
        });
        if let Err(e) = updated {
            return Err(RelayDeployError::Internal(format!("更新账号库失败：{e}")));
        }

        let res = self
            .list_cloudflare_instances(RelayInstancesRequest {
                account_ref: Some(stored.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
            })
            .await?;
        warnings.extend(res.warnings.clone());
        match self.sync_cf_instances_into_registry(
            &stored.account_id,
            Some(&stored.id),
            &res.instances,
        ) {
            Ok(skipped) if skipped > 0 => warnings.push(format!(
                "有 {skipped} 个未绑定自定义域名的实例未写入中继注册表（注册表条目需到达域名）"
            )),
            Ok(_) => {}
            Err(e) => warnings.push(format!("同步本机中继注册表失败：{e}")),
        }

        Ok(SaveCloudflareAccountResult {
            ok: true,
            account: stored.to_summary(),
            instances: res.instances,
            warnings,
        })
    }

    async fn delete_cloudflare_account(&self, account_ref: &str) -> Result<(), RelayDeployError> {
        let id = account_ref.trim();
        let accounts = self.load_accounts()?;
        if !accounts.iter().any(|a| a.id == id) {
            return Err(RelayDeployError::BadRequest(format!(
                "未找到已保存的 Cloudflare 账号：{id}"
            )));
        }
        store::update_accounts(&self.secret_dir, |items| {
            items.retain(|a| a.id != id);
            Ok(())
        })
        .map_err(|e| RelayDeployError::Internal(format!("删除账号记录失败：{e}")))?;

        // 解除其它实例对该账号引用的 account_ref，但保留 account_id 归属标记（记录绝不跨账号串号）。
        store::update_registry(&self.secret_dir, |records| {
            for rec in records.iter_mut() {
                if rec.account_ref.as_deref() == Some(id) {
                    rec.account_ref = None;
                }
            }
            Ok(())
        })
        .map_err(|e| RelayDeployError::Internal(format!("清理注册表账号引用失败：{e}")))?;
        Ok(())
    }

    async fn delete_cloudflare_worker(
        &self,
        request: CloudflareDeleteWorkerRequest,
    ) -> Result<CloudflareDeleteWorkerResult, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "删除 Cloudflare Worker 会立刻中断使用该中继的设备，请显式传 confirm=true".into(),
            ));
        }
        let worker_name = validate_worker_name(&request.worker_name)
            .map_err(|e| RelayDeployError::BadRequest(format!("Worker 名称不合法：{e}")))?;
        let (token, account_id, _) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;

        if !self
            .check_worker_manageable(&token, &account_id, &worker_name)
            .await?
        {
            return Err(RelayDeployError::BadRequest(format!(
                "拒绝删除 {worker_name}：本地可信台账无此实例记录，且其绑定域名的 /health 未确认是 MobiHop 中继（service=mobihop-edge-relay）。为保护账号内其它业务 Worker 已中止操作"
            )));
        }

        // 删除前记录**仅属于当前账号**的注册表域名（用于精准清理该账号秘密，绝不误删其它账号同名 Worker 的秘密）。
        let accounts = self.load_accounts().unwrap_or_default();
        let pre_records = self.load_registry_records().unwrap_or_default();
        let mut local_domains = std::collections::BTreeSet::new();
        for r in &pre_records {
            if r.kind != "cloudflareEdgeRoom"
                || r.worker_name.as_deref() != Some(worker_name.as_str())
                || !store::record_belongs_to_account(r, &account_id, &accounts)
            {
                continue;
            }
            for d in &r.domains {
                let key = mhop_relay_contract::validate::domain_key(d);
                if !key.is_empty() {
                    local_domains.insert(key);
                }
            }
            let k = mhop_relay_contract::validate::domain_key(&r.addr);
            if !k.is_empty() {
                local_domains.insert(k);
            }
        }

        let _: serde_json::Value = self
            .api_delete(
                &token,
                &format!("/accounts/{account_id}/workers/scripts/{worker_name}?force=true"),
            )
            .await?;

        // Worker 已在 CF 侧删除成功；本地台账/秘密清理失败如实放进 warnings，不能把成功谎报为失败或静默吞错。
        let mut warnings = Vec::new();
        let account_id_for_reg = account_id.clone();
        let worker_for_reg = worker_name.clone();
        let reg_result = store::update_registry(&self.secret_dir, move |records| {
            records.retain(|r| {
                !(r.kind == "cloudflareEdgeRoom"
                    && r.worker_name.as_deref() == Some(worker_for_reg.as_str())
                    && store::record_belongs_to_account(r, &account_id_for_reg, &accounts))
            });
            Ok(())
        });
        if let Err(e) = reg_result {
            warnings.push(format!(
                "Worker 已删除，但更新本机注册表失败（请手动清理对应条目）：{e}"
            ));
        }
        for domain in &local_domains {
            if let Err(e) = store::remove_monitor_secrets_for_domain(&self.secret_dir, domain) {
                warnings.push(format!(
                    "Worker 已删除，但清理域名 {domain} 的本机监测秘密失败：{e}"
                ));
            }
        }
        if !local_domains.is_empty() {
            warnings.push(
                "已同步清理本机该域名的监测秘密；若节点曾开启向该域名自动上报云监测，请在节点配置中关闭上报或更换上报地址".into(),
            );
        }

        Ok(CloudflareDeleteWorkerResult {
            ok: true,
            worker_name: worker_name.clone(),
            message: format!("已删除 Cloudflare Worker {worker_name}（关联 D1 监控库未自动销毁，可按需在 CF 面板保留或清理）"),
            warnings,
        })
    }

    async fn list_saved_relays(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        self.load_registry_records()
    }

    async fn save_self_hosted_relay(
        &self,
        request: SaveSelfHostedRelayRequest,
    ) -> Result<SavedRelayRecord, RelayDeployError> {
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "登记自建中继档案请显式传 confirm=true".into(),
            ));
        }
        let addr =
            normalize_relay_addr(&request.addr, 52018).map_err(RelayDeployError::BadRequest)?;
        let blind = request.blind.unwrap_or(true);
        let name = request.name.trim().to_string();
        let name = if name.is_empty() {
            format!("自建中继 {addr}")
        } else {
            name
        };
        let node_id = request
            .node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        if let Some(ref id) = node_id {
            if !is_valid_node_id(id) {
                return Err(RelayDeployError::BadRequest(
                    "中继 NodeId 必须为 16 位十六进制（盲中继可留空）".into(),
                ));
            }
        } else if !blind {
            return Err(RelayDeployError::BadRequest(
                "非盲令牌中继必须填写 16 位 NodeId（准入令牌通过配置页只写设置，不在档案中明文保存）".into(),
            ));
        }
        let record = SavedRelayRecord {
            id: format!("vps-{}", &store::sha256_hex(addr.as_bytes())[..12]),
            kind: "selfHosted".to_string(),
            name,
            addr,
            blind,
            node_id,
            account_ref: None,
            account_id: None,
            worker_name: None,
            domains: Vec::new(),
            has_monitor_db: false,
            dashboard_url: None,
            monitor_secret_available: false,
            note: request
                .note
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            managed_by_plugin: true,
            verified_relay: false,
            orphaned: false,
            updated_at_ms: now_ms(),
        };
        self.upsert_registry_record(record.clone())?;
        Ok(record)
    }

    async fn delete_saved_relay(&self, record_id: &str) -> Result<(), RelayDeployError> {
        let id = record_id.trim();
        let records = self.load_registry_records()?;
        if !records.iter().any(|r| r.id == id) {
            return Err(RelayDeployError::BadRequest(format!(
                "未找到中继记录：{id}"
            )));
        }
        store::update_registry(&self.secret_dir, |items| {
            items.retain(|r| r.id != id);
            Ok(())
        })
        .map(|_| ())
        .map_err(|e| RelayDeployError::Internal(format!("删除中继记录失败：{e}")))
    }

    fn lookup_local_monitor_secret(
        &self,
        domain: &str,
        worker_name: Option<&str>,
    ) -> Option<(String, String)> {
        self.find_monitor_secret_unlocked(domain, worker_name)
    }

    fn list_edge_ip_sources(&self) -> Vec<mhop_relay_contract::EdgeIpSourceInfo> {
        self.edge_ips.list_sources()
    }

    async fn get_edge_preferred_ips(
        &self,
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        self.edge_ips.get_store()
    }

    async fn probe_edge_preferred_ips(
        &self,
        request: mhop_relay_contract::EdgePreferredIpProbeRequest,
    ) -> Result<mhop_relay_contract::EdgePreferredIpProbeResult, RelayDeployError> {
        self.edge_ips.probe(request).await
    }

    async fn update_edge_preferred_ip_policy(
        &self,
        request: mhop_relay_contract::EdgePreferredIpPolicyUpdateRequest,
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        self.edge_ips.update_policy(request)
    }

    async fn upsert_edge_preferred_ip_entry(
        &self,
        request: mhop_relay_contract::EdgePreferredIpEntryUpsertRequest,
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        self.edge_ips.upsert_entry(request)
    }

    async fn delete_edge_preferred_ip_entry(
        &self,
        ip: &str,
        target_domain: Option<&str>,
        port: Option<u16>,
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        self.edge_ips.delete_entry(ip, target_domain, port)
    }

    async fn clear_edge_preferred_ips(
        &self,
        request: mhop_relay_contract::EdgePreferredIpClearRequest,
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        self.edge_ips.clear_entries(request)
    }
}

/// 当 `/accounts` 列表读取失败或为空时，按令牌前缀（`cfut_` 用户令牌 / `cfat_` 账户令牌）给出精确权限指引。
fn cf_list_accounts_error_guidance(token: &str, detail: &str) -> String {
    if token.starts_with("cfut_") {
        format!(
            "用户 API 令牌（cfut_ 前缀）读取账号列表失败（{detail}）：用户令牌跨账号生效，自动列出账号需 Account Settings Read 权限；也可直接填写目标 32 位账号 ID 绕过列表接口"
        )
    } else if token.starts_with("cfat_") {
        format!(
            "账户 API 令牌（cfat_ 前缀）读取账号列表失败（{detail}）：请确认令牌归属该账户且含 Account Settings Read 权限；或直接填写 32 位账号 ID"
        )
    } else {
        format!(
            "读取 Cloudflare 账号列表失败（{detail}）：自动识别需 Account Settings Read 权限；若令牌只含 Workers/D1/Zone 权限，请直接填写 32 位账号 ID"
        )
    }
}
impl RelayDeployer {
    /// 带阶段进度与**安全点合作式取消**的 Cloudflare 部署（供 Companion 作业引擎调用）。
    pub async fn deploy_cloudflare_observed(
        &self,
        request: CloudflareDeployRequest,
        obs: Option<&dyn DeployJobObserver>,
    ) -> Result<CloudflareDeployResult, RunFailure> {
        if !request.confirm {
            return Err(RunFailure::Engine(RelayDeployError::BadRequest(
                "会创建 Cloudflare 资源，请显式传 confirm=true".into(),
            )));
        }
        // ---- 严格预网络参数校验（与计划预检共用同一校验函数）----
        let (domain, worker_name, d1_name, user_password, explicit_monitor_token) =
            validate_cloudflare_deploy_input(&request).map_err(RunFailure::Engine)?;

        let (token_owned, account_id, mut resolved_account_ref) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;
        let token = token_owned.as_str();

        // 域名归属预检 + 显式改绑门禁 + DNS/zone 预检：绝不静默抢占其它 Worker 的域名。
        let mut precheck_warnings: Vec<String> = Vec::new();
        let mut displaced_owner: Option<String> = None;
        let mut displaced_binding: Option<DomainBinding> = None;
        let bound_bindings = self.list_domain_bindings(token, &account_id).await?;
        let domain_already_on_same_worker = bound_bindings.iter().any(|b| {
            b.hostname.eq_ignore_ascii_case(&domain) && b.service.as_str() == worker_name.as_str()
        });
        if let Some(existing) = bound_bindings.iter().find(|b| {
            b.hostname.eq_ignore_ascii_case(&domain) && b.service.as_str() != worker_name.as_str()
        }) {
            if request.override_existing_origin != Some(true) {
                return Err(RunFailure::Engine(RelayDeployError::BadRequest(format!(
                    "域名 {domain} 当前已绑定到账号内另一个 Worker「{}」。为避免中断线上业务已拒绝改绑；如经确认计划明确允许迁移域名，请显式确认 overrideExistingOrigin=true",
                    existing.service
                ))));
            }
            displaced_owner = Some(existing.service.clone());
            displaced_binding = Some(existing.clone());
            precheck_warnings.push(format!(
                "已按计划确认改绑自定义域：域名 {domain} 将从原 Worker「{}」迁移到 {worker_name}（若后续失败将尽力恢复原域名归属）",
                existing.service
            ));
        }

        let mut warnings: Vec<String> = Vec::new();
        warnings.extend(precheck_warnings);

        let mut local_side_effects: Vec<String> = Vec::new();
        report_stage(obs, "preflight", 12, "域名归属预检通过，开始资源检查");
        if cancelled_checkpoint(obs) {
            return Err(cancelled_simple("预检完成后取消，尚未创建任何云端资源"));
        }
        if !Self::assets_available() {
            return Err(RunFailure::Engine(RelayDeployError::Unavailable(
                "本节点构建时未内嵌边缘 Worker 产物，无法一键部署（请改用「云服务器自建中继」）"
                    .into(),
            )));
        }

        warnings.extend(
            self.check_duplicates(token, &account_id, &worker_name, &domain)
                .await,
        );

        // 1) 找 zone（严格限定在本账号下）。
        let zone_id = self.find_zone(token, &account_id, &domain).await?;
        match self.dns_records_for_domain(token, &zone_id, &domain).await {
            Ok(records) => {
                for (rtype, content, proxied) in records {
                    if matches!(rtype.as_str(), "A" | "AAAA" | "CNAME") {
                        warnings.push(format!(
                            "预检发现 {domain} 已存在 DNS 记录 {rtype} -> {content}（proxied={proxied}）；若与 Custom Domain 绑定冲突，绑定步骤会如实报错并触发回滚补偿"
                        ));
                    }
                }
            }
            Err(e) => warnings.push(format!("DNS 记录预检读取失败（绑定步骤将做最终裁决）：{e}")),
        }

        // 账号顺手保存（如勾选）：按 token 指纹去重，保存失败如实写入警告而不是静默忽略。
        if request.save_account == Some(true) {
            let zones = match self.list_active_zones(token, &account_id).await {
                Ok(z) => z,
                Err(e) => {
                    warnings.push(format!("读取账号托管域名列表失败（账号仍可保存）：{e}"));
                    Vec::new()
                }
            };
            let label = request
                .account_label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("Cloudflare ({})", &account_id[..account_id.len().min(8)])
                });
            match self.upsert_account_local(token, &account_id, &label, zones) {
                Ok(stored) => {
                    local_side_effects.push("已在本机保存/更新 Cloudflare 账号记录".into());
                    resolved_account_ref = Some(stored.id);
                }
                Err(e) => warnings.push(format!(
                    "自动保存 Cloudflare 账号到本机失败（部署继续，但本次没有可用的 account_ref）：{e}"
                )),
            }
        }

        // 1.5) 官方优选清单 KV（可选）。
        let official_manifest_kv = self
            .find_kv_namespace(token, &account_id, OFFICIAL_MANIFEST_KV_TITLE)
            .await;
        if official_manifest_kv.is_some() {
            warnings.push(format!(
                "已绑定官方优选清单 KV（{OFFICIAL_MANIFEST_KV_TITLE}）：GET /official-edge-ips.json 将返回签名清单"
            ));
        }

        // 2) D1：复用或创建。
        let (d1_uuid, d1_reused) = match self.find_d1(token, &account_id, &d1_name).await? {
            Some((uuid, _)) => (uuid, true),
            None => {
                let uuid = self.create_d1(token, &account_id, &d1_name).await?;
                (uuid, false)
            }
        };

        // 3) migration。
        let applied = match self.migrate_d1(token, &account_id, &d1_uuid, obs).await {
            Ok(n) => n,
            Err(_) if cancelled_checkpoint(obs) => {
                return Err(cancelled_simple("D1 迁移退避期间收到取消请求"));
            }
            Err(e) => return Err(RunFailure::Engine(e)),
        };

        // 安全点：D1 就绪后、上传 Worker 前。新建的空 D1 可执行删除补偿；复用库绝不删。
        report_stage(obs, "d1_ready", 25, "D1 数据库与迁移就绪");
        if cancelled_checkpoint(obs) {
            let mut partial_changes = local_side_effects.clone();
            let mut compensation = Vec::new();
            if !d1_reused {
                match self.delete_d1_database(token, &account_id, &d1_uuid).await {
                    Ok(()) => compensation.push(format!("补偿完成：已删除本次新建的空 D1 数据库 {d1_name}")),
                    Err(e) => partial_changes.push(format!(
                        "本次新建的 D1 数据库 {d1_name} 自动清理失败（空库保留在账号中，未绑定 Worker）：{e}"
                    )),
                }
            } else {
                compensation.push(format!(
                    "D1 数据库 {d1_name} 为复用已有库，按数据保护原则保留"
                ));
                if applied > 0 {
                    partial_changes.push(format!(
                        "复用的 D1 已执行 {applied} 条前向 schema migration（不回滚表结构）"
                    ));
                }
            }
            return Err(RunFailure::Cancelled {
                partial_changes,
                compensation,
            });
        }

        // 4) 秘密选择：显式 monitor_token 优先；否则**复用本机该域名原有 MONITOR_TOKEN**（防止覆盖后已接入节点上报全部失效）；最后才生成新随机值。
        let mut monitor_token_reused = false;
        let monitor_token = match explicit_monitor_token {
            Some(t) => t,
            None => match self.find_monitor_secret_unlocked(&domain, None) {
                Some((_, existing_tok)) if !existing_tok.is_empty() => {
                    monitor_token_reused = true;
                    existing_tok
                }
                _ => random_hex(24),
            },
        };
        if monitor_token_reused {
            warnings
                .push("已复用本机保存的该域名原有 MONITOR_TOKEN，避免已有节点上报令牌失效".into());
        }
        let monitor_setup_token = random_hex(24);
        let existing_pw = self.existing_monitor_password(&domain, &worker_name);
        // 已有本地记录密码且用户未指定新密码时不盲目调用 /auth/setup（避免必现的 409 与误导性告警）。
        let should_attempt_password_setup = user_password.is_some() || existing_pw.is_none();
        let candidate_password = user_password
            .clone()
            .or_else(|| existing_pw.clone())
            .unwrap_or_else(random_password);
        let signaling_only = request.signaling_only.unwrap_or(false);

        // 5) 上传 Worker（记录旧版本回滚锚点；读取失败必须显式告警）。
        let previous_version = match self
            .current_version_id(token, &account_id, &worker_name)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!(
                    "读取 Worker 当前生效版本失败：后续若失败将无法自动回滚到旧版本（{e}）"
                ));
                None
            }
        };

        self.upload_worker(
            token,
            &account_id,
            &worker_name,
            &d1_uuid,
            &monitor_token,
            &monitor_setup_token,
            signaling_only,
            official_manifest_kv.as_deref(),
        )
        .await?;

        // 安全点：Worker 代码已上传但尚未绑定域名。取消时补偿恢复旧版本（或删除首次上传的新脚本）。
        report_stage(
            obs,
            "worker_uploaded",
            45,
            "Worker 代码已上传（尚未绑定域名）",
        );
        if cancelled_checkpoint(obs) {
            let mut partial_changes = local_side_effects.clone();
            let mut compensation = Vec::new();
            match &previous_version {
                Some(prev_id) => match self
                    .rollback_to_version(token, &account_id, &worker_name, prev_id)
                    .await
                {
                    Ok(()) => compensation.push(format!(
                        "补偿完成：已将 Worker 代码恢复到上传前版本 {}",
                        &prev_id[..prev_id.len().min(8)]
                    )),
                    Err(e) => partial_changes.push(format!(
                        "已上传新代码但自动回滚补偿失败（域名尚未绑定，请手动回滚 Worker {worker_name}）：{e}"
                    )),
                },
                None => match self.delete_worker_script(token, &account_id, &worker_name).await {
                    Ok(()) => compensation.push(format!(
                        "补偿完成：已删除本次首次上传且尚未绑定域名的 Worker {worker_name}"
                    )),
                    Err(e) => partial_changes.push(format!(
                        "首次上传的 Worker {worker_name} 自动删除补偿失败（未绑定自定义域，请手动清理）：{e}"
                    )),
                },
            }
            return Err(RunFailure::Cancelled {
                partial_changes,
                compensation,
            });
        }

        // 6) 绑定自定义域（显式改绑遇冲突时先解绑原记录再绑定；失败时恢复原域名归属并回滚代码版本）。
        report_stage(obs, "attach_domain", 55, "绑定自定义域名");
        let mut domain_moved_from: Option<String> = None;
        let attach_first = self
            .attach_domain(token, &account_id, &worker_name, &domain, &zone_id)
            .await;
        let attach_final: Result<(), String> = match attach_first {
            Ok(()) => {
                if let Some(prev_owner) = displaced_owner
                    .as_ref()
                    .filter(|o| o.as_str() != worker_name.as_str())
                {
                    domain_moved_from = Some(prev_owner.clone());
                }
                Ok(())
            }
            Err(first_err) => {
                if let Some(disp) = displaced_binding.as_ref() {
                    let unbind_note =
                        match self.delete_domain_binding(token, &account_id, disp).await {
                            Ok(()) => "已解除原域名绑定记录".to_string(),
                            Err(ue) => format!("解除原域名绑定返回错误（仍尝试重试绑定）：{ue}"),
                        };
                    match self
                        .attach_domain(token, &account_id, &worker_name, &domain, &zone_id)
                        .await
                    {
                        Ok(()) => {
                            domain_moved_from = displaced_owner.clone();
                            warnings.push(format!("域名迁移冲突处理：{unbind_note}后改绑成功"));
                            Ok(())
                        }
                        Err(retry_err) => {
                            let restore_note = match self.rebind_domain_for_compensation(token, &account_id, &disp.service, &domain, &zone_id)
                                .await
                            {
                                Ok(()) => format!("已把域名重新绑定回原 Worker「{}」", disp.service),
                                Err(re) => format!("恢复原域名绑定失败（请立即在 CF 手动检查域名 {domain} 归属）：{re}"),
                            };
                            Err(format!(
                                "改绑自定义域失败（首次：{first_err}；解绑重试：{retry_err}；{unbind_note}；{restore_note}）"
                            ))
                        }
                    }
                } else {
                    Err(format!("绑定自定义域失败：{first_err}"))
                }
            }
        };
        if let Err(detail) = attach_final {
            let rollback_note = match &previous_version {
                Some(version_id) => match self
                    .rollback_to_version(token, &account_id, &worker_name, version_id)
                    .await
                {
                    Ok(()) => format!(
                        "已回滚 Worker 代码到原版本 {}",
                        &version_id[..version_id.len().min(8)]
                    ),
                    Err(re) => format!("Worker 代码回滚失败：{re}"),
                },
                None => {
                    "首次部署没有旧版本代码可回滚（已绑定域名见上方说明）；D1 数据库不会自动删除"
                        .to_string()
                }
            };
            return Err(RunFailure::Engine(RelayDeployError::Upstream(format!(
                "{detail}；补偿结果：{rollback_note}"
            ))));
        }

        // 安全点：域名已绑定但密码未设。取消时必须保持 Worker 的 MONITOR_TOKEN 与本机一致，并尽力回滚旧代码。
        report_stage(obs, "domain_attached", 65, "自定义域已绑定");
        if cancelled_checkpoint(obs) {
            return Err(self
                .post_attach_cancel(
                    token,
                    &account_id,
                    &worker_name,
                    &domain,
                    &monitor_token,
                    &existing_pw,
                    &previous_version,
                    &zone_id,
                    &domain_moved_from,
                    domain_already_on_same_worker,
                    resolved_account_ref.as_deref(),
                    &local_side_effects,
                    "域名绑定后收到取消请求",
                )
                .await);
        }

        // 7) Cron 触发器（保留策略）；失败只警告。
        if let Err(e) = self.put_crons(token, &account_id, &worker_name).await {
            warnings.push(format!("设置 Cron 触发器失败（保留策略不会自动执行）：{e}"));
        }

        // 8) 监测台密码：绝不把未生效的新密码当成有效密码返回或落盘。
        report_stage(obs, "monitor_password", 80, "初始化/校验监测台密码");
        let worker_url = self.worker_base_url(domain.as_ref());
        let mut password_changed = false;
        let mut local_password_to_store = existing_pw.clone().unwrap_or_default();
        if should_attempt_password_setup {
            match self
                .setup_monitor_password_observed(
                    &worker_url,
                    &candidate_password,
                    &monitor_setup_token,
                    obs,
                )
                .await
            {
                Ok(()) => {
                    password_changed = true;
                    local_password_to_store = candidate_password.clone();
                }
                Err(RunFailure::Cancelled { .. }) => {
                    return Err(self
                        .post_attach_cancel(
                            token,
                            &account_id,
                            &worker_name,
                            &domain,
                            &monitor_token,
                            &existing_pw,
                            &previous_version,
                            &zone_id,
                            &domain_moved_from,
                            domain_already_on_same_worker,
                            resolved_account_ref.as_deref(),
                            &local_side_effects,
                            "监测台密码设置前收到取消请求",
                        )
                        .await);
                }
                Err(RunFailure::Engine(e)) => {
                    warnings.push(e.to_string());
                }
            }
        } else {
            warnings.push(
                "监测台已有密码且本次未指定新密码：已跳过密码初始化并沿用本机保存的原密码".into(),
            );
        }

        // 9) 秘密落盘到受限 JSON 库（0600 / ACL），不持久化 MONITOR_SETUP_TOKEN，不写绝对路径进警告。
        self.save_monitor_secret_local(
            &worker_name,
            &domain,
            &worker_url,
            &monitor_token,
            &local_password_to_store,
            resolved_account_ref.as_deref(),
        )
        .map_err(|e| {
            RelayDeployError::Internal(format!(
                "Worker 已上传并绑定域名，但保存本机云监测秘密库失败（请在确认后重试同步或手动配置监测上报）：{e}"
            ))
        })?;
        warnings.push(
            "监测上报令牌与当前有效密码已写入本机受限秘密库（0600/ACL 保护，不回显到列表；一次性 setup token 未落盘）"
                .into(),
        );
        // 清理上传到 Worker 的 MONITOR_SETUP_TOKEN（无论本次是否使用它设置密码；重部署未设密码时它也绝不能留在 Worker 上）。
        match self
            .delete_worker_secret(token, &account_id, &worker_name, "MONITOR_SETUP_TOKEN")
            .await
        {
            Ok(()) => warnings.push(
                "一次性 MONITOR_SETUP_TOKEN 已从 Worker 中移除（后续改密由插件临时写入 setup secret 并重置后再次清除）"
                    .into(),
            ),
            Err(e) => warnings.push(format!(
                "清理 Worker 上 MONITOR_SETUP_TOKEN 未完成（不影响已保存的上报令牌与密码）：{e}；建议在 CF 面板手动删除该 secret"
            )),
        }

        // 部署后非秘密核验：/health 服务身份与纯信令模式匹配 + WSS 101 握手。
        report_stage(obs, "verify", 90, "部署后 /health 与 WebSocket 101 核验");
        let verification = self
            .verify_after_deploy(&worker_url, signaling_only, obs)
            .await;
        if verification.health_ok && verification.mode_matched {
            warnings.push(
                "部署后 /health 核验通过（service 标识与纯信令模式一致，监测台能力保留）".into(),
            );
        } else {
            warnings.push(format!(
                "部署后 /health 核验未完全通过（health_ok={}，mode_matched={}）：可能 DNS 尚未完成传播或模式变量未生效，请稍后重试或手动确认",
                verification.health_ok, verification.mode_matched
            ));
        }
        if verification.wss101_ok {
            warnings.push("部署后 WebSocket 握手返回 HTTP 101，WSS 房间端点可达".into());
        } else {
            warnings.push("部署后 WebSocket 101 握手核验未通过（可能 DNS/CDN 传播中或网络策略拦截 Upgrade），已保留部署结果与凭据，请稍后验证连接".into());
        }
        if !password_changed {
            warnings.push(
                "监测台密码本次未修改（远端已设密码或设置未成功）；本机只保存已知有效的密码，不会保存未生效的候选密码"
                    .into(),
            );
        }
        if let Some(prev_owner) = domain_moved_from.as_ref() {
            warnings.push(format!("自定义域 {domain} 已从原 Worker「{prev_owner}」迁移到 {worker_name}（旧 Worker 脚本与 D1 未删除）"));
        }
        if d1_reused {
            warnings.push(format!("复用了已存在的 D1 数据库 {d1_name}"));
        }
        if applied > 0 {
            warnings.push(format!("执行了 {applied} 条 D1 migration"));
        }
        if signaling_only {
            warnings.push(
                "纯信令模式已开启：仅转发信令帧（Gossip / Ping / HolePunch / Handshake / DeviceCredential / Revocation），Data / AgentRpcStream / RelayMgmt 一律丢弃；云监测台与面板保留".into(),
            );
        }

        let endpoint = RelayEndpoint {
            kind: "cloudflareEdgeRoom".to_string(),
            addr: domain.clone(),
            blind: true,
            node_id: None,
            config_snippet: format!(
                "[edge]\nurl = \"{domain}\"    # CF 边缘房间（WSS）；房间名由 PSK 自动派生"
            ),
            note: if signaling_only {
                "Cloudflare 边缘盲中继（WSS 房间，纯信令）：只填域名即可，房间名由网络口令自动派生；仅转发信令帧，业务数据不走此中继".to_string()
            } else {
                "Cloudflare 边缘盲中继（WSS 房间）：只填域名即可，房间名由网络口令自动派生；无需 NodeId"
                    .to_string()
            },
        };

        // 登记到本机中继注册表：账号作用域 ID，写入失败如实告警（不静默吞掉）。
        if let Err(e) = self.upsert_registry_record(SavedRelayRecord {
            id: store::cf_registry_record_id(&account_id, &worker_name),
            kind: "cloudflareEdgeRoom".to_string(),
            name: worker_name.clone(),
            addr: domain.clone(),
            blind: true,
            node_id: None,
            account_ref: resolved_account_ref,
            account_id: Some(account_id.clone()),
            worker_name: Some(worker_name.clone()),
            domains: vec![domain.clone()],
            has_monitor_db: true,
            dashboard_url: Some(worker_url.clone()),
            monitor_secret_available: true,
            note: None,
            managed_by_plugin: true,
            verified_relay: true,
            orphaned: false,
            updated_at_ms: now_ms(),
        }) {
            warnings.push(format!(
                "写入本机中继注册表失败（不影响线上已部署实例）：{e}"
            ));
        }

        report_stage(obs, "finalize", 96, "凭据与台账收尾完成");
        if cancelled_checkpoint(obs) {
            warnings.push("作业在最终收尾阶段收到取消请求；远端 Worker、域名与本地凭据已一致落盘，为避免半配置状态已按完成处理".into());
        }

        Ok(CloudflareDeployResult {
            ok: true,
            worker_name,
            signaling_only,
            domain: domain.clone(),
            dashboard_url: worker_url.clone(),
            wss_endpoint: format!("wss://{domain}/mesh/<network_hash>?peer_id=<16hex>"),
            d1_name,
            d1_uuid,
            d1_reused,
            monitor_password: if password_changed {
                Some(candidate_password)
            } else {
                None
            },
            monitor_token_masked: mask_secret(&monitor_token),
            verification: Some(verification),
            endpoint,
            warnings,
        })
    }

    /// 域名已绑定后取消的统一收尾：保存与线上 Worker 一致的 MONITOR_TOKEN、尽力回滚旧代码并如实列出残留。
    #[allow(clippy::too_many_arguments)]
    async fn rebind_domain_for_compensation(
        &self,
        token: &str,
        account_id: &str,
        target_service: &str,
        domain: &str,
        zone_id: &str,
    ) -> Result<(), String> {
        if self
            .attach_domain(token, account_id, target_service, domain, zone_id)
            .await
            .is_ok()
        {
            return Ok(());
        }
        let bindings = self
            .list_domain_bindings(token, account_id)
            .await
            .map_err(|e| format!("查询当前域名绑定失败：{e}"))?;
        for b in bindings
            .iter()
            .filter(|b| b.hostname.eq_ignore_ascii_case(domain))
        {
            if b.service != target_service {
                self.delete_domain_binding(token, account_id, b)
                    .await
                    .map_err(|e| format!("解除当前域名占用失败：{e}"))?;
            }
        }
        self.attach_domain(token, account_id, target_service, domain, zone_id)
            .await
            .map_err(|e| format!("解绑后重试绑定到 {target_service} 仍失败：{e}"))
    }
    #[allow(clippy::too_many_arguments)]
    async fn post_attach_cancel(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        domain: &str,
        monitor_token: &str,
        existing_pw: &Option<String>,
        previous_version: &Option<String>,
        zone_id: &str,
        domain_moved_from: &Option<String>,
        domain_already_on_same_worker: bool,
        account_ref: Option<&str>,
        local_side_effects: &[String],
        reason: &str,
    ) -> RunFailure {
        let worker_url = self.worker_base_url(domain.as_ref());
        let mut partial_changes: Vec<String> = Vec::new();
        let mut compensation = Vec::new();
        let pw_store = existing_pw.clone().unwrap_or_default();
        if let Err(e) = self.save_monitor_secret_local(
            worker_name,
            domain,
            &worker_url,
            monitor_token,
            &pw_store,
            account_ref,
        ) {
            partial_changes.push(format!("本地监测秘密保存失败：{e}"));
        } else {
            compensation.push("已保存与线上 Worker 一致的 MONITOR_TOKEN 到本机受限秘密库".into());
        }

        if let Some(orig_owner) = domain_moved_from.as_ref().filter(|o| !o.is_empty()) {
            match self
                .rebind_domain_for_compensation(token, account_id, orig_owner, domain, zone_id)
                .await
            {
                Ok(()) => compensation.push(format!(
                    "补偿完成：已将自定义域 {domain} 恢复绑定给原 Worker「{orig_owner}」"
                )),
                Err(e) => partial_changes.push(format!(
                    "域名恢复原归属失败（{domain} 当前仍指向 {worker_name}，原属 Worker 为 {orig_owner}）：{e}"
                )),
            }
        } else if !domain_already_on_same_worker {
            partial_changes.push(format!(
                "本次新增的自定义域绑定仍保留：{domain} -> Worker {worker_name}（{reason}）"
            ));
        }

        if let Some(prev) = previous_version {
            match self
                .rollback_to_version(token, account_id, worker_name, prev)
                .await
            {
                Ok(()) => compensation.push(format!(
                    "补偿完成：已将 Worker 代码回滚到原版本 {}",
                    &prev[..prev.len().min(8)]
                )),
                Err(e) => partial_changes.push(format!(
                    "代码回滚补偿失败（线上当前仍为刚上传版本，请手动处理）：{e}"
                )),
            }
        } else if domain_moved_from.is_none() {
            partial_changes.push(format!(
                "首次部署无历史版本代码可回滚：Worker {worker_name} 保留刚上传代码"
            ));
        }
        compensation.push("监测台密码未修改（保持原有密码不变）".into());
        for item in local_side_effects {
            if !partial_changes.iter().any(|p| p == item) {
                partial_changes.push(item.clone());
            }
        }
        RunFailure::Cancelled {
            partial_changes,
            compensation,
        }
    }

    /// 供 Companion 作业引擎调用的优选探测（阶段回调 + 阶段间合作式取消）。
    pub async fn probe_edge_observed(
        &self,
        request: mhop_relay_contract::EdgePreferredIpProbeRequest,
        obs: &dyn DeployJobObserver,
    ) -> Result<mhop_relay_contract::EdgePreferredIpProbeResult, RunFailure> {
        self.edge_ips.probe_observed(request, Some(obs)).await
    }
    async fn fetch_health_json(&self, worker_base: &str) -> Result<Value, String> {
        let url = format!("{}/health", worker_base.trim_end_matches('/'));
        let fut = async {
            let resp = self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status().as_u16()));
            }
            resp.json::<Value>().await.map_err(|e| e.to_string())
        };
        tokio::time::timeout(Duration::from_secs(10), fut)
            .await
            .map_err(|_| "健康检查超时".to_string())?
    }

    async fn verify_after_deploy(
        &self,
        worker_base: &str,
        signaling_only: bool,
        obs: Option<&dyn DeployJobObserver>,
    ) -> RelayDeployVerification {
        let attempts = if self.worker_base_override.is_some() {
            1
        } else {
            4
        };
        let mut health_ok = false;
        let mut mode_matched = false;
        for attempt in 1..=attempts {
            if let Ok(json_body) = self.fetch_health_json(worker_base).await {
                health_ok = json_body.get("ok").and_then(Value::as_bool) == Some(true)
                    && json_body.get("service").and_then(Value::as_str)
                        == Some("mobihop-edge-relay");
                let sig_flag = json_body
                    .get("features")
                    .and_then(|f| f.get("signalingOnly"))
                    .and_then(Value::as_bool);
                let dash_flag = json_body
                    .get("features")
                    .and_then(|f| f.get("dashboard"))
                    .and_then(Value::as_bool);
                mode_matched =
                    health_ok && sig_flag == Some(signaling_only) && dash_flag == Some(true);
                if health_ok && mode_matched {
                    break;
                }
            }
            if attempt < attempts && sleep_or_cancel(obs, Duration::from_secs(2)).await {
                break;
            }
        }
        let wss101_ok = self.verify_wss_upgrade(worker_base).await;
        RelayDeployVerification {
            health_ok,
            mode_matched,
            wss101_ok,
        }
    }

    pub async fn verify_wss_upgrade(&self, worker_base: &str) -> bool {
        let key = base64_16_bytes();
        let room = random_hex(16);
        let peer = &room[..16];
        let url = format!(
            "{}/mesh/{}?peer_id={}",
            worker_base.trim_end_matches('/'),
            room,
            peer
        );
        let fut = self
            .client
            .get(&url)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", key)
            .send();
        match tokio::time::timeout(Duration::from_secs(10), fut).await {
            Ok(Ok(resp)) => resp.status().as_u16() == 101,
            _ => false,
        }
    }

    pub(crate) fn validate_password_reset_request(
        &self,
        req: &PasswordResetRequest,
    ) -> Result<(), RelayDeployError> {
        if !req.confirm {
            return Err(RelayDeployError::BadRequest(
                "重置监测台密码请显式传 confirm=true".into(),
            ));
        }
        validate_worker_name(&req.worker_name).map_err(RelayDeployError::BadRequest)?;
        if let Some(raw_dom) = req
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_custom_domain(raw_dom).map_err(RelayDeployError::BadRequest)?;
        }
        if let Some(pw) = req
            .new_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let count = pw.chars().count();
            if !(8..=256).contains(&count) || pw.chars().any(|c| c.is_control()) {
                return Err(RelayDeployError::BadRequest(
                    "新监测台密码需为 8–256 个字符且不含控制字符".into(),
                ));
            }
        }
        Ok(())
    }

    /// 供宿主导出句柄工具读取精确域名本地监测凭据（返回对象只在内存封装进一次性句柄，绝不直接出 RPC）。
    pub fn local_monitor_export(&self, domain: &str, worker_name: Option<&str>) -> Option<Value> {
        let rec = store::find_monitor_secret_record(&self.secret_dir, domain, worker_name)?;
        Some(serde_json::json!({
            "domain": mhop_relay_contract::validate::domain_key(&rec.domain),
            "workerName": rec.worker_name,
            "endpoint": rec.worker_url,
            "monitorToken": rec.monitor_token,
            "monitorPassword": rec.monitor_password,
        }))
    }
    pub async fn preflight_password_reset(
        &self,
        req: &PasswordResetRequest,
    ) -> Result<Value, RelayDeployError> {
        self.validate_password_reset_request(req)?;
        let (token_owned, account_id, resolved_account_ref) = self
            .resolve_cf_credentials(
                req.account_ref.as_deref(),
                req.api_token.as_deref().unwrap_or(""),
                req.account_id.as_deref().unwrap_or(""),
            )
            .await?;
        let worker_name =
            validate_worker_name(&req.worker_name).map_err(RelayDeployError::BadRequest)?;
        if !self
            .check_worker_manageable(&token_owned, &account_id, &worker_name)
            .await?
        {
            return Err(RelayDeployError::BadRequest(format!(
                "拒绝重置 {worker_name} 密码：未能确认它是本账号下的 MobiHop 中继 Worker"
            )));
        }
        let domain = self
            .resolve_worker_reset_domain(
                &token_owned,
                &account_id,
                &worker_name,
                req.domain.as_deref(),
            )
            .await?;
        Ok(serde_json::json!({
            "accountId": account_id,
            "accountMasked": mask_secret(&account_id),
            "accountRef": resolved_account_ref,
            "workerName": worker_name,
            "domain": domain,
            "notes": [
                "将生成一次性临时 MONITOR_SETUP_TOKEN 写入 Worker secret，调用 /auth/reset 重置密码（旧密码与所有登录会话立即失效）",
                "完成后无论成败都会删除临时 setup secret；本机受限秘密库仅更新密码，保留原有 MONITOR_TOKEN"
            ]
        }))
    }

    async fn resolve_worker_reset_domain(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
        wanted_domain: Option<&str>,
    ) -> Result<String, RelayDeployError> {
        let bindings = self.list_domain_bindings(token, account_id).await?;
        let mut domains: Vec<String> = bindings
            .into_iter()
            .filter(|b| b.service == worker_name && !b.hostname.trim().is_empty())
            .map(|b| b.hostname)
            .collect();
        domains.sort();
        domains.dedup();
        if let Some(want) = wanted_domain.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = validate_custom_domain(want).map_err(RelayDeployError::BadRequest)?;
            return domains
                .into_iter()
                .find(|d| d.eq_ignore_ascii_case(&norm))
                .ok_or_else(|| {
                    RelayDeployError::BadRequest(format!(
                        "域名 {norm} 未绑定到 Worker {worker_name}（不能跨 Worker 重置密码）"
                    ))
                });
        }
        domains.into_iter().next().ok_or_else(|| {
            RelayDeployError::BadRequest(format!(
                "Worker {worker_name} 未绑定自定义域名，无法通过 https 域名调用 /auth/reset"
            ))
        })
    }

    async fn auth_reset_once(
        &self,
        worker_base: &str,
        password: &str,
        setup_token: &str,
    ) -> Result<(), (u16, String)> {
        let url = format!("{}/auth/reset", worker_base.trim_end_matches('/'));
        let resp = self
            .client
            .post(&url)
            .header("X-Setup-Token", setup_token)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await
            .map_err(|e| (0u16, format!("请求 /auth/reset 网络失败：{e}")))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if (200..300).contains(&status) {
            if let Ok(v) = serde_json::from_str::<Value>(&body) {
                if v.get("ok").and_then(Value::as_bool) == Some(false) {
                    return Err((
                        status,
                        format!("Worker 返回 ok=false：{}", truncate(&body, 200)),
                    ));
                }
            }
            return Ok(());
        }
        Err((status, format!("HTTP {status}：{}", truncate(&body, 200))))
    }

    pub async fn reset_monitor_password(
        &self,
        req: &PasswordResetRequest,
        obs: Option<&dyn DeployJobObserver>,
    ) -> Result<Value, RunFailure> {
        self.validate_password_reset_request(req)
            .map_err(RunFailure::Engine)?;
        let (token_owned, account_id, resolved_account_ref) = self
            .resolve_cf_credentials(
                req.account_ref.as_deref(),
                req.api_token.as_deref().unwrap_or(""),
                req.account_id.as_deref().unwrap_or(""),
            )
            .await
            .map_err(RunFailure::Engine)?;
        let worker_name = validate_worker_name(&req.worker_name)
            .map_err(RelayDeployError::BadRequest)
            .map_err(RunFailure::Engine)?;
        report_stage(obs, "reset_precheck", 15, "核验目标 Worker 与绑定域名");
        if !self
            .check_worker_manageable(&token_owned, &account_id, &worker_name)
            .await
            .map_err(RunFailure::Engine)?
        {
            return Err(RunFailure::Engine(RelayDeployError::BadRequest(format!(
                "拒绝重置 {worker_name} 密码：未能确认它是本账号下的 MobiHop 中继 Worker"
            ))));
        }
        let domain = self
            .resolve_worker_reset_domain(
                &token_owned,
                &account_id,
                &worker_name,
                req.domain.as_deref(),
            )
            .await
            .map_err(RunFailure::Engine)?;
        if cancelled_checkpoint(obs) {
            return Err(cancelled_simple("密码重置预检后取消，未写入任何 secret"));
        }
        let new_password = req
            .new_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(random_password);
        let temp_setup = random_hex(24);
        let worker_base = self.worker_base_url(&domain);

        report_stage(obs, "reset_secret_put", 35, "写入一次性临时 setup secret");
        self.put_worker_secret(
            &token_owned,
            &account_id,
            &worker_name,
            "MONITOR_SETUP_TOKEN",
            &temp_setup,
        )
        .await
        .map_err(RunFailure::Engine)?;

        let prop_wait = if self.worker_base_override.is_some() {
            Duration::from_millis(20)
        } else {
            Duration::from_secs(2)
        };
        let cancelled_mid = sleep_or_cancel(obs, prop_wait).await;

        report_stage(obs, "auth_reset", 60, "调用 Worker /auth/reset");
        let mut last_err = String::new();
        let mut reset_ok = false;
        if !cancelled_mid {
            for attempt in 1..=3u32 {
                match self
                    .auth_reset_once(&worker_base, &new_password, &temp_setup)
                    .await
                {
                    Ok(()) => {
                        reset_ok = true;
                        break;
                    }
                    Err((status, msg)) => {
                        last_err = msg;
                        let retryable = status == 429 || status >= 500 || status == 0;
                        if !retryable || attempt == 3 {
                            break;
                        }
                        let delay = if self.worker_base_override.is_some() {
                            Duration::from_millis(50)
                        } else {
                            Duration::from_secs(3)
                        };
                        if sleep_or_cancel(obs, delay).await {
                            break;
                        }
                    }
                }
            }
        } else {
            last_err = "在临时 secret 生效等待期间收到取消请求".into();
        }

        report_stage(obs, "reset_cleanup", 85, "清理临时 setup secret");
        let cleanup_result = self
            .delete_worker_secret(
                &token_owned,
                &account_id,
                &worker_name,
                "MONITOR_SETUP_TOKEN",
            )
            .await;
        let (cleanup_ok, mut warnings) = match &cleanup_result {
            Ok(()) => (true, vec!["临时 MONITOR_SETUP_TOKEN 已从 Worker secret 中清除".to_string()]),
            Err(e) => (
                false,
                vec![format!(
                    "警告：临时 MONITOR_SETUP_TOKEN 自动清理失败（请立即在 Cloudflare Worker Secrets 手动删除）：{e}"
                )],
            ),
        };

        if reset_ok {
            report_stage(obs, "reset_save_local", 92, "更新本机受限监测秘密库");
            let existing =
                store::find_monitor_secret_record(&self.secret_dir, &domain, Some(&worker_name));
            let monitor_token = existing
                .as_ref()
                .map(|r| r.monitor_token.clone())
                .unwrap_or_default();
            store::upsert_monitor_secret(
                &self.secret_dir,
                store::MonitorSecretRecord {
                    domain: domain.clone(),
                    worker_name: worker_name.clone(),
                    account_ref: resolved_account_ref,
                    worker_url: worker_base,
                    monitor_token: monitor_token.clone(),
                    monitor_password: new_password.clone(),
                    updated_at_ms: now_ms(),
                },
            )
            .map_err(|e| {
                RunFailure::Engine(RelayDeployError::Internal(format!(
                    "远端密码已重置成功，但保存本机受限秘密库失败：{e}"
                )))
            })?;
            if monitor_token.is_empty() {
                warnings.push("密码已重置并保存；本机暂未找到该域名的 MONITOR_TOKEN，开启云监测自动上报前请确认上报令牌".into());
            }
            return Ok(serde_json::json!({
                "ok": true,
                "reset": true,
                "workerName": worker_name,
                "domain": domain,
                "monitorPassword": new_password,
                "tempSecretCleaned": cleanup_ok,
                "warnings": warnings,
            }));
        }

        if cancelled_mid {
            return Err(RunFailure::Cancelled {
                partial_changes: if cleanup_ok {
                    Vec::new()
                } else {
                    vec!["临时 MONITOR_SETUP_TOKEN 清理失败，需手动在 CF 删除".into()]
                },
                compensation: vec![if cleanup_ok {
                    "已清理临时 MONITOR_SETUP_TOKEN，远端原密码未改动".to_string()
                } else {
                    "已尝试清理临时 secret（失败项见 partialChanges）".to_string()
                }],
            });
        }

        Err(RunFailure::Engine(RelayDeployError::Upstream(format!(
            "密码重置未完成（远端原密码未确认改变）：{last_err}；临时 secret 清理状态：{}",
            if cleanup_ok {
                "已清除"
            } else {
                "清理失败（见告警，请立即手动删除）"
            }
        ))))
    }
    async fn delete_worker_script(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
    ) -> Result<(), RelayDeployError> {
        let _: Value = self
            .api_delete(
                token,
                &format!("/accounts/{account_id}/workers/scripts/{worker_name}?force=true"),
            )
            .await?;
        Ok(())
    }

    async fn delete_d1_database(
        &self,
        token: &str,
        account_id: &str,
        uuid: &str,
    ) -> Result<(), RelayDeployError> {
        if uuid.is_empty()
            || !uuid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(RelayDeployError::Internal(
                "D1 uuid 含非法字符，拒绝拼接路径".into(),
            ));
        }
        let _: Value = self
            .api_delete(token, &format!("/accounts/{account_id}/d1/database/{uuid}"))
            .await?;
        Ok(())
    }
}
/// 校验 Cloudflare API Token 基本格式（兼容 `cfat_` 前缀与标准 40 位无前缀令牌）。
/// 权限要求：Workers Scripts Edit、D1 Edit、Zone Read、DNS Edit，
/// 可选 Account Settings Read（列出账号）与 Workers KV Storage Read（官方清单 KV 绑定）。
fn validate_cf_token(raw: &str) -> Result<String, RelayDeployError> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(RelayDeployError::BadRequest(
            "缺少 Cloudflare API Token".into(),
        ));
    }
    if token.len() < 20 || token.len() > 256 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(RelayDeployError::BadRequest(
            "Cloudflare API Token 格式非法（应为 20–256 位不含空白的 ASCII 字符串）".into(),
        ));
    }
    Ok(token.to_string())
}

/// 解析部署输出（仅测试断言使用的薄委托；生产路径直接调用契约层或 `parse_deploy_output`）。
#[cfg(test)]
pub fn parse_relay_output(output: &str) -> RelayDeployParseResult {
    mhop_relay_contract::parse_relay_output(output)
}

/// 切分 SQL 语句（去掉注释行，按 `;` 切）。
fn split_sql_statements(sql: &str) -> Vec<String> {
    sql.lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// 从 D1 `/query` 的响应里数出结果行数。
///
/// **D1 的响应是双层结构**：`{"result": [{"results": [...], ...}]}`。
/// 但 [`read_cf_response`] 已经把外层的 `result` 解包成了**块数组**，
/// 所以这里拿到的是 `[{"results": [...]}]`。
///
/// 早先的 bug：直接读 `result.results` 得到 `None` → 误判「没查过」→
/// 重复执行 migration → `UNIQUE constraint failed: schema_migrations.version`。
fn d1_rows(resp: &serde_json::Value) -> usize {
    d1_result_rows(resp).len()
}

/// 提取 D1 `/query` 首块 `results` 行数组（兼容已解包块数组与完整信封两种形态）。
fn d1_result_rows(resp: &serde_json::Value) -> Vec<Value> {
    let blocks = resp
        .as_array()
        .or_else(|| resp.get("result").and_then(Value::as_array));
    blocks
        .and_then(|b| b.first())
        .and_then(|b| b.get("results"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn is_non_retryable_d1_error(lower: &str) -> bool {
    lower.contains("syntax error")
        || lower.contains("no such table")
        || lower.contains("no such column")
        || lower.contains("already exists")
        || lower.contains("duplicate column")
        || lower.contains("not authorized")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("authentication")
        || lower.contains("permission")
}

fn is_partial_ddl_already_applied(stmt: &str, msg: &str) -> bool {
    let s = stmt.trim_start().to_ascii_uppercase();
    let is_ddl = s.starts_with("CREATE ") || (s.starts_with("ALTER TABLE") && s.contains(" ADD "));
    if !is_ddl {
        return false;
    }
    let lower = msg.to_ascii_lowercase();
    lower.contains("already exists") || lower.contains("duplicate column name")
}

/// 分页响应读取：复用成功信封纪律（`errors`/`messages` 容忍 `null`），同时提取 `result_info.total_pages`。
async fn read_cf_page_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<(Vec<T>, Option<u64>), RelayDeployError> {
    #[derive(Deserialize)]
    struct PageInfo {
        #[serde(default)]
        total_pages: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct CfError {
        #[serde(default)]
        code: i64,
        #[serde(default)]
        message: String,
    }
    #[derive(Deserialize)]
    struct PageEnvelope {
        #[serde(default)]
        success: bool,
        #[serde(default)]
        result: Option<Value>,
        #[serde(default)]
        errors: Option<Vec<CfError>>,
        #[serde(default)]
        result_info: Option<PageInfo>,
    }

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(RelayDeployError::Upstream(format!(
            "Cloudflare 返回 HTTP {}：{}",
            status.as_u16(),
            truncate(&text, 300)
        )));
    }
    let env: PageEnvelope = serde_json::from_str(&text)
        .map_err(|e| RelayDeployError::Upstream(format!("解析 Cloudflare 分页响应失败: {e}")))?;
    if !env.success {
        let detail = env
            .errors
            .iter()
            .flatten()
            .map(|e| format!("[{}] {}", e.code, e.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(RelayDeployError::Upstream(format!(
            "Cloudflare 拒绝了分页请求：{detail}"
        )));
    }
    let result = env
        .result
        .ok_or_else(|| RelayDeployError::Upstream("Cloudflare 分页响应缺少 result".into()))?;
    let arr = match result {
        Value::Array(items) => items,
        Value::Object(mut map) => map
            .remove("items")
            .and_then(|v| v.as_array().cloned())
            .ok_or_else(|| {
                RelayDeployError::Upstream("分页响应 result 对象不含 items 数组".into())
            })?,
        _ => {
            return Err(RelayDeployError::Upstream(
                "分页响应 result 不是数组".into(),
            ))
        }
    };
    let items: Vec<T> = arr
        .into_iter()
        .map(|v| {
            serde_json::from_value(v)
                .map_err(|e| RelayDeployError::Upstream(format!("分页条目解析失败: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let total_pages = env
        .result_info
        .and_then(|info| info.total_pages)
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        });
    Ok((items, total_pages))
}
/// Cloudflare 响应：读 `result` 并在失败时给出可读错误。
async fn read_cf_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, RelayDeployError> {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(RelayDeployError::Upstream(format!(
            "Cloudflare 返回 HTTP {}：{}",
            status.as_u16(),
            truncate(&text, 300)
        )));
    }
    #[derive(Deserialize)]
    struct Envelope<T> {
        success: bool,
        result: Option<T>,
        /// Cloudflare 成功时也会回 `"errors": null` / `"messages": null`。
        ///
        /// **必须容忍 `null`**：`Vec<CfError>` 遇到 `null` 会报
        /// 「invalid type: null, expected a sequence」——
        /// 这会让**每一个**成功响应都解析失败（实测 `/workers/domains` 响应体
        /// 第 60 行就是 `"errors": null`）。
        #[serde(default)]
        errors: Option<Vec<CfError>>,
    }
    #[derive(Deserialize)]
    struct CfError {
        #[serde(default)]
        code: i64,
        #[serde(default)]
        message: String,
    }
    let env: Envelope<T> = serde_json::from_str(&text)
        .map_err(|e| RelayDeployError::Upstream(format!("解析 Cloudflare 响应失败: {e}")))?;
    if !env.success {
        let detail = env
            .errors
            .iter()
            .flatten()
            .map(|e| format!("[{}] {}", e.code, e.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(RelayDeployError::Upstream(format!(
            "Cloudflare 拒绝了请求：{detail}"
        )));
    }
    env.result
        .ok_or_else(|| RelayDeployError::Upstream("Cloudflare 响应缺少 result".into()))
}

/// 掩码秘密（只留首尾各 4 位）。
pub fn mask_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 12 {
        return "（已隐藏）".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}（{len} 位）", len = chars.len())
}

/// 构造 Worker 上传元数据（`metadata.json`）：main_module + compatibility_date +
/// bindings + exports（DO）。
///
/// 纯信令模式（`signaling_only = true`）注入 `SIGNALING_ONLY=1` 并沿用
/// `wrangler.official.toml` 收紧的限速 / 房间容量；同时保留 D1 云监测台绑定与
/// 面板（与官方无监测模式不同）。抽取成纯函数以便单测锁定「纯信令 + 监测台」语义。
fn worker_upload_metadata(
    d1_uuid: &str,
    monitor_token: &str,
    monitor_setup_token: &str,
    signaling_only: bool,
    official_manifest_kv: Option<&str>,
) -> serde_json::Value {
    let (max_bytes, max_packets, max_peers) = if signaling_only {
        (
            assets::EDGE_SIGNALING_MAX_BYTES_PER_WINDOW,
            assets::EDGE_SIGNALING_MAX_PACKETS_PER_WINDOW,
            assets::EDGE_SIGNALING_MAX_PEERS_PER_ROOM,
        )
    } else {
        (
            assets::EDGE_MAX_BYTES_PER_WINDOW,
            assets::EDGE_MAX_PACKETS_PER_WINDOW,
            assets::EDGE_MAX_PEERS_PER_ROOM,
        )
    };
    let mut bindings = vec![
        serde_json::json!({ "name": "DB", "type": "d1", "id": d1_uuid }),
        serde_json::json!({ "name": "MESH_ROOM", "type": "durable_object_namespace", "class_name": "MeshRoom" }),
        serde_json::json!({ "name": "MONITOR_TOKEN", "type": "secret_text", "text": monitor_token }),
        serde_json::json!({ "name": "MONITOR_SETUP_TOKEN", "type": "secret_text", "text": monitor_setup_token }),
        serde_json::json!({ "name": "EDGE_VERSION", "type": "plain_text", "text": assets::EDGE_VERSION }),
        serde_json::json!({ "name": "WINDOW_MS", "type": "plain_text", "text": assets::EDGE_WINDOW_MS }),
        serde_json::json!({ "name": "MAX_BYTES_PER_WINDOW", "type": "plain_text", "text": max_bytes }),
        serde_json::json!({ "name": "MAX_PACKETS_PER_WINDOW", "type": "plain_text", "text": max_packets }),
        serde_json::json!({ "name": "MAX_PEERS_PER_ROOM", "type": "plain_text", "text": max_peers }),
    ];
    if signaling_only {
        // 纯信令模式：仅转发信令帧（Gossip / Ping / HolePunch / Handshake /
        // DeviceCredential / Revocation），Data / AgentRpcStream / RelayMgmt 丢弃；
        // 保留 D1 云监测台与面板。
        bindings.push(serde_json::json!({
            "name": "SIGNALING_ONLY",
            "type": "plain_text",
            "text": "1",
        }));
    }
    if let Some(kv_id) = official_manifest_kv {
        // 账号里存在 `mobihop-official-manifest` KV 时绑定官方优选清单端点
        // （`GET /official-edge-ips.json`）；普通用户账号没有该命名空间则不绑定。
        bindings.push(serde_json::json!({
            "name": "OFFICIAL_MANIFEST",
            "type": "kv_namespace",
            "namespace_id": kv_id,
        }));
    }
    serde_json::json!({
        "main_module": "worker.js",
        "compatibility_date": EDGE_COMPATIBILITY_DATE,
        "bindings": bindings,
        "exports": {
            "MeshRoom": { "type": "durable-object", "state": "created", "storage": "sqlite" }
        }
    })
}

/// 截断长文本。
fn truncate(text: &str, max: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max {
        return text.to_string();
    }
    let mut out: String = chars[..max].iter().collect();
    out.push('…');
    out
}

/// 随机 hex 字符串（`bytes` 字节 → 2*bytes 个 hex 字符）。
pub(crate) fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// 随机密码（16 位 base32 风格，去掉易混字符）。
fn random_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..16)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

/// 当前毫秒时间戳。
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_init_output() {
        let out = r#"
MobiHop 中继初始化完成（--init）

  data_dir : /var/lib/mobihop-relay
  mode     : 零知识盲中继（--relay-only）

MOBIHOP_RELAY_NODE_ID=12dbe03aa9b73434
MOBIHOP_RELAY_ADDR=203.0.113.10:52018

[[relays]]
node_id = "12dbe03aa9b73434"
addr    = "203.0.113.10:52018"
blind   = true
"#;
        let parsed = parse_relay_output(out);
        assert!(parsed.ok);
        assert_eq!(parsed.node_id.as_deref(), Some("12dbe03aa9b73434"));
        assert_eq!(parsed.addr.as_deref(), Some("203.0.113.10:52018"));
        assert!(parsed.blind);
        assert!(parsed.config_snippet.contains("[[relays]]"));
        assert!(parsed.config_snippet.contains("203.0.113.10:52018"));
    }

    #[test]
    fn parses_toml_snippet_only() {
        let out = "[[relays]]\nnode_id = \"aabbccddeeff0011\"\naddr    = \"1.2.3.4:52018\"\n";
        let parsed = parse_relay_output(out);
        assert!(parsed.ok);
        assert_eq!(parsed.node_id.as_deref(), Some("aabbccddeeff0011"));
        assert_eq!(parsed.addr.as_deref(), Some("1.2.3.4:52018"));
    }

    #[test]
    fn rejects_garbage_output() {
        let parsed = parse_relay_output("hello world");
        assert!(!parsed.ok);
        assert!(parsed.node_id.is_none());
        assert!(parsed.addr.is_none());
    }

    #[test]
    fn ignores_placeholder_address() {
        let parsed = parse_relay_output("MOBIHOP_RELAY_ADDR=<公网 IP>:52018");
        assert!(parsed.addr.is_none(), "占位地址不能被当成真实地址");
    }

    #[test]
    fn masks_secret_without_leaking() {
        let masked = mask_secret("abcdefghijklmnop");
        assert!(!masked.contains("abcdefghijklmnop"));
        assert!(masked.starts_with("abcd"));
        assert!(masked.contains("mnop"));
        assert_eq!(mask_secret("short"), "（已隐藏）");
    }

    /// 回归测试：Cloudflare **成功**响应里也会带 `"errors": null`。
    ///
    /// 实测 `/accounts/{id}/workers/domains` 的响应体第 60 行就是
    /// `"errors": null`。早先 `Envelope.errors` 声明成 `Vec<CfError>`，
    /// 遇到 `null` 直接报「invalid type: null, expected a sequence」——
    /// 让**每一个**成功响应都解析失败。
    #[test]
    fn cf_envelope_tolerates_null_errors() {
        #[derive(serde::Deserialize, Debug)]
        struct Item {
            id: String,
        }
        #[derive(serde::Deserialize, Debug)]
        struct Envelope<T> {
            success: bool,
            result: Option<T>,
            #[serde(default)]
            errors: Option<Vec<serde_json::Value>>,
        }

        let body = r#"{
  "result": [
    { "id": "f1bca870f53f4456da8018fecb1b190db3ac1ca1" }
  ],
  "success": true,
  "errors": null,
  "messages": null,
  "result_info": { "page": 1, "per_page": 5, "count": 1, "total_count": 1 }
}"#;
        let env: Envelope<Vec<Item>> =
            serde_json::from_str(body).expect("成功响应里的 errors:null 必须能解析");
        assert!(env.success);
        assert_eq!(
            env.result.unwrap()[0].id,
            "f1bca870f53f4456da8018fecb1b190db3ac1ca1"
        );
        assert!(env.errors.is_none());

        // 真的失败时，errors 是数组，错误详情仍要能读出来。
        let failed = r#"{"success":false,"result":null,"errors":[{"code":1001,"message":"nope"}]}"#;
        let env: Envelope<Vec<Item>> = serde_json::from_str(failed).unwrap();
        assert!(!env.success);
        let detail = env
            .errors
            .iter()
            .flatten()
            .map(|e| e.get("message").and_then(|m| m.as_str()).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("; ");
        assert_eq!(detail, "nope");
    }

    /// R8 缺口 2：监测台密码设置失败时的**重试分类**。
    ///
    /// 分类错了会浪费时间或掩盖真问题：
    /// - `409`（已有密码）→ 不可重试（等 DNS 也没用）；
    /// - `401/400`（令牌或密码不对）→ 不可重试（请求本身有问题）；
    /// - `404/429/5xx` → 可重试（DNS 未传播 / 限流 / 刚绑定域名时的临时故障）。
    #[test]
    fn setup_password_retry_classification() {
        // 可重试：域名刚绑定时最常见的就是 404（路由还没生效）与 5xx。
        for status in [404u16, 429, 500, 502, 503] {
            assert!(
                is_retryable_setup_status(status),
                "HTTP {status} 应当可重试"
            );
        }
        // 不可重试：请求本身的问题，重试没有意义。
        for status in [400u16, 401, 403, 409] {
            assert!(
                !is_retryable_setup_status(status),
                "HTTP {status} 不应可重试"
            );
        }
    }

    #[test]
    fn splits_sql_statements_and_drops_comments() {
        let sql = "-- comment\nCREATE TABLE a(x INT);\nCREATE INDEX i ON a(x);\n";
        let stmts = split_sql_statements(sql);
        assert_eq!(stmts.len(), 2);
        assert!(!stmts[0].contains("comment"));
    }

    #[test]
    fn d1_rows_reads_nested_result_shape() {
        // `read_cf_response` 解包后拿到的是**块数组** `[{"results":[...]}]`。
        // 早先的 bug：直接读 result.results 得到 None → 误判「没查过」→
        // 重复 migration → UNIQUE constraint failed。
        let unpacked = serde_json::json!([{
            "results": [{ "version": 1 }],
            "success": true,
            "meta": { "changes": 0 }
        }]);
        assert_eq!(d1_rows(&unpacked), 1);

        let envelope = serde_json::json!({
            "result": [{
                "results": [{ "version": 1 }],
                "success": true
            }],
            "success": true
        });
        assert_eq!(d1_rows(&envelope), 1);

        let empty = serde_json::json!([{ "results": [], "success": true }]);
        assert_eq!(d1_rows(&empty), 0);

        // 形状不对时按 0 行处理（保守：宁可重复执行也不漏）。
        assert_eq!(d1_rows(&serde_json::json!({})), 0);
        assert_eq!(d1_rows(&serde_json::json!({ "result": [] })), 0);
    }

    #[test]
    fn delegates_parse_and_blocks_placeholder_tokens() {
        let blind = parse_relay_output("MOBIHOP_RELAY_ADDR=1.2.3.4:52018\n[[relays]]\naddr = \"1.2.3.4:52018\"\nblind = true # 行内注释\n");
        assert!(
            blind.ok && blind.blind,
            "行内注释不能破坏 blind 解析：{blind:?}"
        );
        assert!(blind.relay_token.is_none());

        let token_out = "MOBIHOP_RELAY_NODE_ID=0123456789abcdef\nMOBIHOP_RELAY_ADDR=1.2.3.4:52018\nMOBIHOP_RELAY_TOKEN=real-token-abcdef123456\n[[relays]]\nnode_id = \"0123456789abcdef\"\naddr = \"1.2.3.4:52018\"\nblind = false\n";
        let non_blind = parse_relay_output(token_out);
        assert!(
            non_blind.ok && !non_blind.blind,
            "非盲令牌输出应可回填：{non_blind:?}"
        );
        assert_eq!(
            non_blind.relay_token.as_deref(),
            Some("real-token-abcdef123456")
        );
        assert!(
            !non_blind.config_snippet.contains("real-token-abcdef123456"),
            "明文 token 不进复制片段"
        );

        let placeholder = parse_relay_output("MOBIHOP_RELAY_NODE_ID=0123456789abcdef\nMOBIHOP_RELAY_ADDR=1.2.3.4:52018\nMOBIHOP_RELAY_TOKEN=<令牌>\n[[relays]]\nblind = false\ntoken = \"<令牌>\"\n");
        assert!(!placeholder.ok, "占位符 token 不能冒充解析成功");
    }

    #[test]
    fn cfut_and_cfat_tokens_get_distinct_permission_guidance() {
        assert!(validate_cf_token("cfut_userToken1234567890abcdefghij").is_ok());
        assert!(validate_cf_token("cfat_acctToken1234567890abcdefghij").is_ok());
        let u = cf_list_accounts_error_guidance("cfut_abcdef1234567890", "HTTP 403");
        let a = cf_list_accounts_error_guidance("cfat_abcdef1234567890", "HTTP 403");
        assert!(u.contains("用户 API 令牌") && u.contains("Account Settings Read"));
        assert!(a.contains("账户 API 令牌") && a.contains("32 位账号 ID"));
        assert_ne!(u, a);
    }

    #[test]
    fn validates_cf_tokens_with_or_without_cfat_prefix() {
        assert!(validate_cf_token("cfat_1234567890abcdefghij").is_ok());
        assert!(validate_cf_token("mockTokenWithoutCfatPrefix1234567890abcd").is_ok());
        assert!(validate_cf_token("short").is_err());
        assert!(validate_cf_token("token with spaces 1234567890").is_err());
    }

    /// 纯信令 + 云监测台：保留 D1 / 监测绑定与面板，注入 SIGNALING_ONLY=1，
    /// 限速 / 容量取 `wrangler.official.toml`（更小），不注入常规 4 MiB/s。
    #[test]
    fn signaling_only_metadata_keeps_monitor_and_uses_tight_limits() {
        let meta = worker_upload_metadata("d1-uuid", "tok", "setup-tok", true, None);
        let bindings = meta["bindings"].as_array().unwrap();
        let find = |name: &str| {
            bindings
                .iter()
                .find(|b| b["name"] == name)
                .unwrap_or_else(|| panic!("缺少绑定 {name}"))
        };
        assert_eq!(find("DB")["type"], "d1");
        assert_eq!(find("MONITOR_TOKEN")["type"], "secret_text");
        assert_eq!(find("SIGNALING_ONLY")["text"], "1");
        assert_eq!(find("MAX_BYTES_PER_WINDOW")["text"], "524288");
        assert_eq!(find("MAX_PACKETS_PER_WINDOW")["text"], "1000");
        assert_eq!(find("MAX_PEERS_PER_ROOM")["text"], "64");
        // 面板路由仍由 Worker 保留（纯信令 + 监测台，而不是官方无监测模式）。
        assert!(assets::DASHBOARD_HTML.contains("__CSP_NONCE__"));
    }

    /// 标准模式：不注入 SIGNALING_ONLY，限速取常规 `wrangler.toml`。
    #[test]
    fn standard_metadata_omits_signaling_and_uses_regular_limits() {
        let meta = worker_upload_metadata("d1-uuid", "tok", "setup-tok", false, None);
        let bindings = meta["bindings"].as_array().unwrap();
        assert!(
            bindings.iter().all(|b| b["name"] != "SIGNALING_ONLY"),
            "标准模式不得注入 SIGNALING_ONLY"
        );
        let max_bytes = bindings
            .iter()
            .find(|b| b["name"] == "MAX_BYTES_PER_WINDOW")
            .unwrap();
        assert_eq!(max_bytes["text"], "4194304");
    }

    /// 账号存在官方清单 KV 时绑定 `OFFICIAL_MANIFEST`；不存在时不绑定。
    #[test]
    fn official_manifest_kv_binding_is_optional() {
        let with_kv = worker_upload_metadata("d1-uuid", "tok", "setup-tok", false, Some("kv-123"));
        let bindings = with_kv["bindings"].as_array().unwrap();
        let kv = bindings
            .iter()
            .find(|b| b["name"] == "OFFICIAL_MANIFEST")
            .expect("应绑定 OFFICIAL_MANIFEST");
        assert_eq!(kv["type"], "kv_namespace");
        assert_eq!(kv["namespace_id"], "kv-123");

        let without = worker_upload_metadata("d1-uuid", "tok", "setup-tok", false, None);
        assert!(without["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["name"] != "OFFICIAL_MANIFEST"));
    }

    #[tokio::test]
    async fn self_hosted_registry_and_monitor_secret_lookup_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("mhop-relay-reg-{}-{}", now_ms(), random_hex(4)));
        let _ = std::fs::remove_dir_all(&dir);
        let deployer = RelayDeployer::new(dir.clone()).unwrap();

        let saved = deployer
            .save_self_hosted_relay(SaveSelfHostedRelayRequest {
                confirm: true,
                name: "东京 VPS".into(),
                addr: "203.0.113.10:52018".into(),
                blind: Some(true),
                node_id: None,
                note: Some("主力中继".into()),
            })
            .await
            .unwrap();
        assert_eq!(saved.kind, "selfHosted");
        assert_eq!(deployer.list_saved_relays().await.unwrap().len(), 1);

        deployer
            .save_monitor_secret_local(
                "mobihop-edge-relay",
                "relay.example.com",
                "https://relay.example.com",
                "mon-secret-token-xyz",
                "mon-pass-xyz",
                None,
            )
            .unwrap();
        let found = deployer.lookup_local_monitor_secret("wss://relay.example.com:443", None);
        assert_eq!(
            found,
            Some((
                "https://relay.example.com".to_string(),
                "mon-secret-token-xyz".to_string()
            ))
        );

        let secrets_path = dir.join("monitor-secrets.json");
        let raw_secrets = std::fs::read_to_string(&secrets_path).unwrap();
        assert!(raw_secrets.contains("mon-secret-token-xyz"));
        assert!(
            !raw_secrets.contains("MONITOR_SETUP_TOKEN"),
            "setup token 绝不落盘"
        );
        assert!(
            std::fs::read_dir(&dir).unwrap().flatten().all(|e| {
                e.path().extension().and_then(|s| s.to_str()) != Some("env")
                    || !e
                        .file_name()
                        .to_string_lossy()
                        .contains("relay.example.com")
            }),
            "新保存路径不再写明文 .env 文件"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&secrets_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "秘密文件权限必须为 0600，实际 {mode:o}");
        }

        deployer.delete_saved_relay(&saved.id).await.unwrap();
        assert!(deployer.list_saved_relays().await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // 本地 mock Cloudflare HTTP API（仅监听 127.0.0.1 随机端口，绝不外连）
    // -----------------------------------------------------------------------

    struct MockServer {
        base_url: String,
        hits: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    }

    impl MockServer {
        fn base(&self) -> &str {
            &self.base_url
        }

        fn hits(&self) -> Vec<(String, String)> {
            self.hits.lock().unwrap().clone()
        }

        fn count_route(&self, method: &str, route: &str) -> usize {
            self.hits()
                .iter()
                .filter(|(m, p)| m == method && p.split('?').next().unwrap_or("") == route)
                .count()
        }
    }

    async fn start_mock_server<F>(handler: F) -> MockServer
    where
        F: Fn(&str, &str, &str) -> (u16, Value) + Send + Sync + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let base_url = format!("http://{local}");
        let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let handler = std::sync::Arc::new(handler);
        let hits_bg = std::sync::Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = std::sync::Arc::clone(&handler);
                let hits = std::sync::Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf: Vec<u8> = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                        if buf.len() > 4 * 1024 * 1024 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut content_len = 0usize;
                    for line in lines {
                        let lower = line.to_ascii_lowercase();
                        if let Some(v) = lower.strip_prefix("content-length:") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = buf[header_end..].to_vec();
                    while body.len() < content_len {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&tmp[..n]),
                        }
                    }
                    hits.lock().unwrap().push((method.clone(), path.clone()));
                    let body_str = String::from_utf8_lossy(&body).to_string();
                    let (status, payload) = handler(&method, &path, &body_str);
                    let body_bytes = payload.to_string().into_bytes();
                    if status == 101 {
                        let raw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                        let _ = stream.write_all(raw).await;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let reason = match status {
                        200 => "OK",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        404 => "Not Found",
                        409 => "Conflict",
                        429 => "Too Many Requests",
                        500 => "Internal Server Error",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_bytes.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body_bytes).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        MockServer { base_url, hits }
    }

    fn cf_ok(result: Value) -> Value {
        serde_json::json!({
            "success": true,
            "result": result,
            "errors": null,
            "messages": null
        })
    }

    fn cf_err(msg: &str) -> Value {
        serde_json::json!({
            "success": false,
            "result": null,
            "errors": [{ "code": 9109, "message": msg }],
            "messages": null
        })
    }

    fn query_param(path: &str, key: &str) -> Option<String> {
        let (_, q) = path.split_once('?')?;
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return Some(v.to_string());
                }
            }
        }
        None
    }

    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mhop-rd-{tag}-{}-{}", now_ms(), random_hex(6)))
    }

    const ACC_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ACC_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const TOK_A: &str = "tokAlpha1234567890abcdefghijklmno";
    const TOK_B: &str = "tokBeta1234567890abcdefghijklmno";

    #[tokio::test]
    async fn pagination_and_strict_zone_account_filter() {
        let mock = start_mock_server(|_method, path, _body| {
            let route = path.split('?').next().unwrap_or("");
            let page: usize = query_param(path, "page")
                .and_then(|p| p.parse().ok())
                .unwrap_or(1);
            if route == "/accounts" {
                let (start, count) = if page == 1 { (1, 50) } else { (51, 25) };
                let items: Vec<Value> = (start..start + count)
                    .map(|i| serde_json::json!({"id": format!("acc-{i}"), "name": format!("Acc {i}")}))
                    .collect();
                let tp = if page == 1 {
                    serde_json::json!(2)
                } else {
                    serde_json::json!("2")
                };
                return (200, serde_json::json!({"success": true, "result": items, "result_info": {"total_pages": tp}, "errors": null}));
            }
            if route == "/zones" {
                if page == 1 {
                    let mut zones: Vec<Value> = (1..=48)
                        .map(|i| serde_json::json!({"id": format!("za-{i}"), "name": format!("z{i}.example.com"), "status": "active", "account": {"id": ACC_A}}))
                        .collect();
                    zones.push(serde_json::json!({"id": "zb", "name": "other.example.com", "status": "active", "account": {"id": ACC_B}}));
                    zones.push(serde_json::json!({"id": "znull", "name": "noacc.otherorg.test", "status": "active", "account": null}));
                    return (200, serde_json::json!({"success": true, "result": zones, "result_info": {"total_pages": 2}, "errors": null}));
                }
                let zones = serde_json::json!([
                    {"id": "z-sub", "name": "sub.example.com", "status": "active", "account": {"id": ACC_A}},
                    {"id": "z-root", "name": "example.com", "status": "active", "account": {"id": ACC_A}}
                ]);
                return (200, serde_json::json!({"success": true, "result": zones, "result_info": {"total_pages": 2}, "errors": null}));
            }
            (404, cf_err("unexpected route"))
        })
        .await;

        let dir = fresh_dir("pg");
        let deployer = RelayDeployer::new(dir.clone())
            .unwrap()
            .with_api_base(mock.base());

        let accounts = deployer.list_cf_accounts(TOK_A).await.unwrap();
        assert_eq!(accounts.len(), 75, "必须跨页拉满 50 + 25 个账号");
        assert_eq!(
            mock.count_route("GET", "/accounts"),
            2,
            "第 2 页 total_pages=2 后不得多拉第 3 页"
        );

        let zones = deployer.list_active_zones(TOK_A, ACC_A).await.unwrap();
        assert_eq!(
            zones.len(),
            50,
            "48 个本账号第 1 页 + 2 个第 2 页；其它账号与 account=null 必须全部排除"
        );
        assert!(zones
            .iter()
            .all(|z| z.name != "other.example.com" && z.name != "noacc.otherorg.test"));

        let best = deployer
            .find_zone(TOK_A, ACC_A, "a.b.sub.example.com")
            .await
            .unwrap();
        assert_eq!(best, "z-sub", "find_zone 必须选最长后缀匹配的 zone");

        assert!(
            deployer
                .find_zone(TOK_A, ACC_A, "noacc.otherorg.test")
                .await
                .is_err(),
            "account=null 的 zone 不能被用于绑定"
        );
        assert!(
            deployer
                .find_zone(TOK_A, ACC_B, "www.example.com")
                .await
                .is_err(),
            "example.com 属于账号 A，账号 B 绝不能借用"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn account_save_explicit_id_without_accounts_list_and_multi_token() {
        let mock = start_mock_server(|method, path, _body| {
            let route = path.split('?').next().unwrap_or("");
            if route == "/accounts" {
                return (403, cf_err("token lacks Account Settings Read"));
            }
            if route == "/zones" {
                return (200, cf_ok(serde_json::json!([
                    {"id": "z1", "name": "example.com", "status": "active", "account": {"id": ACC_A}}
                ])));
            }
            if method == "GET"
                && (route.ends_with("/workers/scripts")
                    || route.ends_with("/workers/domains")
                    || route.ends_with("/d1/database"))
            {
                return (200, cf_ok(serde_json::json!([])));
            }
            (200, cf_ok(serde_json::json!({})))
        })
        .await;

        let dir = fresh_dir("acc");
        let deployer = RelayDeployer::new(dir.clone())
            .unwrap()
            .with_api_base(mock.base());

        let s1 = deployer
            .save_cloudflare_account(SaveCloudflareAccountRequest {
                confirm: true,
                api_token: TOK_A.into(),
                account_id: Some(ACC_A.into()),
                label: Some("账号A-T1".into()),
            })
            .await
            .expect("显式 account_id 保存不应依赖 /accounts 列表权限");
        assert_eq!(s1.account.account_id, ACC_A);
        assert!(!s1.account.zones.is_empty());
        assert!(
            mock.count_route("GET", "/accounts") == 0,
            "显式 account_id 时不得请求 /accounts 列表"
        );

        let s2 = deployer
            .save_cloudflare_account(SaveCloudflareAccountRequest {
                confirm: true,
                api_token: TOK_B.into(),
                account_id: Some(ACC_A.into()),
                label: Some("账号A-T2".into()),
            })
            .await
            .unwrap();
        assert_ne!(
            s1.account.id, s2.account.id,
            "同账号不同 token 必须并存不互相覆盖"
        );
        assert_eq!(deployer.list_cloudflare_accounts().await.unwrap().len(), 2);

        let s1_again = deployer
            .save_cloudflare_account(SaveCloudflareAccountRequest {
                confirm: true,
                api_token: TOK_A.into(),
                account_id: Some(ACC_A.into()),
                label: Some("账号A-T1-改名".into()),
            })
            .await
            .unwrap();
        assert_eq!(
            s1_again.account.id, s1.account.id,
            "同 token 再次保存必须原地更新"
        );
        assert_eq!(s1_again.account.label, "账号A-T1-改名");
        let all = deployer.list_cloudflare_accounts().await.unwrap();
        assert_eq!(all.len(), 2);

        // 损坏文件：保存必须失败，且绝不覆盖原文件内容。
        let accounts_file = dir.join("relay-accounts.json");
        let corrupt_text = "{this-is-corrupted-json";
        std::fs::write(&accounts_file, corrupt_text).unwrap();
        let err = deployer
            .save_cloudflare_account(SaveCloudflareAccountRequest {
                confirm: true,
                api_token: "tokGamma1234567890abcdefghijklm".into(),
                account_id: Some(ACC_A.into()),
                label: None,
            })
            .await
            .expect_err("账号库损坏时保存必须报错");
        assert!(matches!(err, RelayDeployError::Internal(_)), "{err:?}");
        assert_eq!(
            std::fs::read_to_string(&accounts_file).unwrap(),
            corrupt_text,
            "损坏文件绝不被空列表或半损数据覆盖"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cross_account_same_name_worker_delete_isolation() {
        let mock = start_mock_server(|method, path, _body| {
            let route = path.split('?').next().unwrap_or("");
            if route.starts_with(&format!("/accounts/{ACC_A}/")) {
                if method == "DELETE" && route.ends_with("/workers/scripts/mobihop-relay") {
                    return (200, cf_ok(Value::Null)); // 故意返回 result:null 验证容错
                }
                if method == "GET" && route.ends_with("/workers/domains") {
                    return (200, cf_ok(serde_json::json!([])));
                }
            }
            (
                500,
                cf_err(&format!(
                    "unexpected cross-account request: {method} {route}"
                )),
            )
        })
        .await;

        let dir = fresh_dir("iso");
        let deployer = RelayDeployer::new(dir.clone()).unwrap();
        let acc_a = deployer
            .upsert_account_local(TOK_A, ACC_A, "A", vec![])
            .unwrap();
        let acc_b = deployer
            .upsert_account_local(TOK_B, ACC_B, "B", vec![])
            .unwrap();
        let deployer = deployer.with_api_base(mock.base());

        for (acc_id, acc_ref, dom, tok) in [
            (ACC_A, &acc_a.id, "a.example.com", "mon-token-aaaa1111"),
            (ACC_B, &acc_b.id, "b.example.com", "mon-token-bbbb2222"),
        ] {
            deployer
                .upsert_registry_record(SavedRelayRecord {
                    id: store::cf_registry_record_id(acc_id, "mobihop-relay"),
                    kind: "cloudflareEdgeRoom".into(),
                    name: "mobihop-relay".into(),
                    addr: dom.into(),
                    blind: true,
                    node_id: None,
                    account_ref: Some(acc_ref.clone()),
                    account_id: Some(acc_id.to_string()),
                    worker_name: Some("mobihop-relay".into()),
                    domains: vec![dom.to_string()],
                    has_monitor_db: true,
                    dashboard_url: Some(format!("https://{dom}")),
                    monitor_secret_available: true,
                    note: None,
                    managed_by_plugin: true,
                    verified_relay: true,
                    orphaned: false,
                    updated_at_ms: now_ms(),
                })
                .unwrap();
            deployer
                .save_monitor_secret_local(
                    "mobihop-relay",
                    dom,
                    &format!("https://{dom}"),
                    tok,
                    "pw-12345678",
                    Some(acc_ref.as_str()),
                )
                .unwrap();
        }

        let res = deployer
            .delete_cloudflare_worker(CloudflareDeleteWorkerRequest {
                confirm: true,
                account_ref: Some(acc_a.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
                worker_name: "mobihop-relay".into(),
            })
            .await
            .expect("本机台账可信实例应允许删除");
        assert!(res.ok);
        assert!(
            res.warnings.iter().any(|w| w.contains("上报")),
            "删除后应提示检查监测上报：{:?}",
            res.warnings
        );
        assert_eq!(
            mock.count_route(
                "DELETE",
                &format!("/accounts/{ACC_A}/workers/scripts/mobihop-relay")
            ),
            1
        );
        assert!(
            mock.hits().iter().all(|(_, p)| !p.contains(ACC_B)),
            "绝不能请求另一个账号的接口"
        );

        let left = deployer.list_saved_relays().await.unwrap();
        assert_eq!(left.len(), 1, "只删当前账号的记录");
        assert_eq!(left[0].account_id.as_deref(), Some(ACC_B));
        assert_eq!(left[0].worker_name.as_deref(), Some("mobihop-relay"));
        assert!(deployer
            .lookup_local_monitor_secret("a.example.com", None)
            .is_none());
        assert_eq!(
            deployer
                .lookup_local_monitor_secret("b.example.com", None)
                .map(|x| x.1),
            Some("mon-token-bbbb2222".to_string()),
            "另一个账号同名 Worker 的监测秘密必须完好保留"
        );

        // 删除本地账号记录只解除其自身 account_ref 引用，不动其它账号归属。
        deployer.delete_cloudflare_account(&acc_a.id).await.unwrap();
        let accounts_now = deployer.list_cloudflare_accounts().await.unwrap();
        assert_eq!(accounts_now.len(), 1);
        assert_eq!(accounts_now[0].id, acc_b.id);
        let left2 = deployer.list_saved_relays().await.unwrap();
        assert_eq!(left2[0].account_ref.as_deref(), Some(acc_b.id.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unverified_worker_guard_and_health_identity_check() {
        let post_delete_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let versions_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pd = post_delete_calls.clone();
        let vc = versions_calls.clone();
        let mock = start_mock_server(move |method, path, _body| {
            let route = path.split('?').next().unwrap_or("");
            if route.ends_with("/versions") {
                vc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (
                    200,
                    cf_ok(serde_json::json!([
                        {"id": "ver-2", "number": 2}, {"id": "ver-1", "number": 1}
                    ])),
                );
            }
            if method != "GET" {
                pd.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (200, cf_ok(serde_json::json!({"id": "done"})));
            }
            if route.ends_with("/workers/domains") {
                return (200, cf_ok(serde_json::json!([])));
            }
            (200, cf_ok(serde_json::json!({})))
        })
        .await;

        let dir = fresh_dir("guard");
        let bare = RelayDeployer::new(dir.clone()).unwrap();
        let stored = bare
            .upsert_account_local(TOK_A, ACC_A, "A", vec![])
            .unwrap();
        let deployer = bare.with_api_base(mock.base());

        let del_err = deployer
            .delete_cloudflare_worker(CloudflareDeleteWorkerRequest {
                confirm: true,
                account_ref: Some(stored.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
                worker_name: "other-relay-biz".into(),
            })
            .await
            .expect_err("未确认身份的非台账 Worker 必须拒绝删除");
        assert!(
            matches!(del_err, RelayDeployError::BadRequest(ref m) if m.contains("拒绝删除")),
            "{del_err:?}"
        );

        let rb_err = deployer
            .rollback_cloudflare(CloudflareRollbackRequest {
                confirm: true,
                account_ref: Some(stored.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
                worker_name: "other-relay-biz".into(),
                version_number: None,
            })
            .await
            .expect_err("未确认身份的非台账 Worker 必须拒绝回滚");
        assert!(
            matches!(rb_err, RelayDeployError::BadRequest(ref m) if m.contains("拒绝回滚")),
            "{rb_err:?}"
        );

        assert_eq!(
            post_delete_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "护栏拒绝时绝不能发出任何 CF POST/DELETE"
        );
        assert_eq!(
            versions_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "护栏拒绝时不应进入版本查询"
        );

        // /health 身份校验：真实 MobiHop 标识通过，其它服务标识不通过。
        let health_mock = start_mock_server(|method, path, _body| {
            let route = path.split('?').next().unwrap_or("");
            if method == "GET" && route == "/health" {
                return (
                    200,
                    serde_json::json!({"ok": true, "service": "mobihop-edge-relay"}),
                );
            }
            (404, cf_err("nf"))
        })
        .await;
        let bad_health = start_mock_server(|_m, _p, _b| {
            (
                200,
                serde_json::json!({"ok": true, "service": "unrelated-business"}),
            )
        })
        .await;
        assert!(deployer.probe_worker_identity_url(health_mock.base()).await);
        assert!(!deployer.probe_worker_identity_url(bad_health.base()).await);

        // 本地有未验证记录时，也可通过其绑定 URL 的 /health 服务标识获得管理授权。
        deployer
            .upsert_registry_record(SavedRelayRecord {
                id: store::cf_registry_record_id(ACC_A, "other-relay-biz"),
                kind: "cloudflareEdgeRoom".into(),
                name: "other-relay-biz".into(),
                addr: health_mock.base().to_string(),
                blind: true,
                node_id: None,
                account_ref: None,
                account_id: Some(ACC_A.into()),
                worker_name: Some("other-relay-biz".into()),
                domains: vec![health_mock.base().to_string()],
                has_monitor_db: false,
                dashboard_url: None,
                monitor_secret_available: false,
                note: None,
                managed_by_plugin: false,
                verified_relay: false,
                orphaned: false,
                updated_at_ms: now_ms(),
            })
            .unwrap();
        assert!(deployer
            .check_worker_manageable(TOK_A, ACC_A, "other-relay-biz")
            .await
            .unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn base_deploy_req() -> CloudflareDeployRequest {
        CloudflareDeployRequest {
            confirm: true,
            account_ref: None,
            save_account: None,
            account_label: None,
            api_token: TOK_A.into(),
            account_id: ACC_A.into(),
            domain: "relay.example.com".into(),
            worker_name: "mobihop-edge-relay".into(),
            d1_name: String::new(),
            monitor_password: None,
            monitor_token: None,
            signaling_only: None,
            override_existing_origin: None,
        }
    }

    #[tokio::test]
    async fn input_validation_rejects_before_any_network_request() {
        let mock = start_mock_server(|_m, _p, _b| (200, cf_ok(serde_json::json!([])))).await;
        let dir = fresh_dir("val");
        let deployer = RelayDeployer::new(dir.clone())
            .unwrap()
            .with_api_base(mock.base());

        let mut cases = Vec::new();
        let mut r1 = base_deploy_req();
        r1.domain = "relay.example.com; touch /tmp/pwn".into();
        cases.push(r1);
        let mut r2 = base_deploy_req();
        r2.domain = "https://relay.example.com/path".into();
        cases.push(r2);
        let mut r3 = base_deploy_req();
        r3.domain = "*.example.com".into();
        cases.push(r3);
        let mut r4 = base_deploy_req();
        r4.worker_name = "bad\nname".into();
        cases.push(r4);
        let mut r5 = base_deploy_req();
        r5.worker_name = "../evil".into();
        cases.push(r5);
        let mut r6 = base_deploy_req();
        r6.monitor_password = Some("short".into());
        cases.push(r6);
        let mut r7 = base_deploy_req();
        r7.monitor_password = Some("goodpass\nword".into());
        cases.push(r7);
        let mut r8 = base_deploy_req();
        r8.account_id = "not-hex-account".into();
        cases.push(r8);
        let mut r9 = base_deploy_req();
        r9.d1_name = "db\"; DROP TABLE".into();
        cases.push(r9);

        for req in cases {
            let err = deployer
                .deploy_cloudflare(req)
                .await
                .expect_err("非法参数必须被拒绝");
            assert!(
                matches!(err, RelayDeployError::BadRequest(_)),
                "应返回 BadRequest：{err:?}"
            );
        }

        for bad_worker in ["evil/name", "bad worker", "a\nb"] {
            let del = deployer
                .delete_cloudflare_worker(CloudflareDeleteWorkerRequest {
                    confirm: true,
                    account_ref: None,
                    api_token: TOK_A.into(),
                    account_id: ACC_A.into(),
                    worker_name: bad_worker.into(),
                })
                .await;
            assert!(matches!(del, Err(RelayDeployError::BadRequest(_))));
            let rb = deployer
                .rollback_cloudflare(CloudflareRollbackRequest {
                    confirm: true,
                    account_ref: None,
                    api_token: TOK_A.into(),
                    account_id: ACC_A.into(),
                    worker_name: bad_worker.into(),
                    version_number: None,
                })
                .await;
            assert!(matches!(rb, Err(RelayDeployError::BadRequest(_))));
        }

        for bad_addr in [
            "1.2.3.4; rm -rf /",
            "1.2.3.4'$(touch /tmp/pwn)'",
            "1.2.3.4 && curl evil",
            "host name:52018",
        ] {
            let res = deployer
                .prepare_self_hosted(SelfHostedDeployRequest {
                    confirm: true,
                    public_addr: bad_addr.into(),
                    port: Some(52018),
                    blind: Some(true),
                })
                .await;
            assert!(
                matches!(res, Err(RelayDeployError::BadRequest(_))),
                "应拒绝恶意地址 {bad_addr}"
            );
        }

        assert_eq!(
            mock.hits().len(),
            0,
            "预网络输入校验必须在任何 HTTP 请求前拦截，实际发出：{:?}",
            mock.hits()
        );

        // 合法 IPv6 自建地址：自动括号归一化 + 内嵌 systemd unit + 输出可回填。
        let v6 = deployer
            .prepare_self_hosted(SelfHostedDeployRequest {
                confirm: true,
                public_addr: "2001:db8::1".into(),
                port: Some(52018),
                blind: Some(true),
            })
            .await
            .unwrap();
        assert_eq!(v6.endpoint.addr, "[2001:db8::1]:52018");
        assert!(v6.endpoint.config_snippet.contains("blind = true"));
        assert!(v6.install_command.contains("[Unit]"));
        assert!(v6
            .install_command
            .contains("EnvironmentFile=/etc/default/mobihop-relay"));
        assert!(v6.install_command.contains("'[2001:db8::1]:52018'"));
        assert!(!v6.install_command.contains("deploy/install-relay.sh"));
        // 内嵌 unit 必须与仓库真源逐字一致（含 Documentation 与安全加固指令），且提供显式源码构建选项。
        assert!(v6
            .install_command
            .contains("Documentation=file:///usr/share/doc/mobihop-relay/README.md"));
        assert!(v6.install_command.contains(RELAY_SERVICE_UNIT.trim()));
        assert!(v6
            .install_command
            .contains("MOBIHOP_RELAY_BUILD_FROM_SOURCE"));
        assert!(v6
            .install_command
            .contains("cargo build --release -p mobihop-relay"));

        let non_blind = deployer
            .prepare_self_hosted(SelfHostedDeployRequest {
                confirm: true,
                public_addr: "203.0.113.20".into(),
                port: Some(52020),
                blind: Some(false),
            })
            .await
            .unwrap();
        assert!(non_blind.endpoint.config_snippet.contains("blind = false"));
        assert!(non_blind
            .install_command
            .contains("MOBIHOP_RELAY_RESULT_JSON="));

        // 模拟脚本末尾输出经统一解析器闭环。
        let simulated = format!(
            "{}\nMOBIHOP_RELAY_NODE_ID=0123456789abcdef\nMOBIHOP_RELAY_ADDR={}\nMOBIHOP_RELAY_RESULT_JSON={{\"addr\":\"{}\",\"nodeId\":\"0123456789abcdef\",\"blind\":false,\"tcp\":true,\"token\":\"tok-real-123456789\"}}\n",
            non_blind.paste_hint, non_blind.endpoint.addr, non_blind.endpoint.addr
        );
        let parsed = deployer.parse_deploy_output(&simulated);
        assert!(
            parsed.ok && !parsed.blind && parsed.tcp == Some(true),
            "{parsed:?}"
        );
        assert_eq!(parsed.relay_token.as_deref(), Some("tok-real-123456789"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // 合作式取消与安全点补偿测试（仅打 127.0.0.1 本地 mock，绝不外连）
    // -----------------------------------------------------------------------

    struct StageCancelObserver {
        target_stage: String,
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl StageCancelObserver {
        fn new(target: &str) -> Self {
            Self {
                target_stage: target.to_string(),
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl DeployJobObserver for StageCancelObserver {
        fn is_cancel_requested(&self) -> bool {
            self.seen
                .lock()
                .unwrap()
                .last()
                .map(|s| s == &self.target_stage)
                .unwrap_or(false)
        }

        fn report_stage(&self, stage: &str, _percent: u8, _message: &str) {
            self.seen.lock().unwrap().push(stage.to_string());
        }
    }

    struct DeployMockCounts {
        worker_upload: std::sync::atomic::AtomicUsize,
        attach_domain: std::sync::atomic::AtomicUsize,
        rollback_post: std::sync::atomic::AtomicUsize,
        worker_delete: std::sync::atomic::AtomicUsize,
        d1_delete: std::sync::atomic::AtomicUsize,
    }

    impl DeployMockCounts {
        fn new() -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                worker_upload: std::sync::atomic::AtomicUsize::new(0),
                attach_domain: std::sync::atomic::AtomicUsize::new(0),
                rollback_post: std::sync::atomic::AtomicUsize::new(0),
                worker_delete: std::sync::atomic::AtomicUsize::new(0),
                d1_delete: std::sync::atomic::AtomicUsize::new(0),
            })
        }
        fn n(a: &std::sync::atomic::AtomicUsize) -> usize {
            a.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    fn mock_d1_emulate(
        versions: &std::sync::Mutex<std::collections::HashSet<i64>>,
        ddl_log: &std::sync::Mutex<Vec<String>>,
        body: &str,
    ) -> (u16, Value) {
        let sql = serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|v| v.get("sql").and_then(|s| s.as_str()).map(str::to_string))
            .unwrap_or_default();
        let trimmed = sql.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("SELECT VERSION FROM SCHEMA_MIGRATIONS WHERE VERSION=") {
            let after_eq = trimmed
                .rsplit_once('=')
                .map(|(_, r)| r)
                .unwrap_or("")
                .trim()
                .trim_end_matches(';');
            if let Ok(v) = after_eq.parse::<i64>() {
                let present = versions.lock().unwrap().contains(&v);
                let rows = if present {
                    serde_json::json!([{"version": v}])
                } else {
                    serde_json::json!([])
                };
                return (
                    200,
                    cf_ok(serde_json::json!([{"results": rows, "success": true}])),
                );
            }
        }
        if upper.starts_with("SELECT VERSION FROM SCHEMA_MIGRATIONS") {
            let mut all: Vec<i64> = versions.lock().unwrap().iter().copied().collect();
            all.sort();
            let rows: Vec<Value> = all
                .into_iter()
                .map(|v| serde_json::json!({"version": v}))
                .collect();
            return (
                200,
                cf_ok(serde_json::json!([{"results": rows, "success": true}])),
            );
        }
        if upper.starts_with("INSERT") {
            let ignore = upper.contains("OR IGNORE");
            // VALUES (N, ...) 解析版本号。
            let after_values = upper.split_once("VALUES").map(|(_, r)| r).unwrap_or("");
            let inside = after_values.trim().trim_start_matches('(');
            let num_str: String = inside
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '-')
                .collect();
            if let Ok(v) = num_str.parse::<i64>() {
                let mut set = versions.lock().unwrap();
                if set.contains(&v) && !ignore {
                    return (
                        400,
                        cf_err("UNIQUE constraint failed: schema_migrations.version"),
                    );
                }
                set.insert(v);
            }
            return (
                200,
                cf_ok(serde_json::json!([{"results": [], "success": true}])),
            );
        }
        if (upper.starts_with("CREATE ")
            || upper.starts_with("ALTER ")
            || upper.starts_with("DROP "))
            && !upper.contains("SCHEMA_MIGRATIONS")
        {
            ddl_log.lock().unwrap().push(trimmed.to_string());
        }
        (
            200,
            cf_ok(serde_json::json!([{"results": [], "success": true}])),
        )
    }
    async fn start_deploy_mock(
        has_prev_version: bool,
        fail_rollback: bool,
    ) -> (MockServer, std::sync::Arc<DeployMockCounts>) {
        let counts = DeployMockCounts::new();
        let c2 = counts.clone();
        let d1_versions =
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let d1_ddls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = start_mock_server(move |method, path, body| {
            let route = path.split('?').next().unwrap_or("");
            if route.ends_with("/dns_records") {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route == "/zones" {
                return (200, cf_ok(serde_json::json!([
                    {"id": "zone-1", "name": "example.com", "status": "active", "account": {"id": ACC_A}}
                ])));
            }
            if route.ends_with("/workers/domains") && method == "GET" {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.ends_with("/workers/scripts") && method == "GET" {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.ends_with("/d1/database") && method == "GET" {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.ends_with("/d1/database") && method == "POST" {
                return (200, cf_ok(serde_json::json!({"uuid": "d1-created-uuid-1", "name": "d1"})));
            }
            if route.contains("/d1/database/") && route.ends_with("/query") {
                return mock_d1_emulate(&d1_versions, &d1_ddls, body);
            }
            if route.contains("/d1/database/d1-created-uuid-1") && method == "DELETE" {
                c2.d1_delete.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (200, cf_ok(serde_json::json!({})));
            }
            if route.ends_with("/deployments") && method == "GET" {
                let deps = if has_prev_version {
                    serde_json::json!([{"versions": [{"version_id": "ver-old-1111", "percentage": 100}]}])
                } else {
                    serde_json::json!([])
                };
                return (200, cf_ok(serde_json::json!({"deployments": deps})));
            }
            if route.ends_with("/deployments") && method == "POST" {
                c2.rollback_post.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if fail_rollback {
                    return (500, cf_err("simulated rollback failure"));
                }
                return (200, cf_ok(serde_json::json!({})));
            }
            if route.ends_with("/schedules") && method == "PUT" {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.ends_with("/workers/domains") && method == "PUT" {
                c2.attach_domain.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (200, cf_ok(serde_json::json!({"hostname": "relay.example.com"})));
            }
            if route.contains("/workers/scripts/") && method == "PUT" {
                c2.worker_upload.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (200, cf_ok(serde_json::json!({})));
            }
            if route.contains("/workers/scripts/") && method == "DELETE" {
                c2.worker_delete.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (200, cf_ok(Value::Null));
            }
            if method == "GET" {
                return (200, cf_ok(serde_json::json!([])));
            }
            (200, cf_ok(serde_json::json!({})))
        })
        .await;
        (mock, counts)
    }

    fn observed_deploy_req() -> CloudflareDeployRequest {
        let mut r = base_deploy_req();
        r.domain = "relay.example.com".into();
        r.worker_name = "mobihop-edge-relay".into();
        r
    }

    #[tokio::test]
    async fn observed_deploy_preflight_cancel_has_zero_cloud_mutations() {
        let (mock, counts) = start_deploy_mock(false, false).await;
        let dir = fresh_dir("obs-pre");
        let deployer = RelayDeployer::new(dir.join("relay-secrets"))
            .unwrap()
            .with_api_base(mock.base());
        let obs = StageCancelObserver::new("preflight");
        let err = deployer
            .deploy_cloudflare_observed(observed_deploy_req(), Some(&obs))
            .await
            .expect_err("预检后取消应返回 Cancelled");
        assert!(
            matches!(err, RunFailure::Cancelled { ref partial_changes, .. } if partial_changes.is_empty())
        );
        assert_eq!(
            mock.hits().iter().filter(|(m, _)| m != "GET").count(),
            0,
            "预检取消不能发出任何写请求：{:?}",
            mock.hits()
        );
        assert_eq!(DeployMockCounts::n(&counts.worker_upload), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn observed_deploy_d1_stage_cancel_deletes_newly_created_d1() {
        let (mock, counts) = start_deploy_mock(false, false).await;
        let dir = fresh_dir("obs-d1");
        let deployer = RelayDeployer::new(dir.join("relay-secrets"))
            .unwrap()
            .with_api_base(mock.base());
        let obs = StageCancelObserver::new("d1_ready");
        let err = deployer
            .deploy_cloudflare_observed(observed_deploy_req(), Some(&obs))
            .await
            .expect_err("D1 后取消应返回 Cancelled");
        match err {
            RunFailure::Cancelled {
                partial_changes,
                compensation,
            } => {
                assert!(
                    partial_changes.is_empty(),
                    "空 D1 已补偿删除，不应有未恢复部分变更：{partial_changes:?}"
                );
                assert!(
                    compensation
                        .iter()
                        .any(|c| c.contains("删除本次新建的空 D1")),
                    "{compensation:?}"
                );
            }
            other => panic!("期望 Cancelled，得到 {other:?}"),
        }
        assert_eq!(DeployMockCounts::n(&counts.d1_delete), 1);
        assert_eq!(DeployMockCounts::n(&counts.worker_upload), 0);
        assert_eq!(DeployMockCounts::n(&counts.attach_domain), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn observed_deploy_upload_stage_cancel_rolls_back_previous_version_without_attach() {
        let (mock, counts) = start_deploy_mock(true, false).await;
        let dir = fresh_dir("obs-up-rb");
        let deployer = RelayDeployer::new(dir.join("relay-secrets"))
            .unwrap()
            .with_api_base(mock.base());
        let obs = StageCancelObserver::new("worker_uploaded");
        let err = deployer
            .deploy_cloudflare_observed(observed_deploy_req(), Some(&obs))
            .await
            .expect_err("上传后取消应触发回滚补偿");
        match err {
            RunFailure::Cancelled {
                partial_changes,
                compensation,
            } => {
                assert!(
                    partial_changes.is_empty(),
                    "回滚成功应无部分变更：{partial_changes:?}"
                );
                assert!(
                    compensation.iter().any(|c| c.contains("恢复到上传前版本")),
                    "{compensation:?}"
                );
            }
            other => panic!("期望 Cancelled，得到 {other:?}"),
        }
        assert_eq!(DeployMockCounts::n(&counts.worker_upload), 1);
        assert_eq!(
            DeployMockCounts::n(&counts.rollback_post),
            1,
            "必须调用 POST /deployments 回滚到旧版本"
        );
        assert_eq!(
            DeployMockCounts::n(&counts.attach_domain),
            0,
            "取消补偿后绝不能继续绑定域名"
        );
        assert_eq!(
            DeployMockCounts::n(&counts.worker_delete),
            0,
            "有旧版本时优先回滚代码而非删 Worker"
        );

        // 首次部署无旧版本：补偿改为删除刚上传的新 Worker；若补偿失败则如实标记部分变更。
        let (mock2, counts2) = start_deploy_mock(false, false).await;
        let dir2 = fresh_dir("obs-up-del");
        let deployer2 = RelayDeployer::new(dir2.join("relay-secrets"))
            .unwrap()
            .with_api_base(mock2.base());
        let obs2 = StageCancelObserver::new("worker_uploaded");
        let err2 = deployer2
            .deploy_cloudflare_observed(observed_deploy_req(), Some(&obs2))
            .await
            .expect_err("首次部署上传后取消应删除新 Worker");
        assert!(
            matches!(err2, RunFailure::Cancelled { ref partial_changes, .. } if partial_changes.is_empty())
        );
        assert_eq!(DeployMockCounts::n(&counts2.worker_delete), 1);
        assert_eq!(DeployMockCounts::n(&counts2.attach_domain), 0);

        // 回滚补偿失败：必须如实报告 partial_changes（不谎报完全恢复）。
        let (mock3, _c3) = start_deploy_mock(true, true).await;
        let dir3 = fresh_dir("obs-up-fail");
        let deployer3 = RelayDeployer::new(dir3.join("relay-secrets"))
            .unwrap()
            .with_api_base(mock3.base());
        let obs3 = StageCancelObserver::new("worker_uploaded");
        let err3 = deployer3
            .deploy_cloudflare_observed(observed_deploy_req(), Some(&obs3))
            .await
            .expect_err("回滚失败仍返回取消但含部分变更");
        assert!(
            matches!(err3, RunFailure::Cancelled { ref partial_changes, .. } if !partial_changes.is_empty()),
            "回滚失败必须如实进 partial_changes"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir3);
    }

    #[tokio::test]
    async fn observed_deploy_post_domain_cancel_marks_partial_and_keeps_secret_consistent() {
        let (mock, counts) = start_deploy_mock(false, false).await;
        let dir = fresh_dir("obs-dom");
        let secret_dir = dir.join("relay-secrets");
        let deployer = RelayDeployer::new(secret_dir.clone())
            .unwrap()
            .with_api_base(mock.base());
        let obs = StageCancelObserver::new("domain_attached");
        let err = deployer
            .deploy_cloudflare_observed(observed_deploy_req(), Some(&obs))
            .await
            .expect_err("域名绑定后取消应返回部分变更取消");
        match err {
            RunFailure::Cancelled {
                partial_changes, ..
            } => {
                assert!(
                    partial_changes.iter().any(|p| p.contains("绑定")),
                    "应如实说明域名仍绑定：{partial_changes:?}"
                );
            }
            other => panic!("期望 Cancelled，得到 {other:?}"),
        }
        assert_eq!(DeployMockCounts::n(&counts.attach_domain), 1);
        let found = store::find_monitor_secret_in_dir(&secret_dir, "relay.example.com", None);
        assert!(
            found.is_some(),
            "域名已绑定后取消也必须保存匹配的 MONITOR_TOKEN，避免线上 Worker 与本地凭据漂移"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn seed_trusted_worker(deployer: &RelayDeployer, account_id: &str, worker: &str, domain: &str) {
        deployer
            .upsert_registry_record(SavedRelayRecord {
                id: store::cf_registry_record_id(account_id, worker),
                kind: "cloudflareEdgeRoom".into(),
                name: worker.into(),
                addr: domain.into(),
                blind: true,
                node_id: None,
                account_ref: None,
                account_id: Some(account_id.into()),
                worker_name: Some(worker.into()),
                domains: vec![domain.into()],
                has_monitor_db: true,
                dashboard_url: Some(format!("https://{domain}")),
                monitor_secret_available: true,
                note: None,
                managed_by_plugin: true,
                verified_relay: true,
                orphaned: false,
                updated_at_ms: now_ms(),
            })
            .unwrap();
    }

    #[tokio::test]
    async fn d1_retry_classification_resumable_and_no_retry_on_syntax() {
        // 1) 第一次查询 503 临时失败 -> 按错误类型自动重试成功；第二次完整跑幂等跳过已应用版本。
        let versions = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let ddls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let failed_once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let query_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (v2, d2, f2, q2) = (
            versions.clone(),
            ddls.clone(),
            failed_once.clone(),
            query_calls.clone(),
        );
        let mock = start_mock_server(move |_m, path, body| {
            if path.contains("/query") {
                q2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if !f2.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return (503, cf_err("network connection lost temporarily"));
                }
                return mock_d1_emulate(&v2, &d2, body);
            }
            (200, cf_ok(serde_json::json!([])))
        })
        .await;
        let dir = fresh_dir("d1-retry");
        let deployer = RelayDeployer::new(dir.clone())
            .unwrap()
            .with_api_base(mock.base());
        let applied1 = deployer
            .migrate_d1(TOK_A, ACC_A, "d1-db", None)
            .await
            .unwrap();
        assert_eq!(
            applied1,
            assets::MIGRATIONS.len(),
            "首次断点重入后应补齐全部版本"
        );
        let ddls_after_first = ddls.lock().unwrap().len();
        assert!(ddls_after_first > 0);
        let applied2 = deployer
            .migrate_d1(TOK_A, ACC_A, "d1-db", None)
            .await
            .unwrap();
        assert_eq!(applied2, 0, "第二次重跑已应用版本必须全部跳过");
        assert_eq!(
            ddls.lock().unwrap().len(),
            ddls_after_first,
            "已应用 migration 的 DDL 绝不再执行"
        );
        assert!(
            query_calls.load(std::sync::atomic::Ordering::SeqCst) > 3,
            "确实发生了临时失败重试"
        );

        // 2) 预置版本 1 已应用（模拟上次中断断点）：只执行剩余版本，不重跑版本 1 DDL。
        let v2b = std::sync::Arc::new(std::sync::Mutex::new(
            [1i64]
                .into_iter()
                .collect::<std::collections::HashSet<i64>>(),
        ));
        let d2b = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (v2bc, d2bc) = (v2b.clone(), d2b.clone());
        let mock_partial = start_mock_server(move |_m, path, body| {
            if path.contains("/query") {
                return mock_d1_emulate(&v2bc, &d2bc, body);
            }
            (200, cf_ok(serde_json::json!([])))
        })
        .await;
        let dir2 = fresh_dir("d1-partial");
        let deployer2 = RelayDeployer::new(dir2.clone())
            .unwrap()
            .with_api_base(mock_partial.base());
        let applied_partial = deployer2
            .migrate_d1(TOK_A, ACC_A, "d1-db", None)
            .await
            .unwrap();
        assert_eq!(applied_partial, assets::MIGRATIONS.len() - 1);
        let logged = d2b.lock().unwrap().clone();
        for stmt in split_sql_statements(assets::MIGRATIONS[0]) {
            assert!(
                !logged.iter().any(|l| l == &stmt),
                "版本 1 已应用，其语句不应再执行：{stmt}"
            );
        }

        // 3) SQL 语法错误 400：不可重试错误必须 1 次请求立即失败。
        let syntax_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sh2 = syntax_hits.clone();
        let mock_syntax = start_mock_server(move |_m, _path, _body| {
            sh2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (400, cf_err("near \"BROKEN\": syntax error at offset 1"))
        })
        .await;
        let deployer3 = RelayDeployer::new(dir.join("sub3"))
            .unwrap()
            .with_api_base(mock_syntax.base());
        let err = deployer3
            .d1_query(TOK_A, ACC_A, "d1-db", "BROKEN SQL", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("不可重试"), "{err}");
        assert_eq!(
            syntax_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "语法错误绝不能重试"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    struct FullMockState {
        versions: std::sync::Mutex<std::collections::HashSet<i64>>,
        ddls: std::sync::Mutex<Vec<String>>,
        secrets: std::sync::Mutex<std::collections::HashMap<String, String>>,
        domain_service: std::sync::Mutex<String>,
        domain_bound: std::sync::atomic::AtomicBool,
        unbind_count: std::sync::atomic::AtomicUsize,
        setup_delete_count: std::sync::atomic::AtomicUsize,
        secret_delete_count: std::sync::atomic::AtomicUsize,
        reset_calls: std::sync::atomic::AtomicUsize,
        reset_password_seen: std::sync::Mutex<Option<String>>,
        fail_reset_401: std::sync::atomic::AtomicBool,
        health_signaling: std::sync::atomic::AtomicBool,
    }

    async fn start_full_mock(
        initial_domain_owner: &str,
    ) -> (MockServer, std::sync::Arc<FullMockState>) {
        let state = std::sync::Arc::new(FullMockState {
            versions: std::sync::Mutex::new(std::collections::HashSet::new()),
            ddls: std::sync::Mutex::new(Vec::new()),
            secrets: std::sync::Mutex::new(std::collections::HashMap::new()),
            domain_service: std::sync::Mutex::new(initial_domain_owner.to_string()),
            domain_bound: std::sync::atomic::AtomicBool::new(!initial_domain_owner.is_empty()),
            unbind_count: std::sync::atomic::AtomicUsize::new(0),
            setup_delete_count: std::sync::atomic::AtomicUsize::new(0),
            secret_delete_count: std::sync::atomic::AtomicUsize::new(0),
            reset_calls: std::sync::atomic::AtomicUsize::new(0),
            reset_password_seen: std::sync::Mutex::new(None),
            fail_reset_401: std::sync::atomic::AtomicBool::new(false),
            health_signaling: std::sync::atomic::AtomicBool::new(true),
        });
        let s2 = state.clone();
        let mock = start_mock_server(move |method, path, body| {
            let route = path.split('?').next().unwrap_or("");
            if route == "/health" {
                let sig = s2.health_signaling.load(std::sync::atomic::Ordering::SeqCst);
                return (200, serde_json::json!({
                    "ok": true,
                    "service": "mobihop-edge-relay",
                    "features": { "dashboard": true, "signalingOnly": sig }
                }));
            }
            if route.starts_with("/mesh/") {
                return (101, Value::Null);
            }
            if route == "/auth/setup" {
                return (200, serde_json::json!({ "ok": true }));
            }
            if route == "/auth/reset" {
                let n = s2.reset_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let _ = n;
                if s2.fail_reset_401.load(std::sync::atomic::Ordering::SeqCst) {
                    return (401, serde_json::json!({ "code": "unauthorized", "message": "invalid setup token" }));
                }
                let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                let pw = v.get("password").and_then(Value::as_str).unwrap_or("").to_string();
                *s2.reset_password_seen.lock().unwrap() = Some(pw);
                return (200, serde_json::json!({ "ok": true, "reset": true }));
            }
            if route.ends_with("/dns_records") {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route == "/zones" {
                return (200, cf_ok(serde_json::json!([
                    {"id": "zone-1", "name": "example.com", "status": "active", "account": {"id": ACC_A}}
                ])));
            }
            if route.ends_with("/workers/domains") && method == "GET" {
                if s2.domain_bound.load(std::sync::atomic::Ordering::SeqCst) {
                    let svc = s2.domain_service.lock().unwrap().clone();
                    return (200, cf_ok(serde_json::json!([
                        {"id": "bind-99", "hostname": "relay.example.com", "service": svc, "zone_id": "zone-1"}
                    ])));
                }
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.contains("/workers/domains/bind-") && method == "DELETE" {
                s2.domain_bound.store(false, std::sync::atomic::Ordering::SeqCst);
                s2.unbind_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (200, cf_ok(Value::Null));
            }
            if route.ends_with("/workers/domains") && method == "PUT" {
                let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                let svc = v.get("service").and_then(Value::as_str).unwrap_or("").to_string();
                if s2.domain_bound.load(std::sync::atomic::Ordering::SeqCst) {
                    let cur = s2.domain_service.lock().unwrap().clone();
                    if cur != svc {
                        // 模拟 CF 在已有其它 Worker 绑定时返回 409 拒绝直接覆盖。
                        return (409, cf_err("domain already bound to another worker"));
                    }
                }
                *s2.domain_service.lock().unwrap() = svc;
                s2.domain_bound.store(true, std::sync::atomic::Ordering::SeqCst);
                return (200, cf_ok(serde_json::json!({"hostname": "relay.example.com"})));
            }
            if route.ends_with("/secrets") && method == "PUT" {
                let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                let name = v.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                let text = v.get("text").and_then(Value::as_str).unwrap_or("").to_string();
                s2.secrets.lock().unwrap().insert(name.clone(), text);
                return (200, cf_ok(serde_json::json!({"name": name})));
            }
            if route.contains("/secrets/") && method == "DELETE" {
                s2.secret_delete_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if route.ends_with("/secrets/MONITOR_SETUP_TOKEN") {
                    s2.setup_delete_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    s2.secrets.lock().unwrap().remove("MONITOR_SETUP_TOKEN");
                }
                return (200, cf_ok(Value::Null));
            }
            if route.ends_with("/workers/scripts") && method == "GET" {
                return (200, cf_ok(serde_json::json!([{"id": "mobihop-edge-relay"}, {"id": "other-prod-worker"}])));
            }
            if route.ends_with("/storage/kv/namespaces") {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.ends_with("/d1/database") && method == "GET" {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.ends_with("/d1/database") && method == "POST" {
                return (200, cf_ok(serde_json::json!({"uuid": "d1-full-uuid", "name": "d1"})));
            }
            if route.contains("/d1/database/") && route.ends_with("/query") {

                return mock_d1_emulate(&s2.versions, &s2.ddls, body);
            }
            if route.ends_with("/deployments") && method == "GET" {
                return (200, cf_ok(serde_json::json!({"deployments": [{"versions": [{"version_id": "ver-old-2222", "percentage": 100}]}]})));
            }
            if route.ends_with("/deployments") && method == "POST" {
                return (200, cf_ok(serde_json::json!({})));
            }
            if route.ends_with("/schedules") && method == "PUT" {
                return (200, cf_ok(serde_json::json!([])));
            }
            if route.contains("/workers/scripts/") && method == "PUT" {
                return (200, cf_ok(serde_json::json!({})));
            }
            if method == "GET" {
                return (200, cf_ok(serde_json::json!([])));
            }
            (200, cf_ok(serde_json::json!({})))
        })
        .await;
        (mock, state)
    }

    #[tokio::test]
    async fn full_deploy_success_reuses_token_verifies_health_wss_and_cleans_setup() {
        let (mock, state) = start_full_mock("").await;
        let dir = fresh_dir("full-dep");
        let sec_dir = dir.join("relay-secrets");
        let deployer = RelayDeployer::new(sec_dir.clone())
            .unwrap()
            .with_api_base(mock.base())
            .with_worker_base_override(mock.base());

        // 预置同域名旧 MONITOR_TOKEN 与旧密码：重部署默认复用，不换 token，也不返回/误改密码。
        deployer
            .save_monitor_secret_local(
                "mobihop-edge-relay",
                "reuse.example.com",
                mock.base(),
                "reused-mon-token-777",
                "existing-pass-123",
                None,
            )
            .unwrap();
        state
            .health_signaling
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let mut req = observed_deploy_req();
        req.domain = "reuse.example.com".into();
        req.signaling_only = Some(true);
        let res = deployer
            .deploy_cloudflare_observed(req, None)
            .await
            .expect("重部署应成功");
        assert!(
            res.verification
                .as_ref()
                .map(|v| v.health_ok && v.mode_matched && v.wss101_ok)
                .unwrap_or(false),
            "核验结果必须三项全 true：{res:?}"
        );
        assert!(
            res.monitor_password.is_none(),
            "沿用原密码时不得伪造/回显一个未生效的新密码"
        );
        let stored = store::find_monitor_secret_record(
            &sec_dir,
            "reuse.example.com",
            Some("mobihop-edge-relay"),
        )
        .unwrap();
        assert_eq!(
            stored.monitor_token, "reused-mon-token-777",
            "必须复用原 MONITOR_TOKEN"
        );
        assert_eq!(stored.monitor_password, "existing-pass-123");
        assert!(res
            .warnings
            .iter()
            .any(|w| w.contains("复用本机保存的该域名原有 MONITOR_TOKEN")));
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("已从 Worker 中移除")),
            "一次性 setup secret 应从 Worker 清理"
        );
        assert_eq!(
            state
                .setup_delete_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(!state
            .secrets
            .lock()
            .unwrap()
            .contains_key("MONITOR_SETUP_TOKEN"));

        // 新域名首次显式设置密码：返回一次真实新密码并落盘。
        state
            .health_signaling
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut req2 = observed_deploy_req();
        req2.domain = "fresh.example.com".into();
        req2.signaling_only = Some(false);
        req2.monitor_password = Some("fresh-user-pass-456".into());
        let res2 = deployer
            .deploy_cloudflare_observed(req2, None)
            .await
            .expect("首次部署成功");
        assert_eq!(
            res2.monitor_password.as_deref(),
            Some("fresh-user-pass-456")
        );
        assert!(res2
            .verification
            .as_ref()
            .map(|v| v.mode_matched)
            .unwrap_or(false));
        let st2 = store::find_monitor_secret_record(&sec_dir, "fresh.example.com", None).unwrap();
        assert_eq!(st2.monitor_password, "fresh-user-pass-456");
        assert!(!st2.monitor_token.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn domain_override_requires_explicit_flag_and_restores_owner_on_cancel() {
        let (mock, state) = start_full_mock("other-prod-worker").await;
        let dir = fresh_dir("ovr");
        let deployer = RelayDeployer::new(dir.join("relay-secrets"))
            .unwrap()
            .with_api_base(mock.base())
            .with_worker_base_override(mock.base());

        // 未显式 override：拒绝抢占其它 Worker 的域名。
        let r1 = deployer
            .deploy_cloudflare_observed(observed_deploy_req(), None)
            .await;
        assert!(
            matches!(r1, Err(RunFailure::Engine(RelayDeployError::BadRequest(_)))),
            "未确认改绑应 BadRequest：{r1:?}"
        );
        assert!(
            mock.hits().iter().all(|(m, p)| !(m == "PUT"
                && p.contains("/workers/scripts/mobihop-edge-relay")
                && !p.contains("/secrets/"))),
            "拒绝改绑前不能上传 Worker"
        );

        // 显式 override=true：首次 PUT 409 -> DELETE 原绑定 -> 重试 PUT 成功 -> domain_attached 安全点取消 -> 补偿恢复原域名归属。
        let mut req = observed_deploy_req();
        req.override_existing_origin = Some(true);
        let obs = StageCancelObserver::new("domain_attached");
        let err = deployer
            .deploy_cloudflare_observed(req, Some(&obs))
            .await
            .expect_err("域名迁移后取消");
        match err {
            RunFailure::Cancelled {
                partial_changes,
                compensation,
            } => {
                assert!(
                    compensation
                        .iter()
                        .any(|c| c.contains("恢复绑定给原 Worker「other-prod-worker」")),
                    "应恢复原域名归属：{compensation:?} partial={partial_changes:?}"
                );
                assert!(
                    !partial_changes
                        .iter()
                        .any(|p| p.contains("域名恢复原归属失败")),
                    "域名已恢复，不应有恢复失败残留：{partial_changes:?}"
                );
            }
            other => panic!("期望 Cancelled，得到 {other:?}"),
        }
        assert_eq!(
            state.unbind_count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "改绑解绑一次+恢复补偿解绑一次，共 2 次 DELETE"
        );
        assert_eq!(
            *state.domain_service.lock().unwrap(),
            "other-prod-worker",
            "补偿后域名必须重新指回原 Worker"
        );
        assert!(state.domain_bound.load(std::sync::atomic::Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn password_reset_full_cycle_preserves_token_and_cleans_temp_secret() {
        let (mock, state) = start_full_mock("mobihop-edge-relay").await;
        let dir = fresh_dir("pw-reset");
        let sec_dir = dir.join("relay-secrets");
        let deployer = RelayDeployer::new(sec_dir.clone())
            .unwrap()
            .with_api_base(mock.base())
            .with_worker_base_override(mock.base());
        seed_trusted_worker(&deployer, ACC_A, "mobihop-edge-relay", "relay.example.com");
        deployer
            .save_monitor_secret_local(
                "mobihop-edge-relay",
                "relay.example.com",
                "https://relay.example.com",
                "keep-mon-token-xyz",
                "old-pw-abcdef",
                None,
            )
            .unwrap();

        let req = PasswordResetRequest {
            confirm: true,
            account_ref: None,
            api_token: Some(TOK_A.into()),
            account_id: Some(ACC_A.into()),
            worker_name: "mobihop-edge-relay".into(),
            domain: Some("relay.example.com".into()),
            new_password: Some("new-reset-pw-2026".into()),
        };
        let res = deployer
            .reset_monitor_password(&req, None)
            .await
            .expect("密码重置应成功");
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["tempSecretCleaned"], json!(true));
        assert!(
            !state
                .secrets
                .lock()
                .unwrap()
                .contains_key("MONITOR_SETUP_TOKEN"),
            "重置后临时 secret 必须清除"
        );
        assert_eq!(
            state.reset_password_seen.lock().unwrap().as_deref(),
            Some("new-reset-pw-2026")
        );
        let rec = store::find_monitor_secret_record(
            &sec_dir,
            "relay.example.com",
            Some("mobihop-edge-relay"),
        )
        .unwrap();
        assert_eq!(rec.monitor_password, "new-reset-pw-2026");
        assert_eq!(
            rec.monitor_token, "keep-mon-token-xyz",
            "密码重置绝不能覆盖 MONITOR_TOKEN"
        );
        assert!(
            !std::fs::read_to_string(sec_dir.join("monitor-secrets.json"))
                .unwrap()
                .contains("temp")
        );

        // 401 路径：绝不重试（限流保护），临时 secret 依然清理，本地密码保持有效旧值不被污染。
        state
            .fail_reset_401
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let before_calls = state.reset_calls.load(std::sync::atomic::Ordering::SeqCst);
        let mut req2 = req.clone();
        req2.new_password = Some("should-not-be-stored-999".into());
        let err = deployer.reset_monitor_password(&req2, None).await;
        assert!(
            matches!(err, Err(RunFailure::Engine(_))),
            "401 应返回失败：{err:?}"
        );
        let after_calls = state.reset_calls.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            after_calls - before_calls,
            1,
            "401 绝不能重试（保护 10 次/分钟限流预算）"
        );
        assert!(
            !state
                .secrets
                .lock()
                .unwrap()
                .contains_key("MONITOR_SETUP_TOKEN"),
            "失败路径也必须清理临时 secret"
        );
        let rec_after = store::find_monitor_secret_record(
            &sec_dir,
            "relay.example.com",
            Some("mobihop-edge-relay"),
        )
        .unwrap();
        assert_eq!(
            rec_after.monitor_password, "new-reset-pw-2026",
            "失败候选密码绝不写入本地秘密库"
        );

        // 未验证 Worker 护栏同样拦截密码重置。
        let mut bad_worker = req.clone();
        bad_worker.worker_name = "unrelated-other-worker".into();
        let e_bad = deployer.reset_monitor_password(&bad_worker, None).await;
        assert!(e_bad.is_err(), "非中继 Worker 不得被重置密码");
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// 真实 Cloudflare API 端到端冒烟验证（默认忽略；设置 `MH_TEST_CF_TOKEN` 或 `CLOUDFLARE_API_TOKEN` 运行）。
    #[tokio::test]
    #[ignore = "calls real Cloudflare API using MH_TEST_CF_TOKEN or CLOUDFLARE_API_TOKEN"]
    async fn live_cloudflare_account_deploy_monitor_and_cleanup() {
        let token = std::env::var("MH_TEST_CF_TOKEN")
            .or_else(|_| std::env::var("CLOUDFLARE_API_TOKEN"))
            .expect("设置环境变量 MH_TEST_CF_TOKEN 或 CLOUDFLARE_API_TOKEN 后再运行本测试");
        let dir = std::env::temp_dir().join(format!("mhop-cf-live-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        let deployer = RelayDeployer::new(dir.clone()).unwrap();

        // 1) 仅凭 Token 自动识别账号 ID、托管域名与既有中继实例，并 0600 落盘。
        let saved = deployer
            .save_cloudflare_account(SaveCloudflareAccountRequest {
                confirm: true,
                api_token: token.clone(),
                account_id: None,
                label: Some("live-verify".into()),
            })
            .await
            .expect("save_cloudflare_account 应成功");
        println!(
            "ACCOUNT={} zones={} existing_instances={}",
            saved.account.account_masked,
            saved.account.zones.len(),
            saved.instances.len()
        );
        for z in &saved.account.zones {
            println!("  ZONE: {}", z.name);
        }
        for inst in &saved.instances {
            println!(
                "  EXISTING WORKER: {} domains={:?} has_d1={}",
                inst.worker_name, inst.domains, inst.has_monitor_db
            );
        }
        assert!(
            !saved.account.zones.is_empty(),
            "账号下至少需要一个 active 托管域名"
        );

        // 可选：清理账户上旧的测试盲中继实例（仅当显式设 MH_TEST_CF_CLEAN_OLD=1，且不删权威生产实例 mobihop-edge-relay）。
        if std::env::var("MH_TEST_CF_CLEAN_OLD").as_deref() == Ok("1") {
            for inst in &saved.instances {
                if inst.worker_name != "mobihop-edge-relay"
                    && (inst.worker_name.contains("mobihop") || inst.worker_name.contains("relay"))
                {
                    let del = deployer
                        .delete_cloudflare_worker(CloudflareDeleteWorkerRequest {
                            confirm: true,
                            account_ref: Some(saved.account.id.clone()),
                            api_token: String::new(),
                            account_id: String::new(),
                            worker_name: inst.worker_name.clone(),
                        })
                        .await;
                    println!("  CLEAN OLD {}: {:?}", inst.worker_name, del.is_ok());
                }
            }
        }

        // 2) 使用 account_ref（不再传明文 Token/Account ID）一键部署测试盲中继 + D1 云监测台。
        let zone = &saved.account.zones[0].name;
        let worker_name = "mobihop-phase1-verify".to_string();
        let domain = format!("mhop-p1-verify.{zone}");
        let deployed = deployer
            .deploy_cloudflare(CloudflareDeployRequest {
                confirm: true,
                account_ref: Some(saved.account.id.clone()),
                save_account: None,
                account_label: None,
                api_token: String::new(),
                account_id: String::new(),
                domain: domain.clone(),
                worker_name: worker_name.clone(),
                d1_name: String::new(),
                monitor_password: None,
                monitor_token: None,
                signaling_only: None,
                override_existing_origin: None,
            })
            .await
            .expect("deploy_cloudflare 应成功");
        println!(
            "DEPLOYED worker={} domain={} d1_reused={} has_once_pwd={}",
            deployed.worker_name,
            deployed.domain,
            deployed.d1_reused,
            deployed.monitor_password.is_some()
        );

        // 3) 读取本机 0600 秘密文件中的 MONITOR_TOKEN 并发送一次真实云监测心跳。
        let (worker_url, monitor_token) = deployer
            .lookup_local_monitor_secret(&domain, Some(&worker_name))
            .expect("本机 0600 秘密文件应包含 MONITOR_TOKEN");
        let hb_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();
        let mut hb_ok = false;
        for _ in 0..8 {
            let resp = hb_client
                .post(format!("{}/heartbeat", worker_url.trim_end_matches('/')))
                .header("X-Monitor-Token", &monitor_token)
                .json(&serde_json::json!({
                    "node_id": "1122334455667788",
                    "alias": "phase1-smoke",
                    "version": env!("CARGO_PKG_VERSION"),
                    "online": true,
                    "path_tier": "direct",
                    "relay_connected": false,
                    "direct_peers": 1,
                    "relay_peers": 0,
                    "total_peers": 1,
                    "tx_bytes": 1024,
                    "rx_bytes": 2048,
                    "uptime_s": 10
                }))
                .send()
                .await;
            if let Ok(r) = resp {
                println!("HEARTBEAT status={}", r.status());
                if r.status().is_success() {
                    hb_ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }

        // 4) 验证通过 account_ref 列出实例能看见新部署的 Worker。
        let listed = deployer
            .list_cloudflare_instances(RelayInstancesRequest {
                account_ref: Some(saved.account.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
            })
            .await
            .expect("list_cloudflare_instances 应成功");
        let found_in_list = listed
            .instances
            .iter()
            .any(|i| i.worker_name == worker_name);

        // 5) 无论心跳是否超时，先清理临时 Worker 与临时 D1，避免留下垃圾资源。
        let deleted = deployer
            .delete_cloudflare_worker(CloudflareDeleteWorkerRequest {
                confirm: true,
                account_ref: Some(saved.account.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
                worker_name: worker_name.clone(),
            })
            .await
            .expect("delete_cloudflare_worker 应成功");
        println!("CLEANUP WORKER: {}", deleted.message);

        if let Ok((_t, account_id, _)) = deployer
            .resolve_cf_credentials(Some(&saved.account.id), "", "")
            .await
        {
            let d1_name = format!("{worker_name}-monitor");
            if let Ok(Some((db_id, _))) = deployer.find_d1(&token, &account_id, &d1_name).await {
                let d1_del = deployer
                    .client
                    .delete(format!(
                        "{CF_API_BASE}/accounts/{account_id}/d1/database/{db_id}"
                    ))
                    .header("Authorization", format!("Bearer {token}"))
                    .send()
                    .await;
                println!("CLEANUP D1 {d1_name}: {:?}", d1_del.map(|r| r.status()));
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
        assert!(found_in_list, "实例列表应包含刚部署的 Worker");
        assert!(hb_ok, "云监测台 /heartbeat 应返回 2xx");
    }
}
