//! R8：中继部署执行器。
//!
//! 两条到达点路径：
//! - **Cloudflare 盲中继**：直接调 Cloudflare API 部署 Worker + Durable Object +
//!   D1 + 自定义域 + Cron 触发器；部署完产出可回填的 `域名:端口`。
//! - **云服务器自建中继**：生成可复制的安装命令（不代跑，避免要用户交出服务器凭据）。
//!
//! 设计约束（与 N0–N6 一致）：
//! - **Worker 产物是上游权威**（`edge/cf-worker-relay/`），本模块只负责**搬运**，
//!   不重新实现协议；产物由构建期内嵌（见 `build.rs`）。
//! - Cloudflare 令牌**只进不回**；响应里只出现掩码。
//! - 写操作要 `confirm: true`。
//! - 部署完必须产出「只填地址就能组网」的到达点。

// 本文件与 Core 共享同一套引擎逻辑；插件进程只用到其中一部分导出函数（例如
// `migration_count` / `assets_summary` 供 Core 自检用）。这里允许未使用的导出，
// 保持与 Core 实现逐字对齐，降低两边漂移风险。
#![allow(dead_code)]
// rustls 0.23 的 ring provider 在当前版本被标记 deprecated（建议改用带 PQ 的
// provider），但官方中继既有实现统一使用 ring；与 Core 保持一致并显式放行。
#![allow(deprecated)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use mhop_relay_contract::{
    CloudflareAccountSummary, CloudflareDeleteWorkerRequest, CloudflareDeleteWorkerResult,
    CloudflareDeployRequest, CloudflareDeployResult, CloudflareRollbackRequest,
    CloudflareRollbackResult, CloudflareZoneSummary, RelayDeployControl, RelayDeployError,
    RelayDeployParseResult, RelayEndpoint, RelayInstance, RelayInstancesRequest,
    RelayInstancesResult, RelayWorkerVersion, SaveCloudflareAccountRequest,
    SaveCloudflareAccountResult, SaveSelfHostedRelayRequest, SavedRelayRecord,
    SelfHostedDeployRequest, SelfHostedDeployResult,
};
use serde::{Deserialize, Serialize};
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
pub struct WorkerVersion {
    /// 版本 UUID（`POST /deployments` 用它做 `version_id`）。
    pub id: String,
    /// 版本号（越大越新）。
    pub number: u64,
}

/// 本机 0600 落盘的 Cloudflare 账号记录（含 API Token，**绝不直接返回给 HTTP**）。
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredCfAccount {
    id: String,
    label: String,
    account_id: String,
    api_token: String,
    #[serde(default)]
    zones: Vec<CloudflareZoneSummary>,
    #[serde(default)]
    last_synced_at_ms: u64,
}

impl StoredCfAccount {
    fn to_summary(&self) -> CloudflareAccountSummary {
        CloudflareAccountSummary {
            id: self.id.clone(),
            label: self.label.clone(),
            account_id: self.account_id.clone(),
            account_masked: mask_secret(&self.account_id),
            token_masked: mask_secret(&self.api_token),
            zones: self.zones.clone(),
            last_synced_at_ms: self.last_synced_at_ms,
        }
    }
}

/// 部署器的可写目录（放秘密文件、本地账号库、中继注册表与边缘优选 IP 清单）。
#[derive(Clone, Debug)]
pub struct RelayDeployer {
    client: reqwest::Client,
    /// 秘密文件目录（监测台密码 / 上报令牌 / 账号库 / 中继注册表的落盘位置）。
    secret_dir: std::path::PathBuf,
    store_lock: Arc<Mutex<()>>,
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
            store_lock: Arc::new(Mutex::new(())),
            edge_ips,
        })
    }

    fn accounts_path(&self) -> std::path::PathBuf {
        self.secret_dir.join("relay-accounts.json")
    }

    fn registry_path(&self) -> std::path::PathBuf {
        self.secret_dir.join("relay-registry.json")
    }

    fn load_accounts_unlocked(&self) -> Vec<StoredCfAccount> {
        let path = self.accounts_path();
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save_accounts_unlocked(&self, accounts: &[StoredCfAccount]) -> Result<(), RelayDeployError> {
        std::fs::create_dir_all(&self.secret_dir)
            .map_err(|e| RelayDeployError::Internal(format!("创建账号目录失败: {e}")))?;
        let path = self.accounts_path();
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(accounts)
            .map_err(|e| RelayDeployError::Internal(format!("序列化账号库失败: {e}")))?;
        std::fs::write(&tmp, data)
            .map_err(|e| RelayDeployError::Internal(format!("写入账号库失败: {e}")))?;
        restrict_permissions(&tmp);
        std::fs::rename(&tmp, &path)
            .map_err(|e| RelayDeployError::Internal(format!("替换账号库失败: {e}")))?;
        restrict_permissions(&path);
        Ok(())
    }

    fn load_registry_unlocked(&self) -> Vec<SavedRelayRecord> {
        let path = self.registry_path();
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Vec::new();
        };
        let mut records: Vec<SavedRelayRecord> = serde_json::from_str(&raw).unwrap_or_default();
        for rec in &mut records {
            if rec.kind == "cloudflareEdgeRoom" {
                rec.monitor_secret_available = self
                    .find_monitor_secret_unlocked(&rec.addr, rec.worker_name.as_deref())
                    .is_some();
            }
        }
        records
    }

    fn save_registry_unlocked(&self, records: &[SavedRelayRecord]) -> Result<(), RelayDeployError> {
        std::fs::create_dir_all(&self.secret_dir)
            .map_err(|e| RelayDeployError::Internal(format!("创建注册表目录失败: {e}")))?;
        let path = self.registry_path();
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(records)
            .map_err(|e| RelayDeployError::Internal(format!("序列化中继注册表失败: {e}")))?;
        std::fs::write(&tmp, data)
            .map_err(|e| RelayDeployError::Internal(format!("写入中继注册表失败: {e}")))?;
        restrict_permissions(&tmp);
        std::fs::rename(&tmp, &path)
            .map_err(|e| RelayDeployError::Internal(format!("替换中继注册表失败: {e}")))?;
        restrict_permissions(&path);
        Ok(())
    }

    /// 供节点侧（如描述符宣告）读取本机已登记的中继记录。
    pub fn snapshot_saved_relays(&self) -> Vec<SavedRelayRecord> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_registry_unlocked()
    }

    fn upsert_registry_record(&self, record: SavedRelayRecord) -> Result<(), RelayDeployError> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut records = self.load_registry_unlocked();
        if let Some(existing) = records.iter_mut().find(|r| r.id == record.id) {
            *existing = record;
        } else {
            records.push(record);
        }
        records.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms).then(a.id.cmp(&b.id)));
        self.save_registry_unlocked(&records)
    }

    fn sync_cf_instances_into_registry(
        &self,
        account_ref: Option<&str>,
        instances: &[RelayInstance],
    ) {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut records = self.load_registry_unlocked();
        let now = now_ms();
        for inst in instances {
            let primary_domain = inst.domains.first().cloned().unwrap_or_default();
            let id = format!("cf-{}", safe_file_name(&inst.worker_name));
            let secret_ok = if !primary_domain.is_empty() {
                self.find_monitor_secret_unlocked(&primary_domain, Some(&inst.worker_name))
                    .is_some()
            } else {
                false
            };
            let dashboard_url = if !primary_domain.is_empty() {
                Some(format!("https://{primary_domain}"))
            } else {
                None
            };
            let record = SavedRelayRecord {
                id: id.clone(),
                kind: "cloudflareEdgeRoom".to_string(),
                name: inst.worker_name.clone(),
                addr: primary_domain,
                blind: true,
                node_id: None,
                account_ref: account_ref.map(str::to_string),
                worker_name: Some(inst.worker_name.clone()),
                domains: inst.domains.clone(),
                has_monitor_db: inst.has_monitor_db,
                dashboard_url,
                monitor_secret_available: secret_ok,
                note: None,
                updated_at_ms: now,
            };
            if let Some(existing) = records.iter_mut().find(|r| r.id == id) {
                existing.domains = record.domains;
                if !record.addr.is_empty() {
                    existing.addr = record.addr;
                    existing.dashboard_url = record.dashboard_url;
                }
                existing.has_monitor_db = record.has_monitor_db;
                existing.monitor_secret_available = record.monitor_secret_available;
                if record.account_ref.is_some() {
                    existing.account_ref = record.account_ref;
                }
                existing.updated_at_ms = now;
            } else {
                records.push(record);
            }
        }
        records.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms).then(a.id.cmp(&b.id)));
        let _ = self.save_registry_unlocked(&records);
    }

    async fn api_delete<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
    ) -> Result<T, RelayDeployError> {
        let url = format!("{CF_API_BASE}{path}");
        let resp = self
            .client
            .delete(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("请求 Cloudflare 失败: {e}")))?;
        read_cf_response(resp).await
    }

    /// 用 API Token 列出可访问的 Cloudflare 账号。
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
        let list: Vec<Account> = self.api_get(token, "/accounts?per_page=20").await?;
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
            .api_get(
                token,
                &format!("/accounts/{account_id}/storage/kv/namespaces?per_page=100"),
            )
            .await
            .ok()?;
        list.into_iter()
            .find(|kv| kv.title == title)
            .map(|kv| kv.id)
    }

    /// 列出账号下全部 active 托管根域名。
    async fn list_active_zones(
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
            .api_get(token, "/zones?per_page=50&status=active")
            .await?;
        let target_acc = account_id.trim().to_ascii_lowercase();
        let mut out: Vec<CloudflareZoneSummary> = zones
            .into_iter()
            .filter(|z| z.status == "active" || z.status.is_empty())
            .filter(|z| {
                target_acc.is_empty()
                    || z.account
                        .as_ref()
                        .map(|a| a.id.is_empty() || a.id.eq_ignore_ascii_case(&target_acc))
                        .unwrap_or(true)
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
    async fn resolve_cf_credentials(
        &self,
        account_ref: Option<&str>,
        raw_token: &str,
        raw_account_id: &str,
    ) -> Result<(String, String, Option<String>), RelayDeployError> {
        if let Some(ref_id) = account_ref.map(str::trim).filter(|s| !s.is_empty()) {
            let found = {
                let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.load_accounts_unlocked()
                    .into_iter()
                    .find(|a| a.id == ref_id)
            };
            let acc = found.ok_or_else(|| {
                RelayDeployError::BadRequest(format!("未找到已保存的 Cloudflare 账号：{ref_id}"))
            })?;
            return Ok((acc.api_token, acc.account_id, Some(acc.id)));
        }
        let token = validate_cf_token(raw_token)?;
        let account_id = raw_account_id.trim().to_ascii_lowercase();
        if !account_id.is_empty() {
            if account_id.len() != 32 || !account_id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(RelayDeployError::BadRequest(
                    "Cloudflare 账号 ID 必须是 32 位十六进制".into(),
                ));
            }
            return Ok((token, account_id, None));
        }
        let accounts = self.list_cf_accounts(&token).await?;
        let (acc_id, _) = accounts.into_iter().next().ok_or_else(|| {
            RelayDeployError::BadRequest(
                "未能通过该令牌自动读取 Cloudflare 账号列表（请确认令牌含 Account:Read 权限或手动填写账号 ID）".into(),
            )
        })?;
        Ok((token, acc_id.to_ascii_lowercase(), None))
    }

    /// 从本机 `secret_dir/*.env` 中查找匹配域名或 Worker 的 `(WORKER_URL, MONITOR_TOKEN)`。
    fn find_monitor_secret_unlocked(
        &self,
        domain: &str,
        worker_name: Option<&str>,
    ) -> Option<(String, String)> {
        let host = domain
            .trim()
            .trim_start_matches("wss://")
            .trim_start_matches("https://")
            .trim_start_matches("ws://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .strip_suffix(":443")
            .unwrap_or_else(|| {
                domain
                    .trim()
                    .trim_start_matches("wss://")
                    .trim_start_matches("https://")
                    .split('/')
                    .next()
                    .unwrap_or("")
            })
            .to_ascii_lowercase();
        let entries = std::fs::read_dir(&self.secret_dir).ok()?;
        let mut fallback: Option<(String, String)> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("env") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let mut w_name = None;
            let mut w_url = None;
            let mut m_token = None;
            for line in content.lines() {
                if let Some(v) = line.strip_prefix("WORKER_NAME=") {
                    w_name = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("WORKER_URL=") {
                    w_url = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("MONITOR_TOKEN=") {
                    m_token = Some(v.trim().to_string());
                }
            }
            let (Some(url), Some(tok)) = (w_url, m_token) else {
                continue;
            };
            if tok.is_empty() || url.is_empty() {
                continue;
            }
            let url_host = url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let domain_match = !host.is_empty() && url_host == host;
            let worker_match = worker_name
                .map(|wn| w_name.as_deref() == Some(wn))
                .unwrap_or(false);
            if domain_match && (worker_name.is_none() || worker_match) {
                return Some((url, tok));
            }
            if domain_match || worker_match {
                fallback = Some((url, tok));
            }
        }
        fallback
    }

    /// 上游产物是否可用（编译期内嵌成功）。
    pub fn assets_available() -> bool {
        assets::WORKER_JS.len() > 2000 && !assets::SCHEMA_SQL.is_empty()
    }

    async fn api_get<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
    ) -> Result<T, RelayDeployError> {
        let url = format!("{CF_API_BASE}{path}");
        let resp = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("请求 Cloudflare 失败: {e}")))?;
        read_cf_response(resp).await
    }

    async fn api_post<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T, RelayDeployError> {
        let url = format!("{CF_API_BASE}{path}");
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

    /// 列出账号下的 zone，找 `domain` 所属的 zone id。
    async fn find_zone(&self, token: &str, domain: &str) -> Result<String, RelayDeployError> {
        #[derive(Deserialize)]
        struct Zone {
            id: String,
            name: String,
            status: String,
        }
        let zones: Vec<Zone> = self.api_get(token, "/zones?per_page=50").await?;
        let target = domain.trim().to_ascii_lowercase();
        // 取最长匹配：relay.a.example.com 优先匹配 a.example.com 而不是 example.com。
        let mut best: Option<&Zone> = None;
        for zone in &zones {
            if zone.status != "active" {
                continue;
            }
            let zn = zone.name.to_ascii_lowercase();
            if (target == zn || target.ends_with(&format!(".{zn}")))
                && best.map(|b| b.name.len() < zone.name.len()).unwrap_or(true)
            {
                best = Some(zone);
            }
        }
        best.map(|z| z.id.clone()).ok_or_else(|| {
            RelayDeployError::BadRequest(format!(
                "账号下没有可用于 {domain} 的 active zone（需要 Zone:Read 权限）"
            ))
        })
    }

    /// 列出账号下的 D1，找同名库。
    async fn find_d1(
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
            .api_get(token, &format!("/accounts/{account_id}/d1/database"))
            .await?;
        Ok(list
            .into_iter()
            .find(|d| d.name == name)
            .map(|d| (d.uuid, d.name)))
    }

    /// 列出账号下所有 D1 库名。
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
            .api_get(token, &format!("/accounts/{account_id}/d1/database"))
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
    async fn d1_query(
        &self,
        token: &str,
        account_id: &str,
        db_id: &str,
        sql: &str,
    ) -> Result<serde_json::Value, RelayDeployError> {
        let url = format!("{CF_API_BASE}/accounts/{account_id}/d1/database/{db_id}/query");
        let mut delay = Duration::from_millis(500);
        let mut last = String::new();
        for attempt in 1..=D1_QUERY_ATTEMPTS {
            let resp = self
                .client
                .post(&url)
                .header("Authorization", format!("Bearer {token}"))
                .json(&serde_json::json!({ "sql": sql }))
                .send()
                .await
                .map_err(|e| {
                    last = format!("请求 D1 失败: {e}");
                    RelayDeployError::Upstream(last.clone())
                })?;
            match read_cf_response::<serde_json::Value>(resp).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last = e.to_string();
                    if attempt < D1_QUERY_ATTEMPTS {
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(5));
                    }
                }
            }
        }
        Err(RelayDeployError::Upstream(format!(
            "D1 查询重试 {D1_QUERY_ATTEMPTS} 次仍失败：{last}"
        )))
    }

    /// 按上游 migration 顺序升级 D1（幂等：`schema_migrations` 记录已应用版本）。
    async fn migrate_d1(
        &self,
        token: &str,
        account_id: &str,
        db_id: &str,
    ) -> Result<usize, RelayDeployError> {
        self.d1_query(
            token,
            account_id,
            db_id,
            &format!(
                "CREATE TABLE IF NOT EXISTS {MIGRATIONS_TABLE} (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL)"
            ),
        )
        .await?;
        let mut applied = 0usize;
        for (idx, sql) in assets::MIGRATIONS.iter().enumerate() {
            let version = idx + 1;
            let check = self
                .d1_query(
                    token,
                    account_id,
                    db_id,
                    &format!("SELECT version FROM {MIGRATIONS_TABLE} WHERE version={version}"),
                )
                .await?;
            let already = d1_rows(&check) > 0;
            if already {
                continue;
            }
            // D1 的 /query 一次只执行一条语句，所以逐条切分执行。
            for stmt in split_sql_statements(sql) {
                self.d1_query(token, account_id, db_id, &stmt).await?;
            }
            self.d1_query(
                token,
                account_id,
                db_id,
                &format!(
                    "INSERT INTO {MIGRATIONS_TABLE} (version, applied_at_ms) VALUES ({version}, {})",
                    now_ms()
                ),
            )
            .await?;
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
        let url = format!("{CF_API_BASE}/accounts/{account_id}/workers/scripts/{worker_name}");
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
        #[derive(Deserialize)]
        struct Domain {
            /// 只用于确认绑定成功；Cloudflare 会在 result 里回显 hostname。
            #[serde(default)]
            #[allow(dead_code)]
            hostname: String,
        }
        let resp = self
            .client
            .put(format!(
                "{CF_API_BASE}/accounts/{account_id}/workers/domains"
            ))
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
        let body = serde_json::Value::Array(
            EDGE_CRONS
                .iter()
                .map(|cron| serde_json::json!({ "cron": cron }))
                .collect(),
        );
        let resp = self
            .client
            .put(format!(
                "{CF_API_BASE}/accounts/{account_id}/workers/scripts/{worker_name}/schedules"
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
    async fn list_scripts(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<Vec<String>, RelayDeployError> {
        #[derive(Deserialize)]
        struct Script {
            id: String,
        }
        let list: Vec<Script> = self
            .api_get(token, &format!("/accounts/{account_id}/workers/scripts"))
            .await?;
        Ok(list.into_iter().map(|s| s.id).collect())
    }

    /// 列出账号下 Worker 已绑定的自定义域（hostname → service）。
    async fn list_worker_domains(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<Vec<(String, String)>, RelayDeployError> {
        #[derive(Deserialize)]
        struct Domain {
            hostname: String,
            service: String,
        }
        let list: Vec<Domain> = self
            .api_get(token, &format!("/accounts/{account_id}/workers/domains"))
            .await?;
        Ok(list.into_iter().map(|d| (d.hostname, d.service)).collect())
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
    async fn current_version_id(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
    ) -> Result<Option<String>, RelayDeployError> {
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
        let url = format!(
            "{CF_API_BASE}/accounts/{account_id}/workers/scripts/{worker_name}/deployments"
        );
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
        let url = format!(
            "{CF_API_BASE}/accounts/{account_id}/workers/scripts/{worker_name}/deployments"
        );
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

    /// 列出 Worker 的历史版本（按版本号倒序）。
    async fn list_versions(
        &self,
        token: &str,
        account_id: &str,
        worker_name: &str,
    ) -> Result<Vec<WorkerVersion>, RelayDeployError> {
        #[derive(Deserialize)]
        struct VersionList {
            items: Vec<VersionItem>,
        }
        #[derive(Deserialize)]
        struct VersionItem {
            id: String,
            number: u64,
        }
        let url =
            format!("{CF_API_BASE}/accounts/{account_id}/workers/scripts/{worker_name}/versions");
        let resp = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| RelayDeployError::Upstream(format!("读取版本历史失败: {e}")))?;
        let list: VersionList = read_cf_response(resp).await?;
        Ok(list
            .items
            .into_iter()
            .map(|item| WorkerVersion {
                id: item.id,
                number: item.number,
            })
            .collect())
    }

    /// 等待自定义域可达（DNS 传播）。
    ///
    /// 绑定自定义域后，Cloudflare 会新建 DNS 记录并开始传播。传播完成前
    /// 请求 `https://<domain>/...` 会失败（DNS 未解析 / 连接被拒），
    /// 实测表现为 `/auth/setup` 返回 5xx 或连接错误。
    ///
    /// 这里用「探测 Worker 的 `/health`（免鉴权、必定存在）」来判断可达，
    /// 比等固定秒数更准：DNS 一生效就立刻返回。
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

    /// 设置监测台密码（`/auth/setup` 一次性）。
    ///
    /// 自定义域刚绑定时 DNS 还没传播完，所以这里**先等域名可达再重试**：
    /// 第一次失败若像是「域名不可达」，会等 DNS 生效后重试若干次；
    /// 已经是「已有密码」（409）则立刻返回，不做无谓等待。
    async fn setup_monitor_password(
        &self,
        worker_url: &str,
        password: &str,
        setup_token: &str,
    ) -> Result<(), RelayDeployError> {
        let mut last_error = String::new();
        let mut delay = DNS_PROPAGATION_INITIAL_DELAY;
        for attempt in 1..=DNS_PROPAGATION_ATTEMPTS {
            match self
                .setup_monitor_password_once(worker_url, password, setup_token)
                .await
            {
                Ok(()) => return Ok(()),
                Err(SetupOutcome::Conflict(message)) => {
                    // 已有密码：不是 DNS 问题，立即返回，不浪费重试预算。
                    return Err(RelayDeployError::Upstream(message));
                }
                Err(SetupOutcome::Retryable(message)) => {
                    last_error = message;
                    if attempt < DNS_PROPAGATION_ATTEMPTS {
                        // 先等域名可达，再重试。
                        if let Err(e) = self.wait_for_domain(worker_url).await {
                            last_error = e.to_string();
                        }
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(15));
                    }
                }
            }
        }
        Err(RelayDeployError::Upstream(format!(
            "设置监测台密码重试 {DNS_PROPAGATION_ATTEMPTS} 次仍失败：{last_error}"
        )))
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
        if !request.confirm {
            return Err(RelayDeployError::BadRequest(
                "会创建 Cloudflare 资源，请显式传 confirm=true".into(),
            ));
        }
        let (token_owned, account_id, mut resolved_account_ref) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;
        let token = token_owned.as_str();
        let domain = request.domain.trim().to_ascii_lowercase();
        if domain.is_empty() || domain.contains('/') || domain.contains(' ') {
            return Err(RelayDeployError::BadRequest(
                "请填写自定义域名（例如 relay.example.com），不要带协议或路径".into(),
            ));
        }
        let worker_name = if request.worker_name.trim().is_empty() {
            "mobihop-edge-relay".to_string()
        } else {
            request.worker_name.trim().to_string()
        };
        let d1_name = if request.d1_name.trim().is_empty() {
            format!("{worker_name}-monitor")
        } else {
            request.d1_name.trim().to_string()
        };

        // 若用户在部署时勾选顺手保存账号，校验成功后持久化到 0600 账号库。
        if request.save_account == Some(true) && resolved_account_ref.is_none() {
            if let Ok(zones) = self.list_active_zones(token, &account_id).await {
                let acc_id_key = format!("cf-{}", &account_id[..account_id.len().min(12)]);
                let label = request
                    .account_label
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("Cloudflare ({})", &account_id[..8]));
                let stored = StoredCfAccount {
                    id: acc_id_key.clone(),
                    label,
                    account_id: account_id.clone(),
                    api_token: token_owned.clone(),
                    zones,
                    last_synced_at_ms: now_ms(),
                };
                let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut accounts = self.load_accounts_unlocked();
                if let Some(existing) = accounts.iter_mut().find(|a| a.id == stored.id) {
                    *existing = stored;
                } else {
                    accounts.push(stored);
                }
                if self.save_accounts_unlocked(&accounts).is_ok() {
                    resolved_account_ref = Some(acc_id_key);
                }
            }
        }

        // 产物可用性检查放在**参数校验之后**：参数错要说「参数错」，
        // 而不是先说「本机没带产物」——后者会让用户以为自己参数没问题。
        if !Self::assets_available() {
            return Err(RelayDeployError::Unavailable(
                "本节点构建时未内嵌边缘 Worker 产物，无法一键部署（请改用「云服务器自建中继」）"
                    .into(),
            ));
        }

        let mut warnings: Vec<String> = Vec::new();

        // 0) 重复实例检查：如实告诉用户「账号里已有什么」。
        warnings.extend(
            self.check_duplicates(token, &account_id, &worker_name, &domain)
                .await,
        );

        // 1) 找 zone（自定义域必须）。
        let zone_id = self.find_zone(token, &domain).await?;

        // 1.5) 官方优选清单 KV（可选）：账号内有 `mobihop-official-manifest` 时
        // 自动绑定到 Worker 的 `OFFICIAL_MANIFEST`，使 `/official-edge-ips.json` 可用。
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
        let applied = self.migrate_d1(token, &account_id, &d1_uuid).await?;

        // 4) 生成秘密（令牌 / 密码）。
        let monitor_token = request
            .monitor_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| random_hex(24));
        let monitor_setup_token = random_hex(24);
        let generated_password = request
            .monitor_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let monitor_password = generated_password.clone().unwrap_or_else(random_password);
        let signaling_only = request.signaling_only.unwrap_or(false);

        // 5) 上传 Worker。
        //
        // **回滚锚点**：上传前先记下当前部署的版本 ID。上传后如果绑定域名
        // 或设置密码失败，就用这个版本 ID 退回旧版本。
        //
        // 为什么不用「读回旧代码再传一遍」：`GET /workers/scripts/{name}/content`
        // 返回 **405**，读不回旧代码；但 Versions API 可用，只要版本 ID 就够回滚。
        let previous_version = self
            .current_version_id(token, &account_id, &worker_name)
            .await
            .unwrap_or(None);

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

        // 6) 绑定自定义域。失败 → 回滚到旧版本（若原来有部署）。
        if let Err(e) = self
            .attach_domain(token, &account_id, &worker_name, &domain, &zone_id)
            .await
        {
            let rollback_note = match &previous_version {
                Some(version_id) => match self
                    .rollback_to_version(token, &account_id, &worker_name, version_id)
                    .await
                {
                    Ok(()) => format!("已回滚到原版本 {}", &version_id[..version_id.len().min(8)]),
                    Err(re) => format!("回滚失败：{re}"),
                },
                None => "没有旧版本可回滚（首次部署）".to_string(),
            };
            return Err(RelayDeployError::Upstream(format!(
                "绑定自定义域失败：{e}；{rollback_note}"
            )));
        }

        // 7) Cron 触发器（保留策略）；失败只警告。
        if let Err(e) = self.put_crons(token, &account_id, &worker_name).await {
            warnings.push(format!("设置 Cron 触发器失败（保留策略不会自动执行）：{e}"));
        }

        // 8) 监测台密码。
        let worker_url = format!("https://{domain}");
        let password_changed = match self
            .setup_monitor_password(&worker_url, &monitor_password, &monitor_setup_token)
            .await
        {
            Ok(()) => true,
            Err(e) => {
                warnings.push(e.to_string());
                false
            }
        };

        // 9) 秘密落盘（0600），明文不返回给 HTTP 响应。
        let secret_path = self.write_secret_file(
            &worker_name,
            &domain,
            &worker_url,
            &monitor_token,
            &monitor_password,
            &monitor_setup_token,
        )?;
        warnings.push(format!(
            "监测台密码与上报令牌已写入受限文件（0600）：{}",
            secret_path.display()
        ));

        if !password_changed {
            warnings.push(
                "监测台密码本次未生效；若面板提示未初始化，请用受限文件里的密码手动设置".into(),
            );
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

        // 10) 产出可直接回填的到达点。
        //
        // **重要**：CF 边缘盲中继走的是 **WSS 房间**（`[edge] url`），
        // 不是 UDP 盲中继（`[[relays]]`）。两者是**不同的传输**：
        // - `[edge] url`：单条 WSS 复用给房间内多个对端，低速兜底（1–3 Mbps）；
        // - `[[relays]]`：UDP 中继，需要 `IP:端口`，可用 N2 的 Discover 自动发现 NodeId。
        // 所以这里产出的是 `[edge]` 片段 —— 填错会让用户以为部署了 UDP 中继。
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

        // 登记到本机中继注册表，供「部署实例」和「网络管理 → 到达点」直接选用。
        let _ = self.upsert_registry_record(SavedRelayRecord {
            id: format!("cf-{}", safe_file_name(&worker_name)),
            kind: "cloudflareEdgeRoom".to_string(),
            name: worker_name.clone(),
            addr: domain.clone(),
            blind: true,
            node_id: None,
            account_ref: resolved_account_ref,
            worker_name: Some(worker_name.clone()),
            domains: vec![domain.clone()],
            has_monitor_db: true,
            dashboard_url: Some(worker_url.clone()),
            monitor_secret_available: true,
            note: None,
            updated_at_ms: now_ms(),
        });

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
                Some(monitor_password)
            } else {
                generated_password
            },
            monitor_token_masked: mask_secret(&monitor_token),
            endpoint,
            warnings,
        })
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
        let addr = request.public_addr.trim().to_string();
        if addr.is_empty() {
            return Err(RelayDeployError::BadRequest(
                "请填写服务器的公网地址（IP 或 IP:端口）".into(),
            ));
        }
        if addr.contains(' ') || addr.contains('/') || addr.contains('?') {
            return Err(RelayDeployError::BadRequest(
                "公网地址格式非法（只填 IP 或 域名，可带端口）".into(),
            ));
        }
        // 没写端口就补默认端口。
        let has_port = addr
            .rsplit_once(':')
            .map(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false);
        let full_addr = if has_port {
            addr.clone()
        } else {
            format!("{addr}:{port}")
        };

        let mode_flag = if blind { " --relay-only" } else { "" };
        let install_command = format!(
            "# MobiHop 自建中继一键安装（Linux + systemd，默认同时开启 UDP + TCP 双协议中继）\n\
             # 1) 下载二进制（按你的平台替换版本号）：\n\
             #    https://github.com/xmwengxing/MobiHop/releases\n\
             # 2) 初始化身份与端口（会打印 NodeId 与对外地址）：\n\
             sudo ./mobihop-relay --init{mode_flag} --listen 0.0.0.0:{port} \\\n\
             \x20    --public-addr {full_addr} --data-dir /var/lib/mobihop-relay\n\
             # 3) 安装为 systemd 服务（自动监听 UDP {port} + TCP {port}；如需仅 UDP 加 --no-tcp）：\n\
             sudo bash deploy/install-relay.sh{mode_flag} --public-addr {full_addr} --listen 0.0.0.0:{port} --tcp-listen 0.0.0.0:{port}\n\
             # 4) 放行入站 UDP {port} 与 TCP {port}（云厂商安全组 + 主机防火墙）\n"
        );

        let endpoint = RelayEndpoint {
            kind: "selfHosted".to_string(),
            addr: full_addr.clone(),
            blind,
            node_id: None,
            config_snippet: format!(
                "[[relays]]\naddr = \"{full_addr}\"\nnode_id = \"\"    # 盲中继：留空即可，运行时自动发现\nblind = true\n# tcp = true      # 可选：UDP 受限时启用 TCP 中继传输"
            ),
            note: if blind {
                "自建零知识盲中继（支持 UDP + TCP）：只填 IP:端口即可，中继 NodeId 由节点启动时自动发现".to_string()
            } else {
                "自建令牌中继（支持 UDP + TCP）：需要回填中继 NodeId 与准入令牌".to_string()
            },
        };

        Ok(SelfHostedDeployResult {
            ok: true,
            install_command,
            paste_hint: "执行完第 2 步后，把终端里 MOBIHOP_RELAY_NODE_ID / MOBIHOP_RELAY_ADDR 开头的几行复制回来，即可自动回填。"
                .to_string(),
            endpoint,
            warnings: vec![
                "自建中继需要你手动在服务器上执行命令（节点不会接触你的服务器凭据）".to_string(),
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
        let (token_owned, account_id, _) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;
        let token = token_owned.as_str();
        let worker_name = if request.worker_name.trim().is_empty() {
            "mobihop-edge-relay".to_string()
        } else {
            request.worker_name.trim().to_string()
        };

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

        // 目标版本：指定版本号，或默认「当前版本的前一个」。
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
                // 版本列表按版本号倒序：当前生效的版本是 index 0，
                // 「上一个」就是第一个**不是**当前生效的版本。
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

        let mut warnings = Vec::new();
        if Some(&target.id) == active_id.as_ref() {
            warnings.push("目标版本就是当前生效版本，回滚没有实际改变".into());
        }

        Ok(CloudflareRollbackResult {
            ok: true,
            worker_name,
            rolled_back_to: target.number,
            version_id: target.id.clone(),
            versions: versions
                .into_iter()
                .map(|v| RelayWorkerVersion {
                    active: Some(&v.id) == active_id.as_ref(),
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
        let (token_owned, account_id, resolved_account_ref) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;
        let token = token_owned.as_str();

        let scripts = self.list_scripts(token, &account_id).await?;
        let domains = self.list_worker_domains(token, &account_id).await?;
        let d1_names: Vec<String> = self
            .find_d1_names(token, &account_id)
            .await
            .unwrap_or_default();

        let known_local_workers: std::collections::HashSet<String> = {
            let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.load_registry_unlocked()
                .into_iter()
                .filter_map(|r| r.worker_name)
                .collect()
        };

        // 只列出看起来是 MobiHop 中继的 Worker（名称/域名含 mobihop/relay/mhop、
        // 挂载同名 `-monitor` D1、或已在本地中继注册表中记录），避免把账号里其它业务 Worker 混进来。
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
            instances.push(RelayInstance {
                worker_name: worker_name.clone(),
                domains: worker_domains,
                has_monitor_db,
            });
        }
        instances.sort_by(|a, b| a.worker_name.cmp(&b.worker_name));

        let mut warnings = Vec::new();
        if instances.len() > 1 {
            warnings.push(format!(
                "该账号里有 {} 个中继实例：{}。请确认自己在用的是哪一个。",
                instances.len(),
                instances
                    .iter()
                    .map(|i| i.worker_name.as_str())
                    .collect::<Vec<_>>()
                    .join("、")
            ));
        }

        self.sync_cf_instances_into_registry(resolved_account_ref.as_deref(), &instances);

        Ok(RelayInstancesResult {
            ok: true,
            account_masked: mask_secret(&account_id),
            instances,
            warnings,
        })
    }

    fn parse_deploy_output(&self, output: &str) -> RelayDeployParseResult {
        parse_relay_output(output)
    }

    async fn list_cloudflare_accounts(
        &self,
    ) -> Result<Vec<CloudflareAccountSummary>, RelayDeployError> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self
            .load_accounts_unlocked()
            .into_iter()
            .map(|a| a.to_summary())
            .collect())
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
        let cf_accounts = self.list_cf_accounts(&token).await?;
        if cf_accounts.is_empty() {
            return Err(RelayDeployError::BadRequest(
                "该令牌未返回任何可访问的 Cloudflare 账号，请检查 Account:Read 权限".into(),
            ));
        }
        let (account_id, cf_name) = if let Some(wanted) = request
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cf_accounts
                .into_iter()
                .find(|(id, _)| id.eq_ignore_ascii_case(wanted))
                .ok_or_else(|| {
                    RelayDeployError::BadRequest(format!(
                        "该令牌无权访问指定的 Cloudflare 账号：{wanted}"
                    ))
                })?
        } else {
            cf_accounts.into_iter().next().unwrap()
        };
        let account_id = account_id.to_ascii_lowercase();
        let zones = self.list_active_zones(&token, &account_id).await?;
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
        let id = format!("cf-{}", &account_id[..account_id.len().min(12)]);
        let stored = StoredCfAccount {
            id: id.clone(),
            label,
            account_id: account_id.clone(),
            api_token: token.clone(),
            zones,
            last_synced_at_ms: now_ms(),
        };
        {
            let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut accounts = self.load_accounts_unlocked();
            if let Some(existing) = accounts.iter_mut().find(|a| a.id == stored.id) {
                *existing = stored.clone();
            } else {
                accounts.push(stored.clone());
            }
            self.save_accounts_unlocked(&accounts)?;
        }

        // 顺手同步一次现存中继实例。
        let mut warnings = Vec::new();
        let instances = match self
            .list_cloudflare_instances(RelayInstancesRequest {
                account_ref: Some(id.clone()),
                api_token: String::new(),
                account_id: String::new(),
            })
            .await
        {
            Ok(res) => {
                warnings.extend(res.warnings);
                res.instances
            }
            Err(e) => {
                warnings.push(format!("账号已保存，但拉取现存 Worker 列表失败：{e}"));
                Vec::new()
            }
        };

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
        let mut stored = {
            let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.load_accounts_unlocked()
                .into_iter()
                .find(|a| a.id == account_ref.trim())
        }
        .ok_or_else(|| {
            RelayDeployError::BadRequest(format!("未找到已保存的 Cloudflare 账号：{account_ref}"))
        })?;

        stored.zones = self
            .list_active_zones(&stored.api_token, &stored.account_id)
            .await?;
        stored.last_synced_at_ms = now_ms();
        {
            let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut accounts = self.load_accounts_unlocked();
            if let Some(existing) = accounts.iter_mut().find(|a| a.id == stored.id) {
                *existing = stored.clone();
            }
            self.save_accounts_unlocked(&accounts)?;
        }

        let res = self
            .list_cloudflare_instances(RelayInstancesRequest {
                account_ref: Some(stored.id.clone()),
                api_token: String::new(),
                account_id: String::new(),
            })
            .await?;

        Ok(SaveCloudflareAccountResult {
            ok: true,
            account: stored.to_summary(),
            instances: res.instances,
            warnings: res.warnings,
        })
    }

    async fn delete_cloudflare_account(&self, account_ref: &str) -> Result<(), RelayDeployError> {
        let id = account_ref.trim();
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut accounts = self.load_accounts_unlocked();
        let before = accounts.len();
        accounts.retain(|a| a.id != id);
        if accounts.len() == before {
            return Err(RelayDeployError::BadRequest(format!(
                "未找到已保存的 Cloudflare 账号：{id}"
            )));
        }
        self.save_accounts_unlocked(&accounts)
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
        let worker_name = request.worker_name.trim().to_string();
        if worker_name.is_empty()
            || worker_name.contains('/')
            || worker_name.contains('?')
            || worker_name.contains(' ')
        {
            return Err(RelayDeployError::BadRequest(
                "请提供合法的 Worker 名称".into(),
            ));
        }
        let (token, account_id, _) = self
            .resolve_cf_credentials(
                request.account_ref.as_deref(),
                &request.api_token,
                &request.account_id,
            )
            .await?;
        let _: serde_json::Value = self
            .api_delete(
                &token,
                &format!("/accounts/{account_id}/workers/scripts/{worker_name}?force=true"),
            )
            .await?;

        // 同步清理本机注册表对应记录（保留 D1 避免误删历史数据）。
        let rec_id = format!("cf-{}", safe_file_name(&worker_name));
        {
            let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut records = self.load_registry_unlocked();
            records.retain(|r| r.id != rec_id && r.worker_name.as_deref() != Some(&worker_name));
            let _ = self.save_registry_unlocked(&records);
        }

        Ok(CloudflareDeleteWorkerResult {
            ok: true,
            worker_name: worker_name.clone(),
            message: format!("已删除 Cloudflare Worker {worker_name}（关联 D1 监控库未自动销毁，可按需在 CF 面板保留或清理）"),
            warnings: Vec::new(),
        })
    }

    async fn list_saved_relays(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self.load_registry_unlocked())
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
        let addr = request.addr.trim().to_string();
        if addr.is_empty() || addr.contains(' ') || addr.contains('/') {
            return Err(RelayDeployError::BadRequest(
                "请填写合法的公网地址（例如 203.0.113.10:52018）".into(),
            ));
        }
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
            if id.len() != 16 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(RelayDeployError::BadRequest(
                    "中继 NodeId 必须为 16 位十六进制（盲中继可留空）".into(),
                ));
            }
        }
        let record = SavedRelayRecord {
            id: format!("vps-{}", safe_file_name(&addr)),
            kind: "selfHosted".to_string(),
            name,
            addr,
            blind: request.blind.unwrap_or(true),
            node_id,
            account_ref: None,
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
            updated_at_ms: now_ms(),
        };
        self.upsert_registry_record(record.clone())?;
        Ok(record)
    }

    async fn delete_saved_relay(&self, record_id: &str) -> Result<(), RelayDeployError> {
        let id = record_id.trim();
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut records = self.load_registry_unlocked();
        let before = records.len();
        records.retain(|r| r.id != id);
        if records.len() == before {
            return Err(RelayDeployError::BadRequest(format!(
                "未找到中继记录：{id}"
            )));
        }
        self.save_registry_unlocked(&records)
    }

    fn lookup_local_monitor_secret(
        &self,
        domain: &str,
        worker_name: Option<&str>,
    ) -> Option<(String, String)> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.find_monitor_secret_unlocked(domain, worker_name)
    }

    fn list_edge_ip_sources(&self) -> Vec<mhop_relay_contract::EdgeIpSourceInfo> {
        self.edge_ips.list_sources()
    }

    async fn get_edge_preferred_ips(
        &self,
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Ok(self.edge_ips.get_store())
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
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        self.edge_ips.delete_entry(ip)
    }

    async fn clear_edge_preferred_ips(
        &self,
        request: mhop_relay_contract::EdgePreferredIpClearRequest,
    ) -> Result<mhop_relay_contract::EdgePreferredIpStoreSnapshot, RelayDeployError> {
        self.edge_ips.clear_entries(request)
    }
}

/// 校验 Cloudflare API Token 基本格式（兼容 `cfat_` 前缀与标准 40 位无前缀令牌）。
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

impl RelayDeployer {
    /// 把秘密写到受限文件（0600）。
    fn write_secret_file(
        &self,
        worker_name: &str,
        domain: &str,
        worker_url: &str,
        monitor_token: &str,
        monitor_password: &str,
        monitor_setup_token: &str,
    ) -> Result<std::path::PathBuf, RelayDeployError> {
        std::fs::create_dir_all(&self.secret_dir)
            .map_err(|e| RelayDeployError::Internal(format!("创建秘密目录失败: {e}")))?;
        let path = self.secret_dir.join(format!(
            "{worker_name}-{domain}.env",
            worker_name = safe_file_name(worker_name),
            domain = safe_file_name(domain),
        ));
        let body = format!(
            "# MobiHop 边缘部署秘密（生成于 {}）\n\
             # 权限 0600；请勿提交到仓库 / 粘贴到聊天工具。\n\
             WORKER_NAME={worker_name}\n\
             WORKER_URL={worker_url}\n\
             MONITOR_TOKEN={monitor_token}\n\
             MONITOR_PASSWORD={monitor_password}\n\
             MONITOR_SETUP_TOKEN={monitor_setup_token}\n",
            now_ms()
        );
        std::fs::write(&path, body)
            .map_err(|e| RelayDeployError::Internal(format!("写秘密文件失败: {e}")))?;
        restrict_permissions(&path);
        Ok(path)
    }
}

/// 解析部署输出（`--init` / `install-relay.sh` 的 stdout）。
///
/// 识别：
/// - `MOBIHOP_RELAY_NODE_ID=<16 hex>`
/// - `MOBIHOP_RELAY_ADDR=<host:port>`
/// - `MOBIHOP_RELAY_TOKEN=<token>`
/// - TOML 片段里的 `node_id = "..."` / `addr = "..."` / `blind = true`
pub fn parse_relay_output(output: &str) -> RelayDeployParseResult {
    let mut node_id = None;
    let mut addr = None;
    let mut token = None;
    let mut blind = false;

    for raw in output.lines() {
        let line = raw.trim();
        if let Some(v) = line.strip_prefix("MOBIHOP_RELAY_NODE_ID=") {
            let v = v.trim().trim_matches('"');
            if v.len() == 16 && v.chars().all(|c| c.is_ascii_hexdigit()) {
                node_id = Some(v.to_ascii_lowercase());
            }
        } else if let Some(v) = line.strip_prefix("MOBIHOP_RELAY_ADDR=") {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() && !v.starts_with('<') {
                addr = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("MOBIHOP_RELAY_TOKEN=") {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() {
                token = Some(v.to_string());
            }
        } else if let Some(v) = strip_toml_value(line, "node_id") {
            if v.len() == 16 && v.chars().all(|c| c.is_ascii_hexdigit()) {
                node_id = Some(v.to_ascii_lowercase());
            }
        } else if let Some(v) = strip_toml_value(line, "addr") {
            if !v.is_empty() && !v.starts_with('<') {
                addr = Some(v);
            }
        } else if strip_toml_value(line, "blind").as_deref() == Some("true") {
            blind = true;
        }
    }
    // 令牌中继（未标 blind）也按盲中继处理不了：没有 token 就只能盲中继。
    if !blind && token.is_some() {
        blind = false;
    }

    let snippet = match (&node_id, &addr) {
        (Some(id), Some(a)) => {
            // 有 NodeId：盲中继标 blind，令中继带 token。
            let tail = if blind {
                "blind   = true".to_string()
            } else if let Some(t) = &token {
                format!("token   = \"{t}\"")
            } else {
                String::new()
            };
            format!("[[relays]]\nnode_id = \"{id}\"\naddr    = \"{a}\"\n{tail}")
        }
        (_, Some(a)) => format!(
            "[[relays]]\naddr = \"{a}\"\nnode_id = \"\"    # 盲中继：留空即可，运行时自动发现\nblind = true"
        ),
        _ => String::new(),
    };

    let message = if node_id.is_some() && addr.is_some() {
        "已识别中继 NodeId 与地址，可直接回填".to_string()
    } else if addr.is_some() {
        "已识别地址；未读到 NodeId（盲中继可留空，运行时自动发现）".to_string()
    } else if node_id.is_some() {
        "已识别中继 NodeId；未读到对外地址，请手动补 IP:端口".to_string()
    } else {
        "没有识别到 MOBIHOP_RELAY_* 或 [[relays]] 片段；请确认复制的是部署命令的完整输出"
            .to_string()
    };

    RelayDeployParseResult {
        ok: node_id.is_some() || addr.is_some(),
        node_id,
        addr,
        blind,
        config_snippet: snippet,
        message,
    }
}

/// 从一行 TOML 里取 `key = "value"` 的 value。
fn strip_toml_value(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    let rest = rest.trim_matches('"');
    Some(rest.to_string())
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
    // 已经是「块数组」的情况。
    if let Some(blocks) = resp.as_array() {
        return blocks
            .first()
            .and_then(|b| b.get("results"))
            .and_then(Value::as_array)
            .map(|rows| rows.len())
            .unwrap_or(0);
    }
    // 完整信封的情况（直接调 API 时）。
    resp.get("result")
        .and_then(Value::as_array)
        .and_then(|blocks| blocks.first())
        .and_then(|b| b.get("results"))
        .and_then(Value::as_array)
        .map(|rows| rows.len())
        .unwrap_or(0)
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

/// 文件名安全化。
fn safe_file_name(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.trim_matches('_').to_string()
}

/// 随机 hex 字符串（`bytes` 字节 → 2*bytes 个 hex 字符）。
fn random_hex(bytes: usize) -> String {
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

/// 收紧文件权限到 0600（Unix）；Windows 下跳过。
fn restrict_permissions(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// 上游 migration 清单（编译期内嵌）。
pub fn migration_count() -> usize {
    assets::MIGRATIONS.len()
}

/// D1 schema 的字节数（用于自检）。
pub fn schema_size() -> usize {
    assets::SCHEMA_SQL.len()
}

/// Worker 产物的字节数（用于自检）。
pub fn worker_size() -> usize {
    assets::WORKER_JS.len()
}

/// 上游产物摘要（编译期内嵌）。
///
/// 供 UI 自检用的产物摘要（不含秘密）。
pub fn assets_summary() -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    map.insert("workerJs".into(), assets::WORKER_JS.len());
    map.insert("dashboardHtml".into(), assets::DASHBOARD_HTML.len());
    map.insert("schemaSql".into(), assets::SCHEMA_SQL.len());
    map.insert("migrations".into(), assets::MIGRATIONS.len());
    map.insert("edgeVersion".into(), assets::EDGE_VERSION.len());
    map
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn strips_toml_values() {
        assert_eq!(
            strip_toml_value("addr = \"1.2.3.4:1\"", "addr").as_deref(),
            Some("1.2.3.4:1")
        );
        assert_eq!(
            strip_toml_value("blind = true", "blind").as_deref(),
            Some("true")
        );
        assert!(strip_toml_value("other = 1", "addr").is_none());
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
        let dir = std::env::temp_dir().join(format!("mhop-relay-reg-{}", now_ms()));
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
            .write_secret_file(
                "mobihop-edge-relay",
                "relay.example.com",
                "https://relay.example.com",
                "mon-secret-token-xyz",
                "mon-pass-xyz",
                "setup-tok",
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

        deployer.delete_saved_relay(&saved.id).await.unwrap();
        assert!(deployer.list_saved_relays().await.unwrap().is_empty());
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
