//! 中继部署（Phase 4 瘦身后）。
//!
//! Phase 2/3 的 Cloudflare 部署、Worker 回滚/删除、账号校验与 88 源优选/压测引擎
//! 已迁移到官方内置插件 `plugins/relay-deploy/companion`（`com.mobihop.relay-deploy`）。
//!
//! Core 只保留**轻量只读视图**，供：
//! - 「网络管理 → 固定连接 IP」下拉与「中继与到达点」实例选用（`GET /api/v1/relay/registry`、
//!   `GET /api/v1/relay/edge-ips`）；
//! - Gossip 摘要（`snapshot_saved_relays`）与 `POST /api/v1/relay/deploy/apply` 的
//!   云监测令牌本地查找（`lookup_local_monitor_secret`）。
//!
//! 数据格式与插件 Companion 完全一致（`<data_dir>/relay-secrets/`）：
//! `relay-accounts.json`、`relay-registry.json`、`edge-preferred-ips.json`、`*.env`。
//! 本模块**不发起任何网络请求**，也不修改任何文件。

use std::path::PathBuf;
use std::sync::Mutex;

use mhop_rpc::relay_deploy::{
    CloudflareAccountSummary, CloudflareZoneSummary, EdgeIpSourceInfo, EdgePreferredIpClearRequest,
    EdgePreferredIpEntryUpsertRequest, EdgePreferredIpPolicyUpdateRequest,
    EdgePreferredIpProbeRequest, EdgePreferredIpProbeResult, EdgePreferredIpStoreSnapshot,
    RelayDeployControl, RelayDeployError, RelayDeployParseResult, SavedRelayRecord,
};
use serde::Deserialize;

/// 本机 `relay-secrets/` 只读视图。
#[derive(Clone, Debug)]
pub struct RelayDeployer {
    secret_dir: PathBuf,
    store_lock: std::sync::Arc<Mutex<()>>,
}

/// 本机 0600 落盘的 Cloudflare 账号记录（含 API Token，**绝不直接返回给 HTTP**）。
#[derive(Clone, Debug, Deserialize)]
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

const PLUGIN_HINT: &str =
    "该能力已迁移到官方内置插件「中继部署」（com.mobihop.relay-deploy）：请在 WebUI「插件」安装并启用后使用插件界面";

impl RelayDeployer {
    /// 创建只读视图（不创建目录、不联网）。
    pub fn new(secret_dir: PathBuf) -> anyhow::Result<Self> {
        Ok(Self {
            secret_dir,
            store_lock: std::sync::Arc::new(Mutex::new(())),
        })
    }

    fn accounts_path(&self) -> PathBuf {
        self.secret_dir.join("relay-accounts.json")
    }

    fn registry_path(&self) -> PathBuf {
        self.secret_dir.join("relay-registry.json")
    }

    fn edge_store_path(&self) -> PathBuf {
        self.secret_dir.join("edge-preferred-ips.json")
    }

    fn load_accounts_unlocked(&self) -> Vec<StoredCfAccount> {
        let Ok(raw) = std::fs::read_to_string(self.accounts_path()) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn load_registry_unlocked(&self) -> Vec<SavedRelayRecord> {
        let Ok(raw) = std::fs::read_to_string(self.registry_path()) else {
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

    /// 供节点侧（如描述符宣告）读取本机已登记的中继记录。
    pub fn snapshot_saved_relays(&self) -> Vec<SavedRelayRecord> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_registry_unlocked()
    }
}

#[async_trait::async_trait]
impl RelayDeployControl for RelayDeployer {
    async fn deploy_cloudflare(
        &self,
        _request: mhop_rpc::relay_deploy::CloudflareDeployRequest,
    ) -> Result<mhop_rpc::relay_deploy::CloudflareDeployResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    async fn prepare_self_hosted(
        &self,
        _request: mhop_rpc::relay_deploy::SelfHostedDeployRequest,
    ) -> Result<mhop_rpc::relay_deploy::SelfHostedDeployResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    async fn rollback_cloudflare(
        &self,
        _request: mhop_rpc::relay_deploy::CloudflareRollbackRequest,
    ) -> Result<mhop_rpc::relay_deploy::CloudflareRollbackResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    async fn list_cloudflare_instances(
        &self,
        _request: mhop_rpc::relay_deploy::RelayInstancesRequest,
    ) -> Result<mhop_rpc::relay_deploy::RelayInstancesResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    fn parse_deploy_output(&self, _output: &str) -> RelayDeployParseResult {
        RelayDeployParseResult {
            ok: false,
            node_id: None,
            addr: None,
            blind: false,
            config_snippet: String::new(),
            message: PLUGIN_HINT.into(),
        }
    }

    async fn list_cloudflare_accounts(
        &self,
    ) -> Result<Vec<CloudflareAccountSummary>, RelayDeployError> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self
            .load_accounts_unlocked()
            .iter()
            .map(StoredCfAccount::to_summary)
            .collect())
    }

    async fn list_saved_relays(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self.load_registry_unlocked())
    }

    fn lookup_local_monitor_secret(
        &self,
        domain: &str,
        worker_name: Option<&str>,
    ) -> Option<(String, String)> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.find_monitor_secret_unlocked(domain, worker_name)
    }

    fn list_edge_ip_sources(&self) -> Vec<EdgeIpSourceInfo> {
        Vec::new()
    }

    async fn get_edge_preferred_ips(
        &self,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        let _guard = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(raw) = std::fs::read_to_string(self.edge_store_path()) else {
            return Ok(EdgePreferredIpStoreSnapshot::default());
        };
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    async fn probe_edge_preferred_ips(
        &self,
        _request: EdgePreferredIpProbeRequest,
    ) -> Result<EdgePreferredIpProbeResult, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    async fn update_edge_preferred_ip_policy(
        &self,
        _request: EdgePreferredIpPolicyUpdateRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    async fn upsert_edge_preferred_ip_entry(
        &self,
        _request: EdgePreferredIpEntryUpsertRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    async fn delete_edge_preferred_ip_entry(
        &self,
        _ip: &str,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }

    async fn clear_edge_preferred_ips(
        &self,
        _request: EdgePreferredIpClearRequest,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        Err(RelayDeployError::Unavailable(PLUGIN_HINT.into()))
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_secret_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mhop-relay-view-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn masks_secret_without_leaking() {
        assert_eq!(mask_secret("short"), "（已隐藏）");
        let masked = mask_secret("cfat_1234567890abcdef");
        assert!(masked.starts_with("cfat"));
        assert!(masked.ends_with("cdef（21 位）"));
        assert!(!masked.contains("1234567890"));
    }

    /// 轻量只读视图：读取旧 `relay-secrets/` 数据（账号掩码、注册表、优选清单），
    /// 不修改任何文件、不联网。
    #[tokio::test]
    async fn light_view_reads_legacy_relay_secrets() {
        let dir = temp_secret_dir("read");
        std::fs::write(
            dir.join("relay-accounts.json"),
            json!([{
                "id": "cf-0123456789ab",
                "label": "老账号",
                "account_id": "0123456789abcdef0123456789abcdef",
                "api_token": "cfat_legacy_secret_token",
                "zones": [{"id": "z1", "name": "example.com"}],
                "last_synced_at_ms": 1_700_000_000_000u64
            }])
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.join("relay-registry.json"),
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
            dir.join("edge-preferred-ips.json"),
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

        let view = RelayDeployer::new(dir.clone()).unwrap();
        let accounts = view.list_cloudflare_accounts().await.unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].label, "老账号");
        let summary = serde_json::to_string(&accounts[0]).unwrap();
        assert!(!summary.contains("cfat_legacy_secret_token"), "{summary}");

        let records = view.list_saved_relays().await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].addr, "203.0.113.10:52018");
        assert_eq!(view.snapshot_saved_relays().len(), 1);

        let store = view.get_edge_preferred_ips().await.unwrap();
        assert_eq!(store.entries.len(), 1);
        assert_eq!(store.entries[0].ip, "104.16.1.1");
        assert_eq!(store.policy.max_entries, 20);

        // 只读：文件未被改写。
        assert!(!dir.join("relay-accounts.json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 重型写操作在 Core 侧一律明确拒绝（引导使用插件），不伪造成功。
    #[tokio::test]
    async fn heavy_operations_are_unavailable_with_plugin_hint() {
        let dir = temp_secret_dir("unavail");
        let view = RelayDeployer::new(dir.clone()).unwrap();
        let err = view
            .deploy_cloudflare(mhop_rpc::relay_deploy::CloudflareDeployRequest::default())
            .await
            .unwrap_err();
        match err {
            RelayDeployError::Unavailable(msg) => {
                assert!(msg.contains("com.mobihop.relay-deploy"), "{msg}")
            }
            other => panic!("期望 Unavailable，得到 {other:?}"),
        }
        let parsed = view.parse_deploy_output("MOBIHOP_RELAY_ADDR=203.0.113.10:52018");
        assert!(!parsed.ok);
        assert!(parsed.message.contains("com.mobihop.relay-deploy"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn monitor_secret_lookup_matches_domain_or_worker() {
        let dir = temp_secret_dir("secret");
        std::fs::write(
            dir.join("mobihop-edge-relay-relay.example.com.env"),
            "WORKER_NAME=mobihop-edge-relay\nWORKER_URL=https://relay.example.com\nMONITOR_TOKEN=mon-secret-token-xyz\n",
        )
        .unwrap();
        let view = RelayDeployer::new(dir.clone()).unwrap();
        assert_eq!(
            view.lookup_local_monitor_secret("wss://relay.example.com:443", None),
            Some((
                "https://relay.example.com".to_string(),
                "mon-secret-token-xyz".to_string()
            ))
        );
        assert!(view
            .lookup_local_monitor_secret("other.example.com", None)
            .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
