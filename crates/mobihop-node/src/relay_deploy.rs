//! 中继部署的 Core 轻量只读视图。
//!
//! Cloudflare 部署/回滚/删除、账号校验与优选压测引擎都在官方内置插件
//! `com.mobihop.relay-deploy` 的 Companion 中；Core 这里只提供：
//! - 「网络管理 → 固定连接 IP」与「到达点选用」所需的账号摘要/本机实例/优选清单只读查询；
//! - Gossip 摘要（`snapshot_saved_relays`）；
//! - `POST /api/v1/relay/deploy/apply` 需要的云监测令牌精确本地查找（`lookup_local_monitor_secret`）。
//!
//! 数据格式与读写锁契约统一在 `mhop_relay_contract::store`（通过 `mhop_rpc::relay_deploy::store` 引用），
//! 本模块**不联网、不修改任何文件**，也不反序列化持有明文 `api_token` 字段到 Core 自有结构体。

use std::path::PathBuf;

use mhop_rpc::relay_deploy::store;
use mhop_rpc::relay_deploy::{
    CloudflareAccountSummary, EdgeIpSourceInfo, EdgePreferredIpClearRequest,
    EdgePreferredIpEntryUpsertRequest, EdgePreferredIpPolicyUpdateRequest,
    EdgePreferredIpProbeRequest, EdgePreferredIpProbeResult, EdgePreferredIpStoreSnapshot,
    RelayDeployControl, RelayDeployError, RelayDeployParseResult, SavedRelayRecord,
};

/// 本机 `relay-secrets/` 只读视图。
#[derive(Clone, Debug)]
pub struct RelayDeployer {
    secret_dir: PathBuf,
}

const PLUGIN_HINT: &str =
    "该能力已迁移到官方内置插件「中继部署」（com.mobihop.relay-deploy）：请在 WebUI「插件」安装并启用后使用插件界面";

fn store_err(context: &str, message: String) -> RelayDeployError {
    RelayDeployError::Internal(format!("{context}：{message}"))
}

impl RelayDeployer {
    /// 创建只读视图（不创建目录、不联网）。
    pub fn new(secret_dir: PathBuf) -> anyhow::Result<Self> {
        Ok(Self { secret_dir })
    }

    fn load_registry_with_flags(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        store::load_registry(&self.secret_dir).map_err(|e| store_err("读取本机中继注册表失败", e))
    }

    /// 供节点侧（如描述符宣告）读取本机已登记的中继记录。
    /// 文件损坏时返回空切片避免把故障节点的半损台账广播给全网（API 读取路径则明确报错）。
    pub fn snapshot_saved_relays(&self) -> Vec<SavedRelayRecord> {
        self.load_registry_with_flags().unwrap_or_default()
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
            relay_token: None,
            tcp: None,
            config_snippet: String::new(),
            message: PLUGIN_HINT.into(),
        }
    }

    async fn list_cloudflare_accounts(
        &self,
    ) -> Result<Vec<CloudflareAccountSummary>, RelayDeployError> {
        let accounts = store::read_accounts(&self.secret_dir)
            .map_err(|e| store_err("读取本机 Cloudflare 账号库失败", e))?;
        Ok(accounts
            .iter()
            .map(store::StoredCfAccount::to_summary)
            .collect())
    }

    async fn list_saved_relays(&self) -> Result<Vec<SavedRelayRecord>, RelayDeployError> {
        self.load_registry_with_flags()
    }

    fn lookup_local_monitor_secret(
        &self,
        domain: &str,
        worker_name: Option<&str>,
    ) -> Option<(String, String)> {
        store::find_monitor_secret_in_dir(&self.secret_dir, domain, worker_name)
    }

    fn list_edge_ip_sources(&self) -> Vec<EdgeIpSourceInfo> {
        Vec::new()
    }

    async fn get_edge_preferred_ips(
        &self,
    ) -> Result<EdgePreferredIpStoreSnapshot, RelayDeployError> {
        store::read_edge_store(&self.secret_dir.join(store::EDGE_STORE_FILE))
            .map(|s| s.to_snapshot())
            .map_err(|e| store_err("读取优选 IP 清单失败", e))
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
        _target_domain: Option<&str>,
        _port: Option<u16>,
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

/// 掩码秘密（复用契约唯一实现）。
pub fn mask_secret(value: &str) -> String {
    store::mask_secret(value)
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

    #[tokio::test]
    async fn light_view_reads_legacy_relay_secrets_without_modifying_files() {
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
                "policy": {"maxEntries": 20, "overwriteRule": "mergeFastest"},
                "entries": [{
                    "ip": "104.16.1.1",
                    "port": 443,
                    "colo": "HKG",
                    "tcpMs": 20,
                    "httpMs": 30,
                    "source": "manual",
                    "pinned": true,
                    "testedAtMs": 1_700_000_000_000u64
                }]
            })
            .to_string(),
        )
        .unwrap();

        let before = std::fs::read_dir(&dir).unwrap().count();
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

        let after = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(before, after, "Core 只读视图不得新建或改写任何文件");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn corrupt_store_returns_error_instead_of_empty_success() {
        let dir = temp_secret_dir("corrupt");
        std::fs::write(dir.join("relay-accounts.json"), b"{broken").unwrap();
        std::fs::write(dir.join("relay-registry.json"), b"[broken").unwrap();
        std::fs::write(dir.join("edge-preferred-ips.json"), b"").unwrap();
        let view = RelayDeployer::new(dir.clone()).unwrap();
        assert!(view.list_cloudflare_accounts().await.is_err());
        assert!(view.list_saved_relays().await.is_err());
        assert!(view.get_edge_preferred_ips().await.is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("relay-accounts.json")).unwrap(),
            "{broken"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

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
    async fn monitor_secret_lookup_requires_exact_domain_not_worker_fallback() {
        let dir = temp_secret_dir("secret");
        std::fs::write(
            dir.join("mobihop-edge-relay-a.example.com.env"),
            "WORKER_NAME=mobihop-edge-relay\nWORKER_URL=https://a.example.com\nMONITOR_TOKEN=token-for-a\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("mobihop-edge-relay-b.example.com.env"),
            "WORKER_NAME=mobihop-edge-relay\nWORKER_URL=https://b.example.com\nMONITOR_TOKEN=token-for-b\n",
        )
        .unwrap();
        let view = RelayDeployer::new(dir.clone()).unwrap();
        assert_eq!(
            view.lookup_local_monitor_secret("wss://a.example.com:443", Some("mobihop-edge-relay")),
            Some((
                "https://a.example.com".to_string(),
                "token-for-a".to_string()
            ))
        );
        // 同名 Worker 在别的域名下：绝不允许通过 worker_name 跨域 fallback 拿到别的监测台凭据。
        assert!(view
            .lookup_local_monitor_secret("other.example.com", Some("mobihop-edge-relay"))
            .is_none());

        // 新版结构化秘密库同样可读。
        store::upsert_monitor_secret(
            &dir,
            store::MonitorSecretRecord {
                domain: "c.example.com".into(),
                worker_name: "w-c".into(),
                account_ref: None,
                worker_url: "https://c.example.com".into(),
                monitor_token: "token-for-c-json".into(),
                monitor_password: String::new(),
                updated_at_ms: 1,
            },
        )
        .unwrap();
        assert_eq!(
            view.lookup_local_monitor_secret("https://c.example.com", None)
                .map(|t| t.1),
            Some("token-for-c-json".to_string())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
