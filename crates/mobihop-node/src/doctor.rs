//! 迭代 3：本地网络体检实现（真实探测 + 可复现报告 + 低风险修复）。
//!
//! 设计边界：
//! - **只读检测**：TUN / 权限 / 地址 / 路由 / DNS / STUN / MTU / 防火墙 / 安全基线；
//!   没有测量能力的项目（路径 MTU、时钟偏差）明确写“未测量”，不伪造通过；
//! - **报告本机保存**：`<data_dir>/doctor/<generatedAt>-<id>.json`，最多保留 20 份；
//! - **修复仅低风险**：目前只允许应用 `weak-network` 配方（可回滚、需重启），
//!   ACL / 身份 / 子网等动作只给建议，必须回到配方预览或 WebUI 二次确认；
//! - 报告与日志不包含 PSK、Token、私钥或配置原文。

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mhop_rpc::doctor::{
    self, DoctorAction, DoctorActionKind, DoctorAppliedAction, DoctorBackend, DoctorCheck,
    DoctorConfigPatch, DoctorError, DoctorFixRequest, DoctorFixResult, DoctorOptimizeRequest,
    DoctorOptimizeResult, DoctorReport, DoctorRisk, DoctorSeverity, ManualRecommendation,
    OptimizationProfile, OptimizationProfileApplyRequest, OptimizationProfileApplyResult,
    OptimizationProfileCatalog, OptimizationProfileKind, OptimizationProfileSaveRequest,
};
use mhop_rpc::presets;
use mhop_rpc::{NodeConfigStore, PresetStatus};

use crate::config::Config;

/// 报告保留份数上限。
const MAX_HISTORY: usize = 20;
/// 自定义优化场景方案上限。
const MAX_OPTIMIZATION_PROFILES: usize = 32;
/// DNS 单主机解析超时。
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// 推荐的低风险隧道 MTU（与 `weak-network` 配方一致）。
const RECOMMENDED_MTU: u16 = 1380;
/// IPv6 要求的最小链路 MTU。
const MIN_MTU: u16 = 1280;

static REPORT_SEQ: AtomicU64 = AtomicU64::new(1);
static PROFILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 体检报告的本机持久化。
pub struct DoctorHistoryStore {
    dir: PathBuf,
}

impl DoctorHistoryStore {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            dir: data_dir.as_ref().join("doctor"),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// 保存报告；文件名包含时间与 id，便于人工排查。
    pub fn save(&self, report: &DoctorReport) -> Result<(), DoctorError> {
        let name = format!("{}-{}.json", report.generated_at_ms, report.id);
        let path = self.dir.join(&name);
        let json = serde_json::to_vec_pretty(report)
            .map_err(|e| DoctorError::Internal(format!("序列化体检报告失败: {e}")))?;
        // 共享原子写：唯一临时名 + sync + 目录 fsync / Windows 原子替换。
        crate::config_store::atomic_write(&path, &json)
            .map_err(|e| DoctorError::Internal(format!("保存体检报告失败: {e}")))?;
        self.prune();
        Ok(())
    }

    /// 读取全部报告（新→旧）。
    pub fn list(&self, limit: usize) -> Result<Vec<DoctorReport>, DoctorError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(DoctorError::Internal(format!("读取体检目录失败: {e}"))),
        };
        let mut reports = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Ok(report) = serde_json::from_str::<DoctorReport>(&text) {
                reports.push(report);
            }
        }
        reports.sort_by_key(|report| std::cmp::Reverse(report.generated_at_ms));
        reports.truncate(limit);
        Ok(reports)
    }

    /// 只保留最近 [`MAX_HISTORY`] 份；失败不影响主流程。
    fn prune(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut files: Vec<(u64, PathBuf)> = entries
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    return None;
                }
                let name = path.file_name()?.to_str()?;
                let stamp = name.split('-').next()?.parse::<u64>().ok()?;
                Some((stamp, path))
            })
            .collect();
        files.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        for (_, path) in files.into_iter().skip(MAX_HISTORY) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// 节点运行态可选观测与即时优化句柄（测试/离线模式可为 `None`）。
#[derive(Clone, Default)]
pub struct DoctorRuntimeHooks {
    pub repunch_notify: Option<Arc<tokio::sync::Notify>>,
    pub punch: Option<Arc<StdMutex<crate::punch::PunchCoordinator>>>,
    pub relay_rtt_ms: Option<Arc<AtomicU64>>,
    pub policy: Option<Arc<mhop_rpc::PolicyState>>,
}

/// 自定义优化场景方案本机持久化（`<data_dir>/optimization-profiles.json`，纯白名单调优参数，不含任何秘密）。
struct OptimizationProfileStore {
    path: PathBuf,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct OptimizationProfileFile {
    version: u32,
    #[serde(default)]
    profiles: Vec<OptimizationProfile>,
}

impl OptimizationProfileStore {
    fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            path: data_dir.as_ref().join("optimization-profiles.json"),
        }
    }

    fn load(&self) -> Result<Vec<OptimizationProfile>, DoctorError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(DoctorError::Internal(format!(
                    "读取自定义优化方案失败: {e}"
                )))
            }
        };
        let file: OptimizationProfileFile = serde_json::from_str(&text)
            .map_err(|e| DoctorError::Internal(format!("解析自定义优化方案失败: {e}")))?;
        Ok(file.profiles)
    }

    fn save(&self, profiles: &[OptimizationProfile]) -> Result<(), DoctorError> {
        let file = OptimizationProfileFile {
            version: 1,
            profiles: profiles.to_vec(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|e| DoctorError::Internal(format!("序列化自定义优化方案失败: {e}")))?;
        // 共享原子写：唯一临时名 + sync + 目录 fsync / Windows 原子替换。
        crate::config_store::atomic_write(&self.path, &json)
            .map_err(|e| DoctorError::Internal(format!("保存自定义优化方案失败: {e}")))?;
        Ok(())
    }
}

/// 4 套内置真实网络优化场景预设（均绑定可验证的配置字段或既有安全加固配方）。
fn builtin_optimization_profiles() -> Vec<OptimizationProfile> {
    vec![
        OptimizationProfile {
            id: "builtin-low-latency".into(),
            name: "低延迟直连优先".into(),
            description: "开启 IPv6 双栈与自动端口映射、标准 1384 MTU、敏捷路径切换并唤醒重打洞。".into(),
            scenario: "适合家用宽带、远程桌面、游戏联机等追求最低延迟与最高直连率的场景。".into(),
            kind: OptimizationProfileKind::Builtin,
            risk: DoctorRisk::Low,
            patch: Some(DoctorConfigPatch {
                listen_dual: Some(true),
                port_mapping: Some("auto".into()),
                mtu: Some(1384),
                restore_default_stun: true,
                path_hysteresis_ms: Some(5.0),
                path_switch_cooldown_ms: Some(5_000),
            }),
            preset_id: None,
            trigger_repunch: true,
            requires_restart: true,
            active: false,
            created_at_ms: 0,
            updated_at_ms: 0,
            source_report_id: None,
        },
        OptimizationProfile {
            id: "builtin-weak-network".into(),
            name: "弱网 / 热点抗抖动".into(),
            description: "降低隧道 MTU 至 1320 规避移动网分片黑洞，并提高路径滞回（15 ms）与冷却（15 s）防止直连⇄中继乒乓切换。".into(),
            scenario: "适合 4G/5G 手机热点、穿墙 Wi-Fi、跨国或差旅弱网环境。".into(),
            kind: OptimizationProfileKind::Builtin,
            risk: DoctorRisk::Low,
            patch: Some(DoctorConfigPatch {
                listen_dual: None,
                port_mapping: None,
                mtu: Some(1320),
                restore_default_stun: false,
                path_hysteresis_ms: Some(15.0),
                path_switch_cooldown_ms: Some(15_000),
            }),
            preset_id: None,
            trigger_repunch: false,
            requires_restart: true,
            active: false,
            created_at_ms: 0,
            updated_at_ms: 0,
            source_report_id: None,
        },
        OptimizationProfile {
            id: "builtin-cgnat-ipv6".into(),
            name: "CGNAT / 无公网 IP 推荐".into(),
            description: "启用 IPv6 双栈直连，关闭在运营商大内网下无效且扩大暴露面的端口映射，保持 1380 兼容 MTU 与默认 STUN。".into(),
            scenario: "适合移动/广电/无公网 IPv4 的运营商 CGNAT 宽带，优先通过 IPv6 绕开 NAT444。".into(),
            kind: OptimizationProfileKind::Builtin,
            risk: DoctorRisk::Low,
            patch: Some(DoctorConfigPatch {
                listen_dual: Some(true),
                port_mapping: Some("off".into()),
                mtu: Some(1380),
                restore_default_stun: true,
                path_hysteresis_ms: None,
                path_switch_cooldown_ms: None,
            }),
            preset_id: None,
            trigger_repunch: true,
            requires_restart: true,
            active: false,
            created_at_ms: 0,
            updated_at_ms: 0,
            source_report_id: None,
        },
        OptimizationProfile {
            id: "builtin-safe-hardening".into(),
            name: "生产节点安全加固".into(),
            description: "收紧 ACL 默认拒绝、禁止 Any Allow，并将远端智能体限制为只读命令且清空远端调用白名单。".into(),
            scenario: "适合长期在线的服务器/办公生产节点（中风险：可能阻断既有跨设备自动化调用，请先预览）。".into(),
            kind: OptimizationProfileKind::Builtin,
            risk: DoctorRisk::Medium,
            patch: None,
            preset_id: Some("safe-hardening".into()),
            trigger_repunch: false,
            requires_restart: true,
            active: false,
            created_at_ms: 0,
            updated_at_ms: 0,
            source_report_id: None,
        },
    ]
}

fn current_patch_of(config: &Config) -> DoctorConfigPatch {
    DoctorConfigPatch {
        listen_dual: Some(config.listen_dual),
        port_mapping: Some(
            config
                .port_mapping
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "off".into()),
        ),
        mtu: Some(config.mtu),
        restore_default_stun: false,
        path_hysteresis_ms: Some(config.path_hysteresis_ms.unwrap_or(5.0)),
        path_switch_cooldown_ms: Some(config.path_switch_cooldown_ms.unwrap_or(5_000)),
    }
}

fn validate_optimization_patch(patch: &DoctorConfigPatch) -> Result<(), DoctorError> {
    if let Some(mtu) = patch.mtu {
        if !(MIN_MTU..=1500).contains(&mtu) {
            return Err(DoctorError::Invalid(format!(
                "隧道 MTU 必须在 {MIN_MTU}..=1500 之间（收到 {mtu}）"
            )));
        }
    }
    if let Some(pm) = patch.port_mapping.as_deref() {
        let lower = pm.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "off" | "auto" | "upnp" | "natpmp" | "pcp") {
            return Err(DoctorError::Invalid(format!(
                "不支持的端口映射模式: {pm}（仅支持 off / auto / upnp / natpmp / pcp）"
            )));
        }
    }
    if let Some(h) = patch.path_hysteresis_ms {
        if !h.is_finite() || !(1.0..=500.0).contains(&h) {
            return Err(DoctorError::Invalid(
                "路径滞回阈值必须在 1..=500 ms 之间".into(),
            ));
        }
    }
    if let Some(c) = patch.path_switch_cooldown_ms {
        if !(1_000..=120_000).contains(&c) {
            return Err(DoctorError::Invalid(
                "路径切换冷却必须在 1000..=120000 ms 之间".into(),
            ));
        }
    }
    Ok(())
}

fn patch_has_any_field(patch: &DoctorConfigPatch) -> bool {
    patch.listen_dual.is_some()
        || patch.port_mapping.is_some()
        || patch.mtu.is_some()
        || patch.restore_default_stun
        || patch.path_hysteresis_ms.is_some()
        || patch.path_switch_cooldown_ms.is_some()
}

fn profile_matches_config(profile: &OptimizationProfile, config: &Config) -> bool {
    if profile.preset_id.as_deref() == Some("safe-hardening") {
        return config.acl_require_default_deny == Some(true)
            && config.acl_forbid_any_allow == Some(true)
            && config.agent_read_only_commands == Some(true)
            && config.agent_allowed_callers.is_empty();
    }
    let Some(patch) = profile.patch.as_ref() else {
        return false;
    };
    if let Some(dual) = patch.listen_dual {
        if config.listen_dual != dual {
            return false;
        }
    }
    if let Some(pm) = patch.port_mapping.as_deref() {
        let cur = config
            .port_mapping
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "off".into());
        if cur != pm.trim().to_ascii_lowercase() {
            return false;
        }
    }
    if let Some(mtu) = patch.mtu {
        if config.mtu != mtu {
            return false;
        }
    }
    if patch.restore_default_stun && config.stun_servers.is_empty() {
        return false;
    }
    if let Some(h) = patch.path_hysteresis_ms {
        let cur = config.path_hysteresis_ms.unwrap_or(5.0);
        if (cur - h).abs() > 0.1 {
            return false;
        }
    }
    if let Some(c) = patch.path_switch_cooldown_ms {
        let cur = config.path_switch_cooldown_ms.unwrap_or(5_000);
        if cur != c {
            return false;
        }
    }
    patch_has_any_field(patch)
}

fn is_valid_opt_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// 节点侧体检实现。
pub struct LocalDoctor {
    config: Arc<Config>,
    config_path: PathBuf,
    data_dir: PathBuf,
    store: Arc<dyn NodeConfigStore>,
    interface: String,
    node_id: String,
    /// D8-P4：本实例的 STUN 状态；体检不读其他实例或进程级全局。
    stun: crate::punch_runtime::StunStatusHandle,
    hooks: DoctorRuntimeHooks,
    history: DoctorHistoryStore,
    opt_profiles: OptimizationProfileStore,
}

impl LocalDoctor {
    pub fn new(
        config: Arc<Config>,
        config_path: PathBuf,
        store: Arc<dyn NodeConfigStore>,
        interface: String,
        node_id: String,
        stun: crate::punch_runtime::StunStatusHandle,
    ) -> Arc<Self> {
        Self::with_hooks(
            config,
            config_path,
            store,
            interface,
            node_id,
            stun,
            DoctorRuntimeHooks::default(),
        )
    }

    /// 注入运行态句柄（打洞唤醒 / 中继 RTT / 传输策略切换记录），用于深度体检与免重启优化。
    pub fn with_hooks(
        config: Arc<Config>,
        config_path: PathBuf,
        store: Arc<dyn NodeConfigStore>,
        interface: String,
        node_id: String,
        stun: crate::punch_runtime::StunStatusHandle,
        hooks: DoctorRuntimeHooks,
    ) -> Arc<Self> {
        let data_dir = config.data_dir.clone();
        Arc::new(Self {
            config,
            config_path,
            data_dir: data_dir.clone(),
            store,
            interface,
            node_id,
            stun,
            hooks,
            history: DoctorHistoryStore::new(&data_dir),
            opt_profiles: OptimizationProfileStore::new(data_dir),
        })
    }

    /// 读取**磁盘上**的当前配置；修复应用后无需重启即可在体检中看到配置变化。
    fn current_config(&self) -> Config {
        std::fs::read_to_string(&self.config_path)
            .ok()
            .and_then(|text| toml::from_str::<Config>(&text).ok())
            .unwrap_or_else(|| (*self.config).clone())
    }

    fn build_report(
        &self,
        checks: Vec<DoctorCheck>,
        manual_recommendations: Vec<ManualRecommendation>,
        duration: Duration,
    ) -> DoctorReport {
        let generated_at_ms = now_ms();
        let id = format!(
            "dr-{generated_at_ms:x}-{:x}",
            REPORT_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let mut report = DoctorReport {
            id,
            generated_at_ms,
            duration_ms: duration.as_millis().min(u64::MAX as u128) as u64,
            score: 0,
            grade: doctor::DoctorGrade::Fair,
            checks,
            summary: doctor::DoctorSummary::default(),
            platform: std::env::consts::OS.to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            node_id: Some(self.node_id.clone()),
            network_name: Some(self.config.network_name.clone()),
            comparison: None,
            applied_action: None,
            manual_recommendations,
            note: "报告只在本机生成与保存，不会上传云端；不含 PSK、Token、私钥。\
                   无探测条件或无权限的项目会明确标注“未测量”，不以“通过”代替。"
                .into(),
        };
        report.recompute();
        report
    }

    fn collect_checks_and_advice(
        &self,
        config: &Config,
        facts: &PlatformFacts,
    ) -> (Vec<DoctorCheck>, Vec<ManualRecommendation>) {
        let stun = crate::punch_runtime::stun_status(&self.stun);
        let (nat_topo_check, topology) = nat_topology_check_with_kind(facts, &stun, config);
        let mut mtu_item = mtu_check(config, facts);
        if let Ok(node_id) = crate::config::parse_node_id(&self.node_id) {
            append_pmtu_evidence(&mut mtu_item, node_id);
        }
        let mut checks = vec![
            permission_check(facts),
            tun_check(facts),
            access_link_check(facts),
            address_check(config, facts),
            route_check(facts),
            ipv6_readiness_check(config, facts, topology),
            dns_check(config, facts),
            udp_check(&stun, config),
            nat_check(&stun),
            nat_topo_check,
            mtu_item,
            firewall_check(facts),
            live_path_check(config, &self.hooks),
            security_check(config, facts),
            clock_check(),
            inbound_address_check(config, &self.interface, &self.stun),
        ];
        checks.extend(proxy_flow_check(config));
        let manual = build_manual_recommendations(config, facts, &stun, topology, &checks);
        (checks, manual)
    }

    fn find_report(&self, report_id: &str) -> Result<DoctorReport, DoctorError> {
        let reports = self.history.list(MAX_HISTORY)?;
        reports
            .into_iter()
            .find(|r| r.id == report_id)
            .ok_or_else(|| DoctorError::NotFound(format!("体检报告不存在或已被清理: {report_id}")))
    }

    fn collect_facts(&self, config: &Config) -> PlatformFacts {
        let mut facts = platform::collect(&self.interface, &self.data_dir);
        facts.listen_port = config.listen.port();
        // 仅在非回环监听（真实运行节点）时发起有界局域网/公网只读探测，避免测试夹具触网或拖慢单测。
        // 并发跑网关 ping、UPnP IGD 与 PMTU 探测，把总耗时压到 ~2 秒内。
        if !config.listen.ip().is_loopback() {
            let gw_ip = facts.default_route.as_deref().and_then(parse_gateway_ip);
            let fw_enabled = facts.firewall.is_some();
            let listen_port = facts.listen_port;
            let (gw_rtt, igd_ip, fw_allowed, pmtu) = std::thread::scope(|s| {
                let h_gw = s.spawn(move || gw_ip.and_then(probe_gateway_ping));
                let h_igd = s.spawn(crate::portmap::probe_igd_external_ip);
                let h_fw = s.spawn(move || {
                    if fw_enabled {
                        crate::hostfw::is_udp_port_allowed(listen_port)
                    } else {
                        None
                    }
                });
                let h_pmtu = s.spawn(|| pick_pmtu_probe_target(config).and_then(probe_path_mtu));
                (
                    h_gw.join().ok().flatten(),
                    h_igd.join().ok().flatten(),
                    h_fw.join().ok().flatten(),
                    h_pmtu.join().ok().flatten(),
                )
            });
            facts.gateway_rtt = gw_rtt;
            facts.igd_external_ip = igd_ip;
            facts.firewall_port_allowed = fw_allowed;
            facts.pmtu_probe = pmtu;
        }
        facts
    }

    fn run_internal(&self) -> Result<DoctorReport, DoctorError> {
        let started = Instant::now();
        let config = self.current_config();
        let facts = self.collect_facts(&config);
        let (checks, manual) = self.collect_checks_and_advice(&config, &facts);
        let report = self.build_report(checks, manual, started.elapsed());
        self.history.save(&report)?;
        Ok(report)
    }

    /// 执行单个低风险动作；返回 `(requires_restart, new_revision)`。
    fn execute_low_risk_action(
        &self,
        action: &DoctorAction,
        expected_revision: Option<&str>,
    ) -> Result<(bool, Option<String>), DoctorError> {
        if action.risk != DoctorRisk::Low {
            return Err(DoctorError::Invalid(
                "该动作不是低风险项：必须先在配方预览 / WebUI 中确认".into(),
            ));
        }
        match action.kind {
            DoctorActionKind::ApplyPreset => {
                let preset_id = action
                    .preset_id
                    .clone()
                    .ok_or_else(|| DoctorError::Invalid("修复动作缺少目标配方".into()))?;
                let preset = presets::catalog_item(&preset_id)
                    .ok_or_else(|| DoctorError::NotFound(format!("未知配方: {preset_id}")))?;
                if preset.status != PresetStatus::Supported {
                    return Err(DoctorError::Invalid(format!(
                        "配方「{}」当前不可应用",
                        preset.name
                    )));
                }
                let snapshot = self.store.read().map_err(map_store_error)?;
                let expected = expected_revision.unwrap_or(snapshot.revision.as_str());
                if expected != snapshot.revision {
                    return Err(DoctorError::Conflict(format!(
                        "配置已被修改：期望 revision {expected}，当前为 {}",
                        snapshot.revision
                    )));
                }
                let preview = self
                    .store
                    .preview_preset(&preset_id)
                    .map_err(map_store_error)?;
                if !preview.valid {
                    return Err(DoctorError::Invalid(format!(
                        "配方校验失败：{}",
                        preview.errors.join("；")
                    )));
                }
                if preview.changes.is_empty() {
                    return Err(DoctorError::Invalid("目标状态已满足，无需再次修复".into()));
                }
                let applied = self
                    .store
                    .apply_preset(&preset_id, expected)
                    .map_err(map_store_error)?;
                Ok((applied.requires_restart, Some(applied.snapshot.revision)))
            }
            DoctorActionKind::UpdateSafeConfig => {
                let patch = action
                    .patch
                    .as_ref()
                    .ok_or_else(|| DoctorError::Invalid("配置优化动作缺少白名单补丁".into()))?;
                let snapshot = self.store.read().map_err(map_store_error)?;
                let expected = expected_revision.unwrap_or(snapshot.revision.as_str());
                if expected != snapshot.revision {
                    return Err(DoctorError::Conflict(format!(
                        "配置已被修改：期望 revision {expected}，当前为 {}",
                        snapshot.revision
                    )));
                }
                let (next_snapshot, requires_restart) = self
                    .store
                    .apply_doctor_patch(patch, expected)
                    .map_err(map_store_error)?;
                Ok((requires_restart, Some(next_snapshot.revision)))
            }
            DoctorActionKind::RuntimeAction => {
                let op = action
                    .runtime_op
                    .as_deref()
                    .ok_or_else(|| DoctorError::Invalid("运行态优化动作缺少操作标识".into()))?;
                match op {
                    "trigger-repunch" => {
                        if let Some(punch) = &self.hooks.punch {
                            punch
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .reset_non_direct_cooldowns();
                        }
                        if let Some(notify) = &self.hooks.repunch_notify {
                            notify.notify_one();
                            Ok((false, None))
                        } else {
                            Err(DoctorError::Unavailable(
                                "当前实例未接入打洞运行时，无法立即唤醒重打洞".into(),
                            ))
                        }
                    }
                    other => Err(DoctorError::Invalid(format!(
                        "未知的运行态优化动作: {other}"
                    ))),
                }
            }
        }
    }
}

impl DoctorBackend for LocalDoctor {
    fn run(&self) -> Result<DoctorReport, DoctorError> {
        self.run_internal()
    }

    fn latest(&self) -> Result<Option<DoctorReport>, DoctorError> {
        Ok(self.history.list(1)?.into_iter().next())
    }

    fn history(&self, limit: usize) -> Result<Vec<DoctorReport>, DoctorError> {
        self.history.list(limit.clamp(1, MAX_HISTORY))
    }

    fn apply_fix(&self, request: DoctorFixRequest) -> Result<DoctorFixResult, DoctorError> {
        let before = self.find_report(&request.report_id)?;
        let action = before
            .checks
            .iter()
            .flat_map(|check| check.actions.iter().cloned())
            .find(|action| action.id == request.action_id)
            .ok_or_else(|| {
                DoctorError::NotFound(format!("报告中没有修复动作: {}", request.action_id))
            })?;

        let (requires_restart, revision) =
            self.execute_low_risk_action(&action, request.expected_revision.as_deref())?;

        let started = Instant::now();
        let config = self.current_config();
        let facts = self.collect_facts(&config);
        let (checks, manual) = self.collect_checks_and_advice(&config, &facts);
        let mut after = self.build_report(checks, manual, started.elapsed());
        let comparison = doctor::compare(&before, &after);
        after.comparison = Some(comparison.clone());
        after.applied_action = Some(DoctorAppliedAction {
            action_id: action.id.clone(),
            label: action.label.clone(),
            applied_at_ms: now_ms(),
            requires_restart,
        });
        self.history.save(&after)?;

        let message = if requires_restart {
            format!(
                "已应用「{}」并自动复测；重启节点后生效，体检不会自动重启。",
                action.label
            )
        } else {
            format!("已应用「{}」并自动复测（立即生效）。", action.label)
        };
        Ok(DoctorFixResult {
            applied: true,
            action,
            report: after,
            comparison,
            requires_restart,
            revision,
            message,
        })
    }

    fn optimize(
        &self,
        request: DoctorOptimizeRequest,
    ) -> Result<DoctorOptimizeResult, DoctorError> {
        let before = self.find_report(&request.report_id)?;
        let mut seen = BTreeSet::new();
        let mut low_actions: Vec<DoctorAction> = Vec::new();
        for check in &before.checks {
            for action in &check.actions {
                if action.risk == DoctorRisk::Low && seen.insert(action.id.clone()) {
                    low_actions.push(action.clone());
                }
            }
        }
        if low_actions.is_empty() {
            return Err(DoctorError::Invalid(
                "当前报告没有可自动执行的低风险优化项".into(),
            ));
        }

        // 先校验期望 revision（若调用方显式指定），避免半途并发冲突。
        let mut current_revision = request.expected_revision.clone();
        if let Some(expected) = current_revision.as_deref() {
            let snap = self.store.read().map_err(map_store_error)?;
            if snap.revision != expected {
                return Err(DoctorError::Conflict(format!(
                    "配置已被修改：期望 revision {expected}，当前为 {}",
                    snap.revision
                )));
            }
        }

        let mut applied = Vec::new();
        let mut skipped = Vec::new();
        let mut requires_restart = false;
        for action in low_actions {
            match self.execute_low_risk_action(&action, current_revision.as_deref()) {
                Ok((restart, next_rev)) => {
                    requires_restart |= restart;
                    if next_rev.is_some() {
                        current_revision = next_rev;
                    }
                    applied.push(action);
                }
                Err(DoctorError::Conflict(msg)) => return Err(DoctorError::Conflict(msg)),
                Err(err) => {
                    skipped.push(format!("{}（{}）", action.label, err));
                }
            }
        }
        if applied.is_empty() {
            return Err(DoctorError::Invalid(format!(
                "没有可生效的低风险优化项：{}",
                skipped.join("；")
            )));
        }

        let started = Instant::now();
        let config = self.current_config();
        let facts = self.collect_facts(&config);
        let (checks, manual) = self.collect_checks_and_advice(&config, &facts);
        let mut after = self.build_report(checks, manual, started.elapsed());
        let comparison = doctor::compare(&before, &after);
        after.comparison = Some(comparison.clone());
        after.applied_action = Some(DoctorAppliedAction {
            action_id: "batch-optimize".into(),
            label: format!("一键优化（{} 项）", applied.len()),
            applied_at_ms: now_ms(),
            requires_restart,
        });
        self.history.save(&after)?;

        let message = if requires_restart {
            format!(
                "已完成 {} 项低风险优化并自动复测；部分配置需重启节点后生效（不会自动重启）。",
                applied.len()
            )
        } else {
            format!(
                "已完成 {} 项低风险优化并自动复测（立即生效）。",
                applied.len()
            )
        };
        Ok(DoctorOptimizeResult {
            applied,
            skipped,
            report: after,
            comparison,
            requires_restart,
            revision: current_revision,
            message,
        })
    }

    fn list_profiles(&self) -> Result<OptimizationProfileCatalog, DoctorError> {
        let config = self.current_config();
        let mut profiles = builtin_optimization_profiles();
        profiles.extend(self.opt_profiles.load()?);
        for item in &mut profiles {
            item.active = profile_matches_config(item, &config);
        }
        Ok(OptimizationProfileCatalog {
            profiles,
            current_patch: current_patch_of(&config),
        })
    }

    fn save_profile(
        &self,
        request: OptimizationProfileSaveRequest,
    ) -> Result<OptimizationProfile, DoctorError> {
        if !request.confirm {
            return Err(DoctorError::Invalid(
                "保存优化场景方案必须显式确认（confirm=true）".into(),
            ));
        }
        let name = request.name.trim();
        if name.is_empty() {
            return Err(DoctorError::Invalid("优化方案名称不能为空".into()));
        }
        if name.chars().count() > 64 {
            return Err(DoctorError::Invalid(
                "优化方案名称过长（最多 64 字符）".into(),
            ));
        }
        let config = self.current_config();
        let patch = request.patch.unwrap_or_else(|| current_patch_of(&config));
        validate_optimization_patch(&patch)?;
        if !patch_has_any_field(&patch) && !request.trigger_repunch {
            return Err(DoctorError::Invalid(
                "优化方案至少需要包含一项有效调优参数或重打洞动作".into(),
            ));
        }

        let mut custom = self.opt_profiles.load()?;
        if custom.len() >= MAX_OPTIMIZATION_PROFILES {
            return Err(DoctorError::Invalid(format!(
                "自定义优化方案已达上限（{MAX_OPTIMIZATION_PROFILES} 个），请先删除不用的方案"
            )));
        }
        let builtins = builtin_optimization_profiles();
        if builtins.iter().chain(custom.iter()).any(|p| p.name == name) {
            return Err(DoctorError::Conflict(format!(
                "已存在同名优化方案「{name}」，请换一个名称"
            )));
        }

        let now = now_ms();
        let id = format!(
            "opt-{now:x}-{:x}",
            PROFILE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let requires_restart = patch.listen_dual.is_some()
            || patch.port_mapping.is_some()
            || patch.mtu.is_some()
            || patch.path_hysteresis_ms.is_some()
            || patch.path_switch_cooldown_ms.is_some();
        let mut profile = OptimizationProfile {
            id,
            name: name.to_string(),
            description: request
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("用户保存的网络调优方案（白名单参数，不含任何凭据）。")
                .to_string(),
            scenario: request
                .scenario
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("自定义网络场景")
                .to_string(),
            kind: OptimizationProfileKind::Custom,
            risk: DoctorRisk::Low,
            patch: Some(patch),
            preset_id: None,
            trigger_repunch: request.trigger_repunch,
            requires_restart,
            active: false,
            created_at_ms: now,
            updated_at_ms: now,
            source_report_id: request
                .source_report_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        };
        profile.active = profile_matches_config(&profile, &config);
        custom.push(profile.clone());
        self.opt_profiles.save(&custom)?;
        Ok(profile)
    }

    fn delete_profile(&self, id: &str) -> Result<OptimizationProfileCatalog, DoctorError> {
        if !is_valid_opt_profile_id(id) {
            return Err(DoctorError::Invalid("优化方案 id 格式非法".into()));
        }
        if builtin_optimization_profiles().iter().any(|p| p.id == id) {
            return Err(DoctorError::Invalid("内置预设优化场景不允许删除".into()));
        }
        let mut custom = self.opt_profiles.load()?;
        let before_len = custom.len();
        custom.retain(|p| p.id != id);
        if custom.len() == before_len {
            return Err(DoctorError::NotFound(format!("优化方案不存在: {id}")));
        }
        self.opt_profiles.save(&custom)?;
        self.list_profiles()
    }

    fn apply_profile(
        &self,
        id: &str,
        request: OptimizationProfileApplyRequest,
    ) -> Result<OptimizationProfileApplyResult, DoctorError> {
        if !request.confirm {
            return Err(DoctorError::Invalid(
                "应用优化场景方案必须显式确认（confirm=true）".into(),
            ));
        }
        if !is_valid_opt_profile_id(id) {
            return Err(DoctorError::Invalid("优化方案 id 格式非法".into()));
        }
        let mut all = builtin_optimization_profiles();
        all.extend(self.opt_profiles.load()?);
        let mut profile = all
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| DoctorError::NotFound(format!("优化方案不存在: {id}")))?;

        let before = self.history.list(1)?.into_iter().next();
        let snapshot = self.store.read().map_err(map_store_error)?;
        let expected = request
            .expected_revision
            .as_deref()
            .unwrap_or(snapshot.revision.as_str());
        if expected != snapshot.revision {
            return Err(DoctorError::Conflict(format!(
                "配置已被修改：期望 revision {expected}，当前为 {}",
                snapshot.revision
            )));
        }

        let mut requires_restart = false;
        let mut next_revision = Some(snapshot.revision.clone());
        let mut already_satisfied = false;

        if let Some(preset_id) = profile.preset_id.as_deref() {
            let preview = self
                .store
                .preview_preset(preset_id)
                .map_err(map_store_error)?;
            if !preview.valid {
                return Err(DoctorError::Invalid(format!(
                    "方案校验失败：{}",
                    preview.errors.join("；")
                )));
            }
            if preview.changes.is_empty() {
                already_satisfied = true;
            } else {
                let applied = self
                    .store
                    .apply_preset(preset_id, expected)
                    .map_err(map_store_error)?;
                requires_restart = applied.requires_restart;
                next_revision = Some(applied.snapshot.revision);
            }
        } else if let Some(patch) = profile.patch.as_ref() {
            validate_optimization_patch(patch)?;
            let (next_snap, restart) = self
                .store
                .apply_doctor_patch(patch, expected)
                .map_err(map_store_error)?;
            requires_restart = restart;
            next_revision = Some(next_snap.revision);
        }

        if profile.trigger_repunch {
            if let Some(punch) = &self.hooks.punch {
                punch
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reset_non_direct_cooldowns();
            }
            if let Some(notify) = &self.hooks.repunch_notify {
                notify.notify_one();
            }
        }

        let started = Instant::now();
        let config = self.current_config();
        let facts = self.collect_facts(&config);
        let (checks, manual) = self.collect_checks_and_advice(&config, &facts);
        let mut after = self.build_report(checks, manual, started.elapsed());
        let comparison = before.as_ref().map(|prev| doctor::compare(prev, &after));
        after.comparison = comparison.clone();
        after.applied_action = Some(DoctorAppliedAction {
            action_id: format!("profile:{}", profile.id),
            label: format!("场景方案：{}", profile.name),
            applied_at_ms: now_ms(),
            requires_restart,
        });
        self.history.save(&after)?;
        profile.active = profile_matches_config(&profile, &config);

        let message = if already_satisfied {
            format!("当前配置已符合「{}」，已自动复测确认。", profile.name)
        } else if requires_restart {
            format!(
                "已应用优化方案「{}」并自动复测；部分配置需重启节点后生效（不会自动重启）。",
                profile.name
            )
        } else {
            format!("已应用优化方案「{}」并自动复测（立即生效）。", profile.name)
        };
        Ok(OptimizationProfileApplyResult {
            profile,
            report: after,
            comparison,
            requires_restart,
            revision: next_revision,
            message,
        })
    }
}

// ---------------------------------------------------------------------------
// 检查项（纯函数，便于单测）
// ---------------------------------------------------------------------------

fn proxy_flow_check(config: &Config) -> Option<DoctorCheck> {
    Some(DoctorCheck {
        id: "proxy-flow".into(),
        category: "transport".into(),
        title: "代理流转发".into(),
        severity: DoctorSeverity::Warning,
        summary: config.proxy_flow_warning()?.into(),
        evidence: vec![format!(
            "代理前缀：{} 个；DNS 出口：{}",
            config.tunnel_proxy_cidrs.len(),
            config.tunnel_dns_egress().as_str()
        )],
        suggestion: Some(
            "检查 tunnel_proxy_cidrs 和 tunnel_dns_egress；只在确认替代路径符合策略后调整。".into(),
        ),
        actions: Vec::new(),
    })
}

fn permission_check(facts: &PlatformFacts) -> DoctorCheck {
    let mut evidence = Vec::new();
    let (severity, summary, suggestion) = match facts.is_admin {
        Some(true) => {
            evidence.push("进程 uid=0（root）".to_string());
            (
                DoctorSeverity::Ok,
                "进程具备创建 TUN 与修改路由所需的权限".to_string(),
                None,
            )
        }
        Some(false) => {
            evidence.push("进程不是 root".to_string());
            (
                DoctorSeverity::Warning,
                "缺少创建 TUN / 修改路由所需的管理员权限".to_string(),
                Some("用 sudo 或系统服务方式启动节点，然后重新体检。".to_string()),
            )
        }
        None => {
            if facts.platform == "android" {
                evidence.push(
                    "平台：android（由系统 VpnService 授予虚拟网卡与路由权限，无需 root）"
                        .to_string(),
                );
                (
                    DoctorSeverity::Ok,
                    "Android VpnService 权限机制就绪".to_string(),
                    None,
                )
            } else {
                evidence.push(format!(
                    "平台：{}；管理员权限由 TUN 网卡存在性间接判断",
                    facts.platform
                ));
                (
                    DoctorSeverity::Ok,
                    "TUN 网卡已创建，权限检查通过".to_string(),
                    None,
                )
            }
        }
    };
    if let Some(name) = &facts.iface_name {
        evidence.push(format!("TUN 接口：{name}"));
    }
    DoctorCheck {
        id: "permission".into(),
        category: "system".into(),
        title: "系统权限".into(),
        severity,
        summary,
        evidence,
        suggestion,
        actions: Vec::new(),
    }
}

fn tun_check(facts: &PlatformFacts) -> DoctorCheck {
    let mut evidence = Vec::new();
    match (&facts.tun_available, &facts.tun_error) {
        (Some(true), _) => {
            if let Some(path) = &facts.tun_path {
                evidence.push(format!("设备：{path}，可读写"));
            }
            if facts.iface_present == Some(true) {
                evidence.push(format!(
                    "接口 {} 存在",
                    facts.iface_name.clone().unwrap_or_default()
                ));
            }
            DoctorCheck {
                id: "tun".into(),
                category: "system".into(),
                title: "虚拟网卡 / TUN".into(),
                severity: DoctorSeverity::Ok,
                summary: "TUN 设备与虚拟接口可用".into(),
                evidence,
                suggestion: None,
                actions: Vec::new(),
            }
        }
        (Some(false), Some(err)) => DoctorCheck {
            id: "tun".into(),
            category: "system".into(),
            title: "虚拟网卡 / TUN".into(),
            severity: DoctorSeverity::Error,
            summary: "TUN 设备不可用".into(),
            evidence: vec![err.clone()],
            suggestion: Some(if cfg!(windows) {
                "安装版请用离线安装包恢复 wintun.dll；便携版请确认 DLL 与节点二进制同目录且哈希正确，然后重启节点。".into()
            } else {
                "加载 tun 模块（modprobe tun）并确认 /dev/net/tun 存在，再重启节点。".into()
            }),
            actions: Vec::new(),
        },
        _ => DoctorCheck {
            id: "tun".into(),
            category: "system".into(),
            title: "虚拟网卡 / TUN".into(),
            severity: DoctorSeverity::Info,
            summary: "未取得 TUN 设备状态".into(),
            evidence,
            suggestion: Some("查看节点启动日志中的 TUN 配置记录。".into()),
            actions: Vec::new(),
        },
    }
}

/// K8（U-20）：入站地址自检 —— 宣告地址与内核实际出站源地址是否同一前缀。
///
/// 这是「对端连不上」最常见、也最容易被误判成「协议/PSK 问题」的原因：
/// 接口上挂着一个 Deprecated 或跨前缀的地址，宣告出去后对端往黑洞里打。
/// 判定只读本机信息（`UdpSocket::connect` 不发包），不改变任何配置。
fn inbound_address_check(
    config: &Config,
    interface: &str,
    stun: &crate::punch_runtime::StunStatusHandle,
) -> DoctorCheck {
    let snapshot = crate::network::host_network_snapshot();
    let advertised: Vec<IpAddr> = crate::network::reachable_interface_ips(&snapshot, interface, [])
        .into_iter()
        .collect();
    let peers: Vec<SocketAddr> = config.seeds.iter().map(|s| s.addr.socket()).collect();
    let sources = crate::selfcheck::outbound_sources(crate::selfcheck::route_probe_targets(peers));
    let stun_mapped = crate::punch_runtime::stun_status(stun)
        .mapped
        .as_deref()
        .and_then(|m| m.parse().ok());
    let report = crate::selfcheck::assess(&advertised, sources, stun_mapped);

    let mut evidence = vec![
        format!(
            "宣告地址: {}",
            if report.advertised.is_empty() {
                "-".to_string()
            } else {
                report.advertised.join(", ")
            }
        ),
        format!(
            "内核出站源地址: {}（UDP connect 路由查找，不发包）",
            report.outbound_source.as_deref().unwrap_or("-")
        ),
    ];
    if let Some(mapped) = report.stun_mapped.as_deref() {
        evidence.push(format!("STUN 反射地址: {mapped}"));
    }
    evidence.extend(report.warnings.iter().cloned());

    let (severity, suggestion) = match report.state.as_str() {
        "ok" => (DoctorSeverity::Ok, None),
        "unknown" => (
            DoctorSeverity::Info,
            Some("有对端/公网路由后重新体检即可判定".to_string()),
        ),
        _ => (
            DoctorSeverity::Warning,
            Some(
                "把不可用的地址从接口上去掉（Windows 见 netsh/Get-NetIPAddress 的 dadstate，Linux 见 ip -6 addr 的 deprecated 标记），或让节点只宣告与出站源地址同前缀的地址"
                    .to_string(),
            ),
        ),
    };

    DoctorCheck {
        id: "inbound-address-reachable".into(),
        category: "address".into(),
        title: "入站地址可达性".into(),
        severity,
        summary: match report.state.as_str() {
            "ok" => "宣告地址与内核出站源地址同前缀".to_string(),
            "unknown" => "缺少出站路由，暂无法判定".to_string(),
            _ => format!("发现 {} 个问题", report.warnings.len()),
        },
        evidence,
        suggestion,
        actions: Vec::new(),
    }
}

fn address_check(config: &Config, facts: &PlatformFacts) -> DoctorCheck {
    let Some(virtual_net) = config.virtual_ipv4 else {
        return DoctorCheck {
            id: "address-overlap".into(),
            category: "address".into(),
            title: "地址冲突".into(),
            severity: DoctorSeverity::Info,
            summary: "本节点没有配置虚拟 IPv4".into(),
            evidence: vec!["virtual_ipv4 未设置".into()],
            suggestion: None,
            actions: Vec::new(),
        };
    };
    if let Some(err) = &facts.local_ipv4_error {
        return DoctorCheck {
            id: "address-overlap".into(),
            category: "address".into(),
            title: "地址冲突".into(),
            severity: DoctorSeverity::Info,
            summary: "无法枚举本机地址，未下结论".into(),
            evidence: vec![err.clone()],
            suggestion: None,
            actions: Vec::new(),
        };
    }
    let own = virtual_net.addr();
    let mut conflicts = Vec::new();
    let mut scanned = 0usize;
    for ip in &facts.local_ipv4 {
        scanned += 1;
        if IpAddr::V4(*ip) == own {
            continue;
        }
        if virtual_net.contains(&IpAddr::V4(*ip)) {
            conflicts.push(ip.to_string());
        }
    }
    let mut evidence = vec![
        format!("虚拟网段：{virtual_net}"),
        format!("本机 IPv4 地址数：{scanned}"),
    ];
    if !conflicts.is_empty() {
        evidence.push(format!("同网段的本机地址：{}", conflicts.join("、")));
    }
    let severity = if conflicts.is_empty() {
        DoctorSeverity::Ok
    } else {
        DoctorSeverity::Warning
    };
    DoctorCheck {
        id: "address-overlap".into(),
        category: "address".into(),
        title: "地址冲突".into(),
        severity,
        summary: if conflicts.is_empty() {
            "虚拟网段与本机其它地址没有重叠".into()
        } else {
            format!("虚拟网段与本机 {} 个地址重叠", conflicts.len())
        },
        evidence,
        suggestion: (!conflicts.is_empty()).then(|| {
            "改用一个与物理网卡 / 其它 VPN 不重叠的虚拟网段，保存后重启节点。".to_string()
        }),
        actions: Vec::new(),
    }
}

fn route_check(facts: &PlatformFacts) -> DoctorCheck {
    match (&facts.default_route, &facts.default_route_error) {
        (Some(route), _) => DoctorCheck {
            id: "route-default".into(),
            category: "address".into(),
            title: "默认路由".into(),
            severity: DoctorSeverity::Ok,
            summary: "存在默认路由".into(),
            evidence: vec![route.clone()],
            suggestion: None,
            actions: Vec::new(),
        },
        (None, Some(err)) => DoctorCheck {
            id: "route-default".into(),
            category: "address".into(),
            title: "默认路由".into(),
            severity: DoctorSeverity::Info,
            summary: "无法读取默认路由".into(),
            evidence: vec![err.clone()],
            suggestion: None,
            actions: Vec::new(),
        },
        _ => DoctorCheck {
            id: "route-default".into(),
            category: "address".into(),
            title: "默认路由".into(),
            severity: DoctorSeverity::Warning,
            summary: "没有找到默认路由".into(),
            evidence: vec!["本机路由表没有 0.0.0.0/0 条目".into()],
            suggestion: Some("检查物理网卡与网关配置；没有默认路由时无法连接公网 Seed。".into()),
            actions: Vec::new(),
        },
    }
}

fn dns_check(config: &Config, facts: &PlatformFacts) -> DoctorCheck {
    let mut targets: Vec<(String, u16)> = Vec::new();
    let mut seen = BTreeSet::new();
    // Seed 的 UDP 地址是 SocketAddr（不含主机名）；可能含主机名的是 WSS 端点与控制面。
    for seed in &config.seeds {
        if let Some(url) = &seed.ws {
            if let Some((host, port)) = host_port_from_url(url) {
                if host.parse::<IpAddr>().is_err() && seen.insert(host.clone()) {
                    targets.push((host, port));
                }
            }
        }
    }
    if let Some(endpoint) = &config.control_endpoint {
        if let Some(host) = endpoint_host(endpoint) {
            if host.parse::<IpAddr>().is_err() && seen.insert(host.clone()) {
                targets.push((host, 80));
            }
        }
    }

    let mut evidence = Vec::new();
    if let Some(count) = facts.nameservers {
        evidence.push(format!("系统 resolver nameserver 条目：{count}"));
    }
    if targets.is_empty() {
        evidence.push("seed / 控制面没有使用主机名（全部为 IP 直连）".into());
        return DoctorCheck {
            id: "dns".into(),
            category: "connectivity".into(),
            title: "DNS 解析".into(),
            severity: DoctorSeverity::Info,
            summary: "没有需要解析的主机名，未执行 DNS 探测".into(),
            evidence,
            suggestion: None,
            actions: Vec::new(),
        };
    }

    let mut ok = 0usize;
    let mut failed = 0usize;
    for (host, port) in &targets {
        match resolve_with_timeout(host, *port, DNS_TIMEOUT) {
            Ok((addrs, elapsed_ms)) => {
                ok += 1;
                evidence.push(format!(
                    "{host}:{port} → {}（{elapsed_ms} ms）",
                    addrs
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("、")
                ));
            }
            Err(err) => {
                failed += 1;
                evidence.push(format!("{host}:{port} 解析失败：{err}"));
            }
        }
    }
    let severity = if failed == 0 {
        DoctorSeverity::Ok
    } else if ok == 0 {
        DoctorSeverity::Error
    } else {
        DoctorSeverity::Warning
    };
    DoctorCheck {
        id: "dns".into(),
        category: "connectivity".into(),
        title: "DNS 解析".into(),
        severity,
        summary: if failed == 0 {
            format!("{ok} 个主机名全部解析成功")
        } else if ok == 0 {
            "所有主机名解析失败".to_string()
        } else {
            format!("{ok} 个成功、{failed} 个失败")
        },
        evidence,
        suggestion: (failed > 0).then(|| {
            "检查系统 DNS / 代理设置；也可以把 seed 改成 IP 地址规避解析问题。".to_string()
        }),
        actions: Vec::new(),
    }
}

fn udp_check(stun: &crate::punch_runtime::StunProbeStatus, config: &Config) -> DoctorCheck {
    let servers = config.stun_servers.len();
    match stun.state {
        "done" if stun.servers_ok > 0 => DoctorCheck {
            id: "udp-outbound".into(),
            category: "transport".into(),
            title: "UDP 出站".into(),
            severity: DoctorSeverity::Ok,
            summary: format!(
                "STUN 回包 {}/{}：UDP 出站可用",
                stun.servers_ok, stun.servers_total
            ),
            evidence: vec![
                format!("配置 STUN 服务器：{servers} 个"),
                format!(
                    "有效回包 {} / 解析成功 {}，耗时 {} ms",
                    stun.servers_ok, stun.servers_total, stun.elapsed_ms
                ),
            ],
            suggestion: None,
            actions: Vec::new(),
        },
        "done" | "failed" => DoctorCheck {
            id: "udp-outbound".into(),
            category: "transport".into(),
            title: "UDP 出站".into(),
            severity: DoctorSeverity::Warning,
            summary: "所有 STUN 探测都没有回包，UDP 出站可能受限".into(),
            evidence: {
                let mut v = vec![format!(
                    "有效回包 {} / 解析成功 {}，耗时 {} ms",
                    stun.servers_ok, stun.servers_total, stun.elapsed_ms
                )];
                if let Some(err) = &stun.error {
                    v.push(format!("探测错误：{err}"));
                }
                v.push("结论仅覆盖到 STUN 端点；TCP 是否可用需另行判断".into());
                v
            },
            suggestion: Some(
                "换一个网络或允许 UDP 出站；严格 NAT / 防火墙环境下需要中继兜底。".into(),
            ),
            actions: Vec::new(),
        },
        "running" => DoctorCheck {
            id: "udp-outbound".into(),
            category: "transport".into(),
            title: "UDP 出站".into(),
            severity: DoctorSeverity::Info,
            summary: "STUN 探测仍在进行".into(),
            evidence: vec![format!("已配置 {servers} 个 STUN 服务器")],
            suggestion: Some("几秒后重新体检。".into()),
            actions: Vec::new(),
        },
        _ => DoctorCheck {
            id: "udp-outbound".into(),
            category: "transport".into(),
            title: "UDP 出站".into(),
            severity: DoctorSeverity::Info,
            summary: "STUN 服务器池为空，未做 UDP 出站探测".into(),
            evidence: vec!["stun_servers = []，主动探测已关闭".into()],
            suggestion: Some("在配置中启用 STUN 服务器后重新体检。".into()),
            actions: vec![DoctorAction {
                id: "restore-default-stun".into(),
                label: "恢复默认公共 STUN 池".into(),
                description: "启用内置 5 路双栈 STUN 服务器以准确测量 NAT 类型并提高打洞成功率；可回滚，重启后生效。".into(),
                risk: DoctorRisk::Low,
                kind: DoctorActionKind::UpdateSafeConfig,
                preset_id: None,
                patch: Some(DoctorConfigPatch {
                    restore_default_stun: true,
                    ..Default::default()
                }),
                runtime_op: None,
                requires_restart: true,
            }],
        },
    }
}

fn nat_check(stun: &crate::punch_runtime::StunProbeStatus) -> DoctorCheck {
    let Some(nat) = &stun.nat_type else {
        let (severity, summary) = match stun.state {
            "failed" => (DoctorSeverity::Warning, "STUN 探测失败，未判定 NAT 类型"),
            "running" => (DoctorSeverity::Info, "STUN 探测进行中"),
            _ => (DoctorSeverity::Info, "未启用主动探测，未判定 NAT 类型"),
        };
        return DoctorCheck {
            id: "nat-type".into(),
            category: "nat".into(),
            title: "NAT 类型".into(),
            severity,
            summary: summary.into(),
            evidence: vec![format!("探测状态：{}", stun.state)],
            suggestion: (stun.state == "failed")
                .then(|| "检查 UDP 出站与 STUN 端口；无法判定时按“需要中继”保守处理。".to_string()),
            actions: Vec::new(),
        };
    };
    let lower = nat.to_ascii_lowercase();
    if lower.contains("unknown") {
        // `Unknown` 是探测给出的**未判定**结论，绝不能说成“适合直连”。
        let mut evidence = vec![format!("实测 NAT 类型：{nat}")];
        if let Some(confidence) = &stun.confidence {
            evidence.push(format!("置信度：{confidence}"));
        }
        if let Some(mapping) = &stun.mapping {
            evidence.push(format!("映射行为：{mapping}"));
        }
        evidence.push(format!(
            "有效回包 {} / 解析成功 {}",
            stun.servers_ok, stun.servers_total
        ));
        return DoctorCheck {
            id: "nat-type".into(),
            category: "nat".into(),
            title: "NAT 类型".into(),
            severity: DoctorSeverity::Info,
            summary: "未能判定 NAT 类型（探测证据不足）".into(),
            evidence,
            suggestion: Some("按“可能需要中继”保守处理：不要仅凭未知 NAT 关闭中继兜底。".into()),
            actions: Vec::new(),
        };
    }
    let severity = if lower.contains("nat4") || lower.contains("symmetric") {
        DoctorSeverity::Warning
    } else if lower.contains("nat3") || lower.contains("nat2") {
        DoctorSeverity::Info
    } else {
        DoctorSeverity::Ok
    };
    let summary = if severity == DoctorSeverity::Warning {
        format!("{nat}：直连打洞困难，建议中继兜底")
    } else if severity == DoctorSeverity::Info {
        format!("{nat}：部分场景可打洞，建议保留中继")
    } else {
        format!("{nat}：适合直连 / 打洞")
    };
    let mut evidence = vec![format!("实测 NAT 类型：{nat}")];
    if let Some(confidence) = &stun.confidence {
        evidence.push(format!("置信度：{confidence}"));
    }
    if let Some(mapping) = &stun.mapping {
        evidence.push(format!("映射行为：{mapping}"));
    }
    if let Some(filtering) = &stun.filtering {
        evidence.push(format!("过滤行为：{filtering}"));
    }
    if let Some(mapped) = &stun.mapped {
        if !mapped.trim().is_empty() && mapped.trim() != "-" {
            evidence.push(format!("反射地址：{mapped}"));
        }
    }
    // U-10：`mapped` 为空有两种完全不同的原因，必须分开写：
    //   0 个变体 = 没有可用映射（探测失败/被丢）；>1 个变体 = NAT 按目的分端口（APDM）。
    if stun.mapped_variants > 1 {
        evidence.push(format!(
            "反射地址不唯一（{} 个不同映射，地址/端口相关映射 APDM）：{}",
            stun.mapped_variants,
            stun.observed.join("；")
        ));
    } else if stun.mapped_variants == 0 && !stun.observed.is_empty() {
        evidence.push(format!(
            "无可用反射地址，逐台观测：{}",
            stun.observed.join("；")
        ));
    }
    DoctorCheck {
        id: "nat-type".into(),
        category: "nat".into(),
        title: "NAT 类型".into(),
        severity,
        summary,
        evidence,
        suggestion: (severity != DoctorSeverity::Ok)
            .then(|| "对称 / 受限 NAT 下优先保留中继路径；不要仅凭 NAT 类型关闭中继。".to_string()),
        actions: Vec::new(),
    }
}

fn append_pmtu_evidence(check: &mut DoctorCheck, node_id: mobihop_proto::NodeId) {
    let Some(pmtu) = crate::pmtu_runtime::status_for(node_id) else {
        return;
    };
    check.evidence.push(format!(
        "DPLPMTUD：探测{} · MSS钳制{} · 对端 {} 个 · PTB回注 {} · MSS改写 {} · 黑洞回退 {} · EMSGSIZE {}",
        if pmtu.probe_enabled { "开启" } else { "关闭" },
        if pmtu.mss_clamp_enabled { "开启" } else { "关闭" },
        pmtu.peers.len(),
        pmtu.ptb_injected,
        pmtu.mss_clamped,
        pmtu.blackhole_fallbacks,
        pmtu.emsgsize_fallbacks,
    ));
    for peer in pmtu.peers.iter().take(8) {
        check.evidence.push(format!(
            "  - 对端 {} ({}/{}): 有效 MTU {} B · 状态 {}{}",
            peer.peer,
            peer.path_kind,
            peer.addr_family,
            peer.effective_mtu,
            peer.state,
            peer.upper_bound
                .map(|ub| format!(" · 上界 {ub} B"))
                .unwrap_or_default()
        ));
    }
}

fn mtu_check(config: &Config, facts: &PlatformFacts) -> DoctorCheck {
    let mtu = config.mtu;
    let mut evidence = vec![format!("配置 mtu = {mtu}")];
    // 只有**接口 MTU 低于配置**才会真的丢大包；接口更大时由数据面按配置分片，
    // 不属于故障。Windows 的 Wintun 接口 MTU 常显示 65535，因此不能据此报错。
    let iface_below = match facts.iface_mtu {
        Some(iface) if iface > 0 && iface < u32::from(mtu) => {
            evidence.push(format!("TUN 接口 mtu = {iface}（读取系统接口信息）"));
            Some(iface)
        }
        Some(iface) if iface == u32::from(mtu) => {
            evidence.push(format!("TUN 接口 mtu = {iface}（与配置一致）"));
            None
        }
        Some(iface) => {
            evidence.push(format!(
                "TUN 接口 mtu = {iface}（高于配置，由数据面按配置分片）"
            ));
            None
        }
        None => {
            evidence.push("未读取到 TUN 接口 mtu（只看配置值）".into());
            None
        }
    };
    let mut pmtu_action_mtu: Option<u16> = None;
    if let Some(pmtu) = &facts.pmtu_probe {
        evidence.push(format!(
            "实测路径 MTU ≥ {} B（探测目标 {}，建议隧道 MTU ≤ {}）",
            pmtu.path_mtu, pmtu.target, pmtu.recommended_tunnel_mtu
        ));
        if mtu > pmtu.recommended_tunnel_mtu {
            pmtu_action_mtu = Some(pmtu.recommended_tunnel_mtu);
        }
    } else {
        evidence.push("未做路径 MTU / 分片探测（缺少可达公网探测目标或目标禁 ping）".into());
    }

    let (severity, summary, suggestion) = if mtu < MIN_MTU {
        (
            DoctorSeverity::Warning,
            format!("隧道 MTU {mtu} 低于 IPv6 最小 {MIN_MTU}"),
            Some("应用「弱网 MTU 兼容」把 MTU 调整到 1380，或按链路能力手工设置。".to_string()),
        )
    } else if let Some(iface) = iface_below {
        (
            DoctorSeverity::Warning,
            format!("TUN 接口 MTU {iface} 低于配置 {mtu}，大包会被丢弃"),
            Some(
                "重启节点让配置生效；若接口仍更低，检查是否有其他程序修改了接口 MTU。".to_string(),
            ),
        )
    } else if let Some(rec) = pmtu_action_mtu {
        (
            DoctorSeverity::Warning,
            format!("配置 MTU {mtu} 高于实测安全阈值 {rec}，大包可能触发分片黑洞"),
            Some(format!(
                "一键将隧道 MTU 调整为实测安全值 {rec}，减少大文件传输卡顿或偶发断连。"
            )),
        )
    } else {
        (
            DoctorSeverity::Ok,
            format!("隧道 MTU {mtu} 在合理范围内"),
            None,
        )
    };
    // 只有检测到问题才给低风险修复；正常范围不主动推销变更。
    let actions = if let Some(rec) = pmtu_action_mtu {
        vec![DoctorAction {
            id: format!("mtu-pmtu-{rec}"),
            label: format!("按实测 PMTU 调整隧道 MTU 为 {rec}"),
            description: format!(
                "将隧道 MTU 设为实测安全值 {rec}，规避路径分片黑洞；可回滚，重启后生效。"
            ),
            risk: DoctorRisk::Low,
            kind: DoctorActionKind::UpdateSafeConfig,
            preset_id: None,
            patch: Some(DoctorConfigPatch {
                mtu: Some(rec),
                ..Default::default()
            }),
            runtime_op: None,
            requires_restart: true,
        }]
    } else if severity != DoctorSeverity::Ok && mtu != RECOMMENDED_MTU {
        vec![DoctorAction {
            id: "mtu-1380".into(),
            label: "应用弱网 MTU 1380".into(),
            description:
                "把隧道 MTU 调整为 1380，减少大包丢包；会保存上一版快照，可回滚，重启后生效。"
                    .into(),
            risk: DoctorRisk::Low,
            kind: DoctorActionKind::ApplyPreset,
            preset_id: Some("weak-network".into()),
            patch: None,
            runtime_op: None,
            requires_restart: true,
        }]
    } else {
        Vec::new()
    };
    DoctorCheck {
        id: "mtu".into(),
        category: "quality".into(),
        title: "MTU".into(),
        severity,
        summary,
        evidence,
        suggestion,
        actions,
    }
}

fn firewall_check(facts: &PlatformFacts) -> DoctorCheck {
    if let Some(err) = &facts.firewall_error {
        return DoctorCheck {
            id: "firewall".into(),
            category: "transport".into(),
            title: "防火墙".into(),
            severity: DoctorSeverity::Info,
            summary: "无法读取本机防火墙状态".into(),
            evidence: vec![err.clone()],
            suggestion: None,
            actions: Vec::new(),
        };
    }
    match &facts.firewall {
        Some(desc) => match facts.firewall_port_allowed {
            Some(true) => DoctorCheck {
                id: "firewall".into(),
                category: "transport".into(),
                title: "防火墙".into(),
                severity: DoctorSeverity::Ok,
                summary: format!("本机防火墙已放行 UDP 监听端口 {}", facts.listen_port),
                evidence: vec![
                    desc.clone(),
                    format!("已核验存在入站 UDP {} 放行规则", facts.listen_port),
                ],
                suggestion: None,
                actions: Vec::new(),
            },
            Some(false) => DoctorCheck {
                id: "firewall".into(),
                category: "transport".into(),
                title: "防火墙".into(),
                severity: DoctorSeverity::Warning,
                summary: format!(
                    "本机防火墙已启用，且未检测到 UDP {} 入站放行规则",
                    facts.listen_port
                ),
                evidence: vec![
                    desc.clone(),
                    format!("未在现有放行规则中找到 UDP {} 入站条目", facts.listen_port),
                ],
                suggestion: Some(format!(
                    "按下方人工优化建议放行 UDP {} 入站端口，否则对端公网直连包会被本机防火墙静默丢弃。",
                    facts.listen_port
                )),
                actions: Vec::new(),
            },
            None => DoctorCheck {
                id: "firewall".into(),
                category: "transport".into(),
                title: "防火墙".into(),
                severity: DoctorSeverity::Info,
                summary: "本机防火墙已启用，可能影响入站直连".into(),
                evidence: vec![
                    desc.clone(),
                    "只检测防火墙是否启用，未能读取放行规则".into(),
                ],
                suggestion: Some(format!(
                    "如果直连不通，为节点 UDP 监听端口（{}）添加放行规则；不会自动修改防火墙。",
                    facts.listen_port
                )),
                actions: Vec::new(),
            },
        },
        None => DoctorCheck {
            id: "firewall".into(),
            category: "transport".into(),
            title: "防火墙".into(),
            severity: DoctorSeverity::Ok,
            summary: "未检测到已启用的本机防火墙".into(),
            evidence: vec!["只检查常见防火墙（firewalld / ufw / Windows 防火墙）".into()],
            suggestion: None,
            actions: Vec::new(),
        },
    }
}

fn security_check(config: &Config, facts: &PlatformFacts) -> DoctorCheck {
    let mut problems = Vec::new();
    let mut evidence = Vec::new();
    if let Some(mode) = facts.token_mode {
        evidence.push(format!("控制 API Token 文件权限：{mode:o}"));
        if mode & 0o077 != 0 {
            problems.push("控制 API Token 文件对组 / 其他用户可读".to_string());
        }
    } else if let Some(acl) = &facts.token_acl {
        evidence.push(acl.summary.clone());
        problems.extend(acl.issues.iter().cloned());
    }
    if config.acl_require_default_deny == Some(false) {
        problems.push("ACL 未要求默认拒绝".to_string());
    }
    if config.agent_read_only_commands == Some(false) {
        problems.push("智能体命令未限制为只读".to_string());
    }
    if config.agent_allowed_callers.is_empty() {
        evidence.push("远端智能体调用白名单为空（默认拒绝所有远端调用）".into());
    } else {
        evidence.push(format!(
            "远端智能体调用白名单：{} 个来源",
            config.agent_allowed_callers.len()
        ));
    }
    if config.acl_require_default_deny == Some(true) {
        evidence.push("ACL 默认拒绝已开启".into());
    }
    if config.agent_read_only_commands == Some(true) {
        evidence.push("智能体命令只读已开启".into());
    }
    let severity = if problems.is_empty() {
        DoctorSeverity::Ok
    } else {
        DoctorSeverity::Warning
    };
    DoctorCheck {
        id: "security-posture".into(),
        category: "security".into(),
        title: "安全基线".into(),
        severity,
        summary: if problems.is_empty() {
            "Token 权限与智能体 / ACL 基线检查通过".into()
        } else {
            problems.join("；")
        },
        evidence,
        suggestion: (!problems.is_empty()).then(|| {
            "在快速面板预览并应用「安全加固」；它属于中等风险动作，不在体检页自动执行。".to_string()
        }),
        actions: Vec::new(),
    }
}

/// P1-4：NAT 拓扑分类（纯函数，便于单测）。
///
/// 判定依据是**三条独立证据**的交叉，不是单看一个地址：
/// - `local`  ：本机网卡地址（`ipconfig` / `getifaddrs`）；
/// - `gateway`：默认路由的下一跳（`route print` / `ip route`）；
/// - `mapped` ：STUN 反射地址（对端眼里的我）。
///
/// 关键区分（决定「端口映射还有没有救」）：
/// - **CGNAT（运营商级 NAT）**：本机或网关落在 RFC 6598 `100.64.0.0/10`，
///   或反射地址是 CGNAT 段 —— 运营商在 NAT，**用户在自己设备上做任何端口映射
///   都不会有效**，唯一出路是 IPv6 / 申请公网 IP / 用中继。
/// - **双层 NAT**：本机是私网、网关也是私网、但反射地址是**公网** —— 家里
///   光猫 + 路由器叠了两层，端口映射**做在内层路由器上还有救**（需在两层都放行）。
/// - **单层 NAT**：网关是公网地址（或本机直连公网）—— 端口映射通常有效。
/// - **未判定**：证据不足（缺网关 / 缺反射地址）—— **不许猜成「没问题」**。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatTopology {
    /// 运营商级 NAT（RFC 6598）：端口映射无解，只能换出路。
    Cgnat,
    /// 双层 NAT：内层映射有救，需两层都放行。
    DoubleNat,
    /// 单层 NAT：端口映射通常有效。
    SingleNat,
    /// 证据不足，不下结论。
    Unknown,
}

impl NatTopology {
    /// 面向用户的一句话结论（不含动作建议，动作在 [`NatTopology::guidance`]）。
    pub fn summary(self) -> &'static str {
        match self {
            NatTopology::Cgnat => "运营商级 NAT（CGNAT）：本机端口映射不会生效",
            NatTopology::DoubleNat => "双层 NAT：端口映射需在两层设备上都放行",
            NatTopology::SingleNat => "单层 NAT：端口映射通常可生效",
            NatTopology::Unknown => "NAT 层数未判定（证据不足）",
        }
    }

    /// 可执行出路（**必须可行动**，不能只说「有问题」）。
    pub fn guidance(self) -> &'static str {
        match self {
            NatTopology::Cgnat => {
                "运营商在 NAT，端口映射无解。三条出路，按可行性排序：\
                 ① 用 IPv6（本机有全局 IPv6 地址时，对端可直接连，无需映射）；\
                 ② 向运营商申请公网 IP（把光猫改桥接或要求取消 CGNAT）；\
                 ③ 用中继（盲中继 / 自建中继），接受带宽与延迟代价。"
            }
            NatTopology::DoubleNat => {
                "家里有两层 NAT（常见：光猫 + 路由器）。两条出路：\
                 ① 在**两层**设备上都为同一端口做映射（内层路由器 + 光猫）；\
                 ② 把光猫改桥接，让路由器直接拿公网 IP（只留一层）。\
                 否则端口映射做在内层也到不了公网。"
            }
            NatTopology::SingleNat => {
                "只有一层 NAT：开启端口映射（UPnP / NAT-PMP / PCP）通常即可让对端直连；\
                 路由器不支持自动协商时手动映射本机监听端口。"
            }
            NatTopology::Unknown => {
                "证据不足，不下结论。请先确认 STUN 探测已完成、默认路由存在；\
                 在此之前按「可能需要中继」保守处理，不要仅凭未知就关闭中继兜底。"
            }
        }
    }

    /// 是否值得尝试端口映射（决定建议的措辞，不决定是否执行）。
    pub fn port_mapping_worth_trying(self) -> bool {
        matches!(self, NatTopology::SingleNat | NatTopology::DoubleNat)
    }
}

/// P1-4：把三条证据交叉成 NAT 拓扑（纯函数）。
///
/// `local` / `gateway` / `mapped` 都可能是 `None`（采集失败），此时只降级为
/// [`NatTopology::Unknown`]，**绝不**乐观判成单层 NAT。
pub fn classify_nat_topology(
    local: Option<std::net::IpAddr>,
    gateway: Option<std::net::IpAddr>,
    mapped: Option<std::net::IpAddr>,
) -> NatTopology {
    // ① CGNAT 优先：只要任一环落在 RFC 6598 段，端口映射就无解。
    //    （本机/网关在 CGNAT 段 = 运营商在 NAT；反射地址在 CGNAT 段同理。）
    let any_cgnat = [local, gateway, mapped]
        .into_iter()
        .flatten()
        .any(crate::portmap::is_cgnat);
    if any_cgnat {
        return NatTopology::Cgnat;
    }
    // ② 双层：本机私网 + 网关私网 + 反射地址是**公网**。
    let is_private = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V4(v) => v.is_private(),
        std::net::IpAddr::V6(v) => v.is_unique_local(),
    };
    match (local, gateway, mapped) {
        (Some(l), Some(g), Some(m)) if is_private(l) && is_private(g) => {
            if crate::portmap::is_public_ip(m) {
                NatTopology::DoubleNat
            } else {
                // 反射地址也不是公网 ⇒ 还在更深的私网里，端口映射同样无解，
                // 但没有 CGNAT 证据，不能说成 CGNAT。
                NatTopology::Unknown
            }
        }
        // ③ 单层：网关本身就是公网地址（本机直连公网 / 路由器已拿公网 IP）。
        (Some(_), Some(g), _) if crate::portmap::is_public_ip(g) => NatTopology::SingleNat,
        // 本机就是公网地址（无 NAT）。
        (Some(l), _, _) if crate::portmap::is_public_ip(l) => NatTopology::SingleNat,
        // 其余（缺网关 / 缺反射 / 组合无法判定）一律 Unknown，不猜。
        _ => NatTopology::Unknown,
    }
}

/// P1-4 增强：融合 UPnP IGD 外网 IP 的精准 NAT 层数判定（纯函数，便于单测）。
///
/// 当路由器开启 UPnP IGD 并返回外网 IP（`igd_wan_ip`）时，可消除“家用单层路由器 LAN 网关本身也是
/// 192.168.x.x”造成的误判：
/// - 任一地址落入 RFC 6598 `100.64.0.0/10` ⇒ 实锤 [`NatTopology::Cgnat`]；
/// - `igd_wan_ip` 为公网单播（且与 STUN 反射同公网或 STUN 未出结果）⇒ 实锤 [`NatTopology::SingleNat`]；
/// - `igd_wan_ip` 为私网地址而 STUN 反射为公网 ⇒ 实锤 [`NatTopology::DoubleNat`]（光猫路由 + 二级路由）；
/// - 无 `igd_wan_ip` 时回退到保守的 [`classify_nat_topology`]。
pub fn classify_nat_topology_with_igd(
    local: Option<std::net::IpAddr>,
    gateway: Option<std::net::IpAddr>,
    mapped: Option<std::net::IpAddr>,
    igd_wan_ip: Option<Ipv4Addr>,
) -> NatTopology {
    if let Some(wan) = igd_wan_ip {
        let wan_ip = IpAddr::V4(wan);
        if crate::portmap::is_cgnat(wan_ip)
            || [local, gateway, mapped]
                .into_iter()
                .flatten()
                .any(crate::portmap::is_cgnat)
        {
            return NatTopology::Cgnat;
        }
        if crate::portmap::is_public_ip(wan_ip) {
            return NatTopology::SingleNat;
        }
        if wan.is_private() {
            if mapped.is_none() || mapped.is_some_and(crate::portmap::is_public_ip) {
                return NatTopology::DoubleNat;
            }
            return NatTopology::Unknown;
        }
    }
    classify_nat_topology(local, gateway, mapped)
}

/// P1-4：NAT 层数 / CGNAT 检查（与 [`nat_check`] 互补：一个看 NAT 行为，一个看层数）。
fn nat_topology_check_with_kind(
    facts: &PlatformFacts,
    stun: &crate::punch_runtime::StunProbeStatus,
    config: &Config,
) -> (DoctorCheck, NatTopology) {
    // 默认路由形如 `0.0.0.0 -> 192.168.1.1` / `default via 192.168.1.1 dev eth0`；
    // 解析失败就当没有网关（Unknown），不猜。
    let gateway = facts.default_route.as_deref().and_then(parse_gateway_ip);
    // 优先使用默认路由出口物理网卡上的 IPv4（避免 Tailscale/EasyTier 等第三方虚拟网卡的
    // 100.64.0.0/10 劫持 NAT 拓扑判定）；取不到时再回退到非本节点虚拟网段的本机 IPv4。
    let virtual_net = config.virtual_ipv4;
    let local = facts
        .uplink_ipv4
        .map(std::net::IpAddr::V4)
        .filter(|ip| !virtual_net.is_some_and(|net| net.contains(ip)))
        .or_else(|| {
            facts
                .local_ipv4
                .iter()
                .map(|ip| std::net::IpAddr::V4(*ip))
                .find(|ip| !virtual_net.is_some_and(|net| net.contains(ip)))
        });
    let mapped = stun
        .mapped
        .as_deref()
        .and_then(parse_host_ip)
        .filter(|_| stun.state == "done");

    let topology = classify_nat_topology_with_igd(local, gateway, mapped, facts.igd_external_ip);

    let mut evidence = Vec::new();
    evidence.push(match local {
        Some(ip) => format!("本机地址：{ip}"),
        None => "本机地址：未采集到".into(),
    });
    evidence.push(match gateway {
        Some(ip) => format!("默认网关：{ip}"),
        None => "默认网关：未采集到（无法判定层数）".into(),
    });
    evidence.push(match facts.igd_external_ip {
        Some(ip) => format!("路由器 UPnP WAN 地址：{ip}"),
        None => "路由器 UPnP IGD：未发现（路由器可能关闭 UPnP 或跳过主动探测）".into(),
    });
    evidence.push(match mapped {
        Some(ip) => format!("STUN 反射地址：{ip}"),
        None => format!("STUN 反射地址：不可用（探测状态 {}）", stun.state),
    });
    evidence.push(match config.port_mapping.as_deref() {
        Some(v) if v != "off" => format!("端口映射：{v}（已启用）"),
        _ => "端口映射：off（未启用）".into(),
    });

    let (severity, suggestion) = match topology {
        NatTopology::Cgnat => (
            DoctorSeverity::Warning,
            Some(topology.guidance().to_string()),
        ),
        NatTopology::DoubleNat => (
            DoctorSeverity::Warning,
            Some(topology.guidance().to_string()),
        ),
        NatTopology::SingleNat => (DoctorSeverity::Ok, Some(topology.guidance().to_string())),
        NatTopology::Unknown => (DoctorSeverity::Info, Some(topology.guidance().to_string())),
    };

    // CGNAT 下「开启端口映射」是有害建议（做了也没用，还扩大攻击面）——
    // 明确说出来，并给出低风险关闭动作；真单层 NAT 且检测到 UPnP 时，给出低风险开启 auto 动作。
    let mut actions = Vec::new();
    let pm_enabled = config
        .port_mapping
        .as_deref()
        .is_some_and(|v| v != "off" && !v.is_empty());
    let suggestion = match (topology, pm_enabled) {
        (NatTopology::Cgnat, true) => {
            actions.push(DoctorAction {
                id: "disable-port-mapping-cgnat".into(),
                label: "关闭无效端口映射（CGNAT）".into(),
                description: "运营商级 NAT 下端口映射无法生效；关闭可避免无效探测并收窄攻击面，可回滚，重启后生效。".into(),
                risk: DoctorRisk::Low,
                kind: DoctorActionKind::UpdateSafeConfig,
                preset_id: None,
                patch: Some(DoctorConfigPatch {
                    port_mapping: Some("off".into()),
                    ..Default::default()
                }),
                runtime_op: None,
                requires_restart: true,
            });
            Some(format!(
                "当前已启用端口映射（{}），但本机处于运营商级 NAT —— \
                 映射不会生效，且会扩大攻击面。建议关闭端口映射，改走 IPv6 / 公网 IP / 中继。",
                config.port_mapping.as_deref().unwrap_or("auto")
            ))
        }
        (NatTopology::SingleNat, false) if facts.igd_external_ip.is_some() => {
            actions.push(DoctorAction {
                id: "enable-port-mapping-auto".into(),
                label: "启用自动端口映射（UPnP / PCP）".into(),
                description: "已实测路由器支持 UPnP 且拥有公网 IPv4，开启自动端口映射可显著提高公网直连率；可回滚，重启后生效。".into(),
                risk: DoctorRisk::Low,
                kind: DoctorActionKind::UpdateSafeConfig,
                preset_id: None,
                patch: Some(DoctorConfigPatch {
                    port_mapping: Some("auto".into()),
                    ..Default::default()
                }),
                runtime_op: None,
                requires_restart: true,
            });
            suggestion
        }
        _ => suggestion,
    };

    let check = DoctorCheck {
        id: "nat-topology".into(),
        category: "nat".into(),
        title: "NAT 层数 / CGNAT".into(),
        severity,
        summary: topology.summary().into(),
        evidence,
        suggestion,
        actions,
    };
    (check, topology)
}

#[cfg(test)]
fn nat_topology_check(
    facts: &PlatformFacts,
    stun: &crate::punch_runtime::StunProbeStatus,
    config: &Config,
) -> DoctorCheck {
    nat_topology_check_with_kind(facts, stun, config).0
}

/// Phase 2：本地接入层健康度（有线/Wi-Fi、协商速率、到默认网关延迟/抖动/丢包）。
fn access_link_check(facts: &PlatformFacts) -> DoctorCheck {
    let mut evidence = Vec::new();
    let mut issues = Vec::new();

    if let Some(iface) = &facts.uplink_iface {
        let medium = match facts.uplink_medium.as_deref() {
            Some("ethernet") => "有线以太网",
            Some("wifi") => "Wi-Fi 无线",
            Some(other) => other,
            None => "未知介质",
        };
        evidence.push(format!("出口物理接口：{iface}（{medium}）"));
    }
    if let Some(mbps) = facts.uplink_speed_mbps {
        evidence.push(format!("协商链路速率：{mbps} Mbps"));
        if facts.uplink_medium.as_deref() == Some("ethernet") && mbps > 0 && mbps <= 100 {
            issues.push(format!(
                "有线网卡协商在 {mbps} Mbps（疑似百兆口或网线线芯异常）"
            ));
        }
    }
    if let Some(gw) = &facts.gateway_rtt {
        evidence.push(format!(
            "默认网关探测（{}/{} 收包）：平均 {:.1} ms · 抖动 {:.1} ms · 丢包 {:.0}%",
            gw.received, gw.sent, gw.avg_ms, gw.jitter_ms, gw.loss_pct
        ));
        if gw.loss_pct > 0.0 {
            issues.push(format!("到默认网关存在 {:.0}% 丢包", gw.loss_pct));
        }
        if gw.avg_ms > 15.0 || gw.jitter_ms > 15.0 {
            issues.push(format!(
                "到默认网关延迟或抖动偏高（平均 {:.1} ms / 抖动 {:.1} ms）",
                gw.avg_ms, gw.jitter_ms
            ));
        }
    } else {
        evidence.push("默认网关延迟 / 丢包：未测量".into());
    }

    let (severity, summary, suggestion) = if !issues.is_empty() {
        (
            DoctorSeverity::Warning,
            issues.join("；"),
            Some("本地接入层波动会直接放大整条隧道延迟与抖动，请优先按下方硬件/网线/Wi-Fi 建议排查。".into()),
        )
    } else if facts.uplink_iface.is_none() && facts.gateway_rtt.is_none() {
        (
            DoctorSeverity::Info,
            "未采集到本地物理接入层指标".into(),
            None,
        )
    } else {
        (DoctorSeverity::Ok, "本地接入层链路正常".into(), None)
    };

    DoctorCheck {
        id: "access-link".into(),
        category: "quality".into(),
        title: "本地接入层（网卡 / 网关）".into(),
        severity,
        summary,
        evidence,
        suggestion,
        actions: Vec::new(),
    }
}

/// Phase 2：IPv6 免端口映射直连条件专项体检。
fn ipv6_readiness_check(
    config: &Config,
    facts: &PlatformFacts,
    topology: NatTopology,
) -> DoctorCheck {
    let has_v6 = !facts.local_global_ipv6.is_empty();
    let mut evidence = vec![
        format!(
            "本机全局 IPv6 地址：{}",
            if has_v6 {
                facts
                    .local_global_ipv6
                    .iter()
                    .take(3)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("、")
            } else {
                "无（仅私网/链路本地或未开启 IPv6）".into()
            }
        ),
        format!(
            "节点双栈监听（listen_dual）：{}",
            if config.listen_dual {
                "已开启"
            } else {
                "已关闭"
            }
        ),
    ];
    let mut actions = Vec::new();
    let (severity, summary, suggestion) = if has_v6 && !config.listen_dual {
        if config.listen.ip().is_unspecified() {
            actions.push(DoctorAction {
                id: "enable-listen-dual".into(),
                label: "启用 IPv6 双栈监听".into(),
                description: "本机已分配全局 IPv6 地址；启用双栈监听可在 CGNAT 下实现免端口映射公网直连，可回滚，重启后生效。".into(),
                risk: DoctorRisk::Low,
                kind: DoctorActionKind::UpdateSafeConfig,
                preset_id: None,
                patch: Some(DoctorConfigPatch {
                    listen_dual: Some(true),
                    ..Default::default()
                }),
                runtime_op: None,
                requires_restart: true,
            });
        } else {
            evidence.push(format!(
                "监听地址为具体 IP（{}），双栈开关仅对未指定地址生效",
                config.listen
            ));
        }
        (
            DoctorSeverity::Warning,
            "本机有全局 IPv6，但节点未启用双栈监听".into(),
            Some(
                "开启 listen_dual = true 可直接利用 IPv6 公网直连，绕开 IPv4 NAT 与 CGNAT。".into(),
            ),
        )
    } else if has_v6 {
        (
            DoctorSeverity::Ok,
            "具备公网 IPv6 免映射直连条件".into(),
            None,
        )
    } else if topology == NatTopology::Cgnat {
        (
            DoctorSeverity::Warning,
            "处于运营商 CGNAT 且本机无全局 IPv6，IPv4 端口映射无效".into(),
            Some("在光猫与路由器上开启 IPv6 是 CGNAT 环境下提高直连率最有效的出路。".into()),
        )
    } else {
        (
            DoctorSeverity::Info,
            "本机未分配全局 IPv6 地址（不影响 IPv4 组网）".into(),
            Some("如运营商支持 IPv6，可在路由器开启以提升跨网直连成功率。".into()),
        )
    };

    DoctorCheck {
        id: "ipv6-readiness".into(),
        category: "nat".into(),
        title: "IPv6 直连条件".into(),
        severity,
        summary,
        evidence,
        suggestion,
        actions,
    }
}

/// Phase 2：现网路径、打洞观测与中继容量健康度（含免重启即时唤醒重打洞）。
fn live_path_check(config: &Config, hooks: &DoctorRuntimeHooks) -> DoctorCheck {
    let mut evidence = Vec::new();
    let mut issues = Vec::new();
    let mut actions = Vec::new();

    let relay_rtt = hooks
        .relay_rtt_ms
        .as_ref()
        .map(|v| v.load(Ordering::Relaxed))
        .filter(|v| *v > 0);
    if let Some(rtt) = relay_rtt {
        evidence.push(format!("中继实测往返延迟：{rtt} ms"));
        if rtt > 180 {
            issues.push(format!("中继延迟偏高（{rtt} ms）"));
        }
    }

    if let Some(limit) = crate::relay_capacity::snapshot() {
        let mbps = limit
            .bytes_per_sec()
            .map(|b| (b as f64 * 8.0) / 1_000_000.0)
            .unwrap_or(0.0);
        evidence.push(format!(
            "中继房间限速：{mbps:.2} Mbps · 累计限速丢包 {} 帧",
            limit.rejected_packets
        ));
        if limit.rejected_packets > 0 {
            issues.push(format!(
                "中继触发过限速丢包（{} 帧），大流量时建议提升直连率或部署自建中继",
                limit.rejected_packets
            ));
        }
    }

    let punch_metrics = crate::punch_runtime::metrics_snapshot();
    if punch_metrics.attempts > 0 || punch_metrics.upgrades > 0 {
        evidence.push(format!(
            "打洞统计：尝试 {} · 升级 {} · 失败 {}{}",
            punch_metrics.attempts,
            punch_metrics.upgrades,
            punch_metrics.failures,
            punch_metrics
                .time_to_direct_ms
                .map(|ms| format!(" · 首次直连 {ms} ms"))
                .unwrap_or_default()
        ));
        if punch_metrics.failures > 0 && punch_metrics.upgrades == 0 {
            issues.push("已有打洞失败记录，当前可能仍停留在中继路径".into());
            if hooks.repunch_notify.is_some() {
                actions.push(DoctorAction {
                    id: "trigger-repunch".into(),
                    label: "立即重打洞尝试直连".into(),
                    description: "清除打洞冷却并立即触发新一轮直连探测（免重启、立即生效）。"
                        .into(),
                    risk: DoctorRisk::Low,
                    kind: DoctorActionKind::RuntimeAction,
                    preset_id: None,
                    patch: None,
                    runtime_op: Some("trigger-repunch".into()),
                    requires_restart: false,
                });
            }
        }
    }

    if let Some(policy) = &hooks.policy {
        let decisions = policy.path_decisions();
        let fallbacks = decisions
            .iter()
            .filter(|d| d.code == "direct_link_lost" || d.code == "direct_egress_fallback")
            .count();
        if !decisions.is_empty() {
            evidence.push(format!(
                "近期路径切换记录：共 {} 条（直连回落 {} 次）",
                decisions.len(),
                fallbacks
            ));
        }
        if fallbacks >= 3
            && (config.path_hysteresis_ms.unwrap_or(5.0) < 15.0
                || config.path_switch_cooldown_ms.unwrap_or(5_000) < 15_000)
        {
            issues.push(format!("近期发生 {fallbacks} 次直连回落，路径存在抖动切换"));
            actions.push(DoctorAction {
                id: "stabilize-path-policy".into(),
                label: "平滑路径切换阈值（抗抖动）".into(),
                description: "将路径滞回阈值提高到 15 ms、切换冷却提高到 15 s，减少弱网下直连⇄中继乒乓切换；可回滚，重启后生效。".into(),
                risk: DoctorRisk::Low,
                kind: DoctorActionKind::UpdateSafeConfig,
                preset_id: None,
                patch: Some(DoctorConfigPatch {
                    path_hysteresis_ms: Some(15.0),
                    path_switch_cooldown_ms: Some(15_000),
                    ..Default::default()
                }),
                runtime_op: None,
                requires_restart: true,
            });
        }
    }

    let (severity, summary, suggestion) = if !issues.is_empty() {
        (
            DoctorSeverity::Warning,
            issues.join("；"),
            Some("可先执行低风险一键优化，再结合下方外部网络建议提升直连率与稳定性。".into()),
        )
    } else if evidence.is_empty() {
        evidence.push("当前暂无活跃中继 / 打洞 / 路径切换运行样本".into());
        (DoctorSeverity::Info, "暂无现网路径运行样本".into(), None)
    } else {
        (
            DoctorSeverity::Ok,
            "现网路径与中继运行指标正常".into(),
            None,
        )
    };

    DoctorCheck {
        id: "live-path".into(),
        category: "quality".into(),
        title: "现网路径与中继质量".into(),
        severity,
        summary,
        evidence,
        suggestion,
        actions,
    }
}

/// Phase 2：基于实测证据生成「仅用户可执行的外部优化建议」（硬件/网线/Wi-Fi/路由器/光猫/防火墙/中继）。
///
/// 纪律：每条建议都必须绑定真实探测到的 `evidence`，绝不无证据输出模板化建议。
fn build_manual_recommendations(
    config: &Config,
    facts: &PlatformFacts,
    stun: &crate::punch_runtime::StunProbeStatus,
    topology: NatTopology,
    checks: &[DoctorCheck],
) -> Vec<ManualRecommendation> {
    let mut recs = Vec::new();
    let virtual_net = config.virtual_ipv4;
    let lan_ip = facts
        .uplink_ipv4
        .filter(|ip| !virtual_net.is_some_and(|net| net.contains(&IpAddr::V4(*ip))))
        .or_else(|| {
            facts
                .local_ipv4
                .iter()
                .copied()
                .find(|ip| !virtual_net.is_some_and(|net| net.contains(&IpAddr::V4(*ip))))
        });
    let listen_port = facts.listen_port;
    let gw_ip = facts.default_route.as_deref().and_then(parse_gateway_ip);

    // 1) 硬件 / 网线：有线网卡协商速率 ≤ 100 Mbps
    if facts.uplink_medium.as_deref() == Some("ethernet") {
        if let Some(mbps) = facts.uplink_speed_mbps.filter(|s| *s > 0 && *s <= 100) {
            recs.push(ManualRecommendation {
                id: "manual-hardware-cable".into(),
                category: "hardware".into(),
                priority: "high".into(),
                title: "检查网线与路由器千兆口（当前降速至百兆）".into(),
                impact: "显著提升局域网吞吐并降低大流量下排队延迟".into(),
                evidence: vec![format!(
                    "出口有线网卡 {} 当前协商速率仅 {} Mbps",
                    facts.uplink_iface.as_deref().unwrap_or("默认网卡"),
                    mbps
                )],
                steps: vec![
                    "更换为超五类（Cat5e）或六类（Cat6）完整 8 芯网线，重新插拔水晶头。".into(),
                    "确认网线接入路由器或光猫的千兆 LAN 口（通常标注 GE / 1000M），避开百兆口。"
                        .into(),
                    "若中间经过老旧百兆交换机或电力猫，建议直连主路由器千兆口后重新体检。".into(),
                ],
            });
        }
    }

    // 2) Wi-Fi / 接入层抖动或丢包
    if let Some(gw) = &facts.gateway_rtt {
        if gw.loss_pct > 0.0 || gw.avg_ms > 15.0 || gw.jitter_ms > 15.0 {
            let is_wifi = facts.uplink_medium.as_deref() == Some("wifi");
            recs.push(ManualRecommendation {
                id: "manual-access-stability".into(),
                category: if is_wifi { "wifi" } else { "hardware" }.into(),
                priority: "high".into(),
                title: if is_wifi {
                    "优化 Wi-Fi 信号或改用有线网线连接".into()
                } else {
                    "排查本机到路由器之间的物理链路抖动".into()
                },
                impact: "降低端到端延迟与抖动，避免直连链路被误判丢包回退中继".into(),
                evidence: vec![format!(
                    "到默认网关{} 实测：平均 {:.1} ms · 抖动 {:.1} ms · 丢包 {:.0}%",
                    gw_ip.map(|ip| format!(" {ip}")).unwrap_or_default(),
                    gw.avg_ms,
                    gw.jitter_ms,
                    gw.loss_pct
                )],
                steps: if is_wifi {
                    vec![
                        "优先使用网线直连路由器（稳定度与最低延迟收益最大）。".into(),
                        "如必须使用 Wi-Fi，请切换到 5 GHz 频段并靠近路由器，减少穿墙和 2.4 GHz 蓝牙/微波干扰。".into(),
                        "在路由器后台关闭“节能降功率”并选择占用较少的无线信道。".into(),
                    ]
                } else {
                    vec![
                        "检查本机网线、网口接触及中间交换机状态。".into(),
                        "确认路由器未处于 CPU 满载或严重 Bufferbloat（可开启 SQM/QoS 限速留出 10% 上行余量）。".into(),
                    ]
                },
            });
        }
    }

    // 3) 光猫改桥接（实锤双层 NAT）
    if topology == NatTopology::DoubleNat {
        let lan_hint = lan_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "<本机内网 IP>".into());
        let mut ev = vec!["检测为双层 NAT（常见于光猫路由模式 + 二级路由器）".into()];
        if let Some(wan) = facts.igd_external_ip {
            ev.push(format!("内层路由器 WAN 口仍为私网地址：{wan}"));
        }
        recs.push(ManualRecommendation {
            id: "manual-modem-bridge".into(),
            category: "modem_isp".into(),
            priority: "high".into(),
            title: "将光猫改为桥接模式，由主路由器 PPPoE 拨号".into(),
            impact: "消除多余 NAT 层、降低转发延迟并让端口映射/打洞直接生效".into(),
            evidence: ev,
            steps: vec![
                "联系宽带运营商或使用光猫超级密码登录光猫后台，将上网连接从「路由模式」改为「桥接（Bridge）模式」。".into(),
                "在主路由器 WAN 口配置宽带账号与密码进行 PPPoE 拨号，使路由器直接拿到外网地址。".into(),
                format!(
                    "若暂时无法改桥接，需同时在光猫与路由器做两级 UDP 端口转发（光猫 → 路由器 WAN IP → {lan_hint}:{listen_port}）。"
                ),
            ],
        });
    }

    // 4) 运营商 CGNAT（端口映射无解，给出 IPv6 + 公网 IP + 近距中继路线）
    if topology == NatTopology::Cgnat {
        let mut ev = vec!["出口处于运营商级 NAT（RFC 6598 100.64.0.0/10）".into()];
        if facts.local_global_ipv6.is_empty() {
            ev.push("本机当前未分配全局 IPv6 地址".into());
        }
        recs.push(ManualRecommendation {
            id: "manual-cgnat-isp".into(),
            category: "modem_isp".into(),
            priority: "high".into(),
            title: "开启光猫/路由器 IPv6 或向运营商申请公网 IPv4".into(),
            impact: "解决 CGNAT 下端口映射完全无效的问题，大幅提高公网直连成功率".into(),
            evidence: ev,
            steps: vec![
                "优先方案：登录光猫与路由器后台，同时开启 IPv6（Native/DHCPv6-PD）并关闭路由器“IPv6 严格入站拦截”，使本机获得全局 IPv6 地址。".into(),
                "备选方案：致电运营商客服申请取消大内网/分配动态公网 IPv4（家宽通常可尝试申请），并将光猫改为桥接由路由器拨号。".into(),
                    "若运营商无法提供公网 IPv4 且无 IPv6，请在完整控制台「插件」安装并启用官方内置插件「中继部署」搭设就近自建中继以降低中继延迟。".into(),
            ],
        });
    }

    // 5) 路由器配置：单层 NAT 端口转发 / Full Cone（NAT1）
    let is_restricted_or_sym = stun
        .nat_type
        .as_deref()
        .map(|s| {
            let l = s.to_ascii_lowercase();
            l.contains("nat3") || l.contains("nat4") || l.contains("symmetric")
        })
        .unwrap_or(false);
    if (topology == NatTopology::SingleNat && facts.igd_external_ip.is_none())
        || (topology != NatTopology::Cgnat && is_restricted_or_sym)
    {
        let lan_hint = lan_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "<本机内网 IP>".into());
        let mut ev = Vec::new();
        if let Some(nat) = &stun.nat_type {
            ev.push(format!("实测 NAT 类型：{nat}"));
        }
        if facts.igd_external_ip.is_none() {
            ev.push("未发现局域网 UPnP IGD，路由器可能未开启 UPnP".into());
        }
        recs.push(ManualRecommendation {
            id: "manual-router-port-forward".into(),
            category: "router".into(),
            priority: if is_restricted_or_sym { "high" } else { "medium" }.into(),
            title: format!("在路由器开启 UPnP / Full Cone NAT 或添加 UDP {listen_port} 端口转发"),
            impact: "显著提升跨网打洞成功率，将中继流量升级为低延迟直连".into(),
            evidence: ev,
            steps: vec![
                format!(
                    "登录路由器管理页{}，先为本机绑定静态 DHCP IP（当前为 {lan_hint}）。",
                    gw_ip.map(|ip| format!("（http://{ip}）")).unwrap_or_default()
                ),
                format!(
                    "在「端口转发 / 虚拟服务器」中新增规则：协议 UDP、外部端口 {listen_port} → 内部地址 {lan_hint}、内部端口 {listen_port}。"
                ),
                "如路由器支持，打开「UPnP」以及「Full Cone NAT（NAT1 / 完全锥形 NAT）」选项，并关闭 SIP ALG。".into(),
            ],
        });
    }

    // 6) 本机防火墙放行单端口
    if let Some(fw_check) = checks.iter().find(|c| c.id == "firewall") {
        if fw_check.severity == DoctorSeverity::Warning
            || facts.firewall_port_allowed == Some(false)
        {
            let cmd = if cfg!(windows) {
                format!(
                    "New-NetFirewallRule -DisplayName 'MobiHop UDP {listen_port}' -Direction Inbound -Protocol UDP -LocalPort {listen_port} -Action Allow -Profile Any"
                )
            } else {
                format!("sudo ufw allow {listen_port}/udp  # 或 firewall-cmd --permanent --add-port={listen_port}/udp && firewall-cmd --reload")
            };
            recs.push(ManualRecommendation {
                id: "manual-host-firewall".into(),
                category: "firewall".into(),
                priority: "high".into(),
                title: format!("放行本机防火墙 UDP {listen_port} 入站端口"),
                impact: "消除「中继通但公网直连永远不通」的入站拦截".into(),
                evidence: fw_check.evidence.clone(),
                steps: vec![
                    "用管理员终端执行以下精确单端口放行命令（无需关闭整机防火墙）：".into(),
                    cmd,
                    "放行后重新点击「开始体检」确认防火墙项转为通过。".into(),
                ],
            });
        }
    }

    // 7) 中继容量/限速告警 → 引导部署就近自建中继
    if let Some(limit) = crate::relay_capacity::snapshot() {
        if limit.rejected_packets > 0 {
            recs.push(ManualRecommendation {
                id: "manual-relay-deploy".into(),
                category: "relay".into(),
                priority: "medium".into(),
                title: "部署就近自建中继或提高房间限速上限".into(),
                impact: "消除中继限速丢包，提升无法直连场景的带宽与稳定性".into(),
                evidence: vec![format!(
                    "当前中继房间已累计触发限速丢包 {} 帧",
                    limit.rejected_packets
                )],
                steps: vec![
                    "在完整控制台「插件」安装并启用官方内置插件「中继部署」（com.mobihop.relay-deploy），打开插件界面在离设备更近的云主机部署自建盲中继，或调大 `--room-max-bytes` 限速配额。".into(),
                    "同时优先落实上方 IPv6 / 光猫桥接 / 端口转发建议，尽量让大流量走直连。".into(),
                ],
            });
        }
    }

    // 按优先级排序：high > medium > low
    recs.sort_by_key(|r| match r.priority.as_str() {
        "high" => 0u8,
        "medium" => 1u8,
        _ => 2u8,
    });
    recs
}

/// 从 `PlatformFacts::default_route` 文本里取出默认网关 IP。
///
/// 采集侧（`platform::collect`）产出的**真实**文本只有两种格式，不要按裸 `route print`
/// / `ip route` / `netstat -rn` 输出假设（本模块 unix 分支只读 `/proc/net/route`，
/// Windows 分支走 `GetAdaptersAddresses`，都没有把原始命令输出塞进来）：
/// - Unix：`默认路由经 eth0，网关 192.168.1.1（/proc/net/route）`
/// - Windows：`默认路由经 以太网，网关 192.168.1.1、10.0.0.1（GetAdaptersAddresses）`
///
/// 因此解析规则是：**锚定「网关」关键字**，只在其后取第一个能解析成 IP 的 token。
/// 不能简单地「取全文第一个 IP」—— Windows 适配器名、括号里的来源说明都可能
/// 混入形似地址的片段，且 Unix 文本里网关前没有任何 IP，`0.0.0.0` 这类占位会误判。
///
/// 取不到返回 `None`（上层降级为 [`NatTopology::Unknown`]，绝不猜成单层 NAT）。
fn parse_gateway_ip(route: &str) -> Option<std::net::IpAddr> {
    // 优先走「网关」之后的部分；文本里没有该关键字（未来的新采集格式）时退回全文，
    // 但仍然只接受**非未指定**地址，避免把 `0.0.0.0` / `::` 之类的占位当网关。
    let tail = match route.split_once("网关") {
        Some((_, after)) => after,
        None => route,
    };
    tail.split_whitespace().find_map(|tok| {
        // 采集文本里网关后面紧跟中文标点与来源说明（如 `192.168.1.1（/proc/net/route）`、
        // `192.168.77.1、10.0.0.1`），`trim_matches` 只能剥两端、剥不掉夹在中间的括号，
        // 所以按非地址字符切成若干段，每段各自尝试解析。
        tok.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == ':'))
            .filter(|seg| !seg.is_empty())
            .find_map(|seg| {
                seg.parse::<std::net::IpAddr>()
                    .ok()
                    .filter(|ip| !ip.is_unspecified())
            })
    })
}

/// 从 `ip:port` / `ip` 里取出 IP（STUN `mapped` 形如 `203.0.113.7:51820`）。
fn parse_host_ip(mapped: &str) -> Option<std::net::IpAddr> {
    let trimmed = mapped.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(addr.ip());
    }
    // IPv6 带端口时会是 `[::1]:51820`；`SocketAddr` 已覆盖，这里兜底裸 IP。
    trimmed.parse::<std::net::IpAddr>().ok()
}

fn clock_check() -> DoctorCheck {
    DoctorCheck {
        id: "clock".into(),
        category: "system".into(),
        title: "时钟偏差".into(),
        severity: DoctorSeverity::Info,
        summary: "当前版本没有可信时间源，未测量时钟偏差".into(),
        evidence: vec!["未接入 NTP / 认证时间源；不给出通过结论".into()],
        suggestion: Some("依赖证书或控制面令牌时，请确保系统已启用 NTP 时间同步。".into()),
        actions: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn map_store_error(err: mhop_rpc::ConfigStoreError) -> DoctorError {
    match err {
        mhop_rpc::ConfigStoreError::Invalid(message) => DoctorError::Invalid(message),
        mhop_rpc::ConfigStoreError::Conflict(message) => DoctorError::Conflict(message),
        mhop_rpc::ConfigStoreError::NotFound(message) => DoctorError::NotFound(message),
        mhop_rpc::ConfigStoreError::Unavailable(message) => DoctorError::Unavailable(message),
        mhop_rpc::ConfigStoreError::Internal(message) => DoctorError::Internal(message),
    }
}

fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_string(), port.parse().ok()?));
    }
    let (host, port) = addr.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

fn endpoint_host(endpoint: &str) -> Option<String> {
    let rest = endpoint
        .trim()
        .strip_prefix("http://")
        .or_else(|| endpoint.trim().strip_prefix("https://"))
        .unwrap_or(endpoint.trim());
    let authority = rest.split('/').next()?;
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        // IPv6 字面量：`[::1]` / `[::1]:8443`，去掉方括号后才是可解析/可解析 DNS 的主机名。
        bracketed.split_once(']').map(|(h, _)| h)?
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    (!host.is_empty()).then(|| host.to_string())
}

/// 从 `wss://host:port/path` 中取主机名与端口；IP 字面量由调用方跳过。
fn host_port_from_url(url: &str) -> Option<(String, u16)> {
    let rest = url
        .trim()
        .strip_prefix("wss://")
        .or_else(|| url.trim().strip_prefix("ws://"))
        .unwrap_or(url.trim());
    let authority = rest.split('/').next()?;
    split_host_port(authority)
}

/// 带超时的 DNS 解析；超时线程可能继续运行，但不阻塞体检。
fn resolve_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(Vec<IpAddr>, u64), String> {
    let started = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    let host = host.to_string();
    std::thread::spawn(move || {
        let result = (host.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.map(|addr| addr.ip()).collect::<Vec<IpAddr>>())
            .map_err(|e| e.to_string());
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok((addrs, started.elapsed().as_millis() as u64)),
        Ok(Ok(_)) => Err("没有解析结果".into()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(format!("超时（{} ms）", timeout.as_millis())),
    }
}

/// 网关延迟/抖动/丢包实测结果。
#[derive(Debug, Clone, PartialEq)]
struct GatewayPingStats {
    sent: u32,
    received: u32,
    avg_ms: f64,
    jitter_ms: f64,
    loss_pct: f64,
}

/// 路径 MTU（DF 分片）实测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
struct PmtuProbeResult {
    target: Ipv4Addr,
    path_mtu: u16,
    recommended_tunnel_mtu: u16,
}

/// 判断 IPv6 地址是否为全局单播公网地址（排除 loopback、链路本地 fe80::/10、ULA fc00::/7、文档段 2001:db8::/32、多播等）。
fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    (segs[0] & 0xe000 == 0x2000) && !(segs[0] == 0x2001 && segs[1] == 0x0db8)
}

fn ping_command() -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let program = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("PING.EXE"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("ping"));
        let mut cmd = std::process::Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("ping")
    }
}

/// 对默认网关发起有界只读 ICMP 探测（3 包），返回延迟/抖动/丢包；失败或不可解析时返回 `None`。
fn probe_gateway_ping(gw: IpAddr) -> Option<GatewayPingStats> {
    const SENT: u32 = 3;
    let mut cmd = ping_command();
    #[cfg(windows)]
    cmd.args(["-n", "3", "-w", "350", &gw.to_string()]);
    #[cfg(not(windows))]
    cmd.args(["-c", "3", "-W", "1", "-i", "0.2", &gw.to_string()]);

    let output = cmd.output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_ping_stats(&format!("{stdout}\n{stderr}"), SENT)
}

/// 解析 Windows（中/英文）与 Linux `ping` 输出中的逐包 RTT、抖动与丢包率（纯函数，便于单测）。
fn parse_ping_stats(output: &str, sent: u32) -> Option<GatewayPingStats> {
    if sent == 0 {
        return None;
    }
    let mut samples: Vec<f64> = Vec::new();
    for line in output.lines() {
        if let Some(ms) = extract_ping_rtt_ms(line) {
            samples.push(ms);
        }
    }
    if samples.is_empty() {
        let lower = output.to_ascii_lowercase();
        let all_lost = lower.contains("100% loss")
            || lower.contains("100% packet loss")
            || lower.contains("0 received")
            || lower.contains("request timed out")
            || output.contains("100% 丢失")
            || output.contains("已接收 = 0")
            || output.contains("请求超时");
        return all_lost.then_some(GatewayPingStats {
            sent,
            received: 0,
            avg_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 100.0,
        });
    }
    let received = (samples.len() as u32).min(sent);
    let avg_ms = samples.iter().sum::<f64>() / (samples.len() as f64);
    let jitter_ms = if samples.len() >= 2 {
        let diffs: f64 = samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        diffs / ((samples.len() - 1) as f64)
    } else {
        0.0
    };
    let loss_pct = (f64::from(sent.saturating_sub(received)) / f64::from(sent)) * 100.0;
    Some(GatewayPingStats {
        sent,
        received,
        avg_ms,
        jitter_ms,
        loss_pct,
    })
}

fn extract_ping_rtt_ms(line: &str) -> Option<f64> {
    let lower = line.to_ascii_lowercase();
    // 排除汇总行，且锚定单包回复必含的 `ttl=`（Windows 中/英/多语种与 Linux 均为纯 ASCII `TTL=`/`ttl=`，
    // 即使 Windows CP936/GBK 中文字符被 lossy 替换也不受影响）。
    if !lower.contains("ttl=")
        || lower.contains("min/avg/max")
        || lower.contains("average")
        || line.contains("平均")
        || line.contains("最短")
    {
        return None;
    }
    let bytes = lower.as_bytes();
    for (idx, &ch) in bytes.iter().enumerate() {
        if ch != b'=' && ch != b'<' {
            continue;
        }
        let rest = &lower[idx + 1..];
        let trimmed = rest.trim_start();
        let num_end = trimmed
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(trimmed.len());
        if num_end == 0 {
            continue;
        }
        let tail = trimmed[num_end..].trim_start();
        if !tail.starts_with("ms") {
            continue;
        }
        if let Ok(val) = trimmed[..num_end].parse::<f64>() {
            return Some(if ch == b'<' {
                (val * 0.5).max(0.1)
            } else {
                val
            });
        }
    }
    None
}

/// 从已配置的 Relay / Seed / STUN 中选一个非回环 IPv4 作为只读 PMTU 探测目标。
fn pick_pmtu_probe_target(config: &Config) -> Option<Ipv4Addr> {
    for relay in &config.relays {
        if let IpAddr::V4(ip) = relay.addr.socket().ip() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                return Some(ip);
            }
        }
    }
    for seed in &config.seeds {
        if let IpAddr::V4(ip) = seed.addr.socket().ip() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                return Some(ip);
            }
        }
    }
    for stun in &config.stun_servers {
        if let Some((host, port)) = split_host_port(stun) {
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    return Some(ip);
                }
            } else if let Ok((addrs, _)) =
                resolve_with_timeout(&host, port, Duration::from_millis(800))
            {
                if let Some(ip) = addrs.into_iter().find_map(|a| match a {
                    IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
                    _ => None,
                }) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn df_ping_succeeds(target: Ipv4Addr, payload_bytes: u16) -> bool {
    let mut cmd = ping_command();
    let payload = payload_bytes.to_string();
    let host = target.to_string();
    #[cfg(windows)]
    cmd.args(["-f", "-l", &payload, "-n", "1", "-w", "500", &host]);
    #[cfg(not(windows))]
    cmd.args(["-M", "do", "-s", &payload, "-c", "1", "-W", "1", &host]);

    let Ok(output) = cmd.output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lower = stdout.to_ascii_lowercase();
    lower.contains("ttl=") && !lower.contains("fragment")
}

/// 有界只读 DF-bit 路径 MTU 探测；若基础 1280B 都不可达（目标禁 ping）则返回 `None`。
fn probe_path_mtu(target: Ipv4Addr) -> Option<PmtuProbeResult> {
    // 1252 payload + 20 IPv4 + 8 ICMP = 1280 B
    if !df_ping_succeeds(target, 1252) {
        return None;
    }
    let mut best_payload = 1252u16;
    for payload in [1472u16, 1452, 1420, 1384, 1352, 1292] {
        if df_ping_succeeds(target, payload) {
            best_payload = payload;
            break;
        }
    }
    let path_mtu = best_payload.saturating_add(28);
    // 扣除 IPv4(20) + UDP(8) + 隧道封装/加密头(52) ≈ 80B，且不高于默认 1384、不低于 1280。
    let recommended_tunnel_mtu = path_mtu.saturating_sub(80).clamp(MIN_MTU, 1384);
    Some(PmtuProbeResult {
        target,
        path_mtu,
        recommended_tunnel_mtu,
    })
}

// ---------------------------------------------------------------------------
// 平台探测
// ---------------------------------------------------------------------------

/// Windows Token 文件 DACL 校验结论（仅体检展示，不包含 Token 内容）。
#[derive(Debug, Clone)]
struct TokenAclReport {
    summary: String,
    issues: Vec<String>,
}

/// 平台探测结果；只包含体检所需的只读网络事实。
#[derive(Debug, Default)]
struct PlatformFacts {
    platform: &'static str,
    local_ipv4: Vec<Ipv4Addr>,
    local_ipv4_error: Option<String>,
    local_global_ipv6: Vec<Ipv6Addr>,
    default_route: Option<String>,
    default_route_error: Option<String>,
    uplink_iface: Option<String>,
    uplink_ipv4: Option<Ipv4Addr>,
    uplink_medium: Option<String>,
    uplink_speed_mbps: Option<u64>,
    gateway_rtt: Option<GatewayPingStats>,
    igd_external_ip: Option<Ipv4Addr>,
    pmtu_probe: Option<PmtuProbeResult>,
    iface_name: Option<String>,
    iface_present: Option<bool>,
    iface_mtu: Option<u32>,
    tun_available: Option<bool>,
    tun_error: Option<String>,
    tun_path: Option<String>,
    is_admin: Option<bool>,
    token_mode: Option<u32>,
    token_acl: Option<TokenAclReport>,
    nameservers: Option<usize>,
    firewall: Option<String>,
    firewall_error: Option<String>,
    firewall_port_allowed: Option<bool>,
    listen_port: u16,
}

/// 从 macOS `ifconfig <iface>` 输出中解析 MTU。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_macos_interface_mtu(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let mut iter = line.split_whitespace();
        while let Some(tok) = iter.next() {
            if tok == "mtu" {
                return iter.next().and_then(|v| v.parse::<u32>().ok());
            }
        }
        None
    })
}

/// 从 macOS `/sbin/route -n get default` 输出中解析 `(iface, gw_ip)`。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_macos_default_route(
    text: &str,
) -> Option<(String, Option<std::net::Ipv4Addr>)> {
    let mut iface = None;
    let mut gw = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let name = rest.trim();
            if !name.is_empty() {
                iface = Some(name.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
            gw = rest.trim().parse::<std::net::Ipv4Addr>().ok();
        }
    }
    iface.map(|i| (i, gw))
}

#[cfg(unix)]
mod platform {
    use super::{is_global_ipv6, PlatformFacts};
    #[cfg(target_os = "macos")]
    use super::{parse_macos_default_route, parse_macos_interface_mtu};
    use std::net::Ipv4Addr;
    #[cfg(not(any(target_os = "android", target_os = "macos")))]
    use std::net::Ipv6Addr;
    use std::path::Path;

    pub fn collect(interface: &str, data_dir: &Path) -> PlatformFacts {
        let token = data_dir.join("mhop-rpc.token");
        let mut facts = PlatformFacts {
            platform: if cfg!(target_os = "android") {
                "android"
            } else if cfg!(target_os = "macos") {
                "macos"
            } else {
                "linux"
            },
            listen_port: 0,
            ..Default::default()
        };
        facts.iface_name = Some(interface.to_string());
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/sbin/ifconfig")
                .arg(interface)
                .output()
                .or_else(|_| {
                    std::process::Command::new("ifconfig")
                        .arg(interface)
                        .output()
                });
            match out {
                Ok(o) if o.status.success() => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    facts.iface_present = Some(true);
                    facts.iface_mtu = parse_macos_interface_mtu(&text);
                }
                _ => {
                    facts.iface_present = Some(false);
                    facts.iface_mtu = None;
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            facts.iface_present = Some(Path::new("/sys/class/net").join(interface).is_dir());
            facts.iface_mtu =
                std::fs::read_to_string(Path::new("/sys/class/net").join(interface).join("mtu"))
                    .ok()
                    .and_then(|text| text.trim().parse().ok());
        }

        #[cfg(any(target_os = "android", target_os = "macos"))]
        {
            #[cfg(target_os = "android")]
            {
                facts.tun_path = Some("Android VpnService TUN".to_string());
                facts.tun_available = Some(true);
                facts.is_admin = None;
            }
            #[cfg(target_os = "macos")]
            {
                facts.tun_path = Some("utun (macOS PF_SYSTEM)".to_string());
                facts.tun_available = Some(true);
                facts.is_admin = Some(unsafe { libc::geteuid() == 0 });
            }
            let snapshot = crate::network::host_network_snapshot();
            for (iface, cidrs) in &snapshot.addresses {
                if iface.starts_with("tun")
                    || iface.starts_with("utun")
                    || (!snapshot.up.is_empty() && !snapshot.up.contains(iface))
                {
                    continue;
                }
                for cidr in cidrs {
                    let ip_str = cidr.split('/').next().unwrap_or(cidr.as_str());
                    if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                        match ip {
                            std::net::IpAddr::V4(v4) if !v4.is_loopback() => {
                                facts.local_ipv4.push(v4);
                            }
                            std::net::IpAddr::V6(v6) if is_global_ipv6(v6) => {
                                facts.local_global_ipv6.push(v6);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "macos")))]
        {
            let tun = Path::new("/dev/net/tun");
            facts.tun_path = Some(tun.display().to_string());
            facts.tun_available = Some(
                match std::fs::OpenOptions::new().read(true).write(true).open(tun) {
                    Ok(_) => true,
                    Err(e) => {
                        facts.tun_error = Some(format!("/dev/net/tun 不可用: {e}"));
                        false
                    }
                },
            );

            facts.is_admin = std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|text| {
                    text.lines()
                        .find_map(|line| line.strip_prefix("Uid:"))
                        .and_then(|rest| rest.split_whitespace().next())
                        .and_then(|uid| uid.parse::<u32>().ok())
                })
                .map(|uid| uid == 0);

            match read_local_ipv4() {
                Ok(addrs) => facts.local_ipv4 = addrs,
                Err(e) => facts.local_ipv4_error = Some(e),
            }
            facts.local_global_ipv6 = read_global_ipv6();
        }
        match read_default_route() {
            Ok(Some((iface, gw_ip, route))) => {
                facts.default_route = Some(route);
                facts.uplink_medium = Some(detect_unix_medium(&iface));
                facts.uplink_speed_mbps = read_unix_speed_mbps(&iface);
                facts.uplink_ipv4 = gw_ip.and_then(|gw| {
                    let g = gw.octets();
                    facts
                        .local_ipv4
                        .iter()
                        .copied()
                        .find(|ip| ip.octets()[..3] == g[..3])
                });
                facts.uplink_iface = Some(iface);
            }
            Ok(None) => facts.default_route = None,
            Err(e) => facts.default_route_error = Some(e),
        }
        facts.token_mode = std::fs::metadata(&token).ok().map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o777
        });
        facts.nameservers = std::fs::read_to_string("/etc/resolv.conf")
            .ok()
            .map(|text| {
                text.lines()
                    .filter(|line| line.trim_start().starts_with("nameserver "))
                    .count()
            });
        match crate::hostfw::detect() {
            Some(report) => {
                facts.firewall = Some(format!(
                    "已启用 {}（证据：{}）",
                    report.firewall.name(),
                    report.evidence.display()
                ));
            }
            None => facts.firewall = None,
        }
        facts
    }

    fn detect_unix_medium(iface: &str) -> String {
        if Path::new("/sys/class/net")
            .join(iface)
            .join("wireless")
            .is_dir()
        {
            return "wifi".into();
        }
        if let Ok(text) = std::fs::read_to_string("/proc/net/wireless") {
            let prefix = format!("{iface}:");
            if text.lines().any(|l| l.trim_start().starts_with(&prefix)) {
                return "wifi".into();
            }
        }
        "ethernet".into()
    }

    fn read_unix_speed_mbps(iface: &str) -> Option<u64> {
        let raw = std::fs::read_to_string(Path::new("/sys/class/net").join(iface).join("speed"))
            .ok()?
            .trim()
            .parse::<i64>()
            .ok()?;
        (raw > 0).then_some(raw as u64)
    }

    /// 从 `/proc/net/if_inet6` 读取全局单播 IPv6（去重）。
    #[cfg(not(any(target_os = "android", target_os = "macos")))]
    fn read_global_ipv6() -> Vec<Ipv6Addr> {
        let Ok(text) = std::fs::read_to_string("/proc/net/if_inet6") else {
            return Vec::new();
        };
        let mut out = std::collections::BTreeSet::new();
        for line in text.lines() {
            let Some(hex) = line.split_whitespace().next() else {
                continue;
            };
            if hex.len() != 32 {
                continue;
            }
            let Ok(raw) = u128::from_str_radix(hex, 16) else {
                continue;
            };
            let ip = Ipv6Addr::from(raw);
            if is_global_ipv6(ip) {
                out.insert(ip);
            }
        }
        out.into_iter().collect()
    }

    /// 从 `/proc/net/fib_trie` 读取本机 IPv4（`host LOCAL` 条目，去重）。
    #[cfg(not(any(target_os = "android", target_os = "macos")))]
    fn read_local_ipv4() -> Result<Vec<Ipv4Addr>, String> {
        let text = std::fs::read_to_string("/proc/net/fib_trie")
            .map_err(|e| format!("读取 /proc/net/fib_trie 失败: {e}"))?;
        let mut last: Option<Ipv4Addr> = None;
        let mut addrs = std::collections::BTreeSet::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("|-- ") {
                last = rest
                    .split_whitespace()
                    .next()
                    .and_then(|ip| ip.parse().ok());
            } else if trimmed.contains("host LOCAL") {
                if let Some(ip) = last {
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        addrs.insert(ip);
                    }
                }
            }
        }
        Ok(addrs.into_iter().collect())
    }

    /// 读取默认路由：macOS 走 `/sbin/route -n get default`，Linux/Android 走 `/proc/net/route`。
    #[cfg(target_os = "macos")]
    fn read_default_route() -> Result<Option<(String, Option<Ipv4Addr>, String)>, String> {
        let out = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .or_else(|_| {
                std::process::Command::new("route")
                    .args(["-n", "get", "default"])
                    .output()
            })
            .map_err(|e| format!("执行 route -n get default 失败: {e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(parse_macos_default_route(&text).map(|(iface, gw_ip)| {
            let gateway = gw_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "0.0.0.0".into());
            (
                iface.clone(),
                gw_ip,
                format!("默认路由经 {iface}，网关 {gateway}（route -n get default）"),
            )
        }))
    }

    /// 从 `/proc/net/route` 读取默认路由（目的 00000000 且 UP），返回 `(iface, gw, desc)`。
    #[cfg(not(target_os = "macos"))]
    fn read_default_route() -> Result<Option<(String, Option<Ipv4Addr>, String)>, String> {
        let text = std::fs::read_to_string("/proc/net/route")
            .map_err(|e| format!("读取 /proc/net/route 失败: {e}"))?;
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 {
                continue;
            }
            if cols[1] != "00000000" {
                continue;
            }
            let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
                continue;
            };
            if flags & 0x1 == 0 {
                continue;
            }
            let gw_ip = u32::from_str_radix(cols[2], 16)
                .ok()
                .map(|raw| Ipv4Addr::from(raw.to_be()))
                .filter(|ip| !ip.is_unspecified());
            let gateway = gw_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "0.0.0.0".into());
            return Ok(Some((
                cols[0].to_string(),
                gw_ip,
                format!(
                    "默认路由经 {}，网关 {}（/proc/net/route）",
                    cols[0], gateway
                ),
            )));
        }
        Ok(None)
    }
}

#[cfg(windows)]
pub(crate) use platform::windows_network_snapshot;

#[cfg(windows)]
mod platform {
    use super::{is_global_ipv6, PlatformFacts, TokenAclReport};
    use crate::network::NetworkSnapshot;
    use std::mem::MaybeUninit;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    use windows_sys::Win32::Foundation::{LocalFree, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        IpDadStatePreferred, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKET_ADDRESS,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    };

    #[derive(Debug, Default)]
    struct Adapter {
        name: String,
        mtu: u32,
        up: bool,
        if_type: u32,
        speed_mbps: Option<u64>,
        addresses: Vec<IpAddr>,
        gateways: Vec<Ipv4Addr>,
    }

    pub(crate) fn windows_network_snapshot() -> NetworkSnapshot {
        let mut snapshot = NetworkSnapshot::default();
        for adapter in adapters().unwrap_or_default() {
            if adapter.up {
                snapshot.up.insert(adapter.name.clone());
            }
            snapshot.addresses.insert(
                adapter.name,
                adapter
                    .addresses
                    .into_iter()
                    .map(|addr| addr.to_string())
                    .collect(),
            );
        }
        snapshot
    }

    pub fn collect(interface: &str, data_dir: &Path) -> PlatformFacts {
        let token = data_dir.join("mhop-rpc.token");
        let mut facts = PlatformFacts {
            platform: "windows",
            listen_port: 0,
            ..Default::default()
        };
        facts.iface_name = Some(interface.to_string());
        facts.tun_path = Some("wintun".into());

        match adapters() {
            Ok(adapters) => {
                if let Some(adapter) = adapters
                    .iter()
                    .find(|a| a.name.eq_ignore_ascii_case(interface))
                {
                    facts.iface_present = Some(true);
                    facts.tun_available = Some(adapter.up);
                    facts.iface_mtu = (adapter.mtu > 0).then_some(adapter.mtu);
                } else {
                    facts.iface_present = Some(false);
                    facts.tun_available = Some(false);
                    facts.tun_error = Some(format!("未找到名为 {interface} 的 TUN 网卡"));
                }
                let mut global_v6 = std::collections::BTreeSet::new();
                for adapter in &adapters {
                    for addr in &adapter.addresses {
                        match addr {
                            IpAddr::V4(ip) if !ip.is_loopback() => {
                                facts.local_ipv4.push(*ip);
                            }
                            IpAddr::V6(ip) if adapter.up && is_global_ipv6(*ip) => {
                                global_v6.insert(*ip);
                            }
                            _ => {}
                        }
                    }
                }
                facts.local_global_ipv6 = global_v6.into_iter().collect();
                if let Some(uplink) = adapters.iter().find(|a| a.up && !a.gateways.is_empty()) {
                    facts.default_route = Some(format!(
                        "默认路由经 {}，网关 {}（GetAdaptersAddresses）",
                        uplink.name,
                        uplink
                            .gateways
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join("、")
                    ));
                    facts.uplink_iface = Some(uplink.name.clone());
                    facts.uplink_ipv4 = uplink.addresses.iter().find_map(|addr| match addr {
                        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(*ip),
                        _ => None,
                    });
                    facts.uplink_medium = match uplink.if_type {
                        6 => Some("ethernet".into()),
                        71 => Some("wifi".into()),
                        _ => None,
                    };
                    facts.uplink_speed_mbps = uplink.speed_mbps;
                }
                if facts.default_route.is_none() {
                    facts.default_route_error = Some("未枚举到带网关的已启用适配器".into());
                }
            }
            Err(e) => {
                facts.local_ipv4_error = Some(e.clone());
                facts.default_route_error = Some(e.clone());
                facts.tun_error = Some(e);
                facts.tun_available = Some(false);
            }
        }

        facts.token_acl = Some(if token.exists() {
            match inspect_windows_token_acl(&token) {
                Ok(report) => report,
                Err(error) => TokenAclReport {
                    summary: "控制 API Token 文件 ACL 校验失败".into(),
                    issues: vec![format!("无法校验控制 API Token 文件 ACL：{error}")],
                },
            }
        } else {
            TokenAclReport {
                summary: "控制 API Token 文件尚未生成（首次启动时创建）".into(),
                issues: Vec::new(),
            }
        });

        match firewall_enabled() {
            Ok(profiles) => {
                if profiles.iter().any(|(_, on)| *on) {
                    let names = profiles
                        .iter()
                        .filter(|(_, on)| *on)
                        .map(|(name, _)| name.as_str())
                        .collect::<Vec<_>>()
                        .join("、");
                    facts.firewall = Some(format!("Windows 防火墙已启用：{names}"));
                } else {
                    facts.firewall = None;
                }
            }
            Err(e) => facts.firewall_error = Some(e),
        }
        facts
    }

    fn adapters() -> Result<Vec<Adapter>, String> {
        let mut size: u32 = 16 * 1024;
        let mut buffer: Vec<MaybeUninit<IP_ADAPTER_ADDRESSES_LH>> = Vec::new();
        let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
        loop {
            buffer.resize_with(
                (size as usize).div_ceil(std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>()),
                MaybeUninit::zeroed,
            );
            // SAFETY: buffer 是刚按 `size` 分配的 MaybeUninit 缓冲区，长度足够；
            // GetAdaptersAddresses 会写出实际需要的 `size`；只在本线程使用。
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            if rc == NO_ERROR {
                break;
            }
            if rc == 111 {
                continue;
            }
            return Err(format!("GetAdaptersAddresses 失败（错误码 {rc}）"));
        }

        let mut out = Vec::new();
        let mut cursor = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cursor.is_null() {
            // SAFETY: cursor 指向 GetAdaptersAddresses 填充的链表节点（rc == NO_ERROR
            // 后缓冲区已初始化），节点之间经 Next 指针链接，由内核保证有效。
            let adapter = unsafe { &*cursor };
            let name = unsafe { wide_to_string(adapter.FriendlyName) };
            let mut addresses = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: 内核填充的单链表节点指针，非 null 时指向有效结构体。
                let item = unsafe { &*unicast };
                // K8（U-20）：只收 `Preferred`。`Deprecated` / `Tentative` / `Duplicate`
                // 的地址内核不会拿来当源地址；宣告出去等于把对端送进黑洞
                // （K4 真机：WLAN 的 2001:db8:1:3:… 是 Deprecated 且公网不可达）。
                if item.DadState == IpDadStatePreferred {
                    if let Some(ip) = unsafe { sockaddr_ip(item.Address) } {
                        addresses.push(ip);
                    }
                }
                unicast = item.Next;
            }
            let mut gateways = Vec::new();
            let mut gateway = adapter.FirstGatewayAddress;
            while !gateway.is_null() {
                // SAFETY: 内核填充的单链表节点指针，非 null 时指向有效结构体。
                let item = unsafe { &*gateway };
                if let Some(IpAddr::V4(ip)) = unsafe { sockaddr_ip(item.Address) } {
                    gateways.push(ip);
                }
                gateway = item.Next;
            }
            let speed_mbps = (adapter.TransmitLinkSpeed > 0
                && adapter.TransmitLinkSpeed != u64::MAX)
                .then_some(adapter.TransmitLinkSpeed / 1_000_000)
                .filter(|m| *m > 0);
            out.push(Adapter {
                name,
                mtu: adapter.Mtu,
                // IF_OPER_STATUS: 1 = IfOperStatusUp
                up: adapter.OperStatus == 1,
                if_type: adapter.IfType,
                speed_mbps,
                addresses,
                gateways,
            });
            cursor = adapter.Next;
        }
        Ok(out)
    }

    unsafe fn wide_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        // SAFETY: 内核保证 FriendlyName 是 NUL 结尾的 UTF-16 串；
        // 扫描与读取都只访问该串内部。
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: len 由上方扫描确定，指向有效 UTF-16 缓冲区的前 len 个单元。
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    // 调用方保证非空指针来自仍存活的系统地址缓冲区，并按相应地址类型对齐。
    unsafe fn sockaddr_ip(address: SOCKET_ADDRESS) -> Option<IpAddr> {
        let len = usize::try_from(address.iSockaddrLength).ok()?;
        if address.lpSockaddr.is_null() || len < std::mem::size_of::<u16>() {
            return None;
        }
        // SAFETY: 已检查 family 字段所需的最小长度，其余字段在匹配地址族后读取。
        let family = unsafe { (*address.lpSockaddr).sa_family };
        match family {
            // P3-02（原 K 缺陷）：解引用 SOCKADDR_IN/IN6 前必须确认内核给的
            // `iSockaddrLength` 确实覆盖整个结构体，否则畸形/截断的适配器地址
            // 会导致越界读。
            AF_INET if len >= std::mem::size_of::<SOCKADDR_IN>() => {
                // SAFETY: 长度已校验（见上）；指针指向内核填充的有效缓冲区。
                let sin = unsafe { &*(address.lpSockaddr.cast::<SOCKADDR_IN>()) };
                // SAFETY: 只读字段，无别名写入。
                let raw = unsafe { sin.sin_addr.S_un.S_addr };
                Some(Ipv4Addr::from(u32::from_be(raw)).into())
            }
            AF_INET6 if len >= std::mem::size_of::<SOCKADDR_IN6>() => {
                // SAFETY: 长度已校验（见上）；指针指向内核填充的有效缓冲区。
                let sin = unsafe { &*(address.lpSockaddr.cast::<SOCKADDR_IN6>()) };
                // SAFETY: 只读字段，无别名写入。
                Some(Ipv6Addr::from(unsafe { sin.sin6_addr.u.Byte }).into())
            }
            _ => None,
        }
    }

    /// 读取 Windows 防火墙三个配置文件的 `EnableFirewall`。
    fn firewall_enabled() -> Result<Vec<(String, bool)>, String> {
        const PROFILES: [(&str, &str); 3] = [
            (
                "域",
                "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile",
            ),
            (
                "专用",
                "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile",
            ),
            (
                "公用",
                "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile",
            ),
        ];
        let mut out = Vec::new();
        for (name, key_path) in PROFILES {
            let mut key: HKEY = std::ptr::null_mut();
            let path = to_wide(key_path);
            // SAFETY: path 是 NUL 结尾的 UTF-16 缓冲区；key 接收打开的句柄。
            let rc =
                unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
            if rc != NO_ERROR {
                // 某些服务器版没有某个配置文件；保守记为未启用，不影响其它项。
                out.push((name.to_string(), false));
                continue;
            }
            let value_name = to_wide("EnableFirewall");
            let mut data: u32 = 0;
            let mut len = std::mem::size_of::<u32>() as u32;
            let mut kind: u32 = 0;
            // SAFETY: key 是上方打开的有效句柄；data/len/kind 是调用方提供的
            // 输出缓冲（容量恰为 u32），value_name 为 NUL 结尾 UTF-16。
            let rc = unsafe {
                RegQueryValueExW(
                    key,
                    value_name.as_ptr(),
                    std::ptr::null(),
                    &mut kind,
                    (&mut data as *mut u32).cast::<u8>(),
                    &mut len,
                )
            };
            // SAFETY: key 是打开的有效句柄（打开失败分支已提前 continue）。
            unsafe { RegCloseKey(key) };
            let enabled = rc == NO_ERROR && kind == REG_DWORD && data != 0;
            out.push((name.to_string(), enabled));
        }
        Ok(out)
    }

    /// 读取 Token 文件 DACL（SDDL）并判断是否只允许当前用户 / Administrators / SYSTEM。
    pub(super) fn inspect_windows_token_acl(path: &Path) -> Result<TokenAclReport, String> {
        let wide = to_wide(&path.to_string_lossy());
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != NO_ERROR {
            return Err(format!("GetNamedSecurityInfoW 失败（Win32 错误 {rc}）"));
        }
        let mut raw: *mut u16 = std::ptr::null_mut();
        let mut raw_len: u32 = 0;
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut raw,
                &mut raw_len,
            )
        };
        let sddl = if ok != 0 && !raw.is_null() {
            let mut len = 0usize;
            while unsafe { *raw.add(len) } != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) });
            Some(text)
        } else {
            None
        };
        let last_error = std::io::Error::last_os_error();
        if !raw.is_null() {
            unsafe { LocalFree(raw as *mut core::ffi::c_void) };
        }
        unsafe { LocalFree(sd) };
        let Some(sddl) = sddl else {
            return Err(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW 失败（{last_error}）"
            ));
        };
        let Some(current_sid) = crate::keystore::current_user_sid() else {
            return Err("无法解析当前用户 SID".into());
        };
        Ok(analyze_windows_token_acl(&sddl, &current_sid))
    }

    fn analyze_windows_token_acl(sddl: &str, current_sid: &str) -> TokenAclReport {
        let Some(rest) = sddl.strip_prefix("D:") else {
            return TokenAclReport {
                summary: "控制 API Token 文件未设置 DACL".into(),
                issues: vec!["控制 API Token 文件未设置 DACL（任何用户可访问）".into()],
            };
        };
        let flags_end = rest.find('(').unwrap_or(rest.len());
        let flags = &rest[..flags_end];
        if flags.contains("NO_ACCESS_CONTROL") {
            return TokenAclReport {
                summary: "控制 API Token 文件未设置 DACL".into(),
                issues: vec!["控制 API Token 文件 DACL 为空（任何用户可访问）".into()],
            };
        }
        let mut issues = Vec::new();
        if !flags.contains('P') {
            issues.push("控制 API Token 文件 ACL 未禁用继承（应移除父目录继承）".into());
        }
        let mut allowed = Vec::new();
        let mut unexpected: Vec<String> = Vec::new();
        let mut remaining = &rest[flags_end..];
        while let Some(start) = remaining.find('(') {
            let after = &remaining[start + 1..];
            let Some(end) = after.find(')') else {
                break;
            };
            let ace = &after[..end];
            remaining = &after[end + 1..];
            let fields: Vec<&str> = ace.split(';').collect();
            if fields.len() < 6 || !matches!(fields[0], "A" | "OA") {
                continue;
            }
            let rights = fields[2].trim();
            if rights.is_empty() || rights == "0" || rights.eq_ignore_ascii_case("0x0") {
                continue;
            }
            let trustee = fields[5].trim();
            if trustee.is_empty() {
                continue;
            }
            if is_allowed_windows_token_trustee(trustee, current_sid) {
                allowed.push(trustee.to_string());
            } else if !unexpected
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trustee))
            {
                unexpected.push(trustee.to_string());
            }
        }
        if !unexpected.is_empty() {
            issues.push(format!(
                "控制 API Token 文件 ACL 允许了额外主体：{}",
                unexpected.join("、")
            ));
        }
        if allowed.is_empty() {
            issues.push(
                "控制 API Token 文件 ACL 未授予当前用户 / Administrators / SYSTEM 访问权限".into(),
            );
        }
        let summary = if issues.is_empty() {
            "控制 API Token 文件 ACL 已限制为当前用户 / Administrators / SYSTEM".into()
        } else if unexpected.is_empty() && flags.contains('P') {
            "控制 API Token 文件 ACL 未包含可用访问权限".into()
        } else {
            "控制 API Token 文件 ACL 过宽或未移除继承".into()
        };
        TokenAclReport { summary, issues }
    }

    fn is_allowed_windows_token_trustee(trustee: &str, current_sid: &str) -> bool {
        let upper = trustee.trim().to_ascii_uppercase();
        if upper == current_sid.to_ascii_uppercase() {
            return true;
        }
        matches!(
            upper.as_str(),
            "SY" | "BA" | "OW" | "CO" | "LA" | "S-1-5-18" | "S-1-5-32-544" | "S-1-3-4" | "S-1-3-0"
        )
    }

    fn to_wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[cfg(test)]
    mod sockaddr_tests {
        use super::*;
        use windows_sys::Win32::Networking::WinSock::SOCKADDR;

        /// P3-02 回归：`iSockaddrLength` 不足以覆盖结构体时必须返回 None
        /// （不得越界读）；完整长度时正常解析。
        #[test]
        fn sockaddr_ip_validates_length_before_deref() {
            let mut v4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: windows_sys::Win32::Networking::WinSock::IN_ADDR {
                    S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_addr: 0x08080808u32,
                    },
                },
                sin_zero: [0; 8],
            };
            let full = SOCKET_ADDRESS {
                lpSockaddr: &mut v4 as *mut SOCKADDR_IN as *mut SOCKADDR,
                iSockaddrLength: std::mem::size_of::<SOCKADDR_IN>() as i32,
            };
            assert_eq!(
                unsafe { sockaddr_ip(full) },
                Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
            );
            // 截断：长度小于结构体 ⇒ 拒绝。
            for len in [-1, 0, 1, 4] {
                let truncated = SOCKET_ADDRESS {
                    iSockaddrLength: len,
                    ..full
                };
                // SAFETY: 测试使用完整、存活的 v4 结构体，只改变描述的长度。
                assert_eq!(unsafe { sockaddr_ip(truncated) }, None);
            }

            let mut v6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: windows_sys::Win32::Networking::WinSock::IN6_ADDR {
                    u: windows_sys::Win32::Networking::WinSock::IN6_ADDR_0 {
                        Byte: [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
                    },
                },
                Anonymous: windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6_0 {
                    sin6_scope_id: 0,
                },
            };
            let full6 = SOCKET_ADDRESS {
                lpSockaddr: &mut v6 as *mut SOCKADDR_IN6 as *mut SOCKADDR,
                iSockaddrLength: std::mem::size_of::<SOCKADDR_IN6>() as i32,
            };
            assert_eq!(
                unsafe { sockaddr_ip(full6) },
                Some(IpAddr::V6("2001::1".parse().unwrap()))
            );
            let truncated6 = SOCKET_ADDRESS {
                lpSockaddr: &mut v6 as *mut SOCKADDR_IN6 as *mut SOCKADDR,
                iSockaddrLength: 8,
            };
            assert_eq!(unsafe { sockaddr_ip(truncated6) }, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> Config {
        toml::from_str(
            r#"network_name = "doctor-test"
psk = "DOCTOR-TEST-PSK-DO-NOT-LEAK"
listen = "127.0.0.1:51820"
virtual_ipv4 = "10.99.0.1/24"
data_dir = "."
"#,
        )
        .unwrap()
    }

    fn empty_facts() -> PlatformFacts {
        PlatformFacts {
            platform: "linux",
            listen_port: 51820,
            ..Default::default()
        }
    }

    #[test]
    fn mtu_below_minimum_warns_and_offers_low_risk_fix() {
        let mut config = base_config();
        config.mtu = 1200;
        let check = mtu_check(&config, &empty_facts());
        assert_eq!(check.severity, DoctorSeverity::Warning);
        let action = check.actions.first().expect("应给出修复动作");
        assert_eq!(action.id, "mtu-1380");
        assert_eq!(action.risk, DoctorRisk::Low);
        assert_eq!(action.preset_id.as_deref(), Some("weak-network"));
    }

    #[test]
    fn mtu_interface_above_config_is_not_a_failure() {
        // Windows 的 Wintun 接口 MTU 常为 65535：高于配置时由数据面分片，不算故障。
        let mut config = base_config();
        config.mtu = 1384;
        let mut facts = empty_facts();
        facts.iface_mtu = Some(65535);
        let check = mtu_check(&config, &facts);
        assert_eq!(check.severity, DoctorSeverity::Ok);
        assert!(check.actions.is_empty(), "正常状态不得提供变更动作");
        assert!(check.evidence.iter().any(|e| e.contains("65535")));
    }

    #[test]
    fn mtu_interface_equal_to_config_says_matches() {
        let mut config = base_config();
        config.mtu = 1384;
        let mut facts = empty_facts();
        facts.iface_mtu = Some(1384);
        let check = mtu_check(&config, &facts);
        assert_eq!(check.severity, DoctorSeverity::Ok);
        assert!(check.evidence.iter().any(|e| e.contains("与配置一致")));
        assert!(!check.evidence.iter().any(|e| e.contains("高于配置")));
    }

    #[test]
    fn mtu_interface_below_config_warns() {
        let mut config = base_config();
        config.mtu = 1400;
        let mut facts = empty_facts();
        facts.iface_mtu = Some(1280);
        let check = mtu_check(&config, &facts);
        assert_eq!(check.severity, DoctorSeverity::Warning);
        assert!(check.summary.contains("1280"));
        assert!(check.actions.iter().any(|a| a.id == "mtu-1380"));
    }

    #[test]
    fn mtu_does_not_forge_path_probe() {
        let config = base_config();
        let check = mtu_check(&config, &empty_facts());
        assert!(check.evidence.iter().any(|e| e.contains("未做路径 MTU")));
    }

    #[test]
    fn stun_failure_is_not_reported_as_pass() {
        let mut stun = crate::punch_runtime::StunProbeStatus {
            state: "done",
            servers_ok: 0,
            servers_total: 4,
            elapsed_ms: 1500,
            ..Default::default()
        };
        let config = base_config();
        let udp = udp_check(&stun, &config);
        assert_eq!(udp.severity, DoctorSeverity::Warning);
        assert!(udp.summary.contains("没有回包"));
        let nat = nat_check(&stun);
        assert_eq!(nat.severity, DoctorSeverity::Info);
        assert!(nat.summary.contains("未判定"));

        stun.state = "disabled";
        let udp = udp_check(&stun, &config);
        assert_eq!(udp.severity, DoctorSeverity::Info);
    }

    #[test]
    fn unknown_nat_is_reported_as_unknown_not_as_ok() {
        // 真机实测：STUN 全部无回包时 nat_type 标签是 "Unknown"。
        // 绝不能把它当成“适合直连”。
        let stun = crate::punch_runtime::StunProbeStatus {
            state: "done",
            nat_type: Some("Unknown".into()),
            confidence: Some("low".into()),
            mapping: Some("insufficient".into()),
            servers_ok: 0,
            servers_total: 1,
            ..Default::default()
        };
        let check = nat_check(&stun);
        assert_eq!(check.severity, DoctorSeverity::Info);
        assert!(check.summary.contains("未能判定"));
        assert!(!check.summary.contains("适合直连"));
        assert!(check.suggestion.unwrap().contains("中继"));
    }

    #[test]
    fn symmetric_nat_is_flagged_with_relay_advice() {
        let stun = crate::punch_runtime::StunProbeStatus {
            state: "done",
            nat_type: Some("NAT4(Symmetric)".into()),
            servers_ok: 2,
            servers_total: 4,
            ..Default::default()
        };
        let check = nat_check(&stun);
        assert_eq!(check.severity, DoctorSeverity::Warning);
        assert!(check.summary.contains("中继"));
        assert!(check.suggestion.unwrap().contains("中继"));
    }

    #[test]
    fn port_parsing_handles_ipv6_and_hostnames() {
        assert_eq!(
            split_host_port("[2001:db8::1]:51820"),
            Some(("2001:db8::1".into(), 51820))
        );
        assert_eq!(
            split_host_port("seed.example.com:3478"),
            Some(("seed.example.com".into(), 3478))
        );
        assert_eq!(split_host_port("bad"), None);
    }

    #[test]
    fn history_store_keeps_reports_and_prunes() {
        let dir = std::env::temp_dir().join(format!("mh-doctor-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = DoctorHistoryStore::new(&dir);
        for i in 0..25 {
            let mut report = DoctorReport {
                id: format!("r{i}"),
                generated_at_ms: i,
                duration_ms: 1,
                score: 100,
                grade: doctor::DoctorGrade::Excellent,
                checks: Vec::new(),
                summary: doctor::DoctorSummary::default(),
                platform: "linux".into(),
                app_version: "0".into(),
                node_id: None,
                network_name: None,
                comparison: None,
                applied_action: None,
                manual_recommendations: Vec::new(),
                note: String::new(),
            };
            report.recompute();
            store.save(&report).unwrap();
        }
        let latest = store.list(5).unwrap();
        assert_eq!(latest.len(), 5);
        assert_eq!(latest[0].id, "r24");
        let all = store.list(MAX_HISTORY + 10).unwrap();
        assert_eq!(all.len(), MAX_HISTORY);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unbridged_proxy_routes_and_dns_warn_without_authorizing_a_fallback() {
        let mut cfg = base_config();
        cfg.exit_capability = Some("proxy".into());
        cfg.unified_tunnel = true;
        assert!(proxy_flow_check(&cfg).is_none());
        cfg.tunnel_proxy_cidrs.push("192.0.2.0/24".parse().unwrap());
        let warning = proxy_flow_check(&cfg).unwrap();
        assert_eq!(warning.severity, DoctorSeverity::Warning);
        assert!(warning.actions.is_empty());
        cfg.tunnel_proxy_cidrs.clear();
        cfg.tunnel_dns_egress = Some("proxy".into());
        assert!(proxy_flow_check(&cfg).is_some());
        cfg.unified_tunnel = false;
        assert!(proxy_flow_check(&cfg).is_none());
    }

    #[test]
    fn security_check_flags_weak_acl_without_auto_action() {
        let mut config = base_config();
        config.acl_require_default_deny = Some(false);
        config.agent_read_only_commands = Some(false);
        let check = security_check(&config, &empty_facts());
        assert_eq!(check.severity, DoctorSeverity::Warning);
        assert!(check.actions.is_empty(), "中等风险动作不得自动执行");
        assert!(check.suggestion.unwrap().contains("安全加固"));
    }

    #[test]
    fn security_check_flags_wide_windows_token_acl() {
        let mut facts = empty_facts();
        facts.token_acl = Some(TokenAclReport {
            summary: "控制 API Token 文件 ACL 过宽".into(),
            issues: vec!["控制 API Token 文件 ACL 允许了额外主体：WD".into()],
        });
        let check = security_check(&base_config(), &facts);
        assert_eq!(check.severity, DoctorSeverity::Warning);
        assert!(check.summary.contains("ACL"), "{}", check.summary);
    }

    #[cfg(windows)]
    #[test]
    fn windows_token_acl_is_hardened_and_verified() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = base.join(format!(
            "mobihop-doctor-token-acl-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");
        let _auth = mhop_rpc::TokenAuth::load_or_generate(&dir).expect("token");
        let token = dir.join("mhop-rpc.token");
        let report = platform::inspect_windows_token_acl(&token).expect("inspect ACL");
        assert!(
            report.issues.is_empty(),
            "收紧后的 token ACL 应通过：{report:?}"
        );
        let status = std::process::Command::new("icacls")
            .arg(&token)
            .arg("/grant")
            .arg("*S-1-1-0:R")
            .status()
            .expect("icacls");
        assert!(status.success(), "给测试文件补授 Everyone 权限失败");
        let widened = platform::inspect_windows_token_acl(&token).expect("inspect widened ACL");
        assert!(
            !widened.issues.is_empty(),
            "Everyone 可读必须被检出：{widened:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_json_never_contains_psk() {
        let config = base_config();
        let facts = empty_facts();
        let checks = vec![
            permission_check(&facts),
            mtu_check(&config, &facts),
            security_check(&config, &facts),
        ];
        let report = DoctorReport {
            id: "r".into(),
            generated_at_ms: 1,
            duration_ms: 2,
            score: 100,
            grade: doctor::DoctorGrade::Excellent,
            checks,
            summary: doctor::DoctorSummary::default(),
            platform: "linux".into(),
            app_version: "0".into(),
            node_id: Some("node".into()),
            network_name: Some(config.network_name.clone()),
            comparison: None,
            applied_action: None,
            manual_recommendations: Vec::new(),
            note: String::new(),
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("DOCTOR-TEST-PSK-DO-NOT-LEAK"));
    }
    // -----------------------------------------------------------------------
    // P1-4：NAT 拓扑分类 / CGNAT 出路
    // -----------------------------------------------------------------------

    fn ip(raw: &str) -> std::net::IpAddr {
        raw.parse().unwrap()
    }

    fn stun_done(mapped: Option<&str>) -> crate::punch_runtime::StunProbeStatus {
        crate::punch_runtime::StunProbeStatus {
            state: "done",
            nat_type: Some("NAT1(Open)".into()),
            confidence: Some("high".into()),
            mapping: Some("EIM".into()),
            filtering: Some("EIF".into()),
            mapped: mapped.map(ToString::to_string),
            mapped_variants: usize::from(mapped.is_some()),
            servers_ok: 3,
            servers_total: 3,
            elapsed_ms: 120,
            ..Default::default()
        }
    }

    #[test]
    fn cgnat_on_any_hop_is_cgnat() {
        // RFC 6598 落在本机 / 网关 / 反射地址任一环都算 CGNAT：端口映射无解。
        assert_eq!(
            classify_nat_topology(
                Some(ip("100.64.0.1")),
                Some(ip("192.168.1.1")),
                Some(ip("8.8.4.4"))
            ),
            NatTopology::Cgnat
        );
        assert_eq!(
            classify_nat_topology(
                Some(ip("192.168.1.10")),
                Some(ip("100.64.0.1")),
                Some(ip("8.8.4.4"))
            ),
            NatTopology::Cgnat
        );
        assert_eq!(
            classify_nat_topology(
                Some(ip("192.168.1.10")),
                Some(ip("192.168.1.1")),
                Some(ip("100.100.1.1"))
            ),
            NatTopology::Cgnat
        );
    }

    #[test]
    fn private_local_plus_private_gateway_with_public_reflexive_is_double_nat() {
        assert_eq!(
            classify_nat_topology(
                Some(ip("192.168.1.10")),
                Some(ip("192.168.1.1")),
                Some(ip("8.8.4.4"))
            ),
            NatTopology::DoubleNat
        );
    }

    #[test]
    fn private_chain_without_public_reflexive_stays_unknown() {
        // 反射地址仍是私网：还在更深的私网里，端口映射同样无解，
        // 但没有 CGNAT 证据，不能说成 CGNAT。
        assert_eq!(
            classify_nat_topology(
                Some(ip("192.168.1.10")),
                Some(ip("192.168.1.1")),
                Some(ip("10.0.0.5"))
            ),
            NatTopology::Unknown
        );
    }

    #[test]
    fn public_gateway_or_public_local_is_single_nat() {
        assert_eq!(
            classify_nat_topology(
                Some(ip("192.168.1.10")),
                Some(ip("8.8.4.4")),
                Some(ip("8.8.4.4"))
            ),
            NatTopology::SingleNat
        );
        assert_eq!(
            classify_nat_topology(Some(ip("8.8.8.8")), None, None),
            NatTopology::SingleNat
        );
    }

    #[test]
    fn missing_evidence_never_optimistically_becomes_single_nat() {
        // 缺网关 / 缺反射地址一律 Unknown，绝不能猜成「单层 NAT，没问题」。
        assert_eq!(
            classify_nat_topology(Some(ip("192.168.1.10")), None, Some(ip("8.8.4.4"))),
            NatTopology::Unknown
        );
        assert_eq!(
            classify_nat_topology(Some(ip("192.168.1.10")), Some(ip("192.168.1.1")), None),
            NatTopology::Unknown
        );
        assert_eq!(
            classify_nat_topology(None, None, None),
            NatTopology::Unknown
        );
    }

    #[test]
    fn only_single_and_double_nat_are_worth_port_mapping() {
        assert!(NatTopology::SingleNat.port_mapping_worth_trying());
        assert!(NatTopology::DoubleNat.port_mapping_worth_trying());
        assert!(!NatTopology::Cgnat.port_mapping_worth_trying());
        assert!(!NatTopology::Unknown.port_mapping_worth_trying());
    }

    #[test]
    fn cgnat_guidance_names_three_ways_out() {
        let guidance = NatTopology::Cgnat.guidance();
        for expected in ["IPv6", "公网 IP", "中继"] {
            assert!(guidance.contains(expected), "CGNAT 出路必须点名 {expected}");
        }
    }

    #[test]
    fn parse_gateway_ip_reads_real_collector_formats() {
        // Unix 采集格式（/proc/net/route）。
        assert_eq!(
            parse_gateway_ip("默认路由经 eth0，网关 192.168.1.1（/proc/net/route）"),
            Some(ip("192.168.1.1"))
        );
        // Windows 采集格式（GetAdaptersAddresses，多网关取第一个）。
        assert_eq!(
            parse_gateway_ip(
                "默认路由经 以太网，网关 192.168.77.1、10.0.0.1（GetAdaptersAddresses）"
            ),
            Some(ip("192.168.77.1"))
        );
        // 没有「网关」关键字时退回全文，但仍拒绝未指定地址占位。
        assert_eq!(
            parse_gateway_ip("0.0.0.0 0.0.0.0 192.168.1.1"),
            Some(ip("192.168.1.1"))
        );
        assert_eq!(
            parse_gateway_ip("默认路由经 eth0，网关 0.0.0.0（/proc/net/route）"),
            None
        );
        assert_eq!(parse_gateway_ip(""), None);
    }

    #[test]
    fn endpoint_host_strips_ipv6_brackets_and_ports() {
        assert_eq!(
            endpoint_host("https://relay.example.com:8443/path").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(
            endpoint_host("https://[2001:db8::1]:8443/path").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(endpoint_host("http://[::1]").as_deref(), Some("::1"));
        // 括号未闭合时拒绝，避免把半截地址送进 DNS。
        assert_eq!(endpoint_host("https://[2001:db8::1"), None);
    }

    #[test]
    fn parse_host_ip_accepts_socket_bare_and_rejects_placeholder() {
        assert_eq!(parse_host_ip("8.8.8.8:51820"), Some(ip("8.8.8.8")));
        assert_eq!(parse_host_ip("8.8.8.8"), Some(ip("8.8.8.8")));
        assert_eq!(
            parse_host_ip("[2001:db8::1]:51820"),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(parse_host_ip("-"), None);
        assert_eq!(parse_host_ip("   "), None);
    }

    #[test]
    fn nat_topology_check_warns_on_cgnat_with_actionable_guidance() {
        let mut facts = empty_facts();
        facts.local_ipv4 = vec!["192.168.1.10".parse().unwrap()];
        facts.default_route = Some("默认路由经 eth0，网关 100.64.79.1（/proc/net/route）".into());
        let check = nat_topology_check(&facts, &stun_done(Some("8.8.4.4:51820")), &base_config());
        assert_eq!(check.id, "nat-topology");
        assert_eq!(check.category, "nat");
        assert_eq!(check.severity, DoctorSeverity::Warning);
        assert!(check.summary.contains("CGNAT"));
        let suggestion = check.suggestion.expect("CGNAT 必须给出出路");
        assert!(suggestion.contains("IPv6"));
        assert!(suggestion.contains("中继"));
        assert!(check.actions.is_empty(), "NAT 层数不是可自动修复项");
    }

    #[test]
    fn nat_topology_check_tells_user_to_disable_useless_port_mapping_under_cgnat() {
        let mut facts = empty_facts();
        facts.local_ipv4 = vec!["192.168.1.10".parse().unwrap()];
        facts.default_route = Some("默认路由经 eth0，网关 100.64.79.1（/proc/net/route）".into());
        let mut config = base_config();
        config.port_mapping = Some("auto".into());
        let check = nat_topology_check(&facts, &stun_done(Some("8.8.4.4:51820")), &config);
        let suggestion = check.suggestion.unwrap();
        assert!(
            suggestion.contains("关闭端口映射"),
            "CGNAT 下必须明确建议关闭端口映射"
        );
        assert!(suggestion.contains("扩大攻击面"));
    }

    #[test]
    fn nat_topology_check_ignores_own_virtual_address_when_picking_local_ip() {
        // 节点起来后 local_ipv4 里会多出 TUN 地址；不能拿它当本机出口证据。
        let mut facts = empty_facts();
        facts.local_ipv4 = vec![
            "10.99.0.1".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
        ];
        facts.default_route = Some("默认路由经 eth0，网关 192.168.1.1（/proc/net/route）".into());
        let check = nat_topology_check(&facts, &stun_done(Some("8.8.4.4:51820")), &base_config());
        assert_eq!(check.severity, DoctorSeverity::Warning);
        assert!(check.summary.contains("双层 NAT"));
        assert!(check.evidence.iter().any(|e| e.contains("192.168.1.10")));
        assert!(!check
            .evidence
            .iter()
            .any(|e| e.contains("本机地址：10.99.0.1")));
    }

    #[test]
    fn nat_topology_check_stays_info_when_stun_has_not_completed() {
        // STUN 未完成时反射地址不可信，不能用来下 NAT 层数结论。
        let mut facts = empty_facts();
        facts.local_ipv4 = vec!["192.168.1.10".parse().unwrap()];
        facts.default_route = Some("默认路由经 eth0，网关 192.168.1.1（/proc/net/route）".into());
        let mut stun = stun_done(Some("8.8.4.4:51820"));
        stun.state = "running";
        let check = nat_topology_check(&facts, &stun, &base_config());
        assert_eq!(check.severity, DoctorSeverity::Info);
        assert!(check.summary.contains("未判定"));
    }

    // -----------------------------------------------------------------------
    // Phase 2：深度探测 / 低风险补丁 / 人工外部优化建议单测
    // -----------------------------------------------------------------------

    #[test]
    fn igd_external_ip_distinguishes_single_double_and_cgnat() {
        // IGD 返回公网 IPv4 且与 STUN 一致 ⇒ 实锤单层 NAT
        assert_eq!(
            classify_nat_topology_with_igd(
                Some(ip("192.168.1.10")),
                Some(ip("192.168.1.1")),
                Some(ip("8.8.4.4")),
                Some("8.8.4.4".parse().unwrap()),
            ),
            NatTopology::SingleNat
        );
        // IGD 返回私网 IPv4（如光猫分配给二级路由器的 192.168.0.2）⇒ 实锤双层 NAT
        assert_eq!(
            classify_nat_topology_with_igd(
                Some(ip("192.168.1.10")),
                Some(ip("192.168.1.1")),
                Some(ip("8.8.4.4")),
                Some("192.168.0.2".parse().unwrap()),
            ),
            NatTopology::DoubleNat
        );
        // IGD 返回 RFC 6598 100.64/10 ⇒ 实锤 CGNAT
        assert_eq!(
            classify_nat_topology_with_igd(
                Some(ip("192.168.1.10")),
                Some(ip("192.168.1.1")),
                Some(ip("8.8.4.4")),
                Some("100.64.22.10".parse().unwrap()),
            ),
            NatTopology::Cgnat
        );
    }

    #[test]
    fn parse_ping_stats_handles_windows_zh_en_and_linux() {
        let win_zh = "\
正在 Ping 192.168.1.1 具有 32 字节的数据:
来自 192.168.1.1 的回复: 字节=32 时间=2ms TTL=64
来自 192.168.1.1 的回复: 字节=32 时间<1ms TTL=64
来自 192.168.1.1 的回复: 字节=32 时间=4ms TTL=64
请求超时。

192.168.1.1 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 3，丢失 = 1 (25% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 0ms，最长 = 4ms，平均 = 2ms
";
        let stats = parse_ping_stats(win_zh, 4).expect("应解析 Windows 中文输出");
        assert_eq!(stats.received, 3);
        assert!((stats.loss_pct - 25.0).abs() < 0.01);
        assert!(stats.avg_ms > 1.5 && stats.avg_ms < 2.5);
        assert!(stats.jitter_ms > 1.0);

        let win_en = "\
Reply from 192.168.1.1: bytes=32 time=1ms TTL=64
Reply from 192.168.1.1: bytes=32 time=3ms TTL=64
Reply from 192.168.1.1: bytes=32 time=1ms TTL=64
Reply from 192.168.1.1: bytes=32 time=3ms TTL=64
    Minimum = 1ms, Maximum = 3ms, Average = 2ms
";
        let stats_en = parse_ping_stats(win_en, 4).expect("应解析 Windows 英文输出");
        assert_eq!(stats_en.received, 4);
        assert!((stats_en.loss_pct - 0.0).abs() < 0.01);
        assert!((stats_en.avg_ms - 2.0).abs() < 0.01);
        assert!((stats_en.jitter_ms - 2.0).abs() < 0.01);

        let linux = "\
64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=0.400 ms
64 bytes from 192.168.1.1: icmp_seq=2 ttl=64 time=0.600 ms
64 bytes from 192.168.1.1: icmp_seq=3 ttl=64 time=0.800 ms
64 bytes from 192.168.1.1: icmp_seq=4 ttl=64 time=0.600 ms
rtt min/avg/max/mdev = 0.400/0.600/0.800/0.141 ms
";
        let stats_lx = parse_ping_stats(linux, 4).expect("应解析 Linux 输出");
        assert_eq!(stats_lx.received, 4);
        assert!((stats_lx.avg_ms - 0.6).abs() < 0.01);
        assert!((stats_lx.jitter_ms - 0.2).abs() < 0.01);

        let all_lost = "Request timed out.\nPackets: Sent = 4, Received = 0, Lost = 4 (100% loss)";
        let lost = parse_ping_stats(all_lost, 4).expect("全丢包也应诚实返回");
        assert_eq!(lost.received, 0);
        assert!((lost.loss_pct - 100.0).abs() < 0.01);
    }

    #[test]
    fn access_link_check_flags_100m_cable_and_gateway_jitter() {
        let mut facts = empty_facts();
        facts.uplink_iface = Some("eth0".into());
        facts.uplink_medium = Some("ethernet".into());
        facts.uplink_speed_mbps = Some(100);
        facts.gateway_rtt = Some(GatewayPingStats {
            sent: 4,
            received: 3,
            avg_ms: 22.0,
            jitter_ms: 18.0,
            loss_pct: 25.0,
        });
        let check = access_link_check(&facts);
        assert_eq!(check.severity, DoctorSeverity::Warning);
        assert!(check.summary.contains("100 Mbps"));
        assert!(check.summary.contains("丢包"));
    }

    #[test]
    fn ipv6_readiness_offers_listen_dual_when_global_v6_present() {
        let mut config = base_config();
        config.listen = "0.0.0.0:51820".parse().unwrap();
        config.listen_dual = false;
        let mut facts = empty_facts();
        facts.local_global_ipv6 = vec!["240e:390:1234::1".parse().unwrap()];
        let check = ipv6_readiness_check(&config, &facts, NatTopology::Cgnat);
        assert_eq!(check.severity, DoctorSeverity::Warning);
        let action = check.actions.first().expect("应提供开启双栈监听低风险动作");
        assert_eq!(action.id, "enable-listen-dual");
        assert_eq!(action.kind, DoctorActionKind::UpdateSafeConfig);
        assert_eq!(
            action.patch.as_ref().and_then(|p| p.listen_dual),
            Some(true)
        );
    }

    #[test]
    fn is_global_ipv6_rejects_local_ula_and_doc() {
        assert!(is_global_ipv6("240e:390:1::1".parse().unwrap()));
        assert!(is_global_ipv6("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_global_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_global_ipv6("fc00::1".parse().unwrap()));
        assert!(!is_global_ipv6("fd12:3456::1".parse().unwrap()));
        assert!(!is_global_ipv6("::1".parse().unwrap()));
        assert!(!is_global_ipv6("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn manual_recommendations_bind_strictly_to_evidence() {
        // 健康环境下不输出无证据建议
        let config = base_config();
        let mut healthy_facts = empty_facts();
        healthy_facts.local_ipv4 = vec!["192.168.1.10".parse().unwrap()];
        healthy_facts.local_global_ipv6 = vec!["240e:390:1::1".parse().unwrap()];
        healthy_facts.uplink_iface = Some("eth0".into());
        healthy_facts.uplink_medium = Some("ethernet".into());
        healthy_facts.uplink_speed_mbps = Some(1000);
        healthy_facts.igd_external_ip = Some("8.8.4.4".parse().unwrap());
        healthy_facts.gateway_rtt = Some(GatewayPingStats {
            sent: 4,
            received: 4,
            avg_ms: 1.0,
            jitter_ms: 0.2,
            loss_pct: 0.0,
        });
        let stun = stun_done(Some("8.8.4.4:51820"));
        let checks = vec![firewall_check(&healthy_facts)];
        let empty = build_manual_recommendations(
            &config,
            &healthy_facts,
            &stun,
            NatTopology::SingleNat,
            &checks,
        );
        assert!(empty.is_empty(), "健康环境不应生成模板建议: {empty:?}");

        // 故障环境下按实测证据输出多类高优建议
        let mut bad_facts = empty_facts();
        bad_facts.local_ipv4 = vec!["192.168.1.10".parse().unwrap()];
        bad_facts.default_route =
            Some("默认路由经 eth0，网关 192.168.1.1（/proc/net/route）".into());
        bad_facts.uplink_iface = Some("eth0".into());
        bad_facts.uplink_medium = Some("ethernet".into());
        bad_facts.uplink_speed_mbps = Some(100);
        bad_facts.igd_external_ip = Some("192.168.0.2".parse().unwrap());
        bad_facts.firewall = Some("Windows 防火墙已启用：专用".into());
        bad_facts.firewall_port_allowed = Some(false);
        bad_facts.gateway_rtt = Some(GatewayPingStats {
            sent: 4,
            received: 3,
            avg_ms: 20.0,
            jitter_ms: 18.0,
            loss_pct: 25.0,
        });
        let bad_checks = vec![firewall_check(&bad_facts)];
        let recs = build_manual_recommendations(
            &config,
            &bad_facts,
            &stun,
            NatTopology::DoubleNat,
            &bad_checks,
        );
        let ids: Vec<&str> = recs.iter().map(|r| r.id.as_str()).collect();
        for expected in [
            "manual-hardware-cable",
            "manual-access-stability",
            "manual-modem-bridge",
            "manual-host-firewall",
        ] {
            assert!(
                ids.contains(&expected),
                "缺少证据绑定的建议 {expected}: {ids:?}"
            );
        }
        assert!(recs
            .iter()
            .all(|r| !r.evidence.is_empty() && !r.steps.is_empty()));
    }

    #[test]
    fn optimization_profile_validation_and_matching_rules() {
        let builtins = builtin_optimization_profiles();
        assert_eq!(builtins.len(), 4);
        assert!(builtins.iter().all(|p| is_valid_opt_profile_id(&p.id)));
        assert_eq!(builtins[3].id, "builtin-safe-hardening");
        assert_eq!(builtins[3].risk, DoctorRisk::Medium);

        // 非法 MTU / port_mapping / 滞回必须拒绝
        assert!(validate_optimization_patch(&DoctorConfigPatch {
            mtu: Some(500),
            ..Default::default()
        })
        .is_err());
        assert!(validate_optimization_patch(&DoctorConfigPatch {
            port_mapping: Some("bogus".into()),
            ..Default::default()
        })
        .is_err());
        assert!(validate_optimization_patch(&DoctorConfigPatch {
            path_hysteresis_ms: Some(999.0),
            ..Default::default()
        })
        .is_err());

        // 弱网方案匹配校验
        let mut cfg = base_config();
        let weak = builtins
            .iter()
            .find(|p| p.id == "builtin-weak-network")
            .unwrap();
        assert!(!profile_matches_config(weak, &cfg));
        cfg.mtu = 1320;
        cfg.path_hysteresis_ms = Some(15.0);
        cfg.path_switch_cooldown_ms = Some(15_000);
        assert!(profile_matches_config(weak, &cfg));
    }

    #[test]
    fn macos_mtu_and_default_route_parsers_work() {
        let ifcfg = "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n\tinet 10.77.0.2 --> 10.77.0.2 netmask 0xffffff00\n";
        assert_eq!(parse_macos_interface_mtu(ifcfg), Some(1420));
        assert_eq!(parse_macos_interface_mtu("lo0: flags=8049<UP>"), None);

        let route_out = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n  interface: en0\n";
        assert_eq!(
            parse_macos_default_route(route_out),
            Some(("en0".to_string(), Some("192.0.2.1".parse().unwrap())))
        );
        assert_eq!(
            parse_macos_default_route("route: writing to routing socket: not in table"),
            None
        );
    }
}
